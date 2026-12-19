# fnosfpkexport v1.0.3 安全架构审计报告

- 任务：`task-1`（`sec-arch`）
- 审计对象：`.fpk-audit-266f97d4/outer/` 下的不可变原始发布物（`manifest` 第 2 行为 `1.0.3`；`app/server.py` 共 972 行）
- 约束：原始源码与项目代码保持只读；本报告为唯一交付物。PoC 均在隔离临时目录导入原始模块执行，结束后已清理。
- 关联报告：`fnosfpkexport-optimized/reports/filesystem.md`（任务 `task-2`）已对文件系统原语（fd 级安全复制、原子发布、扫描边界、下载流式化）做了深入分析。本报告聚焦**信任边界、认证/授权、CSRF、Unix Socket、工具供应链、root 运行模型与 fnOS 网关兼容性**；文件系统细节处给出交叉引用，不再重复展开实现。
- 外部资料：飞牛 fnOS 官方开发文档（2026-12-19 抓取，见第 4 节链接）；官方文档未公开网关 worker 的 uid/gid 与 socket 权限要求，相关结论明确标注为“需真机验证”。

## 1. 结论摘要

### 1.1 风险清单

| ID | 级别 | 问题 | CWE | 关键证据（原始源码行号） |
| --- | --- | --- | --- | --- |
| SEC-01 | **Critical** | root 服务监听 `0666` Unix Socket，API 无任何认证/授权，任意本机用户可直连调用 | CWE-306 / CWE-732 | `config/privilege:1-7`、`cmd/main:47-50`、`server.py:830-848, 892-893` |
| SEC-02 | **Critical** | `fnpack` 供应链：固定 `/tmp/fnpack`、无哈希校验、预置可执行文件/符号链接被 root 执行或覆写；GET 只读接口即可触发 | CWE-377 / CWE-494 / CWE-367 / CWE-426 | `server.py:24-28, 31-40, 538-557, 670-671, 771-782` |
| SEC-03 | **High** | 业务层零鉴权 + GET 变更 + 无 CSRF 令牌；`allUsers=false/readonly` 只是入口可见性，不是 API 权限；未校验 `X-Trim-Isadmin` | CWE-306 / CWE-352 / CWE-862 | `server.py:684-706, 830-884`、`app/ui/config:11-14`、`index.html:154,182,202` |
| SEC-04 | **High** | `api_build/api_download/api_diag` 接受 `.` 与 `..`：可删除父目录 `*.fpk`、下载父目录 `*.fpk`、读父目录 manifest/i18n；校验策略四处不一致 | CWE-22 / CWE-73 | `server.py:684-723, 785-827` |
| SEC-05 | **High** | 导出期间 root 沿符号链接/受控路径写穿：`desktop_uidir` 路径穿越；`cmd/config` 悬空符号链接被写入并 `chmod 0755`；`outdir/name` 符号链接被写穿；导出树保留绝对/越界链接 | CWE-59 / CWE-22 / CWE-73 | `server.py:389-410, 419-436, 461-519, 279-343` |
| SEC-06 | **High** | 导出目录默认/失败回退到固定 `/tmp/fnos-fpk-export`，默认 umask 创建；可被预建目录/符号链接劫持；导出包内可能含应用源码与配置且同机可读 | CWE-377 / CWE-732 / CWE-59 | `server.py:643-651, 419-422`、`cmd/main:49` |
| SEC-07 | **Medium** | 长期 Web 服务以 root 运行；`cmd/main` 优先执行其他应用目录下的 Python 解释器/`PATH` 中的 `python3`；PID 文件信任导致误杀/重复实例 | CWE-250 / CWE-426 / CWE-367 | `cmd/main:13-20, 23-36, 38-68`、`config/privilege:1-7` |
| SEC-08 | **Medium** | 无并发控制与资源上限：fnpack 首次下载竞态、同工程 export/build/download 互删读到半成品、无限线程/keep-alive 无超时、整包读入内存、全盘扫描耗时 | CWE-362 / CWE-400 / CWE-770 | `server.py:560-592, 595-640, 709-723, 889-893` |
| SEC-09 | **Low** | 信息暴露与版本标识不一致：`VERSION = "1.0.0"` 与 manifest `1.0.3` 不符；错误响应回显异常详情；meta/diag/scan/log 暴露主机路径与应用清单 | CWE-200 / CWE-209 | `server.py:20, 726-727, 771-827, 874-875`、`manifest:2` |
| SEC-10 | **Low** | 注入 token 后的 HTML/HTTP 加固不足：`json.dumps` 未转义 `<`；缺 `no-store`/CSP/`nosniff`；`Content-Disposition` 直接拼接磁盘文件名 | CWE-79 / CWE-113 / CWE-524 | `server.py:723, 754-768, 878-884`、`index.html:75-79, 115` |

### 1.2 最高风险攻击链

1. **本机低权限用户 → root 代码执行（SEC-02 + SEC-01）**
   - 攻击者在共享 `/tmp` 预建可执行文件 `/tmp/fnpack`（属主为攻击者、`0755`）。
   - 服务当前以 root 运行（`config/privilege`）。攻击者直接连 `/run/.../app.sock`（实际为 `$TRIM_APPDEST/app.sock`，模式 `0666`）请求 `GET /api/apps`；或等待管理员打开页面（页面加载即请求 `/api/apps`）。
   - `ensure_fnpack()` 先查 `command -v fnpack`；系统没有时按顺序找到 `FNPACK_LOCAL = "/tmp/fnpack"`，只判断 `isfile + X_OK`，随后通过 `sh("/tmp/fnpack --help")` 以 root 执行。**无需下载、无需哈希、无需认证。**
   - 变体：预建符号链接 `/tmp/fnpack -> /etc/ld.so.preload`（或任意 root 可写路径）。首次调用时 `urlretrieve(url, "/tmp/fnpack")` 跟随链接覆写目标，`os.chmod(..., 0o755)` 再跟随链接把目标设为可执行，最后执行它；并发首次调用还会互相截断/执行半成品。
2. **任意已登录 NAS 用户 / CSRF（SEC-03）**
   - 统一网关先校验“已登录”，再把请求转发到 socket，并附带 `X-Trim-Userid / X-Trim-Isadmin / X-Trim-Username`。应用 `handle()` 完全忽略这些 Header。
   - `allUsers=false` + `control.accessPerm=readonly` 的官方语义是“入口仅管理员可见、管理员在设置中只读不可改”，**不是 API 级管理员校验**。普通登录用户直接请求 `/app/fnosfpkexport/api/export?name=...`、`/api/download?name=...`、`/api/build?name=...`、`/api/scan?full=1` 即可。
   - 变更操作全部是 GET（`api_export/api_build/api_scan`），无 CSRF token、无 Origin 校验。恶意网页可用顶层导航（即使用 `SameSite=Lax`，顶层 GET 仍会带 Cookie）触发导出/构建/全盘扫描，造成数据外泄前置、磁盘写满、CPU/IO 消耗或构建结果被替换。
3. **构造应用目录/受控输出目录 → 导出时 root 任意文件写（SEC-05 + SEC-06）**
   - 已安装应用的 `manifest` 中 `desktop_uidir = "../../../escaped-ui"`（或绝对路径）时，`export_app` 在工程外创建 `escaped-ui/images` 并写 `escaped-ui/config`。
   - 应用目录中的悬空符号链接 `config/privilege -> /目标`、`cmd/install_init -> /目标` 被 `copytree(symlinks=True)` 保留；随后 `isfile` 对悬空链接返回 False，`write_text` 跟随链接在目标处创建文件，`os.chmod(0o755)` 跟随链接把目标变为可执行。
   - `CTX.outdir` 未由 `cmd/main` 注入或创建失败时回退到固定 `/tmp/fnos-fpk-export`；本机用户可预建该目录/符号链接，`export_app` 的 `rmtree(ignore_errors=True)` 对符号链接失败被吞，随后 `makedirs/copytree/copy2` 沿链接写入外部目录。

### 1.3 信任边界图

```text
NAS 浏览器 ──(fnOS 会话 Cookie)──> 统一网关 ──(Unix app.sock; X-Trim-Userid/Isadmin/Username)──> server.py（root）
本机任意用户/进程 ──(0666 Unix Socket，绕过网关)──────────────────────────────────────────────> server.py（root）
server.py ──(execve, 无校验)──> fnpack（PATH 或 /tmp/fnpack）
server.py ──(读)──> /var/apps/*（第三方应用内容，符号链接/manifest 字段不可信）
server.py ──(写/删)──> $TRIM_PKGVAR/export 或 /tmp/fnos-fpk-export；/tmp/fnpack；构建目录父级
```

已有正向控制：前端 `esc()` 对 `dir/display_name/version/source/checks/log/path` 等输出基本一致地转义（`index.html:75-79` 及其调用点）；`name` 未拼入 shell 字符串；下载使用 `application/octet-stream` + `attachment`（`server.py:723`）；`list_apps` 跳过应用根下的符号链接（`server.py:201`）；官方下载 URL 为 HTTPS。这些不能抵消上述架构性问题。

## 2. 详细发现

### SEC-01 root 服务 + `0666` Unix Socket + 零应用层认证（Critical）

**证据**

- `config/privilege:1-7` 与安装副本 `app/config/privilege:1-7`：`"run-as": "root"`。
- `cmd/main:47-51`：以当前（root）身份 `nohup "$PY_BIN" "$TRIM_APPDEST/server.py"` 启动长期服务。
- `server.py:851-894`：`serve(sock_path)` 绑定 `UnixStreamServer` 后执行 `os.chmod(sock_path, 0o666)`（第 893 行）；注释与实现均无认证层。
- `server.py:830-848`：`ROUTES` 暴露 `/api/meta, /api/diag, /api/apps, /api/export, /api/build, /api/download, /api/scan, /api/log`；`handle(method, path, query, headers)` 对 `method` 与 `headers` 均未检查，直接 `fn(query, headers)`。
- 各 `api_*` 函数签名中的 `_h` 均未使用（`server.py:670, 674, 684, 696, 709, 726, 771, 785`）。
- `selftest` 自身以空 Header 调用 `handle("GET", "/api/apps", {}, {})` 与 `handle("GET", "/api/export", ...)`（`server.py:956-959`），反证设计上没有认证契约。

**PoC（隔离临时目录）**

- 导入原始 `server.py` 调用 `serve(scratch/app.sock)`：`stat.S_IMODE = 0o666`。
- `handle("GET", "/api/meta", {}, {})` 返回 `200`，JSON 中 `appname=fnosfpkexport`、`version=1.0.0`。

**影响**

- Unix Socket 文件权限是唯一访问控制。`0666` 允许任何本机 uid 建立连接并发送 HTTP 请求，完全绕过统一网关的 NAS 登录态、`allUsers` 与管理员检查；服务以 root 执行，使所有文件/进程操作具备 root 权限。
- 任意本机用户可枚举应用、触发导出/构建、下载导出的源码包、触发全盘 `.fpk` 扫描、读日志、探测 fnpack 路径；结合 SEC-02 直接 root RCE。
- **token 不能单独修复本项**：若 socket 仍为 `0666`，本机用户可先 `GET /` 读取 HTML 中注入的 token，再带 `X-FPK-Token` 调用 API；若信任 `X-Trim-Isadmin`，本机用户也可直接伪造该 Header。必须同时收紧 socket 访问边界或做 peer-credential 校验。

**修复**

1. Socket 默认 `0600`，置于服务用户独占、非组/其他可写的目录；可选 `0660` + 网关专用组/ACL 或 Linux `SO_PEERCRED` 对端 uid 白名单（见 3.3）。
2. 所有 `/api/*` 强制进程内 token + 管理员 Header + 正确 HTTP 方法（见 3.1）；页面与 API 响应加 `Cache-Control: no-store`。
3. 按官方最小权限建议评估切换 `run-as: package`（见第 4 节）；若必须保留 root，至少确保 root 进程不直接解析不可信路径/符号链接/可执行文件。

---

### SEC-02 `fnpack` 引导链：固定 `/tmp/fnpack`、无完整性校验、预置执行/符号链接覆写（Critical）

**证据**

- `server.py:24-28`：`FNPACK_URLS` 两个 HTTPS 地址；`FNPACK_LOCAL = "/tmp/fnpack"`。
- `server.py:43-45`：`arch()` 把所有非 `aarch64/arm64` 机器都当 `x86_64`。
- `server.py:31-40`：`sh(cmd)` 对字符串使用 `subprocess.run(..., shell=True)`。
- `server.py:538-557`：
  - 先 `command -v fnpack`，有则直接返回字符串 `"fnpack"` 并经 shell 执行；
  - 再依次检查 `FNPACK_LOCAL` 与 `/usr/local/bin/fnpack`：仅 `os.path.isfile(cand) and os.access(cand, os.X_OK)`（第 544 行），不校验属主、写权限、哈希、来源；
  - 都没有时 `urllib.request.urlretrieve(url, FNPACK_LOCAL)`（第 550 行）直接写最终路径，`os.chmod(FNPACK_LOCAL, 0o755)`（第 551 行），再 `sh("%s --help" % FNPACK_LOCAL)`（第 552 行）；
  - 执行失败仅返回错误字符串，不删除已落盘的可执行文件；下载无超时/大小上限。
- `server.py:670-671`：`api_apps` 每次调用 `ensure_fnpack()[1]`；`api_meta` 第 771-773 行也调用；二者均为无认证 GET。管理员打开页面即由 `index.html:123` 的 `loadApps()` 触发。
- `server.py:560-592`：`_FNPACK_CAPS` 全局缓存无锁，键仅为 `tool` 字符串；`fnpack_caps` 对字符串命令 `%s build --help`、`%s --version` 走 shell。
- `server.py:611-618`：构建命令为字符串列表，但 `sh()` 对 list 用 `shell=False`；问题主要在工具路径解析与 `ensure_fnpack` 的字符串命令。

**PoC 与哈希核对**

- 在无空格临时目录建模真实 `/tmp/fnpack` 语义（`PATH` 中无 fnpack、`/usr/local/bin/fnpack` 不存在）：
  - **D1**：预置可执行脚本作为 `FNPACK_LOCAL`，`ensure_fnpack()` 直接返回该路径并执行，脚本落盘标记内容为 `executed-as-hongfu`（测试机当前用户；生产服务为 root）。证明预置文件被接受并执行，无属主/哈希检查。
  - **D2**：`FNPACK_LOCAL` 为指向不存在目标的符号链接；以本地 `file://` 源模拟下载后，`urlretrieve` 跟随链接创建目标，`os.chmod` 跟随链接把目标权限设为 `0755`，链接本身仍为符号链接。证明“预置符号链接 → 任意路径覆写 + 设为可执行”。（测试机 macOS 上后续 shell 包装执行该测试载荷报 `cannot execute binary file`；不影响前两步文件系统效果；Linux 上目标为官方 ELF 时会继续执行。）
- 哈希核对（工作区缓存二进制）：
  - `shasum -a 256 .cache-fnpack/fnpack-amd64` → `f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269`
  - `shasum -a 256 .cache-fnpack/fnpack-arm` → `443a8020576e415f753f1e9ef672ab168b00c9de8530f50d25fd8707797190ce`
  - 两者与任务给定的固定 SHA-256 一致；注意 arm 下载 URL 文件名是 `fnpack-1.3.4-linux-arm`（不是 `arm64`），对应上表第二个哈希。

**影响**

- 本机任意用户预建 `/tmp/fnpack` → root 代码执行。即使修好 socket，管理员打开 UI 仍会触发预置文件执行。
- 符号链接预置 → root 任意文件覆写（内容为下载的 ELF）并 `chmod 0755`；覆写 `/etc/ld.so.preload`、动态库、启动脚本、`authorized_keys` 等可进一步持久化/提权或造成系统不可用。
- 仅依赖 HTTPS 不构成内容完整性：上游/CDN/CA 被攻破或代理环境变量劫持时可下发任意二进制；下载中断留下半成品；两个并发首次请求同时写同一路径，可能执行截断文件。
- `command -v fnpack` 依赖继承的 `PATH`；以 root 运行时 PATH 中任何可写目录或恶意条目都能劫持工具执行。

**修复（完整参考实现见 3.4）**

1. 固定版本 URL 与 SHA-256 配对（下表）；只接受哈希完全匹配的字节；未知架构显式失败，不默认 `x86_64`。
2. 工具只存于服务私有的 `0700` 目录（如 `$TRIM_PKGVAR/tools/fnpack-1.3.4/`）；绝不使用 `/tmp` 固定文件名；不接受目录中已存在但未通过属主/模式/哈希校验的文件。
3. 用 `tempfile.mkstemp(dir=工具目录)` 新建 `0600` 临时文件；流式下载并同步计算 SHA-256，限制最大字节数与超时；校验通过后 `fsync + fchmod(0500) + os.replace` 原子发布；失败立即删除临时文件，绝不执行未校验文件。
4. 用参数列表 + `shell=False` 执行所有 fnpack 子命令；设置最小化环境变量（清除代理/`PYTHONPATH`/`LD_*` 等），`close_fds=True`，带超时。
5. 全局锁实现 single-flight；移除 `api_apps/api_meta` 等只读接口的自动下载/执行副作用：仅报告“未安装/已就绪”，首次安装/构建由显式 POST 操作触发。
6. 若允许使用系统预装 fnpack：只接受受信绝对路径，`lstat` 要求普通文件、属主为 root 或服务用户、组/其他无写权限，并校验其哈希等于固定值（或由管理员显式配置受信路径）；不要使用 `command -v` / PATH 解析。

| 逻辑架构 | 官方 URL | 固定 SHA-256 |
| --- | --- | --- |
| `x86_64 / amd64` | `https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64` | `f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269` |
| `aarch64 / arm64` | `https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-arm` | `443a8020576e415f753f1e9ef672ab168b00c9de8530f50d25fd8707797190ce` |

---

### SEC-03 业务鉴权缺失、GET 变更与 CSRF（High）

**证据**

- `server.py:843-848` 的 `handle` 只按路径查表；`do_GET`（`server.py:862-884`）是唯一 HTTP 方法实现，全部操作均可用 GET。
- 变更/昂贵接口：`api_export`（`684-693`，写工程、删除/重建输出）、`api_build`（`696-706`，执行 fnpack 构建）、`api_scan`（`674-681`，`full=1` 时以 root 扫描 `/` 最长 90 秒）、`api_download`（`709-723`，读取导出包）。
- `app/ui/config:11-14`：`"allUsers": false`、`"control": {"accessPerm": "readonly"}`。
- 前端全部以 GET 调用变更接口：`index.html:154` `jget("/api/export?name=...")`、`index.html:182` `jget("/api/build?name=...")`、`index.html:202` `jget("/api/scan...")`；下载是 `<a href>` 顶层导航（`171,187`）。
- 服务端没有任何 `Origin/Referer/Sec-Fetch-Site` 检查、CSRF token 或自定义请求头要求。

**官方语义（见第 4 节链接）**

- 统一网关只确认“用户已登录”，转发 `X-Trim-Userid / X-Trim-Isadmin / X-Trim-Username`；文档明确“网关负责校验登录状态，不负责业务权限；管理接口需要管理员身份；应用仍需执行自己的业务鉴权规则”。
- `allUsers=false` + `control.accessPerm=readonly` 是“入口仅管理员可见、管理员只读不可改设置”；不拦截直接 URL/API 请求，也不代表 API 只读。

**影响**

- 任意已登录 NAS 普通用户（知道 URL 或直接访问）可导出任意已安装应用为工程并下载 `.fpk`：导出包包含应用源码、`config/`、可能含密钥/令牌的配置或运行期生成物；可触发构建、探测主机路径、消耗资源。
- CSRF：攻击者页面可让已登录管理员的浏览器顶层跳转到变更 GET URL（或嵌入/导航），无需读取响应即可产生副作用；导出/构建/扫描均可被触发。GET 下载本身跨源不可读；导出/构建副作用已足以写盘、覆盖产物或耗尽资源。
- 即使加上 token，若不校验管理员 Header，普通登录用户仍可直接打开页面拿到 token 再调用 API（`allUsers=false` 只影响桌面图标显示）。

**修复（参考实现见 3.1）**

1. 每进程随机 token（`secrets.token_urlsafe(32)`），仅注入 HTML，不下发到 JSON API；所有 `/api/*` 要求请求头 `X-FPK-Token`（自定义头迫使跨源预检，服务端不响应 CORS 预检/不发 `Access-Control-Allow-Origin`，从而阻断跨源表单/图片/fetch 携带该头）。
2. 校验网关管理员身份：所有 `/api/*` 要求 `X-Trim-Isadmin: true`（精确、小写比较）；缺失或 false 返回 403。仅在连接来自可信网关/root 对端时信任该 Header（socket 权限 + 可选 `SO_PEERCRED`；见 4.5 节关于网关是否覆盖客户端自带 `X-Trim-*` 的真机验证项）。
3. 方法白名单：`/api/export`、`/api/build`、`/api/scan` 仅接受 POST；GET 返回 405。读接口仅 GET。增加 `do_POST`，限制请求体大小（这些接口不需要 body，可要求 `Content-Length: 0` 或 ≤ 8 KiB 并丢弃）；未实现的方法统一 405/501 JSON，不返回 HTML。
4. 前端改用 `fetch` 带 token；变更操作改 POST；下载改为带 token 的 `fetch` → `Blob` → `URL.createObjectURL` → 临时 `<a download>` 点击（见 3.1），不把 token 放进 URL/查询串/日志/Referer。
5. 响应头：页面与 API 加 `Cache-Control: no-store`、`Pragma: no-cache`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`；CSP 见 SEC-10。
6. 可选纵深：若 `Origin` 存在且不是同源网关来源则拒绝；检查 `Sec-Fetch-Site` 仅允许 `same-origin`/`none`。注意网关可能重写 Host/Origin，需真机确认后再启用严格 Origin 校验，token + 方法限制已是主控制。

---

### SEC-04 `build/download/diag` 的 `.` / `..` 路径穿越与校验不一致（High）

**证据**

| 接口 | 原校验 | 实际结果 |
| --- | --- | --- |
| `api_export`（`684-693`） | 空、含 `/`、等于 `.`/`..` → 400 | 单段名安全；但仍接受 `APPS_ROOT` 下指向外部的目录符号链接（`os.path.isdir` 跟随，`server.py:416`；`list_apps` 却跳过符号链接，策略不一致） |
| `api_build`（`696-706`） | 仅空或含 `/` → 400 | `name=".."` → `proj = outdir/..`（父目录）且 `os.path.isdir` 为真；`build_fpk` 第 600-605 行删除该目录顶层所有 `*.fpk`，随后在父目录运行 fnpack |
| `api_download`（`709-723`） | 仅空或含 `/` → 400 | `name=".."` → 列出父目录 `*.fpk`，按 mtime 取最新并整包读取返回；`name="."` → 列出 outdir 本身 |
| `api_diag`（`785-827`） | 仅空或含 `/` → 400 | `name=".."` → `app_dir=APPS_ROOT/..`；读其 manifest、列 i18n 目录与文件、回显绝对路径与解析结果 |

**PoC（隔离临时目录，原始模块）**

- A1：`FPK_EXPORT_DIR=scratch/out`，在父目录 `scratch/secret.fpk` 写入哨兵；`handle("GET", "/api/download", {"name": [".."]}, {})` → `200`、body=`TOPSECRET-FPK`、`Content-Disposition: attachment; filename="secret.fpk"`。
- A2：`scratch/i18n/zh-CN.json` 存在；`handle("GET", "/api/diag", {"name": [".."]}, {})` → `ok: true`，`i18nDirsFound` 包含 `.../apps/../i18n`、files `["zh-CN.json"]`。
- A3：父目录放 `victim.fpk`；`handle("GET", "/api/build", {"name": [".."]}, {})`（PATH 中为测试假 fnpack）→ 调用后 `victim.fpk`（及 `secret.fpk`）从父目录消失，返回 `rc=0, tool="fnpack", ok=false`。

**影响**

- 结合默认/回退 outdir `/tmp/fnos-fpk-export`：父目录为 `/tmp`，root 可删除 `/tmp` 下所有顶层 `*.fpk`、下载其中最新 `*.fpk`（包括其他用户/进程文件），并以 `/tmp` 为工程目录执行 fnpack。生产由 `cmd/main` 注入 `$TRIM_PKGVAR/export` 时，父目录为应用数据目录，可删除其顶层 `*.fpk` 并读取。
- `api_diag` 泄露应用根父目录的目录结构与 manifest 显示名；`name="."` 可列出导出根内容。属于路径穿越 + 信息泄露，且可被未认证本机用户直接调用。

**修复**

- 唯一入口校验函数，四处及内部 `export_app/build_fpk` 全部复用（参考实现见 3.5）：

```python
_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

def validate_name(raw):
    name = (raw or "").strip()
    if not _NAME_RE.match(name) or name in (".", ".."):
        raise ValueError("invalid appname")
    return name
```

- 对源应用目录/工程目录要求：`realpath(root)` 后拼接单段名；`lstat` 最终组件，拒绝符号链接与非目录；`os.path.commonpath([root_real, os.path.realpath(path)]) == root_real`。
- `api_diag` 只允许诊断 `list_apps()` 返回的真实应用名；不向客户端返回绝对路径（或仅管理员可见且最小化字段）。
- 更彻底的 fd 相对打开与原子发布见 `filesystem.md` 的 F-01/F-02/F-03/F-04 与 4.1–4.4 节。

---

### SEC-05 导出期间 root 符号链接/路径写穿（High）

**证据与机制**

1. **`desktop_uidir` 穿越**：`export_app` 第 495-519 行从 manifest 取 `uidir_now = unquote(manifest_get(..., "desktop_uidir", ""))`，直接 `ui_dir = os.path.join(appdir, uidir_now)`。若 `uidir_now` 为绝对路径，`os.path.join` 丢弃 `appdir`；若为 `../../../...` 则越出工程。随后 `os.makedirs(os.path.join(ui_dir, "images"), exist_ok=True)`、`write_text(ui_cfg, ...)`（第 501-514 行）与图标 `shutil.copy2`（第 515-518 行）在工程外创建目录/写文件。`verify_project` 第 389-410 行同样用未校验 `uidir` 拼 `proj/app/<uidir>`，把外部目录当作校验通过依据。
2. **悬空符号链接写穿**：第 425-436 行对 `cmd/config/wizard` 使用 `shutil.copytree(s, d, symlinks=True, ...)`，保留悬空链接；第 461-468 行 `os.path.isfile(priv/res)` 对悬空链接返回 False → `write_text` 以 `"w"` 跟随链接在目标处创建文件；第 473-493 行对生命周期脚本 `os.path.isfile(fp)` 返回 False → `write_text(fp, stub)` 在链接目标处写入 bash 占位脚本，随后 `os.chmod(fp, 0o755)` 跟随链接把目标设为可执行。
3. **工程目录符号链接**：第 419-422 行 `if os.path.exists(proj): shutil.rmtree(proj, ignore_errors=True)`。若 `outdir/name` 是指向目录的符号链接，`rmtree` 抛错但被忽略；`os.makedirs(proj, exist_ok=True)` 沿链接成功；后续 `copytree(dirs_exist_ok=True)`、`copy2`、`write_text` 全部写入链接目标目录。工作区夹具 `.fpk-audit-266f97d4/fixtures6/out/x -> outside` 即演示了此路径（`outside/manifest`、`outside/config/privilege` 被改写，`outside/sentinel` 保留）。
4. **导出树保留危险链接**：`copy_tree_safe`（`279-343`）对目录链接与文件链接都原样 `os.symlink(os.readlink(sp), ...)`（第 308-314、332-338 行），包括绝对路径链接（夹具 `fixtures3/out/linkapp/app/passwdlink -> /etc/passwd` 已被保留）、越界相对链接、悬空链接、环。若下游 fnpack 解引用，会把宿主机文件打入导出包或访问包外；若不跟随而原样打包，则导出的包携带指向宿主绝对路径的链接，安装/解包链路需另行评估。

**PoC（隔离临时目录，原始模块）**

- B：构造应用 `evilapp`，manifest 含 `desktop_uidir = ../../../escaped-ui`；`export_app("evilapp", scratch/out)` 后 `scratch/escaped-ui/config` 存在且 `scratch/escaped-ui/images` 目录存在（均在工程与 outdir 之外）。
- C1：`linkapp/config/privilege` 为悬空链接 → `scratch/outside-privilege` 被创建为普通文件，内容为默认 `{"defaults":{"run-as":"package"}}`。
- C2：`linkapp/cmd/install_init` 为悬空链接 → `scratch/outside-install-init` 被创建为普通文件，模式 `0755`，内容以 `#!/bin/bash` 占位脚本开头。

**影响**

- 前提：攻击者能影响某个已安装应用目录（例如安装第三方/自构造应用，或其包用户可写自身安装树）或能影响 outdir（默认/回退 `/tmp` 场景）。一旦满足，root 导出进程可：
  - 在任意路径创建目录 `images` 并写 `config`（内容部分固定但可覆盖/创建任意以 `/config` 结尾路径）；
  - 在任意 root 可写路径创建内容固定但可执行的 bash 占位脚本（目标文件不存在且链接悬空时），或写入 JSON 配置文件；结合可写源树竞争可将内容替换为任意字节（TOCTOU）。
- 属于 root 任意文件写/创建可执行文件原语，严重时可导致 root 代码执行或系统配置破坏。

**修复**

- 将 `desktop_uidir` 视为不可信纯数据：去引号后只允许非空相对路径段，拒绝绝对路径、反斜杠、NUL、空段、`.`、`..`、首段以 `.` 开头；校验后仍须用规范根包含检查；`verify_project` 复用同一校验结果。
- 生成文件（`config`、`images`、占位脚本、图标）一律使用目录 fd 相对操作：`O_NOFOLLOW` 打开父目录、`O_CREAT|O_EXCL|O_NOFOLLOW` 新建文件，失败即报错；绝不通过可能为符号链接的路径 `open("w")` / `chmod`。
- 源树复制：顶层 `manifest/cmd/config/wizard/target` 先 `lstat`，拒绝根链接；递归复制使用 fd 相对 + `O_NOFOLLOW`（见 `filesystem.md` 4.3）；对符号链接采取“拒绝或仅保留指向源根内、目标存在且非敏感的链接”策略，至少不得保留绝对/越界/悬空链接；更稳妥是全部物化为普通文件。
- 不原地删除/写入旧工程：每次在全新 `0700` 暂存目录导出，完成后原子发布（`filesystem.md` F-02/F-07、4.4）。
- 评估 fnOS 是否允许包用户读取其他应用目录，尽量切换到非 root（第 4 节），从根上消除 root 写穿影响。

---

### SEC-06 输出目录默认/回退 `/tmp/fnos-fpk-export` 与权限过宽（High）

**证据**

- `server.py:643-651`：`Ctx.__init__` 取 `FPK_EXPORT_DIR`，默认 `"/tmp/fnos-fpk-export"`；`os.makedirs(self.outdir, exist_ok=True)` 抛 `OSError` 时仍回退到同一路径再 `makedirs`。未显式设权限/属主校验，按进程 umask 通常为 `0755`。
- `cmd/main:49` 正常启动时设置 `FPK_EXPORT_DIR="$TRIM_PKGVAR/export"`；但直接运行 `server.py`、环境变量缺失、或指定目录创建失败时都会落入固定 `/tmp` 路径。
- `export_app` 在该目录下 `rmtree`/`makedirs`/复制/写文件（`419-519`）；导出包由 `api_download` 直接读取（`709-723`），目录本身未做私有权限保护。

**影响**

- 本机任意用户可在服务启动前预建 `/tmp/fnos-fpk-export` 为：
  - 自己拥有的 `0777` 目录：可读取所有导出工程与 `.fpk`（应用源码/配置/可能密钥），可在构建前篡改工程、放入符号链接 `*.fpk` 等；
  - 指向任意目录的符号链接：`os.makedirs(exist_ok=True)` 沿链接视为已存在，随后 root 在目标目录内执行 `rmtree(outdir/name)`、写工程/图标等；结合 SEC-05 扩大为任意目录删除/写入。
- 即使生产路径为 `$TRIM_PKGVAR/export`，若目录权限宽于 `0700` 或父目录可被其他用户遍历，导出包内容同样对同机用户可见；`api_download` 无大小上限还会整包读入内存（见 SEC-08）。

**修复**

- 默认目录改为基于平台私有变量：`os.path.join(os.environ["TRIM_PKGVAR"], "export")`（开发自测显式传独立临时目录）；移除 `/tmp` 默认与回退，目录不可用即失败并写日志，不静默降级。
- 启动即 `os.umask(0o077)`；`os.makedirs(path, mode=0o700, exist_ok=True)` 后 `lstat` 校验：必须是目录、非符号链接、属主为 `os.geteuid()`、组/其他权限位为 0（或至少无写/读权限）；已有目录权限过宽则 `chmod 0700`（仅在属主正确时）或拒绝启动。
- 使用暂存目录 + 原子发布；导出包/工程文件默认 `0600`/目录 `0700`；提供清理/保留策略，避免旧包长期滞留。
- 若保持 root 运行，可考虑在启动时 `chown` 私有导出目录给包用户；若切换 `run-as: package`，`TRIM_PKGVAR` 应天然归包用户所有（真机验证）。

---

### SEC-07 root 长期服务、解释器劫持与 PID 信任（Medium）

**证据**

- `config/privilege:1-7` 指定 root；`cmd/main:47-51` 直接以 root 启动 Python 服务并长期监听。
- `cmd/main:13-20` `pick_python()` 顺序：`/var/apps/python312/target/bin/python3` → `/var/apps/python311/target/bin/python3` → `/usr/bin/python3` → `python3`（经 `command -v` / PATH）。优先执行**其他应用目录下**的解释器；若该应用包用户对自身 `target/bin` 有写权限（或安装树被篡改），即可以 root 执行任意代码。即使未切换 root，官方样例也使用该运行时，但那时进程为包用户，影响面小得多。
- `cmd/main:23-36` `check_process` 仅 `kill -0 "$1"`；`status_app` 读取 `$TRIM_PKGVAR/app.pid` 中任意数字，只要存在同 PID 进程即认为服务运行。PID 复用、陈旧文件或被篡改时可误判；`stop_app`（`56-68`）会对该 PID 发 TERM/KILL，可能杀死无关 root 进程；`rm -f "$TRIM_APPDEST/app.sock"`（第 67 行）不校验是否为本人 socket，可能删除普通文件/链接项（若路径可被替换）。
- `start_app` 无 `flock`/单实例锁；并发 start 可能各自通过 `status_app` 检查，后启动者 `serve` 第 886-887 行 `os.unlink` 前一个实例的 socket 后重新绑定，形成孤儿 root 进程。

**官方基线（见第 4 节）**

- fnOS 权限文档：默认 `run-as=package`；只有生命周期脚本确需特权准备时才用 root，并应在对外提供服务前用 `runuser -u "$TRIM_USERNAME" -- ...` 降到包用户。
- FAQ 明确：强烈不建议 root；配置 `run-as=root` 或 Web 服务/后台监听长期以 root 运行的应用“不能上架”。

**修复**

- 首选 `run-as: package`（若读取其他应用目录可行，见第 4 节）。若需 root 生命周期准备，在 `cmd/main` 中准备好目录/权限后 `runuser -u "$TRIM_USERNAME" -- ...` 启动服务；不要以 root 长期跑 HTTP 解析器。
- `pick_python` 固定受信绝对路径（优先 `/usr/bin/python3`），启动前 `lstat` 校验普通文件、属主 root、非组/其他可写；不要回退到 PATH 的裸 `python3`（root 模式下）；将解释器路径固定写入日志便于审计。
- 用 `flock` 锁文件保证单实例；PID 文件以 `0600` 写入，stop/status 前校验 `/proc/$pid/cmdline` 含 `$TRIM_APPDEST/server.py` 且进程 uid 符合预期；仅清理 `lstat` 确认的本人 socket；脚本开头 `set -u` 并全程引号包裹变量。

---

### SEC-08 并发竞态与资源耗尽（Medium）

**证据**

- `server.py:889-893`：`ThreadingMixIn` + `daemon_threads = True`，无并发上限；`H` 设置 `protocol_version = "HTTP/1.1"`（第 857 行），无 `timeout`，keep-alive 连接可长期占用线程；未覆盖 `request_queue_size`/连接数限制。
- 无锁共享状态：`ensure_fnpack()`（`538-557`，无锁且每次 `api_apps` 都调用）、`_FNPACK_CAPS`（`560-592`）、`CTX.logs`（`653-655` 追加/切片与序列化）、`export_app/build_fpk`（无每工程锁）。
- 并发首次 `ensure_fnpack`：两线程同时判断无工具并 `urlretrieve` 到同一 `/tmp/fnpack`；一个线程 `chmod`/执行时另一线程仍在 `open("wb")` 截断写入 → 可能执行半成品/损坏文件、`ETXTBSY`、竞态失败。
- 同工程并发：`export_app` 第 419-422 行 `rmtree` + 重建，两个导出互相删除；导出与 `build_fpk`（`600-618` 先删 `*.fpk` 再构建）并发时 fnpack 读取被删/半写工程；构建与 `api_download`（`713-721` `listdir→getmtime→open→read`）并发可读到截断包或 500。
- `api_download` 第 720-721 行 `fh.read()` 整包入内存，无大小上限；`api_scan` 全盘（`674-681`，budget 90s）可并发触发；`urlretrieve` 无超时；fnpack 构建超时最长 1800s（`618,626`）。
- 无请求速率限制/每操作配额；任何本机用户（当前 0666）或 CSRF 均可放大。

**影响**

- 完整性/可用性：正常并发也可能损坏导出/构建产物或执行损坏的 fnpack；攻击者可制造大量慢连接/大文件下载/并发全盘扫描/重复构建耗尽线程、内存、CPU、磁盘与 inode。

**修复**

- `ensure_fnpack` 用全局锁 + 原子发布（3.4）；每个应用名一把锁（`threading.Lock` 字典）串行化 export/build/download；全局构建并发信号量；日志读写加锁。
- 导出/构建采用不可变暂存目录 + 原子发布（`filesystem.md` 4.4）；下载先持有只读 fd、`fstat` 校验普通文件与大小上限后分块流式发送（64 KiB），不整包读入。
- 有界并发：线程池或 `BoundedSemaphore`（例如 8–16）；连接 `settimeout(30)`；限制请求头/请求体大小与 keep-alive 请求数；全盘扫描 single-flight，已有扫描运行时返回 409；对构建/导出做每用户/全局配额与速率限制。
- `find_fpk_files` 用 `time.monotonic()` 预算与有界堆（见 `filesystem.md` F-08/4.6）；子进程输出有界排空。

---

### SEC-09 信息暴露与版本标识不一致（Low）

**证据**

- `server.py:20`：`VERSION = "1.0.0"`；`manifest:2`：`version = 1.0.3`。`/api/meta`（`771-782`）返回 `1.0.0`（PoC 已见）。安全公告、升级判断、问题定位会误判版本。
- `api_meta` 返回 `appsRoot`、`outdir`、`fnpack` 绝对路径、能力详情；`api_diag` 返回原始/清洗后显示名、`i18nDirsFound` 绝对目录与文件名；`api_scan` 返回扫描到的 `.fpk` 绝对路径/大小/时间；`api_log` 返回带时间日志；`do_GET` 异常处理（`874-875`）把 `str(exc)` 原样回显（可能含路径、errno、命令输出片段）。
- 这些接口目前均无认证，任意本机用户可读；加认证后仍应遵循最小披露。

**修复**

- 版本单一来源：启动时从 `manifest` 读取或同步常量为 `1.0.3`，`/api/meta` 返回真实版本与构建标识；增加自检断言二者一致。
- 所有异常只返回通用消息 + 随机错误 ID（服务端日志记录堆栈与细节），不回显 `str(exc)`；日志不记录 token/完整 Header。
- `api_meta/api_diag/api_log` 归入管理员鉴权；`api_diag` 仅返回相对信息或按需脱敏；`api_scan` 限制扫描根、仅返回必要字段；错误响应统一 JSON。

---

### SEC-10 注入 token 后的 HTML/HTTP 加固（Low）

**证据**

- `server.py:754-768` `page_index`：`inject = '<script>window.__APP_BASE__ = %s;</script>' % json.dumps(gateway_prefix())`，直接 `text.replace("</head>", inject + ...)`。`json.dumps` 不转义 `</script>` 中的 `<`/`>`；当前 `gateway_prefix()` 来自静态 `app/ui/config`（安装时可信），风险有限，但加入 token 后此处成为敏感注入点，必须按 HTML 安全 JSON 处理。
- `server.py:878-884` 仅发送 `Content-Type`、`Content-Length` 与额外头，缺 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Referrer-Policy`、CSP/框架限制。带 token 的 HTML 若被浏览器/代理缓存，旧页面会持过期 token 或增加泄露面。
- `server.py:723`：`Content-Disposition: attachment; filename="%s" % fn`，`fn = os.path.basename(path)` 未清洗引号/CR/LF；若攻击者能在工程目录放入带特殊字符名的 `*.fpk`（需写权限或链接场景），可破坏响应头。
- 前端使用 `innerHTML` 拼接（`index.html:115, 148, 174, 191` 等），当前所有动态字段基本经 `esc()`；`esc` 未转义单引号，但属性均用双引号包裹。token 本身为 URL-safe 字符，直接放入 JS 字符串安全，仍建议统一安全序列化。

**修复**

- 安全 JSON 注入：`json.dumps(value).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")`，或 token 放入 `<meta name="fpk-token" content="...">` 并用 `html.escape(..., quote=True)`；页面不打印 token，不下发到 `/api/meta`。
- 页面/API 响应头：`Cache-Control: no-store`、`Pragma: no-cache`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Cross-Origin-Resource-Policy: same-origin`。
- CSP 建议：将内联脚本外置为受控静态文件或给现有两段 `<script>`（注入段与主逻辑）加随机 nonce；示例：`default-src 'none'; script-src 'nonce-<随机>'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'self'`。`frame-ancestors 'self'` 允许 fnOS 同源桌面 iframe 嵌入，部署后需真机确认网关不改写为跨源；若不兼容可仅保留其余指令。
- 下载头只使用校验后的 `name + ".fpk"` 或严格白名单文件名，禁止原始磁盘名直接进 Header；响应保持 `application/octet-stream` + `attachment`。

## 3. 修复参考实现

### 3.1 每进程 token + 管理员校验 + 方法白名单（`server.py`）

```python
import hmac, json, re, secrets

API_TICKET = secrets.token_urlsafe(32)         # 每进程 256-bit；重启即轮换
_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

def _safe_json_for_script(value):
    return (json.dumps(value, ensure_ascii=False)
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))

def page_index(_q, _h):
    text = read_text(UI_INDEX)
    if not text:
        return html_resp("<h1>ui/index.html 缺失</h1>", 500)
    inject = ('<script>window.__APP_BASE__ = %s; window.__FPK_TOKEN__ = %s;</script>'
              % (_safe_json_for_script(gateway_prefix()), _safe_json_for_script(API_TICKET)))
    if "</head>" in text:
        text = text.replace("</head>", inject + "\n</head>", 1)
    else:
        text = inject + text
    status, ctype, body = html_resp(text)
    return status, ctype, body, {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }

# path -> (允许的方法, 处理函数)
ROUTES = {
    "/": ("GET", page_index),
    "/api/meta": ("GET", api_meta),
    "/api/diag": ("GET", api_diag),
    "/api/apps": ("GET", api_apps),
    "/api/export": ("POST", api_export),     # 变更操作改为 POST
    "/api/build": ("POST", api_build),       # 变更操作改为 POST
    "/api/download": ("GET", api_download),  # GET 但必须带 token 头
    "/api/scan": ("POST", api_scan),         # 昂贵操作改为 POST
    "/api/log": ("GET", api_log),
}

def _deny(status, msg):
    return json_resp({"ok": False, "msg": msg}, status)

def handle(method, path, query, headers):
    route = ROUTES.get(path)
    if not route:
        return _deny(404, "not found")
    allowed, fn = route
    if method != allowed:
        return _deny(405, "method not allowed")
    if path != "/":
        # headers 必须已统一为小写键
        supplied = headers.get("x-fpk-token", "")
        if (not isinstance(supplied, str)
                or not hmac.compare_digest(supplied.encode("utf-8", "replace"), API_TICKET.encode("ascii"))):
            return _deny(401, "unauthorized")
        # 仅当连接对端是可信网关/root 时才应信任 X-Trim-Isadmin；
        # socket 默认 0600 且属主为服务用户时，本机非 root 用户无法直连。
        if headers.get("x-trim-isadmin", "").strip().lower() != "true":
            return _deny(403, "admin required")
    return fn(query, headers)
```

HTTP Handler 侧（替换原 `do_GET`，新增 `do_POST` 与统一分发）：

```python
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30  # 连接/读超时，缓解 slowloris 与空闲 keep-alive 占线程

    def log_message(self, *_a):
        pass

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        for pfx in ("/app/%s" % APPNAME,):
            if path == pfx:
                path = "/"
            elif path.startswith(pfx + "/"):
                path = path[len(pfx):]
        q = urllib.parse.parse_qs(parsed.query)
        hdr = dict((k.lower(), v) for k, v in self.headers.items())
        try:
            if method == "POST":
                try:
                    length = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    length = -1
                if length < 0 or length > 8192:
                    out = _deny(413, "payload too large")
                else:
                    if length:
                        self.rfile.read(length)   # 当前接口不需要 body，读取后丢弃
                    out = handle(method, path, q, hdr)
            else:
                out = handle(method, path, q, hdr)
        except Exception:
            # 细节只写服务端日志，不回显给客户端
            CTX.log("internal error on %s %s" % (method, path))
            out = json_resp({"ok": False, "msg": "internal error"}, 500)
        status, ctype, body = out[0], out[1], out[2]
        extra = out[3] if len(out) > 3 else {}
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
```

说明：
- 不实现 `do_OPTIONS`/不发送任何 CORS 响应头。自定义头 `X-FPK-Token`（连字符命名，避免 nginx 默认丢弃含下划线头）使跨源 `fetch` 必须先预检，而预检失败 → 跨源页面无法携带 token；顶层导航/表单/图片无法设置自定义头，GET 变更也已改为 POST，CSRF 路径被阻断。
- `selftest` 中直接调用 `handle` 的用例需同步更新：读取接口传 `{"x-fpk-token": API_TICKET, "x-trim-isadmin": "true"}`，变更接口用 `"POST"`；并新增无 token=401、非管理员=403、GET 调 export=405 的断言。
- 若未来改为多进程/多 worker，token 必须通过仅服务用户可读的私有文件或父进程继承共享，不能各自生成不同 token；当前单进程模型天然适用。

### 3.2 前端改造（`app/ui/index.html`）

```javascript
var TOKEN = (typeof window.__FPK_TOKEN__ === "string") ? window.__FPK_TOKEN__ : "";

function apiFetch(path, opts) {
  opts = opts || {};
  var headers = Object.assign(
    { "Accept": "application/json", "X-FPK-Token": TOKEN },
    opts.headers || {}
  );
  return fetch(api(path), Object.assign({ credentials: "same-origin" }, opts, { headers: headers }));
}

function parseJsonResponse(r) {
  return r.text().then(function (t) {
    var d;
    try { d = JSON.parse(t); } catch (e) { return { ok: false, msg: "响应格式错误（HTTP " + r.status + "）" }; }
    if (!r.ok) { d = d || {}; d.ok = false; d.msg = d.msg || ("HTTP " + r.status); }
    return d;
  });
}

function jget(path) { return apiFetch(path, { method: "GET" }).then(parseJsonResponse); }
function jpost(path) { return apiFetch(path, { method: "POST" }).then(parseJsonResponse); }
```

- `doExport` 改 `jpost("/api/export?name=" + encodeURIComponent(name))`；`doBuild` 改 `jpost("/api/build?...")`；`scanFpk` 改 `jpost("/api/scan" + (full ? "?full=1" : ""))`。
- 下载不再使用 `<a href>`，改为带 token 的 fetch + Blob：

```javascript
function downloadFpk(name) {
  return apiFetch("/api/download?name=" + encodeURIComponent(name), { method: "GET" })
    .then(function (r) {
      if (!r.ok) { throw new Error("下载失败（HTTP " + r.status + "）"); }
      return r.blob();
    })
    .then(function (blob) {
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = name + ".fpk";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    })
    .catch(function (e) {
      $("result").insertAdjacentHTML("beforeend", '<div class="err">' + esc(String(e.message || e)) + "</div>");
    });
}
```

- 点击处理增加 `act-download` 分支，按钮用 `<button type="button" class="act-download" data-name="...">下载 .fpk</button>`；移除旧的 `<a href=...>` 包装。
- 收到 401 时提示“会话令牌已失效，请刷新页面”；因页面带 `no-store`，刷新即可拿到新进程 token。

### 3.3 Socket 默认 `0600`、私有目录、可选网关组/peer-cred

```python
import grp, socket, stat, struct, threading

SOCKET_MODE = int(os.environ.get("FPK_SOCKET_MODE", "0600"), 8)   # 默认 0600
SOCKET_GROUP = os.environ.get("FPK_SOCKET_GROUP", "")              # 可选：仅 0660/0666 兼容模式需要
ALLOWED_PEER_UIDS = {
    int(x) for x in os.environ.get("FPK_ALLOWED_PEER_UIDS", "").split(",") if x.strip().isdigit()
}

def _remove_stale_socket(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise RuntimeError("refusing to remove non-socket path: %s" % path)
    if st.st_uid != os.geteuid():
        raise RuntimeError("refusing to remove socket owned by another uid")
    os.unlink(path)

def make_server(sock_path):
    # 目录必须是真实目录（非链接）、属主为当前 euid 或 root；
    # 其他用户不可写；组写仅允许服务用户所属的组（如 root:package 0775）。
    d = os.path.dirname(os.path.abspath(sock_path))
    dst = os.lstat(d)
    my_gids = {os.getegid()} | set(os.getgroups())
    group_write_ok = (dst.st_gid in my_gids)
    if (not stat.S_ISDIR(dst.st_mode) or dst.st_uid not in (0, os.geteuid())
            or (dst.st_mode & 0o002) or ((dst.st_mode & 0o020) and not group_write_ok)):
        raise RuntimeError("socket directory must be a private real directory")
    _remove_stale_socket(sock_path)

    old_umask = os.umask(0o177)          # bind() 创建时即为 0600，避免 chmod 前的宽权限窗口
    try:
        srv = S(sock_path, H)            # S = ThreadingUnixStreamServer 子类
    finally:
        os.umask(old_umask)

    st = os.lstat(sock_path)
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.geteuid():
        srv.server_close()
        raise RuntimeError("unexpected socket object after bind")
    if SOCKET_GROUP:
        gid = int(SOCKET_GROUP) if SOCKET_GROUP.isdigit() else grp.getgrnam(SOCKET_GROUP).gr_gid
        os.chown(sock_path, -1, gid)     # 仅对已验证的 socket 路径操作；目录私有，无替换竞态
    os.chmod(sock_path, SOCKET_MODE)
    return srv
```

- 默认 `FPK_SOCKET_MODE=0600`：只有服务 euid（root 或包用户）与 root 可连接。不要恢复原代码“先 `bind` 再 `chmod 0666`”的窗口；用 `umask(0o177)` 保证创建即 `0600`。
- 若真机验证发现 fnOS 网关 worker 不是 root，且必须放宽：优先 `FPK_SOCKET_MODE=0660` + `FPK_SOCKET_GROUP=<网关组>`（root 运行时可 `chgrp`；包用户运行时可通过 `join-groups` 或 ACL `setfacl -m u:<网关用户>:rw`，需文件系统支持）。**避免无条件回退 `0666`。**
- 若只能使用 `0666` 兼容：在 accept 后、解析 HTTP 前用 Linux `SO_PEERCRED` 校验对端 uid，仅允许 root/服务自身/显式配置的网关 uid；否则直接关闭连接。参考：

```python
def peer_cred(conn):
    # Linux: struct ucred { pid_t pid; uid_t uid; gid_t gid; }
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    return pid, uid, gid

def peer_allowed(conn):
    if not hasattr(socket, "SO_PEERCRED"):
        return False
    pid, uid, gid = peer_cred(conn)
    return uid in ({0, os.geteuid()} | ALLOWED_PEER_UIDS)
```

  在 `UnixStreamServer.get_request` / `finish_request` 或 handler `setup()` 中调用；不满足即 `self.connection.close()` 并不进入 `handle_one_request`。注意：若放宽到 `0666` 却无 peer-cred 白名单，本机用户仍可 `GET /` 读 token，token 不构成边界。
- 旧 socket 清理仅删除 `lstat` 为 socket 且属主为本人/服务 euid 的项；普通文件、目录、符号链接一律报错拒绝启动，不删除。

### 3.4 固定 SHA-256 的 fnpack 安全引导（`server.py`）

```python
import hashlib, hmac, os, ssl, stat, subprocess, tempfile, threading, urllib.request

FNPACK_VERSION = "1.3.4"
FNPACK_PINS = {
    "x86_64": ("https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64",
               "f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269"),
    "aarch64": ("https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-arm",
                "443a8020576e415f753f1e9ef672ab168b00c9de8530f50d25fd8707797190ce"),
}
FNPACK_MAX_BYTES = 32 * 1024 * 1024
_FNPACK_LOCK = threading.Lock()
_FNPACK_TOOL = None

def arch():
    m = os.uname().machine
    if m in ("x86_64", "amd64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "aarch64"
    raise RuntimeError("unsupported architecture: %s" % m)   # 不再默认落到 x86_64

def _private_tool_dir():
    base = os.environ.get("TRIM_PKGVAR")
    if not base:
        raise RuntimeError("TRIM_PKGVAR is required; refusing shared /tmp")
    d = os.path.join(base, "tools", "fnpack-" + FNPACK_VERSION)
    os.makedirs(d, mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o077):
        raise RuntimeError("unsafe fnpack tool directory: %s" % d)
    return d

def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def ensure_fnpack():
    """仅由显式构建/安装操作调用；只读 GET 接口不得调用。返回 (path, info)。"""
    global _FNPACK_TOOL
    with _FNPACK_LOCK:
        if _FNPACK_TOOL:
            return _FNPACK_TOOL, "fnpack " + FNPACK_VERSION + " (pinned)"
        url, pin = FNPACK_PINS[arch()]
        d = _private_tool_dir()
        final = os.path.join(d, "fnpack")

        try:
            st = os.lstat(final)
        except FileNotFoundError:
            st = None
        if st is not None:
            if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()) or (st.st_mode & 0o022):
                raise RuntimeError("unsafe cached fnpack object")
            if hmac.compare_digest(_sha256_file(final), pin):
                _FNPACK_TOOL = final
                return final, "fnpack " + FNPACK_VERSION + " (cached, pinned)"
            os.unlink(final)          # 私有目录内哈希不符：删除后重新获取，绝不执行

        fd, tmp = tempfile.mkstemp(prefix=".fnpack-", suffix=".part", dir=d)
        try:
            h = hashlib.sha256()
            total = 0
            ctx = ssl.create_default_context()
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),                 # 不继承代理环境变量
                urllib.request.HTTPSHandler(context=ctx),
            )
            req = urllib.request.Request(url, headers={"User-Agent": "fnosfpkexport/" + VERSION})
            with os.fdopen(fd, "wb") as out:
                with opener.open(req, timeout=30) as resp:
                    if resp.status != 200 or not resp.geturl().startswith("https://static2.fnnas.com/"):
                        raise RuntimeError("unexpected fnpack download response")
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > FNPACK_MAX_BYTES:
                            raise RuntimeError("fnpack download too large")
                        h.update(chunk)
                        out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
                if not hmac.compare_digest(h.hexdigest(), pin):
                    raise RuntimeError("fnpack sha256 mismatch")
                os.fchmod(out.fileno(), 0o500)
            os.replace(tmp, final)       # 同目录原子发布；tmp 已是校验通过的完整文件
            _FNPACK_TOOL = final
            return final, "fnpack " + FNPACK_VERSION + " (downloaded, pinned)"
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
```

说明：`tempfile.mkstemp` 以 `O_CREAT|O_EXCL` 创建全新 `0600` 文件，不跟随预置链接；所有写入先进入临时文件，哈希不匹配绝不 `replace`/`chmod`/执行。若 `os.fdopen` 内部异常，文件对象关闭 fd，`except` 清理临时路径即可（如担心 fd 未接管，可显式 `os.close(fd)` 后置标记）。哈希校验使用 `hmac.compare_digest`。生产环境还需确保 `$TRIM_PKGVAR` 及其 `tools` 父目录是服务属主、非组/其他可写的真实目录（不可是符号链接）；`os.makedirs` 之前应先逐级 `lstat`/`open(O_DIRECTORY|O_NOFOLLOW)` 校验，或使用 `dir_fd` 创建（第 4 节）。

子进程统一封装（替换字符串 `sh`）：

```python
def run_tool(argv, timeout=600, cwd=None):
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    p = subprocess.run(argv, shell=False, cwd=cwd, env=env,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=timeout, close_fds=True)
    return p.returncode, p.stdout.decode("utf-8", "replace")

# 用法示例：
# rc, out = run_tool([tool, "--help"], timeout=10)
# rc, out = run_tool([tool, "--version"], timeout=10)
# cmd = [tool, "build"] + (["--nosign"] if (not sign and caps["nosign"]) else []) + ["-d", proj]
# rc, out = run_tool(cmd, timeout=1800, cwd=proj)
```

- 能力探测不要对未验证工具执行；只在已通过哈希校验后调用。原注释提到某些老版本 `build --help` 可能直接开始打包（`server.py:573-575`），建议能力探测仅用全局 `--help`/`--version`，或把结果缓存为工具哈希的函数。
- 固定哈希升级流程：只修改 `FNPACK_VERSION/FNPACK_PINS` 两处，并重新核对两个架构的真实哈希；禁止运行时“下载到什么就用什么”。

### 3.5 名称校验、输出目录校验摘要

```python
def validate_name(raw):
    name = (raw or "").strip()
    if not _NAME_RE.match(name) or name in (".", ".."):
        raise ValueError("invalid appname")
    return name

def prepare_outdir():
    os.umask(0o077)
    path = os.environ.get("FPK_EXPORT_DIR")
    if not path:
        base = os.environ.get("TRIM_PKGVAR")
        if not base:
            raise RuntimeError("FPK_EXPORT_DIR or TRIM_PKGVAR is required")
        path = os.path.join(base, "export")
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise RuntimeError("export dir must be a real directory owned by service user")
    if st.st_mode & 0o077:
        raise RuntimeError("export dir permissions too broad; expected 0700")
    return path
```

- `CTX` 初始化调用 `prepare_outdir()`，失败直接记录到 stderr 并退出，不再回退 `/tmp`；自测在导入前设置独立临时 `FPK_EXPORT_DIR`（`0700`）。
- 四个 API 与内部 `export_app/build_fpk` 统一调用 `validate_name`；路径操作遵循 `filesystem.md` 4.1–4.4 的 fd 相对/O_NOFOLLOW/原子发布方案。

## 4. fnOS 网关、Socket 权限与 `run-as` 兼容性研究

### 4.1 官方文档事实（2026-12-19 抓取）

- **统一网关**（[gateway-registration](https://developer.fnnas.com/docs/core-concepts/gateway-registration/)）：
  - 应用在 `app/ui/config` 声明 `gatewayPrefix` 与 `gatewaySocket`（只填文件名如 `app.sock`，位于已安装应用 `target` 目录，可用 `$TRIM_APPDEST` 定位）。
  - 请求流程：飞牛 fnOS 校验用户会话 → 转发到 `/var/apps/myapp/target/app.sock` → 应用读取网关转发 Header：`X-Trim-Userid`（UID）、`X-Trim-Isadmin`（`true`/`false`）、`X-Trim-Username`。
  - 文档明确：“网关校验登录状态，不负责业务权限”；“管理接口需要管理员身份”；“高风险操作需要明确的权限检查”；应用仍需业务鉴权。若应用保留独立端口也需单独保护，避免绕过网关（本项目 socket 的 `0666` 正是同类绕过）。
  - 文档未规定网关 worker 的运行 uid/gid，也未规定应用 socket 必须 `0600`/`0660`/`0666`。
- **应用入口**（[app-entry](https://developer.fnnas.com/docs/core-concepts/app-entry/)）：
  - `allUsers` 控制入口是否对所有用户可见；`control.accessPerm=editable/readonly/hidden` 是“应用设置中的入口设置行为”。
  - “限制仅管理员可见”的推荐组合正是本项目所用：`allUsers=false` + `control.accessPerm=readonly` —— 普通用户看不到入口，管理员可查看但不能在设置中改可见性。它是**入口可见性/设置权限**，不是后端 API 鉴权。
- **应用权限**（[privilege](https://developer.fnnas.com/docs/core-concepts/privilege/)）：
  - 大多数应用应使用专用包用户：`"run-as": "package"` + `username/groupname`；默认与系统权限隔离。
  - 普通应用不建议 root；“只有生命周期脚本确实需要执行特权准备任务时才使用 Root 模式”；长期运行并对外提供访问的进程应尽可能以非 root 运行；Root 生命周期脚本可用 `runuser -u "$TRIM_USERNAME" -- ...` 将服务切到包用户。可选 `join-groups` 加入必要系统组（如 `video`/`render`）。
  - 将文件路径、请求参数、用户 ID 都视为不可信输入。
- **FAQ**（[faq](https://developer.fnnas.com/docs/faq/)）：
  - “可以用 root 权限跑应用吗？”回答：强烈不建议；配置 `run-as=root` 或 Web 服务、后台监听进程长期以 root 运行的应用**不能上架**；安装准备确需特权时，应把特权操作限制在必要范围并在对外提供服务前降到包用户运行。
  - 网关建议应用增加鉴权，避免免鉴权的文件/管理接口；网关只负责校验登录，应用仍需检查业务权限（管理功能仅管理员）。
- **官方 Native 快速开始样例**（[create-application](https://developer.fnnas.com/docs/quick-started/create-application/)）：
  - 样例 `config/privilege` 使用 `"run-as": "package"`；`cmd/main` 通过 `PATH=/var/apps/python312/target/bin:$PATH` 使用打包 Python 运行时；`server.py` 中却有 `os.chmod(SOCKET_PATH, 0o666)`（注释：服务监听 `app.sock`，只从应用自己的 `www` 目录提供文件）。
  - 这说明官方样例为了让网关连上 socket 使用了最宽权限；**推测**网关 worker 可能并非以应用包用户身份连接（否则同 uid 的 `0600` 足够；若网关为 root，即使 socket 属主为包用户，root 也可凭 `CAP_DAC_OVERRIDE` 连接 `0600`）。但文档没有说明网关 worker 是否 root/专用用户，不能把推测当事实。

### 4.2 兼容性矩阵与建议

| 应用运行身份 | 网关 worker 身份 | 推荐 socket 方案 | 说明 |
| --- | --- | --- | --- |
| root（当前） | root | 默认 **0600**，root 属主 | 最安全；本地非 root 用户不可连；token+管理员 Header 仍必须保留 |
| root（当前） | 非 root 专用用户（uid G） | **0660** + 专用网关组/ACL（`chgrp G; chmod 0660` 或 `setfacl -m u:G:rw`）；或保留 `0666` + `SO_PEERCRED` 白名单仅放行 G | root 运行时可 chgrp；组内其他进程/被攻陷的 G 服务仍可连接，token 作第二层；需真机确认 ACL 支持 |
| package（目标） | root | 默认 **0600**，包用户属主 | root 可连接；官方样例的 `0666` 对此场景并非必需，需真机验证网关实际行为 |
| package（目标） | 非 root 专用用户 G | 优先 `0660` + `join-groups`/ACL 加入 G；若包用户无权 chgrp/ACL 不可用，则仅作为兼容模式用 `0666` + `SO_PEERCRED` 白名单 + token | 官方样例最可能对应此场景；不要仅凭 0666 暴露而不做对端校验 |

**落地建议**

- 代码默认 `FPK_SOCKET_MODE=0600`；提供显式环境变量覆盖（`FPK_SOCKET_MODE`、`FPK_SOCKET_GROUP`、`FPK_ALLOWED_PEER_UIDS`）而不是代码内静默放宽。启动日志打印最终 mode/owner/group 与目录，便于诊断。
- 发布说明/部署检查清单写明：升级后若通过网关访问返回 403/502/连接拒绝，检查 `$TRIM_PKGVAR/app.log` 与网关日志中的 `EACCES`；按上表选择最小必要放宽，并保留 token + 管理员校验。
- 若采用 `0660/0666`，必须同时启用 peer-cred 校验或确保 socket 所在目录不可被非特权用户替换；`0600` 默认下无需 peer-cred 即可阻断本机普通用户。

### 4.3 `run-as: package` 可行性与取舍

**支持 package 的理由**

- 官方明确要求长期 Web 服务不要 root；切换后即使存在路径/符号链接缺陷，影响面从 root 降为包用户（无法改系统配置、读其他受限应用数据）。
- 本应用业务上主要需要：读 `/var/apps/*` 安装文件、写自身 `$TRIM_PKGVAR/export` 与工具缓存、在自身 `target` 创建 `app.sock`、执行自身目录下 fnpack、访问网络下载官方工具。无需设备、系统服务管理或特权端口，原则上都可作为包用户完成。

**真机必须验证的阻塞点**

1. 包用户 `fnosfpkexport` 是否能读取所有目标应用 `/var/apps/<app>/manifest、config、target`？部分第三方/系统应用目录可能 `0700` 归各自包用户或 root，若不可读，“导出任意已安装应用”核心功能在 package 模式下失效。
2. `$TRIM_PKGVAR` 在 package 模式下是否归包用户可写（日志/pid/export/tools）；`$TRIM_APPDEST`（安装 target 目录）是否允许包用户创建/删除 `app.sock`（官方样例表明应当可以，仍需确认实际 fnOS 版本与文件系统）。
3. 运行时 Python：官方样例用其他应用目录的 `python312`，package 模式下可接受；若要求绝对不受其他应用影响，可改用系统 `/usr/bin/python3`（需确认 fnOS 自带版本满足 Python 3.8+）。
4. 包用户是否能访问官方下载域名（HTTPS 出站/代理）；离线环境需管理员预置已校验工具到包用户可读的私有目录。

**若 package 不可行**

- 选项 A（推荐架构）：拆分权限。长期 Web 服务以包用户运行；仅“读取受保护应用目录并复制到包用户可读暂存区/构建”的窄特权 helper 以 root 运行，通过受限 IPC（固定操作、严格参数校验、无网络监听、每次任务最小化）工作；避免整个 HTTP 解析/文件下载/路径拼接都在 root 下。
- 选项 B（保持现状但硬化）：保留 `run-as: root` 仅用于本地第三方/自用构建，明确接受不能上架；必须完成 SEC-01~SEC-06 全部修复、token/管理员校验/方法限制、socket 0600/peer-cred、fnpack 固定哈希与私有目录、所有 fd/O_NOFOLLOW/原子发布。即便如此，仍不符合官方上架安全基线。
- 若采用“root 生命周期准备后 `runuser` 降权”，注意降权后的包用户同样面临读取权限问题；root 准备阶段只做 mkdir/chown/chgrp 等必要动作，不处理用户请求。

### 4.4 真机验证命令（在 fnOS 测试机执行）

```bash
# 1) 查看网关 worker 实际用户/组（不同 fnOS 版本进程名可能不同）
ps -eo pid,user,group,args | grep -Ei 'nginx|trim|gateway' | grep -v grep

# 2) 查看 socket 属主/模式与监听进程
stat -c '%U %G %a %F %n' "$TRIM_APPDEST" "$TRIM_APPDEST/app.sock"
ss -xlp | grep -E 'app\\.sock|fnosfpkexport' || true

# 3) 默认 0600 启动后，通过 NAS 页面/curl 经网关访问，观察应用日志与网关日志
tail -n 50 "$TRIM_PKGVAR/app.log"
# 若失败且为 EACCES，按 4.2 选 0660+组/ACL 或 peer-cred 白名单；不要直接回退 0666 裸奔

# 4) 验证 package 用户可读性（切换前用 runuser 模拟）
runuser -u fnosfpkexport -- sh -c 'ls -l /var/apps/*/target >/dev/null && echo readable || echo denied'
runuser -u fnosfpkexport -- sh -c 'test -w "$TRIM_PKGVAR" && echo pkgvar-writable; test -w "$TRIM_APPDEST" && echo appdest-writable'
```

（上述命令中的环境变量在生命周期/已登录 shell 上下文按实际值替换；测试机为 fnOS 1.1.3100+，与本项目 `os_min_version` 对齐。）

### 4.5 网关安全假设的验证项

- **Header 覆盖**：确认网关对客户端伪造的 `X-Trim-Isadmin: true` 是覆盖而非透传/追加。可临时在测试实例记录收到的 Header（不记录 token），以普通用户经网关发送伪造头验证最终值；若网关不覆盖，需在网关侧修复，应用不能仅凭该 Header 信任管理员。
- **自定义头转发**：确认 `X-FPK-Token` 经网关转发到应用（nginx 默认转发自定义头；名称避免下划线）。页面加载后点任一操作，若 401 说明网关丢弃该头，需要调整网关配置或换用网关确认会转发的头名（仍保持自定义头语义）。
- **缓存**：确认网关不缓存 HTML/API；应用已发 `Cache-Control: no-store`，必要时网关层也对 `/app/fnosfpkexport` 禁用缓存。
- **iframe/CSP**：若启用 CSP `frame-ancestors 'self'`，确认桌面 iframe 与网关同源；若 fnOS App WebView 有特殊来源，按实测调整指令，保留 `script-src` 限制。

## 5. 实施优先级与验收测试

### P0（立即阻断 Critical/High 攻击链）

1. **fnpack**：删除 `/tmp/fnpack` 与无校验下载逻辑；落地 3.4 固定哈希 + 私有目录 + 原子发布 + 参数列表；`/api/apps`、`/api/meta` 不再自动下载/执行；`arch()` 显式支持 `x86_64`/`aarch64`。
2. **API 边界**：落地 3.1 token + `X-Trim-Isadmin` + 方法白名单；前端 3.2 同步改 POST/带 token/Blob 下载；所有响应加 `no-store`。
3. **Socket**：落地 3.3 默认 `0600`、私有目录校验、只清理本人 socket；根据真机网关身份配置 `0660+组` 或 peer-cred 白名单。
4. **路径与符号链接**：统一 `validate_name`；修 `desktop_uidir` 与悬空链接写穿；输出目录去掉 `/tmp` 回退；按 `filesystem.md` 改用暂存目录 + fd/O_NOFOLLOW/O_EXCL。
5. **权限模型决策**：真机验证 `run-as: package` 读取能力；可行则切换并同步调整 `cmd/main`/目录属主；不可行则记录风险并采用窄特权 helper 或仅本地硬化 root 方案。

### P1（纵深与健壮性）

6. 每应用锁、全局 fnpack 锁、原子发布、流式下载、连接超时/有界线程、扫描 single-flight。
7. 错误脱敏、版本同步（`VERSION` 与 `manifest`）、CSP/安全响应头、`Content-Disposition` 文件名白名单。
8. `cmd/main` 固定受信 Python、flock 单实例、PID 校验、降权启动；清理脚本中不必要的 root 能力。

### 建议验收用例（安全回归）

- **认证/授权**：无 `X-FPK-Token` 调任意 `/api/*` → 401；错误 token → 401；正确 token 但无/`false` 管理员 Header → 403；正确 token+管理员 → 200；GET `/api/export|build|scan` → 405；POST 正常；OPTIONS/其他方法不返回 CORS 许可。
- **Token 注入**：`GET /` 含 `window.__FPK_TOKEN__`；`/api/meta`、错误响应、日志均不含 token；HTML/API 响应含 `Cache-Control: no-store`；重启后旧 token 失效。
- **Socket**：默认启动后 `stat` 模式为 `0600`；预置普通文件/符号链接在 socket 路径时启动拒绝且不删除该文件；网关真机模式按 4.2 通过。
- **fnpack**：在服务用户可写的临时私有目录预置伪造缓存，哈希不符时拒绝/删除且不执行；PATH 中放恶意 `fnpack` 不被使用；`/tmp/fnpack` 预置可执行文件不再被执行；模拟下载中断/超限/错误哈希不留可执行最终文件；并发首次请求只下载一次；路径含空格正常（参数列表）；amd64/arm64 固定哈希各测一次。
- **路径**：`name` 为 `.`、`..`、`../x`、`a/b`、`a\\b`、含 NUL、以 `-` 开头、超长 → 全部 400；合法应用名正常；源应用目录为符号链接被拒。
- **符号链接/uidir**：`desktop_uidir` 为绝对路径/`..`/空段 → 拒绝；悬空 `config/privilege`、`cmd/*` 链接不产生工程外文件；`outdir/name` 为符号链接拒绝；导出树不含绝对/越界/悬空链接。
- **输出目录**：`FPK_EXPORT_DIR` 未设且无 `TRIM_PKGVAR` → 失败不写 `/tmp`；预置 `/tmp/fnos-fpk-export` 不被使用；目录模式为 `0700`、文件 `0600`。
- **并发/资源**：同工程并发 export/build/download 不互删、不返回截断包；大文件下载内存平稳；慢连接/超量请求被超时/限流；全盘扫描并发第二次被拒或合并。
- **版本**：`/api/meta.version` 与 `manifest` 一致（`1.0.3` 或后续统一升级值）。

## 6. 残余风险与未验证项

- **网关 worker 身份未公开**：官方文档未给出其 uid/gid 与 socket 所需模式；官方样例用 `0666` 是强提示但非规范。默认 `0600` 可能在某些 fnOS 版本/配置下导致网关 EACCES，必须按 4.4 真机验证并用最小放宽/peer-cred 解决；不要把“可访问性回退 0666”写成静默逻辑。
- **fnpack 对符号链接的行为未在 fnOS 上实测**：本审计环境为 macOS，无法执行 Linux 静态 ELF 的 fnpack 做打包/解包验证；因此导出树中的绝对/越界链接按不可信处理并建议拒绝。固定哈希只保证二进制字节完整，不证明 fnpack 本身无漏洞；仍应最小权限运行、限制输入工程。
- **哈希 pin 的适用范围**：两个 SHA-256 已对工作区缓存二进制核对一致，对应 `fnpack 1.3.4` 的官方 amd64/arm 文件；上游若替换同版本文件将导致校验失败（应视为安全事件并人工核对后升级版本/pin）。缓存二进制未在 fnOS 上重新下载比对，建议首次真机部署记录实际下载结果哈希。
- **Token 的边界**：token 解决跨源/CSRF 与“非授权页面直接调用”，不解决本机同 uid 进程、root、被攻陷的网关或 XSS；必须与 socket 权限、管理员 Header、CSP 配套。若网关不覆盖客户端传入的 `X-Trim-*`，管理员校验会被绕过，需先验证。
- **package 模式读取范围**：未在真机验证包用户对 `/var/apps/*` 与 `$TRIM_PKGVAR`/`$TRIM_APPDEST` 的权限；切换前按 4.3 检查，否则核心功能可能回归。
- **PoC 环境**：隔离测试在 macOS Python 3.9.6 上导入原始模块完成；socket 模式、路径穿越、符号链接写穿、fnpack 预置执行/链接覆写均已实际观察。Linux 下 `SO_PEERCRED`、`runuser`、fnOS 网关、包用户权限与 fnpack 实际打包行为未在真机执行。
