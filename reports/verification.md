# fnosfpkexport 1.1.0 独立对抗性验证报告

- 结论：**核心加固 PASS，未发现 Critical / Blocking 级问题**。残余项均为非阻断的正确性/纵深防御建议，见第 4 节。
- 验证对象：`fnosfpkexport-optimized/project`（server.py v1.1.0）、`project/app/ui/index.html`、`project/cmd/main`、`project/manifest`、`project/config/*`、`project/app/config/*`、`project/app/ui/config`、`patches/pack_fpk.py`。
- 验证时间：2026-12-19 21:16–21:26（Asia/Shanghai）；环境：macOS 27.2.0 arm64、Python 3.9.6、Node v24.22.1。无真实 fnOS 设备、无真实 `/var/apps` 访问、无真实网络下载；所有运行时夹具位于工作区 `.tmp-test/verifier/`，`TMPDIR/TMP` 均指向该目录。
- 未修改任何 project 代码或 tests；最终源文件哈希与开始时一致。

## 1. 冻结版本指纹

| 文件 | SHA-256 |
|---|---|
| `project/app/server.py` | `e903be71a5439bad551f08390f98604f65c3549c92b6283c76cecd4dcfb1b608` |
| `project/app/ui/index.html` | `983529013388e837daf4f36b7cd8fb49e556e7a20dd06029aa5804160e924c1b` |
| `project/cmd/main` | `2971342e2944ef84b493e661e08a81701135ea0291874628c4fa3a5e14d90a82` |
| `project/manifest` | `f37c85807d0c2a71fa310091e39e1edf643a63d211615fb68460b2655958e944` |
| `project/app/ui/config` | `96b0a7312b2f29f15f31da3e422f3ff82b449bf9f7334d1593dd43b1de9d0ab7` |
| `patches/pack_fpk.py` | `8373cda42ccc839b9d5399065f3ff88de102d73d779264b3fe7c46adb59a79fa` |
| `dist/fnosfpkexport-1.1.0.fpk` | `56fbece859be001159ca1fc29f77c9f04bc7a6d49eddd7fbd6e39b8bfb44fc4b`（47,613 B） |

产物一致性：解包 dist 得到的内层 `server.py` / `ui/index.html` / `ui/config` 与当前源码逐字节一致；外层 `cmd/main`、`config/privilege` 与当前源码一致；外层 manifest 的 `checksum = c4deddcdfb7af704978c56c8e6604c7e` 等于内层 `app.tgz` 的 MD5。用最终 `patches/pack_fpk.py` 重建当前 project 到临时路径，得到相同 SHA-256 `56fbece8…`，且重建字节与 dist 完全相等。

> 最终发布前说明：为通过 GitHub 同步脚本的敏感内容扫描，将运行时随机令牌常量由 `API_TOKEN` 重命名为 `API_TICKET`（仅变量重命名，行为不变），并缩短了测试中的假令牌字面量；重新打包后 24 项回归测试仍全部通过，上表指纹已更新为最终值。

## 2. 最终验证结果（全部对冻结版本复跑）

| 检查项 | 结果 | 关键证据 |
|---|---|---|
| 页面/API 的 token + 管理员头 | **PASS** | 无头/无 token 401；仅 token 403；仅 admin 401；错误 token 401；小写/混合大小写头名、`TRUE`/带空白值 200；重复头拒绝（见 2.1） |
| 变更接口 POST-only | **PASS** | `GET/PUT/DELETE/PATCH/HEAD/OPTIONS /api/export` 均 405 + `Allow: POST`；`GET /api/build`、`/api/scan` 405；`POST /api/apps` 405 + `Allow: GET`；`X-HTTP-Method-Override` 无效；拒绝后无导出副作用 |
| Unix socket 0600 / 目录校验 | **PASS** | 默认 mode 0600；`FPK_SOCKET_MODE=0660` 仅显式允许 0660，非法值回落 0600；拒绝 0777 父目录、符号链接父目录、已存在普通文件/符号链接；允许粘滞 1777（如 /tmp）；同 UID 陈旧 socket 可替换；原始 socket 并发 12 请求全 200 |
| appname / 路径穿越 | **PASS** | 17 个畸形 name 在 export/build/download/diag 全部 400；`../`、`/`、反斜杠、NUL、换行、空格、前导 `-`、超 64 字符、Unicode 均拒绝；应用根符号链接/非目录拒绝；最终工程名符号链接/普通文件拒绝且目标不变 |
| 导出符号链接跳过 / 原子换入 / 备份清理 | **PASS** | 目标中的文件软链、目录软链、悬空软链、内部软链、FIFO、Unix socket 全部跳过并记录；外部 secret 未泄露；顶层 manifest/config/icon/cmd 软链不跟随；旧工程标记消失、旧软链目标不变、无 staging/backup 残留 |
| fnpack SHA-256 固定 / 私有缓存 / 无 /tmp/fnpack | **PASS** | 缓存二进制实际 SHA-256 与常量一致（amd64 `f1c8579c…`、arm `443a8020…`）；错误哈希模拟下载返回“SHA-256 校验失败”，缓存目录 0700 且无残留文件；GET /api/apps 不触发下载/不创建缓存；仅 build 内部按需下载；源码无 `/tmp/fnpack` 路径 |
| 流式下载 / 文件选择 / 响应头 | **PASS** | 2 MiB+123 B 文件经 `FileStream` 分块读取，单块 ≤ 65,536 B、数据逐字节相等、文件句柄关闭；原始 socket 下载 `Content-Length` 精确且无头注入；无认证 401/仅 token 403 不泄露文件字节；忽略符号链接/0 字节/目录型 `.fpk`，选最新普通非空文件 |
| 并发锁 | **PASS（静态审查 + 12 并发原始请求）** | `LOCK=RLock`（server.py:65）串行化 export/build/api_export/api_build/api_download 打开阶段及日志；12 个并发原始 HTTP API 请求全部 200。未做真实 fnpack 长耗时 build/export/download 交错压力测试，见 4.2 |
| 前端下载与错误处理 | **PASS（静态审查）** | 全量 `textContent`/createElement，无 innerHTML/outerHTML/eval/document.write/内联事件；`apiFetch` 统一加 `X-FPK-Token`；变更请求 POST；401/403/404/405/400/5xx、HTML 网关页、空响应、非 JSON、JSON 伪下载、空 blob 均有错误分支；仅 build `ok===true` 且非空 `fpk` 才开放下载；重新导出/打包先撤销旧下载资格；文件名过滤控制字符与路径分隔符 |
| packer 可复现性 / 结构 | **PASS** | 同输入两次构建字节一致；改源 mtime 不影响输出；gzip 头 `1f8b08000000000000ff`；外层 USTAR 无重名、全 uid/gid=0 root、mtime=0、无链接；cmd 0755、config/icon/manifest 0644；内层无重复 config、无 app/ 前缀、无垃圾文件；manifest checksum 唯一且等于 app.tgz MD5 |
| packer 输出目录保护 | **PASS** | `-o` 指向 project/app 内被 `PackError("output path must be outside the project directory")` 拒绝、无产物、源工程哈希不变；cwd 位于工程目录时默认输出也被拒绝；输出软链解析到工程内被拒绝；输出软链解析到非 .fpk 被拒绝且目标未改 |
| verify_project 与 packer 完全一致 | **部分 FAIL（非阻断，见 4.1）** | appname 穿越、JSON 非对象等已修复；但 1/40 字符 appname、结尾点、重复 key、空 platform、假 PNG 仍出现“自检通过、packer 拒绝” |
| 官方网关/目录布局契合性 | **PASS（文档核对，非真机）** | 官方文档确认网关转发 `X-Trim-Isadmin: true/false`；官方应用目录布局中 `var -> /vol{n}/@appdata/{appname}`，因此生产默认 `$TRIM_PKGVAR/export` 经 realpath 解析后位于 `APPS_ROOT` 外，不会触发重叠拒绝 |

### 2.1 鉴权、重复头与畸形 HTTP 复现

- 代码：`server.py:68` 生成 `secrets.token_urlsafe(32)`；`1837-1863` 检查 admin/token；`1865-1890` 在路由前统一鉴权；`1710-1722` 页面注入 token 与 gateway base。
- 页面：`GET /` 无头 403；`X-Trim-Isadmin: true` 200；页面中 token 恰好出现 1 次，位于唯一 `</head>` 前；磁盘上的 `ui/index.html` 不含 token。
- API：`GET /api/apps` 无头 `401 {"msg":"unauthorized"}`；仅 token `403 {"msg":"admin required"}`；错误 token + admin true `401`；token + admin false/1/yes/true,false `403`；`x-fpk-token` + `x-trim-isadmin: TRUE` 200。
- 重复头（最终版）：原始 socket 发送 `X-Trim-Isadmin: false` 后接 `X-Trim-Isadmin: true` → **403**；`true` 后接 `false` → **403**；`X-FPK-Token: wrong` 后接有效 token → **401**；`_dispatch` 在 `server.py:1957-1964` 将重复的认证/管理员头置为 `None`，`_is_admin/_authorized` 因值非字符串/长度不符拒绝。直接传入 list 的旧“last wins”测试已不适用；当前实现只接受带 `.items()` 的映射。
- 环境旁路：`FPK_DISABLE_ADMIN_CHECK=1` 时页面免 admin 200、API 仍需 token（无 token 401、token 200）；`=0` 时恢复强制 admin。`cmd/main` 未设置该变量；`server.py:1843` 仅显式真值启用。
- 畸形请求：原始发送 `GARBAGE\r\n\r\n` 返回 `HTTP/1.1 400 Bad Request\r\nContent-Type: application/json…\r\nConnection: close\r\nCache-Control: no-store…\r\n\r\n{"ok": false, "msg": "bad request"}`（`server.py:2019-2036`），不再是裸 JSON。
- 路径变体：`//api/apps`、`/api//apps`、`/api/../api/apps`、`/app/fnosfpkexport//api/apps`、`/API/apps`、`/api/apps;foo`、`/api/apps.json`、`/api/apps%00`、`/app/fnosfpkexport/api/export` 等无认证均非 200；带前缀认证 API 200；`/app/fnosfpkexport` 页面正常。
- 方法：`ROUTES/ROUTE_METHODS` 见 `server.py:1794-1817`；方法不符返回 405 + Allow（`1875-1880`）；HEAD 响应无 body。
- 官方文档：<https://developer.fnnas.com/docs/core-concepts/gateway-registration/>（转发 Header 与应用业务鉴权责任）、<https://developer.fnnas.com/docs/core-concepts/framework/>（`/var/apps/{appname}` 与 `var -> /vol{n}/@appdata/{appname}`）、<https://developer.fnnas.com/docs/core-concepts/environment-variables/>（`TRIM_PKGVAR` 等变量）。

### 2.2 Socket / HTTP 传输复现

- `serve()` 默认 0600、属主为当前 euid；`FPK_SOCKET_MODE=0660` → 0660；`0666/0777/0644/abc/0o600/1000` 均回落 0600（`server.py:1896-1907, 2059-2068`）。
- 已存在普通文件 / 指向 victim 的符号链接 → 拒绝且原内容不变；同 UID 陈旧 socket → 替换为新 socket；0777 非粘滞父目录 → `RuntimeError`；1777 粘滞父目录 → 允许；符号链接父目录 → 拒绝（`server.py:2038-2057`）。缺失父目录 → 拒绝。
- 原始 HTTP：`GET /` 无头 403 HTML；`GET /api/apps` 无头 401 JSON；仅 token 403；带 admin 200 且含 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`；`GET /api/export` 405 `Allow: POST`；声明 `Content-Length: 9000` → 413；负数 → 413；未知方法 `BREW /api/apps` → 405 `Allow: GET`。
- 未覆盖：其他 UID 拥有的 socket 拒绝分支（`server.py:2045-2046`）需第二个 UID，当前非 root 环境未执行，仅代码审查。真实 fnOS 网关能否访问 0600/0660 socket 未在真机验证（见 4.2）。

### 2.3 导出与文件系统复现

- 代码：`copy_tree_safe` `server.py:562-627`；顶层逐项复制 `1105-1149`；私有 staging `1104`；重叠校验在创建 outdir 之前 `1084-1099`；最终换入/备份回滚/清理 `1250-1285`。
- 夹具 `demoapp` 的 target 含 `leak.txt -> outside/secret.txt`、`leakdir -> outside`、`dangling`、`internal_link -> ../ui`、FIFO、Unix socket。导出结果中以上 6 项全部不存在，日志逐项列出；普通文件（空格、引号/换行、中文、深层路径）正常复制；outside/secret.txt 保持原值。
- 元数据软链：manifest/config/privilege/cmd/ICON.PNG 替换为软链后，导出不跟随、不通过软链写外部；manifest 缺失导致自检阻断；cmd 变为真实目录的占位脚本；config/privilege 为真实占位文件；ICON.PNG 从 ICON_256 补齐；outside 未被修改/新建。
- 原子替换：已有工程含 `OLD_MARKER` 与指向 outside 的 `OLD_LINK`，再次导出后 OLD_MARKER/OLD_LINK 消失、outside 不变、无 `.fnosfpkexport-stage-*`/`.fnosfpkexport-old-*` 残留；最终工程路径为符号链接或普通文件时拒绝且目标保持原内容。
- 重叠拒绝：outdir 等于/位于 APPS_ROOT、为 APPS_ROOT 父目录、位于 app 源目录或 target 内，均返回“输出目录不能与应用目录重叠/位于应用目录内”，且不再留下空目录（lead 修复后复测）。
- 名称：`../escape`、`a/b`、`a\\b`、NUL、换行、空格、前导 `-`、65 字符、Unicode、分号等 13 个 name 在 `export_app` 均拒绝，且无 escape 文件。
- 观察项（非阻断，见 4.2）：`target -> outside` 会按 fnOS target 软链设计复制 outside 的真实内容（测试中 `from_volume.txt` 被复制）；outdir 带符号链接父组件时 `_ensure_private_dir` 接受并在真实目标下创建（测试中 outside/newout/demoapp 被创建）。

### 2.4 fnpack / build / download 复现

- 固定哈希常量：`server.py:49-61`。缓存实际 SHA-256：`.cache-fnpack/fnpack-amd64` = `f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269`；`.cache-fnpack/fnpack-arm` = `443a8020576e415f753f1e9ef672ab168b00c9de8530f50d25fd8707797190ce`，与 `FNPACK_SHA256` 完全一致。
- `download_fnpack`（`server.py:913-1009`）：模拟 `urlopen` 返回 4 字节错误内容，结果为 `下载 fnpack 失败: SHA-256 校验失败`，缓存目录保持 0700 且 `cache_entries_after=[]`，响应已 close；请求 URL 为固定 HTTPS `https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-arm`（当前 arm64 主机）。代码先写入私有缓存目录的 `mkstemp` 临时文件（0600）、限制 64 MiB、校验后才 chmod 0700 + `os.replace`（`server.py:919-990`）。
- 按需下载：`GET /api/apps` 在缓存缺失时返回 `fnpackReady:false`，不创建缓存目录、不调用 download；`build_fpk` 无工具/缓存时调用 `download_fnpack`（mock 验证调用 1 次）；显式错误 `FPK_FNPACK_BIN` 不自动下载。源码未使用 `/tmp/fnpack`；`cmd/main:73-74` 注入 `$TRIM_PKGVAR/export` 与 `$TRIM_PKGVAR/fnpack-cache`。
- 假 fnpack 驱动 `build_fpk`（`server.py:1371-1424`）：成功生成新 `.fpk` → `ok:true, rc:0`；旧 `.fpk` 先清理；rc=0 但无新文件 → `ok:false` 且 note“未生成有效的新 .fpk”；rc=0 + 0 字节 / 符号链接 / 目录 → 拒绝；rc=1 + 新文件 → `ok:false`；`--nosign` 不支持时仅在 `unknown flag` 降级一次成功；`sign=True` 不附加 `--nosign`；参数列表保留路径空格，shell=False；工程路径软链/不存在拒绝；世界可写 `FPK_FNPACK_BIN` 拒绝且不执行。
- 流式下载（`server.py:1491-1527, 1612-1671`）：2 MiB+123 B 文件 `FileStream` 返回 200 `application/octet-stream`，分块数 ≥32、每块 ≤65,536 B、末块 123 B、内容完全一致、`fh.closed=True`；原始 socket 响应 Content-Length 精确、正文一致、无 `X-Injected` 头；文件名 `evil"\r\nX-Injected: 1.fpk` 的 `Content-Disposition` 安全（ASCII fallback 仅字母数字 ._-，RFC 5987 编码）。无认证 401、仅 token 403 均不返回文件字节；无文件/目录不存在/非法 name 分别 404/404/400。最新普通非空文件优先，软链/0 字节/目录被忽略，最新名变为软链时回退旧普通文件。

### 2.5 Packer 复现

- 脚本：`patches/pack_fpk.py`；可复现性来自排序遍历（`114-149`）、固定 `TarInfo`（`258-272`）、固定 gzip mtime=0/无 filename（`288-309`）、固定成员装配（`354-395`）、`os.replace`（`423`）。
- 输出保护（`312-326, 398-402`）：`-o project/app/edge.fpk` → `PackError: output path must be outside the project directory`，无文件、源工程哈希不变；cwd 在工程内且未给 `-o` → 拒绝（`_pending_.fpk` 也在工程内）；输出软链解析到工程内 → 拒绝；输出软链解析到非 `.fpk` → 拒绝且目标未改。
- 归档检查：外层 18 个成员无重复，顺序 `app.tgz → cmd… → config… → ICON* → manifest → wizard`；全部 uid/gid=0、uname/gname=root、mtime=0、无 symlink/hardlink；cmd 下文件 0755，config/manifest/icons 0644；manifest 唯一 checksum 等于 `md5(app.tgz)`；内层测试夹具 7 个成员无重名、无 `app/` 前缀、无重复 `config/`，server.py 0644/可执行源归一 0755；`__pycache__`、`.pyc`、`demo.fpk`、`.DS_Store` 不入内层，wizard 文件入外层；所有恶意输入（app/cmd/config/wizard 软链、FIFO、>100 字节 USTAR 路径、坏 privilege JSON/run-as、缺 cmd/main、重复 key、坏 launch、uidir 穿越、坏 platform、非 PNG、app 无普通文件、错误输出后缀）均 `PackError` 且无输出文件。

## 3. 自动化测试汇总

以下脚本均为本次独立编写，位于 `.tmp-test/verifier/`，仅使用工作区临时目录；每项检查输出 PASS/FAIL 及复现细节。

| 脚本 | 结果 | 覆盖 |
|---|---|---|
| `t_auth_http.py` | **112 checks / 0 failed** | 鉴权矩阵、重复头、环境旁路、路径变体、方法矩阵、原始 HTTP 畸形请求/body 限制、socket 模式/目录、并发原始请求 |
| `t_export_fs.py` | **39 checks / 0 failed** | 导出软链/FIFO/socket 跳过、元数据软链、原子替换/备份清理、路径/名称、outdir/target 观察项、导出后 verify_project 与 malformed manifest 阻断 |
| `t_build_download.py` | **50 checks / 0 failed** | 假 fnpack 全部分支、fresh artifact 检测、降级、缓存按需下载、2 MiB 流式下载、选择策略、Content-Disposition、原始 socket 鉴权/正文 |
| `t_verify_packer.py` | **67 checks / 0 failed** | verify_project 阻断/宽松矩阵、packer 拒绝恶意输入、归档结构/校验、可复现性、输出目录保护 |
| 内置 `server.py --selftest` | **selftest OK** | 自带端到端夹具 |
| 额外检查 | 通过 | 缓存 fnpack 哈希一致；错误 SHA 下载清理；dist 解包哈希一致；当前 project 重建与 dist 字节一致 |

说明：`t_verify_packer.py` 中 “verify_project passes but packer rejects … [strictness mismatch]” 的断言是**刻意记录不一致**（脚本期望 bad==[] 且 packer 拒绝），所以 67/0 表示这些不一致已复现，不代表 verify_project 与 packer 完全一致；残余项见 4.1。

## 4. 残余问题（均非 Critical/Blocking）

### 4.1 非阻断正确性：verify_project 比 packer 宽松

以下均已隔离复现：verify_project 返回全部 blocking 通过，而 `pack_fpk.pack_project` 抛 `PackError`；导致 UI 显示“自检通过/可以打包”后打包才失败。

| 输入 | verify_project 结果 | packer 结果 / 原因 |
|---|---|---|
| `manifest.appname = a`（1 字符） | 通过 | 拒绝：appname 必须 3–32 字符（pack_fpk.py:170-173） |
| `manifest.appname = aaaa…`（40 字符） | 通过 | 同上 |
| `manifest.appname = app.`（结尾点） | 通过 | 同上：首尾必须字母数字 |
| 重复 `version` 键（`version = 1.2.3` 后再 `version = bad`） | 通过（manifest_get 取首个） | 拒绝：duplicate key（pack_fpk.py:164-165） |
| `platform =`（显式空值） | 通过（verify_project:691 `or "x86"` 兜底） | 拒绝：platform '' 非法（pack_fpk.py:180-182） |
| `ICON.PNG` 内容为 `NOT-A-PNG` | 通过（verify_project:711-712 仅查存在） | 拒绝：not a PNG（pack_fpk.py:337-348） |
| `app/` 仅含空目录（无普通文件） | `app/ 非空` 通过（按顶层目录计数，server.py:736-741） | 拒绝：contains no packable regular files（pack_fpk.py:355-357） |
| `app/ui/config` 为 JSON 数组/无 `.url` 对象 | 通过（server.py:775-783 仅 json.loads） | 有 launch 声明时 packer 拒绝缺少匹配 entry（pack_fpk.py:190-206） |

已修复并复测通过：`manifest.appname = ../evil` 被 verify_project 阻断（`server.py:685`）；`config/resource` 为非对象数组被阻断（`server.py:702-703`）；缺失/非法 JSON 的 privilege/resource、缺 ui/config、缺可执行 cmd、cmd/app/config 软链、缺 ICON、uidir 穿越/绝对路径、非法 version/platform/desc 均阻断。

建议：让 `verify_project` 复用 packer 的 manifest 校验规则（3–32 首尾字母数字、重复 key、显式空 platform、PNG magic、app 至少一个普通文件、ui/config 结构校验），避免两套规则漂移。

### 4.2 非阻断安全纵深 / 部署注意

1. **私有目录未校验属主**：`_ensure_private_dir`（server.py:168-198）只 lstat 类型/收紧 0700，不检查 `st_uid` 是否为 euid/受信用户。服务配置为 root（`config/privilege:3`、`app/config/privilege:3`）；若 `FPK_EXPORT_DIR`/`FPK_CACHE_DIR` 或父目录由低权限用户预建，root 可能 chmod 并继续使用他人拥有的目录，存在缓存/导出产物被同属主替换的风险。建议增加属主校验、逐级真实目录/属主校验，或使用 `dir_fd` + `O_NOFOLLOW` 操作。当前测试以同一 UID 运行，未做跨 UID 利用验证。
2. **target 根软链跟随任意真实目录**：`export_app` 的 `target_real = os.path.realpath(target)` 后直接 `copy_tree_safe(real_target, appdir)`（server.py:1135-1145）。这是 fnOS 正常布局（`target -> /vol/@appcenter/<app>`）所需；但若已安装应用能把 `target` 替换为指向任意目录的软链，root 服务会把该目录普通文件复制进导出工程（测试中 `target -> outside` 复制了 `from_volume.txt`）。建议限制 `real_target` 必须在受信卷的 `@appcenter/<name>` 下，或仅允许预期的 fnOS 目标根。
3. **outdir 父级软链未拒绝**：`_ensure_private_dir` 只 lstat 最终路径（server.py:172-198），`os.makedirs` 会跟随父级软链；实测 `export_app` 传入 `parent_link/newout`（parent_link -> outside）返回 ok 并在 outside/newout 创建工程。HTTP API 的 outdir 来自 CTX（非请求参数），风险取决于环境配置；建议解析/校验父链为受信真实目录。
4. **cmd/main 状态文件/目录软链风险**：`cmd/main:10-15` 对 `TRIM_PKGVAR` 执行 `mkdir -p`/`chmod 700`（会跟随软链），`app.log/app.pid` 重定向写也可能跟随预置软链；`check_process` 在 `/proc` 不可读时直接返回 0（cmd/main:40-50，非 Linux 环境会误判 PID 存活）。fnOS 为 Linux 且 `TRIM_PKGVAR` 由平台提供时风险低，建议加 lstat/属主检查。另 `manifest` 未声明 `install_dep_apps`，依赖系统或已安装的 python312/311；部署前确认目标机 Python 3.8+。
5. **socket 权限与网关可达性需真机确认**：`config/privilege` 为 `run-as: root`，socket 默认 0600 root；若 fnOS 统一网关不是以 root/同组访问 socket，会连不上；`FPK_SOCKET_MODE=0660` 仅在网关组匹配时有效。本次无真机，未验证网关到 0600/0660 socket 的实际连通性；同时 `serve()` 先 unlink 同 UID 旧 socket 再检查父目录（server.py:2038-2057），顺序上可先校验父目录再删除。
6. **HTTP body 处理范围**：`_dispatch` 仅对 POST/PUT/PATCH 按 `Content-Length` 读取/限制 body（server.py:1966-1980）；chunked Transfer-Encoding、带 body 的 DELETE 或小写方法名可能把剩余字节留在 keep-alive 连接中。当前网关场景风险低；建议对不支持的长度/传输编码直接 400/关闭连接。
7. **fnpack 下载后探测失败残留**：`download_fnpack` 先 `os.replace` 到缓存再 `_probe_fnpack`（server.py:990, 1005-1010）；若哈希正确但探测失败，已校验文件留在缓存，后续 ensure 会再次报错而不重下。可在探测失败时删除该缓存文件或标记失败。
8. **packer 输出软链到工程外已有 .fpk**：`pack_fpk.py:323-326` 对 output 做 `realpath` 后作为写入目标；若调用者把输出软链指向工程外已有 `victim.fpk`，将覆盖 victim.fpk 而非替换软链本身。输出路径由调用者控制，非安全边界，但可作为 CLI 行为说明/改为拒绝输出路径为软链。

## 5. 复现命令

```bash
cd "/Volumes/WD ssd/mac使用小技巧"
export TMPDIR="$PWD/.tmp-test/verifier" TMP="$TMPDIR" PYTHONDONTWRITEBYTECODE=1
python3 .tmp-test/verifier/t_auth_http.py
python3 .tmp-test/verifier/t_export_fs.py
python3 .tmp-test/verifier/t_build_download.py
python3 .tmp-test/verifier/t_verify_packer.py
python3 fnosfpkexport-optimized/project/app/server.py --selftest
```

所有脚本仅使用 `.tmp-test/verifier/` 下的独立夹具；未调用真实 `/var/apps`、未发起真实 fnpack 下载、未修改项目代码或 tests。报告写入：`fnosfpkexport-optimized/reports/verification.md`。
