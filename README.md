# fnosfpkexport-optimized

飞牛 fnOS 第三方应用「FPK 导出器」的安全加固与优化版本（v1.1.0）。

> 说明：本项目基于用户提供的 `fnosfpkexport.fpk`（manifest 版本 1.0.3）解包后做安全审计、功能优化和可复现重建，不是飞牛官方仓库。原包 `source = thirdparty`、`maintainer = local`。

## 一、构建产物

| 项目 | 值 |
| --- | --- |
| 安装包 | [`dist/fnosfpkexport-1.1.0.fpk`](dist/fnosfpkexport-1.1.0.fpk) |
| 大小 | 47,613 字节 |
| SHA-256 | `56fbece859be001159ca1fc29f77c9f04bc7a6d49eddd7fbd6e39b8bfb44fc4b` |
| MD5 | `24e774ea3c02423aa87f720de7517376` |
| 应用版本 | `1.1.0`（manifest 与 `server.py` 一致） |
| 内层 `manifest.checksum` | `c4deddcdfb7af704978c56c8e6604c7e`（等于 `md5(app.tgz)`） |
| 签名状态 | **未签名本地调试包**（带 checksum，未附开发者证书签名） |

校验产物：

```bash
shasum -a 256 dist/fnosfpkexport-1.1.0.fpk
# 56fbece859be001159ca1fc29f77c9f04bc7a6d49eddd7fbd6e39b8bfb44fc4b
```

## 二、相比原版 1.0.3 的主要改动

### 1. 鉴权与访问边界

- 所有 `/api/*` 请求要求每进程随机生成的 `X-FPK-Token`，页面通过 `window.__APP_TOKEN__` 注入，不写盘、不进日志。
- 页面和全部 API 同时要求 fnOS 统一网关转发的 `X-Trim-Isadmin: true`；普通 NAS 用户无法调用导出、打包、扫描、下载等接口。
- 重复的 `X-FPK-Token` / `X-Trim-Isadmin` 请求头直接拒绝。
- `/api/export`、`/api/build`、`/api/scan` 改为 **POST-only**；GET 返回 `405` + `Allow`。
- Unix socket 默认权限改为 **0600**，绑定前 `umask 077`；拒绝删除普通文件、符号链接或其他用户拥有的 socket；父目录必须是真实目录且不可被其他用户写入。
- 增加 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。

### 2. 路径与文件系统安全

- 所有接口统一使用 `validate_app_name()`：只允许字母数字开头、后续字母数字 `._-`，最长 64 字符，拒绝 `..`、斜杠、反斜杠、NUL、控制字符和空白。
- 不再使用共享固定目录 `/tmp/fnos-fpk-export`；未显式配置 `FPK_EXPORT_DIR` 时按需创建私有随机目录，权限 `0700`。
- 导出前先检查输出目录是否与 `APPS_ROOT` 或目标应用目录重叠，再创建目录；在私有 staging 中完成复制后原子换入，旧工程先备份、失败回滚，不跟随符号链接删除。
- `copy_tree_safe()` 跳过所有符号链接、socket、FIFO 和设备节点并逐项记录；顶层 `manifest`、图标、`cmd/`、`config/`、`wizard/` 也不跟随或复制符号链接。
- 自动补齐的占位 `ui/config` 使用 `allUsers: false` 与 `control.accessPerm: readonly`。
- 下载改为 64 KiB 分块流式输出，只接受工程根目录下的普通、非空、非符号链接 `.fpk`；`Content-Disposition` 做安全编码，避免响应头注入。
- 扫描改用 `time.monotonic()`，修复命中数超过 `limit` 时 `truncated` 误报 `False` 的问题，默认扫描根纳入 `APPS_ROOT`。

### 3. `fnpack` 供应链安全

- 移除固定路径 `/tmp/fnpack`。
- 工具只存放在私有缓存目录（`FPK_CACHE_DIR`、`$TRIM_PKGVAR/fnpack-cache` 或 `~/.cache/fnosfpkexport/fnpack-cache`），目录 `0700`、文件 `0700`。
- 固定版本 `fnpack 1.3.4` 的 SHA-256：
  - `x86_64` / `amd64`：`f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269`
  - `aarch64` / `arm64`：`443a8020576e415f753f1e9ef672ab168b00c9de8530f50d25fd8707797190ce`
- 下载只在 `build_fpk()` 真正打包时按需触发，流式写入临时文件，限制 64 MiB 与超时，校验 SHA-256 通过后才 `chmod` 并原子替换；只读接口不会触发下载或执行。
- 子进程调用全部使用参数列表 + `shell=False`；不再通过 `PATH` 查找 `fnpack`；未知 CPU 架构明确失败，不再默认回退到 x86_64。

### 4. 自检、并发与产品逻辑

- `verify_project()`：严格 `x.y.z` 版本校验、`manifest.appname` 合法性检查、`app/` 非空改为阻断项、生命周期脚本必须是真实普通可执行文件、`desktop_uidir` 路径安全校验、`config/privilege` 与 `config/resource` 必须为 JSON 对象、`ui/config` 必须存在且为合法 JSON 对象。
- 导出、构建、下载打开阶段与日志更新共用 `RLock`，避免同工程并发互删、读到半成品。
- `build_fpk()` 仅当 `rc == 0` 且工程根目录出现新鲜、非空、非符号链接的 `.fpk` 才报告成功；只有确实因 `--nosign` 触发 `unknown flag` 才降级重试一次，并在 `notes` 中明确提示。
- 自检使用临时目录并完整清理，不在默认输出目录留垃圾。
- 版本号统一为 `1.1.0`。

### 5. 前端与生命周期脚本

- 前端重写为响应式中文界面：所有 API 请求带 `X-FPK-Token`；导出/打包/扫描使用 POST；下载使用 `fetch` + `Blob` + 临时对象 URL，下载按钮只在打包成功且返回有效 `.fpk` 路径后显示。
- 打包提示/未签名警告置顶展示；失败时显示退出码、输出与重试按钮；所有服务端字符串通过 `textContent`/DOM API 写入，不使用 `innerHTML`、内联事件或外部资源。
- `cmd/main` 固定 `PATH`、校验 Python 3.8+、PID 文件权限 `0600`、验证 `/proc/<pid>/cmdline` 归属、`umask 077`，并注入 `FPK_EXPORT_DIR` 与 `FPK_CACHE_DIR`。

## 三、目录结构

```text
fnosfpkexport-optimized/
├── README.md                     # 本说明
├── .gitignore
├── dist/
│   ├── fnosfpkexport-1.1.0.fpk   # 可直接安装的构建产物
│   └── SHA256SUMS
├── project/                      # fnpack 工程（应用源码与配置）
│   ├── manifest
│   ├── ICON.PNG / ICON_256.PNG
│   ├── app/
│   │   ├── server.py             # 加固后的 Python 3.8+ 标准库服务端
│   │   └── ui/index.html         # 重写后的中文前端
│   ├── cmd/                      # 生命周期脚本
│   └── config/                   # privilege / resource
├── patches/
│   └── pack_fpk.py               # 可复现 FPK 打包器
├── tests/
│   ├── test_app.py               # 后端回归测试
│   └── test_package.py           # 产物结构/校验测试
└── reports/                      # 安全、文件系统、打包与独立验证报告
    ├── security.md
    ├── filesystem.md
    ├── packaging.md
    └── verification.md
```

## 四、验证

### 1. 运行回归测试

```bash
FPK_PACKAGE="$PWD/dist/fnosfpkexport-1.1.0.fpk" \
  python3 -m unittest discover -s tests -v
```

当前结果：**24 项测试全部通过**（19 项后端测试 + 5 项产物测试）。

### 2. 运行服务端自检

```bash
python3 project/app/server.py --selftest
```

### 3. 独立对抗验证

`reports/verification.md` 记录了对最终冻结版本的独立测试：鉴权矩阵、重复头、畸形 HTTP、POST-only、0600 socket、路径穿越、符号链接跳过、原子导出、fnpack 固定哈希与私有缓存、流式下载、并发请求、packer 可复现性与归档结构。结论：**核心加固全部 PASS，未发现 Critical / Blocking 问题**。

## 五、从源码重建 FPK

### 1. 使用仓库自带的可复现打包器（无需联网）

```bash
python3 patches/pack_fpk.py project -o dist/fnosfpkexport-1.1.0.fpk
```

输出应为：

```text
output=.../dist/fnosfpkexport-1.1.0.fpk
sha256=56fbece859be001159ca1fc29f77c9f04bc7a6d49eddd7fbd6e39b8bfb44fc4b
```

打包器固定 root:root、mtime=0、成员排序，去重并过滤 `demo.fpk`、`__pycache__`、`*.pyc` 等垃圾文件；输出路径不允许落在工程目录内。

### 2. 使用官方 `fnpack` 签名打包（可选）

```bash
# 需自行准备 fnpack 1.3.4 与开发者证书
fnpack build --key ./developer.key --cert ./developer.crt -d ./project
```

本仓库交付的 `dist/fnosfpkexport-1.1.0.fpk` 是**未签名本地调试包**；如需上架或目标 NAS 强制校验签名，请使用自己的开发者证书重新打包。

## 六、更新到飞牛 NAS

1. **先备份**原应用数据与当前安装包。
2. 在飞牛应用中心选择手动安装/更新，上传 `dist/fnosfpkexport-1.1.0.fpk`。
3. 安装后重启应用，并在浏览器强制刷新页面（后端会注入新的 API token）。
4. 依次验证：应用列表 → 导出一个小应用 → 查看自检结果 → 打包 → 下载。

### 部署注意

- **Socket 权限**：新版本默认 `0600`，并要求页面/API 带网关转发的 `X-Trim-Isadmin: true`。如果飞牛桌面能打开但接口返回 403/502，或网关日志出现 `EACCES`：
  - 先查看 `$TRIM_PKGVAR/app.log`；
  - 若确认网关进程无法连接 `0600` socket，可在测试环境显式设置 `FPK_SOCKET_MODE=0660` 并确保网关组有权限；
  - 不建议恢复为 `0666`。
- **运行身份**：本包仍使用 `run-as: root`，因为需要读取 `/var/apps/*` 并写入 `$TRIM_PKGVAR`。后续若切换为 `run-as: package`，需先在真机确认包用户能读取所有目标应用目录。
- **仅本地调试用旁路**：`FPK_DISABLE_ADMIN_CHECK=1` 只用于本地开发/自测，生产环境不要设置。
- **管理员身份**：`app/ui/config` 的 `allUsers=false` 与 `accessPerm=readonly` 只控制桌面入口可见性；真正的权限控制是服务端的 `X-FPK-Token` + `X-Trim-Isadmin` 检查。
- **真机未验证项**：当前验证环境为 macOS + Python 3.9，未在真实飞牛 NAS 上验证网关到 `0600/0660` socket 的连通性、包用户读取权限及真实 `fnpack` 签名流程；首次部署请在测试机确认。

## 七、报告与参考

- [`reports/security.md`](reports/security.md)：安全架构审计与 fnOS 网关兼容性研究
- [`reports/filesystem.md`](reports/filesystem.md)：文件系统安全与并发审计
- [`reports/packaging.md`](reports/packaging.md)：FPK 结构、fnpack 参数与官方文档核对
- [`reports/verification.md`](reports/verification.md)：最终冻结版本的独立对抗性验证结果

官方参考文档：

- 统一网关：<https://developer.fnnas.com/docs/core-concepts/gateway-registration/>
- 应用权限：<https://developer.fnnas.com/docs/core-concepts/privilege/>
- 应用入口：<https://developer.fnnas.com/docs/core-concepts/app-entry/>

## 八、许可与归属

本项目是基于用户提供的第三方/local 包所做的安全加固与工程优化，原应用名称「FPK 导出器」及原始代码权利归原提供者所有；仓库中未额外声明开源许可证，使用与再分发前请确认原包授权。
