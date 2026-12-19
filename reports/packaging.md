# fnOS FPK 打包与运行兼容性调研

调研日期：2026-12-19。范围：原始导出包审计目录 `.fpk-audit-266f97d4/outer`、`fnosfpkexport-optimized/project`、官方 fnpack 1.3.4 文档与二进制。本文只记录事实、证据和打包实现约定；未修改原始审计目录和项目源码。

## 0. 结论摘要

- `.fpk` 是 **gzip 压缩的 tar（外层）**；外层包含 `app.tgz`、`cmd/`、`config/`、`ICON*.PNG`、`manifest`、`wizard/`。`app/` 的源码/资源打进内层 `app.tgz`，**不会**作为裸目录再放进外层。
- `manifest` 的 `checksum` 是 **`md5(app.tgz 的压缩后字节)` 的小写十六进制**，不是源码目录的哈希，也不是外层 `.fpk` 的哈希，更不是签名。
- 官方 fnpack 1.3.4 支持 `build --nosign`、`build --key ... --cert ...`；`--nosign` 与 `--key/--cert` 互斥，`--key` 与 `--cert` 必须成对提供。未指定时使用通过 `fnpack cert import` 导入的开发者证书。
- 官方文档列出的 `platform` 是 `x86`、`arm`、`all`；fnpack 1.3.4 二进制实际还接受 `loongarch`、`risc-v`，缺省为 `x86`。本项目是纯 Python/静态资源，使用 `platform = all` 合理。
- 原项目 `config/privilege` 使用 `run-as = root`，用户/组名均为 `fnosfpkexport`；官方建议大多数应用使用 `run-as = package`，长期网络进程应尽量以包用户运行。
- 统一网关约定：`app/ui/config` 声明 `gatewayPrefix = /app/fnosfpkexport`、`gatewaySocket = app.sock`；服务在 `${TRIM_APPDEST}/app.sock` 监听 Unix Socket，网关校验 NAS 会话后转发 HTTP/WebSocket，并注入 `X-Trim-Userid`、`X-Trim-Isadmin`、`X-Trim-Username`。
- 已实现 `patches/pack_fpk.py`：Python 3.8+ 标准库、可复现、固定 `root:root`（uid/gid 0）与 mtime、无重复条目、过滤 `__pycache__`/`.pyc`/`.pyo`/`demo.fpk`/`.DS_Store`，外层 `manifest` 自动写入 `md5(app.tgz)`。

## 1. 证据来源

### 1.1 官方文档（本次联网读取）

- [fnpack CLI](https://developer.fnnas.com/docs/cli/fnpack/)
- [Manifest](https://developer.fnnas.com/docs/core-concepts/manifest/)
- [应用权限 config/privilege](https://developer.fnnas.com/docs/core-concepts/privilege/)
- [统一网关](https://developer.fnnas.com/docs/core-concepts/gateway-registration/)
- [应用签名](https://developer.fnnas.com/docs/quick-started/app-signing/)
- [环境变量](https://developer.fnnas.com/docs/core-concepts/environment-variables/)
- [应用框架](https://developer.fnnas.com/docs/core-concepts/framework/)
- [运行时环境](https://developer.fnnas.com/docs/core-concepts/runtime/)
- [应用入口](https://developer.fnnas.com/docs/core-concepts/app-entry/)

### 1.2 本地二进制与校验和

缓存中的官方 Linux 版本：

| 文件 | 类型 | SHA-256 |
| --- | --- | --- |
| `.cache-fnpack/fnpack-amd64` | ELF 64-bit x86-64，静态链接，stripped，Go 1.24.13 | `f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269` |
| `.cache-fnpack/fnpack-arm` | ELF 64-bit AArch64，静态链接，stripped | `443a8020576e415f753f1e9ef672ab168b00c9de8530f50d25fd8707797190ce` |

两个 Linux ELF 的哈希与任务给定值一致。Linux 二进制无法在当前 macOS 主机原生执行，因此另外从官方文档链接下载了同版本 macOS arm64 二进制到临时目录 `/tmp/fnpack-1.3.4-darwin-arm64` 实跑（未写入工作区）：

- URL：`https://static2.fnnas.com/fnpack/fnpack-1.3.4-darwin-arm64`
- 类型：Mach-O 64-bit executable arm64
- SHA-256：`7ebe7f98fd4ace4be29991a4c5c7637de265740d6f19db2177d351e5ed307e6f`
- 版本：`fnpack --help` 输出 `Version 1.3.4`（`fnpack --version` 报 `unknown flag: --version`）

### 1.3 原始审计目录

`.fpk-audit-266f97d4/outer` 含 `app/`、`app.tgz`、`cmd/`、`config/`、`ICON.PNG`、`ICON_256.PNG`、`manifest`、`wizard/`。其中 `outer/app/` 的 11 个路径（含目录）与 `outer/app.tgz` 解包后的唯一路径一一对应，且文件内容一致；应把 `outer/app/` 视为 **`app.tgz` 的已解包副本**，而不是外层还需要重复写入的成员。官方 fnpack 1.3.4 在临时工程副本上的参考构建外层成员也证明这一点：外层只有 `app.tgz`，没有裸 `app/`。

## 2. FPK 文件格式

### 2.1 外层 gzip-tar 布局

官方 fnpack 1.3.4 参考构建（`fnpack build --nosign -d <temp-project>`）的外层成员顺序与权限：

| 成员 | 类型 | 权限 | 说明 |
| --- | --- | --- | --- |
| `app.tgz` | 普通文件 | 0644 | 内层 gzip-tar，包含 `app/` 下的内容 |
| `cmd` | 目录 | 0755 | 生命周期脚本目录 |
| `cmd/config_callback`、`cmd/config_init`、`cmd/install_callback`、`cmd/install_init`、`cmd/main`、`cmd/uninstall_callback`、`cmd/uninstall_init`、`cmd/upgrade_callback`、`cmd/upgrade_init` | 普通文件 | 0755 | 共 9 个脚本，必须可执行 |
| `config` | 目录 | 0755 | 应用配置目录 |
| `config/privilege`、`config/resource` | 普通文件 | 0644 | 原包中均为合法 JSON |
| `ICON.PNG`、`ICON_256.PNG` | 普通文件 | 0644 | PNG 图标 |
| `manifest` | 普通文件 | 0644 | 打包时由 fnpack 追加/替换 `checksum` 行 |
| `wizard` | 目录 | 0755 | 原包中为空目录，但目录条目必须存在 |

参考构建实测原始 tar 成员顺序：`app.tgz` → `cmd/` 及 9 个脚本 → `config/` 及两个文件 → `ICON.PNG` → `ICON_256.PNG` → `manifest` → `wizard/`。没有 `.` 根条目，也没有裸 `app/` 目录。

原始审计包的 `app.tgz`：

- 大小 18,373 字节，MD5 `1dcf893c4158f707f386d02b3cf7fa9e`。
- 外层 `manifest` 的 `checksum` 正是 `1dcf893c4158f707f386d02b3cf7fa9e`。
- gzip 头：`1f8b08000000000000ff`（mtime=0，XFL=0，OS=255）。
- 内层 tar 为 USTAR 格式，成员 uid/gid 0、uname/gname `root`，mtime `1797685036`（原始构建时刻）；主 payload 目录 0755、文件 0775，末尾 fnpack 重复追加的 config 树条目为 0644。

### 2.2 内层 `app.tgz`

`app.tgz` 是 gzip 压缩 tar，归档路径相对于 `app/` 根目录，不带 `app/` 前缀。原始包解包后的路径顺序为：

```text
config/
config/privilege
config/resource
demo.fpk
server.py
ui/
ui/config
ui/images/
ui/images/icon_256.png
ui/images/icon_64.png
ui/index.html
config/                 # 重复
config/privilege        # 重复
config/resource         # 重复
```

注意两个独立现象：

1. **fnpack 1.3.4 的重复条目问题**：原始审计 `app.tgz` 末尾重复写入了 `config` 树的 3 个条目（`config`、`config/privilege`、`config/resource`）；本次用官方 fnpack 1.3.4 在临时工程上重新构建，参考 `app.tgz` 同样在末尾再次写入这 3 个条目（13 个成员、10 个唯一路径）。这是官方工具的打包行为/bug，不是合法安装所必需的布局。`pack_fpk.py` 明确去重，内层只保留 10 个唯一成员；`app/config/privilege` 和 `app/config/resource` 作为 `app/` 内的合法文件保留一次。
2. **demo 残留**：原始 `app/demo.fpk` 是 29 字节的演示残留，不应进入优化后的应用 payload。`pack_fpk.py` 过滤任何层级的 `demo.fpk`，同时过滤 `__pycache__/`、`*.pyc`、`*.pyo`、`.DS_Store`。

### 2.3 gzip / tar 编码细节

- 官方 Go `compress/gzip` 生成的 gzip 头为 `1f8b08000000000000ff`（文件名空、mtime=0、默认压缩级别 6、OS=255）。Python `gzip.GzipFile(filename="", mtime=0, compresslevel=6)` 生成相同的 10 字节头。
- 官方 tar 头 magic 为 `ustar\0`、version `00`（Go `archive/tar` 的 USTAR 输出）。`pack_fpk.py` 显式使用 `tarfile.USTAR_FORMAT`，并对成员名执行 UTF-8、100 字节长度、路径段安全校验。
- 官方 fnpack 在 macOS 上构建时外层记录了构建者的 uid/gid/uname/gname（参考构建为 501/20、`hongfu/staff`）及构建时刻；Linux 原包记录 root/root。为了跨主机可复现，`pack_fpk.py` 统一写 uid=0、gid=0、uname=`root`、gname=`root`、mtime=0（可用 `--mtime` 显式覆盖）。
- 文件模式归一化：目录 0755；`cmd/` 下目录和普通文件一律 0755；外层 `config/`、图标、`manifest`、`app.tgz` 为 0644；`app/` 内文件按源文件是否带执行位归一为 0755/0644。

## 3. `manifest` 与 `checksum` 语义

原始审计包 `manifest`（`/Volumes/WD ssd/mac使用小技巧/.fpk-audit-266f97d4/outer/manifest`）关键字段：

```ini
appname               = fnosfpkexport
version               = 1.0.3
display_name          = FPK 导出器
desc                  = 把已安装的飞牛应用还原成 fnpack 工程并重新打包为 .fpk。支持应用列表、一键导出、自检、打包与下载。
source                = thirdparty
platform              = all
maintainer            = local
maintainer_url        = https://developer.fnnas.com
os_min_version        = 1.1.3100
desktop_uidir         = ui
desktop_applaunchname = fnosfpkexport.main
ctl_stop              = true
checkport             = false
checksum              = 1dcf893c4158f707f386d02b3cf7fa9e
```

`checksum` 的确定含义（三组独立验证）：

| 来源 | `app.tgz` 字节 | MD5(`app.tgz`) | 外层 manifest 的 checksum |
| --- | --- | --- | --- |
| 原始审计包 | 18,373 | `1dcf893c4158f707f386d02b3cf7fa9e` | `1dcf893c4158f707f386d02b3cf7fa9e` |
| 官方 fnpack 1.3.4 参考构建（临时工程副本，源 manifest 无 checksum） | 18,332 | `769778259fd34a5095a8059ac9ff68b1` | `769778259fd34a5095a8059ac9ff68b1` |
| `pack_fpk.py` 在临时工程副本上的构建 | 17,805 | `ecd04361ccfd6bea63610c6e77f9b4cc` | `ecd04361ccfd6bea63610c6e77f9b4cc` |

结论：

- 计算对象是 **压缩后的内层 `app.tgz` 字节**，不是解压后的 tar、不是 `app/` 文件树、不是外层 `.fpk`。
- 编码是 32 位小写十六进制 MD5。它是安装/打包完整性校验，不是抗碰撞签名；正式上架包的信任来自开发者证书签名，而不是这个 MD5。
- `fnpack` 只在 **外层归档里的 `manifest`** 追加或替换 `checksum`，不修改源工程里的 `manifest`。源 manifest 即使已有过期 `checksum = deadbeef`，输出外层也会被替换成正确的 `md5(app.tgz)`。
- 对齐格式为键名左对齐到 22 列后接 `= `，例如 `checksum              = <32位md5>`，位于 manifest 末尾。
- `pack_fpk.py` 会移除源 manifest 中已有的任意 `checksum` 行（避免重复），再追加一行正确值；源文件保持不变。

## 4. fnpack 1.3.4 CLI

官方 macOS arm64 二进制的实际帮助输出：

```text
Command-line utility for creating and packing application for fnOS.
Version 1.3.4

Usage:
  fnpack [command]

Available Commands:
  build       Build fpk file
  cert        Manage the local developer certificate used to sign fnOS app packages.
  create      Create an app project

Use "fnpack [command] --help" for more information about a command.
```

```text
Build command (fnpack build) will package the application source into an fpk file.

Usage:
  fnpack build [flags]

Examples:
  fnpack build
  fnpack build -d ./app
  fnpack build --key ./developer.key --cert ./developer.crt
  fnpack build --nosign

Flags:
      --cert string        Developer certificate file used to sign the package. Defaults to the imported developer certificate.
  -d, --directory string   Directory of the application source, defaults to current directory (default ".")
      --key string         Private key file used to sign the package. Defaults to the imported developer key.
      --nosign             Skip package signing. For local debugging only.
```

### 4.1 `build` 参数语义

| 参数 | 语义 / 约束 |
| --- | --- |
| `-d, --directory <path>` | fnpack 工程目录，缺省当前目录 `.`。不是输出目录。 |
| `--nosign` | 跳过签名，仅用于本地调试；官方文档明确说明这种包不能提交上架。 |
| `--key <path>` | 签名私钥路径；不指定时使用 `fnpack cert import` 导入的本地私钥。必须与 `--cert` 同时出现。 |
| `--cert <path>` | 开发者证书路径；不指定时使用已导入的本地证书。必须与 `--key` 同时出现。 |

实测错误/行为：

- `fnpack build --nosign --key K --cert C` → `Error: Packing failed. --nosign cannot be used with --key or --cert`（退出码 1）。
- `fnpack build --key K` → `Error: Packing failed. --key and --cert must be provided together`（退出码 1）。
- `fnpack build --key K --cert C`（路径不存在）→ `Error: Packing failed. Private key file not found.`（退出码 1）。
- 既不带 `--nosign` 也没有可用的已导入证书时，二进制提示 `no signing certificate configured; run cert import or use --nosign for local debugging`（退出码非 0）。
- `--nosign` 构建输出 `WARNING: Building an unsigned package for local debugging. Do not distribute or publish this package.`。
- 构建成功后在 **当前工作目录** 生成 `<appname>.fpk`（不是 `-d` 指定的工程目录），例如 `fnosfpkexport.fpk`。
- 官方 fnpack 会重新生成 `app.tgz`；在工程根放一个假的 `app.tgz` 不会被采用。

### 4.2 `cert` 子命令与签名产物

```text
fnpack cert status
fnpack cert import -key ./developer.key -crt ./developer.crt
fnpack cert import -crt ./developer.crt
```

- `cert import` 使用 `-key` 和 `-crt`（注意证书参数是 `-crt`，不是 `--cert`）。首次导入必须同时提供私钥和证书；只更新同一私钥对应的证书时可只给 `-crt`。
- 官方文档说明签名包由 fnpack 自动生成 `META-INF/signature.json`、`META-INF/checksums.json`、`META-INF/developer.crt`，不需要也不应手工伪造。二进制字符串还显示签名格式标识 `FNPACK-SIGNATURE-V1`，并要求 RSA 私钥至少 2048 位、证书与私钥匹配、证书允许数字签名用途等本地检查。
- 本次没有开发者证书，未伪造或实测签名包；以上签名产物来自官方文档，证书约束来自官方文档与二进制字符串。`pack_fpk.py` 生成的是与 `--nosign` 对应的 **无签名本地调试包**，不包含 `META-INF/`。

## 5. `platform` 合法值

- 官方 [Manifest 文档](https://developer.fnnas.com/docs/core-concepts/manifest/) 列出：`x86`、`arm`、`all`；`all` 仅适用于不含特定架构二进制的应用。
- fnpack 1.3.4 实际校验更宽：二进制字符串和实测报错均为 `x86, arm, loongarch, risc-v, or all. Default is x86`。实测把 `platform` 改为 `windows`，fnpack 退出码 1 并给出同一错误。
- 缺省值：manifest 省略 `platform` 时按 `x86` 处理。
- 本项目原包与优化工程均为 `platform = all`。项目只包含 Bash、Python 标准库、HTML/CSS/PNG，不随包携带架构相关二进制，因此 `all` 与事实一致；若以后内置 x86/ARM 专用二进制，应改成对应平台或拆分发布。

## 6. `config/privilege` 与运行身份

原包和原工程均为：

```json
{
  "defaults": {
    "run-as": "root"
  },
  "username": "fnosfpkexport",
  "groupname": "fnosfpkexport"
}
```

`app/config/privilege` 是 `app/` payload 中保留的副本，外层 `config/privilege` 是安装时的正式声明，两者内容一致。

官方 [应用权限文档](https://developer.fnnas.com/docs/core-concepts/privilege/) 的约定：

- `defaults.run-as` 可取 `package` 或 `root`。
- `package`：应用以专用包用户运行，是最小权限推荐模式；`username`/`groupname` 省略时由 `manifest.appname` 推导。
- `join-groups`（可选数组）将包用户加入 `video`、`render` 等额外系统组；它仍是包用户，不是 root。
- `root`：仅当生命周期脚本确实需要特权准备任务时使用；长期运行、对外提供访问的进程应尽量通过 `runuser -u "$TRIM_USERNAME" -- ...` 等方式降权到包用户。
- 原包选择 root 与其功能相关：原 `cmd/main` 直接以当前用户启动 `server.py`，且服务需要读取 `/var/apps`、执行/下载 `fnpack`、写导出目录。若改为 `package`，需要同时核对 `/var/apps` 读取权限、`/tmp/fnpack` 或缓存目录可写/可执行权限、导出目录权限；否则会出现“包能装但导出失败”。
- 官方环境变量区分：`TRIM_USERNAME`/`TRIM_GROUPNAME`/`TRIM_UID`/`TRIM_GID` 是专用应用用户；`TRIM_RUN_USERNAME`/`TRIM_RUN_GROUPNAME`/`TRIM_RUN_UID`/`TRIM_RUN_GID` 是当前脚本实际执行身份。root 模式下两者可能不同。
- fnpack 1.3.4 会校验 `username`/`groupname` 字符集（字母、数字、`-`、`_`、`.`，且首尾为字母或数字）；`config/privilege`、`config/resource` 必须是合法 JSON。

## 7. 统一网关与 Socket 约定

原工程 `app/ui/config`：

```json
{
  ".url": {
    "fnosfpkexport.main": {
      "title": "FPK 导出器",
      "icon": "images/icon_{0}.png",
      "type": "iframe",
      "protocol": "",
      "gatewayPrefix": "/app/fnosfpkexport",
      "gatewaySocket": "app.sock",
      "url": "/app/fnosfpkexport",
      "allUsers": false,
      "control": {
        "accessPerm": "readonly"
      }
    }
  }
}
```

官方 [统一网关文档](https://developer.fnnas.com/docs/core-concepts/gateway-registration/) 的规则：

- `gatewayPrefix`：使用 `/app/{appname}` 或 `/app/{appname}/{customPath}`；应稳定、URL 安全、避免点号。本项目为 `/app/fnosfpkexport`。
- `gatewaySocket`：只写 Socket 文件名，例如 `app.sock`；实际路径是已安装应用的 `target` 目录，即 `/var/apps/fnosfpkexport/target/app.sock`，脚本中对应 `${TRIM_APPDEST}/app.sock`。
- 使用统一网关时，入口的 `protocol` 与 `port` 被忽略，不参与路由；由 `gatewayPrefix` + `gatewaySocket` 决定。
- 用户访问 `/app/fnosfpkexport` → fnOS 网关校验 NAS 登录会话 → 转发到 `${TRIM_APPDEST}/app.sock` 的 Unix Socket。HTTP 与 WebSocket 都应留在声明的 `gatewayPrefix` 下，可复用同一个 Socket。
- 网关转发时注入可信身份 Header：`X-Trim-Userid`（UID，如 `1000`）、`X-Trim-Isadmin`（`true`/`false`）、`X-Trim-Username`（如 `admin`）。网关只确认已登录，不负责业务权限；管理接口仍需应用自己检查管理员身份，不能信任客户端自报的用户 ID。
- `allUsers=false` 且 `control.accessPerm=readonly` 的入口配置表示：普通用户看不到入口，管理员只读可见、不能在应用设置中改可见性（官方 [应用入口文档](https://developer.fnnas.com/docs/core-concepts/app-entry/)）。

原实现对应行为：

- `cmd/main` 启动 `server.py` 时设置 `SOCKET_PATH="${TRIM_APPDEST}/app.sock"`、`TRIM_APPDEST`、`FPK_EXPORT_DIR="${TRIM_PKGVAR}/export"`；PID 和日志位于 `${TRIM_PKGVAR}/app.pid`、`${TRIM_PKGVAR}/app.log`，停止时删除 `${TRIM_APPDEST}/app.sock`。
- `app/server.py` 用标准库 `UnixStreamServer`（`ThreadingMixIn`）监听 `SOCKET_PATH`，缺省回退 `${TRIM_APPDEST}/app.sock`；原代码还会 `os.chmod(sock_path, 0o666)`。0666 对 Socket 偏宽，安全加固时应按网关运行用户/组收紧，但 Socket 必须位于 `target/` 且与 `gatewaySocket` 同名。
- 原 `server.py` 会剥离开头的 `/app/fnosfpkexport` 前缀再路由到 `/`、`/api/...`；网关转发的请求路径可能带该前缀，所以保留此前缀兼容逻辑很重要。
- 原 `cmd/main` 探测 `/var/apps/python312/target/bin/python3`、`/var/apps/python311/target/bin/python3`、`/usr/bin/python3`、`python3`。官方 [运行时文档](https://developer.fnnas.com/docs/core-concepts/runtime/) 建议需要 Python 时在 manifest 声明 `install_dep_apps=python312` 并将 `/var/apps/python312/target/bin` 加入 `PATH`；原 manifest 没有声明 `install_dep_apps`，依赖设备已有 Python。若目标设备不保证有 python3，应在优化版 manifest/运行说明中补充运行时依赖。

## 8. 可复现打包器 `patches/pack_fpk.py`

### 8.1 用法

从工作区根目录执行：

```bash
python3 fnosfpkexport-optimized/patches/pack_fpk.py \
  fnosfpkexport-optimized/project \
  -o fnosfpkexport-optimized/dist/fnosfpkexport-1.1.0.fpk
```

- `project`：fnpack 工程目录（只读）。缺省输出为当前目录 `./<appname>.fpk`。
- `-o/--output`：输出 `.fpk` 路径；父目录不存在会自动创建；输出必须是 `.fpk` 后缀。
- `--mtime`：可选固定 Unix 时间戳，默认 `0`。
- 成功时标准输出两行：`output=<绝对路径>`、`sha256=<64位小写十六进制>`；退出码 0。校验失败时标准错误输出 `pack_fpk: error: ...`，退出码 1，不留下半成品输出。
- 也可作为模块导入：`from pack_fpk import pack_project, PackError`，返回 `output`、`sha256`、`app_tgz_md5`、`appname`、`version`、`size`。

### 8.2 构建规则

1. 校验工程目录、`app/`、`cmd/`、`config/`、`wizard/` 均为真实目录（拒绝符号链接目录）；校验 `manifest`、`ICON.PNG`、`ICON_256.PNG` 为真实普通文件，PNG 必须含 8 字节 PNG 签名。
2. 解析并校验 `manifest`：UTF-8、`key = value`、无重复键；`appname` 3–32 字符且首尾字母数字；`version` 为 `x.y.z` 可带后缀；`display_name`/`desc`/`source` 非空；`platform` 属于 `x86/arm/loongarch/risc-v/all`（缺省 x86）；若声明 `desktop_uidir` 则 `app/<uidir>` 必须存在且为安全相对路径；若同时声明 `desktop_applaunchname`，必须在 `app/<uidir>/config` 的 `.url` 中有对应入口。
3. 校验 `config/privilege` 与 `config/resource` 为 JSON 对象；`defaults.run-as` 为 `root` 或 `package`；`username`/`groupname` 为字符串；`join-groups` 为非空字符串数组。
4. 校验 9 个生命周期脚本都存在且为真实普通文件：`main`、`install_init`、`install_callback`、`upgrade_init`、`upgrade_callback`、`uninstall_init`、`uninstall_callback`、`config_init`、`config_callback`。
5. 递归收集 `app/`：深度优先按名称排序，跳过 `__pycache__/`、`*.pyc`、`*.pyo`、`demo.fpk`、`.DS_Store`；拒绝符号链接、设备/FIFO 等特殊文件；要求至少有一个可打包普通文件。
6. 生成内层 `app.tgz`：gzip(level 6, mtime=0, 无文件名) + USTAR；成员为 `app/` 内容相对路径，uid/gid 0、`root:root`、mtime 固定、目录 0755、文件按执行位归一 0755/0644；无重复成员。
7. 计算 `app_md5 = md5(app_tgz 字节)`，只修改外层 manifest 文本：删除旧 `checksum` 行，追加对齐的 `checksum              = <app_md5>`。
8. 生成外层 gzip-tar：成员顺序为 `app.tgz` → `cmd/` 及其条目（全部 0755）→ `config/` 及其条目（目录 0755、文件 0644）→ 排序后的 `ICON*.PNG`（0644）→ `manifest`（0644）→ `wizard/` 及其条目（目录 0755、文件按执行位归一）；空 `wizard/` 也会写入目录条目。无裸 `app/` 成员，无重复成员。
9. 先在内存中构造完整外层字节，再写入输出目录的临时文件、`fsync`、`chmod 0644`、`os.replace` 原子落盘；异常清理临时文件。

### 8.3 确定性与限制

- 确定性来源：排序遍历、固定 uid/gid/uname/gname、固定 mtime、gzip mtime=0 且 filename 为空、固定压缩级别、固定文件模式归一、无主机信息（不写构建者用户名/路径/时间）。同一输入、同一 Python/zlib 环境下重复构建字节一致。
- 该打包器面向本项目的普通 fnpack 工程布局（`app/`、`cmd/`、`config/`、`wizard/`、`manifest`、`ICON*.PNG`）；不实现 Docker 工程额外检查、wizard 字段级 schema 校验、i18n 完整性校验、开发者证书签名或 `META-INF` 生成。
- 输出是**无签名本地调试包**，与 `fnpack build --nosign` 同类；正式上架应由官方 fnpack 1.3.4 + 有效开发者证书重新签名打包。未在真实 fnOS 设备上执行安装测试（当前环境只有 macOS 与官方参考二进制）；结构与官方参考构建逐成员核对一致，并用系统 `gzip -t`/`tar -tzf` 验证可读。

## 9. 测试记录

测试使用 `/tmp/pack-fpk-final.*` 下的工程临时副本，未改动 `fnosfpkexport-optimized/project` 或 `.fpk-audit-266f97d4`。测试快照时工程 manifest 为 `version = 1.1.0`、`cmd/main` 2,875 字节（其他协作者可能在之后继续修改工程，最终构建的哈希以实际源文件为准）。

```text
output=/tmp/pack-fpk-final.foMssy/dist/fnosfpkexport-1.1.0.fpk
sha256=9e15442bd2746789b36ee5b8fc616a0836d134c0be2d1e3eb198b52491749559
```

验证结果：

- 构建前后对副本全部文件做 SHA-256 清单，`diff` 完全一致：源工程未被修改；源 manifest 未写入 `checksum`。
- 连续两次构建 `cmp` 字节一致，SHA-256 均为 `9e15442bd2746789b36ee5b8fc616a0836d134c0be2d1e3eb198b52491749559`。
- 外层 18 个成员、18 个唯一路径；顺序 `app.tgz, cmd, 9 个 cmd 文件, config, config/privilege, config/resource, ICON.PNG, ICON_256.PNG, manifest, wizard`；所有成员 uid=gid=0、`root:root`、mtime=0；`cmd` 下所有目录/文件模式 0755。
- 内层 `app.tgz` 17,805 字节，MD5 `ecd04361ccfd6bea63610c6e77f9b4cc`；10 个成员、10 个唯一路径；gzip 头 `1f8b08000000000000ff`；无重复 `config/`；所有成员 uid=gid=0、`root:root`、mtime=0；`server.py`、UI 文件内容与副本 `project/app` 一致。
- 外层 manifest 末行 `checksum              = ecd04361ccfd6bea63610c6e77f9b4cc`，与内层 `app.tgz` 的 MD5 完全一致。
- 系统 `gzip -t` 通过；`tar -tzf` 正常列出 18 个外层路径。
- 污染/边界副本测试：加入 `app/__pycache__/server.cpython-39.pyc`、`app/ui/__pycache__/x.pyc`、`app/stray.pyc`、`app/demo.fpk`、`app/.DS_Store`、`wizard/install.json`、`wizard/sub/extra.txt`，将 `cmd/install_init` 改为 0644，并在源 manifest 追加过期 `checksum = deadbeef`。构建后内层仍只有 10 个原始路径（垃圾全部剔除），外层包含 wizard 文件且 `cmd/install_init` 仍为 0755、`wizard/install.json` 为 0644，外层 manifest 只保留一条正确的 `checksum`。
- 负向校验测试（均退出码 1、无输出文件）：缺 `manifest`、`platform=windows`、缺 `cmd/main`、`app/` 内符号链接、非法 `config/privilege` JSON、`run-as=admin`、伪造 `ICON.PNG`、输出后缀 `.zip`、`desktop_applaunchname` 无对应入口。

## 10. 后续构建命令

工程定稿后，从工作区根目录执行：

```bash
python3 fnosfpkexport-optimized/patches/pack_fpk.py \
  fnosfpkexport-optimized/project \
  -o fnosfpkexport-optimized/dist/fnosfpkexport-1.1.0.fpk
```

需要正式签名/上架时，改用官方 fnpack 1.3.4 并提供开发者证书，例如 `fnpack build --key /path/developer.key --cert /path/developer.crt -d <project>`，或先 `fnpack cert import` 后直接 `fnpack build -d <project>`。
