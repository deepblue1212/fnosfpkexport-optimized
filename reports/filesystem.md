# 文件系统安全与健壮性审计报告

- 任务：`task-2`（`fs-audit`）
- 审计对象：`.fpk-audit-266f97d4/outer/app/server.py`（972 行，Python 3.8+ 标准库实现）
- 约束：原始源码与项目代码保持只读；验证仅在隔离临时目录进行；交付物仅本报告。
- 威胁模型：本机低权限用户可通过 `0666` Unix socket 调用接口；运行中的应用可修改自身安装目录；`fnpack` 与导出进程可能以更高权限运行；默认导出目录与工具缓存位于共享 `/tmp`。

## 1. 结论摘要

| ID | 级别 | 问题 | 关键位置 |
| --- | --- | --- | --- |
| F-01 | Critical | `desktop_uidir` 未校验，绝对路径或 `..` 可把生成的 `config`/`images` 写到工程外；保留的符号链接同样可把写入带出工程 | `server.py:495-519`、`389-410` |
| F-02 | Critical | 导出对已存在工程先 `rmtree` 再原地创建；`outdir/name` 为目录符号链接时删除被静默跳过，随后沿链接向外部目录写入 | `server.py:419-436`、`454-493` |
| F-03 | High | 应用名校验四处不一致：`api_build`/`api_download`/`api_diag` 接受 `.` 与 `..`，可越出导出根或应用根；`api_export` 校验较严但仍接受符号链接应用目录 | `server.py:684-723`、`785-827` |
| F-04 | High | 下载跟随 `.fpk` 符号链接和特殊文件，整文件读入内存，无大小上限与流式发送 | `server.py:709-723`、`876-884` |
| F-05 | High | `copy_tree_safe` 保留悬空、绝对、越界符号链接；`target` 根链接被 `realpath` 解引用；顶层元数据/目录使用 `copy2`/`copytree`，未过滤 FIFO/socket/设备且存在 TOCTOU | `server.py:279-343`、`414-445` |
| F-06 | High | 固定共享 `/tmp` 路径、无完整性校验自动下载可执行文件、`fnpack` 经 shell/PATH 解析、默认权限与 `0666` socket 过宽 | `server.py:28`、`538-557`、`643-651`、`886-893` |
| F-07 | High | 导出与打包非原子，先删旧产物；同工程并发 export/build/download 会互删、读到半成品或截断文件 | `server.py:419-422`、`595-640`、`684-723`、`889-893` |
| F-08 | Medium | 扫描预算用墙钟且只在目录间检查，截断标记在 `limit < 命中数 <= 500` 时为 `False`；全盘扫描与并发扫描缺少隔离 | `server.py:229-276`、`674-681` |
| F-09 | Medium | 子进程输出无界缓冲、超时仅杀直接子进程；manifest/i18n/目录列表/`dir_size` 等读取与遍历缺少上限 | `server.py:31-40`、`48-83`、`145-167`、`618-640`、`795-826` |
| F-10 | Medium | `copy2` 保留包括 setuid/setgid 在内的模式位；目录元数据未保留；`copy_tree_safe` 部分失败静默跳过并误报 skipped 原因 | `server.py:293-343` |

## 2. 隔离夹具验证结果

使用临时目录导入原始模块并替换 `fnpack` 探测函数，未触碰项目代码。实际输出：

```text
export .. -> 400
download .. -> 200 b'PARENT_LEAK'
diag .. -> 200 True PARENT_MANIFEST [{'dir': '.../apps/../i18n', 'files': ['zh-CN.json']}]
build .. accepted -> 200 parent.fpk exists after? False
download symlink .fpk -> 200 b'SECRET'
export into symlink outdir/name: islink? True victim manifest? True
uidir absolute: outside config? True outside images dir? True
cmd dangling symlink write outside? True mode= 0o755
list_apps hides extlink? True
api_export follows APPS_ROOT symlink? False leak copied? True   # 导出复制成功，校验结果 ok=False
copy_tree_safe skipped= [] dangling lexists? True escape_dir link? True
scan hits= 40 truncated= False
scan_roots respects APPS_ROOT? False -> ('/var/apps', '/tmp', '/var/tmp', '/usr/trim/var')
```

## 3. 详细发现与修复方向

### F-01 `desktop_uidir` 路径穿越与符号链接写穿（Critical）

`export_app` 从 manifest 读取 `desktop_uidir` 后只做 `unquote`：

- `ui_dir = os.path.join(appdir, uidir_now)`，`uidir_now` 为绝对路径时 `join` 直接丢弃 `appdir`；为 `../../..` 时向工程外逐级穿越。
- `os.makedirs(os.path.join(ui_dir, "images"), exist_ok=True)` 与 `write_text(ui_cfg, ...)` 会在工程外创建目录和 `config` 文件，随后图标复制继续写入该外部目录。
- `verify_project` 同样用未校验的 `uidir` 拼接 `app/<uidir>`，校验也可被指向外部路径。
- 即使 `uidir` 是普通相对名，`copy_tree_safe` 保留的目录/文件符号链接仍可让 `proj/app/<uidir>` 指向外部；`ui_cfg` 为悬空链接时 `os.path.isfile` 为假，`write_text` 会沿链接创建外部目标。

修复：把 `desktop_uidir` 当纯数据字段校验，只接受相对、无 `.`/`..`/空段/反斜杠/NUL 的路径；拼接后用规范根做包含检查；创建目录与文件全程使用 `dir_fd` + `O_NOFOLLOW`，目标已存在即报错或走原子替换，不沿悬空链接写入。`verify_project` 复用同一校验器。

### F-02 原地导出跟随工程符号链接并破坏旧版本（Critical）

- `if os.path.exists(proj): shutil.rmtree(proj, ignore_errors=True)` 对目录符号链接会抛错，但 `ignore_errors=True` 吞掉；随后 `os.makedirs(proj, exist_ok=True)` 沿链接成功，`copytree(dirs_exist_ok=True)`、`copy2`、`write_text` 全部写入链接目标目录，可覆盖其中同名文件。
- `outdir` 的任意祖先组件为符号链接时同样不设防；`rmtree` 可删除链接目标中的真实工程树。
- `rmtree` 的局部失败被吞掉后，旧目录残留的符号链接/文件会与新内容混合，后续 `copy2`/`open("w")` 可能跟随残留链接。
- 旧工程先删除、新工程未校验就对外可见；异常、校验失败或进程中断留下半成品，原可用版本已经丢失。

修复：规范并 `lstat` 校验 `outdir`；不再原地删除活动工程。每次导出写入同文件系统下全新 `0700` 暂存目录，完成校验与打包后再原子发布（见第 4.4 节）。

### F-03 应用名校验不一致（High）

| 接口 | 现有校验 | 结果 |
| --- | --- | --- |
| `api_export` | 空、含 `/`、`.`、`..` 返回 400 | 驳回点段，但 NUL 触发 `ValueError` 变 500；仍接受指向应用根外的目录符号链接 |
| `api_build` | 仅空或含 `/` 返回 400 | `.` 指向导出根；`..` 指向导出根的父目录；可删除父目录顶层全部 `*.fpk` 并对其运行 `fnpack` |
| `api_download` | 仅空或含 `/` 返回 400 | `.`/`..` 可列出并下载导出根或父目录最新 `*.fpk`；符号链接目录同样被接受 |
| `api_diag` | 仅空或含 `/` 返回 400 | `.`/`..` 读取应用根或其父目录的 `manifest` 与 `i18n`，并回显绝对路径、目录列表和解析后的显示名 |

`list_apps` 在 `server.py:201` 排除了应用根下的符号链接，但 `api_export`/`api_diag` 只用 `os.path.isdir`，二者策略不一致。夹具中 `apps/extlink -> extapp` 被列表隐藏，却可被 `api_export` 解引用并把外部 `target/leak.txt` 复制进工程。

修复：建立唯一入口校验器 `validate_name()`，四个接口与内部函数全部调用；采用 ASCII 白名单，显式排除 `.`/`..`、NUL、斜杠、反斜杠、控制字符。对源应用目录与目标工程目录使用规范根 + `lstat`，最终组件为符号链接或非目录直接报错，不依赖 `realpath` 放行链接目标。

### F-04 下载越界读取、特殊文件阻塞与内存放大（High）

- `cand` 仅按文件名后缀筛选，未检查 `lstat`/`fstat` 是否为普通文件；夹具中 `out/foo/evil.fpk -> secret.txt` 返回 `200 SECRET`。攻击者可在可写目录放指向任意可读文件的 `.fpk` 链接。
- `os.path.getmtime` 与 `open` 均跟随符号链接；候选为悬空链接时排序阶段抛错变 500，为 FIFO 时 `open` 可永久阻塞请求线程，为目录时 `open` 抛 `IsADirectoryError`，为设备时读取语义取决于设备。
- `fh.read()` 把整个包读入内存，响应层再按 `len(body)` 整包发送；并发下载大包会成倍占用内存并拖住无上限线程。
- `Content-Disposition` 直接拼接未清洗文件名，带引号/CR/LF 的文件名可破坏响应头。

修复：从受信目录 fd 出发，以 `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` 打开候选，`fstat` 确认普通文件、属主、大小上限后再响应；先持有 fd 再发头，按 64 KiB 分块流式写出。候选筛选只接受 `lstat` 普通文件且限制文件名白名单，响应头使用安全编码。

### F-05 源树符号链接、特殊文件与 TOCTOU（High）

1. `export_app` 对 `manifest`/`ICON*.PNG` 用 `shutil.copy2`（默认解引用源链接）；`cmd`/`config`/`wizard` 若为目录符号链接，`copytree(symlinks=True)` 仍会解引用根链接并把外部目录内容复制进来。`target` 更直接：`copy_tree_safe(os.path.realpath(target), appdir)` 先把根链接解析为真实路径。夹具中应用根链接的 `target/leak.txt` 已被复制。
2. `cmd`/`config`/`wizard` 直接使用 `shutil.copytree`，仅 `target` 走 `copy_tree_safe`；这些目录中的 socket/FIFO/设备节点会令 `copy2` 阻塞或抛错，异常向上冒泡成 500 并留下半成品。
3. `copy_tree_safe` 文档声称跳过“失效软链”，实际对目录链接与文件链接都无条件 `os.symlink(os.readlink(sp), ...)`，只把 `symlink` 调用失败记入 `skipped`。夹具中悬空链接与指向 `/etc` 的目录链接均被保留且 `skipped=[]`。
4. 保留的链接保持原样：绝对路径链接、逃出源码根或工程根的相对链接、悬空链接、自引用环都会进入工程；下游 `fnpack` 若解引用会把宿主机文件打入包或访问包外路径。`dir_size` 与 `verify_project` 的 `isfile`/`isdir` 对链接采取不同跟随策略，统计与校验结果不一致。
5. `copy_tree_safe` 先 `lstat` 再按路径 `shutil.copy2`/`readlink`；源应用用户可在窗口内把普通文件换成符号链接或 FIFO，导致复制外部文件或阻塞。`os.walk` 基于路径递归，目录在列举后被替换为符号链接时仍可能进入外部目录。目标路径的 `os.makedirs(exist_ok=True)` 与 `copy2` 也跟随已有目录/文件链接。
6. 目录链接分支不先移除已存在的目标项，文件链接分支会先 `os.remove`；两分支行为不一致，残留目标存在时目录链接被记入 `skipped`。

修复：对所有顶层元数据先 `lstat` 并要求普通文件或真实目录（目录链接可解析后校验仍在 `APPS_ROOT` 内，最稳妥是直接驳回）；全部目录使用同一 fd 相对、`O_NOFOLLOW` 的复制器。符号链接仅在目标为相对路径、规范化后仍位于源根内且目标存在时保留，其余（绝对、越界、悬空）跳过并记录原因；或者统一打包为普通文件。

### F-06 共享临时路径、工具供应链与权限（High）

- `FNPACK_LOCAL = "/tmp/fnpack"` 为固定可预测路径。`urlretrieve(url, FNPACK_LOCAL)` 直接写最终路径，已有符号链接会被跟随；先创建链接可把写入与 `chmod 0755` 引向服务可写的其他文件。下载中断留下半成品；两请求并发下载会互相覆盖，一边 `chmod`/执行、一边继续写，产生 `ETXTBSY` 或执行损坏文件。
- 自动下载仅依赖 HTTPS，没有固定 SHA-256/签名校验；`fnpack --help` 失败后文件仍留在原地并可执行。`ensure_fnpack` 还会被 `/api/apps`、`/api/meta` 等只读 GET 触发下载与执行。
- `sh()` 对字符串命令使用 `shell=True`；`ensure_fnpack` 用 `command -v fnpack` 后经 shell 执行 `fnpack`，PATH 可控时存在命令劫持。`fnpack_caps` 缓存无锁且仅以工具路径为键，不感知文件替换或版本变化。
- `CTX.outdir` 默认 `/tmp/fnos-fpk-export`，创建失败也回退同一路径。若服务启动前被预建为符号链接或他人拥有的目录，导出会向该目录写入并被对方读取、替换。目录以默认 umask 创建，权限过宽。
- `serve` 在 `os.path.exists(sock_path)` 后直接 `unlink`：普通文件会被删除，目录令启动失败，悬空链接因 `exists=False` 进入 `bind` 失败；随后 `chmod 0666` 让任意本机用户调用导出、构建、下载、全盘扫描与日志接口。

修复：工具安装到服务独占 `0700` 目录，临时文件用 `O_CREAT|O_EXCL|O_NOFOLLOW` 或 `mkdtemp`，校验固定 SHA-256 后 `fsync` + `os.replace` 原子发布；全程用绝对路径与参数列表，禁用 shell；以全局锁实现 single-flight。导出根改为服务私有持久目录（如 `/var/lib/fnosfpkexport` 或 `TRIM_APPDEST` 下状态目录），`0700`、显式属主校验、`umask 077`。socket 放在私有目录，按 fnOS 网关用户设置 `0600` 或 `0660`+专用组；仅当 `lstat` 确认是本人拥有的旧 socket 时清理，普通文件/链接直接报错。

### F-07 非原子发布与并发竞态（High）

- 同工程两次导出会同时对同一目录 `rmtree`/复制，出现 `ENOENT`、混合文件或一方删除另一方正在写的内容。
- 导出与构建并发：`fnpack` 读取被删除或半写入的工程树，产物可能缺文件或失败。
- `build_fpk` 先删除工程顶层全部 `*.fpk`，再运行最长 1800 秒的构建；失败也丢失旧包。成功后按 `getmtime` 选“最新” `.fpk`，未验证其由本次构建生成、未验证为普通文件；并发构建可互相删除/覆盖，甚至把目录或符号链接当成功产物。
- 构建与下载并发：构建先删旧包，下载的 `listdir`→`getmtime`→`open` 任一步都可能遇到文件消失（500）；若打开的是正在写入的新包，可返回截断内容却仍声称 `200` 与当时长度。
- `ThreadingMixIn` 无并发上限，`CTX.logs` 的追加/切片与序列化也无锁，并发请求下日志可能丢失或快照不一致。

修复：同工程变更用每名称锁串行化，工具下载与能力探测用全局锁；写入全新暂存目录，构建也在暂存快照中进行，成功并验证普通文件后以唯一代号 `os.replace` 发布；用原子替换的当前版本指针让读请求一次解析到不可变路径并立即持有 fd。旧代号仅在无读者或宽限期后回收。

### F-08 扫描正确性、范围与资源占用（Medium）

- `find_fpk_files` 收集命中后才 `hits[:limit]`，`truncated` 仅在超时或 `len(hits) > 500` 时置真。夹具 50 个文件、`limit=40` 返回 40 条且 `truncated=False`，遗漏未被告知。
- 预算用 `time.time()` 墙钟，时钟回拨会延长扫描；检查只发生在每个目录开始处，单个超大目录的 `os.walk` 先完整收集 `filenames` 并逐项 `stat`，期间可远超预算。
- `os.walk` 默认吞掉权限/IO 错误，不完整结果也标记 `truncated=False`；用 `os.stat` 跟随文件链接且不校验普通文件，FIFO/目录/链接目标都可能被列为命中。
- 剪枝用 `dirpath.split(os.sep)` 对任一路径组件精确匹配 `dev`、`proc`、`.git` 等，合法业务目录名也会被误剪；`full=True` 从 `/` 遍历并跨挂载点，可进入网络卷、快照与所有用户目录。
- `scan_roots(False)` 忽略 `APPS_ROOT` 覆盖值，固定扫描 `/var/apps`、`/tmp`、`/var/tmp`、`/usr/trim/var` 与 `/vol1..6` 的固定子目录。
- `/api/scan` 无 single-flight、无并发配额；多请求可同时全盘遍历。返回所有绝对路径、mtime、size，扩大本地信息暴露。

修复：改用 `time.monotonic()`；用自管 `os.scandir` 栈流式遍历，逐项检查截止时间与最大访问条目数；`lstat` 仅收普通文件；只在进入前按目录名剪枝并校验根为真实目录；维护大小 `limit` 的有界堆；截断标志覆盖超时、条目上限、结果被截断和遍历错误。默认根包含配置的 `APPS_ROOT`；全盘模式仅显式启用并限制允许挂载点/文件系统类型；扫描任务 single-flight、结果短期缓存，并在响应中标注完整性。

### F-09 资源上限与子进程健壮性（Medium）

- `sh()` 用 `subprocess.run(..., stdout=PIPE)` 把全部输出保存在内存，返回后才截取最后 4000 字符；异常 `fnpack` 可产生巨量日志耗尽内存。
- 超时只杀直接子进程；`fnpack` 派生的子进程仍持有管道时，父进程读取端可能继续阻塞，超时并非硬上界。字符串命令经 shell 还多一层子进程。
- `read_text` 无大小限制，`load_i18n` 可读取多个候选 JSON 并完整解析；`api_apps` 对每个应用多个字段重复调用 `load_i18n`。`api_diag` 的 `sorted(os.listdir(d))` 先加载整目录再取前 20。
- `dir_size` 无时间/条目预算，`list_apps` 每次请求对每个 `target` 实路径遍历；`target` 链接指向大目录时造成高 IO。`export_app` 无文件数、总字节、深度、剩余磁盘配额，硬链接会被展开重复计数与复制。

修复：子进程以参数列表、`shell=False`、`start_new_session=True` 启动；后台线程持续排空管道并仅保留有界尾缓冲；超时先向进程组 `SIGTERM`，宽限后 `SIGKILL`，等待读线程结束。为 manifest/i18n 设置读取上限（例如 manifest 1 MiB、单 i18n 2 MiB）并检查 `limit+1`；目录列表用 `scandir` 边取边截断；复制设置最大深度、文件数、单文件与总量配额，按实际读取字节计数并预留/检查 `statvfs` 空间；目录统计设置预算或缓存。

### F-10 模式位、元数据与错误记录（Medium）

- `shutil.copy2`/`copytree` 会保留 `stat.S_IMODE`，其中包含 setuid/setgid/sticky。若导出进程以高权限运行且目标文件系统允许，来自应用目录的特殊模式位会复制到导出树，后续打包可能继续携带。
- `copy_tree_safe` 自建目录只保留默认模式/时间，不保留目录权限与时间；`copy2` 对文件保留模式/时间但丢弃属主、ACL、xattr，跨工具行为不一致。
- `copy_tree_safe` 中 `os.makedirs(out_root)` 失败直接 `continue`，文件 `lstat` 失败直接 `continue`，两者均不计入 `skipped`；日志把 `skipped` 统称为“非普通文件”，实际也包含链接创建失败与普通文件复制失败。

修复：复制普通文件时由服务属主创建新文件，显式 `fchmod` 到清洗后的权限（如 `stat.S_IMODE(st.st_mode) & 0o777`，并清除 setuid/setgid/sticky），再按需设置时间；目录显式 `0700` 起步。统一记录 `{rel, reason}` 的跳过/失败清单，致命配额或 IO 错误中止并清理暂存目录。

## 4. 推荐设计（Python 3.8 兼容）

以下 API 均存在于 Python 3.8；不使用 3.9+ 的 `os.pidfd_open` 或 3.10+ 的 `realpath(strict=True)`。实现面向 fnOS/Linux，使用 `dir_fd`、`O_NOFOLLOW`、`O_DIRECTORY`、`O_CLOEXEC`。

### 4.1 统一名称与包含校验

```python
import os, re, stat

NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")

def validate_name(raw):
    name = (raw or "").strip()
    if not NAME_RE.fullmatch(name) or name in (".", ".."):
        raise ValueError("invalid app name")
    return name

def real_dir_under(root, name, must_exist=True):
    root_real = os.path.realpath(root)
    path = os.path.join(root_real, validate_name(name))
    if os.path.lexists(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ValueError("not a real directory")
    elif must_exist:
        raise ValueError("missing directory")
    if os.path.commonpath([root_real, os.path.realpath(path)]) != root_real:
        raise ValueError("path escapes root")
    return path
```

`api_export`、`api_build`、`api_download`、`api_diag` 以及内部 `export_app`/`build_fpk` 全部复用；对新建子路径，先校验父目录真实、无链接，再以 `O_EXCL` 创建。

### 4.2 `desktop_uidir` 与 fd 相对读写

```python
def safe_uidir(raw):
    value = unquote(raw).strip()
    if not value or "\\" in value or "\x00" in value or value.startswith("/"):
        raise ValueError("invalid desktop_uidir")
    parts = value.split("/")
    if any(p in ("", ".", "..") or p.startswith(".") for p in parts):
        raise ValueError("invalid desktop_uidir")
    return "/".join(parts)

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
NEW_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

def open_dir_beneath(root_fd, rel):
    fd = os.dup(root_fd)
    try:
        for part in rel.split("/"):
            nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise

def open_regular_beneath(root_fd, rel):
    parts = rel.split("/")
    parent = open_dir_beneath(root_fd, "/".join(parts[:-1])) if len(parts) > 1 else os.dup(root_fd)
    try:
        fd = os.open(parts[-1], READ_FLAGS, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        return fd, st
    except BaseException:
        os.close(fd)
        raise
```

写生成文件时，用 `open_dir_beneath` 取得 `ui` 目录 fd，再以 `NEW_FILE_FLAGS` 和 `0o600` 调用 `os.open("config", ..., dir_fd=ui_fd)`；`images` 用 `os.mkdir("images", 0o700, dir_fd=ui_fd)` 创建，目标已存在直接报错。替换文件时在同目录写唯一临时名，`flush`+`fsync` 后 `os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)`；`os.replace` 替换链接项本身，不跟随最终链接。

### 4.3 安全复制器 `copy_tree_safe`

递归函数接收 `(src_fd, dst_fd, rel, depth)`，对每个条目仅通过 fd 操作：

1. `st = os.stat(name, dir_fd=src_fd, follow_symlinks=False)`；超过深度/文件数/字节配额立即抛错。
2. 普通目录：`os.open(name, DIR_FLAGS, dir_fd=src_fd)` 获取源 fd；目标 `os.mkdir(name, 0o700, dir_fd=dst_fd)` 后以 `DIR_FLAGS` 打开，递归。
3. 普通文件：`os.open(name, READ_FLAGS, dir_fd=src_fd)` 后 `fstat` 再确认 `S_ISREG`；目标用 `NEW_FILE_FLAGS` 新建，`shutil.copyfileobj` 分块复制并计数，`os.fchmod(dst_fd_file, mode & 0o777)` 清除特殊位，最后设置时间。
4. 符号链接：`target = os.readlink(name, dir_fd=src_fd)`；仅接受非绝对路径且 `normpath(join(dirname(rel), target))` 仍位于源根内、且目标经 fd 校验存在且类型允许的链接；目标根用 `normpath` 词法判断，不跟随链接解析。悬空、绝对、越界链接记入 `skipped` 后跳过；满足条件才 `os.symlink(target, name, dir_fd=dst_fd)`。
5. 其余类型（socket/FIFO/设备等）记入 `skipped`；任何配额、IO 或目标已存在错误中止导出并清理暂存目录。

源根在调用前已由 `real_dir_under`/`lstat` 确认非链接；递归全程不再用路径字符串重新打开源文件，因此源文件在 `lstat` 后被替换为链接/FIFO 的窗口关闭。

### 4.4 原子导出/构建与下载协议

建议目录布局（全部位于规范 `outdir`，同文件系统）：

```text
<outdir>/                          # 0700，服务属主
  .staging/<uuid>/                 # 0700，失败即清理
  projects/<name>/<gen>/           # 一次导出的不可变工程快照
  artifacts/<name>/<gen>.fpk       # 不可变归档，仅普通文件
  current/<name>.json              # {"gen", "project", "fpk", "sha256", "size"}
```

导出/构建流程：获取每名称锁 → 在 `.staging` 下新建目录并复制/校验 → 在暂存快照中运行 `fnpack` → 校验归档为普通文件、记录大小与 SHA-256、`fsync` → 将工程与归档 `os.replace` 到唯一 `<gen>` 最终名（同文件系统原子且目标不存在）→ 写 `current/<name>.json.tmp`、`fsync`、`os.replace` 覆盖指针 → 释放锁。失败只清理暂存目录，旧 `<gen>` 保持可下载。

下载流程：获取锁（或读取原子指针）解析一次 `<gen>`，在锁内打开最终归档的只读 fd，释放锁后 `fstat` 校验普通文件/大小上限/可选的当前哈希，再发送 `Content-Length` 并 `shutil.copyfileobj(os.fdopen(fd, "rb"), self.wfile, 64 * 1024)`。已打开的 fd 在并发回收旧代号后仍指向完整 inode；这消除了删文件、写一半与整包读内存三类问题。

锁骨架：

```python
import threading
_guard = threading.Lock()
_locks = {}
def project_lock(name):
    with _guard:
        return _locks.setdefault(name, threading.Lock())
```

单进程使用该锁即可；允许多 worker 时改用 `fcntl.flock` 的每名称锁文件。日志追加与快照也在独立锁内完成。

### 4.5 工具下载、子进程与权限

- 工具缓存放 `<outdir>/tools/<arch>/<version>/fnpack`，目录 `0700`；只接受固定 SHA-256 的下载结果。用同目录 `NamedTemporaryFile(dir=..., delete=False)` 或 `O_EXCL` 临时文件写入，校验大小/哈希，`chmod 0750`、`fsync`，再 `os.replace` 发布；全局锁避免并发下载。
- 可执行文件解析顺序限定为受信绝对路径（配置路径、私有缓存、`/usr/local/bin/fnpack`）；`lstat` 确认普通文件、属主为 root/服务用户且组与其他用户无写权限。所有调用传参数列表，`shell=False`。
- `Popen(..., start_new_session=True, stdout=PIPE, stderr=STDOUT, stdin=DEVNULL, close_fds=True)`；读线程持续排空管道并只保留最后约 64 KiB；超时用 `os.killpg(proc.pid, signal.SIGTERM)`，宽限后 `SIGKILL`，再等待读线程退出。
- 进程启动即 `os.umask(0o077)`；目录显式 `0700`，生成文件 `0600`，归档 `0600`，socket 按网关用户设 `0600` 或 `0660`+专用组。`serve` 用 `lstat` 判断旧 socket，普通文件/链接不删除；目录校验属主与模式。

### 4.6 扫描重写要点

```python
import heapq, stat, time
def scan_bounded(roots, limit=40, budget=25.0, max_entries=200000):
    deadline = time.monotonic() + budget
    heap = []            # (mtime, size, path) 有界最小堆
    visited = 0
    truncated = False
    errors = 0
    for root in roots:
        # 自行用 os.scandir 栈逐项遍历，避免 os.walk 一次列出整目录
        # 每项检查 time.monotonic()、visited 上限、lstat 普通文件
        # 命中时 heappush；超过 limit 则 heappushpop 并置 truncated=True
        # 目录遍历出错计入 errors 并置 truncated=True
        pass
    return sorted(heap, reverse=True), truncated
```

实际实现中 `os.scandir` 的迭代器逐个 `next` 并每 128 项检查时间；根必须是真实目录；默认根为配置的 `APPS_ROOT` 加明确允许的 fnOS 目录；全盘模式限制允许的 `st_dev`/文件系统类型并排除伪文件系统。`/api/scan` 用全局 single-flight：已有扫描运行时合并或返回 409/进行中状态。

## 5. 实施优先级

1. **立即**：统一 `validate_name`；修 `desktop_uidir`；移除活动目录 `rmtree`，改为暂存目录；下载仅接受普通文件，符号链接与特殊文件直接报错。
2. **随后**：替换 `copy_tree_safe` 与顶层 `copytree/copy2`；加入原子发布、每名称锁、流式下载、大小/数量配额。
3. **收尾**：工具固定哈希与私有缓存；socket/目录权限；扫描重写与 single-flight；日志锁与错误清单。
4. **回归测试**：至少覆盖本报告第 2 节全部夹具，并新增并发 export/build/download、setuid 模式位、FIFO/设备节点、悬空/越界/环链接、`limit` 截断标记、时钟与目录错误、超大归档流式下载。

