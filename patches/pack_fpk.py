#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a reproducible, unsigned fnOS .fpk from a fnpack project directory.

The archive layout mirrors an fnpack 1.3.4 ``build --nosign`` package:

    <appname>.fpk (gzip tar, USTAR)
    |-- app.tgz                 (gzip tar of the contents of project/app/)
    |-- cmd/...                 (regular files forced to 0755)
    |-- config/...
    |-- ICON*.PNG
    |-- manifest                (with checksum = md5(app.tgz))
    `-- wizard/...

Differences from fnpack 1.3.4 are deliberate: entries are sorted, root-owned,
timestamped with a fixed epoch, and duplicate members (fnpack appends the
project-level config/ tree to app.tgz a second time) are never emitted.

Python 3.8+ standard library only. The source project is never modified.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile


DEFAULT_MTIME = 0
FIXED_UID = 0
FIXED_GID = 0
FIXED_UNAME = "root"
FIXED_GNAME = "root"
GZIP_LEVEL = 6  # matches Go compress/gzip's default header/level
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

ALLOWED_PLATFORMS = ("x86", "arm", "loongarch", "risc-v", "all")
REQUIRED_ICONS = ("ICON.PNG", "ICON_256.PNG")
REQUIRED_CMD = (
    "main",
    "install_init",
    "install_callback",
    "upgrade_init",
    "upgrade_callback",
    "uninstall_init",
    "uninstall_callback",
    "config_init",
    "config_callback",
)

# Local build/runtime debris that must never leak into the application payload.
IGNORED_NAMES = {"__pycache__", "demo.fpk", ".DS_Store"}
IGNORED_SUFFIXES = (".pyc", ".pyo")

APPNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]$")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z][0-9A-Za-z.-]*)?$")
KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class PackError(Exception):
    """Raised for invalid input or archive construction errors."""


def _real_dir(path, label):
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PackError("%s is missing or unreadable: %s (%s)" % (label, path, exc))
    if stat.S_ISLNK(st.st_mode):
        raise PackError("%s must not be a symlink: %s" % (label, path))
    if not stat.S_ISDIR(st.st_mode):
        raise PackError("%s must be a directory: %s" % (label, path))


def _regular_stat(path, label):
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PackError("%s is missing or unreadable: %s (%s)" % (label, path, exc))
    if stat.S_ISLNK(st.st_mode):
        raise PackError("%s must not be a symlink: %s" % (label, path))
    if not stat.S_ISREG(st.st_mode):
        raise PackError("%s must be a regular file: %s" % (label, path))
    return st


def _normal_mode(st_mode):
    """Normalize a source mode to deterministic 0644 or 0755."""
    return 0o755 if (st_mode & 0o111) else 0o644


def _validate_arcname(name):
    if not name or name.startswith("/") or name.endswith("/"):
        raise PackError("invalid archive member name: %r" % (name,))
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise PackError("unsafe archive member name: %r" % (name,))
    if "\x00" in name or "\n" in name or "\r" in name or "\\" in name:
        raise PackError("unsupported character in archive member name: %r" % (name,))
    try:
        encoded = name.encode("utf-8")
    except UnicodeEncodeError:
        raise PackError("archive member name is not valid UTF-8: %r" % (name,))
    if len(encoded) > 100:
        raise PackError("archive member name exceeds USTAR limit (100 bytes): %r" % (name,))


def _collect_tree(root, prefix, skip_junk=True):
    """Return depth-first, lexicographically sorted archive entries.

    Each entry is (arcname, is_dir, normalized_mode, absolute_source_path).
    Symlinks and special files are rejected rather than followed.
    """
    entries = []

    def walk(directory, rel_dir):
        try:
            names = sorted(os.listdir(directory))
        except OSError as exc:
            raise PackError("cannot list directory %s: %s" % (directory, exc))
        for name in names:
            if skip_junk and (name in IGNORED_NAMES or name.endswith(IGNORED_SUFFIXES)):
                continue
            full = os.path.join(directory, name)
            rel = rel_dir + "/" + name if rel_dir else name
            try:
                st = os.lstat(full)
            except OSError as exc:
                raise PackError("cannot stat %s: %s" % (full, exc))
            if stat.S_ISLNK(st.st_mode):
                raise PackError("symlink is not allowed in package input: %s" % full)
            if stat.S_ISDIR(st.st_mode):
                _validate_arcname(rel)
                entries.append((rel, True, 0o755, full))
                walk(full, rel)
            elif stat.S_ISREG(st.st_mode):
                _validate_arcname(rel)
                entries.append((rel, False, _normal_mode(st.st_mode), full))
            else:
                raise PackError("special file is not allowed in package input: %s" % full)

    walk(root, prefix)
    return entries


def _parse_manifest(text):
    values = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if "=" not in raw:
            raise PackError("manifest line %d is not key = value" % lineno)
        key, value = raw.split("=", 1)
        key = key.strip()
        if not KEY_RE.match(key):
            raise PackError("manifest line %d has an invalid key %r" % (lineno, key))
        if key in values:
            raise PackError("manifest has a duplicate key %r" % key)
        values[key] = value.strip()
    return values


def _validate_manifest(values, app_dir):
    appname = values.get("appname", "")
    if not (3 <= len(appname) <= 32) or not APPNAME_RE.match(appname):
        raise PackError("manifest.appname must be 3-32 chars of letters, digits, '.', '_' or '-', starting and ending alphanumeric")
    version = values.get("version", "")
    if not VERSION_RE.match(version):
        raise PackError("manifest.version must look like x.y.z or x.y.z-suffix")
    for key in ("display_name", "desc", "source"):
        if not values.get(key, "").strip():
            raise PackError("manifest.%s is required and must be non-empty" % key)
    platform = values.get("platform", "x86")
    if platform not in ALLOWED_PLATFORMS:
        raise PackError("manifest.platform %r is invalid; expected one of: %s" % (platform, ", ".join(ALLOWED_PLATFORMS)))

    uidir = values.get("desktop_uidir", "")
    if uidir:
        if uidir.startswith("/") or "\\" in uidir or any(part in ("", ".", "..") for part in uidir.split("/")):
            raise PackError("manifest.desktop_uidir is not a safe relative path: %r" % uidir)
        _real_dir(os.path.join(app_dir, uidir), "app/%s (desktop_uidir)" % uidir)

    launch = values.get("desktop_applaunchname", "")
    if launch and uidir:
        cfg_path = os.path.join(app_dir, uidir, "config")
        try:
            cfg_st = os.lstat(cfg_path)
        except OSError:
            cfg_st = None
        # A symlink here is rejected later by _collect_tree; do not read through it.
        if cfg_st is not None and stat.S_ISREG(cfg_st.st_mode):
            try:
                with open(cfg_path, "r", encoding="utf-8") as fh:
                    ui_cfg = json.load(fh)
            except (OSError, ValueError) as exc:
                raise PackError("app/%s/config is not valid JSON: %s" % (uidir, exc))
            urls = ui_cfg.get(".url") if isinstance(ui_cfg, dict) else None
            if not isinstance(urls, dict) or launch not in urls:
                raise PackError("manifest.desktop_applaunchname %r has no matching entry in app/%s/config" % (launch, uidir))


def _rewrite_manifest(text, digest):
    lines = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith(("#", ";")) and "=" in raw:
            key = raw.split("=", 1)[0].strip()
            if key == "checksum":
                continue
        lines.append(raw)
    while lines and not lines[-1].strip():
        lines.pop()
    lines.append("checksum".ljust(22) + "= " + digest)
    return "\n".join(lines) + "\n"


def _validate_config(config_dir):
    for name in ("privilege", "resource"):
        _regular_stat(os.path.join(config_dir, name), "config/%s" % name)

    try:
        with open(os.path.join(config_dir, "privilege"), "r", encoding="utf-8") as fh:
            privilege = json.load(fh)
    except (OSError, ValueError) as exc:
        raise PackError("config/privilege is not valid JSON: %s" % exc)
    if not isinstance(privilege, dict):
        raise PackError("config/privilege must be a JSON object")
    defaults = privilege.get("defaults")
    if not isinstance(defaults, dict):
        raise PackError("config/privilege.defaults must be a JSON object")
    run_as = defaults.get("run-as")
    if run_as not in ("root", "package"):
        raise PackError("config/privilege.defaults.run-as must be 'root' or 'package'")
    for key in ("username", "groupname"):
        if key in privilege and not isinstance(privilege[key], str):
            raise PackError("config/privilege.%s must be a string" % key)
    if "join-groups" in privilege:
        groups = privilege["join-groups"]
        if not isinstance(groups, list) or any(not isinstance(x, str) or not x for x in groups):
            raise PackError("config/privilege.join-groups must be a list of non-empty strings")

    try:
        with open(os.path.join(config_dir, "resource"), "r", encoding="utf-8") as fh:
            resource = json.load(fh)
    except (OSError, ValueError) as exc:
        raise PackError("config/resource is not valid JSON: %s" % exc)
    if not isinstance(resource, dict):
        raise PackError("config/resource must be a JSON object")


def _make_tarinfo(name, is_dir, mode, size, mtime):
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
    info.mode = mode
    info.uid = FIXED_UID
    info.gid = FIXED_GID
    info.uname = FIXED_UNAME
    info.gname = FIXED_GNAME
    info.mtime = mtime
    info.size = 0 if is_dir else size
    info.linkname = ""
    info.devmajor = 0
    info.devminor = 0
    info.pax_headers = {}
    return info


def _open_regular(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise PackError("cannot open input file %s: %s" % (path, exc))
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise PackError("input changed to a non-regular file: %s" % path)
    return os.fdopen(fd, "rb"), st


def _build_tar_gz(members, mtime):
    """members: (arcname, is_dir, mode, bytes-or-source-path)."""
    raw = io.BytesIO()
    seen = set()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=mtime, compresslevel=GZIP_LEVEL) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT, encoding="utf-8") as tf:
            for arcname, is_dir, mode, payload in members:
                _validate_arcname(arcname)
                if arcname in seen:
                    raise PackError("duplicate archive member: %s" % arcname)
                seen.add(arcname)
                if is_dir:
                    tf.addfile(_make_tarinfo(arcname, True, mode, 0, mtime))
                    continue
                if isinstance(payload, (bytes, bytearray)):
                    data = bytes(payload)
                    tf.addfile(_make_tarinfo(arcname, False, mode, len(data), mtime), io.BytesIO(data))
                    continue
                fh, st = _open_regular(payload)
                with fh:
                    tf.addfile(_make_tarinfo(arcname, False, mode, st.st_size, mtime), fh)
    return raw.getvalue()


def pack_project(project_dir, output_path=None, mtime=DEFAULT_MTIME):
    """Validate *project_dir*, build an FPK atomically, return build metadata."""
    if not isinstance(mtime, int) or mtime < 0:
        raise PackError("mtime must be a non-negative integer")
    project = os.path.realpath(os.path.abspath(os.fspath(project_dir)))
    _real_dir(project, "project directory")

    # 输出路径必须位于工程目录之外：若写进 app/、cmd/、config/、wizard/ 等目录，
    # 下一次构建会把上一次的产物再次打包，破坏可复现性甚至污染源工程。
    if output_path is None:
        output_path = os.path.join(os.getcwd(), "_pending_.fpk")
    out_path = os.path.realpath(os.path.abspath(os.fspath(output_path)))
    try:
        if os.path.commonpath([project, out_path]) == project:
            raise PackError("output path must be outside the project directory: %s" % out_path)
    except ValueError:
        pass

    app_dir = os.path.join(project, "app")
    cmd_dir = os.path.join(project, "cmd")
    config_dir = os.path.join(project, "config")
    wizard_dir = os.path.join(project, "wizard")
    for path, label in ((app_dir, "app/"), (cmd_dir, "cmd/"), (config_dir, "config/"), (wizard_dir, "wizard/")):
        _real_dir(path, label)

    manifest_path = os.path.join(project, "manifest")
    _regular_stat(manifest_path, "manifest")
    try:
        with open(manifest_path, "rb") as fh:
            manifest_text = fh.read().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise PackError("manifest must be UTF-8 text: %s" % exc)
    manifest_values = _parse_manifest(manifest_text)
    _validate_manifest(manifest_values, app_dir)
    appname = manifest_values["appname"]

    for icon in REQUIRED_ICONS:
        icon_path = os.path.join(project, icon)
        st = _regular_stat(icon_path, icon)
        if st.st_size < len(PNG_MAGIC):
            raise PackError("%s is not a PNG file" % icon)
        try:
            with open(icon_path, "rb") as fh:
                magic = fh.read(len(PNG_MAGIC))
        except OSError as exc:
            raise PackError("cannot read %s: %s" % (icon, exc))
        if magic != PNG_MAGIC:
            raise PackError("%s is not a PNG file" % icon)

    _validate_config(config_dir)
    for script in REQUIRED_CMD:
        _regular_stat(os.path.join(cmd_dir, script), "cmd/%s" % script)

    # app.tgz contains only the contents of app/, with archive paths relative to app/.
    app_entries = _collect_tree(app_dir, "", skip_junk=True)
    if not any(not is_dir for _name, is_dir, _mode, _src in app_entries):
        raise PackError("app/ contains no packable regular files")
    app_members = [(name, is_dir, mode, src) for name, is_dir, mode, src in app_entries]
    app_tgz = _build_tar_gz(app_members, mtime)
    app_md5 = hashlib.md5(app_tgz).hexdigest()
    outer_manifest = _rewrite_manifest(manifest_text, app_md5).encode("utf-8")

    cmd_entries = _collect_tree(cmd_dir, "cmd", skip_junk=True)
    config_entries = _collect_tree(config_dir, "config", skip_junk=True)
    wizard_entries = _collect_tree(wizard_dir, "wizard", skip_junk=True)

    outer_members = [("app.tgz", False, 0o644, app_tgz)]
    # cmd scripts are always executable in the package.
    outer_members.append(("cmd", True, 0o755, cmd_dir))
    for name, is_dir, _mode, src in cmd_entries:
        outer_members.append((name, is_dir, 0o755, src))
    outer_members.append(("config", True, 0o755, config_dir))
    for name, is_dir, _mode, src in config_entries:
        outer_members.append((name, is_dir, 0o755 if is_dir else 0o644, src))
    for icon_name in sorted(n for n in os.listdir(project) if n.startswith("ICON") and n.endswith(".PNG")):
        icon_path = os.path.join(project, icon_name)
        _regular_stat(icon_path, icon_name)
        outer_members.append((icon_name, False, 0o644, icon_path))
    outer_members.append(("manifest", False, 0o644, outer_manifest))
    outer_members.append(("wizard", True, 0o755, wizard_dir))
    for name, is_dir, mode, src in wizard_entries:
        outer_members.append((name, is_dir, 0o755 if is_dir else mode, src))

    fpk_bytes = _build_tar_gz(outer_members, mtime)
    sha256 = hashlib.sha256(fpk_bytes).hexdigest()

    if output_path == os.path.join(os.getcwd(), "_pending_.fpk"):
        out_path = os.path.abspath(os.path.join(os.getcwd(), appname + ".fpk"))
        try:
            if os.path.commonpath([project, out_path]) == project:
                raise PackError("default output path is inside the project directory; use -o OUTSIDE.fpk")
        except ValueError:
            pass
    if not out_path.lower().endswith(".fpk"):
        raise PackError("output path must end in .fpk: %s" % out_path)
    if os.path.isdir(out_path):
        raise PackError("output path is a directory: %s" % out_path)
    parent = os.path.dirname(out_path) or "."
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError as exc:
        raise PackError("cannot create output directory %s: %s" % (parent, exc))

    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".pack_fpk-", suffix=".tmp", dir=parent)
        with os.fdopen(fd, "wb") as fh:
            fh.write(fpk_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, out_path)
        tmp_path = None
    except OSError as exc:
        raise PackError("cannot write output %s: %s" % (out_path, exc))
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    return {
        "output": out_path,
        "sha256": sha256,
        "app_tgz_md5": app_md5,
        "appname": appname,
        "version": manifest_values["version"],
        "size": len(fpk_bytes),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Pack a fnpack project into a reproducible, unsigned fnOS .fpk (Python 3.8+ stdlib only).")
    parser.add_argument("project", help="fnpack project directory containing app/, cmd/, config/, wizard/, manifest and icons")
    parser.add_argument("-o", "--output", help="output .fpk path (default: ./<appname>.fpk)")
    parser.add_argument("--mtime", type=int, default=DEFAULT_MTIME, help="fixed archive timestamp (default: 0)")
    args = parser.parse_args(argv)
    try:
        result = pack_project(args.project, args.output, args.mtime)
    except PackError as exc:
        sys.stderr.write("pack_fpk: error: %s\n" % exc)
        return 1
    sys.stdout.write("output=%s\nsha256=%s\n" % (result["output"], result["sha256"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
