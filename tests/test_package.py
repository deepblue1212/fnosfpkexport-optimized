# -*- coding: utf-8 -*-
"""Verify a built fnosfpkexport .fpk package (stdlib only).

Package selection:
  1. FPK_PACKAGE environment variable (path to an .fpk file), or
  2. newest fnosfpkexport-optimized/dist/*.fpk file.

When no package has been built yet the tests skip cleanly. Archives are read
in memory only; nothing is extracted to disk.
"""

import ast
import hashlib
import io
import os
import stat
import tarfile
import unittest
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[1]
SERVER_PATH = ROOT / "project" / "app" / "server.py"
DIST_DIR = ROOT / "dist"
LIFECYCLE_SCRIPTS = (
    "install_init", "install_callback", "main", "upgrade_init",
    "upgrade_callback", "uninstall_init", "uninstall_callback",
    "config_init", "config_callback",
)


def _normalize_name(name):
    """Normalize tar member names to a relative POSIX path without ./ prefix."""
    name = str(name).replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    name = name.lstrip("/")
    name = name.rstrip("/")
    if name in ("", "."):
        return ""
    return name


def _locate_package():
    raw = os.environ.get("FPK_PACKAGE")
    if raw:
        path = Path(raw).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        if not path.is_file():
            raise FileNotFoundError(
                "FPK_PACKAGE is set but does not point to a file: %s" % path
            )
        return path
    if not DIST_DIR.is_dir():
        return None
    candidates = [p for p in DIST_DIR.glob("*.fpk") if p.is_file()]
    if not candidates:
        return None
    return max(candidates, key=lambda p: (p.stat().st_mtime, p.name))


def _manifest_dict(text):
    result = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        key, _, value = s.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        result[key.strip()] = value
    return result


def _server_version(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
            value_node = node.value
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
            value_node = node.value
        else:
            continue
        if any(isinstance(t, ast.Name) and t.id == "VERSION" for t in targets):
            if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
                return value_node.value
            raise AssertionError("server.VERSION is not a string literal")
    raise AssertionError("VERSION assignment not found in %s" % path)


class PackageContractTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        try:
            self.package = _locate_package()
        except FileNotFoundError as exc:
            self.fail(str(exc))
        if self.package is None:
            self.skipTest(
                "No FPK package exists yet; build fnosfpkexport-optimized/dist/*.fpk "
                "or set FPK_PACKAGE=/path/to/package.fpk"
            )

    # ---------------------------------------------------------------- helpers
    def _outer_members(self):
        outer = tarfile.open(str(self.package), mode="r:gz")
        try:
            members = outer.getmembers()
            by_name = {}
            for member in members:
                norm = _normalize_name(member.name)
                if norm:
                    by_name[norm] = member
            return outer, members, by_name
        except Exception:
            outer.close()
            raise

    def _read_outer_file(self, outer, by_name, name):
        self.assertIn(name, by_name, "outer FPK is missing %s" % name)
        member = by_name[name]
        self.assertTrue(member.isfile(), "outer %s must be a regular file" % name)
        fh = outer.extractfile(member)
        self.assertIsNotNone(fh, "cannot read outer member %s" % name)
        return fh.read()

    def _app_tar(self):
        outer, _members, by_name = self._outer_members()
        try:
            app_bytes = self._read_outer_file(outer, by_name, "app.tgz")
        finally:
            outer.close()
        inner = tarfile.open(fileobj=io.BytesIO(app_bytes), mode="r:gz")
        try:
            members = inner.getmembers()
            by_name = {}
            names = []
            for member in members:
                norm = _normalize_name(member.name)
                if not norm:
                    continue
                names.append(norm)
                by_name[norm] = member
            return app_bytes, inner, members, by_name, names
        except Exception:
            inner.close()
            raise

    # ------------------------------------------------------------------ tests
    def test_outer_archive_contains_required_layout(self):
        outer, _members, by_name = self._outer_members()
        try:
            self.assertIn("app.tgz", by_name, "outer archive lacks app.tgz")
            self.assertTrue(by_name["app.tgz"].isfile(), "app.tgz must be a regular file")
            self.assertIn("manifest", by_name, "outer archive lacks manifest")
            self.assertTrue(by_name["manifest"].isfile(), "manifest must be a regular file")

            for script in LIFECYCLE_SCRIPTS:
                name = "cmd/%s" % script
                self.assertIn(name, by_name, "outer archive lacks %s" % name)
                self.assertTrue(by_name[name].isfile(), "%s must be a regular file" % name)

            for name in ("config/privilege", "config/resource"):
                self.assertIn(name, by_name, "outer archive lacks %s" % name)
                self.assertTrue(by_name[name].isfile(), "%s must be a regular file" % name)

            for icon in ("ICON.PNG", "ICON_256.PNG"):
                self.assertIn(icon, by_name, "outer archive lacks %s" % icon)
                self.assertTrue(by_name[icon].isfile(), "%s must be a regular file" % icon)
                self.assertGreater(by_name[icon].size, 0, "%s should not be empty" % icon)

            wizard_present = any(
                name == "wizard" or name.startswith("wizard/") for name in by_name
            )
            self.assertTrue(wizard_present, "outer archive lacks wizard directory/content")
        finally:
            outer.close()

    def test_app_tgz_contains_expected_runtime_files(self):
        _app_bytes, inner, _members, by_name, _names = self._app_tar()
        try:
            for name in ("server.py", "ui/index.html", "ui/config"):
                self.assertIn(name, by_name, "app.tgz lacks %s" % name)
                member = by_name[name]
                self.assertTrue(member.isfile(), "app.tgz %s must be a regular file" % name)
                self.assertGreater(member.size, 0, "app.tgz %s should not be empty" % name)
                data = inner.extractfile(member).read()
                self.assertGreater(len(data), 0, "app.tgz %s extracted empty" % name)
        finally:
            inner.close()

    def test_app_tgz_has_no_demo_fpk_or_pycache_or_duplicate_entries(self):
        _app_bytes, inner, _members, _by_name, names = self._app_tar()
        try:
            demo_entries = [n for n in names if PurePosixPath(n).name == "demo.fpk"]
            self.assertEqual(demo_entries, [], "app.tgz contains demo.fpk: %r" % demo_entries)

            cache_entries = [
                n for n in names if "__pycache__" in PurePosixPath(n).parts
            ]
            self.assertEqual(cache_entries, [], "app.tgz contains __pycache__: %r" % cache_entries)

            duplicates = sorted({n for n in names if names.count(n) > 1})
            self.assertEqual(duplicates, [], "app.tgz has duplicate entries: %r" % duplicates)
        finally:
            inner.close()

    def test_manifest_version_and_md5_checksum_match(self):
        outer, _members, by_name = self._outer_members()
        try:
            manifest_text = self._read_outer_file(outer, by_name, "manifest").decode("utf-8")
            app_bytes = self._read_outer_file(outer, by_name, "app.tgz")
        finally:
            outer.close()

        manifest = _manifest_dict(manifest_text)
        server_version = _server_version(SERVER_PATH)
        self.assertEqual(server_version, "1.1.0", "server.VERSION must be 1.1.0")
        self.assertEqual(manifest.get("version"), "1.1.0", "manifest version must be 1.1.0")
        self.assertEqual(manifest.get("version"), server_version,
                         "manifest version and server.VERSION differ")

        expected_md5 = hashlib.md5(app_bytes).hexdigest()
        actual_md5 = manifest.get("checksum", "").strip().lower()
        self.assertEqual(len(actual_md5), 32, "manifest checksum is not an md5 hex digest")
        self.assertEqual(actual_md5, expected_md5,
                         "manifest checksum does not equal md5(app.tgz)")

    def test_outer_lifecycle_scripts_are_executable(self):
        outer, _members, by_name = self._outer_members()
        try:
            for script in LIFECYCLE_SCRIPTS:
                name = "cmd/%s" % script
                self.assertIn(name, by_name, "outer archive lacks %s" % name)
                member = by_name[name]
                mode = member.mode & 0o777
                self.assertTrue(
                    mode & stat.S_IXUSR,
                    "%s is not owner-executable (mode %o)" % (name, mode),
                )
                self.assertTrue(
                    mode & 0o111,
                    "%s has no executable bits (mode %o)" % (name, mode),
                )
        finally:
            outer.close()


if __name__ == "__main__":
    unittest.main()
