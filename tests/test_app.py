# -*- coding: utf-8 -*-
"""Regression tests for fnosfpkexport hardened backend (stdlib only).

Run from the repository/workspace root:
    python3 -m unittest discover -s fnosfpkexport-optimized/tests -v

Every test imports project/app/server.py through importlib with isolated
environment variables and temporary directories. No test touches /var/apps,
the real network, or shared /tmp/fnos-fpk-export paths.
"""

import hashlib
import importlib.util
import itertools
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SERVER_PATH = ROOT / "project" / "app" / "server.py"
CMD_NAMES = (
    "install_init", "install_callback", "main", "upgrade_init",
    "upgrade_callback", "uninstall_init", "uninstall_callback",
    "config_init", "config_callback",
)
API_ROUTE_CASES = (
    ("GET", "/api/meta"), ("GET", "/api/diag"), ("GET", "/api/apps"),
    ("POST", "/api/export"), ("POST", "/api/build"), ("GET", "/api/download"),
    ("POST", "/api/scan"), ("GET", "/api/log"), ("GET", "/api/not-a-route"),
)

_MODULE_COUNTER = itertools.count(1)
_VALID = object()

# Avoid polluting the project tree with __pycache__ while importing via importlib.
sys.dont_write_bytecode = True

_ORIG_URLRETRIEVE = urllib.request.urlretrieve
_ORIG_URLOPEN = urllib.request.urlopen
_ALLOWED_WRITE_ROOT = None


def _url_string(url):
    if hasattr(url, "full_url"):
        return str(url.full_url)
    return str(url)


def _guarded_urlretrieve(url, *args, **kwargs):
    if not _url_string(url).startswith("file://"):
        raise AssertionError("Tests must not perform real network I/O: %r" % (url,))
    filename = kwargs.get("filename")
    if filename is None and args:
        filename = args[0]
    if filename is not None and _ALLOWED_WRITE_ROOT is not None:
        dest = Path(os.fspath(filename)).resolve()
        allowed = Path(_ALLOWED_WRITE_ROOT).resolve()
        if dest != allowed and allowed not in dest.parents:
            raise AssertionError(
                "Tests must not write outside isolated temp dir: %r" % (filename,)
            )
    return _ORIG_URLRETRIEVE(url, *args, **kwargs)


def _guarded_urlopen(url, *args, **kwargs):
    if not _url_string(url).startswith("file://"):
        raise AssertionError("Tests must not perform real network I/O: %r" % (url,))
    return _ORIG_URLOPEN(url, *args, **kwargs)


def _unix_http(sock_path, request_bytes, timeout=5.0):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(sock_path))
        sock.sendall(request_bytes)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        sock.close()


class ServerContractTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="fnosfpk-tests-")
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        global _ALLOWED_WRITE_ROOT
        old_allowed = _ALLOWED_WRITE_ROOT
        _ALLOWED_WRITE_ROOT = str(self.root.resolve())
        self.addCleanup(setattr, sys.modules[__name__], "_ALLOWED_WRITE_ROOT", old_allowed)

        self.apps_root = self.root / "apps"
        self.apps_root.mkdir()
        self.export_dir = self.root / "exports"
        self.export_dir.mkdir()
        self.tmp_dir = self.root / "tmp"
        self.tmp_dir.mkdir()

        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "FPK_APPS_ROOT": str(self.apps_root),
                "FPK_EXPORT_DIR": str(self.export_dir),
                "TMPDIR": str(self.tmp_dir),
                "TMP": str(self.tmp_dir),
                "TEMP": str(self.tmp_dir),
                # Keep admin enforcement active even if the outer shell exported the dev bypass.
                "FPK_DISABLE_ADMIN_CHECK": "",
            },
            clear=False,
        )
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

        old_tempdir = tempfile.tempdir
        tempfile.tempdir = None
        self.addCleanup(setattr, tempfile, "tempdir", old_tempdir)

        # Install network guards before importing so even "from urllib.request
        # import urlretrieve" style code receives the guarded callable.
        self._urlretrieve_patch = mock.patch.object(
            urllib.request, "urlretrieve", _guarded_urlretrieve
        )
        self._urlretrieve_patch.start()
        self.addCleanup(self._urlretrieve_patch.stop)
        self._urlopen_patch = mock.patch.object(
            urllib.request, "urlopen", _guarded_urlopen
        )
        self._urlopen_patch.start()
        self.addCleanup(self._urlopen_patch.stop)

        self.server = self._load_server()
        if hasattr(self.server, "APPS_ROOT"):
            self.server.APPS_ROOT = str(self.apps_root)
        self._cached_token = None

    # ------------------------------------------------------------------ helpers
    def _load_server(self):
        name = "_fnosfpk_server_under_test_%d" % next(_MODULE_COUNTER)
        spec = importlib.util.spec_from_file_location(name, str(SERVER_PATH))
        self.assertIsNotNone(spec, "cannot create import spec for %s" % SERVER_PATH)
        self.assertIsNotNone(spec.loader, "no loader for %s" % SERVER_PATH)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        self.addCleanup(lambda: sys.modules.pop(name, None))
        spec.loader.exec_module(mod)
        return mod

    def _auth_token(self):
        if self._cached_token is not None:
            return self._cached_token
        mod = self.server
        token = None
        getter = getattr(mod, "get_api_token", None)
        if callable(getter):
            token = getter()
        if not token:
            token = getattr(mod, "API_TICKET", None)
            if callable(token):
                token = token()
        self.assertTrue(token, "server must expose API_TICKET or get_api_token()")
        if isinstance(token, bytes):
            token = token.decode("utf-8")
        self._cached_token = str(token)
        return self._cached_token

    def _handle(self, method, path, query=None, token=_VALID, admin="true"):
        headers = {}
        if token is _VALID:
            headers["x-fpk-token"] = self._auth_token()
        elif token is not None:
            headers["x-fpk-token"] = str(token)
        if admin is not None:
            headers["x-trim-isadmin"] = str(admin)
        return self.server.handle(method, path, query or {}, headers)

    def _json(self, out):
        self.assertIsInstance(out, tuple, "handle() must return a response tuple")
        self.assertGreaterEqual(len(out), 3)
        status, _ctype, body = out[0], out[1], out[2]
        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception as exc:
            self.fail("response body is not JSON (status %r): %r (%s)" % (
                status, body[:300], exc))
        return status, payload

    def _safe_route_stubs(self):
        self.server.ensure_fnpack = lambda: ("", "disabled for unit test")
        self.server.scan_roots = lambda *a, **k: (str(self.apps_root),)
        self.server.find_fpk_files = lambda *a, **k: ([], False)

    def _write_manifest(self, path, name, version, checksum=None, desktop_uidir="ui"):
        lines = [
            "appname = %s" % name,
            "version = %s" % version,
            "display_name = Demo App",
            "desc = demo app for tests",
            "source = thirdparty",
            "platform = all",
            "desktop_applaunchname = %s.main" % name,
        ]
        if checksum is not None:
            lines.append("checksum = %s" % checksum)
        if desktop_uidir:
            lines.append("desktop_uidir = %s" % desktop_uidir)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _make_project_fixture(self, dirname, version="1.1.0", app_empty=False):
        proj = self.root / "fixtures" / dirname
        if proj.exists():
            shutil.rmtree(str(proj))
        for sub in ("cmd", "config", "wizard", "app"):
            (proj / sub).mkdir(parents=True, exist_ok=True)
        self._write_manifest(proj / "manifest", "demoapp", version)
        (proj / "config" / "privilege").write_text(
            json.dumps({"defaults": {"run-as": "package"}}), encoding="utf-8"
        )
        (proj / "config" / "resource").write_text("{}\n", encoding="utf-8")
        for icon in ("ICON.PNG", "ICON_256.PNG"):
            (proj / icon).write_bytes(b"\x89PNG\r\n\x1a\n")
        for cname in CMD_NAMES:
            script = proj / "cmd" / cname
            script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            script.chmod(0o755)
        if not app_empty:
            (proj / "app" / "ui" / "images").mkdir(parents=True, exist_ok=True)
            (proj / "app" / "server.py").write_text("print('ok')\n", encoding="utf-8")
            (proj / "app" / "ui" / "config").write_text(
                json.dumps({".url": {"demoapp.main": {"allUsers": False}}}),
                encoding="utf-8",
            )
        return proj

    def _make_installed_app(self, name="demoapp", version="1.2.3",
                            checksum="deadbeef", generate_ui_config=False):
        src = self.apps_root / name
        for sub in ("cmd", "config", "wizard", "target"):
            (src / sub).mkdir(parents=True, exist_ok=True)
        self._write_manifest(src / "manifest", name, version, checksum=checksum)
        (src / "config" / "privilege").write_text(
            json.dumps({"defaults": {"run-as": "package"}}), encoding="utf-8"
        )
        (src / "config" / "resource").write_text("{}\n", encoding="utf-8")
        for icon in ("ICON.PNG", "ICON_256.PNG"):
            (src / icon).write_bytes(b"\x89PNG\r\n\x1a\n")
        for cname in CMD_NAMES:
            script = src / "cmd" / cname
            script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            script.chmod(0o755)
        (src / "target" / "server.py").write_text("print('installed')\n", encoding="utf-8")
        if not generate_ui_config:
            ui = src / "target" / "ui"
            ui.mkdir(parents=True, exist_ok=True)
            (ui / "config").write_text(
                json.dumps({".url": {name + ".main": {"allUsers": False}}}),
                encoding="utf-8",
            )
        return src

    @staticmethod
    def _manifest_keys(text):
        keys = []
        for line in text.splitlines():
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                keys.append(s.split("=", 1)[0].strip())
        return keys

    # ------------------------------------------------------- validation/verify
    def test_validate_app_name_accepts_legitimate_names(self):
        fn = getattr(self.server, "validate_app_name", None)
        self.assertTrue(callable(fn), "server.validate_app_name is missing")
        for name in ("demoapp", "demo-app", "demo_app", "demo.app", "App123"):
            with self.subTest(name=name):
                try:
                    result = fn(name)
                except Exception as exc:
                    self.fail("validate_app_name rejected valid name %r: %r" % (name, exc))
                self.assertTrue(result, "validate_app_name rejected valid name %r" % name)

    def test_validate_app_name_rejects_invalid_and_separator_names(self):
        fn = getattr(self.server, "validate_app_name", None)
        self.assertTrue(callable(fn), "server.validate_app_name is missing")
        invalid_names = [
            "", " ", "   ", "\t", "\n", "\r\n", ".", "..",
            "foo/bar", "/abs", "a/", "foo\\bar", "\\abs", "a\\",
            "..\\evil", "../evil", "/etc/passwd", "C:\\temp",
            "app\x00name", "\x00", "foo/\x00bar",
        ]
        for name in invalid_names:
            with self.subTest(name=repr(name)):
                try:
                    result = fn(name)
                except (ValueError, TypeError):
                    continue
                self.assertFalse(result, "validate_app_name accepted invalid name %r" % name)

    def test_verify_project_accepts_1_1_0_and_1_0_3(self):
        for version in ("1.1.0", "1.0.3"):
            with self.subTest(version=version):
                proj = self._make_project_fixture("ok_" + version.replace(".", "_"), version)
                checks = self.server.verify_project(str(proj))
                self.assertIsInstance(checks, list)
                bad = [c for c in checks if c.get("blocking", True) and not c.get("ok")]
                self.assertEqual(bad, [], "valid %s project had blocking failures" % version)
                version_checks = [c for c in checks if "version" in str(c.get("name", "")).lower()
                                  or "版本" in str(c.get("name", ""))]
                self.assertTrue(version_checks, "verify_project should report a version check")
                self.assertTrue(any(c.get("ok") for c in version_checks))

    def test_verify_project_rejects_1_0_and_1_0beta(self):
        for version in ("1.0", "1.0beta"):
            with self.subTest(version=version):
                proj = self._make_project_fixture("bad_" + version.replace(".", "_"), version)
                checks = self.server.verify_project(str(proj))
                version_checks = [c for c in checks if "version" in str(c.get("name", "")).lower()
                                  or "版本" in str(c.get("name", ""))]
                self.assertTrue(version_checks, "verify_project should report a version check")
                self.assertTrue(
                    any(not c.get("ok") and c.get("blocking", True) for c in version_checks),
                    "invalid version %r was not rejected as blocking: %r" % (version, version_checks),
                )

    def test_verify_project_flags_empty_app_as_blocking(self):
        proj = self._make_project_fixture("empty_app", "1.1.0", app_empty=True)
        checks = self.server.verify_project(str(proj))
        app_checks = [c for c in checks
                      if "app/" in str(c.get("name", ""))
                      and any(tok in str(c.get("name", "")) for tok in ("非空", "为空", "空"))]
        self.assertTrue(app_checks, "no app/ non-empty check found in %r" % (checks,))
        self.assertTrue(
            any(not c.get("ok") and c.get("blocking", True) for c in app_checks),
            "empty app/ must be a blocking failure: %r" % (app_checks,),
        )

    def test_verify_project_flags_non_executable_cmd_script(self):
        proj = self._make_project_fixture("nonexec_cmd", "1.1.0")
        baseline = self.server.verify_project(str(proj))
        bad_baseline = [c for c in baseline if c.get("blocking", True) and not c.get("ok")]
        self.assertEqual(bad_baseline, [], "baseline fixture should verify cleanly")
        (proj / "cmd" / "main").chmod(0o644)
        checks = self.server.verify_project(str(proj))
        failed_blocking = [c for c in checks if c.get("blocking", True) and not c.get("ok")]
        self.assertTrue(failed_blocking, "non-executable cmd/main was not flagged")
        flagged = False
        for c in failed_blocking:
            text = "%s %s" % (c.get("name", ""), c.get("detail", ""))
            low = text.lower()
            if ("main" in text or "cmd" in low or "脚本" in text
                    or "可执行" in text or "执行权限" in text or "executable" in low
                    or "权限" in text):
                flagged = True
        self.assertTrue(flagged, "failure did not identify executable script issue: %r" % failed_blocking)

    # -------------------------------------------------------------- export
    def test_export_skips_symlinks_logs_them_cleans_checksum_and_ui_config(self):
        app = self._make_installed_app("demoapp", checksum="deadbeef", generate_ui_config=True)
        outside = self.root / "outside"
        outside.mkdir()
        secret_file = outside / "secret.txt"
        secret_file.write_text("TOP-SECRET-FILE\n", encoding="utf-8")
        secret_dir = outside / "secret_dir"
        secret_dir.mkdir()
        (secret_dir / "secret_inside.txt").write_text("TOP-SECRET-DIR\n", encoding="utf-8")
        os.symlink(str(secret_file), str(app / "target" / "leak_file.txt"))
        os.symlink(str(secret_dir), str(app / "target" / "leak_dir"))

        result = self.server.export_app("demoapp", str(self.export_dir))
        self.assertTrue(result.get("ok"), "export failed checks: %r" % (result.get("checks"),))
        proj = Path(result["proj"])
        self.assertTrue((proj / "app" / "server.py").is_file())
        self.assertFalse(os.path.lexists(str(proj / "app" / "leak_file.txt")),
                         "symlink to file was preserved or followed into export")
        self.assertFalse(os.path.lexists(str(proj / "app" / "leak_dir")),
                         "symlink to directory was preserved or followed into export")
        copied_names = [p.name for p in (proj / "app").rglob("*")]
        self.assertNotIn("secret.txt", copied_names)
        self.assertNotIn("secret_dir", copied_names)
        self.assertNotIn("secret_inside.txt", copied_names)

        log_text = "\n".join(str(x) for x in result.get("log", []))
        self.assertIn("leak_file.txt", log_text, "skipped file symlink was not logged")
        self.assertIn("leak_dir", log_text, "skipped directory symlink was not logged")
        low_log = log_text.lower()
        self.assertTrue(
            any(tok in low_log for tok in ("跳过", "忽略", "skip", "symlink", "软链", "符号链接", "软链接")),
            "export log lacks a skip/symlink indication: %r" % log_text,
        )

        manifest_text = (proj / "manifest").read_text(encoding="utf-8")
        keys = self._manifest_keys(manifest_text)
        self.assertNotIn("checksum", keys, "manifest checksum line survived export")
        self.assertIn("appname", keys)
        self.assertIn("version", keys)

        ui_config_path = proj / "app" / "ui" / "config"
        self.assertTrue(ui_config_path.is_file(), "generated ui/config is missing")
        ui_config = json.loads(ui_config_path.read_text(encoding="utf-8"))
        entries = (ui_config.get(".url") or {})
        self.assertTrue(entries, "generated ui/config has no .url entries: %r" % ui_config)
        for key, entry in entries.items():
            with self.subTest(entry=key):
                self.assertIn("allUsers", entry)
                self.assertIs(entry.get("allUsers"), False,
                              "generated ui/config must set allUsers False")

    # --------------------------------------------------------- auth / methods
    def test_all_api_routes_require_matching_token_header(self):
        self._safe_route_stubs()
        header_cases = [
            ("missing-with-admin", {"X-Trim-Isadmin": "true"}),
            ("wrong-with-admin", {"X-FPK-Token": "wrong-token", "X-Trim-Isadmin": "true"}),
            ("empty-with-admin", {"X-FPK-Token": "", "X-Trim-Isadmin": "true"}),
            ("missing-token-and-admin", {}),
            ("wrong-token-and-admin", {"X-FPK-Token": "wrong-token", "X-Trim-Isadmin": "false"}),
        ]
        for method, path in API_ROUTE_CASES:
            for label, headers in header_cases:
                with self.subTest(method=method, path=path, case=label):
                    out = self.server.handle(method, path, {}, dict(headers))
                    status, payload = self._json(out)
                    self.assertEqual(status, 401,
                                     "%s %s without valid token returned %r" % (method, path, status))
                    self.assertFalse(payload.get("ok", False))
        self.assertEqual(list(self.export_dir.iterdir()), [],
                         "unauthorized API calls must not mutate export dir")

    def test_all_api_routes_require_admin_header(self):
        self._safe_route_stubs()
        admin_cases = [
            ("missing", {}),
            ("false", {"X-Trim-Isadmin": "false"}),
            ("zero", {"X-Trim-Isadmin": "0"}),
            ("empty", {"X-Trim-Isadmin": ""}),
        ]
        for method, path in API_ROUTE_CASES:
            for label, admin_headers in admin_cases:
                with self.subTest(method=method, path=path, case=label):
                    headers = {"X-FPK-Token": self._auth_token()}
                    headers.update(admin_headers)
                    out = self.server.handle(method, path, {}, headers)
                    status, payload = self._json(out)
                    self.assertEqual(status, 403,
                                     "%s %s with valid token but non-admin returned %r" % (
                                         method, path, status))
                    self.assertFalse(payload.get("ok", False))
                    self.assertEqual(payload.get("msg"), "admin required")
        self.assertEqual(list(self.export_dir.iterdir()), [],
                         "non-admin API calls must not mutate export dir")

    def test_root_page_requires_admin_and_returns_html_403(self):
        denied_headers = [
            ("missing", {}),
            ("false", {"X-Trim-Isadmin": "false"}),
            ("token-only", {"X-FPK-Token": self._auth_token()}),
        ]
        for path in ("/", "/app/fnosfpkexport"):
            for label, headers in denied_headers:
                with self.subTest(path=path, case=label):
                    out = self.server.handle("GET", path, {}, dict(headers))
                    self.assertGreaterEqual(len(out), 3)
                    status, ctype, body = out[0], out[1], out[2]
                    self.assertEqual(status, 403, "GET %s without admin returned %r" % (path, status))
                    self.assertIn("text/html", str(ctype).lower())
                    self.assertIn(b"403", body)

            with self.subTest(path=path, case="admin"):
                out = self.server.handle("GET", path, {}, {"X-Trim-Isadmin": "true"})
                self.assertGreaterEqual(len(out), 3)
                status, ctype, body = out[0], out[1], out[2]
                self.assertEqual(status, 200, "GET %s as admin returned %r" % (path, status))
                self.assertIn("text/html", str(ctype).lower())
                self.assertTrue(body)

    def test_admin_env_bypass_is_explicit_and_keeps_token_enforcement(self):
        self._safe_route_stubs()
        token = self._auth_token()
        with mock.patch.dict(os.environ, {"FPK_DISABLE_ADMIN_CHECK": "1"}, clear=False):
            # With the explicit local-dev bypass, a valid token is enough for API reads.
            out = self.server.handle("GET", "/api/log", {}, {"X-FPK-Token": token})
            status, payload = self._json(out)
            self.assertEqual(status, 200)
            self.assertIn("logs", payload)

            # The page is also reachable without the admin header under the bypass.
            out = self.server.handle("GET", "/", {}, {})
            self.assertGreaterEqual(len(out), 3)
            status, ctype, body = out[0], out[1], out[2]
            self.assertEqual(status, 200)
            self.assertIn("text/html", str(ctype).lower())
            self.assertTrue(body)

            # Bypass disables only the admin check, never the per-process API token.
            for label, headers in (("missing", {}), ("wrong", {"X-FPK-Token": "wrong-token"})):
                with self.subTest(case=label):
                    out = self.server.handle("GET", "/api/log", {}, dict(headers))
                    status, payload = self._json(out)
                    self.assertEqual(status, 401)
                    self.assertFalse(payload.get("ok", False))

        # Leaving the bypass context restores admin enforcement.
        out = self.server.handle("GET", "/api/log", {}, {"X-FPK-Token": token})
        status, payload = self._json(out)
        self.assertEqual(status, 403)
        self.assertEqual(payload.get("msg"), "admin required")

    def test_get_on_mutation_routes_returns_405(self):
        self._safe_route_stubs()
        for path in ("/api/export", "/api/build", "/api/scan"):
            with self.subTest(path=path):
                out = self._handle("GET", path, {"name": ["demoapp"]})
                status, payload = self._json(out)
                self.assertEqual(status, 405, "GET %s must be rejected with 405" % path)
                self.assertFalse(payload.get("ok", False))

    def test_post_with_valid_token_runs_export_scan_and_build(self):
        self._make_installed_app("demoapp", generate_ui_config=False)
        out = self._handle("POST", "/api/export", {"name": ["demoapp"]})
        status, payload = self._json(out)
        self.assertEqual(status, 200, "POST /api/export failed: %r" % payload)
        self.assertTrue(payload.get("ok"), "POST /api/export result: %r" % payload)
        self.assertTrue((self.export_dir / "demoapp" / "manifest").is_file())

        self.server.scan_roots = lambda *a, **k: (str(self.apps_root),)
        self.server.find_fpk_files = lambda *a, **k: ([(1234.5, 42, str(self.root / "x.fpk"))], False)
        out = self._handle("POST", "/api/scan", {})
        status, payload = self._json(out)
        self.assertEqual(status, 200, "POST /api/scan failed: %r" % payload)
        self.assertEqual([h.get("path") for h in payload.get("hits", [])], [str(self.root / "x.fpk")])

        called = []

        def fake_build(proj, *args, **kwargs):
            called.append(proj)
            return {"ok": True, "fpk": os.path.join(proj, "demoapp.fpk"), "notes": []}

        self.server.build_fpk = fake_build
        out = self._handle("POST", "/api/build", {"name": ["demoapp"]})
        status, payload = self._json(out)
        self.assertEqual(status, 200, "POST /api/build failed: %r" % payload)
        self.assertTrue(payload.get("ok"))
        self.assertEqual(len(called), 1)
        self.assertEqual(Path(called[0]).resolve(), (self.export_dir / "demoapp").resolve())

    def test_build_download_diag_reject_dotdot_name(self):
        # A trap archive in the parent of outdir would be downloadable if ".." slipped through.
        (self.root / "trap.fpk").write_bytes(b"TRAP-FPK")
        called = []

        def trap_build(*args, **kwargs):
            called.append((args, kwargs))
            return {"ok": True, "fpk": str(self.root / "trap.fpk"), "notes": []}

        self.server.build_fpk = trap_build

        out = self._handle("POST", "/api/build", {"name": [".."]})
        status, payload = self._json(out)
        self.assertEqual(status, 400, "api_build accepted '..': %r" % payload)
        self.assertFalse(payload.get("ok", False))
        self.assertEqual(called, [], "api_build invoked build_fpk for '..'")

        out = self._handle("GET", "/api/download", {"name": [".."]})
        status, payload = self._json(out)
        self.assertEqual(status, 400, "api_download accepted '..': %r" % payload)
        self.assertFalse(payload.get("ok", False))

        out = self._handle("GET", "/api/diag", {"name": [".."]})
        status, payload = self._json(out)
        self.assertEqual(status, 400, "api_diag accepted '..': %r" % payload)
        self.assertFalse(payload.get("ok", False))

    # --------------------------------------------------------------- socket
    def test_serve_socket_mode_0600_and_http_auth(self):
        run_dir = self.root / "run"
        run_dir.mkdir()
        sock_path = run_dir / "app.sock"
        srv = None
        thread = None
        try:
            srv = self.server.serve(str(sock_path))
            self.assertTrue(os.path.exists(str(sock_path)), "serve() did not create socket")
            mode = stat.S_IMODE(os.lstat(str(sock_path)).st_mode)
            self.assertEqual(mode, 0o600, "socket mode is %o, expected 600" % mode)
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()

            def request(path, extra_headers=b""):
                raw = (
                    b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n"
                    + extra_headers + b"Connection: close\r\n\r\n"
                )
                return _unix_http(sock_path, raw)

            def split_response(resp):
                head, sep, body = resp.partition(b"\r\n\r\n")
                self.assertTrue(sep, "malformed HTTP response: %r" % resp[:300])
                return head.split(b"\r\n", 1)[0], body

            # Missing token is rejected with 401 even when the admin header is present.
            first, _body = split_response(request(b"/api/log", b"X-Trim-Isadmin: true\r\n"))
            self.assertRegex(first, rb" 401 ", "missing-token HTTP response: %r" % first)

            token = self._auth_token().encode("utf-8")
            token_header = b"X-FPK-Token: " + token + b"\r\n"

            # A valid token alone is not enough for API access.
            first, body = split_response(request(b"/api/log", token_header))
            self.assertRegex(first, rb" 403 ", "token-only HTTP response: %r" % first)
            self.assertEqual(json.loads(body.decode("utf-8")).get("msg"), "admin required")

            first, _body = split_response(request(
                b"/api/log", token_header + b"X-Trim-Isadmin: false\r\n"))
            self.assertRegex(first, rb" 403 ", "non-admin HTTP response: %r" % first)

            # The page is admin-only too, and returns HTML rather than API JSON.
            first, body = split_response(request(b"/", token_header))
            self.assertRegex(first, rb" 403 ", "non-admin page HTTP response: %r" % first)
            self.assertIn(b"403", body)

            # Valid token + gateway admin header succeeds for both API and page.
            resp = request(b"/api/log", token_header + b"X-Trim-Isadmin: true\r\n")
            first, body = split_response(resp)
            self.assertIn(b" 200 ", first, "authorized HTTP request failed: %r" % resp[:300])
            payload = json.loads(body.decode("utf-8"))
            self.assertIn("logs", payload)
            self.assertEqual(Path(payload.get("outdir", "")).resolve(), self.export_dir.resolve())

            first, body = split_response(request(b"/", b"X-Trim-Isadmin: true\r\n"))
            self.assertIn(b" 200 ", first, "admin page HTTP request failed: %r" % first)
            self.assertTrue(body)
        finally:
            if thread is not None:
                srv.shutdown()
                thread.join(3.0)
            if srv is not None:
                srv.server_close()

    # ------------------------------------------------------ outdir isolation
    def test_default_outdir_not_created_at_import_and_not_predictable_shared(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FPK_EXPORT_DIR", None)
            calls = []
            real_makedirs = os.makedirs
            real_mkdir = os.mkdir
            root_resolved = self.tmp_dir.resolve()

            def allowed(path):
                try:
                    p = Path(os.fspath(path)).resolve()
                except Exception:
                    return False
                return p == root_resolved or root_resolved in p.parents

            def guard_makedirs(path, *args, **kwargs):
                calls.append(("makedirs", os.fspath(path)))
                if not allowed(path):
                    raise AssertionError(
                        "import tried to create a directory outside isolated tmp: %r" % (path,)
                    )
                return real_makedirs(path, *args, **kwargs)

            def guard_mkdir(path, *args, **kwargs):
                calls.append(("mkdir", os.fspath(path)))
                if not allowed(path):
                    raise AssertionError(
                        "import tried to create a directory outside isolated tmp: %r" % (path,)
                    )
                return real_mkdir(path, *args, **kwargs)

            before = sorted(p.name for p in self.tmp_dir.iterdir())
            with mock.patch("os.makedirs", side_effect=guard_makedirs), \
                    mock.patch("os.mkdir", side_effect=guard_mkdir):
                mod = self._load_server()
            after = sorted(p.name for p in self.tmp_dir.iterdir())
            self.assertEqual(after, before, "import created default outdir eagerly")
            self.assertEqual(calls, [], "import attempted directory creation: %r" % (calls,))

            ctx = getattr(mod, "CTX", None)
            if ctx is None and hasattr(mod, "Ctx"):
                ctx = mod.Ctx()
            self.assertIsNotNone(ctx, "server should expose CTX or Ctx")
            outdir = getattr(ctx, "outdir", None)
            self.assertTrue(outdir, "default outdir is missing")
            normalized = os.path.normpath(os.path.abspath(str(outdir)))
            self.assertNotEqual(normalized, os.path.normpath("/tmp/fnos-fpk-export"))
            self.assertNotIn("/tmp/fnos-fpk-export", str(outdir))
            self.assertNotEqual(str(outdir), "/tmp/fnpack")

    # ------------------------------------------------------------- fnpack/build
    @staticmethod
    def _is_hex_digest(value):
        return (isinstance(value, str) and len(value) == 64
                and all(ch in "0123456789abcdefABCDEF" for ch in value))

    def _patch_fnpack_pins(self, mod, digest):
        """Replace pinned fnpack SHA-256 values on the freshly imported module."""
        patched = []
        for name, value in list(vars(mod).items()):
            upper = name.upper()
            if "FNPACK" not in upper:
                continue
            if not any(tok in upper for tok in ("SHA", "HASH", "DIGEST", "PIN")):
                continue
            if self._is_hex_digest(value):
                setattr(mod, name, digest)
                patched.append(name)
                continue
            if isinstance(value, dict):
                changed = False
                new_value = {}
                for key, item in value.items():
                    if self._is_hex_digest(item):
                        new_value[key] = digest
                        changed = True
                    elif isinstance(item, dict):
                        nested = dict(item)
                        for field in ("sha256", "hash", "digest", "checksum"):
                            if self._is_hex_digest(nested.get(field)):
                                nested[field] = digest
                                changed = True
                        new_value[key] = nested
                    elif isinstance(item, (list, tuple)):
                        seq = list(item)
                        for idx, elem in enumerate(seq):
                            if self._is_hex_digest(elem):
                                seq[idx] = digest
                                changed = True
                        new_value[key] = tuple(seq) if isinstance(item, tuple) else seq
                    else:
                        new_value[key] = item
                if changed:
                    setattr(mod, name, new_value)
                    patched.append(name)
            elif isinstance(value, (list, tuple)):
                seq = list(value)
                changed = False
                for idx, elem in enumerate(seq):
                    if self._is_hex_digest(elem):
                        seq[idx] = digest
                        changed = True
                if changed:
                    setattr(mod, name, tuple(seq) if isinstance(value, tuple) else seq)
                    patched.append(name)
        return patched

    def _shared_fnpack_snapshot(self):
        shared = Path("/tmp/fnpack")
        if not os.path.lexists(str(shared)):
            return (False, None)
        st = os.lstat(str(shared))
        return (True, (st.st_ino, st.st_size, st.st_mtime_ns))

    def test_ensure_fnpack_download_uses_pinned_sha256_and_private_temp_path(self):
        mod = self.server
        fake_content = ("#!/bin/sh\n"
                        "if [ \"$1\" = \"--version\" ]; then echo 'fnpack 9.9.9'; exit 0; fi\n"
                        "if [ \"$1\" = \"--help\" ] || [ \"$1\" = \"build\" ]; then\n"
                        "  if [ \"$2\" = \"--help\" ]; then echo 'Flags:'; echo '  --key string'; exit 0; fi\n"
                        "  if [ \"$1\" = \"build\" ]; then\n"
                        "    out=''; prev=''; for a in \"$@\"; do\n"
                        "      if [ \"$prev\" = \"-d\" ]; then out=\"$a\"; fi; prev=\"$a\";\n"
                        "    done\n"
                        "    if [ -n \"$out\" ]; then printf 'fake-fpk-bytes' > \"$out/fake.fpk\"; fi\n"
                        "  fi\n"
                        "  echo 'fake fnpack ok'; exit 0\n"
                        "fi\n"
                        "exit 0\n").encode("utf-8")
        digest = hashlib.sha256(fake_content).hexdigest()
        source = self.root / "source_fnpack"
        source.write_bytes(fake_content)
        fake_url = source.as_uri()
        mod.FNPACK_URLS = {"x86_64": fake_url, "aarch64": fake_url}
        patched = self._patch_fnpack_pins(mod, digest)
        self.assertTrue(patched, "no pinned FNPACK SHA-256 mapping found to patch")
        cache_dir = self.root / "fnpack-cache"
        env_patch = mock.patch.dict(os.environ, {
            "PATH": str(self.root / "empty-bin"),
            "FPK_CACHE_DIR": str(cache_dir),
        }, clear=False)
        env_patch.start()
        self.addCleanup(env_patch.stop)

        (self.root / "empty-bin").mkdir()
        shared_before = self._shared_fnpack_snapshot()
        tool, info = mod.download_fnpack()

        self.assertTrue(tool, "download_fnpack failed to accept correctly pinned download: %r" % (info,))
        tool_path = Path(tool).resolve()
        self.assertNotEqual(tool_path, source.resolve())
        self.assertNotEqual(str(tool_path), "/tmp/fnpack")
        self.assertTrue(tool_path.is_file(), "downloaded fnpack is not a regular file")
        self.assertEqual(tool_path.read_bytes(), fake_content)
        self.assertTrue(os.access(str(tool_path), os.X_OK), "downloaded fnpack is not executable")
        root_resolved = self.root.resolve()
        self.assertTrue(
            tool_path == root_resolved or root_resolved in tool_path.parents,
            "downloaded fnpack escaped isolated temp root: %s" % tool_path,
        )
        self.assertEqual(self._shared_fnpack_snapshot(), shared_before,
                         "download_fnpack touched fixed /tmp/fnpack")

        # A later ensure_fnpack() must reuse the verified cache, not download again.
        real_open = mod.urllib.request.urlopen

        def forbidden_open(*args, **kwargs):
            raise AssertionError("ensure_fnpack must not download; download_fnpack does")

        with mock.patch.object(mod.urllib.request, "urlopen", side_effect=forbidden_open):
            cached_tool, cached_info = mod.ensure_fnpack()
        self.assertEqual(Path(cached_tool).resolve(), tool_path)
        self.assertTrue(cached_info)
        self.assertIs(mod.urllib.request.urlopen, real_open)

        # And build_fpk must accept the pinned fake tool without any network I/O.
        proj = self.root / "cached-build-proj"
        proj.mkdir()
        with mock.patch.object(mod.urllib.request, "urlopen", side_effect=forbidden_open):
            result = mod.build_fpk(str(proj), sign=False)
        self.assertTrue(result.get("ok"), "build_fpk with verified cached fnpack failed: %r" % result)
        self.assertEqual(Path(result.get("fpk", "")).name, "fake.fpk")

    def test_ensure_fnpack_rejects_download_with_wrong_sha256(self):
        mod = self.server
        fake_content = b"#!/bin/sh\necho 'tampered fnpack'\nexit 0\n"
        source = self.root / "tampered_source_fnpack"
        source.write_bytes(fake_content)
        fake_url = source.as_uri()
        mod.FNPACK_URLS = {"x86_64": fake_url, "aarch64": fake_url}
        self._patch_fnpack_pins(mod, "0" * 64)
        cache_dir = self.root / "fnpack-cache"
        env_patch = mock.patch.dict(os.environ, {
            "PATH": str(self.root / "empty-bin"),
            "FPK_CACHE_DIR": str(cache_dir),
        }, clear=False)
        env_patch.start()
        self.addCleanup(env_patch.stop)

        (self.root / "empty-bin").mkdir()
        shared_before = self._shared_fnpack_snapshot()
        tool, info = mod.download_fnpack()

        self.assertFalse(tool, "tampered fnpack download was accepted: %r" % (tool,))
        self.assertNotEqual(str(tool), "/tmp/fnpack")
        info_text = str(info).lower()
        self.assertTrue(
            any(tok in info_text for tok in ("sha", "hash", "校验", "摘要", "checksum", "mismatch", "不匹配", "完整性")),
            "failure reason should indicate checksum rejection: %r" % (info,),
        )
        self.assertFalse(cache_dir.exists() and (cache_dir / "fnpack").exists(),
                         "tampered download was published to fnpack cache path")
        leftovers = []
        for path in self.root.rglob("*"):
            try:
                if path.is_file() and not path.is_symlink() and path.resolve() != source.resolve():
                    if path.read_bytes() == fake_content:
                        leftovers.append(path)
            except OSError:
                pass
        self.assertEqual(leftovers, [], "rejected download left executable payload behind: %r" % leftovers)
        self.assertEqual(self._shared_fnpack_snapshot(), shared_before,
                         "failed download_fnpack touched fixed /tmp/fnpack")
        cache_root = cache_dir.resolve()
        if cache_root.exists():
            self.assertEqual(stat.S_IMODE(cache_root.stat().st_mode), 0o700,
                             "fnpack cache dir should be private 0700")
            leftover_names = [p.name for p in cache_root.rglob("*") if p.is_file()]
            self.assertEqual(leftover_names, [],
                             "rejected download left files in cache: %r" % leftover_names)

    def _make_fake_fnpack(self, support_nosign=False):
        tool_dir = self.root / "fakebin"
        tool_dir.mkdir(exist_ok=True)
        tool = tool_dir / "fnpack"
        argv_log = self.root / "argv.log"
        lines = [
            "#!/bin/sh",
            "if [ \"$1\" = \"--version\" ]; then echo 'fnpack 9.9.9'; exit 0; fi",
            "if [ \"$1\" = \"build\" ] && [ \"$2\" = \"--help\" ]; then",
            "  echo 'Usage: fnpack build'",
            "  echo 'Flags:'",
        ]
        if support_nosign:
            lines.append("  echo '  --nosign   skip signing'")
        lines += [
            "  echo '  --key string'",
            "  echo '  --cert string'",
            "  exit 0",
            "fi",
            "if [ \"$1\" = \"--help\" ]; then",
            "  echo 'Usage: fnpack'",
            "  echo 'Flags:'",
        ]
        if support_nosign:
            lines.append("  echo '  --nosign   skip signing'")
        lines += [
            "  exit 0",
            "fi",
            "if [ \"$1\" = \"build\" ]; then",
            "  printf '%s\\n' \"$@\" > " + shlex.quote(str(argv_log)),
            "  out=''",
            "  prev=''",
            "  for a in \"$@\"; do",
            "    if [ \"$prev\" = \"-d\" ]; then out=\"$a\"; fi",
            "    prev=\"$a\"",
            "  done",
            "  if [ -n \"$out\" ]; then printf 'fake-fpk-bytes' > \"$out/fake.fpk\"; fi",
            "  echo 'fake build ok'",
            "  exit 0",
            "fi",
            "exit 1",
        ]
        tool.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tool.chmod(0o755)
        return tool, argv_log

    def test_build_fpk_uses_list_argv_shell_false_and_surfaces_notes(self):
        tool, argv_log = self._make_fake_fnpack(support_nosign=False)
        proj = self.root / "buildproj"
        proj.mkdir()
        (proj / "stale.fpk").write_bytes(b"stale")

        self.server.ensure_fnpack = lambda: (str(tool), "fake fnpack")
        if hasattr(self.server, "_FNPACK_CAPS"):
            self.server._FNPACK_CAPS = {}

        real_run = subprocess.run
        run_calls = []

        def spy_run(cmd, *args, **kwargs):
            run_calls.append((cmd, dict(kwargs)))
            return real_run(cmd, *args, **kwargs)

        orig_sh = getattr(self.server, "sh", None)
        sh_calls = []
        if callable(orig_sh):
            def spy_sh(cmd, *args, **kwargs):
                sh_calls.append((cmd, dict(kwargs)))
                return orig_sh(cmd, *args, **kwargs)
            self.server.sh = spy_sh

        with mock.patch.object(self.server.subprocess, "run", side_effect=spy_run):
            result = self.server.build_fpk(str(proj), sign=False)

        self.assertTrue(result.get("ok"), "build_fpk failed: %r" % result)
        self.assertTrue(result.get("fpk"), "build_fpk returned no fpk path")
        self.assertTrue(Path(result["fpk"]).is_file(), "fake fnpack output was not picked up")
        self.assertEqual(Path(result["fpk"]).name, "fake.fpk")
        self.assertFalse((proj / "stale.fpk").exists(), "stale fpk was not cleaned up")

        build_calls = []
        for cmd, kwargs in run_calls:
            if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[0]) == str(tool):
                if str(cmd[1]) == "build" and "--help" not in cmd and "--version" not in cmd:
                    build_calls.append((cmd, kwargs))
        self.assertTrue(build_calls, "no actual fnpack build invocation captured via subprocess.run")
        for cmd, kwargs in build_calls:
            with self.subTest(cmd=cmd):
                self.assertIsInstance(cmd, (list, tuple), "build argv must be a list/tuple")
                self.assertFalse(kwargs.get("shell", False), "build must run with shell=False")
        if sh_calls:
            build_sh = [c for c, _k in sh_calls
                        if isinstance(c, (list, tuple)) and len(c) >= 2
                        and str(c[0]) == str(tool) and str(c[1]) == "build" and "--help" not in c]
            self.assertTrue(build_sh, "build_fpk did not invoke fnpack build with list argv")

        self.assertTrue(argv_log.is_file(), "fake fnpack build was not executed")
        argv = argv_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(argv[:2], ["build", "-d"])
        self.assertNotIn("--nosign", argv, "old fnpack should not receive unsupported --nosign")
        self.assertEqual(Path(argv[-1]).resolve(), proj.resolve())

        notes = result.get("notes")
        self.assertIsInstance(notes, list, "build result must surface a notes list")
        self.assertTrue(notes, "old fnpack fallback should surface a note")
        note_text = " ".join(str(n) for n in notes).lower()
        self.assertTrue(
            any(tok in note_text for tok in ("nosign", "签名", "旧版", "不支持")),
            "fallback note did not explain missing --nosign support: %r" % notes,
        )


if __name__ == "__main__":
    unittest.main()
