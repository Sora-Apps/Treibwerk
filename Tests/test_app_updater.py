"""Automatisierte Tests für den sicheren GitHub-In-App-Updater & In-Place-Update."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.request
import winreg
import zipfile
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtWidgets import QApplication

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Quellcode"))

import setup_run
from treibwerk.config import APP_VERSION, SETUP_ASSET_NAME, SETUP_SHA256_ASSET_NAME
from treibwerk.core.app_updater import (
    ALLOWED_GITHUB_API_HOSTS,
    ALLOWED_GITHUB_DOWNLOAD_HOSTS,
    AppReleaseInfo,
    _SafeGitHubRedirectHandler,
    check_for_app_update,
    classify_update_kind,
    detect_runtime_mode,
    download_and_verify_app_update,
    is_newer_version,
    parse_semver,
    parse_sha256_file,
    update_kind_label_de,
    validate_https_url,
    verify_sha256,
)
from treibwerk.core.installer import (
    INSTALLED_MARKER_NAME,
    PORTABLE_MARKER_NAME,
    InstallMode,
    perform_installation,
    perform_in_place_update,
)
from treibwerk.ui.settings_dialog import SettingsDialog
from treibwerk.utils.audit_db import AuditDatabase


class _FakeResponse:
    def __init__(self, data: bytes, url: str, headers: dict[str, str] | None = None) -> None:
        self._bio = io.BytesIO(data)
        self._url = url
        self.headers = headers or {"Content-Length": str(len(data))}

    def read(self, n: int = -1) -> bytes:
        return self._bio.read(n)

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_args) -> None:
        return None


def _build_fake_payload_zip(zip_path: Path, exe_bytes: bytes = b"MZ-NEW-EXE", dll_name: str = "new.dll") -> Path:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Treibwerk.exe", exe_bytes)
        zf.writestr(f"_internal/{dll_name}", b"DLL-BYTES")
    return zip_path


class TestAppUpdater(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def test_semver_parsing_and_comparison(self) -> None:
        self.assertEqual(parse_semver("v1.2.3"), (1, 2, 3))
        self.assertEqual(parse_semver("1.2.3-rc1"), (1, 2, 3))
        self.assertTrue(is_newer_version("v1.0.1", "1.0.0"))
        self.assertTrue(is_newer_version("1.0.10", "1.0.9"))
        self.assertTrue(is_newer_version("1.1", "1.0.9"))
        self.assertFalse(is_newer_version("1.0.0", "1.0.0"))
        self.assertFalse(is_newer_version("0.9.9", "1.0.0"))
        self.assertEqual(classify_update_kind("1.0.1", "1.0.0"), "patch")
        self.assertEqual(classify_update_kind("1.0.10", "1.0.9"), "patch")
        self.assertEqual(classify_update_kind("1.1.0", "1.0.5"), "minor")
        self.assertEqual(classify_update_kind("2.0.0", "1.9.9"), "major")
        self.assertEqual(classify_update_kind("1.0.0", "1.0.0"), "none")
        self.assertEqual(update_kind_label_de("patch"), "Patch-Update (Fehlerbehebung)")
        self.assertEqual(update_kind_label_de("minor"), "Funktionsupdate (Minor)")
        self.assertEqual(update_kind_label_de("major"), "Hauptversion (Major)")
        with self.assertRaises(ValueError):
            parse_semver("latest")

    def test_version_single_source_and_semver(self) -> None:
        import treibwerk

        self.assertEqual(treibwerk.__version__, APP_VERSION)
        self.assertRegex(APP_VERSION, r"^\d+\.\d+\.\d+$")

    def test_parse_sha256_file_variants_and_fail_closed(self) -> None:
        digest = "a" * 64
        other = "b" * 64
        self.assertEqual(parse_sha256_file(f"{digest}  {SETUP_ASSET_NAME}\n"), digest)
        self.assertEqual(parse_sha256_file(f"{digest.upper()} *{SETUP_ASSET_NAME}\n"), digest)
        multi = f"# comment\n{other}  other.zip\n{digest}  {SETUP_ASSET_NAME}\n"
        self.assertEqual(parse_sha256_file(multi), digest)
        self.assertEqual(parse_sha256_file(digest), digest)

        with self.assertRaises(ValueError):
            parse_sha256_file("")
        with self.assertRaises(ValueError):
            parse_sha256_file(f"not-a-hash  {SETUP_ASSET_NAME}")
        with self.assertRaises(ValueError):
            parse_sha256_file(f"{other}  wrong-file.exe\n")

    def test_url_and_redirect_host_whitelist(self) -> None:
        self.assertEqual(
            validate_https_url("https://api.github.com/repos/Sora-Apps/Treibwerk/releases/latest", ALLOWED_GITHUB_API_HOSTS),
            "https://api.github.com/repos/Sora-Apps/Treibwerk/releases/latest",
        )
        self.assertEqual(
            validate_https_url("https://objects.githubusercontent.com/some/file.exe", ALLOWED_GITHUB_DOWNLOAD_HOSTS),
            "https://objects.githubusercontent.com/some/file.exe",
        )
        with self.assertRaises(ValueError):
            validate_https_url("http://github.com/Sora-Apps/Treibwerk", ALLOWED_GITHUB_DOWNLOAD_HOSTS)
        with self.assertRaises(ValueError):
            validate_https_url("https://evil.example.com/Treibwerk-Setup.exe", ALLOWED_GITHUB_DOWNLOAD_HOSTS)

        handler = _SafeGitHubRedirectHandler(ALLOWED_GITHUB_DOWNLOAD_HOSTS)
        req = urllib.request.Request("https://github.com/Sora-Apps/Treibwerk/releases/download/v1.1.0/Treibwerk-Setup.exe")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.com/payload.exe")

    def test_check_for_app_update_newer_current_draft_and_missing_sha256(self) -> None:
        api_url = "https://api.github.com/repos/Sora-Apps/Treibwerk/releases/latest"
        payload_newer = {
            "tag_name": "v1.1.0",
            "name": "Treibwerk 1.1.0",
            "body": "Verbesserungen",
            "published_at": "2026-12-07T16:00:00Z",
            "html_url": "https://github.com/Sora-Apps/Treibwerk/releases/tag/v1.1.0",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": SETUP_ASSET_NAME,
                    "size": 123456,
                    "browser_download_url": "https://github.com/Sora-Apps/Treibwerk/releases/download/v1.1.0/Treibwerk-Setup.exe",
                },
                {
                    "name": SETUP_SHA256_ASSET_NAME,
                    "size": 90,
                    "browser_download_url": "https://github.com/Sora-Apps/Treibwerk/releases/download/v1.1.0/Treibwerk-Setup.exe.sha256",
                },
            ],
        }

        with patch(
            "treibwerk.core.app_updater._fetch_url",
            return_value=_FakeResponse(json.dumps(payload_newer).encode("utf-8"), api_url),
        ):
            info = check_for_app_update(current_version="1.0.0")
            self.assertTrue(info.is_update_available)
            self.assertEqual(info.version, "1.1.0")
            self.assertEqual(info.setup_size, 123456)

        with patch(
            "treibwerk.core.app_updater._fetch_url",
            return_value=_FakeResponse(json.dumps(payload_newer).encode("utf-8"), api_url),
        ):
            info_same = check_for_app_update(current_version="1.1.0")
            self.assertFalse(info_same.is_update_available)

        payload_draft = dict(payload_newer, draft=True)
        with patch(
            "treibwerk.core.app_updater._fetch_url",
            return_value=_FakeResponse(json.dumps(payload_draft).encode("utf-8"), api_url),
        ):
            with self.assertRaises(RuntimeError):
                check_for_app_update(current_version="1.0.0")

        payload_no_sha = dict(payload_newer, assets=[payload_newer["assets"][0]])
        with patch(
            "treibwerk.core.app_updater._fetch_url",
            return_value=_FakeResponse(json.dumps(payload_no_sha).encode("utf-8"), api_url),
        ):
            with self.assertRaises(RuntimeError):
                check_for_app_update(current_version="1.0.0")

    def test_download_and_verify_app_update_success_and_tamper_abort(self) -> None:
        setup_bytes = b"MZ" + (b"TREIBWERK-SETUP-DATA" * 200)
        good_sha = hashlib.sha256(setup_bytes).hexdigest().lower()
        sha_text = f"{good_sha}  {SETUP_ASSET_NAME}\n".encode("utf-8")

        rel = AppReleaseInfo(
            tag_name="v1.1.0",
            version="1.1.0",
            name="Treibwerk 1.1.0",
            body="Notes",
            published_at="2026-12-07T16:00:00Z",
            html_url="https://github.com/Sora-Apps/Treibwerk/releases/tag/v1.1.0",
            setup_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.1.0/Treibwerk-Setup.exe",
            setup_size=len(setup_bytes),
            sha256_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.1.0/Treibwerk-Setup.exe.sha256",
            is_update_available=True,
            current_version="1.0.0",
        )

        def fake_fetch(url: str, *_args, **_kwargs):
            if url.endswith(".sha256"):
                return _FakeResponse(sha_text, url)
            return _FakeResponse(setup_bytes, url)

        with tempfile.TemporaryDirectory() as td:
            staging = Path(td)
            with patch("treibwerk.core.app_updater._fetch_url", side_effect=fake_fetch):
                res = download_and_verify_app_update(rel, staging_dir=staging)
                self.assertTrue(res.setup_path.is_file())
                self.assertEqual(res.actual_sha256, good_sha)
                ok, actual = verify_sha256(res.setup_path, good_sha)
                self.assertTrue(ok)
                self.assertEqual(actual, good_sha)
                self.assertFalse(any(p.name.endswith(".part") for p in staging.iterdir()))

            # 1-Byte Manipulation -> Fail-Closed & .part bereinigt
            tampered = bytearray(setup_bytes)
            tampered[10] ^= 0xFF

            def fake_fetch_tampered(url: str, *_args, **_kwargs):
                if url.endswith(".sha256"):
                    return _FakeResponse(sha_text, url)
                return _FakeResponse(bytes(tampered), url)

            staging2 = Path(td) / "tamper"
            with patch("treibwerk.core.app_updater._fetch_url", side_effect=fake_fetch_tampered):
                with self.assertRaises(ValueError):
                    download_and_verify_app_update(rel, staging_dir=staging2)
                self.assertFalse(any(p.name.endswith(".part") for p in staging2.iterdir()))

            # Nicht-MZ-Binary -> Fail-Closed
            non_mz = b"NOT-AN-EXE-PAYLOAD"
            non_mz_sha = f"{hashlib.sha256(non_mz).hexdigest()}  {SETUP_ASSET_NAME}\n".encode("utf-8")

            def fake_fetch_non_mz(url: str, *_args, **_kwargs):
                if url.endswith(".sha256"):
                    return _FakeResponse(non_mz_sha, url)
                return _FakeResponse(non_mz, url)

            staging3 = Path(td) / "nonmz"
            with patch("treibwerk.core.app_updater._fetch_url", side_effect=fake_fetch_non_mz):
                with self.assertRaises(ValueError):
                    download_and_verify_app_update(rel, staging_dir=staging3)

    def test_perform_in_place_update_portable_and_installed_preserve_data(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            zip_v1 = _build_fake_payload_zip(root / "v1.zip", b"MZ-V1", "old.dll")
            zip_v2 = _build_fake_payload_zip(root / "v2.zip", b"MZ-V2", "new.dll")

            # 1. Portabler Ordner
            portable_dir = root / "Treibwerk-Portabel"
            perform_installation(InstallMode.PORTABLE, portable_dir, payload_zip=zip_v1)
            (portable_dir / "Daten" / "treibwerk_audit.db").write_text("KEEP-DB", encoding="utf-8")
            (portable_dir / "Daten" / "backups" / "keep.bak").write_text("KEEP-BAK", encoding="utf-8")

            res_port = perform_in_place_update(portable_dir, payload_zip=zip_v2, relaunch=False)
            self.assertTrue(res_port.success)
            self.assertEqual(res_port.mode, InstallMode.PORTABLE)
            self.assertEqual((portable_dir / "Treibwerk.exe").read_bytes(), b"MZ-V2")
            self.assertFalse((portable_dir / "_internal" / "old.dll").exists())
            self.assertTrue((portable_dir / "_internal" / "new.dll").is_file())
            self.assertEqual((portable_dir / "Daten" / "treibwerk_audit.db").read_text(encoding="utf-8"), "KEEP-DB")
            self.assertEqual((portable_dir / "Daten" / "backups" / "keep.bak").read_text(encoding="utf-8"), "KEEP-BAK")
            self.assertTrue((portable_dir / PORTABLE_MARKER_NAME).is_file())
            self.assertFalse((portable_dir / INSTALLED_MARKER_NAME).exists())

            # 2. Installierter Ordner (mit bestehender Verknüpfung & Test-Registry-Key)
            inst_dir = root / "Treibwerk-Installed"
            sm_dir = root / "StartMenu"
            dt_dir = root / "Desktop"
            sm_dir.mkdir()
            dt_dir.mkdir()
            test_reg_subkey = r"SOFTWARE\Treibwerk_Test_InPlace_Update"
            try:
                perform_installation(
                    InstallMode.INSTALL,
                    inst_dir,
                    payload_zip=zip_v1,
                    register_uninstall=True,
                    create_start_menu_shortcut=True,
                    create_desktop_shortcut=False,
                    start_menu_dir=sm_dir,
                    desktop_dir=dt_dir,
                    reg_root=winreg.HKEY_CURRENT_USER,
                    reg_subkey=test_reg_subkey,
                )
                (inst_dir / "Daten" / "backups" / "inst.bak").write_text("KEEP-INST", encoding="utf-8")
                self.assertTrue((sm_dir / "Treibwerk.lnk").is_file())
                self.assertFalse((dt_dir / "Treibwerk.lnk").exists())

                res_inst = perform_in_place_update(
                    inst_dir,
                    payload_zip=zip_v2,
                    relaunch=False,
                    reg_root=winreg.HKEY_CURRENT_USER,
                    reg_subkey=test_reg_subkey,
                )
                self.assertTrue(res_inst.success)
                self.assertEqual(res_inst.mode, InstallMode.INSTALL)
                self.assertEqual((inst_dir / "Treibwerk.exe").read_bytes(), b"MZ-V2")
                self.assertEqual((inst_dir / "Daten" / "backups" / "inst.bak").read_text(encoding="utf-8"), "KEEP-INST")
                self.assertTrue((sm_dir / "Treibwerk.lnk").is_file())
                self.assertFalse((dt_dir / "Treibwerk.lnk").exists())
                meta = json.loads((inst_dir / INSTALLED_MARKER_NAME).read_text(encoding="utf-8"))
                self.assertEqual(len(meta.get("shortcut_paths", [])), 1)
                self.assertEqual(meta.get("version"), APP_VERSION)

                mode_det, _, is_frz = detect_runtime_mode(inst_dir, is_frozen=True)
                self.assertEqual(mode_det, "installed")
                self.assertTrue(is_frz)
            finally:
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, test_reg_subkey)
                except OSError:
                    pass

    def test_parse_update_args_and_settings_dialog_app_update_tab(self) -> None:
        self.assertIsNone(setup_run.parse_update_args([]))
        parsed = setup_run.parse_update_args(
            ["--update-target", r"C:\Apps\Treibwerk", "--update-mode", "portable", "--wait-pid", "4242", "--relaunch", "--silent"]
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["target_dir"], Path(r"C:\Apps\Treibwerk"))
        self.assertEqual(parsed["mode"], InstallMode.PORTABLE)
        self.assertEqual(parsed["wait_pid"], 4242)
        self.assertTrue(parsed["relaunch"])
        self.assertTrue(parsed["silent"])

        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            db.set_setting("theme_mode", "light")
            dlg = SettingsDialog(db)
            try:
                self.assertEqual(dlg.cat_list.count(), 4)
                self.assertEqual(dlg.pages.count(), 4)
                self.assertEqual(dlg.cat_list.item(3).text(), "App-Update")
                self.assertFalse(dlg.btn_install_app_update.isVisible())

                rel_new = AppReleaseInfo(
                    tag_name="v2.0.0",
                    version="2.0.0",
                    name="Treibwerk 2.0.0",
                    body="Neue Funktionen",
                    published_at="2026-12-07T16:30:00Z",
                    html_url="https://github.com/Sora-Apps/Treibwerk/releases/tag/v2.0.0",
                    setup_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v2.0.0/Treibwerk-Setup.exe",
                    setup_size=2048,
                    sha256_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v2.0.0/Treibwerk-Setup.exe.sha256",
                    is_update_available=True,
                    current_version=APP_VERSION,
                )
                dlg._on_app_update_checked(rel_new)
                self.assertFalse(dlg.btn_install_app_update.isHidden())
                self.assertTrue(dlg.btn_install_app_update.isEnabled())
                self.assertIn("Neue Funktionen", dlg.txt_release_notes.toPlainText())
                self.assertIn("Hauptversion (Major)", dlg.lbl_update_status.text())
                self.assertIn("2.0.0", dlg.lbl_update_status.text())

                rel_minor = AppReleaseInfo(
                    tag_name="v1.1.0",
                    version="1.1.0",
                    name="Treibwerk 1.1.0",
                    body="Feature",
                    published_at="2026-12-07T16:30:00Z",
                    html_url="https://github.com/Sora-Apps/Treibwerk/releases/tag/v1.1.0",
                    setup_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.1.0/Treibwerk-Setup.exe",
                    setup_size=2048,
                    sha256_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.1.0/Treibwerk-Setup.exe.sha256",
                    is_update_available=True,
                    current_version=APP_VERSION,
                    update_kind="minor",
                )
                dlg._on_app_update_checked(rel_minor)
                self.assertIn("Funktionsupdate (Minor)", dlg.lbl_update_status.text())

                rel_patch = AppReleaseInfo(
                    tag_name="v1.0.1",
                    version="1.0.1",
                    name="Treibwerk 1.0.1",
                    body="Bugfix",
                    published_at="2026-12-07T16:30:00Z",
                    html_url="https://github.com/Sora-Apps/Treibwerk/releases/tag/v1.0.1",
                    setup_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.0.1/Treibwerk-Setup.exe",
                    setup_size=2048,
                    sha256_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.0.1/Treibwerk-Setup.exe.sha256",
                    is_update_available=True,
                    current_version=APP_VERSION,
                    update_kind="patch",
                )
                dlg._on_app_update_checked(rel_patch)
                self.assertIn("Patch-Update (Fehlerbehebung)", dlg.lbl_update_status.text())

                rel_cur = AppReleaseInfo(
                    tag_name=f"v{APP_VERSION}",
                    version=APP_VERSION,
                    name=f"Treibwerk {APP_VERSION}",
                    body="Aktuell",
                    published_at="2026-12-07T16:30:00Z",
                    html_url="https://github.com/Sora-Apps/Treibwerk/releases",
                    setup_url="",
                    setup_size=0,
                    sha256_url="",
                    is_update_available=False,
                    current_version=APP_VERSION,
                )
                dlg._on_app_update_checked(rel_cur)
                self.assertTrue(dlg.btn_install_app_update.isHidden())
                self.assertIn("aktuell", dlg.lbl_update_status.text())
            finally:
                dlg.close()


if __name__ == "__main__":
    unittest.main()
