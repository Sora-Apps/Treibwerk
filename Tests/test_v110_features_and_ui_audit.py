from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QLabel,
    QPushButton,
    QRadioButton,
    QTabBar,
    QTextBrowser,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Quellcode"))

import setup_run
from treibwerk.config import APP_VERSION, SETUP_ASSET_NAME
from treibwerk.core.amd_adrenalin import AmdAdrenalinOptions
from treibwerk.core.app_updater import (
    AppReleaseInfo,
    download_and_verify_app_update,
    extract_changelog_section,
    format_release_header,
    format_release_notes_markdown,
)
from treibwerk.core.hardware_id_resolver import (
    format_device_with_hardware_hint,
    is_generic_unknown_description,
    resolve_hardware_id_info,
)
from treibwerk.core.health_probe import _detect_pending_reboot, _parse_wddm_from_driver_versions
from treibwerk.core.nvidia_cleanstall import NvidiaCleanstallOptions
from treibwerk.core.portable_guard import PortableFolderStatus
from treibwerk.core.report_exporter import export_html_report, export_json_report
from treibwerk.core.scanner import SystemInventory
from treibwerk.core.vendor_drivers import search_nvidia_direct_updates
from treibwerk.models import (
    CleanupAssessment,
    CleanupSafetyState,
    DeviceInfo,
    DriverPackage,
    SystemHealthReport,
    UpdateCandidate,
)
from treibwerk.ui.dialogs import (
    AmdDirectCenterDialog,
    AmdInstallModeDialog,
    DriverDetailsDialog,
    NvidiaInstallModeDialog,
    PortableFolderDialog,
    SafeCleanupConfirmDialog,
    UpToDateDevicesDialog,
)
from treibwerk.ui.installer_dialog import InstallerWizardDialog, UninstallDialog
from treibwerk.ui.main_window import MainWindow
from treibwerk.ui.settings_dialog import SettingsDialog
from treibwerk.ui.theme import ElidedLabel
from treibwerk.utils.audit_db import AuditDatabase


class _FakeHttpResp:
    def __init__(self, data: bytes, url: str = "") -> None:
        self._data = data
        self._pos = 0
        self._url = url
        self.headers = {"Content-Length": str(len(data))}

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            out = self._data[self._pos :]
            self._pos = len(self._data)
            return out
        out = self._data[self._pos : self._pos + n]
        self._pos += len(out)
        return out

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class TestV110FeaturesAndUiAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setFont(QFont("Segoe UI", 9))

    def test_changelog_extraction_header_and_markdown_rendering(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        changelog_path = repo_root / "CHANGELOG.md"
        self.assertTrue(changelog_path.is_file())
        section_110 = extract_changelog_section(changelog_path.read_text(encoding="utf-8"), "1.1.0")
        self.assertIn("Game Ready", section_110)
        self.assertIn("CHANGELOG.md", section_110)
        section_120 = extract_changelog_section(changelog_path.read_text(encoding="utf-8"), "1.2.0")
        self.assertIn("Rollback", section_120)
        section_cur = extract_changelog_section(changelog_path.read_text(encoding="utf-8"), APP_VERSION)
        self.assertTrue(section_cur.strip())

        rel = AppReleaseInfo(
            tag_name="v1.0.1",
            version="1.0.1",
            name="v1.0.1",
            body="**Full Changelog**: https://github.com/Sora-Apps/Treibwerk/compare/v1.0.0...v1.0.1",
            published_at="2026-12-07T16:30:00Z",
            html_url="https://github.com/Sora-Apps/Treibwerk/releases/tag/v1.0.1",
            setup_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.0.1/Treibwerk-Setup.exe",
            setup_size=1024,
            sha256_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.0.1/Treibwerk-Setup.exe.sha256",
            is_update_available=False,
            current_version="1.0.1",
        )
        hdr = format_release_header(rel)
        self.assertEqual(hdr, "Treibwerk v1.0.1 · Veröffentlicht: 07.12.2026")
        self.assertNotIn("v1.0.1 (v1.0.1)", hdr)

        md = format_release_notes_markdown(rel)
        self.assertIn("[Auf GitHub ansehen](https://github.com/Sora-Apps/Treibwerk/compare/v1.0.0...v1.0.1)", md)
        self.assertNotIn("**Full Changelog**", md)

        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            dlg = SettingsDialog(db)
            self.assertIsInstance(dlg.txt_release_notes, QTextBrowser)
            dlg._on_app_update_checked(rel)
            plain = dlg.txt_release_notes.toPlainText()
            self.assertIn("Treibwerk v1.0.1", plain)
            self.assertNotIn("v1.0.1 (v1.0.1)", plain)
            self.assertNotIn("**Full Changelog**", plain)
            dlg.close()

    def test_app_updater_cleans_stale_setup_files(self) -> None:
        setup_bytes = b"MZ" + (b"TREIBWERK-UPDATE" * 50)
        sha_hex = hashlib.sha256(setup_bytes).hexdigest().lower()
        sha_txt = f"{sha_hex}  {SETUP_ASSET_NAME}\n".encode("utf-8")
        rel = AppReleaseInfo(
            tag_name="v1.1.0",
            version="1.1.0",
            name="Treibwerk v1.1.0",
            body="Update",
            published_at="2026-12-07T18:00:00Z",
            html_url="https://github.com/Sora-Apps/Treibwerk/releases/tag/v1.1.0",
            setup_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.1.0/Treibwerk-Setup.exe",
            setup_size=len(setup_bytes),
            sha256_url="https://github.com/Sora-Apps/Treibwerk/releases/download/v1.1.0/Treibwerk-Setup.exe.sha256",
            is_update_available=True,
            current_version="1.0.1",
        )

        def fake_fetch(url: str, *_a, **_kw):
            if url.endswith(".sha256"):
                return _FakeHttpResp(sha_txt, url)
            return _FakeHttpResp(setup_bytes, url)

        with tempfile.TemporaryDirectory() as td:
            staging = Path(td)
            stale = staging / "Treibwerk-Setup-1.0.0.exe"
            stale.write_bytes(b"OLD")
            with patch("treibwerk.core.app_updater._fetch_url", side_effect=fake_fetch):
                res = download_and_verify_app_update(rel, staging_dir=staging)
            self.assertFalse(stale.exists())
            self.assertTrue(res.setup_path.is_file())

    def test_nvidia_game_ready_and_studio_branch_with_fallback(self) -> None:
        gpu = DeviceInfo(
            instance_id=r"PCI\VEN_10DE&DEV_2684&SUBSYS_00000000&REV_A1\4&1&0&0008",
            description="NVIDIA GeForce RTX 4090",
            class_name="Display",
            class_guid="{4d36e968-e325-11ce-bfc1-08002be10318}",
            manufacturer="NVIDIA",
            status="Started",
            driver_version="32.0.15.6636",
            driver_date="2025-12-01",
            driver_provider="NVIDIA",
            hardware_ids=[r"PCI\VEN_10DE&DEV_2684"],
        )
        inv = SystemInventory(connected_devices=[gpu])
        requested_urls: list[str] = []

        def fake_urlopen(req, timeout=15):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            requested_urls.append(url)
            if "upCRD=1" in url:
                payload = {
                    "IDS": [
                        {
                            "downloadInfo": {
                                "ID": "777",
                                "IsWHQL": "1",
                                "IsBeta": "0",
                                "Version": "572.16",
                                "NameLocalized": "NVIDIA%20Studio-Treiber",
                                "ReleaseDateTime": "01/15/2026",
                                "DownloadURL": "https://de.download.nvidia.com/Windows/572.16/572.16-desktop-win10-win11-64bit-international-nsd-dch-whql.exe",
                                "DownloadURLFileSize": "750 MB",
                            }
                        }
                    ]
                }
            else:
                payload = {
                    "IDS": [
                        {
                            "downloadInfo": {
                                "ID": "888",
                                "IsWHQL": "1",
                                "IsBeta": "0",
                                "Version": "572.42",
                                "NameLocalized": "GeForce%20Game%20Ready-Treiber",
                                "ReleaseDateTime": "02/01/2026",
                                "DownloadURL": "https://de.download.nvidia.com/Windows/572.42/572.42-desktop-win10-win11-64bit-international-dch-whql.exe",
                                "DownloadURLFileSize": "760 MB",
                            }
                        }
                    ]
                }
            return _FakeHttpResp(json.dumps(payload).encode("utf-8"), url)

        with patch(
            "treibwerk.core.vendor_drivers._fetch_nvidia_product_table",
            return_value=[("GeForce RTX 4090", "127", "995")],
        ), patch("urllib.request.urlopen", side_effect=fake_urlopen):
            cands_studio, msg_studio = search_nvidia_direct_updates(inv, driver_branch="studio")
            self.assertEqual(len(cands_studio), 1)
            self.assertIn("Studio", cands_studio[0].title)
            self.assertIn("Studio", msg_studio)
            self.assertTrue(any("upCRD=1" in u for u in requested_urls))

            # Fallback to Game Ready if Studio returns empty
            def fake_urlopen_fallback(req, timeout=15):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                if "upCRD=1" in url:
                    return _FakeHttpResp(json.dumps({"IDS": []}).encode("utf-8"), url)
                return fake_urlopen(req, timeout=timeout)

        with patch(
            "treibwerk.core.vendor_drivers._fetch_nvidia_product_table",
            return_value=[("GeForce RTX 4090", "127", "995")],
        ), patch("urllib.request.urlopen", side_effect=fake_urlopen_fallback):
            cands_fb, _ = search_nvidia_direct_updates(inv, driver_branch="studio")
            self.assertEqual(len(cands_fb), 1)
            self.assertIn("Kein Studio-Treiber", cands_fb[0].notes)

        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            dlg = SettingsDialog(db)
            idx = dlg.cmb_nvidia_branch.findData("studio")
            self.assertGreaterEqual(idx, 0)
            dlg.cmb_nvidia_branch.setCurrentIndex(idx)
            cfg = dlg.collect_settings()
            self.assertEqual(cfg["nvidia_driver_branch"], "studio")
            dlg.close()

    def test_persistent_nvidia_and_amd_profiles(self) -> None:
        nv_opts = NvidiaCleanstallOptions.minimal()
        nv_opts.disable_mpo = True
        nv_loaded = NvidiaCleanstallOptions.from_dict(nv_opts.to_dict())
        self.assertEqual(nv_loaded, nv_opts)

        amd_opts = AmdAdrenalinOptions.driver_only()
        amd_opts.disable_ulps = True
        amd_loaded = AmdAdrenalinOptions.from_dict(amd_opts.to_dict())
        self.assertEqual(amd_loaded, amd_opts)

        dlg_nv = NvidiaInstallModeDialog(
            "GeForce Game Ready-Treiber 572.42 (WHQL)",
            "C:/tmp/nv.exe",
            initial_options=nv_opts,
        )
        self.assertFalse(dlg_nv.chk_physx.isChecked())
        self.assertTrue(dlg_nv.chk_no_mpo.isChecked())
        self.assertFalse(dlg_nv.lbl_saved_profile_badge.isHidden())
        dlg_nv.btn_install_tweaked.click()
        self.assertTrue(dlg_nv.remember_profile)
        dlg_nv.close()

        dlg_amd = AmdInstallModeDialog(
            "AMD Chipset Software 8.11.26.148 (WHQL)",
            "C:/tmp/amd_chip.exe",
            is_chipset=True,
            initial_options=amd_opts,
        )
        # Bei Chipsatz ist driver_only deaktiviert -> sauberer Fallback auf full_direct
        self.assertEqual(dlg_amd.btn_preset_full.property("variant"), "primary")
        self.assertFalse(dlg_amd.lbl_saved_profile_badge.isHidden())
        dlg_amd.btn_install_direct.click()
        self.assertTrue(dlg_amd.remember_profile)
        dlg_amd.close()

        with tempfile.TemporaryDirectory() as td:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td) / "audit.db"))
            win._save_nvidia_profile(nv_opts)
            win._save_amd_profile(amd_opts, is_chipset=False)
            self.assertEqual(win._load_saved_nvidia_profile(), nv_opts)
            self.assertEqual(win._load_saved_amd_profile(is_chipset=False), amd_opts)
            win.close()

    def test_hardware_id_resolver_and_code28_display(self) -> None:
        self.assertTrue(is_generic_unknown_description("Unbekanntes Gerät", 28))
        info_pci = resolve_hardware_id_info([r"PCI\VEN_8086&DEV_A77D&SUBSYS_12345678"])
        self.assertIsNotNone(info_pci)
        assert info_pci is not None
        self.assertIn("Intel Management Engine", info_pci.summary_de)

        info_usb = resolve_hardware_id_info([r"USB\VID_046D&PID_C539"])
        self.assertIsNotNone(info_usb)
        assert info_usb is not None
        self.assertIn("Logitech", info_usb.summary_de)

        info_acpi = resolve_hardware_id_info([r"ACPI\AMDI0010\0"])
        self.assertIsNotNone(info_acpi)
        assert info_acpi is not None
        self.assertIn("AMD", info_acpi.summary_de)

        formatted = format_device_with_hardware_hint("Unbekanntes Gerät", info_pci.summary_de)
        self.assertIn("Erkannt:", formatted)

        with tempfile.TemporaryDirectory() as td:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td) / "audit.db"))
            dev = DeviceInfo(
                instance_id=r"PCI\VEN_8086&DEV_A77D\0",
                description="Unbekanntes Gerät",
                class_name="Unknown",
                class_guid="",
                manufacturer="",
                status="Problem",
                problem_code=28,
                hardware_ids=[r"PCI\VEN_8086&DEV_A77D"],
                resolved_hardware_hint=info_pci.summary_de,
            )
            win.tools_view.set_problem_devices([dev])
            self.assertIn("Intel Management Engine", win.tools_view.tbl_problems.item(0, 0).text())
            self.assertIn("Intel Management Engine", win.tools_view.tbl_problems.item(0, 3).text())
            win.close()

    def test_gpu_gaming_status_reboot_detection_and_reports(self) -> None:
        self.assertEqual(_parse_wddm_from_driver_versions(["10.0.26100.1", "32.0.15.6636"]), "WDDM 3.2")
        self.assertEqual(_parse_wddm_from_driver_versions(["31.0.24002.92"]), "WDDM 3.1")

        dev_reboot = DeviceInfo(
            instance_id=r"PCI\VEN_10DE&DEV_2684\1",
            description="NVIDIA GeForce RTX 4090",
            class_name="Display",
            class_guid="",
            manufacturer="NVIDIA",
            status="Problem",
            problem_code=14,
        )
        inv = SystemInventory(connected_devices=[dev_reboot])
        with patch("treibwerk.core.health_probe.winreg.OpenKey", side_effect=OSError("none")):
            pending, reasons, devs = _detect_pending_reboot(inv)
        self.assertTrue(pending)
        self.assertIn("NVIDIA GeForce RTX 4090", devs)
        self.assertTrue(any("Code 14/38" in r for r in reasons))

        health = SystemHealthReport(
            os_caption="Windows 11 Pro",
            os_build="26100",
            cpu_name="AMD Ryzen 7 9800X3D",
            gpu_names=["NVIDIA GeForce RTX 4090"],
            ram_gb=64.0,
            motherboard="ASUS ROG STRIX X870E",
            secure_boot_enabled=True,
            hvci_running=True,
            tpm_present=True,
            tpm_version="2.0",
            hags_enabled=True,
            resizable_bar_enabled=True,
            wddm_version="WDDM 3.2",
            reboot_pending=True,
            reboot_reasons=reasons,
            reboot_pending_devices=devs,
        )

        with tempfile.TemporaryDirectory() as td:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td) / "audit.db"))
            win.tools_view.set_system_info(inv, health, [])
            self.assertEqual(win.tools_view.badge_si_rbar.text(), "Aktiv")
            self.assertEqual(win.tools_view.badge_si_hags.text(), "Aktiv")
            self.assertEqual(win.tools_view.badge_si_wddm.text(), "WDDM 3.2")
            self.assertEqual(win.tools_view.badge_si_tpm.text(), "Aktiv (2.0)")
            self.assertIn("Resizable BAR", win.tools_view._sysinfo_plaintext)

            win.updates_view.set_reboot_status(True, devs, reasons)
            self.assertFalse(win.updates_view.reboot_banner.isHidden())
            self.assertIn("RTX 4090", win.updates_view.lbl_reboot_msg.text())
            win.updates_view.btn_reboot_later.click()
            self.assertTrue(win.updates_view.reboot_banner.isHidden())

            html_p = export_html_report(inv, health, output_path=Path(td) / "r.html")
            json_p = export_json_report(inv, health, output_path=Path(td) / "r.json")
            html_txt = html_p.read_text(encoding="utf-8")
            self.assertIn("WDDM 3.2", html_txt)
            self.assertIn("rBAR: Aktiv", html_txt)
            self.assertIn("Neustart ausstehend", html_txt)
            j_data = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(j_data["health_report"]["wddm_version"], "WDDM 3.2")
            win.close()

    def test_expanded_qt_ampersand_ast_audit(self) -> None:
        ui_root = Path(__file__).resolve().parents[1] / "Quellcode" / "treibwerk" / "ui"
        setup_py = Path(__file__).resolve().parents[1] / "Quellcode" / "setup_run.py"
        non_mnemonic = {
            "QLabel",
            "ElidedLabel",
            "_ToolTileFrame",
            "_QuickTileFrame",
            "QTableWidgetItem",
            "QListWidgetItem",
            "StatCard",
            "make_section_header",
            "setWindowTitle",
            "setToolTip",
            "addItem",
            "information",
            "warning",
            "critical",
            "question",
        }
        mnemonic = {"QPushButton", "QCheckBox", "QRadioButton", "QAction", "addTab"}

        files = [*sorted(ui_root.rglob("*.py")), setup_py]
        for py_file in files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if isinstance(node.func, ast.Name):
                    fn = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    fn = node.func.attr
                else:
                    continue
                if fn not in non_mnemonic and fn not in mnemonic:
                    continue
                for arg in node.args:
                    if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
                        continue
                    txt = arg.value
                    if fn in non_mnemonic:
                        self.assertNotIn(
                            "&&",
                            txt,
                            f"Sichtbares '&&' in {py_file.name}:{node.lineno} {fn}({txt!r})",
                        )
                    else:
                        self.assertIsNone(
                            re.search(r"(?<!&)&(?!&)", txt),
                            f"Unescaped '&' in {py_file.name}:{node.lineno} {fn}({txt!r})",
                        )

    def _audit_widget_tree_no_clipping_or_double_ampersand(self, root: QDialog | MainWindow, label: str) -> None:
        self.app.processEvents()
        if isinstance(root, QDialog):
            msh = root.minimumSizeHint()
            self.assertGreaterEqual(
                root.height(),
                msh.height(),
                f"{label}: Dialoghöhe {root.height()} < minimumSizeHint {msh.height()}",
            )

        for lbl in root.findChildren(QLabel):
            if not lbl.isVisibleTo(root):
                continue
            txt = lbl.text()
            self.assertNotIn("&&", txt, f"{label}: Sichtbares '&&' in QLabel {txt!r}")
            if isinstance(lbl, ElidedLabel) or lbl.wordWrap() or lbl.textFormat() == 1:
                continue
            if txt and lbl.width() > 0 and "<" not in txt:
                need_w = lbl.sizeHint().width()
                self.assertLessEqual(
                    need_w,
                    lbl.width() * 2 + 12,
                    f"{label}: QLabel abgeschnitten {txt!r} ({need_w} > {lbl.width()})",
                )

        for btn in root.findChildren(QPushButton):
            if not btn.isVisibleTo(root):
                continue
            txt = btn.text()
            if not txt:
                continue
            self.assertIsNone(
                re.search(r"(?<!&)&(?!&)", txt),
                f"{label}: Unescaped '&' in QPushButton {txt!r}",
            )
            rendered = txt.replace("&&", "&")
            need_w = btn.sizeHint().width()
            self.assertLessEqual(
                need_w,
                btn.width() * 2 + 12,
                f"{label}: QPushButton abgeschnitten {rendered!r} ({need_w} > {btn.width()})",
            )

        for chk in root.findChildren(QCheckBox):
            if not chk.isVisibleTo(root):
                continue
            txt = chk.text()
            if not txt:
                continue
            self.assertIsNone(
                re.search(r"(?<!&)&(?!&)", txt),
                f"{label}: Unescaped '&' in QCheckBox {txt!r}",
            )
            self.assertLessEqual(
                chk.sizeHint().width(),
                chk.width() * 2 + 12,
                f"{label}: QCheckBox abgeschnitten {txt!r} ({chk.sizeHint().width()} > {chk.width()})",
            )

        for rad in root.findChildren(QRadioButton):
            if not rad.isVisibleTo(root):
                continue
            txt = rad.text()
            self.assertIsNone(
                re.search(r"(?<!&)&(?!&)", txt),
                f"{label}: Unescaped '&' in QRadioButton {txt!r}",
            )

        for tb in root.findChildren(QTabBar):
            for idx in range(tb.count()):
                txt = tb.tabText(idx)
                self.assertIsNone(
                    re.search(r"(?<!&)&(?!&)", txt),
                    f"{label}: Unescaped '&' in Tab {txt!r}",
                )

    def test_runtime_all_dialogs_popouts_and_views_layout_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")

            for mode in ("dark", "light"):
                db.set_setting("theme_mode", mode)
                win = MainWindow(auto_scan=False, audit_db=db)
                win.show()
                for nav_idx in range(4):
                    win.nav_list.setCurrentRow(nav_idx)
                    self._audit_widget_tree_no_clipping_or_double_ampersand(win, f"MainWindow[{mode}]-nav{nav_idx}")
                    if nav_idx == 2:
                        for sub_idx in range(win.tools_view.tools_stack.count()):
                            win.tools_view.open_subpage(sub_idx)
                            self._audit_widget_tree_no_clipping_or_double_ampersand(
                                win, f"MainWindow[{mode}]-tools-sub{sub_idx}"
                            )
                        win.tools_view.open_subpage(0)
                win.close()

                s_dlg = SettingsDialog(db)
                s_dlg.show()
                for tab_idx in range(4):
                    s_dlg.cat_list.setCurrentRow(tab_idx)
                    self._audit_widget_tree_no_clipping_or_double_ampersand(s_dlg, f"SettingsDialog[{mode}]-tab{tab_idx}")
                s_dlg.close()

            pkg = DriverPackage(
                published_name="oem99.inf",
                original_name="test.inf",
                provider_name="TestVendor",
                class_name="MEDIA",
                class_guid="",
                driver_version="1.0.0.0",
                driver_date="2025-01-01",
                size_bytes=2 * 1024 * 1024,
            )
            assess = CleanupAssessment(
                package=pkg,
                safety_state=CleanupSafetyState.SAFE_ORPHANED,
                eligible_for_cleanup=True,
                hard_locked=False,
                reason_title="Verwaistes Paket",
                reason_details="Kein Gerät nutzt dieses Paket.",
                reclaimable_bytes=pkg.size_bytes,
            )
            dlg_clean = SafeCleanupConfirmDialog([assess])
            dlg_clean.show()
            self._audit_widget_tree_no_clipping_or_double_ampersand(dlg_clean, "SafeCleanupConfirmDialog")
            dlg_clean.close()

            dlg_nv = NvidiaInstallModeDialog("GeForce Game Ready-Treiber 572.42 (WHQL)", "C:/tmp/nv.exe", 800_000_000)
            dlg_nv.show()
            self._audit_widget_tree_no_clipping_or_double_ampersand(dlg_nv, "NvidiaInstallModeDialog-p0")
            dlg_nv.pages.setCurrentIndex(1)
            self._audit_widget_tree_no_clipping_or_double_ampersand(dlg_nv, "NvidiaInstallModeDialog-p1")
            self.assertGreaterEqual(dlg_nv.chk_remember_profile.width(), 550)
            dlg_nv.close()

            dlg_amd = AmdInstallModeDialog("AMD Software: Adrenalin Edition 26.11.2 (WHQL)", "C:/tmp/amd.exe", 900_000_000)
            dlg_amd.show()
            self._audit_widget_tree_no_clipping_or_double_ampersand(dlg_amd, "AmdInstallModeDialog-p0")
            dlg_amd.pages.setCurrentIndex(1)
            self._audit_widget_tree_no_clipping_or_double_ampersand(dlg_amd, "AmdInstallModeDialog-p1")
            self.assertGreaterEqual(dlg_amd.chk_remember_profile.width(), 600)
            dlg_amd.close()

            dlg_center = AmdDirectCenterDialog("AMD Ryzen 7 9800X3D", "AMD Radeon RX 7900 XTX")
            dlg_center.show()
            self._audit_widget_tree_no_clipping_or_double_ampersand(dlg_center, "AmdDirectCenterDialog")
            dlg_center.close()

            p_status = PortableFolderStatus(
                exe_path=Path(r"C:\Users\Test\Desktop\Treibwerk.exe"),
                current_dir=Path(r"C:\Users\Test\Desktop"),
                suggested_dir=Path(r"C:\Users\Test\Treibwerk"),
                needs_folder=True,
                reason="Treibwerk liegt direkt auf dem Desktop.",
            )
            dlg_port = PortableFolderDialog(p_status)
            dlg_port.show()
            self._audit_widget_tree_no_clipping_or_double_ampersand(dlg_port, "PortableFolderDialog")
            dlg_port.close()

            cand = UpdateCandidate(
                update_id="u1",
                title="Realtek Audio 6.0.9800.1",
                source="Microsoft WHQL-Katalog",
                device_name="Realtek High Definition Audio",
                driver_class="MEDIA",
                provider="Realtek",
                current_version="6.0.9500.1",
                current_date="2025-05-01",
                new_version="6.0.9800.1",
                new_date="2026-10-01",
                size_bytes=25_000_000,
                matched_hwid=r"HDAUDIO\FUNC_01&VEN_10EC",
            )
            dlg_det = DriverDetailsDialog(cand)
            dlg_det.show()
            self._audit_widget_tree_no_clipping_or_double_ampersand(dlg_det, "DriverDetailsDialog")
            dlg_det.close()

            dlg_up = UpToDateDevicesDialog(
                [
                    DeviceInfo(
                        instance_id=r"PCI\VEN_10EC&DEV_8125\1",
                        description="Realtek Gaming 2.5GbE Family Controller",
                        class_name="Net",
                        class_guid="",
                        manufacturer="Realtek",
                        status="Started",
                        driver_version="11.20.1.1",
                        driver_date="2026-06-01",
                    )
                ]
            )
            dlg_up.show()
            self._audit_widget_tree_no_clipping_or_double_ampersand(dlg_up, "UpToDateDevicesDialog")
            dlg_up.close()

            wiz = InstallerWizardDialog()
            wiz.show()
            for p_idx in range(3):
                wiz.stack.setCurrentIndex(p_idx)
                self._audit_widget_tree_no_clipping_or_double_ampersand(wiz, f"InstallerWizardDialog-p{p_idx}")
            wiz.close()

            with tempfile.TemporaryDirectory() as u_td:
                udlg = UninstallDialog(Path(u_td), Path(u_td) / "Treibwerk.exe")
                udlg.show()
                self._audit_widget_tree_no_clipping_or_double_ampersand(udlg, "UninstallDialog")
                udlg.close()

            with patch.object(setup_run._InPlaceUpdateWorker, "start", return_value=None):
                upd_dlg = setup_run.InPlaceUpdateDialog({"target_dir": Path(r"C:\Program Files\Treibwerk")})
                upd_dlg.show()
                self._audit_widget_tree_no_clipping_or_double_ampersand(upd_dlg, "InPlaceUpdateDialog")
                upd_dlg._running = False
                upd_dlg.close()


if __name__ == "__main__":
    unittest.main()
