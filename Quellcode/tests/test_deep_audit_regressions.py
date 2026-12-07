"""Gezielte Regressionstests für alle kritischen & hohen Funde der Tiefenprüfung (Welle 1–3)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from treibwerk import config as cfg
from treibwerk.core import game_components, portable_guard, preflight_verifier, update_engine, vendor_drivers
from treibwerk.core.backup_vault import _write_emergency_rollback_script, restore_backup, verify_backup_integrity
from treibwerk.core.safe_cleaner import assess_driverstore_cleanup, execute_safe_cleanup
from treibwerk.core.scanner import SystemInventory, _parse_problem_code
from treibwerk.models import (
    AuditEvent,
    BackupEntry,
    CleanupSafetyState,
    DeviceInfo,
    DriverPackage,
    TransferProgress,
    UpdateCandidate,
    format_eta_de,
)
from treibwerk.ui.main_window import MainWindow
from treibwerk.ui.settings_dialog import SettingsDialog
from treibwerk.ui.theme import build_stylesheet
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.inf_parser import parse_inf_file, parse_version_tuple


class TestDeepAuditRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_version_tuple_normalization_and_problem_code_parser(self) -> None:
        self.assertEqual(parse_version_tuple(""), (0,))
        self.assertEqual(parse_version_tuple("25.3.1"), parse_version_tuple("25.3.1.0"))
        self.assertEqual(parse_version_tuple("10.0"), parse_version_tuple("10.0.0.0"))
        self.assertEqual(parse_version_tuple("Win11 32.0.16.2140"), (32, 0, 16, 2140))

        self.assertEqual(_parse_problem_code("00000016"), 16)
        self.assertEqual(_parse_problem_code("0x0000001c (28)"), 28)
        self.assertEqual(_parse_problem_code("0x2b"), 43)

    def test_amd_adrenalin_not_dropped_and_nvidia_downgrade_blocked(self) -> None:
        inv = SystemInventory()
        amd_gpu = DeviceInfo(
            instance_id=r"PCI\VEN_1002&DEV_744C\1",
            description="AMD Radeon RX 7900 XTX",
            class_name="Display",
            class_guid="{4d36e968-e325-11ce-bfc1-08002be10318}",
            manufacturer="AMD",
            status="Started",
            driver_version="32.0.13031.3015",
            driver_date="2025-01-10",
            hardware_ids=[r"PCI\VEN_1002&DEV_744C"],
        )
        nv_gpu = DeviceInfo(
            instance_id=r"PCI\VEN_10DE&DEV_2704\1",
            description="NVIDIA GeForce RTX 4080",
            class_name="Display",
            class_guid="{4d36e968-e325-11ce-bfc1-08002be10318}",
            manufacturer="NVIDIA",
            status="Started",
            driver_provider="NVIDIA",
            driver_version="32.0.15.7242",  # 572.42
            driver_date="2025-02-01",
            hardware_ids=[r"PCI\VEN_10DE&DEV_2704"],
        )
        inv.connected_devices = [amd_gpu, nv_gpu]

        amd_cand = UpdateCandidate(
            update_id="amd-adrenalin-25.3.1",
            title="AMD Software: Adrenalin Edition 25.3.1 (WHQL)",
            source="AMD Direkt (WHQL)",
            device_name="AMD Radeon RX 7900 XTX",
            device_instance_id=amd_gpu.instance_id,
            matched_hwid=r"PCI\VEN_1002&DEV_744C",
            driver_class="Display",
            current_version="24.12.1",
            new_version="25.3.1",
            new_date="2025-03-06",
        )
        nv_downgrade = UpdateCandidate(
            update_id="nv-566.36",
            title="GeForce 566.36",
            source="NVIDIA Direkt (WHQL)",
            device_name="NVIDIA GeForce RTX 4080",
            device_instance_id=nv_gpu.instance_id,
            matched_hwid=r"PCI\VEN_10DE&DEV_2704",
            driver_class="Display",
            new_version="566.36",
            new_date="2025-02-10",
        )
        kept = update_engine.deduplicate_and_select_newest_candidates([amd_cand, nv_downgrade], inv)
        self.assertEqual([c.update_id for c in kept], ["amd-adrenalin-25.3.1"])

        # Microsoft Basic Display Adapter (10.0.26109.1000 -> 910.00) darf NVIDIA-Treiber nicht blockieren!
        basic_gpu = DeviceInfo(
            instance_id=r"PCI\VEN_10DE&DEV_2704\1",
            description="NVIDIA GeForce RTX 4080",
            class_name="Display",
            class_guid="",
            manufacturer="Microsoft",
            status="Started",
            is_inbox=True,
            driver_provider="Microsoft",
            driver_version="10.0.26109.1000",
        )
        inv_basic = SystemInventory(connected_devices=[basic_gpu])
        fake_payload = {
            "IDS": [
                {
                    "downloadInfo": {
                        "ID": "1",
                        "Version": "621.47",
                        "IsWHQL": "1",
                        "IsBeta": "0",
                        "ReleaseDateTime": "2026 Dezember 1",
                        "DownloadURL": "https://de.download.nvidia.com/Windows/621.47/621.47.exe",
                    }
                }
            ]
        }

        class _Resp:
            def __init__(self, b: bytes):
                self._b = b
            def read(self):
                return self._b
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        with patch.object(vendor_drivers, "_fetch_nvidia_product_table", return_value=[("GeForce RTX 4080", "127", "985")]), \
             patch("urllib.request.urlopen", return_value=_Resp(json.dumps(fake_payload).encode("utf-8"))):
            nv_res, _ = vendor_drivers.search_nvidia_direct_updates(inv_basic)
        self.assertEqual(len(nv_res), 1)

    def test_zip_slip_sibling_prefix_and_portable_staging(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            zpath = td_p / "evil_sibling.zip"
            out = td_p / "extract"
            out.mkdir()
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("../extract_evil/evil.dll", "EVIL")
            with self.assertRaises(ValueError):
                preflight_verifier._safe_extract_zip(zpath, out)
            self.assertFalse((td_p / "extract_evil").exists())

            # prepare_package_sandbox nutzt get_staging_dir() als Standard (nicht %TEMP%)
            with patch.object(preflight_verifier, "get_staging_dir", return_value=td_p):
                with zipfile.ZipFile(td_p / "bad.zip", "w") as zf:
                    zf.writestr("../escape.inf", "BAD")
                with self.assertRaises(ValueError):
                    preflight_verifier.prepare_package_sandbox(td_p / "bad.zip")
                self.assertEqual(list(td_p.glob("tw_preflight_*")), [])

    def test_cleaner_protects_usb_hid_av_without_pnp_and_disconnected_onboard_lan(self) -> None:
        inv = SystemInventory()
        p_usb = DriverPackage("oem10.inf", "usbxhci.inf", "AMD", "USB", "{36fc9e60-c465-11cf-8056-444553540000}", "1.0.0.1", "2026-01-01")
        p_hid = DriverPackage("oem11.inf", "logihid.inf", "Logitech", "HIDClass", "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}", "1.0.0.1", "2026-01-01")
        p_av = DriverPackage("oem12.inf", "avfilter.inf", "SecurityCorp", "AntiVirus", "{b1d1a169-c54f-4379-81db-bee7d88d7454}", "1.0.0.1", "2026-01-01")
        p_lan_disc = DriverPackage("oem22.inf", "e2fn.inf", "Intel", "Net", "{4d36e972-e325-11ce-bfc1-08002be10318}", "2.1.4.3", "2026-01-01")
        inv.oem_packages = [p_usb, p_hid, p_av, p_lan_disc]
        inv.connected_devices = [
            DeviceInfo(r"PCI\VEN_1022&DEV_43F7\1", "AMD USB 3.10 Hostcontroller", "USB", "{36fc9e60-c465-11cf-8056-444553540000}", "AMD", "Started", driver_name="oem10.inf"),
            DeviceInfo(r"HID\VID_046D&PID_C548\1", "Logi Bolt Receiver", "HIDClass", "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}", "Logitech", "Started", driver_name="oem11.inf"),
        ]
        inv.disconnected_devices = [
            DeviceInfo(r"PCI\VEN_8086&DEV_15F3\1", "Intel(R) Ethernet Controller I225-V", "Net", "{4d36e972-e325-11ce-bfc1-08002be10318}", "Intel", "Disconnected", is_connected=False, driver_name="oem22.inf"),
        ]

        by_inf = {a.package.published_name: a for a in assess_driverstore_cleanup(inv)}
        for inf in ("oem10.inf", "oem11.inf", "oem12.inf", "oem22.inf"):
            self.assertFalse(by_inf[inf].eligible_for_cleanup, f"{inf} muss geschützt sein!")
            self.assertTrue(by_inf[inf].hard_locked)

        # execute_safe_cleanup blockiert manipulierte INF-Namen
        bad_pkg = DriverPackage("oem_evil.inf", "x.inf", "X", "MEDIA", "", "1.0", "2026-01-01")
        from treibwerk.models import CleanupAssessment
        bad_ass = CleanupAssessment(bad_pkg, CleanupSafetyState.SAFE_ORPHANED, True, False, "Test", "Test")
        res = execute_safe_cleanup([bad_ass], dry_run=False, deleter_fn=lambda _i: (0, "OK", ""))
        self.assertEqual(res.removed_packages, [])
        self.assertEqual(len(res.skipped_or_blocked), 1)

    def test_powershell_curly_quotes_emergency_bom_and_backup_259(self) -> None:
        quoted = portable_guard._ps_quote("C:\\Max\u2019s Ordner\\Treibwerk.exe")
        self.assertIn("\u2019\u2019", quoted)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            ps1 = _write_emergency_rollback_script(td_p, ["sub\\test\u2019.inf"], "Test\nInject")
            raw = ps1.read_bytes()
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "EmergencyRollback.ps1 braucht UTF-8-BOM für PS 5.1!")
            text = raw.decode("utf-8-sig")
            self.assertNotIn("\nInject", text)
            self.assertIn("\u2019\u2019", text)

            # Untracked .inf und Path-Traversal im Manifest werden blockiert
            (td_p / "a.inf").write_text("[Version]", encoding="utf-8")
            (td_p / "evil.inf").write_text("[Version]", encoding="utf-8")
            from treibwerk.core.backup_vault import sha256_file
            entry = BackupEntry(
                backup_id="b1",
                created_at="2026-12-07T14:00:00",
                backup_type="SINGLE_DRIVER",
                label="Test",
                backup_path=str(td_p),
                sha256_manifest={"a.inf": sha256_file(td_p / "a.inf")},
            )
            ok, errs = verify_backup_integrity(entry)
            self.assertFalse(ok)
            self.assertTrue(any("evil.inf" in e for e in errs))

            # Gültiges Backup mit rc=259 darf NICHT als erfolgreicher Rollback zählen
            (td_p / "evil.inf").unlink()
            ok2, msg2 = restore_backup(entry, installer_fn=lambda _p, _i: (259, "", ""))
            self.assertFalse(ok2)
            self.assertIn("259", msg2)

    def test_incompatible_drivers_and_offline_inf_whql_block(self) -> None:
        inv = SystemInventory(
            connected_devices=[
                DeviceInfo("USB\\1", "G502 HERO", "Unknown", "", "Logitech", "Started", problem_code=0, driver_name="", driver_version="", is_whql_hint=False),
                DeviceInfo("PCI\\2", "Reboot Pending GPU", "Display", "", "NVIDIA", "Started", problem_code=14, driver_name="oem1.inf", driver_version="1.0", is_whql_hint=True),
                DeviceInfo("PCI\\3", "Disabled Audio", "MEDIA", "", "Realtek", "Stopped", problem_code=22, driver_name="oem2.inf", driver_version="1.0", is_whql_hint=True),
            ]
        )
        self.assertEqual(game_components.find_incompatible_drivers(inv), [])

        with tempfile.TemporaryDirectory() as td:
            inf = Path(td) / "unsigned.inf"
            inf.write_text('[Version]\nSignature="$WINDOWS NT$"\nClass=System\nProvider="X"\nDriverVer=01/01/2026,1.0.0.0\n', encoding="utf-8")
            with patch.object(game_components, "is_admin", return_value=True):
                ok, msg = game_components.install_local_inf_package(inf)
            self.assertFalse(ok)
            self.assertIn("BLOCKIERT", msg.upper())

    def test_ui_fixes_settings_fallback_qss_quotes_backup_tools_and_models(self) -> None:
        # 1. Unavailable custom path darf config/SettingsDialog nicht crashen
        try:
            cfg.set_custom_backup_dir(r"Z:\__NICHT_VORHANDENES_LAUFWERK__\backups")
            bk_dir = cfg.get_backup_dir()
            self.assertTrue(bk_dir.is_dir())
        finally:
            cfg.set_custom_backup_dir("")

        # 2. QSS url(...) ist gequotet
        css = build_stylesheet("dark")
        self.assertIn('image: url("', css)

        # 3. TransferProgress & NaN ETA
        tp = TransferProgress(
            phase="DOWNLOAD",
            bytes_downloaded=50,
            total_bytes=100,
            overall_bytes_downloaded=150,
            overall_total_bytes=200,
        )
        self.assertEqual(tp.percent, 75)
        self.assertEqual(format_eta_de(float("nan")), "-")

        # 4. MainWindow + SettingsDialog + BackupView TOOLS + UpdatesView Split-Dropdown
        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            win = MainWindow(auto_scan=False, audit_db=db)
            try:
                dlg = SettingsDialog(db, win)
                dlg.close()

                win.backup_view.set_theme_mode("light")
                win.backup_view.set_audit_events([
                    AuditEvent(1, "2026-12-07T14:00:00", "TOOLS", "WARNING", "Test", "Target", "Detail")
                ])
                self.assertEqual(win.backup_view.tbl_audit.item(0, 1).text(), "Werkzeuge")

                uv = win.updates_view
                uv.chk_backup_driver.setChecked(True)
                uv.chk_restore_point.setChecked(False)
                uv.sw_auto_update.setChecked(False)
                self.assertFalse(uv.chk_auto_install_after.isChecked())
                self.assertFalse(uv.chk_restore_point.isChecked())
            finally:
                win.close()

    def test_inf_parser_quoted_driverver_and_hyphen_date(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "quoted.inf"
            p.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=System\nProvider="Test"\n'
                'DriverVer="12-07-2026", 1.2.3.4\n',
                encoding="utf-8",
            )
            info = parse_inf_file(p)
            self.assertEqual(info.driver_date, "2026-12-07")
            self.assertEqual(info.driver_version, "1.2.3.4")

    def test_audit_2026_12_07_core_crashes_installer_portable_and_backup(self) -> None:
        import inspect
        from unittest.mock import patch
        from treibwerk.core.safe_installer import install_verified_inf_package, install_wua_update
        from treibwerk.core.backup_vault import export_network_drivers, verify_backup_integrity
        from treibwerk.core.installer import perform_uninstall

        # 1. safe_installer: system_devices parameter exists on both functions
        self.assertIn("system_devices", inspect.signature(install_verified_inf_package).parameters)
        self.assertIn("system_devices", inspect.signature(install_wua_update).parameters)

        # 2. backup_vault: export_network_drivers does not crash with NameError for re
        with tempfile.TemporaryDirectory() as td:
            inv = SystemInventory(
                connected_devices=[
                    DeviceInfo(
                        instance_id=r"PCI\VEN_8086&DEV_1234\1",
                        description="Intel Ethernet",
                        class_name="Net",
                        class_guid="{4d36e972-e325-11ce-bfc1-08002be10318}",
                        manufacturer="Intel",
                        status="Started",
                        driver_name="oem99.inf",
                        original_inf_name="e1d.inf",
                    )
                ]
            )
            with patch("treibwerk.core.backup_vault.run_cmd", return_value=(1, "", "mock fail")):
                cnt, dest, msgs = export_network_drivers(inv, Path(td) / "net_exp")
            self.assertEqual(cnt, 0)
            self.assertFalse((dest / "Install_Network_Drivers.bat").exists())

            # verify_backup_integrity loads backup_manifest.json or fails closed if missing
            bdir = Path(td) / "bkp"
            bdir.mkdir()
            (bdir / "test.inf").write_text("[Version]", encoding="utf-8")
            entry_no_manifest = BackupEntry(
                backup_id="b_nom",
                created_at="2026-12-07T15:00:00",
                backup_type="SINGLE_DRIVER",
                label="Test",
                backup_path=str(bdir),
                sha256_manifest={},
            )
            ok_fail, errs_fail = verify_backup_integrity(entry_no_manifest)
            self.assertFalse(ok_fail)

            from treibwerk.core.backup_vault import sha256_file
            (bdir / "backup_manifest.json").write_text(
                '{"sha256_manifest": {"test.inf": "' + sha256_file(bdir / "test.inf") + '"}}',
                encoding="utf-8",
            )
            entry_no_manifest.sha256_manifest = {}
            ok_disk, errs_disk = verify_backup_integrity(entry_no_manifest)
            self.assertTrue(ok_disk, errs_disk)

        # 3. portable_guard: _internal ignored and copied on relocation
        with tempfile.TemporaryDirectory() as td:
            src_dir = Path(td) / "Desktop"
            (src_dir / "_internal").mkdir(parents=True)
            (src_dir / "_internal" / "python315.dll").write_bytes(b"PYDLL")
            (src_dir / "Daten").mkdir()
            (src_dir / "Daten" / "note.txt").write_text("ok", encoding="utf-8")
            src_exe = src_dir / "Treibwerk.exe"
            src_exe.write_bytes(b"MZ" + b"\x00" * 64)

            custom_dir = Path(td) / "MyCustomFolder"
            (custom_dir / "_internal").mkdir(parents=True)
            (custom_dir / "Treibwerk.exe").write_bytes(b"MZ")
            self.assertFalse(portable_guard.assess_portable_folder(custom_dir / "Treibwerk.exe").needs_folder)

            dst_dir = Path(td) / "Relocated" / "Treibwerk"
            new_exe, _ = portable_guard.prepare_relocated_portable_folder(
                src_exe, dst_dir, create_shortcut=False
            )
            self.assertTrue(new_exe.is_file())
            self.assertTrue((dst_dir / "_internal" / "python315.dll").is_file())
            self.assertTrue((dst_dir / "Daten" / "note.txt").is_file())

        # 4. perform_uninstall blocks when another Treibwerk.exe instance is running
        with tempfile.TemporaryDirectory() as td:
            inst_dir = Path(td) / "TreibwerkInst"
            inst_dir.mkdir()
            exe_p = inst_dir / "Treibwerk.exe"
            exe_p.write_bytes(b"MZ")
            with patch("treibwerk.core.installer._find_other_running_instances", return_value=[99999]):
                ok_u, msg_u = perform_uninstall(inst_dir, exe_p, schedule_self_delete=False)
            self.assertFalse(ok_u)
            self.assertIn("ausgeführt", msg_u)

    def test_audit_2026_12_07_engine_vendor_winget_and_preflight(self) -> None:
        from unittest.mock import patch
        from treibwerk.core.amd_adrenalin import install_amd_driver_only_infs
        from treibwerk.core.game_components import GameComponentInfo, install_game_component
        from treibwerk.core.update_engine import (
            _parse_catalog_size_to_bytes,
            deduplicate_and_select_newest_candidates,
            is_candidate_newer_for_device,
        )
        from treibwerk.core.vendor_drivers import _parse_size_string_to_bytes, parse_vendor_date

        # 1. Size parsers handle thousands separators without ValueError
        self.assertEqual(_parse_catalog_size_to_bytes("1,024.5 MB"), int(1024.5 * 1024 * 1024))
        self.assertEqual(_parse_catalog_size_to_bytes("1,234 KB"), 1234 * 1024)
        self.assertEqual(_parse_size_string_to_bytes("12,5 MB"), int(12.5 * 1024 * 1024))
        self.assertEqual(_parse_size_string_to_bytes("bad MB"), 0)

        # 2. parse_vendor_date handles YYYY.MM.DD and weekday/dotted-month formats
        self.assertEqual(parse_vendor_date("2025.03.14"), "2025-03-14")
        self.assertEqual(parse_vendor_date("Tue Dec 05 2024"), "2024-12-05")
        self.assertEqual(parse_vendor_date("14. Mär. 2025"), "2025-03-14")

        # 3. winget unsigned 32-bit exit codes (0x8A15002B / 0x8A150061)
        comp = GameComponentInfo("dx", "DirectX", "Runtime", "desc", False, winget_id="Microsoft.DirectX")
        with patch("treibwerk.core.game_components.shutil.which", return_value="winget.exe"), \
             patch("treibwerk.core.game_components.run_cmd", return_value=(0x8A15002B, "", "")):
            ok_w, msg_w = install_game_component(comp)
        self.assertTrue(ok_w)
        self.assertIn("aktuellen Stand", msg_w)

        # 4. install_amd_driver_only_infs returns 259 when all INFs return 259
        with patch("treibwerk.core.amd_adrenalin.run_cmd", return_value=(259, "no match", "")):
            rc_amd, _ = install_amd_driver_only_infs([Path("a.inf"), Path("b.inf")])
        self.assertEqual(rc_amd, 259)

        # 5. AMD WDDM 32.0.13031.3015 not misclassified & AMD Direkt outranks older WUA WDDM
        amd_gpu = DeviceInfo(
            instance_id=r"PCI\VEN_1002&DEV_744C\1",
            description="AMD Radeon RX 7900 XTX",
            class_name="Display",
            class_guid="{4d36e968-e325-11ce-bfc1-08002be10318}",
            manufacturer="AMD",
            status="Started",
            driver_name="oem10.inf",
            driver_version="32.0.13031.3015",
            driver_date="2024-11-01",
            driver_provider="Advanced Micro Devices, Inc.",
            hardware_ids=[r"PCI\VEN_1002&DEV_744C"],
        )
        inv = SystemInventory(connected_devices=[amd_gpu])
        cand_amd_direct = UpdateCandidate(
            update_id="amd-25.5.1",
            title="AMD Adrenalin 25.5.1",
            source="AMD Direkt (WHQL)",
            device_name=amd_gpu.description,
            device_instance_id=amd_gpu.instance_id,
            matched_hwid=r"PCI\VEN_1002&DEV_744C",
            driver_class="Display",
            current_version="32.0.13031.3015",
            new_version="25.5.1",
            new_date="2025-05-08",
        )
        cand_wua_old = UpdateCandidate(
            update_id="wua-32.0.14000.1",
            title="AMD Display WUA",
            source="Windows Update (WUA)",
            device_name=amd_gpu.description,
            device_instance_id=amd_gpu.instance_id,
            matched_hwid=r"PCI\VEN_1002&DEV_744C",
            driver_class="Display",
            new_version="32.0.14000.1",
            new_date="2025-01-10",
        )
        picked = deduplicate_and_select_newest_candidates([cand_wua_old, cand_amd_direct], inventory=inv)
        self.assertEqual(len(picked), 1)
        self.assertEqual(picked[0].update_id, "amd-25.5.1")

        # 6. Win11 Inbox (2006-06-21) blocks Win10 inbox downgrade 10.0.19041.1
        win11_inbox = DeviceInfo(
            instance_id=r"HDAUDIO\FUNC_01&VEN_10EC\1",
            description="High Definition Audio",
            class_name="MEDIA",
            class_guid="",
            manufacturer="Microsoft",
            status="Started",
            driver_name="hdaudio.inf",
            driver_version="10.0.26100.10068",
            driver_date="2006-06-21",
            is_inbox=True,
        )
        self.assertFalse(is_candidate_newer_for_device(win11_inbox, "10.0.19041.1", "2020-05-01"))
        self.assertTrue(is_candidate_newer_for_device(win11_inbox, "6.0.9700.1", "2025-03-01"))

    def test_audit_2026_12_07_ui_cleaner_installer_theme_settings_and_batch(self) -> None:
        from treibwerk.ui.installer_dialog import InstallerWizardDialog
        from treibwerk.ui.theme import ToggleSwitch, _ensure_check_icon_url
        from treibwerk.ui.settings_dialog import SettingsDialog
        from treibwerk.ui.main_window import MainWindow
        from treibwerk.core.safe_installer import InstallSessionResult
        from unittest.mock import patch

        # 1. CleanerView.set_busy(True/False) works without AttributeError
        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            win = MainWindow(auto_scan=False, audit_db=db)
            try:
                win.cleaner_view.set_busy(True)
                win.cleaner_view.set_busy(False)

                # 2. ToggleSwitch theme propagation & check icon written to TEMP
                sw = ToggleSwitch()
                sw.set_theme_mode("light")
                self.assertEqual(sw._theme_mode, "light")
                chk_url = _ensure_check_icon_url()
                self.assertTrue(chk_url)
                self.assertIn(Path(tempfile.gettempdir()).as_posix().lower(), chk_url.lower())

                # 3. SettingsDialog Cancel does NOT mutate ignored updates in SQLite
                db.ignore_update("TEST_KEY_1", device_name="TestDev", driver_class="Net", version="1.0")
                dlg_s = SettingsDialog(db, win)
                dlg_s._restore_all_ignored()
                dlg_s.reject()
                self.assertEqual(len(db.get_ignored_updates()), 1)

                # 4. Partial batch failure still prompts for rollback when post_install_healthy=False
                sess = InstallSessionResult(
                    success=False,
                    summary="Teilweise abgeschlossen",
                    details="1 OK, 1 Fehler",
                    post_install_healthy=False,
                    post_install_problems=["PCI\\DEV_1: Code 43"],
                    pre_install_backups=[
                        BackupEntry("b1", "2026-12-07T15:00:00", "PRE_INSTALL_AUTO", "lbl", td)
                    ],
                    installed_update_ids=["u1"],
                )
                with patch("treibwerk.ui.main_window.QMessageBox.warning", return_value=0x00010000) as m_warn:  # No
                    win._handle_install_session_result(sess)
                self.assertGreaterEqual(m_warn.call_count, 1)
                self.assertIn("Gerätefehler", m_warn.call_args_list[0].args[1])
            finally:
                win.close()

        # 5. InstallerWizardDialog.reject() blocked when _closing_locked=True
        dlg_i = InstallerWizardDialog()
        dlg_i._closing_locked = True
        dlg_i.reject()
        dlg_i._closing_locked = False
        dlg_i.close()

    def test_audit_2026_12_07_usb_mi_hwid_and_flat_multiarch_check8(self) -> None:
        from treibwerk.core.update_engine import (
            _build_inventory_index,
            _is_driver_already_installed_indexed,
            extract_catalog_query_hwids,
        )
        from treibwerk.core.preflight_verifier import run_preflight_verification

        # 1. USB\VID_...&MI_00 must NOT strip &MI_00 to parent USB\VID_...&PID_...
        usb_child = DeviceInfo(
            instance_id=r"USB\VID_046D&PID_C08B&MI_00\9&51A0678&0&0000",
            description="USB-Eingabegerät",
            class_name="HIDClass",
            class_guid="",
            manufacturer="Microsoft",
            status="Started",
            driver_name="input.inf",
            driver_version="10.0.26100.10068",
            driver_date="2006-06-21",
            is_inbox=True,
            hardware_ids=[
                r"USB\VID_046D&PID_C08B&REV_7400&MI_00",
                r"USB\VID_046D&PID_C08B&MI_00",
            ],
        )
        self.assertEqual(extract_catalog_query_hwids(usb_child), [r"USB\VID_046D&PID_C08B&MI_00"])

        # 2. Already-installed OEM on parent USB\VID_046D&PID_C08B suppresses HIDClass candidate with same HWID
        usb_parent = DeviceInfo(
            instance_id=r"USB\VID_046D&PID_C08B\209F34005943",
            description="G502 HERO",
            class_name="USB",
            class_guid="",
            manufacturer="Logitech",
            status="Started",
            driver_name="oem16.inf",
            driver_version="1.1.84.7627",
            driver_date="2026-02-27",
            is_inbox=False,
            hardware_ids=[r"USB\VID_046D&PID_C08B"],
        )
        inv = SystemInventory(connected_devices=[usb_parent, usb_child])
        oem_by_inf, dev_entries = _build_inventory_index(inv)
        cand = UpdateCandidate(
            update_id="4c1ee655-40d5-4b65-8c5f-3ac93ee73750",
            title="Logitech USB Driver Update (1.1.84.7627)",
            source="Microsoft Update Catalog",
            device_name="USB-Eingabegerät",
            device_instance_id=usb_child.instance_id,
            matched_hwid=r"USB\VID_046D&PID_C08B",
            driver_class="HIDClass",
            new_version="1.1.84.7627",
            new_date="2026-02-26",
        )
        self.assertTrue(_is_driver_already_installed_indexed(oem_by_inf, dev_entries, cand))

        # 3. Check 8 excludes flat-folder *.ARM64.sys when *.AMD64.sys is present
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td)
            (pkg / "test.inf").write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=USB\nProvider="Logitech"\n'
                'DriverVer=02/27/2026,1.1.84.7627\nCatalogFile=test.cat\n'
                '[Manufacturer]\n%M%=Models,NTAMD64,NTARM64\n'
                '[Models.NTAMD64]\n%D%=Inst,USB\\VID_046D&PID_C08B\n'
                '[SourceDisksFiles]\nlogi.AMD64.sys=1\n'
                '[Strings]\nM="Logitech"\nD="G502"\n',
                encoding="utf-8",
            )
            # Minimal invalid PE stubs just to verify Check 8 selection (does not pick ARM64 when AMD64 exists)
            (pkg / "logi.AMD64.sys").write_bytes(b"MZ" + b"\x00" * 128)
            (pkg / "logi.ARM64.sys").write_bytes(b"MZ" + b"\x00" * 128)
            rep = run_preflight_verification(pkg / "test.inf", system_devices=[], strict_whql=False)
            c8 = next(c for c in rep.checks if c.id == "pe_hvci_safety")
            self.assertNotIn("logi.ARM64.sys", c8.details)
            self.assertIn("logi.AMD64.sys", c8.details)


if __name__ == "__main__":
    unittest.main()
