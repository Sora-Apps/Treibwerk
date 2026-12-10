"""Umfassende Regressionstests für die Tiefenprüfung & Bug-Bereinigung (v1.4.0 Audit)."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Quellcode"))

from treibwerk.config import is_oem_companion_bloatware_candidate
from treibwerk.core.amd_adrenalin import install_amd_driver_only_infs
from treibwerk.core.app_updater import (
    AppReleaseInfo,
    download_and_verify_app_update,
    launch_in_place_update,
)
from treibwerk.core.backup_vault import (
    _verify_folder_sha256_manifest,
    export_selected_drivers,
    resolve_broken_oem_infs_for_backup,
    scan_importable_driver_folder,
)
from treibwerk.core.driver_history import diff_driver_snapshots
from treibwerk.core.game_components import (
    GameComponentInfo,
    _detect_java_major,
    _detect_webview2,
    _is_official_microsoft_component_host,
    install_game_component,
    install_missing_game_components,
)
from treibwerk.core.hardware_id_resolver import resolve_hardware_id_info
from treibwerk.core.nvidia_cleanstall import (
    NvidiaCleanstallOptions,
    inspect_nvidia_archive_components,
    prepare_clean_nvidia_package,
)
from treibwerk.core.portable_guard import prepare_relocated_portable_folder
from treibwerk.core.preflight_verifier import (
    _expand_compressed_file_to_dir,
    _find_file_case_insensitive,
    run_preflight_verification,
)
from treibwerk.core.safe_cleaner import (
    assess_driverstore_cleanup,
    execute_safe_cleanup,
    get_excluded_device_category,
)
from treibwerk.core.safe_installer import bind_installed_printer_driver, install_verified_inf_package
from treibwerk.core.scanner import SystemInventory
from treibwerk.core.update_engine import _effective_printer_device_for_compare, query_active_printer_queues
from treibwerk.core.vendor_drivers import (
    _parse_size_string_to_bytes,
    download_vendor_driver_package,
    parse_vendor_date,
    verify_vendor_installer_exe,
)
from treibwerk.models import (
    AuditEvent,
    BackupEntry,
    CheckStatus,
    CleanupSafetyState,
    DeviceInfo,
    DriverPackage,
    ParsedInfInfo,
    PeHvciResult,
    PreFlightReport,
    UpdateCandidate,
    WhqlSignatureInfo,
    WhqlTrustLevel,
)
from treibwerk.ui.settings_dialog import SettingsDialog
from treibwerk.ui.theme import build_stylesheet
from treibwerk.ui.views.backup_view import BackupView
from treibwerk.ui.views.cleaner_view import CleanerView
from treibwerk.ui.views.tools_view import ToolsView
from treibwerk.ui.views.updates_view import UpdatesView
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.inf_parser import parse_inf_file


class TestV140DeepAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def test_ui_main_window_qfiledialog_settings_accept_and_theme_css(self) -> None:
        import treibwerk.ui.main_window as mw_mod

        self.assertTrue(hasattr(mw_mod, "QFileDialog"))
        src_mw = Path(mw_mod.__file__).read_text(encoding="utf-8")
        self.assertNotIn('"backup_before_install"', src_mw)
        self.assertIn('"auto_backup_before_install"', src_mw)

        # Stylesheet enthält WDDM accent-Badge und :disabled-Varianten
        css = build_stylesheet("dark")
        self.assertIn('QLabel[badge="accent"]', css)
        self.assertIn('QPushButton[variant="warning"]:disabled', css)
        self.assertIn('QPushButton[variant="split_arrow"]:disabled', css)
        self.assertIn('QPushButton[variant="driver_upd"]:disabled', css)
        self.assertIn('QPushButton[variant="dots"]:disabled', css)
        self.assertIn('QPushButton[variant="ghost"]:disabled', css)

        # SettingsDialog._on_accept stoppt aktiven Update-Worker sauber
        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            dlg = SettingsDialog(db)
            try:
                stopped = {"called": False}

                def _mark_stop():
                    stopped["called"] = True

                dlg._stop_update_worker = _mark_stop  # type: ignore[method-assign]
                dlg._on_accept()
                self.assertTrue(stopped["called"])
            finally:
                dlg.close()

    def test_ui_views_busy_states_cleaner_lock_and_reboot_force_show(self) -> None:
        # 1. CleanerView: geschützte Karten bleiben auch nach _render_cards & set_busy(False) deaktiviert
        cv = CleanerView()
        try:
            prot_pkg = DriverPackage("oem5.inf", "nv.inf", "NVIDIA", "Monitor", "", "1.0.0.0", "2026-01-01")
            clean_pkg = DriverPackage("oem9.inf", "old.inf", "Vendor", "Audio", "", "1.0.0.0", "2026-01-01")
            a_prot = assess_driverstore_cleanup(
                SystemInventory(
                    connected_devices=[DeviceInfo("D1", "Monitor", "Monitor", "", "Dell", "Started", driver_name="oem5.inf")],
                    oem_packages=[prot_pkg, clean_pkg],
                    connected_scan_ok=True,
                )
            )
            cv.set_assessments(a_prot)
            cv.set_busy(True)
            cv.set_busy(False)
            for card in cv._cards:
                if card.assessment.package.published_name == "oem5.inf":
                    self.assertFalse(card.chk.isEnabled())
                else:
                    self.assertTrue(card.chk.isEnabled())
        finally:
            cv.close()

        # 2. UpdatesView: set_busy(mode="transfer") + Game-Buttons + force_show Reboot-Banner
        uv = UpdatesView()
        try:
            comp = GameComponentInfo("vc", "VC++", "Spiel", "desc", installed=False, winget_id="w1", essential=True)
            uv.set_game_components([comp])
            uv.set_candidates([], "Keine Updates")
            self.assertEqual(len(uv._game_buttons), 1)
            self.assertTrue(uv._game_buttons[0].isEnabled())

            uv.set_busy(True, "Lädt...", mode="transfer")
            self.assertEqual(uv.lbl_tf_detail.text(), "Lädt...")
            self.assertFalse(uv._game_buttons[0].isEnabled())

            uv.set_busy(False, "Transfer fehlgeschlagen.", mode="transfer")
            self.assertEqual(uv.lbl_tf_detail.text(), "Transfer fehlgeschlagen.")
            self.assertTrue(uv._game_buttons[0].isEnabled())

            uv.set_reboot_status(True, ["GPU"])
            self.assertFalse(uv.reboot_banner.isHidden())
            uv._dismiss_reboot_banner()
            self.assertTrue(uv.reboot_banner.isHidden())
            uv.set_reboot_status(True, ["GPU"], force_show=True)
            self.assertFalse(uv.reboot_banner.isHidden())
        finally:
            uv.close()

        # 3. BackupView: Tab-4-Busy-Status & Pruning von _exp_checked_infs
        bv = BackupView()
        try:
            inv1 = SystemInventory(
                oem_packages=[
                    DriverPackage("oem10.inf", "net.inf", "Intel", "Net", "", "1.0", "2026-01-01"),
                    DriverPackage("oem11.inf", "aud.inf", "Realtek", "MEDIA", "", "1.0", "2026-01-01"),
                ]
            )
            bv.set_exportable_drivers(inv1)
            bv._set_export_visible_checked(True)
            self.assertEqual(bv._exp_checked_infs, {"oem10.inf", "oem11.inf"})

            inv2 = SystemInventory(
                oem_packages=[DriverPackage("oem10.inf", "net.inf", "Intel", "Net", "", "1.0", "2026-01-01")]
            )
            bv.set_exportable_drivers(inv2)
            self.assertEqual(bv._exp_checked_infs, {"oem10.inf"})
            bv.set_busy(True, "Exportiere...")
            self.assertFalse(bv.btn_exp_all.isEnabled())
            self.assertFalse(bv.btn_exp_none.isEnabled())
            self.assertEqual(bv.lbl_exp_status.text(), "Exportiere...")
            bv.set_busy(False)
        finally:
            bv.close()

        # 4. ToolsView: set_components_busy deaktiviert Buttons & überlebt set_components()
        tv = ToolsView()
        try:
            comp = GameComponentInfo("vc", "VC++", "Spiel", "desc", installed=False, winget_id="w1", essential=True)
            tv.set_components([comp])
            tv.set_components_busy(True, "Installiere VC++...")
            self.assertFalse(tv.btn_recheck.isEnabled())
            self.assertFalse(tv.btn_install_all_missing.isEnabled())
            self.assertFalse(tv._comp_buttons[0].isEnabled())
            tv.set_components([comp])
            self.assertFalse(tv._comp_buttons[0].isEnabled())
            tv.set_components_busy(False)
            self.assertTrue(tv._comp_buttons[0].isEnabled())
        finally:
            tv.close()

    def test_cleaner_fail_closed_when_connected_scan_failed_and_printer_classes(self) -> None:
        pkg = DriverPackage("oem7.inf", "netrtw.inf", "Realtek", "Net", "", "10.0.0.1", "2026-01-01")
        inv_fail = SystemInventory(connected_devices=[], oem_packages=[pkg], connected_scan_ok=False)
        res = assess_driverstore_cleanup(inv_fail)
        self.assertEqual(len(res), 1)
        self.assertFalse(res[0].eligible_for_cleanup)
        self.assertTrue(res[0].hard_locked)
        self.assertEqual(res[0].safety_state, CleanupSafetyState.LOCKED_CRITICAL_ONLY)

        wsd_pkg = DriverPackage("oem8.inf", "wsd.inf", "Brother", "WSDPrintDevice", "", "1.0.0.0", "2026-01-01")
        pnp_pkg = DriverPackage("oem9.inf", "pnp.inf", "HP", "PnpPrinters", "", "1.0.0.0", "2026-01-01")
        self.assertEqual(get_excluded_device_category(wsd_pkg), "Drucker")
        self.assertEqual(get_excluded_device_category(pnp_pkg), "Drucker")

    def test_bloatware_amd64_bypass_blocked_and_inf_parser_arch_sections(self) -> None:
        self.assertTrue(
            is_oem_companion_bloatware_candidate(
                title="ASUSTeK - Extension - 2.0.0.0 (AMD64)",
                driver_class="Extension",
                provider="ASUSTeK",
            )
        )
        self.assertFalse(
            is_oem_companion_bloatware_candidate(
                title="AMD - System - 6.0.0.0",
                driver_class="System",
                provider="Advanced Micro Devices",
            )
        )

        with tempfile.TemporaryDirectory() as td:
            inf = Path(td) / "multi.inf"
            inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Net\n'
                'ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Vendor"\nDriverVer=01/01/2026, 1.0.0.0\n'
                'CatalogFile.NTx86=x86.cat\n'
                'CatalogFile.NT=nt.cat\n'
                '[Manufacturer]\n"Vendor"=Models,NTx86,NTarm64\n'
                '[Models.NTx86]\n"Dev"=Inst,PCI\\VEN_1234&DEV_5678\n'
                '[Models.NTarm64]\n"Dev"=Inst,PCI\\VEN_1234&DEV_5678\n'
                '[SourceDisksFiles.x86.10.0]\nx86_only.sys=1\n'
                '[SourceDisksFiles.amd64]\namd64_ok.sys=1\n',
                encoding="utf-8",
            )
            parsed = parse_inf_file(inf)
            self.assertEqual(parsed.catalog_files[0], "nt.cat")
            self.assertNotIn("x86_only.sys", parsed.referenced_files)
            self.assertIn("amd64_ok.sys", parsed.referenced_files)

            rep = run_preflight_verification(inf, system_devices=[], strict_whql=False)
            arch_chk = next(c for c in rep.checks if c.id == "arch_os")
            self.assertEqual(arch_chk.status, CheckStatus.FAIL)
            self.assertTrue(arch_chk.blocking)

    def test_preflight_path_traversal_szdd_and_verdict_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "pkg"
            pkg.mkdir()
            outside = root / "secret.cat"
            outside.write_bytes(b"OUTSIDE")

            self.assertIsNone(_find_file_case_insensitive(pkg, r"..\secret.cat"))
            self.assertIsNone(_find_file_case_insensitive(pkg, str(outside)))
            self.assertIsNone(_expand_compressed_file_to_dir(outside, pkg / "exp", orig_name_hint=".."))

            # strict_whql=False darf bei fehlendem WHQL kein "100 % WHQL-ZERTIFIZIERT" melden
            inf = pkg / "unsigned.inf"
            inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Net\n'
                'ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Vendor"\nDriverVer=01/01/2026, 1.0.0.0\n'
                '[Manufacturer]\n"Vendor"=Models,NTamd64\n'
                '[Models.NTamd64]\n"Dev"=Inst,PCI\\VEN_1234&DEV_5678\n',
                encoding="utf-8",
            )
            rep = run_preflight_verification(inf, system_devices=[], strict_whql=False)
            self.assertFalse(rep.whql_passed)
            self.assertFalse(rep.overall_safe_to_install)
            self.assertNotIn("100 %", rep.verdict_title)

    def test_printer_model_core_and_uint64_spooler_version(self) -> None:
        dev = DeviceInfo(
            instance_id=r"SWD\PRINTENUM\{AABBCCDD-1122-3344-5566-778899001122}",
            description="Brother HL-2130 series",
            class_name="Printer",
            class_guid="",
            manufacturer="Brother",
            status="Started",
            hardware_ids=[r"USBPRINT\BROTHERHL-2130_SERIES1234"],
        )
        rep = PreFlightReport(
            source_path="br.inf",
            extracted_dir=".",
            inf_path="br.inf",
            parsed_inf=ParsedInfInfo(
                inf_path="br.inf",
                file_name="br.inf",
                inf_class="Printer",
                models=[("Brother HL-2130", r"USBPRINT\BROTHERHL-2130_SERIES1234")],
            ),
            matched_devices=[dev],
        )
        captured: list[str] = []

        def _fake_ps(script: str, timeout: int = 60):
            captured.append(script)
            return 0, {"ok": True, "driver": "Brother HL-2130", "updated": []}, ""

        with patch("treibwerk.core.safe_installer.run_powershell_json", side_effect=_fake_ps):
            ok, _ = bind_installed_printer_driver(rep)
        self.assertTrue(ok)
        import base64
        import re as _re
        b64_m = _re.search(r"FromBase64String\('([^']+)'\)", captured[0])
        assert b64_m is not None
        cfg = json.loads(base64.b64decode(b64_m.group(1)).decode("utf-8"))
        self.assertEqual(cfg["model_core"], "HL-2130")
        self.assertIn("IndexOf($core", captured[0])

        # _effective_printer_device_for_compare findet Queue per NAME: auch bei {GUID}
        queues = {
            "USB001": {
                "queue_name": "Brother HL-2130 series",
                "driver_name": "Brother HL-2130",
                "inf_path": r"C:\Windows\System32\DriverStore\FileRepository\br.inf_amd64_1\br.inf",
                "inf_name": "br.inf",
                "driver_version": "1.5.0.0",
            },
            "NAME:BROTHER HL-2130 SERIES": {
                "queue_name": "Brother HL-2130 series",
                "driver_name": "Brother HL-2130",
                "inf_path": r"C:\Windows\System32\DriverStore\FileRepository\br.inf_amd64_1\br.inf",
                "inf_name": "br.inf",
                "driver_version": "1.5.0.0",
            },
        }
        cmp_dev, q_disp = _effective_printer_device_for_compare(dev, queues, {})
        self.assertEqual(cmp_dev.driver_version, "1.5.0.0")
        self.assertEqual(q_disp, "Brother HL-2130 series")

        # TOCTOU: fehlendes PE-Binary blockiert fail-closed
        with tempfile.TemporaryDirectory() as td:
            inf_p = Path(td) / "drv.inf"
            cat_p = Path(td) / "drv.cat"
            inf_p.write_text("[Version]\n", encoding="utf-8")
            cat_p.write_bytes(b"CAT")
            rep_toctou = PreFlightReport(
                source_path=str(inf_p),
                extracted_dir=td,
                inf_path=str(inf_p),
                whql_passed=True,
                overall_safe_to_install=True,
                whql_info=WhqlSignatureInfo(str(cat_p), True, True, WhqlTrustLevel.WHQL_VERIFIED, catalog_path=str(cat_p)),
                pe_results=[PeHvciResult(str(Path(td) / "missing.sys"), "missing.sys", True, True, 0x8664)],
            )
            with patch("treibwerk.core.safe_installer.is_admin", return_value=True):
                res_toctou = install_verified_inf_package(rep_toctou)
            self.assertFalse(res_toctou.success)
            self.assertIn("fehlt", res_toctou.summary)

    def test_backup_vault_manifest_hardening_bat_and_rollback_oem_filter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = DriverPackage("oem10.inf", "net.inf", "Intel", "Net", "", "1.0.0.0", "2026-01-01")

            def _fake_exp(_pub: str, sub: Path):
                (sub / "net.inf").write_text(
                    '[Version]\nSignature="$WINDOWS NT$"\nClass=Net\n'
                    'ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}\n'
                    'Provider="Intel"\nDriverVer=01/01/2026, 1.0.0.0\n',
                    encoding="utf-8",
                )
                return 0, "OK", ""

            exp_out = root / "exp"
            cnt, dest, _ = export_selected_drivers([pkg], exp_out, exporter_fn=_fake_exp)
            self.assertEqual(cnt, 1)
            bat_bytes = (dest / "Install_Exported_Drivers.bat").read_bytes()
            self.assertNotIn(b"\r\r\n", bat_bytes)
            self.assertIn(b"chcp 65001", bat_bytes)

            # Extra unhashed file -> _verify_folder_sha256_manifest muss False liefern!
            cands = scan_importable_driver_folder(dest)
            self.assertEqual(len(cands), 1)
            (Path(cands[0].folder_path) / "injected.sys").write_bytes(b"EVIL")
            self.assertFalse(
                _verify_folder_sha256_manifest(
                    Path(cands[0].folder_path),
                    cands[0].sha256_manifest,
                    required_inf=Path(cands[0].inf_path),
                )
            )
            cands_tampered = scan_importable_driver_folder(dest)
            self.assertFalse(cands_tampered[0].sha256_ok)

            # Corrupt JSON -> fail-closed sha256_ok=False
            (dest / "treibwerk_export.json").write_text("{BROKEN_JSON", encoding="utf-8")
            cands_corrupt = scan_importable_driver_folder(dest)
            self.assertTrue(all(c.sha256_ok is False for c in cands_corrupt))

        # Rollback: veraltete reused oemXX.inf darf nicht gelöscht werden, wenn sie inzwischen an ein anderes Gerät gebunden ist
        entry = BackupEntry(
            backup_id="b1",
            backup_type="PRE_INSTALL_AUTO",
            label="Test",
            created_at="2026-01-01T00:00:00",
            backup_path="C:/bkp_test",
            device_instance_id=r"PCI\VEN_8086&DEV_1234\1",
            published_inf="oem10.inf",
            replaced_by_infs=["oem99.inf"],
        )
        other_dev = DeviceInfo(
            instance_id=r"PCI\VEN_10EC&DEV_8168\1",
            description="Realtek PCIe GbE",
            class_name="Net",
            class_guid="",
            manufacturer="Realtek",
            status="Started",
            driver_name="oem99.inf",
        )
        broken, _, _ = resolve_broken_oem_infs_for_backup(
            entry,
            current_devices=[other_dev],
            device_state_fn=lambda _id: {
                "driver_name": "oem12.inf",
                "driver_version": "2.0.0.0",
                "matching_oem_infs": ["oem12.inf"],
            },
        )
        self.assertEqual(broken, ["oem12.inf"])
        self.assertNotIn("oem99.inf", broken)

    def test_game_components_vendor_app_updater_and_misc_fixes(self) -> None:
        # 1. JavaScript darf nicht als Java 21 erkannt werden; WebView2 0.0.0.0 nicht installiert
        with patch("treibwerk.core.game_components.winreg.OpenKey", side_effect=OSError):
            self.assertEqual(_detect_java_major([("Node.js JavaScript Runtime", "21.0.0")], 21), (False, ""))
            self.assertEqual(_detect_java_major([("Java Auto Updater", "8.0.400")], 8), (False, ""))
            self.assertEqual(_detect_webview2([]), (False, ""))

        self.assertFalse(_is_official_microsoft_component_host("https://untrusted.microsoft.com/evil.exe"))
        self.assertTrue(_is_official_microsoft_component_host("https://aka.ms/vs/17/release/vc_redist.x64.exe"))

        ok_adm, fail_adm, det_adm = install_missing_game_components(
            [GameComponentInfo("c", "Comp", "R", "D", installed=False, winget_id="w")]
        )
        # Non-admin check (mocked False)
        with patch("treibwerk.core.game_components.is_admin", return_value=False):
            ok_adm, fail_adm, det_adm = install_missing_game_components(
                [GameComponentInfo("c", "Comp", "R", "D", installed=False, winget_id="w")]
            )
            self.assertEqual((ok_adm, fail_adm), (0, 0))
            self.assertIn("Administratorrechte", det_adm[0])

        # 2. Vendor CN-Spoof blockiert + europäische Größe + SHA-1 vor os.replace
        self.assertEqual(_parse_size_string_to_bytes("1.234,56 MB"), int(1234.56 * 1024 * 1024))
        self.assertEqual(parse_vendor_date("2026-12-01T14:30:00Z"), "2026-12-01")
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "spoof.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 128)
            with (
                patch("treibwerk.core.vendor_drivers.analyze_pe_binary", return_value=PeHvciResult(str(exe), "spoof.exe", True, True, 0x8664)),
                patch("treibwerk.core.vendor_drivers.verify_file_whql_signature", return_value=WhqlSignatureInfo(str(exe), True, signer_cn="Intellect Software Inc.")),
            ):
                ok_v, _ = verify_vendor_installer_exe(exe, "INTEL")
                self.assertFalse(ok_v)

        # 3. app_updater default staging unter Daten\staging\app_update & SHA re-verify bei Launch
        with tempfile.TemporaryDirectory() as td:
            stg = Path(td) / "staging"
            setup_p = Path(td) / "Treibwerk-Setup.exe"
            setup_p.write_bytes(b"MZ-SETUP")
            tgt_dir = Path(td) / "app"
            tgt_dir.mkdir()
            with self.assertRaises(ValueError):
                launch_in_place_update(setup_p, tgt_dir, "portable", expected_sha256="0" * 64)

            rel = AppReleaseInfo("v1.5.0", "1.5.0", "T", "B", "", "", "https://github.com/Sora-Apps/Treibwerk/releases/download/v1.5.0/Treibwerk-Setup.exe", 10, "https://github.com/Sora-Apps/Treibwerk/releases/download/v1.5.0/Treibwerk-Setup.exe.sha256", True, "1.3.0")
            with patch("treibwerk.core.app_updater.get_staging_dir", return_value=stg):
                with self.assertRaises(ValueError):
                    # Symlink block
                    upd_dir = stg / "app_update"
                    stg.mkdir(parents=True, exist_ok=True)
                    with patch("pathlib.Path.is_symlink", return_value=True):
                        download_and_verify_app_update(rel)

        # 4. ACPI\VEN_AMDI&DEV_0010 Normalisierung
        info = resolve_hardware_id_info([r"ACPI\VEN_AMDI&DEV_0010", r"ACPI\AMDI0010"])
        self.assertIsNotNone(info)
        self.assertEqual(info.device_id, "AMDI0010")
        self.assertIn("AMD", info.summary_de)

        # 5. nvidia_cleanstall & amd_adrenalin
        with tempfile.TemporaryDirectory() as td:
            fake_nv = Path(td) / "nv.exe"
            fake_nv.write_bytes(b"MZ")
            with patch("treibwerk.core.nvidia_cleanstall.run_cmd", return_value=(1, "", "err")):
                self.assertEqual(inspect_nvidia_archive_components(fake_nv), set())
            with patch("treibwerk.core.nvidia_cleanstall.inspect_nvidia_archive_components", return_value={"NvApp"}):
                with self.assertRaises(RuntimeError):
                    prepare_clean_nvidia_package(fake_nv, NvidiaCleanstallOptions.minimal(), output_dir=Path(td) / "out")

            # AMD audio-only match darf keinen Display-Erfolg melden
            def _fake_amd(cmd, timeout=240):
                return (0, "OK", "") if "hdmi" in cmd[2].lower() else (259, "No match", "")
            with patch("treibwerk.core.amd_adrenalin.run_cmd", side_effect=_fake_amd):
                rc_amd, _ = install_amd_driver_only_infs([Path("u040000.inf"), Path("AtihdWT6.inf")])
                self.assertEqual(rc_amd, 259)

        # 6. driver_history curr_ts-Grenze
        prev_snap = {"created_at": "2026-01-01T10:00:00", "devices": [{"instance_id": "D1", "description": "Dev", "driver_name": "oem1.inf", "driver_version": "1.0"}]}
        curr_dev = [DeviceInfo("D1", "Dev", "Net", "", "Intel", "Started", driver_name="oem2.inf", driver_version="2.0")]
        later_event = [AuditEvent(1, "2026-01-03T10:00:00", "INSTALL", "Install", "Dev", "oem2.inf 2.0", "SUCCESS")]
        diff = diff_driver_snapshots(prev_snap, curr_dev, curr_timestamp="2026-01-02T10:00:00", audit_events=later_event)
        self.assertEqual(diff.changes[0].origin, "Extern / Windows Update")

        # 7. portable_guard lehnt Daten\-Ziel ab ohne Dateien zu kopieren
        with tempfile.TemporaryDirectory() as td:
            src_dir = Path(td) / "loose"
            src_dir.mkdir()
            src_exe = src_dir / "Treibwerk.exe"
            src_exe.write_bytes(b"MZ")
            data_sub = src_dir / "Daten" / "sub"
            (src_dir / "Daten").mkdir()
            with self.assertRaises(ValueError):
                prepare_relocated_portable_folder(src_exe, data_sub)
            self.assertFalse(data_sub.exists())

    def test_extract_cab_real_archive_and_traversal_blocking(self) -> None:
        import subprocess
        from treibwerk.core.preflight_verifier import _extract_cab

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "driver.inf").write_text('[Version]\nSignature="$Windows NT$"\n', encoding="utf-8")
            (p / "driver.sys").write_bytes(b"MZ" + b"\x00" * 64)
            ddf = p / "pkg.ddf"
            ddf.write_text(
                f""".OPTION EXPLICIT
.Set CabinetNameTemplate=test_pkg.cab
.Set DiskDirectory1={p}
.Set Cabinet=on
.Set Compress=on
"{p / 'driver.inf'}" driver.inf
"{p / 'driver.sys'}" driver.sys
""",
                encoding="ascii",
            )
            mk = subprocess.run(["makecab.exe", "/F", str(ddf)], capture_output=True, text=True)
            self.assertEqual(mk.returncode, 0, mk.stderr or mk.stdout)
            cab = p / "test_pkg.cab"
            self.assertTrue(cab.is_file())

            out_dir = p / "extracted"
            _extract_cab(cab, out_dir)
            self.assertTrue((out_dir / "driver.inf").is_file())
            self.assertTrue((out_dir / "driver.sys").is_file())

            # Echte bösartige Pfade (mit und ohne <cab_pfad>:-Prefix) müssen blockiert bleiben
            cab_res = cab.resolve()
            bad_outputs = [
                f"{cab_res}: ..\\evil.sys\n",
                f"{cab_res}: C:\\Windows\\evil.sys\n",
                f"{cab_res}: \\Windows\\evil.sys\n",
            ]
            for bad_out in bad_outputs:
                with patch("treibwerk.core.preflight_verifier.run_cmd", return_value=(0, bad_out, "")):
                    with self.assertRaises(ValueError):
                        _extract_cab(cab, p / "bad_out")

    def test_v142_amd_signer_check9_multidevice_hwid_and_block_reason_ui(self) -> None:
        from treibwerk.models import QueuedDriverDownload
        from treibwerk.ui.views.updates_view import DriverCardWidget, describe_queued_block_reason

        # 1. Vendor CN Whitelist: "Advanced Micro Devices" (ohne Inc.) akzeptiert, Spoofs weiterhin blockiert
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "amd_chipset.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 128)
            with patch(
                "treibwerk.core.vendor_drivers.analyze_pe_binary",
                return_value=PeHvciResult(str(exe), "amd_chipset.exe", True, True, 0x8664),
            ):
                with patch(
                    "treibwerk.core.vendor_drivers.verify_file_whql_signature",
                    return_value=WhqlSignatureInfo(str(exe), True, signer_cn="Advanced Micro Devices", thumbprint="ABCD1234" * 4),
                ):
                    ok_amd, msg_amd = verify_vendor_installer_exe(exe, "AMD")
                    self.assertTrue(ok_amd, msg_amd)

                with patch(
                    "treibwerk.core.vendor_drivers.verify_file_whql_signature",
                    return_value=WhqlSignatureInfo(str(exe), True, signer_cn="Evil AMD Clone", thumbprint="0000" * 8),
                ):
                    ok_spoof, _ = verify_vendor_installer_exe(exe, "AMD")
                    self.assertFalse(ok_spoof)

                with patch(
                    "treibwerk.core.vendor_drivers.verify_file_whql_signature",
                    return_value=WhqlSignatureInfo(str(exe), True, signer_cn="NVIDIA", thumbprint="1111" * 8),
                ):
                    ok_nv, _ = verify_vendor_installer_exe(exe, "NVIDIA")
                    self.assertTrue(ok_nv)

                with patch(
                    "treibwerk.core.vendor_drivers.verify_file_whql_signature",
                    return_value=WhqlSignatureInfo(str(exe), True, signer_cn="Intel", thumbprint="2222" * 8),
                ):
                    ok_in, _ = verify_vendor_installer_exe(exe, "INTEL")
                    self.assertTrue(ok_in)

        # 2. Offline-HWID PCI 1022:14DE aufgelöst
        hwid_14de = resolve_hardware_id_info([r"PCI\VEN_1022&DEV_14DE&SUBSYS_00000000"])
        self.assertIsNotNone(hwid_14de)
        self.assertIn("1022:14DE", hwid_14de.summary_de)
        self.assertIn("AMD PCIe-Systemgerät", hwid_14de.summary_de)

        # 3. Check 9 Multi-Device: Code-28 Zielgerät + bereits neueres Geschwistergerät
        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "amd_iface"
            pkg_dir.mkdir()
            (pkg_dir / "amdinterface.cat").write_bytes(b"CAT")
            inf_p = pkg_dir / "AMDInterface.inf"
            inf_p.write_text(
                '[Version]\nSignature="$Windows NT$"\nClass=System\n'
                'ClassGuid={4d36e97d-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Advanced Micro Devices, Inc"\nCatalogFile=AMDInterface.cat\n'
                'DriverVer=07/08/2026, 2.0.0.29\n'
                '[Manufacturer]\n"AMD"=Models,NTamd64\n'
                '[Models.NTamd64]\n'
                '"AMD Interface"=AMDPCI,PCI\\VEN_1022&DEV_14DE\n'
                '"AMD SMBus"=AMDPCI,PCI\\VEN_1022&DEV_790B\n',
                encoding="utf-8",
            )
            dev_code28 = DeviceInfo(
                instance_id=r"PCI\VEN_1022&DEV_14DE\4&1111",
                description="PCI-Gerät",
                class_name="Unknown",
                class_guid="",
                manufacturer="",
                status="Error",
                problem_code=28,
                hardware_ids=[r"PCI\VEN_1022&DEV_14DE"],
            )
            dev_newer = DeviceInfo(
                instance_id=r"PCI\VEN_1022&DEV_790B\4&2222",
                description="AMD SMBus",
                class_name="System",
                class_guid="{4d36e97d-e325-11ce-bfc1-08002be10318}",
                manufacturer="AMD",
                status="Started",
                driver_version="5.12.0.44",
                driver_date="2026-09-01",
                hardware_ids=[r"PCI\VEN_1022&DEV_790B"],
            )
            fake_whql = WhqlSignatureInfo(
                file_path=str(pkg_dir / "amdinterface.cat"),
                is_valid_signature=True,
                is_whql_certified=True,
                trust_level=WhqlTrustLevel.WHQL_VERIFIED,
                signer_cn="Microsoft Windows Hardware Compatibility Publisher",
                issuer_cn="Microsoft Windows Hardware Compatibility PCA 2010",
                eku_oids=["1.3.6.1.4.1.311.10.3.5"],
                verified_member_files=1,
            )
            with patch("treibwerk.core.preflight_verifier.verify_driver_package_whql", return_value=fake_whql):
                rep_target = run_preflight_verification(
                    inf_p,
                    system_devices=[dev_code28, dev_newer],
                    strict_whql=True,
                    block_downgrade=True,
                    target_device_instance_id=dev_code28.instance_id,
                )
                chk9_t = next(c for c in rep_target.checks if c.id == "version_guard")
                self.assertEqual(chk9_t.status, CheckStatus.PASS)
                self.assertFalse(chk9_t.blocking)
                self.assertTrue(rep_target.overall_safe_to_install)

                rep_mixed = run_preflight_verification(
                    inf_p,
                    system_devices=[dev_code28, dev_newer],
                    strict_whql=True,
                    block_downgrade=True,
                )
                chk9_m = next(c for c in rep_mixed.checks if c.id == "version_guard")
                self.assertEqual(chk9_m.status, CheckStatus.WARN)
                self.assertFalse(chk9_m.blocking)
                self.assertTrue(rep_mixed.overall_safe_to_install)

                rep_down = run_preflight_verification(
                    inf_p,
                    system_devices=[dev_code28, dev_newer],
                    strict_whql=True,
                    block_downgrade=True,
                    target_device_instance_id=dev_newer.instance_id,
                )
                chk9_d = next(c for c in rep_down.checks if c.id == "version_guard")
                self.assertEqual(chk9_d.status, CheckStatus.FAIL)
                self.assertTrue(chk9_d.blocking)
                self.assertFalse(rep_down.overall_safe_to_install)

        # 4. UI: BLOCKIERT-Badge-Tooltip & "Blockier-Grund anzeigen" im •••-Menü
        cand = UpdateCandidate(
            update_id="amd-chipset-test",
            title="AMD Chipset Software 8.11.26.148 (WHQL)",
            source="AMD Direkt (WHQL)",
            device_name="AMD Chipsatz",
        )
        q_blocked = QueuedDriverDownload(
            candidate=cand,
            is_vendor_exe=True,
            ready_to_install=False,
            error_message="BLOCKIERT: Signaturgeber stimmt nicht überein!",
        )
        self.assertIn("Signaturgeber", describe_queued_block_reason(q_blocked))
        card = DriverCardWidget(cand, checked=True, queued_item=q_blocked)
        try:
            self.assertIn("Signaturgeber", card.lbl_q.toolTip())
            captured_actions: list[str] = []
            with patch("treibwerk.ui.views.updates_view.QMenu.exec", lambda self_menu, *_a: captured_actions.extend(act.text() for act in self_menu.actions())):
                card._open_menu()
            self.assertIn("Blockier-Grund anzeigen", captured_actions)
        finally:
            card.close()


if __name__ == "__main__":
    unittest.main()
