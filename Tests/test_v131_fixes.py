"""Regressionstests für Multi-INF/Multi-CAT WHQL-Prüfung & OEM-Begleitsoftware-Filter (v1.3.1)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from treibwerk.config import is_oem_companion_bloatware_candidate
from treibwerk.core.preflight_verifier import run_preflight_verification
from treibwerk.core.scanner import SystemInventory, scan_oem_driver_packages
from treibwerk.core.update_engine import extract_catalog_query_hwids, search_wua_driver_updates
from treibwerk.models import CheckStatus, DeviceInfo, WhqlSignatureInfo, WhqlTrustLevel
from treibwerk.utils.inf_parser import parse_inf_file


def _find_two_real_whql_packages() -> list:
    """Sucht bis zu 2 echte WHQL-Pakete mit mindestens einer .sys-Datei im lokalen DriverStore."""
    found = []
    for pkg in scan_oem_driver_packages():
        if not pkg.whql_verified_hint or not pkg.store_folder or not pkg.catalog_file:
            continue
        folder = Path(pkg.store_folder)
        cat = folder / pkg.catalog_file
        inf = Path(pkg.store_inf_path)
        sys_files = list(folder.glob("*.sys"))
        if cat.is_file() and inf.is_file() and sys_files:
            found.append((pkg, folder, inf, cat, sys_files[0]))
            if len(found) >= 2:
                break
    return found


class TestMultiInfWhqlAndBloatwareFilter(unittest.TestCase):
    def test_multi_inf_multi_cat_whql_passes_and_blocks_foreign_or_tampered_binary(self) -> None:
        pkgs = _find_two_real_whql_packages()
        self.assertGreaterEqual(len(pkgs), 1, "Mindestens 1 echtes WHQL-Paket im DriverStore benötigt.")
        pkg1, folder1, inf1, cat1, sys1 = pkgs[0]

        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "multi_pkg"
            shutil.copytree(folder1, pkg_dir)
            copied_inf1 = pkg_dir / inf1.name

            # Zweite (Geschwister-)INF + Binary (anderer Hash als sys1!) + Katalog im selben Ordner anlegen
            sib_inf = pkg_dir / "sibling_drv.inf"
            sib_cat = pkg_dir / "sibling_drv.cat"
            sib_sys = pkg_dir / "sibling_extra.sys"
            if len(pkgs) >= 2:
                shutil.copy2(pkgs[1][4], sib_sys)
            else:
                raw_sys = bytearray((pkg_dir / sys1.name).read_bytes())
                raw_sys[-1] ^= 0xFF
                sib_sys.write_bytes(bytes(raw_sys))
            sib_cat.write_bytes(b"MOCK_SIBLING_CAT")
            sib_inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Net\n'
                'ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Vendor"\nDriverVer=01/01/2026, 2.0.0.0\n'
                'CatalogFile=sibling_drv.cat\n'
                '[Manufacturer]\n"Vendor"=Models,NTamd64\n'
                '[Models.NTamd64]\n"SibDev"=Inst,PCI\\VEN_9999&DEV_9999\n'
                '[SourceDisksFiles]\nsibling_extra.sys=1\n',
                encoding="utf-8",
            )

            def _mock_sib_sig(cat_p):
                if Path(cat_p).name == "sibling_drv.cat":
                    return WhqlSignatureInfo(
                        file_path=str(cat_p),
                        is_valid_signature=True,
                        is_whql_certified=True,
                        trust_level=WhqlTrustLevel.WHQL_VERIFIED,
                        signer_cn="Microsoft Windows Hardware Compatibility Publisher",
                    )
                from treibwerk.core.whql_crypto import verify_file_whql_signature
                return verify_file_whql_signature(cat_p)

            def _mock_sib_members(cat_p, files):
                if Path(cat_p).name == "sibling_drv.cat":
                    ok = [f for f in files if f.name in ("sibling_extra.sys", "sibling_drv.inf")]
                    bad = [f.name for f in files if f.name not in ("sibling_extra.sys", "sibling_drv.inf")]
                    return len(ok), bad
                from treibwerk.core.whql_crypto import verify_catalog_members
                return verify_catalog_members(cat_p, files)

            with (
                patch("treibwerk.core.preflight_verifier.verify_file_whql_signature", side_effect=_mock_sib_sig),
                patch("treibwerk.core.preflight_verifier.verify_catalog_members", side_effect=_mock_sib_members),
            ):
                rep = run_preflight_verification(
                    pkg_dir,
                    system_devices=[],
                    strict_whql=True,
                    selected_inf=copied_inf1,
                    sandbox_root=Path(td),
                )
                self.assertTrue(rep.whql_passed, f"Multi-INF WHQL sollte bestehen: {rep.checks}")
                self.assertTrue(rep.overall_safe_to_install)
                self.assertEqual(
                    next(c for c in rep.checks if c.id == "catalog_hashes").status,
                    CheckStatus.PASS,
                )
                pe_names = {r.file_name for r in rep.pe_results}
                self.assertNotIn("sibling_extra.sys", pe_names)

                # Fremde eingeschleuste .sys (mit eigenem Hash) im selben Ordner MUSS weiterhin blockiert werden!
                evil_sys = pkg_dir / "evil_unlisted.sys"
                evil_sys.write_bytes(b"EVIL_UNLISTED_DRIVER_BINARY")
                rep_evil = run_preflight_verification(
                    pkg_dir,
                    system_devices=[],
                    strict_whql=True,
                    selected_inf=copied_inf1,
                    sandbox_root=Path(td),
                )
                self.assertFalse(rep_evil.whql_passed)
                self.assertFalse(rep_evil.overall_safe_to_install)
                self.assertEqual(
                    next(c for c in rep_evil.checks if c.id == "catalog_hashes").status,
                    CheckStatus.FAIL,
                )
                self.assertIn("evil_unlisted.sys", next(c for c in rep_evil.checks if c.id == "catalog_hashes").details)
                evil_sys.unlink()

            # Wenn Geschwister-Binary NICHT im Geschwister-Katalog verifiziert wird -> weiterhin blockiert!
            with (
                patch("treibwerk.core.preflight_verifier.verify_file_whql_signature", side_effect=_mock_sib_sig),
                patch("treibwerk.core.preflight_verifier.verify_catalog_members", return_value=(0, ["sibling_extra.sys"])),
            ):
                rep_bad_sib = run_preflight_verification(
                    pkg_dir,
                    system_devices=[],
                    strict_whql=True,
                    selected_inf=copied_inf1,
                    sandbox_root=Path(td),
                )
                self.assertFalse(rep_bad_sib.whql_passed)
                self.assertFalse(rep_bad_sib.overall_safe_to_install)
                self.assertEqual(
                    next(c for c in rep_bad_sib.checks if c.id == "catalog_hashes").status,
                    CheckStatus.FAIL,
                )

    def test_multi_inf_tiebreak_prefers_higher_os_build(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td)
            inf_win10 = pkg_dir / "netwtw08.inf"
            inf_win11 = pkg_dir / "netwtw6e.inf"
            common_hwid = "PCI\\VEN_8086&DEV_2725&SUBSYS_00248086"
            inf_win10.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Net\n'
                'ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Intel"\nDriverVer=04/13/2026, 24.40.0.4\n'
                '[Manufacturer]\n"Intel"=Models,NTamd64.10.0...17735\n'
                f'[Models.NTamd64.10.0...17735]\n"AX210"=Inst,{common_hwid}\n',
                encoding="utf-8",
            )
            inf_win11.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Net\n'
                'ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Intel"\nDriverVer=04/13/2026, 24.40.0.4\n'
                '[Manufacturer]\n"Intel"=Models,NTamd64.10.0...17735,NTamd64.10.0...21262\n'
                f'[Models.NTamd64.10.0...21262]\n"AX210"=Inst,{common_hwid}\n',
                encoding="utf-8",
            )
            dev = DeviceInfo(
                instance_id=rf"{common_hwid}\4&1234",
                description="Intel(R) Wi-Fi 6E AX210 160MHz",
                class_name="Net",
                class_guid="{4d36e972-e325-11ce-bfc1-08002be10318}",
                manufacturer="Intel",
                status="Started",
                hardware_ids=[common_hwid],
            )
            rep = run_preflight_verification(pkg_dir, system_devices=[dev], strict_whql=False)
            self.assertEqual(Path(rep.inf_path).name.lower(), "netwtw6e.inf")

    def test_check6_summary_distinguishes_catalog_hash_mismatch_from_missing_signature(self) -> None:
        pkgs = _find_two_real_whql_packages()
        self.assertGreaterEqual(len(pkgs), 1)
        _pkg, folder, inf, _cat, sys_f = pkgs[0]
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "pkg"
            shutil.copytree(folder, dst)
            copied_inf = dst / inf.name
            with open(copied_inf, "ab") as f:
                f.write(b"\r\n; TAMPERED\r\n")
            rep = run_preflight_verification(copied_inf, system_devices=[], strict_whql=True)
            self.assertFalse(rep.whql_passed)
            chk6 = next(c for c in rep.checks if c.id == "whql_certification")
            self.assertEqual(chk6.status, CheckStatus.FAIL)
            self.assertIn("Datei-Integrität", chk6.summary)

    def test_wua_filters_oem_companion_bloatware_and_keeps_real_drivers(self) -> None:
        dev_wifi = DeviceInfo(
            instance_id=r"PCI\VEN_8086&DEV_2725\4&1",
            description="Intel Wi-Fi 6E AX210",
            class_name="Net",
            class_guid="",
            manufacturer="Intel",
            status="Started",
            driver_version="23.0.0.1",
            hardware_ids=[r"PCI\VEN_8086&DEV_2725"],
        )
        dev_mon = DeviceInfo(
            instance_id=r"DISPLAY\AUS27B1\4&1",
            description="ASUS PG27AQDM",
            class_name="Monitor",
            class_guid="",
            manufacturer="ASUSTeK",
            status="Started",
            driver_version="1.0.0.0",
            hardware_ids=[r"MONITOR\AUS27B1"],
        )
        inv = SystemInventory(connected_devices=[dev_wifi, dev_mon])

        fake_wua = {
            "count": 8,
            "items": [
                {
                    "update_id": "u-asus-swc",
                    "title": "ASUSTeK Computer Inc. - SoftwareComponent - 1.0.0.12",
                    "driver_class": "SoftwareComponent",
                    "manufacturer": "ASUSTeK Computer Inc.",
                    "model": "ASUS DisplayWidget Center",
                    "provider": "ASUSTeK",
                    "hwid": r"SWC\VID_0B05&PID_DWC",
                    "ver_date": "2026-04-01",
                    "size_bytes": 1024,
                },
                {
                    "update_id": "u-asus-mon",
                    "title": "ASUSTeK - Monitor - 1.0.0.5",
                    "driver_class": "Monitor",
                    "manufacturer": "ASUSTeK",
                    "model": "ASUS PG27AQDM",
                    "provider": "ASUSTeK",
                    "hwid": r"MONITOR\AUS27B1",
                    "ver_date": "2026-04-01",
                    "size_bytes": 1024,
                },
                {
                    "update_id": "u-giga-ext",
                    "title": "GIGABYTE - Extension - 2.1.0.0",
                    "driver_class": "Extension",
                    "manufacturer": "GIGABYTE",
                    "model": "Gigabyte Control Center",
                    "provider": "GIGABYTE",
                    "hwid": r"SWC\GB_GCC",
                    "ver_date": "2026-04-01",
                    "size_bytes": 1024,
                },
                {
                    "update_id": "u-lg-app",
                    "title": "LG Electronics - SoftwareComponent - 2.0.2026.819",
                    "driver_class": "SoftwareComponent",
                    "manufacturer": "LG Electronics",
                    "model": "LG Monitor Support Application",
                    "provider": "LG Electronics",
                    "hwid": r"SWC\LG_MON",
                    "ver_date": "2026-04-01",
                    "size_bytes": 1024,
                },
                # Echte Hardware-/Audio-/System-Komponenten müssen erhalten bleiben!
                {
                    "update_id": "u-intel-wifi",
                    "title": "Intel - net - 24.40.0.4",
                    "driver_class": "Net",
                    "manufacturer": "Intel Corporation",
                    "model": "Intel(R) Wi-Fi 6E AX210 160MHz",
                    "provider": "Intel",
                    "hwid": r"PCI\VEN_8086&DEV_2725",
                    "ver_date": "2026-04-12",
                    "size_bytes": 23_000_000,
                },
                {
                    "update_id": "u-realtek-apo",
                    "title": "Realtek - SoftwareComponent - 13.0.6000.1",
                    "driver_class": "SoftwareComponent",
                    "manufacturer": "Realtek",
                    "model": "Realtek Audio Effects Component",
                    "provider": "Realtek",
                    "hwid": "",
                    "ver_date": "2026-03-01",
                    "size_bytes": 5_000_000,
                },
                {
                    "update_id": "u-intel-me",
                    "title": "Intel - SoftwareComponent - 2410.5.0.0",
                    "driver_class": "SoftwareComponent",
                    "manufacturer": "Intel",
                    "model": "Intel(R) Management Engine WMI Provider",
                    "provider": "Intel",
                    "hwid": "",
                    "ver_date": "2026-03-01",
                    "size_bytes": 2_000_000,
                },
                {
                    "update_id": "u-asus-sys",
                    "title": "ASUSTeK COMPUTER INC. - System - 3.1.24.0",
                    "driver_class": "System",
                    "manufacturer": "ASUSTeK COMPUTER INC.",
                    "model": "ASUS System Control Interface v3",
                    "provider": "ASUS",
                    "hwid": "",
                    "ver_date": "2026-03-01",
                    "size_bytes": 1_500_000,
                },
            ],
        }
        with patch("treibwerk.core.update_engine.run_powershell_json", return_value=(0, fake_wua, "")):
            cands, _msg = search_wua_driver_updates(inventory=inv)

        ids = {c.update_id for c in cands}
        self.assertEqual(ids, {"u-intel-wifi", "u-asus-mon", "u-realtek-apo", "u-intel-me", "u-asus-sys"})

        # Direkte Prüfung auch für NVIDIA Display & DisplayWidget ohne Klasse
        self.assertTrue(is_oem_companion_bloatware_candidate("DisplayWidget Center Setup"))
        self.assertFalse(is_oem_companion_bloatware_candidate("NVIDIA - Display - 591.74", "Display", "NVIDIA"))

    def test_extract_catalog_query_hwids_allows_real_monitor_and_skips_generic_and_swc(self) -> None:
        dev_swc = DeviceInfo(
            instance_id=r"SWC\VEN_0B05&PID_DWC\1",
            description="ASUS DisplayWidget Center",
            class_name="SoftwareComponent",
            class_guid="",
            manufacturer="ASUSTeK",
            status="Started",
            hardware_ids=[r"SWC\VEN_0B05&PID_DWC"],
        )
        dev_mon = DeviceInfo(
            instance_id=r"DISPLAY\AUS27B1\1",
            description="ASUS Monitor",
            class_name="Monitor",
            class_guid="",
            manufacturer="ASUSTeK",
            status="Started",
            hardware_ids=[r"MONITOR\AUS27B1"],
        )
        dev_gen_mon = DeviceInfo(
            instance_id=r"DISPLAY\DEFAULT_MONITOR\1",
            description="PnP-Monitor (Standard)",
            class_name="Monitor",
            class_guid="",
            manufacturer="(Standardmonitortypen)",
            status="Started",
            hardware_ids=[r"MONITOR\DEFAULT_MONITOR", r"MONITOR\*PNP09FF"],
        )
        self.assertEqual(extract_catalog_query_hwids(dev_swc), [])
        self.assertEqual(extract_catalog_query_hwids(dev_mon), [r"MONITOR\AUS27B1"])
        self.assertEqual(extract_catalog_query_hwids(dev_gen_mon), [])

    def test_inf_parser_detects_add_software_and_preflight_blocks_bloatware(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inf = Path(td) / "asus_dwc.inf"
            inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=SoftwareComponent\n'
                'ClassGuid={5c4c3332-344d-483c-8739-259e934c9cc8}\n'
                'Provider="ASUSTeK Computer Inc."\nDriverVer=01/01/2026, 1.0.0.1\n'
                '[Manufacturer]\n"ASUS"=Models,NTamd64\n'
                '[Models.NTamd64]\n"ASUS Companion"=Inst,SWC\\VID_0B05&PID_0001\n'
                '[Inst.NTamd64.Software]\n'
                'AddSoftware = DisplayWidgetCenter,,SoftwareSection\n',
                encoding="utf-8",
            )
            parsed = parse_inf_file(inf)
            self.assertTrue(parsed.has_add_software)

            rep = run_preflight_verification(inf, system_devices=[], strict_whql=False)
            self.assertFalse(rep.overall_safe_to_install)
            bloat_chk = next((c for c in rep.checks if c.id == "oem_bloatware"), None)
            self.assertIsNotNone(bloat_chk)
            self.assertEqual(bloat_chk.status, CheckStatus.FAIL)
            self.assertTrue(bloat_chk.blocking)

    def test_pure_monitor_icm_driver_allowed_but_monitor_with_add_software_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pure_dir = Path(td) / "pure_mon"
            pure_dir.mkdir()
            (pure_dir / "asus_pg27.icm").write_bytes(b"MOCK_ICM_PROFILE")
            pure_inf = pure_dir / "asus_pg27.inf"
            pure_inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Monitor\n'
                'ClassGuid={4d36e96e-e325-11ce-bfc1-08002be10318}\n'
                'Provider="ASUSTeK"\nDriverVer=01/01/2026, 1.0.0.5\n'
                '[Manufacturer]\n"ASUS"=Models,NTamd64\n'
                '[Models.NTamd64]\n"ASUS PG27AQDM"=Inst,MONITOR\\AUS27B1\n'
                '[SourceDisksFiles]\nasus_pg27.icm=1\n',
                encoding="utf-8",
            )
            rep_pure = run_preflight_verification(pure_inf, system_devices=[], strict_whql=False)
            self.assertIsNone(next((c for c in rep_pure.checks if c.id == "oem_bloatware"), None))

            # 2. Monitor-INF mit gültigem .icm + Bloatware (.exe / AddSoftware) -> Smart-Extract aktiviert!
            from treibwerk.core.monitor_color import EdidColorimetry, build_icc_v2_profile_bytes
            from treibwerk.models import PeHvciResult

            bloat_dir = Path(td) / "bloat_mon_icm"
            bloat_dir.mkdir()
            edid_sample = EdidColorimetry(
                manufacturer_id="AUS",
                product_code="AA02",
                model_name="XG27AQWMG",
                serial_number="123",
                gamma=2.2,
                red_xy=(0.680, 0.320),
                green_xy=(0.265, 0.690),
                blue_xy=(0.150, 0.060),
                white_xy=(0.3127, 0.3290),
                srgb_coverage_pct=100.0,
                dci_p3_coverage_pct=99.0,
            )
            (bloat_dir / "ASUS_Display_DisplayP3.icm").write_bytes(build_icc_v2_profile_bytes(edid_sample))
            (bloat_dir / "DisplayWidgetCenterInstallService.exe").write_bytes(b"MZ" + b"\x00" * 64)
            bloat_inf = bloat_dir / "asus_mon_setup.inf"
            bloat_inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Monitor\n'
                'ClassGuid={4d36e96e-e325-11ce-bfc1-08002be10318}\n'
                'Provider="ASUSTeK"\nDriverVer=01/01/2026, 1.0.0.5\n'
                '[Manufacturer]\n"ASUS"=Models,NTamd64\n'
                '[Models.NTamd64]\n"ASUS PG27AQDM"=Inst,MONITOR\\AUS27B1\n'
                '[SourceDisksFiles]\nASUS_Display_DisplayP3.icm=1\nDisplayWidgetCenterInstallService.exe=1\n'
                '[Inst.NTamd64.Software]\n'
                'AddSoftware = DisplayWidgetCenter,,SoftwareSection\n',
                encoding="utf-8",
            )
            fake_whql = WhqlSignatureInfo(
                file_path=str(bloat_dir / "asus.cat"),
                is_valid_signature=True,
                is_whql_certified=True,
                trust_level=WhqlTrustLevel.WHQL_VERIFIED,
                signer_cn="Microsoft Windows Hardware Compatibility Publisher",
                issuer_cn="Microsoft Windows Hardware Compatibility PCA 2010",
                eku_oids=["1.3.6.1.4.1.311.10.3.5"],
                verified_member_files=3,
            )
            with (
                patch("treibwerk.core.preflight_verifier.verify_driver_package_whql", return_value=fake_whql),
                patch("treibwerk.core.preflight_verifier.analyze_pe_binary") as mock_pe,
            ):
                mock_pe.return_value = PeHvciResult(
                    str(bloat_dir / "DisplayWidgetCenterInstallService.exe"),
                    "DisplayWidgetCenterInstallService.exe",
                    True,
                    True,
                    0x8664,
                )
                (bloat_dir / "asus.cat").write_bytes(b"CAT")
                rep_bloat = run_preflight_verification(bloat_inf, system_devices=[], strict_whql=True)
            bloat_chk = next((c for c in rep_bloat.checks if c.id == "oem_bloatware"), None)
            self.assertIsNotNone(bloat_chk)
            self.assertEqual(bloat_chk.status, CheckStatus.WARN)
            self.assertFalse(bloat_chk.blocking)
            self.assertTrue(rep_bloat.whql_passed)
            self.assertTrue(rep_bloat.overall_safe_to_install)
            self.assertTrue(rep_bloat.companion_bloatware_stripped)
            self.assertEqual([Path(p).name for p in rep_bloat.monitor_icm_only_files], ["ASUS_Display_DisplayP3.icm"])
            self.assertIn("DisplayWidgetCenterInstallService.exe", rep_bloat.stripped_bloatware_files)

            # 3. Monitor-INF mit Bloatware OHNE gültige .icm-Dateien -> bleibt strikt BLOCKIERT!
            no_icm_dir = Path(td) / "bloat_mon_no_icm"
            no_icm_dir.mkdir()
            no_icm_inf = no_icm_dir / "asus_no_icm.inf"
            no_icm_inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Monitor\n'
                'ClassGuid={4d36e96e-e325-11ce-bfc1-08002be10318}\n'
                'Provider="ASUSTeK"\nDriverVer=01/01/2026, 1.0.0.5\n'
                '[Manufacturer]\n"ASUS"=Models,NTamd64\n'
                '[Models.NTamd64]\n"ASUS PG27AQDM"=Inst,MONITOR\\AUS27B1\n'
                '[Inst.NTamd64.Software]\n'
                'AddSoftware = DisplayWidgetCenter,,SoftwareSection\n',
                encoding="utf-8",
            )
            rep_no_icm = run_preflight_verification(no_icm_inf, system_devices=[], strict_whql=False)
            no_icm_chk = next((c for c in rep_no_icm.checks if c.id == "oem_bloatware"), None)
            self.assertIsNotNone(no_icm_chk)
            self.assertEqual(no_icm_chk.status, CheckStatus.FAIL)
            self.assertTrue(no_icm_chk.blocking)
            self.assertFalse(rep_no_icm.overall_safe_to_install)
            self.assertFalse(rep_no_icm.companion_bloatware_stripped)

    def test_extended_runtimes_catalog_msi_and_batch_install(self) -> None:
        from PyQt6.QtWidgets import QApplication
        from treibwerk.core.game_components import (
            GameComponentInfo,
            _detect_java_major,
            _detect_klite_codecs,
            detect_game_components,
            install_game_component,
            install_missing_game_components,
        )
        from treibwerk.ui.views.cleaner_view import CleanerView
        from treibwerk.ui.views.tools_view import ToolsView
        from treibwerk.ui.views.updates_view import UpdatesView

        comps = detect_game_components()
        by_id = {c.component_id: c for c in comps}
        expected_ids = {
            "vc_redist_x64", "vc_redist_x86", "directx_runtime",
            "dotnet_desktop_8", "dotnet_desktop_10", "dotnet_desktop_9", "dotnet_desktop_6",
            "edge_webview2", "java_jre_21", "java_jre_8",
            "vc_redist_2013_x64", "vc_redist_2013_x86",
            "vc_redist_2012_x64", "vc_redist_2012_x86",
            "vc_redist_2010_x64", "vc_redist_2010_x86",
            "vc_redist_2008_x64", "vc_redist_2008_x86",
            "vc_redist_2005_x64", "vc_redist_2005_x86",
            "xna_framework_4", "openal_runtime", "physx_runtime", "klite_codec_pack", "vulkan_runtime",
        }
        self.assertTrue(expected_ids.issubset(by_id.keys()))
        self.assertTrue(by_id["vc_redist_x64"].essential)
        self.assertTrue(by_id["directx_runtime"].essential)
        self.assertFalse(by_id["vc_redist_2005_x86"].essential)
        self.assertFalse(by_id["xna_framework_4"].essential)
        self.assertTrue(by_id["xna_framework_4"].download_url.endswith(".msi"))
        self.assertEqual(by_id["openal_runtime"].winget_id, "CreativeTechnology.OpenAL")
        self.assertEqual(by_id["physx_runtime"].winget_id, "Nvidia.PhysX")
        self.assertEqual(by_id["java_jre_21"].winget_id, "EclipseAdoptium.Temurin.21.JRE")
        self.assertEqual(by_id["java_jre_8"].winget_id, "Oracle.JavaRuntimeEnvironment")
        self.assertFalse(by_id["java_jre_21"].essential)
        self.assertFalse(by_id["java_jre_8"].essential)
        self.assertEqual(by_id["klite_codec_pack"].winget_id, "CodecGuide.K-LiteCodecPack.Basic")
        self.assertFalse(by_id["klite_codec_pack"].essential)

        fake_entries = [
            ("Eclipse Temurin JRE with Hotspot 21.0.5+11 (x64)", "21.0.5.11"),
            ("Java 8 Update 431 (64-bit)", "8.0.4310.10"),
        ]
        self.assertEqual(_detect_java_major(fake_entries, 21), (True, "21.0.5.11"))
        self.assertEqual(_detect_java_major(fake_entries, 8), (True, "8.0.4310.10"))
        self.assertEqual(_detect_klite_codecs([("K-Lite Codec Pack 20.2.0 Standard", "20.2.0")]), (True, "Standard 20.2.0"))
        self.assertEqual(_detect_klite_codecs([("K-Lite Mega Codec Pack 20.2.0", "20.2.0")]), (True, "Mega 20.2.0"))
        with patch("treibwerk.core.game_components.winreg.OpenKey", side_effect=OSError):
            self.assertEqual(_detect_klite_codecs(fake_entries), (False, ""))

        # UI-Gating: UpdatesView zeigt nur essential=True, ToolsView alle + Sammel-Button
        _app = QApplication.instance() or QApplication([])
        uv = UpdatesView()
        cv = CleanerView()
        tv = ToolsView(cv)
        try:
            sample = [
                GameComponentInfo("vc_redist_x64", "VC++ 2015+", "Spiel", "desc", installed=False, winget_id="w1", essential=True),
                GameComponentInfo("vc_redist_2005_x86", "VC++ 2005", "Spiel", "desc", installed=False, winget_id="w2", essential=False),
                GameComponentInfo("vulkan_runtime", "Vulkan", "Grafik", "desc", installed=False, essential=False),
                GameComponentInfo("directx_runtime", "DirectX", "Spiel", "desc", installed=True, winget_id="w3", essential=True),
            ]
            uv.set_game_components(sample)
            self.assertEqual([c.component_id for c in uv._missing_game_components()], ["vc_redist_x64"])

            tv.set_components(sample)
            self.assertEqual(tv.tbl_components.rowCount(), 4)
            self.assertTrue(tv.btn_install_all_missing.isEnabled())
            self.assertIn("(2)", tv.btn_install_all_missing.text())

            tv.set_components([sample[3]])
            self.assertFalse(tv.btn_install_all_missing.isEnabled())
        finally:
            uv.close()
            tv.close()
            cv.close()

        # .msi-Fallback nutzt msiexec.exe /i nach Microsoft-Signaturprüfung
        class _FakeResp:
            def __init__(self, data: bytes, url: str) -> None:
                self._data = data
                self._pos = 0
                self._url = url
                self.headers = {"Content-Length": str(len(data))}

            def geturl(self) -> str:
                return self._url

            def read(self, n: int = -1) -> bytes:
                if self._pos >= len(self._data):
                    return b""
                chunk = self._data[self._pos:self._pos + n] if n > 0 else self._data[self._pos:]
                self._pos += len(chunk)
                return chunk

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FakeOpener:
            def open(self, req, timeout=180):
                return _FakeResp(b"MOCK_MSI_BYTES", req.full_url)

        xna_comp = by_id["xna_framework_4"]
        with tempfile.TemporaryDirectory() as td:
            with (
                patch("treibwerk.core.game_components.is_admin", return_value=True),
                patch("treibwerk.core.game_components.shutil.which", return_value=None),
                patch("treibwerk.core.game_components.get_staging_dir", return_value=Path(td)),
                patch("treibwerk.core.game_components.urllib.request.build_opener", return_value=_FakeOpener()),
                patch(
                    "treibwerk.core.game_components.verify_file_whql_signature",
                    return_value=WhqlSignatureInfo(
                        file_path="xna.msi",
                        is_valid_signature=True,
                        signer_cn="Microsoft Corporation",
                        signer_subject="Microsoft Corporation",
                        issuer_cn="Microsoft Code Signing PCA 2011",
                    ),
                ),
                patch("treibwerk.core.game_components.run_cmd", return_value=(0, "OK", "")) as mock_cmd,
            ):
                ok_msi, _msg_msi = install_game_component(xna_comp)
                self.assertTrue(ok_msi)
                cmd_args = mock_cmd.call_args[0][0]
                self.assertEqual(cmd_args[0], "msiexec.exe")
                self.assertEqual(cmd_args[1], "/i")
                self.assertTrue(cmd_args[2].endswith(".msi"))

        # Sammelinstallation installiert nur fehlende installierbare Runtimes
        batch_sample = [
            GameComponentInfo("c1", "Comp 1", "R", "D", installed=False, winget_id="id1"),
            GameComponentInfo("c2", "Comp 2", "R", "D", installed=True, winget_id="id2"),
            GameComponentInfo("c3", "Comp 3", "R", "D", installed=False),
            GameComponentInfo("c4", "Comp 4", "R", "D", installed=False, winget_id="id4"),
        ]
        with (
            patch("treibwerk.core.game_components.is_admin", return_value=True),
            patch(
                "treibwerk.core.game_components.install_game_component",
                side_effect=[(True, "OK"), (False, "Err")],
            ) as mock_inst,
        ):
            ok_cnt, fail_cnt, details = install_missing_game_components(batch_sample)
            self.assertEqual(ok_cnt, 1)
            self.assertEqual(fail_cnt, 1)
            self.assertEqual(mock_inst.call_count, 2)
            self.assertEqual(len(details), 2)

    def test_printer_hwid_extraction_inbox_upgrade_and_compressed_lookup(self) -> None:
        from treibwerk.core.preflight_verifier import _find_file_case_insensitive
        from treibwerk.core.update_engine import is_candidate_newer_for_device

        printer_dev = DeviceInfo(
            instance_id=r"SWD\PRINTENUM\WSD-3d73b4e5-4d51-4a18-9fff-2e3df0f15f08",
            description="Microsoft IPP Class Driver",
            class_name="Printer",
            class_guid="{4d36e979-e325-11ce-bfc1-08002be10318}",
            manufacturer="Microsoft",
            status="Started",
            is_inbox=True,
            driver_name="prnms012.inf",
            driver_version="10.0.26100.10068",
            driver_date="2006-06-21",
            hardware_ids=[
                "1284_CID_MS_IPP_PREF",
                r"WSDPRINT\BrotherMFC-J4420DWB1BF",
                "BrotherMFC-J4420DWB1BF",
            ],
        )
        qs = extract_catalog_query_hwids(printer_dev)
        self.assertEqual(
            qs,
            [r"USBPRINT\BrotherMFC-J4420DWB1BF", "BrotherMFC-J4420DWB1BF"],
        )

        # Drucker mit Microsoft-Platzhalterdatum 2006-06-21 akzeptiert offizielle Hersteller-Treiber ab 2012
        self.assertTrue(is_candidate_newer_for_device(printer_dev, "1.6.0.0", "2014-08-25"))
        # Älterer Windows-10-Inbox-Treiber bleibt blockiert
        self.assertFalse(is_candidate_newer_for_device(printer_dev, "10.0.19041.1", "2020-01-01"))
        # Nicht-Drucker fordern weiterhin >= 2019-01-01
        non_printer = DeviceInfo(
            instance_id=r"PCI\VEN_8086&DEV_1234\1",
            description="Generic PCI Device",
            class_name="System",
            class_guid="",
            manufacturer="Microsoft",
            status="Started",
            is_inbox=True,
            driver_version="10.0.26100.1",
            driver_date="2006-06-21",
            hardware_ids=[r"PCI\VEN_8086&DEV_1234"],
        )
        self.assertFalse(is_candidate_newer_for_device(non_printer, "1.6.0.0", "2014-08-25"))

        # _find_file_case_insensitive findet amd64\BRPRI14A.DL_ vor x86\BRPRI14A.DL_
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "i386").mkdir()
            (root / "amd64").mkdir()
            (root / "i386" / "BRPRI14A.DL_").write_bytes(b"X86")
            (root / "amd64" / "BRPRI14A.DL_").write_bytes(b"AMD64")
            hit = _find_file_case_insensitive(root, "BRPRI14A.DLL", host_arch="AMD64")
            self.assertIsNotNone(hit)
            self.assertEqual(hit.parent.name.lower(), "amd64")

    def test_printer_spooler_binding_and_active_queue_version_check(self) -> None:
        import base64
        import json
        from treibwerk.core.safe_installer import bind_installed_printer_driver
        from treibwerk.core.update_engine import search_all_devices_catalog_updates
        from treibwerk.models import DriverPackage, ParsedInfInfo, PreFlightReport, UpdateCandidate

        printer_dev = DeviceInfo(
            instance_id=r"SWD\PRINTENUM\WSD-3d73b4e5-4d51-4a18-9fff-2e3df0f15f08",
            description="Microsoft IPP Class Driver",
            class_name="Printer",
            class_guid="{4d36e979-e325-11ce-bfc1-08002be10318}",
            manufacturer="Microsoft",
            status="Started",
            is_inbox=True,
            driver_name="prnms012.inf",
            driver_version="10.0.26100.10068",
            driver_date="2006-06-21",
            hardware_ids=[r"WSDPRINT\BrotherMFC-J4420DWB1BF", "BrotherMFC-J4420DWB1BF"],
        )
        rep = PreFlightReport(
            source_path="BRPRI14A.INF",
            extracted_dir=".",
            inf_path="BRPRI14A.INF",
            parsed_inf=ParsedInfInfo(
                inf_path="BRPRI14A.INF",
                file_name="BRPRI14A.INF",
                inf_class="Printer",
                models=[
                    ("Brother DCP-J4120DW Printer", r"USBPRINT\BROTHERDCP-J4120DW0CB4"),
                    ("Brother MFC-J4420DW Printer", r"USBPRINT\BROTHERMFC-J4420DWB1BF"),
                ],
            ),
            matched_devices=[printer_dev],
        )

        captured_scripts: list[str] = []

        def _fake_ps(script: str, timeout: int = 60):
            captured_scripts.append(script)
            return 0, {"ok": True, "driver": "Brother MFC-J4420DW Printer", "updated": ["Brother MFC-J4420DW Printer"]}, ""

        with patch("treibwerk.core.safe_installer.run_powershell_json", side_effect=_fake_ps):
            ok, msg = bind_installed_printer_driver(rep)
        self.assertTrue(ok)
        self.assertIn("Brother MFC-J4420DW Printer", msg)
        b64_m = __import__("re").search(r"FromBase64String\('([^']+)'\)", captured_scripts[0])
        self.assertIsNotNone(b64_m)
        cfg = json.loads(base64.b64decode(b64_m.group(1)).decode("utf-8"))
        self.assertEqual(cfg["driver_name"], "Brother MFC-J4420DW Printer")
        self.assertEqual(cfg["port_name"], "WSD-3d73b4e5-4d51-4a18-9fff-2e3df0f15f08")

        # Scan-Check: IPP aktiv -> 1.6.0.0 wird angeboten; Brother 1.6.0.0 aktiv -> 1.6.0.0 unterdrückt, 1.7.0.0 angeboten
        inv = SystemInventory(
            connected_devices=[printer_dev],
            oem_packages=[
                DriverPackage(
                    published_name="oem42.inf",
                    original_name="brpri14a.inf",
                    provider_name="Brother",
                    class_name="Printer",
                    class_guid="{4d36e979-e325-11ce-bfc1-08002be10318}",
                    driver_version="1.6.0.0",
                    driver_date="2014-08-25",
                )
            ],
        )
        cat_160 = UpdateCandidate(
            update_id="cat-160",
            title="Brother - Printer - 1.6.0.0",
            source="Microsoft WHQL-Katalog",
            new_version="1.6.0.0",
            new_date="2014-08-24",
            size_bytes=37_000_000,
        )
        cat_170 = UpdateCandidate(
            update_id="cat-170",
            title="Brother - Printer - 1.7.0.0",
            source="Microsoft WHQL-Katalog",
            new_version="1.7.0.0",
            new_date="2020-01-01",
            size_bytes=38_000_000,
        )
        ipp_queue = {
            "WSD-3D73B4E5-4D51-4A18-9FFF-2E3DF0F15F08": {
                "queue_name": "Brother MFC-J4420DW Printer",
                "driver_name": "Microsoft IPP Class Driver",
                "inf_name": "prnms012.inf",
                "driver_version": "10.0.26100.10068",
            }
        }
        brother_queue = {
            "WSD-3D73B4E5-4D51-4A18-9FFF-2E3DF0F15F08": {
                "queue_name": "Brother MFC-J4420DW Printer",
                "driver_name": "Brother MFC-J4420DW Printer",
                "inf_name": "brpri14a.inf",
                "driver_version": "1.6.0.0",
            }
        }
        with (
            patch("treibwerk.core.update_engine.search_microsoft_catalog_by_hwid", return_value=([cat_160], "ok")),
            patch("treibwerk.core.update_engine.query_active_printer_queues", return_value=ipp_queue),
        ):
            res_ipp, _ = search_all_devices_catalog_updates(inv)
            self.assertEqual(len(res_ipp), 1)
            self.assertIn("ersetzt Microsoft IPP Class Driver", res_ipp[0].device_name)

        with (
            patch("treibwerk.core.update_engine.search_microsoft_catalog_by_hwid", return_value=([cat_160], "ok")),
            patch("treibwerk.core.update_engine.query_active_printer_queues", return_value=brother_queue),
        ):
            res_same, _ = search_all_devices_catalog_updates(inv)
            self.assertEqual(res_same, [])

        with (
            patch("treibwerk.core.update_engine.search_microsoft_catalog_by_hwid", return_value=([cat_170], "ok")),
            patch("treibwerk.core.update_engine.query_active_printer_queues", return_value=brother_queue),
        ):
            res_newer, _ = search_all_devices_catalog_updates(inv)
            self.assertEqual(len(res_newer), 1)
            self.assertEqual(res_newer[0].new_version, "1.7.0.0")

    def test_selective_driver_export_import_sha256_and_dialogs(self) -> None:
        from PyQt6.QtCore import Qt
        from PyQt6.QtWidgets import QApplication
        from treibwerk.core.backup_vault import (
            export_selected_drivers,
            import_driver_packages,
            scan_importable_driver_folder,
        )
        from treibwerk.models import DriverPackage
        from treibwerk.ui.dialogs import ExportDriversDialog, ImportDriversDialog

        pkg1 = DriverPackage(
            published_name="oem10.inf",
            original_name="netwtw6e.inf",
            provider_name="Intel",
            class_name="Net",
            class_guid="{4d36e972-e325-11ce-bfc1-08002be10318}",
            driver_version="24.40.0.4",
            driver_date="2026-04-13",
        )
        pkg2 = DriverPackage(
            published_name="oem22.inf",
            original_name="brpri14a.inf",
            provider_name="Brother",
            class_name="Printer",
            class_guid="{4d36e979-e325-11ce-bfc1-08002be10318}",
            driver_version="1.6.0.0",
            driver_date="2014-08-25",
        )

        def _fake_export(pub_inf: str, sub_dir: Path):
            orig = "netwtw6e.inf" if pub_inf == "oem10.inf" else "brpri14a.inf"
            (sub_dir / orig).write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Net\n'
                'ClassGuid={4d36e972-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Vendor"\nDriverVer=01/01/2026, 1.0.0.0\n',
                encoding="utf-8",
            )
            (sub_dir / "payload.sys").write_bytes(b"PAYLOAD_" + pub_inf.encode("ascii"))
            return 0, "OK", ""

        with tempfile.TemporaryDirectory() as td:
            exp_dir = Path(td) / "export_out"
            cnt, dest, _msgs = export_selected_drivers(
                [pkg1, pkg2],
                exp_dir,
                device_names_by_inf={"oem10.inf": "Intel Wi-Fi 6E AX210", "oem22.inf": "Brother MFC-J4420DW"},
                exporter_fn=_fake_export,
            )
            self.assertEqual(cnt, 2)
            self.assertTrue((dest / "treibwerk_export.json").is_file())
            self.assertTrue((dest / "Install_Exported_Drivers.bat").is_file())

            cands = scan_importable_driver_folder(dest)
            self.assertEqual(len(cands), 2)
            self.assertTrue(all(c.from_manifest and c.sha256_ok is True for c in cands))

            # Manipulation einer Datei -> sha256_ok wird False und Import blockiert!
            tampered_sys = Path(cands[0].folder_path) / "payload.sys"
            tampered_sys.write_bytes(b"TAMPERED_DATA")
            cands_after = scan_importable_driver_folder(dest)
            tampered_cand = next(c for c in cands_after if c.folder_path == cands[0].folder_path)
            self.assertFalse(tampered_cand.sha256_ok)

            with patch("treibwerk.core.backup_vault.is_admin", return_value=True):
                inst_cnt, blk_cnt, fail_cnt, details = import_driver_packages(
                    [tampered_cand],
                    [],
                    create_restore_point=False,
                )
            self.assertEqual(inst_cnt, 0)
            self.assertEqual(blk_cnt, 1)
            self.assertEqual(fail_cnt, 0)
            self.assertIn("SHA-256", details[0])

            # Normaler Ordner ohne treibwerk_export.json -> sha256_ok is None
            plain_dir = Path(td) / "plain_inf"
            plain_dir.mkdir()
            (plain_dir / "custom.inf").write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Printer\n'
                'ClassGuid={4d36e979-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Brother"\nDriverVer=08/25/2014, 1.6.0.0\n',
                encoding="utf-8",
            )
            plain_cands = scan_importable_driver_folder(plain_dir)
            self.assertEqual(len(plain_cands), 1)
            self.assertIsNone(plain_cands[0].sha256_ok)
            self.assertFalse(plain_cands[0].from_manifest)

            # Dialog-Checks: ExportDriversDialog & ImportDriversDialog
            _app = QApplication.instance() or QApplication([])
            dlg_exp = ExportDriversDialog([pkg1, pkg2])
            dlg_imp = ImportDriversDialog(dest, cands_after)
            try:
                dlg_exp.show()
                dlg_imp.show()
                _app.processEvents()
                self.assertEqual(dlg_exp.tbl_packages.rowCount(), 2)
                dlg_exp._set_visible_checked(True)
                self.assertTrue(dlg_exp.btn_export.isEnabled())
                self.assertIn("(2)", dlg_exp.btn_export.text())

                self.assertEqual(dlg_imp.tbl_candidates.rowCount(), 2)
                # Manipulierter Eintrag darf nicht abhakbar sein
                for r in range(dlg_imp.tbl_candidates.rowCount()):
                    if dlg_imp.tbl_candidates.item(r, 5).text() == "SHA-256 FEHLER":
                        self.assertFalse(bool(dlg_imp.tbl_candidates.item(r, 0).flags() & Qt.ItemFlag.ItemIsUserCheckable))
            finally:
                dlg_exp.close()
                dlg_imp.close()

    def test_backup_view_export_import_tab_and_no_uptodate_button(self) -> None:
        from treibwerk.models import DriverPackage
        from treibwerk.ui.views.backup_view import BackupView
        from treibwerk.ui.views.updates_view import UpdatesView

        uv = UpdatesView()
        bv = BackupView()
        try:
            self.assertFalse(hasattr(uv, "btn_toggle_uptodate"))
            self.assertFalse(hasattr(uv, "tile_cleaner"))
            self.assertEqual(bv.tabs.count(), 4)
            self.assertEqual(bv.tabs.tabText(0), "Treiber-Rollback")
            self.assertEqual(bv.tabs.tabText(3), "Treiber Export && Import")

            inv = SystemInventory(
                connected_devices=[
                    DeviceInfo(
                        instance_id=r"PCI\VEN_8086&DEV_2725\1",
                        description="Intel Wi-Fi 6E AX210",
                        class_name="Net",
                        class_guid="",
                        manufacturer="Intel",
                        status="Started",
                        driver_name="oem12.inf",
                        driver_version="24.40.0.4",
                    )
                ],
                oem_packages=[
                    DriverPackage("oem11.inf", "netwtw6e.inf", "Intel", "Net", "", "23.100.0.4", "2025-01-01"),
                    DriverPackage("oem12.inf", "netwtw6e.inf", "Intel", "Net", "", "24.40.0.4", "2026-04-13"),
                    DriverPackage("oem20.inf", "brpri14a.inf", "Brother", "Printer", "", "1.6.0.0", "2014-08-25"),
                    DriverPackage("oem21.inf", "asus_mon.inf", "ASUS", "Monitor", "", "1.0.0.5", "2025-02-01"),
                    DriverPackage("oem30.inf", "asus_swc.inf", "ASUSTeK", "SoftwareComponent", "", "1.0.0.1", "2026-01-01"),
                ],
            )
            bv.set_exportable_drivers(inv)
            # Standardmäßig "Nur wichtige Treiber": 3 Zeilen (Net dedupliziert auf oem12.inf, Printer, Monitor; SoftwareComponent ausgeblendet)
            self.assertEqual(bv.tbl_export_drivers.rowCount(), 3)
            oem_col = {bv.tbl_export_drivers.item(r, 3).text() for r in range(3)}
            self.assertEqual(oem_col, {"oem12.inf", "oem20.inf", "oem21.inf"})

            # Modus "Alle OEM-Treiber": alle 5 Pakete
            bv.cmb_exp_filter.setCurrentIndex(1)
            self.assertEqual(bv.tbl_export_drivers.rowCount(), 5)

            bv._set_export_visible_checked(True)
            self.assertTrue(bv.btn_exp_selected.isEnabled())
            self.assertIn("(5)", bv.btn_exp_selected.text())
        finally:
            uv.close()
            bv.close()


if __name__ == "__main__":
    unittest.main()
