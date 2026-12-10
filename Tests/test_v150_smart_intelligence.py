"""Automatisierte Tests für Treibwerk v1.5.0 (Smart-Intelligence: Monitor Smart-Extract, Batch-Reihenfolge & Post-Chipsatz-Skip)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Quellcode"))

from PyQt6.QtWidgets import QApplication

from treibwerk.core.monitor_color import (
    EdidColorimetry,
    MonitorColorInfo,
    _pick_default_monitor_icm,
    build_icc_v2_profile_bytes,
    extract_monitor_pnp_ids,
)
from treibwerk.core.safe_installer import (
    install_downloaded_batch,
    install_verified_inf_package,
    sort_batch_install_items,
)
from treibwerk.models import (
    DeviceInfo,
    ParsedInfInfo,
    PreFlightReport,
    QueuedDriverDownload,
    UpdateCandidate,
    WhqlSignatureInfo,
    WhqlTrustLevel,
)
from treibwerk.ui.main_window import is_monitor_candidate_satisfied_by_applied_icm
from treibwerk.ui.views.updates_view import DriverCardWidget
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.inf_parser import parse_inf_file


def _make_edid(dci_p3_pct: float) -> EdidColorimetry:
    return EdidColorimetry(
        manufacturer_id="AUS",
        product_code="AA02",
        model_name="OLED Monitor",
        serial_number="SN1",
        gamma=2.2,
        red_xy=(0.680, 0.320),
        green_xy=(0.265, 0.690),
        blue_xy=(0.150, 0.060),
        white_xy=(0.3127, 0.3290),
        srgb_coverage_pct=100.0,
        dci_p3_coverage_pct=dci_p3_pct,
    )


class TestV150SmartIntelligence(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_inf_parser_icm_order_and_vendor_agnostic_pnp_ids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inf_p = Path(td) / "XG27AQWMG.inf"
            inf_p.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=Monitor\n'
                'ClassGuid={4D36E96E-E325-11CE-BFC1-08002BE10318}\n'
                'Provider="ASUSTeK Computer Inc."\nDriverVer=09/18/2025,1.0.0.0\n'
                '[SourceDisksFiles]\nASUS_Display_sRGB.icm=1\nASUS_Display_DisplayP3.icm=1\nExtra_Fallback.icm=1\n'
                '[Manufacturer]\n"ASUS"=ASUS,NTAMD64\n'
                '[ASUS.NTAMD64]\n"ROG STRIX XG27AQWMG"=Inst,Monitor\\AUSAA02\n'
                '[Inst.AddReg]\n'
                'HKR,,ICMProfile,0x10000,"ASUS_Display_DisplayP3.icm","ASUS_Display_sRGB.icm"\n',
                encoding="utf-8",
            )
            parsed = parse_inf_file(inf_p)
            self.assertEqual(
                parsed.icm_profiles,
                ["ASUS_Display_DisplayP3.icm", "ASUS_Display_sRGB.icm", "Extra_Fallback.icm"],
            )

        pnps = extract_monitor_pnp_ids(
            [
                r"DISPLAY\AUSAA02\5&1234",
                r"MONITOR\GSM7798",
                r"MONITOR\GBT2701",
                r"MONITOR\SAM70AB",
                r"MONITOR\MSI3DB8",
                r"MONITOR\DELA123",
                r"MONITOR\DEFAULT_MONITOR",
                r"MONITOR\*PNP09FF",
                r"MONITOR\PNP09FF",
            ]
        )
        self.assertEqual(pnps, {"AUSAA02", "GSM7798", "GBT2701", "SAM70AB", "MSI3DB8", "DELA123"})

    def test_pick_default_monitor_icm_skips_hdr_and_matches_edid_gamut(self) -> None:
        p_hdr = Path("Vendor_HDR1000.icm")
        p_srgb = Path("Vendor_sRGB.icm")
        p_p3 = Path("Vendor_DisplayP3.icm")

        mon_wide = MonitorColorInfo(
            display_name=r"\\.\DISPLAY1",
            monitor_device_name=r"\\.\DISPLAY1\Monitor0",
            device_id=r"MONITOR\AUSAA02\1",
            pnp_id="AUSAA02",
            friendly_name="Wide OLED",
            resolution="2560 x 1440",
            is_primary=True,
            active_profile_name="",
            active_profile_path="",
            profile_source="",
            use_per_user=False,
            edid=_make_edid(98.5),
        )
        self.assertEqual(_pick_default_monitor_icm([p_hdr, p_srgb, p_p3], monitor=mon_wide), p_p3)

        mon_srgb = MonitorColorInfo(
            display_name=r"\\.\DISPLAY1",
            monitor_device_name=r"\\.\DISPLAY1\Monitor0",
            device_id=r"MONITOR\DELA123\1",
            pnp_id="DELA123",
            friendly_name="Office LCD",
            resolution="1920 x 1080",
            is_primary=True,
            active_profile_name="",
            active_profile_path="",
            profile_source="",
            use_per_user=False,
            edid=_make_edid(74.0),
        )
        self.assertEqual(_pick_default_monitor_icm([p_hdr, p_p3, p_srgb], monitor=mon_srgb), p_srgb)

        # Tie-break via INF ICMProfile-Reihenfolge ohne EDID
        self.assertEqual(
            _pick_default_monitor_icm(
                [p_hdr, p_srgb, p_p3],
                monitor=None,
                preferred_order=["Vendor_DisplayP3.icm", "Vendor_sRGB.icm"],
            ),
            p_p3,
        )

    def test_smart_extract_install_tctou_never_calls_pnputil_and_prevents_endless_rescan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "mon_pkg"
            pkg.mkdir()
            inf_p = pkg / "XG27AQWMG.inf"
            cat_p = pkg / "asus.cat"
            icm_p3 = pkg / "ASUS_Display_DisplayP3.icm"
            icm_srgb = pkg / "ASUS_Display_sRGB.icm"
            inf_p.write_text('[Version]\nSignature="$WINDOWS NT$"\nClass=Monitor\n', encoding="utf-8")
            cat_p.write_bytes(b"CAT")
            icc_bytes = build_icc_v2_profile_bytes(_make_edid(98.0))
            icm_p3.write_bytes(icc_bytes)
            icm_srgb.write_bytes(icc_bytes)

            db = AuditDatabase(root / "audit.db")
            mon_dev = DeviceInfo(
                instance_id=r"DISPLAY\AUSAA02\5&1234",
                description="Generic Monitor (XG27AQWMG)",
                class_name="Monitor",
                class_guid="{4d36e96e-e325-11ce-bfc1-08002be10318}",
                manufacturer="ASUSTeK",
                status="Started",
                hardware_ids=[r"MONITOR\AUSAA02"],
            )
            rep = PreFlightReport(
                source_path=str(inf_p),
                extracted_dir=str(pkg),
                inf_path=str(inf_p),
                parsed_inf=ParsedInfInfo(
                    inf_path=str(inf_p),
                    file_name=inf_p.name,
                    inf_class="Monitor",
                    driver_version="1.0.0.0",
                    driver_date="2025-09-18",
                    hardware_ids=[r"MONITOR\AUSAA02"],
                    icm_profiles=["ASUS_Display_DisplayP3.icm", "ASUS_Display_sRGB.icm"],
                ),
                whql_info=WhqlSignatureInfo(
                    file_path=str(cat_p),
                    is_valid_signature=True,
                    is_whql_certified=True,
                    trust_level=WhqlTrustLevel.WHQL_VERIFIED,
                    catalog_path=str(cat_p),
                ),
                matched_devices=[mon_dev],
                overall_safe_to_install=True,
                whql_passed=True,
                monitor_icm_only_files=[str(icm_p3), str(icm_srgb)],
                stripped_bloatware_files=["DisplayWidgetCenterInstallService.exe"],
                companion_bloatware_stripped=True,
            )

            # 1. Manipulierte / fehlgeschlagene TOCTOU-Prüfung muss fail-closed blockieren!
            bad_sig = WhqlSignatureInfo(
                file_path=str(cat_p),
                is_valid_signature=False,
                is_whql_certified=False,
                status_message="Hash mismatch",
            )
            with (
                patch("treibwerk.core.safe_installer.is_admin", return_value=True),
                patch("treibwerk.core.safe_installer.verify_driver_package_whql", return_value=bad_sig),
            ):
                res_bad = install_verified_inf_package(rep, audit_db=db)
                self.assertFalse(res_bad.success)
                self.assertIn("BLOCKIERT", res_bad.summary)

            # 2. Gültige TOCTOU-Prüfung -> installiert NUR .icm, ruft NIE run_cmd (pnputil) auf, speichert in DB
            good_sig = WhqlSignatureInfo(
                file_path=str(cat_p),
                is_valid_signature=True,
                is_whql_certified=True,
                trust_level=WhqlTrustLevel.WHQL_VERIFIED,
                catalog_path=str(cat_p),
            )
            fake_meta = {
                "monitors": ["ROG STRIX XG27AQWMG"],
                "pnp_ids": ["AUSAA02"],
                "installed_profiles": ["ASUS_Display_DisplayP3.icm", "ASUS_Display_sRGB.icm"],
                "default_profile": "ASUS_Display_DisplayP3.icm",
            }
            with (
                patch("treibwerk.core.safe_installer.is_admin", return_value=True),
                patch("treibwerk.core.safe_installer.verify_driver_package_whql", return_value=good_sig),
                patch("treibwerk.core.safe_installer.run_cmd", side_effect=AssertionError("pnputil darf nicht aufgerufen werden!")),
                patch("treibwerk.core.safe_installer.install_official_monitor_icm_profiles", return_value=(True, "OK ICM", fake_meta)),
            ):
                res_ok = install_verified_inf_package(rep, audit_db=db)
            self.assertTrue(res_ok.success)
            self.assertFalse(res_ok.needs_reboot)
            self.assertIn("DisplayWidgetCenterInstallService.exe", res_ok.details)

            # 3. Anti-Endlos-Scan: solange .icm im Color-Ordner liegt & Version <= 1.0.0.0 -> satisfied=True
            applied = db.get_applied_monitor_icm_packages()
            self.assertIn("AUSAA02", applied)
            win_color = root / "win_color"
            win_color.mkdir()
            cand_same = UpdateCandidate(
                update_id="mon-1",
                title="ASUSTeK Monitor",
                source="Microsoft WHQL-Katalog",
                device_instance_id=r"DISPLAY\AUSAA02\5&1234",
                matched_hwid=r"MONITOR\AUSAA02",
                driver_class="Monitor",
                new_version="1.0.0.0",
                new_date="2025-09-18",
            )
            # Profil fehlt im Color-Ordner -> False (wieder anbieten)
            self.assertFalse(is_monitor_candidate_satisfied_by_applied_icm(cand_same, applied, color_dir=win_color))
            # Profil vorhanden -> True (nicht endlos anbieten)
            (win_color / "ASUS_Display_DisplayP3.icm").write_bytes(icc_bytes)
            self.assertTrue(is_monitor_candidate_satisfied_by_applied_icm(cand_same, applied, color_dir=win_color))
            # Neuere Version -> False (wieder anbieten)
            cand_newer = UpdateCandidate(
                update_id="mon-2",
                title="ASUSTeK Monitor",
                source="Microsoft WHQL-Katalog",
                device_instance_id=r"DISPLAY\AUSAA02\5&1234",
                matched_hwid=r"MONITOR\AUSAA02",
                driver_class="Monitor",
                new_version="1.1.0.0",
                new_date="2026-01-01",
            )
            self.assertFalse(is_monitor_candidate_satisfied_by_applied_icm(cand_newer, applied, color_dir=win_color))

    def test_batch_sort_order_post_chipset_code28_skip_and_smart_badge(self) -> None:
        q_mon = QueuedDriverDownload(
            candidate=UpdateCandidate("m1", "Monitor", "Microsoft WHQL-Katalog", driver_class="Monitor"),
            ready_to_install=True,
            preflight_report=PreFlightReport(
                source_path="m.inf",
                extracted_dir=".",
                inf_path="m.inf",
                monitor_icm_only_files=[r"C:\tmp\ASUS_Display_DisplayP3.icm"],
                stripped_bloatware_files=["DisplayWidgetCenterInstallService.exe"],
                companion_bloatware_stripped=True,
            ),
        )
        q_gpu = QueuedDriverDownload(
            candidate=UpdateCandidate("g1", "GeForce", "NVIDIA Direkt (WHQL)", driver_class="Display"),
            is_vendor_exe=True,
            ready_to_install=True,
        )
        q_net = QueuedDriverDownload(
            candidate=UpdateCandidate("n1", "Wi-Fi", "Microsoft WHQL-Katalog", driver_class="Net"),
            ready_to_install=True,
        )
        q_pci = QueuedDriverDownload(
            candidate=UpdateCandidate(
                "p1",
                "AMD Interface",
                "Microsoft WHQL-Katalog",
                device_instance_id=r"PCI\VEN_1022&DEV_14DE\4&1",
                driver_class="Unknown",
                new_version="2.0.0.29",
            ),
            ready_to_install=True,
            preflight_report=PreFlightReport(source_path="a.inf", extracted_dir=".", inf_path="a.inf"),
        )
        q_chip = QueuedDriverDownload(
            candidate=UpdateCandidate(
                "c1",
                "AMD Chipset Software 8.11.26.148",
                "AMD Direkt (WHQL)",
                driver_class="System",
            ),
            is_vendor_exe=True,
            local_file_path="amd_chipset.exe",
            ready_to_install=True,
        )

        ordered = sort_batch_install_items([q_mon, q_gpu, q_net, q_pci, q_chip])
        self.assertEqual([q.candidate.update_id for q in ordered], ["c1", "p1", "n1", "g1", "m1"])

        # UI Smart-Extract Badge & Tooltip
        card = DriverCardWidget(q_mon.candidate, checked=True, queued_item=q_mon)
        try:
            self.assertEqual(card.lbl_q.text(), "Bereit (Nur Farbprofile)")
            self.assertIn("ASUS_Display_DisplayP3.icm", card.lbl_q.toolTip())
            self.assertIn("DisplayWidgetCenterInstallService.exe", card.lbl_q.toolTip())
        finally:
            card.close()

        # Post-Chipsatz-Check: nach erfolgreichem Chipsatz-Setup wird bereits versorgtes Code-28-PCI-Gerät übersprungen
        dev_c28 = DeviceInfo(
            instance_id=r"PCI\VEN_1022&DEV_14DE\4&1",
            description="PCI-Gerät",
            class_name="Unknown",
            class_guid="",
            manufacturer="",
            status="Error",
            problem_code=28,
        )
        from treibwerk.core.safe_installer import InstallSessionResult

        with (
            patch("treibwerk.core.safe_installer.is_admin", return_value=True),
            patch(
                "treibwerk.core.safe_installer.install_verified_vendor_exe",
                return_value=InstallSessionResult(success=True, summary="AMD Chipsatz installiert"),
            ),
            patch(
                "treibwerk.core.safe_installer.query_device_active_driver",
                return_value={
                    "driver_name": "oem12.inf",
                    "original_name": "amdinterface.inf",
                    "driver_version": "2.0.0.30",
                    "problem_code": 0,
                },
            ),
            patch(
                "treibwerk.core.safe_installer.install_verified_inf_package",
                side_effect=AssertionError("Bereits durch Chipsatz versorgtes Gerät darf nicht nochmal installiert werden!"),
            ),
        ):
            batch_res = install_downloaded_batch(
                [q_pci, q_chip],
                [dev_c28],
                create_restore_point=False,
                backup_existing=False,
            )
        self.assertTrue(batch_res.success)
        self.assertEqual(set(batch_res.installed_update_ids), {"c1", "p1"})
        self.assertIn("Bereits durch Chipsatz-Update aktualisiert", batch_res.details)


if __name__ == "__main__":
    unittest.main()
