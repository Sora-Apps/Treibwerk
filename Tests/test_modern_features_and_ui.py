"""Tests für moderne Treibwerk-Funktionen: Alle-Geräte-HWID-Deep-Scan, Ignorier-Liste, Spielkomponenten & Fluent-UI."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication, QLabel

from treibwerk.config import APP_NAME
from treibwerk.core import safe_installer, update_engine
from treibwerk.core.game_components import GameComponentInfo, detect_game_components
from treibwerk.core.scanner import SystemInventory
from treibwerk.models import (
    BackupEntry,
    CleanupAssessment,
    CleanupSafetyState,
    DeviceInfo,
    DriverPackage,
    PreFlightReport,
    QueuedDriverDownload,
    TransferProgress,
    UpdateCandidate,
)
from treibwerk.ui.main_window import MainWindow
from treibwerk.ui.settings_dialog import DEFAULT_SETTINGS, SettingsDialog, load_app_settings, save_app_settings
from treibwerk.ui.theme import (
    DARK_STYLESHEET,
    LIGHT_STYLESHEET,
    ElidedLabel,
    ToggleSwitch,
    _hex_to_colorref,
    save_app_icon_ico,
)
from treibwerk.utils.audit_db import AuditDatabase


class TestModernFeaturesAndUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyleSheet(DARK_STYLESHEET)

    def test_extract_catalog_query_hwids_normalizes_and_skips_virtual(self) -> None:
        dev_pci = DeviceInfo(
            instance_id=r"PCI\VEN_14C3&DEV_0616&SUBSYS_E0CD105B\4&1234",
            description="MediaTek Wi-Fi 6E",
            class_name="Net",
            class_guid="",
            manufacturer="MediaTek",
            status="Started",
            hardware_ids=[
                r"PCI\VEN_14C3&DEV_0616&SUBSYS_E0CD105B&REV_00",
                r"PCI\VEN_14C3&DEV_0616&CC_028000",
            ],
        )
        qs = update_engine.extract_catalog_query_hwids(dev_pci)
        self.assertEqual(qs[0], r"PCI\VEN_14C3&DEV_0616&SUBSYS_E0CD105B")
        self.assertEqual(qs[1], r"PCI\VEN_14C3&DEV_0616")

        dev_virt = DeviceInfo(
            instance_id=r"SWD\PRINTENUM\001",
            description="Virtual Print",
            class_name="Printer",
            class_guid="",
            manufacturer="Microsoft",
            status="Started",
            hardware_ids=[r"SWD\PRINTENUM\001"],
        )
        self.assertEqual(update_engine.extract_catalog_query_hwids(dev_virt), [])

    def test_is_candidate_newer_for_device_oem_and_inbox(self) -> None:
        oem_dev = DeviceInfo(
            instance_id=r"PCI\VEN_14C3&DEV_0616\1",
            description="MediaTek Wi-Fi",
            class_name="Net",
            class_guid="",
            manufacturer="MediaTek",
            status="Started",
            is_inbox=False,
            driver_version="3.3.0.918",
            driver_date="2023-12-15",
        )
        self.assertTrue(update_engine.is_candidate_newer_for_device(oem_dev, "3.6.0.1434", "2026-06-30"))
        self.assertFalse(update_engine.is_candidate_newer_for_device(oem_dev, "3.3.0.918", "2023-12-15"))

        inbox_placeholder = DeviceInfo(
            instance_id=r"BTH\VID_0489\1",
            description="Bluetooth",
            class_name="Bluetooth",
            class_guid="",
            manufacturer="Microsoft",
            status="Started",
            is_inbox=True,
            driver_version="10.0.26100.9818",
            driver_date="2006-06-21",
        )
        self.assertTrue(update_engine.is_candidate_newer_for_device(inbox_placeholder, "1.1147.0.629", "2026-08-19"))

        recent_inbox = DeviceInfo(
            instance_id=r"USB\VID_0B05&PID_1A52\1",
            description="Realtek USB2.0 Audio",
            class_name="MEDIA",
            class_guid="",
            manufacturer="Microsoft",
            status="Started",
            is_inbox=True,
            driver_version="10.0.26100.10068",
            driver_date="2026-11-11",
        )
        self.assertFalse(update_engine.is_candidate_newer_for_device(recent_inbox, "6.3.9600.2376", "2024-01-17"))

    def test_parallel_all_devices_catalog_scan_picks_best_per_device(self) -> None:
        inv = SystemInventory()
        inv.connected_devices = [
            DeviceInfo(
                instance_id=r"PCI\VEN_14C3&DEV_0616\1",
                description="MediaTek Wi-Fi 6E",
                class_name="Net",
                class_guid="",
                manufacturer="MediaTek",
                status="Started",
                driver_version="3.3.0.918",
                driver_date="2023-12-15",
                hardware_ids=[r"PCI\VEN_14C3&DEV_0616&SUBSYS_E0CD105B&REV_00"],
            ),
            DeviceInfo(
                instance_id=r"PCI\VEN_10DE&DEV_2704\1",
                description="NVIDIA GeForce RTX 4080",
                class_name="Display",
                class_guid="",
                manufacturer="NVIDIA",
                status="Started",
                driver_version="32.0.16.2140",
                driver_date="2026-11-21",
                hardware_ids=[r"PCI\VEN_10DE&DEV_2704&REV_A1"],
            ),
        ]

        def fake_search(q: str, device=None, only_newer=False, timeout=10):
            if "14C3" in q:
                return [
                    UpdateCandidate("g1", "MediaTek Net 3.6.0.1434", "Microsoft WHQL-Katalog", new_version="3.6.0.1434", new_date="2026-06-30", size_bytes=7_000_000),
                    UpdateCandidate("g0", "MediaTek Net 3.5.0.1000", "Microsoft WHQL-Katalog", new_version="3.5.0.1000", new_date="2026-01-10", size_bytes=6_000_000),
                ], "OK"
            return [], "0"

        with patch.object(update_engine, "search_microsoft_catalog_by_hwid", side_effect=fake_search):
            cands, _ = update_engine.search_all_devices_catalog_updates(inv, exclude_nvidia_amd=True)

        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].update_id, "g1")
        self.assertEqual(cands[0].device_name, "MediaTek Wi-Fi 6E")

    def test_audit_db_ignore_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            db.ignore_update(r"PCI\VEN_14C3\1", device_name="MediaTek Wi-Fi", driver_class="Net", version="3.6.0.1434")
            self.assertIn(r"pci\ven_14c3\1", db.get_ignored_keys())
            self.assertEqual(len(db.get_ignored_updates()), 1)

            db.unignore_update(r"PCI\VEN_14C3\1")
            self.assertEqual(db.get_ignored_updates(), [])

            db.ignore_update("k1", "Dev1")
            db.ignore_update("k2", "Dev2")
            db.clear_ignored_updates()
            self.assertEqual(db.get_ignored_updates(), [])

    def test_detect_game_components_and_modern_ui(self) -> None:
        comps = detect_game_components()
        ids = {c.component_id for c in comps}
        self.assertIn("vc_redist_x64", ids)
        self.assertIn("vc_redist_x86", ids)
        self.assertIn("directx_runtime", ids)
        self.assertIn("dotnet_desktop_8", ids)

        with tempfile.TemporaryDirectory() as td_win:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td_win) / "audit.db"))
            win.show()
            self.app.processEvents()
            self.assertEqual(win.nav_list.count(), 4)
            self.assertEqual(win.stack.count(), 4)
            uv = win.updates_view
            c1 = UpdateCandidate("u1", "MediaTek Wi-Fi", "Microsoft WHQL-Katalog", device_name="MediaTek Wi-Fi 6E", driver_class="Net", current_version="3.3.0.918", current_date="2023-12-15", new_version="3.6.0.1434", new_date="2026-06-30", size_bytes=7_000_000)
            c2 = UpdateCandidate("u2", "Realtek Bluetooth", "Microsoft WHQL-Katalog", device_name="Realtek Bluetooth", driver_class="Bluetooth", current_version="1.0.0.1", current_date="2022-01-01", new_version="1.2.0.5", new_date="2026-05-01", size_bytes=4_000_000)
            uv.set_candidates([c1, c2], "2 Updates")
            uv.set_uptodate_devices([
                DeviceInfo("d1", "Logitech Keyboard", "Keyboard", "", "Logitech", "Started", driver_version="1.0", driver_date="2025-01-01")
            ])

            self.assertEqual(uv.mode_stack.currentIndex(), 1)
            self.assertIn("2", uv.lbl_hero_title.text())
            self.assertIn("veraltet", uv.lbl_hero_title.text())
            self.assertEqual(uv.visible_card_count(), 2)
            self.assertIn("Aktuell (1", uv.btn_toggle_uptodate.text())

            self.assertFalse(hasattr(uv, "inp_search"))
            self.assertFalse(hasattr(uv, "btn_search_toggle"))
            self.assertFalse(hasattr(uv, "lbl_sys_summary"))
            self.assertFalse(hasattr(win, "btn_menu"))

            ignored: list[UpdateCandidate] = []
            uv.request_ignore_candidate.connect(ignored.append)
            uv.request_ignore_candidate.emit(c1)
            self.assertEqual(len(ignored), 1)
            win.close()

    def test_ui_audit_fixes_eliding_light_badges_options_and_backup_overview(self) -> None:
        self.assertNotIn("#203A12", LIGHT_STYLESHEET)
        self.assertNotIn("#3D181A", LIGHT_STYLESHEET)
        self.assertIn("#E9F7DF", LIGHT_STYLESHEET)
        self.assertIn("#FDECEC", LIGHT_STYLESHEET)

        with tempfile.TemporaryDirectory() as td_win:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td_win) / "audit.db"))
            self.assertEqual(win.width(), 1040)
            self.assertEqual(win.height(), 660)
            win.resize(880, 580)
            win.show()
            self.app.processEvents()

            uv = win.updates_view
            long_dev = "Intel(R) Wi-Fi 6E AX211 160MHz Ultra Long Hardware Device Name With Extra Manufacturer Suffix 1234567890"
            long_title = "Intel Corporation - Net - 23.80.0.7 WHQL Certified Long Package Title For Narrow Window Layout"
            c_long = UpdateCandidate(
                "u-long",
                long_title,
                "Microsoft WHQL-Katalog",
                device_name=long_dev,
                driver_class="Net",
                current_version="22.250.1.2",
                current_date="2023-08-01",
                new_version="23.80.0.7",
                new_date="2026-09-15",
                size_bytes=42_500_000,
            )
            uv.set_candidates([c_long], "1 Update")
            uv.set_uptodate_devices([
                DeviceInfo("d1", "Logitech Keyboard", "Keyboard", "", "Logitech", "Started", driver_version="1.0", driver_date="2025-01-01")
            ])
            self.app.processEvents()

            self.assertEqual(uv.mode_stack.currentIndex(), 1)
            uv.sw_auto_backup.setChecked(False)
            self.assertFalse(uv.chk_backup_driver.isChecked())
            self.assertFalse(uv.chk_restore_point.isChecked())
            uv.sw_auto_backup.setChecked(True)
            self.assertTrue(uv.chk_backup_driver.isChecked())

            self.assertFalse(uv.transfer_card.isVisible())
            uv.update_transfer_progress(
                TransferProgress(phase="DOWNLOAD", current_file_index=1, total_files=1, bytes_downloaded=50, total_bytes=100)
            )
            self.app.processEvents()
            self.assertTrue(uv.transfer_card.isVisible())
            self.assertTrue(uv.pb_transfer.isVisible())
            self.assertGreaterEqual(uv.pb_transfer.height(), 16)
            self.assertTrue(uv.lbl_tf_speed.isVisible())
            uv.update_transfer_progress(
                TransferProgress(phase="INSTALL", current_file_index=1, total_files=1)
            )
            self.app.processEvents()
            self.assertFalse(uv.lbl_tf_speed.isVisible())

            self.assertTrue(uv.btn_toggle_uptodate.isEnabled())
            pop = uv.open_uptodate_popout()
            self.assertTrue(pop.isVisible())
            self.assertEqual(pop.tbl_devices.rowCount(), 1)
            pop.close()

            card = uv._cards[0]
            self.assertLessEqual(card.width(), uv.scroll_cards.viewport().width() + 2)
            self.assertTrue(card.btn_upd.isVisible())
            self.assertLessEqual(card.btn_upd.mapTo(card, card.btn_upd.rect().bottomRight()).x(), card.width())
            ver_elided = card.findChildren(ElidedLabel)
            ver_widths = [lbl.width() for lbl in ver_elided if lbl.full_text().startswith("Verfügbar:")]
            self.assertEqual(len(ver_widths), 1)
            self.assertGreaterEqual(ver_widths[0], 100, f"ver_box label collapsed: {ver_widths}")

            win.open_cleaner_page()
            self.assertEqual(win.stack.currentIndex(), 1)
            pkg = DriverPackage(
                published_name="oem123.inf",
                original_name="very_long_vendor_audio_driver_extension_package_name_v2.inf",
                provider_name="Realtek Semiconductor Corp.",
                class_name="MEDIA",
                class_guid="",
                driver_version="6.0.9700.1",
                driver_date="2026-01-10",
                size_bytes=12_400_000,
            )
            ass = CleanupAssessment(
                package=pkg,
                safety_state=CleanupSafetyState.SAFE_SUPERSEDED,
                eligible_for_cleanup=True,
                hard_locked=False,
                reason_title="Veraltet",
                reason_details="Sehr langer Begründungstext für ein älteres Treiberpaket, das bereits durch eine neuere WHQL-Version ersetzt wurde.",
            )
            win.cleaner_view.set_assessments([ass])
            self.app.processEvents()
            self.assertFalse(hasattr(win.cleaner_view, "btn_dry_run"))
            self.assertFalse(hasattr(win.cleaner_view, "chk_quarantine_backup"))
            self.assertTrue(win.cleaner_view.lbl_hero_title.wordWrap())
            self.assertLessEqual(
                win.cleaner_view.lbl_hero_title.geometry().right(),
                win.cleaner_view.btn_execute.geometry().left(),
            )
            ccard = win.cleaner_view._cards[0]
            self.assertLessEqual(ccard.width(), win.cleaner_view.scroll_cards.viewport().width() + 2)
            inf_labels = [lbl.width() for lbl in ccard.findChildren(ElidedLabel) if "oem123.inf" in lbl.full_text()]
            self.assertEqual(len(inf_labels), 1)
            self.assertGreaterEqual(inf_labels[0], 40)

            win.nav_list.setCurrentRow(3)
            b1 = BackupEntry(
                backup_id="b1",
                created_at="2026-12-06 23:00",
                backup_type="PRE_INSTALL_AUTO",
                label="NVIDIA RTX",
                backup_path="C:/x",
                published_inf="oem1.inf",
                driver_version="566.36",
            )
            b2 = BackupEntry(
                backup_id="b2",
                created_at="2026-12-06 23:05",
                backup_type="PRE_INSTALL_AUTO",
                label="Intel LAN",
                backup_path="C:/y",
                published_inf="oem2.inf",
                driver_version="1.0",
            )
            win.backup_view.update_overview([b1, b2], audit_count=12, last_event_time="2026-12-06 23:05")
            self.assertFalse(hasattr(win.backup_view, "card_quarantine"))
            self.assertEqual(win.backup_view.card_backups.lbl_value.text(), "2")
            self.assertEqual(win.backup_view.card_audit.lbl_value.text(), "12")
            self.assertEqual(win.backup_view.tbl_backups.rowCount(), 2)

            win.close()

    def test_modern_fluent_cockpit_tools_and_settings_no_legacy_remnants(self) -> None:
        self.assertNotIn('badge="pro"', DARK_STYLESHEET)
        self.assertNotIn('badge="pro"', LIGHT_STYLESHEET)
        self.assertNotIn("booster", DARK_STYLESHEET.lower())
        self.assertNotIn("booster", LIGHT_STYLESHEET.lower())

        sw = ToggleSwitch()
        sw.setChecked(True)
        self.assertTrue(sw.isChecked())
        sw.close()

        with tempfile.TemporaryDirectory() as td_win:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td_win) / "audit.db"))
            win.show()
            self.app.processEvents()
            self.assertEqual(win.nav_list.count(), 4)
            self.assertEqual(win.stack.count(), 4)
            uv = win.updates_view

            # Hero-Cockpit statt Radar-Button
            self.assertFalse(uv.scan_progress_box.isVisible())
            uv.set_busy(True, "Suche...")
            uv.set_scan_progress(42, "NVIDIA RTX 4080")
            self.assertTrue(uv.scan_progress_box.isVisible())
            self.assertEqual(uv.pb_scan.value(), 42)
            self.assertEqual(uv.lbl_scan_pct.text(), "42 %")
            uv.set_busy(False)
            self.assertFalse(uv.scan_progress_box.isVisible())

            uv.sw_auto_update.setChecked(False)
            self.assertFalse(uv.chk_auto_install_after.isChecked())
            uv.chk_auto_install_after.setChecked(True)
            self.assertTrue(uv.sw_auto_update.isChecked())

            c1 = UpdateCandidate("u1", "Net Driver", "MS WHQL-Katalog", device_name="MediaTek Wi-Fi 6E", driver_class="Net", new_version="3.6.0", new_date="2026-06-30")
            uv.set_candidates([c1], "1 Update")
            uv.set_disconnected_devices([
                DeviceInfo("USB\\VID_04E8\\1", "ADB Interface", "USBDevice", "", "Samsung", "Disconnected", driver_date="2020-04-21")
            ])
            uv.set_game_components([
                GameComponentInfo("dotnet_desktop_8", ".NET Desktop Runtime 8", "Laufzeit", "Desc", installed=False, status_text="Nicht installiert", winget_id="Microsoft.DotNet.DesktopRuntime.8")
            ])
            self.assertIn("Spieletreiber", uv.lbl_hero_title.text())
            self.assertIn("fehlt", uv.lbl_hero_title.text())
            self.assertFalse(uv.btn_install_ready.isVisible())
            self.assertIn("QToolTip", DARK_STYLESHEET)
            self.assertIn("QToolTip", LIGHT_STYLESHEET)
            self.assertIn("QMenu", DARK_STYLESHEET)
            self.assertIn("QMenu", LIGHT_STYLESHEET)
            self.assertIn("max-width: 440px", DARK_STYLESHEET)
            from treibwerk.ui.theme import format_tooltip
            wrapped = format_tooltip(
                "Zielsysteme: Windows 11 Client, version 24H2 and later, Servicing Drivers, Upgrade & Servicing Drivers | Offizielles WHQL-.cab aus dem Microsoft Update Catalog."
            )
            self.assertTrue(all(len(ln) <= 62 for ln in wrapped.splitlines()))
            card_labels = [lbl.text() for lbl in uv.cards_container.findChildren(QLabel)]
            self.assertFalse(any("Treiber nicht angeschlossener Geräte" in t for t in card_labels))

            # ToolsView 9-Kachel-Raster (symmetrisch 3x3) & 5 funktionale Unterseiten
            tv = win.tools_view
            self.assertEqual(len(tv._tiles), 9)
            self.assertFalse(hasattr(tv, "tile_amd_adrenalin"))
            self.assertEqual(tv.tools_stack.count(), 6)
            for sub_idx in range(6):
                tv.open_subpage(sub_idx)
                self.assertEqual(tv.tools_stack.currentIndex(), sub_idx)
            tv.open_subpage(0)
            tv.tile_clean.clicked.emit()
            self.assertEqual(win.stack.currentIndex(), 1)

            # Überflüssiger Design-Button entfernt; Theme-Wechsel via apply_theme
            self.assertFalse(hasattr(win, "btn_theme_toggle"))
            win.apply_theme("light", persist=False)
            self.assertEqual(win.theme_mode, "light")
            win.apply_theme("dark", persist=False)
            self.assertEqual(win.theme_mode, "dark")

            win.close()

        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            db.set_setting(
                "app_settings_json",
                '{"proxy_mode": "custom", "schedule_enabled": true, "transparency_pct": 25, "deep_scan_all_devices": false}',
            )
            loaded_legacy = load_app_settings(db)
            self.assertEqual(set(loaded_legacy.keys()), set(DEFAULT_SETTINGS.keys()))
            self.assertFalse(loaded_legacy["deep_scan_all_devices"])

            db.ignore_update("PCI\\VEN_1234\\1", "Test Device", "Net", "1.0.0")
            dlg = SettingsDialog(db)
            self.assertEqual(dlg.cat_list.count(), 4)
            self.assertEqual(dlg.pages.count(), 4)
            self.assertEqual(dlg.cat_list.item(3).text(), "App-Update")
            self.assertEqual(dlg.tbl_ignored_dlg.rowCount(), 1)
            for idx in range(dlg.cmb_theme_dlg.count()):
                self.assertNotIn("booster", dlg.cmb_theme_dlg.itemText(idx).lower())
            dlg.chk_del_pkg.setChecked(False)
            dlg._reset_to_recommended()
            self.assertTrue(dlg.chk_del_pkg.isChecked())
            self.assertTrue(dlg.chk_deep_scan.isChecked())
            dlg.chk_deep_scan.setChecked(False)
            dlg.chk_del_pkg.setChecked(False)
            dlg._on_accept()
            loaded = load_app_settings(db)
            self.assertFalse(loaded["deep_scan_all_devices"])
            self.assertFalse(loaded["auto_delete_packages"])
            self.assertEqual(loaded["create_restore_point"], DEFAULT_SETTINGS["create_restore_point"])
            dlg.close()

    def test_remember_window_geometry_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "audit.db"
            db1 = AuditDatabase(db_path)
            win1 = MainWindow(auto_scan=False, audit_db=db1)
            win1.show()
            win1.resize(1120, 700)
            self.app.processEvents()
            win1.close()

            db2 = AuditDatabase(db_path)
            win2 = MainWindow(auto_scan=False, audit_db=db2)
            self.assertEqual(win2.width(), 1120)
            self.assertEqual(win2.height(), 700)
            win2.close()

            cfg = load_app_settings(db2)
            cfg["remember_window"] = False
            save_app_settings(db2, cfg)
            win3 = MainWindow(auto_scan=False, audit_db=AuditDatabase(db_path))
            self.assertEqual(win3.width(), 1040)
            self.assertEqual(win3.height(), 660)
            win3.close()

    def test_auto_delete_installed_package_files_staging_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            staging = root / "staging"
            staging.mkdir()
            outside = root / "outside"
            outside.mkdir()
            outside_file = outside / "keep_me.cab"
            outside_file.write_bytes(b"keep")

            cat_dir = staging / "catalog_u1"
            cat_dir.mkdir()
            cat_file = cat_dir / "drv.cab"
            cat_file.write_bytes(b"cab")
            ext_dir = staging / "ext_u1"
            ext_dir.mkdir()
            (ext_dir / "drv.inf").write_text("[Version]", encoding="utf-8")

            cand = UpdateCandidate("u1", "Test Driver", "Microsoft WHQL-Katalog", device_name="Test Device")
            item_in = QueuedDriverDownload(
                candidate=cand,
                local_file_path=str(cat_file),
                preflight_report=PreFlightReport(
                    source_path=str(cat_file),
                    extracted_dir=str(ext_dir),
                    inf_path=str(ext_dir / "drv.inf"),
                    overall_safe_to_install=True,
                    whql_passed=True,
                ),
                ready_to_install=True,
            )
            item_out = QueuedDriverDownload(
                candidate=cand,
                local_file_path=str(outside_file),
                ready_to_install=True,
            )

            with patch.object(safe_installer, "get_staging_dir", return_value=staging):
                self.assertEqual(safe_installer.cleanup_installed_package_files(item_out), 0)
                self.assertTrue(outside_file.is_file())

                removed = safe_installer.cleanup_installed_package_files(item_in)
                self.assertGreaterEqual(removed, 2)
                self.assertFalse(cat_dir.exists())
                self.assertFalse(ext_dir.exists())

                cat_dir2 = staging / "catalog_u2"
                cat_dir2.mkdir()
                cat_file2 = cat_dir2 / "drv2.cab"
                cat_file2.write_bytes(b"cab2")
                item_keep = QueuedDriverDownload(
                    candidate=cand,
                    local_file_path=str(cat_file2),
                    preflight_report=PreFlightReport(
                        source_path=str(cat_file2),
                        extracted_dir="",
                        inf_path=str(cat_file2),
                        overall_safe_to_install=True,
                        whql_passed=True,
                    ),
                    ready_to_install=True,
                )
                ok_sub = safe_installer.InstallSessionResult(success=True, post_install_healthy=True, summary="OK")
                with patch.object(safe_installer, "is_admin", return_value=True), \
                     patch.object(safe_installer, "install_verified_inf_package", return_value=ok_sub):
                    safe_installer.install_downloaded_batch(
                        [item_keep], [], create_restore_point=False, backup_existing=False, delete_after_install=False
                    )
                    self.assertTrue(cat_dir2.exists())
                    safe_installer.install_downloaded_batch(
                        [item_keep], [], create_restore_point=False, backup_existing=False, delete_after_install=True
                    )
                    self.assertFalse(cat_dir2.exists())

    def test_newest_only_deduplication_and_no_double_install(self) -> None:
        usb_comp = DeviceInfo(
            instance_id=r"USB\VID_0B05&PID_1A52\8&1dc14b6f&0&11",
            description="USB-Verbundgerät",
            class_name="USB",
            class_guid="",
            manufacturer="(Standard-USB-Hostcontroller)",
            status="Started",
            driver_name="usb.inf",
            is_inbox=True,
            driver_version="10.0.26100.10068",
            driver_date="2006-06-21",
            hardware_ids=[r"USB\VID_0B05&PID_1A52&REV_0003", r"USB\VID_0B05&PID_1A52"],
        )
        self.assertEqual(update_engine.extract_catalog_query_hwids(usb_comp), [])

        oem_dev = DeviceInfo(
            instance_id=r"PCI\VEN_14C3&DEV_0616\1",
            description="MediaTek Wi-Fi 6E",
            class_name="Net",
            class_guid="",
            manufacturer="MediaTek",
            status="Started",
            driver_name="oem2.inf",
            is_inbox=False,
            driver_version="3.3.0.918",
            driver_date="2026-06-30",
        )
        self.assertFalse(update_engine.is_candidate_newer_for_device(oem_dev, "3.4.0.0", "2025-01-01"))

        inv = SystemInventory()
        inv.disconnected_devices = [
            DeviceInfo(
                instance_id=r"USB\VID_04E8&PID_6860\R38N600FBMK",
                description="SAMSUNG Mobile USB Composite Device",
                class_name="USB",
                class_guid="",
                manufacturer="SAMSUNG Electronics Co., Ltd.",
                status="Disconnected",
                driver_name="oem38.inf",
                is_inbox=False,
                driver_version="2.21.4.0",
                driver_date="2026-04-08",
                hardware_ids=[r"USB\VID_04E8&PID_6860"],
            )
        ]
        samsung_wua = UpdateCandidate(
            "b055a248",
            "SAMSUNG Mobile USB Connectivity Device V2",
            "Windows Update (WUA)",
            matched_hwid=r"usb\vid_04e8&pid_6860&conn2",
            new_version="2.21.4.0",
            new_date="2026-04-08",
        )
        self.assertTrue(update_engine.is_driver_already_installed_in_inventory(inv, samsung_wua))

        c_old_cat = UpdateCandidate(
            "cat-old", "Net 3.5.0.0", "Microsoft WHQL-Katalog",
            device_name="Wi-Fi", device_instance_id=r"PCI\VEN_14C3&DEV_0616\1",
            matched_hwid=r"PCI\VEN_14C3&DEV_0616", driver_class="Net",
            new_version="3.5.0.0", new_date="2026-03-01",
        )
        c_new_wua = UpdateCandidate(
            "wua-new", "Net 3.6.0.1434", "Windows Update (WUA)",
            device_name="Wi-Fi", device_instance_id=r"PCI\VEN_14C3&DEV_0616\1",
            matched_hwid=r"PCI\VEN_14C3&DEV_0616", driver_class="Net",
            new_version="3.6.0.1434", new_date="2026-06-30",
        )
        c_nv_api = UpdateCandidate(
            "nv-api", "NVIDIA 621.47", "NVIDIA Direkt (WHQL)",
            device_name="RTX 4080", device_instance_id=r"PCI\VEN_10DE&DEV_2704\1",
            matched_hwid=r"PCI\VEN_10DE&DEV_2704", driver_class="Display",
            new_version="621.47", new_date="2026-12-01",
        )
        c_nv_wua = UpdateCandidate(
            "nv-wua", "NVIDIA 621.47", "Windows Update (WUA)",
            device_name="RTX 4080", device_instance_id=r"PCI\VEN_10DE&DEV_2704\1",
            matched_hwid=r"PCI\VEN_10DE&DEV_2704", driver_class="Display",
            new_version="621.47", new_date="2026-12-01",
        )
        c_usb_a = UpdateCandidate("s1", "Samsung Conn", "Windows Update (WUA)", matched_hwid=r"usb\vid_04e8&pid_6860&conn2", new_version="2.22.0.0", new_date="2026-08-01")
        c_usb_b = UpdateCandidate("s2", "Samsung Modem", "Windows Update (WUA)", matched_hwid=r"usb\vid_04e8&pid_6860&modem", new_version="2.22.0.0", new_date="2026-08-01")

        deduped = update_engine.deduplicate_and_select_newest_candidates(
            [c_old_cat, c_new_wua, c_nv_wua, c_nv_api, c_usb_a, c_usb_b]
        )
        ids = {c.update_id for c in deduped}
        self.assertIn("wua-new", ids)
        self.assertNotIn("cat-old", ids)
        self.assertIn("nv-api", ids)
        self.assertNotIn("nv-wua", ids)
        self.assertEqual(len({"s1", "s2"} & ids), 1)

        q1 = QueuedDriverDownload(candidate=c_new_wua, is_wua=True, ready_to_install=True)
        q1_dup = QueuedDriverDownload(candidate=c_new_wua, is_wua=True, ready_to_install=True)
        ok_wua = safe_installer.InstallSessionResult(success=True, post_install_healthy=True, summary="OK")
        with patch.object(safe_installer, "is_admin", return_value=True), \
             patch.object(safe_installer, "install_wua_update", return_value=ok_wua) as mock_inst:
            res = safe_installer.install_downloaded_batch(
                [q1, q1_dup], [], create_restore_point=False, backup_existing=False
            )
            self.assertEqual(mock_inst.call_count, 1)
            self.assertEqual(res.installed_update_ids, ["wua-new"])

        with tempfile.TemporaryDirectory() as td_mw:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td_mw) / "audit.db"))
            win.updates = [c_new_wua, c_nv_api]
            win.queued_downloads = [q1]
            with patch("PyQt6.QtWidgets.QMessageBox.information"), \
                 patch.object(win, "_refresh_driverstore_after_cleanup"):
                win._handle_install_session_result(res)
            self.assertEqual([u.update_id for u in win.updates], ["nv-api"])
            self.assertEqual(win.queued_downloads, [])
            win.close()

    def test_nvidia_install_mode_dialog_choices(self) -> None:
        from treibwerk.ui.dialogs import NvidiaInstallModeDialog

        dlg1 = NvidiaInstallModeDialog("GeForce Game Ready-Treiber 621.47 (WHQL)", "C:/tmp/621.47.exe", 850_000_000)
        self.assertEqual(dlg1.pages.currentIndex(), 0)
        dlg1.btn_tweak.click()
        self.assertEqual(dlg1.pages.currentIndex(), 1)

        self.assertIn("&&", dlg1.chk_nvapp.text())
        self.assertIn("&&", dlg1.chk_no_telemetry.text())

        dlg1.btn_preset_minimal.click()
        self.assertEqual(dlg1.btn_preset_minimal.property("variant"), "primary")
        self.assertEqual(dlg1.btn_preset_gaming.property("variant"), "")
        self.assertFalse(dlg1.chk_physx.isChecked())
        self.assertFalse(dlg1.chk_hdaudio.isChecked())

        dlg1.chk_shadowplay.setChecked(True)
        self.assertTrue(dlg1.chk_nvapp.isChecked())

        dlg1.btn_install_tweaked.click()
        self.assertEqual(dlg1.selected_mode, "cleanstall")
        self.assertIsNotNone(dlg1.cleanstall_options)
        self.assertTrue(dlg1.cleanstall_options.include_nvapp)
        dlg1.close()

        dlg2 = NvidiaInstallModeDialog("GeForce Game Ready-Treiber 621.47 (WHQL)", "C:/tmp/621.47.exe", 850_000_000)
        dlg2.btn_normal.click()
        self.assertEqual(dlg2.selected_mode, "normal")
        self.assertIsNone(dlg2.cleanstall_options)
        dlg2.close()

    def test_amd_install_mode_and_direct_center_dialogs(self) -> None:
        from treibwerk.ui.dialogs import AmdDirectCenterDialog, AmdInstallModeDialog

        dlg = AmdInstallModeDialog(
            "AMD Software: Adrenalin Edition 26.11.2 (WHQL)",
            "C:/tmp/whql-amd-software-adrenalin-edition-26.11.2-win11-b.exe",
            920_000_000,
        )
        dlg.resize(760, 410)
        dlg.show()
        self.app.processEvents()
        self.assertEqual(dlg.pages.currentIndex(), 0)
        dlg.btn_direct.click()
        self.app.processEvents()
        self.assertEqual(dlg.pages.currentIndex(), 1)
        for chk in (
            dlg.chk_hdmi_audio,
            dlg.chk_auto_reboot,
            dlg.chk_no_telemetry,
            dlg.chk_msi_mode,
            dlg.chk_disable_ulps,
            dlg.chk_disable_mpo,
        ):
            self.assertLessEqual(
                chk.sizeHint().width(),
                chk.width() + 2,
                f"Checkbox abgeschnitten: {chk.text()} ({chk.sizeHint().width()} > {chk.width()})",
            )
        self.assertTrue(dlg.btn_preset_driver_only.isEnabled())
        self.assertIn("&&", dlg.chk_no_telemetry.text())

        dlg.btn_preset_driver_only.click()
        self.assertEqual(dlg.btn_preset_driver_only.property("variant"), "primary")
        dlg.chk_disable_ulps.setChecked(True)
        dlg.btn_install_direct.click()
        self.assertEqual(dlg.selected_mode, "direct")
        self.assertIsNotNone(dlg.adrenalin_options)
        self.assertEqual(dlg.adrenalin_options.install_mode, "driver_only")
        self.assertTrue(dlg.adrenalin_options.disable_ulps)
        dlg.close()

        dlg_chip = AmdInstallModeDialog(
            "AMD Chipset Software 8.11.26.148 (WHQL)",
            "C:/tmp/amd_chipset_software_8.11.26.148.exe",
            78_400_000,
            is_chipset=True,
        )
        self.assertIn("Chipsatz", dlg_chip.btn_preset_full.text())
        self.assertIn("/S", dlg_chip.btn_preset_full.text())
        self.assertFalse(dlg_chip.btn_preset_driver_only.isEnabled())
        for gpu_chk in (dlg_chip.chk_hdmi_audio, dlg_chip.chk_msi_mode, dlg_chip.chk_disable_ulps, dlg_chip.chk_disable_mpo):
            self.assertFalse(gpu_chk.isChecked())
            self.assertFalse(gpu_chk.isEnabled())
        dlg_chip.close()

        dlg_web = AmdInstallModeDialog(
            "AMD Software: Adrenalin Edition 26.11.2 (Auto-Detect & Install)",
            "C:/tmp/amd-software-adrenalin-edition-26.11.2-minimalsetup-261118_web.exe",
            45_000_000,
            is_web_installer=True,
        )
        self.assertFalse(dlg_web.btn_preset_driver_only.isEnabled())
        dlg_web.btn_normal.click()
        self.assertEqual(dlg_web.selected_mode, "normal")
        self.assertIsNone(dlg_web.adrenalin_options)
        dlg_web.close()

        center = AmdDirectCenterDialog(
            cpu_name="AMD Ryzen 7 9800X3D",
            gpu_summary="AMD Radeon(TM) Graphics",
            installed_adrenalin="26.10.1",
            installed_chipset="8.10.1",
            recommended_profile="rdna12",
        )
        self.assertEqual(center.cmb_profile.count(), 6)
        self.assertIn("Ryzen 7 9800X3D", center.lbl_hw_info.full_text())
        center.cmb_profile.setCurrentIndex(5)  # chipset
        center.btn_start.click()
        self.assertEqual(center.selected_profile, "chipset")
        center.close()

    def test_treibwerk_branding_colorref_and_multires_ico(self) -> None:
        import struct

        self.assertEqual(APP_NAME, "Treibwerk")
        self.assertEqual(_hex_to_colorref("#0E131F"), 0x001F130E)
        with tempfile.TemporaryDirectory() as td:
            ico_path = Path(td) / "treibwerk.ico"
            save_app_icon_ico(ico_path)
            self.assertTrue(ico_path.is_file())
            data = ico_path.read_bytes()
            self.assertGreater(len(data), 1000)
            self.assertEqual(struct.unpack("<HHH", data[:6]), (0, 1, 7))

    def test_qt_ampersand_escaping_across_all_ui_files(self) -> None:
        import ast
        import re

        ui_root = Path(__file__).resolve().parents[1] / "Quellcode" / "treibwerk" / "ui"
        non_mnemonic = {"QLabel", "ElidedLabel", "_ToolTileFrame", "_QuickTileFrame"}
        mnemonic = {"QPushButton", "QCheckBox", "QRadioButton", "QAction", "addTab"}

        for py_file in sorted(ui_root.rglob("*.py")):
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

    def test_uptodate_devices_popout_dialog_filter_and_resize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td) / "audit.db"))
            win.show()
            uv = win.updates_view
            c1 = UpdateCandidate(
                "u1",
                "Realtek Audio",
                "Microsoft WHQL-Katalog",
                device_name="Realtek High Definition Audio",
                driver_class="MEDIA",
                new_version="6.0.9800.1",
                new_date="2026-10-01",
            )
            devs = [
                DeviceInfo(
                    f"PCI\\DEV_{i}\\1",
                    f"AMD Systemgerät {i}" if i < 40 else f"Realtek Audio {i}",
                    "System" if i < 40 else "MEDIA",
                    "",
                    "AMD" if i < 40 else "Realtek",
                    "Started",
                    driver_version="1.0.0.0",
                    driver_date="2026-01-01",
                )
                for i in range(50)
            ]
            uv.set_candidates([c1], "1 Update")
            uv.set_uptodate_devices(devs)
            self.app.processEvents()
            self.assertIn("Aktuell (50", uv.btn_toggle_uptodate.text())
            self.assertTrue(uv.btn_toggle_uptodate.isEnabled())

            uv.btn_toggle_uptodate.click()
            self.app.processEvents()
            pop = uv._uptodate_dialog
            self.assertIsNotNone(pop)
            assert pop is not None
            self.assertTrue(pop.isVisible())
            self.assertGreaterEqual(pop.height(), 500)
            self.assertEqual(pop.tbl_devices.rowCount(), 50)

            pop.inp_filter.setText("Realtek Audio 42")
            self.app.processEvents()
            self.assertEqual(pop.tbl_devices.rowCount(), 1)
            pop.inp_filter.clear()
            self.app.processEvents()
            self.assertEqual(pop.tbl_devices.rowCount(), 50)

            uv.set_uptodate_devices(devs[:12])
            self.app.processEvents()
            self.assertEqual(pop.tbl_devices.rowCount(), 12)
            self.assertGreaterEqual(pop.tbl_devices.columnWidth(1), 240)

            pop.cmb_driver_type.setCurrentIndex(1)  # Nur OEM-Treiber
            self.app.processEvents()
            self.assertEqual(pop.tbl_devices.rowCount(), 12)
            pop.cmb_driver_type.setCurrentIndex(2)  # Nur Windows-Inbox
            self.app.processEvents()
            self.assertEqual(pop.tbl_devices.rowCount(), 0)
            pop._reset_filters()
            self.app.processEvents()
            self.assertEqual(pop.tbl_devices.rowCount(), 12)

            pop.apply_theme("light")
            self.app.processEvents()
            self.assertEqual(pop._theme_mode, "light")

            pop.close()
            win.close()

    def test_driver_details_dialog_concise_essentials(self) -> None:
        from treibwerk.ui.dialogs import DriverDetailsDialog

        cand = UpdateCandidate(
            update_id="u-wifi",
            title="MediaTek, Inc. Net Driver Update (3.6.0.1434)",
            source="Microsoft WHQL-Katalog",
            device_name="MediaTek Wi-Fi 6E MT7922 (RZ616) 160MHz Wireless LAN Card",
            driver_class="Net",
            provider="MediaTek",
            matched_hwid=r"PCI\VEN_14C3&DEV_0616&SUBSYS_E0CD105B",
            current_version="3.3.0.918",
            current_date="2023-12-15",
            new_version="3.6.0.1434",
            new_date="2026-06-30",
            size_bytes=7_235_174,
            notes="Zielsysteme: Windows 11 Client, version 25H2 and later, Servicing Drivers | Offizielles WHQL-.cab.",
        )
        dlg = DriverDetailsDialog(cand)
        self.assertEqual(dlg.lbl_cur_ver.text(), "3.3.0.918")
        self.assertEqual(dlg.lbl_new_ver.text(), "3.6.0.1434")
        self.assertIn("15.12.2023", dlg.lbl_cur_date.text())
        self.assertIn("30.06.2026", dlg.lbl_new_meta.text())
        all_texts = " ".join(lbl.text() for lbl in dlg.findChildren(QLabel))
        self.assertNotIn("Zielsysteme", all_texts)
        self.assertIn(r"PCI\VEN_14C3&DEV_0616&SUBSYS_E0CD105B", all_texts)
        dlg.btn_close.click()
        dlg.close()

    def test_vendor_and_system_gear_icons(self) -> None:
        from treibwerk.ui.theme import (
            create_app_icon,
            create_category_pixmap,
            detect_icon_vendor,
        )
        from treibwerk.ui.views.updates_view import DriverCardWidget

        self.assertEqual(detect_icon_vendor("NVIDIA Direct", "", "NVIDIA GeForce RTX 4080"), "nvidia")
        self.assertEqual(detect_icon_vendor("Microsoft WHQL", "NVIDIA", "GeForce RTX 4070"), "nvidia")
        self.assertEqual(detect_icon_vendor("AMD Direct", "", "AMD X670E Chipsatz (AM5)"), "amd")
        self.assertEqual(detect_icon_vendor("Microsoft WHQL", "Advanced Micro Devices", "Radeon RX 7900"), "amd")
        self.assertEqual(detect_icon_vendor("", "AMD", "Ryzen 7 9800X3D"), "amd")
        self.assertEqual(detect_icon_vendor("Intel Direkt (WHQL)", "Intel Corporation", "Intel(R) Arc(TM) A770"), "intel")
        self.assertEqual(detect_icon_vendor("Windows Update", "Intel", "Intel(R) Wi-Fi 6E AX211"), "intel")
        self.assertEqual(detect_icon_vendor("Microsoft WHQL", "Microsoft", "Generic amd64 Bus"), "")
        self.assertEqual(detect_icon_vendor("Windows Update", "Realtek", "Realtek PCIe GbE"), "")

        pm_nv = create_category_pixmap("Display", 32, vendor="nvidia").toImage()
        pm_disp = create_category_pixmap("Display", 32).toImage()
        pm_amd = create_category_pixmap("System", 32, vendor="amd").toImage()
        pm_intel = create_category_pixmap("Display", 32, vendor="intel").toImage()
        pm_sys = create_category_pixmap("System", 32).toImage()
        pm_app = create_app_icon(32).pixmap(32, 32).toImage()

        # NVIDIA-Icon muss grün-dominant und verschieden vom generischen Display-Icon sein
        nv_px = pm_nv.pixelColor(6, 6)
        self.assertGreater(nv_px.green(), nv_px.red())
        self.assertGreater(nv_px.green(), nv_px.blue())
        self.assertNotEqual(pm_nv, pm_disp)

        # AMD-Icon muss rot-dominant und verschieden vom generischen System-Icon sein
        amd_px = pm_amd.pixelColor(6, 6)
        self.assertGreater(amd_px.red(), amd_px.green())
        self.assertGreater(amd_px.red(), amd_px.blue())
        self.assertNotEqual(pm_amd, pm_sys)

        # Generisches System-Zahnrad muss sich klar vom Treibwerk-App-Icon unterscheiden
        self.assertNotEqual(pm_sys, pm_app)

        # Intel-Icon muss blau-dominant und verschieden vom generischen Display-Icon sein
        intel_px = pm_intel.pixelColor(6, 6)
        self.assertGreater(intel_px.blue(), intel_px.red())
        self.assertGreater(intel_px.blue(), intel_px.green())
        self.assertNotEqual(pm_intel, pm_disp)

        c_nv = UpdateCandidate("nv1", "NVIDIA GeForce RTX 4080", "NVIDIA Direct", device_name="NVIDIA GeForce RTX 4080", driver_class="Display")
        c_amd = UpdateCandidate("amd1", "AMD X670E Chipsatz (AM5)", "AMD Direct", device_name="AMD X670E Chipsatz (AM5)", driver_class="System")
        c_intel = UpdateCandidate("in1", "Intel Arc Grafik", "Intel Direkt (WHQL)", device_name="Intel(R) Arc(TM) A770 Graphics", driver_class="Display")
        c_gen = UpdateCandidate("gen1", "Realtek Audio", "Microsoft WHQL", device_name="Realtek High Definition Audio", driver_class="MEDIA")

        w_nv = DriverCardWidget(c_nv, True)
        w_amd = DriverCardWidget(c_amd, True)
        w_intel = DriverCardWidget(c_intel, True)
        w_gen = DriverCardWidget(c_gen, True)
        self.assertEqual(w_nv._icon_vendor, "nvidia")
        self.assertEqual(w_amd._icon_vendor, "amd")
        self.assertEqual(w_intel._icon_vendor, "intel")
        self.assertEqual(w_gen._icon_vendor, "")
        w_nv.close()
        w_amd.close()
        w_intel.close()
        w_gen.close()

    def test_sysinfo_dashboard_cards_badges_and_clipboard(self) -> None:
        from PyQt6.QtWidgets import QApplication
        from treibwerk.core.scanner import SystemInventory
        from treibwerk.models import (
            CleanupAssessment,
            CleanupSafetyState,
            DeviceInfo,
            DriverPackage,
            SystemHealthReport,
        )
        from treibwerk.ui.views.tools_view import ToolsView

        tv = ToolsView()
        tv.open_subpage(5)
        self.assertFalse(tv.sysinfo_empty_banner.isHidden())

        inv = SystemInventory(
            connected_devices=[DeviceInfo("D1", "Dev 1", "System", "", "AMD", "Started") for _ in range(12)],
            disconnected_devices=[DeviceInfo("D2", "Dev 2", "System", "", "AMD", "Disconnected") for _ in range(3)],
            oem_packages=[
                DriverPackage("oem1.inf", "nv.inf", "NVIDIA", "Display", "", "32.0", "2026-01-01", 5_242_880),
                DriverPackage("oem2.inf", "amd.inf", "AMD", "System", "", "6.0", "2026-01-01", 2_097_152),
            ],
        )
        health = SystemHealthReport(
            os_caption="Microsoft Windows 11 Pro",
            os_build="26200",
            architecture="64-Bit",
            cpu_name="AMD Ryzen 7 7800X3D",
            motherboard="ASUS ROG STRIX X670E-F",
            gpu_names=["NVIDIA GeForce RTX 4080"],
            ram_gb=47.7,
            hvci_running=True,
            secure_boot_enabled=True,
            test_signing_enabled=False,
            system_restore_enabled=True,
            health_score=100,
        )
        assessments = [
            CleanupAssessment(inv.oem_packages[0], CleanupSafetyState.SAFE_SUPERSEDED, True, False, "Veraltet", "Ersetzt")
        ]
        tv.set_system_info(inv, health, assessments)
        self.app.processEvents()

        self.assertTrue(tv.sysinfo_empty_banner.isHidden())
        self.assertEqual(tv.sc_score.lbl_value.text(), "100 / 100")
        self.assertEqual(tv.sc_ram.lbl_value.text(), "47,7 GB")
        self.assertEqual(tv.sc_devices.lbl_value.text(), "12")
        self.assertIn("2 OEM", tv.sc_driverstore.lbl_value.text())
        self.assertIn("Windows 11 Pro", tv.lbl_si_os.text())
        self.assertEqual(tv.lbl_si_cpu.text(), "AMD Ryzen 7 7800X3D")
        self.assertEqual(tv.lbl_si_gpu.text(), "NVIDIA GeForce RTX 4080")
        self.assertEqual(tv.badge_si_hvci.text(), "Aktiv")
        self.assertEqual(tv.badge_si_sb.text(), "Aktiv")
        self.assertEqual(tv.badge_si_testsign.text(), "Aus")
        self.assertEqual(tv.badge_si_problems.text(), "Keine")
        self.assertEqual(tv.badge_si_restore.text(), "Aktiv")

        tv.btn_copy_sysinfo.click()
        cb = QApplication.clipboard()
        self.assertIsNotNone(cb)
        assert cb is not None
        self.assertIn("AMD Ryzen 7 7800X3D", cb.text())
        tv.close()

    def test_backup_view_german_labels_timestamps_and_audit_filter(self) -> None:
        from treibwerk.models import AuditEvent, BackupEntry
        from treibwerk.ui.views.backup_view import BackupView, _format_timestamp_de

        self.assertEqual(_format_timestamp_de("2026-12-07T13:24:22"), "07.12.2026, 13:24")

        bv = BackupView()
        self.assertFalse(bv.lbl_backups_empty.isHidden())
        self.assertTrue(bv.tbl_backups.isHidden())
        self.assertEqual(bv.tabs.tabText(1), "Sicherheitsprotokoll")

        bv.cmb_cat.setCurrentIndex(1)  # Systemscan -> DB key "SCAN"
        self.assertEqual(bv.selected_audit_category(), "SCAN")

        bv.set_audit_events([
            AuditEvent(1, "2026-12-07T13:24:22", "SCAN", "SUCCESS", "Systemscan abgeschlossen", "230 Geräte", "Alles OK"),
            AuditEvent(2, "2026-12-07T13:10:00", "CLEANUP", "WARNING", "Paket entfernt", "oem8.inf", "pnputil OK"),
        ])
        self.app.processEvents()
        self.assertEqual(bv.tbl_audit.rowCount(), 2)
        self.assertEqual(bv.tbl_audit.item(0, 0).text(), "07.12.2026, 13:24")
        self.assertEqual(bv.tbl_audit.item(0, 1).text(), "Systemscan")
        self.assertEqual(bv.tbl_audit.item(0, 2).text(), "Erfolg")
        self.assertEqual(bv.tbl_audit.item(1, 2).text(), "Warnung")
        self.assertIn("Systemscan abgeschlossen", bv.lbl_audit_detail.text())

        bv.inp_audit_search.setText("oem8")
        self.app.processEvents()
        self.assertEqual(bv.tbl_audit.rowCount(), 1)
        bv.inp_audit_search.clear()
        self.app.processEvents()
        self.assertEqual(bv.tbl_audit.rowCount(), 2)

        bv.update_overview(
            [BackupEntry("b1", "2026-12-07T13:00:00", "PRE_INSTALL_AUTO", "NVIDIA RTX 4080", "C:/x", "oem1.inf", "581.80")],
            audit_count=2,
            last_event_time="2026-12-07T13:24:22",
        )
        self.app.processEvents()
        self.assertTrue(bv.lbl_backups_empty.isHidden())
        self.assertFalse(bv.tbl_backups.isHidden())
        self.assertEqual(bv.tbl_backups.item(0, 0).text(), "07.12.2026, 13:00")
        self.assertEqual(bv.tbl_backups.item(0, 1).text(), "Vor Update")
        self.assertIn("07.12.2026, 13:24", bv.card_audit.lbl_sub.text())
        bv.close()

        from treibwerk.ui.theme import DARK_STYLESHEET, LIGHT_STYLESHEET
        for qss in (DARK_STYLESHEET, LIGHT_STYLESHEET):
            self.assertIn("QScrollBar::add-page:vertical", qss)
            self.assertIn("QAbstractScrollArea::corner", qss)

        from treibwerk.config import get_class_display_name_de
        from treibwerk.ui.views.updates_view import DriverCardWidget

        self.assertEqual(get_class_display_name_de("OtherHardware"), "Sonstige Hardware")
        self.assertEqual(get_class_display_name_de("otherhardware"), "Sonstige Hardware")
        self.assertEqual(get_class_display_name_de("battery"), "Akku & Energie")
        c_other = UpdateCandidate(
            "wua-other",
            "Device Driver",
            "Windows Update (WUA)",
            device_name="PCI Device",
            driver_class="OtherHardware",
        )
        w_other = DriverCardWidget(c_other, True)
        badge_texts = [lbl.text() for lbl in w_other.findChildren(QLabel)]
        self.assertIn("Sonstige Hardware · Windows Update", badge_texts)
        w_other.close()


if __name__ == "__main__":
    unittest.main()
