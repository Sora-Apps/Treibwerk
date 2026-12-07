from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication, QCheckBox, QPushButton, QTabBar

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Quellcode"))

from treibwerk.core.driver_history import (
    build_snapshot_payload,
    diff_driver_snapshots,
    load_latest_snapshot_diff,
    record_scan_snapshot_and_diff,
)
from treibwerk.core.safe_installer import clear_staging_cache, get_staging_cache_stats
from treibwerk.core.scanner import SystemInventory
from treibwerk.core.wu_driver_policy import (
    WU_POLICY_KEY_PATH,
    WU_POLICY_VALUE_NAME,
    get_wu_driver_block_status,
    set_wu_driver_block_status,
)
from treibwerk.models import AuditEvent, BackupEntry, DeviceInfo
from treibwerk.ui.dialogs import RollbackConfirmDialog, UpToDateDevicesDialog
from treibwerk.ui.main_window import MainWindow
from treibwerk.ui.settings_dialog import DEFAULT_SETTINGS, SettingsDialog
from treibwerk.ui.views.backup_view import BackupView
from treibwerk.ui.views.tools_view import ToolsView
from treibwerk.ui.views.updates_view import UpdatesView
from treibwerk.utils.audit_db import AuditDatabase


class TestV130Features(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setFont(QFont("Segoe UI", 9))

    def test_1_staging_cache_stats_clear_and_settings_dialog(self) -> None:
        self.assertTrue(DEFAULT_SETTINGS["auto_delete_packages"])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage = root / "staging"
            stage.mkdir()
            sub = stage / "catalog_abc"
            sub.mkdir()
            (sub / "driver.cab").write_bytes(b"X" * 2048)
            (stage / "vendor.exe").write_bytes(b"Y" * 1024)

            cnt, total_b = get_staging_cache_stats(stage)
            self.assertEqual(cnt, 2)
            self.assertEqual(total_b, 3072)

            db = AuditDatabase(root / "audit.db")
            db.set_setting(
                "app_settings_json",
                f'{{"download_dir": "{stage.as_posix()}"}}',
            )
            with patch("treibwerk.ui.settings_dialog.get_wu_driver_block_status", return_value=False):
                dlg = SettingsDialog(db)
            try:
                self.assertTrue(dlg.btn_clear_cache.isEnabled())
                self.assertIn("2 Einträge", dlg.lbl_cache_size.text())
                with patch("treibwerk.ui.settings_dialog.QMessageBox.information") as mock_info:
                    dlg._clear_staging_cache_clicked()
                self.assertTrue(mock_info.called)
                self.assertFalse(dlg.btn_clear_cache.isEnabled())
                self.assertEqual(dlg.lbl_cache_size.text(), "Download-Cache: Leer")
                self.assertEqual(get_staging_cache_stats(stage), (0, 0))
                events = db.get_audit_events(category="CLEANUP")
                self.assertTrue(any("Download-Cache geleert" in e.action for e in events))
            finally:
                dlg.close()

            # Direct clear_staging_cache on missing dir returns cleanly
            self.assertEqual(clear_staging_cache(root / "missing"), (0, 0, []))

    def test_3_restored_tooltip_double_click_and_already_active_banner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bkp"
            bdir.mkdir()
            (bdir / "net.inf").write_text("[Version]\n", encoding="utf-8")
            entry = BackupEntry(
                backup_id="BKP-RES-1",
                created_at="2026-12-07T10:00:00",
                backup_type="PRE_INSTALL_AUTO",
                label="Vor Update: MediaTek Wi-Fi 6E",
                backup_path=str(bdir),
                published_inf="oem2.inf",
                device_name="MediaTek Wi-Fi 6E",
                device_instance_id=r"PCI\VEN_14C3&DEV_0616",
                driver_version="3.3.0.918",
                provider="MediaTek, Inc.",
                file_count=1,
                restored_at="2026-12-07T22:18:00",
            )

            bv = BackupView()
            bv.update_overview([entry], audit_count=1, last_event_time="2026-12-07T22:18:00")
            self.assertIn("Zurückgesetzt am 07.12.2026, 22:18", bv.tbl_backups.item(0, 5).toolTip())

            emitted: list[BackupEntry] = []
            bv.request_rollback_backup.connect(emitted.append)
            bv.tbl_backups.cellDoubleClicked.emit(0, 0)
            self.assertEqual(len(emitted), 1)
            self.assertEqual(emitted[0].backup_id, "BKP-RES-1")
            bv.close()

            dlg_active = RollbackConfirmDialog(
                entry,
                [],
                active_driver_now="oem2.inf",
                active_version_now="3.3.0.918",
            )
            self.assertTrue(dlg_active.is_previous_already_active)
            self.assertTrue(hasattr(dlg_active, "lbl_already_active_note"))
            self.assertIn("bereits aktiv", dlg_active.lbl_already_active_note.text())
            dlg_active.close()

            entry_other = BackupEntry(
                backup_id="BKP-RES-2",
                created_at="2026-12-07T10:00:00",
                backup_type="PRE_INSTALL_AUTO",
                label="MediaTek Wi-Fi 6E",
                backup_path=str(bdir),
                published_inf="oem2.inf",
                driver_version="3.3.0.918",
                replaced_by_infs=["oem11.inf"],
            )
            dlg_newer = RollbackConfirmDialog(
                entry_other,
                ["oem11.inf"],
                active_driver_now="oem11.inf",
                active_version_now="3.6.0.1434",
            )
            self.assertFalse(dlg_newer.is_previous_already_active)
            dlg_newer.close()

    def test_4_wu_driver_policy_registry_settings_and_tools_badge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")

            fake_key = MagicMock()
            fake_key.__enter__.return_value = fake_key
            with patch("treibwerk.core.wu_driver_policy.winreg.OpenKey", return_value=fake_key), \
                 patch("treibwerk.core.wu_driver_policy.winreg.QueryValueEx", return_value=(1, 4)):
                self.assertTrue(get_wu_driver_block_status())

            with patch("treibwerk.core.wu_driver_policy.winreg.OpenKey", side_effect=FileNotFoundError):
                self.assertFalse(get_wu_driver_block_status())

            with patch("treibwerk.core.wu_driver_policy.winreg.CreateKeyEx", return_value=fake_key) as mock_create, \
                 patch("treibwerk.core.wu_driver_policy.winreg.SetValueEx") as mock_set:
                ok, msg = set_wu_driver_block_status(True, audit_db=db)
            self.assertTrue(ok)
            self.assertIn("gehindert", msg)
            mock_create.assert_called_once()
            self.assertEqual(mock_create.call_args[0][1], WU_POLICY_KEY_PATH)
            self.assertEqual(mock_set.call_args[0][1], WU_POLICY_VALUE_NAME)
            self.assertEqual(mock_set.call_args[0][4], 1)
            self.assertTrue(any("Windows-Update-Treiber-Schutz" in e.action for e in db.get_audit_events()))

            with patch("treibwerk.core.wu_driver_policy.winreg.CreateKeyEx", side_effect=PermissionError):
                ok_perm, msg_perm = set_wu_driver_block_status(True)
            self.assertFalse(ok_perm)
            self.assertIn("Administratorrechte", msg_perm)

            # SettingsDialog toggles policy only when changed
            with patch("treibwerk.ui.settings_dialog.get_wu_driver_block_status", return_value=False), \
                 patch("treibwerk.ui.settings_dialog.set_wu_driver_block_status", return_value=(True, "OK")) as mock_set_pol:
                dlg = SettingsDialog(db)
                self.assertFalse(dlg.chk_block_wu_drivers.isChecked())
                dlg.chk_block_wu_drivers.setChecked(True)
                dlg._on_accept()
                mock_set_pol.assert_called_once_with(True, audit_db=db)
                dlg.close()

            # ToolsView badge reflects policy status
            with patch("treibwerk.ui.views.tools_view.get_wu_driver_block_status", return_value=True):
                tv = ToolsView()
                self.assertEqual(tv.badge_si_wu_drv.text(), "Aktiv")
                tv.close()

    def test_6_uptodate_popout_backup_and_driverstore_actions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store_dir = Path(td) / "FileRepository" / "mtkwl6ex.inf_amd64_1234"
            store_dir.mkdir(parents=True)
            inf_file = store_dir / "mtkwl6ex.inf"
            inf_file.write_text("[Version]\n", encoding="utf-8")

            dev_oem = DeviceInfo(
                instance_id=r"PCI\VEN_14C3&DEV_0616\1",
                description="MediaTek Wi-Fi 6E",
                class_name="Net",
                class_guid="",
                manufacturer="MediaTek",
                status="Started",
                driver_name="oem2.inf",
                driver_version="3.3.0.918",
                is_inbox=False,
                store_inf_path=str(inf_file),
            )
            dev_inbox = DeviceInfo(
                instance_id=r"USB\VID_045E&PID_0001\1",
                description="Microsoft Eingabegerät",
                class_name="HIDClass",
                class_guid="",
                manufacturer="Microsoft",
                status="Started",
                driver_name="input.inf",
                driver_version="10.0.26100.1",
                is_inbox=True,
                store_inf_path="",
            )

            dlg = UpToDateDevicesDialog([dev_oem, dev_inbox])
            dlg.show()
            self.app.processEvents()

            # Select OEM row
            for r in range(dlg.tbl_devices.rowCount()):
                if dlg.tbl_devices.item(r, 1).text() == "MediaTek Wi-Fi 6E":
                    dlg.tbl_devices.selectRow(r)
                    break
            self.app.processEvents()
            self.assertTrue(dlg.btn_backup_selected.isEnabled())
            self.assertTrue(dlg.btn_open_store.isEnabled())

            emitted: list[DeviceInfo] = []
            dlg.request_backup_device.connect(emitted.append)
            dlg.btn_backup_selected.click()
            self.assertEqual(len(emitted), 1)
            self.assertEqual(emitted[0].driver_name, "oem2.inf")

            with patch("treibwerk.ui.dialogs.os.startfile") as mock_open:
                dlg.btn_open_store.click()
            mock_open.assert_called_once_with(str(store_dir))

            # Select Inbox row -> backup disabled
            for r in range(dlg.tbl_devices.rowCount()):
                if dlg.tbl_devices.item(r, 1).text() == "Microsoft Eingabegerät":
                    dlg.tbl_devices.selectRow(r)
                    break
            self.app.processEvents()
            self.assertFalse(dlg.btn_backup_selected.isEnabled())
            dlg.close()

            # UpdatesView forwards request_backup_device from popout
            uv = UpdatesView()
            uv.set_uptodate_devices([dev_oem])
            forwarded: list[DeviceInfo] = []
            uv.request_backup_device.connect(forwarded.append)
            pop = uv.open_uptodate_popout()
            pop.tbl_devices.selectRow(0)
            pop.btn_backup_selected.click()
            self.assertEqual(len(forwarded), 1)
            self.assertEqual(forwarded[0].driver_name, "oem2.inf")
            pop.close()
            uv.close()

    def test_7_driver_snapshot_history_diff_and_backup_view_tab(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")

            dev1_v1 = DeviceInfo(
                instance_id=r"PCI\VEN_14C3&DEV_0616\1",
                description="MediaTek Wi-Fi 6E",
                class_name="Net",
                class_guid="",
                manufacturer="MediaTek",
                status="Started",
                driver_name="oem2.inf",
                driver_version="3.3.0.918",
            )
            dev2_v1 = DeviceInfo(
                instance_id=r"PCI\VEN_10DE&DEV_2684\1",
                description="NVIDIA GeForce RTX 4090",
                class_name="Display",
                class_guid="",
                manufacturer="NVIDIA",
                status="Started",
                driver_name="oem5.inf",
                driver_version="32.0.15.6000",
            )

            # First scan saves baseline snapshot
            d1 = record_scan_snapshot_and_diff(db, [dev1_v1, dev2_v1], scanned_at="2026-12-07T10:00:00")
            self.assertFalse(d1.has_previous_snapshot)
            self.assertEqual(len(db.get_driver_snapshots()), 1)

            # Treibwerk updated NVIDIA, Windows Update externally changed MediaTek
            db.log("INSTALL", "WHQL-Treiber installiert", "NVIDIA GeForce RTX 4090", "oem14.inf v32.0.15.7242", "SUCCESS")

            dev1_v2 = DeviceInfo(
                instance_id=r"PCI\VEN_14C3&DEV_0616\1",
                description="MediaTek Wi-Fi 6E",
                class_name="Net",
                class_guid="",
                manufacturer="MediaTek",
                status="Started",
                driver_name="oem11.inf",
                driver_version="3.6.0.1434",
            )
            dev2_v2 = DeviceInfo(
                instance_id=r"PCI\VEN_10DE&DEV_2684\1",
                description="NVIDIA GeForce RTX 4090",
                class_name="Display",
                class_guid="",
                manufacturer="NVIDIA",
                status="Started",
                driver_name="oem14.inf",
                driver_version="32.0.15.7242",
            )
            d2 = record_scan_snapshot_and_diff(db, [dev1_v2, dev2_v2], scanned_at="2026-12-07T12:00:00")
            self.assertTrue(d2.has_previous_snapshot)
            self.assertEqual(len(d2.changes), 2)
            by_dev = {c.device_name: c for c in d2.changes}
            self.assertEqual(by_dev["MediaTek Wi-Fi 6E"].change_type, "UPDATED")
            self.assertEqual(by_dev["MediaTek Wi-Fi 6E"].origin, "Extern / Windows Update")
            self.assertEqual(by_dev["NVIDIA GeForce RTX 4090"].change_type, "UPDATED")
            self.assertEqual(by_dev["NVIDIA GeForce RTX 4090"].origin, "Treibwerk")

            # Identical scan does not spam duplicate snapshots
            d3 = record_scan_snapshot_and_diff(db, [dev1_v2, dev2_v2], scanned_at="2026-12-07T12:05:00")
            self.assertEqual(len(d3.changes), 0)
            self.assertEqual(len(db.get_driver_snapshots()), 2)

            # BackupView Tab 3 displays diff & filters correctly
            bv = BackupView()
            bv.resize(980, 620)
            bv.show()
            self.assertEqual(bv.tabs.count(), 3)
            self.assertEqual(bv.tabs.tabText(2), "Treiber-Verlauf")
            bv.set_snapshot_diff(d2, snapshot_count=2, can_save_snapshot=True)
            self.assertEqual(bv.tbl_history.rowCount(), 2)
            bv.cmb_history_filter.setCurrentIndex(2)  # EXTERNAL
            self.assertEqual(bv.tbl_history.rowCount(), 1)
            self.assertEqual(bv.tbl_history.item(0, 1).text(), "MediaTek Wi-Fi 6E")
            bv.close()

            # Snapshot pruning keep_last=2
            for idx in range(4):
                db.save_driver_snapshot(
                    build_snapshot_payload([dev1_v2]),
                    created_at=f"2026-12-07T13:0{idx}:00",
                    keep_last=2,
                )
            self.assertEqual(len(db.get_driver_snapshots(limit=10)), 2)

            # Direct diff helper handles DOWNGRADED
            res_dg = diff_driver_snapshots(
                {"created_at": "2026-12-07T10:00:00", "devices": build_snapshot_payload([dev1_v2])},
                [dev1_v1],
            )
            self.assertEqual(res_dg.changes[0].change_type, "DOWNGRADED")
            self.assertTrue(load_latest_snapshot_diff(db).current_timestamp != "")

    def test_v130_ui_dark_light_no_clipping_or_ampersand(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            for mode in ("dark", "light"):
                db.set_setting("theme_mode", mode)
                with patch("treibwerk.ui.settings_dialog.get_wu_driver_block_status", return_value=False):
                    dlg = SettingsDialog(db)
                dlg.show()
                dlg.cat_list.setCurrentRow(1)
                self.app.processEvents()
                for chk in dlg.findChildren(QCheckBox):
                    if chk.isVisibleTo(dlg):
                        self.assertIsNone(re.search(r"(?<!&)&(?!&)", chk.text()))
                for btn in dlg.findChildren(QPushButton):
                    if btn.isVisibleTo(dlg):
                        self.assertIsNone(re.search(r"(?<!&)&(?!&)", btn.text()))
                        self.assertGreaterEqual(btn.width(), btn.sizeHint().width() - 4)
                dlg.close()

            bv = BackupView()
            bv.show()
            tb = bv.tabs.tabBar()
            for idx in range(tb.count()):
                self.assertIsNone(re.search(r"(?<!&)&(?!&)", tb.tabText(idx)))
            bv.close()

            with patch("treibwerk.ui.main_window.detect_game_components", return_value=[]):
                win = MainWindow(auto_scan=False, audit_db=db)
            win.inventory = SystemInventory()
            win._on_request_save_snapshot()
            self.assertEqual(len(db.get_driver_snapshots()), 1)
            win.close()


if __name__ == "__main__":
    unittest.main()
