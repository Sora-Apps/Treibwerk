from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication, QCheckBox, QLabel, QPushButton

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Quellcode"))

from treibwerk.core.backup_vault import (
    build_sha256_manifest,
    create_inbox_fallback_record,
    delete_backup_entry,
    record_backup_replacement,
    resolve_broken_oem_infs_for_backup,
    rollback_to_backup,
)
from treibwerk.core.safe_installer import (
    InstallSessionResult,
    _link_backups_with_installed_driver,
    scan_oem_driver_packages,
)
from treibwerk.core.scanner import SystemInventory
from treibwerk.core.update_engine import search_wua_driver_updates
from treibwerk.models import AuditEvent, BackupEntry, DeviceInfo, RollbackResult, TransferProgress
from treibwerk.ui.dialogs import ManualDriverBackupDialog, RollbackConfirmDialog
from treibwerk.ui.main_window import MainWindow
from treibwerk.ui.views.backup_view import BackupView
from treibwerk.ui.views.updates_view import UpdatesView
from treibwerk.utils.audit_db import AuditDatabase


def _make_signed_backup_dir(root: Path, inf_name: str = "netwtw08.inf") -> tuple[Path, dict[str, str]]:
    bdir = root / "bkp_wlan"
    bdir.mkdir(parents=True, exist_ok=True)
    (bdir / inf_name).write_text("[Version]\nSignature=$WINDOWS NT$\n", encoding="utf-8")
    (bdir / "netwtw08.sys").write_bytes(b"MZ_FAKE_SYS")
    manifest, _cnt, _sz = build_sha256_manifest(bdir)
    (bdir / "backup_manifest.json").write_text(
        json.dumps({"sha256_manifest": manifest}, indent=2),
        encoding="utf-8",
    )
    return bdir, manifest


class TestRollbackVault(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setFont(QFont("Segoe UI", 9))

    def test_audit_db_legacy_migration_and_update_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "legacy.db"
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                """
                CREATE TABLE backups (
                    backup_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    backup_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    backup_path TEXT NOT NULL,
                    published_inf TEXT DEFAULT '',
                    original_inf TEXT DEFAULT '',
                    device_name TEXT DEFAULT '',
                    device_instance_id TEXT DEFAULT '',
                    driver_version TEXT DEFAULT '',
                    provider TEXT DEFAULT '',
                    file_count INTEGER DEFAULT 0,
                    total_size_bytes INTEGER DEFAULT 0,
                    sha256_manifest TEXT DEFAULT '{}',
                    emergency_script_path TEXT DEFAULT '',
                    restored_at TEXT DEFAULT '',
                    notes TEXT DEFAULT ''
                )
                """
            )
            conn.execute(
                "INSERT INTO backups (backup_id, created_at, backup_type, label, backup_path, published_inf) VALUES (?, ?, ?, ?, ?, ?)",
                ("BKP-OLD", "2026-12-01T10:00:00", "PRE_INSTALL_AUTO", "Intel Wi-Fi", "C:/x", "oem12.inf"),
            )
            conn.commit()
            conn.close()

            db = AuditDatabase(db_path)
            db.update_backup_replacement(
                "BKP-OLD",
                ["OEM55.INF", "oem55.inf", "netwtw08.inf", "invalid;cmd"],
                replaced_by_version="23.100.0.4",
                replaced_by_title="Intel WLAN 23.100",
            )
            rows = db.get_backups()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].replaced_by_infs, ["oem55.inf"])
            self.assertEqual(rows[0].replaced_by_version, "23.100.0.4")
            self.assertEqual(rows[0].replaced_by_title, "Intel WLAN 23.100")

    def test_resolve_broken_oem_infs_tracked_legacy_and_no_inbox(self) -> None:
        # 1. Tracked replacement + live OEM
        b1 = BackupEntry(
            backup_id="b1",
            created_at="2026-12-07T10:00:00",
            backup_type="PRE_INSTALL_AUTO",
            label="Intel Wi-Fi 6E",
            backup_path="C:/bkp1",
            published_inf="oem12.inf",
            device_name="Intel Wi-Fi 6E AX210",
            device_instance_id=r"PCI\VEN_8086&DEV_2725",
            driver_version="23.60.1.2",
            replaced_by_infs=["oem55.inf"],
        )
        broken, act_drv, act_ver = resolve_broken_oem_infs_for_backup(
            b1,
            device_state_fn=lambda _id: {"driver_name": "oem58.inf", "driver_version": "23.100.0.4"},
        )
        self.assertEqual(broken, ["oem55.inf", "oem58.inf"])
        self.assertEqual(act_drv, "oem58.inf")
        self.assertEqual(act_ver, "23.100.0.4")

        # 2. Legacy backup (no replaced_by_infs) -> detects broken WLAN OEM live
        b_legacy = BackupEntry(
            backup_id="b2",
            created_at="2026-12-01T10:00:00",
            backup_type="PRE_INSTALL_AUTO",
            label="Intel Wi-Fi 6E",
            backup_path="C:/bkp2",
            published_inf="oem12.inf",
            device_name="Intel Wi-Fi 6E AX210",
            device_instance_id=r"PCI\VEN_8086&DEV_2725",
            driver_version="23.60.1.2",
        )
        broken_leg, _, _ = resolve_broken_oem_infs_for_backup(
            b_legacy,
            device_state_fn=lambda _id: {"driver_name": "oem77.inf", "driver_version": "23.110.0.1"},
        )
        self.assertEqual(broken_leg, ["oem77.inf"])

        # 3. Never include inbox .inf names (e.g. netwtw08.inf / input.inf)
        broken_inbox, _, _ = resolve_broken_oem_infs_for_backup(
            b_legacy,
            device_state_fn=lambda _id: {"driver_name": "input.inf", "driver_version": "10.0.26100.1"},
        )
        self.assertEqual(broken_inbox, [])

    def test_rollback_to_backup_sequence_self_protect_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bdir, manifest = _make_signed_backup_dir(root)
            db = AuditDatabase(root / "audit.db")
            entry = BackupEntry(
                backup_id="BKP-1",
                created_at="2026-12-07T10:00:00",
                backup_type="PRE_INSTALL_AUTO",
                label="Intel Wi-Fi 6E AX210",
                backup_path=str(bdir),
                published_inf="oem12.inf",
                device_name="Intel Wi-Fi 6E AX210",
                device_instance_id=r"PCI\VEN_8086&DEV_2725",
                driver_version="23.60.1.2",
                file_count=len(manifest),
                sha256_manifest=manifest,
                replaced_by_infs=["oem55.inf", "oem99.inf"],
            )
            db.save_backup(entry)

            # A) Exact sequence & staged-OEM self-protection (oem99.inf is returned as newly staged -> must NOT be deleted!)
            calls: list[list[str]] = []

            def _cmd_ok(cmd: list[str], _timeout: int) -> tuple[int, str, str]:
                calls.append(cmd)
                if "/add-driver" in cmd and "/install" not in cmd:
                    return 0, "Published Name : oem99.inf", ""
                return 0, "OK", ""

            res = rollback_to_backup(
                entry,
                audit_db=db,
                cmd_fn=_cmd_ok,
                device_state_fn=lambda _id: {
                    "driver_name": "oem99.inf",
                    "driver_version": "23.60.1.2",
                    "problem_code": 0,
                },
                settle_seconds=0.0,
            )
            self.assertTrue(res.success)
            self.assertEqual(res.removed_infs, ["oem55.inf"])
            self.assertEqual(res.staged_infs, ["oem99.inf"])
            self.assertEqual(len(calls), 4)
            self.assertEqual(calls[0][:2], ["pnputil.exe", "/add-driver"])
            self.assertNotIn("/install", calls[0])
            self.assertEqual(calls[1], ["pnputil.exe", "/delete-driver", "oem55.inf", "/uninstall", "/force"])
            self.assertEqual(calls[2][:2], ["pnputil.exe", "/add-driver"])
            self.assertIn("/install", calls[2])
            self.assertEqual(calls[3], ["pnputil.exe", "/scan-devices"])

            # B) Fail-closed on pre-stage failure: zero deletes!
            calls_pre_fail: list[list[str]] = []

            def _cmd_pre_fail(cmd: list[str], _timeout: int) -> tuple[int, str, str]:
                calls_pre_fail.append(cmd)
                return 5, "", "Access denied"

            res_pf = rollback_to_backup(
                entry,
                cmd_fn=_cmd_pre_fail,
                device_state_fn=lambda _id: {"driver_name": "oem55.inf", "driver_version": "23.100.0.4", "problem_code": 0},
                settle_seconds=0.0,
            )
            self.assertFalse(res_pf.success)
            self.assertEqual(len(calls_pre_fail), 1)
            self.assertFalse(any("/delete-driver" in c for c in calls_pre_fail))

            # C) Multi-version peel-off retry on exit code 259
            calls_peel: list[list[str]] = []
            live_seq = iter([
                {"driver_name": "oem55.inf", "driver_version": "23.100.0.4", "problem_code": 0},
                {"driver_name": "oem56.inf", "driver_version": "23.90.0.1", "problem_code": 0},
                {"driver_name": "oem12.inf", "driver_version": "23.60.1.2", "problem_code": 0},
            ])

            def _cmd_peel(cmd: list[str], _timeout: int) -> tuple[int, str, str]:
                calls_peel.append(cmd)
                if "/add-driver" in cmd and "/install" in cmd:
                    inst_calls = sum(1 for c in calls_peel if "/add-driver" in c and "/install" in c)
                    return (259, "No devices updated", "") if inst_calls == 1 else (0, "Installed", "")
                if "/add-driver" in cmd:
                    return 0, "Published Name : oem12.inf", ""
                return 0, "OK", ""

            res_peel = rollback_to_backup(
                entry,
                cmd_fn=_cmd_peel,
                device_state_fn=lambda _id: next(live_seq),
                settle_seconds=0.0,
            )
            self.assertTrue(res_peel.success)
            self.assertIn("oem56.inf", res_peel.removed_infs)

            # D) Fail-closed on SHA-256 mismatch: zero pnputil calls!
            (bdir / "netwtw08.sys").write_bytes(b"TAMPERED")
            calls_tampered: list[list[str]] = []
            res_bad = rollback_to_backup(
                entry,
                cmd_fn=lambda c, t: (calls_tampered.append(c) or (0, "", "")),
                settle_seconds=0.0,
            )
            self.assertFalse(res_bad.success)
            self.assertEqual(calls_tampered, [])

    def test_inbox_fallback_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            dev = DeviceInfo(
                instance_id=r"PCI\VEN_8086&DEV_2725",
                description="Intel Wi-Fi 6E AX210",
                class_name="Net",
                class_guid="{4d36e972-e325-11ce-bfc1-08002be10318}",
                manufacturer="Intel",
                status="Started",
                driver_name="netwtw08.inf",
                driver_version="22.10.0.1",
                is_inbox=True,
            )
            entry = create_inbox_fallback_record(dev, audit_db=db)
            entry.replaced_by_infs = ["oem61.inf"]
            cmds: list[list[str]] = []
            res = rollback_to_backup(
                entry,
                audit_db=db,
                cmd_fn=lambda c, _t: (cmds.append(c) or (0, "OK", "")),
                device_state_fn=lambda _id: {"driver_name": "netwtw08.inf", "driver_version": "22.10.0.1", "problem_code": 0},
                settle_seconds=0.0,
            )
            self.assertTrue(res.success)
            self.assertEqual(res.removed_infs, ["oem61.inf"])
            self.assertEqual(cmds[0], ["pnputil.exe", "/delete-driver", "oem61.inf", "/uninstall", "/force"])
            self.assertEqual(cmds[1], ["pnputil.exe", "/scan-devices"])

    def test_record_backup_replacement_updates_manifest_and_ps1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bdir, manifest = _make_signed_backup_dir(root)
            db = AuditDatabase(root / "audit.db")
            entry = BackupEntry(
                backup_id="BKP-PS1",
                created_at="2026-12-07T10:00:00",
                backup_type="PRE_INSTALL_AUTO",
                label="Intel Wi-Fi",
                backup_path=str(bdir),
                published_inf="oem12.inf",
                file_count=len(manifest),
                sha256_manifest=manifest,
            )
            db.save_backup(entry)
            record_backup_replacement(
                entry,
                ["oem55.inf"],
                replaced_by_version="23.100.0.4",
                replaced_by_title="Intel WLAN Update",
                audit_db=db,
            )
            mdata = json.loads((bdir / "backup_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(mdata["replaced_by_infs"], ["oem55.inf"])
            ps1_txt = (bdir / "EmergencyRollback.ps1").read_text(encoding="utf-8-sig")
            self.assertIn("pnputil.exe /delete-driver 'oem55.inf' /uninstall /force", ps1_txt)
            self.assertIn("pnputil.exe /scan-devices", ps1_txt)

    def test_delete_backup_entry_path_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bkp_root = root / "backups"
            inside = bkp_root / "BKP-GOOD"
            inside.mkdir(parents=True)
            (inside / "a.inf").write_text("x", encoding="utf-8")
            outside = root / "outside_secret"
            outside.mkdir()
            db = AuditDatabase(root / "audit.db")

            with patch("treibwerk.core.backup_vault.get_backup_dir", return_value=bkp_root), \
                 patch("treibwerk.core.backup_vault.get_data_root", return_value=root):
                bad_entry = BackupEntry("bad", "2026-12-07", "SINGLE_DRIVER", "Bad", str(outside))
                ok_bad, _ = delete_backup_entry(bad_entry, audit_db=db)
                self.assertFalse(ok_bad)
                self.assertTrue(outside.is_dir())

                good_entry = BackupEntry("good", "2026-12-07", "SINGLE_DRIVER", "Good", str(inside))
                db.save_backup(good_entry)
                ok_good, _ = delete_backup_entry(good_entry, audit_db=db)
                self.assertTrue(ok_good)
                self.assertFalse(inside.exists())
                self.assertEqual(db.get_backups(), [])

    def test_safe_installer_import_and_link_backups(self) -> None:
        self.assertTrue(callable(scan_oem_driver_packages))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bdir, manifest = _make_signed_backup_dir(root)
            db = AuditDatabase(root / "audit.db")
            bkp = BackupEntry(
                backup_id="BKP-LNK",
                created_at="2026-12-07T10:00:00",
                backup_type="PRE_INSTALL_AUTO",
                label="Intel Wi-Fi",
                backup_path=str(bdir),
                published_inf="oem12.inf",
                device_instance_id=r"PCI\VEN_8086&DEV_2725",
                driver_version="23.60.1.2",
                file_count=len(manifest),
                sha256_manifest=manifest,
            )
            db.save_backup(bkp)
            res = InstallSessionResult(
                success=True,
                pre_install_backups=[bkp],
                installed_oem_infs=["oem88.inf"],
            )
            with patch(
                "treibwerk.core.safe_installer.query_device_active_driver",
                return_value={"driver_name": "oem88.inf", "driver_version": "23.100.0.4"},
            ):
                _link_backups_with_installed_driver(
                    res,
                    installed_title="Intel Wi-Fi 23.100",
                    installed_version="23.100.0.4",
                    audit_db=db,
                )
            loaded = db.get_backups()[0]
            self.assertEqual(loaded.replaced_by_infs, ["oem88.inf"])
            self.assertEqual(loaded.replaced_by_version, "23.100.0.4")

    def test_backup_view_and_rollback_dialogs_ui_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bdir, manifest = _make_signed_backup_dir(Path(td))
            b1 = BackupEntry(
                backup_id="b1",
                created_at="2026-12-07T13:00:00",
                backup_type="PRE_INSTALL_AUTO",
                label="Intel Wi-Fi 6E AX210",
                backup_path=str(bdir),
                published_inf="oem12.inf",
                device_name="Intel Wi-Fi 6E AX210",
                device_instance_id=r"PCI\VEN_8086&DEV_2725",
                driver_version="23.60.1.2",
                provider="Intel",
                file_count=len(manifest),
                sha256_manifest=manifest,
                replaced_by_infs=["oem55.inf"],
                replaced_by_version="23.100.0.4",
            )

            bv = BackupView()
            bv.resize(820, 620)
            bv.show()
            self.assertEqual(bv.tbl_backups.columnCount(), 6)
            self.assertEqual(bv.tbl_backups.horizontalHeaderItem(4).text(), "Gerät")
            self.assertFalse(bv.btn_rollback_backup.isEnabled())

            bv.update_overview([b1], audit_count=1, last_event_time="2026-12-07T13:00:00")
            self.app.processEvents()
            self.assertTrue(bv.btn_rollback_backup.isEnabled())
            self.assertTrue(bv.btn_verify_backup.isEnabled())
            self.assertEqual(bv.tbl_backups.item(0, 3).text(), "oem55.inf · v23.100.0.4")
            self.assertEqual(bv.tbl_backups.item(0, 4).text(), "Intel Wi-Fi 6E AX210")
            self.assertGreaterEqual(bv.tbl_backups.columnWidth(4), 120)

            emitted: list[BackupEntry] = []
            bv.request_rollback_backup.connect(emitted.append)
            bv.btn_rollback_backup.click()
            self.assertEqual(len(emitted), 1)
            self.assertEqual(emitted[0].backup_id, "b1")

            bv.set_theme_mode("light")
            bv.set_audit_events([
                AuditEvent(1, "2026-12-07T13:24:22", "ROLLBACK", "SUCCESS", "Treiber-Rollback", "Intel Wi-Fi", "OK"),
            ])
            csv_target = Path(td) / "audit_out.csv"
            with patch("treibwerk.ui.views.backup_view.QFileDialog.getSaveFileName", return_value=(str(csv_target), "")), \
                 patch("treibwerk.ui.views.backup_view.QMessageBox.information"):
                bv._export_audit_csv()
            self.assertTrue(csv_target.is_file())
            self.assertIn("Treiber-Rollback", csv_target.read_text(encoding="utf-8-sig"))
            bv.close()

            # RollbackConfirmDialog & ManualDriverBackupDialog audit (no stray &, no clipping)
            dlg_rb = RollbackConfirmDialog(b1, ["oem55.inf"], active_driver_now="oem55.inf", active_version_now="23.100.0.4")
            dlg_rb.show()
            self.app.processEvents()
            for btn in dlg_rb.findChildren(QPushButton):
                txt = btn.text()
                cleaned = txt.replace("&&", "")
                self.assertNotIn("&", cleaned, msg=f"Unescaped & in button {txt!r}")
                self.assertGreaterEqual(btn.width(), btn.sizeHint().width() - 4)
            dlg_rb.chk_ignore_device.setChecked(True)
            self.assertTrue(dlg_rb.ignore_device_after)
            dlg_rb.close()

            dev_oem = DeviceInfo(
                instance_id=r"PCI\VEN_8086&DEV_2725",
                description="Intel Wi-Fi 6E AX210",
                class_name="Net",
                class_guid="{4d36e972-e325-11ce-bfc1-08002be10318}",
                manufacturer="Intel",
                status="Started",
                driver_name="oem12.inf",
                driver_version="23.60.1.2",
                driver_provider="Intel",
            )
            dlg_man = ManualDriverBackupDialog([dev_oem])
            dlg_man.show()
            self.app.processEvents()
            self.assertEqual(dlg_man.tbl_devices.rowCount(), 1)
            dlg_man._accept_selected()
            self.assertEqual(dlg_man.selected_device.driver_name, "oem12.inf")
            dlg_man.close()

    def test_v121_transfer_banner_reset_and_wua_disconnected_filter(self) -> None:
        uv = UpdatesView()
        uv.show()
        uv.set_candidates([], "Erster Scan")
        uv.update_transfer_progress(
            TransferProgress(
                phase="DONE",
                current_file_index=3,
                total_files=3,
                downloaded_files=3,
                installed_files=3,
                status_text="Installation abgeschlossen",
            )
        )
        self.app.processEvents()
        self.assertTrue(uv.transfer_card.isVisible())
        self.assertIn("Installation abgeschlossen", uv.lbl_tf_detail.text())

        # Sichtbares Transfer-Banner darf bei set_candidates nicht mit Scan-Text überschrieben werden
        uv.set_candidates([], "4 WHQL-Update(s) gefunden")
        self.app.processEvents()
        self.assertIn("Installation abgeschlossen", uv.lbl_tf_detail.text())

        # Neuer Scan muss das alte Transfer-Banner sauber zurücksetzen und ausblenden
        uv.set_busy(True, "Scanne...", mode="scan")
        self.app.processEvents()
        self.assertFalse(uv.transfer_card.isVisible())
        self.assertEqual(uv.pb_transfer.value(), 0)
        self.assertEqual(uv.lbl_tf_detail.text(), "")
        uv.set_busy(False, mode="scan")
        uv.close()

        # WUA-Filter: Abgezogene / nicht verbundene USB-Geräte dürfen nicht endlos angeboten werden
        inv = SystemInventory(
            connected_devices=[
                DeviceInfo(
                    instance_id=r"HID\VID_046D&PID_C539\1",
                    description="USB-Eingabegerät",
                    class_name="HIDClass",
                    class_guid="{745a17a0-74d3-11d0-b6fe-00a0c90f57da}",
                    manufacturer="Logitech",
                    status="Started",
                    driver_version="1.0.0.1",
                    driver_date="2025-01-01",
                    hardware_ids=[r"HID\VID_046D&PID_C539"],
                )
            ],
            disconnected_devices=[
                DeviceInfo(
                    instance_id=r"USB\VID_1A86&PID_7523\5&1",
                    description="USB-SERIAL CH340",
                    class_name="Ports",
                    class_guid="",
                    manufacturer="wch.cn",
                    status="Disconnected",
                    is_connected=False,
                    hardware_ids=[r"USB\VID_1A86&PID_7523"],
                )
            ],
        )
        fake_wua = {
            "count": 3,
            "items": [
                {
                    "update_id": "u-hid",
                    "title": "Logitech HID 2.0.0.1",
                    "driver_class": "HIDClass",
                    "manufacturer": "Logitech",
                    "model": "USB-Eingabegerät",
                    "provider": "Logitech",
                    "hwid": r"HID\VID_046D&PID_C539",
                    "ver_date": "2026-07-06",
                    "size_bytes": 500000,
                },
                {
                    "update_id": "u-ch340",
                    "title": "wch.cn - Ports - 3.9.2024.9",
                    "driver_class": "Ports",
                    "manufacturer": "wch.cn",
                    "model": "USB-SERIAL CH340",
                    "provider": "wch.cn",
                    "hwid": r"USB\VID_1A86&PID_7523",
                    "ver_date": "2024-09-16",
                    "size_bytes": 200000,
                },
                {
                    "update_id": "u-samsung",
                    "title": "SAMSUNG Electronics Co., Ltd. - Modem - 2.19.0.0",
                    "driver_class": "Modem",
                    "manufacturer": "SAMSUNG",
                    "model": "SAMSUNG_Android",
                    "provider": "SAMSUNG",
                    "hwid": r"USB\VID_04E8&PID_6860",
                    "ver_date": "2026-04-08",
                    "size_bytes": 300000,
                },
            ],
        }
        with patch("treibwerk.core.update_engine.run_powershell_json", return_value=(0, fake_wua, "")):
            cands, _msg = search_wua_driver_updates(inventory=inv)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].update_id, "u-hid")

    def test_main_window_rollback_delete_and_manual_backup_no_crash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bdir, manifest = _make_signed_backup_dir(root)
            db = AuditDatabase(root / "audit.db")
            entry = BackupEntry(
                backup_id="BKP-MW-1",
                created_at="2026-12-07T21:48:49",
                backup_type="PRE_INSTALL_AUTO",
                label="Vor Update: MediaTek Wi-Fi 6E MT7922 (oem2.inf)",
                backup_path=str(bdir),
                published_inf="oem2.inf",
                device_name="MediaTek Wi-Fi 6E MT7922",
                device_instance_id=r"PCI\VEN_14C3&DEV_0616",
                driver_version="3.3.0.918",
                provider="MediaTek, Inc.",
                file_count=len(manifest),
                sha256_manifest=manifest,
                replaced_by_infs=["oem11.inf"],
                replaced_by_version="3.6.0.1434",
            )
            db.save_backup(entry)

            with patch("treibwerk.ui.main_window.detect_game_components", return_value=[]):
                win = MainWindow(auto_scan=False, audit_db=db)
            try:
                self.assertFalse(win._scan_busy)
                self.assertEqual(win.backup_view.tbl_backups.rowCount(), 1)
                self.assertEqual(win.backup_view.tbl_backups.item(0, 4).text(), "MediaTek Wi-Fi 6E MT7922")

                # 1) Klick auf "Treiber zurücksetzen" mit Abbruch im Dialog darf nicht abstürzen
                with patch(
                    "treibwerk.ui.main_window.resolve_broken_oem_infs_for_backup",
                    return_value=(["oem11.inf"], "oem11.inf", "3.6.0.1434"),
                ), patch(
                    "treibwerk.ui.main_window.RollbackConfirmDialog.exec",
                    return_value=0,
                ):
                    win.backup_view.btn_rollback_backup.click()
                    self.app.processEvents()

                # 2) Bestätigtes Rollback über Hintergrund-Worker (ohne echten pnputil-Aufruf)
                rb_ok = RollbackResult(
                    success=True,
                    needs_reboot=False,
                    removed_infs=["oem11.inf"],
                    active_driver_after="oem2.inf",
                    active_version_after="3.3.0.918",
                    summary="Vorheriger Treiber v3.3.0.918 erfolgreich wiederhergestellt.",
                )
                with patch(
                    "treibwerk.ui.main_window.resolve_broken_oem_infs_for_backup",
                    return_value=(["oem11.inf"], "oem11.inf", "3.6.0.1434"),
                ), patch(
                    "treibwerk.ui.main_window.RollbackConfirmDialog.exec",
                    return_value=1,
                ), patch(
                    "treibwerk.ui.main_window.is_admin",
                    return_value=True,
                ), patch(
                    "treibwerk.ui.main_window.rollback_to_backup",
                    return_value=rb_ok,
                ) as mock_rb, patch.object(
                    win, "_refresh_driverstore_after_cleanup"
                ) as mock_refresh, patch(
                    "treibwerk.ui.main_window.QMessageBox.information"
                ) as mock_info:
                    win.backup_view.btn_rollback_backup.click()
                    deadline = time.monotonic() + 5.0
                    while (win._transfer_busy or win._workers) and time.monotonic() < deadline:
                        self.app.processEvents()
                        time.sleep(0.01)
                    self.app.processEvents()

                    self.assertTrue(mock_rb.called)
                    self.assertTrue(mock_refresh.called)
                    self.assertTrue(mock_info.called)
                    self.assertFalse(win._transfer_busy)

                # 3) Löschen & Manuelle Sicherung prüfen ebenfalls _scan_busy ohne AttributeError
                from PyQt6.QtWidgets import QMessageBox
                with patch("treibwerk.ui.main_window.QMessageBox.question", return_value=QMessageBox.StandardButton.No):
                    win._on_request_delete_backup(entry)

                win.inventory = SystemInventory()
                with patch("treibwerk.ui.main_window.ManualDriverBackupDialog.exec", return_value=0):
                    win._on_request_manual_backup()
            finally:
                for w in list(win._workers):
                    w.wait(2000)
                win.close()
                self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
