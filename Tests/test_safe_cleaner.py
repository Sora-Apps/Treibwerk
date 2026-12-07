"""Tests für die direkte Treiberbereinigung (Ausschluss: Monitore, Drucker, Tastatur, Maus)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from treibwerk.core.backup_vault import restore_backup, verify_backup_integrity
from treibwerk.core.safe_cleaner import (
    assess_driverstore_cleanup,
    execute_safe_cleanup,
    get_excluded_device_category,
)
from treibwerk.core.scanner import SystemInventory
from treibwerk.models import (
    CleanupSafetyState,
    DeviceInfo,
    DriverPackage,
    MatchingDriverEntry,
)
from treibwerk.utils.audit_db import AuditDatabase


def _make_pkg(
    pub: str,
    orig: str,
    ver: str,
    cls_name: str = "Display",
    cls_guid: str = "{4d36e968-e325-11ce-bfc1-08002be10318}",
    provider: str = "NVIDIA",
    files: list[str] | None = None,
    size_bytes: int = 100 * 1024 * 1024,
) -> DriverPackage:
    return DriverPackage(
        published_name=pub,
        original_name=orig,
        provider_name=provider,
        class_name=cls_name,
        class_guid=cls_guid,
        driver_version=ver,
        driver_date="2026-10-01",
        signer_name="Microsoft Windows Hardware Compatibility Publisher",
        files=files or [],
        size_bytes=size_bytes,
        whql_verified_hint=True,
    )


class TestDirectDriverCleaner(unittest.TestCase):
    def _build_mock_inventory(self) -> SystemInventory:
        inv = SystemInventory()
        inv.boot_system_services = {"nvme_boot.sys": "stornvme (Boot-Start)"}

        # 1. Aktiver GPU-Treiber -> CLEANABLE_ACTIVE (keine Schutzsperre mehr!)
        p_active = _make_pkg("oem14.inf", "nvrfi.inf", "32.0.16.2140")
        # 2. Veralteter GPU-Treiber -> SAFE_SUPERSEDED
        p_old = _make_pkg("oem31.inf", "nvrfi.inf", "32.0.16.2135")
        # 3. Getrenntes USB-Headset -> CLEANABLE_DISCONNECTED
        p_disc = _make_pkg(
            "oem20.inf",
            "usbheadset.inf",
            "1.2.0.0",
            cls_name="MEDIA",
            cls_guid="{4d36e96c-e325-11ce-bfc1-08002be10318}",
            provider="Logitech",
        )
        # 4. Boot-Service-Treiber (NVMe) -> CLEANABLE_ACTIVE (nicht fälschlich als Verwaist!)
        p_boot = _make_pkg(
            "oem5.inf",
            "nvme.inf",
            "2.0.0.0",
            cls_name="SCSIAdapter",
            cls_guid="{4d36e97b-e325-11ce-bfc1-08002be10318}",
            provider="Samsung",
            files=["nvme_boot.sys"],
        )
        # 5. Chipsatz (System) -> SAFE_ORPHANED (bereinigbar)
        p_sys = _make_pkg(
            "oem9.inf",
            "chipset_extra.inf",
            "1.0.0.0",
            cls_name="System",
            cls_guid="{4d36e97d-e325-11ce-bfc1-08002be10318}",
            provider="AMD",
        )
        # 6. Verwaistes Audio-Paket -> SAFE_ORPHANED
        p_audio = _make_pkg(
            "oem41.inf",
            "oldaudio.inf",
            "6.0.0.0",
            cls_name="MEDIA",
            cls_guid="{4d36e96c-e325-11ce-bfc1-08002be10318}",
            provider="Realtek",
        )

        # 7-11. Ausgeschlossene Klassen: Monitor, Drucker, PrintQueue, Tastatur, Maus
        p_monitor = _make_pkg(
            "oem50.inf",
            "lgmon.inf",
            "1.0.0.0",
            cls_name="Monitor",
            cls_guid="{4d36e96e-e325-11ce-bfc1-08002be10318}",
            provider="LG",
        )
        p_printer = _make_pkg(
            "oem51.inf",
            "hpprint.inf",
            "4.0.0.0",
            cls_name="Printer",
            cls_guid="{4d36e979-e325-11ce-bfc1-08002be10318}",
            provider="HP",
        )
        p_printq = _make_pkg(
            "oem52.inf",
            "printq.inf",
            "1.0.0.0",
            cls_name="PrintQueue",
            cls_guid="{1ed2bbf9-11f0-4084-b21f-ad83a8e6dcdc}",
            provider="Canon",
        )
        p_keyboard = _make_pkg(
            "oem53.inf",
            "kbdhid.inf",
            "2.0.0.0",
            cls_name="Keyboard",
            cls_guid="{4d36e96b-e325-11ce-bfc1-08002be10318}",
            provider="Cherry",
        )
        p_mouse = _make_pkg(
            "oem54.inf",
            "mouhid.inf",
            "3.0.0.0",
            cls_name="Mouse",
            cls_guid="{4d36e96f-e325-11ce-bfc1-08002be10318}",
            provider="Logitech",
        )

        # 12. Paket mit generischer Klasse, das aber über ein verbundenes Gerät an eine Maus gebunden ist
        p_bound_mouse = _make_pkg(
            "oem55.inf",
            "razer_hid.inf",
            "1.1.0.0",
            cls_name="HIDClass",
            cls_guid="{745a17a0-74d3-11d0-b6fe-00a0c90f57da}",
            provider="Razer",
        )

        inv.oem_packages = [
            p_active,
            p_old,
            p_disc,
            p_boot,
            p_sys,
            p_audio,
            p_monitor,
            p_printer,
            p_printq,
            p_keyboard,
            p_mouse,
            p_bound_mouse,
        ]

        inv.connected_devices = [
            DeviceInfo(
                instance_id=r"PCI\VEN_10DE&DEV_2704\001",
                description="NVIDIA GeForce RTX 4080",
                class_name="Display",
                class_guid="{4d36e968-e325-11ce-bfc1-08002be10318}",
                manufacturer="NVIDIA",
                status="Started",
                is_connected=True,
                problem_code=0,
                driver_name="oem14.inf",
                driver_version="32.0.16.2140",
                matching_drivers=[
                    MatchingDriverEntry(
                        "oem14.inf",
                        "nvrfi.inf",
                        "NVIDIA",
                        "Display",
                        "{4d36e968-e325-11ce-bfc1-08002be10318}",
                        "32.0.16.2140",
                        "2026-11-21",
                        "WHQL",
                        "PCI\\VEN_10DE",
                        "00CF0001",
                        "BestRanked/Installed",
                    ),
                    MatchingDriverEntry(
                        "oem31.inf",
                        "nvrfi.inf",
                        "NVIDIA",
                        "Display",
                        "{4d36e968-e325-11ce-bfc1-08002be10318}",
                        "32.0.16.2135",
                        "2026-11-19",
                        "WHQL",
                        "PCI\\VEN_10DE",
                        "00CF0001",
                        "Outranked",
                    ),
                ],
            ),
            DeviceInfo(
                instance_id=r"HID\VID_1532&PID_0099\003",
                description="Razer Gaming Mouse",
                class_name="Mouse",
                class_guid="{4d36e96f-e325-11ce-bfc1-08002be10318}",
                manufacturer="Razer",
                status="Started",
                is_connected=True,
                problem_code=0,
                driver_name="oem55.inf",
            ),
        ]
        inv.disconnected_devices = [
            DeviceInfo(
                instance_id=r"USB\VID_046D&PID_0A89\002",
                description="Abgestecktes USB-Headset",
                class_name="MEDIA",
                class_guid="{4d36e96c-e325-11ce-bfc1-08002be10318}",
                manufacturer="Logitech",
                status="Disconnected",
                is_connected=False,
                driver_name="oem20.inf",
            )
        ]
        return inv

    def test_classification_excludes_only_monitor_printer_keyboard_mouse(self) -> None:
        inv = self._build_mock_inventory()
        assessments = {a.package.published_name: a for a in assess_driverstore_cleanup(inv)}

        # Alle nicht ausgeschlossenen OEM-Pakete sind bereinigbar (auch aktiv, getrennt, boot, system)
        self.assertEqual(assessments["oem14.inf"].safety_state, CleanupSafetyState.CLEANABLE_ACTIVE)
        self.assertTrue(assessments["oem14.inf"].eligible_for_cleanup)
        self.assertFalse(assessments["oem14.inf"].hard_locked)

        self.assertEqual(assessments["oem31.inf"].safety_state, CleanupSafetyState.SAFE_SUPERSEDED)
        self.assertTrue(assessments["oem31.inf"].eligible_for_cleanup)

        self.assertEqual(assessments["oem20.inf"].safety_state, CleanupSafetyState.CLEANABLE_DISCONNECTED)
        self.assertTrue(assessments["oem20.inf"].eligible_for_cleanup)

        self.assertEqual(assessments["oem5.inf"].safety_state, CleanupSafetyState.LOCKED_BOOT_SERVICE)
        self.assertFalse(assessments["oem5.inf"].eligible_for_cleanup)
        self.assertTrue(assessments["oem5.inf"].hard_locked)
        self.assertIn("Boot-/Systemdienst", assessments["oem5.inf"].reason_title)

        self.assertEqual(assessments["oem9.inf"].safety_state, CleanupSafetyState.SAFE_ORPHANED)
        self.assertTrue(assessments["oem9.inf"].eligible_for_cleanup)

        self.assertEqual(assessments["oem41.inf"].safety_state, CleanupSafetyState.SAFE_ORPHANED)
        self.assertTrue(assessments["oem41.inf"].eligible_for_cleanup)

        # Monitor, Drucker, PrintQueue, Tastatur, Maus und gebundene Maus sind ausgeschlossen
        for excluded_inf in ("oem50.inf", "oem51.inf", "oem52.inf", "oem53.inf", "oem54.inf", "oem55.inf"):
            self.assertEqual(assessments[excluded_inf].safety_state, CleanupSafetyState.EXCLUDED_PERIPHERAL)
            self.assertFalse(assessments[excluded_inf].eligible_for_cleanup)
            self.assertTrue(assessments[excluded_inf].hard_locked)
            self.assertEqual(assessments[excluded_inf].reclaimable_bytes, 0)

        self.assertEqual(get_excluded_device_category(assessments["oem50.inf"].package), "Monitor")
        self.assertEqual(get_excluded_device_category(assessments["oem51.inf"].package), "Drucker")
        self.assertEqual(get_excluded_device_category(assessments["oem53.inf"].package), "Tastatur")
        self.assertEqual(get_excluded_device_category(assessments["oem54.inf"].package), "Maus")

    def test_direct_cleanup_without_lock_or_token_and_blocks_excluded(self) -> None:
        inv = self._build_mock_inventory()
        assessments = {a.package.published_name: a for a in assess_driverstore_cleanup(inv)}
        deleted_calls: list[str] = []

        def fake_deleter(inf: str):
            deleted_calls.append(inf)
            return 0, "OK", ""

        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            res = execute_safe_cleanup(
                [
                    assessments["oem14.inf"],
                    assessments["oem31.inf"],
                    assessments["oem50.inf"],  # Monitor -> ausgeschlossen
                    assessments["oem51.inf"],  # Drucker -> ausgeschlossen
                    assessments["oem53.inf"],  # Tastatur -> ausgeschlossen
                    assessments["oem54.inf"],  # Maus -> ausgeschlossen
                ],
                dry_run=False,
                audit_db=db,
                deleter_fn=fake_deleter,
            )
            self.assertEqual(deleted_calls, ["oem14.inf", "oem31.inf"])
            self.assertEqual(res.removed_packages, ["oem14.inf", "oem31.inf"])
            self.assertEqual(len(res.skipped_or_blocked), 4)
            self.assertEqual(res.errors, [])

    def test_pnputil_force_uninstall_command_and_reboot_3010(self) -> None:
        inv = self._build_mock_inventory()
        assessments = {a.package.published_name: a for a in assess_driverstore_cleanup(inv)}
        calls: list[list[str]] = []

        def fake_run_cmd(cmd: list[str], timeout: int = 90):
            calls.append(cmd)
            return 3010, "Reboot required", ""

        with tempfile.TemporaryDirectory() as td:
            db = AuditDatabase(Path(td) / "audit.db")
            with (
                patch("treibwerk.core.safe_cleaner.is_admin", return_value=True),
                patch("treibwerk.core.safe_cleaner.run_cmd", side_effect=fake_run_cmd),
            ):
                res = execute_safe_cleanup(
                    [assessments["oem31.inf"]],
                    dry_run=False,
                    force_uninstall=True,
                    audit_db=db,
                )

            self.assertEqual(
                calls,
                [["pnputil.exe", "/delete-driver", "oem31.inf", "/uninstall", "/force"]],
            )
            self.assertEqual(res.removed_packages, ["oem31.inf"])
            self.assertTrue(res.reboot_required)
            self.assertEqual(res.errors, [])

    def test_companion_monitor_keyboard_mouse_and_eset_boot_service(self) -> None:
        inv = SystemInventory()
        inv.boot_system_services = {
            "eelam.sys": "eelam (Boot-Start)",
            "edevmon.sys": "edevmon (System-Start)",
        }

        p_lg_mon = _make_pkg(
            "oem29.inf",
            "lgmonitorappsoftwarecomponent.inf",
            "2.0.2026.819",
            cls_name="SoftwareComponent",
            cls_guid="{5c4c3332-344d-483c-8739-259e934c9cc8}",
            provider="LG Electronics",
        )
        p_logi = _make_pkg(
            "oem16.inf",
            "logi_lamparray_usb.inf",
            "1.104.7627",
            cls_name="USB",
            cls_guid="{36fc9e60-c465-11cf-8056-444553540000}",
            provider="Logitech",
        )
        p_eset_eelam = _make_pkg(
            "oem1.inf",
            "eelam.inf",
            "10.0.19.0",
            cls_name="Unknown",
            cls_guid="",
            provider="ESET, spol. s r.o.",
            files=["eelam.sys"],
        )
        p_eset_edevmon = _make_pkg(
            "oem30.inf",
            "edevmon.inf",
            "10.70.10.0",
            cls_name="Unknown",
            cls_guid="",
            provider="ESET, spol. s r.o.",
            files=["edevmon.sys"],
        )
        inv.oem_packages = [p_lg_mon, p_logi, p_eset_eelam, p_eset_edevmon]
        inv.connected_devices = [
            DeviceInfo(
                instance_id=r"SWD\DRIVERENUM\LGMON",
                description="LG Monitor Support Application",
                class_name="SoftwareComponent",
                class_guid="{5c4c3332-344d-483c-8739-259e934c9cc8}",
                manufacturer="LG",
                status="Started",
                driver_name="oem29.inf",
            ),
            DeviceInfo(
                instance_id=r"USB\VID_046D&PID_C08B\1",
                description="G213, G502 HERO",
                class_name="USB",
                class_guid="{36fc9e60-c465-11cf-8056-444553540000}",
                manufacturer="Logitech",
                status="Started",
                driver_name="oem16.inf",
            ),
        ]

        assessments = {a.package.published_name: a for a in assess_driverstore_cleanup(inv)}
        self.assertEqual(assessments["oem29.inf"].safety_state, CleanupSafetyState.EXCLUDED_PERIPHERAL)
        self.assertFalse(assessments["oem29.inf"].eligible_for_cleanup)
        self.assertEqual(assessments["oem16.inf"].safety_state, CleanupSafetyState.EXCLUDED_PERIPHERAL)
        self.assertFalse(assessments["oem16.inf"].eligible_for_cleanup)

        # ESET Boot-/System-Dienste (inkl. edevmon, das "mon" im Namen hat) -> LOCKED_BOOT_SERVICE (geschützt, nicht Monitor & nicht Verwaist!)
        self.assertEqual(assessments["oem1.inf"].safety_state, CleanupSafetyState.LOCKED_BOOT_SERVICE)
        self.assertFalse(assessments["oem1.inf"].eligible_for_cleanup)
        self.assertEqual(assessments["oem30.inf"].safety_state, CleanupSafetyState.LOCKED_BOOT_SERVICE)
        self.assertFalse(assessments["oem30.inf"].eligible_for_cleanup)

    def test_active_chipset_tpm_antivirus_and_wlan_are_protected_while_orphaned_remains_cleanable(self) -> None:
        inv = SystemInventory()
        p_sys_act = _make_pkg("oem10.inf", "amdgpio.inf", "2.0.0.1", cls_name="System", cls_guid="{4d36e97d-e325-11ce-bfc1-08002be10318}", provider="AMD")
        p_tpm = _make_pkg("oem11.inf", "amdpsp.inf", "5.0.0.1", cls_name="SecurityDevices", cls_guid="{d94ee5d8-d189-4994-83d2-f68d7d41b0e6}", provider="AMD")
        p_av = _make_pkg("oem12.inf", "eamonm.inf", "10.0.0.1", cls_name="AntiVirus", cls_guid="", provider="ESET")
        p_net = _make_pkg("oem13.inf", "mtkwl6ex.inf", "3.3.0.1", cls_name="Net", cls_guid="{4d36e972-e325-11ce-bfc1-08002be10318}", provider="MediaTek")
        p_sys_orp = _make_pkg("oem14.inf", "smbusamd.inf", "1.0.0.0", cls_name="System", cls_guid="{4d36e97d-e325-11ce-bfc1-08002be10318}", provider="AMD")

        inv.oem_packages = [p_sys_act, p_tpm, p_av, p_net, p_sys_orp]
        inv.connected_devices = [
            DeviceInfo("PCI\\1", "AMD GPIO", "System", "{4d36e97d-e325-11ce-bfc1-08002be10318}", "AMD", "Started", driver_name="oem10.inf"),
            DeviceInfo("PCI\\2", "AMD PSP 11.0", "SecurityDevices", "{d94ee5d8-d189-4994-83d2-f68d7d41b0e6}", "AMD", "Started", driver_name="oem11.inf"),
            DeviceInfo("ROOT\\3", "ESET Real-time Scanner", "AntiVirus", "", "ESET", "Started", driver_name="oem12.inf"),
            DeviceInfo("PCI\\4", "MediaTek Wi-Fi 6E", "Net", "{4d36e972-e325-11ce-bfc1-08002be10318}", "MediaTek", "Started", driver_name="oem13.inf"),
        ]

        assessments = {a.package.published_name: a for a in assess_driverstore_cleanup(inv)}
        for locked_inf in ("oem10.inf", "oem11.inf", "oem12.inf", "oem13.inf"):
            self.assertEqual(assessments[locked_inf].safety_state, CleanupSafetyState.LOCKED_CRITICAL_ONLY)
            self.assertFalse(assessments[locked_inf].eligible_for_cleanup)
            self.assertTrue(assessments[locked_inf].hard_locked)

        # Verwaistes System-Paket bleibt weiterhin bereinigbar
        self.assertEqual(assessments["oem14.inf"].safety_state, CleanupSafetyState.SAFE_ORPHANED)
        self.assertTrue(assessments["oem14.inf"].eligible_for_cleanup)

        deleted: list[str] = []
        res = execute_safe_cleanup(
            list(assessments.values()),
            dry_run=False,
            deleter_fn=lambda inf: (deleted.append(inf) or (0, "OK", "")),
        )
        self.assertEqual(deleted, ["oem14.inf"])
        self.assertEqual(len(res.skipped_or_blocked), 4)


if __name__ == "__main__":
    unittest.main()
