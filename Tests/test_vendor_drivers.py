"""Tests für direkte NVIDIA- und AMD-WHQL-Treibererkennung, Domain-Whitelist & Signaturprüfung."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import io
import json

from treibwerk.core.scanner import SystemInventory, scan_system_inventory
from treibwerk.core.update_engine import is_microsoft_nvidia_or_amd_driver
from treibwerk.core.vendor_drivers import (
    _extract_amd_release_date,
    _select_newest_amd_exe,
    is_official_vendor_url,
    match_nvidia_gpu_ids,
    parse_vendor_date,
    search_amd_direct_updates,
    search_nvidia_direct_updates,
    verify_vendor_installer_exe,
    windows_ver_to_nvidia_ver,
)
from treibwerk.models import DeviceInfo, UpdateCandidate


class TestVendorDrivers(unittest.TestCase):
    def test_windows_to_nvidia_version_conversion(self) -> None:
        self.assertEqual(windows_ver_to_nvidia_ver("32.0.16.2140"), "621.40")
        self.assertEqual(windows_ver_to_nvidia_ver("32.0.15.6636"), "566.36")
        self.assertEqual(windows_ver_to_nvidia_ver("31.0.15.3623"), "536.23")

    def test_official_vendor_url_whitelist_blocks_spoofing(self) -> None:
        self.assertTrue(
            is_official_vendor_url(
                "https://de.download.nvidia.com/Windows/621.47/621.47-desktop-win10-win11-64bit-international-dch-whql.exe",
                "NVIDIA",
            )
        )
        self.assertTrue(
            is_official_vendor_url("https://drivers.amd.com/drivers/amd_chipset_software_8.11.26.148.exe", "AMD")
        )
        # HTTP oder fremde/gefälschte Domains müssen strikt blockiert werden!
        self.assertFalse(is_official_vendor_url("http://de.download.nvidia.com/file.exe", "NVIDIA"))
        self.assertFalse(is_official_vendor_url("https://download.nvidia.com.evil.example/file.exe", "NVIDIA"))
        self.assertFalse(is_official_vendor_url("https://drivers.amd.com.attacker.net/file.exe", "AMD"))
        self.assertFalse(is_official_vendor_url("https://drivers.amd.com/file.exe", "NVIDIA"))

    def test_microsoft_nvidia_amd_filter(self) -> None:
        c_nv = UpdateCandidate("1", "NVIDIA - Display - 32.0.15.6000", "Windows Update (WUA)", provider="NVIDIA")
        c_amd = UpdateCandidate("2", "Advanced Micro Devices - System - 1.0", "Windows Update (WUA)", matched_hwid=r"PCI\VEN_1022&DEV_1480")
        c_rtk = UpdateCandidate("3", "Realtek Semiconductor Corp. - Net - 11.20", "Windows Update (WUA)", provider="Realtek")
        self.assertTrue(is_microsoft_nvidia_or_amd_driver(c_nv))
        self.assertTrue(is_microsoft_nvidia_or_amd_driver(c_amd))
        self.assertFalse(is_microsoft_nvidia_or_amd_driver(c_rtk))

    def test_nvidia_gpu_name_matching(self) -> None:
        table = [
            ("GeForce RTX 4080", "127", "985"),
            ("GeForce RTX 4080 Laptop GPU", "128", "995"),
            ("GeForce RTX 4090", "127", "984"),
        ]
        self.assertEqual(match_nvidia_gpu_ids("NVIDIA GeForce RTX 4080", table), ("GeForce RTX 4080", "127", "985"))
        self.assertEqual(match_nvidia_gpu_ids("NVIDIA GeForce RTX 4080 Laptop GPU", table), ("GeForce RTX 4080 Laptop GPU", "128", "995"))

    def test_unsigned_vendor_exe_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_exe = Path(td) / "fake_nv.exe"
            fake_exe.write_bytes(b"NOT A SIGNED PE BINARY" * 20)
            ok, msg = verify_vendor_installer_exe(fake_exe, "NVIDIA")
            self.assertFalse(ok)
            self.assertTrue(len(msg) > 0)

    def test_live_nvidia_and_amd_direct_queries(self) -> None:
        inv = scan_system_inventory()
        nv, _ = search_nvidia_direct_updates(inv)
        for c in nv:
            self.assertEqual(c.source, "NVIDIA Direkt (WHQL)")
            self.assertTrue(is_official_vendor_url(c.catalog_download_urls[0], "NVIDIA"))
        amd, _ = search_amd_direct_updates(inv, motherboard_name="ROG STRIX X670E-F GAMING WIFI")
        for c in amd:
            self.assertEqual(c.source, "AMD Direkt (WHQL)")
            self.assertTrue(is_official_vendor_url(c.catalog_download_urls[0], "AMD"))
            self.assertRegex(c.new_date, r"^\d{4}-\d{2}-\d{2}$")

    def test_amd_semantic_version_selection_and_nvidia_newest_whql_only(self) -> None:
        self.assertEqual(parse_vendor_date("2026 Dezember 1"), "2026-12-01")
        self.assertEqual(parse_vendor_date("December 1, 2026"), "2026-12-01")

        amd_html = """
        <article class="driver-download-details">
            <div><strong>Revision Number</strong><p>8.11.26.148</p></div>
            <div><strong>Release Date</strong><p>\n\t2026-12-03\n</p></div>
            <a href="https://drivers.amd.com/drivers/amd_chipset_software_8.11.26.148.exe">Download</a>
        </article>
        """
        self.assertEqual(
            _extract_amd_release_date(amd_html, "https://drivers.amd.com/drivers/amd_chipset_software_8.11.26.148.exe"),
            "2026-12-03",
        )

        # Semantische Sortierung: 8.11.26.148 > 8.9.28.1124 und 25.10.2 > 25.9.1
        picked_chip = _select_newest_amd_exe(
            [
                "https://drivers.amd.com/drivers/amd_chipset_software_8.9.28.1124.exe",
                "https://drivers.amd.com/drivers/amd_chipset_software_8.11.26.148.exe",
            ],
            r"(\d+\.\d+\.\d+\.\d+)",
        )
        self.assertEqual(picked_chip[1], "8.11.26.148")

        picked_gpu = _select_newest_amd_exe(
            [
                "https://drivers.amd.com/drivers/whql-amd-software-adrenalin-edition-25.9.1-win10-win11.exe",
                "https://drivers.amd.com/drivers/whql-amd-software-adrenalin-edition-25.10.2-win10-win11.exe",
            ],
            r"edition-([\d.]+)",
        )
        self.assertEqual(picked_gpu[1], "25.10.2")

        # NVIDIA: wählt aus mehreren Ergebnissen die neueste WHQL-Version (ignoriert Beta & ältere), blockt identische/ältere
        inv = SystemInventory()
        inv.connected_devices = [
            DeviceInfo(
                instance_id=r"PCI\VEN_10DE&DEV_2704\1",
                description="NVIDIA GeForce RTX 4080",
                class_name="Display",
                class_guid="",
                manufacturer="NVIDIA",
                status="Started",
                driver_version="32.0.16.2140",  # 621.40
            )
        ]
        fake_payload = {
            "IDS": [
                {"downloadInfo": {"ID": "1", "Version": "625.00", "IsWHQL": "1", "IsBeta": "1", "ReleaseDateTime": "2026 Dezember 5", "DownloadURL": "https://de.download.nvidia.com/Windows/625.00/beta.exe"}},
                {"downloadInfo": {"ID": "2", "Version": "621.14", "IsWHQL": "1", "IsBeta": "0", "ReleaseDateTime": "2026 November 4", "DownloadURL": "https://de.download.nvidia.com/Windows/621.14/old.exe"}},
                {"downloadInfo": {"ID": "3", "Version": "621.47", "IsWHQL": "1", "IsBeta": "0", "ReleaseDateTime": "2026 Dezember 1", "DownloadURL": "https://de.download.nvidia.com/Windows/621.47/new.exe"}},
            ]
        }

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        with patch("treibwerk.core.vendor_drivers._fetch_nvidia_product_table", return_value=[("GeForce RTX 4080", "127", "985")]), \
             patch("urllib.request.urlopen", return_value=_Resp(json.dumps(fake_payload).encode("utf-8"))):
            cands, _ = search_nvidia_direct_updates(inv)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].new_version, "621.47")
        self.assertEqual(cands[0].new_date, "2026-12-01")

        # Bereits auf 621.47 -> darf NICHT nochmal angeboten werden
        inv.connected_devices[0].driver_version = "32.0.16.2147"
        with patch("treibwerk.core.vendor_drivers._fetch_nvidia_product_table", return_value=[("GeForce RTX 4080", "127", "985")]), \
             patch("urllib.request.urlopen", return_value=_Resp(json.dumps(fake_payload).encode("utf-8"))):
            cands_same, _ = search_nvidia_direct_updates(inv)
        self.assertEqual(cands_same, [])

    def test_native_nvidia_cleanstall_prepare_patch_and_launch(self) -> None:
        from types import SimpleNamespace
        from treibwerk.core import safe_installer
        from treibwerk.core.nvidia_cleanstall import (
            NvidiaCleanstallOptions,
            build_nvidia_setup_args,
            patch_nvidia_setup_cfg,
            select_archive_entries_for_options,
        )
        from treibwerk.models import DeviceInfo, QueuedDriverDownload

        # 1. setup.cfg Manifest-Patching (ohne NvApp -> 3 Manifest-Zeilen entfernt; mit NvApp -> unverändert)
        sample_cfg = (
            "<setup>\n"
            "\t<manifest>\n"
            '\t\t<file name="setup.exe" core="true"/>\n'
            '\t\t<file name="${{EulaHtmlFile}}"/>\n'
            '\t\t<file name="${{FunctionalConsentFile}}"/>\n'
            '\t\t<file name="${{PrivacyPolicyFile}}"/>\n'
            "\t</manifest>\n"
            "</setup>\n"
        )
        with tempfile.TemporaryDirectory() as td:
            cfg_no_app = Path(td) / "setup_noapp.cfg"
            cfg_no_app.write_text(sample_cfg, encoding="utf-8")
            self.assertTrue(patch_nvidia_setup_cfg(cfg_no_app, include_nvapp=False))
            patched = cfg_no_app.read_text(encoding="utf-8")
            self.assertIn('name="setup.exe"', patched)
            self.assertNotIn("EulaHtmlFile", patched)
            self.assertNotIn("FunctionalConsentFile", patched)
            self.assertNotIn("PrivacyPolicyFile", patched)

            cfg_app = Path(td) / "setup_app.cfg"
            cfg_app.write_text(sample_cfg, encoding="utf-8")
            self.assertFalse(patch_nvidia_setup_cfg(cfg_app, include_nvapp=True))
            self.assertIn("EulaHtmlFile", cfg_app.read_text(encoding="utf-8"))

            # 2. Selektive Komponentenauswahl (Minimal vs. Gaming vs. Full)
            avail = {"Display.Driver", "NVI2", "EULA.txt", "ListDevices.txt", "setup.cfg", "setup.exe", "PhysX", "HDAudio", "NvApp", "ShadowPlay", "NvTelemetry"}
            min_entries = select_archive_entries_for_options(NvidiaCleanstallOptions.minimal(), avail)
            self.assertIn("Display.Driver", min_entries)
            self.assertNotIn("PhysX", min_entries)
            self.assertNotIn("NvApp", min_entries)
            self.assertNotIn("NvTelemetry", min_entries)

            gam_entries = select_archive_entries_for_options(NvidiaCleanstallOptions.gaming(), avail)
            self.assertIn("PhysX", gam_entries)
            self.assertIn("HDAudio", gam_entries)
            self.assertNotIn("NvApp", gam_entries)

            full_entries = select_archive_entries_for_options(NvidiaCleanstallOptions.full(), avail)
            self.assertIn("NvApp", full_entries)
            self.assertIn("ShadowPlay", full_entries)
            self.assertNotIn("NvTelemetry", full_entries)

            # 3. Setup-Argumente
            fake_setup = Path(td) / "clean_pkg" / "setup.exe"
            fake_setup.parent.mkdir(parents=True, exist_ok=True)
            fake_setup.write_bytes(b"MZ")
            args = build_nvidia_setup_args(fake_setup, NvidiaCleanstallOptions(clean_install=True, no_reboot=True, unattended_silent=True))
            self.assertEqual(args, [str(fake_setup), "-s", "-noeula", "-nofinish", "-clean", "-noreboot"])

            # 4. install_verified_vendor_exe mit NvidiaCleanstallOptions.minimal()
            local_nvidia_exe = Path(td) / "621.47-desktop-win10-win11-64bit-international-dch-whql.exe"
            local_nvidia_exe.write_bytes(b"MZ")
            cand = UpdateCandidate(
                update_id="nvidia-whql-288995",
                title="GeForce Game Ready-Treiber 621.47 (WHQL)",
                source="NVIDIA Direkt (WHQL)",
                device_name="NVIDIA GeForce RTX 4080",
                driver_class="Display",
            )
            item = QueuedDriverDownload(
                candidate=cand,
                is_vendor_exe=True,
                local_file_path=str(local_nvidia_exe),
                ready_to_install=True,
            )
            gpu_dev = DeviceInfo(
                instance_id=r"PCI\VEN_10DE&DEV_2704\1",
                description="NVIDIA GeForce RTX 4080",
                class_name="Display",
                class_guid="",
                manufacturer="NVIDIA",
                status="Started",
                hardware_ids=[r"PCI\VEN_10DE&DEV_2704"],
            )

            with patch.object(safe_installer, "verify_vendor_installer_exe", return_value=(True, "OK")), \
                 patch.object(safe_installer, "is_admin", return_value=True), \
                 patch.object(safe_installer, "verify_post_install_health", return_value=(True, [])), \
                 patch.object(safe_installer, "scan_oem_driver_packages", return_value=[]), \
                 patch.object(safe_installer, "prepare_clean_nvidia_package", return_value=fake_setup), \
                 patch.object(safe_installer, "apply_nvidia_post_install_tweaks", return_value=["MSI-Modus aktiviert"]) as mock_tw, \
                 patch("treibwerk.core.safe_installer.subprocess.run", return_value=SimpleNamespace(returncode=0)) as mock_run:
                res_tweak = safe_installer.install_verified_vendor_exe(
                    item,
                    [gpu_dev],
                    create_restore_point=False,
                    backup_existing=False,
                    nvidia_cleanstall_options=NvidiaCleanstallOptions.minimal(),
                )
                self.assertTrue(res_tweak.success)
                mock_run.assert_called_once_with(
                    [str(fake_setup), "-clean", "-noreboot"],
                    cwd=str(fake_setup.parent),
                    check=False,
                )
                mock_tw.assert_called_once()
                self.assertIn("MSI-Modus aktiviert", res_tweak.details)

    def test_amd_all_cpus_gpus_profile_resolution_and_direct_install(self) -> None:
        from types import SimpleNamespace
        from treibwerk.core import safe_installer
        from treibwerk.core.amd_adrenalin import (
            AmdAdrenalinOptions,
            build_amd_setup_args,
            find_amd_driver_infs,
            find_amd_setup_exe,
            is_amd_chipset_candidate,
            is_amd_web_installer,
        )
        from treibwerk.core.vendor_drivers import (
            _detect_amd_chipset_url,
            detect_amd_adrenalin_profile,
        )
        from treibwerk.models import QueuedDriverDownload

        # 1. Alle GPUs & CPUs (RDNA 4, RDNA 3, RDNA 2, RDNA 1, Polaris/Vega, Ryzen AI/8000G/7000/9000/5000G/5800X3D, Intel)
        self.assertEqual(detect_amd_adrenalin_profile("AMD Radeon RX 9070 XT")["id"], "rdna34")
        self.assertEqual(detect_amd_adrenalin_profile("AMD Radeon RX 7900 XTX", "Intel Core i7-14700K")["id"], "rdna34")
        self.assertEqual(detect_amd_adrenalin_profile("AMD Radeon RX 6800 XT")["id"], "rdna12")
        self.assertEqual(detect_amd_adrenalin_profile("AMD Radeon RX 5700 XT")["id"], "rdna12")
        self.assertEqual(detect_amd_adrenalin_profile("Radeon RX 580 Series")["id"], "vega_polaris")
        self.assertEqual(detect_amd_adrenalin_profile("AMD Radeon 780M Graphics", "AMD Ryzen 7 8700G")["id"], "rdna34")
        self.assertEqual(detect_amd_adrenalin_profile("AMD Radeon(TM) Graphics", "AMD Ryzen AI 9 HX 370")["id"], "rdna34")
        self.assertEqual(detect_amd_adrenalin_profile("AMD Radeon(TM) Graphics", "AMD Ryzen 7 9800X3D")["id"], "rdna12")
        self.assertEqual(detect_amd_adrenalin_profile("AMD Radeon(TM) Graphics", "AMD Ryzen 7 7800X3D")["id"], "rdna12")
        self.assertEqual(detect_amd_adrenalin_profile("AMD Radeon(TM) Graphics", "AMD Ryzen 7 5700G")["id"], "vega_polaris")
        self.assertEqual(detect_amd_adrenalin_profile("", "AMD Ryzen 7 5800X3D")["id"], "autodetect")
        self.assertEqual(detect_amd_adrenalin_profile("", "Intel(R) Core(TM) i9-14900K")["id"], "autodetect")

        # 2. Chipsatz-Erkennung inkl. Threadripper & generischer AMD-CPU
        inv_empty = SystemInventory()
        self.assertIn("AM5", _detect_amd_chipset_url("ROG STRIX X670E-F", inv_empty)[0])
        self.assertIn("AM4", _detect_amd_chipset_url("MSI B550 TOMAHAWK", inv_empty)[0])
        self.assertIn("Threadripper", _detect_amd_chipset_url("ASUS PRO WS TRX50-SAGE", inv_empty)[0])
        self.assertIn("Ryzen 9 9950X", _detect_amd_chipset_url("Unknown Board", inv_empty, cpu_name="AMD Ryzen 9 9950X")[0])
        self.assertIsNone(_detect_amd_chipset_url("ASUS Z790", inv_empty, cpu_name="Intel Core i9-14900K"))

        # 3. Paketstruktur-Erkennung & Setup-Argumente
        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "amd_pkg"
            (pkg_dir / "Bin64").mkdir(parents=True)
            setup_bin64 = pkg_dir / "Bin64" / "Setup.exe"
            setup_bin64.write_bytes(b"MZ")
            self.assertEqual(find_amd_setup_exe(pkg_dir), setup_bin64)

            inf_disp = pkg_dir / "Packages" / "Drivers" / "Display" / "WT6A_INF" / "u0401234.inf"
            inf_aud = pkg_dir / "Packages" / "Drivers" / "Audio" / "HDMI" / "amdhda.inf"
            inf_disp.parent.mkdir(parents=True)
            inf_aud.parent.mkdir(parents=True)
            inf_disp.write_text("[Version]\nSignature=$WINDOWS NT$\n", encoding="utf-8")
            inf_aud.write_text("[Version]\nSignature=$WINDOWS NT$\n", encoding="utf-8")

            self.assertEqual(find_amd_driver_infs(pkg_dir, include_hdmi_audio=True), [inf_disp, inf_aud])
            self.assertEqual(find_amd_driver_infs(pkg_dir, include_hdmi_audio=False), [inf_disp])

            self.assertEqual(
                build_amd_setup_args(setup_bin64, AmdAdrenalinOptions.full_direct()),
                [str(setup_bin64), "-INSTALL"],
            )
            self.assertEqual(
                build_amd_setup_args(setup_bin64, AmdAdrenalinOptions(install_mode="full_direct", auto_reboot=True)),
                [str(setup_bin64), "-INSTALL", "-boot"],
            )
            chipset_exe = Path(td) / "amd_chipset_software_8.11.26.148.exe"
            chipset_exe.write_bytes(b"MZ")
            self.assertEqual(
                build_amd_setup_args(chipset_exe, AmdAdrenalinOptions.full_direct(), is_extracted_setup=False, is_chipset=True),
                [str(chipset_exe), "/S"],
            )
            self.assertTrue(is_amd_web_installer("amd-software-adrenalin-edition-26.11.2-minimalsetup-261118_web.exe"))
            self.assertFalse(is_amd_web_installer("whql-amd-software-adrenalin-edition-26.11.2-win11-b.exe"))

            # 4. install_verified_vendor_exe: Full Direct (entpacktes Setup.exe -INSTALL), Web-Fallback & Driver-Only (pnputil)
            amd_exe = Path(td) / "whql-amd-software-adrenalin-edition-26.11.2-win11-b.exe"
            amd_exe.write_bytes(b"MZ")
            cand_gpu = UpdateCandidate(
                update_id="amd-adrenalin-26.11.2",
                title="AMD Software: Adrenalin Edition 26.11.2 (WHQL)",
                source="AMD Direkt (WHQL)",
                device_name="AMD Radeon RX 7900 XTX",
                driver_class="Display",
            )
            self.assertFalse(is_amd_chipset_candidate(cand_gpu))
            self.assertTrue(
                is_amd_chipset_candidate(
                    UpdateCandidate("amd-chipset-8.11.26.148", "AMD Chipset Software 8.11.26.148 (WHQL)", "AMD Direkt (WHQL)")
                )
            )
            item_gpu = QueuedDriverDownload(
                candidate=cand_gpu,
                is_vendor_exe=True,
                local_file_path=str(amd_exe),
                ready_to_install=True,
            )
            amd_dev = DeviceInfo(
                instance_id=r"PCI\VEN_1002&DEV_744C\1",
                description="AMD Radeon RX 7900 XTX",
                class_name="Display",
                class_guid="",
                manufacturer="Advanced Micro Devices, Inc.",
                status="Started",
                hardware_ids=[r"PCI\VEN_1002&DEV_744C"],
            )

            with patch.object(safe_installer, "verify_vendor_installer_exe", return_value=(True, "OK")), \
                 patch.object(safe_installer, "is_admin", return_value=True), \
                 patch.object(safe_installer, "verify_post_install_health", return_value=(True, [])), \
                 patch.object(safe_installer, "scan_oem_driver_packages", return_value=[]), \
                 patch.object(safe_installer, "extract_amd_package", return_value=pkg_dir), \
                 patch.object(safe_installer, "apply_amd_post_install_tweaks", return_value=["MSI-Modus für 1 AMD-GPU(s) aktiviert"]) as mock_tw, \
                 patch("treibwerk.core.safe_installer.subprocess.run", return_value=SimpleNamespace(returncode=0)) as mock_run:
                res_full = safe_installer.install_verified_vendor_exe(
                    item_gpu,
                    [amd_dev],
                    create_restore_point=False,
                    backup_existing=False,
                    amd_adrenalin_options=AmdAdrenalinOptions.full_direct(),
                )
                self.assertTrue(res_full.success)
                mock_run.assert_called_once_with(
                    [str(setup_bin64), "-INSTALL"],
                    cwd=str(setup_bin64.parent),
                    check=False,
                )
                mock_tw.assert_called_once()
                self.assertIn("MSI-Modus", res_full.details)

            with patch.object(safe_installer, "verify_vendor_installer_exe", return_value=(True, "OK")), \
                 patch.object(safe_installer, "is_admin", return_value=True), \
                 patch.object(safe_installer, "verify_post_install_health", return_value=(True, [])), \
                 patch.object(safe_installer, "scan_oem_driver_packages", return_value=[]), \
                 patch.object(safe_installer, "extract_amd_package", return_value=pkg_dir), \
                 patch.object(safe_installer, "install_amd_driver_only_infs", return_value=(0, "pnputil OK")) as mock_inf, \
                 patch.object(safe_installer, "apply_amd_post_install_tweaks", return_value=[]):
                res_drv = safe_installer.install_verified_vendor_exe(
                    item_gpu,
                    [amd_dev],
                    create_restore_point=False,
                    backup_existing=False,
                    amd_adrenalin_options=AmdAdrenalinOptions.driver_only(),
                )
                self.assertTrue(res_drv.success)
                mock_inf.assert_called_once()

            web_exe = Path(td) / "amd-software-adrenalin-edition-26.11.2-minimalsetup-261118_web.exe"
            web_exe.write_bytes(b"MZ")
            item_web = QueuedDriverDownload(
                candidate=cand_gpu,
                is_vendor_exe=True,
                local_file_path=str(web_exe),
                ready_to_install=True,
            )
            with patch.object(safe_installer, "verify_vendor_installer_exe", return_value=(True, "OK")), \
                 patch.object(safe_installer, "is_admin", return_value=True), \
                 patch.object(safe_installer, "verify_post_install_health", return_value=(True, [])), \
                 patch.object(safe_installer, "scan_oem_driver_packages", return_value=[]), \
                 patch.object(safe_installer, "apply_amd_post_install_tweaks", return_value=[]), \
                 patch("treibwerk.core.safe_installer.subprocess.run", return_value=SimpleNamespace(returncode=0)) as mock_web_run:
                res_web = safe_installer.install_verified_vendor_exe(
                    item_web,
                    [amd_dev],
                    create_restore_point=False,
                    backup_existing=False,
                    amd_adrenalin_options=AmdAdrenalinOptions.full_direct(),
                )
                self.assertTrue(res_web.success)
                mock_web_run.assert_called_once_with([str(web_exe)], check=False)

            # 5. AMD Chipset Software: direkt mit /S ohne tar.exe, Exit-Codes 2 (OK) und 3010 (Neustart) akzeptiert
            cand_chip = UpdateCandidate(
                update_id="amd-chipset-8.11.26.148",
                title="AMD Chipset Software 8.11.26.148 (WHQL)",
                source="AMD Direkt (WHQL)",
                device_name="AMD X670E Chipsatz (AM5)",
                driver_class="System",
            )
            item_chip = QueuedDriverDownload(
                candidate=cand_chip,
                is_vendor_exe=True,
                local_file_path=str(chipset_exe),
                ready_to_install=True,
            )
            with patch.object(safe_installer, "verify_vendor_installer_exe", return_value=(True, "OK")), \
                 patch.object(safe_installer, "is_admin", return_value=True), \
                 patch.object(safe_installer, "verify_post_install_health", return_value=(True, [])), \
                 patch.object(safe_installer, "scan_oem_driver_packages", return_value=[]), \
                 patch.object(safe_installer, "apply_amd_post_install_tweaks", return_value=[]), \
                 patch("treibwerk.core.safe_installer.subprocess.run", return_value=SimpleNamespace(returncode=2)) as mock_chip_run:
                res_chip_ok = safe_installer.install_verified_vendor_exe(
                    item_chip,
                    [amd_dev],
                    create_restore_point=False,
                    backup_existing=False,
                    amd_adrenalin_options=AmdAdrenalinOptions.full_direct(),
                )
                self.assertTrue(res_chip_ok.success)
                self.assertFalse(res_chip_ok.needs_reboot)
                mock_chip_run.assert_called_once_with(
                    [str(chipset_exe), "/S"],
                    cwd=str(chipset_exe.parent),
                    check=False,
                )

            with patch.object(safe_installer, "verify_vendor_installer_exe", return_value=(True, "OK")), \
                 patch.object(safe_installer, "is_admin", return_value=True), \
                 patch.object(safe_installer, "verify_post_install_health", return_value=(True, [])), \
                 patch.object(safe_installer, "apply_amd_post_install_tweaks", return_value=[]), \
                 patch("treibwerk.core.safe_installer.subprocess.run", return_value=SimpleNamespace(returncode=3010)):
                res_chip_rb = safe_installer.install_verified_vendor_exe(
                    item_chip,
                    [amd_dev],
                    create_restore_point=False,
                    backup_existing=False,
                    amd_adrenalin_options=AmdAdrenalinOptions.full_direct(),
                )
                self.assertTrue(res_chip_rb.success)
                self.assertTrue(res_chip_rb.needs_reboot)

    def test_intel_url_whitelist_and_hwid_matching(self) -> None:
        from treibwerk.core.vendor_drivers import _match_intel_detection_value, is_official_vendor_url

        self.assertTrue(is_official_vendor_url("https://downloadmirror.intel.com/932449/gfx_win_101.9175.exe", "INTEL"))
        self.assertTrue(is_official_vendor_url("https://dsadata.intel.com/data/de", "INTEL"))
        self.assertFalse(is_official_vendor_url("http://downloadmirror.intel.com/932449/gfx_win_101.9175.exe", "INTEL"))
        self.assertFalse(is_official_vendor_url("https://evil-intel.com/gfx.exe", "INTEL"))
        self.assertFalse(is_official_vendor_url("https://downloadmirror.intel.com/932449/gfx.exe", "NVIDIA"))

        self.assertTrue(
            _match_intel_detection_value(
                "VEN_8086&DEV_4680",
                [r"PCI\VEN_8086&DEV_4680&SUBSYS_30268086&REV_0C"],
            )
        )
        self.assertTrue(
            _match_intel_detection_value(
                "VEN_8086&DEV_02F0&SUBSYS_*8086",
                [r"PCI\VEN_8086&DEV_02F0&SUBSYS_00748086&REV_00"],
            )
        )
        self.assertTrue(
            _match_intel_detection_value(
                "VID_8087&PID_0025",
                [r"USB\VID_8087&PID_0025&REV_0002"],
            )
        )
        self.assertFalse(
            _match_intel_detection_value(
                "VEN_8086&DEV_4680",
                [r"PCI\VEN_10DE&DEV_2704&SUBSYS_00000000"],
            )
        )

    def test_live_intel_dsa_feed_and_simulated_intel_pc(self) -> None:
        from treibwerk.core.scanner import SystemInventory
        from treibwerk.core.vendor_drivers import is_official_vendor_url, search_intel_direct_updates

        # 1. Nicht-Intel-System muss sofort (0 Netzwerkanfragen) leer zurückgeben
        amd_only_inv = SystemInventory(
            connected_devices=[
                DeviceInfo(
                    r"PCI\VEN_1002&DEV_744C\1",
                    "AMD Radeon RX 7900 XTX",
                    "Display",
                    "",
                    "AMD",
                    "Started",
                    driver_version="32.0.1.0",
                    hardware_ids=[r"PCI\VEN_1002&DEV_744C"],
                )
            ]
        )
        c_none, msg_none = search_intel_direct_updates(amd_only_inv)
        self.assertEqual(c_none, [])
        self.assertIn("Keine Intel", msg_none)

        # 2. Simulierter Intel-PC (11.-14. Gen UHD, Arc, Wi-Fi, Bluetooth, LAN, NPU) gegen echten Live-DSA-Feed
        intel_inv = SystemInventory(
            connected_devices=[
                DeviceInfo(
                    r"PCI\VEN_8086&DEV_4680\1",
                    "Intel(R) UHD Graphics 770",
                    "Display",
                    "",
                    "Intel Corporation",
                    "Started",
                    driver_version="31.0.101.1000",
                    hardware_ids=[r"PCI\VEN_8086&DEV_4680&SUBSYS_30268086"],
                ),
                DeviceInfo(
                    r"PCI\VEN_8086&DEV_5690\2",
                    "Intel(R) Arc(TM) A770 Graphics",
                    "Display",
                    "",
                    "Intel Corporation",
                    "Started",
                    driver_version="31.0.101.4000",
                    hardware_ids=[r"PCI\VEN_8086&DEV_5690&SUBSYS_30268086"],
                ),
                DeviceInfo(
                    r"PCI\VEN_8086&DEV_02F0\3",
                    "Intel(R) Wi-Fi 6 AX201 160MHz",
                    "Net",
                    "",
                    "Intel Corporation",
                    "Started",
                    driver_version="22.100.0.1",
                    hardware_ids=[r"PCI\VEN_8086&DEV_02F0&SUBSYS_00748086"],
                ),
                DeviceInfo(
                    r"USB\VID_8087&PID_0025\4",
                    "Intel(R) Wireless Bluetooth(R)",
                    "Bluetooth",
                    "",
                    "Intel Corporation",
                    "Started",
                    driver_version="22.100.0.1",
                    hardware_ids=[r"USB\VID_8087&PID_0025"],
                ),
                DeviceInfo(
                    r"PCI\VEN_8086&DEV_0D4C\5",
                    "Intel(R) Ethernet Connection (11) I219-LM",
                    "Net",
                    "",
                    "Intel Corporation",
                    "Started",
                    driver_version="12.18.0.1",
                    hardware_ids=[r"PCI\VEN_8086&DEV_0D4C"],
                ),
                DeviceInfo(
                    r"PCI\VEN_8086&DEV_7D1D\6",
                    "Intel(R) AI Boost (NPU)",
                    "System",
                    "",
                    "Intel Corporation",
                    "Started",
                    driver_version="31.0.100.1000",
                    hardware_ids=[r"PCI\VEN_8086&DEV_7D1D"],
                ),
            ]
        )
        cands, _msg = search_intel_direct_updates(intel_inv)
        self.assertGreaterEqual(len(cands), 4)
        for c in cands:
            self.assertEqual(c.source, "Intel Direkt (WHQL)")
            self.assertTrue(c.catalog_download_urls)
            self.assertTrue(is_official_vendor_url(c.catalog_download_urls[0], "INTEL"))
            self.assertRegex(c.expected_sha1, r"^[0-9a-f]{40}$")
            self.assertNotIn("kontrollcenter", c.title.lower())
            self.assertNotIn("killer", c.title.lower())

        # 3. Wenn die Geräte bereits auf der neuesten Version sind -> 0 Updates (kein Loop/Downgrade)
        for c in cands:
            for dev in intel_inv.connected_devices:
                if dev.instance_id == c.device_instance_id:
                    dev.driver_version = c.new_version
        cands_uptodate, _ = search_intel_direct_updates(intel_inv)
        self.assertEqual(cands_uptodate, [])

    def test_intel_sha1_mismatch_blocked(self) -> None:
        from unittest.mock import patch
        from treibwerk.core.vendor_drivers import download_vendor_driver_package

        class _FakeResp:
            headers = {"Content-Length": "5"}

            def __init__(self) -> None:
                self._chunks = [b"hello", b""]

            def read(self, _n: int = 131072) -> bytes:
                return self._chunks.pop(0)

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        cand = UpdateCandidate(
            update_id="intel-sha1-test",
            title="Intel Test",
            source="Intel Direkt (WHQL)",
            catalog_download_urls=["https://downloadmirror.intel.com/999999/test_intel.exe"],
            expected_sha1="0" * 40,
            size_bytes=5,
        )
        with tempfile.TemporaryDirectory() as td:
            with patch("treibwerk.core.vendor_drivers.get_staging_dir", return_value=Path(td)), \
                 patch("treibwerk.core.vendor_drivers.urllib.request.urlopen", return_value=_FakeResp()):
                with self.assertRaises(RuntimeError) as ctx:
                    download_vendor_driver_package(cand)
                self.assertIn("SHA-1", str(ctx.exception))
                self.assertFalse((Path(td) / "vendor_intel-sha1-test" / "test_intel.exe").exists())

    def test_uninstalled_gpu_basic_display_adapter_and_code28_recovery(self) -> None:
        from treibwerk.core.update_engine import deduplicate_and_select_newest_candidates
        from treibwerk.models import DriverPackage

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        prod_table = [
            ("GeForce RTX 4080", "127", "999"),
            ("GeForce RTX 4080 Laptop GPU", "129", "1005"),
            ("GeForce GTX 1080", "101", "815"),
        ]
        nv_payload = {
            "IDS": [
                {
                    "downloadInfo": {
                        "ID": "99",
                        "Version": "621.47",
                        "IsWHQL": "1",
                        "IsBeta": "0",
                        "ReleaseDateTime": "2026 Dezember 1",
                        "DownloadURL": "https://de.download.nvidia.com/Windows/621.47/621.47-desktop-win10-win11-64bit-international-dch-whql.exe",
                    }
                }
            ]
        }

        # 1. NVIDIA RTX 4080 als Microsoft Basic Display Adapter + getrenntes Geistergerät mit altem oem99.inf
        inv_nv = SystemInventory()
        inv_nv.connected_devices = [
            DeviceInfo(
                instance_id=r"PCI\VEN_10DE&DEV_2704&SUBSYS_F2961569&REV_A1\4&1234&0&08",
                description="Microsoft Basic Display Adapter",
                class_name="Display",
                class_guid="{4d36e968-e325-11ce-bfc1-08002be10318}",
                manufacturer="Microsoft",
                status="Started",
                driver_name="display.inf",
                driver_provider="Microsoft",
                driver_version="10.0.26100.1",
                driver_date="2006-06-21",
                is_inbox=True,
                hardware_ids=[
                    r"PCI\VEN_10DE&DEV_2704&SUBSYS_F2961569&REV_A1",
                    r"PCI\VEN_10DE&DEV_2704&SUBSYS_F2961569",
                    r"PCI\VEN_10DE&DEV_2704&CC_030000",
                ],
            )
        ]
        inv_nv.disconnected_devices = [
            DeviceInfo(
                instance_id=r"PCI\VEN_10DE&DEV_2704&SUBSYS_F2961569&REV_A1\OLD_GHOST",
                description="NVIDIA GeForce RTX 4080",
                class_name="Display",
                class_guid="",
                manufacturer="NVIDIA",
                status="Disconnected",
                is_connected=False,
                driver_name="oem99.inf",
                driver_provider="NVIDIA",
                driver_version="32.0.16.2147",
                driver_date="2026-12-01",
                is_inbox=False,
                hardware_ids=[r"PCI\VEN_10DE&DEV_2704&SUBSYS_F2961569"],
            )
        ]
        inv_nv.oem_packages = [
            DriverPackage(
                published_name="oem99.inf",
                original_name="nv_dispig.inf",
                provider_name="NVIDIA",
                class_name="Display",
                class_guid="",
                driver_version="32.0.16.2147",
                driver_date="2026-12-01",
            )
        ]

        with patch("treibwerk.core.vendor_drivers._fetch_nvidia_product_table", return_value=prod_table), \
             patch("urllib.request.urlopen", return_value=_Resp(json.dumps(nv_payload).encode("utf-8"))):
            nv_cands, _ = search_nvidia_direct_updates(inv_nv)
        self.assertEqual(len(nv_cands), 1)
        self.assertEqual(nv_cands[0].device_name, "NVIDIA GeForce RTX 4080")
        self.assertEqual(nv_cands[0].new_version, "621.47")
        dedup_nv = deduplicate_and_select_newest_candidates(nv_cands, inventory=inv_nv)
        self.assertEqual(len(dedup_nv), 1)

        # 2. NVIDIA Pascal GTX 1080 als Microsoft Basic Display Adapter -> matcht GTX 1080 (R580), nicht RTX 4080
        m_pascal = match_nvidia_gpu_ids(
            "Microsoft Basic Display Adapter",
            prod_table,
            hardware_ids=[r"PCI\VEN_10DE&DEV_1B80&SUBSYS_00000000"],
        )
        self.assertEqual(m_pascal, ("GeForce GTX 1080", "101", "815"))

        # 3. Unbekannte künftige NVIDIA PCI-ID mit Code 28 (OtherHardware, CC_030000): Desktop vs. Laptop
        m_unknown_desk = match_nvidia_gpu_ids(
            "Videocontroller (VGA-kompatibel)",
            prod_table,
            hardware_ids=[r"PCI\VEN_10DE&DEV_2F99&CC_030000"],
            is_mobile=False,
        )
        self.assertEqual(m_unknown_desk, ("GeForce RTX 4080", "127", "999"))
        m_unknown_lap = match_nvidia_gpu_ids(
            "Videocontroller (VGA-kompatibel)",
            prod_table,
            hardware_ids=[r"PCI\VEN_10DE&DEV_2F99&CC_030000"],
            is_mobile=True,
        )
        self.assertEqual(m_unknown_lap, ("GeForce RTX 4080 Laptop GPU", "129", "1005"))

        # 4. AMD Radeon RX 7900 XTX als Microsoft Basic Display Adapter mit verbliebenem Registry-Rest
        inv_amd = SystemInventory()
        inv_amd.connected_devices = [
            DeviceInfo(
                instance_id=r"PCI\VEN_1002&DEV_744C&SUBSYS_0E3A1002&REV_C8\6&1111&0&00",
                description="Microsoft Basic Display Adapter",
                class_name="Display",
                class_guid="",
                manufacturer="Microsoft",
                status="Started",
                driver_name="display.inf",
                driver_provider="Microsoft",
                driver_version="10.0.26100.1",
                driver_date="2006-06-21",
                is_inbox=True,
                hardware_ids=[r"PCI\VEN_1002&DEV_744C&SUBSYS_0E3A1002", r"PCI\VEN_1002&DEV_744C&CC_030000"],
            )
        ]
        amd_html = (
            '<div><strong>Release Date</strong><p>2026-12-01</p>'
            '<a href="https://drivers.amd.com/drivers/whql-amd-software-adrenalin-edition-26.1.1-win10-win11-dec.exe">DL</a></div>'
        )
        with patch("treibwerk.core.vendor_drivers._get_installed_amd_software_versions", return_value={"gpu": "26.1.1"}), \
             patch("treibwerk.core.vendor_drivers._get_installed_amd_software_dates", return_value={"gpu": "2026-12-01"}), \
             patch("treibwerk.core.vendor_drivers._detect_amd_chipset_url", return_value=None), \
             patch("treibwerk.core.vendor_drivers._head_metadata", return_value=(750000000, "2026-12-01")), \
             patch("urllib.request.urlopen", return_value=_Resp(amd_html.encode("utf-8"))):
            amd_cands, _ = search_amd_direct_updates(inv_amd)
        self.assertEqual(len(amd_cands), 1)
        self.assertEqual(amd_cands[0].device_name, "AMD Radeon RX 7900 XTX")
        self.assertEqual(amd_cands[0].new_version, "26.1.1")
        dedup_amd = deduplicate_and_select_newest_candidates(amd_cands, inventory=inv_amd)
        self.assertEqual(len(dedup_amd), 1)


if __name__ == "__main__":
    unittest.main()
