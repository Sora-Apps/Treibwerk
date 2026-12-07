"""Tests für den 10-Punkte-Treiberprüfer (Pre-Flight Sandbox) und Installer-WHQL-Sperre."""

from __future__ import annotations

import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

from treibwerk.core.preflight_verifier import _safe_extract_zip, run_preflight_verification
from treibwerk.core.safe_installer import install_verified_inf_package
from treibwerk.core.scanner import scan_oem_driver_packages
from treibwerk.models import CheckStatus, DeviceInfo


class TestPreFlightVerifier(unittest.TestCase):
    def test_unsigned_package_is_hard_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inf = Path(td) / "fake.inf"
            inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=System\n'
                'ClassGuid={4d36e97d-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Fake"\nDriverVer=01/01/2026, 1.0.0.1\n'
                'CatalogFile=fake.cat\n'
                '[Manufacturer]\n"Fake"=Models,NTamd64\n'
                '[Models.NTamd64]\n"FakeDev"=Inst,PCI\\VEN_9999&DEV_0001\n',
                encoding="utf-8",
            )
            rep = run_preflight_verification(inf, system_devices=[], strict_whql=True)
            self.assertFalse(rep.whql_passed)
            self.assertFalse(rep.overall_safe_to_install)
            self.assertEqual(rep.risk_level, "BLOCKIERT")

            # Installer MUSS dieses Paket ebenfalls kategorisch ablehnen!
            inst_res = install_verified_inf_package(rep)
            self.assertFalse(inst_res.success)
            self.assertIn("BLOCKIERT", inst_res.summary.upper())

    def test_x86_only_driver_blocked_on_64bit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inf = Path(td) / "old32.inf"
            inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=System\n'
                'ClassGuid={4d36e97d-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Legacy"\nDriverVer=01/01/2015, 1.0.0.0\n'
                '[Manufacturer]\n"Legacy"=Models,NTx86\n'
                '[Models.NTx86]\n"OldDev"=Inst,PCI\\VEN_1234&DEV_5678\n',
                encoding="utf-8",
            )
            rep = run_preflight_verification(inf, system_devices=[], strict_whql=True)
            arch_chk = next(c for c in rep.checks if c.id == "arch_os")
            self.assertEqual(arch_chk.status, CheckStatus.FAIL)
            self.assertFalse(rep.overall_safe_to_install)

    def test_tampered_real_whql_package_blocked_in_preflight(self) -> None:
        sample_pkg = next(
            (p for p in scan_oem_driver_packages() if p.whql_verified_hint and p.store_folder and p.catalog_file),
            None,
        )
        self.assertIsNotNone(sample_pkg)
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "pkg"
            shutil.copytree(sample_pkg.store_folder, dst)
            copied_inf = dst / Path(sample_pkg.store_inf_path).name
            # 1 Kommentarzeile anhängen -> INF-Hash stimmt nicht mehr mit WHQL-.cat überein!
            with open(copied_inf, "ab") as f:
                f.write(b"\r\n; TAMPERED\r\n")

            rep = run_preflight_verification(copied_inf, system_devices=[], strict_whql=True)
            self.assertFalse(rep.whql_passed)
            self.assertFalse(rep.overall_safe_to_install)
            hash_chk = next(c for c in rep.checks if c.id == "catalog_hashes")
            self.assertEqual(hash_chk.status, CheckStatus.FAIL)

    def test_zip_slip_path_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "evil.zip"
            out = Path(td) / "extract"
            out.mkdir()
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("../../escape.inf", "EVIL")
            with self.assertRaises(ValueError):
                _safe_extract_zip(zpath, out)

    def test_block_downgrade_and_same_version_in_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inf = Path(td) / "drv.inf"
            inf.write_text(
                '[Version]\nSignature="$WINDOWS NT$"\nClass=System\n'
                'ClassGuid={4d36e97d-e325-11ce-bfc1-08002be10318}\n'
                'Provider="Vendor"\nDriverVer=01/01/2026, 2.0.0.0\n'
                '[Manufacturer]\n"Vendor"=Models,NTamd64\n'
                '[Models.NTamd64]\n"Dev"=Inst,PCI\\VEN_1234&DEV_5678\n',
                encoding="utf-8",
            )
            newer_dev = DeviceInfo(
                instance_id=r"PCI\VEN_1234&DEV_5678\1",
                description="Dev",
                class_name="System",
                class_guid="",
                manufacturer="Vendor",
                status="Started",
                driver_version="3.0.0.0",
                hardware_ids=[r"PCI\VEN_1234&DEV_5678"],
            )
            rep_down = run_preflight_verification(
                inf, system_devices=[newer_dev], strict_whql=False, block_downgrade=True
            )
            self.assertFalse(rep_down.overall_safe_to_install)
            self.assertEqual(
                next(c for c in rep_down.checks if c.id == "version_guard").status,
                CheckStatus.FAIL,
            )

            same_dev = DeviceInfo(
                instance_id=r"PCI\VEN_1234&DEV_5678\1",
                description="Dev",
                class_name="System",
                class_guid="",
                manufacturer="Vendor",
                status="Started",
                driver_version="2.0.0.0",
                hardware_ids=[r"PCI\VEN_1234&DEV_5678"],
            )
            rep_same = run_preflight_verification(
                inf, system_devices=[same_dev], strict_whql=False, block_downgrade=True
            )
            self.assertFalse(rep_same.overall_safe_to_install)
            self.assertEqual(
                next(c for c in rep_same.checks if c.id == "version_guard").status,
                CheckStatus.FAIL,
            )


if __name__ == "__main__":
    unittest.main()
