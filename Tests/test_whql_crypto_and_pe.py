"""Kryptografische WHQL-Signatur-, Manipulations- und PE/HVCI-Tests."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from treibwerk.config import OID_WHQL_CRYPTO
from treibwerk.core.pe_hvci_analyzer import analyze_pe_binary
from treibwerk.core.scanner import scan_oem_driver_packages
from treibwerk.core.whql_crypto import verify_driver_package_whql, verify_file_whql_signature
from treibwerk.models import WhqlTrustLevel


def _find_real_whql_sample() -> tuple[Path, Path, Path] | None:
    """Sucht ein echtes WHQL-Paket im Windows DriverStore (100 % schreibgeschützt)."""
    for pkg in scan_oem_driver_packages():
        if not pkg.whql_verified_hint or not pkg.store_folder or not pkg.catalog_file:
            continue
        folder = Path(pkg.store_folder)
        cat = folder / pkg.catalog_file
        inf = Path(pkg.store_inf_path)
        sys_files = list(folder.glob("*.sys"))
        if cat.is_file() and inf.is_file() and sys_files:
            return inf, cat, sys_files[0]
    return None


class TestWhqlCryptoAndPe(unittest.TestCase):
    def test_real_whql_driver_verification_and_tamper_detection(self) -> None:
        sample = _find_real_whql_sample()
        self.assertIsNotNone(sample, "Kein WHQL-Beispielpaket im lokalen DriverStore gefunden.")
        inf, cat, sys_file = sample

        # 1. Echtes unverändertes WHQL-Paket muss bestehen!
        w = verify_driver_package_whql(cat, [inf, sys_file])
        self.assertTrue(w.is_valid_signature, f"Signatur sollte gültig sein: {w}")
        self.assertTrue(w.is_whql_certified, f"WHQL sollte bestätigt sein: {w}")
        self.assertEqual(w.trust_level, WhqlTrustLevel.WHQL_VERIFIED)
        self.assertIn(OID_WHQL_CRYPTO, w.eku_oids)
        self.assertEqual(w.verified_member_files, 2)
        self.assertEqual(w.failed_member_files, [])

        # 2. PE/HVCI-Analyse der echten .sys-Datei
        pe = analyze_pe_binary(sys_file)
        self.assertTrue(pe.is_valid_pe)
        self.assertTrue(pe.is_64bit)
        self.assertTrue(pe.is_kernel_driver)
        self.assertTrue(pe.checksum_valid)
        self.assertEqual(pe.wx_sections, [])
        self.assertTrue(pe.hvci_compatible)

        # 3. ADVERSARIAL TAMPERING TEST: 1 Byte im ausführbaren Codebereich (.text) der .sys manipulieren -> MUSS SOFORT ERKANNT WERDEN!
        with tempfile.TemporaryDirectory() as td:
            t_inf = Path(td) / inf.name
            t_cat = Path(td) / cat.name
            t_sys = Path(td) / sys_file.name
            shutil.copy2(inf, t_inf)
            shutil.copy2(cat, t_cat)
            data = bytearray(sys_file.read_bytes())
            # Offset in der ersten PE-Sektion (Code/Daten, nicht im optionalen Authenticode-Trailer!)
            tamper_offset = min(0x600, len(data) // 2)
            data[tamper_offset] ^= 0xFF
            t_sys.write_bytes(bytes(data))

            tampered = verify_driver_package_whql(t_cat, [t_inf, t_sys])
            self.assertFalse(tampered.is_whql_certified, "Manipulierte Datei darf NIEMALS als WHQL durchgehen!")
            self.assertEqual(tampered.trust_level, WhqlTrustLevel.INVALID_TAMPERED)
            self.assertIn(t_sys.name, tampered.failed_member_files)

            # Auch PE-Checksumme muss bei Manipulation fehlschlagen
            pe_tampered = analyze_pe_binary(t_sys)
            self.assertFalse(pe_tampered.checksum_valid)

    def test_unsigned_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_cat = Path(td) / "unsigned.cat"
            fake_cat.write_bytes(b"NOT A REAL MICROSOFT CATALOG FILE")
            w = verify_file_whql_signature(fake_cat)
            self.assertFalse(w.is_valid_signature)
            self.assertFalse(w.is_whql_certified)
            self.assertIn(w.trust_level, (WhqlTrustLevel.UNSIGNED, WhqlTrustLevel.INVALID_TAMPERED))

    def test_corrupt_pe_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_sys = Path(td) / "broken.sys"
            bad_sys.write_bytes(b"CORRUPT BINARY DATA" * 20)
            pe = analyze_pe_binary(bad_sys)
            self.assertFalse(pe.is_valid_pe)
            self.assertFalse(pe.hvci_compatible)
            self.assertTrue(len(pe.issues) >= 1)


if __name__ == "__main__":
    unittest.main()
