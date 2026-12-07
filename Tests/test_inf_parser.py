"""Unit-Tests für den Windows .INF-Datei-Parser."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from treibwerk.utils.inf_parser import parse_inf_file, parse_version_tuple


SAMPLE_INF = r"""
; Beispiel-WHQL-INF
[Version]
Signature = "$WINDOWS NT$"
Class = Display
ClassGuid = {4d36e968-e325-11ce-bfc1-08002be10318}
Provider = %Mfg%
CatalogFile.NTamd64 = testdrv.cat
DriverVer = 11/21/2026, 32.0.16.2140

[Manufacturer]
%Mfg% = Models, NTamd64.10.0...19041

[Models.NTamd64.10.0...19041]
%DevDesc% = InstallSec, PCI\VEN_10DE&DEV_2704&SUBSYS_F2961569, \
            PCI\VEN_10DE&DEV_2704

[SourceDisksFiles.amd64]
testdrv.sys = 1
helper.dll = 1

[Strings]
Mfg = "Test Hardware Corp."
DevDesc = "Test GPU 4080"
"""


class TestInfParser(unittest.TestCase):
    def test_parse_utf8_and_utf16_inf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for name, enc in (("utf8.inf", "utf-8"), ("utf16.inf", "utf-16")):
                p = Path(td) / name
                p.write_text(SAMPLE_INF, encoding=enc)
                info = parse_inf_file(p)
                self.assertEqual(info.syntax_errors, [])
                self.assertEqual(info.inf_class, "Display")
                self.assertEqual(info.class_guid, "{4d36e968-e325-11ce-bfc1-08002be10318}")
                self.assertEqual(info.provider, "Test Hardware Corp.")
                self.assertEqual(info.driver_date, "2026-11-21")
                self.assertEqual(info.driver_version, "32.0.16.2140")
                self.assertIn("testdrv.cat", info.catalog_files)
                self.assertIn("NTamd64.10.0...19041", info.target_architectures)
                self.assertIn(r"PCI\VEN_10DE&DEV_2704&SUBSYS_F2961569", info.hardware_ids)
                self.assertIn(r"PCI\VEN_10DE&DEV_2704", info.hardware_ids)
                self.assertIn("testdrv.sys", info.referenced_files)
                self.assertIn("helper.dll", info.referenced_files)

    def test_missing_version_section_reports_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.inf"
            p.write_text("[Strings]\nA=1\n", encoding="utf-8")
            info = parse_inf_file(p)
            self.assertTrue(len(info.syntax_errors) >= 1)

    def test_parse_version_tuple(self) -> None:
        self.assertGreater(parse_version_tuple("32.0.16.2140"), parse_version_tuple("32.0.16.2135"))
        self.assertGreater(parse_version_tuple("10.0.26100.1"), parse_version_tuple("1.2.3.4"))
        self.assertEqual(parse_version_tuple(""), (0,))


if __name__ == "__main__":
    unittest.main()
