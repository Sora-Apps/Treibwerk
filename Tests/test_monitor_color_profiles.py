from __future__ import annotations

import os
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "Quellcode"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from PyQt6.QtWidgets import QApplication

from treibwerk.core.monitor_color import (
    EdidColorimetry,
    MonitorColorInfo,
    apply_edid_profile_for_monitor,
    build_icc_v2_profile_bytes,
    import_color_profile_for_monitor,
    list_connected_monitors_color_info,
    parse_edid_colorimetry,
    validate_icc_profile_file,
)
from treibwerk.core.update_engine import (
    extract_catalog_query_hwids,
    is_candidate_newer_for_device,
    is_oem_companion_bloatware_candidate,
)
from treibwerk.models import DeviceInfo, UpdateCandidate
from treibwerk.ui.views.tools_view import ToolsView


def _make_synthetic_edid(
    mfg: str = "MSI",
    prod_code: int = 0x3DB8,
    gamma: float = 2.2,
    red_xy: tuple[float, float] = (0.680, 0.320),
    green_xy: tuple[float, float] = (0.265, 0.690),
    blue_xy: tuple[float, float] = (0.150, 0.060),
    white_xy: tuple[float, float] = (0.3127, 0.3290),
    model_name: str = "MPG321QRF-QD",
) -> bytes:
    buf = bytearray(128)
    buf[0:8] = b"\x00\xff\xff\xff\xff\xff\xff\x00"
    mfg_w = ((ord(mfg[0]) - 64) << 10) | ((ord(mfg[1]) - 64) << 5) | (ord(mfg[2]) - 64)
    struct.pack_into(">H", buf, 8, mfg_w)
    struct.pack_into("<H", buf, 10, prod_code)
    buf[23] = int(round(gamma * 100)) - 100

    rx = int(round(red_xy[0] * 1024))
    ry = int(round(red_xy[1] * 1024))
    gx = int(round(green_xy[0] * 1024))
    gy = int(round(green_xy[1] * 1024))
    bx = int(round(blue_xy[0] * 1024))
    by = int(round(blue_xy[1] * 1024))
    wx = int(round(white_xy[0] * 1024))
    wy = int(round(white_xy[1] * 1024))

    buf[25] = ((rx & 0x3) << 6) | ((ry & 0x3) << 4) | ((gx & 0x3) << 2) | (gy & 0x3)
    buf[26] = ((bx & 0x3) << 6) | ((by & 0x3) << 4) | ((wx & 0x3) << 2) | (wy & 0x3)
    buf[27] = rx >> 2
    buf[28] = ry >> 2
    buf[29] = gx >> 2
    buf[30] = gy >> 2
    buf[31] = bx >> 2
    buf[32] = by >> 2
    buf[33] = wx >> 2
    buf[34] = wy >> 2

    # Monitor-Name Descriptor (0xFC) bei Offset 54
    name_blk = bytearray(18)
    name_blk[3] = 0xFC
    raw_name = model_name.encode("ascii")[:13]
    name_blk[5:5 + len(raw_name)] = raw_name
    if 5 + len(raw_name) < 18:
        name_blk[5 + len(raw_name)] = 0x0A
    buf[54:72] = name_blk
    return bytes(buf)


class MonitorColorProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls._app = QApplication.instance() or QApplication([])

    def test_parse_edid_colorimetry_wide_gamut_and_invalid(self) -> None:
        self.assertIsNone(parse_edid_colorimetry(b"short"))
        self.assertIsNone(parse_edid_colorimetry(b"\x00" * 128))

        edid_bytes = _make_synthetic_edid()
        parsed = parse_edid_colorimetry(edid_bytes)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.manufacturer_id, "MSI")
        self.assertEqual(parsed.product_code, "3DB8")
        self.assertEqual(parsed.model_name, "MPG321QRF-QD")
        self.assertAlmostEqual(parsed.gamma, 2.2, places=2)
        self.assertGreaterEqual(parsed.srgb_coverage_pct, 95.0)
        self.assertGreaterEqual(parsed.dci_p3_coverage_pct, 95.0)

    def test_build_icc_v2_profile_passes_windows_mscms_validation(self) -> None:
        parsed = parse_edid_colorimetry(_make_synthetic_edid())
        assert parsed is not None
        icc_bytes = build_icc_v2_profile_bytes(parsed, description="MSI MPG321QRF-QD Test")
        self.assertGreater(len(icc_bytes), 300)
        self.assertEqual(icc_bytes[36:40], b"acsp")
        self.assertEqual(icc_bytes[12:16], b"mntr")

        with tempfile.TemporaryDirectory() as tmp:
            icm_path = Path(tmp) / "test_edid.icm"
            icm_path.write_bytes(icc_bytes)
            ok, msg = validate_icc_profile_file(icm_path)
            self.assertTrue(ok, msg)

            bad_path = Path(tmp) / "bad.icm"
            bad_path.write_bytes(b"not an icc profile" * 10)
            ok_bad, _ = validate_icc_profile_file(bad_path)
            self.assertFalse(ok_bad)

    def test_live_readonly_monitor_enumeration(self) -> None:
        monitors = list_connected_monitors_color_info()
        self.assertIsInstance(monitors, list)
        for mon in monitors:
            self.assertTrue(mon.display_name)
            self.assertTrue(mon.monitor_device_name)

    def test_apply_and_import_mocked_without_mutating_windows(self) -> None:
        edid = parse_edid_colorimetry(_make_synthetic_edid())
        assert edid is not None
        mon = MonitorColorInfo(
            display_name=r"\\.\DISPLAY1",
            monitor_device_name=r"\\.\DISPLAY1\Monitor0",
            device_id=r"MONITOR\MSI3DB8\{4d36e96e-e325-11ce-bfc1-08002be10318}\0001",
            pnp_id="MSI3DB8",
            friendly_name="MSI MPG321QRF-QD",
            resolution="2560 x 1440 @ 175 Hz",
            is_primary=True,
            active_profile_name="sRGB (Standard)",
            active_profile_path="",
            profile_source="Windows Standard (sRGB)",
            use_per_user=False,
            edid=edid,
        )
        with tempfile.TemporaryDirectory() as tmp:
            with patch("treibwerk.core.monitor_color.get_staging_dir", return_value=Path(tmp)):
                with patch("treibwerk.core.monitor_color._install_and_activate_profile", return_value=(True, "OK")) as mock_inst:
                    ok, msg = apply_edid_profile_for_monitor(mon)
                    self.assertTrue(ok, msg)
                    mock_inst.assert_called_once()
                    self.assertEqual(mock_inst.call_args[0][0], mon.device_id)
                    generated_file = mock_inst.call_args[0][1]
                    self.assertTrue(generated_file.is_file())
                    ok_val, _ = validate_icc_profile_file(generated_file)
                    self.assertTrue(ok_val)

                    bad_ext = Path(tmp) / "fake.txt"
                    bad_ext.write_text("x", encoding="utf-8")
                    ok_imp, _ = import_color_profile_for_monitor(mon, bad_ext)
                    self.assertFalse(ok_imp)

    def test_monitor_catalog_hwid_and_2012_oem_upgrade_while_blocking_bloatware(self) -> None:
        dev = DeviceInfo(
            instance_id=r"DISPLAY\GSM7798\5&1234&0&UID4353",
            description="PnP-Monitor (Standard)",
            class_name="Monitor",
            class_guid="{4d36e96e-e325-11ce-bfc1-08002be10318}",
            manufacturer="(Standardmonitortypen)",
            status="OK",
            driver_version="10.0.26100.1",
            driver_date="2006-06-21",
            hardware_ids=[r"MONITOR\GSM7798", r"*PNP09FF"],
        )
        self.assertEqual(extract_catalog_query_hwids(dev), [r"MONITOR\GSM7798"])

        cand = UpdateCandidate(
            device_instance_id=dev.instance_id,
            device_name="LG ULTRAGEAR+",
            driver_class="Monitor",
            matched_hwid=r"MONITOR\GSM7798",
            current_version="10.0.26100.1",
            current_date="2006-06-21",
            new_version="1.0.0.0",
            new_date="2023-05-10",
            provider="LG Electronics",
            source="Microsoft Update Catalog",
            title="LG Electronics - Monitor - 1.0.0.0",
            update_id="lg-mon-icm",
        )
        newer = is_candidate_newer_for_device(dev, cand.new_version, cand.new_date)
        self.assertTrue(newer)
        self.assertFalse(is_oem_companion_bloatware_candidate("LG Electronics - Monitor - 1.0.0.0", "Monitor", "LG Electronics"))
        self.assertTrue(is_oem_companion_bloatware_candidate("LG Monitor App - SoftwareComponent", "SoftwareComponent", "LG"))

    def test_tools_view_display_color_page(self) -> None:
        tv = ToolsView()
        self.assertEqual(tv.tools_stack.count(), 7)
        tv.open_subpage(6)
        self.assertEqual(tv.tools_stack.currentIndex(), 6)

        edid = parse_edid_colorimetry(_make_synthetic_edid())
        assert edid is not None
        mon_oem = MonitorColorInfo(
            display_name=r"\\.\DISPLAY1",
            monitor_device_name=r"\\.\DISPLAY1\Monitor0",
            device_id=r"MONITOR\MSI3DB8\1",
            pnp_id="MSI3DB8",
            friendly_name="MSI MPG321QRF-QD",
            resolution="2560 x 1440 @ 175 Hz",
            is_primary=True,
            active_profile_name="MPG321QRF-QD.icm",
            active_profile_path=r"C:\Windows\System32\spool\drivers\color\MPG321QRF-QD.icm",
            profile_source="OEM / Benutzer",
            use_per_user=False,
            edid=edid,
        )
        mon_edid = MonitorColorInfo(
            display_name=r"\\.\DISPLAY2",
            monitor_device_name=r"\\.\DISPLAY2\Monitor0",
            device_id=r"MONITOR\AUSAA02\1",
            pnp_id="AUSAA02",
            friendly_name="ROG XG27AQWMG",
            resolution="2560 x 1440 @ 240 Hz",
            is_primary=False,
            active_profile_name="Treibwerk_AUSAA02_DISPLAY2_EDID.icm",
            active_profile_path=r"C:\Windows\System32\spool\drivers\color\Treibwerk_AUSAA02_DISPLAY2_EDID.icm",
            profile_source="Treibwerk EDID",
            use_per_user=False,
            edid=edid,
        )
        mon_default = MonitorColorInfo(
            display_name=r"\\.\DISPLAY3",
            monitor_device_name=r"\\.\DISPLAY3\Monitor0",
            device_id=r"MONITOR\DEL1234\1",
            pnp_id="DEL1234",
            friendly_name="Dell Monitor",
            resolution="1920 x 1080 @ 60 Hz",
            is_primary=False,
            active_profile_name="sRGB Color Space Profile.icm",
            active_profile_path="",
            profile_source="Windows Standard (sRGB)",
            use_per_user=False,
            edid=None,
        )
        monitors = [mon_oem, mon_edid, mon_default]
        tv.set_monitors_color_info(monitors)
        self.assertEqual(tv.tbl_monitors.rowCount(), 3)
        self.assertTrue(tv.btn_mon_apply_edid.isEnabled())
        self.assertTrue(tv.btn_mon_reset.isEnabled())
        tv.set_theme_mode("light")
        tv.set_monitors_color_info(monitors)
        self.assertEqual(tv.tbl_monitors.rowCount(), 3)

    def test_all_ui_palette_keys_exist_in_theme_palettes(self) -> None:
        from treibwerk.ui.theme import THEME_PALETTES

        dark_keys = set(THEME_PALETTES["dark"])
        light_keys = set(THEME_PALETTES["light"])
        self.assertEqual(dark_keys, light_keys)

        ui_dir = ROOT / "Quellcode" / "treibwerk" / "ui"
        pat = re.compile(r"\b(?:pal|p|palette|colors)\[(['\"])([a-zA-Z0-9_]+)\1\]")
        invalid: list[str] = []
        for py_file in sorted(ui_dir.rglob("*.py")):
            text = py_file.read_text(encoding="utf-8")
            for line_no, line in enumerate(text.splitlines(), 1):
                for m in pat.finditer(line):
                    key = m.group(2)
                    if key not in dark_keys or key not in light_keys:
                        invalid.append(f"{py_file.relative_to(ROOT)}:{line_no}: {key}")
        self.assertEqual(invalid, [], f"Ungültige Palettenschlüssel gefunden: {invalid}")


if __name__ == "__main__":
    unittest.main()
