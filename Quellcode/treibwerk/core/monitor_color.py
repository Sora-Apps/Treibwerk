from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import os
import re
import shutil
import struct
import subprocess
import winreg
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from treibwerk.config import get_staging_dir


# CIE 1931 xy Referenz-Farbräume
_SRGB_TRIANGLE: tuple[tuple[float, float], ...] = (
    (0.6400, 0.3300),
    (0.3000, 0.6000),
    (0.1500, 0.0600),
)
_DCI_P3_TRIANGLE: tuple[tuple[float, float], ...] = (
    (0.6800, 0.3200),
    (0.2650, 0.6900),
    (0.1500, 0.0600),
)
_SRGB_WHITE = (0.3127, 0.3290)
_D50_XYZ = (0.9642, 1.0000, 0.8249)

# Bradford-Transformationsmatrix (XYZ -> Kegelantwort & Inverse)
_BRADFORD = (
    (0.8951000, 0.2664000, -0.1614000),
    (-0.7502000, 1.7135000, 0.0367000),
    (0.0389000, -0.0685000, 1.0296000),
)
_BRADFORD_INV = (
    (0.9869929, -0.1470543, 0.1599627),
    (0.4323053, 0.5183603, 0.0492912),
    (-0.0085287, 0.0400428, 0.9684867),
)

_WCS_SCOPE_SYSTEM = 0
_WCS_SCOPE_CURRENT_USER = 1
_CPT_ICC = 0
_CPST_NONE = 4
_CLASS_MONITOR_FOURCC = 0x6D6E7472  # 'mntr'
_PROFILE_READ = 1
_OPEN_EXISTING = 3
_FILE_SHARE_READ = 1


@dataclass(frozen=True)
class EdidColorimetry:
    manufacturer_id: str
    product_code: str
    model_name: str
    serial_number: str
    gamma: float
    red_xy: tuple[float, float]
    green_xy: tuple[float, float]
    blue_xy: tuple[float, float]
    white_xy: tuple[float, float]
    srgb_coverage_pct: float
    dci_p3_coverage_pct: float
    native_resolution: str = ""


@dataclass
class MonitorColorInfo:
    display_name: str
    monitor_device_name: str
    device_id: str
    pnp_id: str
    friendly_name: str
    resolution: str
    is_primary: bool
    active_profile_name: str
    active_profile_path: str
    profile_source: str
    use_per_user: bool
    edid: EdidColorimetry | None = None
    icc_summary: str = ""


def _polygon_area(poly: list[tuple[float, float]]) -> float:
    n = len(poly)
    if n < 3:
        return 0.0
    area = 0.0
    for i in range(n):
        x1, y1 = poly[i]
        x2, y2 = poly[(i + 1) % n]
        area += x1 * y2 - x2 * y1
    return abs(area) * 0.5


def _sutherland_hodgman_clip(
    subject: list[tuple[float, float]],
    clip: tuple[tuple[float, float], ...],
) -> list[tuple[float, float]]:
    """Schneidet ein konvexes/beliebiges Polygon gegen ein konvexes Referenzdreieck (CCW)."""
    output = list(subject)
    # Sicherstellen, dass das Clip-Dreieck gegen den Uhrzeigersinn (CCW) orientiert ist
    if len(clip) >= 3:
        ax, ay = clip[0]
        bx, by = clip[1]
        cx, cy = clip[2]
        if (bx - ax) * (cy - ay) - (by - ay) * (cx - ax) < 0:
            clip_pts = list(reversed(clip))
        else:
            clip_pts = list(clip)
    else:
        return []

    def _inside(p: tuple[float, float], a: tuple[float, float], b: tuple[float, float]) -> bool:
        return (b[0] - a[0]) * (p[1] - a[1]) - (b[1] - a[1]) * (p[0] - a[0]) >= -1e-12

    def _intersect(
        p1: tuple[float, float],
        p2: tuple[float, float],
        a: tuple[float, float],
        b: tuple[float, float],
    ) -> tuple[float, float]:
        dc = (a[0] - b[0], a[1] - b[1])
        dp = (p1[0] - p2[0], p1[1] - p2[1])
        n1 = a[0] * b[1] - a[1] * b[0]
        n2 = p1[0] * p2[1] - p1[1] * p2[0]
        denom = dc[0] * dp[1] - dc[1] * dp[0]
        if abs(denom) < 1e-12:
            return p2
        return ((n1 * dp[0] - n2 * dc[0]) / denom, (n1 * dp[1] - n2 * dc[1]) / denom)

    for i in range(len(clip_pts)):
        a = clip_pts[i]
        b = clip_pts[(i + 1) % len(clip_pts)]
        input_list = output
        output = []
        if not input_list:
            break
        s = input_list[-1]
        for e in input_list:
            if _inside(e, a, b):
                if not _inside(s, a, b):
                    output.append(_intersect(s, e, a, b))
                output.append(e)
            elif _inside(s, a, b):
                output.append(_intersect(s, e, a, b))
            s = e
    return output


def _gamut_coverage_pct(
    monitor_tri: tuple[tuple[float, float], tuple[float, float], tuple[float, float]],
    ref_tri: tuple[tuple[float, float], ...],
) -> float:
    ref_area = _polygon_area(list(ref_tri))
    if ref_area <= 1e-9:
        return 0.0
    clipped = _sutherland_hodgman_clip(list(monitor_tri), ref_tri)
    cov = (_polygon_area(clipped) / ref_area) * 100.0
    return round(max(0.0, min(100.0, cov)), 1)


def parse_edid_colorimetry(edid: bytes) -> EdidColorimetry | None:
    """Parst EDID-Rohdaten (min. 128 Bytes) und extrahiert Primärfarben, Weißpunkt & Gamma."""
    if not edid or len(edid) < 128:
        return None
    if edid[:8] != b"\x00\xff\xff\xff\xff\xff\xff\x00":
        return None

    mfg_raw = struct.unpack(">H", edid[8:10])[0]
    c1 = chr(((mfg_raw >> 10) & 0x1F) + 64)
    c2 = chr(((mfg_raw >> 5) & 0x1F) + 64)
    c3 = chr((mfg_raw & 0x1F) + 64)
    mfg_id = f"{c1}{c2}{c3}"
    if not all("A" <= ch <= "Z" for ch in mfg_id):
        mfg_id = "MON"

    prod_code = f"{struct.unpack('<H', edid[10:12])[0]:04X}"

    gamma_byte = edid[23]
    if gamma_byte == 0xFF or gamma_byte == 0:
        gamma = 2.2
    else:
        gamma = round(max(1.0, min(3.5, (gamma_byte + 100) / 100.0)), 2)

    rg_low = edid[25]
    bw_low = edid[26]
    rx = ((edid[27] << 2) | ((rg_low >> 6) & 0x03)) / 1024.0
    ry = ((edid[28] << 2) | ((rg_low >> 4) & 0x03)) / 1024.0
    gx = ((edid[29] << 2) | ((rg_low >> 2) & 0x03)) / 1024.0
    gy = ((edid[30] << 2) | (rg_low & 0x03)) / 1024.0
    bx = ((edid[31] << 2) | ((bw_low >> 6) & 0x03)) / 1024.0
    by = ((edid[32] << 2) | ((bw_low >> 4) & 0x03)) / 1024.0
    wx = ((edid[33] << 2) | ((bw_low >> 2) & 0x03)) / 1024.0
    wy = ((edid[34] << 2) | (bw_low & 0x03)) / 1024.0

    coords = (rx, ry, gx, gy, bx, by, wx, wy)
    tri_area = _polygon_area([(rx, ry), (gx, gy), (bx, by)])
    if any(c <= 0.01 or c >= 0.99 for c in coords) or tri_area < 1e-4:
        red_xy, green_xy, blue_xy = _SRGB_TRIANGLE
        white_xy = _SRGB_WHITE
    else:
        red_xy = (round(rx, 4), round(ry, 4))
        green_xy = (round(gx, 4), round(gy, 4))
        blue_xy = (round(bx, 4), round(by, 4))
        white_xy = (round(wx, 4), round(wy, 4))

    model_name = ""
    serial_number = ""
    native_res = ""
    for off in (54, 72, 90, 108):
        blk = edid[off:off + 18]
        if len(blk) < 18:
            continue
        if blk[0] == 0 and blk[1] == 0 and blk[2] == 0:
            tag = blk[3]
            text = blk[5:18].decode("ascii", errors="ignore").replace("\x00", "").strip()
            if tag == 0xFC and text and not model_name:
                model_name = text
            elif tag == 0xFF and text and not serial_number:
                serial_number = text
        elif not native_res and (blk[0] != 0 or blk[1] != 0):
            h_active = blk[2] | ((blk[4] & 0xF0) << 4)
            v_active = blk[5] | ((blk[7] & 0xF0) << 4)
            if 320 <= h_active <= 16384 and 240 <= v_active <= 16384:
                native_res = f"{h_active} x {v_active}"

    srgb_cov = _gamut_coverage_pct((red_xy, green_xy, blue_xy), _SRGB_TRIANGLE)
    p3_cov = _gamut_coverage_pct((red_xy, green_xy, blue_xy), _DCI_P3_TRIANGLE)

    return EdidColorimetry(
        manufacturer_id=mfg_id,
        product_code=prod_code,
        model_name=model_name,
        serial_number=serial_number,
        gamma=gamma,
        red_xy=red_xy,
        green_xy=green_xy,
        blue_xy=blue_xy,
        white_xy=white_xy,
        srgb_coverage_pct=srgb_cov,
        dci_p3_coverage_pct=p3_cov,
        native_resolution=native_res,
    )


def _mat3_mul_vec(m: tuple[tuple[float, ...], ...], v: tuple[float, float, float]) -> tuple[float, float, float]:
    return (
        m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
        m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
        m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
    )


def _mat3_mul(a: tuple[tuple[float, ...], ...], b: tuple[tuple[float, ...], ...]) -> tuple[tuple[float, float, float], ...]:
    return tuple(
        tuple(sum(a[r][k] * b[k][c] for k in range(3)) for c in range(3))
        for r in range(3)
    )


def _mat3_inv(m: tuple[tuple[float, float, float], ...]) -> tuple[tuple[float, float, float], ...]:
    a, b, c = m[0]
    d, e, f = m[1]
    g, h, i = m[2]
    det = a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)
    if abs(det) < 1e-12:
        raise ValueError("Singuläre Farbmatrix")
    inv_det = 1.0 / det
    return (
        ((e * i - f * h) * inv_det, (c * h - b * i) * inv_det, (b * f - c * e) * inv_det),
        ((f * g - d * i) * inv_det, (a * i - c * g) * inv_det, (c * d - a * f) * inv_det),
        ((d * h - e * g) * inv_det, (b * g - a * h) * inv_det, (a * e - b * d) * inv_det),
    )


def _compute_d50_rgb_to_xyz_matrix(edid: EdidColorimetry) -> tuple[tuple[float, float, float], ...]:
    def _xy_to_XYZ_unit_y(xy: tuple[float, float]) -> tuple[float, float, float]:
        x, y = xy
        return (x / y, 1.0, (1.0 - x - y) / y)

    xr, yr, zr = _xy_to_XYZ_unit_y(edid.red_xy)
    xg, yg, zg = _xy_to_XYZ_unit_y(edid.green_xy)
    xb, yb, zb = _xy_to_XYZ_unit_y(edid.blue_xy)
    xw, yw, zw = _xy_to_XYZ_unit_y(edid.white_xy)

    m_prim = ((xr, xg, xb), (yr, yg, yb), (zr, zg, zb))
    sr, sg, sb = _mat3_mul_vec(_mat3_inv(m_prim), (xw, yw, zw))
    m_src = (
        (sr * xr, sg * xg, sb * xb),
        (sr * yr, sg * yg, sb * yb),
        (sr * zr, sg * zg, sb * zb),
    )

    # Bradford-Adaption vom Monitor-Weißpunkt auf D50
    src_cone = _mat3_mul_vec(_BRADFORD, (xw, yw, zw))
    dst_cone = _mat3_mul_vec(_BRADFORD, _D50_XYZ)
    diag = (
        (dst_cone[0] / src_cone[0], 0.0, 0.0),
        (0.0, dst_cone[1] / src_cone[1], 0.0),
        (0.0, 0.0, dst_cone[2] / src_cone[2]),
    )
    m_adapt = _mat3_mul(_BRADFORD_INV, _mat3_mul(diag, _BRADFORD))
    return _mat3_mul(m_adapt, m_src)


def _s15fixed16(val: float) -> int:
    return int(round(val * 65536.0))


def _pack_xyz_tag(x: float, y: float, z: float) -> bytes:
    return struct.pack(">4sIiii", b"XYZ ", 0, _s15fixed16(x), _s15fixed16(y), _s15fixed16(z))


def _pack_curv_gamma_tag(gamma: float) -> bytes:
    u8f8 = max(1, min(65535, int(round(gamma * 256.0))))
    return struct.pack(">4sIIH", b"curv", 0, 1, u8f8)


def _pack_text_tag(text: str) -> bytes:
    raw = text.encode("ascii", errors="replace") + b"\x00"
    return struct.pack(">4sI", b"text", 0) + raw


def _pack_desc_tag(text: str) -> bytes:
    ascii_bytes = text.encode("ascii", errors="replace") + b"\x00"
    # textDescriptionType (ICC v2): 'desc', reserved=0, ascii_len, ascii_bytes, unicode_lang(4), unicode_cnt(4), scriptcode(2), mac_len(1), mac_67(67)
    header = struct.pack(">4sII", b"desc", 0, len(ascii_bytes))
    trailer = struct.pack(">IIHB", 0, 0, 0, 0) + (b"\x00" * 67)
    return header + ascii_bytes + trailer


def build_icc_v2_profile_bytes(edid: EdidColorimetry, description: str | None = None) -> bytes:
    """Erstellt ein standardkonformes ICC-v2.4-Monitorprofil (Display/RGB) aus EDID-Daten."""
    mat = _compute_d50_rgb_to_xyz_matrix(edid)
    r_xyz = (mat[0][0], mat[1][0], mat[2][0])
    g_xyz = (mat[0][1], mat[1][1], mat[2][1])
    b_xyz = (mat[0][2], mat[1][2], mat[2][2])

    label = description or f"{edid.model_name or (edid.manufacturer_id + edid.product_code)} (Treibwerk EDID)"
    tags: list[tuple[bytes, bytes]] = [
        (b"desc", _pack_desc_tag(label)),
        (b"cprt", _pack_text_tag("Treibwerk EDID-Farbprofil (ICC v2.4)")),
        (b"wtpt", _pack_xyz_tag(*_D50_XYZ)),
        (b"bkpt", _pack_xyz_tag(0.0, 0.0, 0.0)),
        (b"rXYZ", _pack_xyz_tag(*r_xyz)),
        (b"gXYZ", _pack_xyz_tag(*g_xyz)),
        (b"bXYZ", _pack_xyz_tag(*b_xyz)),
        (b"rTRC", _pack_curv_gamma_tag(edid.gamma)),
        (b"gTRC", _pack_curv_gamma_tag(edid.gamma)),
        (b"bTRC", _pack_curv_gamma_tag(edid.gamma)),
    ]

    tag_count = len(tags)
    table_size = 4 + tag_count * 12
    data_offset = 128 + table_size

    table_entries = bytearray()
    tag_payload = bytearray()
    for sig, payload in tags:
        offset = data_offset + len(tag_payload)
        size = len(payload)
        table_entries += struct.pack(">4sII", sig, offset, size)
        tag_payload += payload
        pad = (-len(payload)) % 4
        if pad:
            tag_payload += b"\x00" * pad

    total_size = 128 + table_size + len(tag_payload)
    now = datetime.now(timezone.utc)
    mfg_fourcc = (edid.manufacturer_id + "    ")[:4].encode("ascii", errors="replace")
    model_fourcc = (edid.product_code + "    ")[:4].encode("ascii", errors="replace")

    header = bytearray(128)
    struct.pack_into(
        ">I4sI4s4s4sHHHHHH4s4sII4s4sQIIII4s",
        header,
        0,
        total_size,
        b"    ",
        0x02400000,  # ICC v2.4.0
        b"mntr",
        b"RGB ",
        b"XYZ ",
        now.year,
        now.month,
        now.day,
        now.hour,
        now.minute,
        now.second,
        b"acsp",
        b"MSFT",
        0,
        0,
        mfg_fourcc,
        model_fourcc,
        0,
        0,
        _s15fixed16(_D50_XYZ[0]),
        _s15fixed16(_D50_XYZ[1]),
        _s15fixed16(_D50_XYZ[2]),
        b"TRBW",
    )

    profile = bytearray(header) + struct.pack(">I", tag_count) + table_entries + tag_payload

    # ICC-Profil-ID (MD5 mit genullten Feldern Header-Flags [44..47], Intent [64..67], ID [84..99])
    for_md5 = bytearray(profile)
    for_md5[44:48] = b"\x00" * 4
    for_md5[64:68] = b"\x00" * 4
    for_md5[84:100] = b"\x00" * 16
    profile[84:100] = hashlib.md5(for_md5).digest()
    return bytes(profile)


def _get_mscms():
    return ctypes.WinDLL("mscms", use_last_error=True)


def validate_icc_profile_file(path: Path) -> tuple[bool, str]:
    """Prüft eine .icm/.icc-Datei strukturell und über Windows mscms.dll (IsColorProfileValid)."""
    if not path.is_file():
        return False, "Profildatei nicht gefunden."
    try:
        head = path.read_bytes()[:128]
    except Exception as exc:
        return False, f"Datei nicht lesbar: {exc}"
    if len(head) < 128 or head[36:40] != b"acsp":
        return False, "Ungültiger ICC-Header ('acsp'-Signatur fehlt)."

    try:
        mscms = _get_mscms()

        class _PROFILE(ctypes.Structure):
            _fields_ = [
                ("dwType", wt.DWORD),
                ("pProfileData", ctypes.c_void_p),
                ("cbDataSize", wt.DWORD),
            ]

        path_str = str(path)
        buf = ctypes.create_unicode_buffer(path_str)
        prof = _PROFILE(
            _PROFILE_READ,
            ctypes.cast(buf, ctypes.c_void_p),
            (len(path_str) + 1) * ctypes.sizeof(ctypes.c_wchar),
        )
        mscms.OpenColorProfileW.argtypes = [ctypes.POINTER(_PROFILE), wt.DWORD, wt.DWORD, wt.DWORD]
        mscms.OpenColorProfileW.restype = wt.HANDLE
        mscms.IsColorProfileValid.argtypes = [wt.HANDLE, ctypes.POINTER(wt.BOOL)]
        mscms.IsColorProfileValid.restype = wt.BOOL
        mscms.CloseColorProfile.argtypes = [wt.HANDLE]
        mscms.CloseColorProfile.restype = wt.BOOL

        h_prof = mscms.OpenColorProfileW(ctypes.byref(prof), _PROFILE_READ, _FILE_SHARE_READ, _OPEN_EXISTING)
        if not h_prof:
            return False, f"OpenColorProfileW fehlgeschlagen (Fehler {ctypes.get_last_error()})."
        try:
            is_valid = wt.BOOL(False)
            ok = mscms.IsColorProfileValid(h_prof, ctypes.byref(is_valid))
            if not ok or not is_valid.value:
                return False, "Windows mscms.dll lehnt das Farbprofil als ungültig ab."
            return True, "Gültiges ICC-Farbprofil."
        finally:
            mscms.CloseColorProfile(h_prof)
    except Exception as exc:
        return False, f"ICC-Validierung fehlgeschlagen: {exc}"


def get_windows_color_directory() -> Path:
    try:
        mscms = _get_mscms()
        mscms.GetColorDirectoryW.argtypes = [wt.LPCWSTR, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
        mscms.GetColorDirectoryW.restype = wt.BOOL
        size = wt.DWORD(520)
        buf = ctypes.create_unicode_buffer(size.value)
        if mscms.GetColorDirectoryW(None, buf, ctypes.byref(size)):
            return Path(buf.value)
    except Exception:
        pass
    win_dir = os.environ.get("WINDIR", r"C:\Windows")
    return Path(win_dir) / "System32" / "spool" / "drivers" / "color"


def _get_wcs_default_profile(monitor_device_name: str, use_per_user: bool) -> str:
    try:
        mscms = _get_mscms()
        mscms.WcsGetDefaultColorProfileSize.argtypes = [
            wt.DWORD, wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.POINTER(wt.DWORD)
        ]
        mscms.WcsGetDefaultColorProfileSize.restype = wt.BOOL
        mscms.WcsGetDefaultColorProfile.argtypes = [
            wt.DWORD, wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.LPWSTR
        ]
        mscms.WcsGetDefaultColorProfile.restype = wt.BOOL

        scope = _WCS_SCOPE_CURRENT_USER if use_per_user else _WCS_SCOPE_SYSTEM
        cb = wt.DWORD(0)
        mscms.WcsGetDefaultColorProfileSize(
            scope, monitor_device_name, _CPT_ICC, _CPST_NONE, 0, ctypes.byref(cb)
        )
        if cb.value == 0:
            # Fallback: System-Scope prüfen, falls Benutzer-Scope leer ist
            if use_per_user:
                mscms.WcsGetDefaultColorProfileSize(
                    _WCS_SCOPE_SYSTEM, monitor_device_name, _CPT_ICC, _CPST_NONE, 0, ctypes.byref(cb)
                )
                scope = _WCS_SCOPE_SYSTEM
            if cb.value == 0:
                return ""
        buf = ctypes.create_unicode_buffer(cb.value // 2 + 2)
        if mscms.WcsGetDefaultColorProfile(
            scope, monitor_device_name, _CPT_ICC, _CPST_NONE, 0, cb.value, buf
        ):
            return buf.value.strip()
    except Exception:
        pass
    return ""


def _get_use_per_user_profiles(monitor_device_name: str) -> bool:
    try:
        mscms = _get_mscms()
        mscms.WcsGetUsePerUserProfiles.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.POINTER(wt.BOOL)]
        mscms.WcsGetUsePerUserProfiles.restype = wt.BOOL
        flag = wt.BOOL(False)
        if mscms.WcsGetUsePerUserProfiles(monitor_device_name, _CLASS_MONITOR_FOURCC, ctypes.byref(flag)):
            return bool(flag.value)
    except Exception:
        pass
    return False


def _read_edid_for_device_id(device_id: str) -> bytes | None:
    """Liest die EDID-Rohdaten über die Monitor-DeviceID aus der Windows-Registry."""
    if not device_id or "\\" not in device_id:
        return None
    parts = device_id.split("\\")
    if len(parts) < 3 or parts[0].upper() != "MONITOR":
        return None
    pnp = parts[1]
    driver_target = "\\".join(parts[2:]).lower()

    base_path = rf"SYSTEM\CurrentControlSet\Enum\DISPLAY\{pnp}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path) as pnp_key:
            sub_count = winreg.QueryInfoKey(pnp_key)[0]
            for idx in range(sub_count):
                inst_name = winreg.EnumKey(pnp_key, idx)
                try:
                    with winreg.OpenKey(pnp_key, inst_name) as inst_key:
                        drv_val, _ = winreg.QueryValueEx(inst_key, "Driver")
                        if str(drv_val).strip().lower() != driver_target:
                            continue
                        with winreg.OpenKey(inst_key, "Device Parameters") as dp_key:
                            edid_val, _ = winreg.QueryValueEx(dp_key, "EDID")
                            if isinstance(edid_val, (bytes, bytearray)) and len(edid_val) >= 128:
                                return bytes(edid_val)
                except OSError:
                    continue
    except OSError:
        return None
    return None


def _enumerate_active_display_monitors() -> list[tuple[str, str, str, str, bool]]:
    """Liefert (display_name, monitor_device_name, device_id, device_string, is_primary)."""
    user32 = ctypes.WinDLL("user32", use_last_error=True)

    class _DISPLAY_DEVICEW(ctypes.Structure):
        _fields_ = [
            ("cb", wt.DWORD),
            ("DeviceName", wt.WCHAR * 32),
            ("DeviceString", wt.WCHAR * 128),
            ("StateFlags", wt.DWORD),
            ("DeviceID", wt.WCHAR * 128),
            ("DeviceKey", wt.WCHAR * 128),
        ]

    user32.EnumDisplayDevicesW.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.POINTER(_DISPLAY_DEVICEW), wt.DWORD]
    user32.EnumDisplayDevicesW.restype = wt.BOOL

    _ACTIVE = 0x1
    _PRIMARY = 0x4
    results: list[tuple[str, str, str, str, bool]] = []

    i = 0
    while True:
        dd = _DISPLAY_DEVICEW()
        dd.cb = ctypes.sizeof(_DISPLAY_DEVICEW)
        if not user32.EnumDisplayDevicesW(None, i, ctypes.byref(dd), 0):
            break
        i += 1
        if not (dd.StateFlags & _ACTIVE):
            continue
        is_primary = bool(dd.StateFlags & _PRIMARY)
        disp_name = dd.DeviceName
        j = 0
        while True:
            md = _DISPLAY_DEVICEW()
            md.cb = ctypes.sizeof(_DISPLAY_DEVICEW)
            if not user32.EnumDisplayDevicesW(disp_name, j, ctypes.byref(md), 0):
                break
            j += 1
            if not (md.StateFlags & _ACTIVE):
                continue
            results.append((disp_name, md.DeviceName, md.DeviceID, md.DeviceString, is_primary))
    return results


def _read_current_display_resolution(display_name: str) -> str:
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)

        class _DEVMODEW(ctypes.Structure):
            _fields_ = [
                ("dmDeviceName", wt.WCHAR * 32),
                ("dmSpecVersion", wt.WORD),
                ("dmDriverVersion", wt.WORD),
                ("dmSize", wt.WORD),
                ("dmDriverExtra", wt.WORD),
                ("dmFields", wt.DWORD),
                ("dmPositionX", ctypes.c_long),
                ("dmPositionY", ctypes.c_long),
                ("dmDisplayOrientation", wt.DWORD),
                ("dmDisplayFixedOutput", wt.DWORD),
                ("dmColor", ctypes.c_short),
                ("dmDuplex", ctypes.c_short),
                ("dmYResolution", ctypes.c_short),
                ("dmTTOption", ctypes.c_short),
                ("dmCollate", ctypes.c_short),
                ("dmFormName", wt.WCHAR * 32),
                ("dmLogPixels", wt.WORD),
                ("dmBitsPerPel", wt.DWORD),
                ("dmPelsWidth", wt.DWORD),
                ("dmPelsHeight", wt.DWORD),
                ("dmDisplayFlags", wt.DWORD),
                ("dmDisplayFrequency", wt.DWORD),
                ("dmICMMethod", wt.DWORD),
                ("dmICMIntent", wt.DWORD),
                ("dmMediaType", wt.DWORD),
                ("dmDitherType", wt.DWORD),
                ("dmReserved1", wt.DWORD),
                ("dmReserved2", wt.DWORD),
                ("dmPanningWidth", wt.DWORD),
                ("dmPanningHeight", wt.DWORD),
            ]

        dm = _DEVMODEW()
        dm.dmSize = ctypes.sizeof(_DEVMODEW)
        if user32.EnumDisplaySettingsW(display_name, -1, ctypes.byref(dm)):
            hz = f" @ {dm.dmDisplayFrequency} Hz" if dm.dmDisplayFrequency else ""
            return f"{dm.dmPelsWidth} x {dm.dmPelsHeight}{hz}"
    except Exception:
        pass
    return ""


def _read_icc_description_tag(path: Path) -> str:
    try:
        data = path.read_bytes()
        if len(data) < 132:
            return ""
        tag_count = struct.unpack(">I", data[128:132])[0]
        for idx in range(min(tag_count, 64)):
            off = 132 + idx * 12
            if off + 12 > len(data):
                break
            sig, t_off, t_size = struct.unpack(">4sII", data[off:off + 12])
            if sig == b"desc" and t_off + 12 <= len(data) and t_size >= 12:
                if data[t_off:t_off + 4] == b"desc":
                    alen = struct.unpack(">I", data[t_off + 8:t_off + 12])[0]
                    raw = data[t_off + 12:t_off + 12 + min(alen, 128)]
                    return raw.split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
                if data[t_off:t_off + 4] == b"mluc" and t_off + 28 <= len(data):
                    rec_len, rec_off = struct.unpack(">II", data[t_off + 20:t_off + 28])
                    start = t_off + rec_off
                    raw = data[start:start + min(rec_len, 256)]
                    return raw.decode("utf-16-be", errors="ignore").replace("\x00", "").strip()
    except Exception:
        pass
    return ""


def list_connected_monitors_color_info() -> list[MonitorColorInfo]:
    """Listet alle aktiven Monitore inkl. EDID-Farbraum & aktivem Windows-Farbprofil auf."""
    color_dir = get_windows_color_directory()
    monitors: list[MonitorColorInfo] = []

    for disp_name, mon_dev_name, dev_id, dev_str, is_primary in _enumerate_active_display_monitors():
        parts = dev_id.split("\\")
        pnp_id = parts[1].upper() if len(parts) >= 2 else "MONITOR"

        edid_bytes = _read_edid_for_device_id(dev_id)
        edid_info = parse_edid_colorimetry(edid_bytes) if edid_bytes else None

        wcs_key = dev_id or mon_dev_name
        use_per_user = _get_use_per_user_profiles(wcs_key)
        active_name = _get_wcs_default_profile(wcs_key, use_per_user)
        active_path = ""
        if active_name:
            cand = Path(active_name)
            if not cand.is_absolute():
                cand = color_dir / active_name
            active_path = str(cand)
            active_name = cand.name

        if not active_name:
            source = "Windows Standard (sRGB)"
        elif active_name.lower().startswith("treibwerk_"):
            source = "Treibwerk EDID"
        else:
            source = "OEM / Benutzer"

        friendly = (
            (edid_info.model_name if edid_info and edid_info.model_name else "")
            or dev_str
            or pnp_id
        )
        if friendly.lower() in ("generic pnp monitor", "pnP-monitor (standard)", "pnp-monitor (standard)") and edid_info:
            friendly = edid_info.model_name or f"{edid_info.manufacturer_id} {edid_info.product_code}"

        icc_desc = _read_icc_description_tag(Path(active_path)) if active_path and Path(active_path).is_file() else ""
        if edid_info:
            summary = (
                f"sRGB {edid_info.srgb_coverage_pct:.0f} % · DCI-P3 {edid_info.dci_p3_coverage_pct:.0f} % · "
                f"Gamma {edid_info.gamma:.2f}"
            )
        else:
            summary = "EDID nicht verfügbar"
        if icc_desc:
            summary = f"{summary} · {icc_desc}"

        res = _read_current_display_resolution(disp_name) or (edid_info.native_resolution if edid_info else "")
        monitors.append(
            MonitorColorInfo(
                display_name=disp_name,
                monitor_device_name=mon_dev_name,
                device_id=dev_id,
                pnp_id=pnp_id,
                friendly_name=friendly,
                resolution=res or "Unbekannt",
                is_primary=is_primary,
                active_profile_name=active_name or "sRGB (Standard)",
                active_profile_path=active_path,
                profile_source=source,
                use_per_user=use_per_user,
                edid=edid_info,
                icc_summary=summary,
            )
        )
    return monitors


def _install_and_activate_profile(
    monitor_device_name: str,
    profile_src_path: Path,
    per_user: bool | None = None,
    *,
    set_default: bool = True,
) -> tuple[bool, str]:
    ok_valid, valid_msg = validate_icc_profile_file(profile_src_path)
    if not ok_valid:
        return False, valid_msg

    mscms = _get_mscms()
    mscms.InstallColorProfileW.argtypes = [wt.LPCWSTR, wt.LPCWSTR]
    mscms.InstallColorProfileW.restype = wt.BOOL
    mscms.WcsAssociateColorProfileWithDevice.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR]
    mscms.WcsAssociateColorProfileWithDevice.restype = wt.BOOL
    mscms.WcsSetDefaultColorProfile.argtypes = [wt.DWORD, wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.DWORD, wt.LPCWSTR]
    mscms.WcsSetDefaultColorProfile.restype = wt.BOOL

    if not mscms.InstallColorProfileW(None, str(profile_src_path)):
        err = ctypes.get_last_error()
        installed_target = get_windows_color_directory() / profile_src_path.name
        ok_existing, _ = validate_icc_profile_file(installed_target) if installed_target.is_file() else (False, "")
        if not ok_existing:
            return False, f"InstallColorProfileW fehlgeschlagen (Fehler {err})."

    profile_filename = profile_src_path.name
    if per_user is None:
        per_user = _get_use_per_user_profiles(monitor_device_name)

    # Zuerst aktuellen Benutzer-Scope versuchen, bei Nicht-Admin automatisch Fallback auf User-Scope
    scopes_to_try = [_WCS_SCOPE_CURRENT_USER] if per_user else [_WCS_SCOPE_SYSTEM, _WCS_SCOPE_CURRENT_USER]
    last_err = 0
    for scope in scopes_to_try:
        if mscms.WcsAssociateColorProfileWithDevice(scope, profile_filename, monitor_device_name):
            if not set_default:
                return True, f"Farbprofil '{profile_filename}' zugeordnet."
            if mscms.WcsSetDefaultColorProfile(
                scope, monitor_device_name, _CPT_ICC, _CPST_NONE, 0, profile_filename
            ):
                if scope == _WCS_SCOPE_CURRENT_USER and not per_user:
                    try:
                        mscms.WcsSetUsePerUserProfiles.argtypes = [wt.LPCWSTR, wt.DWORD, wt.BOOL]
                        mscms.WcsSetUsePerUserProfiles.restype = wt.BOOL
                        mscms.WcsSetUsePerUserProfiles(monitor_device_name, _CLASS_MONITOR_FOURCC, True)
                    except Exception:
                        pass
                return True, f"Farbprofil '{profile_filename}' aktiviert."
        last_err = ctypes.get_last_error()
    return False, f"Farbprofil-Zuordnung fehlgeschlagen (Win32-Fehler {last_err})."


_GENERIC_MONITOR_PNP_MARKERS = {"DEFAULT_MONITOR", "PNP09FF", "GENERIC"}
_MONITOR_PNP_RX = re.compile(r"(?:MONITOR|DISPLAY)\\([A-Za-z0-9_-]{4,24})(?:\\|$|\s|,)", re.IGNORECASE)


def extract_monitor_pnp_ids(values: list[str]) -> set[str]:
    """Extrahiert Hersteller-Monitor-PnP-IDs (z. B. AUSAA02, GSM7798, SAM70AB) aus HWIDs/Instanz-IDs."""
    found: set[str] = set()
    for raw in values:
        txt = (raw or "").strip()
        if not txt:
            continue
        for m in _MONITOR_PNP_RX.finditer(txt):
            pnp = m.group(1).strip().upper()
            if pnp and pnp not in _GENERIC_MONITOR_PNP_MARKERS:
                found.add(pnp)
    return found


def _order_icm_paths(icm_paths: list[Path], preferred_order: list[str] | None = None) -> list[Path]:
    if not preferred_order:
        return list(icm_paths)
    rank_by_name: dict[str, int] = {}
    for idx, raw_name in enumerate(preferred_order):
        key = Path(raw_name).name.strip().lower()
        if key and key not in rank_by_name:
            rank_by_name[key] = idx
    return [
        p
        for _, p in sorted(
            enumerate(icm_paths),
            key=lambda item: (rank_by_name.get(item[1].name.lower(), len(rank_by_name)), item[0]),
        )
    ]


def _pick_default_monitor_icm(
    icm_paths: list[Path],
    monitor: MonitorColorInfo | None = None,
    preferred_order: list[str] | None = None,
) -> Path:
    """Wählt für SDR automatisch das passendste offizielle Hersteller-Farbprofil (P3 vs. sRGB vs. INF-Reihenfolge)."""
    ordered = _order_icm_paths(icm_paths, preferred_order=preferred_order)
    if len(ordered) == 1:
        return ordered[0]

    non_hdr = [p for p in ordered if "hdr" not in p.stem.lower()]
    pool = non_hdr or ordered

    if monitor is not None and monitor.edid is not None:
        p3_cov = monitor.edid.dci_p3_coverage_pct
        if p3_cov >= 88.0:
            for p in pool:
                stem = p.stem.lower()
                if any(tok in stem for tok in ("displayp3", "dci-p3", "dcip3", "p3", "wide", "native")):
                    return p
        elif p3_cov < 82.0:
            for p in pool:
                if "srgb" in p.stem.lower():
                    return p

    return pool[0]


def install_official_monitor_icm_profiles(
    icm_files: list[str | Path],
    *,
    target_pnp_ids: set[str] | None = None,
    preferred_order: list[str] | None = None,
) -> tuple[bool, str, dict[str, object]]:
    """Installiert und aktiviert geprüfte offizielle .icm/.icc-Farbprofile für passende Monitore ohne INF-Bloatware."""
    raw_paths = [Path(p) for p in icm_files if p]
    valid_paths: list[Path] = []
    seen_names: set[str] = set()
    for p in _order_icm_paths(raw_paths, preferred_order=preferred_order):
        if p.suffix.lower() not in (".icm", ".icc") or not p.is_file():
            continue
        ok_val, _ = validate_icc_profile_file(p)
        if not ok_val:
            continue
        low_n = p.name.lower()
        if low_n not in seen_names:
            seen_names.add(low_n)
            valid_paths.append(p)

    if not valid_paths:
        return False, "Keine gültigen .icm/.icc-Farbprofile im Paket gefunden.", {}

    monitors = list_connected_monitors_color_info()
    if target_pnp_ids:
        want = {p.strip().upper() for p in target_pnp_ids if p and p.strip()}
        matched_monitors = [m for m in monitors if (m.pnp_id or "").strip().upper() in want]
        if not matched_monitors:
            return False, f"Kein passender angeschlossener Monitor für {', '.join(sorted(want))} gefunden.", {}
    elif len(monitors) == 1:
        matched_monitors = monitors
    else:
        return False, "Kein eindeutiger Zielmonitor erkannt.", {}

    staged_dir = get_staging_dir() / "icc_profiles"
    staged_dir.mkdir(parents=True, exist_ok=True)
    staged_icms: list[Path] = []
    for src in valid_paths:
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", src.name)
        dst = staged_dir / safe_name
        if src.resolve() != dst.resolve():
            shutil.copy2(src, dst)
        staged_icms.append(dst)

    applied_monitors: list[MonitorColorInfo] = []
    chosen_defaults: list[str] = []
    last_err_msg = ""

    for mon in matched_monitors:
        wcs_key = mon.device_id or mon.monitor_device_name
        default_icm = _pick_default_monitor_icm(staged_icms, monitor=mon, preferred_order=preferred_order)
        for p in staged_icms:
            if p != default_icm:
                _install_and_activate_profile(wcs_key, p, set_default=False)
        ok_def, msg_def = _install_and_activate_profile(wcs_key, default_icm, set_default=True)
        if ok_def:
            applied_monitors.append(mon)
            chosen_defaults.append(default_icm.name)
        else:
            last_err_msg = msg_def

    if not applied_monitors:
        return False, last_err_msg or "Farbprofil-Aktivierung fehlgeschlagen.", {}

    default_profile = chosen_defaults[0]
    installed_names = [p.name for p in staged_icms]
    mon_names = [m.friendly_name for m in applied_monitors]
    summary = (
        f"Offizielle(s) Farbprofil(e) für {', '.join(mon_names)} aktiviert "
        f"(Standard: {default_profile}; {len(installed_names)} Profil(e) hinterlegt)."
    )
    meta: dict[str, object] = {
        "monitors": mon_names,
        "pnp_ids": sorted({(m.pnp_id or "").strip().upper() for m in applied_monitors if m.pnp_id}),
        "installed_profiles": installed_names,
        "default_profile": default_profile,
    }
    return True, summary, meta


def apply_edid_profile_for_monitor(monitor: MonitorColorInfo) -> tuple[bool, str]:
    """Erzeugt aus der Monitor-EDID ein ICC-v2.4-Profil und aktiviert es für diesen Monitor."""
    if not monitor.edid:
        return False, f"Für '{monitor.friendly_name}' liegen keine EDID-Farbdaten vor."

    safe_pnp = re.sub(r"[^A-Za-z0-9_-]+", "_", monitor.pnp_id or "Monitor")
    safe_disp = re.sub(r"[^A-Za-z0-9_-]+", "_", monitor.display_name.replace("\\\\.\\", ""))
    filename = f"Treibwerk_{safe_pnp}_{safe_disp}_EDID.icm"
    staging_icm = get_staging_dir() / "icc_profiles" / filename
    staging_icm.parent.mkdir(parents=True, exist_ok=True)

    icc_bytes = build_icc_v2_profile_bytes(
        monitor.edid,
        description=f"{monitor.friendly_name} (Treibwerk EDID v2.4)",
    )
    staging_icm.write_bytes(icc_bytes)
    return _install_and_activate_profile(monitor.device_id or monitor.monitor_device_name, staging_icm)


def apply_edid_profiles_for_all_monitors() -> tuple[int, int, list[str]]:
    """Erstellt & aktiviert für jeden angeschlossenen Monitor mit EDID ein eigenes ICC-Profil."""
    monitors = list_connected_monitors_color_info()
    ok_count = 0
    fail_count = 0
    messages: list[str] = []
    for mon in monitors:
        ok, msg = apply_edid_profile_for_monitor(mon)
        if ok:
            ok_count += 1
        else:
            fail_count += 1
        messages.append(f"{mon.friendly_name}: {msg}")
    return ok_count, fail_count, messages


def import_color_profile_for_monitor(monitor: MonitorColorInfo, icm_file: str | Path) -> tuple[bool, str]:
    """Importiert eine vorhandene .icm/.icc-Datei, prüft sie über mscms.dll und aktiviert sie."""
    src = Path(icm_file)
    if src.suffix.lower() not in (".icm", ".icc"):
        return False, "Nur .icm- oder .icc-Farbprofile werden unterstützt."
    ok_valid, valid_msg = validate_icc_profile_file(src)
    if not ok_valid:
        return False, valid_msg

    # Falls Name Sonderzeichen enthält oder außerhalb liegt, sauber in Staging zwischenspeichern
    staging_icm = get_staging_dir() / "icc_profiles" / src.name
    staging_icm.parent.mkdir(parents=True, exist_ok=True)
    if src.resolve() != staging_icm.resolve():
        shutil.copy2(src, staging_icm)
    return _install_and_activate_profile(monitor.device_id or monitor.monitor_device_name, staging_icm)


def reset_monitor_color_profile(monitor: MonitorColorInfo) -> tuple[bool, str]:
    """Entfernt die explizite Profil-Zuordnung dieses Monitors und stellt den Windows-Standard her."""
    current = monitor.active_profile_name
    if not current or current.lower().startswith("srgb"):
        return True, f"'{monitor.friendly_name}' nutzt bereits den Windows-Standard."

    try:
        mscms = _get_mscms()
        mscms.WcsDisassociateColorProfileFromDevice.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR]
        mscms.WcsDisassociateColorProfileFromDevice.restype = wt.BOOL

        wcs_key = monitor.device_id or monitor.monitor_device_name
        removed_any = False
        for scope in (_WCS_SCOPE_CURRENT_USER, _WCS_SCOPE_SYSTEM):
            if mscms.WcsDisassociateColorProfileFromDevice(scope, current, wcs_key):
                removed_any = True
        if removed_any:
            return True, f"Standard-Farbprofil für '{monitor.friendly_name}' wiederhergestellt."
        return False, f"Profil '{current}' konnte nicht getrennt werden (ggf. Adminrechte nötig)."
    except Exception as exc:
        return False, f"Zurücksetzen fehlgeschlagen: {exc}"


def open_windows_color_management() -> tuple[bool, str]:
    """Öffnet die Windows-Farbverwaltung (colorcpl.exe)."""
    try:
        subprocess.Popen(["colorcpl.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True, "Windows-Farbverwaltung geöffnet."
    except Exception as exc:
        return False, f"Windows-Farbverwaltung konnte nicht geöffnet werden: {exc}"
