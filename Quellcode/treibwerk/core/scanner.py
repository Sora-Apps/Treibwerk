"""System-Inventarisierung für PnP-Geräte, DriverStore-Pakete und Boot-Kerneldienste.

Verwendet sprachunabhängige native Schnittstellen:
- pnputil /format xml (mit robuster UTF-8/CP1252-Dekodierung)
- setupapi.dll!SetupGetInfDriverStoreLocationW (exakte FileRepository-Pfade)
- winreg (HKLM\\SYSTEM\\CurrentControlSet\\Services für Boot-/System-Treiberdienste)
"""

from __future__ import annotations

import concurrent.futures
import ctypes
import os
import re
import sys
import winreg
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Callable, Optional

from treibwerk.config import (
    BOOT_CRITICAL_CLASS_GUIDS,
    SYSTEM_SENSITIVE_CLASS_GUIDS,
    TRUSTED_WHQL_SUBJECT_CNS,
)
from treibwerk.core.hardware_id_resolver import is_generic_unknown_description, resolve_hardware_id_info
from treibwerk.models import (
    DeviceInfo,
    DriverPackage,
    MatchingDriverEntry,
    ProtectionTier,
)
from treibwerk.utils.win_process import run_pnputil_xml


@dataclass
class SystemInventory:
    """Vollständige Momentaufnahme aller Geräte, Treiberpakete und Kerneldienste."""
    connected_devices: list[DeviceInfo] = field(default_factory=list)
    disconnected_devices: list[DeviceInfo] = field(default_factory=list)
    oem_packages: list[DriverPackage] = field(default_factory=list)
    boot_system_services: dict[str, str] = field(default_factory=dict)  # lowercase_sys_filename -> ServiceName (Start=0/1)
    scanned_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    connected_scan_ok: bool = True
    disconnected_scan_ok: bool = True

    @property
    def oem_by_published_name(self) -> dict[str, DriverPackage]:
        return {p.published_name.lower(): p for p in self.oem_packages}

    @property
    def total_oem_size_bytes(self) -> int:
        return sum(p.size_bytes for p in self.oem_packages)


def classify_protection_tier(class_guid: str) -> ProtectionTier:
    g = (class_guid or "").strip().lower()
    if g in BOOT_CRITICAL_CLASS_GUIDS:
        return ProtectionTier.BOOT_CRITICAL
    if g in SYSTEM_SENSITIVE_CLASS_GUIDS:
        return ProtectionTier.SYSTEM_SENSITIVE
    return ProtectionTier.STANDARD


def _parse_pnputil_version(raw: str) -> tuple[str, str]:
    """Parst pnputil DriverVersion wie '11/21/2026 32.0.16.2140' -> ('2026-11-21', '32.0.16.2140')."""
    text = (raw or "").strip()
    if not text:
        return "", ""
    parts = text.split()
    date_iso = ""
    ver = ""
    for p in parts:
        m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})$", p)
        if m:
            mm, dd, yyyy = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if 1 <= mm <= 12 and 1 <= dd <= 31:
                date_iso = f"{yyyy:04d}-{mm:02d}-{dd:02d}"
        elif re.match(r"^\d+(\.\d+)+$", p):
            ver = p
    if not ver and len(parts) == 1 and not date_iso:
        ver = parts[0]
    return date_iso, ver


def _calc_age_days(date_iso: str) -> Optional[int]:
    if not date_iso:
        return None
    try:
        dt = date.fromisoformat(date_iso)
        return max(0, (date.today() - dt).days)
    except ValueError:
        return None


_SETUPAPI_DLL = None
if sys.platform == "win32":
    try:
        from ctypes import wintypes

        _SETUPAPI_DLL = ctypes.WinDLL("setupapi.dll")
        _SETUPAPI_DLL.SetupGetInfDriverStoreLocationW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        _SETUPAPI_DLL.SetupGetInfDriverStoreLocationW.restype = wintypes.BOOL
    except Exception:
        _SETUPAPI_DLL = None


def get_driverstore_inf_location(inf_name: str) -> str:
    """Ermittelt via setupapi.dll!SetupGetInfDriverStoreLocationW den echten FileRepository-Pfad."""
    if not inf_name or _SETUPAPI_DLL is None:
        return ""
    try:
        cap = 1024
        buf = ctypes.create_unicode_buffer(cap)
        req = ctypes.c_ulong(0)
        ok = _SETUPAPI_DLL.SetupGetInfDriverStoreLocationW(
            inf_name, None, None, buf, cap, ctypes.byref(req)
        )
        if not ok and req.value > cap and req.value <= 32768:
            cap = int(req.value) + 16
            buf = ctypes.create_unicode_buffer(cap)
            ok = _SETUPAPI_DLL.SetupGetInfDriverStoreLocationW(
                inf_name, None, None, buf, cap, ctypes.byref(req)
            )
        if ok and buf.value:
            return buf.value
    except Exception:
        pass
    return ""


def _dir_size_bytes(folder: str | Path) -> int:
    total = 0
    stack = [str(folder)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
        except OSError:
            pass
    return total


_SECURITY_SERVICE_GROUP_MARKERS = (
    "antivirus",
    "anti-virus",
    "filter",
    "fsfilter",
    "security",
    "elam",
    "firewall",
    "defender",
    "eset",
    "kaspersky",
    "bitdefender",
    "avast",
    "avg",
    "sophos",
    "crowdstrike",
    "sentinel",
    "malwarebytes",
)


def scan_boot_and_system_services() -> dict[str, str]:
    """Liest Boot-/System-Start- und Sicherheits-Kernel-Treiberdienste aus der Registry.

    Returns:
        Dict[lowercase_filename_or_relpath, "ServiceName (Boot/System/Sicherheit)"]
    """
    result: dict[str, str] = {}
    base_key = r"SYSTEM\CurrentControlSet\Services"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_key) as services_root:
            idx = 0
            while True:
                try:
                    svc_name = winreg.EnumKey(services_root, idx)
                    idx += 1
                except OSError:
                    break

                try:
                    with winreg.OpenKey(services_root, svc_name) as svc_key:
                        svc_type, _ = winreg.QueryValueEx(svc_key, "Type")
                        start_mode, _ = winreg.QueryValueEx(svc_key, "Start")
                        # Type 1 = Kernel Driver, Type 2 = File System Driver
                        if svc_type not in (1, 2):
                            continue
                        mode_label = ""
                        if start_mode == 0:
                            mode_label = "Boot-Start"
                        elif start_mode == 1:
                            mode_label = "System-Start"
                        elif start_mode in (2, 3):
                            group_val = ""
                            try:
                                g_raw, _ = winreg.QueryValueEx(svc_key, "Group")
                                if isinstance(g_raw, str):
                                    group_val = g_raw.strip("\x00 ").lower()
                            except OSError:
                                pass
                            svc_low = svc_name.lower()
                            if svc_type == 2 or any(
                                m in svc_low or m in group_val
                                for m in _SECURITY_SERVICE_GROUP_MARKERS
                            ):
                                mode_label = "Auto-Filter" if start_mode == 2 else "Sicherheits-/FS-Treiber"
                        if not mode_label:
                            continue

                        img_path = ""
                        try:
                            raw_img, _ = winreg.QueryValueEx(svc_key, "ImagePath")
                            if isinstance(raw_img, str):
                                s_img = raw_img.strip("\x00 ")
                                if s_img.startswith('"'):
                                    end_q = s_img.find('"', 1)
                                    img_path = s_img[1:end_q] if end_q > 1 else s_img.strip('"')
                                else:
                                    m_sys = re.match(r"^(.*?\.(?:sys|exe|dll))(?:\s|$)", s_img, re.IGNORECASE)
                                    img_path = m_sys.group(1) if m_sys else s_img.split()[0] if s_img else ""
                        except OSError:
                            img_path = ""
                        if not img_path:
                            img_path = f"{svc_name}.sys"
                        fname = Path(img_path).name.lower()
                        if fname:
                            result[fname] = f"{svc_name} ({mode_label})"
                except OSError:
                    continue
    except OSError:
        pass
    return result


def scan_oem_driver_packages(progress_cb: Optional[Callable[[str], None]] = None) -> list[DriverPackage]:
    """Liest alle OEM-Treiberpakete im Windows DriverStore inkl. Dateien und Speicherplatz."""
    if progress_cb:
        progress_cb("Lese Windows DriverStore-Pakete (pnputil XML)...")

    rc, root, err = run_pnputil_xml(["/enum-drivers", "/files"], timeout=90)
    if root is None:
        return []

    packages: list[DriverPackage] = []
    for drv_el in root.findall("Driver"):
        pub_name = (drv_el.attrib.get("DriverName") or "").strip()
        if not pub_name:
            continue
        orig_name = (drv_el.findtext("OriginalName") or "").strip()
        provider = (drv_el.findtext("ProviderName") or "").strip()
        cls_name = (drv_el.findtext("ClassName") or "").strip()
        cls_guid = (drv_el.findtext("ClassGuid") or "").strip().lower()
        raw_ver = (drv_el.findtext("DriverVersion") or "").strip()
        date_iso, ver = _parse_pnputil_version(raw_ver)
        signer = (drv_el.findtext("SignerName") or "").strip()
        whcp = (drv_el.findtext("WhcpVersion") or "").strip()
        cat_file = (drv_el.findtext("CatalogFile") or "").strip()

        attrs = [
            (a.text or "").strip()
            for a in drv_el.findall("./CatalogAttributes/Attribute")
            if (a.text or "").strip()
        ]
        files = [
            (f.attrib.get("Name") or "").strip()
            for f in drv_el.findall("./Files/File")
            if (f.attrib.get("Name") or "").strip()
        ]

        store_inf = get_driverstore_inf_location(pub_name)
        store_folder = str(Path(store_inf).parent) if store_inf else ""
        size_bytes = _dir_size_bytes(store_folder) if store_folder and os.path.isdir(store_folder) else 0

        whql_hint = signer in TRUSTED_WHQL_SUBJECT_CNS

        packages.append(
            DriverPackage(
                published_name=pub_name,
                original_name=orig_name,
                provider_name=provider,
                class_name=cls_name,
                class_guid=cls_guid,
                driver_version=ver,
                driver_date=date_iso,
                raw_version_string=raw_ver,
                signer_name=signer,
                whcp_version=whcp,
                catalog_file=cat_file,
                catalog_attributes=attrs,
                files=files,
                store_inf_path=store_inf,
                store_folder=store_folder,
                size_bytes=size_bytes,
                whql_verified_hint=whql_hint,
                protection_tier=classify_protection_tier(cls_guid),
            )
        )

    packages.sort(key=lambda p: (p.class_name.lower(), p.provider_name.lower(), p.published_name.lower()))
    return packages


def _parse_devices_from_xml(
    root,
    is_connected: bool,
    oem_map: dict[str, DriverPackage],
    problem_map: dict[str, tuple[int, str]],
) -> list[DeviceInfo]:
    devices: list[DeviceInfo] = []
    if root is None:
        return devices

    for dev_el in root.findall("Device"):
        inst_id = (dev_el.attrib.get("InstanceId") or "").strip()
        if not inst_id:
            continue
        desc = (dev_el.findtext("DeviceDescription") or inst_id).strip()
        cls_name = (dev_el.findtext("ClassName") or "Sonstige").strip()
        cls_guid = (dev_el.findtext("ClassGuid") or "").strip().lower()
        mfr = (dev_el.findtext("ManufacturerName") or "").strip()
        status = (dev_el.findtext("Status") or ("Started" if is_connected else "Disconnected")).strip()
        drv_name = (dev_el.findtext("DriverName") or "").strip()

        hwids = [
            (h.text or "").strip()
            for h in dev_el.findall("./HardwareIds/HardwareId")
            if (h.text or "").strip()
        ]
        comp_ids = [
            (c.text or "").strip()
            for c in dev_el.findall("./CompatibleIds/CompatibleId")
            if (c.text or "").strip()
        ]

        matching: list[MatchingDriverEntry] = []
        installed_match: Optional[MatchingDriverEntry] = None
        for m_el in dev_el.findall("./MatchingDrivers/DriverName"):
            m_drv = (m_el.attrib.get("DriverName") or "").strip()
            m_orig = (m_el.findtext("OriginalName") or m_drv).strip()
            m_prov = (m_el.findtext("ProviderName") or "").strip()
            m_cls = (m_el.findtext("ClassName") or "").strip()
            m_guid = (m_el.findtext("ClassGuid") or "").strip().lower()
            m_date, m_ver = _parse_pnputil_version(m_el.findtext("DriverVersion") or "")
            m_signer = (m_el.findtext("SignerName") or "").strip()
            m_hwid = (m_el.findtext("MatchingDeviceId") or "").strip()
            m_rank = (m_el.findtext("Rank") or "").strip()
            m_stat = (m_el.findtext("Status") or "").strip()

            entry = MatchingDriverEntry(
                driver_name=m_drv,
                original_name=m_orig,
                provider_name=m_prov,
                class_name=m_cls,
                class_guid=m_guid,
                driver_version=m_ver,
                driver_date=m_date,
                signer_name=m_signer,
                matching_device_id=m_hwid,
                rank=m_rank,
                status=m_stat,
            )
            matching.append(entry)
            m_stat_low = m_stat.lower()
            if "extension" not in m_stat_low and (
                "installed" in m_stat_low or (drv_name and m_drv.lower() == drv_name.lower())
            ):
                exact_name_hit = bool(drv_name and m_drv.lower() == drv_name.lower())
                prev_exact = bool(
                    installed_match is not None and drv_name and installed_match.driver_name.lower() == drv_name.lower()
                )
                if installed_match is None or (exact_name_hit and not prev_exact) or (
                    "installed" in m_stat_low and not prev_exact
                ):
                    installed_match = entry

        # Metadaten aus OEM-Map oder MatchingDriver ergänzen
        oem_pkg = oem_map.get(drv_name.lower()) if drv_name else None
        is_oem = drv_name.lower().startswith("oem") and drv_name.lower().endswith(".inf")
        is_inbox = bool(drv_name) and not is_oem

        orig_inf = ""
        drv_ver = ""
        drv_date = ""
        drv_prov = mfr
        signer = ""
        store_inf = ""

        if oem_pkg:
            orig_inf = oem_pkg.original_name
            drv_ver = oem_pkg.driver_version
            drv_date = oem_pkg.driver_date
            drv_prov = oem_pkg.provider_name or mfr
            signer = oem_pkg.signer_name
            store_inf = oem_pkg.store_inf_path
        elif installed_match:
            orig_inf = installed_match.original_name
            drv_ver = installed_match.driver_version
            drv_date = installed_match.driver_date
            drv_prov = installed_match.provider_name or mfr
            signer = installed_match.signer_name
        elif drv_name:
            orig_inf = drv_name

        if not store_inf and drv_name:
            # Für Inbox-Treiber liegt die INF meist in C:\Windows\INF
            win_inf = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "INF" / drv_name
            if win_inf.is_file():
                store_inf = str(win_inf)

        prob_code, prob_status = problem_map.get(inst_id.upper(), (0, ""))
        if not prob_code and dev_el.findtext("ProblemCode"):
            prob_code = _parse_problem_code(dev_el.findtext("ProblemCode") or "0")
            prob_status = (dev_el.findtext("ProblemStatus") or "").strip()

        is_whql_hint = (signer in TRUSTED_WHQL_SUBJECT_CNS) or is_inbox
        resolved_hint = ""
        if prob_code == 28 or is_generic_unknown_description(desc, prob_code):
            info_res = resolve_hardware_id_info(hwids, comp_ids, inst_id)
            if info_res is not None:
                resolved_hint = info_res.summary_de

        devices.append(
            DeviceInfo(
                instance_id=inst_id,
                description=desc,
                class_name=cls_name,
                class_guid=cls_guid,
                manufacturer=mfr,
                status=status,
                is_connected=is_connected,
                problem_code=prob_code,
                problem_status=prob_status,
                driver_name=drv_name,
                original_inf_name=orig_inf,
                driver_version=drv_ver,
                driver_date=drv_date,
                driver_provider=drv_prov,
                signer_name=signer,
                is_signed=bool(signer) or is_inbox,
                is_inbox=is_inbox,
                is_whql_hint=is_whql_hint,
                hardware_ids=hwids,
                compatible_ids=comp_ids,
                matching_drivers=matching,
                protection_tier=classify_protection_tier(cls_guid),
                store_inf_path=store_inf,
                age_days=_calc_age_days(drv_date),
                resolved_hardware_hint=resolved_hint,
            )
        )

    return devices


def _parse_problem_code(raw_pc: str, default: int = 0) -> int:
    """Parst pnputil-ProblemCodes robust (dezimal, hex, führende Nullen oder '0x0000001c (28)')."""
    s = (raw_pc or "").strip()
    if not s:
        return default
    m_paren = re.search(r"\((\d+)\)", s)
    if m_paren:
        return int(m_paren.group(1), 10)
    m_hex = re.search(r"0x([0-9a-fA-F]+)", s, re.IGNORECASE)
    if m_hex:
        return int(m_hex.group(1), 16)
    if re.fullmatch(r"\d+", s):
        return int(s, 10)
    return default


def scan_problem_devices_map() -> dict[str, tuple[int, str]]:
    """Liefert eine Map InstanceId (UPPER) -> (ProblemCode, ProblemStatus) für gestörte Geräte."""
    _, root, _ = run_pnputil_xml(["/enum-devices", "/problem"], timeout=45)
    result: dict[str, tuple[int, str]] = {}
    if root is None:
        return result
    for dev_el in root.findall("Device"):
        inst_id = (dev_el.attrib.get("InstanceId") or "").strip().upper()
        if not inst_id:
            continue
        raw_pc = (dev_el.findtext("ProblemCode") or "0").strip()
        code = _parse_problem_code(raw_pc, default=1)
        pstat = (dev_el.findtext("ProblemStatus") or "").strip()
        result[inst_id] = (code, pstat)
    return result


def scan_system_inventory(progress_cb: Optional[Callable[[str], None]] = None) -> SystemInventory:
    """Führt eine vollständige, schreibgeschützte Inventarisierung aller Windows-Treiber und Geräte parallel durch."""
    inv = SystemInventory()
    if progress_cb:
        progress_cb("Scanne DriverStore, Kerneldienste & PnP-Geräte parallel...")

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        f_oem = pool.submit(scan_oem_driver_packages, progress_cb)
        f_boot = pool.submit(scan_boot_and_system_services)
        f_prob = pool.submit(scan_problem_devices_map)
        f_conn = pool.submit(run_pnputil_xml, ["/enum-devices", "/connected", "/ids", "/drivers"], 120)
        f_disc = pool.submit(run_pnputil_xml, ["/enum-devices", "/disconnected", "/ids"], 60)

        inv.oem_packages = f_oem.result()
        inv.boot_system_services = f_boot.result()
        problem_map = f_prob.result()
        conn_rc, conn_root, _ = f_conn.result()
        disc_rc, disc_root, _ = f_disc.result()

    oem_map = inv.oem_by_published_name
    inv.connected_devices = _parse_devices_from_xml(
        conn_root, is_connected=True, oem_map=oem_map, problem_map=problem_map
    )
    inv.disconnected_devices = _parse_devices_from_xml(
        disc_root, is_connected=False, oem_map=oem_map, problem_map=problem_map
    )
    inv.connected_scan_ok = conn_rc == 0 and conn_root is not None and len(inv.connected_devices) > 0
    inv.disconnected_scan_ok = disc_rc == 0 and disc_root is not None

    # Sortierung: zuerst OEM-Treiber & wichtige Klassen, dann alphabetisch
    inv.connected_devices.sort(
        key=lambda d: (
            0 if d.problem_code != 0 else 1,
            0 if not d.is_inbox else 1,
            d.class_name.lower(),
            d.description.lower(),
        )
    )
    return inv


def query_device_active_driver(instance_id: str) -> Optional[dict[str, object]]:
    """Fragt den aktuell aktiven Treiber eines einzelnen Geräts schnell via pnputil XML ab."""
    inst_clean = (instance_id or "").strip()
    if not inst_clean:
        return None

    rc, root, _ = run_pnputil_xml(
        ["/enum-devices", "/instanceid", inst_clean, "/drivers"],
        timeout=30,
    )
    if rc != 0 or root is None:
        return None

    dev_el = root.find("Device")
    if dev_el is None:
        return None

    drv_name = (dev_el.findtext("DriverName") or "").strip()
    desc = (dev_el.findtext("DeviceDescription") or inst_clean).strip()
    status = (dev_el.findtext("Status") or "").strip()
    prob_code = _parse_problem_code(dev_el.findtext("ProblemCode") or "0", default=0)

    orig_name = ""
    drv_ver = ""
    drv_date = ""
    matching_oem_infs: list[str] = []
    seen_oems: set[str] = set()

    for m_el in dev_el.findall("./MatchingDrivers/DriverName"):
        m_drv = (m_el.attrib.get("DriverName") or "").strip()
        m_orig = (m_el.findtext("OriginalName") or m_drv).strip()
        m_date, m_ver = _parse_pnputil_version(m_el.findtext("DriverVersion") or "")
        m_stat = (m_el.findtext("Status") or "").strip().lower()

        if re.fullmatch(r"oem\d+\.inf", m_drv, re.IGNORECASE):
            low = m_drv.lower()
            if low not in seen_oems:
                seen_oems.add(low)
                matching_oem_infs.append(low)

        is_exact = bool(drv_name and m_drv.lower() == drv_name.lower())
        is_installed = "extension" not in m_stat and (("installed" in m_stat) or is_exact)
        if is_installed and (not drv_ver or is_exact or "installed" in m_stat):
            orig_name = m_orig
            drv_ver = m_ver
            drv_date = m_date
            if is_exact:
                break

    return {
        "instance_id": (dev_el.attrib.get("InstanceId") or inst_clean).strip(),
        "description": desc,
        "driver_name": drv_name,
        "original_name": orig_name or drv_name,
        "driver_version": drv_ver,
        "driver_date": drv_date,
        "status": status,
        "problem_code": prob_code,
        "matching_oem_infs": matching_oem_infs,
    }
