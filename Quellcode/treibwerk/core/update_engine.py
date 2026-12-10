"""Offizielle WHQL-Treiber-Update-Engine (Windows Update Agent COM + Microsoft Update Catalog).

SICHERHEITSGARANTIE:
- Bezieht Treiber AUSSCHLIESSLICH aus offiziellen Microsoft-Quellen (Windows Update / Microsoft Update Catalog).
- Validiert Download-URLs strikt auf offizielle Microsoft-Update-Domains.
- Jeder heruntergeladene .cab-Treiber durchläuft zwingend den 10-Punkte-WHQL-Treiberprüfer vor jeder Installation!
"""

from __future__ import annotations

import concurrent.futures
import copy
import html
import json
import os
import re
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path
from typing import Callable, Optional

_ORIG_URLOPEN = urllib.request.urlopen

from treibwerk.config import get_staging_dir, is_oem_companion_bloatware_candidate
from treibwerk.core.preflight_verifier import run_preflight_verification
from treibwerk.core.scanner import SystemInventory, classify_protection_tier
from treibwerk.core.vendor_drivers import (
    download_vendor_driver_package,
    parse_vendor_date,
    verify_vendor_installer_exe,
)
from treibwerk.models import (
    DeviceInfo,
    QueuedDriverDownload,
    TransferProgress,
    UpdateCandidate,
    format_bytes_de,
    format_date_de,
    format_speed_de,
)
from treibwerk.utils.inf_parser import parse_version_tuple
from treibwerk.utils.win_process import run_powershell_json
from treibwerk.utils.win_ssl import create_windows_ssl_context


CATALOG_SEARCH_URL = "https://www.catalog.update.microsoft.com/Search.aspx"
CATALOG_DOWNLOAD_DIALOG_URL = "https://www.catalog.update.microsoft.com/DownloadDialog.aspx"

ALLOWED_MICROSOFT_DOWNLOAD_HOSTS = (
    "download.windowsupdate.com",
    "catalog.s.download.windowsupdate.com",
    "catalog.sf.dl.delivery.mp.microsoft.com",
    "dl.delivery.mp.microsoft.com",
    "download.microsoft.com",
)

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Treibwerk/1.0"


def _is_official_microsoft_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return False
        host = (parsed.hostname or "").lower()
        return any(host == h or host.endswith("." + h) for h in ALLOWED_MICROSOFT_DOWNLOAD_HOSTS)
    except Exception:
        return False


def search_wua_driver_updates(
    inventory: Optional[SystemInventory] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> tuple[list[UpdateCandidate], str]:
    """Sucht über die offizielle Windows Update Agent COM-API nach WHQL-Treiberupdates.

    Returns:
        (list_of_candidates, status_message)
    """
    if progress_cb:
        progress_cb("Frage offiziellen Windows Update Dienst (WUA COM) nach WHQL-Treibern ab...")

    script = r"""
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and Type='Driver' and IsHidden=0")
$items = @()
foreach ($u in $result.Updates) {
    $dateStr = ''
    try {
        if ($u.DriverVerDate) { $dateStr = ([datetime]$u.DriverVerDate).ToString('yyyy-MM-dd') }
    } catch {}
    $items += @{
        update_id = [string]$u.Identity.UpdateID
        title = [string]$u.Title
        driver_class = [string]$u.DriverClass
        manufacturer = [string]$u.DriverManufacturer
        model = [string]$u.DriverModel
        provider = [string]$u.DriverProvider
        hwid = [string]$u.DriverHardwareID
        ver_date = $dateStr
        size_bytes = [int64]$u.MaxDownloadSize
        is_downloaded = [bool]$u.IsDownloaded
        reboot_required = [bool]$u.RebootRequired
        browse_only = [bool]$u.BrowseOnly
    }
}
@{ count = $items.Count; items = $items } | ConvertTo-Json -Depth 4
"""
    rc, data, err = run_powershell_json(script, timeout=120)
    if rc != 0 or not isinstance(data, dict):
        return [], f"Windows Update Abfrage fehlgeschlagen: {err or 'Unbekannter Fehler'}"

    raw_items = data.get("items", [])
    if isinstance(raw_items, dict):
        raw_items = [raw_items]

    # Lookup-Map HardwareID -> DeviceInfo für Versionsvergleich (erst verbundene, dann getrennte Geräte)
    conn_hwid_to_dev: dict[str, DeviceInfo] = {}
    conn_base_to_dev: dict[str, DeviceInfo] = {}
    disc_hwid_to_dev: dict[str, DeviceInfo] = {}
    disc_base_to_dev: dict[str, DeviceInfo] = {}
    if inventory:
        for dev in inventory.connected_devices:
            for h in dev.hardware_ids:
                hu = h.upper().strip()
                if hu:
                    conn_hwid_to_dev.setdefault(hu, dev)
                bh = extract_base_hardware_id(h)
                if bh:
                    conn_base_to_dev.setdefault(bh, dev)
        for dev in inventory.connected_devices:
            for h in dev.compatible_ids:
                hu = h.upper().strip()
                if hu:
                    conn_hwid_to_dev.setdefault(hu, dev)
                bh = extract_base_hardware_id(h)
                if bh:
                    conn_base_to_dev.setdefault(bh, dev)

        for dev in inventory.disconnected_devices:
            for h in dev.hardware_ids + dev.compatible_ids:
                hu = h.upper().strip()
                if hu:
                    disc_hwid_to_dev.setdefault(hu, dev)
                bh = extract_base_hardware_id(h)
                if bh:
                    disc_base_to_dev.setdefault(bh, dev)

    candidates: list[UpdateCandidate] = []
    for item in raw_items:
        hwid = (item.get("hwid") or "").strip()
        hwid_up = hwid.upper()
        base_hwid = extract_base_hardware_id(hwid) if hwid else ""
        matched_dev = conn_hwid_to_dev.get(hwid_up) if hwid else None
        if matched_dev is None and base_hwid:
            matched_dev = conn_base_to_dev.get(base_hwid)

        # Abgezogene / nicht verbundene USB- oder Geistergeräte nicht endlos als WUA-Update anbieten
        if inventory is not None and inventory.connected_devices and matched_dev is None:
            matched_disc = disc_hwid_to_dev.get(hwid_up) if hwid else None
            if matched_disc is None and base_hwid:
                matched_disc = disc_base_to_dev.get(base_hwid)
            if matched_disc is not None or bool(hwid):
                continue

        title = (item.get("title") or "").strip()
        driver_cls = item.get("driver_class") or (matched_dev.class_name if matched_dev else "")
        provider_str = item.get("provider") or item.get("manufacturer") or ""
        model_str = item.get("model") or ""
        if is_oem_companion_bloatware_candidate(
            title=title,
            driver_class=driver_cls,
            provider=provider_str,
            manufacturer=item.get("manufacturer") or "",
            model=model_str,
            hwid=hwid,
        ):
            continue

        # Versionsnummer oft im WUA-Titel wie "... - 32.0.16.2140" oder 3-teilig
        m_ver = re.search(r"(\d+\.\d+\.\d+(?:\.\d+)?)", title)
        new_ver = m_ver.group(1) if m_ver else ""
        new_date = item.get("ver_date") or ""

        if matched_dev is not None:
            cmp_dev = matched_dev
            if (matched_dev.class_name or "").strip().lower() == "printer":
                p_queues = query_active_printer_queues()
                oem_by_orig = {}
                for p in (inventory.oem_packages or []) if inventory else []:
                    if p.original_name:
                        prev = oem_by_orig.get(p.original_name.lower())
                        if prev is None or parse_version_tuple(p.driver_version) > parse_version_tuple(prev.driver_version):
                            oem_by_orig[p.original_name.lower()] = p
                cmp_dev, _ = _effective_printer_device_for_compare(
                    matched_dev,
                    p_queues,
                    oem_by_orig,
                    oem_packages=inventory.oem_packages if inventory else None,
                )
            if not is_candidate_newer_for_device(cmp_dev, new_ver, new_date):
                continue

        cand = UpdateCandidate(
            update_id=item.get("update_id") or "",
            title=title,
            source="Windows Update (WUA)",
            device_name=matched_dev.description if matched_dev else (item.get("model") or title),
            device_instance_id=matched_dev.instance_id if matched_dev else "",
            matched_hwid=hwid,
            driver_class=item.get("driver_class") or (matched_dev.class_name if matched_dev else ""),
            provider=item.get("provider") or item.get("manufacturer") or "",
            current_version=matched_dev.driver_version if matched_dev else "",
            current_date=matched_dev.driver_date if matched_dev else "",
            new_version=new_ver,
            new_date=new_date,
            size_bytes=int(item.get("size_bytes") or 0),
            is_whql=True,
            is_optional=bool(item.get("browse_only", False)),
            is_downloaded=bool(item.get("is_downloaded", False)),
            reboot_required=bool(item.get("reboot_required", False)),
            protection_tier=matched_dev.protection_tier if matched_dev else classify_protection_tier(""),
            notes="Offizielles, von Microsoft WHQL-geprüftes Windows Update Treiberpaket.",
        )
        if inventory is not None and is_driver_already_installed_in_inventory(inventory, cand):
            continue
        candidates.append(cand)

    candidates = deduplicate_and_select_newest_candidates(candidates, inventory=inventory)
    msg = f"{len(candidates)} offizielle(s) WHQL-Update(s) über Windows Update gefunden."
    return candidates, msg


def _parse_catalog_size_to_bytes(size_str: str) -> int:
    s = (size_str or "").strip().upper()
    m = re.match(r"([\d.,]+)\s*(B|KB|MB|GB)", s)
    if not m:
        return 0
    num = m.group(1)
    if "," in num and "." in num:
        num = num.replace(",", "")
    elif re.fullmatch(r"\d{1,3}(?:,\d{3})+", num):
        num = num.replace(",", "")
    else:
        num = num.replace(",", ".")
    try:
        val = float(num)
    except ValueError:
        return 0
    unit = m.group(2)
    mult = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3}[unit]
    return int(val * mult)


def _normalize_catalog_date(date_str: str) -> str:
    s = (date_str or "").strip()
    m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})$", s)
    if m:
        mm, dd, yyyy = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if 1 <= mm <= 12 and 1 <= dd <= 31:
            return f"{yyyy:04d}-{mm:02d}-{dd:02d}"
    return s


def _parse_iso_date(date_str: str) -> Optional[date]:
    s = (date_str or "").strip()
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        try:
            return date(int(s[:4]), int(s[5:7]), int(s[8:10]))
        except ValueError:
            return None
    return None


def parse_any_date(date_str: str) -> Optional[date]:
    """Parst ISO-, US-, DE- und Monatsnamen-Daten zuverlässig nach datetime.date."""
    norm = parse_vendor_date(date_str)
    return _parse_iso_date(norm)


def extract_base_hardware_id(hwid: str) -> str:
    """Normiert eine HWID auf die Basis-Geräte-ID (ohne &REV_, &SUBSYS_, &CONN, &MODEM, &ADB, &CC_; &MI_ bleibt erhalten)."""
    s = (hwid or "").strip().upper()
    if not s:
        return ""
    s = re.sub(r"&REV_[^&\\]+", "", s)
    s = re.sub(r"&SUBSYS_[^&\\]+", "", s)
    s = re.sub(r"&(?:CONN\d*|MODEM|ADB|CC_[^&\\]+)", "", s)
    return s.strip("&")


def _catalog_os_score(products: str, title: str = "") -> int:
    """Bewertet die OS-Kompatibilität für Windows 11 x64 (-1 = ungeeignet/ARM64/x86/Legacy)."""
    low = f"{products} {title}".lower()
    if "arm64" in low and "amd64" not in low and "x64" not in low:
        return -1
    if re.search(r"\bx86\b", low) and "x64" not in low and "amd64" not in low:
        return -1
    if any(old in low for old in ("windows 7", "windows 8", "vista", "windows xp", "server ")) and (
        "windows 10" not in low and "windows 11" not in low
    ):
        return -1
    if "windows 11" in low:
        if "25h2" in low or "24h2" in low:
            return 40
        if "23h2" in low or "22h2" in low:
            return 35
        return 30
    if "windows 10" in low:
        return 20
    return 10


def extract_catalog_query_hwids(device: DeviceInfo) -> list[str]:
    """Ermittelt bis zu 2 normalisierte Hardware-IDs (ohne &REV_xx) für den Microsoft Update Catalog."""
    if not device.hardware_ids:
        return []

    # Generische Windows-Inbox-USB-Eltern-/Hub-/Storage-Container sowie SoftwareComponent-/Extension-Klassen überspringen
    cls_low = (device.class_name or "").strip().lower()
    if cls_low in ("softwarecomponent", "extension"):
        return []
    drv_low = (device.driver_name or "").strip().lower()
    desc_low = (device.description or "").strip().lower()
    if device.is_inbox and (
        drv_low in ("usb.inf", "usbhub3.inf", "usbstor.inf")
        or "usb-verbundgerät" in desc_low
        or "usb composite device" in desc_low
    ):
        return []

    skip_prefixes = (
        "ROOT\\",
        "SWD\\",
        "SWC\\",
        "STORAGE\\",
        "DISPLAY\\",
        "BTH\\MS_",
        "UMB\\",
        "HTREE\\",
        "ACPI\\PNP0",
        "ACPI\\FIXEDBUTTON",
        "ACPI\\THERMALZONE",
        "SCSI\\",
    )
    valid_prefixes = (
        "PCI\\VEN_",
        "USB\\VID_",
        "HDAUDIO\\FUNC_",
        "ACPI\\VEN_",
        "HID\\VID_",
        "BTHENUM\\",
        "USBPRINT\\",
        "WSDPRINT\\",
        "MONITOR\\",
    )

    _generic_monitor_prefixes = (
        "MONITOR\\DEFAULT_MONITOR",
        "MONITOR\\*PNP09FF",
        "MONITOR\\PNP09FF",
    )

    inst_up = (device.instance_id or "").upper()
    is_printer_cls = cls_low == "printer"
    is_monitor_cls = cls_low == "monitor"
    if any(inst_up.startswith(sp) for sp in skip_prefixes):
        if not (is_printer_cls and inst_up.startswith("SWD\\PRINTENUM\\")) and not (
            is_monitor_cls and inst_up.startswith("DISPLAY\\")
        ):
            return []

    queries: list[str] = []
    seen: set[str] = set()

    for raw in device.hardware_ids:
        h = raw.strip()
        hu = h.upper()
        if any(hu.startswith(sp) for sp in skip_prefixes):
            continue
        if any(hu.startswith(gp) for gp in _generic_monitor_prefixes):
            continue
        if not any(hu.startswith(vp) for vp in valid_prefixes):
            continue
        # Generische Klassen-IDs (z.B. PCI\VEN_1022&DEV_14DE&CC_1300) überspringen
        if "&CC_" in hu and "&SUBSYS_" not in hu:
            continue

        if hu.startswith("WSDPRINT\\"):
            model_id = h[len("WSDPRINT\\"):].strip()
            for cand_q in (f"USBPRINT\\{model_id}", model_id):
                cu = cand_q.upper()
                if cu and cu not in seen:
                    seen.add(cu)
                    queries.append(cand_q)
                if len(queries) >= 2:
                    break
            if len(queries) >= 2:
                break
            continue

        # &REV_xx entfernen, da der MS Update Catalog i.d.R. ohne Revision indiziert
        cleaned = re.sub(r"&REV_[^&\\]+", "", h, flags=re.IGNORECASE).strip("&")
        cu = cleaned.upper()
        if cu and cu not in seen:
            seen.add(cu)
            queries.append(cleaned)
        if len(queries) >= 2:
            break

    # Falls nur eine spezifische SUBSYS-ID oder USBPRINT-ID gefunden wurde, Fallback ergänzen
    # (USB Composite &MI_xx-Interfaces niemals auf die übergeordnete Composite-ID kürzen!)
    if len(queries) == 1:
        q0 = queries[0]
        if q0.upper().startswith("USBPRINT\\"):
            model_only = q0[len("USBPRINT\\"):].strip()
            if model_only and model_only.upper() not in seen:
                seen.add(model_only.upper())
                queries.append(model_only)
        else:
            base = re.sub(r"&SUBSYS_[^&\\]+", "", q0, flags=re.IGNORECASE).strip("&")
            if base and base.upper() not in seen and ("&DEV_" in base.upper() or "&PID_" in base.upper()):
                seen.add(base.upper())
                queries.append(base)

    return queries[:2]


def is_candidate_newer_for_device(device: DeviceInfo, new_version: str, new_date: str) -> bool:
    """Prüft sauber, ob ein Katalog-Kandidat wirklich neuer als der installierte Treiber ist."""
    cur_ver = (device.driver_version or "").strip()
    new_ver = (new_version or "").strip()
    cur_d = parse_any_date(device.driver_date)
    new_d = parse_any_date(new_date)

    has_valid_new_ver = bool(new_ver and new_ver.lower() != "n/a" and re.search(r"\d", new_ver))
    new_tuple = parse_version_tuple(new_ver) if has_valid_new_ver else (0,)
    cur_tuple = parse_version_tuple(cur_ver) if cur_ver else (0,)

    if not has_valid_new_ver:
        if cur_d and new_d and new_d > cur_d:
            return True
        return False

    is_win_inbox = device.is_inbox or bool(re.match(r"^10\.0\.2\d{4}\.", cur_ver))
    if is_win_inbox:
        # Windows-Platzhalterdatum 2006-06-21 -> neuerer Hersteller-Treiber (ab 2019; bei Druckern ab 2012) ist ein echtes Update,
        # aber kein älterer Windows-10-Inbox-Treiber (10.0.19041.x vs 10.0.26100.x)
        if device.driver_date == "2006-06-21":
            if re.match(r"^10\.0\.\d{5}\.", new_ver) and cur_tuple > (0,) and new_tuple <= cur_tuple:
                return False
            min_oem_date = date(2012, 1, 1) if (device.class_name or "").strip().lower() in ("printer", "monitor") else date(2019, 1, 1)
            return bool(new_d and new_d >= min_oem_date)
        # Niemals neueren Windows-11-Inbox-Treiber durch älteren OEM-Treiber downgraden
        if cur_d and new_d and new_d < cur_d:
            return False
        if new_tuple > cur_tuple:
            return True
        if cur_d and new_d and new_d > cur_d:
            return True
        return False

    # OEM-Treiber: Version muss strikt größer sein und Datum darf niemals älter sein
    if new_tuple <= cur_tuple:
        return False
    if cur_d and new_d and new_d < cur_d:
        return False
    return True


_CATALOG_ROW_RE = re.compile(
    r'<tr[^>]+id="([0-9a-fA-F-]{36})_R\d+"[^>]*>(.*?)</tr>',
    re.DOTALL | re.IGNORECASE,
)
_CATALOG_TD_RE = re.compile(r"<td[^>]*>(.*?)</td>", re.DOTALL | re.IGNORECASE)
_CATALOG_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_VER_4PART_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+)")


def _is_candidate_newer_for_vendor_device(device: DeviceInfo, cand: UpdateCandidate) -> bool:
    """Berücksichtigt herstellerspezifische Versionsschemata (NVIDIA 5xx.xx / AMD Adrenalin YY.M.R vs. WDDM)."""
    src_up = (cand.source or "").upper()
    new_ver = (cand.new_version or "").strip()
    new_date = (cand.new_date or "").strip()
    is_no_vendor_driver = (
        device.is_inbox
        or device.driver_date == "2006-06-21"
        or not device.driver_version
        or device.problem_code == 28
        or "microsoft" in (device.driver_provider or "").lower()
    )

    if "NVIDIA DIREKT" in src_up:
        from treibwerk.core.vendor_drivers import windows_ver_to_nvidia_ver

        if is_no_vendor_driver:
            return bool(new_ver)
        is_nv_oem = (not device.is_inbox) and (
            "nvidia" in (device.driver_provider or "").lower() or not device.driver_provider
        )
        cur_nv = windows_ver_to_nvidia_ver(device.driver_version) if (is_nv_oem and device.driver_version) else ""
        if cur_nv and new_ver:
            if parse_version_tuple(new_ver) <= parse_version_tuple(cur_nv):
                return False
            cur_d = parse_any_date(device.driver_date)
            new_d = parse_any_date(new_date)
            if cur_d and new_d and new_d < cur_d:
                return False
            return True
        return is_candidate_newer_for_device(device, new_ver, new_date)

    if "AMD DIREKT" in src_up and (cand.driver_class or "").lower() == "display":
        if is_no_vendor_driver:
            return bool(new_ver)
        cur_adrenalin = (cand.current_version or "").strip()
        is_wddm_dev = bool(re.match(r"^(?:2\d|3\d)\.\d+\.\d{4,}", (device.driver_version or "").strip()))
        is_marketing_new = bool(re.fullmatch(r"\d{2}\.\d{1,2}\.\d{1,2}", new_ver))
        if is_wddm_dev and is_marketing_new:
            if cur_adrenalin and re.fullmatch(r"\d{2}\.\d{1,2}\.\d{1,2}", cur_adrenalin):
                return parse_version_tuple(new_ver) > parse_version_tuple(cur_adrenalin)
            cur_d = parse_any_date(device.driver_date)
            new_d = parse_any_date(new_date)
            if cur_d and new_d:
                return new_d > cur_d
            return True

    if "INTEL DIREKT" in src_up and is_no_vendor_driver:
        return bool(new_ver)

    return is_candidate_newer_for_device(device, new_ver, new_date)


def _build_inventory_index(
    inventory: SystemInventory,
) -> tuple[dict[str, object], list[tuple[DeviceInfo, set[str], set[str]]]]:
    oem_by_inf = {
        p.published_name.lower(): p
        for p in (inventory.oem_packages or [])
        if p.published_name
    }
    dev_entries: list[tuple[DeviceInfo, set[str], set[str]]] = []
    for dev in (inventory.connected_devices + inventory.disconnected_devices):
        dev_ids = {h.upper().strip() for h in (dev.hardware_ids + dev.compatible_ids) if h.strip()}
        dev_bases = {extract_base_hardware_id(h) for h in dev_ids}
        if dev.instance_id:
            inst_no_tail = dev.instance_id.rsplit("\\", 1)[0] if "\\" in dev.instance_id else dev.instance_id
            dev_bases.add(extract_base_hardware_id(inst_no_tail))
        dev_entries.append((dev, dev_ids, dev_bases))
    return oem_by_inf, dev_entries


def _is_driver_already_installed_indexed(
    oem_by_inf: dict[str, object],
    dev_entries: list[tuple[DeviceInfo, set[str], set[str]]],
    cand: UpdateCandidate,
) -> bool:
    new_ver = (cand.new_version or "").strip()
    new_tuple = parse_version_tuple(new_ver) if new_ver else (0,)
    new_d = parse_any_date(cand.new_date)
    cand_inst = (cand.device_instance_id or "").strip().upper()
    cand_hwid = (cand.matched_hwid or "").strip().upper()
    cand_base = extract_base_hardware_id(cand_hwid)
    cand_cls = (cand.driver_class or "").strip().lower()

    for dev, dev_ids, dev_bases in dev_entries:
        if cand_inst:
            exact_match = dev.instance_id.upper() == cand_inst
        else:
            exact_match = bool(cand_hwid and cand_hwid in dev_ids)
        if exact_match:
            if not _is_candidate_newer_for_vendor_device(dev, cand):
                return True
            if dev.is_connected and (
                dev.is_inbox
                or not dev.driver_version
                or dev.problem_code == 28
                or "microsoft" in (dev.driver_provider or "").lower()
            ):
                return False
            continue

        if cand_base and cand_base in dev_bases and dev.driver_name and dev.driver_name.lower().startswith("oem"):
            exact_hwid_hit = bool(cand_hwid and cand_hwid in dev_ids)
            if cand_cls and dev.class_name and cand_cls != dev.class_name.strip().lower() and not exact_hwid_hit:
                continue
            pkg = oem_by_inf.get(dev.driver_name.lower())
            ver_str = (dev.driver_version or (pkg.driver_version if pkg else "")).strip()
            date_str = (dev.driver_date or (pkg.driver_date if pkg else "")).strip()
            if ver_str and new_tuple != (0,):
                if not _is_candidate_newer_for_vendor_device(dev, cand):
                    return True
                cur_t = parse_version_tuple(ver_str)
                cur_d = parse_any_date(date_str)
                if cur_t > new_tuple and not ("AMD DIREKT" in (cand.source or "").upper() and cand_cls == "display"):
                    return True
                if cur_t == new_tuple and (not cur_d or not new_d or cur_d >= new_d):
                    return True
    return False


def is_driver_already_installed_in_inventory(
    inventory: Optional[SystemInventory],
    cand: UpdateCandidate,
) -> bool:
    """Prüft gegen angeschlossene/getrennte Geräte & DriverStore-OEM-Pakete, ob gleich/neuer bereits installiert ist."""
    if inventory is None:
        return False
    oem_by_inf, dev_entries = _build_inventory_index(inventory)
    return _is_driver_already_installed_indexed(oem_by_inf, dev_entries, cand)


def is_candidate_rejected_by_preflight(
    cand: UpdateCandidate,
    rejected_map: dict[str, dict[str, object]],
) -> bool:
    """Prüft, ob ein Katalog-/WUA-Kandidat bereits als Bloatware/HWID-Fehlmatch blockiert wurde (Anti-Endlos-Scan)."""
    if not rejected_map:
        return False
    src_up = (cand.source or "").upper()
    if any(v in src_up for v in ("NVIDIA DIREKT", "AMD DIREKT", "INTEL DIREKT")):
        return False

    key = (cand.device_instance_id or cand.matched_hwid or "").strip().upper()
    if not key:
        return False
    entry = rejected_map.get(key)
    if not entry:
        return False

    rej_uid = str(entry.get("update_id") or "").strip().lower()
    cand_uid = (cand.update_id or "").strip().lower()
    if rej_uid and cand_uid and rej_uid == cand_uid:
        return True

    rej_ver = str(entry.get("version") or "").strip()
    cand_ver = (cand.new_version or "").strip()
    if rej_ver and cand_ver:
        if parse_version_tuple(cand_ver) > parse_version_tuple(rej_ver):
            return False

    rej_d = parse_any_date(str(entry.get("driver_date") or ""))
    cand_d = parse_any_date(cand.new_date)
    if rej_d and cand_d and cand_d > rej_d:
        return False
    return True


def _source_api_priority(source: str) -> int:
    s = (source or "").upper()
    if "NVIDIA DIREKT" in s or "AMD DIREKT" in s or "INTEL DIREKT" in s:
        return 3
    if "WINDOWS UPDATE" in s:
        return 2
    if "KATALOG" in s or "CATALOG" in s:
        return 1
    return 0


def _candidate_rank_key(cand: UpdateCandidate) -> tuple[int, tuple[int, ...], date, int, int]:
    src_up = (cand.source or "").upper()
    cls_low = (cand.driver_class or "").strip().lower()
    is_gpu_vendor_direct = 1 if (cls_low == "display" and ("AMD DIREKT" in src_up or "NVIDIA DIREKT" in src_up)) else 0
    return (
        is_gpu_vendor_direct,
        parse_version_tuple(cand.new_version) if cand.new_version else (0,),
        parse_any_date(cand.new_date) or date.min,
        _source_api_priority(cand.source),
        max(0, int(cand.size_bytes or 0)),
    )


def _normalized_title_key(title: str) -> str:
    t = re.sub(r"\b\d+\.\d+(?:\.\d+){0,3}\b", "", (title or "").lower())
    t = re.sub(r"\s+", " ", t).strip()
    return t


def deduplicate_and_select_newest_candidates(
    candidates: list[UpdateCandidate],
    inventory: Optional[SystemInventory] = None,
) -> list[UpdateCandidate]:
    """Wählt quellenübergreifend immer nur den aktuellsten Treiber je Gerät/Paket ohne Duplikate."""
    if not candidates:
        return []

    if inventory is not None:
        oem_by_inf, dev_entries = _build_inventory_index(inventory)
        filtered = [
            c for c in candidates
            if not _is_driver_already_installed_indexed(oem_by_inf, dev_entries, c)
        ]
    else:
        filtered = list(candidates)

    ranked = sorted(filtered, key=_candidate_rank_key, reverse=True)

    result: list[UpdateCandidate] = []
    seen_uids: set[str] = set()
    seen_insts: set[str] = set()
    seen_urls: set[str] = set()
    seen_base_class: set[tuple[str, str]] = set()
    seen_base_ver: set[tuple[str, tuple[int, ...]]] = set()
    seen_title_ver: set[tuple[str, tuple[int, ...]]] = set()

    for c in ranked:
        uid = (c.update_id or "").strip().lower()
        inst = (c.device_instance_id or "").strip().upper()
        url0 = (c.catalog_download_urls[0].strip().lower() if c.catalog_download_urls else "")
        base_hwid = extract_base_hardware_id(c.matched_hwid)
        cls_l = (c.driver_class or "").strip().lower()
        ver_t = parse_version_tuple(c.new_version) if c.new_version else (0,)

        if uid and uid in seen_uids:
            continue
        if inst and inst in seen_insts:
            continue
        if url0 and url0 in seen_urls:
            continue
        if base_hwid and cls_l and (base_hwid, cls_l) in seen_base_class:
            continue
        if base_hwid and ver_t != (0,) and (base_hwid, ver_t) in seen_base_ver:
            continue
        if not inst and ver_t != (0,):
            t_key = (_normalized_title_key(c.title), ver_t)
            if t_key[0] and t_key in seen_title_ver:
                continue

        if uid:
            seen_uids.add(uid)
        if inst:
            seen_insts.add(inst)
        if url0:
            seen_urls.add(url0)
        if base_hwid and cls_l:
            seen_base_class.add((base_hwid, cls_l))
        if base_hwid and ver_t != (0,):
            seen_base_ver.add((base_hwid, ver_t))
        if not inst and ver_t != (0,):
            t_key = (_normalized_title_key(c.title), ver_t)
            if t_key[0]:
                seen_title_ver.add(t_key)

        result.append(c)

    return result


def search_microsoft_catalog_by_hwid(
    hwid: str,
    device: Optional[DeviceInfo] = None,
    only_newer: bool = False,
    timeout: int = 20,
) -> tuple[list[UpdateCandidate], str]:
    """Durchsucht den offiziellen Microsoft Update Catalog online nach WHQL-Treibern für eine HWID."""
    query = hwid.strip()
    if not query:
        return [], "Leere Hardware-ID."

    url = f"{CATALOG_SEARCH_URL}?q={urllib.parse.quote(query)}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            page = resp.read().decode("utf-8", errors="replace")
    except Exception as exc:
        return [], f"Microsoft Update Catalog nicht erreichbar: {exc}"

    scored_candidates: list[tuple[int, UpdateCandidate]] = []

    for m in _CATALOG_ROW_RE.finditer(page):
        guid = m.group(1)
        row_html = m.group(2)
        tds = _CATALOG_TD_RE.findall(row_html)
        if len(tds) < 7:
            continue

        def _clean(raw_cell: str) -> str:
            txt = _CATALOG_TAG_RE.sub(" ", raw_cell)
            txt = html.unescape(txt)
            return _WS_RE.sub(" ", txt).strip()

        title = _clean(tds[1])
        products = _clean(tds[2])
        classification = _clean(tds[3])
        last_updated = _normalize_catalog_date(_clean(tds[4]))
        version = _clean(tds[5])
        size_text = _clean(tds[6])

        # Nur echte Treiber und kompatible Windows-11/10-x64-Pakete
        if "driver" not in classification.lower() and "treiber" not in classification.lower():
            continue
        os_score = _catalog_os_score(products, title)
        if os_score < 0:
            continue

        if is_oem_companion_bloatware_candidate(
            title=title,
            driver_class=device.class_name if device else classification,
            provider=device.driver_provider if device else "",
            manufacturer=device.manufacturer if device else "",
            hwid=query,
        ):
            continue

        if not version or version.lower() == "n/a":
            m_ver = _VER_4PART_RE.search(title)
            version = m_ver.group(1) if m_ver else ""

        if only_newer and device:
            if not is_candidate_newer_for_device(device, version, last_updated):
                continue

        cand = UpdateCandidate(
            update_id=guid,
            title=title,
            source="Microsoft WHQL-Katalog",
            device_name=device.description if device else title,
            device_instance_id=device.instance_id if device else "",
            matched_hwid=query,
            driver_class=device.class_name if device else classification,
            provider=device.driver_provider if device else "",
            current_version=device.driver_version if device else "",
            current_date=device.driver_date if device else "",
            new_version=version,
            new_date=last_updated,
            size_bytes=_parse_catalog_size_to_bytes(size_text),
            is_whql=True,
            is_optional=True,
            protection_tier=device.protection_tier if device else classify_protection_tier(""),
            notes=f"Zielsysteme: {products} | Offizielles WHQL-.cab aus dem Microsoft Update Catalog.",
        )
        scored_candidates.append((os_score, cand))

    # Nach Version, Datum (neuestes zuerst) und OS-Relevanz (Win11 bevorzugt) absteigend sortieren
    scored_candidates.sort(
        key=lambda item: (
            parse_version_tuple(item[1].new_version),
            parse_any_date(item[1].new_date) or date.min,
            item[0],
        ),
        reverse=True,
    )
    candidates = [item[1] for item in scored_candidates]
    return candidates, f"{len(candidates)} WHQL-Paket(e) im Microsoft Update Catalog gefunden."


def resolve_catalog_download_urls(update_guid: str, timeout: int = 20) -> list[str]:
    """Ermittelt die offiziellen Microsoft-CDN-Download-URLs (.cab) für eine Catalog Update-GUID."""
    payload = urllib.parse.urlencode(
        {"updateIDs": json.dumps([{"size": 0, "languages": "", "uidInfo": update_guid, "updateID": update_guid}])}
    ).encode("utf-8")
    req = urllib.request.Request(
        CATALOG_DOWNLOAD_DIALOG_URL,
        data=payload,
        headers={
            "User-Agent": USER_AGENT,
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")

    raw_urls = re.findall(r"https?://[^\s'\"<>]+\.(?:cab|exe|msu)", body, re.IGNORECASE)
    # Strikt auf offizielle Microsoft-Domains filtern!
    safe_urls: list[str] = []
    seen: set[str] = set()
    for u in raw_urls:
        clean = u.replace("\\/", "/")
        if clean not in seen and _is_official_microsoft_url(clean):
            seen.add(clean)
            safe_urls.append(clean)
    return safe_urls


class _SafeCatalogRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not _is_official_microsoft_url(resolved):
            raise urllib.error.URLError(f"Sicherheitsblock: Weiterleitung auf nicht vertrauenswürdige URL: {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def download_catalog_package(
    candidate: UpdateCandidate,
    progress_cb: Optional[Callable[[str], None]] = None,
    transfer_cb: Optional[Callable[[TransferProgress], None]] = None,
    *,
    file_index: int = 1,
    total_files: int = 1,
    already_downloaded_files: int = 0,
    overall_bytes_before: int = 0,
    overall_total_bytes: int = 0,
) -> Path:
    """Lädt das offizielle Microsoft-WHQL-.cab-Paket herunter und misst dabei die echte Live-Downloadgeschwindigkeit."""
    if progress_cb:
        progress_cb(
            f"[{file_index}/{total_files}] Ermittle offizielle Microsoft-Download-URL für {candidate.title}..."
        )

    urls = candidate.catalog_download_urls or resolve_catalog_download_urls(candidate.update_id)
    if not urls:
        raise RuntimeError(
            "Keine offizielle Microsoft-Download-URL (.cab) im Update Catalog gefunden."
        )

    cab_urls = [u for u in urls if u.lower().endswith(".cab")]
    x64_cabs = [u for u in cab_urls if "amd64" in u.lower() or "x64" in u.lower()]
    target_url = x64_cabs[0] if x64_cabs else (cab_urls[0] if cab_urls else urls[0])
    if not _is_official_microsoft_url(target_url):
        raise ValueError(f"Sicherheitsblock: Download-URL gehört nicht zu Microsoft: {target_url}")

    safe_uid = re.sub(r"[^a-zA-Z0-9._-]", "_", candidate.update_id or "pkg")
    stage_dir = get_staging_dir() / f"catalog_{safe_uid}"
    stage_dir.mkdir(parents=True, exist_ok=True)
    raw_fname = Path(urllib.parse.urlparse(target_url).path).name
    fname = re.sub(r"[^a-zA-Z0-9._-]", "_", raw_fname) if raw_fname else f"{safe_uid}.cab"
    dest = stage_dir / fname
    part_path = stage_dir / f"{fname}.part"

    req = urllib.request.Request(target_url, headers={"User-Agent": USER_AGENT})
    if urllib.request.urlopen is _ORIG_URLOPEN:
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=create_windows_ssl_context()),
            _SafeCatalogRedirectHandler(),
        )
        ctx_mgr = opener.open(req, timeout=180)
    else:
        ctx_mgr = urllib.request.urlopen(req, timeout=180)
    try:
        with ctx_mgr as resp, open(part_path, "wb") as out_f:
            if hasattr(resp, "geturl") and resp.geturl() and not _is_official_microsoft_url(resp.geturl()):
                raise ValueError(f"Sicherheitsblock nach Weiterleitung: {resp.geturl()}")
            content_len_raw = resp.headers.get("Content-Length")
            try:
                expected_len = int(content_len_raw) if content_len_raw else 0
            except ValueError:
                expected_len = 0
            total_bytes = expected_len if expected_len > 0 else int(candidate.size_bytes or 0)

            downloaded = 0
            start_t = time.perf_counter()
            last_emit_t = start_t
            window_bytes = 0
            window_t = start_t
            smoothed_bps = 0.0

            def _emit(now_t: float, force: bool = False, completed: bool = False) -> None:
                nonlocal last_emit_t, window_bytes, window_t, smoothed_bps
                dt_emit = now_t - last_emit_t
                if not force and dt_emit < 0.15:
                    return
                dt_win = now_t - window_t
                if dt_win > 0.01 and window_bytes > 0:
                    inst_bps = window_bytes / dt_win
                    smoothed_bps = inst_bps if smoothed_bps <= 0 else (0.35 * inst_bps + 0.65 * smoothed_bps)
                    window_bytes = 0
                    window_t = now_t
                elif downloaded > 0 and now_t > start_t:
                    smoothed_bps = downloaded / max(0.001, now_t - start_t)

                remaining = max(0, total_bytes - downloaded) if total_bytes > 0 else 0
                eta = (remaining / smoothed_bps) if (smoothed_bps > 1.0 and total_bytes > 0) else None
                msg = (
                    f"Lade Datei {file_index} von {total_files}: {fname} "
                    f"({format_bytes_de(downloaded)}"
                    + (f" / {format_bytes_de(total_bytes)}" if total_bytes > 0 else "")
                    + f" · {format_speed_de(smoothed_bps)})"
                )
                if transfer_cb:
                    transfer_cb(
                        TransferProgress(
                            phase="DOWNLOAD",
                            current_file_index=file_index,
                            total_files=total_files,
                            downloaded_files=already_downloaded_files + (1 if completed else 0),
                            installed_files=0,
                            current_file_name=fname,
                            bytes_downloaded=downloaded,
                            total_bytes=total_bytes,
                            overall_bytes_downloaded=overall_bytes_before + downloaded,
                            overall_total_bytes=max(overall_total_bytes, overall_bytes_before + total_bytes),
                            speed_bps=smoothed_bps,
                            eta_seconds=eta,
                            status_text=msg,
                        )
                    )
                if progress_cb:
                    progress_cb(msg)
                last_emit_t = now_t

            _emit(start_t, force=True, completed=False)
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                out_f.write(chunk)
                n = len(chunk)
                downloaded += n
                window_bytes += n
                _emit(time.perf_counter(), force=False, completed=False)

            if downloaded == 0 or (expected_len > 0 and downloaded < expected_len):
                raise IOError(
                    f"Unvollständiger Download für '{fname}': {downloaded} von {expected_len or '?'} Bytes erhalten."
                )

            _emit(time.perf_counter(), force=True, completed=True)
        os.replace(part_path, dest)
    except Exception:
        part_path.unlink(missing_ok=True)
        raise

    return dest


def download_wua_update_only(
    candidate: UpdateCandidate,
    progress_cb: Optional[Callable[[str], None]] = None,
    transfer_cb: Optional[Callable[[TransferProgress], None]] = None,
    *,
    file_index: int = 1,
    total_files: int = 1,
    already_downloaded_files: int = 0,
    overall_bytes_before: int = 0,
    overall_total_bytes: int = 0,
) -> tuple[bool, int, str]:
    """Lädt ein offizielles Windows-Update-Treiberpaket NUR herunter (Installation erfolgt erst hinterher!)."""
    t0 = time.perf_counter()
    raw_uid = (candidate.update_id or "").strip()
    if not re.fullmatch(r"[0-9A-Za-z._-]{1,80}", raw_uid):
        return False, 0, f"Ungültige Windows-Update-ID blockiert: {raw_uid!r}"

    if transfer_cb:
        transfer_cb(
            TransferProgress(
                phase="DOWNLOAD",
                current_file_index=file_index,
                total_files=total_files,
                downloaded_files=already_downloaded_files,
                current_file_name=candidate.title,
                bytes_downloaded=0,
                total_bytes=candidate.size_bytes,
                overall_bytes_downloaded=overall_bytes_before,
                overall_total_bytes=max(overall_total_bytes, overall_bytes_before + int(candidate.size_bytes or 0)),
                speed_bps=0.0,
                status_text=f"Lade Datei {file_index} von {total_files} über Windows Update: {candidate.title}...",
            )
        )
    if progress_cb:
        progress_cb(f"[{file_index}/{total_files}] Lade Windows Update Paket herunter: {candidate.title}...")

    script = rf"""
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$res = $searcher.Search("IsInstalled=0 and Type='Driver'")
$coll = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $res.Updates) {{
    if ($u.Identity.UpdateID -eq '{raw_uid}') {{
        $coll.Add($u) | Out-Null
        break
    }}
}}
if ($coll.Count -eq 0) {{
    @{{ ok = $false; size = 0; message = 'Update-ID nicht mehr in Windows Update gefunden.' }} | ConvertTo-Json
    exit 0
}}
$u0 = $coll.Item(0)
if ($u0.IsDownloaded) {{
    @{{ ok = $true; size = [int64]$u0.MaxDownloadSize; message = 'Bereits im Windows Update Cache heruntergeladen.' }} | ConvertTo-Json
    exit 0
}}
$downloader = $session.CreateUpdateDownloader()
$downloader.Updates = $coll
$dlRes = $downloader.Download()
@{{
    ok = ($dlRes.ResultCode -eq 2 -or $dlRes.ResultCode -eq 3)
    size = [int64]$u0.MaxDownloadSize
    message = "WUA Download abgeschlossen (ResultCode=$($dlRes.ResultCode))."
}} | ConvertTo-Json
"""
    rc, data, err = run_powershell_json(script, timeout=300)
    elapsed = max(0.1, time.perf_counter() - t0)
    if rc != 0 or not isinstance(data, dict) or not data.get("ok"):
        msg = (data.get("message") if isinstance(data, dict) else None) or err or "WUA-Download fehlgeschlagen."
        return False, 0, msg

    size_b = int(data.get("size") or candidate.size_bytes or 0)
    bps = size_b / elapsed if size_b > 0 else 0.0
    if transfer_cb:
        transfer_cb(
            TransferProgress(
                phase="DOWNLOAD",
                current_file_index=file_index,
                total_files=total_files,
                downloaded_files=already_downloaded_files + 1,
                current_file_name=candidate.title,
                bytes_downloaded=size_b,
                total_bytes=size_b,
                overall_bytes_downloaded=overall_bytes_before + size_b,
                overall_total_bytes=max(overall_total_bytes, overall_bytes_before + size_b),
                speed_bps=bps,
                eta_seconds=0.0,
                status_text=(
                    f"Heruntergeladen ({file_index}/{total_files}): {candidate.title} "
                    f"({format_bytes_de(size_b)} · Ø {format_speed_de(bps)})"
                ),
            )
        )
    return True, size_b, str(data.get("message", "OK"))


def is_microsoft_nvidia_or_amd_driver(cand: UpdateCandidate) -> bool:
    """Erkennt Microsoft-gelieferte NVIDIA-/AMD-Treiber (ohne MediaTek AMD-RZ616/717 WLAN/BT!)."""
    blob = " ".join(
        [cand.title, cand.provider, cand.device_name, cand.matched_hwid]
    ).upper()
    # MediaTek WLAN/Bluetooth (z.B. AMD RZ616/RZ717, VEN_14C3) kommt nicht über AMD Adrenalin/Chipsatz
    if "VEN_14C3" in blob or "MEDIATEK" in blob or "RZ616" in blob or "RZ717" in blob:
        return False
    return any(
        marker in blob
        for marker in ("NVIDIA", "VEN_10DE", "ADVANCED MICRO DEVICES", "RADEON", "VEN_1002", "VEN_1022", "VEN_AMDI")
    )


def download_and_verify_batch(
    candidates: list[UpdateCandidate],
    system_devices: list[DeviceInfo],
    *,
    hvci_active_on_host: bool = True,
    progress_cb: Optional[Callable[[str], None]] = None,
    transfer_cb: Optional[Callable[[TransferProgress], None]] = None,
) -> list[QueuedDriverDownload]:
    """2-Phasen-Pipeline: Erst ALLE ausgewählten Dateien herunterladen -> dann alle WHQL-/Signatur-prüfen (Installation erst hinterher!)."""
    candidates = deduplicate_and_select_newest_candidates(candidates)
    total = len(candidates)
    overall_total = sum(max(0, c.size_bytes) for c in candidates)
    overall_done_bytes = 0
    downloaded_count = 0
    items: list[QueuedDriverDownload] = []

    # --- PHASE 1: ERST ALLE AUSGEWÄHLTEN DATEIEN HERUNTERLADEN ---
    for idx, cand in enumerate(candidates, start=1):
        src_up = cand.source.upper()
        is_vendor = (
            ("NVIDIA DIREKT" in src_up)
            or ("AMD DIREKT" in src_up)
            or ("INTEL DIREKT" in src_up)
        )
        is_wua = "WINDOWS UPDATE" in src_up

        if is_vendor:
            try:
                local_exe = download_vendor_driver_package(
                    cand,
                    progress_cb=progress_cb,
                    transfer_cb=transfer_cb,
                    file_index=idx,
                    total_files=total,
                    already_downloaded_files=downloaded_count,
                    overall_bytes_before=overall_done_bytes,
                    overall_total_bytes=overall_total,
                )
                sz = local_exe.stat().st_size if local_exe.is_file() else 0
                downloaded_count += 1
                overall_done_bytes += sz
                cand.is_downloaded = True
                is_exe = local_exe.suffix.lower() == ".exe"
                items.append(
                    QueuedDriverDownload(
                        candidate=cand,
                        is_vendor_exe=is_exe,
                        local_file_path=str(local_exe),
                        downloaded_bytes=sz,
                        ready_to_install=False,  # Erst nach Phase 2 (WinVerifyTrust + Hersteller-/WHQL-Prüfung) freischalten!
                    )
                )
            except Exception as exc:
                items.append(
                    QueuedDriverDownload(
                        candidate=cand,
                        is_vendor_exe=True,
                        ready_to_install=False,
                        error_message=str(exc),
                    )
                )
        elif is_wua:
            ok, sz, msg = download_wua_update_only(
                cand,
                progress_cb=progress_cb,
                transfer_cb=transfer_cb,
                file_index=idx,
                total_files=total,
                already_downloaded_files=downloaded_count,
                overall_bytes_before=overall_done_bytes,
                overall_total_bytes=overall_total,
            )
            if ok:
                downloaded_count += 1
                overall_done_bytes += sz
                cand.is_downloaded = True
                items.append(
                    QueuedDriverDownload(
                        candidate=cand,
                        is_wua=True,
                        ready_to_install=True,
                        downloaded_bytes=sz,
                    )
                )
            else:
                items.append(
                    QueuedDriverDownload(
                        candidate=cand,
                        is_wua=True,
                        ready_to_install=False,
                        error_message=msg,
                    )
                )
        else:
            try:
                local_cab = download_catalog_package(
                    cand,
                    progress_cb=progress_cb,
                    transfer_cb=transfer_cb,
                    file_index=idx,
                    total_files=total,
                    already_downloaded_files=downloaded_count,
                    overall_bytes_before=overall_done_bytes,
                    overall_total_bytes=overall_total,
                )
                sz = local_cab.stat().st_size if local_cab.is_file() else 0
                downloaded_count += 1
                overall_done_bytes += sz
                cand.is_downloaded = True
                items.append(
                    QueuedDriverDownload(
                        candidate=cand,
                        is_wua=False,
                        local_file_path=str(local_cab),
                        downloaded_bytes=sz,
                        ready_to_install=False,
                    )
                )
            except Exception as exc:
                items.append(
                    QueuedDriverDownload(
                        candidate=cand,
                        is_wua=False,
                        ready_to_install=False,
                        error_message=str(exc),
                    )
                )

    # --- PHASE 2: ALLE HERUNTERGELADENEN PAKETE KRYPTOGRAFISCH PRÜFEN ---
    dev_by_inst = {d.instance_id.upper(): d for d in system_devices if d.instance_id}
    for idx, item in enumerate(items, start=1):
        if item.is_wua:
            matched_dev = dev_by_inst.get((item.candidate.device_instance_id or "").upper())
            if matched_dev and not is_candidate_newer_for_device(
                matched_dev, item.candidate.new_version, item.candidate.new_date
            ):
                item.ready_to_install = False
                item.error_message = "Bereits aktuell oder ältere Version — Installation blockiert."
            continue
        if not item.local_file_path:
            continue
        fname = Path(item.local_file_path).name
        msg = f"Phase 2/3 — Signatur- & WHQL-Prüfung ({idx}/{total}): {fname}..."
        if progress_cb:
            progress_cb(msg)
        if transfer_cb:
            transfer_cb(
                TransferProgress(
                    phase="VERIFY",
                    current_file_index=idx,
                    total_files=total,
                    downloaded_files=downloaded_count,
                    installed_files=0,
                    current_file_name=fname,
                    bytes_downloaded=idx,
                    total_bytes=total,
                    speed_bps=0.0,
                    status_text=msg,
                )
            )
        if item.is_vendor_exe:
            src_up = item.candidate.source.upper()
            expected_vendor = (
                "NVIDIA" if "NVIDIA" in src_up
                else ("AMD" if "AMD" in src_up else "INTEL")
            )
            ok_sig, note = verify_vendor_installer_exe(item.local_file_path, expected_vendor)
            item.vendor_verification_note = note
            matched_dev = dev_by_inst.get((item.candidate.device_instance_id or "").upper())
            if ok_sig and matched_dev and not _is_candidate_newer_for_vendor_device(
                matched_dev, item.candidate
            ):
                item.ready_to_install = False
                item.error_message = "Bereits aktuell oder ältere Version — Installation blockiert."
            else:
                item.ready_to_install = ok_sig
                if not ok_sig:
                    item.error_message = note
        else:
            try:
                rep = run_preflight_verification(
                    item.local_file_path,
                    system_devices=system_devices,
                    strict_whql=True,
                    hvci_active_on_host=hvci_active_on_host,
                    keep_extracted=True,
                    block_downgrade=True,
                    sandbox_root=get_staging_dir(),
                    target_device_instance_id=item.candidate.device_instance_id,
                )
                item.preflight_report = rep
                item.ready_to_install = bool(rep.whql_passed and rep.overall_safe_to_install)
                if not item.ready_to_install:
                    item.error_message = rep.verdict_title
            except Exception as exc:
                item.ready_to_install = False
                item.error_message = f"WHQL-Prüffehler: {exc}"

    # Doppelte ready_to_install-Einträge auf genau 1 Eintrag reduzieren
    seen_ready_paths: set[str] = set()
    seen_ready_infs: set[tuple[str, str]] = set()
    for item in items:
        if not item.ready_to_install:
            continue
        p_key = str(Path(item.local_file_path).resolve()).lower() if item.local_file_path else ""
        inf_key: Optional[tuple[str, str]] = None
        if item.preflight_report and item.preflight_report.parsed_inf:
            inf_key = (
                item.preflight_report.parsed_inf.file_name.lower(),
                item.preflight_report.parsed_inf.driver_version.strip(),
            )
        if (p_key and p_key in seen_ready_paths) or (inf_key and inf_key in seen_ready_infs):
            item.ready_to_install = False
            item.error_message = "Duplikat — bereits in dieser Warteschlange enthalten."
            ext_dir = getattr(item.preflight_report, "extracted_dir", "") if item.preflight_report else ""
            if ext_dir:
                try:
                    ext_p = Path(ext_dir).resolve()
                    stg_p = get_staging_dir().resolve()
                    if ext_p.is_dir() and ext_p != stg_p and ext_p.is_relative_to(stg_p):
                        shutil.rmtree(ext_p, ignore_errors=True)
                except OSError:
                    pass
            continue
        if p_key:
            seen_ready_paths.add(p_key)
        if inf_key:
            seen_ready_infs.add(inf_key)

    ready_cnt = sum(1 for it in items if it.ready_to_install)
    done_msg = (
        f"Download & Prüfung abgeschlossen: {downloaded_count}/{total} Dateien heruntergeladen · "
        f"{ready_cnt} signaturgeprüft & bereit zur Installation."
    )
    if transfer_cb:
        transfer_cb(
            TransferProgress(
                phase="DONE",
                current_file_index=total,
                total_files=total,
                downloaded_files=downloaded_count,
                installed_files=0,
                bytes_downloaded=overall_done_bytes,
                total_bytes=overall_done_bytes if (downloaded_count >= total and overall_done_bytes > 0) else max(overall_done_bytes, overall_total),
                speed_bps=0.0,
                eta_seconds=0.0,
                status_text=done_msg,
            )
        )
    if progress_cb:
        progress_cb(done_msg)
    return items


def query_active_printer_queues() -> dict[str, dict[str, str]]:
    """Liest aktive Windows-Druckwarteschlangen inkl. aktivem Druckertreiber und INF-Pfad aus."""
    script = r"""
$drivers = @{}
try {
    foreach ($d in (Get-PrinterDriver -ErrorAction SilentlyContinue)) {
        $ver = ''
        try {
            if ($d.DriverVersion -is [uint64] -or $d.DriverVersion -is [int64]) {
                $b = [BitConverter]::GetBytes([uint64]$d.DriverVersion)
                $ver = "{0}.{1}.{2}.{3}" -f [BitConverter]::ToUInt16($b,6), [BitConverter]::ToUInt16($b,4), [BitConverter]::ToUInt16($b,2), [BitConverter]::ToUInt16($b,0)
            } elseif ($d.DriverVersion) {
                $ver = [string]$d.DriverVersion
            }
        } catch {}
        $drivers[[string]$d.Name] = @{
            inf_path = [string]$d.InfPath
            driver_version = $ver
        }
    }
} catch {}
$out = @{}
try {
    foreach ($p in (Get-Printer -ErrorAction SilentlyContinue)) {
        $port = ([string]$p.PortName).Trim()
        $qName = ([string]$p.Name).Trim()
        $drvName = [string]$p.DriverName
        $dInfo = $drivers[$drvName]
        $infPath = if ($dInfo) { [string]$dInfo.inf_path } else { '' }
        $drvVer = if ($dInfo) { [string]$dInfo.driver_version } else { '' }
        $entry = @{
            queue_name = $qName
            driver_name = $drvName
            inf_path = $infPath
            inf_name = $(if ($infPath) { [System.IO.Path]::GetFileName($infPath) } else { '' })
            driver_version = $drvVer
        }
        if ($port) { $out[$port.ToUpperInvariant()] = $entry }
        if ($qName) { $out["NAME:" + $qName.ToUpperInvariant()] = $entry }
    }
} catch {}
$out | ConvertTo-Json -Depth 3
"""
    rc, data, _err = run_powershell_json(script, timeout=20)
    if rc != 0 or not isinstance(data, dict):
        return {}
    result: dict[str, dict[str, str]] = {}
    for k, v in data.items():
        if isinstance(v, dict):
            result[str(k).upper()] = {str(ik): str(iv or "") for ik, iv in v.items()}
    return result


def _effective_printer_device_for_compare(
    dev: DeviceInfo,
    printer_queues: dict[str, dict[str, str]],
    oem_by_orig: dict[str, object],
    oem_packages: Optional[list] = None,
) -> tuple[DeviceInfo, str]:
    """Ermittelt für Printer-Geräte die echte aktive Spooler-Treiberversion & den Warteschlangen-Namen."""
    if (dev.class_name or "").strip().lower() != "printer" or not printer_queues:
        return dev, dev.description

    inst = (dev.instance_id or "").strip()
    port_key = ""
    if inst.upper().startswith("SWD\\PRINTENUM\\"):
        port_key = inst[len("SWD\\PRINTENUM\\"):].strip().upper()
    q_info = printer_queues.get(port_key) if port_key else None
    if not q_info and dev.description:
        q_info = printer_queues.get("NAME:" + dev.description.strip().upper())
    if not q_info:
        return dev, dev.description

    q_name = (q_info.get("queue_name") or "").strip()
    drv_name = (q_info.get("driver_name") or "").strip()
    inf_path_l = (q_info.get("inf_path") or "").strip().lower()
    inf_name = (q_info.get("inf_name") or "").strip().lower()
    is_generic = (
        not drv_name
        or "ipp class driver" in drv_name.lower()
        or "point and print" in drv_name.lower()
        or "print to pdf" in drv_name.lower()
        or "generic" in drv_name.lower()
    )
    if is_generic:
        disp = f"{q_name} (ersetzt {drv_name})" if (q_name and drv_name) else (q_name or dev.description)
        return dev, disp

    eff = copy.copy(dev)
    eff.is_inbox = False
    pkg = None
    if inf_path_l and oem_packages:
        pkg = next(
            (p for p in oem_packages if (getattr(p, "store_inf_path", "") or "").strip().lower() == inf_path_l),
            None,
        )
    if pkg is None and inf_name:
        pkg = oem_by_orig.get(inf_name)
    if pkg is not None:
        if getattr(pkg, "driver_version", ""):
            eff.driver_version = pkg.driver_version
        if getattr(pkg, "driver_date", ""):
            eff.driver_date = pkg.driver_date
    else:
        raw_ver = (q_info.get("driver_version") or "").strip()
        if raw_ver:
            eff.driver_version = raw_ver
        eff.driver_date = ""
    return eff, (q_name or drv_name or dev.description)


def search_all_devices_catalog_updates(
    inventory: SystemInventory,
    *,
    exclude_nvidia_amd: bool = True,
    max_devices: int = 45,
    max_workers: int = 12,
    timeout: int = 10,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> tuple[list[UpdateCandidate], str]:
    """Paralleler Tiefenscan über alle Hardware-Geräte im offiziellen Microsoft Update Catalog."""
    priority_classes = {
        "Display": 1,
        "Net": 2,
        "Bluetooth": 3,
        "MEDIA": 4,
        "Camera": 5,
        "Biometric": 6,
        "Printer": 6,
        "Monitor": 6,
        "SCSIAdapter": 7,
        "DiskDrive": 8,
        "USB": 9,
        "System": 10,
        "HIDClass": 11,
        "Battery": 12,
        "Sensor": 13,
        "Ports": 14,
    }

    devices_with_queries: list[tuple[DeviceInfo, list[str]]] = []
    seen_inst: set[str] = set()

    sorted_devs = sorted(
        inventory.connected_devices,
        key=lambda d: (
            priority_classes.get(d.class_name, 50),
            0 if not d.is_inbox else 1,
            d.description.lower(),
        ),
    )

    for dev in sorted_devs:
        inst_key = (dev.instance_id or "").upper()
        if inst_key and inst_key in seen_inst:
            continue

        if exclude_nvidia_amd:
            hw_blob = " ".join(dev.hardware_ids + [dev.instance_id, dev.description]).upper()
            cls_l = (dev.class_name or "").lower()
            # NVIDIA/AMD GPUs, NVIDIA Audio/USB & AMD Chipsatz/PSP/USB/SATA kommen direkt vom Hersteller
            if "VEN_10DE" in hw_blob and cls_l in ("display", "media", "usb"):
                continue
            if ("VEN_1002" in hw_blob or "VEN_1022" in hw_blob or "VEN_AMDI" in hw_blob) and cls_l in (
                "display",
                "media",
                "system",
                "securitydevices",
                "securitydevice",
                "hdc",
                "usb",
            ):
                continue

        queries = extract_catalog_query_hwids(dev)
        if not queries:
            continue

        if inst_key:
            seen_inst.add(inst_key)
        devices_with_queries.append((dev, queries))
        if len(devices_with_queries) >= max_devices:
            break

    if not devices_with_queries:
        return [], "Keine abfragbaren Hardware-IDs für den WHQL-Katalog gefunden."

    # Primäre HWID-Abfragen deduplizieren, damit identische Geräte nur 1x angefragt werden
    query_cache: dict[str, list[UpdateCandidate]] = {}

    def _lookup_one(q: str) -> tuple[str, list[UpdateCandidate]]:
        cands, _ = search_microsoft_catalog_by_hwid(q, device=None, only_newer=False, timeout=timeout)
        return q, cands

    unique_primary = list(dict.fromkeys(qs[0] for _, qs in devices_with_queries))
    total_q = len(unique_primary)
    done_q = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(max_workers, total_q))) as pool:
        future_map = {pool.submit(_lookup_one, q): q for q in unique_primary}
        for fut in concurrent.futures.as_completed(future_map):
            done_q += 1
            q_str = future_map[fut]
            try:
                _, raw_cands = fut.result()
                query_cache[q_str] = raw_cands
            except Exception:
                query_cache[q_str] = []
            if progress_cb:
                progress_cb(f"Prüfe WHQL-Katalog ({done_q}/{total_q}): {q_str}...")

    has_printer = any((d.class_name or "").strip().lower() == "printer" for d, _ in devices_with_queries)
    printer_queues = query_active_printer_queues() if has_printer else {}
    oem_by_orig: dict[str, object] = {}
    for p in (inventory.oem_packages or []):
        if p.original_name:
            k_orig = p.original_name.lower()
            prev_p = oem_by_orig.get(k_orig)
            if prev_p is None or parse_version_tuple(p.driver_version) > parse_version_tuple(prev_p.driver_version):
                oem_by_orig[k_orig] = p

    # Fallback auf sekundäre HWID (ohne SUBSYS/MI), falls primäre keinen neueren Treffer lieferte
    secondary_needed = list(
        dict.fromkeys(
            qs[1]
            for dev, qs in devices_with_queries
            if len(qs) > 1
            and not any(
                is_candidate_newer_for_device(
                    _effective_printer_device_for_compare(
                        dev, printer_queues, oem_by_orig, oem_packages=inventory.oem_packages
                    )[0],
                    c.new_version,
                    c.new_date,
                )
                for c in (query_cache.get(qs[0]) or [])
            )
        )
    )
    if secondary_needed:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, min(max_workers, len(secondary_needed)))
        ) as pool:
            sec_map = {pool.submit(_lookup_one, q): q for q in secondary_needed}
            for fut in concurrent.futures.as_completed(sec_map):
                q_str = sec_map[fut]
                try:
                    _, raw_cands = fut.result()
                    query_cache[q_str] = raw_cands
                except Exception:
                    query_cache[q_str] = []

    best_results: list[UpdateCandidate] = []
    seen_device_ids: set[str] = set()

    for dev, qs in devices_with_queries:
        pool_primary = [(qs[0], c) for c in (query_cache.get(qs[0]) or [])]
        pool_secondary = [(qs[1], c) for c in (query_cache.get(qs[1]) or [])] if len(qs) > 1 else []
        combined_pool = pool_primary + pool_secondary
        if not combined_pool:
            continue

        cmp_dev, display_dev_name = _effective_printer_device_for_compare(
            dev, printer_queues, oem_by_orig, oem_packages=inventory.oem_packages
        )
        newer_matches = [
            (q_used, c) for q_used, c in combined_pool
            if is_candidate_newer_for_device(cmp_dev, c.new_version, c.new_date)
        ]
        if not newer_matches:
            continue

        newer_matches.sort(
            key=lambda item: (
                parse_version_tuple(item[1].new_version),
                parse_any_date(item[1].new_date) or date.min,
                1 if item[0] == qs[0] else 0,
            ),
            reverse=True,
        )
        used_q, best = newer_matches[0]
        dev_key = (dev.instance_id or f"{dev.description}:{used_q}").upper()
        if dev_key in seen_device_ids:
            continue
        seen_device_ids.add(dev_key)

        best_results.append(
            UpdateCandidate(
                update_id=best.update_id,
                title=best.title,
                source="Microsoft WHQL-Katalog",
                device_name=display_dev_name,
                device_instance_id=dev.instance_id,
                matched_hwid=used_q,
                driver_class=dev.class_name or best.driver_class,
                provider=dev.driver_provider or best.provider,
                current_version=cmp_dev.driver_version,
                current_date=cmp_dev.driver_date,
                new_version=best.new_version,
                new_date=best.new_date,
                size_bytes=best.size_bytes,
                is_whql=True,
                is_optional=True,
                protection_tier=dev.protection_tier,
                notes=best.notes,
            )
        )

    best_results = deduplicate_and_select_newest_candidates(best_results, inventory=inventory)
    return best_results, f"{len(best_results)} WHQL-Update(s) im Microsoft Update Catalog gefunden."
