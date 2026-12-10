"""Direkte Hersteller-WHQL-Treiber-Engine für NVIDIA (GeForce) und AMD (Chipsatz & Radeon GPU).

Bezieht offizielle WHQL-Treiber direkt von NVIDIA und AMD statt über Microsoft:
- NVIDIA: Offizielle Lookup- & AjaxDriverService-JSON-API -> direkter HTTPS-Download von *.download.nvidia.com
- AMD:    Offizielle AMD-Support-Treiberpakete (AM5/AM4 Chipsatz & Radeon Adrenalin WHQL) -> drivers.amd.com

SICHERHEITSGARANTIE:
- Strikte Host-Whitelist (nur offizielle NVIDIA- & AMD-HTTPS-Domains).
- Nur WHQL-Releases (keine Beta-Treiber).
- Jede heruntergeladene Hersteller-.exe wird vor der Ausführung kryptografisch per WinVerifyTrust +
  X.509-Signaturgeber (NVIDIA Corporation / Advanced Micro Devices) & PE-Check verifiziert!
"""

from __future__ import annotations

import email.utils
import hashlib
import hmac
import io
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import winreg
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Callable, Optional

_ORIG_URLOPEN = urllib.request.urlopen

from treibwerk.config import get_staging_dir
from treibwerk.core.hardware_id_resolver import resolve_pci_gpu_name
from treibwerk.core.pe_hvci_analyzer import analyze_pe_binary
from treibwerk.core.scanner import SystemInventory
from treibwerk.core.whql_crypto import verify_file_whql_signature
from treibwerk.models import (
    DeviceInfo,
    ProtectionTier,
    TransferProgress,
    UpdateCandidate,
    format_bytes_de,
    format_speed_de,
)
from treibwerk.utils.inf_parser import parse_version_tuple
from treibwerk.utils.win_ssl import create_windows_ssl_context

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

NVIDIA_PRODUCTS_API = "https://www.nvidia.com/Download/API/lookupValueSearch.aspx?TypeID=3"
NVIDIA_DRIVER_API = (
    "https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php"
    "?func=DriverManualLookup&psid={psid}&pfid={pfid}&osID=135&languageCode=1031"
    "&beta=0&isWHQL=1&dltype=-1&dch=1&upCRD={crd}&qnf=0&sort1=0&numberOfResults=10"
)

ALLOWED_NVIDIA_HOSTS = (
    "download.nvidia.com",
    "de.download.nvidia.com",
    "us.download.nvidia.com",
    "uk.download.nvidia.com",
    "international.download.nvidia.com",
    "cn.download.nvidia.com",
)

ALLOWED_AMD_HOSTS = (
    "drivers.amd.com",
)

ALLOWED_INTEL_HOSTS = (
    "downloadmirror.intel.com",
    "dsadata.intel.com",
)

INTEL_DSA_FEED_URLS = (
    "https://dsadata.intel.com/data/de",
    "https://dsadata.intel.com/data/en",
)

_INTEL_DSA_CACHE: Optional[list[dict]] = None

_INTEL_BLOAT_MARKERS = (
    "kontrollcenter",
    "command center",
    "arc control",
    "connectivity performance suite",
    "killer",
    "prozessorerkennung",
    "processor identification",
    "platform performance package",
    "driver & support assistant",
)

_INTEL_ALLOWED_CATEGORIES: dict[str, str] = {
    "graphics": "Display",
    "wireless": "Net",
    "lan": "Net",
    "bluetooth": "Bluetooth",
    "otherdrivers": "System",
}

# AMD Chipsatz-Erkennung (Mainboard-Name -> offizielle AMD-Support-URL)
AMD_AM5_CHIPSETS = ("x870e", "x870", "x670e", "x670", "b850", "b840", "b650e", "b650", "a620")
AMD_AM4_CHIPSETS = ("x570", "b550", "a520", "x470", "b450", "x370", "b350", "a320")
AMD_THREADRIPPER_CHIPSETS = ("trx50", "wrx90", "trx40", "wrx80", "x399")


def is_amd_cpu_name(cpu_name: str) -> bool:
    """Prüft, ob der CPU-Name auf einen AMD-Prozessor (Ryzen, Threadripper, Athlon, EPYC) hinweist."""
    low = (cpu_name or "").lower()
    return any(tok in low for tok in ("amd", "ryzen", "threadripper", "athlon", "epyc"))

# Session-Cache für NVIDIA Produkt-XML
_NVIDIA_PRODUCT_CACHE: Optional[list[tuple[str, str, str]]] = None  # [(name, psid, pfid)]


def is_official_vendor_url(url: str, vendor: str = "") -> bool:
    """Prüft strikt, ob eine Download-URL zu einem offiziellen NVIDIA-, AMD- oder Intel-Server gehört."""
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() != "https":
            return False
        host = (parsed.hostname or "").lower()
        v = vendor.upper()
        if v == "NVIDIA":
            return any(host == h or host.endswith("." + h) for h in ALLOWED_NVIDIA_HOSTS)
        if v == "AMD":
            return any(host == h or host.endswith("." + h) for h in ALLOWED_AMD_HOSTS)
        if v == "INTEL":
            return any(host == h or host.endswith("." + h) for h in ALLOWED_INTEL_HOSTS)
        return any(
            host == h or host.endswith("." + h)
            for h in (ALLOWED_NVIDIA_HOSTS + ALLOWED_AMD_HOSTS + ALLOWED_INTEL_HOSTS)
        )
    except Exception:
        return False


def windows_ver_to_nvidia_ver(win_version: str) -> str:
    """Konvertiert Windows-Treiberversion wie '32.0.16.2140' nach NVIDIA-Version '621.40'."""
    parts = [p for p in re.findall(r"\d+", win_version or "")]
    if len(parts) < 4:
        return win_version.strip()
    # Letzte 5 Ziffern aus Teil 3 (letzte Ziffer) + Teil 4 (4-stellig aufgefüllt)
    third_last = parts[2][-1]
    fourth = parts[3].zfill(4)[-4:]
    five = third_last + fourth
    return f"{five[:3]}.{five[3:]}"


def _parse_size_string_to_bytes(size_str: str) -> int:
    s = (size_str or "").strip().upper()
    m = re.match(r"([\d.,]+)\s*(B|KB|MB|GB)", s)
    if not m:
        return 0
    num = m.group(1)
    if "," in num and "." in num:
        if num.rfind(",") > num.rfind("."):
            num = num.replace(".", "").replace(",", ".")
        else:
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
    return int(val * {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3}[unit])


_MONTH_MAP: dict[str, int] = {
    "jan": 1, "januar": 1, "january": 1,
    "feb": 2, "februar": 2, "february": 2,
    "mär": 3, "maerz": 3, "märz": 3, "mar": 3, "march": 3,
    "apr": 4, "april": 4,
    "mai": 5, "may": 5,
    "jun": 6, "juni": 6, "june": 6,
    "jul": 7, "juli": 7, "july": 7,
    "aug": 8, "august": 8,
    "sep": 9, "sept": 9, "september": 9,
    "okt": 10, "oktober": 10, "oct": 10, "october": 10,
    "nov": 11, "november": 11,
    "dez": 12, "dezember": 12, "dec": 12, "december": 12,
}


def parse_vendor_date(date_str: str) -> str:
    """Normalisiert Hersteller-Datumsangaben (z. B. '2026 Dezember 1', '12/01/2026') nach ISO YYYY-MM-DD."""
    s = (date_str or "").strip()
    if not s:
        return ""
    s = re.sub(r"^(?:Mo|Di|Mi|Do|Fr|Sa|So|Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-zäöü]*,?\s+", "", s, flags=re.I)

    # Bereits ISO YYYY-MM-DD, YYYY/MM/DD, YYYY.MM.DD oder ISO-Zeitstempel YYYY-MM-DDTHH:MM...
    m_iso = re.match(r"^(\d{4})[-./](\d{1,2})[-./](\d{1,2})(?:[T\s].*)?$", s)
    if m_iso:
        y, mo, d = int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))
        if 1 <= mo <= 12 and 1 <= d <= 31:
            return f"{y:04d}-{mo:02d}-{d:02d}"

    # US Format M/D/YYYY
    m_us = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{4})$", s)
    if m_us:
        mo, d, y = int(m_us.group(1)), int(m_us.group(2)), int(m_us.group(3))
        if 1 <= mo <= 12 and 1 <= d <= 31:
            return f"{y:04d}-{mo:02d}-{d:02d}"

    # DE Format DD.MM.YYYY
    m_de = re.match(r"^(\d{1,2})\.(\d{1,2})\.(\d{4})$", s)
    if m_de:
        d, mo, y = int(m_de.group(1)), int(m_de.group(2)), int(m_de.group(3))
        if 1 <= mo <= 12 and 1 <= d <= 31:
            return f"{y:04d}-{mo:02d}-{d:02d}"

    # '2026 Dezember 1' oder '2026 December 1'
    m_ymd_name = re.match(r"^(\d{4})\s+([A-Za-zäöüÄÖÜ]+)\s+(\d{1,2})$", s)
    if m_ymd_name:
        y = int(m_ymd_name.group(1))
        mo = _MONTH_MAP.get(m_ymd_name.group(2).lower())
        d = int(m_ymd_name.group(3))
        if mo and 1 <= d <= 31:
            return f"{y:04d}-{mo:02d}-{d:02d}"

    # 'December 1, 2026' oder '1. Dezember 2026'
    m_mdy_name = re.match(r"^([A-Za-zäöüÄÖÜ]+)\s+(\d{1,2}),?\s+(\d{4})$", s)
    if m_mdy_name:
        mo = _MONTH_MAP.get(m_mdy_name.group(1).lower())
        d = int(m_mdy_name.group(2))
        y = int(m_mdy_name.group(3))
        if mo and 1 <= d <= 31:
            return f"{y:04d}-{mo:02d}-{d:02d}"

    m_dmy_name = re.match(r"^(\d{1,2})\.?\s+([A-Za-zäöüÄÖÜ]+)\.?,?\s+(\d{4})$", s)
    if m_dmy_name:
        d = int(m_dmy_name.group(1))
        mo = _MONTH_MAP.get(m_dmy_name.group(2).lower())
        y = int(m_dmy_name.group(3))
        if mo and 1 <= d <= 31:
            return f"{y:04d}-{mo:02d}-{d:02d}"

    return s


def _fetch_nvidia_product_table(timeout: int = 15) -> list[tuple[str, str, str]]:
    """Lädt die offizielle NVIDIA-Produkt-Lookup-Tabelle (Name, psid, pfid)."""
    global _NVIDIA_PRODUCT_CACHE
    if _NVIDIA_PRODUCT_CACHE is not None:
        return _NVIDIA_PRODUCT_CACHE

    req = urllib.request.Request(NVIDIA_PRODUCTS_API, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        xml_bytes = resp.read()
    root = ET.fromstring(xml_bytes)
    table: list[tuple[str, str, str]] = []
    for lv in root.findall(".//LookupValue"):
        psid = (lv.attrib.get("ParentID") or "").strip()
        name = (lv.findtext("Name") or "").strip()
        pfid = (lv.findtext("Value") or "").strip()
        if name and psid and pfid:
            table.append((name, psid, pfid))
    if table:
        _NVIDIA_PRODUCT_CACHE = table
    return table


def _normalize_gpu_name(name: str) -> str:
    s = re.sub(r"\bNVIDIA\b", "", name or "", flags=re.IGNORECASE)
    s = re.sub(r"\s+", " ", s).strip()
    return s


_GENERIC_GPU_DESC_MARKERS = (
    "microsoft basic display",
    "basic display adapter",
    "standard-vga",
    "standard vga",
    "videocontroller",
    "video controller",
    "vga-kompatibel",
    "vga compatible",
    "3d-videocontroller",
    "3d video controller",
    "unbekanntes gerät",
    "unknown device",
)


def _is_generic_gpu_description(description: str) -> bool:
    """Erkennt generische Windows-Platzhalternamen für Grafikkarten ohne installierten Herstellertreiber."""
    low = (description or "").strip().lower()
    if not low:
        return True
    return any(marker in low for marker in _GENERIC_GPU_DESC_MARKERS)


def _is_display_or_vga_gpu(device: DeviceInfo) -> bool:
    """Erkennt sowohl aktive Display-Adapter als auch Code-28-Grafikkarten (PCI-Klasse 0300/0302)."""
    if (device.class_name or "").strip().lower() == "display":
        return True
    for h in (device.hardware_ids + device.compatible_ids):
        hu = (h or "").upper()
        if "CC_0300" in hu or "CC_0302" in hu:
            return True
    return False


def _is_mobile_system(inventory: Optional[SystemInventory]) -> bool:
    """Prüft anhand eines vorhandenen Akkus, ob es sich um ein Notebook/Mobile-System handelt."""
    if inventory is None:
        return False
    for d in inventory.connected_devices:
        if (d.class_name or "").strip().lower() == "battery":
            return True
        if any("PNP0C0A" in (h or "").upper() for h in (d.hardware_ids + [d.instance_id])):
            return True
    return False


def _find_table_entry(
    product_table: list[tuple[str, str, str]],
    preferred_names: tuple[str, ...],
) -> Optional[tuple[str, str, str]]:
    for target in preferred_names:
        tl = target.lower()
        for name, psid, pfid in product_table:
            if name.lower() == tl:
                return name, psid, pfid
    return None


def match_nvidia_gpu_ids(
    gpu_description: str,
    product_table: list[tuple[str, str, str]],
    hardware_ids: Optional[list[str]] = None,
    is_mobile: bool = False,
) -> Optional[tuple[str, str, str]]:
    """Ordnet einen Windows-Gerätenamen wie 'NVIDIA GeForce RTX 4080' (oder PCI-HWID) exakt (Name, psid, pfid) zu."""

    def _match_by_name(desc: str) -> Optional[tuple[str, str, str]]:
        clean = _normalize_gpu_name(desc).lower()
        if not clean:
            return None

        # 1. Exakter Treffer
        for name, psid, pfid in product_table:
            if name.lower() == clean:
                return name, psid, pfid

        # 2. Notebook/Laptop-Schreibweise & VRAM-Suffixe normalisieren ("Laptop GPU" <-> "Notebooks", "Max-Q", "6GB")
        is_lap = any(k in clean for k in ("laptop", "notebook", "mobile", "max-q"))
        clean_base = re.sub(r"\(\s*(?:laptop gpu|laptop|notebook|notebooks|mobile|max-q)\s*\)", "", clean)
        clean_base = re.sub(r"\b(?:laptop gpu|laptop|notebook|notebooks|mobile|max-q|\d+\s*gb)\b", "", clean_base)
        clean_base = re.sub(r"\s+", " ", clean_base).strip()

        candidates: list[tuple[int, str, str, str]] = []
        for name, psid, pfid in product_table:
            nl = name.lower()
            n_is_laptop = any(k in nl for k in ("laptop", "notebook", "mobile"))
            if is_lap != n_is_laptop:
                continue
            nl_base = re.sub(r"\(\s*(?:laptop gpu|laptop|notebook|notebooks|mobile)\s*\)", "", nl)
            nl_base = re.sub(r"\b(?:laptop gpu|laptop|notebook|notebooks|mobile)\b", "", nl_base)
            nl_base = re.sub(r"\s+", " ", nl_base).strip()
            if nl == clean_base or clean_base == nl_base:
                return name, psid, pfid
            if clean_base and clean_base in nl:
                candidates.append((len(nl) - len(clean_base), name, psid, pfid))

        if candidates:
            candidates.sort(key=lambda x: x[0])
            _, name, psid, pfid = candidates[0]
            return name, psid, pfid

        # 3. Fallback für gängige aktuelle RTX-Serien (Desktop vs. Laptop)
        if "rtx 40" in clean:
            names = ("GeForce RTX 4080 Laptop GPU",) if is_lap else ("GeForce RTX 4080",)
            hit = _find_table_entry(product_table, names)
            if hit:
                return hit
            return ("GeForce RTX 4080 Laptop GPU", "129", "1005") if is_lap else ("GeForce RTX 4080", "127", "999")
        if "rtx 50" in clean:
            names = ("GeForce RTX 5080 Laptop GPU",) if is_lap else ("GeForce RTX 5080",)
            hit = _find_table_entry(product_table, names)
            if hit:
                return hit
            return ("GeForce RTX 5080 Laptop GPU", "132", "1075") if is_lap else ("GeForce RTX 5080", "131", "1064")
        if "rtx 30" in clean:
            names = ("GeForce RTX 3080 Laptop GPU",) if is_lap else ("GeForce RTX 3080",)
            hit = _find_table_entry(product_table, names)
            if hit:
                return hit
            return ("GeForce RTX 3080 Laptop GPU", "121", "938") if is_lap else ("GeForce RTX 3080", "120", "930")
        return None

    if not _is_generic_gpu_description(gpu_description):
        direct_hit = _match_by_name(gpu_description)
        if direct_hit:
            return direct_hit

    if hardware_ids:
        ven, dev_hex, resolved_name = resolve_pci_gpu_name(hardware_ids)
        if ven == "10DE":
            if resolved_name:
                res_hit = _match_by_name(resolved_name)
                if res_hit:
                    return res_hit
            # Architektur-Fallback anhand der PCI-Device-ID (R580 Maxwell/Pascal vs. aktueller DCH-Zweig)
            try:
                dev_int = int(dev_hex, 16)
            except ValueError:
                dev_int = 0
            if 0x1300 <= dev_int < 0x1E00:
                pref = ("GeForce GTX 1080 (Notebooks)", "GeForce GTX 1080 Laptop GPU") if is_mobile else ("GeForce GTX 1080",)
                hit = _find_table_entry(product_table, pref)
                if hit:
                    return hit
                return ("GeForce GTX 1080 (Notebooks)", "102", "822") if is_mobile else ("GeForce GTX 1080", "101", "815")
            pref = ("GeForce RTX 4080 Laptop GPU",) if is_mobile else ("GeForce RTX 4080",)
            hit = _find_table_entry(product_table, pref)
            if hit:
                return hit
            return ("GeForce RTX 4080 Laptop GPU", "129", "1005") if is_mobile else ("GeForce RTX 4080", "127", "999")

    return None


NVIDIA_BRANCH_GAME_READY = "game_ready"
NVIDIA_BRANCH_STUDIO = "studio"


def normalize_nvidia_driver_branch(branch: str) -> str:
    """Normalisiert den gewünschten NVIDIA-Treiberzweig auf 'game_ready' oder 'studio'."""
    low = str(branch or "").strip().lower()
    if low in ("studio", "sd", "creator", "1"):
        return NVIDIA_BRANCH_STUDIO
    return NVIDIA_BRANCH_GAME_READY


def nvidia_branch_label_de(branch: str) -> str:
    """Gibt die deutsche Bezeichnung für den NVIDIA-Treiberzweig zurück."""
    return "Studio" if normalize_nvidia_driver_branch(branch) == NVIDIA_BRANCH_STUDIO else "Game Ready"


def search_nvidia_direct_updates(
    inventory: SystemInventory,
    progress_cb: Optional[Callable[[str], None]] = None,
    driver_branch: str = NVIDIA_BRANCH_GAME_READY,
) -> tuple[list[UpdateCandidate], str]:
    """Sucht für erkannte NVIDIA-Grafikkarten direkt bei NVIDIA nach den neuesten WHQL-Treibern."""
    nvidia_gpus = [
        d for d in inventory.connected_devices
        if _is_display_or_vga_gpu(d)
        and any("VEN_10DE" in h.upper() for h in (d.hardware_ids + d.compatible_ids + [d.instance_id]))
    ]
    if not nvidia_gpus:
        return [], "Keine NVIDIA-Grafikkarte erkannt."

    is_mobile = _is_mobile_system(inventory)

    branch = normalize_nvidia_driver_branch(driver_branch)
    branch_label = nvidia_branch_label_de(branch)
    if progress_cb:
        progress_cb(f"Frage NVIDIA direkt nach aktuellen {branch_label}-WHQL-Treibern ab...")

    try:
        prod_table = _fetch_nvidia_product_table()
    except Exception as exc:
        return [], f"NVIDIA Produkt-API nicht erreichbar: {exc}"

    candidates: list[UpdateCandidate] = []
    seen_urls: set[str] = set()
    seen_gpu_ids: set[str] = set()

    def _query_nvidia_branch(psid: str, pfid: str, crd: int) -> list[tuple[tuple[int, ...], str, dict]]:
        api_url = NVIDIA_DRIVER_API.format(psid=psid, pfid=pfid, crd=crd)
        req = urllib.request.Request(api_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        ids_list = payload.get("IDS") or []
        valid: list[tuple[tuple[int, ...], str, dict]] = []
        for entry in ids_list:
            di = (entry or {}).get("downloadInfo") or {}
            if str(di.get("IsWHQL", "0")) != "1" or str(di.get("IsBeta", "0")) == "1":
                continue
            dl_url_c = (di.get("DownloadURL") or "").strip()
            ver_c = (di.get("Version") or "").strip()
            if not ver_c or not dl_url_c or not is_official_vendor_url(dl_url_c, "NVIDIA"):
                continue
            iso_date_c = parse_vendor_date(di.get("ReleaseDateTime") or "")
            valid.append((parse_version_tuple(ver_c), iso_date_c, di))
        return valid

    for gpu in nvidia_gpus:
        inst_key = (gpu.instance_id or "").upper()
        if inst_key and inst_key in seen_gpu_ids:
            continue
        gpu_ids = gpu.hardware_ids + gpu.compatible_ids + ([gpu.instance_id] if gpu.instance_id else [])
        matched = match_nvidia_gpu_ids(
            gpu.description,
            prod_table,
            hardware_ids=gpu_ids,
            is_mobile=is_mobile,
        )
        if not matched:
            continue
        model_name, psid, pfid = matched
        is_no_nv_driver = (
            gpu.is_inbox
            or gpu.problem_code == 28
            or not gpu.driver_version
            or ("microsoft" in (gpu.driver_provider or "").lower())
        )
        is_nv_oem = (not is_no_nv_driver) and ("nvidia" in (gpu.driver_provider or "").lower() or not gpu.driver_provider)
        cur_nv_ver = windows_ver_to_nvidia_ver(gpu.driver_version) if is_nv_oem else ""

        _, dev_hex, resolved_gpu_name = resolve_pci_gpu_name(gpu.hardware_ids, gpu.compatible_ids, gpu.instance_id)
        if _is_generic_gpu_description(gpu.description):
            dev_display_name = (
                resolved_gpu_name
                or (f"NVIDIA Grafikkarte (PCI 10DE:{dev_hex})" if dev_hex else f"NVIDIA {model_name}")
            )
        else:
            dev_display_name = gpu.description

        effective_branch = branch
        fallback_note = ""
        valid_entries: list[tuple[tuple[int, ...], str, dict]] = []
        try:
            if branch == NVIDIA_BRANCH_STUDIO:
                valid_entries = _query_nvidia_branch(psid, pfid, crd=1)
                if not valid_entries:
                    valid_entries = _query_nvidia_branch(psid, pfid, crd=0)
                    effective_branch = NVIDIA_BRANCH_GAME_READY
                    fallback_note = "Kein Studio-Treiber für diese GPU — Game Ready verwendet. "
            else:
                valid_entries = _query_nvidia_branch(psid, pfid, crd=0)
        except Exception:
            continue

        if not valid_entries:
            continue

        valid_entries.sort(key=lambda item: (item[0], item[1]), reverse=True)
        _, rel_date, di = valid_entries[0]

        dl_url = (di.get("DownloadURL") or "").strip()
        if dl_url in seen_urls:
            continue

        new_ver = (di.get("Version") or "").strip()
        if not new_ver:
            continue

        is_newer = (not cur_nv_ver) or (parse_version_tuple(new_ver) > parse_version_tuple(cur_nv_ver))
        if not is_newer:
            continue

        seen_urls.add(dl_url)
        if inst_key:
            seen_gpu_ids.add(inst_key)

        eff_label = nvidia_branch_label_de(effective_branch)
        default_name = (
            "NVIDIA Studio-Treiber" if effective_branch == NVIDIA_BRANCH_STUDIO else "GeForce Game Ready-Treiber"
        )
        size_b = _parse_size_string_to_bytes(di.get("DownloadURLFileSize") or "")
        drv_name = urllib.parse.unquote(di.get("NameLocalized") or di.get("Name") or default_name)
        if not cur_nv_ver:
            status_note = f"Kein NVIDIA-Treiber installiert ({gpu.description}) -> offizieller {eff_label}-WHQL-Treiber {new_ver} verfügbar."
        else:
            status_note = f"Neuerer offizieller NVIDIA {eff_label}-WHQL-Treiber verfügbar ({cur_nv_ver} -> {new_ver})."

        candidates.append(
            UpdateCandidate(
                update_id=f"nvidia-whql-{effective_branch}-{di.get('ID') or new_ver}",
                title=f"{drv_name} {new_ver} ({eff_label} · WHQL)",
                source="NVIDIA Direkt (WHQL)",
                device_name=dev_display_name,
                device_instance_id=gpu.instance_id,
                matched_hwid=gpu.hardware_ids[0] if gpu.hardware_ids else "",
                driver_class="Display",
                provider="NVIDIA Corporation",
                current_version=cur_nv_ver or ("Standardtreiber" if gpu.is_inbox else (gpu.driver_version or "Nicht installiert")),
                current_date=gpu.driver_date,
                new_version=new_ver,
                new_date=rel_date,
                size_bytes=size_b,
                is_whql=True,
                is_optional=False,
                reboot_required=False,
                catalog_download_urls=[dl_url],
                protection_tier=ProtectionTier.SYSTEM_SENSITIVE,
                notes=f"{fallback_note}{status_note} Direkter Download von NVIDIA ({urllib.parse.urlparse(dl_url).hostname}).",
            )
        )

    msg = (
        f"1 direkter NVIDIA {branch_label}-WHQL-Treiber gefunden."
        if len(candidates) == 1
        else (
            f"{len(candidates)} direkte NVIDIA {branch_label}-WHQL-Treiber gefunden."
            if candidates
            else f"NVIDIA-Treiber ({branch_label}) ist bereits auf dem neuesten offiziellen WHQL-Stand."
        )
    )
    return candidates, msg


def _get_installed_amd_software_versions() -> dict[str, str]:
    """Liest installierte AMD Chipset Software / AMD Software: Adrenalin Version aus der Registry."""
    found: dict[str, str] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\AMD\CN") as cn_k:
            rsv, _ = winreg.QueryValueEx(cn_k, "RadeonSoftwareVersion")
            rsv_s = str(rsv or "").strip()
            if re.fullmatch(r"\d{2}\.\d{1,2}\.\d{1,2}", rsv_s):
                found["gpu"] = rsv_s
    except OSError:
        pass
    for hive in (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, hive) as root_k:
                idx = 0
                while True:
                    try:
                        sub = winreg.EnumKey(root_k, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_k, sub) as sk:
                            dn, _ = winreg.QueryValueEx(sk, "DisplayName")
                            dl = str(dn).lower()
                            dv = ""
                            try:
                                dv = str(winreg.QueryValueEx(sk, "DisplayVersion")[0]).strip()
                            except OSError:
                                pass
                            if "amd chipset" in dl and dv:
                                if not found.get("chipset") or parse_version_tuple(dv) > parse_version_tuple(found["chipset"]):
                                    found["chipset"] = dv
                            elif ("amd software" in dl or "radeon software" in dl) and dv and re.fullmatch(r"\d{2}\.\d{1,2}\.\d{1,2}", dv):
                                if not found.get("gpu") or parse_version_tuple(dv) > parse_version_tuple(found["gpu"]):
                                    found["gpu"] = dv
                    except OSError:
                        continue
        except OSError:
            continue
    return found


def _detect_amd_chipset_url(
    motherboard_name: str,
    inventory: SystemInventory,
    cpu_name: str = "",
) -> Optional[tuple[str, str]]:
    """Ermittelt anhand von Mainboard-Name, CPU-Name & PCI-Geräten die offizielle AMD-Chipsatz-URL."""
    has_amd_pci = any(
        "VEN_1022" in (h.upper())
        for d in inventory.connected_devices
        for h in (d.hardware_ids + [d.instance_id])
    )
    mb_low = (motherboard_name or "").lower()

    for chip in AMD_AM5_CHIPSETS:
        if re.search(rf"(?<![a-z0-9]){chip}(?:[mis](?![a-z0-9])|(?![a-z0-9]))", mb_low):
            return (
                f"AMD {chip.upper()} Chipsatz (AM5)",
                f"https://www.amd.com/en/support/downloads/drivers.html/chipsets/am5/{chip}.html",
            )
    for chip in AMD_AM4_CHIPSETS:
        if re.search(rf"(?<![a-z0-9]){chip}(?:[mis](?![a-z0-9])|(?![a-z0-9]))", mb_low):
            return (
                f"AMD {chip.upper()} Chipsatz (AM4)",
                f"https://www.amd.com/en/support/downloads/drivers.html/chipsets/am4/{chip}.html",
            )
    for chip in AMD_THREADRIPPER_CHIPSETS:
        if re.search(rf"(?<![a-z0-9]){chip}(?:[mis](?![a-z0-9])|(?![a-z0-9]))", mb_low):
            # AMD liefert auf x670e.html dasselbe einheitliche amd_chipset_software_*.exe-Komplettpaket
            return (
                f"AMD {chip.upper()} Threadripper-Chipsatz",
                "https://www.amd.com/en/support/downloads/drivers.html/chipsets/am5/x670e.html",
            )

    if has_amd_pci or is_amd_cpu_name(cpu_name):
        clean_cpu = re.sub(r"\s+", " ", (cpu_name or "")).strip()
        label = f"AMD Chipsatz ({clean_cpu})" if clean_cpu and is_amd_cpu_name(clean_cpu) else "AMD Ryzen Chipsatz"
        return (
            label,
            "https://www.amd.com/en/support/downloads/drivers.html/chipsets/am5/x670e.html",
        )
    return None


def detect_amd_adrenalin_profile(gpu_desc: str = "", cpu_name: str = "") -> dict[str, object]:
    """Bestimmt das passende offizielle AMD-Adrenalin-Profil für alle CPUs (iGPU/ohne iGPU) & GPUs."""
    low = (gpu_desc or "").lower()
    cpu_low = (cpu_name or "").lower()

    # 1. Diskrete Radeon RX 9000 (RDNA 4)
    m_9000 = re.search(r"rx\s*(9\d{3}\s*(?:xtx|xt|gre)?)", low)
    if m_9000:
        slug = re.sub(r"\s+", "-", m_9000.group(1).strip())
        return {
            "id": "rdna34",
            "label": "RDNA 3/4 (Radeon RX 9000/7000 & Ryzen 8000G / AI)",
            "page_urls": [
                f"https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-9000-series/amd-radeon-rx-{slug}.html",
                "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-9000-series/amd-radeon-rx-9070-xt.html",
            ],
            "prefer_web_autodetect": False,
        }

    # 2. Diskrete Radeon RX 7000 (RDNA 3)
    m_7000 = re.search(r"rx\s*(7\d{3}\s*(?:xtx|xt|gre|m)?)", low)
    if m_7000:
        slug = re.sub(r"\s+", "-", m_7000.group(1).strip())
        return {
            "id": "rdna34",
            "label": "RDNA 3/4 (Radeon RX 9000/7000 & Ryzen 8000G / AI)",
            "page_urls": [
                f"https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-7000-series/amd-radeon-rx-{slug}.html",
                "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-7000-series/amd-radeon-rx-7900-xtx.html",
            ],
            "prefer_web_autodetect": False,
        }

    # 3. Diskrete Radeon RX 6000 (RDNA 2)
    m_6000 = re.search(r"rx\s*(6\d{3}\s*(?:xt|m|s)?)", low)
    if m_6000:
        slug = re.sub(r"\s+", "-", m_6000.group(1).strip())
        return {
            "id": "rdna12",
            "label": "RDNA 1/2 (Radeon RX 6000/5000 & Ryzen 7000/9000 iGPU)",
            "page_urls": [
                f"https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-6000-series/amd-radeon-rx-{slug}.html",
                "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-6000-series/amd-radeon-rx-6800-xt.html",
            ],
            "prefer_web_autodetect": False,
        }

    # 4. Diskrete Radeon RX 5000 (RDNA 1)
    m_5000 = re.search(r"rx\s*(5\d{3}\s*(?:xt|m)?)", low)
    if m_5000:
        slug = re.sub(r"\s+", "-", m_5000.group(1).strip())
        return {
            "id": "rdna12",
            "label": "RDNA 1/2 (Radeon RX 6000/5000 & Ryzen 7000/9000 iGPU)",
            "page_urls": [
                f"https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-5000-series/amd-radeon-rx-{slug}.html",
                "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-5000-series/amd-radeon-rx-5700-xt.html",
            ],
            "prefer_web_autodetect": False,
        }

    # 5. Polaris / Vega (RX 5xx/5xxX, RX 4xx, Radeon Vega / VII)
    if re.search(r"rx\s*(?:5[4-9]0x?|4[6-9]0x?)\b", low) or "radeon vii" in low:
        return {
            "id": "vega_polaris",
            "label": "Vega / Polaris (RX 500/400 & Ryzen 2000–5000G)",
            "page_urls": [
                "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-600-500-400/radeon-rx-500-series/radeon-rx-580.html",
            ],
            "prefer_web_autodetect": False,
        }

    # 6. CPU-integrierte Radeon-Grafik (Ryzen AI, 8000G, 7000/9000 iGPU, 6000 Mobile, 2000G-5000G, Athlon)
    if any(k in low for k in ("890m", "880m", "860m", "840m", "8060s", "780m", "760m", "740m")):
        return {
            "id": "rdna34",
            "label": "RDNA 3/4 (Radeon RX 9000/7000 & Ryzen 8000G / AI)",
            "page_urls": [
                "https://www.amd.com/en/support/downloads/drivers.html/processors/ryzen/ryzen-8000-series/amd-ryzen-7-8700g.html",
                "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-7000-series/amd-radeon-rx-7900-xtx.html",
            ],
            "prefer_web_autodetect": False,
        }
    if any(k in low for k in ("680m", "660m", "610m")):
        return {
            "id": "rdna12",
            "label": "RDNA 1/2 (Radeon RX 6000/5000 & Ryzen 7000/9000 iGPU)",
            "page_urls": [
                "https://www.amd.com/en/support/downloads/drivers.html/processors/ryzen/ryzen-7000-series/amd-ryzen-7-7800x3d.html",
                "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-6000-series/amd-radeon-rx-6800-xt.html",
            ],
            "prefer_web_autodetect": False,
        }
    if "vega" in low:
        return {
            "id": "vega_polaris",
            "label": "Vega / Polaris (RX 500/400 & Ryzen 2000–5000G)",
            "page_urls": [
                "https://www.amd.com/en/support/downloads/drivers.html/processors/ryzen/ryzen-5000-series/amd-ryzen-7-5700g.html",
                "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-600-500-400/radeon-rx-500-series/radeon-rx-580.html",
            ],
            "prefer_web_autodetect": False,
        }

    # Generische CPU-iGPU ("AMD Radeon(TM) Graphics") anhand des CPU-Modells zuordnen
    if "radeon" in low or "amd" in low:
        if any(k in cpu_low for k in ("ryzen ai", "ryzen z1", "ryzen z2")) or re.search(r"\bryzen\b(?:\s+[3579])?\s+8\d{3}", cpu_low):
            return {
                "id": "rdna34",
                "label": "RDNA 3/4 (Radeon RX 9000/7000 & Ryzen 8000G / AI)",
                "page_urls": [
                    "https://www.amd.com/en/support/downloads/drivers.html/processors/ryzen/ryzen-8000-series/amd-ryzen-7-8700g.html",
                    "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-7000-series/amd-radeon-rx-7900-xtx.html",
                ],
                "prefer_web_autodetect": False,
            }
        if re.search(r"\bryzen\b(?:\s+[3579])?\s+[2345]\d{3}", cpu_low) or "athlon" in cpu_low:
            return {
                "id": "vega_polaris",
                "label": "Vega / Polaris (RX 500/400 & Ryzen 2000–5000G)",
                "page_urls": [
                    "https://www.amd.com/en/support/downloads/drivers.html/processors/ryzen/ryzen-5000-series/amd-ryzen-7-5700g.html",
                    "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-600-500-400/radeon-rx-500-series/radeon-rx-580.html",
                ],
                "prefer_web_autodetect": False,
            }
        # Standard für Ryzen 6000/7000/9000 iGPU oder unbekannte Radeon-GPU
        return {
            "id": "rdna12",
            "label": "RDNA 1/2 (Radeon RX 6000/5000 & Ryzen 7000/9000 iGPU)",
            "page_urls": [
                "https://www.amd.com/en/support/downloads/drivers.html/processors/ryzen/ryzen-7000-series/amd-ryzen-7-7800x3d.html",
                "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-6000-series/amd-radeon-rx-6800-xt.html",
            ],
            "prefer_web_autodetect": False,
        }

    # 7. Universeller Fallback (z.B. Ryzen ohne iGPU wie 5800X3D/7500F, Threadripper, oder Intel-System)
    return {
        "id": "autodetect",
        "label": "AMD Adrenalin Auto-Detect & Install (Alle CPUs, Chipsätze & GPUs)",
        "page_urls": [
            "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-7000-series/amd-radeon-rx-7900-xtx.html",
        ],
        "prefer_web_autodetect": True,
    }


def _detect_amd_gpu_url(gpu_desc: str, cpu_name: str = "") -> str:
    """Ordnet eine AMD Radeon Grafikkarte / CPU-iGPU der passenden offiziellen AMD-Adrenalin-WHQL-Seite zu."""
    prof = detect_amd_adrenalin_profile(gpu_desc, cpu_name=cpu_name)
    urls = prof.get("page_urls") or []
    return str(urls[0]) if urls else "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-7000-series/amd-radeon-rx-7900-xtx.html"


def _pick_primary_amd_gpu(amd_gpus: list[DeviceInfo]) -> DeviceInfo:
    """Bevorzugt eine dedizierte Radeon RX-GPU gegenüber der generischen CPU-iGPU ('Radeon(TM) Graphics')."""
    for g in amd_gpus:
        if re.search(r"\brx\s*\d", (g.description or ""), re.IGNORECASE):
            return g
    return amd_gpus[0]


def _get_installed_amd_software_dates() -> dict[str, str]:
    """Liest das Installationsdatum (YYYYMMDD -> YYYY-MM-DD) für AMD Chipset/Software aus der Registry."""
    dates: dict[str, str] = {}
    for hive in (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, hive) as root_k:
                idx = 0
                while True:
                    try:
                        sub = winreg.EnumKey(root_k, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_k, sub) as sk:
                            dn, _ = winreg.QueryValueEx(sk, "DisplayName")
                            dl = str(dn).lower()
                            raw_d = ""
                            try:
                                raw_d = str(winreg.QueryValueEx(sk, "InstallDate")[0]).strip()
                            except OSError:
                                pass
                            if len(raw_d) == 8 and raw_d.isdigit():
                                iso = f"{raw_d[:4]}-{raw_d[4:6]}-{raw_d[6:8]}"
                                if "amd chipset" in dl:
                                    if iso > dates.get("chipset", ""):
                                        dates["chipset"] = iso
                                elif "amd software" in dl or "radeon software" in dl:
                                    if iso > dates.get("gpu", ""):
                                        dates["gpu"] = iso
                    except OSError:
                        continue
        except OSError:
            continue
    return dates


def _extract_amd_release_date(html_body: str, dl_url: str) -> str:
    """Extrahiert das Release Date aus dem AMD-Support-HTML-Block rund um die Download-URL."""
    if not html_body or not dl_url:
        return ""
    idx = html_body.find(dl_url)
    if idx < 0:
        idx = html_body.find(Path(urllib.parse.urlparse(dl_url).path).name)
    if idx < 0:
        return ""
    snippet = html_body[max(0, idx - 2000):idx]
    m = re.search(
        r"<strong>\s*Release\s+Date\s*</strong>\s*<p[^>]*>\s*([^<]+?)\s*</p>",
        snippet,
        re.IGNORECASE | re.DOTALL,
    )
    if not m:
        return ""
    return parse_vendor_date(m.group(1))


def _head_metadata(url: str, referer: str = "") -> tuple[int, str]:
    """Liest Content-Length und Last-Modified (als YYYY-MM-DD) per HTTP HEAD."""
    hdrs = {"User-Agent": USER_AGENT}
    if referer:
        hdrs["Referer"] = referer
    try:
        req = urllib.request.Request(url, headers=hdrs, method="HEAD")
        with urllib.request.urlopen(req, timeout=10) as r:
            size_b = int(r.headers.get("Content-Length") or 0)
            lm_raw = (r.headers.get("Last-Modified") or "").strip()
            lm_iso = ""
            if lm_raw:
                try:
                    dt = email.utils.parsedate_to_datetime(lm_raw)
                    lm_iso = dt.strftime("%Y-%m-%d")
                except Exception:
                    lm_iso = ""
            return size_b, lm_iso
    except Exception:
        return 0, ""


def _head_content_length(url: str, referer: str = "") -> int:
    size_b, _ = _head_metadata(url, referer=referer)
    return size_b


def _select_newest_amd_exe(urls: list[str], ver_pattern: str) -> Optional[tuple[str, str]]:
    """Wählt aus AMD-Download-URLs semantisch die neueste gültige Version (nicht lexikografisch)."""
    best: Optional[tuple[tuple[int, ...], str, str]] = None
    for u in set(urls):
        if not is_official_vendor_url(u, "AMD"):
            continue
        m_ver = re.search(ver_pattern, Path(urllib.parse.urlparse(u).path).name, re.I)
        ver = m_ver.group(1) if m_ver else ""
        ver_t = parse_version_tuple(ver) if ver else (0,)
        if best is None or (ver_t, u) > (best[0], best[1]):
            best = (ver_t, u, ver)
    if best is None:
        return None
    return best[1], best[2]


def search_amd_direct_updates(
    inventory: SystemInventory,
    motherboard_name: str = "",
    cpu_name: str = "",
    progress_cb: Optional[Callable[[str], None]] = None,
) -> tuple[list[UpdateCandidate], str]:
    """Sucht für erkannte AMD-Chipsätze (alle AMD-CPUs) & AMD-Radeon-GPUs/iGPUs direkt bei AMD nach WHQL-Treibern."""
    installed_amd = _get_installed_amd_software_versions()
    installed_dates = _get_installed_amd_software_dates()
    candidates: list[UpdateCandidate] = []

    # --- 1. AMD Chipsatz (AM5, AM4, Threadripper & alle AMD-CPUs) ---
    chip_info = _detect_amd_chipset_url(motherboard_name, inventory, cpu_name=cpu_name)
    if chip_info:
        chip_label, chip_page_url = chip_info
        if progress_cb:
            progress_cb(f"Frage AMD direkt nach aktuellen WHQL-Chipsatztreibern ({chip_label}) ab...")
        try:
            req = urllib.request.Request(chip_page_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=15) as r:
                body = r.read().decode("utf-8", errors="replace")
            exes = re.findall(r"https://drivers\.amd\.com/drivers/[^\"'<>\s]+chipset[^\"'<>\s]*\.exe", body, re.I)
            picked = _select_newest_amd_exe(exes, r"(\d+\.\d+\.\d+\.\d+)")
            if picked:
                dl_url, new_ver = picked
                cur_ver = installed_amd.get("chipset", "")
                is_newer = bool(new_ver) and ((not cur_ver) or (parse_version_tuple(new_ver) > parse_version_tuple(cur_ver)))
                if is_newer:
                    size_b, head_date = _head_metadata(dl_url, referer="https://www.amd.com/")
                    rel_date = _extract_amd_release_date(body, dl_url) or head_date
                    candidates.append(
                        UpdateCandidate(
                            update_id=f"amd-chipset-{new_ver}",
                            title=f"AMD Chipset Software {new_ver} (WHQL)",
                            source="AMD Direkt (WHQL)",
                            device_name=chip_label,
                            driver_class="System",
                            provider="Advanced Micro Devices, Inc.",
                            current_version=cur_ver or "Installiert (OEM)",
                            current_date=installed_dates.get("chipset", ""),
                            new_version=new_ver,
                            new_date=rel_date,
                            size_bytes=size_b,
                            is_whql=True,
                            is_optional=False,
                            reboot_required=True,
                            catalog_download_urls=[dl_url],
                            protection_tier=ProtectionTier.BOOT_CRITICAL,
                            notes="Offizielles AMD-Chipsatz-Komplettpaket direkt von drivers.amd.com.",
                        )
                    )
        except Exception:
            pass

    # --- 2. AMD Radeon Grafikkarte / CPU-iGPU (PCI\VEN_1002) ---
    amd_gpus = [
        d for d in inventory.connected_devices
        if _is_display_or_vga_gpu(d)
        and any("VEN_1002" in h.upper() for h in (d.hardware_ids + d.compatible_ids + [d.instance_id]))
    ]
    if amd_gpus:
        gpu = _pick_primary_amd_gpu(amd_gpus)
        _, amd_dev_hex, resolved_amd_name = resolve_pci_gpu_name(gpu.hardware_ids, gpu.compatible_ids, gpu.instance_id)
        if _is_generic_gpu_description(gpu.description):
            amd_display_name = (
                resolved_amd_name
                or (f"AMD Radeon Grafikkarte (PCI 1002:{amd_dev_hex})" if amd_dev_hex else "AMD Radeon Graphics")
            )
        else:
            amd_display_name = gpu.description
        if progress_cb:
            progress_cb(f"Frage AMD direkt nach aktuellem Radeon Adrenalin WHQL-Treiber ({amd_display_name}) ab...")
        prof = detect_amd_adrenalin_profile(amd_display_name, cpu_name=cpu_name)
        page_urls = [str(u) for u in (prof.get("page_urls") or [])]
        picked_gpu = None
        body = ""
        for gpu_page_url in page_urls:
            try:
                req = urllib.request.Request(gpu_page_url, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=15) as r:
                    body = r.read().decode("utf-8", errors="replace")
                whql_exes = re.findall(
                    r"https://drivers\.amd\.com/drivers/whql-amd-software-adrenalin[^\"'<>\s]+\.exe",
                    body,
                    re.I,
                )
                picked_gpu = _select_newest_amd_exe(whql_exes, r"edition-([\d.]+)")
                if picked_gpu:
                    break
            except Exception:
                continue

        if picked_gpu:
            dl_url, new_ver = picked_gpu
            reg_ver = installed_amd.get("gpu", "")
            is_no_amd_driver = (
                gpu.is_inbox
                or gpu.problem_code == 28
                or not gpu.driver_version
                or gpu.driver_date == "2006-06-21"
                or ("microsoft" in (gpu.driver_provider or "").lower())
            )
            size_b, head_date = _head_metadata(dl_url, referer="https://www.amd.com/")
            rel_date = _extract_amd_release_date(body, dl_url) or head_date
            if is_no_amd_driver:
                cur_ver = "Standardtreiber" if gpu.is_inbox else (gpu.driver_version or "Nicht installiert")
                is_newer = bool(new_ver)
            elif reg_ver and re.fullmatch(r"\d{2}\.\d{1,2}\.\d{1,2}", reg_ver):
                cur_ver = reg_ver
                is_newer = bool(new_ver) and (parse_version_tuple(new_ver) > parse_version_tuple(reg_ver))
            else:
                cur_ver = reg_ver or gpu.driver_version
                rel_ok = bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", rel_date))
                is_newer = bool(new_ver) and (not rel_ok or rel_date > gpu.driver_date)
            if is_newer:
                candidates.append(
                    UpdateCandidate(
                        update_id=f"amd-adrenalin-{new_ver}",
                        title=f"AMD Software: Adrenalin Edition {new_ver} (WHQL)",
                        source="AMD Direkt (WHQL)",
                        device_name=amd_display_name,
                        device_instance_id=gpu.instance_id,
                        matched_hwid=gpu.hardware_ids[0] if gpu.hardware_ids else "",
                        driver_class="Display",
                        provider="Advanced Micro Devices, Inc.",
                        current_version=cur_ver,
                        current_date=gpu.driver_date or installed_dates.get("gpu", ""),
                        new_version=new_ver,
                        new_date=rel_date,
                        size_bytes=size_b,
                        is_whql=True,
                        is_optional=False,
                        reboot_required=True,
                        catalog_download_urls=[dl_url],
                        protection_tier=ProtectionTier.SYSTEM_SENSITIVE,
                        notes="Offizielles AMD Adrenalin WHQL-Komplettpaket direkt von drivers.amd.com.",
                    )
                )

    msg = (
        "1 direkter AMD WHQL-Treiber gefunden."
        if len(candidates) == 1
        else (
            f"{len(candidates)} direkte AMD WHQL-Treiber gefunden."
            if candidates
            else "Keine ausstehenden AMD-Direktupdates erkannt."
        )
    )
    return candidates, msg


_AMD_PROFILE_PAGE_MAP: dict[str, tuple[str, list[str], bool]] = {
    "autodetect": (
        "AMD Software: Adrenalin Edition (Auto-Detect & Install — Alle CPUs & GPUs)",
        ["https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-7000-series/amd-radeon-rx-7900-xtx.html"],
        True,
    ),
    "rdna34": (
        "AMD Software: Adrenalin Edition (RDNA 3/4 & Ryzen 8000G / AI)",
        [
            "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-7000-series/amd-radeon-rx-7900-xtx.html",
            "https://www.amd.com/en/support/downloads/drivers.html/processors/ryzen/ryzen-8000-series/amd-ryzen-7-8700g.html",
        ],
        False,
    ),
    "rdna12": (
        "AMD Software: Adrenalin Edition (RDNA 1/2 & Ryzen 7000/9000 iGPU)",
        [
            "https://www.amd.com/en/support/downloads/drivers.html/processors/ryzen/ryzen-7000-series/amd-ryzen-7-7800x3d.html",
            "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-6000-series/amd-radeon-rx-6800-xt.html",
        ],
        False,
    ),
    "vega_polaris": (
        "AMD Software: Adrenalin Edition (Vega / Polaris & Ryzen 2000–5000G)",
        [
            "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-600-500-400/radeon-rx-500-series/radeon-rx-580.html",
            "https://www.amd.com/en/support/downloads/drivers.html/processors/ryzen/ryzen-5000-series/amd-ryzen-7-5700g.html",
        ],
        False,
    ),
    "chipset": (
        "AMD Chipset Software (AM5 / AM4 / Threadripper — Alle AMD-CPUs)",
        ["https://www.amd.com/en/support/downloads/drivers.html/chipsets/am5/x670e.html"],
        False,
    ),
}


def resolve_amd_direct_package(
    profile_key: str,
    *,
    inventory: Optional[SystemInventory] = None,
    motherboard_name: str = "",
    cpu_name: str = "",
    progress_cb: Optional[Callable[[str], None]] = None,
) -> UpdateCandidate:
    """Ermittelt live das passende offizielle AMD Adrenalin- oder Chipsatz-WHQL-Paket für jede CPU/GPU."""
    key = (profile_key or "auto").strip().lower()
    amd_gpus = [
        d for d in (inventory.connected_devices if inventory else [])
        if _is_display_or_vga_gpu(d)
        and any("VEN_1002" in h.upper() for h in (d.hardware_ids + d.compatible_ids + [d.instance_id]))
    ]
    primary_gpu = _pick_primary_amd_gpu(amd_gpus) if amd_gpus else None
    if primary_gpu:
        _, _, resolved_amd_name = resolve_pci_gpu_name(
            primary_gpu.hardware_ids,
            primary_gpu.compatible_ids,
            primary_gpu.instance_id,
        )
        gpu_desc = (
            resolved_amd_name
            if (_is_generic_gpu_description(primary_gpu.description) and resolved_amd_name)
            else primary_gpu.description
        )
    else:
        gpu_desc = ""

    if key == "auto":
        prof = detect_amd_adrenalin_profile(gpu_desc, cpu_name=cpu_name)
        key = str(prof["id"])
        page_urls = [str(u) for u in (prof.get("page_urls") or [])]
        is_web = bool(prof.get("prefer_web_autodetect", False))
        label = str(prof.get("label") or "AMD Software: Adrenalin Edition")
    else:
        if key not in _AMD_PROFILE_PAGE_MAP:
            key = "autodetect"
        label, page_urls, is_web = _AMD_PROFILE_PAGE_MAP[key]
        if key == "chipset" and inventory is not None:
            chip_info = _detect_amd_chipset_url(motherboard_name, inventory, cpu_name=cpu_name)
            if chip_info:
                label, chip_url = chip_info
                page_urls = [chip_url, *page_urls]

    if progress_cb:
        progress_cb(f"Ermittle offizielles AMD-Paket ({label})...")

    installed_amd = _get_installed_amd_software_versions()
    installed_dates = _get_installed_amd_software_dates()

    picked: Optional[tuple[str, str]] = None
    last_body = ""
    for page_url in page_urls:
        try:
            req = urllib.request.Request(page_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=15) as r:
                last_body = r.read().decode("utf-8", errors="replace")
            if key == "chipset":
                exes = re.findall(r"https://drivers\.amd\.com/drivers/[^\"'<>\s]+chipset[^\"'<>\s]*\.exe", last_body, re.I)
                picked = _select_newest_amd_exe(exes, r"(\d+\.\d+\.\d+\.\d+)")
            elif is_web:
                exes = re.findall(
                    r"https://drivers\.amd\.com/drivers/[^\"'<>\s]*adrenalin[^\"'<>\s]*minimalsetup[^\"'<>\s]*\.exe",
                    last_body,
                    re.I,
                )
                picked = _select_newest_amd_exe(exes, r"edition-([\d.]+)")
            else:
                exes = re.findall(
                    r"https://drivers\.amd\.com/drivers/whql-amd-software-adrenalin[^\"'<>\s]+\.exe",
                    last_body,
                    re.I,
                )
                picked = _select_newest_amd_exe(exes, r"edition-([\d.]+)")
            if picked:
                break
        except Exception:
            continue

    if not picked:
        raise RuntimeError(
            "Offizielles AMD-WHQL-Paket konnte derzeit nicht von amd.com ermittelt werden. "
            "Bitte prüfen Sie Ihre Internetverbindung."
        )

    dl_url, new_ver = picked
    if not is_official_vendor_url(dl_url, "AMD"):
        raise ValueError(f"Sicherheitsblock: Ungültige AMD-Download-URL: {dl_url}")

    size_b, head_date = _head_metadata(dl_url, referer="https://www.amd.com/")
    rel_date = _extract_amd_release_date(last_body, dl_url) or head_date

    if key == "chipset":
        return UpdateCandidate(
            update_id=f"amd-chipset-{new_ver}",
            title=f"AMD Chipset Software {new_ver} (WHQL)",
            source="AMD Direkt (WHQL)",
            device_name=label or (cpu_name or "AMD Chipsatz"),
            driver_class="System",
            provider="Advanced Micro Devices, Inc.",
            current_version=installed_amd.get("chipset", "") or "Nicht erkannt",
            current_date=installed_dates.get("chipset", ""),
            new_version=new_ver,
            new_date=rel_date,
            size_bytes=size_b,
            is_whql=True,
            is_optional=False,
            reboot_required=True,
            catalog_download_urls=[dl_url],
            protection_tier=ProtectionTier.BOOT_CRITICAL,
            notes="Offizielles AMD-Chipsatz-Komplettpaket direkt von drivers.amd.com.",
        )

    title_suffix = " (Auto-Detect & Install)" if is_web else ""
    dev_lbl = gpu_desc or (cpu_name if cpu_name else "AMD System")
    return UpdateCandidate(
        update_id=f"amd-adrenalin-{key}-{new_ver}",
        title=f"AMD Software: Adrenalin Edition {new_ver}{title_suffix} (WHQL)",
        source="AMD Direkt (WHQL)",
        device_name=dev_lbl,
        device_instance_id=primary_gpu.instance_id if primary_gpu else "",
        matched_hwid=primary_gpu.hardware_ids[0] if (primary_gpu and primary_gpu.hardware_ids) else "",
        driver_class="Display",
        provider="Advanced Micro Devices, Inc.",
        current_version=installed_amd.get("gpu", "") or (primary_gpu.driver_version if primary_gpu else "Nicht installiert"),
        current_date=(primary_gpu.driver_date if primary_gpu else "") or installed_dates.get("gpu", ""),
        new_version=new_ver,
        new_date=rel_date,
        size_bytes=size_b,
        is_whql=True,
        is_optional=False,
        reboot_required=True,
        catalog_download_urls=[dl_url],
        protection_tier=ProtectionTier.SYSTEM_SENSITIVE,
        notes=(
            "Offizieller AMD Adrenalin Auto-Detect & Install Installer (alle CPUs, iGPUs, Chipsätze & GPUs)."
            if is_web
            else "Offizielles AMD Adrenalin WHQL-Komplettpaket direkt von drivers.amd.com."
        ),
    )


def _fetch_intel_dsa_catalog(force_refresh: bool = False) -> list[dict]:
    """Lädt den offiziellen Intel DSA-Treiberkatalog (dsadata.intel.com) und entpackt software-configurations.json."""
    global _INTEL_DSA_CACHE
    if _INTEL_DSA_CACHE is not None and not force_refresh:
        return _INTEL_DSA_CACHE

    for feed_url in INTEL_DSA_FEED_URLS:
        try:
            req = urllib.request.Request(feed_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read()
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                if "software-configurations.json" not in zf.namelist():
                    continue
                txt = zf.read("software-configurations.json").decode("utf-8-sig", errors="replace")
            data = json.loads(txt)
            if isinstance(data, list):
                _INTEL_DSA_CACHE = data
                return data
        except Exception:
            continue
    return []


def _match_intel_detection_value(pattern: str, device_ids: list[str]) -> bool:
    """Prüft eine Intel-DSA-Hardware-ID (inkl. Wildcards wie SUBSYS_*8086) gegen die Geräte-HWIDs."""
    pat = (pattern or "").strip().upper()
    if not pat or ("VEN_8086" not in pat and "VID_8087" not in pat):
        return False
    # Wildcard * nur innerhalb eines Segments (nicht über & oder \ hinweg)
    escaped = "".join(r"[^&\\]*" if ch == "*" else (r"[^&\\]" if ch == "?" else re.escape(ch)) for ch in pat)
    rx = re.compile(rf"(?:^|\\){escaped}(?:$|&)", re.IGNORECASE)
    return any(rx.search((h or "").strip().upper()) for h in device_ids if h)


def _pick_intel_win11_file(entry: dict) -> Optional[dict]:
    """Wählt die passende offizielle Windows-11-64-Bit-Datei (.exe/.zip) aus einem Intel-DSA-Eintrag."""
    files = entry.get("Files") or []
    best_exe: Optional[dict] = None
    best_zip: Optional[dict] = None
    for f in files:
        if not isinstance(f, dict):
            continue
        url = str(f.get("Url") or "").strip()
        if not is_official_vendor_url(url, "INTEL"):
            continue
        oses = [str(o).lower() for o in (f.get("OperatingSystems") or [])]
        if not any("windows-11" in o and "32" not in o and "arm" not in o for o in oses):
            continue
        low_u = url.lower()
        if low_u.endswith(".exe") and best_exe is None:
            best_exe = f
        elif low_u.endswith(".zip") and best_zip is None:
            best_zip = f
    return best_exe or best_zip


def search_intel_direct_updates(
    inventory: SystemInventory,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> tuple[list[UpdateCandidate], str]:
    """Fragt für erkannte Intel-Geräte (Arc/Iris/UHD Grafik, Wi-Fi, Bluetooth, LAN, NPU) direkt Intel DSA ab."""
    intel_devices = [
        d for d in inventory.connected_devices
        if any(
            ("VEN_8086" in h.upper() or "VID_8087" in h.upper())
            for h in (d.hardware_ids + d.compatible_ids + [d.instance_id])
        )
    ]
    if not intel_devices:
        return [], "Keine Intel-Hardware erkannt."

    if progress_cb:
        progress_cb("Frage offiziellen Intel-WHQL-Treiberkatalog (dsadata.intel.com) ab...")

    catalog = _fetch_intel_dsa_catalog()
    if not catalog:
        return [], "Intel-DSA-Katalog derzeit nicht erreichbar."

    best_by_inst: dict[str, tuple[tuple[int, tuple[int, ...], str], UpdateCandidate]] = {}

    for entry in catalog:
        if not isinstance(entry, dict) or entry.get("IsBeta"):
            continue
        name = str(entry.get("Name") or "").strip()
        name_low = name.lower()
        if not name or any(m in name_low for m in _INTEL_BLOAT_MARKERS):
            continue

        file_obj = _pick_intel_win11_file(entry)
        if file_obj is None:
            continue

        dl_url = str(file_obj.get("Url") or "").strip()
        try:
            size_b = int(file_obj.get("Size") or 0)
        except (ValueError, TypeError):
            size_b = 0
        sha1_hex = str(file_obj.get("Hash") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha1_hex):
            sha1_hex = ""

        entry_id = str(entry.get("Id") or "")
        entry_ver_raw = str(entry.get("Version") or "").strip()
        m_ev = re.search(r"(\d+\.\d+(?:\.\d+)*)", entry_ver_raw)
        entry_ver_clean = m_ev.group(1) if m_ev else ""
        rel_date = parse_vendor_date(str(entry.get("DisplayReleaseDate") or "").strip())
        is_pro_pkg = bool(re.search(r"\bpro\b", name_low))

        for comp in (entry.get("Components") or []):
            if not isinstance(comp, dict):
                continue
            if str(comp.get("DetectionType") or "").lower() != "default":
                continue
            cat_l = str(comp.get("Category") or "").strip().lower()
            mapped_cls = _INTEL_ALLOWED_CATEGORIES.get(cat_l)
            if not mapped_cls:
                continue
            det_vals = [str(v) for v in (comp.get("DetectionValues") or []) if v]
            if not det_vals:
                continue

            comp_ver_raw = str(comp.get("Version") or "").strip()
            m_cv = re.search(r"(\d+\.\d+(?:\.\d+)*)", comp_ver_raw)
            new_ver = (m_cv.group(1) if m_cv else "") or entry_ver_clean
            if not new_ver:
                continue

            for dev in intel_devices:
                dev_ids = dev.hardware_ids + dev.compatible_ids + ([dev.instance_id] if dev.instance_id else [])
                matched_pat = next((pat for pat in det_vals if _match_intel_detection_value(pat, dev_ids)), None)
                if not matched_pat:
                    continue

                is_win_inbox_dev = (
                    dev.is_inbox
                    or dev.problem_code == 28
                    or not dev.driver_version
                    or (dev.driver_date == "2006-06-21")
                    or ("microsoft" in (dev.driver_provider or "").lower())
                )
                if not is_win_inbox_dev and dev.driver_version and parse_version_tuple(new_ver) <= parse_version_tuple(dev.driver_version):
                    continue

                wants_pro = bool(re.search(r"\bpro\b", (dev.description or "").lower()))
                tier_pref = 1 if (is_pro_pkg == wants_pro) else 0
                rank_key = (tier_pref, parse_version_tuple(new_ver), rel_date or "")

                existing = best_by_inst.get(dev.instance_id)
                if existing is not None and rank_key <= existing[0]:
                    continue

                cls_final = dev.class_name if (cat_l == "otherdrivers" and dev.class_name) else mapped_cls
                dev_label = dev.description
                if _is_generic_gpu_description(dev.description) and cat_l == "graphics":
                    _, _, res_intel_name = resolve_pci_gpu_name(dev.hardware_ids, dev.compatible_ids, dev.instance_id)
                    dev_label = res_intel_name or f"Intel Grafik ({dev.description})"
                cand = UpdateCandidate(
                    update_id=f"intel-dsa-{entry_id}-{dev.instance_id}",
                    title=name,
                    source="Intel Direkt (WHQL)",
                    device_name=dev_label,
                    device_instance_id=dev.instance_id,
                    matched_hwid=dev.hardware_ids[0] if dev.hardware_ids else matched_pat,
                    driver_class=cls_final,
                    provider="Intel Corporation",
                    current_version=dev.driver_version,
                    current_date=dev.driver_date,
                    new_version=new_ver,
                    new_date=rel_date,
                    size_bytes=size_b,
                    is_whql=True,
                    is_optional=False,
                    reboot_required=(cat_l == "graphics") or bool(entry.get("ForceReboot")),
                    catalog_download_urls=[dl_url],
                    expected_sha1=sha1_hex,
                    protection_tier=ProtectionTier.SYSTEM_SENSITIVE,
                    notes=f"Offizielles Intel WHQL-Paket direkt von downloadmirror.intel.com (DSA ID {entry_id}).",
                )
                best_by_inst[dev.instance_id] = (rank_key, cand)

    candidates = [pair[1] for pair in best_by_inst.values()]
    msg = (
        "1 direkter Intel WHQL-Treiber gefunden."
        if len(candidates) == 1
        else (
            f"{len(candidates)} direkte Intel WHQL-Treiber gefunden."
            if candidates
            else "Alle erkannten Intel-Treiber sind aktuell."
        )
    )
    return candidates, msg


class _SafeVendorRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, vendor: str) -> None:
        super().__init__()
        self._vendor = vendor

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not is_official_vendor_url(resolved, self._vendor):
            raise urllib.error.URLError(f"Sicherheitsblock: Weiterleitung auf nicht vertrauenswürdige URL: {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def download_vendor_driver_package(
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
    """Lädt ein offizielles NVIDIA-, AMD- oder Intel-WHQL-Paket mit Live-MB/s-Messung in den Staging-Ordner."""
    if not candidate.catalog_download_urls:
        raise RuntimeError(f"Keine Download-URL für {candidate.title} hinterlegt.")

    target_url = candidate.catalog_download_urls[0]
    src_up = candidate.source.upper()
    vendor = (
        "NVIDIA" if "NVIDIA" in src_up
        else ("AMD" if "AMD" in src_up else ("INTEL" if "INTEL" in src_up else ""))
    )
    if not is_official_vendor_url(target_url, vendor):
        raise ValueError(f"Sicherheitsblock: Download-URL gehört nicht zu {vendor or 'NVIDIA/AMD/Intel'}: {target_url}")

    raw_uid = re.sub(r"[^a-zA-Z0-9_-]", "_", candidate.update_id or "vendor")
    if len(raw_uid) > 48:
        uid_hash = hashlib.sha256(raw_uid.encode("utf-8")).hexdigest()[:8]
        safe_uid = f"{raw_uid[:48]}_{uid_hash}"
    else:
        safe_uid = raw_uid
    stage_dir = get_staging_dir() / f"vendor_{safe_uid}"
    stage_dir.mkdir(parents=True, exist_ok=True)
    raw_fname = Path(urllib.parse.urlparse(target_url).path).name
    fname = re.sub(r"[^a-zA-Z0-9._-]", "_", raw_fname) if raw_fname else f"{safe_uid}.exe"
    if fname in ("", ".", ".."):
        fname = f"{safe_uid}.exe"
    dest = stage_dir / fname
    part_path = stage_dir / f"{fname}.part"

    headers = {"User-Agent": USER_AGENT}
    if vendor == "AMD":
        headers["Referer"] = "https://www.amd.com/"

    req = urllib.request.Request(target_url, headers=headers)
    if urllib.request.urlopen is _ORIG_URLOPEN:
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=create_windows_ssl_context()),
            _SafeVendorRedirectHandler(vendor),
        )
        ctx_mgr = opener.open(req, timeout=300)
    else:
        ctx_mgr = urllib.request.urlopen(req, timeout=300)
    try:
        with ctx_mgr as resp, open(part_path, "wb") as out_f:
            if hasattr(resp, "geturl") and resp.geturl() and not is_official_vendor_url(resp.geturl(), vendor):
                raise ValueError(f"Sicherheitsblock nach Weiterleitung: {resp.geturl()}")
            cl_raw = resp.headers.get("Content-Length")
            try:
                expected_len = int(cl_raw) if cl_raw else 0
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
                if not force and (now_t - last_emit_t) < 0.15:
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
                    f"Lade Datei {file_index} von {total_files} ({candidate.source}): {fname} "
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
                chunk = resp.read(131072)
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

        exp_hash = (candidate.expected_sha1 or "").strip().lower()
        if exp_hash:
            algo_name = "SHA-256" if len(exp_hash) == 64 else "SHA-1"
            h = hashlib.sha256() if len(exp_hash) == 64 else hashlib.sha1()
            with open(part_path, "rb") as chk_f:
                while True:
                    blk = chk_f.read(262144)
                    if not blk:
                        break
                    h.update(blk)
            actual_hash = h.hexdigest().lower()
            if not hmac.compare_digest(actual_hash, exp_hash):
                raise RuntimeError(
                    f"Integritätsblock: {algo_name} von '{dest.name}' ({actual_hash[:12]}...) "
                    f"stimmt nicht mit offiziellem Hersteller-Manifest ({exp_hash[:12]}...) überein!"
                )

        os.replace(part_path, dest)
    except Exception:
        part_path.unlink(missing_ok=True)
        raise

    return dest


def verify_vendor_installer_exe(exe_path: str | Path, expected_vendor: str) -> tuple[bool, str]:
    """Prüft eine heruntergeladene NVIDIA-/AMD-/Intel-.exe kryptografisch per WinVerifyTrust + X.509-Signaturgeber + PE."""
    p = Path(exe_path)
    if not p.is_file():
        return False, f"Heruntergeladene Datei fehlt: {p}"

    pe_res = analyze_pe_binary(p)
    if not pe_res.is_valid_pe:
        return False, f"Ungültige oder beschädigte EXE-Datei: {'; '.join(pe_res.issues)}"

    sig = verify_file_whql_signature(p)
    if not sig.is_valid_signature:
        return False, f"BLOCKIERT: Digitale Signatur ungültig ({sig.winverify_status_hex} — {sig.status_message})!"

    cn_low = (sig.signer_cn or "").strip().lower()
    nvidia_cns = {"nvidia corporation", "nvidia corp.", "nvidia corp", "nvidia"}
    amd_cns = {
        "advanced micro devices, inc.",
        "advanced micro devices inc.",
        "advanced micro devices, inc",
        "advanced micro devices inc",
        "advanced micro devices",
        "amd",
    }
    intel_cns = {
        "intel corporation",
        "intel(r) corporation",
        "intel(r) pccg",
        "intel(r) wireless",
        "intel corp.",
        "intel corp",
        "intel",
    }
    ev = expected_vendor.upper()
    if "NVIDIA" in ev:
        ok_pub = cn_low in nvidia_cns
        expected_label = "NVIDIA Corporation"
    elif "AMD" in ev:
        ok_pub = cn_low in amd_cns
        expected_label = "Advanced Micro Devices, Inc."
    elif "INTEL" in ev:
        ok_pub = cn_low in intel_cns
        expected_label = "Intel Corporation"
    else:
        ok_pub = (
            cn_low in nvidia_cns
            or cn_low in amd_cns
            or cn_low in intel_cns
            or sig.is_whql_certified
        )
        expected_label = "NVIDIA / AMD / Intel / Microsoft"

    if not ok_pub:
        return (
            False,
            f"BLOCKIERT: Signaturgeber '{sig.signer_cn or sig.signer_subject}' stimmt nicht mit {expected_label} überein!",
        )

    return (
        True,
        f"Authenticode-Signatur bestätigt: {sig.signer_cn} (Fingerabdruck: {sig.thumbprint[:16]}...)",
    )
