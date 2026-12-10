"""Zentrale Konfiguration, Sicherheitskonstanten und WHQL-Richtlinien."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Optional

APP_NAME = "Treibwerk"
APP_VERSION = "1.5.3"

GITHUB_REPO = "Sora-Apps/Treibwerk"
GITHUB_RELEASES_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_RELEASES_PAGE_URL = f"https://github.com/{GITHUB_REPO}/releases"
SETUP_ASSET_NAME = "Treibwerk-Setup.exe"
SETUP_SHA256_ASSET_NAME = "Treibwerk-Setup.exe.sha256"

# Portables Datenverzeichnis direkt neben Treibwerk.exe (kein AppData-Ordner auf C:\!)
def get_data_root() -> Path:
    if getattr(sys, "frozen", False):
        base = Path(sys.executable).resolve().parent
    else:
        # Quellcode/treibwerk/config.py -> übergeordneter Hauptordner (Treibwerk\)
        base = Path(__file__).resolve().parents[2]
        if base.name.lower() == "quellcode":
            base = base.parent
    root = base / "Daten"
    root.mkdir(parents=True, exist_ok=True)
    return root


_CUSTOM_BACKUP_DIR: Optional[Path] = None
_CUSTOM_STAGING_DIR: Optional[Path] = None


def set_custom_backup_dir(path_str: str) -> None:
    global _CUSTOM_BACKUP_DIR
    cleaned = (path_str or "").strip()
    _CUSTOM_BACKUP_DIR = Path(cleaned) if cleaned else None


def set_custom_staging_dir(path_str: str) -> None:
    global _CUSTOM_STAGING_DIR
    cleaned = (path_str or "").strip()
    _CUSTOM_STAGING_DIR = Path(cleaned) if cleaned else None


def get_backup_dir() -> Path:
    if _CUSTOM_BACKUP_DIR is not None:
        try:
            _CUSTOM_BACKUP_DIR.mkdir(parents=True, exist_ok=True)
            return _CUSTOM_BACKUP_DIR
        except OSError:
            pass
    p = get_data_root() / "backups"
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_staging_dir() -> Path:
    if _CUSTOM_STAGING_DIR is not None:
        try:
            _CUSTOM_STAGING_DIR.mkdir(parents=True, exist_ok=True)
            return _CUSTOM_STAGING_DIR
        except OSError:
            pass
    p = get_data_root() / "staging"
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_reports_dir() -> Path:
    p = get_data_root() / "reports"
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_audit_db_path() -> Path:
    return get_data_root() / "treibwerk_audit.db"


# ---------------------------------------------------------------------------
# Offizielle Microsoft WHQL / WHCP / Systemkomponenten EKU-OIDs
# ---------------------------------------------------------------------------
OID_WHQL_CRYPTO = "1.3.6.1.4.1.311.10.3.5"                # Windows Hardware Driver Verification (WHQL)
OID_WHQL_ATTESTED = "1.3.6.1.4.1.311.10.3.5.1"            # Windows Hardware Driver Attested Verification
OID_WHQL_EXTENDED = "1.3.6.1.4.1.311.10.3.39"             # Windows Hardware Driver Extended Verification (WHCP)
OID_WINDOWS_SYSTEM_COMPONENT = "1.3.6.1.4.1.311.10.3.6"   # Windows System Component Verification (Inbox)
OID_NT5_CRYPTO = "1.3.6.1.4.1.311.10.3.9"                 # OEM WHQL Crypto
OID_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"                    # Standard Authenticode Code Signing

WHQL_EKU_OIDS = {
    OID_WHQL_CRYPTO,
    OID_WHQL_ATTESTED,
    OID_WHQL_EXTENDED,
    OID_WINDOWS_SYSTEM_COMPONENT,
    OID_NT5_CRYPTO,
}

# Akzeptierte vertrauenswürdige Microsoft WHQL / Inbox Signaturgeber (Subject CN)
TRUSTED_WHQL_SUBJECT_CNS = {
    "Microsoft Windows Hardware Compatibility Publisher",
    "Microsoft Windows",
    "Microsoft Windows Publisher",
    "Microsoft Windows Component Publisher",
    "Microsoft Windows Hardware Compatibility",
}

TRUSTED_MICROSOFT_ISSUER_MARKERS = (
    "Microsoft Windows Third Party Component CA",
    "Microsoft Windows Hardware Compatibility PCA",
    "Microsoft Windows Production PCA",
    "Microsoft Root Certificate Authority",
    "Microsoft Windows Verification PCA",
)

# ---------------------------------------------------------------------------
# Kritische Geräteklassen-GUIDs (Boot- & Systemschutz)
# ---------------------------------------------------------------------------
# Diese Klassen sind boot-, speicher-, anzeige- oder kernkritisch.
# Aktive Pakete dieser Klassen sind bei Bereinigung IMMER absolut gesperrt,
# und Updates lösen erweiterte Sicherheitsprüfungen (Backup + Wiederherstellungspunkt + Watchdog) aus.
BOOT_CRITICAL_CLASS_GUIDS: dict[str, str] = {
    "{4d36e967-e325-11ce-bfc1-08002be10318}": "Laufwerke (DiskDrive)",
    "{4d36e96a-e325-11ce-bfc1-08002be10318}": "IDE/ATA/ATAPI-Controller (HDC)",
    "{4d36e97b-e325-11ce-bfc1-08002be10318}": "Speichercontroller / NVMe / RAID (SCSIAdapter)",
    "{71a27cdd-812a-11d0-bec7-08002be2092f}": "Speichervolumes (Volume)",
    "{4d36e97d-e325-11ce-bfc1-08002be10318}": "Systemgeräte / Chipsatz / ACPI (System)",
    "{4d36e966-e325-11ce-bfc1-08002be10318}": "Computer / HAL (Computer)",
    "{50127dc3-0f36-415e-a6cc-4cb3be910b65}": "Prozessoren (Processor)",
    "{f2e7dd72-6468-4e36-b6f1-6488f42c1b52}": "System-Firmware / UEFI (Firmware)",
    "{d94ee5d8-d189-4994-83d2-f68d7d41b0e6}": "Sicherheitsgeräte / TPM (SecurityDevice)",
}

SYSTEM_SENSITIVE_CLASS_GUIDS: dict[str, str] = {
    "{4d36e968-e325-11ce-bfc1-08002be10318}": "Grafikkarten (Display)",
    "{4d36e972-e325-11ce-bfc1-08002be10318}": "Netzwerkadapter (Net)",
    "{36fc9e60-c465-11cf-8056-444553540000}": "USB-Controller (USB)",
    "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}": "Eingabegeräte (HIDClass)",
    "{4d36e96b-e325-11ce-bfc1-08002be10318}": "Tastaturen (Keyboard)",
    "{4d36e96f-e325-11ce-bfc1-08002be10318}": "Mäuse und Zeigegeräte (Mouse)",
    "{4d36e96c-e325-11ce-bfc1-08002be10318}": "Audio-, Video- und Gamecontroller (MEDIA)",
    "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}": "Bluetooth",
}

ALL_PROTECTED_CLASS_GUIDS: dict[str, str] = {
    **BOOT_CRITICAL_CLASS_GUIDS,
    **SYSTEM_SENSITIVE_CLASS_GUIDS,
}

# Von der Treiberbereinigung ausgeschlossene Geräteklassen (Monitore, Drucker, Tastatur, Maus)
CLEANUP_EXCLUDED_CLASS_GUIDS: dict[str, str] = {
    "{4d36e96e-e325-11ce-bfc1-08002be10318}": "Monitor",
    "{4d36e979-e325-11ce-bfc1-08002be10318}": "Drucker",
    "{1ed2bbf9-11f0-4084-b21f-ad83a8e6dcdc}": "Drucker",
    "{49ce6ac8-6f86-11d2-b1e5-0080c72e74a2}": "Drucker",
    "{48721b56-6795-11d2-b1a8-0080c72e74a2}": "Drucker",
    "{c30ecea0-11ef-4ef9-b02e-6af81e6e65c0}": "Drucker",
    "{4658ee7e-f050-11d1-b6bd-00c04fa372a7}": "Drucker",
    "{4d36e96b-e325-11ce-bfc1-08002be10318}": "Tastatur",
    "{4d36e96f-e325-11ce-bfc1-08002be10318}": "Maus",
}

CLEANUP_EXCLUDED_CLASS_NAMES: dict[str, str] = {
    "monitor": "Monitor",
    "printer": "Drucker",
    "printqueue": "Drucker",
    "printerupgrade": "Drucker",
    "wsdprintdevice": "Drucker",
    "pnpprinters": "Drucker",
    "dot4": "Drucker",
    "dot4print": "Drucker",
    "keyboard": "Tastatur",
    "mouse": "Maus",
}

# Aktive Boot-, System-, Sicherheits-, USB-, HID- & Netzwerkklassen (im aktiven Betrieb geschützt)
CLEANUP_PROTECTED_ACTIVE_CLASS_GUIDS: dict[str, str] = {
    **BOOT_CRITICAL_CLASS_GUIDS,
    "{4d36e972-e325-11ce-bfc1-08002be10318}": "Netzwerk / WLAN",
    "{b1d1a169-c54f-4379-81db-bee7d88d7454}": "Antivirus / Sicherheit",
    "{b86dff51-a31e-4bac-b3cf-e8cfe75c9fc2}": "Aktivitätsüberwachung / Sicherheit",
    "{d02bc3da-0c8e-4945-9bd5-f1883c266c80}": "Sicherheitsfilter",
    "{36fc9e60-c465-11cf-8056-444553540000}": "USB-Controller",
    "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}": "Eingabegerät (HID)",
}

CLEANUP_PROTECTED_ACTIVE_CLASS_NAMES: dict[str, str] = {
    "system": "Chipsatz & System",
    "scsiadapter": "Speichercontroller (NVMe/SATA)",
    "hdc": "IDE/SATA-Controller",
    "diskdrive": "Laufwerk",
    "volume": "Speichervolume",
    "computer": "Computer / HAL",
    "processor": "Prozessor",
    "firmware": "Firmware / UEFI",
    "securitydevice": "Sicherheitsgerät (TPM/PSP)",
    "securitydevices": "Sicherheitsgerät (TPM/PSP)",
    "antivirus": "Antivirus / Sicherheit",
    "activitymonitor": "Aktivitätsüberwachung / Sicherheit",
    "securityenhancer": "Sicherheitsfilter",
    "usb": "USB-Controller",
    "hidclass": "Eingabegerät (HID)",
    "net": "Netzwerk / WLAN",
}

# Deutsche Kategorienamen für die Oberfläche
CLASS_DISPLAY_NAMES_DE: dict[str, str] = {
    "Display": "Grafikkarte",
    "Net": "Netzwerk",
    "MEDIA": "Audio & Video",
    "AudioEndpoint": "Audio-Endpunkt",
    "AudioProcessingObject": "Audio-Verarbeitung",
    "System": "Chipsatz & System",
    "USB": "USB-Controller",
    "USBDevice": "USB-Gerät",
    "HIDClass": "Eingabegerät (HID)",
    "Keyboard": "Tastatur",
    "Mouse": "Maus",
    "DiskDrive": "Laufwerk",
    "SCSIAdapter": "Speichercontroller (NVMe/SATA)",
    "HDC": "IDE/SATA-Controller",
    "Bluetooth": "Bluetooth",
    "Monitor": "Monitor",
    "Processor": "Prozessor",
    "Firmware": "Firmware / UEFI",
    "SecurityDevice": "Sicherheitsgerät (TPM/PSP)",
    "SecurityDevices": "Sicherheitsgerät (TPM/PSP)",
    "AntiVirus": "Antivirus / Sicherheit",
    "ActivityMonitor": "Sicherheitsüberwachung",
    "SecurityEnhancer": "Sicherheitsfilter",
    "Unknown": "Unbekanntes Gerät",
    "MidiEndpoint": "MIDI-Gerät",
    "VolumeSnapshot": "Volumeschattenkopie",
    "WSDPrintDevice": "WSD-Drucker",
    "Camera": "Kamera",
    "Image": "Bildverarbeitungsgerät",
    "Printer": "Drucker",
    "PrintQueue": "Druckwarteschlange",
    "SoftwareComponent": "Treiber-Komponente",
    "SoftwareDevice": "Softwaregerät",
    "Extension": "Treiber-Erweiterung",
    "Volume": "Speichervolume",
    "Computer": "Computer",
    "Biometric": "Biometrie",
    "Ports": "Anschlüsse (COM & LPT)",
    "Sensor": "Sensor",
    "OtherHardware": "Sonstige Hardware",
    "Other Hardware": "Sonstige Hardware",
    "Hardware": "Hardware",
    "Battery": "Akku & Energie",
    "ComputeAccelerator": "KI-/Rechenbeschleuniger",
    "NeuralProcessor": "KI-Prozessor (NPU)",
    "SmartCardReader": "Smartcard-Lesegerät",
    "SmartCard": "Smartcard",
    "SmartCardFilter": "Smartcard-Filter",
    "WPD": "Tragbares Gerät",
    "PortableDevices": "Tragbare Geräte",
    "CDROM": "Optisches Laufwerk",
    "Modem": "Modem",
    "Multifunction": "Multifunktionsgerät",
    "MultiPortSerial": "Serielle Schnittstelle",
    "SDHost": "SD-Kartenleser",
    "Proximity": "Nahfeldkommunikation (NFC)",
    "XboxComposite": "Xbox-Controller",
    "NetTrans": "Netzwerkprotokoll",
    "NetService": "Netzwerkdienst",
    "NetClient": "Netzwerk-Client",
    "Dot4": "Druckeranschluss (IEEE 1284.4)",
    "Dot4Print": "Drucker (IEEE 1284.4)",
    "PnpPrinters": "Plug & Play-Drucker",
    "Infrared": "Infrarot-Gerät",
    "TapeDrive": "Bandlaufwerk",
    "MediumChanger": "Wechsler-Laufwerk",
    "Storage": "Speichergerät",
    "Audio": "Audio",
    "Sound": "Audio",
    "Video": "Video",
    "Graphics": "Grafikkarte",
    "Network": "Netzwerk",
    "Printers": "Drucker",
    "SystemDevices": "Systemgerät",
    "Drivers": "Gerätetreiber",
    "Other": "Sonstige Hardware",
}

_CLASS_DISPLAY_NAMES_DE_NORM: dict[str, str] = {
    k.strip().lower().replace(" ", "").replace("_", ""): v
    for k, v in CLASS_DISPLAY_NAMES_DE.items()
}


def get_class_display_name_de(class_name: str, default: str = "Gerätetreiber") -> str:
    """Gibt den deutschen Anzeigenamen für eine Windows-/WUA-Geräteklasse zurück (case-insensitiv)."""
    raw = (class_name or "").strip()
    if not raw:
        return default
    if raw in CLASS_DISPLAY_NAMES_DE:
        return CLASS_DISPLAY_NAMES_DE[raw]
    norm = raw.lower().replace(" ", "").replace("_", "")
    return _CLASS_DISPLAY_NAMES_DE_NORM.get(norm, raw)

# ConfigManager Fehlercodes (CM_PROB_*) mit klaren deutschen Diagnosen
CM_PROBLEM_CODES_DE: dict[int, tuple[str, str]] = {
    0: ("OK", "Gerät funktioniert einwandfrei."),
    1: ("Code 1 — Nicht korrekt konfiguriert", "Treiber ist unvollständig konfiguriert. Saubere WHQL-Neuinstallation empfohlen."),
    3: ("Code 3 — Treiber möglicherweise beschädigt", "System hat zu wenig Speicher oder Treiberdatei ist defekt."),
    10: ("Code 10 — Gerät kann nicht gestartet werden", "Treiberinitialisierung fehlgeschlagen. Rollback auf letzte funktionierende Version empfohlen."),
    12: ("Code 12 — Nicht genügend Ressourcen", "Ressourcenkonflikt (IRQ/Speicher) mit einem anderen Gerät."),
    14: ("Code 14 — Neustart erforderlich", "Treiberinstallation erfordert einen Windows-Neustart."),
    18: ("Code 18 — Treiber neu installieren", "Die Treiber für dieses Gerät müssen neu installiert werden."),
    19: ("Code 19 — Registry-Konfigurationsfehler", "Unvollständige oder beschädigte Konfigurationsdaten in der Windows-Registrierung."),
    21: ("Code 21 — Gerät wird entfernt", "Windows entfernt das Gerät; Neustart abschließen."),
    22: ("Code 22 — Gerät ist deaktiviert", "Das Gerät wurde manuell im Geräte-Manager deaktiviert."),
    24: ("Code 24 — Gerät nicht vorhanden oder fehlerhaft", "Hardware antwortet nicht oder Treiber nicht vollständig geladen."),
    28: ("Code 28 — Treiber nicht installiert", "Kein kompatibler WHQL-Treiber für dieses Gerät installiert."),
    29: ("Code 29 — Durch Firmware deaktiviert", "Die System-Firmware (UEFI/BIOS) hat diesem Gerät keine Ressourcen zugewiesen."),
    31: ("Code 31 — Treiber konnte nicht geladen werden", "Windows kann die für dieses Gerät erforderlichen Treiber nicht laden."),
    32: ("Code 32 — Treiberdienst deaktiviert", "Ein Startdienst für diesen Treiber ist in der Registrierung deaktiviert."),
    37: ("Code 37 — Treiberinitialisierung fehlgeschlagen", "DriverEntry des Treibers hat einen Fehler zurückgegeben."),
    38: ("Code 38 — Vorherige Instanz noch im Speicher", "Neustart erforderlich, um die alte Treiberinstanz zu entladen."),
    39: ("Code 39 — Treiber beschädigt oder fehlt", "Treiberdatei (.sys) fehlt oder ist beschädigt — ggf. HVCI/Kernisolierung-Konflikt!"),
    41: ("Code 41 — Treiber geladen, Gerät nicht gefunden", "Treiber wurde geladen, aber die Hardware wurde nicht erkannt."),
    43: ("Code 43 — Gerät meldete einen Fehler", "Windows hat das Gerät wegen eines Hardware- oder Treiberfehlers angehalten."),
    45: ("Code 45 — Gerät aktuell nicht angeschlossen", "Getrenntes/abgestecktes Gerät (Phantomgerät)."),
    47: ("Code 47 — Bereit zum sicheren Entfernen", "Das Gerät wurde für das sichere Entfernen vorbereitet."),
    48: ("Code 48 — Treiber von Windows blockiert", "Software/Treiber wurde wegen bekannter Stabilitäts- oder Sicherheitsprobleme blockiert!"),
    52: ("Code 52 — Digitale Signatur nicht überprüfbar!", "WHQL-/Signaturprüfung fehlgeschlagen! Nicht signierter oder manipulierter Treiber."),
    54: ("Code 54 — Energieverwaltungsfehler", "Das Gerät ist nach einem Energiesparzustand ausgefallen."),
    56: ("Code 56 — Klassenkonfiguration läuft", "Windows richtet die Geräteklasse noch ein."),
}

# Bestätigungswort für die sichere Treiberbereinigung
CLEANUP_CONFIRMATION_WORD = "BEREINIGEN"

# Rollback-Watchdog Zeitfenster in Sekunden
DEFAULT_WATCHDOG_SECONDS = 25

# Alter in Tagen, ab dem ein Treiber als "älter" markiert wird (Hinweis, kein Zwang)
DRIVER_AGE_NOTICE_DAYS = 730  # 2 Jahre

# ---------------------------------------------------------------------------
# OEM-Begleitsoftware- / Bloatware-Erkennung (Monitor-/SWC-Companion-Apps)
# ---------------------------------------------------------------------------
OEM_COMPANION_BLOATWARE_MARKERS: tuple[str, ...] = (
    "displaywidget",
    "display widget",
    "asusmonitorcontrol",
    "displaywidgetcenter",
    "armoury crate",
    "armourycrate",
    "aura creator",
    "myasus",
    "msi center",
    "dragon center",
    "mystic light",
    "gigabyte control center",
    "aorus engine",
    "lenovo vantage",
    "lenovo now",
    "omen gaming hub",
    "hp jumpstart",
    "hp system event",
    "dell supportassist",
    "alienware command center",
    "acer care center",
    "predator sense",
    "nitrosense",
    "razer synapse",
    "razer game manager",
    "razer installer",
    "corsair icue",
    "logitech g hub",
    "steelseries gg",
    "steelseries engine",
    "nahimic companion",
    "monitor support application",
    "lg monitor app",
    "lgmonitorapp",
    "onscreen control",
    "msi_driver_utility",
    "msi driver utility",
    "driver_utility_installer",
    "msiutilityinstaller",
    "asus_driver_utility",
    "gigabyte_driver_utility",
)

_CORE_HARDWARE_VENDORS: tuple[str, ...] = (
    "realtek",
    "intel",
    "nvidia",
    "amd",
    "advanced micro devices",
    "qualcomm",
    "mediatek",
    "broadcom",
    "synaptics",
    "elan",
    "killer",
    "dolby",
    "dts",
    "creative",
    "microsoft",
    "conexant",
    "cirrus",
)

_COMPANION_OEMS: tuple[str, ...] = (
    "asustek",
    "asus",
    "gigabyte",
    "giga-byte",
    "micro-star",
    "msi",
    "asrock",
    "razer",
    "benq",
    "viewsonic",
    "aoc",
    "lg electronics",
    "lg monitor",
    "acer",
    "alienware",
    "corsair",
    "steelseries",
    "hp inc",
    "hewlett-packard",
    "dell inc",
    "lenovo",
)


def _has_boundary_token(blob: str, token: str) -> bool:
    import re
    return bool(re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", blob))


def is_oem_companion_bloatware_candidate(
    title: str,
    driver_class: str = "",
    provider: str = "",
    manufacturer: str = "",
    model: str = "",
    hwid: str = "",
) -> bool:
    """Erkennt OEM-Begleitsoftware/-Installer (z. B. DisplayWidget Center), damit echte Hardwaretreiber unberührt bleiben."""
    name_blob = f"{title} {model} {hwid}".lower()
    if any(marker in name_blob for marker in OEM_COMPANION_BLOATWARE_MARKERS):
        return True

    cls_low = (driver_class or "").strip().lower()
    hwid_up = (hwid or "").strip().upper()
    has_swc_hwid = any(tok.startswith("SWC\\") for tok in hwid_up.split())

    if cls_low in ("softwarecomponent", "extension") or has_swc_hwid:
        vendor_blob = f"{provider} {manufacturer} {title}".lower()
        has_core_vendor = any(_has_boundary_token(vendor_blob, v) for v in _CORE_HARDWARE_VENDORS)
        has_companion_oem = any(_has_boundary_token(vendor_blob, o) for o in _COMPANION_OEMS)
        if not has_core_vendor and has_companion_oem:
            return True

    return False
