"""Strukturierte Datenmodelle für Treibwerk."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import math
from typing import Optional


class CheckStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    INFO = "INFO"


class WhqlTrustLevel(str, Enum):
    WHQL_VERIFIED = "WHQL_VERIFIED"          # Microsoft WHQL / WHCP Signatur + EKU kryptografisch bestätigt
    MICROSOFT_INBOX = "MICROSOFT_INBOX"      # Offizieller Microsoft Windows Inbox-Treiber
    SIGNED_NON_WHQL = "SIGNED_NON_WHQL"      # Gültige Authenticode-Signatur, aber KEIN Microsoft WHQL!
    UNSIGNED = "UNSIGNED"                    # Keine Signatur
    INVALID_TAMPERED = "INVALID_TAMPERED"    # Ungültige, abgelaufene oder manipulierte Signatur/Hash!
    UNKNOWN = "UNKNOWN"


class ProtectionTier(str, Enum):
    BOOT_CRITICAL = "BOOT_CRITICAL"          # Speicher, NVMe, Chipsatz, ACPI, Firmware, TPM
    SYSTEM_SENSITIVE = "SYSTEM_SENSITIVE"    # GPU, Netzwerk, USB, HID, Tastatur, Maus, Audio
    STANDARD = "STANDARD"                    # Drucker, Kamera, Sensoren, sonstige Peripherie


class CleanupSafetyState(str, Enum):
    LOCKED_ACTIVE = "LOCKED_ACTIVE"                  # Legacy-Wert (Kompatibilität)
    LOCKED_DISCONNECTED = "LOCKED_DISCONNECTED"      # Legacy-Wert (Kompatibilität)
    LOCKED_BOOT_SERVICE = "LOCKED_BOOT_SERVICE"      # Legacy-Wert (Kompatibilität)
    LOCKED_INBOX = "LOCKED_INBOX"                    # Windows-Systemtreiber (nicht löschbar)
    LOCKED_CRITICAL_ONLY = "LOCKED_CRITICAL_ONLY"    # Legacy-Wert (Kompatibilität)
    EXCLUDED_PERIPHERAL = "EXCLUDED_PERIPHERAL"      # Ausgeschlossen: Monitor, Drucker, Tastatur, Maus
    CLEANABLE_ACTIVE = "CLEANABLE_ACTIVE"            # Aktiv genutztes OEM-Paket, bereinigbar
    CLEANABLE_DISCONNECTED = "CLEANABLE_DISCONNECTED"  # Getrenntes/Phantom-Gerät, bereinigbar
    SAFE_SUPERSEDED = "SAFE_SUPERSEDED"              # Durch neuere aktive gesunde Version ersetzt
    SAFE_ORPHANED = "SAFE_ORPHANED"                  # Vollständig verwaist, kein Gerät nutzt es


@dataclass
class CheckResult:
    """Einzelner Prüfpunkt im 10-Punkte-Treiberprüfer."""
    id: str
    title: str
    status: CheckStatus
    summary: str
    details: str = ""
    blocking: bool = False  # Wenn True und status == FAIL, wird Installation strikt blockiert


@dataclass
class WhqlSignatureInfo:
    """Ergebnis der kryptografischen WinVerifyTrust + Crypt32 + Catalog-Prüfung."""
    file_path: str
    is_valid_signature: bool = False
    is_whql_certified: bool = False
    trust_level: WhqlTrustLevel = WhqlTrustLevel.UNKNOWN
    winverify_status_hex: str = ""
    status_message: str = ""
    signer_subject: str = ""
    signer_cn: str = ""
    issuer_subject: str = ""
    issuer_cn: str = ""
    thumbprint: str = ""
    not_before: str = ""
    not_after: str = ""
    timestamp_present: bool = False
    eku_oids: list[str] = field(default_factory=list)
    catalog_path: str = ""
    verified_member_files: int = 0
    failed_member_files: list[str] = field(default_factory=list)


@dataclass
class PeHvciResult:
    """Ergebnis der PE/COFF- und HVCI-Kernisolierungsprüfung einer Treiberdatei."""
    file_path: str
    file_name: str
    is_valid_pe: bool = False
    architecture: str = ""
    is_64bit: bool = False
    subsystem: str = ""
    is_kernel_driver: bool = False
    checksum_valid: bool = False
    nx_compat: bool = False
    dynamic_base: bool = False
    high_entropy_va: bool = False
    force_integrity: bool = False
    section_alignment: int = 0
    wx_sections: list[str] = field(default_factory=list)
    hvci_compatible: bool = False
    issues: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class DriverPackage:
    """Ein OEM-Treiberpaket im Windows DriverStore."""
    published_name: str              # z.B. oem14.inf
    original_name: str               # z.B. nvrfi.inf
    provider_name: str
    class_name: str
    class_guid: str
    driver_version: str              # z.B. 32.0.16.2140
    driver_date: str                 # z.B. 2026-11-21
    raw_version_string: str = ""     # z.B. 11/21/2026 32.0.16.2140
    signer_name: str = ""
    whcp_version: str = ""
    catalog_file: str = ""
    catalog_attributes: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    store_inf_path: str = ""         # C:\Windows\System32\DriverStore\FileRepository\...\foo.inf
    store_folder: str = ""
    size_bytes: int = 0
    whql_verified_hint: bool = False
    protection_tier: ProtectionTier = ProtectionTier.STANDARD

    @property
    def size_mb(self) -> float:
        return self.size_bytes / (1024 * 1024)


@dataclass
class MatchingDriverEntry:
    driver_name: str
    original_name: str
    provider_name: str
    class_name: str
    class_guid: str
    driver_version: str
    driver_date: str
    signer_name: str
    matching_device_id: str
    rank: str
    status: str  # z.B. BestRanked/Installed, Outranked


@dataclass
class DeviceInfo:
    """Ein Windows PnP-Gerät mit aktivem Treiber, HWIDs und Sicherheitsstatus."""
    instance_id: str
    description: str
    class_name: str
    class_guid: str
    manufacturer: str
    status: str                      # Started, Stopped, Problem, Disconnected
    is_connected: bool = True
    problem_code: int = 0
    problem_status: str = ""
    driver_name: str = ""            # z.B. oem14.inf oder input.inf
    original_inf_name: str = ""
    driver_version: str = ""
    driver_date: str = ""
    driver_provider: str = ""
    signer_name: str = ""
    is_signed: bool = True
    is_inbox: bool = False
    is_whql_hint: bool = False
    hardware_ids: list[str] = field(default_factory=list)
    compatible_ids: list[str] = field(default_factory=list)
    matching_drivers: list[MatchingDriverEntry] = field(default_factory=list)
    protection_tier: ProtectionTier = ProtectionTier.STANDARD
    store_inf_path: str = ""
    age_days: Optional[int] = None
    resolved_hardware_hint: str = ""


@dataclass
class ParsedInfInfo:
    """Vollständig analysierte Windows .INF-Datei."""
    inf_path: str
    file_name: str
    inf_class: str = ""
    class_guid: str = ""
    provider: str = ""
    driver_date: str = ""
    driver_version: str = ""
    catalog_files: list[str] = field(default_factory=list)
    target_architectures: list[str] = field(default_factory=list)
    hardware_ids: list[str] = field(default_factory=list)
    referenced_files: list[str] = field(default_factory=list)
    models: list[tuple[str, str]] = field(default_factory=list)  # (device_desc, hwid)
    syntax_errors: list[str] = field(default_factory=list)
    encoding: str = "utf-8"
    has_add_software: bool = False
    icm_profiles: list[str] = field(default_factory=list)


@dataclass
class PreFlightReport:
    """Kompletter 10-Punkte-Prüfbericht des Treiberprüfers (OHNE OS-Eingriff)."""
    source_path: str
    extracted_dir: str
    inf_path: str
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    parsed_inf: Optional[ParsedInfInfo] = None
    whql_info: Optional[WhqlSignatureInfo] = None
    pe_results: list[PeHvciResult] = field(default_factory=list)
    matched_devices: list[DeviceInfo] = field(default_factory=list)
    checks: list[CheckResult] = field(default_factory=list)
    overall_safe_to_install: bool = False
    whql_passed: bool = False
    risk_level: str = "HOCH"   # NIEDRIG, MITTEL, HOCH, BLOCKIERT
    verdict_title: str = ""
    verdict_summary: str = ""
    monitor_icm_only_files: list[str] = field(default_factory=list)
    stripped_bloatware_files: list[str] = field(default_factory=list)
    companion_bloatware_stripped: bool = False

    @property
    def pass_count(self) -> int:
        return sum(1 for c in self.checks if c.status == CheckStatus.PASS)

    @property
    def warn_count(self) -> int:
        return sum(1 for c in self.checks if c.status == CheckStatus.WARN)

    @property
    def fail_count(self) -> int:
        return sum(1 for c in self.checks if c.status == CheckStatus.FAIL)


@dataclass
class UpdateCandidate:
    """Ein offizielles WHQL-Treiberupdate (via Windows Update Agent oder Microsoft Update Catalog)."""
    update_id: str
    title: str
    source: str                      # "Windows Update (WUA)" oder "Microsoft Update Catalog"
    device_name: str = ""
    device_instance_id: str = ""
    matched_hwid: str = ""
    driver_class: str = ""
    provider: str = ""
    current_version: str = ""
    current_date: str = ""
    new_version: str = ""
    new_date: str = ""
    size_bytes: int = 0
    is_whql: bool = True
    is_optional: bool = False
    is_downloaded: bool = False
    reboot_required: bool = False
    catalog_download_urls: list[str] = field(default_factory=list)
    expected_sha1: str = ""
    protection_tier: ProtectionTier = ProtectionTier.STANDARD
    notes: str = ""


@dataclass
class CleanupAssessment:
    """Bewertung eines DriverStore-Pakets für die direkte Treiberbereinigung."""
    package: DriverPackage
    safety_state: CleanupSafetyState
    eligible_for_cleanup: bool       # True für alle OEM-Pakete außer ausgeschlossene Klassen (Monitor, Drucker, Tastatur, Maus)
    hard_locked: bool                # True nur bei Inbox-Treibern oder ausgeschlossenen Geräteklassen
    reason_title: str
    reason_details: str
    used_by_connected: list[str] = field(default_factory=list)
    used_by_disconnected: list[str] = field(default_factory=list)
    used_by_boot_services: list[str] = field(default_factory=list)
    superseded_by: Optional[str] = None     # z.B. "oem14.inf (v32.0.16.2140 — Aktiv & Gesund)"
    reclaimable_bytes: int = 0


@dataclass
class BackupEntry:
    """Ein gesichertes Treiberpaket oder Komplett-Snapshot im Sicherungs-Tresor."""
    backup_id: str
    created_at: str
    backup_type: str                 # "SINGLE_DRIVER", "FULL_SYSTEM", "PRE_INSTALL_AUTO", "QUARANTINE"
    label: str
    backup_path: str
    published_inf: str = ""
    original_inf: str = ""
    device_name: str = ""
    device_instance_id: str = ""
    driver_version: str = ""
    provider: str = ""
    file_count: int = 0
    total_size_bytes: int = 0
    sha256_manifest: dict[str, str] = field(default_factory=dict)
    emergency_script_path: str = ""
    restored_at: str = ""
    notes: str = ""
    replaced_by_infs: list[str] = field(default_factory=list)
    replaced_by_version: str = ""
    replaced_by_title: str = ""


@dataclass
class RollbackResult:
    """Ergebnis eines vollständigen Treiber-Rollbacks (Deinstallation + Wiederherstellung)."""
    success: bool
    needs_reboot: bool = False
    removed_infs: list[str] = field(default_factory=list)
    staged_infs: list[str] = field(default_factory=list)
    installed_infs: list[str] = field(default_factory=list)
    active_driver_after: str = ""
    active_version_after: str = ""
    post_rollback_healthy: bool = True
    post_rollback_problems: list[str] = field(default_factory=list)
    summary: str = ""
    details: str = ""


@dataclass
class SystemHealthReport:
    """Live-Stabilitäts- und Sicherheitsbericht des laufenden Windows-Systems."""
    scanned_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    os_caption: str = ""
    os_build: str = ""
    architecture: str = ""
    cpu_name: str = ""
    gpu_names: list[str] = field(default_factory=list)
    ram_gb: float = 0.0
    motherboard: str = ""
    is_admin: bool = False
    secure_boot_enabled: Optional[bool] = None
    hvci_running: bool = False
    hvci_configured: bool = False
    test_signing_enabled: bool = False
    driver_verifier_active: bool = False
    driver_verifier_flags: str = "0x00000000"
    system_restore_enabled: Optional[bool] = None
    tpm_present: Optional[bool] = None
    tpm_version: str = ""
    hags_enabled: Optional[bool] = None
    resizable_bar_enabled: Optional[bool] = None
    wddm_version: str = ""
    reboot_pending: bool = False
    reboot_reasons: list[str] = field(default_factory=list)
    reboot_pending_devices: list[str] = field(default_factory=list)
    total_connected_devices: int = 0
    total_disconnected_devices: int = 0
    total_oem_packages: int = 0
    driverstore_oem_size_bytes: int = 0
    problem_devices: list[DeviceInfo] = field(default_factory=list)
    non_whql_oem_packages: list[DriverPackage] = field(default_factory=list)
    recent_driver_events: list[dict[str, str]] = field(default_factory=list)
    minidump_files: list[dict[str, str]] = field(default_factory=list)
    missing_driver_files: list[dict[str, str]] = field(default_factory=list)
    hvci_incompatible_drivers: list[PeHvciResult] = field(default_factory=list)
    health_score: int = 100
    recommendations: list[str] = field(default_factory=list)


@dataclass
class AuditEvent:
    id: int
    timestamp: str
    category: str                    # SCAN, VERIFY, INSTALL, ROLLBACK, BACKUP, CLEANUP, QUARANTINE, SYSTEM
    severity: str                    # INFO, SUCCESS, WARNING, ERROR
    action: str
    target: str
    details: str


@dataclass
class TransferProgress:
    """Live-Fortschritt für Download-Geschwindigkeit, Dateizähler und anschließende Installation."""
    phase: str = "IDLE"              # IDLE, DOWNLOAD, VERIFY, INSTALL, DONE, ERROR
    current_file_index: int = 0
    total_files: int = 0
    downloaded_files: int = 0
    installed_files: int = 0
    current_file_name: str = ""
    bytes_downloaded: int = 0
    total_bytes: int = 0
    overall_bytes_downloaded: int = 0
    overall_total_bytes: int = 0
    speed_bps: float = 0.0
    eta_seconds: Optional[float] = None
    status_text: str = ""

    @property
    def percent(self) -> int:
        if self.phase == "DONE" and (
            self.total_files == 0
            or self.downloaded_files >= self.total_files
            or self.installed_files >= self.total_files
        ):
            return 100
        if self.overall_total_bytes > 0 and self.phase == "DOWNLOAD":
            return max(0, min(100, int((self.overall_bytes_downloaded / self.overall_total_bytes) * 100)))
        if self.total_bytes > 0:
            return max(0, min(100, int((self.bytes_downloaded / self.total_bytes) * 100)))
        if self.total_files > 0:
            done = self.installed_files if self.phase == "INSTALL" else self.downloaded_files
            return max(0, min(100, int((done / self.total_files) * 100)))
        return 0


@dataclass
class QueuedDriverDownload:
    """Ein bereits heruntergeladenes & WHQL-geprüftes Treiberpaket für die anschließende Installation."""
    candidate: UpdateCandidate
    is_wua: bool = False
    is_vendor_exe: bool = False
    local_file_path: str = ""
    preflight_report: Optional[PreFlightReport] = None
    vendor_verification_note: str = ""
    ready_to_install: bool = False
    downloaded_bytes: int = 0
    error_message: str = ""


def format_bytes_de(num_bytes: int | float) -> str:
    raw = float(num_bytes)
    val = raw if math.isfinite(raw) and raw > 0 else 0.0
    if val >= 1024**3:
        return f"{val / (1024**3):.2f} GB".replace(".", ",")
    if val >= 1024**2:
        return f"{val / (1024**2):.1f} MB".replace(".", ",")
    if val >= 1024:
        return f"{val / 1024:.0f} KB"
    return f"{int(val)} B"


def format_speed_de(bps: float) -> str:
    raw = float(bps)
    val = raw if math.isfinite(raw) and raw > 0 else 0.0
    if val >= 1024**2:
        return f"{val / (1024**2):.2f} MB/s".replace(".", ",")
    if val >= 1024:
        return f"{val / 1024:.0f} KB/s"
    return f"{int(val)} B/s"


def format_eta_de(seconds: Optional[float]) -> str:
    if seconds is None:
        return "-"
    try:
        sec_f = float(seconds)
    except (TypeError, ValueError):
        return "-"
    if not math.isfinite(sec_f) or sec_f < 0 or sec_f > 86400:
        return "-"
    sec = int(round(sec_f))
    if sec < 60:
        return f"~{sec} Sek."
    mins, rem = divmod(sec, 60)
    return f"~{mins} Min. {rem} Sek."


def format_date_de(date_str: str) -> str:
    """Konvertiert 'YYYY-MM-DD' nach 'DD.MM.YYYY' (gibt andere Formate unverändert zurück)."""
    s = (date_str or "").strip()
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        yyyy, mm, dd = s[:4], s[5:7], s[8:10]
        if yyyy.isdigit() and mm.isdigit() and dd.isdigit():
            return f"{dd}.{mm}.{yyyy}"
    return s or "-"

