"""Direkte Treiberbereinigung für den Windows DriverStore (pnputil /delete-driver /uninstall /force).

- Einziger fachlicher Ausschluss: Monitore, Drucker, Tastatur und Maus (sowie Windows-Inbox-Treiber).
- Alle übrigen OEM-Pakete (aktiv, getrennt, veraltet, verwaist, Boot-/Systemklassen) sind direkt bereinigbar.
- Löschung erfolgt direkt mit `/uninstall /force`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from treibwerk.config import (
    CLEANUP_EXCLUDED_CLASS_GUIDS,
    CLEANUP_EXCLUDED_CLASS_NAMES,
    CLEANUP_PROTECTED_ACTIVE_CLASS_GUIDS,
    CLEANUP_PROTECTED_ACTIVE_CLASS_NAMES,
)
from treibwerk.core.scanner import SystemInventory
from treibwerk.models import (
    CleanupAssessment,
    CleanupSafetyState,
    DeviceInfo,
    DriverPackage,
)
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.inf_parser import parse_version_tuple
from treibwerk.utils.win_process import is_admin, run_cmd


@dataclass
class CleanupExecutionResult:
    """Protokoll einer (tatsächlichen oder Dry-Run) Bereinigungsaktion."""
    dry_run: bool
    removed_packages: list[str] = field(default_factory=list)
    skipped_or_blocked: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    reclaimed_bytes: int = 0
    reboot_required: bool = False


_EXCLUDED_NAME_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?<!hardware\s)(?<!battery\s)(?<!ups\s)(?<!network\s)(?<!system\s)(?<!resource\s)\bmonitor\b"
            r"|(?:lg|dell|asus|samsung|benq|acer|msi|hp|aoc|viewsonic)\s*monitor",
            re.I,
        ),
        "Monitor",
    ),
    (re.compile(r"\b(printer|drucker|print\s*queue|spooler)\b", re.I), "Drucker"),
    (
        re.compile(
            r"\b(keyboard|tastatur|hid_kbd|mx\s*keys|wooting|keychron|cherry\s*(?:mx|stream|kc)|"
            r"g213|g915|g815|g715|g613|g512|g513|g413|blackwidow|huntsman|k70|k95|k100|apex\s*pro)\b",
            re.I,
        ),
        "Tastatur",
    ),
    (
        re.compile(
            r"\b(mouse|maus|hid_mou|trackball|touchpad|trackpad|synaptics|elan|unifying|logi\s*bolt|"
            r"g\s*pro\s*(?:x|wireless|superlight)|g502|g305|superlight|deathadder|basilisk|viper|mx\s*master|mx\s*anywhere)\b",
            re.I,
        ),
        "Maus",
    ),
]

_ALWAYS_PROTECTED_SECURITY_GUIDS: set[str] = {
    "{b1d1a169-c54f-4379-81db-bee7d88d7454}",
    "{b86dff51-a31e-4bac-b3cf-e8cfe75c9fc2}",
    "{d02bc3da-0c8e-4945-9bd5-f1883c266c80}",
}
_ALWAYS_PROTECTED_SECURITY_NAMES: set[str] = {
    "antivirus",
    "activitymonitor",
    "securityenhancer",
}
_ONBOARD_DISCONNECTED_PROTECTED_NAMES: set[str] = {
    "net",
    "scsiadapter",
    "hdc",
    "system",
    "securitydevice",
    "securitydevices",
    "firmware",
}


def get_excluded_device_category(
    pkg: DriverPackage,
    bound_devices: Optional[list[DeviceInfo]] = None,
) -> Optional[str]:
    """Prüft, ob Paket oder gebundene Geräte zu Monitor, Drucker, Tastatur oder Maus gehören."""
    guid_l = (pkg.class_guid or "").strip().lower()
    if guid_l in CLEANUP_EXCLUDED_CLASS_GUIDS:
        return CLEANUP_EXCLUDED_CLASS_GUIDS[guid_l]

    cls_l = (pkg.class_name or "").strip().lower()
    if cls_l in CLEANUP_EXCLUDED_CLASS_NAMES:
        return CLEANUP_EXCLUDED_CLASS_NAMES[cls_l]

    for dev in bound_devices or []:
        dev_guid_l = (dev.class_guid or "").strip().lower()
        if dev_guid_l in CLEANUP_EXCLUDED_CLASS_GUIDS:
            return CLEANUP_EXCLUDED_CLASS_GUIDS[dev_guid_l]
        dev_cls_l = (dev.class_name or "").strip().lower()
        if dev_cls_l in CLEANUP_EXCLUDED_CLASS_NAMES:
            return CLEANUP_EXCLUDED_CLASS_NAMES[dev_cls_l]

    # Auch Begleit-/USB-Komponenten erkennen (z.B. LG Monitor Support Application, Logitech G213 / G502)
    text_candidates = [pkg.original_name or ""]
    for dev in bound_devices or []:
        if dev.description:
            text_candidates.append(dev.description)
    blob = " ".join(text_candidates)
    for pat, cat in _EXCLUDED_NAME_PATTERNS:
        if pat.search(blob):
            return cat

    return None


def get_protected_active_category(
    pkg: DriverPackage,
    bound_devices: Optional[list[DeviceInfo]] = None,
    matched_boot_svcs: Optional[list[str]] = None,
) -> Optional[str]:
    """Prüft, ob ein aktives Paket zu Boot-Diensten, Antivirus, TPM, Firmware, Chipsatz/Speicher oder aktivem Netzwerk gehört."""
    if matched_boot_svcs:
        return "Boot-/Systemdienst"

    guid_l = (pkg.class_guid or "").strip().lower()
    if guid_l in CLEANUP_PROTECTED_ACTIVE_CLASS_GUIDS:
        return CLEANUP_PROTECTED_ACTIVE_CLASS_GUIDS[guid_l]

    cls_l = (pkg.class_name or "").strip().lower()
    if cls_l in CLEANUP_PROTECTED_ACTIVE_CLASS_NAMES:
        return CLEANUP_PROTECTED_ACTIVE_CLASS_NAMES[cls_l]

    for dev in bound_devices or []:
        dev_guid_l = (dev.class_guid or "").strip().lower()
        if dev_guid_l in CLEANUP_PROTECTED_ACTIVE_CLASS_GUIDS:
            return CLEANUP_PROTECTED_ACTIVE_CLASS_GUIDS[dev_guid_l]
        dev_cls_l = (dev.class_name or "").strip().lower()
        if dev_cls_l in CLEANUP_PROTECTED_ACTIVE_CLASS_NAMES:
            return CLEANUP_PROTECTED_ACTIVE_CLASS_NAMES[dev_cls_l]

    return None


def assess_driverstore_cleanup(inventory: SystemInventory) -> list[CleanupAssessment]:
    """Analysiert jedes OEM-Paket im DriverStore für die direkte Bereinigung.

    Ausgeschlossen sind ausschließlich Windows-Inbox-Pakete sowie Monitore, Drucker, Tastatur und Maus.
    """
    active_by_inf: dict[str, list[str]] = {}
    active_devices_by_inf: dict[str, list[DeviceInfo]] = {}
    healthy_active_infs: set[str] = set()
    outranked_by_device: dict[str, list[tuple[str, str]]] = {}  # old_inf -> [(active_inf, device_desc)]

    for dev in inventory.connected_devices:
        drv = (dev.driver_name or "").lower()
        if drv.startswith("oem"):
            active_by_inf.setdefault(drv, []).append(dev.description)
            active_devices_by_inf.setdefault(drv, []).append(dev)
            if dev.problem_code == 0 and dev.status.lower() == "started":
                healthy_active_infs.add(drv)

        installed_for_dev: set[str] = set()
        if drv.startswith("oem"):
            installed_for_dev.add(drv)
        for m in dev.matching_drivers:
            m_inf = m.driver_name.lower()
            m_stat = m.status.lower()
            if "installed" in m_stat and m_inf.startswith("oem"):
                active_by_inf.setdefault(m_inf, []).append(dev.description)
                active_devices_by_inf.setdefault(m_inf, []).append(dev)
                installed_for_dev.add(m_inf)
                if dev.problem_code == 0 and dev.status.lower() == "started":
                    healthy_active_infs.add(m_inf)

        if installed_for_dev:
            primary_installed = drv if drv.startswith("oem") else next(iter(installed_for_dev))
            for m in dev.matching_drivers:
                m_inf = m.driver_name.lower()
                m_stat = m.status.lower()
                if (
                    m_inf.startswith("oem")
                    and m_inf not in installed_for_dev
                    and "outranked" in m_stat
                    and "installed" not in m_stat
                ):
                    outranked_by_device.setdefault(m_inf, []).append((primary_installed, dev.description))

    disconnected_by_inf: dict[str, list[str]] = {}
    disconnected_devices_by_inf: dict[str, list[DeviceInfo]] = {}
    for dev in inventory.disconnected_devices:
        drv = (dev.driver_name or "").lower()
        if drv.startswith("oem"):
            disconnected_by_inf.setdefault(drv, []).append(dev.description)
            disconnected_devices_by_inf.setdefault(drv, []).append(dev)

    oem_by_pub = inventory.oem_by_published_name
    packages_by_family: dict[tuple[str, str, str], list[DriverPackage]] = {}
    for pkg in inventory.oem_packages:
        fam_key = (
            pkg.original_name.lower(),
            pkg.provider_name.lower(),
            pkg.class_guid.lower(),
        )
        packages_by_family.setdefault(fam_key, []).append(pkg)

    boot_svcs = inventory.boot_system_services
    connected_scan_valid = bool(getattr(inventory, "connected_scan_ok", True)) and bool(inventory.connected_devices)
    assessments: list[CleanupAssessment] = []

    for pkg in inventory.oem_packages:
        pub_l = pkg.published_name.lower()

        # 1. Technischer Inbox-Schutz: Nur echte OEM-Pakete dürfen bereinigt werden
        if not pub_l.startswith("oem") or not pub_l.endswith(".inf"):
            assessments.append(
                CleanupAssessment(
                    package=pkg,
                    safety_state=CleanupSafetyState.LOCKED_INBOX,
                    eligible_for_cleanup=False,
                    hard_locked=True,
                    reason_title="Ausgeschlossen — Windows-Systemtreiber (Inbox)",
                    reason_details="Integrierte Windows-Systemtreiber werden nicht entfernt.",
                )
            )
            continue

        # 1b. Fail-Closed: Wenn der Scan aktiver Geräte fehlgeschlagen/leer ist, alle OEM-Pakete sperren
        if not connected_scan_valid:
            assessments.append(
                CleanupAssessment(
                    package=pkg,
                    safety_state=CleanupSafetyState.LOCKED_CRITICAL_ONLY,
                    eligible_for_cleanup=False,
                    hard_locked=True,
                    reason_title="Geschützt — Gerätescan unvollständig (Fail-Closed)",
                    reason_details=(
                        "Die Liste aktiver Geräte konnte nicht vollständig ermittelt werden — "
                        "zur Sicherheit werden keine OEM-Treiber zur Bereinigung freigegeben."
                    ),
                    reclaimable_bytes=0,
                )
            )
            continue

        used_conn = sorted(set(active_by_inf.get(pub_l, [])))
        used_disc = sorted(set(disconnected_by_inf.get(pub_l, [])))
        bound_devs = active_devices_by_inf.get(pub_l, []) + disconnected_devices_by_inf.get(pub_l, [])

        # 2. Einzige fachliche Ausschlussregel: Monitore, Drucker, Tastatur, Maus
        excluded_cat = get_excluded_device_category(pkg, bound_devs)
        if excluded_cat:
            assessments.append(
                CleanupAssessment(
                    package=pkg,
                    safety_state=CleanupSafetyState.EXCLUDED_PERIPHERAL,
                    eligible_for_cleanup=False,
                    hard_locked=True,
                    reason_title=f"Ausgeschlossen — {excluded_cat}",
                    reason_details=(
                        f"Geräteklasse '{excluded_cat}' ({pkg.class_name or pkg.class_guid}) ist von der Bereinigung "
                        "ausgeschlossen (Monitore, Drucker, Tastatur, Maus)."
                    ),
                    used_by_connected=used_conn,
                    used_by_disconnected=used_disc,
                    reclaimable_bytes=0,
                )
            )
            continue

        matched_boot_svcs: list[str] = []
        for fname in pkg.files:
            fn_low = Path(fname).name.lower()
            if fn_low in boot_svcs:
                matched_boot_svcs.append(f"{fname} -> {boot_svcs[fn_low]}")

        is_always_sec_pkg = (
            (pkg.class_guid or "").strip().lower() in _ALWAYS_PROTECTED_SECURITY_GUIDS
            or (pkg.class_name or "").strip().lower() in _ALWAYS_PROTECTED_SECURITY_NAMES
        )

        # 3. Aktive Pakete, Sicherheitsfilter & Boot-Dienste schützen
        if used_conn or matched_boot_svcs or is_always_sec_pkg:
            prot_cat = get_protected_active_category(
                pkg,
                active_devices_by_inf.get(pub_l, []),
                matched_boot_svcs,
            )
            if prot_cat:
                state = (
                    CleanupSafetyState.LOCKED_BOOT_SERVICE
                    if matched_boot_svcs
                    else CleanupSafetyState.LOCKED_CRITICAL_ONLY
                )
                detail_parts: list[str] = []
                if used_conn:
                    detail_parts.append("Aktiv genutzt von: " + ", ".join(used_conn[:5]))
                if matched_boot_svcs:
                    detail_parts.append("Windows-Boot-/Systemdienst: " + ", ".join(matched_boot_svcs[:4]))
                assessments.append(
                    CleanupAssessment(
                        package=pkg,
                        safety_state=state,
                        eligible_for_cleanup=False,
                        hard_locked=True,
                        reason_title=f"Geschützt — {prot_cat}",
                        reason_details=" · ".join(detail_parts) or f"Geschützte Sicherheits-/Systemkategorie ({prot_cat}).",
                        used_by_connected=used_conn,
                        used_by_disconnected=used_disc,
                        used_by_boot_services=matched_boot_svcs,
                        reclaimable_bytes=0,
                    )
                )
                continue

        # 4. Übrige aktive OEM-Pakete (z. B. Grafik, Audio, Bluetooth) bleiben bereinigbar
        if used_conn:
            assessments.append(
                CleanupAssessment(
                    package=pkg,
                    safety_state=CleanupSafetyState.CLEANABLE_ACTIVE,
                    eligible_for_cleanup=True,
                    hard_locked=False,
                    reason_title=f"Bereinigbar — Aktiv ({len(used_conn)} Gerät(e))",
                    reason_details="Aktiv genutzt von: " + ", ".join(used_conn[:5]),
                    used_by_connected=used_conn,
                    used_by_disconnected=used_disc,
                    used_by_boot_services=matched_boot_svcs,
                    reclaimable_bytes=pkg.size_bytes,
                )
            )
            continue

        # 4b. Onboard-System/Netzwerk auf getrennten/deaktivierten Geräten VOR Superseded-Heuristik schützen
        if used_disc:
            disc_devs = disconnected_devices_by_inf.get(pub_l, [])
            onboard_disc = any(
                (d.instance_id or "").upper().startswith(
                    ("PCI\\", "ACPI\\", "UEFI\\", "SCSI\\", "STORAGE\\", "NVME\\", "ROOT\\", "TPM\\")
                )
                and (
                    (d.class_name or "").strip().lower() in _ONBOARD_DISCONNECTED_PROTECTED_NAMES
                    or (d.class_name or "").strip().lower() in CLEANUP_PROTECTED_ACTIVE_CLASS_NAMES
                    or (d.class_guid or "").strip().lower() in CLEANUP_PROTECTED_ACTIVE_CLASS_GUIDS
                    or (pkg.class_name or "").strip().lower() in _ONBOARD_DISCONNECTED_PROTECTED_NAMES
                    or (pkg.class_name or "").strip().lower() in CLEANUP_PROTECTED_ACTIVE_CLASS_NAMES
                    or (pkg.class_guid or "").strip().lower() in CLEANUP_PROTECTED_ACTIVE_CLASS_GUIDS
                )
                for d in disc_devs
            )
            if onboard_disc:
                prot_cat = get_protected_active_category(pkg, disc_devs, matched_boot_svcs) or "Onboard-System/Netzwerk"
                assessments.append(
                    CleanupAssessment(
                        package=pkg,
                        safety_state=CleanupSafetyState.LOCKED_CRITICAL_ONLY,
                        eligible_for_cleanup=False,
                        hard_locked=True,
                        reason_title=f"Geschützt — {prot_cat} (Getrennt)",
                        reason_details=(
                            "Onboard-Adapter/Systemkomponente aktuell getrennt oder deaktiviert — "
                            f"wird zum Schutz vor Verlust der Systemfunktion nicht entfernt ({', '.join(used_disc[:3])})."
                        ),
                        used_by_disconnected=used_disc,
                        used_by_boot_services=matched_boot_svcs,
                        reclaimable_bytes=0,
                    )
                )
                continue

        # Prüfen ob nachweislich veraltet (Superseded durch aktiv laufende, neuere Version)
        superseded_proof: Optional[str] = None
        for active_inf, dev_desc in outranked_by_device.get(pub_l, []):
            if active_inf in healthy_active_infs:
                newer_pkg = oem_by_pub.get(active_inf)
                if newer_pkg and parse_version_tuple(newer_pkg.driver_version) >= parse_version_tuple(pkg.driver_version):
                    superseded_proof = (
                        f"Ersetzt durch aktiven Treiber {newer_pkg.published_name} "
                        f"({newer_pkg.original_name}, v{newer_pkg.driver_version}) für '{dev_desc}'"
                    )
                    break

        if not superseded_proof:
            fam_key = (pkg.original_name.lower(), pkg.provider_name.lower(), pkg.class_guid.lower())
            cur_v = parse_version_tuple(pkg.driver_version)
            for sibling in packages_by_family.get(fam_key, []):
                sib_pub = sibling.published_name.lower()
                if sib_pub != pub_l and sib_pub in healthy_active_infs:
                    if parse_version_tuple(sibling.driver_version) > cur_v:
                        superseded_proof = (
                            f"Ersetzt durch neuere aktive Version {sibling.published_name} "
                            f"(v{sibling.driver_version} > v{pkg.driver_version})"
                        )
                        break

        if superseded_proof:
            assessments.append(
                CleanupAssessment(
                    package=pkg,
                    safety_state=CleanupSafetyState.SAFE_SUPERSEDED,
                    eligible_for_cleanup=True,
                    hard_locked=False,
                    reason_title="Bereinigbar — Veraltete Vorgängerversion",
                    reason_details=f"{superseded_proof}.",
                    superseded_by=superseded_proof,
                    used_by_disconnected=used_disc,
                    used_by_boot_services=matched_boot_svcs,
                    reclaimable_bytes=pkg.size_bytes,
                )
            )
            continue

        if used_disc:
            assessments.append(
                CleanupAssessment(
                    package=pkg,
                    safety_state=CleanupSafetyState.CLEANABLE_DISCONNECTED,
                    eligible_for_cleanup=True,
                    hard_locked=False,
                    reason_title=f"Bereinigbar — Getrenntes Gerät ({len(used_disc)} Gerät(e))",
                    reason_details="Gebunden an getrenntes Gerät (Phantomgerät): " + ", ".join(used_disc[:4]),
                    used_by_disconnected=used_disc,
                    used_by_boot_services=matched_boot_svcs,
                    reclaimable_bytes=pkg.size_bytes,
                )
            )
            continue

        boot_note = (
            f" Hinweis Boot-/Systemdienst: {', '.join(matched_boot_svcs[:3])}."
            if matched_boot_svcs
            else ""
        )
        assessments.append(
            CleanupAssessment(
                package=pkg,
                safety_state=CleanupSafetyState.SAFE_ORPHANED,
                eligible_for_cleanup=True,
                hard_locked=False,
                reason_title="Bereinigbar — Verwaistes Treiberpaket",
                reason_details="Kein verbundenes oder getrenntes Gerät nutzt dieses Paket." + boot_note,
                used_by_boot_services=matched_boot_svcs,
                reclaimable_bytes=pkg.size_bytes,
            )
        )

    order_map = {
        CleanupSafetyState.SAFE_SUPERSEDED: 0,
        CleanupSafetyState.SAFE_ORPHANED: 1,
        CleanupSafetyState.CLEANABLE_DISCONNECTED: 2,
        CleanupSafetyState.CLEANABLE_ACTIVE: 3,
        CleanupSafetyState.EXCLUDED_PERIPHERAL: 4,
        CleanupSafetyState.LOCKED_BOOT_SERVICE: 4,
        CleanupSafetyState.LOCKED_CRITICAL_ONLY: 4,
        CleanupSafetyState.LOCKED_INBOX: 4,
    }
    assessments.sort(
        key=lambda a: (
            order_map.get(a.safety_state, 4),
            -a.package.size_bytes,
            a.package.published_name.lower(),
        )
    )
    return assessments


def execute_safe_cleanup(
    selected_assessments: list[CleanupAssessment],
    *,
    dry_run: bool = False,
    force_uninstall: bool = True,
    safety_lock_released: bool = True,
    confirmation_token: str = "",
    audit_db: Optional[AuditDatabase] = None,
    deleter_fn: Optional[Callable[[str], tuple[int, str, str]]] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> CleanupExecutionResult:
    """Führt eine direkte DriverStore-Bereinigung (oder Dry-Run-Simulation) aus.

    Blockiert ausschließlich Windows-Inbox-Treiber sowie ausgeschlossene Geräteklassen
    (Monitore, Drucker, Tastatur, Maus). Alle anderen OEM-Pakete werden direkt via
    `pnputil /delete-driver <oemXX.inf> /uninstall /force` entfernt.
    """
    _ = (safety_lock_released, confirmation_token)
    result = CleanupExecutionResult(dry_run=dry_run)

    if not selected_assessments:
        result.skipped_or_blocked.append("Keine Pakete ausgewählt.")
        return result

    approved: list[CleanupAssessment] = []
    seen_pubs: set[str] = set()
    for a in selected_assessments:
        pub = a.package.published_name
        pub_l = (pub or "").strip().lower()
        if not re.fullmatch(r"oem\d+\.inf", pub or "", re.IGNORECASE):
            result.skipped_or_blocked.append(f"{pub}: Ausgeschlossen — Kein gültiges OEM-Paket (Inbox-Schutz).")
            continue
        if pub_l in seen_pubs:
            continue
        seen_pubs.add(pub_l)
        excluded_cat = get_excluded_device_category(a.package)
        prot_cat = get_protected_active_category(a.package, None, a.used_by_boot_services)
        is_always_sec = (
            (a.package.class_guid or "").strip().lower() in _ALWAYS_PROTECTED_SECURITY_GUIDS
            or (a.package.class_name or "").strip().lower() in _ALWAYS_PROTECTED_SECURITY_NAMES
        )
        is_blocked_state = a.safety_state in (
            CleanupSafetyState.EXCLUDED_PERIPHERAL,
            CleanupSafetyState.LOCKED_INBOX,
            CleanupSafetyState.LOCKED_ACTIVE,
            CleanupSafetyState.LOCKED_DISCONNECTED,
            CleanupSafetyState.LOCKED_BOOT_SERVICE,
            CleanupSafetyState.LOCKED_CRITICAL_ONLY,
        )
        if (
            is_blocked_state
            or not a.eligible_for_cleanup
            or a.hard_locked
            or excluded_cat is not None
            or is_always_sec
            or bool(a.used_by_boot_services)
            or (bool(a.used_by_connected) and prot_cat is not None)
        ):
            reason = excluded_cat or prot_cat or a.reason_title
            result.skipped_or_blocked.append(f"{pub}: Ausgeschlossen ({reason}).")
            continue
        approved.append(a)

    if dry_run:
        for a in approved:
            result.removed_packages.append(a.package.published_name)
            result.reclaimed_bytes += a.package.size_bytes
        if audit_db:
            audit_db.log(
                "CLEANUP",
                "Dry-Run-Simulation durchgeführt",
                f"{len(approved)} Paket(e)",
                f"Simuliert freigebbar: {result.reclaimed_bytes / (1024*1024):.1f} MB | Ausgeschlossen: {len(result.skipped_or_blocked)}",
                "INFO",
            )
        return result

    if deleter_fn is None and not is_admin():
        result.errors.append("Administratorrechte erforderlich, um DriverStore-Pakete zu bereinigen.")
        return result

    for idx, a in enumerate(approved, start=1):
        pkg = a.package
        pub = pkg.published_name

        if progress_cb:
            mode_txt = "mit /uninstall /force" if force_uninstall else "ohne /force"
            progress_cb(f"[{idx}/{len(approved)}] Entferne '{pub}' ({pkg.original_name}) {mode_txt}...")

        if deleter_fn is not None:
            rc, stdout, stderr = deleter_fn(pub)
        else:
            cmd = ["pnputil.exe", "/delete-driver", pub]
            if force_uninstall:
                cmd.extend(["/uninstall", "/force"])
            rc, stdout, stderr = run_cmd(cmd, timeout=90)

        if rc in (0, 3010):
            if rc == 3010:
                result.reboot_required = True
            result.removed_packages.append(pub)
            result.reclaimed_bytes += pkg.size_bytes
            if audit_db:
                detail_parts = [f"Freigegeben: {pkg.size_mb:.2f} MB"]
                if rc == 3010:
                    detail_parts.append("Neustart erforderlich (Code 3010)")
                audit_db.log(
                    "CLEANUP",
                    "DriverStore-Paket bereinigt",
                    f"{pub} ({pkg.original_name})",
                    " | ".join(detail_parts),
                    "SUCCESS",
                )
        else:
            err_msg = (
                f"{pub}: Entfernung fehlgeschlagen (Code {rc}) — "
                f"{(stderr or stdout or 'Unbekannter Fehler').strip()}"
            )
            result.errors.append(err_msg)
            if audit_db:
                audit_db.log("CLEANUP", "Entfernung fehlgeschlagen", pub, err_msg, "ERROR")

    return result
