"""Sicherungs-Tresor: Windows-Wiederherstellungspunkte, Treiber-Backups, Quarantäne & Notfall-Rollback."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from treibwerk.config import CM_PROBLEM_CODES_DE, get_backup_dir, get_data_root
from treibwerk.core.scanner import SystemInventory, query_device_active_driver
from treibwerk.models import BackupEntry, DeviceInfo, DriverPackage, RollbackResult
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.win_process import is_admin, run_cmd, run_powershell_json, run_powershell_text


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_sha256_manifest(root_dir: Path) -> tuple[dict[str, str], int, int]:
    """Berechnet SHA-256-Hashes aller Dateien im Backup-Ordner.

    Returns:
        (relpath_to_sha256, file_count, total_size_bytes)
    """
    manifest: dict[str, str] = {}
    count = 0
    total_bytes = 0
    for p in sorted(root_dir.rglob("*")):
        if p.is_file() and p.name not in ("backup_manifest.json", "EmergencyRollback.ps1", "Install_Network_Drivers.bat"):
            rel = str(p.relative_to(root_dir))
            manifest[rel] = sha256_file(p)
            count += 1
            total_bytes += p.stat().st_size
    return manifest, count, total_bytes


def _ps_escape_single(text: str) -> str:
    """Escaped einen String sicher für PowerShell-Single-Quotes (inkl. typografischer Quotes in PS 5.1)."""
    s = str(text)
    for q in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
        s = s.replace(q, q + q)
    return s


def verify_backup_integrity(entry: BackupEntry) -> tuple[bool, list[str]]:
    """Prüft die kryptografische SHA-256-Integrität aller gesicherten Dateien vor einer Wiederherstellung."""
    base = Path(entry.backup_path)
    if not base.is_dir():
        return False, [f"Sicherungsordner existiert nicht mehr: {base}"]
    if not entry.sha256_manifest:
        manifest_file = base / "backup_manifest.json"
        if manifest_file.is_file():
            try:
                loaded = json.loads(manifest_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("sha256_manifest"), dict):
                    entry.sha256_manifest = {
                        str(k): str(v) for k, v in loaded["sha256_manifest"].items() if k and v
                    }
            except (OSError, ValueError, TypeError):
                pass
    if not entry.sha256_manifest:
        return False, ["Kein gültiges SHA-256-Integritätsmanifest vorhanden (Wiederherstellung aus Sicherheitsgründen blockiert)."]

    base_resolved = base.resolve()
    errors: list[str] = []
    manifest_rels_norm: set[str] = set()
    for rel, expected_hash in entry.sha256_manifest.items():
        fpath = (base / rel).resolve()
        if not fpath.is_relative_to(base_resolved) or fpath == base_resolved:
            errors.append(f"Unsicherer Sicherungspfad blockiert (Path Traversal): {rel}")
            continue
        manifest_rels_norm.add(fpath)
        if not fpath.is_file():
            errors.append(f"Fehlende Sicherungsdatei: {rel}")
            continue
        try:
            actual = sha256_file(fpath)
        except OSError as exc:
            errors.append(f"Lesefehler bei {rel}: {exc}")
            continue
        if actual.lower() != expected_hash.lower():
            errors.append(f"Hash-Abweichung bei {rel} (Sicherung beschädigt!)")

    # Unerwartete .inf-Dateien außerhalb des SHA-256-Manifests blockieren
    for inf in base_resolved.rglob("*.inf"):
        if inf.resolve() not in manifest_rels_norm:
            errors.append(f"Nicht im Manifest erfasste .inf-Datei erkannt: {inf.name}")

    return (len(errors) == 0), errors


def is_valid_oem_inf(name: str) -> bool:
    """Prüft strikt auf gültige Windows-OEM-INF-Namen (z. B. oem14.inf)."""
    return bool(re.fullmatch(r"oem\d+\.inf", (name or "").strip(), re.IGNORECASE))


def _write_emergency_rollback_script(
    backup_dir: Path,
    inf_relative_paths: list[str],
    label: str,
    replaced_by_infs: Optional[list[str]] = None,
) -> Path:
    """Erstellt ein eigenständiges PowerShell-Notfallskript (auch im Windows Abgesicherten Modus nutzbar)."""
    script_path = backup_dir / "EmergencyRollback.ps1"
    safe_label = (label or "").replace("\r", " ").replace("\n", " ").strip()
    valid_broken = []
    seen_broken: set[str] = set()
    for raw in (replaced_by_infs or []):
        s = str(raw or "").strip().lower()
        if is_valid_oem_inf(s) and s not in seen_broken:
            seen_broken.add(s)
            valid_broken.append(s)

    lines = [
        "# Treibwerk — Notfall-Treiberwiederherstellung (funktioniert auch im Abgesicherten Modus)",
        f"# Sicherung: {safe_label}",
        f"# Erstellt am: {datetime.now().isoformat(timespec='seconds')}",
        "# Als Administrator in PowerShell ausführen: powershell -ExecutionPolicy Bypass -File .\\EmergencyRollback.ps1",
        "",
        "$ErrorActionPreference = 'Continue'",
        "$base = Split-Path -Parent $MyInvocation.MyCommand.Path",
        "Write-Host '=== Treibwerk Notfall-Rollback gestartet ===' -ForegroundColor Cyan",
        "",
    ]
    if valid_broken and inf_relative_paths:
        lines.append("# Schritt 1: Vorherigen Treiber vorab in den DriverStore laden")
        for rel in inf_relative_paths:
            clean_rel = str(rel).replace("\r", "").replace("\n", "")
            lines.append(f"$inf = Join-Path $base '{_ps_escape_single(clean_rel)}'")
            lines.append('Write-Host "Stelle Treiberpaket im DriverStore bereit: $inf"')
            lines.append('pnputil.exe /add-driver "$inf"')
        lines.append("")
        lines.append("# Schritt 2: Fehlerhaften neueren OEM-Treiber deinstallieren & entfernen")
        for oem in valid_broken:
            lines.append(f"Write-Host 'Deinstalliere neueres OEM-Paket: {_ps_escape_single(oem)}'")
            lines.append(f"pnputil.exe /delete-driver '{_ps_escape_single(oem)}' /uninstall /force")
        lines.append("")
        lines.append("# Schritt 3: Vorherigen Treiber installieren & Geräte neu erkennen")
        for rel in inf_relative_paths:
            clean_rel = str(rel).replace("\r", "").replace("\n", "")
            lines.append(f"$inf = Join-Path $base '{_ps_escape_single(clean_rel)}'")
            lines.append('Write-Host "Installiere vorherigen Treiber: $inf"')
            lines.append('pnputil.exe /add-driver "$inf" /install')
        lines.append("pnputil.exe /scan-devices")
    elif inf_relative_paths:
        for rel in inf_relative_paths:
            clean_rel = str(rel).replace("\r", "").replace("\n", "")
            lines.append(f"$inf = Join-Path $base '{_ps_escape_single(clean_rel)}'")
            lines.append('Write-Host "Stelle Treiber wieder her: $inf"')
            lines.append('pnputil.exe /add-driver "$inf" /install')
    else:
        lines.append('Write-Host "Stelle alle Treiber im Sicherungsordner wieder her..."')
        lines.append('pnputil.exe /add-driver "$base\\*.inf" /subdirs /install')

    lines.extend(
        [
            "",
            "Write-Host '=== Wiederherstellung abgeschlossen. Bitte ggf. Windows neu starten. ===' -ForegroundColor Green",
        ]
    )
    script_path.write_text("\n".join(lines), encoding="utf-8-sig")
    return script_path


def create_system_restore_point(
    description: str,
    audit_db: Optional[AuditDatabase] = None,
) -> tuple[bool, str]:
    """Erstellt einen benannten Windows-Systemwiederherstellungspunkt (erfordert Adminrechte)."""
    if not is_admin():
        return False, "Administratorrechte erforderlich, um einen Windows-Wiederherstellungspunkt zu erstellen."

    clean_desc = (description or "").replace("\r", " ").replace("\n", " ").strip()[:120] or "Treibwerk Sicherungspunkt"
    ps_desc = _ps_escape_single(clean_desc)
    # Vorher sicherstellen, dass VSS/swprv nicht deaktiviert sind und Computerschutz auf SystemDrive aktiv ist
    script = (
        "foreach ($s in @('VSS','swprv')) { "
        "  $svc = Get-Service $s -ErrorAction SilentlyContinue; "
        "  if ($svc -and $svc.StartType -eq 'Disabled') { Set-Service -Name $s -StartupType Manual -ErrorAction SilentlyContinue } "
        "}; "
        "$sysDrive = ($env:SystemDrive.TrimEnd('\\') + '\\'); "
        "Enable-ComputerRestore -Drive $sysDrive -ErrorAction SilentlyContinue; "
        f"Checkpoint-Computer -Description '{ps_desc}' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop; "
        "Write-Output 'RESTORE_POINT_OK'"
    )
    rc, stdout, stderr = run_powershell_text(script, timeout=120)
    if rc == 0 and "RESTORE_POINT_OK" in stdout:
        if audit_db:
            audit_db.log("BACKUP", "Wiederherstellungspunkt erstellt", clean_desc, "Windows-Wiederherstellungspunkt erfolgreich angelegt.", "SUCCESS")
        return True, f"Windows-Wiederherstellungspunkt '{clean_desc}' erfolgreich erstellt."

    err_msg = (stderr or stdout or "Unbekannter Fehler").strip()
    # Hinweis bei Windows 24h-Drosselung (Event 1058 / 1440 Minuten Regel)
    if "1440" in err_msg or "frequency" in err_msg.lower() or "häufigkeit" in err_msg.lower():
        msg = (
            "Windows hat bereits innerhalb der letzten 24 Stunden einen Wiederherstellungspunkt erstellt "
            "(Windows-Standarddrosselung). Ihre letzte Systemsicherung ist aktiv."
        )
        if audit_db:
            audit_db.log("BACKUP", "Wiederherstellungspunkt (24h-Regel)", clean_desc, msg, "WARNING")
        return True, msg

    if audit_db:
        audit_db.log("BACKUP", "Wiederherstellungspunkt fehlgeschlagen", clean_desc, err_msg, "WARNING")
    return False, f"Wiederherstellungspunkt konnte nicht erstellt werden: {err_msg}"


def backup_single_driver(
    published_inf: str,
    *,
    backup_type: str = "SINGLE_DRIVER",
    label: str = "",
    package: Optional[DriverPackage] = None,
    device: Optional[DeviceInfo] = None,
    target_root: Optional[Path] = None,
    audit_db: Optional[AuditDatabase] = None,
    exporter_fn: Optional[Callable[[str, Path], tuple[int, str, str]]] = None,
) -> BackupEntry:
    """Exportiert ein OEM-Treiberpaket verlustfrei mit SHA-256-Manifest & Notfall-Skript.

    Verwendet standardmäßig natives `pnputil /export-driver <oemXX.inf> <dest>`.
    """
    inf_clean = published_inf.strip()
    if not inf_clean.lower().endswith(".inf"):
        raise ValueError(f"Ungültiger INF-Name für Backup: {inf_clean}")

    ts_slug = datetime.now().strftime("%Y%m%d_%H%M%S")
    uid = uuid.uuid4().hex[:8]
    base_parent = target_root or get_backup_dir()
    safe_stem = Path(inf_clean).stem.replace(" ", "_")
    dest_dir = base_parent / f"{ts_slug}_{safe_stem}_{uid}"
    dest_dir.mkdir(parents=True, exist_ok=True)

    if exporter_fn is not None:
        rc, stdout, stderr = exporter_fn(inf_clean, dest_dir)
    else:
        rc, stdout, stderr = run_cmd(["pnputil.exe", "/export-driver", inf_clean, str(dest_dir)], timeout=120)

    if rc != 0:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise RuntimeError(
            f"Treiber-Export für '{inf_clean}' fehlgeschlagen (Code {rc}): {stderr or stdout}"
        )

    # Prüfen ob tatsächlich mindestens eine .inf-Datei exportiert wurde!
    exported_infs = sorted(dest_dir.rglob("*.inf"))
    if not exported_infs:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise RuntimeError(
            f"Export-Verifizierung fehlgeschlagen: Keine .inf-Datei im Zielordner '{dest_dir}' gefunden!"
        )

    manifest, file_count, total_size = build_sha256_manifest(dest_dir)
    inf_rels = [str(p.relative_to(dest_dir)) for p in exported_infs]
    entry_label = label or (
        f"{package.original_name} ({package.published_name})"
        if package
        else (f"{device.description} ({inf_clean})" if device else inf_clean)
    )
    script_path = _write_emergency_rollback_script(dest_dir, inf_rels, entry_label)

    entry = BackupEntry(
        backup_id=f"BKP-{ts_slug}-{uid}",
        created_at=datetime.now().isoformat(timespec="seconds"),
        backup_type=backup_type,
        label=entry_label,
        backup_path=str(dest_dir),
        published_inf=inf_clean,
        original_inf=(package.original_name if package else (device.original_inf_name if device else exported_infs[0].name)),
        device_name=device.description if device else (package.class_name if package else ""),
        device_instance_id=device.instance_id if device else "",
        driver_version=package.driver_version if package else (device.driver_version if device else ""),
        provider=package.provider_name if package else (device.driver_provider if device else ""),
        file_count=file_count,
        total_size_bytes=total_size,
        sha256_manifest=manifest,
        emergency_script_path=str(script_path),
        notes=f"Automatisch SHA-256 verifiziert ({file_count} Dateien, {total_size / (1024*1024):.2f} MB).",
    )

    # Manifest-JSON auch direkt im Sicherungsordner ablegen (selbsttragendes Archiv!)
    (dest_dir / "backup_manifest.json").write_text(
        json.dumps(
            {
                "backup_id": entry.backup_id,
                "created_at": entry.created_at,
                "backup_type": entry.backup_type,
                "label": entry.label,
                "published_inf": entry.published_inf,
                "original_inf": entry.original_inf,
                "device_name": entry.device_name,
                "device_instance_id": entry.device_instance_id,
                "driver_version": entry.driver_version,
                "provider": entry.provider,
                "sha256_manifest": entry.sha256_manifest,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    if audit_db:
        audit_db.save_backup(entry)
        audit_db.log(
            "BACKUP",
            f"Treiber gesichert ({backup_type})",
            entry_label,
            f"Exportiert nach {dest_dir} ({file_count} Dateien, SHA-256 geprüft).",
            "SUCCESS",
        )
    return entry


def export_network_drivers(
    inventory: SystemInventory,
    destination_dir: str | Path,
    audit_db: Optional[AuditDatabase] = None,
) -> tuple[int, Path, list[str]]:
    """Exportiert alle aktiven LAN-/WLAN-Netzwerktreiber (Offline-Rettungspaket für Windows-Neuinstallation)."""
    dest = Path(destination_dir)
    dest.mkdir(parents=True, exist_ok=True)

    net_oems: dict[str, DeviceInfo] = {}
    for dev in inventory.connected_devices:
        if (dev.class_name.lower() == "net" or dev.class_guid.lower() == "{4d36e972-e325-11ce-bfc1-08002be10318}"):
            if dev.driver_name.lower().startswith("oem"):
                net_oems[dev.driver_name.lower()] = dev

    exported = 0
    failed = 0
    messages: list[str] = []
    for oem_inf, dev in net_oems.items():
        orig_stem = re.sub(r"[^A-Za-z0-9._-]", "_", Path(dev.original_inf_name or oem_inf).stem)
        sub = dest / f"{Path(oem_inf).stem}_{orig_stem}"
        sub.mkdir(parents=True, exist_ok=True)
        rc, out, err = run_cmd(["pnputil.exe", "/export-driver", oem_inf, str(sub)], timeout=90)
        if rc == 0 and any(sub.rglob("*.inf")):
            exported += 1
            messages.append(f"OK: {dev.description} ({oem_inf})")
        else:
            failed += 1
            shutil.rmtree(sub, ignore_errors=True)
            detail = (err or out).strip() or "Keine .inf-Datei exportiert."
            messages.append(f"Fehler bei {dev.description} ({oem_inf}): {detail}")

    if exported > 0:
        bat = dest / "Install_Network_Drivers.bat"
        bat.write_text(
            "@echo off\n"
            "echo === Treibwerk Offline-Netzwerktreiber-Installation ===\n"
            "echo Bitte als Administrator ausfuehren!\n"
            'pnputil.exe /add-driver "%~dp0*.inf" /subdirs /install\n'
            "pause\n",
            encoding="utf-8",
        )
    if audit_db:
        sev = "SUCCESS" if (exported > 0 and failed == 0) else ("WARNING" if exported > 0 else "ERROR")
        audit_db.log("BACKUP", "Offline-Netzwerktreiber exportiert", str(dest), "; ".join(messages) or "Keine aktiven OEM-Netzwerktreiber gefunden.", sev)
    return exported, dest, messages


def restore_backup(
    entry: BackupEntry,
    *,
    install_immediately: bool = True,
    audit_db: Optional[AuditDatabase] = None,
    installer_fn: Optional[Callable[[Path, bool], tuple[int, str, str]]] = None,
) -> tuple[bool, str]:
    """Stellt ein gesichertes oder unter Quarantäne gestelltes Treiberpaket nach SHA-256-Prüfung wieder her."""
    ok, errors = verify_backup_integrity(entry)
    if not ok:
        msg = "Wiederherstellung abgebrochen — Integritätsprüfung fehlgeschlagen:\n" + "\n".join(errors)
        if audit_db:
            audit_db.log("ROLLBACK", "Wiederherstellung blockiert (Hash-Fehler)", entry.label, msg, "ERROR")
        return False, msg

    base = Path(entry.backup_path).resolve()
    if entry.sha256_manifest:
        infs = sorted(
            (base / rel).resolve()
            for rel in entry.sha256_manifest
            if str(rel).lower().endswith(".inf") and (base / rel).resolve().is_file()
        )
    else:
        infs = sorted(base.rglob("*.inf"))
    if not infs:
        return False, f"Keine .inf-Datei in {base} gefunden."

    results: list[str] = []
    all_ok = True
    for inf in infs:
        if installer_fn is not None:
            rc, out, err = installer_fn(inf, install_immediately)
        else:
            cmd = ["pnputil.exe", "/add-driver", str(inf)]
            if install_immediately:
                cmd.append("/install")
            rc, out, err = run_cmd(cmd, timeout=180)
        # pnputil Exit-Codes: 0 = OK, 3010 = OK + Neustart erforderlich, 259 = Kein Gerät zurückgesetzt (neuere Version aktiv)
        if rc in (0, 3010):
            note = " (Neustart empfohlen)" if rc == 3010 else ""
            results.append(f"OK: {inf.name}{note}")
        elif rc == 259:
            all_ok = False
            results.append(
                f"WARNUNG bei {inf.name} (Code 259): Paket im DriverStore registriert, aber kein Gerät wurde "
                "zurückgesetzt, da eine neuere Treiberversion aktiv ist."
            )
        else:
            all_ok = False
            results.append(f"FEHLER bei {inf.name} (Code {rc}): {err or out}")

    if all_ok and audit_db:
        audit_db.mark_backup_restored(entry.backup_id)
        audit_db.log("ROLLBACK", "Sicherung wiederhergestellt", entry.label, "; ".join(results), "SUCCESS")
    elif not all_ok and audit_db:
        audit_db.log("ROLLBACK", "Wiederherstellung nicht vollständig / fehlgeschlagen", entry.label, "; ".join(results), "ERROR")

    return all_ok, "\n".join(results)


def _normalize_oem_list(items: Optional[list[str]]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in (items or []):
        s = str(raw or "").strip().lower()
        if is_valid_oem_inf(s) and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def record_backup_replacement(
    entry: BackupEntry,
    replaced_by_infs: list[str],
    *,
    replaced_by_version: str = "",
    replaced_by_title: str = "",
    audit_db: Optional[AuditDatabase] = None,
) -> None:
    """Verknüpft ein Backup mit dem neu installierten Treiber (Manifest, DB & EmergencyRollback.ps1)."""
    cleaned = _normalize_oem_list(replaced_by_infs)
    ver_clean = str(replaced_by_version or "").strip()
    title_clean = str(replaced_by_title or "").strip()

    entry.replaced_by_infs = cleaned
    entry.replaced_by_version = ver_clean
    entry.replaced_by_title = title_clean

    if audit_db is not None:
        audit_db.update_backup_replacement(
            entry.backup_id,
            cleaned,
            replaced_by_version=ver_clean,
            replaced_by_title=title_clean,
        )

    if entry.backup_path:
        base = Path(entry.backup_path)
        if base.is_dir():
            manifest_file = base / "backup_manifest.json"
            if manifest_file.is_file():
                try:
                    data = json.loads(manifest_file.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        data["replaced_by_infs"] = cleaned
                        data["replaced_by_version"] = ver_clean
                        data["replaced_by_title"] = title_clean
                        manifest_file.write_text(
                            json.dumps(data, indent=2, ensure_ascii=False),
                            encoding="utf-8",
                        )
                except (OSError, ValueError, TypeError):
                    pass

            inf_rels = [
                str(rel)
                for rel in (entry.sha256_manifest or {})
                if str(rel).lower().endswith(".inf")
            ]
            if not inf_rels:
                inf_rels = [str(p.relative_to(base)) for p in sorted(base.rglob("*.inf"))]
            try:
                _write_emergency_rollback_script(base, inf_rels, entry.label, replaced_by_infs=cleaned)
            except OSError:
                pass


def create_inbox_fallback_record(
    device: DeviceInfo,
    *,
    label: str = "",
    audit_db: Optional[AuditDatabase] = None,
) -> BackupEntry:
    """Erstellt einen Rückfall-Eintrag für Geräte mit Windows-Inbox-Treiber (Deinstallation des neuen OEM-Treibers)."""
    ts_slug = datetime.now().strftime("%Y%m%d_%H%M%S")
    uid = uuid.uuid4().hex[:6]
    lbl = label or f"Vor Update (Inbox): {device.description} ({device.driver_name or 'Inbox'})"
    entry = BackupEntry(
        backup_id=f"BKP-{ts_slug}-{uid}",
        created_at=datetime.now().isoformat(timespec="seconds"),
        backup_type="INBOX_FALLBACK",
        label=lbl,
        backup_path="",
        published_inf=device.driver_name,
        original_inf=device.original_inf_name or device.driver_name,
        device_name=device.description,
        device_instance_id=device.instance_id,
        driver_version=device.driver_version,
        provider=device.driver_provider,
        file_count=0,
        total_size_bytes=0,
        sha256_manifest={},
        emergency_script_path="",
        notes="Windows Inbox-Treiber (Wiederherstellung durch Deinstallation des neuen OEM-Treibers).",
    )
    if audit_db is not None:
        audit_db.save_backup(entry)
        audit_db.log(
            "BACKUP",
            "Inbox-Rückfallpunkt gespeichert",
            lbl,
            f"Gerät: {device.description} ({device.driver_name or 'Inbox'})",
            "INFO",
        )
    return entry


def resolve_broken_oem_infs_for_backup(
    entry: BackupEntry,
    *,
    current_devices: Optional[list[DeviceInfo]] = None,
    device_state_fn: Optional[Callable[[str], Optional[dict[str, object]]]] = None,
) -> tuple[list[str], str, str]:
    """Ermittelt zu deinstallierende OEM-Treiber für ein Backup sowie den aktuell aktiven Gerätetreiber."""
    broken: list[str] = []
    seen: set[str] = set()
    for oem in _normalize_oem_list(entry.replaced_by_infs):
        if oem not in seen:
            seen.add(oem)
            broken.append(oem)

    active_driver_now = ""
    active_version_now = ""

    state_fn = device_state_fn or query_device_active_driver
    live_state: Optional[dict[str, object]] = None
    if entry.device_instance_id:
        try:
            live_state = state_fn(entry.device_instance_id)
        except Exception:
            live_state = None

    if live_state is not None:
        active_driver_now = str(live_state.get("driver_name") or "").strip()
        active_version_now = str(live_state.get("driver_version") or "").strip()
    elif current_devices:
        matched: Optional[DeviceInfo] = None
        if entry.device_instance_id:
            want_id = entry.device_instance_id.strip().upper()
            for dev in current_devices:
                if (dev.instance_id or "").strip().upper() == want_id:
                    matched = dev
                    break
        elif entry.device_name:
            want_name = entry.device_name.strip().lower()
            name_matches = [d for d in current_devices if (d.description or "").strip().lower() == want_name]
            if len(name_matches) == 1:
                matched = name_matches[0]
        if matched is not None:
            active_driver_now = (matched.driver_name or "").strip()
            active_version_now = (matched.driver_version or "").strip()

    if is_valid_oem_inf(active_driver_now):
        active_oem = active_driver_now.lower()
        prev_oem = (entry.published_inf or "").strip().lower()
        prev_ver = (entry.driver_version or "").strip().lower()
        cur_ver = active_version_now.strip().lower()
        should_remove = (
            entry.backup_type == "INBOX_FALLBACK"
            or active_oem != prev_oem
            or (bool(prev_ver) and bool(cur_ver) and cur_ver != prev_ver)
        )
        if should_remove and active_oem not in seen:
            seen.add(active_oem)
            broken.append(active_oem)

    return broken, active_driver_now, active_version_now


def rollback_to_backup(
    entry: BackupEntry,
    *,
    extra_broken_infs: Optional[list[str]] = None,
    current_devices: Optional[list[DeviceInfo]] = None,
    create_restore_point: bool = False,
    audit_db: Optional[AuditDatabase] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
    cmd_fn: Optional[Callable[[list[str], int], tuple[int, str, str]]] = None,
    device_state_fn: Optional[Callable[[str], Optional[dict[str, object]]]] = None,
    settle_seconds: float = 1.2,
) -> RollbackResult:
    """Deinstalliert den fehlerhaften aktuellen Treiber und stellt den vorherigen Treiber direkt wieder her."""
    def _exec(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        if cmd_fn is not None:
            return cmd_fn(cmd, timeout)
        return run_cmd(cmd, timeout=timeout)

    if cmd_fn is None and not is_admin():
        return RollbackResult(
            success=False,
            summary="Administratorrechte erforderlich.",
            details="Bitte starten Sie Treibwerk als Administrator, um ein Treiber-Rollback durchzuführen.",
        )

    state_fn = device_state_fn or query_device_active_driver

    if create_restore_point:
        if progress_cb:
            progress_cb("Erstelle Windows-Systemwiederherstellungspunkt vor Rollback...")
        create_system_restore_point(
            f"Treibwerk vor Rollback {entry.device_name or entry.published_inf}",
            audit_db=audit_db,
        )

    # --- Sonderfall: Ursprung war ein Windows-Inbox-Treiber ---
    if entry.backup_type == "INBOX_FALLBACK":
        broken_oems, _act_drv, _act_ver = resolve_broken_oem_infs_for_backup(
            entry,
            current_devices=current_devices,
            device_state_fn=state_fn,
        )
        for ex in _normalize_oem_list(extra_broken_infs):
            if ex not in broken_oems:
                broken_oems.append(ex)

        if not broken_oems:
            msg = "Kein neu installierter OEM-Treiber zum Deinstallieren gefunden."
            if audit_db:
                audit_db.log("ROLLBACK", "Inbox-Rollback ohne Zielpaket", entry.label, msg, "WARNING")
            return RollbackResult(success=False, summary=msg, details=msg)

        logs: list[str] = []
        removed: list[str] = []
        needs_reboot = False
        for oem in broken_oems:
            if progress_cb:
                progress_cb(f"Deinstalliere fehlerhaften Treiber {oem}...")
            rc_del, out_del, err_del = _exec(
                ["pnputil.exe", "/delete-driver", oem, "/uninstall", "/force"],
                120,
            )
            logs.append(f"[Deinstalliere {oem}] Code {rc_del}: {(err_del or out_del).strip()}".strip())
            if rc_del in (0, 3010):
                removed.append(oem)
                if rc_del == 3010:
                    needs_reboot = True

        if progress_cb:
            progress_cb("Suche geänderte Hardware (pnputil /scan-devices)...")
        rc_scan, out_scan, err_scan = _exec(["pnputil.exe", "/scan-devices"], 60)
        logs.append(f"[scan-devices] Code {rc_scan}: {(err_scan or out_scan).strip()}".strip())

        if settle_seconds > 0:
            time.sleep(settle_seconds)

        active_after = ""
        version_after = ""
        healthy = True
        problems: list[str] = []
        if entry.device_instance_id:
            try:
                st = state_fn(entry.device_instance_id)
            except Exception:
                st = None
            if st is not None:
                active_after = str(st.get("driver_name") or "").strip()
                version_after = str(st.get("driver_version") or "").strip()
                pc = int(st.get("problem_code") or 0)
                if pc in (14, 38):
                    needs_reboot = True
                elif pc != 0:
                    healthy = False
                    title, advice = CM_PROBLEM_CODES_DE.get(pc, (f"Code {pc}", "Gerätefehler nach Rollback."))
                    problems.append(f"{entry.device_instance_id}: {title} — {advice}")

        ok = len(removed) > 0 and healthy
        summary = (
            f"Fehlerhafter Treiber ({', '.join(removed)}) deinstalliert — Windows-Inbox-Treiber wieder aktiv"
            + (" (Neustart empfohlen)." if needs_reboot else ".")
            if ok
            else "Inbox-Rollback nicht vollständig abgeschlossen."
        )
        if audit_db:
            if ok:
                audit_db.mark_backup_restored(entry.backup_id)
            audit_db.log("ROLLBACK", "Inbox-Rollback ausgeführt" if ok else "Inbox-Rollback fehlgeschlagen", entry.label, "\n".join(logs), "SUCCESS" if ok else "ERROR")
        return RollbackResult(
            success=ok,
            needs_reboot=needs_reboot,
            removed_infs=removed,
            active_driver_after=active_after,
            active_version_after=version_after,
            post_rollback_healthy=healthy,
            post_rollback_problems=problems,
            summary=summary,
            details="\n".join(logs),
        )

    # --- Standardfall: Verifiziertes OEM-Backup wiederherstellen ---
    if progress_cb:
        progress_cb("Prüfe SHA-256-Integrität des gesicherten vorherigen Treibers...")
    ok_int, errs = verify_backup_integrity(entry)
    if not ok_int:
        msg = "Rollback abgebrochen — Sicherung ist beschädigt:\n" + "\n".join(errs)
        if audit_db:
            audit_db.log("ROLLBACK", "Rollback blockiert (SHA-256 Fehler)", entry.label, msg, "ERROR")
        return RollbackResult(success=False, summary="SHA-256-Integritätsprüfung fehlgeschlagen.", details=msg)

    base = Path(entry.backup_path).resolve()
    if entry.sha256_manifest:
        infs = sorted(
            (base / rel).resolve()
            for rel in entry.sha256_manifest
            if str(rel).lower().endswith(".inf") and (base / rel).resolve().is_file()
        )
    else:
        infs = sorted(base.rglob("*.inf"))
    if not infs:
        msg = f"Keine .inf-Datei in {base} gefunden."
        if audit_db:
            audit_db.log("ROLLBACK", "Rollback abgebrochen (keine INF)", entry.label, msg, "ERROR")
        return RollbackResult(success=False, summary=msg, details=msg)

    broken_oems, _act_drv, _act_ver = resolve_broken_oem_infs_for_backup(
        entry,
        current_devices=current_devices,
        device_state_fn=state_fn,
    )
    for ex in _normalize_oem_list(extra_broken_infs):
        if ex not in broken_oems:
            broken_oems.append(ex)

    logs = []
    staged_oems: set[str] = set()
    staged_list: list[str] = []
    needs_reboot = False

    # Schritt 1: Vorherigen Treiber ZUERST im DriverStore bereitstellen (Fail-Closed!)
    for inf in infs:
        if progress_cb:
            progress_cb(f"Stelle vorheriges Treiberpaket bereit ({inf.name})...")
        rc_stage, out_stage, err_stage = _exec(["pnputil.exe", "/add-driver", str(inf)], 180)
        stage_txt = (out_stage + "\n" + err_stage).strip()
        logs.append(f"[Pre-Stage {inf.name}] Code {rc_stage}: {stage_txt}".strip())
        if rc_stage not in (0, 3010):
            msg = f"Vorab-Bereitstellung von '{inf.name}' fehlgeschlagen (Code {rc_stage}) — aktueller Treiber wurde NICHT entfernt."
            if audit_db:
                audit_db.log("ROLLBACK", "Rollback abgebrochen (Pre-Stage)", entry.label, "\n".join(logs), "ERROR")
            return RollbackResult(
                success=False,
                summary=msg,
                details="\n".join(logs),
            )
        if rc_stage == 3010:
            needs_reboot = True
        for found_oem in re.findall(r"\boem\d+\.inf\b", stage_txt, re.IGNORECASE):
            low = found_oem.lower()
            if low not in staged_oems:
                staged_oems.add(low)
                staged_list.append(low)

    # Schritt 2: Fehlerhafte OEM-Pakete deinstallieren (niemals gerade gestagete Pakete löschen!)
    already_tried_remove: set[str] = set()
    removed_infs: list[str] = []
    for oem in broken_oems:
        low = oem.lower()
        if not is_valid_oem_inf(low) or low in staged_oems:
            continue
        already_tried_remove.add(low)
        if progress_cb:
            progress_cb(f"Deinstalliere fehlerhaften Treiber {low}...")
        rc_del, out_del, err_del = _exec(
            ["pnputil.exe", "/delete-driver", low, "/uninstall", "/force"],
            120,
        )
        logs.append(f"[Deinstalliere {low}] Code {rc_del}: {(err_del or out_del).strip()}".strip())
        if rc_del in (0, 3010):
            removed_infs.append(low)
            if rc_del == 3010:
                needs_reboot = True

    # Schritt 3: Vorherigen Treiber installieren & binden (+ Peel-Off bei 259 durch konkurrierende OEM-Version)
    installed_infs: list[str] = []
    install_ok = False
    for attempt in range(3):
        installed_infs = []
        attempt_codes: list[int] = []
        for inf in infs:
            if progress_cb:
                progress_cb(f"Installiere vorherigen Treiber ({inf.name})...")
            rc_inst, out_inst, err_inst = _exec(
                ["pnputil.exe", "/add-driver", str(inf), "/install"],
                180,
            )
            inst_txt = (out_inst + "\n" + err_inst).strip()
            logs.append(f"[Install {inf.name} #{attempt + 1}] Code {rc_inst}: {inst_txt}".strip())
            attempt_codes.append(rc_inst)
            if rc_inst in (0, 3010):
                installed_infs.append(inf.name)
                if rc_inst == 3010:
                    needs_reboot = True

        rc_scan, out_scan, err_scan = _exec(["pnputil.exe", "/scan-devices"], 60)
        logs.append(f"[scan-devices #{attempt + 1}] Code {rc_scan}: {(err_scan or out_scan).strip()}".strip())

        if attempt_codes and all(c in (0, 3010) for c in attempt_codes):
            install_ok = True
            break

        if 259 in attempt_codes and entry.device_instance_id:
            try:
                live_now = state_fn(entry.device_instance_id)
            except Exception:
                live_now = None
            if live_now is not None:
                live_oem = str(live_now.get("driver_name") or "").strip().lower()
                live_ver = str(live_now.get("driver_version") or "").strip()
                live_pc = int(live_now.get("problem_code") or 0)
                if entry.driver_version and live_ver and live_ver.lower() == entry.driver_version.strip().lower() and live_pc in (0, 14, 38):
                    install_ok = True
                    installed_infs = [inf.name for inf in infs]
                    break
                if (
                    is_valid_oem_inf(live_oem)
                    and live_oem not in staged_oems
                    and live_oem not in already_tried_remove
                    and attempt < 2
                ):
                    already_tried_remove.add(live_oem)
                    if progress_cb:
                        progress_cb(f"Entferne konkurrierendes OEM-Paket {live_oem}...")
                    rc_peel, out_peel, err_peel = _exec(
                        ["pnputil.exe", "/delete-driver", live_oem, "/uninstall", "/force"],
                        120,
                    )
                    logs.append(f"[Peel-Off {live_oem}] Code {rc_peel}: {(err_peel or out_peel).strip()}".strip())
                    if rc_peel in (0, 3010):
                        removed_infs.append(live_oem)
                        if rc_peel == 3010:
                            needs_reboot = True
                    continue
        break

    # Schritt 4: Post-Rollback Geräteprüfung
    if settle_seconds > 0:
        time.sleep(settle_seconds)

    active_after = ""
    version_after = ""
    healthy = True
    problems: list[str] = []
    if entry.device_instance_id:
        try:
            final_st = state_fn(entry.device_instance_id)
        except Exception:
            final_st = None
        if final_st is not None:
            active_after = str(final_st.get("driver_name") or "").strip()
            version_after = str(final_st.get("driver_version") or "").strip()
            pc = int(final_st.get("problem_code") or 0)
            if pc in (14, 38):
                needs_reboot = True
            elif pc != 0:
                healthy = False
                title, advice = CM_PROBLEM_CODES_DE.get(pc, (f"Code {pc}", "Gerätefehler nach Rollback."))
                problems.append(f"{entry.device_instance_id}: {title} — {advice}")

    all_ok = install_ok and healthy
    if all_ok:
        rem_txt = f" ({', '.join(removed_infs)} deinstalliert)" if removed_infs else ""
        ver_txt = f" v{entry.driver_version}" if entry.driver_version else ""
        summary = (
            f"Vorheriger Treiber{ver_txt} erfolgreich wiederhergestellt{rem_txt}"
            + (" (Neustart empfohlen)." if needs_reboot else ".")
        )
    elif not install_ok:
        summary = "Wiederherstellung des vorherigen Treibers fehlgeschlagen."
    else:
        summary = "Vorheriger Treiber wiederhergestellt, Gerät meldet jedoch noch einen Fehlercode."

    if audit_db:
        if all_ok:
            audit_db.mark_backup_restored(entry.backup_id)
        audit_db.log(
            "ROLLBACK",
            "Treiber-Rollback ausgeführt" if all_ok else "Treiber-Rollback fehlgeschlagen",
            entry.label,
            "\n".join(logs),
            "SUCCESS" if all_ok else "ERROR",
        )

    return RollbackResult(
        success=all_ok,
        needs_reboot=needs_reboot,
        removed_infs=removed_infs,
        staged_infs=staged_list,
        installed_infs=installed_infs,
        active_driver_after=active_after,
        active_version_after=version_after,
        post_rollback_healthy=healthy,
        post_rollback_problems=problems,
        summary=summary,
        details="\n".join(logs),
    )


def delete_backup_entry(
    entry: BackupEntry,
    audit_db: Optional[AuditDatabase] = None,
) -> tuple[bool, str]:
    """Löscht eine Treiber-Sicherung sicher (nur innerhalb des Backups-Tresors) inkl. DB-Eintrag."""
    if entry.backup_path:
        try:
            target = Path(entry.backup_path).resolve()
            allowed_roots = (
                get_backup_dir().resolve(),
                (get_data_root() / "backups").resolve(),
            )
            inside = any(target != root and target.is_relative_to(root) for root in allowed_roots)
        except (OSError, ValueError) as exc:
            return False, f"Ungültiger Sicherungspfad: {exc}"

        if not inside:
            return False, (
                f"Sicherheitsabbruch: Pfad '{entry.backup_path}' liegt außerhalb des Sicherungs-Tresors."
            )

        if target.exists():
            try:
                shutil.rmtree(target)
            except OSError as exc:
                return False, f"Sicherungsordner konnte nicht gelöscht werden: {exc}"

    if audit_db is not None:
        audit_db.delete_backup_record(entry.backup_id)
        audit_db.log("BACKUP", "Sicherung gelöscht", entry.label, entry.backup_path or entry.backup_id, "INFO")

    return True, f"Sicherung '{entry.label}' wurde entfernt."
