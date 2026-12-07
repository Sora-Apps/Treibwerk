"""Sicherungs-Tresor: Windows-Wiederherstellungspunkte, Treiber-Backups, Quarantäne & Notfall-Rollback."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import uuid
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from treibwerk.config import get_backup_dir
from treibwerk.core.scanner import SystemInventory
from treibwerk.models import BackupEntry, DeviceInfo, DriverPackage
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


def _write_emergency_rollback_script(backup_dir: Path, inf_relative_paths: list[str], label: str) -> Path:
    """Erstellt ein eigenständiges PowerShell-Notfallskript (auch im Windows Abgesicherten Modus nutzbar)."""
    script_path = backup_dir / "EmergencyRollback.ps1"
    safe_label = (label or "").replace("\r", " ").replace("\n", " ").strip()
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
    if inf_relative_paths:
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
