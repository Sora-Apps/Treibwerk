"""Transaktionaler Schutzschild-Installer mit automatischem Backup, Wiederherstellungspunkt & Rollback-Watchdog.

Sicherheitskette bei JEDER Installation:
1. Harte WHQL- & 10-Punkte-PreFlight-Sperre (unverifizierte / nicht-WHQL Pakete werden ABGEWIESEN!)
2. Automatischer Windows-Systemwiederherstellungspunkt vor Änderungen
3. Automatisches SHA-256-verifiziertes Backup des aktuell installierten Treibers (+ Notfall-Rollback-Skript)
4. Kontrollierte Installation via offiziellem pnputil /add-driver ... /install oder WUA COM
5. Sofortiger Post-Install-Gerätegesundheitstest (ConfigManager ProblemCode == 0?)
6. Rollback-Funktion & Watchdog: Bei Fehlercode oder ausbleibender Benutzerbestätigung -> Sofort-Rollback!
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from treibwerk.config import CM_PROBLEM_CODES_DE, get_staging_dir
from treibwerk.core.amd_adrenalin import (
    AMD_REBOOT_EXIT_CODES,
    AMD_SUCCESS_EXIT_CODES,
    AmdAdrenalinOptions,
    apply_amd_post_install_tweaks,
    build_amd_setup_args,
    extract_amd_package,
    find_amd_driver_infs,
    find_amd_setup_exe,
    install_amd_driver_only_infs,
    is_amd_chipset_candidate,
    is_amd_web_installer,
)
from treibwerk.core.monitor_color import extract_monitor_pnp_ids, install_official_monitor_icm_profiles
from treibwerk.core.nvidia_cleanstall import (
    NvidiaCleanstallOptions,
    apply_nvidia_post_install_tweaks,
    build_nvidia_setup_args,
    prepare_clean_nvidia_package,
)
from treibwerk.core.backup_vault import (
    backup_single_driver,
    create_inbox_fallback_record,
    create_system_restore_point,
    is_valid_oem_inf,
    record_backup_replacement,
    restore_backup,
    rollback_to_backup,
    verify_backup_integrity,
)
from treibwerk.core.scanner import (
    query_device_active_driver,
    scan_oem_driver_packages,
    scan_problem_devices_map,
)
from treibwerk.core.preflight_verifier import (
    _expand_compressed_file_to_dir,
    _find_file_case_insensitive,
    _is_compressed_driver_file,
    _is_ms_signed_redistributable_helper,
)
from treibwerk.core.vendor_drivers import verify_vendor_installer_exe
from treibwerk.core.whql_crypto import verify_driver_package_whql
from treibwerk.models import (
    BackupEntry,
    DeviceInfo,
    PreFlightReport,
    QueuedDriverDownload,
    TransferProgress,
    UpdateCandidate,
)
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.inf_parser import parse_version_tuple
from treibwerk.utils.win_process import is_admin, run_cmd, run_powershell_json


@dataclass
class InstallSessionResult:
    """Ergebnis einer geschützten Treiberinstallation inkl. Rollback-Referenzen."""
    success: bool
    needs_reboot: bool = False
    summary: str = ""
    details: str = ""
    restore_point_created: bool = False
    restore_point_message: str = ""
    pre_install_backups: list[BackupEntry] = field(default_factory=list)
    affected_device_ids: list[str] = field(default_factory=list)
    post_install_healthy: bool = True
    post_install_problems: list[str] = field(default_factory=list)
    watchdog_recommended: bool = True
    rolled_back: bool = False
    installed_update_ids: list[str] = field(default_factory=list)
    installed_oem_infs: list[str] = field(default_factory=list)


def _select_printer_model_and_port(report: PreFlightReport) -> tuple[str, str]:
    """Ermittelt aus PreFlightReport den exakten Druckertreiber-Modellnamen und Portnamen."""
    parsed = report.parsed_inf
    if not parsed or not parsed.models:
        return "", ""

    def _norm_hwid(val: str) -> str:
        s = (val or "").strip().upper()
        for prefix in ("USBPRINT\\", "WSDPRINT\\", "LPTENUM\\", "PSA_"):
            if s.startswith(prefix):
                s = s[len(prefix):]
        return s

    dev_hwids_norm: set[str] = set()
    port_name = ""
    for dev in (report.matched_devices or []):
        for h in (dev.hardware_ids + dev.compatible_ids):
            nh = _norm_hwid(h)
            if nh:
                dev_hwids_norm.add(nh)
        inst = (dev.instance_id or "").strip()
        if not port_name and inst.upper().startswith("SWD\\PRINTENUM\\"):
            tail = inst[len("SWD\\PRINTENUM\\"):].strip()
            if tail and not tail.upper().startswith("LOCALPRINTQUEUE"):
                port_name = tail

    if dev_hwids_norm:
        for desc, hwid in parsed.models:
            if _norm_hwid(hwid) in dev_hwids_norm and desc.strip():
                return desc.strip(), port_name

    for desc, _hwid in parsed.models:
        if desc.strip():
            return desc.strip(), port_name
    return "", port_name


def bind_installed_printer_driver(
    report: PreFlightReport,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> tuple[bool, str]:
    """Registriert einen frisch gestagten Druckertreiber im Spooler und stellt IPP-/WSD-Warteschlangen um."""
    if not report.parsed_inf or (report.parsed_inf.inf_class or "").strip().lower() != "printer":
        return False, "Kein Drucker-Treiberpaket."

    driver_name, port_name = _select_printer_model_and_port(report)
    if not driver_name:
        return False, "Kein eindeutiger Druckermodell-Name in der INF-Datei gefunden."

    if progress_cb:
        progress_cb(f"Richte Druckertreiber '{driver_name}' im Windows-Spooler ein...")

    # Modellkern für Namens-Fallback (z.B. 'MFC-J4420DW' aus 'Brother MFC-J4420DW Printer'; Hersteller-Token vermeiden)
    skip_words = {"printer", "series", "class", "driver", "print", "mfp", "inkjet", "laser"}
    tokens = [t for t in re.split(r"[\s_]+", driver_name) if t and t.lower() not in skip_words]
    digit_tokens = [t for t in tokens if any(ch.isdigit() for ch in t) and len(t) >= 4]
    if digit_tokens:
        model_core = max(digit_tokens, key=len)
    elif len(tokens) > 1:
        model_core = max(tokens[1:], key=len)
    else:
        model_core = tokens[0] if tokens else driver_name

    payload_b64 = base64.b64encode(
        json.dumps(
            {
                "driver_name": driver_name,
                "port_name": port_name,
                "model_core": model_core,
            },
            ensure_ascii=False,
        ).encode("utf-8")
    ).decode("ascii")

    script = rf"""
$cfg = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{payload_b64}')) | ConvertFrom-Json
$drv = [string]$cfg.driver_name
$port = [string]$cfg.port_name
$core = [string]$cfg.model_core
$updated = @()
Add-PrinterDriver -Name $drv -ErrorAction Stop
$printers = @(Get-Printer -ErrorAction SilentlyContinue)
$portMatches = @($printers | Where-Object {{ $port -and ([string]$_.PortName -ieq $port) }})
$targets = if ($portMatches.Count -gt 0) {{ $portMatches }} else {{
    @($printers | Where-Object {{
        $isGen = ([string]$_.DriverName -like '*IPP Class Driver*' -or [string]$_.DriverName -like '*Point and Print*')
        $hasCore = ($core -and $core.Length -ge 4 -and ([string]$_.Name).IndexOf($core, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        $isGen -and $hasCore
    }})
}}
foreach ($p in $targets) {{
    if ([string]$p.DriverName -ine $drv) {{
        Set-Printer -Name $p.Name -DriverName $drv -ErrorAction Stop
        $updated += [string]$p.Name
    }}
}}
@{{ ok = $true; driver = $drv; updated = $updated }} | ConvertTo-Json -Depth 3
"""
    rc, data, err = run_powershell_json(script, timeout=60)
    if rc != 0 or not isinstance(data, dict) or not data.get("ok"):
        return False, f"Drucker-Spooler-Anbindung fehlgeschlagen: {err or 'Unbekannter Fehler'}"

    updated_queues = data.get("updated") or []
    if isinstance(updated_queues, str):
        updated_queues = [updated_queues]
    if updated_queues:
        return True, f"Druckertreiber '{driver_name}' aktiviert für: {', '.join(updated_queues)}."
    return True, f"Druckertreiber '{driver_name}' im Windows Print Spooler registriert."


def install_verified_inf_package(
    report: PreFlightReport,
    *,
    system_devices: Optional[list[DeviceInfo]] = None,
    create_restore_point: bool = True,
    backup_existing: bool = True,
    audit_db: Optional[AuditDatabase] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> InstallSessionResult:
    """Installiert ein durch den 10-Punkte-Treiberprüfer freigegebenes WHQL-Treiberpaket mit vollem Schutzschild."""
    res = InstallSessionResult(success=False)

    # --- GATE 1: STRIKTE WHQL- & PREFLIGHT-SPERRE ---
    if not report.whql_passed:
        res.summary = "INSTALLATION BLOCKIERT: Treiber ist nicht WHQL-zertifiziert!"
        res.details = "Treibwerk verweigert die Installation nicht-WHQL-geprüfter Treiber."
        if audit_db:
            audit_db.log("INSTALL", "Blockiert (Kein WHQL)", report.inf_path, res.summary, "ERROR")
        return res

    if not report.overall_safe_to_install:
        res.summary = "INSTALLATION BLOCKIERT: Pre-Flight-Sicherheitsprüfung fehlgeschlagen!"
        res.details = report.verdict_summary
        if audit_db:
            audit_db.log("INSTALL", "Blockiert (Pre-Flight FAIL)", report.inf_path, res.details, "ERROR")
        return res

    if not is_admin():
        res.summary = "Administratorrechte erforderlich."
        res.details = "Bitte starten Sie Treibwerk als Administrator, um Treiber sicher zu installieren."
        return res

    inf_path = Path(report.inf_path)
    if not inf_path.is_file():
        res.summary = f"INF-Datei nicht mehr vorhanden: {inf_path}"
        return res

    # TOCTOU-Schutz: Katalog-Signatur, INF & Paket-Binaries unmittelbar vor Installation erneut prüfen (fail-closed)
    if not report.whql_info or not report.whql_info.catalog_path:
        res.summary = "INSTALLATION BLOCKIERT: Keine verifizierte WHQL-Katalogreferenz vorhanden!"
        if audit_db:
            audit_db.log("INSTALL", "Blockiert (TOCTOU Katalog fehlt)", inf_path.name, res.summary, "ERROR")
        return res

    cat_p = Path(report.whql_info.catalog_path)
    if not cat_p.is_file():
        res.summary = f"INSTALLATION BLOCKIERT: Katalogdatei nicht mehr vorhanden ({cat_p.name})!"
        if audit_db:
            audit_db.log("INSTALL", "Blockiert (TOCTOU Katalog fehlt)", inf_path.name, res.summary, "ERROR")
        return res

    # --- SMART-EXTRACT: Offizielle WHQL-Monitor-Farbprofile (.icm) ohne OEM-Bloatware ---
    if report.companion_bloatware_stripped and report.monitor_icm_only_files:
        icm_paths = [Path(p) for p in report.monitor_icm_only_files]
        missing_icms = [p.name for p in icm_paths if not p.is_file()]
        if missing_icms:
            res.summary = f"INSTALLATION BLOCKIERT: Geprüfte Farbprofil-Datei fehlt ({', '.join(missing_icms)})!"
            if audit_db:
                audit_db.log("INSTALL", "Blockiert (TOCTOU ICM fehlt)", inf_path.name, res.summary, "ERROR")
            return res

        recheck_icm = verify_driver_package_whql(cat_p, [inf_path, *icm_paths])
        if not recheck_icm.is_whql_certified:
            res.summary = f"INSTALLATION BLOCKIERT: Erneute WHQL-Prüfung fehlgeschlagen ({recheck_icm.status_message})"
            if audit_db:
                audit_db.log("INSTALL", "Blockiert (TOCTOU WHQL ICM)", inf_path.name, res.summary, "ERROR")
            return res

        pnp_inputs: list[str] = []
        for dev in (report.matched_devices or []):
            if dev.instance_id:
                pnp_inputs.append(dev.instance_id)
            pnp_inputs.extend(dev.hardware_ids or [])
        if report.parsed_inf and report.parsed_inf.hardware_ids:
            pnp_inputs.extend(report.parsed_inf.hardware_ids)
        target_pnps = extract_monitor_pnp_ids(pnp_inputs)
        pref_order = list(report.parsed_inf.icm_profiles) if report.parsed_inf else None

        if progress_cb:
            progress_cb(f"Aktiviere {len(icm_paths)} offizielle(s) WHQL-Farbprofil(e) ohne Begleitsoftware...")
        ok_icm, icm_msg, icm_meta = install_official_monitor_icm_profiles(
            icm_paths,
            target_pnp_ids=target_pnps or None,
            preferred_order=pref_order,
        )
        if not ok_icm:
            res.success = False
            res.summary = f"Monitor-Farbprofil-Aktivierung fehlgeschlagen: {icm_msg}"
            if audit_db:
                audit_db.log("INSTALL", "Monitor-Farbprofil fehlgeschlagen", inf_path.name, res.summary, "ERROR")
            return res

        res.success = True
        res.needs_reboot = False
        res.watchdog_recommended = False
        res.post_install_healthy = True
        res.summary = icm_msg
        skipped_str = ", ".join(report.stripped_bloatware_files) if report.stripped_bloatware_files else "Keine"
        installed_profs = [str(p) for p in (icm_meta.get("installed_profiles") or [])]
        def_prof = str(icm_meta.get("default_profile") or "")
        res.details = (
            f"Smart-Extract aus WHQL-Paket '{inf_path.name}'\n"
            f"Installierte Profile: {', '.join(installed_profs) or '-'}\n"
            f"Aktives Standardprofil: {def_prof or '-'}\n"
            f"Übersprungene Begleitsoftware (nicht installiert): {skipped_str}"
        )
        if audit_db is not None:
            meta_pnps = [str(p) for p in (icm_meta.get("pnp_ids") or []) if p]
            for pnp in (meta_pnps or sorted(target_pnps)):
                audit_db.record_applied_monitor_icm_package(
                    pnp,
                    version=report.parsed_inf.driver_version if report.parsed_inf else "",
                    driver_date=report.parsed_inf.driver_date if report.parsed_inf else "",
                    profiles=installed_profs,
                    default_profile=def_prof,
                    title=inf_path.name,
                )
            audit_db.log("INSTALL", "Smart-Extract Monitor-Farbprofile installiert", inf_path.name, res.summary, "SUCCESS")
            audit_db.log("COLOR_PROFILE", "WHQL_SMART_EXTRACT_ICM", ", ".join(meta_pnps or sorted(target_pnps)), res.details, "INFO")
        return res

    recheck_files: list[Path] = [inf_path]
    seen_recheck = {str(inf_path.resolve()).lower()}
    for pe_res in (report.pe_results or []):
        bp = Path(pe_res.file_path)
        if not bp.is_file():
            res.summary = f"INSTALLATION BLOCKIERT: Geprüfte Binärdatei fehlt ({bp.name})!"
            if audit_db:
                audit_db.log("INSTALL", "Blockiert (TOCTOU Datei fehlt)", inf_path.name, res.summary, "ERROR")
            return res
        key = str(bp.resolve()).lower()
        if key not in seen_recheck:
            seen_recheck.add(key)
            recheck_files.append(bp)
    if report.parsed_inf and report.parsed_inf.referenced_files:
        pkg_dir = inf_path.parent
        for rf in report.parsed_inf.referenced_files:
            if not rf:
                continue
            bp = _find_file_case_insensitive(pkg_dir, rf)
            if bp is not None and bp.is_file():
                key = str(bp.resolve()).lower()
                if key not in seen_recheck:
                    seen_recheck.add(key)
                    recheck_files.append(bp)
    if len(recheck_files) == 1 and len(list(inf_path.parent.glob("*.inf"))) <= 1:
        for bp in sorted(inf_path.parent.rglob("*")):
            if bp.is_file() and bp.suffix.lower() in (".sys", ".dll", ".exe"):
                if _is_ms_signed_redistributable_helper(bp):
                    continue
                key = str(bp.resolve()).lower()
                if key not in seen_recheck:
                    seen_recheck.add(key)
                    recheck_files.append(bp)

    toctou_exp_dir: Optional[Path] = None
    try:
        comp_indices = [i for i, fp in enumerate(recheck_files) if _is_compressed_driver_file(fp)]
        if comp_indices:
            stg_root = get_staging_dir()
            stg_root.mkdir(parents=True, exist_ok=True)
            toctou_exp_dir = Path(tempfile.mkdtemp(prefix="tw_toctou_", dir=str(stg_root)))
            for idx_pos in comp_indices:
                exp_p = _expand_compressed_file_to_dir(recheck_files[idx_pos], toctou_exp_dir / str(idx_pos))
                if exp_p is not None:
                    recheck_files[idx_pos] = exp_p
        recheck = verify_driver_package_whql(cat_p, recheck_files)
    finally:
        if toctou_exp_dir is not None:
            shutil.rmtree(toctou_exp_dir, ignore_errors=True)
    if not recheck.is_whql_certified:
        res.summary = f"INSTALLATION BLOCKIERT: Erneute WHQL-Prüfung fehlgeschlagen ({recheck.status_message})"
        if audit_db:
            audit_db.log("INSTALL", "Blockiert (TOCTOU WHQL)", inf_path.name, res.summary, "ERROR")
        return res

    # --- GATE 2: WINDOWS-SYSTEMWIEDERHERSTELLUNGSPUNKT ---
    if create_restore_point:
        if progress_cb:
            progress_cb("Schritt 1/4: Erstelle Windows-Systemwiederherstellungspunkt...")
        rp_ok, rp_msg = create_system_restore_point(
            f"Treibwerk vor {inf_path.name}",
            audit_db=audit_db,
        )
        res.restore_point_created = rp_ok
        res.restore_point_message = rp_msg

    # Betroffene Geräte-IDs immer erfassen (auch ohne Backup)
    for dev in report.matched_devices:
        if dev.instance_id and dev.instance_id not in res.affected_device_ids:
            res.affected_device_ids.append(dev.instance_id)

    # --- GATE 3: AUTOMATISCHES BACKUP DER AKTUELLEN TREIBER ---
    if backup_existing and report.matched_devices:
        if progress_cb:
            progress_cb("Schritt 2/4: Sichere aktuell installierte Treiber im Tresor (mit SHA-256)...")
        backed_infs: set[str] = set()
        for dev in report.matched_devices:
            if dev.driver_name and dev.driver_name.lower().startswith("oem"):
                if dev.driver_name.lower() in backed_infs:
                    continue
                backed_infs.add(dev.driver_name.lower())
                try:
                    bkp = backup_single_driver(
                        dev.driver_name,
                        backup_type="PRE_INSTALL_AUTO",
                        label=f"Vor Update: {dev.description} ({dev.driver_name})",
                        device=dev,
                        audit_db=audit_db,
                    )
                    res.pre_install_backups.append(bkp)
                except Exception as exc:
                    res.summary = f"Sicherheitsabbruch: Aktueller Treiber '{dev.driver_name}' konnte nicht gesichert werden!"
                    res.details = str(exc)
                    if audit_db:
                        audit_db.log("INSTALL", "Abbruch (Backup fehlgeschlagen)", dev.driver_name, str(exc), "ERROR")
                    return res
            elif dev.driver_name:
                bkp = create_inbox_fallback_record(
                    dev,
                    label=f"Vor Update (Inbox): {dev.description} ({dev.driver_name})",
                    audit_db=audit_db,
                )
                res.pre_install_backups.append(bkp)

    if system_devices is not None:
        before_problems = {
            d.instance_id.upper(): (d.problem_code, d.problem_status)
            for d in system_devices
            if d.instance_id and d.problem_code
        }
    else:
        before_problems = scan_problem_devices_map()

    # --- SCHRITT 3: OFFIZIELLE INSTALLATION VIA PNPUTIL ---
    if progress_cb:
        progress_cb(f"Schritt 3/4: Installiere WHQL-geprüften Treiber '{inf_path.name}' via Windows PnP...")
    rc, stdout, stderr = run_cmd(["pnputil.exe", "/add-driver", str(inf_path), "/install"], timeout=240)
    res.details = (stdout + "\n" + stderr).strip()
    res.installed_oem_infs = sorted(set(re.findall(r"\boem\d+\.inf\b", res.details, re.IGNORECASE)))

    is_printer_pkg = bool(
        report.parsed_inf and (report.parsed_inf.inf_class or "").strip().lower() == "printer"
    )
    printer_bound = False

    if rc == 259:
        if is_printer_pkg:
            # WSD-/IPP-Drucker melden bei pnputil /install häufig Code 259, obwohl das Paket im DriverStore gestaged ist
            rc2, out2, err2 = run_cmd(["pnputil.exe", "/add-driver", str(inf_path)], timeout=120)
            extra_txt = (out2 + "\n" + err2).strip()
            if extra_txt:
                res.details = (res.details + "\n" + extra_txt).strip()
                extra_oems = re.findall(r"\boem\d+\.inf\b", extra_txt, re.IGNORECASE)
                res.installed_oem_infs = sorted({*res.installed_oem_infs, *extra_oems})
            if rc2 in (0, 3010):
                p_ok, p_msg = bind_installed_printer_driver(report, progress_cb=progress_cb)
                if p_ok:
                    printer_bound = True
                    res.details = (res.details + "\n" + p_msg).strip()
                    rc = rc2
        if rc == 259:
            res.success = False
            res.summary = (
                f"Kein Gerät aktualisiert (Code 259): '{inf_path.name}' ist bereits aktuell oder passt zu keinem Gerät."
            )
            if audit_db:
                audit_db.log("INSTALL", "Nicht angewendet (Code 259)", inf_path.name, res.details[:500], "WARNING")
            return res

    if rc not in (0, 3010):
        res.success = False
        res.summary = f"Windows PnP-Installation fehlgeschlagen (Exit-Code {rc})."
        if audit_db:
            audit_db.log("INSTALL", "Installation fehlgeschlagen", inf_path.name, res.details[:500], "ERROR")
        return res

    if is_printer_pkg and not printer_bound:
        p_ok, p_msg = bind_installed_printer_driver(report, progress_cb=progress_cb)
        if p_msg:
            prefix = "" if p_ok else "Hinweis Spooler-Anbindung: "
            res.details = (res.details + "\n" + prefix + p_msg).strip()

    res.needs_reboot = rc == 3010
    res.success = True
    _link_backups_with_installed_driver(
        res,
        installed_title=inf_path.name,
        installed_version=report.parsed_inf.driver_version if report.parsed_inf else "",
        audit_db=audit_db,
    )

    # --- SCHRITT 4: SOFORTIGER POST-INSTALL-GESUNDHEITSTEST ---
    if progress_cb:
        progress_cb("Schritt 4/4: Führe sofortigen Geräte-Stabilitätstest (ConfigManager) durch...")
    time.sleep(1.5)  # Windows PnP kurz Zeit geben, den Treiber zu starten
    healthy, problems = verify_post_install_health(res.affected_device_ids, baseline_problems=before_problems)
    res.post_install_healthy = healthy
    res.post_install_problems = problems

    if not healthy:
        res.summary = (
            "WARNUNG: Nach der Installation meldet ein Zielgerät einen Fehlercode! "
            "Automatischer Rollback wird dringend empfohlen."
        )
        if audit_db:
            audit_db.log("INSTALL", "Post-Install-Fehler erkannt", inf_path.name, "; ".join(problems), "WARNING")
    elif res.needs_reboot:
        res.summary = f"WHQL-Treiber '{inf_path.name}' erfolgreich installiert (Windows-Neustart erforderlich)."
        if audit_db:
            audit_db.log("INSTALL", "WHQL-Treiber installiert (Neustart)", inf_path.name, res.summary, "SUCCESS")
    else:
        res.summary = f"WHQL-Treiber '{inf_path.name}' erfolgreich installiert & Live-Gesundheitstest bestanden!"
        if audit_db:
            audit_db.log("INSTALL", "WHQL-Treiber installiert & verifiziert", inf_path.name, res.summary, "SUCCESS")

    return res


def install_wua_update(
    candidate: UpdateCandidate,
    matched_device: Optional[DeviceInfo] = None,
    *,
    system_devices: Optional[list[DeviceInfo]] = None,
    create_restore_point: bool = True,
    backup_existing: bool = True,
    audit_db: Optional[AuditDatabase] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> InstallSessionResult:
    """Installiert ein offizielles WHQL-Update über Windows Update Agent (WUA COM) mit Schutzschild."""
    res = InstallSessionResult(success=False)

    if not is_admin():
        res.summary = "Administratorrechte erforderlich."
        return res

    if create_restore_point:
        if progress_cb:
            progress_cb("Schritt 1/4: Erstelle Windows-Systemwiederherstellungspunkt...")
        rp_ok, rp_msg = create_system_restore_point(
            f"Treibwerk vor WUA-Update {candidate.device_name or candidate.title[:40]}",
            audit_db=audit_db,
        )
        res.restore_point_created = rp_ok
        res.restore_point_message = rp_msg

    if matched_device and matched_device.instance_id:
        res.affected_device_ids.append(matched_device.instance_id)

    if backup_existing and matched_device:
        if matched_device.driver_name.lower().startswith("oem"):
            if progress_cb:
                progress_cb(f"Schritt 2/4: Sichere aktuellen Treiber '{matched_device.driver_name}' im Tresor...")
            try:
                bkp = backup_single_driver(
                    matched_device.driver_name,
                    backup_type="PRE_INSTALL_AUTO",
                    label=f"Vor WUA-Update: {matched_device.description}",
                    device=matched_device,
                    audit_db=audit_db,
                )
                res.pre_install_backups.append(bkp)
            except Exception as exc:
                res.summary = f"Sicherheitsabbruch: Aktueller Treiber konnte nicht gesichert werden: {exc}"
                return res
        elif matched_device.driver_name:
            bkp = create_inbox_fallback_record(
                matched_device,
                label=f"Vor WUA-Update (Inbox): {matched_device.description}",
                audit_db=audit_db,
            )
            res.pre_install_backups.append(bkp)

    if progress_cb:
        progress_cb(f"Schritt 3/4: Lade & installiere offizielles Windows Update '{candidate.title}'...")

    raw_uid = (candidate.update_id or "").strip()
    if not re.fullmatch(r"[0-9A-Za-z._-]{1,80}", raw_uid):
        res.summary = f"Ungültige Windows-Update-ID blockiert: {raw_uid!r}"
        if audit_db:
            audit_db.log("INSTALL", "Ungültige Update-ID blockiert", candidate.title, res.summary, "ERROR")
        return res

    if system_devices is not None:
        before_problems = {
            d.instance_id.upper(): (d.problem_code, d.problem_status)
            for d in system_devices
            if d.instance_id and d.problem_code
        }
    else:
        before_problems = scan_problem_devices_map()
    try:
        before_oems = {p.published_name.lower() for p in scan_oem_driver_packages() if p.published_name}
    except Exception:
        before_oems = set()

    script = rf"""
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$res = $searcher.Search("IsInstalled=0 and Type='Driver'")
$coll = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $res.Updates) {{
    if ($u.Identity.UpdateID -eq '{raw_uid}') {{
        if (-not $u.EulaAccepted) {{ $u.AcceptEula() }}
        $coll.Add($u) | Out-Null
        break
    }}
}}
if ($coll.Count -eq 0) {{
    @{{ ok = $false; message = 'Update-ID nicht mehr in Windows Update gefunden.' }} | ConvertTo-Json
    exit 0
}}
$downloader = $session.CreateUpdateDownloader()
$downloader.Updates = $coll
$dlRes = $downloader.Download()
if ($dlRes.ResultCode -ne 2 -and $dlRes.ResultCode -ne 3) {{
    @{{ ok = $false; message = "WUA Download fehlgeschlagen (Code $($dlRes.ResultCode))." }} | ConvertTo-Json
    exit 0
}}
$installer = $session.CreateUpdateInstaller()
$installer.Updates = $coll
$inRes = $installer.Install()
@{{
    ok = ($inRes.ResultCode -eq 2 -or $inRes.ResultCode -eq 3)
    result_code = [int]$inRes.ResultCode
    reboot_required = [bool]$inRes.RebootRequired
    message = "WUA Installation abgeschlossen (ResultCode=$($inRes.ResultCode))."
}} | ConvertTo-Json
"""
    rc, data, err = run_powershell_json(script, timeout=360)
    if rc != 0 or not isinstance(data, dict) or not data.get("ok"):
        res.summary = (data.get("message") if isinstance(data, dict) else None) or err or "Windows Update-Installation fehlgeschlagen."
        if audit_db:
            audit_db.log("INSTALL", "Windows Update fehlgeschlagen", candidate.title, res.summary, "ERROR")
        return res

    res.success = True
    res.needs_reboot = bool(data.get("reboot_required", False))
    res.details = str(data.get("message", ""))
    try:
        after_oems = {p.published_name.lower() for p in scan_oem_driver_packages() if p.published_name}
        res.installed_oem_infs = sorted(after_oems - before_oems)
    except Exception:
        pass
    _link_backups_with_installed_driver(
        res,
        installed_title=candidate.title,
        installed_version=candidate.new_version,
        audit_db=audit_db,
    )

    if progress_cb:
        progress_cb("Schritt 4/4: Prüfe Gerätegesundheit nach Windows Update...")
    time.sleep(1.5)
    healthy, problems = verify_post_install_health(res.affected_device_ids, baseline_problems=before_problems)
    res.post_install_healthy = healthy
    res.post_install_problems = problems
    if not healthy:
        res.summary = (
            f"Warnung nach Windows Update '{candidate.title}': Ein Gerät meldet einen Fehlercode — "
            "Rollback empfohlen!"
        )
        if audit_db:
            audit_db.log("INSTALL", "Post-Install-Fehler (Windows Update)", candidate.title, "; ".join(problems), "WARNING")
    else:
        res.summary = (
            f"WHQL-Update '{candidate.title}' erfolgreich installiert"
            + (" (Neustart erforderlich)." if res.needs_reboot else " & verifiziert!")
        )
        if audit_db:
            audit_db.log("INSTALL", "Windows Update WHQL-Treiber installiert", candidate.title, res.summary, "SUCCESS")
    return res


def verify_post_install_health(
    affected_device_ids: list[str],
    baseline_problems: Optional[dict[str, tuple[int, str]]] = None,
) -> tuple[bool, list[str]]:
    """Prüft nach einer Installation, ob ein betroffenes Gerät einen ConfigManager-Fehlercode meldet."""
    problem_map = scan_problem_devices_map()
    if not problem_map:
        return True, []

    # Harmlose/transiente Codes: 0=OK, 14=Neustart nötig, 21=Entfernung läuft, 22=Deaktiviert, 38=Neustart nötig, 45=Getrennt, 56=Klassenconfig läuft
    ignorable_codes = {0, 14, 21, 22, 38, 45, 56}
    problems: list[str] = []
    targets = {d.upper() for d in affected_device_ids if d}
    for inst_id, (code, _pstat) in problem_map.items():
        if code in ignorable_codes:
            continue
        if baseline_problems is not None:
            prev = baseline_problems.get(inst_id)
            if prev is not None and prev[0] == code:
                continue
        if not targets or inst_id in targets:
            title, advice = CM_PROBLEM_CODES_DE.get(code, (f"Code {code}", "Unbekannter Gerätefehler."))
            problems.append(f"{inst_id}: {title} — {advice}")
    return (len(problems) == 0), problems


def _link_backups_with_installed_driver(
    res: InstallSessionResult,
    *,
    installed_title: str = "",
    installed_version: str = "",
    audit_db: Optional[AuditDatabase] = None,
) -> None:
    """Verknüpft vorab erstellte Backups mit dem neu installierten OEM-Treiber für jederzeitigen Rollback."""
    if not res.pre_install_backups:
        return
    for bkp in res.pre_install_backups:
        cand_infs: list[str] = [
            x.lower() for x in (res.installed_oem_infs or []) if is_valid_oem_inf(x)
        ]
        ver_after = str(installed_version or "").strip()
        if bkp.device_instance_id:
            try:
                live = query_device_active_driver(bkp.device_instance_id)
            except Exception:
                live = None
            if live is not None:
                live_drv = str(live.get("driver_name") or "").strip().lower()
                live_ver = str(live.get("driver_version") or "").strip()
                if live_ver:
                    ver_after = live_ver
                if is_valid_oem_inf(live_drv):
                    is_diff = (
                        bkp.backup_type == "INBOX_FALLBACK"
                        or live_drv != (bkp.published_inf or "").strip().lower()
                        or (bool(bkp.driver_version) and bool(live_ver) and live_ver.lower() != bkp.driver_version.strip().lower())
                    )
                    if is_diff and live_drv not in cand_infs:
                        cand_infs.append(live_drv)
        if bkp.backup_type != "INBOX_FALLBACK" and bkp.published_inf and ver_after == (bkp.driver_version or "").strip():
            cand_infs = [c for c in cand_infs if c != bkp.published_inf.strip().lower()]
        if cand_infs or ver_after or installed_title:
            record_backup_replacement(
                bkp,
                cand_infs,
                replaced_by_version=ver_after,
                replaced_by_title=installed_title,
                audit_db=audit_db,
            )


def rollback_session(
    session: InstallSessionResult,
    audit_db: Optional[AuditDatabase] = None,
) -> tuple[bool, str]:
    """Rollt eine Installation automatisch auf alle zuvor im Tresor gesicherten Treiber zurück."""
    if not session.pre_install_backups:
        return (
            False,
            "Kein vorheriges OEM-Treiber-Backup vorhanden (Gerät nutzte ggf. Windows Inbox-Treiber). "
            "Nutzen Sie den angelegten Windows-Systemwiederherstellungspunkt.",
        )

    logs: list[str] = []
    all_ok = True
    for bkp in session.pre_install_backups:
        rb = rollback_to_backup(
            bkp,
            extra_broken_infs=session.installed_oem_infs,
            audit_db=audit_db,
            settle_seconds=0.5,
        )
        logs.append(f"[{bkp.published_inf or bkp.device_name}] {rb.summary}")
        if rb.details:
            logs.append(rb.details)
        if not rb.success:
            all_ok = False

    session.rolled_back = all_ok
    return all_ok, "\n".join(logs)


def install_verified_vendor_exe(
    item: QueuedDriverDownload,
    system_devices: list[DeviceInfo],
    *,
    create_restore_point: bool = True,
    backup_existing: bool = True,
    nvidia_cleanstall_options: Optional[NvidiaCleanstallOptions] = None,
    amd_adrenalin_options: Optional[AmdAdrenalinOptions] = None,
    amd_options_by_uid: Optional[dict[str, AmdAdrenalinOptions]] = None,
    audit_db: Optional[AuditDatabase] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> InstallSessionResult:
    """Installiert ein direkt von NVIDIA, AMD oder Intel bezogenes, signaturgeprüftes WHQL-Setup mit vollem Schutzschild."""
    res = InstallSessionResult(success=False)
    exe_path = Path(item.local_file_path)
    src_up = item.candidate.source.upper()
    if "NVIDIA" in src_up:
        expected_vendor = "NVIDIA"
    elif "AMD" in src_up:
        expected_vendor = "AMD"
    elif "INTEL" in src_up:
        expected_vendor = "INTEL"
    else:
        res.summary = f"Unbekannter Hersteller für Direkt-Setup blockiert: {item.candidate.source}"
        if audit_db:
            audit_db.log("INSTALL", "Unbekannter Hersteller blockiert", exe_path.name, res.summary, "ERROR")
        return res

    # Gate 1: Erneute kryptografische Signaturprüfung unmittelbar vor Start (kein TOCTOU!)
    ok_sig, sig_note = verify_vendor_installer_exe(exe_path, expected_vendor)
    if not ok_sig:
        res.summary = sig_note
        if audit_db:
            audit_db.log("INSTALL", "Hersteller-Setup blockiert", exe_path.name, sig_note, "ERROR")
        return res

    if not is_admin():
        res.summary = "Administratorrechte erforderlich."
        return res

    # Gate 2: Wiederherstellungspunkt
    if create_restore_point:
        if progress_cb:
            progress_cb(f"Erstelle Windows-Wiederherstellungspunkt vor {item.candidate.title}...")
        rp_ok, rp_msg = create_system_restore_point(
            f"Treibwerk vor {item.candidate.title[:50]}",
            audit_db=audit_db,
        )
        res.restore_point_created = rp_ok
        res.restore_point_message = rp_msg

    # Gate 3: Betroffene Geräte erfassen & aktuelle Treiber im Tresor sichern
    if system_devices:
        targets: list[DeviceInfo] = []
        if item.candidate.device_instance_id:
            want_id = item.candidate.device_instance_id.upper()
            targets = [d for d in system_devices if d.instance_id.upper() == want_id]
        elif expected_vendor == "NVIDIA":
            targets = [
                d for d in system_devices
                if (
                    d.class_name.lower() == "display"
                    or any("CC_0300" in h.upper() or "CC_0302" in h.upper() for h in (d.hardware_ids + d.compatible_ids))
                )
                and (
                    "NVIDIA" in d.description.upper()
                    or any("VEN_10DE" in h.upper() for h in (d.hardware_ids + d.compatible_ids + [d.instance_id]))
                )
            ]
        elif expected_vendor == "AMD":
            targets = [
                d for d in system_devices
                if d.driver_name.lower().startswith("oem")
                and ("AMD" in (d.driver_provider + " " + d.description).upper() or "ADVANCED MICRO DEVICES" in d.driver_provider.upper())
            ][:4]
        elif expected_vendor == "INTEL":
            targets = [
                d for d in system_devices
                if d.driver_name.lower().startswith("oem")
                and (
                    "INTEL" in (d.driver_provider + " " + d.description).upper()
                    or any("VEN_8086" in h.upper() or "VID_8087" in h.upper() for h in d.hardware_ids)
                )
            ][:4]

        backed_infs: set[str] = set()
        for dev in targets:
            if dev.instance_id and dev.instance_id not in res.affected_device_ids:
                res.affected_device_ids.append(dev.instance_id)
            if backup_existing and dev.driver_name.lower().startswith("oem") and dev.driver_name.lower() not in backed_infs:
                backed_infs.add(dev.driver_name.lower())
                if progress_cb:
                    progress_cb(f"Sichere aktuellen Treiber '{dev.driver_name}' im Tresor...")
                try:
                    bkp = backup_single_driver(
                        dev.driver_name,
                        backup_type="PRE_INSTALL_AUTO",
                        label=f"Vor {expected_vendor}-Direktupdate: {dev.description}",
                        device=dev,
                        audit_db=audit_db,
                    )
                    res.pre_install_backups.append(bkp)
                except Exception as exc:
                    res.summary = f"Sicherheitsabbruch: Aktueller Treiber '{dev.driver_name}' konnte nicht gesichert werden: {exc}"
                    return res
            elif backup_existing and dev.driver_name and not dev.driver_name.lower().startswith("oem"):
                bkp = create_inbox_fallback_record(
                    dev,
                    label=f"Vor {expected_vendor}-Direktupdate (Inbox): {dev.description}",
                    audit_db=audit_db,
                )
                res.pre_install_backups.append(bkp)

    if system_devices is not None:
        before_problems = {
            d.instance_id.upper(): (d.problem_code, d.problem_status)
            for d in system_devices
            if d.instance_id and d.problem_code
        }
    else:
        before_problems = scan_problem_devices_map()
    try:
        before_oems = {p.published_name.lower() for p in scan_oem_driver_packages() if p.published_name}
    except Exception:
        before_oems = set()

    # Schritt 4: Verifiziertes offizielles Hersteller-Setup ausführen (optional als eigener Clean-Install + Tweaks)
    used_cleanstall = bool(nvidia_cleanstall_options is not None and expected_vendor == "NVIDIA")
    is_chipset_pkg = bool(expected_vendor == "AMD" and is_amd_chipset_candidate(item.candidate))
    used_amd_direct = bool(
        amd_adrenalin_options is not None
        and expected_vendor == "AMD"
        and amd_adrenalin_options.install_mode != "interactive"
    )
    applied_tweaks: list[str] = []
    if used_cleanstall:
        assert nvidia_cleanstall_options is not None
        try:
            setup_exe = prepare_clean_nvidia_package(exe_path, nvidia_cleanstall_options, progress_cb=progress_cb)
            cmd = build_nvidia_setup_args(setup_exe, nvidia_cleanstall_options)
            if progress_cb:
                progress_cb(f"Installiere bereinigtes NVIDIA-WHQL-Paket ({setup_exe.name})...")
            proc = subprocess.run(cmd, cwd=str(setup_exe.parent), check=False)
            rc = proc.returncode
        except Exception as exc:
            res.summary = f"NVIDIA Clean-Install fehlgeschlagen: {exc}"
            if audit_db:
                audit_db.log("INSTALL", "NVIDIA Clean-Install Fehler", exe_path.name, str(exc), "ERROR")
            return res
    elif used_amd_direct:
        assert amd_adrenalin_options is not None
        try:
            if is_chipset_pkg:
                cmd = build_amd_setup_args(
                    exe_path,
                    amd_adrenalin_options,
                    is_extracted_setup=False,
                    is_chipset=True,
                )
                if progress_cb:
                    progress_cb(f"Installiere AMD-Chipsatztreiber direkt (/S): {exe_path.name}...")
                proc = subprocess.run(cmd, cwd=str(exe_path.parent), check=False)
                rc = proc.returncode
            elif amd_adrenalin_options.install_mode == "driver_only":
                extracted_dir = extract_amd_package(exe_path, progress_cb=progress_cb)
                infs = find_amd_driver_infs(
                    extracted_dir,
                    include_hdmi_audio=amd_adrenalin_options.include_hdmi_audio,
                )
                if not infs:
                    res.summary = (
                        "Nur-Treiber-Installation nicht möglich: Im entpackten AMD-Paket wurden keine "
                        "Display-INF-Dateien gefunden (z. B. Chipsatz- oder Web-Paket)."
                    )
                    if audit_db:
                        audit_db.log("INSTALL", "AMD Nur-Treiber nicht anwendbar", exe_path.name, res.summary, "WARNING")
                    return res
                rc, inf_log = install_amd_driver_only_infs(infs, progress_cb=progress_cb)
                sig_note = f"{sig_note}\n{inf_log}" if inf_log else sig_note
            else:
                setup_exe: Optional[Path] = None
                if not is_amd_web_installer(exe_path):
                    try:
                        extracted_dir = extract_amd_package(exe_path, progress_cb=progress_cb)
                        setup_exe = find_amd_setup_exe(extracted_dir)
                    except Exception:
                        setup_exe = None
                if setup_exe is not None:
                    cmd = build_amd_setup_args(setup_exe, amd_adrenalin_options, is_extracted_setup=True)
                    if progress_cb:
                        progress_cb(f"Installiere AMD-WHQL-Paket direkt ({setup_exe.name} -INSTALL)...")
                    proc = subprocess.run(cmd, cwd=str(setup_exe.parent), check=False)
                    rc = proc.returncode
                else:
                    if progress_cb:
                        progress_cb(f"Starte signaturgeprüften AMD Auto-Detect & Install Installer ({exe_path.name})...")
                    proc = subprocess.run([str(exe_path)], check=False)
                    rc = proc.returncode
                    sig_note = f"{sig_note}\nHinweis: Signierter AMD-Installer direkt gestartet."
        except Exception as exc:
            res.summary = f"AMD Direkt-Installation fehlgeschlagen: {exc}"
            if audit_db:
                audit_db.log("INSTALL", "AMD Direkt-Setup Fehler", exe_path.name, str(exc), "ERROR")
            return res
    else:
        if progress_cb:
            progress_cb(f"Starte signaturgeprüftes offizielles {expected_vendor}-WHQL-Setup ({exe_path.name})...")
        try:
            proc = subprocess.run([str(exe_path)], check=False)
            rc = proc.returncode
        except Exception as exc:
            res.summary = f"Start des {expected_vendor}-Setups fehlgeschlagen: {exc}"
            if audit_db:
                audit_db.log("INSTALL", "Hersteller-Setup Fehler", exe_path.name, str(exc), "ERROR")
            return res

    # Gängige Exit-Codes (bei AMD/InstallShield auch 2 = OK, 1641 = Neustart eingeleitet; bei driver_only pnputil nur 0/3010!)
    if expected_vendor == "AMD":
        if used_amd_direct and amd_adrenalin_options is not None and amd_adrenalin_options.install_mode == "driver_only":
            res.needs_reboot = rc == 3010
            res.success = rc in (0, 3010)
        else:
            res.needs_reboot = rc in AMD_REBOOT_EXIT_CODES
            res.success = rc in AMD_SUCCESS_EXIT_CODES
    elif expected_vendor == "INTEL":
        res.needs_reboot = rc in (14, 3010, 1641)
        res.success = rc in (0, 14, 3010, 1641)
    else:
        res.needs_reboot = rc == 3010
        res.success = rc in (0, 3010)
    try:
        after_oems = {p.published_name.lower() for p in scan_oem_driver_packages() if p.published_name}
        res.installed_oem_infs = sorted(after_oems - before_oems)
    except Exception:
        pass
    if res.success or res.installed_oem_infs:
        _link_backups_with_installed_driver(
            res,
            installed_title=item.candidate.title,
            installed_version=item.candidate.new_version,
            audit_db=audit_db,
        )
    if res.success and used_cleanstall:
        assert nvidia_cleanstall_options is not None
        nv_gpu_ids = [
            d.instance_id
            for d in system_devices
            if d.instance_id
            and d.class_name.lower() == "display"
            and any("VEN_10DE" in h.upper() for h in (d.hardware_ids + [d.instance_id]))
        ]
        applied_tweaks = apply_nvidia_post_install_tweaks(
            nvidia_cleanstall_options,
            nv_gpu_ids,
            audit_db=audit_db,
        )
    elif res.success and used_amd_direct:
        assert amd_adrenalin_options is not None
        amd_gpu_ids = [
            d.instance_id
            for d in system_devices
            if d.instance_id
            and d.class_name.lower() == "display"
            and any("VEN_1002" in h.upper() for h in (d.hardware_ids + [d.instance_id]))
        ]
        tweak_opts = amd_adrenalin_options
        if is_chipset_pkg:
            tweak_opts = AmdAdrenalinOptions(
                install_mode=amd_adrenalin_options.install_mode,
                include_hdmi_audio=False,
                auto_reboot=False,
                enable_msi_mode=False,
                disable_ulps=False,
                disable_mpo=amd_adrenalin_options.disable_mpo,
                disable_amd_telemetry=amd_adrenalin_options.disable_amd_telemetry,
            )
        applied_tweaks = apply_amd_post_install_tweaks(
            tweak_opts,
            amd_gpu_ids,
            audit_db=audit_db,
        )

    tweak_info = ("\nTweaks: " + "; ".join(applied_tweaks)) if applied_tweaks else ""
    res.details = f"{sig_note}\nSetup beendet mit Exit-Code {rc}.{tweak_info}"

    # Schritt 5: Post-Install Gerätegesundheitstest
    time.sleep(1.5)
    healthy, problems = verify_post_install_health(res.affected_device_ids, baseline_problems=before_problems)
    res.post_install_healthy = healthy
    res.post_install_problems = problems

    if not res.success:
        mode_lbl = (
            "NVIDIA Clean-Install"
            if used_cleanstall
            else ("AMD Direkt-Setup" if used_amd_direct else f"{expected_vendor}-Setup")
        )
        res.summary = f"{mode_lbl} wurde abgebrochen oder meldete Code {rc}."
        if audit_db:
            audit_db.log("INSTALL", "Hersteller-Setup nicht abgeschlossen", item.candidate.title, res.details, "WARNING")
    elif not healthy:
        res.summary = f"Warnung nach {expected_vendor}-Update: Ein Gerät meldet einen Fehlercode — Rollback empfohlen!"
        if audit_db:
            audit_db.log("INSTALL", "Post-Install-Fehler", item.candidate.title, "; ".join(problems), "WARNING")
    else:
        res.summary = (
            f"{item.candidate.title} erfolgreich installiert"
            + (" (Windows-Neustart erforderlich)." if res.needs_reboot else " & verifiziert!")
        )
        if audit_db:
            if used_cleanstall:
                action_lbl = "NVIDIA Clean-Install & Tweaks abgeschlossen"
            elif used_amd_direct:
                action_lbl = "AMD Adrenalin Direkt-Installation & Tweaks abgeschlossen"
            else:
                action_lbl = f"{expected_vendor} Direkt-WHQL installiert"
            audit_db.log("INSTALL", action_lbl, item.candidate.title, res.details, "SUCCESS")
    return res


def _is_strictly_inside_staging(path: Path, staging_root: Path) -> bool:
    try:
        resolved = path.resolve()
        return resolved != staging_root and resolved.is_relative_to(staging_root)
    except (OSError, ValueError):
        return False


def cleanup_installed_package_files(item: QueuedDriverDownload) -> int:
    """Löscht heruntergeladene/entpackte Paketdateien nach erfolgreicher Installation sicher nur innerhalb des Staging-Ordners."""
    staging_root = get_staging_dir().resolve()
    removed = 0

    if item.local_file_path:
        local_p = Path(item.local_file_path)
        if _is_strictly_inside_staging(local_p, staging_root):
            try:
                parent = local_p.resolve().parent
                if parent.parent == staging_root and parent.name.startswith(("catalog_", "vendor_")):
                    if parent.exists():
                        shutil.rmtree(parent, ignore_errors=True)
                        if not parent.exists():
                            removed += 1
                elif local_p.is_file():
                    local_p.unlink(missing_ok=True)
                    if not local_p.exists():
                        removed += 1
            except OSError:
                pass

    if item.preflight_report and item.preflight_report.extracted_dir:
        ext_p = Path(item.preflight_report.extracted_dir)
        if ext_p.exists() and _is_strictly_inside_staging(ext_p, staging_root):
            try:
                shutil.rmtree(ext_p, ignore_errors=True)
                if not ext_p.exists():
                    removed += 1
            except OSError:
                pass

    return removed


def _entry_size_bytes(path: Path) -> int:
    try:
        if path.is_symlink():
            return 0
        if path.is_file():
            return path.stat().st_size
        if path.is_dir():
            total = 0
            for root_dir, _dirs, files in os.walk(path, followlinks=False):
                for fname in files:
                    fpath = Path(root_dir) / fname
                    try:
                        if not fpath.is_symlink():
                            total += fpath.stat().st_size
                    except OSError:
                        pass
            return total
    except OSError:
        pass
    return 0


def get_staging_cache_stats(staging_dir: Optional[Path] = None) -> tuple[int, int]:
    """Ermittelt Anzahl der Einträge und Gesamtgröße (Bytes) im Download-/Staging-Cache."""
    root = Path(staging_dir).resolve() if staging_dir is not None else get_staging_dir().resolve()
    if not root.is_dir():
        return 0, 0
    entry_count = 0
    total_bytes = 0
    try:
        for child in root.iterdir():
            entry_count += 1
            total_bytes += _entry_size_bytes(child)
    except OSError:
        pass
    return entry_count, total_bytes


def clear_staging_cache(
    staging_dir: Optional[Path] = None,
    *,
    audit_db: Optional[AuditDatabase] = None,
) -> tuple[int, int, list[str]]:
    """Löscht alle zwischengespeicherten Pakete/Ordner sicher innerhalb des Staging-Ordners."""
    root = Path(staging_dir).resolve() if staging_dir is not None else get_staging_dir().resolve()
    if not root.is_dir():
        return 0, 0, []

    removed_entries = 0
    freed_bytes = 0
    errors: list[str] = []

    try:
        children = list(root.iterdir())
    except OSError as exc:
        return 0, 0, [f"Staging-Ordner konnte nicht gelesen werden: {exc}"]

    for child in children:
        if child.is_symlink() or not _is_strictly_inside_staging(child, root):
            continue
        sz = _entry_size_bytes(child)
        try:
            if child.is_dir():
                shutil.rmtree(child)
            elif child.exists():
                child.unlink()
            removed_entries += 1
            freed_bytes += sz
        except OSError as exc:
            errors.append(f"{child.name}: {exc}")

    if audit_db is not None and removed_entries > 0:
        audit_db.log(
            "CLEANUP",
            "Download-Cache geleert",
            str(root),
            f"{removed_entries} Eintrag/Einträge entfernt ({freed_bytes} Bytes)",
            "SUCCESS" if not errors else "WARNING",
        )
    return removed_entries, freed_bytes, errors


def _batch_install_priority(item: QueuedDriverDownload) -> int:
    """Ordnet Batch-Updates nach Hardware-Abhängigkeit (Chipsatz -> System -> I/O & Netz -> GPU -> Monitor/Peripherie)."""
    cand = item.candidate
    cls = (cand.driver_class or "").strip().lower()
    if item.is_vendor_exe and (is_amd_chipset_candidate(cand) or cls == "system"):
        return 0
    if cls in ("system", "computer", "processor", "securitydevice", "securitydevices", "firmware", "unknown"):
        return 1
    if cls in ("scsiadapter", "hdc", "diskdrive", "net", "bluetooth", "usb", "usbdevice", "media", "audioendpoint", "hidclass"):
        return 2
    if cls == "display" or "NVIDIA" in (cand.source or "").upper():
        return 3
    return 4


def sort_batch_install_items(items: list[QueuedDriverDownload]) -> list[QueuedDriverDownload]:
    """Sortiert geprüfte Batch-Pakete stabil in optimaler Installationsreihenfolge."""
    return sorted(items, key=_batch_install_priority)


def install_downloaded_batch(
    queued_items: list[QueuedDriverDownload],
    system_devices: list[DeviceInfo],
    *,
    create_restore_point: bool = True,
    backup_existing: bool = True,
    delete_after_install: bool = False,
    nvidia_cleanstall_options: Optional[NvidiaCleanstallOptions] = None,
    amd_adrenalin_options: Optional[AmdAdrenalinOptions] = None,
    amd_options_by_uid: Optional[dict[str, AmdAdrenalinOptions]] = None,
    audit_db: Optional[AuditDatabase] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
    transfer_cb: Optional[Callable[[TransferProgress], None]] = None,
) -> InstallSessionResult:
    """Phase 3 — Installiert bereits heruntergeladene & WHQL-geprüfte Treiberpakete NACHEINANDER mit vollem Schutzschild."""
    raw_ready = [it for it in queued_items if it.ready_to_install]
    ready_items: list[QueuedDriverDownload] = []
    seen_uids: set[str] = set()
    seen_paths: set[str] = set()
    seen_infs: set[str] = set()
    seen_insts: set[str] = set()
    for it in raw_ready:
        uid_k = (it.candidate.update_id or "").strip().lower()
        path_k = str(Path(it.local_file_path).resolve()).lower() if it.local_file_path else ""
        inf_k = str(Path(it.preflight_report.inf_path).resolve()).lower() if (it.preflight_report and it.preflight_report.inf_path) else ""
        inst_k = (it.candidate.device_instance_id or "").strip().upper()
        if uid_k and uid_k in seen_uids:
            continue
        if path_k and path_k in seen_paths:
            continue
        if inf_k and inf_k in seen_infs:
            continue
        if inst_k and inst_k in seen_insts:
            continue
        if uid_k:
            seen_uids.add(uid_k)
        if path_k:
            seen_paths.add(path_k)
        if inf_k:
            seen_infs.add(inf_k)
        if inst_k:
            seen_insts.add(inst_k)
        ready_items.append(it)

    ready_items = sort_batch_install_items(ready_items)
    total = len(ready_items)
    combined = InstallSessionResult(success=False)

    if not ready_items:
        combined.summary = "Keine WHQL-geprüften, heruntergeladenen Pakete zur Installation bereit."
        return combined

    if not is_admin():
        combined.summary = "Administratorrechte erforderlich."
        combined.details = "Bitte starten Sie Treibwerk als Administrator."
        return combined

    # 1. EIN gemeinsamer Windows-Systemwiederherstellungspunkt vor dem gesamten Paket-Batch
    if create_restore_point:
        if progress_cb:
            progress_cb(f"Phase 3/3: Erstelle Windows-Wiederherstellungspunkt vor Installation von {total} Paket(en)...")
        rp_ok, rp_msg = create_system_restore_point(
            f"Treibwerk vor Batch-Update ({total} WHQL-Treiber)",
            audit_db=audit_db,
        )
        combined.restore_point_created = rp_ok
        combined.restore_point_message = rp_msg

    dev_by_id = {d.instance_id.upper(): d for d in system_devices if d.instance_id}
    installed_count = 0
    failed_count = 0
    logs: list[str] = []
    chipset_installed_in_batch = False

    for idx, item in enumerate(ready_items, start=1):
        name = item.candidate.device_name or item.candidate.title
        if transfer_cb:
            transfer_cb(
                TransferProgress(
                    phase="INSTALL",
                    current_file_index=idx,
                    total_files=total,
                    downloaded_files=total,
                    installed_files=installed_count,
                    current_file_name=name,
                    bytes_downloaded=installed_count,
                    total_bytes=total,
                    speed_bps=0.0,
                    status_text=f"Installiere Paket {idx} von {total}: {name}...",
                )
            )
        if progress_cb:
            progress_cb(f"Installiere ({idx}/{total}): {name}...")

        sub_res: Optional[InstallSessionResult] = None
        is_smart_icm = bool(item.preflight_report and item.preflight_report.companion_bloatware_stripped)
        if chipset_installed_in_batch and (not item.is_vendor_exe) and (not is_smart_icm):
            orig_dev = dev_by_id.get((item.candidate.device_instance_id or "").upper())
            if orig_dev is not None and orig_dev.instance_id and (
                orig_dev.problem_code == 28 or not orig_dev.driver_version or orig_dev.is_inbox
            ):
                try:
                    live = query_device_active_driver(orig_dev.instance_id)
                except Exception:
                    live = None
                if (
                    live
                    and int(live.get("problem_code", 0) or 0) == 0
                    and str(live.get("driver_name") or "").lower().startswith("oem")
                ):
                    live_ver = str(live.get("driver_version") or "").strip()
                    cand_ver = (
                        item.candidate.new_version
                        or (
                            item.preflight_report.parsed_inf.driver_version
                            if (item.preflight_report and item.preflight_report.parsed_inf)
                            else ""
                        )
                    ).strip()
                    if (not cand_ver) or (live_ver and parse_version_tuple(live_ver) >= parse_version_tuple(cand_ver)):
                        drv_lbl = str(live.get("original_name") or live.get("driver_name") or "").strip()
                        sub_res = InstallSessionResult(
                            success=True,
                            summary=f"Bereits durch Chipsatz-Update aktualisiert ({drv_lbl} v{live_ver or '-'} aktiv).",
                        )
                        if audit_db:
                            audit_db.log("INSTALL", "Bereits durch Chipsatz versorgt", name, sub_res.summary, "INFO")

        if sub_res is not None:
            pass
        elif item.is_vendor_exe:
            item_amd_opts = (
                amd_options_by_uid.get(item.candidate.update_id, amd_adrenalin_options)
                if amd_options_by_uid
                else amd_adrenalin_options
            )
            sub_res = install_verified_vendor_exe(
                item,
                system_devices,
                create_restore_point=False,
                backup_existing=backup_existing,
                nvidia_cleanstall_options=nvidia_cleanstall_options,
                amd_adrenalin_options=item_amd_opts,
                audit_db=audit_db,
                progress_cb=progress_cb,
            )
            if sub_res.success and (
                is_amd_chipset_candidate(item.candidate)
                or (item.candidate.driver_class or "").strip().lower() == "system"
            ):
                chipset_installed_in_batch = True
        elif item.is_wua:
            matched_dev = dev_by_id.get((item.candidate.device_instance_id or "").upper())
            sub_res = install_wua_update(
                item.candidate,
                matched_device=matched_dev,
                system_devices=system_devices,
                create_restore_point=False,
                backup_existing=backup_existing,
                audit_db=audit_db,
                progress_cb=progress_cb,
            )
        elif item.preflight_report is not None:
            sub_res = install_verified_inf_package(
                item.preflight_report,
                system_devices=system_devices,
                create_restore_point=False,
                backup_existing=backup_existing,
                audit_db=audit_db,
                progress_cb=progress_cb,
            )
        else:
            sub_res = InstallSessionResult(
                success=False,
                summary=f"Übersprungen (kein gültiger WHQL-Prüfbericht): {name}",
            )

        combined.pre_install_backups.extend(sub_res.pre_install_backups)
        combined.affected_device_ids.extend(sub_res.affected_device_ids)
        combined.installed_oem_infs.extend(sub_res.installed_oem_infs)
        combined.needs_reboot = combined.needs_reboot or sub_res.needs_reboot
        if not sub_res.post_install_healthy:
            combined.post_install_healthy = False
            combined.post_install_problems.extend(sub_res.post_install_problems)
        if sub_res.success:
            installed_count += 1
            if item.candidate.update_id:
                combined.installed_update_ids.append(item.candidate.update_id)
            cleaned_note = ""
            if delete_after_install and sub_res.post_install_healthy:
                cleaned_cnt = cleanup_installed_package_files(item)
                if cleaned_cnt > 0:
                    cleaned_note = " (Paketdateien bereinigt)"
            logs.append(f"[OK {idx}/{total}] {name}: {sub_res.summary}{cleaned_note}")
        else:
            failed_count += 1
            logs.append(f"[FEHLER {idx}/{total}] {name}: {sub_res.summary}")

    combined.success = installed_count > 0 and failed_count == 0
    combined.details = "\n".join(logs)
    if failed_count > 0 and installed_count > 0:
        combined.summary = (
            f"Teilweise abgeschlossen: {installed_count} von {total} WHQL-Treiberpaket(en) installiert, "
            f"{failed_count} fehlgeschlagen"
            + (" (Neustart empfohlen)." if combined.needs_reboot else ".")
        )
    elif installed_count == 0 and failed_count > 0:
        combined.summary = (
            f"Installation fehlgeschlagen: Keines der {total} WHQL-Treiberpaket(e) konnte installiert werden."
        )
    else:
        combined.summary = (
            f"Installation abgeschlossen: {installed_count} von {total} WHQL-Treiberpaket(en) installiert"
            + (" (Neustart empfohlen)." if combined.needs_reboot else ".")
        )

    if transfer_cb:
        transfer_cb(
            TransferProgress(
                phase="ERROR" if (installed_count == 0 and failed_count > 0) else "DONE",
                current_file_index=total,
                total_files=total,
                downloaded_files=total,
                installed_files=installed_count,
                bytes_downloaded=total,
                total_bytes=total,
                speed_bps=0.0,
                eta_seconds=0.0,
                status_text=combined.summary,
            )
        )
    return combined

