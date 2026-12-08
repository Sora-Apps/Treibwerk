"""Live-System- und Treiberstabilitätsprüfer (100% schreibgeschützt, niemals BSOD-auslösend).

Prüft das laufende Windows-System auf:
- Hardware- & OS-Informationen
- Secure Boot, HVCI (Speicherintegrität / Kernisolierung), Test-Signing (bcdedit)
- Windows Driver Verifier Status (warnt, falls verifier.exe versehentlich aktiv ist!)
- Windows-Systemwiederherstellung (aktiviert/deaktiviert)
- Geräte mit ConfigManager-Fehlercodes (CM_PROB_*)
- Nicht-WHQL-zertifizierte OEM-Pakete im DriverStore
- Fehlende Treiberdateien auf dem Datenträger
- HVCI-Inkompatibilitäten (W+X Sektionen / Alignment) aktiver OEM-.sys-Treiber
- Aktuelle Treiber-Fehler im Windows-Ereignisprotokoll (TDR, Kernel-PnP, BugCheck, Dienststartfehler)
- Vorhandene BSOD-Minidumps (C:\\Windows\\Minidump)
"""

from __future__ import annotations

import concurrent.futures
import os
import platform
import re
import winreg
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from treibwerk.core.pe_hvci_analyzer import analyze_pe_binary
from treibwerk.core.scanner import SystemInventory
from treibwerk.models import PeHvciResult, SystemHealthReport
from treibwerk.utils.win_process import is_admin, run_cmd, run_powershell_json


def _query_system_hardware_and_security() -> dict:
    script = r"""
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue | Select-Object -First 1
$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$gpus = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
$gpuVers = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object { $_.DriverVersion } | Where-Object { $_ })
$rbar = $null
try {
    $vcs = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)
    $hasDiscrete = $false
    $foundLargeBar = $false
    foreach ($vc in $vcs) {
        if ($vc.PNPDeviceID -and $vc.PNPDeviceID -match '^PCI\\') {
            $hasDiscrete = $true
            $memList = @(Get-CimAssociatedInstance -InputObject $vc -ResultClassName Win32_DeviceMemoryAddress -ErrorAction SilentlyContinue)
            foreach ($m in $memList) {
                $sz = [uint64]$m.EndingAddress - [uint64]$m.StartingAddress
                if ($sz -gt 268435456) { $foundLargeBar = $true }
            }
        }
    }
    if ($hasDiscrete) { $rbar = $foundLargeBar }
} catch { $rbar = $null }
$tpmPresent = $null
$tpmVersion = ''
try {
    $tpm = Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($tpm) {
        $tpmPresent = [bool]($tpm.IsActivated_InitialValue -or $tpm.IsEnabled_InitialValue)
        if ($tpm.SpecVersion) {
            $tpmVersion = ([string]$tpm.SpecVersion).Split(',')[0].Trim()
        }
    }
} catch { $tpmPresent = $null }
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue | Select-Object -First 1
$bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue | Select-Object -First 1

$sb = $null
try { $sb = [bool](Confirm-SecureBootUEFI) } catch { $sb = $null }

$events = @()
try {
    $since = (Get-Date).AddDays(-14)
    $rawEvents = Get-WinEvent -FilterHashtable @{
        LogName = 'System'
        Id = 219, 4101, 41, 1001, 7000, 7026
        StartTime = $since
    } -MaxEvents 25 -ErrorAction SilentlyContinue
    foreach ($ev in $rawEvents) {
        $msg = ($ev.Message -replace '\r?\n', ' ')
        if ($msg.Length -gt 240) { $msg = $msg.Substring(0, 240) + '...' }
        $events += @{
            time = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            id = [string]$ev.Id
            provider = [string]$ev.ProviderName
            level = [string]$ev.LevelDisplayName
            message = $msg
        }
    }
} catch {}

@{
    os_caption = if ($os) { [string]$os.Caption } else { '' }
    os_build = if ($os) { "$($os.Version) (Build $($os.BuildNumber))" } else { '' }
    cpu_name = if ($cpu) { ([string]$cpu.Name).Trim() } else { '' }
    gpu_names = $gpus
    gpu_driver_versions = $gpuVers
    resizable_bar = $rbar
    tpm_present = $tpmPresent
    tpm_version = $tpmVersion
    ram_gb = if ($cs) { [math]::Round(($cs.TotalPhysicalMemory / 1GB), 1) } else { 0 }
    motherboard = if ($bb) { ("$($bb.Manufacturer) $($bb.Product)").Trim() } else { '' }
    secure_boot = $sb
    hvci_running = if ($dg -and $dg.SecurityServicesRunning) { ($dg.SecurityServicesRunning -contains 2) } else { $false }
    hvci_configured = if ($dg -and $dg.SecurityServicesConfigured) { ($dg.SecurityServicesConfigured -contains 2) } else { $false }
    events = $events
} | ConvertTo-Json -Depth 4
"""
    rc, data, _ = run_powershell_json(script, timeout=45)
    return data if isinstance(data, dict) else {}


def _check_driver_verifier_readonly() -> tuple[bool, str]:
    """Prüft schreibgeschützt via 'verifier /querysettings', ob der Windows Driver Verifier aktiv ist."""
    rc, stdout, _ = run_cmd(["verifier.exe", "/querysettings"], timeout=15)
    if rc != 0:
        return False, "0x00000000"
    m = re.search(r":\s*0x([0-9a-fA-F]{8})", stdout or "")
    if not m:
        return False, "0x00000000"
    hex_val = "0x" + m.group(1).upper()
    return (int(m.group(1), 16) != 0), hex_val


def _check_test_signing_readonly() -> bool:
    """Prüft schreibgeschützt via bcdedit, ob Testsignaturmodus (testsigning) aktiviert ist."""
    rc, stdout, _ = run_cmd(["bcdedit.exe", "/enum", "{current}"], timeout=15)
    if rc != 0 or not stdout:
        return False
    return bool(re.search(r"testsigning\s+(yes|ja|on|1)", stdout, re.IGNORECASE))


def _check_system_restore_enabled() -> Optional[bool]:
    """Prüft via Registry, ob die Windows-Systemwiederherstellung grundsätzlich aktiv ist."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore",
        ) as key:
            try:
                disable_sr, _ = winreg.QueryValueEx(key, "DisableSR")
                if int(disable_sr) == 1:
                    return False
            except (OSError, ValueError, TypeError):
                pass
            try:
                rp_interval, _ = winreg.QueryValueEx(key, "RPSessionInterval")
                return int(rp_interval) >= 1
            except (OSError, ValueError, TypeError):
                return False
    except OSError:
        return None


def _check_hags_enabled() -> Optional[bool]:
    """Prüft via Registry, ob Hardware-beschleunigte GPU-Planung (HAGS) aktiv ist."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "HwSchMode")
            iv = int(val)
            if iv == 2:
                return True
            if iv == 1:
                return False
            return None
    except (OSError, ValueError, TypeError):
        return None


_WDDM_MAJOR_MAP: dict[int, str] = {
    33: "WDDM 3.3",
    32: "WDDM 3.2",
    31: "WDDM 3.1",
    30: "WDDM 3.0",
    29: "WDDM 2.9",
    27: "WDDM 2.7",
    26: "WDDM 2.6",
    25: "WDDM 2.5",
    24: "WDDM 2.4",
    23: "WDDM 2.3",
    22: "WDDM 2.2",
    21: "WDDM 2.1",
    20: "WDDM 2.0",
}


def _parse_wddm_from_driver_versions(versions: list[str]) -> str:
    """Ermittelt die höchste unterstützte WDDM-Version aus den GPU-Treiberversionen."""
    best_major = 0
    for ver in versions:
        parts = [p for p in re.findall(r"\d+", str(ver or ""))]
        if not parts:
            continue
        try:
            major = int(parts[0])
        except ValueError:
            continue
        # Microsoft Basic Display (10.0.x) nur als letzter Fallback
        if major == 10 and len(versions) > 1:
            continue
        if major in _WDDM_MAJOR_MAP and major > best_major:
            best_major = major
    if best_major in _WDDM_MAJOR_MAP:
        return _WDDM_MAJOR_MAP[best_major]
    for ver in versions:
        parts = [p for p in re.findall(r"\d+", str(ver or ""))]
        if parts and parts[0] == "10":
            return "Basic Display (WDDM 1.3)"
    return ""


def _detect_pending_reboot(inventory: SystemInventory) -> tuple[bool, list[str], list[str]]:
    """Erkennt zuverlässig ausstehende Treiber- oder Windows-Neustarts ohne Fehlalarme."""
    reasons: list[str] = []
    devices: list[str] = []

    for dev in inventory.connected_devices:
        if dev.problem_code in (14, 38):
            devices.append(dev.description)

    if devices:
        reasons.append("Gerätetreiber wartet auf Neustart (Code 14/38)")

    reboot_keys = (
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
            "Windows Update erfordert einen Neustart",
        ),
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
            "Windows-Komponentenwartung (CBS) wartet auf Neustart",
        ),
    )
    for subkey, label in reboot_keys:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey):
                reasons.append(label)
        except OSError:
            pass

    return bool(reasons), reasons, devices


def _scan_minidumps() -> list[dict[str, str]]:
    """Listet vorhandene BSOD-Minidump-Dateien in C:\\Windows\\Minidump auf (schreibgeschützt)."""
    dumps: list[dict[str, str]] = []
    minidump_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Minidump"
    if not minidump_dir.is_dir():
        return dumps
    entries: list[tuple[float, Path, int]] = []
    try:
        for f in minidump_dir.glob("*.dmp"):
            try:
                st = f.stat()
                entries.append((st.st_mtime, f, st.st_size))
            except OSError:
                continue
    except OSError:
        return dumps
    entries.sort(key=lambda item: item[0], reverse=True)
    for mtime, f, size_b in entries[:10]:
        dumps.append(
            {
                "name": f.name,
                "path": str(f),
                "time": datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M"),
                "size_kb": f"{size_b / 1024:.0f} KB",
            }
        )
    return dumps


def get_motherboard_name_fast() -> str:
    """Liest Hersteller & Produkt des Mainboards blitzschnell (<1 ms) aus der Registry."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\BIOS",
        ) as key:
            mfr, _ = winreg.QueryValueEx(key, "BaseBoardManufacturer")
            prod, _ = winreg.QueryValueEx(key, "BaseBoardProduct")
            return f"{str(mfr or '').strip()} {str(prod or '').strip()}".strip()
    except OSError:
        return ""


def get_cpu_name_fast() -> str:
    """Liest den CPU-Modellnamen blitzschnell (<1 ms) aus der Registry."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        ) as key:
            name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            return re.sub(r"\s+", " ", str(name or "")).strip()
    except OSError:
        return ""


def _index_folder_files_lower(folder: str, *, prefer_x64: bool = True, host_arch: str = "") -> dict[str, Path]:
    """Indexiert alle Dateien eines DriverStore-Ordners schnell per os.scandir (bevorzugt Host-Architektur)."""
    arch_up = (host_arch or platform.machine()).upper()
    pref_markers = ("\\arm64\\", "\\arm\\") if "ARM" in arch_up else ("\\amd64\\", "\\x64\\", "\\win64\\")
    foreign_markers = (
        ("\\x86\\", "\\i386\\", "\\win32\\", "\\amd64\\", "\\x64\\")
        if "ARM" in arch_up
        else ("\\x86\\", "\\i386\\", "\\win32\\", "\\arm64\\", "\\arm\\")
    )
    by_lower: dict[str, Path] = {}
    stack = [folder]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            key = entry.name.lower()
                            p = Path(entry.path)
                            if key not in by_lower:
                                by_lower[key] = p
                            elif prefer_x64:
                                new_low = entry.path.lower()
                                old_low = str(by_lower[key]).lower()
                                new_is_pref = any(m in new_low for m in pref_markers)
                                old_is_pref = any(m in old_low for m in pref_markers)
                                old_is_foreign = any(m in old_low for m in foreign_markers)
                                new_is_foreign = any(m in new_low for m in foreign_markers)
                                if (new_is_pref and not old_is_pref) or (old_is_foreign and not new_is_foreign):
                                    by_lower[key] = p
                    except OSError:
                        pass
        except OSError:
            pass
    return by_lower


def _scan_oem_sys_files_and_hvci(
    inventory: SystemInventory,
) -> tuple[list[dict[str, str]], list[PeHvciResult]]:
    """Prüft aktive OEM-Pakete auf fehlende Dateien und HVCI-Inkompatibilität (.sys)."""
    active_oem_infs = {
        d.driver_name.lower()
        for d in inventory.connected_devices
        if d.driver_name.lower().startswith("oem")
    }
    missing: list[dict[str, str]] = []
    hvci_bad: list[PeHvciResult] = []
    host_arch_up = platform.machine().upper()
    host_64 = host_arch_up in ("AMD64", "X86_64", "ARM64")
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    sys_drivers_dir = sys_root / "System32" / "drivers"
    sys32_dir = sys_root / "System32"
    syswow_dir = sys_root / "SysWOW64"
    checked_sys_paths: set[str] = set()
    seen_missing: set[tuple[str, str]] = set()

    for pkg in inventory.oem_packages:
        if pkg.published_name.lower() not in active_oem_infs:
            continue
        if not pkg.store_folder or not os.path.isdir(pkg.store_folder):
            continue

        store_dir = Path(pkg.store_folder)
        existing_by_lower = _index_folder_files_lower(pkg.store_folder, prefer_x64=host_64, host_arch=host_arch_up)
        seen_pkg_files: set[str] = set()

        for declared in pkg.files:
            decl_norm = (declared or "").strip()
            fname = Path(decl_norm).name
            if not fname:
                continue
            dedup_key = decl_norm.lower()
            if dedup_key in seen_pkg_files:
                continue
            seen_pkg_files.add(dedup_key)

            rel_candidate = store_dir / decl_norm
            found: Optional[Path] = rel_candidate if rel_candidate.is_file() else existing_by_lower.get(fname.lower())
            if found is None:
                fallback_dirs = [sys_drivers_dir]
                if Path(fname).suffix.lower() != ".sys":
                    fallback_dirs.extend([sys32_dir, syswow_dir])
                for d_dir in fallback_dirs:
                    cand_p = d_dir / fname
                    if cand_p.is_file():
                        found = cand_p
                        break
            if found is None:
                miss_key = (pkg.published_name.lower(), fname.lower())
                if miss_key not in seen_missing:
                    seen_missing.add(miss_key)
                    missing.append(
                        {
                            "package": pkg.published_name,
                            "original": pkg.original_name,
                            "file": fname,
                            "provider": pkg.provider_name,
                        }
                    )

            if found and found.suffix.lower() == ".sys":
                found_low = str(found).lower()
                stem_low = found.stem.lower()
                is_foreign_sys = False
                if host_arch_up in ("AMD64", "X86_64"):
                    is_foreign_sys = (
                        any(m in found_low for m in ("\\x86\\", "\\i386\\", "\\win32\\", "\\arm64\\", "\\arm\\"))
                        or bool(re.search(r"(?:^|[._-])(?:arm64|x86|i386|win32)(?:[._-]|$)", stem_low))
                    )
                elif "ARM" in host_arch_up:
                    is_foreign_sys = (
                        any(m in found_low for m in ("\\x86\\", "\\i386\\", "\\win32\\", "\\amd64\\", "\\x64\\", "\\win64\\"))
                        or bool(re.search(r"(?:^|[._-])(?:amd64|x64|win64|x86|i386|win32)(?:[._-]|$)", stem_low))
                    )
                if is_foreign_sys:
                    continue
                key_p = found_low
                if key_p in checked_sys_paths:
                    continue
                checked_sys_paths.add(key_p)
                pe_res = analyze_pe_binary(found, host_is_64bit=host_64)
                if not pe_res.hvci_compatible:
                    hvci_bad.append(pe_res)

    return missing, hvci_bad


def run_system_health_probe(
    inventory: SystemInventory,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> SystemHealthReport:
    """Erstellt einen umfassenden Live-Stabilitäts-, WHQL- und Sicherheitsbericht."""
    report = SystemHealthReport(
        architecture=platform.machine(),
        is_admin=is_admin(),
        total_connected_devices=len(inventory.connected_devices),
        total_disconnected_devices=len(inventory.disconnected_devices),
        total_oem_packages=len(inventory.oem_packages),
        driverstore_oem_size_bytes=inventory.total_oem_size_bytes,
    )

    if progress_cb:
        progress_cb("Prüfe Hardware, Sicherheit, Driver Verifier & HVCI parallel...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        f_sys = pool.submit(_query_system_hardware_and_security)
        f_ver = pool.submit(_check_driver_verifier_readonly)
        f_ts = pool.submit(_check_test_signing_readonly)
        f_hvci = pool.submit(_scan_oem_sys_files_and_hvci, inventory)

        sys_data = f_sys.result()
        report.driver_verifier_active, report.driver_verifier_flags = f_ver.result()
        report.test_signing_enabled = f_ts.result()
        report.missing_driver_files, report.hvci_incompatible_drivers = f_hvci.result()

    report.os_caption = sys_data.get("os_caption", "") or f"Windows {platform.release()}"
    report.os_build = sys_data.get("os_build", "") or platform.version()
    report.cpu_name = sys_data.get("cpu_name", "")
    gpus = sys_data.get("gpu_names", [])
    report.gpu_names = [g for g in gpus if g] if isinstance(gpus, list) else ([gpus] if gpus else [])
    try:
        report.ram_gb = float(sys_data.get("ram_gb", 0.0) or 0.0)
    except (ValueError, TypeError):
        report.ram_gb = 0.0
    report.motherboard = sys_data.get("motherboard", "")
    report.secure_boot_enabled = sys_data.get("secure_boot", None)
    report.hvci_running = bool(sys_data.get("hvci_running", False))
    report.hvci_configured = bool(sys_data.get("hvci_configured", False))
    report.tpm_present = sys_data.get("tpm_present", None)
    report.tpm_version = str(sys_data.get("tpm_version") or "").strip()
    rbar_raw = sys_data.get("resizable_bar", None)
    report.resizable_bar_enabled = bool(rbar_raw) if isinstance(rbar_raw, bool) else None
    gpu_vers_raw = sys_data.get("gpu_driver_versions", [])
    gpu_vers = [str(v) for v in gpu_vers_raw if v] if isinstance(gpu_vers_raw, list) else ([str(gpu_vers_raw)] if gpu_vers_raw else [])
    if not gpu_vers:
        gpu_vers = [
            d.driver_version
            for d in inventory.connected_devices
            if d.class_name.lower() == "display" and d.driver_version
        ]
    report.wddm_version = _parse_wddm_from_driver_versions(gpu_vers)
    report.hags_enabled = _check_hags_enabled()
    ev_raw = sys_data.get("events", [])
    report.recent_driver_events = ev_raw if isinstance(ev_raw, list) else ([ev_raw] if isinstance(ev_raw, dict) else [])

    report.system_restore_enabled = _check_system_restore_enabled()
    report.reboot_pending, report.reboot_reasons, report.reboot_pending_devices = _detect_pending_reboot(inventory)
    report.minidump_files = _scan_minidumps()

    # Problemgeräte & nicht-WHQL OEM-Pakete sammeln
    report.problem_devices = [d for d in inventory.connected_devices if d.problem_code != 0]
    report.non_whql_oem_packages = [p for p in inventory.oem_packages if not p.whql_verified_hint]

    # --- Gesundheits-Score (0–100) & Handlungsempfehlungen berechnen ---
    score = 100
    recs: list[str] = []

    if report.problem_devices:
        penalty = min(35, len(report.problem_devices) * 12)
        score -= penalty
        recs.append(
            f"{len(report.problem_devices)} Gerät(e) melden einen Windows-Fehlercode (z.B. Code 10/28/43/52). "
            "Prüfen Sie den Bereich 'Werkzeuge → Systeminformationen' für konkrete Diagnosen."
        )

    if report.non_whql_oem_packages:
        penalty = min(20, len(report.non_whql_oem_packages) * 5)
        score -= penalty
        recs.append(
            f"{len(report.non_whql_oem_packages)} OEM-Treiberpaket(e) tragen keinen offiziellen Microsoft WHQL-Signaturgeber."
        )

    if report.test_signing_enabled:
        score -= 15
        recs.append(
            "ACHTUNG: Windows Testsignaturmodus (testsigning) ist aktiv! Dadurch ist die Treibersignatur-Erzwingung abgeschwächt."
        )

    if report.driver_verifier_active:
        score -= 10
        recs.append(
            f"WARNUNG: Der integrierte Windows Driver Verifier ist aktiv (Flags {report.driver_verifier_flags})! "
            "Dies kann zu gezielten Bluescreens führen, falls er nach Tests nicht mit 'verifier /reset' beendet wurde."
        )

    if report.hvci_incompatible_drivers:
        score -= min(15, len(report.hvci_incompatible_drivers) * 5)
        recs.append(
            f"{len(report.hvci_incompatible_drivers)} aktive Kernel-Treiberdatei(en) zeigen HVCI-Auffälligkeiten (W+X / Alignment)."
        )

    if report.missing_driver_files:
        score -= min(15, len(report.missing_driver_files) * 4)
        recs.append(
            f"{len(report.missing_driver_files)} erwartete Treiberdatei(en) fehlen im DriverStore/System32."
        )

    if report.minidump_files:
        score -= min(10, len(report.minidump_files) * 3)
        recs.append(
            f"{len(report.minidump_files)} BSOD-Absturzabbild(er) (Minidumps) gefunden — prüfen Sie vor Updates die Ursache."
        )

    if report.system_restore_enabled is False:
        score -= 8
        recs.append(
            "Windows-Systemwiederherstellung (Computerschutz) ist deaktiviert. Aktivieren Sie sie für maximalen Update-Schutz!"
        )

    if not recs:
        if report.hvci_running and report.secure_boot_enabled is True:
            recs.append(
                "Hervorragender Systemzustand! Alle angeschlossenen Geräte laufen fehlerfrei, "
                "HVCI/SecureBoot sind aktiv und keine kritischen Treiberkonflikte erkannt."
            )
        else:
            recs.append(
                "Alle angeschlossenen Geräte laufen fehlerfrei und es wurden keine kritischen Treiberkonflikte erkannt."
            )

    report.health_score = max(0, min(100, score))
    report.recommendations = recs
    return report
