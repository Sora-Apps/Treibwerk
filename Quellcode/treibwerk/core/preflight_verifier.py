"""10-Punkte-Treiberprüfer (Pre-Flight Sandbox Validator) — prüft Treiber VOR Installation OHNE OS-Eingriff.

Unterstützt:
- Einzelne .inf-Dateien (im Ordner mit zugehörigen .cat/.sys/.dll-Dateien)
- Ganze Treiber-Ordner
- Offizielle Microsoft .cab-Archive (entpackt via nativem expand.exe in isolierte Sandbox)
- .zip-Archive (mit Zip-Slip Path-Traversal-Schutz in isolierte Sandbox)

WICHTIG: Dieser Prüfer ändert KEIN EINZIGES BYTE am Windows-Betriebssystem, DriverStore oder Registry!
"""

from __future__ import annotations

import concurrent.futures
import platform
import re
import shutil
import sys
import tempfile
import zipfile
from datetime import date
from pathlib import Path
from typing import Optional

from treibwerk.config import (
    BOOT_CRITICAL_CLASS_GUIDS,
    SYSTEM_SENSITIVE_CLASS_GUIDS,
    TRUSTED_WHQL_SUBJECT_CNS,
    get_staging_dir,
    is_oem_companion_bloatware_candidate,
)
from treibwerk.core.monitor_color import validate_icc_profile_file
from treibwerk.core.pe_hvci_analyzer import analyze_pe_binary
from treibwerk.core.whql_crypto import (
    verify_catalog_members,
    verify_driver_package_whql,
    verify_file_whql_signature,
)
from treibwerk.models import (
    CheckResult,
    CheckStatus,
    DeviceInfo,
    ParsedInfInfo,
    PreFlightReport,
    WhqlTrustLevel,
)
from treibwerk.utils.inf_parser import parse_inf_file, parse_version_tuple
from treibwerk.utils.win_process import run_cmd


_MAX_ZIP_FILES = 2000
_MAX_ZIP_TOTAL_BYTES = 4 * 1024 * 1024 * 1024  # 4 GB


def _safe_extract_zip(zip_path: Path, target_dir: Path) -> None:
    """Entpackt ein ZIP-Archiv mit striktem Schutz gegen Zip-Slip (Path Traversal) und Zip-Bomben."""
    target_resolved = target_dir.resolve()
    total_written = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_ZIP_FILES:
            raise ValueError(f"ZIP enthält zu viele Einträge ({len(infos)} > {_MAX_ZIP_FILES}).")
        for member in infos:
            dest = (target_dir / member.filename).resolve()
            if not dest.is_relative_to(target_resolved):
                raise ValueError(f"Unsicherer Archivpfad blockiert (Zip-Slip): {member.filename}")
            if member.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                if dest == target_resolved:
                    raise ValueError(f"Unsicherer Archivpfad blockiert (Zip-Slip): {member.filename}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src, open(dest, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > _MAX_ZIP_TOTAL_BYTES:
                            raise ValueError("ZIP-Größenlimit überschritten (mögliche Zip-Bombe).")
                        dst.write(chunk)


def _extract_cab(cab_path: Path, target_dir: Path) -> None:
    """Entpackt ein Microsoft .cab-Treiberpaket via nativem Windows expand.exe mit Pfad-/Größenlimits."""
    cab_res = cab_path.resolve()
    target_res = target_dir.resolve()
    target_res.mkdir(parents=True, exist_ok=True)

    # Vorab-Inspektion der CAB-Einträge (Pfad-Traversal & Dateilimit blockieren)
    # Hinweis: expand.exe -D liefert Zeilen im Format "<cab_pfad>: <dateiname>" sowie eine Summenzeile am Ende.
    rc_d, out_d, _err_d = run_cmd(["expand.exe", "-D", str(cab_res)], timeout=60)
    if rc_d == 0 and out_d:
        cab_prefix_low = f"{str(cab_res).lower()}:"
        cab_name_prefix_low = f"{cab_res.name.lower()}:"
        cab_name_low = cab_res.name.lower()
        member_count = 0
        for raw_ln in out_d.splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith("Microsoft ") or ln.startswith("Copyright "):
                continue
            ln_low = ln.lower()
            if ln_low.startswith(cab_prefix_low):
                entry = ln[len(cab_prefix_low):].strip()
            elif ln_low.startswith(cab_name_prefix_low):
                entry = ln[len(cab_name_prefix_low):].strip()
            else:
                m_cab = re.match(r'^([A-Za-z]:\\[^*?"<>|]+?\.cab):\s*(.+)$', ln, re.IGNORECASE)
                if m_cab and Path(m_cab.group(1)).name.lower() == cab_name_low:
                    entry = m_cab.group(2).strip()
                elif (
                    re.match(r"^\d+\s+\S+", ln)
                    and ":" not in ln
                    and "\\" not in ln
                    and "/" not in ln
                    and ".." not in ln
                ):
                    continue
                else:
                    entry = ln

            if not entry:
                continue
            if re.match(r"^[A-Za-z]:", entry):
                raise ValueError(f"Unsicherer CAB-Eintrag mit Laufwerkspfad: {entry}")
            if entry.startswith(("\\", "/")) or ".." in re.split(r"[/\\]+", entry):
                raise ValueError(f"Unsicherer CAB-Eintrag (Pfad-Traversal): {entry}")
            member_count += 1
            if member_count > _MAX_ZIP_FILES:
                raise ValueError("CAB-Dateilimit überschritten.")

    rc, stdout, stderr = run_cmd(["expand.exe", str(cab_res), "-F:*", str(target_res)], timeout=120)
    if rc != 0:
        raise RuntimeError(f"CAB-Entpacken fehlgeschlagen (Code {rc}): {stderr or stdout}")

    total_bytes = 0
    file_count = 0
    for p in target_res.rglob("*"):
        if not p.is_file():
            continue
        if not p.resolve().is_relative_to(target_res):
            raise ValueError(f"CAB-Ausbruchsversuch erkannt: {p}")
        file_count += 1
        total_bytes += p.stat().st_size
        if file_count > _MAX_ZIP_FILES or total_bytes > _MAX_ZIP_TOTAL_BYTES:
            raise ValueError("CAB-Größen- oder Dateilimit überschritten.")


def prepare_package_sandbox(
    source_path: str | Path,
    sandbox_root: Optional[Path] = None,
) -> tuple[Path, list[Path], bool]:
    """Bereitet ein Treiberpaket zur gefahrlosen Inspektion vor.

    Returns:
        (working_dir, list_of_inf_files, is_temporary_extraction)
    """
    src = Path(source_path)
    if not src.exists():
        raise FileNotFoundError(f"Quelle nicht gefunden: {src}")

    if src.is_file() and src.suffix.lower() == ".inf":
        return src.parent, [src], False

    if src.is_dir():
        infs = sorted(src.rglob("*.inf"))
        return src, infs, False

    ext = src.suffix.lower()
    if ext in (".cab", ".zip"):
        root_dir = sandbox_root if sandbox_root is not None else get_staging_dir()
        root_dir.mkdir(parents=True, exist_ok=True)
        temp_dir = Path(
            tempfile.mkdtemp(
                prefix="tw_preflight_",
                dir=str(root_dir),
            )
        )
        try:
            if ext == ".cab":
                _extract_cab(src, temp_dir)
            else:
                _safe_extract_zip(src, temp_dir)
            infs = sorted(temp_dir.rglob("*.inf"))
            return temp_dir, infs, True
        except Exception:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise

    raise ValueError(f"Nicht unterstütztes Paketformat: {src.suffix} (erwartet .inf, .cab, .zip oder Ordner)")


def _find_file_case_insensitive(
    base_dir: Path,
    relative_or_name: str,
    host_arch: str = "",
) -> Optional[Path]:
    """Sucht eine in der INF deklarierte Datei case-insensitiv (inkl. Host-Arch-Präferenz und CAB-Komprimierung *.??_)."""
    raw_rel = (relative_or_name or "").strip()
    if not raw_rel:
        return None
    p_rel = Path(raw_rel)
    if p_rel.is_absolute() or ".." in p_rel.parts or ":" in raw_rel:
        return None

    base_resolved = base_dir.resolve()
    try:
        direct = (base_dir / p_rel).resolve()
    except OSError:
        return None
    if direct.is_file() and direct.is_relative_to(base_resolved):
        return direct

    target_name = p_rel.name.lower()
    if not target_name or target_name in (".", ".."):
        return None
    sfx = p_rel.suffix.lower()
    comp_name = (f"{p_rel.stem}.{sfx[1:-1]}_").lower() if len(sfx) >= 2 else ""

    arch_up = (host_arch or platform.machine()).upper()
    pref_dirs = ("arm64", "arm") if "ARM" in arch_up else ("amd64", "x64", "win64")
    foreign_dirs = ("x86", "i386", "win32", "amd64", "x64") if "ARM" in arch_up else ("x86", "i386", "win32", "arm64", "arm")

    def _pick_best(cands: list[Path]) -> Optional[Path]:
        if not cands:
            return None
        if len(cands) == 1:
            return cands[0]

        def _score(p: Path) -> tuple[int, int, str]:
            try:
                parts = [pt.lower() for pt in p.relative_to(base_dir).parts[:-1]]
            except ValueError:
                parts = [pt.lower() for pt in p.parts[:-1]]
            has_pref = any(pt in pref_dirs for pt in parts)
            has_foreign = any(pt in foreign_dirs for pt in parts)
            arch_rank = 0 if has_pref else (2 if has_foreign else 1)
            return (arch_rank, len(parts), str(p).lower())

        cands.sort(key=_score)
        return cands[0]

    exact_hits: list[Path] = []
    comp_hits: list[Path] = []
    for p in base_dir.rglob("*"):
        if not p.is_file():
            continue
        nl = p.name.lower()
        if nl == target_name:
            exact_hits.append(p)
        elif comp_name and nl == comp_name:
            comp_hits.append(p)

    return _pick_best(exact_hits) or _pick_best(comp_hits)


def _is_ms_signed_redistributable_helper(path: Path) -> bool:
    """Prüft, ob eine unreferenzierte Hilfsdatei ein offiziell Microsoft-signierter CoInstaller/DPInst ist."""
    nl = path.name.lower()
    is_known_helper = (
        (nl.startswith("dpinst") and nl.endswith(".exe"))
        or (nl.startswith("wdfcoinstaller") and nl.endswith(".dll"))
        or (nl.startswith("winusbcoinstaller") and nl.endswith(".dll"))
    )
    if not is_known_helper:
        return False
    try:
        sig = verify_file_whql_signature(path)
        issuer_blob = f"{sig.issuer_cn} {sig.issuer_subject}".lower()
        return bool(
            sig.is_valid_signature
            and sig.signer_cn in TRUSTED_WHQL_SUBJECT_CNS
            and "microsoft" in issuer_blob
        )
    except Exception:
        return False


def _is_compressed_driver_file(path: Path) -> bool:
    if not path.name.endswith("_") or not path.is_file():
        return False
    try:
        with open(path, "rb") as f:
            return f.read(4) in (b"MSCF", b"SZDD")
    except OSError:
        return False


def _expand_compressed_file_to_dir(
    src_file: Path,
    out_dir: Path,
    orig_name_hint: str = "",
) -> Optional[Path]:
    out_res = out_dir.resolve()
    out_res.mkdir(parents=True, exist_ok=True)
    src_res = src_file.resolve()
    try:
        with open(src_res, "rb") as f:
            magic = f.read(4)
    except OSError:
        return None
    if magic == b"MSCF":
        rc, _out, _err = run_cmd(["expand.exe", str(src_res), "-F:*", str(out_res)], timeout=60)
        if rc != 0:
            return None
        extracted = [p for p in out_res.rglob("*") if p.is_file() and p.resolve().is_relative_to(out_res)]
        if len(extracted) == 1:
            return extracted[0]
        if len(extracted) > 1 and orig_name_hint:
            hint_low = Path(orig_name_hint).name.lower()
            matches = [p for p in extracted if p.name.lower() == hint_low]
            if len(matches) == 1:
                return matches[0]
        return None
    if magic == b"SZDD":
        target_name = Path(orig_name_hint).name if orig_name_hint else src_res.name
        if not target_name or target_name in (".", ".."):
            return None
        try:
            dst = (out_res / target_name).resolve()
        except OSError:
            return None
        if not dst.is_relative_to(out_res) or dst == out_res:
            return None
        rc, _out, _err = run_cmd(["expand.exe", str(src_res), str(dst)], timeout=60)
        return dst if (rc == 0 and dst.is_file() and dst.resolve().is_relative_to(out_res)) else None
    return None


def _parse_iso_date_safe(val: str) -> Optional[date]:
    s = (val or "").strip()
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        try:
            return date(int(s[:4]), int(s[5:7]), int(s[8:10]))
        except ValueError:
            return None
    return None


def _match_devices_by_hwid(inf_hwids: list[str], system_devices: list[DeviceInfo]) -> list[DeviceInfo]:
    """Vergleicht die Hardware-IDs aus der INF gegen alle echten Geräte dieses PCs."""
    if not inf_hwids or not system_devices:
        return []
    inf_set = {h.upper().strip() for h in inf_hwids if h.strip()}
    matched: list[DeviceInfo] = []
    seen: set[str] = set()
    for dev in system_devices:
        dev_ids = {h.upper().strip() for h in (dev.hardware_ids + dev.compatible_ids) if h.strip()}
        if inf_set.intersection(dev_ids):
            if dev.instance_id not in seen:
                seen.add(dev.instance_id)
                matched.append(dev)
    return matched


def _extract_max_host_os_build(target_architectures: list[str], host_arch: str) -> int:
    """Extrahiert die höchste Ziel-OS-Buildnummer (z. B. 21262 aus NTamd64.10.0...21262) passend zur Host-Architektur."""
    arch_tok = "ntarm64" if "ARM" in host_arch else "ntamd64"
    max_build = 0
    for dec in target_architectures:
        dl = dec.strip().lower()
        if arch_tok not in dl:
            continue
        m = re.search(r"\.\.\.(\d+)$", dl)
        if m:
            max_build = max(max_build, int(m.group(1)))
            continue
        nums = [int(n) for n in re.findall(r"\d+", dl) if int(n) >= 10000]
        if nums:
            max_build = max(max_build, max(nums))
    return max_build


def run_preflight_verification(
    source_path: str | Path,
    system_devices: list[DeviceInfo],
    strict_whql: bool = True,
    hvci_active_on_host: bool = True,
    selected_inf: Optional[str | Path] = None,
    keep_extracted: bool = False,
    sandbox_root: Optional[Path] = None,
    block_downgrade: bool = False,
    target_device_instance_id: str = "",
) -> PreFlightReport:
    """Führt den vollständigen 10-Punkte-Treiberprüfer ohne jeglichen OS-Eingriff durch."""
    src = Path(source_path)
    working_dir, infs, is_temp = prepare_package_sandbox(src, sandbox_root=sandbox_root)
    report: Optional[PreFlightReport] = None
    host_arch = platform.machine().upper()
    expand_tmp_dir: Optional[Path] = None

    try:
        parsed_by_inf: dict[Path, ParsedInfInfo] = {}
        if selected_inf:
            inf_path = Path(selected_inf)
        elif infs:
            for cand in infs:
                parsed_by_inf[cand] = parse_inf_file(cand)
            if len(infs) > 1:
                try:
                    host_build = int(sys.getwindowsversion().build)
                except Exception:
                    host_build = 0
                best_inf = infs[0]
                best_rank = (-1, -1, -1, -1)
                for cand in infs:
                    parsed_c = parsed_by_inf[cand]
                    hits = (
                        len(_match_devices_by_hwid(parsed_c.hardware_ids, system_devices))
                        if system_devices
                        else 0
                    )
                    max_build = _extract_max_host_os_build(parsed_c.target_architectures, host_arch)
                    build_compat = 1 if (host_build <= 0 or max_build <= host_build) else 0
                    syntax_ok = 1 if not parsed_c.syntax_errors else 0
                    rank = (hits, build_compat, max_build, syntax_ok)
                    if rank > best_rank:
                        best_rank = rank
                        best_inf = cand
                inf_path = best_inf
            else:
                inf_path = infs[0]
        else:
            report = PreFlightReport(
                source_path=str(src),
                extracted_dir=str(working_dir),
                inf_path="",
                overall_safe_to_install=False,
                whql_passed=False,
                risk_level="BLOCKIERT",
                verdict_title="Keine .INF-Datei im Paket gefunden",
                verdict_summary="Das ausgewählte Paket enthält keine gültige Windows-Treiber-INF-Datei.",
            )
            report.checks.append(
                CheckResult(
                    id="inf_syntax",
                    title="1. INF-Struktur & Syntax",
                    status=CheckStatus.FAIL,
                    summary="Keine .inf-Datei im Paket gefunden.",
                    blocking=True,
                )
            )
            return report

        pkg_dir = inf_path.parent.resolve()
        parsed = parsed_by_inf.get(inf_path) or parse_inf_file(inf_path)

        report = PreFlightReport(
            source_path=str(src),
            extracted_dir=str(working_dir),
            inf_path=str(inf_path),
            parsed_inf=parsed,
        )

        # ------------------------------------------------------------------
        # CHECK 1: INF-Struktur & Syntax
        # ------------------------------------------------------------------
        if parsed.syntax_errors:
            report.checks.append(
                CheckResult(
                    id="inf_syntax",
                    title="1. INF-Struktur & Syntax",
                    status=CheckStatus.FAIL,
                    summary="INF-Datei enthält Strukturfehler.",
                    details="\n".join(parsed.syntax_errors),
                    blocking=True,
                )
            )
        else:
            report.checks.append(
                CheckResult(
                    id="inf_syntax",
                    title="1. INF-Struktur & Syntax",
                    status=CheckStatus.PASS,
                    summary=f"{parsed.file_name} gültig ({parsed.provider or 'Unbekannt'}, v{parsed.driver_version}, Klasse: {parsed.inf_class})",
                    details=(
                        f"Encoding: {parsed.encoding} | Datum: {parsed.driver_date} | "
                        f"ClassGUID: {parsed.class_guid} | {len(parsed.hardware_ids)} Hardware-ID(s) deklariert."
                    ),
                )
            )

        # ------------------------------------------------------------------
        # CHECK 2: Architektur & Windows-Kompatibilität
        # ------------------------------------------------------------------
        host_is_64 = host_arch in ("AMD64", "X86_64", "ARM64")
        decs_lower = [d.lower() for d in parsed.target_architectures]
        if host_arch in ("AMD64", "X86_64"):
            supports_amd64 = (
                any("ntamd64" in d for d in decs_lower)
                or (not decs_lower)  # undekorierte generische INF
            )
            non_amd64_explicit = bool(decs_lower) and (not supports_amd64) and all(
                any(tok in d for tok in ("ntx86", "ntarm64", "ntarm", "ntia64"))
                for d in decs_lower
            )
            only_x86 = bool(decs_lower) and all("ntx86" in d and "amd64" not in d for d in decs_lower)
            only_arm64 = bool(decs_lower) and all("ntarm64" in d and "amd64" not in d for d in decs_lower)
            if only_x86 or only_arm64 or non_amd64_explicit:
                target_lbl = "32-Bit (x86)" if only_x86 else ("ARM64" if only_arm64 else "Nicht-AMD64")
                report.checks.append(
                    CheckResult(
                        id="arch_os",
                        title="2. Architektur & Windows-Version",
                        status=CheckStatus.FAIL,
                        summary=f"Treiber ist nur für {target_lbl}, Ihr System ist 64-Bit (AMD64)!",
                        details=f"Deklarierte Zielarchitekturen: {', '.join(parsed.target_architectures)}",
                        blocking=True,
                    )
                )
            elif supports_amd64:
                report.checks.append(
                    CheckResult(
                        id="arch_os",
                        title="2. Architektur & Windows-Version",
                        status=CheckStatus.PASS,
                        summary="Kompatibel mit 64-Bit Windows (AMD64).",
                        details=f"Zieldekorationen: {', '.join(parsed.target_architectures) or 'Architekturunabhängig'}",
                    )
                )
            else:
                report.checks.append(
                    CheckResult(
                        id="arch_os",
                        title="2. Architektur & Windows-Version",
                        status=CheckStatus.WARN,
                        summary="Zielarchitektur in INF nicht eindeutig AMD64.",
                        details=f"Gefundene Dekorationen: {', '.join(parsed.target_architectures)}",
                    )
                )
        elif host_arch == "ARM64":
            supports_arm64 = any("ntarm64" in d for d in decs_lower) or (not decs_lower)
            if not supports_arm64:
                report.checks.append(
                    CheckResult(
                        id="arch_os",
                        title="2. Architektur & Windows-Version",
                        status=CheckStatus.FAIL,
                        summary="Treiber unterstützt kein Windows ARM64!",
                        details=f"Deklarierte Zielarchitekturen: {', '.join(parsed.target_architectures)}",
                        blocking=True,
                    )
                )
            else:
                report.checks.append(
                    CheckResult(
                        id="arch_os",
                        title="2. Architektur & Windows-Version",
                        status=CheckStatus.PASS,
                        summary="Kompatibel mit Windows 11 ARM64.",
                        details=f"Zieldekorationen: {', '.join(parsed.target_architectures) or 'Architekturunabhängig'}",
                    )
                )
        else:
            report.checks.append(
                CheckResult(
                    id="arch_os",
                    title="2. Architektur & Windows-Version",
                    status=CheckStatus.INFO,
                    summary=f"Systemarchitektur: {host_arch}",
                    details=f"INF-Dekorationen: {', '.join(parsed.target_architectures) or 'Keine'}",
                )
            )

        # ------------------------------------------------------------------
        # CHECK 3: Hardware-ID-Abgleich mit DIESEM PC
        # ------------------------------------------------------------------
        matched_devices = _match_devices_by_hwid(parsed.hardware_ids, system_devices)
        report.matched_devices = matched_devices
        if not system_devices:
            report.checks.append(
                CheckResult(
                    id="hwid_match",
                    title="3. Hardware-ID-Abgleich (dieser PC)",
                    status=CheckStatus.WARN,
                    summary="Kein Geräte-Inventar übergeben — HWID-Abgleich übersprungen.",
                )
            )
        elif matched_devices:
            names = ", ".join(d.description for d in matched_devices[:4])
            if len(matched_devices) > 4:
                names += f" (+{len(matched_devices) - 4} weitere)"
            report.checks.append(
                CheckResult(
                    id="hwid_match",
                    title="3. Hardware-ID-Abgleich (dieser PC)",
                    status=CheckStatus.PASS,
                    summary=f"Passt exakt zu {len(matched_devices)} installierten Gerät(en) auf diesem PC.",
                    details=f"Passende Hardware: {names}",
                )
            )
        else:
            is_printer_inf = (parsed.inf_class or "").strip().lower() == "printer"
            sample_hwids = ", ".join(parsed.hardware_ids[:4]) if parsed.hardware_ids else "Keine"
            if is_printer_inf:
                report.checks.append(
                    CheckResult(
                        id="hwid_match",
                        title="3. Hardware-ID-Abgleich (dieser PC)",
                        status=CheckStatus.WARN,
                        summary="Keine Übereinstimmung mit aktuell angeschlossener Hardware gefunden!",
                        details=(
                            f"Die INF enthält {len(parsed.hardware_ids)} Hardware-ID(s), aber keines Ihrer "
                            "aktuell verbundenen Geräte nutzt diese IDs. Bei Druckern kann die Bindung dennoch über den Print Spooler erfolgen."
                        ),
                    )
                )
            else:
                report.checks.append(
                    CheckResult(
                        id="hwid_match",
                        title="3. Hardware-ID-Abgleich (dieser PC)",
                        status=CheckStatus.FAIL,
                        summary="BLOCKIERT: Paket-Hardware-IDs passen zu keinem angeschlossenen Gerät auf diesem PC!",
                        details=(
                            f"Windows PnP kann dieses Paket nicht an ein vorhandenes Gerät binden "
                            f"(z. B. Katalog-Teilstring-Treffer wie '&MI_00' vs. Gerät ohne '&MI_00').\n"
                            f"Beispiel-HWIDs in der INF: {sample_hwids}"
                        ),
                        blocking=True,
                    )
                )

        # ------------------------------------------------------------------
        # CHECK 4: Dateivollständigkeit (alle in INF referenzierten Dateien vorhanden?)
        # ------------------------------------------------------------------
        found_files: list[Path] = []
        found_orig_names: dict[Path, str] = {}
        missing_files: list[str] = []
        for fname in parsed.referenced_files:
            fp = _find_file_case_insensitive(pkg_dir, fname, host_arch=host_arch)
            if fp:
                found_files.append(fp)
                found_orig_names[fp.resolve()] = Path(fname).name
            else:
                missing_files.append(fname)

        # Bei Universal-INFs im DriverStore können fremdarchitektonische Dateien in [SourceDisksFiles] stehen
        foreign_arch_rx = (
            r"(?:^|[._/\\-])(?:x86|i386|amd64|x64|32v|64v)(?:[._/\\-]|$)"
            if "ARM" in host_arch
            else r"(?:^|[._/\\-])(?:arm64|arm|i386|x86|32v|64a)(?:[._/\\-]|$)"
        )
        if missing_files and found_files:
            missing_files = [
                mf for mf in missing_files
                if not re.search(foreign_arch_rx, mf.lower())
            ]

        # Katalog für gewählte INF vorab auflösen (wird auch für Multi-INF-Scoping benötigt)
        cat_path: Optional[Path] = None
        for cat_name in parsed.catalog_files:
            c = _find_file_case_insensitive(pkg_dir, cat_name)
            if c:
                cat_path = c
                break
        expanded_binary_pairs: list[tuple[Path, Path]] = []
        if cat_path is None:
            cats_in_dir = sorted(pkg_dir.glob("*.cat"))
            if cats_in_dir:
                cat_path = cats_in_dir[0]

        # Zusätzlich echte .sys/.dll/.exe Dateien im Paketordner einsammeln (falls INF Include/Needs nutzt)
        # Bei Multi-INF-/Multi-CAT-Paketen (z. B. Intel Wi-Fi Netwtw08 + Netwtw6e) gehören andere Binaries
        # nur dann nicht zur Prüfung, wenn sie explizit zu einer Geschwister-INF gehören UND durch deren
        # gültig WHQL-signierten Geschwister-Katalog kryptografisch bestätigt sind.
        own_binary_paths = sorted(
            {p.resolve() for p in found_files if p.suffix.lower() in (".sys", ".dll", ".exe")}
        )
        discovered_bins = sorted(
            p.resolve() for p in pkg_dir.rglob("*")
            if p.is_file() and p.suffix.lower() in (".sys", ".dll", ".exe")
        )
        own_bin_set = set(own_binary_paths)
        extra_bins = [bp for bp in discovered_bins if bp not in own_bin_set]

        sibling_infs = [
            p for p in sorted(pkg_dir.glob("*.inf"))
            if p.resolve() != inf_path.resolve()
        ]
        sibling_verified_bins: set[Path] = set()
        if extra_bins and sibling_infs:
            sibling_cat_candidates: list[Path] = []
            seen_sib_cats: set[Path] = {cat_path.resolve()} if cat_path is not None else set()
            parsed_siblings: list[tuple[Path, ParsedInfInfo, set[Path]]] = []
            for sib_inf in sibling_infs:
                parsed_sib = parsed_by_inf.get(sib_inf) or parse_inf_file(sib_inf)
                sib_refs: set[Path] = set()
                for fname in parsed_sib.referenced_files:
                    sf = _find_file_case_insensitive(pkg_dir, fname, host_arch=host_arch)
                    if sf is not None:
                        sib_refs.add(sf.resolve())
                parsed_siblings.append((sib_inf, parsed_sib, sib_refs))
                for sib_cat_name in parsed_sib.catalog_files:
                    sc = _find_file_case_insensitive(pkg_dir, sib_cat_name)
                    if sc is not None and sc.resolve() not in seen_sib_cats:
                        seen_sib_cats.add(sc.resolve())
                        sibling_cat_candidates.append(sc)
            for sc in sorted(pkg_dir.glob("*.cat")):
                if sc.resolve() not in seen_sib_cats:
                    seen_sib_cats.add(sc.resolve())
                    sibling_cat_candidates.append(sc)

            for sib_cat in sibling_cat_candidates:
                sib_sig = verify_file_whql_signature(sib_cat)
                if not (sib_sig.is_valid_signature and sib_sig.is_whql_certified):
                    continue
                # Nur Geschwister-INFs vertrauen, die selbst kryptografisch durch sib_cat gedeckt sind
                trusted_sib_refs: set[Path] = set()
                for sib_inf, _ps, sib_refs in parsed_siblings:
                    _inf_ok, inf_failed = verify_catalog_members(sib_cat, [sib_inf])
                    if not inf_failed:
                        trusted_sib_refs.update(sib_refs)
                if not trusted_sib_refs:
                    continue
                remaining = [bp for bp in extra_bins if bp in trusted_sib_refs and bp not in sibling_verified_bins]
                if not remaining:
                    continue
                _v_cnt, failed_names = verify_catalog_members(sib_cat, remaining)
                for bp in remaining:
                    is_failed = any(fn == bp.name or fn.startswith(f"{bp.name} ") for fn in failed_names)
                    if not is_failed:
                        sibling_verified_bins.add(bp)

        unowned_extra_bins = [
            bp for bp in extra_bins
            if bp not in sibling_verified_bins and not _is_ms_signed_redistributable_helper(bp)
        ]
        all_binary_paths = sorted({*own_binary_paths, *unowned_extra_bins})

        if missing_files:
            report.checks.append(
                CheckResult(
                    id="file_completeness",
                    title="4. Paket-Vollständigkeit",
                    status=CheckStatus.FAIL,
                    summary=f"{len(missing_files)} in der INF referenzierte Datei(en) fehlen im Paket!",
                    details="Fehlende Dateien: " + ", ".join(missing_files[:10]),
                    blocking=True,
                )
            )
        else:
            report.checks.append(
                CheckResult(
                    id="file_completeness",
                    title="4. Paket-Vollständigkeit",
                    status=CheckStatus.PASS,
                    summary=f"Alle {len(found_files)} deklarierten Treiberdateien vorhanden ({len(all_binary_paths)} Binärdateien).",
                    details=", ".join(p.name for p in found_files[:12]) or "Reines INF-/Konfigurationspaket.",
                )
            )

        # ------------------------------------------------------------------
        # CHECK 5, 6 & 7: Katalog-Signatur, STRIKTE WHQL-Zertifizierung & Einzeldatei-Hashes
        # ------------------------------------------------------------------
        expanded_binary_pairs: list[tuple[Path, Path]] = []
        if cat_path is None:
            report.checks.append(
                CheckResult(
                    id="cat_signature",
                    title="5. Digitale Katalog-Signatur (.cat)",
                    status=CheckStatus.FAIL,
                    summary="Keine Sicherheitskatalog-Datei (.cat) im Treiberpaket vorhanden!",
                    details="Ohne signierte .cat-Datei ist keine WHQL-Prüfung möglich.",
                    blocking=True,
                )
            )
            report.checks.append(
                CheckResult(
                    id="whql_certification",
                    title="6. Microsoft WHQL-Zertifizierung",
                    status=CheckStatus.FAIL,
                    summary="BLOCKIERT: Treiber ist NICHT WHQL-zertifiziert (kein Katalog).",
                    blocking=strict_whql,
                )
            )
            report.checks.append(
                CheckResult(
                    id="catalog_hashes",
                    title="7. Katalog-Integrität (Einzeldatei-Hashes)",
                    status=CheckStatus.FAIL,
                    summary="Keine Katalog-Hashprüfung möglich.",
                    blocking=True,
                )
            )
            report.whql_passed = False
        else:
            # Alle relevanten Dateien (INF + alle gefundenen Paketdateien + entdeckte Binaries) gegen signierten Katalog hashen!
            # CAB-komprimierte Einzeldateien (*.??_ mit MSCF-Header) vor dem Hashen on-the-fly entpacken.
            files_to_hash: list[Path] = [inf_path]
            seen_h = {inf_path.resolve()}
            for f in [*found_files, *all_binary_paths]:
                r = f.resolve()
                if r not in seen_h and f.suffix.lower() != ".cat":
                    seen_h.add(r)
                    files_to_hash.append(f)

            compressed_indices = [i for i, fp in enumerate(files_to_hash) if _is_compressed_driver_file(fp)]
            if compressed_indices:
                root_exp = sandbox_root if sandbox_root is not None else get_staging_dir()
                root_exp.mkdir(parents=True, exist_ok=True)
                expand_tmp_dir = Path(tempfile.mkdtemp(prefix="tw_exp_", dir=str(root_exp)))

                def _expand_task(idx_pos: int) -> tuple[int, Optional[Path]]:
                    src_f = files_to_hash[idx_pos]
                    hint = found_orig_names.get(src_f.resolve(), "")
                    return idx_pos, _expand_compressed_file_to_dir(
                        src_f,
                        expand_tmp_dir / str(idx_pos),
                        orig_name_hint=hint,
                    )

                with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(compressed_indices))) as pool:
                    for idx_pos, exp_path in pool.map(_expand_task, compressed_indices):
                        if exp_path is not None:
                            orig_src_p = files_to_hash[idx_pos]
                            files_to_hash[idx_pos] = exp_path
                            if exp_path.suffix.lower() in (".sys", ".dll", ".exe"):
                                expanded_binary_pairs.append((orig_src_p, exp_path))

            whql_info = verify_driver_package_whql(cat_path, files_to_hash)
            report.whql_info = whql_info

            # Check 5: WinVerifyTrust Signatur
            if whql_info.is_valid_signature:
                report.checks.append(
                    CheckResult(
                        id="cat_signature",
                        title="5. Digitale Katalog-Signatur (.cat)",
                        status=CheckStatus.PASS,
                        summary=f"Katalog '{cat_path.name}' besitzt eine gültige digitale Signatur.",
                        details=(
                            f"Signaturgeber: {whql_info.signer_cn} | Aussteller: {whql_info.issuer_cn}\n"
                            f"Fingerabdruck: {whql_info.thumbprint} | Zeitstempel: {'Ja' if whql_info.timestamp_present else 'Nein'}"
                        ),
                    )
                )
            else:
                report.checks.append(
                    CheckResult(
                        id="cat_signature",
                        title="5. Digitale Katalog-Signatur (.cat)",
                        status=CheckStatus.FAIL,
                        summary=f"Signatur ungültig oder manipuliert ({whql_info.winverify_status_hex})!",
                        details=whql_info.status_message,
                        blocking=True,
                    )
                )

            # Check 6: Strikte WHQL-Zertifizierung (EKU + Microsoft WHQL Publisher)
            if whql_info.is_whql_certified and whql_info.trust_level in (
                WhqlTrustLevel.WHQL_VERIFIED,
                WhqlTrustLevel.MICROSOFT_INBOX,
            ):
                report.whql_passed = True
                badge = "Microsoft WHQL / WHCP verifiziert" if whql_info.trust_level == WhqlTrustLevel.WHQL_VERIFIED else "Microsoft Windows Inbox-Treiber"
                report.checks.append(
                    CheckResult(
                        id="whql_certification",
                        title="6. Microsoft WHQL-Zertifizierung",
                        status=CheckStatus.PASS,
                        summary=f"BESTÄTIGT: {badge}",
                        details=(
                            f"Subject: {whql_info.signer_subject}\n"
                            f"Aussteller: {whql_info.issuer_subject}\n"
                            f"WHQL-EKUs: {', '.join(whql_info.eku_oids)}"
                        ),
                    )
                )
            else:
                report.whql_passed = False
                whql_fail_sum = (
                    "BLOCKIERT: WHQL-Katalog signiert, aber Datei-Integrität (Katalog-Hashes) verletzt!"
                    if (whql_info.is_valid_signature and whql_info.failed_member_files)
                    else "BLOCKIERT: Keine offizielle Microsoft WHQL-Signatur nachweisbar!"
                )
                report.checks.append(
                    CheckResult(
                        id="whql_certification",
                        title="6. Microsoft WHQL-Zertifizierung",
                        status=CheckStatus.FAIL,
                        summary=whql_fail_sum,
                        details=(
                            f"Status: {whql_info.trust_level.value} | Signaturgeber: {whql_info.signer_cn or 'Keiner'}\n"
                            f"Gefundene EKUs: {', '.join(whql_info.eku_oids) or 'Keine'}\n"
                            "Treibwerk blockiert nicht-WHQL-zertifizierte Treiber zum Schutz Ihres Betriebssystems."
                        ),
                        blocking=strict_whql,
                    )
                )

            # Check 7: Einzeldatei-Hashprüfung gegen Katalog
            if not whql_info.is_valid_signature or whql_info.verified_member_files == 0 or whql_info.failed_member_files:
                fail_detail = (
                    "Fehlgeschlagene Dateien: " + ", ".join(whql_info.failed_member_files[:10])
                    if whql_info.failed_member_files
                    else (whql_info.status_message or "Katalog-Signatur ungültig — Einzeldatei-Hashes nicht vertrauenswürdig.")
                )
                fail_sum = (
                    f"MANIPULATIONSWARNUNG: {len(whql_info.failed_member_files)} Datei(en) nicht im signierten Katalog!"
                    if whql_info.failed_member_files
                    else "Katalog-Integrität nicht bestätigt (Signatur ungültig oder 0 geprüfte Dateien)."
                )
                report.checks.append(
                    CheckResult(
                        id="catalog_hashes",
                        title="7. Katalog-Integrität (Einzeldatei-Hashes)",
                        status=CheckStatus.FAIL,
                        summary=fail_sum,
                        details=fail_detail,
                        blocking=True,
                    )
                )
            else:
                report.checks.append(
                    CheckResult(
                        id="catalog_hashes",
                        title="7. Katalog-Integrität (Einzeldatei-Hashes)",
                        status=CheckStatus.PASS,
                        summary=f"Alle {whql_info.verified_member_files} geprüften Paketdateien stimmen kryptografisch mit dem WHQL-Katalog überein.",
                        details="Keinerlei nachträgliche Veränderung an .inf- oder Binärdateien festgestellt.",
                    )
                )

        # ------------------------------------------------------------------
        # CHECK 8: PE-Binär- & HVCI-Kernisolierungs-Prüfung (.sys/.dll)
        # ------------------------------------------------------------------
        # Bei Multi-Arch-Paketen (Unterordner ODER flache *.ARM64.sys/*.x86.sys-Dateien) Fremdarchitekturen ausnehmen, wenn Host-Binaries vorhanden sind
        def _is_host_arch_binary(bp: Path) -> bool:
            try:
                rel_parts = bp.resolve().relative_to(pkg_dir).parts[:-1]
            except ValueError:
                rel_parts = ()
            if host_arch in ("AMD64", "X86_64"):
                return (
                    not any(part.lower() in ("x86", "i386", "win32", "arm64", "arm") for part in rel_parts)
                    and not re.search(r"(?:^|[._-])(?:arm64|x86|i386|win32)(?:[._-]|$)", bp.stem.lower())
                )
            if "ARM" in host_arch:
                return (
                    not any(part.lower() in ("x86", "i386", "win32", "amd64", "x64", "win64") for part in rel_parts)
                    and not re.search(r"(?:^|[._-])(?:amd64|x64|win64|x86|i386|win32)(?:[._-]|$)", bp.stem.lower())
                )
            return True

        target_binaries = all_binary_paths
        if host_arch in ("AMD64", "X86_64") or "ARM" in host_arch:
            filtered_bins = [bp for bp in all_binary_paths if _is_host_arch_binary(bp)]
            if filtered_bins:
                target_binaries = filtered_bins
        pe_results = [analyze_pe_binary(bp, host_is_64bit=host_is_64) for bp in target_binaries]
        seen_pe_paths = {str(Path(r.file_path).resolve()).lower() for r in pe_results}
        for orig_src_p, exp_p in expanded_binary_pairs:
            if not _is_host_arch_binary(orig_src_p):
                continue
            orig_key = str(orig_src_p.resolve()).lower()
            if orig_key in seen_pe_paths:
                continue
            seen_pe_paths.add(orig_key)
            pe_res = analyze_pe_binary(exp_p, host_is_64bit=host_is_64)
            pe_res.file_path = str(orig_src_p)
            pe_results.append(pe_res)
        report.pe_results = pe_results
        kernel_pe = [r for r in pe_results if r.is_kernel_driver]
        pe_errors = [f"{r.file_name}: {iss}" for r in pe_results for iss in r.issues]
        pe_warnings = [f"{r.file_name}: {w}" for r in pe_results for w in r.warnings]

        if not pe_results:
            report.checks.append(
                CheckResult(
                    id="pe_hvci_safety",
                    title="8. Binär- & HVCI-Kernisolierungsprüfung",
                    status=CheckStatus.PASS,
                    summary="Keine ausführbaren Kernel-Binärdateien (.sys) enthalten (reines Konfigurations-/INF-Paket).",
                )
            )
        elif pe_errors:
            report.checks.append(
                CheckResult(
                    id="pe_hvci_safety",
                    title="8. Binär- & HVCI-Kernisolierungsprüfung",
                    status=CheckStatus.FAIL,
                    summary=f"{len(pe_errors)} kritische(s) Binär-/HVCI-Problem(e) erkannt — BSOD-/Ladefehler-Risiko!",
                    details="\n".join(pe_errors[:8]),
                    blocking=True,
                )
            )
        elif pe_warnings:
            report.checks.append(
                CheckResult(
                    id="pe_hvci_safety",
                    title="8. Binär- & HVCI-Kernisolierungsprüfung",
                    status=CheckStatus.WARN if hvci_active_on_host else CheckStatus.PASS,
                    summary=(
                        f"{len(pe_results)} Binärdatei(en) geprüft ({len(kernel_pe)} Kernel-Treiber): "
                        "HVCI-kompatibel (keine W+X-Sektionen, gültige Checksummen), mit Hinweisen."
                    ),
                    details="\n".join(pe_warnings[:8]),
                )
            )
        else:
            report.checks.append(
                CheckResult(
                    id="pe_hvci_safety",
                    title="8. Binär- & HVCI-Kernisolierungsprüfung",
                    status=CheckStatus.PASS,
                    summary=(
                        f"Alle {len(pe_results)} Binärdateien ({len(kernel_pe)} Kernel-.sys) bestehen x64-, "
                        "Prüfsummen- und HVCI-Kernisolierungstests."
                    ),
                    details="Keine W+X-Sektionen, SectionAlignment >= 4 KB, gültige PE-Header-Prüfsummen.",
                )
            )

        # ------------------------------------------------------------------
        # CHECK 9: Versions- & Downgrade-Schutz
        # ------------------------------------------------------------------
        new_ver = parse_version_tuple(parsed.driver_version)
        if not matched_devices:
            report.checks.append(
                CheckResult(
                    id="version_guard",
                    title="9. Versions- & Downgrade-Schutz",
                    status=CheckStatus.INFO,
                    summary=f"Paketversion: {parsed.driver_version} ({parsed.driver_date}) — kein aktives Zielgerät zum Vergleich.",
                )
            )
        else:
            downgrades: list[str] = []
            upgrades: list[str] = []
            same_ver: list[str] = []
            upgrade_ids: set[str] = set()
            same_ids: set[str] = set()
            downgrade_ids: set[str] = set()
            matched_inst_ids: set[str] = set()
            for dev in matched_devices:
                inst_key = (dev.instance_id or "").strip().upper()
                if inst_key:
                    matched_inst_ids.add(inst_key)
                cur_ver = parse_version_tuple(dev.driver_version)
                if dev.problem_code == 28 or cur_ver == (0,):
                    upgrades.append(f"{dev.description}: aktuell ohne Treiber/Version -> {parsed.driver_version}")
                    if inst_key:
                        upgrade_ids.add(inst_key)
                    continue
                is_dev_inbox = bool(
                    dev.is_inbox
                    or dev.driver_date == "2006-06-21"
                    or re.match(r"^10\.0\.2\d{4}\.", (dev.driver_version or "").strip())
                )
                is_pkg_inbox = bool(re.match(r"^10\.0\.\d{5}\.", (parsed.driver_version or "").strip()))
                min_oem_date_str = "2012-01-01" if (dev.class_name or "").strip().lower() in ("printer", "monitor") else "2019-01-01"
                pkg_d = _parse_iso_date_safe(parsed.driver_date)
                cur_d = _parse_iso_date_safe(dev.driver_date)
                min_oem_d = _parse_iso_date_safe(min_oem_date_str)
                if (
                    is_dev_inbox
                    and not is_pkg_inbox
                    and (dev.driver_date or "").strip() == "2006-06-21"
                    and pkg_d is not None
                    and min_oem_d is not None
                    and pkg_d >= min_oem_d
                ):
                    upgrades.append(f"{dev.description}: Windows-Inbox ({dev.driver_version}) -> OEM v{parsed.driver_version} (Update)")
                    if inst_key:
                        upgrade_ids.add(inst_key)
                    continue
                if is_dev_inbox and cur_d is not None and pkg_d is not None and pkg_d < cur_d and not is_pkg_inbox:
                    downgrades.append(f"{dev.description}: installiert v{dev.driver_version} ({dev.driver_date}) > Paket v{parsed.driver_version} ({parsed.driver_date})")
                    if inst_key:
                        downgrade_ids.add(inst_key)
                    continue
                if new_ver > cur_ver:
                    upgrades.append(f"{dev.description}: {dev.driver_version} -> {parsed.driver_version} (Update)")
                    if inst_key:
                        upgrade_ids.add(inst_key)
                elif new_ver == cur_ver:
                    same_ver.append(f"{dev.description}: bereits v{dev.driver_version}")
                    if inst_key:
                        same_ids.add(inst_key)
                else:
                    downgrades.append(f"{dev.description}: installiert v{dev.driver_version} > Paket v{parsed.driver_version}")
                    if inst_key:
                        downgrade_ids.add(inst_key)

            target_inst = (target_device_instance_id or "").strip().upper()
            if target_inst and target_inst in matched_inst_ids:
                if target_inst in downgrade_ids:
                    report.checks.append(
                        CheckResult(
                            id="version_guard",
                            title="9. Versions- & Downgrade-Schutz",
                            status=CheckStatus.FAIL if block_downgrade else CheckStatus.WARN,
                            summary=(
                                "BLOCKIERT: Treiberpaket ist ÄLTER als der installierte Treiber (Downgrade verweigert)!"
                                if block_downgrade
                                else "Achtung: Paket ist ÄLTER als der aktuell installierte Treiber (Downgrade)!"
                            ),
                            details="\n".join(downgrades[:6]),
                            blocking=block_downgrade,
                        )
                    )
                elif target_inst in same_ids:
                    report.checks.append(
                        CheckResult(
                            id="version_guard",
                            title="9. Versions- & Downgrade-Schutz",
                            status=CheckStatus.FAIL if block_downgrade else CheckStatus.INFO,
                            summary=(
                                "BLOCKIERT: Exakt diese Treiberversion ist bereits installiert (keine Doppelinstallation)!"
                                if block_downgrade
                                else "Exakt diese Treiberversion ist bereits installiert."
                            ),
                            details="\n".join(same_ver[:6]),
                            blocking=block_downgrade,
                        )
                    )
                else:
                    extra_parts: list[str] = []
                    if downgrades or same_ver:
                        extra_parts.append(
                            "Hinweis: Weitere passende Geräte sind bereits aktuell/neuer und bleiben unter Windows PnP unberührt."
                        )
                    detail_lines = upgrades[:4] + downgrades[:3] + same_ver[:3] + extra_parts
                    report.checks.append(
                        CheckResult(
                            id="version_guard",
                            title="9. Versions- & Downgrade-Schutz",
                            status=CheckStatus.PASS,
                            summary=(
                                f"Echtes Upgrade für Zielgerät erkannt ({len(upgrades)} Upgrade(s); "
                                f"{len(downgrades) + len(same_ver)} weitere(s) Gerät(e) bereits aktuell/neuer)."
                                if (downgrades or same_ver)
                                else f"Echtes Upgrade erkannt für {len(upgrades)} Gerät(e)."
                            ),
                            details="\n".join(detail_lines),
                            blocking=False,
                        )
                    )
            else:
                if upgrades and downgrades:
                    report.checks.append(
                        CheckResult(
                            id="version_guard",
                            title="9. Versions- & Downgrade-Schutz",
                            status=CheckStatus.WARN,
                            summary=(
                                f"Gemischter Abgleich: {len(upgrades)} Gerät(e) erhalten ein echtes Upgrade; "
                                f"{len(downgrades)} andere(s) Gerät(e) sind bereits neuer und werden von Windows PnP nicht herabgestuft."
                            ),
                            details="\n".join(upgrades[:4] + downgrades[:4]),
                            blocking=False,
                        )
                    )
                elif downgrades:
                    report.checks.append(
                        CheckResult(
                            id="version_guard",
                            title="9. Versions- & Downgrade-Schutz",
                            status=CheckStatus.FAIL if block_downgrade else CheckStatus.WARN,
                            summary=(
                                "BLOCKIERT: Treiberpaket ist ÄLTER als der installierte Treiber (Downgrade verweigert)!"
                                if block_downgrade
                                else "Achtung: Paket ist ÄLTER als der aktuell installierte Treiber (Downgrade)!"
                            ),
                            details="\n".join(downgrades[:6]),
                            blocking=block_downgrade,
                        )
                    )
                elif upgrades:
                    report.checks.append(
                        CheckResult(
                            id="version_guard",
                            title="9. Versions- & Downgrade-Schutz",
                            status=CheckStatus.PASS,
                            summary=f"Echtes Upgrade erkannt für {len(upgrades)} Gerät(e).",
                            details="\n".join(upgrades[:6]),
                        )
                    )
                else:
                    report.checks.append(
                        CheckResult(
                            id="version_guard",
                            title="9. Versions- & Downgrade-Schutz",
                            status=CheckStatus.FAIL if block_downgrade else CheckStatus.INFO,
                            summary=(
                                "BLOCKIERT: Exakt diese Treiberversion ist bereits installiert (keine Doppelinstallation)!"
                                if block_downgrade
                                else "Exakt diese Treiberversion ist bereits installiert."
                            ),
                            details="\n".join(same_ver[:6]),
                            blocking=block_downgrade,
                        )
                    )

        # ------------------------------------------------------------------
        # CHECK 10: Boot- & Systemkritikalitäts-Bewertung
        # ------------------------------------------------------------------
        guid = parsed.class_guid.lower()
        if guid in BOOT_CRITICAL_CLASS_GUIDS:
            cls_label = BOOT_CRITICAL_CLASS_GUIDS[guid]
            report.checks.append(
                CheckResult(
                    id="boot_risk",
                    title="10. Boot- & Systemschutz-Einstufung",
                    status=CheckStatus.WARN,
                    summary=f"BOOT-KRITISCHE Klasse ({cls_label}) — erhöhte Sicherungspflicht aktiv!",
                    details=(
                        "Bei Installation erstellt Treibwerk ZWINGEND einen Windows-Wiederherstellungspunkt, "
                        "sichert den aktuellen Treiber im Tresor und generiert ein Notfall-Rollback-Skript."
                    ),
                )
            )
        elif guid in SYSTEM_SENSITIVE_CLASS_GUIDS:
            cls_label = SYSTEM_SENSITIVE_CLASS_GUIDS[guid]
            report.checks.append(
                CheckResult(
                    id="boot_risk",
                    title="10. Boot- & Systemschutz-Einstufung",
                    status=CheckStatus.INFO,
                    summary=f"Systemsensible Klasse ({cls_label}) — Rollback-Watchdog (25s) wird aktiviert.",
                    details=(
                        "Nach der Installation prüft der Watchdog den Gerätestatus und verlangt eine Bestätigung, "
                        "andernfalls erfolgt ein automatischer Rollback (z.B. bei schwarzem Bildschirm)."
                    ),
                )
            )
        else:
            report.checks.append(
                CheckResult(
                    id="boot_risk",
                    title="10. Boot- & Systemschutz-Einstufung",
                    status=CheckStatus.PASS,
                    summary=f"Standard-Geräteklasse ({parsed.inf_class or 'Sonstige'}) — geringes Systemrisiko.",
                    details="Dennoch werden automatisches Treiber-Backup und Wiederherstellungspunkt erstellt.",
                )
            )

        # ------------------------------------------------------------------
        # Zusatz-Guard: OEM-Begleitsoftware / Bloatware-Installer (AddSoftware)
        # ------------------------------------------------------------------
        has_exe_payload = any(
            p.suffix.lower() == ".exe" for p in (*all_binary_paths, *found_files)
        ) or any(
            str(name).strip().lower().endswith(".exe")
            for name in (*found_orig_names.values(), *parsed.referenced_files)
        )
        model_descs = " ".join(desc for desc, _ in parsed.models[:20] if desc)
        is_monitor_inf = (
            parsed.inf_class.strip().lower() == "monitor"
            or parsed.class_guid.lower() == "{4d36e96e-e325-11ce-bfc1-08002be10318}"
        )
        has_companion_marker = is_oem_companion_bloatware_candidate(
            title=parsed.file_name + " " + " ".join(p.name for p in found_files),
            driver_class=parsed.inf_class,
            provider=parsed.provider,
            model=model_descs,
            hwid=" ".join(parsed.hardware_ids[:5]),
        )
        if is_monitor_inf:
            if has_companion_marker or parsed.has_add_software or has_exe_payload:
                icm_rank: dict[str, int] = {}
                for idx_i, raw_i in enumerate(parsed.icm_profiles):
                    key_i = Path(raw_i).name.strip().lower()
                    if key_i and key_i not in icm_rank:
                        icm_rank[key_i] = idx_i
                candidate_icms = [p for p in found_files if p.suffix.lower() in (".icm", ".icc")]
                candidate_icms.sort(key=lambda p: (icm_rank.get(p.name.lower(), len(icm_rank)), p.name.lower()))
                valid_icm_paths: list[Path] = []
                for icm_p in candidate_icms:
                    ok_icm, _ = validate_icc_profile_file(icm_p)
                    if ok_icm:
                        valid_icm_paths.append(icm_p)

                bloat_names: list[str] = [
                    p.name for p in (*all_binary_paths, *found_files) if p.suffix.lower() == ".exe"
                ]
                for p in (*all_binary_paths, *found_files):
                    if is_oem_companion_bloatware_candidate(
                        p.name, driver_class=parsed.inf_class, provider=parsed.provider
                    ):
                        bloat_names.append(p.name)
                if parsed.has_add_software and not bloat_names:
                    bloat_names.append("AddSoftware")
                stripped_list = sorted(set(bloat_names))

                if valid_icm_paths:
                    report.monitor_icm_only_files = [str(p.resolve()) for p in valid_icm_paths]
                    report.stripped_bloatware_files = stripped_list
                    report.companion_bloatware_stripped = True
                    icm_names_str = ", ".join(p.name for p in valid_icm_paths)
                    bloat_str = ", ".join(stripped_list) if stripped_list else "Hersteller-Begleitkomponenten"
                    report.checks.append(
                        CheckResult(
                            id="oem_bloatware",
                            title="Smart-Bloatware-Filter (Monitor-Farbprofile)",
                            status=CheckStatus.WARN,
                            summary=(
                                f"Smart-Extract aktiv: {len(valid_icm_paths)} offizielle(s) WHQL-Farbprofil(e) "
                                "extrahiert — OEM-Begleitsoftware wird NICHT installiert!"
                            ),
                            details=(
                                f"Übernommene Farbprofile: {icm_names_str}\n"
                                f"Übersprungene Begleitsoftware: {bloat_str}"
                            ),
                            blocking=False,
                        )
                    )
                else:
                    report.checks.append(
                        CheckResult(
                            id="oem_bloatware",
                            title="Hersteller-Begleitsoftware-Schutz",
                            status=CheckStatus.FAIL,
                            summary="BLOCKIERT: Monitor-Paket enthält OEM-Begleitsoftware ohne gültige .icm-Farbprofile!",
                            details=(
                                f"INF: {parsed.file_name} | Anbieter: {parsed.provider or 'Unbekannt'} | "
                                f"Klasse: {parsed.inf_class or 'Monitor'}\n"
                                "Tipp: Aktivieren Sie stattdessen unter Werkzeuge → Anzeige & Farbprofile das Offline-EDID-Farbprofil."
                            ),
                            blocking=True,
                        )
                    )
        else:
            has_sys_kernel_driver = any(p.suffix.lower() == ".sys" for p in (*all_binary_paths, *found_files))
            is_pure_addsoftware_exe_wrapper = bool(
                parsed.has_add_software and has_exe_payload and not has_sys_kernel_driver
            )
            is_bloatware_pkg = (
                has_companion_marker
                or is_pure_addsoftware_exe_wrapper
                or (
                    parsed.inf_class.strip().lower() in ("softwarecomponent", "extension")
                    and parsed.has_add_software
                    and is_oem_companion_bloatware_candidate(
                        title="",
                        driver_class=parsed.inf_class,
                        provider=parsed.provider,
                        model=model_descs,
                    )
                )
            )
            if is_bloatware_pkg:
                exe_names = sorted({p.name for p in (*all_binary_paths, *found_files) if p.suffix.lower() == ".exe"})
                exe_line = f"Blockierte Begleitsoftware: {', '.join(exe_names)}\n" if exe_names else ""
                report.checks.append(
                    CheckResult(
                        id="oem_bloatware",
                        title="Hersteller-Begleitsoftware-Schutz",
                        status=CheckStatus.FAIL,
                        summary="BLOCKIERT: OEM-Begleitsoftware / Bloatware-Installer erkannt (kein reiner Hardwaretreiber)!",
                        details=(
                            f"INF: {parsed.file_name} | Anbieter: {parsed.provider or 'Unbekannt'} | "
                            f"Klasse: {parsed.inf_class or 'Unbekannt'}\n"
                            f"{exe_line}"
                            "Treibwerk installiert keine Hersteller-Begleitsoftware (z. B. DisplayWidget, Armoury Crate, MSI Driver Utility) über Treiberpakete."
                        ),
                        blocking=True,
                    )
                )

        # ------------------------------------------------------------------
        # Gesamturteil berechnen
        # ------------------------------------------------------------------
        has_blocking_fail = any(c.status == CheckStatus.FAIL and c.blocking for c in report.checks)
        has_any_fail = any(c.status == CheckStatus.FAIL for c in report.checks)
        has_warn = any(c.status == CheckStatus.WARN for c in report.checks)

        if has_blocking_fail:
            report.overall_safe_to_install = False
            report.risk_level = "BLOCKIERT"
            report.verdict_title = "INSTALLATION BLOCKIERT — Sicherheitsprüfung fehlgeschlagen"
            failed_names = [c.title for c in report.checks if c.status == CheckStatus.FAIL]
            report.verdict_summary = (
                "Dieses Treiberpaket hat kritische Sicherheitsprüfungen NICHT bestanden "
                f"({', '.join(failed_names)}). Eine Installation könnte Ihr System destabilisieren "
                "oder verletzt die WHQL-Pflicht."
            )
        elif has_any_fail or not report.whql_passed:
            report.overall_safe_to_install = False
            report.risk_level = "HOCH"
            report.verdict_title = "NICHT WHQL-ZERTIFIZIERT — Installation nicht freigegeben"
            failed_names = [c.title for c in report.checks if c.status == CheckStatus.FAIL]
            report.verdict_summary = (
                "Dieses Treiberpaket hat nicht alle Prüfungen bestanden "
                f"({', '.join(failed_names) or 'Fehlende WHQL-Zertifizierung'})."
            )
        elif has_warn:
            report.overall_safe_to_install = True
            report.risk_level = "MITTEL"
            if report.companion_bloatware_stripped and report.monitor_icm_only_files:
                icm_names = ", ".join(Path(p).name for p in report.monitor_icm_only_files)
                report.verdict_title = "WHQL VERIFIZIERT — Smart-Extract: Nur offizielle Farbprofile (ohne Bloatware)"
                report.verdict_summary = (
                    "WHQL-Signatur & Katalog-Hashes bestanden. Treibwerk installiert ausschließlich "
                    f"die offiziellen Farbprofile ({icm_names}) ohne Hersteller-Begleitsoftware."
                )
            else:
                report.verdict_title = "WHQL VERIFIZIERT — Installation mit Hinweisen & Schutzschild möglich"
                report.verdict_summary = (
                    "WHQL-Signatur, Katalog-Hashes und HVCI-Binärprüfungen wurden bestanden. "
                    "Bitte beachten Sie die markierten Hinweise (z.B. boot-kritische Klasse, Downgrade oder fehlender HWID-Treffer)."
                )
        else:
            report.overall_safe_to_install = True
            report.risk_level = "NIEDRIG"
            report.verdict_title = "100 % GEPRÜFT & WHQL-ZERTIFIZIERT — Sicher installierbar"
            report.verdict_summary = (
                "Alle 10 Sicherheits- und Kompatibilitätsprüfungen bestanden: "
                "Offizielle Microsoft WHQL-Signatur, unveränderte Katalog-Hashes, x64/HVCI-sicher und passend für Ihre Hardware."
            )

        return report
    finally:
        if expand_tmp_dir is not None:
            shutil.rmtree(expand_tmp_dir, ignore_errors=True)
        is_safe = bool(report is not None and report.overall_safe_to_install)
        if is_temp and (not keep_extracted or not is_safe):
            shutil.rmtree(working_dir, ignore_errors=True)
            if report is not None and not report.overall_safe_to_install:
                report.extracted_dir = ""
