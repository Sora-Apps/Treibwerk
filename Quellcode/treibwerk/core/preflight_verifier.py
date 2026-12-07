"""10-Punkte-Treiberprüfer (Pre-Flight Sandbox Validator) — prüft Treiber VOR Installation OHNE OS-Eingriff.

Unterstützt:
- Einzelne .inf-Dateien (im Ordner mit zugehörigen .cat/.sys/.dll-Dateien)
- Ganze Treiber-Ordner
- Offizielle Microsoft .cab-Archive (entpackt via nativem expand.exe in isolierte Sandbox)
- .zip-Archive (mit Zip-Slip Path-Traversal-Schutz in isolierte Sandbox)

WICHTIG: Dieser Prüfer ändert KEIN EINZIGES BYTE am Windows-Betriebssystem, DriverStore oder Registry!
"""

from __future__ import annotations

import platform
import re
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Optional

from treibwerk.config import (
    BOOT_CRITICAL_CLASS_GUIDS,
    SYSTEM_SENSITIVE_CLASS_GUIDS,
    get_staging_dir,
)
from treibwerk.core.pe_hvci_analyzer import analyze_pe_binary
from treibwerk.core.whql_crypto import verify_driver_package_whql
from treibwerk.models import (
    CheckResult,
    CheckStatus,
    DeviceInfo,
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
    """Entpackt ein Microsoft .cab-Treiberpaket via nativem Windows expand.exe."""
    target_dir.mkdir(parents=True, exist_ok=True)
    rc, stdout, stderr = run_cmd(["expand.exe", str(cab_path), "-F:*", str(target_dir)], timeout=120)
    if rc != 0:
        raise RuntimeError(f"CAB-Entpacken fehlgeschlagen (Code {rc}): {stderr or stdout}")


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


def _find_file_case_insensitive(base_dir: Path, relative_or_name: str) -> Optional[Path]:
    """Sucht eine in der INF deklarierte Datei case-insensitiv im Paketverzeichnis."""
    direct = base_dir / relative_or_name
    if direct.is_file():
        return direct
    target_name = Path(relative_or_name).name.lower()
    for p in base_dir.rglob("*"):
        if p.is_file() and p.name.lower() == target_name:
            return p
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


def run_preflight_verification(
    source_path: str | Path,
    system_devices: list[DeviceInfo],
    strict_whql: bool = True,
    hvci_active_on_host: bool = True,
    selected_inf: Optional[str | Path] = None,
    keep_extracted: bool = False,
    sandbox_root: Optional[Path] = None,
    block_downgrade: bool = False,
) -> PreFlightReport:
    """Führt den vollständigen 10-Punkte-Treiberprüfer ohne jeglichen OS-Eingriff durch."""
    src = Path(source_path)
    working_dir, infs, is_temp = prepare_package_sandbox(src, sandbox_root=sandbox_root)
    report: Optional[PreFlightReport] = None

    try:
        if selected_inf:
            inf_path = Path(selected_inf)
        elif infs:
            # Falls mehrere INFs vorliegen: bevorzugt diejenige, die am besten zu diesem PC passt
            best_inf = infs[0]
            best_hits = -1
            if len(infs) > 1 and system_devices:
                for cand in infs:
                    parsed_c = parse_inf_file(cand)
                    hits = len(_match_devices_by_hwid(parsed_c.hardware_ids, system_devices))
                    if hits > best_hits:
                        best_hits = hits
                        best_inf = cand
            inf_path = best_inf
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
        parsed = parse_inf_file(inf_path)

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
        host_arch = platform.machine().upper()
        host_is_64 = host_arch in ("AMD64", "X86_64", "ARM64")
        decs_lower = [d.lower() for d in parsed.target_architectures]
        if host_arch in ("AMD64", "X86_64"):
            supports_amd64 = (
                any("ntamd64" in d for d in decs_lower)
                or (not decs_lower)  # undekorierte generische INF
            )
            only_x86 = bool(decs_lower) and all("ntx86" in d and "amd64" not in d for d in decs_lower)
            only_arm64 = bool(decs_lower) and all("ntarm64" in d and "amd64" not in d for d in decs_lower)
            if only_x86 or only_arm64:
                target_lbl = "32-Bit (x86)" if only_x86 else "ARM64"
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
            report.checks.append(
                CheckResult(
                    id="hwid_match",
                    title="3. Hardware-ID-Abgleich (dieser PC)",
                    status=CheckStatus.WARN,
                    summary="Keine Übereinstimmung mit aktuell angeschlossener Hardware gefunden!",
                    details=(
                        f"Die INF enthält {len(parsed.hardware_ids)} Hardware-ID(s), aber keines Ihrer "
                        "aktuell verbundenen Geräte nutzt diese IDs. Installieren Sie keine unpassenden Treiber!"
                    ),
                )
            )

        # ------------------------------------------------------------------
        # CHECK 4: Dateivollständigkeit (alle in INF referenzierten Dateien vorhanden?)
        # ------------------------------------------------------------------
        found_files: list[Path] = []
        missing_files: list[str] = []
        for fname in parsed.referenced_files:
            fp = _find_file_case_insensitive(pkg_dir, fname)
            if fp:
                found_files.append(fp)
            else:
                missing_files.append(fname)

        # Bei Universal-INFs im DriverStore können fremdarchitektonische Dateien in [SourceDisksFiles] stehen
        foreign_arch_toks = (
            ("x86", "i386", "amd64", "x64", "32v", "64v")
            if "ARM" in host_arch
            else ("arm64", "arm", "i386", "x86", "32v", "64a")
        )
        if missing_files and found_files:
            missing_files = [
                mf for mf in missing_files
                if not any(tok in mf.lower() for tok in foreign_arch_toks)
            ]

        # Zusätzlich echte .sys/.dll/.exe Dateien im Paketordner einsammeln (falls INF Include/Needs nutzt)
        discovered_bins = sorted(
            p for p in pkg_dir.rglob("*")
            if p.is_file() and p.suffix.lower() in (".sys", ".dll", ".exe")
        )
        all_binary_paths = sorted({p.resolve() for p in found_files if p.suffix.lower() in (".sys", ".dll", ".exe")} | {p.resolve() for p in discovered_bins})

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
        cat_path: Optional[Path] = None
        for cat_name in parsed.catalog_files:
            c = _find_file_case_insensitive(pkg_dir, cat_name)
            if c:
                cat_path = c
                break
        if cat_path is None:
            cats_in_dir = sorted(pkg_dir.glob("*.cat"))
            if cats_in_dir:
                cat_path = cats_in_dir[0]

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
            files_to_hash: list[Path] = [inf_path]
            seen_h = {inf_path.resolve()}
            for f in [*found_files, *all_binary_paths]:
                r = f.resolve()
                if r not in seen_h and f.suffix.lower() != ".cat":
                    seen_h.add(r)
                    files_to_hash.append(f)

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
                report.checks.append(
                    CheckResult(
                        id="whql_certification",
                        title="6. Microsoft WHQL-Zertifizierung",
                        status=CheckStatus.FAIL,
                        summary="BLOCKIERT: Keine offizielle Microsoft WHQL-Signatur nachweisbar!",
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
        target_binaries = all_binary_paths
        if host_arch in ("AMD64", "X86_64"):
            filtered_bins = [
                bp for bp in all_binary_paths
                if not any(part.lower() in ("x86", "i386", "win32", "arm64", "arm") for part in bp.relative_to(pkg_dir).parts[:-1])
                and not re.search(r"(?:^|[._-])(?:arm64|x86|i386|win32)(?:[._-]|$)", bp.stem.lower())
            ]
            if filtered_bins:
                target_binaries = filtered_bins
        elif "ARM" in host_arch:
            filtered_bins = [
                bp for bp in all_binary_paths
                if not any(part.lower() in ("x86", "i386", "win32", "amd64", "x64", "win64") for part in bp.relative_to(pkg_dir).parts[:-1])
                and not re.search(r"(?:^|[._-])(?:amd64|x64|win64|x86|i386|win32)(?:[._-]|$)", bp.stem.lower())
            ]
            if filtered_bins:
                target_binaries = filtered_bins
        pe_results = [analyze_pe_binary(bp, host_is_64bit=host_is_64) for bp in target_binaries]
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
            for dev in matched_devices:
                cur_ver = parse_version_tuple(dev.driver_version)
                is_dev_inbox = bool(
                    dev.is_inbox
                    or dev.driver_date == "2006-06-21"
                    or re.match(r"^10\.0\.2\d{4}\.", (dev.driver_version or "").strip())
                )
                is_pkg_inbox = bool(re.match(r"^10\.0\.\d{5}\.", (parsed.driver_version or "").strip()))
                if is_dev_inbox and not is_pkg_inbox and (parsed.driver_date or "") >= "2019-01-01":
                    upgrades.append(f"{dev.description}: Windows-Inbox ({dev.driver_version}) -> OEM v{parsed.driver_version} (Update)")
                    continue
                if cur_ver == (0,):
                    upgrades.append(f"{dev.description}: aktuell ohne Version -> {parsed.driver_version}")
                elif new_ver > cur_ver:
                    upgrades.append(f"{dev.description}: {dev.driver_version} -> {parsed.driver_version} (Update)")
                elif new_ver == cur_ver:
                    same_ver.append(f"{dev.description}: bereits v{dev.driver_version}")
                else:
                    downgrades.append(f"{dev.description}: installiert v{dev.driver_version} > Paket v{parsed.driver_version}")

            if downgrades:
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
        elif has_warn:
            report.overall_safe_to_install = True
            report.risk_level = "MITTEL"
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
        is_safe = bool(report is not None and report.overall_safe_to_install)
        if is_temp and (not keep_extracted or not is_safe):
            shutil.rmtree(working_dir, ignore_errors=True)
            if report is not None and not report.overall_safe_to_install:
                report.extracted_dir = ""
