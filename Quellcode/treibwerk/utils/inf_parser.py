"""Vollständiger Windows .INF-Datei-Parser für den Treiberprüfer.

Unterstützt:
- UTF-16 LE/BE, UTF-8 (mit/ohne BOM) und Windows-1252 Kodierungen
- Zeilenfortsetzungen mit Backslash (\\) und Kommentare (;)
- %StringKey%-Ersetzung aus [Strings] (inkl. lokalisierter [Strings.0407]/[Strings.0409])
- [Version]: Class, ClassGuid, Provider, DriverVer (Datum + Version), CatalogFile.*
- [Manufacturer]: Zielarchitekturen (NTamd64, NTx86, NTARM64) und TargetOSVersion-Dekorationen
- [Models]-Sektionen: vollständige Extraktion aller Hardware-IDs & Gerätebezeichnungen
- [SourceDisksFiles] / [SourceDisksFiles.amd64]: alle deklarierten Treiberdateien
"""

from __future__ import annotations

import platform
import re
from datetime import date
from pathlib import Path

from treibwerk.models import ParsedInfInfo


_STRING_TOKEN_RE = re.compile(r"%([^%]+)%")
_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")


def _read_inf_text(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace"), "utf-16"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace"), "utf-8-sig"
    # Heuristik für BOM-freies UTF-16LE / UTF-16BE (gerade vs. ungerade NUL-Byte-Positionen)
    sample = raw[:256]
    if len(sample) >= 4:
        even_nuls = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
        odd_nuls = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        if odd_nuls >= max(4, len(sample) // 8) and odd_nuls > even_nuls * 2:
            return raw.decode("utf-16-le", errors="replace"), "utf-16-le"
        if even_nuls >= max(4, len(sample) // 8) and even_nuls > odd_nuls * 2:
            return raw.decode("utf-16-be", errors="replace"), "utf-16-be"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace"), "cp1252"


def _strip_comment(line: str) -> str:
    """Entfernt INF-Kommentare (;...) außerhalb von Anführungszeichen."""
    in_quotes = False
    out: list[str] = []
    for ch in line:
        if ch == '"':
            in_quotes = not in_quotes
            out.append(ch)
        elif ch == ";" and not in_quotes:
            break
        else:
            out.append(ch)
    return "".join(out).strip()


def _split_csv_inf(text: str) -> list[str]:
    """Splittet kommagetrennte INF-Werte unter Berücksichtigung von Anführungszeichen."""
    parts: list[str] = []
    cur: list[str] = []
    in_quotes = False
    for ch in text:
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == "," and not in_quotes:
            parts.append("".join(cur).strip().strip('"'))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur).strip().strip('"'))
    return parts


def _parse_sections(text: str) -> dict[str, list[str]]:
    """Parst alle INF-Sektionen inkl. Zeilenfortsetzung (\\)."""
    sections: dict[str, list[str]] = {}
    current_section: str | None = None
    buffered = ""

    for raw_line in text.splitlines():
        cleaned = _strip_comment(raw_line)
        if not cleaned:
            continue
        if cleaned.endswith("\\"):
            buffered += cleaned[:-1].rstrip() + " "
            continue
        line = (buffered + cleaned).strip()
        buffered = ""
        if not line:
            continue

        m = _SECTION_RE.match(line)
        if m:
            current_section = m.group(1).strip().lower()
            sections.setdefault(current_section, [])
        elif current_section is not None:
            sections[current_section].append(line)

    if buffered.strip() and current_section is not None:
        sections[current_section].append(buffered.strip())

    return sections


def _build_string_table(sections: dict[str, list[str]]) -> dict[str, str]:
    table: dict[str, str] = {}
    # Basis-[Strings] zuerst, dann ggf. lokalisierte Sektionen als Fallback/Ergänzung
    order = ["strings"] + [
        k for k in sections if k.startswith("strings.") and k != "strings"
    ]
    for sec in order:
        for line in sections.get(sec, []):
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip().lower()
            val = v.strip().strip('"')
            if sec == "strings" or key not in table:
                table[key] = val
    return table


def _expand_strings(value: str, table: dict[str, str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        key = match.group(1).strip().lower()
        return table.get(key, match.group(0))

    return _STRING_TOKEN_RE.sub(_repl, value)


def _normalize_inf_date(date_raw: str) -> str:
    """Konvertiert MM/DD/YYYY oder MM-DD-YYYY (INF-Standard) nach YYYY-MM-DD."""
    s = date_raw.strip()
    m = re.match(r"^(\d{1,2})[/-](\d{1,2})[/-](\d{4})$", s)
    if m:
        mm, dd, yyyy = int(m.group(1)), int(m.group(2)), int(m.group(3))
        try:
            return date(yyyy, mm, dd).isoformat()
        except ValueError:
            return s
    return s


def parse_version_tuple(version_str: str) -> tuple[int, ...]:
    """Konvertiert Versionsstrings wie '32.0.16.2140' sicher in vergleichbare, normierte Integer-Tupel."""
    if not version_str:
        return (0,)
    m = re.search(r"\d+(?:\.\d+)+", version_str)
    if m:
        nums = m.group(0).split(".")
    else:
        nums = re.findall(r"\d+", version_str)
    if not nums:
        return (0,)
    vals = [int(n) for n in nums[:4]]
    while len(vals) > 1 and vals[-1] == 0:
        vals.pop()
    return tuple(vals)


def parse_inf_file(inf_path: str | Path) -> ParsedInfInfo:
    """Parst eine Windows-.INF-Datei umfassend und extrahiert Metadaten, HWIDs & Dateien."""
    path = Path(inf_path)
    info = ParsedInfInfo(inf_path=str(path), file_name=path.name)

    if not path.is_file():
        info.syntax_errors.append(f"INF-Datei existiert nicht: {path}")
        return info

    try:
        text, enc = _read_inf_text(path)
        info.encoding = enc
    except Exception as exc:
        info.syntax_errors.append(f"INF-Datei konnte nicht gelesen werden: {exc}")
        return info

    sections = _parse_sections(text)
    if "version" not in sections:
        info.syntax_errors.append("Pflichtsektion [Version] fehlt in der INF-Datei.")
        return info

    info.has_add_software = any(
        re.match(r"^addsoftware\s*=", line, re.IGNORECASE)
        for lines in sections.values()
        for line in lines
    )

    strings = _build_string_table(sections)

    # --- 1. [Version] auswerten ---
    catalogs_host: list[str] = []
    catalogs_generic: list[str] = []
    catalogs_other: list[str] = []
    arch_machine = platform.machine().upper()
    host_cat_keys = (
        ("catalogfile.ntarm64", "catalogfile.ntarm")
        if "ARM" in arch_machine
        else ("catalogfile.ntamd64", "catalogfile.amd64")
    )
    for line in sections.get("version", []):
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip().lower()
        raw_v = v.strip()
        val = _expand_strings(raw_v.strip('"'), strings)

        if key == "class":
            info.inf_class = val
        elif key == "classguid":
            info.class_guid = val.lower()
        elif key == "provider":
            info.provider = val
        elif key == "driverver":
            parts = _split_csv_inf(_expand_strings(raw_v, strings))
            if parts:
                info.driver_date = _normalize_inf_date(parts[0])
            if len(parts) > 1:
                info.driver_version = parts[1].strip()
        elif key == "catalogfile":
            if val and val not in catalogs_generic:
                catalogs_generic.append(val)
        elif key in host_cat_keys:
            if val and val not in catalogs_host:
                catalogs_host.append(val)
        elif key == "catalogfile.nt":
            if val and val not in catalogs_generic:
                catalogs_generic.append(val)
        elif key.startswith("catalogfile."):
            if val and val not in catalogs_other:
                catalogs_other.append(val)

    info.catalog_files = list(dict.fromkeys(catalogs_host + catalogs_generic + catalogs_other))
    if not info.inf_class and not info.class_guid:
        info.syntax_errors.append("Weder Class noch ClassGUID in [Version] definiert.")
    if not info.driver_version:
        info.syntax_errors.append("DriverVer fehlt oder enthält keine Versionsnummer.")

    # --- 2. [Manufacturer] & Models-Sektionen ---
    model_section_names: list[str] = []
    arch_set: set[str] = set()

    for line in sections.get("manufacturer", []):
        if "=" not in line:
            continue
        _, rhs = line.split("=", 1)
        parts = _split_csv_inf(rhs)
        if not parts:
            continue
        base_model_sec = parts[0].strip().lower()
        decorations = [p.strip() for p in parts[1:] if p.strip()]
        if not decorations:
            model_section_names.append(base_model_sec)
        else:
            for dec in decorations:
                arch_set.add(dec)
                model_section_names.append(f"{base_model_sec}.{dec.lower()}")
            # Fallback auch Basis-Sektion prüfen falls vorhanden
            if base_model_sec in sections:
                model_section_names.append(base_model_sec)

    model_section_names = list(dict.fromkeys(model_section_names))
    info.target_architectures = sorted(arch_set)

    seen_hwids: set[str] = set()
    for m_sec in model_section_names:
        for line in sections.get(m_sec, []):
            if "=" not in line:
                continue
            lhs, rhs = line.split("=", 1)
            dev_desc = _expand_strings(lhs.strip().strip('"'), strings)
            parts = _split_csv_inf(rhs)
            # Format: %DeviceDesc% = InstallSection, HWID [, CompatibleID...]
            for hwid in parts[1:]:
                hwid_clean = _expand_strings(hwid.strip(), strings)
                if not hwid_clean:
                    continue
                upper_id = hwid_clean.upper()
                if upper_id not in seen_hwids:
                    seen_hwids.add(upper_id)
                    info.hardware_ids.append(hwid_clean)
                info.models.append((dev_desc, hwid_clean))

    # --- 3. [SourceDisksFiles*] (nur Host-Architektur + generische Sektion) ---
    foreign_sdf_tokens = (
        {"x86", "ntx86", "i386", "amd64", "ntamd64", "ia64", "ntia64"}
        if "ARM" in arch_machine
        else {"x86", "ntx86", "i386", "ia64", "ntia64", "arm", "ntarm", "arm64", "ntarm64"}
    )
    ref_files: list[str] = []
    seen_files: set[str] = set()
    for sec_name, lines in sections.items():
        if sec_name == "sourcedisksfiles" or sec_name.startswith("sourcedisksfiles."):
            sec_tokens = {tok.strip() for tok in sec_name.split(".")[1:] if tok.strip()}
            if sec_tokens & foreign_sdf_tokens:
                continue
            for line in lines:
                if "=" not in line:
                    continue
                fname, _ = line.split("=", 1)
                fname_clean = _expand_strings(fname.strip().strip('"'), strings)
                if fname_clean and fname_clean.lower() not in seen_files:
                    seen_files.add(fname_clean.lower())
                    ref_files.append(fname_clean)

    info.referenced_files = ref_files

    # --- 4. ICM-Farbprofile in Deklarationsreihenfolge (HKR,,ICMProfile,... vor SourceDisksFiles) ---
    icm_profiles: list[str] = []
    seen_icms: set[str] = set()
    icm_reg_rx = re.compile(r"^hkr\s*,[^,]*,\s*icmprofile\s*,[^,]*,(.+)$", re.IGNORECASE)
    for lines in sections.values():
        for line in lines:
            m_icm = icm_reg_rx.match(line)
            if not m_icm:
                continue
            for raw_val in _split_csv_inf(m_icm.group(1)):
                val = _expand_strings(raw_val, strings).strip().strip('"').strip()
                if not val or not val.lower().endswith((".icm", ".icc")):
                    continue
                low_v = val.lower()
                if low_v not in seen_icms:
                    seen_icms.add(low_v)
                    icm_profiles.append(val)
    for fname in ref_files:
        if fname.lower().endswith((".icm", ".icc")) and fname.lower() not in seen_icms:
            seen_icms.add(fname.lower())
            icm_profiles.append(fname)
    info.icm_profiles = icm_profiles
    return info
