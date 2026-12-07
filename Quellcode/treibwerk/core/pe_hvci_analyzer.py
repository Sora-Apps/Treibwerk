"""PE/COFF-Binäranalyse & HVCI-Kernisolierungs-Kompatibilitätsprüfung für Treiber (.sys / .dll).

Prüft ohne Laden oder Ausführen der Datei:
- Gültige PE/COFF-Struktur
- Zielarchitektur (AMD64 vs x86/ARM64)
- Kernel-Subsystem (IMAGE_SUBSYSTEM_NATIVE für .sys)
- PE-Header-Prüfsumme (Windows-Kernel-Loader lehnt .sys mit falscher Prüfsumme ab!)
- HVCI / Speicherintegrität (Core Isolation):
  * Keine gleichzeitig schreib- und ausführbaren Sektionen (W+X)
  * SectionAlignment >= 4096 Bytes (0x1000) für Seitenschutz
  * NX_COMPAT, DYNAMIC_BASE, FORCE_INTEGRITY Flags
  * Hinweis auf veraltete Non-NX-Kernel-Pool-APIs (ExAllocatePool / MmAllocateContiguousMemory)
"""

from __future__ import annotations

import ctypes
import platform
import sys
from pathlib import Path

import pefile

from treibwerk.models import PeHvciResult

_IMAGEHLP_DLL = None
if sys.platform == "win32":
    try:
        _IMAGEHLP_DLL = ctypes.WinDLL("imagehlp.dll")
        _IMAGEHLP_DLL.MapFileAndCheckSumW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(ctypes.c_ulong),
        ]
        _IMAGEHLP_DLL.MapFileAndCheckSumW.restype = ctypes.c_ulong
    except Exception:
        _IMAGEHLP_DLL = None


def _verify_pe_checksum_fast(file_path: Path, pe: pefile.PE) -> bool:
    """Verifiziert die PE-Prüfsumme nativ über imagehlp!MapFileAndCheckSumW (C-Speed), Fallback auf pefile."""
    if _IMAGEHLP_DLL is not None:
        try:
            hdr_sum = ctypes.c_ulong(0)
            chk_sum = ctypes.c_ulong(0)
            rc = _IMAGEHLP_DLL.MapFileAndCheckSumW(
                str(file_path), ctypes.byref(hdr_sum), ctypes.byref(chk_sum)
            )
            if rc == 0:
                return hdr_sum.value == chk_sum.value
        except Exception:
            pass
    try:
        return bool(pe.verify_checksum())
    except Exception:
        return False


IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64

IMAGE_SUBSYSTEM_NATIVE = 1

IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY = 0x0080
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

MACHINE_NAMES = {
    IMAGE_FILE_MACHINE_I386: "x86 (32-Bit)",
    IMAGE_FILE_MACHINE_AMD64: "x64 (AMD64)",
    IMAGE_FILE_MACHINE_ARM64: "ARM64",
}

SUBSYSTEM_NAMES = {
    1: "Native (Kernel-Treiber)",
    2: "Windows GUI",
    3: "Windows Console",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
}

# Legacy-Pool-APIs, die bei älteren Treibern auf HVCI-Systemen (Win11 Kernisolierung) Probleme machen können
LEGACY_POOL_IMPORTS = {
    b"ExAllocatePool",
    b"ExAllocatePoolWithTag",
    b"ExAllocatePoolWithQuota",
    b"ExAllocatePoolWithQuotaTag",
    b"MmAllocateContiguousMemory",
    b"MmAllocateNonCachedMemory",
}
IMAGE_SCN_MEM_SHARED = 0x10000000


def analyze_pe_binary(file_path: str | Path, host_is_64bit: bool | None = None) -> PeHvciResult:
    """Analysiert eine Treiber-Binärdatei (.sys / .dll / .exe) statisch und 100% gefahrlos."""
    p = Path(file_path)
    res = PeHvciResult(file_path=str(p), file_name=p.name)

    host_arch = platform.machine().upper()
    if host_is_64bit is None:
        host_is_64bit = host_arch in ("AMD64", "X86_64", "ARM64")

    if not p.is_file():
        res.issues.append("Datei existiert nicht auf dem Datenträger.")
        return res

    pe = None
    try:
        pe = pefile.PE(str(p), fast_load=True)
        res.is_valid_pe = True
    except Exception as exc:
        res.issues.append(f"Ungültige oder beschädigte PE-Binärdatei: {exc}")
        return res

    try:
        machine = pe.FILE_HEADER.Machine
        res.architecture = MACHINE_NAMES.get(machine, f"Unbekannt (0x{machine:04X})")
        res.is_64bit = machine in (IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64)

        opt = pe.OPTIONAL_HEADER
        subsystem = opt.Subsystem
        res.subsystem = SUBSYSTEM_NAMES.get(subsystem, f"Subsystem {subsystem}")
        is_sys = p.suffix.lower() == ".sys"
        res.is_kernel_driver = is_sys or subsystem == IMAGE_SUBSYSTEM_NATIVE

        # 1. Architektur-Prüfung für Kernel-Treiber (.sys)
        expected_machine = (
            IMAGE_FILE_MACHINE_ARM64
            if (host_is_64bit and host_arch == "ARM64")
            else (IMAGE_FILE_MACHINE_AMD64 if host_is_64bit else IMAGE_FILE_MACHINE_I386)
        )
        if res.is_kernel_driver and machine != expected_machine:
            expected_lbl = "ARM64" if expected_machine == IMAGE_FILE_MACHINE_ARM64 else ("x64 (AMD64)" if host_is_64bit else "x86")
            res.issues.append(
                f"Architektur-Konflikt: Kernel-Treiber ist für {res.architecture}, System ist jedoch {expected_lbl}!"
            )

        # 2. PE-Prüfsumme (Windows Kernel-Loader erzwingt gültige Checksumme für .sys!)
        res.checksum_valid = _verify_pe_checksum_fast(p, pe)
        if res.is_kernel_driver and not res.checksum_valid:
            res.issues.append(
                "Ungültige PE-Header-Prüfsumme — Windows-Kernel-Loader lehnt diesen Treiber mit Code 39 ab!"
            )

        # 3. DLL-Charakteristiken & HVCI-Sicherheitsflags
        dll_chars = opt.DllCharacteristics
        res.high_entropy_va = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA)
        res.dynamic_base = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
        res.force_integrity = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY)
        res.nx_compat = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
        res.section_alignment = int(opt.SectionAlignment)

        # 4. Sektionsprüfung auf W+X sowie beschreibbare Shared-Sektionen (harte HVCI-Blocker!)
        wx_sections: list[str] = []
        ws_sections: list[str] = []
        for sec in pe.sections:
            chars = sec.Characteristics
            sec_name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace") or "<unbenannt>"
            if (chars & IMAGE_SCN_MEM_WRITE) and (chars & IMAGE_SCN_MEM_EXECUTE):
                wx_sections.append(sec_name)
            if (chars & IMAGE_SCN_MEM_WRITE) and (chars & IMAGE_SCN_MEM_SHARED):
                ws_sections.append(sec_name)
        res.wx_sections = wx_sections

        hvci_ok = True
        if res.is_kernel_driver:
            if not pe.sections:
                hvci_ok = False
                res.issues.append("PE-Datei enthält keine Sektionen.")
            if wx_sections:
                hvci_ok = False
                res.issues.append(
                    f"HVCI-Inkompatibilität: Sektion(en) mit Schreib- UND Ausführungsrechten (W+X): {', '.join(wx_sections)}"
                )
            if ws_sections:
                hvci_ok = False
                res.issues.append(
                    f"HVCI-Inkompatibilität: Beschreibbare Shared-Sektion(en): {', '.join(ws_sections)}"
                )
            if res.section_alignment < 0x1000 or (res.section_alignment % 0x1000) != 0:
                hvci_ok = False
                res.issues.append(
                    f"HVCI-Inkompatibilität: SectionAlignment ({res.section_alignment} Bytes) ist kein 4096-Byte-Seiten-Vielfaches."
                )
            if not res.nx_compat:
                res.warnings.append(
                    "Flag NX_COMPAT (DEP) nicht gesetzt — älterer Kernel-Treiber-Build."
                )

            # Import-Inspektion für Legacy-Pool-APIs (nur benötigtes Import-Directory laden)
            try:
                pe.parse_data_directories(
                    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
                )
            except Exception:
                pass
            legacy_hits: list[str] = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name in LEGACY_POOL_IMPORTS:
                            legacy_hits.append(imp.name.decode("ascii", errors="ignore"))
            if legacy_hits:
                unique_hits = sorted(set(legacy_hits))
                res.warnings.append(
                    f"Verwendet ältere Kernel-Pool-API(s): {', '.join(unique_hits)} (ok sofern NonPagedPoolNx genutzt wird)."
                )

        res.hvci_compatible = hvci_ok and not res.issues
        return res
    except Exception as exc:
        res.is_valid_pe = False
        res.hvci_compatible = False
        res.issues.append(f"Fehler beim Analysieren der PE-Struktur: {exc}")
        return res
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass
