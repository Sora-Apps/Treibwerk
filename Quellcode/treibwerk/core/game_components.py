"""Spielkomponenten-Prüfung (VC++, DirectX, .NET, Vulkan, OpenAL) & sichere Schnellreparaturen."""

from __future__ import annotations

import os
import re
import shutil
import urllib.error
import urllib.parse
import urllib.request
import winreg
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from treibwerk.config import get_class_display_name_de, get_staging_dir
from treibwerk.core.preflight_verifier import run_preflight_verification
from treibwerk.core.whql_crypto import verify_file_whql_signature
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.inf_parser import parse_version_tuple
from treibwerk.utils.win_process import is_admin, run_cmd


ALLOWED_MICROSOFT_COMPONENT_HOSTS = (
    "aka.ms",
    "go.microsoft.com",
    "download.visualstudio.microsoft.com",
    "download.microsoft.com",
    "builds.dotnet.microsoft.com",
    "msedge.sf.dl.delivery.mp.microsoft.com",
    "dl.delivery.mp.microsoft.com",
)


@dataclass
class GameComponentInfo:
    """Status und Metadaten einer Spiel- oder System-Laufzeitkomponente."""
    component_id: str
    name: str
    category: str
    description: str
    installed: bool
    installed_version: str = ""
    status_text: str = ""
    download_url: str = ""
    winget_id: str = ""
    silent_args: list[str] = field(default_factory=list)
    official_host: str = "Microsoft"
    essential: bool = True


def _read_vc_redist_reg(hive_path: str) -> tuple[bool, str]:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, hive_path) as k:
            installed, _ = winreg.QueryValueEx(k, "Installed")
            if int(installed) != 1:
                return False, ""
            ver = ""
            try:
                ver = str(winreg.QueryValueEx(k, "Version")[0]).strip()
            except OSError:
                pass
            return True, ver.lstrip("vV")
    except OSError:
        return False, ""


def _scan_uninstall_entries() -> list[tuple[str, str]]:
    """Liest einmalig alle DisplayName/DisplayVersion-Einträge aus HKLM & HKCU Uninstall-Schlüsseln."""
    entries: list[tuple[str, str]] = []
    subkeys = (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    )
    for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for sub in subkeys:
            try:
                with winreg.OpenKey(root, sub) as k:
                    idx = 0
                    while True:
                        try:
                            name = winreg.EnumKey(k, idx)
                            idx += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(k, name) as sk:
                                dn = str(winreg.QueryValueEx(sk, "DisplayName")[0]).strip()
                                if not dn:
                                    continue
                                dv = ""
                                try:
                                    dv = str(winreg.QueryValueEx(sk, "DisplayVersion")[0]).strip()
                                except OSError:
                                    pass
                                entries.append((dn, dv))
                        except OSError:
                            continue
            except OSError:
                continue
    return entries


def _detect_vc_legacy(entries: list[tuple[str, str]], year: str, arch: str) -> tuple[bool, str]:
    marker = f"visual c++ {year}"
    versions: list[str] = []
    found = False
    for dn, dv in entries:
        low = dn.lower()
        if marker not in low:
            continue
        if arch == "x64" and "x64" not in low:
            continue
        if arch == "x86":
            is_x86 = ("x86" in low) or (
                year == "2005" and "x64" not in low and "arm" not in low and "ia64" not in low
            )
            if not is_x86:
                continue
        found = True
        if dv:
            versions.append(dv)
    if not found:
        return False, ""
    if versions:
        versions.sort(key=parse_version_tuple, reverse=True)
        return True, versions[0]
    return True, "Installiert"


def _detect_dotnet_desktop_major(major: int) -> tuple[bool, str]:
    root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "dotnet" / "shared" / "Microsoft.WindowsDesktop.App"
    if not root.is_dir():
        return False, ""
    candidates = [
        p.name
        for p in root.iterdir()
        if p.is_dir() and p.name[:1].isdigit() and parse_version_tuple(p.name)[0] == major
    ]
    if not candidates:
        return False, ""
    candidates.sort(key=parse_version_tuple, reverse=True)
    return True, candidates[0]


def _detect_dotnet_desktop_version() -> tuple[bool, str]:
    root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "dotnet" / "shared" / "Microsoft.WindowsDesktop.App"
    if not root.is_dir():
        return False, ""
    candidates = [
        p.name
        for p in root.iterdir()
        if p.is_dir() and p.name[:1].isdigit() and parse_version_tuple(p.name)[0] >= 8
    ]
    if not candidates:
        return False, ""
    candidates.sort(key=parse_version_tuple, reverse=True)
    return True, candidates[0]


def _detect_webview2(entries: list[tuple[str, str]]) -> tuple[bool, str]:
    client_guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    for root, sub in (
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{client_guid}"),
        (winreg.HKEY_CURRENT_USER, rf"Software\Microsoft\EdgeUpdate\Clients\{client_guid}"),
    ):
        try:
            with winreg.OpenKey(root, sub) as k:
                pv = str(winreg.QueryValueEx(k, "pv")[0]).strip()
                if pv and pv != "0.0.0.0":
                    return True, pv
        except OSError:
            pass
    for dn, dv in entries:
        if "webview2" in dn.lower():
            return True, dv or "Installiert"
    return False, ""


def _detect_xna4(entries: list[tuple[str, str]]) -> tuple[bool, str]:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\XNA\Framework\v4.0") as k:
            inst, _ = winreg.QueryValueEx(k, "Installed")
            if int(inst) == 1:
                return True, "4.0"
    except OSError:
        pass
    for dn, dv in entries:
        low = dn.lower()
        if "xna framework" in low and "4.0" in low:
            return True, dv or "4.0"
    return False, ""


def _detect_physx(entries: list[tuple[str, str]], syswow: Path) -> tuple[bool, str]:
    for dn, dv in entries:
        if "physx" in dn.lower():
            return True, dv or "Installiert"
    if (syswow / "PhysXLoader.dll").is_file():
        return True, "Installiert"
    return False, ""


def _detect_java_major(entries: list[tuple[str, str]], major: int) -> tuple[bool, str]:
    """Erkennt installierte Java-Runtimes (8, 21, etc.) schnell über Registry und Uninstall-Einträge."""
    found_versions: list[str] = []
    reg_roots = (
        r"SOFTWARE\JavaSoft\Java Runtime Environment",
        r"SOFTWARE\WOW6432Node\JavaSoft\Java Runtime Environment",
        r"SOFTWARE\JavaSoft\JRE",
        r"SOFTWARE\JavaSoft\JDK",
        r"SOFTWARE\Eclipse Adoptium\JRE",
        r"SOFTWARE\Eclipse Adoptium\JDK",
        r"SOFTWARE\WOW6432Node\Eclipse Adoptium\JRE",
        r"SOFTWARE\WOW6432Node\Eclipse Adoptium\JDK",
    )
    for sub in reg_roots:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub) as k:
                idx = 0
                while True:
                    try:
                        ver_key = winreg.EnumKey(k, idx).strip()
                        idx += 1
                    except OSError:
                        break
                    vk_low = ver_key.lower()
                    matched_key = (
                        major == 8 and (vk_low == "1.8" or vk_low.startswith("1.8.") or vk_low == "8" or vk_low.startswith("8."))
                    ) or (vk_low == str(major) or vk_low.startswith(f"{major}."))
                    if not matched_key:
                        continue
                    has_install_path = False
                    try:
                        with winreg.OpenKey(k, ver_key) as vk:
                            try:
                                if str(winreg.QueryValueEx(vk, "JavaHome")[0]).strip():
                                    has_install_path = True
                            except OSError:
                                pass
                            if not has_install_path:
                                try:
                                    with winreg.OpenKey(vk, "MSI") as mk:
                                        if str(winreg.QueryValueEx(mk, "Path")[0]).strip():
                                            has_install_path = True
                                except OSError:
                                    pass
                    except OSError:
                        pass
                    if has_install_path:
                        found_versions.append(ver_key)
        except OSError:
            continue

    java_rx = re.compile(r"\b(?:java|temurin|openjdk|corretto|zulu|jre|jdk)\b")
    for dn, dv in entries:
        low = dn.lower()
        if "javascript" in low or "auto updater" in low:
            continue
        if not java_rx.search(low):
            continue
        dv_clean = dv.strip()
        ver_major = parse_version_tuple(dv_clean)[0] if dv_clean else 0
        matched = False
        if major == 8 and (dv_clean.startswith("1.8") or ver_major == 8):
            matched = True
        elif ver_major == major:
            matched = True
        elif any(tok in low for tok in (f"java {major}", f"jre {major}", f"jdk {major}", f"temurin {major}", f" {major}.")):
            matched = True
        if matched:
            found_versions.append(dv_clean or f"{major}.x")

    if not found_versions:
        return False, ""
    found_versions.sort(key=parse_version_tuple, reverse=True)
    return True, found_versions[0]


def _detect_klite_codecs(entries: list[tuple[str, str]]) -> tuple[bool, str]:
    """Erkennt jedes installierte K-Lite Codec Pack (Basic, Standard, Full, Mega)."""
    for dn, dv in entries:
        low = dn.lower()
        if "k-lite" in low and "codec" in low:
            variant = ""
            for cand_key, cand_lbl in (
                ("mega", "Mega"),
                ("full", "Full"),
                ("standard", "Standard"),
                ("basic", "Basic"),
            ):
                if cand_key in low:
                    variant = cand_lbl
                    break
            dv_clean = dv.strip()
            if variant and dv_clean:
                return True, f"{variant} {dv_clean}"
            if variant:
                return True, variant
            return True, dv_clean or "Installiert"

    for sub in (r"SOFTWARE\KLCodecPack", r"SOFTWARE\WOW6432Node\KLCodecPack"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub) as k:
                ver = ""
                var = ""
                try:
                    ver = str(winreg.QueryValueEx(k, "version")[0]).strip()
                except OSError:
                    pass
                try:
                    var = str(winreg.QueryValueEx(k, "variant")[0]).strip()
                except OSError:
                    pass
                if ver or var:
                    return True, f"{var} {ver}".strip() or "Installiert"
                return True, "Installiert"
        except OSError:
            continue
    return False, ""


def detect_game_components() -> list[GameComponentInfo]:
    """Prüft rein lokal und ohne Netzwerk alle wichtigen Spiel- und Laufzeitkomponenten."""
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    syswow = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SysWOW64"
    entries = _scan_uninstall_entries()

    vc64_ok, vc64_ver = _read_vc_redist_reg(r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64")
    if not vc64_ok:
        vc64_ok, vc64_ver = _read_vc_redist_reg(r"SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64")
    vc86_ok, vc86_ver = _read_vc_redist_reg(r"SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x86")
    if not vc86_ok:
        vc86_ok, vc86_ver = _read_vc_redist_reg(r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x86")

    dx_ok = (sys32 / "d3dx9_43.dll").is_file() and (sys32 / "xinput1_3.dll").is_file()
    if dx_ok and syswow.is_dir():
        dx_ok = (syswow / "d3dx9_43.dll").is_file() and (syswow / "xinput1_3.dll").is_file()
    dn8_ok, dn8_ver = _detect_dotnet_desktop_major(8)
    dn10_ok, dn10_ver = _detect_dotnet_desktop_major(10)
    dn9_ok, dn9_ver = _detect_dotnet_desktop_major(9)
    dn6_ok, dn6_ver = _detect_dotnet_desktop_major(6)
    wv2_ok, wv2_ver = _detect_webview2(entries)
    xna_ok, xna_ver = _detect_xna4(entries)
    physx_ok, physx_ver = _detect_physx(entries, syswow)
    java21_ok, java21_ver = _detect_java_major(entries, 21)
    java8_ok, java8_ver = _detect_java_major(entries, 8)
    klite_ok, klite_ver = _detect_klite_codecs(entries)
    vk_ok = (sys32 / "vulkan-1.dll").is_file()
    oal_ok = (sys32 / "OpenAL32.dll").is_file() or (syswow / "OpenAL32.dll").is_file()

    comps: list[GameComponentInfo] = [
        GameComponentInfo(
            component_id="vc_redist_x64",
            name="Microsoft Visual C++ 2015–2022/2026 Redistributable (x64)",
            category="Spielkomponente",
            description="Erforderlich für nahezu alle modernen 64-Bit-PC-Spiele und Anwendungen.",
            installed=vc64_ok,
            installed_version=vc64_ver or ("Installiert" if vc64_ok else "Fehlt"),
            status_text="Installiert" if vc64_ok else "Nicht installiert",
            download_url="https://aka.ms/vs/17/release/vc_redist.x64.exe",
            winget_id="Microsoft.VCRedist.2015+.x64",
            silent_args=["/install", "/passive", "/norestart"],
            essential=True,
        ),
        GameComponentInfo(
            component_id="vc_redist_x86",
            name="Microsoft Visual C++ 2015–2022/2026 Redistributable (x86)",
            category="Spielkomponente",
            description="Erforderlich für 32-Bit-Spiele, Launcher und ältere Gaming-Bibliotheken.",
            installed=vc86_ok,
            installed_version=vc86_ver or ("Installiert" if vc86_ok else "Fehlt"),
            status_text="Installiert" if vc86_ok else "Nicht installiert",
            download_url="https://aka.ms/vs/17/release/vc_redist.x86.exe",
            winget_id="Microsoft.VCRedist.2015+.x86",
            silent_args=["/install", "/passive", "/norestart"],
            essential=True,
        ),
        GameComponentInfo(
            component_id="directx_runtime",
            name="DirectX End-User Runtime (Legacy DX9/10/11)",
            category="Spielkomponente",
            description="Enthält D3DX9/10/11- und XInput-Bibliotheken für viele Klassiker und Engines.",
            installed=dx_ok,
            installed_version="DX9–DX11 komplett" if dx_ok else "Fehlt",
            status_text="Installiert" if dx_ok else "Nicht vollständig",
            download_url="https://download.microsoft.com/download/1/7/1/1718CCC4-6315-4D8E-9543-8E28A4E18C4C/dxwebsetup.exe",
            winget_id="Microsoft.DirectX",
            silent_args=["/Q"],
            essential=True,
        ),
        GameComponentInfo(
            component_id="dotnet_desktop_8",
            name=".NET Desktop Runtime 8 (LTS)",
            category="Laufzeitumgebung",
            description="Langzeit-Laufzeitbibliothek für moderne Windows-Desktop-Apps und Mod-Manager.",
            installed=dn8_ok,
            installed_version=dn8_ver or "Fehlt",
            status_text="Installiert" if dn8_ok else "Nicht installiert",
            winget_id="Microsoft.DotNet.DesktopRuntime.8",
            essential=True,
        ),
        GameComponentInfo(
            component_id="dotnet_desktop_10",
            name=".NET Desktop Runtime 10 (LTS)",
            category="Laufzeitumgebung",
            description="Aktuelle LTS-Desktop-Laufzeit für neueste .NET-10-Anwendungen und Tools.",
            installed=dn10_ok,
            installed_version=dn10_ver or "Fehlt",
            status_text="Installiert" if dn10_ok else "Optional / Nicht installiert",
            winget_id="Microsoft.DotNet.DesktopRuntime.10",
            essential=False,
        ),
        GameComponentInfo(
            component_id="dotnet_desktop_9",
            name=".NET Desktop Runtime 9",
            category="Laufzeitumgebung",
            description="Laufzeitbibliothek für .NET-9-Desktop-Anwendungen und Spiele-Tools.",
            installed=dn9_ok,
            installed_version=dn9_ver or "Fehlt",
            status_text="Installiert" if dn9_ok else "Optional / Nicht installiert",
            winget_id="Microsoft.DotNet.DesktopRuntime.9",
            essential=False,
        ),
        GameComponentInfo(
            component_id="dotnet_desktop_6",
            name=".NET Desktop Runtime 6",
            category="Laufzeitumgebung",
            description="Laufzeitbibliothek für ältere .NET-6-Desktop-Apps, Launcher und Mods.",
            installed=dn6_ok,
            installed_version=dn6_ver or "Fehlt",
            status_text="Installiert" if dn6_ok else "Optional / Nicht installiert",
            winget_id="Microsoft.DotNet.DesktopRuntime.6",
            essential=False,
        ),
        GameComponentInfo(
            component_id="edge_webview2",
            name="Microsoft Edge WebView2 Runtime",
            category="Laufzeitumgebung",
            description="Benötigt für moderne Launcher, Overlays und integrierte Web-Ansichten.",
            installed=wv2_ok,
            installed_version=wv2_ver or "Fehlt",
            status_text="Installiert" if wv2_ok else "Nicht installiert",
            download_url="https://go.microsoft.com/fwlink/p/?LinkId=2124703",
            winget_id="Microsoft.EdgeWebView2Runtime",
            silent_args=["/silent", "/install"],
            essential=False,
        ),
        GameComponentInfo(
            component_id="java_jre_21",
            name="Java 21 LTS Runtime (Eclipse Temurin JRE)",
            category="Laufzeitumgebung",
            description="Kostenlose Open-Source-Java-21-Laufzeit für moderne Java-Apps, Minecraft & Mod-Launcher.",
            installed=java21_ok,
            installed_version=java21_ver or "Fehlt",
            status_text="Installiert" if java21_ok else "Optional / Nicht installiert",
            winget_id="EclipseAdoptium.Temurin.21.JRE",
            official_host="Eclipse Adoptium",
            essential=False,
        ),
        GameComponentInfo(
            component_id="java_jre_8",
            name="Java 8 Runtime (JRE)",
            category="Laufzeitumgebung",
            description="Klassische Java-8-Laufzeit für ältere Java-Anwendungen und Legacy-Modpacks.",
            installed=java8_ok,
            installed_version=java8_ver or "Fehlt",
            status_text="Installiert" if java8_ok else "Optional / Nicht installiert",
            winget_id="Oracle.JavaRuntimeEnvironment",
            official_host="Oracle",
            essential=False,
        ),
    ]

    legacy_vc_specs = [
        (
            "2013",
            "x64",
            "https://aka.ms/highdpimfc2013x64enu",
            "Microsoft.VCRedist.2013.x64",
        ),
        (
            "2013",
            "x86",
            "https://aka.ms/highdpimfc2013x86enu",
            "Microsoft.VCRedist.2013.x86",
        ),
        ("2012", "x64", "", "Microsoft.VCRedist.2012.x64"),
        ("2012", "x86", "", "Microsoft.VCRedist.2012.x86"),
        ("2010", "x64", "", "Microsoft.VCRedist.2010.x64"),
        ("2010", "x86", "", "Microsoft.VCRedist.2010.x86"),
        ("2008", "x64", "", "Microsoft.VCRedist.2008.x64"),
        ("2008", "x86", "", "Microsoft.VCRedist.2008.x86"),
        ("2005", "x64", "", "Microsoft.VCRedist.2005.x64"),
        ("2005", "x86", "", "Microsoft.VCRedist.2005.x86"),
    ]
    for year, arch, dl_url, wg_id in legacy_vc_specs:
        vc_ok, vc_ver = _detect_vc_legacy(entries, year, arch)
        comps.append(
            GameComponentInfo(
                component_id=f"vc_redist_{year}_{arch}",
                name=f"Microsoft Visual C++ {year} Redistributable ({arch})",
                category="Spielkomponente",
                description=f"Ältere C++-Laufzeitbibliothek ({year}, {arch}) für klassische Spiele und Tools.",
                installed=vc_ok,
                installed_version=vc_ver or "Fehlt",
                status_text="Installiert" if vc_ok else "Optional / Nicht installiert",
                download_url=dl_url,
                winget_id=wg_id,
                silent_args=["/install", "/passive", "/norestart"] if year in ("2013", "2012") else ["/q"],
                essential=False,
            )
        )

    comps.extend(
        [
            GameComponentInfo(
                component_id="xna_framework_4",
                name="Microsoft XNA Framework 4.0 Refresh",
                category="Spielkomponente",
                description="Erforderlich für viele klassische Indie-Spiele (z. B. Terraria, Stardew-Mods).",
                installed=xna_ok,
                installed_version=xna_ver or "Fehlt",
                status_text="Installiert" if xna_ok else "Optional / Nicht installiert",
                download_url="https://download.microsoft.com/download/A/C/2/AC2C903B-E6E8-42C2-9FD7-BEBAC362A930/xnafx40_redist.msi",
                winget_id="Microsoft.XNARedist",
                silent_args=["/passive", "/norestart"],
                essential=False,
            ),
            GameComponentInfo(
                component_id="openal_runtime",
                name="OpenAL Audio Runtime",
                category="Audio-API",
                description="3D-Audio-Schnittstelle für zahlreiche ältere und Indie-PC-Spiele.",
                installed=oal_ok,
                installed_version="OpenAL32.dll vorhanden" if oal_ok else "Fehlt",
                status_text="Installiert" if oal_ok else "Optional / Nicht installiert",
                winget_id="CreativeTechnology.OpenAL",
                official_host="Creative Technology",
                essential=False,
            ),
            GameComponentInfo(
                component_id="physx_runtime",
                name="NVIDIA PhysX System Software",
                category="Spielkomponente",
                description="Physik-Laufzeitbibliothek für ältere und PhysX-basierte PC-Spiele.",
                installed=physx_ok,
                installed_version=physx_ver or "Fehlt",
                status_text="Installiert" if physx_ok else "Optional / Nicht installiert",
                winget_id="Nvidia.PhysX",
                official_host="NVIDIA",
                essential=False,
            ),
            GameComponentInfo(
                component_id="klite_codec_pack",
                name="K-Lite Codec Pack (Audio- & Video-Codecs)",
                category="Multimedia-Codecs",
                description="DirectShow- & LAV-Audio-/Video-Codecs (Basic, ohne Extra-Player) für MKV, MP4, AVI, FLAC & HEVC.",
                installed=klite_ok,
                installed_version=klite_ver or "Fehlt",
                status_text="Installiert" if klite_ok else "Optional / Nicht installiert",
                winget_id="CodecGuide.K-LiteCodecPack.Basic",
                official_host="Codec Guide",
                essential=False,
            ),
            GameComponentInfo(
                component_id="vulkan_runtime",
                name="Vulkan Runtime Libraries",
                category="Grafik-API",
                description="Wird automatisch mit aktuellen NVIDIA- oder AMD-Grafiktreibern bereitgestellt.",
                installed=vk_ok,
                installed_version="vulkan-1.dll vorhanden" if vk_ok else "Fehlt",
                status_text="Installiert (GPU-Treiber)" if vk_ok else "Fehlt (GPU-Treiber aktualisieren)",
                essential=False,
            ),
        ]
    )
    return comps


def _is_official_microsoft_component_host(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() != "https":
            return False
        host = (parsed.hostname or "").lower()
        return any(host == h or host.endswith("." + h) for h in ALLOWED_MICROSOFT_COMPONENT_HOSTS)
    except Exception:
        return False


class _SafeMsComponentRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not _is_official_microsoft_component_host(resolved):
            raise urllib.error.URLError(f"Sicherheitsblock: Weiterleitung auf nicht vertrauenswürdige URL: {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def install_game_component(
    comp: GameComponentInfo,
    *,
    audit_db: Optional[AuditDatabase] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> tuple[bool, str]:
    """Installiert oder aktualisiert eine offizielle Microsoft-Spielkomponente via winget oder signiertem HTTPS-Download."""
    if not comp.winget_id and not comp.download_url:
        return False, f"'{comp.name}' wird direkt über den Grafik- oder Soundtreiber bereitgestellt."

    if not is_admin():
        return False, "Administratorrechte erforderlich, um Spiel- und Laufzeitkomponenten zu installieren."

    winget_err_detail = ""
    if comp.winget_id and shutil.which("winget"):
        if progress_cb:
            progress_cb(f"Installiere '{comp.name}' über offizielles winget-Paket ({comp.winget_id})...")
        rc, out, err = run_cmd(
            [
                "winget",
                "install",
                "--id",
                comp.winget_id,
                "--exact",
                "--source",
                "winget",
                "--disable-interactivity",
                "--accept-source-agreements",
                "--accept-package-agreements",
                "--silent",
            ],
            timeout=300,
        )
        # 0x8A15002B = bereits aktuell; 0x8A150061 = bereits installiert; 0x8A15010A = Neustart erforderlich
        rc_u32 = rc & 0xFFFFFFFF
        if rc_u32 in (0, 3010, 1638, 1641, 0x8A15002B, 0x8A150061, 0x8A15010A):
            if rc_u32 in (0x8A15002B, 0x8A150061, 1638):
                msg = f"'{comp.name}' ist bereits auf dem aktuellen Stand."
            elif rc_u32 in (3010, 1641, 0x8A15010A):
                msg = f"'{comp.name}' erfolgreich installiert/aktualisiert (Windows-Neustart empfohlen)."
            else:
                msg = f"'{comp.name}' erfolgreich installiert/aktualisiert."
            if audit_db:
                audit_db.log("TOOLS", "Spielkomponente installiert", comp.name, msg, "SUCCESS")
            return True, msg
        winget_err_detail = (err or out or f"Exit-Code {rc}").strip()

    if not comp.download_url:
        err_msg = (
            f"Installation von '{comp.name}' über winget fehlgeschlagen: {winget_err_detail}"
            if winget_err_detail
            else f"Installation von '{comp.name}' fehlgeschlagen (winget nicht verfügbar)."
        )
        if audit_db:
            audit_db.log("TOOLS", "Spielkomponente fehlgeschlagen", comp.name, err_msg, "ERROR")
        return False, err_msg

    if not _is_official_microsoft_component_host(comp.download_url):
        return False, f"Sicherheitsblock: Nicht vertrauenswürdige URL: {comp.download_url}"

    stage_dir = get_staging_dir() / "components"
    stage_dir.mkdir(parents=True, exist_ok=True)
    is_msi = comp.download_url.lower().split("?", 1)[0].endswith(".msi")
    ext = ".msi" if is_msi else ".exe"
    dest = stage_dir / f"{comp.component_id}{ext}"
    part_path = stage_dir / f"{comp.component_id}{ext}.part"

    if progress_cb:
        progress_cb(f"Lade '{comp.name}' direkt von Microsoft herunter...")
    opener = urllib.request.build_opener(_SafeMsComponentRedirectHandler())
    req = urllib.request.Request(comp.download_url, headers={"User-Agent": "Treibwerk/1.0"})
    try:
        with opener.open(req, timeout=180) as resp:
            final_url = resp.geturl()
            if not _is_official_microsoft_component_host(final_url):
                return False, f"Sicherheitsblock nach Weiterleitung: {final_url}"
            cl_raw = resp.headers.get("Content-Length")
            try:
                expected_len = int(cl_raw) if cl_raw else 0
            except ValueError:
                expected_len = 0
            downloaded = 0
            with open(part_path, "wb") as f:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    f.write(chunk)
                    downloaded += len(chunk)
            if downloaded == 0 or (expected_len > 0 and downloaded < expected_len):
                raise IOError(f"Unvollständiger Download ({downloaded} von {expected_len or '?'} Bytes).")
        os.replace(part_path, dest)
    except Exception as exc:
        part_path.unlink(missing_ok=True)
        err_msg = f"Download von '{comp.name}' fehlgeschlagen: {exc}"
        if audit_db:
            audit_db.log("TOOLS", "Komponenten-Download fehlgeschlagen", comp.name, err_msg, "ERROR")
        return False, err_msg

    try:
        sig = verify_file_whql_signature(dest)
        signer_cn_low = (sig.signer_cn or "").strip().lower()
        issuer_blob = f"{sig.issuer_cn} {sig.issuer_subject}".lower()
        if (
            not sig.is_valid_signature
            or signer_cn_low not in {"microsoft corporation", "microsoft windows", "microsoft windows publisher"}
            or "microsoft" not in issuer_blob
        ):
            msg = f"BLOCKIERT: Digitale Microsoft-Signatur ungültig ({sig.status_message})."
            if audit_db:
                audit_db.log("TOOLS", "Komponente blockiert (Signatur)", comp.name, msg, "ERROR")
            return False, msg

        if progress_cb:
            progress_cb(f"Führe signiertes Setup für '{comp.name}' aus...")
        setup_cmd = (
            ["msiexec.exe", "/i", str(dest), *(comp.silent_args or ["/passive", "/norestart"])]
            if is_msi
            else [str(dest), *(comp.silent_args or ["/passive", "/norestart"])]
        )
        rc, out, err = run_cmd(setup_cmd, timeout=300)
        ok = rc in (0, 3010, 1638, 1641)
        if rc in (3010, 1641):
            msg = f"'{comp.name}' erfolgreich eingerichtet (Exit-Code {rc} — Neustart empfohlen)."
        elif ok:
            msg = f"'{comp.name}' erfolgreich eingerichtet (Exit-Code {rc})."
        else:
            msg = f"Setup fehlgeschlagen (Code {rc}): {(err or out).strip()}"
        if audit_db:
            audit_db.log("TOOLS", "Spielkomponente installiert" if ok else "Komponente fehlgeschlagen", comp.name, msg, "SUCCESS" if ok else "ERROR")
        return ok, msg
    finally:
        dest.unlink(missing_ok=True)


def install_missing_game_components(
    comps: list[GameComponentInfo],
    *,
    audit_db: Optional[AuditDatabase] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> tuple[int, int, list[str]]:
    """Installiert alle fehlenden, installierbaren Runtimes nacheinander."""
    if not is_admin():
        return 0, 0, ["Administratorrechte erforderlich, um Spiel- und Laufzeitkomponenten zu installieren."]
    missing = [c for c in comps if not c.installed and (c.winget_id or c.download_url)]
    ok_count = 0
    fail_count = 0
    details: list[str] = []
    total = len(missing)
    for idx, comp in enumerate(missing, start=1):
        if progress_cb:
            progress_cb(f"[{idx}/{total}] Installiere {comp.name}...")
        ok, msg = install_game_component(comp, audit_db=audit_db, progress_cb=progress_cb)
        if ok:
            ok_count += 1
            details.append(f"OK: {comp.name}")
        else:
            fail_count += 1
            details.append(f"Fehler ({comp.name}): {msg}")
    return ok_count, fail_count, details


def rescan_hardware_devices(audit_db: Optional[AuditDatabase] = None) -> tuple[bool, str]:
    """Löst eine Windows Plug-&-Play-Geräteerkennung aus (pnputil /scan-devices)."""
    if not is_admin():
        return False, "Administratorrechte erforderlich für pnputil /scan-devices."
    rc, out, err = run_cmd(["pnputil.exe", "/scan-devices"], timeout=60)
    ok = rc in (0, 3010)
    msg = "Hardware-Neuerkennung erfolgreich abgeschlossen." if ok else f"Fehler (Code {rc}): {(err or out).strip()}"
    if audit_db:
        audit_db.log("TOOLS", "Hardware neu gescannt", "PnP-Geräte", msg, "SUCCESS" if ok else "ERROR")
    return ok, msg


def restart_audio_services(audit_db: Optional[AuditDatabase] = None) -> tuple[bool, str]:
    """Startet den Windows-Audiodienst (Audiosrv) sicher neu, um Ton-Aussetzer zu beheben."""
    if not is_admin():
        return False, "Administratorrechte erforderlich, um den Windows-Audiodienst neu zu starten."
    rc, out, err = run_cmd(
        ["powershell.exe", "-NoProfile", "-Command", "Restart-Service -Name Audiosrv -Force"],
        timeout=45,
    )
    ok = rc == 0
    msg = "Windows-Audiodienst (Audiosrv) erfolgreich neu gestartet." if ok else f"Fehler (Code {rc}): {(err or out).strip()}"
    if audit_db:
        audit_db.log("TOOLS", "Audiodienst neu gestartet", "Audiosrv", msg, "SUCCESS" if ok else "ERROR")
    return ok, msg


def flush_network_cache(audit_db: Optional[AuditDatabase] = None) -> tuple[bool, str]:
    """Leert den Windows-DNS-Resolver-Cache (ipconfig /flushdns)."""
    rc, out, err = run_cmd(["ipconfig.exe", "/flushdns"], timeout=30)
    ok = rc == 0
    msg = (out or "DNS-Cache geleert.").strip() if ok else f"Fehler (Code {rc}): {(err or out).strip()}"
    if audit_db:
        audit_db.log("TOOLS", "Netzwerk-/DNS-Cache geleert", "ipconfig /flushdns", msg, "SUCCESS" if ok else "ERROR")
    return ok, msg


def get_display_resolution_summary() -> str:
    """Liest aktuelle Windows-Bildschirmauflösung und Skalierung ohne laufende DPI-Kontext-Mutation."""
    try:
        from PyQt6.QtGui import QGuiApplication

        qapp = QGuiApplication.instance()
        if qapp is not None:
            screens = qapp.screens()
            prim = qapp.primaryScreen() or (screens[0] if screens else None)
            if prim is not None:
                sz = prim.size()
                dpr = prim.devicePixelRatio()
                w = int(round(sz.width() * dpr))
                h = int(round(sz.height() * dpr))
                return f"Primäre Auflösung: {w} × {h} Pixel · Aktive Monitore: {max(1, len(screens))}"
    except Exception:
        pass
    try:
        import ctypes

        user32 = ctypes.windll.user32
        w = int(user32.GetSystemMetrics(0))
        h = int(user32.GetSystemMetrics(1))
        monitors = int(user32.GetSystemMetrics(80)) or 1
        return f"Primäre Auflösung: {w} × {h} Pixel · Aktive Monitore: {monitors}"
    except Exception:
        return "Aktuelle Bildschirmauflösung konnte nicht ermittelt werden."


def open_windows_display_settings() -> tuple[bool, str]:
    """Öffnet die Windows-Anzeigeeinstellungen (ms-settings:display)."""
    try:
        os.startfile("ms-settings:display")
        return True, "Windows-Anzeigeeinstellungen wurden geöffnet."
    except Exception as exc:
        return False, f"Anzeigeeinstellungen konnten nicht geöffnet werden: {exc}"


def find_incompatible_drivers(inventory) -> list[dict[str, str]]:
    """Analysiert Geräte auf echte Fehlercodes oder fehlende WHQL-Hinweise bei installierten Treibern."""
    rows: list[dict[str, str]] = []
    if inventory is None:
        return rows
    for dev in inventory.connected_devices:
        cls_de = get_class_display_name_de(dev.class_name) if dev.class_name else "Gerätetreiber"
        if dev.problem_code and dev.problem_code not in (0, 14, 22):
            rows.append(
                {
                    "name": dev.description or "Unbekanntes Gerät",
                    "class": cls_de,
                    "version": dev.driver_version or "-",
                    "issue": f"Gerätefehler Code {dev.problem_code}",
                    "recommendation": "WHQL-Treiber neu installieren oder Rollback prüfen.",
                }
            )
        elif (dev.driver_name or dev.driver_version) and not dev.is_inbox and not dev.is_whql_hint:
            rows.append(
                {
                    "name": dev.description or "Unbekanntes Gerät",
                    "class": cls_de,
                    "version": dev.driver_version or "-",
                    "issue": "Fehlender WHQL-Signaturhinweis",
                    "recommendation": "Auf WHQL-geprüften Treiber aktualisieren.",
                }
            )
    return rows


def install_local_inf_package(inf_path: Path, audit_db: Optional[AuditDatabase] = None) -> tuple[bool, str]:
    """Installiert ein lokal ausgewähltes .inf-Treiberpaket nach strikter WHQL-Prüfung via pnputil."""
    p = Path(inf_path)
    if not p.is_file() or p.suffix.lower() != ".inf":
        return False, "Bitte eine gültige .inf-Treiberdatei auswählen."
    if not is_admin():
        return False, "Administratorrechte erforderlich, um ein lokales Treiberpaket zu installieren."

    rep = run_preflight_verification(p.parent, [], strict_whql=True, selected_inf=p)
    if not rep.whql_passed or not rep.overall_safe_to_install:
        msg = f"BLOCKIERT: '{p.name}' hat die WHQL-/Sicherheitsprüfung nicht bestanden ({rep.verdict_title})."
        if audit_db:
            audit_db.log("TOOLS", "Offline-Treiber blockiert (WHQL)", p.name, msg, "ERROR")
        return False, msg
    rc, out, err = run_cmd(["pnputil.exe", "/add-driver", str(p), "/install"], timeout=180)
    ok = rc in (0, 3010)
    extra_msg = ""
    if rep.parsed_inf and (rep.parsed_inf.inf_class or "").strip().lower() == "printer" and rc in (0, 3010, 259):
        from treibwerk.core.safe_installer import bind_installed_printer_driver

        p_ok, p_msg = bind_installed_printer_driver(rep)
        if p_ok:
            ok = True
            extra_msg = f" {p_msg}"
    msg = (
        f"Treiberpaket '{p.name}' erfolgreich installiert" + (" (Neustart empfohlen)." if rc == 3010 else ".") + extra_msg
        if ok
        else f"Installation fehlgeschlagen (Code {rc}): {(err or out).strip()}"
    )
    if audit_db:
        audit_db.log("TOOLS", "Offline-Treiber installiert", p.name, msg, "SUCCESS" if ok else "ERROR")
    return ok, msg
