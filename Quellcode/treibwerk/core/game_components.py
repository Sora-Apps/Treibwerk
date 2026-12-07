"""Spielkomponenten-Prüfung (VC++, DirectX, .NET, Vulkan, OpenAL) & sichere Schnellreparaturen."""

from __future__ import annotations

import os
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
    "download.visualstudio.microsoft.com",
    "download.microsoft.com",
    "builds.dotnet.microsoft.com",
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


def detect_game_components() -> list[GameComponentInfo]:
    """Prüft rein lokal und ohne Netzwerk alle wichtigen Spiel- und Laufzeitkomponenten."""
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    syswow = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SysWOW64"

    vc64_ok, vc64_ver = _read_vc_redist_reg(r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64")
    vc86_ok, vc86_ver = _read_vc_redist_reg(r"SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x86")
    if not vc86_ok:
        vc86_ok, vc86_ver = _read_vc_redist_reg(r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x86")

    dx_ok = (sys32 / "d3dx9_43.dll").is_file() and (sys32 / "xinput1_3.dll").is_file()
    dn_ok, dn_ver = _detect_dotnet_desktop_version()
    vk_ok = (sys32 / "vulkan-1.dll").is_file()
    oal_ok = (sys32 / "OpenAL32.dll").is_file() or (syswow / "OpenAL32.dll").is_file()

    return [
        GameComponentInfo(
            component_id="vc_redist_x64",
            name="Microsoft Visual C++ 2015–2022 Redistributable (x64)",
            category="Spielkomponente",
            description="Erforderlich für nahezu alle modernen 64-Bit-PC-Spiele und Anwendungen.",
            installed=vc64_ok,
            installed_version=vc64_ver or ("Installiert" if vc64_ok else "Fehlt"),
            status_text="Installiert" if vc64_ok else "Nicht installiert",
            download_url="https://aka.ms/vs/17/release/vc_redist.x64.exe",
            winget_id="Microsoft.VCRedist.2015+.x64",
            silent_args=["/install", "/passive", "/norestart"],
        ),
        GameComponentInfo(
            component_id="vc_redist_x86",
            name="Microsoft Visual C++ 2015–2022 Redistributable (x86)",
            category="Spielkomponente",
            description="Erforderlich für 32-Bit-Spiele, Launcher und ältere Gaming-Bibliotheken.",
            installed=vc86_ok,
            installed_version=vc86_ver or ("Installiert" if vc86_ok else "Fehlt"),
            status_text="Installiert" if vc86_ok else "Nicht installiert",
            download_url="https://aka.ms/vs/17/release/vc_redist.x86.exe",
            winget_id="Microsoft.VCRedist.2015+.x86",
            silent_args=["/install", "/passive", "/norestart"],
        ),
        GameComponentInfo(
            component_id="directx_runtime",
            name="DirectX End-User Runtime (Legacy DX9/10/11)",
            category="Spielkomponente",
            description="Enthält D3DX9/10/11- und XInput-Bibliotheken für viele Klassiker und Engines.",
            installed=dx_ok,
            installed_version="DX9–DX11 komplett" if dx_ok else "Fehlt",
            status_text="Installiert" if dx_ok else "Nicht vollständig",
            winget_id="Microsoft.DirectX",
            silent_args=["/Q"],
        ),
        GameComponentInfo(
            component_id="dotnet_desktop_8",
            name=".NET Desktop Runtime (8.x / 9.x)",
            category="Laufzeitumgebung",
            description="Laufzeitbibliothek für moderne Windows-Desktop-Apps, Mod-Manager und Tools.",
            installed=dn_ok,
            installed_version=dn_ver or "Fehlt",
            status_text="Installiert" if dn_ok else "Nicht installiert",
            winget_id="Microsoft.DotNet.DesktopRuntime.8",
        ),
        GameComponentInfo(
            component_id="vulkan_runtime",
            name="Vulkan Runtime Libraries",
            category="Grafik-API",
            description="Wird automatisch mit aktuellen NVIDIA- oder AMD-Grafiktreibern bereitgestellt.",
            installed=vk_ok,
            installed_version="vulkan-1.dll vorhanden" if vk_ok else "Fehlt",
            status_text="Installiert (GPU-Treiber)" if vk_ok else "Fehlt (GPU-Treiber aktualisieren)",
        ),
        GameComponentInfo(
            component_id="openal_runtime",
            name="OpenAL Audio Runtime",
            category="Audio-API",
            description="3D-Audio-Schnittstelle für zahlreiche ältere und Indie-PC-Spiele.",
            installed=oal_ok,
            installed_version="OpenAL32.dll vorhanden" if oal_ok else "Fehlt",
            status_text="Installiert" if oal_ok else "Optional / Nicht installiert",
        ),
    ]


def _is_official_microsoft_component_host(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() != "https":
            return False
        host = (parsed.hostname or "").lower()
        return any(
            host == h or host.endswith("." + h) or host.endswith(".microsoft.com")
            for h in ALLOWED_MICROSOFT_COMPONENT_HOSTS
        )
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
                "--accept-source-agreements",
                "--accept-package-agreements",
                "--silent",
            ],
            timeout=300,
        )
        # 0x8A15002B (2316632107) = bereits aktuell / kein Update; 0x8A150061 (2316632161) = bereits installiert
        rc_u32 = rc & 0xFFFFFFFF
        if rc_u32 in (0, 3010, 0x8A15002B, 0x8A150061):
            msg = (
                f"'{comp.name}' ist bereits auf dem aktuellen Stand."
                if rc_u32 in (0x8A15002B, 0x8A150061)
                else f"'{comp.name}' erfolgreich installiert/aktualisiert."
            )
            if audit_db:
                audit_db.log("TOOLS", "Spielkomponente installiert", comp.name, msg, "SUCCESS")
            return True, msg

    if not comp.download_url:
        err_msg = f"Installation von '{comp.name}' fehlgeschlagen (winget nicht verfügbar oder Fehler)."
        if audit_db:
            audit_db.log("TOOLS", "Spielkomponente fehlgeschlagen", comp.name, err_msg, "ERROR")
        return False, err_msg

    if not _is_official_microsoft_component_host(comp.download_url):
        return False, f"Sicherheitsblock: Nicht vertrauenswürdige URL: {comp.download_url}"

    stage_dir = get_staging_dir() / "components"
    stage_dir.mkdir(parents=True, exist_ok=True)
    dest = stage_dir / f"{comp.component_id}.exe"
    part_path = stage_dir / f"{comp.component_id}.exe.part"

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

    sig = verify_file_whql_signature(dest)
    if not sig.is_valid_signature or "microsoft" not in (sig.signer_cn + " " + sig.signer_subject).lower():
        dest.unlink(missing_ok=True)
        msg = f"BLOCKIERT: Digitale Microsoft-Signatur ungültig ({sig.status_message})."
        if audit_db:
            audit_db.log("TOOLS", "Komponente blockiert (Signatur)", comp.name, msg, "ERROR")
        return False, msg

    if progress_cb:
        progress_cb(f"Führe signiertes Setup für '{comp.name}' aus...")
    rc, out, err = run_cmd([str(dest), *(comp.silent_args or ["/passive", "/norestart"])], timeout=300)
    ok = rc in (0, 3010, 1638)
    msg = (
        f"'{comp.name}' erfolgreich eingerichtet (Exit-Code {rc})."
        if ok
        else f"Setup fehlgeschlagen (Code {rc}): {(err or out).strip()}"
    )
    if audit_db:
        audit_db.log("TOOLS", "Spielkomponente installiert" if ok else "Komponente fehlgeschlagen", comp.name, msg, "SUCCESS" if ok else "ERROR")
    return ok, msg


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

    rep = run_preflight_verification(p, [], strict_whql=True)
    if not rep.whql_passed or not rep.overall_safe_to_install:
        msg = f"BLOCKIERT: '{p.name}' hat die WHQL-/Sicherheitsprüfung nicht bestanden ({rep.verdict_title})."
        if audit_db:
            audit_db.log("TOOLS", "Offline-Treiber blockiert (WHQL)", p.name, msg, "ERROR")
        return False, msg
    rc, out, err = run_cmd(["pnputil.exe", "/add-driver", str(p), "/install"], timeout=180)
    ok = rc in (0, 3010)
    msg = (
        f"Treiberpaket '{p.name}' erfolgreich installiert" + (" (Neustart empfohlen)." if rc == 3010 else ".")
        if ok
        else f"Installation fehlgeschlagen (Code {rc}): {(err or out).strip()}"
    )
    if audit_db:
        audit_db.log("TOOLS", "Offline-Treiber installiert", p.name, msg, "SUCCESS" if ok else "ERROR")
    return ok, msg
