"""Schutz vor losem Start von Treibwerk.exe (z. B. Desktop, Downloads, Laufwerks-Root).

Verhindert, dass Treibwerk beim Start aus einem geteilten Ordner heraus einen losen
``Daten\\``-Ordner neben fremden Dateien anlegt, und bietet stattdessen einen
1-Klick-Umzug in einen eigenen ``Treibwerk\\``-Ordner inkl. optionaler Desktop-Verknüpfung.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
import winreg
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from treibwerk.utils.win_process import run_powershell_text


@dataclass
class PortableFolderStatus:
    """Ergebnis der Prüfung, ob Treibwerk.exe bereits in einem eigenen Ordner liegt."""

    needs_folder: bool
    reason: str
    exe_path: Path
    current_dir: Path
    suggested_dir: Path
    is_desktop: bool = False


def get_user_desktop_dir() -> Path:
    """Ermittelt den echten Windows-Desktop-Ordner des Benutzers (inkl. OneDrive-Umleitung)."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        ) as key:
            raw, _ = winreg.QueryValueEx(key, "Desktop")
            expanded = os.path.expandvars(str(raw or "").strip())
            if expanded:
                return Path(expanded)
    except OSError:
        pass
    return Path.home() / "Desktop"


def _norm_path(p: Path) -> str:
    try:
        return str(p.resolve()).rstrip("\\/").lower()
    except OSError:
        return str(p).rstrip("\\/").lower()


def _get_shared_system_dirs() -> dict[str, bool]:
    """Liefert normierte Pfade bekannter geteilter/System-Ordner -> is_desktop."""
    home = Path.home()
    public_dir = Path(os.environ.get("PUBLIC", r"C:\Users\Public"))
    desktop_candidates = (
        get_user_desktop_dir(),
        home / "Desktop",
        home / "OneDrive" / "Desktop",
        public_dir / "Desktop",
    )
    other_shared = (
        home / "Downloads",
        home / "Documents",
        home / "Dokumente",
        home,
        Path(tempfile.gettempdir()),
        Path(os.environ.get("SystemRoot", r"C:\Windows")),
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
    )
    mapping: dict[str, bool] = {}
    for d in other_shared:
        mapping[_norm_path(d)] = False
    for d in desktop_candidates:
        mapping[_norm_path(d)] = True
    return mapping


def assess_portable_folder(exe_path: str | Path) -> PortableFolderStatus:
    """Prüft, ob die ausführbare Datei in einem eigenen Treibwerk-Ordner liegt."""
    exe = Path(exe_path).resolve()
    cur = exe.parent
    unsafe_roots = [
        os.environ.get("SystemRoot", ""),
        os.environ.get("ProgramFiles", ""),
        os.environ.get("ProgramFiles(x86)", ""),
    ]
    cur_norm_str = _norm_path(cur)
    temp_root = tempfile.gettempdir()
    in_unsafe_root = (
        (bool(temp_root) and cur_norm_str == _norm_path(Path(temp_root)))
        or any(
            r and (cur_norm_str == _norm_path(Path(r)) or cur.is_relative_to(Path(r).resolve()))
            for r in unsafe_roots
            if Path(r).exists()
        )
    )
    suggested = (Path.home() / "Treibwerk") if in_unsafe_root else (cur / "Treibwerk")

    # Regel 1: Laufwerks-Stammverzeichnis (z. B. C:\ oder D:\)
    if cur == cur.parent:
        return PortableFolderStatus(
            needs_folder=True,
            reason="Treibwerk.exe liegt direkt im Laufwerks-Stammverzeichnis.",
            exe_path=exe,
            current_dir=cur,
            suggested_dir=suggested,
            is_desktop=False,
        )

    # Regel 2: Bekannte geteilte / System-Ordner (Desktop, Downloads, Dokumente, Temp, Programme)
    shared = _get_shared_system_dirs()
    cur_norm = _norm_path(cur)
    cur_name_low = cur.name.lower()
    if cur_norm in shared:
        is_desk = shared[cur_norm]
        reason = (
            "Treibwerk.exe liegt direkt auf dem Desktop."
            if is_desk
            else "Treibwerk.exe liegt in einem gemeinsamen Systemordner."
        )
        return PortableFolderStatus(
            needs_folder=True,
            reason=reason,
            exe_path=exe,
            current_dir=cur,
            suggested_dir=suggested,
            is_desktop=is_desk,
        )

    if cur_name_low in {"desktop", "schreibtisch", "downloads", "documents", "dokumente"}:
        is_desk = cur_name_low in {"desktop", "schreibtisch"}
        reason = (
            "Treibwerk.exe liegt direkt auf dem Desktop."
            if is_desk
            else "Treibwerk.exe liegt in einem gemeinsamen Systemordner."
        )
        return PortableFolderStatus(
            needs_folder=True,
            reason=reason,
            exe_path=exe,
            current_dir=cur,
            suggested_dir=suggested,
            is_desktop=is_desk,
        )

    # Regel 3: Eigener benannter Ordner oder etablierter Treibwerk-Datenordner
    if "treibwerk" in cur_name_low:
        return PortableFolderStatus(
            needs_folder=False,
            reason="Eigener Treibwerk-Ordner erkannt.",
            exe_path=exe,
            current_dir=cur,
            suggested_dir=cur,
            is_desktop=False,
        )

    if (cur / "Daten" / "treibwerk_audit.db").is_file():
        return PortableFolderStatus(
            needs_folder=False,
            reason="Bestehender portabler Treibwerk-Ordner erkannt.",
            exe_path=exe,
            current_dir=cur,
            suggested_dir=cur,
            is_desktop=False,
        )

    if (cur / ".treibwerk_installed").is_file() or (cur / ".treibwerk_portable").is_file():
        return PortableFolderStatus(
            needs_folder=False,
            reason="Konfigurierter Treibwerk-Ordner erkannt.",
            exe_path=exe,
            current_dir=cur,
            suggested_dir=cur,
            is_desktop=False,
        )

    # Sonst prüfen, ob fremde Dateien im selben Ordner liegen
    ignored_names = {
        exe.name.lower(),
        "_internal",
        "daten",
        "quellcode",
        "readme.md",
        "projekt.md",
        "gemini.md",
        "desktop.ini",
        "thumbs.db",
    }
    unrelated = 0
    try:
        for entry in cur.iterdir():
            nl = entry.name.lower()
            if nl in ignored_names or nl.endswith(".lnk"):
                continue
            unrelated += 1
            break
    except OSError:
        unrelated = 0

    if unrelated > 0:
        return PortableFolderStatus(
            needs_folder=True,
            reason="Im aktuellen Ordner liegen weitere fremde Dateien — Treibwerk benötigt einen eigenen Ordner für sein Daten-Verzeichnis.",
            exe_path=exe,
            current_dir=cur,
            suggested_dir=suggested,
            is_desktop=False,
        )

    return PortableFolderStatus(
        needs_folder=False,
        reason="Dedizierter Ordner erkannt.",
        exe_path=exe,
        current_dir=cur,
        suggested_dir=cur,
        is_desktop=False,
    )


def _ps_quote(value: str) -> str:
    """Escaped einen String sicher für PowerShell-Single-Quotes (inkl. typografischer Quotes in PS 5.1)."""
    s = str(value)
    for q in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
        s = s.replace(q, q + q)
    return "'" + s + "'"


def create_desktop_shortcut(
    target_exe: Path,
    working_dir: Path,
    shortcut_dir: Optional[Path] = None,
    shortcut_name: str = "Treibwerk.lnk",
) -> Path:
    """Erstellt eine Windows-.lnk-Verknüpfung auf dem Desktop (oder in shortcut_dir)."""
    dest_dir = Path(shortcut_dir) if shortcut_dir is not None else get_user_desktop_dir()
    dest_dir.mkdir(parents=True, exist_ok=True)
    lnk_path = dest_dir / shortcut_name

    script = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$sc = $ws.CreateShortcut({_ps_quote(str(lnk_path))}); "
        f"$sc.TargetPath = {_ps_quote(str(target_exe))}; "
        f"$sc.WorkingDirectory = {_ps_quote(str(working_dir))}; "
        f"$sc.IconLocation = {_ps_quote(f'{target_exe},0')}; "
        "$sc.Description = 'Treibwerk — Portabler Windows-11 WHQL-Treibermanager'; "
        "$sc.Save(); "
        "Write-Output 'SHORTCUT_OK'"
    )
    rc, stdout, stderr = run_powershell_text(script, timeout=20)
    if rc != 0 or "SHORTCUT_OK" not in stdout or not lnk_path.is_file():
        raise RuntimeError(f"Verknüpfung konnte nicht erstellt werden: {(stderr or stdout).strip()}")
    return lnk_path


def prepare_relocated_portable_folder(
    source_exe: Path,
    target_dir: Path,
    *,
    create_shortcut: bool = True,
    shortcut_dir: Optional[Path] = None,
) -> tuple[Path, Optional[Path]]:
    """Kopiert Treibwerk.exe in target_dir, übernimmt ggf. bestehende Daten\\ und legt optional eine Verknüpfung an."""
    src = Path(source_exe).resolve()
    dst_dir = Path(target_dir).resolve()
    if dst_dir == src.parent:
        raise ValueError("Zielordner darf nicht dem aktuellen losen Ordner entsprechen.")

    old_internal = src.parent / "_internal"
    if old_internal.is_dir() and dst_dir.is_relative_to(old_internal.resolve()):
        raise ValueError("Zielordner darf nicht innerhalb von _internal liegen.")
    old_data = src.parent / "Daten"
    if old_data.exists() and dst_dir.is_relative_to(old_data.resolve()):
        raise ValueError("Zielordner darf nicht innerhalb des bestehenden Daten-Ordners liegen.")

    dst_dir.mkdir(parents=True, exist_ok=True)
    if old_internal.is_dir():
        shutil.copytree(old_internal, dst_dir / "_internal", dirs_exist_ok=True)

    target_exe = dst_dir / src.name
    shutil.copy2(src, target_exe)
    if not target_exe.is_file() or target_exe.stat().st_size != src.stat().st_size:
        raise RuntimeError(f"Kopieren nach '{target_exe}' unvollständig.")

    new_data = dst_dir / "Daten"
    if old_data.is_dir() and not new_data.exists():
        shutil.move(str(old_data), str(new_data))

    shortcut_path: Optional[Path] = None
    if create_shortcut:
        try:
            shortcut_path = create_desktop_shortcut(
                target_exe,
                dst_dir,
                shortcut_dir=shortcut_dir,
            )
        except Exception:
            shortcut_path = None

    return target_exe, shortcut_path


def spawn_cleanup_and_relaunch(
    old_exe: Path,
    new_exe: Path,
    pid_to_wait: Optional[int] = None,
    extra_wait_pids: Optional[list[int]] = None,
) -> None:
    """Wartet kurz auf das Beenden des alten Prozesses, löscht die lose EXE und startet die neue EXE."""
    if Path(old_exe).resolve() == Path(new_exe).resolve():
        raise ValueError("Alte und neue EXE-Datei sind identisch.")
    wait_pids: list[int] = []
    if pid_to_wait is not None:
        wait_pids.append(int(pid_to_wait))
    for p in extra_wait_pids or []:
        ip = int(p)
        if ip > 0 and ip not in wait_pids:
            wait_pids.append(ip)
    wait_line = "".join(
        f"Wait-Process -Id {pid} -Timeout 8 -ErrorAction SilentlyContinue; "
        for pid in wait_pids
    )
    old_res = Path(old_exe).resolve()
    new_res = Path(new_exe).resolve()
    old_internal = old_res.parent / "_internal"
    new_internal = new_res.parent / "_internal"
    remove_old_internal = old_internal.is_dir() and new_internal.is_dir() and old_internal != new_internal
    internal_del_block = (
        f"$oldInt = {_ps_quote(str(old_internal))}; "
        "for ($j = 0; $j -lt 30; $j++) { "
        "  if (-not (Test-Path -LiteralPath $oldInt)) { break }; "
        "  try { Remove-Item -LiteralPath $oldInt -Recurse -Force -ErrorAction Stop; break } catch { Start-Sleep -Milliseconds 250 } "
        "}; "
        if remove_old_internal
        else ""
    )
    script = (
        "Set-Location -LiteralPath $env:TEMP -ErrorAction SilentlyContinue; "
        f"{wait_line}"
        f"$old = {_ps_quote(str(old_res))}; "
        f"$new = {_ps_quote(str(new_res))}; "
        f"$wd = {_ps_quote(str(new_res.parent))}; "
        "for ($i = 0; $i -lt 30; $i++) { "
        "  if (-not (Test-Path -LiteralPath $old)) { break }; "
        "  try { Remove-Item -LiteralPath $old -Force -ErrorAction Stop; break } catch { Start-Sleep -Milliseconds 250 } "
        "}; "
        f"{internal_del_block}"
        "Start-Process -FilePath $new -WorkingDirectory $wd"
    )
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    ps_exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    ps_bin = str(ps_exe) if ps_exe.is_file() else "powershell.exe"
    subprocess.Popen(
        [
            ps_bin,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-EncodedCommand",
            encoded,
        ],
        cwd=tempfile.gettempdir(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creation_flags,
        close_fds=True,
    )
