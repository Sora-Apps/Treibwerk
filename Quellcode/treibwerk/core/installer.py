"""Installations-, Portabel-Einrichtungs- und Deinstallationslogik für Treibwerk."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import winreg
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Callable, Optional

from treibwerk.config import APP_NAME, APP_VERSION
from treibwerk.core.portable_guard import _ps_quote, create_desktop_shortcut, get_user_desktop_dir
from treibwerk.utils.win_process import run_powershell_text

UNINSTALL_REG_SUBKEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Treibwerk"
INSTALLED_MARKER_NAME = ".treibwerk_installed"
PORTABLE_MARKER_NAME = ".treibwerk_portable"
PAYLOAD_ZIP_REL = Path("assets") / "treibwerk_payload.zip"

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)


class InstallMode(str, Enum):
    INSTALL = "install"
    PORTABLE = "portable"


@dataclass
class InstallResult:
    success: bool
    mode: InstallMode
    target_dir: Path
    target_exe: Path
    registry_written: bool
    shortcuts_created: bool = False
    shortcut_paths: list[Path] = field(default_factory=list)
    extracted_files: int = 0
    dll_count: int = 0
    total_bytes: int = 0
    message: str = ""


def _norm_path(p: Path) -> str:
    try:
        return str(p.resolve()).rstrip("\\/").lower()
    except OSError:
        return str(p).rstrip("\\/").lower()


def is_uninstall_invocation(argv: list[str] | None = None) -> bool:
    args = argv if argv is not None else sys.argv[1:]
    return any(str(a).strip().lower() == "--uninstall" for a in args)


def default_install_dir() -> Path:
    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    return Path(prog_files) / APP_NAME


def _is_system_or_temp_dir(folder: Path) -> bool:
    norm = _norm_path(folder)
    temp_dir = Path(tempfile.gettempdir())
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    pf86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    for root in (temp_dir, sys_root, pf, pf86):
        try:
            r_res = root.resolve()
            f_res = folder.resolve()
            if f_res == r_res or f_res.is_relative_to(r_res):
                return True
        except OSError:
            if norm == _norm_path(root):
                return True
    return False


def default_portable_dir(source_exe: str | Path | None = None) -> Path:
    if source_exe is not None:
        try:
            src_parent = Path(source_exe).resolve().parent
            if src_parent != src_parent.parent and not _is_system_or_temp_dir(src_parent):
                if src_parent.name.lower() == APP_NAME.lower():
                    return src_parent / f"{APP_NAME}-Portabel"
                return src_parent / APP_NAME
        except OSError:
            pass
    return Path.home() / APP_NAME


def suggest_folder_from_browse(picked_dir: str | Path) -> Path:
    chosen = Path(picked_dir)
    if APP_NAME.lower() in chosen.name.lower():
        return chosen
    return chosen / APP_NAME


def validate_target_dir(target_dir: str | Path, mode: InstallMode) -> tuple[bool, str, Path]:
    raw = str(target_dir or "").strip()
    if not raw:
        return False, "Bitte geben Sie einen gültigen Zielordner an.", Path(".")
    try:
        resolved = Path(raw).resolve()
    except OSError as exc:
        return False, f"Der angegebene Zielpfad ist ungültig: {exc}", Path(raw)

    if resolved == resolved.parent:
        return (
            False,
            "Der Zielordner darf kein Laufwerks-Stammverzeichnis sein. Bitte wählen Sie einen eigenen Unterordner (z. B. …\\Treibwerk).",
            resolved,
        )

    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows")).resolve()
    if resolved == sys_root or resolved.is_relative_to(sys_root):
        return (
            False,
            "Der Windows-Systemordner darf nicht als Zielordner verwendet werden.",
            resolved,
        )

    pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files")).resolve()
    pf86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")).resolve()
    if resolved in {pf, pf86}:
        return (
            False,
            "Bitte wählen Sie einen eigenen Unterordner innerhalb von Programme (z. B. …\\Treibwerk).",
            resolved,
        )

    home = Path.home().resolve()
    public_dir = Path(os.environ.get("PUBLIC", r"C:\Users\Public")).resolve()
    temp_dir = Path(tempfile.gettempdir()).resolve()
    shared_exact = {
        home,
        get_user_desktop_dir().resolve(),
        home / "Desktop",
        home / "OneDrive" / "Desktop",
        public_dir / "Desktop",
        home / "Downloads",
        home / "Documents",
        home / "Dokumente",
        temp_dir,
    }
    if resolved in shared_exact or resolved.name.lower() in {
        "desktop",
        "schreibtisch",
        "downloads",
        "documents",
        "dokumente",
    }:
        return (
            False,
            "Bitte wählen Sie einen eigenen Treibwerk-Unterordner statt eines gemeinsamen Benutzerordners (Desktop/Downloads/Dokumente).",
            resolved,
        )

    return True, "", resolved


def resolve_payload_zip(explicit_payload: Path | None = None) -> Path:
    if explicit_payload is not None:
        p = Path(explicit_payload).resolve()
        if p.is_file():
            return p
        raise FileNotFoundError(f"Das Installationspaket wurde nicht gefunden: {p}")

    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            cand = Path(meipass) / PAYLOAD_ZIP_REL
            if cand.is_file():
                return cand
        exe_cand = Path(sys.executable).resolve().parent / PAYLOAD_ZIP_REL
        if exe_cand.is_file():
            return exe_cand

    dev_cand = Path(__file__).resolve().parents[2] / PAYLOAD_ZIP_REL
    if dev_cand.is_file():
        return dev_cand

    raise FileNotFoundError(
        "Das eingebettete Programmpaket (assets/treibwerk_payload.zip) wurde nicht gefunden. "
        "Bitte erstellen Sie Treibwerk-Setup.exe mit build_installer.ps1."
    )


def register_windows_uninstall_entry(
    install_dir: Path,
    exe_path: Path,
    *,
    estimated_size_kb: int = 0,
    reg_root: int = winreg.HKEY_LOCAL_MACHINE,
    reg_subkey: str = UNINSTALL_REG_SUBKEY,
) -> None:
    if estimated_size_kb <= 0 and exe_path.is_file():
        estimated_size_kb = max(1, int(exe_path.stat().st_size // 1024))
    estimated_size_kb = max(1, int(estimated_size_kb))
    access = winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
    with winreg.CreateKeyEx(reg_root, reg_subkey, 0, access) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
        winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, str(install_dir))
        winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, f"{exe_path},0")
        winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ, f'"{exe_path}" --uninstall')
        winreg.SetValueEx(
            key,
            "QuietUninstallString",
            0,
            winreg.REG_SZ,
            f'"{exe_path}" --uninstall --quiet',
        )
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "EstimatedSize", 0, winreg.REG_DWORD, estimated_size_kb)
        winreg.SetValueEx(
            key,
            "InstallDate",
            0,
            winreg.REG_SZ,
            datetime.now().strftime("%Y%m%d"),
        )


def unregister_windows_uninstall_entry(
    *,
    reg_root: int = winreg.HKEY_LOCAL_MACHINE,
    reg_subkey: str = UNINSTALL_REG_SUBKEY,
) -> bool:
    try:
        winreg.DeleteKeyEx(reg_root, reg_subkey, winreg.KEY_WOW64_64KEY, 0)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        try:
            winreg.DeleteKey(reg_root, reg_subkey)
            return True
        except OSError:
            return False


def get_existing_installation(
    *,
    reg_root: int = winreg.HKEY_LOCAL_MACHINE,
    reg_subkey: str = UNINSTALL_REG_SUBKEY,
) -> Optional[Path]:
    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    try:
        with winreg.OpenKeyEx(reg_root, reg_subkey, 0, access) as key:
            val, _ = winreg.QueryValueEx(key, "InstallLocation")
            txt = str(val or "").strip()
            return Path(txt) if txt else None
    except OSError:
        return None


def has_saved_backups(install_dir: Path) -> bool:
    backups_dir = Path(install_dir) / "Daten" / "backups"
    if not backups_dir.is_dir():
        return False
    try:
        return any(backups_dir.iterdir())
    except OSError:
        return False


_MAX_INSTALL_ZIP_FILES = 10_000
_MAX_INSTALL_ZIP_BYTES = 1024 * 1024 * 1024  # 1 GiB


def _validate_zip_members(zf: zipfile.ZipFile, dst_resolved: Path) -> list[zipfile.ZipInfo]:
    files: list[zipfile.ZipInfo] = []
    has_exe = False
    total_uncompressed = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        raw_name = info.filename.replace("\\", "/")
        if not raw_name or raw_name.startswith("/") or ":" in raw_name.split("/")[0]:
            raise ValueError(f"Unsicherer Archivpfad im Programmpaket: {info.filename}")
        parts = [p for p in raw_name.split("/") if p and p != "."]
        if not parts or any(p == ".." for p in parts):
            raise ValueError(f"Pfad-Traversal im Programmpaket erkannt: {info.filename}")
        dest = (dst_resolved / Path(*parts)).resolve()
        if not dest.is_relative_to(dst_resolved) or dest == dst_resolved:
            raise ValueError(f"Zielpfad außerhalb des Installationsordners: {info.filename}")
        if "/".join(parts).lower() == "treibwerk.exe":
            has_exe = True
        total_uncompressed += max(0, int(info.file_size))
        files.append(info)
        if len(files) > _MAX_INSTALL_ZIP_FILES or total_uncompressed > _MAX_INSTALL_ZIP_BYTES:
            raise ValueError("Programmpaket überschreitet das zulässige Datei- oder Größenlimit.")

    if not has_exe:
        raise ValueError("Das Programmpaket enthält keine Treibwerk.exe.")
    return files


def get_start_menu_programs_dir() -> Path:
    prog_data = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
    if prog_data.is_dir():
        return prog_data
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
    return Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs"


def create_windows_shortcut(
    shortcut_path: Path,
    target_exe: Path,
    working_dir: Path,
    description: str = "Treibwerk — WHQL-Treibermanager",
) -> Path:
    shortcut_path = Path(shortcut_path)
    return create_desktop_shortcut(
        target_exe=Path(target_exe),
        working_dir=Path(working_dir),
        shortcut_dir=shortcut_path.parent,
        shortcut_name=shortcut_path.name,
    )


def perform_installation(
    mode: InstallMode,
    target_dir: str | Path,
    payload_zip: Path | None = None,
    *,
    progress_cb: Callable[[int, int, str], None] | None = None,
    register_uninstall: bool = True,
    create_start_menu_shortcut: bool = True,
    create_desktop_shortcut: bool = True,
    preserve_existing_shortcuts: bool = False,
    start_menu_dir: Optional[Path] = None,
    desktop_dir: Optional[Path] = None,
    reg_root: int = winreg.HKEY_LOCAL_MACHINE,
    reg_subkey: str = UNINSTALL_REG_SUBKEY,
) -> InstallResult:
    ok, reason, dst = validate_target_dir(target_dir, mode)
    if not ok:
        raise ValueError(reason)

    zip_path = resolve_payload_zip(payload_zip)
    dst_exe = dst / f"{APP_NAME}.exe"

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = _validate_zip_members(zf, dst)
        # Treibwerk.exe zuletzt extrahieren, damit bei Abbruch kein EXE/_internal-Mismatch entsteht
        members.sort(
            key=lambda inf: (
                1
                if [p for p in inf.filename.replace("\\", "/").split("/") if p and p != "."] == ["Treibwerk.exe"]
                or inf.filename.replace("\\", "/").strip("./").lower() == "treibwerk.exe"
                else 0
            )
        )

        # Zielordner & portablen Daten-Ordner sofort anlegen (bestehende Daten bleiben erhalten!)
        dst.mkdir(parents=True, exist_ok=True)
        data_dir = dst / "Daten"
        for sub in (data_dir, data_dir / "backups", data_dir / "reports", data_dir / "staging"):
            sub.mkdir(parents=True, exist_ok=True)

        # Altes _internal atomar sichern, damit bei laufendem Treibwerk nichts halb gelöscht wird
        internal_dir = dst / "_internal"
        backup_internal = dst / "_internal._treibwerk_old"
        if backup_internal.exists():
            shutil.rmtree(backup_internal, ignore_errors=True)
        renamed_old_internal = False
        if internal_dir.exists():
            try:
                os.rename(internal_dir, backup_internal)
                renamed_old_internal = True
            except PermissionError as exc:
                raise PermissionError(
                    "Treibwerk wird derzeit noch ausgeführt. Bitte schließen Sie Treibwerk und versuchen Sie es erneut."
                ) from exc

        total_files = len(members)
        extracted_files = 0
        dll_count = 0
        total_bytes = 0

        try:
            for idx, info in enumerate(members, start=1):
                parts = [p for p in info.filename.replace("\\", "/").split("/") if p and p != "."]
                out_path = dst / Path(*parts)
                out_path.parent.mkdir(parents=True, exist_ok=True)

                is_main_exe = len(parts) == 1 and parts[0].lower() == "treibwerk.exe"
                tmp_path = out_path.with_suffix(".exe.tmp") if is_main_exe else out_path
                try:
                    with zf.open(info, "r") as src_fp, open(tmp_path, "wb") as dst_fp:
                        while True:
                            chunk = src_fp.read(1024 * 256)
                            if not chunk:
                                break
                            total_bytes += len(chunk)
                            if total_bytes > _MAX_INSTALL_ZIP_BYTES:
                                raise ValueError("Programmpaket überschreitet das zulässige Größenlimit.")
                            dst_fp.write(chunk)
                    if is_main_exe:
                        os.replace(tmp_path, out_path)
                except PermissionError as exc:
                    if is_main_exe and tmp_path.exists():
                        try:
                            tmp_path.unlink()
                        except OSError:
                            pass
                    raise PermissionError(
                        "Treibwerk wird derzeit noch ausgeführt. Bitte schließen Sie Treibwerk und versuchen Sie es erneut."
                    ) from exc

                extracted_files += 1
                if out_path.suffix.lower() == ".dll":
                    dll_count += 1
                if progress_cb is not None:
                    progress_cb(idx, total_files, parts[-1])
        except Exception:
            if renamed_old_internal and backup_internal.exists():
                if internal_dir.exists():
                    shutil.rmtree(internal_dir, ignore_errors=True)
                try:
                    os.rename(backup_internal, internal_dir)
                except OSError:
                    pass
            raise
        else:
            if renamed_old_internal and backup_internal.exists():
                shutil.rmtree(backup_internal, ignore_errors=True)

    installed_marker = dst / INSTALLED_MARKER_NAME
    portable_marker = dst / PORTABLE_MARKER_NAME
    registry_written = False
    created_shortcuts: list[Path] = []

    if mode == InstallMode.INSTALL:
        prev_shortcuts: list[Path] = []
        if installed_marker.is_file():
            try:
                prev_meta = json.loads(installed_marker.read_text(encoding="utf-8"))
                if isinstance(prev_meta, dict):
                    prev_shortcuts = [Path(str(p)) for p in prev_meta.get("shortcut_paths", [])]
            except (OSError, ValueError, TypeError):
                prev_shortcuts = []

        if preserve_existing_shortcuts:
            created_shortcuts = [
                p
                for p in prev_shortcuts
                if p.name.lower() == f"{APP_NAME.lower()}.lnk" and p.is_file()
            ]
        else:
            if create_start_menu_shortcut:
                sm_dir = Path(start_menu_dir) if start_menu_dir is not None else get_start_menu_programs_dir()
                created_shortcuts.append(
                    create_windows_shortcut(sm_dir / f"{APP_NAME}.lnk", dst_exe, dst)
                )
            if create_desktop_shortcut:
                dt_dir = Path(desktop_dir) if desktop_dir is not None else get_user_desktop_dir()
                created_shortcuts.append(
                    create_windows_shortcut(dt_dir / f"{APP_NAME}.lnk", dst_exe, dst)
                )

            created_norm = {_norm_path(p) for p in created_shortcuts}
            for old_lnk in prev_shortcuts:
                if (
                    old_lnk.name.lower() == f"{APP_NAME.lower()}.lnk"
                    and _norm_path(old_lnk) not in created_norm
                    and old_lnk.is_file()
                ):
                    try:
                        old_lnk.unlink()
                    except OSError:
                        pass

        install_payload = json.dumps(
            {
                "app": APP_NAME,
                "version": APP_VERSION,
                "mode": mode.value,
                "layout": "onedir",
                "installed_at": datetime.now().isoformat(timespec="seconds"),
                "shortcuts_created": bool(created_shortcuts),
                "shortcut_paths": [str(p) for p in created_shortcuts],
            },
            ensure_ascii=False,
            indent=2,
        )
        installed_marker.write_text(install_payload, encoding="utf-8")
        if portable_marker.exists():
            portable_marker.unlink()
        if register_uninstall:
            est_kb = max(1, int(total_bytes // 1024))
            register_windows_uninstall_entry(
                dst,
                dst_exe,
                estimated_size_kb=est_kb,
                reg_root=reg_root,
                reg_subkey=reg_subkey,
            )
            registry_written = True
        link_info = (
            f"{len(created_shortcuts)} Verknüpfung(en) angelegt."
            if created_shortcuts
            else "Keine Verknüpfungen angelegt."
        )
        msg = (
            f"Treibwerk wurde erfolgreich nach {dst} installiert "
            f"({extracted_files} Dateien, davon {dll_count} DLLs). {link_info}"
        )
    else:
        portable_payload = json.dumps(
            {
                "app": APP_NAME,
                "version": APP_VERSION,
                "mode": mode.value,
                "layout": "onedir",
                "installed_at": datetime.now().isoformat(timespec="seconds"),
                "shortcuts_created": False,
                "shortcut_paths": [],
            },
            ensure_ascii=False,
            indent=2,
        )
        portable_marker.write_text(portable_payload, encoding="utf-8")
        if installed_marker.exists():
            installed_marker.unlink()
        msg = (
            f"Portabler Treibwerk-Ordner wurde erfolgreich unter {dst} erstellt "
            f"({extracted_files} Dateien, davon {dll_count} DLLs). Keine Verknüpfungen angelegt."
        )

    return InstallResult(
        success=True,
        mode=mode,
        target_dir=dst,
        target_exe=dst_exe,
        registry_written=registry_written,
        shortcuts_created=bool(created_shortcuts),
        shortcut_paths=created_shortcuts,
        extracted_files=extracted_files,
        dll_count=dll_count,
        total_bytes=total_bytes,
        message=msg,
    )


def _powershell_exe_path() -> str:
    ps = (
        Path(os.environ.get("SystemRoot", r"C:\Windows"))
        / "System32"
        / "WindowsPowerShell"
        / "v1.0"
        / "powershell.exe"
    )
    return str(ps) if ps.is_file() else "powershell.exe"


def _build_uninstall_cleanup_script(
    install_dir: Path,
    exe_path: Path,
    *,
    pid_to_wait: int,
    purge_data: bool = False,
) -> str:
    """Erstellt das PowerShell-Bereinigungsskript für die Deinstallation."""
    resolved_dir = Path(install_dir).resolve()
    resolved_exe = Path(exe_path).resolve()
    q_dir = _ps_quote(str(resolved_dir))
    q_exe = _ps_quote(str(resolved_exe))
    q_internal = _ps_quote(str(resolved_dir / "_internal"))
    q_data = _ps_quote(str(resolved_dir / "Daten"))
    purge_block = (
        "  if (Test-Path -LiteralPath $data) { Remove-Item -LiteralPath $data -Recurse -Force -ErrorAction SilentlyContinue }; "
        if purge_data
        else ""
    )
    purge_check = " -and -not (Test-Path -LiteralPath $data)" if purge_data else ""
    return (
        "Set-Location -LiteralPath $env:TEMP -ErrorAction SilentlyContinue; "
        f"$pidWait = {int(pid_to_wait)}; "
        "for ($i = 0; $i -lt 240; $i++) { "
        "  $p = Get-Process -Id $pidWait -ErrorAction SilentlyContinue; "
        "  if (-not $p) { break } "
        "  Start-Sleep -Milliseconds 250 "
        "}; "
        "Start-Sleep -Milliseconds 300; "
        f"$exe = {q_exe}; $internal = {q_internal}; $dir = {q_dir}; $data = {q_data}; "
        "for ($j = 0; $j -lt 60; $j++) { "
        "  if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue }; "
        "  if (Test-Path -LiteralPath $internal) { Remove-Item -LiteralPath $internal -Recurse -Force -ErrorAction SilentlyContinue }; "
        f"{purge_block}"
        "  if (Test-Path -LiteralPath $dir) { "
        "    $rest = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue); "
        "    if ($rest.Count -eq 0) { Remove-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue } "
        "  }; "
        f"  $doneFiles = (-not (Test-Path -LiteralPath $exe)) -and (-not (Test-Path -LiteralPath $internal)){purge_check}; "
        "  $dirGoneOrKept = (-not (Test-Path -LiteralPath $dir)) -or (@(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue).Count -gt 0); "
        "  if ($doneFiles -and $dirGoneOrKept) { break }; "
        "  Start-Sleep -Milliseconds 250 "
        "}"
    )


def spawn_uninstall_self_cleanup(
    install_dir: Path,
    exe_path: Path,
    *,
    pid_to_wait: int,
    purge_data: bool = False,
) -> subprocess.Popen:
    """Löscht Treibwerk.exe, _internal und ggf. den leeren Installationsordner nach Prozessende."""
    ps_script = _build_uninstall_cleanup_script(
        install_dir,
        exe_path,
        pid_to_wait=pid_to_wait,
        purge_data=purge_data,
    )
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    return subprocess.Popen(
        [
            _powershell_exe_path(),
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
        creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
        close_fds=True,
    )


def _find_other_running_instances(exe_path: Path) -> list[int]:
    """Ermittelt laufende andere Treibwerk.exe-Prozesse im selben Installationspfad."""
    target_norm = _norm_path(exe_path)
    cur_pid = os.getpid()
    ps = (
        f"$procs = Get-CimInstance Win32_Process -Filter \"Name='{APP_NAME}.exe'\" -ErrorAction SilentlyContinue; "
        "$procs | ForEach-Object { if ($_.ExecutablePath) { \"$($_.ProcessId)|$($_.ExecutablePath)\" } }"
    )
    try:
        rc, stdout, _err = run_powershell_text(ps, timeout=8)
        if rc != 0 and not stdout:
            return []
        pids: list[int] = []
        for line in (stdout or "").splitlines():
            if "|" not in line:
                continue
            pid_s, path_s = line.split("|", 1)
            try:
                pid_val = int(pid_s.strip())
            except ValueError:
                continue
            if pid_val != cur_pid and _norm_path(Path(path_s.strip())) == target_norm:
                pids.append(pid_val)
        return pids
    except Exception:
        return []


def perform_uninstall(
    install_dir: Path,
    exe_path: Path,
    *,
    purge_data: bool = False,
    schedule_self_delete: bool = True,
    defer_self_delete: bool = False,
    check_running: bool = True,
    reg_root: int = winreg.HKEY_LOCAL_MACHINE,
    reg_subkey: str = UNINSTALL_REG_SUBKEY,
    pid_to_wait: int | None = None,
) -> tuple[bool, str]:
    ok, reason, resolved_dir = validate_target_dir(install_dir, InstallMode.INSTALL)
    if not ok:
        return False, f"Sicherheitsabbruch bei Deinstallation: {reason}"

    resolved_exe = Path(exe_path).resolve()
    if resolved_exe.parent != resolved_dir or resolved_exe.name.lower() != f"{APP_NAME.lower()}.exe":
        return False, "Sicherheitsabbruch: Die ausführbare Datei passt nicht zum Installationsordner."

    if check_running and _find_other_running_instances(resolved_exe):
        return (
            False,
            "Treibwerk wird derzeit noch ausgeführt. Bitte schließen Sie alle offenen Treibwerk-Fenster und starten Sie die Deinstallation erneut.",
        )

    unregister_windows_uninstall_entry(reg_root=reg_root, reg_subkey=reg_subkey)

    # Angelegte Verknüpfungen aus Marker lesen und mit entfernen (nur eigene App-.lnk!)
    installed_marker = resolved_dir / INSTALLED_MARKER_NAME
    if installed_marker.is_file():
        try:
            meta = json.loads(installed_marker.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                for raw_lnk in meta.get("shortcut_paths", []):
                    lnk_p = Path(str(raw_lnk))
                    if lnk_p.name.lower() == f"{APP_NAME.lower()}.lnk" and lnk_p.is_file():
                        try:
                            lnk_p.unlink()
                        except OSError:
                            continue
        except (OSError, ValueError, TypeError):
            pass

    for marker_name in (INSTALLED_MARKER_NAME, PORTABLE_MARKER_NAME):
        marker = resolved_dir / marker_name
        if marker.exists():
            try:
                marker.unlink()
            except OSError:
                pass

    if purge_data:
        data_dir = resolved_dir / "Daten"
        if data_dir.exists():
            shutil.rmtree(data_dir, ignore_errors=True)

    if schedule_self_delete:
        if not defer_self_delete:
            spawn_uninstall_self_cleanup(
                resolved_dir,
                resolved_exe,
                pid_to_wait=pid_to_wait if pid_to_wait is not None else os.getpid(),
                purge_data=purge_data,
            )
    else:
        if resolved_exe.exists():
            resolved_exe.unlink()
        internal_dir = resolved_dir / "_internal"
        if internal_dir.exists():
            shutil.rmtree(internal_dir, ignore_errors=True)
        try:
            if resolved_dir.exists() and not any(resolved_dir.iterdir()):
                resolved_dir.rmdir()
        except OSError:
            pass

    return True, f"Treibwerk wurde aus {resolved_dir} deinstalliert."


def wait_for_pid_exit(pid: int, timeout_s: float = 30.0) -> bool:
    """Wartet per Win32-Handle darauf, dass der angegebene Prozess beendet wird."""
    if pid <= 0 or pid == os.getpid():
        return True
    SYNCHRONIZE = 0x00100000
    WAIT_OBJECT_0 = 0x00000000
    wt = ctypes.wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.OpenProcess.restype = wt.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    kernel32.WaitForSingleObject.restype = wt.DWORD
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL

    handle = kernel32.OpenProcess(SYNCHRONIZE, False, int(pid))
    if not handle:
        return True
    try:
        res = kernel32.WaitForSingleObject(handle, max(1, int(timeout_s * 1000)))
        return res == WAIT_OBJECT_0
    finally:
        kernel32.CloseHandle(handle)


def perform_in_place_update(
    target_dir: str | Path,
    *,
    mode: InstallMode | None = None,
    wait_pid: int | None = None,
    payload_zip: Path | None = None,
    relaunch: bool = False,
    progress_cb: Callable[[int, int, str], None] | None = None,
    register_uninstall: bool = True,
    reg_root: int = winreg.HKEY_LOCAL_MACHINE,
    reg_subkey: str = UNINSTALL_REG_SUBKEY,
    max_retries: int = 15,
    retry_delay_s: float = 0.3,
) -> InstallResult:
    """Aktualisiert eine installierte oder portable Instanz nahtlos unter Erhalt von Daten\\."""
    dst = Path(target_dir).resolve()
    if mode is not None:
        effective_mode = mode
    elif (dst / INSTALLED_MARKER_NAME).is_file():
        effective_mode = InstallMode.INSTALL
    else:
        effective_mode = InstallMode.PORTABLE

    if wait_pid is not None and wait_pid > 0 and wait_pid != os.getpid():
        wait_for_pid_exit(wait_pid, timeout_s=30.0)
        time.sleep(0.25)

    last_exc: Optional[Exception] = None
    result: Optional[InstallResult] = None
    attempts = max(1, int(max_retries))
    for attempt in range(attempts):
        try:
            result = perform_installation(
                effective_mode,
                dst,
                payload_zip=payload_zip,
                progress_cb=progress_cb,
                register_uninstall=(register_uninstall and effective_mode == InstallMode.INSTALL),
                create_start_menu_shortcut=False,
                create_desktop_shortcut=False,
                preserve_existing_shortcuts=(effective_mode == InstallMode.INSTALL),
                reg_root=reg_root,
                reg_subkey=reg_subkey,
            )
            break
        except PermissionError as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(retry_delay_s)
            else:
                raise
    assert result is not None or last_exc is not None
    if result is None:
        raise last_exc  # type: ignore[misc]

    if relaunch and result.success:
        subprocess.Popen(
            [str(result.target_exe)],
            cwd=str(result.target_dir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NEW_PROCESS_GROUP,
            close_fds=True,
        )

    return result
