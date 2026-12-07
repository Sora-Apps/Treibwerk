"""Robuste, sprachunabhängige Windows-Prozess- und UAC-Hilfsfunktionen."""

from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Optional

_ILLEGAL_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

# Kein Konsolenfenster aufpoppen lassen beim Ausführen aus GUI/EXE
CREATE_NO_WINDOW = 0x08000000


def is_admin() -> bool:
    """Prüft via Win32 Shell32, ob der Prozess mit Administratorrechten läuft."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """Startet die Anwendung mit UAC-Erhöhung (runas) neu."""
    try:
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        if getattr(sys, "frozen", False):
            exe = sys.executable
            params = subprocess.list2cmdline(sys.argv[1:])
        else:
            exe = sys.executable
            argv0 = str(Path(sys.argv[0]).resolve()) if sys.argv else ""
            args = [argv0, *sys.argv[1:]] if argv0 else list(sys.argv)
            params = subprocess.list2cmdline(args)
        ret = shell32.ShellExecuteW(None, "runas", exe, params, os.getcwd(), 1)
        return int(ret or 0) > 32
    except Exception:
        return False


def decode_windows_bytes(data: bytes, *, oem_output: bool = False) -> str:
    """Dekodiert Windows-Ausgaben zuverlässig (UTF-8 -> CP1252 -> OEM CP850 -> Replace)."""
    if not data:
        return ""
    # BOM erkennen
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    encodings = ("cp850", "cp1252") if oem_output else ("cp1252", "cp850")
    for enc in encodings:
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            pass
    return data.decode("cp850" if oem_output else "cp1252", errors="replace")


def run_cmd(
    args: list[str],
    timeout: int = 60,
    cwd: Optional[str] = None,
) -> tuple[int, str, str]:
    """Führt ein natives Windows-Kommando ohne Konsolen-Popup aus."""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            cwd=cwd,
            creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        return (
            proc.returncode,
            decode_windows_bytes(proc.stdout),
            decode_windows_bytes(proc.stderr),
        )
    except subprocess.TimeoutExpired:
        return (-1, "", f"Zeitüberschreitung nach {timeout} Sekunden: {' '.join(args)}")
    except FileNotFoundError as exc:
        return (-2, "", f"Befehl nicht gefunden: {exc}")
    except Exception as exc:
        return (-3, "", f"Ausführungsfehler: {exc}")


def run_pnputil_xml(args: list[str], timeout: int = 60) -> tuple[int, Optional[ET.Element], str]:
    """Führt pnputil mit /format xml aus und parst das XML zuverlässig (auch bei Umlauten!)."""
    cmd = ["pnputil"] + list(args) + ["/format", "xml"]
    rc, stdout, stderr = run_cmd(cmd, timeout=timeout)
    text = stdout.strip()
    if not text:
        return rc, None, stderr or "Leere Ausgabe von pnputil."
    # Sicherstellen, dass XML-Start gefunden wird (falls Vorlauf-Text existiert)
    idx = text.find("<?xml")
    if idx < 0:
        idx = text.find("<PnpUtil")
    if idx > 0:
        text = text[idx:]
    text = _ILLEGAL_XML_CHARS_RE.sub("", text)
    try:
        # Hinweis: pnputil deklariert utf-8, gibt aber auf dt. Windows teils cp1252 aus.
        # Da decode_windows_bytes bereits zu Python-str dekodiert hat, parst ET.fromstring(str) sauber!
        root = ET.fromstring(text)
        return rc, root, stderr
    except ET.ParseError as exc:
        return rc, None, f"XML-Parsefehler: {exc}"


def run_powershell_json(script: str, timeout: int = 90) -> tuple[int, Any, str]:
    """Führt ein PowerShell-Skript mit UTF-8 JSON-Ausgabe aus (sprachunabhängig)."""
    wrapped = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ErrorActionPreference = 'Stop'; "
        + script
    )
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        wrapped,
    ]
    rc, stdout, stderr = run_cmd(cmd, timeout=timeout)
    text = stdout.strip()
    if not text:
        return rc, None, stderr
    try:
        return rc, json.loads(text), stderr
    except json.JSONDecodeError as exc:
        return rc, None, f"JSON-Dekodierfehler: {exc} | Rohdaten: {text[:300]}"


def run_powershell_text(script: str, timeout: int = 60) -> tuple[int, str, str]:
    """Führt ein PowerShell-Skript mit UTF-8 Textausgabe aus."""
    wrapped = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        + script
    )
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        wrapped,
    ]
    return run_cmd(cmd, timeout=timeout)
