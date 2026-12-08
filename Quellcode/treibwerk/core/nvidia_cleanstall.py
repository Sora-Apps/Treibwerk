"""Nativer deutscher NVIDIA Clean-Install & Tweaker (ohne externes NVCleanstall).

Entpackt selektiv nur die gewünschten NVIDIA-Komponenten aus der offiziell heruntergeladenen
und signaturgeprüften NVIDIA-WHQL-.exe (via Windows-11-nativer tar.exe), passt setup.cfg
sauber an (ohne Display.Driver/*.inf anzutasten -> 100 % WHQL-Signatur bleibt erhalten!),
startet das offizielle NVIDIA-Setup mit den gewünschten Flags und wendet optionale Registry-/
Telemetrie-Tweaks an.
"""

from __future__ import annotations

import re
import shutil
import winreg
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Callable, Optional

from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.win_process import run_cmd


@dataclass
class NvidiaCleanstallOptions:
    """Konfiguration für selektives Entpacken, Installation & Post-Install-Tweaks."""

    # Komponenten (Display.Driver ist immer Pflicht)
    include_physx: bool = True
    include_hdaudio: bool = True
    include_ppc: bool = False
    include_nvapp: bool = False
    include_shadowplay: bool = False
    include_frameview: bool = False
    include_telemetry: bool = False

    # Installationsflags & Tweaks
    clean_install: bool = True
    unattended_silent: bool = False
    no_reboot: bool = True
    disable_telemetry_tasks: bool = True
    enable_msi_mode: bool = True
    disable_mpo: bool = False
    disable_ansel: bool = False
    disable_hdcp: bool = False

    @classmethod
    def minimal(cls) -> "NvidiaCleanstallOptions":
        return cls(
            include_physx=False,
            include_hdaudio=False,
            include_ppc=False,
            include_nvapp=False,
            include_shadowplay=False,
            include_frameview=False,
            include_telemetry=False,
            clean_install=True,
            no_reboot=True,
            disable_telemetry_tasks=True,
            enable_msi_mode=True,
        )

    @classmethod
    def gaming(cls) -> "NvidiaCleanstallOptions":
        return cls(
            include_physx=True,
            include_hdaudio=True,
            include_ppc=False,
            include_nvapp=False,
            include_shadowplay=False,
            include_frameview=False,
            include_telemetry=False,
            clean_install=True,
            no_reboot=True,
            disable_telemetry_tasks=True,
            enable_msi_mode=True,
        )

    @classmethod
    def full(cls) -> "NvidiaCleanstallOptions":
        return cls(
            include_physx=True,
            include_hdaudio=True,
            include_ppc=True,
            include_nvapp=True,
            include_shadowplay=True,
            include_frameview=False,
            include_telemetry=False,
            clean_install=False,
            no_reboot=True,
            disable_telemetry_tasks=True,
            enable_msi_mode=False,
        )

    def to_dict(self) -> dict[str, bool]:
        """Serialisiert alle Optionen als einfaches bool-Dictionary."""
        return {k: bool(v) for k, v in asdict(self).items()}

    @classmethod
    def from_dict(cls, data: object) -> "NvidiaCleanstallOptions":
        """Lädt Optionen fehlertolerant aus einem Dictionary."""
        base = cls.gaming()
        if not isinstance(data, dict):
            return base
        valid_fields = {f.name for f in fields(cls)}
        kwargs = asdict(base)
        for key, val in data.items():
            if key in valid_fields:
                kwargs[key] = bool(val)
        return cls(**kwargs)


def inspect_nvidia_archive_components(exe_path: str | Path) -> set[str]:
    """Liest Top-Level-Ordner und -Dateien aus einer NVIDIA-WHQL-.exe via nativer tar.exe."""
    p = Path(exe_path)
    if not p.is_file():
        return set()
    rc, stdout, _ = run_cmd(["tar.exe", "-tf", str(p)], timeout=45)
    if rc != 0 or not stdout:
        return set()
    top: set[str] = set()
    for line in stdout.splitlines():
        clean = line.strip()
        while clean.startswith("./") or clean.startswith(".\\"):
            clean = clean[2:]
        clean = clean.strip("/\\")
        if not clean:
            continue
        head = clean.split("/", 1)[0].split("\\", 1)[0].strip()
        if head and head not in (".", ".."):
            top.add(head)
    return top


def select_archive_entries_for_options(
    options: NvidiaCleanstallOptions,
    available: Optional[set[str]] = None,
) -> list[str]:
    """Bestimmt genau die Top-Level-Archiv-Einträge, die für die gewählten Optionen benötigt werden."""
    wanted: list[str] = ["Display.Driver", "NVI2", "EULA.txt", "ListDevices.txt", "setup.cfg", "setup.exe"]

    if options.include_physx:
        wanted.append("PhysX")
    if options.include_hdaudio:
        wanted.append("HDAudio")
    if options.include_physx or options.include_hdaudio:
        wanted.extend(["MSVCRT", "NVPCF"])
    if options.include_ppc:
        wanted.append("PPC")
    if options.include_nvapp or options.include_shadowplay:
        wanted.extend(
            ["NvApp", "NvApp.MessageBus", "NvBackend", "NvContainer", "NvCpl", "MSVCRT", "NvDLISR", "NVPCF", "NvVAD"]
        )
    if options.include_shadowplay:
        wanted.append("ShadowPlay")
    if options.include_frameview:
        wanted.append("FrameViewSDK")
    if options.include_telemetry:
        wanted.append("NvTelemetry")

    # Duplikate entfernen (Reihenfolge bewahren)
    deduped = list(dict.fromkeys(wanted))
    if not available:
        return deduped

    avail_map = {a.lower(): a for a in available}
    return [avail_map[w.lower()] for w in deduped if w.lower() in avail_map]


def patch_nvidia_setup_cfg(setup_cfg_path: Path, *, include_nvapp: bool) -> bool:
    """Entfernt fehlende NvApp-Manifest-Zeilen aus setup.cfg, wenn NVIDIA App abgewählt wurde."""
    if include_nvapp or not setup_cfg_path.is_file():
        return False

    raw = setup_cfg_path.read_text(encoding="utf-8", errors="replace")
    nvapp_manifest_markers = (
        "${{EulaHtmlFile}}",
        "${{FunctionalConsentFile}}",
        "${{PrivacyPolicyFile}}",
    )
    new_lines: list[str] = []
    changed = False
    for line in raw.splitlines(keepends=True):
        if "<file " in line and any(marker in line for marker in nvapp_manifest_markers):
            changed = True
            continue
        new_lines.append(line)

    if changed:
        setup_cfg_path.write_text("".join(new_lines), encoding="utf-8")
    return changed


def prepare_clean_nvidia_package(
    exe_path: str | Path,
    options: NvidiaCleanstallOptions,
    output_dir: Optional[Path] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Path:
    """Entpackt nur die gewünschten NVIDIA-Komponenten sauber und gibt den Pfad zur setup.exe zurück."""
    src = Path(exe_path)
    if not src.is_file():
        raise FileNotFoundError(f"NVIDIA-Treiberdatei nicht gefunden: {src}")

    dest_dir = output_dir if output_dir is not None else (src.parent / "clean_pkg")
    if dest_dir.exists():
        try:
            shutil.rmtree(dest_dir)
        except OSError as exc:
            raise RuntimeError(f"Zielordner '{dest_dir}' konnte nicht geleert werden: {exc}") from exc
    dest_dir.mkdir(parents=True, exist_ok=True)

    if progress_cb:
        progress_cb("Analysiere NVIDIA-Paketkomponenten...")
    available = inspect_nvidia_archive_components(src)
    selected = select_archive_entries_for_options(options, available or None)
    if not selected or not any(s.lower() == "display.driver" for s in selected):
        raise RuntimeError(
            "Selektives Entpacken abgebrochen: Keine gültigen NVIDIA-Kernkomponenten (Display.Driver) ausgewählt."
        )

    if progress_cb:
        progress_cb(f"Entpacke {len(selected)} ausgewählte NVIDIA-Komponente(n)...")
    rc, stdout, stderr = run_cmd(["tar.exe", "-xf", str(src), "-C", str(dest_dir), *selected], timeout=240)
    setup_exe = dest_dir / "setup.exe"
    if rc != 0 or not setup_exe.is_file() or not (dest_dir / "Display.Driver").is_dir():
        raise RuntimeError(
            f"Selektives Entpacken des NVIDIA-Pakets fehlgeschlagen (Code {rc}): {(stderr or stdout).strip()}"
        )

    patch_nvidia_setup_cfg(
        dest_dir / "setup.cfg",
        include_nvapp=(options.include_nvapp or options.include_shadowplay),
    )

    if not options.include_telemetry:
        telem_dir = dest_dir / "NvTelemetry"
        if telem_dir.exists():
            shutil.rmtree(telem_dir, ignore_errors=True)

    return setup_exe


def build_nvidia_setup_args(setup_exe: Path, options: NvidiaCleanstallOptions) -> list[str]:
    """Erstellt die offiziellen NVIDIA setup.exe Kommandozeilenparameter."""
    args = [str(setup_exe)]
    if options.unattended_silent:
        args.extend(["-s", "-noeula", "-nofinish"])
    if options.clean_install:
        args.append("-clean")
    if options.no_reboot:
        args.append("-noreboot")
    return args


def _set_reg_dword(root_key, sub_key: str, name: str, value: int) -> None:
    with winreg.CreateKeyEx(root_key, sub_key, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))


def apply_nvidia_post_install_tweaks(
    options: NvidiaCleanstallOptions,
    gpu_instance_ids: list[str],
    audit_db: Optional[AuditDatabase] = None,
) -> list[str]:
    """Wendet gewählte Post-Install-Tweaks fehlertolerant an und gibt deutsche Kurzbeschreibungen zurück."""
    applied: list[str] = []

    if options.disable_telemetry_tasks:
        try:
            rc_ps, _, _ = run_cmd(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "Get-ScheduledTask -TaskName 'NvTm*' -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null",
                ],
                timeout=20,
            )
            rc_sc, _, _ = run_cmd(["sc.exe", "config", "NvTelemetryContainer", "start=", "disabled"], timeout=15)
            run_cmd(["sc.exe", "stop", "NvTelemetryContainer"], timeout=15)
            _set_reg_dword(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\NVIDIA Corporation\NvControlPanel2\Client",
                "OptInOrOutPreference",
                0,
            )
            if rc_ps == 0 or rc_sc == 0:
                applied.append("NVIDIA-Telemetrie (Tasks, Dienst & Opt-Out) deaktiviert")
        except Exception:
            pass

    if options.enable_msi_mode:
        msi_count = 0
        for inst_id in gpu_instance_ids:
            if "VEN_10DE" not in (inst_id or "").upper():
                continue
            try:
                sub = (
                    rf"SYSTEM\CurrentControlSet\Enum\{inst_id}"
                    r"\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
                )
                _set_reg_dword(winreg.HKEY_LOCAL_MACHINE, sub, "MSISupported", 1)
                msi_count += 1
            except Exception:
                continue
        if msi_count > 0:
            applied.append(f"MSI-Modus für {msi_count} NVIDIA-GPU(s) aktiviert")

    if options.disable_mpo:
        try:
            _set_reg_dword(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\Dwm",
                "OverlayTestMode",
                5,
            )
            applied.append("Windows MPO (OverlayTestMode=5) deaktiviert")
        except Exception:
            pass

    if options.disable_ansel:
        try:
            _set_reg_dword(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\NVIDIA Corporation\Global\Ansel",
                "Enable",
                0,
            )
            applied.append("NVIDIA Ansel deaktiviert")
        except Exception:
            pass

    if options.disable_hdcp:
        class_base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        hdcp_cnt = 0
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, class_base) as root_k:
                idx = 0
                while True:
                    try:
                        sub_name = winreg.EnumKey(root_k, idx)
                        idx += 1
                    except OSError:
                        break
                    if not re.match(r"^\d{4}$", sub_name):
                        continue
                    try:
                        with winreg.OpenKey(root_k, sub_name) as sk:
                            mid, _ = winreg.QueryValueEx(sk, "MatchingDeviceId")
                            if "ven_10de" in str(mid).lower():
                                _set_reg_dword(
                                    winreg.HKEY_LOCAL_MACHINE,
                                    rf"{class_base}\{sub_name}",
                                    "RMHdcpKeyglobZero",
                                    1,
                                )
                                hdcp_cnt += 1
                    except OSError:
                        continue
        except OSError:
            pass
        if hdcp_cnt > 0:
            applied.append(f"HDCP für {hdcp_cnt} NVIDIA-Adapter deaktiviert")

    if audit_db and applied:
        audit_db.log(
            "INSTALL",
            "NVIDIA Post-Install-Tweaks angewendet",
            f"{len(applied)} Tweak(s)",
            " | ".join(applied),
            "SUCCESS",
        )
    return applied
