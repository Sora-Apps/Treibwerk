"""Nativer deutscher AMD Software: Adrenalin Edition & Chipsatz Direkt-Installer & Tweaker.

Entpackt heruntergeladene, signaturgeprüfte AMD-WHQL-Pakete sicher über Windows-11-natives
``tar.exe`` (ohne das SFX-Archiv auszuführen), startet wahlweise die direkte Installation
(``Setup.exe -INSTALL``), installiert bei GPUs auf Wunsch nur den reinen Display-/HDMI-Audio-Treiber
über ``pnputil.exe`` oder fällt bei Web-/Auto-Detect-Paketen sauber auf den signierten AMD-Installer
zurück. Anschließend können optionale AMD-Tweaks (MSI-Modus, ULPS, MPO, Telemetrie) angewendet werden.
"""

from __future__ import annotations

import re
import shutil
import winreg
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Callable, Optional

from treibwerk.models import UpdateCandidate
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.win_process import run_cmd

AMD_SUCCESS_EXIT_CODES = (0, 2, 3010, 1641)
AMD_REBOOT_EXIT_CODES = (3010, 1641)


@dataclass
class AmdAdrenalinOptions:
    """Konfiguration für direkte AMD Adrenalin- / Chipsatz-Installation & Post-Install-Tweaks."""

    install_mode: str = "full_direct"  # "full_direct" | "driver_only" | "interactive"
    include_hdmi_audio: bool = True
    auto_reboot: bool = False
    enable_msi_mode: bool = True
    disable_ulps: bool = False
    disable_mpo: bool = False
    disable_amd_telemetry: bool = True

    @classmethod
    def full_direct(cls) -> "AmdAdrenalinOptions":
        return cls(
            install_mode="full_direct",
            include_hdmi_audio=True,
            auto_reboot=False,
            enable_msi_mode=True,
            disable_ulps=False,
            disable_mpo=False,
            disable_amd_telemetry=True,
        )

    @classmethod
    def driver_only(cls) -> "AmdAdrenalinOptions":
        return cls(
            install_mode="driver_only",
            include_hdmi_audio=True,
            auto_reboot=False,
            enable_msi_mode=True,
            disable_ulps=False,
            disable_mpo=False,
            disable_amd_telemetry=True,
        )

    @classmethod
    def interactive(cls) -> "AmdAdrenalinOptions":
        return cls(
            install_mode="interactive",
            include_hdmi_audio=True,
            auto_reboot=False,
            enable_msi_mode=False,
            disable_ulps=False,
            disable_mpo=False,
            disable_amd_telemetry=False,
        )

    def to_dict(self) -> dict[str, object]:
        """Serialisiert alle AMD-Installationsoptionen als Dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: object) -> "AmdAdrenalinOptions":
        """Lädt AMD-Optionen fehlertolerant aus einem Dictionary."""
        base = cls.full_direct()
        if not isinstance(data, dict):
            return base
        valid_modes = {"full_direct", "driver_only", "interactive"}
        valid_fields = {f.name for f in fields(cls)}
        kwargs: dict[str, object] = asdict(base)
        for key, val in data.items():
            if key not in valid_fields:
                continue
            if key == "install_mode":
                mode_s = str(val or "").strip()
                if mode_s in valid_modes:
                    kwargs[key] = mode_s
            else:
                kwargs[key] = bool(val)
        return cls(**kwargs)  # type: ignore[arg-type]


def is_amd_chipset_candidate(candidate: UpdateCandidate) -> bool:
    """Erkennt AMD-Chipsatz-Pakete anhand von ID, Klasse oder Titel."""
    uid = (candidate.update_id or "").lower()
    title = (candidate.title or "").lower()
    cls = (candidate.driver_class or "").lower()
    return ("chipset" in uid) or ("chipset" in title) or (cls == "system" and "amd" in title)


def is_amd_web_installer(exe_path: str | Path) -> bool:
    """Prüft, ob es sich um das AMD Minimal-Setup / Auto-Detect-Webpaket handelt."""
    name = Path(exe_path).name.lower()
    return "minimalsetup" in name or name.endswith("_web.exe")


def extract_amd_package(
    exe_path: str | Path,
    output_dir: Optional[Path] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Path:
    """Entpackt ein signiertes AMD-WHQL-Paket sicher via Windows-11-nativer tar.exe."""
    src = Path(exe_path)
    if not src.is_file():
        raise FileNotFoundError(f"AMD-Treiberdatei nicht gefunden: {src}")

    dest_dir = output_dir if output_dir is not None else (src.parent / "amd_pkg")
    if dest_dir.exists():
        try:
            shutil.rmtree(dest_dir)
        except OSError as exc:
            raise RuntimeError(f"Zielordner '{dest_dir}' konnte nicht geleert werden: {exc}") from exc
    dest_dir.mkdir(parents=True, exist_ok=True)

    if progress_cb:
        progress_cb(f"Entpacke offizielles AMD-WHQL-Paket ({src.name})...")
    rc, stdout, stderr = run_cmd(["tar.exe", "-xf", str(src), "-C", str(dest_dir)], timeout=240)
    if rc != 0:
        raise RuntimeError(
            f"Entpacken des AMD-Pakets fehlgeschlagen (Code {rc}): {(stderr or stdout).strip()}"
        )
    return dest_dir


def find_amd_setup_exe(extracted_dir: Path) -> Optional[Path]:
    """Sucht Setup.exe im entpackten AMD-Paket (Root, Bin64 oder bis Tiefe 3)."""
    for rel in (Path("Setup.exe"), Path("Bin64") / "Setup.exe"):
        cand = extracted_dir / rel
        if cand.is_file():
            return cand

    for cand in sorted(extracted_dir.rglob("Setup.exe")):
        try:
            rel_parts = cand.relative_to(extracted_dir).parts
        except ValueError:
            continue
        if len(rel_parts) <= 4 and cand.is_file():
            return cand
    return None


def find_amd_driver_infs(extracted_dir: Path, *, include_hdmi_audio: bool = True) -> list[Path]:
    """Findet Display- und optional HDMI-Audio-INF-Dateien im entpackten AMD-Adrenalin-Paket."""
    display_infs: list[Path] = []
    audio_infs: list[Path] = []

    for inf in sorted(extracted_dir.rglob("*.inf")):
        norm = inf.as_posix().lower()
        if "/packages/drivers/display/" in norm or "\\packages\\drivers\\display\\" in str(inf).lower():
            display_infs.append(inf)
        elif include_hdmi_audio and (
            "/packages/drivers/audio/" in norm or "\\packages\\drivers\\audio\\" in str(inf).lower()
        ):
            audio_infs.append(inf)

    def _display_rank(p: Path) -> tuple[int, str]:
        up = p.as_posix().upper()
        if "W11_INF" in up or "WT6A_INF" in up:
            return (0, up)
        if "W10_INF" in up:
            return (1, up)
        return (2, up)

    if not display_infs:
        return []
    display_infs.sort(key=_display_rank)
    return [*display_infs, *audio_infs]


def build_amd_setup_args(
    setup_exe: Path,
    options: AmdAdrenalinOptions,
    *,
    is_extracted_setup: bool = True,
    is_chipset: bool = False,
) -> list[str]:
    """Erstellt die offiziellen AMD Setup.exe / Chipsatz Kommandozeilenparameter."""
    if options.install_mode == "interactive":
        return [str(setup_exe)]
    if is_chipset:
        return [str(setup_exe), "/S"]
    if not is_extracted_setup:
        return [str(setup_exe)]
    args = [str(setup_exe), "-INSTALL"]
    if options.auto_reboot:
        args.append("-boot")
    return args


def install_amd_driver_only_infs(
    inf_paths: list[Path],
    progress_cb: Optional[Callable[[str], None]] = None,
) -> tuple[int, str]:
    """Installiert reine AMD-Treiber-INFs direkt über pnputil.exe ohne Adrenalin-Oberfläche."""
    if not inf_paths:
        return 1, "Keine AMD Display-INF-Dateien im Paket gefunden."

    logs: list[str] = []
    needs_reboot = False
    installed_display = False
    first_display_err = 0
    for idx, inf in enumerate(inf_paths, start=1):
        is_audio = "hdmi" in inf.name.lower() or "audio" in inf.name.lower()
        if progress_cb:
            progress_cb(f"Installiere AMD-Treiber ({idx}/{len(inf_paths)}): {inf.name}...")
        rc, stdout, stderr = run_cmd(
            ["pnputil.exe", "/add-driver", str(inf), "/install"],
            timeout=240,
        )
        out_txt = (stdout + "\n" + stderr).strip()
        logs.append(f"[{inf.name}] Code {rc}: {out_txt}")
        if rc == 3010:
            needs_reboot = True
            if not is_audio:
                installed_display = True
        elif rc == 0:
            if not is_audio:
                installed_display = True
        elif rc != 259:
            if is_audio:
                logs.append(f"[Hinweis] Optionale Audio-INF {inf.name} mit Code {rc} übersprungen.")
            else:
                first_display_err = rc
                if not installed_display:
                    return rc, "\n".join(logs)

    if not installed_display:
        return (first_display_err or 259), "\n".join(logs)
    return (3010 if needs_reboot else 0), "\n".join(logs)


def _set_reg_dword(root_key, sub_key: str, name: str, value: int) -> None:
    with winreg.CreateKeyEx(root_key, sub_key, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))


def apply_amd_post_install_tweaks(
    options: AmdAdrenalinOptions,
    gpu_instance_ids: list[str],
    audit_db: Optional[AuditDatabase] = None,
) -> list[str]:
    """Wendet gewählte AMD-Post-Install-Tweaks fehlertolerant an und gibt deutsche Kurzbeschreibungen zurück."""
    applied: list[str] = []

    if options.disable_amd_telemetry:
        try:
            rc_t, _, _ = run_cmd(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "Get-ScheduledTask -TaskName '*AUEP*','*AMDUserExperience*' -ErrorAction SilentlyContinue "
                    "| Disable-ScheduledTask | Out-Null",
                ],
                timeout=20,
            )
            if rc_t == 0:
                applied.append("AMD-Telemetrie & Nutzererfahrungs-Aufgaben deaktiviert")
        except Exception:
            pass

    if options.enable_msi_mode:
        msi_count = 0
        for inst_id in gpu_instance_ids:
            if "VEN_1002" not in (inst_id or "").upper():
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
            applied.append(f"MSI-Modus für {msi_count} AMD-GPU(s) aktiviert")

    if options.disable_ulps:
        class_base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        ulps_cnt = 0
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
                            prov, _ = winreg.QueryValueEx(sk, "ProviderName")
                            prov_low = str(prov).lower()
                            if "amd" in prov_low or "advanced micro devices" in prov_low:
                                _set_reg_dword(
                                    winreg.HKEY_LOCAL_MACHINE,
                                    rf"{class_base}\{sub_name}",
                                    "EnableUlps",
                                    0,
                                )
                                ulps_cnt += 1
                    except OSError:
                        continue
        except OSError:
            pass
        if ulps_cnt > 0:
            applied.append(f"ULPS für {ulps_cnt} AMD-Adapter deaktiviert")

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

    if audit_db and applied:
        audit_db.log(
            "INSTALL",
            "AMD Post-Install-Tweaks angewendet",
            f"{len(applied)} Tweak(s)",
            " | ".join(applied),
            "SUCCESS",
        )
    return applied
