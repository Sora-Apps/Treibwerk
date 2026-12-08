"""Windows-Update-Treiberrichtlinie (ExcludeWUDriversInQualityUpdate) lesen & setzen."""

from __future__ import annotations

import sys
from typing import Optional

from treibwerk.utils.audit_db import AuditDatabase

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

WU_POLICY_KEY_PATH = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
WU_POLICY_VALUE_NAME = "ExcludeWUDriversInQualityUpdate"


def get_wu_driver_block_status() -> bool:
    """Prüft, ob Windows Update per Gruppenrichtlinie am automatischen Treiber-Update gehindert wird."""
    if sys.platform != "win32" or winreg is None:
        return False
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            WU_POLICY_KEY_PATH,
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            val, _reg_type = winreg.QueryValueEx(key, WU_POLICY_VALUE_NAME)
            return int(val) == 1
    except (OSError, ValueError, TypeError):
        return False


def set_wu_driver_block_status(
    block_drivers: bool,
    *,
    audit_db: Optional[AuditDatabase] = None,
) -> tuple[bool, str]:
    """Aktiviert oder deaktiviert den Windows-Update-Treiber-Schutz in HKLM\\SOFTWARE\\Policies."""
    if sys.platform != "win32" or winreg is None:
        return False, "Nur unter Windows verfügbar."
    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            WU_POLICY_KEY_PATH,
            0,
            winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY,
        ) as key:
            if block_drivers:
                winreg.SetValueEx(
                    key,
                    WU_POLICY_VALUE_NAME,
                    0,
                    winreg.REG_DWORD,
                    1,
                )
            else:
                try:
                    winreg.DeleteValue(key, WU_POLICY_VALUE_NAME)
                except FileNotFoundError:
                    pass
    except PermissionError:
        return (
            False,
            "Administratorrechte erforderlich, um die Windows-Update-Treiberrichtlinie zu ändern.",
        )
    except OSError as exc:
        return (
            False,
            f"Windows-Update-Treiberrichtlinie konnte nicht gespeichert werden: {exc}",
        )

    if audit_db is not None:
        action = (
            "Windows-Update-Treiber-Schutz aktiviert"
            if block_drivers
            else "Windows-Update-Treiber-Schutz deaktiviert"
        )
        details = (
            "ExcludeWUDriversInQualityUpdate=1 (Windows Update überschreibt Treiber nicht automatisch)."
            if block_drivers
            else "ExcludeWUDriversInQualityUpdate=0 (Windows-Standardverhalten wiederhergestellt)."
        )
        audit_db.log("SYSTEM", action, WU_POLICY_VALUE_NAME, details, "SUCCESS")

    msg = (
        "Windows Update wird künftig daran gehindert, Gerätetreiber automatisch zu überschreiben."
        if block_drivers
        else "Windows-Update-Treiber-Schutz wurde deaktiviert (Windows-Standard aktiv)."
    )
    return True, msg
