"""Haupteinstiegspunkt für Treibwerk."""

from __future__ import annotations

import os
import sys
import threading
import traceback
from pathlib import Path

from PyQt6.QtWidgets import QApplication, QDialog, QMessageBox

from treibwerk.config import APP_NAME, APP_VERSION
from treibwerk.core.installer import is_uninstall_invocation, perform_uninstall
from treibwerk.core.portable_guard import (
    assess_portable_folder,
    prepare_relocated_portable_folder,
    spawn_cleanup_and_relaunch,
)
from treibwerk.ui.dialogs import PortableFolderDialog
from treibwerk.ui.installer_dialog import UninstallDialog
from treibwerk.ui.main_window import MainWindow
from treibwerk.ui.theme import DARK_STYLESHEET, create_app_icon


def _resolve_uninstall_target(argv: list[str]) -> Path:
    for idx, arg in enumerate(argv):
        if arg.strip().lower() == "--target" and idx + 1 < len(argv):
            return Path(argv[idx + 1]).resolve()
    return Path(sys.executable).resolve()


def _install_qt_excepthook() -> None:
    """Verhindert stilles Beenden der Qt-App bei unerwarteten Fehlern in Signal-Slots."""
    in_hook = False

    def _hook(exc_type, exc_value, exc_tb) -> None:
        nonlocal in_hook
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        if in_hook:
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        in_hook = True
        try:
            tb_txt = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
            if sys.stderr is not None:
                sys.stderr.write(tb_txt)
            if (
                QApplication.instance() is not None
                and threading.current_thread() is threading.main_thread()
            ):
                QMessageBox.critical(
                    None,
                    f"{APP_NAME} — Unerwarteter Fehler",
                    f"Ein unerwarteter Fehler ist aufgetreten:\n\n{exc_type.__name__}: {exc_value}",
                )
        finally:
            in_hook = False

    sys.excepthook = _hook


def main() -> int:
    app = QApplication(sys.argv)
    _install_qt_excepthook()
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setStyleSheet(DARK_STYLESHEET)
    app.setWindowIcon(create_app_icon(128))

    # Deinstallations-Modus (über Windows "Installierte Apps" -> UninstallString)
    if is_uninstall_invocation(sys.argv[1:]):
        args_low = [a.strip().lower() for a in sys.argv[1:]]
        exe_target = _resolve_uninstall_target(sys.argv[1:])
        install_dir = exe_target.parent
        is_frozen = bool(getattr(sys, "frozen", False))
        if "--quiet" in args_low:
            ok, msg = perform_uninstall(
                install_dir,
                exe_target,
                purge_data="--purge-data" in args_low,
                schedule_self_delete=is_frozen,
                pid_to_wait=os.getpid(),
            )
            if not ok and sys.stderr is not None:
                sys.stderr.write(msg + "\n")
            return 0 if ok else 1
        dlg_uninst = UninstallDialog(
            install_dir,
            exe_target,
            schedule_self_delete=is_frozen,
        )
        dlg_uninst.exec()
        return 0

    # Portabler Ordner-Schutz: Verhindert losen Daten\-Ordner auf Desktop/Downloads/Laufwerks-Root
    if getattr(sys, "frozen", False) and "--allow-loose" not in sys.argv:
        exe_path = Path(sys.executable)
        folder_status = assess_portable_folder(exe_path)
        if folder_status.needs_folder:
            dlg = PortableFolderDialog(folder_status)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return 0
            try:
                target_exe, _ = prepare_relocated_portable_folder(
                    exe_path,
                    dlg.selected_target_dir,
                    create_shortcut=dlg.create_desktop_shortcut,
                )
                meipass = getattr(sys, "_MEIPASS", None)
                is_onefile = bool(
                    getattr(sys, "frozen", False)
                    and meipass
                    and Path(meipass).resolve() != (exe_path.resolve().parent / "_internal").resolve()
                )
                parent_pid = os.getppid() if is_onefile else None
                spawn_cleanup_and_relaunch(
                    exe_path,
                    target_exe,
                    pid_to_wait=os.getpid(),
                    extra_wait_pids=[parent_pid] if parent_pid else None,
                )
            except Exception as exc:
                QMessageBox.critical(
                    None,
                    "Verschieben fehlgeschlagen",
                    f"Treibwerk.exe konnte nicht in den Zielordner verschoben werden:\n{exc}",
                )
                return 1
            return 0

    # Kein automatischer Scan beim Start -> sofortige Startgeschwindigkeit!
    try:
        win = MainWindow(auto_scan=False)
        win.show()
        return app.exec()
    except Exception as exc:
        QMessageBox.critical(
            None,
            f"{APP_NAME} — Startfehler",
            f"{APP_NAME} konnte nicht gestartet werden:\n{exc}",
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
