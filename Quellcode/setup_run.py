"""Einstiegspunkt für den eigenständigen Treibwerk-Installer (Treibwerk-Setup.exe)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Optional

from PyQt6.QtCore import QThread, QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QCloseEvent
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QProgressBar,
    QVBoxLayout,
)

from treibwerk.config import APP_NAME, APP_VERSION
from treibwerk.core.installer import InstallMode, InstallResult, perform_in_place_update
from treibwerk.ui.installer_dialog import InstallerWizardDialog
from treibwerk.ui.theme import DARK_STYLESHEET, apply_windows_titlebar_theme, create_app_icon


def parse_update_args(argv: list[str]) -> Optional[dict[str, Any]]:
    """Parst CLI-Argumente für den automatischen In-Place-Update-Modus."""
    target: Optional[str] = None
    mode_raw = ""
    wait_pid: Optional[int] = None
    relaunch = False
    silent = False

    i = 0
    while i < len(argv):
        arg = str(argv[i]).strip()
        low = arg.lower()
        if low == "--update-target" and i + 1 < len(argv):
            target = str(argv[i + 1]).strip()
            i += 2
            continue
        if low == "--update-mode" and i + 1 < len(argv):
            mode_raw = str(argv[i + 1]).strip().lower()
            i += 2
            continue
        if low == "--wait-pid" and i + 1 < len(argv):
            try:
                wait_pid = int(str(argv[i + 1]).strip())
            except ValueError:
                wait_pid = None
            i += 2
            continue
        if low == "--relaunch":
            relaunch = True
        elif low == "--silent":
            silent = True
        i += 1

    if not target:
        return None

    mode: Optional[InstallMode] = None
    if mode_raw in ("install", "installed"):
        mode = InstallMode.INSTALL
    elif mode_raw == "portable":
        mode = InstallMode.PORTABLE

    return {
        "target_dir": Path(target),
        "mode": mode,
        "wait_pid": wait_pid,
        "relaunch": relaunch,
        "silent": silent,
    }


class _InPlaceUpdateWorker(QThread):
    progress = pyqtSignal(int, int, str)
    finished_ok = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, opts: dict[str, Any], parent: Optional[QDialog] = None) -> None:
        super().__init__(parent)
        self._opts = opts

    def run(self) -> None:
        try:
            res = perform_in_place_update(
                self._opts["target_dir"],
                mode=self._opts.get("mode"),
                wait_pid=self._opts.get("wait_pid"),
                relaunch=bool(self._opts.get("relaunch", False)),
                progress_cb=self.progress.emit,
            )
            self.finished_ok.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


class InPlaceUpdateDialog(QDialog):
    """Kompakter Fortschrittsdialog für das nahtlose In-Place-App-Update."""

    def __init__(self, opts: dict[str, Any], parent: Optional[QDialog] = None) -> None:
        super().__init__(parent)
        self._opts = opts
        self._running = True
        self.error_message = ""
        self.result: Optional[InstallResult] = None

        self.setWindowTitle(f"{APP_NAME} — App-Update")
        self.setWindowIcon(create_app_icon(64))
        self.setFixedSize(480, 200)
        apply_windows_titlebar_theme(self, "dark")

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(12)

        hdr = QHBoxLayout()
        hdr.setSpacing(12)
        ico = QLabel()
        ico.setPixmap(create_app_icon(40).pixmap(40, 40))
        hdr.addWidget(ico)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        lbl_title = QLabel(f"Treibwerk wird auf v{APP_VERSION} aktualisiert…")
        lbl_title.setStyleSheet("font-size: 14px; font-weight: 700;")
        lbl_sub = QLabel(f"Zielordner: {opts['target_dir']} · Daten\\ bleibt erhalten")
        lbl_sub.setProperty("role", "muted")
        lbl_sub.setWordWrap(True)
        title_col.addWidget(lbl_title)
        title_col.addWidget(lbl_sub)
        hdr.addLayout(title_col, 1)
        root.addLayout(hdr)

        self.lbl_status = QLabel("Warte auf Beendigung der laufenden Treibwerk-Instanz…")
        self.lbl_status.setProperty("role", "muted")
        root.addWidget(self.lbl_status)

        self.prg = QProgressBar()
        self.prg.setRange(0, 0)
        self.prg.setTextVisible(False)
        root.addWidget(self.prg)

        self._worker = _InPlaceUpdateWorker(opts, parent=self)
        self._worker.progress.connect(self._on_progress)
        self._worker.finished_ok.connect(self._on_done)
        self._worker.failed.connect(self._on_failed)
        self._worker.finished.connect(self._worker.deleteLater)
        QTimer.singleShot(0, self._worker.start)

    def _on_progress(self, idx: int, total: int, filename: str) -> None:
        if total > 0:
            self.prg.setRange(0, total)
            self.prg.setValue(idx)
            self.lbl_status.setText(f"Aktualisiere Dateien ({idx}/{total}): {filename}")

    def _on_done(self, res: InstallResult) -> None:
        self._running = False
        if self._worker is not None:
            self._worker.wait(5000)
        self.result = res
        self.accept()

    def _on_failed(self, err: str) -> None:
        self._running = False
        if self._worker is not None:
            self._worker.wait(5000)
        self.error_message = err
        self.reject()

    def reject(self) -> None:
        if self._running:
            return
        super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._running:
            event.ignore()
            return
        super().closeEvent(event)


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(f"{APP_NAME} Setup")
    app.setApplicationVersion(APP_VERSION)
    app.setStyleSheet(DARK_STYLESHEET)
    app.setWindowIcon(create_app_icon(128))

    try:
        update_opts = parse_update_args(sys.argv[1:])
        if update_opts is not None:
            if update_opts["silent"]:
                perform_in_place_update(
                    update_opts["target_dir"],
                    mode=update_opts.get("mode"),
                    wait_pid=update_opts.get("wait_pid"),
                    relaunch=bool(update_opts.get("relaunch", False)),
                )
                return 0
            upd_dlg = InPlaceUpdateDialog(update_opts)
            if upd_dlg.exec() == QDialog.DialogCode.Accepted:
                return 0
            if upd_dlg.error_message:
                QMessageBox.critical(
                    None,
                    f"{APP_NAME} — Update fehlgeschlagen",
                    f"Das App-Update konnte nicht abgeschlossen werden:\n{upd_dlg.error_message}",
                )
            return 1

        src_exe = Path(sys.executable) if getattr(sys, "frozen", False) else None
        dlg = InstallerWizardDialog(source_exe=src_exe)
        res = dlg.exec()
        return 0 if res in (QDialog.DialogCode.Accepted, QDialog.DialogCode.Rejected) else 0
    except Exception as exc:
        QMessageBox.critical(
            None,
            f"{APP_NAME} Setup — Fehler",
            f"Der Setup-Assistent konnte nicht gestartet werden:\n{exc}",
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
