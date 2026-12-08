"""Installations- und Deinstallations-Assistent für Treibwerk (Obsidian & Saphirblau)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from treibwerk.config import APP_NAME, APP_VERSION
from treibwerk.core.installer import (
    CREATE_NEW_PROCESS_GROUP,
    InstallMode,
    InstallResult,
    default_install_dir,
    default_portable_dir,
    get_existing_installation,
    has_saved_backups,
    perform_installation,
    perform_uninstall,
    spawn_uninstall_self_cleanup,
    suggest_folder_from_browse,
    validate_target_dir,
)
from treibwerk.models import format_bytes_de
from treibwerk.ui.theme import (
    ElidedLabel,
    apply_windows_titlebar_theme,
    create_app_icon,
    get_palette,
)


class _InstallWorker(QThread):
    """Führt Entpacken und Einrichtung asynchron aus."""

    progress = pyqtSignal(int, int, str)
    finished_result = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(
        self,
        mode: InstallMode,
        target_dir: Path,
        payload_zip: Optional[Path] = None,
        *,
        create_start_menu_shortcut: bool = False,
        create_desktop_shortcut: bool = False,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._mode = mode
        self._target_dir = target_dir
        self._payload_zip = payload_zip
        self._create_start_menu = create_start_menu_shortcut
        self._create_desktop = create_desktop_shortcut

    def run(self) -> None:
        try:
            res = perform_installation(
                self._mode,
                self._target_dir,
                payload_zip=self._payload_zip,
                create_start_menu_shortcut=self._create_start_menu,
                create_desktop_shortcut=self._create_desktop,
                progress_cb=lambda cur, tot, name: self.progress.emit(cur, tot, name),
            )
            self.finished_result.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


class _ModeCard(QFrame):
    """Anklickbare Auswahlkarte für Installations- oder Portabel-Modus."""

    def __init__(self, radio: QRadioButton, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._radio = radio
        self.setObjectName("Card")
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._radio.setChecked(True)
        super().mousePressEvent(event)

    def set_selected(self, selected: bool) -> None:
        c = get_palette("dark")
        if selected:
            self.setStyleSheet(
                f"QFrame#Card {{ border: 1.5px solid {c['accent']}; background: {c['card_alt']}; border-radius: 10px; }}"
            )
        else:
            self.setStyleSheet(
                f"QFrame#Card {{ border: 1px solid {c['border']}; background: {c['card']}; border-radius: 10px; }}"
            )


class InstallerWizardDialog(QDialog):
    """Moderner Setup-Assistent: Wahl zwischen Installation oder Nur Portabel, ohne Verknüpfungen."""

    def __init__(
        self,
        source_exe: Optional[Path] = None,
        payload_zip: Optional[Path] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._source_exe = source_exe
        self._payload_zip = payload_zip
        self._worker: Optional[_InstallWorker] = None
        self._result: Optional[InstallResult] = None
        self._closing_locked = False

        existing = get_existing_installation()
        self._mode_paths: dict[InstallMode, str] = {
            InstallMode.INSTALL: str(existing if existing else default_install_dir()),
            InstallMode.PORTABLE: str(default_portable_dir(source_exe)),
        }
        self._active_mode = InstallMode.INSTALL

        self.setWindowTitle(f"{APP_NAME} Setup — Installation oder Portabel")
        self.setWindowIcon(create_app_icon(64))
        self.resize(680, 520)
        self.setMinimumSize(640, 480)
        apply_windows_titlebar_theme(self, "dark")

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        # Header-Karte
        hdr = QFrame()
        hdr.setObjectName("Card")
        h_lay = QHBoxLayout(hdr)
        h_lay.setContentsMargins(14, 12, 14, 12)
        h_lay.setSpacing(12)

        lbl_ico = QLabel()
        lbl_ico.setFixedSize(46, 46)
        lbl_ico.setPixmap(create_app_icon(46).pixmap(46, 46))
        h_lay.addWidget(lbl_ico)

        h_col = QVBoxLayout()
        h_col.setSpacing(3)
        lbl_title = QLabel(f"{APP_NAME} Setup (Version {APP_VERSION})")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700;")
        h_col.addWidget(lbl_title)

        subtitle = "Wählen Sie zwischen regulärer Windows-Installation und sofortigem Portabel-Ordner."
        if existing:
            subtitle = f"Bestehende Installation erkannt: {existing}"
        lbl_sub = ElidedLabel(subtitle)
        lbl_sub.setProperty("role", "muted")
        lbl_sub.setToolTip(subtitle)
        h_col.addWidget(lbl_sub)
        h_lay.addLayout(h_col, 1)
        root.addWidget(hdr)

        # 3-Seiten-Stack
        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)

        self._build_page_options()
        self._build_page_progress()
        self._build_page_done()

        self._sync_mode_ui(initial=True)

    def _build_page_options(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)

        self.mode_group = QButtonGroup(self)

        # Karte 1: Auf diesem PC installieren
        self.rad_install = QRadioButton("Auf diesem PC installieren (Empfohlen)")
        self.rad_install.setStyleSheet("font-size: 14px; font-weight: 600;")
        self.rad_install.setChecked(True)
        self.card_install = _ModeCard(self.rad_install)
        c1_lay = QVBoxLayout(self.card_install)
        c1_lay.setContentsMargins(14, 10, 14, 10)
        c1_lay.setSpacing(4)
        c1_lay.addWidget(self.rad_install)
        lbl_i_desc = QLabel(
            "Installiert Treibwerk inkl. aller Programm- & DLL-Dateien nach Programme "
            "und legt einen Eintrag unter Windows „Installierte Apps“ (inkl. Deinstaller) an."
        )
        lbl_i_desc.setProperty("role", "muted")
        lbl_i_desc.setWordWrap(True)
        c1_lay.addWidget(lbl_i_desc)
        self.mode_group.addButton(self.rad_install, 0)
        lay.addWidget(self.card_install)

        # Karte 2: Nur Portabel einrichten
        self.rad_portable = QRadioButton("Nur Portabel einrichten (ohne Installation)")
        self.rad_portable.setStyleSheet("font-size: 14px; font-weight: 600;")
        self.card_portable = _ModeCard(self.rad_portable)
        c2_lay = QVBoxLayout(self.card_portable)
        c2_lay.setContentsMargins(14, 10, 14, 10)
        c2_lay.setSpacing(4)
        c2_lay.addWidget(self.rad_portable)
        lbl_p_desc = QLabel(
            "Erstellt sofort einen eigenen Portabel-Ordner mit Treibwerk.exe, _internal (alle DLL- & "
            "Laufzeitdateien) und Daten-Unterordner — komplett ohne Registry-Einträge."
        )
        lbl_p_desc.setProperty("role", "muted")
        lbl_p_desc.setWordWrap(True)
        c2_lay.addWidget(lbl_p_desc)
        self.mode_group.addButton(self.rad_portable, 1)
        lay.addWidget(self.card_portable)

        # Zielordner
        dir_card = QFrame()
        dir_card.setObjectName("Card")
        d_lay = QVBoxLayout(dir_card)
        d_lay.setContentsMargins(14, 10, 14, 10)
        d_lay.setSpacing(8)

        lbl_dir = QLabel("Zielordner:")
        lbl_dir.setProperty("role", "section")
        d_lay.addWidget(lbl_dir)

        row = QHBoxLayout()
        row.setSpacing(8)
        self.inp_target_dir = QLineEdit(self._mode_paths[InstallMode.INSTALL])
        row.addWidget(self.inp_target_dir, 1)
        self.btn_browse = QPushButton("Ordner wählen…")
        self.btn_browse.clicked.connect(self._browse_dir)
        row.addWidget(self.btn_browse)
        d_lay.addLayout(row)

        self.shortcut_box = QWidget()
        sc_lay = QHBoxLayout(self.shortcut_box)
        sc_lay.setContentsMargins(0, 2, 0, 2)
        sc_lay.setSpacing(16)
        self.chk_start_menu = QCheckBox("Startmenü-Verknüpfung anlegen")
        self.chk_start_menu.setChecked(True)
        sc_lay.addWidget(self.chk_start_menu)
        self.chk_desktop = QCheckBox("Desktop-Verknüpfung anlegen")
        self.chk_desktop.setChecked(True)
        sc_lay.addWidget(self.chk_desktop)
        sc_lay.addStretch()
        d_lay.addWidget(self.shortcut_box)

        self.lbl_info = QLabel("")
        self.lbl_info.setProperty("role", "muted")
        self.lbl_info.setWordWrap(True)
        d_lay.addWidget(self.lbl_info)
        lay.addWidget(dir_card)

        lay.addStretch()

        foot = QHBoxLayout()
        foot.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.setProperty("variant", "ghost")
        self.btn_cancel.clicked.connect(self.reject)
        foot.addWidget(self.btn_cancel)

        self.btn_start = QPushButton("Jetzt installieren")
        self.btn_start.setProperty("variant", "cta")
        self.btn_start.setMinimumHeight(36)
        self.btn_start.clicked.connect(self._start_installation)
        foot.addWidget(self.btn_start)
        lay.addLayout(foot)

        self.rad_install.toggled.connect(self._on_mode_toggled)
        self.rad_portable.toggled.connect(self._on_mode_toggled)
        self.stack.addWidget(page)

    def _build_page_progress(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(16, 16, 16, 16)
        c_lay.setSpacing(10)

        self.lbl_prog_title = QLabel("Einrichtung läuft…")
        self.lbl_prog_title.setStyleSheet("font-size: 15px; font-weight: 700;")
        c_lay.addWidget(self.lbl_prog_title)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        c_lay.addWidget(self.progress_bar)

        self.lbl_prog_detail = ElidedLabel("Bereite Dateien vor…")
        self.lbl_prog_detail.setProperty("role", "muted")
        c_lay.addWidget(self.lbl_prog_detail)

        lay.addWidget(card)
        lay.addStretch()
        self.stack.addWidget(page)

    def _build_page_done(self) -> None:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(16, 16, 16, 16)
        c_lay.setSpacing(8)

        self.lbl_done_title = QLabel("Einrichtung abgeschlossen")
        self.lbl_done_title.setStyleSheet("font-size: 15px; font-weight: 700;")
        c_lay.addWidget(self.lbl_done_title)

        self.lbl_done_summary = QLabel("")
        self.lbl_done_summary.setWordWrap(True)
        c_lay.addWidget(self.lbl_done_summary)

        self.lbl_done_no_links = QLabel("Bestätigt: Es wurden keine Desktop- oder Startmenü-Verknüpfungen angelegt.")
        self.lbl_done_no_links.setProperty("role", "muted")
        self.lbl_done_no_links.setWordWrap(True)
        c_lay.addWidget(self.lbl_done_no_links)

        self.chk_launch_now = QCheckBox("Treibwerk jetzt starten")
        self.chk_launch_now.setChecked(True)
        c_lay.addWidget(self.chk_launch_now)

        lay.addWidget(card)
        lay.addStretch()

        foot = QHBoxLayout()
        self.btn_open_dir = QPushButton("Zielordner öffnen")
        self.btn_open_dir.setProperty("variant", "ghost")
        self.btn_open_dir.clicked.connect(self._open_target_folder)
        foot.addWidget(self.btn_open_dir)
        foot.addStretch()

        self.btn_finish = QPushButton("Fertigstellen")
        self.btn_finish.setProperty("variant", "cta")
        self.btn_finish.setMinimumHeight(36)
        self.btn_finish.clicked.connect(self._finish_wizard)
        foot.addWidget(self.btn_finish)
        lay.addLayout(foot)
        self.stack.addWidget(page)

    def current_mode(self) -> InstallMode:
        return InstallMode.INSTALL if self.rad_install.isChecked() else InstallMode.PORTABLE

    def _on_mode_toggled(self) -> None:
        new_mode = self.current_mode()
        if new_mode == self._active_mode:
            return
        self._mode_paths[self._active_mode] = self.inp_target_dir.text().strip()
        self._active_mode = new_mode
        self._sync_mode_ui(initial=False)

    def _sync_mode_ui(self, *, initial: bool) -> None:
        is_install = self._active_mode == InstallMode.INSTALL
        self.card_install.set_selected(is_install)
        self.card_portable.set_selected(not is_install)
        self.shortcut_box.setVisible(is_install)
        if is_install:
            self.lbl_info.setText(
                "Bei der Installation angelegte Verknüpfungen werden bei einer Deinstallation automatisch "
                "wieder entfernt. Alle Daten bleiben im Ordner „Daten“ (nichts in AppData)."
            )
        else:
            self.lbl_info.setText(
                "Portabel-Modus: Es werden weder Desktop- noch Startmenü-Verknüpfungen noch Registry-Einträge "
                "angelegt. Alle Daten bleiben im Ordner „Daten“ (nichts in AppData)."
            )
        if not initial:
            self.inp_target_dir.setText(self._mode_paths[self._active_mode])
        self.btn_start.setText("Jetzt installieren" if is_install else "Portabel-Ordner erstellen")

    def _browse_dir(self) -> None:
        current = self.inp_target_dir.text().strip() or str(Path.home())
        start_dir = str(Path(current).parent if not Path(current).exists() else Path(current))
        picked = QFileDialog.getExistingDirectory(self, "Zielordner für Treibwerk wählen", start_dir)
        if not picked:
            return
        suggested = suggest_folder_from_browse(picked)
        self.inp_target_dir.setText(str(suggested))

    def _start_installation(self) -> None:
        mode = self.current_mode()
        ok, reason, target_path = validate_target_dir(self.inp_target_dir.text(), mode)
        if not ok:
            QMessageBox.warning(self, "Ungültiger Zielordner", reason)
            return

        self._closing_locked = True
        self.stack.setCurrentIndex(1)
        self.lbl_prog_title.setText(
            "Installiere Treibwerk…" if mode == InstallMode.INSTALL else "Erstelle Portabel-Ordner…"
        )
        self.progress_bar.setValue(0)
        self.lbl_prog_detail.setText(f"Ziel: {target_path}")

        is_install = mode == InstallMode.INSTALL
        self._worker = _InstallWorker(
            mode,
            target_path,
            payload_zip=self._payload_zip,
            create_start_menu_shortcut=is_install and self.chk_start_menu.isChecked(),
            create_desktop_shortcut=is_install and self.chk_desktop.isChecked(),
            parent=self,
        )
        self._worker.progress.connect(self._on_progress)
        self._worker.finished_result.connect(self._on_finished)
        self._worker.failed.connect(self._on_failed)
        self._worker.finished.connect(self._worker.deleteLater)
        self._worker.start()

    def _on_progress(self, done: int, total: int, filename: str) -> None:
        pct = int((done / max(1, total)) * 100)
        self.progress_bar.setValue(min(100, max(0, pct)))
        self.lbl_prog_detail.setText(f"Entpacke ({done}/{total}): {filename}")

    def _on_finished(self, result_obj: object) -> None:
        self._closing_locked = False
        w = self._worker
        self._worker = None
        if w is not None:
            w.wait(5000)
        if not isinstance(result_obj, InstallResult):
            self.stack.setCurrentIndex(0)
            return
        self._result = result_obj
        is_inst = result_obj.mode == InstallMode.INSTALL
        self.lbl_done_title.setText(
            "Installation abgeschlossen" if is_inst else "Portabler Ordner erstellt"
        )
        size_txt = format_bytes_de(result_obj.total_bytes)
        reg_txt = "Windows-Deinstaller registriert" if result_obj.registry_written else "Ohne Registry-Einträge"
        self.lbl_done_summary.setText(
            f"Zielordner: {result_obj.target_dir}\n"
            f"Enthalten: Treibwerk.exe, _internal ({result_obj.dll_count} DLLs, "
            f"{result_obj.extracted_files} Dateien gesamt, {size_txt}) & Ordner „Daten“.\n"
            f"Status: {reg_txt}."
        )
        if result_obj.shortcuts_created:
            self.lbl_done_no_links.setText(
                f"Verknüpfungen angelegt ({len(result_obj.shortcut_paths)}): "
                + ", ".join(p.name for p in result_obj.shortcut_paths)
            )
        else:
            self.lbl_done_no_links.setText(
                "Bestätigt: Es wurden keine Desktop- oder Startmenü-Verknüpfungen angelegt."
            )
        self.stack.setCurrentIndex(2)

    def _on_failed(self, err_msg: str) -> None:
        self._closing_locked = False
        w = self._worker
        self._worker = None
        if w is not None:
            w.wait(5000)
        self.stack.setCurrentIndex(0)
        QMessageBox.critical(self, "Einrichtung fehlgeschlagen", err_msg)

    def _open_target_folder(self) -> None:
        if self._result and self._result.target_dir.exists():
            try:
                os.startfile(str(self._result.target_dir))
            except OSError:
                pass

    def _finish_wizard(self) -> None:
        if self._result and self.chk_launch_now.isChecked() and self._result.target_exe.is_file():
            try:
                subprocess.Popen(
                    [str(self._result.target_exe)],
                    cwd=str(self._result.target_dir),
                    creationflags=CREATE_NEW_PROCESS_GROUP,
                    close_fds=True,
                )
            except OSError as exc:
                QMessageBox.warning(
                    self,
                    "Start fehlgeschlagen",
                    f"Treibwerk.exe konnte nicht gestartet werden:\n{exc}",
                )
        self.accept()

    def reject(self) -> None:
        if self._closing_locked:
            return
        super().reject()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        apply_windows_titlebar_theme(self, "dark", use_bg_color=True)

    def closeEvent(self, event) -> None:
        if self._closing_locked:
            event.ignore()
            return
        super().closeEvent(event)


class UninstallDialog(QDialog):
    """Deinstallationsdialog für regulär installierte Treibwerk-Instanzen."""

    def __init__(
        self,
        install_dir: Path,
        exe_path: Path,
        *,
        schedule_self_delete: bool = True,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._install_dir = Path(install_dir)
        self._exe_path = Path(exe_path)
        self._schedule_self_delete = schedule_self_delete
        self._has_backups = has_saved_backups(self._install_dir)

        self.setWindowTitle(f"{APP_NAME} — Deinstallation")
        self.setWindowIcon(create_app_icon(64))
        self.resize(560, 310)
        self.setMinimumSize(520, 290)
        apply_windows_titlebar_theme(self, "dark")

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(14, 12, 14, 12)
        c_lay.setSpacing(8)

        lbl_t = QLabel(f"{APP_NAME} von diesem PC entfernen")
        lbl_t.setStyleSheet("font-size: 15px; font-weight: 700;")
        c_lay.addWidget(lbl_t)

        lbl_dir = ElidedLabel(f"Installationsordner: {self._install_dir}")
        lbl_dir.setProperty("role", "muted")
        lbl_dir.setToolTip(str(self._install_dir))
        c_lay.addWidget(lbl_dir)

        self.chk_purge_data = QCheckBox(
            "Ordner „Daten“ (Treiber-Backups, Berichte && Protokoll) ebenfalls entfernen"
        )
        self.chk_purge_data.setChecked(not self._has_backups)
        c_lay.addWidget(self.chk_purge_data)

        if self._has_backups:
            lbl_warn = QLabel(
                "Hinweis: Es sind noch Treiber-Backups in „Daten\\backups“ vorhanden. "
                "Die Option zum Löschen wurde zu Ihrem Schutz deaktiviert."
            )
            lbl_warn.setProperty("role", "muted")
            lbl_warn.setWordWrap(True)
            c_lay.addWidget(lbl_warn)

        root.addWidget(card, 1)

        foot = QHBoxLayout()
        foot.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.setProperty("variant", "ghost")
        self.btn_cancel.clicked.connect(self.reject)
        foot.addWidget(self.btn_cancel)

        self.btn_uninstall = QPushButton("Jetzt deinstallieren")
        self.btn_uninstall.setProperty("variant", "danger")
        self.btn_uninstall.setMinimumHeight(34)
        self.btn_uninstall.clicked.connect(self._run_uninstall)
        foot.addWidget(self.btn_uninstall)
        root.addLayout(foot)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        apply_windows_titlebar_theme(self, "dark", use_bg_color=True)

    def _run_uninstall(self) -> None:
        purge_data = self.chk_purge_data.isChecked()
        ok, msg = perform_uninstall(
            self._install_dir,
            self._exe_path,
            purge_data=purge_data,
            schedule_self_delete=self._schedule_self_delete,
            defer_self_delete=self._schedule_self_delete,
        )
        if not ok:
            QMessageBox.critical(self, "Deinstallation fehlgeschlagen", msg)
            return
        QMessageBox.information(self, "Deinstallation abgeschlossen", msg)
        if self._schedule_self_delete:
            spawn_uninstall_self_cleanup(
                self._install_dir,
                self._exe_path,
                pid_to_wait=os.getpid(),
                purge_data=purge_data,
            )
        self.accept()
