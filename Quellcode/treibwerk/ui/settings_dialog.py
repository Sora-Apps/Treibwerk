"""Schlanker 4-seitiger Einstellungsdialog (Allgemein, Treiber & Sicherung, Ignoriert, App-Update)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from PyQt6 import sip
from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QCloseEvent, QDesktopServices
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from treibwerk.config import APP_VERSION, GITHUB_RELEASES_PAGE_URL, GITHUB_REPO, get_data_root, get_staging_dir
from treibwerk.core.app_updater import (
    AppReleaseInfo,
    DownloadedAppUpdate,
    check_for_app_update,
    classify_update_kind,
    detect_runtime_mode,
    download_and_verify_app_update,
    format_release_notes_markdown,
    launch_in_place_update,
    load_local_changelog_notes,
    runtime_mode_label_de,
    update_kind_label_de,
)
from treibwerk.core.safe_installer import clear_staging_cache, get_staging_cache_stats
from treibwerk.core.wu_driver_policy import get_wu_driver_block_status, set_wu_driver_block_status
from treibwerk.models import TransferProgress, format_bytes_de, format_date_de, format_eta_de, format_speed_de
from treibwerk.ui.theme import apply_windows_titlebar_theme, create_app_icon, get_palette
from treibwerk.ui.workers import BackgroundWorker
from treibwerk.utils.audit_db import AuditDatabase

_ORPHAN_UPDATE_WORKERS: list[BackgroundWorker] = []


DEFAULT_SETTINGS: dict[str, Any] = {
    "theme_mode": "dark",
    "remember_window": True,
    "deep_scan_all_devices": True,
    "nvidia_driver_branch": "game_ready",
    "download_dir": "",
    "backup_dir": "",
    "create_restore_point": True,
    "auto_backup_before_install": True,
    "auto_install_after_download": True,
    "auto_delete_packages": True,
}


def load_app_settings(audit_db: Optional[AuditDatabase]) -> dict[str, Any]:
    cfg = dict(DEFAULT_SETTINGS)
    if audit_db is None:
        return cfg
    raw = audit_db.get_setting("app_settings_json", "")
    if raw:
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                for k in DEFAULT_SETTINGS:
                    if k in loaded:
                        cfg[k] = loaded[k]
        except Exception:
            pass
    theme = audit_db.get_setting("theme_mode", "")
    if theme in ("dark", "light"):
        cfg["theme_mode"] = theme
    return cfg


def save_app_settings(audit_db: Optional[AuditDatabase], data: dict[str, Any]) -> None:
    if audit_db is None:
        return
    merged = dict(DEFAULT_SETTINGS)
    for k in DEFAULT_SETTINGS:
        if k in data:
            merged[k] = data[k]
    audit_db.set_setting("app_settings_json", json.dumps(merged, ensure_ascii=False))
    if merged.get("theme_mode") in ("dark", "light"):
        audit_db.set_setting("theme_mode", str(merged["theme_mode"]))


class SettingsDialog(QDialog):
    """4-seitiger Einstellungsdialog ohne Ballast."""

    def __init__(self, audit_db: AuditDatabase, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.audit_db = audit_db
        self._settings = load_app_settings(audit_db)

        self.setWindowTitle("Einstellungen")
        self.setWindowIcon(create_app_icon(64))
        self.resize(780, 580)
        self.setMinimumSize(700, 535)
        self._theme_mode = str(self._settings.get("theme_mode", "dark"))
        self._pending_unignore_keys: set[str] = set()
        self._pending_clear_all: bool = False
        self.restart_for_update: bool = False
        self._latest_release: Optional[AppReleaseInfo] = None
        self._update_worker: Optional[BackgroundWorker] = None
        self._update_cancel_flag: list[bool] = [False]
        self._runtime_mode, self._app_dir, self._is_frozen = detect_runtime_mode()
        self._initial_wu_block: bool = get_wu_driver_block_status()
        apply_windows_titlebar_theme(self, self._theme_mode)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)

        mode = str(self._settings.get("theme_mode", "dark"))
        pal = get_palette(mode)

        # Linke Kategorien-Liste (3 klare Bereiche)
        self.cat_list = QListWidget()
        self.cat_list.setFixedWidth(168)
        self.cat_list.setObjectName("SettingsNav")
        nav_css = f"""
        QListWidget#SettingsNav {{
            background-color: {pal['sidebar']};
            border: none;
            border-right: 1px solid {pal['border']};
            padding-top: 8px;
            outline: none;
        }}
        QListWidget#SettingsNav::item {{
            padding: 11px 16px;
            color: {pal['text_sec']};
            border-left: 3px solid transparent;
            font-weight: 600;
        }}
        QListWidget#SettingsNav::item:hover {{
            background-color: {pal['card_hover']};
            color: {pal['text']};
        }}
        QListWidget#SettingsNav::item:selected {{
            background-color: {pal['nav_sel']};
            color: {pal['text']};
            border-left: 3px solid {pal['accent']};
        }}
        """
        self.cat_list.setStyleSheet(nav_css)
        for name in ("Allgemein", "Treiber & Sicherung", "Ignoriert", "App-Update"):
            self.cat_list.addItem(name)
        body.addWidget(self.cat_list)

        # Rechte Inhaltsseiten
        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_page_general())
        self.pages.addWidget(self._build_page_drivers())
        self.pages.addWidget(self._build_page_ignored())
        self.pages.addWidget(self._build_page_app_update(pal))
        body.addWidget(self.pages, 1)

        root.addLayout(body, 1)

        # Fußzeile: Empfohlen | Abbrechen | OK
        foot = QFrame()
        foot.setObjectName("SettingsFoot")
        foot.setStyleSheet(f"QFrame#SettingsFoot {{ border-top: 1px solid {pal['border']}; }}")
        f_lay = QHBoxLayout(foot)
        f_lay.setContentsMargins(16, 10, 16, 10)
        f_lay.setSpacing(10)

        self.btn_recommended = QPushButton("Empfohlen")
        self.btn_recommended.setMinimumWidth(110)
        self.btn_recommended.clicked.connect(self._reset_to_recommended)
        f_lay.addWidget(self.btn_recommended)
        f_lay.addStretch()

        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.setMinimumWidth(106)
        self.btn_cancel.clicked.connect(self.reject)
        f_lay.addWidget(self.btn_cancel)

        self.btn_ok = QPushButton("OK")
        self.btn_ok.setProperty("variant", "primary")
        self.btn_ok.setMinimumWidth(106)
        self.btn_ok.clicked.connect(self._on_accept)
        f_lay.addWidget(self.btn_ok)
        root.addWidget(foot)

        self.cat_list.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.cat_list.setCurrentRow(0)

        self._apply_to_controls(self._settings)
        self.chk_block_wu_drivers.setChecked(self._initial_wu_block)
        self._refresh_cache_stats()
        self._refresh_ignored_table()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        apply_windows_titlebar_theme(self, self._theme_mode)

    def _page_shell(self, title: str) -> tuple[QWidget, QVBoxLayout]:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(24, 18, 24, 16)
        lay.setSpacing(12)
        hdr = QLabel(title)
        hdr.setProperty("role", "section")
        hdr.setStyleSheet("font-size: 14px; font-weight: 700; padding-bottom: 4px;")
        lay.addWidget(hdr)
        return w, lay

    def _build_page_general(self) -> QWidget:
        w, lay = self._page_shell("Allgemein")

        row_th = QHBoxLayout()
        row_th.addWidget(QLabel("Design:"))
        self.cmb_theme_dlg = QComboBox()
        self.cmb_theme_dlg.addItem("Obsidian Dunkel (Saphirblau)", "dark")
        self.cmb_theme_dlg.addItem("Porzellan Hell (Saphirblau)", "light")
        self.cmb_theme_dlg.setFixedWidth(250)
        row_th.addWidget(self.cmb_theme_dlg)
        row_th.addStretch()
        lay.addLayout(row_th)

        self.chk_remember_win = QCheckBox("Fenstergröße und -position merken")
        self.chk_deep_scan = QCheckBox(
            "Alle Geräte tiefscannen (Microsoft WHQL-Katalog + Windows Update)"
        )
        lay.addWidget(self.chk_remember_win)
        lay.addWidget(self.chk_deep_scan)
        lay.addStretch()
        return w

    def _build_page_drivers(self) -> QWidget:
        w, lay = self._page_shell("Treiber & Sicherung")

        nv_row = QHBoxLayout()
        nv_row.addWidget(QLabel("NVIDIA-Treiberzweig:"))
        self.cmb_nvidia_branch = QComboBox()
        self.cmb_nvidia_branch.addItem("Game Ready (Spiele & aktuelle Releases)", "game_ready")
        self.cmb_nvidia_branch.addItem("Studio (Kreativ-Apps, Video & Stabilität)", "studio")
        self.cmb_nvidia_branch.setMinimumWidth(290)
        nv_row.addWidget(self.cmb_nvidia_branch)
        nv_row.addStretch()
        lay.addLayout(nv_row)

        lay.addWidget(QLabel("Download-Ordner (heruntergeladene Treiberpakete):"))
        dl_row = QHBoxLayout()
        self.inp_dl_dir = QLineEdit()
        self.inp_dl_dir.setPlaceholderText(str(get_data_root() / "staging"))
        btn_dl = QPushButton("Durchsuchen...")
        btn_dl.clicked.connect(lambda: self._pick_dir(self.inp_dl_dir))
        dl_row.addWidget(self.inp_dl_dir, 1)
        dl_row.addWidget(btn_dl)
        lay.addLayout(dl_row)

        cache_row = QHBoxLayout()
        self.lbl_cache_size = QLabel("Download-Cache: Leer")
        self.lbl_cache_size.setProperty("role", "muted")
        cache_row.addWidget(self.lbl_cache_size, 1)
        self.btn_clear_cache = QPushButton("Cache leeren")
        self.btn_clear_cache.setToolTip("Entfernt zwischengespeicherte/entpackte Treiberpakete aus dem Download-Ordner")
        self.btn_clear_cache.clicked.connect(self._clear_staging_cache_clicked)
        cache_row.addWidget(self.btn_clear_cache)
        lay.addLayout(cache_row)

        lay.addWidget(QLabel("Sicherungsordner (Treiberrücksicherungen):"))
        bk_row = QHBoxLayout()
        self.inp_bk_dir = QLineEdit()
        self.inp_bk_dir.setPlaceholderText(str(get_data_root() / "backups"))
        btn_bk = QPushButton("Durchsuchen...")
        btn_bk.clicked.connect(lambda: self._pick_dir(self.inp_bk_dir))
        bk_row.addWidget(self.inp_bk_dir, 1)
        bk_row.addWidget(btn_bk)
        lay.addLayout(bk_row)

        self.chk_rp_dlg = QCheckBox("System-Wiederherstellungspunkt vor Installation erstellen")
        self.chk_auto_bk = QCheckBox("Aktuellen Treiber vor Installation automatisch sichern")
        self.chk_auto_inst = QCheckBox("1-Klick-Modus: Direkt nach Download && WHQL-Prüfung installieren")
        self.chk_del_pkg = QCheckBox(
            "Heruntergeladene Pakete nach erfolgreicher Installation automatisch löschen"
        )
        self.chk_block_wu_drivers = QCheckBox(
            "Windows Update daran hindern, Treiber automatisch zu überschreiben"
        )
        self.chk_block_wu_drivers.setToolTip(
            "Setzt die offizielle Windows-Richtlinie ExcludeWUDriversInQualityUpdate, "
            "damit Windows Update zurückgesetzte oder manuell gewählte Treiber nicht stillschweigend ersetzt."
        )
        for c in (self.chk_rp_dlg, self.chk_auto_bk, self.chk_auto_inst, self.chk_del_pkg, self.chk_block_wu_drivers):
            lay.addWidget(c)
        lay.addStretch()
        return w

    def _build_page_ignored(self) -> QWidget:
        w, lay = self._page_shell("Ignoriert")
        info = QLabel(
            "Für die ignorierten Geräte werden passende Aktualisierungen erst dann wieder angezeigt, "
            "wenn sie aus der Liste unten entfernt werden."
        )
        info.setProperty("role", "muted")
        info.setWordWrap(True)
        lay.addWidget(info)

        self.tbl_ignored_dlg = QTableWidget(0, 3)
        self.tbl_ignored_dlg.setHorizontalHeaderLabels(["Gerätename", "Datum", "Version"])
        self.tbl_ignored_dlg.verticalHeader().setVisible(False)
        self.tbl_ignored_dlg.setAlternatingRowColors(True)
        self.tbl_ignored_dlg.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_ignored_dlg.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        hdr = self.tbl_ignored_dlg.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        lay.addWidget(self.tbl_ignored_dlg, 1)

        btn_row = QHBoxLayout()
        self.btn_restore_sel = QPushButton("Wiederherstellen")
        self.btn_restore_sel.clicked.connect(self._restore_selected_ignored)
        btn_row.addWidget(self.btn_restore_sel)

        self.btn_restore_all = QPushButton("Alle wiederherstellen")
        self.btn_restore_all.clicked.connect(self._restore_all_ignored)
        btn_row.addWidget(self.btn_restore_all)
        btn_row.addStretch()
        lay.addLayout(btn_row)
        return w

    def _build_page_app_update(self, pal: dict[str, str]) -> QWidget:
        w, lay = self._page_shell("App-Update")

        card = QFrame()
        card.setObjectName("AppUpdateCard")
        card.setStyleSheet(
            f"QFrame#AppUpdateCard {{ "
            f"background-color: {pal['card']}; "
            f"border: 1px solid {pal['border']}; "
            f"border-radius: 10px; }}"
        )
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(14, 12, 14, 12)
        c_lay.setSpacing(4)

        top_row = QHBoxLayout()
        lbl_ver = QLabel(f"Treibwerk v{APP_VERSION}")
        lbl_ver.setStyleSheet("font-size: 14px; font-weight: 700; border: none; background: transparent;")
        top_row.addWidget(lbl_ver)

        lbl_mode = QLabel(runtime_mode_label_de(self._runtime_mode))
        lbl_mode.setStyleSheet(
            f"background-color: {pal['nav_sel']}; color: {pal['accent']}; "
            f"border: 1px solid {pal['border']}; border-radius: 6px; "
            f"padding: 2px 8px; font-size: 11px; font-weight: 600;"
        )
        top_row.addWidget(lbl_mode)
        top_row.addStretch()
        c_lay.addLayout(top_row)

        lbl_src = QLabel(
            f"GitHub Releases ({GITHUB_REPO}) · SHA-256-verifiziert · Daten\\ bleibt erhalten"
        )
        lbl_src.setProperty("role", "muted")
        lbl_src.setStyleSheet("border: none; background: transparent;")
        lbl_src.setWordWrap(True)
        c_lay.addWidget(lbl_src)
        lay.addWidget(card)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.btn_check_app_update = QPushButton("Nach Updates suchen")
        self.btn_check_app_update.setProperty("variant", "primary")
        self.btn_check_app_update.clicked.connect(self._start_app_update_check)
        btn_row.addWidget(self.btn_check_app_update)

        self.btn_install_app_update = QPushButton("Herunterladen && installieren")
        self.btn_install_app_update.setProperty("variant", "primary")
        self.btn_install_app_update.setVisible(False)
        self.btn_install_app_update.setEnabled(False)
        self.btn_install_app_update.clicked.connect(self._start_app_update_install)
        btn_row.addWidget(self.btn_install_app_update)

        self.btn_open_releases = QPushButton("GitHub Releases")
        self.btn_open_releases.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl(GITHUB_RELEASES_PAGE_URL))
        )
        btn_row.addWidget(self.btn_open_releases)
        btn_row.addStretch()
        lay.addLayout(btn_row)

        self.lbl_update_status = QLabel(
            "Klicken Sie auf „Nach Updates suchen“, um auf GitHub nach einer neueren Version zu prüfen."
        )
        self.lbl_update_status.setProperty("role", "muted")
        self.lbl_update_status.setWordWrap(True)
        lay.addWidget(self.lbl_update_status)

        self.prg_app_update = QProgressBar()
        self.prg_app_update.setRange(0, 100)
        self.prg_app_update.setValue(0)
        self.prg_app_update.setTextVisible(False)
        self.prg_app_update.setVisible(False)
        lay.addWidget(self.prg_app_update)

        self.txt_release_notes = QTextBrowser()
        self.txt_release_notes.setReadOnly(True)
        self.txt_release_notes.setOpenExternalLinks(True)
        self.txt_release_notes.setStyleSheet(
            f"QTextBrowser {{ background-color: {pal['bg']}; color: {pal['text']}; "
            f"border: 1px solid {pal['border']}; border-radius: 8px; padding: 10px; }}"
        )
        local_notes = load_local_changelog_notes(APP_VERSION)
        if local_notes:
            self.txt_release_notes.setMarkdown(
                f"### Treibwerk v{APP_VERSION} (Installierte Version)\n\n{local_notes}"
            )
        else:
            self.txt_release_notes.setPlaceholderText(
                "Versionshinweise erscheinen hier, sobald ein Release abgerufen wurde."
            )
        lay.addWidget(self.txt_release_notes, 1)
        return w

    def _is_update_worker_running(self) -> bool:
        w = self._update_worker
        if w is None:
            return False
        try:
            if sip.isdeleted(w):
                self._update_worker = None
                return False
            return bool(w.isRunning())
        except RuntimeError:
            self._update_worker = None
            return False

    def _cleanup_update_worker(self, wk: BackgroundWorker) -> None:
        if self._update_worker is wk:
            self._update_worker = None
        try:
            if not sip.isdeleted(wk):
                wk.deleteLater()
        except RuntimeError:
            pass

    def _start_app_update_check(self) -> None:
        if self._is_update_worker_running():
            return
        self._latest_release = None
        self.btn_check_app_update.setEnabled(False)
        self.btn_install_app_update.setVisible(False)
        self.btn_install_app_update.setEnabled(False)
        self.prg_app_update.setRange(0, 0)
        self.prg_app_update.setVisible(True)
        self.lbl_update_status.setText("Suche auf GitHub nach einer neueren Version...")

        worker = BackgroundWorker(check_for_app_update, pass_progress=True)
        self._update_worker = worker
        worker.progress.connect(self.lbl_update_status.setText)
        worker.finished_ok.connect(self._on_app_update_checked)
        worker.failed.connect(self._on_app_update_check_failed)
        worker.finished.connect(lambda wk=worker: self._cleanup_update_worker(wk))
        worker.start()

    def _on_app_update_checked(self, info: AppReleaseInfo) -> None:
        self._latest_release = info
        self.prg_app_update.setVisible(False)
        self.prg_app_update.setRange(0, 100)
        self.btn_check_app_update.setEnabled(True)

        self.txt_release_notes.setMarkdown(format_release_notes_markdown(info))

        if info.is_update_available:
            size_hint = f" · {format_bytes_de(info.setup_size)}" if info.setup_size > 0 else ""
            kind = (
                info.update_kind
                if info.update_kind != "none"
                else classify_update_kind(info.version, info.current_version)
            )
            self.lbl_update_status.setText(
                f"{update_kind_label_de(kind)} verfügbar: v{info.version} (aktuell: v{info.current_version}){size_hint}"
            )
            self.btn_install_app_update.setVisible(True)
            self.btn_install_app_update.setEnabled(True)
        else:
            self.lbl_update_status.setText(f"Treibwerk ist aktuell (v{info.current_version}).")
            self.btn_install_app_update.setVisible(False)
            self.btn_install_app_update.setEnabled(False)

    def _on_app_update_check_failed(self, err: str) -> None:
        first_line = next((ln.strip() for ln in (err or "").splitlines() if ln.strip()), "Unbekannter Fehler")
        self.prg_app_update.setVisible(False)
        self.prg_app_update.setRange(0, 100)
        self.btn_check_app_update.setEnabled(True)
        self.lbl_update_status.setText(f"Update-Prüfung fehlgeschlagen: {first_line}")

    def _start_app_update_install(self) -> None:
        if self._latest_release is None or not self._latest_release.is_update_available:
            return
        if self._is_update_worker_running():
            return
        parent_win = self.parent()
        if parent_win is not None and (
            getattr(parent_win, "_transfer_busy", False)
            or getattr(parent_win, "_cleanup_busy", False)
        ):
            QMessageBox.warning(
                self,
                "Vorgang läuft noch",
                "Bitte warten Sie, bis der laufende Treiber-Download oder die Bereinigung abgeschlossen ist.",
            )
            return

        self._update_cancel_flag = [False]
        self.btn_check_app_update.setEnabled(False)
        self.btn_install_app_update.setEnabled(False)
        self.btn_ok.setEnabled(False)
        self.prg_app_update.setRange(0, 100)
        self.prg_app_update.setValue(0)
        self.prg_app_update.setVisible(True)
        self.lbl_update_status.setText("Starte sicheren Update-Download...")

        worker = BackgroundWorker(
            download_and_verify_app_update,
            self._latest_release,
            cancel_check=lambda: self._update_cancel_flag[0],
            pass_progress=True,
            pass_transfer=True,
        )
        self._update_worker = worker
        worker.transfer.connect(self._on_app_update_transfer)
        worker.progress.connect(self.lbl_update_status.setText)
        worker.finished_ok.connect(self._on_app_update_downloaded)
        worker.failed.connect(self._on_app_update_download_failed)
        worker.finished.connect(lambda wk=worker: self._cleanup_update_worker(wk))
        worker.start()

    def _on_app_update_transfer(self, tp: TransferProgress) -> None:
        if tp.phase == "VERIFY":
            self.prg_app_update.setRange(0, 0)
        else:
            self.prg_app_update.setRange(0, 100)
            self.prg_app_update.setValue(tp.percent)
        if tp.status_text:
            self.lbl_update_status.setText(tp.status_text)

    def _on_app_update_downloaded(self, dl: DownloadedAppUpdate) -> None:
        self.btn_ok.setEnabled(True)
        self.btn_check_app_update.setEnabled(True)
        self.prg_app_update.setRange(0, 100)
        self.prg_app_update.setValue(100)

        if self.audit_db is not None:
            try:
                self.audit_db.log(
                    "APP_UPDATE",
                    "Update verifiziert",
                    target=f"v{dl.release.version}",
                    details=f"SHA-256={dl.actual_sha256[:16]}... Modus={self._runtime_mode}",
                )
            except Exception:
                pass

        if self._is_frozen:
            self.lbl_update_status.setText("Update verifiziert. Starte Aktualisierung und Neustart...")
            try:
                launch_in_place_update(
                    dl.setup_path,
                    self._app_dir,
                    self._runtime_mode,
                    pid_to_wait=os.getpid(),
                    relaunch=True,
                    expected_sha256=dl.actual_sha256,
                )
                self.restart_for_update = True
                self.accept()
            except Exception as exc:
                self.btn_install_app_update.setEnabled(True)
                QMessageBox.critical(
                    self,
                    "Update-Start fehlgeschlagen",
                    f"Das verifizierte Update konnte nicht gestartet werden:\n{exc}",
                )
        else:
            self.btn_install_app_update.setEnabled(True)
            self.lbl_update_status.setText(
                f"v{dl.release.version} heruntergeladen & SHA-256-verifiziert: {dl.setup_path}"
            )
            QMessageBox.information(
                self,
                "Update heruntergeladen & verifiziert",
                f"Treibwerk-Setup.exe (v{dl.release.version}) wurde erfolgreich heruntergeladen "
                f"und per SHA-256 verifiziert:\n{dl.setup_path}\n\n"
                "Hinweis: Im Entwicklungsmodus (Quellcode) wird Treibwerk.exe nicht automatisch ersetzt.",
            )

    def _on_app_update_download_failed(self, err: str) -> None:
        first_line = next((ln.strip() for ln in (err or "").splitlines() if ln.strip()), "Unbekannter Fehler")
        self.btn_ok.setEnabled(True)
        self.btn_check_app_update.setEnabled(True)
        if self._latest_release is not None and self._latest_release.is_update_available:
            self.btn_install_app_update.setEnabled(True)
        self.prg_app_update.setVisible(False)
        self.prg_app_update.setRange(0, 100)
        self.lbl_update_status.setText(f"Update-Download fehlgeschlagen: {first_line}")

    def _stop_update_worker(self) -> None:
        self._update_cancel_flag[0] = True
        w = self._update_worker
        self._update_worker = None
        if w is None:
            return
        try:
            if sip.isdeleted(w):
                return
        except RuntimeError:
            return
        for sig_name in ("finished_ok", "failed", "progress", "transfer"):
            try:
                getattr(w, sig_name).disconnect()
            except Exception:
                pass
        try:
            running = w.isRunning()
            if running:
                w.wait(1500)
                running = w.isRunning()
        except RuntimeError:
            return
        if running:
            _ORPHAN_UPDATE_WORKERS.append(w)
            try:
                w.setParent(None)
            except Exception:
                pass
            try:
                w.finished.connect(
                    lambda wk=w: _ORPHAN_UPDATE_WORKERS.remove(wk) if wk in _ORPHAN_UPDATE_WORKERS else None
                )
                w.finished.connect(w.deleteLater)
            except RuntimeError:
                pass
        else:
            try:
                if not sip.isdeleted(w):
                    w.deleteLater()
            except RuntimeError:
                pass

    def reject(self) -> None:
        self._stop_update_worker()
        super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        self._stop_update_worker()
        super().closeEvent(event)

    def _pick_dir(self, target: QLineEdit) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Ordner auswählen")
        if folder:
            target.setText(folder)
            if target is self.inp_dl_dir:
                self._refresh_cache_stats()

    def _resolve_current_staging_dir(self) -> Path:
        txt = self.inp_dl_dir.text().strip()
        return Path(txt) if txt else get_staging_dir()

    def _refresh_cache_stats(self) -> None:
        cnt, total_b = get_staging_cache_stats(self._resolve_current_staging_dir())
        if cnt <= 0:
            self.lbl_cache_size.setText("Download-Cache: Leer")
            self.btn_clear_cache.setEnabled(False)
        else:
            word = "Eintrag" if cnt == 1 else "Einträge"
            self.lbl_cache_size.setText(f"Download-Cache: {cnt} {word} · {format_bytes_de(total_b)}")
            self.btn_clear_cache.setEnabled(True)

    def _clear_staging_cache_clicked(self) -> None:
        parent_win = self.parent()
        if parent_win is not None and getattr(parent_win, "_transfer_busy", False):
            QMessageBox.warning(
                self,
                "Download aktiv",
                "Bitte warten Sie, bis der laufende Download oder die Installation abgeschlossen ist.",
            )
            return
        removed, freed_b, errors = clear_staging_cache(
            self._resolve_current_staging_dir(),
            audit_db=self.audit_db,
        )
        self._refresh_cache_stats()
        if errors:
            QMessageBox.warning(
                self,
                "Cache teilweise geleert",
                f"{removed} Eintrag/Einträge entfernt ({format_bytes_de(freed_b)}).\n"
                "Einige Dateien konnten nicht gelöscht werden:\n" + "\n".join(errors[:5]),
            )
        elif removed > 0:
            QMessageBox.information(
                self,
                "Download-Cache geleert",
                f"{removed} zwischengespeicherte(r) Eintrag/Einträge entfernt ({format_bytes_de(freed_b)} freigegeben).",
            )

    def _refresh_ignored_table(self) -> None:
        if self._pending_clear_all:
            self._ignored_items = []
        else:
            self._ignored_items = [
                it for it in self.audit_db.get_ignored_updates()
                if str(it.get("key", "")) not in self._pending_unignore_keys
            ]
        self.tbl_ignored_dlg.setRowCount(len(self._ignored_items))
        for r, item in enumerate(self._ignored_items):
            chk_item = QTableWidgetItem(str(item.get("device_name", item.get("key", ""))))
            chk_item.setFlags(chk_item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            chk_item.setCheckState(Qt.CheckState.Unchecked)
            self.tbl_ignored_dlg.setItem(r, 0, chk_item)
            ts_raw = str(item.get("ignored_at", "-"))
            ts_de = ts_raw
            if len(ts_raw) >= 16 and ts_raw[4:5] == "-" and ts_raw[7:8] == "-" and "T" in ts_raw:
                ts_de = f"{ts_raw[8:10]}.{ts_raw[5:7]}.{ts_raw[0:4]}, {ts_raw[11:16]}"
            self.tbl_ignored_dlg.setItem(r, 1, QTableWidgetItem(ts_de))
            self.tbl_ignored_dlg.setItem(r, 2, QTableWidgetItem(str(item.get("version", "-"))))
        has_rows = len(self._ignored_items) > 0
        self.btn_restore_sel.setEnabled(has_rows)
        self.btn_restore_all.setEnabled(has_rows)

    def _restore_selected_ignored(self) -> None:
        restored = False
        for r, item in enumerate(self._ignored_items):
            cell = self.tbl_ignored_dlg.item(r, 0)
            if cell is not None and cell.checkState() == Qt.CheckState.Checked:
                k = str(item.get("key", ""))
                if k:
                    self._pending_unignore_keys.add(k)
                restored = True
        if not restored and self.tbl_ignored_dlg.currentRow() >= 0:
            row = self.tbl_ignored_dlg.currentRow()
            k = str(self._ignored_items[row].get("key", ""))
            if k:
                self._pending_unignore_keys.add(k)
        self._refresh_ignored_table()

    def _restore_all_ignored(self) -> None:
        self._pending_clear_all = True
        self._pending_unignore_keys.clear()
        self._refresh_ignored_table()

    def _apply_to_controls(self, cfg: dict[str, Any]) -> None:
        idx_th = self.cmb_theme_dlg.findData(cfg.get("theme_mode", "dark"))
        self.cmb_theme_dlg.setCurrentIndex(max(0, idx_th))
        self.chk_remember_win.setChecked(bool(cfg.get("remember_window", True)))
        self.chk_deep_scan.setChecked(bool(cfg.get("deep_scan_all_devices", True)))

        idx_nv = self.cmb_nvidia_branch.findData(cfg.get("nvidia_driver_branch", "game_ready"))
        self.cmb_nvidia_branch.setCurrentIndex(max(0, idx_nv))
        self.inp_dl_dir.setText(str(cfg.get("download_dir", "")))
        self.inp_bk_dir.setText(str(cfg.get("backup_dir", "")))
        self.chk_rp_dlg.setChecked(bool(cfg.get("create_restore_point", True)))
        self.chk_auto_bk.setChecked(bool(cfg.get("auto_backup_before_install", True)))
        self.chk_auto_inst.setChecked(bool(cfg.get("auto_install_after_download", True)))
        self.chk_del_pkg.setChecked(bool(cfg.get("auto_delete_packages", False)))

    def collect_settings(self) -> dict[str, Any]:
        return {
            "theme_mode": str(self.cmb_theme_dlg.currentData() or "dark"),
            "remember_window": self.chk_remember_win.isChecked(),
            "deep_scan_all_devices": self.chk_deep_scan.isChecked(),
            "nvidia_driver_branch": str(self.cmb_nvidia_branch.currentData() or "game_ready"),
            "download_dir": self.inp_dl_dir.text().strip(),
            "backup_dir": self.inp_bk_dir.text().strip(),
            "create_restore_point": self.chk_rp_dlg.isChecked(),
            "auto_backup_before_install": self.chk_auto_bk.isChecked(),
            "auto_install_after_download": self.chk_auto_inst.isChecked(),
            "auto_delete_packages": self.chk_del_pkg.isChecked(),
        }

    def _reset_to_recommended(self) -> None:
        self._apply_to_controls(dict(DEFAULT_SETTINGS))
        self._refresh_cache_stats()

    def _on_accept(self) -> None:
        cfg = self.collect_settings()

        for label, p_str in (
            ("Download-Ordner", cfg["download_dir"]),
            ("Sicherungsordner", cfg["backup_dir"]),
        ):
            if not p_str:
                continue
            try:
                Path(p_str).mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                QMessageBox.warning(
                    self,
                    "Ungültiger Ordnerpfad",
                    f"Der angegebene {label} konnte nicht erstellt oder geöffnet werden:\n{p_str}\n\nFehler: {exc}",
                )
                return

        want_wu_block = self.chk_block_wu_drivers.isChecked()
        if want_wu_block != self._initial_wu_block:
            ok_pol, msg_pol = set_wu_driver_block_status(want_wu_block, audit_db=self.audit_db)
            if not ok_pol:
                self.chk_block_wu_drivers.setChecked(self._initial_wu_block)
                QMessageBox.warning(self, "Windows-Update-Richtlinie", msg_pol)
            else:
                self._initial_wu_block = want_wu_block

        self._settings = cfg
        if self._pending_clear_all:
            self.audit_db.clear_ignored_updates()
        else:
            for k in self._pending_unignore_keys:
                self.audit_db.unignore_update(k)
        save_app_settings(self.audit_db, self._settings)
        self._stop_update_worker()
        self.accept()
