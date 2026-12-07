"""Schlanke Ansicht für Export, Berichte & Sicherheitsprotokoll (2 klare Reiter, 100 % Deutsch)."""

from __future__ import annotations

import csv
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from treibwerk.config import get_class_display_name_de, get_data_root
from treibwerk.core.driver_history import DriverChangeEntry, SnapshotDiffResult
from treibwerk.core.scanner import SystemInventory
from treibwerk.models import (
    AuditEvent,
    BackupEntry,
    CleanupAssessment,
    SystemHealthReport,
)
from treibwerk.ui.theme import ElidedLabel, StatCard, format_tooltip, get_palette, make_section_header

_AUDIT_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("ALLE", "Alle Kategorien"),
    ("SCAN", "Systemscan"),
    ("VERIFY", "WHQL-Prüfung"),
    ("INSTALL", "Installation"),
    ("ROLLBACK", "Wiederherstellung"),
    ("BACKUP", "Sicherung"),
    ("CLEANUP", "Bereinigung"),
    ("TOOLS", "Werkzeuge"),
    ("APP_UPDATE", "App-Update"),
    ("SYSTEM", "System"),
)

_AUDIT_CAT_DE: dict[str, str] = dict(_AUDIT_CATEGORIES)

_AUDIT_SEV_DE: dict[str, str] = {
    "SUCCESS": "Erfolg",
    "WARNING": "Warnung",
    "ERROR": "Fehler",
    "INFO": "Hinweis",
}

_BACKUP_TYPE_DE: dict[str, str] = {
    "PRE_INSTALL_AUTO": "Vor Update",
    "SINGLE_DRIVER": "Einzeltreiber",
    "FULL_SYSTEM": "Vollsicherung",
    "QUARANTINE": "Quarantäne",
    "INBOX_FALLBACK": "Inbox-Rückfall",
}


def _format_timestamp_de(ts: str) -> str:
    """Formatiert ISO-Zeitstempel ('2026-12-07T13:24:22') nach '07.12.2026, 13:24'."""
    raw = (ts or "").strip()
    if not raw:
        return "-"
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(raw[:19], fmt)
            return dt.strftime("%d.%m.%Y") if fmt == "%Y-%m-%d" else dt.strftime("%d.%m.%Y, %H:%M")
        except ValueError:
            continue
    return raw


class BackupView(QWidget):
    """Schlanke Ansicht für Offline-Netzwerktreiber-Export, Berichte und Sicherheitsprotokoll."""

    request_export_network = pyqtSignal(str)
    request_export_html = pyqtSignal()
    request_export_json = pyqtSignal()
    request_filter_audit = pyqtSignal(str)
    request_rollback_backup = pyqtSignal(object)   # BackupEntry
    request_verify_backup = pyqtSignal(object)     # BackupEntry
    request_delete_backup = pyqtSignal(object)     # BackupEntry
    request_manual_backup = pyqtSignal()
    request_save_snapshot = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._all_audit_events: list[AuditEvent] = []
        self._visible_audit_events: list[AuditEvent] = []
        self._visible_backups: list[BackupEntry] = []
        self._snapshot_diff: Optional[SnapshotDiffResult] = None
        self._visible_history: list[DriverChangeEntry] = []
        self._busy: bool = False
        self._theme_mode: str = "dark"

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 14, 20, 12)
        root.setSpacing(10)

        root.addWidget(
            make_section_header(
                "Sicherung & Protokoll",
                "Offline-Netzwerktreiber-Export, Systemberichte (HTML/JSON) und Sicherheitsprotokoll.",
            )
        )

        self.tabs = QTabWidget()
        root.addWidget(self.tabs, 1)

        # --- Tab 1: Export & Berichte ---
        t1 = QWidget()
        t1_lay = QVBoxLayout(t1)
        t1_lay.setContentsMargins(12, 10, 12, 10)
        t1_lay.setSpacing(10)

        stats_row = QHBoxLayout()
        stats_row.setSpacing(10)
        self.card_sys = StatCard("System-Status", "-", "Noch kein Scan")
        self.card_backups = StatCard("Treiber-Sicherungen", "0", "Noch keine Sicherungen")
        self.card_audit = StatCard("Sicherheitsprotokoll", "0", "Keine Einträge")
        for sc in (self.card_sys, self.card_backups, self.card_audit):
            stats_row.addWidget(sc, 1)
        t1_lay.addLayout(stats_row)

        exp_row = QHBoxLayout()
        exp_row.setSpacing(12)
        exp_row.addWidget(
            self._make_card(
                "Offline-Netzwerktreiber exportieren",
                "Sichert alle aktiven LAN-/WLAN-Treiber inklusive Install_Network_Drivers.bat auf einen USB-Stick oder Ordner für eine Windows-Neuinstallation.",
                [("Netzwerktreiber exportieren...", self._pick_net_folder, "primary")],
            ),
            1,
        )
        exp_row.addWidget(
            self._make_card(
                "System- & WHQL-Bericht exportieren",
                "Erstellt einen vollständigen HTML- oder JSON-Bericht über Hardware, WHQL-Status, Treiberprüfungen und Bereinigungsanalyse.",
                [
                    ("HTML-Bericht speichern", self.request_export_html.emit, "primary"),
                    ("JSON speichern", self.request_export_json.emit, ""),
                ],
            ),
            1,
        )
        t1_lay.addLayout(exp_row)

        # Portabler Datenspeicher & letzte Sicherungen
        vault_card = QFrame()
        vault_card.setObjectName("Card")
        v_lay = QVBoxLayout(vault_card)
        v_lay.setContentsMargins(16, 12, 16, 12)
        v_lay.setSpacing(8)

        v_hdr = QHBoxLayout()
        v_hdr.setSpacing(10)
        v_title = QLabel("Treiber-Rollback & Sicherungs-Tresor")
        v_title.setProperty("role", "section")
        v_hdr.addWidget(v_title)

        data_root_str = str(get_data_root())
        self.lbl_data_path = ElidedLabel(data_root_str)
        self.lbl_data_path.setProperty("role", "muted")
        self.lbl_data_path.setToolTip(data_root_str)
        v_hdr.addWidget(self.lbl_data_path, 1)

        self.btn_manual_backup = QPushButton("Aktiven Treiber sichern...")
        self.btn_manual_backup.setToolTip("Erstellt manuell eine SHA-256-verifizierte Sicherung eines installierten OEM-Treibers")
        self.btn_manual_backup.clicked.connect(self.request_manual_backup.emit)
        v_hdr.addWidget(self.btn_manual_backup)

        btn_open_data = QPushButton("Ordner öffnen")
        btn_open_data.clicked.connect(self._open_data_folder)
        v_hdr.addWidget(btn_open_data)
        v_lay.addLayout(v_hdr)

        self.lbl_backups_empty = QLabel(
            "Noch keine Treiber-Sicherungen vorhanden — vor jeder Treiberinstallation wird automatisch eine Sicherung erstellt."
        )
        self.lbl_backups_empty.setProperty("role", "muted")
        self.lbl_backups_empty.setWordWrap(True)
        self.lbl_backups_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_backups_empty.setStyleSheet("padding: 18px;")
        v_lay.addWidget(self.lbl_backups_empty)

        self.tbl_backups = QTableWidget(0, 6)
        self.tbl_backups.setHorizontalHeaderLabels(
            ["Zeitpunkt", "Typ", "Vorheriger Treiber", "Ersetzt durch", "Gerät", "Status"]
        )
        self.tbl_backups.verticalHeader().setVisible(False)
        self.tbl_backups.setAlternatingRowColors(True)
        self.tbl_backups.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_backups.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_backups.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl_backups.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_backups.setWordWrap(False)
        bhdr = self.tbl_backups.horizontalHeader()
        bhdr.setStretchLastSection(False)
        bhdr.setMinimumSectionSize(56)
        bhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.tbl_backups.setColumnWidth(0, 116)
        bhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.tbl_backups.setColumnWidth(1, 88)
        bhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.tbl_backups.setColumnWidth(2, 145)
        bhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.tbl_backups.setColumnWidth(3, 135)
        bhdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        bhdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.tbl_backups.setColumnWidth(5, 92)
        self.tbl_backups.itemSelectionChanged.connect(self._update_backup_action_state)
        self.tbl_backups.cellDoubleClicked.connect(self._on_backup_double_clicked)
        self.tbl_backups.setVisible(False)
        v_lay.addWidget(self.tbl_backups, 1)

        act_row = QHBoxLayout()
        act_row.setSpacing(8)
        self.btn_rollback_backup = QPushButton("Treiber zurücksetzen")
        self.btn_rollback_backup.setProperty("variant", "warning")
        self.btn_rollback_backup.setEnabled(False)
        self.btn_rollback_backup.setToolTip(
            "Deinstalliert den fehlerhaften aktuellen Treiber und installiert den gesicherten vorherigen Treiber direkt wieder."
        )
        self.btn_rollback_backup.clicked.connect(self._emit_rollback_selected)
        act_row.addWidget(self.btn_rollback_backup)

        self.btn_verify_backup = QPushButton("SHA-256")
        self.btn_verify_backup.setToolTip("Prüft die SHA-256-Integrität aller gesicherten Dateien")
        self.btn_verify_backup.setEnabled(False)
        self.btn_verify_backup.clicked.connect(self._emit_verify_selected)
        act_row.addWidget(self.btn_verify_backup)

        self.btn_open_backup_dir = QPushButton("Ordner")
        self.btn_open_backup_dir.setToolTip("Öffnet den Sicherungsordner im Windows Explorer")
        self.btn_open_backup_dir.setEnabled(False)
        self.btn_open_backup_dir.clicked.connect(self._open_selected_backup_dir)
        act_row.addWidget(self.btn_open_backup_dir)

        self.btn_delete_backup = QPushButton("Löschen")
        self.btn_delete_backup.setProperty("variant", "ghost")
        self.btn_delete_backup.setEnabled(False)
        self.btn_delete_backup.clicked.connect(self._emit_delete_selected)
        act_row.addWidget(self.btn_delete_backup)

        act_row.addStretch(1)
        v_lay.addLayout(act_row)

        self.lbl_backup_status = ElidedLabel("")
        self.lbl_backup_status.setProperty("role", "muted")
        self.lbl_backup_status.setVisible(False)
        v_lay.addWidget(self.lbl_backup_status)

        t1_lay.addWidget(vault_card, 1)
        self.tabs.addTab(t1, "Export && Berichte")

        # --- Tab 2: Persistentes Sicherheitsprotokoll ---
        t2 = QWidget()
        t2_lay = QVBoxLayout(t2)
        t2_lay.setContentsMargins(12, 12, 12, 12)
        t2_lay.setSpacing(8)

        aud_hdr = QHBoxLayout()
        aud_hdr.setSpacing(8)
        lbl_a = QLabel("Aktivitäts- & Sicherheitsprotokoll")
        lbl_a.setProperty("role", "section")
        aud_hdr.addWidget(lbl_a)
        aud_hdr.addStretch(1)

        self.inp_audit_search = QLineEdit()
        self.inp_audit_search.setPlaceholderText("Protokoll durchsuchen...")
        self.inp_audit_search.setClearButtonEnabled(True)
        self.inp_audit_search.setMinimumWidth(170)
        self.inp_audit_search.setMaximumWidth(240)
        self.inp_audit_search.textChanged.connect(self._render_audit_table)
        aud_hdr.addWidget(self.inp_audit_search)

        aud_hdr.addWidget(QLabel("Kategorie:"))
        self.cmb_cat = QComboBox()
        self.cmb_cat.setMinimumWidth(155)
        for cat_key, cat_lbl in _AUDIT_CATEGORIES:
            self.cmb_cat.addItem(cat_lbl, cat_key)
        self.cmb_cat.currentIndexChanged.connect(
            lambda _idx: self.request_filter_audit.emit(self.selected_audit_category())
        )
        aud_hdr.addWidget(self.cmb_cat)

        self.btn_export_audit_csv = QPushButton("CSV exportieren")
        self.btn_export_audit_csv.setToolTip("Exportiert die aktuell angezeigten Protokolleinträge als CSV-Datei")
        self.btn_export_audit_csv.clicked.connect(self._export_audit_csv)
        aud_hdr.addWidget(self.btn_export_audit_csv)
        t2_lay.addLayout(aud_hdr)

        self.tbl_audit = QTableWidget(0, 6)
        self.tbl_audit.setHorizontalHeaderLabels(["Zeitpunkt", "Kategorie", "Stufe", "Aktion", "Ziel", "Details"])
        self.tbl_audit.verticalHeader().setVisible(False)
        self.tbl_audit.setAlternatingRowColors(True)
        self.tbl_audit.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_audit.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_audit.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl_audit.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_audit.setWordWrap(False)

        ahdr = self.tbl_audit.horizontalHeader()
        ahdr.setStretchLastSection(True)
        ahdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.tbl_audit.setColumnWidth(0, 118)
        ahdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.tbl_audit.setColumnWidth(1, 102)
        ahdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.tbl_audit.setColumnWidth(2, 68)
        ahdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.tbl_audit.setColumnWidth(3, 175)
        ahdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.tbl_audit.setColumnWidth(4, 115)
        ahdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.tbl_audit.currentCellChanged.connect(self._on_audit_row_changed)
        t2_lay.addWidget(self.tbl_audit, 1)

        detail_card = QFrame()
        detail_card.setObjectName("BannerInfo")
        d_lay = QHBoxLayout(detail_card)
        d_lay.setContentsMargins(12, 8, 12, 8)
        self.lbl_audit_detail = QLabel("Eintrag auswählen, um vollständige Details anzuzeigen.")
        self.lbl_audit_detail.setProperty("role", "muted")
        self.lbl_audit_detail.setWordWrap(True)
        self.lbl_audit_detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        d_lay.addWidget(self.lbl_audit_detail, 1)
        t2_lay.addWidget(detail_card)

        self.tabs.addTab(t2, "Sicherheitsprotokoll")
        self.tabs.addTab(self._build_history_tab(), "Treiber-Verlauf")

    def selected_audit_category(self) -> str:
        return str(self.cmb_cat.currentData() or "ALLE")

    def _make_card(self, title: str, desc: str, buttons: list[tuple[str, object, str]]) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(6)
        t = QLabel(title)
        t.setProperty("role", "section")
        lay.addWidget(t)
        d = QLabel(desc)
        d.setProperty("role", "muted")
        d.setWordWrap(True)
        lay.addWidget(d)
        lay.addStretch(1)
        row = QHBoxLayout()
        for txt, cb, var in buttons:
            b = QPushButton(txt)
            if var:
                b.setProperty("variant", var)
            b.clicked.connect(cb)
            row.addWidget(b)
        row.addStretch()
        lay.addLayout(row)
        return card

    def _pick_net_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Zielordner für Offline-Netzwerktreiber wählen")
        if folder:
            self.request_export_network.emit(folder)

    def update_overview(
        self,
        backups: list[BackupEntry],
        audit_count: int,
        last_event_time: str = "",
    ) -> None:
        self.card_backups.set_data(
            str(len(backups)),
            "Vor-Update-Sicherungen" if backups else "Noch keine Sicherungen",
        )
        ts_last = _format_timestamp_de(last_event_time) if last_event_time else ""
        self.card_audit.set_data(
            str(audit_count),
            f"Zuletzt: {ts_last}" if ts_last else "Keine Einträge",
        )

        recent = backups[:25]
        self._visible_backups = list(recent)
        has_backups = len(recent) > 0
        self.lbl_backups_empty.setVisible(not has_backups)
        self.tbl_backups.setVisible(has_backups)
        self.tbl_backups.setRowCount(len(recent))
        pal = get_palette(self._theme_mode)
        for r, entry in enumerate(recent):
            oem_ver = f"{entry.published_inf or '-'} · v{entry.driver_version or '-'}"
            repl_parts: list[str] = []
            if entry.replaced_by_infs:
                repl_parts.append(", ".join(entry.replaced_by_infs))
            if entry.replaced_by_version:
                repl_parts.append(f"v{entry.replaced_by_version}")
            repl_txt = " · ".join(repl_parts) if repl_parts else "-"

            ts_fmt = _format_timestamp_de(entry.created_at)
            typ_de = _BACKUP_TYPE_DE.get((entry.backup_type or "").upper(), "Sicherung")

            is_inbox_fb = (entry.backup_type or "").upper() == "INBOX_FALLBACK"
            dir_exists = bool(entry.backup_path) and Path(entry.backup_path).is_dir()
            if entry.restored_at:
                status_txt = "Zurückgesetzt"
                status_col = pal["ok"]
            elif is_inbox_fb or dir_exists:
                status_txt = "Bereit"
                status_col = pal["cyan"]
            else:
                status_txt = "Ordner fehlt"
                status_col = pal["danger"]

            status_tip = (
                f"Zurückgesetzt am {_format_timestamp_de(entry.restored_at)}"
                if entry.restored_at
                else status_txt
            )
            tip = format_tooltip([
                entry.label,
                f"Erstellt: {ts_fmt}",
                f"Vorheriger Treiber: {oem_ver}",
                f"Ersetzt durch: {repl_txt}",
                f"Status: {status_tip}",
            ])

            it_ts = QTableWidgetItem(ts_fmt)
            it_ts.setToolTip(tip)
            it_typ = QTableWidgetItem(typ_de)
            it_typ.setToolTip(tip)
            it_prev = QTableWidgetItem(oem_ver)
            it_prev.setToolTip(tip)
            it_repl = QTableWidgetItem(repl_txt)
            it_repl.setToolTip(tip)
            it_lbl = QTableWidgetItem(entry.device_name or entry.label)
            it_lbl.setToolTip(tip)
            it_stat = QTableWidgetItem(status_txt)
            it_stat.setForeground(QColor(status_col))
            f_b = it_stat.font()
            f_b.setBold(True)
            it_stat.setFont(f_b)
            it_stat.setToolTip(tip)

            self.tbl_backups.setItem(r, 0, it_ts)
            self.tbl_backups.setItem(r, 1, it_typ)
            self.tbl_backups.setItem(r, 2, it_prev)
            self.tbl_backups.setItem(r, 3, it_repl)
            self.tbl_backups.setItem(r, 4, it_lbl)
            self.tbl_backups.setItem(r, 5, it_stat)

        if has_backups and self.tbl_backups.currentRow() < 0:
            self.tbl_backups.selectRow(0)
        self._update_backup_action_state()

    def selected_backup(self) -> Optional[BackupEntry]:
        row = self.tbl_backups.currentRow()
        if 0 <= row < len(self._visible_backups):
            return self._visible_backups[row]
        return None

    def set_busy(self, busy: bool, msg: str = "") -> None:
        self._busy = bool(busy)
        self.btn_manual_backup.setEnabled(not self._busy)
        if msg:
            self.lbl_backup_status.setText(msg)
            self.lbl_backup_status.setVisible(True)
        elif not self._busy:
            self.lbl_backup_status.setText("")
            self.lbl_backup_status.setVisible(False)
        self._update_backup_action_state()

    def _update_backup_action_state(self) -> None:
        entry = self.selected_backup()
        has_sel = entry is not None and not self._busy
        is_inbox_fb = bool(entry and (entry.backup_type or "").upper() == "INBOX_FALLBACK")
        has_dir = bool(entry and entry.backup_path and Path(entry.backup_path).is_dir())
        self.btn_rollback_backup.setEnabled(has_sel and (is_inbox_fb or has_dir))
        self.btn_verify_backup.setEnabled(has_sel and not is_inbox_fb)
        self.btn_open_backup_dir.setEnabled(has_sel and has_dir)
        self.btn_delete_backup.setEnabled(has_sel)

    def _emit_rollback_selected(self) -> None:
        entry = self.selected_backup()
        if entry is not None:
            self.request_rollback_backup.emit(entry)

    def _on_backup_double_clicked(self, _row: int, _col: int) -> None:
        if self.btn_rollback_backup.isEnabled():
            self._emit_rollback_selected()

    def _emit_verify_selected(self) -> None:
        entry = self.selected_backup()
        if entry is not None:
            self.request_verify_backup.emit(entry)

    def _emit_delete_selected(self) -> None:
        entry = self.selected_backup()
        if entry is not None:
            self.request_delete_backup.emit(entry)

    def _open_selected_backup_dir(self) -> None:
        entry = self.selected_backup()
        if entry is None or not entry.backup_path:
            return
        try:
            os.startfile(entry.backup_path)
        except OSError as exc:
            QMessageBox.warning(self, "Ordner öffnen fehlgeschlagen", f"Sicherungsordner konnte nicht geöffnet werden:\n{exc}")

    def _export_audit_csv(self) -> None:
        if not self._visible_audit_events:
            QMessageBox.information(self, "CSV-Export", "Keine Protokolleinträge zum Exportieren vorhanden.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Sicherheitsprotokoll als CSV speichern",
            str(get_data_root() / "reports" / "treibwerk_sicherheitsprotokoll.csv"),
            "CSV-Dateien (*.csv);;Alle Dateien (*.*)",
        )
        if not path:
            return
        try:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            with open(path, "w", encoding="utf-8-sig", newline="") as fh:
                writer = csv.writer(fh, delimiter=";")
                writer.writerow(["Zeitpunkt", "Kategorie", "Stufe", "Aktion", "Ziel", "Details"])
                for ev in self._visible_audit_events:
                    writer.writerow([
                        _format_timestamp_de(ev.timestamp),
                        _AUDIT_CAT_DE.get((ev.category or "").upper(), ev.category or "-"),
                        _AUDIT_SEV_DE.get((ev.severity or "").upper(), ev.severity or "-"),
                        ev.action,
                        ev.target,
                        ev.details,
                    ])
            QMessageBox.information(self, "CSV-Export abgeschlossen", f"Protokoll gespeichert unter:\n{path}")
        except OSError as exc:
            QMessageBox.warning(self, "CSV-Export fehlgeschlagen", f"Datei konnte nicht gespeichert werden:\n{exc}")

    def update_system_state(
        self,
        inventory: Optional[SystemInventory],
        health: Optional[SystemHealthReport],
        assessments: list[CleanupAssessment],
    ) -> None:
        if not inventory or not health:
            return
        cleanable = sum(1 for a in assessments if a.eligible_for_cleanup and not a.hard_locked)
        self._last_health_score = health.health_score
        pal = get_palette(self._theme_mode)
        score_col = pal["ok"] if health.health_score >= 85 else (pal["warn"] if health.health_score >= 60 else pal["danger"])
        self.card_sys.lbl_value.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {score_col};")
        self.card_sys.set_data(
            f"{health.health_score}/100",
            f"{len(inventory.connected_devices)} Geräte · {cleanable} bereinigbar",
        )

    def _open_data_folder(self) -> None:
        try:
            os.startfile(str(get_data_root()))
        except OSError as exc:
            QMessageBox.warning(self, "Ordner öffnen fehlgeschlagen", f"Daten-Ordner konnte nicht geöffnet werden:\n{exc}")

    def set_theme_mode(self, mode: str) -> None:
        self._theme_mode = "light" if mode == "light" else "dark"
        last_score = getattr(self, "_last_health_score", None)
        if last_score is not None:
            pal = get_palette(self._theme_mode)
            score_col = pal["ok"] if last_score >= 85 else (pal["warn"] if last_score >= 60 else pal["danger"])
            self.card_sys.lbl_value.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {score_col};")
        self._render_audit_table()
        self._render_history_table()

    def _build_history_tab(self) -> QWidget:
        t3 = QWidget()
        t3_lay = QVBoxLayout(t3)
        t3_lay.setContentsMargins(12, 12, 12, 12)
        t3_lay.setSpacing(8)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        lbl_h = QLabel("Treiber-Verlauf (Snapshot-Vergleich)")
        lbl_h.setProperty("role", "section")
        hdr.addWidget(lbl_h)
        hdr.addStretch(1)

        hdr.addWidget(QLabel("Filter:"))
        self.cmb_history_filter = QComboBox()
        self.cmb_history_filter.setMinimumWidth(190)
        self.cmb_history_filter.addItem("Alle Änderungen", "ALL")
        self.cmb_history_filter.addItem("Nur Treiberwechsel", "SWAPS")
        self.cmb_history_filter.addItem("Nur Extern / Windows Update", "EXTERNAL")
        self.cmb_history_filter.currentIndexChanged.connect(self._render_history_table)
        hdr.addWidget(self.cmb_history_filter)

        self.btn_save_snapshot = QPushButton("Snapshot speichern")
        self.btn_save_snapshot.setToolTip("Speichert den aktuellen Geräte- & Treiberstand als Vergleichspunkt")
        self.btn_save_snapshot.setEnabled(False)
        self.btn_save_snapshot.clicked.connect(self.request_save_snapshot.emit)
        hdr.addWidget(self.btn_save_snapshot)
        t3_lay.addLayout(hdr)

        info_box = QFrame()
        info_box.setObjectName("BannerInfo")
        ib_lay = QHBoxLayout(info_box)
        ib_lay.setContentsMargins(12, 8, 12, 8)
        self.lbl_history_summary = QLabel(
            "Noch keine zwei Systemscans vorhanden — ab dem zweiten Scan zeigt Treibwerk automatisch, "
            "welche Treiber durch Treibwerk oder Windows Update verändert wurden."
        )
        self.lbl_history_summary.setProperty("role", "muted")
        self.lbl_history_summary.setWordWrap(True)
        ib_lay.addWidget(self.lbl_history_summary, 1)
        t3_lay.addWidget(info_box)

        self.tbl_history = QTableWidget(0, 6)
        self.tbl_history.setHorizontalHeaderLabels(
            ["Änderung", "Gerät", "Vorher", "Aktuell", "Quelle", "Kategorie"]
        )
        self.tbl_history.verticalHeader().setVisible(False)
        self.tbl_history.setAlternatingRowColors(True)
        self.tbl_history.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_history.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_history.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl_history.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_history.setWordWrap(False)
        hhdr = self.tbl_history.horizontalHeader()
        hhdr.setMinimumSectionSize(60)
        hhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.tbl_history.setColumnWidth(0, 104)
        hhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.tbl_history.setColumnWidth(2, 130)
        hhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.tbl_history.setColumnWidth(3, 130)
        hhdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.tbl_history.setColumnWidth(4, 156)
        hhdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        self.tbl_history.setColumnWidth(5, 112)
        t3_lay.addWidget(self.tbl_history, 1)
        return t3

    def set_snapshot_diff(
        self,
        diff: Optional[SnapshotDiffResult],
        *,
        snapshot_count: int = 0,
        can_save_snapshot: bool = False,
    ) -> None:
        self._snapshot_diff = diff
        self.btn_save_snapshot.setEnabled(bool(can_save_snapshot))
        if diff is None or not diff.has_previous_snapshot:
            if snapshot_count == 1:
                self.lbl_history_summary.setText(
                    f"Erster Basis-Snapshot gespeichert ({_format_timestamp_de(diff.current_timestamp) if diff else '-'}) — "
                    "beim nächsten Systemscan werden Änderungen durch Windows Update oder Treibwerk hier aufgelistet."
                )
            else:
                self.lbl_history_summary.setText(
                    "Noch keine System-Snapshots vorhanden — führen Sie einen Systemscan durch, um den Treiber-Verlauf zu starten."
                )
        else:
            prev_de = _format_timestamp_de(diff.previous_timestamp)
            curr_de = _format_timestamp_de(diff.current_timestamp)
            if not diff.changes:
                self.lbl_history_summary.setText(
                    f"Keine Treiberänderungen seit dem letzten Snapshot ({prev_de} → {curr_de})."
                )
            else:
                self.lbl_history_summary.setText(
                    f"Vergleich {prev_de} → {curr_de}: {len(diff.changes)} Änderung(en) erkannt "
                    f"({diff.driver_swap_count} Treiberwechsel, {diff.external_change_count} extern / Windows Update)."
                )
        self._render_history_table()

    def _render_history_table(self) -> None:
        diff = self._snapshot_diff
        if diff is None or not diff.has_previous_snapshot:
            self._visible_history = []
            self.tbl_history.setRowCount(0)
            return

        flt = str(self.cmb_history_filter.currentData() or "ALL")
        rows: list[DriverChangeEntry] = []
        for c in diff.changes:
            if flt == "SWAPS" and c.change_type not in ("UPDATED", "DOWNGRADED", "CHANGED"):
                continue
            if flt == "EXTERNAL" and c.origin == "Treibwerk":
                continue
            rows.append(c)

        self._visible_history = rows
        self.tbl_history.setRowCount(len(rows))
        pal = get_palette(self._theme_mode)
        type_meta = {
            "UPDATED": ("Aktualisiert", pal["ok"]),
            "DOWNGRADED": ("Downgrade", pal["warn"]),
            "CHANGED": ("Gewechselt", pal["cyan"]),
            "ADDED": ("Neu erkannt", pal["accent"]),
            "REMOVED": ("Entfernt", pal["danger"]),
        }
        for r, chg in enumerate(rows):
            lbl_type, col_hex = type_meta.get(chg.change_type, (chg.change_type, pal["text_sec"]))
            old_txt = (
                f"{chg.old_driver} · v{chg.old_version}"
                if (chg.old_driver and chg.old_version)
                else (f"v{chg.old_version}" if chg.old_version else (chg.old_driver or "-"))
            )
            new_txt = (
                f"{chg.new_driver} · v{chg.new_version}"
                if (chg.new_driver and chg.new_version)
                else (f"v{chg.new_version}" if chg.new_version else (chg.new_driver or "-"))
            )
            cls_de = get_class_display_name_de(chg.class_name, default="Sonstige")
            tip = format_tooltip([
                f"{chg.device_name} ({cls_de})",
                f"Änderung: {lbl_type}",
                f"Vorher: {old_txt}",
                f"Aktuell: {new_txt}",
                f"Quelle: {chg.origin}",
                f"Instanz: {chg.instance_id}",
            ])

            it_t = QTableWidgetItem(lbl_type)
            it_t.setForeground(QColor(col_hex))
            f_b = it_t.font()
            f_b.setBold(True)
            it_t.setFont(f_b)
            it_t.setToolTip(tip)

            it_d = QTableWidgetItem(chg.device_name)
            it_d.setToolTip(tip)
            it_o = QTableWidgetItem(old_txt)
            it_o.setToolTip(tip)
            it_n = QTableWidgetItem(new_txt)
            it_n.setToolTip(tip)
            it_src = QTableWidgetItem(chg.origin)
            it_src.setForeground(QColor(pal["cyan"] if chg.origin == "Treibwerk" else pal["warn"]))
            it_src.setToolTip(tip)
            it_cls = QTableWidgetItem(cls_de)
            it_cls.setToolTip(tip)

            self.tbl_history.setItem(r, 0, it_t)
            self.tbl_history.setItem(r, 1, it_d)
            self.tbl_history.setItem(r, 2, it_o)
            self.tbl_history.setItem(r, 3, it_n)
            self.tbl_history.setItem(r, 4, it_src)
            self.tbl_history.setItem(r, 5, it_cls)

    def set_audit_events(self, events: list[AuditEvent]) -> None:
        self._all_audit_events = list(events)
        self._render_audit_table()
        self._render_history_table()

    def _build_history_tab(self) -> QWidget:
        t3 = QWidget()
        t3_lay = QVBoxLayout(t3)
        t3_lay.setContentsMargins(12, 12, 12, 12)
        t3_lay.setSpacing(8)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        lbl_h = QLabel("Treiber-Verlauf (Snapshot-Vergleich)")
        lbl_h.setProperty("role", "section")
        hdr.addWidget(lbl_h)
        hdr.addStretch(1)

        hdr.addWidget(QLabel("Filter:"))
        self.cmb_history_filter = QComboBox()
        self.cmb_history_filter.setMinimumWidth(190)
        self.cmb_history_filter.addItem("Alle Änderungen", "ALL")
        self.cmb_history_filter.addItem("Nur Treiberwechsel", "SWAPS")
        self.cmb_history_filter.addItem("Nur Extern / Windows Update", "EXTERNAL")
        self.cmb_history_filter.currentIndexChanged.connect(self._render_history_table)
        hdr.addWidget(self.cmb_history_filter)

        self.btn_save_snapshot = QPushButton("Snapshot speichern")
        self.btn_save_snapshot.setToolTip("Speichert den aktuellen Geräte- & Treiberstand als Vergleichspunkt")
        self.btn_save_snapshot.setEnabled(False)
        self.btn_save_snapshot.clicked.connect(self.request_save_snapshot.emit)
        hdr.addWidget(self.btn_save_snapshot)
        t3_lay.addLayout(hdr)

        info_box = QFrame()
        info_box.setObjectName("BannerInfo")
        ib_lay = QHBoxLayout(info_box)
        ib_lay.setContentsMargins(12, 8, 12, 8)
        self.lbl_history_summary = QLabel(
            "Noch keine zwei Systemscans vorhanden — ab dem zweiten Scan zeigt Treibwerk automatisch, "
            "welche Treiber durch Treibwerk oder Windows Update verändert wurden."
        )
        self.lbl_history_summary.setProperty("role", "muted")
        self.lbl_history_summary.setWordWrap(True)
        ib_lay.addWidget(self.lbl_history_summary, 1)
        t3_lay.addWidget(info_box)

        self.tbl_history = QTableWidget(0, 6)
        self.tbl_history.setHorizontalHeaderLabels(
            ["Änderung", "Gerät", "Vorher", "Aktuell", "Quelle", "Kategorie"]
        )
        self.tbl_history.verticalHeader().setVisible(False)
        self.tbl_history.setAlternatingRowColors(True)
        self.tbl_history.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_history.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_history.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl_history.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_history.setWordWrap(False)
        hhdr = self.tbl_history.horizontalHeader()
        hhdr.setMinimumSectionSize(60)
        hhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.tbl_history.setColumnWidth(0, 104)
        hhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.tbl_history.setColumnWidth(2, 130)
        hhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.tbl_history.setColumnWidth(3, 130)
        hhdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.tbl_history.setColumnWidth(4, 156)
        hhdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        self.tbl_history.setColumnWidth(5, 112)
        t3_lay.addWidget(self.tbl_history, 1)
        return t3

    def set_snapshot_diff(
        self,
        diff: Optional[SnapshotDiffResult],
        *,
        snapshot_count: int = 0,
        can_save_snapshot: bool = False,
    ) -> None:
        self._snapshot_diff = diff
        self.btn_save_snapshot.setEnabled(bool(can_save_snapshot))
        if diff is None or not diff.has_previous_snapshot:
            if snapshot_count == 1:
                self.lbl_history_summary.setText(
                    f"Erster Basis-Snapshot gespeichert ({_format_timestamp_de(diff.current_timestamp) if diff else '-'}) — "
                    "beim nächsten Systemscan werden Änderungen durch Windows Update oder Treibwerk hier aufgelistet."
                )
            else:
                self.lbl_history_summary.setText(
                    "Noch keine System-Snapshots vorhanden — führen Sie einen Systemscan durch, um den Treiber-Verlauf zu starten."
                )
        else:
            prev_de = _format_timestamp_de(diff.previous_timestamp)
            curr_de = _format_timestamp_de(diff.current_timestamp)
            if not diff.changes:
                self.lbl_history_summary.setText(
                    f"Keine Treiberänderungen seit dem letzten Snapshot ({prev_de} → {curr_de})."
                )
            else:
                self.lbl_history_summary.setText(
                    f"Vergleich {prev_de} → {curr_de}: {len(diff.changes)} Änderung(en) erkannt "
                    f"({diff.driver_swap_count} Treiberwechsel, {diff.external_change_count} extern / Windows Update)."
                )
        self._render_history_table()

    def _render_history_table(self) -> None:
        diff = self._snapshot_diff
        if diff is None or not diff.has_previous_snapshot:
            self._visible_history = []
            self.tbl_history.setRowCount(0)
            return

        flt = str(self.cmb_history_filter.currentData() or "ALL")
        rows: list[DriverChangeEntry] = []
        for c in diff.changes:
            if flt == "SWAPS" and c.change_type not in ("UPDATED", "DOWNGRADED", "CHANGED"):
                continue
            if flt == "EXTERNAL" and c.origin == "Treibwerk":
                continue
            rows.append(c)

        self._visible_history = rows
        self.tbl_history.setRowCount(len(rows))
        pal = get_palette(self._theme_mode)
        type_meta = {
            "UPDATED": ("Aktualisiert", pal["ok"]),
            "DOWNGRADED": ("Downgrade", pal["warn"]),
            "CHANGED": ("Gewechselt", pal["cyan"]),
            "ADDED": ("Neu erkannt", pal["accent"]),
            "REMOVED": ("Entfernt", pal["danger"]),
        }
        for r, chg in enumerate(rows):
            lbl_type, col_hex = type_meta.get(chg.change_type, (chg.change_type, pal["text_sec"]))
            old_txt = (
                f"{chg.old_driver} · v{chg.old_version}"
                if (chg.old_driver and chg.old_version)
                else (f"v{chg.old_version}" if chg.old_version else (chg.old_driver or "-"))
            )
            new_txt = (
                f"{chg.new_driver} · v{chg.new_version}"
                if (chg.new_driver and chg.new_version)
                else (f"v{chg.new_version}" if chg.new_version else (chg.new_driver or "-"))
            )
            cls_de = get_class_display_name_de(chg.class_name, default="Sonstige")
            tip = format_tooltip([
                f"{chg.device_name} ({cls_de})",
                f"Änderung: {lbl_type}",
                f"Vorher: {old_txt}",
                f"Aktuell: {new_txt}",
                f"Quelle: {chg.origin}",
                f"Instanz: {chg.instance_id}",
            ])

            it_t = QTableWidgetItem(lbl_type)
            it_t.setForeground(QColor(col_hex))
            f_b = it_t.font()
            f_b.setBold(True)
            it_t.setFont(f_b)
            it_t.setToolTip(tip)

            it_d = QTableWidgetItem(chg.device_name)
            it_d.setToolTip(tip)
            it_o = QTableWidgetItem(old_txt)
            it_o.setToolTip(tip)
            it_n = QTableWidgetItem(new_txt)
            it_n.setToolTip(tip)
            it_src = QTableWidgetItem(chg.origin)
            it_src.setForeground(QColor(pal["cyan"] if chg.origin == "Treibwerk" else pal["warn"]))
            it_src.setToolTip(tip)
            it_cls = QTableWidgetItem(cls_de)
            it_cls.setToolTip(tip)

            self.tbl_history.setItem(r, 0, it_t)
            self.tbl_history.setItem(r, 1, it_d)
            self.tbl_history.setItem(r, 2, it_o)
            self.tbl_history.setItem(r, 3, it_n)
            self.tbl_history.setItem(r, 4, it_src)
            self.tbl_history.setItem(r, 5, it_cls)

    def _render_audit_table(self) -> None:
        q = self.inp_audit_search.text().strip().lower()
        visible: list[AuditEvent] = []
        for ev in self._all_audit_events:
            cat_de = _AUDIT_CAT_DE.get((ev.category or "").upper(), ev.category)
            sev_de = _AUDIT_SEV_DE.get((ev.severity or "").upper(), ev.severity)
            if q:
                blob = f"{ev.timestamp} {ev.category} {cat_de} {sev_de} {ev.action} {ev.target} {ev.details}".lower()
                if q not in blob:
                    continue
            visible.append(ev)

        self._visible_audit_events = visible
        self.tbl_audit.setRowCount(len(visible))

        pal = get_palette(self._theme_mode)
        sev_col = {
            "SUCCESS": QColor(pal["ok"]),
            "WARNING": QColor(pal["warn"]),
            "ERROR": QColor(pal["danger"]),
            "INFO": QColor(pal["text_sec"]),
        }
        for r, ev in enumerate(visible):
            ts_de = _format_timestamp_de(ev.timestamp)
            cat_de = _AUDIT_CAT_DE.get((ev.category or "").upper(), ev.category or "-")
            sev_up = (ev.severity or "").upper()
            sev_de = _AUDIT_SEV_DE.get(sev_up, ev.severity or "-")

            tip = format_tooltip([
                f"{ts_de} · {cat_de} ({sev_de})",
                f"Aktion: {ev.action}",
                f"Ziel: {ev.target}",
                f"Details: {ev.details}",
            ])

            it_ts = QTableWidgetItem(ts_de)
            it_ts.setToolTip(tip)
            it_cat = QTableWidgetItem(cat_de)
            it_cat.setToolTip(tip)
            it_s = QTableWidgetItem(sev_de)
            it_s.setForeground(sev_col.get(sev_up, QColor("#7E8696")))
            f_bold = it_s.font()
            f_bold.setBold(True)
            it_s.setFont(f_bold)
            it_s.setToolTip(tip)
            it_act = QTableWidgetItem(ev.action)
            it_act.setToolTip(tip)
            it_tgt = QTableWidgetItem(ev.target)
            it_tgt.setToolTip(tip)
            it_det = QTableWidgetItem(ev.details)
            it_det.setToolTip(tip)

            self.tbl_audit.setItem(r, 0, it_ts)
            self.tbl_audit.setItem(r, 1, it_cat)
            self.tbl_audit.setItem(r, 2, it_s)
            self.tbl_audit.setItem(r, 3, it_act)
            self.tbl_audit.setItem(r, 4, it_tgt)
            self.tbl_audit.setItem(r, 5, it_det)

        if visible:
            self.tbl_audit.selectRow(0)
            self._show_audit_detail(0)
        else:
            self.lbl_audit_detail.setText("Keine passenden Einträge im Sicherheitsprotokoll vorhanden.")

    def _on_audit_row_changed(self, row: int, _col: int, _prev_r: int, _prev_c: int) -> None:
        self._show_audit_detail(row)

    def _show_audit_detail(self, row: int) -> None:
        if 0 <= row < len(self._visible_audit_events):
            ev = self._visible_audit_events[row]
            ts_de = _format_timestamp_de(ev.timestamp)
            cat_de = _AUDIT_CAT_DE.get((ev.category or "").upper(), ev.category or "-")
            sev_de = _AUDIT_SEV_DE.get((ev.severity or "").upper(), ev.severity or "-")
            parts = [f"{ts_de} · {cat_de} ({sev_de}) — {ev.action}"]
            if ev.target:
                parts.append(f"Ziel: {ev.target}")
            if ev.details:
                parts.append(ev.details)
            self.lbl_audit_detail.setText("  |  ".join(parts))
