"""Schlanke Ansicht für Export, Berichte & Sicherheitsprotokoll (2 klare Reiter, 100 % Deutsch)."""

from __future__ import annotations

import os
from datetime import datetime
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

from treibwerk.config import get_data_root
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

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._all_audit_events: list[AuditEvent] = []
        self._visible_audit_events: list[AuditEvent] = []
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
        v_title = QLabel("Portabler Datenspeicher & letzte Sicherungen")
        v_title.setProperty("role", "section")
        v_hdr.addWidget(v_title)

        data_root_str = str(get_data_root())
        self.lbl_data_path = ElidedLabel(data_root_str)
        self.lbl_data_path.setProperty("role", "muted")
        self.lbl_data_path.setToolTip(data_root_str)
        v_hdr.addWidget(self.lbl_data_path, 1)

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

        self.tbl_backups = QTableWidget(0, 4)
        self.tbl_backups.setHorizontalHeaderLabels(["Zeitpunkt", "Typ", "OEM / Version", "Bezeichnung"])
        self.tbl_backups.verticalHeader().setVisible(False)
        self.tbl_backups.setAlternatingRowColors(True)
        self.tbl_backups.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_backups.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_backups.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl_backups.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_backups.setWordWrap(False)
        bhdr = self.tbl_backups.horizontalHeader()
        bhdr.setStretchLastSection(True)
        bhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.tbl_backups.setColumnWidth(0, 135)
        bhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.tbl_backups.setColumnWidth(1, 115)
        bhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.tbl_backups.setColumnWidth(2, 185)
        bhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.tbl_backups.setVisible(False)
        v_lay.addWidget(self.tbl_backups, 1)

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
        has_backups = len(recent) > 0
        self.lbl_backups_empty.setVisible(not has_backups)
        self.tbl_backups.setVisible(has_backups)
        self.tbl_backups.setRowCount(len(recent))
        for r, entry in enumerate(recent):
            oem_ver = f"{entry.published_inf or '-'} · v{entry.driver_version or '-'}"
            ts_fmt = _format_timestamp_de(entry.created_at)
            typ_de = _BACKUP_TYPE_DE.get((entry.backup_type or "").upper(), "Sicherung")
            self.tbl_backups.setItem(r, 0, QTableWidgetItem(ts_fmt))
            self.tbl_backups.setItem(r, 1, QTableWidgetItem(typ_de))
            self.tbl_backups.setItem(r, 2, QTableWidgetItem(oem_ver))
            it_lbl = QTableWidgetItem(entry.label)
            it_lbl.setToolTip(format_tooltip([entry.label, f"Erstellt: {ts_fmt}", f"Paket: {oem_ver}"]))
            self.tbl_backups.setItem(r, 3, it_lbl)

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

    def set_audit_events(self, events: list[AuditEvent]) -> None:
        self._all_audit_events = list(events)
        self._render_audit_table()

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
