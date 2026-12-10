"""Moderne Werkzeuge-Ansicht: Symmetrisches 3x3-Kartenraster & 5 funktionale Diagnose-Unterseiten."""

from __future__ import annotations

from typing import Optional

from PyQt6.QtCore import QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from treibwerk.config import CM_PROBLEM_CODES_DE, get_class_display_name_de
from treibwerk.core.hardware_id_resolver import format_device_with_hardware_hint
from treibwerk.core.game_components import GameComponentInfo
from treibwerk.core.monitor_color import MonitorColorInfo
from treibwerk.core.scanner import SystemInventory
from treibwerk.core.wu_driver_policy import get_wu_driver_block_status
from treibwerk.models import CleanupAssessment, DeviceInfo, SystemHealthReport, format_bytes_de
from treibwerk.ui.theme import StatCard, create_category_pixmap, create_tool_tile_pixmap, detect_icon_vendor, format_tooltip, get_palette


class _ToolTileFrame(QFrame):
    """Klickbare Werkzeug-Karte im modernen Fluent-Design."""

    clicked = pyqtSignal()

    def __init__(
        self,
        kind: str,
        title: str,
        desc: str = "",
        tooltip: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.kind = kind
        self.setObjectName("ToolTile")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(100)
        if tooltip or desc:
            self.setToolTip(tooltip or desc)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(8)

        top = QHBoxLayout()
        top.setSpacing(10)
        self.lbl_icon = QLabel()
        self.lbl_icon.setFixedSize(40, 40)
        top.addWidget(self.lbl_icon)

        self.lbl_title = QLabel(title)
        self.lbl_title.setWordWrap(True)
        self.lbl_title.setStyleSheet("font-size: 13px; font-weight: 700;")
        top.addWidget(self.lbl_title, 1)
        lay.addLayout(top)

        self.lbl_desc = QLabel(desc)
        self.lbl_desc.setProperty("role", "muted")
        self.lbl_desc.setWordWrap(True)
        self.lbl_desc.setStyleSheet("font-size: 11px;")
        lay.addWidget(self.lbl_desc, 1)

        self.update_icon(dark_mode=True)

    def update_icon(self, dark_mode: bool = True) -> None:
        self.lbl_icon.setPixmap(create_tool_tile_pixmap(self.kind, size=40, dark_mode=dark_mode))

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.pos()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)


class ToolsView(QWidget):
    """Werkzeuge-Übersicht: 9 symmetrische Kacheln + 5 funktionale Unterseiten."""

    request_refresh_components = pyqtSignal()
    request_install_component = pyqtSignal(object)   # GameComponentInfo
    request_install_all_missing_components = pyqtSignal()
    request_rescan_hardware = pyqtSignal()
    request_restart_audio = pyqtSignal()
    request_flush_network = pyqtSignal()
    request_fix_resolution = pyqtSignal()
    request_export_network = pyqtSignal(str)
    request_install_local_inf = pyqtSignal(str)
    request_export_html = pyqtSignal()
    request_export_json = pyqtSignal()
    request_refresh_monitors = pyqtSignal()
    request_apply_edid_profile = pyqtSignal(object)
    request_apply_all_edid_profiles = pyqtSignal()
    request_import_color_profile = pyqtSignal(object, str)
    request_reset_color_profile = pyqtSignal(object)
    request_open_color_cpl = pyqtSignal()
    navigate_to = pyqtSignal(int)

    def __init__(
        self,
        cleaner_view: Optional[QWidget] = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.cleaner_view = cleaner_view
        self._components: list[GameComponentInfo] = []
        self._comp_buttons: list[QPushButton] = []
        self._comp_busy: bool = False
        self._last_problem_devices: list[DeviceInfo] = []
        self._last_incompatible_rows: list[dict[str, str]] = []
        self._monitors_color: list[MonitorColorInfo] = []
        self._monitors_busy: bool = False
        self._tiles: list[_ToolTileFrame] = []
        self._theme_mode: str = "dark"

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 14, 20, 14)
        root.setSpacing(10)

        self.tools_stack = QStackedWidget()
        root.addWidget(self.tools_stack, 1)

        # Seite 0: Symmetrisches 3x3-Werkzeuge-Raster
        self.tools_stack.addWidget(self._build_grid_page())
        # Seite 1: Spiel-Laufzeiten & DLLs
        self.tools_stack.addWidget(self._build_components_page())
        # Seite 2: Geräte-Diagnose
        self.tools_stack.addWidget(self._build_problems_page())
        # Seite 3: Inkompatible Treiber
        self.tools_stack.addWidget(self._build_incompatible_page())
        # Seite 4: Offline-Treiberpaket
        self.tools_stack.addWidget(self._build_offline_page())
        # Seite 5: Systeminformationen
        self.tools_stack.addWidget(self._build_sysinfo_page())
        # Seite 6: Anzeige & Farbprofile
        self.tools_stack.addWidget(self._build_display_color_page())

        # Kompatibilitäts-Tabelle für Ignorierte Treiber (auch über SettingsDialog verwaltbar)
        self.tbl_ignored = QTableWidget(0, 5)
        self.tbl_ignored.setVisible(False)

        self.tools_stack.setCurrentIndex(0)
        self.refresh_wu_policy_badge()

    def _make_section_label(self, text: str) -> QWidget:
        w = QWidget()
        lay = QHBoxLayout(w)
        lay.setContentsMargins(0, 4, 0, 4)
        lay.setSpacing(8)
        bar = QFrame()
        bar.setFixedSize(3, 16)
        bar.setStyleSheet("background-color: #3B82F6; border-radius: 1px;")
        lay.addWidget(bar)
        lbl = QLabel(text)
        lbl.setStyleSheet("font-size: 13px; font-weight: 700;")
        lay.addWidget(lbl)
        lay.addStretch()
        return w

    def _make_subpage_header(self, title: str, subtitle: str = "") -> QWidget:
        w = QWidget()
        lay = QHBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 8)
        lay.setSpacing(12)

        btn_back = QPushButton("← Zurück zu Werkzeuge")
        btn_back.clicked.connect(lambda: self.open_subpage(0))
        lay.addWidget(btn_back)

        txt_col = QVBoxLayout()
        txt_col.setSpacing(1)
        t = QLabel(title)
        t.setProperty("role", "title")
        txt_col.addWidget(t)
        if subtitle:
            s = QLabel(subtitle)
            s.setProperty("role", "muted")
            s.setWordWrap(True)
            txt_col.addWidget(s)
        lay.addLayout(txt_col, 1)
        return w

    def _add_tile(self, tile: _ToolTileFrame, on_click) -> _ToolTileFrame:
        tile.clicked.connect(on_click)
        self._tiles.append(tile)
        return tile

    def _build_grid_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        hdr = QLabel("Werkzeuge & Diagnose")
        hdr.setProperty("role", "title")
        lay.addWidget(hdr)

        # --- Sektion 1: System-Diagnose & Reparatur (6 Kacheln, 2x3) ---
        lay.addWidget(self._make_section_label("System-Diagnose & Reparatur"))

        diag_grid = QGridLayout()
        diag_grid.setSpacing(12)

        diag_tiles = (
            (_ToolTileFrame("device_err", "Geräte-Diagnose", "PnP-Fehlercodes prüfen & Geräte neu einlesen"), lambda: self.open_subpage(2)),
            (_ToolTileFrame("incompatible", "Inkompatible Treiber", "Fehlende WHQL-Signaturen & Konflikte erkennen"), lambda: self.open_subpage(3)),
            (_ToolTileFrame("audio", "Audiodienst neu starten", "Windows-Audiosrv sauber neu initialisieren"), self.request_restart_audio.emit),
            (_ToolTileFrame("network", "Netzwerk & DNS leeren", "DNS-Resolver-Cache per ipconfig /flushdns leeren"), self.request_flush_network.emit),
            (_ToolTileFrame("resolution", "Anzeige & Farbprofile", "Monitor-Farbprofile (EDID/ICC), Auflösung & Anzeigemenü"), self._open_display_color_page),
            (_ToolTileFrame("sysinfo", "Systeminformationen", "Hardware, HVCI, Secure Boot & Berichte anzeigen"), lambda: self.open_subpage(5)),
        )
        for idx, (tile, cb) in enumerate(diag_tiles):
            self._add_tile(tile, cb)
            r, c = divmod(idx, 3)
            diag_grid.addWidget(tile, r, c)
            diag_grid.setColumnStretch(c, 1)
        lay.addLayout(diag_grid)

        # --- Sektion 2: Treiber- & Gaming-Werkzeuge (3 Kacheln, 1x3) ---
        lay.addWidget(self._make_section_label("Treiber- & Gaming-Werkzeuge"))

        drv_grid = QGridLayout()
        drv_grid.setSpacing(12)

        t_dll = self._add_tile(
            _ToolTileFrame("game_dll", "Spiel-Laufzeiten & DLLs", "Visual C++, DirectX, .NET, Vulkan & OpenAL prüfen"),
            lambda: self.open_subpage(1),
        )
        t_offline = self._add_tile(
            _ToolTileFrame("offline", "Offline-Treiberpaket", "Netzwerktreiber exportieren oder .inf installieren"),
            lambda: self.open_subpage(4),
        )
        self.tile_clean = self._add_tile(
            _ToolTileFrame("clean_invalid", "DriverStore bereinigen", "Alte & getrennte OEM-Treiberpakete entfernen"),
            lambda: self.navigate_to.emit(1),
        )
        for c, tile in enumerate((t_dll, t_offline, self.tile_clean)):
            drv_grid.addWidget(tile, 0, c)
            drv_grid.setColumnStretch(c, 1)
        lay.addLayout(drv_grid)

        lay.addStretch(1)
        return page

    def _build_components_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        lay.addWidget(
            self._make_subpage_header(
                "Fehlende Spiel-DLLs & Laufzeiten",
                "Offizielle Laufzeiten & Codecs (VC++ 2005–2026, DirectX, .NET 6–10, Java, WebView2, XNA, OpenAL, PhysX & K-Lite).",
            )
        )

        c_hdr = QHBoxLayout()
        self.lbl_comp_summary = QLabel("Prüfe installierte Laufzeitkomponenten...")
        self.lbl_comp_summary.setProperty("role", "muted")
        self.lbl_comp_summary.setWordWrap(True)
        c_hdr.addWidget(self.lbl_comp_summary, 1)

        self.btn_install_all_missing = QPushButton("Alle fehlenden installieren")
        self.btn_install_all_missing.setProperty("variant", "primary")
        self.btn_install_all_missing.setEnabled(False)
        self.btn_install_all_missing.clicked.connect(self.request_install_all_missing_components.emit)
        c_hdr.addWidget(self.btn_install_all_missing)

        self.btn_recheck = QPushButton("Status neu prüfen")
        self.btn_recheck.clicked.connect(self.request_refresh_components.emit)
        c_hdr.addWidget(self.btn_recheck)
        lay.addLayout(c_hdr)

        self.tbl_components = QTableWidget(0, 5)
        self.tbl_components.setHorizontalHeaderLabels(
            ["Komponente", "Status", "Version / Info", "Beschreibung", "Aktion"]
        )
        self.tbl_components.verticalHeader().setVisible(False)
        self.tbl_components.setAlternatingRowColors(True)
        self.tbl_components.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_components.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_components.setWordWrap(False)
        chdr = self.tbl_components.horizontalHeader()
        chdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.tbl_components.setColumnWidth(0, 285)
        chdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        chdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.tbl_components.setColumnWidth(2, 130)
        chdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        chdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.tbl_components.setColumnWidth(4, 140)
        lay.addWidget(self.tbl_components, 1)
        return w

    def _build_problems_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(
            self._make_subpage_header(
                "Gerätefehler beheben",
                "Plug & Play-Neuerkennung (pnputil /scan-devices) und erkannte Gerätefehler.",
            )
        )

        top = QHBoxLayout()
        self.lbl_prob_hdr = QLabel("Erkannte Gerätefehler (nach Systemscan): 0")
        self.lbl_prob_hdr.setProperty("role", "section")
        top.addWidget(self.lbl_prob_hdr, 1)

        btn_scan_pnp = QPushButton("Hardware neu scannen (PnP)")
        btn_scan_pnp.setProperty("variant", "primary")
        btn_scan_pnp.clicked.connect(self.request_rescan_hardware.emit)
        top.addWidget(btn_scan_pnp)
        lay.addLayout(top)

        self.tbl_problems = QTableWidget(0, 4)
        self.tbl_problems.setHorizontalHeaderLabels(["Gerät", "Kategorie", "Fehlercode", "Diagnose & Empfehlung"])
        self.tbl_problems.verticalHeader().setVisible(False)
        self.tbl_problems.setAlternatingRowColors(True)
        self.tbl_problems.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        phdr = self.tbl_problems.horizontalHeader()
        phdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        for col in (0, 1, 2):
            phdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        lay.addWidget(self.tbl_problems, 1)
        return w

    def _build_incompatible_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(
            self._make_subpage_header(
                "Inkompatible Treiber prüfen",
                "Erkennt Geräte mit Fehlercodes oder fehlendem WHQL-/Signaturhinweis.",
            )
        )

        self.lbl_incomp_info = QLabel("Bitte Systemscan unter „Updates“ ausführen, um Treiber zu analysieren.")
        self.lbl_incomp_info.setProperty("role", "muted")
        lay.addWidget(self.lbl_incomp_info)

        self.tbl_incompatible = QTableWidget(0, 5)
        self.tbl_incompatible.setHorizontalHeaderLabels(["Gerät", "Klasse", "Version", "Problem", "Empfehlung"])
        self.tbl_incompatible.verticalHeader().setVisible(False)
        self.tbl_incompatible.setAlternatingRowColors(True)
        self.tbl_incompatible.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        ih = self.tbl_incompatible.horizontalHeader()
        ih.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        for col in (0, 1, 2, 3):
            ih.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        lay.addWidget(self.tbl_incompatible, 1)
        return w

    def _build_offline_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        lay.addWidget(
            self._make_subpage_header(
                "Offline-Treiberpaket",
                "Netzwerktreiber für Offline-Installation exportieren oder ein lokales .inf-Paket installieren.",
            )
        )

        c1 = QFrame()
        c1.setObjectName("Card")
        c1_lay = QVBoxLayout(c1)
        c1_lay.setContentsMargins(16, 12, 16, 12)
        c1_lay.setSpacing(6)
        t1 = QLabel("1. Offline-Netzwerktreiber exportieren")
        t1.setProperty("role", "section")
        c1_lay.addWidget(t1)
        d1 = QLabel("Exportiert alle LAN-/WLAN-Treiber inklusive Install_Network_Drivers.bat in einen Zielordner.")
        d1.setProperty("role", "muted")
        d1.setWordWrap(True)
        c1_lay.addWidget(d1)
        b1 = QPushButton("Netzwerktreiber exportieren...")
        b1.setProperty("variant", "primary")
        b1.clicked.connect(self._pick_export_folder)
        c1_lay.addWidget(b1, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(c1)

        c2 = QFrame()
        c2.setObjectName("Card")
        c2_lay = QVBoxLayout(c2)
        c2_lay.setContentsMargins(16, 12, 16, 12)
        c2_lay.setSpacing(6)
        t2 = QLabel("2. Lokales Treiberpaket (.inf) offline installieren")
        t2.setProperty("role", "section")
        c2_lay.addWidget(t2)
        d2 = QLabel("Installiert eine ausgewählte .inf-Datei direkt über Windows pnputil /add-driver /install.")
        d2.setProperty("role", "muted")
        d2.setWordWrap(True)
        c2_lay.addWidget(d2)
        b2 = QPushButton("Lokale .inf-Datei auswählen && installieren...")
        b2.clicked.connect(self._pick_local_inf)
        c2_lay.addWidget(b2, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(c2)

        lay.addStretch(1)
        return w

    def _build_sysinfo_page(self) -> QWidget:
        outer = QWidget()
        outer_lay = QVBoxLayout(outer)
        outer_lay.setContentsMargins(0, 0, 0, 0)
        outer_lay.setSpacing(10)
        outer_lay.addWidget(
            self._make_subpage_header(
                "Systeminformationen",
                "Übersicht über Hardware, Windows-Sicherheit (HVCI / Secure Boot) und Berichte.",
            )
        )

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        w = QWidget()
        w.setObjectName("ScrollContent")
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 6, 0)
        lay.setSpacing(10)
        scroll.setWidget(w)
        outer_lay.addWidget(scroll, 1)

        self._sysinfo_plaintext = ""

        # Hinweis-Banner vor dem ersten Scan
        self.sysinfo_empty_banner = QFrame()
        self.sysinfo_empty_banner.setObjectName("BannerInfo")
        eb_lay = QHBoxLayout(self.sysinfo_empty_banner)
        eb_lay.setContentsMargins(14, 10, 14, 10)
        eb_lbl = QLabel(
            "Noch kein Systemscan durchgeführt — klicken Sie unter „Updates“ auf „System scannen“, "
            "um Hardware- und Sicherheitsdaten auszulesen."
        )
        eb_lbl.setProperty("role", "muted")
        eb_lbl.setWordWrap(True)
        eb_lay.addWidget(eb_lbl)
        lay.addWidget(self.sysinfo_empty_banner)

        # 1. KPI-Zeile (4 StatCards)
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        self.sc_score = StatCard("System-Score", "-", "Noch nicht gescannt")
        self.sc_ram = StatCard("Arbeitsspeicher", "-", "-")
        self.sc_devices = StatCard("Geräte", "-", "Angeschlossen / getrennt")
        self.sc_driverstore = StatCard("DriverStore", "-", "OEM-Pakete")
        for sc in (self.sc_score, self.sc_ram, self.sc_devices, self.sc_driverstore):
            kpi_row.addWidget(sc, 1)
        lay.addLayout(kpi_row)

        # 2. Zweispaltige Detail-Karten: Hardware (3) + Sicherheit (2)
        cols_row = QHBoxLayout()
        cols_row.setSpacing(12)

        hw_card = QFrame()
        hw_card.setObjectName("Card")
        hw_lay = QVBoxLayout(hw_card)
        hw_lay.setContentsMargins(16, 14, 16, 14)
        hw_lay.setSpacing(10)

        hw_hdr = QLabel("Hardware & Betriebssystem")
        hw_hdr.setProperty("role", "section")
        hw_lay.addWidget(hw_hdr)

        hw_div = QFrame()
        hw_div.setObjectName("SidebarDivider")
        hw_lay.addWidget(hw_div)

        def _make_hw_row(label_txt: str, icon_cls: str) -> tuple[QLabel, QLabel]:
            r_lay = QHBoxLayout()
            r_lay.setSpacing(10)
            ic_lbl = QLabel()
            ic_lbl.setFixedSize(26, 26)
            ic_lbl.setPixmap(create_category_pixmap(icon_cls, 24))
            r_lay.addWidget(ic_lbl, 0, Qt.AlignmentFlag.AlignTop)

            k_lbl = QLabel(label_txt)
            k_lbl.setProperty("role", "muted")
            k_lbl.setFixedWidth(150)
            k_lbl.setStyleSheet("font-size: 12px;")
            r_lay.addWidget(k_lbl, 0, Qt.AlignmentFlag.AlignTop)

            v_lbl = QLabel("-")
            v_lbl.setWordWrap(True)
            v_lbl.setStyleSheet("font-size: 13px; font-weight: 600;")
            v_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            r_lay.addWidget(v_lbl, 1)
            hw_lay.addLayout(r_lay)
            return ic_lbl, v_lbl

        self.ic_si_os, self.lbl_si_os = _make_hw_row("Betriebssystem", "System")
        self.ic_si_cpu, self.lbl_si_cpu = _make_hw_row("Prozessor (CPU)", "System")
        self.ic_si_mb, self.lbl_si_mb = _make_hw_row("Mainboard", "System")
        self.ic_si_gpu, self.lbl_si_gpu = _make_hw_row("Grafikkarte(n)", "Display")
        self.ic_si_ram, self.lbl_si_ram = _make_hw_row("Arbeitsspeicher", "SCSIAdapter")
        hw_lay.addStretch(1)
        cols_row.addWidget(hw_card, 3)

        sec_card = QFrame()
        sec_card.setObjectName("Card")
        sec_lay = QVBoxLayout(sec_card)
        sec_lay.setContentsMargins(16, 14, 16, 14)
        sec_lay.setSpacing(10)

        sec_hdr = QLabel("Windows-Sicherheit & Status")
        sec_hdr.setProperty("role", "section")
        sec_lay.addWidget(sec_hdr)

        sec_div = QFrame()
        sec_div.setObjectName("SidebarDivider")
        sec_lay.addWidget(sec_div)

        def _make_sec_row(label_txt: str) -> QLabel:
            r_lay = QHBoxLayout()
            r_lay.setSpacing(10)
            k_lbl = QLabel(label_txt)
            k_lbl.setProperty("role", "muted")
            k_lbl.setStyleSheet("font-size: 12px;")
            r_lay.addWidget(k_lbl, 1)

            b_lbl = QLabel("-")
            b_lbl.setProperty("badge", "muted")
            b_lbl.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            r_lay.addWidget(b_lbl, 0)
            sec_lay.addLayout(r_lay)
            return b_lbl

        self.badge_si_hvci = _make_sec_row("HVCI-Schutz")
        self.badge_si_sb = _make_sec_row("Secure Boot")
        self.badge_si_testsign = _make_sec_row("Test-Signatur")
        self.badge_si_problems = _make_sec_row("Gerätefehler")
        self.badge_si_restore = _make_sec_row("Systemschutz")
        self.badge_si_wu_drv = _make_sec_row("WU-Treiber-Schutz")
        sec_lay.addStretch(1)
        cols_row.addWidget(sec_card, 2)
        lay.addLayout(cols_row)

        # 2b. GPU-, Gaming- & Plattform-Status (rBAR, HAGS, WDDM, TPM)
        gpu_card = QFrame()
        gpu_card.setObjectName("Card")
        g_lay = QVBoxLayout(gpu_card)
        g_lay.setContentsMargins(16, 12, 16, 12)
        g_lay.setSpacing(10)

        g_hdr = QLabel("GPU-, Gaming- & Plattform-Status")
        g_hdr.setProperty("role", "section")
        g_lay.addWidget(g_hdr)

        g_div = QFrame()
        g_div.setObjectName("SidebarDivider")
        g_lay.addWidget(g_div)

        def _make_gpu_badge_col(label_txt: str) -> QLabel:
            col = QVBoxLayout()
            col.setSpacing(4)
            k_lbl = QLabel(label_txt)
            k_lbl.setProperty("role", "muted")
            k_lbl.setStyleSheet("font-size: 11px;")
            col.addWidget(k_lbl)

            b_lbl = QLabel("-")
            b_lbl.setProperty("badge", "muted")
            b_lbl.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            col.addWidget(b_lbl, 0, Qt.AlignmentFlag.AlignLeft)
            g_grid.addLayout(col, 1)
            return b_lbl

        g_grid = QHBoxLayout()
        g_grid.setSpacing(14)
        self.badge_si_rbar = _make_gpu_badge_col("Resizable BAR / SAM")
        self.badge_si_hags = _make_gpu_badge_col("GPU-Planung (HAGS)")
        self.badge_si_wddm = _make_gpu_badge_col("WDDM-Treiber")
        self.badge_si_tpm = _make_gpu_badge_col("TPM-Sicherheitschip")
        g_lay.addLayout(g_grid)
        lay.addWidget(gpu_card)

        # 3. Export- & Kopierleiste
        act_card = QFrame()
        act_card.setObjectName("Card")
        act_lay = QHBoxLayout(act_card)
        act_lay.setContentsMargins(14, 10, 14, 10)
        act_lay.setSpacing(8)

        act_hint = QLabel("Bericht speichern oder kopieren")
        act_hint.setProperty("role", "muted")
        act_hint.setWordWrap(True)
        act_lay.addWidget(act_hint, 1)

        self.btn_copy_sysinfo = QPushButton("Kopieren")
        self.btn_copy_sysinfo.setEnabled(False)
        self.btn_copy_sysinfo.clicked.connect(self._copy_sysinfo_to_clipboard)
        act_lay.addWidget(self.btn_copy_sysinfo)

        btn_json = QPushButton("JSON-Bericht")
        btn_json.clicked.connect(self.request_export_json.emit)
        act_lay.addWidget(btn_json)

        btn_html = QPushButton("HTML-Bericht")
        btn_html.setProperty("variant", "primary")
        btn_html.clicked.connect(self.request_export_html.emit)
        act_lay.addWidget(btn_html)
        lay.addWidget(act_card)

        lay.addStretch(1)
        return outer

    @staticmethod
    def _set_badge(lbl: QLabel, text: str, kind: str) -> None:
        lbl.setText(text)
        if lbl.property("badge") != kind:
            lbl.setProperty("badge", kind)
            st = lbl.style()
            if st is not None:
                st.unpolish(lbl)
                st.polish(lbl)

    def _copy_sysinfo_to_clipboard(self) -> None:
        if not self._sysinfo_plaintext:
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._sysinfo_plaintext)
        self.btn_copy_sysinfo.setText("Kopiert ✓")
        timer = getattr(self, "_copy_reset_timer", None)
        if timer is None:
            timer = QTimer(self.btn_copy_sysinfo)
            timer.setSingleShot(True)
            timer.timeout.connect(lambda: self.btn_copy_sysinfo.setText("Kopieren"))
            self._copy_reset_timer = timer
        timer.start(1600)

    def _pick_export_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Zielordner für Offline-Netzwerktreiber wählen")
        if folder:
            self.request_export_network.emit(folder)

    def _pick_local_inf(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Lokales Treiberpaket (.inf) wählen", "", "INF-Dateien (*.inf)")
        if path:
            self.request_install_local_inf.emit(path)

    def open_subpage(self, index: int) -> None:
        if 0 <= index < self.tools_stack.count():
            self.tools_stack.setCurrentIndex(index)

    def refresh_wu_policy_badge(self) -> bool:
        blocked = get_wu_driver_block_status()
        self._set_badge(
            self.badge_si_wu_drv,
            "Aktiv" if blocked else "Aus (Standard)",
            "whql" if blocked else "muted",
        )
        return blocked

    def set_theme_mode(self, mode: str) -> None:
        self._theme_mode = "light" if mode == "light" else "dark"
        dark = self._theme_mode != "light"
        for tile in self._tiles:
            tile.update_icon(dark_mode=dark)
        pal = get_palette(self._theme_mode)
        last_score = getattr(self, "_last_health_score", None)
        if last_score is not None:
            score_col = pal["ok"] if last_score >= 85 else (pal["warn"] if last_score >= 60 else pal["danger"])
            self.sc_score.lbl_value.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {score_col};")
        if self._components:
            self.set_components(self._components)
        if self._last_problem_devices:
            self.set_problem_devices(self._last_problem_devices)
        if self._last_incompatible_rows:
            self.set_incompatible_drivers(self._last_incompatible_rows)
        if self._monitors_color:
            self.set_monitors_color_info(self._monitors_color)

    def set_components_busy(self, busy: bool, status_text: str = "") -> None:
        self._comp_busy = bool(busy)
        self.btn_recheck.setEnabled(not self._comp_busy)
        missing_installable = [c for c in self._components if not c.installed and (c.winget_id or c.download_url)]
        self.btn_install_all_missing.setEnabled((not self._comp_busy) and bool(missing_installable))
        for btn in self._comp_buttons:
            btn.setEnabled(not self._comp_busy)
        if status_text:
            self.lbl_comp_summary.setText(status_text)
        elif not self._comp_busy and self._components:
            installed_cnt = sum(1 for c in self._components if c.installed)
            self.lbl_comp_summary.setText(f"{installed_cnt} von {len(self._components)} Runtimes installiert.")

    def set_components(self, components: list[GameComponentInfo]) -> None:
        self._components = list(components)
        self._comp_buttons.clear()
        pal = get_palette(self._theme_mode)
        installed_cnt = sum(1 for c in self._components if c.installed)
        missing_installable = [c for c in self._components if not c.installed and (c.winget_id or c.download_url)]
        if not self._comp_busy:
            self.lbl_comp_summary.setText(
                f"{installed_cnt} von {len(self._components)} Runtimes installiert."
            )
        if missing_installable:
            self.btn_install_all_missing.setText(
                f"Alle fehlenden installieren ({len(missing_installable)})"
            )
            self.btn_install_all_missing.setEnabled(not self._comp_busy)
        else:
            self.btn_install_all_missing.setText("Alle Runtimes installiert")
            self.btn_install_all_missing.setEnabled(False)
        self.btn_recheck.setEnabled(not self._comp_busy)
        self.tbl_components.setRowCount(len(self._components))
        for r, comp in enumerate(self._components):
            it_name = QTableWidgetItem(comp.name)
            it_name.setToolTip(comp.name)
            self.tbl_components.setItem(r, 0, it_name)

            it_st = QTableWidgetItem(comp.status_text)
            it_st.setForeground(QColor(pal["ok"]) if comp.installed else QColor(pal["warn"]))
            self.tbl_components.setItem(r, 1, it_st)

            ver_txt = comp.installed_version or "-"
            it_ver = QTableWidgetItem(ver_txt)
            it_ver.setToolTip(ver_txt)
            self.tbl_components.setItem(r, 2, it_ver)

            it_desc = QTableWidgetItem(comp.description)
            it_desc.setToolTip(comp.description)
            self.tbl_components.setItem(r, 3, it_desc)

            can_install = bool(comp.winget_id or comp.download_url)
            if can_install:
                btn = QPushButton("Neu installieren" if comp.installed else "Installieren")
                if comp.installed:
                    btn.setToolTip("Erneut prüfen / reparieren")
                else:
                    btn.setProperty("variant", "primary")
                btn.setStyleSheet("padding: 4px 10px;")
                btn.setEnabled(not self._comp_busy)
                btn.clicked.connect(lambda _ch=False, item=comp: self.request_install_component.emit(item))
                self._comp_buttons.append(btn)

                cell_w = QWidget()
                cell_lay = QHBoxLayout(cell_w)
                cell_lay.setContentsMargins(6, 4, 6, 4)
                cell_lay.addWidget(btn)
                self.tbl_components.setCellWidget(r, 4, cell_w)
            else:
                it_auto = QTableWidgetItem("Über Treiber")
                it_auto.setForeground(QColor(pal["text_sec"]))
                self.tbl_components.setItem(r, 4, it_auto)
            self.tbl_components.setRowHeight(r, 44)

    def set_problem_devices(self, problem_devices: list[DeviceInfo]) -> None:
        self._last_problem_devices = list(problem_devices)
        pal = get_palette(self._theme_mode)
        self.lbl_prob_hdr.setText(f"Erkannte Gerätefehler (nach Systemscan): {len(problem_devices)}")
        self.tbl_problems.setRowCount(len(problem_devices))
        for r, dev in enumerate(problem_devices):
            cls_de = get_class_display_name_de(dev.class_name, default="-")
            code_title, code_desc = CM_PROBLEM_CODES_DE.get(
                dev.problem_code,
                (f"Code {dev.problem_code}", "Geräteproblem erkannt."),
            )
            disp_name = format_device_with_hardware_hint(dev.description, dev.resolved_hardware_hint)
            it_name = QTableWidgetItem(disp_name)
            tip_parts = [disp_name]
            if dev.hardware_ids:
                tip_parts.append(f"Hardware-ID: {dev.hardware_ids[0]}")
            if dev.instance_id:
                tip_parts.append(f"Instanz: {dev.instance_id}")
            it_name.setToolTip(format_tooltip(tip_parts))
            self.tbl_problems.setItem(r, 0, it_name)
            self.tbl_problems.setItem(r, 1, QTableWidgetItem(cls_de))
            it_c = QTableWidgetItem(code_title)
            it_c.setForeground(QColor(pal["danger"]))
            self.tbl_problems.setItem(r, 2, it_c)
            if dev.problem_code == 28 and dev.resolved_hardware_hint:
                code_desc = f"{code_desc} ({dev.resolved_hardware_hint})"
            it_d = QTableWidgetItem(code_desc)
            it_d.setToolTip(code_desc)
            self.tbl_problems.setItem(r, 3, it_d)

    def set_incompatible_drivers(self, rows: list[dict[str, str]]) -> None:
        self._last_incompatible_rows = list(rows)
        pal = get_palette(self._theme_mode)
        self.lbl_incomp_info.setText(
            f"{len(rows)} auffällige(r) oder nicht-WHQL-geprüfte(r) Treiber gefunden."
            if rows
            else "Keine inkompatiblen Treiber oder Fehlercodes gefunden."
        )
        self.tbl_incompatible.setRowCount(len(rows))
        for r, item in enumerate(rows):
            self.tbl_incompatible.setItem(r, 0, QTableWidgetItem(item.get("name", "-")))
            raw_cls = item.get("class", "-")
            cls_de = get_class_display_name_de(raw_cls) if raw_cls and raw_cls != "-" else "-"
            self.tbl_incompatible.setItem(r, 1, QTableWidgetItem(cls_de))
            self.tbl_incompatible.setItem(r, 2, QTableWidgetItem(item.get("version", "-")))
            it_iss = QTableWidgetItem(item.get("issue", "-"))
            it_iss.setForeground(QColor(pal["warn"]))
            self.tbl_incompatible.setItem(r, 3, it_iss)
            self.tbl_incompatible.setItem(r, 4, QTableWidgetItem(item.get("recommendation", "-")))

    def set_system_info(
        self,
        inventory: Optional[SystemInventory],
        health: Optional[SystemHealthReport],
        assessments: list[CleanupAssessment],
    ) -> None:
        if inventory is None or health is None:
            return
        self.sysinfo_empty_banner.setVisible(False)

        cleanable = sum(1 for a in assessments if a.eligible_for_cleanup and not a.hard_locked)
        reclaim_bytes = sum(a.reclaimable_bytes for a in assessments if a.eligible_for_cleanup and not a.hard_locked)
        reclaim_txt = format_bytes_de(reclaim_bytes)
        ram_str = f"{health.ram_gb:.1f} GB".replace(".", ",") if health.ram_gb else "-"

        os_str = health.os_caption or "Windows"
        if health.os_build and str(health.os_build) not in os_str:
            os_str = f"{os_str} (Build {health.os_build})"
        gpus_line = ", ".join(health.gpu_names) if health.gpu_names else "-"
        gpus_multi = "\n".join(health.gpu_names) if health.gpu_names else "-"

        # KPI-Karten aktualisieren
        self._last_health_score = health.health_score
        prob_cnt = len(health.problem_devices)
        pal = get_palette(self._theme_mode)
        score_col = pal["ok"] if health.health_score >= 85 else (pal["warn"] if health.health_score >= 60 else pal["danger"])
        self.sc_score.lbl_value.setStyleSheet(f"font-size: 22px; font-weight: 700; color: {score_col};")
        self.sc_score.set_data(
            f"{health.health_score} / 100",
            "Keine Gerätefehler" if prob_cnt == 0 else f"{prob_cnt} Gerätefehler",
        )
        self.sc_ram.set_data(ram_str, health.architecture or "64-Bit")
        self.sc_devices.set_data(
            str(len(inventory.connected_devices)),
            f"{len(inventory.disconnected_devices)} getrennt",
        )
        self.sc_driverstore.set_data(
            f"{len(inventory.oem_packages)} OEM",
            f"{cleanable} bereinigbar ({reclaim_txt})" if cleanable > 0 else "Alle Pakete aktiv/geschützt",
        )

        # Hardware-Zeilen & Hersteller-Icons aktualisieren
        self.lbl_si_os.setText(os_str)
        self.lbl_si_cpu.setText(health.cpu_name or "-")
        self.lbl_si_mb.setText(health.motherboard or "-")
        self.lbl_si_gpu.setText(gpus_multi)
        self.lbl_si_ram.setText(ram_str)

        self.ic_si_cpu.setPixmap(create_category_pixmap("System", 24, vendor=detect_icon_vendor(health.cpu_name)))
        self.ic_si_mb.setPixmap(create_category_pixmap("System", 24, vendor=detect_icon_vendor(health.motherboard)))
        self.ic_si_gpu.setPixmap(create_category_pixmap("Display", 24, vendor=detect_icon_vendor(gpus_line)))

        # Sicherheits-Badges aktualisieren
        self._set_badge(
            self.badge_si_hvci,
            "Aktiv" if health.hvci_running else "Deaktiviert",
            "whql" if health.hvci_running else "warn",
        )
        if health.secure_boot_enabled is True:
            self._set_badge(self.badge_si_sb, "Aktiv", "whql")
        elif health.secure_boot_enabled is False:
            self._set_badge(self.badge_si_sb, "Deaktiviert", "warn")
        else:
            self._set_badge(self.badge_si_sb, "Unbekannt", "muted")

        self._set_badge(
            self.badge_si_testsign,
            "Aktiv" if health.test_signing_enabled else "Aus",
            "blocked" if health.test_signing_enabled else "whql",
        )
        self._set_badge(
            self.badge_si_problems,
            "Keine" if prob_cnt == 0 else f"{prob_cnt} Fehler",
            "whql" if prob_cnt == 0 else "warn",
        )
        if health.system_restore_enabled is True:
            self._set_badge(self.badge_si_restore, "Aktiv", "whql")
        elif health.system_restore_enabled is False:
            self._set_badge(self.badge_si_restore, "Deaktiviert", "warn")
        else:
            self._set_badge(self.badge_si_restore, "Unbekannt", "muted")

        wu_drv_blocked = self.refresh_wu_policy_badge()

        # GPU-, Gaming- & Plattform-Badges aktualisieren
        if health.resizable_bar_enabled is True:
            rbar_txt, rbar_kind = "Aktiv", "whql"
        elif health.resizable_bar_enabled is False:
            rbar_txt, rbar_kind = "Deaktiviert", "muted"
        else:
            rbar_txt, rbar_kind = "Unbekannt", "muted"
        self._set_badge(self.badge_si_rbar, rbar_txt, rbar_kind)

        if health.hags_enabled is True:
            hags_txt, hags_kind = "Aktiv", "whql"
        elif health.hags_enabled is False:
            hags_txt, hags_kind = "Deaktiviert", "muted"
        else:
            hags_txt, hags_kind = "Standard", "muted"
        self._set_badge(self.badge_si_hags, hags_txt, hags_kind)

        wddm_txt = health.wddm_version or "-"
        self._set_badge(self.badge_si_wddm, wddm_txt, "accent" if health.wddm_version else "muted")

        if health.tpm_present is True:
            tpm_txt = f"Aktiv ({health.tpm_version})" if health.tpm_version else "Aktiv"
            tpm_kind = "whql"
        elif health.tpm_present is False:
            tpm_txt, tpm_kind = "Deaktiviert", "warn"
        else:
            tpm_txt, tpm_kind = "Unbekannt", "muted"
        self._set_badge(self.badge_si_tpm, tpm_txt, tpm_kind)

        # Klartext-Zusammenfassung für die Zwischenablage
        self._sysinfo_plaintext = "\n".join([
            f"Betriebssystem:   {os_str}",
            f"Prozessor (CPU):  {health.cpu_name or '-'}",
            f"Mainboard:        {health.motherboard or '-'}",
            f"Grafikkarte(n):   {gpus_line}",
            f"Arbeitsspeicher:  {ram_str}",
            f"System-Score:     {health.health_score} / 100",
            f"HVCI-Schutz:      {'Aktiv' if health.hvci_running else 'Deaktiviert'}",
            f"Secure Boot:      {'Aktiv' if health.secure_boot_enabled else ('Deaktiviert' if health.secure_boot_enabled is False else 'Unbekannt')}",
            f"TPM-Chip:         {tpm_txt}",
            f"Resizable BAR:    {rbar_txt}",
            f"GPU-Planung HAGS: {hags_txt}",
            f"WDDM-Treiber:     {wddm_txt}",
            f"WU-Treiber-Schutz:{'Aktiv' if wu_drv_blocked else 'Aus (Standard)'}",
            f"Angeschl. Geräte: {len(inventory.connected_devices)} (Getrennt: {len(inventory.disconnected_devices)})",
            f"DriverStore OEM:  {len(inventory.oem_packages)} Pakete ({cleanable} bereinigbar / {reclaim_txt})",
        ])
        self.btn_copy_sysinfo.setEnabled(bool(self._sysinfo_plaintext))

    def set_ignored_updates(self, items: list[dict[str, str]]) -> None:
        self.tbl_ignored.setRowCount(len(items))
        for r, item in enumerate(items):
            key = str(item.get("key", ""))
            self.tbl_ignored.setItem(r, 0, QTableWidgetItem(str(item.get("device_name", key))))
            self.tbl_ignored.setItem(r, 1, QTableWidgetItem(str(item.get("driver_class", "-"))))
            self.tbl_ignored.setItem(r, 2, QTableWidgetItem(str(item.get("version", "-"))))
            self.tbl_ignored.setItem(r, 3, QTableWidgetItem(str(item.get("ignored_at", "-"))))

    def _open_display_color_page(self) -> None:
        self.tools_stack.setCurrentIndex(6)
        self.request_refresh_monitors.emit()

    def _build_display_color_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        lay.addWidget(
            self._make_subpage_header(
                "Anzeige & Farbprofile",
                "Monitor-Farbprofile (EDID → ICC v2.4), benutzerdefinierte .icm/.icc-Profile & Windows-Anzeigeeinstellungen",
            )
        )

        top_bar = QHBoxLayout()
        top_bar.setSpacing(8)
        self.lbl_monitors_summary = QLabel("Klicke auf „Aktualisieren“, um angeschlossene Monitore & Farbprofile auszulesen.")
        self.lbl_monitors_summary.setProperty("role", "muted")
        self.lbl_monitors_summary.setWordWrap(True)
        top_bar.addWidget(self.lbl_monitors_summary, 1)

        self.btn_monitors_refresh = QPushButton("Aktualisieren")
        self.btn_monitors_refresh.setToolTip(format_tooltip("Monitore, EDID-Farbräume und aktive ICC-Profile neu auslesen."))
        self.btn_monitors_refresh.clicked.connect(self.request_refresh_monitors.emit)
        top_bar.addWidget(self.btn_monitors_refresh)

        self.btn_monitors_all_edid = QPushButton("EDID-Profil für alle Monitore")
        self.btn_monitors_all_edid.setProperty("variant", "primary")
        self.btn_monitors_all_edid.setToolTip(
            format_tooltip("Erstellt für jeden angeschlossenen Monitor aus seiner Hardware-EDID ein ICC-v2.4-Farbprofil und aktiviert es.")
        )
        self.btn_monitors_all_edid.clicked.connect(self.request_apply_all_edid_profiles.emit)
        top_bar.addWidget(self.btn_monitors_all_edid)
        lay.addLayout(top_bar)

        self.tbl_monitors = QTableWidget(0, 5)
        self.tbl_monitors.setHorizontalHeaderLabels(
            ["Monitor", "Auflösung", "Farbraum (EDID)", "Aktives Farbprofil", "Quelle"]
        )
        self.tbl_monitors.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_monitors.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl_monitors.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_monitors.setAlternatingRowColors(True)
        self.tbl_monitors.verticalHeader().setVisible(False)
        self.tbl_monitors.verticalHeader().setDefaultSectionSize(38)
        hdr = self.tbl_monitors.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.tbl_monitors.itemSelectionChanged.connect(self._update_monitor_action_buttons)
        lay.addWidget(self.tbl_monitors, 1)

        action_bar = QHBoxLayout()
        action_bar.setSpacing(8)
        self.btn_mon_apply_edid = QPushButton("EDID-Profil aktivieren")
        self.btn_mon_apply_edid.setToolTip(
            format_tooltip("Erstellt für den gewählten Monitor ein passendes ICC-v2.4-Profil aus seinen EDID-Daten und aktiviert es.")
        )
        self.btn_mon_apply_edid.clicked.connect(self._emit_apply_edid_selected)
        action_bar.addWidget(self.btn_mon_apply_edid)

        self.btn_mon_import_icm = QPushButton(".icm/.icc importieren…")
        self.btn_mon_import_icm.setToolTip(
            format_tooltip("Validiert eine eigene .icm- oder .icc-Profildatei mit Windows mscms.dll und ordnet sie dem Monitor zu.")
        )
        self.btn_mon_import_icm.clicked.connect(self._pick_icm_profile)
        action_bar.addWidget(self.btn_mon_import_icm)

        self.btn_mon_reset = QPushButton("Standardprofil")
        self.btn_mon_reset.setToolTip(
            format_tooltip("Entfernt die explizite Farbprofil-Zuordnung und stellt den Windows-Standard (sRGB) wieder her.")
        )
        self.btn_mon_reset.clicked.connect(self._emit_reset_selected)
        action_bar.addWidget(self.btn_mon_reset)
        action_bar.addStretch(1)
        lay.addLayout(action_bar)

        sys_bar = QHBoxLayout()
        sys_bar.setSpacing(8)
        sys_bar.addStretch(1)

        self.btn_mon_display_settings = QPushButton("Anzeigeeinstellungen")
        self.btn_mon_display_settings.setToolTip(format_tooltip("Prüft die aktuelle Auflösung und öffnet die Windows-Anzeigeeinstellungen."))
        self.btn_mon_display_settings.clicked.connect(self.request_fix_resolution.emit)
        sys_bar.addWidget(self.btn_mon_display_settings)

        self.btn_mon_color_cpl = QPushButton("Windows-Farbverwaltung")
        self.btn_mon_color_cpl.setToolTip(format_tooltip("Öffnet das klassische Windows-Farbverwaltungsmenü (colorcpl.exe)."))
        self.btn_mon_color_cpl.clicked.connect(self.request_open_color_cpl.emit)
        sys_bar.addWidget(self.btn_mon_color_cpl)
        lay.addLayout(sys_bar)

        self._update_monitor_action_buttons()
        return page

    def selected_monitor(self) -> MonitorColorInfo | None:
        row = self.tbl_monitors.currentRow()
        if 0 <= row < len(self._monitors_color):
            return self._monitors_color[row]
        return None

    def _update_monitor_action_buttons(self) -> None:
        mon = self.selected_monitor()
        has_sel = mon is not None
        busy = self._monitors_busy
        self.btn_monitors_refresh.setEnabled(not busy)
        self.btn_monitors_all_edid.setEnabled((not busy) and any(m.edid is not None for m in self._monitors_color))
        self.btn_mon_apply_edid.setEnabled((not busy) and has_sel and (mon.edid is not None))
        self.btn_mon_import_icm.setEnabled((not busy) and has_sel)
        self.btn_mon_reset.setEnabled(
            (not busy)
            and has_sel
            and bool(mon.active_profile_name)
            and not mon.active_profile_name.lower().startswith("srgb")
        )

    def _emit_apply_edid_selected(self) -> None:
        mon = self.selected_monitor()
        if mon is not None:
            self.request_apply_edid_profile.emit(mon)

    def _emit_reset_selected(self) -> None:
        mon = self.selected_monitor()
        if mon is not None:
            self.request_reset_color_profile.emit(mon)

    def _pick_icm_profile(self) -> None:
        mon = self.selected_monitor()
        if mon is None:
            return
        path, _ = QFileDialog.getOpenFileName(
            self,
            f"Farbprofil für {mon.friendly_name} wählen",
            "",
            "ICC-Farbprofile (*.icm *.icc)",
        )
        if path:
            self.request_import_color_profile.emit(mon, path)

    def set_monitors_busy(self, busy: bool, status_text: str = "") -> None:
        self._monitors_busy = bool(busy)
        self._update_monitor_action_buttons()
        if status_text:
            self.lbl_monitors_summary.setText(status_text)

    def set_monitors_color_info(self, monitors: list[MonitorColorInfo]) -> None:
        self._monitors_color = list(monitors)
        pal = get_palette(self._theme_mode)
        self.tbl_monitors.setRowCount(len(monitors))
        with_edid = 0
        custom_active = 0
        for r, mon in enumerate(monitors):
            if mon.edid is not None:
                with_edid += 1
            if mon.profile_source != "Windows Standard (sRGB)":
                custom_active += 1

            prim_tag = " (Hauptanzeige)" if mon.is_primary else ""
            name_item = QTableWidgetItem(f"{mon.friendly_name}{prim_tag}")
            name_item.setToolTip(
                format_tooltip(
                    f"Anzeige: {mon.display_name} · HWID: MONITOR\\{mon.pnp_id}\n{mon.icc_summary}"
                )
            )
            self.tbl_monitors.setItem(r, 0, name_item)
            self.tbl_monitors.setItem(r, 1, QTableWidgetItem(mon.resolution))

            if mon.edid is not None:
                gamut_txt = f"sRGB {mon.edid.srgb_coverage_pct:.0f}% · P3 {mon.edid.dci_p3_coverage_pct:.0f}% · γ{mon.edid.gamma:.2f}"
            else:
                gamut_txt = "Keine EDID"
            self.tbl_monitors.setItem(r, 2, QTableWidgetItem(gamut_txt))

            prof_item = QTableWidgetItem(mon.active_profile_name)
            if mon.active_profile_path:
                prof_item.setToolTip(format_tooltip(mon.active_profile_path))
            self.tbl_monitors.setItem(r, 3, prof_item)

            src_item = QTableWidgetItem(mon.profile_source)
            if mon.profile_source == "Treibwerk EDID":
                src_item.setForeground(QColor(pal["accent_hover"]))
            elif mon.profile_source == "OEM / Benutzer":
                src_item.setForeground(QColor(pal["ok"]))
            else:
                src_item.setForeground(QColor(pal["text_muted"]))
            self.tbl_monitors.setItem(r, 4, src_item)

        if monitors and self.tbl_monitors.currentRow() < 0:
            self.tbl_monitors.selectRow(0)

        self.lbl_monitors_summary.setText(
            f"{len(monitors)} aktive Monitore erkannt · {with_edid} mit EDID-Farbdaten · {custom_active} mit aktivem ICC-Profil"
        )
        self._update_monitor_action_buttons()
