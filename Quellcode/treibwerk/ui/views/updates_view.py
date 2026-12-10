"""Moderne Updates-Ansicht: Hero-Cockpit, Live-Scan, gruppierte Treiberliste & Split-Button."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
    QWidgetAction,
)

from treibwerk.config import get_class_display_name_de
from treibwerk.core.game_components import GameComponentInfo
from treibwerk.core.scanner import SystemInventory
from treibwerk.models import (
    CleanupAssessment,
    DeviceInfo,
    QueuedDriverDownload,
    SystemHealthReport,
    TransferProgress,
    UpdateCandidate,
    format_bytes_de,
    format_date_de,
    format_eta_de,
    format_speed_de,
)
from treibwerk.ui.dialogs import DriverDetailsDialog
from treibwerk.ui.theme import (
    ElidedLabel,
    ToggleSwitch,
    create_app_icon,
    create_category_icon,
    create_category_pixmap,
    create_tool_tile_pixmap,
    create_whql_shield_pixmap,
    detect_icon_vendor,
    format_tooltip,
    get_palette,
)


class _QuickTileFrame(QFrame):
    """Klickbare Cockpit-Schnellkachel unter dem Hero-Bereich."""

    clicked = pyqtSignal()

    def __init__(self, icon_kind: str, title: str, value: str, subtitle: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._icon_kind = icon_kind
        self.setObjectName("QuickTile")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(112)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(10)
        self.lbl_icon = QLabel()
        self.lbl_icon.setFixedSize(32, 32)
        top.addWidget(self.lbl_icon)

        self.lbl_title = ElidedLabel(title)
        self.lbl_title.setStyleSheet("font-size: 13px; font-weight: 700;")
        top.addWidget(self.lbl_title, 1)
        lay.addLayout(top)

        self.lbl_value = ElidedLabel(value)
        self.lbl_value.setProperty("role", "accent_link")
        self.lbl_value.setStyleSheet("font-size: 13px; font-weight: 700;")
        lay.addWidget(self.lbl_value)

        self.lbl_sub = ElidedLabel(subtitle)
        self.lbl_sub.setProperty("role", "muted")
        self.lbl_sub.setStyleSheet("font-size: 11px;")
        lay.addWidget(self.lbl_sub)

        self.set_theme_mode("dark")

    def set_theme_mode(self, mode: str) -> None:
        self.lbl_icon.setPixmap(create_tool_tile_pixmap(self._icon_kind, size=32, dark_mode=(mode != "light")))

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.pos()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)


def describe_queued_block_reason(queued_item: QueuedDriverDownload) -> str:
    """Gibt den verständlichen Blockier-/Fehler-Grund eines geprüften Downloads zurück."""
    rep = queued_item.preflight_report
    if rep is not None:
        blocking_fails = [
            c.summary for c in rep.checks if c.blocking and c.status.value == "FAIL" and c.summary
        ]
        if blocking_fails:
            return "; ".join(blocking_fails)
        any_fails = [c.summary for c in rep.checks if c.status.value == "FAIL" and c.summary]
        if any_fails:
            return "; ".join(any_fails)
        return rep.verdict_summary or rep.verdict_title or "Sicherheitsprüfung fehlgeschlagen."
    return (
        queued_item.error_message
        or queued_item.vendor_verification_note
        or "Sicherheitsprüfung fehlgeschlagen."
    )


class DriverCardWidget(QFrame):
    """Einzelne moderne Treiber-Update-Karte mit Icon, Gerätename, Datum, WHQL-Schild & Aktualisieren-Button."""

    toggled = pyqtSignal(str, bool)
    request_update_one = pyqtSignal(object)
    request_download_only = pyqtSignal(object)
    request_open_report = pyqtSignal(object)
    request_show_block_reason = pyqtSignal(object)
    request_show_details = pyqtSignal(object)
    request_ignore = pyqtSignal(object)

    def __init__(
        self,
        candidate: UpdateCandidate,
        checked: bool,
        queued_item: Optional[QueuedDriverDownload] = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.candidate = candidate
        self.queued_item = queued_item
        self.setObjectName("DriverCard")
        self.setFixedHeight(54)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 6, 12, 6)
        lay.setSpacing(10)

        # 1. Checkbox
        self.chk = QCheckBox()
        self.chk.setChecked(checked)
        self.chk.toggled.connect(lambda st: self.toggled.emit(candidate.update_id, st))
        lay.addWidget(self.chk)

        # 2. Hardware- / Hersteller-Icon (NVIDIA, AMD oder Hardware-Kategorie)
        self._icon_vendor = detect_icon_vendor(
            candidate.source,
            candidate.provider,
            candidate.device_name,
            candidate.title,
        )
        self.lbl_icon = QLabel()
        self.lbl_icon.setFixedSize(28, 28)
        self.lbl_icon.setPixmap(create_category_pixmap(candidate.driver_class, 28, vendor=self._icon_vendor))
        lay.addWidget(self.lbl_icon)

        # 3. Einzeiliger Gerätename + kompaktes Quell-Badge
        info_row = QHBoxLayout()
        info_row.setSpacing(8)

        dev_label = candidate.device_name or candidate.title
        cls_de = get_class_display_name_de(candidate.driver_class)
        lbl_dev = ElidedLabel(dev_label)
        lbl_dev.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        lbl_dev.setStyleSheet("font-size: 13px; font-weight: 500;")
        cur_v_tip = candidate.current_version or "-"
        cur_d_tip = format_date_de(candidate.current_date)
        if cur_d_tip != "-":
            cur_v_tip = f"{cur_v_tip} ({cur_d_tip})"
        new_v_tip = candidate.new_version or "-"
        new_d_tip = format_date_de(candidate.new_date)
        if new_d_tip != "-":
            new_v_tip = f"{new_v_tip} ({new_d_tip})"
        if candidate.size_bytes:
            new_v_tip = f"{new_v_tip} · {format_bytes_de(candidate.size_bytes)}"

        tip_parts = [
            dev_label,
            f"Momentan: {cur_v_tip}",
            f"Verfügbar: {new_v_tip}",
            f"Quelle: {candidate.source}",
        ]
        if candidate.matched_hwid:
            tip_parts.append(f"Hardware-ID: {candidate.matched_hwid}")
        lbl_dev.setToolTip(format_tooltip(tip_parts))
        info_row.addWidget(lbl_dev)

        src_up = candidate.source.upper()
        if "NVIDIA" in src_up:
            b_prop, b_txt = "nvidia", "NVIDIA"
        elif "AMD" in src_up:
            b_prop, b_txt = "amd", "AMD"
        elif "INTEL" in src_up:
            b_prop, b_txt = "intel", "Intel"
        elif "WINDOWS UPDATE" in src_up:
            b_prop, b_txt = "ms", "Windows Update"
        else:
            b_prop, b_txt = "ms", "WHQL"
        lbl_src = QLabel(f"{cls_de} · {b_txt}")
        lbl_src.setProperty("badge", b_prop)
        lbl_src.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        lbl_src.setMaximumWidth(210)
        lbl_src.setToolTip(f"{cls_de} · {candidate.source}")
        info_row.addWidget(lbl_src)

        if queued_item is not None:
            rep = queued_item.preflight_report
            is_smart_icm = bool(
                queued_item.ready_to_install and rep is not None and rep.companion_bloatware_stripped
            )
            badge_txt = (
                "Bereit (Nur Farbprofile)"
                if is_smart_icm
                else ("Bereit" if queued_item.ready_to_install else "BLOCKIERT")
            )
            self.lbl_q = QLabel(badge_txt)
            self.lbl_q.setProperty("badge", "whql" if queued_item.ready_to_install else "blocked")
            self.lbl_q.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            if is_smart_icm and rep is not None:
                icm_names = ", ".join(Path(p).name for p in rep.monitor_icm_only_files) or "-"
                bloat_names = ", ".join(rep.stripped_bloatware_files) or "Hersteller-Begleitkomponenten"
                self.lbl_q.setToolTip(
                    format_tooltip(
                        [
                            "Smart-Bloatware-Filter aktiv",
                            f"Installiert nur offizielle WHQL-Farbprofile: {icm_names}",
                            f"Übersprungene Begleitsoftware: {bloat_names}",
                        ]
                    )
                )
            elif queued_item.ready_to_install:
                self.lbl_q.setToolTip(
                    format_tooltip(
                        [
                            "Geprüft & bereit",
                            queued_item.vendor_verification_note or "WHQL-/Signaturprüfung bestanden.",
                        ]
                    )
                )
            else:
                self.lbl_q.setToolTip(
                    format_tooltip(["Installation blockiert", describe_queued_block_reason(queued_item)])
                )
            info_row.addWidget(self.lbl_q)

        info_row.addStretch()
        lay.addLayout(info_row, 1)

        # 4. Kompakte einzeilige Verfügbar-Anzeige (Details im Tooltip)
        ver_box = QWidget()
        ver_box.setMinimumWidth(145)
        ver_box.setMaximumWidth(195)
        ver_col = QVBoxLayout(ver_box)
        ver_col.setContentsMargins(0, 0, 0, 0)
        ver_col.setSpacing(0)
        ver_col.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        new_d = format_date_de(candidate.new_date)
        cur_d = format_date_de(candidate.current_date)
        new_v = f" ({candidate.new_version})" if candidate.new_version else ""
        cur_v = f" ({candidate.current_version})" if candidate.current_version else ""
        sz_txt = f" · {format_bytes_de(candidate.size_bytes)}" if candidate.size_bytes else ""
        if new_d and new_d != "-":
            new_txt = f"Verfügbar: {new_d}"
        elif candidate.new_version:
            new_txt = f"Verfügbar: v{candidate.new_version}"
        else:
            new_txt = "Verfügbar: -"
        lbl_new = ElidedLabel(new_txt)
        lbl_new.setProperty("role", "muted")
        lbl_new.setStyleSheet("font-size: 12px;")
        lbl_new.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        lbl_new.setToolTip(
            format_tooltip([f"Verfügbar: {new_d}{new_v}{sz_txt}", f"Momentan: {cur_d}{cur_v}"])
        )
        ver_col.addWidget(lbl_new)
        lay.addWidget(ver_box, 0)

        # 5. WHQL-Schutzschild-Icon
        lbl_shield = QLabel()
        lbl_shield.setFixedSize(18, 18)
        lbl_shield.setPixmap(create_whql_shield_pixmap(17))
        lbl_shield.setToolTip("WHQL- & Signaturprüfung vor Installation aktiv")
        lay.addWidget(lbl_shield)

        # 6. Aktionsbutton "Aktualisieren" + "•••"
        self.btn_upd = QPushButton("Aktualisieren")
        self.btn_upd.setProperty("variant", "driver_upd")
        self.btn_upd.setFixedSize(102, 30)
        self.btn_upd.clicked.connect(lambda: self.request_update_one.emit(self.candidate))
        lay.addWidget(self.btn_upd)

        self.btn_more = QPushButton("•••")
        self.btn_more.setProperty("variant", "dots")
        self.btn_more.setFixedSize(34, 30)
        self.btn_more.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_more.setToolTip("Weitere Optionen (Details, Laden, Ignorieren)")
        self.btn_more.clicked.connect(self._open_menu)
        lay.addWidget(self.btn_more)

    def _open_menu(self) -> None:
        menu = QMenu(self)
        act_dl = QAction("Nur herunterladen && prüfen", menu)
        act_dl.triggered.connect(lambda: self.request_download_only.emit(self.candidate))
        menu.addAction(act_dl)

        if self.queued_item is not None and self.queued_item.preflight_report is not None:
            act_rep = QAction("WHQL-Prüfbericht anzeigen", menu)
            act_rep.triggered.connect(lambda: self.request_open_report.emit(self.queued_item.preflight_report))
            menu.addAction(act_rep)
        elif self.queued_item is not None and not self.queued_item.ready_to_install:
            act_blk = QAction("Blockier-Grund anzeigen", menu)
            act_blk.triggered.connect(lambda: self.request_show_block_reason.emit(self.queued_item))
            menu.addAction(act_blk)

        act_det = QAction("Details / Hardware-ID", menu)
        act_det.triggered.connect(lambda: self.request_show_details.emit(self.candidate))
        menu.addAction(act_det)

        menu.addSeparator()
        act_ign = QAction("Dieses Update ignorieren", menu)
        act_ign.triggered.connect(lambda: self.request_ignore.emit(self.candidate))
        menu.addAction(act_ign)

        try:
            menu.exec(self.btn_more.mapToGlobal(self.btn_more.rect().bottomLeft()))
        finally:
            menu.deleteLater()


class UpdatesView(QWidget):
    """Hauptansicht für Treiber-Updates: Hero-Cockpit -> Live-Scan -> Gruppierte Treiberliste."""

    request_unified_scan = pyqtSignal(bool)                          # include_deep_catalog
    request_cancel_scan = pyqtSignal()
    request_batch_download = pyqtSignal(list, bool, bool, bool)      # candidates, auto_install, rp, bkp
    request_install_queued = pyqtSignal(list, bool, bool)            # queued_items, rp, bkp
    request_open_preflight_for_item = pyqtSignal(object)
    request_show_block_reason = pyqtSignal(object)
    request_ignore_candidate = pyqtSignal(object)                    # UpdateCandidate
    request_install_game_component = pyqtSignal(object)              # GameComponentInfo
    request_system_reboot = pyqtSignal()
    request_backup_device = pyqtSignal(object)  # DeviceInfo
    navigate_to = pyqtSignal(int)
    returned_to_start = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._candidates: list[UpdateCandidate] = []
        self._uptodate_devices: list[DeviceInfo] = []
        self._disconnected_devices: list[DeviceInfo] = []
        self._game_components: list[GameComponentInfo] = []
        self._selected_ids: set[str] = set()
        self._queued_downloads: list[QueuedDriverDownload] = []
        self._cards: list[DriverCardWidget] = []
        self._game_buttons: list[QPushButton] = []
        self._has_scanned: bool = False
        self._is_scanning: bool = False
        self._busy_mode: str = ""
        self._theme_mode: str = "dark"
        self._outdated_expanded: bool = True
        self._game_expanded: bool = True
        self._reboot_dismissed: bool = False
        self._nvidia_branch: str = "game_ready"

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Dezentes Neustart-Hinweis-Banner (nur sichtbar bei ausstehendem Neustart)
        self.reboot_banner = QFrame()
        self.reboot_banner.setObjectName("BannerWarn")
        rb_lay = QHBoxLayout(self.reboot_banner)
        rb_lay.setContentsMargins(16, 8, 16, 8)
        rb_lay.setSpacing(10)
        self.lbl_reboot_msg = QLabel("Windows-Neustart ausstehend.")
        self.lbl_reboot_msg.setWordWrap(True)
        rb_lay.addWidget(self.lbl_reboot_msg, 1)

        self.btn_reboot_later = QPushButton("Später")
        self.btn_reboot_later.setProperty("variant", "ghost")
        self.btn_reboot_later.setFixedHeight(28)
        self.btn_reboot_later.clicked.connect(self._dismiss_reboot_banner)
        rb_lay.addWidget(self.btn_reboot_later)

        self.btn_reboot_now = QPushButton("Jetzt neu starten")
        self.btn_reboot_now.setProperty("variant", "warning")
        self.btn_reboot_now.setFixedHeight(28)
        self.btn_reboot_now.clicked.connect(self.request_system_reboot.emit)
        rb_lay.addWidget(self.btn_reboot_now)

        self.reboot_banner.setVisible(False)
        outer.addWidget(self.reboot_banner)

        self.mode_stack = QStackedWidget()
        outer.addWidget(self.mode_stack, 1)

        # ==================================================================
        # SEITE 0: MODERNES HERO-COCKPIT & LIVE-SCAN
        # ==================================================================
        pre_page = QWidget()
        pre_root = QVBoxLayout(pre_page)
        pre_root.setContentsMargins(24, 22, 24, 22)
        pre_root.setSpacing(16)

        pre_root.addStretch(1)

        self.hero_card = QFrame()
        self.hero_card.setObjectName("HeroCard")
        hc_lay = QVBoxLayout(self.hero_card)
        hc_lay.setContentsMargins(24, 20, 24, 22)
        hc_lay.setSpacing(14)

        meta_row = QHBoxLayout()
        meta_row.setSpacing(10)
        lbl_badge = QLabel("WHQL-VERIFIZIERT · PORTABEL")
        lbl_badge.setProperty("role", "chip_accent")
        meta_row.addWidget(lbl_badge)
        meta_row.addStretch(1)
        self.b_fast = ElidedLabel("Kein Auto-Scan  ·  NVIDIA, AMD, Intel & Microsoft WHQL-Katalog")
        self.b_fast.setProperty("role", "muted")
        self.b_fast.setStyleSheet("font-size: 11px;")
        meta_row.addWidget(self.b_fast, 1)
        hc_lay.addLayout(meta_row)

        main_hero = QHBoxLayout()
        main_hero.setSpacing(18)

        lbl_emblem = QLabel()
        lbl_emblem.setFixedSize(56, 56)
        lbl_emblem.setPixmap(create_app_icon(54).pixmap(54, 54))
        main_hero.addWidget(lbl_emblem, 0, Qt.AlignmentFlag.AlignTop)

        txt_col = QVBoxLayout()
        txt_col.setSpacing(5)
        self.lbl_cockpit_title = QLabel("System-Treiberprüfung")
        self.lbl_cockpit_title.setStyleSheet("font-size: 21px; font-weight: 700;")
        txt_col.addWidget(self.lbl_cockpit_title)

        self.lbl_cockpit_sub = QLabel(
            "Prüft alle Hardware-Geräte gegen offizielle NVIDIA-, AMD-, Intel- und Microsoft WHQL-Quellen — "
            "signaturgeprüft, mit Live-Downloadanzeige und automatischer Sicherung."
        )
        self.lbl_cockpit_sub.setProperty("role", "muted")
        self.lbl_cockpit_sub.setWordWrap(True)
        txt_col.addWidget(self.lbl_cockpit_sub)
        main_hero.addLayout(txt_col, 1)

        self.btn_scan = QPushButton("System scannen")
        self.btn_scan.setProperty("variant", "cta")
        self.btn_scan.setMinimumWidth(175)
        self.btn_scan.setFixedHeight(44)
        self.btn_scan.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_scan.clicked.connect(self._on_scan_clicked)
        main_hero.addWidget(self.btn_scan, 0, Qt.AlignmentFlag.AlignVCenter)
        hc_lay.addLayout(main_hero)

        # Inline Live-Scan-Fortschritt (standardmäßig ausgeblendet)
        self.scan_progress_box = QWidget()
        spb_lay = QVBoxLayout(self.scan_progress_box)
        spb_lay.setContentsMargins(0, 4, 0, 0)
        spb_lay.setSpacing(6)

        pb_row = QHBoxLayout()
        pb_row.setSpacing(10)
        self.pb_scan = QProgressBar()
        self.pb_scan.setRange(0, 100)
        self.pb_scan.setValue(0)
        self.pb_scan.setFixedHeight(10)
        self.pb_scan.setTextVisible(False)
        pb_row.addWidget(self.pb_scan, 1)

        self.lbl_scan_pct = QLabel("0 %")
        self.lbl_scan_pct.setProperty("role", "chip_accent")
        pb_row.addWidget(self.lbl_scan_pct)
        spb_lay.addLayout(pb_row)

        self.lbl_scan_device = ElidedLabel("Initialisiere Scan...")
        self.lbl_scan_device.setProperty("role", "muted")
        self.lbl_scan_device.setStyleSheet("font-size: 11px;")
        spb_lay.addWidget(self.lbl_scan_device)

        self.scan_progress_box.setVisible(False)
        hc_lay.addWidget(self.scan_progress_box)

        pre_root.addWidget(self.hero_card)

        # 2 Klickbare Schnellkacheln unter dem Hero-Bereich
        tiles_row = QHBoxLayout()
        tiles_row.setSpacing(12)

        self.tile_sources = _QuickTileFrame(
            "offline",
            "WHQL-Quellen",
            "NVIDIA · AMD · Intel · MS",
            "Direkt-Abfrage ohne Auto-Scan",
        )
        self.tile_sources.clicked.connect(self._on_sources_tile_clicked)

        self.tile_vault = _QuickTileFrame(
            "backup",
            "Treiber-Rollback & Sicherung",
            "Vorherigen Treiber wiederherstellen",
            "Kaputten Treiber entfernen · Protokoll",
        )
        self.tile_vault.clicked.connect(lambda: self.navigate_to.emit(3))

        for t in (self.tile_sources, self.tile_vault):
            tiles_row.addWidget(t, 1)
        pre_root.addLayout(tiles_row)

        pre_root.addStretch(2)
        self.mode_stack.addWidget(pre_page)

        # ==================================================================
        # SEITE 1: ERGEBNISANSICHT (GRUPPIERTE TREIBERLISTE + SPLIT-BUTTON)
        # ==================================================================
        res_page = QWidget()
        res_lay = QVBoxLayout(res_page)
        self._res_lay = res_lay
        res_lay.setContentsMargins(20, 14, 20, 12)
        res_lay.setSpacing(10)

        # --- 1. Hero-Kopfzeile mit Zurück-Button & Saphir-Split-Button ---
        top_row = QHBoxLayout()
        top_row.setSpacing(10)

        self.btn_back_start = QPushButton("← Übersicht")
        self.btn_back_start.setProperty("variant", "ghost")
        self.btn_back_start.setFixedHeight(32)
        self.btn_back_start.setToolTip("Zurück zur Cockpit-Übersicht")
        self.btn_back_start.clicked.connect(self._go_back_to_start)
        top_row.addWidget(self.btn_back_start)

        hero_txt = QVBoxLayout()
        hero_txt.setSpacing(1)
        self.lbl_hero_title = QLabel("Bereit für den Treiber-Scan")
        self.lbl_hero_title.setTextFormat(Qt.TextFormat.RichText)
        self.lbl_hero_title.setStyleSheet("font-size: 17px; font-weight: 600;")
        hero_txt.addWidget(self.lbl_hero_title)

        self.lbl_hero_sub = QLabel("NVIDIA, AMD, Intel & Microsoft WHQL-Katalog · 100 % signaturgeprüft")
        self.lbl_hero_sub.setProperty("role", "muted")
        self.lbl_hero_sub.setStyleSheet("font-size: 11px;")
        hero_txt.addWidget(self.lbl_hero_sub)
        top_row.addLayout(hero_txt, 1)

        self.btn_rescan = QPushButton("Neu scannen")
        self.btn_rescan.setProperty("variant", "ghost")
        self.btn_rescan.setMinimumHeight(32)
        self.btn_rescan.clicked.connect(
            lambda: self.request_unified_scan.emit(self.chk_include_other_wua.isChecked())
        )
        top_row.addWidget(self.btn_rescan)

        # Roter Split-Button: "Jetzt aktualisieren" + "▾"
        split_wrap = QHBoxLayout()
        split_wrap.setSpacing(0)
        self.btn_update_all = QPushButton("Jetzt aktualisieren")
        self.btn_update_all.setProperty("variant", "split_main")
        self.btn_update_all.setMinimumHeight(34)
        self.btn_update_all.setEnabled(False)
        self.btn_update_all.clicked.connect(self._on_update_all_one_click)
        split_wrap.addWidget(self.btn_update_all)

        self.btn_update_menu = QPushButton("▾")
        self.btn_update_menu.setProperty("variant", "split_arrow")
        self.btn_update_menu.setFixedSize(26, 34)
        self.btn_update_menu.setToolTip("Automatisches Update & Sicherungs-Optionen")
        self.btn_update_menu.clicked.connect(self._open_split_dropdown)
        split_wrap.addWidget(self.btn_update_menu)
        top_row.addLayout(split_wrap)
        res_lay.addLayout(top_row)

        hdr_div = QFrame()
        hdr_div.setObjectName("SidebarDivider")
        res_lay.addWidget(hdr_div)

        # Dropdown-Schalter-Objekte (mit unteren Checkboxen synchronisiert)
        self.sw_auto_update = ToggleSwitch()
        self.sw_auto_update.setChecked(True)
        self.sw_auto_backup = ToggleSwitch()
        self.sw_auto_backup.setChecked(True)

        # --- 2. Kompakter Live Transfer-Monitor ---
        self.transfer_card = QFrame()
        self.transfer_card.setObjectName("BannerInfo")
        tf_lay = QVBoxLayout(self.transfer_card)
        tf_lay.setContentsMargins(12, 6, 12, 6)
        tf_lay.setSpacing(4)

        tf_top = QHBoxLayout()
        tf_top.setSpacing(8)
        self.lbl_tf_phase = ElidedLabel("Bereit")
        self.lbl_tf_phase.setProperty("role", "section")
        tf_top.addWidget(self.lbl_tf_phase, 1)

        self.lbl_tf_speed = QLabel("")
        self.lbl_tf_speed.setProperty("role", "chip_accent")
        self.lbl_tf_speed.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.lbl_tf_speed.setVisible(False)
        tf_top.addWidget(self.lbl_tf_speed)

        self.lbl_tf_counts = QLabel("Geladen: 0 / 0 Dateien  ·  Installiert: 0 / 0")
        self.lbl_tf_counts.setProperty("role", "chip")
        self.lbl_tf_counts.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        tf_top.addWidget(self.lbl_tf_counts)
        tf_lay.addLayout(tf_top)

        self.pb_transfer = QProgressBar()
        self.pb_transfer.setRange(0, 100)
        self.pb_transfer.setValue(0)
        self.pb_transfer.setFixedHeight(18)
        self.pb_transfer.setTextVisible(True)
        self.pb_transfer.setFormat("%p %")
        tf_lay.addWidget(self.pb_transfer)

        self.lbl_tf_detail = ElidedLabel("")
        self.lbl_tf_detail.setProperty("role", "muted")
        tf_lay.addWidget(self.lbl_tf_detail)
        self.transfer_card.setVisible(False)
        res_lay.addWidget(self.transfer_card)

        # --- 3. Auswahl- & Suchleiste für Veraltete Treiber ---
        q_bar = QHBoxLayout()
        q_bar.setSpacing(6)

        self.chk_select_all = QCheckBox("Veraltete Treiber (0/0)")
        self.chk_select_all.clicked.connect(self._on_master_check_clicked)
        q_bar.addWidget(self.chk_select_all)

        self.lbl_queue_info = QLabel("0 B")
        self.lbl_queue_info.setProperty("role", "muted")
        self.lbl_queue_info.setStyleSheet("font-size: 11px;")
        q_bar.addWidget(self.lbl_queue_info)
        q_bar.addStretch()

        self.btn_download_selected = QPushButton("Laden && prüfen (0)")
        self.btn_download_selected.setProperty("variant", "ghost")
        self.btn_download_selected.setFixedHeight(26)
        self.btn_download_selected.setStyleSheet("padding: 2px 10px; font-size: 11px;")
        self.btn_download_selected.setEnabled(False)
        self.btn_download_selected.clicked.connect(self._on_download_only_selected)
        q_bar.addWidget(self.btn_download_selected)

        self.btn_install_ready = QPushButton("Installieren (0 bereit)")
        self.btn_install_ready.setProperty("variant", "success")
        self.btn_install_ready.setFixedHeight(26)
        self.btn_install_ready.setStyleSheet("padding: 2px 10px; font-size: 11px;")
        self.btn_install_ready.setEnabled(False)
        self.btn_install_ready.setVisible(False)
        self.btn_install_ready.clicked.connect(self._on_install_ready)
        q_bar.addWidget(self.btn_install_ready)

        self.btn_toggle_outdated = QPushButton("▾")
        self.btn_toggle_outdated.setProperty("variant", "ghost")
        self.btn_toggle_outdated.setFixedSize(24, 24)
        self.btn_toggle_outdated.clicked.connect(self._toggle_outdated_section)
        q_bar.addWidget(self.btn_toggle_outdated)
        res_lay.addLayout(q_bar)

        # --- 4. Scrollbare Gruppierte Karten-Liste ---
        self.scroll_cards = QScrollArea()
        self.scroll_cards.setWidgetResizable(True)
        self.scroll_cards.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll_cards.setFrameShape(QFrame.Shape.NoFrame)
        self.cards_container = QWidget()
        self.cards_container.setObjectName("ScrollContent")
        self.cards_layout = QVBoxLayout(self.cards_container)
        self.cards_layout.setContentsMargins(0, 2, 4, 2)
        self.cards_layout.setSpacing(4)
        self.cards_layout.addStretch()
        self.scroll_cards.setWidget(self.cards_container)
        res_lay.addWidget(self.scroll_cards, 1)

        self.mode_stack.addWidget(res_page)
        self.mode_stack.setCurrentIndex(0)

        # Versteckte Schutzschild- & 1-Klick-Checkboxen (über Split-Button ▾ & Einstellungen gesteuert)
        self._hidden_opts = QWidget(self)
        self._hidden_opts.setVisible(False)
        self.sw_auto_update.setParent(self._hidden_opts)
        self.sw_auto_backup.setParent(self._hidden_opts)
        self.chk_include_other_wua = QCheckBox("Alle Geräte tiefscannen (Katalog + Windows Update)", self._hidden_opts)
        self.chk_include_other_wua.setChecked(True)
        self.chk_restore_point = QCheckBox("Wiederherstellungspunkt", self._hidden_opts)
        self.chk_restore_point.setChecked(True)
        self.chk_backup_driver = QCheckBox("Treiber-Backup", self._hidden_opts)
        self.chk_backup_driver.setChecked(True)
        self.chk_auto_install_after = QCheckBox("1-Klick: Direkt installieren", self._hidden_opts)
        self.chk_auto_install_after.setChecked(True)

        # Bidirektionale Synchronisation zwischen Split-Button-Dropdown und unteren Checkboxen
        self.chk_auto_install_after.toggled.connect(self._sync_switches_from_checks)
        self.chk_backup_driver.toggled.connect(self._sync_switches_from_checks)
        self.chk_restore_point.toggled.connect(self._sync_switches_from_checks)
        self.sw_auto_update.toggled.connect(self._on_sw_auto_update_toggled)
        self.sw_auto_backup.toggled.connect(self._on_sw_auto_backup_toggled)

    def _sync_switches_from_checks(self) -> None:
        self.sw_auto_update.blockSignals(True)
        self.sw_auto_update.setChecked(self.chk_auto_install_after.isChecked())
        self.sw_auto_update.blockSignals(False)

        self.sw_auto_backup.blockSignals(True)
        self.sw_auto_backup.setChecked(self.chk_backup_driver.isChecked() or self.chk_restore_point.isChecked())
        self.sw_auto_backup.blockSignals(False)

    def _on_sw_auto_update_toggled(self, checked: bool) -> None:
        self.chk_auto_install_after.blockSignals(True)
        self.chk_auto_install_after.setChecked(bool(checked))
        self.chk_auto_install_after.blockSignals(False)

    def _on_sw_auto_backup_toggled(self, checked: bool) -> None:
        bk_on = bool(checked)
        self.chk_backup_driver.blockSignals(True)
        self.chk_restore_point.blockSignals(True)
        self.chk_backup_driver.setChecked(bk_on)
        self.chk_restore_point.setChecked(bk_on)
        self.chk_backup_driver.blockSignals(False)
        self.chk_restore_point.blockSignals(False)

    def _sync_checks_from_switches(self) -> None:
        self._on_sw_auto_update_toggled(self.sw_auto_update.isChecked())
        self._on_sw_auto_backup_toggled(self.sw_auto_backup.isChecked())

    def _open_split_dropdown(self) -> None:
        menu = QMenu(self)
        panel = QWidget()
        p_lay = QVBoxLayout(panel)
        p_lay.setContentsMargins(14, 10, 14, 10)
        p_lay.setSpacing(10)

        r1 = QHBoxLayout()
        r1.setSpacing(18)
        r1.addWidget(QLabel("Automatisches Update"))
        r1.addStretch()
        r1.addWidget(self.sw_auto_update)
        p_lay.addLayout(r1)

        r2 = QHBoxLayout()
        r2.setSpacing(18)
        r2.addWidget(QLabel("Automatische Sicherung"))
        r2.addStretch()
        r2.addWidget(self.sw_auto_backup)
        p_lay.addLayout(r2)

        wa = QWidgetAction(menu)
        wa.setDefaultWidget(panel)
        menu.addAction(wa)
        pos = self.btn_update_all.mapToGlobal(self.btn_update_all.rect().bottomLeft())
        try:
            menu.exec(pos)
        finally:
            self.sw_auto_update.setParent(self._hidden_opts)
            self.sw_auto_backup.setParent(self._hidden_opts)
            menu.deleteLater()

    def _on_scan_clicked(self) -> None:
        if self._is_scanning:
            self.request_cancel_scan.emit()
        else:
            self.request_unified_scan.emit(self.chk_include_other_wua.isChecked())

    def _on_sources_tile_clicked(self) -> None:
        if self._has_scanned:
            self.mode_stack.setCurrentIndex(1)
        elif not self._is_scanning:
            self._on_scan_clicked()

    def _go_back_to_start(self) -> None:
        self.mode_stack.setCurrentIndex(0)
        self.returned_to_start.emit()

    def visible_card_count(self) -> int:
        return len(self._cards)

    def set_theme_mode(self, mode: str) -> None:
        self._theme_mode = "light" if mode == "light" else "dark"
        for t in (self.tile_sources, self.tile_vault):
            t.set_theme_mode(self._theme_mode)
        for sw in (self.sw_auto_update, self.sw_auto_backup):
            if hasattr(sw, "set_theme_mode"):
                sw.set_theme_mode(self._theme_mode)
        if self._has_scanned:
            self._update_hero_banner()

    def update_cockpit_counts(
        self,
        backups_cnt: int = 0,
        audit_cnt: int = 0,
        cleanable_cnt: int = 0,
        reclaim_bytes: int = 0,
        has_assessments: bool = False,
    ) -> None:
        b_word = "Sicherung" if backups_cnt == 1 else "Sicherungen"
        a_word = "Eintrag" if audit_cnt == 1 else "Einträge"
        self.tile_vault.lbl_value.setText(f"{backups_cnt} {b_word} · {audit_cnt} {a_word}")

    def set_scan_progress(self, percent: int, device_text: str = "") -> None:
        pct = max(0, min(100, int(percent)))
        self.pb_scan.setValue(pct)
        self.lbl_scan_pct.setText(f"{pct} %")
        if device_text:
            self.lbl_scan_device.setText(device_text)

    def set_busy(self, busy: bool, status_text: str = "", mode: str = "scan") -> None:
        self._is_scanning = bool(busy)
        self._busy_mode = mode if busy else ""
        is_transfer = bool(busy) and mode == "transfer"
        if busy and not is_transfer and self.mode_stack.currentIndex() == 1:
            self.mode_stack.setCurrentIndex(0)
        if busy and not is_transfer:
            self.reset_transfer_banner()
        self.btn_scan.setEnabled(not is_transfer)
        self.btn_scan.setText("Scan anhalten" if (busy and not is_transfer) else "System scannen")
        self.scan_progress_box.setVisible(bool(busy) and not is_transfer)
        self.btn_back_start.setEnabled(not is_transfer)
        self.btn_rescan.setEnabled(not busy)
        self.btn_rescan.setText("Arbeite..." if is_transfer else ("Scanne..." if busy else "Neu scannen"))
        self.btn_update_menu.setEnabled(not busy)
        self.chk_include_other_wua.setEnabled(not busy)
        self.chk_select_all.setEnabled(not busy)
        self.btn_toggle_outdated.setEnabled(not busy)
        for card in self._cards:
            card.btn_upd.setEnabled(not busy)
            card.btn_more.setEnabled(not busy)
            card.chk.setEnabled(not busy)
        for gbtn in self._game_buttons:
            gbtn.setEnabled(not busy)
        if busy:
            if status_text:
                if is_transfer:
                    self.transfer_card.setVisible(True)
                    self.lbl_tf_detail.setText(status_text)
                else:
                    self.lbl_scan_device.setText(status_text)
            self.btn_update_all.setEnabled(False)
            self.btn_download_selected.setEnabled(False)
            self.btn_install_ready.setEnabled(False)
        else:
            self.pb_scan.setValue(0)
            self.lbl_scan_pct.setText("0 %")
            if status_text:
                if mode == "transfer":
                    self.lbl_tf_detail.setText(status_text)
                else:
                    self.lbl_scan_device.setText(status_text)
            self._update_queue_buttons()

    def update_system_summary(
        self,
        inventory: Optional[SystemInventory],
        health: Optional[SystemHealthReport],
        assessments: list[CleanupAssessment],
    ) -> None:
        if not health or not inventory:
            return
        hvci = "HVCI aktiv" if health.hvci_running else "HVCI aus"
        sb = (
            "Secure Boot aktiv"
            if health.secure_boot_enabled is True
            else ("Secure Boot aus" if health.secure_boot_enabled is False else "Secure Boot unbekannt")
        )
        self.b_fast.setText(
            f"Kein Auto-Scan  ·  Score {health.health_score}/100  ·  {hvci}  ·  {sb}"
        )
        self.lbl_hero_sub.setText(
            f"System-Score {health.health_score}/100  ·  {hvci}  ·  {sb}  ·  "
            f"{len(inventory.connected_devices)} Geräte geprüft"
        )

    def reset_transfer_banner(self) -> None:
        self.transfer_card.setVisible(False)
        self.lbl_tf_phase.setText("Bereit")
        self.lbl_tf_speed.setText("")
        self.lbl_tf_speed.setVisible(False)
        self.lbl_tf_counts.setText("Geladen: 0 / 0 Dateien  ·  Installiert: 0 / 0")
        self.pb_transfer.setValue(0)
        self.lbl_tf_detail.setText("")
        self.lbl_tf_detail.setToolTip("")

    def update_transfer_progress(self, tp: TransferProgress) -> None:
        if tp.phase in ("DOWNLOAD", "VERIFY", "INSTALL", "ERROR", "DONE") or tp.percent > 0:
            self.transfer_card.setVisible(True)
        phase_labels = {
            "IDLE": "Bereit",
            "DOWNLOAD": f"Herunterladen ({tp.current_file_index}/{tp.total_files})",
            "VERIFY": f"Signaturprüfung ({tp.current_file_index}/{tp.total_files})",
            "INSTALL": f"Installation ({tp.current_file_index}/{tp.total_files})",
            "DONE": (
                "Download & Prüfung abgeschlossen"
                if tp.installed_files == 0 and tp.downloaded_files > 0
                else "Abgeschlossen"
            ),
            "ERROR": "Fehler bei Übertragung",
        }
        self.lbl_tf_phase.setText(phase_labels.get(tp.phase, tp.phase))

        if tp.phase == "DOWNLOAD":
            speed_txt = format_speed_de(tp.speed_bps) if tp.speed_bps > 0 else "verbinde..."
            self.lbl_tf_speed.setText(speed_txt)
            self.lbl_tf_speed.setVisible(True)
        else:
            self.lbl_tf_speed.setText("")
            self.lbl_tf_speed.setVisible(False)

        self.lbl_tf_counts.setText(
            f"Geladen: {tp.downloaded_files} / {tp.total_files} Dateien  ·  "
            f"Installiert: {tp.installed_files} / {tp.total_files}"
        )
        self.pb_transfer.setValue(tp.percent)

        detail_parts: list[str] = []
        if tp.current_file_name:
            detail_parts.append(f"Datei: {tp.current_file_name}")
        if tp.phase == "DOWNLOAD" and tp.total_bytes > 0:
            detail_parts.append(f"{format_bytes_de(tp.bytes_downloaded)} / {format_bytes_de(tp.total_bytes)}")
            detail_parts.append(f"Restzeit: {format_eta_de(tp.eta_seconds)}")
        elif tp.status_text:
            detail_parts.append(tp.status_text)
        detail_txt = "  ·  ".join(detail_parts) or tp.status_text
        self.lbl_tf_detail.setText(detail_txt)
        self.lbl_tf_detail.setToolTip(format_tooltip(detail_txt))

    def set_candidates(self, candidates: list[UpdateCandidate], status_text: str = "") -> None:
        self._has_scanned = True
        self._candidates = list(candidates)
        self._selected_ids = {c.update_id for c in self._candidates}
        self._queued_downloads.clear()
        if status_text and not self.transfer_card.isVisible():
            self.lbl_tf_detail.setText(status_text)
        self.mode_stack.setCurrentIndex(1)
        self._update_hero_banner()
        self._render_cards()
        self._update_queue_buttons()
        if candidates:
            self.tile_sources.lbl_value.setText(f"{len(candidates)} Update(s) gefunden")
        else:
            self.tile_sources.lbl_value.setText("Alle Treiber aktuell")

    def set_uptodate_devices(self, devices: list[DeviceInfo]) -> None:
        self._uptodate_devices = list(devices)

    def set_disconnected_devices(self, devices: list[DeviceInfo]) -> None:
        self._disconnected_devices = list(devices)

    def set_game_components(self, components: list[GameComponentInfo]) -> None:
        self._game_components = list(components)
        self._update_hero_banner()
        self._render_cards()

    def set_queued_downloads(self, items: list[QueuedDriverDownload]) -> None:
        self._queued_downloads = list(items)
        self._render_cards()
        self._update_queue_buttons()

    def _missing_game_components(self) -> list[GameComponentInfo]:
        return [
            c
            for c in self._game_components
            if not c.installed and c.essential and (c.winget_id or c.download_url)
        ]

    def _update_hero_banner(self) -> None:
        cnt = len(self._candidates)
        game_cnt = len(self._missing_game_components())
        if not self._has_scanned:
            self.lbl_hero_title.setText("Bereit für den Treiber-Scan")
            return
        pal = get_palette(self._theme_mode)
        game_verb = "fehlt" if game_cnt == 1 else "fehlen"
        if cnt > 0 and game_cnt > 0:
            self.lbl_hero_title.setText(
                f"<span style='color:{pal['cyan']};'>{cnt} Gerätetreiber</span> veraltet &amp; "
                f"<span style='color:{pal['warn']};'>{game_cnt} Spieletreiber</span> {game_verb}"
            )
        elif cnt > 0:
            self.lbl_hero_title.setText(
                f"<span style='color:{pal['cyan']};'>{cnt} Gerätetreiber</span> veraltet"
            )
        elif game_cnt > 0:
            self.lbl_hero_title.setText(
                f"<span style='color:{pal['ok']};'>Gerätetreiber aktuell</span> · "
                f"<span style='color:{pal['warn']};'>{game_cnt} Spieletreiber</span> {game_verb}"
            )
        else:
            self.lbl_hero_title.setText(
                f"<span style='color:{pal['ok']};'>Alle Gerätetreiber</span> sind aktuell"
            )

    def set_nvidia_branch(self, branch: str) -> None:
        self._nvidia_branch = "studio" if str(branch or "").strip().lower() == "studio" else "game_ready"
        nv_lbl = "NVIDIA (Studio)" if self._nvidia_branch == "studio" else "NVIDIA"
        self.b_fast.setText(f"Kein Auto-Scan  ·  {nv_lbl}, AMD, Intel & Microsoft WHQL-Katalog")
        self.lbl_hero_sub.setText(f"{nv_lbl}, AMD, Intel & Microsoft WHQL-Katalog · 100 % signaturgeprüft")

    def _dismiss_reboot_banner(self) -> None:
        self._reboot_dismissed = True
        self.reboot_banner.setVisible(False)

    def set_reboot_status(
        self,
        pending: bool,
        devices: Optional[list[str]] = None,
        reasons: Optional[list[str]] = None,
        *,
        force_show: bool = False,
    ) -> None:
        if not pending:
            self._reboot_dismissed = False
            self.reboot_banner.setVisible(False)
            return
        if force_show:
            self._reboot_dismissed = False
        if self._reboot_dismissed:
            return
        dev_list = [d for d in (devices or []) if d]
        reason_list = [r for r in (reasons or []) if r]
        if dev_list:
            preview = ", ".join(dev_list[:3])
            if len(dev_list) > 3:
                preview += f" (+{len(dev_list) - 3} weitere)"
            msg = f"Neustart empfohlen: Treiberänderungen warten auf einen Windows-Neustart ({preview})."
        elif reason_list:
            msg = f"Neustart empfohlen: {reason_list[0]}."
        else:
            msg = "Neustart empfohlen: Ein kürzlich aktualisierter Treiber erfordert einen Windows-Neustart."
        self.lbl_reboot_msg.setText(msg)
        self.lbl_reboot_msg.setToolTip("\n".join(dev_list or reason_list))
        self.reboot_banner.setVisible(True)

    def _filtered_candidates(self) -> list[UpdateCandidate]:
        return list(self._candidates)

    def _toggle_outdated_section(self) -> None:
        self._outdated_expanded = not self._outdated_expanded
        self.btn_toggle_outdated.setText("▾" if self._outdated_expanded else "▸")
        self._render_cards()

    def _toggle_game_section(self) -> None:
        self._game_expanded = not self._game_expanded
        self._render_cards()

    def _make_group_header(self, title: str, expanded: bool, toggle_cb) -> QWidget:
        row_w = QWidget()
        r_lay = QHBoxLayout(row_w)
        r_lay.setContentsMargins(4, 4, 4, 2)
        r_lay.setSpacing(8)
        lbl = QLabel(title)
        lbl.setProperty("role", "muted")
        lbl.setStyleSheet("font-size: 12px; font-weight: 600;")
        r_lay.addWidget(lbl)
        r_lay.addStretch()
        btn = QPushButton("▾" if expanded else "▸")
        btn.setProperty("variant", "ghost")
        btn.setFixedSize(24, 20)
        btn.clicked.connect(toggle_cb)
        r_lay.addWidget(btn)
        return row_w

    def _render_cards(self) -> None:
        for card in self._cards:
            self.cards_layout.removeWidget(card)
            card.setParent(None)
            card.deleteLater()
        self._cards.clear()
        self._game_buttons.clear()

        while self.cards_layout.count() > 0:
            item = self.cards_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()

        visible = self._filtered_candidates()
        queued_by_id = {q.candidate.update_id: q for q in self._queued_downloads}

        # 1. Veraltete Treiber
        if self._outdated_expanded:
            if not visible:
                empty_lbl = QLabel(
                    "Keine veralteten Treiber gefunden — Ihr System ist auf dem aktuellen WHQL-Stand."
                )
                empty_lbl.setProperty("role", "muted")
                empty_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                empty_lbl.setStyleSheet("padding: 18px; font-size: 13px;")
                self.cards_layout.addWidget(empty_lbl)
            else:
                for cand in visible:
                    card = DriverCardWidget(
                        cand,
                        checked=(cand.update_id in self._selected_ids),
                        queued_item=queued_by_id.get(cand.update_id),
                    )
                    card.toggled.connect(self._on_card_toggled)
                    card.request_update_one.connect(self._on_update_single)
                    card.request_download_only.connect(self._on_download_single)
                    card.request_open_report.connect(self.request_open_preflight_for_item.emit)
                    card.request_show_block_reason.connect(self.request_show_block_reason.emit)
                    card.request_show_details.connect(self._show_candidate_details)
                    card.request_ignore.connect(self.request_ignore_candidate.emit)
                    if self._is_scanning:
                        card.btn_upd.setEnabled(False)
                        card.btn_more.setEnabled(False)
                        card.chk.setEnabled(False)
                    self._cards.append(card)
                    self.cards_layout.addWidget(card)

        # 2. Spieletreiber (fehlende / installierbare Laufzeitkomponenten)
        missing_games = self._missing_game_components()
        if missing_games:
            self.cards_layout.addWidget(
                self._make_group_header(
                    f"Spieletreiber ({len(missing_games)})",
                    self._game_expanded,
                    self._toggle_game_section,
                )
            )
            if self._game_expanded:
                for comp in missing_games:
                    self.cards_layout.addWidget(self._make_game_row(comp))

        self.cards_layout.addStretch()

    def _make_game_row(self, comp: GameComponentInfo) -> QFrame:
        row = QFrame()
        row.setObjectName("DriverCard")
        row.setFixedHeight(48)
        lay = QHBoxLayout(row)
        lay.setContentsMargins(12, 5, 10, 5)
        lay.setSpacing(10)

        lbl_ic = QLabel()
        lbl_ic.setFixedSize(26, 26)
        lbl_ic.setPixmap(create_category_pixmap("System", 24))
        lay.addWidget(lbl_ic)

        lbl_name = ElidedLabel(comp.name)
        lbl_name.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        lbl_name.setStyleSheet("font-size: 12px; font-weight: 500;")
        lbl_name.setToolTip(format_tooltip([comp.name, comp.description]))
        lay.addWidget(lbl_name, 1)

        lbl_st = QLabel(f"Status: {comp.status_text}")
        lbl_st.setProperty("role", "muted")
        lbl_st.setStyleSheet("font-size: 12px;")
        lay.addWidget(lbl_st)

        lbl_sh = QLabel()
        lbl_sh.setFixedSize(18, 18)
        lbl_sh.setPixmap(create_whql_shield_pixmap(17))
        lbl_sh.setToolTip("Offizielles Microsoft-Paket mit Signaturprüfung")
        lay.addWidget(lbl_sh)

        btn = QPushButton("Aktualisieren")
        btn.setProperty("variant", "driver_upd")
        btn.setFixedSize(98, 28)
        btn.setEnabled(not self._is_scanning)
        btn.clicked.connect(lambda _ch=False, item=comp: self.request_install_game_component.emit(item))
        self._game_buttons.append(btn)
        lay.addWidget(btn)
        return row

    def _on_card_toggled(self, uid: str, checked: bool) -> None:
        if checked:
            self._selected_ids.add(uid)
        else:
            self._selected_ids.discard(uid)
        self._update_queue_buttons()

    def _find_ready_queued(self, candidates: list[UpdateCandidate]) -> Optional[list[QueuedDriverDownload]]:
        from pathlib import Path
        q_by_id = {q.candidate.update_id: q for q in self._queued_downloads if q.ready_to_install}
        matched: list[QueuedDriverDownload] = []
        for c in candidates:
            q = q_by_id.get(c.update_id)
            if q is None:
                return None
            if not q.is_wua and (not q.local_file_path or not Path(q.local_file_path).is_file()):
                return None
            matched.append(q)
        return matched

    def _on_update_single(self, cand: UpdateCandidate) -> None:
        ready = self._find_ready_queued([cand])
        if ready:
            self.request_install_queued.emit(
                ready,
                self.chk_restore_point.isChecked(),
                self.chk_backup_driver.isChecked(),
            )
            return
        self.request_batch_download.emit(
            [cand],
            True,
            self.chk_restore_point.isChecked(),
            self.chk_backup_driver.isChecked(),
        )

    def _on_download_single(self, cand: UpdateCandidate) -> None:
        self.request_batch_download.emit(
            [cand],
            False,
            self.chk_restore_point.isChecked(),
            self.chk_backup_driver.isChecked(),
        )

    def _show_candidate_details(self, cand: UpdateCandidate) -> None:
        DriverDetailsDialog(cand, parent=self.window()).exec()

    def _on_master_check_clicked(self, checked: bool) -> None:
        if checked:
            self._select_all()
        else:
            self._select_none()

    def _select_all(self) -> None:
        self._selected_ids = {c.update_id for c in self._candidates}
        self._render_cards()
        self._update_queue_buttons()

    def _select_none(self) -> None:
        self._selected_ids.clear()
        self._render_cards()
        self._update_queue_buttons()

    def _selected_candidates(self) -> list[UpdateCandidate]:
        return [c for c in self._candidates if c.update_id in self._selected_ids]

    def _update_queue_buttons(self) -> None:
        sel = self._selected_candidates()
        total_b = sum(max(0, c.size_bytes) for c in sel)
        ready = [q for q in self._queued_downloads if q.ready_to_install]

        self.chk_select_all.blockSignals(True)
        self.chk_select_all.setText(f"Veraltet ({len(sel)}/{len(self._candidates)})")
        self.chk_select_all.setChecked(len(self._candidates) > 0 and len(sel) == len(self._candidates))
        self.chk_select_all.blockSignals(False)

        if sel:
            self.lbl_queue_info.setText(
                f"{format_bytes_de(total_b)}"
                + (f"  ·  {len(ready)} bereit" if ready else "")
            )
        else:
            self.lbl_queue_info.setText("Keine Auswahl")
        self.btn_update_all.setEnabled((not self._is_scanning) and len(sel) > 0)
        file_word = "Datei" if len(sel) == 1 else "Dateien"
        self.btn_download_selected.setText(f"Laden && prüfen ({len(sel)} {file_word})")
        self.btn_download_selected.setEnabled((not self._is_scanning) and len(sel) > 0)
        self.btn_install_ready.setText(f"Installieren ({len(ready)} bereit)")
        self.btn_install_ready.setEnabled((not self._is_scanning) and len(ready) > 0)
        self.btn_install_ready.setVisible(len(ready) > 0)

    def _on_update_all_one_click(self) -> None:
        sel = self._selected_candidates()
        if sel:
            if self.chk_auto_install_after.isChecked():
                ready = self._find_ready_queued(sel)
                if ready:
                    self.request_install_queued.emit(
                        ready,
                        self.chk_restore_point.isChecked(),
                        self.chk_backup_driver.isChecked(),
                    )
                    return
            self.request_batch_download.emit(
                sel,
                self.chk_auto_install_after.isChecked(),
                self.chk_restore_point.isChecked(),
                self.chk_backup_driver.isChecked(),
            )

    def _on_download_only_selected(self) -> None:
        sel = self._selected_candidates()
        if sel:
            self.request_batch_download.emit(
                sel,
                False,
                self.chk_restore_point.isChecked(),
                self.chk_backup_driver.isChecked(),
            )

    def _on_install_ready(self) -> None:
        ready = [q for q in self._queued_downloads if q.ready_to_install]
        if ready:
            self.request_install_queued.emit(
                ready,
                self.chk_restore_point.isChecked(),
                self.chk_backup_driver.isChecked(),
            )
