"""Moderne DriverStore-Treiberbereinigung: Klare Status-Badges & direkter pnputil-Export."""

from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from treibwerk.config import get_class_display_name_de
from treibwerk.models import CleanupAssessment, CleanupSafetyState, format_bytes_de, format_date_de
from treibwerk.ui.theme import (
    ElidedLabel,
    create_category_pixmap,
    create_status_circle_pixmap,
    detect_icon_vendor,
    format_tooltip,
    get_palette,
)


class CleanerCardWidget(QFrame):
    """Einzelne DriverStore-Paketkarte im modernen Obsidian-Saphir-Design."""

    toggled = pyqtSignal(str, bool)

    def __init__(
        self,
        assessment: CleanupAssessment,
        checked: bool,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.assessment = assessment
        pkg = assessment.package
        pub_l = pkg.published_name.lower()
        self.setObjectName("DriverCard")
        self.setMinimumHeight(58)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 6, 12, 6)
        lay.setSpacing(10)

        # 1. Checkbox (deaktiviert bei ausgeschlossenen Peripherie-/Inbox-Treibern)
        self.chk = QCheckBox()
        can_clean = assessment.eligible_for_cleanup and not assessment.hard_locked
        self.chk.setEnabled(can_clean)
        self.chk.setChecked(checked and can_clean)
        self.chk.toggled.connect(lambda st: self.toggled.emit(pub_l, st))
        lay.addWidget(self.chk)

        # 2. Glänzendes Hardware- / Hersteller-Icon
        lbl_icon = QLabel()
        lbl_icon.setFixedSize(32, 32)
        pkg_vendor = detect_icon_vendor(pkg.provider_name, pkg.original_name)
        lbl_icon.setPixmap(create_category_pixmap(pkg.class_name, 32, vendor=pkg_vendor))
        lay.addWidget(lbl_icon)

        # 3. INF-Name + Status-Badge + Klasse + Details
        info_col = QVBoxLayout()
        info_col.setSpacing(3)
        top_line = QHBoxLayout()
        top_line.setSpacing(8)

        cls_de = get_class_display_name_de(pkg.class_name)
        inf_full = f"{cls_de}  ·  {pkg.original_name} ({pkg.published_name})"
        lbl_inf = ElidedLabel(inf_full)
        lbl_inf.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        lbl_inf.setMinimumWidth(110)
        lbl_inf.setStyleSheet("font-size: 13px; font-weight: 700;")
        lbl_inf.setToolTip(inf_full)
        top_line.addWidget(lbl_inf)

        badge_map = {
            CleanupSafetyState.SAFE_SUPERSEDED: ("whql", "Veraltet (Ersetzt)"),
            CleanupSafetyState.SAFE_ORPHANED: ("warn", "Verwaist"),
            CleanupSafetyState.CLEANABLE_DISCONNECTED: ("ms", "Getrenntes Gerät"),
            CleanupSafetyState.CLEANABLE_ACTIVE: ("amd", "Aktiv / Gerät"),
            CleanupSafetyState.EXCLUDED_PERIPHERAL: ("muted", assessment.reason_title),
            CleanupSafetyState.LOCKED_BOOT_SERVICE: ("muted", assessment.reason_title),
            CleanupSafetyState.LOCKED_CRITICAL_ONLY: ("muted", assessment.reason_title),
            CleanupSafetyState.LOCKED_INBOX: ("muted", "Ausgeschlossen (Inbox)"),
        }
        b_prop, b_txt = badge_map.get(assessment.safety_state, ("muted", assessment.reason_title))
        lbl_badge = QLabel(b_txt)
        lbl_badge.setProperty("badge", b_prop)
        lbl_badge.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        lbl_badge.setMaximumWidth(230)
        lbl_badge.setToolTip(b_txt)
        top_line.addWidget(lbl_badge)

        top_line.addStretch()
        info_col.addLayout(top_line)

        prov_txt = pkg.provider_name or "-"
        sub_full = f"{prov_txt}  ·  {assessment.reason_details}"
        lbl_sub = ElidedLabel(sub_full)
        lbl_sub.setProperty("role", "muted")
        lbl_sub.setToolTip(format_tooltip([assessment.reason_title, sub_full]))
        info_col.addWidget(lbl_sub)
        lay.addLayout(info_col, 1)

        # 4. Rechtsbündig: Version/Datum + Größe
        ver_box = QWidget()
        ver_box.setMinimumWidth(165)
        ver_box.setMaximumWidth(205)
        ver_col = QVBoxLayout(ver_box)
        ver_col.setContentsMargins(0, 0, 0, 0)
        ver_col.setSpacing(2)
        ver_col.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        ver_txt = f"v{pkg.driver_version or '-'} · {format_date_de(pkg.driver_date)}"
        lbl_ver = ElidedLabel(ver_txt)
        lbl_ver.setProperty("role", "muted")
        lbl_ver.setStyleSheet("font-size: 11px;")
        lbl_ver.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        lbl_ver.setToolTip(ver_txt)
        ver_col.addWidget(lbl_ver)

        if can_clean:
            lbl_sz = QLabel(format_bytes_de(pkg.size_bytes))
            lbl_sz.setProperty("role", "size_accent")
        else:
            lbl_sz = QLabel("Geschützt")
            lbl_sz.setProperty("role", "muted")
        lbl_sz.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        ver_col.addWidget(lbl_sz)
        lay.addWidget(ver_box, 0)


class CleanerView(QWidget):
    """Direkte DriverStore-Bereinigung im modernen Kartenlayout."""

    request_execute_cleanup = pyqtSignal(list)     # list[CleanupAssessment]

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._all_assessments: list[CleanupAssessment] = []
        self._visible_assessments: list[CleanupAssessment] = []
        self._selected_infs: set[str] = set()
        self._cards: list[CleanerCardWidget] = []
        self._safety_unlocked: bool = True
        self._theme_mode: str = "dark"
        self._is_busy: bool = False

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 14, 20, 12)
        root.setSpacing(10)

        # --- 1. Aufgeräumte Hero-Kopfzeile ---
        hero_card = QFrame()
        hero_card.setObjectName("HeroCard")
        hc_top = QHBoxLayout(hero_card)
        hc_top.setContentsMargins(18, 14, 18, 14)
        hc_top.setSpacing(14)

        self.lbl_hero_icon = QLabel()
        self.lbl_hero_icon.setFixedSize(40, 40)
        self.lbl_hero_icon.setPixmap(create_status_circle_pixmap("ready", 40))
        hc_top.addWidget(self.lbl_hero_icon, 0, Qt.AlignmentFlag.AlignVCenter)

        title_col = QVBoxLayout()
        title_col.setSpacing(3)

        self.lbl_hero_title = QLabel("Treiberbereinigung (DriverStore)")
        self.lbl_hero_title.setTextFormat(Qt.TextFormat.RichText)
        self.lbl_hero_title.setWordWrap(True)
        self.lbl_hero_title.setStyleSheet("font-size: 16px; font-weight: 700;")
        title_col.addWidget(self.lbl_hero_title)

        self.lbl_hero_sub = QLabel(
            "Direkte DriverStore-Bereinigung · System-, Boot-, Netzwerk- & Peripherietreiber bleiben geschützt."
        )
        self.lbl_hero_sub.setProperty("role", "muted")
        self.lbl_hero_sub.setWordWrap(True)
        self.lbl_hero_sub.setStyleSheet("font-size: 12px;")
        title_col.addWidget(self.lbl_hero_sub)
        hc_top.addLayout(title_col, 1)

        self.btn_execute = QPushButton("Ausgewählte bereinigen")
        self.btn_execute.setProperty("variant", "danger_cta")
        self.btn_execute.setMinimumHeight(38)
        self.btn_execute.setMinimumWidth(185)
        self.btn_execute.setEnabled(False)
        self.btn_execute.clicked.connect(self._on_execute)
        hc_top.addWidget(self.btn_execute, 0, Qt.AlignmentFlag.AlignVCenter)
        root.addWidget(hero_card)

        # --- 2. Zweizeilige Filter- & Auswahlleiste ---
        filter_row = QHBoxLayout()
        filter_row.setSpacing(10)

        self.cmb_filter = QComboBox()
        self.cmb_filter.setMinimumWidth(220)
        self.cmb_filter.setMaximumWidth(280)
        self.cmb_filter.view().setMinimumWidth(340)
        self.cmb_filter.addItem("Alle DriverStore-Pakete", "ALL")
        self.cmb_filter.addItem("Empfohlen (Veraltet & verwaist)", "RECOMMENDED")
        self.cmb_filter.addItem("Alle bereinigbaren Pakete", "CLEANABLE")
        self.cmb_filter.addItem("Nur aktive Gerätepakete", "ACTIVE")
        self.cmb_filter.addItem("Geschützte Pakete", "EXCLUDED")
        self.cmb_filter.currentIndexChanged.connect(self._apply_filter)
        filter_row.addWidget(self.cmb_filter)

        self.inp_search = QLineEdit()
        self.inp_search.setPlaceholderText("Treiber, Hersteller oder .inf suchen...")
        self.inp_search.setClearButtonEnabled(True)
        self.inp_search.setMinimumWidth(180)
        self.inp_search.textChanged.connect(self._apply_filter)
        filter_row.addWidget(self.inp_search, 1)
        root.addLayout(filter_row)

        sel_row = QHBoxLayout()
        sel_row.setSpacing(8)

        lbl_sel_prefix = QLabel("Auswahl:")
        lbl_sel_prefix.setProperty("role", "muted")
        lbl_sel_prefix.setStyleSheet("font-size: 12px; font-weight: 600;")
        sel_row.addWidget(lbl_sel_prefix)

        self.btn_select_recommended = QPushButton("Empfohlene")
        self.btn_select_recommended.setFixedHeight(28)
        self.btn_select_recommended.setStyleSheet("padding: 2px 12px; font-size: 12px;")
        self.btn_select_recommended.setToolTip("Alle veralteten, verwaisten & getrennten Pakete markieren")
        self.btn_select_recommended.clicked.connect(self._select_recommended)
        sel_row.addWidget(self.btn_select_recommended)

        self.btn_select_all_cleanable = QPushButton("Alle bereinigbaren")
        self.btn_select_all_cleanable.setFixedHeight(28)
        self.btn_select_all_cleanable.setStyleSheet("padding: 2px 12px; font-size: 12px;")
        self.btn_select_all_cleanable.setToolTip("Alle bereinigbaren Pakete inkl. aktiver OEM-Pakete markieren")
        self.btn_select_all_cleanable.clicked.connect(self._select_all_cleanable)
        sel_row.addWidget(self.btn_select_all_cleanable)

        self.btn_clear_sel = QPushButton("Aufheben")
        self.btn_clear_sel.setProperty("variant", "ghost")
        self.btn_clear_sel.setFixedHeight(28)
        self.btn_clear_sel.setStyleSheet("padding: 2px 10px; font-size: 12px;")
        self.btn_clear_sel.setEnabled(False)
        self.btn_clear_sel.clicked.connect(self._clear_selection)
        sel_row.addWidget(self.btn_clear_sel)
        sel_row.addStretch(1)

        self.lbl_selection_summary = QLabel("Ausgewählt: 0 Pakete (0 B)")
        self.lbl_selection_summary.setProperty("role", "chip")
        sel_row.addWidget(self.lbl_selection_summary)
        root.addLayout(sel_row)

        # --- 3. Scrollbare Karten-Liste ---
        self.scroll_cards = QScrollArea()
        self.scroll_cards.setWidgetResizable(True)
        self.scroll_cards.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll_cards.setFrameShape(QFrame.Shape.NoFrame)
        self.cards_container = QWidget()
        self.cards_container.setObjectName("ScrollContent")
        self.cards_layout = QVBoxLayout(self.cards_container)
        self.cards_layout.setContentsMargins(2, 2, 6, 2)
        self.cards_layout.setSpacing(7)
        self.cards_layout.addStretch()
        self.scroll_cards.setWidget(self.cards_container)
        root.addWidget(self.scroll_cards, 1)

    @property
    def safety_unlocked(self) -> bool:
        return self._safety_unlocked

    def visible_card_count(self) -> int:
        return len(self._cards)

    def lock_again(self) -> None:
        self._selected_infs.clear()
        self._render_cards()

    def set_assessments(self, assessments: list[CleanupAssessment]) -> None:
        self._all_assessments = list(assessments)
        valid_infs = {
            a.package.published_name.lower()
            for a in self._all_assessments
            if a.eligible_for_cleanup and not a.hard_locked
        }
        self._selected_infs &= valid_infs
        self._update_hero_stats()
        self._apply_filter()

    def set_theme_mode(self, mode: str) -> None:
        self._theme_mode = "light" if mode == "light" else "dark"
        if self._all_assessments:
            self._update_hero_stats()

    def set_busy(self, busy: bool) -> None:
        self._is_busy = bool(busy)
        self.cmb_filter.setEnabled(not self._is_busy)
        self.inp_search.setEnabled(not self._is_busy)
        for card in self._cards:
            can_clean = card.assessment.eligible_for_cleanup and not card.assessment.hard_locked
            card.chk.setEnabled((not self._is_busy) and can_clean)
        self.btn_execute.setEnabled(not self._is_busy and len(self._get_selected_assessments()) > 0)
        self.btn_select_recommended.setEnabled(not self._is_busy and bool(self._all_assessments))
        self.btn_select_all_cleanable.setEnabled(not self._is_busy and bool(self._all_assessments))
        self.btn_clear_sel.setEnabled(not self._is_busy and len(self._get_selected_assessments()) > 0)

    def _update_hero_stats(self) -> None:
        cleanable = [a for a in self._all_assessments if a.eligible_for_cleanup and not a.hard_locked]
        rec = [
            a for a in cleanable
            if a.safety_state in (
                CleanupSafetyState.SAFE_SUPERSEDED,
                CleanupSafetyState.SAFE_ORPHANED,
                CleanupSafetyState.CLEANABLE_DISCONNECTED,
            )
        ]
        excl = [a for a in self._all_assessments if not a.eligible_for_cleanup or a.hard_locked]
        size_all = format_bytes_de(sum(a.package.size_bytes for a in cleanable))
        size_rec = format_bytes_de(sum(a.package.size_bytes for a in rec))
        pal = get_palette(self._theme_mode)
        self.lbl_hero_icon.setPixmap(create_status_circle_pixmap("outdated" if rec else "ok", 40))
        pkg_word = "bereinigbares Paket" if len(cleanable) == 1 else "bereinigbare Pakete"
        self.lbl_hero_title.setText(
            f"<span style='color:{pal['cyan']};'>{len(cleanable)} {pkg_word}</span> · {size_all}"
        )
        sub_msg = f"Empfohlen: {len(rec)} ({size_rec})  ·  Geschützt: {len(excl)} Pakete"
        self.lbl_hero_sub.setText(sub_msg)
        self.lbl_hero_sub.setToolTip(
            format_tooltip(
                [
                    "Automatisch geschützte Treiberklassen:",
                    "Monitore, Drucker, Tastatur, Maus, aktive Boot-/Systemdienste, TPM, Antivirus, Firmware, Chipsatz, Speicher, Netzwerk/WLAN & Windows-Inbox.",
                ]
            )
        )

    def _apply_filter(self) -> None:
        mode = self.cmb_filter.currentData()
        q = self.inp_search.text().strip().lower()
        out: list[CleanupAssessment] = []
        for a in self._all_assessments:
            if mode == "RECOMMENDED" and a.safety_state not in (
                CleanupSafetyState.SAFE_SUPERSEDED,
                CleanupSafetyState.SAFE_ORPHANED,
                CleanupSafetyState.CLEANABLE_DISCONNECTED,
            ):
                continue
            elif mode == "CLEANABLE" and (not a.eligible_for_cleanup or a.hard_locked):
                continue
            elif mode == "ACTIVE" and a.safety_state != CleanupSafetyState.CLEANABLE_ACTIVE:
                continue
            elif mode == "EXCLUDED" and a.safety_state not in (
                CleanupSafetyState.EXCLUDED_PERIPHERAL,
                CleanupSafetyState.LOCKED_INBOX,
                CleanupSafetyState.LOCKED_BOOT_SERVICE,
                CleanupSafetyState.LOCKED_CRITICAL_ONLY,
            ):
                continue

            if q:
                pkg = a.package
                cls_de = get_class_display_name_de(pkg.class_name).lower()
                blob = (
                    f"{pkg.published_name} {pkg.original_name} {pkg.provider_name} "
                    f"{pkg.class_name} {cls_de} {a.reason_title} {a.reason_details}"
                ).lower()
                if q not in blob:
                    continue
            out.append(a)
        self._visible_assessments = out
        self._render_cards()

    def _render_cards(self) -> None:
        for c in self._cards:
            self.cards_layout.removeWidget(c)
            c.setParent(None)
            c.deleteLater()
        self._cards.clear()

        while self.cards_layout.count() > 0:
            item = self.cards_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()

        if not self._visible_assessments:
            lbl = QLabel(
                "Noch keine DriverStore-Pakete geladen — bitte zuerst unter „Updates“ scannen."
                if not self._all_assessments
                else "Keine Pakete für diesen Filter gefunden."
            )
            lbl.setProperty("role", "muted")
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lbl.setStyleSheet("padding: 28px; font-size: 13px;")
            self.cards_layout.addWidget(lbl)
        else:
            for a in self._visible_assessments:
                pub_l = a.package.published_name.lower()
                card = CleanerCardWidget(a, checked=(pub_l in self._selected_infs))
                can_clean = a.eligible_for_cleanup and not a.hard_locked
                card.chk.setEnabled((not self._is_busy) and can_clean)
                card.toggled.connect(self._on_card_toggled)
                self._cards.append(card)
                self.cards_layout.addWidget(card)

        self.cards_layout.addStretch()
        self._update_selection_summary()

    def _on_card_toggled(self, pub_l: str, checked: bool) -> None:
        if checked:
            self._selected_infs.add(pub_l)
        else:
            self._selected_infs.discard(pub_l)
        self._update_selection_summary()

    def _select_recommended(self) -> None:
        self._selected_infs = {
            a.package.published_name.lower()
            for a in self._all_assessments
            if a.eligible_for_cleanup
            and not a.hard_locked
            and a.safety_state
            in (
                CleanupSafetyState.SAFE_SUPERSEDED,
                CleanupSafetyState.SAFE_ORPHANED,
                CleanupSafetyState.CLEANABLE_DISCONNECTED,
            )
        }
        self._render_cards()

    def _select_all_cleanable(self) -> None:
        self._selected_infs = {
            a.package.published_name.lower()
            for a in self._all_assessments
            if a.eligible_for_cleanup and not a.hard_locked
        }
        self._render_cards()

    def _clear_selection(self) -> None:
        self._selected_infs.clear()
        self._render_cards()

    def _get_selected_assessments(self) -> list[CleanupAssessment]:
        return [
            a
            for a in self._all_assessments
            if a.package.published_name.lower() in self._selected_infs
            and a.eligible_for_cleanup
            and not a.hard_locked
        ]

    def _update_selection_summary(self) -> None:
        sel = self._get_selected_assessments()
        total_b = sum(a.package.size_bytes for a in sel)
        pkg_lbl = "Paket" if len(sel) == 1 else "Pakete"
        self.lbl_selection_summary.setText(f"Ausgewählt: {len(sel)} {pkg_lbl} ({format_bytes_de(total_b)})")
        role = "chip_accent" if sel else "chip"
        if self.lbl_selection_summary.property("role") != role:
            self.lbl_selection_summary.setProperty("role", role)
            st = self.lbl_selection_summary.style()
            if st is not None:
                st.unpolish(self.lbl_selection_summary)
                st.polish(self.lbl_selection_summary)
        self.btn_clear_sel.setEnabled(not self._is_busy and len(sel) > 0)
        self.btn_execute.setEnabled(not self._is_busy and len(sel) > 0)
        if sel:
            self.btn_execute.setText(f"Bereinigen ({len(sel)} · {format_bytes_de(total_b)})")
        else:
            self.btn_execute.setText("Ausgewählte bereinigen")

    def _on_execute(self) -> None:
        sel = self._get_selected_assessments()
        if sel:
            self.request_execute_cleanup.emit(sel)
