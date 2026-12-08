"""Sicherheits-Dialoge: 6-Schichten-Bereinigungsbestätigung & NVIDIA Clean-Install/Tweaker."""

from __future__ import annotations

from datetime import datetime
import os
from pathlib import Path
import subprocess
from typing import Optional

from PyQt6.QtCore import QEvent, QObject, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from treibwerk.config import CLEANUP_CONFIRMATION_WORD, get_class_display_name_de
from treibwerk.core.amd_adrenalin import AmdAdrenalinOptions
from treibwerk.core.backup_vault import ExportedDriverCandidate
from treibwerk.core.nvidia_cleanstall import NvidiaCleanstallOptions
from treibwerk.core.portable_guard import PortableFolderStatus, assess_portable_folder
from treibwerk.core.scanner import get_driverstore_inf_location
from treibwerk.models import BackupEntry, CleanupAssessment, DeviceInfo, DriverPackage, UpdateCandidate, format_bytes_de, format_date_de
from treibwerk.ui.theme import (
    ElidedLabel,
    apply_windows_titlebar_theme,
    create_app_icon,
    create_category_icon,
    create_category_pixmap,
    create_status_circle_pixmap,
    create_whql_shield_pixmap,
    detect_icon_vendor,
    format_tooltip,
    get_palette,
)


class _DialogTitlebarFilter(QObject):
    """Wendet die Windows-11-DWM-Titelleiste auch nach Show/WindowFlags-Neuerstellung sauber an."""

    def eventFilter(self, obj, event) -> bool:
        if event.type() == QEvent.Type.Show and isinstance(obj, QDialog):
            mode = str(getattr(obj, "_titlebar_mode", "dark") or "dark")
            apply_windows_titlebar_theme(obj, mode, use_bg_color=True)
        return super().eventFilter(obj, event)


def _apply_dialog_titlebar(dlg: QDialog, parent: QWidget | None) -> None:
    mode = str(getattr(parent, "theme_mode", "dark") or "dark")
    setattr(dlg, "_titlebar_mode", mode)
    flt = _DialogTitlebarFilter(dlg)
    setattr(dlg, "_titlebar_filter", flt)
    dlg.installEventFilter(flt)
    apply_windows_titlebar_theme(dlg, mode, use_bg_color=True)


class SafeCleanupConfirmDialog(QDialog):
    """Mehrstufiger Sicherheitsdialog vor realer DriverStore-Bereinigung (erfordert Wort 'BEREINIGEN')."""

    def __init__(self, assessments: list[CleanupAssessment], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Sicherheitsbestätigung — Direkte OEM-Treiberbereinigung")
        self.resize(780, 520)
        self.setMinimumSize(700, 480)
        _apply_dialog_titlebar(self, parent)
        self.confirmed_token = ""

        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        banner = QFrame()
        banner.setObjectName("BannerWarn")
        b_lay = QVBoxLayout(banner)
        lbl_b = QLabel(
            "LETZTE SICHERHEITSPRÜFUNG VOR DER DRIVERSTORE-BEREINIGUNG\n"
            "• Monitore, Drucker, Tastaturen, Mäuse, Windows-Inbox-Treiber sowie aktive Boot-, Sicherheits-, Chipsatz- und Netzwerkpakete bleiben geschützt.\n"
            "• Die Entfernung erfolgt direkt über das Windows-eigene Werkzeug pnputil."
        )
        lbl_b.setWordWrap(True)
        lbl_b.setProperty("role", "muted")
        b_lay.addWidget(lbl_b)
        layout.addWidget(banner)

        total_mb = sum(a.package.size_bytes for a in assessments) / (1024 * 1024)
        lbl_sum = QLabel(f"Ausgewählte Pakete: {len(assessments)}  |  Freizugebender Speicherplatz: {total_mb:.1f} MB")
        lbl_sum.setProperty("role", "section")
        layout.addWidget(lbl_sum)

        tbl = QTableWidget(len(assessments), 5)
        tbl.setHorizontalHeaderLabels(["OEM INF", "Original", "Anbieter", "Größe", "Nachweis"])
        tbl.verticalHeader().setVisible(False)
        thdr = tbl.horizontalHeader()
        thdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        thdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        thdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        thdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        thdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        for row, a in enumerate(assessments):
            tbl.setItem(row, 0, QTableWidgetItem(a.package.published_name))
            tbl.setItem(row, 1, QTableWidgetItem(a.package.original_name))
            tbl.setItem(row, 2, QTableWidgetItem(a.package.provider_name))
            tbl.setItem(row, 3, QTableWidgetItem(f"{a.package.size_mb:.1f} MB"))
            tbl.setItem(row, 4, QTableWidgetItem(a.reason_title))
        layout.addWidget(tbl, 1)

        # Bestätigungswort-Eingabe
        lbl_prompt = QLabel(
            f"Tippen Sie zur bewussten Freigabe exakt das Wort  <b>{CLEANUP_CONFIRMATION_WORD}</b>  ein:"
        )
        layout.addWidget(lbl_prompt)

        self.inp_token = QLineEdit()
        self.inp_token.setPlaceholderText(f"Hier '{CLEANUP_CONFIRMATION_WORD}' eingeben...")
        self.inp_token.textChanged.connect(self._on_text_changed)
        layout.addWidget(self.inp_token)

        btns = QHBoxLayout()
        btns.addStretch()
        btn_cancel = QPushButton("Abbrechen (Nichts verändern)")
        btn_cancel.clicked.connect(self.reject)
        btns.addWidget(btn_cancel)

        self.btn_confirm = QPushButton("Jetzt bereinigen")
        self.btn_confirm.setProperty("variant", "warning")
        self.btn_confirm.setEnabled(False)
        self.btn_confirm.clicked.connect(self._accept_confirmed)
        btns.addWidget(self.btn_confirm)
        layout.addLayout(btns)

    def _on_text_changed(self, text: str) -> None:
        ok = text.strip().upper() == CLEANUP_CONFIRMATION_WORD
        self.btn_confirm.setEnabled(ok)

    def _accept_confirmed(self) -> None:
        self.confirmed_token = self.inp_token.text().strip().upper()
        self.accept()


class NvidiaInstallModeDialog(QDialog):
    """Integrierter 2-Seiten-Dialog nach NVIDIA-Download: Moduswahl & eigener deutscher Clean-Install/Tweaker."""

    def __init__(
        self,
        driver_title: str,
        local_exe_path: str,
        size_bytes: int = 0,
        available_components: Optional[set[str]] = None,
        parent: QWidget | None = None,
        *,
        initial_options: Optional[NvidiaCleanstallOptions] = None,
    ) -> None:
        super().__init__(parent)
        self.local_exe_path = str(local_exe_path)
        self.available_components = {c.lower() for c in available_components} if available_components else None
        self.selected_mode: str = ""
        self.cleanstall_options: Optional[NvidiaCleanstallOptions] = None
        self.remember_profile: bool = False
        self._initial_options = initial_options

        self.setWindowTitle("NVIDIA-Treiber installieren")
        self.setWindowIcon(create_app_icon(64))
        self.resize(740, 540)
        self.setMinimumSize(680, 500)
        _apply_dialog_titlebar(self, parent)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        # --- Kopf-Karte mit GPU-Icon, Badges & verifizierter lokaler Datei ---
        hdr_card = QFrame()
        hdr_card.setObjectName("Card")
        hc_lay = QHBoxLayout(hdr_card)
        hc_lay.setContentsMargins(14, 10, 14, 10)
        hc_lay.setSpacing(12)

        lbl_gpu = QLabel()
        lbl_gpu.setFixedSize(40, 40)
        lbl_gpu.setPixmap(create_category_pixmap("Display", 38, vendor="nvidia"))
        hc_lay.addWidget(lbl_gpu)

        info_col = QVBoxLayout()
        info_col.setSpacing(4)
        top_row = QHBoxLayout()
        top_row.setSpacing(8)

        lbl_title = ElidedLabel(driver_title or "NVIDIA GeForce WHQL-Treiber")
        lbl_title.setStyleSheet("font-size: 14px; font-weight: 700;")
        lbl_title.setToolTip(driver_title or "NVIDIA GeForce WHQL-Treiber")
        top_row.addWidget(lbl_title, 1)

        b_nv = QLabel("NVIDIA")
        b_nv.setProperty("badge", "nvidia")
        top_row.addWidget(b_nv)

        lbl_sh = QLabel()
        lbl_sh.setFixedSize(16, 16)
        lbl_sh.setPixmap(create_whql_shield_pixmap(16))
        top_row.addWidget(lbl_sh)

        b_whql = QLabel("WHQL")
        b_whql.setProperty("badge", "whql")
        top_row.addWidget(b_whql)
        info_col.addLayout(top_row)

        exe_p = Path(self.local_exe_path)
        sz_txt = f"  ·  {format_bytes_de(size_bytes)}" if size_bytes else ""
        lbl_file = ElidedLabel(f"Lokale Datei: {exe_p.name}{sz_txt}")
        lbl_file.setProperty("role", "muted")
        lbl_file.setToolTip(self.local_exe_path)
        info_col.addWidget(lbl_file)
        hc_lay.addLayout(info_col, 1)

        self.btn_open_dir = QPushButton("Ordner")
        self.btn_open_dir.setProperty("variant", "ghost")
        self.btn_open_dir.setToolTip("Treiber-Ordner im Explorer öffnen")
        self.btn_open_dir.clicked.connect(self._open_driver_folder)
        hc_lay.addWidget(self.btn_open_dir)
        root.addWidget(hdr_card)

        # --- 2-Seiten-Stack: Seite 0 (Moduswahl) | Seite 1 (Eigener Clean-Install & Tweaker) ---
        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_page_mode())
        self.pages.addWidget(self._build_page_tweaker())
        root.addWidget(self.pages, 1)

        if self._initial_options is not None:
            matched_btn = self._matching_preset_button(self._initial_options)
            self._apply_preset(self._initial_options, matched_btn)
            if matched_btn is None:
                for b in (self.btn_preset_minimal, self.btn_preset_gaming, self.btn_preset_full):
                    b.setProperty("variant", "")
                    b.style().unpolish(b)
                    b.style().polish(b)
                    b.update()
            self.lbl_saved_profile_badge.setVisible(True)
        else:
            self._apply_preset(NvidiaCleanstallOptions.gaming(), self.btn_preset_gaming)

    def _build_page_mode(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 2, 0, 0)
        lay.setSpacing(10)

        cards_row = QHBoxLayout()
        cards_row.setSpacing(12)

        # Linke Karte: Eigener Clean-Install & Tweaker (Empfohlen)
        card_tweak = QFrame()
        card_tweak.setObjectName("Card")
        ct_lay = QVBoxLayout(card_tweak)
        ct_lay.setContentsMargins(14, 12, 14, 12)
        ct_lay.setSpacing(8)

        ct_hdr = QHBoxLayout()
        ct_hdr.setSpacing(6)
        lbl_ct = QLabel("Tweaken (Clean-Install)")
        lbl_ct.setStyleSheet("font-size: 13px; font-weight: 700;")
        ct_hdr.addWidget(lbl_ct)
        ct_hdr.addStretch()
        b_rec = QLabel("Empfohlen")
        b_rec.setProperty("badge", "nvidia")
        ct_hdr.addWidget(b_rec)
        ct_lay.addLayout(ct_hdr)

        lbl_ct_desc = QLabel(
            "• Komponenten & Bloatware frei abwählen\n"
            "• Telemetrie aus, MSI-Modus & saubere Installation\n"
            "• Nutzt die geladene Datei (100 % WHQL)"
        )
        lbl_ct_desc.setProperty("role", "muted")
        lbl_ct_desc.setWordWrap(True)
        ct_lay.addWidget(lbl_ct_desc)
        ct_lay.addStretch()

        self.btn_tweak = QPushButton("Anpassen && Tweaken →")
        self.btn_tweak.setProperty("variant", "cta")
        self.btn_tweak.setMinimumHeight(36)
        self.btn_tweak.clicked.connect(lambda: self.pages.setCurrentIndex(1))
        ct_lay.addWidget(self.btn_tweak)
        cards_row.addWidget(card_tweak, 1)

        # Rechte Karte: Normal installieren (Standard)
        card_norm = QFrame()
        card_norm.setObjectName("Card")
        cn_lay = QVBoxLayout(card_norm)
        cn_lay.setContentsMargins(14, 12, 14, 12)
        cn_lay.setSpacing(8)

        cn_hdr = QHBoxLayout()
        cn_hdr.setSpacing(6)
        lbl_cn = QLabel("Normal installieren")
        lbl_cn.setStyleSheet("font-size: 13px; font-weight: 700;")
        cn_hdr.addWidget(lbl_cn)
        cn_hdr.addStretch()
        b_std = QLabel("Standard")
        b_std.setProperty("badge", "muted")
        cn_hdr.addWidget(b_std)
        cn_lay.addLayout(cn_hdr)

        lbl_cn_desc = QLabel(
            "• Offizieller NVIDIA WHQL-Assistent\n"
            "• Standard-Installation ohne Tweaks\n"
            "• Mit Backup & Wiederherstellungspunkt"
        )
        lbl_cn_desc.setProperty("role", "muted")
        lbl_cn_desc.setWordWrap(True)
        cn_lay.addWidget(lbl_cn_desc)
        cn_lay.addStretch()

        self.btn_normal = QPushButton("Normal installieren")
        self.btn_normal.setMinimumHeight(36)
        self.btn_normal.clicked.connect(self._choose_normal)
        cn_lay.addWidget(self.btn_normal)
        cards_row.addWidget(card_norm, 1)

        lay.addLayout(cards_row, 1)

        foot = QHBoxLayout()
        foot.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.setProperty("variant", "ghost")
        self.btn_cancel.clicked.connect(self.reject)
        foot.addWidget(self.btn_cancel)
        lay.addLayout(foot)
        return page

    def _build_page_tweaker(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 2, 0, 0)
        lay.setSpacing(10)

        # Preset-Leiste
        preset_row = QHBoxLayout()
        preset_row.setSpacing(8)
        lbl_p = QLabel("Vorlage:")
        lbl_p.setProperty("role", "muted")
        preset_row.addWidget(lbl_p)

        self.btn_preset_minimal = QPushButton("Minimal")
        self.btn_preset_minimal.clicked.connect(
            lambda: self._apply_preset(NvidiaCleanstallOptions.minimal(), self.btn_preset_minimal)
        )
        preset_row.addWidget(self.btn_preset_minimal)

        self.btn_preset_gaming = QPushButton("Gaming (Empfohlen)")
        self.btn_preset_gaming.setProperty("variant", "primary")
        self.btn_preset_gaming.clicked.connect(
            lambda: self._apply_preset(NvidiaCleanstallOptions.gaming(), self.btn_preset_gaming)
        )
        preset_row.addWidget(self.btn_preset_gaming)

        self.btn_preset_full = QPushButton("Vollständig")
        self.btn_preset_full.clicked.connect(
            lambda: self._apply_preset(NvidiaCleanstallOptions.full(), self.btn_preset_full)
        )
        preset_row.addWidget(self.btn_preset_full)
        self.lbl_saved_profile_badge = QLabel("Gespeichertes Profil")
        self.lbl_saved_profile_badge.setProperty("badge", "nvidia")
        self.lbl_saved_profile_badge.setVisible(False)
        preset_row.addWidget(self.lbl_saved_profile_badge)
        preset_row.addStretch()
        lay.addLayout(preset_row)

        # Zwei Karten nebeneinander: Komponenten & Tweaks
        cols = QHBoxLayout()
        cols.setSpacing(12)

        card_comp = QFrame()
        card_comp.setObjectName("Card")
        cc_lay = QVBoxLayout(card_comp)
        cc_lay.setContentsMargins(14, 10, 14, 10)
        cc_lay.setSpacing(5)
        lbl_cc = QLabel("Treiber-Komponenten")
        lbl_cc.setStyleSheet("font-size: 13px; font-weight: 700; padding-bottom: 2px;")
        cc_lay.addWidget(lbl_cc)

        self.chk_display = QCheckBox("Anzeigetreiber (Pflicht)")
        self.chk_display.setChecked(True)
        self.chk_display.setEnabled(False)
        self.chk_physx = QCheckBox("PhysX Systemsoftware")
        self.chk_hdaudio = QCheckBox("HDMI / DisplayPort Audio")
        self.chk_ppc = QCheckBox("USB-C / Type-C Treiber")
        self.chk_nvapp = QCheckBox("NVIDIA App (Overlay && Hub)")
        self.chk_shadowplay = QCheckBox("ShadowPlay (Aufnahme)")
        self.chk_frameview = QCheckBox("FrameView SDK")
        self.chk_telemetry = QCheckBox("NVIDIA Telemetrie-Modul")

        self.chk_shadowplay.toggled.connect(self._on_shadowplay_toggled)
        self.chk_nvapp.toggled.connect(self._on_nvapp_toggled)

        for cb in (
            self.chk_display,
            self.chk_physx,
            self.chk_hdaudio,
            self.chk_ppc,
            self.chk_nvapp,
            self.chk_shadowplay,
            self.chk_frameview,
            self.chk_telemetry,
        ):
            cc_lay.addWidget(cb)
        cc_lay.addStretch()
        cols.addWidget(card_comp, 1)

        card_tw = QFrame()
        card_tw.setObjectName("Card")
        ctw_lay = QVBoxLayout(card_tw)
        ctw_lay.setContentsMargins(14, 10, 14, 10)
        ctw_lay.setSpacing(5)
        lbl_ctw = QLabel("Tweaks & Installation")
        lbl_ctw.setStyleSheet("font-size: 13px; font-weight: 700; padding-bottom: 2px;")
        ctw_lay.addWidget(lbl_ctw)

        self.chk_clean = QCheckBox("Saubere Neuinstallation (-clean)")
        self.chk_no_telemetry = QCheckBox("Telemetrie-Dienste && Aufgaben deaktivieren")
        self.chk_msi = QCheckBox("MSI-Modus aktivieren (geringere Latenz)")
        self.chk_noreboot = QCheckBox("Automatischen Neustart verhindern")
        self.chk_silent = QCheckBox("Unbeaufsichtigt installieren (ohne Assistent)")
        self.chk_no_mpo = QCheckBox("Windows MPO deaktivieren (Flacker-Fix)")
        self.chk_no_ansel = QCheckBox("NVIDIA Ansel deaktivieren")
        self.chk_no_hdcp = QCheckBox("HDCP deaktivieren (Experten-Tweak)")

        for cb in (
            self.chk_clean,
            self.chk_no_telemetry,
            self.chk_msi,
            self.chk_noreboot,
            self.chk_silent,
            self.chk_no_mpo,
            self.chk_no_ansel,
            self.chk_no_hdcp,
        ):
            ctw_lay.addWidget(cb)
        ctw_lay.addStretch()
        cols.addWidget(card_tw, 1)

        lay.addLayout(cols, 1)

        self.chk_remember_profile = QCheckBox("Profil für künftige NVIDIA-Updates merken")
        self.chk_remember_profile.setChecked(True)
        lay.addWidget(self.chk_remember_profile)

        # Fußzeile Seite 1
        foot = QHBoxLayout()
        foot.setSpacing(8)
        self.btn_back = QPushButton("← Zurück")
        self.btn_back.setProperty("variant", "ghost")
        self.btn_back.clicked.connect(lambda: self.pages.setCurrentIndex(0))
        foot.addWidget(self.btn_back)
        foot.addStretch()

        btn_cancel2 = QPushButton("Abbrechen")
        btn_cancel2.setProperty("variant", "ghost")
        btn_cancel2.clicked.connect(self.reject)
        foot.addWidget(btn_cancel2)

        self.btn_install_tweaked = QPushButton("Getweakt installieren")
        self.btn_install_tweaked.setProperty("variant", "cta")
        self.btn_install_tweaked.setMinimumHeight(34)
        self.btn_install_tweaked.clicked.connect(self._choose_cleanstall)
        foot.addWidget(self.btn_install_tweaked)
        lay.addLayout(foot)

        self._apply_available_filter()
        return page

    def _apply_available_filter(self) -> None:
        if self.available_components is None:
            return
        mapping = (
            (self.chk_physx, "physx"),
            (self.chk_hdaudio, "hdaudio"),
            (self.chk_ppc, "ppc"),
            (self.chk_nvapp, "nvapp"),
            (self.chk_shadowplay, "shadowplay"),
            (self.chk_frameview, "frameviewsdk"),
            (self.chk_telemetry, "nvtelemetry"),
        )
        for cb, key in mapping:
            if key not in self.available_components:
                cb.setChecked(False)
                cb.setEnabled(False)

    def _on_shadowplay_toggled(self, checked: bool) -> None:
        if checked and self.chk_nvapp.isEnabled():
            self.chk_nvapp.setChecked(True)

    def _on_nvapp_toggled(self, checked: bool) -> None:
        if not checked:
            self.chk_shadowplay.setChecked(False)

    def _apply_preset(
        self,
        opts: NvidiaCleanstallOptions,
        active_btn: Optional[QPushButton] = None,
    ) -> None:
        if active_btn is not None:
            for b in (self.btn_preset_minimal, self.btn_preset_gaming, self.btn_preset_full):
                b.setProperty("variant", "primary" if b is active_btn else "")
                b.style().unpolish(b)
                b.style().polish(b)
                b.update()

        self.chk_physx.setChecked(opts.include_physx and self.chk_physx.isEnabled())
        self.chk_hdaudio.setChecked(opts.include_hdaudio and self.chk_hdaudio.isEnabled())
        self.chk_ppc.setChecked(opts.include_ppc and self.chk_ppc.isEnabled())
        self.chk_nvapp.setChecked(opts.include_nvapp and self.chk_nvapp.isEnabled())
        self.chk_shadowplay.setChecked(opts.include_shadowplay and self.chk_shadowplay.isEnabled())
        self.chk_frameview.setChecked(opts.include_frameview and self.chk_frameview.isEnabled())
        self.chk_telemetry.setChecked(opts.include_telemetry and self.chk_telemetry.isEnabled())

        self.chk_clean.setChecked(opts.clean_install)
        self.chk_no_telemetry.setChecked(opts.disable_telemetry_tasks)
        self.chk_msi.setChecked(opts.enable_msi_mode)
        self.chk_noreboot.setChecked(opts.no_reboot)
        self.chk_silent.setChecked(opts.unattended_silent)
        self.chk_no_mpo.setChecked(opts.disable_mpo)
        self.chk_no_ansel.setChecked(opts.disable_ansel)
        self.chk_no_hdcp.setChecked(opts.disable_hdcp)

    def collect_options(self) -> NvidiaCleanstallOptions:
        return NvidiaCleanstallOptions(
            include_physx=self.chk_physx.isChecked(),
            include_hdaudio=self.chk_hdaudio.isChecked(),
            include_ppc=self.chk_ppc.isChecked(),
            include_nvapp=self.chk_nvapp.isChecked(),
            include_shadowplay=self.chk_shadowplay.isChecked(),
            include_frameview=self.chk_frameview.isChecked(),
            include_telemetry=self.chk_telemetry.isChecked(),
            clean_install=self.chk_clean.isChecked(),
            unattended_silent=self.chk_silent.isChecked(),
            no_reboot=self.chk_noreboot.isChecked(),
            disable_telemetry_tasks=self.chk_no_telemetry.isChecked(),
            enable_msi_mode=self.chk_msi.isChecked(),
            disable_mpo=self.chk_no_mpo.isChecked(),
            disable_ansel=self.chk_no_ansel.isChecked(),
            disable_hdcp=self.chk_no_hdcp.isChecked(),
        )

    @staticmethod
    def _matching_preset_button_name(opts: NvidiaCleanstallOptions) -> str:
        if opts == NvidiaCleanstallOptions.minimal():
            return "minimal"
        if opts == NvidiaCleanstallOptions.gaming():
            return "gaming"
        if opts == NvidiaCleanstallOptions.full():
            return "full"
        return ""

    def _matching_preset_button(self, opts: NvidiaCleanstallOptions) -> Optional[QPushButton]:
        name = self._matching_preset_button_name(opts)
        return {
            "minimal": self.btn_preset_minimal,
            "gaming": self.btn_preset_gaming,
            "full": self.btn_preset_full,
        }.get(name)

    def _choose_normal(self) -> None:
        self.cleanstall_options = None
        self.selected_mode = "normal"
        self.remember_profile = False
        self.accept()

    def _choose_cleanstall(self) -> None:
        self.cleanstall_options = self.collect_options()
        self.selected_mode = "cleanstall"
        self.remember_profile = self.chk_remember_profile.isChecked()
        self.accept()

    def _open_driver_folder(self) -> None:
        p = Path(self.local_exe_path)
        try:
            if p.exists():
                subprocess.Popen(["explorer", "/select,", str(p)])
            elif p.parent.is_dir():
                subprocess.Popen(["explorer", str(p.parent)])
        except OSError as exc:
            QMessageBox.warning(self, "Ordner öffnen fehlgeschlagen", f"Explorer konnte nicht gestartet werden:\n{exc}")


class AmdInstallModeDialog(QDialog):
    """Integrierter 2-Seiten-Dialog nach AMD-Download: Direkt-Installation & Tweaker für Adrenalin/Chipsatz."""

    def __init__(
        self,
        driver_title: str,
        local_exe_path: str,
        size_bytes: int = 0,
        *,
        is_chipset: bool = False,
        is_web_installer: bool = False,
        initial_options: Optional[AmdAdrenalinOptions] = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.local_exe_path = str(local_exe_path)
        self.is_chipset = bool(is_chipset)
        self.is_web_installer = bool(is_web_installer)
        self.selected_mode: str = ""
        self.adrenalin_options: Optional[AmdAdrenalinOptions] = None
        self.remember_profile: bool = False
        self._initial_options = initial_options

        self.setWindowTitle("AMD Adrenalin & Chipsatz installieren")
        self.setWindowIcon(create_app_icon(64))
        self.resize(820, 490)
        self.setMinimumSize(770, 455)
        _apply_dialog_titlebar(self, parent)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        hdr_card = QFrame()
        hdr_card.setObjectName("Card")
        hc_lay = QHBoxLayout(hdr_card)
        hc_lay.setContentsMargins(14, 10, 14, 10)
        hc_lay.setSpacing(12)

        lbl_gpu = QLabel()
        lbl_gpu.setFixedSize(40, 40)
        lbl_gpu.setPixmap(create_category_pixmap("System" if self.is_chipset else "Display", 38, vendor="amd"))
        hc_lay.addWidget(lbl_gpu)

        info_col = QVBoxLayout()
        info_col.setSpacing(4)
        top_row = QHBoxLayout()
        top_row.setSpacing(8)

        lbl_title = ElidedLabel(driver_title or "AMD Software: Adrenalin Edition (WHQL)")
        lbl_title.setStyleSheet("font-size: 14px; font-weight: 700;")
        lbl_title.setToolTip(driver_title or "AMD Software: Adrenalin Edition (WHQL)")
        top_row.addWidget(lbl_title, 1)

        b_amd = QLabel("AMD")
        b_amd.setProperty("badge", "amd")
        top_row.addWidget(b_amd)

        lbl_sh = QLabel()
        lbl_sh.setFixedSize(16, 16)
        lbl_sh.setPixmap(create_whql_shield_pixmap(16))
        top_row.addWidget(lbl_sh)

        b_whql = QLabel("WHQL")
        b_whql.setProperty("badge", "whql")
        top_row.addWidget(b_whql)
        info_col.addLayout(top_row)

        exe_p = Path(self.local_exe_path)
        sz_txt = f"  ·  {format_bytes_de(size_bytes)}" if size_bytes else ""
        lbl_file = ElidedLabel(f"Lokale Datei: {exe_p.name}{sz_txt}")
        lbl_file.setProperty("role", "muted")
        lbl_file.setToolTip(self.local_exe_path)
        info_col.addWidget(lbl_file)
        hc_lay.addLayout(info_col, 1)

        self.btn_open_dir = QPushButton("Ordner")
        self.btn_open_dir.setProperty("variant", "ghost")
        self.btn_open_dir.setToolTip("Treiber-Ordner im Explorer öffnen")
        self.btn_open_dir.clicked.connect(self._open_driver_folder)
        hc_lay.addWidget(self.btn_open_dir)
        root.addWidget(hdr_card)

        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_page_mode())
        self.pages.addWidget(self._build_page_tweaker())
        root.addWidget(self.pages, 1)

        if self._initial_options is not None:
            opts = self._initial_options
            mode = opts.install_mode
            if (self.is_chipset or self.is_web_installer) and mode == "driver_only":
                mode = "full_direct"
            btn_map = {
                "full_direct": self.btn_preset_full,
                "driver_only": self.btn_preset_driver_only,
                "interactive": self.btn_preset_assistant,
            }
            target_btn = btn_map.get(mode, self.btn_preset_full)
            effective_opts = AmdAdrenalinOptions(
                install_mode=mode,
                include_hdmi_audio=opts.include_hdmi_audio,
                auto_reboot=opts.auto_reboot,
                enable_msi_mode=opts.enable_msi_mode,
                disable_ulps=opts.disable_ulps,
                disable_mpo=opts.disable_mpo,
                disable_amd_telemetry=opts.disable_amd_telemetry,
            )
            self._apply_preset(effective_opts, target_btn)
            self.lbl_saved_profile_badge.setVisible(True)
        else:
            self._apply_preset(AmdAdrenalinOptions.full_direct(), self.btn_preset_full)

    def _build_page_mode(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 2, 0, 0)
        lay.setSpacing(10)

        cards_row = QHBoxLayout()
        cards_row.setSpacing(12)

        card_direct = QFrame()
        card_direct.setObjectName("Card")
        cd_lay = QVBoxLayout(card_direct)
        cd_lay.setContentsMargins(14, 12, 14, 12)
        cd_lay.setSpacing(8)

        cd_hdr = QHBoxLayout()
        cd_hdr.setSpacing(6)
        lbl_cd = QLabel("Direkt installieren & Tweaken")
        lbl_cd.setStyleSheet("font-size: 13px; font-weight: 700;")
        cd_hdr.addWidget(lbl_cd)
        cd_hdr.addStretch()
        b_rec = QLabel("Empfohlen")
        b_rec.setProperty("badge", "amd")
        cd_hdr.addWidget(b_rec)
        cd_lay.addLayout(cd_hdr)

        desc_direct = (
            "• Direkte unbeaufsichtigte AMD-Chipsatz-Installation (/S)\n"
            "• Aktualisiert alle Ryzen-/AM4-/AM5-Chipsatztreiber\n"
            "• Nutzt die verifizierte Datei (100 % WHQL)"
            if self.is_chipset
            else "• Direktinstallation aus Treibwerk (Adrenalin Vollständig oder Nur Treiber)\n"
                 "• Telemetrie aus, MSI-Modus, optional ULPS/MPO-Tweak\n"
                 "• Nutzt die verifizierte Datei (100 % WHQL)"
        )
        lbl_cd_desc = QLabel(desc_direct)
        lbl_cd_desc.setProperty("role", "muted")
        lbl_cd_desc.setWordWrap(True)
        cd_lay.addWidget(lbl_cd_desc)
        cd_lay.addStretch()

        self.btn_direct = QPushButton("Direkt installieren && Tweaken →")
        self.btn_direct.setProperty("variant", "cta")
        self.btn_direct.setMinimumHeight(36)
        self.btn_direct.clicked.connect(lambda: self.pages.setCurrentIndex(1))
        cd_lay.addWidget(self.btn_direct)
        cards_row.addWidget(card_direct, 1)

        card_norm = QFrame()
        card_norm.setObjectName("Card")
        cn_lay = QVBoxLayout(card_norm)
        cn_lay.setContentsMargins(14, 12, 14, 12)
        cn_lay.setSpacing(8)

        cn_hdr = QHBoxLayout()
        cn_hdr.setSpacing(6)
        lbl_cn = QLabel("Normal installieren")
        lbl_cn.setStyleSheet("font-size: 13px; font-weight: 700;")
        cn_hdr.addWidget(lbl_cn)
        cn_hdr.addStretch()
        b_std = QLabel("Standard")
        b_std.setProperty("badge", "muted")
        cn_hdr.addWidget(b_std)
        cn_lay.addLayout(cn_hdr)

        lbl_cn_desc = QLabel(
            "• Offizieller AMD Adrenalin / Chipsatz-Assistent\n"
            "• Alle Optionen manuell im AMD-Setup wählen\n"
            "• Mit Backup & Wiederherstellungspunkt"
        )
        lbl_cn_desc.setProperty("role", "muted")
        lbl_cn_desc.setWordWrap(True)
        cn_lay.addWidget(lbl_cn_desc)
        cn_lay.addStretch()

        self.btn_normal = QPushButton("Normal installieren")
        self.btn_normal.setMinimumHeight(36)
        self.btn_normal.clicked.connect(self._choose_normal)
        cn_lay.addWidget(self.btn_normal)
        cards_row.addWidget(card_norm, 1)

        lay.addLayout(cards_row, 1)

        foot = QHBoxLayout()
        foot.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.setProperty("variant", "ghost")
        self.btn_cancel.clicked.connect(self.reject)
        foot.addWidget(self.btn_cancel)
        lay.addLayout(foot)
        return page

    def _build_page_tweaker(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)

        preset_row = QHBoxLayout()
        preset_row.setSpacing(6)
        lbl_pre = QLabel("Modus:")
        lbl_pre.setProperty("role", "section")
        preset_row.addWidget(lbl_pre)

        full_lbl = "Chipsatz direkt (/S, Empfohlen)" if self.is_chipset else "Adrenalin Vollständig (Empfohlen)"
        self.btn_preset_full = QPushButton(full_lbl)
        self.btn_preset_driver_only = QPushButton("Nur Treiber (Clean)")
        self.btn_preset_assistant = QPushButton("AMD-Assistent")
        self._preset_buttons = (
            self.btn_preset_full,
            self.btn_preset_driver_only,
            self.btn_preset_assistant,
        )

        self.btn_preset_full.clicked.connect(
            lambda: self._apply_preset(AmdAdrenalinOptions.full_direct(), self.btn_preset_full)
        )
        self.btn_preset_driver_only.clicked.connect(
            lambda: self._apply_preset(AmdAdrenalinOptions.driver_only(), self.btn_preset_driver_only)
        )
        self.btn_preset_assistant.clicked.connect(
            lambda: self._apply_preset(AmdAdrenalinOptions.interactive(), self.btn_preset_assistant)
        )

        if self.is_chipset or self.is_web_installer:
            self.btn_preset_driver_only.setEnabled(False)
            self.btn_preset_driver_only.setToolTip(
                "Nur Treiber (INF) ist nur für vollständige AMD-Adrenalin-Offline-Pakete verfügbar."
            )

        for b in self._preset_buttons:
            b.setMinimumHeight(28)
            preset_row.addWidget(b)
        self.lbl_saved_profile_badge = QLabel("Gespeichertes Profil")
        self.lbl_saved_profile_badge.setProperty("badge", "amd")
        self.lbl_saved_profile_badge.setVisible(False)
        preset_row.addWidget(self.lbl_saved_profile_badge)
        preset_row.addStretch()
        lay.addLayout(preset_row)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QHBoxLayout(card)
        c_lay.setContentsMargins(14, 12, 14, 12)
        c_lay.setSpacing(16)

        col_l = QVBoxLayout()
        col_l.setSpacing(6)
        lbl_l = QLabel("Installationsverhalten")
        lbl_l.setProperty("role", "section")
        col_l.addWidget(lbl_l)

        self.chk_hdmi_audio = QCheckBox("HDMI-Audio (Nur Treiber)")
        self.chk_hdmi_audio.setToolTip("Installiert bei 'Nur Treiber (Clean)' zusätzlich den AMD HDMI-Audio-Treiber.")
        self.chk_auto_reboot = QCheckBox("Neustart (-boot)")
        self.chk_auto_reboot.setToolTip("Startet Windows nach Abschluss des AMD-Adrenalin-Setups automatisch neu (-boot).")
        self.chk_no_telemetry = QCheckBox("AMD-Telemetrie && Aufgaben")
        self.chk_no_telemetry.setToolTip("Deaktiviert geplante AMD-Telemetrie- und Nutzererfahrungs-Aufgaben (AUEP).")
        for chk in (self.chk_hdmi_audio, self.chk_auto_reboot, self.chk_no_telemetry):
            col_l.addWidget(chk)
        col_l.addStretch()

        col_r = QVBoxLayout()
        col_r.setSpacing(6)
        lbl_r = QLabel("AMD-Tweaks (nach Installation)")
        lbl_r.setProperty("role", "section")
        col_r.addWidget(lbl_r)

        self.chk_msi_mode = QCheckBox("MSI-Modus (GPU-Latenz)")
        self.chk_msi_mode.setToolTip("Aktiviert Message Signaled Interrupts (MSI) für geringere GPU-Interrupt-Latenz.")
        self.chk_disable_ulps = QCheckBox("ULPS aus (GPU-Stabilität)")
        self.chk_disable_ulps.setToolTip("Deaktiviert Ultra Low Power State (EnableUlps=0) für stabilere GPU-Taktraten.")
        self.chk_disable_mpo = QCheckBox("MPO aus (Overlay-Tweak)")
        self.chk_disable_mpo.setToolTip("Deaktiviert Multi-Plane Overlay (OverlayTestMode=5) in der Windows-DWM.")
        for chk in (self.chk_msi_mode, self.chk_disable_ulps, self.chk_disable_mpo):
            col_r.addWidget(chk)
        col_r.addStretch()

        c_lay.addLayout(col_l, 1)
        c_lay.addLayout(col_r, 1)
        lay.addWidget(card, 1)

        self.chk_remember_profile = QCheckBox("Profil für künftige AMD-Updates merken")
        self.chk_remember_profile.setChecked(True)
        lay.addWidget(self.chk_remember_profile)

        foot = QHBoxLayout()
        foot.setSpacing(8)
        self.btn_back = QPushButton("← Zurück")
        self.btn_back.setProperty("variant", "ghost")
        self.btn_back.clicked.connect(lambda: self.pages.setCurrentIndex(0))
        foot.addWidget(self.btn_back)
        foot.addStretch()

        btn_c2 = QPushButton("Abbrechen")
        btn_c2.setProperty("variant", "ghost")
        btn_c2.clicked.connect(self.reject)
        foot.addWidget(btn_c2)

        self.btn_install_direct = QPushButton("Jetzt direkt installieren")
        self.btn_install_direct.setProperty("variant", "success")
        self.btn_install_direct.setMinimumHeight(34)
        self.btn_install_direct.clicked.connect(self._choose_direct)
        foot.addWidget(self.btn_install_direct)
        lay.addLayout(foot)
        return page

    def _apply_preset(self, opts: AmdAdrenalinOptions, active_btn: QPushButton) -> None:
        self._active_install_mode = opts.install_mode
        for b in self._preset_buttons:
            b.setProperty("variant", "primary" if b is active_btn else "")
            b.style().unpolish(b)
            b.style().polish(b)

        if self.is_chipset:
            for chk in (
                self.chk_hdmi_audio,
                self.chk_auto_reboot,
                self.chk_msi_mode,
                self.chk_disable_ulps,
                self.chk_disable_mpo,
            ):
                chk.setChecked(False)
                chk.setEnabled(False)
            self.chk_no_telemetry.setEnabled(True)
            self.chk_no_telemetry.setChecked(opts.disable_amd_telemetry)
        elif self.is_web_installer:
            self.chk_hdmi_audio.setChecked(False)
            self.chk_hdmi_audio.setEnabled(False)
            self.chk_auto_reboot.setChecked(False)
            self.chk_auto_reboot.setEnabled(False)
            self.chk_no_telemetry.setEnabled(True)
            self.chk_no_telemetry.setChecked(opts.disable_amd_telemetry)
            self.chk_msi_mode.setEnabled(True)
            self.chk_msi_mode.setChecked(opts.enable_msi_mode)
            self.chk_disable_ulps.setEnabled(True)
            self.chk_disable_ulps.setChecked(opts.disable_ulps)
            self.chk_disable_mpo.setEnabled(True)
            self.chk_disable_mpo.setChecked(opts.disable_mpo)
        else:
            self.chk_hdmi_audio.setEnabled(True)
            self.chk_hdmi_audio.setChecked(opts.include_hdmi_audio)
            self.chk_auto_reboot.setEnabled(True)
            self.chk_auto_reboot.setChecked(opts.auto_reboot)
            self.chk_no_telemetry.setEnabled(True)
            self.chk_no_telemetry.setChecked(opts.disable_amd_telemetry)
            self.chk_msi_mode.setEnabled(True)
            self.chk_msi_mode.setChecked(opts.enable_msi_mode)
            self.chk_disable_ulps.setEnabled(True)
            self.chk_disable_ulps.setChecked(opts.disable_ulps)
            self.chk_disable_mpo.setEnabled(True)
            self.chk_disable_mpo.setChecked(opts.disable_mpo)

    def collect_options(self) -> AmdAdrenalinOptions:
        return AmdAdrenalinOptions(
            install_mode=getattr(self, "_active_install_mode", "full_direct"),
            include_hdmi_audio=self.chk_hdmi_audio.isChecked(),
            auto_reboot=self.chk_auto_reboot.isChecked(),
            enable_msi_mode=self.chk_msi_mode.isChecked(),
            disable_ulps=self.chk_disable_ulps.isChecked(),
            disable_mpo=self.chk_disable_mpo.isChecked(),
            disable_amd_telemetry=self.chk_no_telemetry.isChecked(),
        )

    def _choose_normal(self) -> None:
        self.adrenalin_options = None
        self.selected_mode = "normal"
        self.remember_profile = False
        self.accept()

    def _choose_direct(self) -> None:
        self.adrenalin_options = self.collect_options()
        self.selected_mode = "direct"
        self.remember_profile = self.chk_remember_profile.isChecked()
        self.accept()

    def _open_driver_folder(self) -> None:
        p = Path(self.local_exe_path)
        try:
            if p.exists():
                subprocess.Popen(["explorer", "/select,", str(p)])
            elif p.parent.is_dir():
                subprocess.Popen(["explorer", str(p.parent)])
        except OSError as exc:
            QMessageBox.warning(self, "Ordner öffnen fehlgeschlagen", f"Explorer konnte nicht gestartet werden:\n{exc}")


class AmdDirectCenterDialog(QDialog):
    """Universeller Direkt-Starter für AMD Software: Adrenalin Edition & Chipsatz (alle CPUs & GPUs)."""

    PROFILE_ITEMS: tuple[tuple[str, str], ...] = (
        ("auto", "Automatisch passend für dieses System (Empfohlen)"),
        ("autodetect", "AMD Adrenalin Auto-Detect & Install (Alle CPUs, iGPUs, Chipsätze & GPUs)"),
        ("rdna34", "AMD Adrenalin WHQL — RDNA 3/4 (RX 9000/7000) & Ryzen 8000G / AI"),
        ("rdna12", "AMD Adrenalin WHQL — RDNA 1/2 (RX 6000/5000) & Ryzen 7000/9000 iGPU"),
        ("vega_polaris", "AMD Adrenalin WHQL — Vega / Polaris (RX 500/400) & Ryzen 2000–5000G"),
        ("chipset", "AMD Chipset Software (WHQL) — Alle AMD-CPUs (AM5, AM4, Threadripper)"),
    )

    def __init__(
        self,
        cpu_name: str,
        gpu_summary: str,
        installed_adrenalin: str = "",
        installed_chipset: str = "",
        recommended_profile: str = "autodetect",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.selected_profile: str = "auto"

        self.setWindowTitle("AMD Adrenalin & Chipsatz direkt installieren")
        self.setWindowIcon(create_app_icon(64))
        self.resize(700, 420)
        self.setMinimumSize(650, 385)
        _apply_dialog_titlebar(self, parent)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(12)

        hdr = QFrame()
        hdr.setObjectName("Card")
        h_lay = QVBoxLayout(hdr)
        h_lay.setContentsMargins(14, 12, 14, 12)
        h_lay.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        lbl_t = QLabel("AMD Software: Adrenalin Edition & Chipsatz")
        lbl_t.setStyleSheet("font-size: 14px; font-weight: 700;")
        top.addWidget(lbl_t, 1)
        b_amd = QLabel("AMD")
        b_amd.setProperty("badge", "amd")
        top.addWidget(b_amd)
        b_whql = QLabel("WHQL")
        b_whql.setProperty("badge", "whql")
        top.addWidget(b_whql)
        h_lay.addLayout(top)

        self.lbl_hw_info = ElidedLabel(
            f"CPU: {cpu_name or 'Unbekannt'}  ·  GPU: {gpu_summary or 'Keine AMD-GPU erkannt (Auto-Detect aktiv)'}"
        )
        self.lbl_hw_info.setProperty("role", "muted")
        h_lay.addWidget(self.lbl_hw_info)

        self.lbl_installed_info = ElidedLabel(
            f"Installiert — Adrenalin: {installed_adrenalin or 'Nicht installiert'}  ·  "
            f"Chipsatz: {installed_chipset or 'Nicht installiert'}"
        )
        self.lbl_installed_info.setProperty("role", "muted")
        h_lay.addWidget(self.lbl_installed_info)
        root.addWidget(hdr)

        body = QFrame()
        body.setObjectName("Card")
        b_lay = QVBoxLayout(body)
        b_lay.setContentsMargins(14, 12, 14, 12)
        b_lay.setSpacing(10)

        lbl_sel = QLabel("Paket / Hardware-Profil auswählen (unterstützt alle CPUs & GPUs):")
        lbl_sel.setProperty("role", "section")
        b_lay.addWidget(lbl_sel)

        self.cmb_profile = QComboBox()
        self.cmb_profile.view().setMinimumWidth(630)
        for key, text in self.PROFILE_ITEMS:
            self.cmb_profile.addItem(text, key)
        self.cmb_profile.setCurrentIndex(0)
        b_lay.addWidget(self.cmb_profile)

        rec_lbl = dict(self.PROFILE_ITEMS).get(recommended_profile, recommended_profile)
        self.lbl_rec_hint = QLabel(f"Erkannte Empfehlung für dieses System: {rec_lbl}")
        self.lbl_rec_hint.setProperty("role", "muted")
        self.lbl_rec_hint.setWordWrap(True)
        b_lay.addWidget(self.lbl_rec_hint)

        self.chk_restore_point = QCheckBox("Vorher Windows-Systemwiederherstellungspunkt anlegen")
        self.chk_restore_point.setChecked(True)
        b_lay.addWidget(self.chk_restore_point)

        self.chk_backup_driver = QCheckBox("Aktuelle OEM-Treiber vorher im Tresor sichern (SHA-256)")
        self.chk_backup_driver.setChecked(True)
        b_lay.addWidget(self.chk_backup_driver)
        b_lay.addStretch()
        root.addWidget(body, 1)

        foot = QHBoxLayout()
        foot.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.setProperty("variant", "ghost")
        self.btn_cancel.clicked.connect(self.reject)
        foot.addWidget(self.btn_cancel)

        self.btn_start = QPushButton("Laden && direkt installieren")
        self.btn_start.setProperty("variant", "cta")
        self.btn_start.setMinimumHeight(34)
        self.btn_start.clicked.connect(self._accept_selection)
        foot.addWidget(self.btn_start)
        root.addLayout(foot)

    def _accept_selection(self) -> None:
        self.selected_profile = str(self.cmb_profile.currentData() or "auto")
        self.accept()


class PortableFolderDialog(QDialog):
    """Moderner Dialog, wenn Treibwerk.exe lose (z. B. Desktop/Downloads) gestartet wurde."""

    def __init__(
        self,
        status: PortableFolderStatus,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.status = status
        self.selected_target_dir: Path = status.suggested_dir
        self.create_desktop_shortcut: bool = True

        self.setWindowTitle("Treibwerk — Eigener Ordner erforderlich")
        self.setWindowIcon(create_app_icon(64))
        self.resize(680, 400)
        self.setMinimumSize(630, 365)
        _apply_dialog_titlebar(self, parent)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(12)

        hdr = QFrame()
        hdr.setObjectName("Card")
        h_lay = QHBoxLayout(hdr)
        h_lay.setContentsMargins(14, 12, 14, 12)
        h_lay.setSpacing(12)

        lbl_ico = QLabel()
        lbl_ico.setFixedSize(44, 44)
        lbl_ico.setPixmap(create_app_icon(44).pixmap(44, 44))
        h_lay.addWidget(lbl_ico)

        h_col = QVBoxLayout()
        h_col.setSpacing(4)
        lbl_t = QLabel("Treibwerk benötigt einen eigenen Ordner")
        lbl_t.setStyleSheet("font-size: 15px; font-weight: 700;")
        h_col.addWidget(lbl_t)

        lbl_reason = QLabel(
            f"{status.reason} Damit Backups, Berichte, Downloads und das Protokoll im "
            "portablen Ordner „Daten“ sauber zusammenbleiben, sollte Treibwerk.exe in einem "
            "eigenen Ordner liegen."
        )
        lbl_reason.setProperty("role", "muted")
        lbl_reason.setWordWrap(True)
        h_col.addWidget(lbl_reason)
        h_lay.addLayout(h_col, 1)
        root.addWidget(hdr)

        body = QFrame()
        body.setObjectName("Card")
        b_lay = QVBoxLayout(body)
        b_lay.setContentsMargins(14, 12, 14, 12)
        b_lay.setSpacing(10)

        lbl_cur = ElidedLabel(f"Aktueller Ort: {status.exe_path}")
        lbl_cur.setProperty("role", "muted")
        lbl_cur.setToolTip(str(status.exe_path))
        b_lay.addWidget(lbl_cur)

        lbl_dst = QLabel("Zielordner für Treibwerk.exe & Daten:")
        lbl_dst.setProperty("role", "section")
        b_lay.addWidget(lbl_dst)

        row_dir = QHBoxLayout()
        row_dir.setSpacing(8)
        self.inp_target_dir = QLineEdit(str(status.suggested_dir))
        row_dir.addWidget(self.inp_target_dir, 1)

        self.btn_browse = QPushButton("Ordner wählen…")
        self.btn_browse.clicked.connect(self._browse_folder)
        row_dir.addWidget(self.btn_browse)
        b_lay.addLayout(row_dir)

        self.chk_desktop_shortcut = QCheckBox("Desktop-Verknüpfung zu Treibwerk anlegen")
        self.chk_desktop_shortcut.setChecked(True)
        b_lay.addWidget(self.chk_desktop_shortcut)
        b_lay.addStretch()
        root.addWidget(body, 1)

        foot = QHBoxLayout()
        foot.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.setProperty("variant", "ghost")
        self.btn_cancel.clicked.connect(self.reject)
        foot.addWidget(self.btn_cancel)

        self.btn_move = QPushButton("In Ordner verschieben && neu starten")
        self.btn_move.setProperty("variant", "cta")
        self.btn_move.setMinimumHeight(34)
        self.btn_move.clicked.connect(self._accept_move)
        foot.addWidget(self.btn_move)
        root.addLayout(foot)

    def _browse_folder(self) -> None:
        picked = QFileDialog.getExistingDirectory(
            self,
            "Zielordner für Treibwerk wählen",
            str(self.status.current_dir),
        )
        if not picked:
            return
        chosen = Path(picked)
        probe = assess_portable_folder(chosen / self.status.exe_path.name)
        if probe.needs_folder:
            chosen = chosen / "Treibwerk"
        self.inp_target_dir.setText(str(chosen))

    def _accept_move(self) -> None:
        raw = self.inp_target_dir.text().strip()
        if not raw:
            QMessageBox.warning(self, "Zielordner fehlt", "Bitte geben Sie einen gültigen Zielordner an.")
            return
        try:
            target = Path(raw).resolve()
        except OSError as exc:
            QMessageBox.warning(self, "Ungültiger Pfad", f"Der Zielordner ist ungültig:\n{exc}")
            return
        if target == self.status.current_dir.resolve():
            QMessageBox.warning(
                self,
                "Eigener Ordner erforderlich",
                "Bitte wählen Sie einen eigenen Unter- oder Zielordner und nicht denselben losen Ordner.",
            )
            return
        self.selected_target_dir = target
        self.create_desktop_shortcut = self.chk_desktop_shortcut.isChecked()
        self.accept()


class UpToDateDevicesDialog(QDialog):
    """Eigenständiges, frei skalier- & maximierbares Pop-Out-Fenster für alle aktuellen Gerätetreiber."""

    request_backup_device = pyqtSignal(object)  # DeviceInfo

    def __init__(
        self,
        devices: list[DeviceInfo],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._devices: list[DeviceInfo] = list(devices)
        self._theme_mode: str = str(getattr(parent, "theme_mode", "dark") or "dark")
        self._filtered_devices: list[tuple[str, DeviceInfo]] = []

        self.setWindowTitle("Aktuelle Gerätetreiber")
        self.setWindowIcon(create_app_icon(64))
        self.setWindowFlags(
            self.windowFlags()
            | Qt.WindowType.WindowMinimizeButtonHint
            | Qt.WindowType.WindowMaximizeButtonHint
        )
        self.resize(1060, 660)
        self.setMinimumSize(820, 500)
        _apply_dialog_titlebar(self, parent)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 14)
        root.setSpacing(10)

        # 1. Moderne Hero-Karte (analog CleanerView)
        hdr = QFrame()
        hdr.setObjectName("HeroCard")
        h_lay = QHBoxLayout(hdr)
        h_lay.setContentsMargins(16, 12, 16, 12)
        h_lay.setSpacing(14)

        lbl_hero_ic = QLabel()
        lbl_hero_ic.setFixedSize(40, 40)
        lbl_hero_ic.setPixmap(create_status_circle_pixmap("ready", 40))
        h_lay.addWidget(lbl_hero_ic, 0, Qt.AlignmentFlag.AlignVCenter)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        self.lbl_title = QLabel("Aktuelle Gerätetreiber (0)")
        self.lbl_title.setStyleSheet("font-size: 16px; font-weight: 700;")
        title_col.addWidget(self.lbl_title)

        lbl_sub = ElidedLabel(
            "Alle erkannten Hardware-Geräte mit aktuellem Treiberstand · sortier- & filterbar"
        )
        lbl_sub.setProperty("role", "muted")
        lbl_sub.setStyleSheet("font-size: 12px;")
        title_col.addWidget(lbl_sub)
        h_lay.addLayout(title_col, 1)

        chips_col = QHBoxLayout()
        chips_col.setSpacing(6)
        self.chip_oem = QLabel("0 OEM")
        self.chip_oem.setProperty("role", "chip_accent")
        chips_col.addWidget(self.chip_oem, 0, Qt.AlignmentFlag.AlignVCenter)

        self.chip_inbox = QLabel("0 Windows-Inbox")
        self.chip_inbox.setProperty("role", "chip")
        chips_col.addWidget(self.chip_inbox, 0, Qt.AlignmentFlag.AlignVCenter)

        self.chip_cats = QLabel("0 Kategorien")
        self.chip_cats.setProperty("role", "chip")
        chips_col.addWidget(self.chip_cats, 0, Qt.AlignmentFlag.AlignVCenter)
        h_lay.addLayout(chips_col)
        root.addWidget(hdr)

        # 2. Eigene Filter- & Suchleiste
        filter_bar = QHBoxLayout()
        filter_bar.setSpacing(8)

        self.cmb_category = QComboBox()
        self.cmb_category.setMinimumWidth(195)
        self.cmb_category.setMaximumWidth(235)
        self.cmb_category.view().setMinimumWidth(270)
        self.cmb_category.currentIndexChanged.connect(self._apply_filters)
        filter_bar.addWidget(self.cmb_category)

        self.cmb_driver_type = QComboBox()
        self.cmb_driver_type.setMinimumWidth(165)
        self.cmb_driver_type.addItem("Alle Treibertypen", "ALL")
        self.cmb_driver_type.addItem("Nur OEM-Treiber", "OEM")
        self.cmb_driver_type.addItem("Nur Windows-Inbox", "INBOX")
        self.cmb_driver_type.currentIndexChanged.connect(self._apply_filters)
        filter_bar.addWidget(self.cmb_driver_type)

        self.inp_filter = QLineEdit()
        self.inp_filter.setPlaceholderText("Gerät, Anbieter, .inf oder Version filtern…")
        self.inp_filter.setClearButtonEnabled(True)
        self.inp_filter.textChanged.connect(self._apply_filters)
        filter_bar.addWidget(self.inp_filter, 1)

        self.btn_reset_filter = QPushButton("Zurücksetzen")
        self.btn_reset_filter.setProperty("variant", "ghost")
        self.btn_reset_filter.setFixedHeight(30)
        self.btn_reset_filter.setEnabled(False)
        self.btn_reset_filter.clicked.connect(self._reset_filters)
        filter_bar.addWidget(self.btn_reset_filter)
        root.addLayout(filter_bar)

        # 3. Aufgeräumte Tabelle (Gerät = Stretch, keine gequetschte Spalte)
        self.tbl_devices = QTableWidget(0, 4)
        self.tbl_devices.setHorizontalHeaderLabels(["Kategorie", "Gerät", "Aktuelle Version", "Datum & Anbieter"])
        self.tbl_devices.verticalHeader().setVisible(False)
        self.tbl_devices.verticalHeader().setDefaultSectionSize(38)
        self.tbl_devices.setShowGrid(False)
        self.tbl_devices.setAlternatingRowColors(True)
        self.tbl_devices.setWordWrap(False)
        self.tbl_devices.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_devices.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.tbl_devices.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_devices.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_devices.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl_devices.setIconSize(QSize(22, 22))
        self.tbl_devices.setSortingEnabled(True)
        thdr = self.tbl_devices.horizontalHeader()
        thdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        thdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        thdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        thdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.tbl_devices.setColumnWidth(0, 185)
        self.tbl_devices.setColumnWidth(2, 155)
        self.tbl_devices.setColumnWidth(3, 275)
        self.tbl_devices.itemSelectionChanged.connect(self._update_selected_detail)
        root.addWidget(self.tbl_devices, 1)

        # 4. Kompakte Detail-Leiste für markierte Zeile
        detail_card = QFrame()
        detail_card.setObjectName("Card")
        d_lay = QHBoxLayout(detail_card)
        d_lay.setContentsMargins(12, 7, 12, 7)
        d_lay.setSpacing(8)
        self.lbl_detail = ElidedLabel("Zeile anklicken für Treiberdatei- & Geräteinstanz-Details.")
        self.lbl_detail.setProperty("role", "muted")
        self.lbl_detail.setStyleSheet("font-size: 11px;")
        d_lay.addWidget(self.lbl_detail, 1)
        root.addWidget(detail_card)

        # 5. Fußzeile
        foot = QHBoxLayout()
        foot.setSpacing(8)
        self.lbl_count = QLabel("Angezeigt: 0 von 0 Gerätetreibern")
        self.lbl_count.setProperty("role", "chip")
        foot.addWidget(self.lbl_count)
        foot.addStretch()

        self.btn_open_store = QPushButton("DriverStore-Ordner")
        self.btn_open_store.setProperty("variant", "ghost")
        self.btn_open_store.setEnabled(False)
        self.btn_open_store.clicked.connect(self._open_selected_driverstore)
        foot.addWidget(self.btn_open_store)

        self.btn_backup_selected = QPushButton("Treiber sichern")
        self.btn_backup_selected.setProperty("variant", "ghost")
        self.btn_backup_selected.setEnabled(False)
        self.btn_backup_selected.clicked.connect(self._emit_backup_selected)
        foot.addWidget(self.btn_backup_selected)

        self.btn_copy_selected = QPushButton("Eintrag kopieren")
        self.btn_copy_selected.setProperty("variant", "ghost")
        self.btn_copy_selected.setEnabled(False)
        self.btn_copy_selected.clicked.connect(self._copy_selected_device)
        foot.addWidget(self.btn_copy_selected)

        self.btn_close = QPushButton("Schließen")
        self.btn_close.setProperty("variant", "primary")
        self.btn_close.setMinimumWidth(110)
        self.btn_close.clicked.connect(self.close)
        foot.addWidget(self.btn_close)
        root.addLayout(foot)

        self.set_devices(self._devices)

    def apply_theme(self, mode: str) -> None:
        self._theme_mode = "light" if mode == "light" else "dark"
        setattr(self, "_titlebar_mode", self._theme_mode)
        apply_windows_titlebar_theme(self, self._theme_mode, use_bg_color=True)
        self._apply_filters()

    def _reset_filters(self) -> None:
        self.cmb_category.setCurrentIndex(0)
        self.cmb_driver_type.setCurrentIndex(0)
        self.inp_filter.clear()

    def set_devices(self, devices: list[DeviceInfo]) -> None:
        self._devices = list(devices)
        self.lbl_title.setText(f"Aktuelle Gerätetreiber ({len(self._devices)})")

        prev_cat = self.cmb_category.currentData()
        cats = sorted({
            get_class_display_name_de(d.class_name, default="Sonstige")
            for d in self._devices
        })
        oem_cnt = sum(1 for d in self._devices if not d.is_inbox)
        inbox_cnt = len(self._devices) - oem_cnt
        self.chip_oem.setText(f"{oem_cnt} OEM")
        self.chip_inbox.setText(f"{inbox_cnt} Windows-Inbox")
        self.chip_cats.setText(f"{len(cats)} Kategorien")

        self.cmb_category.blockSignals(True)
        self.cmb_category.clear()
        self.cmb_category.addItem("Alle Kategorien", "")
        for c in cats:
            self.cmb_category.addItem(c, c)
        if prev_cat:
            idx = self.cmb_category.findData(prev_cat)
            if idx >= 0:
                self.cmb_category.setCurrentIndex(idx)
        self.cmb_category.blockSignals(False)

        self._apply_filters()

    def _apply_filters(self) -> None:
        sel_cat = str(self.cmb_category.currentData() or "")
        sel_type = str(self.cmb_driver_type.currentData() or "ALL")
        q = self.inp_filter.text().strip().lower()
        has_filter = bool(sel_cat or sel_type != "ALL" or q)
        self.btn_reset_filter.setEnabled(has_filter)

        filtered: list[tuple[str, DeviceInfo]] = []
        for dev in self._devices:
            cls_de = get_class_display_name_de(dev.class_name, default="Sonstige")
            if sel_cat and cls_de != sel_cat:
                continue
            if sel_type == "OEM" and dev.is_inbox:
                continue
            if sel_type == "INBOX" and not dev.is_inbox:
                continue
            prov = dev.driver_provider or dev.manufacturer or "-"
            if q:
                hay = (
                    f"{cls_de} {dev.description} {dev.driver_version} "
                    f"{prov} {dev.driver_name} {dev.original_inf_name}"
                ).lower()
                if q not in hay:
                    continue
            filtered.append((cls_de, dev))

        self._filtered_devices = filtered
        pal = get_palette(self._theme_mode)
        dev_font = QFont(self.font())
        dev_font.setWeight(QFont.Weight.Medium)

        self.tbl_devices.setSortingEnabled(False)
        self.tbl_devices.setRowCount(len(filtered))
        for r, (cls_de, dev) in enumerate(filtered):
            prov = dev.driver_provider or dev.manufacturer or "-"
            tip_lines = [dev.description, f"Kategorie: {cls_de}"]
            if dev.driver_name and dev.driver_name != "-":
                tip_lines.append(f"Treiber: {dev.driver_name}")
            if dev.driver_version and dev.driver_version != "-":
                tip_lines.append(f"Version: {dev.driver_version}")
            dt_fmt = format_date_de(dev.driver_date)
            if dt_fmt and dt_fmt != "-":
                tip_lines.append(f"Datum: {dt_fmt}")
            if prov and prov not in ("-", "Unknown", "Unbekannt"):
                tip_lines.append(f"Anbieter: {prov}")
            if dev.resolved_hardware_hint:
                tip_lines.append(f"Hardware-Erkennung: {dev.resolved_hardware_hint}")
            if dev.instance_id:
                tip_lines.append(f"Instanz: {dev.instance_id}")
            tip = format_tooltip(tip_lines)

            it_c = QTableWidgetItem(cls_de)
            dev_vendor = detect_icon_vendor(dev.driver_provider, dev.manufacturer, dev.description)
            it_c.setIcon(create_category_icon(dev.class_name, 22, vendor=dev_vendor))
            it_c.setData(Qt.ItemDataRole.UserRole, dev)
            it_c.setToolTip(tip)

            it_dev = QTableWidgetItem(dev.description)
            it_dev.setFont(dev_font)
            it_dev.setForeground(QColor(pal["text"]))
            it_dev.setToolTip(tip)

            it_ver = QTableWidgetItem(dev.driver_version or "-")
            it_ver.setForeground(QColor(pal["text_sec"] if dev.is_inbox else pal["cyan"]))
            it_ver.setToolTip(tip)

            it_dt = QTableWidgetItem(f"{dt_fmt} · {prov}")
            it_dt.setForeground(QColor(pal["text_sec"]))
            it_dt.setToolTip(tip)

            self.tbl_devices.setItem(r, 0, it_c)
            self.tbl_devices.setItem(r, 1, it_dev)
            self.tbl_devices.setItem(r, 2, it_ver)
            self.tbl_devices.setItem(r, 3, it_dt)
        self.tbl_devices.setSortingEnabled(True)

        self.lbl_count.setText(f"Angezeigt: {len(filtered)} von {len(self._devices)} Gerätetreibern")
        self._update_selected_detail()

    def _selected_device(self) -> Optional[DeviceInfo]:
        row = self.tbl_devices.currentRow()
        if row < 0:
            return None
        it = self.tbl_devices.item(row, 0)
        if it is None:
            return None
        dev = it.data(Qt.ItemDataRole.UserRole)
        return dev if isinstance(dev, DeviceInfo) else None

    @staticmethod
    def _resolve_device_store_dir(dev: DeviceInfo) -> Optional[Path]:
        cand_inf = (dev.store_inf_path or "").strip()
        if not cand_inf and dev.driver_name:
            cand_inf = get_driverstore_inf_location(dev.driver_name)
        if not cand_inf:
            return None
        p = Path(cand_inf)
        parent = p.parent
        return parent if parent.is_dir() else None

    def _update_selected_detail(self) -> None:
        dev = self._selected_device()
        if dev is None:
            self.btn_copy_selected.setEnabled(False)
            self.btn_backup_selected.setEnabled(False)
            self.btn_open_store.setEnabled(False)
            self.lbl_detail.setText("Zeile anklicken für Treiberdatei- & Geräteinstanz-Details.")
            self.lbl_detail.setToolTip("")
            return
        self.btn_copy_selected.setEnabled(True)
        can_bkp = (not dev.is_inbox) and (dev.driver_name or "").lower().startswith("oem")
        self.btn_backup_selected.setEnabled(can_bkp)
        self.btn_backup_selected.setToolTip(
            "Sichert dieses aktive OEM-Treiberpaket SHA-256-verifiziert im Sicherungs-Tresor"
            if can_bkp
            else "Nur OEM-Treiber (oemXX.inf) können direkt gesichert werden (Windows-Inbox-Treiber ist im System enthalten)."
        )
        store_dir = self._resolve_device_store_dir(dev)
        self.btn_open_store.setEnabled(store_dir is not None)
        self.btn_open_store.setToolTip(
            str(store_dir) if store_dir is not None else "Kein lokaler DriverStore-Ordner gefunden."
        )
        drv = dev.driver_name or "-"
        if dev.original_inf_name and dev.original_inf_name.lower() != drv.lower():
            drv = f"{drv} ({dev.original_inf_name})"
        kind = "Windows-Inbox" if dev.is_inbox else "OEM-Treiber"
        hint_part = f"  ·  Erkannt: {dev.resolved_hardware_hint}" if dev.resolved_hardware_hint else ""
        txt = f"{kind}  ·  Treiber: {drv}{hint_part}  ·  Instanz: {dev.instance_id or '-'}"
        self.lbl_detail.setText(txt)
        self.lbl_detail.setToolTip(format_tooltip(txt))

    def _open_selected_driverstore(self) -> None:
        dev = self._selected_device()
        if dev is None:
            return
        store_dir = self._resolve_device_store_dir(dev)
        if store_dir is None:
            QMessageBox.information(self, "DriverStore-Ordner", "Für diesen Treiber wurde kein lokaler Ordner gefunden.")
            return
        try:
            os.startfile(str(store_dir))
        except OSError as exc:
            QMessageBox.warning(self, "Ordner öffnen fehlgeschlagen", f"DriverStore-Ordner konnte nicht geöffnet werden:\n{exc}")

    def _emit_backup_selected(self) -> None:
        dev = self._selected_device()
        if dev is not None:
            self.request_backup_device.emit(dev)

    def _copy_selected_device(self) -> None:
        dev = self._selected_device()
        if dev is None:
            return
        cls_de = get_class_display_name_de(dev.class_name, default="Sonstige")
        prov = dev.driver_provider or dev.manufacturer or "-"
        txt = (
            f"Gerät:     {dev.description}\n"
            f"Kategorie: {cls_de}\n"
            f"Version:   {dev.driver_version or '-'} ({format_date_de(dev.driver_date)})\n"
            f"Anbieter:  {prov}\n"
            f"Treiber:   {dev.driver_name or '-'} ({dev.original_inf_name or '-'})\n"
            f"Instanz:   {dev.instance_id or '-'}"
        )
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(txt)


class DriverDetailsDialog(QDialog):
    """Kompakter Treiberdetails-Dialog: Fokus auf momentane vs. verfügbare WHQL-Version."""

    def __init__(
        self,
        candidate: UpdateCandidate,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.candidate = candidate

        self.setWindowTitle("Treiberdetails")
        self.setWindowIcon(create_app_icon(64))
        self.resize(620, 415)
        self.setMinimumSize(560, 375)
        _apply_dialog_titlebar(self, parent)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        cls_de = get_class_display_name_de(candidate.driver_class)
        dev_name = candidate.device_name or candidate.title or "Gerätetreiber"

        # 1. Kopfkarte: Gerätename, Klasse, Quelle, WHQL
        hdr = QFrame()
        hdr.setObjectName("Card")
        h_lay = QHBoxLayout(hdr)
        h_lay.setContentsMargins(14, 10, 14, 10)
        h_lay.setSpacing(12)

        lbl_ic = QLabel()
        lbl_ic.setFixedSize(36, 36)
        cand_vendor = detect_icon_vendor(candidate.source, candidate.provider, candidate.device_name, candidate.title)
        lbl_ic.setPixmap(create_category_pixmap(candidate.driver_class, 36, vendor=cand_vendor))
        h_lay.addWidget(lbl_ic)

        h_col = QVBoxLayout()
        h_col.setSpacing(3)
        lbl_dev = QLabel(dev_name)
        lbl_dev.setWordWrap(True)
        lbl_dev.setStyleSheet("font-size: 14px; font-weight: 700;")
        h_col.addWidget(lbl_dev)

        sub_row = QHBoxLayout()
        sub_row.setSpacing(8)
        src_disp = candidate.source
        if "WINDOWS UPDATE" in src_disp.upper():
            src_disp = "Windows Update"
        elif "CATALOG" in src_disp.upper() or "KATALOG" in src_disp.upper():
            src_disp = "Microsoft WHQL-Katalog"
        lbl_sub = QLabel(f"{cls_de} · {src_disp}")
        lbl_sub.setProperty("role", "muted")
        sub_row.addWidget(lbl_sub)
        sub_row.addStretch()

        b_whql = QLabel("WHQL")
        b_whql.setProperty("badge", "whql")
        sub_row.addWidget(b_whql)
        h_col.addLayout(sub_row)
        h_lay.addLayout(h_col, 1)
        root.addWidget(hdr)

        # 2. Versionsvergleich nebeneinander (Momentan vs. Neu verfügbar)
        cmp_row = QHBoxLayout()
        cmp_row.setSpacing(10)

        cur_card = QFrame()
        cur_card.setObjectName("Card")
        c_lay = QVBoxLayout(cur_card)
        c_lay.setContentsMargins(14, 10, 14, 10)
        c_lay.setSpacing(4)
        lbl_ch = QLabel("Momentan installiert")
        lbl_ch.setProperty("role", "muted")
        lbl_ch.setStyleSheet("font-size: 11px; font-weight: 600;")
        c_lay.addWidget(lbl_ch)
        self.lbl_cur_ver = QLabel(candidate.current_version or "Nicht bekannt")
        self.lbl_cur_ver.setStyleSheet("font-size: 14px; font-weight: 700;")
        c_lay.addWidget(self.lbl_cur_ver)
        cur_dt = format_date_de(candidate.current_date)
        self.lbl_cur_date = QLabel(f"Datum: {cur_dt if cur_dt != '-' else 'Nicht bekannt'}")
        self.lbl_cur_date.setProperty("role", "muted")
        c_lay.addWidget(self.lbl_cur_date)
        c_lay.addStretch()
        cmp_row.addWidget(cur_card, 1)

        new_card = QFrame()
        new_card.setObjectName("Card")
        n_lay = QVBoxLayout(new_card)
        n_lay.setContentsMargins(14, 10, 14, 10)
        n_lay.setSpacing(4)
        lbl_nh = QLabel("Neu verfügbar (WHQL)")
        lbl_nh.setProperty("role", "muted")
        lbl_nh.setStyleSheet("font-size: 11px; font-weight: 600;")
        n_lay.addWidget(lbl_nh)
        pal = get_palette("light" if (parent and getattr(parent, "theme_mode", "dark") == "light") else "dark")
        self.lbl_new_ver = QLabel(candidate.new_version or "-")
        self.lbl_new_ver.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {pal['cyan']};")
        n_lay.addWidget(self.lbl_new_ver)
        new_dt = format_date_de(candidate.new_date)
        sz_txt = format_bytes_de(candidate.size_bytes) if candidate.size_bytes else "-"
        self.lbl_new_meta = QLabel(f"Datum: {new_dt}  ·  Größe: {sz_txt}")
        self.lbl_new_meta.setProperty("role", "muted")
        n_lay.addWidget(self.lbl_new_meta)
        n_lay.addStretch()
        cmp_row.addWidget(new_card, 1)
        root.addLayout(cmp_row)

        # 3. Kompakte Metadaten-Karte (alle Zeilen voll lesbar, ohne Abschneiden)
        meta_parts: list[str] = []
        if candidate.provider:
            meta_parts.append(f"Anbieter: {candidate.provider}")
        if candidate.title and candidate.title != dev_name:
            meta_parts.append(f"Paket: {candidate.title}")
        if candidate.matched_hwid:
            meta_parts.append(f"Hardware-ID: {candidate.matched_hwid}")
        if not meta_parts:
            meta_parts.append(f"Quelle: {candidate.source}")

        meta_card = QFrame()
        meta_card.setObjectName("Card")
        m_lay = QVBoxLayout(meta_card)
        m_lay.setContentsMargins(14, 10, 14, 10)
        m_lay.setSpacing(4)
        self.meta_labels: list[QLabel] = []
        for line_txt in meta_parts:
            lbl_m = QLabel(line_txt)
            lbl_m.setProperty("role", "muted")
            lbl_m.setWordWrap(True)
            lbl_m.setStyleSheet("font-size: 11px;")
            lbl_m.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            m_lay.addWidget(lbl_m)
            self.meta_labels.append(lbl_m)
        self.lbl_meta = self.meta_labels[0]
        root.addWidget(meta_card)

        foot = QHBoxLayout()
        foot.addStretch()
        self.btn_close = QPushButton("Schließen")
        self.btn_close.setProperty("variant", "primary")
        self.btn_close.clicked.connect(self.accept)
        foot.addWidget(self.btn_close)
        root.addLayout(foot)


class RollbackConfirmDialog(QDialog):
    """Bestätigungsdialog für jederzeitiges Zurücksetzen auf den vorherigen Treiber."""

    def __init__(
        self,
        entry: BackupEntry,
        broken_oem_infs: list[str],
        active_driver_now: str = "",
        active_version_now: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.entry = entry
        self.broken_oem_infs = list(broken_oem_infs)
        self.setWindowTitle("Auf vorherigen Treiber zurücksetzen")
        self.setWindowIcon(create_app_icon(64))
        self.resize(710, 545)
        self.setMinimumSize(650, 485)
        _apply_dialog_titlebar(self, parent)

        if entry.backup_type == "INBOX_FALLBACK":
            already_active = (
                (not broken_oem_infs)
                and bool(active_driver_now)
                and not active_driver_now.strip().lower().startswith("oem")
            )
        else:
            same_ver = bool(
                entry.driver_version
                and active_version_now
                and entry.driver_version.strip().lower() == active_version_now.strip().lower()
            )
            same_oem = bool(
                entry.published_inf
                and active_driver_now
                and entry.published_inf.strip().lower() == active_driver_now.strip().lower()
            )
            already_active = same_ver or (same_oem and not active_version_now)
        self.is_previous_already_active: bool = already_active

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        banner = QFrame()
        banner.setObjectName("BannerWarn")
        b_lay = QVBoxLayout(banner)
        b_lay.setContentsMargins(14, 10, 14, 10)
        b_lay.setSpacing(4)
        lbl_b_title = QLabel("Sicherer 3-Schritte-Rollback (vorheriger Treiber zuerst bereitgestellt)")
        lbl_b_title.setProperty("role", "section")
        b_lay.addWidget(lbl_b_title)
        if entry.backup_type == "INBOX_FALLBACK":
            step_txt = (
                "1. Das neu installierte OEM-Treiberpaket wird vollständig deinstalliert und aus dem DriverStore entfernt.\n"
                "2. Windows bindet anschließend automatisch den vorherigen Windows-Inbox-Treiber wieder an das Gerät."
            )
        else:
            step_txt = (
                "1. SHA-256-Integritätsprüfung des Backups und Vorab-Bereitstellung im DriverStore (Fail-Closed).\n"
                "2. Deinstallation & Entfernung des fehlerhaften aktuellen Treibers via pnputil.\n"
                "3. Direkte Installation und Aktivierung des vorherigen Treibers."
            )
        lbl_b_desc = QLabel(step_txt)
        lbl_b_desc.setWordWrap(True)
        lbl_b_desc.setProperty("role", "muted")
        b_lay.addWidget(lbl_b_desc)
        root.addWidget(banner)

        if already_active:
            active_banner = QFrame()
            active_banner.setObjectName("BannerInfo")
            ab_lay = QVBoxLayout(active_banner)
            ab_lay.setContentsMargins(14, 8, 14, 8)
            note_txt = (
                f"Hinweis: Die gesicherte Vorgängerversion ist bereits aktiv. Das neuere Paket ({', '.join(broken_oem_infs)}) "
                "wird dennoch sauber entfernt und die Vorversion neu bestätigt."
                if broken_oem_infs
                else "Hinweis: Die gesicherte Vorgängerversion ist auf diesem Gerät bereits aktiv. "
                "Ein erneutes Zurücksetzen installiert das Paket bei Bedarf sauber neu."
            )
            self.lbl_already_active_note = QLabel(note_txt)
            self.lbl_already_active_note.setWordWrap(True)
            ab_lay.addWidget(self.lbl_already_active_note)
            root.addWidget(active_banner)

        info_card = QFrame()
        info_card.setObjectName("Card")
        i_lay = QVBoxLayout(info_card)
        i_lay.setContentsMargins(14, 12, 14, 12)
        i_lay.setSpacing(6)

        dev_txt = entry.device_name or entry.label or "-"
        broken_list_txt = ", ".join(broken_oem_infs) if broken_oem_infs else (active_driver_now or "Kein aktives OEM-Paket erkannt")
        cur_ver_txt = active_version_now or entry.replaced_by_version or ""
        if cur_ver_txt:
            broken_list_txt = f"{broken_list_txt} (v{cur_ver_txt})"

        prev_txt = entry.published_inf or "-"
        if entry.driver_version:
            prev_txt = f"{prev_txt} · v{entry.driver_version}"
        if entry.provider:
            prev_txt = f"{prev_txt} · {entry.provider}"

        if entry.backup_type == "INBOX_FALLBACK":
            status_txt = "Windows-Inbox-Rückfallpunkt (keine separaten Backup-Dateien nötig)"
        elif entry.backup_path and Path(entry.backup_path).is_dir():
            status_txt = f"SHA-256-Tresor vorhanden ({entry.file_count} Dateien)"
        else:
            status_txt = "Sicherungsordner nicht gefunden"

        info_rows: list[tuple[str, str]] = [
            ("Gerät:", dev_txt),
            ("Aktueller / kaputter Treiber (wird deinstalliert):", broken_list_txt),
            ("Vorheriger Treiber (wird wiederhergestellt):", prev_txt),
            ("Sicherungsstatus:", status_txt),
        ]
        if entry.restored_at:
            restored_fmt = entry.restored_at
            for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
                try:
                    dt = datetime.strptime(entry.restored_at[:19], fmt)
                    restored_fmt = dt.strftime("%d.%m.%Y") if fmt == "%Y-%m-%d" else dt.strftime("%d.%m.%Y, %H:%M")
                    break
                except ValueError:
                    continue
            info_rows.append(("Zuletzt zurückgesetzt:", restored_fmt))

        for cap, val in info_rows:
            row = QHBoxLayout()
            row.setSpacing(8)
            lbl_k = QLabel(cap)
            lbl_k.setProperty("role", "muted")
            lbl_k.setFixedWidth(265)
            lbl_v = QLabel(val)
            lbl_v.setWordWrap(True)
            lbl_v.setStyleSheet("font-weight: 600;")
            row.addWidget(lbl_k, 0, Qt.AlignmentFlag.AlignTop)
            row.addWidget(lbl_v, 1)
            i_lay.addLayout(row)
        root.addWidget(info_card)

        self.chk_ignore_device = QCheckBox(
            "Weitere Updates für dieses Gerät künftig ignorieren (z. B. fehlerhafter WLAN-Treiber)"
        )
        self.chk_ignore_device.setEnabled(bool(entry.device_instance_id))
        self.chk_ignore_device.setChecked(False)
        root.addWidget(self.chk_ignore_device)

        self.chk_restore_point = QCheckBox(
            "Vor dem Rollback zusätzlich Windows-Systemwiederherstellungspunkt erstellen"
        )
        self.chk_restore_point.setChecked(False)
        root.addWidget(self.chk_restore_point)

        root.addStretch(1)

        btns = QHBoxLayout()
        btns.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.clicked.connect(self.reject)
        btns.addWidget(self.btn_cancel)

        self.btn_confirm = QPushButton("Treiber zurücksetzen")
        self.btn_confirm.setProperty("variant", "warning")
        self.btn_confirm.clicked.connect(self.accept)
        btns.addWidget(self.btn_confirm)
        root.addLayout(btns)

    @property
    def ignore_device_after(self) -> bool:
        return self.chk_ignore_device.isChecked() and self.chk_ignore_device.isEnabled()

    @property
    def create_restore_point(self) -> bool:
        return self.chk_restore_point.isChecked()


class ManualDriverBackupDialog(QDialog):
    """Dialog zur Auswahl eines aktiven OEM-Treibers für eine manuelle Sicherung."""

    def __init__(self, devices: list[DeviceInfo], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Aktiven Gerätetreiber sichern")
        self.setWindowIcon(create_app_icon(64))
        self.resize(780, 500)
        self.setMinimumSize(680, 440)
        _apply_dialog_titlebar(self, parent)

        self._all_devices: list[DeviceInfo] = sorted(
            [d for d in devices if d.is_connected and (d.driver_name or "").lower().startswith("oem")],
            key=lambda d: (d.class_name.lower(), d.description.lower()),
        )
        self._visible_devices: list[DeviceInfo] = []
        self.selected_device: Optional[DeviceInfo] = None

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(10)

        lbl_intro = QLabel(
            "Wählen Sie einen aktuell installierten OEM-Treiber aus, um ihn SHA-256-verifiziert "
            "inkl. Notfall-Rollback-Skript im Sicherungs-Tresor abzulegen."
        )
        lbl_intro.setProperty("role", "muted")
        lbl_intro.setWordWrap(True)
        root.addWidget(lbl_intro)

        self.inp_search = QLineEdit()
        self.inp_search.setPlaceholderText("Gerät, Kategorie, OEM-Paket oder Anbieter suchen...")
        self.inp_search.setClearButtonEnabled(True)
        self.inp_search.textChanged.connect(self._render_table)
        root.addWidget(self.inp_search)

        self.tbl_devices = QTableWidget(0, 5)
        self.tbl_devices.setHorizontalHeaderLabels(["Gerät", "Kategorie", "OEM-Paket", "Version", "Anbieter"])
        self.tbl_devices.verticalHeader().setVisible(False)
        self.tbl_devices.setAlternatingRowColors(True)
        self.tbl_devices.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_devices.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_devices.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.tbl_devices.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.tbl_devices.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_devices.setWordWrap(False)

        hdr = self.tbl_devices.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.tbl_devices.setColumnWidth(1, 130)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.tbl_devices.setColumnWidth(2, 95)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        self.tbl_devices.setColumnWidth(3, 120)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.tbl_devices.setColumnWidth(4, 150)

        self.tbl_devices.itemSelectionChanged.connect(self._on_selection_changed)
        self.tbl_devices.cellDoubleClicked.connect(lambda _r, _c: self._accept_selected())
        root.addWidget(self.tbl_devices, 1)

        btns = QHBoxLayout()
        btns.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.clicked.connect(self.reject)
        btns.addWidget(self.btn_cancel)

        self.btn_backup = QPushButton("Ausgewählten Treiber sichern")
        self.btn_backup.setProperty("variant", "primary")
        self.btn_backup.setEnabled(False)
        self.btn_backup.clicked.connect(self._accept_selected)
        btns.addWidget(self.btn_backup)
        root.addLayout(btns)

        self._render_table()

    def _render_table(self) -> None:
        q = self.inp_search.text().strip().lower()
        vis: list[DeviceInfo] = []
        for dev in self._all_devices:
            cat_de = get_class_display_name_de(dev.class_name)
            if q:
                blob = f"{dev.description} {cat_de} {dev.driver_name} {dev.driver_version} {dev.driver_provider}".lower()
                if q not in blob:
                    continue
            vis.append(dev)

        self._visible_devices = vis
        self.tbl_devices.setRowCount(len(vis))
        for r, dev in enumerate(vis):
            cat_de = get_class_display_name_de(dev.class_name)
            self.tbl_devices.setItem(r, 0, QTableWidgetItem(dev.description))
            self.tbl_devices.setItem(r, 1, QTableWidgetItem(cat_de))
            self.tbl_devices.setItem(r, 2, QTableWidgetItem(dev.driver_name))
            self.tbl_devices.setItem(r, 3, QTableWidgetItem(dev.driver_version or "-"))
            self.tbl_devices.setItem(r, 4, QTableWidgetItem(dev.driver_provider or "-"))
        if vis:
            self.tbl_devices.selectRow(0)
        self._on_selection_changed()

    def _on_selection_changed(self) -> None:
        row = self.tbl_devices.currentRow()
        ok = 0 <= row < len(self._visible_devices)
        self.btn_backup.setEnabled(ok)

    def _accept_selected(self) -> None:
        row = self.tbl_devices.currentRow()
        if 0 <= row < len(self._visible_devices):
            self.selected_device = self._visible_devices[row]
            self.accept()


class ExportDriversDialog(QDialog):
    """Dialog zur gezielten Mehrfachauswahl von OEM-Treibern für den Export."""

    def __init__(
        self,
        packages: list[DriverPackage],
        devices: Optional[list[DeviceInfo]] = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Treiber gezielt exportieren")
        self.setWindowIcon(create_app_icon(64))
        self.resize(860, 560)
        self.setMinimumSize(720, 460)
        _apply_dialog_titlebar(self, parent)

        self._dev_names_by_inf: dict[str, str] = {}
        for dev in (devices or []):
            dn = (dev.driver_name or "").strip().lower()
            if dn.startswith("oem") and dev.description and dn not in self._dev_names_by_inf:
                self._dev_names_by_inf[dn] = dev.description

        self._all_packages: list[DriverPackage] = sorted(
            [p for p in packages if (p.published_name or "").lower().startswith("oem")],
            key=lambda p: (
                get_class_display_name_de(p.class_name).lower(),
                (self._dev_names_by_inf.get(p.published_name.lower()) or p.original_name).lower(),
            ),
        )
        self._checked_infs: set[str] = set()
        self._visible_packages: list[DriverPackage] = []
        self._syncing_checks = False
        self.selected_packages: list[DriverPackage] = []
        self.selected_target_dir: Optional[Path] = None

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(10)

        lbl_intro = QLabel(
            "Wählen Sie die OEM-Treiberpakete aus, die inklusive SHA-256-Manifest und "
            "Installationsskript in einen Zielordner exportiert werden sollen."
        )
        lbl_intro.setProperty("role", "muted")
        lbl_intro.setWordWrap(True)
        root.addWidget(lbl_intro)

        flt = QHBoxLayout()
        flt.setSpacing(8)
        self.inp_search = QLineEdit()
        self.inp_search.setPlaceholderText("Gerät, INF, Kategorie, Anbieter oder Version suchen...")
        self.inp_search.setClearButtonEnabled(True)
        self.inp_search.textChanged.connect(self._render_table)
        flt.addWidget(self.inp_search, 1)

        self.cmb_category = QComboBox()
        self.cmb_category.addItem("Alle Kategorien", "")
        cats = sorted({get_class_display_name_de(p.class_name) for p in self._all_packages if p.class_name})
        for c in cats:
            self.cmb_category.addItem(c, c)
        self.cmb_category.currentIndexChanged.connect(self._render_table)
        flt.addWidget(self.cmb_category)

        btn_all = QPushButton("Alle sichtbaren")
        btn_all.clicked.connect(lambda: self._set_visible_checked(True))
        flt.addWidget(btn_all)

        btn_none = QPushButton("Keine")
        btn_none.clicked.connect(lambda: self._set_visible_checked(False))
        flt.addWidget(btn_none)
        root.addLayout(flt)

        self.tbl_packages = QTableWidget(0, 6)
        self.tbl_packages.setHorizontalHeaderLabels(
            ["", "Gerät / Treiber", "Kategorie", "OEM-Paket", "Version", "Anbieter"]
        )
        self.tbl_packages.verticalHeader().setVisible(False)
        self.tbl_packages.setAlternatingRowColors(True)
        self.tbl_packages.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_packages.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_packages.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.tbl_packages.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_packages.setWordWrap(False)

        hdr = self.tbl_packages.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.tbl_packages.setColumnWidth(0, 34)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.tbl_packages.setColumnWidth(2, 130)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        self.tbl_packages.setColumnWidth(3, 92)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.tbl_packages.setColumnWidth(4, 118)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.tbl_packages.setColumnWidth(5, 145)

        self.tbl_packages.itemChanged.connect(self._on_item_changed)
        root.addWidget(self.tbl_packages, 1)

        dir_row = QHBoxLayout()
        dir_row.setSpacing(8)
        dir_row.addWidget(QLabel("Zielordner:"))
        self.inp_target_dir = QLineEdit(str(Path.home() / "Documents" / "Treibwerk-Export"))
        dir_row.addWidget(self.inp_target_dir, 1)
        self.btn_browse = QPushButton("Ordner wählen…")
        self.btn_browse.clicked.connect(self._browse_dir)
        dir_row.addWidget(self.btn_browse)
        root.addLayout(dir_row)

        btns = QHBoxLayout()
        btns.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.clicked.connect(self.reject)
        btns.addWidget(self.btn_cancel)

        self.btn_export = QPushButton("Ausgewählte exportieren (0)")
        self.btn_export.setProperty("variant", "primary")
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(self._accept_export)
        btns.addWidget(self.btn_export)
        root.addLayout(btns)

        self._render_table()

    def _render_table(self) -> None:
        q = self.inp_search.text().strip().lower()
        cat_filter = str(self.cmb_category.currentData() or "")
        vis: list[DriverPackage] = []
        for p in self._all_packages:
            cat_de = get_class_display_name_de(p.class_name)
            if cat_filter and cat_de != cat_filter:
                continue
            dev_name = self._dev_names_by_inf.get(p.published_name.lower(), "")
            disp = f"{dev_name} ({p.original_name})" if dev_name else p.original_name
            if q:
                blob = f"{disp} {cat_de} {p.published_name} {p.driver_version} {p.provider_name}".lower()
                if q not in blob:
                    continue
            vis.append(p)

        self._visible_packages = vis
        self._syncing_checks = True
        try:
            self.tbl_packages.setRowCount(len(vis))
            for r, p in enumerate(vis):
                dev_name = self._dev_names_by_inf.get(p.published_name.lower(), "")
                disp = f"{dev_name} ({p.original_name})" if dev_name else (p.original_name or p.published_name)
                cat_de = get_class_display_name_de(p.class_name)

                it_chk = QTableWidgetItem("")
                it_chk.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsUserCheckable)
                it_chk.setCheckState(
                    Qt.CheckState.Checked if p.published_name.lower() in self._checked_infs else Qt.CheckState.Unchecked
                )
                tip_exp = format_tooltip([
                    disp,
                    f"Kategorie: {cat_de}",
                    f"OEM-Paket: {p.published_name}",
                    f"Version: {p.driver_version or '-'}",
                    f"Anbieter: {p.provider_name or '-'}",
                ])
                self.tbl_packages.setItem(r, 0, it_chk)
                for col_idx, col_val in (
                    (1, disp),
                    (2, cat_de),
                    (3, p.published_name),
                    (4, p.driver_version or "-"),
                    (5, p.provider_name or "-"),
                ):
                    it_col = QTableWidgetItem(col_val)
                    it_col.setToolTip(tip_exp)
                    self.tbl_packages.setItem(r, col_idx, it_col)
        finally:
            self._syncing_checks = False
        self._update_export_btn()

    def _on_item_changed(self, item: QTableWidgetItem) -> None:
        if self._syncing_checks or item.column() != 0:
            return
        row = item.row()
        if 0 <= row < len(self._visible_packages):
            key = self._visible_packages[row].published_name.lower()
            if item.checkState() == Qt.CheckState.Checked:
                self._checked_infs.add(key)
            else:
                self._checked_infs.discard(key)
            self._update_export_btn()

    def _set_visible_checked(self, checked: bool) -> None:
        self._syncing_checks = True
        try:
            for r, p in enumerate(self._visible_packages):
                key = p.published_name.lower()
                if checked:
                    self._checked_infs.add(key)
                else:
                    self._checked_infs.discard(key)
                it = self.tbl_packages.item(r, 0)
                if it is not None:
                    it.setCheckState(Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked)
        finally:
            self._syncing_checks = False
        self._update_export_btn()

    def _update_export_btn(self) -> None:
        cnt = len(self._checked_infs)
        self.btn_export.setText(f"Ausgewählte exportieren ({cnt})")
        self.btn_export.setEnabled(cnt > 0)

    def _browse_dir(self) -> None:
        picked = QFileDialog.getExistingDirectory(
            self,
            "Zielordner für Treiber-Export wählen",
            self.inp_target_dir.text().strip() or str(Path.home()),
        )
        if picked:
            self.inp_target_dir.setText(picked)

    def _accept_export(self) -> None:
        raw_dir = self.inp_target_dir.text().strip()
        if not raw_dir:
            QMessageBox.warning(self, "Zielordner fehlt", "Bitte geben Sie einen gültigen Zielordner an.")
            return
        target_p = Path(raw_dir)
        if target_p.exists() and not target_p.is_dir():
            QMessageBox.warning(self, "Ungültiger Zielpfad", f"Der angegebene Pfad ist eine Datei und kein Ordner:\n{target_p}")
            return
        try:
            target_p.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            QMessageBox.warning(self, "Ungültiger Zielpfad", f"Der Zielordner konnte nicht erstellt werden:\n{target_p}\n\n{exc}")
            return
        self.selected_target_dir = target_p
        self.selected_packages = [
            p for p in self._all_packages if p.published_name.lower() in self._checked_infs
        ]
        if self.selected_packages:
            self.accept()


class ImportDriversDialog(QDialog):
    """Dialog zur gezielten Auswahl & WHQL-geprüften Installation importierter Treiberpakete."""

    def __init__(
        self,
        source_dir: Path,
        candidates: list[ExportedDriverCandidate],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Treiber aus Ordner importieren")
        self.setWindowIcon(create_app_icon(64))
        self.resize(880, 560)
        self.setMinimumSize(740, 460)
        _apply_dialog_titlebar(self, parent)

        self._all_candidates = list(candidates)
        self._checked_paths: set[str] = {
            c.inf_path for c in self._all_candidates if c.sha256_ok is not False
        }
        self._visible_candidates: list[ExportedDriverCandidate] = []
        self._syncing_checks = False
        self.selected_candidates: list[ExportedDriverCandidate] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(10)

        lbl_src = ElidedLabel(f"Quellordner: {source_dir}")
        lbl_src.setProperty("role", "muted")
        lbl_src.setToolTip(str(source_dir))
        root.addWidget(lbl_src)

        lbl_info = QLabel(
            "Jedes ausgewählte Paket durchläuft vor der Installation zwingend den 10-Punkte-WHQL-Treiberprüfer."
        )
        lbl_info.setProperty("role", "muted")
        lbl_info.setWordWrap(True)
        root.addWidget(lbl_info)

        flt = QHBoxLayout()
        flt.setSpacing(8)
        self.inp_search = QLineEdit()
        self.inp_search.setPlaceholderText("Treiber, INF, Kategorie, Anbieter oder Version suchen...")
        self.inp_search.setClearButtonEnabled(True)
        self.inp_search.textChanged.connect(self._render_table)
        flt.addWidget(self.inp_search, 1)

        btn_all = QPushButton("Alle")
        btn_all.clicked.connect(lambda: self._set_visible_checked(True))
        flt.addWidget(btn_all)

        btn_none = QPushButton("Keine")
        btn_none.clicked.connect(lambda: self._set_visible_checked(False))
        flt.addWidget(btn_none)
        root.addLayout(flt)

        self.tbl_candidates = QTableWidget(0, 6)
        self.tbl_candidates.setHorizontalHeaderLabels(
            ["", "Treiber / Paket", "Kategorie", "Version", "Anbieter", "Integrität"]
        )
        self.tbl_candidates.verticalHeader().setVisible(False)
        self.tbl_candidates.setAlternatingRowColors(True)
        self.tbl_candidates.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.tbl_candidates.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.tbl_candidates.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.tbl_candidates.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tbl_candidates.setWordWrap(False)

        hdr = self.tbl_candidates.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.tbl_candidates.setColumnWidth(0, 34)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.tbl_candidates.setColumnWidth(2, 130)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        self.tbl_candidates.setColumnWidth(3, 118)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.tbl_candidates.setColumnWidth(4, 150)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.tbl_candidates.setColumnWidth(5, 118)

        self.tbl_candidates.itemChanged.connect(self._on_item_changed)
        root.addWidget(self.tbl_candidates, 1)

        btns = QHBoxLayout()
        btns.addStretch()
        self.btn_cancel = QPushButton("Abbrechen")
        self.btn_cancel.clicked.connect(self.reject)
        btns.addWidget(self.btn_cancel)

        self.btn_import = QPushButton("Ausgewählte importieren (0)")
        self.btn_import.setProperty("variant", "primary")
        self.btn_import.setEnabled(False)
        self.btn_import.clicked.connect(self._accept_import)
        btns.addWidget(self.btn_import)
        root.addLayout(btns)

        self._render_table()

    def _render_table(self) -> None:
        q = self.inp_search.text().strip().lower()
        vis: list[ExportedDriverCandidate] = []
        for c in self._all_candidates:
            cat_de = get_class_display_name_de(c.class_name) if c.class_name else "Gerätetreiber"
            disp = f"{c.display_name} ({c.original_inf})" if c.display_name != c.original_inf else c.original_inf
            if q:
                blob = f"{disp} {cat_de} {c.version} {c.provider}".lower()
                if q not in blob:
                    continue
            vis.append(c)

        mode = getattr(self.parent(), "theme_mode", "dark") if self.parent() is not None else "dark"
        pal = get_palette(mode)
        self._visible_candidates = vis
        self._syncing_checks = True
        try:
            self.tbl_candidates.setRowCount(len(vis))
            for r, c in enumerate(vis):
                cat_de = get_class_display_name_de(c.class_name) if c.class_name else "Gerätetreiber"
                disp = f"{c.display_name} ({c.original_inf})" if c.display_name != c.original_inf else c.original_inf

                it_chk = QTableWidgetItem("")
                if c.sha256_ok is False:
                    it_chk.setFlags(Qt.ItemFlag.ItemIsSelectable)
                    it_chk.setCheckState(Qt.CheckState.Unchecked)
                else:
                    it_chk.setFlags(
                        Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsUserCheckable
                    )
                    it_chk.setCheckState(
                        Qt.CheckState.Checked if c.inf_path in self._checked_paths else Qt.CheckState.Unchecked
                    )
                if c.sha256_ok is True:
                    int_txt = "SHA-256 OK"
                elif c.sha256_ok is False:
                    int_txt = "SHA-256 FEHLER"
                else:
                    int_txt = "Ordner (.inf)"
                tip_imp = format_tooltip([
                    disp,
                    f"Kategorie: {cat_de}",
                    f"Version: {c.version or '-'}",
                    f"Anbieter: {c.provider or '-'}",
                    f"Integrität: {int_txt}",
                ])
                self.tbl_candidates.setItem(r, 0, it_chk)
                for col_idx, col_val in (
                    (1, disp),
                    (2, cat_de),
                    (3, c.version or "-"),
                    (4, c.provider or "-"),
                ):
                    it_col = QTableWidgetItem(col_val)
                    it_col.setToolTip(tip_imp)
                    self.tbl_candidates.setItem(r, col_idx, it_col)

                it_int = QTableWidgetItem(int_txt)
                it_int.setToolTip(tip_imp)
                if c.sha256_ok is True:
                    it_int.setForeground(QColor(pal["ok"]))
                elif c.sha256_ok is False:
                    it_int.setForeground(QColor(pal["danger"]))
                self.tbl_candidates.setItem(r, 5, it_int)
        finally:
            self._syncing_checks = False
        self._update_import_btn()

    def _on_item_changed(self, item: QTableWidgetItem) -> None:
        if self._syncing_checks or item.column() != 0:
            return
        row = item.row()
        if 0 <= row < len(self._visible_candidates):
            c = self._visible_candidates[row]
            if c.sha256_ok is False:
                return
            if item.checkState() == Qt.CheckState.Checked:
                self._checked_paths.add(c.inf_path)
            else:
                self._checked_paths.discard(c.inf_path)
            self._update_import_btn()

    def _set_visible_checked(self, checked: bool) -> None:
        self._syncing_checks = True
        try:
            for r, c in enumerate(self._visible_candidates):
                if c.sha256_ok is False:
                    continue
                if checked:
                    self._checked_paths.add(c.inf_path)
                else:
                    self._checked_paths.discard(c.inf_path)
                it = self.tbl_candidates.item(r, 0)
                if it is not None:
                    it.setCheckState(Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked)
        finally:
            self._syncing_checks = False
        self._update_import_btn()

    def _update_import_btn(self) -> None:
        cnt = len(self._checked_paths)
        self.btn_import.setText(f"Ausgewählte importieren ({cnt})")
        self.btn_import.setEnabled(cnt > 0)

    def _accept_import(self) -> None:
        self.selected_candidates = [
            c for c in self._all_candidates if c.inf_path in self._checked_paths and c.sha256_ok is not False
        ]
        if self.selected_candidates:
            self.accept()
