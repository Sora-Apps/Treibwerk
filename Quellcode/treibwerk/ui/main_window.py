"""Hauptfenster von Treibwerk — moderne Windows-11-Fluent-Oberfläche mit 4 klaren Bereichen."""

from __future__ import annotations

import concurrent.futures
import json
import os
from pathlib import Path
from typing import Any, Callable, Optional

from PyQt6 import sip
from PyQt6.QtCore import QRect, QSize, Qt, QTimer
from PyQt6.QtGui import QCloseEvent, QShowEvent
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from treibwerk.config import (
    APP_NAME,
    APP_VERSION,
    get_data_root,
    set_custom_backup_dir,
    set_custom_staging_dir,
)
from treibwerk.core.amd_adrenalin import (
    AmdAdrenalinOptions,
    is_amd_chipset_candidate,
    is_amd_web_installer,
)
from treibwerk.core.nvidia_cleanstall import NvidiaCleanstallOptions, inspect_nvidia_archive_components
from treibwerk.core.backup_vault import (
    backup_single_driver,
    delete_backup_entry,
    export_network_drivers,
    export_selected_drivers,
    import_driver_packages,
    resolve_broken_oem_infs_for_backup,
    rollback_to_backup,
    scan_importable_driver_folder,
    verify_backup_integrity,
)
from treibwerk.core.driver_history import (
    SnapshotDiffResult,
    build_snapshot_payload,
    load_latest_snapshot_diff,
    record_scan_snapshot_and_diff,
)
from treibwerk.core.game_components import (
    GameComponentInfo,
    detect_game_components,
    find_incompatible_drivers,
    flush_network_cache,
    get_display_resolution_summary,
    install_game_component,
    install_local_inf_package,
    install_missing_game_components,
    open_windows_display_settings,
    rescan_hardware_devices,
    restart_audio_services,
)
from treibwerk.core.health_probe import get_cpu_name_fast, get_motherboard_name_fast, run_system_health_probe
from treibwerk.core.monitor_color import (
    MonitorColorInfo,
    apply_edid_profile_for_monitor,
    apply_edid_profiles_for_all_monitors,
    extract_monitor_pnp_ids,
    get_windows_color_directory,
    import_color_profile_for_monitor,
    list_connected_monitors_color_info,
    open_windows_color_management,
    reset_monitor_color_profile,
)
from treibwerk.core.report_exporter import export_html_report, export_json_report
from treibwerk.core.safe_cleaner import assess_driverstore_cleanup, execute_safe_cleanup
from treibwerk.core.safe_installer import (
    InstallSessionResult,
    install_downloaded_batch,
    rollback_session,
)
from treibwerk.core.scanner import SystemInventory, scan_system_inventory
from treibwerk.core.update_engine import (
    deduplicate_and_select_newest_candidates,
    download_and_verify_batch,
    is_candidate_rejected_by_preflight,
    is_microsoft_nvidia_or_amd_driver,
    parse_any_date,
    search_all_devices_catalog_updates,
    search_wua_driver_updates,
)
from treibwerk.core.vendor_drivers import (
    _get_installed_amd_software_versions,
    detect_amd_adrenalin_profile,
    resolve_amd_direct_package,
    search_amd_direct_updates,
    search_intel_direct_updates,
    search_nvidia_direct_updates,
)
from treibwerk.models import (
    BackupEntry,
    CleanupAssessment,
    CleanupSafetyState,
    DeviceInfo,
    PreFlightReport,
    QueuedDriverDownload,
    RollbackResult,
    SystemHealthReport,
    TransferProgress,
    UpdateCandidate,
)
from treibwerk.ui.dialogs import (
    AmdDirectCenterDialog,
    AmdInstallModeDialog,
    ExportDriversDialog,
    ImportDriversDialog,
    ManualDriverBackupDialog,
    NvidiaInstallModeDialog,
    RollbackConfirmDialog,
)
from treibwerk.ui.settings_dialog import SettingsDialog, load_app_settings
from treibwerk.ui.theme import ElidedLabel, apply_windows_titlebar_theme, build_stylesheet, create_app_icon, create_nav_icon
from treibwerk.ui.views.backup_view import BackupView
from treibwerk.ui.views.cleaner_view import CleanerView
from treibwerk.ui.views.tools_view import ToolsView
from treibwerk.ui.views.updates_view import UpdatesView, describe_queued_block_reason
from treibwerk.ui.workers import BackgroundWorker
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.inf_parser import parse_version_tuple
from treibwerk.utils.win_process import is_admin, relaunch_as_admin, run_cmd


_ORPHAN_WORKERS: list[BackgroundWorker] = []


def is_monitor_candidate_satisfied_by_applied_icm(
    cand: UpdateCandidate,
    applied_map: dict[str, dict[str, object]],
    color_dir: Optional[Path] = None,
) -> bool:
    """Prüft, ob ein Monitor-Update bereits durch per Smart-Extract installierte .icm-Profile abgedeckt ist."""
    if (cand.driver_class or "").strip().lower() != "monitor" or not applied_map:
        return False
    pnp_ids = extract_monitor_pnp_ids([cand.device_instance_id, cand.matched_hwid])
    if not pnp_ids:
        return False
    base_dir = color_dir if color_dir is not None else get_windows_color_directory()
    for pnp in pnp_ids:
        rec = applied_map.get(pnp)
        if not isinstance(rec, dict):
            continue
        def_prof = str(rec.get("default_profile") or "").strip()
        if not def_prof or not (base_dir / def_prof).is_file():
            continue
        cand_v = parse_version_tuple(cand.new_version)
        rec_v = parse_version_tuple(str(rec.get("version") or ""))
        if cand_v != (0,) and rec_v != (0,):
            if cand_v > rec_v:
                return False
            if cand_v < rec_v:
                return True
            cand_d = parse_any_date(cand.new_date)
            rec_d = parse_any_date(str(rec.get("driver_date") or ""))
            if cand_d and rec_d and cand_d > rec_d:
                return False
            return True
        return True
    return False


class MainWindow(QMainWindow):
    """Modernes 4-Bereiche-Hauptfenster von Treibwerk."""

    def __init__(self, auto_scan: bool = False, audit_db: Optional[AuditDatabase] = None) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} — WHQL-Treibermanager")
        self.setWindowIcon(create_app_icon(128))
        self.resize(1040, 660)
        self.setMinimumSize(880, 580)

        self.audit_db = audit_db if audit_db is not None else AuditDatabase()
        self.app_settings = load_app_settings(self.audit_db)
        self.theme_mode = self.app_settings.get("theme_mode", "dark")
        if self.theme_mode not in ("dark", "light"):
            self.theme_mode = "dark"
        self.inventory: Optional[SystemInventory] = None
        self.health: Optional[SystemHealthReport] = None
        self.updates: list[UpdateCandidate] = []
        self.queued_downloads: list[QueuedDriverDownload] = []
        self.assessments: list[CleanupAssessment] = []
        self.last_preflight: Optional[PreFlightReport] = None
        self._last_snapshot_diff: Optional[SnapshotDiffResult] = None
        self._workers: list[BackgroundWorker] = []
        self._scan_cancelled: bool = False
        self._scan_busy: bool = False
        self._scan_token: int = 0
        self._transfer_busy: bool = False
        self._cleanup_busy: bool = False
        self._component_install_busy: set[str] = set()
        self._session_reboot_devices: list[str] = []
        self._closing: bool = False

        self._build_ui()
        self.apply_theme(self.theme_mode, persist=False)
        self._apply_app_settings(self.app_settings)
        self._restore_window_geometry()
        self._connect_signals()
        self._refresh_vault_and_audit()
        self._refresh_tools_state()

        # Standardmäßig auto_scan=False: kein automatischer Scan beim Start!
        if auto_scan:
            QTimer.singleShot(250, lambda: self.start_full_system_scan(bool(self.app_settings.get("deep_scan_all_devices", True))))

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        main_lay = QHBoxLayout(central)
        main_lay.setContentsMargins(0, 0, 0, 0)
        main_lay.setSpacing(0)

        # --- Moderne Windows-11-Fluent-Seitenleiste (212 px) ---
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(212)
        sb_lay = QVBoxLayout(sidebar)
        sb_lay.setContentsMargins(0, 14, 0, 12)
        sb_lay.setSpacing(8)

        brand_row = QWidget()
        br_lay = QHBoxLayout(brand_row)
        br_lay.setContentsMargins(16, 2, 14, 6)
        br_lay.setSpacing(10)

        lbl_logo = QLabel()
        lbl_logo.setFixedSize(32, 32)
        lbl_logo.setPixmap(create_app_icon(32).pixmap(32, 32))
        br_lay.addWidget(lbl_logo)

        brand_txt = QVBoxLayout()
        brand_txt.setSpacing(0)
        lbl_brand = QLabel(APP_NAME)
        lbl_brand.setStyleSheet("font-size: 14px; font-weight: 700;")
        brand_txt.addWidget(lbl_brand)
        lbl_sub = ElidedLabel(f"WHQL-Manager · v{APP_VERSION}")
        lbl_sub.setProperty("role", "muted")
        lbl_sub.setStyleSheet("font-size: 10px;")
        lbl_sub.setToolTip(f"WHQL Treibermanager · v{APP_VERSION}")
        brand_txt.addWidget(lbl_sub)
        br_lay.addLayout(brand_txt, 1)
        sb_lay.addWidget(brand_row)

        div_top = QFrame()
        div_top.setObjectName("SidebarDivider")
        sb_lay.addWidget(div_top)

        self.nav_list = QListWidget()
        self.nav_list.setObjectName("NavList")
        self.nav_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.nav_list.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.nav_list.setFixedHeight(196)
        self._nav_tiles: list[tuple[str, QLabel, QLabel, QLabel]] = []
        nav_defs = (
            ("update", "Updates"),
            ("clean", "Bereinigung"),
            ("tools", "Werkzeuge"),
            ("log", "Protokoll"),
        )
        for idx, (kind, title) in enumerate(nav_defs):
            item = QListWidgetItem()
            item.setSizeHint(QSize(192, 42))
            self.nav_list.addItem(item)

            tile = QWidget()
            t_lay = QHBoxLayout(tile)
            t_lay.setContentsMargins(14, 6, 12, 6)
            t_lay.setSpacing(10)

            ic_lbl = QLabel()
            ic_lbl.setFixedSize(20, 20)
            ic_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            ic_lbl.setPixmap(create_nav_icon(kind, active=(idx == 0), size=20, dark_mode=(self.theme_mode != "light")).pixmap(20, 20))
            t_lay.addWidget(ic_lbl)

            txt_lbl = ElidedLabel(title)
            txt_lbl.setStyleSheet(
                "font-size: 13px; font-weight: 700;"
                if idx == 0
                else "font-size: 13px; font-weight: 600;"
            )
            t_lay.addWidget(txt_lbl, 1)

            cnt_lbl = QLabel("")
            cnt_lbl.setProperty("badge", "nav_count")
            cnt_lbl.setVisible(False)
            t_lay.addWidget(cnt_lbl)

            self.nav_list.setItemWidget(item, tile)
            self._nav_tiles.append((kind, ic_lbl, txt_lbl, cnt_lbl))

        self.nav_list.setCurrentRow(0)
        sb_lay.addWidget(self.nav_list)
        sb_lay.addStretch(1)

        div_bot = QFrame()
        div_bot.setObjectName("SidebarDivider")
        sb_lay.addWidget(div_bot)

        bot_box = QWidget()
        bot_lay = QVBoxLayout(bot_box)
        bot_lay.setContentsMargins(10, 4, 10, 0)
        bot_lay.setSpacing(4)

        if not is_admin():
            btn_uac = QPushButton("Als Admin starten")
            btn_uac.setProperty("variant", "warning")
            btn_uac.setToolTip("Als Administrator neu starten")
            btn_uac.clicked.connect(self._relaunch_elevated)
            bot_lay.addWidget(btn_uac)

        self.btn_settings = QPushButton("Einstellungen")
        self.btn_settings.setProperty("variant", "sidebar_util")
        self.btn_settings.setIconSize(QSize(16, 16))
        self.btn_settings.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_settings.clicked.connect(self.open_settings_dialog)
        bot_lay.addWidget(self.btn_settings)
        sb_lay.addWidget(bot_box)

        self.cmb_theme = QComboBox()
        self.cmb_theme.addItem("Dunkel", "dark")
        self.cmb_theme.addItem("Hell", "light")
        self.cmb_theme.setCurrentIndex(1 if self.theme_mode == "light" else 0)
        self.cmb_theme.currentIndexChanged.connect(self._on_theme_combo_changed)
        self.cmb_theme.setVisible(False)
        sb_lay.addWidget(self.cmb_theme)

        main_lay.addWidget(sidebar)

        # --- Inhaltsbereich (4 direkte Hauptansichten) ---
        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        self.stack = QStackedWidget()
        self.updates_view = UpdatesView()
        self.cleaner_view = CleanerView()
        self.tools_view = ToolsView()
        self.backup_view = BackupView()

        for v in (
            self.updates_view,
            self.cleaner_view,
            self.tools_view,
            self.backup_view,
        ):
            self.stack.addWidget(v)
        right_col.addWidget(self.stack, 1)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        self.progress_bar.setFixedHeight(3)
        self.progress_bar.setTextVisible(False)
        right_col.addWidget(self.progress_bar)

        main_lay.addLayout(right_col, 1)

        # --- Statusleiste (ausgeblendet für aufgeräumten Vollbild-Inhalt) ---
        sb = self.statusBar()
        self.lbl_status_msg = QLabel("Bereit — kein automatischer Scan beim Start.")
        sb.addWidget(self.lbl_status_msg, 1)
        sb.setVisible(False)

    def _connect_signals(self) -> None:
        self.nav_list.currentRowChanged.connect(self._on_nav_row_changed)
        self.nav_list.itemClicked.connect(self._on_nav_item_clicked)

        # 0: Prüfen / Aktualisieren
        self.updates_view.request_unified_scan.connect(self.start_full_system_scan)
        self.updates_view.request_cancel_scan.connect(self._cancel_active_scan)
        self.updates_view.request_batch_download.connect(self.start_batch_download_and_verify)
        self.updates_view.request_install_queued.connect(self.start_install_queued_downloads)
        self.updates_view.request_open_preflight_for_item.connect(self._open_preflight_report)
        self.updates_view.request_show_block_reason.connect(self._show_queued_block_reason)
        self.updates_view.request_ignore_candidate.connect(self._ignore_update_candidate)
        self.updates_view.request_install_game_component.connect(self._start_install_game_component)
        self.updates_view.request_system_reboot.connect(self._prompt_system_reboot)
        self.updates_view.request_backup_device.connect(self._on_request_backup_device)
        self.updates_view.navigate_to.connect(self._go_to_page)

        # 1: Sichere Bereinigung
        self.cleaner_view.request_execute_cleanup.connect(self.run_cleanup_confirmed)

        # 2: Tools & Spielkomponenten
        self.tools_view.request_refresh_components.connect(self._refresh_tools_state)
        self.tools_view.request_install_component.connect(self._start_install_game_component)
        self.tools_view.request_install_all_missing_components.connect(
            self._start_install_all_missing_game_components
        )
        self.tools_view.request_rescan_hardware.connect(self._run_rescan_hardware)
        self.tools_view.request_restart_audio.connect(self._run_restart_audio)
        self.tools_view.request_flush_network.connect(self._run_flush_network)
        self.tools_view.request_fix_resolution.connect(self._run_fix_resolution)
        self.tools_view.request_export_network.connect(self.start_export_network_drivers)
        self.tools_view.request_install_local_inf.connect(self._run_install_local_inf)
        self.tools_view.request_export_html.connect(self.export_system_html_report)
        self.tools_view.request_export_json.connect(self.export_system_json_report)
        self.tools_view.request_refresh_monitors.connect(self._refresh_monitor_color_profiles)
        self.tools_view.request_apply_edid_profile.connect(self._start_apply_edid_profile)
        self.tools_view.request_apply_all_edid_profiles.connect(self._start_apply_all_edid_profiles)
        self.tools_view.request_import_color_profile.connect(self._start_import_color_profile)
        self.tools_view.request_reset_color_profile.connect(self._start_reset_color_profile)
        self.tools_view.request_open_color_cpl.connect(self._open_windows_color_cpl)
        self.tools_view.navigate_to.connect(self._go_to_page)

        # 3: Export & Protokoll
        self.backup_view.request_import_drivers.connect(self._on_request_import_drivers)
        self.backup_view.request_refresh_export_drivers.connect(self._on_refresh_export_drivers)
        self.backup_view.request_export_selected_packages.connect(self._on_export_selected_packages_direct)
        self.backup_view.request_filter_audit.connect(self._refresh_audit_log)
        self.backup_view.request_rollback_backup.connect(self._on_request_rollback_backup)
        self.backup_view.request_verify_backup.connect(self._on_request_verify_backup)
        self.backup_view.request_delete_backup.connect(self._on_request_delete_backup)
        self.backup_view.request_manual_backup.connect(self._on_request_manual_backup)
        self.backup_view.request_save_snapshot.connect(self._on_request_save_snapshot)

    def set_nav_badge(self, idx: int, text: str = "", alert: bool = False) -> None:
        if 0 <= idx < len(self._nav_tiles):
            cnt_lbl = self._nav_tiles[idx][3]
            clean_txt = str(text or "").strip()
            if clean_txt:
                cnt_lbl.setText(clean_txt)
                cnt_lbl.setProperty("badge", "nav_count_alert" if alert else "nav_count")
                cnt_lbl.style().unpolish(cnt_lbl)
                cnt_lbl.style().polish(cnt_lbl)
                cnt_lbl.setVisible(True)
            else:
                cnt_lbl.setText("")
                cnt_lbl.setVisible(False)

    def _on_nav_row_changed(self, row: int) -> None:
        if 0 <= row < self.stack.count():
            self.stack.setCurrentIndex(row)
        dark = self.theme_mode != "light"
        active_col = "#2563EB" if not dark else "#F1F5F9"
        for idx, (kind, ic_lbl, txt_lbl, _cnt_lbl) in enumerate(self._nav_tiles):
            is_act = idx == row
            ic_lbl.setPixmap(create_nav_icon(kind, active=is_act, size=20, dark_mode=dark).pixmap(20, 20))
            if is_act:
                txt_lbl.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {active_col};")
            else:
                txt_lbl.setStyleSheet("font-size: 13px; font-weight: 600;")

    def _go_to_page(self, idx: int) -> None:
        if 0 <= idx < self.nav_list.count():
            self.nav_list.setCurrentRow(idx)

    def _on_nav_item_clicked(self, item: QListWidgetItem) -> None:
        if self.nav_list.row(item) == 2:
            self.tools_view.open_subpage(0)

    def open_cleaner_page(self) -> None:
        self._go_to_page(1)

    def open_settings_dialog(self) -> None:
        dlg = SettingsDialog(self.audit_db, parent=self)
        res = dlg.exec()
        if getattr(dlg, "restart_for_update", False):
            QTimer.singleShot(0, self.close)
            return
        if res:
            self.app_settings = load_app_settings(self.audit_db)
            self._apply_app_settings(self.app_settings)
            self._refresh_tools_state()
        self.tools_view.refresh_wu_policy_badge()
        self._refresh_vault_and_audit()

    def _apply_app_settings(self, cfg: dict) -> None:
        set_custom_staging_dir(str(cfg.get("download_dir", "")))
        set_custom_backup_dir(str(cfg.get("backup_dir", "")))

        t_mode = str(cfg.get("theme_mode", self.theme_mode))
        if t_mode in ("dark", "light") and t_mode != self.theme_mode:
            self.apply_theme(t_mode, persist=False)

        if not bool(cfg.get("remember_window", True)):
            self.audit_db.set_setting("window_geometry", "")

        self.updates_view.chk_include_other_wua.setChecked(bool(cfg.get("deep_scan_all_devices", True)))
        self.updates_view.chk_restore_point.setChecked(bool(cfg.get("create_restore_point", True)))
        self.updates_view.chk_backup_driver.setChecked(bool(cfg.get("auto_backup_before_install", True)))
        self.updates_view.chk_auto_install_after.setChecked(bool(cfg.get("auto_install_after_download", True)))
        self.updates_view.set_nvidia_branch(str(cfg.get("nvidia_driver_branch", "game_ready")))

    def _restore_window_geometry(self) -> None:
        if not bool(self.app_settings.get("remember_window", True)):
            return
        raw = self.audit_db.get_setting("window_geometry", "")
        if not raw:
            return
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                return
            w = int(data.get("w", 1040))
            h = int(data.get("h", 660))
            if w < 880 or h < 580:
                return
            self.resize(w, h)
            x = data.get("x")
            y = data.get("y")
            if isinstance(x, int) and isinstance(y, int):
                target = QRect(x, y, w, h)
                screens = QApplication.screens()
                if any(s.availableGeometry().intersects(target) for s in screens):
                    self.move(x, y)
            if bool(data.get("maximized", False)):
                self.setWindowState(self.windowState() | Qt.WindowState.WindowMaximized)
        except Exception:
            pass

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        apply_windows_titlebar_theme(self, self.theme_mode)

    @staticmethod
    def _first_error_line(err: str) -> str:
        return next((ln.strip() for ln in (err or "").splitlines() if ln.strip()), "Unbekannter Fehler")

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._transfer_busy or self._cleanup_busy or bool(self._component_install_busy):
            reply = QMessageBox.question(
                self,
                "Vorgang läuft noch",
                "Ein Treiber-Download, eine Installation oder eine Bereinigung läuft noch.\n"
                "Möchten Sie Treibwerk wirklich schließen?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                event.ignore()
                return

        self._closing = True
        self._scan_cancelled = True
        self._scan_token += 1
        for w in list(self._workers):
            try:
                if sip.isdeleted(w):
                    if w in self._workers:
                        self._workers.remove(w)
                    continue
            except RuntimeError:
                if w in self._workers:
                    self._workers.remove(w)
                continue
            for sig_name in ("finished_ok", "failed", "progress", "transfer", "finished"):
                try:
                    getattr(w, sig_name).disconnect()
                except Exception:
                    pass
            try:
                w.blockSignals(True)
            except Exception:
                pass
            try:
                if w.isRunning():
                    w.wait(3000)
                still_running = w.isRunning()
            except RuntimeError:
                still_running = False
            if still_running:
                # Verhindert Qt-Abbruch (~QThread bei laufendem Thread) beim Schließen
                _ORPHAN_WORKERS.append(w)
                try:
                    w.setParent(None)
                except Exception:
                    pass
                try:
                    w.blockSignals(False)
                    w.finished.connect(
                        lambda wk=w: _ORPHAN_WORKERS.remove(wk) if wk in _ORPHAN_WORKERS else None
                    )
                except RuntimeError:
                    pass
            if w in self._workers:
                self._workers.remove(w)

        if bool(self.app_settings.get("remember_window", True)) and self.isVisible():
            try:
                geom = self.normalGeometry() if self.isMaximized() else self.geometry()
                payload = {
                    "x": geom.x(),
                    "y": geom.y(),
                    "w": geom.width(),
                    "h": geom.height(),
                    "maximized": self.isMaximized(),
                }
                self.audit_db.set_setting("window_geometry", json.dumps(payload))
            except Exception:
                pass
        super().closeEvent(event)

    def _on_theme_combo_changed(self, _index: int) -> None:
        mode = str(self.cmb_theme.currentData() or "dark")
        self.apply_theme(mode, persist=True)

    def apply_theme(self, mode: str, persist: bool = True) -> None:
        self.theme_mode = "light" if mode == "light" else "dark"
        dark = self.theme_mode != "light"
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(build_stylesheet(self.theme_mode))
        self.cmb_theme.blockSignals(True)
        self.cmb_theme.setCurrentIndex(1 if self.theme_mode == "light" else 0)
        self.cmb_theme.blockSignals(False)
        self.btn_settings.setIcon(create_nav_icon("settings", active=False, size=16, dark_mode=dark))
        self._on_nav_row_changed(self.nav_list.currentRow())
        self.tools_view.set_theme_mode(self.theme_mode)
        self.updates_view.set_theme_mode(self.theme_mode)
        self.cleaner_view.set_theme_mode(self.theme_mode)
        self.backup_view.set_theme_mode(self.theme_mode)
        apply_windows_titlebar_theme(self, self.theme_mode)
        if persist:
            self.audit_db.set_setting("theme_mode", self.theme_mode)

    def _relaunch_elevated(self) -> None:
        if relaunch_as_admin():
            self.close()
        else:
            QMessageBox.warning(self, "UAC abgebrochen", "Administrator-Start wurde abgebrochen.")

    def _run_bg(
        self,
        fn: Callable[..., Any],
        on_ok: Callable[[Any], None],
        *args: Any,
        pass_progress: bool = True,
        pass_transfer: bool = False,
        on_transfer: Optional[Callable[[TransferProgress], None]] = None,
        on_progress: Optional[Callable[[str], None]] = None,
        status_start: str = "Arbeite...",
        on_err: Optional[Callable[[str], None]] = None,
        **kwargs: Any,
    ) -> BackgroundWorker:
        self.lbl_status_msg.setText(status_start)
        self.progress_bar.setVisible(True)

        w = BackgroundWorker(
            fn,
            *args,
            pass_progress=pass_progress,
            pass_transfer=pass_transfer,
            **kwargs,
        )
        self._workers.append(w)

        def _cleanup() -> None:
            if w in self._workers:
                self._workers.remove(w)
            if not self._closing and not self._workers:
                self.progress_bar.setVisible(False)
            try:
                if not sip.isdeleted(w):
                    w.deleteLater()
            except RuntimeError:
                pass

        def _ok(res: Any) -> None:
            if self._closing:
                return
            on_ok(res)

        def _fail(err: str) -> None:
            if self._closing:
                return
            self.lbl_status_msg.setText("Fehler aufgetreten.")
            if on_err:
                on_err(err)
            else:
                QMessageBox.critical(self, "Fehler", self._first_error_line(err))

        def _on_prog(msg: str) -> None:
            if self._closing:
                return
            if on_progress is not None:
                on_progress(msg)
            else:
                self.lbl_status_msg.setText(msg)

        def _on_tf(tp: TransferProgress) -> None:
            if self._closing:
                return
            if on_transfer is not None:
                on_transfer(tp)

        w.progress.connect(_on_prog)
        if on_transfer is not None:
            w.transfer.connect(_on_tf)
        w.finished_ok.connect(_ok)
        w.failed.connect(_fail)
        w.finished.connect(_cleanup)
        w.start()
        return w

    def _refresh_vault_and_audit(self) -> None:
        all_backups = self.audit_db.get_backups()
        all_events = self.audit_db.get_audit_events(limit=250, category="ALLE")
        last_ts = all_events[0].timestamp if all_events else ""
        self.backup_view.update_overview(all_backups, len(all_events), last_ts)
        if self._last_snapshot_diff is None:
            self._last_snapshot_diff = load_latest_snapshot_diff(self.audit_db)
        self.backup_view.set_snapshot_diff(
            self._last_snapshot_diff,
            snapshot_count=len(self.audit_db.get_driver_snapshots()),
            can_save_snapshot=self.inventory is not None,
        )
        self._update_cockpit_and_nav_badges(len(all_backups), len(all_events))
        self._refresh_audit_log(self.backup_view.selected_audit_category())

    def _update_cockpit_and_nav_badges(self, backups_cnt: Optional[int] = None, audit_cnt: Optional[int] = None) -> None:
        if backups_cnt is None:
            backups_cnt = len(self.audit_db.get_backups())
        if audit_cnt is None:
            audit_cnt = len(self.audit_db.get_audit_events(limit=250, category="ALLE"))

        upd_cnt = len(self.updates)
        self.set_nav_badge(0, str(upd_cnt) if upd_cnt > 0 else "", alert=True)

        rec_clean = [
            a for a in self.assessments
            if a.eligible_for_cleanup
            and not a.hard_locked
            and a.safety_state in (
                CleanupSafetyState.SAFE_SUPERSEDED,
                CleanupSafetyState.SAFE_ORPHANED,
                CleanupSafetyState.CLEANABLE_DISCONNECTED,
            )
        ]
        reclaim_bytes = sum(a.package.size_bytes for a in rec_clean)
        self.set_nav_badge(1, str(len(rec_clean)) if rec_clean else "", alert=False)
        self.updates_view.update_cockpit_counts(
            backups_cnt=backups_cnt,
            audit_cnt=audit_cnt,
            cleanable_cnt=len(rec_clean),
            reclaim_bytes=reclaim_bytes,
            has_assessments=bool(self.assessments),
        )

    def _refresh_audit_log(self, category: Optional[str] = None) -> None:
        cat = category if category is not None else self.backup_view.selected_audit_category()
        events = self.audit_db.get_audit_events(limit=250, category=cat)
        self.backup_view.set_audit_events(events)
        if category is None:
            all_backups = self.audit_db.get_backups()
            all_events = events if cat == "ALLE" else self.audit_db.get_audit_events(limit=250, category="ALLE")
            last_ts = all_events[0].timestamp if all_events else ""
            self.backup_view.update_overview(all_backups, len(all_events), last_ts)
            self._update_cockpit_and_nav_badges(len(all_backups), len(all_events))

    def _refresh_tools_state(self) -> None:
        # Rein lokaler Registry-/DLL-Check (< 20 ms, kein Netzwerk, kein Auto-Scan)
        comps = detect_game_components()
        self.tools_view.set_components(comps)
        self.updates_view.set_game_components(comps)
        self.tools_view.set_ignored_updates(self.audit_db.get_ignored_updates())
        if self.health is not None:
            self.tools_view.set_problem_devices(self.health.problem_devices)
        if self.inventory is not None:
            self.tools_view.set_incompatible_drivers(find_incompatible_drivers(self.inventory))
            self.tools_view.set_system_info(self.inventory, self.health, self.assessments)

    def _ignore_update_candidate(self, cand: UpdateCandidate) -> None:
        key = cand.device_instance_id or cand.update_id
        self.audit_db.ignore_update(
            key,
            device_name=cand.device_name or cand.title,
            driver_class=cand.driver_class,
            version=cand.new_version,
        )
        self.updates = [u for u in self.updates if (u.device_instance_id or u.update_id) != key]
        self.queued_downloads = [
            q for q in self.queued_downloads
            if (q.candidate.device_instance_id or q.candidate.update_id) != key
        ]
        self._apply_scan_lists_to_views()
        self.updates_view.set_queued_downloads(self.queued_downloads)
        self._refresh_tools_state()
        self.audit_db.log("SYSTEM", "Update ignoriert", cand.device_name or cand.title, f"Schlüssel: {key}", "INFO")
        self._refresh_audit_log()

    def _start_install_game_component(self, comp: GameComponentInfo) -> None:
        if self._component_install_busy:
            QMessageBox.information(
                self,
                "Installation läuft bereits",
                "Eine Spielkomponenten-Installation wird bereits ausgeführt. Bitte kurz warten.",
            )
            return
        self._component_install_busy.add(comp.component_id)
        self.tools_view.set_components_busy(True, f"Installiere '{comp.name}'...")

        def _done(res) -> None:
            self._component_install_busy.discard(comp.component_id)
            self.tools_view.set_components_busy(False)
            ok, msg = res
            self._refresh_tools_state()
            self._refresh_audit_log()
            (QMessageBox.information if ok else QMessageBox.warning)(self, "Spielkomponente", msg)

        def _err(err: str) -> None:
            self._component_install_busy.discard(comp.component_id)
            self.tools_view.set_components_busy(False, "Installation fehlgeschlagen.")
            QMessageBox.critical(self, "Fehler", self._first_error_line(err))

        self._run_bg(
            install_game_component,
            _done,
            comp,
            audit_db=self.audit_db,
            on_progress=lambda msg: self.tools_view.set_components_busy(True, msg),
            status_start=f"Installiere '{comp.name}'...",
            on_err=_err,
        )

    def _start_install_all_missing_game_components(self) -> None:
        if self._component_install_busy:
            QMessageBox.information(
                self,
                "Installation läuft bereits",
                "Eine Spielkomponenten-Installation wird bereits ausgeführt. Bitte kurz warten.",
            )
            return

        missing = [
            c
            for c in getattr(self.tools_view, "_components", [])
            if not c.installed and (c.winget_id or c.download_url)
        ]
        if not missing:
            QMessageBox.information(
                self,
                "Laufzeiten vollständig",
                "Alle installierbaren Spiel- und System-Laufzeiten sind bereits vorhanden.",
            )
            return

        preview = "\n".join(f"• {c.name}" for c in missing[:10])
        if len(missing) > 10:
            preview += f"\n… und {len(missing) - 10} weitere"
        reply = QMessageBox.question(
            self,
            "Alle fehlenden Runtimes installieren",
            f"Sollen {len(missing)} fehlende Spiel- & System-Laufzeiten nacheinander über offizielle Quellen installiert werden?\n\n{preview}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        batch_key = "__all_missing__"
        self._component_install_busy.add(batch_key)
        self.tools_view.set_components_busy(True, f"Installiere {len(missing)} fehlende Laufzeiten...")

        def _done(res) -> None:
            self._component_install_busy.discard(batch_key)
            self.tools_view.set_components_busy(False)
            ok_cnt, fail_cnt, details = res
            self._refresh_tools_state()
            self._refresh_audit_log()
            summary = f"{ok_cnt} Runtime(s) installiert/aktualisiert, {fail_cnt} fehlgeschlagen."
            detail_txt = "\n".join(details[:12])
            if len(details) > 12:
                detail_txt += f"\n… ({len(details) - 12} weitere)"
            msg = f"{summary}\n\n{detail_txt}" if detail_txt else summary
            (QMessageBox.information if fail_cnt == 0 else QMessageBox.warning)(
                self, "Runtimes Sammelinstallation", msg
            )

        def _err(err: str) -> None:
            self._component_install_busy.discard(batch_key)
            self.tools_view.set_components_busy(False, "Sammelinstallation fehlgeschlagen.")
            QMessageBox.critical(self, "Fehler", self._first_error_line(err))

        self._run_bg(
            install_missing_game_components,
            _done,
            missing,
            audit_db=self.audit_db,
            on_progress=lambda msg: self.tools_view.set_components_busy(True, msg),
            status_start=f"Installiere {len(missing)} fehlende Laufzeiten...",
            on_err=_err,
        )

    def _run_rescan_hardware(self) -> None:
        def _done(res) -> None:
            ok, msg = res
            self._refresh_audit_log()
            (QMessageBox.information if ok else QMessageBox.warning)(self, "Hardware neu scannen", msg)

        self._run_bg(
            rescan_hardware_devices,
            _done,
            audit_db=self.audit_db,
            pass_progress=False,
            status_start="Scanne Plug & Play-Hardware neu...",
        )

    def _run_restart_audio(self) -> None:
        def _done(res) -> None:
            ok, msg = res
            self._refresh_audit_log()
            (QMessageBox.information if ok else QMessageBox.warning)(self, "Audiodienst", msg)

        self._run_bg(
            restart_audio_services,
            _done,
            audit_db=self.audit_db,
            pass_progress=False,
            status_start="Starte Windows-Audiodienst neu...",
        )

    def _run_flush_network(self) -> None:
        def _done(res) -> None:
            ok, msg = res
            self._refresh_audit_log()
            (QMessageBox.information if ok else QMessageBox.warning)(self, "Netzwerk-Cache", msg)

        self._run_bg(
            flush_network_cache,
            _done,
            audit_db=self.audit_db,
            pass_progress=False,
            status_start="Leere Windows-DNS-Cache...",
        )

    def _run_fix_resolution(self) -> None:
        summary = get_display_resolution_summary()
        reply = QMessageBox.question(
            self,
            "Bildauflösung & Skalierung prüfen",
            f"{summary}\n\nMöchten Sie die Windows-Anzeigeeinstellungen öffnen, um Auflösung oder Skalierung anzupassen?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if reply == QMessageBox.StandardButton.Yes:
            ok, msg = open_windows_display_settings()
            if not ok:
                QMessageBox.warning(self, "Anzeigeeinstellungen", msg)

    def _run_install_local_inf(self, inf_path: str) -> None:
        def _done(res) -> None:
            ok, msg = res
            self._refresh_audit_log()
            (QMessageBox.information if ok else QMessageBox.warning)(self, "Offline-Treiberpaket", msg)

        self._run_bg(
            install_local_inf_package,
            _done,
            Path(inf_path),
            audit_db=self.audit_db,
            pass_progress=False,
            status_start=f"Installiere '{Path(inf_path).name}'...",
        )

    def _refresh_monitor_color_profiles(self) -> None:
        if self._closing:
            return
        self.tools_view.set_monitors_busy(True, "Lese angeschlossene Monitore, EDID-Farbdaten & ICC-Profile aus...")

        def _done(res) -> None:
            self.tools_view.set_monitors_busy(False)
            if isinstance(res, list):
                self.tools_view.set_monitors_color_info(res)

        def _err(msg: str) -> None:
            self.tools_view.set_monitors_busy(False, f"Monitor-Auslesen fehlgeschlagen: {msg}")

        self._run_bg(
            list_connected_monitors_color_info,
            _done,
            pass_progress=False,
            status_start="Lese Monitor-Farbprofile...",
            on_err=_err,
        )

    def _start_apply_edid_profile(self, monitor: MonitorColorInfo) -> None:
        self.tools_view.set_monitors_busy(True, f"Erstelle & aktiviere EDID-Farbprofil für '{monitor.friendly_name}'...")

        def _done(res) -> None:
            ok, msg = res
            self.tools_view.set_monitors_busy(False)
            self.audit_db.log(
                "COLOR_PROFILE",
                "APPLY_EDID_ICC",
                monitor.monitor_device_name,
                msg,
                "INFO" if ok else "WARN",
            )
            self._refresh_audit_log()
            self._refresh_monitor_color_profiles()
            (QMessageBox.information if ok else QMessageBox.warning)(self, "Monitor-Farbprofil", msg)

        def _err(msg: str) -> None:
            self.tools_view.set_monitors_busy(False)
            QMessageBox.warning(self, "Monitor-Farbprofil", msg)

        self._run_bg(
            apply_edid_profile_for_monitor,
            _done,
            monitor,
            pass_progress=False,
            status_start=f"Erstelle EDID-ICC für {monitor.friendly_name}...",
            on_err=_err,
        )

    def _start_apply_all_edid_profiles(self) -> None:
        self.tools_view.set_monitors_busy(True, "Erstelle & aktiviere EDID-Farbprofile für alle Monitore...")

        def _done(res) -> None:
            ok_cnt, fail_cnt, msgs = res
            self.tools_view.set_monitors_busy(False)
            summary = f"{ok_cnt} Monitor-Farbprofil(e) aktiviert" + (f", {fail_cnt} fehlgeschlagen" if fail_cnt else "")
            self.audit_db.log(
                "COLOR_PROFILE",
                "APPLY_ALL_EDID_ICC",
                "ALLE_MONITORE",
                " | ".join(msgs),
                "INFO" if fail_cnt == 0 else "WARN",
            )
            self._refresh_audit_log()
            self._refresh_monitor_color_profiles()
            detail = "\n".join(f"• {m}" for m in msgs) if msgs else summary
            QMessageBox.information(self, "Monitor-Farbprofile", f"{summary}\n\n{detail}")

        def _err(msg: str) -> None:
            self.tools_view.set_monitors_busy(False)
            QMessageBox.warning(self, "Monitor-Farbprofile", msg)

        self._run_bg(
            apply_edid_profiles_for_all_monitors,
            _done,
            pass_progress=False,
            status_start="Erstelle EDID-Farbprofile für alle Monitore...",
            on_err=_err,
        )

    def _start_import_color_profile(self, monitor: MonitorColorInfo, icm_path: str) -> None:
        self.tools_view.set_monitors_busy(True, f"Prüfe & aktiviere '{Path(icm_path).name}' für '{monitor.friendly_name}'...")

        def _done(res) -> None:
            ok, msg = res
            self.tools_view.set_monitors_busy(False)
            self.audit_db.log(
                "COLOR_PROFILE",
                "IMPORT_ICC",
                monitor.monitor_device_name,
                f"{Path(icm_path).name}: {msg}",
                "INFO" if ok else "WARN",
            )
            self._refresh_audit_log()
            self._refresh_monitor_color_profiles()
            (QMessageBox.information if ok else QMessageBox.warning)(self, "Farbprofil importieren", msg)

        def _err(msg: str) -> None:
            self.tools_view.set_monitors_busy(False)
            QMessageBox.warning(self, "Farbprofil importieren", msg)

        self._run_bg(
            import_color_profile_for_monitor,
            _done,
            monitor,
            icm_path,
            pass_progress=False,
            status_start=f"Importiere {Path(icm_path).name}...",
            on_err=_err,
        )

    def _start_reset_color_profile(self, monitor: MonitorColorInfo) -> None:
        self.tools_view.set_monitors_busy(True, f"Stelle Standardprofil für '{monitor.friendly_name}' wieder her...")

        def _done(res) -> None:
            ok, msg = res
            self.tools_view.set_monitors_busy(False)
            self.audit_db.log(
                "COLOR_PROFILE",
                "RESET_ICC",
                monitor.monitor_device_name,
                msg,
                "INFO" if ok else "WARN",
            )
            self._refresh_audit_log()
            self._refresh_monitor_color_profiles()
            (QMessageBox.information if ok else QMessageBox.warning)(self, "Standardprofil", msg)

        def _err(msg: str) -> None:
            self.tools_view.set_monitors_busy(False)
            QMessageBox.warning(self, "Standardprofil", msg)

        self._run_bg(
            reset_monitor_color_profile,
            _done,
            monitor,
            pass_progress=False,
            status_start=f"Setze Farbprofil für {monitor.friendly_name} zurück...",
            on_err=_err,
        )

    def _open_windows_color_cpl(self) -> None:
        ok, msg = open_windows_color_management()
        if not ok:
            QMessageBox.warning(self, "Windows-Farbverwaltung", msg)

    def _apply_scan_lists_to_views(self) -> None:
        outdated_ids = {u.device_instance_id.upper() for u in self.updates if u.device_instance_id}
        uptodate_devs = []
        disconnected_devs = []
        if self.inventory is not None:
            uptodate_devs = [
                d for d in self.inventory.connected_devices
                if not d.instance_id or d.instance_id.upper() not in outdated_ids
            ]
            disconnected_devs = list(self.inventory.disconnected_devices)
        upd_msg = (
            f"{len(self.updates)} WHQL-Update(s) gefunden — „Jetzt aktualisieren“ lädt alle herunter, "
            "prüft die WHQL-Signatur und installiert direkt mit Backup & Wiederherstellungspunkt."
            if self.updates
            else "Alle geprüften Gerätetreiber sind auf dem aktuellen WHQL-Stand."
        )
        self.updates_view.set_candidates(self.updates, upd_msg)
        self.updates_view.set_disconnected_devices(disconnected_devs)
        self.updates_view.set_uptodate_devices(uptodate_devs)
        self._update_cockpit_and_nav_badges()

    def _cancel_active_scan(self) -> None:
        self._scan_cancelled = True
        self._scan_busy = False
        self._scan_token += 1
        self.updates_view.set_busy(False, "Scan durch Benutzer angehalten.", mode="scan")
        self.lbl_status_msg.setText("Scan angehalten.")

    # ======================================================================
    # 1. VEREINTER DEEP-SCAN: HARDWARE + NVIDIA/AMD DIREKT + ALLE GERÄTE (WHQL-KATALOG + WUA)
    # ======================================================================
    def start_full_system_scan(self, include_other_wua: bool = True) -> None:
        if self._transfer_busy or self._scan_busy:
            return
        self._scan_cancelled = False
        self._scan_busy = True
        self._scan_token += 1
        my_token = self._scan_token
        self.updates_view.set_busy(True, "Initialisiere Hardware- & Treiberscan...", mode="scan")
        self.updates_view.set_scan_progress(5, "Lese PnP-Geräte & DriverStore...")
        ignored_keys = self.audit_db.get_ignored_keys()
        applied_icms = self.audit_db.get_applied_monitor_icm_packages()
        rejected_catalog = self.audit_db.get_rejected_catalog_packages()

        def _job(progress_cb=None):
            def _step(pct: int, text: str) -> None:
                if progress_cb and my_token == self._scan_token:
                    progress_cb(f"__PCT__{pct}|{text}")

            _step(15, "Scanne Geräte, DriverStore & Kerneldienste parallel...")
            inv = scan_system_inventory(progress_cb=progress_cb)
            if my_token != self._scan_token:
                return None
            assessments = assess_driverstore_cleanup(inv)
            mb_fast = get_motherboard_name_fast()
            cpu_fast = get_cpu_name_fast()

            _step(35, "Prüfe Systemgesundheit & suche Updates parallel...")
            found: list[UpdateCandidate] = []
            seen: set[str] = set()
            seen_inst: set[str] = set()

            def _add_cand(c: UpdateCandidate) -> None:
                ign_k = (c.device_instance_id or c.update_id).strip().lower()
                if ign_k in ignored_keys or c.update_id.strip().lower() in ignored_keys:
                    return
                if c.update_id in seen:
                    return
                if c.device_instance_id and c.device_instance_id.upper() in seen_inst:
                    return
                seen.add(c.update_id)
                if c.device_instance_id:
                    seen_inst.add(c.device_instance_id.upper())
                found.append(c)

            health = None
            nv_cands: list[UpdateCandidate] = []
            amd_cands: list[UpdateCandidate] = []
            intel_cands: list[UpdateCandidate] = []
            cat_cands: list[UpdateCandidate] = []
            wua_cands: list[UpdateCandidate] = []

            nv_branch = str(self.app_settings.get("nvidia_driver_branch", "game_ready"))
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=6)
            try:
                f_health = pool.submit(run_system_health_probe, inv)
                f_nv = pool.submit(search_nvidia_direct_updates, inv, driver_branch=nv_branch)
                f_amd = pool.submit(search_amd_direct_updates, inv, motherboard_name=mb_fast, cpu_name=cpu_fast)
                f_intel = pool.submit(search_intel_direct_updates, inv)
                futures_map: dict[concurrent.futures.Future, tuple[str, str]] = {
                    f_health: ("health", "Systemgesundheit & HVCI geprüft"),
                    f_nv: ("nv", "NVIDIA WHQL-Abfrage abgeschlossen"),
                    f_amd: ("amd", "AMD WHQL-Abfrage abgeschlossen"),
                    f_intel: ("intel", "Intel WHQL-Abfrage abgeschlossen"),
                }
                if include_other_wua:
                    f_cat = pool.submit(search_all_devices_catalog_updates, inv, exclude_nvidia_amd=True)
                    f_wua = pool.submit(search_wua_driver_updates, inv)
                    futures_map[f_cat] = ("cat", "Microsoft WHQL-Katalogscan abgeschlossen")
                    futures_map[f_wua] = ("wua", "Windows Update (WUA) abgeschlossen")

                total_tasks = len(futures_map)
                done_tasks = 0
                for fut in concurrent.futures.as_completed(futures_map):
                    key, label = futures_map[fut]
                    done_tasks += 1
                    pct = 35 + int((done_tasks / total_tasks) * 60)
                    _step(pct, label)
                    if my_token != self._scan_token:
                        pool.shutdown(wait=False, cancel_futures=True)
                        return None
                    res_val = fut.result()
                    if key == "health":
                        health = res_val
                    elif key == "nv":
                        nv_cands, _ = res_val
                    elif key == "amd":
                        amd_cands, _ = res_val
                    elif key == "intel":
                        intel_cands, _ = res_val
                    elif key == "cat":
                        cat_cands, _ = res_val
                    elif key == "wua":
                        wua_cands, _ = res_val
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

            for c in nv_cands:
                _add_cand(c)
            for c in amd_cands:
                _add_cand(c)
            for c in intel_cands:
                _add_cand(c)
            for c in cat_cands:
                _add_cand(c)
            for c in wua_cands:
                if is_microsoft_nvidia_or_amd_driver(c):
                    continue
                _add_cand(c)

            _step(100, "Scan abgeschlossen.")
            deduped = deduplicate_and_select_newest_candidates(found, inventory=inv)
            deduped = [
                c for c in deduped
                if (c.device_instance_id or c.update_id).strip().lower() not in ignored_keys
                and c.update_id.strip().lower() not in ignored_keys
                and not is_monitor_candidate_satisfied_by_applied_icm(c, applied_icms)
                and not is_candidate_rejected_by_preflight(c, rejected_catalog)
            ]
            return inv, health, assessments, deduped

        def _done(res):
            if my_token != self._scan_token:
                return
            self._scan_busy = False
            if res is None:
                return
            inv, health, assessments, found = res
            self.inventory = inv
            self.health = health
            self.assessments = assessments
            self.updates = found

            self.updates_view.set_busy(False)
            self.updates_view.update_system_summary(inv, health, assessments)
            merged_reboot_devs = list(dict.fromkeys([*health.reboot_pending_devices, *self._session_reboot_devices]))
            self.updates_view.set_reboot_status(
                bool(health.reboot_pending or self._session_reboot_devices),
                merged_reboot_devs,
                health.reboot_reasons,
            )
            self._apply_scan_lists_to_views()
            self.cleaner_view.set_assessments(assessments)
            self.backup_view.update_system_state(inv, health, assessments)
            self.backup_view.set_exportable_drivers(inv)
            self._refresh_tools_state()

            self.audit_db.log(
                "SCAN",
                "Treiber- & Alle-Geräte-WHQL-Scan abgeschlossen",
                f"{len(inv.connected_devices)} Geräte / {len(found)} Updates",
                f"Score: {health.health_score}/100 · Quellen: NVIDIA/AMD/Intel Direkt"
                + (" + MS WHQL-Katalog & Windows Update" if include_other_wua else ""),
                "SUCCESS",
            )
            self._last_snapshot_diff = record_scan_snapshot_and_diff(
                self.audit_db,
                inv.connected_devices,
                scanned_at=inv.scanned_at,
            )
            self._refresh_vault_and_audit()
            self.lbl_status_msg.setText(
                f"Scan fertig: {len(inv.connected_devices)} Geräte · {len(found)} WHQL-Update(s) · Score {health.health_score}/100."
            )

        def _err(err: str) -> None:
            if my_token != self._scan_token:
                return
            self._scan_busy = False
            self.updates_view.set_busy(False, "Scan fehlgeschlagen.", mode="scan")
            QMessageBox.critical(self, "Scan fehlgeschlagen", self._first_error_line(err))

        self._run_bg(
            _job,
            _done,
            on_progress=lambda msg: self._on_scan_progress_msg(msg, my_token),
            status_start="Scanne alle Geräte & suche WHQL-Treiber...",
            on_err=_err,
        )

    def _on_scan_progress_msg(self, msg: str, token: Optional[int] = None) -> None:
        if token is not None and token != self._scan_token:
            return
        if msg.startswith("__PCT__"):
            try:
                rest = msg[7:]
                pct_str, txt = rest.split("|", 1)
                self.updates_view.set_scan_progress(int(pct_str), txt)
                self.lbl_status_msg.setText(txt)
            except Exception:
                pass
        elif msg:
            self.updates_view.lbl_scan_device.setText(msg)

    # ======================================================================
    # 2. 2-PHASEN-DOWNLOAD & INSTALLATION
    # ======================================================================
    def _open_preflight_report(self, report: PreFlightReport) -> None:
        self.last_preflight = report
        status_de = {"PASS": "OK", "WARN": "Hinweis", "FAIL": "Fehler", "INFO": "Info"}
        lines = [
            f"Urteil: {report.verdict_title}",
            f"WHQL bestanden: {'Ja' if report.whql_passed else 'Nein'} | Risiko: {report.risk_level}",
            "",
            *[f"[{status_de.get(c.status.value, c.status.value)}] {c.title}: {c.summary}" for c in report.checks],
        ]
        QMessageBox.information(self, "WHQL-Prüfbericht", "\n".join(lines))

    def _show_queued_block_reason(self, item: QueuedDriverDownload) -> None:
        if item.preflight_report is not None:
            self._open_preflight_report(item.preflight_report)
            return
        title = item.candidate.device_name or item.candidate.title
        reason = describe_queued_block_reason(item)
        QMessageBox.warning(
            self,
            "Installation blockiert",
            f"Die Installation wurde aus Sicherheitsgründen blockiert:\n\n• {title}: {reason}",
        )

    def start_batch_download_and_verify(
        self,
        candidates: list[UpdateCandidate],
        auto_install_after: bool,
        create_rp: bool,
        backup_existing: bool,
    ) -> None:
        if not candidates or self._transfer_busy:
            return
        candidates = deduplicate_and_select_newest_candidates(candidates, inventory=self.inventory)
        if not candidates:
            return
        self._transfer_busy = True
        self.updates_view.set_busy(True, f"Lade {len(candidates)} Datei(en) herunter...", mode="transfer")
        devs = self.inventory.connected_devices if self.inventory else []
        hvci_on = self.health.hvci_running if self.health else True

        def _done(items: list[QueuedDriverDownload]) -> None:
            self._transfer_busy = False
            merged_by_id = {q.candidate.update_id: q for q in self.queued_downloads}
            for it in items:
                merged_by_id[it.candidate.update_id] = it
            self.queued_downloads = list(merged_by_id.values())
            self.updates_view.set_busy(False)
            self.updates_view.set_queued_downloads(self.queued_downloads)

            dl_ok = sum(1 for it in items if it.downloaded_bytes > 0 or it.ready_to_install)
            ready = [it for it in items if it.ready_to_install]
            blocked = [it for it in items if not it.ready_to_install]

            for it in items:
                if it.preflight_report is not None:
                    self.last_preflight = it.preflight_report

            if blocked:
                for it in blocked:
                    rep = it.preflight_report
                    if rep is not None and any(
                        c.status.name == "FAIL" and c.blocking and c.id in ("oem_bloatware", "hwid_match")
                        for c in rep.checks
                    ):
                        self.audit_db.record_rejected_catalog_package(
                            it.candidate.device_instance_id or it.candidate.matched_hwid,
                            update_id=it.candidate.update_id,
                            matched_hwid=it.candidate.matched_hwid,
                            version=it.candidate.new_version,
                            driver_date=it.candidate.new_date,
                            reason=describe_queued_block_reason(it),
                            title=it.candidate.title,
                        )
                blocked_details = " | ".join(
                    f"{it.candidate.device_name or it.candidate.title}: {describe_queued_block_reason(it)}"
                    for it in blocked[:5]
                )
                if len(blocked_details) > 420:
                    blocked_details = blocked_details[:417] + "..."
                audit_details = f"Blockiert/Fehler: {len(blocked)} ({blocked_details})"
            else:
                audit_details = "Blockiert/Fehler: 0"

            self.audit_db.log(
                "VERIFY",
                "Download & Signatur-/WHQL-Prüfung abgeschlossen",
                f"{dl_ok}/{len(candidates)} geladen, {len(ready)} bereit",
                audit_details,
                "SUCCESS" if ready else "WARNING",
            )
            self._refresh_audit_log()
            self.lbl_status_msg.setText(
                f"{dl_ok}/{len(candidates)} Datei(en) heruntergeladen · {len(ready)} geprüft & bereit zur Installation."
            )

            if auto_install_after and ready:
                self.start_install_queued_downloads(ready, create_rp, backup_existing, skip_confirm=True)
            elif auto_install_after and not ready:
                reasons: list[str] = []
                for it in blocked[:5]:
                    title = it.candidate.device_name or it.candidate.title
                    reasons.append(f"• {title}: {describe_queued_block_reason(it)}")
                QMessageBox.warning(
                    self,
                    "Installation blockiert",
                    "Die Installation wurde aus Sicherheitsgründen blockiert:\n\n" + "\n".join(reasons),
                )
            elif len(candidates) == 1 and blocked and items[0].preflight_report is not None:
                self._open_preflight_report(items[0].preflight_report)

        def _err(err: str) -> None:
            self._transfer_busy = False
            self.updates_view.set_busy(False, "Download fehlgeschlagen.", mode="transfer")
            QMessageBox.critical(self, "Download-Fehler", self._first_error_line(err))

        self._run_bg(
            download_and_verify_batch,
            _done,
            candidates,
            devs,
            hvci_active_on_host=hvci_on,
            pass_progress=True,
            pass_transfer=True,
            on_transfer=self.updates_view.update_transfer_progress,
            status_start=f"Lade {len(candidates)} Treiberpaket(e) herunter...",
            on_err=_err,
        )

    def start_install_queued_downloads(
        self,
        queued_items: list[QueuedDriverDownload],
        create_rp: bool,
        backup_existing: bool,
        *,
        skip_confirm: bool = False,
    ) -> None:
        if self._transfer_busy:
            return
        ready = [q for q in queued_items if q.ready_to_install]
        if not ready:
            QMessageBox.information(self, "Keine Pakete bereit", "Keine signaturgeprüften Downloads vorhanden.")
            return

        nv_item = next(
            (q for q in ready if q.is_vendor_exe and "NVIDIA" in q.candidate.source.upper() and q.local_file_path),
            None,
        )
        if nv_item is not None:
            self._transfer_busy = True
            self.updates_view.set_busy(True, "Prüfe NVIDIA-Paketkomponenten...", mode="transfer")

            def _nv_inspected(avail: Optional[set[str]]) -> None:
                self._transfer_busy = False
                self.updates_view.set_busy(False, mode="transfer")
                self._continue_install_queued_downloads(
                    ready,
                    create_rp,
                    backup_existing,
                    skip_confirm=skip_confirm,
                    nvidia_avail=avail,
                )

            def _nv_err(_err: str) -> None:
                self._transfer_busy = False
                self.updates_view.set_busy(False, mode="transfer")
                self._continue_install_queued_downloads(
                    ready,
                    create_rp,
                    backup_existing,
                    skip_confirm=skip_confirm,
                    nvidia_avail=None,
                )

            self._run_bg(
                lambda: inspect_nvidia_archive_components(nv_item.local_file_path) or None,
                _nv_inspected,
                pass_progress=False,
                status_start="Analysiere NVIDIA-Installationskomponenten...",
                on_err=_nv_err,
            )
            return

        self._continue_install_queued_downloads(
            ready,
            create_rp,
            backup_existing,
            skip_confirm=skip_confirm,
            nvidia_avail=None,
        )

    def _continue_install_queued_downloads(
        self,
        ready: list[QueuedDriverDownload],
        create_rp: bool,
        backup_existing: bool,
        *,
        skip_confirm: bool = False,
        nvidia_avail: Optional[set[str]] = None,
    ) -> None:
        nvidia_cleanstall_options: Optional[NvidiaCleanstallOptions] = None
        nv_item = next(
            (q for q in ready if q.is_vendor_exe and "NVIDIA" in q.candidate.source.upper() and q.local_file_path),
            None,
        )
        if nv_item is not None:
            dlg = NvidiaInstallModeDialog(
                nv_item.candidate.title,
                nv_item.local_file_path,
                nv_item.downloaded_bytes or nv_item.candidate.size_bytes,
                available_components=nvidia_avail,
                parent=self,
                initial_options=self._load_saved_nvidia_profile(),
            )
            if not dlg.exec() or not dlg.selected_mode:
                return
            if dlg.selected_mode == "cleanstall":
                nvidia_cleanstall_options = dlg.cleanstall_options
                if getattr(dlg, "remember_profile", False) and nvidia_cleanstall_options is not None:
                    self._save_nvidia_profile(nvidia_cleanstall_options)
            if len(ready) == 1:
                skip_confirm = True

        amd_adrenalin_options: Optional[AmdAdrenalinOptions] = None
        amd_options_by_uid: dict[str, AmdAdrenalinOptions] = {}
        amd_items = [
            q for q in ready
            if q.is_vendor_exe and "AMD" in q.candidate.source.upper() and q.local_file_path
        ]
        for amd_item in amd_items:
            is_chip = is_amd_chipset_candidate(amd_item.candidate)
            amd_dlg = AmdInstallModeDialog(
                amd_item.candidate.title,
                amd_item.local_file_path,
                amd_item.downloaded_bytes or amd_item.candidate.size_bytes,
                is_chipset=is_chip,
                is_web_installer=is_amd_web_installer(amd_item.local_file_path),
                initial_options=self._load_saved_amd_profile(is_chipset=is_chip),
                parent=self,
            )
            if not amd_dlg.exec() or not amd_dlg.selected_mode:
                return
            if amd_dlg.selected_mode == "direct" and amd_dlg.adrenalin_options is not None:
                amd_options_by_uid[amd_item.candidate.update_id] = amd_dlg.adrenalin_options
                if amd_adrenalin_options is None:
                    amd_adrenalin_options = amd_dlg.adrenalin_options
                if getattr(amd_dlg, "remember_profile", False):
                    self._save_amd_profile(amd_dlg.adrenalin_options, is_chipset=is_chip)
            if len(ready) == 1:
                skip_confirm = True

        if not skip_confirm:
            names_preview = "\n".join(
                f"  • {q.candidate.device_name or q.candidate.title} ({q.candidate.source})"
                for q in ready[:8]
            )
            reply = QMessageBox.question(
                self,
                f"{len(ready)} geprüfte Treiber jetzt installieren?",
                f"Alle Dateien wurden heruntergeladen & signaturgeprüft:\n\n{names_preview}\n\n"
                f"• Wiederherstellungspunkt: {'Ja' if create_rp else 'Nein'}\n"
                f"• Aktuelle Treiber sichern (SHA-256): {'Ja' if backup_existing else 'Nein'}\n\n"
                "Installation jetzt sicher starten?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        self._transfer_busy = True
        self.updates_view.set_busy(True, f"Installiere {len(ready)} Paket(e)...", mode="transfer")
        devs = self.inventory.connected_devices if self.inventory else []

        def _done(session: InstallSessionResult) -> None:
            self._transfer_busy = False
            self.updates_view.set_busy(False, mode="transfer")
            self._handle_install_session_result(session)

        def _err(err: str) -> None:
            self._transfer_busy = False
            self.updates_view.set_busy(False, "Installation fehlgeschlagen.", mode="transfer")
            QMessageBox.critical(self, "Installationsfehler", self._first_error_line(err))

        self._run_bg(
            install_downloaded_batch,
            _done,
            ready,
            devs,
            create_restore_point=create_rp,
            backup_existing=backup_existing,
            delete_after_install=bool(self.app_settings.get("auto_delete_packages", False)),
            nvidia_cleanstall_options=nvidia_cleanstall_options,
            amd_adrenalin_options=amd_adrenalin_options,
            amd_options_by_uid=amd_options_by_uid or None,
            audit_db=self.audit_db,
            pass_progress=True,
            pass_transfer=True,
            on_transfer=self.updates_view.update_transfer_progress,
            status_start=f"Installiere {len(ready)} Treiberpaket(e)...",
            on_err=_err,
        )

    # ======================================================================
    # 3. INSPEKTION & SCHUTZSCHILD-ERGEBNIS
    # ======================================================================
    def _handle_install_session_result(self, session: InstallSessionResult) -> None:
        self._refresh_vault_and_audit()
        if session.installed_update_ids:
            done_ids = set(session.installed_update_ids)
            installed_names = [u.device_name or u.title for u in self.updates if u.update_id in done_ids]
            self.updates = [u for u in self.updates if u.update_id not in done_ids]
            self.queued_downloads = [q for q in self.queued_downloads if q.candidate.update_id not in done_ids]
            self._apply_scan_lists_to_views()
            self.updates_view.set_queued_downloads(self.queued_downloads)
            if getattr(session, "needs_reboot", False):
                for nm in installed_names:
                    if nm and nm not in self._session_reboot_devices:
                        self._session_reboot_devices.append(nm)
                reasons = list(self.health.reboot_reasons) if self.health else []
                if "Aktualisierte Treiber erfordern einen Neustart" not in reasons:
                    reasons.append("Aktualisierte Treiber erfordern einen Neustart")
                self.updates_view.set_reboot_status(True, self._session_reboot_devices, reasons, force_show=True)

        if not session.post_install_healthy and session.pre_install_backups:
            reply = QMessageBox.warning(
                self,
                "Gerätefehler nach Installation erkannt",
                f"Nach der Installation meldet ein Gerät einen Fehler:\n\n"
                + "\n".join(session.post_install_problems[:6])
                + "\n\nSoll sofort auf die gesicherte Vorversion zurückgerollt werden?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if reply == QMessageBox.StandardButton.Yes:
                self._transfer_busy = True
                self.updates_view.set_busy(True, "Führe Rollback aus...", mode="transfer")

                def _rb_done(rb_res) -> None:
                    self._transfer_busy = False
                    self.updates_view.set_busy(False, mode="transfer")
                    ok, msg = rb_res
                    self._refresh_vault_and_audit()
                    (QMessageBox.information if ok else QMessageBox.warning)(self, "Rollback", msg)

                def _rb_err(err: str) -> None:
                    self._transfer_busy = False
                    self.updates_view.set_busy(False, "Rollback fehlgeschlagen.", mode="transfer")
                    QMessageBox.critical(self, "Rollback-Fehler", self._first_error_line(err))

                self._run_bg(
                    rollback_session,
                    _rb_done,
                    session,
                    audit_db=self.audit_db,
                    pass_progress=False,
                    status_start="Führe Treiber-Rollback aus...",
                    on_err=_rb_err,
                )
                return

        if session.installed_update_ids:
            self._refresh_driverstore_after_cleanup()
            if self.tools_view._monitors_color or ("Farbprofil" in (session.summary + " " + session.details)):
                self._refresh_monitor_color_profiles()
        if not session.success:
            QMessageBox.warning(self, "Installation Hinweis", f"{session.summary}\n\n{session.details}")
            return
        msg_ok = session.summary
        if session.pre_install_backups:
            msg_ok += (
                "\n\nHinweis: Der vorherige Treiber wurde automatisch gesichert und kann jederzeit "
                "unter Protokoll → Treiber-Rollback & Sicherungs-Tresor wiederhergestellt werden."
            )
        blocked_left = [q for q in self.queued_downloads if not q.ready_to_install]
        if blocked_left:
            msg_ok += "\n\nÜbersprungene / blockierte Pakete:\n" + "\n".join(
                f"• {q.candidate.device_name or q.candidate.title}: {describe_queued_block_reason(q)}"
                for q in blocked_left[:5]
            )
        QMessageBox.information(self, "Installation abgeschlossen", msg_ok)

    def _load_saved_nvidia_profile(self) -> Optional[NvidiaCleanstallOptions]:
        raw = self.audit_db.get_setting("nvidia_cleanstall_profile_json", "")
        if not raw:
            return None
        try:
            return NvidiaCleanstallOptions.from_dict(json.loads(raw))
        except Exception:
            return None

    def _save_nvidia_profile(self, opts: NvidiaCleanstallOptions) -> None:
        try:
            self.audit_db.set_setting(
                "nvidia_cleanstall_profile_json",
                json.dumps(opts.to_dict(), ensure_ascii=False),
            )
        except Exception:
            pass

    def _load_saved_amd_profile(self, *, is_chipset: bool) -> Optional[AmdAdrenalinOptions]:
        key = "amd_chipset_profile_json" if is_chipset else "amd_adrenalin_profile_json"
        raw = self.audit_db.get_setting(key, "")
        if not raw:
            return None
        try:
            return AmdAdrenalinOptions.from_dict(json.loads(raw))
        except Exception:
            return None

    def _save_amd_profile(self, opts: AmdAdrenalinOptions, *, is_chipset: bool) -> None:
        key = "amd_chipset_profile_json" if is_chipset else "amd_adrenalin_profile_json"
        try:
            self.audit_db.set_setting(key, json.dumps(opts.to_dict(), ensure_ascii=False))
        except Exception:
            pass

    def _prompt_system_reboot(self) -> None:
        reply = QMessageBox.question(
            self,
            "Windows jetzt neu starten?",
            "Möchten Sie den PC jetzt neu starten, um ausstehende Treiberänderungen abzuschließen?\n\n"
            "Bitte speichern Sie vorher alle offenen Dateien.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self.audit_db.log("SYSTEM", "Benutzer hat Neustart über Hinweis-Banner ausgelöst", "", "", "INFO")
        rc, _, stderr = run_cmd(["shutdown.exe", "/r", "/t", "0"], timeout=10)
        if rc != 0:
            QMessageBox.warning(
                self,
                "Neustart fehlgeschlagen",
                f"Windows-Neustart konnte nicht ausgelöst werden:\n{stderr or f'Code {rc}'}",
            )

    # ======================================================================
    # 4. DIREKTE DRIVERSTORE-BEREINIGUNG (OHNE SCHUTZSCHALTUNGEN)
    # ======================================================================
    def _refresh_driverstore_after_cleanup(self) -> None:
        def _rescan(progress_cb=None):
            inv = scan_system_inventory(progress_cb=progress_cb)
            assessments = assess_driverstore_cleanup(inv)
            return inv, assessments

        def _done(res) -> None:
            inv, assessments = res
            self.inventory = inv
            self.assessments = assessments
            self.cleaner_view.set_assessments(assessments)
            if not self._scan_busy and getattr(self.updates_view, "_has_scanned", False):
                self._apply_scan_lists_to_views()
                self.updates_view.set_queued_downloads(self.queued_downloads)
            self.backup_view.set_exportable_drivers(inv)
            self._refresh_tools_state()
            self._update_cockpit_and_nav_badges()
            if self.health is not None:
                if not self._scan_busy:
                    self.updates_view.update_system_summary(inv, self.health, assessments)
                self.backup_view.update_system_state(inv, self.health, assessments)
            self.lbl_status_msg.setText(
                f"DriverStore aktualisiert: {len(inv.oem_packages)} OEM-Paket(e) vorhanden."
            )

        self._run_bg(
            _rescan,
            _done,
            status_start="Aktualisiere DriverStore-Liste nach Bereinigung...",
        )

    def run_cleanup_confirmed(
        self,
        assessments: list[CleanupAssessment],
    ) -> None:
        if not assessments or self._cleanup_busy:
            return
        total_mb = sum(a.package.size_bytes for a in assessments) / (1024 * 1024)
        active_cnt = sum(1 for a in assessments if a.safety_state == CleanupSafetyState.CLEANABLE_ACTIVE)
        lines = [
            f"Möchten Sie {len(assessments)} ausgewählte(s) Treiberpaket(e) ({total_mb:.1f} MB) jetzt direkt bereinigen?",
            "",
            "• Ausführung: pnputil /delete-driver <oemXX.inf> /uninstall /force",
            "• Geschützte Klassen (Monitor, Drucker, Tastatur, Maus, Windows-Inbox, Boot-/Systemdienste, Sicherheit/Antivirus, Chipsatz/Speicher & aktives Netzwerk/WLAN) bleiben gesperrt.",
        ]
        if active_cnt > 0:
            lines.append(f"• Hinweis: {active_cnt} Paket(e) davon sind aktuell einem aktiven Gerät zugeordnet.")

        reply = QMessageBox.question(
            self,
            "Treiberbereinigung starten?",
            "\n".join(lines),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        self._cleanup_busy = True
        try:
            self.cleaner_view.set_busy(True)
        except Exception:
            self._cleanup_busy = False
            raise

        def _done(res) -> None:
            self._cleanup_busy = False
            self.cleaner_view.set_busy(False)
            self.cleaner_view.lock_again()
            self._refresh_vault_and_audit()
            mb = res.reclaimed_bytes / (1024 * 1024)
            summary_lines = [
                "Treiberbereinigung abgeschlossen:",
                "",
                f"• Entfernt (/uninstall /force): {len(res.removed_packages)} Paket(e) ({mb:.1f} MB)",
            ]
            if res.skipped_or_blocked:
                summary_lines.append(f"• Ausgeschlossen: {len(res.skipped_or_blocked)}")
            if res.reboot_required:
                summary_lines.append("• Hinweis: Mindestens ein Treiber erfordert einen Windows-Neustart (Code 3010).")
            if res.errors:
                summary_lines.append(f"• Fehler: {len(res.errors)}\n\nDetails:\n" + "\n".join(res.errors[:6]))
            QMessageBox.information(self, "Treiberbereinigung abgeschlossen", "\n".join(summary_lines))
            self._refresh_driverstore_after_cleanup()

        def _err(err: str) -> None:
            self._cleanup_busy = False
            self.cleaner_view.set_busy(False)
            QMessageBox.critical(self, "Bereinigung fehlgeschlagen", self._first_error_line(err))

        self._run_bg(
            execute_safe_cleanup,
            _done,
            assessments,
            dry_run=False,
            force_uninstall=True,
            audit_db=self.audit_db,
            status_start="Bereinige ausgewählte Treiberpakete (/uninstall /force)...",
            on_err=_err,
        )

    # ======================================================================
    # 5. EXPORT & BERICHTE
    # ======================================================================
    def start_export_network_drivers(self, folder: str) -> None:
        if not self.inventory:
            QMessageBox.information(self, "Scan erforderlich", "Bitte zuerst einen Scan durchführen.")
            return

        def _done(res) -> None:
            cnt, dest, msgs = res
            self._refresh_audit_log()
            QMessageBox.information(
                self,
                "Offline-Netzwerktreiber exportiert",
                f"{cnt} OEM-Netzwerktreiber nach '{dest}' exportiert.\n\n" + ("\n".join(msgs) if msgs else ""),
            )

        self._run_bg(
            export_network_drivers,
            _done,
            self.inventory,
            folder,
            audit_db=self.audit_db,
            pass_progress=False,
            status_start="Exportiere Offline-Netzwerktreiber...",
        )

    def export_system_html_report(self) -> None:
        try:
            path = export_html_report(
                self.inventory,
                self.health,
                assessments=self.assessments,
                preflight=self.last_preflight,
            )
        except OSError as exc:
            QMessageBox.warning(self, "Export fehlgeschlagen", f"HTML-Bericht konnte nicht gespeichert werden:\n{exc}")
            return
        self.audit_db.log("SYSTEM", "HTML-Bericht exportiert", str(path), "Bericht gespeichert.", "SUCCESS")
        self._refresh_audit_log()
        if QMessageBox.question(self, "HTML-Bericht gespeichert", f"Gespeichert unter:\n{path}\n\nJetzt öffnen?") == QMessageBox.StandardButton.Yes:
            try:
                os.startfile(str(path))
            except OSError as exc:
                QMessageBox.warning(self, "Öffnen fehlgeschlagen", f"Datei konnte nicht geöffnet werden:\n{exc}")

    def export_system_json_report(self) -> None:
        try:
            path = export_json_report(
                self.inventory,
                self.health,
                assessments=self.assessments,
                audit_events=self.audit_db.get_audit_events(limit=100),
            )
        except OSError as exc:
            QMessageBox.warning(self, "Export fehlgeschlagen", f"JSON-Bericht konnte nicht gespeichert werden:\n{exc}")
            return
        self.audit_db.log("SYSTEM", "JSON-Bericht exportiert", str(path), "Bericht gespeichert.", "SUCCESS")
        self._refresh_audit_log()
        QMessageBox.information(self, "JSON-Bericht gespeichert", f"JSON-Bericht gespeichert:\n{path}")

    # ======================================================================
    # 5. JEDERZEIT-ROLLBACK & SICHERUNGS-TRESOR
    # ======================================================================
    def _on_request_rollback_backup(self, entry: BackupEntry) -> None:
        if self._transfer_busy or self._scan_busy:
            QMessageBox.information(
                self,
                "Vorgang aktiv",
                "Bitte warten Sie, bis der laufende Scan, Download oder die Installation abgeschlossen ist.",
            )
            return

        devs = self.inventory.connected_devices if self.inventory else None
        broken_oems, active_drv, active_ver = resolve_broken_oem_infs_for_backup(
            entry,
            current_devices=devs,
        )
        dlg = RollbackConfirmDialog(
            entry,
            broken_oems,
            active_driver_now=active_drv,
            active_version_now=active_ver,
            parent=self,
        )
        if not dlg.exec():
            return

        if not is_admin():
            if relaunch_as_admin():
                self.close()
            else:
                QMessageBox.warning(self, "Administratorrechte", "Für das Treiber-Rollback sind Administratorrechte nötig.")
            return

        ignore_after = dlg.ignore_device_after
        create_rp = dlg.create_restore_point
        self._transfer_busy = True
        self.backup_view.set_busy(True, "Deinstalliere fehlerhaften Treiber und stelle Vorversion wieder her...")

        def _done(rb: RollbackResult) -> None:
            self._transfer_busy = False
            self.backup_view.set_busy(False)
            self._refresh_vault_and_audit()
            if ignore_after and entry.device_instance_id:
                self.audit_db.ignore_update(
                    entry.device_instance_id,
                    device_name=entry.device_name or entry.label,
                    version=entry.replaced_by_version or active_ver or "-",
                )
                self._refresh_tools_state()
            if rb.needs_reboot:
                nm = entry.device_name or entry.label
                if nm and nm not in self._session_reboot_devices:
                    self._session_reboot_devices.append(nm)
                reasons = list(self.health.reboot_reasons) if self.health else []
                if "Treiber-Rollback erfordert einen Neustart" not in reasons:
                    reasons.append("Treiber-Rollback erfordert einen Neustart")
                self.updates_view.set_reboot_status(True, self._session_reboot_devices, reasons, force_show=True)
            if rb.success:
                self._refresh_driverstore_after_cleanup()
                extra = ""
                if rb.active_driver_after or rb.active_version_after:
                    extra = f"\nAktiver Treiber jetzt: {rb.active_driver_after or '-'} (v{rb.active_version_after or '-'})"
                if ignore_after and entry.device_instance_id:
                    extra += "\nDas Gerät wurde zusätzlich auf die Ignorier-Liste gesetzt."
                QMessageBox.information(self, "Treiber-Rollback abgeschlossen", f"{rb.summary}{extra}")
            else:
                detail_txt = f"\n\n{rb.details}" if rb.details else ""
                QMessageBox.warning(self, "Treiber-Rollback Hinweis", f"{rb.summary}{detail_txt}")

        def _err(err: str) -> None:
            self._transfer_busy = False
            self.backup_view.set_busy(False, "Rollback fehlgeschlagen.")
            QMessageBox.critical(self, "Rollback-Fehler", self._first_error_line(err))

        self._run_bg(
            rollback_to_backup,
            _done,
            entry,
            current_devices=devs,
            create_restore_point=create_rp,
            audit_db=self.audit_db,
            pass_progress=True,
            on_progress=lambda msg: self.backup_view.set_busy(True, msg),
            status_start="Führe Treiber-Rollback aus...",
            on_err=_err,
        )

    def _on_request_verify_backup(self, entry: BackupEntry) -> None:
        ok, errs = verify_backup_integrity(entry)
        if ok:
            QMessageBox.information(
                self,
                "SHA-256-Prüfung bestanden",
                f"Alle {entry.file_count} gesicherten Dateien von '{entry.label}' sind vollständig und unverändert.",
            )
        else:
            QMessageBox.warning(
                self,
                "SHA-256-Prüfung fehlgeschlagen",
                "Die Sicherung weist Abweichungen auf:\n\n" + "\n".join(errs[:10]),
            )

    def _on_request_delete_backup(self, entry: BackupEntry) -> None:
        if self._transfer_busy or self._scan_busy:
            return
        reply = QMessageBox.question(
            self,
            "Sicherung löschen",
            f"Soll die Treiber-Sicherung '{entry.label}' wirklich entfernt werden?\n"
            "Danach ist für diesen Eintrag kein Rollback über Treibwerk mehr möglich.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = delete_backup_entry(entry, audit_db=self.audit_db)
        self._refresh_vault_and_audit()
        if ok:
            self.lbl_status_msg.setText(msg)
        else:
            QMessageBox.warning(self, "Löschen fehlgeschlagen", msg)

    def _on_request_manual_backup(self) -> None:
        if self._transfer_busy or self._scan_busy:
            QMessageBox.information(
                self,
                "Vorgang aktiv",
                "Bitte warten Sie, bis der laufende Scan oder Transfer abgeschlossen ist.",
            )
            return

        if self.inventory is not None:
            self._open_manual_backup_dialog(self.inventory)
            return

        self._scan_busy = True
        self.backup_view.set_busy(True, "Lese installierte Gerätetreiber ein...")

        def _inv_done(inv: SystemInventory) -> None:
            self._scan_busy = False
            self.backup_view.set_busy(False)
            self.inventory = inv
            self.backup_view.set_exportable_drivers(inv)
            self._open_manual_backup_dialog(inv)

        def _inv_err(err: str) -> None:
            self._scan_busy = False
            self.backup_view.set_busy(False, "Gerätescan fehlgeschlagen.")
            QMessageBox.critical(self, "Scan-Fehler", self._first_error_line(err))

        self._run_bg(
            scan_system_inventory,
            _inv_done,
            pass_progress=True,
            status_start="Lese installierte Gerätetreiber...",
            on_err=_inv_err,
        )

    def _on_refresh_export_drivers(self) -> None:
        if self._transfer_busy or self._scan_busy:
            return
        self._scan_busy = True
        self.backup_view.set_busy(True, "Lese installierte Treiberpakete ein...")

        def _inv_done(inv: SystemInventory) -> None:
            self._scan_busy = False
            self.backup_view.set_busy(False)
            self.inventory = inv
            self.backup_view.set_exportable_drivers(inv)

        def _inv_err(err: str) -> None:
            self._scan_busy = False
            self.backup_view.set_busy(False, "Treiberscan fehlgeschlagen.")
            QMessageBox.critical(self, "Scan-Fehler", self._first_error_line(err))

        self._run_bg(
            scan_system_inventory,
            _inv_done,
            pass_progress=True,
            status_start="Lese installierte Treiberpakete...",
            on_err=_inv_err,
        )

    def _on_export_selected_packages_direct(self, packages: list, target_dir_str: str) -> None:
        if self._transfer_busy or self._scan_busy or not packages or not target_dir_str:
            return
        self._start_export_selected_packages(list(packages), Path(target_dir_str), self.inventory)

    def _start_export_selected_packages(
        self,
        packages: list,
        target_dir: Path,
        inv: Optional[SystemInventory],
    ) -> None:
        dev_names_by_inf = {
            (d.driver_name or "").strip().lower(): d.description
            for d in (inv.connected_devices if inv is not None else [])
            if (d.driver_name or "").strip().lower().startswith("oem") and d.description
        }
        self._transfer_busy = True
        self.backup_view.set_busy(True, f"Exportiere {len(packages)} Treiberpaket(e)...")

        def _done(res) -> None:
            self._transfer_busy = False
            self.backup_view.set_busy(False)
            cnt, dest, msgs = res
            self._refresh_audit_log()
            detail = "\n".join(msgs[:12])
            if len(msgs) > 12:
                detail += f"\n… ({len(msgs) - 12} weitere)"
            if cnt > 0:
                QMessageBox.information(
                    self,
                    "Treiber-Export abgeschlossen",
                    f"{cnt} Treiberpaket(e) inklusive SHA-256-Manifest exportiert nach:\n{dest}\n\n{detail}",
                )
            else:
                QMessageBox.warning(
                    self,
                    "Treiber-Export fehlgeschlagen",
                    f"Es konnte kein Treiberpaket exportiert werden.\n\n{detail}",
                )

        def _err(err: str) -> None:
            self._transfer_busy = False
            self.backup_view.set_busy(False, "Treiber-Export fehlgeschlagen.")
            QMessageBox.critical(self, "Export-Fehler", self._first_error_line(err))

        self._run_bg(
            export_selected_drivers,
            _done,
            packages,
            target_dir,
            device_names_by_inf=dev_names_by_inf,
            audit_db=self.audit_db,
            pass_progress=True,
            on_progress=lambda msg: self.backup_view.set_busy(True, msg),
            status_start=f"Exportiere {len(packages)} Treiberpaket(e)...",
            on_err=_err,
        )

    def _on_request_import_drivers(self) -> None:
        if self._transfer_busy or self._scan_busy:
            QMessageBox.information(
                self,
                "Vorgang aktiv",
                "Bitte warten Sie, bis der laufende Scan oder Transfer abgeschlossen ist.",
            )
            return

        picked = QFileDialog.getExistingDirectory(
            self,
            "Export- oder Treiberordner zum Importieren wählen",
            str(Path.home() / "Documents"),
        )
        if not picked:
            return

        src_dir = Path(picked)
        self._scan_busy = True
        self.backup_view.set_busy(True, "Prüfe Exportordner & SHA-256...")

        def _scan_done(candidates: list) -> None:
            self._scan_busy = False
            self.backup_view.set_busy(False)
            if not candidates:
                QMessageBox.information(
                    self,
                    "Keine Treiber gefunden",
                    f"Im gewählten Ordner wurden keine importierbaren .inf-Treiberpakete gefunden:\n{src_dir}",
                )
                return

            dlg = ImportDriversDialog(src_dir, candidates, parent=self)
            if not dlg.exec() or not dlg.selected_candidates:
                return

            selected = dlg.selected_candidates
            devs = self.inventory.connected_devices if self.inventory is not None else []
            settings = load_app_settings(self.audit_db)
            create_rp = bool(settings.get("create_restore_point", True))
            backup_existing = bool(settings.get("auto_backup_before_install", True))

            self._transfer_busy = True
            self.backup_view.set_busy(True, f"Importiere {len(selected)} Treiberpaket(e) mit WHQL-Prüfung...")

            def _done(res) -> None:
                self._transfer_busy = False
                self.backup_view.set_busy(False)
                installed, blocked, failed, details = res
                self._refresh_vault_and_audit()
                if installed > 0:
                    self._refresh_driverstore_after_cleanup()
                summary = f"Importiert: {installed} · Blockiert: {blocked} · Fehlgeschlagen: {failed}"
                detail_txt = "\n".join(details[:12])
                if len(details) > 12:
                    detail_txt += f"\n… ({len(details) - 12} weitere)"
                msg = f"{summary}\n\n{detail_txt}" if detail_txt else summary
                (QMessageBox.information if (installed > 0 and blocked == 0 and failed == 0) else QMessageBox.warning)(
                    self, "Treiber-Import", msg
                )

            def _err(err: str) -> None:
                self._transfer_busy = False
                self.backup_view.set_busy(False, "Treiber-Import fehlgeschlagen.")
                QMessageBox.critical(self, "Import-Fehler", self._first_error_line(err))

            self._run_bg(
                import_driver_packages,
                _done,
                selected,
                devs,
                create_restore_point=create_rp,
                backup_existing=backup_existing,
                strict_whql=True,
                audit_db=self.audit_db,
                pass_progress=True,
                on_progress=lambda msg: self.backup_view.set_busy(True, msg),
                status_start=f"Importiere {len(selected)} Treiberpaket(e)...",
                on_err=_err,
            )

        def _scan_err(err: str) -> None:
            self._scan_busy = False
            self.backup_view.set_busy(False, "Ordnerprüfung fehlgeschlagen.")
            QMessageBox.critical(self, "Import-Fehler", self._first_error_line(err))

        self._run_bg(
            scan_importable_driver_folder,
            _scan_done,
            src_dir,
            pass_progress=False,
            status_start="Prüfe Exportordner & SHA-256...",
            on_err=_scan_err,
        )

    def _open_manual_backup_dialog(self, inv: SystemInventory) -> None:
        dlg = ManualDriverBackupDialog(inv.connected_devices, parent=self)
        if not dlg.exec() or dlg.selected_device is None:
            return
        self._start_backup_for_device(dlg.selected_device)

    def _on_request_backup_device(self, dev: DeviceInfo) -> None:
        if self._transfer_busy or self._scan_busy:
            QMessageBox.information(
                self,
                "Vorgang aktiv",
                "Bitte warten Sie, bis der laufende Scan oder Transfer abgeschlossen ist.",
            )
            return
        if dev.is_inbox or not (dev.driver_name or "").lower().startswith("oem"):
            QMessageBox.information(
                self,
                "Sicherung nicht nötig",
                "Nur installierte OEM-Treiber (oemXX.inf) können direkt gesichert werden.",
            )
            return
        self._start_backup_for_device(dev)

    def _on_request_save_snapshot(self) -> None:
        if self.inventory is None:
            QMessageBox.information(self, "Scan erforderlich", "Bitte zuerst einen Systemscan durchführen.")
            return
        self.audit_db.save_driver_snapshot(
            build_snapshot_payload(self.inventory.connected_devices),
        )
        self._last_snapshot_diff = load_latest_snapshot_diff(self.audit_db)
        self._refresh_vault_and_audit()
        self.lbl_status_msg.setText("Treiber-Snapshot gespeichert.")

    def _start_backup_for_device(self, dev: DeviceInfo) -> None:
        self._transfer_busy = True
        self.backup_view.set_busy(True, f"Sichere {dev.description} ({dev.driver_name})...")

        def _bkp_done(entry: BackupEntry) -> None:
            self._transfer_busy = False
            self.backup_view.set_busy(False)
            self._refresh_vault_and_audit()
            QMessageBox.information(
                self,
                "Treiber gesichert",
                f"'{dev.description}' ({dev.driver_name} v{dev.driver_version or '-'}) wurde "
                f"SHA-256-verifiziert im Sicherungs-Tresor abgelegt ({entry.file_count} Dateien).",
            )

        def _bkp_err(err: str) -> None:
            self._transfer_busy = False
            self.backup_view.set_busy(False, "Sicherung fehlgeschlagen.")
            QMessageBox.critical(self, "Sicherung fehlgeschlagen", self._first_error_line(err))

        self._run_bg(
            backup_single_driver,
            _bkp_done,
            dev.driver_name,
            backup_type="SINGLE_DRIVER",
            label=f"Manuelle Sicherung: {dev.description} ({dev.driver_name})",
            device=dev,
            audit_db=self.audit_db,
            pass_progress=False,
            status_start=f"Sichere {dev.driver_name}...",
            on_err=_bkp_err,
        )
