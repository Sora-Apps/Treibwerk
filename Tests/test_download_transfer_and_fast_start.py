"""Tests für Schnellstart (kein Auto-Scan), Live-Downloadgeschwindigkeit und 2-Phasen-Installation."""

from __future__ import annotations

import http.server
import os
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication

from treibwerk.core import update_engine
from treibwerk.models import (
    QueuedDriverDownload,
    TransferProgress,
    UpdateCandidate,
    format_bytes_de,
    format_eta_de,
    format_speed_de,
)
from treibwerk.ui.main_window import MainWindow
from treibwerk.ui.theme import DARK_STYLESHEET
from treibwerk.utils.audit_db import AuditDatabase


class _DummyBytesHandler(http.server.BaseHTTPRequestHandler):
    payload = b"X" * (256 * 1024)  # 256 KB Testpaket

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.payload)))
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        self.wfile.write(self.payload)

    def log_message(self, fmt, *args) -> None:
        pass


class TestFastStartAndDownloadMonitor(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyleSheet(DARK_STYLESHEET)

    def test_no_auto_scan_on_default_launch(self) -> None:
        """Programmstart darf standardmäßig KEINEN automatischen Scan auslösen."""
        with tempfile.TemporaryDirectory() as td:
            win = MainWindow(audit_db=AuditDatabase(Path(td) / "audit.db"))  # Ohne auto_scan!
            self.assertEqual(len(win._workers), 0, "Beim Start dürfen keine automatischen Hintergrund-Scans laufen!")
            self.assertIsNone(win.inventory)
            self.assertIn("KEIN AUTO-SCAN", win.updates_view.b_fast.text().upper())

            # Design-Umschalter (Matt-Dunkel <-> Klassisch Hell) testen
            win.apply_theme("light", persist=False)
            self.assertEqual(win.theme_mode, "light")
            self.assertEqual(win.cmb_theme.currentData(), "light")
            win.apply_theme("dark", persist=False)
            self.assertEqual(win.theme_mode, "dark")
            self.assertEqual(win.cmb_theme.currentData(), "dark")
            win.close()

    def test_format_helpers_and_progress_percent(self) -> None:
        self.assertEqual(format_bytes_de(512), "512 B")
        self.assertEqual(format_bytes_de(2048), "2 KB")
        self.assertEqual(format_bytes_de(15 * 1024 * 1024), "15,0 MB")
        self.assertEqual(format_speed_de(12.5 * 1024 * 1024), "12,50 MB/s")
        self.assertEqual(format_speed_de(500 * 1024), "500 KB/s")
        self.assertEqual(format_eta_de(42), "~42 Sek.")
        self.assertEqual(format_eta_de(125), "~2 Min. 5 Sek.")
        self.assertEqual(format_eta_de(None), "-")

        tp = TransferProgress(phase="DOWNLOAD", bytes_downloaded=50, total_bytes=200)
        self.assertEqual(tp.percent, 25)
        tp_done = TransferProgress(
            phase="DONE",
            total_files=1,
            downloaded_files=1,
            bytes_downloaded=987_600_000,
            total_bytes=1_070_000_000,
        )
        self.assertEqual(tp_done.percent, 100)

    def test_live_download_speed_and_file_counter_measurement(self) -> None:
        """Misst echte Live-Downloadgeschwindigkeit (Bytes/s) und Dateizähler während eines HTTP-Downloads."""
        server = socketserver.TCPServer(("127.0.0.1", 0), _DummyBytesHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        events: list[TransferProgress] = []

        try:
            cand = UpdateCandidate(
                update_id="test-guid-001",
                title="Test WHQL Driver Package",
                source="Microsoft Update Catalog",
                size_bytes=len(_DummyBytesHandler.payload),
                catalog_download_urls=[f"http://127.0.0.1:{port}/test_driver.cab"],
            )
            with tempfile.TemporaryDirectory() as td:
                with patch.object(update_engine, "_is_official_microsoft_url", return_value=True), \
                     patch.object(update_engine, "get_staging_dir", return_value=Path(td)):
                    dest = update_engine.download_catalog_package(
                        cand,
                        transfer_cb=events.append,
                        file_index=2,
                        total_files=4,
                        already_downloaded_files=1,
                    )
                    self.assertTrue(dest.is_file())
                    self.assertEqual(dest.stat().st_size, len(_DummyBytesHandler.payload))
        finally:
            server.shutdown()
            server.server_close()

        self.assertGreaterEqual(len(events), 2)
        last = events[-1]
        self.assertEqual(last.phase, "DOWNLOAD")
        self.assertEqual(last.current_file_index, 2)
        self.assertEqual(last.total_files, 4)
        self.assertEqual(last.downloaded_files, 2)
        self.assertEqual(last.bytes_downloaded, len(_DummyBytesHandler.payload))
        self.assertGreater(last.speed_bps, 0.0)
        self.assertEqual(last.percent, 100)

    def test_updates_view_queue_speed_monitor_and_two_phase_gating(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td) / "audit.db"))
            uv = win.updates_view
            c1 = UpdateCandidate("u1", "GPU WHQL 32.0", "Microsoft Update Catalog", device_name="RTX 4080", size_bytes=120 * 1024 * 1024)
            c2 = UpdateCandidate("u2", "LAN WHQL 11.2", "Windows Update (WUA)", device_name="Realtek LAN", size_bytes=8 * 1024 * 1024)
            uv.set_candidates([c1, c2], "2 Updates gefunden")

            # Standardmäßig sind Kandidaten direkt vorausgewählt
            self.assertTrue(uv.btn_update_all.isEnabled())
            self.assertTrue(uv.btn_download_selected.isEnabled())
            self.assertIn("2 Dateien", uv.btn_download_selected.text())
            self.assertFalse(uv.btn_install_ready.isEnabled())

            # Auswahl leeren -> Download-/Update-Buttons deaktiviert
            uv._select_none()
            self.assertFalse(uv.btn_update_all.isEnabled())
            self.assertFalse(uv.btn_download_selected.isEnabled())
            self.assertFalse(uv.btn_install_ready.isEnabled())

            # Alle auswählen -> Download- & Update-Button aktiv mit 2 Dateien, Install-Button noch aus!
            uv._select_all()
            self.assertTrue(uv.btn_update_all.isEnabled())
            self.assertTrue(uv.btn_download_selected.isEnabled())
            self.assertIn("2 Dateien", uv.btn_download_selected.text())
            self.assertFalse(uv.btn_install_ready.isEnabled())

            # Live-Transfer-Anzeige prüfen
            uv.update_transfer_progress(
                TransferProgress(
                    phase="DOWNLOAD",
                    current_file_index=1,
                    total_files=2,
                    downloaded_files=0,
                    installed_files=0,
                    current_file_name="nvrfi_whql.cab",
                    bytes_downloaded=60 * 1024 * 1024,
                    total_bytes=120 * 1024 * 1024,
                    speed_bps=24.5 * 1024 * 1024,
                    eta_seconds=2.5,
                )
            )
            self.assertIn("24,50 MB/s", uv.lbl_tf_speed.text())
            self.assertIn("0 / 2 Dateien", uv.lbl_tf_counts.text())
            self.assertEqual(uv.pb_transfer.value(), 50)

            # Nach abgeschlossenem Download & WHQL-Prüfung -> Install-Button freigeschaltet!
            uv.set_queued_downloads(
                [
                    QueuedDriverDownload(candidate=c1, ready_to_install=True, downloaded_bytes=c1.size_bytes),
                    QueuedDriverDownload(candidate=c2, is_wua=True, ready_to_install=True, downloaded_bytes=c2.size_bytes),
                ]
            )
            self.assertTrue(uv.btn_install_ready.isEnabled())
            self.assertIn("2 bereit", uv.btn_install_ready.text())
            win.close()


if __name__ == "__main__":
    unittest.main()
