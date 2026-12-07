"""Integrationstest (100% schreibgeschützt) + PyQt6 Offscreen UI Smoke-Test."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from treibwerk.config import CLEANUP_CONFIRMATION_WORD
from treibwerk.core.health_probe import run_system_health_probe
from treibwerk.core.report_exporter import export_html_report, export_json_report
from treibwerk.core.safe_cleaner import assess_driverstore_cleanup
from treibwerk.core.scanner import scan_system_inventory
from treibwerk.ui.dialogs import SafeCleanupConfirmDialog
from treibwerk.ui.main_window import MainWindow
from treibwerk.ui.theme import DARK_STYLESHEET
from treibwerk.utils.audit_db import AuditDatabase


class TestIntegrationAndUiSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyleSheet(DARK_STYLESHEET)

    def test_live_readonly_scan_reports_and_all_7_views(self) -> None:
        inv = scan_system_inventory()
        self.assertGreater(len(inv.connected_devices), 10)
        self.assertGreater(len(inv.oem_packages), 0)

        health = run_system_health_probe(inv)
        self.assertGreaterEqual(health.health_score, 0)
        self.assertLessEqual(health.health_score, 100)

        assessments = assess_driverstore_cleanup(inv)
        self.assertEqual(len(assessments), len(inv.oem_packages))

        # HTML- & JSON-Berichte in Temp-Ordner exportieren
        with tempfile.TemporaryDirectory() as td:
            html_p = export_html_report(inv, health, assessments=assessments, output_path=Path(td) / "rep.html")
            json_p = export_json_report(inv, health, assessments=assessments, output_path=Path(td) / "rep.json")
            self.assertTrue(html_p.is_file() and html_p.stat().st_size > 1000)
            self.assertTrue(json_p.is_file() and json_p.stat().st_size > 500)

        # MainWindow + alle 4 Ansichten befüllen und durchschalten (isolierte Temp-DB!)
        with tempfile.TemporaryDirectory() as td_win:
            win = MainWindow(auto_scan=False, audit_db=AuditDatabase(Path(td_win) / "audit.db"))
            win.inventory = inv
            win.health = health
            win.assessments = assessments
            win.updates_view.update_system_summary(inv, health, assessments)
            win.cleaner_view.set_assessments(assessments)

            # Direkte Treiberbereinigung ohne Schutzschaltung, Ausführung erst bei Auswahl aktiv
            self.assertTrue(win.cleaner_view.safety_unlocked)
            self.assertFalse(win.cleaner_view.btn_execute.isEnabled())

            for page_idx in range(4):
                win.nav_list.setCurrentRow(page_idx)
                self.assertEqual(win.stack.currentIndex(), page_idx)
            win.open_cleaner_page()
            self.assertEqual(win.stack.currentIndex(), 1)
            self.assertIsNotNone(win.tools_view)

            # SafeCleanupConfirmDialog Bestätigungswort-Schutz prüfen
            cleanable = [a for a in assessments if a.eligible_for_cleanup][:2]
            if cleanable:
                dlg = SafeCleanupConfirmDialog(cleanable)
                self.assertFalse(dlg.btn_confirm.isEnabled())
                dlg.inp_token.setText("JA")
                self.assertFalse(dlg.btn_confirm.isEnabled())
                dlg.inp_token.setText(CLEANUP_CONFIRMATION_WORD)
                self.assertTrue(dlg.btn_confirm.isEnabled())
                dlg.close()

            win.close()


if __name__ == "__main__":
    unittest.main()
