"""Tests für den portablen Ordner-Schutz (Desktop/Downloads/Laufwerks-Root -> eigener Treibwerk-Ordner)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from treibwerk.core.portable_guard import (
    assess_portable_folder,
    prepare_relocated_portable_folder,
)
from treibwerk.ui.dialogs import PortableFolderDialog
from treibwerk.ui.theme import DARK_STYLESHEET, _ensure_check_icon_url


class TestPortableGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyleSheet(DARK_STYLESHEET)

    def test_assess_portable_folder_loose_vs_dedicated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Desktop / Downloads / OneDrive Desktop -> muss eigenen Ordner verlangen
            for folder_name in ("Desktop", "Downloads", "Documents"):
                d = root / folder_name
                d.mkdir(parents=True, exist_ok=True)
                exe = d / "Treibwerk.exe"
                exe.write_bytes(b"MZ")
                st = assess_portable_folder(exe)
                self.assertTrue(st.needs_folder, f"Erwartet needs_folder=True für {folder_name}")
                self.assertEqual(st.suggested_dir, d.resolve() / "Treibwerk")

            # 2. Gemischter Ordner mit fremden Dateien -> needs_folder=True
            mixed = root / "Allerlei"
            mixed.mkdir()
            (mixed / "anderes_programm.txt").write_text("hi", encoding="utf-8")
            exe_mixed = mixed / "Treibwerk.exe"
            exe_mixed.write_bytes(b"MZ")
            st_mixed = assess_portable_folder(exe_mixed)
            self.assertTrue(st_mixed.needs_folder)

            # 3. Laufwerks-Stammverzeichnis (C:\Treibwerk.exe) -> needs_folder=True
            st_root = assess_portable_folder(Path(r"C:\Treibwerk.exe"))
            self.assertTrue(st_root.needs_folder)

            # 4. Eigener Treibwerk-Ordner -> needs_folder=False
            own = root / "Treibwerk"
            own.mkdir()
            exe_own = own / "Treibwerk.exe"
            exe_own.write_bytes(b"MZ")
            self.assertFalse(assess_portable_folder(exe_own).needs_folder)

            # 5. Dedizierter leerer Ordner (nur Treibwerk.exe) -> needs_folder=False
            clean_dir = root / "MeinTool"
            clean_dir.mkdir()
            exe_clean = clean_dir / "Treibwerk.exe"
            exe_clean.write_bytes(b"MZ")
            self.assertFalse(assess_portable_folder(exe_clean).needs_folder)

            # 6. Ordner mit bestehendem Daten\treibwerk_audit.db -> needs_folder=False
            established = root / "Werkzeug"
            (established / "Daten").mkdir(parents=True)
            (established / "Daten" / "treibwerk_audit.db").write_bytes(b"SQLite")
            (established / "fremd.txt").write_text("egal", encoding="utf-8")
            exe_est = established / "Treibwerk.exe"
            exe_est.write_bytes(b"MZ")
            self.assertFalse(assess_portable_folder(exe_est).needs_folder)

    def test_theme_import_does_not_create_daten_folder(self) -> None:
        url = _ensure_check_icon_url()
        self.assertTrue(url)
        p = Path(url)
        self.assertTrue(p.is_file())
        self.assertNotEqual(p.parent.name.lower(), "daten")

    def test_prepare_relocated_folder_and_desktop_shortcut(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            loose_dir = root / "Desktop"
            loose_dir.mkdir()
            src_exe = loose_dir / "Treibwerk.exe"
            src_exe.write_bytes(b"MZ_TREIBWERK_PAYLOAD_12345")

            # Bestehender Daten-Ordner neben der losen EXE soll sauber mitwandern
            (loose_dir / "Daten").mkdir()
            (loose_dir / "Daten" / "treibwerk_audit.db").write_bytes(b"AUDIT_DB")

            target_dir = loose_dir / "Treibwerk"
            shortcut_dir = root / "ShortcutTest"
            new_exe, lnk_path = prepare_relocated_portable_folder(
                src_exe,
                target_dir,
                create_shortcut=True,
                shortcut_dir=shortcut_dir,
            )
            self.assertEqual(new_exe, target_dir.resolve() / "Treibwerk.exe")
            self.assertTrue(new_exe.is_file())
            self.assertEqual(new_exe.read_bytes(), b"MZ_TREIBWERK_PAYLOAD_12345")
            self.assertTrue((target_dir / "Daten" / "treibwerk_audit.db").is_file())
            self.assertFalse((loose_dir / "Daten").exists())
            self.assertIsNotNone(lnk_path)
            assert lnk_path is not None
            self.assertTrue(lnk_path.is_file())
            self.assertGreater(lnk_path.stat().st_size, 100)

    def test_portable_folder_dialog_ui(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            desk = Path(td) / "Desktop"
            desk.mkdir()
            exe = desk / "Treibwerk.exe"
            exe.write_bytes(b"MZ")
            st = assess_portable_folder(exe)

            dlg = PortableFolderDialog(st)
            self.assertEqual(Path(dlg.inp_target_dir.text()), st.suggested_dir)
            self.assertTrue(dlg.chk_desktop_shortcut.isChecked())
            dlg.btn_move.click()
            self.assertEqual(dlg.result(), PortableFolderDialog.DialogCode.Accepted)
            self.assertEqual(dlg.selected_target_dir, st.suggested_dir.resolve())
            self.assertTrue(dlg.create_desktop_shortcut)
            dlg.close()

            dlg2 = PortableFolderDialog(st)
            dlg2.btn_cancel.click()
            self.assertEqual(dlg2.result(), PortableFolderDialog.DialogCode.Rejected)
            dlg2.close()


if __name__ == "__main__":
    unittest.main()
