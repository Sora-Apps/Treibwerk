"""Tests für Treibwerk-Installer (Installieren & Nur Portabel), Deinstaller und Setup-UI."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
import winreg
import zipfile
from pathlib import Path

from PyQt6.QtCore import QCoreApplication
from PyQt6.QtWidgets import QApplication, QCheckBox

from treibwerk.core.installer import (
    INSTALLED_MARKER_NAME,
    PORTABLE_MARKER_NAME,
    InstallMode,
    InstallResult,
    _build_uninstall_cleanup_script,
    default_portable_dir,
    get_existing_installation,
    is_uninstall_invocation,
    perform_installation,
    perform_uninstall,
    spawn_uninstall_self_cleanup,
    suggest_folder_from_browse,
    unregister_windows_uninstall_entry,
    validate_target_dir,
)
from treibwerk.core.portable_guard import assess_portable_folder, get_user_desktop_dir
from treibwerk.ui.installer_dialog import InstallerWizardDialog, UninstallDialog

TEST_REG_SUBKEY = r"Software\Treibwerk_UnitTest_Uninstall"


def _create_test_payload_zip(zip_path: Path) -> Path:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Treibwerk.exe", b"TREIBWERK_TEST_EXE" + b"\x00" * 2048)
        zf.writestr("_internal/python315.dll", b"TREIBWERK_TEST_DLL" + b"\x01" * 1024)
        zf.writestr("_internal/Qt6Core.dll", b"TREIBWERK_TEST_DLL" + b"\x02" * 1024)
        zf.writestr("_internal/base_library.zip", b"PK\x03\x04" + b"\x00" * 512)
    return zip_path


class TestInstallerCoreAndUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls._app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        unregister_windows_uninstall_entry(
            reg_root=winreg.HKEY_CURRENT_USER,
            reg_subkey=TEST_REG_SUBKEY,
        )

    def test_helpers_invocation_paths_and_zip_slip_block(self) -> None:
        self.assertTrue(is_uninstall_invocation(["--uninstall"]))
        self.assertTrue(is_uninstall_invocation(["--UNINSTALL", "--quiet"]))
        self.assertFalse(is_uninstall_invocation(["--allow-loose"]))

        self.assertEqual(
            suggest_folder_from_browse(Path(r"D:\Tools")),
            Path(r"D:\Tools\Treibwerk"),
        )
        self.assertEqual(
            suggest_folder_from_browse(Path(r"D:\Tools\Treibwerk")),
            Path(r"D:\Tools\Treibwerk"),
        )

        # Laufwerks-Root, SystemRoot und ProgramFiles direkt werden abgelehnt
        ok_root, _, _ = validate_target_dir(r"C:\\", InstallMode.PORTABLE)
        self.assertFalse(ok_root)
        ok_win, _, _ = validate_target_dir(r"C:\Windows\System32", InstallMode.INSTALL)
        self.assertFalse(ok_win)
        ok_pf, _, _ = validate_target_dir(
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            InstallMode.INSTALL,
        )
        self.assertFalse(ok_pf)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            p_dir = default_portable_dir(tmp_path / "Treibwerk-Setup.exe")
            self.assertEqual(p_dir, get_user_desktop_dir() / "Treibwerk")
            ok_port, _, _ = validate_target_dir(p_dir, InstallMode.PORTABLE)
            self.assertTrue(ok_port)

            evil_zip = tmp_path / "evil.zip"
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("Treibwerk.exe", b"MZ")
                zf.writestr("../outside.dll", b"EVIL")
            with self.assertRaises(ValueError):
                perform_installation(
                    InstallMode.PORTABLE,
                    tmp_path / "CustomPort",
                    payload_zip=evil_zip,
                    register_uninstall=False,
                )

    def test_portable_mode_creates_full_onedir_and_no_shortcuts_or_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            payload = _create_test_payload_zip(tmp_path / "payload.zip")
            target = tmp_path / "MeinUSBTool"

            # Bestehende Daten im Daten-Ordner müssen beim Update erhalten bleiben
            (target / "Daten" / "backups").mkdir(parents=True, exist_ok=True)
            sentinel = target / "Daten" / "backups" / "keep_me.txt"
            sentinel.write_text("backup-ok", encoding="utf-8")

            res = perform_installation(
                InstallMode.PORTABLE,
                target,
                payload_zip=payload,
                register_uninstall=True,
                create_start_menu_shortcut=True,
                create_desktop_shortcut=True,
                start_menu_dir=tmp_path / "SM_Port",
                desktop_dir=tmp_path / "DT_Port",
                reg_root=winreg.HKEY_CURRENT_USER,
                reg_subkey=TEST_REG_SUBKEY,
            )
            self.assertTrue(res.success)
            self.assertEqual(res.mode, InstallMode.PORTABLE)
            self.assertFalse(res.registry_written)
            self.assertFalse(res.shortcuts_created)
            self.assertEqual(res.shortcut_paths, [])
            self.assertEqual(list((tmp_path / "SM_Port").glob("*.lnk")) if (tmp_path / "SM_Port").exists() else [], [])
            self.assertEqual(list((tmp_path / "DT_Port").glob("*.lnk")) if (tmp_path / "DT_Port").exists() else [], [])
            self.assertEqual(res.dll_count, 2)
            self.assertEqual(res.extracted_files, 4)

            self.assertTrue((target / "Treibwerk.exe").is_file())
            self.assertTrue((target / "_internal" / "python315.dll").is_file())
            self.assertTrue((target / "_internal" / "Qt6Core.dll").is_file())
            self.assertTrue((target / "_internal" / "base_library.zip").is_file())
            self.assertTrue((target / "Daten" / "backups").is_dir())
            self.assertTrue((target / "Daten" / "reports").is_dir())
            self.assertTrue((target / "Daten" / "staging").is_dir())
            self.assertTrue((target / PORTABLE_MARKER_NAME).is_file())
            self.assertFalse((target / INSTALLED_MARKER_NAME).exists())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "backup-ok")

            # Keinerlei .lnk-Verknüpfungen im Zielordner
            self.assertEqual(list(target.rglob("*.lnk")), [])
            # Keinerlei Registry-Eintrag im Portabel-Modus
            self.assertIsNone(
                get_existing_installation(
                    reg_root=winreg.HKEY_CURRENT_USER,
                    reg_subkey=TEST_REG_SUBKEY,
                )
            )

            # Portable-Guard erkennt den eingerichteten Ordner auch bei beliebigem Namen
            assessed = assess_portable_folder(target / "Treibwerk.exe")
            self.assertFalse(assessed.needs_folder)

    def test_install_mode_registry_and_uninstall_preserve_vs_purge_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            payload = _create_test_payload_zip(tmp_path / "payload.zip")
            target = tmp_path / "TreibwerkInst"

            sm_dir = tmp_path / "StartMenu"
            dt_dir = tmp_path / "Desktop"
            res = perform_installation(
                InstallMode.INSTALL,
                target,
                payload_zip=payload,
                register_uninstall=True,
                create_start_menu_shortcut=True,
                create_desktop_shortcut=True,
                start_menu_dir=sm_dir,
                desktop_dir=dt_dir,
                reg_root=winreg.HKEY_CURRENT_USER,
                reg_subkey=TEST_REG_SUBKEY,
            )
            self.assertTrue(res.success)
            self.assertTrue(res.registry_written)
            self.assertTrue(res.shortcuts_created)
            self.assertEqual(len(res.shortcut_paths), 2)
            self.assertTrue((sm_dir / "Treibwerk.lnk").is_file())
            self.assertTrue((dt_dir / "Treibwerk.lnk").is_file())
            self.assertTrue((target / INSTALLED_MARKER_NAME).is_file())

            loc = get_existing_installation(
                reg_root=winreg.HKEY_CURRENT_USER,
                reg_subkey=TEST_REG_SUBKEY,
            )
            self.assertEqual(loc, target.resolve())

            with winreg.OpenKeyEx(
                winreg.HKEY_CURRENT_USER,
                TEST_REG_SUBKEY,
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                disp, _ = winreg.QueryValueEx(key, "DisplayName")
                uninst, _ = winreg.QueryValueEx(key, "UninstallString")
                quiet_u, _ = winreg.QueryValueEx(key, "QuietUninstallString")
                est, _ = winreg.QueryValueEx(key, "EstimatedSize")
                self.assertEqual(disp, "Treibwerk")
                self.assertIn("--uninstall", uninst)
                self.assertIn("--quiet", quiet_u)
                self.assertGreaterEqual(int(est), 1)

            # Deinstallation mit purge_data=False schützt vorhandene Backups
            backup_file = target / "Daten" / "backups" / "driver_bk.inf"
            backup_file.write_text("bk", encoding="utf-8")
            ok_keep, _ = perform_uninstall(
                target,
                target / "Treibwerk.exe",
                purge_data=False,
                schedule_self_delete=False,
                reg_root=winreg.HKEY_CURRENT_USER,
                reg_subkey=TEST_REG_SUBKEY,
            )
            self.assertTrue(ok_keep)
            self.assertFalse((target / "Treibwerk.exe").exists())
            self.assertFalse((target / "_internal").exists())
            self.assertFalse((sm_dir / "Treibwerk.lnk").exists())
            self.assertFalse((dt_dir / "Treibwerk.lnk").exists())
            self.assertTrue(backup_file.is_file())
            self.assertIsNone(
                get_existing_installation(
                    reg_root=winreg.HKEY_CURRENT_USER,
                    reg_subkey=TEST_REG_SUBKEY,
                )
            )

            # Neu installieren (ohne Verknüpfungen) und mit purge_data=True vollständig entfernen
            perform_installation(
                InstallMode.INSTALL,
                target,
                payload_zip=payload,
                register_uninstall=True,
                create_start_menu_shortcut=False,
                create_desktop_shortcut=False,
                reg_root=winreg.HKEY_CURRENT_USER,
                reg_subkey=TEST_REG_SUBKEY,
            )
            ok_purge, _ = perform_uninstall(
                target,
                target / "Treibwerk.exe",
                purge_data=True,
                schedule_self_delete=False,
                reg_root=winreg.HKEY_CURRENT_USER,
                reg_subkey=TEST_REG_SUBKEY,
            )
            self.assertTrue(ok_purge)
            self.assertFalse(target.exists())

    def test_installer_wizard_and_uninstall_dialog_ui_offscreen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            payload = _create_test_payload_zip(tmp_path / "payload.zip")
            portable_target = tmp_path / "TreibwerkPortableUI"

            dlg = InstallerWizardDialog(payload_zip=payload)
            dlg.show()
            QCoreApplication.processEvents()

            # Im Install-Modus sind Startmenü- & Desktop-Verknüpfung sichtbar & Standard angehakt
            self.assertFalse(dlg.shortcut_box.isHidden())
            self.assertTrue(dlg.chk_start_menu.isChecked())
            self.assertTrue(dlg.chk_desktop.isChecked())

            # Initial Install-Modus
            self.assertEqual(dlg.current_mode(), InstallMode.INSTALL)
            self.assertEqual(dlg.btn_start.text(), "Jetzt installieren")

            # Umschalten auf Portabel -> Verknüpfungs-Optionen ausgeblendet
            dlg.rad_portable.setChecked(True)
            QCoreApplication.processEvents()
            self.assertTrue(dlg.shortcut_box.isHidden())
            self.assertEqual(dlg.current_mode(), InstallMode.PORTABLE)
            self.assertEqual(dlg.btn_start.text(), "Portabel-Ordner erstellen")

            # End-to-End im Portabel-Modus ausführen
            dlg.inp_target_dir.setText(str(portable_target))
            dlg.btn_start.click()
            for _ in range(100):
                QCoreApplication.processEvents()
                if dlg.stack.currentIndex() == 2:
                    break
                QThread_sleep_ms(20)
            self.assertEqual(dlg.stack.currentIndex(), 2)
            self.assertIsInstance(dlg._result, InstallResult)
            self.assertTrue((portable_target / "Treibwerk.exe").is_file())
            self.assertTrue((portable_target / "_internal" / "Qt6Core.dll").is_file())
            self.assertTrue((portable_target / "Daten").is_dir())
            self.assertEqual(list(portable_target.rglob("*.lnk")), [])
            dlg.close()

            # UninstallDialog: ohne Backups -> Daten-Löschen angehakt; mit Backups -> abgewählt
            no_bk_dir = tmp_path / "InstNoBk"
            (no_bk_dir / "Daten" / "backups").mkdir(parents=True)
            u1 = UninstallDialog(no_bk_dir, no_bk_dir / "Treibwerk.exe", schedule_self_delete=False)
            self.assertTrue(u1.chk_purge_data.isChecked())
            u1.close()

            with_bk_dir = tmp_path / "InstWithBk"
            (with_bk_dir / "Daten" / "backups").mkdir(parents=True)
            (with_bk_dir / "Daten" / "backups" / "bk1.inf").write_text("x", encoding="utf-8")
            u2 = UninstallDialog(with_bk_dir, with_bk_dir / "Treibwerk.exe", schedule_self_delete=False)
            self.assertFalse(u2.chk_purge_data.isChecked())
            u2.close()

    def test_build_uninstall_cleanup_script_quoting(self) -> None:
        inst_dir = Path(r"C:\Program Files\Treibwerk")
        exe_path = inst_dir / "Treibwerk.exe"
        script = _build_uninstall_cleanup_script(
            inst_dir,
            exe_path,
            pid_to_wait=12345,
            purge_data=True,
        )
        self.assertIn("$exe = 'C:\\Program Files\\Treibwerk\\Treibwerk.exe'", script)
        self.assertIn("$internal = 'C:\\Program Files\\Treibwerk\\_internal'", script)
        self.assertIn("$dir = 'C:\\Program Files\\Treibwerk'", script)
        self.assertIn("$data = 'C:\\Program Files\\Treibwerk\\Daten'", script)
        self.assertNotIn("''C:\\", script)
        self.assertIn("Set-Location -LiteralPath $env:TEMP", script)

    def test_spawn_uninstall_self_cleanup_real_execution(self) -> None:
        # Fall 1: purge_data=True -> kompletter Installationsordner inkl. Leerzeichen wird entfernt
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "Treibwerk Test"
            (target / "_internal").mkdir(parents=True)
            (target / "Daten").mkdir(parents=True)
            exe = target / "Treibwerk.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 64)
            (target / "_internal" / "Qt6Core.dll").write_bytes(b"DLL")
            (target / "Daten" / "tmp.txt").write_text("x", encoding="utf-8")

            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])
            cleanup_proc = None
            try:
                cleanup_proc = spawn_uninstall_self_cleanup(
                    target,
                    exe,
                    pid_to_wait=proc.pid,
                    purge_data=True,
                )
            finally:
                proc.wait(timeout=5)

            try:
                deadline = time.monotonic() + 12.0
                while target.exists() and time.monotonic() < deadline:
                    time.sleep(0.15)
                self.assertFalse(target.exists(), f"Installationsordner wurde nicht entfernt: {target}")
            finally:
                if cleanup_proc is not None:
                    try:
                        cleanup_proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        cleanup_proc.terminate()
                        cleanup_proc.wait(timeout=5)
            self.assertIsNotNone(cleanup_proc)
            self.assertEqual(cleanup_proc.returncode, 0)

        # Fall 2: purge_data=False -> Treibwerk.exe & _internal weg, Daten\backups bleibt erhalten
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "Treibwerk Keep"
            (target / "_internal").mkdir(parents=True)
            (target / "Daten" / "backups").mkdir(parents=True)
            exe = target / "Treibwerk.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 64)
            (target / "_internal" / "Qt6Core.dll").write_bytes(b"DLL")
            keep_file = target / "Daten" / "backups" / "keep.inf"
            keep_file.write_text("backup", encoding="utf-8")

            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])
            cleanup_proc = None
            try:
                cleanup_proc = spawn_uninstall_self_cleanup(
                    target,
                    exe,
                    pid_to_wait=proc.pid,
                    purge_data=False,
                )
            finally:
                proc.wait(timeout=5)

            try:
                deadline = time.monotonic() + 12.0
                while (exe.exists() or (target / "_internal").exists()) and time.monotonic() < deadline:
                    time.sleep(0.15)
                self.assertFalse(exe.exists(), "Treibwerk.exe wurde nicht entfernt.")
                self.assertFalse((target / "_internal").exists(), "_internal wurde nicht entfernt.")
                self.assertTrue(keep_file.is_file(), "Daten\\backups\\keep.inf muss erhalten bleiben.")
            finally:
                if cleanup_proc is not None:
                    try:
                        cleanup_proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        cleanup_proc.terminate()
                        cleanup_proc.wait(timeout=5)
            self.assertIsNotNone(cleanup_proc)
            self.assertEqual(cleanup_proc.returncode, 0)


def QThread_sleep_ms(ms: int) -> None:
    from PyQt6.QtCore import QThread

    QThread.msleep(ms)
