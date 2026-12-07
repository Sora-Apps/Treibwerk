"""Persistente SQLite-Datenbank für Audit-Log, Sicherungs-Tresor und Quarantäne-Index."""

from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional

from treibwerk.config import get_audit_db_path
from treibwerk.models import AuditEvent, BackupEntry


class AuditDatabase:
    """Thread-sichere SQLite-Datenbank für lückenlose Nachvollziehbarkeit aller Aktionen."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else get_audit_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 15000")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS backups (
                    backup_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    backup_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    backup_path TEXT NOT NULL,
                    published_inf TEXT DEFAULT '',
                    original_inf TEXT DEFAULT '',
                    device_name TEXT DEFAULT '',
                    device_instance_id TEXT DEFAULT '',
                    driver_version TEXT DEFAULT '',
                    provider TEXT DEFAULT '',
                    file_count INTEGER DEFAULT 0,
                    total_size_bytes INTEGER DEFAULT 0,
                    sha256_manifest TEXT DEFAULT '{}',
                    emergency_script_path TEXT DEFAULT '',
                    restored_at TEXT DEFAULT '',
                    notes TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def log(
        self,
        category: str,
        action: str,
        target: str = "",
        details: str = "",
        severity: str = "INFO",
    ) -> int:
        ts = datetime.now().isoformat(timespec="seconds")
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_events (timestamp, category, severity, action, target, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, category, severity, action, target, details),
            )
            return int(cur.lastrowid or 0)

    def get_audit_events(self, limit: int = 250, category: Optional[str] = None) -> list[AuditEvent]:
        with self._lock, self._connect() as conn:
            if category and category != "ALLE":
                rows = conn.execute(
                    """
                    SELECT * FROM audit_events
                    WHERE category = ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (category, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [
            AuditEvent(
                id=r["id"],
                timestamp=r["timestamp"],
                category=r["category"],
                severity=r["severity"],
                action=r["action"],
                target=r["target"],
                details=r["details"],
            )
            for r in rows
        ]

    def save_backup(self, entry: BackupEntry) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO backups (
                    backup_id, created_at, backup_type, label, backup_path,
                    published_inf, original_inf, device_name, device_instance_id,
                    driver_version, provider, file_count, total_size_bytes,
                    sha256_manifest, emergency_script_path, restored_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.backup_id,
                    entry.created_at,
                    entry.backup_type,
                    entry.label,
                    entry.backup_path,
                    entry.published_inf,
                    entry.original_inf,
                    entry.device_name,
                    entry.device_instance_id,
                    entry.driver_version,
                    entry.provider,
                    entry.file_count,
                    entry.total_size_bytes,
                    json.dumps(entry.sha256_manifest, ensure_ascii=False),
                    entry.emergency_script_path,
                    entry.restored_at,
                    entry.notes,
                ),
            )

    def mark_backup_restored(self, backup_id: str) -> None:
        ts = datetime.now().isoformat(timespec="seconds")
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE backups SET restored_at = ? WHERE backup_id = ?",
                (ts, backup_id),
            )

    def get_backups(self, backup_type: Optional[str] = None) -> list[BackupEntry]:
        with self._lock, self._connect() as conn:
            if backup_type:
                rows = conn.execute(
                    "SELECT * FROM backups WHERE backup_type = ? ORDER BY created_at DESC",
                    (backup_type,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM backups ORDER BY created_at DESC"
                ).fetchall()
        out: list[BackupEntry] = []
        for r in rows:
            try:
                manifest = json.loads(r["sha256_manifest"] or "{}")
                if not isinstance(manifest, dict):
                    manifest = {}
            except Exception:
                manifest = {}
            out.append(
                BackupEntry(
                    backup_id=r["backup_id"],
                    created_at=r["created_at"],
                    backup_type=r["backup_type"],
                    label=r["label"],
                    backup_path=r["backup_path"],
                    published_inf=r["published_inf"],
                    original_inf=r["original_inf"],
                    device_name=r["device_name"],
                    device_instance_id=r["device_instance_id"],
                    driver_version=r["driver_version"],
                    provider=r["provider"],
                    file_count=r["file_count"],
                    total_size_bytes=r["total_size_bytes"],
                    sha256_manifest=manifest,
                    emergency_script_path=r["emergency_script_path"],
                    restored_at=r["restored_at"],
                    notes=r["notes"],
                )
            )
        return out

    def delete_backup_record(self, backup_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM backups WHERE backup_id = ?", (backup_id,))

    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )

    def get_ignored_updates(self) -> list[dict[str, str]]:
        raw = self.get_setting("ignored_updates", "[]")
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return [item for item in data if isinstance(item, dict) and item.get("key")]
        except Exception:
            pass
        return []

    def get_ignored_keys(self) -> set[str]:
        return {str(item["key"]).strip().lower() for item in self.get_ignored_updates() if item.get("key")}

    def ignore_update(
        self,
        key: str,
        device_name: str = "",
        driver_class: str = "",
        version: str = "",
    ) -> None:
        k_norm = (key or "").strip()
        if not k_norm:
            return
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", ("ignored_updates",)).fetchone()
            items: list[dict[str, str]] = []
            if row:
                try:
                    data = json.loads(row["value"])
                    if isinstance(data, list):
                        items = [it for it in data if isinstance(it, dict) and it.get("key")]
                except Exception:
                    items = []
            items = [it for it in items if str(it.get("key", "")).strip().lower() != k_norm.lower()]
            items.insert(
                0,
                {
                    "key": k_norm,
                    "device_name": device_name or k_norm,
                    "driver_class": driver_class or "-",
                    "version": version or "-",
                    "ignored_at": datetime.now().isoformat(timespec="seconds"),
                },
            )
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                ("ignored_updates", json.dumps(items, ensure_ascii=False)),
            )

    def unignore_update(self, key: str) -> None:
        k_norm = (key or "").strip().lower()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", ("ignored_updates",)).fetchone()
            items: list[dict[str, str]] = []
            if row:
                try:
                    data = json.loads(row["value"])
                    if isinstance(data, list):
                        items = [it for it in data if isinstance(it, dict) and it.get("key")]
                except Exception:
                    items = []
            items = [it for it in items if str(it.get("key", "")).strip().lower() != k_norm]
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                ("ignored_updates", json.dumps(items, ensure_ascii=False)),
            )

    def clear_ignored_updates(self) -> None:
        self.set_setting("ignored_updates", "[]")
