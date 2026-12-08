"""Treiber-Verlauf & Snapshot-Vergleich ('Was hat Windows geändert?')."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from treibwerk.models import AuditEvent, DeviceInfo
from treibwerk.utils.audit_db import AuditDatabase
from treibwerk.utils.inf_parser import parse_version_tuple


@dataclass
class DriverChangeEntry:
    """Einzelne erkannte Treiberänderung zwischen zwei System-Snapshots."""

    change_type: str          # UPDATED | DOWNGRADED | CHANGED | ADDED | REMOVED
    instance_id: str
    device_name: str
    class_name: str
    old_version: str = ""
    new_version: str = ""
    old_driver: str = ""
    new_driver: str = ""
    old_provider: str = ""
    new_provider: str = ""
    origin: str = "Extern / Windows Update"


@dataclass
class SnapshotDiffResult:
    """Ergebnis des Vergleichs zwischen dem letzten und dem aktuellen Geräte-Snapshot."""

    previous_timestamp: str = ""
    current_timestamp: str = ""
    changes: list[DriverChangeEntry] = field(default_factory=list)
    has_previous_snapshot: bool = False

    @property
    def external_change_count(self) -> int:
        return sum(1 for c in self.changes if c.origin != "Treibwerk")

    @property
    def driver_swap_count(self) -> int:
        return sum(1 for c in self.changes if c.change_type in ("UPDATED", "DOWNGRADED", "CHANGED"))


def build_snapshot_payload(devices: list[DeviceInfo]) -> list[dict[str, object]]:
    """Erstellt eine kompakte, JSON-serialisierbare Geräte-Momentaufnahme."""
    payload: list[dict[str, object]] = []
    for dev in devices:
        inst = (dev.instance_id or "").strip()
        if not inst:
            continue
        payload.append(
            {
                "instance_id": inst,
                "description": (dev.description or inst).strip(),
                "class_name": (dev.class_name or "Sonstige").strip(),
                "driver_name": (dev.driver_name or "").strip(),
                "driver_version": (dev.driver_version or "").strip(),
                "driver_date": (dev.driver_date or "").strip(),
                "driver_provider": (dev.driver_provider or dev.manufacturer or "").strip(),
                "is_inbox": bool(dev.is_inbox),
            }
        )
    return payload


def _normalize_device_map(source: list[DeviceInfo] | dict[str, object]) -> dict[str, dict[str, str]]:
    if isinstance(source, dict):
        raw_list = source.get("devices") or []
    else:
        raw_list = build_snapshot_payload(source)

    out: dict[str, dict[str, str]] = {}
    if not isinstance(raw_list, list):
        return out
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        inst = str(item.get("instance_id") or "").strip()
        if not inst:
            continue
        out[inst.upper()] = {
            "instance_id": inst,
            "description": str(item.get("description") or inst).strip(),
            "class_name": str(item.get("class_name") or "Sonstige").strip(),
            "driver_name": str(item.get("driver_name") or "").strip(),
            "driver_version": str(item.get("driver_version") or "").strip(),
            "driver_provider": str(item.get("driver_provider") or "").strip(),
        }
    return out


def _detect_origin(
    prev_ts: str,
    curr_ts: str,
    audit_events: Optional[list[AuditEvent]],
    *,
    instance_id: str = "",
    device_name: str,
    old_driver: str,
    new_driver: str,
    new_version: str,
) -> str:
    if not audit_events:
        return "Extern / Windows Update"

    inst_l = (instance_id or "").strip().lower()
    dev_l = (device_name or "").strip().lower()
    new_drv_l = (new_driver or "").strip().lower()
    old_drv_l = (old_driver or "").strip().lower()
    new_ver_l = (new_version or "").strip().lower()

    for ev in audit_events:
        if (ev.category or "").upper() not in ("INSTALL", "ROLLBACK"):
            continue
        if (ev.severity or "").upper() != "SUCCESS":
            continue
        ev_ts = (ev.timestamp or "").strip()
        if prev_ts and ev_ts and ev_ts < prev_ts:
            continue
        if curr_ts and ev_ts and ev_ts > curr_ts:
            continue
        hay = f"{ev.target or ''} {ev.details or ''}".lower()
        if inst_l and len(inst_l) >= 6 and inst_l in hay:
            return "Treibwerk"
        if dev_l and len(dev_l) >= 4 and dev_l in hay:
            return "Treibwerk"
        if new_drv_l and len(new_drv_l) >= 5 and new_drv_l != "oem" and new_drv_l in hay:
            if (new_ver_l and new_ver_l in hay) or (old_drv_l and old_drv_l in hay):
                return "Treibwerk"
    return "Extern / Windows Update"


def diff_driver_snapshots(
    prev_snapshot: Optional[dict[str, object]],
    curr_source: list[DeviceInfo] | dict[str, object],
    *,
    curr_timestamp: str = "",
    audit_events: Optional[list[AuditEvent]] = None,
    enforce_curr_ts: bool = True,
) -> SnapshotDiffResult:
    """Vergleicht zwei Geräte-Snapshots und erkennt Treiberwechsel sowie deren Herkunft."""
    ts_now = (
        (curr_timestamp or "").strip()
        or (str(curr_source.get("created_at") or "").strip() if isinstance(curr_source, dict) else "")
        or datetime.now().isoformat(timespec="seconds")
    )
    if prev_snapshot is None:
        return SnapshotDiffResult(current_timestamp=ts_now, has_previous_snapshot=False)

    prev_ts = str(prev_snapshot.get("created_at") or "").strip()
    prev_map = _normalize_device_map(prev_snapshot)
    curr_map = _normalize_device_map(curr_source)

    changes: list[DriverChangeEntry] = []

    for inst_key, cur in curr_map.items():
        old = prev_map.get(inst_key)
        if old is None:
            if cur["driver_name"] or cur["driver_version"]:
                origin = _detect_origin(
                    prev_ts,
                    ts_now if enforce_curr_ts else "",
                    audit_events,
                    instance_id=cur["instance_id"],
                    device_name=cur["description"],
                    old_driver="",
                    new_driver=cur["driver_name"],
                    new_version=cur["driver_version"],
                )
                changes.append(
                    DriverChangeEntry(
                        change_type="ADDED",
                        instance_id=cur["instance_id"],
                        device_name=cur["description"],
                        class_name=cur["class_name"],
                        new_version=cur["driver_version"],
                        new_driver=cur["driver_name"],
                        new_provider=cur["driver_provider"],
                        origin=origin,
                    )
                )
            continue

        old_ver = old["driver_version"]
        new_ver = cur["driver_version"]
        old_drv = old["driver_name"]
        new_drv = cur["driver_name"]

        if old_ver != new_ver or old_drv.lower() != new_drv.lower():
            if old_ver and new_ver:
                t_old = parse_version_tuple(old_ver)
                t_new = parse_version_tuple(new_ver)
                if t_new > t_old:
                    chg_type = "UPDATED"
                elif t_new < t_old:
                    chg_type = "DOWNGRADED"
                else:
                    chg_type = "CHANGED"
            else:
                chg_type = "CHANGED"

            origin = _detect_origin(
                prev_ts,
                ts_now if enforce_curr_ts else "",
                audit_events,
                instance_id=cur["instance_id"],
                device_name=cur["description"] or old["description"],
                old_driver=old_drv,
                new_driver=new_drv,
                new_version=new_ver,
            )
            changes.append(
                DriverChangeEntry(
                    change_type=chg_type,
                    instance_id=cur["instance_id"],
                    device_name=cur["description"] or old["description"],
                    class_name=cur["class_name"] or old["class_name"],
                    old_version=old_ver,
                    new_version=new_ver,
                    old_driver=old_drv,
                    new_driver=new_drv,
                    old_provider=old["driver_provider"],
                    new_provider=cur["driver_provider"],
                    origin=origin,
                )
            )

    for inst_key, old in prev_map.items():
        if inst_key not in curr_map and (old["driver_name"] or old["driver_version"]):
            changes.append(
                DriverChangeEntry(
                    change_type="REMOVED",
                    instance_id=old["instance_id"],
                    device_name=old["description"],
                    class_name=old["class_name"],
                    old_version=old["driver_version"],
                    old_driver=old["driver_name"],
                    old_provider=old["driver_provider"],
                    origin="Extern / Windows Update",
                )
            )

    order = {"UPDATED": 0, "DOWNGRADED": 1, "CHANGED": 2, "ADDED": 3, "REMOVED": 4}
    changes.sort(key=lambda c: (order.get(c.change_type, 9), c.device_name.lower()))

    return SnapshotDiffResult(
        previous_timestamp=prev_ts,
        current_timestamp=ts_now,
        changes=changes,
        has_previous_snapshot=True,
    )


def record_scan_snapshot_and_diff(
    audit_db: AuditDatabase,
    devices: list[DeviceInfo],
    *,
    scanned_at: str = "",
) -> SnapshotDiffResult:
    """Vergleicht den aktuellen Scan mit dem letzten Snapshot und speichert bei Bedarf einen neuen."""
    snaps = audit_db.get_driver_snapshots(limit=1)
    prev = snaps[0] if snaps else None
    events = (
        audit_db.get_audit_events(category="INSTALL", limit=200)
        + audit_db.get_audit_events(category="ROLLBACK", limit=200)
    )
    ts_now = (scanned_at or "").strip() or datetime.now().isoformat(timespec="seconds")
    diff = diff_driver_snapshots(prev, devices, curr_timestamp=ts_now, audit_events=events, enforce_curr_ts=False)
    if prev is None or diff.changes:
        audit_db.save_driver_snapshot(build_snapshot_payload(devices), created_at=ts_now)
    return diff


def load_latest_snapshot_diff(audit_db: AuditDatabase) -> SnapshotDiffResult:
    """Lädt den Vergleich der letzten beiden gespeicherten Snapshots aus der Datenbank."""
    snaps = audit_db.get_driver_snapshots(limit=2)
    if len(snaps) < 2:
        return SnapshotDiffResult(
            current_timestamp=str(snaps[0]["created_at"]) if snaps else "",
            has_previous_snapshot=False,
        )
    events = (
        audit_db.get_audit_events(category="INSTALL", limit=200)
        + audit_db.get_audit_events(category="ROLLBACK", limit=200)
    )
    return diff_driver_snapshots(
        snaps[1],
        snaps[0],
        curr_timestamp=str(snaps[0].get("created_at") or ""),
        audit_events=events,
    )
