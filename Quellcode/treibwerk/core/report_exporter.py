"""Exportiert umfassende System-, WHQL-, Treiberprüfer- und Audit-Berichte als HTML & JSON."""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Optional

from treibwerk.config import APP_NAME, APP_VERSION, get_class_display_name_de, get_reports_dir
from treibwerk.core.scanner import SystemInventory
from treibwerk.models import (
    AuditEvent,
    CleanupAssessment,
    PreFlightReport,
    SystemHealthReport,
    format_bytes_de,
    format_date_de,
)


def export_json_report(
    inventory: Optional[SystemInventory],
    health: Optional[SystemHealthReport],
    assessments: Optional[list[CleanupAssessment]] = None,
    audit_events: Optional[list[AuditEvent]] = None,
    output_path: Optional[Path] = None,
) -> Path:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = output_path or (get_reports_dir() / f"Treibwerk_Bericht_{ts}.json")
    dest.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "application": APP_NAME,
        "version": APP_VERSION,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "health_report": asdict(health) if health else None,
        "connected_devices_count": len(inventory.connected_devices) if inventory else 0,
        "disconnected_devices_count": len(inventory.disconnected_devices) if inventory else 0,
        "oem_packages": [asdict(p) for p in inventory.oem_packages] if inventory else [],
        "cleanup_assessments": [
            {
                "published_name": a.package.published_name,
                "original_name": a.package.original_name,
                "safety_state": a.safety_state.value,
                "eligible": a.eligible_for_cleanup,
                "hard_locked": a.hard_locked,
                "reason": a.reason_title,
                "size_mb": round(a.package.size_mb, 2),
            }
            for a in (assessments or [])
        ],
        "audit_events": [asdict(e) for e in (audit_events or [])[:100]],
    }
    dest.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return dest


def export_html_report(
    inventory: Optional[SystemInventory],
    health: Optional[SystemHealthReport],
    assessments: Optional[list[CleanupAssessment]] = None,
    preflight: Optional[PreFlightReport] = None,
    output_path: Optional[Path] = None,
) -> Path:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = output_path or (get_reports_dir() / f"Treibwerk_Bericht_{ts}.html")
    dest.parent.mkdir(parents=True, exist_ok=True)

    e = html.escape
    score = health.health_score if health else 0
    score_color = "#10b981" if score >= 85 else ("#f59e0b" if score >= 60 else "#ef4444")

    oem_rows = []
    for p in (inventory.oem_packages if inventory else []):
        badge = '<span class="ok">WHQL</span>' if p.whql_verified_hint else '<span class="warn">Prüfen</span>'
        cls_de = get_class_display_name_de(p.class_name)
        ver_txt = e(p.driver_version or "-")
        if p.driver_date:
            ver_txt += f" ({e(format_date_de(p.driver_date))})"
        oem_rows.append(
            f"<tr><td><code>{e(p.published_name)}</code></td><td>{e(p.original_name)}</td>"
            f"<td>{e(p.provider_name)}</td><td>{e(cls_de)}</td>"
            f"<td>{ver_txt}</td>"
            f"<td>{badge} {e(p.signer_name)}</td><td>{e(format_bytes_de(p.size_bytes))}</td></tr>"
        )

    cleanup_rows = []
    for a in (assessments or []):
        cls = "ok" if a.eligible_for_cleanup else "lock"
        cleanup_rows.append(
            f"<tr><td><code>{e(a.package.published_name)}</code></td><td>{e(a.package.original_name)}</td>"
            f"<td><span class='{cls}'>{e(a.reason_title)}</span></td>"
            f"<td>{e(a.reason_details)}</td><td>{e(format_bytes_de(a.package.size_bytes))}</td></tr>"
        )
    if not cleanup_rows:
        cleanup_rows.append('<tr><td colspan="5">Keine Bereinigungsanalyse vorhanden.</td></tr>')

    status_de_map = {"PASS": "OK", "WARN": "Hinweis", "FAIL": "Fehler", "INFO": "Info"}
    preflight_html = ""
    if preflight:
        chk_rows = "".join(
            f"<tr><td>{e(c.title)}</td><td><b>{e(status_de_map.get(c.status.value, c.status.value))}</b></td><td>{e(c.summary)}</td></tr>"
            for c in preflight.checks
        )
        preflight_html = f"""
        <h2>Letzter 10-Punkte-Treiberprüfer-Bericht</h2>
        <p><b>Quelle:</b> {e(preflight.source_path)} | <b>Urteil:</b> {e(preflight.verdict_title)}</p>
        <table><thead><tr><th>Prüfpunkt</th><th>Status</th><th>Ergebnis</th></tr></thead>
        <tbody>{chk_rows}</tbody></table>
        """

    recs_html = "".join(f"<li>{e(r)}</li>" for r in (health.recommendations if health else []))
    sb_text = (
        "Aktiv"
        if (health and health.secure_boot_enabled is True)
        else ("Aus" if (health and health.secure_boot_enabled is False) else "Unbekannt")
    )
    rbar_text = (
        "Aktiv"
        if (health and health.resizable_bar_enabled is True)
        else ("Aus" if (health and health.resizable_bar_enabled is False) else "Unbekannt")
    )
    hags_text = (
        "Aktiv"
        if (health and health.hags_enabled is True)
        else ("Aus" if (health and health.hags_enabled is False) else "Standard")
    )
    tpm_text = (
        f"Aktiv ({health.tpm_version})" if (health and health.tpm_present is True and health.tpm_version)
        else ("Aktiv" if (health and health.tpm_present is True) else ("Aus" if (health and health.tpm_present is False) else "Unbekannt"))
    )
    wddm_text = (health.wddm_version if (health and health.wddm_version) else "-")
    reboot_text = (
        "Neustart ausstehend" if (health and health.reboot_pending) else "Kein Neustart ausstehend"
    )
    oem_cnt = health.total_oem_packages if health else (len(inventory.oem_packages) if inventory else 0)
    oem_size_b = (
        health.driverstore_oem_size_bytes
        if health
        else (sum(p.size_bytes for p in inventory.oem_packages) if inventory else 0)
    )

    doc = f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<title>{e(APP_NAME)} — System- &amp; WHQL-Treiberbericht</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ color: #38bdf8; margin-bottom: 4px; }}
  h2 {{ color: #94a3b8; border-bottom: 1px solid #334155; padding-bottom: 6px; margin-top: 32px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin: 20px 0; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; }}
  .val {{ font-size: 24px; font-weight: 700; color: #f8fafc; }}
  .lbl {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: .5px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }}
  th, td {{ border-bottom: 1px solid #334155; padding: 8px 10px; text-align: left; }}
  th {{ background: #1e293b; color: #94a3b8; }}
  .ok {{ background: #064e3b; color: #6ee7b7; padding: 2px 7px; border-radius: 4px; font-weight: 600; }}
  .warn {{ background: #78350f; color: #fcd34d; padding: 2px 7px; border-radius: 4px; font-weight: 600; }}
  .lock {{ background: #1e3a5f; color: #93c5fd; padding: 2px 7px; border-radius: 4px; font-weight: 600; }}
  code {{ color: #38bdf8; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>{e(APP_NAME)} v{e(APP_VERSION)} — System- &amp; WHQL-Sicherheitsbericht</h1>
  <p>Erstellt am {e(datetime.now().strftime('%d.%m.%Y %H:%M:%S'))}</p>
  <div class="grid">
    <div class="card"><div class="lbl">Gesundheits-Score</div><div class="val" style="color:{score_color}">{score} / 100</div><div>{e(reboot_text)}</div></div>
    <div class="card"><div class="lbl">Betriebssystem</div><div class="val" style="font-size:16px">{e(health.os_caption if health else '-')}</div><div>{e(health.os_build if health else '')}</div></div>
    <div class="card"><div class="lbl">HVCI / Secure Boot / TPM</div><div class="val" style="font-size:16px">HVCI: {'Aktiv' if (health and health.hvci_running) else 'Inaktiv'}</div><div>Secure Boot: {sb_text} · TPM: {e(tpm_text)}</div></div>
    <div class="card"><div class="lbl">GPU &amp; Gaming-Status</div><div class="val" style="font-size:16px">{e(wddm_text)}</div><div>rBAR: {rbar_text} · HAGS: {hags_text}</div></div>
    <div class="card"><div class="lbl">DriverStore OEM-Pakete</div><div class="val">{oem_cnt}</div><div>{e(format_bytes_de(oem_size_b))}</div></div>
  </div>
  <h2>Empfehlungen &amp; Sicherheitsstatus</h2>
  <ul>{recs_html}</ul>
  {preflight_html}
  <h2>Installierte OEM-Treiberpakete im DriverStore</h2>
  <table>
    <thead><tr><th>OEM INF</th><th>Original</th><th>Anbieter</th><th>Klasse</th><th>Version / Datum</th><th>WHQL / Signaturgeber</th><th>Größe</th></tr></thead>
    <tbody>{''.join(oem_rows)}</tbody>
  </table>
  <h2>Treiberbereinigungs-Analyse</h2>
  <table>
    <thead><tr><th>OEM INF</th><th>Original</th><th>Schutzstatus</th><th>Begründung</th><th>Größe</th></tr></thead>
    <tbody>{''.join(cleanup_rows)}</tbody>
  </table>
</div>
</body>
</html>"""

    dest.write_text(doc, encoding="utf-8")
    return dest
