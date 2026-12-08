"""Modernes Windows-11-Fluent-Design (Obsidian & Saphirblau Dunkel + Porzellan & Saphir Hell)."""

from __future__ import annotations

import ctypes
import functools
import math
import os
import re
import struct
import sys
import tempfile
import textwrap
import zlib
from pathlib import Path

from PyQt6.QtCore import QBuffer, QIODevice, QPointF, QRectF, QSize, Qt
from PyQt6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QFontMetrics,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QPolygonF,
    QRadialGradient,
)
from PyQt6.QtWidgets import QCheckBox, QFrame, QLabel, QSizePolicy, QVBoxLayout, QWidget


# ---------------------------------------------------------------------------
# Zentrale Farbpaletten (Obsidian & Saphirblau Dunkel / Porzellan & Saphir Hell)
# ---------------------------------------------------------------------------
THEME_PALETTES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#0B0F17",
        "sidebar": "#0E131F",
        "nav_sel": "#172133",
        "card": "#111827",
        "card_alt": "#0F1623",
        "card_hover": "#162032",
        "control": "#1B2436",
        "control_hover": "#253147",
        "control_pressed": "#131B2A",
        "border": "#1E293B",
        "border_strong": "#334155",
        "text": "#F1F5F9",
        "text_sec": "#94A3B8",
        "text_muted": "#64748B",
        "accent": "#3B82F6",
        "accent_hover": "#60A5FA",
        "accent_fg": "#FFFFFF",
        "accent_soft": "#172554",
        "cta": "#3B82F6",
        "cta_hover": "#2563EB",
        "cyan": "#38BDF8",
        "ok": "#10B981",
        "warn": "#F59E0B",
        "danger": "#EF4444",
        "table_sel": "#1E293B",
        "table_sel_fg": "#FFFFFF",
        "header_bg": "#0F1623",
        "gauge_track": "#1E293B",
        "hero_top": "#141E33",
        "hero_bot": "#0F172A",
        "hero_bd": "#24344F",
        "badge_nvidia_bg": "#132A1C",
        "badge_nvidia_fg": "#6EE7B7",
        "badge_nvidia_bd": "#22543D",
        "badge_amd_bg": "#2D161A",
        "badge_amd_fg": "#FCA5A5",
        "badge_amd_bd": "#7F1D1D",
        "badge_intel_bg": "#0F253E",
        "badge_intel_fg": "#60A5FA",
        "badge_intel_bd": "#1D4ED8",
        "badge_ms_bg": "#13233F",
        "badge_ms_fg": "#7DD3FC",
        "badge_ms_bd": "#1E40AF",
        "badge_whql_bg": "#0E2922",
        "badge_whql_fg": "#34D399",
        "badge_whql_bd": "#065F46",
        "badge_blocked_bg": "#2D161A",
        "badge_blocked_fg": "#FCA5A5",
        "badge_blocked_bd": "#991B1B",
        "badge_warn_bg": "#2B2010",
        "badge_warn_fg": "#FBBF24",
        "badge_warn_bd": "#92400E",
    },
    "light": {
        "bg": "#F4F7FB",
        "sidebar": "#EBF0F7",
        "nav_sel": "#FFFFFF",
        "card": "#FFFFFF",
        "card_alt": "#F8FAFC",
        "card_hover": "#F1F5F9",
        "control": "#E6ECF5",
        "control_hover": "#D8E1EE",
        "control_pressed": "#CBD5E1",
        "border": "#DCE3EE",
        "border_strong": "#BFCAD9",
        "text": "#0F172A",
        "text_sec": "#475569",
        "text_muted": "#64748B",
        "accent": "#2563EB",
        "accent_hover": "#1D4ED8",
        "accent_fg": "#FFFFFF",
        "accent_soft": "#DBEAFE",
        "cta": "#2563EB",
        "cta_hover": "#1D4ED8",
        "cyan": "#0284C7",
        "ok": "#059669",
        "warn": "#D97706",
        "danger": "#DC2626",
        "table_sel": "#DBEAFE",
        "table_sel_fg": "#0F172A",
        "header_bg": "#F1F5F9",
        "gauge_track": "#DCE3EE",
        "hero_top": "#FFFFFF",
        "hero_bot": "#EEF4FF",
        "hero_bd": "#CBD8EE",
        "badge_nvidia_bg": "#E9F7DF",
        "badge_nvidia_fg": "#2B6A0A",
        "badge_nvidia_bd": "#A3D977",
        "badge_amd_bg": "#FDECEC",
        "badge_amd_fg": "#B91C1C",
        "badge_amd_bd": "#F5A6A6",
        "badge_intel_bg": "#E6F2FF",
        "badge_intel_fg": "#005A9E",
        "badge_intel_bd": "#60A5FA",
        "badge_ms_bg": "#E6F3FF",
        "badge_ms_fg": "#0369A1",
        "badge_ms_bd": "#93C5FD",
        "badge_whql_bg": "#E6F9EE",
        "badge_whql_fg": "#15803D",
        "badge_whql_bd": "#86EFAC",
        "badge_blocked_bg": "#FEECEB",
        "badge_blocked_fg": "#B91C1C",
        "badge_blocked_bd": "#F5A5A5",
        "badge_warn_bg": "#FEF5E1",
        "badge_warn_fg": "#B45309",
        "badge_warn_bd": "#FCD34D",
    },
}


def _ensure_check_icon_url() -> str:
    """Erzeugt ein winziges 16x16-Häkchen-PNG im Temp-Ordner (ohne _internal/Daten zu beschreiben)."""
    try:
        base = Path(tempfile.gettempdir())
        out = base / "treibwerk_ui_check_16.png"
        if not out.is_file():
            w, h = 16, 16
            pixels = bytearray(w * h * 4)
            pts = (
                (3, 8), (4, 9), (5, 10), (6, 11),
                (7, 10), (8, 9), (9, 8), (10, 7), (11, 6), (12, 5), (13, 4),
            )
            for px, py in pts:
                for dy in (0, 1):
                    y = py + dy
                    if 0 <= px < w and 0 <= y < h:
                        idx = (y * w + px) * 4
                        pixels[idx:idx + 4] = b"\xff\xff\xff\xff"
            raw = b"".join(b"\x00" + bytes(pixels[y * w * 4:(y + 1) * w * 4]) for y in range(h))

            def _chunk(tag: bytes, data: bytes) -> bytes:
                return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

            ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
            png = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")
            out.write_bytes(png)
        return out.as_posix()
    except Exception:
        return ""


def format_tooltip(text: str | list[str] | tuple[str, ...], width: int = 62) -> str:
    """Bricht lange Tooltip-Zeilen sauber um, damit Pop-Anzeigen nie über den Fensterrand ragen."""
    raw_lines = list(text) if isinstance(text, (list, tuple)) else str(text or "").splitlines()
    wrapped: list[str] = []
    for line in raw_lines:
        clean = line.strip()
        if not clean:
            continue
        wrapped.append(
            textwrap.fill(
                clean,
                width=width,
                break_long_words=True,
                break_on_hyphens=False,
            )
        )
    return "\n".join(wrapped)


def get_palette(mode: str = "dark") -> dict[str, str]:
    return THEME_PALETTES["light" if mode == "light" else "dark"]


def build_stylesheet(mode: str = "dark") -> str:
    """Erzeugt das moderne Windows-11-Fluent-Stylesheet (Obsidian & Saphirblau / Porzellan & Saphir)."""
    c = get_palette(mode)
    chk_url = _ensure_check_icon_url()
    chk_img_rule = f'image: url("{chk_url}");' if chk_url else ""
    cta_grad_top = "#3B82F6" if mode == "dark" else "#2563EB"
    cta_grad_bot = "#2563EB" if mode == "dark" else "#1D4ED8"
    cta_hover_top = "#60A5FA" if mode == "dark" else "#3B82F6"
    cta_hover_bot = "#3B82F6" if mode == "dark" else "#2563EB"
    return f"""
QMainWindow, QDialog {{
    background-color: {c['bg']};
    color: {c['text']};
    font-family: "Segoe UI", sans-serif;
    font-size: 13px;
}}

QWidget {{
    color: {c['text']};
    font-family: "Segoe UI", sans-serif;
}}

QToolTip {{
    background-color: {c['card']};
    color: {c['text']};
    border: 1px solid {c['border_strong']};
    border-radius: 8px;
    padding: 8px 10px;
    font-size: 12px;
    max-width: 440px;
}}

QMenu {{
    background-color: {c['card']};
    color: {c['text']};
    border: 1px solid {c['border_strong']};
    border-radius: 8px;
    padding: 6px;
    font-size: 12px;
}}

QMenu::item {{
    background-color: transparent;
    color: {c['text']};
    padding: 7px 14px;
    border-radius: 6px;
    margin: 1px 0px;
}}

QMenu::item:selected {{
    background-color: {c['table_sel']};
    color: {c['accent_hover']};
}}

QMenu::item:disabled {{
    color: {c['text_muted']};
}}

QMenu::separator {{
    height: 1px;
    background-color: {c['border']};
    margin: 5px 8px;
}}

QScrollArea, QScrollArea > QWidget > QWidget, QWidget#ScrollContent {{
    background-color: {c['bg']};
    border: none;
}}

/* Sidebar */
QFrame#Sidebar {{
    background-color: {c['sidebar']};
    border-right: 1px solid {c['border']};
}}

QFrame#SidebarDivider {{
    background-color: {c['border']};
    max-height: 1px;
    min-height: 1px;
    border: none;
}}

QListWidget#NavList {{
    background-color: transparent;
    border: none;
    outline: none;
    padding: 0px;
}}

QListWidget#NavList::item {{
    color: {c['text_sec']};
    padding: 0px;
    margin: 2px 10px;
    border-radius: 8px;
    border: 1px solid transparent;
    border-left: 3px solid transparent;
}}

QListWidget#NavList::item:hover {{
    background-color: {c['card_hover']};
    color: {c['text']};
}}

QListWidget#NavList::item:selected {{
    background-color: {c['nav_sel']};
    border: 1px solid {c['border']};
    border-left: 3px solid {c['accent']};
    border-radius: 8px;
    color: {c['text']};
}}

/* Hero-Cockpit & Schnellkacheln */
QFrame#HeroCard {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 {c['hero_top']}, stop:1 {c['hero_bot']});
    border: 1px solid {c['hero_bd']};
    border-radius: 14px;
}}

QFrame#QuickTile {{
    background-color: {c['card']};
    border: 1px solid {c['border']};
    border-radius: 10px;
}}

QFrame#QuickTile:hover {{
    background-color: {c['card_hover']};
    border: 1px solid {c['accent']};
}}

/* Treiber-Karten */
QFrame#DriverCard {{
    background-color: {c['card']};
    border: 1px solid {c['border']};
    border-radius: 9px;
}}

QFrame#DriverCard:hover {{
    background-color: {c['card_hover']};
    border: 1px solid {c['border_strong']};
}}

/* Tools-Kacheln */
QFrame#ToolTile {{
    background-color: {c['card']};
    border: 1px solid {c['border']};
    border-radius: 10px;
}}

QFrame#ToolTile:hover {{
    background-color: {c['card_hover']};
    border: 1px solid {c['accent']};
}}

/* Karten & Hinweis-Panels */
QFrame#Card, QFrame#StatCard {{
    background-color: {c['card']};
    border: 1px solid {c['border']};
    border-radius: 10px;
}}

QFrame#BannerSafe {{
    background-color: {c['card']};
    border: 1px solid {c['border']};
    border-left: 3px solid {c['ok']};
    border-radius: 10px;
}}

QFrame#BannerWarn {{
    background-color: {c['card']};
    border: 1px solid {c['border']};
    border-left: 3px solid {c['warn']};
    border-radius: 10px;
}}

QFrame#BannerDanger {{
    background-color: {c['card']};
    border: 1px solid {c['border']};
    border-left: 3px solid {c['danger']};
    border-radius: 10px;
}}

QFrame#BannerInfo {{
    background-color: {c['card']};
    border: 1px solid {c['border']};
    border-left: 3px solid {c['accent']};
    border-radius: 10px;
}}

QFrame#SidebarNote {{
    background-color: {c['card_alt']};
    border: 1px solid {c['border']};
    border-radius: 8px;
}}

QLabel[role="title"] {{
    font-size: 19px;
    font-weight: 700;
    color: {c['text']};
}}

QLabel[role="subtitle"] {{
    font-size: 12px;
    color: {c['text_sec']};
}}

QLabel[role="section"] {{
    font-size: 13px;
    font-weight: 700;
    color: {c['text']};
}}

QLabel[role="muted"] {{
    font-size: 12px;
    color: {c['text_sec']};
}}

QLabel[role="accent_link"] {{
    color: {c['cyan']};
    font-weight: 600;
    font-size: 12px;
}}

QLabel[role="size_accent"] {{
    color: {c['cyan']};
    font-weight: 700;
    font-size: 13px;
}}

QLabel[role="chip"] {{
    background-color: {c['control']};
    color: {c['text_sec']};
    border: 1px solid {c['border']};
    border-radius: 6px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
}}

QLabel[role="chip_accent"] {{
    background-color: {c['accent_soft']};
    color: {c['cyan']};
    border: 1px solid {c['accent']};
    border-radius: 6px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 700;
}}

QLabel[badge="nav_count"] {{
    background-color: {c['control']};
    color: {c['text_sec']};
    border: 1px solid {c['border']};
    border-radius: 9px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="nav_count_alert"] {{
    background-color: {c['accent_soft']};
    color: {c['cyan']};
    border: 1px solid {c['accent']};
    border-radius: 9px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="nvidia"] {{
    background-color: {c['badge_nvidia_bg']};
    color: {c['badge_nvidia_fg']};
    border: 1px solid {c['badge_nvidia_bd']};
    border-radius: 5px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="amd"] {{
    background-color: {c['badge_amd_bg']};
    color: {c['badge_amd_fg']};
    border: 1px solid {c['badge_amd_bd']};
    border-radius: 5px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="intel"] {{
    background-color: {c['badge_intel_bg']};
    color: {c['badge_intel_fg']};
    border: 1px solid {c['badge_intel_bd']};
    border-radius: 5px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="ms"] {{
    background-color: {c['badge_ms_bg']};
    color: {c['badge_ms_fg']};
    border: 1px solid {c['badge_ms_bd']};
    border-radius: 5px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="whql"] {{
    background-color: {c['badge_whql_bg']};
    color: {c['badge_whql_fg']};
    border: 1px solid {c['badge_whql_bd']};
    border-radius: 5px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="blocked"] {{
    background-color: {c['badge_blocked_bg']};
    color: {c['badge_blocked_fg']};
    border: 1px solid {c['badge_blocked_bd']};
    border-radius: 5px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="warn"] {{
    background-color: {c['badge_warn_bg']};
    color: {c['badge_warn_fg']};
    border: 1px solid {c['badge_warn_bd']};
    border-radius: 5px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="muted"] {{
    background-color: {c['control']};
    color: {c['text_sec']};
    border: 1px solid {c['border_strong']};
    border-radius: 5px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QLabel[badge="accent"] {{
    background-color: {c['accent_soft']};
    color: {c['cyan']};
    border: 1px solid {c['accent']};
    border-radius: 5px;
    padding: 1px 7px;
    font-size: 10px;
    font-weight: 700;
}}

QGroupBox {{
    background-color: {c['card']};
    border: 1px solid {c['border']};
    border-radius: 10px;
    margin-top: 12px;
    padding-top: 12px;
    font-weight: 600;
    color: {c['text']};
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    color: {c['text_sec']};
}}

/* Buttons */
QPushButton {{
    background-color: {c['control']};
    color: {c['text']};
    border: 1px solid {c['border_strong']};
    border-radius: 7px;
    padding: 7px 14px;
    font-weight: 600;
}}

QPushButton:hover {{
    background-color: {c['control_hover']};
    border-color: {c['border_strong']};
}}

QPushButton:pressed {{
    background-color: {c['control_pressed']};
}}

QPushButton:disabled {{
    background-color: {c['card_alt']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[variant="primary"] {{
    background-color: {c['accent']};
    color: {c['accent_fg']};
    border: 1px solid {c['accent']};
}}

QPushButton[variant="primary"]:hover {{
    background-color: {c['accent_hover']};
    border-color: {c['accent_hover']};
}}

QPushButton[variant="primary"]:disabled {{
    background-color: {c['control']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[variant="success"] {{
    background-color: {c['control']};
    color: {c['text']};
    border: 1px solid {c['ok']};
}}

QPushButton[variant="success"]:hover {{
    background-color: {c['control_hover']};
}}

QPushButton[variant="success"]:disabled {{
    background-color: {c['card_alt']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[variant="warning"] {{
    background-color: {c['control']};
    color: {c['text']};
    border: 1px solid {c['warn']};
}}

QPushButton[variant="warning"]:hover {{
    background-color: {c['control_hover']};
}}

QPushButton[variant="warning"]:disabled {{
    background-color: {c['card_alt']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[variant="danger"] {{
    background-color: {c['control']};
    color: {c['danger']};
    border: 1px solid {c['danger']};
}}

QPushButton[variant="danger"]:hover {{
    background-color: {c['control_hover']};
}}

QPushButton[variant="danger"]:disabled {{
    background-color: {c['card_alt']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[variant="cta"] {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 {cta_grad_top}, stop:1 {cta_grad_bot});
    color: #FFFFFF;
    border: 1px solid {c['accent']};
    border-radius: 8px;
    padding: 8px 20px;
    font-weight: 700;
    font-size: 13px;
}}

QPushButton[variant="cta"]:hover {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 {cta_hover_top}, stop:1 {cta_hover_bot});
    border-color: {c['accent_hover']};
}}

QPushButton[variant="cta"]:disabled {{
    background: none;
    background-color: {c['control']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[variant="danger_cta"] {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #EF4444, stop:1 #DC2626);
    color: #FFFFFF;
    border: 1px solid #EF4444;
    border-radius: 8px;
    padding: 8px 18px;
    font-weight: 700;
    font-size: 13px;
}}

QPushButton[variant="danger_cta"]:hover {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #F87171, stop:1 #EF4444);
    border-color: #F87171;
}}

QPushButton[variant="danger_cta"]:disabled {{
    background: none;
    background-color: {c['control']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[variant="card_action"] {{
    background-color: {c['control']};
    color: {c['text']};
    border: 1px solid {c['border_strong']};
    border-radius: 6px;
    padding: 5px 12px;
    font-weight: 600;
}}

QPushButton[variant="card_action"]:hover {{
    background-color: {c['accent']};
    color: #FFFFFF;
    border-color: {c['accent']};
}}

QPushButton[variant="card_menu"] {{
    background-color: {c['control']};
    color: {c['text_sec']};
    border: 1px solid {c['border_strong']};
    border-radius: 6px;
    padding: 5px 0px;
    font-weight: 700;
}}

QPushButton[variant="card_menu"]:hover {{
    background-color: {c['control_hover']};
    color: {c['text']};
}}

QPushButton[variant="split_main"] {{
    background-color: {c['cta']};
    color: #FFFFFF;
    border: none;
    border-top-left-radius: 7px;
    border-bottom-left-radius: 7px;
    border-top-right-radius: 0px;
    border-bottom-right-radius: 0px;
    padding: 8px 18px;
    font-weight: 600;
    font-size: 13px;
}}

QPushButton[variant="split_main"]:hover {{
    background-color: {c['cta_hover']};
}}

QPushButton[variant="split_main"]:disabled {{
    background-color: {c['control']};
    color: {c['text_muted']};
}}

QPushButton[variant="split_arrow"] {{
    background-color: {c['cta']};
    color: #FFFFFF;
    border: none;
    border-left: 1px solid rgba(255, 255, 255, 0.25);
    border-top-left-radius: 0px;
    border-bottom-left-radius: 0px;
    border-top-right-radius: 7px;
    border-bottom-right-radius: 7px;
    padding: 8px 0px;
    font-weight: 700;
    font-size: 12px;
}}

QPushButton[variant="split_arrow"]:hover {{
    background-color: {c['cta_hover']};
}}

QPushButton[variant="split_arrow"]:disabled {{
    background-color: {c['control']};
    color: {c['text_muted']};
    border-left: 1px solid {c['border']};
}}

QPushButton[variant="driver_upd"] {{
    background-color: {c['control']};
    color: {c['text']};
    border: 1px solid {c['border_strong']};
    border-radius: 6px;
    padding: 4px 10px;
    font-weight: 600;
}}

QPushButton[variant="driver_upd"]:hover {{
    background-color: {c['accent']};
    color: #FFFFFF;
    border-color: {c['accent']};
}}

QPushButton[variant="driver_upd"]:disabled {{
    background-color: {c['card_alt']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[variant="dots"] {{
    background-color: {c['control']};
    color: {c['text']};
    border: 1px solid {c['border_strong']};
    border-radius: 7px;
    padding: 0px;
    font-weight: 700;
    font-size: 13px;
}}

QPushButton[variant="dots"]:hover {{
    background-color: {c['control_hover']};
    border-color: {c['accent']};
    color: {c['accent_hover']};
}}

QPushButton[variant="dots"]:pressed {{
    background-color: {c['control_pressed']};
}}

QPushButton[variant="dots"]:disabled {{
    background-color: {c['card_alt']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[variant="ghost"] {{
    background-color: transparent;
    border: none;
    color: {c['text_sec']};
    padding: 4px 8px;
}}

QPushButton[variant="ghost"]:hover {{
    background-color: {c['card_hover']};
    color: {c['text']};
    border-radius: 6px;
}}

QPushButton[variant="ghost"]:disabled {{
    background-color: transparent;
    color: {c['text_muted']};
}}

QPushButton[variant="sidebar_util"] {{
    background-color: transparent;
    border: 1px solid transparent;
    color: {c['text_sec']};
    border-radius: 7px;
    padding: 7px 10px;
    text-align: left;
    font-size: 12px;
    font-weight: 600;
}}

QPushButton[variant="sidebar_util"]:hover {{
    background-color: {c['card_hover']};
    border-color: {c['border']};
    color: {c['text']};
}}

QRadioButton {{
    spacing: 8px;
    color: {c['text']};
}}

QRadioButton::indicator {{
    width: 16px;
    height: 16px;
    border-radius: 8px;
    border: 2px solid {c['border_strong']};
    background-color: {c['card_alt']};
}}

QRadioButton::indicator:checked {{
    border: 5px solid {c['accent']};
    background-color: #FFFFFF;
}}

/* Eingabefelder */
QLineEdit, QComboBox, QTextEdit, QPlainTextEdit {{
    background-color: {c['card_alt']};
    color: {c['text']};
    border: 1px solid {c['border_strong']};
    border-radius: 7px;
    padding: 6px 10px;
    selection-background-color: {c['accent']};
    selection-color: {c['accent_fg']};
}}

QLineEdit:focus, QComboBox:focus, QTextEdit:focus, QPlainTextEdit:focus {{
    border-color: {c['accent']};
}}

QComboBox::drop-down {{
    border: none;
    width: 24px;
}}

QComboBox QAbstractItemView {{
    background-color: {c['card']};
    color: {c['text']};
    border: 1px solid {c['border_strong']};
    selection-background-color: {c['table_sel']};
    selection-color: {c['table_sel_fg']};
}}

/* Tabellen */
QTableWidget, QTreeWidget {{
    background-color: {c['card']};
    alternate-background-color: {c['card_alt']};
    color: {c['text']};
    gridline-color: {c['border']};
    border: 1px solid {c['border']};
    border-radius: 8px;
    selection-background-color: {c['table_sel']};
    selection-color: {c['table_sel_fg']};
}}

QTableWidget::item, QTreeWidget::item {{
    padding: 6px 8px;
}}

QHeaderView::section {{
    background-color: {c['header_bg']};
    color: {c['text_sec']};
    border: none;
    border-bottom: 1px solid {c['border']};
    border-right: 1px solid {c['border']};
    padding: 7px 10px;
    font-weight: 600;
    font-size: 12px;
}}

QTableCornerButton::section {{
    background-color: {c['header_bg']};
    border: none;
    border-bottom: 1px solid {c['border']};
}}

/* Listen */
QListWidget {{
    background-color: {c['card_alt']};
    border: 1px solid {c['border']};
    border-radius: 8px;
    padding: 4px;
}}

/* Tabs */
QTabWidget::pane {{
    border: 1px solid {c['border']};
    border-radius: 8px;
    background-color: {c['card']};
    top: -1px;
}}

QTabBar::tab {{
    background-color: {c['card_alt']};
    color: {c['text_sec']};
    border: 1px solid {c['border']};
    border-bottom: none;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    padding: 8px 16px;
    margin-right: 3px;
    font-weight: 600;
}}

QTabBar::tab:selected {{
    background-color: {c['card']};
    color: {c['text']};
    border-color: {c['border_strong']};
}}

QTabBar::tab:hover:!selected {{
    color: {c['text']};
}}

/* Fortschrittsbalken */
QProgressBar {{
    background-color: {c['control']};
    border: 1px solid {c['border']};
    border-radius: 6px;
    height: 12px;
    text-align: center;
    color: {c['text']};
    font-size: 11px;
}}

QProgressBar::chunk {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {c['cyan']}, stop:1 {c['accent']});
    border-radius: 5px;
}}

/* CheckBox */
QCheckBox {{
    spacing: 7px;
    color: {c['text']};
}}

QCheckBox::indicator {{
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid {c['border_strong']};
    background-color: transparent;
}}

QCheckBox::indicator:checked {{
    background-color: {c['accent']};
    border-color: {c['accent']};
    {chk_img_rule}
}}

QCheckBox::indicator:disabled {{
    border-color: {c['border']};
    background-color: {c['card_alt']};
}}

QCheckBox::indicator:checked:disabled {{
    background-color: {c['border_strong']};
    border-color: {c['border_strong']};
    {chk_img_rule}
}}

QTableWidget::indicator {{
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid {c['border_strong']};
    background-color: transparent;
}}

QTableWidget::indicator:checked {{
    background-color: {c['accent']};
    border-color: {c['accent']};
    {chk_img_rule}
}}

/* Scrollbars (ohne Win32-Schachbrettmuster, schlankes Fluent-Design) */
QScrollBar:vertical {{
    background: transparent;
    border: none;
    width: 10px;
    margin: 4px 2px 4px 2px;
}}

QScrollBar::handle:vertical {{
    background-color: {c['border_strong']};
    border-radius: 3px;
    min-height: 32px;
}}

QScrollBar::handle:vertical:hover {{
    background-color: {c['accent']};
}}

QScrollBar::handle:vertical:pressed {{
    background-color: {c['accent_hover']};
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
    width: 0px;
    border: none;
    background: none;
}}

QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    background: transparent;
    border: none;
}}

QScrollBar:horizontal {{
    background: transparent;
    border: none;
    height: 10px;
    margin: 2px 4px 2px 4px;
}}

QScrollBar::handle:horizontal {{
    background-color: {c['border_strong']};
    border-radius: 3px;
    min-width: 32px;
}}

QScrollBar::handle:horizontal:hover {{
    background-color: {c['accent']};
}}

QScrollBar::handle:horizontal:pressed {{
    background-color: {c['accent_hover']};
}}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0px;
    height: 0px;
    border: none;
    background: none;
}}

QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
    background: transparent;
    border: none;
}}

QAbstractScrollArea::corner {{
    background: transparent;
    border: none;
}}

QStatusBar {{
    background-color: {c['sidebar']};
    border-top: 1px solid {c['border']};
    color: {c['text_sec']};
}}
"""


# Rückwärtskompatibilität für Imports/Tests
DARK_STYLESHEET = build_stylesheet("dark")
LIGHT_STYLESHEET = build_stylesheet("light")


def _hex_to_colorref(hex_color: str) -> int:
    """Konvertiert '#RRGGBB' in Win32 COLORREF (0x00BBGGRR)."""
    h = (hex_color or "#000000").strip().lstrip("#")
    if len(h) != 6:
        return 0
    r = int(h[0:2], 16)
    g = int(h[2:4], 16)
    b = int(h[4:6], 16)
    return (b << 16) | (g << 8) | r


def apply_windows_titlebar_theme(
    widget: QWidget,
    mode: str = "dark",
    *,
    use_bg_color: bool = False,
) -> None:
    """Färbt die native Windows-11-DWM-Titelleiste nahtlos passend zum Design ein."""
    if sys.platform != "win32" or os.environ.get("QT_QPA_PLATFORM") == "offscreen":
        return
    try:
        hwnd = int(widget.winId())
        if not hwnd:
            return
        dwmapi = ctypes.windll.dwmapi
        pal = get_palette(mode)
        dark_val = ctypes.c_int(0 if mode == "light" else 1)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE
            try:
                dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(dark_val), ctypes.sizeof(dark_val))
            except Exception:
                pass
        caption_hex = pal["bg"] if use_bg_color else pal["sidebar"]
        for attr, hex_col in (
            (35, caption_hex),     # DWMWA_CAPTION_COLOR
            (36, pal["text"]),     # DWMWA_TEXT_COLOR
            (34, pal["border"]),   # DWMWA_BORDER_COLOR
        ):
            try:
                cref = ctypes.c_int(_hex_to_colorref(hex_col))
                dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(cref), ctypes.sizeof(cref))
            except Exception:
                pass
        try:
            corner = ctypes.c_int(2)  # DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND
            dwmapi.DwmSetWindowAttribute(hwnd, 33, ctypes.byref(corner), ctypes.sizeof(corner))
        except Exception:
            pass
    except Exception:
        pass


def create_app_icon(size: int = 128) -> QIcon:
    """Zeichnet das moderne Treibwerk-Icon: Obsidian-Squircle mit leuchtendem Saphir-Hardware-Kern."""
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    s = float(size)
    inset = s * 0.04
    radius = s * 0.24
    tile_rect = QRectF(inset, inset, s - 2 * inset, s - 2 * inset)

    # 1. Obsidian-Navy-Squircle mit feinem Saphir-Metallrahmen
    bg_grad = QLinearGradient(tile_rect.topLeft(), tile_rect.bottomRight())
    bg_grad.setColorAt(0.0, QColor("#18243E"))
    bg_grad.setColorAt(1.0, QColor("#0B1120"))

    bd_grad = QLinearGradient(tile_rect.topLeft(), tile_rect.bottomRight())
    bd_grad.setColorAt(0.0, QColor("#93C5FD"))
    bd_grad.setColorAt(0.5, QColor("#3B82F6"))
    bd_grad.setColorAt(1.0, QColor("#1E293B"))

    p.setBrush(QBrush(bg_grad))
    p.setPen(QPen(QBrush(bd_grad), max(1.5, s * 0.025)))
    p.drawRoundedRect(tile_rect, radius, radius)

    # 2. Weicher zentraler Saphir-Ambient-Glow
    glow = QRadialGradient(QPointF(s * 0.50, s * 0.50), s * 0.38)
    glow.setColorAt(0.0, QColor(56, 189, 248, 82))
    glow.setColorAt(0.6, QColor(59, 130, 246, 26))
    glow.setColorAt(1.0, QColor(11, 17, 32, 0))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(glow))
    p.drawRoundedRect(tile_rect, radius, radius)

    # 3. 3 Saphir-Leiterbahn-Pins je Seite
    pin_pen = QPen(QColor("#60A5FA"), max(1.4, s * 0.036), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    p.setPen(pin_pen)
    for frac in (0.37, 0.50, 0.63):
        pos = s * frac
        p.drawLine(QPointF(pos, s * 0.16), QPointF(pos, s * 0.25))
        p.drawLine(QPointF(pos, s * 0.75), QPointF(pos, s * 0.84))
        p.drawLine(QPointF(s * 0.16, pos), QPointF(s * 0.25, pos))
        p.drawLine(QPointF(s * 0.75, pos), QPointF(s * 0.84, pos))

    # 4. Abgeschrägtes Prozessor-Gehäuse
    chip_rect = QRectF(s * 0.26, s * 0.26, s * 0.48, s * 0.48)
    p.setBrush(QColor("#0C1425"))
    p.setPen(QPen(QColor("#38BDF8"), max(1.4, s * 0.024)))
    p.drawRoundedRect(chip_rect, s * 0.10, s * 0.10)

    # 5. Leuchtender Saphir-Kristallkern (Diamant-Facette + Glanzlicht)
    cx, cy = s * 0.50, s * 0.50
    r_core = s * 0.155
    crystal = QPolygonF([
        QPointF(cx, cy - r_core),
        QPointF(cx + r_core, cy),
        QPointF(cx, cy + r_core),
        QPointF(cx - r_core, cy),
    ])
    c_grad = QLinearGradient(cx - r_core, cy - r_core, cx + r_core, cy + r_core)
    c_grad.setColorAt(0.0, QColor("#7DD3FC"))
    c_grad.setColorAt(0.5, QColor("#3B82F6"))
    c_grad.setColorAt(1.0, QColor("#1D4ED8"))
    p.setPen(QPen(QColor("#BAE6FD"), max(1.0, s * 0.016)))
    p.setBrush(QBrush(c_grad))
    p.drawPolygon(crystal)

    # Oberes linkes Glanz-Dreieck
    facet = QPolygonF([
        QPointF(cx, cy - r_core),
        QPointF(cx, cy),
        QPointF(cx - r_core, cy),
    ])
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(255, 255, 255, 145))
    p.drawPolygon(facet)

    p.end()
    return QIcon(pix)


def save_app_icon_ico(output_path: Path) -> Path:
    """Schreibt eine echte Multi-Resolution-Windows-ICO (16..256 px PNG-komprimiert)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sizes = (16, 24, 32, 48, 64, 128, 256)
    frames: list[tuple[int, bytes]] = []
    for sz in sizes:
        pix = create_app_icon(sz).pixmap(sz, sz)
        buf = QBuffer()
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        pix.save(buf, "PNG")
        frames.append((sz, bytes(buf.data())))
        buf.close()

    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries = bytearray()
    payload = bytearray()
    for sz, png_bytes in frames:
        w_byte = 0 if sz >= 256 else sz
        h_byte = 0 if sz >= 256 else sz
        entries.extend(struct.pack("<BBBBHHII", w_byte, h_byte, 0, 0, 1, 32, len(png_bytes), offset))
        payload.extend(png_bytes)
        offset += len(png_bytes)

    output_path.write_bytes(bytes(header) + bytes(entries) + bytes(payload))
    return output_path


@functools.lru_cache(maxsize=96)
def create_status_circle_pixmap(kind: str, size: int = 40) -> QPixmap:
    """Zeichnet ein modernes Status-Emblem mit weichem Halo und präzisem Vektorsymbol."""
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    if kind == "outdated":
        halo = QColor(245, 158, 11, 52)
        c1, c2 = QColor("#FBBF24"), QColor("#D97706")
    elif kind == "ok":
        halo = QColor(16, 185, 129, 52)
        c1, c2 = QColor("#34D399"), QColor("#059669")
    else:
        halo = QColor(59, 130, 246, 52)
        c1, c2 = QColor("#60A5FA"), QColor("#2563EB")

    outer = QRectF(1, 1, size - 2, size - 2)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(halo)
    p.drawEllipse(outer)

    inset = size * 0.14
    inner = QRectF(inset, inset, size - 2 * inset, size - 2 * inset)
    grad = QLinearGradient(inner.topLeft(), inner.bottomRight())
    grad.setColorAt(0.0, c1)
    grad.setColorAt(1.0, c2)
    p.setBrush(QBrush(grad))
    p.drawEllipse(inner)

    s = float(size)
    pen = QPen(QColor("#FFFFFF"), max(2.0, s * 0.075), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    if kind == "outdated":
        p.drawLine(QPointF(s * 0.50, s * 0.34), QPointF(s * 0.50, s * 0.53))
        p.drawPoint(QPointF(s * 0.50, s * 0.65))
    elif kind == "ok":
        p.drawLine(QPointF(s * 0.35, s * 0.52), QPointF(s * 0.46, s * 0.63))
        p.drawLine(QPointF(s * 0.46, s * 0.63), QPointF(s * 0.66, s * 0.39))
    else:
        p.setBrush(QColor("#FFFFFF"))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(s * 0.50, s * 0.50), s * 0.11, s * 0.11)

    p.end()
    return pix


@functools.lru_cache(maxsize=128)
def detect_icon_vendor(*texts: str) -> str:
    """Erkennt NVIDIA, AMD oder Intel anhand von Quelle, Anbieter oder Gerätename (ohne amd64-Fehltrigger)."""
    joined = " ".join(str(t or "").strip() for t in texts if str(t or "").strip())
    if not joined:
        return ""
    if re.search(r"\b(?:nvidia|geforce|quadro|rtx|gtx)\b", joined, re.IGNORECASE):
        return "nvidia"
    if re.search(r"\b(?:amd|advanced micro devices|radeon|ryzen|adrenalin)\b", joined, re.IGNORECASE):
        return "amd"
    if re.search(r"\b(?:intel|iris\s+xe|uhd\s+graphics|arc\s+(?:a|b|pro|\d))\b", joined, re.IGNORECASE):
        return "intel"
    return ""


@functools.lru_cache(maxsize=128)
def create_category_pixmap(class_name: str, size: int = 38, vendor: str = "") -> QPixmap:
    """Zeichnet ein klares Vektor-Icon (NVIDIA, AMD, GPU, Bluetooth, WLAN, Audio, System-Zahnrad, etc.)."""
    cls = (class_name or "").strip().lower()
    vend = (vendor or "").strip().lower()
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    s = float(size)
    bg_rect = QRectF(1.5, 1.5, s - 3.0, s - 3.0)

    def _rounded_bg(top_hex: str, bot_hex: str, radius: float = 9.0) -> None:
        g = QLinearGradient(bg_rect.topLeft(), bg_rect.bottomRight())
        g.setColorAt(0.0, QColor(top_hex))
        g.setColorAt(1.0, QColor(bot_hex))
        p.setPen(QPen(QColor(255, 255, 255, 42), 1.0))
        p.setBrush(QBrush(g))
        p.drawRoundedRect(bg_rect, radius, radius)

    white_pen = QPen(QColor("#FFFFFF"), max(1.6, s * 0.065), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)

    if vend == "nvidia":
        _rounded_bg("#76B900", "#4A7800")
        eye_pen = QPen(
            QColor("#FFFFFF"),
            max(1.7, s * 0.082),
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap,
            Qt.PenJoinStyle.RoundJoin,
        )
        p.setPen(eye_pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        # Äußerer NVIDIA-Augen-Bogen + innere Spirale
        spiral = QPainterPath()
        spiral.moveTo(s * 0.15, s * 0.50)
        spiral.cubicTo(s * 0.31, s * 0.24, s * 0.69, s * 0.24, s * 0.85, s * 0.50)
        spiral.cubicTo(s * 0.72, s * 0.72, s * 0.36, s * 0.76, s * 0.22, s * 0.56)
        spiral.cubicTo(s * 0.34, s * 0.36, s * 0.64, s * 0.36, s * 0.72, s * 0.52)
        spiral.cubicTo(s * 0.63, s * 0.64, s * 0.42, s * 0.64, s * 0.37, s * 0.52)
        spiral.cubicTo(s * 0.43, s * 0.44, s * 0.55, s * 0.45, s * 0.58, s * 0.51)
        p.drawPath(spiral)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FFFFFF"))
        p.drawEllipse(QPointF(s * 0.51, s * 0.51), max(1.4, s * 0.055), max(1.4, s * 0.055))

    elif vend == "amd":
        _rounded_bg("#E01E2B", "#8F111A")
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FFFFFF"))
        chevron = QPolygonF([
            QPointF(s * 0.21, s * 0.21),
            QPointF(s * 0.79, s * 0.21),
            QPointF(s * 0.79, s * 0.79),
            QPointF(s * 0.62, s * 0.62),
            QPointF(s * 0.62, s * 0.38),
            QPointF(s * 0.38, s * 0.38),
        ])
        notch = QPolygonF([
            QPointF(s * 0.21, s * 0.56),
            QPointF(s * 0.37, s * 0.40),
            QPointF(s * 0.37, s * 0.63),
            QPointF(s * 0.60, s * 0.63),
            QPointF(s * 0.44, s * 0.79),
            QPointF(s * 0.21, s * 0.79),
        ])
        p.drawPolygon(chevron)
        p.drawPolygon(notch)

    elif vend == "intel":
        _rounded_bg("#0071C5", "#004682")
        # Subtiler weißer Intel-Orbit-Bogen
        swoosh_pen = QPen(
            QColor(255, 255, 255, 195),
            max(1.3, s * 0.055),
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap,
        )
        p.setPen(swoosh_pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawArc(QRectF(s * 0.16, s * 0.24, s * 0.68, s * 0.56), -150 * 16, 115 * 16)
        # Geometrisches Intel-"i" (weißer Stamm + leuchtender Cyan-Punkt)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FFFFFF"))
        stem_w = max(2.8, s * 0.145)
        stem_x = s * 0.50 - stem_w / 2.0
        p.drawRoundedRect(QRectF(stem_x, s * 0.39, stem_w, s * 0.37), stem_w * 0.28, stem_w * 0.28)
        p.setBrush(QColor("#38BDF8"))
        dot_sz = max(2.8, s * 0.15)
        p.drawRoundedRect(QRectF(s * 0.50 - dot_sz / 2.0, s * 0.20, dot_sz, dot_sz), dot_sz * 0.25, dot_sz * 0.25)

    elif cls == "bluetooth":
        _rounded_bg("#3B82F6", "#1D4ED8", radius=s * 0.30)
        p.setPen(white_pen)
        cx, cy = s * 0.50, s * 0.50
        r = s * 0.27
        p.drawLine(QPointF(cx, cy - r), QPointF(cx, cy + r))
        p.drawLine(QPointF(cx, cy - r), QPointF(cx + r * 0.68, cy - r * 0.35))
        p.drawLine(QPointF(cx + r * 0.68, cy - r * 0.35), QPointF(cx - r * 0.58, cy + r * 0.40))
        p.drawLine(QPointF(cx, cy + r), QPointF(cx + r * 0.68, cy + r * 0.35))
        p.drawLine(QPointF(cx + r * 0.68, cy + r * 0.35), QPointF(cx - r * 0.58, cy - r * 0.40))

    elif cls == "display":
        _rounded_bg("#1E3A5F", "#0F172A")
        scr = QRectF(s * 0.15, s * 0.18, s * 0.70, s * 0.46)
        sg = QLinearGradient(scr.topLeft(), scr.bottomRight())
        sg.setColorAt(0.0, QColor("#38BDF8"))
        sg.setColorAt(0.55, QColor("#2563EB"))
        sg.setColorAt(1.0, QColor("#6366F1"))
        p.setPen(QPen(QColor("#BAE6FD"), 1.3))
        p.setBrush(QBrush(sg))
        p.drawRoundedRect(scr, 3.0, 3.0)
        p.setPen(QPen(QColor("#CBD5E1"), max(2.0, s * 0.08), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(s * 0.50, s * 0.66), QPointF(s * 0.50, s * 0.77))
        p.drawLine(QPointF(s * 0.33, s * 0.79), QPointF(s * 0.67, s * 0.79))

    elif cls == "net":
        _rounded_bg("#10B981", "#047857")
        p.setPen(white_pen)
        cx, cy = s * 0.50, s * 0.70
        for rad in (s * 0.44, s * 0.29, s * 0.14):
            arc_r = QRectF(cx - rad, cy - rad, rad * 2, rad * 2)
            p.drawArc(arc_r, 40 * 16, 100 * 16)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FFFFFF"))
        p.drawEllipse(QPointF(cx, cy + s * 0.04), s * 0.06, s * 0.06)

    elif cls in ("media", "audioendpoint"):
        _rounded_bg("#F59E0B", "#D97706")
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FFFFFF"))
        spk = QPainterPath()
        spk.moveTo(s * 0.22, s * 0.40)
        spk.lineTo(s * 0.36, s * 0.40)
        spk.lineTo(s * 0.54, s * 0.25)
        spk.lineTo(s * 0.54, s * 0.75)
        spk.lineTo(s * 0.36, s * 0.60)
        spk.lineTo(s * 0.22, s * 0.60)
        spk.closeSubpath()
        p.drawPath(spk)
        p.setPen(white_pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        for rad in (s * 0.14, s * 0.25):
            p.drawArc(QRectF(s * 0.54 - rad * 0.5, s * 0.50 - rad, rad * 1.5, rad * 2), -45 * 16, 90 * 16)

    elif cls in ("camera", "image"):
        _rounded_bg("#6366F1", "#4338CA")
        p.setPen(QPen(QColor("#E0E7FF"), 1.6))
        p.setBrush(QColor("#1E1B4B"))
        p.drawEllipse(QPointF(s * 0.50, s * 0.50), s * 0.27, s * 0.27)
        lg = QRadialGradient(QPointF(s * 0.45, s * 0.45), s * 0.18)
        lg.setColorAt(0.0, QColor("#38BDF8"))
        lg.setColorAt(1.0, QColor("#1E3A8A"))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(lg))
        p.drawEllipse(QPointF(s * 0.50, s * 0.50), s * 0.16, s * 0.16)
        p.setBrush(QColor("#FFFFFF"))
        p.drawEllipse(QPointF(s * 0.44, s * 0.44), s * 0.045, s * 0.045)

    elif cls == "battery":
        _rounded_bg("#22C55E", "#15803D")
        p.setPen(QPen(QColor("#FFFFFF"), 1.5))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(QRectF(s * 0.30, s * 0.24, s * 0.40, s * 0.56), 3.0, 3.0)
        p.setBrush(QColor("#FFFFFF"))
        p.drawRect(QRectF(s * 0.42, s * 0.17, s * 0.16, s * 0.07))
        p.setPen(Qt.PenStyle.NoPen)
        p.fillRect(QRectF(s * 0.35, s * 0.35, s * 0.30, s * 0.40), QColor("#BBF7D0"))

    elif cls == "biometric":
        _rounded_bg("#06B6D4", "#0E7490")
        p.setPen(white_pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        cx, cy = s * 0.50, s * 0.54
        for rad in (s * 0.28, s * 0.19, s * 0.10):
            p.drawArc(QRectF(cx - rad, cy - rad * 1.15, rad * 2, rad * 2.2), -20 * 16, 220 * 16)

    elif cls in ("usb", "usbdevice"):
        _rounded_bg("#0EA5E9", "#0369A1")
        p.setPen(white_pen)
        p.drawLine(QPointF(s * 0.50, s * 0.22), QPointF(s * 0.50, s * 0.78))
        p.drawLine(QPointF(s * 0.50, s * 0.55), QPointF(s * 0.32, s * 0.40))
        p.drawLine(QPointF(s * 0.50, s * 0.45), QPointF(s * 0.68, s * 0.34))
        p.setBrush(QColor("#FFFFFF"))
        p.drawEllipse(QPointF(s * 0.50, s * 0.22), s * 0.055, s * 0.055)
        p.drawEllipse(QPointF(s * 0.32, s * 0.38), s * 0.05, s * 0.05)
        p.drawRect(QRectF(s * 0.63, s * 0.29, s * 0.10, s * 0.10))

    elif cls in ("scsiadapter", "diskdrive", "hdc"):
        _rounded_bg("#6366F1", "#3730A3")
        p.setPen(QPen(QColor("#E0E7FF"), 1.4))
        p.setBrush(QColor("#1E1B4B"))
        p.drawRoundedRect(QRectF(s * 0.22, s * 0.26, s * 0.56, s * 0.48), 4.0, 4.0)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#34D399"))
        p.drawEllipse(QPointF(s * 0.66, s * 0.62), s * 0.055, s * 0.055)
        p.setBrush(QColor("#A5B4FC"))
        p.drawRect(QRectF(s * 0.29, s * 0.34, s * 0.34, s * 0.08))

    elif cls in ("hidclass", "keyboard", "mouse"):
        _rounded_bg("#14B8A6", "#0F766E")
        p.setPen(QPen(QColor("#FFFFFF"), 1.6))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(QRectF(s * 0.33, s * 0.20, s * 0.34, s * 0.60), s * 0.17, s * 0.17)
        p.drawLine(QPointF(s * 0.50, s * 0.29), QPointF(s * 0.50, s * 0.43))

    elif cls == "printer":
        _rounded_bg("#38BDF8", "#0284C7")
        p.setPen(QPen(QColor("#FFFFFF"), 1.5))
        p.setBrush(QColor("#E0F2FE"))
        p.drawRect(QRectF(s * 0.32, s * 0.20, s * 0.36, s * 0.18))
        p.setBrush(QColor("#FFFFFF"))
        p.drawRoundedRect(QRectF(s * 0.20, s * 0.36, s * 0.60, s * 0.28), 3.0, 3.0)
        p.drawRect(QRectF(s * 0.32, s * 0.56, s * 0.36, s * 0.22))

    else:
        # 8-Zahn-Hardware-/System-Zahnrad (klar vom Treibwerk-App-Icon unterscheidbar)
        _rounded_bg("#475569", "#1E293B")
        cx, cy = s * 0.50, s * 0.50
        tooth_r = s * 0.30
        tooth_pen = QPen(QColor("#E2E8F0"), max(2.2, s * 0.125), Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
        p.setPen(tooth_pen)
        for deg in (0, 45, 90, 135):
            rad = math.radians(deg)
            dx = math.cos(rad) * tooth_r
            dy = math.sin(rad) * tooth_r
            p.drawLine(QPointF(cx - dx, cy - dy), QPointF(cx + dx, cy + dy))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#E2E8F0"))
        p.drawEllipse(QPointF(cx, cy), s * 0.215, s * 0.215)
        p.setPen(QPen(QColor("#94A3B8"), max(0.9, s * 0.035)))
        p.setBrush(QColor("#1E293B"))
        p.drawEllipse(QPointF(cx, cy), s * 0.105, s * 0.105)

    p.end()
    return pix


def create_category_icon(class_name: str, size: int = 38, vendor: str = "") -> QIcon:
    return QIcon(create_category_pixmap(class_name, size=size, vendor=vendor))


def create_nav_icon(
    kind: str,
    active: bool = False,
    size: int = 20,
    dark_mode: bool = True,
) -> QIcon:
    """Zeichnet moderne Fluent-Navigationsicons (Saphirblau aktiv, Schiefer inaktiv)."""
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    s = float(size)
    if active:
        col = QColor("#38BDF8" if dark_mode else "#2563EB")
    else:
        col = QColor("#94A3B8" if dark_mode else "#64748B")

    pen = QPen(col, max(1.6, s * 0.085), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    if kind == "update":
        r = QRectF(s * 0.18, s * 0.18, s * 0.64, s * 0.64)
        p.drawArc(r, 35 * 16, 130 * 16)
        p.drawArc(r, 215 * 16, 130 * 16)
        # Pfeilspitzen
        p.drawLine(QPointF(s * 0.72, s * 0.24), QPointF(s * 0.80, s * 0.36))
        p.drawLine(QPointF(s * 0.72, s * 0.24), QPointF(s * 0.60, s * 0.28))
        p.drawLine(QPointF(s * 0.28, s * 0.76), QPointF(s * 0.20, s * 0.64))
        p.drawLine(QPointF(s * 0.28, s * 0.76), QPointF(s * 0.40, s * 0.72))
    elif kind == "clean":
        p.drawLine(QPointF(s * 0.22, s * 0.30), QPointF(s * 0.78, s * 0.30))
        p.drawLine(QPointF(s * 0.40, s * 0.19), QPointF(s * 0.60, s * 0.19))
        p.drawRoundedRect(QRectF(s * 0.28, s * 0.30, s * 0.44, s * 0.52), 2.5, 2.5)
        p.drawLine(QPointF(s * 0.42, s * 0.43), QPointF(s * 0.42, s * 0.70))
        p.drawLine(QPointF(s * 0.58, s * 0.43), QPointF(s * 0.58, s * 0.70))
    elif kind == "tools":
        # Drei präzise Regler-Linien
        for y_f, kx in ((0.30, 0.38), (0.50, 0.64), (0.70, 0.42)):
            y = s * y_f
            p.drawLine(QPointF(s * 0.18, y), QPointF(s * 0.82, y))
            p.setBrush(col)
            p.drawEllipse(QPointF(s * kx, y), s * 0.08, s * 0.08)
            p.setBrush(Qt.BrushStyle.NoBrush)
    elif kind == "settings":
        p.drawEllipse(QPointF(s * 0.50, s * 0.50), s * 0.16, s * 0.16)
        p.drawEllipse(QPointF(s * 0.50, s * 0.50), s * 0.32, s * 0.32)
    else:  # log
        p.drawRoundedRect(QRectF(s * 0.22, s * 0.16, s * 0.56, s * 0.68), 3.0, 3.0)
        p.drawLine(QPointF(s * 0.34, s * 0.36), QPointF(s * 0.66, s * 0.36))
        p.drawLine(QPointF(s * 0.34, s * 0.51), QPointF(s * 0.66, s * 0.51))
        p.drawLine(QPointF(s * 0.34, s * 0.66), QPointF(s * 0.54, s * 0.66))

    p.end()
    return QIcon(pix)


@functools.lru_cache(maxsize=96)
def create_whql_shield_pixmap(size: int = 18, color: str = "#60A5FA") -> QPixmap:
    """Zeichnet das kleine Schutzschild-mit-Häkchen-Icon neben jedem WHQL-Treiber."""
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    w, h = float(size), float(size)
    shield = QPainterPath()
    shield.moveTo(w * 0.50, h * 0.10)
    shield.lineTo(w * 0.84, h * 0.24)
    shield.quadTo(w * 0.84, h * 0.66, w * 0.50, h * 0.90)
    shield.quadTo(w * 0.16, h * 0.66, w * 0.16, h * 0.24)
    shield.closeSubpath()
    c = QColor(color)
    p.setPen(QPen(c, 1.4))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawPath(shield)
    p.setPen(QPen(c, 1.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.drawLine(QPointF(w * 0.35, h * 0.50), QPointF(w * 0.46, h * 0.62))
    p.drawLine(QPointF(w * 0.46, h * 0.62), QPointF(w * 0.67, h * 0.38))
    p.end()
    return pix


def create_tool_tile_pixmap(kind: str, size: int = 40, dark_mode: bool = True) -> QPixmap:
    """Zeichnet moderne abgerundete Saphir-Icon-Badges für die Werkzeuge."""
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    s = float(size)

    if kind == "amd_adrenalin":
        badge_bg = QColor(239, 68, 68, 30) if dark_mode else QColor("#FEE2E2")
        badge_bd = QColor(239, 68, 68, 95) if dark_mode else QColor("#FECACA")
    else:
        badge_bg = QColor(59, 130, 246, 30) if dark_mode else QColor("#E8F0FE")
        badge_bd = QColor(59, 130, 246, 85) if dark_mode else QColor("#BFDBFE")
    fg = QColor("#60A5FA" if dark_mode else "#2563EB")

    p.setPen(QPen(badge_bd, 1.1))
    p.setBrush(badge_bg)
    p.drawRoundedRect(QRectF(1.5, 1.5, s - 3.0, s - 3.0), s * 0.24, s * 0.24)

    pen = QPen(fg, max(1.6, s * 0.048), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    if kind == "backup":
        p.drawArc(QRectF(s * 0.27, s * 0.27, s * 0.46, s * 0.46), 40 * 16, 275 * 16)
        p.drawLine(QPointF(s * 0.27, s * 0.36), QPointF(s * 0.27, s * 0.50))
        p.drawLine(QPointF(s * 0.27, s * 0.50), QPointF(s * 0.40, s * 0.50))
        p.drawLine(QPointF(s * 0.50, s * 0.36), QPointF(s * 0.50, s * 0.52))
        p.drawLine(QPointF(s * 0.50, s * 0.52), QPointF(s * 0.62, s * 0.58))
    elif kind == "audio":
        spk = QPainterPath()
        spk.moveTo(s * 0.27, s * 0.43)
        spk.lineTo(s * 0.38, s * 0.43)
        spk.lineTo(s * 0.52, s * 0.30)
        spk.lineTo(s * 0.52, s * 0.70)
        spk.lineTo(s * 0.38, s * 0.57)
        spk.lineTo(s * 0.27, s * 0.57)
        spk.closeSubpath()
        p.drawPath(spk)
        p.drawArc(QRectF(s * 0.54, s * 0.38, s * 0.16, s * 0.24), -55 * 16, 110 * 16)
        p.drawArc(QRectF(s * 0.60, s * 0.31, s * 0.18, s * 0.38), -55 * 16, 110 * 16)
    elif kind == "device_err":
        p.drawRoundedRect(QRectF(s * 0.30, s * 0.26, s * 0.40, s * 0.48), 3.0, 3.0)
        p.drawLine(QPointF(s * 0.40, s * 0.38), QPointF(s * 0.60, s * 0.38))
        p.drawLine(QPointF(s * 0.50, s * 0.48), QPointF(s * 0.50, s * 0.60))
        p.drawPoint(QPointF(s * 0.50, s * 0.66))
    elif kind == "clean_invalid":
        p.drawLine(QPointF(s * 0.28, s * 0.34), QPointF(s * 0.72, s * 0.34))
        p.drawLine(QPointF(s * 0.42, s * 0.25), QPointF(s * 0.58, s * 0.25))
        p.drawRoundedRect(QRectF(s * 0.32, s * 0.34, s * 0.36, s * 0.40), 3.0, 3.0)
        p.drawLine(QPointF(s * 0.44, s * 0.45), QPointF(s * 0.44, s * 0.64))
        p.drawLine(QPointF(s * 0.56, s * 0.45), QPointF(s * 0.56, s * 0.64))
    elif kind == "network":
        p.drawRoundedRect(QRectF(s * 0.28, s * 0.30, s * 0.44, s * 0.40), 3.0, 3.0)
        p.drawRect(QRectF(s * 0.37, s * 0.38, s * 0.26, s * 0.20))
        p.drawLine(QPointF(s * 0.44, s * 0.58), QPointF(s * 0.44, s * 0.66))
        p.drawLine(QPointF(s * 0.56, s * 0.58), QPointF(s * 0.56, s * 0.66))
    elif kind == "resolution":
        p.drawRoundedRect(QRectF(s * 0.26, s * 0.30, s * 0.48, s * 0.34), 2.5, 2.5)
        p.drawLine(QPointF(s * 0.42, s * 0.64), QPointF(s * 0.42, s * 0.72))
        p.drawLine(QPointF(s * 0.58, s * 0.64), QPointF(s * 0.58, s * 0.72))
        p.drawLine(QPointF(s * 0.36, s * 0.72), QPointF(s * 0.64, s * 0.72))
        p.drawLine(QPointF(s * 0.34, s * 0.54), QPointF(s * 0.66, s * 0.38))
    elif kind == "game_dll":
        p.drawRoundedRect(QRectF(s * 0.25, s * 0.36, s * 0.50, s * 0.30), 8.0, 8.0)
        p.drawLine(QPointF(s * 0.36, s * 0.47), QPointF(s * 0.36, s * 0.55))
        p.drawLine(QPointF(s * 0.32, s * 0.51), QPointF(s * 0.40, s * 0.51))
        p.drawPoint(QPointF(s * 0.62, s * 0.48))
        p.drawPoint(QPointF(s * 0.66, s * 0.53))
    elif kind == "incompatible":
        p.drawLine(QPointF(s * 0.34, s * 0.66), QPointF(s * 0.66, s * 0.34))
        p.drawEllipse(QPointF(s * 0.33, s * 0.67), s * 0.07, s * 0.07)
        p.drawEllipse(QPointF(s * 0.67, s * 0.33), s * 0.07, s * 0.07)
    elif kind == "offline":
        p.drawRoundedRect(QRectF(s * 0.28, s * 0.28, s * 0.44, s * 0.44), 3.0, 3.0)
        p.drawLine(QPointF(s * 0.50, s * 0.38), QPointF(s * 0.50, s * 0.60))
        p.drawLine(QPointF(s * 0.41, s * 0.52), QPointF(s * 0.50, s * 0.61))
        p.drawLine(QPointF(s * 0.59, s * 0.52), QPointF(s * 0.50, s * 0.61))
    elif kind == "amd_adrenalin":
        # Echtes AMD-Pfeil-Emblem passend zur AMD-Markenfarbe
        amd_fg = QColor("#F87171" if dark_mode else "#DC2626")
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(amd_fg)
        chevron = QPolygonF([
            QPointF(s * 0.24, s * 0.24),
            QPointF(s * 0.76, s * 0.24),
            QPointF(s * 0.76, s * 0.76),
            QPointF(s * 0.61, s * 0.61),
            QPointF(s * 0.61, s * 0.39),
            QPointF(s * 0.39, s * 0.39),
        ])
        notch = QPolygonF([
            QPointF(s * 0.24, s * 0.56),
            QPointF(s * 0.38, s * 0.42),
            QPointF(s * 0.38, s * 0.62),
            QPointF(s * 0.58, s * 0.62),
            QPointF(s * 0.44, s * 0.76),
            QPointF(s * 0.24, s * 0.76),
        ])
        p.drawPolygon(chevron)
        p.drawPolygon(notch)
    else:  # sysinfo
        p.drawRoundedRect(QRectF(s * 0.27, s * 0.30, s * 0.46, s * 0.34), 2.5, 2.5)
        p.drawLine(QPointF(s * 0.50, s * 0.42), QPointF(s * 0.50, s * 0.55))
        p.drawPoint(QPointF(s * 0.50, s * 0.37))
        p.drawLine(QPointF(s * 0.38, s * 0.72), QPointF(s * 0.62, s * 0.72))

    p.end()
    return pix


class ToggleSwitch(QCheckBox):
    """Schlanker Kippschalter im modernen Saphir-Design."""

    def __init__(self, parent: QWidget | None = None, theme_mode: str = "dark") -> None:
        super().__init__(parent)
        self._theme_mode = "light" if theme_mode == "light" else "dark"
        self.setFixedSize(42, 22)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_theme_mode(self, mode: str) -> None:
        self._theme_mode = "light" if mode == "light" else "dark"
        self.update()

    def hitButton(self, pos) -> bool:
        return self.rect().contains(pos)

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        track = QRectF(1.0, 1.0, self.width() - 2.0, self.height() - 2.0)
        is_light = self._theme_mode == "light"
        unchecked_bg = "#CBD5E1" if is_light else "#334155"
        bg = QColor("#2563EB" if (self.isChecked() and is_light) else ("#3B82F6" if self.isChecked() else unchecked_bg))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(bg)
        p.drawRoundedRect(track, track.height() / 2.0, track.height() / 2.0)

        r = (self.height() - 6.0) / 2.0
        cx = (self.width() - r - 3.0) if self.isChecked() else (r + 3.0)
        cy = self.height() / 2.0
        p.setBrush(QColor("#FFFFFF" if (self.isChecked() or is_light) else "#CBD5E1"))
        p.drawEllipse(QPointF(cx, cy), r, r)
        p.end()


class StatCard(QFrame):
    """Schlichte Kennzahlen-Karte."""

    def __init__(
        self,
        title: str,
        value: str = "-",
        subtitle: str = "",
        accent_color: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("StatCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(3)

        self.lbl_title = QLabel(title.upper())
        self.lbl_title.setProperty("role", "muted")
        self.lbl_title.setStyleSheet("font-size: 10px; font-weight: 700; letter-spacing: 0.6px;")
        layout.addWidget(self.lbl_title)

        self.lbl_value = QLabel(value)
        self.lbl_value.setStyleSheet("font-size: 22px; font-weight: 700;")
        layout.addWidget(self.lbl_value)

        self.lbl_sub = QLabel(subtitle)
        self.lbl_sub.setProperty("role", "muted")
        self.lbl_sub.setStyleSheet("font-size: 11px;")
        self.lbl_sub.setWordWrap(True)
        layout.addWidget(self.lbl_sub)

    def set_data(self, value: str, subtitle: str = "") -> None:
        self.lbl_value.setText(value)
        if subtitle is not None:
            self.lbl_sub.setText(subtitle)


class ElidedLabel(QLabel):
    """Einzeiliges QLabel mit sauberem Rechts-Eliding (...) ohne Layout-Überlauf."""

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._full_text = str(text or "")
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(0)
        self._update_elided()

    def full_text(self) -> str:
        return self._full_text

    def setText(self, text: str) -> None:  # type: ignore[override]
        self._full_text = str(text or "")
        self._update_elided()

    def sizeHint(self) -> QSize:
        sh = super().sizeHint()
        if self._full_text:
            w = QFontMetrics(self.font()).horizontalAdvance(self._full_text) + 6
            return QSize(w, sh.height())
        return sh

    def minimumSizeHint(self) -> QSize:
        sh = super().minimumSizeHint()
        return QSize(0, sh.height())

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._update_elided()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._update_elided()

    def _update_elided(self) -> None:
        avail = self.contentsRect().width()
        if avail > 10 and self._full_text:
            elided = QFontMetrics(self.font()).elidedText(
                self._full_text, Qt.TextElideMode.ElideRight, avail
            )
        else:
            elided = self._full_text
        if elided != self.text():
            super().setText(elided)


def make_badge(text: str, kind: str = "neutral") -> QLabel:
    """Erstellt einen dezenten Status-Chip."""
    lbl = QLabel(text)
    lbl.setProperty("role", "chip_accent" if kind == "accent" else "chip")
    return lbl


def make_section_header(title: str, subtitle: str = "") -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 4)
    lay.setSpacing(2)
    t = QLabel(title)
    t.setProperty("role", "title")
    lay.addWidget(t)
    if subtitle:
        s = QLabel(subtitle)
        s.setProperty("role", "subtitle")
        s.setWordWrap(True)
        lay.addWidget(s)
    return w
