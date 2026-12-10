"""Sicherer In-App-Updater über GitHub Releases mit strikter SHA-256-Verifizierung."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from treibwerk.config import (
    APP_VERSION,
    GITHUB_REPO,
    SETUP_ASSET_NAME,
    SETUP_SHA256_ASSET_NAME,
    get_staging_dir,
)
from treibwerk.core.installer import (
    CREATE_NEW_PROCESS_GROUP,
    INSTALLED_MARKER_NAME,
    PORTABLE_MARKER_NAME,
    get_existing_installation,
)
from treibwerk.models import TransferProgress, format_bytes_de, format_date_de, format_eta_de, format_speed_de
from treibwerk.utils.win_ssl import (
    create_windows_ssl_context,
    is_ssl_cert_verify_error,
    sync_windows_root_ca_for_host,
)

ALLOWED_GITHUB_API_HOSTS = ("api.github.com",)
ALLOWED_GITHUB_DOWNLOAD_HOSTS = (
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
)
MAX_SHA256_FILE_BYTES = 64 * 1024
MAX_SETUP_BYTES = 512 * 1024 * 1024
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SEMVER_RE = re.compile(r"^\s*[vV]?(\d+(?:\.\d+)*)")


@dataclass
class AppReleaseInfo:
    tag_name: str
    version: str
    name: str
    body: str
    published_at: str
    html_url: str
    setup_url: str
    setup_size: int
    sha256_url: str
    is_update_available: bool
    current_version: str
    repo: str = GITHUB_REPO
    update_kind: str = "none"


@dataclass
class DownloadedAppUpdate:
    release: AppReleaseInfo
    setup_path: Path
    expected_sha256: str
    actual_sha256: str
    size_bytes: int


def validate_https_url(url: str, allowed_hosts: tuple[str, ...]) -> str:
    """Prüft strikt auf HTTPS und einen erlaubten GitHub-Host."""
    raw = str(url or "").strip()
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Unsicheres URL-Schema blockiert (nur HTTPS erlaubt): {raw}")
    host = (parsed.hostname or "").lower()
    if not host or host not in allowed_hosts:
        raise ValueError(f"Nicht vertrauenswürdiger Host blockiert: {host or raw}")
    return raw


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validiert jedes Redirect-Ziel vor dem Folgen gegen die Host-Whitelist."""

    def __init__(self, allowed_hosts: tuple[str, ...]) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts
        self.last_redirect_url: str = ""
        self.redirect_urls: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_https_url(newurl, self.allowed_hosts)
        clean_new = str(newurl or "")
        self.last_redirect_url = clean_new
        if clean_new and clean_new not in self.redirect_urls:
            self.redirect_urls.append(clean_new)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_safe_https(
    url: str,
    allowed_hosts: tuple[str, ...],
    headers: dict[str, str],
    timeout: float = 15.0,
):
    validated = validate_https_url(url, allowed_hosts)

    synced_hosts: set[str] = set()
    max_attempts = 4
    resp = None

    for attempt in range(max_attempts):
        redir_handler = _SafeGitHubRedirectHandler(allowed_hosts)
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=create_windows_ssl_context()),
            redir_handler,
        )
        req = urllib.request.Request(validated, headers=headers)
        try:
            resp = opener.open(req, timeout=timeout)
            break
        except Exception as exc:
            if not is_ssl_cert_verify_error(exc) or attempt >= max_attempts - 1:
                raise
            hosts_to_sync: list[str] = []
            for cand_url in (validated, *redir_handler.redirect_urls):
                h = (urllib.parse.urlsplit(cand_url).hostname or "").strip().lower() if cand_url else ""
                if h and h not in synced_hosts and h not in hosts_to_sync:
                    hosts_to_sync.append(h)
            if not hosts_to_sync:
                raise
            synced_any = False
            for h in hosts_to_sync:
                synced_hosts.add(h)
                if sync_windows_root_ca_for_host(h):
                    synced_any = True
            if not synced_any:
                raise

    if resp is None:
        raise RuntimeError("HTTPS-Verbindung konnte nicht hergestellt werden.")

    try:
        final_url = getattr(resp, "geturl", lambda: validated)()
        validate_https_url(final_url, allowed_hosts)
    except Exception:
        try:
            resp.close()
        except Exception:
            pass
        raise
    return resp


def _fetch_url(
    url: str,
    allowed_hosts: tuple[str, ...],
    headers: dict[str, str],
    timeout: float = 15.0,
):
    return _open_safe_https(url, allowed_hosts, headers, timeout=timeout)


def parse_semver(version: str) -> tuple[int, ...]:
    """Parst Versionsstrings wie 'v1.2.3' oder '1.2.3-rc1' in ein Integer-Tupel."""
    m = _SEMVER_RE.match(str(version or ""))
    if not m:
        raise ValueError(f"Ungültige Versionsangabe: {version!r}")
    return tuple(int(part) for part in m.group(1).split("."))


def is_newer_version(remote_version: str, current_version: str) -> bool:
    """Gibt True zurück, wenn remote_version strikt neuer als current_version ist."""
    r = parse_semver(remote_version)
    c = parse_semver(current_version)
    max_len = max(len(r), len(c))
    r_pad = r + (0,) * (max_len - len(r))
    c_pad = c + (0,) * (max_len - len(c))
    return r_pad > c_pad


def classify_update_kind(remote_version: str, current_version: str) -> str:
    """Klassifiziert ein Update als 'major', 'minor', 'patch' oder 'none'."""
    if not is_newer_version(remote_version, current_version):
        return "none"
    r = parse_semver(remote_version)
    c = parse_semver(current_version)
    max_len = max(3, len(r), len(c))
    r_pad = r + (0,) * (max_len - len(r))
    c_pad = c + (0,) * (max_len - len(c))
    if r_pad[0] > c_pad[0]:
        return "major"
    if r_pad[1] > c_pad[1]:
        return "minor"
    return "patch"


def update_kind_label_de(kind: str) -> str:
    return {
        "major": "Hauptversion (Major)",
        "minor": "Funktionsupdate (Minor)",
        "patch": "Patch-Update (Fehlerbehebung)",
    }.get(kind, "Aktuell")


_CHANGELOG_HEADING_RE = re.compile(
    r"^\s*##\s+\[?[vV]?(\d+(?:\.\d+)*)\]?(?:\s*[-–—].*)?$"
)
_FULL_CHANGELOG_RE = re.compile(
    r"(?im)^\s*\*\*Full Changelog\*\*\s*:\s*(https://\S+)\s*$"
)


def extract_changelog_section(changelog_text: str, version: str) -> str:
    """Extrahiert den Markdown-Abschnitt einer bestimmten Version aus CHANGELOG.md."""
    target = str(version or "").strip().lstrip("vV")
    if not target or not changelog_text:
        return ""

    capturing = False
    collected: list[str] = []
    for line in str(changelog_text).splitlines():
        m = _CHANGELOG_HEADING_RE.match(line)
        if m:
            found_ver = m.group(1).strip()
            if found_ver == target:
                capturing = True
                continue
            if capturing:
                break
        elif capturing:
            collected.append(line)

    return "\n".join(collected).strip()


def load_local_changelog_notes(version: str = APP_VERSION) -> str:
    """Liest das lokale Änderungsprotokoll (CHANGELOG.md) für die installierte Version."""
    candidates = [
        Path(__file__).resolve().parents[3] / "CHANGELOG.md",
        Path(sys.executable).resolve().parent / "CHANGELOG.md",
    ]
    for cand in candidates:
        try:
            if cand.is_file():
                section = extract_changelog_section(
                    cand.read_text(encoding="utf-8", errors="replace"),
                    version,
                )
                if section:
                    return section
        except OSError:
            continue
    return ""


def format_release_header(info: AppReleaseInfo) -> str:
    """Formatiert eine saubere Release-Kopfzeile ohne doppelte Versionsangabe."""
    date_str = format_date_de(info.published_at[:10]) if info.published_at else "-"
    tag = str(info.tag_name or "").strip()
    name = str(info.name or "").strip()
    tag_clean = tag.lstrip("vV")
    name_clean = name.lstrip("vV")

    if not name or name_clean.lower() == tag_clean.lower():
        title = f"Treibwerk {tag}" if tag else f"Treibwerk v{info.version}"
    elif tag and tag_clean and tag_clean not in name:
        title = f"{name} ({tag})"
    else:
        title = name

    return f"{title} · Veröffentlicht: {date_str}"


def format_release_notes_markdown(info: AppReleaseInfo) -> str:
    """Wandelt GitHub-Release-Notes (inkl. Full-Changelog-Link) in sauberes Markdown um."""
    header = format_release_header(info)
    raw_body = str(info.body or "").strip()
    if not raw_body:
        raw_body = "Keine Versionshinweise hinterlegt."
    else:
        raw_body = _FULL_CHANGELOG_RE.sub(
            r"**Vollständiger Versionsvergleich:** [Auf GitHub ansehen](\1)",
            raw_body,
        )
    return f"### {header}\n\n{raw_body}"


def parse_sha256_file(content: str, expected_filename: str = SETUP_ASSET_NAME) -> str:
    """Liest den erwarteten SHA-256-Hash aus einer .sha256-Datei (Fail-Closed)."""
    lines = [
        ln.strip()
        for ln in str(content or "").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not lines:
        raise ValueError("Die SHA-256-Prüfsummendatei ist leer.")

    target_name = Path(expected_filename).name.lower()
    named_matches: list[str] = []
    fallback_named: list[str] = []
    bare_hashes: list[str] = []

    for ln in lines:
        parts = ln.split(None, 1)
        digest = parts[0].strip()
        if not _SHA256_HEX_RE.match(digest):
            continue
        if len(parts) == 1:
            bare_hashes.append(digest.lower())
            continue
        fname = parts[1].strip().lstrip("*").strip()
        if Path(fname).name.lower() == target_name:
            named_matches.append(digest.lower())
        else:
            fallback_named.append(digest.lower())

    if len(named_matches) == 1:
        return named_matches[0]
    if len(named_matches) > 1:
        raise ValueError("Mehrere widersprüchliche SHA-256-Einträge für das Setup gefunden.")
    if not fallback_named and len(bare_hashes) == 1 and len(lines) == 1:
        return bare_hashes[0]
    raise ValueError(
        f"Kein gültiger SHA-256-Eintrag für {expected_filename} in der Prüfsummendatei gefunden."
    )


def compute_file_sha256(path: Path) -> str:
    """Berechnet den SHA-256-Hash einer lokalen Datei im Streaming-Verfahren."""
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            chunk = fp.read(256 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def verify_sha256(path: Path, expected_sha256: str) -> tuple[bool, str]:
    """Vergleicht die Datei-Prüfsumme per hmac.compare_digest (Fail-Closed)."""
    expected = str(expected_sha256 or "").strip().lower()
    if not _SHA256_HEX_RE.match(expected):
        raise ValueError("Ungültiges erwartetes SHA-256-Format.")
    actual = compute_file_sha256(path)
    return hmac.compare_digest(actual, expected), actual


def detect_runtime_mode(
    app_dir: Optional[Path] = None,
    *,
    is_frozen: Optional[bool] = None,
) -> tuple[str, Path, bool]:
    """Ermittelt Ausführungsmodus ('installed', 'portable', 'dev'), App-Ordner und Frozen-Status."""
    frozen = bool(getattr(sys, "frozen", False)) if is_frozen is None else bool(is_frozen)
    if app_dir is not None:
        resolved_dir = Path(app_dir).resolve()
    elif frozen:
        resolved_dir = Path(sys.executable).resolve().parent
    else:
        resolved_dir = Path(__file__).resolve().parents[3]

    if not frozen:
        return "dev", resolved_dir, False

    if (resolved_dir / INSTALLED_MARKER_NAME).is_file():
        return "installed", resolved_dir, True
    if (resolved_dir / PORTABLE_MARKER_NAME).is_file():
        return "portable", resolved_dir, True

    existing = get_existing_installation()
    if existing is not None:
        try:
            if existing.resolve() == resolved_dir:
                return "installed", resolved_dir, True
        except OSError:
            pass
    return "portable", resolved_dir, True


def runtime_mode_label_de(mode: str) -> str:
    return {
        "installed": "Installiert",
        "portable": "Portabel",
        "dev": "Entwicklungsmodus (Quellcode)",
    }.get(mode, mode)


def _translate_http_error(exc: urllib.error.HTTPError, repo: str) -> str:
    if exc.code == 404:
        return f"Auf GitHub ({repo}) wurde noch kein veröffentlichtes Release gefunden."
    if exc.code in (403, 429):
        return "GitHub-API-Anfragelimit vorübergehend erreicht. Bitte später erneut versuchen."
    return f"GitHub-Abfrage fehlgeschlagen (HTTP {exc.code})."


def check_for_app_update(
    repo: str = GITHUB_REPO,
    current_version: str = APP_VERSION,
    timeout: float = 12.0,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> AppReleaseInfo:
    """Fragt das neueste GitHub-Release ab und prüft auf eine echte neuere Version."""
    if progress_cb:
        progress_cb(f"Prüfe GitHub-Releases ({repo})...")

    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"Treibwerk/{current_version}",
    }
    try:
        with _fetch_url(api_url, ALLOWED_GITHUB_API_HOSTS, headers, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(_translate_http_error(exc, repo)) from exc
    except urllib.error.URLError as exc:
        if is_ssl_cert_verify_error(exc):
            raise RuntimeError(
                "SSL-Zertifikatsprüfung fehlgeschlagen — bitte Systemuhr/Datum prüfen oder über "
                f"„GitHub Releases“ manuell laden ({exc.reason})."
            ) from exc
        raise RuntimeError(f"Verbindung zu GitHub fehlgeschlagen: {exc.reason}") from exc

    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise RuntimeError("Ungültige JSON-Antwort von GitHub erhalten.") from exc

    if not isinstance(data, dict):
        raise RuntimeError("Unerwartetes Antwortformat der GitHub-Release-API.")
    if data.get("draft") or data.get("prerelease"):
        raise RuntimeError("Das gefundene Release ist als Entwurf oder Vorabversion markiert.")

    tag_name = str(data.get("tag_name") or "").strip()
    if not tag_name:
        raise RuntimeError("GitHub-Release enthält keine Versionsangabe (tag_name).")

    version_clean = tag_name.lstrip("vV").strip()
    newer = is_newer_version(tag_name, current_version)

    setup_url = ""
    setup_size = 0
    sha256_url = ""
    for asset in data.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        aname = str(asset.get("name") or "").strip()
        dl_url = str(asset.get("browser_download_url") or "").strip()
        if aname.lower() == SETUP_ASSET_NAME.lower() and dl_url:
            setup_url = dl_url
            setup_size = int(asset.get("size") or 0)
        elif aname.lower() == SETUP_SHA256_ASSET_NAME.lower() and dl_url:
            sha256_url = dl_url

    if newer:
        if not setup_url:
            raise RuntimeError(
                f"Release {tag_name} enthält keine {SETUP_ASSET_NAME}-Installationsdatei."
            )
        if not sha256_url:
            raise RuntimeError(
                f"Sicherheitsabbruch: Release {tag_name} enthält keine {SETUP_SHA256_ASSET_NAME}-Prüfsumme."
            )
        validate_https_url(setup_url, ALLOWED_GITHUB_DOWNLOAD_HOSTS)
        validate_https_url(sha256_url, ALLOWED_GITHUB_DOWNLOAD_HOSTS)

    return AppReleaseInfo(
        tag_name=tag_name,
        version=version_clean,
        name=str(data.get("name") or tag_name).strip(),
        body=str(data.get("body") or "").strip(),
        published_at=str(data.get("published_at") or "").strip(),
        html_url=str(data.get("html_url") or "").strip(),
        setup_url=setup_url,
        setup_size=setup_size,
        sha256_url=sha256_url,
        is_update_available=newer,
        current_version=current_version,
        repo=repo,
        update_kind=classify_update_kind(tag_name, current_version),
    )


def download_and_verify_app_update(
    release: AppReleaseInfo,
    staging_dir: Optional[Path] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
    transfer_cb: Optional[Callable[[TransferProgress], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
    timeout: float = 30.0,
) -> DownloadedAppUpdate:
    """Lädt Setup + .sha256 über HTTPS herunter und verifiziert die Prüfsumme (Fail-Closed)."""
    validate_https_url(release.setup_url, ALLOWED_GITHUB_DOWNLOAD_HOSTS)
    validate_https_url(release.sha256_url, ALLOWED_GITHUB_DOWNLOAD_HOSTS)

    raw_dst = Path(staging_dir) if staging_dir is not None else (get_staging_dir() / "app_update")
    if raw_dst.is_symlink():
        raise ValueError(f"Sicherheitsblock: Zielordner ist ein Symlink: {raw_dst}")
    dst_dir = raw_dst.resolve()
    dst_dir.mkdir(parents=True, exist_ok=True)

    safe_ver = re.sub(r"[^0-9A-Za-z._-]", "_", release.version or "latest")
    part_path = dst_dir / f"Treibwerk-Setup-{safe_ver}.exe.part"
    final_path = dst_dir / f"Treibwerk-Setup-{safe_ver}.exe"
    if part_path.is_symlink() or final_path.is_symlink():
        raise ValueError("Sicherheitsblock: Symlink im Update-Staging-Ordner erkannt.")

    # Veraltete Setup-Artefakte im Update-Staging aufräumen
    for old_file in dst_dir.glob("Treibwerk-Setup-*.exe*"):
        if old_file.resolve() in (part_path.resolve(), final_path.resolve()):
            continue
        try:
            old_file.unlink()
        except OSError:
            pass

    headers = {"User-Agent": f"Treibwerk/{release.current_version}"}

    if progress_cb:
        progress_cb("Lade SHA-256-Prüfsumme herunter...")
    try:
        with _fetch_url(
            release.sha256_url, ALLOWED_GITHUB_DOWNLOAD_HOSTS, headers, timeout=timeout
        ) as sha_resp:
            sha_raw = sha_resp.read(MAX_SHA256_FILE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(_translate_http_error(exc, release.repo)) from exc
    except urllib.error.URLError as exc:
        if is_ssl_cert_verify_error(exc):
            raise RuntimeError(
                "SSL-Zertifikatsprüfung für SHA-256 fehlgeschlagen — bitte Systemuhr prüfen oder über "
                f"„GitHub Releases“ manuell laden ({exc.reason})."
            ) from exc
        raise RuntimeError(f"Download der SHA-256-Datei fehlgeschlagen: {exc.reason}") from exc

    if len(sha_raw) > MAX_SHA256_FILE_BYTES:
        raise ValueError("Die heruntergeladene SHA-256-Datei ist ungewöhnlich groß.")
    expected_sha256 = parse_sha256_file(sha_raw.decode("utf-8", errors="replace"), SETUP_ASSET_NAME)

    if part_path.exists():
        try:
            part_path.unlink()
        except OSError:
            pass

    if progress_cb:
        progress_cb(f"Lade {SETUP_ASSET_NAME} (v{release.version}) herunter...")

    t_start = time.monotonic()
    last_emit = 0.0
    downloaded = 0

    try:
        with _fetch_url(
            release.setup_url, ALLOWED_GITHUB_DOWNLOAD_HOSTS, headers, timeout=timeout
        ) as resp, open(part_path, "wb") as out_fp:
            cl_hdr = resp.headers.get("Content-Length") if getattr(resp, "headers", None) else None
            total_bytes = int(cl_hdr) if cl_hdr and str(cl_hdr).isdigit() else int(release.setup_size or 0)
            if total_bytes > MAX_SETUP_BYTES:
                raise ValueError("Die angekündigte Dateigröße überschreitet das Sicherheitslimit.")

            while True:
                if cancel_check and cancel_check():
                    raise RuntimeError("Update-Download abgebrochen.")
                chunk = resp.read(128 * 1024)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > MAX_SETUP_BYTES:
                    raise ValueError("Die heruntergeladene Datei überschreitet das Sicherheitslimit.")
                out_fp.write(chunk)

                now = time.monotonic()
                if transfer_cb and (now - last_emit >= 0.1 or (total_bytes > 0 and downloaded >= total_bytes)):
                    elapsed = max(0.05, now - t_start)
                    speed = downloaded / elapsed
                    eta = ((total_bytes - downloaded) / speed) if (total_bytes > 0 and speed > 0) else None
                    tp = TransferProgress(
                        phase="DOWNLOAD",
                        current_file_index=1,
                        total_files=1,
                        downloaded_files=0,
                        current_file_name=SETUP_ASSET_NAME,
                        bytes_downloaded=downloaded,
                        total_bytes=total_bytes,
                        overall_bytes_downloaded=downloaded,
                        overall_total_bytes=total_bytes,
                        speed_bps=speed,
                        eta_seconds=eta,
                        status_text=(
                            f"Heruntergeladen: {format_bytes_de(downloaded)}"
                            + (f" / {format_bytes_de(total_bytes)}" if total_bytes > 0 else "")
                            + f" · {format_speed_de(speed)} · Rest: {format_eta_de(eta)}"
                        ),
                    )
                    transfer_cb(tp)
                    last_emit = now

        if transfer_cb:
            transfer_cb(
                TransferProgress(
                    phase="VERIFY",
                    current_file_index=1,
                    total_files=1,
                    downloaded_files=1,
                    current_file_name=SETUP_ASSET_NAME,
                    bytes_downloaded=downloaded,
                    total_bytes=downloaded,
                    status_text="Prüfe PE-Header und SHA-256-Prüfsumme...",
                )
            )
        if progress_cb:
            progress_cb("Prüfe SHA-256-Prüfsumme...")

        with open(part_path, "rb") as mz_fp:
            magic = mz_fp.read(2)
        if magic != b"MZ":
            raise ValueError(
                "Sicherheitsabbruch: Die heruntergeladene Datei ist keine gültige Windows-EXE (MZ-Header fehlt)."
            )

        ok, actual_sha256 = verify_sha256(part_path, expected_sha256)
        if not ok:
            raise ValueError(
                "Sicherheitsabbruch: SHA-256-Prüfsumme stimmt nicht überein! "
                f"Erwartet: {expected_sha256[:16]}…, erhalten: {actual_sha256[:16]}…"
            )

        os.replace(part_path, final_path)
    except Exception:
        if part_path.exists():
            try:
                part_path.unlink()
            except OSError:
                pass
        raise

    if transfer_cb:
        transfer_cb(
            TransferProgress(
                phase="DONE",
                current_file_index=1,
                total_files=1,
                downloaded_files=1,
                current_file_name=final_path.name,
                bytes_downloaded=downloaded,
                total_bytes=downloaded,
                status_text="Download & SHA-256-Prüfung abgeschlossen.",
            )
        )

    return DownloadedAppUpdate(
        release=release,
        setup_path=final_path,
        expected_sha256=expected_sha256,
        actual_sha256=actual_sha256,
        size_bytes=downloaded,
    )


def launch_in_place_update(
    setup_exe: Path,
    target_dir: Path,
    mode: str,
    *,
    pid_to_wait: Optional[int] = None,
    relaunch: bool = True,
    expected_sha256: str = "",
) -> subprocess.Popen:
    """Startet das verifizierte Setup im automatischen In-Place-Update-Modus."""
    setup_raw = Path(setup_exe)
    if setup_raw.is_symlink():
        raise ValueError(f"Sicherheitsblock: Setup-Datei ist ein Symlink: {setup_raw}")
    resolved_setup = setup_raw.resolve()
    resolved_target = Path(target_dir).resolve()
    if not resolved_setup.is_file():
        raise FileNotFoundError(f"Setup-Datei nicht gefunden: {resolved_setup}")
    if not resolved_target.is_dir():
        raise FileNotFoundError(f"Zielordner nicht gefunden: {resolved_target}")
    if expected_sha256:
        ok_sha, actual_sha = verify_sha256(resolved_setup, expected_sha256)
        if not ok_sha:
            raise ValueError(
                "Sicherheitsabbruch vor Update-Start: SHA-256 stimmt nicht mehr überein "
                f"(erwartet {expected_sha256[:16]}…, erhalten {actual_sha[:16]}…)."
            )

    update_mode = "install" if str(mode).strip().lower() in ("installed", "install") else "portable"
    wait_pid = int(pid_to_wait if pid_to_wait is not None else os.getpid())

    cmd = [
        str(resolved_setup),
        "--update-target",
        str(resolved_target),
        "--update-mode",
        update_mode,
        "--wait-pid",
        str(wait_pid),
    ]
    if relaunch:
        cmd.append("--relaunch")

    return subprocess.Popen(
        cmd,
        cwd=tempfile.gettempdir(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=CREATE_NEW_PROCESS_GROUP,
        close_fds=True,
    )
