"""Native Windows-SSL-Kontext-Hilfsfunktionen (AuthRoot-Unterstützung & WinHTTP-Stammzertifikatsabgleich).

Garantiert weiterhin 100 % strikte TLS-Zertifikatsprüfung (CERT_REQUIRED + check_hostname).
Behebt CERTIFICATE_VERIFY_FAILED auf frisch installierten Windows-11-Systemen, auf denen
einzelne Stammzertifikate (z. B. Sectigo für api.github.com) noch im AuthRoot-Speicher liegen
oder erst durch Windows CryptoAPI/WinHTTP automatisch nachgeladen werden müssen.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import ssl
import sys
import urllib.error


def create_windows_ssl_context() -> ssl.SSLContext:
    """Erstellt einen strikten SSLContext inkl. Windows-AuthRoot-Zertifikatsspeicher."""
    ctx = ssl.create_default_context()
    if sys.platform == "win32":
        try:
            purpose_oid = ssl.Purpose.SERVER_AUTH.oid
            for cert, encoding, trust in ssl.enum_certificates("AuthRoot"):
                if encoding == "x509_asn" and (trust is True or purpose_oid in trust):
                    try:
                        ctx.load_verify_locations(cadata=cert)
                    except ssl.SSLError:
                        pass
        except Exception:
            pass
    return ctx


def is_ssl_cert_verify_error(exc: BaseException) -> bool:
    """Erkennt TLS-Zertifikatsprüfungsfehler (auch gekapselt in urllib.error.URLError)."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, ssl.SSLCertVerificationError):
        return True
    return "CERTIFICATE_VERIFY_FAILED" in str(exc)


def sync_windows_root_ca_for_host(host: str, port: int = 443, timeout_ms: int = 8000) -> bool:
    """Stößt über Windows WinHTTP einen TLS-Handshake an, damit fehlende Stammzertifikate in ROOT/AuthRoot synchronisiert werden."""
    clean_host = (host or "").strip()
    if sys.platform != "win32" or not clean_host:
        return False

    h_session = None
    h_connect = None
    h_req = None
    try:
        wh = ctypes.WinDLL("winhttp", use_last_error=True)
        wh.WinHttpOpen.argtypes = [wt.LPCWSTR, wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
        wh.WinHttpOpen.restype = ctypes.c_void_p
        wh.WinHttpSetTimeouts.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
        wh.WinHttpSetTimeouts.restype = wt.BOOL
        wh.WinHttpConnect.argtypes = [ctypes.c_void_p, wt.LPCWSTR, wt.WORD, wt.DWORD]
        wh.WinHttpConnect.restype = ctypes.c_void_p
        wh.WinHttpOpenRequest.argtypes = [
            ctypes.c_void_p,
            wt.LPCWSTR,
            wt.LPCWSTR,
            wt.LPCWSTR,
            wt.LPCWSTR,
            ctypes.c_void_p,
            wt.DWORD,
        ]
        wh.WinHttpOpenRequest.restype = ctypes.c_void_p
        wh.WinHttpSendRequest.argtypes = [
            ctypes.c_void_p,
            wt.LPCWSTR,
            wt.DWORD,
            ctypes.c_void_p,
            wt.DWORD,
            wt.DWORD,
            ctypes.c_size_t,
        ]
        wh.WinHttpSendRequest.restype = wt.BOOL
        wh.WinHttpReceiveResponse.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        wh.WinHttpReceiveResponse.restype = wt.BOOL
        wh.WinHttpCloseHandle.argtypes = [ctypes.c_void_p]
        wh.WinHttpCloseHandle.restype = wt.BOOL

        # WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY = 4, Fallback 0 (DEFAULT_PROXY)
        h_session = wh.WinHttpOpen("Treibwerk", 4, None, None, 0)
        if not h_session:
            h_session = wh.WinHttpOpen("Treibwerk", 0, None, None, 0)
        if not h_session:
            return False

        wh.WinHttpSetTimeouts(h_session, timeout_ms, timeout_ms, timeout_ms, timeout_ms)
        h_connect = wh.WinHttpConnect(h_session, clean_host, int(port), 0)
        if not h_connect:
            return False

        # WINHTTP_FLAG_SECURE = 0x00800000
        h_req = wh.WinHttpOpenRequest(h_connect, "HEAD", "/", None, None, None, 0x00800000)
        if not h_req:
            return False

        if not wh.WinHttpSendRequest(h_req, None, 0, None, 0, 0, 0):
            return False
        if not wh.WinHttpReceiveResponse(h_req, None):
            return False
        return True
    except Exception:
        return False
    finally:
        try:
            wh_close = ctypes.WinDLL("winhttp", use_last_error=False).WinHttpCloseHandle
            if h_req:
                wh_close(h_req)
            if h_connect:
                wh_close(h_connect)
            if h_session:
                wh_close(h_session)
        except Exception:
            pass
