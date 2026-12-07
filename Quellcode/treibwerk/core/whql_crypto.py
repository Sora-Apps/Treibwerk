"""Kryptografische WHQL-Signatur- und Katalog-Integritätsprüfung via native Win32-APIs.

Verwendet ausschließlich offizielle Windows-Kryptografie-Bibliotheken:
- wintrust.dll: WinVerifyTrust, CryptCATOpen, CryptCATGetMemberInfo,
                CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2
- crypt32.dll:  CryptQueryObject, CryptMsgGetParam, CertFindCertificateInStore,
                CertGetNameStringW, CertGetEnhancedKeyUsage, CertGetCertificateContextProperty
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from treibwerk.config import (
    OID_WINDOWS_SYSTEM_COMPONENT,
    TRUSTED_MICROSOFT_ISSUER_MARKERS,
    TRUSTED_WHQL_SUBJECT_CNS,
    WHQL_EKU_OIDS,
)
from treibwerk.models import WhqlSignatureInfo, WhqlTrustLevel


# ---------------------------------------------------------------------------
# Win32 Konstanten & Strukturen (64-bit / 32-bit sicher via ctypes)
# ---------------------------------------------------------------------------
class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


# WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID(
    0x00AAC56B,
    0xCD44,
    0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_REVOKE_WHOLECHAIN = 1
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00000004
WTD_REVOCATION_CHECK_NONE = 0x00000010


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wt.DWORD),
        ("pcwszFilePath", wt.LPCWSTR),
        ("hFile", wt.HANDLE),
        ("pgKnownSubject", ctypes.c_void_p),
    ]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wt.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wt.DWORD),
        ("fdwRevocationChecks", wt.DWORD),
        ("dwUnionChoice", wt.DWORD),
        ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
        ("dwStateAction", wt.DWORD),
        ("hWVTStateData", wt.HANDLE),
        ("pwszURLReference", wt.LPCWSTR),
        ("dwProvFlags", wt.DWORD),
        ("dwUIContext", wt.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


class CRYPTOAPI_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wt.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class CRYPT_ALGORITHM_IDENTIFIER(ctypes.Structure):
    _fields_ = [
        ("pszObjId", ctypes.c_char_p),
        ("Parameters", CRYPTOAPI_BLOB),
    ]


class CRYPT_BIT_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wt.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ("cUnusedBits", wt.DWORD),
    ]


class CERT_PUBLIC_KEY_INFO(ctypes.Structure):
    _fields_ = [
        ("Algorithm", CRYPT_ALGORITHM_IDENTIFIER),
        ("PublicKey", CRYPT_BIT_BLOB),
    ]


class FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wt.DWORD),
        ("dwHighDateTime", wt.DWORD),
    ]


class CERT_INFO(ctypes.Structure):
    _fields_ = [
        ("dwVersion", wt.DWORD),
        ("SerialNumber", CRYPTOAPI_BLOB),
        ("SignatureAlgorithm", CRYPT_ALGORITHM_IDENTIFIER),
        ("Issuer", CRYPTOAPI_BLOB),
        ("NotBefore", FILETIME),
        ("NotAfter", FILETIME),
        ("Subject", CRYPTOAPI_BLOB),
        ("SubjectPublicKeyInfo", CERT_PUBLIC_KEY_INFO),
        ("IssuerUniqueId", CRYPT_BIT_BLOB),
        ("SubjectUniqueId", CRYPT_BIT_BLOB),
        ("cExtension", wt.DWORD),
        ("rgExtension", ctypes.c_void_p),
    ]


class CERT_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("dwCertEncodingType", wt.DWORD),
        ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCertEncoded", wt.DWORD),
        ("pCertInfo", ctypes.POINTER(CERT_INFO)),
        ("hCertStore", wt.HANDLE),
    ]


class CRYPT_ATTRIBUTE(ctypes.Structure):
    _fields_ = [
        ("pszObjId", ctypes.c_char_p),
        ("cValue", wt.DWORD),
        ("rgValue", ctypes.POINTER(CRYPTOAPI_BLOB)),
    ]


class CRYPT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("cAttr", wt.DWORD),
        ("rgAttr", ctypes.POINTER(CRYPT_ATTRIBUTE)),
    ]


class CMSG_SIGNER_INFO(ctypes.Structure):
    _fields_ = [
        ("dwVersion", wt.DWORD),
        ("Issuer", CRYPTOAPI_BLOB),
        ("SerialNumber", CRYPTOAPI_BLOB),
        ("HashAlgorithm", CRYPT_ALGORITHM_IDENTIFIER),
        ("HashEncryptionAlgorithm", CRYPT_ALGORITHM_IDENTIFIER),
        ("EncryptedHash", CRYPTOAPI_BLOB),
        ("AuthAttrs", CRYPT_ATTRIBUTES),
        ("UnauthAttrs", CRYPT_ATTRIBUTES),
    ]


class CTL_USAGE(ctypes.Structure):
    _fields_ = [
        ("cUsageIdentifier", wt.DWORD),
        ("rgpszUsageIdentifier", ctypes.POINTER(ctypes.c_char_p)),
    ]


CERT_QUERY_OBJECT_FILE = 1
CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10
CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED = 1 << 8
CERT_QUERY_CONTENT_FLAG_ALL = 0x3FFF
CERT_QUERY_FORMAT_FLAG_ALL = 0x0E

X509_ASN_ENCODING = 0x00000001
PKCS_7_ASN_ENCODING = 0x00010000
ENCODING = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING

CMSG_SIGNER_INFO_PARAM = 6
CERT_FIND_SUBJECT_CERT = (11 << 16) | 0
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
CERT_NAME_RDN_TYPE = 2
CERT_NAME_ISSUER_FLAG = 0x1
CERT_SHA1_HASH_PROP_ID = 3

GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

# Häufige WinVerifyTrust-Fehlercodes (deutsch erläutert)
WINVERIFY_MESSAGES_DE: dict[int, str] = {
    0x00000000: "Gültige digitale Signatur (Kette und Zeitstempel vertrauenswürdig).",
    0x800B0100: "Keine digitale Signatur in der Datei vorhanden (TRUST_E_NOSIGNATURE).",
    0x800B0101: "Zertifikat abgelaufen oder noch nicht gültig (CERT_E_EXPIRED).",
    0x800B0109: "Stammzertifizierungsstelle nicht vertrauenswürdig (CERT_E_UNTRUSTEDROOT).",
    0x800B010A: "Zertifikatskette konnte nicht aufgebaut werden (CERT_E_CHAINING).",
    0x800B010C: "Zertifikat wurde widerrufen (CERT_E_REVOKED).",
    0x800B0111: "Signaturgeber explizit nicht vertrauenswürdig (TRUST_E_EXPLICIT_DISTRUST).",
    0x80096010: "Datei-Hash stimmt NICHT mit der Signatur überein — MANIPULIERT! (TRUST_E_BAD_DIGEST).",
    0x80092026: "Kryptografischer Vorgang wegen Sicherheitsrichtlinie fehlgeschlagen.",
}


def _filetime_to_iso(ft: FILETIME) -> str:
    ticks = (ft.dwHighDateTime << 32) | ft.dwLowDateTime
    if ticks <= 0:
        return ""
    # Windows FILETIME Epoch: 1601-01-01 -> Unix Epoch Offset = 11644473600s
    unix_secs = (ticks / 10_000_000.0) - 11644473600.0
    try:
        return datetime.fromtimestamp(unix_secs, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return ""


def _load_win32_crypto():
    wintrust = ctypes.WinDLL("wintrust.dll")
    crypt32 = ctypes.WinDLL("crypt32.dll")
    kernel32 = ctypes.WinDLL("kernel32.dll")

    wintrust.WinVerifyTrust.argtypes = [wt.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
    wintrust.WinVerifyTrust.restype = ctypes.c_long

    wintrust.CryptCATOpen.argtypes = [wt.LPWSTR, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD]
    wintrust.CryptCATOpen.restype = wt.HANDLE

    wintrust.CryptCATClose.argtypes = [wt.HANDLE]
    wintrust.CryptCATClose.restype = wt.BOOL

    wintrust.CryptCATGetMemberInfo.argtypes = [wt.HANDLE, wt.LPWSTR]
    wintrust.CryptCATGetMemberInfo.restype = ctypes.c_void_p

    wintrust.CryptCATAdminAcquireContext2.argtypes = [
        ctypes.POINTER(wt.HANDLE),
        ctypes.c_void_p,
        wt.LPCWSTR,
        ctypes.c_void_p,
        wt.DWORD,
    ]
    wintrust.CryptCATAdminAcquireContext2.restype = wt.BOOL

    wintrust.CryptCATAdminReleaseContext.argtypes = [wt.HANDLE, wt.DWORD]
    wintrust.CryptCATAdminReleaseContext.restype = wt.BOOL

    wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
        wt.HANDLE,
        wt.HANDLE,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(ctypes.c_ubyte),
        wt.DWORD,
    ]
    wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wt.BOOL

    crypt32.CryptQueryObject.argtypes = [
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        wt.DWORD,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.HANDLE),
        ctypes.POINTER(wt.HANDLE),
        ctypes.c_void_p,
    ]
    crypt32.CryptQueryObject.restype = wt.BOOL

    crypt32.CryptMsgGetParam.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wt.DWORD),
    ]
    crypt32.CryptMsgGetParam.restype = wt.BOOL

    crypt32.CryptMsgClose.argtypes = [wt.HANDLE]
    crypt32.CryptMsgClose.restype = wt.BOOL

    crypt32.CertFindCertificateInStore.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    crypt32.CertFindCertificateInStore.restype = ctypes.POINTER(CERT_CONTEXT)

    crypt32.CertFreeCertificateContext.argtypes = [ctypes.POINTER(CERT_CONTEXT)]
    crypt32.CertFreeCertificateContext.restype = wt.BOOL

    crypt32.CertCloseStore.argtypes = [wt.HANDLE, wt.DWORD]
    crypt32.CertCloseStore.restype = wt.BOOL

    crypt32.CertGetNameStringW.argtypes = [
        ctypes.POINTER(CERT_CONTEXT),
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        wt.LPWSTR,
        wt.DWORD,
    ]
    crypt32.CertGetNameStringW.restype = wt.DWORD

    crypt32.CertGetEnhancedKeyUsage.argtypes = [
        ctypes.POINTER(CERT_CONTEXT),
        wt.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wt.DWORD),
    ]
    crypt32.CertGetEnhancedKeyUsage.restype = wt.BOOL

    crypt32.CertGetCertificateContextProperty.argtypes = [
        ctypes.POINTER(CERT_CONTEXT),
        wt.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wt.DWORD),
    ]
    crypt32.CertGetCertificateContextProperty.restype = wt.BOOL

    kernel32.CreateFileW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        wt.DWORD,
        wt.HANDLE,
    ]
    kernel32.CreateFileW.restype = wt.HANDLE

    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL

    return wintrust, crypt32, kernel32


def _cert_get_name(crypt32, cert_ctx, name_type: int, flags: int = 0) -> str:
    size = crypt32.CertGetNameStringW(cert_ctx, name_type, flags, None, None, 0)
    if size <= 1:
        return ""
    buf = ctypes.create_unicode_buffer(size)
    crypt32.CertGetNameStringW(cert_ctx, name_type, flags, None, buf, size)
    return buf.value.strip()


def _cert_get_ekus(crypt32, cert_ctx) -> list[str]:
    cb = wt.DWORD(0)
    crypt32.CertGetEnhancedKeyUsage(cert_ctx, 0, None, ctypes.byref(cb))
    if cb.value == 0:
        return []
    buf = (ctypes.c_ubyte * cb.value)()
    if not crypt32.CertGetEnhancedKeyUsage(cert_ctx, 0, buf, ctypes.byref(cb)):
        return []
    usage = ctypes.cast(buf, ctypes.POINTER(CTL_USAGE)).contents
    oids: list[str] = []
    if usage.rgpszUsageIdentifier:
        for i in range(usage.cUsageIdentifier):
            raw_oid = usage.rgpszUsageIdentifier[i]
            if raw_oid:
                oids.append(raw_oid.decode("ascii", errors="ignore"))
    return oids


def _cert_get_thumbprint(crypt32, cert_ctx) -> str:
    cb = wt.DWORD(0)
    crypt32.CertGetCertificateContextProperty(cert_ctx, CERT_SHA1_HASH_PROP_ID, None, ctypes.byref(cb))
    if cb.value == 0:
        return ""
    buf = (ctypes.c_ubyte * cb.value)()
    if not crypt32.CertGetCertificateContextProperty(cert_ctx, CERT_SHA1_HASH_PROP_ID, buf, ctypes.byref(cb)):
        return ""
    return bytes(buf[:cb.value]).hex().upper()


def _run_win_verify_trust(wintrust, file_path: str) -> int:
    file_info = WINTRUST_FILE_INFO()
    file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
    file_info.pcwszFilePath = file_path
    file_info.hFile = None
    file_info.pgKnownSubject = None

    wtd = WINTRUST_DATA()
    wtd.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    wtd.dwUIChoice = WTD_UI_NONE
    wtd.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN
    wtd.dwUnionChoice = WTD_CHOICE_FILE
    wtd.pFile = ctypes.pointer(file_info)
    wtd.dwStateAction = WTD_STATEACTION_VERIFY
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL

    action = WINTRUST_ACTION_GENERIC_VERIFY_V2
    status = wintrust.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(wtd))
    unsigned_status = status & 0xFFFFFFFF

    # State-Handle sauber freigeben
    wtd.dwStateAction = WTD_STATEACTION_CLOSE
    wintrust.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(wtd))

    return unsigned_status


def _extract_signer_certificate(crypt32, file_path: str, info: WhqlSignatureInfo) -> None:
    enc_type = wt.DWORD(0)
    content_type = wt.DWORD(0)
    format_type = wt.DWORD(0)
    h_store = wt.HANDLE(0)
    h_msg = wt.HANDLE(0)

    ok = crypt32.CryptQueryObject(
        CERT_QUERY_OBJECT_FILE,
        ctypes.c_wchar_p(file_path),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_ALL,
        0,
        ctypes.byref(enc_type),
        ctypes.byref(content_type),
        ctypes.byref(format_type),
        ctypes.byref(h_store),
        ctypes.byref(h_msg),
        None,
    )
    if not ok or not h_store or not h_msg:
        if h_msg:
            crypt32.CryptMsgClose(h_msg)
        if h_store:
            crypt32.CertCloseStore(h_store, 0)
        return

    cert_ctx = None
    try:
        cb_signer = wt.DWORD(0)
        crypt32.CryptMsgGetParam(h_msg, CMSG_SIGNER_INFO_PARAM, 0, None, ctypes.byref(cb_signer))
        if cb_signer.value == 0:
            return
        buf = (ctypes.c_ubyte * cb_signer.value)()
        if not crypt32.CryptMsgGetParam(h_msg, CMSG_SIGNER_INFO_PARAM, 0, buf, ctypes.byref(cb_signer)):
            return

        signer_info = ctypes.cast(buf, ctypes.POINTER(CMSG_SIGNER_INFO)).contents

        # Prüfen ob Counter-Signature / RFC3161 Timestamp vorhanden ist
        if signer_info.UnauthAttrs.rgAttr:
            for i in range(signer_info.UnauthAttrs.cAttr):
                oid = signer_info.UnauthAttrs.rgAttr[i].pszObjId
                if oid in (
                    b"1.2.840.113549.1.9.6",          # szOID_RSA_counterSign
                    b"1.3.6.1.4.1.311.3.3.1",         # RFC3161 timestamp counter-signature
                ):
                    info.timestamp_present = True
                    break

        # Passendes Zertifikat im Store nach Issuer + SerialNumber suchen
        search_cert = CERT_INFO()
        search_cert.Issuer = signer_info.Issuer
        search_cert.SerialNumber = signer_info.SerialNumber

        cert_ctx = crypt32.CertFindCertificateInStore(
            h_store,
            ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            ctypes.byref(search_cert),
            None,
        )
        if not cert_ctx:
            return

        info.signer_cn = _cert_get_name(crypt32, cert_ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0)
        info.signer_subject = _cert_get_name(crypt32, cert_ctx, CERT_NAME_RDN_TYPE, 0)
        info.issuer_cn = _cert_get_name(crypt32, cert_ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG)
        info.issuer_subject = _cert_get_name(crypt32, cert_ctx, CERT_NAME_RDN_TYPE, CERT_NAME_ISSUER_FLAG)
        info.thumbprint = _cert_get_thumbprint(crypt32, cert_ctx)
        info.eku_oids = _cert_get_ekus(crypt32, cert_ctx)
        if cert_ctx.contents.pCertInfo:
            info.not_before = _filetime_to_iso(cert_ctx.contents.pCertInfo.contents.NotBefore)
            info.not_after = _filetime_to_iso(cert_ctx.contents.pCertInfo.contents.NotAfter)
    finally:
        if cert_ctx:
            crypt32.CertFreeCertificateContext(cert_ctx)
        if h_msg:
            crypt32.CryptMsgClose(h_msg)
        if h_store:
            crypt32.CertCloseStore(h_store, 0)


def verify_file_whql_signature(file_path: str | Path) -> WhqlSignatureInfo:
    """Prüft eine .cat- oder .sys/.dll-Datei kryptografisch auf gültige Microsoft WHQL-Signatur."""
    p = Path(file_path)
    info = WhqlSignatureInfo(file_path=str(p))

    if not p.is_file():
        info.trust_level = WhqlTrustLevel.UNKNOWN
        info.status_message = f"Datei nicht gefunden: {p}"
        return info

    try:
        wintrust, crypt32, _ = _load_win32_crypto()
    except Exception as exc:
        info.trust_level = WhqlTrustLevel.UNKNOWN
        info.status_message = f"Win32-Kryptografie-API konnte nicht geladen werden: {exc}"
        return info

    status = _run_win_verify_trust(wintrust, str(p))
    info.winverify_status_hex = f"0x{status:08X}"
    info.status_message = WINVERIFY_MESSAGES_DE.get(
        status, f"Signaturprüfungs-Code {info.winverify_status_hex}."
    )
    info.is_valid_signature = status == 0

    _extract_signer_certificate(crypt32, str(p), info)

    # Strikte WHQL-Klassifizierung
    if status == 0x800B0100:
        info.trust_level = WhqlTrustLevel.UNSIGNED
        info.is_whql_certified = False
        return info

    if status != 0:
        info.trust_level = WhqlTrustLevel.INVALID_TAMPERED
        info.is_whql_certified = False
        return info

    # Signatur ist kryptografisch gültig -> jetzt strikte Microsoft-WHQL-Prüfung!
    eku_set = set(info.eku_oids)
    has_whql_eku = bool(eku_set.intersection(WHQL_EKU_OIDS))
    cn_match = info.signer_cn in TRUSTED_WHQL_SUBJECT_CNS
    issuer_match = any(
        marker.lower() in (info.issuer_cn + " " + info.issuer_subject).lower()
        for marker in TRUSTED_MICROSOFT_ISSUER_MARKERS
    )

    if cn_match and issuer_match and has_whql_eku:
        if OID_WINDOWS_SYSTEM_COMPONENT in eku_set and info.signer_cn == "Microsoft Windows":
            info.trust_level = WhqlTrustLevel.MICROSOFT_INBOX
        else:
            info.trust_level = WhqlTrustLevel.WHQL_VERIFIED
        info.is_whql_certified = True
    else:
        info.trust_level = WhqlTrustLevel.SIGNED_NON_WHQL
        info.is_whql_certified = False

    return info


def _calc_catalog_hash_hex(wintrust, kernel32, file_path: Path, alg: str) -> Optional[str]:
    """Berechnet den Windows-Authenticode/Catalog-Hash einer Datei via CryptCATAdminCalcHashFromFileHandle2."""
    h_cat_admin = wt.HANDLE(0)
    if not wintrust.CryptCATAdminAcquireContext2(
        ctypes.byref(h_cat_admin), None, alg, None, 0
    ):
        return None
    h_file = INVALID_HANDLE_VALUE
    try:
        h_file = kernel32.CreateFileW(
            str(file_path),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if not h_file or h_file == INVALID_HANDLE_VALUE:
            return None

        cb_hash = wt.DWORD(0)
        wintrust.CryptCATAdminCalcHashFromFileHandle2(
            h_cat_admin, h_file, ctypes.byref(cb_hash), None, 0
        )
        if cb_hash.value == 0:
            return None

        buf = (ctypes.c_ubyte * cb_hash.value)()
        if not wintrust.CryptCATAdminCalcHashFromFileHandle2(
            h_cat_admin, h_file, ctypes.byref(cb_hash), buf, 0
        ):
            return None

        return bytes(buf[:cb_hash.value]).hex().upper()
    finally:
        if h_file and h_file != INVALID_HANDLE_VALUE:
            kernel32.CloseHandle(h_file)
        wintrust.CryptCATAdminReleaseContext(h_cat_admin, 0)


def verify_catalog_members(
    catalog_path: str | Path,
    files_to_verify: list[Path],
) -> tuple[int, list[str]]:
    """Prüft für jede Datei, ob ihr kryptografischer Hash im signierten .cat-Katalog enthalten ist.

    Returns:
        (verified_count, failed_file_names)
    """
    cat_p = Path(catalog_path)
    if not cat_p.is_file():
        return 0, [f.name for f in files_to_verify]

    wintrust, _, kernel32 = _load_win32_crypto()
    h_cat = wintrust.CryptCATOpen(str(cat_p), 0, None, 0, 0)
    if not h_cat or h_cat == INVALID_HANDLE_VALUE:
        return 0, [f.name for f in files_to_verify]

    verified = 0
    failed: list[str] = []
    try:
        for fpath in files_to_verify:
            if not fpath.is_file():
                failed.append(f"{fpath.name} (Datei fehlt)")
                continue
            matched = False
            # Microsoft-Kataloge nutzen SHA256 (modern) oder SHA1 (ältere WHQL-Pakete)
            for alg in ("SHA256", "SHA1"):
                h_hex = _calc_catalog_hash_hex(wintrust, kernel32, fpath, alg)
                if not h_hex:
                    continue
                member_ptr = wintrust.CryptCATGetMemberInfo(h_cat, h_hex)
                if member_ptr:
                    matched = True
                    break
            if matched:
                verified += 1
            else:
                failed.append(fpath.name)
    finally:
        wintrust.CryptCATClose(h_cat)

    return verified, failed


def verify_driver_package_whql(
    catalog_path: str | Path,
    member_files: list[Path],
) -> WhqlSignatureInfo:
    """Vollständige WHQL-Prüfung eines Treiberpakets: Signatur + EKU + Kette + alle Datei-Hashes."""
    info = verify_file_whql_signature(catalog_path)
    info.catalog_path = str(catalog_path)

    if not info.is_valid_signature:
        info.is_whql_certified = False
        return info

    if not member_files:
        info.is_whql_certified = False
        info.status_message = "Keine Paketdateien für die Katalog-Integritätsprüfung angegeben."
        return info

    verified_count, failed_files = verify_catalog_members(catalog_path, member_files)
    info.verified_member_files = verified_count
    info.failed_member_files = failed_files
    if failed_files:
        # Wenn eine Datei nicht im signierten Katalog steht -> Manipulation/Unvollständigkeit!
        info.is_whql_certified = False
        info.trust_level = WhqlTrustLevel.INVALID_TAMPERED
        info.status_message = (
            f"Katalog-Hash-Prüfung fehlgeschlagen für {len(failed_files)} Datei(en): "
            + ", ".join(failed_files[:5])
        )
    return info
