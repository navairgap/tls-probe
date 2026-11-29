"""Stable machine-readable error categories and exception classification.

Category names are a compatibility contract (see docs/output-compatibility.md):
scripts branch on them, so they must not be renamed within schema version 1.
"""
from __future__ import annotations

import socket
import ssl

INVALID_INPUT = "invalid_input"
DNS_ERROR = "dns_error"
CONNECT_TIMEOUT = "connect_timeout"
CONNECTION_REFUSED = "connection_refused"
CONNECT_ERROR = "connect_error"
HANDSHAKE_TIMEOUT = "handshake_timeout"
HANDSHAKE_ERROR = "handshake_error"
CERTIFICATE_UNTRUSTED = "certificate_untrusted"
CERTIFICATE_EXPIRED = "certificate_expired"
HOSTNAME_MISMATCH = "hostname_mismatch"
CLIENT_UNSUPPORTED = "client_unsupported"
INTERNAL_ERROR = "internal_error"

DEFAULT_MESSAGES = {
    DNS_ERROR: "could not resolve the requested hostname",
    CONNECT_TIMEOUT: "the TCP connection timed out",
    CONNECTION_REFUSED: "the target refused the TCP connection",
    CONNECT_ERROR: "the TCP connection failed",
    HANDSHAKE_TIMEOUT: "the TLS handshake timed out",
    HANDSHAKE_ERROR: "the TLS handshake failed",
    CERTIFICATE_UNTRUSTED: "the certificate chain is not trusted",
    CERTIFICATE_EXPIRED: "the certificate has expired",
    HOSTNAME_MISMATCH: "the certificate does not match the requested name",
    CLIENT_UNSUPPORTED: "the local TLS stack cannot attempt this protocol version",
    INTERNAL_ERROR: "an unexpected internal error occurred",
}

# OpenSSL certificate verify codes that identify which check failed. Codes
# 61/62 are the classic hostname/IP mismatches; newer OpenSSL reports IP
# address mismatch as 64.
_VERIFY_CODES_HOSTNAME = frozenset({61, 62, 63, 64})
_VERIFY_CODES_EXPIRED = frozenset({10})  # X509_V_ERR_CERT_HAS_EXPIRED


def make_error(category: str, detail: str | None = None) -> dict[str, object]:
    """Build the JSON error object: stable category, human message, raw detail."""
    error: dict[str, object] = {
        "category": category,
        "message": DEFAULT_MESSAGES.get(category, category),
    }
    if detail:
        error["detail"] = detail
    return error


def classify_certificate_error(exc: Exception) -> str:
    """Map a certificate verification failure to its specific category."""
    code = getattr(exc, "verify_code", None)
    if code in _VERIFY_CODES_HOSTNAME:
        return HOSTNAME_MISMATCH
    if code in _VERIFY_CODES_EXPIRED:
        return CERTIFICATE_EXPIRED
    return CERTIFICATE_UNTRUSTED


def classify_transport_error(exc: Exception, phase: str) -> str:
    """Map a socket or TLS exception to a category for the given phase."""
    if isinstance(exc, socket.gaierror):
        return DNS_ERROR
    if isinstance(exc, ConnectionRefusedError):
        return CONNECTION_REFUSED
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return CONNECT_TIMEOUT if phase == "connect" else HANDSHAKE_TIMEOUT
    if isinstance(exc, ssl.SSLError):
        return HANDSHAKE_ERROR
    return CONNECT_ERROR if phase == "connect" else HANDSHAKE_ERROR
