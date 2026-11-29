"""TLS protocol version scan: attempt one handshake per protocol version.

Scanning answers a different question than the single probe: which protocol
versions the endpoint will complete a handshake for. Each attempt therefore
runs with verification disabled and is reported as protocol support only,
never as evidence that a certificate is trusted.
"""
from __future__ import annotations

import socket
import ssl
import time

from tls_probe import __version__
from tls_probe.errors import CLIENT_UNSUPPORTED, HANDSHAKE_TIMEOUT, HANDSHAKE_ERROR, \
    CONNECTION_REFUSED, CONNECT_TIMEOUT, CONNECT_ERROR, DNS_ERROR, DEFAULT_MESSAGES
from tls_probe.probe import SCHEMA_VERSION, _now_rfc3339

# Versions probed, in protocol order. TLS 1.0/1.1 are usually refused by the
# local stack on modern OpenSSL builds; that is reported per version.
_SCAN_VERSIONS = (
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)


def _attempt_version(host: str, port: int, version_name: str,
                     version: ssl.TLSVersion, connect_timeout: float,
                     handshake_timeout: float) -> dict[str, object]:
    """One bounded handshake attempt pinned to a single protocol version."""
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=connect_timeout) as raw:
            raw.settimeout(handshake_timeout)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = version
            context.maximum_version = version
            with context.wrap_socket(raw, server_hostname=host) as tls:
                return {
                    "version": version_name,
                    "supported": True,
                    "category": None,
                    "message": None,
                    "negotiated": tls.version(),
                    "cipher": (tls.cipher() or (None,))[0],
                    "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1),
                }
    except ssl.SSLError as exc:
        # A local SECLEVEL refusal means the client cannot even try this version.
        elapsed = round((time.monotonic() - start) * 1000.0, 1)
        reason = str(exc).lower()
        if "no protocols available" in reason or "protocol version" in reason:
            return {"version": version_name, "supported": False,
                    "category": CLIENT_UNSUPPORTED, "message": DEFAULT_MESSAGES[CLIENT_UNSUPPORTED],
                    "negotiated": None, "cipher": None, "elapsed_ms": elapsed}
        return {"version": version_name, "supported": False,
                "category": HANDSHAKE_ERROR, "message": DEFAULT_MESSAGES[HANDSHAKE_ERROR],
                "negotiated": None, "cipher": None, "elapsed_ms": elapsed,
                "detail": str(exc)}
    except ValueError:
        # Some local stacks refuse to configure legacy versions at all.
        return {"version": version_name, "supported": False,
                "category": CLIENT_UNSUPPORTED, "message": DEFAULT_MESSAGES[CLIENT_UNSUPPORTED],
                "negotiated": None, "cipher": None,
                "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1)}
    except socket.gaierror as exc:
        return {"version": version_name, "supported": False, "category": DNS_ERROR,
                "message": DEFAULT_MESSAGES[DNS_ERROR], "negotiated": None,
                "cipher": None, "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1)}
    except ConnectionRefusedError as exc:
        return {"version": version_name, "supported": False, "category": CONNECTION_REFUSED,
                "message": DEFAULT_MESSAGES[CONNECTION_REFUSED], "negotiated": None,
                "cipher": None, "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1)}
    except (TimeoutError, socket.timeout) as exc:
        return {"version": version_name, "supported": False, "category": HANDSHAKE_TIMEOUT,
                "message": DEFAULT_MESSAGES[HANDSHAKE_TIMEOUT], "negotiated": None,
                "cipher": None, "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1)}
    except OSError as exc:
        return {"version": version_name, "supported": False, "category": CONNECT_ERROR,
                "message": DEFAULT_MESSAGES[CONNECT_ERROR], "negotiated": None,
                "cipher": None, "elapsed_ms": round((time.monotonic() - start) * 1000.0, 1)}


def scan_versions(host: str, port: int = 443, timeout: float = 3.0,
                  handshake_timeout: float | None = None) -> dict[str, object]:
    """Probe every supported protocol version; returns a version-scan document."""
    hs_timeout = handshake_timeout if handshake_timeout is not None else timeout
    results = [_attempt_version(host, port, name, version, timeout, hs_timeout)
               for name, version in _SCAN_VERSIONS]
    pre_handshake = (DNS_ERROR, CONNECT_TIMEOUT, CONNECTION_REFUSED, CONNECT_ERROR)
    reached = any(entry["category"] not in pre_handshake for entry in results)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "tls-probe", "version": __version__},
        "observed_at": _now_rfc3339(),
        "type": "version_scan",
        "target": {"host": host, "port": port},
        "verification": "disabled",
        "results": results,
        "reachable": reached,
    }
