"""Core TLS probe: one handshake against one explicitly selected endpoint."""
from __future__ import annotations

import datetime as _dt
import hashlib
import math
import socket
import ssl

from tls_probe import __version__

SCHEMA_VERSION = 1


def _validate(host: str, port: int, timeout: float) -> None:
    if not isinstance(host, str) or not host or host != host.strip():
        raise ValueError("host must be a non-empty hostname or IP address")
    if any(ch.isspace() or ch in "/?#@" for ch in host):
        raise ValueError("host must not contain URL paths, credentials or whitespace")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer from 1 to 65535")
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or timeout <= 0 or timeout > 30):
        raise ValueError("timeout must be finite and between 0 and 30 seconds")


def _name_parts(value: object) -> list[list[str]]:
    parts: list[list[str]] = []
    if isinstance(value, tuple):
        for group in value:
            if isinstance(group, tuple):
                for pair in group:
                    if isinstance(pair, tuple) and len(pair) == 2:
                        parts.append([str(pair[0]), str(pair[1])])
    return parts


def _now_rfc3339() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _result(host: str, port: int, insecure: bool, **fields: object) -> dict[str, object]:
    """Assemble the versioned result envelope shared by all outcomes."""
    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "tls-probe", "version": __version__},
        "observed_at": _now_rfc3339(),
        "target": {"host": host, "port": port},
        "verification": "disabled" if insecure else "enabled",
    }
    result.update(fields)
    return result


def probe(host: str, port: int = 443, timeout: float = 3.0,
          insecure: bool = False) -> dict[str, object]:
    """Perform one TLS handshake. Certificate verification is on by default."""
    _validate(host, port, timeout)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) if insecure else ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                der = tls.getpeercert(binary_form=True)
                cipher = tls.cipher() or (None, None, None)
                return _result(
                    host, port, insecure,
                    status="success",
                    connected=True,
                    tls={
                        "version": tls.version(),
                        "cipher": cipher[0],
                        "cipher_bits": cipher[2],
                    },
                    certificate={
                        "subject": _name_parts(cert.get("subject")),
                        "issuer": _name_parts(cert.get("issuer")),
                        "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter"),
                        "subject_alt_names": [
                            [str(kind), str(name)] for kind, name in cert.get("subjectAltName", ())
                        ],
                        "sha256_fingerprint": hashlib.sha256(der).hexdigest() if der else None,
                    },
                    error=None,
                )
    except ssl.SSLCertVerificationError as exc:
        return _result(
            host, port, insecure=False,
            status="error",
            connected=False,
            certificate=None,
            error={"category": "certificate_validation", "message": str(exc)},
        )
    except (OSError, ssl.SSLError) as exc:
        return _result(
            host, port, insecure,
            status="error",
            connected=False,
            certificate=None,
            error={"category": "connection_or_handshake", "message": str(exc)},
        )
