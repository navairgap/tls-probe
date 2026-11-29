"""Core TLS probe: one handshake against one explicitly selected endpoint.

Phases: name resolution, TCP connect, TLS handshake. Each phase has its own
bounded deadline (docs/handshake-timeout-policy.md) and elapsed-time record.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import math
import socket
import ssl
import time

from tls_probe import __version__
from tls_probe.certinfo import format_name, validity_fields
from tls_probe.errors import (
    classify_certificate_error,
    classify_transport_error,
    make_error,
)

SCHEMA_VERSION = 1
_MAX_TIMEOUT = 30.0
_FAMILIES = {socket.AF_INET: "ipv4", socket.AF_INET6: "ipv6"}


def _validate_timeout(name: str, value: object) -> float:
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or not math.isfinite(value) or value <= 0 or value > _MAX_TIMEOUT):
        raise ValueError(f"{name} must be finite and between 0 and {int(_MAX_TIMEOUT)} seconds")
    return float(value)


def _validate(host: str, port: int, timeout: float, handshake_timeout: float) -> None:
    if not isinstance(host, str) or not host or host != host.strip():
        raise ValueError("host must be a non-empty hostname or IP address")
    if any(ch.isspace() or ch in "/?#@" for ch in host):
        raise ValueError("host must not contain URL paths, credentials or whitespace")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer from 1 to 65535")
    _validate_timeout("timeout", timeout)
    _validate_timeout("handshake_timeout", handshake_timeout)


def _now_rfc3339() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _result(host: str, port: int, insecure: bool, sni: str | None,
            **fields: object) -> dict[str, object]:
    """Assemble the versioned result envelope shared by all outcomes."""
    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "tls-probe", "version": __version__},
        "observed_at": _now_rfc3339(),
        "target": {"host": host, "port": port, "sni": sni, "verification_name": host},
        "verification": "disabled" if insecure else "enabled",
    }
    result.update(fields)
    return result


def _error_result(host: str, port: int, insecure: bool, sni: str | None, phase: str,
                  address: str | None, address_family: str | None,
                  timings: dict[str, float | None],
                  error: dict[str, object]) -> dict[str, object]:
    return _result(
        host, port, insecure, sni,
        status="error",
        connected=False,
        connection={
            "phase": phase,
            "resolved_address": address,
            "address_family": address_family,
            "elapsed_ms": timings,
        },
        tls=None,
        certificate=None,
        error=error,
    )


def _elapsed(start: float) -> float:
    return (time.monotonic() - start) * 1000.0


def _round_timings(timings: dict[str, float | None]) -> dict[str, float | None]:
    return {key: (round(value, 1) if value is not None else None)
            for key, value in timings.items()}


def _resolve(host: str, ip_literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
             port: int) -> list[tuple]:
    """Return candidate sockaddr entries in resolver order (or one for a literal)."""
    if ip_literal is not None:
        family = socket.AF_INET6 if ip_literal.version == 6 else socket.AF_INET
        sockaddr = (str(ip_literal), port) if ip_literal.version == 4 else (str(ip_literal), port, 0, 0)
        return [(family, socket.SOCK_STREAM, 0, "", sockaddr)]
    return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)


def context_of(insecure: bool) -> ssl.SSLContext:
    """Build the client context; verification is enabled unless explicitly insecure."""
    if insecure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context()


def probe(host: str, port: int = 443, timeout: float = 3.0,
          handshake_timeout: float | None = None, insecure: bool = False,
          alpn: list[str] | None = None) -> dict[str, object]:
    """Perform one TLS handshake. Certificate verification is on by default."""
    hs_timeout = _validate_timeout("handshake_timeout", handshake_timeout) \
        if handshake_timeout is not None else timeout
    _validate(host, port, timeout, hs_timeout)
    if alpn is not None and (not isinstance(alpn, list) or not alpn
                             or not all(isinstance(p, str) and p for p in alpn)):
        raise ValueError("alpn must be a non-empty list of protocol names")

    try:
        ip_literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    # For IP literals no SNI is sent and the certificate must match the IP.
    sni = None if ip_literal is not None else host
    timings: dict[str, float | None] = {"resolve": None, "connect": None,
                                        "handshake": None, "total": None}
    address = None
    address_family = None
    probe_start = time.monotonic()

    try:
        resolve_start = time.monotonic()
        candidates = _resolve(host, ip_literal, port)
        timings["resolve"] = _elapsed(resolve_start)
    except (socket.gaierror, OSError) as exc:
        timings["total"] = _elapsed(probe_start)
        return _error_result(host, port, insecure, sni, "resolve", address, address_family,
                             _round_timings(timings),
                             make_error(classify_transport_error(exc, "connect"), str(exc)))

    connect_deadline = time.monotonic() + timeout
    sock = None
    last_error: Exception | None = None
    for entry in candidates:
        family, socktype, proto, _canonname, sockaddr = entry
        remaining = connect_deadline - time.monotonic()
        if remaining <= 0:
            last_error = TimeoutError("connect deadline exceeded")
            continue
        connect_start = time.monotonic()
        try:
            candidate = socket.socket(family, socktype, proto)
            candidate.settimeout(remaining)
            candidate.connect(sockaddr)
        except OSError as exc:
            last_error = exc
            try:
                candidate.close()
            except OSError:
                pass
            continue
        timings["connect"] = _elapsed(connect_start)
        sock = candidate
        address = sockaddr[0]
        address_family = _FAMILIES.get(family)
        break

    if sock is None:
        timings["total"] = _elapsed(probe_start)
        error = make_error(classify_transport_error(last_error or OSError("connect failed"),
                                                    "connect"), str(last_error))
        return _error_result(host, port, insecure, sni, "connect", address, address_family,
                             _round_timings(timings), error)

    hs_deadline = time.monotonic() + hs_timeout
    sock.settimeout(max(hs_deadline - time.monotonic(), 0.001))
    handshake_start = time.monotonic()
    context = context_of(insecure)
    if alpn:
        context.set_alpn_protocols(alpn)
    try:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            timings["handshake"] = _elapsed(handshake_start)
            timings["total"] = _elapsed(probe_start)
            cert = tls.getpeercert()
            der = tls.getpeercert(binary_form=True)
            cipher = tls.cipher() or (None, None, None)
            certificate = {
                "subject": format_name(cert.get("subject")),
                "issuer": format_name(cert.get("issuer")),
                "not_before": cert.get("notBefore"),
                "not_after": cert.get("notAfter"),
                "subject_alt_names": [
                    [str(kind), str(name)] for kind, name in cert.get("subjectAltName", ())
                ],
                "sha256_fingerprint": hashlib.sha256(der).hexdigest() if der else None,
                # Verification passed: both checks hold. In insecure mode the
                # verdicts are unknown, never a false negative.
                "chain_valid": None if insecure else True,
                "hostname_valid": None if insecure else True,
            }
            certificate.update(validity_fields(certificate))
            return _result(
                host, port, insecure, sni,
                status="success",
                connected=True,
                connection={"phase": "complete", "resolved_address": address,
                            "address_family": address_family,
                            "elapsed_ms": _round_timings(timings)},
                tls={
                    "version": tls.version(),
                    "cipher": cipher[0],
                    "cipher_bits": cipher[2],
                    "alpn": tls.selected_alpn_protocol(),
                },
                certificate=certificate,
                error=None,
            )
    except ssl.SSLCertVerificationError as exc:
        timings["handshake"] = _elapsed(handshake_start)
        timings["total"] = _elapsed(probe_start)
        return _error_result(host, port, insecure, sni, "handshake", address, address_family,
                             _round_timings(timings),
                             make_error(classify_certificate_error(exc), str(exc)))
    except (ssl.SSLError, TimeoutError, socket.timeout, OSError) as exc:
        timings["handshake"] = _elapsed(handshake_start)
        timings["total"] = _elapsed(probe_start)
        return _error_result(host, port, insecure, sni, "handshake", address, address_family,
                             _round_timings(timings),
                             make_error(classify_transport_error(exc, "handshake"), str(exc)))
