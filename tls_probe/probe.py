"""Core TLS probe: one handshake against one explicitly selected endpoint.

Phases: name resolution, TCP connect, TLS handshake. Each phase has its own
bounded deadline (docs/handshake-timeout-policy.md) and elapsed-time record.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import re
import math
import os
import socket
import ssl
import tempfile
import time

from tls_probe import __version__
from tls_probe.certinfo import format_name, validity_fields
from tls_probe.errors import (
    HOSTNAME_MISMATCH,
    classify_certificate_error,
    classify_transport_error,
    make_error,
)
from tls_probe.hostmatch import certificate_identity, matches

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
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in host):
        raise ValueError("host must not contain control characters")
    if ":" in host:
        # Colons are only legitimate inside IPv6 literals; anything else is an
        # embedded port or garbage and must be rejected before DNS.
        candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
        try:
            ipaddress.ip_address(candidate)
        except ValueError as exc:
            raise ValueError(
                "host must not contain an embedded port; pass the port separately"
            ) from exc
    elif re.fullmatch(r"[0-9.]+", host):
        # Dotted literals must parse as IPv4; never send them to DNS.
        try:
            ipaddress.IPv4Address(host)
        except ValueError as exc:
            raise ValueError(f"malformed IPv4 address literal: {host!r}") from exc
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer from 1 to 65535")
    _validate_timeout("timeout", timeout)
    _validate_timeout("handshake_timeout", handshake_timeout)


def _validate_sni(sni_name: str | None) -> None:
    if sni_name is None:
        return
    if not isinstance(sni_name, str) or not sni_name or sni_name != sni_name.strip():
        raise ValueError("sni must be a non-empty DNS hostname")
    if any(ch.isspace() or ch in "/?#@" for ch in sni_name):
        raise ValueError("sni must not contain URL paths, credentials or whitespace")


def _now_rfc3339() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _result(host: str, port: int, insecure: bool, sni: str | None,
            verification_name: str, **fields: object) -> dict[str, object]:
    """Assemble the versioned result envelope shared by all outcomes."""
    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "tls-probe", "version": __version__},
        "observed_at": _now_rfc3339(),
        "target": {"host": host, "port": port, "sni": sni,
                   "verification_name": verification_name},
        "verification": "disabled" if insecure else "enabled",
    }
    result.update(fields)
    return result


def _error_result(host: str, port: int, insecure: bool, sni: str | None,
                  verification_name: str, phase: str,
                  address: str | None, address_family: str | None,
                  timings: dict[str, float | None], error: dict[str, object],
                  certificate: dict | None = None) -> dict[str, object]:
    return _result(
        host, port, insecure, sni, verification_name,
        status="error",
        connected=False,
        connection={
            "phase": phase,
            "resolved_address": address,
            "address_family": address_family,
            "elapsed_ms": timings,
        },
        tls=None,
        certificate=certificate,
        error=error,
    )


def _elapsed(start: float) -> float:
    return (time.monotonic() - start) * 1000.0


def _round_timings(timings: dict[str, float | None]) -> dict[str, float | None]:
    return {key: (round(value, 1) if value is not None else None)
            for key, value in timings.items()}


def _decode_der(der: bytes) -> dict | None:
    """Decode a DER certificate with the only stdlib DER parser available.

    ssl._ssl._test_decode_cert is a private but long-stable helper; when it is
    missing the output simply reports no certificate rather than failing.
    """
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None or not der:
        return None
    path = None
    try:
        handle, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(handle, "wb") as pem:
            pem.write(ssl.DER_cert_to_PEM_cert(der).encode("ascii"))
        return decoder(path)
    except Exception:
        return None
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _fetch_presented(host: str, port: int, connect_timeout: float,
                     handshake_timeout: float) -> tuple[dict, bytes] | None:
    """One diagnostic reconnect with verification disabled to capture the peer
    certificate the server actually presented. Never used as evidence of trust."""
    try:
        with socket.create_connection((host, port), timeout=connect_timeout) as raw:
            raw.settimeout(handshake_timeout)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with context.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                parsed = _decode_der(der)
                return (parsed, der) if parsed else None
    except (OSError, ssl.SSLError):
        return None


def _presented_verdict(presented: tuple[dict, bytes], category: str,
                       host: str) -> dict[str, object]:
    """Certificate details from the presented peer certificate, plus verdicts."""
    parsed, der = presented
    sans, common_name = certificate_identity(parsed)
    certificate: dict[str, object] = {
        "subject": format_name(parsed.get("subject")),
        "issuer": format_name(parsed.get("issuer")),
        "not_before": parsed.get("notBefore"),
        "not_after": parsed.get("notAfter"),
        "subject_alt_names": [[kind, value] for kind, value in sans],
        "sha256_fingerprint": hashlib.sha256(der).hexdigest() if der else None,
        # A hostname-only failure is the one case where the chain itself
        # verified fine; every other certificate category fails the chain.
        "chain_valid": category == HOSTNAME_MISMATCH,
        "hostname_valid": matches(sans, common_name, host),
    }
    certificate.update(validity_fields(certificate))
    return certificate


def _resolve(host: str, ip_literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
             port: int) -> list[tuple]:
    """Return candidate sockaddr entries in resolver order (or one for a literal)."""
    if ip_literal is not None:
        family = socket.AF_INET6 if ip_literal.version == 6 else socket.AF_INET
        sockaddr = (str(ip_literal), port) if ip_literal.version == 4 else (str(ip_literal), port, 0, 0)
        return [(family, socket.SOCK_STREAM, 0, "", sockaddr)]
    return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)


def context_of(insecure: bool, ca_file: str | None = None) -> ssl.SSLContext:
    """Build the client context; verification is enabled unless explicitly insecure."""
    if insecure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=ca_file)


def probe(host: str, port: int = 443, timeout: float = 3.0,
          handshake_timeout: float | None = None, insecure: bool = False,
          alpn: list[str] | None = None, ca_file: str | None = None,
          sni_name: str | None = None) -> dict[str, object]:
    """Perform one TLS handshake. Certificate verification is on by default."""
    hs_timeout = _validate_timeout("handshake_timeout", handshake_timeout) \
        if handshake_timeout is not None else timeout
    _validate(host, port, timeout, hs_timeout)
    _validate_sni(sni_name)
    if alpn is not None and (not isinstance(alpn, list) or not alpn
                             or not all(isinstance(p, str) and p for p in alpn)):
        raise ValueError("alpn must be a non-empty list of protocol names")

    try:
        literal_candidate = host
        if literal_candidate.startswith("[") and literal_candidate.endswith("]"):
            literal_candidate = literal_candidate[1:-1]  # bracketed IPv6 literal
        ip_literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(literal_candidate)
    except ValueError:
        ip_literal = None

    # The verification identity is the operator's configured target unless an
    # explicit SNI override is supplied; overrides are always reported.
    verification_name = sni_name or host
    if ip_literal is not None and sni_name is None:
        verification_name = str(ip_literal)  # canonical literal, brackets removed
    # For IP literals no SNI is sent and the certificate must match the IP.
    sni = None if ip_literal is not None else verification_name
    timings: dict[str, float | None] = {"resolve": None, "connect": None,
                                        "handshake": None, "total": None}
    address = None
    address_family = None
    probe_start = time.monotonic()

    try:
        resolve_start = time.monotonic()
        candidates = _resolve(host, ip_literal, port)
        if ip_literal is None:  # literals skip resolution entirely
            timings["resolve"] = _elapsed(resolve_start)
    except (socket.gaierror, OSError) as exc:
        timings["total"] = _elapsed(probe_start)
        return _error_result(host, port, insecure, sni, verification_name, "resolve", address, address_family,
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
        return _error_result(host, port, insecure, sni, verification_name, "connect", address, address_family,
                             _round_timings(timings), error)

    hs_deadline = time.monotonic() + hs_timeout
    sock.settimeout(max(hs_deadline - time.monotonic(), 0.001))
    handshake_start = time.monotonic()
    context = context_of(insecure, ca_file)
    if alpn:
        context.set_alpn_protocols(alpn)
    try:
        with context.wrap_socket(sock, server_hostname=verification_name) as tls:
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
                host, port, insecure, sni, verification_name,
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
        category = classify_certificate_error(exc)
        presented = _fetch_presented(host, port, timeout, hs_timeout)
        certificate = _presented_verdict(presented, category, host) if presented else None
        return _error_result(host, port, insecure, sni, verification_name, "handshake", address, address_family,
                             _round_timings(timings), make_error(category, str(exc)),
                             certificate=certificate)
    except (ssl.SSLError, TimeoutError, socket.timeout, OSError) as exc:
        timings["handshake"] = _elapsed(handshake_start)
        timings["total"] = _elapsed(probe_start)
        return _error_result(host, port, insecure, sni, verification_name, "handshake", address, address_family,
                             _round_timings(timings),
                             make_error(classify_transport_error(exc, "handshake"), str(exc)))
