"""Human-readable rendering of probe results; diagnostics go to stderr."""
from __future__ import annotations

_WARNING_WINDOW_DAYS = 30


def render_human(result: dict[str, object]) -> str:
    """Render one probe result as a short aligned summary."""
    target = result["target"]
    lines = [f"tls-probe {result['tool']['version']}: {target['host']}:{target['port']}"]

    def add(label: str, value: str) -> None:
        lines.append(f"  {label:<15} {value}")

    add("status", str(result["status"]))
    add("verification", str(result["verification"]))

    connection = result.get("connection") or {}
    if connection.get("resolved_address"):
        add("resolved", f"{connection['resolved_address']} ({connection.get('address_family')})")
    if connection.get("phase") and result["status"] != "success":
        add("failed phase", str(connection["phase"]))

    timings = connection.get("elapsed_ms") or {}
    parts = [f"{phase} {value:.1f} ms" for phase in ("resolve", "connect", "handshake", "total")
             if (value := timings.get(phase)) is not None]
    if parts:
        add("timings", " | ".join(parts))

    if result["status"] == "success":
        tls = result.get("tls") or {}
        if tls.get("version"):
            add("TLS version", str(tls["version"]))
        cipher_bits = tls.get("cipher_bits")
        cipher = str(tls.get("cipher"))
        add("cipher", f"{cipher} ({cipher_bits} bits)" if cipher_bits else cipher)
        if tls.get("alpn"):
            add("ALPN", str(tls["alpn"]))

    certificate = result.get("certificate")
    if certificate:
        add("certificate", str(certificate.get("subject") or "(unavailable)"))
        if certificate.get("issuer"):
            add("issuer", str(certificate["issuer"]))
        if certificate.get("not_after_utc"):
            valid_until = str(certificate["not_after_utc"])
            days = certificate.get("days_remaining")
            if days is not None:
                valid_until += " (expired)" if certificate["expired"] else f" ({days} days remaining)"
            add("valid until", valid_until)
        if certificate.get("sha256_fingerprint"):
            add("fingerprint", str(certificate["sha256_fingerprint"]))
        sans = certificate.get("subject_alt_names") or []
        if sans:
            add("SANs", ", ".join(f"{kind}:{value}" for kind, value in sans))
        verdicts = []
        if certificate.get("chain_valid") is not None:
            verdicts.append("chain " + ("valid" if certificate["chain_valid"] else "INVALID"))
        if certificate.get("hostname_valid") is not None:
            verdicts.append("hostname " + ("valid" if certificate["hostname_valid"] else "INVALID"))
        if verdicts:
            add("checks", ", ".join(verdicts))

    error = result.get("error")
    if error:
        add("error", f"{error['category']} - {error['message']}")
        if error.get("detail"):
            add("detail", str(error["detail"]))

    return "\n".join(lines)


def render_scan_human(result: dict[str, object]) -> str:
    """Render a version-scan document as a compact table."""
    target = result["target"]
    lines = [f"tls-probe {result['tool']['version']}: {target['host']}:{target['port']}"
             " (protocol version scan; verification disabled)"]
    for entry in result["results"]:
        if entry["supported"]:
            detail = " / ".join(str(v) for v in (entry["negotiated"], entry["cipher"]) if v)
            lines.append(f"  {entry['version']:<9} supported     {detail}")
        else:
            lines.append(f"  {entry['version']:<9} not supported {entry['category']}")
    return "\n".join(lines)


def expiry_warnings(result: dict[str, object]) -> list[str]:
    """Warnings about certificate expiry; printed to stderr in every mode."""
    certificate = result.get("certificate") or {}
    days = certificate.get("days_remaining")
    if days is None:
        return []
    host = result["target"]["host"]
    if certificate.get("expired"):
        return [f"warning: certificate for {host} has EXPIRED"]
    if days <= _WARNING_WINDOW_DAYS:
        return [f"warning: certificate for {host} expires in {days} day(s)"]
    return []
