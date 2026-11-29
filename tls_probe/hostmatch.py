"""Independent certificate hostname matching (RFC 6125 subset).

Used to report hostname verification independently of chain trust so a valid
chain for the wrong name can never read as a verified target. Wildcards are
accepted only as a complete leftmost label ("*.example.test"); partial
wildcards and multi-label wildcards are rejected. Names must already be in
ASCII form (punycode); IDNA processing is out of scope.
"""
from __future__ import annotations

import ipaddress


def _match_pattern(pattern: str, host: str) -> bool:
    if "*" not in pattern:
        return pattern == host
    pattern_labels = pattern.split(".")
    host_labels = host.split(".")
    if len(pattern_labels) < 3 or pattern_labels[0] != "*":
        return False  # need at least "*.domain.tld"; partial wildcards are not allowed
    if any("*" in label for label in pattern_labels[1:]):
        return False
    if len(host_labels) != len(pattern_labels):
        return False  # a wildcard never matches across labels
    return host_labels[1:] == pattern_labels[1:]


def matches(sans: list[tuple[str, str]], common_name: str | None, host: str) -> bool:
    """Match host against the certificate identity.

    IP-literal hosts match only exact IP SANs (never a wildcard or CN).
    DNS hosts match DNS SANs; a legacy common name is used only when the
    certificate carries no DNS SAN entries at all.
    """
    host = host.strip().lower().rstrip(".")
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return any(str(kind).upper().startswith("IP") and str(value) == host
                   for kind, value in sans)
    except ValueError:
        pass
    dns_sans = [str(value).lower().rstrip(".") for kind, value in sans
                if str(kind).upper() == "DNS"]
    if dns_sans:
        return any(_match_pattern(pattern, host) for pattern in dns_sans)
    if common_name:
        return _match_pattern(common_name.lower().rstrip("."), host)
    return False


def certificate_identity(cert: dict) -> tuple[list[tuple[str, str]], str | None]:
    """Extract (subjectAltName entries, commonName) from a parsed certificate."""
    sans = [(str(kind), str(value)) for kind, value in cert.get("subjectAltName", ())]
    common_name = None
    for group in cert.get("subject", ()) or ():
        for key, value in group or ():
            if str(key) == "commonName" and common_name is None:
                common_name = str(value)
    return sans, common_name
