"""Certificate presentation helpers: distinguished names and validity dates."""
from __future__ import annotations

import datetime as _dt
import ssl as _ssl

# Attribute keywords that RFC 4514 allows in string form, mapped from the
# long names used by ssl.getpeercert(). Unknown keywords pass through as-is.
_ATTRIBUTE_KEYWORDS = {
    "commonName": "CN",
    "organizationName": "O",
    "organizationalUnitName": "OU",
    "countryName": "C",
    "stateOrProvinceName": "ST",
    "localityName": "L",
    "domainComponent": "DC",
    "userId": "UID",
    "serialNumber": "SERIALNUMBER",
    "emailAddress": "1.2.840.113549.1.9.1",
}


def _escape(value: str) -> str:
    escaped = []
    for index, char in enumerate(value):
        if char in '+",;<>\\#':
            escaped.append("\\" + char)
        elif char == " " and (index == 0 or index == len(value) - 1):
            escaped.append("\\ ")
        else:
            escaped.append(char)
    return "".join(escaped)


def format_name(value: object) -> str | None:
    """Format a parsed X.509 name as an RFC 4514 string, most specific first."""
    if not isinstance(value, tuple):
        return None
    rdns: list[str] = []
    for group in reversed(value):
        if not isinstance(group, tuple):
            continue
        parts = []
        for pair in group:
            if isinstance(pair, tuple) and len(pair) == 2:
                keyword = _ATTRIBUTE_KEYWORDS.get(str(pair[0]), str(pair[0]))
                parts.append(f"{keyword}={_escape(str(pair[1]))}")
        if parts:
            rdns.append("+".join(parts))
    return ",".join(rdns) if rdns else None


def _parse_cert_time(value: object) -> _dt.datetime | None:
    """Parse an ASN.1 certificate time string ("Jan  1 00:00:00 2026 GMT") to UTC."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return _dt.datetime.fromtimestamp(_ssl.cert_time_to_seconds(value), tz=_dt.timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _rfc3339(moment: _dt.datetime) -> str:
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def validity_fields(certificate: dict, now: _dt.datetime | None = None) -> dict:
    """Derive UTC validity timestamps, remaining days, and the expired flag."""
    now = now or _dt.datetime.now(_dt.timezone.utc)
    not_before = _parse_cert_time(certificate.get("not_before"))
    not_after = _parse_cert_time(certificate.get("not_after"))
    fields: dict = {"not_before_utc": None, "not_after_utc": None,
                    "days_remaining": None, "expired": None}
    if not_before is not None:
        fields["not_before_utc"] = _rfc3339(not_before)
    if not_after is not None:
        fields["not_after_utc"] = _rfc3339(not_after)
        fields["days_remaining"] = (not_after - now).days
        fields["expired"] = not_after <= now
    return fields
