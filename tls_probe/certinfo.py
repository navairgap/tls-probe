"""Certificate presentation helpers: distinguished names and validity dates."""
from __future__ import annotations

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
