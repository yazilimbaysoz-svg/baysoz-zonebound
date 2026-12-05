# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""DNS name and TTL normalization helpers.

All names are handled as absolute, lowercase, canonical names without a
trailing dot. The DNS root is the empty string ``""``.
"""

from __future__ import annotations

import re
from datetime import date

_TTL_UNITS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
    "w": 604800,
}
_TTL_RE = re.compile(r"^(\d+)([smhdwSMHDW]?)$")

_CLASSES = frozenset({"IN", "CH", "HS", "CS"})

_TYPES = frozenset(
    {
        "A",
        "AAAA",
        "AFSDB",
        "ALIAS",
        "ANAME",
        "CAA",
        "CDNSKEY",
        "CDS",
        "CERT",
        "CNAME",
        "DHCID",
        "DNAME",
        "DNSKEY",
        "DS",
        "HINFO",
        "HTTPS",
        "IPSECKEY",
        "KEY",
        "KX",
        "LOC",
        "MX",
        "NAPTR",
        "NS",
        "NSEC",
        "NSEC3",
        "NSEC3PARAM",
        "OPENPGPKEY",
        "PTR",
        "RP",
        "RRSIG",
        "SIG",
        "SMIMEA",
        "SOA",
        "SPF",
        "SRV",
        "SSHFP",
        "SVCB",
        "TA",
        "TKEY",
        "TLSA",
        "TSIG",
        "TXT",
        "URI",
        "ZONEMD",
    }
)

# Record types that may legally share an owner name with a CNAME.
CNAME_COMPATIBLE_TYPES = frozenset({"CNAME", "RRSIG", "NSEC", "NSEC3", "KEY"})


def is_class(token: str) -> bool:
    return token.upper() in _CLASSES


def is_type(token: str) -> bool:
    return token.upper() in _TYPES


def is_known_type(token: str) -> bool:
    return is_type(token)


def is_ttl(token: str) -> bool:
    return bool(_TTL_RE.match(token))


def parse_ttl(token: str) -> int:
    """Parse a zone-file TTL token (plain seconds or a single unit suffix)."""
    match = _TTL_RE.match(token.strip())
    if match is None:
        raise ValueError(f"invalid TTL token: {token!r}")
    value = int(match.group(1))
    unit = match.group(2).lower()
    if unit:
        value *= _TTL_UNITS[unit]
    return value


def normalize_fqdn(name: str) -> str:
    """Return an absolute canonical name (lowercase, no trailing dot)."""
    cleaned = name.strip()
    if cleaned in {"", "."}:
        return ""
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    return cleaned.lower()


def absolutize(value: str, origin: str) -> str:
    """Resolve a possibly-relative owner or target name against *origin*."""
    cleaned = value.strip()
    if cleaned == "@":
        return origin
    if cleaned == ".":
        return ""
    if cleaned.endswith("."):
        return normalize_fqdn(cleaned)
    return normalize_fqdn(f"{cleaned}.{origin}" if origin else cleaned)


def is_subdomain(child: str, parent: str) -> bool:
    """True when *child* equals *parent* or is a descendant of it."""
    if child == parent:
        return True
    if not parent:
        return True
    return child.endswith("." + parent)


def parent_of(name: str) -> str:
    if not name or "." not in name:
        return ""
    return name.split(".", 1)[1]


def label_depth(name: str) -> int:
    if not name:
        return 0
    return name.count(".") + 1


def is_wildcard(name: str) -> bool:
    return name == "*" or name.startswith("*.")


def parse_date(value: str) -> date:
    """Parse an ISO ``YYYY-MM-DD`` expiry date used by waivers."""
    return date.fromisoformat(value)
