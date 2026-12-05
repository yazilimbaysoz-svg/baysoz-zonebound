# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Typed data model shared across the zonebound pipeline."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import date
from typing import Any

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

LEVEL_ORDER = tuple(SEVERITY_ORDER)


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER[severity]


def valid_level(value: str) -> bool:
    return value in SEVERITY_ORDER


@dataclass(frozen=True, slots=True)
class Record:
    """A single normalized DNS resource record."""

    name: str
    rtype: str
    rclass: str
    ttl: int | None
    rdata: tuple[str, ...]
    raw: str
    source: str
    line: int

    @property
    def target(self) -> str | None:
        """Primary name target for alias/routing record types."""
        if self.rtype in {"CNAME", "NS", "PTR", "DNAME", "ALIAS", "ANAME"}:
            return self.rdata[0] if self.rdata else None
        if self.rtype in {"MX", "SRV", "AFSDB", "KX"}:
            return self.rdata[-1] if self.rdata else None
        return None

    @property
    def is_address(self) -> bool:
        return self.rtype in {"A", "AAAA"}


@dataclass(frozen=True, slots=True)
class ParsedFile:
    """Result of parsing one physical zone file."""

    source: str
    declared_origin: str
    records: tuple[Record, ...]
    has_soa: bool


@dataclass(frozen=True, slots=True)
class Waiver:
    """A time-bounded, rule-and-name scoped suppression."""

    rule: str
    name: str
    reason: str
    expires: date | None = None

    def matches(self, rule_id: str, name: str, today: date) -> bool:
        if self.rule not in {"*", rule_id}:
            return False
        if not fnmatch.fnmatchcase(name, self.name):
            return False
        if self.expires is not None and self.expires < today:
            return False
        return True

    def is_expired(self, today: date) -> bool:
        return self.expires is not None and self.expires < today


@dataclass(frozen=True, slots=True)
class ProviderEntry:
    """A hosting provider suffix (or glob) with takeover characteristics."""

    suffix: str
    provider: str
    category: str
    takeover: bool
    applies_to: tuple[str, ...] = ("CNAME", "MX")
    reference: str = ""

    def matches(self, target: str) -> bool:
        if not target:
            return False
        if "*" in self.suffix:
            return fnmatch.fnmatchcase(target, self.suffix)
        return target == self.suffix or target.endswith("." + self.suffix)


@dataclass(slots=True)
class Inventory:
    """Declarative ownership and policy input supplied by the operator."""

    owned_domains: set[str] = field(default_factory=set)
    claimed_targets: set[str] = field(default_factory=set)
    known_external_targets: set[str] = field(default_factory=set)
    approved_delegations: dict[str, set[str]] = field(default_factory=dict)
    authoritative_nameservers: set[str] = field(default_factory=set)
    require_caa: bool = False
    strict_unresolved: bool = False
    waivers: list[Waiver] = field(default_factory=list)
    provider_disable: set[str] = field(default_factory=set)
    provider_extra: list[ProviderEntry] = field(default_factory=list)
    zone_files: list[tuple[str, str]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Zone:
    """An authoritative apex discovered from an SOA record."""

    apex: str
    source: str
    has_soa: bool
    records: tuple[Record, ...]


@dataclass(slots=True)
class Dataset:
    """The fully indexed, offline corpus under analysis."""

    records: list[Record]
    parsed_files: list[ParsedFile]
    zones: dict[str, Zone]
    by_name: dict[str, list[Record]]
    inventory: Inventory
    providers: list[ProviderEntry]

    def records_at(self, name: str) -> list[Record]:
        return self.by_name.get(name, [])

    def types_at(self, name: str) -> set[str]:
        return {record.rtype for record in self.by_name.get(name, [])}

    def zone_for(self, name: str) -> Zone | None:
        best: Zone | None = None
        for zone in self.zones.values():
            if name == zone.apex or name.endswith("." + zone.apex):
                if best is None or len(zone.apex) > len(best.apex):
                    best = zone
        return best

    def apex_nameservers(self) -> set[str]:
        result: set[str] = set()
        for zone in self.zones.values():
            for record in self.records_at(zone.apex):
                if record.rtype == "NS" and record.target:
                    result.add(record.target)
        result |= self.inventory.authoritative_nameservers
        return result


@dataclass(slots=True)
class Finding:
    """One deterministic analytical result."""

    rule_id: str
    severity: str
    name: str
    message: str
    record: Record | None = None
    target: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""
    waived: bool = False
    waiver_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ruleId": self.rule_id,
            "severity": self.severity,
            "name": self.name,
            "message": self.message,
            "target": self.target,
            "details": self.details,
            "fingerprint": self.fingerprint,
            "waived": self.waived,
        }
        if self.record is not None:
            payload["recordType"] = self.record.rtype
            payload["record"] = self.record.raw
            payload["source"] = {"path": self.record.source, "line": self.record.line}
        else:
            payload["source"] = None
        if self.waived and self.waiver_reason:
            payload["waiver"] = {"reason": self.waiver_reason}
        return payload
