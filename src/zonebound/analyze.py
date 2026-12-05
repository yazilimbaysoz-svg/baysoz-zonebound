# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""The deterministic, offline analysis engine."""

from __future__ import annotations

import hashlib
from datetime import date

from zonebound.model import (
    Dataset,
    Finding,
    ProviderEntry,
    Record,
    Zone,
    severity_rank,
)
from zonebound.names import CNAME_COMPATIBLE_TYPES, is_subdomain, is_wildcard
from zonebound.providers import match_provider
from zonebound.rules import RULES


def _fingerprint(rule_id: str, name: str, target: str | None, record: Record | None) -> str:
    source = record.source if record else ""
    line = str(record.line) if record else "0"
    material = f"{rule_id}|{name}|{target or ''}|{source}|{line}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


class Analyzer:
    """Runs the full rule pack against an indexed dataset."""

    def __init__(self, dataset: Dataset, today: date, strict: bool) -> None:
        self.dataset = dataset
        self.inventory = dataset.inventory
        self.today = today
        self.strict = strict
        self.findings: list[Finding] = []
        self.cnames_by_name: dict[str, Record] = {}
        for record in dataset.records:
            if record.rtype == "CNAME" and record.name not in self.cnames_by_name:
                self.cnames_by_name[record.name] = record
        self.delegations: dict[str, list[Record]] = {}
        self.delegation_parent: dict[str, Zone] = {}
        self._index_delegations()

    def _index_delegations(self) -> None:
        for record in self.dataset.records:
            if record.rtype != "NS" or not record.target:
                continue
            parent = self._parent_zone(record.name)
            if parent is None:
                continue
            self.delegations.setdefault(record.name, []).append(record)
            self.delegation_parent.setdefault(record.name, parent)

    def _parent_zone(self, name: str) -> Zone | None:
        best: Zone | None = None
        for zone in self.dataset.zones.values():
            if name != zone.apex and is_subdomain(name, zone.apex):
                if best is None or len(zone.apex) > len(best.apex):
                    best = zone
        return best

    def _provider_candidate(self, target: str, record_type: str) -> ProviderEntry | None:
        entry = match_provider(target, self.dataset.providers, record_type)
        if entry is None or not entry.takeover:
            return None
        if target in self.inventory.claimed_targets:
            return None
        if target in self.inventory.known_external_targets:
            return None
        if any(record.is_address for record in self.dataset.records_at(target)):
            return None
        return entry

    def _add(
        self,
        rule_id: str,
        name: str,
        message: str,
        record: Record | None = None,
        target: str | None = None,
        details: dict[str, object] | None = None,
    ) -> None:
        finding = Finding(
            rule_id=rule_id,
            severity=RULES[rule_id].severity,
            name=name,
            message=message,
            record=record,
            target=target,
            details=details or {},
            fingerprint=_fingerprint(rule_id, name, target, record),
        )
        for waiver in self.inventory.waivers:
            if waiver.matches(rule_id, name, self.today):
                finding.waived = True
                finding.waiver_reason = waiver.reason
                break
        self.findings.append(finding)

    def run(self) -> list[Finding]:
        self._check_zone_structure()
        self._check_cname_provider()
        self._check_cname_chain()
        self._check_cname_structure()
        self._check_cname_loops()
        self._check_delegations()
        self._check_targets()
        self._check_caa()
        self._check_dnssec()
        if self.strict:
            self._check_unresolved()
        return self.findings

    def _check_zone_structure(self) -> None:
        for apex, zone in sorted(self.dataset.zones.items()):
            if not zone.has_soa:
                self._add(
                    "ZONE_MISSING_SOA",
                    apex,
                    f"Zone '{apex}' has no SOA record; the input appears malformed or partial.",
                    details={"zone": apex},
                )
            soa_records = [record for record in zone.records if record.rtype == "SOA"]
            if len(soa_records) > 1:
                self._add(
                    "DUPLICATE_SOA",
                    apex,
                    f"Zone '{apex}' publishes {len(soa_records)} SOA records.",
                    record=soa_records[1],
                    details={"count": len(soa_records)},
                )
            apex_ns = [
                record
                for record in self.dataset.records_at(apex)
                if record.rtype == "NS" and record.target
            ]
            if not apex_ns:
                self._add(
                    "APEX_NS_MISSING",
                    apex,
                    f"Zone apex '{apex}' has no NS records and cannot be delegated.",
                    details={"zone": apex},
                )
                continue
            if self.inventory.authoritative_nameservers:
                actual = {record.target for record in apex_ns if record.target}
                expected = set(self.inventory.authoritative_nameservers)
                if actual != expected:
                    self._add(
                        "APEX_NS_DRIFT",
                        apex,
                        f"Apex nameservers for '{apex}' differ from the declared inventory.",
                        record=apex_ns[0],
                        details={
                            "expected": sorted(expected),
                            "actual": sorted(actual),
                        },
                    )

    def _check_cname_provider(self) -> None:
        for record in self.dataset.records:
            if record.rtype != "CNAME" or not record.target:
                continue
            entry = self._provider_candidate(record.target, "CNAME")
            if entry is None:
                continue
            provider_name = getattr(entry, "provider", "")
            self._add(
                "DANGLING_CNAME_PROVIDER",
                record.name,
                (
                    f"CNAME '{record.name}' -> '{record.target}' targets {provider_name} "
                    "but the target is not declared in claimed_targets; verify the backend "
                    "still exists to prevent subdomain takeover."
                ),
                record=record,
                target=record.target,
                details={
                    "provider": provider_name,
                    "category": getattr(entry, "category", ""),
                    "suffix": getattr(entry, "suffix", ""),
                    "reference": getattr(entry, "reference", ""),
                },
            )

    def _check_cname_chain(self) -> None:
        cname_targets = {
            record.target
            for record in self.dataset.records
            if record.rtype == "CNAME" and record.target
        }
        roots = [
            record
            for record in self.dataset.records
            if record.rtype == "CNAME" and record.name not in cname_targets
        ]
        for root in roots:
            chain = [root.name]
            seen = {root.name}
            current = root
            while True:
                target = current.target
                if not target or target in seen:
                    break
                chain.append(target)
                seen.add(target)
                entry = self._provider_candidate(target, "CNAME")
                if entry is not None:
                    if len(chain) > 2:
                        self._add(
                            "CNAME_CHAIN_DANGLING_PROVIDER",
                            root.name,
                            (
                                f"CNAME chain from '{root.name}' terminates at unclaimed "
                                f"{getattr(entry, 'provider', 'provider')} target '{target}'."
                            ),
                            record=root,
                            target=target,
                            details={
                                "chain": chain,
                                "provider": getattr(entry, "provider", ""),
                                "reference": getattr(entry, "reference", ""),
                            },
                        )
                    break
                next_record = self.cnames_by_name.get(target)
                if next_record is None:
                    break
                current = next_record

    def _check_cname_structure(self) -> None:
        for name in sorted(self.dataset.by_name):
            records = self.dataset.records_at(name)
            cnames = [record for record in records if record.rtype == "CNAME"]
            if not cnames:
                continue
            zone = self.dataset.zone_for(name)
            if zone is not None and name == zone.apex:
                for record in cnames:
                    self._add(
                        "CNAME_AT_APEX",
                        name,
                        f"CNAME is published at zone apex '{name}', which is prohibited.",
                        record=record,
                        target=record.target,
                        details={"zone": zone.apex},
                    )
            types = {record.rtype for record in records}
            others = sorted(
                rtype for rtype in types if rtype not in CNAME_COMPATIBLE_TYPES
            )
            if others:
                self._add(
                    "CNAME_COEXISTS",
                    name,
                    (
                        f"CNAME owner '{name}' also publishes {', '.join(others)}; "
                        "RFC 1034 forbids other data beside a CNAME."
                    ),
                    record=cnames[0],
                    target=cnames[0].target,
                    details={"otherTypes": others},
                )

    def _check_cname_loops(self) -> None:
        reported: set[frozenset[str]] = set()
        for start in sorted(self.dataset.by_name):
            if start not in self.cnames_by_name:
                continue
            path: list[str] = []
            positions: dict[str, int] = {}
            current = start
            while current in self.cnames_by_name:
                if current in positions:
                    cycle = path[positions[current] :]
                    key = frozenset(cycle)
                    if key not in reported:
                        reported.add(key)
                        representative = self.cnames_by_name[current]
                        self._add(
                            "CNAME_LOOP",
                            current,
                            (
                                "CNAME chain forms a loop: "
                                + " -> ".join([*cycle, cycle[0]])
                            ),
                            record=representative,
                            target=representative.target,
                            details={"cycle": sorted(cycle)},
                        )
                    break
                positions[current] = len(path)
                path.append(current)
                target = self.cnames_by_name[current].target
                if not target:
                    break
                current = target

    def _check_delegations(self) -> None:
        for name in sorted(self.delegations):
            records = self.delegations[name]
            nameservers = sorted({record.target for record in records if record.target})
            if name in self.inventory.approved_delegations:
                approved = sorted(self.inventory.approved_delegations[name])
                if set(nameservers) != set(approved):
                    self._add(
                        "DELEGATION_DRIFT",
                        name,
                        f"Delegation '{name}' nameservers differ from the approved set.",
                        record=records[0],
                        details={"expected": approved, "actual": nameservers},
                    )
            else:
                parent = self.delegation_parent[name]
                baseline = {
                    record.target
                    for record in self.dataset.records_at(parent.apex)
                    if record.rtype == "NS" and record.target
                }
                baseline |= self.inventory.authoritative_nameservers
                if baseline and not set(nameservers).issubset(baseline):
                    self._add(
                        "DELEGATION_UNGOVERNED",
                        name,
                        (
                            f"Subzone '{name}' is delegated to nameservers outside the "
                            "owned baseline and has no approved_delegations entry."
                        ),
                        record=records[0],
                        details={
                            "nameservers": nameservers,
                            "parent": parent.apex,
                            "baseline": sorted(baseline),
                        },
                    )
            seen_glue: set[tuple[str, str]] = set()
            for record in records:
                target = record.target
                if not target or not target.endswith("." + name):
                    continue
                if (name, target) in seen_glue:
                    continue
                seen_glue.add((name, target))
                if any(entry.is_address for entry in self.dataset.records_at(target)):
                    continue
                self._add(
                    "MISSING_GLUE",
                    name,
                    (
                        f"Nameserver '{target}' is in-bailiwick to delegation '{name}' "
                        "but no A/AAAA glue record is supplied."
                    ),
                    record=record,
                    target=target,
                    details={"delegation": name, "nameserver": target},
                )

    def _check_targets(self) -> None:
        for record in self.dataset.records:
            if record.rtype not in {"NS", "MX"} or not record.target:
                continue
            target = record.target
            has_cname = any(
                entry.rtype == "CNAME" for entry in self.dataset.records_at(target)
            )
            if record.rtype == "NS" and has_cname:
                self._add(
                    "NS_POINTS_TO_CNAME",
                    record.name,
                    f"NS target '{target}' is a CNAME, which RFC 2181 prohibits.",
                    record=record,
                    target=target,
                )
            if record.rtype == "MX":
                if has_cname:
                    self._add(
                        "MX_POINTS_TO_CNAME",
                        record.name,
                        f"MX target '{target}' is a CNAME, which RFC 2181 prohibits.",
                        record=record,
                        target=target,
                    )
                entry = self._provider_candidate(target, "MX")
                if entry is not None:
                    self._add(
                        "DANGLING_MX_PROVIDER",
                        record.name,
                        (
                            f"MX '{record.name}' -> '{target}' targets unclaimed "
                            f"{getattr(entry, 'provider', 'provider')}; verify ownership."
                        ),
                        record=record,
                        target=target,
                        details={
                            "provider": getattr(entry, "provider", ""),
                            "reference": getattr(entry, "reference", ""),
                        },
                    )

    def _check_caa(self) -> None:
        for apex, zone in sorted(self.dataset.zones.items()):
            caa_records = [
                record
                for record in self.dataset.records_at(apex)
                if record.rtype == "CAA"
            ]
            if self.inventory.require_caa and not caa_records:
                self._add(
                    "CAA_MISSING",
                    apex,
                    f"Policy requires CAA but zone apex '{apex}' publishes none.",
                    details={"zone": apex},
                )
            has_issuewild = False
            for record in caa_records:
                if len(record.rdata) < 3:
                    continue
                _flags, tag, value = record.rdata[0], record.rdata[1], record.rdata[2]
                if tag == "issuewild":
                    has_issuewild = True
                if tag in {"issue", "issuewild"} and value.strip() == ";":
                    self._add(
                        "CAA_ANY_ISSUER",
                        apex,
                        (
                            f"CAA {tag} property at '{apex}' uses the empty issuer (';'), "
                            "permitting any CA to issue certificates."
                        ),
                        record=record,
                        details={"tag": tag, "value": value},
                    )
            wildcard_records = [
                record
                for record in self.dataset.records
                if is_wildcard(record.name) and self.dataset.zone_for(record.name) is zone
            ]
            if wildcard_records and not has_issuewild:
                anchor = next(
                    (record for record in zone.records if record.rtype == "SOA"),
                    wildcard_records[0],
                )
                self._add(
                    "CAA_WILDCARD_UNRESTRICTED",
                    apex,
                    (
                        f"Zone '{apex}' publishes wildcard names without an issuewild "
                        "CAA property; any CA may issue wildcard certificates."
                    ),
                    record=anchor,
                    details={
                        "wildcards": sorted({record.name for record in wildcard_records})
                    },
                )
        for record in self.dataset.records:
            if record.rtype != "CAA":
                continue
            zone = self.dataset.zone_for(record.name)
            if zone is not None and record.name != zone.apex:
                self._add(
                    "CAA_NOT_AT_APEX",
                    record.name,
                    (
                        f"CAA record at '{record.name}' is below zone apex '{zone.apex}' "
                        "and will be ignored by certificate authorities."
                    ),
                    record=record,
                    details={"zone": zone.apex},
                )

    def _check_dnssec(self) -> None:
        for apex, zone in sorted(self.dataset.zones.items()):
            dnskeys = [
                record
                for record in self.dataset.records_at(apex)
                if record.rtype == "DNSKEY"
            ]
            ds_at_apex = [
                record
                for record in self.dataset.records_at(apex)
                if record.rtype == "DS"
            ]
            if ds_at_apex and not dnskeys:
                self._add(
                    "DS_WITHOUT_DNSKEY",
                    apex,
                    (
                        f"Zone '{apex}' has a DS record but no DNSKEY in the corpus; "
                        "the secure delegation cannot be verified offline."
                    ),
                    record=ds_at_apex[0],
                    details={"zone": apex},
                )
            if not dnskeys:
                continue
            for name in sorted(self.delegations):
                if self.delegation_parent[name].apex != zone.apex:
                    continue
                if any(
                    record.rtype == "DS" for record in self.dataset.records_at(name)
                ):
                    continue
                self._add(
                    "DNSSEC_INSECURE_DELEGATION",
                    name,
                    (
                        f"Signed zone '{apex}' delegates '{name}' without a DS record, "
                        "breaking the DNSSEC chain of trust for that subtree."
                    ),
                    record=self.delegations[name][0],
                    details={"parent": apex, "delegation": name},
                )

    def _check_unresolved(self) -> None:
        for record in self.dataset.records:
            if record.rtype != "CNAME" or not record.target:
                continue
            target = record.target
            if target in self.dataset.by_name:
                continue
            if match_provider(target, self.dataset.providers, "CNAME") is not None:
                continue
            if target in self.inventory.claimed_targets:
                continue
            if target in self.inventory.known_external_targets:
                continue
            self._add(
                "CNAME_UNRESOLVED_TARGET",
                record.name,
                (
                    f"CNAME target '{target}' is absent from the corpus and is not a "
                    "known provider; strict mode cannot verify ownership."
                ),
                record=record,
                target=target,
            )


def analyze(
    dataset: Dataset,
    now: date | None = None,
    strict_unresolved: bool | None = None,
) -> list[Finding]:
    """Analyze *dataset* and return findings in deterministic gate order."""
    today = now or date.today()
    strict = (
        dataset.inventory.strict_unresolved
        if strict_unresolved is None
        else strict_unresolved
    )
    findings = Analyzer(dataset, today, strict).run()
    findings.sort(
        key=lambda finding: (
            -severity_rank(finding.severity),
            finding.rule_id,
            finding.name,
            finding.target or "",
            finding.record.source if finding.record else "",
            finding.record.line if finding.record else 0,
            finding.fingerprint,
        )
    )
    return findings
