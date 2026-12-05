# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Assemble parsed zone files into an indexed, analysis-ready dataset."""

from __future__ import annotations

from collections import defaultdict

from zonebound.model import Dataset, Inventory, ParsedFile, ProviderEntry, Record, Zone
from zonebound.names import is_subdomain
from zonebound.providers import catalog


class DatasetError(ValueError):
    """Raised when the corpus cannot be indexed into authoritative zones."""


def _nearest_apex(name: str, apexes: list[str]) -> str | None:
    best: str | None = None
    for apex in apexes:
        if is_subdomain(name, apex):
            if best is None or len(apex) > len(best):
                best = apex
    return best


def build_dataset(
    parsed_files: list[ParsedFile],
    inventory: Inventory,
    providers: list[ProviderEntry] | None = None,
) -> Dataset:
    """Index records by owner name and discover authoritative zones."""
    if not parsed_files:
        raise DatasetError("no zone files were provided")

    all_records: list[Record] = []
    zone_records: dict[str, list[Record]] = defaultdict(list)
    zone_source: dict[str, str] = {}
    zone_has_soa: dict[str, bool] = {}

    for parsed in parsed_files:
        all_records.extend(parsed.records)
        soa_records = [record for record in parsed.records if record.rtype == "SOA"]
        if soa_records:
            apexes = sorted({record.name for record in soa_records}, key=lambda n: (-len(n), n))
            for apex in apexes:
                zone_source.setdefault(apex, parsed.source)
                zone_has_soa[apex] = True
                for record in parsed.records:
                    if _nearest_apex(record.name, apexes) == apex:
                        zone_records[apex].append(record)
        else:
            apex = parsed.declared_origin
            if not apex:
                raise DatasetError(
                    f"{parsed.source}: no SOA record and no declared origin; "
                    "add $ORIGIN or set an origin in the inventory"
                )
            zone_source.setdefault(apex, parsed.source)
            zone_has_soa.setdefault(apex, False)
            zone_records[apex].extend(parsed.records)

    if not zone_records:
        raise DatasetError("no authoritative zones could be discovered from the input")

    zones: dict[str, Zone] = {}
    for apex, records in zone_records.items():
        zones[apex] = Zone(
            apex=apex,
            source=zone_source[apex],
            has_soa=zone_has_soa.get(apex, False),
            records=tuple(records),
        )

    by_name: dict[str, list[Record]] = defaultdict(list)
    for record in all_records:
        by_name[record.name].append(record)

    effective_providers = (
        providers
        if providers is not None
        else catalog(frozenset(inventory.provider_disable), inventory.provider_extra)
    )

    return Dataset(
        records=all_records,
        parsed_files=parsed_files,
        zones=zones,
        by_name=dict(by_name),
        inventory=inventory,
        providers=effective_providers,
    )
