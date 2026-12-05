# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Tests for dataset indexing and zone discovery."""

from __future__ import annotations

import pytest

from zonebound.dataset import DatasetError, build_dataset
from zonebound.inventory import Inventory
from zonebound.zonefile import parse_zone_text


def test_empty_corpus_is_rejected() -> None:
    with pytest.raises(DatasetError, match="no zone files"):
        build_dataset([], Inventory())


def test_zone_without_soa_and_without_origin_is_rejected() -> None:
    parsed = parse_zone_text("www.example.com. IN A 192.0.2.1\n", source="a.zone")
    with pytest.raises(DatasetError, match="no SOA"):
        build_dataset([parsed], Inventory())


def test_zone_without_soa_but_declared_origin_is_flagged() -> None:
    parsed = parse_zone_text(
        "$TTL 300\nwww IN A 192.0.2.1\n", origin="example.com", source="a.zone"
    )
    dataset = build_dataset([parsed], Inventory())
    assert dataset.zones["example.com"].has_soa is False
    assert dataset.zones["example.com"].records[0].name == "www.example.com"


def test_multiple_files_for_same_apex_are_merged() -> None:
    first = parse_zone_text(
        "$ORIGIN example.com.\n"
        "@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5\n"
        "@ IN NS ns1.example.com.\n"
        "www IN A 192.0.2.1\n",
        source="first.zone",
    )
    second = parse_zone_text(
        "$ORIGIN example.com.\n"
        "@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5\n"
        "api IN A 192.0.2.2\n",
        source="second.zone",
    )
    dataset = build_dataset([first, second], Inventory())
    zone = dataset.zones["example.com"]
    assert zone.has_soa is True
    assert {record.name for record in zone.records} == {
        "example.com",
        "www.example.com",
        "api.example.com",
    }
    assert len(dataset.records) == 5


def test_zone_for_prefers_most_specific_apex() -> None:
    parent = parse_zone_text(
        "$ORIGIN example.com.\n"
        "@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5\n",
        source="parent.zone",
    )
    child = parse_zone_text(
        "$ORIGIN sub.example.com.\n"
        "@ IN SOA ns1.sub.example.com. hostmaster.sub.example.com. 1 2 3 4 5\n",
        source="child.zone",
    )
    dataset = build_dataset([parent, child], Inventory())
    assert dataset.zone_for("host.sub.example.com").apex == "sub.example.com"
    assert dataset.zone_for("host.example.com").apex == "example.com"
    assert dataset.zone_for("elsewhere.test") is None


def test_indexes_and_apex_nameservers() -> None:
    parsed = parse_zone_text(
        "$ORIGIN example.com.\n"
        "@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5\n"
        "@ IN NS ns1.example.com.\n"
        "www IN A 192.0.2.1\n",
        source="a.zone",
    )
    inventory = Inventory(authoritative_nameservers={"ns9.example.com"})
    dataset = build_dataset([parsed], inventory)
    assert [record.rtype for record in dataset.records_at("example.com")] == ["SOA", "NS"]
    assert dataset.types_at("www.example.com") == {"A"}
    assert dataset.apex_nameservers() == {"ns1.example.com", "ns9.example.com"}
