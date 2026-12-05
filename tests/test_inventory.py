# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Tests for inventory loading and validation."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from zonebound.inventory import InventoryError, load_inventory


def test_missing_inventory_yields_defaults() -> None:
    inventory = load_inventory(None)
    assert inventory.owned_domains == set()
    assert inventory.waivers == []
    assert inventory.require_caa is False
    assert inventory.zone_files == []


def test_fixture_inventory_loads() -> None:
    path = Path(__file__).parent / "fixtures" / "inventory.json"
    inventory = load_inventory(path)
    assert inventory.owned_domains == {"example.com"}
    assert "old.github.io" in inventory.claimed_targets
    assert inventory.approved_delegations["legacy.example.com"] == {"ns1.otherdns.net"}
    assert inventory.authoritative_nameservers == {"ns1.example.com", "ns2.example.com"}
    assert inventory.require_caa is True
    assert len(inventory.waivers) == 1
    waiver = inventory.waivers[0]
    assert waiver.rule == "DANGLING_MX_PROVIDER"
    assert waiver.name == "example.com"
    assert waiver.expires == date(2027, 6, 1)
    assert waiver.matches("DANGLING_MX_PROVIDER", "example.com", date(2026, 12, 5))
    assert not waiver.matches("DANGLING_MX_PROVIDER", "example.com", date(2027, 6, 2))


def test_inventory_zones_are_resolved_relative_to_document(tmp_path: Path) -> None:
    zone = tmp_path / "example.zone"
    zone.write_text("", encoding="utf-8")
    document = {"zones": [{"name": "Example.COM.", "file": "example.zone"}]}
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    inventory = load_inventory(path)
    assert inventory.zone_files == [(str(zone.resolve()), "example.com")]


def test_provider_extra_and_disable_are_parsed(tmp_path: Path) -> None:
    document = {
        "providers": {
            "disable": ["github.io", "Heroku"],
            "extra": [
                {
                    "suffix": "internal.example.net",
                    "provider": "Internal",
                    "category": "paas",
                    "takeover": True,
                    "applies_to": ["cname"],
                }
            ],
        }
    }
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    inventory = load_inventory(path)
    assert inventory.provider_disable == {"github.io", "heroku"}
    assert len(inventory.provider_extra) == 1
    extra = inventory.provider_extra[0]
    assert extra.suffix == "internal.example.net"
    assert extra.applies_to == ("CNAME",)


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ("[]", "root must be a JSON object"),
        ("{not json", "not valid JSON"),
        ({"owned_domains": "example.com"}, "owned_domains"),
        ({"require_caa": "yes"}, "require_caa"),
        ({"approved_delegations": []}, "approved_delegations"),
        (
            {"waivers": [{"rule": "X", "name": "a", "reason": "r", "expires": "bad"}]},
            "expires",
        ),
        ({"waivers": [{"rule": "X", "name": "a"}]}, "reason"),
        ({"providers": {"extra": [{"suffix": "x"}]}}, "provider"),
    ],
)
def test_invalid_inventory_is_rejected(tmp_path: Path, document, message: str) -> None:
    path = tmp_path / "inventory.json"
    if isinstance(document, str):
        path.write_text(document, encoding="utf-8")
    else:
        path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(InventoryError, match=message):
        load_inventory(path)


def test_unreadable_inventory_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(InventoryError, match="cannot read"):
        load_inventory(tmp_path / "missing.json")


def test_waiver_rule_is_normalized(tmp_path: Path) -> None:
    document = {
        "waivers": [
            {"rule": "dangling_cname_provider", "name": "WWW.Example.COM", "reason": "ok"}
        ]
    }
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    inventory = load_inventory(path)
    assert inventory.waivers[0].rule == "DANGLING_CNAME_PROVIDER"
    assert inventory.waivers[0].name == "www.example.com"
    assert inventory.waivers[0].expires is None
