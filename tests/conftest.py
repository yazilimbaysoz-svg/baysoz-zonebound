# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Shared fixtures for the zonebound test suite."""

from __future__ import annotations

from datetime import date

import pytest

from zonebound.analyze import analyze
from zonebound.dataset import build_dataset
from zonebound.inventory import Inventory
from zonebound.zonefile import parse_zone_text

FIXED_NOW = date(2026, 12, 5)

BASE_ZONE = """\
@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5
@ IN NS ns1.example.com.
ns1 IN A 192.0.2.1
"""


@pytest.fixture
def scan():
    def _scan(
        text: str,
        *,
        origin: str = "example.com",
        inventory: Inventory | None = None,
        now: date = FIXED_NOW,
        strict: bool | None = None,
        source: str = "test.zone",
    ):
        parsed = parse_zone_text(text, origin=origin, source=source)
        dataset = build_dataset([parsed], inventory or Inventory())
        return analyze(dataset, now=now, strict_unresolved=strict)

    return _scan


@pytest.fixture
def base_zone() -> str:
    return BASE_ZONE


def rule_ids(findings) -> list[str]:
    return [finding.rule_id for finding in findings]
