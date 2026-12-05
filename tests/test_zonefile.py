# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Tests for the RFC 1035 master-file parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from zonebound.zonefile import ZoneParseError, parse_zone_file, parse_zone_text

FIXTURES = Path(__file__).parent / "fixtures"


def test_basic_zone() -> None:
    parsed = parse_zone_text(
        """$ORIGIN example.com.
$TTL 3600
@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5
@ IN NS ns1.example.com.
www IN A 192.0.2.1
""",
        source="basic.zone",
    )
    assert parsed.declared_origin == "example.com"
    assert parsed.has_soa
    assert [record.rtype for record in parsed.records] == ["SOA", "NS", "A"]
    assert parsed.records[0].name == "example.com"
    assert parsed.records[1].rdata == ("ns1.example.com",)
    assert parsed.records[2].name == "www.example.com"
    assert parsed.records[2].ttl == 3600
    assert all(record.source == "basic.zone" for record in parsed.records)


def test_multiline_comments_and_quotes() -> None:
    parsed = parse_zone_text(
        """$ORIGIN example.com.
@ IN SOA ns1.example.com. hostmaster.example.com. (
    2026120501 ; serial
    7200       ; refresh
    3600       ; retry
    1209600    ; expire
    300 )      ; minimum
txt IN TXT "hello world" "second"
""",
        source="multi.zone",
    )
    soa = parsed.records[0]
    assert soa.rtype == "SOA"
    assert soa.rdata == (
        "ns1.example.com",
        "hostmaster.example.com",
        "2026120501",
        "7200",
        "3600",
        "1209600",
        "300",
    )
    assert parsed.records[1].rdata == ("hello world", "second")
    assert soa.line == 2


def test_omitted_owner_inherits_previous() -> None:
    parsed = parse_zone_text(
        """$ORIGIN example.com.
www IN A 192.0.2.1
    A 192.0.2.2
    IN A 192.0.2.3
""",
        source="inherit.zone",
    )
    assert [record.name for record in parsed.records] == [
        "www.example.com",
        "www.example.com",
        "www.example.com",
    ]
    assert [record.rtype for record in parsed.records] == ["A", "A", "A"]


def test_owner_names_colliding_with_type_mnemonics() -> None:
    parsed = parse_zone_text(
        """$ORIGIN example.com.
alias IN A 192.0.2.1
mx IN MX 10 mail.example.com.
caa IN CAA 0 issue "letsencrypt.org"
ns IN NS ns1.example.com.
""",
        source="mnemonics.zone",
    )
    assert [record.name for record in parsed.records] == [
        "alias.example.com",
        "mx.example.com",
        "caa.example.com",
        "ns.example.com",
    ]
    assert [record.rtype for record in parsed.records] == ["A", "MX", "CAA", "NS"]


def test_ttl_and_class_order_and_units() -> None:
    parsed = parse_zone_text(
        """$ORIGIN example.com.
a 1h IN A 192.0.2.1
b IN 30m A 192.0.2.2
c IN A 192.0.2.3
""",
        source="ttl.zone",
    )
    assert parsed.records[0].ttl == 3600
    assert parsed.records[1].ttl == 1800
    assert parsed.records[2].ttl is None


def test_origin_changes_and_relative_origins() -> None:
    parsed = parse_zone_text(
        """$ORIGIN example.com.
a IN A 192.0.2.1
$ORIGIN sub
b IN A 192.0.2.2
""",
        source="origin.zone",
    )
    assert [record.name for record in parsed.records] == [
        "a.example.com",
        "b.sub.example.com",
    ]


@pytest.mark.parametrize(
    ("rtype", "rdata", "expected"),
    [
        ("MX", "10 Mail.Example.COM.", ("10", "mail.example.com")),
        ("CAA", '0 issue "letsencrypt.org"', ("0", "issue", "letsencrypt.org")),
        ("DS", "12345 8 2 AB CD EF", ("12345", "8", "2", "ABCDEF")),
        ("DNSKEY", "256 3 8 AB CD", ("256", "3", "8", "ABCD")),
        ("SRV", "10 20 443 Target.Example.com.", ("10", "20", "443", "target.example.com")),
        ("HTTPS", "1 Target.Example.com.", ("1", "target.example.com")),
        ("TYPE123", "opaque data", ("opaque", "data")),
    ],
)
def test_rdata_normalization(rtype: str, rdata: str, expected: tuple[str, ...]) -> None:
    parsed = parse_zone_text(
        f"$ORIGIN example.com.\nname IN {rtype} {rdata}\n", source="rdata.zone"
    )
    assert parsed.records[0].rtype == rtype
    assert parsed.records[0].rdata == expected


def test_include_directive() -> None:
    parsed = parse_zone_file(FIXTURES / "include-main.zone")
    names = [(record.name, record.rtype) for record in parsed.records]
    assert ("example.com", "SOA") in names
    assert ("child.example.com", "SOA") in names
    assert ("ns1.child.example.com", "A") in names
    assert parsed.declared_origin == "example.com"


def test_include_cycle_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.zone").write_text('$INCLUDE b.zone\n', encoding="utf-8")
    (tmp_path / "b.zone").write_text('$INCLUDE a.zone\n', encoding="utf-8")
    with pytest.raises(ZoneParseError, match="cycle"):
        parse_zone_file(tmp_path / "a.zone")


def test_missing_include_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.zone").write_text('$INCLUDE nope.zone\n', encoding="utf-8")
    with pytest.raises(ZoneParseError, match="not found"):
        parse_zone_file(tmp_path / "a.zone")


def test_unbalanced_parentheses_are_rejected() -> None:
    with pytest.raises(ZoneParseError, match="unbalanced"):
        parse_zone_text("$ORIGIN example.com.\nwww IN TXT ( \"x\"\n", source="bad.zone")


def test_unterminated_quote_is_rejected() -> None:
    with pytest.raises(ZoneParseError, match="unterminated"):
        parse_zone_text('$ORIGIN example.com.\nwww IN TXT "x\n', source="bad.zone")


def test_unsupported_directive_is_rejected() -> None:
    with pytest.raises(ZoneParseError, match="unsupported directive"):
        parse_zone_text("$GENERATE 1-2 www$ A 192.0.2.$\n", source="bad.zone")


def test_relative_name_without_origin_is_rejected() -> None:
    with pytest.raises(ZoneParseError, match="relative name"):
        parse_zone_text("www IN A 192.0.2.1\n", source="bad.zone")


def test_omitted_owner_without_predecessor_is_rejected() -> None:
    with pytest.raises(ZoneParseError, match="owner omitted"):
        parse_zone_text("$ORIGIN example.com.\n    IN A 192.0.2.1\n", source="bad.zone")


def test_missing_zone_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ZoneParseError, match="cannot read"):
        parse_zone_file(tmp_path / "missing.zone")
