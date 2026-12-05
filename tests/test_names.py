# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Tests for DNS name and TTL normalization."""

from __future__ import annotations

import pytest

from zonebound.names import (
    absolutize,
    is_subdomain,
    is_wildcard,
    label_depth,
    normalize_fqdn,
    parent_of,
    parse_ttl,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM.", "example.com"),
        ("example.com", "example.com"),
        (".", ""),
        ("", ""),
        ("  WWW.Example.ORG.  ", "www.example.org"),
    ],
)
def test_normalize_fqdn(raw: str, expected: str) -> None:
    assert normalize_fqdn(raw) == expected


@pytest.mark.parametrize(
    ("token", "origin", "expected"),
    [
        ("@", "example.com", "example.com"),
        ("www", "example.com", "www.example.com"),
        ("www.sub", "example.com", "www.sub.example.com"),
        ("www.example.net.", "example.com", "www.example.net"),
        (".", "example.com", ""),
    ],
)
def test_absolutize(token: str, origin: str, expected: str) -> None:
    assert absolutize(token, origin) == expected


@pytest.mark.parametrize(
    ("child", "parent", "expected"),
    [
        ("www.example.com", "example.com", True),
        ("example.com", "example.com", True),
        ("badexample.com", "example.com", False),
        ("example.com", "", True),
        ("", "", True),
    ],
)
def test_is_subdomain(child: str, parent: str, expected: bool) -> None:
    assert is_subdomain(child, parent) is expected


@pytest.mark.parametrize(
    ("token", "seconds"),
    [
        ("300", 300),
        ("1m", 60),
        ("2h", 7200),
        ("1d", 86400),
        ("1w", 604800),
        ("1H", 3600),
    ],
)
def test_parse_ttl(token: str, seconds: int) -> None:
    assert parse_ttl(token) == seconds


@pytest.mark.parametrize("token", ["", "abc", "1x", "-1", "1.5h"])
def test_parse_ttl_rejects_invalid(token: str) -> None:
    with pytest.raises(ValueError):
        parse_ttl(token)


def test_wildcard_and_tree_helpers() -> None:
    assert is_wildcard("*.example.com")
    assert is_wildcard("*")
    assert not is_wildcard("www.example.com")
    assert parent_of("a.b.example.com") == "b.example.com"
    assert parent_of("example.com") == "com"
    assert label_depth("a.b.example.com") == 4
    assert label_depth("") == 0
