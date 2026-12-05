# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Tests for the provider fingerprint catalog."""

from __future__ import annotations

from zonebound.model import ProviderEntry
from zonebound.providers import catalog, match_provider


def test_catalog_is_deterministic_and_large() -> None:
    first = catalog()
    second = catalog()
    assert first == second
    assert len(first) >= 60
    assert [(entry.suffix, entry.provider) for entry in first] == sorted(
        (entry.suffix, entry.provider) for entry in first
    )


def test_match_provider_uses_most_specific_suffix() -> None:
    providers = catalog()
    entry = match_provider("blog.example.github.io", providers, "CNAME")
    assert entry is not None
    assert entry.suffix == "github.io"


def test_match_provider_respects_record_type() -> None:
    providers = catalog()
    assert match_provider("mail.mailgun.org", providers, "MX") is not None
    assert match_provider("mail.mailgun.org", providers, "CNAME") is None


def test_s3_website_glob_matches() -> None:
    providers = catalog()
    entry = match_provider(
        "bucket.s3-website-us-east-1.amazonaws.com", providers, "CNAME"
    )
    assert entry is not None
    assert entry.provider == "AWS S3 website"


def test_disable_by_suffix_and_provider_name() -> None:
    disabled = catalog(frozenset({"github.io", "heroku"}))
    assert match_provider("x.github.io", disabled, "CNAME") is None
    assert match_provider("x.herokuapp.com", disabled, "CNAME") is None
    assert match_provider("x.netlify.app", disabled, "CNAME") is not None


def test_extra_provider_is_included() -> None:
    extra = ProviderEntry(
        suffix="internal.example.net",
        provider="Internal",
        category="paas",
        takeover=True,
        applies_to=("CNAME",),
    )
    providers = catalog(extra=[extra])
    entry = match_provider("app.internal.example.net", providers, "CNAME")
    assert entry is not None
    assert entry.provider == "Internal"
