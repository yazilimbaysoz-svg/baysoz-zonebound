# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Rule-level tests for the offline analysis engine."""

from __future__ import annotations

import re
from datetime import date

from zonebound.model import Inventory, ProviderEntry, Waiver
from zonebound.report import gate_failures

FIXED_NOW = date(2026, 12, 5)


def ids(findings) -> set[str]:
    return {finding.rule_id for finding in findings}


def test_dangling_cname_provider(scan, base_zone) -> None:
    findings = scan(base_zone + "www IN CNAME old.github.io.\n")
    assert "DANGLING_CNAME_PROVIDER" in ids(findings)
    finding = next(f for f in findings if f.rule_id == "DANGLING_CNAME_PROVIDER")
    assert finding.name == "www.example.com"
    assert finding.target == "old.github.io"
    assert finding.details["provider"] == "GitHub Pages"
    assert finding.severity == "high"
    assert "claimed_targets" in finding.message


def test_claimed_target_suppresses_dangling_cname(scan, base_zone) -> None:
    inventory = Inventory(claimed_targets={"old.github.io"})
    findings = scan(base_zone + "www IN CNAME old.github.io.\n", inventory=inventory)
    assert "DANGLING_CNAME_PROVIDER" not in ids(findings)


def test_known_external_target_suppresses_dangling_cname(scan, base_zone) -> None:
    inventory = Inventory(known_external_targets={"old.github.io"})
    findings = scan(base_zone + "www IN CNAME old.github.io.\n", inventory=inventory)
    assert "DANGLING_CNAME_PROVIDER" not in ids(findings)


def test_internal_address_suppresses_dangling_cname(scan, base_zone) -> None:
    findings = scan(
        base_zone
        + "www IN CNAME app.github.io.\n"
        + "app.github.io. IN A 192.0.2.9\n"
    )
    assert "DANGLING_CNAME_PROVIDER" not in ids(findings)


def test_provider_can_be_disabled(scan, base_zone) -> None:
    inventory = Inventory(provider_disable={"github.io"})
    findings = scan(base_zone + "www IN CNAME old.github.io.\n", inventory=inventory)
    assert "DANGLING_CNAME_PROVIDER" not in ids(findings)


def test_custom_provider_entry(scan, base_zone) -> None:
    extra = ProviderEntry(
        suffix="internal.example.net",
        provider="Internal",
        category="paas",
        takeover=True,
        applies_to=("CNAME",),
    )
    inventory = Inventory(provider_extra=[extra])
    findings = scan(base_zone + "www IN CNAME app.internal.example.net.\n", inventory=inventory)
    assert "DANGLING_CNAME_PROVIDER" in ids(findings)


def test_cname_chain_to_provider(scan, base_zone) -> None:
    findings = scan(
        base_zone
        + "blog IN CNAME mid.example.com.\n"
        + "mid IN CNAME orphan.herokuapp.com.\n"
    )
    chain = [f for f in findings if f.rule_id == "CNAME_CHAIN_DANGLING_PROVIDER"]
    assert len(chain) == 1
    assert chain[0].name == "blog.example.com"
    assert chain[0].details["chain"] == [
        "blog.example.com",
        "mid.example.com",
        "orphan.herokuapp.com",
    ]


def test_cname_chain_with_claimed_terminal_is_clean(scan, base_zone) -> None:
    inventory = Inventory(claimed_targets={"orphan.herokuapp.com"})
    findings = scan(
        base_zone
        + "blog IN CNAME mid.example.com.\n"
        + "mid IN CNAME orphan.herokuapp.com.\n",
        inventory=inventory,
    )
    assert "CNAME_CHAIN_DANGLING_PROVIDER" not in ids(findings)


def test_dangling_mx_provider(scan, base_zone) -> None:
    findings = scan(base_zone + "@ IN MX 10 mail.mailgun.org.\n")
    assert "DANGLING_MX_PROVIDER" in ids(findings)
    finding = next(f for f in findings if f.rule_id == "DANGLING_MX_PROVIDER")
    assert finding.severity == "medium"


def test_cname_at_apex(scan) -> None:
    findings = scan(
        "$ORIGIN apex.test.\n"
        "@ IN SOA ns1.apex.test. hostmaster.apex.test. 1 2 3 4 5\n"
        "@ IN NS ns1.apex.test.\n"
        "@ IN CNAME target.apex.test.\n"
        "ns1 IN A 192.0.2.1\n"
        "target IN A 192.0.2.2\n"
    )
    assert "CNAME_AT_APEX" in ids(findings)
    assert "CNAME_COEXISTS" in ids(findings)


def test_cname_coexists_with_other_data(scan, base_zone) -> None:
    findings = scan(
        base_zone + "www IN CNAME app.example.com.\nwww IN TXT \"coexisting\"\n"
    )
    assert "CNAME_COEXISTS" in ids(findings)
    finding = next(f for f in findings if f.rule_id == "CNAME_COEXISTS")
    assert finding.details["otherTypes"] == ["TXT"]


def test_cname_can_coexist_with_dnssec_metadata(scan, base_zone) -> None:
    findings = scan(
        base_zone
        + "www IN CNAME app.example.com.\n"
        + "www IN RRSIG CNAME 8 3 300 20270101000000 20261201000000 1 example.com. abc\n"
    )
    assert "CNAME_COEXISTS" not in ids(findings)


def test_cname_loop_reported_once(scan, base_zone) -> None:
    findings = scan(
        base_zone
        + "loop1 IN CNAME loop2.example.com.\n"
        + "loop2 IN CNAME loop1.example.com.\n"
    )
    loops = [f for f in findings if f.rule_id == "CNAME_LOOP"]
    assert len(loops) == 1
    assert loops[0].details["cycle"] == ["loop1.example.com", "loop2.example.com"]


def test_delegation_ungoverned_and_approved(scan, base_zone) -> None:
    text = base_zone + "dev IN NS ns1.dev.example.com.\nns1.dev IN A 192.0.2.60\n"
    findings = scan(text)
    assert "DELEGATION_UNGOVERNED" in ids(findings)
    approved = Inventory(
        approved_delegations={"dev.example.com": {"ns1.dev.example.com"}}
    )
    assert "DELEGATION_UNGOVERNED" not in ids(scan(text, inventory=approved))


def test_delegation_drift_against_approval(scan, base_zone) -> None:
    inventory = Inventory(
        approved_delegations={"dev.example.com": {"ns9.example.com"}}
    )
    findings = scan(
        base_zone + "dev IN NS ns1.dev.example.com.\nns1.dev IN A 192.0.2.60\n",
        inventory=inventory,
    )
    drift = [f for f in findings if f.rule_id == "DELEGATION_DRIFT"]
    assert len(drift) == 1
    assert drift[0].details["actual"] == ["ns1.dev.example.com"]
    assert drift[0].details["expected"] == ["ns9.example.com"]


def test_missing_glue(scan, base_zone) -> None:
    text = base_zone + "dev IN NS ns1.dev.example.com.\n"
    assert "MISSING_GLUE" in ids(scan(text))
    with_glue = text + "ns1.dev IN A 192.0.2.60\n"
    assert "MISSING_GLUE" not in ids(scan(with_glue, inventory=Inventory(
        approved_delegations={"dev.example.com": {"ns1.dev.example.com"}}
    )))


def test_ns_points_to_cname(scan, base_zone) -> None:
    findings = scan(
        base_zone
        + "@ IN NS ns2.example.com.\n"
        + "ns2 IN CNAME real.example.com.\n"
        + "real IN A 192.0.2.2\n"
    )
    assert "NS_POINTS_TO_CNAME" in ids(findings)


def test_mx_points_to_cname(scan, base_zone) -> None:
    findings = scan(
        base_zone
        + "@ IN MX 10 mail.example.com.\n"
        + "mail IN CNAME real.example.com.\n"
        + "real IN A 192.0.2.2\n"
    )
    assert "MX_POINTS_TO_CNAME" in ids(findings)


def test_caa_missing_when_required(scan, base_zone) -> None:
    assert "CAA_MISSING" in ids(scan(base_zone, inventory=Inventory(require_caa=True)))
    assert "CAA_MISSING" not in ids(scan(base_zone))


def test_caa_any_issuer(scan, base_zone) -> None:
    findings = scan(base_zone + '@ IN CAA 0 issue ";"\n')
    assert "CAA_ANY_ISSUER" in ids(findings)


def test_caa_wildcard_requires_issuewild(scan, base_zone) -> None:
    text = base_zone + "*.edge IN A 192.0.2.9\n"
    assert "CAA_WILDCARD_UNRESTRICTED" in ids(scan(text))
    suppressed = text + '@ IN CAA 0 issuewild "letsencrypt.org"\n'
    assert "CAA_WILDCARD_UNRESTRICTED" not in ids(scan(suppressed))


def test_dnssec_insecure_delegation(scan, base_zone) -> None:
    text = (
        base_zone
        + "@ IN DNSKEY 256 3 8 ABCDEF\n"
        + "dev IN NS ns1.dev.example.com.\n"
        + "ns1.dev IN A 192.0.2.60\n"
    )
    assert "DNSSEC_INSECURE_DELEGATION" in ids(scan(text))
    with_ds = text + "dev IN DS 1 8 2 ABCD\n"
    assert "DNSSEC_INSECURE_DELEGATION" not in ids(scan(with_ds))


def test_ds_without_dnskey(scan, base_zone) -> None:
    findings = scan(base_zone + "@ IN DS 1 8 2 ABCD\n")
    assert "DS_WITHOUT_DNSKEY" in ids(findings)


def test_zone_missing_soa(scan) -> None:
    findings = scan("$TTL 300\nwww IN A 192.0.2.1\n", origin="example.com")
    assert "ZONE_MISSING_SOA" in ids(findings)
    assert "APEX_NS_MISSING" in ids(findings)


def test_apex_ns_missing(scan) -> None:
    findings = scan(
        "$ORIGIN example.com.\n"
        "@ IN SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5\n"
    )
    assert "APEX_NS_MISSING" in ids(findings)


def test_apex_ns_drift(scan, base_zone) -> None:
    inventory = Inventory(authoritative_nameservers={"ns9.example.com"})
    findings = scan(base_zone, inventory=inventory)
    assert "APEX_NS_DRIFT" in ids(findings)


def test_duplicate_soa(scan, base_zone) -> None:
    text = base_zone + "@ IN SOA ns1.example.com. hostmaster.example.com. 9 8 7 6 5\n"
    findings = scan(text)
    assert "DUPLICATE_SOA" in ids(findings)


def test_caa_not_at_apex(scan, base_zone) -> None:
    findings = scan(base_zone + 'sub IN CAA 0 issue "letsencrypt.org"\n')
    assert "CAA_NOT_AT_APEX" in ids(findings)


def test_unresolved_target_only_in_strict_mode(scan, base_zone) -> None:
    text = base_zone + "www IN CNAME external.unknown.tld.\n"
    assert "CNAME_UNRESOLVED_TARGET" not in ids(scan(text))
    assert "CNAME_UNRESOLVED_TARGET" in ids(scan(text, strict=True))


def test_waiver_suppresses_and_expires(scan, base_zone) -> None:
    text = base_zone + "www IN CNAME old.github.io.\n"
    active = Inventory(
        waivers=[
            Waiver(
                rule="DANGLING_CNAME_PROVIDER",
                name="www.example.com",
                reason="migration",
                expires=date(2027, 1, 1),
            )
        ]
    )
    findings = scan(text, inventory=active)
    waived = [f for f in findings if f.rule_id == "DANGLING_CNAME_PROVIDER"]
    assert waived[0].waived is True
    assert waived[0].waiver_reason == "migration"
    assert gate_failures(findings, "high") == []

    expired = Inventory(
        waivers=[
            Waiver(
                rule="DANGLING_CNAME_PROVIDER",
                name="www.example.com",
                reason="migration",
                expires=date(2026, 1, 1),
            )
        ]
    )
    findings = scan(text, inventory=expired)
    assert next(f for f in findings if f.rule_id == "DANGLING_CNAME_PROVIDER").waived is False


def test_waiver_glob_matching(scan, base_zone) -> None:
    inventory = Inventory(
        waivers=[
            Waiver(
                rule="*",
                name="www.*",
                reason="fleet exception",
                expires=date(2027, 1, 1),
            )
        ]
    )
    findings = scan(base_zone + "www IN CNAME old.github.io.\n", inventory=inventory)
    assert all(finding.waived for finding in findings if finding.name.startswith("www."))


def test_findings_are_deterministic_with_stable_fingerprints(scan, base_zone) -> None:
    text = (
        base_zone
        + "www IN CNAME old.github.io.\n"
        + "blog IN CNAME orphan.herokuapp.com.\n"
        + "@ IN CAA 0 issue \";\"\n"
        + "loop1 IN CNAME loop2.example.com.\n"
        + "loop2 IN CNAME loop1.example.com.\n"
    )
    first = scan(text)
    second = scan(text)
    assert [(f.rule_id, f.name) for f in first] == [(f.rule_id, f.name) for f in second]
    for finding in first:
        assert re.fullmatch(r"[0-9a-f]{16}", finding.fingerprint)
    assert first[0].severity == "high"


def test_gate_thresholds(scan, base_zone) -> None:
    findings = scan(base_zone + "www IN CNAME old.github.io.\n")
    assert gate_failures(findings, "high")
    assert gate_failures(findings, "critical") == []
