# Maintained by Baysöz Labs <baysozlabs@proton.me>
"""Static rule metadata shared by analysis, text, JSON and SARIF output."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    severity: str
    description: str
    tags: tuple[str, ...] = ()


RULES: dict[str, Rule] = {
    rule.id: rule
    for rule in (
        Rule(
            "DANGLING_CNAME_PROVIDER",
            "CNAME to unclaimed provider target",
            "high",
            "A CNAME points at a hosting provider suffix whose resource is not "
            "declared as claimed, enabling subdomain takeover if it was deprovisioned.",
            ("security", "dns", "subdomain-takeover", "cname"),
        ),
        Rule(
            "CNAME_CHAIN_DANGLING_PROVIDER",
            "Alias chain terminates at unclaimed provider target",
            "high",
            "A CNAME chain ends at an unclaimed provider-hosted target, exposing the "
            "fronting alias to takeover through the terminal record.",
            ("security", "dns", "subdomain-takeover", "cname"),
        ),
        Rule(
            "DANGLING_MX_PROVIDER",
            "MX to unclaimed provider target",
            "medium",
            "A mail exchanger points at an unclaimed provider suffix, risking mail "
            "interception or delivery failure after deprovisioning.",
            ("security", "dns", "email", "mx"),
        ),
        Rule(
            "CNAME_AT_APEX",
            "CNAME at zone apex",
            "high",
            "A CNAME at the zone apex is illegal (RFC 1034/2181) and breaks SOA/NS "
            "coexistence; use a provider-specific alias mechanism instead.",
            ("dns", "protocol", "cname"),
        ),
        Rule(
            "CNAME_COEXISTS",
            "CNAME coexists with other data",
            "high",
            "A CNAME owner name carries other record types, which is prohibited and "
            "yields non-deterministic resolution.",
            ("dns", "protocol", "cname"),
        ),
        Rule(
            "CNAME_LOOP",
            "CNAME resolution loop",
            "high",
            "A CNAME chain revisits a name, producing a resolution loop and outage.",
            ("dns", "protocol", "cname"),
        ),
        Rule(
            "DELEGATION_DRIFT",
            "Delegation differs from approved nameservers",
            "high",
            "A subzone delegation differs from the explicitly approved nameserver set.",
            ("security", "dns", "delegation"),
        ),
        Rule(
            "DELEGATION_UNGOVERNED",
            "Delegation to ungoverned nameservers",
            "medium",
            "A subzone is delegated to nameservers outside the owned baseline and no "
            "approval is recorded, creating an unmanaged trust boundary.",
            ("security", "dns", "delegation"),
        ),
        Rule(
            "MISSING_GLUE",
            "In-bailiwick nameserver without glue",
            "medium",
            "A delegated zone's nameserver lives inside the child zone but no address "
            "record is supplied, risking lame delegation.",
            ("dns", "delegation", "availability"),
        ),
        Rule(
            "NS_POINTS_TO_CNAME",
            "Nameserver target is a CNAME",
            "high",
            "An NS target resolves through a CNAME, which is prohibited by RFC 2181 and "
            "can break delegation.",
            ("dns", "protocol", "delegation"),
        ),
        Rule(
            "MX_POINTS_TO_CNAME",
            "Mail exchanger target is a CNAME",
            "medium",
            "An MX target is a CNAME, violating RFC 2181 and causing inconsistent mail "
            "routing.",
            ("dns", "protocol", "email"),
        ),
        Rule(
            "CAA_MISSING",
            "CAA policy required but absent",
            "medium",
            "Certificate Authority Authorization is required by policy but no CAA "
            "RRset exists at the zone apex.",
            ("security", "dns", "certificates", "caa"),
        ),
        Rule(
            "CAA_ANY_ISSUER",
            "CAA permits any certificate authority",
            "high",
            "A CAA issue or issuewild property uses the empty issuer (';'), allowing "
            "any publicly trusted CA to issue certificates.",
            ("security", "dns", "certificates", "caa"),
        ),
        Rule(
            "CAA_WILDCARD_UNRESTRICTED",
            "Wildcard present without issuewild policy",
            "high",
            "The zone publishes wildcard names but no CAA issuewild property, so any CA "
            "may issue wildcard certificates.",
            ("security", "dns", "certificates", "caa", "wildcard"),
        ),
        Rule(
            "DNSSEC_INSECURE_DELEGATION",
            "Signed zone delegates without DS",
            "medium",
            "A DNSSEC-signed parent delegates a child zone without a DS record, breaking "
            "the chain of trust for that subtree.",
            ("security", "dns", "dnssec", "delegation"),
        ),
        Rule(
            "DS_WITHOUT_DNSKEY",
            "DS present without child DNSKEY",
            "low",
            "A zone apex carries a DS record but no DNSKEY in the supplied corpus, so "
            "the secure delegation cannot be verified offline.",
            ("dns", "dnssec"),
        ),
        Rule(
            "ZONE_MISSING_SOA",
            "Zone lacks an SOA record",
            "high",
            "An authoritative zone was discovered without an SOA record, indicating a "
            "malformed or partial zone file.",
            ("dns", "structure"),
        ),
        Rule(
            "APEX_NS_MISSING",
            "Zone apex has no NS records",
            "high",
            "An authoritative zone apex publishes no NS RRset and cannot be delegated to.",
            ("dns", "structure", "delegation"),
        ),
        Rule(
            "APEX_NS_DRIFT",
            "Apex nameservers differ from inventory",
            "high",
            "The zone apex NS RRset differs from the authoritative nameservers declared "
            "in the inventory.",
            ("dns", "structure", "delegation"),
        ),
        Rule(
            "DUPLICATE_SOA",
            "Multiple SOA records in zone",
            "medium",
            "More than one SOA record was found for a single zone apex.",
            ("dns", "structure"),
        ),
        Rule(
            "CAA_NOT_AT_APEX",
            "CAA record below the zone apex",
            "low",
            "CAA records below the zone apex are ignored by CAs and should be published "
            "at the apex instead.",
            ("dns", "certificates", "caa"),
        ),
        Rule(
            "CNAME_UNRESOLVED_TARGET",
            "CNAME target is unresolvable offline",
            "low",
            "A CNAME target is absent from the corpus, unclaimed and not a known "
            "provider; strict mode cannot verify its ownership.",
            ("dns", "cname", "strict"),
        ),
    )
}

RULE_ORDER: tuple[str, ...] = tuple(RULES)
