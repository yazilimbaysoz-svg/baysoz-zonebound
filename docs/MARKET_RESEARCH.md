# Market research — offline DNS takeover gating

**Prepared by Baysöz Labs <baysozlabs@proton.me>** · Research date: 2026-12-05

This document records the evidence behind `baysoz-zonebound`, the gap it fills in
the devops-platform toolchain, and the reasons it is not a redundant utility.

## 1. Research method

1. Inspected `/home/runner/work/_temp/existing-repos.json` (the full Baysöz Labs
   catalogue) to avoid duplicating an existing oracle.
2. Queried live GitHub with the authenticated `gh` CLI:
   - `gh search repos --sort stars` across DNS takeover, zone linting and
     Kubernetes/DevOps tooling.
   - `gh search issues --sort comments` across dangling DNS, subdomain takeover,
     Terraform drift and rollout safety.
   - `gh api repos/<owner>/<repo>` for star counts, open-issue counts and last
     push dates.
3. Read the dominant public corpora (`can-i-take-over-xyz`, OWASP Domain
   Protect) to understand where false positives and provider churn come from.
4. Compared the resulting pain points against the existing Baysöz oracle family.

All counts below were observed on 2026-12-05 and will drift.

## 2. The problem is real, recurring and operational

Subdomain takeover is a deprovisioning bug, not an exotic exploit. A DNS record
outlives the cloud resource it points at; whoever claims the resource next
inherits the name. The public evidence is large and durable:

| Project | Stars | Open issues | Last push | Shape |
| --- | ---: | ---: | --- | --- |
| `EdOverflow/can-i-take-over-xyz` | 5,856 | 219 | 2025-02-08 | Provider fingerprint corpus |
| `punk-security/dnsReaper` | 2,232 | 34 | 2025-10-06 | Offensive/blue-team scanner |
| `PentestPad/subzy` | 1,619 | 10 | 2024-09-10 | Go scanner |
| `pwnesia/dnstake` | 856 | 11 | 2023-02-13 | Missing hosted-zone scanner |
| `blacklanternsecurity/baddns` | 451 | 9 | 2026-12-04 | DNS takeover scanner |
| `domain-protect/domain-protect` | 394 | 3 | 2024-12-23 | OWASP prevention scanner |

The issue traffic is not cosmetic. On `can-i-take-over-xyz`, the “Microsoft Azure
proofs” thread has 188 comments and the GitHub Pages thread has 29; the Bugcrowd
vulnerability-rating discussion on takeover severity has 30. Provider behavior
changes constantly, which means a static list is never enough — the gate must be
able to consume operator-specific ownership and provider extensions.

The ecosystem is also actively maintained: `baddns` was pushed on 2026-12-04,
one day before this research. This is a live problem, not a legacy one.

## 3. What existing tools do — and do not do

The dominant design is **live external scanning**:

1. enumerate subdomains from passive sources,
2. resolve each name,
3. compare the response to a provider fingerprint,
4. report a probable takeover.

That design is valuable for attack-surface management, but it has structural
properties that make it unsuitable as a merge gate:

- **It needs egress.** CI runners in regulated environments frequently have no
  public DNS or outbound HTTP. A private or split-horizon zone is invisible.
- **It observes production, not the diff.** A pull request that *introduces* a
  dangling CNAME is only caught after it is deployed.
- **It cannot gate an un-delegated zone.** New zones, disaster-recovery zones and
  migration snapshots have no live presence to scan.
- **It produces no policy-grade evidence.** Findings are best-effort, not tied to
  an ownership inventory, an approved delegation set, or expiring waivers.
- **It is aimed at bug-bounty recon**, so the UX and severity model are tuned for
  hunters, not for platform review.

A search for `dns zone linter` returned no dominant repository, while DNS
takeover searches surfaced six mature scanners. The market is saturated with
*detect-after-deploy*; it is thin on *decide-before-merge*.

## 4. The gap zonebound targets

**An offline, deterministic, inventory-aware DNS policy oracle with native SARIF
and waivers.** This is the same shape as the rest of the Baysöz oracle family,
applied to a domain that family does not yet cover.

Requirements derived from the pain points:

| Requirement | Why it matters |
| --- | --- |
| Parse real zone snapshots | Teams already version `$ORIGIN`/`$INCLUDE` master files |
| Offline and dependency-free | Air-gapped and hermetic CI; zero supply-chain surface |
| Ownership inventory | Distinguish “dangling” from “legitimately claimed provider resource” |
| Approved delegations | Catch unmanaged trust boundaries without banning external DNS providers |
| Expiring waivers | Let migrations proceed without permanent blind spots |
| SARIF 2.1.0 | Native GitHub code scanning, Azure DevOps, GitLab, DefectDojo |
| Deterministic output | Reproducible gates, reviewable diffs, stable fingerprints |
| Extensible provider catalog | Absorb provider churn without shipping a new binary every week |

## 5. Competitive positioning

| Capability | dnsReaper | subzy | baddns | Domain Protect | **zonebound** |
| --- | :--: | :--: | :--: | :--: | :--: |
| Live external scanning | ✅ | ✅ | ✅ | ✅ | ❌ by design |
| Works on un-delegated/private zones | ❌ | ❌ | ❌ | ❌ | ✅ |
| Evaluates a proposed diff pre-merge | ❌ | ❌ | ❌ | partial | ✅ |
| Ownership/claim inventory | partial | ❌ | ❌ | ❌ | ✅ |
| Approved delegation policy | ❌ | ❌ | ❌ | ❌ | ✅ |
| DNSSEC delegation + CAA analysis | ❌ | ❌ | ❌ | ❌ | ✅ |
| Expiring, reasoned waivers | ❌ | ❌ | ❌ | ❌ | ✅ |
| SARIF 2.1.0 output | ❌ | ❌ | ❌ | partial | ✅ |
| Zero network / zero runtime deps | ❌ | ❌ | ❌ | ❌ | ✅ |
| Deterministic, byte-stable reports | ❌ | ❌ | ❌ | ❌ | ✅ |

zonebound is complementary: use a live scanner for inventory discovery, then use
zonebound to keep the zone snapshot honest on every change.

## 6. Relationship to the existing Baysöz catalogue

The catalogue is a family of offline conformance oracles. Adjacent projects and
why they are not the same product:

- `baysoz-spoofgate` — SPF/DKIM/DMARC email spoofability. Does not parse or model
  authoritative DNS zones or delegation.
- `baysoz-certlattice` — cert-manager renewal/ARI/ACME solver behavior. Not DNS
  ownership or dangling records.
- `baysoz-routegate` / `baysoz-netpol-oracle` — Kubernetes routing and network
  policy. Orthogonal layer.
- `baysoz-rbacpaths` / `baysoz-admissioncel` — Kubernetes authorization and CEL.
  Orthogonal layer.
- `baysoz-ssrfcanon` / `baysoz-cspforge` — URL/IP and browser policy. No DNS
  delegation semantics.
- `baysoz-corelattice`, `baysoz-witlattice`, `baysoz-valuecontract` — eBPF,
  Wasm and Helm contracts. No overlap.

No existing repository covers DNS delegation, dangling provider records,
DNSSEC delegation gaps or CAA wildcard exposure. zonebound therefore adds a new
capability instead of a renamed variant.

## 7. Target users and jobs to be done

1. **Platform / SRE teams** decommissioning cloud resources and preview
   environments (Heroku, Vercel, Netlify, GitHub Pages, S3).
2. **Security engineering** enforcing DNS hygiene as a required check rather than
   a quarterly scan.
3. **IaC reviewers** who see DNS changes in Terraform/Crossplane/OctoDNS PRs and
   need a fast, offline verdict.
4. **M&A and migration teams** consolidating zones where old provider records are
   poorly documented.
5. **Blue teams** that already run a live scanner and want to prevent regressions
   between scans.

## 8. Scope and non-goals

In scope:

- RFC 1035 master-file parsing (`$ORIGIN`, `$TTL`, `$INCLUDE`, parentheses,
  quoting, owner inheritance).
- Dangling CNAME/MX candidates against a curated, extensible provider catalog.
- Alias and delegation graph checks (chains, loops, apex, glue, drift).
- DNSSEC delegation consistency and CAA policy checks.
- Text/JSON/SARIF output, waivers, severity thresholds, deterministic ordering.

Out of scope, deliberately:

- Live resolution, zone transfers (AXFR/IXFR), certificate transparency queries.
- Exploitation or resource claiming of any kind.
- Registrar, cloud API or secrets access.
- Full DNSSEC cryptographic validation and NSEC/NSEC3 proof walking.
- Acting as an authoritative DNS server.

## 9. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| False positives on legitimately owned provider resources | `claimed_targets` inventory; internal-address suppression; scoped waivers |
| Provider fingerprint drift | Catalog is data-driven; `providers.extra`/`disable`; catalog versioned in source |
| Offline cannot prove a live takeover | Findings are explicitly *candidates*; language and docs say so |
| Zone-file dialect variance | Strict RFC 1035 subset with loud parse errors instead of silent misresolution |
| Waivers becoming permanent blind spots | Mandatory reason + expiry; expired waivers re-expose the finding |
| SARIF consumers need stable identity | SHA-256 partial fingerprints over rule/name/target/source/line |

## 10. Success metrics

- Zero findings on the clean reference corpus; every adversarial fixture detected.
- Every quality gate (tests, `ruff E,F,W,S,B`, `semgrep p/default`) at zero.
- SARIF accepted by a standard code-scanning consumer with rule descriptors.
- Gate runtime dominated by parsing, not rules (single-digit milliseconds for
  thousands of records).
- Waiver inventory shrinks over time; expired waivers fail the gate.
- Provider catalog can be extended without a code change.

## 11. References

- can-i-take-over-xyz — <https://github.com/EdOverflow/can-i-take-over-xyz>
- dnsReaper — <https://github.com/punk-security/dnsReaper>
- subzy — <https://github.com/PentestPad/subzy>
- DNSTake — <https://github.com/pwnesia/dnstake>
- baddns — <https://github.com/blacklanternsecurity/baddns>
- OWASP Domain Protect — <https://github.com/domain-protect/domain-protect>
- Bugcrowd Vulnerability Rating Taxonomy — <https://github.com/bugcrowd/vulnerability-rating-taxonomy>
- RFC 1034 / 1035 (DNS), RFC 2181 (clarifications), RFC 6844 / 8659 (CAA),
  RFC 4033–4035 (DNSSEC)
- SARIF 2.1.0 — <https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html>

---

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
