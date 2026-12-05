# Changelog

All notable changes to `baysoz-zonebound` are documented here. The format follows
Keep a Changelog, and the project adheres to Semantic Versioning.

**Maintained by Baysöz Labs <baysozlabs@proton.me>**

## [1.0.0] — 2026-12-05

First public release. Offline DNS delegation and dangling-record subdomain
takeover oracle.

### Added

- RFC 1035 master-file parser: `$ORIGIN`, `$TTL`, `$INCLUDE` (depth cap and cycle
  guard), parenthesized multi-line records, `;` comments, quoted strings with
  escapes, owner inheritance, TTL units and unknown-type passthrough.
- Normalized rdata for SOA, MX, CAA, DS, DNSKEY, SRV and HTTPS.
- Frozen data model and dataset index with per-zone records, SOA/NS discovery
  and name lookup.
- 22 deterministic rules:
  `DANGLING_CNAME_PROVIDER`, `CNAME_CHAIN_DANGLING_PROVIDER`,
  `DANGLING_MX_PROVIDER`, `CNAME_AT_APEX`, `CNAME_COEXISTS`, `CNAME_LOOP`,
  `DELEGATION_DRIFT`, `DELEGATION_UNGOVERNED`, `MISSING_GLUE`,
  `NS_POINTS_TO_CNAME`, `MX_POINTS_TO_CNAME`, `CAA_MISSING`,
  `CAA_ANY_ISSUER`, `CAA_WILDCARD_UNRESTRICTED`, `DNSSEC_INSECURE_DELEGATION`,
  `DS_WITHOUT_DNSKEY`, `ZONE_MISSING_SOA`, `APEX_NS_MISSING`,
  `APEX_NS_DRIFT`, `DUPLICATE_SOA`, `CAA_NOT_AT_APEX`,
  `CNAME_UNRESOLVED_TARGET`.
- Built-in provider catalog with 60+ hosting/email suffixes, longest-suffix
  matching, and inventory overlays (`providers.disable`, `providers.extra`).
- Ownership inventory: `owned_domains`, `claimed_targets`,
  `known_external_targets`, `approved_delegations`,
  `authoritative_nameservers`, `require_caa`, `strict_unresolved`, `waivers`
  with mandatory reason and optional expiry, and embedded `zones`.
- Deterministic text, JSON and SARIF 2.1.0 output with stable SHA-256
  fingerprints, rule indices, logical DNS locations and SARIF suppressions.
- CLI: `zonebound scan`, `zonebound providers`, `zonebound rules`, with
  `--zone`, `--inventory`, `--format`, `--output`, `--fail-on`,
  `--min-severity`, `--now`, `--strict-unresolved`.
- Exit codes `0` (pass), `1` (gate failure), `2` (usage/input error).
- 141-test suite including adversarial fixtures and an offline-import guard.
- GitHub Actions CI: pytest, `ruff check --select E,F,W,S,B`,
  `semgrep --config p/default --error`, and a SARIF upload gate. Actions pinned
  to full commit SHAs.
- Documentation: README, market research, architecture, plan, security policy,
  examples and adversarial fixtures.
- MIT license and Baysöz Labs attribution across package metadata, CLI
  `--version`/`--help`, docs and fixtures.

### Fixed

- Zone parser now detects owners by leading indentation, so owner names such as
  `alias`, `mx`, `caa` and `ns` at column zero are no longer mistaken for record
  types.
- `CNAME_COMPATIBLE_TYPES` is imported from `zonebound.names`.
- Inventory `zones` entries resolve consistently as `(path, origin)` pairs with
  the CLI zone loader.
- S3 website fingerprint matches `*.s3-website-*.amazonaws.com` region variants.
- Ruff `S105` false positive avoided by renaming `absolutize(token, origin)` to
  `absolutize(value, origin)`.

### Security

- Zero runtime dependencies and no network/subprocess imports.
- Strict input validation and fail-closed parsing.
- Waivers scoped by rule/name and expiry; expired waivers stop suppressing.

---

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
