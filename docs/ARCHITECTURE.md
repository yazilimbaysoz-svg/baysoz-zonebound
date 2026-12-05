# Architecture — baysoz-zonebound

**Maintained by Baysöz Labs <baysozlabs@proton.me>**

zonebound is a pure, offline pipeline that turns zone snapshots plus an ownership
inventory into a deterministic policy verdict. There is no network layer, no
resolver, no daemon and no mutable global state.

## 1. Pipeline

```text
CLI arguments
    │
    ▼
inventory.json ──► load_inventory ──┐
                                    ▼
zone files ──► parse_zone ──► Dataset (zones, by_name, records)
                                    │
                                    ▼
                         analyze(dataset, inventory, now, strict)
                                    │
                                    ▼
                         list[Finding]  (sorted, fingerprinted)
                                    │
                    ┌───────────────┼───────────────┐
                    ▼               ▼               ▼
              render_text     render_json     render_sarif
                    │               │               │
                    └────────► gate_failures ◄──────┘
                                    │
                              exit 0 / 1 / 2
```

Entry point: `zonebound.cli.main`. Subcommands: `scan`, `providers`, `rules`.

## 2. Modules

| Module | Responsibility |
| --- | --- |
| `names.py` | Name canonicalization (`normalize_fqdn`, relativization), date parsing, label helpers, CNAME-compatible type set |
| `model.py` | Frozen dataclasses: `Record`, `Zone`, `Dataset`, `Inventory`, `ProviderEntry`, `Waiver`, `Finding` |
| `zonefile.py` | RFC 1035 master-file lexer/parser, `$ORIGIN`/`$TTL`/`$INCLUDE`, owner inheritance, rdata normalization |
| `providers.py` | Built-in catalog of 60+ hosting fingerprints; `catalog()`, `match_provider()` with disable/extra overlay |
| `inventory.py` | Strict JSON loader/validator; converts relative zone paths and waivers into typed objects |
| `dataset.py` | Indexes records by owner, builds zone maps and parent/child relationships |
| `rules.py` | Static metadata for the 22 rules (id, title, severity, description, tags) |
| `analyze.py` | The rule engine; consumes a `Dataset` and `Inventory`, emits `Finding`s |
| `report.py` | Gate computation, summary, and text/JSON/SARIF 2.1.0 renderers |
| `cli.py` | Argument parsing, file IO, exit-code mapping, attribution banner |

## 3. Data model

All model objects are frozen dataclasses with `slots=True`; a scan never mutates
its inputs.

```text
Record
  name      absolute owner name, lower-case, trailing-dot-free
  rtype     upper-case DNS type (A, AAAA, CNAME, MX, NS, ...)
  ttl       int | None
  rdata     canonical string
  source    path of the zone file that produced the record
  line      1-based line number
  origin    zone origin active when the record was parsed

Zone
  origin, records[], soa, nameservers, source(s)

Dataset
  zones: dict[origin -> Zone]
  by_name: dict[name -> list[Record]]
  records: list[Record]

Inventory
  owned_domains, claimed_targets, known_external_targets
  approved_delegations, authoritative_nameservers
  require_caa, strict_unresolved, waivers
  provider_disable, provider_extra, zone_files

Finding
  rule, severity, name, message, details
  record (source/line), fingerprint, waived, waiver_reason
```

`Finding.fingerprint` is `sha256(rule|name|target|source|line)[:16]`. It is stable
across runs and independent of finding order, which is what SARIF consumers need
to correlate results across commits.

## 4. Zone parsing

The parser targets the RFC 1035 master-file subset that authoritative tooling
actually emits:

- `$ORIGIN`, `$TTL`, `$INCLUDE "path" [origin]` (recursion depth 8, cycle guard).
- Parenthesized multi-line records, `;` comments, quoted strings with escapes.
- Owner inheritance when a line starts with whitespace.
- TTL units (`1h`, `2d`, `1w`) and blank TTL/class fields.
- Unknown RR types are preserved as raw rdata instead of rejected.
- Normalized rdata for SOA, MX, CAA, DS, DNSKEY, SRV and HTTPS so comparisons are
  byte-stable.

A malformed line raises `ZoneParseError` with file and line; the CLI maps this to
exit code `2`. The parser never performs DNS lookups and never follows `$INCLUDE`
outside the path supplied in the zone file (path traversal is confined to the
filesystem the operator already controls). `$INCLUDE` cycles are detected and
rejected.

## 5. Rule engine

`analyze()` is a sequence of pure rule passes over the indexed dataset. Rules
group into five families:

1. **Takeover** — `DANGLING_CNAME_PROVIDER`, `CNAME_CHAIN_DANGLING_PROVIDER`,
   `DANGLING_MX_PROVIDER`. A target is dangling when it matches a provider suffix,
   is not in `claimed_targets`, and is not covered by a waiver.
2. **CNAME protocol** — `CNAME_AT_APEX`, `CNAME_COEXISTS`, `CNAME_LOOP`,
   `CNAME_UNRESOLVED_TARGET`.
3. **Delegation** — `DELEGATION_DRIFT`, `DELEGATION_UNGOVERNED`, `MISSING_GLUE`,
   `NS_POINTS_TO_CNAME`, `MX_POINTS_TO_CNAME`.
4. **DNSSEC** — `DNSSEC_INSECURE_DELEGATION`, `DS_WITHOUT_DNSKEY`.
5. **CAA and structure** — `CAA_MISSING`, `CAA_ANY_ISSUER`,
   `CAA_WILDCARD_UNRESTRICTED`, `CAA_NOT_AT_APEX`, `ZONE_MISSING_SOA`,
   `APEX_NS_MISSING`, `APEX_NS_DRIFT`, `DUPLICATE_SOA`.

Rule severity is declared once in `rules.py` and reused by the text, JSON and
SARIF renderers. Adding a rule requires a metadata entry, a detector in
`analyze.py`, a fixture and a test.

### Chain handling

CNAME chains are followed in-memory over `Dataset.by_name`, with a visited set
and a depth cap. A chain that ends at an unclaimed provider target yields
`CNAME_CHAIN_DANGLING_PROVIDER`; a chain that revisits a name yields
`CNAME_LOOP`. No resolver is consulted, so behavior is identical on a laptop and
in an air-gapped runner.

### Waivers

A waiver matches on `(rule, name)` with `*` wildcards and an optional
`expires` date. `analyze()` receives `now`; expired waivers do not suppress. A
waived finding is still emitted with `waived=true`, rendered as `[WAIVED]`, and
excluded from `gate_failures`. This keeps the audit trail visible instead of
silently dropping risk.

## 6. Provider catalog

`providers.py` holds immutable `ProviderEntry` records:

```text
suffix       hostname suffix that identifies the platform
provider     human-readable platform name
category     paas | pages | storage | email | cdn | ...
takeover     whether an unclaimed match is takeover-relevant
applies_to   which record types to test (CNAME, MX)
reference    documentation or vulnerability-corpus link
```

Matching is longest-suffix-wins, so `s3.amazonaws.com` and
`s3-website-us-east-1.amazonaws.com` can coexist. The inventory can disable
noisy providers or add private ones without changing code. The catalog is loaded
fresh per scan; there is no shared mutable registry.

## 7. Determinism

Determinism is a product feature, not an implementation detail:

- Dictionaries are iterated in insertion order and findings are sorted by
  `(severity rank, rule, name, fingerprint)` before rendering.
- JSON is emitted with sorted keys and a fixed separator style.
- SARIF rules are emitted in `RULE_ORDER`; each result carries `ruleIndex`.
- No timestamps, hostnames, PIDs, randomness or wall-clock values appear in
  output. `--now` only affects waiver expiry.
- Text output uses relative artifact paths exactly as supplied on the command
  line.

Consequence: the same commit and inventory produce byte-identical reports,
making SARIF diffs and golden tests meaningful.

## 8. SARIF mapping

`render_sarif` emits schema `https://json.schemastore.org/sarif-2.1.0.json` with:

- `runs[0].tool.driver.name = "zonebound"`, version, information URI and the
  Baysöz Labs organization.
- One `reportingDescriptor` per rule (`id`, `name`, `shortDescription`,
  `fullDescription`, `helpUri`, `defaultConfiguration.level`, tags).
- Results with `ruleId`, `ruleIndex`, `level`, `message.text`,
  `partialFingerprints["zonebound/v1"]`, `locations[].physicalLocation`
  (artifact URI + region start line), `locations[].logicalLocations`
  (fully qualified DNS name, kind `"resource"`), and `suppressions` for waivers.
- A logic for rule severities: critical/high → `error`, medium → `warning`,
  low/info → `note`; waived results downgrade to `none` and carry a suppression.

The output validates against the SARIF 2.1.0 JSON schema and is accepted by
GitHub code scanning with a custom category.

## 9. CLI contract

```text
zonebound scan
  --zone [ORIGIN=]PATH      repeatable master file
  --inventory PATH          ownership/policy JSON
  --format text|json|sarif  default text
  --output PATH             default stdout
  --fail-on LEVEL           default high
  --min-severity LEVEL      default info
  --now YYYY-MM-DD          waiver evaluation date
  --strict-unresolved       enable CNAME_UNRESOLVED_TARGET
```

| Exit | Condition |
| --- | --- |
| `0` | No unwaived finding at or above `--fail-on` |
| `1` | At least one unwaived finding at or above `--fail-on` |
| `2` | Usage error, unreadable input, parse error, invalid inventory |

`providers` and `rules` are read-only introspection commands. `--version` and
`--help` print the Baysöz Labs attribution.

## 10. Security model

- **Untrusted input:** zone files and inventory JSON are treated as untrusted.
  Parsing fails closed with exit `2`; no `eval`, `exec`, `pickle` or dynamic
  import of input.
- **No egress:** `tests/test_offline.py` scans the package AST and rejects
  network/subprocess imports. The tool cannot leak zone contents.
- **Path handling:** `$INCLUDE` is resolved relative to the including file;
  inventory zone paths are resolved relative to the inventory. Both are bounded
  to what the operator already placed on disk.
- **Resource bounds:** include depth 8, include cycle detection, CNAME depth cap,
  and linear scans over record indexes. No unbounded recursion over input.
- **Supply chain:** zero runtime dependencies; CI pins GitHub Actions to full
  commit SHAs.

## 11. Testing strategy

- `tests/test_names.py` — canonicalization and date parsing.
- `tests/test_zonefile.py` — parser features, includes, owner inheritance,
  malformed input, line anchors.
- `tests/test_dataset.py` — indexing and zone discovery.
- `tests/test_providers.py` — suffix matching, longest match, overlays.
- `tests/test_inventory.py` — schema validation and path resolution.
- `tests/test_analysis.py` — every rule, chains, waivers, strict mode.
- `tests/test_report.py` — text/JSON/SARIF shape, gates, determinism.
- `tests/test_cli.py` — exit codes, formats, output files, introspection.
- `tests/test_offline.py` — import allowlist enforcement.

Fixtures under `tests/fixtures/` are paired with examples under `examples/` so
the same corpus drives tests, CI and documentation.

## 12. Extension points

1. Add a provider suffix (no code): `providers.extra` in the inventory.
2. Add a built-in provider: append a `ProviderEntry` to `providers.py`.
3. Add a rule: metadata in `rules.py`, detector in `analyze.py`, fixture + test.
4. Add an output format: implement a renderer in `report.py`, wire it in
   `cli.py`, keep the gate computation shared.
5. Add a policy input: extend `Inventory` and `inventory.py` with strict
   validation; keep it optional so old inventories still load.

---

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
