# baysoz-zonebound

**Offline DNS delegation and dangling-record subdomain-takeover oracle.**

Analyze authoritative zone snapshots in CI and fail the pull request when a CNAME,
MX or delegation would expose your infrastructure to subdomain takeover, DNS
hijack, insecure DNSSEC delegation, or certificate mis-issuance. No network, no
daemon, no credentials, no local model — just deterministic evidence in text,
JSON and SARIF 2.1.0.

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-zonebound/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-zonebound/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Network: none](https://img.shields.io/badge/network-none-brightgreen.svg)](#offline-by-design)
[![Maintained by Baysöz Labs](https://img.shields.io/badge/maintained%20by-Bays%C3%B6z%20Labs-blueviolet.svg)](mailto:baysozlabs@proton.me)

Published and maintained by **Baysöz Labs** <baysozlabs@proton.me>.

---

## Why zonebound

Subdomain takeover is not a one-off bug; it is a recurring failure mode of modern
platform engineering. A team deprovisions a Heroku app, an S3 bucket, a Netlify
site or a GitHub Pages project, but the DNS record survives. The next person to
claim that provider resource inherits traffic, cookies, OAuth redirects and
certificate issuance for the organization’s name.

Existing tooling (`dnsReaper`, `subzy`, `baddns`, `dnstake`, OWASP Domain
Protect) is excellent at *live internet scanning*. That is the wrong shape for a
pull request: it needs egress, it sees production instead of the proposed diff,
and it cannot gate a private zone that is not yet delegated.

`zonebound` closes that gap. It treats DNS as code: parse the zone snapshot,
compare it to a declarative ownership inventory, and emit a deterministic verdict
before the record ever reaches a resolver. See
[`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for the ecosystem analysis.

## Install

zonebound is a zero-runtime-dependency Python 3.13+ package.

```bash
git clone https://github.com/yazilimbaysoz-svg/baysoz-zonebound.git
cd baysoz-zonebound
uv venv
uv pip install -e .
```

Or install a pinned revision directly:

```bash
uv pip install "git+https://github.com/yazilimbaysoz-svg/baysoz-zonebound.git@main"
```

## Quick start

```bash
# Clean zone: exit 0
zonebound scan \
  --zone examples/clean.zone \
  --inventory examples/clean-inventory.json

# Adversarial zone: exit 1, findings and waivers
zonebound scan \
  --zone examples/adversarial.zone \
  --inventory examples/inventory.json \
  --now 2026-12-05
```

`--zone` also accepts `ORIGIN=PATH` when a snapshot omits `$ORIGIN`. The
inventory can reference zone files itself, so a single JSON document can drive
the whole scan.

## Real CLI output

```text
$ zonebound scan --zone examples/adversarial.zone --inventory examples/inventory.json --now 2026-12-05
zonebound 1.0.0 — Baysöz Labs <baysozlabs@proton.me>

Scan: 1 file(s), 1 zone(s), 20 record(s)
Zones: example.com

[HIGH    ] CAA_ANY_ISSUER  example.com
           CAA issue property at 'example.com' uses the empty issuer (';'), permitting any CA to issue certificates.
           at examples/adversarial.zone:36
           tag=issue; value=;

[HIGH    ] CAA_WILDCARD_UNRESTRICTED  example.com
           Zone 'example.com' publishes wildcard names without an issuewild CAA property; any CA may issue wildcard certificates.
           at examples/adversarial.zone:5
           wildcards=*.edge.example.com

[HIGH    ] CNAME_CHAIN_DANGLING_PROVIDER  blog.example.com
           CNAME chain from 'blog.example.com' terminates at unclaimed Heroku target 'orphan.herokuapp.com'.
           at examples/adversarial.zone:21
           chain=blog.example.com, alias.example.com, orphan.herokuapp.com; provider=Heroku; reference=https://github.com/EdOverflow/can-i-take-over-xyz

[HIGH    ] CNAME_COEXISTS  multi.example.com
           CNAME owner 'multi.example.com' also publishes TXT; RFC 1034 forbids other data beside a CNAME.
           at examples/adversarial.zone:28
           otherTypes=TXT

[HIGH    ] CNAME_LOOP  loop1.example.com
           CNAME chain forms a loop: loop1.example.com -> loop2.example.com -> loop1.example.com
           at examples/adversarial.zone:26
           cycle=loop1.example.com, loop2.example.com

[HIGH    ] DANGLING_CNAME_PROVIDER  *.edge.example.com
           CNAME '*.edge.example.com' -> 'wild.netlify.app' targets Netlify but the target is not declared in claimed_targets; verify the backend still exists to prevent subdomain takeover.
           at examples/adversarial.zone:37
           category=pages; provider=Netlify; reference=https://github.com/EdOverflow/can-i-take-over-xyz; suffix=netlify.app

[HIGH    ] DANGLING_CNAME_PROVIDER  alias.example.com
           CNAME 'alias.example.com' -> 'orphan.herokuapp.com' targets Heroku but the target is not declared in claimed_targets; verify the backend still exists to prevent subdomain takeover.
           at examples/adversarial.zone:22
           category=paas; provider=Heroku; reference=https://github.com/EdOverflow/can-i-take-over-xyz; suffix=herokuapp.com

[WAIVED  ] DANGLING_MX_PROVIDER  example.com
           MX 'example.com' -> 'mail.mailgun.org' targets unclaimed Mailgun; verify ownership.
           at examples/adversarial.zone:32
           waiver: MX is fronted by an approved gateway pending migration
           provider=Mailgun; reference=https://github.com/EdOverflow/can-i-take-over-xyz

[MEDIUM  ] DELEGATION_UNGOVERNED  dev.example.com
           Subzone 'dev.example.com' is delegated to nameservers outside the owned baseline and has no approved_delegations entry.
           at examples/adversarial.zone:40
           baseline=ns1.example.com, ns2.example.com; nameservers=ns1.dev.example.com; parent=example.com

Summary: 9 finding(s) (critical 0, high 7, medium 2, low 0, info 0) | waived 1 | gate=FAIL (fail-on=high, failing=7)
Maintained by Baysöz Labs <baysozlabs@proton.me>
```

Exit code `1` is the gate failing, not a crash. Waived findings stay visible but
do not affect the gate until their expiry date passes.

## What it detects

22 deterministic rules across takeover, protocol, delegation, DNSSEC and CAA
domains. Run `zonebound rules` for the live list.

| Rule | Severity | Signal |
| --- | --- | --- |
| `DANGLING_CNAME_PROVIDER` | high | CNAME to an unclaimed provider-hosted target |
| `CNAME_CHAIN_DANGLING_PROVIDER` | high | Alias chain terminates at an unclaimed provider target |
| `DANGLING_MX_PROVIDER` | medium | MX points at an unclaimed provider suffix |
| `CNAME_AT_APEX` | high | CNAME published at the zone apex |
| `CNAME_COEXISTS` | high | CNAME shares an owner with other data |
| `CNAME_LOOP` | high | CNAME resolution loop |
| `DELEGATION_DRIFT` | high | Delegation differs from the approved NS set |
| `DELEGATION_UNGOVERNED` | medium | Subzone delegated outside the owned baseline |
| `MISSING_GLUE` | medium | In-bailiwick nameserver without glue |
| `NS_POINTS_TO_CNAME` | high | NS target is a CNAME |
| `MX_POINTS_TO_CNAME` | medium | MX target is a CNAME |
| `CAA_MISSING` | medium | CAA required by policy but absent |
| `CAA_ANY_ISSUER` | high | CAA permits any CA (`issue ";"`) |
| `CAA_WILDCARD_UNRESTRICTED` | high | Wildcard without an `issuewild` policy |
| `DNSSEC_INSECURE_DELEGATION` | medium | Signed parent delegates without DS |
| `DS_WITHOUT_DNSKEY` | low | DS present without a child DNSKEY |
| `ZONE_MISSING_SOA` | high | Zone has no SOA |
| `APEX_NS_MISSING` | high | Zone apex has no NS records |
| `APEX_NS_DRIFT` | high | Apex NS differs from inventory |
| `DUPLICATE_SOA` | medium | Multiple SOA records in a zone |
| `CAA_NOT_AT_APEX` | low | CAA published below the apex |
| `CNAME_UNRESOLVED_TARGET` | low | Strict mode: target absent from the corpus |

The provider catalog ships 60+ hosting fingerprints (`github.io`,
`herokuapp.com`, `s3-website-*.amazonaws.com`, `netlify.app`, `vercel.app`,
`pages.dev`, `azurewebsites.net`, `mailgun.org`, …). Run `zonebound providers`
for the authoritative in-tool list.

## Ownership inventory

The inventory is what turns a pile of records into a policy decision. Without
one, every provider-hosted target is treated as unclaimed.

```json
{
  "x-attribution": "Baysöz Labs <baysozlabs@proton.me>",
  "owned_domains": ["example.com"],
  "claimed_targets": ["old.github.io", "app.herokuapp.com"],
  "known_external_targets": ["internal.corp.example"],
  "approved_delegations": {
    "legacy.example.com": ["ns1.otherdns.net"]
  },
  "authoritative_nameservers": ["ns1.example.com", "ns2.example.com"],
  "require_caa": true,
  "strict_unresolved": false,
  "waivers": [
    {
      "rule": "DANGLING_MX_PROVIDER",
      "name": "example.com",
      "reason": "MX fronted by approved gateway until migration completes",
      "expires": "2027-06-01"
    }
  ],
  "providers": {
    "disable": ["wordpress.com"],
    "extra": [
      {
        "suffix": "internal.example.net",
        "provider": "Internal PaaS",
        "category": "paas",
        "takeover": true,
        "applies_to": ["CNAME"]
      }
    ]
  },
  "zones": [
    { "origin": "example.com", "file": "example.com.zone" }
  ]
}
```

- `claimed_targets` is the allowlist for provider resources you still own.
- `approved_delegations` is the only way a subzone may use nameservers outside
  the parent apex baseline.
- `waivers` are rule/name scoped, require a reason, and expire. Expiry is
  evaluated against `--now` (default: system date) for reproducible CI.
- `providers.extra` is how you teach zonebound a private hosting platform.

## Output formats and exit codes

```bash
zonebound scan --zone zone.db --format json  --output report.json
zonebound scan --zone zone.db --format sarif --output zonebound.sarif
```

- **text** — human-readable evidence with file:line anchors.
- **json** — `tool`, `summary`, and full finding objects including stable
  fingerprints and waiver state.
- **sarif** — SARIF 2.1.0 with 22 rule descriptors, severity levels,
  partial fingerprints, logical DNS locations and suppression records.

| Exit | Meaning |
| --- | --- |
| `0` | No unwaived finding at or above `--fail-on` (default `high`) |
| `1` | Gate failed |
| `2` | Usage, parse or inventory error |

`--min-severity` controls what is reported; `--fail-on` controls what fails the
gate. `--strict-unresolved` adds CNAME targets that cannot be verified offline.

## Offline by design

- No `urllib`, `socket`, `requests`, `httpx`, subprocess or local model imports.
- No resolver, no certificate transparency lookup, no third-party scanning.
- A test (`tests/test_offline.py`) enforces the import allowlist.
- Findings are **takeover candidates**, not confirmed exploits. zonebound never
  claims a live takeover; it proves that a record is structurally dangling under
  the ownership inventory you supplied.

## Architecture

```text
zone files ──► parser (RFC 1035) ──► dataset index ──► rule engine ──► renderers
                 $ORIGIN/TTL            zones/by-name      22 rules       text
                 $INCLUDE               inventories        waivers        JSON
                 parens/quotes          provider catalog                  SARIF
```

The engine is pure functions over immutable records: identical inputs, identical
byte-for-byte outputs. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the
data model, rule lifecycle and SARIF mapping.

## CI integration

```yaml
- name: Create virtual environment
  run: uv venv

- name: Install zonebound
  run: uv pip install -e .

- name: DNS delegation gate
  run: |
    uv run zonebound scan \
      --zone dns/example.com.zone \
      --inventory dns/inventory.json \
      --format sarif \
      --output zonebound.sarif

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@<pinned-sha>
  with:
    sarif_file: zonebound.sarif
    category: zonebound
```

The repository’s own workflow runs the full test suite, `ruff check --select
E,F,W,S,B`, `semgrep --config p/default --error`, and an end-to-end SARIF gate on
the clean example.

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## Security and responsible use

zonebound is a defensive, offline review tool. Do not point it at domains you do
not own. It does not resolve, probe or claim resources. Report vulnerabilities
privately as described in [`SECURITY.md`](SECURITY.md).

## Attribution and license

Published and maintained by **Baysöz Labs** <baysozlabs@proton.me>.
Distributed under the [MIT License](LICENSE).

`--version` and `--help` both attribute Baysöz Labs, as do this README, the
package metadata, the license and every shipped document.
