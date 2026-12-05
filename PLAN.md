# Plan — baysoz-zonebound

**Maintained by Baysöz Labs <baysozlabs@proton.me>**

## Vision

Make DNS delegation review as automatic, offline and reviewable as a unit test.
Every zone change should carry a deterministic verdict on dangling records,
unmanaged delegations, DNSSEC gaps and certificate-authorization posture before
it merges.

## Guiding constraints

- Offline, deterministic and dependency-free at runtime.
- Candidate language only: prove structural risk, never claim a live takeover.
- Every policy decision is explainable by an inventory field or a waiver.
- Text, JSON and SARIF are first-class outputs with a shared gate model.
- Baysöz Labs attribution in every public artifact.

## Milestone 1 — Foundation (shipped, v1.0.0)

- [x] RFC 1035 parser with `$ORIGIN`, `$TTL`, `$INCLUDE`, parentheses and quoting.
- [x] Typed model, dataset index and zone discovery.
- [x] 22 rules across takeover, protocol, delegation, DNSSEC, CAA and structure.
- [x] 60+ provider catalog with inventory overlays.
- [x] Ownership inventory with claimed targets, approved delegations, waivers.
- [x] Deterministic text, JSON and SARIF 2.1.0 renderers.
- [x] `scan`, `providers`, `rules` commands with `0/1/2` exit codes.
- [x] 141-test suite including an offline-import guard.
- [x] CI workflow: pytest, ruff `E,F,W,S,B`, semgrep `p/default`, SARIF gate.
- [x] Documentation, examples and adversarial fixtures.

## Milestone 2 — Operational hardening (next)

- [ ] Allow inventories to inherit a shared org policy (`extends`).
- [ ] Add a `--baseline` mode that reports only findings newly introduced versus
  a known-good SARIF/JSON file.
- [ ] Emit SARIF `fixes` hints for common remediations (remove CNAME, add DS,
  add `issuewild`).
- [ ] Golden-file determinism tests over thousands of synthetic records.
- [ ] Provider-catalog provenance: record the corpus revision per entry.

## Milestone 3 — Ecosystem

- [ ] Publish to PyPI and ship a GitHub Action wrapper that uploads SARIF.
- [ ] OctoDNS / Terraform / Crossplane input adapters (read-only export to zone
  snapshots).
- [ ] Policy packs for common regimes (CAA required, no external delegations,
  DNSSEC mandatory).
- [ ] SARIF category presets for GitHub, GitLab and Azure DevOps ingestion.
- [ ] Multi-zone graph view for parent/child delegation consistency.

## Non-goals

- Live scanning, zone transfers, exploitation or resource claiming.
- Registrar/cloud API integration or secrets handling.
- Full DNSSEC cryptographic validation.
- Replacing an authoritative DNS server or a monitoring system.

## Definition of done for a release

- `uv run pytest -q` green and deterministic.
- `ruff check --select E,F,W,S,B .` clean.
- `semgrep --config p/default --error .` clean.
- End-to-end text/JSON/SARIF runs on clean and adversarial corpora.
- Docs updated, CHANGELOG entry added, attribution intact.
- Tribunal review passes on live CLI inputs, not just unit tests.

---

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
