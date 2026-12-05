# Security policy — baysoz-zonebound

**Maintained by Baysöz Labs <baysozlabs@proton.me>**

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | ✅ |
| < 1.0 | ❌ |

## Reporting a vulnerability

Email **baysozlabs@proton.me** with:

- affected version and command line,
- a minimal zone/inventory pair that reproduces the issue,
- expected versus observed behavior,
- impact assessment (crash, wrong verdict, data exposure).

Please do **not** open a public issue for a suspected vulnerability. We aim to
acknowledge within 72 hours and to publish a coordinated fix and advisory. Do
not test against domains or infrastructure you do not own.

## What counts as a vulnerability

- A crafted zone file or inventory causing code execution, arbitrary file read or
  write, or unbounded resource use.
- A bypass that makes the gate pass while a dangling record or unmanaged
  delegation is present.
- A waiver that suppresses findings outside its declared rule/name/expiry scope.
- SARIF/JSON output that misrepresents severity, suppression or location.
- A leak of input contents through logs, errors or output.

## Threat model

zonebound runs in CI against operator-supplied files. The threat model assumes:

- **Zone files are untrusted.** They may contain malformed records, hostile
  quoting, deep `$INCLUDE` chains, cycles, enormous TTLs or misleading comments.
- **Inventory JSON is untrusted.** It may contain wrong types, unknown fields,
  path traversal attempts or waivers with bad dates.
- **The network is absent.** The tool is expected to work in hermetic runners and
  must never attempt egress.
- **The output is consumed by automation.** Wrong severity or suppression is a
  security failure, not a cosmetic one.

Out of scope:

- Attacks that require modifying the zonebound source or installed environment.
- Live DNS behavior; zonebound does not resolve names.
- Exploitation or claiming of third-party resources.

## Hardening measures

- No network, subprocess or dynamic-import primitives in the package; enforced by
  `tests/test_offline.py`.
- No `eval`, `exec`, `pickle`, `marshal` or unsafe deserialization.
- Strict inventory validation with explicit errors and exit code `2`.
- `$INCLUDE` depth cap (8) and cycle detection; include paths are resolved
  relative to the including file.
- CNAME chain depth cap and visited-set loop detection.
- Findings are sorted and fingerprinted; waived findings remain visible.
- Zero runtime dependencies, minimizing supply-chain exposure.
- GitHub Actions pinned to full commit SHAs in CI.

## Disclosure timeline

1. Acknowledge within 72 hours.
2. Triage and reproduce within 7 days.
3. Fix and regression test; credit the reporter unless anonymity is requested.
4. Publish advisory and release notes after the fix is available.

---

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
