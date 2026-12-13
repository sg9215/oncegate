# Security Policy

## Scope

oncegate is a local CLI tool and library. It has no network surface,
no accounts, and no runtime dependencies. The security-relevant
surface is: input parsing (JSON intents, operator text), data
retention (what lands in the SQLite ledger), and the verdict
protocol (ambiguity handling).

## Reporting a vulnerability

Open a GitHub issue for anything non-sensitive, or use a private
security advisory (GitHub -> Security -> Report a vulnerability) for
sensitive reports. Include the oncegate version, the exact inputs,
and expected vs actual behavior. Please do not include real secrets
or real customer data in reports - synthetic payloads reproduce
every issue.

## Supported versions

| version | supported |
|---------|-----------|
| 1.0.x   | yes       |

## Hard commitments

- The ledger never stores intent payloads or provider responses -
  only SHA-256 digests and sanitized metadata.
- No network access, no code execution primitives, no dynamic SQL -
  meta-tested in `tests/test_adversarial.py` on every CI run.
- Unknown-outcome states fail safe (UNKNOWN, exit 4) and are never
  silently converted into GO.
- Resolve history is never silently rewritten (divergence exits 5).
