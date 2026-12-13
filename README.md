<p align="center"><img src="assets/banner.png" alt="oncegate" width="880"></p>

# oncegate

**Every side effect passes through exactly once.**

[![CI](https://img.shields.io/github/actions/workflow/status/sg9215/oncegate/ci.yml?branch=main&label=CI)](https://github.com/sg9215/oncegate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](#)
[![Tests](https://img.shields.io/badge/tests-127-brightgreen.svg)](tests/)

Agents retry. A timed-out write usually landed anyway, so the retry
duplicates the side effect: a second email, a second charge, a second
deploy, a second webhook. This is the at-least-once execution problem,
and it is one of the most common production failures of tool-calling
agents. oncegate is a local intent ledger that closes the gap: before
any side-effecting tool call, the agent asks the gate; after the call,
it records the outcome. Retries become safe, duplicates become
decisions, and "did that email actually send?" stops being guesswork.

## The problem

When a tool call times out, the agent cannot know whether the effect
happened. Framework retry policies just call again - and most target
APIs (email, internal services, file writes) have no idempotency-key
support the way payment processors do. Receiver-side idempotency and
durable-execution frameworks solve this for systems you control end to
end; agent skills have neither. The result is the classic duplicate
failure: double charges, duplicate records, spam.

## What oncegate does

A two-phase protocol around every mutating tool call:

1. **`begin`** - hash the intent (scope + payload, minus volatile
   fields like request ids) and check the ledger:
   - **GO** (exit 0) - nothing seen: execute, then resolve.
   - **DUPLICATE** (exit 3) - this exact intent already completed:
     reuse the recorded `result_hash` instead of executing again.
   - **UNKNOWN** (exit 4) - an earlier attempt started but never
     resolved: its real-world outcome is unknown. Reconcile first, or
     `--supersede` with explicit operator authorization.
2. **`resolve`** - record the truth: `confirmed` (with an optional
   SHA-256 fingerprint of the proof), `failed` (next begin is a safe
   retry), or `abandoned`. One-way transitions; exact replays are
   idempotent; divergent replays exit 5 and change nothing.

Verdicts are exit codes, so harnesses can enforce the protocol without
parsing prose: instructions do not enforce authorization - tools do.

## What makes it different

- **Agent-side, tool-agnostic.** Works with any provider, including
  APIs that lack idempotency support. No receiver changes needed.
- **Stores hashes, never payloads.** The ledger contains SHA-256
  digests, sanitized operator labels and metadata - safe next to
  sensitive workflows, nothing to leak.
- **Fail-safe by default.** Expired, unresolved attempts stay UNKNOWN
  forever until reconciled or explicitly superseded. Silence never
  becomes a false GO.
- **Zero dependencies.** One Python file (stdlib only: sqlite3,
  hashlib, json, argparse). No network, no subprocess, no eval - all
  meta-tested in CI.
- **Crash-safe concurrency.** WAL + `BEGIN IMMEDIATE`: a retry storm
  of 8 concurrent processes yields exactly one GO (race-tested).

## Architecture

```
oncegate.py            library + CLI (single module, stdlib only)
  Ledger.begin()       gate: GO / DUPLICATE / UNKNOWN (+ token)
  Ledger.resolve()     CONFIRMED / FAILED / ABANDONED (one-way)
  Ledger.stats/list/prune/selfcheck
references/
  protocol.md          verdict state machine, exit-code contract
  security.md          threat model, data handling, trust boundaries
examples/demo.sh       hermetic end-to-end walkthrough (temp ledger)
tests/                 127 tests incl. adversarial + concurrency suite
```

The ledger is one SQLite file you point at with `--db` (global flag,
before the verb) or `ONCEGATE_DB`. It lives where you choose; delete
it or run `prune` to forget.

## Installation

Python 3.10+ on Linux/macOS/Windows. No dependencies to install.

```bash
git clone https://github.com/sg9215/oncegate.git
cd oncegate
python oncegate.py selfcheck --db /tmp/check.db
```

## Usage

Before a side effect (using the bundled example fixtures):

```bash
# first attempt: GO (exit 0)
python oncegate.py --db ledger.db begin \
  --scope "email:welcome:user-123" \
  --intent-file examples/fixtures/intent-welcome-email.json \
  --ignore request_id,client_ts \
  --label "welcome email"

# the provider answered; record the proof
python oncegate.py --db ledger.db resolve \
  --token og_... --outcome confirmed --result-file response.txt

# a duplicate retry arrives (same payload, new request id): DUPLICATE (exit 3)
python oncegate.py --db ledger.db begin \
  --scope "email:welcome:user-123" \
  --intent-file examples/fixtures/intent-welcome-email-retry.json \
  --ignore request_id,client_ts
```

The crash case that started it all:

```bash
python oncegate.py --db ledger.db begin --scope s --intent-file i.json  # GO
# ... process dies before resolve ...
python oncegate.py --db ledger.db begin --scope s --intent-file i.json  # UNKNOWN (exit 4)
# reconcile externally, then record the truth:
python oncegate.py --db ledger.db resolve --token og_... --outcome confirmed
```

Utilities: `status --token|--scope`, `list`, `stats`,
`prune --older-than-days 30`, `selfcheck`. Human-readable output with
`--format table`.

Configuration: none required. The only environment variable is
`ONCEGATE_DB` (ledger path); `--db` overrides it. There are no
accounts, keys, or network endpoints.

## Security model

Security is a design constraint, not a feature list: no network, no
subprocess, no eval, parameterized SQL only, payload-free storage
(sha-256 digests only), hard input caps, fail-safe ambiguity handling,
and one-way history. Hostile intent content - prompt injection, SQL,
control characters, oversize blobs - is reduced to a digest and never
interpreted, echoed, rendered, or stored. Full threat model and trust
boundaries: [references/security.md](references/security.md). Verdict
semantics and the exit-code contract:
[references/protocol.md](references/protocol.md).

Known limits: oncegate coordinates but cannot force - if an agent
ignores the verdicts, duplication is still possible; enforcement
belongs in the harness (exit codes 0/3/4/5 exist exactly for that).
The ledger is not integrity-signed; protect it like any local DB.

## Testing

```bash
pip install -r requirements-dev.txt   # pytest only (dev)
python -m pytest tests/ -q            # 127 tests, offline
python oncegate.py selfcheck --db /tmp/sc.db
bash examples/demo.sh                 # hermetic walkthrough
```

The adversarial suite covers malformed and oversize inputs, races (8
concurrent begins -> exactly 1 GO), injection vectors, secret-leakage
scans of the raw ledger bytes, renderer sanitization, expiry edge
cases, and meta-tests asserting the source contains no network or
execution primitives.

## Known limitations

- The ledger's retention horizon (you control it via `prune`) bounds
  duplicate memory: after a confirmed attempt is pruned, its intent is
  new again. Match the horizon to your domain's harm window.
- Scope design matters: intentional repetition (e.g. monthly reports)
  must be distinguished in the scope, not by time.
- Single-machine scope: the ledger is a local file. Multi-host setups
  share it the way they would share any SQLite database.

## License

MIT - see [LICENSE](LICENSE).

## Contributing

Issues and PRs welcome. Every PR must keep the full test suite green,
preserve the exit-code contract documented in
[references/protocol.md](references/protocol.md), and respect the
payload-free storage rule. See [CONTRIBUTING.md](CONTRIBUTING.md).
