---
name: oncegate
description: Makes agent retries safe by gating every side-effecting operation through a local intent ledger. Use when an agent sends emails or messages, charges payments, writes or deploys, calls mutating APIs, or retries after a timeout - before executing the action, oncegate answers GO (new), DUPLICATE (already completed; reuse the recorded result) or UNKNOWN (an earlier attempt never resolved; reconcile first), and after executing, resolve records the outcome. Prevents double emails, double charges, duplicate deploys and duplicate writes. Zero dependencies, offline, stores hashes only.
license: MIT
metadata:
  version: "1.0.0"
  author: sg9215
---

# Oncegate

Every side effect passes through exactly once.

Agents retry. A timed-out write usually landed anyway, so the retry
duplicates the side effect: a second email, a second charge, a second
deploy, a second webhook. oncegate is a two-phase gate that runs BEFORE
and AFTER every side-effecting tool call and turns "should I do this
again?" into a verdict backed by a durable local ledger.

## When to use

Trigger this skill whenever the agent is about to perform an operation
with external effects that must not happen twice:

- sending email, chat messages, notifications
- payments, charges, refunds, invoices
- file writes, database writes, API mutations, deploys
- any retry after a timeout, error, or interrupted session

Read-only operations never need the gate.

## The two-phase protocol

**Phase 1 - before the operation** (`exit code 0 = GO, 3 = DUPLICATE,
4 = UNKNOWN`):

```bash
python oncegate.py --db <ledger.db> begin \
  --scope "email:welcome:user-123" \
  --intent-file intent.json \
  --ignore request_id,client_ts \
  --label "welcome email"
```

- **GO** -> perform the operation now, then resolve (phase 2).
- **DUPLICATE** -> the identical intent already completed. Do NOT
  execute again. Reuse `result_hash` / the recorded outcome as the
  result of this call and report that to the user.
- **UNKNOWN** -> an earlier attempt with the same intent started but
  never resolved; its real-world outcome is unknown. Do NOT blindly
  retry. Reconcile externally (check whether the effect actually
  happened), then resolve the returned token with the truth, or pass
  `--supersede` ONLY if the operator explicitly authorizes abandoning
  the earlier attempt.

**Phase 2 - after the operation** (never skip this, even on failure):

```bash
python oncegate.py --db <ledger.db> resolve \
  --token og_... --outcome confirmed --result-file provider-response.json
```

- `confirmed` - the effect verifiably happened; `--result-file` or
  `--result-hash` records a fingerprint of the proof.
- `failed` - verifiably did not happen; the next `begin` of the same
  intent is a safe retry (GO, attempt 2).
- `abandoned` - you reconciled and the attempt is void.
- Resolving is one-way: a conflicting outcome exits 5. An exact replay
  (same outcome, e.g. after a crash between resolve and response) is
  idempotent and safe.

## Failure semantics

A crash between `begin` and `resolve` leaves PENDING - exactly the
"unknown outcome" state. That is deliberate: expired PENDING still
returns UNKNOWN (fail safe, never silently auto-retry). `prune` removes
old resolved attempts; the ledger's retention is your duplicate-memory
horizon.

## Design your scopes and intents

- `scope` is the logical target ("email:welcome:user-123"). Repetition
  that is intentional (e.g. a monthly report) must differ in scope
  ("email:report:2026-12"), not rely on time.
- `intent` is the payload that defines "same action". Fields that
  differ on every legitimate retry (request ids, client timestamps)
  go into `--ignore`.

## Rules the agent must follow

1. Global options go BEFORE the verb: `--db`, `--format`.
2. Never fabricate a verdict. The exit code and JSON verdict are the
   truth; report them verbatim.
3. Never store secrets in `scope` or `label`. The ledger stores intent
   hashes (never payloads) plus your label; keep labels non-sensitive.
4. Never treat UNKNOWN as GO. Reconcile or get explicit operator
   authorization for `--supersede`.
5. On DUPLICATE, report the earlier attempt's recorded outcome instead
   of re-executing.

Details: verdict state machine and exit-code contract in
[references/protocol.md](references/protocol.md); threat model and
data handling in [references/security.md](references/security.md).
Runnable walkthrough: [examples/demo.sh](examples/demo.sh).
