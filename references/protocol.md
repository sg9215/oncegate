# Protocol - the verdict state machine

This document is the normative reference for oncegate's semantics.
The tests in `tests/` enforce everything stated here.

## Attempt lifecycle

```
            begin (first time)
                 |
                 v
             PENDING -------------------+
                 |  |                   |
       resolve   |  |  begin (same      | begin (same intent,
       confirmed |  |  intent, no       | --supersede: operator
       failed    |  |  resolve)         | explicitly authorizes)
       abandoned |  |                   |
                 v  v                   v
      CONFIRMED / FAILED / ABANDONED  PENDING->ABANDONED
          |            |                  (note: "superseded")
          |            |                        |
          |            +-> new begin = GO     |
          |                (retry, attempt N) |
          +-> new begin = DUPLICATE           +-> new begin = GO
              (reuse recorded outcome)
```

A PENDING attempt whose TTL has expired still behaves as PENDING for
verdict purposes (UNKNOWN). Expiry widens the uncertainty window; it
never converts UNKNOWN into GO. Only an explicit `resolve` or an
operator-authorized `--supersede` clears a PENDING attempt.

## Verdicts and exit codes

Exit codes are part of the CLI contract; harnesses branch on them
without parsing JSON.

| verdict    | exit | meaning                                   | required agent behavior                |
|------------|------|-------------------------------------------|----------------------------------------|
| GO         | 0    | no unresolved/confirmed attempt exists    | execute, then resolve                  |
| DUPLICATE  | 3    | newest matching attempt is CONFIRMED      | do not execute; reuse recorded outcome |
| UNKNOWN    | 4    | newest matching attempt is PENDING        | reconcile externally, then resolve it; or `--supersede` with explicit operator authorization |
| (resolve)  | 0    | outcome recorded (or idempotent replay)   | continue workflow                      |
| (conflict) | 5    | token resolved before with different data | stop; inspect attempt; never overwrite |
| (error)    | 2    | usage or input error                      | fix input; state unchanged             |

## Intent identity

Two `begin` calls target the same attempt iff:

1. `scope` matches exactly (after strip), AND
2. `sha256(canonical_json(intent_without_ignored_keys))` matches.

Canonicalization: keys sorted recursively, separators `,` / `:`,
UTF-8. Ignored keys are removed at every nesting level, so a retry
re-serialized with a new `request_id` hashes identically to the
original. Ignored keys are matched by exact name.

The intent itself is NEVER stored - only its 64-hex digest.

## Resolve rules

- Valid outcomes: `confirmed`, `failed`, `abandoned` (case-insensitive
  on the CLI).
- `confirmed` accepts `--result-file F` (records `sha256(bytes(F))`) or
  `--result-hash H` (64-hex). Neither is required, but a result digest
  is what DUPLICATE responses surface later.
- Exact replay - same token, same outcome, compatible result digest -
  returns `changed: false` and exit 0. This makes resolve safe against
  a crash between resolving and reading the response.
- Divergent replay - different outcome, or a different result digest -
  exits 5 and changes nothing. First truth wins; the ledger never
  rewrites history.

## Concurrency

All state transitions run inside SQLite `BEGIN IMMEDIATE` transactions
with a 5 s busy timeout and WAL journaling. N concurrent `begin` calls
for the same intent serialize: exactly one receives GO, the others
receive UNKNOWN (or DUPLICATE, if the winner resolves first). No
filesystem locks beyond SQLite's own are used.

## Retention

- Nothing is deleted automatically. `prune --older-than-days D` removes
  resolved attempts older than D days; `--include-stale-pending` also
  removes expired PENDING attempts (each removal is reported).
- Pruning shrinks the duplicate-memory horizon: after a CONFIRMED
  attempt is pruned, its intent returns GO. Choose the horizon to match
  how long a repeat would still be harmful in your domain.

## Output schema (JSON, stable keys)

begin -> one of:

```json
{"verb":"begin","verdict":"GO","exit_code":0,"token":"og_...","attempt":7,
 "attempt_no":1,"prior_attempts":0,"scope":"...","intent_hash":"...",
 "expires_at":"2026-12-14T10:00:00Z"}
```

```json
{"verb":"begin","verdict":"DUPLICATE","exit_code":3,"token":"og_...",
 "attempt":3,"scope":"...","intent_hash":"...","confirmed_at":"...",
 "result_hash":"...","label":"...","hint":"..."}
```

```json
{"verb":"begin","verdict":"UNKNOWN","exit_code":4,"token":"og_...",
 "attempt":5,"scope":"...","intent_hash":"...","created_at":"...",
 "age_seconds":42,"expires_at":"...","expired":false,"hint":"..."}
```

resolve -> `{"verb":"resolve","token":"og_...","attempt":N,
"status":"CONFIRMED","changed":true|false,"exit_code":0}`.

Timestamps are ISO 8601 UTC (`...Z`). Attempt ids are monotonically
increasing row ids; tokens are `og_` + 32 hex chars (UUID4).

## Library use

```python
from oncegate import Ledger

led = Ledger("ledger.db")
verdict = led.begin("email:welcome:user-123", {...}, ignore_fields=("request_id",))
...
led.resolve(verdict["token"], "CONFIRMED", result_hash=digest)
```

`oncegate.OncegateError` (exit 2) and `oncegate.ConflictError` (exit 5)
are the only exception types raised by normal operation.
