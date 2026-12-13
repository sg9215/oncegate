# Security model

This document states what oncegate does, what it never does, and the
trust boundaries around it. Every claim here is enforced or tested in
`tests/test_adversarial.py`.

## What oncegate is

A local, single-file SQLite ledger. One process, one purpose: decide
whether an intent was seen before and track its outcome. It is a gate
you consult, not an executor: oncegate never performs your email
send, payment, deploy or write - it only records intent and verdicts.

## Hard guarantees (tested)

1. **No network access.** The source imports no socket, urllib, http
   or requests. Meta-tested (`test_no_network_imports`).
2. **No code execution.** No eval, exec, compile, __import__,
   subprocess, os.system, popen, shell=True. Meta-tested
   (`test_no_exec_primitives`).
3. **No payload retention.** Intent payloads and provider responses
   are never written to the ledger. Only SHA-256 digests, operator
   scope/label/note strings (sanitized, length-capped, control-character
   free), timestamps and row metadata are stored. Tested by writing a
   distinctive secret intent and grepping the raw ledger bytes
   (`test_injected_payload_stored_as_hash_only`,
   `test_result_hash_round_trip_no_content`).
4. **Parameterized SQL only.** Every statement is a static string;
   all values are bound parameters. Hostile scope/label strings
   containing SQL are stored as inert data. Meta-tested
   (`test_no_dynamic_sql`, `test_sql_injection_in_scope_is_data_not_code`).
5. **Input caps.** Intent/result files <= 1 MiB, serialized intent
   <= 1 MiB, nesting depth <= 64, scope/label/note <= 200 chars with
   control characters rejected, TTL 1 s..30 d, ignore-list <= 16 keys.
   Oversize or malformed input exits 2 and leaves state unchanged.
6. **Fail-safe on ambiguity.** A pending attempt whose TTL expired
   still yields UNKNOWN, never GO. Expired-but-unresolved never
   auto-retries. `--supersede` - the only way to clear a PENDING
   attempt without reconciling - is an explicit, recorded operator
   action.
7. **No silent history rewrite.** Resolve is one-way. Divergent
   replays exit 5 without changing state. First truth wins.
8. **Crash consistency.** All transitions are single SQLite
   transactions (WAL, BEGIN IMMEDIATE, 5 s busy timeout). A crash
   between begin and resolve leaves exactly PENDING - the honest
   representation of "unknown outcome".

## Threat model and trust boundaries

- **Untrusted intent content.** Intent JSON may contain prompt
  injection, control characters, SQL, HTML, or hostile size. All of it
  is reduced to a digest; nothing is interpreted, echoed, rendered or
  stored. Verified: injected instructions and markup never appear in
  output or the ledger.
- **Untrusted operator text** (scope, label, note). Sanitized:
  length-capped, control characters rejected at the gate, and the
  table renderer strips non-printables even if hostile data somehow
  reached a view (defense in depth; tested against a hand-crafted
  hostile row).
- **Concurrent processes.** Serialized by SQLite; a retry storm of 8
  processes yields exactly one GO (race-tested). SQLite's own locking
  is the only coordination mechanism; no additional filesystem locks.
- **The ledger file itself.** It is untrusted data if someone edits it
  by hand - oncegate does no integrity signing. Treat it like any
  local database file: it lives where you point `--db`, readable by
  whoever can read the filesystem. Path traversal is not a vector:
  the ledger path is chosen by the operator, and the only filesystem
  writes are the SQLite database (plus its WAL/shm) at that path and
  the creation of its parent directory.
- **What oncegate cannot protect.** It is a coordination point, not
  enforcement inside the tool you call. If the provider API has no
  idempotency support and the agent ignores the DUPLICATE/UNKNOWN
  verdict, duplication can still occur. The SKILL.md instructions make
  the protocol explicit, but per good agent-security practice the
  real guarantee is the harness branching on exit codes 0/3/4/5 -
  instructions do not enforce authorization, tools do.
- **No secrets, no accounts, no configuration.** There is nothing to
  leak: no API keys, no telemetry, no network destinations. The only
  environment variable read is `ONCEGATE_DB` (a filesystem path).

## Data retention summary

| data                     | stored? | where            |
|--------------------------|---------|------------------|
| intent payload           | never   | -                |
| intent digest            | yes     | ledger (scope row) |
| provider response        | never (digest optional) | - |
| scope / label / note     | yes, sanitized + capped | ledger |
| timestamps, status, token| yes     | ledger           |

Delete the ledger file (or run `prune`) to forget everything.

## Reporting

See SECURITY.md for responsible disclosure of security issues.
