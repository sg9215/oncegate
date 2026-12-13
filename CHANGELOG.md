# Changelog

All notable changes to oncegate are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/), SemVer.

## [1.0.0] - 2026-12-14

### Added

- Two-phase intent gate: `begin` returns GO / DUPLICATE / UNKNOWN
  verdicts with tokens; `resolve` records CONFIRMED / FAILED /
  ABANDONED outcomes (one-way, crash-consistent, idempotent replay).
- Canonical intent identity: recursive ignore-fields, key-sorted JSON
  canonicalization, SHA-256 digests - payloads never stored.
- Exit-code contract: 0 OK, 2 usage/input, 3 DUPLICATE, 4 UNKNOWN,
  5 resolve conflict - harnesses enforce the protocol on exit codes.
- Explicit `--supersede` for operator-authorized abandonment of
  unresolved attempts (recorded in the ledger note).
- Queries and maintenance: `status --token|--scope`, `list`, `stats`,
  `prune --older-than-days`, `selfcheck` (verifies the full verdict
  state machine on the real ledger engine).
- Concurrency safety: WAL + BEGIN IMMEDIATE; race-tested with 8
  concurrent begins -> exactly one GO.
- Security-first engineering, meta-tested: no network imports, no
  eval/exec/subprocess, parameterized SQL only, 1 MiB intent cap,
  64-level depth cap, sanitized operator text, payload-free storage.
- JSON and table output; CLI global options before the verb.
- 127 offline tests including the adversarial suite; hermetic demo
  (`examples/demo.sh`); CI on Python 3.10 / 3.11 / 3.12.
