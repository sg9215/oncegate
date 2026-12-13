# Contributing to oncegate

Thanks for helping make agent retries safe. The rules here exist so
the project stays small, honest and hard to break.

## Development setup

```bash
git clone https://github.com/sg9215/oncegate.git
cd oncegate
pip install -r requirements-dev.txt   # pytest (dev-only)
python -m pytest tests/ -q
python oncegate.py selfcheck --db /tmp/sc.db
bash examples/demo.sh
```

## Ground rules

1. **The exit-code contract is API.** 0/2/3/4/5 are documented in
   `references/protocol.md`; changing them is a breaking change and
   needs a major version bump plus test updates.
2. **Payload-free storage is a hard invariant.** Intent payloads and
   provider responses must never be written to the ledger. The
   adversarial suite greps raw ledger bytes; keep those tests green.
3. **Fail-safe ambiguity.** Never convert UNKNOWN into GO, add
   auto-retry, or auto-delete pending attempts. Ambiguity must stay
   visible and reconcilable.
4. **Stdlib only.** Runtime dependencies stay at zero. Dev tooling
   (pytest) lives in requirements-dev.txt.
5. **No network, no execution primitives.** The meta-tests in
   `tests/test_adversarial.py` fail the build if socket/urllib/eval/
   exec/subprocess show up in the source.
6. **Every bug fix ships with a regression test** that fails without
   the fix. Tests are never weakened to make the suite pass.

## Commits and versions

Logical commits over one-topic PRs (`feat:`, `fix:`, `test:`,
`docs:` prefixes). Version bumps update `__version__`, CHANGELOG.md
and get a tagged release with a zip asset.

## Reporting issues

Include the exact command, the full output (JSON), and the ledger's
`stats` if state looks wrong. Use synthetic data - never real
payloads, real customer emails, or real credentials.
