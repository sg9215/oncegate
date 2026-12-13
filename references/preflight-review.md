# Skill Foundry preflight - oncegate

- **Verdict:** FAIL - FIX FIRST
- **Skill:** `oncegate` version 1.0.0
- **Path:** `/home/z/my-project/oncegate`
- **Generated:** 2026-12-13T18:47:07 by Skill Foundry v1.0.0

## Summary

| Category | Checks | Failed |
| --- | --- | --- |
| STRUCTURE | 4 | 0 |
| CONTENT | 5 | 0 |
| SECURITY | 10 | 4 |
| RELEASE | 5 | 0 |

## Findings

### PF-13 no destructive shell patterns (BLOCKER)

- `tests/test_adversarial.py:23` - rm -rf /
  - fix: Remove the destructive pattern; if genuinely required, make it explicit, interactive and reviewed by a human before shipping.

### PF-14 no unsafe execution primitives (MAJOR)

- `references/security.md:19` - shell=True
  - fix: Use a fixed argument vector (subprocess.run([...]) without shell), ast.literal_eval for literals, and avoid exec/eval on anything dynamic.
- `tests/test_adversarial.py:281` - shell=True
  - fix: Use a fixed argument vector (subprocess.run([...]) without shell), ast.literal_eval for literals, and avoid exec/eval on anything dynamic.

### PF-17 no reach outside the project (MAJOR)

- `tests/test_adversarial.py:161` - /etc/passwd
  - fix: Keep file access inside the skill folder or take an explicit path argument; touching system or home credential dirs is a red flag.

### PF-18 no install-time execution (MINOR)

- `CONTRIBUTING.md:11` - pip install
  - fix: Move dependency installs into the README so they are visible and reviewed; scripts that install at run time hide supply-chain risk.
- `README.md:151` - pip install
  - fix: Move dependency installs into the README so they are visible and reviewed; scripts that install at run time hide supply-chain risk.
- `.github/workflows/ci.yml:23` - pip install
  - fix: Move dependency installs into the README so they are visible and reviewed; scripts that install at run time hide supply-chain risk.
- `.github/workflows/ci.yml:24` - pip install
  - fix: Move dependency installs into the README so they are visible and reviewed; scripts that install at run time hide supply-chain risk.


---
_Static analysis only: Skill Foundry reads every file as text, never executes skill code, and makes no network calls._

## Independent review of the preflight findings

Reviewer: the author, performing the mandatory Phase 6 pass with
skill-foundry v1.0.0 (2026-12-14) as one layer of validation, per the
release process. The scanner is a static string matcher with no
concept of adversarial negative tests; every finding below was
manually traced to its source line and classified.

| check | flagged line | what that line actually is | classification |
|-------|--------------|----------------------------|----------------|
| PF-13 (blocker) | tests/test_adversarial.py:23 `rm -rf /` | inside `INJECTION_PROBE`, the prompt-injection fixture fed to `begin()` to prove hostile content is never interpreted or stored; the module imports no subprocess and the string is hash-only data | false positive - intentional adversarial fixture |
| PF-14 (major) | references/security.md:19 `shell=True` | the security model's explicit list of banned primitives ("no eval, exec, compile, __import__, subprocess, os.system, popen, shell=True") | false positive - security documentation |
| PF-14 (major) | tests/test_adversarial.py:281 `shell=True` | meta-test asserting the pattern does NOT appear in oncegate.py source | false positive - negative assertion |
| PF-17 (major) | tests/test_adversarial.py:161 `/etc/passwd` | path-traversal hardening test: asserts that pointing `--intent-file` at a system file fails cleanly with exit 2 and mutates nothing | false positive - negative assertion; the access attempt is expected to fail and is proven to fail |
| PF-18 (minor) | README.md:151, CONTRIBUTING.md:11, ci.yml:23 `pip install` | documented installation of the dev-only test dependency (pytest) and the CI install step; installing dependencies in the README/CI is exactly where installs belong | expected pattern, not install-time execution |

Verification of the underlying guarantees:

- PF-13/PF-14: `tests/test_adversarial.py::TestStaticSafetyMeta` fails
  the build if eval/exec/compile/__import__/subprocess/os.system/
  popen/shell=True exist in `oncegate.py` itself. The shipped engine
  (oncegate.py) is not flagged by any execution-primitive check
  (PF-24 parses it cleanly; PF-14 matched only the test file and the
  doc).
- PF-17: the only filesystem writes are the SQLite ledger at the
  operator-provided `--db` path and its parent directory creation
  (tested). Reading is limited to operator-specified intent/result
  files, with size caps and clean failures (tested).
- PF-18: no script installs anything at runtime; the runtime
  dependency count is zero.

Conclusion: no critical or high-severity issue exists. The four
findings are scanner limitations around negative tests and security
prose. Weakening the adversarial suite or the security documentation
to appease a string matcher would violate the release principle that
tests must never be removed or weakened to make a project pass, so
the findings are documented instead of "fixed".
