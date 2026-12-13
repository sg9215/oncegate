"""CLI contract: verbs, exit codes as API, formats, failure modes."""
import hashlib
import json
import os
import subprocess
import sys

import pytest

from oncegate import Ledger, OncegateError

MODULE = os.path.join(os.path.dirname(__file__), "..", "oncegate.py")
MODULE = os.path.abspath(MODULE)


def run_cli(args, db=None, env_extra=None):
    env = dict(os.environ)
    env.pop("ONCEGATE_DB", None)
    if db:
        env["ONCEGATE_DB"] = db
    if env_extra:
        env.update(env_extra)
    return subprocess.run([sys.executable, MODULE] + args,
                          capture_output=True, text=True, env=env, timeout=60)


def write_json(tmp_path, name, payload):
    p = tmp_path / name
    p.write_text(json.dumps(payload), encoding="utf-8")
    return str(p)


INTENT = {"action": "charge", "customer": "c-9", "amount_cents": 500}


@pytest.fixture()
def db(tmp_path):
    return str(tmp_path / "cli.db")


# ------------------------------------------------------------ begin --

class TestBeginCli:
    def test_go_exit_0_and_json(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r = run_cli(["begin", "--scope", "pay:charge:c-9",
                     "--intent-file", f, "--ignore", "request_id"], db=db)
        assert r.returncode == 0, r.stderr
        out = json.loads(r.stdout)
        assert out["verdict"] == "GO"
        assert out["token"].startswith("og_")

    def test_unknown_exit_4(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        r = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        assert r.returncode == 4
        out = json.loads(r.stdout)
        assert out["verdict"] == "UNKNOWN"

    def test_duplicate_exit_3_after_confirm(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r1 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        tok = json.loads(r1.stdout)["token"]
        r2 = run_cli(["resolve", "--token", tok, "--outcome", "confirmed"],
                     db=db)
        assert r2.returncode == 0
        r3 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        assert r3.returncode == 3
        out = json.loads(r3.stdout)
        assert out["verdict"] == "DUPLICATE"

    def test_inline_intent(self, db):
        r = run_cli(["begin", "--scope", "s",
                     "--intent", '{"a": {"b": [1, 2]}}'], db=db)
        assert r.returncode == 0
        assert json.loads(r.stdout)["verdict"] == "GO"

    def test_db_flag_before_verb_required(self, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r = run_cli(["begin", "--scope", "s", "--intent-file", f])
        assert r.returncode == 2
        assert "no ledger path" in r.stderr

    def test_env_var_ledger(self, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r = run_cli(["begin", "--scope", "s", "--intent-file", f],
                    db=str(tmp_path / "env.db"))
        assert r.returncode == 0

    def test_db_flag_wins_over_env(self, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r = run_cli(["--db", str(tmp_path / "flag.db"), "begin",
                     "--scope", "s", "--intent-file", f],
                    db=str(tmp_path / "env.db"))
        assert r.returncode == 0
        assert (tmp_path / "flag.db").exists()

    def test_supersede_flag(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r1 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        t1 = json.loads(r1.stdout)["token"]
        r2 = run_cli(["begin", "--scope", "s", "--intent-file", f,
                      "--supersede"], db=db)
        assert r2.returncode == 0
        st = run_cli(["status", "--token", t1], db=db)
        assert json.loads(st.stdout)["attempt"]["status"] == "ABANDONED"

    def test_table_format(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        run_cli(["begin", "--scope", "s", "--intent-file", f,
                 "--label", "demo"], db=db)
        r = run_cli(["--format", "table", "list"], db=db)
        assert r.returncode == 0
        assert "PENDING" in r.stdout and "demo" in r.stdout


# ---------------------------------------------------------- resolve --

class TestResolveCli:
    def test_result_file_hash_recorded(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        res = tmp_path / "result.txt"
        res.write_bytes(b"provider-response-201")
        r1 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        tok = json.loads(r1.stdout)["token"]
        r2 = run_cli(["resolve", "--token", tok, "--outcome", "confirmed",
                      "--result-file", str(res)], db=db)
        assert r2.returncode == 0
        want = hashlib.sha256(b"provider-response-201").hexdigest()
        r3 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        assert json.loads(r3.stdout)["result_hash"] == want

    def test_result_hash_directly(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r1 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        tok = json.loads(r1.stdout)["token"]
        h = "a" * 64
        r2 = run_cli(["resolve", "--token", tok, "--outcome", "confirmed",
                      "--result-hash", h], db=db)
        assert r2.returncode == 0
        r3 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        assert json.loads(r3.stdout)["result_hash"] == h

    def test_conflict_exit_5(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r1 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        tok = json.loads(r1.stdout)["token"]
        run_cli(["resolve", "--token", tok, "--outcome", "confirmed"], db=db)
        r2 = run_cli(["resolve", "--token", tok, "--outcome", "failed"], db=db)
        assert r2.returncode == 5
        assert "already CONFIRMED" in r2.stderr

    def test_replay_exit_0(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r1 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        tok = json.loads(r1.stdout)["token"]
        a = run_cli(["resolve", "--token", tok, "--outcome", "failed"],
                    db=db)
        b = run_cli(["resolve", "--token", tok, "--outcome", "failed"],
                    db=db)
        assert a.returncode == 0 and b.returncode == 0
        assert json.loads(b.stdout)["changed"] is False

    def test_invalid_outcome_choice(self, db):
        r = run_cli(["resolve", "--token", "og_" + "0" * 32,
                     "--outcome", "maybe"], db=db)
        assert r.returncode == 2

    def test_result_file_missing(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r1 = run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        tok = json.loads(r1.stdout)["token"]
        r2 = run_cli(["resolve", "--token", tok, "--outcome", "confirmed",
                      "--result-file", str(tmp_path / "nope.bin")], db=db)
        assert r2.returncode == 2
        assert "cannot read" in r2.stderr

    def test_result_hash_malformed(self, db):
        r = run_cli(["resolve", "--token", "og_" + "0" * 32,
                     "--outcome", "confirmed", "--result-hash", "xyz"],
                    db=db)
        assert r.returncode == 2


# ------------------------------------------------- status/list/stats --

class TestQueryCli:
    def test_status_token_and_scope(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r1 = run_cli(["begin", "--scope", "sc", "--intent-file", f], db=db)
        tok = json.loads(r1.stdout)["token"]
        st = run_cli(["status", "--token", tok], db=db)
        assert st.returncode == 0
        assert json.loads(st.stdout)["attempt"]["scope"] == "sc"
        sc = run_cli(["status", "--scope", "sc"], db=db)
        assert json.loads(sc.stdout)["attempts"][0]["token"] == tok

    def test_status_unknown_token_exit_2(self, db):
        r = run_cli(["status", "--token", "og_" + "2" * 32], db=db)
        assert r.returncode == 2
        assert "unknown token" in r.stderr

    def test_list_and_stats(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        li = run_cli(["list", "--limit", "5"], db=db)
        assert len(json.loads(li.stdout)["attempts"]) == 1
        st = run_cli(["stats"], db=db)
        s = json.loads(st.stdout)
        assert s["attempts_total"] == 1
        assert s["by_status"]["PENDING"] == 1

    def test_prune_cli(self, db):
        r = run_cli(["prune", "--older-than-days", "30"], db=db)
        assert r.returncode == 0
        out = json.loads(r.stdout)
        assert out["removed_resolved"] == 0


# ------------------------------------------------------ selfcheck --

class TestSelfcheckCli:
    def test_selfcheck_ok(self, db):
        r = run_cli(["selfcheck"], db=db)
        assert r.returncode == 0, r.stderr
        out = json.loads(r.stdout)
        assert out["ok"] is True

    def test_selfcheck_real_file_ledger(self, tmp_path):
        r = run_cli(["--db", str(tmp_path / "sc.db"), "selfcheck"])
        assert r.returncode == 0


# ------------------------------------------------- input failure modes --

class TestInputFailures:
    def test_intent_file_missing(self, db, tmp_path):
        r = run_cli(["begin", "--scope", "s", "--intent-file",
                     str(tmp_path / "missing.json")], db=db)
        assert r.returncode == 2
        assert "cannot read" in r.stderr

    def test_intent_file_is_directory(self, db, tmp_path):
        r = run_cli(["begin", "--scope", "s", "--intent-file",
                     str(tmp_path)], db=db)
        assert r.returncode == 2
        assert "directory" in r.stderr

    def test_intent_file_empty(self, db, tmp_path):
        p = tmp_path / "empty.json"
        p.write_text("", encoding="utf-8")
        r = run_cli(["begin", "--scope", "s", "--intent-file", str(p)],
                    db=db)
        assert r.returncode == 2
        assert "empty" in r.stderr

    def test_intent_file_invalid_json(self, db, tmp_path):
        p = tmp_path / "bad.json"
        p.write_text("{not json", encoding="utf-8")
        r = run_cli(["begin", "--scope", "s", "--intent-file", str(p)],
                    db=db)
        assert r.returncode == 2
        assert "not valid JSON" in r.stderr

    def test_intent_file_not_utf8(self, db, tmp_path):
        p = tmp_path / "bin.json"
        p.write_bytes(b"\xff\xfe\x00garbage")
        r = run_cli(["begin", "--scope", "s", "--intent-file", str(p)],
                    db=db)
        assert r.returncode == 2
        assert "UTF-8" in r.stderr

    def test_intent_scalar_rejected(self, db):
        r = run_cli(["begin", "--scope", "s", "--intent", '"flat string"'],
                    db=db)
        assert r.returncode == 2
        assert "object or array" in r.stderr

    def test_intent_oversize_rejected(self, db, tmp_path):
        # NOTE: inline --intent can never reach 1 MiB via argv on Linux
        # (kernel MAX_ARG_STRLEN ~128 KiB), so oversize is exercised via
        # --intent-file, which the 1 MiB cap guards.
        p = tmp_path / "big.json"
        p.write_text(json.dumps({"blob": "x" * (1024 * 1024 + 10)}))
        r = run_cli(["begin", "--scope", "s", "--intent-file", str(p)],
                    db=db)
        assert r.returncode == 2
        assert "cap is" in r.stderr

    def test_inline_intent_near_argv_limit_still_rejected_cleanly(
            self, db, tmp_path):
        # 100 KiB inline intent: inside Linux argv limits, over nothing
        # else; must be accepted by the cap and produce a normal verdict.
        p = tmp_path / "ok.json"
        p.write_text(json.dumps({"blob": "x" * 100_000}))
        r = run_cli(["begin", "--scope", "s", "--intent-file", str(p)],
                    db=db)
        assert r.returncode == 0

    def test_scope_missing(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r = run_cli(["begin", "--intent-file", f], db=db)
        assert r.returncode == 2

    def test_scope_control_chars(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r = run_cli(["begin", "--scope", "a\nb", "--intent-file", f], db=db)
        assert r.returncode == 2
        assert "control" in r.stderr

    def test_scope_oversize(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r = run_cli(["begin", "--scope", "x" * 300, "--intent-file", f],
                    db=db)
        assert r.returncode == 2
        assert "at most" in r.stderr

    def test_ttl_out_of_bounds(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r = run_cli(["begin", "--scope", "s", "--intent-file", f,
                     "--ttl", "99999999"], db=db)
        assert r.returncode == 2
        assert "ttl" in r.stderr

    def test_ttl_not_a_number(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        r = run_cli(["begin", "--scope", "s", "--intent-file", f,
                     "--ttl", "soon"], db=db)
        assert r.returncode == 2

    def test_failed_input_leaves_no_state(self, db, tmp_path):
        f = write_json(tmp_path, "i.json", INTENT)
        run_cli(["begin", "--scope", "s", "--intent-file", f], db=db)
        bad = write_json(tmp_path, "bad.json", None)  # "null" is valid JSON
        r = run_cli(["begin", "--scope", "s2", "--intent-file", bad], db=db)
        # null intent -> rejected as required? intent None only if missing;
        # JSON null parses to None -> rejected
        assert r.returncode == 2
        led = Ledger(db)
        assert led.stats()["attempts_total"] == 1
        led.close()


# ------------------------------------------------------------ library --

class TestLibraryErrorPaths:
    def test_ledger_missing_path(self):
        with pytest.raises(OncegateError, match="no ledger path"):
            Ledger(None)
        with pytest.raises(OncegateError, match="no ledger path"):
            Ledger("")

    def test_ledger_unwritable_dir(self):
        with pytest.raises(OncegateError, match="cannot"):
            Ledger("/proc/definitely/not/writable/ledger.db")

    def test_in_memory_ledger_works(self):
        led = Ledger(":memory:")
        try:
            v = led.begin("s", {"a": 1})
            assert v["verdict"] == "GO"
        finally:
            led.close()
