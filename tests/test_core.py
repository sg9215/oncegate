"""Core ledger behavior: verdict state machine, digests, queries, prune."""
import hashlib
import os

import pytest

import oncegate
from oncegate import (ConflictError, Ledger, OncegateError,
                      STATUS_ABANDONED, STATUS_CONFIRMED, STATUS_FAILED,
                      STATUS_PENDING, VERDICT_DUPLICATE, VERDICT_GO,
                      VERDICT_UNKNOWN, intent_digest, utc_iso)


@pytest.fixture()
def ledger(tmp_path):
    led = Ledger(str(tmp_path / "ledger.db"))
    yield led
    led.close()


BASIC = {"action": "send_email", "to": "user-1@example.com", "body": "hi"}


# --------------------------------------------------------------- begin --

class TestBeginVerdicts:
    def test_first_intent_is_go(self, ledger):
        v = ledger.begin("email:welcome", BASIC)
        assert v["verdict"] == VERDICT_GO
        assert v["exit_code"] == 0
        assert v["token"].startswith("og_")
        assert v["attempt_no"] == 1
        assert v["prior_attempts"] == 0

    def test_pending_intent_is_unknown(self, ledger):
        v1 = ledger.begin("email:welcome", BASIC)
        v2 = ledger.begin("email:welcome", BASIC)
        assert v2["verdict"] == VERDICT_UNKNOWN
        assert v2["exit_code"] == 4
        assert v2["token"] == v1["token"]
        assert v2["expired"] is False
        assert "reconcile" in v2["hint"]

    def test_confirmed_intent_is_duplicate(self, ledger):
        v1 = ledger.begin("email:welcome", BASIC)
        rh = hashlib.sha256(b"smtp:250 ok").hexdigest()
        ledger.resolve(v1["token"], STATUS_CONFIRMED, result_hash=rh)
        v2 = ledger.begin("email:welcome", BASIC)
        assert v2["verdict"] == VERDICT_DUPLICATE
        assert v2["exit_code"] == 3
        assert v2["result_hash"] == rh
        assert v2["token"] == v1["token"]
        assert "already completed" in v2["hint"]

    def test_failed_then_retry_is_go_with_attempt_no(self, ledger):
        v1 = ledger.begin("email:welcome", BASIC)
        ledger.resolve(v1["token"], STATUS_FAILED)
        v2 = ledger.begin("email:welcome", BASIC)
        assert v2["verdict"] == VERDICT_GO
        assert v2["attempt_no"] == 2
        assert v2["prior_attempts"] == 1
        assert v2["token"] != v1["token"]

    def test_abandoned_then_retry_is_go(self, ledger):
        v1 = ledger.begin("deploy:staging", {"env": "stg", "rev": "abc"})
        ledger.resolve(v1["token"], STATUS_ABANDONED, note="cancelled")
        v2 = ledger.begin("deploy:staging", {"env": "stg", "rev": "abc"})
        assert v2["verdict"] == VERDICT_GO

    def test_supersede_abandons_pending_and_opens_new(self, ledger):
        v1 = ledger.begin("deploy:staging", {"env": "stg"})
        v2 = ledger.begin("deploy:staging", {"env": "stg"}, supersede=True)
        assert v2["verdict"] == VERDICT_GO
        assert v2["attempt_no"] == 2
        view = ledger.get_token(v1["token"])
        assert view["status"] == STATUS_ABANDONED
        assert "superseded" in view["note"]

    def test_supersede_on_fresh_intent_is_just_go(self, ledger):
        v = ledger.begin("deploy:staging", {"env": "stg"}, supersede=True)
        assert v["verdict"] == VERDICT_GO


# ------------------------------------------------------- intent hashing --

class TestIntentDigest:
    def test_identical_payloads_hash_identically(self):
        a = intent_digest({"a": 1, "b": [2, 3]})
        b = intent_digest({"b": [2, 3], "a": 1})
        assert a == b
        assert len(a) == 64

    def test_ignored_fields_removed_recursively(self):
        base = {"op": "charge", "meta": {"ts": 1, "keep": "x"}, "n": 5}
        a = intent_digest(base, ("ts",))
        b = intent_digest({"op": "charge", "meta": {"keep": "x"},
                           "n": 5}, ("ts",))
        assert a == b

    def test_nested_ignore_only_drops_named_keys(self):
        d = intent_digest({"a": {"ts": 1, "z": 2}}, ("ts",))
        d2 = intent_digest({"a": {"z": 2}}, ("ts",))
        assert d == d2

    def test_different_payload_hash_differently(self):
        assert intent_digest({"a": 1}) != intent_digest({"a": 2})

    def test_unicode_survives_canonicalization(self):
        a = intent_digest({"msg": "héllo → 世界"})
        b = intent_digest({"msg": "héllo → 世界"})
        assert a == b

    def test_depth_cap_rejects_extreme_nesting(self):
        deep = current = {}
        for _ in range(200):
            current["n"] = {}
            current = current["n"]
        with pytest.raises(OncegateError, match="nesting"):
            intent_digest(deep)

    def test_non_serializable_rejected(self):
        with pytest.raises(OncegateError, match="serializable"):
            intent_digest({"x": object()})


class TestIgnoreFieldParsing:
    def test_parse_basic(self):
        assert oncegate.parse_ignore_fields("a, b,c") == ("a", "b", "c")

    def test_empty_returns_empty(self):
        assert oncegate.parse_ignore_fields("") == ()
        assert oncegate.parse_ignore_fields(None) == ()

    def test_too_many_keys_rejected(self):
        with pytest.raises(OncegateError, match="at most"):
            oncegate.parse_ignore_fields(",".join("k%d" % i
                                                  for i in range(20)))

    def test_control_chars_rejected(self):
        with pytest.raises(OncegateError, match="control"):
            oncegate.parse_ignore_fields("a\nb")


# --------------------------------------------------------------- resolve --

class TestResolve:
    def test_confirm_pending(self, ledger):
        v = ledger.begin("s", BASIC)
        r = ledger.resolve(v["token"], STATUS_CONFIRMED)
        assert r["changed"] is True and r["status"] == STATUS_CONFIRMED

    def test_replay_is_idempotent(self, ledger):
        v = ledger.begin("s", BASIC)
        rh = hashlib.sha256(b"out").hexdigest()
        r1 = ledger.resolve(v["token"], STATUS_CONFIRMED, result_hash=rh)
        r2 = ledger.resolve(v["token"], STATUS_CONFIRMED, result_hash=rh)
        assert r1["changed"] is True and r2["changed"] is False
        assert r2["status"] == STATUS_CONFIRMED

    def test_replay_without_result_hash_ok(self, ledger):
        v = ledger.begin("s", BASIC)
        rh = hashlib.sha256(b"out").hexdigest()
        ledger.resolve(v["token"], STATUS_CONFIRMED, result_hash=rh)
        r2 = ledger.resolve(v["token"], STATUS_CONFIRMED)
        assert r2["changed"] is False

    def test_divergent_outcome_conflicts(self, ledger):
        v = ledger.begin("s", BASIC)
        ledger.resolve(v["token"], STATUS_CONFIRMED)
        with pytest.raises(ConflictError):
            ledger.resolve(v["token"], STATUS_FAILED)
        assert ledger.get_token(v["token"])["status"] == STATUS_CONFIRMED

    def test_divergent_result_hash_conflicts(self, ledger):
        v = ledger.begin("s", BASIC)
        ledger.resolve(v["token"], STATUS_CONFIRMED,
                       result_hash=hashlib.sha256(b"a").hexdigest())
        with pytest.raises(ConflictError):
            ledger.resolve(v["token"], STATUS_CONFIRMED,
                           result_hash=hashlib.sha256(b"b").hexdigest())

    def test_unknown_token_rejected(self, ledger):
        with pytest.raises(OncegateError, match="unknown token"):
            ledger.resolve("og_" + "0" * 32, STATUS_CONFIRMED)

    def test_invalid_outcome_rejected(self, ledger):
        v = ledger.begin("s", BASIC)
        with pytest.raises(OncegateError, match="outcome must be"):
            ledger.resolve(v["token"], "MAYBE")

    def test_invalid_result_hash_rejected(self, ledger):
        v = ledger.begin("s", BASIC)
        with pytest.raises(OncegateError, match="sha-256"):
            ledger.resolve(v["token"], STATUS_CONFIRMED,
                           result_hash="deadbeef")


# ------------------------------------------------------------ queries --

class TestQueries:
    def test_get_token_view(self, ledger):
        v = ledger.begin("scope:x", BASIC, label="hello")
        view = ledger.get_token(v["token"])
        assert view["label"] == "hello"
        assert view["status"] == STATUS_PENDING
        assert view["created_at"].endswith("Z")
        assert view["result_hash"] is None

    def test_get_token_unknown_returns_none(self, ledger):
        assert ledger.get_token("og_" + "1" * 32) is None

    def test_get_scope_newest_first(self, ledger):
        for i in range(3):
            ledger.begin("scope:same", {"n": i})
        views = ledger.get_scope("scope:same")
        assert [v["attempt"] for v in views] == [3, 2, 1]

    def test_list_limit_bounds(self, ledger):
        with pytest.raises(OncegateError, match="between 1 and"):
            ledger.list_attempts(0)
        with pytest.raises(OncegateError, match="between 1 and"):
            ledger.list_attempts(201)

    def test_stats_shape(self, ledger):
        ledger.begin("a", {"x": 1})
        ledger.begin("b", {"x": 2})
        st = ledger.stats()
        assert st["attempts_total"] == 2
        assert st["by_status"]["PENDING"] == 2
        assert st["ledger_path"].endswith(".db")


# --------------------------------------------------------------- prune --

class TestPrune:
    def test_fresh_rows_survive(self, ledger):
        ledger.begin("a", {"x": 1})
        p = ledger.prune(older_than_days=1)
        assert p["removed_resolved"] == 0

    def test_stale_pending_requires_opt_in(self, ledger):
        ledger.begin("a", {"x": 1}, ttl=1)
        # expire it by hand (clock travel not exposed via API)
        ledger.conn.execute(
            "UPDATE attempts SET created_at = ?, expires_at = ?",
            (int(oncegate.time.time()) - 10 * 86400,
             int(oncegate.time.time()) - 9 * 86400))
        p = ledger.prune(older_than_days=5)
        assert p["removed_stale_pending"] == 0
        p2 = ledger.prune(older_than_days=5, include_stale_pending=True)
        assert p2["removed_stale_pending"] == 1

    def test_old_resolved_rows_removed(self, ledger):
        v = ledger.begin("a", {"x": 1})
        ledger.resolve(v["token"], STATUS_CONFIRMED)
        ledger.conn.execute("UPDATE attempts SET resolved_at = ?",
                            (int(oncegate.time.time()) - 100 * 86400,))
        p = ledger.prune(older_than_days=30)
        assert p["removed_resolved"] == 1

    def test_bounds(self, ledger):
        with pytest.raises(OncegateError, match="between 1 and"):
            ledger.prune(older_than_days=0)
        with pytest.raises(OncegateError, match="between 1 and"):
            ledger.prune(older_than_days=4000)


# ----------------------------------------------------------- selfcheck --

class TestSelfcheck:
    def test_full_state_machine(self, tmp_path):
        led = Ledger(str(tmp_path / "sc.db"))
        try:
            report = led.selfcheck()
            assert report["ok"] is True
            assert "DUPLICATE" in report["flows_verified"]
            assert "resolve-conflict" in report["flows_verified"]
        finally:
            led.close()

    def test_selfcheck_repeatable_on_same_ledger(self, tmp_path):
        """Regression: fixed scopes made the second run hit DUPLICATE.
        Selfcheck scopes are now unique per run."""
        led = Ledger(str(tmp_path / "repeat.db"))
        try:
            assert led.selfcheck()["ok"] is True
            assert led.selfcheck()["ok"] is True
        finally:
            led.close()


# ------------------------------------------------------------ helpers --

class TestHelpers:
    def test_utc_iso_format(self):
        assert utc_iso(0) == "1970-01-01T00:00:00Z"

    def test_sanitize_rejects_empty(self):
        with pytest.raises(OncegateError, match="must not be empty"):
            oncegate.sanitize_text("   ", "scope")

    def test_sanitize_rejects_control_chars(self):
        with pytest.raises(OncegateError, match="control"):
            oncegate.sanitize_text("a\nb", "scope")

    def test_sanitize_rejects_oversize(self):
        with pytest.raises(OncegateError, match="at most"):
            oncegate.sanitize_text("x" * 201, "scope")

    def test_ttl_bounds(self, ledger):
        with pytest.raises(OncegateError, match="ttl"):
            ledger.begin("s", BASIC, ttl=0)
        with pytest.raises(OncegateError, match="ttl"):
            ledger.begin("s", BASIC, ttl=10**9)

    def test_scalar_intent_rejected(self, ledger):
        with pytest.raises(OncegateError, match="object or array"):
            ledger.begin("s", "just a string")
        with pytest.raises(OncegateError, match="object or array"):
            ledger.begin("s", 42)

    def test_none_intent_rejected(self, ledger):
        with pytest.raises(OncegateError, match="required"):
            ledger.begin("s", None)

    def test_second_ledger_sees_same_rows(self, tmp_path):
        p = str(tmp_path / "shared.db")
        l1 = Ledger(p)
        l1.begin("s", BASIC)
        l1.close()
        l2 = Ledger(p)
        v = l2.begin("s", BASIC)
        assert v["verdict"] == VERDICT_UNKNOWN
        l2.close()

    def test_db_in_new_nested_dir_is_created(self, tmp_path):
        p = str(tmp_path / "a" / "b" / "ledger.db")
        led = Ledger(p)
        assert os.path.isfile(p)
        led.close()
