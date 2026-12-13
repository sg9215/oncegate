#!/usr/bin/env python3
"""oncegate - a local intent ledger that makes agent retries safe.

Agents retry. A timed-out write usually landed anyway, so the retry
duplicates the side effect: a second email, a second charge, a second
deploy. oncegate is a two-phase gate the agent runs BEFORE and AFTER
every side-effecting tool call:

    begin   -> GO          nothing seen before: proceed, then resolve
            -> DUPLICATE   the same intent already CONFIRMED: reuse the
                           recorded outcome, do not execute again
            -> UNKNOWN     an earlier attempt started but never
                           resolved: its outcome is unknown, reconcile
                           before doing anything
    resolve -> CONFIRMED | FAILED | ABANDONED (one-way, crash-safe)

The ledger is a single SQLite file. It stores SHA-256 digests of the
normalized intent - never the intent payload, never results - so it can
safely sit next to sensitive workflows. No network, no subprocess, no
eval: pure Python 3.10+ standard library.

Exit codes are part of the contract:
    0  OK (GO verdict, resolve accepted, queries, selfcheck)
    2  usage or input error (message on stderr, state unchanged)
    3  DUPLICATE verdict
    4  UNKNOWN verdict
    5  resolve conflict (token already resolved with a different outcome)

This module is both the library (import oncegate) and the CLI
(python oncegate.py ...). Global options must come BEFORE the verb:
    python oncegate.py --db ledger.db begin --scope ...
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import uuid
from datetime import datetime, timezone

__version__ = "1.0.0"

SCHEMA_VERSION = "1"

STATUS_PENDING = "PENDING"
STATUS_CONFIRMED = "CONFIRMED"
STATUS_FAILED = "FAILED"
STATUS_ABANDONED = "ABANDONED"
RESOLVE_OUTCOMES = (STATUS_CONFIRMED, STATUS_FAILED, STATUS_ABANDONED)
STATUSES = (STATUS_PENDING, STATUS_CONFIRMED, STATUS_FAILED, STATUS_ABANDONED)

VERDICT_GO = "GO"
VERDICT_DUPLICATE = "DUPLICATE"
VERDICT_UNKNOWN = "UNKNOWN"

# Hard input caps (security-first engineering).
MAX_FILE_BYTES = 1024 * 1024          # intent / result files: 1 MiB
MAX_TEXT_LEN = 200                    # scope / label length
MAX_IGNORE_FIELDS = 16                # number of ignorable keys
MAX_IGNORE_KEY_LEN = 64               # length of each ignorable key
MAX_DEPTH = 64                        # intent JSON nesting depth
MAX_TTL_SECONDS = 30 * 24 * 3600      # 30 days
MIN_TTL_SECONDS = 1
MAX_LIST_LIMIT = 200
MAX_PRUNE_DAYS = 3650

_VALID_TEXT = re.compile(r"^[^\x00-\x1f\x7f]+$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS attempts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    token       TEXT NOT NULL UNIQUE,
    scope       TEXT NOT NULL,
    intent_hash TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN
        ('PENDING','CONFIRMED','FAILED','ABANDONED')),
    label       TEXT,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    resolved_at INTEGER,
    result_hash TEXT,
    note        TEXT
);
CREATE INDEX IF NOT EXISTS idx_scope_intent ON attempts (scope, intent_hash);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class OncegateError(Exception):
    """Usage or input error. exit_code 2 unless noted otherwise."""

    exit_code = 2


class ConflictError(OncegateError):
    """Resolve conflict: token already resolved with a different outcome."""

    exit_code = 5


def utc_iso(ts):
    """Render epoch seconds as ISO 8601 UTC (Z)."""
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def sanitize_text(value, what, max_len=MAX_TEXT_LEN):
    """Validate operator-supplied text: printable, bounded, single token."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise OncegateError("%s must be a string" % what)
    stripped = value.strip()
    if not stripped:
        raise OncegateError("%s must not be empty" % what)
    if len(stripped) > max_len:
        raise OncegateError("%s must be at most %d characters (got %d)"
                            % (what, max_len, len(stripped)))
    if not _VALID_TEXT.match(stripped):
        raise OncegateError("%s contains control characters" % what)
    return stripped


def _strip_keys(value, drop, depth=0):
    """Recursively drop keys in `drop` from dict/list structures."""
    if depth > MAX_DEPTH:
        raise OncegateError("intent nesting exceeds %d levels" % MAX_DEPTH)
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in drop:
                continue
            out[k] = _strip_keys(v, drop, depth + 1)
        return out
    if isinstance(value, list):
        return [_strip_keys(v, drop, depth + 1) for v in value]
    return value


def parse_json_file(path, what, max_bytes=MAX_FILE_BYTES):
    """Read and parse a JSON file with hard size and type caps."""
    if not path:
        raise OncegateError("%s path is required" % what)
    if os.path.isdir(path):
        raise OncegateError("%s points at a directory, not a file" % what)
    try:
        size = os.path.getsize(path)
        if size > max_bytes:
            raise OncegateError("%s is %d bytes; the cap is %d"
                                % (what, size, max_bytes))
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise OncegateError("%s exceeds %d bytes" % (what, max_bytes))
        if len(raw) == 0:
            raise OncegateError("%s is empty" % what)
    except OncegateError:
        raise
    except OSError as exc:
        raise OncegateError("cannot read %s: %s" % (what, exc.strerror or exc))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise OncegateError("%s is not valid UTF-8" % what)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise OncegateError("%s is not valid JSON: %s" % (what, exc.msg))


def intent_digest(intent, ignore_fields=()):
    """Canonical digest of an intent: recursive key strip + canonical JSON.

    The digest is what makes a retry recognizable as the same intent.
    Ignored fields (request ids, client timestamps) are removed before
    hashing so a re-serialized retry hashes identically. The walk also
    enforces the nesting-depth cap; the serialized size is capped after.
    """
    drop = set(ignore_fields) if ignore_fields else set()
    intent = _strip_keys(intent, drop)
    try:
        blob = json.dumps(intent, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise OncegateError("intent must be JSON-serializable: %s" % exc)
    if len(blob) > MAX_FILE_BYTES:
        raise OncegateError("intent exceeds %d bytes after canonicalization"
                            % MAX_FILE_BYTES)
    return hashlib.sha256(blob).hexdigest()


def parse_ignore_fields(raw):
    """Parse a comma-separated ignore list with hard caps."""
    if not raw:
        return ()
    keys = tuple(k.strip() for k in raw.split(","))
    keys = tuple(k for k in keys if k)
    if len(keys) > MAX_IGNORE_FIELDS:
        raise OncegateError("at most %d ignore fields are supported"
                            % MAX_IGNORE_FIELDS)
    for k in keys:
        if len(k) > MAX_IGNORE_KEY_LEN:
            raise OncegateError("ignore field %r exceeds %d characters"
                                % (k[:MAX_IGNORE_KEY_LEN], MAX_IGNORE_KEY_LEN))
        if not _VALID_TEXT.match(k):
            raise OncegateError("ignore field %r contains control characters"
                                % k[:MAX_IGNORE_KEY_LEN])
    return keys


class Ledger:
    """The intent ledger. One SQLite file; all writes are transactional."""

    def __init__(self, path):
        if not path:
            raise OncegateError(
                "no ledger path: pass --db BEFORE the verb or set ONCEGATE_DB")
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        if parent and not os.path.isdir(parent):
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError as exc:
                raise OncegateError("cannot create ledger directory %s: %s"
                                    % (parent, exc.strerror or exc))
        try:
            self.conn = sqlite3.connect(path, timeout=5.0,
                                        isolation_level=None)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA busy_timeout=5000")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.executescript(_SCHEMA)
            self.conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)",
                ("schema_version", SCHEMA_VERSION))
        except sqlite3.Error as exc:
            raise OncegateError("cannot open ledger %s: %s" % (path, exc))

    def close(self):
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    # ------------------------------------------------------------------ #
    # begin                                                              #
    # ------------------------------------------------------------------ #

    def begin(self, scope, intent, ignore_fields=(), ttl=3600, label=None,
              supersede=False):
        """Gate a side-effecting operation. Returns a verdict dict.

        GO         new intent (or retry after FAILED/ABANDONED)
        DUPLICATE  same intent already CONFIRMED: reuse recorded outcome
        UNKNOWN    same intent PENDING: outcome unknown, reconcile first
        """
        scope = sanitize_text(scope, "scope")
        label = sanitize_text(label, "label") if label is not None else None
        if not isinstance(ttl, int) or isinstance(ttl, bool):
            raise OncegateError("ttl must be an integer number of seconds")
        if not (MIN_TTL_SECONDS <= ttl <= MAX_TTL_SECONDS):
            raise OncegateError(
                "ttl must be between %d and %d seconds"
                % (MIN_TTL_SECONDS, MAX_TTL_SECONDS))
        if intent is None:
            raise OncegateError("intent is required")
        if not isinstance(intent, (dict, list)):
            # Scalars are accepted by json but nearly always a caller bug;
            # dict/list keeps ignore-fields semantics meaningful.
            raise OncegateError(
                "intent must be a JSON object or array, not a scalar")
        digest = intent_digest(intent, ignore_fields)
        now = int(time.time())

        try:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self.conn.execute(
                    "SELECT * FROM attempts WHERE scope = ? AND intent_hash = ?"
                    " ORDER BY id DESC", (scope, digest)).fetchall()
                confirmed = next(
                    (r for r in rows if r["status"] == STATUS_CONFIRMED), None)
                pending = next(
                    (r for r in rows if r["status"] == STATUS_PENDING), None)

                if confirmed is not None:
                    self.conn.execute("ROLLBACK")
                    return self._verdict_duplicate(confirmed, digest, scope)

                if pending is not None:
                    if supersede:
                        # Explicit operator authorization: abandon the
                        # unresolved attempt and start a new one. Recorded.
                        self.conn.execute(
                            "UPDATE attempts SET status = ?, resolved_at = ?,"
                            " note = COALESCE(note || ' ', '') || ?"
                            " WHERE id = ?",
                            (STATUS_ABANDONED, now,
                             "superseded by operator", pending["id"]))
                    else:
                        expired = pending["expires_at"] <= now
                        self.conn.execute("ROLLBACK")
                        return {
                            "verb": "begin",
                            "verdict": VERDICT_UNKNOWN,
                            "exit_code": 4,
                            "token": pending["token"],
                            "attempt": pending["id"],
                            "scope": scope,
                            "intent_hash": digest,
                            "created_at": utc_iso(pending["created_at"]),
                            "age_seconds": now - pending["created_at"],
                            "expires_at": utc_iso(pending["expires_at"]),
                            "expired": expired,
                            "hint": ("an earlier attempt never resolved; "
                                     "reconcile externally, then resolve it "
                                     "(confirmed/failed/abandoned), or pass "
                                     "--supersede to abandon it explicitly"),
                        }

                token = "og_" + uuid.uuid4().hex
                prior = len(rows)
                cur = self.conn.execute(
                    "INSERT INTO attempts (token, scope, intent_hash, status,"
                    " label, created_at, expires_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (token, scope, digest, STATUS_PENDING, label, now,
                     now + ttl))
                attempt_id = cur.lastrowid
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
        except sqlite3.Error as exc:
            raise OncegateError("ledger write failed: %s" % exc)

        return {
            "verb": "begin",
            "verdict": VERDICT_GO,
            "exit_code": 0,
            "token": token,
            "attempt": attempt_id,
            "attempt_no": prior + 1,
            "prior_attempts": prior,
            "scope": scope,
            "intent_hash": digest,
            "expires_at": utc_iso(now + ttl),
        }

    def _verdict_duplicate(self, row, digest, scope):
        return {
            "verb": "begin",
            "verdict": VERDICT_DUPLICATE,
            "exit_code": 3,
            "token": row["token"],
            "attempt": row["id"],
            "scope": scope,
            "intent_hash": digest,
            "confirmed_at": utc_iso(row["resolved_at"]),
            "result_hash": row["result_hash"],
            "label": row["label"],
            "hint": ("this exact intent already completed; use the recorded "
                     "outcome instead of executing again"),
        }

    # ------------------------------------------------------------------ #
    # resolve                                                            #
    # ------------------------------------------------------------------ #

    def resolve(self, token, outcome, result_hash=None, note=None):
        """Resolve a pending attempt. One-way; idempotent on exact replay."""
        if outcome not in RESOLVE_OUTCOMES:
            raise OncegateError(
                "outcome must be one of %s" % ", ".join(RESOLVE_OUTCOMES))
        token = sanitize_text(token, "token", max_len=64)
        note = sanitize_text(note, "note") if note is not None else None
        if result_hash is not None and not re.match(r"^[0-9a-f]{64}$",
                                                    result_hash):
            raise OncegateError("result_hash must be a sha-256 hex digest")
        now = int(time.time())
        try:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                row = self.conn.execute(
                    "SELECT * FROM attempts WHERE token = ?",
                    (token,)).fetchone()
                if row is None:
                    raise OncegateError("unknown token: %s" % token)
                if row["status"] == STATUS_PENDING:
                    self.conn.execute(
                        "UPDATE attempts SET status = ?, resolved_at = ?,"
                        " result_hash = COALESCE(?, result_hash),"
                        " note = COALESCE(?, note) WHERE id = ?",
                        (outcome, now, result_hash, note, row["id"]))
                    self.conn.execute("COMMIT")
                    return {"verb": "resolve", "token": token,
                            "attempt": row["id"],
                            "status": outcome, "changed": True,
                            "exit_code": 0}
                # Already resolved: exact replay is idempotent, divergence
                # is a conflict (the agent's view of the world disagrees
                # with the ledger - never overwrite silently).
                if outcome == row["status"] and (
                        result_hash is None
                        or result_hash == row["result_hash"]):
                    self.conn.execute("COMMIT")
                    return {"verb": "resolve", "token": token,
                            "attempt": row["id"], "status": row["status"],
                            "changed": False, "resolved_at":
                                utc_iso(row["resolved_at"]),
                            "exit_code": 0}
                raise ConflictError(
                    "token %s is already %s (requested %s); refusing to"
                    " overwrite - inspect attempt %d"
                    % (token, row["status"], outcome, row["id"]))
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
        except sqlite3.Error as exc:
            raise OncegateError("ledger write failed: %s" % exc)

    # ------------------------------------------------------------------ #
    # queries                                                            #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _row_view(row):
        return {
            "attempt": row["id"],
            "token": row["token"],
            "scope": row["scope"],
            "intent_hash": row["intent_hash"],
            "status": row["status"],
            "label": row["label"],
            "created_at": utc_iso(row["created_at"]),
            "expires_at": utc_iso(row["expires_at"]),
            "resolved_at": (utc_iso(row["resolved_at"])
                            if row["resolved_at"] else None),
            "result_hash": row["result_hash"],
            "note": row["note"],
        }

    def get_token(self, token):
        token = sanitize_text(token, "token", max_len=64)
        row = self.conn.execute("SELECT * FROM attempts WHERE token = ?",
                                (token,)).fetchone()
        return self._row_view(row) if row else None

    def get_scope(self, scope):
        scope = sanitize_text(scope, "scope")
        rows = self.conn.execute(
            "SELECT * FROM attempts WHERE scope = ? ORDER BY id DESC"
            " LIMIT ?", (scope, MAX_LIST_LIMIT)).fetchall()
        return [self._row_view(r) for r in rows]

    def list_attempts(self, limit=20):
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise OncegateError("limit must be an integer")
        if not (1 <= limit <= MAX_LIST_LIMIT):
            raise OncegateError("limit must be between 1 and %d"
                                % MAX_LIST_LIMIT)
        rows = self.conn.execute(
            "SELECT * FROM attempts ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()
        return [self._row_view(r) for r in rows]

    def stats(self):
        counts = {s: 0 for s in STATUSES}
        now = int(time.time())
        for row in self.conn.execute(
                "SELECT status, COUNT(*) AS n FROM attempts GROUP BY status"):
            counts[row["status"]] = row["n"]
        total = sum(counts.values())
        stale = self.conn.execute(
            "SELECT COUNT(*) AS n FROM attempts WHERE status = ? AND"
            " expires_at <= ?", (STATUS_PENDING, now)).fetchone()["n"]
        try:
            size = os.path.getsize(self.path)
        except OSError:
            size = 0
        return {"attempts_total": total, "by_status": counts,
                "pending_expired": stale,
                "ledger_bytes": size,
                "ledger_path": self.path}

    def prune(self, older_than_days=30, include_stale_pending=False):
        if not isinstance(older_than_days, int) or isinstance(
                older_than_days, bool):
            raise OncegateError("older_than_days must be an integer")
        if not (1 <= older_than_days <= MAX_PRUNE_DAYS):
            raise OncegateError("older_than_days must be between 1 and %d"
                                % MAX_PRUNE_DAYS)
        cutoff = int(time.time()) - older_than_days * 86400
        try:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self.conn.execute(
                    "DELETE FROM attempts WHERE status IN (?, ?, ?)"
                    " AND resolved_at IS NOT NULL AND resolved_at < ?",
                    (STATUS_CONFIRMED, STATUS_FAILED, STATUS_ABANDONED,
                     cutoff))
                resolved_removed = cur.rowcount
                stale_removed = 0
                if include_stale_pending:
                    cur = self.conn.execute(
                        "DELETE FROM attempts WHERE status = ?"
                        " AND expires_at < ?",
                        (STATUS_PENDING, cutoff))
                    stale_removed = cur.rowcount
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
        except sqlite3.Error as exc:
            raise OncegateError("ledger write failed: %s" % exc)
        return {"removed_resolved": resolved_removed,
                "removed_stale_pending": stale_removed,
                "older_than_days": older_than_days}

    # ------------------------------------------------------------------ #
    # selfcheck                                                          #
    # ------------------------------------------------------------------ #

    def selfcheck(self):
        """Exercise the full verdict state machine; raise on any drift.

        Scopes are unique per run so selfcheck is repeatable on an
        existing ledger without colliding with earlier runs.
        """
        run = uuid.uuid4().hex[:8]
        scope = "selfcheck:gate:%s" % run
        sup_scope = "selfcheck:supersede:%s" % run
        intent = {"action": "send", "to": "a@example.com", "body": "hi"}
        ign = ("request_id",)

        a1 = self.begin(scope, intent, ignore_fields=ign, ttl=600)
        assert a1["verdict"] == VERDICT_GO, a1
        t1 = a1["token"]

        # Same intent, different request_id -> still recognized.
        a2 = self.begin(scope, {"action": "send", "to": "a@example.com",
                                "body": "hi", "request_id": "zzz"},
                        ignore_fields=ign, ttl=600)
        assert a2["verdict"] == VERDICT_UNKNOWN, a2

        # Different payload -> GO.
        a3 = self.begin(scope, {"action": "send", "to": "b@example.com"},
                        ttl=600)
        assert a3["verdict"] == VERDICT_GO, a3

        # Resolve confirmed with a result digest; duplicate then resolves.
        rh = hashlib.sha256(b"smtp-202-ok").hexdigest()
        r1 = self.resolve(t1, STATUS_CONFIRMED, result_hash=rh)
        assert r1["changed"] is True, r1
        a4 = self.begin(scope, intent, ignore_fields=ign, ttl=600)
        assert a4["verdict"] == VERDICT_DUPLICATE, a4
        assert a4["result_hash"] == rh, a4

        # Exact replay of the resolve is idempotent; divergence conflicts.
        r2 = self.resolve(t1, STATUS_CONFIRMED, result_hash=rh)
        assert r2["changed"] is False, r2
        try:
            self.resolve(t1, STATUS_FAILED)
        except ConflictError:
            pass
        else:
            raise AssertionError("resolve divergence did not conflict")

        # FAILED then retry -> GO with attempt_no 2.
        t3 = a3["token"]
        self.resolve(t3, STATUS_FAILED)
        a5 = self.begin(scope, {"action": "send", "to": "b@example.com"},
                        ttl=600)
        assert a5["verdict"] == VERDICT_GO and a5["attempt_no"] == 2, a5
        self.resolve(a5["token"], STATUS_CONFIRMED)

        # Supersede: pending abandoned explicitly, new attempt opens.
        s1 = self.begin(sup_scope, {"op": "deploy", "env": "stg"},
                        ttl=600)
        s2 = self.begin(sup_scope, {"op": "deploy", "env": "stg"},
                        ttl=600, supersede=True)
        assert s2["verdict"] == VERDICT_GO, s2
        view = self.get_token(s1["token"])
        assert view["status"] == STATUS_ABANDONED, view

        # Prune removes nothing fresh, then everything old.
        p0 = self.prune(older_than_days=1)
        assert p0["removed_resolved"] == 0, p0
        return {"ok": True, "flows_verified": [
            "GO", "UNKNOWN", "payload-difference", "CONFIRMED", "DUPLICATE",
            "idempotent-replay", "resolve-conflict", "FAILED-retry",
            "supersede", "prune-noop"]}


# --------------------------------------------------------------------- #
# CLI                                                                    #
# --------------------------------------------------------------------- #

def _fmt_table(rows):
    """Sanitized, width-capped table rendering (no raw control chars)."""
    headers = ("attempt", "status", "created_at", "scope", "label", "token")

    def clean(v, w):
        s = "" if v is None else str(v)
        s = "".join(c if c.isprintable() else "?" for c in s)
        return s[:w]

    lines = ["  ".join(h.ljust(w) for h, w in
                       zip(headers, (7, 9, 20, 30, 24, 38)))]
    for r in rows:
        lines.append("  ".join([
            clean(r["attempt"], 7), clean(r["status"], 9),
            clean(r["created_at"], 20), clean(r["scope"], 30),
            clean(r["label"], 24), clean(r["token"], 38)]))
    return "\n".join(lines)


def _print_result(payload, as_table):
    if as_table:
        if payload.get("verb") in ("begin", "resolve"):
            for k, v in payload.items():
                if k in ("hint",):
                    continue
                print("%s: %s" % (k, "" if v is None else v))
            if payload.get("hint"):
                print("hint: %s" % payload["hint"])
        elif "verb" in payload and payload["verb"] == "list":
            print(_fmt_table(payload["attempts"]))
        elif "verb" in payload and payload["verb"] == "scope":
            print(_fmt_table(payload["attempts"]))
        else:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(json.dumps(payload, indent=2, ensure_ascii=False))


def _add_intent_args(p):
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--intent-file", help="path to a JSON intent payload")
    g.add_argument("--intent", help="inline JSON intent payload")
    p.add_argument("--ignore", default="",
                   help="comma-separated keys to ignore when hashing")
    p.add_argument("--ttl", type=int, default=3600,
                   help="pending window in seconds (1..2592000)")
    p.add_argument("--label", default=None, help="short human label")
    p.add_argument("--supersede", action="store_true",
                   help="if UNKNOWN: abandon the unresolved attempt and "
                        "open a new one (explicit operator authorization)")


def build_parser():
    ap = argparse.ArgumentParser(
        prog="oncegate",
        description="A local intent ledger that makes agent retries safe.")
    ap.add_argument("--db", default=None,
                    help="ledger path (before the verb; or ONCEGATE_DB env)")
    ap.add_argument("--format", choices=("json", "table"), default="json",
                    help="output format (default: json)")
    sub = ap.add_subparsers(dest="verb", required=True)

    p = sub.add_parser("begin", help="gate a side-effecting operation")
    p.add_argument("--scope", required=True,
                   help="logical target, e.g. email:welcome:user-123")
    _add_intent_args(p)

    p = sub.add_parser("resolve", help="record the outcome of an attempt")
    p.add_argument("--token", required=True)
    p.add_argument("--outcome", required=True,
                   choices=[s.lower() for s in RESOLVE_OUTCOMES])
    g = p.add_mutually_exclusive_group(required=False)
    g.add_argument("--result-file", help="file whose sha-256 is recorded")
    g.add_argument("--result-hash", help="sha-256 hex digest to record")
    p.add_argument("--note", default=None, help="short note")

    p = sub.add_parser("status", help="inspect a token or a scope")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--token")
    g.add_argument("--scope")

    p = sub.add_parser("list", help="list recent attempts")
    p.add_argument("--limit", type=int, default=20)

    p = sub.add_parser("prune", help="remove old resolved attempts")
    p.add_argument("--older-than-days", type=int, default=30)
    p.add_argument("--include-stale-pending", action="store_true")

    sub.add_parser("stats", help="ledger counters")

    sub.add_parser("selfcheck", help="verify the verdict state machine")
    return ap


def _resolve_result_hash(args):
    if getattr(args, "result_file", None) and getattr(args, "result_hash",
                                                     None):
        raise OncegateError("use either --result-file or --result-hash")
    if getattr(args, "result_file", None):
        if os.path.isdir(args.result_file):
            raise OncegateError("--result-file points at a directory")
        try:
            size = os.path.getsize(args.result_file)
            if size > MAX_FILE_BYTES:
                raise OncegateError("--result-file exceeds %d bytes"
                                    % MAX_FILE_BYTES)
            with open(args.result_file, "rb") as fh:
                raw = fh.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                raise OncegateError("--result-file exceeds %d bytes"
                                    % MAX_FILE_BYTES)
        except OSError as exc:
            raise OncegateError("cannot read --result-file: %s"
                                % (exc.strerror or exc))
        return hashlib.sha256(raw).hexdigest()
    if getattr(args, "result_hash", None):
        h = args.result_hash.strip().lower()
        if not re.match(r"^[0-9a-f]{64}$", h):
            raise OncegateError("--result-hash must be a sha-256 hex digest")
        return h
    return None


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(argv)
    try:
        db_path = args.db or os.environ.get("ONCEGATE_DB")
        as_table = args.format == "table"

        if args.verb == "selfcheck":
            ledger = Ledger(db_path)
            try:
                report = ledger.selfcheck()
            finally:
                ledger.close()
            report["verb"] = "selfcheck"
            report["version"] = __version__
            report["exit_code"] = 0
            _print_result(report, as_table)
            return 0

        ledger = Ledger(db_path)
        try:
            if args.verb == "begin":
                if getattr(args, "intent_file", None):
                    intent = parse_json_file(args.intent_file, "intent file")
                else:
                    raw = (args.intent or "").strip()
                    if not raw:
                        raise OncegateError("--intent must not be empty")
                    if len(raw.encode("utf-8")) > MAX_FILE_BYTES:
                        raise OncegateError("--intent exceeds %d bytes"
                                            % MAX_FILE_BYTES)
                    try:
                        intent = json.loads(raw)
                    except json.JSONDecodeError as exc:
                        raise OncegateError("--intent is not valid JSON: %s"
                                            % exc.msg)
                verdict = ledger.begin(
                    args.scope, intent,
                    ignore_fields=parse_ignore_fields(args.ignore),
                    ttl=args.ttl, label=args.label,
                    supersede=args.supersede)
                _print_result(verdict, as_table)
                return verdict["exit_code"]

            if args.verb == "resolve":
                result = ledger.resolve(
                    args.token, args.outcome.upper(),
                    result_hash=_resolve_result_hash(args), note=args.note)
                _print_result(result, as_table)
                return 0

            if args.verb == "status":
                if args.token:
                    view = ledger.get_token(args.token)
                    if view is None:
                        raise OncegateError("unknown token: %s" % args.token)
                    payload = {"verb": "status", "exit_code": 0,
                               "attempt": view}
                else:
                    payload = {"verb": "scope", "exit_code": 0,
                               "scope": args.scope,
                               "attempts": ledger.get_scope(args.scope)}
                _print_result(payload, as_table)
                return 0

            if args.verb == "list":
                payload = {"verb": "list", "exit_code": 0,
                           "attempts": ledger.list_attempts(args.limit)}
                _print_result(payload, as_table)
                return 0

            if args.verb == "stats":
                payload = {"verb": "stats", "exit_code": 0}
                payload.update(ledger.stats())
                _print_result(payload, as_table)
                return 0

            if args.verb == "prune":
                payload = {"verb": "prune", "exit_code": 0}
                payload.update(ledger.prune(args.older_than_days,
                                            args.include_stale_pending))
                _print_result(payload, as_table)
                return 0

            raise OncegateError("unknown verb: %s" % args.verb)
        finally:
            ledger.close()
    except OncegateError as exc:
        print("oncegate: %s" % exc, file=sys.stderr)
        return exc.exit_code
    except BrokenPipeError:
        return 2


if __name__ == "__main__":
    sys.exit(main())
