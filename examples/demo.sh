#!/usr/bin/env bash
# oncegate demo - a hermetic walkthrough of the two-phase protocol.
# Uses a throwaway ledger in a temp dir; touches nothing outside it.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
OG="${HERE}/../oncegate.py"
DB="$(mktemp -d)/ledger.db"
FX="${HERE}/fixtures"

hr() { printf '\n\033[2m%s\033[0m\n' "-------------------------------------------------------------"; }

echo "oncegate demo - ledger: $DB"

hr; echo "SCENE 1 - first attempt: GO, execute, record the proof"
python3 "$OG" --db "$DB" begin \
  --scope "email:welcome:user-123" \
  --intent-file "$FX/intent-welcome-email.json" \
  --ignore request_id,client_ts --label "welcome email"
echo "exit=$?  -> GO: the agent would now send the email..."
python3 "$OG" --db "$DB" resolve \
  --token "$(python3 "$OG" --db "$DB" status --scope email:welcome:user-123 \
             | python3 -c 'import json,sys; print(json.load(sys.stdin)["attempts"][0]["token"])')" \
  --outcome confirmed --result-file "$FX/provider-response.txt" --note "smtp 250 ok"
echo "exit=$?  -> CONFIRMED recorded (with provider response fingerprint)"

hr; echo "SCENE 2 - the retry that would have spammed the user"
echo "(same payload, new request_id - the ignore list makes them one intent)"
python3 "$OG" --db "$DB" begin \
  --scope "email:welcome:user-123" \
  --intent-file "$FX/intent-welcome-email-retry.json" \
  --ignore request_id,client_ts
echo "exit=$?  -> DUPLICATE: reuse the recorded outcome, do NOT send again"

hr; echo "SCENE 3 - the crash: begin without resolve"
python3 "$OG" --db "$DB" begin \
  --scope "email:welcome:user-456" \
  --intent-file "$FX/intent-other-user.json" --ignore request_id,client_ts >/dev/null
echo "(...process died here; nothing resolved...)"
python3 "$OG" --db "$DB" begin \
  --scope "email:welcome:user-456" \
  --intent-file "$FX/intent-other-user.json" --ignore request_id,client_ts >/dev/null
echo "exit=$?  -> UNKNOWN: did the first email send? reconcile first"

hr; echo "SCENE 4 - reconciliation and the safe retry"
TOK="$(python3 "$OG" --db "$DB" status --scope email:welcome:user-456 \
       | python3 -c 'import json,sys; a=json.load(sys.stdin)["attempts"]; print([x["token"] for x in a if x["status"]=="ABANDONED" or x["status"]=="PENDING"][0])')"
python3 "$OG" --db "$DB" resolve --token "$TOK" --outcome failed \
  --note "reconciled: smtp log shows no acceptance for user-456"
echo "exit=$?  -> FAILED recorded; retry is now provably safe"
python3 "$OG" --db "$DB" begin \
  --scope "email:welcome:user-456" \
  --intent-file "$FX/intent-other-user.json" --ignore request_id,client_ts \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("verdict=%s attempt_no=%s" % (d["verdict"], d["attempt_no"]))'
python3 "$OG" --db "$DB" status --scope email:welcome:user-456 >/dev/null
TOK2="$(python3 "$OG" --db "$DB" status --scope email:welcome:user-456 \
        | python3 -c 'import json,sys; a=json.load(sys.stdin)["attempts"]; print([x["token"] for x in a if x["status"]=="PENDING"][0])')"
python3 "$OG" --db "$DB" resolve --token "$TOK2" --outcome confirmed --note "retry delivered"

hr; echo "SCENE 5 - ledger state"
python3 "$OG" --db "$DB" stats
python3 "$OG" --db "$DB" selfcheck >/dev/null && echo "selfcheck: OK"
rm -f "$DB" "$DB-wal" "$DB-shm"
echo "demo complete - ledger removed"
