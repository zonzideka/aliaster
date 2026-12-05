#!/usr/bin/env bash
# Rehearse M5 cutover and rollback on an isolated copy of a backup directory.
#
#   scripts/rehearse-cutover.sh --from /path/to/backup-dir
#
# The real grokbot backup is not in this repo. CI builds a synthetic fixture
# with scripts/build_synthetic_backup.py and passes that directory here.
# Network probes are mocked: Rust runs with ALIASTER_GMAIL_FAKE, and the
# Python replay injects FakeGmailClient behind a socket guard.
set -euo pipefail

FROM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --from)
      FROM="${2:-}"
      shift 2
      ;;
    *)
      echo "usage: scripts/rehearse-cutover.sh --from <backup-dir>" >&2
      exit 2
      ;;
  esac
done
if [ -z "$FROM" ] || [ ! -d "$FROM" ]; then
  echo "usage: scripts/rehearse-cutover.sh --from <backup-dir>" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${ALIASTER_PYTHON:-python3}"
BIN="${ALIASTER_BIN:-$ROOT/target/debug/aliaster}"
if [ ! -x "$BIN" ]; then
  echo "aliaster binary is missing: $BIN" >&2
  exit 1
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/aliaster-rehearse.XXXXXX")"
trap 'rm -rf "$work"' EXIT
ws="$work/workspace"
cp -a "$FROM" "$ws"
chmod 0700 "$ws"
export HOME="$work/home"
mkdir -p "$HOME"
chmod 0700 "$HOME"

"$PY" "$ROOT/scripts/rehearse_rebind.py" "$ws"
"$PY" "$ROOT/scripts/rehearse_seed.py" "$ws"

plan="$ws/.aliaster/rehearsal-plan.json"
AGENT="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["agent"])' "$plan")"
IDENTITY="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["identity"])' "$plan")"
db="$ws/cases.db"

cd "$ws"
export ALIASTER_GMAIL_FAKE=1
export ALIASTER_CONFIG="$ws/identities.yaml"
export ALIASTER_CASES="$db"
export ALIASTER_AGENT="$AGENT"
export ALIASTER_TEMPLATE_WORKSPACE="$ws"
# Credential paths come from registration/state credential_files. Do not
# inject SIMPLELOGIN_API_KEY or *_FILE from the environment; that shortcut
# hid the cutover gap this rehearsal has to cover.
unset SIMPLELOGIN_API_KEY SIMPLELOGIN_API_KEY_FILE GMAIL_OAUTH_TOKEN_PATH || true

echo "step a: verify"
"$BIN" verify --workspace "$ws" --actor "$AGENT"
"$PY" "$ROOT/scripts/rehearse_check.py" after-verify "$db"

payload_for() {
  "$PY" - "$plan" "$1" "$IDENTITY" <<'PY'
import json, sys
plan = json.load(open(sys.argv[1]))
request_id = sys.argv[2]
spec = plan["operations"][request_id]
payload = {
    "identity": sys.argv[3],
    "recipient": plan["recipient"],
    "subject": spec["subject"],
    "body": spec["body"],
    "request_id": request_id,
}
if spec.get("case_id"):
    payload["case_id"] = spec["case_id"]
json.dump(payload, sys.stdout)
PY
}

run_mail() {
  local request_id="$1"
  local dest="$2"
  if ! payload_for "$request_id" | "$BIN" mail call mail.send_mail > "$dest"; then
    echo "mail.send_mail failed for ${request_id}" >&2
    cat "$dest" >&2 || true
    exit 1
  fi
}

echo "step b: resume pending"
run_mail pre-cutover-pending-1 "$work/pending.json"

echo "step c: reconcile then resubmit"
reconcile_out="$("$BIN" outbox reconcile --request-id pre-cutover-reconcile-1 --workspace "$ws" --actor "$AGENT")"
printf '%s\n' "$reconcile_out"
case "$reconcile_out" in
  *"found=false"*) ;;
  *)
    echo "reconcile unexpectedly found a provider message" >&2
    exit 1
    ;;
esac
"$BIN" outbox resubmit --request-id pre-cutover-reconcile-1 --reason "rehearsal resubmit" --workspace "$ws" --actor "$AGENT" > "$work/reconcile.json"

echo "step b: new send"
run_mail rehearsal-post-cutover-1 "$work/new.json"
"$PY" "$ROOT/scripts/rehearse_check.py" after-send "$db"

"$PY" - "$work/pending.json" "$work/reconcile.json" "$work/new.json" "$work/receipts.json" <<'PY'
import json, sys
pending, reconcile, new, dest = sys.argv[1:]
payload = {
    "pre-cutover-pending-1": json.load(open(pending)),
    "pre-cutover-reconcile-1": json.load(open(reconcile)),
    "rehearsal-post-cutover-1": json.load(open(new)),
}
for request_id, body in payload.items():
    for key in ("message_id", "thread_id", "case_id"):
        if not body.get(key):
            raise SystemExit(f"{request_id} receipt is missing {key}")
json.dump(payload, open(dest, "w"))
PY

echo "step d: full snapshot must refuse"
set +e
snapshot_err="$("$BIN" rollback --workspace "$ws" --full-snapshot 2>&1 >/dev/null)"
snapshot_status=$?
set -e
printf '%s\n' "$snapshot_err" >&2
if [ "$snapshot_status" -eq 0 ]; then
  echo "full snapshot was allowed after the outbox advanced" >&2
  exit 1
fi
case "$snapshot_err" in
  *pre_cutover_outbox_digest*) ;;
  *)
    echo "full snapshot refusal did not name pre_cutover_outbox_digest" >&2
    exit 1
    ;;
esac
"$PY" "$ROOT/scripts/rehearse_check.py" version "$db" 3
"$PY" "$ROOT/scripts/rehearse_check.py" snapshot-receipts "$db" "$work/service-ids.json"

echo "step e: default rollback"
"$BIN" rollback --workspace "$ws" --actor "$AGENT"
"$PY" "$ROOT/scripts/rehearse_check.py" after-rollback "$db"
venv_cmd="$("$PY" -c 'from pathlib import Path; from aliaster.template.connector import venv_mcp_command; import sys; print(venv_mcp_command(Path(sys.argv[1])))' "$ws")"
"$PY" "$ROOT/scripts/rehearse_check.py" cursor "$HOME/.cursor/mcp.json" "$venv_cmd"

echo "step f: python gate and replay"
unset ALIASTER_GMAIL_FAKE
"$PY" "$ROOT/scripts/rehearse_python_replay.py" "$ws" "$work/receipts.json"
"$PY" "$ROOT/scripts/rehearse_check.py" unchanged "$db" "$work/service-ids.json"
echo "rehearsal passed"
