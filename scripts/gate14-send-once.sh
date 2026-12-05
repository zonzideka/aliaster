#!/usr/bin/env bash
# One GATE-14 send, a same-request_id replay, and a read-only Sent check.
#
# Quits Cursor before any write, and relaunches it at the end and on failure.
# An ambiguous first send is not retried. The replay runs only after that send
# has returned message_id, thread_id, and case_id, and it must keep the same
# three ids and the same operations count.
#
# Required: GATE14_IDENTITY, GATE14_RECIPIENT, GATE14_SCENARIO (for example S1).
# Optional: ALIASTER_WORKSPACE (default ~/.config/aliaster/grokbot),
# GATE14_THREAD_CASE_ID (read-only get_thread; skipped when unset),
# ALIASTER_BIN, ALIASTER_AGENT.
#
# Output masks email addresses. Secrets and reverse aliases are not printed.
# The helper below is Python 3.9 compatible: it does not use format strings,
# so a backslash never appears inside a format-string expression.
set +x
set -uo pipefail
umask 077

usage() {
  cat <<'EOF'
Usage: scripts/gate14-send-once.sh

One GATE-14 send, a replay of the same request_id, and a read-only Sent check.
Quits Cursor first. Relaunches Cursor at the end and on failure.
Does not retry an ambiguous first send.

Required environment:
  GATE14_IDENTITY     logical identity
  GATE14_RECIPIENT    one external recipient; never printed
  GATE14_SCENARIO     short id, for example S1

Optional environment:
  ALIASTER_WORKSPACE      default: ~/.config/aliaster/grokbot
  GATE14_THREAD_CASE_ID   read-only get_thread for this case; skipped if unset
  ALIASTER_BIN            default: ~/.local/bin/aliaster
  ALIASTER_AGENT          principal; otherwise the workspace principal

Output masks email addresses. Secrets and reverse aliases are not printed.
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  usage
  exit 0
fi
if [ $# -ne 0 ]; then
  usage >&2
  exit 2
fi

T=""
fail() {
  # Pre-quit failures must not relaunch Cursor.
  trap - EXIT
  printf '%s\n' "STOP: $1" >&2
  if [ -n "$T" ]; then
    rm -rf "$T"
  fi
  exit 2
}

if [ -z "${GATE14_IDENTITY:-}" ] || [ -z "${GATE14_RECIPIENT:-}" ] || [ -z "${GATE14_SCENARIO:-}" ]; then
  usage >&2
  fail "GATE14_IDENTITY, GATE14_RECIPIENT, and GATE14_SCENARIO are required"
fi

if [ -x /usr/bin/python3 ]; then
  PY=/usr/bin/python3
elif command -v python3 >/dev/null 2>&1; then
  PY=$(command -v python3)
else
  fail "python3 is required"
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/gate14.XXXXXX") || fail "mktemp failed"
chmod 700 "$T"
export GATE14_REDACT_DIR="$T"
export PYTHONDONTWRITEBYTECODE=1

cat > "$T/gate14.py" <<'PY'
import json
import os
import re
import sys

EMAIL = re.compile(
    r"[A-Za-z0-9._%+=-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    re.IGNORECASE,
)


def read_text(path):
    handle = open(path, "r")
    try:
        return handle.read()
    finally:
        handle.close()


def read_line(path):
    return read_text(path).strip()


def write_text(path, text):
    handle = open(path, "w")
    try:
        handle.write(text)
    finally:
        handle.close()
    os.chmod(path, 0o600)


def write_json(path, payload):
    handle = open(path, "w")
    try:
        json.dump(payload, handle)
        handle.write("\n")
    finally:
        handle.close()
    os.chmod(path, 0o600)


def load_json(path):
    return json.loads(read_text(path))


def redact_dir():
    return os.environ.get("GATE14_REDACT_DIR", "")


def extra_needles():
    folder = redact_dir()
    found = []
    if not folder:
        return found
    for name in ("recipient.txt", "identity.txt"):
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            continue
        value = read_line(path)
        if "@" in value and value not in found:
            found.append(value)
    return found


def mask_text(text):
    for value in extra_needles():
        text = re.sub(re.escape(value), "[redacted-email]", text, flags=re.IGNORECASE)
    return EMAIL.sub("[redacted-email]", text)


def stop(message):
    sys.stderr.write("STOP: " + message + "\n")
    sys.exit(2)


def check_inputs():
    identity = os.environ.get("GATE14_IDENTITY", "")
    recipient = os.environ.get("GATE14_RECIPIENT", "")
    scenario = os.environ.get("GATE14_SCENARIO", "")
    case_id = os.environ.get("GATE14_THREAD_CASE_ID", "")
    if not re.match(r"^\S{1,320}\Z", identity):
        stop("GATE14_IDENTITY must be a single token")
    if (
        not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+\Z", recipient)
        or len(recipient) > 320
    ):
        stop("GATE14_RECIPIENT must be one email address")
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}\Z", scenario):
        stop("GATE14_SCENARIO must be a short id such as S1")
    if case_id and not re.match(r"^[A-Za-z0-9_-]{1,128}\Z", case_id):
        stop("GATE14_THREAD_CASE_ID must be a case id token")


def valid_agent(value):
    if not isinstance(value, str):
        return False
    return re.match(r"^[A-Za-z0-9_.-]{1,128}\Z", value.strip()) is not None


def agent_from_dotenv(path):
    if not os.path.isfile(path):
        return ""
    handle = open(path, "r")
    try:
        lines = handle.readlines()
    finally:
        handle.close()
    for raw in lines:
        line = raw.strip()
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if not line.startswith("ALIASTER_AGENT="):
            continue
        value = line.split("=", 1)[1].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        return value.strip()
    return ""


def agent_from_registration(path):
    if not os.path.isfile(path):
        return ""
    try:
        data = json.loads(read_text(path))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict):
        return ""
    env = data.get("env")
    if not isinstance(env, dict):
        return ""
    value = env.get("ALIASTER_AGENT")
    if not isinstance(value, str):
        return ""
    return value.strip()


def resolve_agent(workspace, dest):
    agent = os.environ.get("ALIASTER_AGENT", "").strip()
    if not agent:
        agent = agent_from_dotenv(os.path.join(workspace, ".env"))
    if not agent:
        agent = agent_from_registration(
            os.path.join(workspace, ".aliaster", "mcp-registration.json")
        )
    if not valid_agent(agent):
        stop("ALIASTER_AGENT is not set and the workspace has no principal")
    write_text(dest, agent.strip() + "\n")


def stored_line(name):
    path = os.path.join(redact_dir(), name)
    if not os.path.isfile(path):
        stop("helper input is missing")
    return read_line(path)


def write_request(dest, request_id, scenario):
    identity = stored_line("identity.txt")
    recipient = stored_line("recipient.txt")
    subject = "[aliaster-1.0 GATE-14 " + scenario + "] acceptance"
    body = (
        "This is the aliaster 1.0 acceptance test (GATE-14 "
        + scenario
        + "). No reply needed."
    )
    write_json(
        dest,
        {
            "identity": identity,
            "recipient": recipient,
            "subject": subject,
            "body": body,
            "request_id": request_id,
        },
    )


def safe_id(value):
    if not isinstance(value, str) or value.strip() == "":
        return False
    for ch in value:
        if ch.isspace():
            return False
    return True


def error_code(payload):
    if not isinstance(payload, dict):
        return "ERROR"
    err = payload.get("error")
    if err in (None, ""):
        return ""
    if isinstance(err, str) and re.match(r"^[A-Za-z0-9_.-]{1,80}\Z", err):
        return err
    return "ERROR"


def summarize_send(path):
    try:
        payload = load_json(path)
    except (OSError, ValueError):
        sys.stdout.write("send1: unreadable\n")
        sys.exit(2)
    code = error_code(payload)
    if code or not isinstance(payload, dict):
        sys.stdout.write("send1: ERROR\n")
        sys.exit(2)
    picked = {}
    for key in ("message_id", "thread_id", "case_id"):
        value = payload.get(key)
        if not safe_id(value):
            sys.stdout.write("send1: incomplete\n")
            sys.exit(2)
        picked[key] = value
    sys.stdout.write("send1: %s\n" % (picked,))


def compare_replay(first_path, second_path, ops_before, ops_after):
    try:
        first = load_json(first_path)
        second = load_json(second_path)
    except (OSError, ValueError):
        sys.stdout.write("replay: unreadable\n")
        sys.exit(2)
    if error_code(first) or error_code(second) or not isinstance(second, dict):
        sys.stdout.write("replay: ERROR\n")
        sys.exit(2)
    same = {}
    ok = True
    for key in ("message_id", "thread_id", "case_id"):
        left = first.get(key) if isinstance(first, dict) else None
        right = second.get(key)
        match = safe_id(left) and left == right
        same[key] = match
        if not match:
            ok = False
    ops_same = (
        isinstance(ops_before, str)
        and ops_before.isdigit()
        and ops_before == ops_after
    )
    sys.stdout.write(
        "replay: same=%s operations_same=%s\n" % (same, ops_same)
    )
    if not ok or not ops_same:
        sys.exit(2)


def write_search(dest, scenario):
    identity = stored_line("identity.txt")
    needle = "GATE-14 " + scenario + "]"
    query = 'in:sent subject:"' + needle + '"'
    write_json(
        dest,
        {"identity": identity, "query": query, "max_results": 10},
    )


def summarize_search(path, needle, send_path):
    try:
        payload = load_json(path)
        sent = load_json(send_path)
    except (OSError, ValueError):
        sys.stdout.write("gmail sent search: unreadable\n")
        sys.exit(2)
    code = error_code(payload)
    if code or not isinstance(payload, dict):
        sys.stdout.write("gmail sent search: ERROR %s\n" % (code or "ERROR",))
        sys.exit(2)
    expected = sent.get("message_id") if isinstance(sent, dict) else None
    if not safe_id(expected):
        sys.stdout.write("gmail sent search: sent id missing\n")
        sys.exit(2)
    results = payload.get("results")
    if not isinstance(results, list):
        sys.stdout.write("gmail sent search: unreadable\n")
        sys.exit(2)
    subject_hits = 0
    id_hits = 0
    for item in results:
        if not isinstance(item, dict):
            continue
        subject = item.get("subject")
        if isinstance(subject, str) and needle in subject:
            subject_hits += 1
        if item.get("message_id") == expected:
            id_hits += 1
    sys.stdout.write(
        "gmail sent search: %d result(s); subjects match=%d; sent id matches=%d\n"
        % (len(results), subject_hits, id_hits)
    )
    # One Sent hit, and it is the message the first send returned.
    if len(results) != 1 or id_hits != 1:
        sys.exit(2)


def write_thread(dest, tid_path):
    identity = stored_line("identity.txt")
    thread_id = read_line(tid_path)
    if not thread_id:
        stop("thread ref is empty")
    write_json(dest, {"thread_id": thread_id, "identity": identity})


def summarize_thread(path):
    try:
        payload = load_json(path)
    except (OSError, ValueError):
        sys.stdout.write("get_thread: unreadable\n")
        return
    code = error_code(payload)
    if code:
        sys.stdout.write("get_thread: ERROR %s\n" % (code,))
        return
    messages = payload.get("messages") if isinstance(payload, dict) else None
    count = len(messages) if isinstance(messages, list) else 0
    sys.stdout.write("get_thread: ok messages=%d\n" % (count,))


def safe_token(value):
    if not isinstance(value, str) or not value or len(value) > 80:
        return False
    for ch in value:
        if not (ch.isalnum() or ch in "._:-"):
            return False
    return True


def audit_names(path, start_raw):
    try:
        start = int(start_raw)
    except (TypeError, ValueError):
        start = 0
    if start < 0:
        start = 0
    if not os.path.isfile(path):
        sys.stdout.write("none\n")
        return
    lines = read_text(path).splitlines()
    fresh = lines[start:]
    if not fresh:
        sys.stdout.write("none\n")
        return
    shown = 0
    for line in fresh:
        if shown >= 50:
            sys.stdout.write("audit truncated\n")
            break
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        picked = {}
        for key in ("action", "status"):
            value = item.get(key)
            if safe_token(value):
                picked[key] = value
        if not picked:
            continue
        sys.stdout.write("  %s\n" % (picked,))
        shown += 1
    if shown == 0:
        sys.stdout.write("none\n")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "mask":
        sys.stdout.write(mask_text(sys.stdin.read()))
    elif cmd == "check-inputs":
        check_inputs()
    elif cmd == "resolve-agent":
        resolve_agent(sys.argv[2], sys.argv[3])
    elif cmd == "write-request":
        write_request(sys.argv[2], sys.argv[3], sys.argv[4])
    elif cmd == "summarize-send":
        summarize_send(sys.argv[2])
    elif cmd == "compare-replay":
        compare_replay(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    elif cmd == "write-search":
        write_search(sys.argv[2], sys.argv[3])
    elif cmd == "summarize-search":
        summarize_search(sys.argv[2], sys.argv[3], sys.argv[4])
    elif cmd == "write-thread":
        write_thread(sys.argv[2], sys.argv[3])
    elif cmd == "summarize-thread":
        summarize_thread(sys.argv[2])
    elif cmd == "audit-names":
        audit_names(sys.argv[2], sys.argv[3])
    else:
        stop("unknown helper command")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        stop("helper failed (" + sys.exc_info()[0].__name__ + ")")
PY

if ! "$PY" -I "$T/gate14.py" check-inputs; then
  fail "inputs were rejected"
fi

W=${ALIASTER_WORKSPACE:-"$HOME/.config/aliaster/grokbot"}
case "$W" in
  "~") W=$HOME ;;
  "~/"*) W=$HOME/${W#"~/"} ;;
esac
A=${ALIASTER_BIN:-"$HOME/.local/bin/aliaster"}
if [ ! -d "$W" ] || [ ! -f "$W/identities.yaml" ] || [ ! -f "$W/cases.db" ]; then
  fail "workspace is missing identities.yaml or cases.db"
fi
if [ ! -x "$A" ]; then
  fail "aliaster binary is missing or not executable"
fi
# Later reads of $W happen after cd. A relative workspace would then be
# resolved inside itself (workspace/workspace/.env).
case "$W" in
  /*) ;;
  *) W=$(cd "$W" && pwd) || fail "cannot resolve the workspace" ;;
esac
cd "$W" || fail "cannot enter the workspace"

if ! "$PY" -I "$T/gate14.py" resolve-agent "$W" "$T/agent.txt"; then
  fail "principal was not resolved"
fi
AGENT=$(tr -d '\r\n' < "$T/agent.txt")
if [ -z "$AGENT" ]; then
  fail "ALIASTER_AGENT is empty"
fi

if [ "$(uname -s)" != "Darwin" ]; then
  fail "quitting and relaunching Cursor requires macOS"
fi

if [ -x /usr/bin/sqlite3 ]; then
  SQLITE=/usr/bin/sqlite3
elif command -v sqlite3 >/dev/null 2>&1; then
  SQLITE=$(command -v sqlite3)
else
  fail "sqlite3 is required"
fi

printf '%s\n' "$GATE14_IDENTITY" > "$T/identity.txt"
printf '%s\n' "$GATE14_RECIPIENT" > "$T/recipient.txt"
chmod 600 "$T/identity.txt" "$T/recipient.txt"
SCENARIO=$GATE14_SCENARIO
CASE_ID=${GATE14_THREAD_CASE_ID:-}
unset GATE14_IDENTITY GATE14_RECIPIENT

STAMP=$(TZ=Asia/Hong_Kong date +%Y%m%d%H%M) || fail "cannot read the Hong Kong clock"
case "$STAMP" in
  [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
  *) fail "cannot read the Hong Kong clock" ;;
esac
RID="gate14-${SCENARIO}-${STAMP}"
case "$RID" in
  *[!A-Za-z0-9_-]*) fail "request id is not safe" ;;
esac
if ! "$PY" -I "$T/gate14.py" write-request "$T/req.json" "$RID" "$SCENARIO"; then
  fail "cannot write the send request"
fi

export ALIASTER_CONFIG="$W/identities.yaml"
export ALIASTER_CASES="$W/cases.db"
export ALIASTER_AGENT="$AGENT"

relaunched=0
emit() {
  printf '%s\n' "$*" | "$PY" -I "$T/gate14.py" mask || printf '%s\n' "[output suppressed]"
}
proc_count() {
  local n
  n=$(pgrep -f "$1" 2>/dev/null | wc -l | tr -d ' ') || true
  if [ -z "${n:-}" ]; then
    n=0
  fi
  printf '%s' "$n"
}
relaunch() {
  if [ "$relaunched" -eq 1 ]; then
    return 0
  fi
  relaunched=1
  open -a Cursor || true
  sleep 15
  emit "Cursor procs=$(proc_count 'Cursor.app/Contents') rust_mcp=$(proc_count 'aliaster mcp stdio') python_mcp=$(proc_count "$W/.venv/bin/aliaster-mcp")"
}
cleanup() {
  status=$?
  relaunch
  rm -rf "$T"
  exit "$status"
}
die() {
  emit "STOP: $1"
  if [ -f "$W/cases.db" ]; then
    "$SQLITE" -readonly "$W/cases.db" \
      "select 'outbox', state, count(*) from operations group by state;" \
      | "$PY" -I "$T/gate14.py" mask || true
  fi
  exit 1
}
trap cleanup EXIT

q() {
  "$SQLITE" -readonly "$W/cases.db" "$1" 2>>"$T/sql.err"
}
read_count() {
  local val
  val=$(q "$1") || true
  val=$(printf '%s' "$val" | tr -d '[:space:]')
  case "$val" in
    ''|*[!0-9]*)
      return 1
      ;;
  esac
  printf '%s' "$val"
}

emit "start_hkt=$(TZ=Asia/Hong_Kong date +%H:%M:%S) request_id=$RID scenario=$SCENARIO"
osascript -e 'if application "Cursor" is running then tell application "Cursor" to quit' || true
waited=0
while [ "$waited" -lt 30 ]; do
  if [ "$(proc_count 'Cursor.app/Contents')" -eq 0 ] && [ "$(proc_count 'aliaster mcp')" -eq 0 ]; then
    break
  fi
  waited=$((waited + 1))
  sleep 1
done
cursor_left=$(proc_count 'Cursor.app/Contents')
mcp_left=$(proc_count 'aliaster mcp')
emit "cursor_procs=$cursor_left aliaster_mcp_procs=$mcp_left"
if [ "$cursor_left" -ne 0 ]; then
  die "Cursor still running"
fi
if [ "$mcp_left" -ne 0 ]; then
  die "aliaster mcp still running"
fi

"$A" doctor --workspace "$W" > "$T/doc.txt" 2>&1
doc_rc=$?
emit "doctor exit=$doc_rc"
if grep -q workspace_locked "$T/doc.txt"; then
  die "still workspace_locked; NOT sending"
fi
grep -E 'workspace_gate|cases_schema|policy' "$T/doc.txt" | "$PY" -I "$T/gate14.py" mask || true

if [ "$(proc_count 'Cursor.app/Contents')" -ne 0 ] || [ "$(proc_count 'aliaster mcp')" -ne 0 ]; then
  die "Cursor or aliaster mcp is running; NOT sending"
fi

OPS0=$(read_count "select count(*) from operations;") || die "cannot count operations; NOT sending"
QUOTA0=$(read_count "select coalesce(sum(used), 0) from agent_daily_quota;") || die "cannot read agent_daily_quota.used; NOT sending"
AUD="$W/.aliaster/audit.jsonl"
if [ -f "$AUD" ]; then
  AUD0=$(wc -l < "$AUD" | tr -d '[:space:]')
else
  AUD0=0
fi
case "$AUD0" in
  ''|*[!0-9]*) AUD0=0 ;;
esac
emit "before: operations=$OPS0 quota_total=$QUOTA0 audit_lines=$AUD0"

# Confirmed result only. Anything else stops; this request is not sent again.
"$A" mail call mail.send_mail < "$T/req.json" > "$T/send1.json" 2>"$T/send1.err"
rc1=$?
"$PY" -I "$T/gate14.py" summarize-send "$T/send1.json" > "$T/send1.summary"
sum_rc=$?
"$PY" -I "$T/gate14.py" mask < "$T/send1.summary"
state=$(q "select state from operations where request_id = '${RID}' limit 1;") || true
state=$(printf '%s' "$state" | tr -d '[:space:]')
emit "send1 exit=$rc1 state=${state:-none}"
if [ "$rc1" -ne 0 ] || [ "$sum_rc" -ne 0 ]; then
  die "send failed or ambiguous; NOT retrying"
fi

OPS1=$(read_count "select count(*) from operations;") || die "cannot count operations after send; NOT retrying"
QUOTA1=$(read_count "select coalesce(sum(used), 0) from agent_daily_quota;") || die "cannot read agent_daily_quota.used after send; NOT retrying"
expected=$((OPS0 + 1))
emit "after send: operations=$OPS1 quota_total=$QUOTA1"
if [ "$OPS1" != "$expected" ]; then
  die "operations count did not increase by exactly 1; NOT retrying"
fi

emit "SimpleLogin audit events during send (action and status only):"
"$PY" -I "$T/gate14.py" audit-names "$AUD" "$AUD0" > "$T/audit.txt" || true
"$PY" -I "$T/gate14.py" mask < "$T/audit.txt"

"$A" mail call mail.send_mail < "$T/req.json" > "$T/send2.json" 2>"$T/send2.err"
rc2=$?
OPS2=$(read_count "select count(*) from operations;") || die "cannot count operations after replay; NOT sending again"
QUOTA2=$(read_count "select coalesce(sum(used), 0) from agent_daily_quota;") || die "cannot read agent_daily_quota.used after replay; NOT sending again"
"$PY" -I "$T/gate14.py" compare-replay "$T/send1.json" "$T/send2.json" "$OPS1" "$OPS2" > "$T/replay.summary"
cmp_rc=$?
"$PY" -I "$T/gate14.py" mask < "$T/replay.summary"
emit "replay exit=$rc2 operations=$OPS2 (expect $OPS1) quota_total=$QUOTA2 (expect $QUOTA1)"
if [ "$rc2" -ne 0 ] || [ "$cmp_rc" -ne 0 ] || [ "$OPS2" != "$OPS1" ]; then
  die "replay did not match the first send; NOT sending again"
fi
if [ "$QUOTA2" != "$QUOTA1" ]; then
  die "replay changed agent_daily_quota.used; NOT sending again"
fi

if ! "$PY" -I "$T/gate14.py" write-search "$T/search.json" "$SCENARIO"; then
  die "cannot write the Sent search; NOT sending again"
fi
"$A" mail call mail.search_mail < "$T/search.json" > "$T/s.json" 2>"$T/s.err"
search_rc=$?
"$PY" -I "$T/gate14.py" summarize-search "$T/s.json" "GATE-14 ${SCENARIO}]" "$T/send1.json" > "$T/search.summary"
search_sum_rc=$?
"$PY" -I "$T/gate14.py" mask < "$T/search.summary"
if [ "$search_rc" -ne 0 ] || [ "$search_sum_rc" -ne 0 ]; then
  die "Sent check did not confirm the first message; NOT sending again"
fi

if [ -n "$CASE_ID" ]; then
  case "$CASE_ID" in
    *[!A-Za-z0-9_-]*) die "case id token is not safe" ;;
  esac
  sql="select r.service_ref from mail_refs r join cases c on r.provider_id = c.gmail_thread_id where c.case_id = '${CASE_ID}' and r.kind = 'thread' limit 1;"
  if ! TID=$(q "$sql"); then
    emit "get_thread: lookup failed"
  else
    TID=$(printf '%s' "$TID" | tr -d '\r\n')
    if [ -z "$TID" ]; then
      emit "get_thread: no thread ref"
    else
      printf '%s\n' "$TID" > "$T/tid.txt"
      chmod 600 "$T/tid.txt"
      if "$PY" -I "$T/gate14.py" write-thread "$T/thread.json" "$T/tid.txt"; then
        "$A" mail call mail.get_thread < "$T/thread.json" > "$T/t.json" 2>"$T/t.err" || true
        "$PY" -I "$T/gate14.py" summarize-thread "$T/t.json" > "$T/thread.summary" || true
        "$PY" -I "$T/gate14.py" mask < "$T/thread.summary"
      else
        emit "get_thread: request was not written"
      fi
    fi
  fi
else
  emit "get_thread: skipped (GATE14_THREAD_CASE_ID unset)"
fi

set --
for name in send1.json send2.json send1.err send2.err s.json s.err t.json t.err; do
  if [ -f "$T/$name" ]; then
    set -- "$@" "$T/$name"
  fi
done
hits=0
if [ $# -gt 0 ]; then
  hits=$(grep -E -i -o -h '@(simplelogin\.(co|com|net|io)|slmails?\.com|slmail\.me|aleeas\.com)' "$@" | wc -l | tr -d '[:space:]') || true
fi
if [ -z "${hits:-}" ]; then
  hits=0
fi
emit "relay-domain hits in tool outputs: $hits"
if [ "$hits" -gt 0 ]; then
  die "relay-domain addresses were present; not printing them"
fi

emit "end_hkt=$(TZ=Asia/Hong_Kong date +%H:%M:%S)"
exit 0
