#!/usr/bin/env python3
"""Seed the two pre-cutover outbox rows on a copied user_version 2 database.

Timestamps are backdated so they do not count as post-cutover advances.
The plan file records subjects and bodies for the later Rust and Python
replay. It contains no credentials.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PAPER_CASE = "case_2f6a1ea2e9fa4c0db370504a153b1e88"
PAPER_REF = "mid_511f11d50f717d563d5425f2c31c1ba5"
PENDING_ID = "pre-cutover-pending-1"
RECONCILE_ID = "pre-cutover-reconcile-1"
NEW_ID = "rehearsal-post-cutover-1"
RECIPIENT = "rehearsal-recipient@example.test"
BACKDATE = "2000-01-01T00:00:00+00:00"


def _die(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def _agent(workspace: Path) -> str:
    path = workspace / ".aliaster" / "mcp-registration.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    env = payload.get("env") if isinstance(payload, dict) else None
    if isinstance(env, dict):
        agent = str(env.get("ALIASTER_AGENT") or "").strip()
        if agent:
            return agent
    _die("mcp registration has no ALIASTER_AGENT")
    return ""


def _require_case(store: object, workspace: Path) -> tuple[str, str]:
    case = store.get(PAPER_CASE)  # type: ignore[attr-defined]
    if case is None:
        _die(f"backup is missing paper case {PAPER_CASE}")
    identity = str(getattr(case, "identity", "") or "").strip()
    identity_id = str(getattr(case, "identity_id", "") or "").strip()
    if not identity:
        _die("paper case has no identity")
    row = store._conn.execute(  # type: ignore[attr-defined]
        "SELECT kind, provider FROM mail_refs WHERE service_ref = ?",
        (PAPER_REF,),
    ).fetchone()
    if row is None:
        _die(f"backup is missing mail ref {PAPER_REF}")
    if str(row[0]) != "message":
        _die(f"mail ref {PAPER_REF} is not a message")
    return identity, identity_id


def _existing(store: object, request_id: str) -> object | None:
    try:
        return store.get_operation(request_id)  # type: ignore[attr-defined]
    except Exception:
        return None


def _insert(
    store: object,
    *,
    request_id: str,
    case_id: str,
    state: str,
    agent: str,
    identity: str,
    identity_id: str,
    subject: str,
    body: str,
    error_code: str | None,
) -> None:
    found = _existing(store, request_id)
    if found is not None:
        if str(getattr(found, "state", "")) != state:
            _die(f"{request_id} already exists in state {getattr(found, 'state', '')}")
        if str(getattr(found, "subject", "") or "") != subject:
            _die(f"{request_id} already exists with a different subject")
        return
    store.insert_operation(  # type: ignore[attr-defined]
        request_id=request_id,
        case_id=case_id,
        kind="send_mail",
        state=state,
        agent=agent,
        outbound_message_id=f"<{request_id}@aliaster.invalid>",
        identity=identity,
        identity_id=identity_id or None,
        recipient=RECIPIENT,
        subject=subject,
        body=body,
        error_code=error_code,
        error_class="AmbiguousProviderResult" if error_code else None,
    )
    store._conn.execute(  # type: ignore[attr-defined]
        "UPDATE operations SET created_at = ?, updated_at = ? WHERE request_id = ?",
        (BACKDATE, BACKDATE, request_id),
    )


def seed(workspace: Path) -> None:
    from aliaster.cases import CaseStore

    workspace = workspace.resolve()
    agent = _agent(workspace)
    store = CaseStore(workspace / "cases.db")
    try:
        version = int(store._conn.execute("PRAGMA user_version").fetchone()[0])
        if version != 2:
            _die(f"seed requires user_version 2, found {version}")
        identity, identity_id = _require_case(store, workspace)
        pending_subject = "Rehearsal pending"
        pending_body = "Synthetic rehearsal body for the pending operation."
        reconcile_subject = "Rehearsal reconcile"
        reconcile_body = "Synthetic rehearsal body for the reconcile operation."
        _insert(
            store,
            request_id=PENDING_ID,
            case_id=PAPER_CASE,
            state="pending",
            agent=agent,
            identity=identity,
            identity_id=identity_id,
            subject=pending_subject,
            body=pending_body,
            error_code=None,
        )
        _insert(
            store,
            request_id=RECONCILE_ID,
            case_id=PAPER_CASE,
            state="reconcile_required",
            agent=agent,
            identity=identity,
            identity_id=identity_id,
            subject=reconcile_subject,
            body=reconcile_body,
            error_code="ambiguous_provider_result",
        )
        store._conn.commit()
    finally:
        store.close()
    plan = {
        "agent": agent,
        "identity": identity,
        "identity_id": identity_id,
        "case_id": PAPER_CASE,
        "service_ref": PAPER_REF,
        "recipient": RECIPIENT,
        "operations": {
            PENDING_ID: {
                "subject": pending_subject,
                "body": pending_body,
                "case_id": PAPER_CASE,
            },
            RECONCILE_ID: {
                "subject": reconcile_subject,
                "body": reconcile_body,
                "case_id": PAPER_CASE,
            },
            NEW_ID: {
                "subject": "Rehearsal post cutover",
                "body": "Synthetic rehearsal body for the post-cutover operation.",
            },
        },
    }
    path = workspace / ".aliaster" / "rehearsal-plan.json"
    path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    path.chmod(0o600)
    print(f"seeded {PENDING_ID} pending and {RECONCILE_ID} reconcile_required")


def main() -> None:
    if len(sys.argv) != 2:
        _die("usage: scripts/rehearse_seed.py <workspace>")
    seed(Path(sys.argv[1]))


if __name__ == "__main__":
    main()
