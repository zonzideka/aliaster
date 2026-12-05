"""Populate a Python user_version 2 cases.db and a digest-only manifest.

Stdout is the single word ``seeded``. Reverse-alias plaintext is not printed.
"""

import hashlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

from aliaster.cases import CaseStore
from aliaster.secret_store import Declaration, save_declaration, workspace_identity_digest


def split_reverse_alias(alias):
    if alias is None:
        return None, None
    normalized = alias.strip().lower()
    if not normalized or "@" not in normalized:
        return None, None
    domain = normalized.rsplit("@", 1)[1]
    if not domain:
        return None, None
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return digest, domain


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)


def dump_rows(conn, sql, columns):
    rows = []
    for row in conn.execute(sql):
        rows.append({name: row[name] for name in columns})
    return rows


def transport_addresses(conn):
    grouped = {}
    for alias, updated in conn.execute("SELECT reverse_alias, updated_at FROM cases"):
        digest, domain = split_reverse_alias(alias)
        if digest is None:
            continue
        seen = updated or ""
        current = grouped.get(digest)
        if current is None or (seen and (not current[1] or seen < current[1])):
            grouped[digest] = (domain, seen)
    return [
        {"digest": digest, "domain": domain, "first_seen_at": seen}
        for digest, (domain, seen) in sorted(grouped.items())
    ]


def dump_cases(conn):
    rows = []
    sql = """
        SELECT case_id, provider, identity, recipient, gmail_thread_id, reverse_alias,
               status, agent, external_ticket, updated_at, simplelogin_contact_id,
               last_message_at, next_action, identity_id
        FROM cases ORDER BY case_id
    """
    for row in conn.execute(sql):
        digest, domain = split_reverse_alias(row["reverse_alias"])
        rows.append(
            {
                "agent": row["agent"],
                "case_id": row["case_id"],
                "external_ticket": row["external_ticket"],
                "gmail_thread_id": row["gmail_thread_id"],
                "identity": row["identity"],
                "identity_id": row["identity_id"],
                "last_message_at": row["last_message_at"],
                "next_action": row["next_action"],
                "provider": row["provider"],
                "recipient": row["recipient"],
                "reverse_alias_digest": digest,
                "reverse_alias_domain": domain,
                "simplelogin_contact_id": row["simplelogin_contact_id"],
                "status": row["status"],
                "updated_at": row["updated_at"],
            }
        )
    return rows


def write_manifest(db_path: Path, dest: Path) -> None:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if version != 2:
            raise RuntimeError("seeded database is not user_version 2")
        payload = {
            "source_user_version": 2,
            "cases": dump_cases(conn),
            "operations": dump_rows(
                conn,
                """
                SELECT request_id, case_id, kind, state, identity, identity_id, mailbox,
                       mailbox_account, recipient, source_thread_id, subject, body,
                       outbound_message_id, provider_message_id, provider_thread_id,
                       service_message_id, service_thread_id, policy_decision, error_code,
                       error_class, agent, created_at, updated_at
                FROM operations ORDER BY request_id
                """,
                [
                    "request_id",
                    "case_id",
                    "kind",
                    "state",
                    "identity",
                    "identity_id",
                    "mailbox",
                    "mailbox_account",
                    "recipient",
                    "source_thread_id",
                    "subject",
                    "body",
                    "outbound_message_id",
                    "provider_message_id",
                    "provider_thread_id",
                    "service_message_id",
                    "service_thread_id",
                    "policy_decision",
                    "error_code",
                    "error_class",
                    "agent",
                    "created_at",
                    "updated_at",
                ],
            ),
            "case_events": dump_rows(
                conn,
                """
                SELECT event_id, case_id, event_type, from_status, to_status, agent,
                       reason, created_at
                FROM case_events ORDER BY event_id
                """,
                [
                    "event_id",
                    "case_id",
                    "event_type",
                    "from_status",
                    "to_status",
                    "agent",
                    "reason",
                    "created_at",
                ],
            ),
            "agent_daily_quota": dump_rows(
                conn,
                "SELECT agent, utc_date, used FROM agent_daily_quota ORDER BY agent, utc_date",
                ["agent", "utc_date", "used"],
            ),
            "identity_state": dump_rows(
                conn,
                """
                SELECT identity_id, state, version, linked_identity_id, updated_at
                FROM identity_state ORDER BY identity_id
                """,
                ["identity_id", "state", "version", "linked_identity_id", "updated_at"],
            ),
            "identity_events": dump_rows(
                conn,
                """
                SELECT event_id, identity_id, event_type, from_state, to_state, agent,
                       reason, affected_bindings, created_at
                FROM identity_events ORDER BY event_id
                """,
                [
                    "event_id",
                    "identity_id",
                    "event_type",
                    "from_state",
                    "to_state",
                    "agent",
                    "reason",
                    "affected_bindings",
                    "created_at",
                ],
            ),
            "identity_records": dump_rows(
                conn,
                """
                SELECT identity_id, provision_key, name, alias, mailbox, alias_provider,
                       transport, correspondents, send_mode, bindings, created_at, updated_at
                FROM identity_records ORDER BY identity_id
                """,
                [
                    "identity_id",
                    "provision_key",
                    "name",
                    "alias",
                    "mailbox",
                    "alias_provider",
                    "transport",
                    "correspondents",
                    "send_mode",
                    "bindings",
                    "created_at",
                    "updated_at",
                ],
            ),
            "mail_refs": dump_rows(
                conn,
                """
                SELECT service_ref, kind, provider, provider_id, mailbox_account,
                       identity_id, created_at
                FROM mail_refs ORDER BY service_ref
                """,
                [
                    "service_ref",
                    "kind",
                    "provider",
                    "provider_id",
                    "mailbox_account",
                    "identity_id",
                    "created_at",
                ],
            ),
            "mail_ref_identities": dump_rows(
                conn,
                """
                SELECT service_ref, identity_id, created_at
                FROM mail_ref_identities ORDER BY service_ref, identity_id
                """,
                ["service_ref", "identity_id", "created_at"],
            ),
            "transport_addresses": transport_addresses(conn),
        }
    finally:
        conn.close()
    text = json.dumps(payload, indent=2, sort_keys=True)
    if "route+" in text:
        raise RuntimeError("manifest contained a reverse-alias local part")
    dest.write_text(text + "\n", encoding="utf-8")


def seed(workspace: Path) -> None:
    workspace.mkdir(parents=True, exist_ok=True)
    os.chmod(workspace, 0o700)
    db_path = workspace / "cases.db"
    store = CaseStore(db_path)
    try:
        store.upsert_identity_state("id-active", state="ACTIVE", version=1)
        store.upsert_identity_state(
            "id-offline", state="DISABLED", version=2, linked_identity_id="id-active"
        )
        store.upsert_identity_record(
            "id-active",
            provision_key="prov-active",
            name="paper",
            alias="paper@example.test",
            mailbox="box-active",
            alias_provider="simplelogin",
            transport="gmail",
            correspondents=["person@example.test"],
            send_mode="reply",
            bindings={"label": "fixture"},
        )
        store.upsert_identity_record(
            "id-offline",
            provision_key="prov-offline",
            name="archive",
            alias="archive@example.test",
            mailbox="box-offline",
            alias_provider="simplelogin",
            transport="gmail",
        )
        store.record_identity_event(
            "id-active",
            event_type="activated",
            agent="planner",
            to_state="ACTIVE",
            reason="fixture",
            affected_bindings={"count": 1},
        )
        store.upsert(
            "case-early",
            provider="simplelogin",
            identity="paper",
            recipient="person@example.test",
            reverse_alias="route+paper@example.test",
            status="open",
            agent="planner",
            identity_id="id-active",
            simplelogin_contact_id=11,
        )
        time.sleep(1.1)
        store.upsert(
            "case-late",
            provider="simplelogin",
            identity="paper",
            recipient="person@example.test",
            reverse_alias=" Route+Paper@Example.TEST ",
            status="open",
            agent="planner",
            identity_id="id-active",
        )
        store.upsert(
            "case-archive",
            provider="simplelogin",
            identity="archive",
            recipient="person@example.test",
            reverse_alias="route+archive@relay.example.test",
            status="closed",
            agent="planner",
            identity_id="id-offline",
        )
        store.upsert(
            "case-blank",
            provider="simplelogin",
            identity="paper",
            recipient="person@example.test",
            reverse_alias="",
            status="open",
            agent="planner",
        )
        store.upsert(
            "case-null",
            provider="simplelogin",
            identity="paper",
            recipient="person@example.test",
            status="open",
            agent="planner",
        )
        store.upsert(
            "case-noat",
            provider="simplelogin",
            identity="paper",
            recipient="person@example.test",
            reverse_alias="not-an-address",
            status="open",
            agent="planner",
        )
        store.insert_operation(
            request_id="req-sent",
            case_id="case-early",
            kind="send_mail",
            state="sent",
            agent="planner",
            outbound_message_id="out-sent",
            identity="paper",
            identity_id="id-active",
            recipient="person@example.test",
            subject="note",
            body="hello",
            provider_message_id="pm-1",
            provider_thread_id="pt-1",
        )
        store.insert_operation(
            request_id="req-pending",
            case_id="case-archive",
            kind="reply_thread",
            state="pending",
            agent="planner",
            outbound_message_id="out-pending",
            identity="archive",
            identity_id="id-offline",
        )
        store.insert_operation(
            request_id="req-reconcile",
            case_id="case-early",
            kind="send_mail",
            state="reconcile_required",
            agent="planner",
            outbound_message_id="out-reconcile",
            error_code="marker_missing",
        )
        store.record_event(
            "case-early",
            event_type="outbox_resubmit",
            agent="planner",
            reason="request_id=req-sent\nresubmit",
        )
        store.consume_agent_quota("planner", "2026-11-25", 5)
        store.bind_provider_receipt(
            provider="gmail",
            message_id="m-1",
            thread_id="t-1",
            mailbox_account="box-active",
            identity_id="id-active",
        )
        store.bind_provider_receipt(
            provider="gmail",
            message_id="m-2",
            thread_id="t-2",
            mailbox_account="box-offline",
            identity_id="id-offline",
        )
    finally:
        store.close()

    write_private(workspace / "identities.yaml", "identities:\n  - name: paper\n  - name: archive\n")
    write_private(workspace / ".env", "NOTES=fixture-not-a-secret\n")
    write_private(workspace / "answers.json", '{"ready": true}\n')
    dot = workspace / ".aliaster"
    dot.mkdir(mode=0o700, exist_ok=True)
    os.chmod(dot, 0o700)
    write_private(dot / "state.json", '{"gate": "open"}\n')
    write_private(dot / "discovery.json", '{"found": 1}\n')
    write_private(dot / "mcp-registration.json", '{"installed": false}\n')
    write_private(dot / "cursor-mcp.json", '{"mcpServers": {}}\n')
    declaration = Declaration(
        workspace=workspace.resolve(),
        backend="file",
        store_id=None,
        managed=(),
        migrated_from={},
        pending=None,
        created_for_realpath_sha256=workspace_identity_digest(workspace),
    )
    save_declaration(declaration)
    write_manifest(db_path, workspace / "golden-manifest.json")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(2)
    seed(Path(sys.argv[1]))
    print("seeded")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        text = f"{type(exc).__name__}: {exc}".replace("route+", "[redacted]")
        sys.stderr.write(text + "\n")
        sys.exit(1)
