#!/usr/bin/env python3
"""Assertions for the cutover rehearsal. Prints nothing secret."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

PAPER_CASE = "case_2f6a1ea2e9fa4c0db370504a153b1e88"
PAPER_REF = "mid_511f11d50f717d563d5425f2c31c1ba5"
PENDING_ID = "pre-cutover-pending-1"
RECONCILE_ID = "pre-cutover-reconcile-1"
NEW_ID = "rehearsal-post-cutover-1"


def _die(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def _connect(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


def _version(db: Path) -> int:
    with _connect(db) as conn:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])


def _state(conn: sqlite3.Connection, request_id: str) -> str | None:
    row = conn.execute(
        "SELECT state FROM operations WHERE request_id = ?",
        (request_id,),
    ).fetchone()
    if row is None:
        return None
    return str(row[0])


def cmd_version(db: Path, expected: str) -> None:
    found = _version(db)
    if found != int(expected):
        _die(f"user_version {found}, expected {expected}")
    print(f"user_version {found}")


def cmd_after_verify(db: Path) -> None:
    if _version(db) != 3:
        _die(f"verify left user_version {_version(db)}")
    with _connect(db) as conn:
        case = conn.execute(
            "SELECT case_id FROM cases WHERE case_id = ?",
            (PAPER_CASE,),
        ).fetchone()
        ref = conn.execute(
            "SELECT service_ref FROM mail_refs WHERE service_ref = ?",
            (PAPER_REF,),
        ).fetchone()
        if case is None or ref is None:
            _die("verify dropped the paper case or mail ref")
        if _state(conn, PENDING_ID) != "pending":
            _die(f"{PENDING_ID} is {_state(conn, PENDING_ID)}")
        if _state(conn, RECONCILE_ID) != "reconcile_required":
            _die(f"{RECONCILE_ID} is {_state(conn, RECONCILE_ID)}")
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    if "transport_addresses" not in tables or "workspace_meta" not in tables:
        _die("verify did not create the v3 tables")
    print("verify preserved the paper case, ref, and seeded rows")


def cmd_after_send(db: Path) -> None:
    with _connect(db) as conn:
        for request_id in (PENDING_ID, RECONCILE_ID, NEW_ID):
            if _state(conn, request_id) != "sent":
                _die(f"{request_id} is {_state(conn, request_id)}")
        event = conn.execute(
            """
            SELECT COUNT(*) FROM case_events
            WHERE event_type = 'outbox_resubmit'
            """,
        ).fetchone()
        if event is None or int(event[0]) < 1:
            _die("resubmit did not record outbox_resubmit")
    print("three request ids are sent")


def cmd_snapshot_receipts(db: Path, dest: Path) -> None:
    with _connect(db) as conn:
        rows = conn.execute(
            """
            SELECT request_id, service_message_id, service_thread_id, updated_at
            FROM operations
            WHERE request_id IN (?, ?, ?)
            ORDER BY request_id
            """,
            (PENDING_ID, RECONCILE_ID, NEW_ID),
        ).fetchall()
    payload = {
        str(row[0]): {
            "service_message_id": row[1],
            "service_thread_id": row[2],
            "updated_at": row[3],
        }
        for row in rows
    }
    if len(payload) != 3:
        _die("could not snapshot all three operations")
    dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"snapshotted service ids {dest}")


def cmd_unchanged(db: Path, snapshot: Path) -> None:
    before = json.loads(snapshot.read_text(encoding="utf-8"))
    with _connect(db) as conn:
        for request_id, expected in before.items():
            row = conn.execute(
                """
                SELECT service_message_id, service_thread_id, updated_at, state
                FROM operations WHERE request_id = ?
                """,
                (request_id,),
            ).fetchone()
            if row is None:
                _die(f"replay lost {request_id}")
            if str(row[3]) != "sent":
                _die(f"replay changed {request_id} to {row[3]}")
            actual = {
                "service_message_id": row[0],
                "service_thread_id": row[1],
                "updated_at": row[2],
            }
            if actual != expected:
                _die(f"replay rewrote {request_id}")
    print("python replay left service ids unchanged")


def cmd_after_rollback(db: Path) -> None:
    if _version(db) != 2:
        _die(f"rollback left user_version {_version(db)}")
    with _connect(db) as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if "transport_addresses" in tables or "workspace_meta" in tables:
            _die("rollback left a v3 table in place")
        for request_id in (PENDING_ID, RECONCILE_ID, NEW_ID):
            if _state(conn, request_id) != "sent":
                _die(f"rollback lost {request_id}")
        case = conn.execute(
            "SELECT case_id FROM cases WHERE case_id = ?",
            (PAPER_CASE,),
        ).fetchone()
        ref = conn.execute(
            "SELECT service_ref FROM mail_refs WHERE service_ref = ?",
            (PAPER_REF,),
        ).fetchone()
        if case is None or ref is None:
            _die("rollback dropped the paper case or mail ref")
    print("rollback preserved rows at user_version 2")


def cmd_cursor(path: Path, command: str) -> None:
    if not path.is_file():
        _die(f"cursor mcp file is missing: {path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    servers = payload.get("mcpServers") if isinstance(payload, dict) else None
    server = servers.get("aliaster-bot") if isinstance(servers, dict) else None
    if not isinstance(server, dict) or server.get("command") != command:
        _die("restored cursor mcp command is not the workspace venv")
    print("restored cursor mcp command")


def main() -> None:
    if len(sys.argv) < 2:
        _die("usage: scripts/rehearse_check.py <command> ...")
    command = sys.argv[1]
    if command == "version":
        cmd_version(Path(sys.argv[2]), sys.argv[3])
    elif command == "after-verify":
        cmd_after_verify(Path(sys.argv[2]))
    elif command == "after-send":
        cmd_after_send(Path(sys.argv[2]))
    elif command == "snapshot-receipts":
        cmd_snapshot_receipts(Path(sys.argv[2]), Path(sys.argv[3]))
    elif command == "unchanged":
        cmd_unchanged(Path(sys.argv[2]), Path(sys.argv[3]))
    elif command == "after-rollback":
        cmd_after_rollback(Path(sys.argv[2]))
    elif command == "cursor":
        cmd_cursor(Path(sys.argv[2]), sys.argv[3])
    else:
        _die(f"unknown check {command}")


if __name__ == "__main__":
    main()
