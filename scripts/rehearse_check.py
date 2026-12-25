#!/usr/bin/env python3
"""Assertions for the cutover rehearsal. Prints nothing secret."""

from __future__ import annotations

import json
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

PAPER_CASE = "case_2f6a1ea2e9fa4c0db370504a153b1e88"
PAPER_REF = "mid_511f11d50f717d563d5425f2c31c1ba5"
PENDING_ID = "pre-cutover-pending-1"
RECONCILE_ID = "pre-cutover-reconcile-1"
NEW_ID = "rehearsal-post-cutover-1"


def _die(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def _version(conn: sqlite3.Connection) -> int:
    row = conn.execute("PRAGMA user_version").fetchone()
    if row is None:
        raise sqlite3.DatabaseError("missing user_version")
    return int(row[0])


def _state(conn: sqlite3.Connection, request_id: str) -> str | None:
    rows = conn.execute(
        "SELECT state FROM operations WHERE request_id = ?",
        (request_id,),
    ).fetchall()
    if len(rows) != 1:
        return None
    return str(rows[0][0])


def cmd_version(db: Path, expected: str) -> None:
    try:
        expected_version = int(expected)
    except (TypeError, ValueError):
        _die("invalid expected user_version")
    try:
        with _checkpoint_view(db) as conn:
            found = _version(conn)
    except SystemExit:
        raise
    except (OSError, ValueError, sqlite3.Error):
        _die("could not read rehearsal database")
    if found != expected_version:
        _die("user_version mismatch")
    print(f"user_version {found}")


def cmd_after_verify(db: Path) -> None:
    try:
        with _checkpoint_view(db) as conn:
            if _version(conn) != 3:
                _die("verify left user_version wrong")
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            if "transport_addresses" not in tables or "workspace_meta" not in tables:
                _die("verify did not create the v3 tables")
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
                _die("verify changed the pending request")
            if _state(conn, RECONCILE_ID) != "reconcile_required":
                _die("verify changed the reconcile request")
    except SystemExit:
        raise
    except (OSError, ValueError, sqlite3.Error):
        _die("could not read rehearsal database")
    print("verify preserved the paper case, ref, and seeded rows")


_REQUEST_IDS = (PENDING_ID, RECONCILE_ID, NEW_ID)
_RECEIPT_FIELDS = ("service_message_id", "service_thread_id", "updated_at")


@contextmanager
def _checkpoint_view(db: Path) -> Iterator[sqlite3.Connection]:
    conn: sqlite3.Connection | None = None
    try:
        uri = db.absolute().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, isolation_level=None)
        conn.execute("BEGIN")
        yield conn
    except (OSError, ValueError, sqlite3.Error):
        _die("could not read rehearsal database")
    finally:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            conn.close()


def _sent_operations(
    conn: sqlite3.Connection, *, include_receipts: bool = False
) -> Iterator[tuple[str, tuple]]:
    columns = "state"
    if include_receipts:
        columns += ", " + ", ".join(_RECEIPT_FIELDS)
    for request_id in _REQUEST_IDS:
        rows = conn.execute(
            f"SELECT {columns} FROM operations WHERE request_id = ? LIMIT 2",
            (request_id,),
        ).fetchall()
        if not rows:
            _die("replay operation missing" if include_receipts else "rehearsal operation missing")
        if len(rows) != 1:
            _die("rehearsal operation is duplicated")
        row = rows[0]
        if row[0] != "sent":
            _die("replay operation is not sent" if include_receipts else "rehearsal operation is not sent")
        yield request_id, row[1:]


def cmd_after_send(db: Path) -> None:
    with _checkpoint_view(db) as conn:
        tuple(_sent_operations(conn))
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
    import os
    import stat
    from contextlib import closing
    from io import FileIO
    from tempfile import NamedTemporaryFile

    request_ids = (PENDING_ID, RECONCILE_ID, NEW_ID)
    fields = ("service_message_id", "service_thread_id", "updated_at")

    def check_destination(source_stat: os.stat_result) -> None:
        # Compare canonical paths even when the destination symlink is dangling.
        source_entry = db.parent.resolve(strict=True) / db.name
        source_path = source_entry.resolve(strict=False)
        if dest.resolve(strict=False) in (source_entry, source_path):
            raise ValueError("snapshot aliases database")

        try:
            destination_stat = dest.stat()
        except FileNotFoundError:
            return
        if stat.S_ISDIR(destination_stat.st_mode):
            raise ValueError("snapshot destination is a directory")
        if os.path.samestat(source_stat, destination_stat):
            raise ValueError("snapshot aliases database")

    try:
        source_stat = db.stat()
        check_destination(source_stat)
        uri = db.absolute().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            rows = conn.execute(
                """
                SELECT request_id, state, service_message_id, service_thread_id, updated_at
                FROM operations
                WHERE request_id IN (?, ?, ?)
                ORDER BY request_id
                LIMIT 4
                """,
                request_ids,
            ).fetchall()

        payload: dict[str, dict[str, str | None]] = {}
        for request_id, state, *values in rows:
            if request_id not in request_ids or request_id in payload or state != "sent":
                raise ValueError("invalid operation")
            if any(value is not None and not isinstance(value, str) for value in values):
                raise ValueError("invalid receipt value")
            payload[request_id] = dict(zip(fields, values))
        if len(payload) != len(request_ids):
            raise ValueError("missing operation")

        contents = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        temp_path = None
        try:
            # Use unbuffered I/O so closing cannot retry a failed write.
            temp = NamedTemporaryFile(
                mode="wb", buffering=0, dir=dest.parent, delete=False
            )
            owner = None
            raw_file = None
            try:
                temp_path = Path(temp.name)
                try:
                    # Retain the raw stream even if entering the wrapper fails.
                    raw_file = temp.file
                    entered = temp.__enter__()
                    fd = entered.file.fileno()
                    owner = entered
                except AttributeError as exc:
                    raise OSError("invalid temporary file wrapper") from exc
                os.fchmod(fd, 0o600)
                if temp.write(contents) != len(contents):
                    raise OSError("incomplete snapshot write")
                temp.flush()
                os.fsync(fd)
            finally:
                cleanup_error = None
                try:
                    temp.close()
                except BaseException as exc:
                    cleanup_error = exc
                try:
                    if owner is not None:
                        owner.__exit__(None, None, None)
                except BaseException as exc:
                    if cleanup_error is None:
                        cleanup_error = exc
                try:
                    try:
                        if cleanup_error is not None:
                            # The closer tracks its own state for finalizer warnings.
                            temp._closer.close()
                    finally:
                        # FileIO.close is idempotent and bypasses wrapper delegation.
                        if raw_file is not None:
                            FileIO.close(raw_file)
                except BaseException as exc:
                    if cleanup_error is None:
                        cleanup_error = exc
            # An exception from writing or syncing propagates before this point.
            if cleanup_error is not None:
                raise cleanup_error
            check_destination(source_stat)
            if not os.path.samestat(source_stat, db.stat()):
                raise ValueError("snapshot database changed")
            os.replace(temp_path, dest)
            temp_path = None
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
    except (OSError, ValueError, RuntimeError, sqlite3.Error):
        _die("could not snapshot all three operations")
    print(f"snapshotted service ids {dest}")


def cmd_unchanged(db: Path, snapshot: Path) -> None:
    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(_constant: str) -> None:
        raise ValueError("invalid JSON constant")

    try:
        before = json.loads(
            snapshot.read_text(encoding="utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except (OSError, ValueError, RecursionError):
        _die("invalid receipt snapshot")

    if not isinstance(before, dict) or before.keys() != set(_REQUEST_IDS):
        _die("invalid receipt snapshot")
    for receipt in before.values():
        if (
            not isinstance(receipt, dict)
            or receipt.keys() != set(_RECEIPT_FIELDS)
            or any(value is not None and not isinstance(value, str) for value in receipt.values())
        ):
            _die("invalid receipt snapshot")

    with _checkpoint_view(db) as conn:
        for request_id, receipt in _sent_operations(conn, include_receipts=True):
            if receipt != tuple(before[request_id][field] for field in _RECEIPT_FIELDS):
                _die("replay receipt changed")
    print("python replay left service ids unchanged")


def cmd_after_rollback(db: Path) -> None:
    with _checkpoint_view(db) as conn:
        if conn.execute("PRAGMA user_version").fetchone() != (2,):
            _die("rollback left an unexpected user_version")
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if "transport_addresses" in tables or "workspace_meta" in tables:
            _die("rollback left a v3 table in place")
        tuple(_sent_operations(conn))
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


def _cursor_invalid() -> None:
    print("invalid cursor configuration", file=sys.stderr)
    raise SystemExit(1)


def _cursor_reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _cursor_reject_constant(_constant: str) -> None:
    raise ValueError("invalid constant")


def _cursor_check_depth(text: str, limit: int = 64) -> None:
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > limit:
                raise ValueError("nesting too deep")
        elif char in "]}":
            depth -= 1


def cmd_cursor(path: Path, command: str) -> None:
    if not isinstance(command, str) or not command.strip():
        _cursor_invalid()
    try:
        if not isinstance(path, Path) or not path.is_file():
            _cursor_invalid()
        text = path.read_text(encoding="utf-8")
        _cursor_check_depth(text)
        payload = json.loads(
            text,
            object_pairs_hook=_cursor_reject_duplicates,
            parse_constant=_cursor_reject_constant,
        )
    except (ValueError, OSError, UnicodeDecodeError, RecursionError):
        _cursor_invalid()
    servers = payload.get("mcpServers") if isinstance(payload, dict) else None
    server = servers.get("aliaster-bot") if isinstance(servers, dict) else None
    if not isinstance(server, dict) or server.get("command") != command:
        _cursor_invalid()
    print("restored cursor mcp command")


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "--handoff-risk":
        from decimal import Decimal

        def reject_constant(_constant: str) -> None:
            raise ValueError("invalid")

        try:
            if len(sys.argv) != 3:
                raise ValueError("invalid")

            # Decimal preserves integer tokens without Python's integer string limit.
            payload = json.loads(
                sys.argv[2], parse_int=Decimal, parse_constant=reject_constant
            )
            if not isinstance(payload, dict):
                raise ValueError("invalid")
            left, right = payload.get("left"), payload.get("right")
            if not isinstance(left, dict) or not isinstance(right, dict):
                raise ValueError("invalid")

            counts = (left.get("switches"), right.get("switches"), payload.get("limit"))
            if any(not isinstance(count, Decimal) or count < 0 for count in counts):
                raise ValueError("invalid")
            a, b, limit = map(int, counts)
        except (ValueError, RecursionError):
            print('{"error":"invalid"}')
            raise SystemExit(2)

        score = min(a, b)
        blocked = int(score > limit)
        margin = limit - score
        dominant = 1 if a > b else 2 if a < b else 0
        # Format wide results as plain JSON integers without changing global limits.
        print(
            f'{{"score":{Decimal(score):f},"blocked":{blocked},'
            f'"margin":{Decimal(margin):f},"dominant":{dominant}}}'
        )
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--case-handoff":
        def _case_handoff_reject(_case_handoff_constant):
            raise ValueError("invalid")

        try:
            _case_handoff_detail = len(sys.argv) == 4 and sys.argv[3] == "--detail"
            if len(sys.argv) != 3 and not _case_handoff_detail:
                raise ValueError("invalid")

            _case_handoff_records = json.loads(
                sys.argv[2],
                parse_int=lambda _case_handoff_s: (_case_handoff_s,),
                parse_float=lambda _case_handoff_s: (_case_handoff_s,),
                parse_constant=_case_handoff_reject,
            )
            if not isinstance(_case_handoff_records, list):
                raise ValueError("invalid")

            _case_handoff_groups = {}
            for _case_handoff_record in _case_handoff_records:
                if not isinstance(_case_handoff_record, dict):
                    raise ValueError("invalid")
                _case_handoff_case_id = _case_handoff_record.get("case_id")
                _case_handoff_agent = _case_handoff_record.get("agent")
                if (
                    not isinstance(_case_handoff_case_id, str)
                    or not _case_handoff_case_id.strip()
                    or not isinstance(_case_handoff_agent, str)
                    or not _case_handoff_agent.strip()
                ):
                    raise ValueError("invalid")
                _case_handoff_groups.setdefault(_case_handoff_case_id, []).append(
                    _case_handoff_agent
                )
        except (ValueError, RecursionError):
            print(json.dumps({"error": "invalid"}, separators=(",", ":")))
            raise SystemExit(2)

        _case_handoff_result = {
            "groups": len(_case_handoff_groups),
            "switches": 0,
            "repeats": 0,
            "unstable": 0,
        }
        if _case_handoff_detail:
            _case_handoff_result["relapses"] = 0

        for _case_handoff_agents in _case_handoff_groups.values():
            _case_handoff_switches = 0
            _case_handoff_previous = _case_handoff_agents[0]
            _case_handoff_seen = {_case_handoff_previous}
            for _case_handoff_agent in _case_handoff_agents[1:]:
                if _case_handoff_agent == _case_handoff_previous:
                    _case_handoff_result["repeats"] += 1
                else:
                    _case_handoff_switches += 1
                    if _case_handoff_detail and _case_handoff_agent in _case_handoff_seen:
                        _case_handoff_result["relapses"] += 1
                    _case_handoff_seen.add(_case_handoff_agent)
                    _case_handoff_previous = _case_handoff_agent
            _case_handoff_result["switches"] += _case_handoff_switches
            if _case_handoff_switches >= 2:
                _case_handoff_result["unstable"] += 1

        print(json.dumps(_case_handoff_result))
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--identity-handoff":
        def _identity_handoff_reject(_identity_handoff_constant):
            raise ValueError("invalid")

        def _identity_handoff_parse_integer(_identity_handoff_integer):
            # Only strings are accepted in the required fields. A numeric
            # placeholder preserves that check without converting long integers.
            return 0

        try:
            _identity_handoff_detail = len(sys.argv) == 4 and sys.argv[3] == "--detail"
            if len(sys.argv) != 3 and not _identity_handoff_detail:
                raise ValueError("invalid")

            _identity_handoff_records = json.loads(
                sys.argv[2],
                parse_int=_identity_handoff_parse_integer,
                parse_constant=_identity_handoff_reject,
            )
            if not isinstance(_identity_handoff_records, list):
                raise ValueError("invalid")

            _identity_handoff_groups = {}
            for _identity_handoff_record in _identity_handoff_records:
                if not isinstance(_identity_handoff_record, dict):
                    raise ValueError("invalid")
                _identity_handoff_id = _identity_handoff_record.get("identity_id")
                _identity_handoff_agent = _identity_handoff_record.get("agent")
                if (
                    not isinstance(_identity_handoff_id, str)
                    or not _identity_handoff_id.strip()
                    or not isinstance(_identity_handoff_agent, str)
                    or not _identity_handoff_agent.strip()
                ):
                    raise ValueError("invalid")
                _identity_handoff_groups.setdefault(_identity_handoff_id, []).append(
                    _identity_handoff_agent
                )
        except (ValueError, RecursionError):
            print(json.dumps({"error": "invalid"}, separators=(",", ":")))
            raise SystemExit(2)

        _identity_handoff_result = {
            "groups": len(_identity_handoff_groups),
            "switches": 0,
            "repeats": 0,
            "unstable": 0,
        }
        if _identity_handoff_detail:
            _identity_handoff_result["relapses"] = 0

        for _identity_handoff_agents in _identity_handoff_groups.values():
            _identity_handoff_previous = None
            _identity_handoff_seen = set()
            _identity_handoff_switches = 0
            for _identity_handoff_agent in _identity_handoff_agents:
                if _identity_handoff_previous is not None:
                    if _identity_handoff_agent == _identity_handoff_previous:
                        _identity_handoff_result["repeats"] += 1
                    else:
                        _identity_handoff_switches += 1
                        if (
                            _identity_handoff_detail
                            and _identity_handoff_agent in _identity_handoff_seen
                        ):
                            _identity_handoff_result["relapses"] += 1
                if _identity_handoff_detail:
                    _identity_handoff_seen.add(_identity_handoff_agent)
                _identity_handoff_previous = _identity_handoff_agent
            _identity_handoff_result["switches"] += _identity_handoff_switches
            if _identity_handoff_switches >= 2:
                _identity_handoff_result["unstable"] += 1

        print(json.dumps(_identity_handoff_result))
        return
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
        if len(sys.argv) != 4:
            _cursor_invalid()
        cmd_cursor(Path(sys.argv[2]), sys.argv[3])
    else:
        _die(f"unknown check {command}")


if __name__ == "__main__":
    main()
