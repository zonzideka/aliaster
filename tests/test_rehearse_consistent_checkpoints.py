"""Offline regression tests for the cutover rehearsal checkpoints."""

from __future__ import annotations

import contextlib
import io
import json
import runpy
import sqlite3
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rehearse_check.py"

PENDING_ID = "pre-cutover-pending-1"
RECONCILE_ID = "pre-cutover-reconcile-1"
NEW_ID = "rehearsal-post-cutover-1"
PAPER_CASE = "case_2f6a1ea2e9fa4c0db370504a153b1e88"
PAPER_REF = "mid_511f11d50f717d563d5425f2c31c1ba5"
REQUEST_IDS = (PENDING_ID, RECONCILE_ID, NEW_ID)
FIELDS = ("service_message_id", "service_thread_id", "updated_at")


def load_module():
    return runpy.run_path(str(SCRIPT))


def run_command(name: str, *args: object) -> tuple[int, str, str]:
    module = load_module()
    out = io.StringIO()
    err = io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            module[name](*args)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def make_db(path: Path, *, version: int = 2, v3_tables: bool = False) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE operations (
                request_id TEXT,
                state TEXT,
                service_message_id TEXT,
                service_thread_id TEXT,
                updated_at TEXT
            );
            CREATE TABLE case_events (event_type TEXT);
            CREATE TABLE cases (case_id TEXT);
            CREATE TABLE mail_refs (service_ref TEXT);
            """
        )
        if v3_tables:
            conn.execute("CREATE TABLE transport_addresses (id TEXT)")
            conn.execute("CREATE TABLE workspace_meta (id TEXT)")
        for index, request_id in enumerate(REQUEST_IDS):
            conn.execute(
                "INSERT INTO operations VALUES (?, 'sent', ?, ?, ?)",
                (
                    request_id,
                    f"msg-{index}",
                    f"thread-{index}",
                    f"2024-01-0{index + 1}T00:00:00Z",
                ),
            )
        conn.execute("INSERT INTO case_events VALUES ('outbox_resubmit')")
        conn.execute("INSERT INTO cases VALUES (?)", (PAPER_CASE,))
        conn.execute("INSERT INTO mail_refs VALUES (?)", (PAPER_REF,))
        conn.execute(f"PRAGMA user_version = {version}")
        conn.commit()
    finally:
        conn.close()


def write_snapshot(path: Path, db: Path) -> None:
    conn = sqlite3.connect(db)
    try:
        rows = conn.execute(
            "SELECT request_id, service_message_id, service_thread_id, updated_at "
            "FROM operations WHERE request_id IN (?, ?, ?)",
            REQUEST_IDS,
        ).fetchall()
    finally:
        conn.close()
    by_id = {row[0]: row[1:] for row in rows}
    snapshot = {
        request_id: dict(zip(FIELDS, by_id[request_id])) for request_id in REQUEST_IDS
    }
    path.write_text(json.dumps(snapshot), encoding="utf-8")


def add_operation(db: Path, request_id: str, state: str, *, same: bool = False) -> None:
    conn = sqlite3.connect(db)
    try:
        if same:
            row = conn.execute(
                "SELECT service_message_id, service_thread_id, updated_at "
                "FROM operations WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            conn.execute(
                "INSERT INTO operations VALUES (?, ?, ?, ?, ?)",
                (request_id, state, row[0], row[1], row[2]),
            )
        else:
            conn.execute(
                "INSERT INTO operations VALUES (?, ?, 'other', 'other', 'other')",
                (request_id, state),
            )
        conn.commit()
    finally:
        conn.close()


class RehearsalCheckpointTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.db = self.dir / "rehearsal.sqlite3"
        self.snapshot = self.dir / "snapshot.json"
        make_db(self.db)
        write_snapshot(self.snapshot, self.db)

    def assert_fixed_failure(self, code: int, err: str, *secrets: str) -> None:
        self.assertNotEqual(code, 0)
        self.assertTrue(err.strip())
        self.assertNotIn("Traceback", err)
        for secret in secrets:
            self.assertNotIn(secret, err)

    def test_normal_chain_with_unrelated_rows(self) -> None:
        conn = sqlite3.connect(self.db)
        try:
            conn.execute(
                "INSERT INTO operations VALUES ('unrelated', 'pending', 'x', 'y', 'z')"
            )
            conn.execute("INSERT INTO case_events VALUES ('unrelated')")
            conn.commit()
        finally:
            conn.close()
        code, out, err = run_command("cmd_after_send", self.db)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("sent", out)
        code, out, err = run_command("cmd_unchanged", self.db, self.snapshot)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("unchanged", out)
        code, out, err = run_command("cmd_after_rollback", self.db)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("rollback", out)

    def test_snapshot_replays_before_mutation(self) -> None:
        code, _, err = run_command("cmd_unchanged", self.db, self.snapshot)
        self.assertEqual((code, err), (0, ""))

    def test_duplicate_pending_rejected_in_both_orders(self) -> None:
        for request_id in REQUEST_IDS:
            for state in ("pending", "sent"):
                with self.subTest(request_id=request_id, state=state):
                    db = self.dir / f"dup-{request_id}-{state}.sqlite3"
                    snap = self.dir / f"dup-{request_id}-{state}.json"
                    make_db(db)
                    write_snapshot(snap, db)
                    add_operation(db, request_id, state, same=(state == "sent"))
                    for name, args in (
                        ("cmd_after_send", (db,)),
                        ("cmd_unchanged", (db, snap)),
                        ("cmd_after_rollback", (db,)),
                    ):
                        code, _, err = run_command(name, *args)
                        self.assert_fixed_failure(code, err, str(db), request_id, state)

    def test_missing_and_non_sent_rejected(self) -> None:
        for request_id in REQUEST_IDS:
            for state in (None, "pending", "failed"):
                with self.subTest(request_id=request_id, state=state):
                    db = self.dir / f"bad-{request_id}-{state}.sqlite3"
                    snap = self.dir / f"bad-{request_id}-{state}.json"
                    make_db(db)
                    write_snapshot(snap, db)
                    conn = sqlite3.connect(db)
                    try:
                        if state is None:
                            conn.execute(
                                "DELETE FROM operations WHERE request_id = ?", (request_id,)
                            )
                        else:
                            conn.execute(
                                "UPDATE operations SET state = ? WHERE request_id = ?",
                                (state, request_id),
                            )
                        conn.commit()
                    finally:
                        conn.close()
                    for name, args in (
                        ("cmd_after_send", (db,)),
                        ("cmd_unchanged", (db, snap)),
                        ("cmd_after_rollback", (db,)),
                    ):
                        code, _, err = run_command(name, *args)
                        self.assert_fixed_failure(code, err, str(db), request_id)

    def test_after_send_requires_outbox_resubmit(self) -> None:
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("DELETE FROM case_events")
            conn.commit()
        finally:
            conn.close()
        code, _, err = run_command("cmd_after_send", self.db)
        self.assert_fixed_failure(code, err, str(self.db))

    def test_after_rollback_requires_version_two(self) -> None:
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("PRAGMA user_version = 3")
            conn.commit()
        finally:
            conn.close()
        code, _, err = run_command("cmd_after_rollback", self.db)
        self.assert_fixed_failure(code, err, str(self.db), "3")

    def test_after_rollback_rejects_each_v3_table(self) -> None:
        for table in ("transport_addresses", "workspace_meta"):
            with self.subTest(table=table):
                db = self.dir / f"v3-{table}.sqlite3"
                make_db(db)
                conn = sqlite3.connect(db)
                try:
                    conn.execute(f"CREATE TABLE {table} (id TEXT)")
                    conn.commit()
                finally:
                    conn.close()
                code, _, err = run_command("cmd_after_rollback", db)
                self.assert_fixed_failure(code, err, str(db), table)

    def test_after_rollback_requires_paper_case_and_mail_ref(self) -> None:
        for table, column, value in (
            ("cases", "case_id", PAPER_CASE),
            ("mail_refs", "service_ref", PAPER_REF),
        ):
            with self.subTest(table=table):
                db = self.dir / f"missing-{table}.sqlite3"
                make_db(db)
                conn = sqlite3.connect(db)
                try:
                    conn.execute(f"DELETE FROM {table} WHERE {column} = ?", (value,))
                    conn.commit()
                finally:
                    conn.close()
                code, _, err = run_command("cmd_after_rollback", db)
                self.assert_fixed_failure(code, err, str(db), value)

    def test_strict_json_and_null_field_comparison(self) -> None:
        original = json.loads(self.snapshot.read_text(encoding="utf-8"))
        bad_payloads = [
            "{",
            '{"a": 1, "a": 2}',
            '{"a": NaN}',
            json.dumps({**original, "extra": {}}),
            json.dumps({**original, PENDING_ID: {**original[PENDING_ID], "extra": "x"}}),
            json.dumps({**original, PENDING_ID: {**original[PENDING_ID], "updated_at": 5}}),
        ]
        for index, payload in enumerate(bad_payloads):
            with self.subTest(index=index):
                snap = self.dir / f"bad-json-{index}.json"
                snap.write_text(payload, encoding="utf-8")
                code, _, err = run_command("cmd_unchanged", self.db, snap)
                self.assert_fixed_failure(code, err, str(snap), payload[:20])

    def test_sql_null_matches_only_null(self) -> None:
        conn = sqlite3.connect(self.db)
        try:
            conn.execute(
                "UPDATE operations SET service_message_id = NULL WHERE request_id = ?",
                (PENDING_ID,),
            )
            conn.commit()
        finally:
            conn.close()
        snapshot = json.loads(self.snapshot.read_text(encoding="utf-8"))
        snapshot[PENDING_ID]["service_message_id"] = None
        self.snapshot.write_text(json.dumps(snapshot), encoding="utf-8")
        code, _, err = run_command("cmd_unchanged", self.db, self.snapshot)
        self.assertEqual((code, err), (0, ""))
        snapshot[PENDING_ID]["service_message_id"] = ""
        self.snapshot.write_text(json.dumps(snapshot), encoding="utf-8")
        code, _, err = run_command("cmd_unchanged", self.db, self.snapshot)
        self.assert_fixed_failure(code, err, str(self.db))

    def test_special_paths_are_read_only_and_missing_db_not_created(self) -> None:
        special = self.dir / "dir with space?and#hash"
        special.mkdir()
        db = special / "rehearsal ?#.sqlite3"
        snap = special / "snapshot ?#.json"
        make_db(db)
        write_snapshot(snap, db)
        before = db.read_bytes()
        for name, args in (
            ("cmd_after_send", (db,)),
            ("cmd_unchanged", (db, snap)),
            ("cmd_after_rollback", (db,)),
        ):
            code, _, err = run_command(name, *args)
            self.assertEqual((code, err), (0, ""))
        self.assertEqual(db.read_bytes(), before)
        missing = special / "missing ?#.sqlite3"
        code, _, err = run_command("cmd_after_send", missing)
        self.assert_fixed_failure(code, err, str(missing))
        self.assertFalse(missing.exists())

    def test_single_snapshot_ignores_concurrent_write(self) -> None:
        scenarios = (
            (
                "cmd_after_send",
                "DELETE FROM case_events WHERE event_type = 'outbox_resubmit'",
                (),
                "resubmit did not record outbox_resubmit",
            ),
            (
                "cmd_after_rollback",
                "DELETE FROM mail_refs WHERE service_ref = ?",
                (PAPER_REF,),
                "rollback dropped the paper case or mail ref",
            ),
            (
                "cmd_unchanged",
                "UPDATE operations SET service_message_id = NULL WHERE request_id = ?",
                (NEW_ID,),
                "replay receipt changed",
            ),
        )
        real_connect = sqlite3.connect
        for command, update, parameters, diagnostic in scenarios:
            with self.subTest(command=command), contextlib.ExitStack() as stack:
                db = self.dir / f"{command}.sqlite3"
                make_db(db)
                writer = stack.enter_context(contextlib.closing(real_connect(db)))
                self.assertEqual(
                    writer.execute("PRAGMA journal_mode = WAL").fetchone(), ("wal",)
                )
                args = (db, self.snapshot) if command == "cmd_unchanged" else (db,)
                committed = False

                class FirstReadCursor(sqlite3.Cursor):
                    def finish_read(self) -> None:
                        nonlocal committed
                        # Finalize the statement before writing so only the reader's
                        # transaction can keep its original snapshot alive.
                        self.close()
                        writer.execute(update, parameters)
                        writer.commit()
                        committed = True

                    def fetchone(self):
                        row = super().fetchone()
                        self.finish_read()
                        return row

                    def fetchall(self):
                        rows = super().fetchall()
                        self.finish_read()
                        return rows

                class Reader(sqlite3.Connection):
                    def execute(self, sql, parameters=()):
                        if committed:
                            return super().execute(sql, parameters)
                        return self.cursor(factory=FirstReadCursor).execute(sql, parameters)

                def connect(*args, **kwargs):
                    reader = real_connect(*args, **kwargs, factory=Reader)
                    return stack.enter_context(contextlib.closing(reader))

                with mock.patch.object(sqlite3, "connect", side_effect=connect) as patched:
                    code, _, err = run_command(command, *args)
                patched.assert_called_once()
                self.assertTrue(committed)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(run_command(command, *args), (1, "", diagnostic + "\n"))

    def test_connections_closed_on_success_failure_and_sql_error(self) -> None:
        module = load_module()
        original_connect = sqlite3.connect
        opened: list[sqlite3.Connection] = []

        def tracking_connect(*args, **kwargs):
            conn = original_connect(*args, **kwargs)
            opened.append(conn)
            return conn

        sqlite3.connect = tracking_connect
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                code, _, _ = run_command("cmd_after_send", self.db)
                self.assertEqual(code, 0)
                self.assertTrue(opened)
                for conn in opened:
                    with self.assertRaises(sqlite3.ProgrammingError):
                        conn.execute("SELECT 1")
                opened.clear()
                code, _, _ = run_command("cmd_after_send", self.dir / "missing.sqlite3")
                self.assertNotEqual(code, 0)
                for conn in opened:
                    with self.assertRaises(sqlite3.ProgrammingError):
                        conn.execute("SELECT 1")
                opened.clear()
                broken = self.dir / "broken.sqlite3"
                broken.write_bytes(b"not a database")
                code, _, _ = run_command("cmd_after_send", broken)
                self.assertNotEqual(code, 0)
                for conn in opened:
                    with self.assertRaises(sqlite3.ProgrammingError):
                        conn.execute("SELECT 1")
            self.assertFalse(
                [w for w in caught if issubclass(w.category, ResourceWarning)]
            )
        finally:
            sqlite3.connect = original_connect


if __name__ == "__main__":
    unittest.main()
