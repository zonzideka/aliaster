import contextlib
import io
import json
import runpy
import sqlite3
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rehearse_check.py"
MODULE = runpy.run_path(str(SCRIPT))
PENDING_ID = MODULE["PENDING_ID"]
RECONCILE_ID = MODULE["RECONCILE_ID"]
NEW_ID = MODULE["NEW_ID"]
FIELDS = ("service_message_id", "service_thread_id", "updated_at")
SENTINEL = "SENTINEL-raw-value-9f3c"


def _record(value):
    return {
        "service_message_id": value,
        "service_thread_id": value,
        "updated_at": value,
    }


def _snapshot():
    return {
        PENDING_ID: _record("m1"),
        RECONCILE_ID: _record("m2"),
        NEW_ID: _record("m3"),
    }


def _create_db(path, snapshot=None, states=None):
    snapshot = snapshot or _snapshot()
    states = states or {}
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE operations (request_id TEXT PRIMARY KEY, "
            "service_message_id TEXT, service_thread_id TEXT, "
            "updated_at TEXT, state TEXT)"
        )
        for request_id, record in snapshot.items():
            conn.execute(
                "INSERT INTO operations VALUES (?, ?, ?, ?, ?)",
                (
                    request_id,
                    record["service_message_id"],
                    record["service_thread_id"],
                    record["updated_at"],
                    states.get(request_id, "sent"),
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _run(db, snapshot_path):
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            MODULE["cmd_unchanged"](db, snapshot_path)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


class RehearseSnapshotIntegrityTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.db = self.dir / "rehearsal.sqlite"
        self.snap = self.dir / "snapshot.json"

    def _write(self, text):
        self.snap.write_text(text, encoding="utf-8")

    def _assert_rejected(self, code, out, err):
        self.assertNotEqual(code, 0)
        self.assertNotIn("unchanged", out)
        self.assertNotIn(SENTINEL, out)
        self.assertNotIn(SENTINEL, err)
        self.assertTrue(err.strip())

    def test_success_with_producer_snapshot(self):
        _create_db(self.db)
        MODULE["cmd_snapshot_receipts"](self.db, self.snap)
        code, out, err = _run(self.db, self.snap)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "python replay left service ids unchanged\n")
        self.assertEqual(err, "")

    def test_success_with_null_values_and_no_db_writes(self):
        snapshot = _snapshot()
        snapshot[PENDING_ID]["service_message_id"] = None
        snapshot[RECONCILE_ID]["updated_at"] = None
        _create_db(self.db, snapshot)
        self._write(json.dumps(snapshot))
        before = self.db.read_bytes()
        code, out, err = _run(self.db, self.snap)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "python replay left service ids unchanged\n")
        self.assertEqual(self.db.read_bytes(), before)

    def test_rejects_empty_object(self):
        _create_db(self.db)
        self._write("{}")
        self._assert_rejected(*_run(self.db, self.snap))

    def test_rejects_duplicate_top_level_key(self):
        snapshot = _snapshot()
        snapshot[PENDING_ID] = _record(SENTINEL)
        _create_db(self.db, snapshot)
        body = json.dumps(snapshot)
        duplicate = json.dumps({PENDING_ID: snapshot[PENDING_ID]})[1:]
        self._write(body[:-1] + ", " + duplicate)
        code, out, err = _run(self.db, self.snap)
        self._assert_rejected(code, out, err)
        self.assertEqual(out, "")
        self.assertEqual(err, "invalid receipt snapshot\n")

    def test_rejects_duplicate_nested_key(self):
        snapshot = _snapshot()
        snapshot[PENDING_ID] = _record(SENTINEL)
        _create_db(self.db, snapshot)
        body = json.dumps(snapshot)
        nested = json.dumps(snapshot[PENDING_ID])
        duplicate = json.dumps({"updated_at": snapshot[PENDING_ID]["updated_at"]})[1:]
        self._write(body.replace(nested, nested[:-1] + ", " + duplicate, 1))
        code, out, err = _run(self.db, self.snap)
        self._assert_rejected(code, out, err)
        self.assertEqual(out, "")
        self.assertEqual(err, "invalid receipt snapshot\n")

    def test_rejects_missing_id(self):
        _create_db(self.db)
        snapshot = _snapshot()
        del snapshot[NEW_ID]
        self._write(json.dumps(snapshot))
        self._assert_rejected(*_run(self.db, self.snap))

    def test_rejects_extra_id(self):
        _create_db(self.db)
        snapshot = _snapshot()
        snapshot["extra-id"] = _record(SENTINEL)
        self._write(json.dumps(snapshot))
        self._assert_rejected(*_run(self.db, self.snap))

    def test_rejects_missing_field(self):
        _create_db(self.db)
        snapshot = _snapshot()
        del snapshot[PENDING_ID]["updated_at"]
        self._write(json.dumps(snapshot))
        self._assert_rejected(*_run(self.db, self.snap))

    def test_rejects_extra_field(self):
        _create_db(self.db)
        snapshot = _snapshot()
        snapshot[PENDING_ID]["extra"] = SENTINEL
        self._write(json.dumps(snapshot))
        self._assert_rejected(*_run(self.db, self.snap))

    def test_rejects_wrong_types_and_shapes(self):
        _create_db(self.db)
        for bad in ([], "text", 5, None):
            self._write(json.dumps(bad))
            self._assert_rejected(*_run(self.db, self.snap))
        snapshot = _snapshot()
        snapshot[PENDING_ID] = ["a", "b", "c"]
        self._write(json.dumps(snapshot))
        self._assert_rejected(*_run(self.db, self.snap))
        snapshot = _snapshot()
        snapshot[PENDING_ID]["updated_at"] = {"nested": SENTINEL}
        self._write(json.dumps(snapshot))
        self._assert_rejected(*_run(self.db, self.snap))

    def test_rejects_malformed_json_and_nonfinite_constants(self):
        snapshot = _snapshot()
        snapshot[PENDING_ID] = _record(SENTINEL)
        _create_db(self.db, snapshot)
        body = json.dumps(snapshot)
        field = f'"updated_at": {json.dumps(SENTINEL)}'
        cases = [("malformed", "{not json"), ("empty", ""), ("truncated", body[:-1])]
        for constant in ("NaN", "Infinity", "-Infinity"):
            cases.append((constant, body.replace(field, f'"updated_at": {constant}', 1)))
        for name, text in cases:
            with self.subTest(case=name):
                self._write(text)
                code, out, err = _run(self.db, self.snap)
                self._assert_rejected(code, out, err)
                self.assertEqual(out, "")
                self.assertEqual(err, "invalid receipt snapshot\n")

    def test_rejects_changed_value(self):
        _create_db(self.db)
        snapshot = _snapshot()
        snapshot[PENDING_ID]["service_message_id"] = SENTINEL
        self._write(json.dumps(snapshot))
        self._assert_rejected(*_run(self.db, self.snap))

    def test_rejects_missing_row(self):
        snapshot = _snapshot()
        _create_db(self.db, {k: v for k, v in snapshot.items() if k != NEW_ID})
        self._write(json.dumps(snapshot))
        self._assert_rejected(*_run(self.db, self.snap))

    def test_rejects_bad_sent_state(self):
        _create_db(self.db, states={PENDING_ID: SENTINEL})
        self._write(json.dumps(_snapshot()))
        self._assert_rejected(*_run(self.db, self.snap))

    def test_rejects_unreadable_snapshot(self):
        _create_db(self.db)
        self._assert_rejected(*_run(self.db, self.dir / "missing.json"))

    def test_rejects_unreadable_database(self):
        self._write(json.dumps(_snapshot()))
        self._assert_rejected(*_run(self.dir / "missing.sqlite", self.snap))


if __name__ == "__main__":
    unittest.main()
