#!/usr/bin/env python3
"""Synthetic regression tests for the cutover rehearsal verify gate."""

from __future__ import annotations

import contextlib
import io
import os
import runpy
import sqlite3
import sys
import tempfile
import threading
import unittest
import warnings
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rehearse_check.py"

PAPER_CASE = "case_2f6a1ea2e9fa4c0db370504a153b1e88"
PAPER_REF = "mid_511f11d50f717d563d5425f2c31c1ba5"
PENDING_ID = "pre-cutover-pending-1"
RECONCILE_ID = "pre-cutover-reconcile-1"


def _load():
    return runpy.run_path(str(SCRIPT), run_name="rehearse_check_under_test")


def _run(func, *args):
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            func(*args)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _build(path: Path, *, version: int = 3, pending_state: str = "pending",
           reconcile_state: str = "reconcile_required",
           extra_pending: int = 0, extra_reconcile: int = 0,
           extra_pending_state: str | None = None,
           extra_reconcile_state: str | None = None,
           unrelated: int = 0, real_tables: bool = True) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA user_version = %d" % version)
        conn.execute("CREATE TABLE cases (case_id TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE mail_refs (service_ref TEXT PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE operations (request_id TEXT, state TEXT)"
        )
        if real_tables:
            conn.execute("CREATE TABLE transport_addresses (id INTEGER PRIMARY KEY)")
            conn.execute("CREATE TABLE workspace_meta (key TEXT PRIMARY KEY)")
        else:
            conn.execute("CREATE VIEW transport_addresses AS SELECT 1 AS id")
            conn.execute("CREATE VIEW workspace_meta AS SELECT 1 AS key")
        conn.execute("INSERT INTO cases VALUES (?)", (PAPER_CASE,))
        conn.execute("INSERT INTO mail_refs VALUES (?)", (PAPER_REF,))
        conn.execute("INSERT INTO operations VALUES (?, ?)", (PENDING_ID, pending_state))
        conn.execute("INSERT INTO operations VALUES (?, ?)", (RECONCILE_ID, reconcile_state))
        for _ in range(extra_pending):
            conn.execute(
                "INSERT INTO operations VALUES (?, ?)",
                (PENDING_ID, extra_pending_state or pending_state),
            )
        for _ in range(extra_reconcile):
            conn.execute(
                "INSERT INTO operations VALUES (?, ?)",
                (RECONCILE_ID, extra_reconcile_state or reconcile_state),
            )
        for i in range(unrelated):
            conn.execute(
                "INSERT INTO operations VALUES (?, ?)",
                (f"unrelated-{i}", "whatever"),
            )
        conn.commit()
    finally:
        conn.close()


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.mod = _load()

    def db(self, name: str = "rehearsal.db") -> Path:
        return self.dir / name


class VersionTests(_Base):
    def test_version_success(self):
        db = self.db()
        _build(db, version=3)
        code, out, err = _run(self.mod["cmd_version"], db, "3")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "user_version 3")
        self.assertEqual(err, "")

    def test_version_mismatch_fixed_diagnostic(self):
        db = self.db()
        _build(db, version=3)
        code, out, err = _run(self.mod["cmd_version"], db, "7")
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertNotIn("7", err)
        self.assertNotIn(str(db), err)
        self.assertNotIn("Traceback", err)

    def test_version_missing_db_not_created(self):
        db = self.db("absent.db")
        code, out, err = _run(self.mod["cmd_version"], db, "3")
        self.assertNotEqual(code, 0)
        self.assertFalse(db.exists())
        self.assertEqual(out, "")
        self.assertNotIn(str(db), err)
        self.assertNotIn("Traceback", err)

    def test_version_special_filename(self):
        db = self.db("we?ird#name.db")
        _build(db, version=3)
        code, out, err = _run(self.mod["cmd_version"], db, "3")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "user_version 3")
        self.assertFalse(self.db("we").exists())

    def test_version_no_unclosed_connection_warning(self):
        db = self.db()
        _build(db, version=3)
        with warnings.catch_warnings():
            warnings.simplefilter("error", ResourceWarning)
            code, _, err = _run(self.mod["cmd_version"], db, "3")
        self.assertEqual(code, 0, err)


class AfterVerifyTests(_Base):
    def test_after_verify_success(self):
        db = self.db()
        _build(db)
        code, out, err = _run(self.mod["cmd_after_verify"], db)
        self.assertEqual(code, 0, err)
        self.assertIn("verify preserved", out)
        self.assertEqual(err, "")

    def test_after_verify_wrong_version(self):
        db = self.db()
        _build(db, version=2)
        code, out, err = _run(self.mod["cmd_after_verify"], db)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertNotIn("2", err)
        self.assertNotIn(str(db), err)

    def test_after_verify_non_real_tables(self):
        db = self.db()
        _build(db, real_tables=False)
        code, out, err = _run(self.mod["cmd_after_verify"], db)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertNotIn("Traceback", err)

    def test_after_verify_missing_db_not_created(self):
        db = self.db("missing.db")
        code, out, err = _run(self.mod["cmd_after_verify"], db)
        self.assertNotEqual(code, 0)
        self.assertFalse(db.exists())
        self.assertEqual(out, "")
        self.assertNotIn(str(db), err)

    def test_after_verify_special_filename(self):
        db = self.db("odd?name#here.db")
        _build(db)
        code, out, err = _run(self.mod["cmd_after_verify"], db)
        self.assertEqual(code, 0, err)
        self.assertIn("verify preserved", out)
        self.assertFalse(self.db("odd").exists())

    def test_after_verify_no_unclosed_connection_warning(self):
        db = self.db()
        _build(db)
        with warnings.catch_warnings():
            warnings.simplefilter("error", ResourceWarning)
            code, _, err = _run(self.mod["cmd_after_verify"], db)
        self.assertEqual(code, 0, err)


class DuplicateSeedTests(_Base):
    def test_duplicate_same_value_rejected(self):
        db = self.db()
        _build(db, extra_pending=1)
        code, out, err = _run(self.mod["cmd_after_verify"], db)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertNotIn(PENDING_ID, err)
        self.assertNotIn(str(db), err)

    def test_duplicate_conflicting_value_rejected(self):
        db = self.db()
        _build(db, extra_reconcile=1, extra_reconcile_state="pending")
        code, out, err = _run(self.mod["cmd_after_verify"], db)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertNotIn(RECONCILE_ID, err)
        self.assertNotIn("pending", err)

    def test_unrelated_rows_allowed(self):
        db = self.db()
        _build(db, unrelated=3)
        code, out, err = _run(self.mod["cmd_after_verify"], db)
        self.assertEqual(code, 0, err)
        self.assertIn("verify preserved", out)


class ConcurrentWriterTests(_Base):
    def test_read_view_consistent_and_next_call_observes_commit(self):
        db = self.db()
        _build(db)
        writer = sqlite3.connect(str(db), isolation_level=None)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.close()

        reader = sqlite3.connect(str(db), isolation_level=None)
        reader.execute("BEGIN")
        first = reader.execute(
            "SELECT COUNT(*) FROM operations WHERE request_id = ?",
            (PENDING_ID,),
        ).fetchone()[0]
        self.assertEqual(first, 1)

        committed = threading.Event()

        def commit_duplicate():
            w = sqlite3.connect(str(db), isolation_level=None)
            try:
                w.execute("BEGIN IMMEDIATE")
                w.execute(
                    "INSERT INTO operations VALUES (?, ?)",
                    (PENDING_ID, "pending"),
                )
                w.execute("COMMIT")
            finally:
                w.close()
            committed.set()

        t = threading.Thread(target=commit_duplicate)
        t.start()
        self.assertTrue(committed.wait(timeout=5))
        t.join(timeout=5)

        during = reader.execute(
            "SELECT COUNT(*) FROM operations WHERE request_id = ?",
            (PENDING_ID,),
        ).fetchone()[0]
        self.assertEqual(during, 1)
        reader.execute("COMMIT")
        reader.close()

        code, out, err = _run(self.mod["cmd_after_verify"], db)
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")
        self.assertNotIn(str(db), err)


if __name__ == "__main__":
    unittest.main()
