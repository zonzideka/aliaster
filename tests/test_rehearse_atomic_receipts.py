import io
import json
import os
import resource
import runpy
import signal
import sqlite3
import stat
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rehearse_check.py"
PATH_SENTINEL = "private-path-sentinel"
RECEIPT_SENTINEL = "private-receipt-sentinel"
DIAGNOSTIC = "could not snapshot all three operations\n"
FIELDS = ("service_message_id", "service_thread_id", "updated_at")


class AtomicReceiptTests(unittest.TestCase):
    def setUp(self):
        commands = runpy.run_path(str(SCRIPT))
        self.snapshot = commands["cmd_snapshot_receipts"]
        self.unchanged = commands["cmd_unchanged"]
        self.request_ids = tuple(
            commands[name] for name in ("PENDING_ID", "RECONCILE_ID", "NEW_ID")
        )
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = self.root / f"{PATH_SENTINEL} rehearsal ? # %2F.sqlite"
        self.dest = self.root / f"{PATH_SENTINEL} snapshot.json"
        self.rows = [
            (request_id, f"{RECEIPT_SENTINEL}-{index}", None, "synthetic-time", "sent")
            for index, request_id in enumerate(self.request_ids)
        ]
        self.rows.append(("extra-request", b"ignored", None, None, "pending"))
        self.expected = {
            row[0]: dict(zip(FIELDS, row[1:4])) for row in self.rows[:3]
        }
        self.old_bytes = json.dumps(self.expected).encode("utf-8") + b"\n"
        self.dest.write_bytes(self.old_bytes)
        self.dest.chmod(0o644)
        with closing(sqlite3.connect(self.db)) as conn:
            # No affinity or unique constraint, so malformed rows reach the reader.
            conn.execute(
                "CREATE TABLE operations (request_id, service_message_id, "
                "service_thread_id, updated_at, state)"
            )
            conn.executemany("INSERT INTO operations VALUES (?, ?, ?, ?, ?)", self.rows)
            conn.commit()

    def assert_snapshot_failure(self, dest=None, database=None):
        dest = self.dest if dest is None else dest
        database = self.db if database is None else database
        database_exists = database.exists()
        database_before = database.read_bytes() if database_exists else None
        entries_before = set(self.root.iterdir())
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                self.snapshot(database, dest)
        self.assertEqual(raised.exception.code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), DIAGNOSTIC)
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertNotIn(PATH_SENTINEL, stderr.getvalue())
        self.assertNotIn(RECEIPT_SENTINEL, stderr.getvalue())
        self.assertEqual(self.dest.read_bytes(), self.old_bytes)
        if database_exists:
            self.assertEqual(database.read_bytes(), database_before)
        else:
            self.assertFalse(database.exists())
        self.assertEqual(set(self.root.iterdir()), entries_before)

    def test_read_only_snapshot_is_private_and_works_with_unchanged(self):
        statements = []
        real_connect = sqlite3.connect

        def traced_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            conn.set_trace_callback(statements.append)
            return conn

        database_before = self.db.read_bytes()
        entries_before = set(self.root.iterdir())
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            with patch("sqlite3.connect", side_effect=traced_connect) as connect:
                self.snapshot(self.db, self.dest)
            self.unchanged(self.db, self.dest)

        connect.assert_called_once()
        args, kwargs = connect.call_args
        self.assertIs(kwargs.get("uri"), True)
        uri = urlsplit(args[0] if args else kwargs["database"])
        self.assertEqual(uri.scheme, "file")
        self.assertEqual(uri.fragment, "")
        self.assertEqual(parse_qs(uri.query).get("mode"), ["ro"])
        for escaped in ("%20", "%3F", "%23", "%25"):
            self.assertIn(escaped, uri.path.upper())
        self.assertEqual(len(statements), 1)
        self.assertTrue(statements[0].lstrip().upper().startswith("SELECT"))
        self.assertEqual(json.loads(self.dest.read_text(encoding="utf-8")), self.expected)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o600)
        self.assertEqual(
            stdout.getvalue(),
            f"snapshotted service ids {self.dest}\n"
            "python replay left service ids unchanged\n",
        )
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(self.db.read_bytes(), database_before)
        self.assertEqual(set(self.root.iterdir()), entries_before)

    def test_rejects_invalid_rows(self):
        cases = (
            ("missing", self.rows[1:]),
            ("duplicate", self.rows + [self.rows[0]]),
            ("wrong state", [self.rows[0][:4] + ("pending",)] + self.rows[1:]),
            ("integer message ID", [(self.rows[0][0], 7, *self.rows[0][2:])] + self.rows[1:]),
            ("real thread ID", [self.rows[0][:2] + (1.5,) + self.rows[0][3:]] + self.rows[1:]),
            ("blob timestamp", [self.rows[0][:3] + (b"invalid", "sent")] + self.rows[1:]),
            ("bytes request ID", [(b"bytes-request", *self.rows[0][1:])] + self.rows[1:]),
            ("null request ID", [(None, *self.rows[0][1:])] + self.rows[1:]),
        )
        for name, rows in cases:
            with self.subTest(name=name):
                with closing(sqlite3.connect(self.db)) as conn:
                    conn.execute("DELETE FROM operations")
                    conn.executemany("INSERT INTO operations VALUES (?, ?, ?, ?, ?)", rows)
                    conn.commit()
                self.assert_snapshot_failure()

    def test_rejects_missing_table(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("DROP TABLE operations")
            conn.commit()
        self.assert_snapshot_failure()

    def test_rejects_invalid_database(self):
        self.db.write_bytes(b"synthetic invalid database")
        self.assert_snapshot_failure()

    def test_rejects_destination_with_missing_parent(self):
        self.assert_snapshot_failure(self.root / f"{PATH_SENTINEL}-missing" / "snapshot.json")

    def test_rejects_destination_directory(self):
        directory = self.root / f"{PATH_SENTINEL}-directory"
        directory.mkdir()
        self.assert_snapshot_failure(directory)

    def test_rejects_dangling_symlink_to_database(self):
        absent = self.root / f"{PATH_SENTINEL}-absent.sqlite"
        dangling = self.root / f"{PATH_SENTINEL}-dangling"
        dangling.symlink_to(absent)
        self.assertFalse(absent.exists())
        entries_before = set(self.root.iterdir())
        self.assert_snapshot_failure(dangling, database=absent)
        self.assertTrue(dangling.is_symlink())
        self.assertFalse(dangling.exists())
        self.assertFalse(absent.exists())
        self.assertEqual(set(self.root.iterdir()), entries_before)

    def test_rejects_dangling_symlink_to_database_via_symlinked_parent(self):
        absent_name = f"{PATH_SENTINEL}-absent.sqlite"
        parent = self.root / f"{PATH_SENTINEL}-alias-parent"
        parent.symlink_to(self.root, target_is_directory=True)
        dangling = self.root / f"{PATH_SENTINEL}-dangling-alias"
        dangling.symlink_to(parent / absent_name)
        absent = self.root / absent_name
        self.assertFalse(absent.exists())
        entries_before = set(self.root.iterdir())
        self.assert_snapshot_failure(dangling, database=parent / absent_name)
        self.assertTrue(dangling.is_symlink())
        self.assertFalse(dangling.exists())
        self.assertFalse(absent.exists())
        self.assertEqual(set(self.root.iterdir()), entries_before)

    def test_rejects_symlinked_parent_alias_to_database(self):
        parent = self.root / f"{PATH_SENTINEL}-parent"
        parent.symlink_to(self.root, target_is_directory=True)
        self.assert_snapshot_failure(parent / self.db.name)

    def test_short_write_preserves_snapshot(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute(
                "UPDATE operations SET service_message_id = ? WHERE request_id = ?",
                (RECEIPT_SENTINEL * 1024, self.request_ids[0]),
            )
            conn.commit()

        # Force a partial write followed by a file-size error regardless of buffering.
        limits = resource.getrlimit(resource.RLIMIT_FSIZE)
        previous_handler = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (64, limits[1]))
            try:
                self.assert_snapshot_failure()
            finally:
                resource.setrlimit(resource.RLIMIT_FSIZE, limits)
        finally:
            signal.signal(signal.SIGXFSZ, previous_handler)

    def test_sync_and_replace_failures_preserve_snapshot(self):
        for target, error in (("os.fsync", OSError), ("os.replace", InterruptedError)):
            with self.subTest(target=target):
                created = []
                real_replace = os.replace
                failure = error(f"{self.dest} {RECEIPT_SENTINEL}")

                def record_replace(src, dst):
                    self.assertTrue(Path(src).is_file())
                    created.append(Path(src))
                    if target == "os.replace":
                        raise failure
                    return real_replace(src, dst)

                entries_before = set(self.root.iterdir())
                with patch("os.replace", side_effect=record_replace) as replace:
                    if target == "os.replace":
                        self.assert_snapshot_failure()
                        replace.assert_called_once()
                    else:
                        with patch("os.fsync", side_effect=failure) as sync:
                            self.assert_snapshot_failure()
                        sync.assert_called_once()
                        replace.assert_not_called()
                self.assertEqual(set(self.root.iterdir()), entries_before)
                if target == "os.replace":
                    self.assertEqual(len(created), 1)
                    self.assertFalse(created[0].exists())
                else:
                    self.assertEqual(created, [])

    def test_read_only_destination_directory_preserves_snapshot(self):
        directory = self.root / f"{PATH_SENTINEL}-readonly"
        directory.mkdir()
        dest = directory / "snapshot.json"
        dest.write_bytes(self.old_bytes)
        dest.chmod(0o644)
        entries_before = set(directory.iterdir())
        with patch("tempfile.NamedTemporaryFile", side_effect=PermissionError):
            self.assert_snapshot_failure(dest)
        self.assertEqual(set(directory.iterdir()), entries_before)
        self.assertEqual(dest.read_bytes(), self.old_bytes)

    def test_temp_file_is_private_before_replace(self):
        real_replace = os.replace
        modes = []

        def inspect_replace(src, dst):
            modes.append(stat.S_IMODE(Path(src).stat().st_mode))
            return real_replace(src, dst)

        with patch("os.replace", side_effect=inspect_replace):
            self.snapshot(self.db, self.dest)
        self.assertEqual(modes, [0o600])

    def test_successful_snapshot_stays_private_under_restrictive_umask(self):
        previous = os.umask(0o777)
        try:
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.snapshot(self.db, self.dest)
            self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o600)
            self.assertEqual(json.loads(self.dest.read_text(encoding="utf-8")), self.expected)
            self.assertEqual(stdout.getvalue(), f"snapshotted service ids {self.dest}\n")
            self.assertEqual(stderr.getvalue(), "")
            self.assertNotIn("Traceback", stdout.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())
            self.assertEqual(set(self.root.iterdir()), {self.db, self.dest})
        finally:
            os.umask(previous)

    def test_rejects_database_and_its_aliases_as_output(self):
        symlink = self.root / "database-symlink"
        symlink.symlink_to(self.db)
        hardlink = self.root / "database-hardlink"
        os.link(self.db, hardlink)
        nested = self.root / "nested"
        nested.mkdir()
        relative = Path(os.path.relpath(nested, Path.cwd())) / ".." / self.db.name
        for dest in (self.db, relative, symlink, hardlink):
            with self.subTest(dest=dest):
                self.assert_snapshot_failure(dest)
                self.assertTrue(dest.samefile(self.db))
        self.assertTrue(symlink.is_symlink())

    def test_replaces_symlink_to_a_different_file(self):
        target = self.root / f"{PATH_SENTINEL}-other-target"
        original = b"untouched-target\n"
        target.write_bytes(original)
        link = self.root / f"{PATH_SENTINEL}-other-link"
        link.symlink_to(target)
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.snapshot(self.db, link)
        self.assertEqual(target.read_bytes(), original)
        self.assertFalse(link.is_symlink())
        self.assertEqual(json.loads(link.read_text(encoding="utf-8")), self.expected)
        self.assertEqual(stdout.getvalue(), f"snapshotted service ids {link}\n")
        self.assertEqual(stderr.getvalue(), "")
        self.assertNotIn("Traceback", stdout.getvalue() + stderr.getvalue())

    def test_connect_operational_error_prints_fixed_diagnostic(self):
        with patch("sqlite3.connect", side_effect=sqlite3.OperationalError(PATH_SENTINEL)):
            self.assert_snapshot_failure()

    def test_readonly_connection_rejects_writes_without_sidecars(self):
        real_connect = sqlite3.connect
        database_before = self.db.read_bytes()

        def traced_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("UPDATE operations SET state = 'pending'")
            return conn

        with patch("sqlite3.connect", side_effect=traced_connect):
            self.snapshot(self.db, self.dest)
        self.assertEqual(self.db.read_bytes(), database_before)
        for suffix in ("-journal", "-wal", "-shm"):
            self.assertFalse(Path(f"{self.db}{suffix}").exists())

    def test_failure_after_replace_keeps_new_snapshot(self):
        real_replace = os.replace
        created = []

        def replace_then_fail(src, dst):
            created.append(Path(src))
            real_replace(src, dst)
            raise OSError(f"{PATH_SENTINEL} {RECEIPT_SENTINEL}")

        entries_before = set(self.root.iterdir())
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            with patch("os.replace", side_effect=replace_then_fail):
                with self.assertRaises(SystemExit) as raised:
                    self.snapshot(self.db, self.dest)
        self.assertEqual(raised.exception.code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), DIAGNOSTIC)
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertEqual(json.loads(self.dest.read_text(encoding="utf-8")), self.expected)
        self.assertEqual(created, [created[0]])
        self.assertFalse(created[0].exists())
        self.assertEqual(set(self.root.iterdir()), entries_before)
