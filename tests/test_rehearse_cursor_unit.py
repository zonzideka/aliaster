"""Stdlib unittest coverage for the cursor rehearsal check."""

from __future__ import annotations

import importlib.util
import inspect
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rehearse_check.py"
COMMAND = "/synthetic/workspace/.venv/bin/aliaster"
REJECT_STDERR = "invalid cursor configuration\n"
SUCCESS_STDOUT = "restored cursor mcp command\n"


def _load_module():
    spec = importlib.util.spec_from_file_location("rehearse_check_cursor_unit", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load rehearse_check")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = _load_module()


def _run_cursor(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "cursor", *args],
        capture_output=True,
        text=True,
        check=False,
    )


class _Unreadable:
    def is_file(self) -> bool:
        return True

    def read_text(self, encoding: str = "utf-8") -> str:
        raise OSError("synthetic read failure")


class CursorCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _write(self, text: str, name: str = "cursor.json") -> Path:
        path = self.tmp / name
        path.write_text(text, encoding="utf-8")
        return path

    def _valid(self, command: str = COMMAND, server_extra: dict | None = None) -> str:
        server = {"command": command, "args": ["--synthetic"]}
        if server_extra:
            server.update(server_extra)
        return json.dumps(
            {
                "unrelated": {"enabled": True, "note": "synthetic"},
                "mcpServers": {"aliaster-bot": server},
            }
        )

    def _assert_rejected(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, REJECT_STDERR)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("IndexError", result.stderr)
        self.assertNotIn(str(self.tmp), result.stderr)

    def _reject_text(self, text: str, command: str = COMMAND) -> None:
        path = self._write(text)
        self._assert_rejected(_run_cursor(str(path), command))

    def _call(self, path: object, command: str) -> tuple[object, str, str]:
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                MODULE.cmd_cursor(path, command)  # type: ignore[arg-type]
            except SystemExit as exc:
                return exc.code, stdout.getvalue(), stderr.getvalue()
        return 0, stdout.getvalue(), stderr.getvalue()

    def _assert_direct_rejected(self, path: object, command: str) -> None:
        code, stdout, stderr = self._call(path, command)
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, REJECT_STDERR)
        self.assertNotIn(str(self.tmp), stderr)

    def test_cmd_cursor_signature(self) -> None:
        self.assertEqual(list(inspect.signature(MODULE.cmd_cursor).parameters), ["path", "command"])

    def test_accepts_exact_command_and_unrelated_config(self) -> None:
        path = self._write(self._valid())
        result = _run_cursor(str(path), COMMAND)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, SUCCESS_STDOUT)
        self.assertEqual(result.stderr, "")

        code, stdout, stderr = self._call(path, COMMAND)
        self.assertEqual(code, 0)
        self.assertEqual(stdout, SUCCESS_STDOUT)
        self.assertEqual(stderr, "")

    def test_accepts_single_escaped_command_key(self) -> None:
        text = (
            '{"unrelated": {"ok": true}, '
            '"mcpServers": {"aliaster-bot": {"\\u0063ommand": "'
            + COMMAND
            + '"}}}'
        )
        path = self._write(text)
        result = _run_cursor(str(path), COMMAND)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, SUCCESS_STDOUT)
        self.assertEqual(result.stderr, "")

    def test_rejects_duplicate_command_key(self) -> None:
        text = (
            '{"mcpServers": {"aliaster-bot": {'
            '"command": "/synthetic/other", '
            f'"command": "{COMMAND}"'
            '}}, "unrelated": {"enabled": true}}'
        )
        self._reject_text(text)
        self._assert_direct_rejected(self._write(text, "direct.json"), COMMAND)

    def test_rejects_escaped_equivalent_duplicate_key(self) -> None:
        text = (
            '{"mcpServers": {"aliaster-bot": {'
            f'"command": "{COMMAND}", '
            f'"\\u0063ommand": "{COMMAND}"'
            "}}}"
        )
        self._reject_text(text)

    def test_rejects_duplicate_key_at_other_layers(self) -> None:
        text = (
            '{"extra": {"a": 1, "a": 2}, '
            '"mcpServers": {"aliaster-bot": {'
            f'"command": "{COMMAND}"'
            "}}}"
        )
        self._reject_text(text)
        text = (
            '{"mcpServers": {"aliaster-bot": {'
            f'"command": "{COMMAND}"'
            '}}, "mcpServers": {"aliaster-bot": {'
            f'"command": "{COMMAND}"'
            '}}}'
        )
        self._reject_text(text)
        text = (
            '{"notes": {"\\u0061": 1, "a": 2}, '
            '"mcpServers": {"aliaster-bot": {'
            f'"command": "{COMMAND}"'
            "}}}"
        )
        self._reject_text(text)

    def test_rejects_nonstandard_constants(self) -> None:
        body = f'{{"command": "{COMMAND}", "n": '
        tail = "}}}"
        prefix = '{"mcpServers": {"aliaster-bot": '
        self._reject_text(prefix + body + "NaN" + tail)
        self._reject_text(prefix + body + "Infinity" + tail)
        self._reject_text(prefix + body + "-Infinity" + tail)
        self._reject_text(
            '{"flags": [1, NaN], "mcpServers": {"aliaster-bot": {'
            f'"command": "{COMMAND}"'
            "}}}"
        )

    def test_rejects_invalid_utf8_and_deep_nesting(self) -> None:
        path = self.tmp / "bad.json"
        path.write_bytes(b'{"mcpServers": {"aliaster-bot": {"command": "\xff"}}}')
        self._assert_rejected(_run_cursor(str(path), COMMAND))

        bom = self.tmp / "bom.json"
        bom.write_bytes(b"\xef\xbb\xbf" + self._valid().encode("utf-8"))
        self._assert_rejected(_run_cursor(str(bom), COMMAND))

        nested = "[" * 4000 + "1" + "]" * 4000
        text = (
            '{"mcpServers": {"aliaster-bot": {'
            f'"command": "{COMMAND}", "blob": {nested}'
            "}}}"
        )
        self._reject_text(text)

    def test_rejects_missing_nonregular_and_read_failure(self) -> None:
        missing = self.tmp / "missing.json"
        self._assert_rejected(_run_cursor(str(missing), COMMAND))
        self._assert_direct_rejected(missing, COMMAND)

        self._assert_rejected(_run_cursor(str(self.tmp), COMMAND))
        self._assert_direct_rejected(self.tmp, COMMAND)

        self._assert_direct_rejected(_Unreadable(), COMMAND)

    def test_rejects_wrong_types_and_path_structure(self) -> None:
        cases = [
            "null",
            "[]",
            "{}",
            '{"mcpServers": []}',
            '{"mcpServers": {"aliaster-bot": []}}',
            '{"mcpServers": {"other": {"command": "'
            + COMMAND
            + '"}}}',
            json.dumps({"mcpServers": {"aliaster-bot": {"command": 1}}}),
            json.dumps({"mcpServers": {"aliaster-bot": {"command": None}}}),
            json.dumps({"mcpServers": {"aliaster-bot": {"cmd": COMMAND}}}),
            json.dumps({"mcpServers": {"aliaster-bot": COMMAND}}),
        ]
        for text in cases:
            self._reject_text(text)

    def test_rejects_arity_blank_and_nonexact_command(self) -> None:
        path = self._write(self._valid())
        self._assert_rejected(_run_cursor())
        self._assert_rejected(_run_cursor(str(path)))
        self._assert_rejected(_run_cursor(str(path), COMMAND, "extra"))

        self._reject_text(self._valid(command=""), "")
        self._reject_text(self._valid(command="   "), "   ")
        self._reject_text(self._valid(command="\t"), "\t")
        self._reject_text(self._valid(), "")
        self._reject_text(self._valid(), " " + COMMAND)
        self._reject_text(self._valid(), COMMAND + " ")
        self._reject_text(self._valid(), COMMAND + "/extra")
        self._reject_text(self._valid(), COMMAND[:-1])
        self._reject_text(self._valid(command=COMMAND + " "), COMMAND)


if __name__ == "__main__":
    unittest.main()
