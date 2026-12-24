import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts import rehearse_check as rc


class HandoffRiskTests(unittest.TestCase):
    @staticmethod
    def payload(left, right, limit):
        return {"left": {"switches": left}, "right": {"switches": right}, "limit": limit}

    def invoke(self, *args, exit_code=None):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.object(rc.sys, "argv", ["rehearse_check.py", *args]):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                if exit_code is None:
                    self.assertIsNone(rc.main())
                else:
                    with self.assertRaises(SystemExit) as raised:
                        rc.main()
                    self.assertEqual(raised.exception.code, exit_code)
        self.assertEqual(stderr.getvalue(), "")
        return stdout.getvalue()

    def run_json(self, *args):
        stdout = self.invoke(*args)
        self.assertEqual(stdout.count("\n"), 1)
        self.assertTrue(stdout.endswith("\n"))
        return json.loads(stdout)

    def assert_risk(self, raw, *, score, blocked, margin, dominant):
        result = self.run_json("--handoff-risk", raw)
        self.assertEqual(
            result,
            {"score": score, "blocked": blocked, "margin": margin, "dominant": dominant},
        )
        for value in result.values():
            self.assertIs(type(value), int)

    def test_calculation_boundaries(self):
        for left, right, limit, expected in (
            (0, 0, 0, (0, 0, 0, 0)),
            (5, 3, 3, (3, 0, 0, 1)),
            (3, 5, 2, (3, 1, -1, 2)),
            (4, 4, 1, (4, 1, -3, 0)),
            (0, 5, 2, (0, 0, 2, 2)),
            (2**130, 2**130 + 1, 2**130 + 4, (2**130, 0, 4, 2)),
        ):
            with self.subTest(left=left, right=right, limit=limit):
                score, blocked, margin, dominant = expected
                self.assert_risk(
                    json.dumps(self.payload(left, right, limit)),
                    score=score, blocked=blocked, margin=margin, dominant=dominant,
                )

    def test_ignored_fields_accept_oversized_integers(self):
        extra = "9" * 5000
        raw = (
            '{"left":{"switches":4,"extra":' + extra
            + '},"right":{"switches":2,"extra":-' + extra
            + '},"limit":1,"extra":["synthetic-marker",{"nested":' + extra + '}]}'
        )
        self.assert_risk(raw, score=2, blocked=1, margin=-1, dominant=1)

    def test_oversized_counts_and_output(self):
        digits = "1" + "0" * 5000
        raw = (
            '{"left":{"switches":' + digits + '},"right":{"switches":'
            + digits + '},"limit":0}'
        )
        stdout = self.invoke("--handoff-risk", raw)
        self.assertEqual(stdout.count("\n"), 1)
        self.assertTrue(stdout.endswith("\n"))
        # Read the output tokens without relying on the interpreter's digit cap.
        self.assertEqual(
            json.loads(stdout, parse_int=lambda token: (token,)),
            {"score": (digits,), "blocked": ("1",), "margin": ("-" + digits,),
             "dominant": ("0",)},
        )

    def test_invalid_argument_count_and_json(self):
        valid = json.dumps(self.payload(1, 1, 0))
        for args in (
            (), (valid, "--detail"), (valid, "synthetic-marker"),
            ("",), ("{",), (valid + " {}",), ('{"extra":"synthetic-marker",}',),
        ):
            with self.subTest(args=args):
                self.assertEqual(
                    self.invoke("--handoff-risk", *args, exit_code=2),
                    '{"error":"invalid"}\n',
                )

    def test_nonstandard_constants_rejected_even_in_ignored_fields(self):
        for token in ("NaN", "Infinity", "-Infinity"):
            for raw in (
                '{"left":{"switches":1},"right":{"switches":1},"limit":' + token + '}',
                '{"left":{"switches":1,"extra":[' + token
                + ']},"right":{"switches":1},"limit":0}',
            ):
                with self.subTest(raw=raw):
                    self.assertEqual(
                        self.invoke("--handoff-risk", raw, exit_code=2),
                        '{"error":"invalid"}\n',
                    )

    def test_invalid_structure_and_counts(self):
        valid = self.payload(1, 1, 0)
        invalid = [None, [], True, 0, "synthetic-marker"]
        for field in valid:
            invalid.append({key: value for key, value in valid.items() if key != field})
        for side in ("left", "right"):
            for value in (None, [], {}, False, 1, "synthetic-marker"):
                invalid.append({**valid, side: value})
        for count in (True, False, 1.0, -1, None, "1", [], {}):
            invalid.extend((
                self.payload(count, 1, 0),
                self.payload(1, count, 0),
                self.payload(1, 1, count),
            ))
        for value in invalid:
            with self.subTest(value=value):
                self.assertEqual(
                    self.invoke("--handoff-risk", json.dumps(value), exit_code=2),
                    '{"error":"invalid"}\n',
                )

    def test_upstream_outputs_feed_risk_in_both_modes(self):
        cases = [
            {"case_id": case_id, "agent": agent}
            for case_id, agent in (("a", "p"), ("b", "q"), ("a", "p"),
                                   ("a", "q"), ("a", "p"))
        ]
        identities = [{"identity_id": "b", "agent": agent} for agent in ("q", "p", "p")]
        for tail in ((), ("--detail",)):
            with self.subTest(detail=bool(tail)):
                left = self.run_json("--case-handoff", json.dumps(cases), *tail)
                right = self.run_json("--identity-handoff", json.dumps(identities), *tail)
                expected_left = {"groups": 2, "switches": 2, "repeats": 1, "unstable": 1}
                expected_right = {"groups": 1, "switches": 1, "repeats": 1, "unstable": 0}
                if tail:
                    expected_left["relapses"] = 1
                    expected_right["relapses"] = 0
                self.assertEqual(left, expected_left)
                self.assertEqual(right, expected_right)
                self.assert_risk(
                    json.dumps({"left": left, "right": right, "limit": 0}),
                    score=1, blocked=1, margin=-1, dominant=1,
                )

    def test_upstream_cli_outputs_feed_risk(self):
        script = Path(rc.__file__).resolve()
        cases = [{"case_id": "case-a", "agent": agent} for agent in ("p", "q", "r")]
        identities = [
            {"identity_id": "identity-a", "agent": agent}
            for agent in ("q", "p", "q", "r")
        ]

        def run_cli(mode, payload, *flags):
            completed = subprocess.run(
                [sys.executable, str(script), mode, json.dumps(payload), *flags],
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stderr, "")
            self.assertEqual(completed.stdout.count("\n"), 1)
            self.assertTrue(completed.stdout.endswith("\n"))
            result = json.loads(completed.stdout)
            self.assertIsInstance(result, dict)
            for value in result.values():
                self.assertIs(type(value), int)
            return result

        for flags in ((), ("--detail",)):
            with self.subTest(flags=flags):
                left = run_cli("--case-handoff", cases, *flags)
                right = run_cli("--identity-handoff", identities, *flags)
                expected_left = {"groups": 1, "switches": 2, "repeats": 0, "unstable": 1}
                expected_right = {"groups": 1, "switches": 3, "repeats": 0, "unstable": 1}
                if flags:
                    expected_left["relapses"] = 0
                    expected_right["relapses"] = 1
                self.assertEqual(left, expected_left)
                self.assertEqual(right, expected_right)
                self.assertEqual(
                    run_cli("--handoff-risk", {"left": left, "right": right, "limit": 1}),
                    {"score": 2, "blocked": 1, "margin": -1, "dominant": 2},
                )

    def test_legacy_dispatch(self):
        source, snapshot = Path("synthetic.db"), Path("synthetic.json")
        for command, handler, args, expected in (
            ("version", "cmd_version", (str(source), "v1"), (source, "v1")),
            ("after-verify", "cmd_after_verify", (str(source),), (source,)),
            ("after-send", "cmd_after_send", (str(source),), (source,)),
            ("snapshot-receipts", "cmd_snapshot_receipts", (str(source), str(snapshot)),
             (source, snapshot)),
            ("unchanged", "cmd_unchanged", (str(source), str(snapshot)), (source, snapshot)),
            ("after-rollback", "cmd_after_rollback", (str(source),), (source,)),
            ("cursor", "cmd_cursor", (str(source), "--handoff-risk"),
             (source, "--handoff-risk")),
        ):
            with self.subTest(command=command), patch.object(rc, handler, create=True) as call:
                self.assertEqual(self.invoke(command, *args), "")
                call.assert_called_once_with(*expected)

    def test_legacy_usage_and_unknown_dispatch(self):
        for args, message in (
            ((), "usage: scripts/rehearse_check.py <command> ..."),
            (("synthetic-unknown", "--handoff-risk", "{}"), "unknown check synthetic-unknown"),
        ):
            with self.subTest(args=args), patch.object(rc, "_die", create=True) as die:
                die.side_effect = SystemExit(2)
                self.assertEqual(self.invoke(*args, exit_code=2), "")
                die.assert_called_once_with(message)
