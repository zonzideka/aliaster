import json, sys, io, contextlib, unittest
from unittest.mock import patch
from scripts import rehearse_check as rc

def run(mode, operands):
    out, err = io.StringIO(), io.StringIO()
    with patch.object(sys, "argv", ["prog", mode] + operands), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            ret = rc.main()
        except SystemExit as ex:
            return ex.code, None, out.getvalue(), err.getvalue()
    return None, ret, out.getvalue(), err.getvalue()

class CaseHandoffTests(unittest.TestCase):
    def ok(self, operands, expected):
        code, ret, out, err = run("--case-handoff", operands)
        self.assertIsNone(code)
        self.assertIsNone(ret)
        self.assertEqual(err, "")
        self.assertEqual(out, out.strip() + "\n")
        got = json.loads(out)
        self.assertEqual(got, expected)
        for v in got.values():
            self.assertTrue(isinstance(v, int) and not isinstance(v, bool))
        joined = " ".join(operands)
        if "case_id" in joined:
            self.assertNotIn(joined, out)

    def bad(self, operands):
        code, ret, out, err = run("--case-handoff", operands)
        self.assertEqual(code, 2)
        self.assertIsNone(ret)
        self.assertEqual(err, "")
        self.assertEqual(out, out.strip() + "\n")
        self.assertEqual(json.loads(out), {"error": "invalid"})
        self.assertNotIn("case_id", out)

    def test_base(self):
        rows = [
            ("[]", {"groups": 0, "switches": 0, "repeats": 0, "unstable": 0}),
            ('[{"case_id":"c","agent":"A"}]', {"groups": 1, "switches": 0, "repeats": 0, "unstable": 0}),
            ('[{"case_id":"c","agent":"A"},{"case_id":"c","agent":"B"}]', {"groups": 1, "switches": 1, "repeats": 0, "unstable": 0}),
            ('[{"case_id":"c","agent":"A"},{"case_id":"c","agent":"A"},{"case_id":"c","agent":"A"}]', {"groups": 1, "switches": 0, "repeats": 2, "unstable": 0}),
            ('[{"case_id":"c","agent":"A"},{"case_id":"c","agent":"B"},{"case_id":"c","agent":"C"}]', {"groups": 1, "switches": 2, "repeats": 0, "unstable": 1}),
            ('[{"case_id":"c","agent":"A"},{"case_id":"c","agent":"B"},{"case_id":"c","agent":"A"},{"case_id":"c","agent":"A"}]', {"groups": 1, "switches": 2, "repeats": 1, "unstable": 1}),
            ('[{"case_id":"c1","agent":"A","n":1},{"case_id":"c2","agent":"X"},{"case_id":"c1","agent":"B"},{"case_id":"c2","agent":"X"},{"case_id":"c1","agent":"A"}]', {"groups": 2, "switches": 2, "repeats": 1, "unstable": 1}),
            ('[{"case_id":"c","agent":"a"},{"case_id":"C","agent":"a"}]', {"groups": 2, "switches": 0, "repeats": 0, "unstable": 0}),
            ('[{"case_id":"c","agent":"A"},{"case_id":"c ","agent":"A"},{"case_id":"c","agent":"A "}]', {"groups": 2, "switches": 1, "repeats": 0, "unstable": 0}),
            ('[{"case_id":"c1","agent":"A"},{"case_id":"c2","agent":"Q"},{"case_id":"c1","agent":"B"},{"case_id":"c2","agent":"Q"},{"case_id":"c1","agent":"A"},{"case_id":"c2","agent":"R"},{"case_id":"c2","agent":"Q"}]', {"groups": 2, "switches": 4, "repeats": 1, "unstable": 2}),
        ]
        for raw, exp in rows:
            self.ok([raw], exp)

    def test_detail(self):
        rows = [
            ('[{"case_id":"c","agent":"A"},{"case_id":"c","agent":"B"},{"case_id":"c","agent":"A"}]', {"groups": 1, "switches": 2, "repeats": 0, "unstable": 1, "relapses": 1}),
            ('[{"case_id":"c","agent":"A"},{"case_id":"c","agent":"B"},{"case_id":"c","agent":"A"},{"case_id":"c","agent":"A"}]', {"groups": 1, "switches": 2, "repeats": 1, "unstable": 1, "relapses": 1}),
            ('[{"case_id":"c","agent":"A"},{"case_id":"c","agent":"B"},{"case_id":"c","agent":"A"},{"case_id":"c","agent":"B"}]', {"groups": 1, "switches": 3, "repeats": 0, "unstable": 1, "relapses": 2}),
            ("[]", {"groups": 0, "switches": 0, "repeats": 0, "unstable": 0, "relapses": 0}),
            ('[{"case_id":"c","agent":"A"},{"case_id":"c","agent":"B"},{"case_id":"c","agent":"A"},{"case_id":"c","agent":"B"},{"case_id":"c","agent":"A"}]', {"groups": 1, "switches": 4, "repeats": 0, "unstable": 1, "relapses": 3}),
            ('[{"case_id":"c1","agent":"A"},{"case_id":"c2","agent":"A"},{"case_id":"c1","agent":"B"},{"case_id":"c2","agent":"A"},{"case_id":"c1","agent":"A"}]', {"groups": 2, "switches": 2, "repeats": 1, "unstable": 1, "relapses": 1}),
        ]
        for raw, exp in rows:
            self.ok([raw, "--detail"], exp)
            base = dict(exp)
            base.pop("relapses")
            self.ok([raw], base)

    def test_long_integer_extra_field(self):
        raw = '[{"case_id":"c","agent":"A","extra":' + "1" * 4301 + "}]"
        self.ok([raw], {"groups": 1, "switches": 0, "repeats": 0, "unstable": 0})
        self.ok([raw, "--detail"], {"groups": 1, "switches": 0, "repeats": 0, "unstable": 0, "relapses": 0})

    def test_bad(self):
        samples = [
            [],
            ["[]", "[]"],
            ["[]", "--detail", "x"],
            ["[]", "--Detail"],
            ["[]", "--detail", "--detail"],
            ["--detail"],
            ["null", "--detail"],
            ["null"],
            ["{}"],
            ["[{}]"],
            ['[{"case_id":"c"}]'],
            ['[{"agent":"A"}]'],
            ['[{"case_id":"c","agent":true}]'],
            ['[{"case_id":false,"agent":"A"}]'],
            ['[{"case_id":"c","agent":1}]'],
            ['[{"case_id":"c","agent":1.5}]'],
            ['[{"case_id":"c","agent":null}]'],
            ['[{"case_id":"c","agent":""}]'],
            ['[{"case_id":"c","agent":"   "}]'],
            ['[{"case_id":" ","agent":"A"}]'],
            ['[{"case_id":1,"agent":"A"}]'],
            ['[{"case_id":"c","agent":"A"},[]]'],
            ["not json"],
            ['[{"case_id":"c","agent":NaN}]'],
            ['[{"case_id":"c","agent":Infinity}]'],
            ['[{"case_id":"c","agent":-Infinity}]'],
            ["NaN"],
            ["Infinity"],
            ["-Infinity"],
            ["[true]"],
            ['"abc"'],
            ["42"],
            ["[]", "detail"],
            ['[{"case_id":' + "1" * 4301 + ',"agent":"A"}]'],
        ]
        for ops in samples:
            self.bad(ops)
