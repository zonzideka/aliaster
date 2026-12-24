import json
import sys
import io
import contextlib
import unittest
from unittest.mock import patch

from scripts import rehearse_check as rc


MODE = '--identity-handoff'


def rows(*pairs):
    return [dict(identity_id=identity, agent=agent) for identity, agent in pairs]


class IdentityHandoffTest(unittest.TestCase):
    def invoke(self, mode, operands):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, 'argv', ['prog', mode] + operands), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                result = rc.main()
            except SystemExit as error:
                return error, stdout.getvalue(), stderr.getvalue()
        return result, stdout.getvalue(), stderr.getvalue()

    def assert_result(self, records, counts, relapses=None):
        expected = dict(zip(('groups', 'switches', 'repeats', 'unstable'), counts))
        operands = [json.dumps(records)]
        if relapses is not None:
            operands.append('--detail')
            expected['relapses'] = relapses
        result, stdout, stderr = self.invoke(MODE, operands)
        self.assertIsNone(result)
        self.assertEqual(stderr, '')
        self.assertEqual(len(stdout.splitlines()), 1)
        self.assertTrue(stdout.endswith('\n'))
        actual = json.loads(stdout)
        self.assertEqual(actual, expected)
        for value in actual.values():
            self.assertIsInstance(value, int)
            self.assertNotIsInstance(value, bool)

    def assert_invalid(self, operands):
        result, stdout, stderr = self.invoke(MODE, operands)
        self.assertIsInstance(result, SystemExit)
        self.assertEqual(result.code, 2)
        self.assertEqual(stdout, '{"error":"invalid"}\n')
        self.assertEqual(stderr, '')

    def test_base_counts(self):
        cases = (
            ('empty', [], (0, 0, 0, 0)),
            ('single', rows(('x', 'A')), (1, 0, 0, 0)),
            ('one switch', rows(('x', 'A'), ('x', 'B'), ('x', 'B')), (1, 1, 1, 0)),
            ('two switches', rows(('x', 'A'), ('x', 'B'), ('x', 'C')), (1, 2, 0, 1)),
            ('interleaved', rows(('x', 'A'), ('y', 'B'), ('x', 'B'), ('y', 'B'),
                                 ('x', 'A'), ('z', 'C'), ('y', 'C')), (3, 3, 1, 1)),
            ('identity strings', rows(('x', 'A'), ('X', 'B'), (' x ', 'C'),
                                      ('x', 'A')), (3, 0, 1, 0)),
            ('agent strings', rows(('x', 'A'), ('x', 'a'), ('x', ' A '),
                                   ('x', ' A ')), (1, 2, 1, 1)),
            ('extra fields', [dict(identity_id='x', agent='A', extra={'n': None}),
                              dict(identity_id='x', agent='A', extra=False)], (1, 0, 1, 0)),
        )
        for label, records, counts in cases:
            with self.subTest(label=label):
                self.assert_result(records, counts)

    def test_detail(self):
        cases = (
            ('', (0, 0, 0, 0), 0),
            ('A', (1, 0, 0, 0), 0),
            ('ABA', (1, 2, 0, 1), 1),
            ('ABAA', (1, 2, 1, 1), 1),
            ('ABAB', (1, 3, 0, 1), 2),
        )
        for sequence, counts, relapses in cases:
            with self.subTest(sequence=sequence):
                records = rows(*[('x', agent) for agent in sequence])
                self.assert_result(records, counts)
                self.assert_result(records, counts, relapses)
        self.assert_result(rows(('x', 'A'), ('y', 'B'), ('x', 'B'), ('y', 'A'),
                                ('x', 'A'), ('y', 'B')), (2, 4, 0, 2), 2)
        self.assert_result(rows(('x', 'A'), ('y', 'B'), ('x', 'B'), ('y', 'A')),
                           (2, 2, 0, 0), 0)

    def test_huge_extra_integer_ignored(self):
        expected = {'groups': 1, 'switches': 0, 'repeats': 0, 'unstable': 0}
        for digits in (5000, 4301):
            raw = '[{"identity_id":"x","agent":"A","extra":' + '9' * digits + '}]'
            with self.subTest(digits=digits):
                result, stdout, stderr = self.invoke(MODE, [raw])
                self.assertIsNone(result)
                self.assertEqual(stderr, '')
                self.assertEqual(len(stdout.splitlines()), 1)
                self.assertTrue(stdout.endswith('\n'))
                self.assertNotIn(raw, stdout)
                actual = json.loads(stdout)
                self.assertEqual(actual, expected)
                for value in actual.values():
                    self.assertIsInstance(value, int)
                    self.assertNotIsInstance(value, bool)

    def test_invalid_arguments(self):
        for operands in ([], ['--detail'], ['[]', '[]'], ['[]', '--extra'],
                         ['[]', '--DETAIL'], ['[]', '--detail', '--detail'],
                         ['[]', '--detail', '[]'], ['--detail', '[]']):
            with self.subTest(operands=operands):
                self.assert_invalid(operands)

    def test_invalid_json(self):
        marker = 'sample-marker'
        for raw in ('', '[', '["' + marker + '",]', '[] []', 'NaN',
                    'Infinity', '-Infinity',
                    *('[{"identity_id":"x","agent":"A","extra":' + token + '}]'
                      for token in ('NaN', 'Infinity', '-Infinity'))):
            with self.subTest(raw=raw):
                self.assert_invalid([raw])
                self.assert_invalid([raw, '--detail'])

    def test_invalid_structure_and_fields(self):
        marker = 'sample-marker'
        valid = rows(('x', 'A'))[0]
        for value in ({}, valid, marker, 0, False, None, [None], [False], [0],
                      [marker], [[]], [{}], [{'agent': 'A'}], [{'identity_id': 'x'}]):
            with self.subTest(value=value):
                self.assert_invalid([json.dumps(value)])
        for field in ('identity_id', 'agent'):
            for value in ('', ' \t\n', False, True, 0, 1.5, None, [], {}):
                with self.subTest(field=field, value=value):
                    self.assert_invalid([json.dumps([valid, dict(valid, **{field: value})]),
                                         '--detail'])

    def test_flag_after_first_positional_argument_preserves_legacy_dispatch(self):
        marker = 'A'
        base_result, base_stdout, base_stderr = self.invoke(marker, ['B', '[]'])
        late_result, late_stdout, late_stderr = self.invoke(marker, [MODE, '[]'])
        if isinstance(base_result, SystemExit):
            self.assertIsInstance(late_result, SystemExit)
            self.assertEqual(late_result.code, base_result.code)
        else:
            self.assertIs(late_result, base_result)
        self.assertEqual((late_stdout, late_stderr), (base_stdout, base_stderr))
