"""Uneven numeric samples cannot satisfy the diagnostic coverage contract."""
import ast
from collections import Counter
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / 'docs/verification/numeric-mapid-1.0.0'
spec = importlib.util.spec_from_file_location('numeric_sample_validation', FOLDER / 'sample_validation.py')
validation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validation)


class NumericProbeSampleTests(unittest.TestCase):
    def samples(self):
        return [{'case': case, 'lookup': 'true', 'data': 'true'}
                for _ in range(3) for case in validation.CASES]

    def live_result_checks(self, source):
        tree = ast.parse(source)
        blocks = [node.body for node in ast.walk(tree) if isinstance(node, ast.With)
                  and any(isinstance(item.context_expr, ast.Call)
                          and isinstance(item.context_expr.func, ast.Name)
                          and item.context_expr.func.id == 'managed_client' for item in node.items)]
        self.assertEqual(len(blocks), 1)
        body = blocks[0]
        positions = [i for i, node in enumerate(body) if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == 'rows' for target in node.targets)]
        self.assertEqual(len(positions), 1)
        checks = body[positions[0] + 1:]
        first = checks[0]
        self.assertTrue(isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
                        and isinstance(first.value.func, ast.Name)
                        and first.value.func.id == 'validate_sample_counts',
                        'the count guard must run directly after sample parsing')
        stop = next(i for i, node in enumerate(checks) if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'd' for target in node.targets))
        checks = checks[:stop]
        self.assertTrue(any(isinstance(node, ast.Assert) for node in checks))
        return compile(ast.Module(body=checks, type_ignores=[]), 'numeric-live-result-checks', 'exec')

    def result_samples(self, mode):
        # Each version owns independent old/fixed observations. In particular,
        # old lookup semantics for absent, empty and text map IDs differ.
        lines = [line for line in (FOLDER / (mode + '-excerpt.txt')).read_text().splitlines()
                 if 'TPRM_MAPID_PROBE case=' in line]
        rows = [dict(re.findall(r'(case|lookup|data)=([a-z]+)', line)) for line in lines]
        self.assertEqual(len(rows), 30)
        self.assertTrue(all(set(row) == {'case', 'lookup', 'data'} for row in rows))
        self.assertEqual(Counter(row['case'] for row in rows),
                         Counter({case: 3 for case in validation.CASES}))
        self.assertTrue(all(row['lookup'] in ('true', 'false') and row['data'] in ('true', 'false')
                            for row in rows))
        return rows

    def test_complete_coverage_and_retained_observations_pass(self):
        validation.validate_sample_counts(self.samples())
        for mode in ('old', 'fixed'):
            with self.subTest(mode=mode):
                validation.validate_sample_counts(self.result_samples(mode))

    def test_uneven_repetitions_with_30_samples_and_all_case_names_are_rejected(self):
        rows = self.samples()
        rows[0] = rows[1].copy()
        self.assertEqual(len(rows), 30)
        self.assertEqual({row['case'] for row in rows}, set(validation.CASES))
        with self.assertRaisesRegex(ValueError, 'three repetitions'):
            validation.validate_sample_counts(rows)

    def test_missing_unknown_and_malformed_samples_are_rejected(self):
        rows = self.samples()
        with self.assertRaisesRegex(ValueError, '30 numeric'):
            validation.validate_sample_counts(rows[:-1])
        rows[0] = dict(rows[0], case='unknown')
        with self.assertRaisesRegex(ValueError, 'three repetitions'):
            validation.validate_sample_counts(rows)
        rows[0].pop('lookup')
        with self.assertRaisesRegex(ValueError, 'malformed'):
            validation.validate_sample_counts(rows)

    def test_live_harness_calls_the_count_guard_before_asserting_results(self):
        code = self.live_result_checks((FOLDER / 'run.py').read_text())
        for mode in ('old', 'fixed'):
            with self.subTest(mode=mode):
                rows = self.result_samples(mode)
                scope = {'validate_sample_counts': validation.validate_sample_counts, 'rows': rows, 'mode': mode}
                exec(code, scope)
                replacement = next(row for row in rows if row['case'] == 'zero')
                uneven = [replacement.copy() if row['case'] == 'unavailable' else row.copy() for row in rows]
                self.assertEqual(len(uneven), 30)
                with self.assertRaisesRegex(ValueError, 'three repetitions'):
                    exec(code, dict(scope, rows=uneven))

    def test_an_unreachable_count_guard_does_not_satisfy_live_result_coverage(self):
        source = (FOLDER / 'run.py').read_text()
        unreachable = source.replace('   validate_sample_counts(rows)\n',
                                     '   if False:\n    validate_sample_counts(rows)\n')
        self.assertNotEqual(source, unreachable)
        with self.assertRaisesRegex(AssertionError, 'count guard must run directly'):
            self.live_result_checks(unreachable)


if __name__ == '__main__':
    unittest.main()

