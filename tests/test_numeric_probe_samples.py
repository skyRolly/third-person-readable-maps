"""Uneven numeric samples cannot satisfy the diagnostic coverage contract."""
import ast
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

    def test_complete_coverage_and_retained_observations_pass(self):
        validation.validate_sample_counts(self.samples())
        for mode in ('old', 'fixed'):
            with self.subTest(mode=mode):
                lines = [line for line in (FOLDER / (mode + '-excerpt.txt')).read_text().splitlines()
                         if 'TPRM_MAPID_PROBE case=' in line]
                rows = [dict(re.findall(r'(case|lookup|data)=([a-z]+)', line)) for line in lines[:30]]
                validation.validate_sample_counts(rows)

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
        tree = ast.parse((FOLDER / 'run.py').read_text())
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Expr)
                 and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
                 and node.value.func.id == 'validate_sample_counts']
        self.assertEqual(len(calls), 1)
        code = compile(ast.Module(body=calls, type_ignores=[]), 'numeric-harness-count-check', 'exec')
        rows = self.samples(); rows[0] = rows[1].copy()
        with self.assertRaisesRegex(ValueError, 'three repetitions'):
            exec(code, {'validate_sample_counts': validation.validate_sample_counts, 'rows': rows})


if __name__ == '__main__':
    unittest.main()

