"""State probes need all eight observations and every programmed combination."""
import ast
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = ('state-1.0.0', 'state-units-1.0.0', 'state-final-1.0.0')
PATTERN = r'(sample|expected_unit|actual_unit|expected_binding|actual_binding|expected_lighting|actual_lighting)=([0-9]+|true|false)'


def load(folder):
    spec = importlib.util.spec_from_file_location('state_sample_validation', folder / 'sample_validation.py')
    validation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validation)
    return validation


class StateProbeSampleTests(unittest.TestCase):
    def samples(self):
        return [dict(sample=str(i), expected_unit=str(33984 + ((i // 2) & 1)),
                     actual_unit=str(33984 + ((i // 2) & 1)), expected_binding='7', actual_binding='7',
                     expected_lighting='true' if i % 2 == 0 else 'false',
                     actual_lighting='true' if i % 2 == 0 else 'false') for i in range(8)]

    def test_retained_samples_meet_the_full_programmed_coverage(self):
        for name in FOLDERS:
            folder = ROOT / 'docs/verification' / name
            for path in sorted(folder.glob('*excerpt.txt')):
                with self.subTest(path=path):
                    lines = [line for line in path.read_text().splitlines() if 'TPRM_STATE_PROBE sample=' in line]
                    rows = [dict(re.findall(PATTERN, line)) for line in lines]
                    load(folder).validate_sample_coverage(rows, alternate_units=name != 'state-1.0.0')

    def test_partial_duplicate_and_missing_combinations_are_rejected(self):
        validation = load(ROOT / 'docs/verification/state-final-1.0.0')
        rows = self.samples()
        validation.validate_sample_coverage(rows, alternate_units=True)
        with self.assertRaisesRegex(ValueError, 'eight state'):
            validation.validate_sample_coverage([rows[0], rows[3]], alternate_units=True)
        duplicate = rows.copy(); duplicate[7] = duplicate[3].copy()
        with self.assertRaisesRegex(ValueError, 'sample ID'):
            validation.validate_sample_coverage(duplicate, alternate_units=True)
        wrong_unit = [dict(row, expected_unit='33984', actual_unit='33984') if row['sample'] in ('2', '6') else row for row in rows]
        self.assertEqual({row['expected_unit'] for row in wrong_unit}, {'33984', '33985'})
        self.assertEqual({row['expected_lighting'] for row in wrong_unit}, {'true', 'false'})
        with self.assertRaisesRegex(ValueError, 'unit'):
            validation.validate_sample_coverage(wrong_unit, alternate_units=True)
        wrong_light = rows.copy(); wrong_light[0] = dict(rows[0], expected_lighting='false', actual_lighting='false')
        with self.assertRaisesRegex(ValueError, 'lighting'):
            validation.validate_sample_coverage(wrong_light, alternate_units=True)

    def test_each_harness_executes_coverage_validation(self):
        for name in FOLDERS:
            folder = ROOT / 'docs/verification' / name
            tree = ast.parse((folder / 'run.py').read_text())
            calls = [node for node in ast.walk(tree) if isinstance(node, ast.Expr)
                     and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
                     and node.value.func.id == 'validate_sample_coverage']
            self.assertEqual(len(calls), 1, name)
            code = compile(ast.Module(body=calls, type_ignores=[]), name, 'exec')
            with self.subTest(folder=name), self.assertRaisesRegex(ValueError, 'eight state'):
                exec(code, {'validate_sample_coverage': load(folder).validate_sample_coverage, 'rows': self.samples()[:2]})


if __name__ == '__main__':
    unittest.main()

