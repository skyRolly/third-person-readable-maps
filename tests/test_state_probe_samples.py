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

    def live_result_checks(self, folder):
        tree = ast.parse((folder / 'run.py').read_text())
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
                        and first.value.func.id == 'validate_sample_coverage',
                        'state coverage must run directly after sample parsing')
        stop = next(i for i, node in enumerate(checks) if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'd' for target in node.targets))
        return compile(ast.Module(body=checks[:stop], type_ignores=[]), str(folder / 'run.py'), 'exec')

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
            code = self.live_result_checks(folder)
            scope = {'validate_sample_coverage': load(folder).validate_sample_coverage,
                     'rows': self.samples(), 'mode': 'fixed'}
            with self.subTest(folder=name, batch='valid'):
                exec(code, scope)
            with self.subTest(folder=name), self.assertRaisesRegex(ValueError, 'eight state'):
                exec(code, dict(scope, rows=self.samples()[:2]))
            if name != 'state-1.0.0':
                wrong_unit = [dict(row, expected_unit='33984', actual_unit='33984')
                              if row['sample'] in ('2', '6') else row.copy() for row in self.samples()]
                self.assertEqual(len(wrong_unit), 8)
                self.assertEqual({row['expected_unit'] for row in wrong_unit}, {'33984', '33985'})
                self.assertEqual({row['expected_lighting'] for row in wrong_unit}, {'true', 'false'})
                with self.subTest(folder=name, batch='wrong-unit'), self.assertRaisesRegex(ValueError, 'unit'):
                    exec(code, dict(scope, rows=wrong_unit))


if __name__ == '__main__':
    unittest.main()

