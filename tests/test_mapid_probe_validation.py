"""The map probe must reject missing repetitions and a broken positive control."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('sample_validation', ROOT/'docs/verification/mapid-1.0.0/sample_validation.py')
validation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validation)


class MapProbeValidationTests(unittest.TestCase):
    def samples(self, mode):
        rows = []
        for _ in range(3):
            for case in validation.CASES:
                pair = ('true', 'true') if case in ('zero', 'nonzero') or (mode == 'old' and case in ('absent', 'empty', 'malformed')) else (
                    ('true', 'false') if case == 'unavailable' else ('false', 'false'))
                rows.append('TPRM_MAPID_PROBE case=' + case + ' lookup=' + pair[0] + ' data=' + pair[1])
        return rows

    def test_complete_old_and_fixed_controls_pass(self):
        for mode in ('old', 'fixed'):
            self.assertEqual(len(validation.validate_samples(self.samples(mode), mode)), 18)

    def test_retained_historical_samples_still_satisfy_the_check(self):
        for mode in ('old', 'fixed'):
            path = ROOT/'docs/verification/mapid-1.0.0'/(mode + '-excerpt.txt')
            samples = [line for line in path.read_text().splitlines() if 'TPRM_MAPID_PROBE case=' in line]
            self.assertEqual(len(validation.validate_samples(samples, mode)), 18)

    def test_missing_repetition_and_failed_nonzero_control_are_rejected(self):
        samples = self.samples('fixed')
        with self.assertRaisesRegex(ValueError, '18 map probe samples'):
            validation.validate_samples(samples[:-1], 'fixed')
        duplicate = samples.copy(); duplicate[0] = duplicate[1]
        with self.assertRaisesRegex(ValueError, 'three repetitions'):
            validation.validate_samples(duplicate, 'fixed')
        broken = samples.copy(); broken[4] = broken[4].replace('lookup=true data=true', 'lookup=false data=false')
        with self.assertRaisesRegex(ValueError, 'unexpected map probe result for nonzero'):
            validation.validate_samples(broken, 'fixed')


if __name__ == '__main__':
    unittest.main()
