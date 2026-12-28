"""Exercise the owner transition and the failed-attempt release fence."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import validate_current_evidence as evidence


class MaintenanceCITransitionTests(unittest.TestCase):
    directory = evidence.MAINTENANCE_CI_ARCHIVE
    base = 'docs/version-consistency-1.0.0/'

    def setUp(self):
        self.files = {}
        self.heads = self.read(self.base + 'current-heads.json')['groups']
        self.selection = self.read(self.base + 'current-evidence.json')
        self.versions = {g: row['minecraft'] for g, row in self.read(evidence.REGISTRY)['groups'].items()}

    def blob(self, path):
        if path in self.files:
            return self.files[path]
        return evidence.read_blob(path)

    def read(self, path):
        return json.loads(self.blob(path))

    def replace(self, path, value):
        self.files[path] = json.dumps(value).encode('ascii')

    def validate(self):
        return evidence.validate(self.heads, self.versions, self.selection, self.read, self.blob)

    def test_preserves_monitoring_and_overall_cancelled_attempt(self):
        pending = self.validate()
        self.assertIn('1.17-1.19.2: successful whole push CI', pending)
        self.assertIn('1.17-1.19.2: build', pending)
        self.assertIn('candidate rehearsal', pending)
        self.assertIn('adjacent-version negative controls', pending)
        reports = self.read(self.directory+'audits.json')
        self.assertEqual(set(reports), set(self.heads))
        self.assertEqual(sum(r['matches'] for r in reports.values()), 490)
        self.assertEqual(sum(s.endswith(': unresolved dependency advisory matches') for s in pending), 13)
        self.assertEqual(sum(s.endswith(': Gradle tool advisory review') for s in pending), 13)
        hosted = self.read(self.directory+'hosted.json')['groups']
        self.assertEqual(sum(len(self.versions[g]) for g in hosted), 40)
        self.assertNotIn('1.17-1.19.2', hosted)

    def test_cannot_promote_cancelled_attempt_or_reuse_old_platform_result(self):
        self.selection['groups']['1.17-1.19.2']['build'] = deepcopy(self.selection['groups']['1.21.11']['build'])
        with self.assertRaisesRegex(ValueError, 'build record'):
            self.validate()
        self.selection['groups']['1.17-1.19.2']['build'] = {'state': 'pending'}
        self.selection['hosted_checks'] = {'state': 'observed', 'record': self.directory+'hosted.json'}
        with self.assertRaisesRegex(ValueError, 'partial push record'):
            self.validate()
        self.selection['hosted_checks']['state'] = 'partial'
        path = self.directory+'hosted.json'
        changed = self.read(path)
        cancelled = self.read(self.directory+'nonqualifying.json')
        cancelled['conclusion'] = 'success'
        changed['groups']['1.17-1.19.2'] = cancelled
        self.replace(path, changed)
        with self.assertRaisesRegex(ValueError, 'record differs'):
            self.validate()

    def test_monitor_pin_and_archived_owner_bytes_cannot_move(self):
        predecessor = self.read(self.directory+'previous-legacy.json')
        self.replace(evidence.LEGACY, predecessor)
        with self.assertRaisesRegex(ValueError, 'monitoring pins differ'):
            self.validate()
        self.files.clear()
        for path in ('commits/1.21.11.json', 'previous-heads.json', 'nonqualifying.json'):
            target = self.directory + path
            self.files[target] = self.blob(target) + b' '
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'digest|differs'):
                self.validate()
            self.files.clear()

    def test_fresh_inventory_cannot_replace_review_or_change_scope(self):
        group = '26.3'
        desc = self.selection['groups'][group]['security']
        prior = deepcopy(desc)
        desc['state'] = 'retained'
        with self.assertRaisesRegex(ValueError, 'audit scope'):
            self.validate()
        self.selection['groups'][group]['security'] = prior
        path = prior['report']
        self.files[path] = self.blob(path) + b'\n'
        with self.assertRaisesRegex(ValueError, 'unresolved findings differ'):
            self.validate()


if __name__ == '__main__':
    unittest.main()
