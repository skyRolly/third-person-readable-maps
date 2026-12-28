"""Exercise the owner transition and the failed-attempt release fence."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import validate_current_evidence as evidence


class SelectionFixture:
    base = 'docs/version-consistency-1.0.0/'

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


class MaintenanceCITransitionTests(SelectionFixture, unittest.TestCase):
    directory = evidence.MAINTENANCE_CI_ARCHIVE

    def setUp(self):
        prior = evidence.MAINTENANCE_CI_COMPLETE_ARCHIVE + 'previous-'
        self.files = {path: evidence.read_blob(prior + name + '.json') for name, path in
                      (('registry', evidence.REGISTRY), ('legacy', evidence.LEGACY))}
        self.heads = self.read(prior + 'heads.json')['groups']
        self.selection = self.read(prior + 'evidence.json')
        self.versions = {g: row['minecraft'] for g, row in self.read(evidence.REGISTRY)['groups'].items()}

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
        restore = evidence.read_blob(evidence.MAINTENANCE_CI_COMPLETE_ARCHIVE + 'previous-legacy.json')
        self.files[evidence.LEGACY] = restore
        for path in ('commits/1.21.11.json', 'previous-heads.json', 'nonqualifying.json'):
            target = self.directory + path
            self.files[target] = self.blob(target) + b' '
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'digest|differs'):
                self.validate()
            del self.files[target]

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


class MaintenanceCICompletionTests(SelectionFixture, unittest.TestCase):
    directory = evidence.MAINTENANCE_CI_COMPLETE_ARCHIVE
    group = evidence.MAINTENANCE_CI_PENDING

    def setUp(self):
        self.files = {}
        self.heads = self.read(self.base + 'current-heads.json')['groups']
        self.selection = self.read(self.base + 'current-evidence.json')
        self.versions = {g: row['minecraft'] for g, row in self.read(evidence.REGISTRY)['groups'].items()}

    def validate_rehashed(self, name, value):
        path = self.directory + name
        transition = self.read(evidence.MAINTENANCE_CI_COMPLETE_RECORD)
        self.replace(path, value)
        transition['files'][name] = hashlib.sha256(self.blob(path)).hexdigest()
        self.replace(evidence.MAINTENANCE_CI_COMPLETE_RECORD, transition)
        digest = hashlib.sha256(self.blob(evidence.MAINTENANCE_CI_COMPLETE_RECORD)).hexdigest()
        with patch.object(evidence, 'MAINTENANCE_CI_COMPLETE_DIGEST', digest), \
             patch.dict(self.selection['integrated_selection'], {'sha256': digest}):
            return self.validate()

    def test_qualified_push_retains_all_security_and_runtime_requirements(self):
        pending = self.validate()
        self.assertEqual(sum(map(len, self.versions.values())), 48)
        self.assertNotIn(self.group + ': successful whole push CI', pending)
        self.assertNotIn('adjacent-version negative controls', pending)
        for group in self.heads:
            for requirement in ('unresolved dependency advisory matches', 'Gradle tool advisory review',
                                'runtime observations'):
                self.assertIn(group + ': ' + requirement, pending)
        self.assertIn('candidate rehearsal', pending)
        self.assertEqual(sum(row['matches'] for row in self.read(self.directory + 'audits.json').values()), 490)

    def test_successful_build_jobs_cannot_promote_failed_or_wrong_event_attempt(self):
        hosted = self.read(self.directory + 'hosted.json')
        for change, message in (({'conclusion': 'failure'}, 'successful completed push'),
                                ({'event': 'pull_request'}, 'full integrated product push'),
                                ({'run_attempt': 2}, 'integrated job or archive differs')):
            with self.subTest(change=change), patch.dict(hosted['groups'][self.group], change):
                with self.assertRaisesRegex(ValueError, message):
                    self.validate_rehashed('hosted.json', hosted)
            self.files.clear()

    def test_unrelated_group_cannot_change_in_the_one_group_successor(self):
        hosted = self.read(self.directory + 'hosted.json')
        hosted['groups']['26.3']['checks']['windows-latest']['archive_and_jar_verified'] = False
        with self.assertRaisesRegex(ValueError, 'changed unchanged observations'):
            self.validate_rehashed('hosted.json', hosted)

    def test_incomplete_current_adjacent_control_set_is_rejected(self):
        cases = self.read(self.directory + 'negative.json')
        del cases['1.17-1.19.2 on 1.19.3']
        with self.assertRaisesRegex(ValueError, 'adjacent-version control coverage differs'):
            self.validate_rehashed('negative.json', cases)


if __name__ == '__main__':
    unittest.main()
