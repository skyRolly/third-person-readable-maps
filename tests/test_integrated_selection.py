import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import validate_current_evidence as evidence

class IntegratedSelectionTests(unittest.TestCase):
    def setUp(self):
        self.heads = evidence.read('docs/version-consistency-1.0.0/current-heads.json')['groups']
        self.selection = evidence.read('docs/version-consistency-1.0.0/current-evidence.json')
        self.versions = {g: r['minecraft'] for g, r in evidence.read('release/maintenance-targets.json')['groups'].items()}
        self.overlay = {}

    def blob(self, name):
        return self.overlay[name] if name in self.overlay else evidence.read_blob(name)

    def validate(self):
        return evidence.validate(self.heads, self.versions, self.selection, lambda p: json.loads(self.blob(p)), self.blob)

    def test_integrated_sources_remain_release_pending(self):
        pending = self.validate()
        self.assertEqual(set(self.versions), set(self.heads))
        self.assertEqual(len(self.heads), 13)
        self.assertEqual(sum(map(len, self.versions.values())), 48)
        for group in self.heads:
            self.assertIn(group + ': build', pending)
            self.assertIn(group + ': security inventory', pending)
        self.assertIn('candidate rehearsal', pending)
        self.assertIs(self.selection['authorizes_release'], False)

    def test_missing_record_and_wrong_tree_fail(self):
        pointer = self.selection.pop('integrated_selection')
        with self.assertRaisesRegex(ValueError, 'missing integrated selection record'):
            self.validate()
        self.selection['integrated_selection'] = pointer
        self.heads['26.3']['new_tree'] = 'a' * 40
        with self.assertRaisesRegex(ValueError, 'integrated selection source identity differs'):
            self.validate()

    def test_historical_source_and_monitoring_tamper_fail(self):
        path = evidence.INTEGRATED_ARCHIVE + 'previous-evidence.json'
        self.overlay[path] = self.blob(path) + b'\n'
        with self.assertRaisesRegex(ValueError, 'historical selection hash mismatch'):
            self.validate()
        self.overlay.clear()
        path = 'docs/legacy-candidate-evidence.json'
        legacy = json.loads(self.blob(path))
        legacy['groups']['1.19.3']['monitoring']['source_sha'] = 'b' * 40
        self.overlay[path] = json.dumps(legacy).encode()
        with self.assertRaisesRegex(ValueError, 'integrated monitoring source differs'):
            self.validate()
