"""Bind published timeout follow-ups to prior monitoring and shared sources."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_monitoring_ancestry as ancestry
import check_candidate_shared_sync as shared


class MonitoringTimeoutFollowupTests(unittest.TestCase):
    def setUp(self):
        self.index = json.loads((ROOT / 'docs/candidate-monitoring-timeout-followup-2026-12-14.json').read_text())
        self.assertIs(self.index['fresh_security_scan_observed'], False)
        self.assertIs(self.index['operational_continuity_verified'], False)
        self.assertIs(self.index['authorizes_release'], False)
        transition = (ROOT / self.index['previous_transition_path']).read_bytes()
        evidence = (ROOT / self.index['previous_evidence_path']).read_bytes()
        self.assertEqual(hashlib.sha256(transition).hexdigest(),
                         '4f9a7eddb02f58b282fa996bcb996b150da45bc830a82c4757377a36fda76d68')
        self.assertEqual(hashlib.sha256(evidence).hexdigest(),
                         '7650b1a02f1df49fbd620fd9378ef08edbea0f927aa6c958c1ec9a6dc8d45ec5')
        self.assertEqual(hashlib.sha256(transition).hexdigest(), self.index['previous_transition_sha256'])
        self.assertEqual(hashlib.sha256(evidence).hexdigest(), self.index['previous_evidence_sha256'])
        self.previous = json.loads(transition)['groups']
        self.current = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())['groups']
        self.evidence = json.loads((ROOT / 'docs/legacy-candidate-evidence.json').read_text())['groups']

    def test_current_proofs_preserve_previous_published_heads(self):
        self.assertEqual(set(self.index['groups']), set(self.current))
        self.assertEqual(set(self.previous), set(self.current))
        for group, published in self.index['groups'].items():
            with self.subTest(group=group):
                old, new = self.previous[group], self.current[group]
                self.assertEqual(old['candidate_head'], published['previous_head'])
                self.assertEqual(new['candidate_head'], published['candidate_head'])
                self.assertEqual(self.evidence[group]['candidate_head'], new['candidate_head'])
                self.assertNotEqual(old['candidate_head'], new['candidate_head'])
                for field in set(old) - {'candidate_head', 'prepared_ancestry_proof'}:
                    self.assertEqual(old[field], new[field])
                ancestry.validate_proof(ancestry.read_proof(group, old['prepared_ancestry_proof'], ROOT), group, old)
                reference = new['prepared_ancestry_proof']
                self.assertEqual(reference, {'path': published['proof_path'],
                                             'sha256': published['proof_sha256'],
                                             'candidate_head': new['candidate_head']})
                raw = ancestry.read_proof(group, reference, ROOT)
                ancestry.validate_proof(raw, group, new)
                commits = json.loads(raw)['commits']
                parents = {sha: ancestry.commit_parents(sha, base64.b64decode(data, validate=True))
                           for sha, data in commits.items()}
                pending, seen = [new['candidate_head']], set()
                while pending:
                    sha = pending.pop()
                    if sha == old['candidate_head']:
                        break
                    if sha not in seen:
                        seen.add(sha)
                        pending.extend(parents.get(sha, ()))
                else:
                    self.fail(group + ': current proof lacks the preceding published head')

    def test_revision_twelve_retains_the_full_contract_and_detects_drift(self):
        current = shared.load_contract()
        prior = shared.validate_contract_record(json.loads(
            (ROOT / 'release/verifier-contracts/legacy-r11.json').read_text()))
        self.assertEqual(current['revision'], 12)
        self.assertEqual(set(current['files_sha256']), set(prior['files_sha256']))
        self.assertEqual(len(current['files_sha256']), 75)
        changed = {path for path in current['files_sha256']
                   if current['files_sha256'][path] != prior['files_sha256'][path]}
        self.assertEqual(changed, {'tests/test_matrix_diagnostic_export.py', 'tests/test_shared_verifier_sync.py'})
        maintenance = json.loads((ROOT / 'release/maintenance-targets.json').read_text())['groups']
        def read_file(sha, path):
            return subprocess.run(['git', '--no-replace-objects', 'show', sha + ':' + path],
                                  cwd=ROOT, env=ancestry.git_environment(), check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        shared.canonical_hashes(self.evidence, maintenance, read_file, current)
        target = next(iter(self.evidence.values()))['candidate_head']
        path = next(iter(current['files_sha256']))
        def mutated(sha, name):
            data = read_file(sha, name)
            return data + b' changed' if sha == target and name == path else data
        with self.assertRaisesRegex(ValueError, 'candidate shared file differs'):
            shared.canonical_hashes(self.evidence, maintenance, mutated, current)


if __name__ == '__main__':
    unittest.main()
