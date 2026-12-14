"""Keep published candidate identities and preceding monitoring witnesses bound."""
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


class MonitoringPublicationTests(unittest.TestCase):
    def setUp(self):
        self.publication = json.loads((ROOT / 'docs/candidate-monitoring-publication-2026-12-14.json').read_text())
        previous = (ROOT / self.publication['previous_transition_path']).read_bytes()
        self.assertEqual(hashlib.sha256(previous).hexdigest(),
                         'cbb67c88c4d403a9daedb4e873e254c9bd7a6e547870b41eef6b181b0f8311ed')
        self.assertEqual(hashlib.sha256(previous).hexdigest(), self.publication['previous_transition_sha256'])
        self.previous = json.loads(previous)['groups']
        self.current = json.loads((ROOT / 'docs/candidate-credential-isolation-transition-before-timeout-2026-12-14.json').read_text())['groups']
        self.evidence = json.loads((ROOT / 'docs/legacy-candidate-evidence-before-timeout-2026-12-14.json').read_text())['groups']

    def test_previous_pins_and_both_ancestry_proofs_remain_bound(self):
        self.assertIs(self.publication['fresh_security_scan_observed'], False)
        self.assertIs(self.publication['operational_continuity_verified'], False)
        self.assertIs(self.publication['authorizes_release'], False)
        groups = self.publication['groups']
        self.assertEqual(set(groups), set(self.previous))
        self.assertEqual(set(groups), set(self.current))
        for group, published in groups.items():
            with self.subTest(group=group):
                old, new = self.previous[group], self.current[group]
                self.assertEqual(published['previous_head'], old['candidate_head'])
                self.assertEqual(published['candidate_head'], new['candidate_head'])
                self.assertEqual(self.evidence[group]['candidate_head'], new['candidate_head'])
                self.assertNotEqual(old['candidate_head'], new['candidate_head'])
                for field in set(old) - {'candidate_head', 'prepared_ancestry_proof'}:
                    self.assertEqual(old[field], new[field])
                old_raw = ancestry.read_proof(group, old['prepared_ancestry_proof'], ROOT)
                ancestry.validate_proof(old_raw, group, old)
                reference = new['prepared_ancestry_proof']
                self.assertEqual(reference, {'path': published['proof_path'],
                                             'sha256': published['proof_sha256'],
                                             'candidate_head': new['candidate_head']})
                raw = ancestry.read_proof(group, reference, ROOT)
                ancestry.validate_proof(raw, group, new)
                data = json.loads(raw)
                parents = {sha: ancestry.commit_parents(sha, base64.b64decode(value, validate=True))
                           for sha, value in data['commits'].items()}
                pending, seen = [new['candidate_head']], set()
                while pending:
                    sha = pending.pop()
                    if sha == old['candidate_head']:
                        break
                    if sha not in seen:
                        seen.add(sha)
                        pending.extend(parents.get(sha, ()))
                else:
                    self.fail(group + ': current proof does not retain the previous public head')

    def test_current_contract_retains_every_required_path(self):
        contract = shared.validate_contract_record(json.loads(
            (ROOT / 'release/verifier-contracts/legacy-r11.json').read_text()))
        self.assertEqual(contract['revision'], 11)
        self.assertEqual(len(contract['files_sha256']), 75)
        maintenance = json.loads((ROOT / 'release/maintenance-targets.json').read_text())['groups']
        def read_file(sha, path):
            return subprocess.run(['git', '--no-replace-objects', 'show', sha + ':' + path],
                                  cwd=ROOT, env=ancestry.git_environment(), check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        shared.canonical_hashes(self.evidence, maintenance, read_file, contract)
        changed_group = next(iter(self.evidence.values()))['candidate_head']
        changed_path = next(iter(contract['files_sha256']))
        def mutated(sha, path):
            data = read_file(sha, path)
            return data + b' changed' if sha == changed_group and path == changed_path else data
        with self.assertRaisesRegex(ValueError, 'candidate shared file differs'):
            shared.canonical_hashes(self.evidence, maintenance, mutated, contract)


if __name__ == '__main__':
    unittest.main()
