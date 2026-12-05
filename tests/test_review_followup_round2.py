"""Keep current UTC proposal identities separate from retained evidence."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_shared_sync as sync
import check_candidate_monitoring_ancestry as ancestry


def load(path):
    return json.loads((ROOT / path).read_text(encoding='utf-8'))


class ReviewFollowupRoundTwo(unittest.TestCase):
    def setUp(self):
        self.index = load('docs/review-followup-round2-utc.json')
        self.old = load('docs/review-followup-evidence-2026-12-05.json')
        self.transition = load('docs/candidate-credential-isolation-transition.json')['groups']
        self.candidates = load('docs/legacy-candidate-evidence.json')['groups']

    def test_current_index_retains_utc_identity_and_pending_requirements(self):
        self.assertEqual((self.index['schema'], self.index['round']), (1, 2))
        self.assertEqual(self.index['scope'], 'unmerged-review-followup-proposals')
        for field in ('authorizes_release', 'authorizes_merge', 'risk_accepted'):
            self.assertIs(self.index[field], False)
        stamp = self.index['observed_at_utc']
        self.assertTrue(stamp.endswith('Z'))
        self.assertEqual(datetime.fromisoformat(stamp.replace('Z', '+00:00')).utcoffset(),
                         timezone.utc.utcoffset(None))
        self.assertEqual(self.index['coordinator_source_commit'], ancestry.HISTORY_SOURCE)
        self.assertEqual(set(self.index['groups']), set(self.old['groups']))
        self.assertEqual(len(self.index['groups']), 13)
        for row in self.index['groups'].values():
            for field in ('ci', 'build', 'static', 'mixin_runtime_matrix', 'security',
                          'rehearsal', 'runtime_acceptance', 'independent_review'):
                self.assertEqual(row[field]['state'], 'pending')
            self.assertIs(row['security']['risk_accepted'], False)

    def test_current_heads_do_not_reassign_the_prior_index_or_artifacts(self):
        historical = self.index['historical_followup_index']
        self.assertEqual(historical['path'], 'docs/review-followup-evidence-2026-12-05.json')
        self.assertEqual(historical['sha256'],
                         'beb46b5eda101f6c63bb56524f11ba5aef5760d7130a5a3977b5f774694b9256')
        self.assertEqual(hashlib.sha256((ROOT / historical['path']).read_bytes()).hexdigest(),
                         historical['sha256'])
        maintenance = load('release/maintenance-targets.json')['groups']
        for group, row in self.index['groups'].items():
            old = self.old['groups'][group]
            self.assertEqual(row['pull_request'], old['pull_request'])
            self.assertEqual(row['branch'], old['branch'])
            self.assertEqual(row['versions'], old['versions'])
            self.assertEqual(row['starting_baseline_head'], old['source_commit'])
            self.assertEqual(row['starting_baseline_tree'], old['source_tree'])
            for field in ('source_commit', 'source_tree', 'starting_baseline_head',
                          'starting_baseline_tree', 'first_followup_commit',
                          'first_followup_tree', 'immediate_parent'):
                self.assertRegex(row[field], r'^[0-9a-f]{40}$')
                self.assertNotEqual(row[field], '0' * 40)
            self.assertNotEqual(row['source_commit'], row['starting_baseline_head'])
            self.assertNotEqual(row['source_commit'], row['immediate_parent'])
            self.assertNotEqual(row['first_followup_commit'], row['starting_baseline_head'])
            self.assertEqual(row['source_commit_url'],
                             'https://github.com/skyRolly/third-person-readable-maps/commit/' +
                             row['source_commit'])
            generations = row['followup_generations']
            self.assertEqual([entry['generation'] for entry in generations], [1, 2, 3])
            self.assertEqual([entry['phase'] for entry in generations],
                             ['shared-review-remediation', 'canonical-batch-line-ending-validation',
                              'hosted-regression-corrections'])
            previous = row['starting_baseline_head']
            for entry in generations:
                self.assertEqual(entry['immediate_parent'], previous)
                self.assertRegex(entry['source_commit'], r'^[0-9a-f]{40}$')
                self.assertRegex(entry['source_tree'], r'^[0-9a-f]{40}$')
                self.assertNotEqual(entry['source_commit'], previous)
                self.assertTrue(entry['committed_at_utc'].endswith('Z'))
                self.assertEqual(datetime.fromisoformat(
                    entry['committed_at_utc'].replace('Z', '+00:00')).utcoffset(),
                    timezone.utc.utcoffset(None))
                self.assertEqual(entry['source_commit_url'],
                                 'https://github.com/skyRolly/third-person-readable-maps/commit/' +
                                 entry['source_commit'])
                previous = entry['source_commit']
            self.assertEqual(generations[0]['source_commit'], row['first_followup_commit'])
            self.assertEqual(generations[0]['source_tree'], row['first_followup_tree'])
            self.assertEqual(generations[-1]['source_commit'], row['source_commit'])
            self.assertEqual(generations[-1]['source_tree'], row['source_tree'])
            self.assertEqual(generations[-1]['immediate_parent'], row['immediate_parent'])
            if group in self.candidates:
                self.assertEqual(self.transition[group]['candidate_head'], row['source_commit'])
                candidate = self.candidates[group]
                self.assertEqual(candidate['candidate_head'], row['source_commit'])
                self.assertNotEqual(candidate['source_commit'], row['source_commit'])
                self.assertIn('PENDING', candidate['static_linkage'])
                self.assertIn('docs/review-followup-round2-utc.json', candidate['static_linkage'])
                ancestry.verify_historical_pins(group, self.transition[group], ROOT)
            else:
                self.assertNotEqual(row['source_commit'], maintenance[group]['integrated_commit'])
                self.assertEqual(row['versions'], maintenance[group]['minecraft'])

    def test_selected_revision_two_binds_current_source_and_retains_revision_one(self):
        contract = sync.load_contract(ROOT)
        selected = load('release/legacy-verifier-contract.json')
        indexed = self.index['verifier_contract']
        self.assertEqual(selected['revision'], 2)
        self.assertEqual(contract['revision'], 2)
        self.assertEqual(indexed['selection'], 'release/legacy-verifier-contract.json')
        self.assertEqual(indexed['record'], 'release/verifier-contracts/legacy-r2.json')
        for field in ('schema', 'revision', 'sha256'):
            self.assertEqual(indexed[field], selected[field])
        self.assertEqual(indexed['required_paths'], 53)
        self.assertEqual(len(contract['files_sha256']), 53)
        self.assertEqual(set(contract['files_sha256']), set(sync.contract_paths(2)))
        source = self.index['groups']['1.21.9-1.21.10']['source_commit']
        self.assertEqual(indexed['source_commit'], source)
        self.assertEqual(contract['source_commit'], source)
        raw = (ROOT / 'release/verifier-contracts/legacy-r1.json').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         '6626c6a54e501c9e481e9c116c170eb1477b40bd5bf0a1fe7f166d682fc145d0')
        historical = sync.validate_contract_record(json.loads(raw))
        self.assertEqual(len(historical['files_sha256']), 49)
        self.assertEqual(set(contract['files_sha256']) - set(historical['files_sha256']),
                         set(sync.FOLLOWUP_CONTRACT_PATHS))


if __name__ == '__main__':
    unittest.main()
