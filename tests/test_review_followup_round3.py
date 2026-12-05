"""Bind current proposal identities without relabeling historical evidence."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_monitoring_ancestry as ancestry
import check_candidate_shared_sync as sync
import release
import submit_dependency_snapshot as submission


def load(path):
    return json.loads((ROOT / path).read_text(encoding='utf-8'))


class ReviewFollowupRoundThree(unittest.TestCase):
    def setUp(self):
        self.index = load('docs/review-followup-round3-utc.json')
        self.old = load('docs/review-followup-round2-utc.json')
        self.transition = load('docs/candidate-credential-isolation-transition.json')['groups']
        self.candidates = load('docs/legacy-candidate-evidence.json')['groups']

    def assert_utc(self, stamp):
        self.assertTrue(stamp.endswith('Z'))
        self.assertEqual(datetime.fromisoformat(stamp.replace('Z', '+00:00')).utcoffset(),
                         timezone.utc.utcoffset(None))

    def test_current_registry_retains_all_versions_and_pending_requirements(self):
        self.assertEqual((self.index['schema'], self.index['round']), (1, 3))
        self.assertEqual(self.index['scope'], 'unmerged-review-followup-proposals')
        self.assertEqual(self.index['coordinator_source_commit'],
                         '70d918de94f975dbbeb9caddfe6d15e30476c8b9')
        for field in ('authorizes_release', 'authorizes_merge', 'risk_accepted'):
            self.assertIs(self.index[field], False)
        self.assert_utc(self.index['observed_at_utc'])
        self.assertEqual(set(self.index['groups']), set(self.old['groups']))
        self.assertEqual(len(self.index['groups']), 13)
        self.assertEqual(sum(len(row['versions']) for row in self.index['groups'].values()), 48)
        self.assertEqual(submission.REGISTRY_PATH, 'docs/review-followup-round3-utc.json')
        self.assertEqual(release.CANDIDATE_SOURCES, ROOT / submission.REGISTRY_PATH)
        for row in self.index['groups'].values():
            for field in ('ci', 'build', 'static', 'mixin_runtime_matrix', 'security',
                          'rehearsal', 'runtime_acceptance', 'independent_review'):
                self.assertEqual(row[field]['state'], 'pending')
            self.assertIs(row['security']['risk_accepted'], False)

    def test_current_heads_retain_round_two_baselines_and_ordered_generations(self):
        historical = self.index['historical_followup_index']
        self.assertEqual(historical['path'], 'docs/review-followup-round2-utc.json')
        self.assertEqual(historical['sha256'],
                         '3c7f81df0074b8c18474a171b1ff54024a8d599df38fe4058886e76c28086704')
        self.assertEqual(hashlib.sha256((ROOT / historical['path']).read_bytes()).hexdigest(),
                         historical['sha256'])
        maintenance = load('release/maintenance-targets.json')['groups']
        for group, row in self.index['groups'].items():
            old = self.old['groups'][group]
            for field in ('pull_request', 'branch', 'versions'):
                self.assertEqual(row[field], old[field])
            self.assertEqual(row['starting_baseline_head'], old['source_commit'])
            self.assertEqual(row['starting_baseline_tree'], old['source_tree'])
            previous = row['starting_baseline_head']
            generations = row['followup_generations']
            self.assertTrue(generations)
            self.assertEqual([entry['generation'] for entry in generations],
                             list(range(1, len(generations) + 1)))
            for entry in generations:
                self.assertEqual(entry['immediate_parent'], previous)
                self.assertRegex(entry['source_commit'], r'^[0-9a-f]{40}$')
                self.assertRegex(entry['source_tree'], r'^[0-9a-f]{40}$')
                self.assertNotEqual(entry['source_commit'], previous)
                self.assert_utc(entry['committed_at_utc'])
                self.assertEqual(entry['source_commit_url'],
                                 'https://github.com/skyRolly/third-person-readable-maps/commit/' +
                                 entry['source_commit'])
                previous = entry['source_commit']
            self.assertEqual(generations[0]['source_commit'], row['first_followup_commit'])
            self.assertEqual(generations[0]['source_tree'], row['first_followup_tree'])
            for field in ('source_commit', 'source_tree', 'immediate_parent', 'source_commit_url'):
                self.assertEqual(generations[-1][field], row[field])
            if group in self.candidates:
                candidate = self.candidates[group]
                self.assertEqual(candidate['candidate_head'], row['source_commit'])
                self.assertEqual(self.transition[group]['candidate_head'], row['source_commit'])
                self.assertNotEqual(candidate['source_commit'], row['source_commit'])
                self.assertIn('review-followup-round3-utc.json', candidate['static_linkage'])
                ancestry.verify_historical_pins(group, self.transition[group], ROOT)
            else:
                self.assertNotEqual(row['source_commit'], maintenance[group]['integrated_commit'])
                self.assertEqual(row['versions'], maintenance[group]['minecraft'])

    def test_selected_revision_three_binds_the_current_source_without_rewriting_history(self):
        contract = sync.load_contract(ROOT)
        indexed = self.index['verifier_contract']
        self.assertEqual(contract['revision'], indexed['revision'])
        self.assertEqual(indexed['revision'], 3)
        self.assertEqual(indexed['selection'], 'release/legacy-verifier-contract.json')
        self.assertEqual(indexed['record'], 'release/verifier-contracts/legacy-r3.json')
        self.assertEqual(indexed['schema'], 1)
        self.assertEqual(indexed['sha256'], hashlib.sha256(
            (ROOT / indexed['record']).read_bytes()).hexdigest())
        self.assertEqual(indexed['required_paths'], 63)
        self.assertEqual(len(contract['files_sha256']), 63)
        self.assertEqual(set(contract['files_sha256']), set(sync.contract_paths(3)))
        source = self.index['groups']['1.21.9-1.21.10']['source_commit']
        self.assertEqual(indexed['source_commit'], source)
        self.assertEqual(contract['source_commit'], source)
        for revision, digest in [(1, '6626c6a54e501c9e481e9c116c170eb1477b40bd5bf0a1fe7f166d682fc145d0'),
                                 (2, '129597aed71e10a9eafad600d1d30d5792ebd628637297b5bcfc544c38384b34')]:
            raw = (ROOT / ('release/verifier-contracts/legacy-r' + str(revision) + '.json')).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            sync.validate_contract_record(json.loads(raw))
        historical = load('release/verifier-contracts/legacy-r2.json')
        self.assertEqual(set(contract['files_sha256']) - set(historical['files_sha256']),
                         set(sync.ROUND_THREE_CONTRACT_PATHS))


if __name__ == '__main__':
    unittest.main()
