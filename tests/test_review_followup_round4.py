"""Keep the immutable round-4 proposal identities readable after later rounds."""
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


def load(path):
    return json.loads((ROOT / path).read_text(encoding='utf-8'))


class ReviewFollowupRoundFour(unittest.TestCase):
    def setUp(self):
        self.index = load('docs/review-followup-round4-utc.json')
        self.old = load('docs/review-followup-round3-utc.json')
        self.transition = load('docs/candidate-credential-isolation-transition.json')['groups']
        self.candidates = load('docs/legacy-candidate-evidence.json')['groups']

    def assert_utc(self, stamp):
        self.assertTrue(stamp.endswith('Z'))
        self.assertEqual(datetime.fromisoformat(stamp.replace('Z', '+00:00')).utcoffset(),
                         timezone.utc.utcoffset(None))

    def test_historical_registry_retains_all_versions_and_pending_requirements(self):
        self.assertEqual(hashlib.sha256((ROOT / 'docs/review-followup-round4-utc.json').read_bytes()).hexdigest(),
                         '98e3cf759b46ea1c129204b6b102da1e25f55ab4323cd51f21419e81c3e89b2b')
        self.assertEqual((self.index['schema'], self.index['round']), (1, 4))
        self.assertEqual(self.index['scope'], 'unmerged-review-followup-proposals')
        self.assertEqual(self.index['coordinator_source_commit'],
                         'b4a7c8be87a7ed11431ddd4b5040230d014c014a')
        for field in ('authorizes_release', 'authorizes_merge', 'risk_accepted'):
            self.assertIs(self.index[field], False)
        self.assert_utc(self.index['observed_at_utc'])
        self.assertEqual(set(self.index['groups']), set(self.old['groups']))
        self.assertEqual(len(self.index['groups']), 13)
        self.assertEqual(sum(len(row['versions']) for row in self.index['groups'].values()), 48)
        for row in self.index['groups'].values():
            for field in ('ci', 'build', 'static', 'mixin_runtime_matrix', 'security',
                          'rehearsal', 'runtime_acceptance', 'independent_review'):
                self.assertEqual(row[field]['state'], 'pending')
            self.assertIs(row['security']['risk_accepted'], False)

    def test_historical_heads_retain_round_three_baselines_and_ordered_generations(self):
        historical = self.index['historical_followup_index']
        self.assertEqual(historical['path'], 'docs/review-followup-round3-utc.json')
        self.assertEqual(historical['sha256'],
                         'e970b9e5be7ee611507c3532bc9b8ecda82aa6036774686dcc420a3e26656431')
        self.assertEqual(hashlib.sha256((ROOT / historical['path']).read_bytes()).hexdigest(),
                         historical['sha256'])
        maintenance = load('release/maintenance-targets.json')['groups']
        for group, row in self.index['groups'].items():
            old = self.old['groups'][group]
            for field in ('pull_request', 'branch', 'versions'):
                self.assertEqual(row[field], old[field])
            self.assertEqual(row['starting_baseline_head'], old['source_commit'])
            self.assertEqual(row['starting_baseline_tree'], old['source_tree'])
            tested = row['locally_tested_source']
            self.assertRegex(tested['source_commit'], r'^[0-9a-f]{40}$')
            self.assertEqual(tested['source_tree'], row['source_tree'])
            self.assertIn('not hosted validation or security acceptance', tested['scope'])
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
                self.assertNotEqual(candidate['source_commit'], row['source_commit'])
                ancestry.verify_historical_pins(group, self.transition[group], ROOT)
            else:
                self.assertNotEqual(row['source_commit'], maintenance[group]['integrated_commit'])
                self.assertEqual(row['versions'], maintenance[group]['minecraft'])

    def test_retained_revision_four_binds_its_recorded_source_without_rewriting_history(self):
        contract = sync.validate_contract_record(load('release/verifier-contracts/legacy-r4.json'))
        indexed = self.index['verifier_contract']
        self.assertEqual(contract['revision'], indexed['revision'])
        self.assertEqual(indexed['revision'], 4)
        self.assertEqual(indexed['selection'], 'release/legacy-verifier-contract.json')
        self.assertEqual(indexed['record'], 'release/verifier-contracts/legacy-r4.json')
        self.assertEqual(indexed['schema'], 1)
        self.assertEqual(indexed['sha256'], hashlib.sha256(
            (ROOT / indexed['record']).read_bytes()).hexdigest())
        self.assertEqual(indexed['sha256'],
                         'a50b944c853b3850ad3f4582848c0757b91b137b70d48e6a4f6e270065e32240')
        self.assertEqual(indexed['required_paths'], 67)
        self.assertEqual(len(contract['files_sha256']), 67)
        self.assertEqual(set(contract['files_sha256']), set(sync.contract_paths(4)))
        source = self.index['groups']['1.21.9-1.21.10']['source_commit']
        self.assertEqual(indexed['source_commit'], source)
        self.assertEqual(contract['source_commit'], source)
        for revision, digest in [(1, '6626c6a54e501c9e481e9c116c170eb1477b40bd5bf0a1fe7f166d682fc145d0'),
                                 (2, '129597aed71e10a9eafad600d1d30d5792ebd628637297b5bcfc544c38384b34'),
                                 (3, '493cf85a5b2d03cd3fd6c8a2af8bfb80182c222b78b2c61ad301f178a65aebcf')]:
            raw = (ROOT / ('release/verifier-contracts/legacy-r' + str(revision) + '.json')).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            sync.validate_contract_record(json.loads(raw))
        historical = load('release/verifier-contracts/legacy-r3.json')
        self.assertEqual(set(contract['files_sha256']) - set(historical['files_sha256']),
                         set(sync.ROUND_FOUR_CONTRACT_PATHS))

    def test_retained_inventory_is_an_expected_allowlist_without_fresh_result_claims(self):
        evidence = load('docs/dependency-evidence/review-followup-round4-inventory-equivalence.json')
        self.assertEqual(evidence['schema'], 1)
        self.assertEqual(evidence['scope'], 'repository-input-equivalence-only')
        for field in ('fresh_hosted_graph_observed', 'fresh_security_scan_observed',
                      'authorizes_submission', 'risk_accepted'):
            self.assertIs(evidence[field], False)
        self.assertEqual(evidence['historical_registry'], self.index['historical_followup_index'])
        self.assertEqual(evidence['current_registry'], 'docs/review-followup-round4-utc.json')
        self.assertEqual(evidence['historical_policy']['coordinator_source_commit'],
                         self.index['coordinator_source_commit'])
        historical_path = evidence['historical_policy']['path']
        self.assertEqual(historical_path, 'tests/fixtures/dependency-submission-policy-round3.json')
        self.assertEqual(hashlib.sha256((ROOT / historical_path).read_bytes()).hexdigest(),
                         evidence['historical_policy']['sha256'])
        historical_policy = load(historical_path)
        policy_path = 'tests/fixtures/dependency-submission-policy-round4.json'
        self.assertEqual(hashlib.sha256((ROOT / policy_path).read_bytes()).hexdigest(),
                         '6cdc0748ca9695d90457b727b3624a40e50fca5320e11cabc2350dfd587e4f82')
        policy = load(policy_path)
        self.assertIs(policy['enabled'], False)
        self.assertIs(policy['monitoring_coverage_approved'], False)
        self.assertEqual(policy['push_inventory_pins'], {})
        self.assertEqual(set(evidence['groups']), set(self.index['groups']))
        for group, source in self.index['groups'].items():
            row = evidence['groups'][group]
            old = self.old['groups'][group]
            number = source['pull_request'].rsplit('/', 1)[-1]
            self.assertEqual(row['pull_request'], source['pull_request'])
            for key in ('source_commit', 'source_tree'):
                self.assertEqual(row[key], source[key])
                self.assertEqual(row['previous_' + key], old[key])
                self.assertEqual(historical_policy['inventory_pins'][number][key], old[key])
                self.assertEqual(policy['inventory_pins'][number][key], source[key])
            self.assertEqual(row['locally_tested_commit'], source['locally_tested_source']['source_commit'])
            self.assertEqual(row['locally_tested_tree'], source['source_tree'])
            self.assertIs(row['published_tree_matches_locally_tested_tree'], True)
            self.assertEqual(row['inventory_scope'], 'expected-reviewed-allowlist-only')
            retained = historical_policy['inventory_pins'][number]['manifests_digest']
            self.assertEqual(row['retained_manifests_digest'], retained)
            self.assertEqual(policy['inventory_pins'][number]['manifests_digest'], retained)
            inputs = row['unchanged_inputs']
            self.assertTrue({'build.gradle', 'settings.gradle', 'gradle.properties',
                             'scripts/verify_dependency_snapshot_source.py',
                             'scripts/verify_gradle_wrapper.py'} <= set(inputs))
            self.assertFalse(set(inputs) & set(row['changed_paths']))
            for identity in inputs.values():
                self.assertIn(identity['mode'], ('100644', '100755'))
                self.assertRegex(identity['git_blob'], r'^[0-9a-f]{40}$')
                self.assertRegex(identity['sha256'], r'^[0-9a-f]{64}$')
            workflow = row['producer_workflow']
            self.assertEqual(workflow['path'], '.github/workflows/ci.yml')
            for key, value in workflow.items():
                if key.endswith('sha256'):
                    self.assertRegex(value, r'^[0-9a-f]{64}$')


if __name__ == '__main__':
    unittest.main()
