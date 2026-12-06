"""Retain round-five sources and evidence independently of later proposal pins."""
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


class ReviewFollowupRoundFive(unittest.TestCase):
    def setUp(self):
        self.index = load('docs/review-followup-round5-utc.json')
        self.previous = load('docs/review-followup-round4-utc.json')
        self.candidates = load('docs/legacy-candidate-evidence.json')['groups']
        self.transition = load('tests/fixtures/candidate-credential-isolation-transition-round5.json')['groups']
        self.maintenance = load('release/maintenance-targets.json')['groups']

    def assert_utc(self, value):
        self.assertTrue(value.endswith('Z'))
        self.assertEqual(datetime.fromisoformat(value.replace('Z', '+00:00')).utcoffset(),
                         timezone.utc.utcoffset(None))

    def test_historical_registry_preserves_scope_and_separate_acceptance(self):
        self.assertEqual(hashlib.sha256((ROOT / 'docs/review-followup-round5-utc.json').read_bytes()).hexdigest(),
                         'ca4803656283725ae0cb74e83a3bb80a5d082c23501ac3dde6f5dff40def6b5a')
        self.assertEqual((self.index['schema'], self.index['round']), (1, 5))
        self.assertEqual(self.index['scope'], 'unmerged-review-followup-proposals')
        self.assertEqual(self.index['coordinator_source_commit'],
                         '5d80f333a493e39d5f415bdfe57b9685e39d0c29')
        for field in ('authorizes_release', 'authorizes_merge', 'risk_accepted'):
            self.assertIs(self.index[field], False)
        self.assert_utc(self.index['observed_at_utc'])
        self.assertEqual(set(self.index['groups']), set(self.previous['groups']))
        self.assertEqual(len(self.index['groups']), 13)
        self.assertEqual(sum(len(row['versions']) for row in self.index['groups'].values()), 48)
        reference = self.index.get('validation_evidence')
        validation = None
        if reference:
            self.assertEqual(reference['path'], 'docs/review-followup-round5-validation.json')
            self.assertEqual(hashlib.sha256((ROOT / reference['path']).read_bytes()).hexdigest(),
                             reference['sha256'])
            validation = load(reference['path'])
            self.assertEqual(set(validation['groups']), set(self.index['groups']))
            for field in ('risk_accepted', 'authorizes_merge', 'authorizes_release'):
                self.assertIs(validation[field], False)
        for group, row in self.index['groups'].items():
            for field in ('security', 'rehearsal', 'runtime_acceptance', 'independent_review'):
                self.assertEqual(row[field]['state'], 'pending')
            for field in ('ci', 'build', 'static', 'mixin_runtime_matrix'):
                if validation is None:
                    self.assertEqual(row[field], {'state': 'pending'})
                else:
                    observed = validation['groups'][group]
                    for identity in ('source_commit', 'source_tree'):
                        self.assertEqual(observed[identity], row[identity])
                        self.assertEqual(row[field][identity], row[identity])
                    self.assertEqual(observed[field]['result'], 'passed')
                    self.assertEqual(row[field]['state'], 'observed')
                    self.assertEqual(row[field]['result'], 'passed')
                    self.assertEqual(row[field]['evidence'],
                                     dict(reference, group=group, section=field))
            self.assertIs(row['security']['risk_accepted'], False)
            inspected = row['source_observation']
            self.assertEqual(inspected['source_commit'], row['source_commit'])
            self.assertEqual(inspected['source_tree'], row['source_tree'])
            self.assertIn('not validation or acceptance', inspected['scope'])

    def test_every_historical_head_retains_its_exact_parent_chain(self):
        retained = self.index['historical_followup_index']
        self.assertEqual(retained['path'], 'docs/review-followup-round4-utc.json')
        self.assertEqual(retained['sha256'],
                         '98e3cf759b46ea1c129204b6b102da1e25f55ab4323cd51f21419e81c3e89b2b')
        self.assertEqual(hashlib.sha256((ROOT / retained['path']).read_bytes()).hexdigest(),
                         retained['sha256'])
        for group, row in self.index['groups'].items():
            prior = self.previous['groups'][group]
            for field in ('pull_request', 'branch', 'versions'):
                self.assertEqual(row[field], prior[field])
            self.assertEqual(row['starting_baseline_head'], prior['source_commit'])
            self.assertEqual(row['starting_baseline_tree'], prior['source_tree'])
            parent = row['starting_baseline_head']
            generations = row['followup_generations']
            self.assertTrue(generations)
            self.assertEqual([entry['generation'] for entry in generations],
                             list(range(1, len(generations) + 1)))
            for entry in generations:
                self.assertEqual(entry['immediate_parent'], parent)
                self.assertNotEqual(entry['source_commit'], parent)
                self.assertRegex(entry['source_commit'], r'^[0-9a-f]{40}$')
                self.assertRegex(entry['source_tree'], r'^[0-9a-f]{40}$')
                self.assert_utc(entry['committed_at_utc'])
                self.assertEqual(entry['source_commit_url'],
                                 'https://github.com/skyRolly/third-person-readable-maps/commit/' +
                                 entry['source_commit'])
                parent = entry['source_commit']
            self.assertEqual(generations[0]['source_commit'], row['first_followup_commit'])
            self.assertEqual(generations[0]['source_tree'], row['first_followup_tree'])
            for field in ('source_commit', 'source_tree', 'immediate_parent', 'source_commit_url'):
                self.assertEqual(generations[-1][field], row[field])
            if group in self.candidates:
                candidate = self.candidates[group]
                self.assertEqual(self.transition[group]['candidate_head'], row['source_commit'])
                self.assertNotEqual(candidate['source_commit'], row['source_commit'])
                ancestry.verify_historical_pins(group, self.transition[group], ROOT)
            else:
                self.assertNotEqual(row['source_commit'], self.maintenance[group]['integrated_commit'])
                self.assertEqual(row['versions'], self.maintenance[group]['minecraft'])

    def test_historical_contract_retains_complete_windows_ownership(self):
        contract = sync.validate_contract_record(load('release/verifier-contracts/legacy-r5.json'))
        indexed = self.index['verifier_contract']
        self.assertEqual((contract['revision'], indexed['revision']), (5, 5))
        self.assertEqual(indexed['selection'], 'release/legacy-verifier-contract.json')
        self.assertEqual(indexed['record'], 'release/verifier-contracts/legacy-r5.json')
        self.assertEqual(indexed['schema'], 1)
        self.assertEqual(indexed['sha256'], hashlib.sha256((ROOT / indexed['record']).read_bytes()).hexdigest())
        self.assertEqual(indexed['sha256'],
                         '1ad63e434426369c29a5d4dcec19bb44c7eb816640422ae864b501f89cbd7bb3')
        self.assertEqual(indexed['required_paths'], 70)
        self.assertEqual(set(contract['files_sha256']), set(sync.contract_paths(5)))
        self.assertEqual(len(contract['files_sha256']), 70)
        source = self.index['groups']['1.21.9-1.21.10']['source_commit']
        self.assertEqual(indexed['source_commit'], source)
        self.assertEqual(contract['source_commit'], source)
        for revision, digest in [(1, '6626c6a54e501c9e481e9c116c170eb1477b40bd5bf0a1fe7f166d682fc145d0'),
                                 (2, '129597aed71e10a9eafad600d1d30d5792ebd628637297b5bcfc544c38384b34'),
                                 (3, '493cf85a5b2d03cd3fd6c8a2af8bfb80182c222b78b2c61ad301f178a65aebcf'),
                                 (4, 'a50b944c853b3850ad3f4582848c0757b91b137b70d48e6a4f6e270065e32240')]:
            raw = (ROOT / ('release/verifier-contracts/legacy-r' + str(revision) + '.json')).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            sync.validate_contract_record(json.loads(raw))
        prior = load('release/verifier-contracts/legacy-r4.json')
        self.assertEqual(set(contract['files_sha256']) - set(prior['files_sha256']),
                         {'scripts/windows_process_owner.py', 'tests/test_windows_process_owner.py',
                          'tests/test_windows_local_cancellation.py'})

    def test_historical_prepared_proofs_preserve_all_retained_witnesses(self):
        path = ROOT / 'tests/fixtures/candidate-credential-isolation-transition-round5.json'
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                         '5f210d459b2bbf9ec442f10e1d2d27dbdd9e80ef662188e5d85eef8500585d1b')
        self.assertEqual(len(self.transition), 10)
        for group, row in self.transition.items():
            reference = row['prepared_ancestry_proof']
            self.assertEqual(reference['path'], 'docs/candidate-ancestry-proofs/round5-' + group + '.json')
            self.assertEqual(reference['candidate_head'], row['candidate_head'])
            raw = ancestry.read_proof(group, reference, ROOT)
            ancestry.validate_proof(raw, group, row)
            current = json.loads(raw)
            old = load('docs/candidate-ancestry-proofs/round4-' + group + '.json')
            self.assertEqual(old['pins']['candidate_head'], self.previous['groups'][group]['source_commit'])
            for field in ancestry.FIELDS[:-1]:
                self.assertEqual(current['pins'][field], old['pins'][field])
            self.assertEqual(current['handover_previous_head'], old['handover_previous_head'])
            for commit, encoded in old['commits'].items():
                self.assertEqual(current['commits'][commit], encoded)

    def test_inventory_policy_distinguishes_resolution_inputs_and_changed_producer_controls(self):
        evidence = load('docs/dependency-evidence/review-followup-round5-source-and-inventory.json')
        self.assertEqual(evidence['scope'], 'repository-input-comparison-and-separate-producer-observations')
        self.assertEqual(evidence['historical_registry'], self.index['historical_followup_index'])
        self.assertEqual(evidence['current_registry'], 'docs/review-followup-round5-utc.json')
        for field in ('fresh_security_scan_observed', 'authorizes_submission', 'risk_accepted'):
            self.assertIs(evidence[field], False)
        historical = evidence['historical_policy']
        self.assertEqual(historical['path'], 'tests/fixtures/dependency-submission-policy-round4.json')
        self.assertEqual(historical['sha256'],
                         '6cdc0748ca9695d90457b727b3624a40e50fca5320e11cabc2350dfd587e4f82')
        self.assertEqual(hashlib.sha256((ROOT / historical['path']).read_bytes()).hexdigest(), historical['sha256'])
        retained_policy = 'tests/fixtures/dependency-submission-policy-round5.json'
        self.assertEqual(hashlib.sha256((ROOT / retained_policy).read_bytes()).hexdigest(),
                         '0cecc223430d8ec2d360f80214a11d773b3fc5e362b0b59023c17b1a2dd82698')
        old_policy, policy = load(historical['path']), load(retained_policy)
        self.assertIs(policy['enabled'], False)
        self.assertIs(policy['monitoring_coverage_approved'], False)
        self.assertEqual(policy['push_inventory_pins'], {})
        self.assertEqual(set(evidence['groups']), set(self.index['groups']))
        for group, source in self.index['groups'].items():
            row = evidence['groups'][group]
            prior = self.previous['groups'][group]
            number = source['pull_request'].rsplit('/', 1)[-1]
            for field in ('source_commit', 'source_tree'):
                self.assertEqual(row[field], source[field])
                self.assertEqual(row['previous_' + field], prior[field])
                self.assertEqual(policy['inventory_pins'][number][field], source[field])
            retained_digest = old_policy['inventory_pins'][number]['manifests_digest']
            self.assertEqual(row['retained_manifests_digest'], retained_digest)
            self.assertEqual(policy['inventory_pins'][number]['manifests_digest'], retained_digest)
            self.assertEqual(row['inventory_scope'], 'expected-reviewed-allowlist-only')
            inputs = row['unchanged_resolution_inputs']
            self.assertTrue({'build.gradle', 'settings.gradle', 'gradle.properties',
                             '.github/gradle/no-github-credentials.init.gradle'} <= set(inputs))
            self.assertFalse(set(inputs) & set(row['changed_paths']))
            self.assertNotIn('scripts/verify_dependency_snapshot_source.py', inputs)
            guards = row['source_guards']
            self.assertFalse(guards['scripts/verify_dependency_snapshot_source.py']['unchanged'])
            self.assertTrue(guards['scripts/verify_gradle_wrapper.py']['unchanged'])
            workflow = row['producer_workflow']
            self.assertIs(workflow['producer_job_unchanged'], False)
            self.assertNotEqual(workflow['previous_dependency_graph_job_sha256'],
                                workflow['current_dependency_graph_job_sha256'])
            self.assertEqual(workflow['previous_workflow_context_sha256'],
                             workflow['current_workflow_context_sha256'])

    def test_hosted_graph_observations_remain_bound_to_the_historical_source(self):
        evidence = load('docs/dependency-evidence/review-followup-round5-source-and-inventory.json')
        self.assertIs(type(evidence['fresh_hosted_graph_observed']), bool)
        policy = load('tests/fixtures/dependency-submission-policy-round5.json')
        for group, row in evidence['groups'].items():
            observed = row['hosted_graph']
            if not evidence['fresh_hosted_graph_observed']:
                self.assertEqual(observed, {'state': 'pending'})
                continue
            source = self.index['groups'][group]
            number = source['pull_request'].rsplit('/', 1)[-1]
            self.assertEqual(observed['source_commit'], source['source_commit'])
            self.assertEqual(observed['source_tree'], source['source_tree'])
            self.assertEqual(observed['manifests_digest'], policy['inventory_pins'][number]['manifests_digest'])
            self.assertEqual(observed['snapshot_ref'], 'refs/pull/' + number + '/merge')
            self.assertEqual(observed['snapshot_sha'], source['source_commit'])
            self.assertEqual(observed['job_conclusion'], 'success')
            for field in ('run_id', 'run_attempt', 'job_id', 'job_attempt', 'artifact_id', 'artifact_size'):
                self.assertIs(type(observed[field]), int)
                self.assertGreater(observed[field], 0)
            for field in ('artifact_sha256', 'snapshot_sha256'):
                self.assertRegex(observed[field], r'^[0-9a-f]{64}$')
            for field in ('job_started_at_utc', 'job_completed_at_utc'):
                self.assert_utc(observed[field])


if __name__ == '__main__':
    unittest.main()
