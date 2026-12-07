"""Keep current proposal identities separate from retained acceptance evidence."""
import base64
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


def read(path):
    return json.loads((ROOT / path).read_text(encoding='ascii'))


def sha(path):
    return hashlib.sha256((ROOT / path).read_bytes()).hexdigest()


class ReviewFollowupRoundEight(unittest.TestCase):
    def setUp(self):
        self.index = read('docs/review-followup-round8-utc.json')
        self.previous = read('docs/review-followup-round7-utc.json')
        self.policy = read('docs/dependency-submission-policy.json')
        self.old_policy = read('tests/fixtures/dependency-submission-policy-round7.json')
        self.transition = read('docs/candidate-credential-isolation-transition.json')['groups']
        self.old_transition = read('tests/fixtures/candidate-credential-isolation-transition-round7.json')['groups']
        self.candidates = read('docs/legacy-candidate-evidence.json')['groups']
        self.evidence = read('docs/dependency-evidence/review-followup-round8-source-and-inventory.json')

    def assert_utc(self, value):
        self.assertTrue(value.endswith('Z'))
        self.assertEqual(datetime.fromisoformat(value.replace('Z', '+00:00')).utcoffset(),
                         timezone.utc.utcoffset(None))

    def test_current_consumers_select_the_existing_round_eight_registry(self):
        self.assertEqual(submission.REGISTRY_PATH, 'docs/review-followup-round8-utc.json')
        self.assertEqual(release.CANDIDATE_SOURCES, ROOT / submission.REGISTRY_PATH)
        workflow = (ROOT / '.github/workflows/dependency-submission-isolated.yml').read_text(encoding='ascii')
        self.assertEqual(workflow.count('            docs/review-followup-round8-utc.json'), 3)
        self.assertNotIn('docs/review-followup-round7-utc.json', workflow)
        self.assertEqual((self.index['schema'], self.index['round']), (1, 8))
        self.assertEqual(self.index['scope'], 'unmerged-review-followup-proposals')
        self.assertEqual(self.index['coordinator_source_commit'], 'c1ff0a67f7ddbd7ab5b1d5a30f275bc0a380c0a9')
        self.assertEqual(len(self.index['groups']), 13)
        self.assertEqual(set(self.index['groups']), set(self.previous['groups']))
        self.assertEqual(sum(len(row['versions']) for row in self.index['groups'].values()), 48)
        for field in ('authorizes_merge', 'authorizes_release', 'risk_accepted'):
            self.assertIs(self.index[field], False)
        self.assert_utc(self.index['observed_at_utc'])

    def test_historical_round_seven_records_remain_byte_identical(self):
        expected = {
            'docs/review-followup-round7-utc.json': '22a16b0432a01ba810876b7ba0b6a63ab8d862804546786e7b8ab2e7240b83a1',
            'docs/review-followup-round7-validation.json': '32987e29aa9c244d0f18ccbc3335083860072ab881c1c58afa67ee0996fac1db',
            'docs/dependency-evidence/review-followup-round7-source-and-inventory.json': '2aa9ad12e83bcf204eac3c9d4c52ad621576df5691590da341f64a72308e6666',
            'release/verifier-contracts/legacy-r7.json': '346db329d74e908dd1e04e2f3fe24a06bd800abf54986419f4cce892ee71d890',
            'tests/fixtures/dependency-submission-policy-round7.json': '34fd6c5fdc06c6bfdc1168fe8d2785e13c390257d48c3780c0c5dfa55a5ba7f8',
            'tests/fixtures/candidate-credential-isolation-transition-round7.json': '288b271e6f0a37d12d8c903879555276060db09b85371d90b9734a493e993994',
            'tests/fixtures/legacy-candidate-evidence-round7.json': 'cc7185b3b75d8503b4aa55a00fca681844d5c803ff8f1981bfad03c651bb1bbe',
            'tests/fixtures/legacy-verifier-contract-round7.json': 'ce9492d795b4cefab4e726ebc36dfda79cf8a03ad24613f10601599eb796e940',
        }
        for path, value in expected.items():
            with self.subTest(path=path):
                self.assertEqual(sha(path), value)
        reference = self.index['historical_followup_index']
        self.assertEqual(reference, {'path': 'docs/review-followup-round7-utc.json',
                                     'sha256': expected['docs/review-followup-round7-utc.json']})

    def test_each_advanced_source_retains_its_complete_immediate_parent_chain(self):
        maintenance = read('release/maintenance-targets.json')['groups']
        for group, row in self.index['groups'].items():
            prior = self.previous['groups'][group]
            for field in ('pull_request', 'branch', 'versions'):
                self.assertEqual(row[field], prior[field])
            self.assertEqual(row['starting_baseline_head'], prior['source_commit'])
            self.assertEqual(row['starting_baseline_tree'], prior['source_tree'])
            parent = prior['source_commit']
            generations = row['followup_generations']
            self.assertTrue(generations)
            self.assertEqual([item['generation'] for item in generations], list(range(1, len(generations) + 1)))
            for item in generations:
                self.assertEqual(item['immediate_parent'], parent)
                self.assertNotEqual(item['source_commit'], parent)
                self.assertRegex(item['source_commit'], r'^[0-9a-f]{40}$')
                self.assertRegex(item['source_tree'], r'^[0-9a-f]{40}$')
                self.assert_utc(item['committed_at_utc'])
                self.assertEqual(item['source_commit_url'],
                    'https://github.com/skyRolly/third-person-readable-maps/commit/' + item['source_commit'])
                parent = item['source_commit']
            self.assertEqual(row['first_followup_commit'], generations[0]['source_commit'])
            self.assertEqual(row['first_followup_tree'], generations[0]['source_tree'])
            for field in ('source_commit', 'source_tree', 'immediate_parent', 'source_commit_url'):
                self.assertEqual(row[field], generations[-1][field])
            if group in self.transition:
                self.assertEqual(row['source_commit'], self.transition[group]['candidate_head'])
                self.assertEqual(row['source_commit'], self.candidates[group]['candidate_head'])
                self.assertNotEqual(row['source_commit'], self.candidates[group]['source_commit'])
            else:
                self.assertNotEqual(row['source_commit'], maintenance[group]['integrated_commit'])
                self.assertEqual(row['versions'], maintenance[group]['minecraft'])
                self.assertTrue(release.registered_maintenance_candidate(group, row['branch'], row['source_commit']))

    def test_new_contract_retains_all_seventy_paths_and_all_historical_revisions(self):
        selection = read('release/legacy-verifier-contract.json')
        contract = sync.load_contract(ROOT)
        self.assertEqual(selection['revision'], 8)
        self.assertEqual(contract['revision'], 8)
        self.assertEqual(set(contract['files_sha256']), set(sync.contract_paths(7)))
        self.assertEqual(set(contract['files_sha256']), set(sync.contract_paths(8)))
        self.assertEqual(len(contract['files_sha256']), 70)
        indexed = self.index['verifier_contract']
        self.assertEqual(indexed['record'], 'release/verifier-contracts/legacy-r8.json')
        self.assertEqual(indexed['selection'], 'release/legacy-verifier-contract.json')
        self.assertEqual(indexed['sha256'], selection['sha256'])
        self.assertEqual(indexed['sha256'], sha(indexed['record']))
        self.assertEqual(indexed['required_paths'], 70)
        self.assertEqual(indexed['source_commit'], self.index['groups']['1.21.9-1.21.10']['source_commit'])
        self.assertEqual(contract['source_commit'], indexed['source_commit'])
        for revision in range(1, 8):
            historical = sync.validate_contract_record(read('release/verifier-contracts/legacy-r' + str(revision) + '.json'))
            self.assertEqual(set(historical['files_sha256']), set(sync.contract_paths(revision)))

    def test_all_ten_new_proofs_preserve_every_retained_authenticated_commit(self):
        self.assertEqual(len(self.transition), 10)
        for group, row in self.transition.items():
            old = self.old_transition[group]
            for field, value in old.items():
                if field not in ('candidate_head', 'prepared_ancestry_proof'):
                    self.assertEqual(row[field], value)
            ancestry.verify_historical_pins(group, row, ROOT)
            reference = row['prepared_ancestry_proof']
            self.assertEqual(reference['path'], 'docs/candidate-ancestry-proofs/round8-' + group + '.json')
            self.assertEqual(reference['candidate_head'], row['candidate_head'])
            raw = ancestry.read_proof(group, reference, ROOT)
            ancestry.validate_proof(raw, group, row)
            current = json.loads(raw)
            previous = read(old['prepared_ancestry_proof']['path'])
            for commit, encoded in previous['commits'].items():
                self.assertEqual(current['commits'][commit], encoded)
            for generation in self.index['groups'][group]['followup_generations']:
                commit = generation['source_commit']
                decoded = base64.b64decode(current['commits'][commit], validate=True)
                self.assertEqual(ancestry.commit_parents(commit, decoded), [generation['immediate_parent']])

    def test_policy_pins_require_complete_fresh_inventory_observations(self):
        self.assertIs(self.policy['enabled'], False)
        self.assertIs(self.policy['monitoring_coverage_approved'], False)
        self.assertEqual(self.policy['push_inventory_pins'], {})
        for field, value in self.old_policy.items():
            if field not in ('inventory_pins', 'coverage_status'):
                self.assertEqual(self.policy[field], value)
        self.assertEqual(self.evidence['historical_registry'], self.index['historical_followup_index'])
        self.assertEqual(self.evidence['current_registry'], 'docs/review-followup-round8-utc.json')
        self.assertEqual(set(self.evidence['groups']), set(self.index['groups']))
        self.assertIs(self.evidence['fresh_hosted_graph_observed'], True)
        for field in ('fresh_security_scan_observed', 'authorizes_submission', 'risk_accepted'):
            self.assertIs(self.evidence[field], False)
        historical = self.evidence['historical_policy']
        self.assertEqual(historical['path'], 'tests/fixtures/dependency-submission-policy-round7.json')
        self.assertEqual(historical['sha256'], sha(historical['path']))
        for group, source in self.index['groups'].items():
            row = self.evidence['groups'][group]
            prior = self.previous['groups'][group]
            number = source['pull_request'].rsplit('/', 1)[-1]
            pin = self.policy['inventory_pins'][number]
            for field in ('source_commit', 'source_tree'):
                self.assertEqual(row[field], source[field])
                self.assertEqual(row['previous_' + field], prior[field])
                self.assertEqual(pin[field], source[field])
            self.assertEqual(pin['manifests_digest'], self.old_policy['inventory_pins'][number]['manifests_digest'])
            self.assertEqual(row['retained_manifests_digest'], pin['manifests_digest'])
            self.assertFalse(set(row['unchanged_resolution_inputs']) & set(row['changed_paths']))
            self.assertTrue({'build.gradle', 'settings.gradle', 'gradle.properties',
                '.github/gradle/no-github-credentials.init.gradle'} <= set(row['unchanged_resolution_inputs']))
            for guard in row['source_guards'].values():
                self.assertEqual(guard['unchanged'], guard['previous'] == guard['current'])
            workflow = row['producer_workflow']
            self.assertEqual(workflow['producer_job_unchanged'],
                workflow['previous_dependency_graph_job_sha256'] == workflow['current_dependency_graph_job_sha256'])
            graph = row['hosted_graph']
            self.assertEqual(graph['source_commit'], source['source_commit'])
            self.assertEqual(graph['source_tree'], source['source_tree'])
            self.assertEqual(graph['actual_checkout_sha'], source['source_commit'])
            self.assertEqual(graph['checkout_tree'], source['source_tree'])
            self.assertEqual(graph['snapshot_sha'], source['source_commit'])
            self.assertEqual(graph['snapshot_ref'], 'refs/pull/' + number + '/merge')
            self.assertEqual(graph['manifests_digest'], pin['manifests_digest'])
            self.assertEqual(graph['job_conclusion'], 'success')
            self.assertEqual(graph['job_attempt'], graph['run_attempt'])
            self.assertLessEqual(submission.utc_time(graph['run_started_at']),
                                 submission.utc_time(graph['job_started_at_utc']))
            self.assertLessEqual(submission.utc_time(graph['job_started_at_utc']),
                                 submission.utc_time(graph['job_completed_at_utc']))
            for field in ('artifact_sha256', 'snapshot_sha256', 'metadata_sha256', 'job_log_sha256'):
                self.assertRegex(graph[field], r'^[0-9a-f]{64}$')
            for field in ('consumer_deployed', 'submission_performed', 'risk_accepted'):
                self.assertIs(graph[field], False)
            resolved = submission.resolve_source({'event': 'pull_request',
                'head_sha': source['source_commit'], 'head_branch': source['branch']}, self.index, self.policy)
            self.assertEqual(resolved['pr'], int(number))

    def test_technical_validation_does_not_fill_independent_acceptance(self):
        reference = self.index.get('validation_evidence')
        validation = read(reference['path']) if reference else None
        if reference:
            self.assertEqual(reference['path'], 'docs/review-followup-round8-validation.json')
            self.assertEqual(reference['sha256'], sha(reference['path']))
            self.assertEqual(validation['verified_os_executions'], 26)
            self.assertEqual(set(validation['groups']), set(self.index['groups']))
        for group, row in self.index['groups'].items():
            for field in ('security', 'rehearsal', 'runtime_acceptance', 'independent_review'):
                self.assertEqual(row[field]['state'], 'pending')
            self.assertIs(row['security']['risk_accepted'], False)
            for field in ('ci', 'build', 'static', 'mixin_runtime_matrix', 'merge_integration'):
                if validation is None:
                    self.assertEqual(row[field], {'state': 'pending'})
                else:
                    observed = validation['groups'][group]
                    self.assertEqual(observed[field]['result'], 'passed')
                    self.assertEqual(row[field]['result'], 'passed')
                    self.assertEqual(row[field]['state'], 'observed')
                    self.assertEqual(row[field]['evidence'], dict(reference, group=group, section=field))
                    for identity in ('source_commit', 'source_tree'):
                        self.assertEqual(observed[identity], row[identity])
                        self.assertEqual(row[field][identity], row[identity])

    def test_merge_integration_has_two_distinct_source_bound_platform_executions(self):
        validation = read(self.index['validation_evidence']['path'])
        jobs = set()
        for group, source in self.index['groups'].items():
            row = validation['groups'][group]
            merged = row['merge_integration']
            self.assertEqual(merged['result'], 'passed')
            self.assertEqual({item['runner_os'] for item in merged['evidence']}, {'Linux', 'Windows'})
            self.assertEqual(len(merged['evidence']), 2)
            head_jobs = {item['job_id'] for item in row['ci']['evidence']}
            head_runs = {item['run_id'] for item in row['ci']['evidence']}
            proofs = []
            for item in merged['evidence']:
                self.assertIn(item['run_id'], head_runs)
                self.assertNotIn(item['job_id'], jobs | head_jobs)
                jobs.add(item['job_id'])
                self.assertGreater(item['actual_execution_attempt'], 0)
                self.assertLessEqual(item['actual_execution_attempt'], item['run_attempt'])
                verification = item['verification']
                proof = verification['merge_source']
                self.assertEqual(proof['head_sha'], source['source_commit'])
                self.assertEqual(proof['head_tree'], source['source_tree'])
                self.assertEqual(proof['event_ref'], 'refs/pull/' + str(row['pr']) + '/merge')
                self.assertEqual(proof['exact_head_build_result'], 'success')
                self.assertEqual(verification['source_sha'], proof['merge_sha'])
                self.assertEqual(verification['actual_checkout_sha'], proof['merge_sha'])
                self.assertEqual(verification['source_tree'], proof['merge_tree'])
                equal = proof['merge_tree'] == proof['head_tree']
                self.assertIs(proof['head_tree_equal'], equal)
                self.assertEqual(verification['integration'],
                                 'head-tree-equivalent' if equal else 'merged-tree-validated')
                if not equal:
                    self.assertRegex(verification['build_validation']['receipt_sha256'], r'^[0-9a-f]{64}$')
                    self.assertIn('artifact_export', verification['build_validation'])
                proofs.append(proof)
            self.assertEqual(proofs[0], proofs[1])
        self.assertEqual(len(jobs), 26)


if __name__ == '__main__':
    unittest.main()
