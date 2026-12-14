"""Keep current proposal identities separate from retained acceptance evidence."""
import base64
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_monitoring_ancestry as ancestry
import check_candidate_shared_sync as sync
import release
import submit_dependency_snapshot as submission
import verify_retained_execution as retained_execution


def read(path):
    return json.loads((ROOT / path).read_text(encoding='ascii'))


def sha(path):
    return hashlib.sha256((ROOT / path).read_bytes()).hexdigest()


class ReviewFollowupRoundEight(unittest.TestCase):
    def setUp(self):
        self.index = read('docs/review-followup-round8-utc.json')
        self.previous = read('docs/review-followup-round7-utc.json')
        self.policy = read('tests/fixtures/dependency-submission-policy-round8.json')
        self.old_policy = read('tests/fixtures/dependency-submission-policy-round7.json')
        self.transition = read('tests/fixtures/candidate-credential-isolation-transition-round8.json')['groups']
        self.old_transition = read('tests/fixtures/candidate-credential-isolation-transition-round7.json')['groups']
        self.candidates = read('tests/fixtures/legacy-candidate-evidence-round8.json')['groups']
        self.maintenance = read('tests/fixtures/maintenance-targets-round8.json')['groups']
        self.evidence = read('docs/dependency-evidence/review-followup-round8-source-and-inventory.json')
        self.maintenance_witnesses = read('docs/candidate-ancestry-proofs/round8-maintenance-followup-commits.json')

    def assert_maintenance_commit_witnesses(self, group, row, prior, proof):
        self.assertEqual(proof['starting_baseline_head'], prior['source_commit'])
        self.assertEqual(proof['starting_baseline_tree'], prior['source_tree'])
        self.assertEqual(proof['source_commit'], row['source_commit'])
        self.assertEqual(proof['source_tree'], row['source_tree'])
        generations = row['followup_generations']
        self.assertEqual(set(proof['commits']),
                         {prior['source_commit']} | {item['source_commit'] for item in generations})
        expected = [(prior['source_commit'], prior['source_tree'], None)] + [
            (item['source_commit'], item['source_tree'], item['immediate_parent']) for item in generations]
        for commit, tree, parent in expected:
            encoded = proof['commits'][commit]
            decoded = base64.b64decode(encoded, validate=True)
            self.assertEqual(base64.b64encode(decoded).decode('ascii'), encoded)
            parents = ancestry.commit_parents(commit, decoded)
            self.assertEqual(decoded.split(b'\n', 1)[0], ('tree ' + tree).encode('ascii'))
            if parent is not None:
                self.assertEqual(parents, [parent])

    def retained_merge_metadata(self, validation):
        reference = self.index['retained_platform_observations']
        index_raw = (ROOT / reference['path']).read_bytes()
        self.assertEqual(hashlib.sha256(index_raw).hexdigest(), reference['sha256'])
        index = json.loads(index_raw)
        self.assertEqual(index['archive'], reference['archive'])
        self.assertEqual(index['source_validation'], self.index['validation_evidence'])
        archive_raw = (ROOT / index['archive']['path']).read_bytes()
        self.assertEqual(len(archive_raw), index['archive']['bytes'])
        self.assertEqual(hashlib.sha256(archive_raw).hexdigest(), index['archive']['sha256'])
        records = {row['captured_path']: row for row in index['members']}
        self.assertEqual(len(records), len(index['members']))
        with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
            def captured(path, digest, size=None):
                record = records[path]
                self.assertEqual(record['sha256'], digest)
                raw = archive.read(record['member'])
                self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()),
                                 (record['bytes'], record['sha256']))
                if size is not None:
                    self.assertEqual(len(raw), size)
                return json.loads(raw)

            report_ref = index['supporting_evidence']['artifact_verification']
            self.assertEqual(report_ref, validation['supporting_evidence']['artifact_verification'])
            report = captured(report_ref['path'], report_ref['sha256'], report_ref['bytes'])
            self.assertEqual((report['result'], report['errors']), ('passed', []))
            metadata = {}
            for row in report['rows']:
                key = (row['pr'], row['run_id'], row['runner_os'], row['source_commit'], row['source_tree'])
                self.assertNotIn(key, metadata)
                metadata[key] = captured(row['metadata_observation_path'], row['metadata_sha256'])
        self.assertEqual(len(metadata), 26)
        return metadata

    def assert_utc(self, value):
        self.assertTrue(value.endswith('Z'))
        self.assertEqual(datetime.fromisoformat(value.replace('Z', '+00:00')).utcoffset(),
                         timezone.utc.utcoffset(None))

    def test_historical_round_eight_registry_retains_its_identity(self):
        self.assertEqual(sha('docs/review-followup-round8-utc.json'),
                         '0547940ed273e2d8704000bae967bb72a46e56ff5106a6a4e760e0ae6c1c4274')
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
        maintenance = self.maintenance
        self.assertEqual((self.maintenance_witnesses['schema'], self.maintenance_witnesses['round']), (1, 8))
        historical_maintenance = set(self.index['groups']) - set(self.transition)
        self.assertEqual(set(maintenance), historical_maintenance)
        self.assertEqual(set(self.maintenance_witnesses['groups']), historical_maintenance)
        for field in ('authorizes_merge', 'authorizes_release', 'risk_accepted'):
            self.assertIs(self.maintenance_witnesses[field], False)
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
                with patch.object(release, 'CANDIDATE_SOURCES', ROOT / 'docs/review-followup-round8-utc.json'):
                    self.assertTrue(release.registered_maintenance_candidate(group, row['branch'], row['source_commit']))
                self.assert_maintenance_commit_witnesses(
                    group, row, prior, self.maintenance_witnesses['groups'][group])

    def test_maintenance_witnesses_reject_skipped_or_tampered_followup_commits(self):
        for group, proof in self.maintenance_witnesses['groups'].items():
            prior = self.previous['groups'][group]
            with self.subTest(group=group, mode='skipped-first-followup'):
                row, altered = deepcopy(self.index['groups'][group]), deepcopy(proof)
                omitted = row['followup_generations'].pop(0)['source_commit']
                del altered['commits'][omitted]
                row['followup_generations'][0]['immediate_parent'] = prior['source_commit']
                for generation, item in enumerate(row['followup_generations'], 1):
                    item['generation'] = generation
                row['first_followup_commit'] = row['followup_generations'][0]['source_commit']
                row['first_followup_tree'] = row['followup_generations'][0]['source_tree']
                with self.assertRaises(AssertionError):
                    self.assert_maintenance_commit_witnesses(group, row, prior, altered)
            with self.subTest(group=group, mode='tampered-raw-parent'):
                row, altered = deepcopy(self.index['groups'][group]), deepcopy(proof)
                commit = row['followup_generations'][0]['source_commit']
                raw = base64.b64decode(altered['commits'][commit], validate=True)
                changed = raw.replace(('parent ' + prior['source_commit']).encode('ascii'),
                                      b'parent ' + b'0' * 40, 1)
                self.assertNotEqual(changed, raw)
                altered['commits'][commit] = base64.b64encode(changed).decode('ascii')
                with self.assertRaisesRegex(ValueError, 'retained Git commit hash mismatch'):
                    self.assert_maintenance_commit_witnesses(group, row, prior, altered)

    def test_new_contract_retains_all_seventy_paths_and_all_historical_revisions(self):
        selection = read('tests/fixtures/legacy-verifier-contract-round8.json')
        contract = sync.validate_contract_record(read('release/verifier-contracts/legacy-r8.json'))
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

    def test_round_eight_lifecycle_fixtures_retain_their_published_bytes(self):
        expected = {
            'candidate-credential-isolation-transition':
                '0ed00f89e1fb6467fb048751eca1cda28c22f1e8037074688149f4f689aea5de',
            'legacy-candidate-evidence':
                '05a58bf26a168de30163471eba9f36a2400e1cbba41a0414d120c66c22109621',
            'maintenance-targets':
                '2bba71d00ec0d69f3818b4a043d58767aebac85a10d7b3c608f71b4276c35068',
        }
        for name, digest in expected.items():
            with self.subTest(name=name):
                self.assertEqual(sha('tests/fixtures/' + name + '-round8.json'), digest)

    def assert_current_publication(self, group, row, source_registry, publication, followup):
        expected = source_registry['groups'][group]['source_commit']
        published = publication[group]
        latest = followup[group]
        self.assertEqual(published['previous_head'], expected)
        self.assertEqual(latest['previous_head'], published['candidate_head'])
        self.assertNotEqual(published['candidate_head'], expected)
        self.assertNotEqual(latest['candidate_head'], latest['previous_head'])
        self.assertEqual(row['candidate_head'], latest['candidate_head'])

    def assert_live_monitoring_states(self, root, *, source_registry=None):
        live_registry = source_registry is None
        source_registry = read(submission.REGISTRY_PATH) if live_registry else source_registry
        if live_registry:
            publication = ancestry.read_json(root / 'docs/candidate-monitoring-publication-2026-12-14.json')['groups']
            followup = ancestry.read_json(root / 'docs/candidate-monitoring-timeout-followup-2026-12-14.json')['groups']
        groups = ancestry.read_json(root / 'docs/candidate-credential-isolation-transition.json')['groups']
        self.assertEqual(set(groups), set(self.transition))
        ancestry.ordered_pins(groups)
        active, retained, registered = ancestry.lifecycle_groups(groups, root)
        for group, row in active.items():
            if live_registry:
                self.assert_current_publication(group, row, source_registry, publication, followup)
            else:
                self.assertEqual(row['candidate_head'], source_registry['groups'][group]['source_commit'])
            ancestry.verify_historical_pins(group, row, root)
            # Preparation is optional until the explicit readiness gate. A
            # declared proof must be exact; it never replaces live Git ancestry.
            if 'prepared_ancestry_proof' in row:
                reference = row['prepared_ancestry_proof']
                self.assertIsInstance(reference, dict)
                self.assertEqual(set(reference), {'path', 'sha256', 'candidate_head'})
                self.assertEqual(reference['candidate_head'], row['candidate_head'])
                ancestry.validate_proof(ancestry.read_proof(group, reference, root), group, row)
        for group, row in retained.items():
            ancestry.verify_retained(group, row, registered, root)

    def test_live_monitoring_uses_each_groups_current_lifecycle_authority(self):
        self.assert_live_monitoring_states(ROOT)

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
        if 'validation_evidence' not in self.index:
            self.skipTest('No technical validation reference is registered yet')
        reference = self.index['validation_evidence']
        self.assertIsInstance(reference, dict)
        self.assertEqual(set(reference), {'path', 'sha256'})
        self.assertEqual(reference['path'], 'docs/review-followup-round8-validation.json')
        self.assertEqual(sha(reference['path']), reference['sha256'])
        validation = read(reference['path'])
        metadata = self.retained_merge_metadata(validation)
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
                retained_execution.validate_actual_job(
                    metadata[(row['pr'], item['run_id'], item['runner_os'],
                              source['source_commit'], source['source_tree'])],
                    run_id=item['run_id'], run_attempt=item['run_attempt'], job_id=item['job_id'],
                    actual_attempt=item['actual_execution_attempt'], source_commit=source['source_commit'],
                    source_branch=source['branch'], runner_os=item['runner_os'], role='merge')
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

    def test_missing_validation_skips_execution_checks_but_present_invalid_references_fail(self):
        self.index.pop('validation_evidence', None)
        for row in self.index['groups'].values():
            for field in ('ci', 'build', 'static', 'mixin_runtime_matrix', 'merge_integration'):
                row[field] = {'state': 'pending'}
        self.test_technical_validation_does_not_fill_independent_acceptance()
        with self.assertRaises(unittest.SkipTest):
            self.test_merge_integration_has_two_distinct_source_bound_platform_executions()
        for invalid in (None, {}, {'path': 'docs/review-followup-round8-validation.json'}):
            with self.subTest(reference=invalid):
                self.index['validation_evidence'] = invalid
                with self.assertRaises(AssertionError):
                    self.test_merge_integration_has_two_distinct_source_bound_platform_executions()


if __name__ == '__main__':
    unittest.main()
