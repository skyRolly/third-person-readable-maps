"""Replay every retained Round10 graph before admitting its exact source pin."""
import base64
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_shared_sync as shared
import check_candidate_monitoring_ancestry as ancestry
import submit_dependency_snapshot as consumer
import verify_round9_platform_observations as platform


ROUND10_VERIFICATION_TOOLS = {
    'scripts/audit_candidate_dependencies.py', 'scripts/audit_dependencies.py',
    'scripts/audit_snapshot_input.py', 'scripts/check_candidate_monitoring_ancestry.py',
    'scripts/check_candidate_shared_sync.py', 'scripts/check_shared_verifier_sync.py',
    'scripts/export_legacy_verifier_contract.py', 'scripts/release.py',
    'scripts/scan_dependency_snapshot.py', 'scripts/submit_dependency_snapshot.py',
    'scripts/verification_io.py', 'scripts/verify_retained_execution.py',
    'scripts/verify_round8_native_observations.py', 'scripts/verify_round9_platform_observations.py',
}


def read(name):
    return json.loads((ROOT / name).read_bytes())


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def api(value, *, log=False):
    if not isinstance(value, dict) or ('result' not in value and 'structuredContent' not in value):
        raise ValueError('API observation requires its original response wrapper')
    value = value.get('result', value)
    if not isinstance(value, dict):
        raise ValueError('invalid retained API response wrapper')
    if value.get('status') == 'fulfilled':
        value = value['value']
    if not isinstance(value, dict) or value.get('isError') is not False:
        raise ValueError('retained API response failed')
    content = value['structuredContent']['content']
    if not isinstance(content, str):
        raise ValueError('retained API response content must be text')
    if log:
        return content
    decoded = json.loads(content)
    if not isinstance(decoded, dict):
        raise ValueError('retained API response must be an object')
    return decoded


class RoundTenGraphObservations(unittest.TestCase):
    def setUp(self):
        self.index = read('docs/review-followup-round10-utc.json')
        registration = self.index['dependency_inventory_registration']
        self.assertEqual(registration['state'], 'observed')
        self.report = self.bound(registration['evidence'])
        self.assertEqual(self.report['coordinator_source_commit'], self.index['coordinator_source_commit'])
        self.assertEqual(self.report['publication_coordinator_source_commit'], self.index['publication_coordinator_source_commit'])
        self.pack = self.bound(self.index['retained_graph_observations'])
        self.files = self.archive_members(self.pack)
        self.assertEqual(self.report, json.loads(self.retained(self.pack['producer_verification'])))
        self.policy = read('tests/fixtures/dependency-submission-policy-round9.json')
        for row in self.index['groups'].values():
            number = row['pull_request'].rsplit('/', 1)[1]
            self.policy['inventory_pins'][number].update(source_commit=row['source_commit'], source_tree=row['source_tree'])
        self.inventory = self.bound(self.index['shared_verifier_inventory'])
        reference = self.index['verifier_contract']
        raw = (ROOT / reference['record']).read_bytes()
        self.assertEqual(digest(raw), reference['sha256'])
        self.contract = shared.validate_contract_record(json.loads(raw))

    def bound(self, reference):
        self.assertEqual(set(reference), {'path', 'sha256'})
        raw = (ROOT / reference['path']).read_bytes()
        self.assertEqual(digest(raw), reference['sha256'])
        return json.loads(raw)

    def archive_members(self, pack):
        reference = pack['archive']
        raw = (ROOT / reference['path']).read_bytes()
        self.assertEqual((len(raw), digest(raw)), (reference['bytes'], reference['sha256']))
        rows = pack['members']
        self.assertEqual(len({row['captured_path'] for row in rows}), len(rows))
        self.assertEqual(len({row['member'] for row in rows}), len(rows))
        files = {}
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            self.assertEqual(len(archive.infolist()), len(rows))
            self.assertEqual(set(archive.namelist()), {row['member'] for row in rows})
            self.assertIsNone(archive.testzip())
            for row in rows:
                name = PurePosixPath(row['member'])
                self.assertFalse(name.is_absolute())
                self.assertNotIn('..', name.parts)
                value = archive.read(row['member'])
                self.assertEqual((len(value), digest(value)), (row['bytes'], row['sha256']))
                files[row['captured_path']] = value
        return files

    def retained(self, reference):
        raw = self.files[reference['path']]
        self.assertEqual((len(raw), digest(raw)), (reference['bytes'], reference['sha256']))
        return raw

    def observations(self, group):
        row = self.report['groups'][group]
        recheck = row['final_source_recheck']
        log_capture = json.loads(self.retained(row['job_log_capture']))
        pull_capture = json.loads(self.retained(recheck['pull_capture']))
        run_capture = json.loads(self.retained(recheck['run_capture']))
        terminal_run_capture = json.loads(self.retained(row['run_capture']))
        jobs_capture = json.loads(self.retained(row['jobs_capture']))
        artifacts_capture = json.loads(self.retained(row['artifacts_capture']))
        return {'row': deepcopy(row), 'run_capture': terminal_run_capture, 'run': api(terminal_run_capture),
                'jobs_capture': jobs_capture, 'jobs': api(jobs_capture),
                'artifacts_capture': artifacts_capture, 'artifacts': api(artifacts_capture),
                'pull_capture': pull_capture, 'pull': api(pull_capture),
                'final_run_capture': run_capture, 'final_run': api(run_capture),
                'log_capture': log_capture, 'log': api(log_capture, log=True),
                'archive': self.retained(row['archive']), 'snapshot': self.retained(row['snapshot']),
                'manifest': self.retained(row['source_manifest'])}

    def replay(self, group, data):
        row, selected = data['row'], self.index['groups'][group]
        number = int(selected['pull_request'].rsplit('/', 1)[1])
        self.assertEqual(row['pr'], number)
        for key in ('branch', 'source_commit', 'source_tree'):
            self.assertEqual(row[key], selected[key])
        run, final_run = data['run'], data['final_run']
        endpoint = 'https://api.github.com' + consumer.BASE + '/actions/runs/' + str(run['id'])
        for name, suffix in (('run', ''), ('jobs', '/jobs?filter=all&per_page=100'),
                             ('artifacts', '/artifacts?per_page=100')):
            capture = data[name + '_capture']
            self.assertEqual((capture['kind'], capture['pr'], capture['url']),
                             (name, number, endpoint + suffix),
                             'terminal capture identity differs from the selected request')
        consumer.validate_run(run, {'workflow_run': run}, self.policy)
        source = consumer.resolve_source(run, self.index, self.policy)
        consumer.validate_pull(data['pull'], source)
        consumer.validate_run(final_run, {'workflow_run': run}, self.policy)
        platform.verify_pr_association(data['pull'], final_run, {'pr': number}, selected)
        self.assertEqual(row['run_id'], run['id'])
        self.assertEqual(row['run_attempt'], run['run_attempt'])
        self.assertEqual(row['run_started_at'], run['run_started_at'])
        self.assertEqual(row['run_status'], final_run['status'])
        self.assertEqual(row['run_conclusion'], final_run['conclusion'])
        self.assertIs(row['run_terminal'], True)
        self.assertIsNone(row['run_gate_error'])
        jobs = data['jobs']
        self.assertEqual(jobs['total_count'], len(jobs['jobs']))
        self.assertEqual(len({job['id'] for job in jobs['jobs']}), len(jobs['jobs']))
        job = consumer.select_job([job for job in jobs['jobs'] if job['run_attempt'] == run['run_attempt']], run, self.policy)
        self.assertEqual(job['id'], row['job_id'])
        self.assertEqual(job['run_attempt'], row['job_attempt'])
        self.assertEqual(job['head_sha'], source['source_commit'])
        self.assertEqual(job['head_branch'], source['branch'])
        self.assertEqual(job['started_at'], row['job_started_at'])
        self.assertEqual(job['completed_at'], row['job_completed_at'])
        capture = data['log_capture']
        for key in ('job_id', 'run_id', 'run_attempt'):
            self.assertIs(type(capture[key]), int)
        for key, value in (('job_id', job['id']), ('run_id', run['id']), ('run_attempt', run['run_attempt']),
                           ('source_commit', source['source_commit']),
                           ('url', 'https://api.github.com' + consumer.BASE + '/actions/jobs/' + str(job['id']) + '/logs')):
            self.assertEqual(capture[key], value)
        if 'decoded_log' in capture:
            self.assertEqual(capture['decoded_log'], data['log'])
        self.assertTrue(self.retained(row['job_log']) == data['log'].encode('utf-8'),
                        'normalized job log differs from original response')
        self.assertEqual(consumer.checkout_from_log(data['log']), source['source_commit'])
        artifacts = data['artifacts']
        self.assertEqual(artifacts['total_count'], len(artifacts['artifacts']))
        artifact = consumer.select_artifact(artifacts['artifacts'], run, job)
        self.assertEqual(artifact['id'], row['artifact_id'])
        raw, snapshot = consumer.unpack_snapshot(data['archive'], artifact)
        self.assertEqual(raw, data['snapshot'])
        exported = consumer.validate_snapshot_export(data['log'], source, job, raw)
        self.assertEqual(exported, row['checked_snapshot_export'])
        self.assertEqual(consumer.validate_snapshot(snapshot, source, run, job), row['nodes'])
        inventory_digest = consumer.inventory_digest(snapshot)
        self.assertEqual(inventory_digest, row['manifests_digest'])
        current = read(consumer.REGISTRY_PATH)
        current_group = current['groups'].get(group, {})
        if current_group.get('source_commit') == source['source_commit']:
            active_source = consumer.resolve_source(run, current, read(consumer.POLICY_PATH))
            self.assertEqual(active_source['source_tree'], source['source_tree'])
            self.assertEqual(inventory_digest, active_source['manifests_digest'],
                             'active inventory pin differs from replayed snapshot')
        self.assertEqual(digest(data['manifest']), exported['source_manifest_sha256'])
        manifest = json.loads(data['manifest'])
        self.assertEqual((manifest['source_sha'], manifest['source_tree'], manifest['event_ref']),
                         (source['source_commit'], source['source_tree'], source['ref']))
        self.assertEqual(platform.inventory_tree(manifest['files']), source['source_tree'])
        self.assertEqual(len(manifest['files']), row['source_file_count'])
        files = {item['path']: item for item in manifest['files']}
        self.assertEqual(len(files), len(manifest['files']))
        inventory = self.inventory['groups'][group]
        for name, item in inventory['files'].items():
            for key in ('mode', 'git_blob', 'sha256', 'bytes'):
                self.assertEqual(files[name][key], item[key])
        adapter = inventory['namespace_adapter']
        self.assertIn(adapter['path'], files, 'namespace adapter is absent from retained source manifest')
        for key in ('mode', 'git_blob', 'sha256', 'bytes'):
            self.assertEqual(files[adapter['path']][key], adapter[key],
                             'namespace adapter ' + key + ' differs from retained source manifest')
        if selected['branch'].startswith('candidate/'):
            for name, expected in self.contract['files_sha256'].items():
                self.assertEqual(files[name]['sha256'], expected)
        recheck = row['final_source_recheck']
        captures = (('pull', data['pull_capture'], '/pulls/' + str(number)),
                    ('run', data['final_run_capture'], '/actions/runs/' + str(run['id'])))
        for name, capture, endpoint in captures:
            self.assertEqual((capture['kind'], capture['pr'], capture['url']),
                             ('final-' + name, number, 'https://api.github.com' + consumer.BASE + endpoint),
                             'final capture identity differs from the selected request')
            request_key = 'pull_request_started_at_utc' if name == 'pull' else 'run_request_started_at_utc'
            self.assertEqual(recheck[request_key], capture['request_started_at_utc'],
                             name + ' request time differs from retained capture')
            self.assertEqual(recheck[name + '_response_completed_at_utc'], capture['response_completed_at_utc'],
                             name + ' response time differs from retained capture')
        times = [consumer.utc_time(recheck[key]) for key in ('pull_request_started_at_utc', 'pull_response_completed_at_utc',
                 'run_request_started_at_utc', 'run_response_completed_at_utc')]
        self.assertLessEqual(consumer.utc_time(job['completed_at']), times[0])
        self.assertLessEqual(times[0], times[1], 'PR capture interval is reversed')
        self.assertLessEqual(times[1], times[2], 'final run request precedes the completed PR response')
        self.assertLessEqual(times[2], times[3], 'final run capture interval is reversed')
        self.assertEqual(recheck['observed_at_utc'], recheck['run_response_completed_at_utc'])
        return row['job_id']

    def test_all_thirteen_current_graphs_replay_original_captures_and_exact_bytes(self):
        self.assertEqual(self.report['schema'], 1)
        self.assertEqual(self.report['round'], 10)
        self.assertIs(self.report['all_13_verified'], True)
        self.assertEqual(self.report['pending'], [])
        self.assertEqual(set(self.report['groups']), set(self.index['groups']))
        self.assertEqual(len(self.report['groups']), 13)
        jobs = set()
        for group in self.index['groups']:
            with self.subTest(group=group):
                identity = self.replay(group, self.observations(group))
                self.assertNotIn(identity, jobs)
                jobs.add(identity)
        for key in ('authorizes_submission', 'authorizes_merge', 'authorizes_release', 'risk_accepted', 'fresh_security_scan_observed'):
            self.assertIs(self.report[key], False)
        self.assertIs(self.report['fresh_hosted_graph_observed'], True)

    def test_verifier_module_bytes_belong_to_the_recorded_implementation_commit(self):
        self.assertEqual(set(self.report['verification_tools']), ROUND10_VERIFICATION_TOOLS,
                         'retained verifier source set is incomplete or unexpected')
        witness = self.report['coordinator_git_witness']
        identity = self.index['coordinator_source_commit']
        self.assertEqual(witness['source_commit'], identity)
        self.assertEqual(witness['source_tree'], self.report['coordinator_source_tree'])
        raw = base64.b64decode(witness['commit_base64'], validate=True)
        ancestry.commit_parents(identity, raw)
        self.assertEqual(raw.split(b'\n', 1)[0], ('tree ' + witness['source_tree']).encode('ascii'))
        self.assertEqual(platform.inventory_tree(witness['entries']), witness['source_tree'])
        entries = {row['path']: row for row in witness['entries']}
        self.assertEqual(len(entries), len(witness['entries']))
        for name, reference in self.report['verification_tools'].items():
            with self.subTest(module=name):
                self.assertEqual(reference['repository_path'], name)
                source = self.retained(reference)
                blob = hashlib.sha1(b'blob ' + str(len(source)).encode('ascii') + b'\0' + source).hexdigest()
                self.assertEqual(blob, reference['git_blob'])
                self.assertEqual(blob, entries[name]['git_blob'])

    def test_missing_retained_verifier_source_cannot_pass_the_source_witness(self):
        self.report['verification_tools'].pop('scripts/submit_dependency_snapshot.py')
        with self.assertRaisesRegex(AssertionError, 'retained verifier source set'):
            self.test_verifier_module_bytes_belong_to_the_recorded_implementation_commit()

    def test_api_projection_cannot_replace_a_failed_or_missing_original_response(self):
        capture = self.observations('1.21.9-1.21.10')['run_capture']
        expected = api(capture)
        changed = deepcopy(capture)
        changed['api'] = expected
        changed['result']['isError'] = True
        with self.assertRaisesRegex(ValueError, 'retained API response failed'):
            api(changed)
        del changed['result']
        with self.assertRaisesRegex(ValueError, 'original response wrapper'):
            api(changed)
        for content in ('[]', 'null', '1', '"object"'):
            changed = deepcopy(capture)
            changed['result']['structuredContent']['content'] = content
            with self.subTest(content=content), self.assertRaisesRegex(ValueError, 'must be an object'):
                api(changed)

    def test_terminal_capture_requests_remain_bound_to_selected_run_and_kind(self):
        group = '1.21.9-1.21.10'
        for name in ('run', 'jobs', 'artifacts'):
            for field, value in (('kind', 'other'), ('pr', 14),
                                 ('url', 'https://api.github.com' + consumer.BASE + '/actions/runs/1')):
                changed = self.observations(group)
                changed[name + '_capture'][field] = value
                with self.subTest(capture=name, field=field), self.assertRaisesRegex(
                        AssertionError, 'terminal capture identity'):
                    self.replay(group, changed)

    def test_stale_final_run_and_source_rechecks_cannot_validate(self):
        group = '1.21.9-1.21.10'
        changed = self.observations(group)
        changed['final_run']['run_attempt'] += 1
        with self.assertRaisesRegex(consumer.Rejected, 'producer run differs from trigger: run_attempt'):
            self.replay(group, changed)
        changed = self.observations(group)
        changed['pull']['head']['sha'] = 'a' * 40
        with self.assertRaisesRegex(consumer.Rejected, 'pull request source changed'):
            self.replay(group, changed)

    def test_changed_zip_or_relabelled_job_log_cannot_validate(self):
        group = '1.21.9-1.21.10'
        changed = self.observations(group)
        raw = bytearray(changed['archive'])
        raw[-1] ^= 1
        changed['archive'] = bytes(raw)
        with self.assertRaisesRegex(consumer.Rejected, 'artifact ZIP digest or size mismatch'):
            self.replay(group, changed)
        changed = self.observations(group)
        changed['log_capture']['job_id'] += 1
        with self.assertRaises(AssertionError):
            self.replay(group, changed)
        changed = self.observations(group)
        changed['log_capture']['run_attempt'] = True
        with self.assertRaises(AssertionError):
            self.replay(group, changed)

    def test_reversed_source_query_intervals_cannot_validate(self):
        group = '1.21.9-1.21.10'
        changed = self.observations(group)
        row = changed['row']['final_source_recheck']
        earlier = changed['row']['job_started_at']
        self.assertLess(consumer.utc_time(earlier), consumer.utc_time(row['pull_response_completed_at_utc']))
        row['run_request_started_at_utc'] = earlier
        changed['final_run_capture']['request_started_at_utc'] = earlier
        with self.assertRaisesRegex(AssertionError, 'final run request precedes the completed PR response'):
            self.replay(group, changed)

    def test_relabelled_namespace_adapter_cannot_validate(self):
        group = '1.21.9-1.21.10'
        adapter = self.inventory['groups'][group]['namespace_adapter']
        for field, invalid in (('path', 'nonexistent/adapter.java'), ('mode', '100755'),
                               ('git_blob', '0' * 40), ('sha256', '0' * 64),
                               ('bytes', adapter['bytes'] + 1)):
            message = ('namespace adapter is absent' if field == 'path'
                       else 'namespace adapter ' + field + ' differs from retained source manifest')
            with self.subTest(field=field), patch.dict(adapter, {field: invalid}), \
                    self.assertRaisesRegex(AssertionError, message):
                self.replay(group, self.observations(group))

    def test_ordered_report_interval_must_match_original_capture(self):
        group = '1.21.9-1.21.10'
        changed = self.observations(group)
        row = changed['row']['final_source_recheck']
        self.assertNotEqual(row['run_request_started_at_utc'], row['pull_response_completed_at_utc'])
        row['run_request_started_at_utc'] = row['pull_response_completed_at_utc']
        with self.assertRaisesRegex(AssertionError, 'run request time differs from retained capture'):
            self.replay(group, changed)

    def test_final_capture_endpoints_must_identify_the_selected_request(self):
        group = '1.21.9-1.21.10'
        for name, field, invalid in (('pull', 'url', 'https://api.github.com' + consumer.BASE + '/pulls/14'),
                ('final_run', 'url', 'https://api.github.com' + consumer.BASE + '/actions/runs/1'),
                ('final_run', 'pr', 14), ('pull', 'kind', 'final-run')):
            changed = self.observations(group)
            changed[name + '_capture'][field] = invalid
            with self.subTest(capture=name, field=field), self.assertRaisesRegex(AssertionError, 'final capture identity'):
                self.replay(group, changed)

    def test_relabelled_normalized_job_log_cannot_validate(self):
        group = '1.21.9-1.21.10'
        changed = self.observations(group)
        changed['row']['job_log'] = self.report['groups']['1.21.4-1.21.8']['job_log']
        with self.assertRaisesRegex(AssertionError, 'normalized job log differs from original response'):
            self.replay(group, changed)

    def test_active_inventory_digest_must_match_replayed_snapshot(self):
        group = '1.21.9-1.21.10'
        changed = self.observations(group)
        policy = deepcopy(self.policy)
        pin = policy['inventory_pins']['13']
        self.assertEqual(pin['manifests_digest'], changed['row']['manifests_digest'])
        pin['manifests_digest'] = 'sha256:' + '0' * 64
        active = {consumer.REGISTRY_PATH: self.index, consumer.POLICY_PATH: policy}
        with patch(__name__ + '.read', side_effect=active.__getitem__):
            with self.assertRaisesRegex(AssertionError, 'active inventory pin differs from replayed snapshot'):
                self.replay(group, changed)


if __name__ == '__main__':
    unittest.main()
