"""Replay retained successor graph observations without an API or submit path."""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_shared_sync as shared
import submit_dependency_snapshot as consumer


def read(name):
    return json.loads((ROOT / name).read_bytes())


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def load_api(raw):
    captured = json.loads(raw)
    if 'result' not in captured:
        return captured['api']
    result = captured['result']
    if result['status'] != 'fulfilled' or result['value'].get('isError'):
        raise ValueError('Retained API observation failed')
    return json.loads(result['value']['structuredContent']['content'])


class RoundNineGraphObservations(unittest.TestCase):
    def setUp(self):
        self.index = read('docs/review-followup-round9-utc.json')
        self.policy = read('docs/dependency-submission-policy.json')
        self.old_policy = read('tests/fixtures/dependency-submission-policy-round8.json')
        registration = self.index['dependency_inventory_registration']
        self.assertEqual(registration['state'], 'observed', 'Current graph registration is incomplete')
        self.evidence = self.bound(registration['evidence'])
        self.pack = self.bound(self.index['retained_graph_observations'])
        self.files = self.archive_members(self.pack)
        self.report = json.loads(self.retained(self.pack['producer_verification']))
        self.inputs = json.loads(self.retained(self.report['source_input_authentication']))
        self.input_groups = {row['group']: row for row in self.inputs['groups']}
        self.old_evidence = read('docs/dependency-evidence/review-followup-round8-source-and-inventory.json')
        self.old_pack = read('docs/dependency-evidence/round8-retained-graph-observations.json')
        self.old_files = self.archive_members(self.old_pack)

    def bound(self, reference):
        self.assertEqual(set(reference), {'path', 'sha256'})
        raw = (ROOT / reference['path']).read_bytes()
        self.assertEqual(digest(raw), reference['sha256'])
        return json.loads(raw)

    def archive_members(self, index, raw=None):
        reference = index['archive']
        raw = (ROOT / reference['path']).read_bytes() if raw is None else raw
        self.assertEqual(len(raw), reference['bytes'])
        self.assertEqual(digest(raw), reference['sha256'])
        rows = index['members']
        self.assertEqual(len({row['captured_path'] for row in rows}), len(rows))
        self.assertEqual(len({row['member'] for row in rows}), len(rows))
        result = {}
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            self.assertEqual(len(archive.infolist()), len(rows))
            self.assertEqual(set(archive.namelist()), {row['member'] for row in rows})
            self.assertIsNone(archive.testzip())
            for row in rows:
                self.assertFalse(Path(row['member']).is_absolute())
                self.assertNotIn('..', Path(row['member']).parts)
                member = archive.read(row['member'])
                self.assertEqual(len(member), row['bytes'])
                self.assertEqual(digest(member), row['sha256'])
                result[row['captured_path']] = member
        return result

    def retained(self, reference):
        raw = self.files[reference['path']]
        self.assertEqual(len(raw), reference['bytes'])
        self.assertEqual(digest(raw), reference['sha256'])
        return raw

    def observations(self, group):
        row = self.evidence['groups'][group]['hosted_graph']
        rechecks = json.loads(self.retained(row['final_source_recheck']['capture']))
        matches = [item for item in rechecks['observations'] if item['pr'] == row['pr']]
        self.assertEqual(len(matches), 1)
        return {'row': deepcopy(row), 'run': load_api(self.retained(row['run_capture'])),
                'jobs': load_api(self.retained(row['jobs_capture'])),
                'artifacts': load_api(self.retained(row['artifacts_capture'])),
                'check': deepcopy(matches[0]), 'log': self.retained(row['job_log']).decode('utf-8'),
                'log_capture': json.loads(self.retained(row['job_log_capture'])),
                'archive': self.retained(row['archive']), 'snapshot': self.retained(row['snapshot']),
                'manifest': self.retained(row['source_manifest'])}

    def replay(self, group, observations):
        data = observations
        row = data['row']
        registered = self.index['groups'][group]
        number = int(registered['pull_request'].rsplit('/', 1)[1])
        self.assertEqual(row['pr'], number)
        self.assertEqual(row['branch'], registered['branch'])
        for field in ('source_commit', 'source_tree'):
            self.assertEqual(row[field], registered[field])
        run, check = data['run'], data['check']
        source = consumer.resolve_source(run, self.index, self.policy)
        self.assertEqual(source['pr'], number)
        consumer.validate_pull(check['pull'], source)
        consumer.validate_run(check['run'], {'workflow_run': run}, self.policy)
        self.assertEqual(row['run_id'], run['id'])
        self.assertEqual(row['run_attempt'], run['run_attempt'])
        self.assertEqual(row['run_started_at'], run['run_started_at'])
        self.assertEqual(row['final_source_recheck']['observed_at_utc'], check['observed_at_utc'])
        self.assertGreaterEqual(consumer.utc_time(check['observed_at_utc']),
                                consumer.utc_time(row['job_completed_at']))
        self.assertEqual(row['run_status'], check['run']['status'])
        self.assertEqual(row['run_conclusion'], check['run']['conclusion'])
        self.assertIs(row['run_terminal'], True)
        self.assertIsNone(row['run_gate_error'])
        jobs = data['jobs']
        self.assertEqual(jobs['total_count'], len(jobs['jobs']))
        job = consumer.select_job([item for item in jobs['jobs'] if item['run_attempt'] == run['run_attempt']],
                                  check['run'], self.policy)
        self.assertEqual(job['id'], row['job_id'])
        self.assertEqual(job['run_attempt'], row['job_attempt'])
        self.assertEqual(job['started_at'], row['job_started_at'])
        self.assertEqual(job['completed_at'], row['job_completed_at'])
        self.assertEqual(data['log'], data['log_capture']['decoded_log'])
        self.assertEqual(consumer.checkout_from_log(data['log']), registered['source_commit'])
        artifacts = data['artifacts']
        self.assertEqual(artifacts['total_count'], len(artifacts['artifacts']))
        artifact = consumer.select_artifact(artifacts['artifacts'], check['run'], job)
        self.assertEqual(artifact['id'], row['artifact_id'])
        raw, snapshot = consumer.unpack_snapshot(data['archive'], artifact)
        self.assertEqual(raw, data['snapshot'])
        exported = consumer.validate_snapshot_export(data['log'], source, job, raw)
        self.assertEqual(exported, row['checked_snapshot_export'])
        self.assertEqual(consumer.validate_snapshot(snapshot, source, check['run'], job), row['nodes'])
        self.assertEqual(consumer.inventory_digest(snapshot), row['manifests_digest'])
        self.assertEqual(row['manifests_digest'], self.old_policy['inventory_pins'][str(number)]['manifests_digest'])
        manifest = json.loads(data['manifest'])
        self.assertEqual(digest(data['manifest']), exported['source_manifest_sha256'])
        self.assertEqual(manifest['source_sha'], source['source_commit'])
        self.assertEqual(manifest['source_tree'], source['source_tree'])
        self.assertEqual(manifest['event_ref'], source['ref'])
        self.assertEqual(len(manifest['files']), row['source_file_count'])
        self.assertEqual(len({item['path'] for item in manifest['files']}), row['source_file_count'])
        input_row = self.input_groups[group]
        self.assertEqual(input_row['source_manifest_sha256'], exported['source_manifest_sha256'])
        for field in ('source_commit', 'source_tree'):
            self.assertEqual(input_row[field], registered[field])
        for field in ('declared_dependency_input_membership_equal', 'declared_dependency_inputs_equal',
                      'query_source_is_ancestor', 'round8_final_source_is_ancestor'):
            self.assertIs(input_row[field], True)
        old_graph = self.old_evidence['groups'][group]['hosted_graph']
        matches = [item for item in self.old_pack['members'] if item['sha256'] == old_graph['artifact_sha256']]
        self.assertEqual(len(matches), 1)
        old_raw = self.old_files[matches[0]['captured_path']]
        _, old_snapshot = consumer.unpack_snapshot(old_raw, {
            'size_in_bytes': old_graph['artifact_size'], 'digest': old_graph['artifact_digest']})
        self.assertEqual(snapshot['manifests'], old_snapshot['manifests'])
        return manifest

    def test_every_current_inventory_pin_replays_exact_retained_producer_bytes(self):
        self.assertEqual(self.report['schema'], 1)
        self.assertIs(self.report['all_13_verified'], True)
        self.assertEqual(self.report['pending'], [])
        self.assertEqual(self.report['failures'], [])
        groups = self.index['groups']
        self.assertEqual(len(groups), 13)
        self.assertEqual(set(self.evidence['groups']), set(groups))
        self.assertEqual(set(self.input_groups), set(groups))
        verified = {row['group']: row for row in self.report['verified_groups']}
        self.assertEqual(len(self.report['verified_groups']), len(verified))
        self.assertEqual(set(verified), set(groups))
        source_inventory = self.bound(self.index['shared_verifier_inventory'])
        for group, source in groups.items():
            with self.subTest(group=group):
                self.assertEqual(self.evidence['groups'][group]['hosted_graph'], verified[group])
                manifest = self.replay(group, self.observations(group))
                files = {row['path']: row for row in manifest['files']}
                current = source_inventory['groups'][group]
                for name, item in current['files'].items():
                    self.assertEqual(files[name]['sha256'], item['sha256'])
                    self.assertEqual(files[name]['git_blob'], item['git_blob'])
                    self.assertEqual(files[name]['mode'], item['mode'])
                if source['branch'].startswith('candidate/'):
                    for name, expected in shared.load_contract(ROOT)['files_sha256'].items():
                        self.assertEqual(files[name]['sha256'], expected)

    def test_graph_registration_cannot_activate_or_reclassify_security_acceptance(self):
        self.assertIs(self.policy['enabled'], False)
        self.assertIs(self.policy['monitoring_coverage_approved'], False)
        self.assertEqual(self.policy['push_inventory_pins'], {})
        for key, value in self.old_policy.items():
            if key not in ('inventory_pins', 'coverage_status'):
                self.assertEqual(self.policy[key], value)
        self.assertIs(self.evidence['fresh_hosted_graph_observed'], True)
        for field in ('fresh_security_scan_observed', 'authorizes_submission', 'risk_accepted'):
            self.assertIs(self.evidence[field], False)
        for field in ('risk_accepted', 'installed_classpath_observed', 'submission_authorized'):
            self.assertIs(self.report[field], False)
        self.assertEqual(self.report['new_advisory_requests'], 0)
        self.assertEqual(self.evidence['historical_registry'], self.index['historical_followup_index'])
        self.assertEqual(self.evidence['current_registry'], 'docs/review-followup-round9-utc.json')
        self.assertEqual(self.pack['source_inventory'], self.index['dependency_inventory_registration']['evidence'])

    def test_retained_member_changes_fail_even_if_outer_pack_is_rehashed(self):
        row = self.pack['members'][0]
        raw = (ROOT / self.pack['archive']['path']).read_bytes()
        output = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw)) as original, zipfile.ZipFile(output, 'w') as changed:
            for item in original.infolist():
                payload = original.read(item.filename)
                changed.writestr(item, payload + b'changed' if item.filename == row['member'] else payload)
        index = deepcopy(self.pack)
        index['archive'].update(bytes=len(output.getvalue()), sha256=digest(output.getvalue()))
        with self.assertRaises(AssertionError):
            self.archive_members(index, output.getvalue())

    def test_current_source_recheck_and_actual_attempt_cannot_be_relabelled(self):
        group = sorted(self.index['groups'])[0]
        for mutation in ('pull-head', 'new-attempt', 'new-attempt-start'):
            data = self.observations(group)
            if mutation == 'pull-head':
                data['check']['pull']['head']['sha'] = 'f' * 40
            elif mutation == 'new-attempt':
                data['check']['run']['run_attempt'] += 1
            else:
                # A retained execution cannot become new just by changing a run ID projection.
                data['run']['run_started_at'] = data['row']['job_completed_at']
                data['check']['run']['run_started_at'] = data['row']['job_completed_at']
                data['row']['run_started_at'] = data['row']['job_completed_at']
            with self.subTest(mutation=mutation), self.assertRaises(consumer.Rejected):
                self.replay(group, data)

    def test_valid_rehashed_snapshot_still_needs_the_actual_checked_export(self):
        group = sorted(self.index['groups'])[0]
        data = self.observations(group)
        changed = data['snapshot'] + b'\n'
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(consumer.MEMBER_NAME, changed)
        data['archive'] = output.getvalue()
        data['snapshot'] = changed
        artifact = next(item for item in data['artifacts']['artifacts'] if item['id'] == data['row']['artifact_id'])
        artifact.update(size_in_bytes=len(data['archive']), digest='sha256:' + digest(data['archive']))
        with self.assertRaisesRegex(consumer.Rejected, 'differs from checked export bytes'):
            self.replay(group, data)


if __name__ == '__main__':
    unittest.main()
