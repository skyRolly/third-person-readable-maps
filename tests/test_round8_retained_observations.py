"""Keep every accepted current observation reviewable as exact committed bytes."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import sys
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import submit_dependency_snapshot as submission
import verify_round8_native_observations as native_observations
from verify_retained_execution import validate_actual_job


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    return json.loads((ROOT / path).read_bytes())


class RoundEightRetainedObservations(unittest.TestCase):
    def archive(self, reference, source_key):
        raw = (ROOT / reference['path']).read_bytes()
        self.assertEqual(sha(raw), reference['sha256'])
        index = json.loads(raw)
        self.assertEqual((index['schema'], index['round']), (1, 8))
        self.assertEqual(index['archive'], reference['archive'])
        source = index[source_key]
        self.assertEqual(sha((ROOT / source['path']).read_bytes()), source['sha256'])
        payload = (ROOT / index['archive']['path']).read_bytes()
        self.assertEqual(sha(payload), index['archive']['sha256'])
        self.assertEqual(len(payload), index['archive']['bytes'])
        records = {row['captured_path']: row for row in index['members']}
        self.assertEqual(len(records), len(index['members']))
        witnesses = index.get('git_witnesses', [])
        manifest = list(records.values()) + witnesses
        names = [row['member'] for row in manifest]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(names), len({name.casefold() for name in names}))
        contents = {}
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            self.assertEqual(set(archive.namelist()), set(names))
            self.assertEqual(len(archive.namelist()), len(names))
            self.assertIsNone(archive.testzip())
            for row in manifest:
                member = row['member']
                path = PurePosixPath(member)
                self.assertTrue(member.isascii())
                self.assertEqual(path.as_posix(), member)
                self.assertFalse(path.is_absolute())
                self.assertFalse(set(path.parts) & {'', '.', '..'})
                info = archive.getinfo(member)
                self.assertFalse(info.is_dir())
                self.assertEqual(stat.S_IFMT(info.external_attr >> 16), stat.S_IFREG)
                self.assertFalse(info.flag_bits & 1)
                value = archive.read(member)
                self.assertEqual(len(value), row['bytes'])
                self.assertEqual(sha(value), row['sha256'])
                contents[member] = value
        for field in ('risk_accepted', 'submission_performed', 'authorizes_merge',
                      'security_or_game_acceptance'):
            self.assertIs(index[field], False)
        self.assertIs(index['archive_packaging_times_are_not_execution_times'], True)
        return index, records, contents

    def captured(self, records, contents, path, expected):
        record = records[path]
        self.assertEqual(record['sha256'], expected)
        value = contents[record['member']]
        self.assertEqual(sha(value), expected)
        return value

    def actual_job(self, metadata, row, *, source_branch, role):
        job = validate_actual_job(metadata, run_id=row['run_id'], run_attempt=row['run_attempt'],
            job_id=row['actual_job_id'] if role == 'head' else row['job_id'],
            actual_attempt=row['actual_job_run_attempt'] if role == 'head' else row['actual_execution_attempt'],
            source_commit=row['source_commit'], source_branch=source_branch,
            runner_os=row['runner_os'], role=role)
        self.assertEqual((job['started_at'], job['completed_at']),
                         (row['job_started_at'], row['job_completed_at']))
        self.assertEqual(PurePosixPath(row['log_path']).name, 'job-' + str(job['id']) + '.log')
        return job

    def test_current_graphs_retain_all_fifty_two_exact_authenticated_observations(self):
        registry = read('docs/review-followup-round8-utc.json')
        index, records, contents = self.archive(registry['retained_graph_observations'], 'source_inventory')
        evidence = read(index['source_inventory']['path'])
        self.assertEqual(evidence['retained_observations']['path'], registry['retained_graph_observations']['path'])
        self.assertEqual(set(evidence['groups']), set(registry['groups']))
        expected = {}
        policy = read('docs/dependency-submission-policy.json')
        for group, observation in evidence['groups'].items():
            row = observation['hosted_graph']
            source = registry['groups'][group]
            for path, digest in (('metadata_observation_path', 'metadata_sha256'),
                                 ('archive_path', 'artifact_sha256'),
                                 ('snapshot_path', 'snapshot_sha256'),
                                 ('job_log_path', 'job_log_sha256')):
                self.assertNotIn(row[path], expected)
                expected[row[path]] = row[digest]
            metadata = json.loads(self.captured(records, contents, row['metadata_observation_path'], row['metadata_sha256']))
            run = metadata['run']
            submission.validate_run(run, {'workflow_run': run}, policy)
            self.assertEqual((run['status'], run['conclusion']), ('completed', 'success'))
            self.assertIs(row['run_terminal'], True)
            self.assertEqual(row['run_conclusion'], run['conclusion'])
            job = submission.select_job(metadata['jobs']['jobs'], run, policy)
            artifact = submission.select_artifact(metadata['artifacts']['artifacts'], run, job)
            self.assertEqual((run['id'], run['run_attempt'], job['id'], job['run_attempt'], artifact['id']),
                             (row['run_id'], row['run_attempt'], row['job_id'], row['job_attempt'], row['artifact_id']))
            self.assertEqual((run['head_sha'], run['head_branch']), (source['source_commit'], source['branch']))
            raw = self.captured(records, contents, row['archive_path'], row['artifact_sha256'])
            snapshot_raw, snapshot = submission.unpack_snapshot(raw, artifact)
            self.assertEqual(snapshot_raw, self.captured(records, contents, row['snapshot_path'], row['snapshot_sha256']))
            selected = dict(source, ref='refs/pull/' + str(row['pr']) + '/merge')
            selected['manifests_digest'] = policy['inventory_pins'][str(row['pr'])]['manifests_digest']
            self.assertEqual(submission.validate_snapshot(snapshot, selected, run, job), row['nodes'])
            self.assertEqual(submission.inventory_digest(snapshot), row['manifests_digest'])
            log = self.captured(records, contents, row['job_log_path'], row['job_log_sha256']).decode('utf-8-sig')
            self.assertEqual(submission.checkout_from_log(log), source['source_commit'])
            self.assertEqual(submission.validate_snapshot_export(log, selected, job, snapshot_raw),
                             row['checked_snapshot_export'])
        self.assertEqual(len(expected), 52)
        self.assertEqual(set(records), set(expected))
        self.assertEqual({path: row['sha256'] for path, row in records.items()}, expected)

    def platform(self):
        registry = read('docs/review-followup-round8-utc.json')
        index, records, contents = self.archive(registry['retained_platform_observations'], 'source_validation')
        validation = read(index['source_validation']['path'])
        reports = {}
        for name, reference in index['supporting_evidence'].items():
            self.assertEqual(reference, validation['supporting_evidence'][name])
            raw = self.captured(records, contents, reference['path'], reference['sha256'])
            self.assertEqual(len(raw), reference['bytes'])
            reports[name] = json.loads(raw)
        self.assertEqual((index['head_executions'], index['merge_executions'], index['native_windows_executions']),
                         (26, 26, 13))
        return registry, index, records, contents, validation, reports

    def test_head_reports_bind_every_actual_attempt_receipt_and_downloaded_payload(self):
        registry, index, records, contents, validation, reports = self.platform()
        heads = reports['artifact_verification']
        self.assertEqual((heads['result'], heads['errors']), ('passed', []))
        expected = {(item['run_id'], item['job_id'], item['runner_os']): (source, item)
                    for source in validation['groups'].values() for item in source['ci']['evidence']}
        self.assertEqual(len(expected), 26)
        observed = set()
        jar_hashes = {}
        for row in heads['rows']:
            key = (row['run_id'], row['actual_job_id'], row['runner_os'])
            self.assertNotIn(key, observed)
            observed.add(key)
            source, binding = expected[key]
            self.assertEqual({name: row[name] for name in ('pr', 'source_commit', 'source_tree', 'branch')},
                             {name: source[name] for name in ('pr', 'source_commit', 'source_tree', 'branch')})
            self.assertEqual(binding, {'runner_os': row['runner_os'], 'run_id': row['run_id'],
                'run_attempt': row['run_attempt'], 'job_id': row['actual_job_id'],
                'actual_execution_attempt': row['actual_job_run_attempt'],
                'jar_artifact_id': row['jar_artifact']['id'], 'diagnostics_artifact_id': row['diagnostics_artifact']['id'],
                'local_attempt_id': row['local_attempt_id'], 'receipt_sha256': row['receipt_sha256']})
            self.assertEqual(row['result'], 'passed')
            self.assertIs(row['ci_run_passed'], True)
            metadata = json.loads(self.captured(records, contents,
                row['metadata_observation_path'], row['metadata_sha256']))
            self.actual_job(metadata, row, source_branch=source['branch'], role='head')
            self.assertEqual(PurePosixPath(row['log_path']).parent,
                             PurePosixPath(row['metadata_observation_path']).parent)
            self.captured(records, contents, row['log_path'], row['log_sha256'])
            for previous in row['job_history']:
                self.captured(records, contents, previous['log_path'], previous['log_sha256'])
            bundles = {}
            for role in ('jar_artifact', 'diagnostics_artifact'):
                artifact = row[role]
                path = str(PurePosixPath(row['metadata_observation_path']).parent / 'artifacts' / (str(artifact['id']) + '.zip'))
                raw = self.captured(records, contents, path, artifact['digest'].removeprefix('sha256:'))
                self.assertEqual(len(raw), artifact['size_in_bytes'])
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    self.assertIsNone(archive.testzip())
                    self.assertEqual(set(archive.namelist()), {member['name'] for member in artifact['members']})
                    self.assertEqual(len(archive.namelist()), len(artifact['members']))
                    bundles[role] = {name: archive.read(name) for name in archive.namelist()}
                    for member in artifact['members']:
                        value = bundles[role][member['name']]
                        self.assertEqual((len(value), sha(value)), (member['size'], member['sha256']))
            jars, diagnostics = bundles['jar_artifact'], bundles['diagnostics_artifact']
            self.assertEqual(set(jars), {'selected-artifact.jar'})
            self.assertEqual((len(jars['selected-artifact.jar']), sha(jars['selected-artifact.jar'])),
                             (row['jar_size'], row['jar_sha256']))
            jar_hashes.setdefault(row['pr'], set()).add(row['jar_sha256'])
            receipt_raw = diagnostics[row['receipt_member']]
            self.assertEqual(sha(receipt_raw), row['receipt_sha256'])
            receipt = json.loads(receipt_raw)
            self.assertEqual(receipt['attempt_id'], row['local_attempt_id'])
            self.assertEqual(receipt['source']['manifest_sha256'], row['source_manifest_sha256'])
            self.assertEqual(PurePosixPath(row['original_jar_name']).name, row['original_jar_name'])
            self.assertTrue(row['original_jar_name'].endswith('.jar'))
            receipt_files = receipt['files_sha256']
            self.assertIsInstance(receipt_files, dict)
            self.assertTrue(all(isinstance(name, str) for name in receipt_files))
            receipt_jar = 'files/libs/' + row['original_jar_name']
            self.assertEqual([name for name in receipt_files if name.startswith('files/libs/')], [receipt_jar])
            self.assertEqual(receipt_files[receipt_jar], sha(jars['selected-artifact.jar']))
            for payload in row['verified_receipt_payloads']:
                member = payload['archive_member']
                value = jars[member] if member == 'selected-artifact.jar' else diagnostics[member]
                self.assertEqual((len(value), sha(value)), (payload['size'], payload['sha256']))
                self.assertEqual(receipt['files_sha256'][payload['receipt_path']], payload['sha256'])
        self.assertEqual(observed, set(expected))
        self.assertEqual(len(jar_hashes), 13)
        self.assertTrue(all(len(values) == 1 for values in jar_hashes.values()))

    def test_merge_witnesses_and_native_reports_retain_their_separate_execution_identities(self):
        registry, index, records, contents, validation, reports = self.platform()
        merges = reports['merge_verification']
        self.assertIs(merges['complete'], True)
        self.assertEqual(merges['errors'], [])
        expected = {(row['run_id'], row['job_id'], row['runner_os']): row
                    for source in validation['groups'].values() for row in source['merge_integration']['evidence']}
        witnesses = {}
        for row in index['git_witnesses']:
            raw = contents[row['member']]
            identity = hashlib.sha1(row['type'].encode('ascii') + b' ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
            self.assertEqual(identity, row['object_id'])
            self.assertIn(row['type'], ('commit', 'tree'))
            key = (row['type'], row['object_id'])
            self.assertNotIn(key, witnesses)
            witnesses[key] = raw
        observed = set()
        required_witnesses = set()
        for row in merges['rows']:
            key = (row['run_id'], row['job_id'], row['runner_os'])
            self.assertNotIn(key, observed)
            observed.add(key)
            self.assertEqual(row, expected[key])
            head_rows = [head for head in reports['artifact_verification']['rows']
                         if all(head[field] == row[field]
                                for field in ('pr', 'run_id', 'runner_os', 'source_commit', 'source_tree'))]
            self.assertEqual(len(head_rows), 1)
            head = head_rows[0]
            metadata = json.loads(self.captured(records, contents,
                head['metadata_observation_path'], head['metadata_sha256']))
            self.actual_job(metadata, row, source_branch=head['branch'], role='merge')
            self.assertEqual(PurePosixPath(row['log_path']).parent,
                             PurePosixPath(head['metadata_observation_path']).parent)
            self.captured(records, contents, row['log_path'], row['log_sha256'])
            proof = row['verification']['merge_source']
            for role in ('merge', 'base', 'head'):
                commit, tree = proof[role + '_sha'], proof[role + '_tree']
                required_witnesses.update({('commit', commit), ('tree', tree)})
                lines = witnesses[('commit', commit)].split(b'\n\n', 1)[0].splitlines()
                self.assertEqual(lines[0], ('tree ' + tree).encode('ascii'))
                self.assertIn(('tree', tree), witnesses)
                if role == 'merge':
                    self.assertEqual([line[7:].decode('ascii') for line in lines if line.startswith(b'parent ')],
                                     [proof['base_sha'], proof['head_sha']])
            equal = proof['merge_tree'] == proof['head_tree']
            self.assertIs(proof['head_tree_equal'], equal)
            self.assertEqual(row['verification']['integration'],
                             'head-tree-equivalent' if equal else 'merged-tree-validated')
            if not equal:
                for role in ('jar_artifact', 'diagnostics_artifact'):
                    artifact = row[role]
                    path = str(PurePosixPath(row['log_path']).parent / 'artifacts' / (str(artifact['id']) + '.zip'))
                    raw = self.captured(records, contents, path, artifact['digest'].removeprefix('sha256:'))
                    self.assertEqual(len(raw), artifact['size_in_bytes'])
        self.assertEqual(observed, set(expected))
        self.assertEqual(len(observed), 26)
        self.assertEqual(set(witnesses), required_witnesses)
        heads = {row['actual_job_id']: row for row in reports['artifact_verification']['rows'] if row['runner_os'] == 'Windows'}
        native = reports['native_windows_verification']
        self.assertIs(native['complete'], True)
        self.assertEqual(native['errors'], [])
        observed_native = set()
        for row in native['rows']:
            self.assertNotIn(row['job_id'], observed_native)
            observed_native.add(row['job_id'])
            head = heads[row['job_id']]
            for field in ('pr', 'source_commit', 'source_tree', 'run_id', 'run_attempt', 'log_path', 'log_sha256'):
                self.assertEqual(row[field], head[field])
            self.assertEqual(row['actual_execution_attempt'], head['actual_job_run_attempt'])
            self.assertEqual(row['job_started_at_utc'], head['job_started_at'])
            self.assertEqual(row['job_completed_at_utc'], head['job_completed_at'])
            self.assertEqual(row['result'], 'passed')
            metadata = json.loads(self.captured(records, contents,
                head['metadata_observation_path'], head['metadata_sha256']))
            log_raw = self.captured(records, contents, row['log_path'], row['log_sha256'])
            self.assertEqual(native_observations.validate(log_raw, metadata, row), row['observations'])
        self.assertEqual(observed_native, set(heads))
        self.assertEqual(len(observed_native), 13)


if __name__ == '__main__':
    unittest.main()
