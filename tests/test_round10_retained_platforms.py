"""Replay current Round10 platform bytes through the preserved verifier controls."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import stat
import sys
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import test_round9_retained_platforms as historical
import verify_round9_platform_observations as replay


class RoundTenRetainedPlatforms(historical.RoundNineRetainedPlatforms):
    """Apply the full existing negative suite to the new actual observations.

    Both generations use the same capture-path rules. The retained Round9
    evidence keeps its original bytes.
    """

    def observations(self):
        registry = json.loads((ROOT / 'docs/review-followup-round10-utc.json').read_bytes())
        self.assertEqual((registry['schema'], registry['round']), (1, 10))
        reference = registry['retained_platform_observations']
        raw = (ROOT / reference['path']).read_bytes()
        self.assertEqual(replay.sha(raw), reference['sha256'])
        packed = json.loads(raw)
        self.assertEqual((packed['schema'], packed['round']), (1, 10))
        self.assertEqual(packed['archive'], reference['archive'])
        self.assertEqual(packed['source_validation'], registry['validation_evidence'])
        self.assertEqual((packed['head_executions'], packed['merge_executions'], packed['native_windows_executions']),
                         (26, 26, 13))
        for field in ('risk_accepted', 'submission_performed', 'authorizes_merge', 'security_or_game_acceptance'):
            self.assertIs(packed[field], False)
        self.assertIs(packed['archive_packaging_times_are_not_execution_times'], True)
        archive_raw = (ROOT / packed['archive']['path']).read_bytes()
        self.assertEqual((len(archive_raw), replay.sha(archive_raw)),
                         (packed['archive']['bytes'], packed['archive']['sha256']))
        records = {row['captured_path']: row for row in packed['members']}
        witnesses = {row['object_id']: row for row in packed['git_witnesses']}
        self.assertEqual(len(records), len(packed['members']))
        self.assertEqual(len(witnesses), len(packed['git_witnesses']))
        members = list(records.values()) + list(witnesses.values())
        names = [row['member'] for row in members]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(names), len({name.casefold() for name in names}))
        contents = {}
        with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
            self.assertEqual(len(archive.infolist()), len(names))
            self.assertEqual(set(archive.namelist()), set(names))
            self.assertIsNone(archive.testzip())
            for record in members:
                name = record['member']
                path = PurePosixPath(name)
                self.assertTrue(name.isascii())
                self.assertFalse(path.is_absolute())
                self.assertEqual(path.as_posix(), name)
                self.assertFalse(set(path.parts) & {'', '.', '..'})
                info = archive.getinfo(name)
                self.assertEqual(stat.S_IFMT(info.external_attr >> 16), stat.S_IFREG)
                self.assertFalse(info.flag_bits & 1)
                value = archive.read(name)
                self.assertEqual((len(value), replay.sha(value)), (record['bytes'], record['sha256']))
                contents[name] = value
        raw_files = {path: contents[record['member']] for path, record in records.items()}
        raw_commits = {identity: contents[record['member']] for identity, record in witnesses.items()}
        for identity, value in raw_commits.items():
            self.assertEqual(witnesses[identity]['type'], 'commit')
            replay.ancestry.commit_parents(identity, value)

        def captured(selected):
            return self.read_platform_capture(selected, raw_files)

        report = json.loads(captured(packed['supporting_evidence']['current_platform_verification']))
        validation = json.loads(captured(packed['source_validation']))
        self.assertEqual(validation['supporting_evidence'], packed['supporting_evidence'])
        self.assertEqual(validation['coordinator_source_commit'], registry['coordinator_source_commit'])
        return registry, packed, report, validation, captured, raw_commits

    def test_posix_capture_aliases_replay_with_windows_path_semantics(self):
        checkout = PureWindowsPath('C:/retained-platform-replay')
        local = ROOT

        class WindowsCheckoutPath(PureWindowsPath):
            def read_bytes(self):
                return local.joinpath(*self.relative_to(checkout).parts).read_bytes()

        windows_root = WindowsCheckoutPath(checkout)
        loaders = ((historical, historical.RoundNineRetainedPlatforms()),
                   (sys.modules[__name__], self))
        with patch.object(historical, 'ROOT', windows_root), patch.object(sys.modules[__name__], 'ROOT', windows_root):
            for module, loader in loaders:
                with self.subTest(module=module.__name__), patch.object(module, 'Path', PureWindowsPath):
                    _, packed, _, _, captured, _ = loader.observations()
                    alias = packed['supporting_evidence']['current_platform_verification']
                    self.assertTrue(PurePosixPath(alias['path']).is_absolute())
                    self.assertFalse(PureWindowsPath(alias['path']).is_absolute())
                    self.assertEqual(replay.sha(captured(alias)), alias['sha256'])
                    self.assertEqual(replay.sha(captured(packed['source_validation'])),
                                     packed['source_validation']['sha256'])
                    with self.assertRaises(KeyError):
                        captured(dict(alias, path=alias['path'] + '-missing'))
                    with self.assertRaisesRegex(AssertionError, 'invalid repository-relative evidence path'):
                        captured(dict(alias, path='C:/outside-checkout/report.json'))

    def test_pending_platforms_cannot_be_promoted_to_successful_observations(self):
        registry = json.loads((ROOT / 'docs/review-followup-round10-utc.json').read_bytes())
        for status in ('pending', 'fail'):
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, 'incomplete or unsuccessful'):
                replay.validate_report({'schema': 1, 'result': status, 'pending': [], 'errors': []}, registry,
                    lambda reference: self.fail('pending evidence must not be read'),
                    lambda identity: self.fail('pending evidence grants no Git witness'))

    def test_registered_sections_and_role_counts_match_the_actual_replayed_sources(self):
        registry, packed, report, validation, read, commits = self.observations()
        groups = replay.validate_report(report, registry, read, commits.__getitem__)
        self.assertEqual(groups, validation['groups'])
        heads = [row['actual_job_id'] for product in report['products'] for row in product['platforms']]
        merges = [row['actual_job_id'] for product in report['products'] for row in product['merge_executions']]
        self.assertEqual((len(heads), len(set(heads)), len(merges), len(set(merges))), (26, 26, 26, 26))
        self.assertFalse(set(heads) & set(merges))
        for group, source in registry['groups'].items():
            actual = groups[group]
            for field in ('ci', 'build', 'static', 'mixin_runtime_matrix', 'merge_integration'):
                self.assertEqual(source[field], {
                    'state': 'observed', 'source_commit': source['source_commit'],
                    'source_tree': source['source_tree'], 'result': actual[field]['result'],
                    'evidence': dict(registry['validation_evidence'], group=group, section=field)})
                self.assertEqual(actual[field]['result'], 'passed')
            for field in ('security', 'rehearsal', 'runtime_acceptance', 'independent_review'):
                self.assertEqual(source[field]['state'], 'pending')
            self.assertIs(source['security']['risk_accepted'], False)

    def test_retained_verifier_modules_belong_to_the_committed_implementation_tree(self):
        registry, packed, report, validation, read, commits = self.observations()
        tools = json.loads(read(packed['supporting_evidence']['verification_tool_sources']))
        identity = registry['coordinator_source_commit']
        self.assertEqual(tools['implementation_commit'], identity)
        self.assertEqual(tools['implementation_tree'], validation['coordinator_source_tree'])
        raw_commit = read(tools['implementation_commit_witness'])
        replay.ancestry.commit_parents(identity, raw_commit)
        self.assertEqual(raw_commit.split(b'\n', 1)[0], ('tree ' + tools['implementation_tree']).encode('ascii'))
        inventory = json.loads(read(tools['implementation_tree_inventory']))
        self.assertEqual((inventory['source_commit'], inventory['source_tree']), (identity, tools['implementation_tree']))
        self.assertEqual(replay.inventory_tree(inventory['entries']), tools['implementation_tree'])
        entries = {row['path']: row for row in inventory['entries']}
        self.assertEqual(len(entries), len(inventory['entries']))
        expected = {'check_candidate_monitoring_ancestry', 'verification_io', 'verify_retained_execution',
                    'verify_round8_native_observations', 'verify_round9_platform_observations'}
        self.assertEqual(set(tools['modules']), expected)
        for name, reference in tools['modules'].items():
            with self.subTest(module=name):
                self.assertEqual(reference['repository_path'], 'scripts/' + name + '.py')
                raw = read(reference)
                blob = hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
                self.assertEqual(blob, reference['git_blob'])
                self.assertEqual(blob, entries[reference['repository_path']]['git_blob'])
        verifier = tools['modules']['verify_round9_platform_observations']
        self.assertEqual(report['verifier'], {key: verifier[key] for key in ('path', 'bytes', 'sha256')})
        read(tools['normalizer'])
        read(packed['supporting_evidence']['platform_packager'])

    def test_export_cleanup_annotations_preserve_actual_logs_without_retry_authority(self):
        registry, packed, report, validation, read, commits = self.observations()
        cleanup = validation['artifact_export_cleanup']
        self.assertEqual(packed['artifact_export_cleanup'],
                         {key: value for key, value in cleanup.items() if key != 'observations'})
        for field in ('cleanup_confirmed_by_this_summary', 'ordinary_retry_authorized',
                      'new_defect_or_owner_acceptance_inferred'):
            self.assertIs(cleanup[field], False)
        rows = {row['job_id']: row for row in cleanup['observations']}
        self.assertEqual((len(rows), len(cleanup['observations']), cleanup['observed_head_jobs']), (26, 26, 26))
        errors, retained_staging = {}, 0
        for product in report['products']:
            run = replay.api_observation(read(product['raw_run']))
            jobs = replay.api_observation(read(product['raw_jobs']))
            for head in product['platforms']:
                job = replay.validate_actual_job({'run': run, 'all_jobs': jobs},
                    run_id=product['run_id'], run_attempt=product['run_attempt'],
                    job_id=head['actual_job_id'], actual_attempt=head['actual_execution_attempt'],
                    source_commit=product['source_commit'], source_branch=product['branch'],
                    runner_os=head['runner_os'], role='head')
                log = replay.api_observation(read(head['log']), log=True, job=job)
                phases = [phase for phase in replay.describe_log(log)['source_boundaries']
                          if isinstance(phase['value'].get('build_validation', {}).get('artifact_export'), dict)]
                self.assertEqual(len(phases), 1)
                phase = phases[0]
                build = phase['value']['build_validation']
                export = build['artifact_export']
                self.assertEqual(rows[job['id']], {
                    'pr': product['pr'], 'group': product['group'],
                    'source_commit': product['source_commit'], 'source_tree': product['source_tree'],
                    'run_id': product['run_id'], 'run_attempt': job['run_attempt'], 'job_id': job['id'],
                    'job_url': job['html_url'], 'runner_os': head['runner_os'], 'log': head['log'],
                    'log_line': phase['line'], 'observed_at_utc': phase['time'],
                    'build_attempt_id': build['attempt_id'], 'artifact_export': export})
                self.assertEqual((export['sha256'], export['bytes']),
                    (head['jar_content_inspection']['sha256'], head['jar_content_inspection']['bytes']))
                retained_staging += 'retained_staging_file' in export
                if 'staging_cleanup_error' in export:
                    error = export['staging_cleanup_error']
                    errors[error] = errors.get(error, 0) + 1
        self.assertEqual(cleanup['with_retained_staging_file'], retained_staging)
        self.assertEqual(cleanup['staging_cleanup_error_counts'], errors)
        self.assertEqual(cleanup['with_staging_cleanup_error'], sum(errors.values()))


if __name__ == '__main__':
    unittest.main()
