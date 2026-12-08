"""Replay current source observations and reject changed derived acceptance data."""
from copy import deepcopy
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
import verify_round9_platform_observations as replay


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True) + '\n').encode('ascii')


def read_json(path):
    return json.loads((ROOT / path).read_bytes())


class SourceBoundAPIStepTests(unittest.TestCase):
    def fixture(self, name):
        raw = ('name: CI\njobs:\n  build:\n    steps:\n      - name: ' + name + '\n'
               '        run: ' + replay.API_COMMAND + '\n  other:\n    steps:\n'
               '      - name: ' + replay.API_STEP_NAMES[0] + '\n'
               '        run: ' + replay.API_COMMAND + '\n').encode('ascii')
        source, reference = self.workflow_identity(raw)
        step = {'name': name, 'status': 'completed', 'conclusion': 'success',
                'started_at': '2026-12-08T14:00:01Z', 'completed_at': '2026-12-08T14:00:05Z'}
        job = {'started_at': '2026-12-08T14:00:00Z', 'completed_at': '2026-12-08T14:00:10Z', 'steps': [step]}
        log = '2026-12-08T14:00:02Z ##[group]Run ' + replay.API_COMMAND + '\n'
        return source, reference, raw, job, log

    def workflow_identity(self, raw):
        row = {'path': '.github/workflows/ci.yml', 'mode': '100644', 'bytes': len(raw),
               'sha256': replay.sha(raw), 'git_blob': hashlib.sha1(
                   b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()}
        return {'entries': [row]}, {'path': 'retained-ci-workflow.yml', 'bytes': len(raw), 'sha256': replay.sha(raw)}

    def test_both_preserved_labels_require_exact_build_source_and_actual_command(self):
        for name in replay.API_STEP_NAMES:
            with self.subTest(name=name):
                source, reference, raw, job, log = self.fixture(name)
                result = replay.api_verification_step(source, reference, raw, job, log)
                self.assertEqual(result, {'name': name, 'command': replay.API_COMMAND,
                    'workflow_source': reference, 'workflow_git_blob': source['entries'][0]['git_blob'],
                    'command_observation': {'line': 1, 'time': '2026-12-08T14:00:02Z',
                                            'text': '##[group]Run ' + replay.API_COMMAND}})

    def test_missing_ambiguous_failed_or_wrong_actual_api_execution_refuses(self):
        variants = ('missing-step', 'duplicate-step', 'both-labels', 'wrong-label', 'failed-step',
                    'skipped-step', 'incomplete-step', 'missing-command', 'duplicate-command',
                    'wrong-command', 'late-command', 'unstamped-command')
        for name in replay.API_STEP_NAMES:
            for variant in variants:
                source, reference, raw, job, log = self.fixture(name)
                other = next(value for value in replay.API_STEP_NAMES if value != name)
                if variant == 'missing-step':
                    job['steps'] = []
                elif variant == 'duplicate-step':
                    job['steps'].append(deepcopy(job['steps'][0]))
                elif variant == 'both-labels':
                    job['steps'].append(dict(job['steps'][0], name=other))
                elif variant == 'wrong-label':
                    job['steps'][0]['name'] = other
                elif variant in ('failed-step', 'skipped-step'):
                    job['steps'][0]['conclusion'] = 'failure' if variant == 'failed-step' else 'skipped'
                elif variant == 'incomplete-step':
                    job['steps'][0]['status'] = 'in_progress'
                elif variant == 'missing-command':
                    log = ''
                elif variant == 'duplicate-command':
                    log += log
                elif variant == 'wrong-command':
                    log = log.replace('--jar build/libs', '--jar other/libs')
                elif variant == 'late-command':
                    log = log.replace('14:00:02Z', '14:00:06Z')
                else:
                    log = log.split(' ', 1)[1]
                with self.subTest(name=name, variant=variant), self.assertRaises(ValueError):
                    replay.api_verification_step(source, reference, raw, job, log)

    def test_source_binding_and_unique_build_block_remain_required_after_rehashing(self):
        variants = ('changed-bytes', 'wrong-reference', 'wrong-git-blob', 'missing-block',
                    'duplicate-block', 'wrong-source-command', 'other-job-only', 'duplicate-build')
        for variant in variants:
            source, reference, raw, job, log = self.fixture(replay.API_STEP_NAMES[1])
            if variant == 'changed-bytes':
                raw += b'\n'
            elif variant == 'wrong-reference':
                reference['sha256'] = '0' * 64
            elif variant == 'wrong-git-blob':
                source['entries'][0]['git_blob'] = '0' * 40
            else:
                text = raw.decode('ascii')
                block = '      - name: ' + replay.API_STEP_NAMES[1] + '\n        run: ' + replay.API_COMMAND + '\n'
                if variant == 'missing-block':
                    text = text.replace(block, '')
                elif variant == 'duplicate-block':
                    text = text.replace(block, block + block)
                elif variant == 'wrong-source-command':
                    text = text.replace(block, block.replace('--jar build/libs', '--jar other/libs'))
                elif variant == 'other-job-only':
                    text = text.replace('  build:', '  unrelated:')
                else:
                    text = text.replace('  other:', '  build:')
                raw = text.encode('ascii')
                source, reference = self.workflow_identity(raw)
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                replay.api_verification_step(source, reference, raw, job, log)


class RoundNineRetainedPlatforms(unittest.TestCase):
    def observations(self):
        registry = read_json('docs/review-followup-round9-utc.json')
        if 'retained_platform_observations' not in registry:
            self.skipTest('Current successor platform observations have not been registered yet')
        reference = registry['retained_platform_observations']
        raw = (ROOT / reference['path']).read_bytes()
        self.assertEqual(replay.sha(raw), reference['sha256'])
        packed = json.loads(raw)
        self.assertEqual((packed['schema'], packed['round']), (1, 9))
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
            self.assertEqual(sorted(archive.namelist()), sorted(names))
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
        for identity, raw in raw_commits.items():
            self.assertEqual(witnesses[identity]['type'], 'commit')
            replay.ancestry.commit_parents(identity, raw)

        def captured(reference):
            if Path(reference['path']).is_absolute():
                raw = raw_files[reference['path']]
            else:
                raw = (ROOT / reference['path']).read_bytes()
            self.assertEqual(replay.sha(raw), reference['sha256'])
            if 'bytes' in reference:
                self.assertEqual(len(raw), reference['bytes'])
            return raw

        report_reference = packed['supporting_evidence']['current_platform_verification']
        report = json.loads(captured(report_reference))
        validation = json.loads(captured(packed['source_validation']))
        self.assertEqual(validation['supporting_evidence'], packed['supporting_evidence'])
        return registry, packed, report, validation, captured, raw_commits

    def test_pending_platforms_cannot_be_promoted_to_successful_observations(self):
        registry = read_json('docs/review-followup-round9-utc.json')
        if 'retained_platform_observations' not in registry:
            self.assertNotIn('validation_evidence', registry)
            for source in registry['groups'].values():
                for field in ('ci', 'build', 'static', 'mixin_runtime_matrix', 'merge_integration'):
                    self.assertEqual(source[field], {'state': 'pending'})
        for status in ('pending', 'fail'):
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, 'incomplete or unsuccessful'):
                replay.validate_report({'schema': 1, 'result': status, 'pending': [], 'errors': []}, registry,
                                       lambda reference: self.fail('pending evidence must not be read'),
                                       lambda identity: self.fail('pending evidence grants no Git witness'))

    def test_current_downloaded_platform_evidence_replays_all_sources_and_actual_executions(self):
        registry, packed, report, validation, read, commits = self.observations()
        groups = replay.validate_report(report, registry, read, commits.__getitem__)
        self.assertEqual(groups, validation['groups'])
        self.assertEqual(set(groups), set(registry['groups']))
        self.assertEqual((validation['product_source_count'], validation['verified_os_executions'],
                          validation['verified_merge_executions'], validation['verified_native_windows_executions']),
                         (13, 26, 26, 13))
        for field in ('security_or_game_acceptance', 'release_authorized', 'risk_accepted',
                      'authorizes_merge', 'authorizes_release'):
            self.assertIs(validation[field], False)
        for source in registry['groups'].values():
            for field in ('security', 'rehearsal', 'runtime_acceptance', 'independent_review'):
                self.assertEqual(source[field]['state'], 'pending')

    def test_current_source_job_attempt_native_and_required_step_claims_need_retained_proof(self):
        registry, packed, report, validation, read, commits = self.observations()
        for variant in ('old-source', 'wrong-parent', 'head-job', 'later-attempt', 'missing-step',
                        'missing-runtime', 'missing-native-phase', 'merge-job', 'merge-tree-equivalence'):
            with self.subTest(variant=variant):
                changed = deepcopy(report)
                product = changed['products'][0]
                platform = next(row for row in product['platforms'] if row['runner_os'] == 'Linux')
                if variant == 'old-source':
                    product['source_commit'] = '0' * 40
                elif variant == 'wrong-parent':
                    product['source_parent'] = '0' * 40
                elif variant == 'head-job':
                    platform['actual_job_id'] = 999999999999
                elif variant == 'later-attempt':
                    platform['actual_execution_attempt'] = product['run_attempt'] + 1
                elif variant == 'missing-step':
                    platform['required_successful_steps'].remove(platform['api_verification_step']['name'])
                elif variant == 'missing-runtime':
                    platform['runtime_matrix_results'].pop()
                elif variant == 'missing-native-phase':
                    windows = next(row for row in product['platforms'] if row['runner_os'] == 'Windows')
                    windows['native_windows_verification']['observations'].pop('static_controls')
                elif variant == 'merge-job':
                    product['merge_executions'][0]['actual_job_id'] = platform['actual_job_id']
                else:
                    product['merge_executions'][0]['head_tree_equal'] = False
                with self.assertRaises((ValueError, KeyError)):
                    replay.validate_report(changed, registry, read, commits.__getitem__)

    def test_receipt_jar_and_positive_reports_remain_required_after_rehashing_derived_labels(self):
        registry, packed, report, validation, read, commits = self.observations()
        product = report['products'][0]
        platform = next(row for row in product['platforms'] if row['runner_os'] == 'Linux')
        source = json.loads(read(product['exact_git_source_inventory']))
        def artifact_bytes(role):
            row = platform[role]
            return read({'path': row['archive_path'], 'bytes': row['actual_bytes'], 'sha256': row['actual_sha256']})
        jars = replay.archive_members(artifact_bytes('jar_artifact'))
        original = replay.archive_members(artifact_bytes('diagnostics_artifact'))
        original_boundaries = [row['value'] for row in platform['required_source_phase_observations']]
        replay.verified_bundle(product, platform, source, jars, original, original_boundaries, read)
        for variant in ('missing-jar-binding', 'mismatched-jar-binding', 'second-jar', 'missing-report', 'blank-report'):
            with self.subTest(variant=variant):
                changed = deepcopy(platform)
                diagnostics = dict(original)
                boundaries = deepcopy(original_boundaries)
                bundle = changed['bundle_verification']
                member = bundle['receipt_member']
                receipt = json.loads(diagnostics[member])
                jar = bundle['jar']
                if variant == 'missing-jar-binding':
                    receipt['files_sha256'].pop(jar)
                elif variant == 'mismatched-jar-binding':
                    receipt['files_sha256'][jar] = '0' * 64
                elif variant == 'second-jar':
                    receipt['files_sha256']['files/libs/unselected.jar'] = bundle['jar_sha256']
                elif variant == 'missing-report':
                    receipt['required_positive_reports'].pop('mod-jar.txt')
                else:
                    relative = 'files/reports/verification/mod-jar.txt'
                    diagnostics[member.removesuffix('receipt.json') + relative] = b' \n'
                    digest = replay.sha(b' \n')
                    receipt['files_sha256'][relative] = digest
                    receipt['required_positive_reports']['mod-jar.txt'] = digest
                    for row in bundle['payloads']:
                        if row['receipt_path'] == relative:
                            row.update(bytes=2, sha256=digest)
                raw = encoded(receipt)
                diagnostics[member] = raw
                bundle.update(receipt_sha256=replay.sha(raw), receipt_bytes=len(raw),
                              required_positive_reports=receipt['required_positive_reports'])
                boundaries[1]['build_validation']['receipt_sha256'] = replay.sha(raw)
                # Recomputed report digests do not supply a missing JAR binding
                # or substitute blank evidence for either positive report.
                with self.assertRaises((ValueError, KeyError)):
                    replay.verified_bundle(product, changed, source, jars, diagnostics, boundaries, read)


if __name__ == '__main__':
    unittest.main()
