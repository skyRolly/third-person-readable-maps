"""Replay current source observations and reject changed derived acceptance data."""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verify_round9_platform_observations as replay
from git_fixture_env import clean_environment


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


class RetainedLogIdentityTests(unittest.TestCase):
    def test_only_the_selected_actual_job_capture_can_supply_log_text(self):
        job = {'id': 123, 'run_id': 456, 'run_attempt': 2, 'head_sha': 'a' * 40}
        capture = {'job_id': job['id'], 'run_id': job['run_id'], 'run_attempt': job['run_attempt'],
                   'source_commit': job['head_sha'],
                   'url': 'https://api.github.com/repos/' + replay.REPOSITORY + '/actions/jobs/123/logs',
                   'result': {'structuredContent': {'content': 'same retained log text'}, 'isError': False}}
        self.assertEqual(replay.api_observation(encoded(capture), log=True, job=job), 'same retained log text')
        for field, value in (('job_id', 124), ('run_id', 457), ('run_attempt', 1),
                             ('run_attempt', True), ('source_commit', 'b' * 40),
                             ('url', capture['url'].replace('/123/', '/124/')),
                             ('url', capture['url'] + '?different-request=1'),
                             ('url', capture['url'].replace(replay.REPOSITORY, 'other/repository'))):
            with self.subTest(field=field, value=value):
                changed = dict(capture, **{field: value})
                with self.assertRaisesRegex(ValueError, '^retained log capture does not identify the selected actual job$'):
                    replay.api_observation(encoded(changed), log=True, job=job)
        with self.assertRaisesRegex(ValueError, 'selected actual job'):
            replay.api_observation(encoded(capture), log=True)


class RuntimeTerminalResultTests(unittest.TestCase):
    def fixture(self, lines):
        name = 'Test real Mixin transformations on required runtimes'
        step = {'name': name, 'status': 'completed', 'conclusion': 'success',
                'started_at': '2026-12-08T14:00:01Z', 'completed_at': '2026-12-08T14:01:00Z'}
        job = {'started_at': '2026-12-08T14:00:00Z', 'completed_at': '2026-12-08T14:02:00Z', 'steps': [step]}
        log = ''.join('2026-12-08T14:00:%02dZ %s\n' % (index + 2, line)
                      for index, line in enumerate(lines))
        return log, job, name

    def test_runtime_terminal_timestamp_cannot_precede_its_summary(self):
        log, job, name = self.fixture(['Mixin fixture compiler javac 17; runtime Java 17',
                                      'Ran 15 tests in 0.5s', 'OK'])
        self.assertEqual(replay.runtime_results(log, job, name, [17])[0]['result'], 'OK')
        same_time = log.replace('14:00:04Z OK', '14:00:03Z OK')
        self.assertEqual(replay.runtime_results(same_time, job, name, [17])[0]['result'], 'OK')
        reversed_time = log.replace('14:00:04Z OK', '14:00:02Z OK')
        with self.assertRaisesRegex(ValueError, 'runtime'):
            replay.runtime_results(reversed_time, job, name, [17])

    def test_runtime_summary_cannot_precede_its_compiler_marker(self):
        log, job, name = self.fixture(['Mixin fixture compiler javac 17; runtime Java 17',
                                      'Ran 15 tests in 0.5s', 'OK'])
        same_time = log.replace('14:00:03Z Ran', '14:00:02Z Ran')
        self.assertEqual(replay.runtime_results(same_time, job, name, [17])[0]['result'], 'OK')
        earlier_summary = log.replace('14:00:03Z Ran', '14:00:01.900Z Ran')
        with self.assertRaisesRegex(ValueError, 'compiler marker'):
            replay.runtime_results(earlier_summary, job, name, [17])

    def test_distinct_terminal_results_are_required_for_each_runtime(self):
        lines = ['Mixin fixture compiler javac 17; runtime Java 17', 'Ran 15 tests in 0.5s', 'OK',
                 'Running pinned Knot/Mixin fixtures on Java 25',
                 'Mixin fixture compiler javac 25; runtime Java 25', 'Ran 15 tests in 0.6s', 'OK']
        log, job, name = self.fixture(lines)
        result = replay.runtime_results(log, job, name, [17, 25])
        self.assertEqual([(row['java'], row['tests'], row['result']) for row in result],
                         [(17, 15, 'OK'), (25, 15, 'OK')])
        # Without the Java 17 terminal result the old seven-line lookahead
        # credited the same Java 25 OK to both runtimes.
        for variant in ('missing-first-result', 'missing-first-result-and-heading', 'missing-last-result',
                        'second-summary', 'terminal-before-summary', 'skipped', 'late-result'):
            changed = list(lines)
            if variant == 'missing-first-result':
                del changed[2]
            elif variant == 'missing-first-result-and-heading':
                del changed[2:4]
            elif variant == 'missing-last-result':
                changed.pop()
            elif variant == 'second-summary':
                changed.insert(2, 'Ran 9 tests in 0.1s')
            elif variant == 'terminal-before-summary':
                changed.insert(1, 'OK')
            elif variant == 'skipped':
                changed[2] = 'OK (skipped=1)'
            else:
                changed[2:2] = ['diagnostic output'] * 7
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, 'runtime'):
                replay.runtime_results(*self.fixture(changed), [17, 25])

    def test_static_summaries_cannot_borrow_results_across_an_execution_boundary(self):
        first = 'Ran 100 tests in 0.5s'
        second = 'Ran 15 tests in 0.6s'
        for boundary in ('##[group]Run another-command', '##[endgroup]', second,
                         'Running pinned Knot/Mixin fixtures on Java 25',
                         'Mixin fixture compiler javac 25; runtime Java 25'):
            with self.subTest(boundary=boundary):
                log, _, _ = self.fixture([first, boundary, 'OK'])
                rows = replay.describe_log(log)['test_summaries']
                self.assertIsNone(rows[0]['result'])
                if boundary == second:
                    self.assertEqual(rows[1]['result'], 'OK')
        log, _, _ = self.fixture([first, '', 'OK (skipped=2)', second, '', 'OK'])
        self.assertEqual([(row['tests'], row['skipped'], row['result'])
                          for row in replay.describe_log(log)['test_summaries']],
                         [(100, 2, 'OK (skipped=2)'), (15, 0, 'OK')])

    def test_static_summary_and_terminal_result_belong_to_the_same_actual_step(self):
        name = 'Test static verification'
        step = {'name': name, 'status': 'completed', 'conclusion': 'success',
                'started_at': '2026-12-08T14:00:01Z', 'completed_at': '2026-12-08T14:00:04Z'}
        job = {'started_at': '2026-12-08T14:00:00Z', 'completed_at': '2026-12-08T14:00:10Z', 'steps': [step]}
        command = '2026-12-08T14:00:01.1Z ##[group]Run python -m unittest discover -s tests\n'
        summary = '2026-12-08T14:00:04.1Z Ran 100 tests in 0.5s\n'
        result = '2026-12-08T14:00:04.2Z OK (skipped=2)\n'
        self.assertEqual(replay.static_test_results(replay.describe_log(command + summary + result), job),
                         [{'line': 2, 'time': '2026-12-08T14:00:04.1Z',
                           'command': 'python -m unittest discover -s tests',
                           'tests': 100, 'seconds': '0.5', 'skipped': 2, 'result': 'OK (skipped=2)'}])
        for terminal in ('2026-12-08T14:00:05Z OK\n', 'OK\n', '2026-12-08T14:00:04.0Z OK\n'):
            with self.subTest(terminal=terminal), self.assertRaisesRegex(ValueError, 'actual static test result'):
                replay.static_test_results(replay.describe_log(command + summary + terminal), job)

    def test_static_summary_ignores_a_later_command_in_the_final_step_second(self):
        step = {'name': 'Test static verification', 'status': 'completed', 'conclusion': 'success',
                'started_at': '2026-12-08T18:42:00Z', 'completed_at': '2026-12-08T18:42:42Z'}
        job = {'started_at': step['started_at'], 'completed_at': '2026-12-08T18:43:00Z', 'steps': [step]}
        genuine = ('2026-12-08T18:42:00.100Z ##[group]Run python -m unittest discover -s tests\n'
                   '2026-12-08T18:42:42.891Z Ran 100 tests in 0.5s\n'
                   '2026-12-08T18:42:42.892Z OK (skipped=2)\n')
        other = ('2026-12-08T18:42:42.900Z ##[group]Run another-command\n'
                 '2026-12-08T18:42:42.901Z Ran 7 tests in 0.1s\n'
                 '2026-12-08T18:42:42.902Z OK\n')
        selected = replay.static_test_results(replay.describe_log(genuine + other), job)
        self.assertEqual([(row['tests'], row['time']) for row in selected],
                         [(100, '2026-12-08T18:42:42.891Z')])
        for unbound in (other, genuine.split('\n', 1)[1]):
            with self.subTest(unbound=unbound), self.assertRaisesRegex(ValueError, 'actual static test result'):
                replay.static_test_results(replay.describe_log(unbound), job)


class CompleteGitInventoryTests(unittest.TestCase):
    def test_tree_reconstruction_matches_git_for_nested_modes_and_prefix_order(self):
        # These names make Git compare a tree's trailing slash with file-name
        # punctuation. A plain lexicographic path/tree ordering is incorrect.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            environment = dict(clean_environment(), GIT_DEFAULT_HASH='sha256')

            def git(*arguments):
                return subprocess.run(['git', '-C', directory, '-c', 'core.autocrlf=false', *arguments],
                    env=environment, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

            git('init', '--quiet', '--object-format=sha1')
            self.assertEqual(git('rev-parse', '--show-object-format').strip(), b'sha1')
            paths = ('a.txt', 'a/file', 'a/nested/run', 'a0', 'a.deep/file', 'entry with space')
            for name in paths:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((name + '\n').encode('ascii'))
            git('add', '--force', '--', *paths)
            git('update-index', '--chmod=+x', 'a/nested/run')
            expected = git('write-tree').decode('ascii').strip()
            entries = []
            for row in git('ls-tree', '-rz', expected).rstrip(b'\0').split(b'\0'):
                identity, path = row.split(b'\t', 1)
                mode, kind, blob = identity.decode('ascii').split()
                self.assertEqual(kind, 'blob')
                entries.append({'path': path.decode('ascii'), 'mode': mode, 'git_blob': blob})
            self.assertCountEqual(paths, [entry['path'] for entry in entries])
            self.assertEqual(replay.inventory_tree(entries), expected)
            self.assertEqual(replay.inventory_tree(list(reversed(entries))), expected)
            changed = deepcopy(entries)
            changed[0]['git_blob'] = '0' * 40
            self.assertNotEqual(replay.inventory_tree(changed), expected)
            changed = deepcopy(entries)
            changed[0]['mode'] = '100755'
            self.assertNotEqual(replay.inventory_tree(changed), expected)

    def test_duplicate_conflicting_and_unrepresentable_git_paths_are_rejected(self):
        entry = {'path': 'a', 'mode': '100644', 'git_blob': '1' * 40}
        variants = ([entry, entry], [entry, dict(entry, path='a/b')],
                    [dict(entry, path='a/b'), entry], [dict(entry, path='/a')],
                    [dict(entry, path='a/../b')], [dict(entry, path='a//b')],
                    [dict(entry, path='a\0b')], [dict(entry, mode='100600')],
                    [dict(entry, git_blob='1' * 39)])
        for entries in variants:
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, 'Git source inventory'):
                replay.inventory_tree(entries)


class RoundNineRetainedPlatforms(unittest.TestCase):
    def read_platform_capture(self, reference, raw_files):
        name = reference['path']
        posix = PurePosixPath(name)
        if posix.is_absolute():
            # Capture aliases describe producer paths, regardless of the replay host.
            raw = raw_files[name]
        else:
            self.assertFalse(PureWindowsPath(name).anchor or '\\' in name or '..' in posix.parts,
                             'invalid repository-relative evidence path')
            raw = (ROOT / name).read_bytes()
        self.assertEqual(replay.sha(raw), reference['sha256'])
        if 'bytes' in reference:
            self.assertEqual(len(raw), reference['bytes'])
        return raw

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
            return self.read_platform_capture(reference, raw_files)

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

    def rehashed_capture(self, original_read, reference, value):
        """Change retained bytes and their digest without bypassing other reads."""
        raw = encoded(value)
        reference.update(bytes=len(raw), sha256=replay.sha(raw))

        def read(selected):
            if selected['path'] == reference['path']:
                self.assertEqual((selected['bytes'], selected['sha256']), (len(raw), replay.sha(raw)))
                return raw
            return original_read(selected)

        return read

    def test_head_and_merge_replay_bind_log_capture_metadata_after_rehashing(self):
        registry, packed, report, validation, read, commits = self.observations()
        for role in ('platforms', 'merge_executions'):
            for field in ('job_id', 'url'):
                with self.subTest(role=role, field=field):
                    changed = deepcopy(report)
                    reference = changed['products'][0][role][0]['log']
                    capture = json.loads(read(reference))
                    if field == 'job_id':
                        capture[field] += 1
                    else:
                        capture[field] = capture[field].replace('/logs', '/other-log')
                    replacement = self.rehashed_capture(read, reference, capture)
                    with self.assertRaisesRegex(ValueError, '^retained log capture does not identify the selected actual job$'):
                        replay.validate_report(changed, registry, replacement, commits.__getitem__)

    def test_registered_pr_and_run_association_cannot_be_relabelled_with_matching_shas(self):
        registry, packed, report, validation, read, commits = self.observations()
        original_product = report['products'][0]
        original_pull = replay.api_observation(read(original_product['observed_pr']))
        original_run = replay.api_observation(read(original_product['raw_run']))
        selected = next(row for row in registry['groups'].values()
                        if row['source_commit'] == original_product['source_commit'])
        replay.verify_pr_association(original_pull, original_run, original_product, selected)
        for variant in ('number', 'head-ref', 'head-repository', 'base-repository', 'missing-association',
                        'duplicate-association', 'association-number', 'association-id', 'association-url',
                        'association-head-ref', 'association-head-sha', 'association-base-sha',
                        'association-head-repository', 'association-base-repository'):
            pull, run = deepcopy(original_pull), deepcopy(original_run)
            association = run['pull_requests'][0]
            if variant == 'number':
                pull['number'] += 1
                association['number'] = pull['number']
            elif variant == 'head-ref':
                pull['head']['ref'] = association['head']['ref'] = 'another-proposal'
            elif variant in ('head-repository', 'base-repository'):
                side = variant.split('-')[0]
                pull[side]['repo']['id'] += 1
                association[side]['repo']['id'] = pull[side]['repo']['id']
            elif variant == 'missing-association':
                run['pull_requests'] = []
            elif variant == 'duplicate-association':
                run['pull_requests'].append(deepcopy(association))
            elif variant in ('association-number', 'association-id'):
                association[variant.removeprefix('association-')] += 1
            elif variant == 'association-url':
                association['url'] += '/another-pr'
            else:
                _, side, field = variant.split('-')
                if field == 'repository':
                    association[side]['repo']['id'] += 1
                else:
                    association[side][field] = 'other' if field == 'ref' else '0' * 40
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, '^retained (PR|run)'):
                replay.verify_pr_association(pull, run, original_product, selected)

        for field in ('observed_pr', 'raw_run'):
            changed = deepcopy(report)
            reference = changed['products'][0][field]
            capture = json.loads(read(reference))
            result = capture['result']
            if result.get('status') == 'fulfilled':
                result = result['value']
            observed = json.loads(result['structuredContent']['content'])
            if field == 'observed_pr':
                observed['number'] += 1
                expected = '^retained PR identity or head ref differs from the registered product$'
            else:
                observed['pull_requests'][0]['number'] += 1
                expected = '^retained run has no unique registered PR association$'
            result['structuredContent']['content'] = json.dumps(observed, ensure_ascii=True)
            replacement = self.rehashed_capture(read, reference, capture)
            with self.subTest(capture=field), self.assertRaisesRegex(ValueError, expected):
                replay.validate_report(changed, registry, replacement, commits.__getitem__)

    def test_complete_inventory_must_reconstruct_the_witnessed_tree_after_rehashing(self):
        registry, packed, report, validation, read, commits = self.observations()
        product = report['products'][0]
        source = json.loads(read(product['exact_git_source_inventory']))
        self.assertEqual(replay.inventory_tree(source['entries']), product['source_tree'])
        for variant in ('nonshared-blob', 'nonshared-mode', 'omitted-file', 'added-file'):
            changed = deepcopy(report)
            reference = changed['products'][0]['exact_git_source_inventory']
            inventory = deepcopy(source)
            # Product source files lie outside the shared verifier subset. The
            # tree witness must authenticate them even when summaries agree.
            entry = next(row for row in inventory['entries'] if row['path'].startswith('src/main/java/'))
            if variant == 'nonshared-blob':
                entry['git_blob'] = '0' * 40
            elif variant == 'nonshared-mode':
                entry['mode'] = '100755' if entry['mode'] == '100644' else '100644'
            elif variant == 'omitted-file':
                inventory['entries'].remove(entry)
            else:
                inventory['entries'].append(dict(entry, path='unregistered-file.txt'))
                inventory['entries'].sort(key=lambda row: row['path'])
            replacement = self.rehashed_capture(read, reference, inventory)
            with self.subTest(variant=variant), self.assertRaisesRegex(
                    ValueError, '^complete source inventory differs from the witnessed Git tree$'):
                replay.validate_report(changed, registry, replacement, commits.__getitem__)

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
                    bundle['payloads'].append({'receipt_path': 'files/libs/unselected.jar',
                        'bytes': len(jars['selected-artifact.jar']), 'sha256': bundle['jar_sha256']})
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
                              required_positive_reports=receipt['required_positive_reports'],
                              payload_file_count=len(receipt['files_sha256']))
                boundaries[1]['build_validation']['receipt_sha256'] = replay.sha(raw)
                boundaries[1]['build_validation']['payload_file_count'] = len(receipt['files_sha256'])
                pointer_path = '.local-validation/last-validated.json'
                pointer = json.loads(diagnostics[pointer_path])
                pointer['receipt_sha256'] = replay.sha(raw)
                diagnostics[pointer_path] = encoded(pointer)
                bundle['last_validated_sha256'] = replay.sha(diagnostics[pointer_path])
                # Recomputed report digests do not supply a missing JAR binding
                # or substitute blank evidence for either positive report.
                expected = ('downloaded payload differs from its committed receipt' if
                    variant == 'mismatched-jar-binding' else
                    'committed receipt must identify exactly one selected JAR' if
                    variant in ('missing-jar-binding', 'second-jar') else
                    'committed receipt lacks both independently bound nonblank positive reports')
                with self.assertRaisesRegex(ValueError, '^' + expected + '$'):
                    replay.verified_bundle(product, changed, source, jars, diagnostics, boundaries, read)


if __name__ == '__main__':
    unittest.main()
