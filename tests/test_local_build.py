import hashlib
import contextlib
import json
import os
from pathlib import Path
import subprocess
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import local_build
from output_move_fixtures import synthetic_output_moves


class LocalBuildTests(unittest.TestCase):
    def setUp(self):
        # Journal controls use an explicit cooperative namespace and identity
        # model on every host. Production refusal and native Windows primitive
        # controls remain separate; this fixture grants neither capability.
        # These historical journal controls explicitly model direct output
        # movement; separate tests exercise the new private default unchanged.
        fixture = synthetic_output_moves(legacy_ordinary=True)
        fixture.__enter__()
        self.addCleanup(fixture.__exit__, None, None, None)

    def outputs(self, root, value=b'previous'):
        for name in ('libs/mod.jar', 'reports/verification/mod-jar.txt', 'reports/verification/mixin-target.txt'):
            path = root / 'build' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value)

    def state(self, root, name='latest-attempt.json'):
        return json.loads((root / local_build.STATE_NAME / name).read_text())

    def is_gradle(self, command):
        return 'gradlew' in Path(command[0]).name or '-jar' in command

    def command_name(self, command):
        return 'gradle' if self.is_gradle(command) else ('unittest' if command[1:3] == ['-m', 'unittest'] else Path(command[1]).name)

    def fake_step(self, root, fail=None, mutate=None):
        def run(command, directory, environment, **kwargs):
            self.assertTrue(directory == root or directory.is_relative_to(root / local_build.STATE_NAME / 'work'))
            returncode = 0
            try:
                if self.is_gradle(command):
                    self.outputs(directory, b'candidate')
                if fail and fail(command):
                    raise subprocess.CalledProcessError(17, ['synthetic failed step'])
                if mutate:
                    mutate(command)
            except BaseException as error:
                returncode = error.returncode if isinstance(error, subprocess.CalledProcessError) else 1
                raise
            finally:
                if kwargs.get('completion_path'):
                    kwargs['completion_path'].write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                                                     'worker_pid': 1234, 'worker_returncode': returncode}))
        return run

    def receipt_only(self, *args, **kwargs):
        if kwargs.get('completion_path'):
            kwargs['completion_path'].write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                                             'worker_pid': None, 'worker_returncode': None}))

    def test_preview_preserves_outputs_receipts_and_argument_forwarding(self):
        # Literal expectations detect dropped arguments and incorrect alias
        # expansion without asking the same parser to validate its own output.
        cases = [(['--dry-run'], ['--dry-run']), (['-m'], ['-m']),
                 (['--m'], ['--dry-run']), (['-qm'], ['-q', '-m']),
                 (['--dry'], ['--dry-run']), (['--task-graph'], ['--task-graph']),
                 (['-task-graph'], ['--task-graph']), (['--task-g'], ['--task-graph']),
                 (['--help'], ['--help']), (['-h'], ['-h']), (['-?'], ['-?']),
                 (['--version'], ['--version']), (['-v'], ['-v']),
                 (['--status'], ['--status']), (['--stop'], ['--stop']),
                 (['-qUm'], ['-q', '-U', '-m']),
                 (['--stacktrace', '--dry-run', '-Pvalue=literal value'],
                  ['--stacktrace', '--dry-run', '-Pvalue=literal value']),
                 (['', '-m'], ['', '-m']),
                 (['--dry-run', '-Pvalue=literal!bang'], ['--dry-run', '-Pvalue=literal!bang']),
                 (['-qPvalue=--dry-run', '-m'], ['-q', '-Pvalue=--dry-run', '-m'])]
        for arguments, expected in cases:
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                state = root / local_build.STATE_NAME
                state.mkdir()
                previous = state / 'last-validated.json'
                previous.write_bytes(b'previous receipt')
                calls = []
                def preview(*values, **kwargs):
                    calls.append(values)
                    self.receipt_only(*values, **kwargs)
                with patch.object(local_build, 'run_step', side_effect=preview):
                    self.assertEqual(local_build.execute(root, arguments, validate=True), 0)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
                self.assertEqual((root / 'build/reports/verification/mod-jar.txt').read_bytes(), b'previous')
                self.assertEqual(previous.read_bytes(), b'previous receipt')
                self.assertFalse((state / 'latest-attempt.json').exists())
                self.assertEqual(calls[-1][0][-len(expected)-1:-1], expected)
                self.assertEqual(calls[-1][0][-1], '--no-daemon')
                self.assertEqual(len(calls), 2)
        for arguments in (['-Ppreview=--dry-run'], ['--dry-run-extra'], ['--', '--dry-run']):
            self.assertFalse(local_build.is_preview(arguments))

    def test_daemon_controls_finish_without_a_new_jar(self):
        for arguments in (['--status'], ['--stop'], ['--status', '--offline']):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, arguments), 0)
                if arguments == ['--stop']:
                    journal = root / local_build.STATE_NAME / 'daemon-control/latest-preview.json'
                    self.assertEqual(json.loads(journal.read_text())['status'], 'preview-completed')
                else:
                    self.assertEqual(self.state(root, 'latest-preview.json')['status'], 'preview-completed')
                self.assertFalse((root / 'build').exists())
                self.assertFalse((root / local_build.STATE_NAME / 'latest-attempt.json').exists())

    def test_daemon_and_preview_profile_refusals_precede_build_state_changes(self):
        for arguments in (['--daemon'], ['--daemon', '--no-daemon'], ['-daemon', '--help'],
                          ['--foreground'], ['--foreground', '--no-daemon'],
                          ['-foreground', '--help'], ['--foreground', '--status'],
                          ['--profile', '--dry-run'], ['--status', '--profile']):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(ValueError):
                        local_build.execute(root, arguments, validate=True)
                    run.assert_not_called()
                self.assertFalse((root / local_build.STATE_NAME).exists())
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_ordinary_build_forwards_normalized_options_and_enforces_no_daemon(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            arguments = ['-qPmessage=hello', '-project-cache-dir=cache', '-sw',
                         '-Dorg.gradle.daemon=true', '--profile']
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as run:
                self.assertEqual(local_build.execute(root, arguments), 0)
            command = run.call_args_list[-1].args[0]
            self.assertEqual(command[-10:], ['-q', '-Pmessage=hello', '--project-cache-dir=cache',
                                            '-s', '-w', '-Dorg.gradle.daemon=true', '--profile',
                                            '--no-daemon', '--project-dir', str(root)])

    def test_preview_preflight_failure_does_not_invalidate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            with patch.object(local_build, 'run_step', side_effect=subprocess.CalledProcessError(9, ['preflight'])):
                with self.assertRaises(subprocess.CalledProcessError):
                    local_build.execute(root, ['--dry-run'])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertEqual((root / 'build/reports/verification/mod-jar.txt').read_bytes(), b'previous')

    def test_real_preflight_refusal_retains_previous_pair_before_running(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            def refuse(command, directory, environment, **kwargs):
                self.assertTrue((root / 'build').is_dir())
                recovery = list((root / local_build.STATE_NAME / 'recovery').iterdir())[0]
                self.assertFalse((recovery / 'previous-build').exists())
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
                self.assertEqual((root / 'build/reports/verification/mod-jar.txt').read_bytes(), b'previous')
                kwargs['completion_path'].write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                                                 'worker_pid': None, 'worker_returncode': None}))
                raise subprocess.CalledProcessError(5, command)
            with patch.object(local_build, 'run_step', side_effect=refuse) as called:
                with self.assertRaises(subprocess.CalledProcessError):
                    local_build.execute(root, [])
                self.assertEqual(called.call_count, 1)
            self.assertEqual(self.state(root)['status'], 'failed')
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_rename_refusal_preserves_entire_previous_pair(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            retained = local_build.raw_output_move._retained_source_move
            entered = []
            @contextlib.contextmanager
            def locked(source, destination, *identities):
                with retained(source, destination, *identities) as rename:
                    def fail():
                        entered.append(True)
                        raise PermissionError('locked old artifact')
                    yield fail if destination.name == 'previous-build' else rename
            with patch.object(local_build.raw_output_move, '_retained_source_move', new=locked), \
                 patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                with self.assertRaisesRegex(PermissionError, 'locked old artifact'):
                    local_build.execute(root, [])
                self.assertEqual(run.call_count, 1)
                self.assertEqual(self.command_name(run.call_args.args[0]), 'verify_gradle_wrapper.py')
            self.assertEqual(entered, [True])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertEqual((root / 'build/reports/verification/mod-jar.txt').read_bytes(), b'previous')
            self.assertEqual(self.state(root)['status'], 'failed')

    def test_checkout_lock_rejects_second_invocation_before_output_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            with local_build.checkout_lock(root / local_build.STATE_NAME), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(RuntimeError, 'another local build'):
                    local_build.execute(root, [])
                run.assert_not_called()
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertFalse((root / local_build.STATE_NAME / 'latest-attempt.json').exists())
            # Closing the OS lock permits a subsequent attempt, without deleting a stale lock file.
            with local_build.checkout_lock(root / local_build.STATE_NAME):
                pass

    def test_success_publishes_source_and_jar_hash_bound_bundle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'README.md').write_text('source')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as run:
                self.assertEqual(local_build.execute(root, ['--offline'], validate=True), 0)
                names = [self.command_name(call.args[0]) for call in run.call_args_list]
                self.assertEqual(names, ['verify_gradle_wrapper.py', 'verify_dependency_snapshot_source.py',
                                         'gradle', 'unittest',
                                         'provision_mixin_fixtures.py', 'run_mixin_fixture_matrix.py',
                                         'verify_mixin_handler_return.py', 'verify_mixin_registration.py',
                                         'verify_packaged_bytecode.py', 'verify_supported_apis.py'])
                preflight, gradle, tests = run.call_args_list[1:4]
                self.assertEqual(preflight.args[0][2:], ['--preflight-artifact-write-exclusion'])
                self.assertEqual(preflight.args[1:], gradle.args[1:])
                self.assertEqual(preflight.args[1:], tests.args[1:])
                self.assertNotEqual(preflight.args[1], root)
            latest = self.state(root, 'last-validated.json')
            bundle = root / latest['bundle']
            receipt_bytes = (bundle / 'receipt.json').read_bytes()
            self.assertEqual(hashlib.sha256(receipt_bytes).hexdigest(), latest['receipt_sha256'])
            receipt = json.loads(receipt_bytes)
            self.assertEqual(receipt['source'], local_build.source_identity(root))
            self.assertEqual(receipt['files_sha256']['files/libs/mod.jar'], hashlib.sha256(b'candidate').hexdigest())
            self.assertFalse(receipt['release_authorized'])
            self.assertFalse(receipt['security_or_game_acceptance'])
            self.assertTrue(receipt['validated_at_utc'].endswith('Z'))
            self.assertEqual(self.state(root)['status'], 'validated')

    def test_each_failed_gate_withdraws_candidate_without_replacing_last_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'README.md').write_text('source')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                local_build.execute(root, [], validate=True)
            previous = (root / local_build.STATE_NAME / 'last-validated.json').read_bytes()
            old_bundle = root / json.loads(previous)['bundle']
            old_receipt = (old_bundle / 'receipt.json').read_bytes()
            # Promotion is optional after the committed bundle is published.
            # Seed only after setup, with bytes distinct from every candidate.
            self.outputs(root, b'independent live output')
            for failed_command in local_build.validation_commands(root):
                with self.subTest(command=failed_command), \
                     patch.object(local_build, 'run_step', side_effect=self.fake_step(root, fail=lambda c: self.command_name(c) == self.command_name(failed_command))):
                    with self.assertRaises(subprocess.CalledProcessError):
                        local_build.execute(root, [], validate=True)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent live output')
                attempt = self.state(root)
                self.assertEqual(attempt['status'], 'failed')
                rejected = root / attempt['recovery_directory'] / 'rejected-build/libs/mod.jar'
                self.assertEqual(rejected.read_bytes(), b'candidate')
                self.assertEqual((root / local_build.STATE_NAME / 'last-validated.json').read_bytes(), previous)
                self.assertEqual((old_bundle / 'receipt.json').read_bytes(), old_receipt)

    def test_source_or_jar_changes_refuse_publication(self):
        for change in ('source', 'jar'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                source = root / 'README.md'
                source.write_text('source')
                def mutate(command):
                    if any(str(value).endswith('verify_supported_apis.py') for value in command):
                        (source if change == 'source' else Path(command[1]).parents[1] / 'build/libs/mod.jar').write_bytes(b'changed')
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root, mutate=mutate)):
                    with self.assertRaisesRegex(RuntimeError, 'changed during local validation'):
                        local_build.execute(root, [], validate=True)
                self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_ordinary_build_never_publishes_a_validation_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                local_build.execute(root, [], validate=False)
            self.assertEqual(self.state(root)['status'], 'candidate-built')
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())
            self.assertTrue((root / 'build/libs/mod.jar').is_file())

    def test_environment_excludes_credentials_and_ambient_java_options(self):
        forbidden = ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN',
                     'GITHUB_API_TOKEN', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS',
                     'JDK_JAVA_OPTIONS', 'JDK_JAVAC_OPTIONS', 'CLASSPATH')
        with patch.dict(os.environ, {name: 'synthetic' for name in forbidden}):
            environment = local_build.child_environment()
            self.assertTrue(all(name not in environment for name in forbidden))

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux interpreter loader directories')
    def test_child_environment_anchors_loader_paths_to_the_actual_caller_directory(self):
        caller = '/fixture-caller'
        value = 'relative/lib::/opt/absolute/lib;$ORIGIN/lib:$LIB/${PLATFORM}'
        with patch.dict(os.environ, {'LD_LIBRARY_PATH': value, 'GITHUB_TOKEN': 'synthetic'}), \
             patch.object(local_build.os, 'getcwd', return_value=caller):
            environment = local_build.child_environment()
        self.assertEqual(environment['LD_LIBRARY_PATH'],
                         caller + '/relative/lib:' + caller + ':/opt/absolute/lib;$ORIGIN/lib:' +
                         caller + '/$LIB/${PLATFORM}')
        self.assertNotIn('GITHUB_TOKEN', environment)

    def test_repeated_cancellation_during_private_withdrawal_preserves_failed_status(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            real_move = local_build.move_build
            def move(directory, destination, **kwargs):
                if destination.name == 'rejected-build':
                    signal.raise_signal(signal.SIGTERM)
                    signal.raise_signal(signal.SIGTERM)
                return real_move(directory, destination, **kwargs)
            def step(command, directory, environment, check_cancellation, **kwargs):
                kwargs['completion_path'].write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                                                 'worker_pid': 1234, 'worker_returncode': 1}))
                if self.is_gradle(command):
                    self.outputs(directory, b'cancelled candidate')
                    signal.raise_signal(signal.SIGTERM)
                    check_cancellation()
            previous = signal.getsignal(signal.SIGTERM)
            with patch.object(local_build, 'ROOT', root), \
                 patch.object(local_build, 'move_build', side_effect=move), \
                 patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.main(['--validate']), 1)
            self.assertEqual(signal.getsignal(signal.SIGTERM), previous)
            attempt = self.state(root)
            self.assertEqual(attempt['status'], 'failed')
            recovery = root / attempt['recovery_directory']
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertFalse((recovery / 'previous-build').exists())
            self.assertEqual((recovery / 'rejected-build/libs/mod.jar').read_bytes(), b'cancelled candidate')
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_failed_withdrawal_is_reported_without_forging_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            real_move = local_build.move_build
            def move(directory, destination, **kwargs):
                if destination.name == 'rejected-build':
                    raise PermissionError('locked rejected artifact')
                return real_move(directory, destination, **kwargs)
            with patch.object(local_build, 'move_build', side_effect=move), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root, fail=lambda c: '-m' in c)):
                with self.assertRaises(subprocess.CalledProcessError):
                    local_build.execute(root, [], validate=True)
            self.assertEqual(self.state(root)['status'], 'failed')
            self.assertEqual(self.state(root)['withdrawal_error'], 'candidate output could not be moved')
            self.assertTrue((root / self.state(root)['source_snapshot'] / 'build/libs/mod.jar').is_file())
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def interrupted_candidate_capture(self, root):
        (root / 'README.md').write_text('captured input', encoding='utf-8')
        original = local_build.atomic_json
        def busy(path, value):
            if path.name == 'latest-attempt.json' and 'source_manifest_sha256' in value:
                raise local_build.JournalLockTimeout('synthetic capture publication timeout')
            return original(path, value)
        with patch.object(local_build, 'atomic_json', side_effect=busy), \
             patch.object(local_build, 'run_step') as run:
            with self.assertRaises(local_build.JournalLockTimeout):
                local_build.execute(root, [], candidate=True)
            run.assert_not_called()
        state = root / local_build.STATE_NAME
        public = self.state(root)
        recovery = state / 'recovery' / public['id'] / 'attempt.json'
        return state, public, recovery

    def test_candidate_capture_failure_preserves_the_original_unadmitted_witness(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state, public, recovery = self.interrupted_candidate_capture(root)
            captured = json.loads(recovery.read_text(encoding='utf-8'))
            self.assertEqual(public['status'], 'running')
            self.assertNotIn('source_manifest_sha256', public)
            self.assertEqual(captured['status'], 'running')
            self.assertNotIn('active_step', captured)
            self.assertNotIn('build_step', captured['raw_output_transition'])
            self.assertEqual(captured['journal_predecessor_sha256'], local_build.attempt_record_digest(public))
            workspace = state / 'work' / public['id']
            self.assertEqual((workspace / 'README.md').read_text(encoding='utf-8'), 'captured input')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], candidate=True), 0)
            self.assertEqual(self.state(root)['status'], 'candidate-built')
            self.assertFalse((root / 'build').exists())

    def test_capture_replay_settles_the_source_before_a_terminal_write(self):
        for terminal in ('running', 'failed', 'interrupted'):
            with self.subTest(terminal=terminal), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                state, public, recovery = self.interrupted_candidate_capture(root)
                captured = json.loads(recovery.read_text(encoding='utf-8'))
                if terminal != 'running':
                    captured.update(status=terminal, finished_at_utc='2026-12-08T00:00:00Z',
                                    recovery_directory=local_build.STATE_NAME + '/recovery/' + public['id'],
                                    retained_matrix_diagnostics=[])
                    if terminal == 'failed':
                        captured['error'] = 'JournalLockTimeout: local build did not complete'
                    local_build.atomic_json(recovery, captured)
                original_public = (state / 'latest-attempt.json').read_bytes()
                original_recovery = recovery.read_bytes()
                original = local_build.atomic_json
                def busy(path, value):
                    if path.name == 'latest-attempt.json':
                        raise local_build.JournalLockTimeout('synthetic replay publication timeout')
                    return original(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=busy), \
                     patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.JournalLockTimeout):
                        local_build.reconcile_previous(root, state)
                    run.assert_not_called()
                self.assertEqual((state / 'latest-attempt.json').read_bytes(), original_public)
                self.assertEqual(recovery.read_bytes(), original_recovery)
                local_build.reconcile_previous(root, state)
                settled = self.state(root)
                self.assertEqual(settled['source_manifest_sha256'], captured['source_manifest_sha256'])
                self.assertEqual(settled, json.loads(recovery.read_text(encoding='utf-8')))
                self.assertIn(settled['status'], ('failed', 'interrupted'))

    def test_capture_replay_refuses_changed_witness_source_or_admission(self):
        for fault in ('predecessor', 'source', 'step', 'unrelated'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                state, public, recovery = self.interrupted_candidate_capture(root)
                captured = json.loads(recovery.read_text(encoding='utf-8'))
                if fault == 'predecessor':
                    captured['journal_predecessor_sha256'] = '0' * 64
                elif fault == 'source':
                    (state / 'work' / public['id'] / 'README.md').write_text('changed source', encoding='utf-8')
                elif fault == 'step':
                    captured['raw_output_transition']['build_step'] = {'completion_relative': 'missing.json'}
                else:
                    captured['gradle_arguments'] = ['--offline']
                local_build.atomic_json(recovery, captured)
                before = ((state / 'latest-attempt.json').read_bytes(), recovery.read_bytes())
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.reconcile_previous(root, state)
                self.assertEqual(before, ((state / 'latest-attempt.json').read_bytes(), recovery.read_bytes()))

    def test_preflight_replay_preserves_its_recorded_decision_after_output_disappears(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            self.outputs(root, b'external output')
            state = root / local_build.STATE_NAME
            state.mkdir()
            previous = {'schema': 2, 'id': '8' * 32, 'status': 'interrupted', 'validate': False,
                        'raw_output_transition': {'state': 'migration-preflight'}}
            recovery = local_build.initialize_recovery(state, previous)
            local_build.atomic_json(state / 'latest-attempt.json', previous)
            settled = dict(previous, previous_build_retained=False,
                           raw_output_transition={'state': 'complete', 'reconciled_no_worker': True,
                                                  'migration_not_started': True})
            pending = dict(settled, journal_update_pending=True,
                           journal_predecessor_sha256=local_build.attempt_record_digest(previous))
            local_build.atomic_json(recovery / 'attempt.json', pending)
            (root / 'build').rename(root / 'producer-output')
            self.assertTrue(local_build.completed_absent_output_successor(state, previous, pending))
            local_build.reconcile_previous(root, state)
            self.assertTrue(self.state(root)['public_output_must_remain_absent'])
            self.assertEqual((root / 'producer-output/libs/mod.jar').read_bytes(), b'external output')
            self.assertEqual(self.state(root), json.loads((recovery / 'attempt.json').read_text()))
            # An earlier positive absence restriction still refuses a new
            # tree. Current absence cannot rewrite that recorded decision.
            restricted = dict(pending, public_output_must_remain_absent=True)
            self.outputs(root, b'new external output')
            self.assertFalse(local_build.completed_absent_output_successor(state, previous, restricted))

    def test_handled_no_worker_cancellation_is_settled_without_public_retry_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            def cancelled(command, directory, environment, **kwargs):
                self.receipt_only(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    raise InterruptedError('synthetic no-worker cancellation')
            with patch.object(local_build, 'run_step', side_effect=cancelled):
                with self.assertRaises(InterruptedError):
                    local_build.execute(root, [])
            attempt = self.state(root)
            self.assertTrue(attempt['raw_output_transition']['reconciled_no_worker'])
            self.assertTrue(attempt['public_output_must_remain_absent'])
            self.assertNotIn('active_step', attempt)
            state = root / local_build.STATE_NAME
            self.assertEqual(attempt, local_build.recorded_recovery_attempt(state, attempt))
            proof = local_build.completed_step(state, {'id': attempt['id'],
                'active_step': attempt['raw_output_transition']['build_step']})
            self.assertIsNone(proof['worker_pid'])
            self.assertIsNone(proof['worker_returncode'])
            with patch.object(local_build.raw_output_move, 'require_certified_namespace_move',
                              side_effect=local_build.raw_output_move.OutputMoveRefusal('unsupported')), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.RawOutputCapabilityRefusal):
                    local_build.execute(root, [])
                run.assert_not_called()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], candidate=True), 0)
                self.assertEqual(local_build.execute(root, [], validate=True), 0)

    def test_recovered_build_never_cleans_competing_public_output_after_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            def cancelled(command, directory, environment, **kwargs):
                self.receipt_only(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    raise InterruptedError('synthetic no-worker cancellation')
            with patch.object(local_build, 'run_step', side_effect=cancelled):
                with self.assertRaises(InterruptedError):
                    local_build.execute(root, [])
            original = local_build.atomic_json
            competing = []
            def create_competing_output(path, value):
                if (path.name == 'latest-attempt.json' and value.get('active_step')
                        and value.get('raw_output_transition', {}).get('build_step') == value['active_step']
                        and not competing):
                    self.outputs(root, b'independent producer output')
                    competing.append(True)
                return original(path, value)
            calls = []
            synthetic = self.fake_step(root)
            def private_step(command, directory, environment, **kwargs):
                if self.is_gradle(command):
                    calls.append(directory)
                    self.assertNotEqual(directory, root)
                return synthetic(command, directory, environment, **kwargs)
            with patch.object(local_build, 'atomic_json', side_effect=create_competing_output), \
                 patch.object(local_build, 'run_step', side_effect=private_step):
                with self.assertRaises(local_build.RawOutputRefusal):
                    local_build.execute(root, [])
            self.assertEqual(competing, [True])
            self.assertEqual(len(calls), 1)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent producer output')

    @unittest.skipIf(os.name == 'nt', 'A literal backslash is a native POSIX filename')
    def test_private_candidate_uses_the_same_native_tracked_path_contract_on_replay(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            name = 'notes\\old.txt'
            (root / name).write_text('native tracked source', encoding='utf-8')
            environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
            environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
            subprocess.run(['git', 'init', '--quiet', str(root)], env=environment, check=True)
            (root / '.git/info/exclude').write_text('*.txt\n', encoding='ascii')
            subprocess.run(['git', '-C', str(root), 'add', '--force', '--', name],
                           env=environment, check=True)
            tracked = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z'],
                                              env=environment)
            self.assertEqual(tracked, name.encode('utf-8') + b'\0')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], candidate=True), 0)
                attempt = self.state(root)
                self.assertEqual(attempt['candidate_tracked_source'], [name])
                self.assertTrue(local_build.private_candidate_mode(attempt))
                self.assertEqual(local_build.execute(root, [], candidate=True), 0)

    def test_unrepresentable_candidate_paths_refuse_before_replacing_the_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            policy = local_build.cache_policy(root, [], local_build.child_environment())
            policy['tracked_source'] = ['parent/../source.txt']
            with patch.object(local_build, 'cache_policy', return_value=policy), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(ValueError, 'native path contract'):
                    local_build.execute(root, [], candidate=True)
                run.assert_not_called()
            self.assertFalse((root / local_build.STATE_NAME / 'latest-attempt.json').exists())

    def test_private_candidate_cancellation_keeps_its_mode_recoverable(self):
        for boundary in ('before-build-admission', 'after-build-admission'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                (root / 'README.md').write_text('captured input', encoding='utf-8')
                wrapper_finished = []
                def cancelled(command, directory, environment, **kwargs):
                    self.receipt_only(command, directory, environment, **kwargs)
                    if self.is_gradle(command):
                        raise InterruptedError('synthetic unstarted private worker')
                    wrapper_finished.append(True)
                def cancel_before_build():
                    if boundary == 'before-build-admission' and wrapper_finished:
                        raise InterruptedError('synthetic cancellation before private build admission')
                with patch.object(local_build, 'run_step', side_effect=cancelled):
                    with self.assertRaises(InterruptedError):
                        local_build.execute(root, [], candidate=True, check_cancellation=cancel_before_build)
                attempt = self.state(root)
                self.assertEqual(attempt['status'], 'failed')
                self.assertNotIn('active_step', attempt)
                self.assertNotIn('reconciled_no_worker', attempt['raw_output_transition'])
                self.assertEqual('build_step' in attempt['raw_output_transition'],
                                 boundary == 'after-build-admission')
                self.assertTrue(local_build.private_candidate_mode(attempt))
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], candidate=True), 0)
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)

    def test_empty_diagnostic_inventory_after_capture_failure_does_not_block_admission(self):
        for retry in ('validation', 'preview'):
            with self.subTest(retry=retry), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                (root / 'README.md').write_text('captured input', encoding='utf-8')
                original = local_build.capture_sources
                def interrupted_capture(*arguments):
                    original(*arguments)
                    raise InterruptedError('synthetic interruption after copying source')
                with patch.object(local_build, 'capture_sources', side_effect=interrupted_capture), \
                     patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(InterruptedError):
                        local_build.execute(root, [], validate=True)
                    run.assert_not_called()
                attempt = self.state(root)
                self.assertEqual(attempt['retained_matrix_diagnostics'], [])
                self.assertNotIn('source_snapshot', attempt)
                self.assertNotIn('active_step', attempt)
                with patch.object(local_build, 'run_step', side_effect=(
                        self.fake_step(root) if retry == 'validation' else self.receipt_only)):
                    self.assertEqual(local_build.execute(root, [] if retry == 'validation' else ['--dry-run'],
                                                         validate=retry == 'validation'), 0)


if __name__ == '__main__':
    unittest.main()
