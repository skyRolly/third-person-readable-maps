import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import traceback
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import local_build
import test_local_build as helpers


def diagnostic_bytes(message):
    return (json.dumps({'schema': 1, 'messages': [{'stream': 'stderr', 'message': message}]},
                       ensure_ascii=True) + '\n').encode('ascii')


def diagnostic_export_temporary_directory():
    return local_build.verify_dependency_snapshot_source.glob_safe_temporary_directory(
        prefix='tprm-local-diagnostics-')


ADMISSION_PROCESS_CONTROL = r'''import json, os, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import local_build
root, exchange, mode = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
sys.path.insert(0, str(Path(sys.argv[1]).parent / 'tests'))
from output_move_fixtures import enable_synthetic_output_moves
_synthetic_move_fixture = enable_synthetic_output_moves()
local_build.require_supported_host = lambda: None
calls, births = [], []
def wait_at(phase):
    local_build.atomic_json(exchange / (mode + '.ready.json'),
                            {'phase': phase, 'calls': len(calls), 'births': list(births)})
    deadline = time.monotonic() + 60
    while not (exchange / (mode + '.release')).exists():
        if time.monotonic() >= deadline:
            raise TimeoutError('admission control barrier expired')
        time.sleep(0.01)
if mode == 'stop-reading':
    original_read = Path.read_text
    held_read = []
    def read_journal(path, *args, **kwargs):
        if path == root / local_build.STATE_NAME / 'latest-attempt.json' and not held_read:
            held_read.append(True)
            with path.open('r', encoding=kwargs.get('encoding', 'utf-8')) as stream:
                wait_at('reading-completed-step-with-open-handle')
                return stream.read()
        return original_read(path, *args, **kwargs)
    Path.read_text = read_journal
if mode == 'ordinary-completing':
    completion_write = False
    if os.name == 'nt':
        import msvcrt
        native_lock = msvcrt.locking
        def observe_lock(descriptor, operation, count):
            try:
                return native_lock(descriptor, operation, count)
            except OSError:
                if completion_write and operation == msvcrt.LK_NBLCK:
                    (exchange / 'completion-lock-contended').write_bytes(b'contended')
                raise
        msvcrt.locking = observe_lock
    else:
        import fcntl
        native_lock = fcntl.flock
        def observe_lock(descriptor, operation):
            try:
                return native_lock(descriptor, operation)
            except OSError:
                if completion_write and operation == fcntl.LOCK_EX | fcntl.LOCK_NB:
                    (exchange / 'completion-lock-contended').write_bytes(b'contended')
                raise
        fcntl.flock = observe_lock
    original_write = local_build.atomic_json
    def write_journal(path, value):
        global completion_write
        if (path == root / local_build.STATE_NAME / 'latest-attempt.json'
                and 'build_step' in value.get('raw_output_transition', {})
                and 'active_step' not in value):
            completion_write = True
        return original_write(path, value)
    local_build.atomic_json = write_journal
def gradle_command(directory, arguments, environment):
    if mode == 'ordinary-gap':
        wait_at('after-wrapper-before-later-admission')
    return ['fixture-gradle', *arguments]
local_build.gradle_command = gradle_command
def run_step(command, directory, environment, **kwargs):
    calls.append(list(command))
    if len(calls) == 1 and mode in ('ordinary-pending', 'stop-held'):
        wait_at('admitted-before-worker-creation')
    with subprocess.Popen([sys.executable, '-I', '-S', '-c', 'pass'], cwd=root,
                          env=local_build.child_environment(), stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as worker:
        try:
            worker.wait(timeout=30)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait(timeout=10)
            raise
        births.append(worker.pid)
        if command[0] == 'fixture-gradle' and '--stop' not in command:
            jar = root / 'build/libs/mod.jar'
            jar.parent.mkdir(parents=True, exist_ok=True)
            jar.write_bytes(b'current ordinary candidate')
        local_build.write_cleanup_receipt(kwargs['completion_path'], worker.pid, worker.returncode)
        if mode == 'ordinary-completing' and command[0] == 'fixture-gradle':
            wait_at('completed-worker-before-final-journal')
        if worker.returncode != 0:
            raise subprocess.CalledProcessError(worker.returncode, ['admission-control-worker'])
local_build.run_step = run_step
result = {'mode': mode}
try:
    arguments = ['--stop'] if mode.startswith('stop-') else []
    code = local_build.execute(root, arguments)
    result.update(outcome='completed', exit_code=code)
except (local_build.RecoveryRequired, RuntimeError) as error:
    code = 23
    result.update(outcome='refused', exit_code=code, error_type=type(error).__name__, message=str(error))
finally:
    result.update(calls=calls, births=births)
    local_build.atomic_json(exchange / (mode + '.result.json'), result)
sys.exit(code)
'''


class LocalBuildIntegrityTests(unittest.TestCase):
    def setUp(self):
        helpers.LocalBuildTests.setUp(self)
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop('MATRIX_DIAGNOSTICS_EXPORT_PARENT', None)
        os.environ.pop('GITHUB_OUTPUT', None)
    outputs = helpers.LocalBuildTests.outputs
    state = helpers.LocalBuildTests.state
    is_gradle = helpers.LocalBuildTests.is_gradle
    command_name = helpers.LocalBuildTests.command_name
    fake_step = helpers.LocalBuildTests.fake_step
    receipt_only = helpers.LocalBuildTests.receipt_only

    def admission_process(self, root, exchange, mode):
        return subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', ADMISSION_PROCESS_CONTROL,
                                 str(ROOT / 'scripts'), str(root), str(exchange), mode],
                                env=local_build.child_environment(), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def wait_for_admission_barrier(self, process, exchange, mode):
        path = exchange / (mode + '.ready.json')
        deadline = time.monotonic() + 45
        while not path.is_file():
            if process.poll() is not None:
                stdout, stderr = process.communicate()
                self.fail('admission control exited before its barrier: ' +
                          repr((process.returncode, stdout, stderr)))
            if time.monotonic() >= deadline:
                self.fail('admission control did not reach its bounded barrier')
            time.sleep(0.01)
        return json.loads(path.read_text(encoding='utf-8'))

    def finish_admission_processes(self, exchange, processes):
        for mode in ('ordinary-pending', 'ordinary-gap', 'ordinary-completing',
                     'stop-held', 'stop-once', 'stop-reading'):
            (exchange / (mode + '.release')).write_bytes(b'release')
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
            finally:
                if process.stdout is not None:
                    process.stdout.close()
                if process.stderr is not None:
                    process.stderr.close()

    def communicate_bounded(self, process, timeout):
        try:
            return process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=10)
            raise

    def test_admitted_step_before_worker_creation_refuses_a_concurrent_stop(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            root, exchange = base / 'checkout', base / 'exchange'
            root.mkdir()
            exchange.mkdir()
            self.outputs(root)
            processes = []
            try:
                ordinary = self.admission_process(root, exchange, 'ordinary-pending')
                processes.append(ordinary)
                ready = self.wait_for_admission_barrier(ordinary, exchange, 'ordinary-pending')
                self.assertEqual((ready['calls'], ready['births']), (1, []))
                state = root / local_build.STATE_NAME
                journal = state / 'latest-attempt.json'
                retained = journal.read_bytes()
                self.assertIn('active_step', json.loads(retained))
                # The runtime does not hold the control lock. Its durable
                # admission reference, before any worker birth, fences stop.
                with local_build.checkout_lock(state / 'daemon-control'):
                    pass
                stop = self.admission_process(root, exchange, 'stop-once')
                processes.append(stop)
                stdout, stderr = stop.communicate(timeout=45)
                self.assertEqual(stop.returncode, 23, repr((stdout, stderr)))
                result = json.loads((exchange / 'stop-once.result.json').read_text())
                self.assertEqual((result['calls'], result['births']), ([], []))
                self.assertIn('stop was not started', result['message'])
                self.assertEqual(journal.read_bytes(), retained)
                self.assertFalse((state / 'daemon-control/latest-preview.json').exists())
                (exchange / 'ordinary-pending.release').write_bytes(b'release')
                stdout, stderr = ordinary.communicate(timeout=45)
                self.assertEqual(ordinary.returncode, 0, repr((stdout, stderr)))
                result = json.loads((exchange / 'ordinary-pending.result.json').read_text())
                self.assertEqual(len(result['calls']), 2)
                self.assertEqual(len(result['births']), 2)
                self.assertNotIn('active_step', self.state(root))
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'current ordinary candidate')
            finally:
                self.finish_admission_processes(exchange, processes)

    def test_stop_between_steps_prevents_later_admission_without_a_lock_cycle(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            root, exchange = base / 'checkout', base / 'exchange'
            root.mkdir()
            exchange.mkdir()
            self.outputs(root)
            processes = []
            try:
                ordinary = self.admission_process(root, exchange, 'ordinary-gap')
                processes.append(ordinary)
                ready = self.wait_for_admission_barrier(ordinary, exchange, 'ordinary-gap')
                self.assertEqual(ready['calls'], 1)
                self.assertEqual(len(ready['births']), 1)
                self.assertNotIn('active_step', self.state(root))
                # Stop can acquire its own lock while this ordinary process
                # retains the main checkout lock between completed steps.
                stop = self.admission_process(root, exchange, 'stop-held')
                processes.append(stop)
                ready = self.wait_for_admission_barrier(stop, exchange, 'stop-held')
                self.assertEqual((ready['calls'], ready['births']), (1, []))
                (exchange / 'ordinary-gap.release').write_bytes(b'release')
                stdout, stderr = ordinary.communicate(timeout=45)
                self.assertEqual(ordinary.returncode, 23, repr((stdout, stderr)))
                result = json.loads((exchange / 'ordinary-gap.result.json').read_text())
                self.assertEqual(len(result['calls']), 1)
                self.assertEqual(len(result['births']), 1)
                self.assertIn('owns this checkout', result['message'])
                attempt = self.state(root)
                self.assertNotIn('active_step', attempt)
                self.assertNotIn('build_step', attempt['raw_output_transition'])
                self.assertTrue(attempt['previous_build_restored'])
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
                self.assertIsNone(stop.poll())
                (exchange / 'stop-held.release').write_bytes(b'release')
                stdout, stderr = stop.communicate(timeout=45)
                self.assertEqual(stop.returncode, 0, repr((stdout, stderr)))
                result = json.loads((exchange / 'stop-held.result.json').read_text())
                self.assertEqual(len(result['calls']), 2)
                self.assertEqual(len(result['births']), 2)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            finally:
                self.finish_admission_processes(exchange, processes)

    def test_failed_ordinary_worker_preserves_a_later_public_producer_in_place(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            state = root / local_build.STATE_NAME
            pointer = state / 'last-validated.json'
            pointer_bytes = pointer.read_bytes()
            bundle = root / json.loads(pointer_bytes)['bundle']
            receipt_bytes = (bundle / 'receipt.json').read_bytes()
            self.outputs(root, b'old raw output')
            observations = []
            worker_program = ('from pathlib import Path; import sys; '
                              'p=Path(sys.argv[1])/"build/libs/mod.jar"; '
                              'p.parent.mkdir(parents=True); p.write_bytes(b"failed worker output"); '
                              'sys.exit(7)')
            producer_program = ('from pathlib import Path; import shutil,sys; '
                                'p=Path(sys.argv[1])/"build"; shutil.rmtree(p); '
                                '(p/"libs").mkdir(parents=True); '
                                '(p/"libs/mod.jar").write_bytes(b"independent producer output"); '
                                '(p/"producer.txt").write_bytes(b"preserve this directory")')
            def step(command, directory, environment, **kwargs):
                if not self.is_gradle(command):
                    return self.receipt_only(command, directory, environment, **kwargs)
                with subprocess.Popen([sys.executable, '-I', '-S', '-c', worker_program, str(root)],
                                      env=environment, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
                    stdout, stderr = self.communicate_bounded(worker, timeout=30)
                    self.assertEqual(worker.returncode, 7, repr((stdout, stderr)))
                    local_build.write_cleanup_receipt(kwargs['completion_path'], worker.pid, worker.returncode)
                subprocess.run([sys.executable, '-I', '-S', '-c', producer_program, str(root)],
                               env=environment, check=True, capture_output=True, timeout=30)
                observations.append((root / 'build').stat().st_ino)
                raise subprocess.CalledProcessError(7, ['failed ordinary worker'])
            with patch.object(local_build, 'run_step', side_effect=step):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    local_build.execute(root, [])
            self.assertEqual(caught.exception.returncode, 7)
            attempt = self.state(root)
            recovery = root / attempt['recovery_directory']
            self.assertEqual(attempt['status'], 'failed')
            self.assertNotIn('active_step', attempt)
            self.assertTrue((root / 'build').is_dir(), 'ordinary failure removed a later producer directory')
            self.assertTrue(attempt['raw_output_ownership_pending'])
            self.assertEqual((root / 'build').stat().st_ino, observations[0])

            self.assertEqual((root / 'build/producer.txt').read_bytes(), b'preserve this directory')
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent producer output')
            self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
            self.assertFalse((recovery / 'rejected-build').exists())
            self.assertEqual(pointer.read_bytes(), pointer_bytes)
            self.assertEqual((bundle / 'receipt.json').read_bytes(), receipt_bytes)
            journal_bytes = (state / 'latest-attempt.json').read_bytes()
            for arguments in ([], ['--help']):
                with self.subTest(arguments=arguments), \
                     patch.object(local_build, 'run_step') as run, \
                     patch.object(local_build, 'managed_history') as history:
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'ownership reconciliation'):
                        local_build.execute(root, arguments)
                    self.assertEqual(run.call_count, 0)
                    history.assert_not_called()
                self.assertEqual((state / 'latest-attempt.json').read_bytes(), journal_bytes)
                self.assertEqual((root / 'build').stat().st_ino, observations[0])
            # Process cleanup is proved, so an independent daemon stop remains
            # possible without erasing the separate output-ownership refusal.
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--stop']), 0)
            self.assertEqual((state / 'latest-attempt.json').read_bytes(), journal_bytes)
            self.assertEqual((root / 'build').stat().st_ino, observations[0])
            # The independent producer can retain its own tree elsewhere.
            # Reconciliation then needs only proved cleanup and actual absence;
            # it does not label or move that producer's retained directory.
            external = root / 'independent-retained-build'
            os.replace(root / 'build', external)
            with patch.object(local_build, 'move_build') as move, \
                 patch.object(local_build, 'restore_build_without_replacement') as restore:
                local_build.reconcile_previous(root, state)
                move.assert_not_called()
                restore.assert_not_called()
            self.assertNotIn('raw_output_ownership_pending', self.state(root))
            self.assertEqual(self.state(root)['raw_output_transition']['state'], 'complete')
            self.assertFalse((root / 'build').exists())
            self.assertEqual(external.stat().st_ino, observations[0])
            self.assertEqual((external / 'libs/mod.jar').read_bytes(), b'independent producer output')
            self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, []), 0)
            self.assertEqual((external / 'libs/mod.jar').read_bytes(), b'independent producer output')

    def test_stalled_process_fixture_is_killed_and_reaped_before_context_exit(self):
        with subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(60)'],
                              env=local_build.child_environment(), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
            with self.assertRaises(subprocess.TimeoutExpired):
                self.communicate_bounded(worker, timeout=0.1)
            self.assertIsNotNone(worker.poll())

    def test_stop_read_cannot_overlap_the_ordinary_completion_journal_replacement(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            root, exchange = base / 'checkout', base / 'exchange'
            root.mkdir()
            exchange.mkdir()
            self.outputs(root)
            processes = []
            try:
                ordinary = self.admission_process(root, exchange, 'ordinary-completing')
                processes.append(ordinary)
                ready = self.wait_for_admission_barrier(ordinary, exchange, 'ordinary-completing')
                self.assertEqual(ready['phase'], 'completed-worker-before-final-journal')
                self.assertEqual(len(ready['births']), 2)
                state = root / local_build.STATE_NAME
                journal = state / 'latest-attempt.json'
                original = journal.read_bytes()
                self.assertIn('active_step', json.loads(original))
                self.assertIsNotNone(local_build.completed_step(state, json.loads(original))['worker_pid'])
                stop = self.admission_process(root, exchange, 'stop-reading')
                processes.append(stop)
                ready = self.wait_for_admission_barrier(stop, exchange, 'stop-reading')
                self.assertEqual(ready['phase'], 'reading-completed-step-with-open-handle')
                (exchange / 'ordinary-completing.release').write_bytes(b'release')
                deadline = time.monotonic() + 10
                while not (exchange / 'completion-lock-contended').exists():
                    if ordinary.poll() is not None or time.monotonic() >= deadline:
                        self.fail('ordinary completion never observed the held journal lock')
                    time.sleep(0.01)
                # The actual nonblocking native lock call has now failed.
                # Slow fsync or scheduling without the writer lock cannot
                # satisfy this barrier, even on hosts that allow replacement.
                self.assertIsNone(ordinary.poll())
                self.assertEqual(journal.read_bytes(), original)
                (exchange / 'stop-reading.release').write_bytes(b'release')
                for process in (ordinary, stop):
                    stdout, stderr = process.communicate(timeout=45)
                    self.assertEqual(process.returncode, 0, repr((stdout, stderr)))
                self.assertEqual(self.state(root)['status'], 'candidate-built')
                self.assertNotIn('active_step', self.state(root))
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'current ordinary candidate')
                self.assertEqual(self.state(root, 'daemon-control/latest-preview.json')['status'], 'preview-completed')
            finally:
                self.finish_admission_processes(exchange, processes)

    def test_closed_preview_progress_pipe_cannot_block_the_next_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            (root / 'scripts').mkdir()
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n')
            reader, writer = os.pipe()
            os.close(reader)
            stream = os.fdopen(writer, 'w', buffering=1)
            try:
                with contextlib.redirect_stdout(stream), \
                     patch.object(local_build, 'gradle_command', return_value=[sys.executable, '-c', 'pass']):
                    with contextlib.suppress(OSError):
                        local_build.execute(root, ['--help'])
            finally:
                with contextlib.suppress(OSError):
                    stream.close()
            attempt = self.state(root, 'latest-preview.json')
            self.assertNotIn('active_step', attempt)
            self.assertNotEqual(attempt['status'], 'cleanup-unresolved')
            receipts = [path for path in (root / local_build.STATE_NAME / 'preview-recovery' / attempt['id']).glob('step-*.json')
                        if not path.name.endswith('.process.json')]
            self.assertEqual(len(receipts), 2)
            self.assertTrue(all(json.loads(path.read_text())['status'] == 'stopped-and-reaped' for path in receipts))
            if sys.platform.startswith('linux'):
                for receipt in receipts:
                    process_only = json.loads(receipt.with_name(receipt.name + '.process.json').read_text())
                    final = json.loads(receipt.read_text())
                    self.assertEqual(process_only['status'], 'processes-stopped-and-reaped')
                    self.assertEqual((process_only['worker_pid'], process_only['worker_returncode']),
                                     (final['worker_pid'], final['worker_returncode']))
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, []), 0)

    def test_windows_pipe_write_error_cannot_strand_an_active_step(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'scripts').mkdir()
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n')
            with patch.object(local_build, 'print', side_effect=OSError(errno.EINVAL, 'closed Windows pipe'),
                              create=True), \
                 patch.object(local_build, 'gradle_command', return_value=[sys.executable, '-c', 'pass']):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            attempt = self.state(root, 'latest-preview.json')
            self.assertEqual(attempt['status'], 'preview-completed')
            self.assertNotIn('active_step', attempt)
            receipts = [path for path in (root / local_build.STATE_NAME / 'preview-recovery' / attempt['id']).glob('step-*.json')
                        if not path.name.endswith('.process.json')]
            self.assertEqual(len(receipts), 2)
            self.assertTrue(all(json.loads(path.read_text())['status'] == 'stopped-and-reaped' for path in receipts))
            if sys.platform.startswith('linux'):
                for receipt in receipts:
                    process_only = json.loads(receipt.with_name(receipt.name + '.process.json').read_text())
                    final = json.loads(receipt.read_text())
                    self.assertEqual(process_only['status'], 'processes-stopped-and-reaped')
                    self.assertEqual((process_only['worker_pid'], process_only['worker_returncode']),
                                     (final['worker_pid'], final['worker_returncode']))
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, []), 0)

    def test_newly_tracked_generated_input_prevents_publication(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'README.md').write_text('source')
            environment = {key: value for key, value in local_build.child_environment().items()
                           if not key.upper().startswith('GIT_')}
            subprocess.run(['git', 'init', '-q', str(root)], env=environment, check=True, capture_output=True)
            subprocess.run(['git', '-C', str(root), 'add', 'README.md'],
                           env=environment, check=True, capture_output=True)
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'unittest':
                    path = root / 'run/build-input.txt'
                    path.parent.mkdir()
                    path.write_text('new tracked source input')
                    clean = {key: value for key, value in environment.items() if not key.upper().startswith('GIT_')}
                    subprocess.run(['git', '-C', str(root), 'add', '-f', 'run/build-input.txt'],
                                   env=clean, check=True, capture_output=True)
            with patch.object(local_build, 'run_step', side_effect=step):
                with self.assertRaisesRegex(RuntimeError, 'source changed during local validation'):
                    local_build.execute(root, [], validate=True)
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_partial_retirement_of_preview_recovery_and_bundle_is_restartable(self):
        for category, metadata_name in (('preview-recovery', 'attempt.json'),
                                        ('recovery', 'attempt.json'), ('validated', 'receipt.json')):
            with self.subTest(category=category), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                for index in range(5):
                    identity = str(index) * 32
                    directory = state / category / identity
                    directory.mkdir(parents=True)
                    metadata = directory / metadata_name
                    metadata.write_text(json.dumps({'id': identity, 'status': 'failed',
                                                    'preview': category == 'preview-recovery'}))
                    (directory / 'payload').write_text('retained bytes')
                    os.utime(metadata, (index + 1, index + 1))
                def interrupted(directory):
                    self.assertTrue(directory.name.startswith('pruned-'))
                    (directory / metadata_name).unlink()
                    raise OSError('synthetic interrupted history deletion')
                with patch.object(local_build, 'remove_tree', side_effect=interrupted):
                    with self.assertRaisesRegex(OSError, 'interrupted history'):
                        if category == 'preview-recovery':
                            local_build.prune_preview_history(state, '3' * 32)
                        else:
                            local_build.managed_history(state)
                self.assertTrue(all((path / metadata_name).is_file() for path in (state / category).iterdir()))
                self.assertEqual(len(list(state.glob('pruned-*.tmp'))), 1)
                local_build.reclaim_staging(state)
                remaining = {path.name for path in (state / category).iterdir()}
                with patch.object(local_build, 'remove_tree', wraps=local_build.remove_tree) as remove:
                    if category == 'preview-recovery':
                        local_build.prune_preview_history(state, '3' * 32)
                    else:
                        local_build.managed_history(state)
                    self.assertGreater(remove.call_count, 0)
                self.assertLess(len(list((state / category).iterdir())), len(remaining))
                self.assertFalse(list(state.glob('pruned-*.tmp')))

    def test_final_source_scan_rejects_a_git_index_change_during_hashing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'README.md').write_text('source')
            generated = root / 'run/build-input.txt'
            generated.parent.mkdir()
            generated.write_text('unchanged bytes newly staged during the final scan')
            environment = {key: value for key, value in local_build.child_environment().items()
                           if not key.upper().startswith('GIT_')}
            subprocess.run(['git', 'init', '-q', str(root)], env=environment, check=True, capture_output=True)
            subprocess.run(['git', '-C', str(root), 'add', 'README.md'],
                           env=environment, check=True, capture_output=True)
            scan = local_build.source_identity
            entered = []
            def stage_during_scan(directory, *args, **kwargs):
                if Path(directory).resolve() == root:
                    entered.append(True)
                    subprocess.run(['git', '-C', str(root), 'add', '-f', 'run/build-input.txt'],
                                   env=environment, check=True, capture_output=True)
                return scan(directory, *args, **kwargs)
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                 patch.object(local_build, 'source_identity', side_effect=stage_during_scan):
                with self.assertRaisesRegex(RuntimeError, 'Git tracked inputs changed during the final source scan'):
                    local_build.execute(root, [], validate=True)
            self.assertEqual(entered, [True])
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_completed_preview_reconciliation_does_not_rewrite_matching_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            directory = state / 'preview-recovery' / ('a' * 32)
            directory.mkdir(parents=True)
            previous = {'id': directory.name, 'preview': True, 'status': 'preview-completed'}
            metadata = directory / 'attempt.json'
            metadata.write_text(json.dumps(previous))
            (state / 'latest-preview.json').write_text(json.dumps(previous))
            with patch.object(local_build, 'atomic_json', side_effect=OSError(errno.ENOSPC, 'full disk')) as write:
                local_build.reconcile_previous(root, state, 'latest-preview.json')
                write.assert_not_called()
            metadata.write_text(json.dumps(dict(previous, status='running')))
            with patch.object(local_build, 'atomic_json', wraps=local_build.atomic_json) as write:
                local_build.reconcile_previous(root, state, 'latest-preview.json')
                write.assert_called_once_with(metadata, previous)
            self.assertEqual(json.loads(metadata.read_text()), previous)

    def test_preview_reconciliation_clears_both_receipt_references_before_retention(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            directory = state / 'preview-recovery' / ('a' * 32)
            directory.mkdir(parents=True)
            receipt = directory / ('step-' + 'b' * 32 + '.json')
            receipt.write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                           'worker_pid': 123, 'worker_returncode': -9}))
            attempt = {'id': directory.name, 'preview': True, 'status': 'cleanup-unresolved',
                       'active_step': {'completion_relative': receipt.relative_to(state).as_posix()}}
            metadata = directory / 'attempt.json'
            journal = state / 'latest-preview.json'
            metadata.write_text(json.dumps(attempt))
            journal.write_text(json.dumps(attempt))
            local_build.reconcile_previous(root, state, 'latest-preview.json')
            for path in (metadata, journal):
                self.assertNotIn('active_step', json.loads(path.read_text()))
            receipt.unlink()
            local_build.prune_preview_history(state, directory.name)

    def test_completed_preview_repairs_malformed_metadata_before_next_build(self):
        for corrupt in (b'{broken json', b'\xff\xfeinvalid utf8'):
            with self.subTest(corrupt=corrupt), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)
                state = root / local_build.STATE_NAME
                journal = state / 'latest-preview.json'
                retained = journal.read_bytes()
                previous = json.loads(retained)
                metadata = state / 'preview-recovery' / previous['id'] / 'attempt.json'
                metadata.write_bytes(corrupt)
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, []), 0)
                self.assertEqual(journal.read_bytes(), retained)
                self.assertEqual(json.loads(metadata.read_text()), previous)
                self.assertEqual(previous['status'], 'preview-completed')

    def test_completed_preview_repairs_missing_or_unreadable_metadata_before_next_build(self):
        for variant in ('missing', 'unreadable'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)
                state = root / local_build.STATE_NAME
                journal = state / 'latest-preview.json'
                retained = journal.read_bytes()
                previous = json.loads(retained)
                metadata = state / 'preview-recovery' / previous['id'] / 'attempt.json'
                if variant == 'missing':
                    metadata.unlink()
                else:
                    metadata.write_bytes(b'retained unreadable metadata')
                read = Path.read_text
                def read_metadata(path, *args, **kwargs):
                    if variant == 'unreadable' and path == metadata:
                        raise PermissionError('synthetic private filesystem detail')
                    return read(path, *args, **kwargs)
                with patch.object(Path, 'read_text', read_metadata), \
                     patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, []), 0)
                self.assertEqual(journal.read_bytes(), retained)
                self.assertEqual(json.loads(metadata.read_text()), previous)
                self.assertEqual(previous['status'], 'preview-completed')

    def test_preview_repair_write_failure_retains_journal_without_blocking_unrelated_build(self):
        for prior_metadata in (b'{broken json', b'\xffinvalid utf8'):
            with self.subTest(prior_metadata=prior_metadata), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)
                state = root / local_build.STATE_NAME
                journal = state / 'latest-preview.json'
                retained = journal.read_bytes()
                previous = json.loads(retained)
                metadata = state / 'preview-recovery' / previous['id'] / 'attempt.json'
                metadata.write_bytes(prior_metadata)
                write = local_build.atomic_json
                def fail_metadata(path, value):
                    if path == metadata:
                        raise PermissionError('synthetic private filesystem detail')
                    return write(path, value)
                diagnostic = io.StringIO()
                with patch.object(local_build, 'atomic_json', side_effect=fail_metadata), \
                     patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                     contextlib.redirect_stderr(diagnostic):
                    self.assertEqual(local_build.execute(root, []), 0)
                self.assertEqual(journal.read_bytes(), retained)
                self.assertEqual(metadata.read_bytes(), prior_metadata)
                self.assertIn('Reconciled preview journal retained; recovery metadata repair needs attention.',
                              diagnostic.getvalue())
                self.assertNotIn('synthetic private filesystem detail', diagnostic.getvalue())
                local_build.reconcile_previous(root, state, 'latest-preview.json')
                self.assertEqual(json.loads(metadata.read_text()), previous)

    def test_missing_preview_metadata_does_not_bypass_cleanup_or_real_directory_requirements(self):
        for variant in ('active-without-receipt', 'missing-attempt', 'file-attempt', 'directory-metadata'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                category = state / 'preview-recovery'
                category.mkdir(parents=True)
                directory = category / ('a' * 32)
                previous = {'id': directory.name, 'preview': True, 'status': 'preview-completed'}
                if variant == 'file-attempt':
                    directory.write_bytes(b'not a directory')
                elif variant != 'missing-attempt':
                    directory.mkdir()
                if variant == 'directory-metadata':
                    (directory / 'attempt.json').mkdir()
                if variant == 'active-without-receipt':
                    previous['active_step'] = {
                        'completion_relative': 'preview-recovery/' + directory.name + '/step-' + 'b' * 32 + '.json'}
                journal = state / 'latest-preview.json'
                journal.write_text(json.dumps(previous))
                retained = journal.read_bytes()
                with patch.object(local_build, 'atomic_json') as write:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.reconcile_previous(root, state, 'latest-preview.json')
                    write.assert_not_called()
                self.assertEqual(journal.read_bytes(), retained)

    def test_preview_completion_does_not_certify_bytes_written_during_configuration(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            initialization = root / 'preview-init.gradle'
            initialization.write_text('// synthetic configuration input\n')
            arguments = ['--dry-run', '--init-script', str(initialization)]
            commands = []
            def configure(command, directory, environment, **kwargs):
                commands.append(command)
                if self.is_gradle(command):
                    (directory / 'build/libs/mod.jar').write_bytes(b'configuration modified raw output')
                self.receipt_only(command, directory, environment, **kwargs)
            output = io.StringIO()
            with patch.object(local_build, 'run_step', side_effect=configure), contextlib.redirect_stdout(output):
                self.assertEqual(local_build.execute(root, arguments), 0)
            self.assertIn('--init-script', commands[-1])
            self.assertIn(str(initialization), commands[-1])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'configuration modified raw output')
            self.assertIn('Preview command completed; no new validated bundle was published.', output.getvalue())
            self.assertNotIn('preserved', output.getvalue())
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_preview_journal_commit_survives_recovery_write_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            state = root / local_build.STATE_NAME
            write = local_build.atomic_json
            writes = []
            def fail_recovery(path, value):
                if value.get('status') == 'preview-completed':
                    writes.append(Path(path).name)
                    if Path(path).name == 'attempt.json':
                        raise OSError(errno.ENOSPC, 'synthetic recovery write failure')
                return write(path, value)
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only), \
                 patch.object(local_build, 'atomic_json', side_effect=fail_recovery):
                with self.assertRaisesRegex(OSError, 'recovery write failure'):
                    local_build.execute(root, ['--help'])
            self.assertEqual(writes, ['latest-preview.json', 'attempt.json'])
            previous = self.state(root, 'latest-preview.json')
            self.assertEqual(previous['status'], 'preview-completed')
            self.assertNotIn('active_step', previous)
            metadata = state / 'preview-recovery' / previous['id'] / 'attempt.json'
            self.assertEqual(json.loads(metadata.read_text())['status'], 'running')
            local_build.reconcile_previous(root, state, 'latest-preview.json')
            self.assertEqual(json.loads(metadata.read_text()), previous)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_preview_final_write_failures_preserve_worker_exit_and_active_receipt(self):
        for failed_names in ({'latest-preview.json'}, {'attempt.json'},
                             {'latest-preview.json', 'attempt.json'}):
            with self.subTest(failed_names=failed_names), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                write = local_build.atomic_json
                attempts = []
                def final_write(path, value):
                    if 'finished_at_utc' in value:
                        attempts.append(path.name)
                        if path.name in failed_names:
                            raise OSError('injected ' + path.name + ' write failure')
                    return write(path, value)
                def fail_worker(command, root, environment, state, recovery, attempt, *args, **kwargs):
                    attempt['active_step'] = {'completion_relative':
                        'preview-recovery/' + attempt['id'] + '/step-' + 'a' * 32 + '.json'}
                    write(state / 'latest-preview.json', attempt)
                    write(recovery / 'attempt.json', attempt)
                    raise SystemExit(37)
                with patch.object(local_build, 'atomic_json', side_effect=final_write), \
                     patch.object(local_build, 'preflight_cleanup_receipts'), \
                     patch.object(local_build, 'gradle_command', return_value=['gradle']), \
                     patch.object(local_build, 'run_attempt_step', side_effect=fail_worker), \
                     patch.object(local_build, 'status_message') as status, \
                     self.assertRaises(SystemExit) as raised:
                    local_build.execute_preview(root, state, [], {}, lambda: None)
                self.assertEqual(raised.exception.code, 37)
                self.assertEqual(attempts, ['latest-preview.json', 'attempt.json'])
                messages = [call.args[0] for call in status.call_args_list]
                for name in failed_names:
                    label = 'public journal' if name == 'latest-preview.json' else 'recovery metadata'
                    self.assertIn('Preview ' + label + ' write failed: OSError', messages)
                journal = json.loads((state / 'latest-preview.json').read_text())
                self.assertIn('active_step', journal)
                recovery = state / 'preview-recovery' / journal['id'] / 'attempt.json'
                self.assertEqual(json.loads(recovery.read_text())['active_step'], journal['active_step'])

    def test_preview_repair_rejects_journal_path_escape_and_linked_category(self):
        for variant in ('traversal', 'absolute', 'invalid-id', 'linked-category'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                outside = root / 'unrelated'
                target = outside / ('a' * 32) if variant == 'linked-category' else outside
                target.mkdir(parents=True)
                sentinel = target / 'attempt.json'
                sentinel.write_bytes(b'unrelated contents')
                category = state / 'preview-recovery'
                if variant == 'linked-category':
                    try:
                        category.symlink_to(outside, target_is_directory=True)
                    except OSError:
                        continue  # Other cases still run without symlink privileges.
                    identity = 'a' * 32
                else:
                    category.mkdir()
                    identity = {'traversal': '../../unrelated', 'absolute': str(outside),
                                'invalid-id': None}[variant]
                previous = {'id': identity, 'preview': True, 'status': 'preview-completed'}
                (state / 'latest-preview.json').write_text(json.dumps(previous))
                with patch.object(local_build, 'atomic_json') as write:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.reconcile_previous(root, state, 'latest-preview.json')
                    write.assert_not_called()
                self.assertEqual(sentinel.read_bytes(), b'unrelated contents')

    def test_missing_managed_metadata_has_an_actionable_safe_diagnostic(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            (root / local_build.STATE_NAME / 'recovery' / ('a' * 32)).mkdir(parents=True)
            diagnostic = io.StringIO()
            with patch.object(local_build, 'ROOT', root), contextlib.redirect_stderr(diagnostic), \
                 patch.object(local_build, 'run_step') as run:
                self.assertEqual(local_build.main([]), 1)
                run.assert_not_called()
            self.assertIn('Unrecognized local build recovery data requires reconciliation.', diagnostic.getvalue())
            self.assertIn('latest-preview.json', diagnostic.getvalue())
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_preview_repair_rejects_each_reparse_point_before_reading_metadata(self):
        for part in ('category', 'attempt', 'metadata'):
            with self.subTest(part=part), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                category = state / 'preview-recovery'
                directory = category / ('a' * 32)
                directory.mkdir(parents=True)
                metadata = directory / 'attempt.json'
                metadata.write_bytes(b'not a valid record')
                previous = {'id': directory.name, 'preview': True, 'status': 'preview-completed'}
                (state / 'latest-preview.json').write_text(json.dumps(previous))
                rejected = {'category': category, 'attempt': directory, 'metadata': metadata}[part]
                original = local_build.is_link_or_junction
                read_text = Path.read_text
                reads = []
                def read(path, *args, **kwargs):
                    reads.append(path)
                    self.assertNotEqual(path, metadata, 'redirected metadata must not be read')
                    return read_text(path, *args, **kwargs)
                with patch.object(local_build, 'is_link_or_junction',
                                  side_effect=lambda path, rejected=rejected, original=original:
                                  path == rejected or original(path)), \
                     patch.object(Path, 'read_text', read), \
                     patch.object(local_build, 'atomic_json') as write:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.reconcile_previous(root, state, 'latest-preview.json')
                    write.assert_not_called()
                self.assertNotIn(metadata, reads)
                self.assertEqual(metadata.read_bytes(), b'not a valid record')

    @unittest.skipUnless(os.name == 'nt', 'native Windows directory junctions')
    def test_preview_repair_rejects_native_windows_junctions(self):
        for part in ('category', 'attempt'):
            with self.subTest(part=part), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve() / 'checkout & retained'
                outside = Path(temp).resolve() / 'outside & retained'
                root.mkdir()
                outside.mkdir()
                state = root / local_build.STATE_NAME
                state.mkdir()
                category = state / 'preview-recovery'
                identity = 'a' * 32
                if part == 'category':
                    junction, target = category, outside
                    (outside / identity).mkdir()
                    sentinel = outside / identity / 'attempt.json'
                else:
                    category.mkdir()
                    junction, target = category / identity, outside
                    sentinel = outside / 'attempt.json'
                sentinel.write_bytes(b'unrelated retained bytes')
                # Quoted environment expansion keeps shell metacharacters in
                # actual fixture paths literal, including spaces, &, %, and !.
                environment = dict(os.environ, TPRM_JUNCTION_PATH=str(junction),
                                   TPRM_JUNCTION_TARGET=str(target))
                subprocess.run('cmd /d /v:off /s /c "mklink /J "%TPRM_JUNCTION_PATH%" '
                               '"%TPRM_JUNCTION_TARGET%""', env=environment,
                               check=True, capture_output=True)
                try:
                    self.assertTrue(local_build.is_link_or_junction(junction))
                    previous = {'id': identity, 'preview': True, 'status': 'preview-completed'}
                    (state / 'latest-preview.json').write_text(json.dumps(previous))
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.reconcile_previous(root, state, 'latest-preview.json')
                    self.assertEqual(sentinel.read_bytes(), b'unrelated retained bytes')
                finally:
                    os.rmdir(junction)

    def test_missing_positive_target_report_refuses_receipt(self):
        for missing in ('mixin-target.txt', 'mod-jar.txt'):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                original = self.fake_step(root)
                def step(command, directory, environment, **kwargs):
                    original(command, directory, environment, **kwargs)
                    if self.is_gradle(command):
                        (directory / 'build/reports/verification' / missing).unlink()
                with patch.object(local_build, 'run_step', side_effect=step):
                    with self.assertRaisesRegex(RuntimeError, 'missing current positive'):
                        local_build.execute(root, [], validate=True)
                self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_extra_jar_cannot_receive_unearned_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    (directory / 'build/libs/uninspected.jar').write_bytes(b'extra')
            with patch.object(local_build, 'run_step', side_effect=step):
                with self.assertRaisesRegex(RuntimeError, 'exactly one candidate'):
                    local_build.execute(root, [], validate=True)
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_reverted_live_source_edit_cannot_change_compiled_snapshot(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / 'README.md'
            source.write_bytes(b'A')
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    source.write_bytes(b'B')
                    self.outputs(directory, b'compiled:' + (directory / 'README.md').read_bytes())
                    source.write_bytes(b'A')
            with patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            bundle = root / self.state(root, 'last-validated.json')['bundle']
            self.assertEqual((bundle / 'files/libs/mod.jar').read_bytes(), b'compiled:A')
            receipt = json.loads((bundle / 'receipt.json').read_text())
            self.assertEqual(receipt['source']['files_sha256']['README.md'], hashlib.sha256(b'A').hexdigest())

    def test_api_gate_and_published_jar_use_same_private_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            seen = []
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'verify_supported_apis.py':
                    self.outputs(root, b'competing writer')
                    inspected = Path(command[-1])
                    self.assertTrue(inspected.is_file())
                    seen.append(inspected.read_bytes())
                    self.outputs(root, b'candidate')
            with patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            bundle = root / self.state(root, 'last-validated.json')['bundle']
            self.assertEqual(seen, [(bundle / 'files/libs/mod.jar').read_bytes()])

    def test_generated_cache_changes_do_not_fail_private_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'README.md').write_text('source')
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                for name in ('GRADLE_USER_HOME', 'MIXIN_RUNTIME_ARTIFACT_DIR'):
                    path = Path(environment[name]) / 'generated' / 'entry.bin'
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(os.urandom(8))
            with patch.dict(os.environ, {'GRADLE_USER_HOME': str(root / '.gradle-local'),
                                         'MIXIN_RUNTIME_ARTIFACT_DIR': str(root / '.cache/mixin-fixtures')}), \
                 patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, ['--project-cache-dir', '.gradle-local'], validate=True), 0)
            bundle = root / self.state(root, 'last-validated.json')['bundle']
            source = json.loads((bundle / 'receipt.json').read_text())['source']['files_sha256']
            self.assertEqual(set(source), {'README.md'})

    def test_pointer_failure_preserves_committed_result_and_reconciles(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            write = local_build.atomic_json
            def fail_pointer(path, value):
                if path.name == 'last-validated.json':
                    raise PermissionError('synthetic pointer refusal')
                write(path, value)
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                 patch.object(local_build, 'atomic_json', side_effect=fail_pointer):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            attempt = self.state(root)
            self.assertEqual(attempt['status'], 'validated')
            bundle = root / attempt['validated_bundle']
            self.assertTrue((bundle / 'receipt.json').is_file())
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                local_build.execute(root, ['--help'])
            self.assertEqual(self.state(root, 'last-validated.json')['bundle'], attempt['validated_bundle'])

    def test_matching_last_validated_pointer_does_not_require_replacement_before_preview(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            pointer = root / local_build.STATE_NAME / 'last-validated.json'
            retained = pointer.read_bytes()
            write = local_build.atomic_json
            def fail_pointer(path, value):
                if path == pointer:
                    raise PermissionError('synthetic pointer write refusal')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_pointer), \
                 patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            self.assertEqual(pointer.read_bytes(), retained)

    def test_persistent_pointer_repair_failure_keeps_verified_bundle_pinned(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            write = local_build.atomic_json
            def fail_pointer(path, value):
                if path.name == 'last-validated.json':
                    raise PermissionError('synthetic persistent pointer refusal')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_pointer):
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                committed = self.state(root)['id']
                bundle = root / local_build.STATE_NAME / 'validated' / committed
                receipt_bytes = (bundle / 'receipt.json').read_bytes()
                self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)
                for _ in range(5):
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                        self.assertEqual(local_build.execute(root, []), 0)
                    self.assertEqual(self.state(root)['last_committed_bundle'], committed)
                    self.assertEqual((bundle / 'receipt.json').read_bytes(), receipt_bytes)
                # An unwriteable malformed pointer also cannot erase the
                # independently verified reference carried by the journal.
                pointer = root / local_build.STATE_NAME / 'last-validated.json'
                for invalid in (b'corrupt auxiliary pointer', b'[]', b'null',
                                b'{"attempt_id":[]}', b'{"attempt_id":"invalid"}'):
                    with self.subTest(pointer=invalid):
                        pointer.write_bytes(invalid)
                        with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                            self.assertEqual(local_build.execute(root, []), 0)
                        self.assertEqual(self.state(root)['last_committed_bundle'], committed)
                        self.assertEqual((bundle / 'receipt.json').read_bytes(), receipt_bytes)
            # A missing or corrupted authoritative payload is never replaced
            # by the carried identifier or the auxiliary pointer.
            (bundle / 'files/libs/mod.jar').write_bytes(b'changed committed payload')
            with patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(ValueError, 'committed bundle payload changed'):
                    local_build.execute(root, [])
                run.assert_not_called()

    def test_carried_committed_bundle_retries_pointer_repair_after_write_recovers(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            original = self.state(root)['id']
            pointer = root / local_build.STATE_NAME / 'last-validated.json'
            write = local_build.atomic_json
            def fail_pointer(path, value):
                if path == pointer:
                    raise PermissionError('synthetic temporary pointer refusal')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_pointer), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
                committed = self.state(root)['id']
                self.assertNotEqual(committed, original)
                self.assertEqual(local_build.execute(root, []), 0)
            self.assertEqual(self.state(root)['last_committed_bundle'], committed)
            self.assertEqual(json.loads(pointer.read_text())['attempt_id'], original)
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            self.assertEqual(json.loads(pointer.read_text())['attempt_id'], committed)
            self.assertIsNotNone(local_build.committed_bundle(root / local_build.STATE_NAME, committed))

    def test_recorded_latest_validation_never_falls_back_to_an_older_bundle(self):
        for status in ('validated', 'running'):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                    original = self.state(root)['id']
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                state = root / local_build.STATE_NAME
                journal = state / 'latest-attempt.json'
                latest = json.loads(journal.read_text())
                self.assertEqual(latest['last_committed_bundle'], original)
                self.assertNotEqual(latest['id'], original)
                latest['status'] = status
                local_build.atomic_json(journal, latest)
                journal_bytes = journal.read_bytes()
                pointer = state / 'last-validated.json'
                pointer_bytes = pointer.read_bytes()
                self.assertEqual(json.loads(pointer_bytes)['attempt_id'], latest['id'])
                local_build.remove_tree(state / 'validated' / latest['id'])
                self.assertIsNotNone(local_build.committed_bundle(state, original))
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'latest validation bundle'):
                    local_build.reconcile_previous(root, state)
                for arguments in ([], ['--help']):
                    with patch.object(local_build, 'run_step') as run:
                        with self.assertRaisesRegex(local_build.RecoveryRequired, 'latest validation bundle'):
                            local_build.execute(root, arguments)
                        self.assertEqual(run.call_count, 0)
                    self.assertEqual(journal.read_bytes(), journal_bytes)
                    self.assertEqual(pointer.read_bytes(), pointer_bytes)

    def test_missing_bundle_with_a_real_lost_final_journal_cannot_roll_back_the_pointer(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            journal = state / 'latest-attempt.json'
            pointer = state / 'last-validated.json'
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            original = self.state(root)['id']
            write = local_build.atomic_json
            refused = []
            def fail_final_journal(path, value):
                if path == journal and value.get('status') == 'validated':
                    refused.append(value['id'])
                    raise OSError('synthetic final journal write failure')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_final_journal), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            latest = self.state(root)
            self.assertEqual(refused, [latest['id']])
            self.assertEqual(latest['status'], 'running')
            self.assertNotIn('validated_bundle', latest)
            self.assertNotIn('active_step', latest)
            self.assertEqual(latest['last_committed_bundle'], original)
            self.assertEqual(json.loads(pointer.read_text())['attempt_id'], latest['id'])
            local_build.remove_tree(state / 'validated' / latest['id'])
            journal_bytes, pointer_bytes = journal.read_bytes(), pointer.read_bytes()
            for arguments in ([], ['--help']):
                with self.subTest(arguments=arguments), patch.object(local_build, 'run_step') as run:
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'latest validation bundle'):
                        local_build.execute(root, arguments)
                    run.assert_not_called()
                self.assertEqual(journal.read_bytes(), journal_bytes)
                self.assertEqual(pointer.read_bytes(), pointer_bytes)
            # An actually uncommitted intent with the older pointer remains
            # recoverable. It has neither a bundle nor a publication for itself.
            old_directory, old_receipt = local_build.committed_bundle(state, original)
            local_build.atomic_json(pointer, local_build.publication_record(
                root, old_directory, old_receipt['source'], old_receipt))
            uncommitted = {'schema': 2, 'id': 'd' * 32, 'status': 'running',
                           'last_committed_bundle': original}
            local_build.initialize_recovery(state, uncommitted)
            local_build.atomic_json(journal, uncommitted)
            self.assertEqual(local_build.reconcile_previous(root, state), original)
            self.assertEqual(self.state(root)['status'], 'interrupted')
            self.assertEqual(json.loads(pointer.read_text())['attempt_id'], original)

    def test_verified_bundle_survives_a_non_file_auxiliary_pointer(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            state = root / local_build.STATE_NAME
            identity = self.state(root)['id']
            pointer = state / 'last-validated.json'
            pointer.unlink()
            pointer.mkdir()
            sentinel = pointer / 'preserve.txt'
            sentinel.write_bytes(b'non-file auxiliary pointer')
            for arguments in (['--help'], [], [], ['--help']):
                with self.subTest(arguments=arguments), \
                     patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, arguments), 0)
                self.assertTrue(pointer.is_dir())
                self.assertEqual(sentinel.read_bytes(), b'non-file auxiliary pointer')
                self.assertIsNotNone(local_build.committed_bundle(state, identity))
            self.assertEqual(self.state(root)['last_committed_bundle'], identity)
            local_build.managed_history(state, last_committed=identity)
            with self.assertRaisesRegex(local_build.RecoveryRequired, 'pointer needs independent reconciliation'):
                local_build.managed_history(state)

    def test_verified_latest_reference_replaces_a_stale_retention_pin(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            # Isolate auxiliary-pointer retention from the independent rule
            # preserving a namespace involved in certified raw promotion.
            self.outputs(root, b'preexisting raw output')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            state = root / local_build.STATE_NAME
            original = self.state(root)['id']
            pointer = state / 'last-validated.json'
            pointer_bytes = pointer.read_bytes()
            write = local_build.atomic_json
            def fail_pointer(path, value):
                if path == pointer:
                    raise PermissionError('synthetic persistent auxiliary write refusal')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_pointer), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
                current = self.state(root)['id']
                self.assertEqual(local_build.reconcile_previous(root, state), current)
                original_bundle = state / 'validated' / original
                current_bundle = state / 'validated' / current
                os.utime(original_bundle / 'receipt.json', (1, 1))
                os.utime(current_bundle / 'receipt.json', (2, 2))
                budget = sum(path.stat().st_size for category in ('validated', 'recovery', 'work')
                             for path in (state / category / current).rglob('*') if path.is_file())
                # Exercise the same accounting with small real bundles. The
                # budget fits B exactly, whereas protecting A as well fails.
                with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0), \
                     patch.object(local_build, 'MAX_VALIDATED_BUNDLES', 2), \
                     patch.object(local_build, 'MAX_HISTORY_BYTES', budget):
                    local_build.managed_history(state, last_committed=current)
                self.assertFalse(original_bundle.exists())
                self.assertIsNotNone(local_build.committed_bundle(state, current))
                self.assertEqual(pointer.read_bytes(), pointer_bytes)
                self.assertEqual(local_build.reconcile_previous(root, state), current)
            self.assertEqual(local_build.reconcile_previous(root, state), current)
            self.assertEqual(json.loads(pointer.read_text())['attempt_id'], current)

    def test_committed_bundle_requires_bound_positive_reports_and_one_physical_jar(self):
        variants = ('empty-inventory', 'missing-positive-entry', 'unbound-positive-report',
                    'empty-positive-report', 'whitespace-positive-report', 'extra-physical-jar',
                    'missing-jar', 'wrong-schema')
        for variant in variants:
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                state = root / local_build.STATE_NAME
                identity = self.state(root)['id']
                directory, receipt = local_build.committed_bundle(state, identity)
                pointer = state / 'last-validated.json'
                pointer_bytes = pointer.read_bytes()
                relative = 'files/reports/verification/mod-jar.txt'
                if variant == 'empty-inventory':
                    receipt['files_sha256'] = {}
                elif variant == 'missing-positive-entry':
                    receipt['required_positive_reports'].pop('mod-jar.txt')
                elif variant == 'unbound-positive-report':
                    receipt['files_sha256'].pop(relative)
                elif variant in ('empty-positive-report', 'whitespace-positive-report'):
                    raw = b'' if variant == 'empty-positive-report' else b' \n\t\r\n'
                    (directory / relative).write_bytes(raw)
                    digest = hashlib.sha256(raw).hexdigest()
                    receipt['files_sha256'][relative] = digest
                    receipt['required_positive_reports']['mod-jar.txt'] = digest
                elif variant == 'extra-physical-jar':
                    (directory / 'files/libs/unlisted.jar').write_bytes(b'unbound JAR')
                elif variant == 'missing-jar':
                    (directory / 'files/libs/mod.jar').unlink()
                    receipt['files_sha256'].pop('files/libs/mod.jar')
                else:
                    receipt['schema'] = 1
                local_build.atomic_json(directory / 'receipt.json', receipt)
                with self.assertRaises(ValueError):
                    local_build.committed_bundle(state, identity)
                with self.assertRaises(ValueError):
                    local_build.reconcile_previous(root, state)
                self.assertEqual(pointer.read_bytes(), pointer_bytes)

    def test_selector_refuses_every_present_falsey_active_step(self):
        import select_validated_artifact
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            state = root / local_build.STATE_NAME
            journal = state / 'latest-attempt.json'
            attempt = json.loads(journal.read_text())
            # A real committed bundle with a stale running journal is valid
            # only when the active_step key is absent, not merely falsey.
            attempt['status'] = 'running'
            selections = state / 'selected-artifacts'
            def inventory():
                if not selections.exists():
                    return None
                return {p.relative_to(selections).as_posix():
                        ('directory' if p.is_dir() else p.read_bytes()) for p in selections.rglob('*')}
            before = inventory()
            for active in (None, False, 0, '', [], {}):
                with self.subTest(active=active):
                    attempt['active_step'] = active
                    local_build.atomic_json(journal, attempt)
                    with self.assertRaisesRegex(ValueError, 'did not commit completed validation'):
                        select_validated_artifact.select_artifact(root)
                    self.assertEqual(inventory(), before)
            attempt.pop('active_step')
            local_build.atomic_json(journal, attempt)
            selected = select_validated_artifact.select_artifact(root)
            self.assertEqual(selected.read_bytes(), b'candidate')

    def test_cli_real_broken_pipes_preserve_exit_status_after_worker_boundary(self):
        program = '''import json, os, subprocess, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import local_build
proof, broken, code = Path(sys.argv[2]), sys.argv[3].split(','), int(sys.argv[4])
sys.stdin.buffer.read(1)
def execute(*args, **kwargs):
    errors = []
    for name in broken:
        stream = getattr(sys, name)
        local_build.status_message('buffered diagnostic', file=stream)
        local_build.status_message('flushed diagnostic', file=stream, flush=True)
        try:
            os.write(stream.fileno(), b'worker-output-probe')
        except OSError:
            errors.append(name)
    proof.write_text(json.dumps({'observed_closed_pipes_before_cli_exit': errors,
                                 'intended_exit_code': code}), encoding='ascii')
    if code:
        raise subprocess.CalledProcessError(code, ['<synthetic worker>'])
    return 0
local_build.execute = execute
sys.exit(local_build.main([]))
'''
        for names in (('stdout',), ('stderr',), ('stdout', 'stderr')):
            for expected in (0, 7):
                with self.subTest(streams=names, code=expected), tempfile.TemporaryDirectory() as temp:
                    proof = Path(temp) / 'proof.json'
                    with subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', program,
                                           str(ROOT / 'scripts'), str(proof), ','.join(names), str(expected)],
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                          env=local_build.child_environment()) as child:
                        for name in names:
                            getattr(child, name).close()
                            setattr(child, name, None)
                        try:
                            child.communicate(input=b'x', timeout=20)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.communicate()
                            raise
                        self.assertEqual(child.returncode, expected)
                    self.assertEqual(json.loads(proof.read_text()), {
                        'observed_closed_pipes_before_cli_exit': list(names), 'intended_exit_code': expected})

    def test_cli_final_status_flush_preserves_interruption_and_signal_handlers(self):
        class InterruptedStream:
            def flush(self):
                raise InterruptedError('synthetic flush cancellation')
        previous = {signum: local_build.signal.getsignal(signum)
                    for signum in local_build.cancellation_signals()}
        with patch.object(local_build, 'execute', return_value=0), \
             patch.object(local_build.sys, 'stdout', InterruptedStream()), \
             patch.object(local_build.os, 'open') as opened:
            with self.assertRaisesRegex(InterruptedError, 'flush cancellation'):
                local_build.main([])
            opened.assert_not_called()
        self.assertEqual(previous, {signum: local_build.signal.getsignal(signum) for signum in previous})

    @unittest.skipUnless(os.name == 'nt' or hasattr(os, 'set_blocking'),
                         'requires a real pipe with controllable blocking mode')
    def test_cli_full_output_pipes_do_not_block_failure_bookkeeping_or_final_flush(self):
        driver = r'''import json, os, signal, stat, subprocess, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
sys.path.insert(0, str(Path(sys.argv[1]).parent / 'tests'))
import local_build, windows_process_owner as owner
from output_move_fixtures import synthetic_output_moves
root, observed, names, mode = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4].split(','), sys.argv[5]
secret = 'synthetic-output-failure-private-value'
old = root / 'build/libs/old.jar'
old.parent.mkdir(parents=True)
old.write_bytes(b'previous unvalidated output')
def set_blocking(descriptor, blocking):
    if os.name != 'nt':
        os.set_blocking(descriptor, blocking)
        return
    import ctypes, msvcrt
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.SetNamedPipeHandleState.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
                                               ctypes.c_void_p, ctypes.c_void_p)
    kernel.SetNamedPipeHandleState.restype = ctypes.c_int
    state = ctypes.c_uint32(0 if blocking else 1)
    if not kernel.SetNamedPipeHandleState(msvcrt.get_osfhandle(descriptor), ctypes.byref(state), None, None):
        raise ctypes.WinError(ctypes.get_last_error())
def fill_write(descriptor, data):
    if os.name != 'nt':
        return os.write(descriptor, data)
    # The native nonblocking byte-pipe result reports a full buffer with zero
    # bytes. Older CRT/Python combinations can instead map it to ENOSPC.
    import ctypes, msvcrt
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.WriteFile.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                                ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p)
    kernel.WriteFile.restype = ctypes.c_int
    written = ctypes.c_uint32()
    if not kernel.WriteFile(msvcrt.get_osfhandle(descriptor), data, len(data),
                            ctypes.byref(written), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return written.value
readers, full, filled, calls = [], [], [], []
def run(command, **options):
    calls.append(command)
    if len(calls) == 1:
        local_build.write_cleanup_receipt(options['completion_path'], None, None)
        return 0
    output = root / 'build/libs/current.jar'
    output.parent.mkdir(parents=True)
    output.write_bytes(b'failed current output')
    for name in names:
        reader, writer = os.pipe()
        readers.append(reader)
        set_blocking(writer, False)
        count = 0
        while True:
            try:
                written = fill_write(writer, b'x' * 4096)
                if not written:
                    break
                count += written
            except BlockingIOError:
                break
        assert count > 0
        if os.name == 'nt':
            assert fill_write(writer, b'x') == 0
        set_blocking(writer, True)
        stream = os.fdopen(writer, 'w')
        stream.write('buffered diagnostic')
        setattr(sys, name, stream)
        full.append(stream)
        filled.append(count)
    assert all(stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode) for stream in full)
    delivery = owner.OutputDeliveryFailure('synthetic terminal output delivery failure')
    if mode != 'cleanup':
        local_build.write_cleanup_receipt(options['completion_path'], 321, 7 if mode == 'nonzero' else 0)
    if mode == 'nonzero':
        raise subprocess.CalledProcessError(7, command) from delivery
    if mode == 'timeout':
        error = subprocess.TimeoutExpired(command, 1)
        error.output_delivery_error = delivery
        raise error
    if mode == 'cleanup':
        error = owner.NativeCleanupFailure('synthetic unconfirmed native cleanup')
        error.output_delivery_error = delivery
        raise error from EOFError('synthetic independent transport failure')
    if mode == 'keyboard':
        raise KeyboardInterrupt('synthetic caller interruption') from delivery
    if mode == 'system-exit':
        raise SystemExit(23) from delivery
    raise delivery
handlers = {signum: signal.getsignal(signum) for signum in local_build.cancellation_signals()}
original_atomic = local_build.atomic_json
def atomic(path, value):
    if (mode == 'bookkeeping' and path == root / local_build.STATE_NAME / 'latest-attempt.json'
            and value.get('status') == 'failed'):
        raise PermissionError('synthetic public bookkeeping replacement refusal')
    return original_atomic(path, value)
with synthetic_output_moves(legacy_ordinary=True), patch.object(local_build, 'ROOT', root), \
     patch.object(local_build, 'require_supported_host'), patch.object(local_build, 'run_runtime', side_effect=run), \
     patch.object(local_build, 'atomic_json', side_effect=atomic):
    try:
        code = local_build.main(['-Psecret=' + secret])
    except SystemExit as error:
        assert mode == 'system-exit'
        code = error.code
assert local_build._FAILED_STATUS_PIPES is None
assert handlers == {signum: signal.getsignal(signum) for signum in handlers}
assert all(not stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode) for stream in full)
state = root / local_build.STATE_NAME
attempt = json.loads((state / 'latest-attempt.json').read_text())
recovery = state / 'recovery' / attempt['id']
recorded = json.loads((recovery / 'attempt.json').read_text())
if mode == 'bookkeeping':
    assert attempt['status'] == 'running' and 'active_step' in attempt
    assert recorded['journal_update_pending'] is True
    assert recorded['journal_predecessor_sha256'] == local_build.attempt_record_digest(attempt)
    attempt = recorded
else:
    assert recorded == attempt
assert (recovery / 'previous-build/libs/old.jar').read_bytes() == b'previous unvalidated output'
assert (root / 'build/libs/current.jar').read_bytes() == b'failed current output'
assert not (state / 'last-validated.json').exists()
assert not list((state / 'validated').glob('*'))
assert 'Local build output delivery failed; console diagnostics may be incomplete.' in attempt['bookkeeping_warnings']
assert ('active_step' in attempt) == (mode == 'cleanup')
assert attempt['status'] == ('cleanup-unresolved' if mode == 'cleanup' else 'failed')
if mode == 'cleanup':
    assert attempt['cleanup_pending']
else:
    assert attempt['raw_output_ownership_pending'] is True
    assert any('Failed ordinary output was left in place' in message
               for message in attempt['bookkeeping_warnings'])
assert all(secret not in path.read_text() for path in state.rglob('*.json'))
observed.write_text(json.dumps({'code': code, 'calls': len(calls), 'filled': filled,
                               'status': attempt['status'], 'output_delivery_failed': True,
                               'original_outputs_and_cleanup_fence_preserved': True}), encoding='ascii')
for reader in readers:
    os.close(reader)
raise SystemExit(code)
'''
        # Native process outcomes are injected; the CLI, admitted-step and
        # journal protocols, full non-reading pipes and final flush are real.
        # Output movement uses the explicitly cooperative journal-test fixture.
        for names in (('stdout',), ('stderr',), ('stdout', 'stderr')):
            for mode in ('delivery', 'nonzero', 'timeout', 'cleanup', 'keyboard', 'system-exit', 'bookkeeping'):
                with self.subTest(streams=names, mode=mode), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    observed = root / 'observed.json'
                    result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', driver,
                                             str(ROOT / 'scripts'), str(root), str(observed), ','.join(names), mode],
                                            capture_output=True, text=True, timeout=15,
                                            env=local_build.child_environment())
                    expected = 7 if mode == 'nonzero' else (23 if mode == 'system-exit' else 1)
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                    self.assertTrue(observed.is_file(), result.stdout + result.stderr)
                    observation = json.loads(observed.read_text(encoding='ascii'))
                    self.assertEqual(observation['code'], expected)
                    self.assertEqual(observation['calls'], 2)
                    self.assertTrue(all(value > 0 for value in observation['filled']))
                    self.assertEqual(len(observation['filled']), len(names))
                    self.assertIs(observation['original_outputs_and_cleanup_fence_preserved'], True)

    def test_cli_delivery_failure_preserves_regular_status_files_and_invocation_scope(self):
        import windows_process_owner as owner
        with tempfile.TemporaryDirectory() as temp:
            output, error = Path(temp) / 'stdout.log', Path(temp) / 'stderr.log'
            with output.open('w', encoding='ascii') as stdout, error.open('w', encoding='ascii') as stderr:
                identities = [(os.fstat(stream.fileno()).st_dev, os.fstat(stream.fileno()).st_ino)
                              for stream in (stdout, stderr)]
                def failed(*args, **kwargs):
                    local_build.status_message('retained regular-file diagnostic')
                    raise owner.OutputDeliveryFailure('synthetic unavailable destination')
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
                     patch.object(local_build, 'execute', side_effect=failed):
                    self.assertEqual(local_build.main([]), 1)
                self.assertIsNone(local_build._FAILED_STATUS_PIPES)
                self.assertEqual(identities, [(os.fstat(stream.fileno()).st_dev, os.fstat(stream.fileno()).st_ino)
                                              for stream in (stdout, stderr)])
                self.assertEqual(output.read_text(encoding='ascii'), 'retained regular-file diagnostic\n')
                self.assertEqual(error.read_text(encoding='ascii'), 'Local build failed (OutputDeliveryFailure).\n')
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
                     patch.object(local_build, 'execute', return_value=0):
                    self.assertEqual(local_build.main([]), 0)
                self.assertIsNone(local_build._FAILED_STATUS_PIPES)

    def test_post_commit_console_failure_cannot_turn_success_into_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            def broken(*args, **kwargs):
                raise BrokenPipeError('synthetic closed console')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), patch('builtins.print', side_effect=broken):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            self.assertEqual(self.state(root)['status'], 'validated')
            self.assertEqual(self.state(root, 'last-validated.json')['attempt_id'], self.state(root)['id'])

    def test_option_values_reach_child_but_not_journals_or_helper_logs(self):
        secret = 'synthetic-proxy-password-for-regression'
        arguments = ['-Dhttps.proxyPassword=' + secret, '-Psecret=' + secret]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            seen = []
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                seen.extend(command)
                original(command, directory, environment, **kwargs)
            output = io.StringIO()
            with patch.object(local_build, 'run_step', side_effect=step), contextlib.redirect_stdout(output):
                self.assertEqual(local_build.execute(root, arguments, validate=True), 0)
            self.assertTrue(all(value in seen for value in arguments))
            for path in (root / local_build.STATE_NAME).rglob('*.json'):
                self.assertNotIn(secret, path.read_text())
            self.assertNotIn(secret, output.getvalue())
            with patch.object(local_build, 'run_runtime', return_value=7), contextlib.redirect_stdout(output):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    local_build.run_step(['gradlew', *arguments], root, {})
            self.assertNotIn(secret, str(caught.exception))
            self.assertNotIn(secret, output.getvalue())
            with patch.object(local_build, 'run_runtime', side_effect=subprocess.TimeoutExpired(arguments, 10)), \
                 contextlib.redirect_stdout(output):
                with self.assertRaises(subprocess.TimeoutExpired) as timed_out:
                    local_build.run_step(['gradlew', *arguments], root, {})
            self.assertNotIn(secret, str(timed_out.exception))
            with patch.object(local_build, 'execute', side_effect=subprocess.TimeoutExpired(arguments, 10)), \
                 contextlib.redirect_stderr(output):
                self.assertEqual(local_build.main(arguments), 1)
            self.assertNotIn(secret, output.getvalue())

    def test_raised_worker_failure_redacts_arguments_and_preserves_cleanup_receipt(self):
        secret = 'synthetic-private-argument-for-regression'
        command = ['gradlew', '-Pprivate=' + secret]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            completion = root / 'completion.json'
            retained = []
            def failed_worker(selected, **options):
                self.assertEqual(selected, command)
                self.assertEqual(options['completion_path'], completion)
                local_build.write_cleanup_receipt(completion, 4321, 17)
                retained.append(completion.read_bytes())
                raise subprocess.CalledProcessError(17, command, output=secret, stderr=secret)
            output = io.StringIO()
            with patch.object(local_build, 'run_runtime', side_effect=failed_worker), \
                 contextlib.redirect_stdout(output):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    local_build.run_step(command, root, {}, completion_path=completion)
            error = caught.exception
            self.assertEqual(error.returncode, 17)
            self.assertEqual(error.cmd, ['<local build step>'])
            self.assertIsNone(error.output)
            self.assertIsNone(error.stderr)
            self.assertNotIn(secret, str(error))
            self.assertNotIn(secret, ''.join(traceback.format_exception(type(error), error, error.__traceback__)))
            self.assertNotIn(secret, output.getvalue())
            self.assertEqual([completion.read_bytes()], retained)
            self.assertEqual(json.loads(retained[0])['worker_returncode'], 17)

    def test_ordinary_build_does_not_scan_unrelated_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'source_identity', side_effect=AssertionError('unused source scan')), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=False), 0)

    def test_running_owner_loss_requires_exact_cleanup_receipt_before_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            state = root / local_build.STATE_NAME
            identity = 'a' * 32
            relative = 'recovery/' + identity + '/step-' + 'b' * 32 + '.json'
            completion = state / relative
            completion.parent.mkdir(parents=True)
            (state / 'latest-attempt.json').write_text(json.dumps({'id': identity, 'status': 'running',
                'active_step': {'completion_relative': relative}}))
            with patch.object(local_build, 'run_step') as run, self.assertRaisesRegex(RuntimeError, 'cleanup receipt'):
                local_build.execute(root, ['--help'])
            run.assert_not_called()
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            completion.write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                              'worker_pid': 123, 'worker_returncode': -9}))
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            self.assertEqual(self.state(root)['status'], 'interrupted')

    def test_retention_bounds_old_managed_payloads_and_keeps_current_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                for _ in range(5):
                    local_build.execute(root, [], validate=True)
            state = root / local_build.STATE_NAME
            self.assertLessEqual(len(list((state / 'recovery').iterdir())), local_build.MAX_RECOVERY_ATTEMPTS)
            self.assertLessEqual(len(list((state / 'validated').iterdir())), local_build.MAX_VALIDATED_BUNDLES)
            self.assertTrue((root / self.state(root, 'last-validated.json')['bundle']).is_dir())

    def test_malformed_old_history_survives_restart_without_adoption_or_pruning(self):
        script = '''import sys
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
import local_build, test_local_build
root = Path(sys.argv[3])
local_build.require_supported_host = lambda: None
local_build.run_step = test_local_build.LocalBuildTests().fake_step(root)
raise SystemExit(local_build.execute(root, []))
'''
        for malformed in (b'{partial', b'[]', json.dumps({'id': 'b' * 32}).encode('ascii')):
            with self.subTest(malformed=malformed), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                identity = 'a' * 32
                recovery = state / 'recovery' / identity
                workspace = state / 'work' / identity
                old_bundle = state / 'validated' / identity
                for directory in (recovery, workspace, old_bundle):
                    directory.mkdir(parents=True)
                metadata = recovery / 'attempt.json'
                metadata.write_bytes(malformed)
                payload = workspace / 'preserved.bin'
                payload.write_bytes(b'x' * 4096)
                (old_bundle / 'receipt.json').write_bytes(b'untrusted historical receipt')
                child = subprocess.run([sys.executable, '-I', '-S', '-c', script,
                                        str(ROOT / 'scripts'), str(ROOT / 'tests'), str(root)],
                                       capture_output=True, timeout=30)
                self.assertEqual(child.returncode, 0, child.stderr.decode(errors='replace'))
                current = self.state(root)
                self.assertNotEqual(current['id'], identity)
                self.assertNotIn('last_committed_bundle', current)
                self.assertEqual(current['status'], 'candidate-built')
                self.assertFalse((state / 'last-validated.json').exists())
                with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0), \
                     patch.object(local_build, 'MAX_VALIDATED_BUNDLES', 0):
                    local_build.managed_history(state, current['id'])
                current_size = sum(path.stat().st_size
                                   for path in (state / 'recovery' / current['id']).rglob('*') if path.is_file())
                with patch.object(local_build, 'MAX_HISTORY_BYTES', current_size + 100):
                    with self.assertRaisesRegex(RuntimeError, 'protected local build history'):
                        local_build.managed_history(state, current['id'])
                self.assertEqual(metadata.read_bytes(), malformed)
                self.assertEqual(payload.read_bytes(), b'x' * 4096)
                self.assertEqual((old_bundle / 'receipt.json').read_bytes(), b'untrusted historical receipt')

    def test_opaque_history_does_not_hide_unknown_directory_size(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp).resolve()
            identity = 'a' * 32
            recovery = state / 'recovery' / identity
            hidden = state / 'work' / identity / 'inaccessible'
            recovery.mkdir(parents=True)
            hidden.mkdir(parents=True)
            metadata = recovery / 'attempt.json'
            metadata.write_bytes(b'{malformed historical metadata')
            payload = hidden / 'retained.bin'
            payload.write_bytes(b'x' * 4096)
            scan = os.scandir
            refused = []
            def cannot_enumerate(path):
                if Path(path) == hidden:
                    refused.append(True)
                    raise PermissionError(errno.EACCES, 'controlled history enumeration refusal')
                return scan(path)
            with patch.object(os, 'scandir', side_effect=cannot_enumerate):
                with self.assertRaises(PermissionError):
                    local_build.managed_history(state, 'f' * 32)
            self.assertEqual(refused, [True])
            self.assertEqual(metadata.read_bytes(), b'{malformed historical metadata')
            self.assertEqual(payload.read_bytes(), b'x' * 4096)

    def test_malformed_exact_owner_recovery_still_blocks_admission(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            attempt = {'schema': 2, 'id': 'a' * 32, 'status': 'failed', 'validate': False}
            recovery = local_build.initialize_recovery(state, attempt)
            metadata = recovery / 'attempt.json'
            metadata.write_bytes(b'{malformed current owner')
            local_build.atomic_json(state / 'latest-attempt.json', attempt)
            original = (state / 'latest-attempt.json').read_bytes()
            with patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.execute(root, [])
                run.assert_not_called()
            self.assertEqual((state / 'latest-attempt.json').read_bytes(), original)
            self.assertEqual(metadata.read_bytes(), b'{malformed current owner')

    def test_completed_promotion_never_deletes_a_recreated_private_source(self):
        for validate in (False, True):
            with self.subTest(validate=validate), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                if not validate:
                    self.recovered_absent_output_state(root)
                perform = local_build.raw_output_move.perform_output_move
                replacements = []
                def replace_source_after_completed_move(*args, **kwargs):
                    outcome = perform(*args, **kwargs)
                    self.assertEqual(args[2], 'private-promotion')
                    source = root / local_build.STATE_NAME / 'work' / args[1] / 'build'
                    source.mkdir()
                    foreign = source / 'independent.bin'
                    foreign.write_bytes(b'independent recreated source')
                    replacements.append(foreign)
                    return outcome
                with patch.object(local_build.raw_output_move, 'perform_output_move',
                                  side_effect=replace_source_after_completed_move), \
                     patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=validate), 0)
                self.assertEqual(len(replacements), 1)
                state = root / local_build.STATE_NAME
                current = self.state(root)
                recovery = state / 'recovery' / current['id']
                workspace = state / 'work' / current['id']
                self.assertEqual(current['public_output_promotion'], 'completed')
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')
                before = {path: path.read_bytes() for path in recovery.rglob('*') if path.is_file()}
                with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0), \
                     patch.object(local_build, 'MAX_VALIDATED_BUNDLES', 0):
                    local_build.managed_history(state, 'f' * 32)
                with patch.object(local_build, 'MAX_HISTORY_BYTES', 0):
                    with self.assertRaisesRegex(RuntimeError, 'protected local build history'):
                        local_build.managed_history(state, 'f' * 32)
                self.assertTrue(workspace.is_dir())
                self.assertEqual(replacements[0].read_bytes(), b'independent recreated source')
                self.assertEqual({path: path.read_bytes() for path in before}, before)
                if validate:
                    self.assertIsNotNone(local_build.committed_bundle(state, current['id']))

    def test_failed_private_withdrawal_never_deletes_a_recreated_source(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            move = local_build.move_build
            original = self.fake_step(root)
            recreated = []
            failure = subprocess.CalledProcessError(17, ['controlled failed validation'])
            def failed_matrix(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                    raise failure
            def recreate_after_withdrawal(directory, destination, **kwargs):
                result = move(directory, destination, **kwargs)
                if destination.name == 'rejected-build' and result:
                    foreign = directory / 'build/independent.bin'
                    foreign.parent.mkdir()
                    foreign.write_bytes(b'independent recreated private output')
                    recreated.append(foreign)
                return result
            with patch.object(local_build, 'move_build', side_effect=recreate_after_withdrawal), \
                 patch.object(local_build, 'run_step', side_effect=failed_matrix):
                with self.assertRaises(subprocess.CalledProcessError) as raised:
                    local_build.execute(root, [], validate=True)
                self.assertIs(raised.exception, failure)
            self.assertEqual(len(recreated), 1)
            current = self.state(root)
            state = root / local_build.STATE_NAME
            recovery = state / 'recovery' / current['id']
            self.assertIs(current['rejected_build_retained'], True)
            self.assertNotIn('promotion_certificate', current)
            before = {path: path.read_bytes() for path in recovery.rglob('*') if path.is_file()}
            with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0):
                local_build.managed_history(state, 'f' * 32)
            self.assertEqual(recreated[0].read_bytes(), b'independent recreated private output')
            self.assertEqual((recovery / 'rejected-build/libs/mod.jar').read_bytes(), b'candidate')
            self.assertEqual({path: path.read_bytes() for path in before}, before)

    def test_retention_keeps_workspace_and_recovery_metadata_together(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp).resolve()
            for index in range(1, 5):
                identity = str(index) * 32
                work = state / 'work' / identity
                recovery = state / 'recovery' / identity
                work.mkdir(parents=True)
                recovery.mkdir(parents=True)
                (work / 'source.txt').write_text('retained source')
                metadata = recovery / 'attempt.json'
                metadata.write_text(json.dumps({'id': identity, 'status': 'failed'}))
                os.utime(metadata, (index, index))
                os.utime(recovery, (index, index))
                os.utime(work, (10 - index, 10 - index))
            local_build.managed_history(state)
            local_build.managed_history(state)
            remaining_work = {path.name for path in (state / 'work').iterdir()}
            remaining_recovery = {path.name for path in (state / 'recovery').iterdir()}
            self.assertEqual(remaining_work, remaining_recovery)
            self.assertEqual(len(remaining_work), local_build.MAX_RECOVERY_ATTEMPTS)

    def test_unsupported_process_host_refuses_before_output_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            with patch.object(local_build, 'require_supported_host', side_effect=RuntimeError('unsupported host')), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(RuntimeError, 'unsupported host'):
                    local_build.execute(root, [], validate=True)
            run.assert_not_called()
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            state = root / local_build.STATE_NAME
            self.assertFalse((state / 'latest-attempt.json').exists())
            self.assertFalse((state / 'host-preflight.json').exists())
            if not sys.platform.startswith('linux'):
                self.assertFalse(state.exists())

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux initial probe recovery intent')
    def test_initial_linux_probe_uncertainty_blocks_later_probe_without_touching_old_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            state = root / local_build.STATE_NAME
            state.mkdir()
            journal = state / 'latest-attempt.json'
            previous_bytes = json.dumps({'id': 'a' * 32, 'status': 'failed'}).encode('ascii')
            journal.write_bytes(previous_bytes)
            with patch.object(local_build, 'require_supported_host',
                              side_effect=local_build.ContainmentCleanupError('unconfirmed native cleanup')) as probe, \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.ContainmentCleanupError):
                    local_build.execute(root, [], validate=True)
                intent = (state / 'host-preflight.json').read_bytes()
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'Initial Linux probe cleanup'):
                    local_build.execute(root, [], validate=True)
                self.assertEqual(probe.call_count, 1)
                run.assert_not_called()
            self.assertEqual((state / 'host-preflight.json').read_bytes(), intent)
            self.assertEqual(journal.read_bytes(), previous_bytes)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux initial probe recovery intent')
    def test_initial_linux_probe_proved_refusal_remains_retryable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            with patch.object(local_build, 'require_supported_host', side_effect=RuntimeError('proved refusal')):
                with self.assertRaisesRegex(RuntimeError, 'proved refusal'):
                    local_build.execute(root, [], validate=True)
            self.assertFalse((root / local_build.STATE_NAME / 'host-preflight.json').exists())
            with patch.object(local_build, 'require_supported_host'), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)

    def test_report_replaced_after_final_gate_cannot_be_published(self):
        for name in ('mixin-target.txt', 'mod-jar.txt'):
            with self.subTest(report=name), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                publish = local_build.publish_bundle
                def replace_report(*args, **kwargs):
                    report = kwargs['candidate_root'] / 'build/reports/verification' / name
                    report.write_bytes(b'not the report checked by the gates')
                    return publish(*args, **kwargs)
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                     patch.object(local_build, 'publish_bundle', side_effect=replace_report):
                    with self.assertRaisesRegex(RuntimeError, 'report changed before publishing'):
                        local_build.execute(root, [], validate=True)
                self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())
                self.assertEqual(self.state(root)['status'], 'failed')

    def test_unproven_cleanup_retains_workspace_and_blocks_retry(self):
        for fails in (False, True):
            with self.subTest(raises=fails), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                original = self.fake_step(root)
                def step(command, directory, environment, **kwargs):
                    original(command, directory, environment, **kwargs)
                    if self.is_gradle(command):
                        kwargs['completion_path'].unlink()
                        if fails:
                            raise TimeoutError('cleanup could not establish worker exit')
                with patch.object(local_build, 'run_step', side_effect=step):
                    with self.assertRaises((local_build.RecoveryRequired, TimeoutError)):
                        local_build.execute(root, [], validate=True)
                attempt = self.state(root)
                self.assertEqual(attempt['status'], 'cleanup-unresolved')
                self.assertIn('active_step', attempt)
                workspace = root / attempt['source_snapshot']
                self.assertEqual((workspace / 'build/libs/mod.jar').read_bytes(), b'candidate')
                recovery = root / attempt['recovery_directory']
                self.assertFalse((recovery / 'rejected-build').exists())
                self.assertFalse((recovery / 'previous-build').exists())
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.execute(root, [])
                    run.assert_not_called()
                self.assertTrue(workspace.is_dir())

    def test_reconciled_receipt_can_be_pruned_before_next_journal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            identity = 'a' * 32
            relative = 'recovery/' + identity + '/step-' + 'b' * 32 + '.json'
            receipt = state / relative
            receipt.parent.mkdir(parents=True)
            previous = {'id': identity, 'status': 'failed',
                        'active_step': {'completion_relative': relative}}
            (state / 'latest-attempt.json').write_text(json.dumps(previous))
            (receipt.parent / 'attempt.json').write_text(json.dumps(previous))
            receipt.write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                           'worker_pid': 123, 'worker_returncode': -9}))
            local_build.reconcile_previous(root, state)
            self.assertNotIn('active_step', self.state(root))
            with patch.object(local_build, 'MAX_HISTORY_BYTES', 0):
                local_build.managed_history(state)
            self.assertFalse(receipt.exists())
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)

    def test_recovery_initialization_failure_does_not_publish_an_empty_attempt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            write = local_build.atomic_json
            def fail_initial_metadata(path, value):
                if path.name == 'attempt.json' and path.parent.name.startswith('attempt-'):
                    raise OSError('synthetic metadata failure')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_initial_metadata), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(OSError):
                    local_build.execute(root, [])
                run.assert_not_called()
            state = root / local_build.STATE_NAME
            self.assertEqual(list((state / 'recovery').iterdir()), [])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, []), 0)

    def test_abandoned_staging_is_reclaimed_after_owner_reconciliation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            staging = [state / (prefix + '-' + 'a' * 32 + '.tmp') for prefix in ('attempt', 'bundle')]
            for path in staging:
                path.mkdir()
                (path / 'partial').write_bytes(b'incomplete staged data')
            unrelated = state / 'keep-unrecognized-data'
            unrelated.mkdir()
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            self.assertTrue(all(not path.exists() for path in staging))
            self.assertTrue(unrelated.is_dir())

    def test_recovery_diagnostic_is_actionable_without_exposing_option_values(self):
        output = io.StringIO()
        with patch.object(local_build, 'execute', side_effect=local_build.RecoveryRequired(
                'Local build has no process-cleanup receipt; reconcile it before retrying.')), \
             contextlib.redirect_stderr(output):
            self.assertEqual(local_build.main(['-Psecret=synthetic-private-value']), 1)
        self.assertIn('.local-validation/latest-attempt.json', output.getvalue())
        self.assertIn('do not remove', output.getvalue())
        self.assertNotIn('synthetic-private-value', output.getvalue())

    def test_preview_owner_loss_blocks_retry_without_replacing_real_attempt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            state = root / local_build.STATE_NAME
            state.mkdir()
            real_attempt = {'schema': 2, 'id': 'a' * 32, 'status': 'failed'}
            (state / 'latest-attempt.json').write_text(json.dumps(real_attempt))
            with patch.object(local_build, 'run_step', side_effect=TimeoutError('unproven cleanup')):
                with self.assertRaises(TimeoutError):
                    local_build.execute(root, ['--help'])
            self.assertEqual(self.state(root), real_attempt)
            self.assertEqual(self.state(root, 'latest-preview.json')['status'], 'cleanup-unresolved')
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            with patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.execute(root, [])
                run.assert_not_called()

    def test_post_commit_output_validation_error_keeps_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            move = local_build.certified_output_move
            def fail_promotion(directory, state, attempt, operation, **kwargs):
                if operation == 'private-promotion':
                    raise ValueError('synthetic invalid raw output path')
                return move(directory, state, attempt, operation, **kwargs)
            with patch.object(local_build, 'certified_output_move', side_effect=fail_promotion) as promote, \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            self.assertTrue(any(call.args[3] == 'private-promotion' for call in promote.call_args_list))
            self.assertEqual(self.state(root)['status'], 'validated')
            self.assertTrue((root / self.state(root)['validated_bundle'] / 'receipt.json').is_file())

    def test_preview_history_is_bounded_without_pruning_build_recovery(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                local_build.execute(root, [], validate=True)
            state = root / local_build.STATE_NAME
            retained_builds = list((state / 'recovery').iterdir())
            last_success = (state / 'last-validated.json').read_bytes()
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                for _ in range(5):
                    local_build.execute(root, ['--help'])
            self.assertEqual(len(list((state / 'preview-recovery').iterdir())), local_build.MAX_RECOVERY_ATTEMPTS)
            self.assertTrue(all(path.is_dir() for path in retained_builds))
            self.assertEqual((state / 'last-validated.json').read_bytes(), last_success)

    def test_malformed_older_preview_metadata_does_not_disable_valid_history_retention(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            records = []
            for identity, raw in (('a' * 32, b'{broken json'), ('b' * 32, b'\xffinvalid utf8')):
                directory = state / 'preview-recovery' / identity
                directory.mkdir(parents=True)
                metadata = directory / 'attempt.json'
                metadata.write_bytes(raw)
                records.append((metadata, raw))
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                for _ in range(5):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)
            self.assertLessEqual(len(list((state / 'preview-recovery').iterdir())),
                                 local_build.MAX_RECOVERY_ATTEMPTS)
            for metadata, raw in records:
                self.assertEqual(metadata.read_bytes(), raw)
            self.assertEqual(self.state(root, 'latest-preview.json')['status'], 'preview-completed')

    def test_malformed_active_step_is_protected_without_blocking_verified_history_pruning(self):
        for malformed in (None, False, '', [], {}, 'invalid', {'completion_relative': []}):
            with self.subTest(active=malformed), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                protected = state / 'preview-recovery' / ('a' * 32)
                protected.mkdir(parents=True)
                record = {'id': protected.name, 'preview': True, 'status': 'running', 'active_step': malformed}
                metadata = protected / 'attempt.json'
                metadata.write_text(json.dumps(record))
                retained = metadata.read_bytes()
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.completed_step(state, record)
                for index in range(5):
                    identity = str(index) * 32
                    directory = state / 'preview-recovery' / identity
                    directory.mkdir()
                    (directory / 'attempt.json').write_text(json.dumps(
                        {'id': identity, 'preview': True, 'status': 'preview-completed'}))
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.prune_preview_history(state, '4' * 32)
                self.assertLessEqual(len(list((state / 'preview-recovery').iterdir())),
                                     local_build.MAX_RECOVERY_ATTEMPTS)
                self.assertEqual(metadata.read_bytes(), retained)

    def test_independent_daemon_stop_requires_proof_without_rewriting_ordinary_journals(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            state = root / local_build.STATE_NAME
            state.mkdir()
            retained = {}
            for name, preview in (('latest-attempt.json', False), ('latest-preview.json', True)):
                record = {'id': 'a' * 32, 'status': 'cleanup-unresolved', 'preview': preview,
                          'active_step': {'completion_relative': ('preview-recovery' if preview else 'recovery') +
                                          '/' + 'a' * 32 + '/step-' + 'b' * 32 + '.json'}}
                path = state / name
                path.write_text(json.dumps(record))
                retained[path] = path.read_bytes()
            commands = []
            def step(command, *args, **kwargs):
                commands.append(command)
                self.receipt_only(command, *args, **kwargs)
            with patch.object(local_build, 'run_step', side_effect=step), \
                 patch.object(local_build, 'initial_linux_preflight') as probe:
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'stop was not started'):
                    local_build.execute(root, ['--stop', '--stacktrace'])
                self.assertEqual(commands, [])
                probe.assert_not_called()
            self.assertFalse((state / 'daemon-control/latest-preview.json').exists())
            completion_files = {}
            for path, raw in retained.items():
                self.assertEqual(path.read_bytes(), raw)
                record = json.loads(raw)
                completion = state / record['active_step']['completion_relative']
                completion.parent.mkdir(parents=True)
                local_build.write_cleanup_receipt(completion, 1234, 0)
                completion_files[path.name] = completion
            for missing in ('latest-attempt.json', 'latest-preview.json'):
                with self.subTest(only_missing_cleanup_proof=missing):
                    completion = completion_files[missing]
                    proof = completion.read_bytes()
                    completion.unlink()
                    try:
                        with patch.object(local_build, 'run_step', side_effect=step), \
                             patch.object(local_build, 'initial_linux_preflight') as probe:
                            with self.assertRaisesRegex(local_build.RecoveryRequired, 'stop was not started'):
                                local_build.execute(root, ['--stop'])
                            probe.assert_not_called()
                        self.assertEqual(commands, [])
                        self.assertFalse((state / 'daemon-control/latest-preview.json').exists())
                        for path, raw in retained.items():
                            self.assertEqual(path.read_bytes(), raw)
                    finally:
                        completion.write_bytes(proof)
            with local_build.checkout_lock(state), \
                 patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, ['--stop', '--stacktrace']), 0)
            self.assertEqual(len(commands), 2)
            self.assertIn('--stop', commands[-1])
            self.assertNotIn('clean', commands[-1])
            self.assertNotIn('build', commands[-1])
            for path, raw in retained.items():
                self.assertEqual(path.read_bytes(), raw)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            control = state / 'daemon-control/latest-preview.json'
            self.assertEqual(json.loads(control.read_text())['status'], 'preview-completed')
            self.assertFalse(local_build.independent_daemon_stop(['--stop', 'build']))
            with local_build.checkout_lock(state), patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(RuntimeError, 'owns this checkout'):
                    local_build.execute(root, ['--stop', 'build'])
                run.assert_not_called()

    def test_daemon_stop_uses_its_own_lock_while_an_ordinary_invocation_owns_the_checkout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            state = root / local_build.STATE_NAME
            with local_build.checkout_lock(state), \
                 patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                self.assertEqual(local_build.execute(root, ['--stop']), 0)
                self.assertEqual(run.call_count, 2)
                with self.assertRaisesRegex(RuntimeError, 'owns this checkout'):
                    local_build.execute(root, [])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertFalse((state / 'latest-attempt.json').exists())
            self.assertFalse((state / 'latest-preview.json').exists())
            self.assertEqual(json.loads((state / 'daemon-control/latest-preview.json').read_text())['status'],
                             'preview-completed')

    def test_active_or_unproved_daemon_control_blocks_new_builds_and_previews(self):
        for arguments in ([], ['--help']):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                state = root / local_build.STATE_NAME
                control = state / 'daemon-control'
                control.mkdir(parents=True)
                with local_build.checkout_lock(control), patch.object(local_build, 'run_step') as run:
                    with self.assertRaisesRegex(RuntimeError, 'owns this checkout'):
                        local_build.execute(root, arguments)
                    run.assert_not_called()
                with patch.object(local_build, 'run_step', side_effect=InterruptedError('lost stop caller')):
                    with self.assertRaises(InterruptedError):
                        local_build.execute(root, ['--stop'])
                path = control / 'latest-preview.json'
                previous = path.read_bytes()
                record = json.loads(previous)
                self.assertEqual(record['status'], 'cleanup-unresolved')
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.execute(root, arguments)
                    run.assert_not_called()
                self.assertEqual(path.read_bytes(), previous)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
                self.assertFalse((state / 'latest-attempt.json').exists())
                completion = control / record['active_step']['completion_relative']
                local_build.write_cleanup_receipt(completion, None, None)
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, arguments), 0)
                reconciled = json.loads(path.read_text())
                self.assertNotIn('active_step', reconciled)
                self.assertEqual(reconciled['status'], 'interrupted')

    def test_daemon_control_probe_intent_blocks_ordinary_work_and_stop_cannot_bypass_main_intent(self):
        for location, arguments in (('daemon-control', []), ('daemon-control', ['--help']),
                                    ('daemon-control', ['--stop']), ('', ['--stop'])):
            with self.subTest(location=location, arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                state = root / local_build.STATE_NAME
                target = state / location
                target.mkdir(parents=True)
                marker = target / 'host-preflight.json'
                marker.write_bytes(b'original unconfirmed probe intent')
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'Initial Linux probe cleanup'):
                        local_build.execute(root, arguments)
                    run.assert_not_called()
                self.assertEqual(marker.read_bytes(), b'original unconfirmed probe intent')
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_stop_checks_main_probe_marker_after_acquiring_control_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            state = root / local_build.STATE_NAME
            control = state / 'daemon-control'
            marker = state / 'host-preflight.json'
            lock = local_build.checkout_lock
            inserted = []

            @contextlib.contextmanager
            def interleaved_lock(directory, **kwargs):
                if directory == control and not inserted:
                    marker.write_bytes(b'earlier main probe cleanup is unconfirmed')
                    inserted.append(True)
                with lock(directory, **kwargs):
                    yield

            with patch.object(local_build, 'checkout_lock', side_effect=interleaved_lock), \
                 patch.object(local_build, 'initial_linux_preflight') as probe, \
                 patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.execute(root, ['--stop'])
                run.assert_not_called()
                probe.assert_not_called()
            self.assertEqual(inserted, [True])
            self.assertEqual(marker.read_bytes(), b'earlier main probe cleanup is unconfirmed')
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux initial probe admission')
    def test_main_probe_holds_control_lock_and_releases_it_before_build_steps(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            control = state / 'daemon-control'
            observations = []

            def probe():
                self.assertTrue((state / 'host-preflight.json').is_file())
                with self.assertRaisesRegex(RuntimeError, 'owns this checkout'):
                    with local_build.checkout_lock(control):
                        pass
                observations.append('probe-locked')

            original = self.fake_step(root)
            def step(*args, **kwargs):
                self.assertFalse((state / 'host-preflight.json').exists())
                with local_build.checkout_lock(control):
                    observations.append('control-released')
                with self.assertRaisesRegex(RuntimeError, 'owns this checkout'):
                    with local_build.checkout_lock(state):
                        pass
                original(*args, **kwargs)

            with patch.object(local_build, 'require_supported_host', side_effect=probe), \
                 patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, []), 0)
            self.assertEqual(observations, ['probe-locked', 'control-released', 'control-released'])

    def test_build_step_journal_failure_restores_output_before_supervisor_entry(self):
        for replaced in (False, True):
            with self.subTest(journal_replaced=replaced), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                write = local_build.atomic_json
                refused = []
                def fail_build_step(path, value):
                    if (path.name == 'latest-attempt.json' and value.get('previous_build_retained')
                            and 'active_step' in value and not refused):
                        refused.append(True)
                        if replaced:
                            write(path, value)
                        raise OSError('synthetic build-step journal failure')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=fail_build_step), \
                     patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                    with self.assertRaisesRegex(OSError, 'build-step journal failure'):
                        local_build.execute(root, [])
                    self.assertEqual(run.call_count, 1)
                attempt = self.state(root)
                self.assertEqual(refused, [True])
                self.assertTrue(attempt['previous_build_restored'])
                self.assertNotIn('active_step', attempt)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
                self.assertFalse((root / attempt['recovery_directory'] / 'rejected-build').exists())

    def test_admission_guard_exit_failure_retires_only_its_undispatched_reference(self):
        for preview in (False, True):
            with self.subTest(preview=preview), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                journal = 'latest-preview.json' if preview else 'latest-attempt.json'
                attempt = {'schema': 2, 'id': 'a' * 32, 'status': 'running', 'preview': preview}
                prior_build = {'completion_relative': 'recovery/' + 'a' * 32 + '/step-' + 'b' * 32 + '.json'}
                if not preview:
                    attempt['raw_output_transition'] = {'state': 'migrated', 'build_step': prior_build}
                recovery = local_build.initialize_recovery(state, attempt)
                local_build.atomic_json(state / journal, attempt)
                original = (state / journal).read_bytes()
                @contextlib.contextmanager
                def guard():
                    yield
                    self.assertIn('active_step', self.state(root, journal))
                    raise OSError('synthetic admission unlock failure')
                with patch.object(local_build, 'run_step') as run, \
                     patch.object(local_build, 'write_cleanup_receipt', wraps=local_build.write_cleanup_receipt) as proof:
                    with self.assertRaisesRegex(OSError, 'admission unlock failure'):
                        local_build.run_attempt_step(['fixture'], root, {}, state, recovery, attempt,
                                                     lambda: None, journal, record_build_step=not preview,
                                                     admission_guard=guard)
                    run.assert_not_called()
                    proof.assert_not_called()
                self.assertNotIn('active_step', attempt)
                self.assertEqual((state / journal).read_bytes(), original)
                if not preview:
                    self.assertEqual(attempt['raw_output_transition']['build_step'], prior_build)

    def test_guard_exit_rollback_failure_requires_an_actual_no_worker_receipt(self):
        for receipt_failure in (False, True):
            with self.subTest(receipt_failure=receipt_failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                attempt = {'schema': 2, 'id': 'a' * 32, 'status': 'running'}
                recovery = local_build.initialize_recovery(state, attempt)
                journal = state / 'latest-attempt.json'
                local_build.atomic_json(journal, attempt)
                write = local_build.atomic_json
                def fail_rollback(path, value):
                    if path == journal and 'active_step' not in value:
                        raise OSError('synthetic rollback failure')
                    return write(path, value)
                @contextlib.contextmanager
                def guard():
                    yield
                    raise OSError('synthetic admission unlock failure')
                proof_guard = (patch.object(local_build, 'write_cleanup_receipt',
                                            side_effect=OSError('synthetic receipt failure'))
                               if receipt_failure else contextlib.nullcontext())
                with patch.object(local_build, 'atomic_json', side_effect=fail_rollback), proof_guard, \
                     patch.object(local_build, 'run_step') as run:
                    with self.assertRaisesRegex(OSError, 'admission unlock failure'):
                        local_build.run_attempt_step(['fixture'], root, {}, state, recovery, attempt,
                                                     lambda: None, admission_guard=guard)
                    run.assert_not_called()
                self.assertIn('active_step', self.state(root))
                if receipt_failure:
                    before = journal.read_bytes()
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.reconcile_previous(root, state)
                    self.assertEqual(journal.read_bytes(), before)
                else:
                    proof = local_build.completed_step(state, self.state(root))
                    self.assertIsNone(proof['worker_pid'])
                    self.assertIsNone(proof['worker_returncode'])
                    local_build.reconcile_previous(root, state)
                    self.assertNotIn('active_step', self.state(root))

    def test_build_guard_exit_failure_restores_output_and_allows_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'old raw output')
            guard = local_build.reconcile_daemon_control
            refused = []
            @contextlib.contextmanager
            def fail_build_guard_exit(directory, state, **options):
                with guard(directory, state, **options) as control:
                    yield control
                journal = state / 'latest-attempt.json'
                if journal.is_file():
                    attempt = json.loads(journal.read_text())
                    if 'active_step' in attempt and 'build_step' in attempt.get('raw_output_transition', {}) and not refused:
                        refused.append(True)
                        raise OSError('synthetic build admission unlock failure')
            with patch.object(local_build, 'reconcile_daemon_control', side_effect=fail_build_guard_exit), \
                 patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                with self.assertRaisesRegex(OSError, 'build admission unlock failure'):
                    local_build.execute(root, [])
                self.assertEqual(run.call_count, 1)
            attempt = self.state(root)
            self.assertEqual(refused, [True])
            self.assertEqual(attempt['status'], 'failed')
            self.assertNotIn('active_step', attempt)
            self.assertNotIn('build_step', attempt['raw_output_transition'])
            self.assertTrue(attempt['previous_build_restored'])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'old raw output')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, []), 0)

    def test_closed_progress_stream_preserves_build_result_and_cleanup(self):
        for outcome in ('success', 'failure', 'cancellation'):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                progress = io.StringIO()
                calls = []
                def runtime(command, *, completion_path, **kwargs):
                    calls.append(command)
                    if len(calls) == 1:
                        local_build.write_cleanup_receipt(completion_path, None, None)
                        progress.close()
                        return 0
                    if outcome == 'cancellation':
                        local_build.write_cleanup_receipt(completion_path, None, None)
                        raise InterruptedError('proved prelaunch cancellation')
                    code = 9 if outcome == 'failure' else 0
                    self.outputs(root, b'worker output')
                    local_build.write_cleanup_receipt(completion_path, 1234, code)
                    return code
                expected = InterruptedError if outcome == 'cancellation' else subprocess.CalledProcessError
                with contextlib.redirect_stdout(progress), \
                     patch.object(local_build, 'require_supported_host'), \
                     patch.object(local_build, 'gradle_command', return_value=[sys.executable, '-c', 'pass']), \
                     patch.object(local_build, 'run_runtime', side_effect=runtime):
                    if outcome == 'success':
                        self.assertEqual(local_build.execute(root, []), 0)
                    else:
                        with self.assertRaises(expected) as caught:
                            local_build.execute(root, [])
                self.assertTrue(progress.closed)
                self.assertEqual(len(calls), 2)
                attempt = self.state(root)
                self.assertEqual(attempt['status'], 'candidate-built' if outcome == 'success' else 'failed')
                self.assertNotIn('active_step', attempt)
                recovery = root / attempt['recovery_directory']
                if outcome == 'cancellation':
                    self.assertTrue(attempt['previous_build_restored'])
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
                    self.assertFalse((recovery / 'rejected-build').exists())
                elif outcome == 'failure':
                    self.assertEqual(caught.exception.returncode, 9)
                    self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'previous')
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'worker output')
                    self.assertTrue(attempt['raw_output_ownership_pending'])
                    self.assertFalse((recovery / 'rejected-build').exists())
                else:
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'worker output')
                    self.assertFalse((recovery / 'rejected-build').exists())

    def test_prelaunch_cancellation_proves_no_runtime_entry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            runtimes = []
            def cancel_admitted_build():
                transition = self.state(root).get('raw_output_transition', {})
                if len(runtimes) == 1 and 'build_step' in transition:
                    raise InterruptedError('synthetic cancellation before supervision')
            def runtime(command, *, completion_path, **kwargs):
                runtimes.append(command)
                local_build.write_cleanup_receipt(completion_path, None, None)
                return 0
            with patch.object(local_build, 'run_runtime', side_effect=runtime):
                with self.assertRaisesRegex(InterruptedError, 'cancellation before supervision'):
                    local_build.execute(root, [], check_cancellation=cancel_admitted_build)
            self.assertEqual(len(runtimes), 1)
            attempt = self.state(root)
            self.assertEqual(attempt['status'], 'failed')
            self.assertNotIn('active_step', attempt)
            self.assertTrue(attempt['previous_build_restored'])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_run_step_enters_supervision_without_writing_progress(self):
        with patch.object(local_build, 'status_message') as status, \
             patch.object(local_build, 'run_runtime', return_value=0) as runtime:
            local_build.run_step(['gradle'], ROOT, {})
        status.assert_not_called()
        runtime.assert_called_once()

    def test_migrated_state_write_failure_immediately_restores_no_worker_output(self):
        for replaced in (False, True):
            with self.subTest(replaced=replaced), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                write = local_build.atomic_json
                refused = []
                def fail_migrated(path, value):
                    transition = value.get('raw_output_transition', {})
                    if (path.name == 'latest-attempt.json' and transition.get('state') == 'migrated'
                            and 'build_step' not in transition and not refused):
                        refused.append(True)
                        if replaced:
                            write(path, value)
                        raise PermissionError('synthetic migrated-state persistence failure')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=fail_migrated), \
                     patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                    with self.assertRaisesRegex(PermissionError, 'migrated-state persistence failure'):
                        local_build.execute(root, [])
                    self.assertEqual(run.call_count, 1)
                attempt = self.state(root)
                self.assertTrue(attempt['previous_build_restored'])
                self.assertEqual(attempt['raw_output_transition']['state'], 'complete')
                self.assertNotIn('build_step', attempt['raw_output_transition'])
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_known_dispatch_write_failure_does_not_require_a_nonexistent_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'old raw output')
            write = local_build.atomic_json
            refused = []
            def fail_dispatch(path, value):
                if (path.name == 'latest-attempt.json' and
                        'build_step' in value.get('raw_output_transition', {}) and not refused):
                    refused.append(True)
                    self.outputs(root, b'competing output')
                    raise PermissionError('synthetic dispatch journal refusal')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_dispatch), \
                 patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                with self.assertRaisesRegex(PermissionError, 'dispatch journal refusal'):
                    local_build.execute(root, [])
                self.assertEqual(run.call_count, 1)
            attempt = self.state(root)
            self.assertNotIn('active_step', attempt)
            self.assertNotIn('build_step', attempt['raw_output_transition'])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'competing output')
            # Simulate the competing producer moving its own output away. The
            # old migration can now recover without inventing a step receipt.
            os.replace(root / 'build', root / 'competing-build')
            local_build.reconcile_previous(root, root / local_build.STATE_NAME)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'old raw output')
            self.assertEqual((root / 'competing-build/libs/mod.jar').read_bytes(), b'competing output')

    def test_closed_stderr_preserves_committed_validation_and_warning(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'independent live output')
            diagnostic = io.StringIO()
            diagnostic.close()
            with contextlib.redirect_stderr(diagnostic), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            attempt = self.state(root)
            self.assertEqual(attempt['status'], 'validated')
            self.assertTrue(attempt['bookkeeping_warnings'])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent live output')
            bundle = root / attempt['validated_bundle']
            self.assertEqual((bundle / 'files/libs/mod.jar').read_bytes(), b'candidate')

    def test_committed_bundle_retains_exact_private_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'earlier live report')
            original = self.fake_step(root)
            diagnostics = {'reports/tests/index.html': b'private report bytes',
                           'test-results/test/TEST-fixture.xml': b'private test result bytes'}
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    for name, payload in diagnostics.items():
                        path = directory / 'build' / name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(payload)
            with patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            attempt = self.state(root)
            bundle = root / attempt['validated_bundle']
            receipt = json.loads((bundle / 'receipt.json').read_text())
            for name, payload in diagnostics.items():
                relative = 'files/' + name
                self.assertEqual((bundle / relative).read_bytes(), payload)
                self.assertEqual(receipt['files_sha256'][relative], hashlib.sha256(payload).hexdigest())
            self.assertEqual((root / 'build/reports/verification/mod-jar.txt').read_bytes(), b'earlier live report')
            self.assertFalse((root / 'build/reports/tests/index.html').exists())
            self.assertFalse((root / attempt['source_snapshot']).exists())

    def test_cleanup_receipt_requires_consistent_exact_worker_field_types(self):
        invalid = [(None, 7), (None, False), (True, 0), (0, 0), (-1, 0),
                   (1.0, 0), (7, None), (7, False), (7, '0')]
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp).resolve()
            identity = 'a' * 32
            receipt = state / 'preview-recovery' / identity / ('step-' + 'b' * 32 + '.json')
            receipt.parent.mkdir(parents=True)
            attempt = {'id': identity, 'preview': True, 'status': 'interrupted',
                       'active_step': {'completion_relative': receipt.relative_to(state).as_posix()}}
            metadata = receipt.parent / 'attempt.json'
            metadata.write_text(json.dumps(attempt))
            for pid, code in invalid:
                with self.subTest(pid=pid, returncode=code):
                    receipt.write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                                   'worker_pid': pid, 'worker_returncode': code}))
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.completed_step(state, attempt)
                    with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 1), \
                         self.assertRaises(local_build.RecoveryRequired):
                        local_build.prune_preview_history(state, 'c' * 32)
                    self.assertTrue(receipt.is_file())
                    self.assertTrue(metadata.is_file())
            for pid, code in [(None, None), (7, 0), (7, -9)]:
                receipt.write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                               'worker_pid': pid, 'worker_returncode': code}))
                self.assertEqual(local_build.completed_step(state, attempt)['worker_pid'], pid)

    def test_receipt_metadata_error_preserves_original_failure_and_private_workspace(self):
        for boundary in ('link-check', 'is-file'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                failed_receipt = []
                original_step = self.fake_step(root)
                error = subprocess.CalledProcessError(17, ['synthetic validation gate'])
                def step(command, directory, environment, **kwargs):
                    original_step(command, directory, environment, **kwargs)
                    if self.command_name(command) == 'unittest':
                        failed_receipt.append(kwargs['completion_path'])
                        raise error
                original_link = local_build.is_link_or_junction
                original_file = Path.is_file
                def checked_link(path):
                    if boundary == 'link-check' and path in failed_receipt:
                        raise PermissionError('synthetic receipt metadata refusal')
                    return original_link(path)
                def checked_file(path):
                    if boundary == 'is-file' and path in failed_receipt:
                        raise PermissionError('synthetic receipt metadata refusal')
                    return original_file(path)
                with patch.object(local_build, 'run_step', side_effect=step), \
                     patch.object(local_build, 'is_link_or_junction', side_effect=checked_link), \
                     patch.object(Path, 'is_file', checked_file):
                    with self.assertRaises(subprocess.CalledProcessError) as caught:
                        local_build.execute(root, [], validate=True)
                self.assertIs(caught.exception, error)
                attempt = self.state(root)
                self.assertEqual(attempt['status'], 'cleanup-unresolved')
                self.assertIn('active_step', attempt)
                workspace = root / attempt['source_snapshot']
                self.assertEqual((workspace / 'build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertFalse((root / attempt['recovery_directory'] / 'rejected-build').exists())

    def test_single_build_proof_observation_cannot_withdraw_competing_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'old raw output')
            build_reference = []
            reads = []
            def step(command, directory, environment, **kwargs):
                self.receipt_only(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    build_reference.append(kwargs['completion_path'].relative_to(root / local_build.STATE_NAME).as_posix())
                    self.outputs(root, b'competing output')
                    raise InterruptedError('synthetic no-worker cancellation')
            original = local_build.completed_step
            def completed(state, attempt):
                reference = attempt.get('active_step', {}).get('completion_relative')
                if reference in build_reference:
                    reads.append(reference)
                    if len(reads) == 1:
                        raise local_build.RecoveryRequired('synthetic transient receipt read failure')
                return original(state, attempt)
            with patch.object(local_build, 'run_step', side_effect=step), \
                 patch.object(local_build, 'completed_step', side_effect=completed):
                with self.assertRaises(InterruptedError):
                    local_build.execute(root, [])
            attempt = self.state(root)
            self.assertEqual(len(reads), 1)
            self.assertEqual(attempt['status'], 'cleanup-unresolved')
            self.assertIn('active_step', attempt)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'competing output')
            recovery = root / attempt['recovery_directory']
            self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
            self.assertFalse((recovery / 'rejected-build').exists())

    def test_preview_metadata_repair_must_precede_replacing_its_journal(self):
        for arguments in (['--help'],):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, arguments), 0)
                state = root / local_build.STATE_NAME
                if arguments == ['--stop']:
                    state = state / 'daemon-control'
                journal = state / 'latest-preview.json'
                previous = journal.read_bytes()
                identity = json.loads(previous)['id']
                metadata = state / 'preview-recovery' / identity / 'attempt.json'
                metadata.unlink()
                write = local_build.atomic_json
                def fail_repair(path, value):
                    if path == metadata:
                        raise PermissionError('synthetic preview repair refusal')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=fail_repair), \
                     patch.object(local_build, 'initial_linux_preflight') as probe, \
                     patch.object(local_build, 'run_step') as run:
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'before replacing its journal'):
                        local_build.execute(root, arguments)
                    run.assert_not_called()
                    self.assertEqual(probe.call_count, int(sys.platform.startswith('linux')))
                self.assertEqual(journal.read_bytes(), previous)
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, arguments), 0)
                self.assertEqual(json.loads(metadata.read_text())['id'], identity)

    def test_stop_preserves_terminal_history_without_requiring_old_metadata_repair(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--stop']), 0)
                state = root / local_build.STATE_NAME / 'daemon-control'
                journal = state / 'latest-preview.json'
                previous = journal.read_bytes()
                identity = json.loads(previous)['id']
                metadata = state / 'preview-recovery' / identity / 'attempt.json'
                metadata.unlink()
                receipts = {path: path.read_bytes() for path in metadata.parent.iterdir() if path.is_file()}
                write = local_build.atomic_json
                def refuse_old_history(path, value):
                    if path == metadata:
                        raise PermissionError('controlled old preview metadata write refusal')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=refuse_old_history):
                    if interrupted:
                        with patch.object(local_build, 'execute_preview', side_effect=InterruptedError), \
                             patch.object(local_build, 'run_step') as run:
                            with self.assertRaises(InterruptedError):
                                local_build.execute(root, ['--stop'])
                            run.assert_not_called()
                        self.assertEqual(journal.read_bytes(), previous)
                    with patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                        self.assertEqual(local_build.execute(root, ['--stop']), 0)
                        self.assertEqual(run.call_count, 2)
                archive = state / 'retained-preview-journals' / (identity + '.json')
                self.assertEqual(archive.read_bytes(), previous)
                self.assertNotEqual(json.loads(journal.read_bytes())['id'], identity)
                self.assertFalse(metadata.exists())
                self.assertEqual({path: path.read_bytes() for path in receipts}, receipts)

    def test_stop_history_handoff_refuses_conflicting_or_unwritable_archive(self):
        for obstruction in ('different-bytes', 'write-failure', 'unproved-cleanup'):
            with self.subTest(obstruction=obstruction), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--stop']), 0)
                state = root / local_build.STATE_NAME / 'daemon-control'
                journal = state / 'latest-preview.json'
                value = json.loads(journal.read_bytes())
                metadata = state / 'preview-recovery' / value['id'] / 'attempt.json'
                metadata.unlink()
                archive = state / 'retained-preview-journals' / (value['id'] + '.json')
                if obstruction == 'different-bytes':
                    archive.parent.mkdir()
                    original_bytes = journal.read_bytes()
                    self.assertTrue(original_bytes.endswith(b'\n'))
                    # Keep the length unchanged so the bounded reader reaches
                    # the exact-byte conflict check after valid JSON parsing.
                    archive.write_bytes(b'\n' + original_bytes[:-1])
                    self.assertEqual(json.loads(archive.read_bytes()), value)
                    archived = archive.read_bytes()
                if obstruction == 'unproved-cleanup':
                    value.update(status='cleanup-unresolved', active_step={
                        'completion_relative': 'preview-recovery/' + value['id'] + '/step-' + 'c' * 32 + '.json'})
                    local_build.atomic_json(journal, value)
                previous = journal.read_bytes()
                write, opened = local_build.atomic_json, Path.open
                def refuse_old_history(path, value):
                    if path == metadata:
                        raise PermissionError('controlled old preview metadata write refusal')
                    return write(path, value)
                def refuse_archive(path, *args, **kwargs):
                    if (obstruction == 'write-failure' and args[:1] == ('xb',)
                            and path.parent in (archive.parent, state / 'retained-preview-staging')):
                        raise PermissionError('controlled archive storage refusal')
                    return opened(path, *args, **kwargs)
                with patch.object(local_build, 'atomic_json', side_effect=refuse_old_history), \
                     patch.object(Path, 'open', refuse_archive), patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.execute(root, ['--stop'])
                    run.assert_not_called()
                self.assertEqual(journal.read_bytes(), previous)
                self.assertFalse(metadata.exists())
                if obstruction == 'different-bytes':
                    self.assertEqual(archive.read_bytes(), archived)
                else:
                    self.assertFalse(archive.exists())

    def test_retained_stop_history_protects_original_receipts_and_enforces_budgets(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME / 'daemon-control'
            write = local_build.atomic_json
            blocked = set()
            def refuse_old_history(path, value):
                if path in blocked:
                    raise PermissionError('controlled protected history write refusal')
                return write(path, value)
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--stop']), 0)
            histories = {}
            for unused in range(2):
                raw = (state / 'latest-preview.json').read_bytes()
                identity = json.loads(raw)['id']
                recovery = state / 'preview-recovery' / identity
                metadata = recovery / 'attempt.json'
                metadata.unlink()
                blocked.add(metadata)
                histories[identity] = (raw, {path: path.read_bytes() for path in recovery.iterdir()})
                with patch.object(local_build, 'atomic_json', side_effect=refuse_old_history), \
                     patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--stop']), 0)
            current = (state / 'latest-preview.json').read_bytes()
            current_id = json.loads(current)['id']
            current_metadata = state / 'preview-recovery' / current_id / 'attempt.json'
            current_metadata.unlink()
            blocked.add(current_metadata)
            with patch.object(local_build, 'atomic_json', side_effect=refuse_old_history), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.execute(root, ['--stop'])
                run.assert_not_called()
            self.assertEqual((state / 'latest-preview.json').read_bytes(), current)
            self.assertFalse((state / 'retained-preview-journals' / (current_id + '.json')).exists())
            # A repaired metadata file does not authorize pruning the receipts
            # still bound to the separately retained terminal history unit.
            for identity, (raw, receipts) in histories.items():
                (state / 'preview-recovery' / identity / 'attempt.json').write_bytes(raw)
            with self.assertRaises(local_build.RecoveryRequired):
                local_build.prune_preview_history(state, current_id)
            for identity, (raw, receipts) in histories.items():
                self.assertEqual((state / 'retained-preview-journals' / (identity + '.json')).read_bytes(), raw)
                self.assertEqual({path: path.read_bytes() for path in receipts}, receipts)
            # Existing protected history is checked before a new worker can be
            # admitted, even when this stop's own auxiliary record is healthy.
            current_metadata.write_bytes(current)
            with patch.object(local_build, 'MAX_HISTORY_BYTES', 1), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'disk budget'):
                    local_build.execute(root, ['--stop'])
                run.assert_not_called()
            self.assertEqual((state / 'latest-preview.json').read_bytes(), current)

    def test_stop_archive_copy_failure_after_creation_allows_a_bounded_retry(self):
        for failure in ('short-write', 'flush', 'fsync'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--stop']), 0)
                state = root / local_build.STATE_NAME / 'daemon-control'
                journal = state / 'latest-preview.json'
                previous = journal.read_bytes()
                identity = json.loads(previous)['id']
                metadata = state / 'preview-recovery' / identity / 'attempt.json'
                metadata.unlink()
                receipts = {path: path.read_bytes() for path in metadata.parent.iterdir()}
                archive = state / 'retained-preview-journals' / (identity + '.json')
                staging = state / 'retained-preview-staging'
                write, opened, synced = local_build.atomic_json, Path.open, os.fsync
                staged_paths, staged_descriptors = [], set()

                def refuse_old_history(path, value):
                    if path == metadata:
                        raise PermissionError('controlled old preview metadata write refusal')
                    return write(path, value)

                class InterruptedWriter:
                    def __init__(self, stream):
                        self.stream = stream

                    def write(self, data):
                        if failure == 'short-write':
                            return self.stream.write(data[:max(1, len(data) // 2)])
                        return self.stream.write(data)

                    def flush(self):
                        self.stream.flush()
                        if failure == 'flush':
                            raise OSError('controlled archive flush refusal')

                    def fileno(self):
                        return self.stream.fileno()

                @contextlib.contextmanager
                def interrupted_archive(path, *args, **kwargs):
                    with opened(path, *args, **kwargs) as stream:
                        if path.name.startswith('.retaining-') and args[:1] == ('xb',):
                            staged_paths.append(path)
                            staged_descriptors.add(stream.fileno())
                            yield InterruptedWriter(stream)
                        else:
                            yield stream

                def refuse_sync(descriptor):
                    if failure == 'fsync' and descriptor in staged_descriptors:
                        raise OSError('controlled archive fsync refusal')
                    return synced(descriptor)

                with patch.object(local_build, 'atomic_json', side_effect=refuse_old_history):
                    with patch.object(Path, 'open', interrupted_archive), \
                         patch.object(os, 'fsync', side_effect=refuse_sync), \
                         patch.object(local_build, 'run_step') as run:
                        with self.assertRaises(local_build.RecoveryRequired):
                            local_build.execute(root, ['--stop'])
                        run.assert_not_called()
                    self.assertEqual(len(staged_paths), 1)
                    leftover = staged_paths[0]
                    self.assertEqual(leftover.parent, staging)
                    retained_bytes = leftover.read_bytes()
                    self.assertTrue(retained_bytes)
                    self.assertEqual(journal.read_bytes(), previous)
                    self.assertFalse(archive.exists())
                    with patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                        self.assertEqual(local_build.execute(root, ['--stop']), 0)
                        self.assertEqual(run.call_count, 2)
                self.assertEqual(archive.read_bytes(), previous)
                self.assertEqual(leftover.read_bytes(), retained_bytes)
                self.assertNotEqual(json.loads(journal.read_bytes())['id'], identity)
                self.assertFalse(metadata.exists())
                self.assertEqual({path: path.read_bytes() for path in receipts}, receipts)

    def test_stop_archive_staging_is_accounted_without_becoming_cleanup_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--stop']), 0)
            state = root / local_build.STATE_NAME / 'daemon-control'
            journal = state / 'latest-preview.json'
            previous = journal.read_bytes()
            value = json.loads(previous)
            staging = state / 'retained-preview-staging'
            staging.mkdir(exist_ok=True)
            leftover = staging / ('.retaining-' + 'a' * 32 + '.tmp')
            leftover.write_bytes(b'partial archive evidence')
            self.assertEqual(local_build.retained_stop_history(state), set())
            with patch.object(local_build, 'MAX_HISTORY_BYTES', leftover.stat().st_size - 1), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'disk budget'):
                    local_build.execute(root, ['--stop'])
                run.assert_not_called()
            metadata = state / 'preview-recovery' / value['id'] / 'attempt.json'
            metadata.unlink()
            write = local_build.atomic_json

            def refuse_old_history(path, data):
                if path == metadata:
                    raise PermissionError('controlled old preview metadata write refusal')
                return write(path, data)

            with patch.object(local_build, 'MAX_STOP_JOURNAL_STAGING_FILES', 1), \
                 patch.object(local_build, 'atomic_json', side_effect=refuse_old_history), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.execute(root, ['--stop'])
                run.assert_not_called()
            self.assertEqual(journal.read_bytes(), previous)
            self.assertEqual(list(staging.iterdir()), [leftover])
            self.assertEqual(leftover.read_bytes(), b'partial archive evidence')

    def test_stop_archive_retry_preserves_legacy_incomplete_staging(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--stop']), 0)
            state = root / local_build.STATE_NAME / 'daemon-control'
            journal = state / 'latest-preview.json'
            previous = journal.read_bytes()
            identity = json.loads(previous)['id']
            metadata = state / 'preview-recovery' / identity / 'attempt.json'
            metadata.unlink()
            directory = state / 'retained-preview-journals'
            directory.mkdir()
            leftover = directory / ('.retaining-' + 'b' * 32 + '.tmp')
            leftover.write_bytes(b'incomplete legacy archive')
            self.assertEqual(local_build.retained_stop_history(state), set())
            write = local_build.atomic_json

            def refuse_old_history(path, value):
                if path == metadata:
                    raise PermissionError('controlled old preview metadata write refusal')
                return write(path, value)

            with patch.object(local_build, 'atomic_json', side_effect=refuse_old_history), \
                 patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--stop']), 0)
            self.assertEqual((directory / (identity + '.json')).read_bytes(), previous)
            self.assertEqual(leftover.read_bytes(), b'incomplete legacy archive')
            self.assertEqual(local_build.retained_stop_history(state), {identity})

    def test_matrix_diagnostic_inventory_stops_the_stream_at_its_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp).resolve() / 'private-workspace'
            source = workspace / local_build.STATE_NAME / 'mixin-matrix'
            source.mkdir(parents=True)
            consumed, closed = [], []

            class Entry:
                def __init__(self, name):
                    self.name = name
                    self.path = str(source / name)

            @contextlib.contextmanager
            def streaming_entries(path):
                self.assertEqual(path, source)
                def entries():
                    for name in ('observed.json', 'diagnostics-first.json', 'diagnostics-next.json'):
                        consumed.append(name)
                        yield Entry(name)
                    raise AssertionError('diagnostic scan continued beyond the matching entry limit')
                try:
                    yield entries()
                finally:
                    closed.append(True)

            with patch.object(os, 'scandir', streaming_entries), \
                 patch.object(Path, 'iterdir', side_effect=AssertionError('bulk directory listing is unbounded')), \
                 patch.object(local_build, 'MAX_MATRIX_DIAGNOSTICS', 1):
                with self.assertRaisesRegex(ValueError, 'entry limit'):
                    local_build.unvalidated_matrix_diagnostic_sources(workspace)
            self.assertEqual(consumed, ['observed.json', 'diagnostics-first.json', 'diagnostics-next.json'])
            self.assertEqual(closed, [True])

    def test_unavailable_terminal_preview_history_does_not_block_unrelated_build(self):
        for validate in (False, True):
            for variant in ('missing-category', 'missing-attempt', 'category-file',
                            'attempt-file', 'metadata-directory'):
                with self.subTest(validate=validate, variant=variant), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                        self.assertEqual(local_build.execute(root, ['--help']), 0)
                    state = root / local_build.STATE_NAME
                    journal = state / 'latest-preview.json'
                    retained = journal.read_bytes()
                    category = state / 'preview-recovery'
                    recovery = category / json.loads(retained)['id']
                    metadata = recovery / 'attempt.json'
                    if variant in ('missing-category', 'category-file'):
                        local_build.remove_tree(category)
                        if variant == 'category-file':
                            category.write_bytes(b'wrong-type auxiliary category')
                    elif variant in ('missing-attempt', 'attempt-file'):
                        local_build.remove_tree(recovery)
                        if variant == 'attempt-file':
                            recovery.write_bytes(b'wrong-type auxiliary attempt')
                    else:
                        metadata.unlink()
                        metadata.mkdir()
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                        self.assertEqual(local_build.execute(root, [], validate=validate), 0)
                    self.assertEqual(journal.read_bytes(), retained)
                    with patch.object(local_build, 'initial_linux_preflight') as probe, \
                         patch.object(local_build, 'run_step') as run:
                        with self.assertRaises(local_build.RecoveryRequired):
                            local_build.execute(root, ['--help'])
                        self.assertEqual(probe.call_count, int(sys.platform.startswith('linux')))
                        run.assert_not_called()
                    self.assertEqual(journal.read_bytes(), retained)

    def test_unavailable_completed_daemon_history_allows_ordinary_work_but_refuses_new_stop(self):
        for variant in ('missing-category', 'missing-attempt', 'category-file',
                        'attempt-file', 'metadata-directory'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--stop']), 0)
                control = root / local_build.STATE_NAME / 'daemon-control'
                journal = control / 'latest-preview.json'
                retained = journal.read_bytes()
                category = control / 'preview-recovery'
                recovery = category / json.loads(retained)['id']
                metadata = recovery / 'attempt.json'
                if variant in ('missing-category', 'category-file'):
                    local_build.remove_tree(category)
                    if variant == 'category-file':
                        category.write_bytes(b'wrong-type auxiliary category')
                elif variant in ('missing-attempt', 'attempt-file'):
                    local_build.remove_tree(recovery)
                    if variant == 'attempt-file':
                        recovery.write_bytes(b'wrong-type auxiliary attempt')
                else:
                    metadata.unlink()
                    metadata.mkdir()
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, []), 0)
                self.assertEqual(journal.read_bytes(), retained)
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.execute(root, ['--stop'])
                    self.assertEqual(run.call_count, 0)
                self.assertEqual(journal.read_bytes(), retained)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux preflight ordering')
    def test_linux_preflight_failure_does_not_repair_or_restore_previous_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            identity = 'a' * 32
            recovery = state / 'recovery' / identity
            recovery.mkdir(parents=True)
            self.outputs(root, b'old raw output')
            os.replace(root / 'build', recovery / 'previous-build')
            attempt = {'schema': 2, 'id': identity, 'status': 'running',
                       'previous_build_retained': True,
                       'raw_output_transition': {'state': 'migrated'}}
            journal = state / 'latest-attempt.json'
            local_build.atomic_json(journal, attempt)
            local_build.atomic_json(recovery / 'attempt.json', attempt)
            retained = journal.read_bytes()
            with patch.object(local_build, 'require_supported_host',
                              side_effect=RuntimeError('synthetic Linux host preflight refusal')), \
                 patch.object(local_build, 'restore_build_without_replacement') as restore, \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(RuntimeError, 'host preflight refusal'):
                    local_build.execute(root, [])
                restore.assert_not_called()
                self.assertEqual(run.call_count, 0)
            self.assertEqual(journal.read_bytes(), retained)
            self.assertEqual((recovery / 'attempt.json').read_bytes(), retained)
            self.assertFalse((root / 'build').exists())
            self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
            self.assertFalse((state / 'host-preflight.json').exists())

    def test_legacy_lost_restoration_without_certificate_stays_refused(self):
        for phase in ('migrated', 'migration-pending'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                identity = 'a' * 32
                recovery = state / 'recovery' / identity
                recovery.mkdir(parents=True)
                self.outputs(root, b'old raw output')
                attempt = {'schema': 2, 'id': identity, 'status': 'running',
                           'raw_output_transition': {'state': phase, 'restoration_pending': True}}
                if phase == 'migrated':
                    attempt['previous_build_retained'] = True
                journal = state / 'latest-attempt.json'
                local_build.atomic_json(journal, attempt)
                live_identity = (root / 'build').stat().st_ino
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'restoration cannot be identified'):
                    local_build.reconcile_previous(root, state)
                reconciled = json.loads(journal.read_text())
                self.assertFalse(reconciled['previous_build_retained'])
                self.assertTrue(reconciled['previous_build_restoration_unconfirmed'])
                self.assertNotIn('previous_build_restored', reconciled)
                self.assertNotIn('restoration_certificate', reconciled['raw_output_transition'])
                retained = journal.read_bytes()
                with patch.object(local_build, 'run_step') as run, \
                     patch.object(local_build, 'move_build') as move, \
                     patch.object(local_build.raw_output_move, '_retained_source_move') as restore:
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'fresh checkout'):
                        local_build.execute(root, [])
                    self.assertEqual(run.call_count, 0)
                    move.assert_not_called()
                    restore.assert_not_called()
                self.assertEqual(journal.read_bytes(), retained)
                self.assertEqual((root / 'build').stat().st_ino, live_identity)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'old raw output')

    def test_completed_worker_with_absent_live_output_finishes_the_old_transition(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            identity = 'a' * 32
            recovery = state / 'recovery' / identity
            recovery.mkdir(parents=True)
            for name, raw in (('previous-build', b'old raw output'), ('rejected-build', b'failed candidate')):
                self.outputs(root, raw)
                os.replace(root / 'build', recovery / name)
            receipt = recovery / ('step-' + 'b' * 32 + '.json')
            local_build.write_cleanup_receipt(receipt, 1234, 9)
            reference = {'completion_relative': receipt.relative_to(state).as_posix()}
            attempt = {'schema': 2, 'id': identity, 'status': 'failed',
                       'previous_build_retained': True, 'rejected_build_retained': True,
                       'raw_output_transition': {'state': 'migrated', 'build_step': reference}}
            local_build.atomic_json(state / 'latest-attempt.json', attempt)
            local_build.atomic_json(recovery / 'attempt.json', attempt)
            receipt_bytes = receipt.read_bytes()
            with patch.object(local_build, 'move_build') as move, \
                 patch.object(local_build, 'restore_build_without_replacement') as restore:
                local_build.reconcile_previous(root, state)
                move.assert_not_called()
                restore.assert_not_called()
            reconciled = self.state(root)
            self.assertEqual(reconciled['raw_output_transition']['state'], 'complete')
            self.assertTrue(reconciled['raw_output_transition']['reconciled_stopped_worker_without_live_output'])
            self.assertTrue(reconciled['previous_build_retained'])
            self.assertNotIn('previous_build_restored', reconciled)
            self.assertFalse((root / 'build').exists())
            self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
            self.assertEqual((recovery / 'rejected-build/libs/mod.jar').read_bytes(), b'failed candidate')
            self.assertEqual(receipt.read_bytes(), receipt_bytes)
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)

    def test_failed_worker_without_output_keeps_old_bytes_and_retries_only_after_rechecking_absence(self):
        for later_state in ('absent', 'legacy-ownership-flag', 'new-live-output'):
            with self.subTest(later_state=later_state), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root, b'old raw output')
                def step(command, directory, environment, **kwargs):
                    if not self.is_gradle(command):
                        return self.receipt_only(command, directory, environment, **kwargs)
                    with subprocess.Popen([sys.executable, '-I', '-S', '-c', 'raise SystemExit(7)'],
                                          cwd=root, env=environment, stdin=subprocess.DEVNULL,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
                        self.communicate_bounded(worker, timeout=30)
                        self.assertEqual(worker.returncode, 7)
                        local_build.write_cleanup_receipt(kwargs['completion_path'], worker.pid, worker.returncode)
                    raise subprocess.CalledProcessError(7, ['output-free worker'])
                with patch.object(local_build, 'run_step', side_effect=step):
                    with self.assertRaises(subprocess.CalledProcessError):
                        local_build.execute(root, [])
                state = root / local_build.STATE_NAME
                attempt = self.state(root)
                recovery = root / attempt['recovery_directory']
                self.assertEqual(attempt['status'], 'failed')
                self.assertNotIn('active_step', attempt)
                self.assertNotIn('raw_output_ownership_pending', attempt)
                self.assertTrue(attempt['previous_build_retained'])
                self.assertNotIn('previous_build_restored', attempt)
                self.assertEqual(attempt['raw_output_transition']['state'], 'migrated')
                self.assertFalse((root / 'build').exists())
                self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
                original_receipt = state / attempt['raw_output_transition']['build_step']['completion_relative']
                receipt_bytes = original_receipt.read_bytes()
                if later_state == 'legacy-ownership-flag':
                    attempt['raw_output_ownership_pending'] = True
                    local_build.atomic_json(state / 'latest-attempt.json', attempt)
                elif later_state == 'new-live-output':
                    self.outputs(root, b'independent later output')
                    before = (state / 'latest-attempt.json').read_bytes()
                    with patch.object(local_build, 'run_step') as run:
                        with self.assertRaisesRegex(local_build.RecoveryRequired, 'ownership reconciliation'):
                            local_build.execute(root, [])
                        run.assert_not_called()
                    self.assertEqual((state / 'latest-attempt.json').read_bytes(), before)
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent later output')
                    self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
                    continue
                with patch.object(local_build, 'restore_build_without_replacement') as restore, \
                     patch.object(local_build, 'move_build') as move:
                    local_build.reconcile_previous(root, state)
                    restore.assert_not_called()
                    move.assert_not_called()
                reconciled = self.state(root)
                self.assertEqual(reconciled['raw_output_transition']['state'], 'complete')
                self.assertTrue(reconciled['raw_output_transition']['reconciled_stopped_worker_without_live_output'])
                self.assertNotIn('raw_output_ownership_pending', reconciled)
                self.assertEqual(original_receipt.read_bytes(), receipt_bytes)
                self.assertFalse((root / 'build').exists())
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, []), 0)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')

    def test_restoration_intent_write_failure_cannot_move_retained_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            attempt = {'schema': 2, 'id': 'a' * 32, 'status': 'running',
                       'raw_output_transition': {'state': 'migration-pending'}}
            state.mkdir()
            recovery = local_build.initialize_recovery(state, attempt)
            self.outputs(root, b'old raw output')
            attempt['previous_output_identity'] = local_build.migration_origin_witness(
                root, recovery / 'previous-build',
                local_build.raw_output_move.native_identity(root / 'build', directory=True))
            os.replace(root / 'build', recovery / 'previous-build')
            journal = state / 'latest-attempt.json'
            local_build.atomic_json(journal, attempt)
            local_build.atomic_json(recovery / 'attempt.json', attempt)
            before = journal.read_bytes()
            with patch.object(local_build, 'atomic_json', side_effect=OSError('synthetic intent write failure')), \
                 patch.object(local_build.raw_output_move, 'perform_output_move') as restore:
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.reconcile_previous(root, state)
                restore.assert_not_called()
            self.assertEqual(journal.read_bytes(), before)
            self.assertFalse((root / 'build').exists())
            self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')

    def test_known_pre_rename_migration_refusal_does_not_fence_later_preview(self):
        for variant in ('file', 'symlink'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                target = root / 'build'
                if variant == 'file':
                    target.write_bytes(b'wrong-type raw output')
                else:
                    outside = root / 'independent'
                    outside.mkdir()
                    (outside / 'sentinel.txt').write_bytes(b'linked output')
                    try:
                        target.symlink_to(outside, target_is_directory=True)
                    except OSError:
                        self.skipTest('symbolic link creation is unavailable on this host')
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                    with self.assertRaisesRegex(ValueError, 'build output'):
                        local_build.execute(root, [])
                    self.assertEqual(run.call_count, 1)
                attempt = self.state(root)
                self.assertEqual(attempt['raw_output_transition']['state'], 'complete')
                self.assertTrue(attempt['raw_output_transition']['refused_before_rename'])
                self.assertNotIn('active_step', attempt)
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)
                if variant == 'file':
                    self.assertEqual(target.read_bytes(), b'wrong-type raw output')
                else:
                    self.assertTrue(target.is_symlink())
                    self.assertEqual((outside / 'sentinel.txt').read_bytes(), b'linked output')

    def test_entered_migration_error_is_not_marked_as_a_pre_rename_refusal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            retained = local_build.raw_output_move._retained_source_move
            entered = []
            @contextlib.contextmanager
            def uncertain(source, destination, *identities):
                with retained(source, destination, *identities) as rename:
                    def fail():
                        entered.append(True)
                        raise OSError('synthetic indeterminate rename error')
                    yield fail if destination.name == 'previous-build' else rename
            with patch.object(local_build.raw_output_move, '_retained_source_move', new=uncertain), \
                 patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                with self.assertRaisesRegex(OSError, 'indeterminate rename'):
                    local_build.execute(root, [])
            self.assertEqual(entered, [True])
            transition = self.state(root)['raw_output_transition']
            self.assertEqual(transition['state'], 'migration-pending')
            self.assertNotIn('refused_before_rename', transition)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_unresolved_same_operation_worker_blocks_initial_probe(self):
        for arguments in ([], ['--help'], ['--stop']):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                state = root / local_build.STATE_NAME
                preview = arguments in (['--help'], ['--stop'])
                if arguments == ['--stop']:
                    state = state / 'daemon-control'
                state.mkdir(parents=True)
                category = 'preview-recovery' if preview else 'recovery'
                identity = 'a' * 32
                relative = category + '/' + identity + '/step-' + 'b' * 32 + '.json'
                previous = {'id': identity, 'status': 'cleanup-unresolved',
                            'active_step': {'completion_relative': relative}}
                if preview:
                    previous['preview'] = True
                journal = state / ('latest-preview.json' if preview else 'latest-attempt.json')
                journal.write_text(json.dumps(previous))
                before = journal.read_bytes()
                with patch.object(local_build, 'initial_linux_preflight') as probe, \
                     patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.execute(root, arguments)
                    probe.assert_not_called()
                    run.assert_not_called()
                self.assertEqual(journal.read_bytes(), before)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_unfinished_raw_transition_requires_its_original_build_proof_before_new_probe(self):
        for arguments in ([], ['--help'], ['--stop']):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                state = root / local_build.STATE_NAME
                state.mkdir()
                identity = 'a' * 32
                relative = 'recovery/' + identity + '/step-' + 'b' * 32 + '.json'
                previous = {'id': identity, 'status': 'failed',
                            'raw_output_transition': {'state': 'migrated',
                                                      'build_step': {'completion_relative': relative}}}
                journal = state / 'latest-attempt.json'
                local_build.atomic_json(journal, previous)
                retained = journal.read_bytes()
                with patch.object(local_build, 'initial_linux_preflight') as probe, \
                     patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.execute(root, arguments)
                    probe.assert_not_called()
                    self.assertEqual(run.call_count, 0)
                self.assertEqual(journal.read_bytes(), retained)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_abrupt_raw_output_migration_is_reconciled_without_a_worker(self):
        script = '''import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import local_build
sys.path.insert(0, str(Path(sys.argv[1]).parent / 'tests'))
from output_move_fixtures import enable_synthetic_output_moves
_synthetic_move_fixture = enable_synthetic_output_moves()
local_build.require_supported_host = lambda: None
def step(*args, completion_path, **kwargs):
    local_build.write_cleanup_receipt(completion_path, None, None)
local_build.run_step = step
move = local_build.move_build
def stopped(root, destination, **kwargs):
    result = move(root, destination, **kwargs)
    if destination.name == "previous-build":
        os._exit(93)
    return result
local_build.move_build = stopped
local_build.execute(Path(sys.argv[2]), [])
'''
        for competing in (False, True):
            with self.subTest(competing=competing), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root, b'old raw output')
                child = subprocess.run([sys.executable, '-I', '-S', '-c', script,
                                        str(ROOT / 'scripts'), str(root)],
                                       capture_output=True, timeout=20)
                self.assertEqual(child.returncode, 93, child.stderr.decode(errors='replace'))
                state = root / local_build.STATE_NAME
                previous = self.state(root)
                self.assertEqual(previous['raw_output_transition']['state'], 'migration-pending')
                self.assertNotIn('active_step', previous)
                recovery = state / 'recovery' / previous['id']
                self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
                if competing:
                    self.outputs(root, b'competing output')
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'conflicts with live output'):
                        local_build.reconcile_previous(root, state)
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'competing output')
                    self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
                else:
                    local_build.reconcile_previous(root, state)
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'old raw output')
                    reconciled = self.state(root)
                    self.assertTrue(reconciled['previous_build_restored'])
                    self.assertEqual(reconciled['raw_output_transition']['state'], 'complete')
                    self.assertEqual(reconciled['status'], 'interrupted')

    def test_original_migration_witness_survives_real_caller_loss(self):
        script = '''import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
sys.path.insert(0, str(Path(sys.argv[1]).parent / 'tests'))
import local_build
from output_move_fixtures import enable_synthetic_output_moves
_synthetic_move_fixture = enable_synthetic_output_moves()
local_build.require_supported_host = lambda: None
def step(*args, completion_path, **kwargs):
    local_build.write_cleanup_receipt(completion_path, None, None)
local_build.run_step = step
move = local_build.move_build
def stopped(root, destination, **kwargs):
    if destination.name == 'previous-build' and sys.argv[3] == 'before-move':
        publish = kwargs['before_move']
        def checkpoint(witness):
            publish(witness)
            os._exit(99)
        kwargs['before_move'] = checkpoint
    result = move(root, destination, **kwargs)
    if destination.name == 'previous-build':
        os._exit(99)
    return result
local_build.move_build = stopped
local_build.execute(Path(sys.argv[2]), [])
'''
        for boundary, replaced in (('before-move', False), ('before-move', True), ('after-move', True)):
            with self.subTest(boundary=boundary, replaced=replaced), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root, b'original migrated output')
                child = subprocess.run([sys.executable, '-I', '-S', '-c', script,
                                        str(ROOT / 'scripts'), str(root), boundary],
                                       capture_output=True, timeout=20)
                self.assertEqual(child.returncode, 99, child.stderr.decode(errors='replace'))
                state = root / local_build.STATE_NAME
                previous = self.state(root)
                recovery = state / 'recovery' / previous['id']
                self.assertEqual(previous, json.loads((recovery / 'attempt.json').read_text()))
                self.assertEqual(previous['raw_output_transition']['state'], 'migration-pending')
                self.assertNotIn('build_step', previous['raw_output_transition'])
                self.assertIn('previous_output_identity', previous)
                self.assertNotIn('raw_output_move_pending', previous)
                source = root / 'build' if boundary == 'before-move' else recovery / 'previous-build'
                saved = root / 'preserved-original-build'
                if replaced:
                    source.rename(saved)
                    source.mkdir()
                    (source / 'foreign.bin').write_bytes(b'independent replacement')
                    native = local_build.raw_output_move.native_identity(source, directory=True)
                    journal = (state / 'latest-attempt.json').read_bytes()
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'original migration identity'):
                        local_build.reconcile_previous(root, state)
                    self.assertEqual((state / 'latest-attempt.json').read_bytes(), journal)
                    self.assertEqual(local_build.raw_output_move.native_identity(source, directory=True), native)
                    self.assertEqual((source / 'foreign.bin').read_bytes(), b'independent replacement')
                    self.assertEqual((saved / 'libs/mod.jar').read_bytes(), b'original migrated output')
                    self.assertFalse((recovery / 'raw-output-moves').exists())
                else:
                    local_build.reconcile_previous(root, state)
                    current = self.state(root)
                    self.assertEqual(current['raw_output_transition']['state'], 'complete')
                    self.assertTrue(current['raw_output_transition']['migration_not_started'])
                    self.assertIs(current['previous_build_retained'], False)
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'original migrated output')

    def test_legacy_retained_tree_without_original_witness_stays_fenced(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            attempt = {'schema': 2, 'id': 'a' * 32, 'status': 'running', 'validate': False,
                       'raw_output_transition': {'state': 'migration-pending'}}
            recovery = local_build.initialize_recovery(state, attempt)
            self.outputs(root, b'legacy retained output')
            (root / 'build').rename(recovery / 'previous-build')
            local_build.atomic_json(state / 'latest-attempt.json', attempt)
            with patch.object(local_build.raw_output_move, 'prepare_output_move') as prepare:
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'no original migration identity'):
                    local_build.reconcile_previous(root, state)
                prepare.assert_not_called()
            self.assertFalse((root / 'build').exists())
            self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'legacy retained output')

    def test_initial_migration_rejects_source_replacement_after_preflight(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            attempt = {'schema': 2, 'id': 'a' * 32, 'status': 'running'}
            recovery = local_build.initialize_recovery(state, attempt)
            self.outputs(root, b'original output')
            preflight = local_build.raw_output_move.preflight_output_move
            entered = []
            def replace_after_preflight(path, **kwargs):
                inventory = preflight(path, **kwargs)
                path.rename(root / 'preserved-original-build')
                self.outputs(root, b'replacement output')
                entered.append(True)
                return inventory
            with patch.object(local_build.raw_output_move, 'preflight_output_move',
                              side_effect=replace_after_preflight):
                with self.assertRaises(local_build.RawOutputRefusal):
                    local_build.move_build(root, recovery / 'previous-build')
            self.assertEqual(entered, [True])
            self.assertFalse((recovery / 'previous-build').exists())
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'replacement output')
            self.assertEqual((root / 'preserved-original-build/libs/mod.jar').read_bytes(), b'original output')

    def test_interrupted_started_worker_does_not_guess_live_directory_ownership(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            identity = 'a' * 32
            recovery = state / 'recovery' / identity
            recovery.mkdir(parents=True)
            self.outputs(root, b'live directory from unknown producer')
            self.outputs(recovery / 'previous', b'old raw output')
            os.replace(recovery / 'previous/build', recovery / 'previous-build')
            receipt = recovery / ('step-' + 'b' * 32 + '.json')
            local_build.write_cleanup_receipt(receipt, 1234, 9)
            reference = {'completion_relative': receipt.relative_to(state).as_posix()}
            attempt = {'id': identity, 'status': 'running', 'active_step': reference,
                       'raw_output_transition': {'state': 'migrated', 'build_step': reference}}
            journal = state / 'latest-attempt.json'
            journal.write_text(json.dumps(attempt))
            before = journal.read_bytes()
            with self.assertRaisesRegex(local_build.RecoveryRequired, 'ownership reconciliation'):
                local_build.reconcile_previous(root, state)
            self.assertEqual(journal.read_bytes(), before)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'live directory from unknown producer')
            self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
            self.assertFalse((recovery / 'rejected-build').exists())

    def test_no_worker_failure_never_withdraws_competing_raw_output(self):
        for boundary in ('before-supervisor', 'empty-receipt', 'restoration-race'):
            for populated in (False, True):
                with self.subTest(boundary=boundary, populated=populated), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    self.outputs(root)
                    destination = root / 'build'
                    competing = []
                    moved = []
                    move = local_build.move_build

                    def migrate(directory, target, **kwargs):
                        result = move(directory, target, **kwargs)
                        if target.name == 'previous-build':
                            moved.append(True)
                        return result

                    def create_competing():
                        destination.mkdir()
                        if populated:
                            (destination / 'independent.txt').write_bytes(b'other invocation output')
                        competing.append(destination.stat().st_ino)

                    def cancellation():
                        if boundary != 'empty-receipt' and moved:
                            if boundary == 'before-supervisor':
                                create_competing()
                            raise InterruptedError('known prelaunch cancellation')

                    def step(command, *args, **kwargs):
                        self.receipt_only(command, *args, **kwargs)
                        if self.is_gradle(command):
                            self.assertEqual(boundary, 'empty-receipt')
                            create_competing()
                            raise InterruptedError('proved no-worker cancellation')

                    restore = local_build.raw_output_move._retained_source_move
                    @contextlib.contextmanager
                    def race_restore(*args):
                        with restore(*args) as rename:
                            def move_original():
                                if boundary == 'restoration-race' and args[1] == destination:
                                    create_competing()
                                return rename()
                            yield move_original

                    with patch.object(local_build, 'run_step', side_effect=step), \
                         patch.object(local_build, 'move_build', side_effect=migrate), \
                         patch.object(local_build.raw_output_move, '_retained_source_move', new=race_restore):
                        with self.assertRaises(InterruptedError):
                            local_build.execute(root, [], check_cancellation=cancellation)
                    attempt = self.state(root)
                    recovery = root / attempt['recovery_directory']
                    self.assertEqual(len(competing), 1)
                    self.assertEqual(destination.stat().st_ino, competing[0])
                    self.assertEqual(sorted(path.name for path in destination.iterdir()),
                                     ['independent.txt'] if populated else [])
                    if populated:
                        self.assertEqual((destination / 'independent.txt').read_bytes(), b'other invocation output')
                    self.assertFalse((recovery / 'rejected-build').exists())
                    self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'previous')

    def test_private_validation_keeps_live_raw_output_through_success_and_failures(self):
        for failure in (None, 'gradle', 'unittest'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                before = {path.relative_to(root): path.read_bytes() for path in (root / 'build').rglob('*')
                          if path.is_file()}
                identity = (root / 'build').stat().st_ino
                original = self.fake_step(root, fail=lambda command: self.command_name(command) == failure)
                def step(command, directory, *args, **kwargs):
                    self.assertNotEqual(directory, root)
                    self.assertEqual((root / 'build').stat().st_ino, identity)
                    for relative, raw in before.items():
                        self.assertEqual((root / relative).read_bytes(), raw)
                    original(command, directory, *args, **kwargs)
                with patch.object(local_build, 'run_step', side_effect=step):
                    if failure is None:
                        self.assertEqual(local_build.execute(root, [], validate=True), 0)
                    else:
                        with self.assertRaises(subprocess.CalledProcessError):
                            local_build.execute(root, [], validate=True)
                for relative, raw in before.items():
                    self.assertEqual((root / relative).read_bytes(), raw)
                attempt = self.state(root)
                self.assertFalse((root / attempt['recovery_directory'] / 'previous-build').exists())
                if failure is None:
                    self.assertEqual((root / attempt['validated_bundle'] / 'files/libs/mod.jar').read_bytes(),
                                     b'candidate')
                    self.assertIn('existing raw build output', ' '.join(attempt['bookkeeping_warnings']))
                    self.assertNotIn('concurrent raw build output', ' '.join(attempt['bookkeeping_warnings']))
                else:
                    self.assertEqual((root / attempt['recovery_directory'] / 'rejected-build/libs/mod.jar').read_bytes(),
                                     b'candidate')

    def test_post_commit_promotion_cannot_replace_a_new_empty_live_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            destination = root / 'build'
            state = root / local_build.STATE_NAME
            exists = Path.exists
            competing = []
            def race_after_check(path):
                result = exists(path)
                committed = state / 'validated'
                if (path == destination and not result and not competing and committed.is_dir()
                        and any(committed.iterdir())):
                    destination.mkdir()
                    competing.append(destination.stat().st_ino)
                return result
            with patch.object(Path, 'exists', race_after_check), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            self.assertEqual(len(competing), 1)
            self.assertEqual(destination.stat().st_ino, competing[0])
            self.assertEqual(list(destination.iterdir()), [])
            attempt = self.state(root)
            self.assertEqual(attempt['status'], 'validated')
            self.assertEqual((root / attempt['validated_bundle'] / 'files/libs/mod.jar').read_bytes(), b'candidate')

    def test_later_empty_receipt_does_not_erase_the_private_build_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            original = self.fake_step(root)
            def step(command, *args, **kwargs):
                if self.command_name(command) == 'unittest':
                    self.receipt_only(command, *args, **kwargs)
                    raise InterruptedError('later validation step started no worker')
                original(command, *args, **kwargs)
            with patch.object(local_build, 'run_step', side_effect=step):
                with self.assertRaises(InterruptedError):
                    local_build.execute(root, [], validate=True)
            attempt = self.state(root)
            self.assertNotIn('active_step', attempt)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertEqual((root / attempt['recovery_directory'] / 'rejected-build/libs/mod.jar').read_bytes(),
                             b'candidate')

    def test_cancellation_at_migration_restores_old_output_without_starting_a_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            moved = []
            move = local_build.move_build
            def migrate(directory, destination, **kwargs):
                result = move(directory, destination, **kwargs)
                if destination.name == 'previous-build':
                    moved.append(True)
                return result
            def cancellation():
                if moved:
                    raise InterruptedError('cancelled immediately after migration')
            with patch.object(local_build, 'move_build', side_effect=migrate), \
                 patch.object(local_build, 'run_step', side_effect=self.receipt_only) as run:
                with self.assertRaises(InterruptedError):
                    local_build.execute(root, [], check_cancellation=cancellation)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(self.command_name(run.call_args.args[0]), 'verify_gradle_wrapper.py')
            attempt = self.state(root)
            self.assertEqual(attempt['status'], 'failed')
            self.assertTrue(attempt['previous_build_restored'])
            self.assertFalse(attempt['previous_build_retained'])
            self.assertNotIn('active_step', attempt)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertFalse((root / attempt['recovery_directory'] / 'previous-build').exists())
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_real_prelaunch_cancellation_proves_no_build_worker_before_restoring_old_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            (root / 'scripts').mkdir()
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n')
            journal = root / local_build.STATE_NAME / 'latest-attempt.json'
            def cancellation():
                if journal.is_file():
                    attempt = json.loads(journal.read_text())
                    if attempt.get('previous_build_retained') and 'active_step' in attempt:
                        raise InterruptedError('cancelled at the build supervisor boundary')
            with patch.object(local_build, 'gradle_command', return_value=[sys.executable, '-c',
                    'from pathlib import Path; Path("unexpected-build-worker.txt").write_text("started")']):
                with self.assertRaises(InterruptedError):
                    local_build.execute(root, [], check_cancellation=cancellation)
            attempt = self.state(root)
            self.assertEqual(attempt['status'], 'failed')
            self.assertTrue(attempt['previous_build_restored'])
            self.assertNotIn('active_step', attempt)
            self.assertFalse((root / 'unexpected-build-worker.txt').exists())
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    def test_unknown_or_started_build_worker_keeps_old_output_in_recovery(self):
        for proof in (None, {'schema': 1, 'status': 'stopped-and-reaped',
                             'worker_pid': 1234, 'worker_returncode': 1}):
            with self.subTest(proof=proof), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root)
                def step(command, *args, **kwargs):
                    if self.is_gradle(command):
                        if proof is not None:
                            kwargs['completion_path'].write_text(json.dumps(proof))
                        raise InterruptedError('build worker outcome')
                    self.receipt_only(command, *args, **kwargs)
                with patch.object(local_build, 'run_step', side_effect=step):
                    with self.assertRaises(InterruptedError):
                        local_build.execute(root, [])
                attempt = self.state(root)
                self.assertFalse(attempt.get('previous_build_restored', False))
                self.assertEqual(attempt['status'], 'cleanup-unresolved' if proof is None else 'failed')
                self.assertFalse((root / 'build').exists())
                self.assertEqual((root / attempt['recovery_directory'] / 'previous-build/libs/mod.jar').read_bytes(),
                                 b'previous')

    def test_raw_output_restoration_cannot_replace_a_new_empty_destination(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            retained = root / 'previous-build'
            retained.mkdir()
            (retained / 'old.jar').write_bytes(b'original raw output')
            destination = root / 'build'
            destination.mkdir()
            before = destination.stat()
            with self.assertRaises(OSError):
                local_build.restore_build_without_replacement(retained, destination)
            self.assertEqual(list(destination.iterdir()), [])
            self.assertEqual(destination.stat().st_ino, before.st_ino)
            self.assertEqual((retained / 'old.jar').read_bytes(), b'original raw output')
            destination.rmdir()
            local_build.restore_build_without_replacement(retained, destination)
            self.assertFalse(retained.exists())
            self.assertEqual((destination / 'old.jar').read_bytes(), b'original raw output')

    def test_receipt_filesystem_refusal_precedes_output_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            with patch.object(local_build, 'write_cleanup_receipt', side_effect=OSError('unsupported receipt operation')), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(OSError):
                    local_build.execute(root, [], validate=True)
                run.assert_not_called()
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertNotIn('active_step', self.state(root))
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'actual Linux guardian launch boundary')
    def test_cancel_before_real_supervisor_launch_remains_retryable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            journal = root / local_build.STATE_NAME / 'latest-attempt.json'
            def cancel_when_journaled():
                if journal.is_file() and json.loads(journal.read_text()).get('active_step'):
                    raise InterruptedError('cancelled before process creation')
            with self.assertRaises(InterruptedError):
                local_build.execute(root, [], validate=True, check_cancellation=cancel_when_journaled)
            self.assertEqual(self.state(root)['status'], 'failed')
            self.assertNotIn('active_step', self.state(root))
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'actual Linux guardian launch boundary')
    def test_supervisor_constructor_failure_preserves_the_unconfirmed_launch_fence(self):
        import run_mixin_fixture_matrix as supervisor
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            with patch.object(supervisor.subprocess, 'Popen', side_effect=OSError('synthetic process limit')):
                with self.assertRaisesRegex(supervisor.ContainmentCleanupError,
                                            'guardian launch identity is unconfirmed'):
                    local_build.execute(root, [], validate=True)
            current = self.state(root)
            self.assertEqual(current['status'], 'cleanup-unresolved')
            self.assertIn('active_step', current)
            state = root / local_build.STATE_NAME
            completion = state / current['active_step']['completion_relative']
            self.assertFalse(completion.exists())
            self.assertFalse(supervisor.process_cleanup_path(completion).exists())
            before = (state / 'latest-attempt.json').read_bytes()
            with patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.execute(root, [], validate=True)
                run.assert_not_called()
            self.assertEqual((state / 'latest-attempt.json').read_bytes(), before)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'actual Linux guardian launch boundary')
    def test_preconstructor_configuration_failure_remains_retryable_after_cleanup(self):
        import run_mixin_fixture_matrix as supervisor
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            with patch.object(supervisor.tempfile, 'TemporaryFile',
                              side_effect=OSError('synthetic pre-entry allocation refusal')), \
                 patch.object(supervisor.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(OSError, 'synthetic pre-entry allocation refusal'):
                    local_build.execute(root, [], validate=True)
                launch.assert_not_called()
            self.assertEqual(self.state(root)['status'], 'failed')
            self.assertNotIn('active_step', self.state(root))
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)

    def test_native_journal_contention_has_a_distinct_bounded_timeout(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp).resolve()
            journal = state / 'latest-attempt.json'
            local_build.atomic_json(journal, {'retained': True})
            before = journal.read_bytes()
            with local_build.checkout_lock(state / 'journal-access'), \
                 patch.object(local_build.time, 'monotonic', side_effect=[0, 11]):
                with self.assertRaises(local_build.JournalLockTimeout):
                    local_build.atomic_json(journal, {'replacement': True})
            self.assertEqual(journal.read_bytes(), before)
            self.assertEqual(list(state.glob('*.tmp')), [])

    def test_post_commit_journal_timeout_keeps_success_and_certified_namespace(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            journal = state / 'latest-attempt.json'
            write = local_build.atomic_json
            refused = []
            def contend(path, value):
                if path == journal and value.get('status') == 'validated' and 'finished_at_utc' in value:
                    refused.append(value['id'])
                    raise local_build.JournalLockTimeout('synthetic completed validation contention')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=contend), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            latest = self.state(root)
            identity = latest['id']
            self.assertEqual(refused, [identity])
            self.assertEqual(latest['status'], 'validated')
            self.assertNotIn('finished_at_utc', latest)
            self.assertEqual(latest['raw_output_move_pending'],
                             {'operation': 'private-promotion', 'phase': 'prepared'})
            self.assertIsNotNone(local_build.committed_bundle(state, identity))
            self.assertTrue((state / 'work' / identity).is_dir())
            retained = json.loads((state / 'recovery' / identity / 'attempt.json').read_text())
            self.assertEqual(retained['status'], 'validated')
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            self.assertEqual(self.state(root)['status'], 'validated')

    def test_journal_timeout_before_admission_never_starts_a_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            write = local_build.atomic_json
            def contend(path, value):
                if path.name == 'latest-attempt.json' and value.get('active_step'):
                    raise local_build.JournalLockTimeout('synthetic admission contention')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=contend), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.JournalLockTimeout):
                    local_build.execute(root, [], validate=True)
                run.assert_not_called()
            self.assertEqual(self.state(root)['status'], 'failed')
            self.assertNotIn('active_step', self.state(root))
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def ordinary_completion_contention(self, root, *, step_timeout=True):
        self.outputs(root, b'old raw output')
        state = root / local_build.STATE_NAME
        journal = state / 'latest-attempt.json'
        write = local_build.atomic_json
        refused = []
        def contend(path, value):
            if (path == journal and not value.get('active_step')
                    and 'build_step' in value.get('raw_output_transition', {})
                    and (step_timeout or value.get('status') == 'candidate-built')):
                refused.append(value.get('status'))
                raise local_build.JournalLockTimeout('synthetic completion contention')
            return write(path, value)
        with patch.object(local_build, 'atomic_json', side_effect=contend), \
             patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
            self.assertEqual(local_build.execute(root, []), 0)
        public = self.state(root)
        recovery = state / 'recovery' / public['id']
        retained = json.loads((recovery / 'attempt.json').read_text())
        self.assertEqual(public['status'], 'running')
        self.assertEqual(retained['status'], 'candidate-built')
        self.assertTrue(retained['journal_update_pending'])
        self.assertNotIn('active_step', retained)
        self.assertNotIn('raw_output_ownership_pending', retained)
        self.assertEqual(refused, ['running', 'candidate-built'] if step_timeout else ['candidate-built'])
        self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')
        self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
        return state, recovery, public, retained

    def test_successful_ordinary_completion_timeout_reconciles_without_output_withdrawal(self):
        for step_timeout in (False, True):
            with self.subTest(step_timeout=step_timeout), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, recovery, public, retained = self.ordinary_completion_contention(
                    root, step_timeout=step_timeout)
                reference = retained['raw_output_transition']['build_step']
                proof = local_build.completed_step(state, {'id': public['id'], 'active_step': reference})
                self.assertEqual(proof['worker_returncode'], 0)
                with patch.object(local_build, 'move_build') as move, \
                     patch.object(local_build, 'restore_build_without_replacement') as restore, \
                     patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)
                    move.assert_not_called()
                    restore.assert_not_called()
                self.assertEqual(self.state(root)['status'], 'candidate-built')
                self.assertNotIn('active_step', self.state(root))
                self.assertNotIn('journal_update_pending', self.state(root))
                self.assertFalse((state / 'last-validated.json').exists())
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')

    def test_pending_candidate_completion_requires_the_exact_successful_receipt(self):
        for change in ('missing', 'nonzero', 'empty', 'different-step', 'different-attempt', 'invalid-active'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, recovery, public, retained = self.ordinary_completion_contention(root)
                receipt = state / retained['raw_output_transition']['build_step']['completion_relative']
                if change == 'missing':
                    receipt.unlink()
                elif change in ('nonzero', 'empty'):
                    # Deliberately corrupt this retained control receipt.
                    # The real publisher correctly forbids replacing it.
                    changed = json.loads(receipt.read_text())
                    changed.update(worker_pid=1234 if change == 'nonzero' else None,
                                   worker_returncode=7 if change == 'nonzero' else None)
                    receipt.write_text(json.dumps(changed), encoding='utf-8')
                elif change == 'different-step':
                    other = recovery / ('step-' + 'c' * 32 + '.json')
                    local_build.write_cleanup_receipt(other, 2345, 0)
                    retained['raw_output_transition']['build_step'] = {
                        'completion_relative': other.relative_to(state).as_posix()}
                    local_build.atomic_json(recovery / 'attempt.json', retained)
                elif change == 'different-attempt':
                    retained['id'] = 'd' * 32
                    local_build.atomic_json(recovery / 'attempt.json', retained)
                else:
                    retained['active_step'] = None
                    local_build.atomic_json(recovery / 'attempt.json', retained)
                journal_bytes = (state / 'latest-attempt.json').read_bytes()
                metadata_bytes = (recovery / 'attempt.json').read_bytes()
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.execute(root, ['--help'])
                    run.assert_not_called()
                self.assertEqual((state / 'latest-attempt.json').read_bytes(), journal_bytes)
                self.assertEqual((recovery / 'attempt.json').read_bytes(), metadata_bytes)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertFalse((state / 'last-validated.json').exists())

    def test_inconclusive_pointer_read_cannot_roll_back_a_missing_latest_bundle(self):
        for unavailable in ('read-once', 'invalid-json', 'invalid-utf8', 'directory'):
            with self.subTest(unavailable=unavailable), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                pointer = state / 'last-validated.json'
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                original = self.state(root)['id']
                write = local_build.atomic_json
                def lose_final_records(path, value):
                    if value.get('status') == 'validated' and path.name in ('attempt.json', 'latest-attempt.json'):
                        raise OSError('synthetic lost terminal bookkeeping')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=lose_final_records), \
                     patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                latest = self.state(root)
                self.assertEqual(latest['status'], 'running')
                self.assertEqual(json.loads(pointer.read_text())['attempt_id'], latest['id'])
                local_build.remove_tree(state / 'validated' / latest['id'])
                self.assertIsNotNone(local_build.committed_bundle(state, original))
                if unavailable == 'invalid-json':
                    pointer.write_bytes(b'{unreadable')
                elif unavailable == 'invalid-utf8':
                    pointer.write_bytes(b'\xff')
                elif unavailable == 'directory':
                    pointer.unlink()
                    pointer.mkdir()
                    (pointer / 'preserve.txt').write_bytes(b'preserve')
                before = pointer.read_bytes() if pointer.is_file() else None
                journal = state / 'latest-attempt.json'
                journal_bytes = journal.read_bytes()
                read = Path.read_text
                denied = []
                def refuse_once(path, *args, **kwargs):
                    if path == pointer and unavailable == 'read-once' and not denied:
                        denied.append(True)
                        raise PermissionError('synthetic transient pointer read failure')
                    return read(path, *args, **kwargs)
                with patch.object(Path, 'read_text', new=refuse_once), \
                     patch.object(local_build, 'run_step') as run:
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'pointer cannot be checked'):
                        local_build.execute(root, ['--help'])
                    run.assert_not_called()
                self.assertEqual(journal.read_bytes(), journal_bytes)
                if before is not None:
                    self.assertEqual(pointer.read_bytes(), before)
                else:
                    self.assertEqual((pointer / 'preserve.txt').read_bytes(), b'preserve')
                if unavailable == 'read-once':
                    self.assertEqual(len(denied), 1)

    def test_uncommitted_validation_with_absent_or_older_pointer_still_reconciles(self):
        for pointer_state in ('absent', 'older'):
            with self.subTest(pointer_state=pointer_state), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                state = root / local_build.STATE_NAME
                original = self.state(root)['id']
                if pointer_state == 'absent':
                    (state / 'last-validated.json').unlink()
                attempt = {'schema': 2, 'id': 'd' * 32, 'status': 'running', 'validate': True,
                           'last_committed_bundle': original}
                local_build.initialize_recovery(state, attempt)
                local_build.atomic_json(state / 'latest-attempt.json', attempt)
                self.assertEqual(local_build.reconcile_previous(root, state), original)
                self.assertEqual(self.state(root)['status'], 'interrupted')
                self.assertEqual(self.state(root, 'last-validated.json')['attempt_id'], original)

    def test_terminal_recovery_commit_blocks_fallback_when_pointer_and_journal_are_stale(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            journal = state / 'latest-attempt.json'
            pointer = state / 'last-validated.json'
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            original = self.state(root)['id']
            pointer_bytes = pointer.read_bytes()
            write = local_build.atomic_json
            def lose_pointer_and_final_journal(path, value):
                if path == pointer or (path == journal and value.get('status') == 'validated'):
                    raise OSError('synthetic incomplete final publication bookkeeping')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=lose_pointer_and_final_journal), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            latest = self.state(root)
            self.assertEqual(latest['status'], 'running')
            self.assertEqual(latest['last_committed_bundle'], original)
            self.assertEqual(pointer.read_bytes(), pointer_bytes)
            recovery = state / 'recovery' / latest['id'] / 'attempt.json'
            self.assertEqual(json.loads(recovery.read_text())['status'], 'validated')
            local_build.remove_tree(state / 'validated' / latest['id'])
            retained = {path: path.read_bytes() for path in (journal, pointer, recovery)}
            for arguments in ([], ['--help']):
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'latest validation bundle'):
                        local_build.execute(root, arguments)
                    run.assert_not_called()
                self.assertEqual({path: path.read_bytes() for path in retained}, retained)

    def test_cleanup_unresolved_restore_intent_is_readable_after_caller_loss(self):
        class CallerLost(BaseException):
            pass
        for competing in (False, True):
            with self.subTest(competing=competing), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                identity = 'a' * 32
                reference = {'completion_relative': 'recovery/' + identity + '/step-' + 'b' * 32 + '.json'}
                attempt = {'schema': 2, 'id': identity, 'status': 'cleanup-unresolved', 'validate': False,
                           'active_step': reference, 'previous_build_retained': True,
                           'raw_output_transition': {'state': 'migrated', 'build_step': reference}}
                recovery = local_build.initialize_recovery(state, attempt)
                self.outputs(root, b'old raw output')
                attempt['previous_output_identity'] = local_build.migration_origin_witness(
                    root, recovery / 'previous-build',
                    local_build.raw_output_move.native_identity(root / 'build', directory=True))
                os.replace(root / 'build', recovery / 'previous-build')
                local_build.write_cleanup_receipt(state / reference['completion_relative'], None, None)
                local_build.atomic_json(state / 'latest-attempt.json', attempt)
                local_build.atomic_json(recovery / 'attempt.json', attempt)
                @contextlib.contextmanager
                def lost_mover(*args):
                    def lost():
                        raise CallerLost()
                    yield lost
                with patch.object(local_build.raw_output_move, '_retained_source_move', new=lost_mover):
                    with self.assertRaises(CallerLost):
                        local_build.reconcile_previous(root, state)
                pending = self.state(root)
                self.assertEqual(pending['status'], 'interrupted')
                self.assertNotIn('active_step', pending)
                self.assertTrue(pending['raw_output_transition']['restoration_pending'])
                local_build.check_previous_processes(state, 'latest-attempt.json')
                if competing:
                    self.outputs(root, b'independent output')
                    identity_before = (root / 'build').stat().st_ino
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'identity or completion cannot be verified'):
                        local_build.reconcile_previous(root, state)
                    self.assertEqual((root / 'build').stat().st_ino, identity_before)
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent output')
                    self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
                else:
                    local_build.reconcile_previous(root, state)
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'old raw output')
                    self.assertTrue(self.state(root)['previous_build_restored'])
                    self.assertNotIn('restoration_pending', self.state(root)['raw_output_transition'])

    def test_absent_output_recovery_never_migrates_a_tree_created_before_new_admission(self):
        for boundary in ('wrapper', 'admission'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                identity = 'a' * 32
                reference = {'completion_relative': 'recovery/' + identity + '/step-' + 'b' * 32 + '.json'}
                attempt = {'schema': 2, 'id': identity, 'status': 'failed', 'validate': False,
                           'raw_output_transition': {'state': 'migrated', 'build_step': reference},
                           'previous_build_retained': True}
                recovery = local_build.initialize_recovery(state, attempt)
                self.outputs(root, b'old raw output')
                os.replace(root / 'build', recovery / 'previous-build')
                local_build.write_cleanup_receipt(state / reference['completion_relative'], 1234, 9)
                local_build.atomic_json(state / 'latest-attempt.json', attempt)
                calls, appeared = [], []
                def create_other_output():
                    self.outputs(root, b'independent output')
                    appeared.append((root / 'build').stat().st_ino)
                def wrapper(command, *args, **kwargs):
                    calls.append(command)
                    self.assertFalse(self.is_gradle(command))
                    self.receipt_only(command, *args, **kwargs)
                    if boundary == 'wrapper':
                        create_other_output()
                write = local_build.atomic_json
                def create_before_admission(path, value):
                    result = write(path, value)
                    if (boundary == 'admission' and not appeared and path.name == 'latest-attempt.json'
                            and value.get('id') != identity
                            and value.get('raw_output_transition', {}).get('state') == 'migrated'):
                        create_other_output()
                    return result
                with patch.object(local_build, 'run_step', side_effect=wrapper), \
                     patch.object(local_build, 'atomic_json', side_effect=create_before_admission), \
                     patch.object(local_build, 'move_build') as move, \
                     patch.object(local_build, 'restore_build_without_replacement') as restore:
                    with self.assertRaisesRegex(local_build.RawOutputRefusal, 'must remain absent'):
                        local_build.execute(root, [])
                    move.assert_not_called()
                    restore.assert_not_called()
                self.assertEqual(len(calls), 1)
                self.assertEqual((root / 'build').stat().st_ino, appeared[0])
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent output')
                self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')
                self.assertTrue(self.state(root)['public_output_must_remain_absent'])
                external = root / 'producer-retained-output'
                os.replace(root / 'build', external)
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                     patch.object(local_build, 'move_build') as move:
                    self.assertEqual(local_build.execute(root, []), 0)
                    move.assert_not_called()
                self.assertNotIn('public_output_must_remain_absent', self.state(root))
                self.assertEqual((external / 'libs/mod.jar').read_bytes(), b'independent output')
                self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old raw output')

    def test_failed_matrix_diagnostics_survive_private_workspace_cleanup(self):
        for retain_failure in (False, True):
            with self.subTest(retain_failure=retain_failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                original = self.fake_step(root)
                raw = diagnostic_bytes('output-delivery-failed')
                def fail_matrix(command, directory, environment, **kwargs):
                    original(command, directory, environment, **kwargs)
                    if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                        source = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-control.json'
                        source.parent.mkdir(parents=True)
                        source.write_bytes(raw)
                        raise subprocess.CalledProcessError(17, ['matrix delivery failure'])
                path_open = Path.open
                def refuse_copy(path, *args, **kwargs):
                    if (retain_failure and path.name.startswith('.retaining-')
                            and 'recovery' in path.parts and args[:1] == ('xb',)):
                        raise PermissionError('synthetic diagnostic retention failure')
                    return path_open(path, *args, **kwargs)
                with patch.object(local_build, 'run_step', side_effect=fail_matrix), \
                     patch.object(Path, 'open', new=refuse_copy):
                    with self.assertRaises(subprocess.CalledProcessError):
                        local_build.execute(root, [], validate=True)
                attempt = self.state(root)
                state = root / local_build.STATE_NAME
                recovery = root / attempt['recovery_directory']
                workspace = state / 'work' / attempt['id']
                self.assertEqual(attempt['status'], 'failed')
                self.assertEqual(attempt['matrix_diagnostics_export'], 'checked-v2')
                terminal = attempt.get('diagnostic_terminal_step')
                self.assertIsInstance(terminal, dict)
                self.assertEqual(set(terminal), {'schema', 'kind', 'completion_relative'})
                self.assertEqual(terminal['schema'], 1)
                self.assertEqual(terminal['kind'], 'matrix-validation')
                self.assertEqual(terminal, attempt['diagnostic_admitted_step'])
                self.assertEqual(local_build.completed_step(state, {'id': attempt['id'],
                    'active_step': {'completion_relative': terminal['completion_relative']}})['worker_pid'], 1234)
                self.assertEqual((recovery / 'rejected-build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertFalse((state / 'last-validated.json').exists())
                self.assertIsNone(local_build.committed_bundle(state, attempt['id']))
                if retain_failure:
                    self.assertTrue(attempt['matrix_diagnostics_retention_pending'])
                    self.assertEqual((workspace / local_build.STATE_NAME /
                                      'mixin-matrix/diagnostics-control.json').read_bytes(), raw)
                else:
                    self.assertTrue(workspace.is_dir())
                    retained = recovery / 'mixin-matrix/diagnostics-control.json'
                    self.assertEqual(retained.read_bytes(), raw)
                    self.assertEqual(attempt['retained_matrix_diagnostics'], [
                        {'path': retained.relative_to(root).as_posix(), 'sha256': hashlib.sha256(raw).hexdigest()}])

    def test_terminal_diagnostic_reference_requires_the_last_admitted_matrix_worker(self):
        for boundary in ('matrix', 'post-matrix-check', 'later-step', 'no-worker', 'late-cleanup'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                original = self.fake_step(root)
                admitted = []
                def fail(command, directory, environment, **kwargs):
                    name = self.command_name(command)
                    if name == 'run_mixin_fixture_matrix.py':
                        public = self.state(root)
                        admitted.append(public.get('diagnostic_admitted_step'))
                        self.assertEqual(public.get('diagnostic_admitted_step'),
                            {'schema': 1, 'kind': 'matrix-validation',
                             'completion_relative': public['active_step']['completion_relative']})
                        self.assertNotIn('diagnostic_terminal_step', public)
                        source = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-control.json'
                        source.parent.mkdir(parents=True)
                        source.write_bytes(diagnostic_bytes('matrix delivery failure'))
                        if boundary == 'no-worker':
                            self.receipt_only(command, directory, environment, **kwargs)
                        else:
                            original(command, directory, environment, **kwargs)
                        if boundary == 'late-cleanup':
                            kwargs['completion_path'].unlink()
                        if boundary in ('matrix', 'no-worker', 'late-cleanup'):
                            raise subprocess.CalledProcessError(17, ['matrix failure'])
                        if boundary == 'post-matrix-check':
                            (directory / 'build/libs/mod.jar').write_bytes(b'changed after matrix')
                        return
                    if name == 'verify_mixin_handler_return.py':
                        public = self.state(root)
                        self.assertNotIn('diagnostic_admitted_step', public)
                        self.assertNotIn('diagnostic_terminal_step', public)
                        original(command, directory, environment, **kwargs)
                        raise subprocess.CalledProcessError(19, ['later validation failure'])
                    return original(command, directory, environment, **kwargs)
                with patch.object(local_build, 'run_step', side_effect=fail):
                    with self.assertRaises((subprocess.CalledProcessError, RuntimeError)):
                        local_build.execute(root, [], validate=True)
                attempt = self.state(root)
                state = root / local_build.STATE_NAME
                recovery = root / attempt['recovery_directory']
                self.assertEqual(attempt, json.loads((recovery / 'attempt.json').read_text()))
                self.assertEqual(len(admitted), 1)
                if boundary in ('matrix', 'post-matrix-check'):
                    self.assertEqual(attempt['diagnostic_terminal_step'], admitted[0])
                    self.assertEqual(attempt['diagnostic_admitted_step'], admitted[0])
                elif boundary == 'late-cleanup':
                    self.assertEqual(attempt['status'], 'cleanup-unresolved')
                    self.assertNotIn('diagnostic_terminal_step', attempt)
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.completed_diagnostic_record(state, attempt, attempt)
                    completion = state / admitted[0]['completion_relative']
                    local_build.write_cleanup_receipt(completion, 1234, -9)
                    completed = local_build.completed_diagnostic_record(state, attempt, attempt)
                    self.assertEqual(completed['status'], 'failed')
                    self.assertEqual(completed['diagnostic_terminal_step'], admitted[0])
                    self.assertNotIn('active_step', completed)
                    local_build.reconcile_previous(root, state)
                    repaired = self.state(root)
                    self.assertEqual(repaired['status'], 'failed')
                    self.assertEqual(repaired['diagnostic_terminal_step'], admitted[0])
                    self.assertEqual(repaired, json.loads((recovery / 'attempt.json').read_text()))
                else:
                    self.assertNotIn('diagnostic_terminal_step', attempt)
                    if boundary == 'later-step':
                        self.assertNotIn('diagnostic_admitted_step', attempt)

    def test_terminal_diagnostic_replay_rejects_changed_admission_and_nonworker_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(
                    root, fail=lambda command: self.command_name(command) == 'run_mixin_fixture_matrix.py')):
                with self.assertRaises(subprocess.CalledProcessError):
                    local_build.execute(root, [], validate=True)
            state, previous = root / local_build.STATE_NAME, self.state(root)
            self.assertEqual(previous['diagnostic_terminal_step'], previous['diagnostic_admitted_step'])
            for change in ('kind', 'schema', 'foreign-attempt', 'different-step', 'extra-field', 'terminal-only'):
                with self.subTest(change=change):
                    altered = json.loads(json.dumps(previous))
                    reference = altered['diagnostic_admitted_step']
                    if change == 'kind':
                        reference['kind'] = 'ordinary-build'
                    elif change == 'schema':
                        reference['schema'] = True
                    elif change == 'foreign-attempt':
                        reference['completion_relative'] = 'recovery/' + 'f' * 32 + '/step-' + 'd' * 32 + '.json'
                    elif change == 'different-step':
                        reference['completion_relative'] = 'recovery/' + previous['id'] + '/step-' + 'e' * 32 + '.json'
                    elif change == 'extra-field':
                        reference['cleanup'] = 'assumed'
                    else:
                        altered.pop('diagnostic_admitted_step')
                    altered['journal_update_pending'] = True
                    altered['journal_predecessor_sha256'] = local_build.attempt_record_digest(previous)
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.completed_diagnostic_record(state, previous, altered)
            completion = state / previous['diagnostic_terminal_step']['completion_relative']
            receipt = completion.read_bytes()
            completion.unlink()
            local_build.write_cleanup_receipt(completion, None, None)
            with self.assertRaises(local_build.RecoveryRequired):
                local_build.completed_diagnostic_record(state, previous, previous)
            completion.unlink()
            with self.assertRaises(local_build.RecoveryRequired):
                local_build.completed_diagnostic_record(state, previous, previous)
            completion.write_bytes(receipt)
            self.assertEqual(local_build.completed_diagnostic_record(state, previous, previous), previous)

    def test_matrix_diagnostic_retention_refuses_linked_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            workspace, recovery = root / 'workspace', root / 'recovery'
            source = workspace / local_build.STATE_NAME / 'mixin-matrix'
            source.mkdir(parents=True)
            recovery.mkdir()
            outside = root / 'outside.json'
            outside.write_bytes(b'outside bytes must remain separate')
            linked = source / 'diagnostics-linked.json'
            try:
                linked.symlink_to(outside)
            except OSError:
                self.skipTest('symbolic link creation is unavailable on this host')
            with self.assertRaisesRegex(ValueError, 'regular file'):
                local_build.retain_matrix_diagnostics(workspace, recovery, root, {})
            self.assertEqual(outside.read_bytes(), b'outside bytes must remain separate')
            self.assertFalse((recovery / 'mixin-matrix/diagnostics-linked.json').exists())

    def test_initial_step_journal_failure_does_not_claim_a_started_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            write = local_build.atomic_json
            failed = []
            def fail_before_launch(path, value):
                if path.name == 'latest-attempt.json' and value.get('active_step') and not failed:
                    failed.append(True)
                    raise OSError('synthetic initial step journal failure')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_before_launch), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(OSError):
                    local_build.execute(root, [], validate=True)
                run.assert_not_called()
            self.assertEqual(self.state(root)['status'], 'failed')
            self.assertNotIn('active_step', self.state(root))
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)


    def test_prepublication_failure_can_retain_verified_bundle_with_directory_pointer(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            state = root / local_build.STATE_NAME
            original = self.state(root)['id']
            pointer = state / 'last-validated.json'
            pointer.unlink()
            pointer.mkdir()
            (pointer / 'preserve.txt').write_bytes(b'independent pointer evidence')
            with patch.object(local_build, 'preflight_cleanup_receipts', side_effect=OSError('preflight refused')), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(OSError):
                    local_build.execute(root, [], validate=True)
                run.assert_not_called()
            failed = self.state(root)
            self.assertEqual(failed['status'], 'failed')
            retained = json.loads((state / 'recovery' / failed['id'] / 'attempt.json').read_text())
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            self.assertEqual(failed['validation_publication'], 'not-started')
            self.assertEqual(retained['validation_publication'], 'not-started')
            self.assertIsNotNone(local_build.committed_bundle(state, original))
            self.assertEqual((pointer / 'preserve.txt').read_bytes(), b'independent pointer evidence')

    def test_final_step_journal_contention_prevents_validation_publication(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            journal = state / 'latest-attempt.json'
            original = self.fake_step(root)
            completed_gate = []
            def finish_gate(command, *args, **kwargs):
                original(command, *args, **kwargs)
                if self.command_name(command) == 'verify_supported_apis.py':
                    completed_gate.append(True)
            write = local_build.atomic_json
            def contend(path, value):
                if completed_gate and path == journal and 'active_step' not in value:
                    raise local_build.JournalLockTimeout('final completed-step write remained locked')
                return write(path, value)
            with patch.object(local_build, 'run_step', side_effect=finish_gate), \
                 patch.object(local_build, 'atomic_json', side_effect=contend):
                with self.assertRaises(local_build.JournalLockTimeout):
                    local_build.execute(root, [], validate=True)
            latest = self.state(root)
            self.assertEqual(completed_gate, [True])
            self.assertIn('active_step', latest)
            self.assertEqual(local_build.completed_step(state, latest)['worker_returncode'], 0)
            self.assertIsNone(local_build.committed_bundle(state, latest['id']))
            self.assertFalse((state / 'last-validated.json').exists())

    def test_failed_diagnostic_scan_preserves_original_and_can_retry_checked_copy(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original = self.fake_step(root)
            raw = diagnostic_bytes('delivery-failed')
            sources = []
            failure = subprocess.CalledProcessError(17, ['failed matrix'])
            def fail_matrix(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                    source = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-control.json'
                    source.parent.mkdir(parents=True)
                    source.write_bytes(raw)
                    sources.append(source)
                    raise failure
            scan, list_directory = os.scandir, os.listdir
            denied_enumerations = []
            def denied_scan(path):
                if sources and str(path) == str(sources[0].parent):
                    denied_enumerations.append(('scandir', str(path)))
                    raise PermissionError(errno.EACCES, 'directory enumeration failed')
                return scan(path)
            def denied_list(path):
                if sources and str(path) == str(sources[0].parent):
                    denied_enumerations.append(('listdir', str(path)))
                    raise PermissionError(errno.EACCES, 'directory enumeration failed')
                return list_directory(path)
            with patch.object(local_build, 'run_step', side_effect=fail_matrix), \
                 contextlib.ExitStack() as enumeration_patches:
                enumeration_patches.enter_context(patch.object(os, 'scandir', new=denied_scan))
                enumeration_patches.enter_context(patch.object(os, 'listdir', new=denied_list))
                # Older pathlib captures these functions on its accessor at
                # import time; patch the actual cached entry points as well.
                accessor = getattr(root, '_accessor', None)
                if accessor is not None:
                    for name, replacement in (('scandir', denied_scan), ('listdir', denied_list)):
                        if hasattr(accessor, name):
                            enumeration_patches.enter_context(patch.object(
                                type(accessor), name, new=staticmethod(replacement)))
                with self.assertRaises(subprocess.CalledProcessError) as raised:
                    local_build.execute(root, [], validate=True)
                self.assertIs(raised.exception, failure)
            self.assertTrue(denied_enumerations)
            self.assertTrue(all(path == str(sources[0].parent) for _, path in denied_enumerations))
            previous = self.state(root)
            self.assertIs(previous['matrix_diagnostics_retention_pending'], True)
            self.assertEqual(sources[0].read_bytes(), raw)
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            current = self.state(root)
            self.assertNotIn('matrix_diagnostics_retention_pending', current)
            target = root / current['recovery_directory'] / 'mixin-matrix' / sources[0].name
            self.assertEqual(target.read_bytes(), raw)
            self.assertEqual(sources[0].read_bytes(), raw)
            self.assertEqual(current['retained_matrix_diagnostics'], [
                {'path': target.relative_to(root).as_posix(), 'sha256': hashlib.sha256(raw).hexdigest()}])
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)

    def test_diagnostic_retry_refuses_unproved_or_mismatched_owner(self):
        for change in ('active', 'different-record', 'wrong-workspace', 'unresolved'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                identity = 'a' * 32
                workspace = state / 'work' / identity
                source = workspace / local_build.STATE_NAME / 'mixin-matrix/diagnostics-control.json'
                source.parent.mkdir(parents=True)
                source.write_bytes(b'preserved untrusted diagnostic')
                attempt = {'schema': 2, 'id': identity, 'status': 'failed', 'validate': True,
                           'source_snapshot': workspace.relative_to(root).as_posix(),
                           'matrix_diagnostics_retention_pending': True}
                if change == 'active':
                    attempt['active_step'] = {'completion_relative': 'recovery/' + identity + '/step-' + 'b' * 32 + '.json'}
                elif change == 'wrong-workspace':
                    attempt['source_snapshot'] = '.local-validation/work/' + 'b' * 32
                elif change == 'unresolved':
                    attempt['status'] = 'cleanup-unresolved'
                recovery = local_build.initialize_recovery(state, attempt)
                local_build.atomic_json(state / 'latest-attempt.json', attempt)
                if change == 'different-record':
                    retained = dict(attempt, error='a different recorded error')
                    local_build.atomic_json(recovery / 'attempt.json', retained)
                journal_before = (state / 'latest-attempt.json').read_bytes()
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.retry_pending_matrix_diagnostics(root)
                self.assertEqual((state / 'latest-attempt.json').read_bytes(), journal_before)
                self.assertEqual(source.read_bytes(), b'preserved untrusted diagnostic')
                self.assertFalse((recovery / 'mixin-matrix').exists())

    def recovered_absent_output_state(self, root):
        state = root / local_build.STATE_NAME
        state.mkdir()
        identity = 'a' * 32
        attempt = {'schema': 2, 'id': identity, 'status': 'failed', 'validate': False,
                   'public_output_must_remain_absent': True,
                   'raw_output_transition': {'state': 'complete'}}
        recovery = local_build.initialize_recovery(state, attempt)
        self.outputs(root, b'old retained output')
        os.replace(root / 'build', recovery / 'previous-build')
        local_build.atomic_json(state / 'latest-attempt.json', attempt)
        return state, recovery

    def test_recovery_build_never_cleans_output_created_during_admission(self):
        for boundary in ('admission-publication', 'worker-start', 'no-competitor'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, recovery = self.recovered_absent_output_state(root)
                original = self.fake_step(root)
                appeared, build_directories = [], []
                def independent_output():
                    self.outputs(root, b'independent output')
                    appeared.append((root / 'build').stat().st_ino)
                def run(command, directory, environment, **kwargs):
                    if self.is_gradle(command):
                        build_directories.append(directory)
                        if boundary == 'worker-start':
                            independent_output()
                    original(command, directory, environment, **kwargs)
                write = local_build.atomic_json
                def interrupt_admission(path, value):
                    transition = value.get('raw_output_transition', {})
                    if (boundary == 'admission-publication' and not appeared
                            and path == state / 'latest-attempt.json'
                            and transition.get('build_step') == value.get('active_step')
                            and 'active_step' in value):
                        independent_output()
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=interrupt_admission), \
                     patch.object(local_build, 'run_step', side_effect=run), \
                     patch.object(local_build, 'move_build', wraps=local_build.move_build) as move:
                    if boundary == 'no-competitor':
                        self.assertEqual(local_build.execute(root, []), 0)
                    else:
                        with self.assertRaisesRegex(local_build.RawOutputRefusal, 'without replacing public output'):
                            local_build.execute(root, [])
                self.assertEqual(len(build_directories), 1)
                self.assertNotEqual(build_directories[0], root)
                self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old retained output')
                latest = self.state(root)
                self.assertTrue(latest['raw_output_transition']['private_output'])
                if boundary == 'no-competitor':
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')
                    self.assertNotIn('public_output_must_remain_absent', latest)
                    move.assert_not_called()
                else:
                    self.assertEqual((root / 'build').stat().st_ino, appeared[0])
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent output')
                    self.assertTrue(latest['public_output_must_remain_absent'])
                    rejected = state / 'recovery' / latest['id'] / 'rejected-build/libs/mod.jar'
                    self.assertEqual(rejected.read_bytes(), b'candidate')
                    self.assertEqual(move.call_args.args[0], build_directories[0])
                    self.assertIsNone(local_build.committed_bundle(state, latest['id']))

    def test_private_recovery_restart_does_not_assign_public_output_ownership(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            identity = 'a' * 32
            reference = {'completion_relative': 'recovery/' + identity + '/step-' + 'b' * 32 + '.json'}
            attempt = {'schema': 2, 'id': identity, 'status': 'running', 'validate': False,
                       'public_output_must_remain_absent': True, 'previous_build_retained': False,
                       'source_snapshot': '.local-validation/work/' + identity, 'active_step': reference,
                       'raw_output_transition': {'state': 'migrated', 'private_output': True,
                                                 'build_step': reference}}
            local_build.initialize_recovery(state, attempt)
            local_build.write_cleanup_receipt(state / reference['completion_relative'], 1234, 0)
            local_build.atomic_json(state / 'latest-attempt.json', attempt)
            self.outputs(root, b'independent public output')
            inode = (root / 'build').stat().st_ino
            local_build.reconcile_previous(root, state)
            self.assertEqual(self.state(root)['raw_output_transition']['state'], 'complete')
            self.assertNotIn('active_step', self.state(root))
            self.assertTrue(self.state(root)['public_output_must_remain_absent'])
            self.assertEqual((root / 'build').stat().st_ino, inode)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent public output')

    def diagnostic_attempt(self, root):
        state = root / local_build.STATE_NAME
        identity = 'a' * 32
        workspace = state / 'work' / identity
        source = workspace / local_build.STATE_NAME / 'mixin-matrix/diagnostics-control.json'
        source.parent.mkdir(parents=True)
        source.write_bytes(diagnostic_bytes('delivery-failed'))
        attempt = {'schema': 2, 'id': identity, 'status': 'failed', 'validate': True,
                   'source_snapshot': workspace.relative_to(root).as_posix(),
                   'matrix_diagnostics_retention_pending': True}
        recovery = local_build.initialize_recovery(state, attempt)
        local_build.atomic_json(state / 'latest-attempt.json', attempt)
        return state, workspace, recovery, source

    def test_private_migration_intent_is_recoverable_after_abrupt_prelaunch_exit(self):
        script = '''import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import local_build
sys.path.insert(0, str(Path(sys.argv[1]).parent / 'tests'))
from output_move_fixtures import enable_synthetic_output_moves
_synthetic_move_fixture = enable_synthetic_output_moves()
root = Path(sys.argv[2])
local_build.require_supported_host = lambda: None
def step(*args, completion_path, **kwargs):
    local_build.write_cleanup_receipt(completion_path, None, None)
local_build.run_step = step
write = local_build.atomic_json
def interrupted(path, value):
    result = write(path, value)
    transition = value.get('raw_output_transition', {})
    if (path.name == 'latest-attempt.json' and transition.get('private_output') is True
            and transition.get('state') == 'migration-pending'):
        os._exit(94)
    return result
local_build.atomic_json = interrupted
local_build.execute(root, [])
'''
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, old_recovery = self.recovered_absent_output_state(root)
            child = subprocess.run([sys.executable, '-I', '-S', '-c', script,
                                    str(ROOT / 'scripts'), str(root)], capture_output=True, timeout=20)
            self.assertEqual(child.returncode, 94, child.stderr.decode(errors='replace'))
            previous = self.state(root)
            self.assertEqual(previous['raw_output_transition'],
                             {'state': 'migration-pending', 'private_output': True})
            self.assertIs(previous['previous_build_retained'], False)
            self.assertNotIn('active_step', previous)
            self.assertEqual(previous['source_snapshot'], '.local-validation/work/' + previous['id'])
            self.assertFalse((root / 'build').exists())
            self.assertFalse((state / 'recovery' / previous['id'] / 'previous-build').exists())
            self.assertEqual((old_recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old retained output')
            local_build.reconcile_previous(root, state)
            self.assertEqual(self.state(root)['raw_output_transition']['state'], 'complete')
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, []), 0)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')

    def test_terminal_candidate_first_recovery_write_survives_abrupt_exit(self):
        script = '''import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
sys.path.insert(0, sys.argv[2])
import local_build, test_local_build
from output_move_fixtures import enable_synthetic_output_moves
_synthetic_move_fixture = enable_synthetic_output_moves()
root = Path(sys.argv[3])
local_build.require_supported_host = lambda: None
local_build.run_step = test_local_build.LocalBuildTests().fake_step(root)
write = local_build.atomic_json
def interrupted(path, value):
    result = write(path, value)
    if (path.name == 'attempt.json' and path.parent.parent.name == 'recovery'
            and value.get('status') == 'candidate-built'):
        os._exit(95)
    return result
local_build.atomic_json = interrupted
local_build.execute(root, [])
'''
        for private in (False, True):
            with self.subTest(private=private), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                if private:
                    self.recovered_absent_output_state(root)
                child = subprocess.run([sys.executable, '-I', '-S', '-c', script,
                                        str(ROOT / 'scripts'), str(ROOT / 'tests'), str(root)],
                                       capture_output=True, timeout=20)
                self.assertEqual(child.returncode, 95, child.stderr.decode(errors='replace'))
                previous = self.state(root)
                state = root / local_build.STATE_NAME
                retained = json.loads((state / 'recovery' / previous['id'] / 'attempt.json').read_text())
                self.assertEqual(previous['status'], 'running')
                self.assertEqual(retained['status'], 'candidate-built')
                self.assertIs(retained['journal_update_pending'], True)
                self.assertEqual(retained['journal_predecessor_sha256'],
                                 local_build.attempt_record_digest(previous))
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)
                self.assertEqual(self.state(root)['status'], 'candidate-built')
                self.assertNotIn('public_output_must_remain_absent', self.state(root))
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')

    def interrupted_output_adapter(self, root, mode, boundary):
        script = '''import os, sys
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
import local_build, test_local_build
from output_move_fixtures import enable_synthetic_output_moves
_synthetic_move_fixture = enable_synthetic_output_moves()
root, mode, boundary = Path(sys.argv[3]), sys.argv[4], sys.argv[5]
local_build.require_supported_host = lambda: None
fixture = test_local_build.LocalBuildTests()
ordinary_step = fixture.fake_step(root)
def step(command, *args, **kwargs):
    if mode == 'restore-receipt' and fixture.is_gradle(command):
        local_build.write_cleanup_receipt(kwargs['completion_path'], None, None)
        raise InterruptedError('controlled refusal before worker creation')
    return ordinary_step(command, *args, **kwargs)
local_build.run_step = step
def cancellation():
    path = root / local_build.STATE_NAME / 'latest-attempt.json'
    if mode == 'restore-not-admitted' and path.is_file():
        import json
        transition = json.loads(path.read_text()).get('raw_output_transition', {})
        if transition.get('state') == 'migrated' and 'build_step' not in transition:
            raise InterruptedError('controlled cancellation before build admission')
from contextlib import contextmanager
retained_move = local_build.raw_output_move._retained_source_move
prepare = local_build.raw_output_move.prepare_output_move
write = local_build.atomic_json
@contextmanager
def interrupted_rename(*args):
    with retained_move(*args) as rename:
        def interrupted():
            if boundary in ('after-rename', 'migration-after-rename'):
                rename()
            os._exit(96)
        selected = (args[1].name == 'previous-build' if boundary == 'migration-after-rename'
                    else args[1] == root / 'build')
        yield interrupted if selected else rename
def interrupted_prepare(*args, **kwargs):
    if boundary == 'after-certificate':
        prepare(*args, **kwargs)
    os._exit(97)
def interrupted_write(path, value):
    result = write(path, value)
    if (boundary == 'migration-preflight-write' and path.name == 'latest-attempt.json'
            and value.get('raw_output_transition', {}).get('state') == 'migration-preflight'):
        os._exit(99)
    phase = 'prepared' if boundary == 'prepared-recovery-write' else 'preparing'
    if (path.name == 'attempt.json' and value.get('journal_update_pending') is True
            and value.get('raw_output_move_pending', {}).get('phase') == phase):
        os._exit(98)
    return result
if boundary in ('origin-before-marker', 'origin-after-marker'):
    origin = local_build.migration_origin_witness
    def interrupted_origin(*args, **kwargs):
        if boundary == 'origin-after-marker':
            origin(*args, **kwargs)
        os._exit(99)
    local_build.migration_origin_witness = interrupted_origin
elif boundary in ('before-rename', 'after-rename', 'migration-after-rename'):
    local_build.raw_output_move._retained_source_move = interrupted_rename
elif boundary in ('before-certificate', 'after-certificate'):
    local_build.raw_output_move.prepare_output_move = interrupted_prepare
else:
    local_build.atomic_json = interrupted_write
local_build.execute(root, [], validate=mode == 'validated', check_cancellation=cancellation)
'''
        child = subprocess.run([sys.executable, '-I', '-S', '-c', script,
                                str(ROOT / 'scripts'), str(ROOT / 'tests'), str(root), mode, boundary],
                               capture_output=True, timeout=30)
        expected = (99 if boundary in ('migration-preflight-write', 'origin-before-marker', 'origin-after-marker') else
                    96 if boundary.endswith('rename') else
                    97 if boundary.endswith('certificate') else 98)
        self.assertEqual(child.returncode, expected, child.stderr.decode(errors='replace'))
        state = root / local_build.STATE_NAME
        public = self.state(root)
        recovery = state / 'recovery' / public['id']
        retained = json.loads((recovery / 'attempt.json').read_text())
        return state, recovery, public, retained

    def test_certified_output_adapter_recovers_actual_process_loss_around_rename(self):
        for mode in ('private', 'validated', 'restore-receipt', 'restore-not-admitted'):
            for boundary in ('before-rename', 'after-rename'):
                with self.subTest(mode=mode, boundary=boundary), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    if mode == 'private':
                        self.recovered_absent_output_state(root)
                    elif mode.startswith('restore'):
                        self.outputs(root, b'original retained output')
                    state, recovery, public, retained = self.interrupted_output_adapter(root, mode, boundary)
                    operation = 'previous-restoration' if mode.startswith('restore') else 'private-promotion'
                    self.assertEqual(public, retained)
                    self.assertEqual(public['raw_output_move_pending'],
                                     {'operation': operation, 'phase': 'prepared'})
                    container = public['raw_output_transition'] if mode.startswith('restore') else public
                    reference = container['restoration_certificate' if mode.startswith('restore')
                                          else 'promotion_certificate']
                    certificate = root / reference['path']
                    certificate_bytes = certificate.read_bytes()
                    source = (recovery / 'previous-build' if mode.startswith('restore') else
                              state / 'work' / public['id'] / 'build')
                    self.assertEqual(source.exists(), boundary == 'before-rename')
                    self.assertEqual((root / 'build').exists(), boundary == 'after-rename')
                    with patch.object(local_build, 'run_step') as run:
                        local_build.reconcile_previous(root, state)
                        run.assert_not_called()
                    current = self.state(root)
                    self.assertNotIn('raw_output_move_pending', current)
                    self.assertEqual(current, json.loads((recovery / 'attempt.json').read_text()))
                    self.assertFalse(source.exists())
                    self.assertEqual(certificate.read_bytes(), certificate_bytes)
                    expected_bytes = b'original retained output' if mode.startswith('restore') else b'candidate'
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), expected_bytes)
                    if mode.startswith('restore'):
                        self.assertTrue(current['previous_build_restored'])
                        self.assertFalse(current['previous_build_retained'])
                    else:
                        self.assertNotIn('public_output_must_remain_absent', current)
                        self.assertEqual(current['status'], 'validated' if mode == 'validated' else 'candidate-built')

    def test_certified_preparation_restarts_without_deleting_unreferenced_certificates(self):
        for mode in ('private', 'validated', 'restore-not-admitted'):
            for boundary in ('first-preparing-record', 'before-certificate', 'after-certificate'):
                with self.subTest(mode=mode, boundary=boundary), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    if mode == 'private':
                        self.recovered_absent_output_state(root)
                    elif mode.startswith('restore'):
                        self.outputs(root, b'original retained output')
                    state, recovery, public, retained = self.interrupted_output_adapter(root, mode, boundary)
                    operation = 'previous-restoration' if mode.startswith('restore') else 'private-promotion'
                    self.assertEqual(retained['raw_output_move_pending'],
                                     {'operation': operation, 'phase': 'preparing'})
                    if boundary == 'first-preparing-record':
                        self.assertNotIn('raw_output_move_pending', public)
                        self.assertEqual(retained['journal_predecessor_sha256'],
                                         local_build.attempt_record_digest(public))
                    previous_files = {path.relative_to(recovery): path.read_bytes()
                                      for path in recovery.rglob('*') if path.is_file() and path.name != 'attempt.json'}
                    with patch.object(local_build, 'run_step') as run:
                        local_build.reconcile_previous(root, state)
                        run.assert_not_called()
                    current = self.state(root)
                    self.assertNotIn('raw_output_move_pending', current)
                    self.assertEqual(current['raw_output_preparation_retries'], 1)
                    self.assertEqual(current, json.loads((recovery / 'attempt.json').read_text()))
                    for relative, raw in previous_files.items():
                        retained_path = (root / 'build' / Path(*relative.parts[1:])
                                         if relative.parts[0] == 'previous-build' else recovery / relative)
                        self.assertEqual(retained_path.read_bytes(), raw)
                    expected_bytes = b'original retained output' if mode.startswith('restore') else b'candidate'
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), expected_bytes)

    def test_unread_recovery_first_promotion_preserves_its_exact_public_predecessor(self):
        for invocation in ('reconcile', 'new-validation', 'preview'):
            with self.subTest(invocation=invocation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, recovery, public, retained = self.interrupted_output_adapter(
                    root, 'validated', 'first-preparing-record')
                self.assertEqual(public['status'], 'running')
                self.assertNotIn('raw_output_move_pending', public)
                self.assertEqual(retained['raw_output_move_pending'],
                                 {'operation': 'private-promotion', 'phase': 'preparing'})
                self.assertEqual(retained['journal_predecessor_sha256'],
                                 local_build.attempt_record_digest(public))
                journal, metadata = state / 'latest-attempt.json', recovery / 'attempt.json'
                journal_bytes, metadata_bytes = journal.read_bytes(), metadata.read_bytes()
                bundle, receipt = local_build.committed_bundle(state, public['id'])
                payloads = {path.relative_to(bundle): path.read_bytes()
                            for path in bundle.rglob('*') if path.is_file()}
                read_text = Path.read_text
                refused = []
                def unread_once(path, *args, **kwargs):
                    if path == metadata and not refused:
                        refused.append(True)
                        raise PermissionError('controlled first recovery record read failure')
                    return read_text(path, *args, **kwargs)
                with patch.object(Path, 'read_text', unread_once), \
                     patch.object(local_build, 'run_step') as worker:
                    with self.assertRaises(local_build.RecoveryRequired):
                        if invocation == 'reconcile':
                            local_build.reconcile_previous(root, state)
                        else:
                            local_build.execute(root, ['--help'] if invocation == 'preview' else [],
                                                validate=invocation == 'new-validation')
                    self.assertEqual(worker.call_count, 0)
                self.assertEqual(refused, [True])
                self.assertEqual(journal.read_bytes(), journal_bytes)
                self.assertEqual(metadata.read_bytes(), metadata_bytes)
                self.assertEqual({path.relative_to(bundle): path.read_bytes()
                                  for path in bundle.rglob('*') if path.is_file()}, payloads)
                from select_validated_artifact import select_artifact
                self.assertEqual(select_artifact(root).read_bytes(), b'candidate')
                self.assertEqual(journal.read_bytes(), journal_bytes)
                self.assertEqual(metadata.read_bytes(), metadata_bytes)
                # Once the original copy is readable, its exact predecessor
                # remains available to import and finish in this cooperative
                # protocol fixture. No new worker is required or admitted.
                with patch.object(local_build, 'run_step') as worker:
                    self.assertEqual(local_build.reconcile_previous(root, state), public['id'])
                    self.assertEqual(worker.call_count, 0)
                current = self.state(root)
                self.assertEqual(current['id'], public['id'])
                self.assertNotIn('raw_output_move_pending', current)
                self.assertEqual(current, json.loads(metadata.read_text()))
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')

    def test_preparing_output_never_adopts_a_competing_public_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.recovered_absent_output_state(root)
            state, recovery, public, retained = self.interrupted_output_adapter(root, 'private', 'after-certificate')
            workspace = state / 'work' / public['id']
            source = workspace / 'build'
            before = {path.relative_to(recovery): path.read_bytes() for path in recovery.rglob('*') if path.is_file()}
            self.outputs(root, b'independent public output')
            with self.assertRaises(local_build.RecoveryRequired), patch.object(local_build, 'run_step') as run:
                local_build.reconcile_previous(root, state)
            run.assert_not_called()
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent public output')
            self.assertEqual((source / 'libs/mod.jar').read_bytes(), b'candidate')
            for relative, raw in before.items():
                self.assertEqual((recovery / relative).read_bytes(), raw)
            with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0), \
                 patch.object(local_build, 'MAX_HISTORY_BYTES', 1), \
                 self.assertRaisesRegex(RuntimeError, 'protected local build history'):
                local_build.managed_history(state, 'f' * 32)
            self.assertTrue(workspace.is_dir())
            self.assertTrue(recovery.is_dir())

    def test_pending_validated_promotion_keeps_its_journal_and_bundle_reachable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, recovery, public, retained = self.interrupted_output_adapter(root, 'validated', 'before-rename')
            identity = public['id']
            self.outputs(root, b'independent public output')
            with patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'certified raw output move'):
                    local_build.execute(root, [])
                run.assert_not_called()
            self.assertEqual(self.state(root)['id'], identity)
            self.assertEqual(self.state(root)['raw_output_move_pending'],
                             {'operation': 'private-promotion', 'phase': 'prepared'})
            (state / 'last-validated.json').unlink()
            with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0), \
                 patch.object(local_build, 'MAX_VALIDATED_BUNDLES', 0):
                local_build.managed_history(state, 'f' * 32)
            self.assertIsNotNone(local_build.committed_bundle(state, identity))
            self.assertTrue((state / 'work' / identity / 'build').is_dir())
            self.assertTrue(recovery.is_dir())
            (root / 'build').rename(root / 'independent-retained-output')
            local_build.reconcile_previous(root, state)
            self.assertNotIn('raw_output_move_pending', self.state(root))
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')

    def test_live_optional_promotion_failure_retires_only_its_unadmitted_intent(self):
        for inherited in (False, True):
            with self.subTest(inherited=inherited), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                if inherited:
                    self.recovered_absent_output_state(root)
                prepare = local_build.raw_output_move.prepare_output_move
                prepared = []
                def competing_after_certificate(*args, **kwargs):
                    reference = prepare(*args, **kwargs)
                    self.outputs(root, b'independent public output')
                    prepared.append(reference)
                    return reference
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                     patch.object(local_build.raw_output_move, 'prepare_output_move',
                                  side_effect=competing_after_certificate), \
                     patch.object(local_build.raw_output_move, 'perform_output_move') as perform:
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                    perform.assert_not_called()
                self.assertEqual(len(prepared), 1)
                state = root / local_build.STATE_NAME
                current = self.state(root)
                self.assertEqual(current['status'], 'validated')
                self.assertEqual(current['public_output_promotion'], 'skipped-before-native-entry')
                self.assertEqual(current['raw_output_optional_promotion'],
                                 {'schema': 1, 'inherited_absence': inherited})
                self.assertNotIn('raw_output_move_pending', current)
                self.assertNotIn('promotion_certificate', current)
                self.assertEqual(current.get('public_output_must_remain_absent') is True, inherited)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent public output')
                self.assertEqual((state / 'work' / current['id'] / 'build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertTrue((root / prepared[0]['path']).is_file())
                self.assertIsNotNone(local_build.committed_bundle(state, current['id']))
                local_build.reconcile_previous(root, state)
                if inherited:
                    with patch.object(local_build, 'run_step') as run:
                        with self.assertRaises(local_build.RawOutputRefusal):
                            local_build.execute(root, [])
                        run.assert_not_called()
                else:
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                        self.assertEqual(local_build.execute(root, []), 0)
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')

    def test_unadmitted_optional_promotion_retirement_survives_public_journal_contention(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            prepare, write = local_build.raw_output_move.prepare_output_move, local_build.atomic_json
            entered = []
            def competing_after_certificate(*args, **kwargs):
                reference = prepare(*args, **kwargs)
                self.outputs(root, b'independent public output')
                entered.append(True)
                return reference
            def delay_public(path, value):
                if (path == state / 'latest-attempt.json'
                        and value.get('public_output_promotion') == 'skipped-before-native-entry'):
                    raise local_build.JournalLockTimeout('controlled public journal contention')
                return write(path, value)
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                 patch.object(local_build.raw_output_move, 'prepare_output_move',
                              side_effect=competing_after_certificate), \
                 patch.object(local_build, 'atomic_json', side_effect=delay_public):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            self.assertEqual(entered, [True])
            previous = self.state(root)
            self.assertEqual(previous['raw_output_move_pending']['phase'], 'preparing')
            recovery = state / 'recovery' / previous['id']
            recorded = json.loads((recovery / 'attempt.json').read_text())
            self.assertEqual(recorded['public_output_promotion'], 'skipped-before-native-entry')
            self.assertTrue(recorded['journal_update_pending'])
            self.assertEqual(recorded['journal_predecessor_sha256'], local_build.attempt_record_digest(previous))
            with patch.object(local_build.raw_output_move, 'perform_output_move') as perform:
                local_build.reconcile_previous(root, state)
                perform.assert_not_called()
            current = self.state(root)
            self.assertNotIn('raw_output_move_pending', current)
            self.assertNotIn('public_output_must_remain_absent', current)
            self.assertEqual(current, json.loads((recovery / 'attempt.json').read_text()))
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent public output')

    def test_interrupted_preparation_never_certifies_a_replacement_private_tree(self):
        for change in ('directory', 'jar'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, recovery, public, retained = self.interrupted_output_adapter(root, 'validated', 'after-certificate')
                source = state / 'work' / public['id'] / 'build'
                if change == 'directory':
                    source.rename(source.parent / 'preserved-original-build')
                    self.outputs(source.parent, b'candidate')
                else:
                    (source / 'libs/mod.jar').write_bytes(b'changed private JAR')
                local_build.reconcile_previous(root, state)
                self.assertEqual(self.state(root)['id'], public['id'])
                self.assertEqual(self.state(root)['raw_output_move_pending']['phase'], 'preparing')
                self.assertFalse((root / 'build').exists())
                self.assertIsNotNone(local_build.committed_bundle(state, public['id']))
                self.assertEqual((source / 'libs/mod.jar').read_bytes(),
                                 b'candidate' if change == 'directory' else b'changed private JAR')

    def test_diagnostic_partial_copy_never_publishes_an_upload_matching_file(self):
        for boundary in ('write', 'flush'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, workspace, recovery, source = self.diagnostic_attempt(root)
                raw = source.read_bytes()
                opened = Path.open
                failures = []
                class InterruptedCopy:
                    def __init__(self, stream):
                        self.stream = stream
                    def __enter__(self):
                        self.stream.__enter__()
                        return self
                    def __exit__(self, *args):
                        return self.stream.__exit__(*args)
                    def write(self, data):
                        if boundary == 'write':
                            self.stream.write(data[:7])
                            self.stream.flush()
                            failures.append(boundary)
                            raise OSError(errno.ENOSPC, 'synthetic partial diagnostic copy')
                        return self.stream.write(data)
                    def flush(self):
                        self.stream.flush()
                        failures.append(boundary)
                        raise OSError(errno.ENOSPC, 'synthetic diagnostic flush failure')
                def partial_copy(path, *args, **kwargs):
                    stream = opened(path, *args, **kwargs)
                    if path.name.startswith('.retaining-') and args[:1] == ('xb',):
                        return InterruptedCopy(stream)
                    return stream
                journal_before = (state / 'latest-attempt.json').read_bytes()
                with patch.object(Path, 'open', new=partial_copy):
                    with self.assertRaises(OSError):
                        local_build.retry_pending_matrix_diagnostics(root)
                self.assertEqual(failures, [boundary])
                self.assertEqual(list((recovery / 'mixin-matrix').glob('diagnostics-*.json')), [])
                self.assertEqual((state / 'latest-attempt.json').read_bytes(), journal_before)
                self.assertEqual(source.read_bytes(), raw)
                self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                self.assertEqual((recovery / 'mixin-matrix' / source.name).read_bytes(), raw)
                self.assertNotIn('matrix_diagnostics_retention_pending', self.state(root))

    def test_diagnostic_retry_resumes_after_recovery_commit_and_public_write_failure(self):
        for change in ('none', 'copied-bytes', 'unrelated-record'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, workspace, recovery, source = self.diagnostic_attempt(root)
                write = local_build.atomic_json
                failed = []
                def fail_public(path, value):
                    if path == state / 'latest-attempt.json':
                        failed.append(True)
                        raise local_build.JournalLockTimeout('synthetic second-record contention')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=fail_public):
                    with self.assertRaises(local_build.JournalLockTimeout):
                        local_build.retry_pending_matrix_diagnostics(root)
                self.assertEqual(failed, [True])
                self.assertTrue(self.state(root)['matrix_diagnostics_retention_pending'])
                completed = json.loads((recovery / 'attempt.json').read_text())
                self.assertNotIn('matrix_diagnostics_retention_pending', completed)
                self.assertEqual((recovery / 'mixin-matrix' / source.name).read_bytes(), source.read_bytes())
                if change == 'copied-bytes':
                    (recovery / 'mixin-matrix' / source.name).write_bytes(b'changed copy')
                elif change == 'unrelated-record':
                    completed['error'] = 'an unrelated recorded error'
                    local_build.atomic_json(recovery / 'attempt.json', completed)
                if change == 'none':
                    self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                    self.assertNotIn('matrix_diagnostics_retention_pending', self.state(root))
                    self.assertEqual(self.state(root), json.loads((recovery / 'attempt.json').read_text()))
                else:
                    before = (state / 'latest-attempt.json').read_bytes()
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.retry_pending_matrix_diagnostics(root)
                    self.assertEqual((state / 'latest-attempt.json').read_bytes(), before)
                self.assertTrue(workspace.is_dir())

    def test_diagnostic_retry_reads_pending_terminal_recovery_before_noop(self):
        for outcome in ('failed', 'validated'):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                original = self.fake_step(root)
                source_paths = []
                failure = subprocess.CalledProcessError(17, ['failed matrix'])
                def step(command, directory, environment, **kwargs):
                    original(command, directory, environment, **kwargs)
                    if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                        path = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-control.json'
                        path.parent.mkdir(parents=True)
                        path.write_bytes(diagnostic_bytes('complete private diagnostics'))
                        source_paths.append(path)
                        if outcome == 'failed':
                            raise failure
                write = local_build.atomic_json
                def fail_terminal_public(path, value):
                    if (path == state / 'latest-attempt.json' and value.get('status') == outcome
                            and 'finished_at_utc' in value):
                        raise local_build.JournalLockTimeout('synthetic terminal journal contention')
                    return write(path, value)
                with patch.object(local_build, 'run_step', side_effect=step), \
                     patch.object(local_build, 'retain_matrix_diagnostics', side_effect=PermissionError('scan unavailable')), \
                     patch.object(local_build, 'atomic_json', side_effect=fail_terminal_public):
                    if outcome == 'failed':
                        with self.assertRaises(subprocess.CalledProcessError) as caught:
                            local_build.execute(root, [], validate=True)
                        self.assertIs(caught.exception, failure)
                    else:
                        self.assertEqual(local_build.execute(root, [], validate=True), 0)
                previous = self.state(root)
                self.assertNotIn('matrix_diagnostics_retention_pending', previous)
                recovery = state / 'recovery' / previous['id']
                retained = json.loads((recovery / 'attempt.json').read_text())
                self.assertIs(retained['matrix_diagnostics_retention_pending'], True)
                self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                self.assertEqual((recovery / 'mixin-matrix' / source_paths[0].name).read_bytes(),
                                 diagnostic_bytes('complete private diagnostics'))
                self.assertEqual(self.state(root)['status'], outcome)
                self.assertNotIn('active_step', self.state(root))

    def test_deferred_diagnostics_wait_for_exact_late_cleanup_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original = self.fake_step(root)
            delayed, sources = [], []
            failure = subprocess.CalledProcessError(17, ['matrix cleanup pending'])
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                    path = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-control.json'
                    path.parent.mkdir(parents=True)
                    path.write_bytes(diagnostic_bytes('delayed cleanup diagnostic'))
                    sources.append(path)
                    delayed.append(kwargs['completion_path'])
                    delayed[0].unlink()
                    raise failure
            with patch.object(local_build, 'run_step', side_effect=step):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    local_build.execute(root, [], validate=True)
                self.assertIs(caught.exception, failure)
            previous = self.state(root)
            self.assertEqual(previous['status'], 'cleanup-unresolved')
            self.assertIs(previous['matrix_diagnostics_retention_pending'], True)
            with self.assertRaises(local_build.RecoveryRequired):
                local_build.retry_pending_matrix_diagnostics(root)
            self.assertEqual(sources[0].read_bytes(), diagnostic_bytes('delayed cleanup diagnostic'))
            local_build.write_cleanup_receipt(delayed[0], 1234, -9)
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            current = self.state(root)
            self.assertEqual(current['status'], 'failed')
            self.assertNotIn('active_step', current)
            self.assertNotIn('matrix_diagnostics_retention_pending', current)
            retained = root / current['retained_matrix_diagnostics'][0]['path']
            self.assertEqual(retained.read_bytes(), diagnostic_bytes('delayed cleanup diagnostic'))

    def test_initial_diagnostic_copy_refuses_linked_workspace_or_parent(self):
        for link_parent in (False, True):
            with self.subTest(link_parent=link_parent), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, workspace, recovery, source = self.diagnostic_attempt(root)
                selected = workspace.parent if link_parent else workspace
                outside = root / 'independent-directory'
                selected.rename(outside)
                try:
                    selected.symlink_to(outside, target_is_directory=True)
                except OSError:
                    self.skipTest('symbolic link creation is unavailable on this host')
                raw = source.read_bytes()
                with self.assertRaisesRegex(ValueError, 'directory must not be a link'):
                    local_build.retain_matrix_diagnostics(workspace, recovery, root, self.state(root))
                self.assertFalse((recovery / 'mixin-matrix').exists())
                self.assertEqual(source.read_bytes(), raw)

    def test_checked_diagnostic_export_uses_only_verified_complete_bytes(self):
        for copy_failure in (False, True):
            with self.subTest(copy_failure=copy_failure), diagnostic_export_temporary_directory() as temp:
                base = Path(temp).resolve()
                root, external = base / 'project', base / 'external'
                root.mkdir()
                external.mkdir()
                state, workspace, recovery, source = self.diagnostic_attempt(root)
                output = external / 'step-output.txt'
                environment = {'MATRIX_DIAGNOSTICS_EXPORT_PARENT': str(external), 'GITHUB_OUTPUT': str(output)}
                copy = local_build.publish_diagnostic_copy
                failures = []
                def unavailable(destination, name, raw):
                    if copy_failure and destination == recovery / 'mixin-matrix':
                        failures.append(True)
                        raise OSError(errno.ENOSPC, 'repository recovery storage is unavailable')
                    return copy(destination, name, raw)
                with patch.dict(os.environ, environment), \
                     patch.object(local_build, 'publish_diagnostic_copy', side_effect=unavailable):
                    if copy_failure:
                        with self.assertRaises(OSError) as caught:
                            local_build.retry_pending_matrix_diagnostics(root)
                        self.assertEqual(caught.exception.errno, errno.ENOSPC)
                        self.assertEqual(failures, [True])
                        self.assertTrue(self.state(root)['matrix_diagnostics_retention_pending'])
                    else:
                        self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                lines = output.read_text().splitlines()
                self.assertEqual(len(lines), 3)
                self.assertEqual(lines[0], 'matrix_diagnostics<<TPRM_CHECKED_MATRIX_DIAGNOSTIC_FILES')
                self.assertEqual(lines[2], 'TPRM_CHECKED_MATRIX_DIAGNOSTIC_FILES')
                exported = Path(lines[1])
                self.assertTrue(exported.is_relative_to(external))
                self.assertTrue(exported.is_file())
                self.assertEqual(exported.name, source.name)
                self.assertEqual([path.name for path in exported.parent.iterdir()], [source.name])
                self.assertEqual(exported.read_bytes(), source.read_bytes())
                self.assertTrue(workspace.is_dir())

    def test_strict_success_pointer_requires_every_publication_field(self):
        for field in ('receipt_sha256', 'source_manifest_sha256', 'validated_at_utc', 'scope'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                state = root / local_build.STATE_NAME
                old = self.state(root)['id']
                pointer = state / 'last-validated.json'
                partial = json.loads(pointer.read_text())
                partial.pop(field)
                local_build.atomic_json(pointer, partial)
                previous = {'schema': 2, 'id': 'b' * 32, 'status': 'running', 'validate': True,
                            'validation_publication': 'started', 'last_committed_bundle': old}
                local_build.initialize_recovery(state, previous)
                local_build.atomic_json(state / 'latest-attempt.json', previous)
                pointer_bytes = pointer.read_bytes()
                journal_bytes = (state / 'latest-attempt.json').read_bytes()
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'pointer cannot be checked'):
                    local_build.reconcile_previous(root, state)
                self.assertEqual(pointer.read_bytes(), pointer_bytes)
                self.assertEqual((state / 'latest-attempt.json').read_bytes(), journal_bytes)
                self.assertIsNotNone(local_build.committed_bundle(state, old))

    def test_prepublication_history_proof_survives_before_replacement_journal(self):
        script = '''import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import local_build
local_build.require_supported_host = lambda: None
local_build.MAX_HISTORY_BYTES = int(sys.argv[3])
initialize = local_build.initialize_recovery
def interrupted(state, attempt):
    result = initialize(state, attempt)
    os._exit(96)
local_build.initialize_recovery = interrupted
local_build.execute(Path(sys.argv[2]), [], validate=True)
'''
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            state = root / local_build.STATE_NAME
            original = self.state(root)['id']
            pointer = state / 'last-validated.json'
            pointer.unlink()
            pointer.mkdir()
            (pointer / 'preserve.txt').write_bytes(b'independent pointer evidence')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(
                    root, fail=lambda command: self.command_name(command) == 'unittest')):
                with self.assertRaises(subprocess.CalledProcessError):
                    local_build.execute(root, [], validate=True)
            previous = self.state(root)
            recovery = state / 'recovery' / previous['id']
            self.assertEqual(previous['validation_publication'], 'not-started')
            self.assertTrue((recovery / 'rejected-build').is_dir())
            budget = sum(path.stat().st_size for category in ('validated', 'recovery', 'work')
                         for path in (state / category / original).rglob('*') if path.is_file())
            child = subprocess.run([sys.executable, '-I', '-S', '-c', script,
                                    str(ROOT / 'scripts'), str(root), str(budget)],
                                   capture_output=True, timeout=20)
            self.assertEqual(child.returncode, 96, child.stderr.decode(errors='replace'))
            self.assertEqual(self.state(root)['id'], previous['id'])
            self.assertTrue((recovery / 'attempt.json').is_file())
            self.assertEqual(local_build.reconcile_previous(root, state), original)
            self.assertEqual((pointer / 'preserve.txt').read_bytes(), b'independent pointer evidence')

    def test_no_worker_without_previous_output_never_adopts_a_foreign_tree(self):
        for boundary in ('before-admission', 'empty-worker-receipt'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                appeared = []
                def foreign_output():
                    self.outputs(root, b'independent writer')
                    appeared.append((root / 'build').stat().st_ino)
                write = local_build.atomic_json
                def interrupt_before_worker(path, value):
                    result = write(path, value)
                    if (boundary == 'before-admission' and not appeared
                            and path.name == 'latest-attempt.json'
                            and value.get('raw_output_transition', {}).get('state') == 'migrated'):
                        foreign_output()
                        raise InterruptedError('no Gradle worker was admitted')
                    return result
                def step(command, *args, **kwargs):
                    self.receipt_only(command, *args, **kwargs)
                    if self.is_gradle(command):
                        self.assertEqual(boundary, 'empty-worker-receipt')
                        foreign_output()
                        raise InterruptedError('the admitted owner proved no worker was started')
                with patch.object(local_build, 'atomic_json', side_effect=interrupt_before_worker), \
                     patch.object(local_build, 'run_step', side_effect=step):
                    with self.assertRaises(InterruptedError):
                        local_build.execute(root, [])
                previous = self.state(root)
                self.assertIs(previous['previous_build_retained'], False)
                self.assertIs(previous['raw_output_ownership_pending'], True)
                self.assertIs(previous['public_output_must_remain_absent'], True)
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'ownership reconciliation'):
                        local_build.execute(root, [])
                    run.assert_not_called()
                self.assertEqual((root / 'build').stat().st_ino, appeared[0])
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent writer')
                held = root / 'writer-retained-output'
                os.replace(root / 'build', held)
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, []), 0)
                self.assertEqual((held / 'libs/mod.jar').read_bytes(), b'independent writer')

    def test_no_worker_restart_refuses_unowned_output_with_or_without_a_step(self):
        for admitted in (False, True):
            with self.subTest(admitted=admitted), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                attempt = {'schema': 2, 'id': 'a' * 32, 'status': 'running', 'validate': False,
                           'previous_build_retained': False,
                           'raw_output_transition': {'state': 'migrated'}}
                recovery = local_build.initialize_recovery(state, attempt)
                if admitted:
                    reference = {'completion_relative': 'recovery/' + attempt['id'] + '/step-' + 'b' * 32 + '.json'}
                    attempt['raw_output_transition']['build_step'] = reference
                    local_build.write_cleanup_receipt(state / reference['completion_relative'], None, None)
                local_build.atomic_json(state / 'latest-attempt.json', attempt)
                self.outputs(root, b'independent output after interruption')
                before = (state / 'latest-attempt.json').read_bytes()
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'unowned public build tree'):
                    local_build.reconcile_previous(root, state)
                self.assertEqual((state / 'latest-attempt.json').read_bytes(), before)
                self.assertFalse((recovery / 'previous-build').exists())
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent output after interruption')

    def test_outer_cleanup_does_not_retire_inner_matrix_recovery_evidence(self):
        markers = ('active.json', 'observation-failed.json', 'observed.json.' + 'c' * 32 + '.tmp')
        for marker in markers:
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                original = self.fake_step(root)
                evidence = []
                def failed_matrix(command, directory, environment, **kwargs):
                    original(command, directory, environment, **kwargs)
                    if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                        matrix = directory / local_build.STATE_NAME / 'mixin-matrix'
                        matrix.mkdir(parents=True)
                        (matrix / marker).write_bytes(b'{"status":"inner cleanup is unproved"}\n')
                        (matrix / 'diagnostics-control.json').write_bytes(diagnostic_bytes('checked diagnostic bytes'))
                        evidence.append(matrix)
                        raise subprocess.CalledProcessError(17, ['inner matrix recovery refused'])
                with patch.object(local_build, 'run_step', side_effect=failed_matrix):
                    with self.assertRaises(subprocess.CalledProcessError):
                        local_build.execute(root, [], validate=True)
                previous = self.state(root)
                state = root / local_build.STATE_NAME
                workspace = state / 'work' / previous['id']
                self.assertEqual(previous['status'], 'failed')
                self.assertNotIn('active_step', previous)
                self.assertIs(previous['matrix_recovery_pending'], True)
                self.assertTrue(workspace.is_dir())
                self.assertEqual((evidence[0] / marker).read_bytes(), b'{"status":"inner cleanup is unproved"}\n')
                with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0), \
                     patch.object(local_build, 'MAX_HISTORY_BYTES', 0):
                    with self.assertRaisesRegex(RuntimeError, 'protected local build history'):
                        local_build.managed_history(state)
                self.assertTrue(workspace.is_dir())
                self.assertTrue((state / 'recovery' / previous['id'] / 'attempt.json').is_file())
                self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                self.assertTrue(workspace.is_dir())
                self.assertTrue((evidence[0] / marker).is_file())

    def test_terminal_journal_refusal_preserves_primary_failure_and_workspace(self):
        for damaged in (b'{invalid JSON', b'{"id":"ffffffffffffffffffffffffffffffff"}\n'):
            with self.subTest(damaged=damaged), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                original = self.fake_step(root)
                failure = subprocess.CalledProcessError(17, ['original matrix failure'])
                sources = []
                def step(command, directory, environment, **kwargs):
                    original(command, directory, environment, **kwargs)
                    if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                        source = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-control.json'
                        source.parent.mkdir(parents=True)
                        source.write_bytes(diagnostic_bytes('preserve complete source evidence'))
                        sources.append(source)
                        raise failure
                retain = local_build.retain_matrix_diagnostics
                def corrupt_journal(*args):
                    retain(*args)
                    (state / 'latest-attempt.json').write_bytes(damaged)
                with patch.object(local_build, 'run_step', side_effect=step), \
                     patch.object(local_build, 'retain_matrix_diagnostics', side_effect=corrupt_journal):
                    with self.assertRaises(subprocess.CalledProcessError) as caught:
                        local_build.execute(root, [], validate=True)
                    self.assertIs(caught.exception, failure)
                self.assertEqual((state / 'latest-attempt.json').read_bytes(), damaged)
                self.assertEqual(sources[0].read_bytes(), diagnostic_bytes('preserve complete source evidence'))
                self.assertTrue(sources[0].parents[2].is_dir())

    def test_checked_retained_diagnostics_export_without_original_workspace(self):
        with diagnostic_export_temporary_directory() as temp:
            base = Path(temp).resolve()
            root, external = base / 'project', base / 'external'
            root.mkdir()
            external.mkdir()
            state, workspace, recovery, source = self.diagnostic_attempt(root)
            raw, name = source.read_bytes(), source.name
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            local_build.remove_tree(workspace)
            output = external / 'step-output.txt'
            with patch.dict(os.environ, {'MATRIX_DIAGNOSTICS_EXPORT_PARENT': str(external),
                                         'GITHUB_OUTPUT': str(output)}):
                self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                exported = Path(output.read_text().splitlines()[1])
                self.assertEqual(exported.name, name)
                self.assertEqual(exported.read_bytes(), raw)
                output.unlink()
                (recovery / 'mixin-matrix' / name).write_bytes(b'corrupt retained copy')
                with self.assertRaisesRegex(local_build.RecoveryRequired, 'digest does not match'):
                    local_build.retry_pending_matrix_diagnostics(root)
                self.assertFalse(output.exists())

    def test_validation_checks_the_test_volume_before_starting_gradle(self):
        for exit_code in (0, 17):
            with self.subTest(exit_code=exit_code), tempfile.TemporaryDirectory() as temp:
                base = Path(temp).resolve()
                root = base / 'project'
                root.mkdir()
                self.outputs(root, b'original public output')
                original_identity = (root / 'build').stat().st_ino
                scripts = root / 'scripts'
                scripts.mkdir()
                (scripts / 'verify_dependency_snapshot_source.py').write_text(
                    'import json, os, sys\nfrom pathlib import Path\n'
                    'record = {"arguments": sys.argv[1:], "cwd": str(Path.cwd()), '
                    '"context": os.environ.get("TPRM_PREFLIGHT_CONTEXT"), '
                    '"git_ceiling": os.environ.get("GIT_CEILING_DIRECTORIES")}\n'
                    'Path(os.environ["TPRM_PREFLIGHT_CONTEXT_FILE"]).write_text(json.dumps(record))\n'
                    'raise SystemExit(int(os.environ["TPRM_PREFLIGHT_CONTEXT_EXIT"]))\n', encoding='ascii')
                observation = base / 'preflight-context.json'
                environment = {'TPRM_PREFLIGHT_CONTEXT': 'private-validation-context',
                               'TPRM_PREFLIGHT_CONTEXT_FILE': str(observation),
                               'TPRM_PREFLIGHT_CONTEXT_EXIT': str(exit_code)}
                native_step, ordinary = local_build.run_step, self.fake_step(root)
                calls, probe_environment, build_environment = [], [], []
                def supervised(command, directory, child_environment, **kwargs):
                    calls.append(self.command_name(command))
                    if command[-1:] == ['--preflight-artifact-write-exclusion']:
                        probe_environment.append(dict(child_environment))
                        return native_step(command, directory, child_environment, **kwargs)
                    if self.is_gradle(command):
                        build_environment.append(dict(child_environment))
                    return ordinary(command, directory, child_environment, **kwargs)
                cwd = Path.cwd()
                with patch.dict(os.environ, environment), patch.object(local_build, 'run_step', side_effect=supervised):
                    if exit_code:
                        with self.assertRaises(subprocess.CalledProcessError) as caught:
                            local_build.execute(root, [], validate=True)
                        self.assertEqual(caught.exception.returncode, exit_code)
                    else:
                        self.assertEqual(local_build.execute(root, [], validate=True), 0)
                self.assertEqual(Path.cwd(), cwd)
                current = self.state(root)
                workspace = root / current['source_snapshot']
                self.assertEqual(json.loads(observation.read_text()), {
                    'arguments': ['--preflight-artifact-write-exclusion'], 'cwd': str(workspace),
                    'context': 'private-validation-context', 'git_ceiling': str(workspace.parent)})
                self.assertEqual(calls[:2], ['verify_gradle_wrapper.py', 'verify_dependency_snapshot_source.py'])
                self.assertEqual(len(probe_environment), 1)
                if exit_code:
                    self.assertNotIn('gradle', calls)
                    self.assertEqual(current['status'], 'failed')
                    self.assertIsNone(local_build.committed_bundle(root / local_build.STATE_NAME, current['id']))
                else:
                    self.assertEqual(len(build_environment), 1)
                    self.assertTrue(probe_environment[0] == build_environment[0],
                                    'supervised preflight and Gradle received different environments')
                    self.assertEqual(current['status'], 'validated')
                self.assertNotIn('active_step', current)
                self.assertNotIn('raw_output_move_pending', current)
                self.assertEqual((root / 'build').stat().st_ino, original_identity)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'original public output')

    def test_diagnostic_retry_quarantines_incomplete_or_invalid_producer_records(self):
        for raw in (b'{"schema":1,', b'[]', b'{"schema":1,"messages":[]}',
                    b'{"schema":1,"messages":[{"stream":"stderr"}]}',
                    b'\xef\xbb\xbf' + diagnostic_bytes('BOM is outside the UTF-8 record grammar'),
                    diagnostic_bytes('UTF-16 is outside the record grammar').decode('ascii').encode('utf-16')):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, workspace, recovery, source = self.diagnostic_attempt(root)
                source.write_bytes(raw)
                self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                self.assertEqual(source.read_bytes(), raw)
                current = self.state(root)
                self.assertNotIn('matrix_diagnostics_retention_pending', current)
                self.assertEqual(current, json.loads((recovery / 'attempt.json').read_text()))
                self.assertEqual(current.get('retained_matrix_diagnostics', []), [])
                self.assertEqual(len(current['quarantined_matrix_diagnostics']), 1)
                row = current['quarantined_matrix_diagnostics'][0]
                self.assertEqual((root / row['path']).read_bytes(), raw)
                self.assertEqual(root / row['source_path'], source)
                self.assertEqual(row['classification'], 'invalid-producer-record')
                self.assertEqual(row['bytes'], len(raw))
                self.assertEqual(row['sha256'], hashlib.sha256(raw).hexdigest())
                self.assertFalse((recovery / 'mixin-matrix').exists())
                self.assertTrue(workspace.is_dir())

    def test_large_invalid_diagnostic_is_quarantined_without_suppressing_valid_neighbor(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, workspace, recovery, source = self.diagnostic_attempt(root)
            valid = source.read_bytes()
            large = diagnostic_bytes('x' * (9 * 1024 * 1024))
            oversized = source.with_name('diagnostics-oversized.json')
            oversized.write_bytes(large)
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            current = self.state(root)
            self.assertEqual(current['retained_matrix_diagnostics'], [
                {'path': (recovery / 'mixin-matrix' / source.name).relative_to(root).as_posix(),
                 'sha256': hashlib.sha256(valid).hexdigest()}])
            self.assertEqual(len(current['quarantined_matrix_diagnostics']), 1)
            row = current['quarantined_matrix_diagnostics'][0]
            self.assertEqual(row['bytes'], len(large))
            self.assertEqual((root / row['path']).read_bytes(), large)
            self.assertEqual(oversized.read_bytes(), large)
            self.assertEqual(local_build.retained_diagnostic_bytes(root, state, current), [(source.name, valid)])
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)

    def test_diagnostic_inventory_overflow_preserves_pending_owner_and_original_bytes(self):
        for limit in ('file', 'total', 'count'):
            with self.subTest(limit=limit), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, workspace, recovery, source = self.diagnostic_attempt(root)
                neighbor = source.with_name('diagnostics-neighbor.json')
                neighbor.write_bytes(source.read_bytes())
                raw_sources = {path.name: path.read_bytes() for path in source.parent.iterdir()}
                owners = {path: path.read_bytes() for path in
                          (state / 'latest-attempt.json', recovery / 'attempt.json')}
                maximum = (len(source.read_bytes()) - 1 if limit == 'file' else
                           len(source.read_bytes()) + 1 if limit == 'total' else 64 * 1024 * 1024)
                with patch.object(local_build, 'MAX_MATRIX_DIAGNOSTIC_TOTAL_BYTES', maximum), \
                     patch.object(local_build, 'MAX_MATRIX_DIAGNOSTICS', 1 if limit == 'count' else 1024):
                    with self.assertRaises((ValueError, local_build.RecoveryRequired)):
                        local_build.retry_pending_matrix_diagnostics(root)
                self.assertEqual({path: path.read_bytes() for path in owners}, owners)
                self.assertEqual({path.name: path.read_bytes() for path in source.parent.iterdir()}, raw_sources)
                self.assertTrue(self.state(root)['matrix_diagnostics_retention_pending'])

    def test_identical_retained_diagnostic_needs_no_new_staging_space(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, workspace, recovery, source = self.diagnostic_attempt(root)
            destination = recovery / 'mixin-matrix'
            destination.mkdir()
            raw = source.read_bytes()
            (destination / source.name).write_bytes(raw)
            opened = Path.open
            def no_staging(path, *args, **kwargs):
                if path.name.startswith('.retaining-'):
                    self.fail('an identical completed copy must not allocate another staging file')
                return opened(path, *args, **kwargs)
            with patch.object(Path, 'open', new=no_staging):
                self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            self.assertEqual((destination / source.name).read_bytes(), raw)
            self.assertTrue(workspace.is_dir())

    def test_checked_diagnostic_export_survives_terminal_journal_contention(self):
        with diagnostic_export_temporary_directory() as temp:
            base = Path(temp).resolve()
            root, external = base / 'project', base / 'export'
            root.mkdir()
            external.mkdir()
            state, workspace, recovery, source = self.diagnostic_attempt(root)
            output = external / 'step-output.txt'
            write = local_build.atomic_json
            contended = []
            def fail_public(path, value):
                if path == state / 'latest-attempt.json':
                    contended.append(True)
                    raise local_build.JournalLockTimeout('controlled terminal journal contention')
                return write(path, value)
            with patch.dict(os.environ, {'MATRIX_DIAGNOSTICS_EXPORT_PARENT': str(external),
                                         'GITHUB_OUTPUT': str(output)}), \
                 patch.object(local_build, 'atomic_json', side_effect=fail_public):
                with self.assertRaises(local_build.JournalLockTimeout):
                    local_build.retry_pending_matrix_diagnostics(root)
            self.assertEqual(contended, [True])
            exported = Path(output.read_text().splitlines()[1])
            self.assertEqual(exported.name, source.name)
            self.assertEqual(exported.read_bytes(), source.read_bytes())
            self.assertTrue(self.state(root)['matrix_diagnostics_retention_pending'])
            self.assertTrue(workspace.is_dir())
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            self.assertEqual(self.state(root), json.loads((recovery / 'attempt.json').read_text()))

    def test_pending_diagnostics_are_settled_before_replacing_the_owner_journal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, workspace, recovery, source = self.diagnostic_attempt(root)
            identity = self.state(root)['id']
            with patch.object(local_build, 'retain_matrix_diagnostics', side_effect=OSError('copy unavailable')), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(OSError):
                    local_build.execute(root, [])
                run.assert_not_called()
            self.assertEqual(self.state(root)['id'], identity)
            self.assertTrue(self.state(root)['matrix_diagnostics_retention_pending'])
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, []), 0)
            self.assertNotEqual(self.state(root)['id'], identity)
            retained = json.loads((recovery / 'attempt.json').read_text())
            self.assertNotIn('matrix_diagnostics_retention_pending', retained)
            self.assertEqual((root / retained['retained_matrix_diagnostics'][0]['path']).read_bytes(),
                             source.read_bytes())

    def test_late_cleanup_reconciliation_preserves_the_diagnostic_owner_pair(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, workspace, recovery, source = self.diagnostic_attempt(root)
            attempt = self.state(root)
            reference = {'completion_relative': 'recovery/' + attempt['id'] + '/step-' + 'b' * 32 + '.json'}
            attempt.update(status='cleanup-unresolved', active_step=reference,
                           validation_publication='not-started', cleanup_pending='controlled late cleanup')
            local_build.atomic_json(state / 'latest-attempt.json', attempt)
            local_build.atomic_json(recovery / 'attempt.json', attempt)
            local_build.write_cleanup_receipt(state / reference['completion_relative'], 1234, -9)
            local_build.reconcile_previous(root, state)
            current = self.state(root)
            self.assertEqual(current, json.loads((recovery / 'attempt.json').read_text()))
            self.assertEqual(current['status'], 'interrupted')
            self.assertTrue(current['matrix_diagnostics_retention_pending'])
            self.assertNotIn('active_step', current)
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            current = self.state(root)
            self.assertEqual((root / current['retained_matrix_diagnostics'][0]['path']).read_bytes(),
                             source.read_bytes())

    def test_reconcile_completed_promotion_keeps_exact_pending_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                    path = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-control.json'
                    path.parent.mkdir(parents=True)
                    path.write_bytes(diagnostic_bytes('complete witnessed diagnostics'))
            write = local_build.atomic_json
            failures = []
            def fail_terminal(path, value):
                if path == state / 'latest-attempt.json' and 'finished_at_utc' in value:
                    failures.append(True)
                    raise local_build.JournalLockTimeout('controlled final write contention')
                return write(path, value)
            with patch.object(local_build, 'run_step', side_effect=step), \
                 patch.object(local_build, 'retain_matrix_diagnostics', side_effect=OSError('copy unavailable')), \
                 patch.object(local_build, 'atomic_json', side_effect=fail_terminal):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            previous = self.state(root)
            self.assertEqual(failures, [True])
            self.assertEqual(previous['raw_output_move_pending'],
                             {'operation': 'private-promotion', 'phase': 'prepared'})
            self.assertNotIn('finished_at_utc', previous)
            recovery = state / 'recovery' / previous['id']
            local_build.reconcile_previous(root, state)
            current = self.state(root)
            self.assertTrue(current['matrix_diagnostics_retention_pending'])
            self.assertEqual(current['public_output_promotion'], 'completed')
            self.assertEqual(current, json.loads((recovery / 'attempt.json').read_text()))
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            raw = (root / self.state(root)['retained_matrix_diagnostics'][0]['path']).read_bytes()
            self.assertEqual(raw, diagnostic_bytes('complete witnessed diagnostics'))

    def test_validation_recovers_only_completed_output_promotion(self):
        for competing in (False, True):
            with self.subTest(competing=competing), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, _ = self.recovered_absent_output_state(root)
                original = self.fake_step(root)
                def run(command, directory, environment, **kwargs):
                    original(command, directory, environment, **kwargs)
                    if competing and self.command_name(command) == 'verify_supported_apis.py':
                        self.outputs(root, b'independent output')
                write = local_build.atomic_json
                def lose_terminal_journal(path, value):
                    if (path == state / 'latest-attempt.json' and value.get('status') == 'validated'
                            and 'finished_at_utc' in value):
                        raise local_build.JournalLockTimeout('terminal publication record contended')
                    return write(path, value)
                with patch.object(local_build, 'run_step', side_effect=run), \
                     patch.object(local_build, 'atomic_json', side_effect=lose_terminal_journal):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                previous = self.state(root)
                self.assertTrue(previous['public_output_must_remain_absent'])
                retained = json.loads((state / 'recovery' / previous['id'] / 'attempt.json').read_text())
                local_build.reconcile_previous(root, state)
                recovered = self.state(root)
                self.assertEqual(recovered['status'], 'validated')
                self.assertEqual(recovered.get('public_output_must_remain_absent'), True if competing else None)
                self.assertEqual(retained.get('public_output_promotion'), None if competing else 'completed')
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent output' if competing else b'candidate')

    def test_validation_promotion_uses_the_receipt_bound_top_level_jar(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    nested = directory / 'build/libs/dependencies/helper.jar'
                    nested.parent.mkdir()
                    nested.write_bytes(b'nested dependency payload')
            with patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            state, current = root / local_build.STATE_NAME, self.state(root)
            bundle, receipt = local_build.committed_bundle(state, current['id'])
            self.assertIn('files/libs/dependencies/helper.jar', receipt['files_sha256'])
            self.assertEqual(current.get('public_output_promotion'), 'completed')
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')
            local_build.require_promotion_payload(state, current, root / 'build')
            (root / 'build/libs/mod.jar').write_bytes(b'changed candidate')
            with self.assertRaisesRegex(local_build.RecoveryRequired, 'differs from its committed JAR'):
                local_build.require_promotion_payload(state, current, root / 'build')
            self.assertEqual((bundle / 'files/libs/mod.jar').read_bytes(), b'candidate')

    def test_completed_move_successors_survive_another_public_journal_failure(self):
        for mode in ('validated', 'restore-receipt', 'restore-not-admitted'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                if mode.startswith('restore'):
                    self.outputs(root, b'original retained output')
                state, recovery, public, _ = self.interrupted_output_adapter(root, mode, 'before-rename')
                write = local_build.atomic_json
                contended = []
                def refuse_final_public(path, value):
                    if (path == state / 'latest-attempt.json' and
                            'reconciled_at_utc' in value and not value.get('raw_output_move_pending')):
                        contended.append(True)
                        raise local_build.JournalLockTimeout('controlled recovered terminal write failure')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=refuse_final_public):
                    with self.assertRaises(local_build.JournalLockTimeout):
                        local_build.reconcile_previous(root, state)
                self.assertEqual(contended, [True])
                previous = self.state(root)
                recorded = json.loads((recovery / 'attempt.json').read_text())
                self.assertEqual(previous['raw_output_move_pending']['phase'], 'prepared')
                self.assertNotIn('raw_output_move_pending', recorded)
                self.assertIn('reconciled_at_utc', recorded)
                self.assertEqual(recorded['journal_predecessor_sha256'],
                                 local_build.attempt_record_digest(previous))
                for fault in ('unrelated-field', 'certificate-digest'):
                    bad = json.loads(json.dumps(recorded))
                    if fault == 'unrelated-field':
                        bad['unrelated_terminal_change'] = True
                    else:
                        container = bad['raw_output_transition'] if mode.startswith('restore') else bad
                        key = 'restoration_certificate' if mode.startswith('restore') else 'promotion_certificate'
                        container[key]['sha256'] = '0' * 64
                    with self.subTest(fault=fault), self.assertRaises(local_build.RecoveryRequired):
                        local_build.completed_diagnostic_record(state, previous, bad)
                with patch.object(local_build, 'run_step') as run, \
                     patch.object(local_build.raw_output_move, 'perform_output_move') as move:
                    local_build.reconcile_previous(root, state)
                    run.assert_not_called()
                    move.assert_not_called()
                current = self.state(root)
                self.assertEqual(current, json.loads((recovery / 'attempt.json').read_text()))
                self.assertNotIn('raw_output_move_pending', current)
                expected = b'original retained output' if mode.startswith('restore') else b'candidate'
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), expected)
                if mode.startswith('restore'):
                    self.assertIs(current['previous_build_restored'], True)
                    self.assertIs(current['previous_build_retained'], False)

    def test_witnessed_prepared_move_survives_caller_loss_before_public_publication(self):
        for mode in ('validated', 'restore-not-admitted'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                if mode.startswith('restore'):
                    self.outputs(root, b'original retained output')
                state, recovery, public, recorded = self.interrupted_output_adapter(
                    root, mode, 'prepared-recovery-write')
                self.assertEqual(public['raw_output_move_pending']['phase'], 'preparing')
                self.assertEqual(recorded['raw_output_move_pending']['phase'], 'prepared')
                self.assertEqual(recorded['journal_predecessor_sha256'],
                                 local_build.attempt_record_digest(public))
                self.assertFalse((root / 'build').exists())
                for fault in ('unrelated-field', 'certificate-digest'):
                    bad = json.loads(json.dumps(recorded))
                    if fault == 'unrelated-field':
                        bad['unrelated_prepared_change'] = True
                    else:
                        container = bad['raw_output_transition'] if mode.startswith('restore') else bad
                        key = 'restoration_certificate' if mode.startswith('restore') else 'promotion_certificate'
                        container[key]['sha256'] = '0' * 64
                    with self.subTest(fault=fault), self.assertRaises(local_build.RecoveryRequired):
                        local_build.completed_diagnostic_record(state, public, bad)
                with patch.object(local_build, 'run_step') as run:
                    local_build.reconcile_previous(root, state)
                    run.assert_not_called()
                current = self.state(root)
                self.assertEqual(current, json.loads((recovery / 'attempt.json').read_text()))
                self.assertNotIn('raw_output_move_pending', current)
                expected = b'original retained output' if mode.startswith('restore') else b'candidate'
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), expected)

    def test_repository_diagnostics_settle_despite_external_export_failure(self):
        for journal_failure in (False, True):
            with self.subTest(journal_failure=journal_failure), diagnostic_export_temporary_directory() as temp:
                base = Path(temp).resolve()
                root, external = base / 'project', base / 'external'
                root.mkdir()
                external.mkdir()
                state, workspace, recovery, source = self.diagnostic_attempt(root)
                old_identity = self.state(root)['id']
                failure = OSError(errno.ENOSPC, 'controlled external export storage failure')
                journal_error = local_build.JournalLockTimeout('controlled public settlement contention')
                copy, write = local_build.publish_diagnostic_copy, local_build.atomic_json
                export_failures = []
                def fail_export(destination, name, raw):
                    if external in destination.parents:
                        export_failures.append(True)
                        raise failure
                    return copy(destination, name, raw)
                def fail_public(path, value):
                    if path == state / 'latest-attempt.json':
                        raise journal_error
                    return write(path, value)
                with patch.dict(os.environ, {'MATRIX_DIAGNOSTICS_EXPORT_PARENT': str(external),
                                             'GITHUB_OUTPUT': str(external / 'step-output.txt')}), \
                     patch.object(local_build, 'publish_diagnostic_copy', side_effect=fail_export):
                    with contextlib.ExitStack() as patches:
                        if journal_failure:
                            patches.enter_context(patch.object(local_build, 'atomic_json', side_effect=fail_public))
                        with self.assertRaises(OSError) as caught:
                            local_build.retry_pending_matrix_diagnostics(root)
                    self.assertIs(caught.exception, failure)
                    recorded = json.loads((recovery / 'attempt.json').read_text())
                    self.assertNotIn('matrix_diagnostics_retention_pending', recorded)
                    self.assertEqual((root / recorded['retained_matrix_diagnostics'][0]['path']).read_bytes(),
                                     source.read_bytes())
                    if journal_failure:
                        self.assertIs(caught.exception.__cause__, journal_error)
                        with self.assertRaises(OSError) as caught_again:
                            local_build.retry_pending_matrix_diagnostics(root)
                        self.assertIs(caught_again.exception, failure)
                    self.assertNotIn('matrix_diagnostics_retention_pending', self.state(root))
                    self.assertEqual(self.state(root), json.loads((recovery / 'attempt.json').read_text()))
                    before_build = len(export_failures)
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                        self.assertEqual(local_build.execute(root, []), 0)
                    self.assertEqual(len(export_failures), before_build)
                    self.assertNotEqual(self.state(root)['id'], old_identity)

    def test_declared_predecessor_mismatch_cannot_use_legacy_diagnostic_matching(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, workspace, recovery, _ = self.diagnostic_attempt(root)
            public = self.state(root)
            legacy = dict(public)
            local_build.retain_matrix_diagnostics(workspace, recovery, root, legacy)
            legacy.pop('matrix_diagnostics_retention_pending')
            self.assertEqual(local_build.completed_diagnostic_record(state, public, legacy), legacy)
            witnessed = dict(legacy, journal_update_pending=True,
                             journal_predecessor_sha256=local_build.attempt_record_digest(public))
            self.assertEqual(local_build.completed_diagnostic_record(state, public, witnessed), legacy)
            for bad_predecessor in ('0' * 64, None):
                bad = dict(witnessed, journal_predecessor_sha256=bad_predecessor)
                with self.subTest(predecessor=bad_predecessor), self.assertRaises(local_build.RecoveryRequired):
                    local_build.completed_diagnostic_record(state, public, bad)

    def test_preparation_retry_recovery_first_record_survives_a_second_restart(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, recovery, public, _ = self.interrupted_output_adapter(root, 'validated', 'before-certificate')
            write = local_build.atomic_json
            def fail_retry_public(path, value):
                if path == state / 'latest-attempt.json' and value.get('raw_output_preparation_retries') == 1:
                    raise local_build.JournalLockTimeout('retry public record interrupted')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_retry_public):
                with self.assertRaises(local_build.JournalLockTimeout):
                    local_build.reconcile_previous(root, state)
            retained = json.loads((recovery / 'attempt.json').read_text())
            self.assertEqual(retained['raw_output_preparation_retries'], 1)
            self.assertEqual(retained['journal_predecessor_sha256'], local_build.attempt_record_digest(public))
            for mutate in ('unrelated', 'counter', 'identity'):
                bad = json.loads(json.dumps(retained))
                if mutate == 'unrelated':
                    bad['unrelated_field'] = True
                elif mutate == 'counter':
                    bad['raw_output_preparation_retries'] = 2
                else:
                    bad['raw_output_preparation_identity']['directory_identity'] = {'wrong': True}
                with self.subTest(mutate=mutate), self.assertRaises(local_build.RecoveryRequired):
                    local_build.completed_diagnostic_record(state, public, bad)
            local_build.reconcile_previous(root, state)
            self.assertEqual(self.state(root)['public_output_promotion'], 'completed')
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')

    def test_post_migration_caller_loss_restoration_settles_after_another_public_write_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'original output')
            state, recovery, public, _ = self.interrupted_output_adapter(
                root, 'restore-not-admitted', 'migration-after-rename')
            self.assertEqual(public['raw_output_transition']['state'], 'migration-pending')
            self.assertNotIn('previous_build_retained', public)
            self.assertIn('previous_output_identity', public)
            self.assertNotIn('build_step', public['raw_output_transition'])
            write = local_build.atomic_json
            def fail_completed_public(path, value):
                if path == state / 'latest-attempt.json' and value.get('previous_build_restored') is True:
                    raise local_build.JournalLockTimeout('restored public record interrupted')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_completed_public):
                with self.assertRaises(local_build.JournalLockTimeout):
                    local_build.reconcile_previous(root, state)
            prepared = self.state(root)
            self.assertIs(prepared.get('previous_build_retained'), True)
            self.assertEqual(prepared['raw_output_move_pending']['phase'], 'prepared')
            local_build.reconcile_previous(root, state)
            self.assertIs(self.state(root)['previous_build_restored'], True)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'original output')
            self.assertEqual(self.state(root), json.loads((recovery / 'attempt.json').read_text()))

    def test_optional_promotion_certificate_cannot_name_a_different_jar_than_the_bundle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            prepare, perform, inspect_move = (local_build.raw_output_move.prepare_output_move,
                                             local_build.raw_output_move.perform_output_move,
                                             local_build.raw_output_move.inspect_output_move)
            source_paths = []
            restored = []
            def capture_different_bytes(*args, **kwargs):
                source = root / local_build.STATE_NAME / 'work' / args[1] / 'build/libs/mod.jar'
                source_paths.append(source)
                source.write_bytes(b'other JAR')
                reference = prepare(*args, **kwargs)
                return reference
            def restore_receipt_bytes_after_inspection(*args, **kwargs):
                result = inspect_move(*args, **kwargs)
                if result == 'prepared' and not restored:
                    source_paths[0].write_bytes(b'candidate')
                    restored.append(True)
                return result
            def replay_certificate_bytes(*args, **kwargs):
                source_paths[0].write_bytes(b'other JAR')
                return perform(*args, **kwargs)
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                    patch.object(local_build.raw_output_move, 'prepare_output_move', side_effect=capture_different_bytes), \
                    patch.object(local_build.raw_output_move, 'inspect_output_move', side_effect=restore_receipt_bytes_after_inspection), \
                    patch.object(local_build.raw_output_move, 'perform_output_move', side_effect=replay_certificate_bytes) as move:
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            self.assertEqual(len(source_paths), 1)
            move.assert_not_called()
            self.assertFalse((root / 'build').exists())
            current = self.state(root)
            self.assertEqual(current['public_output_promotion'], 'skipped-before-native-entry')
            self.assertNotIn('raw_output_move_pending', current)
            bundle, _ = local_build.committed_bundle(root / local_build.STATE_NAME, current['id'])
            self.assertEqual((bundle / 'files/libs/mod.jar').read_bytes(), b'candidate')

    def test_validation_promotion_refuses_changed_required_reports_after_bundle_commit(self):
        import select_validated_artifact
        for name in ('mod-jar.txt', 'mixin-target.txt'):
            for change in ('different', 'missing', 'empty'):
                with self.subTest(report=name, change=change), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    publish = local_build.publish_bundle
                    changed = []
                    def change_after_commit(*args, **kwargs):
                        bundle = publish(*args, **kwargs)
                        report = kwargs['candidate_root'] / 'build/reports/verification' / name
                        if change == 'missing':
                            report.unlink()
                        else:
                            report.write_bytes(b'other positive report' if change == 'different' else b'')
                        changed.append(report)
                        return bundle
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                            patch.object(local_build, 'publish_bundle', side_effect=change_after_commit), \
                            patch.object(local_build.raw_output_move, 'preflight_output_move',
                                         wraps=local_build.raw_output_move.preflight_output_move) as preflight, \
                            patch.object(local_build.raw_output_move, 'perform_output_move',
                                         wraps=local_build.raw_output_move.perform_output_move) as move:
                        self.assertEqual(local_build.execute(root, [], validate=True), 0)
                    self.assertEqual(len(changed), 1)
                    preflight.assert_not_called()
                    move.assert_not_called()
                    self.assertFalse((root / 'build').exists())
                    current = self.state(root)
                    self.assertEqual(current['status'], 'validated')
                    self.assertNotIn('raw_output_move_pending', current)
                    self.assertNotIn('promotion_certificate', current)
                    bundle, receipt = local_build.committed_bundle(root / local_build.STATE_NAME, current['id'])
                    selected = select_validated_artifact.select_artifact(root)
                    self.assertEqual(selected.parent.parent, root / local_build.STATE_NAME / 'selected-artifacts')
                    self.assertRegex(selected.parent.name, r'^[0-9a-f]{32}$')
                    self.assertEqual(selected.name, 'selected-artifact.jar')
                    self.assertEqual(selected.read_bytes(), b'candidate')
                    for report_name, digest in receipt['required_positive_reports'].items():
                        raw = (bundle / 'files/reports/verification' / report_name).read_bytes()
                        self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                        self.assertEqual(raw, b'candidate')

    def test_optional_promotion_certificate_requires_the_receipt_bound_positive_reports(self):
        import select_validated_artifact
        for name in ('mod-jar.txt', 'mixin-target.txt'):
            for change in ('different', 'missing'):
                with self.subTest(report=name, change=change), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    prepare, perform, inspect_move = (local_build.raw_output_move.prepare_output_move,
                                                     local_build.raw_output_move.perform_output_move,
                                                     local_build.raw_output_move.inspect_output_move)
                    source_reports = []
                    restored = []
                    def change_report(path):
                        if change == 'missing':
                            path.unlink()
                        else:
                            path.write_bytes(b'other certified report')
                    def certify_other_report(*args, **kwargs):
                        report = (root / local_build.STATE_NAME / 'work' / args[1] /
                                  'build/reports/verification' / name)
                        source_reports.append(report)
                        change_report(report)
                        return prepare(*args, **kwargs)
                    def restore_receipt_report_after_inspection(*args, **kwargs):
                        result = inspect_move(*args, **kwargs)
                        if result == 'prepared' and not restored:
                            source_reports[0].write_bytes(b'candidate')
                            restored.append(True)
                        return result
                    def replay_certified_report(*args, **kwargs):
                        change_report(source_reports[0])
                        return perform(*args, **kwargs)
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                            patch.object(local_build.raw_output_move, 'prepare_output_move',
                                         side_effect=certify_other_report), \
                            patch.object(local_build.raw_output_move, 'inspect_output_move',
                                         side_effect=restore_receipt_report_after_inspection), \
                            patch.object(local_build.raw_output_move, 'perform_output_move',
                                         side_effect=replay_certified_report) as move:
                        self.assertEqual(local_build.execute(root, [], validate=True), 0)
                    self.assertEqual((len(source_reports), restored), (1, [True]))
                    move.assert_not_called()
                    self.assertFalse((root / 'build').exists())
                    current = self.state(root)
                    self.assertEqual(current['public_output_promotion'], 'skipped-before-native-entry')
                    self.assertNotIn('raw_output_move_pending', current)
                    self.assertNotIn('promotion_certificate', current)
                    bundle, receipt = local_build.committed_bundle(root / local_build.STATE_NAME, current['id'])
                    selected = select_validated_artifact.select_artifact(root)
                    self.assertEqual(selected.parent.parent, root / local_build.STATE_NAME / 'selected-artifacts')
                    self.assertRegex(selected.parent.name, r'^[0-9a-f]{32}$')
                    self.assertEqual(selected.name, 'selected-artifact.jar')
                    self.assertEqual(selected.read_bytes(), b'candidate')
                    for report_name, digest in receipt['required_positive_reports'].items():
                        raw = (bundle / 'files/reports/verification' / report_name).read_bytes()
                        self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                        self.assertEqual(raw, b'candidate')

    def test_optional_final_payload_refusal_retires_only_current_unadmitted_promotion(self):
        for change in ('missing', 'extra', 'different'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                inspect_move = local_build.raw_output_move.inspect_output_move
                mutated = []
                def change_after_inspection(*args, **kwargs):
                    result = inspect_move(*args, **kwargs)
                    if not mutated and result == 'prepared':
                        jar = root / local_build.STATE_NAME / 'work' / args[1] / 'build/libs/mod.jar'
                        if change == 'missing':
                            jar.unlink()
                        elif change == 'extra':
                            jar.with_name('extra.jar').write_bytes(b'extra output')
                        else:
                            jar.write_bytes(b'changed candidate')
                        mutated.append(True)
                    return result
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                        patch.object(local_build.raw_output_move, 'inspect_output_move', side_effect=change_after_inspection), \
                        patch.object(local_build.raw_output_move, 'perform_output_move') as move:
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                self.assertEqual(mutated, [True])
                move.assert_not_called()
                current = self.state(root)
                self.assertEqual(current.get('public_output_promotion'), 'skipped-before-native-entry')
                self.assertNotIn('raw_output_move_pending', current)
                self.assertIsNotNone(local_build.committed_bundle(root / local_build.STATE_NAME, current['id']))

    def test_unconfirmed_withdrawal_preserves_both_namespaces_and_original_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            failure = subprocess.CalledProcessError(17, ['original matrix failure'])
            original = self.fake_step(root)
            def fail_matrix(command, *args, **kwargs):
                original(command, *args, **kwargs)
                if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                    raise failure
            move = local_build.move_build
            created = []
            def unconfirmed(directory, destination, **kwargs):
                result = move(directory, destination, **kwargs)
                if destination.name == 'rejected-build':
                    (directory / 'build').mkdir()
                    (directory / 'build/foreign').write_bytes(b'independent recreated output')
                    created.append(directory / 'build/foreign')
                    raise local_build.RecoveryRequired('post-entry source was recreated')
                return result
            with patch.object(local_build, 'run_step', side_effect=fail_matrix), \
                    patch.object(local_build, 'move_build', side_effect=unconfirmed):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    local_build.execute(root, [], validate=True)
            self.assertIs(caught.exception, failure)
            self.assertEqual(len(created), 1)
            self.assertEqual(created[0].read_bytes(), b'independent recreated output')
            current = self.state(root)
            self.assertIn('withdrawal_error', current)
            self.assertEqual((root / current['recovery_directory'] / 'rejected-build/libs/mod.jar').read_bytes(), b'candidate')

    def test_build_admission_finishes_repository_retention_without_optional_export(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, workspace, recovery, source = self.diagnostic_attempt(root)
            raw = source.read_bytes()
            with patch.object(local_build, 'export_matrix_diagnostics', side_effect=OSError(errno.ENOSPC, 'external full')) as export, \
                    patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, []), 0)
            export.assert_not_called()
            previous = json.loads((recovery / 'attempt.json').read_text())
            self.assertNotIn('matrix_diagnostics_retention_pending', previous)
            self.assertEqual((root / previous['retained_matrix_diagnostics'][0]['path']).read_bytes(), raw)

    def test_incomplete_historical_owner_is_opaque_counted_and_preserved(self):
        for status in (None, 'cleanup-unresolved', 'unknown-status', 'running'):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                identity = 'a' * 32
                recovery = state / 'recovery' / identity
                workspace = state / 'work' / identity
                recovery.mkdir(parents=True)
                workspace.mkdir(parents=True)
                payload = workspace / 'retained'
                payload.write_bytes(b'unresolved owner bytes')
                record = {'schema': 2, 'id': identity}
                if status is not None:
                    record['status'] = status
                local_build.atomic_json(recovery / 'attempt.json', record)
                before = (recovery / 'attempt.json').read_bytes()
                with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0):
                    local_build.managed_history(state)
                self.assertEqual((recovery / 'attempt.json').read_bytes(), before)
                self.assertEqual(payload.read_bytes(), b'unresolved owner bytes')
                with patch.object(local_build, 'MAX_HISTORY_BYTES', 1), self.assertRaisesRegex(RuntimeError, 'disk budget'):
                    local_build.managed_history(state)

    def test_invalid_diagnostic_json_preserves_original_failure_and_quarantined_source(self):
        invalid = (b'{"schema":0,"schema":1,"messages":[{"stream":"stderr","message":"duplicate schema"}]}',
                   b'{"schema":1,"messages":' + b'[' * 10000 + b']' * 10000 + b'}')
        for raw in invalid:
            with self.subTest(bytes=len(raw)), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                original = self.fake_step(root)
                failure = subprocess.CalledProcessError(17, ['original invalid diagnostic matrix failure'])
                sources = []
                def step(command, directory, environment, **kwargs):
                    original(command, directory, environment, **kwargs)
                    if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                        path = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-invalid.json'
                        path.parent.mkdir(parents=True)
                        path.write_bytes(raw)
                        sources.append(path)
                        raise failure
                with patch.object(local_build, 'run_step', side_effect=step):
                    with self.assertRaises(subprocess.CalledProcessError) as caught:
                        local_build.execute(root, [], validate=True)
                self.assertIs(caught.exception, failure)
                current = self.state(root)
                self.assertNotIn('matrix_diagnostics_retention_pending', current)
                self.assertEqual(len(current['quarantined_matrix_diagnostics']), 1)
                quarantined = current['quarantined_matrix_diagnostics'][0]
                self.assertEqual((root / quarantined['path']).read_bytes(), raw)
                self.assertEqual(quarantined['sha256'], hashlib.sha256(raw).hexdigest())
                self.assertEqual(quarantined['source_path'], sources[0].relative_to(root).as_posix())
                self.assertEqual(sources[0].read_bytes(), raw)
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0):
                    local_build.managed_history(root / local_build.STATE_NAME, self.state(root)['id'])
                self.assertEqual(sources[0].read_bytes(), raw)
                self.assertEqual((root / quarantined['path']).read_bytes(), raw)

    def test_diagnostic_json_duplicate_keys_and_decoder_depth_are_explicit_refusals(self):
        valid = diagnostic_bytes('complete producer record')
        self.assertIsNone(local_build.validate_matrix_diagnostic(valid))
        duplicate = b'{"schema":0,"schema":1,"messages":[{"stream":"stderr","message":"duplicate"}]}'
        with self.assertRaisesRegex(ValueError, 'complete JSON record'):
            local_build.validate_matrix_diagnostic(duplicate)
        # Decoder recursion thresholds and implementations differ by Python
        # version. Exercise this exact decoder failure without assuming that
        # an arbitrary nesting depth must raise it on every supported host.
        failure = RecursionError('controlled diagnostic decoder recursion failure')
        with patch.object(local_build.json, 'loads', side_effect=failure) as decoder:
            with self.assertRaisesRegex(ValueError, 'complete JSON record') as caught:
                local_build.validate_matrix_diagnostic(valid)
        self.assertEqual(decoder.call_count, 1)
        self.assertEqual(decoder.call_args.args, (valid.decode('utf-8'),))
        self.assertEqual(set(decoder.call_args.kwargs), {'object_pairs_hook'})
        self.assertIs(caught.exception.__cause__, failure)
        self.assertIsNone(local_build.validate_matrix_diagnostic(valid))

    def test_live_preparation_replacement_never_receives_an_ownership_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            prepare = local_build.raw_output_move.prepare_output_move
            replaced = []
            def substitute_before_prepare(*args, **kwargs):
                source = root / local_build.STATE_NAME / 'work' / args[1] / 'build'
                original = source.parent / 'original-output'
                source.rename(original)
                source.mkdir()
                (source / 'foreign').write_bytes(b'foreign namespace')
                replaced.append((source, original))
                return prepare(*args, **kwargs)
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                    patch.object(local_build.raw_output_move, 'prepare_output_move', side_effect=substitute_before_prepare):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            self.assertEqual(len(replaced), 1)
            source, original = replaced[0]
            self.assertEqual(list(source.iterdir()), [source / 'foreign'])
            self.assertEqual((original / 'libs/mod.jar').read_bytes(), b'candidate')
            self.assertFalse((root / 'build').exists())
            self.assertNotIn('promotion_certificate', self.state(root))

    def test_retry_does_not_replace_the_first_preparation_identity_after_its_resume_check(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, recovery, public, _ = self.interrupted_output_adapter(root, 'validated', 'before-certificate')
            original_check = local_build.resumable_output_preparation
            changed = []
            source = state / 'work' / public['id'] / 'build'
            def replace_after_check(*args, **kwargs):
                result = original_check(*args, **kwargs)
                if result and not changed:
                    source.rename(source.parent / 'original-output')
                    self.outputs(source.parent, b'candidate')
                    changed.append(True)
                return result
            with patch.object(local_build, 'resumable_output_preparation', side_effect=replace_after_check):
                local_build.reconcile_previous(root, state)
            self.assertEqual(changed, [True])
            self.assertEqual(self.state(root)['raw_output_preparation_identity'], public['raw_output_preparation_identity'])
            self.assertEqual(sorted(path.name for path in source.iterdir()), ['libs', 'reports'])
            self.assertFalse((root / 'build').exists())

    def test_witnessed_absent_output_completion_survives_a_public_journal_failure(self):
        for started in (False, True):
            with self.subTest(started=started), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                identity = 'a' * 32
                previous = {'schema': 2, 'id': identity, 'validate': False, 'status': 'failed',
                            'raw_output_transition': {'state': 'migrated'}, 'previous_build_retained': False}
                recovery = local_build.initialize_recovery(state, previous)
                if started:
                    receipt = recovery / ('step-' + 'b' * 32 + '.json')
                    local_build.write_cleanup_receipt(receipt, 1234, 17)
                    previous['raw_output_transition']['build_step'] = {
                        'completion_relative': receipt.relative_to(state).as_posix()}
                local_build.atomic_json(state / 'latest-attempt.json', previous)
                local_build.atomic_json(recovery / 'attempt.json', previous)
                write = local_build.atomic_json
                def fail_public(path, value):
                    if path == state / 'latest-attempt.json':
                        raise local_build.JournalLockTimeout('no-move completion lost its public write')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=fail_public):
                    with self.assertRaises(local_build.JournalLockTimeout):
                        local_build.reconcile_previous(root, state)
                recorded = json.loads((recovery / 'attempt.json').read_text())
                bad = dict(recorded, unrelated=True)
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.completed_diagnostic_record(state, previous, bad)
                self.outputs(root, b'foreign output')
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.completed_diagnostic_record(state, previous, recorded)
                local_build.remove_tree(root / 'build')
                local_build.reconcile_previous(root, state)
                self.assertEqual(self.state(root)['raw_output_transition']['state'], 'complete')
                self.assertFalse((root / 'build').exists())

    def test_late_cleanup_imports_recovery_first_pending_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            original, write = self.fake_step(root), local_build.atomic_json
            delayed = []
            failure = subprocess.CalledProcessError(17, ['late cleanup matrix failure'])
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                    diagnostic = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-late.json'
                    diagnostic.parent.mkdir(parents=True)
                    diagnostic.write_bytes(diagnostic_bytes('late receipt retained bytes'))
                    delayed.append(kwargs['completion_path'])
                    delayed[0].unlink()
                    raise failure
            def fail_terminal_public(path, value):
                if path == state / 'latest-attempt.json' and value.get('matrix_diagnostics_retention_pending') is True:
                    raise local_build.JournalLockTimeout('pending diagnostic public record lost')
                return write(path, value)
            with patch.object(local_build, 'run_step', side_effect=step), \
                    patch.object(local_build, 'atomic_json', side_effect=fail_terminal_public):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    local_build.execute(root, [], validate=True)
            self.assertIs(caught.exception, failure)
            public = self.state(root)
            recovery = state / 'recovery' / public['id']
            recorded = json.loads((recovery / 'attempt.json').read_text())
            self.assertIs(recorded['matrix_diagnostics_retention_pending'], True)
            self.assertNotIn('matrix_diagnostics_retention_pending', public)
            local_build.write_cleanup_receipt(delayed[0], 1234, -9)
            local_build.reconcile_previous(root, state)
            self.assertIs(self.state(root).get('matrix_diagnostics_retention_pending'), True)
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            current = self.state(root)
            self.assertEqual((root / current['retained_matrix_diagnostics'][0]['path']).read_bytes(),
                             diagnostic_bytes('late receipt retained bytes'))

    def test_new_private_validation_can_retire_only_proved_unadmitted_optional_preparation(self):
        for boundary in ('before-certificate', 'before-rename'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, recovery, previous, _ = self.interrupted_output_adapter(root, 'validated', boundary)
                self.outputs(root, b'independent public output')
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as run:
                    if boundary == 'before-rename':
                        with self.assertRaises(local_build.RecoveryRequired):
                            local_build.execute(root, [], validate=True)
                        run.assert_not_called()
                    else:
                        self.assertEqual(local_build.execute(root, [], validate=True), 0)
                        old = json.loads((recovery / 'attempt.json').read_text())
                        self.assertEqual(old['public_output_promotion'], 'skipped-before-native-entry')
                        self.assertNotIn('raw_output_move_pending', old)
                        self.assertNotEqual(self.state(root)['id'], previous['id'])
                        self.assertEqual((state / 'work' / previous['id'] / 'build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent public output')

    def test_completed_preflight_absence_restriction_replays_after_second_public_write_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'independent preflight output')
            state, recovery, _, _ = self.interrupted_output_adapter(
                root, 'restore-not-admitted', 'migration-preflight-write')
            local_build.reconcile_previous(root, state)
            previous = self.state(root)
            self.assertEqual(previous['raw_output_transition']['state'], 'complete')
            self.assertIs(previous['raw_output_transition']['migration_not_started'], True)
            self.assertNotIn('public_output_must_remain_absent', previous)
            local_build.remove_tree(root / 'build')
            write = local_build.atomic_json
            failed = []
            def fail_absence_public(path, value):
                if path == state / 'latest-attempt.json' and value.get('public_output_must_remain_absent') is True:
                    failed.append(True)
                    raise local_build.JournalLockTimeout('late absence restriction public write failed')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_absence_public):
                with self.assertRaises(local_build.JournalLockTimeout):
                    local_build.reconcile_previous(root, state)
            self.assertEqual(failed, [True])
            recorded = json.loads((recovery / 'attempt.json').read_bytes())
            self.assertEqual(recorded['journal_predecessor_sha256'], local_build.attempt_record_digest(previous))
            self.assertIs(recorded['public_output_must_remain_absent'], True)
            for changed in (dict(recorded, unrelated=True), dict(recorded, previous_build_retained=True)):
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.completed_diagnostic_record(state, previous, changed)
            public_bytes = (state / 'latest-attempt.json').read_bytes()
            recovery_bytes = (recovery / 'attempt.json').read_bytes()
            self.outputs(root, b'competing output after restriction write')
            with self.assertRaises(local_build.RecoveryRequired):
                local_build.reconcile_previous(root, state)
            self.assertEqual((state / 'latest-attempt.json').read_bytes(), public_bytes)
            self.assertEqual((recovery / 'attempt.json').read_bytes(), recovery_bytes)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'competing output after restriction write')
            local_build.remove_tree(root / 'build')
            local_build.reconcile_previous(root, state)
            current = self.state(root)
            self.assertIs(current['public_output_must_remain_absent'], True)
            self.assertEqual(current, json.loads((recovery / 'attempt.json').read_bytes()))
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            self.assertEqual(self.state(root)['id'], previous['id'])
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], candidate=True), 0)

    def test_normalized_late_cleanup_keeps_replayable_recovery_after_final_write_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            original, write = self.fake_step(root), local_build.atomic_json
            delayed = []
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                    diagnostic = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-late.json'
                    diagnostic.parent.mkdir(parents=True)
                    diagnostic.write_bytes(diagnostic_bytes('late cleanup final write control'))
                    delayed.append(kwargs['completion_path'])
                    delayed[0].unlink()
                    raise subprocess.CalledProcessError(17, ['late cleanup matrix failure'])
            def fail_terminal_public(path, value):
                if path == state / 'latest-attempt.json' and value.get('matrix_diagnostics_retention_pending') is True:
                    raise local_build.JournalLockTimeout('pending diagnostic public record lost')
                return write(path, value)
            with patch.object(local_build, 'run_step', side_effect=step), \
                 patch.object(local_build, 'atomic_json', side_effect=fail_terminal_public):
                with self.assertRaises(subprocess.CalledProcessError):
                    local_build.execute(root, [], validate=True)
            public = self.state(root)
            recovery = state / 'recovery' / public['id']
            self.assertEqual(json.loads((recovery / 'attempt.json').read_bytes())['status'], 'cleanup-unresolved')
            local_build.write_cleanup_receipt(delayed[0], 1234, -9)
            published, failed = [], []
            def fail_last_recovery(path, value):
                if path == state / 'latest-attempt.json' and value.get('status') == 'failed' and 'active_step' not in value:
                    published.append(True)
                if (path == recovery / 'attempt.json' and published and value.get('status') == 'failed'
                        and value.get('journal_update_pending') is not True and not failed):
                    failed.append(True)
                    raise OSError('last normalized recovery write failed')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_last_recovery):
                with self.assertRaises(OSError):
                    local_build.reconcile_previous(root, state)
            self.assertEqual(failed, [True])
            self.assertEqual(self.state(root)['status'], 'failed')
            local_build.reconcile_previous(root, state)
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            current = self.state(root)
            self.assertEqual(current, json.loads((recovery / 'attempt.json').read_bytes()))
            self.assertEqual((root / current['retained_matrix_diagnostics'][0]['path']).read_bytes(),
                             diagnostic_bytes('late cleanup final write control'))

    def test_running_prepared_successor_requires_its_certificate_before_either_owner_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.recovered_absent_output_state(root)
            state, recovery, public, retained = self.interrupted_output_adapter(root, 'private', 'prepared-recovery-write')
            self.assertEqual(public['status'], 'running')
            self.assertEqual(retained['raw_output_move_pending']['phase'], 'prepared')
            valid = (recovery / 'attempt.json').read_bytes()
            retained['promotion_certificate']['sha256'] = 'f' * 64
            local_build.atomic_json(recovery / 'attempt.json', retained)
            before = {path: path.read_bytes() for path in (state / 'latest-attempt.json', recovery / 'attempt.json')}
            with patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.reconcile_previous(root, state)
                run.assert_not_called()
            self.assertEqual({path: path.read_bytes() for path in before}, before)
            self.assertFalse((root / 'build').exists())
            (recovery / 'attempt.json').write_bytes(valid)
            local_build.reconcile_previous(root, state)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')
            self.assertEqual(self.state(root), json.loads((recovery / 'attempt.json').read_bytes()))

    def test_preflight_caller_loss_does_not_claim_or_displace_existing_public_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'original public output')
            state, recovery, public, _ = self.interrupted_output_adapter(
                root, 'restore-not-admitted', 'migration-preflight-write')
            self.assertEqual(public['raw_output_transition']['state'], 'migration-preflight')
            self.assertNotIn('previous_output_identity', public)
            local_build.reconcile_previous(root, state)
            self.assertIs(self.state(root)['raw_output_transition']['migration_not_started'], True)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'original public output')
            self.assertFalse(list(recovery.glob('migration-anchor-*')))

    def test_interrupted_origin_preparation_preserves_partial_names_without_adopting_them(self):
        for boundary in ('origin-before-marker', 'origin-after-marker'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.outputs(root, b'original public output')
                state, recovery, public, _ = self.interrupted_output_adapter(root, 'restore-not-admitted', boundary)
                self.assertEqual(public['raw_output_transition']['state'], 'origin-preparing')
                self.assertNotIn('previous_output_identity', public)
                self.assertEqual(bool(list(recovery.glob('migration-anchor-*'))), boundary == 'origin-after-marker')
                retained = {path.relative_to(root).as_posix(): path.read_bytes()
                            for path in root.rglob('*') if path.is_file()}
                with patch.object(local_build, 'run_step') as run, self.assertRaisesRegex(
                        local_build.RecoveryRequired, 'origin preparation is unresolved'):
                    local_build.reconcile_previous(root, state)
                run.assert_not_called()
                self.assertEqual({path.relative_to(root).as_posix(): path.read_bytes()
                                  for path in root.rglob('*') if path.is_file()}, retained)

    def test_origin_witness_write_failure_keeps_partial_namespace_pending_and_pinned(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'original public output')
            state = root / local_build.STATE_NAME
            write = local_build.atomic_json
            failed = []
            def fail_first_witness(path, value):
                if path.name == 'attempt.json' and value.get('previous_output_identity') is not None and not failed:
                    failed.append(True)
                    raise OSError('original witness record write failed')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_first_witness), \
                    patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as run:
                with self.assertRaises(local_build.RawOutputRefusal):
                    local_build.execute(root, [])
            self.assertEqual(failed, [True])
            self.assertEqual(run.call_count, 1)
            current = self.state(root)
            self.assertEqual(current['raw_output_transition']['state'], 'origin-preparing')
            self.assertNotIn('refused_before_rename', current['raw_output_transition'])
            recovery = state / 'recovery' / current['id']
            self.assertEqual(len(list(recovery.glob('migration-anchor-*'))), 1)
            self.assertEqual(len(list((root / 'build').glob('.local-output-origin-*'))), 1)
            with self.assertRaisesRegex(local_build.RecoveryRequired, 'origin preparation is unresolved'):
                local_build.reconcile_previous(root, state)
            with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0):
                local_build.managed_history(state)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'original public output')
            self.assertEqual(len(list(recovery.glob('migration-anchor-*'))), 1)

    def test_pending_preparation_with_missing_or_extra_jar_keeps_its_committed_bundle_usable(self):
        for extra in (False, True):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, recovery, previous, _ = self.interrupted_output_adapter(root, 'validated', 'before-certificate')
                jar = state / 'work' / previous['id'] / 'build/libs/mod.jar'
                if extra:
                    jar.with_name('extra.jar').write_bytes(b'extra output')
                else:
                    jar.unlink()
                self.assertEqual(local_build.reconcile_previous(root, state), previous['id'])
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)
                bundle, _ = local_build.committed_bundle(state, previous['id'])
                self.assertEqual((bundle / 'files/libs/mod.jar').read_bytes(), b'candidate')
                self.assertEqual(self.state(root)['raw_output_move_pending']['phase'], 'preparing')

    def test_first_restoration_preparing_record_is_an_exact_recoverable_successor(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'original output')
            state, recovery, previous, _ = self.interrupted_output_adapter(
                root, 'restore-not-admitted', 'migration-after-rename')
            # This is the normal terminal bookkeeping for a caller that can
            # report its interruption after the move but before recording its
            # return value. No build worker was admitted in either record.
            local_build.record_failed_attempt(state, previous, InterruptedError('migration return interrupted'))
            local_build.persist_attempt_records(state, recovery, previous)
            self.assertEqual(previous['status'], 'failed')
            write = local_build.atomic_json
            def fail_preparing_public(path, value):
                if path == state / 'latest-attempt.json' and value.get('raw_output_move_pending', {}).get('phase') == 'preparing':
                    raise local_build.JournalLockTimeout('first restoration preparation public write lost')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=fail_preparing_public):
                with self.assertRaises(local_build.JournalLockTimeout):
                    local_build.reconcile_previous(root, state)
            public = self.state(root)
            recorded = json.loads((recovery / 'attempt.json').read_text())
            self.assertNotIn('raw_output_move_pending', public)
            self.assertEqual(recorded['raw_output_move_pending']['phase'], 'preparing')
            for name, value in (('unrelated', True), ('previous_build_retained', False)):
                bad = dict(recorded, **{name: value})
                with self.subTest(name=name), self.assertRaises(local_build.RecoveryRequired):
                    local_build.completed_diagnostic_record(state, public, bad)
            local_build.reconcile_previous(root, state)
            self.assertIs(self.state(root)['previous_build_restored'], True)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'original output')


    def test_fresh_absence_requirement_is_rechecked_at_actual_build_admission(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original = self.fake_step(root)
            commands, inserted = [], []
            def step(command, *args, **kwargs):
                commands.append(self.command_name(command))
                return original(command, *args, **kwargs)
            def concurrent_output():
                journal = root / local_build.STATE_NAME / 'latest-attempt.json'
                if journal.is_file() and not inserted:
                    attempt = json.loads(journal.read_text())
                    if (attempt.get('raw_output_transition', {}).get('state') == 'migrated'
                            and attempt.get('public_output_must_remain_absent') is True
                            and 'active_step' not in attempt):
                        self.outputs(root, b'independent output before admission')
                        inserted.append((root / 'build').stat().st_ino)
            with patch.object(local_build, 'run_step', side_effect=step):
                with self.assertRaises(local_build.RawOutputRefusal):
                    local_build.execute(root, [], check_cancellation=concurrent_output)
            self.assertEqual(len(inserted), 1)
            self.assertNotIn('gradle', commands)
            self.assertEqual((root / 'build').stat().st_ino, inserted[0])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent output before admission')
            self.assertNotIn('build_step', self.state(root)['raw_output_transition'])

    def test_preflight_completion_replays_exactly_after_two_public_write_failures(self):
        for existing_output in (False, True):
            with self.subTest(existing_output=existing_output), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                if existing_output:
                    self.outputs(root, b'independent preflight output')
                state = root / local_build.STATE_NAME
                write = local_build.atomic_json
                initial_failure = []
                def fail_first_preflight(path, value):
                    if (path == state / 'latest-attempt.json' and not initial_failure
                            and value.get('raw_output_transition', {}).get('state') == 'migration-preflight'):
                        initial_failure.append(True)
                        raise local_build.JournalLockTimeout('controlled initial preflight journal failure')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=fail_first_preflight), \
                     patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as worker:
                    with self.assertRaises(local_build.JournalLockTimeout):
                        local_build.execute(root, [])
                    self.assertEqual(worker.call_count, 1)
                previous = self.state(root)
                self.assertEqual(previous['status'], 'failed')
                self.assertEqual(previous['raw_output_transition']['state'], 'migration-preflight')
                recovery = state / 'recovery' / previous['id']
                self.assertEqual(previous, json.loads((recovery / 'attempt.json').read_text()))
                def fail_completed_public(path, value):
                    if (path == state / 'latest-attempt.json'
                            and value.get('raw_output_transition', {}).get('state') == 'complete'):
                        raise local_build.JournalLockTimeout('controlled completed preflight journal failure')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=fail_completed_public):
                    with self.assertRaises(local_build.JournalLockTimeout):
                        local_build.reconcile_previous(root, state)
                recorded = json.loads((recovery / 'attempt.json').read_text())
                self.assertEqual(recorded['journal_predecessor_sha256'], local_build.attempt_record_digest(previous))
                self.assertEqual(recorded['raw_output_transition']['state'], 'complete')
                if not existing_output:
                    self.assertIs(recorded.get('public_output_must_remain_absent'), True)
                for field, value in (('unrelated', True), ('migration_preparation_identity', {'foreign': True})):
                    changed = dict(recorded, **{field: value})
                    with self.subTest(field=field), self.assertRaises(local_build.RecoveryRequired):
                        local_build.completed_diagnostic_record(state, previous, changed)
                with patch.object(local_build, 'run_step') as worker:
                    local_build.reconcile_previous(root, state)
                    self.assertEqual(worker.call_count, 0)
                self.assertEqual(self.state(root), json.loads((recovery / 'attempt.json').read_text()))
                self.assertIs(self.state(root)['raw_output_transition']['migration_not_started'], True)
                if existing_output:
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent preflight output')
                else:
                    self.assertFalse((root / 'build').exists())

    def test_private_completion_replays_with_an_independent_public_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, _ = self.recovered_absent_output_state(root)
            ordinary = self.fake_step(root)
            failure = subprocess.CalledProcessError(17, ['controlled private worker failure'])
            def failing_worker(command, *args, **kwargs):
                if self.is_gradle(command):
                    self.outputs(args[0], b'candidate')
                    self.outputs(root, b'independent public tree')
                    local_build.write_cleanup_receipt(kwargs['completion_path'], 1234, 17)
                    raise failure
                return ordinary(command, *args, **kwargs)
            move = local_build.move_build
            def refuse_withdrawal(directory, destination, **kwargs):
                if destination.name == 'rejected-build':
                    raise local_build.RawOutputRefusal('controlled private withdrawal refusal')
                return move(directory, destination, **kwargs)
            with patch.object(local_build, 'run_step', side_effect=failing_worker), \
                 patch.object(local_build, 'move_build', side_effect=refuse_withdrawal):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    local_build.execute(root, [])
            self.assertIs(caught.exception, failure)
            previous = self.state(root)
            self.assertEqual(previous['status'], 'failed')
            self.assertIs(previous['raw_output_transition']['private_output'], True)
            recovery = state / 'recovery' / previous['id']
            write = local_build.atomic_json
            def refuse_completion_public(path, value):
                if (path == state / 'latest-attempt.json'
                        and value.get('raw_output_transition', {}).get('state') == 'complete'):
                    raise local_build.JournalLockTimeout('controlled private completion public failure')
                return write(path, value)
            with patch.object(local_build, 'atomic_json', side_effect=refuse_completion_public):
                with self.assertRaises(local_build.JournalLockTimeout):
                    local_build.reconcile_previous(root, state)
            recorded = json.loads((recovery / 'attempt.json').read_text())
            self.assertEqual(recorded['journal_predecessor_sha256'], local_build.attempt_record_digest(previous))
            with patch.object(local_build, 'run_step') as worker:
                local_build.reconcile_previous(root, state)
                self.assertEqual(worker.call_count, 0)
            self.assertEqual(self.state(root)['raw_output_transition']['state'], 'complete')
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent public tree')
            self.assertEqual((state / 'work' / previous['id'] / 'build/libs/mod.jar').read_bytes(), b'candidate')

    def test_retry_witness_is_settled_before_a_later_retry_or_optional_retirement(self):
        for existing_output in (False, True):
            with self.subTest(existing_output=existing_output), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, recovery, public, _ = self.interrupted_output_adapter(root, 'validated', 'before-certificate')
                write = local_build.atomic_json
                def refuse_retry_public(path, value):
                    if path == state / 'latest-attempt.json' and value.get('raw_output_preparation_retries', 0) > 0:
                        raise local_build.JournalLockTimeout('controlled retry publication failure')
                    return write(path, value)
                with patch.object(local_build, 'atomic_json', side_effect=refuse_retry_public):
                    with self.assertRaises(local_build.JournalLockTimeout):
                        local_build.reconcile_previous(root, state)
                first_recovery = (recovery / 'attempt.json').read_bytes()
                self.assertEqual(json.loads(first_recovery)['raw_output_preparation_retries'], 1)
                if existing_output:
                    self.outputs(root, b'independent optional destination')
                with patch.object(local_build, 'atomic_json', side_effect=refuse_retry_public):
                    with self.assertRaises(local_build.JournalLockTimeout):
                        local_build.reconcile_previous(root, state)
                self.assertEqual((recovery / 'attempt.json').read_bytes(), first_recovery)
                self.assertEqual(self.state(root), public)
                if existing_output:
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                        self.assertEqual(local_build.execute(root, [], validate=True), 0)
                    self.assertNotEqual(self.state(root)['id'], public['id'])
                    old = json.loads((recovery / 'attempt.json').read_text())
                    self.assertEqual(old['public_output_promotion'], 'skipped-before-native-entry')
                    self.assertNotIn('promotion_certificate', old)
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent optional destination')
                else:
                    local_build.reconcile_previous(root, state)
                    self.assertEqual(self.state(root)['public_output_promotion'], 'completed')
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')

    def test_unsupported_historical_envelope_and_cleanup_reference_remain_opaque(self):
        for mutation in ({'schema': 99}, {'preview': True},
                         {'status': 'cleanup-unresolved', 'active_step': None},
                         {'active_step': {'completion_relative': 'unverified'}}):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                identity = 'a' * 32
                recovery, workspace = state / 'recovery' / identity, state / 'work' / identity
                recovery.mkdir(parents=True)
                workspace.mkdir(parents=True)
                value = {'schema': 2, 'id': identity, 'status': 'failed', 'validate': False, **mutation}
                local_build.atomic_json(recovery / 'attempt.json', value)
                metadata = (recovery / 'attempt.json').read_bytes()
                (workspace / 'payload').write_bytes(b'opaque old owner bytes')
                with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0):
                    local_build.managed_history(state, 'f' * 32)
                self.assertEqual((recovery / 'attempt.json').read_bytes(), metadata)
                self.assertEqual((workspace / 'payload').read_bytes(), b'opaque old owner bytes')
                with patch.object(local_build, 'MAX_HISTORY_BYTES', 1):
                    with self.assertRaisesRegex(RuntimeError, 'disk budget'):
                        local_build.managed_history(state, 'f' * 32)
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.managed_history(state, identity)

    def test_checked_v2_export_selects_exact_files_and_excludes_later_additions(self):
        with diagnostic_export_temporary_directory() as temp:
            base = Path(temp).resolve()
            root, external = base / 'project', base / 'export'
            root.mkdir()
            external.mkdir()
            output = external / 'step-output.txt'
            entries = [('diagnostics-one.json', diagnostic_bytes('first')),
                       ('diagnostics-two.json', diagnostic_bytes('second'))]
            with patch.dict(os.environ, {'MATRIX_DIAGNOSTICS_EXPORT_PARENT': str(external),
                                         'GITHUB_OUTPUT': str(output)}):
                local_build.export_matrix_diagnostics(root, entries)
            lines = output.read_text().splitlines()
            self.assertEqual(lines[0], 'matrix_diagnostics<<TPRM_CHECKED_MATRIX_DIAGNOSTIC_FILES')
            self.assertEqual(lines[-1], 'TPRM_CHECKED_MATRIX_DIAGNOSTIC_FILES')
            selected = [Path(value) for value in lines[1:-1]]
            self.assertEqual(len(selected), 2)
            self.assertEqual([(path.name, path.read_bytes()) for path in selected], entries)
            for path in selected:
                self.assertTrue(path.is_absolute() and path.is_file() and path.is_relative_to(external))
                self.assertFalse(any(character in str(path) for character in '\r\n[]*?'))
            late = selected[0].parent / 'not-selected.bin'
            late.write_bytes(b'independent later file')
            self.assertNotIn(str(late), lines)
            self.assertNotIn(str(late.parent), lines)

    def test_checked_v2_export_rechecks_membership_after_payload_reads(self):
        with diagnostic_export_temporary_directory() as temp:
            base = Path(temp).resolve()
            root, external = base / 'project', base / 'export'
            root.mkdir()
            external.mkdir()
            output = external / 'step-output.txt'
            read = Path.read_bytes
            inserted = []
            def late_addition(path):
                value = read(path)
                if path.parent.name == 'files' and path.name == 'diagnostics-one.json' and not inserted:
                    foreign = path.parent / 'independent-late.bin'
                    foreign.write_bytes(b'late membership change')
                    inserted.append(foreign)
                return value
            with patch.dict(os.environ, {'MATRIX_DIAGNOSTICS_EXPORT_PARENT': str(external),
                                         'GITHUB_OUTPUT': str(output)}), \
                 patch.object(Path, 'read_bytes', late_addition):
                with self.assertRaisesRegex(OSError, 'membership changed'):
                    local_build.export_matrix_diagnostics(root, [('diagnostics-one.json', diagnostic_bytes('first'))])
            self.assertEqual(len(inserted), 1)
            self.assertEqual(inserted[0].read_bytes(), b'late membership change')
            self.assertFalse(output.exists())

    def test_new_validation_retains_previous_v1_and_v2_diagnostics_before_admission(self):
        for capability in ('checked-v1', 'checked-v2'):
            with self.subTest(capability=capability), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, workspace, recovery, source = self.diagnostic_attempt(root)
                previous = self.state(root)
                previous['matrix_diagnostics_export'] = capability
                local_build.persist_attempt_records(state, recovery, previous)
                expected = source.read_bytes()
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                old = json.loads((recovery / 'attempt.json').read_text())
                self.assertEqual(old['matrix_diagnostics_export'], capability)
                self.assertNotIn('matrix_diagnostics_retention_pending', old)
                self.assertEqual((recovery / 'mixin-matrix' / source.name).read_bytes(), expected)
                self.assertEqual(self.state(root)['matrix_diagnostics_export'], 'checked-v2')

    def test_legacy_invalid_diagnostic_is_quarantined_without_export_or_source_removal(self):
        with diagnostic_export_temporary_directory() as temp:
            base = Path(temp).resolve()
            root, external = base / 'project', base / 'export'
            root.mkdir()
            external.mkdir()
            state, workspace, recovery, valid = self.diagnostic_attempt(root)
            invalid = valid.with_name('diagnostics-truncated.json')
            invalid_raw = b'{"schema":1,"messages":['
            invalid.write_bytes(invalid_raw)
            output = external / 'step-output.txt'
            with patch.dict(os.environ, {'MATRIX_DIAGNOSTICS_EXPORT_PARENT': str(external),
                                         'GITHUB_OUTPUT': str(output)}):
                self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            settled = self.state(root)
            self.assertNotIn('matrix_diagnostics_retention_pending', settled)
            self.assertEqual(settled, json.loads((recovery / 'attempt.json').read_text()))
            quarantine = recovery / 'mixin-matrix-quarantine' / invalid.name
            self.assertEqual(settled['quarantined_matrix_diagnostics'], [{
                'path': quarantine.relative_to(root).as_posix(),
                'source_path': invalid.relative_to(root).as_posix(),
                'bytes': len(invalid_raw), 'sha256': hashlib.sha256(invalid_raw).hexdigest(),
                'classification': 'invalid-producer-record'}])
            lines = output.read_text().splitlines()
            self.assertEqual(len(lines), 3)
            selected = Path(lines[1])
            self.assertEqual(selected.name, valid.name)
            self.assertEqual(selected.read_bytes(), valid.read_bytes())
            self.assertNotIn(invalid.name, output.read_text())
            self.assertEqual(quarantine.read_bytes(), invalid_raw)
            self.assertEqual(invalid.read_bytes(), invalid_raw)
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0):
                local_build.managed_history(state, self.state(root)['id'])
            self.assertEqual(quarantine.read_bytes(), invalid_raw)
            self.assertEqual(invalid.read_bytes(), invalid_raw)
            with patch.object(local_build, 'MAX_HISTORY_BYTES', 1):
                with self.assertRaisesRegex(RuntimeError, 'disk budget'):
                    local_build.managed_history(state, self.state(root)['id'])

    def test_diagnostic_read_failure_stays_pending_instead_of_becoming_quarantine(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, workspace, recovery, source = self.diagnostic_attempt(root)
            before = {path: path.read_bytes() for path in (state / 'latest-attempt.json', recovery / 'attempt.json', source)}
            opened = Path.open
            failures = []
            def unavailable(path, *args, **kwargs):
                if path == source and args[:1] == ('rb',):
                    failures.append(True)
                    raise PermissionError(errno.EACCES, 'controlled transient diagnostic read refusal')
                return opened(path, *args, **kwargs)
            with patch.object(Path, 'open', unavailable):
                with self.assertRaises(PermissionError):
                    local_build.retry_pending_matrix_diagnostics(root)
            self.assertTrue(failures)
            self.assertEqual({path: path.read_bytes() for path in before}, before)
            self.assertIs(self.state(root)['matrix_diagnostics_retention_pending'], True)
            self.assertNotIn('quarantined_matrix_diagnostics', self.state(root))
            self.assertFalse((recovery / 'mixin-matrix-quarantine').exists())
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)

    def test_quarantine_copy_original_and_inventory_cannot_be_silently_discarded(self):
        for mutation in ('source-bytes', 'copied-bytes', 'drop-inventory', 'change-inventory', 'unknown-worker'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state, workspace, recovery, valid = self.diagnostic_attempt(root)
                invalid = valid.with_name('diagnostics-incomplete.json')
                invalid.write_bytes(b'{incomplete producer bytes')
                self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                original = self.state(root)
                copied = root / original['quarantined_matrix_diagnostics'][0]['path']
                if mutation == 'source-bytes':
                    invalid.write_bytes(b'changed original source')
                elif mutation == 'copied-bytes':
                    copied.write_bytes(b'changed retained copy')
                elif mutation in ('drop-inventory', 'change-inventory'):
                    changed = json.loads(json.dumps(original))
                    if mutation == 'drop-inventory':
                        changed.pop('quarantined_matrix_diagnostics')
                    else:
                        changed['quarantined_matrix_diagnostics'][0]['sha256'] = '0' * 64
                    local_build.atomic_json(recovery / 'attempt.json', changed)
                else:
                    changed = dict(original, status='cleanup-unresolved', active_step={
                        'completion_relative': 'recovery/' + original['id'] + '/step-' + 'b' * 32 + '.json'})
                    local_build.atomic_json(state / 'latest-attempt.json', changed)
                    local_build.atomic_json(recovery / 'attempt.json', changed)
                preserved = {path: path.read_bytes() for path in
                             (state / 'latest-attempt.json', recovery / 'attempt.json', invalid, copied)}
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.retry_pending_matrix_diagnostics(root)
                self.assertEqual({path: path.read_bytes() for path in preserved}, preserved)

    def test_malformed_historical_quarantine_is_opaque_and_exact_owner_refuses(self):
        for malformed in (False, None, {}, [], [{}]):
            with self.subTest(inventory=malformed), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                identity = 'a' * 32
                recovery = state / 'recovery' / identity
                workspace = state / 'work' / identity
                recovery.mkdir(parents=True)
                workspace.mkdir(parents=True)
                record = {'schema': 2, 'id': identity, 'status': 'failed', 'validate': True,
                          'quarantined_matrix_diagnostics': malformed}
                metadata = recovery / 'attempt.json'
                local_build.atomic_json(metadata, record)
                source = workspace / 'original-invalid-diagnostic'
                source.write_bytes(b'{incomplete original diagnostic')
                before = {path: path.read_bytes() for path in (metadata, source)}
                with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0):
                    local_build.managed_history(state, 'f' * 32)
                self.assertEqual({path: path.read_bytes() for path in before}, before)
                with patch.object(local_build, 'MAX_HISTORY_BYTES', 1):
                    with self.assertRaisesRegex(RuntimeError, 'disk budget'):
                        local_build.managed_history(state, 'f' * 32)
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.managed_history(state, identity)
                self.assertEqual({path: path.read_bytes() for path in before}, before)

    def test_quarantine_only_retry_checks_both_records_and_bytes(self):
        mutations = ('none', 'source-bytes', 'copy-bytes', 'source-missing', 'copy-missing',
                     'drop-public-inventory', 'drop-recovery-inventory',
                     'malformed-public-inventory', 'malformed-recovery-inventory',
                     'missing-recovery-record')
        for mutation in mutations:
            with self.subTest(mutation=mutation), diagnostic_export_temporary_directory() as temp:
                base = Path(temp).resolve()
                root, external = base / 'project', base / 'export'
                root.mkdir()
                external.mkdir()
                state, workspace, recovery, source = self.diagnostic_attempt(root)
                source.write_bytes(b'{only malformed diagnostic')
                self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                settled = self.state(root)
                self.assertEqual(settled['retained_matrix_diagnostics'], [])
                self.assertNotIn('matrix_diagnostics_retention_pending', settled)
                copied = root / settled['quarantined_matrix_diagnostics'][0]['path']
                public_record, recovery_record = state / 'latest-attempt.json', recovery / 'attempt.json'
                if mutation == 'source-bytes':
                    source.write_bytes(b'changed original diagnostic')
                elif mutation == 'copy-bytes':
                    copied.write_bytes(b'changed quarantine diagnostic')
                elif mutation in ('source-missing', 'copy-missing'):
                    (source if mutation == 'source-missing' else copied).unlink()
                elif mutation in ('drop-public-inventory', 'drop-recovery-inventory',
                                  'malformed-public-inventory', 'malformed-recovery-inventory'):
                    selected = public_record if 'public' in mutation else recovery_record
                    changed = json.loads(selected.read_text(encoding='utf-8'))
                    if mutation.startswith('drop-'):
                        changed.pop('quarantined_matrix_diagnostics')
                    else:
                        changed['quarantined_matrix_diagnostics'] = []
                    local_build.atomic_json(selected, changed)
                elif mutation == 'missing-recovery-record':
                    recovery_record.unlink()
                before = {path: path.read_bytes() if path.exists() else None
                          for path in (public_record, recovery_record, source, copied)}
                output = external / 'step-output.txt'
                with patch.dict(os.environ, {'MATRIX_DIAGNOSTICS_EXPORT_PARENT': str(external),
                                             'GITHUB_OUTPUT': str(output)}), \
                     patch.object(local_build, 'run_step') as run:
                    if mutation == 'none':
                        self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                    else:
                        with self.assertRaises(local_build.RecoveryRequired):
                            local_build.retry_pending_matrix_diagnostics(root)
                    run.assert_not_called()
                self.assertFalse(output.exists(), 'quarantine bytes were selected for upload')
                self.assertEqual({path: path.read_bytes() if path.exists() else None for path in before}, before)

    def test_quarantine_only_corruption_refuses_automatic_admission(self):
        entries = ('ordinary', 'validated', 'candidate', 'preview')
        for entry in entries:
            for mutation in ('copy-bytes', 'drop-public-inventory', 'drop-recovery-inventory'):
                with self.subTest(entry=entry, mutation=mutation), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    state, workspace, recovery, source = self.diagnostic_attempt(root)
                    source.write_bytes(b'{only malformed diagnostic')
                    previous = self.state(root)
                    previous['matrix_diagnostics_export'] = 'checked-v2'
                    local_build.atomic_json(state / 'latest-attempt.json', previous)
                    local_build.atomic_json(recovery / 'attempt.json', previous)
                    self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
                    settled = self.state(root)
                    self.assertEqual(settled['retained_matrix_diagnostics'], [])
                    self.assertNotIn('matrix_diagnostics_retention_pending', settled)
                    copied = root / settled['quarantined_matrix_diagnostics'][0]['path']
                    public_record, recovery_record = state / 'latest-attempt.json', recovery / 'attempt.json'
                    if mutation == 'copy-bytes':
                        copied.write_bytes(b'changed quarantined diagnostic')
                    else:
                        selected = public_record if mutation == 'drop-public-inventory' else recovery_record
                        changed = json.loads(selected.read_text(encoding='utf-8'))
                        changed.pop('quarantined_matrix_diagnostics')
                        local_build.atomic_json(selected, changed)
                    before = {path: path.read_bytes() for path in
                              (public_record, recovery_record, source, copied)}
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as run:
                        with self.assertRaises(local_build.RecoveryRequired):
                            local_build.execute(root, ['--dry-run'] if entry == 'preview' else [],
                                                validate=entry == 'validated', candidate=entry == 'candidate')
                        run.assert_not_called()
                    self.assertEqual({path: path.read_bytes() for path in before}, before)
                    self.assertFalse((root / 'build').exists())


    def test_failed_unentered_matrix_admission_and_later_retirement_replay_exact_receipts(self):
        for boundary in ('matrix', 'matrix-after-completion-timeout', 'later-verifier'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                original, write = self.fake_step(root), local_build.atomic_json
                commands, matrix_done, blocked, completion_blocked = [], [], [], []

                def step(command, directory, environment, **kwargs):
                    name = self.command_name(command)
                    commands.append(name)
                    original(command, directory, environment, **kwargs)
                    if name == 'run_mixin_fixture_matrix.py':
                        matrix_done.append(True)

                def fail_public_admission(path, value):
                    if path == state / 'latest-attempt.json':
                        if (boundary == 'matrix-after-completion-timeout' and commands
                                and commands[-1] == 'provision_mixin_fixtures.py'
                                and 'active_step' not in value and not completion_blocked):
                            completion_blocked.append(True)
                            raise local_build.JournalLockTimeout('controlled earlier completion publication timeout')
                        if 'active_step' in value and not blocked:
                            matrix = value.get('diagnostic_admitted_step') is not None
                            if (boundary.startswith('matrix') and matrix) or (boundary == 'later-verifier' and matrix_done and not matrix):
                                blocked.append(True)
                        if blocked:
                            raise local_build.JournalLockTimeout('controlled unpublished admission and rollback')
                    return write(path, value)

                with patch.object(local_build, 'run_step', side_effect=step), \
                     patch.object(local_build, 'atomic_json', side_effect=fail_public_admission):
                    with self.assertRaises(local_build.JournalLockTimeout):
                        local_build.execute(root, [], validate=True)
                self.assertEqual(blocked, [True])
                self.assertEqual(completion_blocked, [True] if boundary == 'matrix-after-completion-timeout' else [])
                self.assertNotIn('verify_mixin_handler_return.py', commands)
                self.assertEqual('run_mixin_fixture_matrix.py' in commands, boundary == 'later-verifier')
                public = self.state(root)
                recovery = state / 'recovery' / public['id']
                recorded = json.loads((recovery / 'attempt.json').read_bytes())
                self.assertEqual(recorded['journal_predecessor_sha256'], local_build.attempt_record_digest(public))
                self.assertEqual(recorded['status'], 'failed')
                self.assertNotIn('active_step', recorded)
                self.assertNotIn('diagnostic_terminal_step', recorded)
                self.assertNotEqual(public.get('diagnostic_admitted_step'), recorded.get('diagnostic_admitted_step'))
                replayed = local_build.completed_diagnostic_record(state, public, recorded)
                self.assertEqual(replayed['status'], 'failed')
                self.assertNotIn('diagnostic_terminal_step', replayed)
                if boundary == 'matrix-after-completion-timeout':
                    earlier_path = state / public['active_step']['completion_relative']
                    earlier_receipt = earlier_path.read_bytes()
                    self.assertIsNone(public.get('diagnostic_admitted_step'))
                    for old_receipt in ('missing', 'no-worker', 'unsuccessful'):
                        earlier_path.unlink()
                        if old_receipt != 'missing':
                            local_build.write_cleanup_receipt(earlier_path,
                                None if old_receipt == 'no-worker' else 1234,
                                None if old_receipt == 'no-worker' else 7)
                        with self.subTest(old_receipt=old_receipt), self.assertRaises(local_build.RecoveryRequired):
                            local_build.completed_diagnostic_record(state, public, recorded)
                        earlier_path.write_bytes(earlier_receipt)
                completion = state / recorded['failed_step_admission']['completion_relative']
                receipt = completion.read_bytes()
                if boundary.startswith('matrix'):
                    legacy = dict(recorded)
                    legacy.pop('failed_step_admission')
                    replayed = local_build.completed_diagnostic_record(state, public, legacy)
                    self.assertEqual(replayed['status'], 'failed')
                    self.assertNotIn('diagnostic_terminal_step', replayed)
                alterations = ['wrong-predecessor', 'wrong-reference', 'actual-worker']
                if boundary == 'later-verifier':
                    alterations.append('missing-binding')
                for alteration in alterations:
                    changed = json.loads(json.dumps(recorded))
                    if alteration == 'missing-binding':
                        changed.pop('failed_step_admission')
                    elif alteration == 'wrong-predecessor':
                        changed['journal_predecessor_sha256'] = 'f' * 64
                    elif alteration == 'wrong-reference':
                        changed['failed_step_admission']['completion_relative'] = (
                            'recovery/' + public['id'] + '/step-' + 'f' * 32 + '.json')
                    else:
                        completion.unlink()
                        local_build.write_cleanup_receipt(completion, 1234, 0)
                    with self.subTest(alteration=alteration), self.assertRaises(local_build.RecoveryRequired):
                        local_build.completed_diagnostic_record(state, public, changed)
                    completion.write_bytes(receipt)
                local_build.reconcile_previous(root, state)
                settled = self.state(root)
                self.assertEqual(settled['status'], 'failed')
                self.assertNotIn('diagnostic_terminal_step', settled)
                if boundary == 'later-verifier':
                    self.assertNotIn('diagnostic_admitted_step', settled)
                self.assertEqual(settled, json.loads((recovery / 'attempt.json').read_bytes()))
                with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                    self.assertEqual(local_build.execute(root, ['--help']), 0)

    def test_stop_admission_counts_opaque_older_owners_before_archiving_current(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.receipt_only):
                self.assertEqual(local_build.execute(root, ['--stop']), 0)
            state = root / local_build.STATE_NAME / 'daemon-control'
            journal = state / 'latest-preview.json'
            previous = journal.read_bytes()
            current = json.loads(previous)
            metadata = state / 'preview-recovery' / current['id'] / 'attempt.json'
            metadata.unlink()
            protected = {}
            for identity, raw in (('a' * 32, b'{invalid old owner'), ('b' * 32, b'\xffopaque old owner')):
                path = state / 'preview-recovery' / identity / 'attempt.json'
                path.parent.mkdir()
                path.write_bytes(raw)
                protected[path] = raw
            write = local_build.atomic_json

            def fail_repair(path, value):
                if path == metadata:
                    raise PermissionError('controlled unavailable current auxiliary history')
                return write(path, value)

            with patch.object(local_build, 'atomic_json', side_effect=fail_repair), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.execute(root, ['--stop'])
                self.assertEqual(run.call_count, 0)
            self.assertEqual(journal.read_bytes(), previous)
            self.assertEqual({path: path.read_bytes() for path in protected}, protected)
            self.assertFalse(metadata.exists())
            self.assertFalse((state / 'retained-preview-journals' / (current['id'] + '.json')).exists())
            with self.assertRaisesRegex(local_build.RecoveryRequired, 'attempt budget'):
                local_build.retained_stop_history(state, adding=(current['id'], len(previous)))

    def test_failed_prepared_successor_keeps_both_owner_bytes_when_certificate_is_unreadable(self):
        for defect in ('missing', 'wrong-digest'):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.recovered_absent_output_state(root)
                state, recovery, public, retained = self.interrupted_output_adapter(root, 'private', 'prepared-recovery-write')
                self.assertEqual(public['status'], 'running')
                retained.update(status='failed', error='JournalLockTimeout: local build did not complete',
                                finished_at_utc=local_build.utc_now())
                local_build.atomic_json(recovery / 'attempt.json', retained)
                valid = (recovery / 'attempt.json').read_bytes()
                reference = retained['promotion_certificate']
                certificate = root / reference['path']
                certificate_bytes = certificate.read_bytes()
                if defect == 'missing':
                    certificate.unlink()
                else:
                    retained['promotion_certificate']['sha256'] = 'f' * 64
                    local_build.atomic_json(recovery / 'attempt.json', retained)
                before = {path: path.read_bytes() for path in (state / 'latest-attempt.json', recovery / 'attempt.json')}
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.reconcile_previous(root, state)
                    self.assertEqual(run.call_count, 0)
                self.assertEqual({path: path.read_bytes() for path in before}, before)
                self.assertFalse((root / 'build').exists())
                certificate.write_bytes(certificate_bytes)
                (recovery / 'attempt.json').write_bytes(valid)
                local_build.reconcile_previous(root, state)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertEqual(self.state(root), json.loads((recovery / 'attempt.json').read_bytes()))

    def test_late_matrix_cleanup_is_persisted_before_a_retained_copy_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            original = self.fake_step(root)
            delayed, sources = [], []
            raw = diagnostic_bytes('late cleanup retained copy failure')

            def fail_matrix(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                    path = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-late.json'
                    path.parent.mkdir(parents=True)
                    path.write_bytes(raw)
                    sources.append(path)
                    delayed.append(kwargs['completion_path'])
                    delayed[0].unlink()
                    raise subprocess.CalledProcessError(17, ['controlled late matrix cleanup'])

            with patch.object(local_build, 'run_step', side_effect=fail_matrix):
                with self.assertRaises(subprocess.CalledProcessError):
                    local_build.execute(root, [], validate=True)
            previous = self.state(root)
            self.assertEqual(previous['status'], 'cleanup-unresolved')
            recovery = state / 'recovery' / previous['id']
            local_build.write_cleanup_receipt(delayed[0], 1234, -9)
            failure = OSError('controlled retained copy failure')
            with patch.object(local_build, 'retain_matrix_diagnostics', side_effect=failure):
                with self.assertRaises(OSError) as caught:
                    local_build.retry_locked_matrix_diagnostics(root, state, retention_only=True)
            self.assertIs(caught.exception, failure)
            settled = self.state(root)
            self.assertEqual(settled['status'], 'failed')
            self.assertNotIn('active_step', settled)
            self.assertEqual(settled['diagnostic_terminal_step'], previous['diagnostic_admitted_step'])
            self.assertIs(settled['matrix_diagnostics_retention_pending'], True)
            self.assertEqual(settled, json.loads((recovery / 'attempt.json').read_bytes()))
            self.assertEqual(sources[0].read_bytes(), raw)
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            current = self.state(root)
            self.assertEqual((root / current['retained_matrix_diagnostics'][0]['path']).read_bytes(), raw)

    def test_late_cleanup_pending_witness_survives_first_public_replacement_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            original, write = self.fake_step(root), local_build.atomic_json
            delayed = []
            raw = diagnostic_bytes('late cleanup public replacement control')

            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'run_mixin_fixture_matrix.py':
                    diagnostic = directory / local_build.STATE_NAME / 'mixin-matrix/diagnostics-late.json'
                    diagnostic.parent.mkdir(parents=True)
                    diagnostic.write_bytes(raw)
                    delayed.append(kwargs['completion_path'])
                    delayed[0].unlink()
                    raise subprocess.CalledProcessError(17, ['controlled late matrix cleanup'])

            def fail_terminal_public(path, value):
                if path == state / 'latest-attempt.json' and value.get('matrix_diagnostics_retention_pending') is True:
                    raise local_build.JournalLockTimeout('controlled pending diagnostic public record failure')
                return write(path, value)

            with patch.object(local_build, 'run_step', side_effect=step), \
                 patch.object(local_build, 'atomic_json', side_effect=fail_terminal_public):
                with self.assertRaises(subprocess.CalledProcessError):
                    local_build.execute(root, [], validate=True)
            journal = state / 'latest-attempt.json'
            predecessor = journal.read_bytes()
            public = json.loads(predecessor)
            recovery = state / 'recovery' / public['id']
            local_build.write_cleanup_receipt(delayed[0], 1234, -9)
            failed = []

            def fail_first_public(path, value):
                if path == journal and value.get('status') == 'failed' and 'active_step' not in value and not failed:
                    pending = json.loads((recovery / 'attempt.json').read_bytes())
                    self.assertIs(pending['journal_update_pending'], True)
                    self.assertEqual(pending['journal_predecessor_sha256'], local_build.attempt_record_digest(public))
                    self.assertEqual(pending['status'], 'failed')
                    failed.append(True)
                    raise OSError('controlled first normalized public replacement failure')
                return write(path, value)

            with patch.object(local_build, 'atomic_json', side_effect=fail_first_public):
                with self.assertRaises(OSError):
                    local_build.reconcile_previous(root, state)
            self.assertEqual(failed, [True])
            self.assertEqual(journal.read_bytes(), predecessor)
            local_build.reconcile_previous(root, state)
            self.assertEqual(self.state(root)['status'], 'failed')
            self.assertEqual(local_build.retry_pending_matrix_diagnostics(root), 0)
            current = self.state(root)
            self.assertEqual(current, json.loads((recovery / 'attempt.json').read_bytes()))
            self.assertEqual((root / current['retained_matrix_diagnostics'][0]['path']).read_bytes(), raw)


class PrivateCandidateBuildTests(unittest.TestCase):
    outputs = helpers.LocalBuildTests.outputs
    state = helpers.LocalBuildTests.state
    is_gradle = helpers.LocalBuildTests.is_gradle
    command_name = helpers.LocalBuildTests.command_name
    fake_step = helpers.LocalBuildTests.fake_step

    def test_repeated_candidate_builds_preserve_public_output_without_validation_or_movement(self):
        import select_validated_artifact
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'README.md').write_text('captured source', encoding='ascii')
            self.outputs(root, b'original public bytes')
            original = {path.relative_to(root).as_posix(): path.read_bytes()
                        for path in (root / 'build').rglob('*') if path.is_file()}
            attempts = []
            for number in range(2):
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as run, \
                     patch.object(local_build, 'publish_bundle', side_effect=AssertionError('candidate published validation')), \
                     patch.object(local_build, 'validation_commands', side_effect=AssertionError('candidate ran validation')), \
                     patch.object(local_build, 'move_build', side_effect=AssertionError('candidate moved raw output')), \
                     patch.object(local_build, 'certified_output_move', side_effect=AssertionError('candidate certified output')), \
                     patch.object(local_build, 'export_matrix_diagnostics', side_effect=AssertionError('candidate exported artifacts')):
                    self.assertEqual(local_build.execute(root, ['--offline'], candidate=True), 0)
                self.assertEqual([self.command_name(call.args[0]) for call in run.call_args_list],
                                 ['verify_gradle_wrapper.py', 'gradle'])
                current = self.state(root)
                attempts.append(current)
                self.assertEqual(current['build_mode'], 'private-candidate')
                self.assertIs(current['private_candidate_retained'], True)
                self.assertIs(current['validate'], False)
                self.assertEqual(current['status'], 'candidate-built')
                workspace = root / current['source_snapshot']
                self.assertNotEqual(workspace, root)
                self.assertEqual([call.args[1] for call in run.call_args_list], [workspace, workspace])
                self.assertIn('--project-dir', run.call_args.args[0])
                self.assertIn(str(workspace), run.call_args.args[0])
                self.assertNotIn('--preflight-artifact-write-exclusion',
                                 [part for call in run.call_args_list for part in call.args[0]])
                self.assertEqual((workspace / 'build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertEqual(current['candidate_output_jars'],
                                 {'mod.jar': hashlib.sha256(b'candidate').hexdigest()})
                self.assertEqual(current, json.loads((root / local_build.STATE_NAME / 'recovery' /
                                                     current['id'] / 'attempt.json').read_text()))
                self.assertIsNone(local_build.committed_bundle(root / local_build.STATE_NAME, current['id']))
                self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())
                with self.assertRaisesRegex(ValueError, 'did not commit'):
                    select_validated_artifact.select_artifact(root)
                self.assertEqual({path.relative_to(root).as_posix(): path.read_bytes()
                                  for path in (root / 'build').rglob('*') if path.is_file()}, original)
            self.assertNotEqual(attempts[0]['id'], attempts[1]['id'])
            state = root / local_build.STATE_NAME
            with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0):
                local_build.managed_history(state, attempts[-1]['id'])
            for attempt in attempts:
                self.assertEqual((root / attempt['source_snapshot'] / 'build/libs/mod.jar').read_bytes(), b'candidate')
                self.assertTrue((state / 'recovery' / attempt['id'] / 'attempt.json').is_file())
            with patch.object(local_build, 'MAX_HISTORY_BYTES', 1):
                with self.assertRaisesRegex(RuntimeError, 'disk budget'):
                    local_build.managed_history(state, attempts[-1]['id'])

    def test_private_candidate_never_relabels_or_replaces_an_existing_validated_bundle(self):
        import select_validated_artifact
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'original public bytes')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            state = root / local_build.STATE_NAME
            validated = self.state(root)
            pointer = state / 'last-validated.json'
            before = pointer.read_bytes()
            bundle = local_build.committed_bundle(state, validated['id'])[0]
            bundle_bytes = {path.relative_to(bundle).as_posix(): path.read_bytes()
                            for path in bundle.rglob('*') if path.is_file()}
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], candidate=True), 0)
            self.assertEqual(pointer.read_bytes(), before)
            self.assertEqual({path.relative_to(bundle).as_posix(): path.read_bytes()
                              for path in bundle.rglob('*') if path.is_file()}, bundle_bytes)
            self.assertIsNotNone(local_build.committed_bundle(state, validated['id']))
            self.assertEqual(self.state(root)['last_committed_bundle'], validated['id'])
            with self.assertRaises(ValueError):
                select_validated_artifact.select_artifact(root)

    def test_private_candidate_failures_retain_sources_and_only_proved_cleanup_allows_retry(self):
        for failure in ('build-failed', 'before-capture', 'unknown-worker'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                (root / 'README.md').write_text('source', encoding='ascii')
                self.outputs(root, b'public original')
                ordinary = self.fake_step(root, fail=self.is_gradle if failure == 'build-failed' else None)
                def run(command, *args, **kwargs):
                    if failure == 'unknown-worker' and self.is_gradle(command):
                        raise RuntimeError('controlled missing cleanup proof')
                    return ordinary(command, *args, **kwargs)
                capture = local_build.capture_sources
                with patch.object(local_build, 'run_step', side_effect=run), \
                     patch.object(local_build, 'capture_sources',
                                  side_effect=InterruptedError('controlled before capture') if failure == 'before-capture'
                                  else capture):
                    with self.assertRaises((InterruptedError, RuntimeError, subprocess.CalledProcessError)):
                        local_build.execute(root, [], candidate=True)
                previous = self.state(root)
                state = root / local_build.STATE_NAME
                recovery = state / 'recovery' / previous['id']
                self.assertTrue(recovery.is_dir())
                self.assertIs(previous['private_candidate_retained'], True)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'public original')
                if failure == 'unknown-worker':
                    self.assertIn('active_step', previous)
                    before = (state / 'latest-attempt.json').read_bytes()
                    with patch.object(local_build, 'run_step') as next_run:
                        for mode in ('candidate', 'validate'):
                            with self.assertRaises(local_build.RecoveryRequired):
                                local_build.execute(root, [], **{mode: True})
                        self.assertEqual(next_run.call_count, 0)
                    self.assertEqual((state / 'latest-attempt.json').read_bytes(), before)
                else:
                    self.assertNotIn('active_step', previous)
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                        self.assertEqual(local_build.execute(root, [], candidate=True), 0)
                    self.assertNotEqual(previous['id'], self.state(root)['id'])
                    self.assertTrue(recovery.is_dir())
                    if failure == 'build-failed':
                        self.assertEqual((root / previous['source_snapshot'] / 'build/libs/mod.jar').read_bytes(),
                                         b'candidate')

    def test_private_candidate_rechecks_live_and_captured_source_without_publishing_success(self):
        for changed in ('live-source', 'captured-source', 'linked-output'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                (root / 'README.md').write_text('original input', encoding='ascii')
                self.outputs(root, b'public original')
                ordinary = self.fake_step(root)
                def run(command, directory, environment, **kwargs):
                    result = ordinary(command, directory, environment, **kwargs)
                    if self.is_gradle(command):
                        if changed == 'linked-output':
                            target = directory / 'build/libs/mod.jar'
                            target.unlink()
                            try:
                                target.symlink_to(root / 'build/libs/mod.jar')
                            except OSError as error:
                                self.skipTest('symlink creation is unavailable: ' + type(error).__name__)
                        else:
                            target = (root if changed == 'live-source' else directory) / 'README.md'
                            target.chmod(0o600)
                            target.write_text('changed input', encoding='ascii')
                    return result
                with patch.object(local_build, 'run_step', side_effect=run):
                    with self.assertRaises((ValueError, RuntimeError)):
                        local_build.execute(root, [], candidate=True)
                current = self.state(root)
                self.assertNotEqual(current['status'], 'candidate-built')
                self.assertTrue((root / current['source_snapshot']).is_dir())
                self.assertIsNone(local_build.committed_bundle(root / local_build.STATE_NAME, current['id']))
                self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'public original')

    def test_private_candidate_mode_mismatch_refuses_and_opaque_old_modes_are_pinned(self):
        for mutation in ({'build_mode': 'ordinary'}, {'private_candidate_retained': 1},
                         {'private_candidate_retained': False}, {'validate': True},
                         {'source_snapshot': 'build'}, {'candidate_tracked_source': '../outside'}):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                    self.assertEqual(local_build.execute(root, [], candidate=True), 0)
                current = self.state(root)
                state = root / local_build.STATE_NAME
                recovery = state / 'recovery' / current['id']
                changed = dict(current, **mutation)
                local_build.atomic_json(recovery / 'attempt.json', changed)
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.execute(root, [], candidate=True)
                    self.assertEqual(run.call_count, 0)
                before = (recovery / 'attempt.json').read_bytes()
                (state / 'latest-attempt.json').unlink()
                with patch.object(local_build, 'MAX_RECOVERY_ATTEMPTS', 0):
                    local_build.managed_history(state, 'f' * 32)
                self.assertEqual((recovery / 'attempt.json').read_bytes(), before)
                self.assertTrue((root / current['source_snapshot']).is_dir())
                with self.assertRaises(local_build.RecoveryRequired):
                    local_build.managed_history(state, current['id'])

    def test_candidate_cli_consumes_mode_and_refuses_preview_or_validation_combination(self):
        with patch.object(local_build, 'execute', return_value=0) as run:
            self.assertEqual(local_build.main(['--candidate', '--offline', '-Pname=literal value']), 0)
        self.assertEqual(run.call_args.args[1], ['--offline', '-Pname=literal value'])
        self.assertEqual(run.call_args.kwargs, {'candidate': True})
        for options in ({'candidate': True, 'validate': True}, {'candidate': 1}):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with self.assertRaises(ValueError):
                    local_build.execute(root, [], **options)
                self.assertFalse((root / local_build.STATE_NAME).exists())
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with self.assertRaises(ValueError):
                local_build.execute(root, ['--dry-run'], candidate=True)
            self.assertFalse((root / local_build.STATE_NAME).exists())
        for arguments in (['--candidate', '--validate'], ['--validate', '--candidate'],
                          ['--candidate', '--candidate'], ['--candidate', '--stop'],
                          ['--candidate', '--status'], ['--candidate', '--retain-matrix-diagnostics']):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'ROOT', root), \
                     patch.object(local_build, 'run_step') as run:
                    self.assertNotEqual(local_build.main(arguments), 0)
                    self.assertEqual(run.call_count, 0)
                self.assertFalse((root / local_build.STATE_NAME).exists())

    def test_private_candidate_recovery_first_success_requires_exact_mode_and_source_membership(self):
        for mutation in ('none', 'mode', 'tracked-list', 'jar-bytes', 'unrelated-field', 'predecessor', 'receipt'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                (root / 'README.md').write_text('same source bytes', encoding='ascii')
                self.outputs(root, b'public original')
                state = root / local_build.STATE_NAME
                write = local_build.atomic_json
                refused = []
                def lose_terminal_public(path, value):
                    if path == state / 'latest-attempt.json' and value.get('status') == 'candidate-built':
                        refused.append(True)
                        raise local_build.JournalLockTimeout('controlled candidate public settlement loss')
                    return write(path, value)
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                     patch.object(local_build, 'atomic_json', side_effect=lose_terminal_public):
                    self.assertEqual(local_build.execute(root, [], candidate=True), 0)
                self.assertEqual(refused, [True])
                previous = self.state(root)
                self.assertEqual(previous['status'], 'running')
                recovery = state / 'recovery' / previous['id']
                recorded = json.loads((recovery / 'attempt.json').read_text())
                self.assertEqual(recorded['status'], 'candidate-built')
                self.assertEqual(recorded['journal_predecessor_sha256'], local_build.attempt_record_digest(previous))
                if mutation == 'mode':
                    recorded['build_mode'] = 'ordinary'
                    write(recovery / 'attempt.json', recorded)
                elif mutation == 'tracked-list':
                    # Membership changes even though this ordinary path was
                    # already included in the source byte manifest.
                    self.assertEqual(recorded['candidate_tracked_source'], [])
                    recorded['candidate_tracked_source'] = ['README.md']
                    write(recovery / 'attempt.json', recorded)
                elif mutation == 'jar-bytes':
                    (root / previous['source_snapshot'] / 'build/libs/mod.jar').write_bytes(b'changed candidate')
                elif mutation == 'unrelated-field':
                    recorded['unrelated_decision'] = 'not authorized by candidate completion'
                    write(recovery / 'attempt.json', recorded)
                elif mutation == 'predecessor':
                    recorded['journal_predecessor_sha256'] = '0' * 64
                    write(recovery / 'attempt.json', recorded)
                elif mutation == 'receipt':
                    (state / recorded['raw_output_transition']['build_step']['completion_relative']).unlink()
                preserved = {path: path.read_bytes() for path in
                             (state / 'latest-attempt.json', recovery / 'attempt.json')}
                if mutation == 'none':
                    with patch.object(local_build, 'run_step') as run:
                        self.assertEqual(local_build.select_private_candidate(root),
                                         root / previous['source_snapshot'] / 'build/libs/mod.jar')
                        run.assert_not_called()
                    self.assertEqual({path: path.read_bytes() for path in preserved}, preserved)
                    local_build.reconcile_previous(root, state)
                    self.assertEqual(self.state(root)['status'], 'candidate-built')
                    self.assertEqual(self.state(root), json.loads((recovery / 'attempt.json').read_text()))
                    self.assertNotIn('journal_update_pending', self.state(root))
                    with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                        self.assertEqual(local_build.execute(root, [], candidate=True), 0)
                else:
                    with patch.object(local_build, 'run_step') as run:
                        with self.assertRaises(local_build.RecoveryRequired):
                            local_build.select_private_candidate(root)
                        with self.assertRaises(local_build.RecoveryRequired):
                            local_build.execute(root, [], candidate=True)
                        self.assertEqual(run.call_count, 0)
                    self.assertEqual({path: path.read_bytes() for path in preserved}, preserved)
                self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'public original')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'actual supervised Linux process restart')
    def test_private_candidate_caller_loss_preserves_real_cleanup_and_private_output(self):
        script = r'''import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import local_build
root = Path(sys.argv[2])
supervised = local_build.run_step
def step(command, directory, environment, **kwargs):
    build = 'gradlew' in Path(command[0]).name or '-jar' in command
    code = ('from pathlib import Path; p=Path("build/libs/mod.jar"); '
            'p.parent.mkdir(parents=True); p.write_bytes(b"actual child candidate")') if build else 'pass'
    supervised([sys.executable, '-c', code], directory, environment, **kwargs)
    if build:
        os._exit(73)
local_build.run_step = step
local_build.execute(root, [], candidate=True)
'''
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'README.md').write_text('source', encoding='ascii')
            self.outputs(root, b'public original')
            result = subprocess.run([sys.executable, '-c', script, str(ROOT / 'scripts'), str(root)],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 73, result.stdout + result.stderr)
            prior = self.state(root)
            state = root / local_build.STATE_NAME
            self.assertEqual(prior['status'], 'running')
            self.assertIn('active_step', prior)
            proof = local_build.completed_step(state, prior)
            self.assertIsInstance(proof['worker_pid'], int)
            self.assertGreater(proof['worker_pid'], 0)
            self.assertEqual(proof['worker_returncode'], 0)
            completion = state / prior['active_step']['completion_relative']
            before = completion.read_bytes()
            private_jar = root / prior['source_snapshot'] / 'build/libs/mod.jar'
            self.assertEqual(private_jar.read_bytes(), b'actual child candidate')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], candidate=True), 0)
            self.assertNotEqual(self.state(root)['id'], prior['id'])
            self.assertEqual(completion.read_bytes(), before)
            self.assertEqual(private_jar.read_bytes(), b'actual child candidate')
            old = json.loads((state / 'recovery' / prior['id'] / 'attempt.json').read_text())
            self.assertEqual(old['status'], 'interrupted')
            self.assertNotIn('active_step', old)
            self.assertTrue(old['private_candidate_retained'])
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'public original')

    def test_recovered_ordinary_output_stays_private_after_every_worker_outcome(self):
        for worker in ('unadmitted', 'no-worker-receipt', 'started-worker'):
            with self.subTest(worker=worker), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                identity = 'a' * 32
                transition = {'state': 'migrated'}
                previous = {'schema': 2, 'id': identity, 'status': 'running', 'validate': False,
                            'previous_build_retained': False, 'public_output_must_remain_absent': True,
                            'raw_output_transition': transition}
                recovery = local_build.initialize_recovery(state, previous)
                if worker != 'unadmitted':
                    receipt = recovery / ('step-' + 'b' * 32 + '.json')
                    transition['build_step'] = {'completion_relative': receipt.relative_to(state).as_posix()}
                    local_build.write_cleanup_receipt(receipt, 4321 if worker == 'started-worker' else None,
                                                       17 if worker == 'started-worker' else None)
                    local_build.atomic_json(recovery / 'attempt.json', previous)
                local_build.atomic_json(state / 'latest-attempt.json', previous)
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as run, \
                     patch.object(local_build, 'move_build', side_effect=AssertionError('no-worker retry moved output')):
                    self.assertEqual(local_build.execute(root, []), 0)
                    first = self.state(root)
                    self.assertNotEqual(first['id'], identity)
                    self.assertEqual((root / first['source_snapshot'] / 'build/libs/mod.jar').read_bytes(), b'candidate')
                    self.assertFalse((root / 'build').exists())
                    run.reset_mock()
                    self.outputs(root, b'independent output before private retry')
                    self.assertEqual(local_build.execute(root, [], candidate=True), 0)
                    current = self.state(root)
                    workspace = root / current['source_snapshot']
                    self.assertEqual([call.args[1] for call in run.call_args_list], [workspace, workspace])
                    self.assertEqual(current['status'], 'candidate-built')
                    self.assertEqual((workspace / 'build/libs/mod.jar').read_bytes(), b'candidate')
                    self.assertEqual((root / 'build/libs/mod.jar').read_bytes(),
                                     b'independent output before private retry')
                self.assertTrue(recovery.is_dir())

    def test_private_candidate_retry_preserves_a_public_tree_created_at_admission(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            previous = {'schema': 2, 'id': 'a' * 32, 'status': 'running', 'validate': False,
                        'previous_build_retained': False, 'public_output_must_remain_absent': True,
                        'raw_output_transition': {'state': 'migrated'}}
            local_build.initialize_recovery(state, previous)
            local_build.atomic_json(state / 'latest-attempt.json', previous)
            real_step = local_build.run_attempt_step
            inserted = []
            def admit(*args, **kwargs):
                if kwargs.get('record_build_step'):
                    self.outputs(root, b'independent late public output')
                    inserted.append(True)
                return real_step(*args, **kwargs)
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as run, \
                 patch.object(local_build, 'run_attempt_step', side_effect=admit):
                self.assertEqual(local_build.execute(root, [], candidate=True), 0)
            self.assertEqual(inserted, [True])
            current = self.state(root)
            workspace = root / current['source_snapshot']
            self.assertEqual([call.args[1] for call in run.call_args_list], [workspace, workspace])
            self.assertEqual((workspace / 'build/libs/mod.jar').read_bytes(), b'candidate')
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'independent late public output')
            self.assertEqual(current['status'], 'candidate-built')
            self.assertNotIn('active_step', self.state(root))

    def test_candidate_capture_witness_survives_restart_without_losing_source_binding(self):
        for mutation in ('none', 'source-bytes', 'unrelated-field', 'wrong-witness', 'missing-witness',
                         'missing-manifest', 'missing-list', 'changed-existing-manifest', 'changed-existing-list'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                (root / 'README.md').write_text('original source', encoding='ascii')
                state = root / local_build.STATE_NAME
                state.mkdir()
                identity = 'a' * 32
                previous = {'schema': 2, 'id': identity, 'status': 'running', 'validate': False,
                            'build_mode': 'private-candidate', 'private_candidate_retained': True,
                            'source_snapshot': local_build.STATE_NAME + '/work/' + identity,
                            'previous_build_retained': False,
                            'raw_output_transition': {'state': 'complete', 'private_output': True}}
                recovery = local_build.initialize_recovery(state, previous)
                local_build.atomic_json(state / 'latest-attempt.json', previous)
                policy = local_build.cache_policy(root, [], local_build.child_environment())
                workspace = local_build.state_directory(state, 'work') / identity
                source = local_build.capture_sources(root, workspace, policy)
                captured = dict(previous, source_manifest_sha256=source['manifest_sha256'],
                                candidate_tracked_source=policy['tracked_source'], journal_update_pending=True,
                                journal_predecessor_sha256=local_build.attempt_record_digest(previous))
                if mutation == 'unrelated-field':
                    captured['unrelated_decision'] = 'not authorized by capture'
                elif mutation == 'wrong-witness':
                    captured['journal_predecessor_sha256'] = '0' * 64
                elif mutation == 'missing-witness':
                    captured.pop('journal_predecessor_sha256')
                elif mutation == 'missing-manifest':
                    captured.pop('source_manifest_sha256')
                elif mutation == 'missing-list':
                    captured.pop('candidate_tracked_source')
                elif mutation.startswith('changed-existing-'):
                    previous.update(source_manifest_sha256=source['manifest_sha256'],
                                    candidate_tracked_source=policy['tracked_source'])
                    local_build.atomic_json(state / 'latest-attempt.json', previous)
                    captured['journal_predecessor_sha256'] = local_build.attempt_record_digest(previous)
                    if mutation == 'changed-existing-manifest':
                        captured['source_manifest_sha256'] = '0' * 64
                    else:
                        self.assertEqual(policy['tracked_source'], [])
                        captured['candidate_tracked_source'] = ['README.md']
                local_build.atomic_json(recovery / 'attempt.json', captured)
                if mutation == 'source-bytes':
                    (workspace / 'README.md').write_text('changed source', encoding='ascii')
                preserved = {path: path.read_bytes() for path in
                             (state / 'latest-attempt.json', recovery / 'attempt.json')}
                if mutation == 'none':
                    local_build.reconcile_previous(root, state)
                    result = self.state(root)
                    self.assertEqual(result['status'], 'interrupted')
                    self.assertEqual(result['source_manifest_sha256'], source['manifest_sha256'])
                    self.assertEqual(result['candidate_tracked_source'], policy['tracked_source'])
                    self.assertEqual(result, json.loads((recovery / 'attempt.json').read_text()))
                    self.assertTrue(workspace.is_dir())
                else:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.reconcile_previous(root, state)
                    self.assertEqual({path: path.read_bytes() for path in preserved}, preserved)

    def test_failed_candidate_still_requires_its_exact_original_build_receipt(self):
        for mutation in ('missing', 'process-only', 'wrong-reference'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root, fail=self.is_gradle)):
                    with self.assertRaises(subprocess.CalledProcessError):
                        local_build.execute(root, [], candidate=True)
                state = root / local_build.STATE_NAME
                previous = self.state(root)
                self.assertNotIn('active_step', previous)
                receipt = state / previous['raw_output_transition']['build_step']['completion_relative']
                original = receipt.read_bytes()
                receipt.unlink()
                if mutation == 'process-only':
                    sidecar = receipt.with_name(receipt.name + '.process.json')
                    record = json.loads(original)
                    record['status'] = 'processes-stopped-and-reaped'
                    sidecar.write_text(json.dumps(record), encoding='ascii')
                elif mutation == 'wrong-reference':
                    other = receipt.with_name('step-' + 'f' * 32 + '.json')
                    other.write_bytes(original)
                journal = state / 'latest-attempt.json'
                before = journal.read_bytes()
                with patch.object(local_build, 'run_step') as run:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.execute(root, [], candidate=True)
                    self.assertEqual(run.call_count, 0)
                self.assertEqual(journal.read_bytes(), before)
                self.assertTrue((root / previous['source_snapshot']).is_dir())


class NativeCertifiedOutputMoveRefusalTests(unittest.TestCase):
    def setUp(self):
        # Keep the historical direct-move capability refusal controls while
        # the production default is covered by private ordinary-build tests.
        legacy = patch.object(local_build, 'private_build_mode',
                              side_effect=lambda candidate, validate, preview: candidate)
        legacy.start()
        self.addCleanup(legacy.stop)

    outputs = helpers.LocalBuildTests.outputs
    state = helpers.LocalBuildTests.state
    is_gradle = helpers.LocalBuildTests.is_gradle
    command_name = helpers.LocalBuildTests.command_name
    fake_step = helpers.LocalBuildTests.fake_step

    def test_unsupported_source_bound_move_preserves_prior_output_before_gradle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'original public output')
            identity = (root / 'build').stat().st_ino
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)) as run:
                with self.assertRaisesRegex(local_build.RawOutputRefusal, 'original output retained'):
                    local_build.execute(root, [])
            self.assertEqual(run.call_count, 1)
            self.assertEqual(self.command_name(run.call_args.args[0]), 'verify_gradle_wrapper.py')
            self.assertEqual((root / 'build').stat().st_ino, identity)
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'original public output')
            current = self.state(root)
            self.assertNotIn('raw_output_move_pending', current)
            self.assertFalse((root / current['recovery_directory'] / 'previous-build').exists())

    def test_validation_bundle_remains_authoritative_when_native_promotion_is_unavailable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            current = self.state(root)
            self.assertEqual(current['status'], 'validated')
            self.assertNotIn('raw_output_move_pending', current)
            self.assertNotIn('promotion_certificate', current)
            self.assertNotEqual(current.get('public_output_promotion'), 'completed')
            self.assertFalse((root / 'build').exists())
            committed = local_build.committed_bundle(root / local_build.STATE_NAME, current['id'])
            self.assertIsNotNone(committed)
            self.assertEqual((committed[0] / 'files/libs/mod.jar').read_bytes(), b'candidate')

    def test_recovered_ordinary_retry_refuses_before_replacing_its_owner_or_starting_a_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            state, recovery = LocalBuildIntegrityTests.recovered_absent_output_state(self, root)
            before = (state / 'latest-attempt.json').read_bytes()
            with patch.object(local_build, 'run_step') as run, self.assertRaisesRegex(
                    local_build.RawOutputRefusal, 'use --candidate, --validate or a fresh checkout'):
                local_build.execute(root, [])
            run.assert_not_called()
            self.assertEqual((state / 'latest-attempt.json').read_bytes(), before)
            self.assertEqual((recovery / 'previous-build/libs/mod.jar').read_bytes(), b'old retained output')

    def test_fresh_ordinary_build_without_displacement_does_not_require_certified_movement(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, []), 0)
            self.assertEqual(self.state(root)['status'], 'candidate-built')
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'candidate')

    def test_capability_refusal_cli_gives_fixed_actions_without_exception_payloads(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root, b'original output')
            stderr = io.StringIO()
            with patch.object(local_build, 'ROOT', root), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                 contextlib.redirect_stderr(stderr):
                self.assertEqual(local_build.main([]), 1)
            self.assertEqual(stderr.getvalue(), local_build.RawOutputCapabilityRefusal.MESSAGE + '\n')
            self.assertIn('--validate', stderr.getvalue())
            self.assertIn('reconciliation', stderr.getvalue())
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'original output')
        for error in (ValueError('private caller payload'), local_build.RawOutputRefusal('private caller payload')):
            stderr = io.StringIO()
            with patch.object(local_build, 'execute', side_effect=error), contextlib.redirect_stderr(stderr):
                self.assertEqual(local_build.main([]), 1)
            self.assertNotIn('private caller payload', stderr.getvalue())
            self.assertEqual(stderr.getvalue(), 'Local build failed (' + type(error).__name__ + ').\n')


if __name__ == '__main__':
    unittest.main()
