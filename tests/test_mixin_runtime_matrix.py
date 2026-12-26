import io
import json
import re
from contextlib import redirect_stderr, redirect_stdout, suppress
import shutil
import os
from pathlib import Path
import sys
import tempfile
import subprocess
import signal
import time
import unittest
from unittest.mock import patch

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import run_mixin_fixture_matrix as matrix


def posix_child_running(pid):
    try:
        os.kill(pid, 0)
        proc = Path('/proc') / str(pid) / 'stat'
        return not proc.is_file() or proc.read_text().split(') ', 1)[1].split()[0] != 'Z'
    except (FileNotFoundError, ProcessLookupError):
        # A child can be reaped between kill, stat, and read on Linux.
        return False


class WindowsProcessHandle:
    """Bind a liveness observation to one native process object, not a reused PID."""
    def __init__(self, pid, *, allow_missing=False):
        import ctypes
        from ctypes import wintypes
        self.ctypes = ctypes
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        self.kernel.OpenProcess.restype = wintypes.HANDLE
        self.kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        self.kernel.WaitForSingleObject.restype = wintypes.DWORD
        self.kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        self.kernel.CloseHandle.restype = wintypes.BOOL
        self.handle = self.kernel.OpenProcess(0x00100000, False, pid)
        self.missing = False
        if not self.handle:
            error = ctypes.get_last_error()
            if error == 87 and allow_missing:
                self.missing = True
            else:
                raise ctypes.WinError(error)

    def running(self):
        if self.missing:
            return False
        if self.handle is None:
            raise RuntimeError('cannot inspect a released native process identity')
        status = self.kernel.WaitForSingleObject(self.handle, 0)
        if status == 0x102:
            return True
        if status == 0:
            return False
        if status == 0xffffffff:
            raise self.ctypes.WinError(self.ctypes.get_last_error())
        raise OSError('unexpected Windows process wait status: ' + str(status))

    def close(self):
        if self.handle:
            if not self.kernel.CloseHandle(self.handle):
                raise self.ctypes.WinError(self.ctypes.get_last_error())
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def windows_child_running(pid):
    with WindowsProcessHandle(pid, allow_missing=True) as process:
        return process.running()


class MatrixStateTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux', 'Linux child ownership control')
    def test_cleanup_reaps_owned_child_with_recycled_worker_pid(self):
        from types import SimpleNamespace

        worker = 202
        reaped = {worker: 7}
        killed = SimpleNamespace(si_pid=worker, si_code=os.CLD_KILLED, si_status=signal.SIGKILL)

        def waitid(kind, pid, options):
            self.assertEqual((kind, pid, options), (os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT))
            if reap.called:
                raise ChildProcessError
            return killed if terminate.called else None

        with patch.object(matrix, 'owned_child_pids', return_value=[worker]), \
             patch.object(matrix.os, 'kill') as terminate, \
             patch.object(matrix.os, 'waitpid', return_value=(worker, signal.SIGKILL)) as reap, \
             patch.object(matrix.os, 'waitid', side_effect=waitid):
            result = matrix.stop_owned_children(timeout=0, worker_pid=worker, reaped=reaped)

        terminate.assert_called_once_with(worker, signal.SIGKILL)
        reap.assert_called_once_with(worker, os.WNOHANG)
        self.assertEqual(result, {worker: 7})

    def test_guardian_result_at_deadline_keeps_cleanup_evidence_but_times_out(self):
        from types import SimpleNamespace
        process = SimpleNamespace(args=['fixture'], pid=17)
        for observed, expires in ((10.9, False), (11.0, True)):
            with self.subTest(observed=observed):
                observation = {}
                state = {'buffer': b'{"event":"exited","returncode":7}\n',
                         'worker': 123, 'worker_observation': observation}
                with patch.object(matrix.time, 'monotonic', side_effect=[10.0, observed]):
                    if expires:
                        with self.assertRaises(subprocess.TimeoutExpired):
                            matrix.wait_for_guardian(process, None, state, 1, lambda: None)
                    else:
                        self.assertEqual(matrix.wait_for_guardian(process, None, state, 1, lambda: None), 7)
                self.assertEqual(state['returncode'], 7)
                self.assertEqual(observation['worker_returncode'], 7)

    @unittest.skipUnless(sys.platform == 'linux', 'Unix descriptor transfer control')
    def test_failed_probe_handle_decode_retires_the_received_descriptor(self):
        import socket
        import struct
        from unittest.mock import Mock

        class FailedArray:
            itemsize = struct.calcsize('i')
            def frombytes(self, raw):
                raise MemoryError('injected decode failure')

        for close_fails in (False, True):
            with self.subTest(close_fails=close_fails):
                reader, writer = os.pipe()
                channel = Mock()
                channel.recvmsg.return_value = (b'P', [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                       struct.pack('i', reader))], 0, None)
                actual_close = os.close
                try:
                    with patch.object(matrix.array, 'array', return_value=FailedArray()):
                        if close_fails:
                            with patch.object(matrix.os, 'close', side_effect=OSError('close unconfirmed')):
                                with self.assertRaises(matrix.ContainmentCleanupError):
                                    matrix.receive_linux_probe_handle(channel)
                        else:
                            with self.assertRaises(MemoryError):
                                matrix.receive_linux_probe_handle(channel)
                            with self.assertRaises(OSError):
                                os.fstat(reader)
                            reader = None
                finally:
                    if reader is not None:
                        actual_close(reader)
                    actual_close(writer)

    DRIVER = (
        'import sys\nfrom pathlib import Path\nfrom unittest.mock import patch\n'
        'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
        'root = Path(sys.argv[2])\n'
        'with patch.object(m, "ROOT", root), patch.object(m, "runtime_home", return_value=str(root)), '
        'patch.object(m, "resolve_compiler", return_value="unused-test-compiler"):\n'
        '    raise SystemExit(m.main())\n')

    def fixture(self, root, body='pass\n', minimum=25):
        metadata = root / 'src/main/resources/fabric.mod.json'
        metadata.parent.mkdir(parents=True)
        metadata.write_text(json.dumps({'depends': {'java': '>=' + str(minimum)}}), encoding='ascii')
        worker = root / 'tests/fabric_mixin_emission.py'
        worker.parent.mkdir(parents=True)
        worker.write_text(body, encoding='ascii')

    def command(self, root, driver=None):
        return [sys.executable, '-I', '-S', '-c', driver or self.DRIVER, str(ROOT / 'scripts'), str(root)]

    def environment(self):
        names = ('PATH', 'HOME', 'SYSTEMROOT', 'WINDIR', 'LD_LIBRARY_PATH', 'TMP', 'TEMP', 'TMPDIR',
                 'TPRM_WINDOWS_PROCESS_OWNER')
        return {name: os.environ[name] for name in names if name in os.environ}

    def wait_file(self, path, process, *, timeout=30):
        deadline = time.monotonic() + timeout
        while not path.is_file():
            if process.poll() is not None or time.monotonic() >= deadline:
                self.fail('matrix control did not reach its independently bounded checkpoint')
            time.sleep(0.02)

    def stop(self, process, root):
        (root / 'stop').touch()
        if process.poll() is None:
            process.kill()
        try:
            process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()

    def test_unconfirmed_cleanup_blocks_later_jvms_and_later_commands(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.fixture(root, minimum=21)
            failure = matrix.ContainmentCleanupError('synthetic uncertain native creation')
            diagnostics = io.StringIO()
            with patch.object(matrix, 'ROOT', root), patch.object(matrix, 'runtime_home', return_value=str(root)), \
                 patch.object(matrix, 'resolve_compiler', return_value='unused-test-compiler'), \
                 patch.object(matrix, 'run_runtime', side_effect=failure) as runtime, \
                 redirect_stdout(io.StringIO()), redirect_stderr(diagnostics):
                self.assertEqual(matrix.main(), 1)
                state = root / '.local-validation/mixin-matrix'
                state.mkdir(parents=True, exist_ok=True)
                active = (state / 'active.json').read_bytes() if (state / 'active.json').exists() else None
                # An unrelated receipt and an old timestamp cannot resolve the
                # unique outstanding intent. No process-liveness query is used.
                matrix.write_cleanup_receipt(state / 'cleanup-unrelated.json', None, None)
                with patch.object(matrix.os, 'kill', side_effect=AssertionError('PID absence is not cleanup proof')):
                    self.assertEqual(matrix.main(), 1)
                self.assertEqual(runtime.call_count, 1)
                self.assertIsNotNone(active)
                self.assertEqual((state / 'active.json').read_bytes(), active)
            self.assertIn('Matrix cleanup is unconfirmed', diagnostics.getvalue())

    def test_receipt_validation_rejects_ambiguous_shapes_and_preserves_intent(self):
        bad_receipts = (
            [], None, {'schema': 1},
            {'schema': True}, {'status': 'running'}, {'supervisor_pid': True}, {'supervisor_pid': 0},
            {'worker_pid': None, 'worker_returncode': 0}, {'worker_pid': 5, 'worker_returncode': None},
            {'worker_pid': True, 'worker_returncode': 0}, {'worker_pid': 5, 'worker_returncode': True},
            {'completed_at_utc': ''}, {'completed_at_utc': '2026-01-01T00:00:00'},
            {'completed_at_utc': '2026-01-01T01:00:00+01:00'}, {'unexpected': 'field'},
        )
        for index, mutation in enumerate(bad_receipts):
            with self.subTest(case=index), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with matrix.matrix_session(root) as state:
                    record = matrix.begin_matrix_attempt(state, 25)
                    receipt = state / record['receipt']
                    observed_pid = 1 if isinstance(mutation, dict) and mutation.get('worker_pid') is True else 5
                    observed_code = 1 if isinstance(mutation, dict) and mutation.get('worker_returncode') is True else 0
                    matrix.write_cleanup_receipt(receipt, observed_pid, observed_code)
                    matrix.observe_matrix_result(state, record, (observed_code,), {
                        'worker_pid': observed_pid, 'worker_returncode': observed_code})
                    value = json.loads(receipt.read_text())
                    if isinstance(mutation, dict) and mutation != {'schema': 1}:
                        value.update(mutation)
                    else:
                        value = mutation
                    receipt.write_text(json.dumps(value), encoding='ascii')
                    original = (state / 'active.json').read_bytes()
                    with self.assertRaises(matrix.MatrixRecoveryRequired) as caught:
                        matrix.reconcile_matrix_attempt(state)
                    if isinstance(mutation, dict) and (mutation.get('worker_pid') is True or
                                                       mutation.get('worker_returncode') is True):
                        self.assertEqual(str(caught.exception.__cause__), 'invalid matrix worker cleanup proof')
                    self.assertEqual((state / 'active.json').read_bytes(), original)
                with self.assertRaises(matrix.MatrixRecoveryRequired):
                    with matrix.matrix_session(root):
                        self.fail('invalid receipt released the fence')
        with tempfile.TemporaryDirectory() as temp:
            with matrix.matrix_session(Path(temp).resolve()) as state:
                record = matrix.begin_matrix_attempt(state, 25)
                matrix.write_cleanup_receipt(state / record['receipt'], None, None)
                matrix.reconcile_matrix_attempt(state)
                self.assertFalse((state / 'active.json').exists())

    def test_malformed_duplicate_and_oversized_state_never_admit_a_command(self):
        for payload in (b'null', b'[]', b'{', b'\xff', b'x' * 4097,
                        b'{"schema":1,"schema":1}',
                        b'{"schema":1,"status":"running","attempt_id":[],"runtime_major":25,"receipt":"../x"}'):
            with self.subTest(payload=payload[:40]), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = matrix.matrix_state_directory(root)
                (state / 'active.json').write_bytes(payload)
                with self.assertRaises(matrix.MatrixRecoveryRequired):
                    with matrix.matrix_session(root):
                        self.fail('ambiguous attempt admitted a command')
                self.assertEqual((state / 'active.json').read_bytes(), payload)

    def test_schema_two_requires_an_object_and_schema_one_can_recover_empty_cleanup(self):
        for schema, value, missing, accepted in (
                (2, None, False, False), (2, None, True, False), (2, [], False, False),
                (2, False, False, False), (2, '', False, False), (2, {}, False, True),
                (1, None, True, True)):
            with self.subTest(schema=schema, value=value, missing=missing), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with matrix.matrix_session(root) as state:
                    record = matrix.begin_matrix_attempt(state, 25)
                    matrix.write_cleanup_receipt(state / record['receipt'], None, None)
                    observation = {'schema': schema, 'attempt': record, 'worker_result': None}
                    if not missing:
                        observation['worker_observation'] = value
                    matrix.publish_matrix_state(state / 'observed.json', observation)
                    active = (state / 'active.json').read_bytes()
                    observed = (state / 'observed.json').read_bytes()
                    if accepted:
                        matrix.reconcile_matrix_attempt(state)
                        self.assertFalse((state / 'active.json').exists())
                    else:
                        with self.assertRaises(matrix.MatrixRecoveryRequired):
                            matrix.reconcile_matrix_attempt(state)
                        self.assertEqual((state / 'active.json').read_bytes(), active)
                        self.assertEqual((state / 'observed.json').read_bytes(), observed)
                if not accepted:
                    with self.assertRaises(matrix.MatrixRecoveryRequired):
                        with matrix.matrix_session(root):
                            self.fail('malformed worker observation released the fence on retry')
                    self.assertEqual((state / 'observed.json').read_bytes(), observed)

    def test_reconciliation_failure_retains_saved_worker_delivery_failure(self):
        import windows_process_owner as owner
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original_observe = matrix.observe_matrix_result
            delivery = owner.OutputDeliveryFailure('synthetic full output destination')
            worker_error = subprocess.CalledProcessError(7, ['fixture'])
            flush_error = OSError('synthetic observation fsync failure')

            def run(command, **options):
                options['worker_observation'].update(worker_pid=101, worker_returncode=7)
                matrix.write_cleanup_receipt(options['completion_path'], 101, 7)
                raise worker_error from delivery

            def observe(*args, **kwargs):
                with patch.object(matrix.os, 'fsync', side_effect=flush_error):
                    return original_observe(*args, **kwargs)

            with matrix.matrix_session(root) as state:
                with patch.object(matrix, 'run_runtime', side_effect=run), \
                     patch.object(matrix, 'observe_matrix_result', side_effect=observe):
                    with self.assertRaises(matrix.MatrixRecoveryRequired) as caught:
                        matrix.run_matrix_runtime(state, 21, ['fixture'], cwd=root, env={}, timeout=1)
                self.assertIs(caught.exception.__cause__, worker_error)
                self.assertIs(caught.exception.__context__, flush_error)
                self.assertTrue(matrix.has_output_delivery_failure(caught.exception))
                self.assertTrue((state / 'active.json').is_file())
                self.assertFalse((state / 'observed.json').exists())
                staging = list(state.glob('observed.json.*.tmp'))
                self.assertEqual(len(staging), 1)
                self.assertEqual(matrix.matrix_state_record(staging[0])['worker_result'], [7])
                self.assertEqual(matrix.matrix_state_record(state / 'observation-failed.json')
                                 ['observation']['worker_observation'],
                                 {'worker_pid': 101, 'worker_returncode': 7})
                self.assertEqual(matrix.matrix_state_record(next(state.glob('cleanup-*.json')))
                                 ['worker_returncode'], 7)
            with self.assertRaisesRegex(matrix.MatrixRecoveryRequired, 'observation publication failed'):
                with matrix.matrix_session(root):
                    self.fail('a caught observation failure was forgotten in the same process')

    def test_handled_observation_publication_failure_survives_a_fresh_process(self):
        driver = (
            'import sys\nfrom pathlib import Path\n'
            'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'try:\n'
            '    with m.matrix_session(Path(sys.argv[2])): pass\n'
            'except m.MatrixRecoveryRequired as error:\n'
            '    assert "observation publication failed" in str(error)\n'
            'else: raise AssertionError("retry forgot a caught observation publication failure")\n')
        for phase in ('fsync', 'publication', 'fence-publication', 'partial-and-fence-publication'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with matrix.matrix_session(root) as state:
                    record = matrix.begin_matrix_attempt(state, 25)
                    matrix.write_cleanup_receipt(state / record['receipt'], 101, 0)
                    original_file, original_dump = matrix.matrix_state_file, matrix.json.dump
                    def open_file(path, flags):
                        if phase in ('fence-publication', 'partial-and-fence-publication') and path.name == 'observation-failed.json':
                            raise OSError('synthetic failed fence creation')
                        return original_file(path, flags)
                    failure = OSError('synthetic observed record publication failure')
                    def dump(value, output, **options):
                        if phase == 'partial-and-fence-publication' and 'worker_observation' in value:
                            output.write('{')
                            output.flush()
                            raise failure
                        return original_dump(value, output, **options)
                    with patch.object(matrix, 'matrix_state_file', side_effect=open_file), \
                         patch.object(matrix.json, 'dump', side_effect=dump), \
                         patch.object(matrix.os, 'fsync', side_effect=failure if phase in ('fsync', 'fence-publication') else None), \
                         patch.object(matrix, 'publish_without_replacement',
                                      side_effect=failure if phase == 'publication' else matrix.publish_without_replacement):
                        with self.assertRaises(matrix.MatrixRecoveryRequired):
                            matrix.reconcile_matrix_attempt(state, expected=record, worker_result=(7,),
                                                            worker_observation={'worker_pid': 202,
                                                                                'worker_returncode': 7})
                    self.assertTrue((state / 'active.json').exists())
                    self.assertEqual(len(list(state.glob('observed.json.*.tmp'))), 1)
                    self.assertFalse((state / 'observed.json').exists())
                    self.assertEqual((state / 'observation-failed.json').exists(), phase in ('fsync', 'publication'))
                    if phase == 'partial-and-fence-publication':
                        self.assertEqual(next(state.glob('observed.json.*.tmp')).read_bytes(), b'{')
                with self.assertRaisesRegex(matrix.MatrixRecoveryRequired, 'observation publication failed'):
                    with matrix.matrix_session(root):
                        self.fail('same-process retry accepted a receipt contradicting retained observations')
                restarted = subprocess.run(self.command(root, driver), env=self.environment(),
                                           capture_output=True, text=True, timeout=15)
                self.assertEqual(restarted.returncode, 0, restarted.stdout + restarted.stderr)

    def test_attempt_identity_and_worker_result_must_match_the_current_receipt(self):
        for mutation in ('none', 'replaced-intent', 'wrong-exit', 'no-worker-return', 'boolean-result'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with matrix.matrix_session(root) as state:
                    def runtime(command, mutation=mutation, **options):
                        receipt_code = 1 if mutation == 'boolean-result' else (7 if mutation in ('none', 'replaced-intent') else 0)
                        if mutation == 'replaced-intent':
                            record = json.loads((state / 'active.json').read_text())
                            record['attempt_id'] = 'f' * 32
                            record['receipt'] = 'cleanup-' + record['attempt_id'] + '.json'
                            (state / 'active.json').write_text(json.dumps(record))
                            matrix.write_cleanup_receipt(state / record['receipt'], 5, receipt_code)
                        observed_pid = None if mutation == 'no-worker-return' else 5
                        observed_code = None if mutation == 'no-worker-return' else receipt_code
                        options['worker_observation'].update(worker_pid=observed_pid, worker_returncode=observed_code)
                        matrix.write_cleanup_receipt(options['completion_path'], observed_pid, observed_code)
                        return True if mutation == 'boolean-result' else 7
                    with patch.object(matrix, 'run_runtime', side_effect=runtime):
                        if mutation == 'none':
                            self.assertEqual(matrix.run_matrix_runtime(state, 25, ['unused'], cwd=root, env={}, timeout=1), 7)
                            self.assertFalse((state / 'active.json').exists())
                            continue
                        with self.assertRaises(matrix.MatrixRecoveryRequired) as caught:
                            matrix.run_matrix_runtime(state, 25, ['unused'], cwd=root, env={}, timeout=1)
                        expected_error = ('invalid matrix attempt identity' if mutation == 'replaced-intent' else
                                          'matrix cleanup receipt does not match the worker result')
                        self.assertEqual(str(caught.exception.__cause__), expected_error)
                    self.assertTrue((state / 'active.json').is_file())
                    observed = (state / 'observed.json').read_bytes()
                # The first command's rejected identity/type/result remains
                # evidence on retry. Omitting an in-memory result must not
                # downgrade the same receipt into acceptable cleanup proof.
                with self.assertRaises(matrix.MatrixRecoveryRequired):
                    with matrix.matrix_session(root):
                        self.fail('retry forgot a rejected observed result')
                self.assertEqual((state / 'observed.json').read_bytes(), observed)

    def test_both_observation_creations_refused_remain_fenced_in_a_fresh_process(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            refused = []
            original_file = matrix.matrix_state_file

            def open_file(path, flags):
                if path.name.startswith('observed.json.') or path.name == 'observation-failed.json':
                    refused.append(path.name)
                    raise OSError('synthetic no free inode before either observation file exists')
                return original_file(path, flags)

            def runtime(command, **options):
                active = matrix.matrix_state_record(state / 'active.json')
                self.assertEqual(active['observation_phase'], 'required')
                options['worker_observation'].update(worker_pid=202, worker_returncode=7)
                matrix.write_cleanup_receipt(options['completion_path'], 101, 0)
                return 7

            with matrix.matrix_session(root) as state:
                with patch.object(matrix, 'matrix_state_file', side_effect=open_file), \
                     patch.object(matrix, 'run_runtime', side_effect=runtime):
                    with self.assertRaises(matrix.MatrixRecoveryRequired):
                        matrix.run_matrix_runtime(state, 25, ['fixture'], cwd=root, env={}, timeout=1)
                active = (state / 'active.json').read_bytes()
                self.assertEqual(len(refused), 2)
                self.assertFalse((state / 'observed.json').exists())
                self.assertFalse((state / 'observation-failed.json').exists())
                self.assertEqual(list(state.glob('observed.json.*.tmp')), [])
            driver = (
                'import sys\nfrom pathlib import Path\n'
                'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
                'try:\n'
                '    with m.matrix_session(Path(sys.argv[2])): pass\n'
                'except m.MatrixRecoveryRequired as error:\n'
                '    assert "caller evidence may have been lost" in str(error)\n'
                'else: raise AssertionError("receipt-only recovery forgot the entered observation phase")\n')
            restarted = subprocess.run(self.command(root, driver), env=self.environment(),
                                       capture_output=True, text=True, timeout=15)
            self.assertEqual(restarted.returncode, 0, restarted.stdout + restarted.stderr)
            self.assertEqual((state / 'active.json').read_bytes(), active)

    def test_current_observation_is_committed_before_staging_enumeration(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original_iterdir = Path.iterdir
            entered = []
            worker_started = []

            def unavailable(path):
                if path == state and worker_started:
                    entered.append(path)
                    observation = matrix.matrix_state_record(state / 'observed.json')
                    self.assertEqual(observation['worker_result'], [7])
                    self.assertEqual(observation['worker_observation'], {'worker_pid': 202, 'worker_returncode': 7})
                    raise PermissionError('synthetic unreadable directory with writable known names')
                return original_iterdir(path)

            def runtime(command, **options):
                worker_started.append(True)
                options['worker_observation'].update(worker_pid=202, worker_returncode=7)
                matrix.write_cleanup_receipt(options['completion_path'], 101, 0)
                return 7

            with matrix.matrix_session(root) as state:
                with patch.object(Path, 'iterdir', unavailable), \
                     patch.object(matrix, 'run_runtime', side_effect=runtime):
                    with self.assertRaisesRegex(matrix.MatrixRecoveryRequired, 'cannot be enumerated'):
                        matrix.run_matrix_runtime(state, 25, ['fixture'], cwd=root, env={}, timeout=1)
                self.assertEqual(entered, [state])
                self.assertEqual(worker_started, [True])
                observed = matrix.matrix_state_record(state / 'observed.json')
                self.assertEqual(observed['worker_result'], [7])
                self.assertEqual(observed['worker_observation'], {'worker_pid': 202, 'worker_returncode': 7})
            with self.assertRaises(matrix.MatrixRecoveryRequired):
                with matrix.matrix_session(root):
                    self.fail('restored enumeration forgot a committed contradictory observation')
            self.assertTrue((state / 'active.json').is_file())

    def test_unreadable_staging_directory_refuses_before_first_worker_or_intent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state = matrix.matrix_state_directory(root)
            original_iterdir = Path.iterdir
            attempted = []
            def unreadable(path):
                if path == state:
                    attempted.append(path)
                    raise PermissionError('staging enumeration denied before admission')
                return original_iterdir(path)
            with patch.object(Path, 'iterdir', unreadable), patch.object(matrix, 'run_runtime') as runtime:
                with self.assertRaisesRegex(matrix.MatrixRecoveryRequired, 'cannot be enumerated'):
                    with matrix.matrix_session(root) as directory:
                        matrix.run_matrix_runtime(directory, 25, ['fixture'], cwd=root, env={}, timeout=1)
            runtime.assert_not_called()
            self.assertEqual(attempted, [state])
            self.assertFalse((state / 'active.json').exists())
            self.assertEqual(list(state.glob('cleanup-*')), [])
            with matrix.matrix_session(root):
                pass

    def test_each_attempt_checks_staging_access_after_a_successful_session_open(self):
        for completed_worker in (False, True):
            with self.subTest(completed_worker=completed_worker), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                original_iterdir = Path.iterdir
                attempted = []
                def unreadable(path):
                    if path == state:
                        attempted.append(path)
                        raise PermissionError('per-attempt staging enumeration denied')
                    return original_iterdir(path)
                def runtime(*arguments, **options):
                    options['worker_observation'].update(worker_pid=101, worker_returncode=0)
                    matrix.write_cleanup_receipt(options['completion_path'], 101, 0)
                    return 0
                original_open = matrix.matrix_state_file
                owner_handles = []
                def open_state(path, flags):
                    descriptor = original_open(path, flags)
                    if path.name == 'matrix.lock' and not owner_handles:
                        owner_handles.append(descriptor)
                    return descriptor
                def snapshot(directory):
                    # The held Windows byte lock deliberately rejects another
                    # handle reading its byte, even from this same process.
                    return {path.name: path.read_bytes() for path in directory.iterdir()
                            if path.name != 'matrix.lock' and path.is_file()}
                with patch.object(matrix, 'matrix_state_file', side_effect=open_state), \
                     matrix.matrix_session(root) as state:
                    owner = os.fstat(owner_handles[0])
                    if completed_worker:
                        with patch.object(matrix, 'run_runtime', side_effect=runtime):
                            self.assertEqual(matrix.run_matrix_runtime(
                                state, 25, ['fixture'], cwd=root, env={}, timeout=1), 0)
                    before = snapshot(state)
                    with patch.object(Path, 'iterdir', unreadable), patch.object(matrix, 'run_runtime') as worker:
                        with self.assertRaisesRegex(matrix.MatrixRecoveryRequired, 'cannot be enumerated'):
                            matrix.run_matrix_runtime(state, 25, ['next-fixture'], cwd=root, env={}, timeout=1)
                    worker.assert_not_called()
                    self.assertEqual(attempted, [state])
                    self.assertFalse((state / 'active.json').exists())
                    self.assertEqual(snapshot(state), before)
                    current = os.fstat(owner_handles[0])
                    self.assertEqual((current.st_dev, current.st_ino, current.st_size),
                                     (owner.st_dev, owner.st_ino, owner.st_size))
                    with self.assertRaisesRegex(RuntimeError, 'holds the matrix lock'):
                        with matrix.matrix_session(root):
                            self.fail('staging refusal released the original matrix owner')
                self.assertEqual((state / 'matrix.lock').read_bytes(), b'0')
                self.assertEqual(snapshot(state), before)

    def test_phase_publication_never_normalizes_an_invalid_equal_record(self):
        for phase in ('replace-comparison', 'caught-publication'):
            for field, value in (('schema', 2.0), ('runtime_major', 25.0)):
                with self.subTest(phase=phase, field=field), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary).resolve()
                    original_publish = matrix.publish_matrix_state
                    changed = []
                    def publish(path, record, *, previous=None, **options):
                        if previous is not None:
                            malformed = dict(previous, **{field: value})
                            self.assertEqual(malformed, previous, 'control must exercise numeric equality aliasing')
                            payload = json.dumps(malformed, sort_keys=True).encode('ascii')
                            path.write_bytes(payload)
                            changed.append(payload)
                            if phase == 'caught-publication':
                                raise OSError('injected phase write refusal after external record mutation')
                        return original_publish(path, record, previous=previous, **options)
                    with matrix.matrix_session(root) as state:
                        with patch.object(matrix, 'publish_matrix_state', side_effect=publish), \
                             patch.object(matrix, 'run_runtime') as runtime:
                            with self.assertRaises(matrix.MatrixRecoveryRequired):
                                matrix.run_matrix_runtime(state, 25, ['fixture'], cwd=root, env={}, timeout=1)
                        runtime.assert_not_called()
                        self.assertEqual(len(changed), 1)
                        self.assertEqual((state / 'active.json').read_bytes(), changed[0])
                        self.assertEqual(list(state.glob('cleanup-*')), [])
                    with self.assertRaises(matrix.MatrixRecoveryRequired):
                        with matrix.matrix_session(root):
                            self.fail('invalid phase record was normalized during restart')
                    self.assertEqual((state / 'active.json').read_bytes(), changed[0])

    def test_legacy_receipt_without_observation_cannot_prove_comparison_was_not_lost(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with matrix.matrix_session(root) as state:
                record = matrix.begin_matrix_attempt(state, 25)
                record.pop('observation_phase')
                record['schema'] = 1
                (state / 'active.json').write_text(json.dumps(record), encoding='ascii')
                matrix.write_cleanup_receipt(state / record['receipt'], 101, 0)
                with self.assertRaisesRegex(matrix.MatrixRecoveryRequired, 'caller evidence may have been lost'):
                    matrix.reconcile_matrix_attempt(state)
                matrix.observe_matrix_result(state, record, (0,), {'worker_pid': 101, 'worker_returncode': 0})
                matrix.reconcile_matrix_attempt(state)
                self.assertFalse((state / 'active.json').exists())

    def test_matching_observation_survives_failure_to_remove_the_active_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with matrix.matrix_session(root) as state:
                record = matrix.begin_matrix_attempt(state, 25)
                matrix.write_cleanup_receipt(state / record['receipt'], 5, 7)
                original_unlink = Path.unlink

                def unlink(path, *args, **options):
                    if path == state / 'active.json':
                        raise OSError('synthetic interrupted marker removal')
                    return original_unlink(path, *args, **options)

                with patch.object(Path, 'unlink', unlink):
                    with self.assertRaises(matrix.MatrixRecoveryRequired):
                        matrix.reconcile_matrix_attempt(
                            state, expected=record, worker_result=(7,),
                            worker_observation={'worker_pid': 5, 'worker_returncode': 7})
                self.assertTrue((state / 'active.json').is_file())
                observation = matrix.matrix_state_record(state / 'observed.json')
                self.assertEqual(observation['attempt'], record)
                self.assertEqual(observation['worker_result'], [7])
            with matrix.matrix_session(root):
                self.assertFalse((state / 'active.json').exists())

    def test_receipt_publication_failure_precedes_matrix_intent_and_process_preflight(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.fixture(root)
            diagnostics = io.StringIO()
            with patch.object(matrix, 'ROOT', root), \
                 patch.object(matrix, 'runtime_home', return_value=str(root)), \
                 patch.object(matrix, 'resolve_compiler', return_value='unused-test-compiler'), \
                 patch.object(matrix, 'publish_without_replacement', side_effect=OSError('receipt commit unsupported')) as publish, \
                 patch.object(matrix, 'run_runtime') as runtime, \
                 patch.object(matrix, 'require_supported_host') as preflight, \
                 redirect_stderr(diagnostics):
                self.assertEqual(matrix.main(), 1)
            publish.assert_called_once()
            self.assertIn('receipt commit unsupported', diagnostics.getvalue())
            runtime.assert_not_called()
            preflight.assert_not_called()
            state = root / '.local-validation/mixin-matrix'
            self.assertFalse((state / 'active.json').exists())
            self.assertFalse((state / 'observed.json').exists())
            self.assertEqual(list(state.glob('receipt-probe-*')), [])
            with matrix.matrix_session(root):
                pass

    def test_interrupted_observation_publication_is_atomic_and_committed_mismatches_stay_fenced(self):
        driver = (
            'import os, sys, time\nfrom pathlib import Path\nfrom unittest.mock import patch\n'
            'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root, phase = Path(sys.argv[2]), sys.argv[3]\n'
            'dump, publish = m.json.dump, m.publish_without_replacement\n'
            'def stalled_dump(value, output, **options):\n'
            '    if phase == "partial" and isinstance(value, dict) and "worker_observation" in value:\n'
            '        output.write("{")\n        output.flush()\n        (root / "ready").touch()\n'
            '        time.sleep(60)\n'
            '    return dump(value, output, **options)\n'
            'def stalled_publish(source, destination):\n'
            '    publish(source, destination)\n'
            '    if phase == "committed-mismatch" and destination.name == "observed.json":\n'
            '        (root / "ready").touch()\n        time.sleep(60)\n'
            'with m.matrix_session(root) as state:\n'
            '    record = m.begin_matrix_attempt(state, 25)\n'
            '    m.write_cleanup_receipt(state / record["receipt"], 101, 0)\n'
            '    with patch.object(m.json, "dump", side_effect=stalled_dump), '
            'patch.object(m, "publish_without_replacement", side_effect=stalled_publish):\n'
            '        m.reconcile_matrix_attempt(state, expected=record, '
            'worker_result=(7 if phase == "committed-mismatch" else 0,))\n')
        for phase in ('partial', 'committed-mismatch'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                first = subprocess.Popen(self.command(root, driver) + [phase], env=self.environment(),
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    self.wait_file(root / 'ready', first)
                    state = matrix.matrix_state_directory(root, create=False)
                    active = (state / 'active.json').read_bytes()
                    self.assertEqual((state / 'observed.json').exists(), phase == 'committed-mismatch')
                    if phase == 'partial':
                        temporary = list(state.glob('observed.json.*.tmp'))
                        self.assertEqual(len(temporary), 1)
                        self.assertEqual(temporary[0].read_bytes(), b'{')
                    first.kill()
                    first.communicate(timeout=15)
                    if phase == 'partial':
                        with self.assertRaisesRegex(matrix.MatrixRecoveryRequired, 'interrupted after staging'):
                            with matrix.matrix_session(root):
                                self.fail('partial observation staging permitted receipt-only recovery')
                        self.assertEqual((state / 'active.json').read_bytes(), active)
                        self.assertEqual(temporary[0].read_bytes(), b'{')
                        self.assertFalse((state / 'observation-failed.json').exists())
                    else:
                        observed = (state / 'observed.json').read_bytes()
                        self.assertEqual(json.loads(observed)['worker_result'], [7])
                        self.assertEqual((state / 'observed.json').stat().st_nlink, 1)
                        with self.assertRaises(matrix.MatrixRecoveryRequired):
                            with matrix.matrix_session(root):
                                self.fail('committed mismatch was forgotten after caller loss')
                        self.assertEqual((state / 'active.json').read_bytes(), active)
                        self.assertEqual((state / 'observed.json').read_bytes(), observed)
                finally:
                    self.stop(first, root)

    def test_schema_one_result_constraint_does_not_supply_missing_worker_identity(self):
        for code in (0, 7):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                state = matrix.matrix_state_directory(root)
                record = matrix.begin_matrix_attempt(state, 25)
                matrix.write_cleanup_receipt(state / record['receipt'], 101, 0)
                observation = {'schema': 1, 'attempt': record, 'worker_result': [code]}
                (state / 'observed.json').write_text(json.dumps(observation), encoding='ascii')
                with self.assertRaises(matrix.MatrixRecoveryRequired):
                    with matrix.matrix_session(root):
                        self.fail('legacy result without observed worker identity released the fence')
                self.assertTrue((state / 'active.json').is_file())

    def test_cancellation_during_failed_result_reconciliation_blocks_the_next_runtime(self):
        for phase in ('none', 'observation', 'marker-removal', 'handler-restoration', 'mismatch'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.fixture(root, minimum=21)
                calls, delivered = [], []
                original_observe, original_unlink = matrix.observe_matrix_result, Path.unlink
                original_signal = signal.signal
                previous_int = signal.getsignal(signal.SIGINT)

                def cancel_once():
                    if not delivered:
                        delivered.append(True)
                        signal.getsignal(signal.SIGINT)(signal.SIGINT, None)

                def runtime(command, **options):
                    version = options['env']['MIXIN_RUNTIME_EXPECTED_MAJOR']
                    calls.append(version)
                    options['worker_observation'].update(
                        worker_pid=101, worker_returncode=7 if version == '21' else 0)
                    matrix.write_cleanup_receipt(options['completion_path'], 101,
                                                 0 if phase == 'mismatch' or version == '25' else 7)
                    if version == '21':
                        raise subprocess.CalledProcessError(7, command)
                    return 0

                def observe(*arguments, **keywords):
                    original_observe(*arguments, **keywords)
                    if phase in ('observation', 'mismatch'):
                        cancel_once()

                def unlink(path, *arguments, **keywords):
                    if phase == 'marker-removal' and path.name == 'active.json':
                        cancel_once()
                    return original_unlink(path, *arguments, **keywords)

                def restore(number, handler):
                    if phase == 'handler-restoration' and number == signal.SIGINT and handler is previous_int:
                        cancel_once()
                    return original_signal(number, handler)

                diagnostics = io.StringIO()
                with patch.object(matrix, 'ROOT', root), \
                     patch.object(matrix, 'runtime_home', return_value=str(root)), \
                     patch.object(matrix, 'resolve_compiler', return_value='unused-test-compiler'), \
                     patch.object(matrix, 'run_runtime', side_effect=runtime), \
                     patch.object(matrix, 'observe_matrix_result', side_effect=observe), \
                     patch.object(Path, 'unlink', unlink), \
                     patch.object(matrix.signal, 'signal', side_effect=restore), \
                     redirect_stdout(io.StringIO()), redirect_stderr(diagnostics):
                    self.assertEqual(matrix.main(), 1)
                self.assertEqual(calls, ['21', '25'] if phase == 'none' else ['21'])
                self.assertEqual(bool(delivered), phase != 'none')
                state = matrix.matrix_state_directory(root, create=False)
                self.assertEqual((state / 'active.json').exists(), phase == 'mismatch')
                if phase == 'mismatch':
                    self.assertIn('Matrix cleanup is unconfirmed', diagnostics.getvalue())
                    self.assertNotIn('received signal', diagnostics.getvalue())
                elif phase != 'none':
                    self.assertIn('received signal', diagnostics.getvalue())
                    self.assertNotIn('Mixin fixture runtimes failed:', diagnostics.getvalue())

    def test_cancelled_worker_failure_keeps_its_result_comparison_and_primary_exception(self):
        for mismatch in (False, True):
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                failure = subprocess.CalledProcessError(7, ['fixture'])

                def backend(*arguments, **options):
                    options['worker_observation'].update(worker_pid=101, worker_returncode=7)
                    matrix.write_cleanup_receipt(options['completion_path'], 101, 0 if mismatch else 7)
                    signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                    raise failure

                with matrix.matrix_session(root) as state:
                    with patch.object(matrix, 'require_supported_host'), \
                         patch.object(matrix, 'run_posix_runtime', side_effect=backend), \
                         patch.object(matrix, 'run_windows_runtime', side_effect=backend):
                        expected = matrix.MatrixRecoveryRequired if mismatch else InterruptedError
                        with self.assertRaises(expected) as caught:
                            matrix.run_matrix_runtime(state, 25, ['fixture'], cwd=root, env={}, timeout=1)
                    observation = matrix.matrix_state_record(state / 'observed.json')
                    self.assertEqual(observation['worker_result'], [7])
                    self.assertEqual((state / 'active.json').exists(), mismatch)
                    if not mismatch:
                        self.assertIs(caught.exception.__cause__, failure)
                if mismatch:
                    with self.assertRaises(matrix.MatrixRecoveryRequired):
                        with matrix.matrix_session(root):
                            self.fail('cancelled worker mismatch was forgotten')

    def test_windows_cleanup_callback_observation_survives_every_terminal_outcome(self):
        import windows_process_owner as owner
        cases = (('delivery', 0), ('transport', 7), ('cancelled', 7),
                 ('timeout', -1), ('returned', 7), ('prelaunch', None))
        for kind, code in cases:
            for mutation in (None, 'pid', 'code'):
                with self.subTest(kind=kind, mutation=mutation), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp).resolve()
                    pid = None if kind == 'prelaunch' else 101
                    failures = {'delivery': owner.OutputDeliveryFailure('synthetic terminal delivery'),
                                'transport': owner.OwnerTransportFailure('synthetic terminal transport'),
                                'cancelled': InterruptedError('synthetic cancellation'),
                                'timeout': subprocess.TimeoutExpired(['fixture'], 1),
                                'prelaunch': OSError('synthetic prelaunch failure')}
                    failure = failures.get(kind)
                    if failure is not None:
                        # Arbitrary exception attributes are not the observer.
                        failure.worker_pid, failure.worker_returncode = 999, 999
                    original_receipt = matrix.write_cleanup_receipt

                    def supervise(command, **options):
                        options['on_cleanup'](pid, code)
                        if failure is not None:
                            raise failure
                        return code

                    def receipt(path, worker, result):
                        if mutation == 'pid':
                            worker, result = (102, 0) if worker is None else (worker + 1, result)
                        elif mutation == 'code':
                            worker, result = (101, 0) if worker is None else (worker, result + 1)
                        original_receipt(path, worker, result)

                    with matrix.matrix_session(root) as state:
                        with patch.object(owner, 'supervise', side_effect=supervise), \
                             patch.object(matrix, 'run_runtime', side_effect=matrix.run_windows_runtime), \
                             patch.object(matrix, 'write_cleanup_receipt', side_effect=receipt):
                            if mutation is not None or failure is not None:
                                expected = matrix.MatrixRecoveryRequired if mutation is not None else type(failure)
                                with self.assertRaises(expected) as caught:
                                    matrix.run_matrix_runtime(state, 25, ['fixture'], cwd=root, env={}, timeout=1)
                                if mutation is None:
                                    self.assertIs(caught.exception, failure)
                            else:
                                self.assertEqual(matrix.run_matrix_runtime(
                                    state, 25, ['fixture'], cwd=root, env={}, timeout=1), code)
                        observed = matrix.matrix_state_record(state / 'observed.json')
                        self.assertEqual(observed['worker_observation'],
                                         {'worker_pid': pid, 'worker_returncode': code})
                        self.assertEqual((state / 'active.json').exists(), mutation is not None)
                    if mutation is not None:
                        with self.assertRaises(matrix.MatrixRecoveryRequired):
                            with matrix.matrix_session(root):
                                self.fail('terminal outcome lost the validated cleanup callback identity')

    def test_signal_after_persisted_intent_is_deferred_until_no_worker_proof(self):
        for signum in matrix.cancellation_signals():
            with self.subTest(signal=signum), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with matrix.matrix_session(root) as state:
                    begin = matrix.begin_matrix_attempt

                    def interrupted_begin(*args, **options):
                        record = begin(*args, **options)
                        signal.getsignal(signum)(signum, None)
                        return record

                    with patch.object(matrix, 'begin_matrix_attempt', side_effect=interrupted_begin), \
                         patch.object(matrix, 'require_supported_host') as preflight, \
                         patch.object(matrix.subprocess, 'Popen') as launch:
                        with self.assertRaisesRegex(InterruptedError, 'received signal'):
                            matrix.run_matrix_runtime(state, 25, ['unused'], cwd=root, env={}, timeout=1)
                    preflight.assert_not_called()
                    launch.assert_not_called()
                    self.assertFalse((state / 'active.json').exists())
                    receipts = list(state.glob('cleanup-*.json'))
                    self.assertEqual(len(receipts), 1)
                    proof = json.loads(receipts[0].read_text())
                    self.assertIsNone(proof['worker_pid'])
                    self.assertIsNone(proof['worker_returncode'])
                with matrix.matrix_session(root):
                    pass

    def test_intent_fsync_failure_prevents_admission_without_publishing_a_partial_fence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with matrix.matrix_session(root) as state:
                with patch.object(matrix.os, 'fsync', side_effect=OSError('synthetic persistence failure')), \
                     patch.object(matrix, 'run_runtime') as runtime:
                    with self.assertRaisesRegex(OSError, 'persistence failure'):
                        matrix.run_matrix_runtime(state, 25, ['unused'], cwd=root, env={}, timeout=1)
                runtime.assert_not_called()
                self.assertFalse((state / 'active.json').exists())
                self.assertEqual(list(state.glob('active.json.*.tmp')), [])
                self.assertEqual(list(state.glob('cleanup-*.json')), [])
            with matrix.matrix_session(root):
                pass

    def test_caught_required_phase_publication_failure_proves_no_worker_before_retry(self):
        for boundary in ('before-replace', 'after-replace', 'unknown-record', 'receipt-failure'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                publish, receipt = matrix.publish_matrix_state, matrix.write_cleanup_receipt
                failure = OSError('controlled required-phase publication failure')
                entered = []

                def phase(path, value, **options):
                    if path.name == 'active.json' and options.get('previous') is not None:
                        entered.append(dict(value))
                        if boundary == 'after-replace':
                            publish(path, value, **options)
                        elif boundary == 'unknown-record':
                            path.write_bytes(b'{')
                        raise failure
                    return publish(path, value, **options)

                def terminal(path, worker, code):
                    if boundary == 'receipt-failure':
                        raise OSError('controlled no-worker receipt failure')
                    return receipt(path, worker, code)

                with matrix.matrix_session(root) as state:
                    with patch.object(matrix, 'publish_matrix_state', side_effect=phase), \
                         patch.object(matrix, 'write_cleanup_receipt', side_effect=terminal), \
                         patch.object(matrix, 'run_runtime') as runtime:
                        expected = matrix.MatrixRecoveryRequired if boundary in (
                            'unknown-record', 'receipt-failure') else OSError
                        with self.assertRaises(expected) as caught:
                            matrix.run_matrix_runtime(state, 25, ['unused'], cwd=root, env={}, timeout=1)
                    runtime.assert_not_called()
                    self.assertEqual(len(entered), 1)
                    if boundary in ('unknown-record', 'receipt-failure'):
                        self.assertTrue((state / 'active.json').exists())
                        self.assertEqual(list(state.glob('cleanup-*.json')), [])
                    else:
                        self.assertIs(caught.exception, failure)
                        self.assertFalse((state / 'active.json').exists())
                        proof = matrix.matrix_state_record(next(state.glob('cleanup-*.json')))
                        self.assertIsNone(proof['worker_pid'])
                        self.assertIsNone(proof['worker_returncode'])
                        observed = matrix.matrix_state_record(state / 'observed.json')
                        self.assertEqual(observed['worker_observation'],
                                         {'worker_pid': None, 'worker_returncode': None})
                        self.assertEqual(observed['attempt']['observation_phase'],
                                         'required' if boundary == 'after-replace' else 'unentered')
                if boundary in ('unknown-record', 'receipt-failure'):
                    with self.assertRaises(matrix.MatrixRecoveryRequired):
                        with matrix.matrix_session(root):
                            self.fail('unverified no-worker outcome released the fence')
                else:
                    with matrix.matrix_session(root) as state:
                        record = matrix.begin_matrix_attempt(state, 25)
                        matrix.write_cleanup_receipt(state / record['receipt'], None, None)
                        matrix.reconcile_matrix_attempt(state)
                        self.assertFalse((state / 'active.json').exists())

    def test_cancelled_worker_receipt_requires_both_independent_observation_fields(self):
        cases = ({}, {'worker_pid': 101}, {'worker_returncode': 7},
                 {'worker_pid': 101, 'worker_returncode': 0},
                 {'worker_pid': 102, 'worker_returncode': 7},
                 {'worker_pid': 101, 'worker_returncode': 7})
        for observation in cases:
            with self.subTest(observation=observation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                cancellation = InterruptedError('cancelled before caller result parsing')

                def runtime(*arguments, **options):
                    options['worker_observation'].update(observation)
                    matrix.write_cleanup_receipt(options['completion_path'], 101, 7)
                    raise cancellation

                accepted = observation == {'worker_pid': 101, 'worker_returncode': 7}
                with matrix.matrix_session(root) as state:
                    with patch.object(matrix, 'run_runtime', side_effect=runtime):
                        with self.assertRaises(InterruptedError if accepted else matrix.MatrixRecoveryRequired) as caught:
                            matrix.run_matrix_runtime(state, 25, ['unused'], cwd=root, env={}, timeout=1)
                    self.assertEqual((state / 'active.json').exists(), not accepted)
                    observed = matrix.matrix_state_record(state / 'observed.json')
                    self.assertEqual(observed['worker_observation'], observation)
                    self.assertIsNone(observed['worker_result'])
                    if accepted:
                        self.assertIs(caught.exception, cancellation)
                if not accepted:
                    with self.assertRaises(matrix.MatrixRecoveryRequired):
                        with matrix.matrix_session(root):
                            self.fail('incomplete cancelled-worker identity was forgotten on retry')

    def test_caller_death_during_intent_publication_distinguishes_unadmitted_and_committed_state(self):
        driver = (
            'import sys, time\nfrom pathlib import Path\nfrom unittest.mock import patch\n'
            'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root, phase = Path(sys.argv[2]), sys.argv[3]\n'
            'dump, publish = m.json.dump, m.publish_without_replacement\n'
            'def stalled_dump(value, output, **options):\n'
            '    if phase == "partial":\n'
            '        output.write("{")\n        output.flush()\n        (root / "ready").touch()\n'
            '        time.sleep(60)\n'
            '    return dump(value, output, **options)\n'
            'def stalled_publish(source, destination):\n'
            '    publish(source, destination)\n'
            '    if phase == "committed":\n'
            '        (root / "ready").touch()\n        time.sleep(60)\n'
            'with m.matrix_session(root) as state:\n'
            '    with patch.object(m.json, "dump", side_effect=stalled_dump), '
            'patch.object(m, "publish_without_replacement", side_effect=stalled_publish):\n'
            '        m.run_matrix_runtime(state, 25, ["must-not-launch"], cwd=root, env={}, timeout=1)\n')
        for phase in ('partial', 'committed'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                first = subprocess.Popen(self.command(root, driver) + [phase], env=self.environment(),
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    self.wait_file(root / 'ready', first)
                    state = matrix.matrix_state_directory(root, create=False)
                    active = state / 'active.json'
                    self.assertEqual(active.exists(), phase == 'committed')
                    original = active.read_bytes() if active.exists() else None
                    if phase == 'partial':
                        temporary = list(state.glob('active.json.*.tmp'))
                        self.assertEqual(len(temporary), 1)
                        self.assertEqual(temporary[0].read_bytes(), b'{')
                    else:
                        self.assertEqual(matrix.matrix_state_record(active)['status'], 'running')
                        self.assertEqual(active.stat().st_nlink, 1)
                    first.kill()
                    first.communicate(timeout=15)
                    self.assertEqual(list(state.glob('cleanup-*.json')), [])
                    if phase == 'partial':
                        with matrix.matrix_session(root):
                            self.assertFalse(active.exists())
                    else:
                        # No surviving owner can prove that the committed
                        # intent never reached native launch. Do not invent
                        # an empty receipt from this test's outside knowledge.
                        with self.assertRaises(matrix.MatrixRecoveryRequired):
                            with matrix.matrix_session(root):
                                self.fail('committed intent without proof was silently discarded')
                        self.assertEqual(active.read_bytes(), original)
                finally:
                    self.stop(first, root)

    def test_proved_prelaunch_cancellation_clears_intent_and_preserves_cancellation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with matrix.matrix_session(root) as state:
                with patch.object(matrix, 'require_supported_host', side_effect=InterruptedError('before worker')), \
                     patch.object(matrix.subprocess, 'Popen') as launch:
                    with self.assertRaisesRegex(InterruptedError, 'before worker'):
                        matrix.run_matrix_runtime(state, 25, ['unused'], cwd=root, env={}, timeout=1)
                launch.assert_not_called()
                self.assertFalse((state / 'active.json').exists())
                receipts = list(state.glob('cleanup-*.json'))
                self.assertEqual(len(receipts), 1)
                self.assertIsNone(json.loads(receipts[0].read_text())['worker_pid'])
            with matrix.matrix_session(root):
                pass

    @unittest.skipIf(os.name == 'nt', 'ordinary symlink creation requires additional Windows privileges')
    def test_linked_state_components_are_rejected_without_reading_the_target(self):
        for component in ('state', 'matrix', 'lock', 'intent', 'receipt'):
            with self.subTest(component=component), tempfile.TemporaryDirectory() as temp:
                root, outside = Path(temp).resolve() / 'checkout', Path(temp).resolve() / 'outside'
                root.mkdir(); outside.mkdir()
                canary = outside / 'canary'
                canary.write_text('must remain unchanged')
                if component == 'state':
                    (root / '.local-validation').symlink_to(outside, target_is_directory=True)
                elif component == 'matrix':
                    (root / '.local-validation').mkdir()
                    (root / '.local-validation/mixin-matrix').symlink_to(outside, target_is_directory=True)
                else:
                    state = matrix.matrix_state_directory(root)
                    if component == 'receipt':
                        record = matrix.begin_matrix_attempt(state, 25)
                        target = state / record['receipt']
                        canary.unlink()
                        matrix.write_cleanup_receipt(canary, None, None)
                    elif component == 'intent':
                        record = matrix.begin_matrix_attempt(state, 25)
                        matrix.write_cleanup_receipt(state / record['receipt'], None, None)
                        target = state / 'active.json'
                        canary.write_text(json.dumps(record), encoding='ascii')
                        target.unlink()
                    else:
                        target = state / 'matrix.lock'
                    target.symlink_to(canary)
                retained = canary.read_bytes()
                with self.assertRaises(matrix.MatrixRecoveryRequired):
                    with matrix.matrix_session(root):
                        self.fail('linked matrix state was accepted')
                self.assertEqual(canary.read_bytes(), retained)
                self.assertEqual(sorted(path.name for path in outside.iterdir()), ['canary'])

    def test_real_worker_failure_continues_and_a_second_command_can_run(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.fixture(root, 'import os, sys\nfrom pathlib import Path\n'
                         'version = os.environ["MIXIN_RUNTIME_EXPECTED_MAJOR"]\n'
                         'with Path("executions").open("a") as out: out.write(version + "\\n")\n'
                         'sys.exit(7 if version == "21" else 0)\n', minimum=21)
            for _ in range(2):
                result = subprocess.run(self.command(root), env=self.environment(), capture_output=True,
                                        text=True, timeout=60)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('Mixin fixture runtimes failed: 21', result.stderr)
                self.assertFalse((root / '.local-validation/mixin-matrix/active.json').exists())
            self.assertEqual((root / 'executions').read_text().splitlines(), ['21', '25', '21', '25'])
            receipts = [path for path in (root / '.local-validation/mixin-matrix').glob('cleanup-*.json')
                        if not path.name.endswith('.process.json')]
            self.assertEqual(len(receipts), 4)
            self.assertEqual(sorted(json.loads(path.read_text())['worker_returncode'] for path in receipts),
                             [0, 0, 7, 7])

    def test_concurrent_real_matrix_commands_cannot_overlap(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.fixture(root, 'import os, time\nfrom pathlib import Path\n'
                         'with Path("executions").open("a") as out: out.write(str(os.getpid()) + "\\n")\n'
                         'Path("ready").touch()\ndeadline = time.monotonic() + 45\n'
                         'if os.environ.get("MATRIX_CONTROL_SECOND") != "1":\n'
                         '    while not Path("stop").exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
            first = subprocess.Popen(self.command(root), env=self.environment(), stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
            try:
                self.wait_file(root / 'ready', first)
                second = subprocess.run(self.command(root), env=dict(self.environment(), MATRIX_CONTROL_SECOND='1'), capture_output=True,
                                        text=True, timeout=30)
                self.assertEqual(second.returncode, 1, second.stdout + second.stderr)
                self.assertIn('holds the matrix lock', second.stderr)
                self.assertEqual(len((root / 'executions').read_text().splitlines()), 1)
                (root / 'stop').touch()
                stdout, stderr = first.communicate(timeout=30)
                self.assertEqual(first.returncode, 0, stdout + stderr)
                self.assertFalse((root / '.local-validation/mixin-matrix/active.json').exists())
            finally:
                self.stop(first, root)

    def test_forced_caller_death_around_intent_removal_requires_exact_proof(self):
        driver = (
            'import sys, time\nfrom pathlib import Path\n'
            'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root, phase = Path(sys.argv[2]), sys.argv[3]\n'
            'with m.matrix_session(root) as state:\n'
            '    record = m.begin_matrix_attempt(state, 25)\n'
            '    if phase != "no-proof":\n'
            '        def cancel(): raise InterruptedError("known prelaunch cancellation")\n'
            '        try: m.run_runtime(["unused"], cwd=root, env={}, timeout=1, check_cancellation=cancel, '
            'completion_path=state / record["receipt"])\n'
            '        except InterruptedError: pass\n'
            '    if phase == "after-removal": m.reconcile_matrix_attempt(state, expected=record)\n'
            '    (root / "ready").touch()\n    time.sleep(60)\n')
        for phase in ('no-proof', 'before-removal', 'after-removal'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.fixture(root, 'from pathlib import Path\nPath("launched").touch()\n')
                first = subprocess.Popen(self.command(root, driver) + [phase], env=self.environment(),
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    self.wait_file(root / 'ready', first)
                    active = root / '.local-validation/mixin-matrix/active.json'
                    self.assertEqual(active.exists(), phase != 'after-removal')
                    original = active.read_bytes() if active.exists() else None
                    first.kill()
                    first.communicate(timeout=15)
                    second = subprocess.run(self.command(root), env=self.environment(), capture_output=True,
                                            text=True, timeout=60)
                    self.assertEqual(second.returncode, int(phase == 'no-proof'), second.stdout + second.stderr)
                    self.assertEqual((root / 'launched').exists(), phase != 'no-proof')
                    if phase == 'no-proof':
                        self.assertEqual(active.read_bytes(), original)
                        self.assertIn('Matrix cleanup is unconfirmed', second.stderr)
                    else:
                        self.assertFalse(active.exists())
                finally:
                    self.stop(first, root)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux guardian owner-death cleanup')
    def test_sigkill_owner_preserves_cleanup_but_does_not_discard_lost_observations(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.fixture(root, 'import os, time\nfrom pathlib import Path\n'
                         'Path("worker.pid").write_text(str(os.getpid()))\n'
                         'Path("ready").touch()\ndeadline = time.monotonic() + 45\n'
                         'while not Path("stop").exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
            first = subprocess.Popen(self.command(root), env=self.environment(), stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
            handle = None
            try:
                self.wait_file(root / 'ready', first)
                worker = int((root / 'worker.pid').read_text())
                handle = os.pidfd_open(worker)
                state = root / '.local-validation/mixin-matrix'
                active = state / 'active.json'
                record = json.loads(active.read_text())
                receipt = state / record['receipt']
                process_proof = matrix.process_cleanup_path(receipt)
                self.assertFalse(receipt.exists())
                first.kill()
                first.communicate(timeout=15)
                deadline = time.monotonic() + 15
                while not process_proof.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(process_proof.is_file(), 'guardian did not publish its actual process cleanup proof')
                self.assertEqual(json.loads(process_proof.read_text())['worker_pid'], worker)
                self.assertEqual(json.loads(process_proof.read_text())['status'], 'processes-stopped-and-reaped')
                self.assertFalse(receipt.exists(), 'dead caller acquired resource cleanup proof')
                self.assertTrue(matrix.pipe_readable(handle, 0), 'original worker identity remained live')
                self.assertTrue(active.is_file(), 'dead caller unexpectedly removed its own intent')
                (root / 'tests/fabric_mixin_emission.py').write_text('pass\n', encoding='ascii')
                second = subprocess.run(self.command(root), env=self.environment(), capture_output=True,
                                        text=True, timeout=60)
                self.assertEqual(second.returncode, 1, second.stdout + second.stderr)
                self.assertIn('Matrix cleanup is unconfirmed', second.stderr)
                self.assertEqual(json.loads(active.read_text()), record)
                self.assertEqual(json.loads(process_proof.read_text())['worker_pid'], worker)
                self.assertFalse(receipt.exists())
            finally:
                self.stop(first, root)
                if handle is not None:
                    os.close(handle)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux trampoline launch outcome')
    def test_real_trampoline_launch_failure_stops_the_matrix_but_allows_a_later_command(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.fixture(root, 'pass\n', minimum=21)
            original = matrix.run_runtime
            calls = []
            def runtime(command, **options):
                calls.append(options['env']['MIXIN_RUNTIME_EXPECTED_MAJOR'])
                options['cwd'] = root / 'missing-worker-directory'
                return original(command, **options)
            diagnostics = io.StringIO()
            with patch.object(matrix, 'ROOT', root), patch.object(matrix, 'runtime_home', return_value=str(root)), \
                 patch.object(matrix, 'resolve_compiler', return_value='unused-test-compiler'), \
                 patch.object(matrix, 'run_runtime', side_effect=runtime), \
                 redirect_stdout(io.StringIO()), redirect_stderr(diagnostics):
                self.assertEqual(matrix.main(), 1)
            self.assertEqual(calls, ['21'])
            self.assertIn('worker trampoline could not launch', diagnostics.getvalue())
            self.assertNotIn('Mixin fixture runtimes failed:', diagnostics.getvalue())
            state = root / '.local-validation/mixin-matrix'
            self.assertFalse((state / 'active.json').exists())
            self.assertEqual(len([path for path in state.glob('cleanup-*.json')
                                  if not path.name.endswith('.process.json')]), 1)
            following = subprocess.run(self.command(root), env=self.environment(), capture_output=True,
                                       text=True, timeout=60)
            self.assertEqual(following.returncode, 0, following.stdout + following.stderr)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux receipt publication crash boundary')
    def test_guardian_death_after_receipt_commit_can_reconcile_the_exact_stopped_worker(self):
        for retain_marker in (False, True):
            with self.subTest(retain_marker=retain_marker), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.fixture(root, 'raise SystemExit(0)\n')
                helper = self.guardian_crash_helper(root)
                original_backend, original_unlink = matrix.run_posix_runtime, Path.unlink
                original_popen = matrix.subprocess.Popen
                errors, guardians = [], []

                def backend(*arguments, **options):
                    try:
                        return original_backend(*arguments, **options)
                    except BaseException as error:
                        errors.append(error)
                        raise

                def popen(command, **options):
                    process = original_popen(command, **options)
                    if '--posix-guardian' in command:
                        guardians.append(process)
                    return process

                def unlink(path, *arguments, **options):
                    if retain_marker and path == root / '.local-validation/mixin-matrix/active.json':
                        raise OSError('synthetic interruption before marker removal')
                    return original_unlink(path, *arguments, **options)

                diagnostics = io.StringIO()
                with patch.object(matrix, 'ROOT', root), patch.object(matrix, 'runtime_home', return_value=str(root)), \
                     patch.object(matrix, 'resolve_compiler', return_value='unused-test-compiler'), \
                     patch.object(matrix, '__file__', str(helper)), \
                     patch.object(matrix, 'run_posix_runtime', side_effect=backend), \
                     patch.object(matrix.subprocess, 'Popen', side_effect=popen), \
                     patch.object(Path, 'unlink', unlink), \
                     redirect_stdout(io.StringIO()), redirect_stderr(diagnostics):
                    self.assertEqual(matrix.main(), 1)
                self.assertEqual(len(errors), 1)
                self.assertIn('without a complete cleanup acknowledgement', str(errors[0]))
                self.assertEqual(len(guardians), 1)
                self.assertEqual(guardians[0].returncode, 67)
                state = root / '.local-validation/mixin-matrix'
                receipts = [path for path in state.glob('cleanup-*.json')
                            if not path.name.endswith('.process.json')]
                self.assertEqual(len(receipts), 1)
                receipt = receipts[0]
                proof = matrix.matrix_state_record(receipt)
                self.assertEqual(proof['worker_returncode'], 0)
                self.assertEqual(receipt.stat().st_nlink, 1)
                self.assertEqual(list(state.glob('cleanup-*.tmp')), [])
                self.assertFalse((Path('/proc') / str(proof['worker_pid'])).exists())
                active = state / 'active.json'
                self.assertEqual(active.exists(), retain_marker)
                if retain_marker:
                    self.assertEqual(matrix.matrix_state_record(active)['receipt'], receipt.name)
                else:
                    self.assertIn('without a complete cleanup acknowledgement', diagnostics.getvalue())
                following = subprocess.run(self.command(root), env=self.environment(), capture_output=True,
                                           text=True, timeout=60)
                self.assertEqual(following.returncode, 0, following.stdout + following.stderr)
                self.assertFalse(active.exists())
                self.assertEqual(receipt.stat().st_nlink, 1)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux surviving guardian custody after cleanup deadline')
    def test_cleanup_deadline_retains_live_descendants_after_bounded_caller_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            child = ('import os, time\nfrom pathlib import Path\n'
                     'Path("child.pid").write_text(str(os.getpid()))\nPath("child.ready").touch()\n'
                     'deadline = time.monotonic() + 45\n'
                     'while not Path("stop").exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
            self.fixture(root, 'import os, subprocess, sys, time\nfrom pathlib import Path\n'
                         'Path("worker.pid").write_text(str(os.getpid()))\n'
                         f'subprocess.Popen([sys.executable, "-I", "-S", "-c", {child!r}], '
                         'start_new_session=True, close_fds=True, '
                         'stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n'
                         'deadline = time.monotonic() + 10\n'
                         'while not Path("child.ready").exists():\n'
                         '    if time.monotonic() >= deadline: raise RuntimeError("child did not start")\n'
                         '    time.sleep(0.02)\nprint("worker-capture", flush=True)\nraise SystemExit(7)\n')
            helper = root / 'cleanup-deadline-control.py'
            source = Path(matrix.__file__).read_text(encoding='utf-8')
            hook = (
                f'control_root = Path({str(root)!r})\n'
                'original_cleanup, original_kill = stop_owned_children, os.kill\n'
                'cleanup_calls, control_start = 0, time.monotonic()\n'
                'def traced_kill(pid, signum):\n'
                '    with (control_root / "signalled-pids").open("a") as output:\n'
                '        output.write(str(pid) + "\\n")\n'
                '    return original_kill(pid, signum)\n'
                'os.kill = traced_kill\n'
                'def stop_owned_children(timeout=30, worker_pid=None, *, reaped=None):\n'
                '    global cleanup_calls\n    cleanup_calls += 1\n'
                '    assert reaped is not None\n'
                '    if cleanup_calls == 1:\n'
                '        pid, status = os.waitpid(worker_pid, 0)\n'
                '        assert pid == worker_pid\n'
                '        reaped[pid] = os.waitstatus_to_exitcode(status)\n'
                '    assert reaped[worker_pid] == 7\n'
                '    if cleanup_calls >= 2: (control_root / "cleanup-retried").touch()\n'
                '    if not (control_root / "release-cleanup").exists() and time.monotonic() - control_start < 15:\n'
                '        raise RuntimeError("synthetic cleanup deadline with a retained live descendant")\n'
                '    return original_cleanup(timeout, worker_pid, reaped=reaped)\n\n')
            helper.write_text(source.replace("if __name__ == '__main__':", hook + "if __name__ == '__main__':"),
                              encoding='utf-8')
            original_popen, original_wait = matrix.subprocess.Popen, matrix.wait_for_guardian
            guardians, wait_calls, handles = [], [], []
            state = root / '.local-validation/mixin-matrix'

            def popen(command, **options):
                if '--posix-guardian' in command:
                    options = dict(options, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                process = original_popen(command, **options)
                if '--posix-guardian' in command:
                    real_wait = process.wait

                    def bounded_wait(timeout=None):
                        wait_calls.append(timeout)
                        return real_wait(timeout=0.05 if timeout == 35 else timeout)

                    process.wait = bounded_wait
                    guardians.append((process, real_wait))
                return process

            def wait(process, stream, observation, timeout, check_cancellation, *, completion=False):
                if completion:
                    self.assertEqual(timeout, 35, 'production cleanup wait was changed by the control')
                    self.wait_file(root / 'cleanup-retried', process, timeout=5)
                    handles.extend((os.pidfd_open(process.pid),
                                    os.pidfd_open(int((root / 'child.pid').read_text()))))
                    self.assertTrue(all(not matrix.pipe_readable(handle, 0) for handle in handles))
                    self.assertEqual(list(state.glob('cleanup-*.json')), [])
                    # Shorten only this disposable caller's waits. The real
                    # guardian keeps ownership across repeated injected
                    # cleanup deadlines until this test permits cleanup.
                    timeout = 0.05
                return original_wait(process, stream, observation, timeout, check_cancellation,
                                     completion=completion)

            diagnostics = io.StringIO()
            try:
                with patch.object(matrix, 'ROOT', root), patch.object(matrix, 'runtime_home', return_value=str(root)), \
                     patch.object(matrix, 'resolve_compiler', return_value='unused-test-compiler'), \
                     patch.object(matrix, '__file__', str(helper)), \
                     patch.object(matrix.subprocess, 'Popen', side_effect=popen), \
                     patch.object(matrix, 'wait_for_guardian', side_effect=wait), \
                     redirect_stdout(io.StringIO()), redirect_stderr(diagnostics):
                    self.assertEqual(matrix.main(), 1)
                self.assertEqual(len(guardians), 1)
                self.assertEqual(wait_calls, [35])
                self.assertEqual(len(handles), 2)
                self.assertTrue(all(not matrix.pipe_readable(handle, 0) for handle in handles),
                                'bounded caller failure abandoned the guardian or its live descendant')
                captured = []
                for stream in (guardians[0][0].stdout, guardians[0][0].stderr):
                    chunks = []
                    deadline = time.monotonic() + 2
                    while True:
                        self.assertTrue(matrix.pipe_readable(stream.fileno(), max(0, deadline - time.monotonic())),
                                        'a retained guardian kept the caller capture pipe open')
                        chunk = os.read(stream.fileno(), 65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    captured.append(b''.join(chunks))
                self.assertEqual(captured, [b'worker-capture\n', b''])
                self.assertIn('Matrix cleanup is unconfirmed', diagnostics.getvalue())
                active = state / 'active.json'
                record = matrix.matrix_state_record(active)
                receipt = state / record['receipt']
                self.assertFalse(receipt.exists())
                observed = matrix.matrix_state_record(state / 'observed.json')['worker_observation']
                worker = int((root / 'worker.pid').read_text())
                self.assertEqual(observed, {'worker_pid': worker, 'worker_returncode': 7})
                (root / 'release-cleanup').touch()
                self.assertEqual(guardians[0][1](timeout=10), 1,
                                 'a cleanup deadline was forgotten after eventual successful cleanup')
                self.assertTrue(all(matrix.pipe_readable(handle, 0) for handle in handles))
                proof = matrix.matrix_state_record(matrix.process_cleanup_path(receipt))
                self.assertEqual((proof['worker_pid'], proof['worker_returncode']), (worker, 7))
                self.assertEqual(proof['status'], 'processes-stopped-and-reaped')
                self.assertFalse(receipt.exists(), 'a late guardian proof cannot retire caller-owned uncertainty')
                signalled = [int(value) for value in (root / 'signalled-pids').read_text().splitlines()]
                self.assertNotIn(worker, signalled, 'a reaped worker PID became an unbound signal target on retry')
                self.assertIn(int((root / 'child.pid').read_text()), signalled)
                before = active.read_bytes()
                with self.assertRaises(matrix.MatrixRecoveryRequired):
                    with matrix.matrix_session(root):
                        self.fail('late process-only proof discharged the original caller fence')
                self.assertEqual(active.read_bytes(), before)
            finally:
                (root / 'release-cleanup').touch()
                (root / 'stop').touch()
                for process, real_wait in guardians:
                    real_wait(timeout=15)
                    process.stdout.close()
                    process.stderr.close()
                for handle in handles:
                    os.close(handle)

    def guardian_crash_helper(self, root, mutation=None):
        helper = root / 'receipt-commit-crash.py'
        source = Path(matrix.__file__).read_text(encoding='utf-8')
        hook = ('publish = publish_without_replacement\n'
                'def publish_without_replacement(source, destination):\n'
                '    publish(source, destination)\n'
                '    if Path(destination).name.startswith("cleanup-"):\n'
                '        record = json.loads(Path(destination).read_text())\n'
                f'        mutation = {mutation!r}\n'
                '        if mutation == "pid": record["worker_pid"] += 1\n'
                '        if mutation == "code": record["worker_returncode"] = 0\n'
                '        if mutation is not None: Path(destination).write_text(json.dumps(record))\n'
                '        os._exit(67)\n\n')
        helper.write_text(source.replace("if __name__ == '__main__':", hook + "if __name__ == '__main__':"),
                          encoding='utf-8')
        return helper

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux observed guardian protocol before fatal loss')
    def test_guardian_loss_preserves_observed_pid_and_code_as_sticky_receipt_constraints(self):
        for mutation in ('pid', 'code'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                self.fixture(root, 'raise SystemExit(7)\n')
                helper = self.guardian_crash_helper(root, mutation)
                diagnostics = io.StringIO()
                with patch.object(matrix, 'ROOT', root), patch.object(matrix, 'runtime_home', return_value=str(root)), \
                     patch.object(matrix, 'resolve_compiler', return_value='unused-test-compiler'), \
                     patch.object(matrix, '__file__', str(helper)), redirect_stdout(io.StringIO()), \
                     redirect_stderr(diagnostics):
                    self.assertEqual(matrix.main(), 1)
                self.assertIn('Matrix cleanup is unconfirmed', diagnostics.getvalue())
                state = matrix.matrix_state_directory(root, create=False)
                observed = matrix.matrix_state_record(state / 'observed.json')
                actual = observed['worker_observation']
                self.assertEqual(actual['worker_returncode'], 7)
                self.assertGreater(actual['worker_pid'], 0)
                final_receipt = state / observed['attempt']['receipt']
                receipt = matrix.matrix_state_record(matrix.process_cleanup_path(final_receipt))
                self.assertFalse(final_receipt.exists(), 'contradictory process proof became a caller receipt')
                self.assertEqual(receipt['worker_pid'], actual['worker_pid'] + int(mutation == 'pid'))
                self.assertEqual(receipt['worker_returncode'], 0 if mutation == 'code' else 7)
                active = (state / 'active.json').read_bytes()
                with self.assertRaises(matrix.MatrixRecoveryRequired):
                    with matrix.matrix_session(root):
                        self.fail('lost acknowledgement discarded already observed worker evidence')
                self.assertEqual((state / 'active.json').read_bytes(), active)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux pre-exec termination and exact exit 127')
    def test_ambiguous_signal_stops_the_matrix_while_actual_exit_127_keeps_later_runtimes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.fixture(root, 'import os\nfrom pathlib import Path\n'
                         'version = os.environ["MIXIN_RUNTIME_EXPECTED_MAJOR"]\n'
                         'Path("started-" + version).touch()\n'
                         'raise SystemExit(127 if version == "21" else 0)\n', minimum=21)
            helper = root / 'signal-before-exec.py'
            source = Path(matrix.__file__).read_text(encoding='utf-8')
            hook = ('POSIX_CHILD = POSIX_CHILD.replace("    with os.fdopen", '
                    '"    os.kill(os.getpid(), signal.SIGKILL)\\n    with os.fdopen", 1)\n\n')
            helper.write_text(source.replace("if __name__ == '__main__':", hook + "if __name__ == '__main__':"),
                              encoding='utf-8')
            original = matrix.run_runtime
            calls = []

            def runtime(command, **options):
                calls.append(options['env']['MIXIN_RUNTIME_EXPECTED_MAJOR'])
                return original(command, **options)

            with patch.object(matrix, 'ROOT', root), patch.object(matrix, 'runtime_home', return_value=str(root)), \
                 patch.object(matrix, 'resolve_compiler', return_value='unused-test-compiler'), \
                 patch.object(matrix, 'run_runtime', side_effect=runtime), \
                 patch.object(matrix, '__file__', str(helper)), redirect_stdout(io.StringIO()), \
                 redirect_stderr(io.StringIO()):
                self.assertEqual(matrix.main(), 1)
            self.assertEqual(calls, ['21'])
            self.assertEqual(list(root.glob('started-*')), [])
            following = subprocess.run(self.command(root), env=self.environment(), capture_output=True,
                                       text=True, timeout=60)
            self.assertEqual(following.returncode, 1, following.stdout + following.stderr)
            self.assertEqual(sorted(path.name for path in root.glob('started-*')), ['started-21', 'started-25'])
            self.assertIn('Mixin fixture runtimes failed: 21', following.stderr)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux guardian loss with an external test subreaper')
    def test_guardian_death_keeps_fence_even_after_external_owner_reaps_the_worker(self):
        # The disposable outer test process becomes a subreaper solely to clean
        # up this deliberate guardian-loss fault. That external cleanup cannot
        # manufacture the missing matrix receipt or silently release its fence.
        driver = (
            'import json, os, sys, time\nfrom pathlib import Path\nfrom unittest.mock import patch\n'
            'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root = Path(sys.argv[2])\nm.subreaper_configuration(True)\n'
            'original_popen, original_runtime = m.subprocess.Popen, m.run_runtime\n'
            'guardians, entered, killed = [], [], []\n'
            'def popen(*args, **options):\n'
            '    process = original_popen(*args, **options)\n'
            '    if "--posix-guardian" in args[0]: guardians.append(process)\n'
            '    return process\n'
            'def checkpoint():\n'
            '    if (root / "ready").exists() and not killed:\n'
            '        assert len(guardians) == 1\n'
            '        guardians[0].kill()\n        killed.append(True)\n'
            'def runtime(command, **options):\n'
            '    entered.append(True)\n    options["check_cancellation"] = checkpoint\n'
            '    return original_runtime(command, **options)\n'
            'with patch.object(m, "ROOT", root), patch.object(m, "runtime_home", return_value=str(root)), '
            'patch.object(m, "resolve_compiler", return_value="unused-test-compiler"), '
            'patch.object(m.subprocess, "Popen", side_effect=popen), '
            'patch.object(m, "run_runtime", side_effect=runtime):\n'
            '    try:\n        result = m.main()\n'
            '    finally:\n        (root / "stop").touch()\n'
            '    worker = int((root / "worker.pid").read_text())\n'
            '    deadline = time.monotonic() + 15\n    reaped = (0, 0)\n'
            '    while reaped[0] == 0 and time.monotonic() < deadline:\n'
            '        reaped = os.waitpid(worker, os.WNOHANG)\n        time.sleep(0.02)\n'
            '    assert reaped[0] == worker\n'
            '    following = m.main()\n'
            '    state = root / ".local-validation/mixin-matrix"\n'
            '    observation = {"result": result, "following": following, "entered": len(entered), '
            '"guardian_killed": killed == [True], "external_reaped": reaped[0] == worker, '
            '"fence": (state / "active.json").is_file(), "receipts": len(list(state.glob("cleanup-*.json")))}\n'
            '    (root / "guardian-loss.json").write_text(json.dumps(observation))\n')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.fixture(root, 'import os, time\nfrom pathlib import Path\n'
                         'Path("worker.pid").write_text(str(os.getpid()))\n'
                         'Path("ready").touch()\ndeadline = time.monotonic() + 30\n'
                         'while not Path("stop").exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
            result = subprocess.run(self.command(root, driver), env=self.environment(), capture_output=True,
                                    text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(json.loads((root / 'guardian-loss.json').read_text()),
                             {'result': 1, 'following': 1, 'entered': 1, 'guardian_killed': True,
                              'external_reaped': True, 'fence': True, 'receipts': 0})


class MixinRuntimeMatrixTests(unittest.TestCase):
    def test_process_disappearance_during_status_lookup_is_not_a_failure(self):
        with patch.object(os, 'kill'), patch.object(Path, 'is_file', return_value=True), \
             patch.object(Path, 'read_text', side_effect=ProcessLookupError('gone')):
            self.assertFalse(posix_child_running(123))
        with patch.object(os, 'kill'), patch.object(Path, 'is_file', side_effect=ProcessLookupError('gone')):
            self.assertFalse(posix_child_running(123))
        with patch.object(os, 'kill'), patch.object(Path, 'is_file', return_value=True), \
             patch.object(Path, 'read_text', return_value='123 (java) S 1'):
            self.assertTrue(posix_child_running(123))

    def test_windows_status_errors_do_not_count_as_stopped_children(self):
        import ctypes
        from unittest.mock import Mock
        kernel = Mock()
        kernel.CloseHandle.return_value = 1
        with patch.object(ctypes, 'WinDLL', return_value=kernel, create=True), \
             patch.object(ctypes, 'WinError', side_effect=lambda code: OSError(code, 'fixture'), create=True), \
             patch.object(ctypes, 'get_last_error', return_value=5, create=True) as error:
            kernel.OpenProcess.return_value = None
            with self.assertRaises(OSError):
                windows_child_running(123)
            error.return_value = 87
            self.assertFalse(windows_child_running(123))
            kernel.OpenProcess.return_value = 456
            for status, expected in ((0, False), (0x102, True)):
                kernel.WaitForSingleObject.return_value = status
                self.assertEqual(windows_child_running(123), expected)
            for status in (0xffffffff, 0x80):
                kernel.WaitForSingleObject.return_value = status
                with self.assertRaises(OSError):
                    windows_child_running(123)

    def test_retained_windows_handle_does_not_observe_a_reused_pid(self):
        import ctypes
        from unittest.mock import Mock
        kernel = Mock()
        kernel.OpenProcess.side_effect = [111, 222]
        kernel.WaitForSingleObject.side_effect = [0x102, 0, 0x102]
        kernel.CloseHandle.return_value = 1
        with patch.object(ctypes, 'WinDLL', return_value=kernel, create=True):
            with WindowsProcessHandle(123) as original:
                self.assertTrue(original.running())
                self.assertFalse(original.running())
                self.assertTrue(windows_child_running(123))
        self.assertEqual([call.args[0] for call in kernel.WaitForSingleObject.call_args_list],
                         [111, 111, 222])

    def test_windows_runtime_delegates_one_scope_and_requires_native_cleanup_acknowledgement(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        environment = {'PATH': 'fixture'}
        checkpoint = Mock()
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp) / 'completion.json'
            def supervised(command, **kwargs):
                self.assertFalse(receipt.exists(), 'receipt preceded native cleanup proof')
                self.assertEqual(command, ['fixture', 'argument'])
                self.assertEqual(kwargs['cwd'], temp)
                self.assertIs(kwargs['env'], environment)
                self.assertEqual(kwargs['timeout'], 17)
                self.assertIs(kwargs['check_cancellation'], checkpoint)
                kwargs['on_cleanup'](123, 7)
                return 7
            owner = SimpleNamespace(supervise=Mock(side_effect=supervised))
            with patch.dict(sys.modules, {'windows_process_owner': owner}), \
                 patch.object(matrix.subprocess, 'Popen') as start, \
                 patch.object(matrix.subprocess, 'run') as shell:
                result = matrix.run_windows_runtime(['fixture', 'argument'], cwd=temp, env=environment,
                                                    timeout=17, check_cancellation=checkpoint,
                                                    completion_path=receipt)
            self.assertEqual(result, 7)
            self.assertEqual(json.loads(receipt.read_text())['worker_pid'], 123)
            self.assertEqual(json.loads(receipt.read_text())['worker_returncode'], 7)
            owner.supervise.assert_called_once()
            start.assert_not_called()
            shell.assert_not_called()

    def test_windows_runtime_preserves_proven_cleanup_before_pending_cancellation_or_timeout(self):
        from types import SimpleNamespace
        for failure in (InterruptedError('cancelled'), subprocess.TimeoutExpired(['fixture'], 1)):
            with self.subTest(failure=type(failure).__name__), tempfile.TemporaryDirectory() as temp:
                receipt = Path(temp) / 'completion.json'
                def supervised(command, **kwargs):
                    self.assertFalse(receipt.exists())
                    kwargs['on_cleanup'](456, 1)
                    raise failure
                with patch.dict(sys.modules, {'windows_process_owner': SimpleNamespace(supervise=supervised)}):
                    with self.assertRaises(type(failure)):
                        matrix.run_windows_runtime(['fixture'], cwd=temp, env={}, timeout=1,
                                                   completion_path=receipt)
                completion = json.loads(receipt.read_text())
                self.assertEqual(completion['status'], 'stopped-and-reaped')
                self.assertEqual(completion['worker_pid'], 456)

    def test_windows_runtime_cannot_publish_without_owner_acknowledgement(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        for failure in (OSError('registration refused'), RuntimeError('owner connection closed'),
                        RuntimeError('native process exit proof did not complete')):
            with self.subTest(failure=str(failure)), tempfile.TemporaryDirectory() as temp:
                receipt = Path(temp) / 'completion.json'
                owner = SimpleNamespace(supervise=Mock(side_effect=failure))
                with patch.dict(sys.modules, {'windows_process_owner': owner}):
                    with self.assertRaisesRegex(type(failure), str(failure)):
                        matrix.run_windows_runtime(['fixture'], cwd=temp, env={}, timeout=1,
                                                   completion_path=receipt)
                self.assertFalse(receipt.exists(), 'ambiguous ownership published a receipt')

    def test_windows_runtime_propagates_cleanup_receipt_failure(self):
        from types import SimpleNamespace
        def supervised(command, **kwargs):
            kwargs['on_cleanup'](123, 0)
            return 0
        with patch.dict(sys.modules, {'windows_process_owner': SimpleNamespace(supervise=supervised)}), \
             patch.object(matrix, 'write_cleanup_receipt', side_effect=OSError('receipt denied')):
            with self.assertRaisesRegex(OSError, 'receipt denied'):
                matrix.run_windows_runtime(['fixture'], cwd='.', env={}, timeout=1)

    @unittest.skipIf(os.name == 'nt', 'POSIX process groups and SIGTERM')
    def test_posix_cleanup_after_leader_exit_and_matrix_sigterm(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture = root / 'tests/fabric_mixin_emission.py'
            fixture.parent.mkdir()
            metadata = root / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text(json.dumps({'depends': {'java': '>=25'}}))
            java = root / 'jdk/bin/java'
            java.parent.mkdir(parents=True)
            java.touch(); java.chmod(0o755)
            compiler = java.with_name('javac')
            compiler.touch(); compiler.chmod(0o755)
            runner = root / 'scripts/run_mixin_fixture_matrix.py'
            runner.parent.mkdir()
            runner.write_bytes((ROOT / 'scripts/run_mixin_fixture_matrix.py').read_bytes())
            shutil.copy2(ROOT / 'scripts/local_build_inputs.py', runner.with_name('local_build_inputs.py'))
            pidfile, stop = root / 'child.pid', root / 'stop'
            child = ('from pathlib import Path; import time\n'
                     f'stop = Path({str(stop)!r})\n'
                     'deadline = time.monotonic() + 30\n'
                     'while not stop.exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
            start_child = ('import pathlib, subprocess, sys, time\n'
                           f'stop = pathlib.Path({str(stop)!r})\n'
                           f'child = subprocess.Popen([sys.executable, "-c", {child!r}])\n'
                           f'pathlib.Path({str(pidfile)!r}).write_text(str(child.pid))\n')
            fixture.write_text(start_child)
            try:
                self.assertEqual(matrix.run_runtime([sys.executable, str(fixture)], cwd=root,
                                                    env=os.environ.copy(), timeout=10), 0)
                pid = int(pidfile.read_text())
                deadline = time.monotonic() + 10
                while posix_child_running(pid) and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertFalse(posix_child_running(pid), 'leader exit left its child running')
            finally:
                # Independent cooperative teardown applies even when production
                # group cleanup is broken; it runs after the liveness assertion.
                stop.touch()
                if pidfile.is_file() and pidfile.read_text().strip().isdigit():
                    pid = int(pidfile.read_text())
                    deadline = time.monotonic() + 5
                    while posix_child_running(pid) and time.monotonic() < deadline:
                        time.sleep(0.02)
            stop.unlink()
            pidfile.unlink()
            fixture.write_text(start_child + 'deadline = time.monotonic() + 30\n'
                     'while not stop.exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
            env = os.environ.copy()
            env['MIXIN_JAVA_25_HOME'] = str(java.parents[1])
            env['JAVA_HOME'] = str(java.parents[1])
            process = subprocess.Popen([sys.executable, str(runner)], cwd=root, env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                       start_new_session=True)
            try:
                deadline = time.monotonic() + 30
                while not pidfile.is_file() or not pidfile.read_text().strip().isdigit():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        self.fail('matrix fixture did not start before SIGTERM test')
                    time.sleep(0.05)
                pid = int(pidfile.read_text())
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 1, stdout + stderr)
                self.assertIn('Mixin fixture matrix failed: Mixin fixture matrix received signal', stderr)
                self.assertNotIn('Traceback', stderr)
                deadline = time.monotonic() + 10
                while posix_child_running(pid) and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertFalse(posix_child_running(pid), 'SIGTERM left its child running')
            finally:
                # The stop path is known before either PID file is written.
                # It also closes descendant-held pipes before diagnostic drain.
                stop.touch()
                if process.poll() is None:
                    process.kill()
                try:
                    process.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    # Preserve the original assertion/timeout instead of masking it.
                    for stream in (process.stdout, process.stderr):
                        if stream is not None:
                            stream.close()

    def test_relative_compiler_path_is_bound_before_child_working_directory_change(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp).resolve()
            root, caller = parent / 'checkout', parent / 'caller'
            (root / 'tests').mkdir(parents=True)
            caller.mkdir()
            metadata = root / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text(json.dumps({'depends': {'java': '>=25'}}))
            compiler = caller / 'relative-tools' / ('javac.exe' if os.name == 'nt' else 'javac')
            compiler.parent.mkdir()
            compiler.touch(); compiler.chmod(0o755)
            java = parent / 'jdk/bin' / ('java.exe' if os.name == 'nt' else 'java')
            java.parent.mkdir(parents=True)
            java.touch(); java.chmod(0o755)
            shutil.copy2(ROOT / 'tests/java_toolchain.py', root / 'tests/java_toolchain.py')
            (root / 'tests/fabric_mixin_emission.py').write_text(
                'import json, os\nfrom pathlib import Path\nimport java_toolchain\n'
                'Path("selection.json").write_text(json.dumps({"compiler": java_toolchain.which("javac"), '
                '"path": os.environ["PATH"]}))\n')
            environment = dict(os.environ, JAVA_HOME='', MIXIN_JAVA_25_HOME=str(java.parents[1]),
                               PATH=os.pathsep.join(('relative-tools', '', str(parent))), PATHEXT='.EXE')
            original = Path.cwd()
            try:
                os.chdir(caller)
                with patch.object(matrix, 'ROOT', root), patch.dict(os.environ, environment, clear=True):
                    self.assertEqual(matrix.main(), 0)
            finally:
                os.chdir(original)
            selected = json.loads((root / 'selection.json').read_text())
            self.assertTrue(Path(selected['compiler']).is_absolute())
            # Windows PATHEXT may retain .EXE case. Prove the selected file
            # identity without imposing a case-sensitive spelling contract.
            self.assertTrue(Path(selected['compiler']).samefile(compiler))
            self.assertEqual(selected['path'].split(os.pathsep),
                             [str(compiler.parent), str(caller), str(parent)])

    @unittest.skipIf(os.name == 'nt', 'POSIX directory names may contain the PATH separator')
    def test_compiler_pin_survives_a_path_separator_in_the_caller_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp).resolve()
            caller = parent / 'caller:port'
            root = parent / 'checkout'
            (caller / 'tools').mkdir(parents=True)
            (root / 'tests').mkdir(parents=True)
            metadata = root / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text(json.dumps({'depends': {'java': '>=25'}}))
            compiler = caller / 'tools/javac'
            compiler.touch(); compiler.chmod(0o755)
            java = parent / 'runtime/bin/java'
            java.parent.mkdir(parents=True)
            java.touch(); java.chmod(0o755)
            shutil.copy2(ROOT / 'tests/java_toolchain.py', root / 'tests/java_toolchain.py')
            (root / 'tests/fabric_mixin_emission.py').write_text(
                'import json, os\nfrom pathlib import Path\nimport java_toolchain\n'
                'Path("selected.json").write_text(json.dumps({"compiler":java_toolchain.which("javac"), '
                '"pin":os.environ.get("MIXIN_FIXTURE_JAVAC")}))\n')
            environment = dict(os.environ, JAVA_HOME='', PATH='tools:/usr/bin', MIXIN_JAVA_25_HOME=str(java.parents[1]))
            original = Path.cwd()
            try:
                os.chdir(caller)
                with patch.object(matrix, 'ROOT', root), patch.dict(os.environ, environment, clear=True):
                    self.assertEqual(matrix.main(), 0)
            finally:
                os.chdir(original)
            selected = json.loads((root / 'selected.json').read_text())
            self.assertEqual(selected['compiler'], str(compiler))
            self.assertEqual(selected['pin'], str(compiler))

    def test_empty_path_does_not_select_a_compiler_from_the_current_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            compiler = root / ('javac.exe' if os.name == 'nt' else 'javac')
            compiler.touch(); compiler.chmod(0o755)
            original = Path.cwd()
            try:
                os.chdir(root)
                with patch.dict(os.environ, {'JAVA_HOME': '', 'PATH': '', 'PATHEXT': '.EXE'}, clear=True):
                    with self.assertRaisesRegex(FileNotFoundError, 'javac is unavailable'):
                        matrix.resolve_compiler()
            finally:
                os.chdir(original)

    def test_fixture_compiler_pin_is_an_explicit_executable_filename(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            selected = root / ('javac.exe' if os.name == 'nt' else 'javac')
            selected.touch(); selected.chmod(0o755)
            with patch.dict(os.environ, {'MIXIN_FIXTURE_JAVAC': str(selected), 'PATH': '', 'JAVA_HOME': ''}, clear=True):
                self.assertEqual(java_toolchain.which('javac'), str(selected))
            for bad in ('relative/javac', str(root / 'missing')):
                with self.subTest(path=bad), patch.dict(os.environ, {'MIXIN_FIXTURE_JAVAC': bad}, clear=True):
                    with self.assertRaises(FileNotFoundError):
                        java_toolchain.which('javac')

    def require_ci_fixture_steps(self, workflow):
        from workflow_contract import parse_workflow, require_two_platform_build
        try:
            parsed = parse_workflow(workflow)
            build = parsed['jobs']['build']
            require_two_platform_build(build)
        except (ValueError, KeyError, TypeError) as exc:
            self.fail('unsupported CI workflow: ' + str(exc))
        self.assertNotIn('if', build, 'the build matrix must be required')
        self.assertNotIn('continue-on-error', build, 'the build matrix must fail on a gate failure')
        steps = {}
        order = []
        for step in build['steps']:
            self.assertIsInstance(step, dict)
            if 'name' in step:
                name = step['name']
                self.assertNotIn(name, steps, 'duplicate named workflow step')
                steps[name] = step
                order.append(name)
        required = ['Test static verification', 'Restore pinned Mixin fixture cache',
                    'Provision pinned Mixin fixture artifacts', 'Save verified Mixin fixture cache',
                    'Test real Mixin transformations on required runtimes']
        for name in required:
            self.assertIn(name, steps, 'missing active workflow step')
            self.assertNotIn('if', steps[name], 'required fixture step cannot be conditional')
            self.assertNotIn('continue-on-error', steps[name], 'required fixture step cannot ignore failure')
        self.assertEqual(sorted(required, key=order.index), required)
        self.assertEqual(steps['Test static verification'].get('run'), 'python -m unittest discover -s tests')
        self.assertEqual(steps['Test static verification'].get('shell'), 'bash',
                         'the explicit static-test shell must execute and propagate Python failure')
        cache, provision, save, integration = [steps[name] for name in required[1:]]
        reviewed_pins = ('0057852bfaa89a56745cba8c7296529d2fc39830',
                         '55cc8345863c7cc4c66a329aec7e433d2d1c52a9')
        self.assertEqual(cache.get('id'), 'mixin-cache')
        self.assertIn(cache.get('uses'), tuple('actions/cache/restore@' + pin for pin in reviewed_pins))
        pinned = cache['uses'].rsplit('@', 1)[1]
        self.assertEqual(save.get('uses'), 'actions/cache/save@' + pinned)
        self.assertEqual(cache['with']['key'], "mixin-fixtures-${{ runner.os }}-${{ hashFiles('scripts/mixin_fixture_artifacts.py') }}-${{ github.run_id }}-${{ github.run_attempt }}")
        self.assertEqual(cache['with']['restore-keys'], "mixin-fixtures-${{ runner.os }}-${{ hashFiles('scripts/mixin_fixture_artifacts.py') }}-\n")
        self.assertEqual(save['with']['key'], '${{ steps.mixin-cache.outputs.cache-primary-key }}')
        cache_path = '${{ runner.temp }}/mixin-fixtures'
        for step in (cache, save):
            self.assertEqual(step['with']['path'], cache_path)
        for step in (provision, integration):
            self.assertEqual(step['env']['MIXIN_RUNTIME_ARTIFACT_DIR'], cache_path)
            workflow_shell = parsed.get('defaults', {}).get('run', {}).get('shell')
            job_shell = build.get('defaults', {}).get('run', {}).get('shell', workflow_shell)
            self.assertIn(step.get('shell', job_shell), (None, 'bash', 'sh', 'pwsh', 'powershell', 'cmd'),
                          'fixture shell must execute the checked command')
        self.assertEqual(provision.get('run'), 'python scripts/provision_mixin_fixtures.py --repair')
        self.assertEqual(integration.get('run'), 'python scripts/run_mixin_fixture_matrix.py')
        java_versions = {str(step.get('with', {}).get('java-version')) for step in build['steps']
                         if str(step.get('uses', '')).startswith('actions/setup-java@')}
        metadata = json.loads((ROOT / 'src/main/resources/fabric.mod.json').read_text(encoding='utf-8-sig'))
        for version in matrix.required_runtimes(metadata):
            self.assertIn('25.0.5+8' if version == 25 else str(version), java_versions)

    def test_ci_provisions_and_requires_the_real_runtime_matrix(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.require_ci_fixture_steps(workflow)

    def test_ci_cache_contract_accepts_only_reviewed_matching_pins(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        pins = ('0057852bfaa89a56745cba8c7296529d2fc39830',
                '55cc8345863c7cc4c66a329aec7e433d2d1c52a9')
        for pin in pins:
            with self.subTest(pin=pin):
                candidate = workflow.replace(pins[0], pin).replace(pins[1], pin)
                self.require_ci_fixture_steps(candidate)
                mismatch = candidate.replace('actions/cache/save@' + pin,
                                             'actions/cache/save@' + ('0' * 40), 1)
                with self.assertRaises(AssertionError): self.require_ci_fixture_steps(mismatch)
                unknown = candidate.replace(pin, '0' * 40)
                with self.assertRaises(AssertionError): self.require_ci_fixture_steps(unknown)

    def test_cache_contract_rejects_immutable_key_and_unverified_save_mutations(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        mutations = [
            workflow.replace('python -m unittest discover -s tests', 'python -c "pass"', 1),
            workflow.replace('name: Test static verification\n        shell: bash\n',
                             'name: Test static verification\n', 1),
            workflow.replace('name: Test static verification\n        shell: bash\n',
                             'name: Test static verification\n        shell: echo {0}\n', 1),
            workflow.replace('runs-on: ${{ matrix.os }}', 'runs-on: ubuntu-latest', 1),
            workflow.replace('os: [ubuntu-latest, windows-latest]', 'os: [ubuntu-latest]', 1),
            workflow.replace('os: [ubuntu-latest, windows-latest]',
                             'os: [ubuntu-latest, windows-latest]\n        exclude:\n          - os: windows-latest', 1),
            workflow.replace("hashFiles('scripts/mixin_fixture_artifacts.py') }}-\n",
                             "hashFiles('scripts/mixin_fixture_artifacts.py') }}- # literal suffix\n", 1),
            workflow.replace('restore-keys: |', 'restore-keys:|', 1),
            workflow.replace('-${{ github.run_attempt }}', '', 1),
            workflow.replace('actions/cache/save@', 'actions/cache@', 1),
            workflow.replace('name: Provision pinned Mixin fixture artifacts\n',
                             'name: Provision pinned Mixin fixture artifacts\n        continue-on-error: true\n', 1),
            workflow.replace('name: Provision pinned Mixin fixture artifacts\n',
                             'name: Provision pinned Mixin fixture artifacts\n        shell: echo {0}\n', 1),
            workflow.replace('name: Test real Mixin transformations on required runtimes\n',
                             'name: Test real Mixin transformations on required runtimes\n        shell: echo {0}\n', 1),
            workflow.replace('name: Save verified Mixin fixture cache\n',
                             'name: Save verified Mixin fixture cache\n        if: always()\n', 1),
            workflow.replace('steps.mixin-cache.outputs.cache-primary-key', 'steps.mixin-cache.outputs.cache-matched-key', 1),
            workflow.replace('path: ${{ runner.temp }}/mixin-fixtures', 'path: ${{ runner.temp }}/wrong-cache', 1),
            workflow.replace('MIXIN_RUNTIME_ARTIFACT_DIR: ${{ runner.temp }}/mixin-fixtures',
                             'MIXIN_RUNTIME_ARTIFACT_DIR: ${{ runner.temp }}/wrong-cache', 1),
            workflow.replace('name: Provision pinned Mixin fixture artifacts\n',
                             'name: Provision pinned Mixin fixture artifacts\n        "if": false\n', 1),
            workflow.replace('name: Test real Mixin transformations on required runtimes\n',
                             'name: Test real Mixin transformations on required runtimes\n        "continue-on-error": true\n', 1),
            workflow.replace('  build:\n', '  build:\n    "continue-on-error": true\n', 1),
            workflow.replace('  build:\n', '  build:\n    "if": false\n', 1),
            workflow.replace('name: Provision pinned Mixin fixture artifacts\n',
                             'name: Provision pinned Mixin fixture artifacts\n        <<: {if: false}\n', 1),
            workflow.replace('name: Provision pinned Mixin fixture artifacts\n',
                             'name: Provision pinned Mixin fixture artifacts\n        name: other\n', 1),
        ]
        for index, mutation in enumerate(mutations):
            with self.subTest(mutation=index), self.assertRaises(AssertionError):
                self.require_ci_fixture_steps(mutation)

    def test_ci_guard_parses_quoted_keys_without_hiding_controls(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.require_ci_fixture_steps(workflow.replace('  build:\n', '  "build":\n', 1)
                                     .replace('        env:\n', '        "env":\n'))
        for name in ('Restore pinned Mixin fixture cache', 'Provision pinned Mixin fixture artifacts',
                     'Save verified Mixin fixture cache', 'Test real Mixin transformations on required runtimes'):
            for control in ('"if": false', "'continue-on-error': true"):
                mutated = workflow.replace('name: ' + name + '\n', 'name: ' + name + '\n        ' + control + '\n', 1)
                with self.subTest(step=name, control=control), self.assertRaises(AssertionError):
                    self.require_ci_fixture_steps(mutated)

    def test_runtime_selection_uses_declared_branch_requirement(self):
        for minimum, expected in ((8, (8, 11, 25)), (16, (16, 17, 25)),
                                  (17, (17, 25)), (21, (21, 25)), (25, (25,))):
            self.assertEqual(matrix.required_runtimes({'depends': {'java': f'>={minimum}'}}), expected)
        for invalid in ({}, {'depends': []}, {'depends': {'java': '>=12'}}, {'depends': {'java': '*'}}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                matrix.required_runtimes(invalid)

    def test_missing_runtime_fails_and_all_selected_versions_run_without_credentials(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            metadata = root / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            # Fabric accepts one UTF-8 BOM; duplicate keys must not select a
            # less demanding runtime matrix through ambiguous metadata.
            metadata.write_text('\ufeff' + json.dumps({'depends': {'java': '>=8'}}), encoding='utf-8')
            credentials = ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN',
                           'Gh_Token', 'github_token', 'Input_GitHub-Token', 'input_github_token')
            environment = {name: 'synthetic' for name in credentials}
            relative = ('JAVA_HOME', 'MIXIN_RUNTIME_ARTIFACT_DIR', 'GRADLE_USER_HOME',
                        'XDG_CACHE_HOME', 'LOCALAPPDATA')
            environment.update({name: 'relative-' + name.lower() for name in relative})
            expected_paths = {name: str(Path(environment[name]).resolve()) for name in relative}
            for version in (8, 11, 25):
                home = root / str(version)
                (home / 'bin').mkdir(parents=True)
                executable = home / 'bin' / ('java.exe' if os.name == 'nt' else 'java')
                executable.touch()
                executable.chmod(0o755)
                environment[f'MIXIN_JAVA_{version}_HOME'] = str(home)
            calls = []
            def run(command, *, env, **kwargs):
                self.assertTrue(all(name not in env for name in credentials))
                self.assertEqual({name: env[name] for name in relative}, expected_paths)
                calls.append(env['MIXIN_RUNTIME_EXPECTED_MAJOR'])
                result = 1 if env['MIXIN_RUNTIME_EXPECTED_MAJOR'] == '11' else 0
                kwargs['worker_observation'].update(worker_pid=101, worker_returncode=result)
                matrix.write_cleanup_receipt(kwargs['completion_path'], 101, result)
                return result
            with patch.object(matrix, 'ROOT', root), patch.dict(os.environ, environment, clear=True), \
                 patch.object(matrix, 'run_runtime', side_effect=run), \
                 patch.object(matrix, 'resolve_compiler', return_value=str(root / 'compiler')):
                self.assertEqual(matrix.main(), 1)
                self.assertEqual(calls, ['8', '11', '25'])
                metadata.write_text('{"depends":{"java":">=8","java":">=25"}}', encoding='utf-8')
                calls.clear()
                self.assertEqual(matrix.main(), 1)
                self.assertEqual(calls, [])
                metadata.write_text(json.dumps({'depends': {'java': '>=8'}}), encoding='utf-8')
                (root / '11/bin' / ('java.exe' if os.name == 'nt' else 'java')).unlink()
                calls.clear()
                self.assertEqual(matrix.main(), 1)
                self.assertEqual(calls, [])

    def test_windows_nonzero_exit_with_delivery_failure_keeps_later_runtimes(self):
        import windows_process_owner as owner
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            metadata = root / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text(json.dumps({'depends': {'java': '>=21'}}), encoding='utf-8')
            delivery = owner.OutputDeliveryFailure('fixture output did not drain')
            calls, errors, receipts = [], [], []
            real_receipt = matrix.write_cleanup_receipt

            def completed(path, pid, code):
                if not Path(path).name.startswith('receipt-probe-'):
                    receipts.append((pid, code))
                real_receipt(path, pid, code)

            def request(native, context, spec, check_cancellation):
                version = spec['env']['MIXIN_RUNTIME_EXPECTED_MAJOR']
                calls.append(version)
                return ({'status': 'completed', 'worker_pid': 101 if version == '21' else 102,
                         'returncode': 7 if version == '21' else 0},
                        None, delivery if version == '21' else None)

            def run(*args, **kwargs):
                try:
                    return matrix.run_windows_runtime(*args, **kwargs)
                except BaseException as exc:
                    errors.append(exc)
                    raise

            stderr = io.StringIO()
            with patch.object(matrix, 'ROOT', root), patch.dict(os.environ, {}, clear=True), \
                 patch.object(matrix, 'runtime_home', return_value=str(root)), \
                 patch.object(matrix, 'resolve_compiler', return_value=str(root / 'compiler')), \
                 patch.object(matrix, 'run_runtime', side_effect=run), \
                 patch.object(matrix, 'write_cleanup_receipt', side_effect=completed), \
                 patch.object(owner, 'inherited_owner', return_value={'fixture': True}), \
                 patch.object(owner, 'Native', return_value=object()), \
                 patch.object(owner, 'nested_request', side_effect=request), \
                 redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                self.assertEqual(matrix.main(), 1)
            self.assertEqual(calls, ['21', '25'])
            self.assertEqual(receipts, [(101, 7), (102, 0)])
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], subprocess.CalledProcessError)
            self.assertEqual(errors[0].returncode, 7)
            self.assertIs(errors[0].__cause__, delivery)
            self.assertIn('Java 21 exited with status 7', stderr.getvalue())
            self.assertIn('Additional runtime failure: OutputDeliveryFailure', stderr.getvalue())
            self.assertNotIn(str(delivery), stderr.getvalue())
            self.assertNotIn(str(root), stderr.getvalue())
            self.assertIn('Mixin fixture runtimes failed: 21', stderr.getvalue())

    def test_completed_worker_failure_observes_signals_through_handler_restoration(self):
        import windows_process_owner as owner
        real_signal = signal.signal
        for phase in ('none', 'cleanup', 'restoration'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                receipt = Path(temp).resolve() / 'completion.json'
                delivery = owner.OutputDeliveryFailure('synthetic delivery failure')
                failure = subprocess.CalledProcessError(7, ['fixture'])
                previous = {number: signal.getsignal(number) for number in matrix.cancellation_signals()}

                def restore(number, handler):
                    if phase == 'restoration' and number == signal.SIGTERM and handler is previous[number]:
                        signal.getsignal(number)(number, None)
                    return real_signal(number, handler)

                def backend(*arguments, **keywords):
                    matrix.write_cleanup_receipt(keywords['completion_path'], 101, 7)
                    if phase == 'cleanup':
                        signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                    raise failure from delivery

                with patch.object(matrix, 'require_supported_host'), \
                     patch.object(matrix, 'run_posix_runtime', side_effect=backend), \
                     patch.object(matrix, 'run_windows_runtime', side_effect=backend), \
                     patch.object(matrix.signal, 'signal', side_effect=restore):
                    expected = subprocess.CalledProcessError if phase == 'none' else InterruptedError
                    with self.assertRaises(expected) as caught:
                        matrix.run_runtime(['fixture'], cwd=temp, env={}, timeout=1, completion_path=receipt)
                if phase == 'none':
                    self.assertIs(caught.exception, failure)
                else:
                    self.assertIs(caught.exception.__cause__, failure)
                self.assertIs(failure.__cause__, delivery)
                self.assertEqual(json.loads(receipt.read_text())['worker_returncode'], 7)
                self.assertEqual({number: signal.getsignal(number) for number in previous}, previous)

    def test_pending_signal_does_not_replace_unconfirmed_cleanup_or_timeout(self):
        import windows_process_owner as owner
        failures = (matrix.ContainmentCleanupError('unconfirmed probe cleanup'),
                    owner.NativeCleanupFailure('unconfirmed native cleanup'),
                    subprocess.TimeoutExpired(['fixture'], 1))
        for failure in failures:
            with self.subTest(kind=type(failure).__name__), tempfile.TemporaryDirectory() as temp:
                receipt = Path(temp).resolve() / 'completion.json'

                def backend(*arguments, **keywords):
                    signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                    raise failure

                with patch.object(matrix, 'require_supported_host'), \
                     patch.object(matrix, 'run_posix_runtime', side_effect=backend), \
                     patch.object(matrix, 'run_windows_runtime', side_effect=backend):
                    with self.assertRaises(type(failure)) as caught:
                        matrix.run_runtime(['fixture'], cwd=temp, env={}, timeout=1, completion_path=receipt)
                self.assertIs(caught.exception, failure)
                self.assertFalse(receipt.exists())

    def test_matrix_pending_signal_after_failed_worker_blocks_the_next_runtime(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            metadata = root / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text('{"depends":{"java":">=21"}}', encoding='ascii')
            calls = []

            def backend(*arguments, **keywords):
                calls.append(keywords['env']['MIXIN_RUNTIME_EXPECTED_MAJOR'])
                keywords['worker_observation'].update(worker_pid=101, worker_returncode=7)
                matrix.write_cleanup_receipt(keywords['completion_path'], 101, 7)
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                raise subprocess.CalledProcessError(7, ['fixture'])

            stderr = io.StringIO()
            with patch.object(matrix, 'ROOT', root), patch.dict(os.environ, {}, clear=True), \
                 patch.object(matrix, 'runtime_home', return_value=str(root)), \
                 patch.object(matrix, 'resolve_compiler', return_value=str(root / 'compiler')), \
                 patch.object(matrix, 'require_supported_host'), \
                 patch.object(matrix, 'run_posix_runtime', side_effect=backend), \
                 patch.object(matrix, 'run_windows_runtime', side_effect=backend), \
                 redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                self.assertEqual(matrix.main(), 1)
            self.assertEqual(calls, ['21'])
            self.assertIn('received signal', stderr.getvalue())
            self.assertNotIn('Mixin fixture runtimes failed:', stderr.getvalue())

    def test_matrix_records_failures_and_continues_with_closed_diagnostic_streams(self):
        import windows_process_owner as owner
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            metadata = root / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text('{"depends":{"java":">=21"}}', encoding='ascii')
            cases = [(mode, closed_stdout) for mode in ('closed-text-stream', 'broken-pipe')
                     for closed_stdout in (False, True)]
            for mode, closed_stdout in cases:
                with self.subTest(mode=mode, closed_stdout=closed_stdout):
                    stdout = io.StringIO()
                    if closed_stdout:
                        stdout.close()
                    if mode == 'closed-text-stream':
                        stderr = io.StringIO()
                        stderr.close()
                    else:
                        reader, writer = os.pipe()
                        os.close(reader)
                        stderr = os.fdopen(writer, 'w', buffering=1)
                    calls = []

                    def run(*arguments, **keywords):
                        version = keywords['env']['MIXIN_RUNTIME_EXPECTED_MAJOR']
                        calls.append(version)
                        keywords['worker_observation'].update(
                            worker_pid=101, worker_returncode=7 if version == '21' else 0)
                        matrix.write_cleanup_receipt(keywords['completion_path'], 101, 7 if version == '21' else 0)
                        if version == '21':
                            raise subprocess.CalledProcessError(7, ['fixture']) from owner.OutputDeliveryFailure(
                                'synthetic failed destination')
                        return 0

                    try:
                        with patch.object(matrix, 'ROOT', root), patch.dict(os.environ, {}, clear=True), \
                             patch.object(matrix, 'runtime_home', return_value=str(root)), \
                             patch.object(matrix, 'resolve_compiler', return_value=str(root / 'compiler')), \
                             patch.object(matrix, 'run_runtime', side_effect=run), \
                             redirect_stdout(stdout), redirect_stderr(stderr):
                            self.assertEqual(matrix.main(), 1)
                        self.assertEqual(calls, ['21', '25'])
                    finally:
                        with suppress(OSError):
                            stderr.close()

    def test_status_write_does_not_swallow_cancellation(self):
        class CancelledStream:
            def write(self, value):
                raise InterruptedError('cancelled while reporting status')

        with redirect_stderr(CancelledStream()):
            with self.assertRaisesRegex(InterruptedError, 'cancelled while reporting status'):
                matrix.status_message('fixture status', error=True)

    @unittest.skipUnless(os.name == 'nt' or hasattr(os, 'set_blocking'),
                         'requires a real pipe with controllable blocking mode')
    def test_failed_delivery_never_retries_a_full_status_pipe_or_its_buffered_flush(self):
        driver = (
            'import json, os, stat, sys\nfrom contextlib import contextmanager\n'
            'from pathlib import Path\nfrom unittest.mock import patch\n'
            'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'import windows_process_owner as owner\n'
            'root, output, mode = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]\n'
            'def set_blocking(descriptor, blocking):\n'
            '    if os.name != "nt":\n        os.set_blocking(descriptor, blocking)\n        return\n'
            '    import ctypes, msvcrt\n'
            '    kernel = ctypes.WinDLL("kernel32", use_last_error=True)\n'
            '    kernel.SetNamedPipeHandleState.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), '
            'ctypes.c_void_p, ctypes.c_void_p)\n'
            '    kernel.SetNamedPipeHandleState.restype = ctypes.c_int\n'
            '    state = ctypes.c_uint32(0 if blocking else 1)\n'
            '    if not kernel.SetNamedPipeHandleState(msvcrt.get_osfhandle(descriptor), '
            'ctypes.byref(state), None, None): raise ctypes.WinError(ctypes.get_last_error())\n'
            'reader, writer = os.pipe()\nset_blocking(writer, False)\nfilled = 0\n'
            'while True:\n'
            '    try:\n'
            '        written = os.write(writer, b"x" * 4096)\n'
            '        if not written: break\n'
            '        filled += written\n'
            '    except BlockingIOError: break\n'
            'assert filled > 0\nset_blocking(writer, True)\n'
            'full = os.fdopen(writer, "w")\nfull.write("buffered diagnostic")\nsys.stderr = full\n'
            'calls, original_pipe = [], []\n'
            'def run(command, **options):\n'
            '    version = options["env"]["MIXIN_RUNTIME_EXPECTED_MAJOR"]\n'
            '    calls.append(version)\n'
            '    original_pipe.append(stat.S_ISFIFO(os.fstat(writer).st_mode))\n'
            '    code = 7 if mode in ("nonzero", "reconcile", "keyboard") else (0 if mode == "delivery" else -1)\n'
            '    if version == "25": code = 0\n'
            '    options["worker_observation"].update(worker_pid=101, worker_returncode=code)\n'
            '    if mode != "cleanup": m.write_cleanup_receipt(options["completion_path"], 101, code)\n'
            '    if version == "21":\n'
            '        delivery = owner.OutputDeliveryFailure("synthetic full output destination")\n'
            '        if mode in ("nonzero", "reconcile", "keyboard"): '
            'raise m.subprocess.CalledProcessError(7, ["fixture"]) from delivery\n'
            '        if mode == "delivery": raise delivery\n'
            '        if mode == "timeout":\n'
            '            failure = m.subprocess.TimeoutExpired(["fixture"], 1)\n'
            '            failure.output_delivery_error = delivery\n            raise failure\n'
            '        if mode == "cancel": raise InterruptedError("synthetic terminal cancellation") from delivery\n'
            '        raise owner.NativeCleanupFailure("synthetic unconfirmed native cleanup") from delivery\n'
            '    return 0\n'
            'original_observe = m.observe_matrix_result\n'
            'def observe(*args, **options):\n'
            '    if mode == "reconcile":\n'
            '        with patch.object(m.os, "fsync", side_effect=OSError("synthetic observation fsync failure")):\n'
            '            return original_observe(*args, **options)\n'
            '    return original_observe(*args, **options)\n'
            'original_deferred = m.deferred_cancellation\n'
            '@contextmanager\ndef deferred():\n'
            '    with original_deferred() as checkpoint: yield checkpoint\n'
            '    if mode == "keyboard": raise KeyboardInterrupt("synthetic deferred keyboard interruption")\n'
            'interrupted = False\n'
            'with patch.object(m, "ROOT", root), patch.object(m, "required_runtimes", return_value=[21, 25]), '
            'patch.object(m, "runtime_home", return_value=str(root)), '
            'patch.object(m, "resolve_compiler", return_value="synthetic-compiler"), '
            'patch.object(m, "deferred_cancellation", side_effect=deferred), '
            'patch.object(m, "observe_matrix_result", side_effect=observe), '
            'patch.object(m, "run_runtime", side_effect=run):\n'
            '    try: result = m.main()\n'
            '    except KeyboardInterrupt as error:\n'
            '        assert mode == "keyboard" and str(error) == "synthetic deferred keyboard interruption"\n'
            '        assert m.has_output_delivery_failure(error)\n'
            '        interrupted, result = True, 1\n'
            'logs = list((root / ".local-validation/mixin-matrix").glob("diagnostics-*.json"))\n'
            'output.write_text(json.dumps({"calls": calls, "original_pipe_during_work": original_pipe, '
            '"result": result, "filled": filled, "interrupted": interrupted, '
            '"fence": (root / ".local-validation/mixin-matrix/active.json").exists(), '
            '"logs": [json.loads(path.read_text()) for path in logs]}))\n'
            'os.close(reader)\nsys.exit(result)\n')
        # Windows' anonymous write handle can set its known byte/WAIT mode
        # directly without the FILE_READ_ATTRIBUTES query made by os.set_blocking.
        # SetNamedPipeHandleState documents anonymous handles and GENERIC_WRITE.
        # https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-setnamedpipehandlestate
        for mode in ('nonzero', 'delivery', 'timeout', 'cancel', 'cleanup', 'reconcile', 'keyboard'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                metadata = root / 'src/main/resources/fabric.mod.json'
                metadata.parent.mkdir(parents=True)
                metadata.write_text('{"depends":{"java":">=21"}}', encoding='ascii')
                output = root / 'observed.json'
                result = subprocess.run([sys.executable, '-I', '-S', '-c', driver, str(ROOT / 'scripts'),
                                         str(root), str(output), mode], capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertTrue(output.is_file(), result.stdout + result.stderr)
                observed = json.loads(output.read_text())
                self.assertEqual(observed['calls'], ['21', '25'] if mode == 'nonzero' else ['21'])
                self.assertEqual(observed['original_pipe_during_work'], [True] * len(observed['calls']))
                self.assertEqual(observed['result'], 1)
                self.assertGreater(observed['filled'], 0)
                self.assertEqual(observed['fence'], mode in ('cleanup', 'reconcile'))
                self.assertEqual(observed['interrupted'], mode == 'keyboard')
                if mode == 'keyboard':
                    self.assertEqual(observed['logs'], [])
                    continue
                self.assertEqual(len(observed['logs']), 1)
                messages = [row['message'] for row in observed['logs'][0]['messages']]
                if mode == 'nonzero':
                    self.assertIn('Additional runtime failure: OutputDeliveryFailure', messages)
                    self.assertIn('Mixin fixture matrix failed: Mixin fixture runtimes failed: 21', messages)
                else:
                    diagnostic = {'delivery': 'synthetic full output destination', 'timeout': 'timed out',
                                  'cancel': 'synthetic terminal cancellation',
                                  'cleanup': 'Matrix cleanup is unconfirmed',
                                  'reconcile': 'Matrix cleanup is unconfirmed'}[mode]
                    self.assertTrue(any(diagnostic in message for message in messages), messages)

    def test_matrix_cli_broken_pipes_preserve_exit_and_remain_pipes_until_work_finishes(self):
        driver = (
            'import json, os, stat, sys\nfrom pathlib import Path\nfrom unittest.mock import patch\n'
            'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root, output = Path(sys.argv[2]), Path(sys.argv[3])\n'
            'stream_name, failed = sys.argv[4], sys.argv[5] == "failed"\n'
            'reader, writer = os.pipe()\nos.close(reader)\n'
            'broken = os.fdopen(writer, "w")\nsetattr(sys, stream_name, broken)\n'
            'original_type = stat.S_IFMT(os.fstat(writer).st_mode)\n'
            'calls, still_original = [], []\n'
            'def run(command, **options):\n'
            '    calls.append(options["env"]["MIXIN_RUNTIME_EXPECTED_MAJOR"])\n'
            '    still_original.append(stat.S_IFMT(os.fstat(writer).st_mode) == original_type)\n'
            '    options["worker_observation"].update(worker_pid=101, worker_returncode=7 if failed else 0)\n'
            '    m.write_cleanup_receipt(options["completion_path"], 101, 7 if failed else 0)\n'
            '    return 7 if failed else 0\n'
            'if stream_name == "stderr": m.status_message("synthetic buffered diagnostic", error=True)\n'
            'with patch.object(m, "ROOT", root), patch.object(m, "required_runtimes", return_value=[21, 25]), '
            'patch.object(m, "runtime_home", return_value=str(root)), '
            'patch.object(m, "resolve_compiler", return_value="synthetic-compiler"), '
            'patch.object(m, "run_runtime", side_effect=run):\n'
            '    result = m.main()\n'
            'output.write_text(json.dumps({"calls": calls, "original_pipe_during_work": still_original, '
            '"result": result}))\n'
            'sys.exit(result)\n')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            metadata = root / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text('{"depends":{"java":">=21"}}', encoding='ascii')
            environment = {name: os.environ[name] for name in ('PATH', 'SYSTEMROOT', 'WINDIR', 'LD_LIBRARY_PATH')
                           if name in os.environ}
            for stream_name in ('stdout', 'stderr'):
                for failed in (False, True):
                    with self.subTest(stream=stream_name, failed=failed):
                        output = root / ('result-' + stream_name + '-' + str(failed) + '.json')
                        result = subprocess.run(
                            [sys.executable, '-I', '-S', '-c', driver, str(ROOT / 'scripts'), str(root),
                             str(output), stream_name, 'failed' if failed else 'success'],
                            env=environment, capture_output=True, text=True, timeout=15)
                        self.assertEqual(result.returncode, int(failed), result.stdout + result.stderr)
                        observed = json.loads(output.read_text())
                        self.assertEqual(observed['calls'], ['21', '25'])
                        self.assertEqual(observed['original_pipe_during_work'], [True, True])
                        self.assertEqual(observed['result'], int(failed))

    def test_terminal_status_flush_preserves_cancellation_and_restores_signal_handler(self):
        finished = []

        class CancelledFinalFlush:
            def write(self, value):
                return len(value)

            def flush(self):
                if finished:
                    raise InterruptedError('cancelled while finishing status streams')

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            metadata = root / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text('{"depends":{"java":">=25"}}', encoding='ascii')
            previous = signal.getsignal(signal.SIGTERM)
            def run(*arguments, **keywords):
                keywords['worker_observation'].update(worker_pid=101, worker_returncode=0)
                matrix.write_cleanup_receipt(keywords['completion_path'], 101, 0)
                finished.append(True)
                return 0
            with patch.object(matrix, 'ROOT', root), \
                 patch.object(matrix, 'required_runtimes', return_value=[25]), \
                 patch.object(matrix, 'runtime_home', return_value=str(root)), \
                 patch.object(matrix, 'resolve_compiler', return_value='synthetic-compiler'), \
                 patch.object(matrix, 'run_runtime', side_effect=run), \
                 redirect_stdout(CancelledFinalFlush()):
                with self.assertRaisesRegex(InterruptedError, 'cancelled while finishing status streams'):
                    matrix.main()
            self.assertEqual(finished, [True])
            self.assertFalse((root / '.local-validation/mixin-matrix/active.json').exists())
            self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'GNU loader path semantics')
    def test_loader_path_preserves_absolute_entries_and_dynamic_tokens(self):
        path = '/absolute/lib:$ORIGIN/lib:${ORIGIN}/alt:relative;./other::$LIB:${PLATFORM}/lib'
        expected = ('/absolute/lib:$ORIGIN/lib:${ORIGIN}/alt:/caller/relative;'
                    '/caller/./other:/caller:/caller/$LIB:/caller/${PLATFORM}/lib')
        self.assertEqual(matrix.caller_loader_path(path, '/caller'), expected)
        self.assertEqual(matrix.caller_loader_path('', '/caller'), '')
        self.assertEqual(matrix.caller_loader_path(':/absolute/lib', '/caller'), '/caller:/absolute/lib')
        self.assertEqual(matrix.caller_loader_path('/absolute/../lib', '/caller'), '/absolute/../lib')
        for entry in ('$ORIGIN-libs', '${ORIGIN}-libs', '$ORIGIN.plugins', '${ORIGIN}suffix', '$ORIGIN+alt'):
            self.assertEqual(matrix.caller_loader_path(entry, '/caller'), entry)
        for entry in ('$ORIGIN_extra', '$ORIGIN1', '${ORIGIN_extra}', '$ORIGINZ'):
            self.assertEqual(matrix.caller_loader_path(entry, '/caller'), '/caller/' + entry)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'GNU loader path separators')
    def test_loader_path_rejects_unrepresentable_relative_directory_anchors(self):
        preserved = '/absolute/lib:$ORIGIN/lib;${ORIGIN}/other'
        for directory in ('/caller:split', '/caller;split', '/caller/$LIB', '/caller/${ORIGIN}'):
            with self.subTest(directory=directory):
                self.assertEqual(matrix.caller_loader_path(preserved, directory), preserved)
                self.assertEqual(matrix.caller_loader_path('', directory), '')
                for value in (':', 'relative', '/absolute/lib:relative', '$LIB', '${PLATFORM}/lib'):
                    with self.subTest(loader=value):
                        with self.assertRaisesRegex(ValueError, 'Relative LD_LIBRARY_PATH cannot be anchored'):
                            matrix.caller_loader_path(value, directory)

    def test_matrix_does_not_continue_after_owner_operational_failure(self):
        import windows_process_owner as owner
        cases = (
            ('delivery', 'completed', 0, None, owner.OutputDeliveryFailure),
            ('timeout', 'timeout', 1, None, subprocess.TimeoutExpired),
            ('cancelled', 'cancelled', 1, None, InterruptedError),
            ('launch', 'failed', None, None, OSError),
            ('caller-cancel', 'completed', 1, InterruptedError('caller cancelled'), InterruptedError),
            ('interrupt', 'completed', 1, KeyboardInterrupt(), KeyboardInterrupt),
            ('native-cleanup', None, None, None, owner.NativeCleanupFailure),
            ('linux-cleanup', None, None, None, matrix.ContainmentCleanupError),
        )
        with tempfile.TemporaryDirectory() as temp:
            for name, status, code, cancellation, expected in cases:
                with self.subTest(failure=name):
                    root = Path(temp) / name
                    metadata = root / 'src/main/resources/fabric.mod.json'
                    metadata.parent.mkdir(parents=True)
                    metadata.write_text(json.dumps({'depends': {'java': '>=21'}}), encoding='utf-8')
                    calls, errors, receipts = [], [], []
                    real_receipt = matrix.write_cleanup_receipt
                    delivery = owner.OutputDeliveryFailure('fixture output did not drain')

                    def completed(path, pid, value):
                        if not Path(path).name.startswith('receipt-probe-'):
                            receipts.append((pid, value))
                        real_receipt(path, pid, value)

                    def request(native, context, spec, check_cancellation):
                        if name == 'native-cleanup':
                            raise owner.NativeCleanupFailure('native cleanup unconfirmed')
                        return ({'status': status, 'worker_pid': None if status == 'failed' else 101,
                                 'returncode': code, 'launch_error': 'fixture launch refused'},
                                cancellation, delivery)

                    def run(*args, **kwargs):
                        calls.append(kwargs['env']['MIXIN_RUNTIME_EXPECTED_MAJOR'])
                        try:
                            if name == 'linux-cleanup':
                                raise matrix.ContainmentCleanupError('probe cleanup unconfirmed')
                            return matrix.run_windows_runtime(*args, **kwargs)
                        except BaseException as exc:
                            errors.append(exc)
                            raise

                    stderr = io.StringIO()
                    with patch.object(matrix, 'ROOT', root), patch.dict(os.environ, {}, clear=True), \
                         patch.object(matrix, 'runtime_home', return_value=str(root)), \
                         patch.object(matrix, 'resolve_compiler', return_value=str(root / 'compiler')), \
                         patch.object(matrix, 'run_runtime', side_effect=run), \
                         patch.object(matrix, 'write_cleanup_receipt', side_effect=completed), \
                         patch.object(owner, 'inherited_owner', return_value={'fixture': True}), \
                         patch.object(owner, 'Native', return_value=object()), \
                         patch.object(owner, 'nested_request', side_effect=request), \
                         redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                        if name == 'interrupt':
                            with self.assertRaises(KeyboardInterrupt) as caught:
                                matrix.main()
                            self.assertIs(caught.exception, cancellation)
                        else:
                            self.assertEqual(matrix.main(), 1)
                    self.assertEqual(calls, ['21'])
                    self.assertEqual(len(errors), 1)
                    self.assertIsInstance(errors[0], expected)
                    if status is None:
                        self.assertEqual(receipts, [])
                    else:
                        self.assertEqual(receipts, [(None if status == 'failed' else 101, code)])
                        if name == 'delivery':
                            self.assertIs(errors[0], delivery)
                        else:
                            self.assertIs(errors[0].__cause__, delivery)
                    self.assertNotIn('Mixin fixture runtimes failed:', stderr.getvalue())

    def test_timeout_stops_the_fixture_and_its_java_child(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'Sleeper.java'
            source.write_text('public class Sleeper { public static void main(String[] a) throws Exception '
                              '{ java.nio.file.Files.write(java.nio.file.Paths.get(a[0]), new byte[]{1}); '
                              'long deadline = System.nanoTime() + 120000000000L; '
                              'while (!java.nio.file.Files.exists(java.nio.file.Paths.get(a[1])) && System.nanoTime() < deadline) '
                              '{ Thread.sleep(20); } '
                              'if (!java.nio.file.Files.exists(java.nio.file.Paths.get(a[1]))) '
                              '{ java.nio.file.Files.write(java.nio.file.Paths.get(a[2]), new byte[]{1}); } } }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(source)], check=True, capture_output=True)
            parent = root / 'parent.py'
            parent.write_text('import os, pathlib, subprocess, sys, time\n'
                              f'pathlib.Path({str(root / "fixture.pid")!r}).write_text(str(os.getpid()))\n'
                              'child = subprocess.Popen([sys.argv[1], "-cp", sys.argv[2], "Sleeper", sys.argv[4], sys.argv[5], sys.argv[6]])\n'
                              'pathlib.Path(sys.argv[3]).write_text(str(child.pid))\n'
                              'deadline = time.monotonic() + 120\n'
                              'while not pathlib.Path(sys.argv[5]).exists() and time.monotonic() < deadline: time.sleep(0.02)\n'
                              f'if not pathlib.Path(sys.argv[5]).exists(): pathlib.Path({str(root / "fixture.natural-exit")!r}).touch()\n', encoding='utf-8')
            pidfile = root / 'child.pid'
            ready = root / 'java.ready'
            stop = root / 'stop'
            natural_exit = root / 'java.natural-exit'
            captured = []
            observed = {}
            self.assertEqual(matrix.run_runtime([sys.executable, '-c', 'pass'], cwd=root,
                                                env=os.environ.copy(), timeout=10), 0)
            real_popen = subprocess.Popen
            def start(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                captured.append(process)
                return process
            armed = [False]
            startup_deadline = time.monotonic() + 60
            def observe_readiness():
                # This check must never block the owner thread's debug-event
                # pump, including when the test is nested in local validation.
                now = time.monotonic()
                if armed[0]:
                    return
                if now >= startup_deadline:
                    self.fail('fixture and Java descendant did not become live before startup deadline')
                if not ready.is_file() or not pidfile.is_file():
                    return
                raw_pid = pidfile.read_text().strip()
                if not raw_pid.isdigit():
                    return
                fixture_pid, child_pid = int((root / 'fixture.pid').read_text()), int(raw_pid)
                if os.name == 'nt':
                    observed['fixture'] = WindowsProcessHandle(fixture_pid)
                    observed['child'] = WindowsProcessHandle(child_pid)
                    fixture_live, child_live = observed['fixture'].running(), observed['child'].running()
                else:
                    fixture_live, child_live = posix_child_running(fixture_pid), posix_child_running(child_pid)
                self.assertTrue(fixture_live, 'fixture must be live before timeout cleanup')
                self.assertTrue(child_live, 'Java descendant must be live before timeout cleanup')
                # Only the production backend's worker deadline may raise
                # TimeoutExpired. This callback observes readiness, so a
                # disabled deadline cannot pass through cancellation instead.
                armed[0] = True
            completion = root / 'completion.json'
            try:
                with patch.object(matrix.subprocess, 'Popen', side_effect=start), \
                     self.assertRaises(subprocess.TimeoutExpired):
                    matrix.run_runtime([sys.executable, str(parent), java, str(root), str(pidfile), str(ready),
                                        str(stop), str(natural_exit)],
                                       cwd=root, env=os.environ.copy(), timeout=65,
                                       check_cancellation=observe_readiness, completion_path=completion)
                self.assertTrue(armed[0], 'live Java readiness was not observed before timeout')
                self.assertTrue(ready.is_file(), 'Java readiness was not established')
                self.assertTrue(pidfile.is_file(), 'Java child PID was not recorded')
                if os.name != 'nt':
                    self.assertTrue(captured, 'the Linux guardian was not started')
                    self.assertIsNotNone(captured[0].returncode, 'production cleanup did not reap the fixture supervisor')
                receipt = json.loads(completion.read_text())
                self.assertEqual(receipt['status'], 'stopped-and-reaped')
                self.assertIsInstance(receipt['worker_pid'], int)
                self.assertFalse(natural_exit.exists(), 'Java watchdog exit cannot prove timeout cleanup')
                self.assertFalse((root / 'fixture.natural-exit').exists(),
                                 'fixture watchdog exit cannot prove timeout cleanup')
                fixture_pid = int((root / 'fixture.pid').read_text())
                if os.name == 'nt':
                    self.assertFalse(observed['fixture'].running(), 'fixture process remained alive')
                else:
                    self.assertFalse((Path('/proc') / str(fixture_pid)).exists(),
                                     'guardian did not reap the fixture process')
                pid = int(pidfile.read_text())
                def child_running():
                    if os.name == 'nt':
                        return observed['child'].running()
                    return posix_child_running(pid)
                self.assertFalse(child_running(), 'fixture timeout left its Java child running')
                if os.name != 'nt':
                    self.assertFalse((Path('/proc') / str(pid)).exists(),
                                     'guardian did not reap the Java descendant')
            finally:
                stop.touch()
                if pidfile.is_file() and pidfile.read_text().strip().isdigit():
                    pid = int(pidfile.read_text())
                    running = windows_child_running if os.name == 'nt' else posix_child_running
                    deadline = time.monotonic() + 5
                    with suppress(OSError):
                        while running(pid) and time.monotonic() < deadline:
                            time.sleep(0.02)
                for process in captured:
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        with suppress(subprocess.TimeoutExpired):
                            process.wait(timeout=5)
                for process in observed.values():
                    process.close()



if __name__ == '__main__':
    unittest.main()
