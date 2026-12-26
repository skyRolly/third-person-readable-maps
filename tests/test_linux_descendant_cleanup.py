"""Exercise guardian cleanup against real nested and detached process trees."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import errno
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import run_mixin_fixture_matrix as matrix


@contextmanager
def fake_child_reaper(results):
    remaining = iter(results)
    def waitid(kind, identity, flags):
        if kind == os.P_PID:
            return None  # The worker is still an owned live child.
        value = next(remaining)
        if isinstance(value, BaseException):
            raise value
        pid, status = value
        if not pid:
            return None
        code = os.waitstatus_to_exitcode(status)
        return SimpleNamespace(si_pid=pid, si_code=os.CLD_EXITED if code >= 0 else os.CLD_KILLED,
                               si_status=abs(code))
    with patch.object(matrix.os, 'waitid', side_effect=waitid), \
         patch.object(matrix.os, 'waitpid', side_effect=lambda pid, flags: (pid, 0)):
        yield


class CompletionBoundaryTests(unittest.TestCase):
    def test_cancellation_before_launch_records_no_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            def cancel():
                raise InterruptedError('cancelled before launch')
            with patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(InterruptedError, 'before launch'):
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1,
                                       completion_path=receipt, check_cancellation=cancel)
            launch.assert_not_called()
            record = json.loads(receipt.read_text())
            self.assertEqual(record['status'], 'stopped-and-reaped')
            self.assertIsNone(record['worker_pid'])
            self.assertIsNone(record['worker_returncode'])

    def test_invalid_destination_precedes_cancelled_step_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            receipt.write_text('existing proof')
            def cancel():
                raise InterruptedError('destination validation must precede cancellation')
            with patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaises(ValueError):
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1,
                                       completion_path=receipt, check_cancellation=cancel)
            launch.assert_not_called()
            self.assertEqual(receipt.read_text(), 'existing proof')

    def test_cancellation_during_preflight_records_no_backend_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            cancelled = []
            def cancel():
                if cancelled:
                    raise InterruptedError('cancelled during preflight')
            with patch.object(matrix, 'require_supported_host', side_effect=lambda: cancelled.append(True)), \
                 patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(InterruptedError, 'during preflight'):
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1,
                                       completion_path=receipt, check_cancellation=cancel)
            launch.assert_not_called()
            self.assertIsNone(json.loads(receipt.read_text())['worker_pid'])

    @unittest.skipUnless(sys.platform == 'linux', 'Linux native probe preflight')
    def test_missing_interpreter_before_native_acquisition_records_no_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            receipt = root / 'completion.json'
            with patch.object(sys, 'executable', str(root / 'missing-python')), \
                 patch.object(matrix, 'require_supported_host', side_effect=matrix.probe_linux_containment), \
                 patch.object(matrix, 'require_linux_process_handles') as handles, \
                 patch.object(matrix, 'linux_probe_spawn_api') as spawn:
                with self.assertRaises(FileNotFoundError):
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1, completion_path=receipt)
            handles.assert_not_called()
            spawn.assert_not_called()
            record = json.loads(receipt.read_text())
            self.assertEqual(record['status'], 'stopped-and-reaped')
            self.assertIsNone(record['worker_pid'])
            self.assertIsNone(record['worker_returncode'])

    def test_windows_owner_proves_a_failed_launch_created_no_worker(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            def supervised(command, **kwargs):
                kwargs['on_cleanup'](None, None)
                raise OSError('job creation refused before process launch')
            with patch.dict(sys.modules, {'windows_process_owner': SimpleNamespace(supervise=supervised)}):
                with self.assertRaisesRegex(OSError, 'job creation refused'):
                    matrix.run_windows_runtime(['unused'], cwd=temp, env={}, timeout=1,
                                               completion_path=receipt)
            self.assertIsNone(json.loads(receipt.read_text())['worker_pid'])

    def test_uncertain_preflight_cleanup_never_records_empty_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            with patch.object(matrix, 'require_supported_host',
                              side_effect=matrix.ContainmentCleanupError('probe cleanup uncertain')), \
                 patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(matrix.ContainmentCleanupError, 'probe cleanup uncertain'):
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1,
                                       completion_path=receipt)
            launch.assert_not_called()
            self.assertFalse(receipt.exists())


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux native descriptor acquisition')
class LinuxDescriptorAcquisitionTests(unittest.TestCase):
    def test_pidfd_refusal_retries_but_unknown_handoff_retains_preflight_intent(self):
        import local_build
        for uncertain in (False, True):
            with self.subTest(uncertain=uncertain), tempfile.TemporaryDirectory() as temp:
                state = Path(temp)
                def opening(pid, flags):
                    if uncertain:
                        raise OSError(errno.EMFILE, 'lost native result')
                    return -1
                with patch.object(matrix, 'linux_pidfd_open_api', return_value=(opening, lambda: errno.EMFILE)), \
                     patch.object(local_build, 'require_supported_host', side_effect=matrix.require_linux_process_handles):
                    expected = matrix.ContainmentCleanupError if uncertain else OSError
                    with self.assertRaises(expected):
                        local_build.initial_linux_preflight(state)
                marker = state / 'host-preflight.json'
                self.assertEqual(marker.exists(), uncertain)
                if uncertain:
                    with self.assertRaises(local_build.RecoveryRequired):
                        local_build.require_no_pending_host_probe(state)
                else:
                    local_build.require_no_pending_host_probe(state)

    def isolated(self, body, *arguments):
        prelude = '''
            import ctypes, errno, fcntl, json, os, resource, sys
            from pathlib import Path
            from unittest.mock import Mock, patch
            sys.path.insert(0, sys.argv[1])
            import run_mixin_fixture_matrix as m
            import local_build
            root = Path(sys.argv[2])
            api = m.linux_descriptor_api()
            native = api[1]
            real_pipe, real_duplicate, real_close = native.pipe2, native.fcntl, os.close
        '''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            completed = subprocess.run([sys.executable, '-I', '-S', '-c',
                textwrap.dedent(prelude) + textwrap.dedent(body), str(ROOT / 'scripts'),
                str(root), *arguments], stdin=subprocess.DEVNULL, capture_output=True,
                text=True, timeout=20)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            return json.loads((root / 'result.json').read_text())

    def test_native_pipe_and_duplicate_keep_identity_and_close_on_exec(self):
        import fcntl
        first, second = matrix.private_pipe()
        duplicate = None
        try:
            duplicate = matrix.duplicate_private_descriptor(first)
            self.assertEqual(len({first, second, duplicate}), 3)
            for descriptor in (first, second, duplicate):
                self.assertGreaterEqual(descriptor, 3)
                self.assertTrue(fcntl.fcntl(descriptor, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
            self.assertEqual(os.fstat(first), os.fstat(duplicate))
            self.assertEqual(os.write(second, b'native-pipe'), 11)
            self.assertEqual(os.read(duplicate, 11), b'native-pipe')
        finally:
            for descriptor in (first, second, duplicate):
                if descriptor is not None:
                    os.close(descriptor)

    def test_native_socketpair_keeps_datagrams_and_close_on_exec(self):
        import fcntl
        owner, probe = matrix.private_socketpair()
        try:
            self.assertNotEqual(owner.fileno(), probe.fileno())
            for channel in (owner, probe):
                self.assertTrue(fcntl.fcntl(channel, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
                channel.settimeout(1)
            self.assertEqual(owner.send(b'probe-request'), 13)
            self.assertEqual(probe.recv(32), b'probe-request')
            self.assertEqual(probe.send(b'probe-reply'), 11)
            self.assertEqual(owner.recv(32), b'probe-reply')
        finally:
            owner.close()
            probe.close()

    def test_actual_socketpair_refusal_retires_pipes_and_requires_confirmed_cleanup(self):
        body = '''
            entry, phase = sys.argv[3:]
            uncertain = phase == 'uncertain'
            real_socketpair = native.socketpair
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            limit = 64 if soft == resource.RLIM_INFINITY else min(64, soft)
            assert limit >= 16
            resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
            fillers, acquired, retired, refusals = [], [], [], []
            def pipe(slots, flags):
                if not acquired:
                    while True:
                        try: fillers.append(os.open(os.devnull, os.O_RDONLY))
                        except OSError as error:
                            assert error.errno == errno.EMFILE
                            break
                    for unused in range(5): real_close(fillers.pop())
                result = real_pipe(slots, flags)
                assert result == 0
                acquired.extend(slots)
                return result
            def socketpair(family, kind, protocol, slots):
                assert len(acquired) == 4
                result = real_socketpair(family, kind, protocol, slots)
                code = ctypes.get_errno()
                assert result == -1 and code == errno.EMFILE and list(slots) == [-1, -1]
                refusals.append(code)
                ctypes.set_errno(code)
                return result
            def close(descriptor):
                assert descriptor in acquired and descriptor not in retired
                real_close(descriptor)
                retired.append(descriptor)
                if uncertain and descriptor == acquired[0]:
                    raise OSError('pipe close result lost after socketpair refusal')
            observed = {}
            with patch.object(m, 'linux_descriptor_api', return_value=api), \\
                 patch.object(native, 'pipe2', side_effect=pipe), \\
                 patch.object(native, 'socketpair', side_effect=socketpair), \\
                 patch.object(m.os, 'close', side_effect=close), \\
                 patch.object(m.socket, 'socket') as wrap, \\
                 patch.object(m, 'subreaper_configuration'), \\
                 patch.object(m, 'require_linux_process_handles'), \\
                 patch.object(m, 'linux_probe_spawn_api', return_value=(ctypes,)), \\
                 patch.object(m, 'spawn_linux_probe') as spawn, \\
                 patch.object(m.subprocess, 'Popen') as launch, \\
                 patch.object(m, 'require_supported_host', side_effect=m.probe_linux_containment), \\
                 patch.object(local_build, 'require_supported_host', side_effect=m.probe_linux_containment):
                try:
                    if entry == 'runtime':
                        m.run_runtime(['unused'], cwd=root, env={}, timeout=1,
                            completion_path=root / 'cleanup.json', worker_observation=observed)
                    else:
                        local_build.initial_linux_preflight(root)
                except BaseException as error:
                    if uncertain: assert isinstance(error, m.ContainmentCleanupError)
                    else: assert type(error) is OSError and error.errno == errno.EMFILE
                else: raise AssertionError('native socketpair refusal was not observed')
            wrap.assert_not_called()
            spawn.assert_not_called()
            launch.assert_not_called()
            assert refusals == [errno.EMFILE] and sorted(acquired) == sorted(retired)
            for descriptor in acquired:
                try: os.fstat(descriptor)
                except OSError as error: assert error.errno == errno.EBADF
                else: raise AssertionError('known pipe survived native socketpair refusal')
            if entry == 'runtime':
                assert (root / 'cleanup.json').exists() is not uncertain
                if uncertain: assert observed == {}
                else:
                    receipt = m.matrix_state_record(root / 'cleanup.json')
                    assert receipt['worker_pid'] is None and receipt['worker_returncode'] is None
                    assert observed == {'worker_pid': None, 'worker_returncode': None}
            else:
                assert (root / 'host-preflight.json').exists() is uncertain
                if uncertain:
                    try: local_build.require_no_pending_host_probe(root)
                    except local_build.RecoveryRequired: pass
                    else: raise AssertionError('uncertain probe retirement allowed a retry')
                else: local_build.require_no_pending_host_probe(root)
            while fillers: real_close(fillers.pop())
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
            if not uncertain:
                code = m.run_runtime([sys.executable, '-I', '-S', '-c', 'raise SystemExit(7)'],
                    cwd=root, env=os.environ.copy(), timeout=5, completion_path=root / 'retry.json')
                retry = m.matrix_state_record(root / 'retry.json')
                assert code == retry['worker_returncode'] == 7 and retry['worker_pid'] > 0
            (root / 'result.json').write_text(json.dumps({'retired': len(retired),
                'retry_allowed': not uncertain}), encoding='ascii')
        '''
        for entry in ('runtime', 'host'):
            for phase in ('confirmed', 'uncertain'):
                with self.subTest(entry=entry, phase=phase):
                    self.assertEqual(self.isolated(body, entry, phase),
                                     {'retired': 4, 'retry_allowed': phase == 'confirmed'})

    def test_socketpair_populated_slots_or_lost_result_never_certify_nonacquisition(self):
        body = '''
            phase = sys.argv[3]
            real_socketpair = native.socketpair
            acquired, retired = [], []
            def socketpair(family, kind, protocol, slots):
                assert real_socketpair(family, kind, protocol, slots) == 0
                acquired.extend(slots)
                if phase == 'refusal':
                    ctypes.set_errno(errno.EMFILE)
                    return -1
                if phase == 'invalid': return None
                raise getattr(__import__('builtins'), phase)('native socketpair result lost')
            def close(descriptor):
                if descriptor in acquired:
                    assert descriptor not in retired
                    retired.append(descriptor)
                real_close(descriptor)
            observed = {}
            with patch.object(m, 'linux_descriptor_api', return_value=api), \\
                 patch.object(native, 'socketpair', side_effect=socketpair), \\
                 patch.object(m.os, 'close', side_effect=close), \\
                 patch.object(m.socket, 'socket') as wrap, \\
                 patch.object(m, 'subreaper_configuration'), \\
                 patch.object(m, 'require_linux_process_handles'), \\
                 patch.object(m, 'linux_probe_spawn_api', return_value=(ctypes,)), \\
                 patch.object(m, 'spawn_linux_probe') as spawn, \\
                 patch.object(m.subprocess, 'Popen') as launch, \\
                 patch.object(m, 'require_supported_host', side_effect=m.probe_linux_containment):
                try:
                    m.run_runtime(['unused'], cwd=root, env={}, timeout=1,
                        completion_path=root / 'cleanup.json', worker_observation=observed)
                except m.ContainmentCleanupError: pass
                else: raise AssertionError('unconfirmed socket result acquired retry authority')
            wrap.assert_not_called()
            spawn.assert_not_called()
            launch.assert_not_called()
            assert len(acquired) == 2 and sorted(acquired) == sorted(retired)
            assert not (root / 'cleanup.json').exists() and observed == {}
            for descriptor in acquired:
                try: os.fstat(descriptor)
                except OSError as error: assert error.errno == errno.EBADF
                else: raise AssertionError('known native socket survived rollback')
            (root / 'result.json').write_text(json.dumps({'retired': len(retired)}), encoding='ascii')
        '''
        for phase in ('refusal', 'invalid', 'MemoryError', 'OSError'):
            with self.subTest(phase=phase):
                self.assertEqual(self.isolated(body, phase), {'retired': 2})

    def test_actual_pipe_exhaustion_retires_known_endpoints_and_allows_retry(self):
        body = '''
            entry, fail_at = sys.argv[3], int(sys.argv[4])
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            limit = 64 if soft == resource.RLIM_INFINITY else min(64, soft)
            assert limit >= 16
            resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
            fillers, acquired, retired, refusals = [], [], [], []
            calls = 0
            def pipe(slots, flags):
                global calls
                calls += 1
                if calls == 1:
                    while True:
                        try: fillers.append(os.open(os.devnull, os.O_RDONLY))
                        except OSError as error:
                            assert error.errno == errno.EMFILE
                            break
                    for unused in range(1 if fail_at == 1 else 3):
                        real_close(fillers.pop())
                result = real_pipe(slots, flags)
                if result == -1:
                    code = ctypes.get_errno()
                    assert code == errno.EMFILE and list(slots) == [-1, -1]
                    refusals.append(code)
                    ctypes.set_errno(code)
                else:
                    assert result == 0
                    acquired.extend(slots)
                return result
            def close(descriptor):
                if descriptor in acquired: retired.append(descriptor)
                real_close(descriptor)
            observed = {}
            with patch.object(m, 'linux_descriptor_api', return_value=api), \\
                 patch.object(native, 'pipe2', side_effect=pipe), \\
                 patch.object(m.os, 'close', side_effect=close), \\
                 patch.object(m, 'subreaper_configuration'), \\
                 patch.object(m, 'require_linux_process_handles'), \\
                 patch.object(m, 'linux_probe_spawn_api', return_value=(ctypes,)), \\
                 patch.object(m, 'spawn_linux_probe') as spawn, \\
                 patch.object(m.subprocess, 'Popen') as launch, \\
                 patch.object(m, 'require_supported_host', side_effect=m.probe_linux_containment), \\
                 patch.object(local_build, 'require_supported_host', side_effect=m.probe_linux_containment):
                try:
                    if entry == 'runtime':
                        m.run_runtime(['unused'], cwd=root, env={}, timeout=1,
                            completion_path=root / 'cleanup.json', worker_observation=observed)
                    else:
                        local_build.initial_linux_preflight(root)
                except OSError as error: assert error.errno == errno.EMFILE
                else: raise AssertionError('native pipe exhaustion was not observed')
            spawn.assert_not_called()
            launch.assert_not_called()
            assert calls == fail_at and refusals == [errno.EMFILE]
            assert len(acquired) == 2 * (fail_at - 1) and sorted(retired) == sorted(acquired)
            for descriptor in acquired:
                try: os.fstat(descriptor)
                except OSError as error: assert error.errno == errno.EBADF
                else: raise AssertionError('preflight retained a pipe after confirmed refusal')
            if entry == 'runtime':
                receipt = m.matrix_state_record(root / 'cleanup.json')
                assert receipt['worker_pid'] is None and receipt['worker_returncode'] is None
                assert observed == {'worker_pid': None, 'worker_returncode': None}
            else:
                assert not (root / 'host-preflight.json').exists()
                local_build.require_no_pending_host_probe(root)
            while fillers: real_close(fillers.pop())
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
            first, second = m.private_pipe()
            assert first >= 3 and second >= 3
            real_close(first)
            real_close(second)
            code = m.run_runtime([sys.executable, '-I', '-S', '-c', 'raise SystemExit(7)'],
                cwd=root, env=os.environ.copy(), timeout=5, completion_path=root / 'retry.json')
            retry = m.matrix_state_record(root / 'retry.json')
            assert code == retry['worker_returncode'] == 7 and retry['worker_pid'] > 0
            (root / 'result.json').write_text(json.dumps({'refused_at': calls,
                'known_retired': len(retired), 'retry_succeeded': True}), encoding='ascii')
        '''
        for entry in ('runtime', 'host'):
            for fail_at in (1, 2):
                with self.subTest(entry=entry, fail_at=fail_at):
                    self.assertEqual(self.isolated(body, entry, str(fail_at)),
                        {'refused_at': fail_at, 'known_retired': 2 * (fail_at - 1),
                         'retry_succeeded': True})

    def test_actual_duplicate_refusal_requires_every_original_pipe_close(self):
        body = '''
            uncertain = sys.argv[3] == 'uncertain'
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            limit = 64 if soft == resource.RLIM_INFINITY else min(64, soft)
            resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
            fillers, acquired, retired, refusals = [], [], [], []
            def pipe(slots, flags):
                while True:
                    try: fillers.append(os.open(os.devnull, os.O_RDONLY))
                    except OSError as error:
                        assert error.errno == errno.EMFILE
                        break
                real_close(0)
                real_close(fillers.pop())
                result = real_pipe(slots, flags)
                assert result == 0 and slots[0] == 0
                acquired.extend(slots)
                return result
            def duplicate(descriptor, command, minimum):
                assert descriptor == 0 and command == fcntl.F_DUPFD_CLOEXEC and minimum == 3
                result = real_duplicate(descriptor, command, minimum)
                code = ctypes.get_errno()
                assert result == -1 and code == errno.EMFILE
                refusals.append(code)
                ctypes.set_errno(code)
                return result
            def close(descriptor):
                assert descriptor in acquired and descriptor not in retired
                real_close(descriptor)
                retired.append(descriptor)
                if uncertain and descriptor == 0:
                    raise OSError('native close result lost after retirement')
            observed = {}
            with patch.object(m, 'linux_descriptor_api', return_value=api), \\
                 patch.object(native, 'pipe2', side_effect=pipe), \\
                 patch.object(native, 'fcntl', side_effect=duplicate), \\
                 patch.object(m.os, 'close', side_effect=close), \\
                 patch.object(m.subprocess, 'Popen') as launch:
                try:
                    m.run_posix_runtime(['unused'], cwd=root, env={}, timeout=1,
                        check_cancellation=lambda: None, completion_path=root / 'cleanup.json',
                        worker_observation=observed)
                except BaseException as error:
                    if uncertain: assert isinstance(error, m.ContainmentCleanupError)
                    else: assert type(error) is OSError and error.errno == errno.EMFILE
                else: raise AssertionError('native duplicate exhaustion was not observed')
            launch.assert_not_called()
            assert refusals == [errno.EMFILE] and sorted(retired) == sorted(acquired)
            for descriptor in acquired:
                try: os.fstat(descriptor)
                except OSError as error: assert error.errno == errno.EBADF
                else: raise AssertionError('original pipe descriptor survived rollback')
            if uncertain:
                assert not (root / 'cleanup.json').exists() and observed == {}
            else:
                receipt = m.matrix_state_record(root / 'cleanup.json')
                assert receipt['worker_pid'] is None and receipt['worker_returncode'] is None
                assert observed == {'worker_pid': None, 'worker_returncode': None}
            while fillers: real_close(fillers.pop())
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
            if not uncertain:
                code = m.run_runtime([sys.executable, '-I', '-S', '-c', 'raise SystemExit(7)'],
                    cwd=root, env=os.environ.copy(), timeout=5, completion_path=root / 'retry.json')
                assert code == m.matrix_state_record(root / 'retry.json')['worker_returncode'] == 7
            (root / 'result.json').write_text(json.dumps({'known_retired': len(retired),
                'receipt': (root / 'cleanup.json').exists()}), encoding='ascii')
        '''
        for phase in ('confirmed', 'uncertain'):
            with self.subTest(phase=phase):
                self.assertEqual(self.isolated(body, phase),
                                 {'known_retired': 2, 'receipt': phase == 'confirmed'})

    def test_actual_configuration_duplicate_exhaustion_preserves_no_worker_proof(self):
        body = '''
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            limit = 64 if soft == resource.RLIM_INFINITY else min(64, soft)
            resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
            fillers, pipes, configuration, refusals = [], [], [], []
            def pipe(slots, flags):
                result = real_pipe(slots, flags)
                assert result == 0 and slots[0] >= 3 and slots[1] >= 3
                pipes.extend(slots)
                return result
            def duplicate(descriptor, command, minimum):
                assert descriptor >= 3 and descriptor not in pipes and len(pipes) == 4
                configuration.append(descriptor)
                while True:
                    try: fillers.append(os.open(os.devnull, os.O_RDONLY))
                    except OSError as error:
                        assert error.errno == errno.EMFILE
                        break
                result = real_duplicate(descriptor, command, minimum)
                code = ctypes.get_errno()
                assert result == -1 and code == errno.EMFILE
                refusals.append(code)
                ctypes.set_errno(code)
                return result
            observed = {}
            with patch.object(m, 'linux_descriptor_api', return_value=api), \\
                 patch.object(native, 'pipe2', side_effect=pipe), \\
                 patch.object(native, 'fcntl', side_effect=duplicate), \\
                 patch.object(m.subprocess, 'Popen') as launch:
                try:
                    m.run_posix_runtime(['unused'], cwd=root, env={}, timeout=1,
                        check_cancellation=lambda: None, completion_path=root / 'cleanup.json',
                        worker_observation=observed)
                except OSError as error: assert error.errno == errno.EMFILE
                else: raise AssertionError('native configuration duplicate refusal was not observed')
            launch.assert_not_called()
            assert len(configuration) == 1 and len(pipes) == 4 and refusals == [errno.EMFILE]
            for descriptor in pipes + configuration:
                try: os.fstat(descriptor)
                except OSError as error: assert error.errno == errno.EBADF
                else: raise AssertionError('an original configuration or control descriptor survived')
            receipt = m.matrix_state_record(root / 'cleanup.json')
            assert receipt['worker_pid'] is None and receipt['worker_returncode'] is None
            assert observed == {'worker_pid': None, 'worker_returncode': None}
            while fillers: real_close(fillers.pop())
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
            code = m.run_runtime([sys.executable, '-I', '-S', '-c', 'raise SystemExit(7)'],
                cwd=root, env=os.environ.copy(), timeout=5, completion_path=root / 'retry.json')
            retry = m.matrix_state_record(root / 'retry.json')
            assert code == retry['worker_returncode'] == 7 and retry['worker_pid'] > 0
            (root / 'result.json').write_text(json.dumps({'known_retired': 5,
                'retry_succeeded': True}), encoding='ascii')
        '''
        self.assertEqual(self.isolated(body), {'known_retired': 5, 'retry_succeeded': True})

    def test_pipe_refusal_with_populated_native_slots_never_certifies_nonacquisition(self):
        body = '''
            acquired, retired = [], []
            def pipe(slots, flags):
                assert real_pipe(slots, flags) == 0
                acquired.extend(slots)
                ctypes.set_errno(errno.EMFILE)
                return -1
            def close(descriptor):
                assert descriptor in acquired and descriptor not in retired
                retired.append(descriptor)
                real_close(descriptor)
            with patch.object(m, 'linux_descriptor_api', return_value=api), \\
                 patch.object(native, 'pipe2', side_effect=pipe), \\
                 patch.object(m.os, 'close', side_effect=close), \\
                 patch.object(m.subprocess, 'Popen') as launch:
                try:
                    m.run_posix_runtime(['unused'], cwd=root, env={}, timeout=1,
                        check_cancellation=lambda: None, completion_path=root / 'cleanup.json')
                except m.ContainmentCleanupError: pass
                else: raise AssertionError('populated pipe slots were certified absent')
            launch.assert_not_called()
            assert len(acquired) == 2 and sorted(acquired) == sorted(retired)
            assert not (root / 'cleanup.json').exists()
            (root / 'result.json').write_text(json.dumps({'known_retired': len(retired)}), encoding='ascii')
        '''
        self.assertEqual(self.isolated(body), {'known_retired': 2})

    def test_post_native_duplicate_handoff_failure_keeps_receipt_fenced(self):
        body = '''
            kind, phase = sys.argv[3:]
            hidden, armed, injected, close_calls, reused = [], [], [], [], []
            def duplicate(descriptor, command, minimum):
                result = real_duplicate(descriptor, command, minimum)
                assert result >= 3
                hidden.append(result)
                armed.append(True)
                return result
            def trace(frame, event, value):
                if frame.f_code is m.duplicate_private_descriptor.__code__ and event == 'line' and armed:
                    armed.clear()
                    injected.append(True)
                    raise getattr(__import__('builtins'), kind)('post-native success handoff failed')
                return trace
            def close(descriptor):
                real_close(descriptor)
                if descriptor in hidden:
                    close_calls.append(descriptor)
                    if phase == 'uncertain':
                        replacement = os.open(root / 'unrelated-after-close',
                            os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                        assert replacement == descriptor
                        reused.append(replacement)
                        raise OSError('duplicate close result lost after native retirement')
            observed = {}
            try:
                with patch.object(m, 'linux_descriptor_api', return_value=api), \\
                     patch.object(native, 'fcntl', side_effect=duplicate), \\
                     patch.object(m.os, 'close', side_effect=close), \\
                     patch.object(m.subprocess, 'Popen') as launch:
                    sys.settrace(trace)
                    try:
                        m.run_posix_runtime(['unused'], cwd=root, env={}, timeout=1,
                            check_cancellation=lambda: None, completion_path=root / 'cleanup.json',
                            worker_observation=observed)
                    except m.ContainmentCleanupError: pass
                    else: raise AssertionError('post-native handoff failure acquired retry authority')
                    finally: sys.settrace(None)
                launch.assert_not_called()
                assert injected == [True] and len(hidden) == 1 and observed == {}
                assert close_calls == hidden
                if phase == 'uncertain':
                    assert reused == hidden
                    os.write(reused[0], b'unrelated owner retained')
                else:
                    try: os.fstat(hidden[0])
                    except OSError as error: assert error.errno == errno.EBADF
                    else: raise AssertionError('assigned duplicate survived a failed return handoff')
                assert not (root / 'cleanup.json').exists()
                assert not (root / 'cleanup.json.process.json').exists()
            finally:
                sys.settrace(None)
                for descriptor in hidden:
                    try: os.fstat(descriptor)
                    except OSError as error: assert error.errno == errno.EBADF
                    else: real_close(descriptor)
            (root / 'result.json').write_text(json.dumps({'injected': len(injected), 'receipt': False}), encoding='ascii')
        '''
        for kind in ('MemoryError', 'OSError'):
            for phase in ('confirmed', 'uncertain'):
                with self.subTest(kind=kind, phase=phase):
                    self.assertEqual(self.isolated(body, kind, phase), {'injected': 1, 'receipt': False})

    def test_relocation_caller_handoff_keeps_duplicate_under_rollback_ownership(self):
        body = '''
            kind = sys.argv[3]
            acquired, retired, armed, injected = [], [], [], []
            real_close(0)
            def pipe(slots, flags):
                assert real_pipe(slots, flags) == 0
                assert slots[0] == 0
                acquired.extend(slots)
                return 0
            def duplicate(descriptor, command, minimum):
                result = real_duplicate(descriptor, command, minimum)
                assert result >= 3
                acquired.append(result)
                armed.append(True)
                return result
            def trace(frame, event, value):
                if frame.f_code is m.private_pipe.__code__ and event == 'line' and armed:
                    armed.clear()
                    injected.append(True)
                    raise getattr(__import__('builtins'), kind)('caller slot handoff interrupted')
                return trace
            def close(descriptor):
                assert descriptor in acquired and descriptor not in retired
                real_close(descriptor)
                retired.append(descriptor)
            observed = {}
            with patch.object(m, 'linux_descriptor_api', return_value=api), \\
                 patch.object(native, 'pipe2', side_effect=pipe), \\
                 patch.object(native, 'fcntl', side_effect=duplicate), \\
                 patch.object(m.os, 'close', side_effect=close), \\
                 patch.object(m.subprocess, 'Popen') as launch:
                sys.settrace(trace)
                try:
                    m.run_posix_runtime(['unused'], cwd=root, env={}, timeout=1,
                        check_cancellation=lambda: None, completion_path=root / 'cleanup.json',
                        worker_observation=observed)
                except getattr(__import__('builtins'), kind): pass
                else: raise AssertionError('caller handoff interruption was not observed')
                finally: sys.settrace(None)
            launch.assert_not_called()
            assert injected == [True] and len(acquired) == 3
            assert sorted(acquired) == sorted(retired)
            for descriptor in acquired:
                try: os.fstat(descriptor)
                except OSError as error: assert error.errno == errno.EBADF
                else: raise AssertionError('caller handoff discarded a known descriptor owner')
            receipt = m.matrix_state_record(root / 'cleanup.json')
            assert receipt['worker_pid'] is None and receipt['worker_returncode'] is None
            assert observed == {'worker_pid': None, 'worker_returncode': None}
            (root / 'result.json').write_text(json.dumps({'retired': len(retired),
                'confirmed_no_worker': True}), encoding='ascii')
        '''
        for kind in ('MemoryError', 'OSError'):
            with self.subTest(kind=kind):
                self.assertEqual(self.isolated(body, kind), {'retired': 3, 'confirmed_no_worker': True})

    def test_rollback_slot_read_failure_fences_receipt_and_retires_other_known_owner(self):
        body = '''
            from types import SimpleNamespace
            failed_index, kind = int(sys.argv[3]), sys.argv[4]
            acquired, retired, injected = [], [], []
            fillers = [os.open(os.devnull, os.O_RDONLY) for unused in range(270)]
            class Slots:
                def __init__(self, *values):
                    self.raw = (ctypes.c_int * 2)(*values)
                    self.armed = False
                def __getitem__(self, index):
                    if self.armed and index == failed_index:
                        self.armed = False
                        injected.append(index)
                        raise getattr(__import__('builtins'), kind)('native slot read failed during rollback')
                    return self.raw[index]
                def __setitem__(self, index, value):
                    self.raw[index] = value
            class Integer:
                def __mul__(self, count):
                    assert count == 2
                    return Slots
            wrapped_api = (SimpleNamespace(c_int=Integer(), get_errno=ctypes.get_errno),
                           native, api[2])
            def pipe(slots, flags):
                assert real_pipe(slots.raw, flags) == 0
                acquired.extend(slots.raw)
                assert min(acquired) > 256
                slots.armed = True
                raise OSError('native pipe return lost after acquisition')
            def close(descriptor):
                assert descriptor in acquired and descriptor not in retired
                retired.append(descriptor)
                real_close(descriptor)
            observed = {}
            try:
                with patch.object(m, 'linux_descriptor_api', return_value=wrapped_api), \\
                     patch.object(native, 'pipe2', side_effect=pipe), \\
                     patch.object(m.os, 'close', side_effect=close), \\
                     patch.object(m.subprocess, 'Popen') as launch:
                    try:
                        m.run_posix_runtime(['unused'], cwd=root, env={}, timeout=1,
                            check_cancellation=lambda: None, completion_path=root / 'cleanup.json',
                            worker_observation=observed)
                    except m.ContainmentCleanupError: pass
                    else: raise AssertionError('unreadable native ownership acquired retry authority')
                launch.assert_not_called()
                assert injected == [failed_index] and len(acquired) == 2
                assert retired == [acquired[1 - failed_index]]
                assert not (root / 'cleanup.json').exists() and observed == {}
                os.fstat(acquired[failed_index])
            finally:
                for descriptor in acquired + fillers:
                    if descriptor not in retired: real_close(descriptor)
            (root / 'result.json').write_text(json.dumps({'retired_known_owner': len(retired),
                'receipt': False}), encoding='ascii')
        '''
        for failed_index in (0, 1):
            for kind in ('MemoryError', 'OSError'):
                with self.subTest(failed_index=failed_index, kind=kind):
                    self.assertEqual(self.isolated(body, str(failed_index), kind),
                                     {'retired_known_owner': 1, 'receipt': False})


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux subreaper ownership')
class LinuxDescendantCleanupTests(unittest.TestCase):
    def test_guardian_close_error_reporting_cannot_skip_cleanup(self):
        for source_failed in (False, True):
            with self.subTest(source_failed=source_failed), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                receipt = root / 'cleanup.json'
                guardian = Mock(returncode=0)
                guardian.wait.return_value = 0
                configuration = Mock()
                closed = []
                failure = OSError('controlled close result unavailable')

                def close(descriptor):
                    closed.append(descriptor)
                    if descriptor == 11 and not source_failed:
                        raise failure

                def wait(process, descriptor, state, timeout, cancellation, *, completion=False):
                    if completion:
                        state['completed'] = True
                    return 0

                class BoundedCleanupError(matrix.ContainmentCleanupError):
                    def __init__(self, message):
                        if 12 not in closed or (not source_failed and not guardian.wait.called):
                            raise MemoryError('cannot allocate a close diagnostic during cleanup')
                        super().__init__(message)

                if source_failed:
                    configuration.close.side_effect = failure
                with patch.object(matrix, 'private_pipe', side_effect=[(10, 11), (12, 13)]), \
                     patch.object(matrix.tempfile, 'TemporaryFile', return_value=configuration), \
                     patch.object(matrix, 'duplicate_private_descriptor',
                                  side_effect=OSError('controlled duplication refusal') if source_failed else None,
                                  return_value=14), \
                     patch.object(matrix.os, 'close', side_effect=close), \
                     patch.object(matrix.subprocess, 'Popen', return_value=guardian) as launch, \
                     patch.object(matrix, 'wait_for_guardian', side_effect=wait) as wait_result, \
                     patch.object(matrix, 'ContainmentCleanupError', BoundedCleanupError), \
                     patch.object(matrix, 'verified_process_cleanup') as prove:
                    with self.assertRaisesRegex(BoundedCleanupError, 'cleanup is unconfirmed') as caught:
                        matrix.run_posix_runtime(['fixture'], cwd=root, env={}, timeout=1,
                            check_cancellation=lambda: None, completion_path=receipt)
                self.assertIn(failure, caught.exception.cleanup_errors)
                self.assertCountEqual(closed, (10, 11, 12, 13) if source_failed else (10, 11, 12, 13, 14))
                configuration.close.assert_called_once()
                if source_failed:
                    launch.assert_not_called()
                    wait_result.assert_not_called()
                else:
                    launch.assert_called_once()
                    guardian.wait.assert_called_once()
                    self.assertTrue(wait_result.call_args.kwargs['completion'])
                prove.assert_not_called()
                self.assertFalse(receipt.exists())

    def test_unreturned_descriptor_acquisitions_never_publish_empty_cleanup(self):
        driver = (
            'import fcntl,json,os,resource,sys\nfrom pathlib import Path\nfrom unittest.mock import patch\n'
            'sys.path.insert(0,sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root,phase,kind=Path(sys.argv[2]),sys.argv[3],sys.argv[4]\n'
            'soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)\n'
            'limit=256 if soft==resource.RLIM_INFINITY else min(256,soft)\n'
            'resource.setrlimit(resource.RLIMIT_NOFILE,(limit,hard))\n'
            'api=m.linux_descriptor_api(); native=api[1]\n'
            'real_pipe,real_fcntl,real_close=native.pipe2,native.fcntl,os.close\n'
            'hidden=[]\nobserved={}\n'
            'if phase=="relocation": os.close(0)\n'
            'def pipe(slots,flags):\n'
            '    result=real_pipe(slots,flags); assert result==0\n'
            '    if phase=="pipe":\n'
            '        hidden.extend(slots); raise getattr(__import__("builtins"),kind)("pipe result lost after acquisition")\n'
            '    return result\n'
            'def duplicate(descriptor,operation,minimum):\n'
            '    assert operation==fcntl.F_DUPFD_CLOEXEC and minimum==3\n'
            '    value=real_fcntl(descriptor,operation,minimum); hidden.append(value)\n'
            '    raise getattr(__import__("builtins"),kind)("duplicate result lost after acquisition")\n'
            'try:\n'
            '    with patch.object(m,"linux_descriptor_api",return_value=api),'
            'patch.object(native,"pipe2",side_effect=pipe),patch.object(native,"fcntl",side_effect=duplicate),'
            'patch.object(m.subprocess,"Popen") as launch:\n'
            '        try: m.run_posix_runtime(["unused"],cwd=root,env={},timeout=1,check_cancellation=lambda:None,'
            'completion_path=root/"cleanup.json",worker_observation=observed)\n'
            '        except m.ContainmentCleanupError: pass\n'
            '        else: raise AssertionError("unknown acquisition was certified")\n'
            '    launch.assert_not_called(); assert observed=={}\n'
            '    assert hidden and not (root/"cleanup.json").exists()\n'
            '    assert not (root/"cleanup.json.process.json").exists()\n'
            '    for descriptor in hidden:\n'
            '        if phase!="pipe": os.fstat(descriptor); continue\n'
            '        try: os.fstat(descriptor)\n'
            '        except OSError as error: assert error.errno==__import__("errno").EBADF\n'
            '        else: raise AssertionError("retained native pipe slot was not retired")\n'
            'finally:\n'
            '    if phase!="pipe":\n'
            '        for descriptor in hidden: real_close(descriptor)\n')
        for phase in ('pipe', 'relocation', 'configuration'):
            for kind in ('MemoryError', 'OSError'):
                with self.subTest(phase=phase, kind=kind), tempfile.TemporaryDirectory() as temporary:
                    completed = subprocess.run([sys.executable, '-I', '-S', '-c', driver,
                        str(ROOT / 'scripts'), str(Path(temporary).resolve()), phase, kind],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
                    self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_argument_preparation_failure_precedes_guardian_launch_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            receipt, observed = root / 'cleanup.json', {}
            before = set(os.listdir('/proc/self/fd'))
            with patch.object(matrix, 'linux_interpreter_environment',
                              side_effect=MemoryError('environment preparation refused')) as prepare, \
                 patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(MemoryError, 'environment preparation refused'):
                    matrix.run_posix_runtime(['unused'], cwd=root, env={}, timeout=1,
                        check_cancellation=lambda: None, completion_path=receipt, worker_observation=observed)
            prepare.assert_called_once()
            launch.assert_not_called()
            self.assertEqual(set(os.listdir('/proc/self/fd')), before)
            self.assertEqual(observed, {'worker_pid': None, 'worker_returncode': None})
            self.assertIsNone(matrix.matrix_state_record(receipt)['worker_pid'])

    def test_argument_preparation_failure_precedes_worker_launch_admission(self):
        driver = (
            'import json,os,sys,tempfile\nfrom pathlib import Path\nfrom unittest.mock import patch\n'
            'sys.path.insert(0,sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root=Path(sys.argv[2]); owner_read,owner_write=os.pipe(); result_read,result_write=os.pipe()\n'
            'configuration=tempfile.TemporaryFile(); config=os.dup(configuration.fileno()); configuration.close()\n'
            'with patch.object(m,"linux_interpreter_environment",side_effect=MemoryError("environment refused")) as prepare,'
            'patch.object(m.subprocess,"Popen") as launch:\n'
            '    assert m.posix_guardian(owner_read,result_write,config,root/"cleanup.process.json")==1\n'
            'prepare.assert_called_once(); launch.assert_not_called(); os.close(owner_write)\n'
            'with os.fdopen(result_read,"rb") as output: messages=[json.loads(line) for line in output]\n'
            'assert any(record["event"]=="completed" for record in messages)\n'
            'proof=json.loads((root/"cleanup.process.json").read_text())\n'
            'assert proof["worker_pid"] is None and proof["worker_returncode"] is None\n'
            'assert proof["status"]=="processes-stopped-and-reaped"\n')
        with tempfile.TemporaryDirectory() as temporary:
            completed = subprocess.run([sys.executable, '-I', '-S', '-c', driver,
                str(ROOT / 'scripts'), str(Path(temporary).resolve())],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_final_receipt_compares_sidecar_with_independently_received_exit_result(self):
        for scenario in ('completed-match', 'completed-mismatch', 'lost-ack-match',
                         'lost-ack-no-result', 'operational-error-match'):
            for with_observation in (False, True):
                with self.subTest(scenario=scenario, observation=with_observation), \
                     tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary).resolve()
                    receipt = root / 'cleanup.json'
                    observation = {} if with_observation else None
                    original_wait = matrix.wait_for_guardian
                    class Guardian:
                        pid = os.getpid()
                        args = ['controlled-guardian']
                        returncode = None
                        def wait(self, timeout):
                            self.returncode = 0
                            return 0
                    guardian = Guardian()
                    def wait(process, stream, state, timeout, cancellation, *, completion=False):
                        if not completion:
                            state['worker'] = 123
                            if observation is not None:
                                observation['worker_pid'] = 123
                            if scenario in ('lost-ack-match', 'operational-error-match'):
                                state['returncode'] = 7
                                if observation is not None:
                                    observation['worker_returncode'] = 7
                                return 7
                            raise subprocess.TimeoutExpired(['worker'], timeout)
                        matrix.write_cleanup_receipt(matrix.process_cleanup_path(receipt), 123,
                            0 if scenario == 'completed-mismatch' else 7, process_only=True)
                        if scenario.startswith('completed-'):
                            state['buffer'] = (json.dumps({'event': 'completed', 'supervisor_pid': guardian.pid,
                                'worker_pid': 123, 'worker_returncode': 7}) + '\n').encode('ascii')
                            return original_wait(process, stream, state, timeout, cancellation, completion=True)
                        if scenario == 'operational-error-match':
                            state['buffer'] = b'{"event":"error"}\n' + (json.dumps({
                                'event': 'completed', 'supervisor_pid': guardian.pid,
                                'worker_pid': 123, 'worker_returncode': 7}) + '\n').encode('ascii')
                        with patch.object(matrix, 'pipe_readable', return_value=True), \
                             patch.object(matrix.os, 'read', return_value=b''):
                            result = original_wait(process, stream, state, timeout, cancellation, completion=True)
                        if scenario == 'operational-error-match':
                            completed_error_states.append(dict(state))
                        return result
                    completed_error_states = []
                    with patch.object(matrix.subprocess, 'Popen', return_value=guardian), \
                         patch.object(matrix, 'wait_for_guardian', side_effect=wait):
                        with self.assertRaises((subprocess.TimeoutExpired, RuntimeError)):
                            matrix.run_posix_runtime(['unused'], cwd=root, env={}, timeout=1,
                                check_cancellation=lambda: None, completion_path=receipt,
                                worker_observation=observation)
                    permitted = scenario in ('completed-match', 'lost-ack-match', 'operational-error-match')
                    self.assertEqual(receipt.exists(), permitted)
                    if permitted:
                        self.assertEqual(matrix.matrix_state_record(receipt)['worker_returncode'], 7)
                    if observation is not None and scenario.startswith('completed-'):
                        self.assertEqual(observation, {'worker_pid': 123, 'worker_returncode': 7})
                    if observation is not None and scenario == 'lost-ack-no-result':
                        self.assertEqual(observation, {'worker_pid': 123})
                    if scenario == 'operational-error-match':
                        self.assertEqual(len(completed_error_states), 1)
                        self.assertTrue(completed_error_states[0]['error'])
                        self.assertTrue(completed_error_states[0]['completed'])
                        self.assertFalse(completed_error_states[0].get('invalid_result', False))

    def test_late_process_proof_after_cleanup_wait_cannot_clear_matrix_fence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            receipt_paths = []
            class Guardian:
                pid = os.getpid()
                args = ['controlled-guardian']
                returncode = None
                def wait(self, timeout):
                    matrix.write_cleanup_receipt(matrix.process_cleanup_path(receipt_paths[0]),
                                                 123, 7, process_only=True)
                    self.returncode = 0
                    return 0
            def popen(command, **options):
                # The command contains the process-only path; retain its exact
                # paired final name without deriving a new attempt identity.
                receipt_paths.append(Path(command[-1].removesuffix('.process.json')))
                return Guardian()
            def wait(process, stream, state, timeout, cancellation, *, completion=False):
                if completion:
                    self.assertFalse(matrix.process_cleanup_path(receipt_paths[0]).exists())
                    raise subprocess.TimeoutExpired(process.args, timeout)
                state.update(worker=123, returncode=7)
                state['worker_observation'].update(worker_pid=123, worker_returncode=7)
                return 7
            with matrix.matrix_session(root) as directory:
                with patch.object(matrix, 'require_supported_host'), \
                     patch.object(matrix.subprocess, 'Popen', side_effect=popen), \
                     patch.object(matrix, 'wait_for_guardian', side_effect=wait):
                    with self.assertRaises(matrix.MatrixRecoveryRequired):
                        matrix.run_matrix_runtime(directory, 25, ['unused'], cwd=root, env={}, timeout=1)
                record = matrix.matrix_state_record(directory / 'active.json')
                receipt = directory / record['receipt']
                self.assertEqual(receipt_paths, [receipt])
                self.assertFalse(receipt.exists())
                self.assertTrue(matrix.process_cleanup_path(receipt).exists())
                before = (directory / 'active.json').read_bytes()
            with self.assertRaises(matrix.MatrixRecoveryRequired):
                with matrix.matrix_session(root):
                    self.fail('late process-only proof authorized another matrix runtime')
            self.assertEqual((directory / 'active.json').read_bytes(), before)

    def test_sidecar_verification_must_finish_before_the_cleanup_deadline(self):
        for verified_at in (34.999, 35, 36):
            with self.subTest(verified_at=verified_at), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                receipt_paths, clock = [], [0.0]
                original_verify = matrix.verified_process_cleanup
                class Guardian:
                    pid = os.getpid()
                    args = ['controlled-guardian']
                    returncode = None
                    def wait(self, timeout):
                        self.returncode = 0
                        return 0
                def popen(command, **options):
                    receipt_paths.append(Path(command[-1].removesuffix('.process.json')))
                    return Guardian()
                def wait(process, stream, state, timeout, cancellation, *, completion=False):
                    if not completion:
                        state.update(worker=123, returncode=7)
                        state['worker_observation'].update(worker_pid=123, worker_returncode=7)
                        return 7
                    state['completed'] = True
                    matrix.write_cleanup_receipt(matrix.process_cleanup_path(receipt_paths[0]),
                                                 123, 7, process_only=True)
                def verify(path, process, state):
                    proof = original_verify(path, process, state)
                    clock[0] = verified_at
                    return proof
                with matrix.matrix_session(root) as directory:
                    with patch.object(matrix, 'require_supported_host'), \
                         patch.object(matrix.subprocess, 'Popen', side_effect=popen), \
                         patch.object(matrix, 'wait_for_guardian', side_effect=wait), \
                         patch.object(matrix, 'verified_process_cleanup', side_effect=verify), \
                         patch.object(matrix.time, 'monotonic', side_effect=lambda: clock[0]):
                        if verified_at < 35:
                            self.assertEqual(matrix.run_matrix_runtime(directory, 25, ['unused'],
                                cwd=root, env={}, timeout=1), 7)
                        else:
                            with self.assertRaises(matrix.MatrixRecoveryRequired):
                                matrix.run_matrix_runtime(directory, 25, ['unused'],
                                                          cwd=root, env={}, timeout=1)
                    receipt = receipt_paths[0]
                    self.assertTrue(matrix.process_cleanup_path(receipt).exists())
                    self.assertEqual(receipt.exists(), verified_at < 35)
                    self.assertEqual((directory / 'active.json').exists(), verified_at >= 35)
                    if verified_at >= 35:
                        before = (directory / 'active.json').read_bytes()
                if verified_at >= 35:
                    with self.assertRaises(matrix.MatrixRecoveryRequired):
                        with matrix.matrix_session(root):
                            self.fail('late sidecar validation authorized another matrix runtime')
                    self.assertEqual((directory / 'active.json').read_bytes(), before)

    def test_conflicting_guardian_results_cannot_clear_the_matrix_fence(self):
        for conflicting_event in ('exited', 'completed', 'duplicate-started', 'different-started',
                                  'malformed-json', 'non-object-message', 'oversized-frame',
                                  'duplicate-fields', 'data-after-completed'):
            with self.subTest(event=conflicting_event), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                receipt_paths = []
                frame_reads, frame_errors = [], []
                original_wait = matrix.wait_for_guardian
                class Guardian:
                    pid = os.getpid()
                    args = ['controlled-guardian']
                    returncode = None
                    def wait(self, timeout):
                        self.returncode = 0
                        return 0
                def popen(command, **options):
                    receipt_paths.append(Path(command[-1].removesuffix('.process.json')))
                    return Guardian()
                def wait(process, stream, state, timeout, cancellation, *, completion=False):
                    if not completion:
                        records = [{'event': 'started', 'pid': 123},
                                   {'event': 'exited', 'returncode': 7}]
                        if conflicting_event == 'exited':
                            records.append({'event': 'exited', 'returncode': 0})
                        elif conflicting_event == 'completed':
                            records.append({'event': 'completed', 'supervisor_pid': process.pid,
                                            'worker_pid': 123, 'worker_returncode': 0})
                        elif conflicting_event in ('duplicate-started', 'different-started'):
                            records.append({'event': 'started',
                                            'pid': 123 if conflicting_event == 'duplicate-started' else 456})
                        elif conflicting_event == 'non-object-message':
                            records.append([])
                        state['buffer'] = ''.join(json.dumps(record) + '\n' for record in records).encode('ascii')
                        if conflicting_event == 'malformed-json':
                            state['buffer'] += b'{\n'
                        elif conflicting_event == 'duplicate-fields':
                            state['buffer'] += b'{"event":"exited","returncode":7,"returncode":7}\n'
                    else:
                        matrix.write_cleanup_receipt(matrix.process_cleanup_path(receipt_paths[0]),
                                                     123, 7, process_only=True)
                        if conflicting_event in ('duplicate-fields', 'data-after-completed'):
                            state['buffer'] += (json.dumps({'event': 'completed', 'supervisor_pid': process.pid,
                                                            'worker_pid': 123, 'worker_returncode': 7}) + '\n').encode()
                            if conflicting_event == 'data-after-completed':
                                state['buffer'] += b'unfinished\n'
                        if conflicting_event == 'oversized-frame':
                            chunks = iter([b'x' * 1024] * 4 + [b'x', b''])
                            def read(descriptor, size):
                                chunk = next(chunks)
                                self.assertLessEqual(len(chunk), size)
                                frame_reads.append((size, len(chunk)))
                                return chunk
                            with patch.object(matrix, 'pipe_readable', return_value=True), \
                                 patch.object(matrix.os, 'read', side_effect=read):
                                try:
                                    return original_wait(process, stream, state, timeout, cancellation, completion=True)
                                except RuntimeError as error:
                                    frame_errors.append(str(error))
                                    raise
                    return original_wait(process, stream, state, timeout, cancellation, completion=completion)
                with matrix.matrix_session(root) as directory:
                    with patch.object(matrix, 'require_supported_host'), \
                         patch.object(matrix.subprocess, 'Popen', side_effect=popen), \
                         patch.object(matrix, 'wait_for_guardian', side_effect=wait):
                        with self.assertRaises((RuntimeError, ValueError, TypeError, AttributeError)) as caught:
                            matrix.run_matrix_runtime(directory, 25, ['unused'], cwd=root, env={}, timeout=1)
                    receipt = receipt_paths[0]
                    self.assertFalse(receipt.exists())
                    self.assertIsInstance(caught.exception, matrix.MatrixRecoveryRequired)
                    self.assertEqual(matrix.matrix_state_record(matrix.process_cleanup_path(receipt))['worker_returncode'], 7)
                    observation = matrix.matrix_state_record(directory / 'observed.json')
                    self.assertEqual(observation['worker_observation'], {'worker_pid': 123, 'worker_returncode': 7})
                    before = (directory / 'active.json').read_bytes()
                with self.assertRaises(matrix.MatrixRecoveryRequired):
                    with matrix.matrix_session(root):
                        self.fail('conflicting exit evidence authorized another matrix runtime')
                self.assertEqual((directory / 'active.json').read_bytes(), before)

                if conflicting_event == 'oversized-frame':
                    self.assertEqual(frame_reads, [(1024, 1024)] * 4 + [(1024, 1)])
                    self.assertEqual(frame_errors, ['oversized process guardian result'])

    def test_guardian_decoder_recursion_failure_fences_sidecar_acceptance(self):
        class Guardian:
            pid = os.getpid()
            args = ['controlled-guardian']
        state = {'buffer': b'{"event":"error"}\n', 'worker': 123,
                 'returncode': 7, 'completed': False}
        decoder_failure = RecursionError('controlled decoder recursion failure')
        with patch.object(matrix.json, 'loads', side_effect=decoder_failure):
            with self.assertRaisesRegex(RuntimeError, 'invalid process guardian control message') as caught:
                matrix.wait_for_guardian(Guardian(), -1, state, 1, lambda: None, completion=True)
        self.assertIs(caught.exception.__cause__, decoder_failure)
        self.assertTrue(state['invalid_result'])
        with patch.object(matrix, 'matrix_state_record') as read_sidecar:
            with self.assertRaisesRegex(matrix.ContainmentCleanupError, 'invalid or inconsistent'):
                matrix.verified_process_cleanup(Path('unused-process-proof.json'), Guardian(), state)
        read_sidecar.assert_not_called()

    def test_preflight_error_recording_cannot_bypass_later_resource_retirement(self):
        import ctypes
        for phase in ('append', 'aggregation'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                receipt, observed = root / 'cleanup.json', {}
                descriptors, channels, events, injected = [], [], [], []
                native_close = os.close
                original = KeyboardInterrupt('controlled preflight cancellation')
                close_failure = OSError('owner close outcome is unconfirmed')
                recording_failure = MemoryError('controlled cleanup diagnostic allocation failure')
                class Failures(list):
                    def append(self, error):
                        if phase == 'append':
                            raise recording_failure
                        return super().append(error)
                    def __iter__(self):
                        if phase == 'aggregation':
                            raise recording_failure
                        return super().__iter__()
                def trace(frame, event, argument):
                    if (frame.f_code is matrix.probe_linux_containment.__code__ and event == 'line' and
                            not injected and type(frame.f_locals.get('failures')) is list):
                        frame.f_locals['failures'] = Failures(frame.f_locals['failures'])
                        injected.append(True)
                    return trace
                def pipe():
                    pair = os.pipe()
                    descriptors.extend(pair)
                    return pair
                class Channel:
                    def __init__(self, name):
                        self.name = name
                        self.descriptor = os.open(os.devnull, os.O_RDONLY)
                        channels.append(self)
                    def settimeout(self, timeout):
                        pass
                    def fileno(self):
                        return self.descriptor
                    def close(self):
                        events.append(('channel', self.name))
                        descriptor, self.descriptor = self.descriptor, None
                        native_close(descriptor)
                def spawn(api, retained, ready_write, owner_read, channel):
                    retained.value = os.open(os.devnull, os.O_RDONLY)
                    descriptors.append(retained.value)
                    raise original
                def close(descriptor):
                    events.append(('descriptor', descriptor))
                    native_close(descriptor)
                    if descriptor == descriptors[3]:
                        raise close_failure
                caught = None
                try:
                    with patch.object(matrix, 'require_supported_host', side_effect=matrix.probe_linux_containment), \
                         patch.object(matrix, 'subreaper_configuration'), \
                         patch.object(matrix, 'require_linux_process_handles'), \
                         patch.object(matrix, 'linux_probe_spawn_api', return_value=(ctypes,)), \
                         patch.object(matrix, 'private_pipe', side_effect=pipe), \
                         patch.object(matrix, 'private_socketpair', side_effect=lambda: (Channel('owner'), Channel('probe'))), \
                         patch.object(matrix, 'spawn_linux_probe', side_effect=spawn), \
                         patch.object(matrix, 'reap_linux_probe', return_value=True) as reap, \
                         patch.object(matrix.signal, 'pidfd_send_signal') as terminate, \
                         patch.object(matrix.os, 'close', side_effect=close), \
                         patch.object(matrix.subprocess, 'Popen') as launch:
                        sys.settrace(trace)
                        try:
                            matrix.run_runtime(['unused'], cwd=root, env={}, timeout=1,
                                               completion_path=receipt, worker_observation=observed)
                        except BaseException as error:
                            caught = error
                        finally:
                            sys.settrace(None)
                    self.assertEqual(injected, [True])
                    self.assertIsInstance(caught, matrix.ContainmentCleanupError)
                    self.assertIs(caught.__cause__, close_failure)
                    self.assertEqual(events, [('descriptor', descriptors[3]),
                        *[('descriptor', value) for value in descriptors[:3]],
                        ('descriptor', descriptors[4]), ('channel', 'owner'), ('channel', 'probe')])
                    terminate.assert_called_once_with(descriptors[4], signal.SIGKILL)
                    reap.assert_called_once_with(descriptors[4], matrix.PROBE_KILL_TIMEOUT)
                    launch.assert_not_called()
                    self.assertFalse(receipt.exists())
                    self.assertEqual(observed, {})
                    for descriptor in descriptors:
                        with self.assertRaises(OSError):
                            os.fstat(descriptor)
                finally:
                    sys.settrace(None)
                    for channel in channels:
                        if channel.descriptor is not None:
                            native_close(channel.descriptor)
                    for descriptor in descriptors:
                        try:
                            os.fstat(descriptor)
                        except OSError:
                            pass
                        else:
                            native_close(descriptor)

    def test_unowned_socket_wrapper_descriptor_cannot_publish_empty_cleanup(self):
        import ctypes
        for failure_type in (MemoryError, OSError):
            with self.subTest(failure=failure_type.__name__), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                receipt = root / 'cleanup.json'
                hidden, acquired_pipes, observed = [], [], {}
                original_pipe = matrix.private_pipe
                def pipe():
                    pair = original_pipe()
                    acquired_pipes.extend(pair)
                    return pair
                def wrapper(family, kind, protocol, descriptor):
                    os.fstat(descriptor)
                    hidden.append(descriptor)
                    raise failure_type('socket wrapper failed after raw endpoint detach')
                try:
                    with patch.object(matrix, 'require_supported_host', side_effect=matrix.probe_linux_containment), \
                         patch.object(matrix, 'subreaper_configuration'), \
                         patch.object(matrix, 'require_linux_process_handles'), \
                         patch.object(matrix, 'linux_probe_spawn_api', return_value=(ctypes,)), \
                         patch.object(matrix, 'private_pipe', side_effect=pipe), \
                         patch.object(matrix.socket, 'socket', side_effect=wrapper) as wrap, \
                         patch.object(matrix, 'spawn_linux_probe') as spawn, \
                         patch.object(matrix.subprocess, 'Popen') as launch:
                        with self.assertRaises((matrix.ContainmentCleanupError, failure_type)) as caught:
                            matrix.run_runtime(['unused'], cwd=root, env={}, timeout=1,
                                               completion_path=receipt, worker_observation=observed)
                    wrap.assert_called_once()
                    spawn.assert_not_called()
                    launch.assert_not_called()
                    self.assertEqual(len(hidden), 1)
                    self.assertFalse(receipt.exists())
                    self.assertIsInstance(caught.exception, matrix.ContainmentCleanupError)
                    self.assertIn('socket acquisition', str(caught.exception))
                    self.assertEqual(observed, {})
                    self.assertFalse(matrix.process_cleanup_path(receipt).exists())
                    for descriptor in acquired_pipes:
                        with self.assertRaises(OSError):
                            os.fstat(descriptor)
                    os.fstat(hidden[0])
                finally:
                    for descriptor in hidden:
                        os.close(descriptor)

    def test_preflight_close_failures_attempt_every_resource_and_preserve_uncertainty(self):
        import ctypes
        cases = [('confirmed', None, False)] + [
            (phase, failure_type, after_close)
            for phase in ('owner-write', 'remaining-pipe', 'socket', 'multiple')
            for failure_type in (OSError, MemoryError, KeyboardInterrupt)
            for after_close in (False, True)]
        for phase, failure_type, after_close in cases:
            with self.subTest(phase=phase, failure=failure_type, after_close=after_close), \
                 tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                receipt, observation = root / 'cleanup.json', {}
                original = KeyboardInterrupt('preflight was cancelled before probe launch')
                cleanup_errors = [failure_type('known resource close was interrupted')
                                  for _ in range(2)] if failure_type is not None else []
                descriptors, channels, events = [], [], []
                original_pipe, original_close = matrix.private_pipe, os.close
                original_socketpair = matrix.private_socketpair
                def pipe():
                    pair = original_pipe()
                    descriptors.extend(pair)
                    return pair
                def close(descriptor):
                    events.append(('descriptor', descriptor))
                    targeted = (phase in ('owner-write', 'multiple') and descriptor == descriptors[3] or
                                phase == 'remaining-pipe' and descriptor == descriptors[0])
                    if targeted and not after_close:
                        raise cleanup_errors[0]
                    original_close(descriptor)
                    if targeted:
                        raise cleanup_errors[0]
                class Channel:
                    def __init__(self, raw, name):
                        self.raw, self.name = raw, name
                    def settimeout(self, timeout):
                        self.raw.settimeout(timeout)
                    def fileno(self):
                        return self.raw.fileno()
                    def close(self):
                        events.append(('socket', self.name))
                        targeted = phase in ('socket', 'multiple') and self.name == 'owner'
                        if targeted and not after_close:
                            raise cleanup_errors[1]
                        self.raw.close()
                        if targeted:
                            raise cleanup_errors[1]
                def sockets(*arguments):
                    pair = original_socketpair(*arguments)
                    channels.extend(pair)
                    return Channel(pair[0], 'owner'), Channel(pair[1], 'probe')
                try:
                    with patch.object(matrix, 'require_supported_host', side_effect=matrix.probe_linux_containment), \
                         patch.object(matrix, 'subreaper_configuration'), \
                         patch.object(matrix, 'require_linux_process_handles'), \
                         patch.object(matrix, 'linux_probe_spawn_api', return_value=(ctypes,)), \
                         patch.object(matrix, 'private_pipe', side_effect=pipe), \
                         patch.object(matrix, 'private_socketpair', side_effect=sockets), \
                         patch.object(matrix.os, 'close', side_effect=close), \
                         patch.object(matrix, 'spawn_linux_probe', side_effect=original) as spawn, \
                         patch.object(matrix.subprocess, 'Popen') as launch:
                        with self.assertRaises((OSError, MemoryError, KeyboardInterrupt,
                                               matrix.ContainmentCleanupError)) as caught:
                            matrix.run_runtime(['unused'], cwd=root, env={}, timeout=1,
                                               completion_path=receipt, worker_observation=observation)
                    self.assertEqual(receipt.exists(), failure_type is None)
                    self.assertEqual(events, [('descriptor', descriptors[3]),
                        *[('descriptor', value) for value in descriptors[:3]],
                        ('socket', 'owner'), ('socket', 'probe')])
                    spawn.assert_called_once()
                    launch.assert_not_called()
                    if failure_type is None:
                        self.assertIs(caught.exception, original)
                        self.assertEqual(observation, {'worker_pid': None, 'worker_returncode': None})
                    else:
                        self.assertIsInstance(caught.exception, matrix.ContainmentCleanupError)
                        self.assertEqual(observation, {})
                        pending, seen = [caught.exception], set()
                        while pending:
                            error = pending.pop()
                            if not isinstance(error, BaseException) or id(error) in seen:
                                continue
                            seen.add(id(error))
                            pending.extend((error.__cause__, error.__context__,
                                            *getattr(error, 'cleanup_errors', ())))
                        self.assertIn(id(original), seen)
                        expected_errors = cleanup_errors if phase == 'multiple' else [
                            cleanup_errors[1] if phase == 'socket' else cleanup_errors[0]]
                        self.assertTrue(all(id(error) in seen for error in expected_errors))
                    for channel in channels:
                        if phase not in ('socket', 'multiple') or after_close or channel is channels[1]:
                            self.assertEqual(channel.fileno(), -1)
                    for descriptor in descriptors:
                        targeted = phase in ('owner-write', 'multiple') and descriptor == descriptors[3] or \
                                   phase == 'remaining-pipe' and descriptor == descriptors[0]
                        if not targeted or after_close:
                            with self.assertRaises(OSError):
                                os.fstat(descriptor)
                finally:
                    for channel in channels:
                        channel.close()
                    for descriptor in descriptors:
                        try:
                            os.fstat(descriptor)
                        except OSError:
                            pass
                        else:
                            original_close(descriptor)

    def test_closed_standard_descriptors_do_not_become_guardian_control_channels(self):
        worker = (
            'import errno,json,os,sys\n'
            'observed = {}\n'
            'for descriptor in map(int, sys.argv[1].split(",")):\n'
            '    try: os.fstat(descriptor)\n'
            '    except OSError as error: observed[str(descriptor)] = error.errno\n'
            '    else: observed[str(descriptor)] = "unexpected-open-descriptor"\n'
            'with open(sys.argv[2], "w", encoding="ascii") as output: json.dump(observed, output)\n'
            'raise SystemExit(7)\n')
        driver = (
            'import json, os, sys\nfrom pathlib import Path\n'
            'sys.path.insert(0, sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root = Path(sys.argv[2])\n'
            'for descriptor in map(int, sys.argv[3].split(",")): os.close(descriptor)\n'
            'observed = {}\n'
            'code = m.run_runtime([sys.executable, "-I", "-S", "-c", sys.argv[4], '
            'sys.argv[3], str(root / "worker-descriptors.json")], '
            'cwd=root, env=os.environ.copy(), timeout=10, completion_path=root / "cleanup.json", '
            'worker_observation=observed)\n'
            '(root / "result.json").write_text(json.dumps({"code":code,"observed":observed}), encoding="ascii")\n')
        for closed in ('0', '1', '2', '0,1,2'):
            with self.subTest(closed=closed), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                completed = subprocess.run([sys.executable, '-I', '-S', '-c', driver,
                                            str(ROOT / 'scripts'), str(root), closed, worker],
                                           stdin=subprocess.DEVNULL, capture_output=True,
                                           text=True, timeout=20)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                result = json.loads((root / 'result.json').read_text())
                receipt = json.loads((root / 'cleanup.json').read_text())
                self.assertEqual(result['code'], 7)
                self.assertEqual(result['observed']['worker_returncode'], 7)
                self.assertEqual(result['observed']['worker_pid'], receipt['worker_pid'])
                self.assertEqual(receipt['worker_returncode'], 7)
                self.assertEqual(receipt['status'], 'stopped-and-reaped')
                import errno
                self.assertEqual(json.loads((root / 'worker-descriptors.json').read_text()),
                                 {number: errno.EBADF for number in closed.split(',')})

    def test_private_pipe_rollback_attempts_every_close_and_withholds_uncertain_proof(self):
        driver = (
            'import errno,fcntl,json,os,sys\nfrom pathlib import Path\nfrom unittest.mock import Mock,patch\n'
            'sys.path.insert(0,sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root,phase=Path(sys.argv[2]),sys.argv[3]\n'
            'api=m.linux_descriptor_api(); native=api[1]\n'
            'real_pipe,real_close,real_fcntl=native.pipe2,os.close,native.fcntl\n'
            'os.close(0)\nacquired=[]\nclosed=[]\nretired=[]\nreused=[]\nidentities={}\n'
            'def identity(descriptor):\n'
            '    value=os.fstat(descriptor); return (value.st_dev,value.st_ino,value.st_mode)\n'
            'def pipe(slots,flags):\n'
            '    result=real_pipe(slots,flags); assert result==0\n'
            '    pair=list(slots); acquired.extend(pair); assert pair[0]==0\n'
            '    identities.update((descriptor,identity(descriptor)) for descriptor in pair); return result\n'
            'def duplicate(descriptor,operation,minimum):\n'
            '    assert descriptor==0 and operation==fcntl.F_DUPFD_CLOEXEC and minimum==3\n'
            '    if phase=="clean-memory": raise MemoryError("post-acquisition allocation refused")\n'
            '    if phase!="original-close": raise OSError("injected relocation refusal")\n'
            '    value=real_fcntl(descriptor,operation,minimum); acquired.append(value)\n'
            '    identities[value]=identity(value); return value\n'
            'def close(descriptor):\n'
            '    assert identity(descriptor)==identities[descriptor],"cleanup targeted a replacement descriptor"\n'
            '    closed.append(descriptor); real_close(descriptor)\n'
            '    try: os.fstat(descriptor)\n'
            '    except OSError as error: assert error.errno==errno.EBADF; retired.append(descriptor)\n'
            '    else: raise AssertionError("real close did not retire the acquired endpoint")\n'
            '    if phase=="clean-reused-slot" and len(closed)==len(acquired):\n'
            '        value=os.open(root/"unrelated-after-close.txt",os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)\n'
            '        assert value in acquired; reused.append(value)\n'
            '    if not phase.startswith("clean-") and (descriptor==0 or phase=="original-close"):\n'
            '        raise OSError("injected close result unknown after retirement")\n'
            'launch=Mock(side_effect=AssertionError("worker admitted after failed pipe setup"))\n'
            'observed={}\n'
            'with patch.object(m,"linux_descriptor_api",return_value=api),'
            'patch.object(native,"pipe2",side_effect=pipe),patch.object(native,"fcntl",side_effect=duplicate),'
            'patch.object(m.os,"close",side_effect=close),patch.object(m.subprocess,"Popen",launch):\n'
            '    try: m.run_posix_runtime(["unused"],cwd=root,env={},timeout=1,check_cancellation=lambda:None,'
            'completion_path=root/"cleanup.json",worker_observation=observed)\n'
            '    except BaseException as error: kind=type(error).__name__\n'
            '    else: raise AssertionError("failed setup returned normally")\n'
            'launch.assert_not_called()\n'
            'assert sorted(closed)==sorted(acquired),(closed,acquired)\n'
            'assert sorted(retired)==sorted(acquired),(retired,acquired)\n'
            'reused_slots=[]\n'
            'for descriptor in acquired:\n'
            '    try: current=identity(descriptor)\n'
            '    except OSError as error: assert error.errno==errno.EBADF\n'
            '    else:\n'
            '        assert current!=identities[descriptor],"rollback left the acquired endpoint open"\n'
            '        reused_slots.append(descriptor)\n'
            'if phase=="clean-reused-slot": assert reused and set(reused)<=set(reused_slots)\n'
            'for descriptor in reused: real_close(descriptor)\n'
            'payload={"kind":kind,"count":len(acquired),"retired":len(retired),'
            '"reused_slots":reused_slots,"observed":observed}\n'
            '(root/"result.json").write_text(json.dumps(payload),encoding="ascii")\n')
        for phase in ('clean-rollback', 'clean-reused-slot', 'clean-memory', 'duplicate-refused', 'original-close'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                completed = subprocess.run([sys.executable, '-I', '-S', '-c', driver,
                                            str(ROOT / 'scripts'), str(root), phase],
                                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                result = json.loads((root / 'result.json').read_text())
                self.assertEqual(result['count'], 3 if phase == 'original-close' else 2)
                self.assertEqual(result['retired'], result['count'])
                if phase == 'clean-reused-slot':
                    self.assertTrue(result['reused_slots'])
                # Every phase raises at an acquiring API. Even the fixture
                # which fails before native acquisition supplies no such
                # stage proof to production. Closing known handles cannot
                # establish that an unreturned duplicate never existed.
                self.assertEqual(result['kind'], 'ContainmentCleanupError')
                self.assertEqual(result['observed'], {})
                self.assertFalse((root / 'cleanup.json').exists())

    def test_unrelated_procfs_records_are_never_read(self):
        # The owned child is hidden from the fallback inventory. Replacing the
        # kernel child list with a general procfs scan must fail this control.
        entries = [Path('/proc/1'), Path('/proc/self')]
        def membership(kind, pid, options):
            if pid != 123:
                raise ChildProcessError('not owned')
            self.assertTrue(options & os.WNOWAIT)
            return None
        def read_owned(path, *args, **kwargs):
            if str(path) != '/proc/thread-self/children':
                raise PermissionError('hidden unrelated status')
            return '1 123'
        with patch.object(Path, 'iterdir', return_value=iter(entries)) as fallback, \
             patch.object(Path, 'read_bytes', side_effect=PermissionError('hidden unrelated stat')), \
             patch.object(Path, 'read_text', autospec=True, side_effect=read_owned), \
             patch.object(matrix.os, 'waitid', side_effect=membership):
            self.assertEqual(matrix.owned_child_pids(), [123])
        fallback.assert_not_called()

    def test_missing_thread_inventory_uses_visible_fallback_children(self):
        def membership(kind, pid, options):
            if pid != 123:
                raise ChildProcessError('not owned')
            self.assertTrue(options & os.WNOWAIT)
            return None
        with patch.object(Path, 'read_text', side_effect=FileNotFoundError('no optional children file')), \
             patch.object(Path, 'iterdir', return_value=iter([Path('/proc/1'), Path('/proc/123')])), \
             patch.object(matrix.os, 'waitid', side_effect=membership):
            self.assertEqual(matrix.owned_child_pids(), [123])

    def test_procfs_namespace_hierarchy_rejects_coincident_numeric_pids(self):
        pid = str(os.getpid())
        for status in ('NSpid:\t' + pid + ' ' + pid + '\n', 'NSpid:\t' + pid + ' 1\n',
                       'Name:\tfixture\n', 'NSpid:\t0\n', 'NSpid:\t' + pid + '\nNSpid:\t' + pid + '\n'):
            with self.subTest(status=status), patch.object(matrix.os, 'readlink', return_value=pid), \
                 patch.object(Path, 'read_text', return_value=status), patch.object(matrix, 'spawn_linux_probe') as fork:
                with self.assertRaisesRegex(RuntimeError, 'current PID namespace'):
                    matrix.require_supported_host()
                fork.assert_not_called()
        with patch.object(matrix.os, 'readlink', return_value=pid), \
             patch.object(Path, 'read_text', return_value='Name:\tfixture\nNSpid:\t' + pid + '\n'):
            matrix.require_linux_pid_namespace()

    def test_second_probe_pipe_failure_closes_the_first_pipe(self):
        descriptors = os.pipe()
        api = matrix.linux_descriptor_api()
        acquisitions = iter((descriptors, OSError('second pipe refused')))
        def pipe(slots, flags):
            result = next(acquisitions)
            if isinstance(result, BaseException):
                raise result
            slots[0], slots[1] = result
            return 0
        with patch.object(matrix, 'require_linux_process_handles'), \
             patch.object(matrix, 'linux_descriptor_api', return_value=api), \
             patch.object(api[1], 'pipe2', side_effect=pipe), \
             patch.object(matrix, 'spawn_linux_probe') as fork:
            with self.assertRaisesRegex(matrix.ContainmentCleanupError, 'acquisition outcome') as caught:
                matrix.probe_linux_containment()
        self.assertIsInstance(caught.exception.__cause__, OSError)
        self.assertIn('second pipe refused', str(caught.exception.__cause__))
        fork.assert_not_called()
        for descriptor in descriptors:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_partial_probe_setup_close_failure_withholds_empty_receipt(self):
        descriptors = os.pipe()
        api = matrix.linux_descriptor_api()
        acquisitions = iter((descriptors, OSError('second pipe refused')))
        def pipe(slots, flags):
            result = next(acquisitions)
            if isinstance(result, BaseException):
                raise result
            slots[0], slots[1] = result
            return 0
        real_close = os.close
        def close(descriptor):
            if descriptor == descriptors[0]:
                raise OSError('synthetic first pipe close failure')
            real_close(descriptor)
        try:
            with tempfile.TemporaryDirectory() as temp:
                receipt = Path(temp).resolve() / 'completion.json'
                with patch.object(matrix, 'require_linux_process_handles'), \
                     patch.object(matrix, 'linux_descriptor_api', return_value=api), \
                     patch.object(api[1], 'pipe2', side_effect=pipe), \
                     patch.object(matrix.os, 'close', side_effect=close), \
                     patch.object(matrix, 'spawn_linux_probe') as fork, \
                     patch.object(matrix.subprocess, 'Popen') as launch:
                    with self.assertRaisesRegex(matrix.ContainmentCleanupError, 'cleanup was not confirmed'):
                        matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1, completion_path=receipt)
                launch.assert_not_called()
                fork.assert_not_called()
                self.assertFalse(receipt.exists())
                with self.assertRaises(OSError):
                    os.fstat(descriptors[1])
        finally:
            real_close(descriptors[0])

    def probe_helper(self, root, setup):
        helper = root / 'preflight-probe.py'
        helper.write_text('import os, signal, sys, time\nfrom pathlib import Path\n'
                          f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                          'import run_mixin_fixture_matrix as m\n' + setup +
                          'raise SystemExit(m.linux_containment_probe(*(int(v) for v in sys.argv[2:])))\n',
                          encoding='utf-8')
        return helper

    def test_probe_stop_and_exit_before_handoff_have_bounded_identity_cleanup(self):
        for ignored in (False, True):
            for phase in ('before-handoff-stop', 'before-handoff-exit', 'after-handoff-exit',
                          'before-ready', 'after-ready'):
                with self.subTest(ignored=ignored, phase=phase), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    observed = root / 'probe.pid'
                    setup = f'Path({str(observed)!r}).write_text(str(os.getpid()))\n'
                    if phase == 'before-handoff-stop':
                        setup += 'os.kill(os.getpid(), signal.SIGSTOP)\n'
                    elif phase == 'before-handoff-exit':
                        setup += 'os._exit(7)\n'
                    elif phase == 'after-handoff-exit':
                        setup += ('actual = m.subreaper_configuration\n'
                                  'def enable(value=None):\n'
                                  '    if value: os._exit(7)\n'
                                  '    return actual(value)\n'
                                  'm.subreaper_configuration = enable\n')
                    elif phase == 'before-ready':
                        setup += ('actual = m.subreaper_configuration\n'
                                  'def enable(value=None):\n'
                                  '    if value: os.kill(os.getpid(), signal.SIGSTOP)\n'
                                  '    return actual(value)\n'
                                  'm.subreaper_configuration = enable\n')
                    else:
                        setup += ('actual = os.read\n'
                                  'def read(*args):\n'
                                  '    os.kill(os.getpid(), signal.SIGSTOP)\n'
                                  '    return actual(*args)\n'
                                  'm.os.read = read\n')
                    helper = self.probe_helper(root, setup)
                    driver = ('import os, signal, socket, sys, time\nfrom pathlib import Path\n'
                              f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                              'import run_mixin_fixture_matrix as m\n'
                              f'm.__file__ = {str(helper)!r}\n'
                              'm.PROBE_READY_TIMEOUT = 0.05\n'
                              'm.PROBE_GRACE_TIMEOUT = 0.05\n'
                              'm.PROBE_KILL_TIMEOUT = 2\n'
                              f'signal.signal(signal.SIGCHLD, signal.SIG_IGN if {ignored!r} else signal.SIG_DFL)\n'
                              'disposition = signal.getsignal(signal.SIGCHLD)\n'
                              'actual = m.spawn_linux_probe; handles = []\n'
                              'def spawn(api, descriptor, *args):\n'
                              '    actual(api, descriptor, *args)\n'
                              '    handles.append(descriptor.value)\n'
                              '    deadline = time.monotonic() + 5\n'
                              '    while True:\n'
                              + ('        if m.pipe_readable(descriptor.value, 0): break\n'
                                 if phase in ('before-handoff-exit', 'after-handoff-exit') else
                                 '        stopped = os.waitid(os.P_PIDFD, descriptor.value, os.WSTOPPED | os.WNOHANG | os.WNOWAIT)\n'
                                 '        if stopped is not None and stopped.si_status == signal.SIGSTOP: break\n') +
                              '        if time.monotonic() >= deadline: raise AssertionError("probe phase not observed")\n'
                              '        time.sleep(0.01)\n'
                              'm.spawn_linux_probe = spawn\n'
                              'failed = False; started = time.monotonic()\n'
                              'try: m.require_supported_host()\n'
                              'except m.ContainmentCleanupError: raise\n'
                              'except (TimeoutError, socket.timeout):\n'
                              f'    if {phase!r} not in ("before-handoff-stop", "before-handoff-exit"): raise\n'
                              '    failed = True\n'
                              'except RuntimeError as exc:\n'
                              f'    expected = {{"after-handoff-exit": "preflight handle transfer has no live creation identity", "before-ready": "Linux child-subreaper activation failed during preflight"}}.get({phase!r})\n'
                              '    if str(exc) != expected: raise\n'
                              '    failed = True\n'
                              f'if failed != {phase != "after-ready"!r}: raise AssertionError("wrong readiness result")\n'
                              'if time.monotonic() - started >= 5: raise AssertionError("probe cleanup exceeded its bound")\n'
                              'if len(handles) != 1: raise AssertionError("probe was not created")\n'
                              f'pid = int(Path({str(observed)!r}).read_text())\n'
                              'if (Path("/proc") / str(pid)).exists(): raise AssertionError("probe remained alive or unreaped")\n'
                              'try: os.fstat(handles[0])\n'
                              'except OSError: pass\n'
                              'else: raise AssertionError("parent-owned pidfd remained open")\n'
                              'if signal.getsignal(signal.SIGCHLD) != disposition: raise AssertionError("caller SIGCHLD changed")\n')
                    # An independent guardian contains a deliberately stopped
                    # probe if the preflight repair regresses during this test.
                    result = matrix.run_runtime([sys.executable, '-c', driver], cwd=ROOT,
                                                env=os.environ.copy(), timeout=15)
                    self.assertEqual(result, 0)

    def test_preflight_retained_handle_supports_ignored_sigchld(self):
        driver = ('import signal, sys\n'
                  f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                  'import run_mixin_fixture_matrix as m\n'
                  'signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n'
                  'm.require_supported_host()\n')
        result = subprocess.run([sys.executable, '-c', driver], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_probe_handle_transfer_cannot_signal_a_reused_numeric_child_pid(self):
        # Substitute another live child for the transferred process handle.
        # Its numeric PID is valid and owned; only the birth pidfd may authorize
        # cleanup. Observe signal targets before dispatch, not a racy exit poll.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = self.probe_helper(root, '')
            driver = ('import os, signal, subprocess, sys\nfrom pathlib import Path\n'
                      f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                      'import run_mixin_fixture_matrix as m\n'
                      f'm.__file__ = {str(helper)!r}\n'
                      'signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n'
                      'other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])\n'
                      'actual = []; targets = []\n'
                      'real_spawn = m.spawn_linux_probe; real_receive = m.receive_linux_probe_handle\n'
                      'real_pid = m.linux_probe_pid; real_kill = os.kill; real_pidfd_signal = signal.pidfd_send_signal\n'
                      'def spawn(api, descriptor, *args):\n'
                      '    real_spawn(api, descriptor, *args)\n'
                      '    actual.append(real_pid(descriptor.value))\n'
                      'def receive(channel):\n'
                      '    descriptor = real_receive(channel)\n'
                      '    os.close(descriptor)\n'
                      '    return os.pidfd_open(other.pid)\n'
                      'def kill(pid, signum):\n'
                      '    targets.append(pid)\n'
                      '    return real_kill(pid, signum)\n'
                      'def pidfd_signal(descriptor, signum, *args):\n'
                      '    targets.append(real_pid(descriptor))\n'
                      '    return real_pidfd_signal(descriptor, signum, *args)\n'
                      'm.spawn_linux_probe = spawn; m.receive_linux_probe_handle = receive\n'
                      'm.os.kill = kill; m.signal.pidfd_send_signal = pidfd_signal\n'
                      'try:\n'
                      '    try: m.probe_linux_containment()\n'
                      '    except RuntimeError as exc:\n'
                      '        if "live creation identity" not in str(exc): raise\n'
                      '    else: raise AssertionError("failed probe was accepted")\n'
                      '    if other.pid in targets: raise AssertionError("substitute process was targeted by a signal")\n'
                      '    if other.poll() is not None: raise AssertionError("substitute process exited unexpectedly")\n'
                      '    if len(actual) != 1: raise AssertionError("probe was not created")\n'
                      '    if (Path("/proc") / str(actual[0])).exists(): raise AssertionError("actual probe was not reaped")\n'
                      'finally:\n'
                      '    if other.poll() is None: other.terminate()\n'
                      '    other.wait(timeout=5)\n')
            result = matrix.run_runtime([sys.executable, '-c', driver], cwd=ROOT,
                                        env=os.environ.copy(), timeout=15)
            self.assertEqual(result, 0)

    def test_invalid_probe_handle_transfer_closes_all_received_descriptors(self):
        import array
        import socket
        from types import SimpleNamespace
        descriptors = os.pipe()
        channel = SimpleNamespace(recvmsg=lambda *args: (
            b'P', [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', descriptors).tobytes())], 0, None))
        with self.assertRaisesRegex(RuntimeError, 'invalid preflight process-handle transfer'):
            matrix.receive_linux_probe_handle(channel)
        for descriptor in descriptors:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_nonchild_handoff_with_proved_birth_cleanup_keeps_retryable_receipt(self):
        before = set(os.listdir('/proc/self/fd'))
        actual_spawn = matrix.spawn_linux_probe
        actual_receive = matrix.receive_linux_probe_handle
        observed = []
        def spawn(api, descriptor, *args):
            actual_spawn(api, descriptor, *args)
            observed.append((descriptor.value, matrix.linux_probe_pid(descriptor.value)))
        def receive(channel):
            os.close(actual_receive(channel))
            # This live non-child is not eligible for waitid. The parent must
            # reject it without substituting it for the original cleanup owner.
            return os.pidfd_open(os.getpid())
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            with patch.object(matrix, 'spawn_linux_probe', side_effect=spawn), \
                 patch.object(matrix, 'receive_linux_probe_handle', side_effect=receive), \
                 patch.object(matrix.subprocess, 'Popen') as launch:
                try:
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1, completion_path=receipt)
                except matrix.ContainmentCleanupError:
                    self.fail('a proved-cleanup handoff rejection withheld the retry receipt')
                except RuntimeError as exc:
                    self.assertIn('does not identify an owned probe', str(exc))
                else:
                    self.fail('the non-child handoff was accepted')
            launch.assert_not_called()
            self.assertEqual(len(observed), 1)
            self.assertFalse((Path('/proc') / str(observed[0][1])).exists())
            with self.assertRaises(OSError):
                os.fstat(observed[0][0])
            record = json.loads(receipt.read_text())
            self.assertEqual(record['status'], 'stopped-and-reaped')
            self.assertIsNone(record['worker_pid'])
            self.assertIsNone(record['worker_returncode'])
        self.assertEqual(set(os.listdir('/proc/self/fd')), before)

    def test_hidden_known_worker_is_signalled_and_first_reaped_status_is_retained(self):
        with patch.object(matrix, 'owned_child_pids', return_value=[]), \
             patch.object(matrix.os, 'kill') as kill, \
             fake_child_reaper([(123, 7 << 8), (123, 9), ChildProcessError()]):
            self.assertEqual(matrix.stop_owned_children(worker_pid=123), {123: 7})
        kill.assert_called_once_with(123, signal.SIGKILL)

    def test_lost_waitpid_result_keeps_worker_status_and_never_resignals_pid(self):
        reaped = {}
        exited = SimpleNamespace(si_pid=123, si_code=os.CLD_EXITED, si_status=7)
        def waitid(kind, identity, flags):
            return None if kind == os.P_PID else exited
        with patch.object(matrix, 'owned_child_pids', return_value=[]), \
             patch.object(matrix.os, 'waitid', side_effect=waitid), \
             patch.object(matrix.os, 'waitpid', side_effect=RuntimeError('lost reap result')), \
             patch.object(matrix.os, 'kill') as kill:
            with self.assertRaisesRegex(RuntimeError, 'lost reap result'):
                matrix.stop_owned_children(worker_pid=123, reaped=reaped)
            self.assertEqual(reaped, {123: 7})
            kill.assert_called_once_with(123, signal.SIGKILL)
        with patch.object(matrix, 'owned_child_pids', return_value=[]), \
             patch.object(matrix.os, 'waitid', side_effect=ChildProcessError()), \
             patch.object(matrix.os, 'kill') as kill:
            self.assertIs(matrix.stop_owned_children(worker_pid=123, reaped=reaped), reaped)
            kill.assert_not_called()

    def test_missing_worker_parentage_never_signals_a_numeric_pid(self):
        with patch.object(matrix, 'owned_child_pids', return_value=[]), \
             patch.object(matrix.os, 'waitid', side_effect=ChildProcessError()), \
             patch.object(matrix.os, 'kill') as kill:
            with self.assertRaisesRegex(matrix.ContainmentCleanupError, 'worker exit result is unavailable'):
                matrix.stop_owned_children(worker_pid=123)
            kill.assert_not_called()

    def test_inventory_failure_still_reaps_and_requires_echild(self):
        reaped = {}
        for failure in (PermissionError('synthetic unavailable inventory'),
                        RuntimeError('synthetic malformed inventory')):
            with self.subTest(failure=type(failure).__name__), \
                 patch.object(matrix, 'owned_child_pids', side_effect=failure), \
                 patch.object(matrix.os, 'kill') as kill, \
                 fake_child_reaper([(123, 7 << 8), (0, 0)]), \
                 patch.object(matrix.time, 'monotonic', side_effect=[0, 31]):
                reaped.clear()
                with self.assertRaisesRegex(RuntimeError, 'cleanup deadline') as caught:
                    matrix.stop_owned_children(worker_pid=123, reaped=reaped)
                self.assertIs(caught.exception.__cause__, failure)
                self.assertEqual(reaped, {123: 7})
                kill.assert_called_once_with(123, signal.SIGKILL)
            with patch.object(matrix, 'owned_child_pids', side_effect=failure), \
                 patch.object(matrix.os, 'kill') as kill, \
                 fake_child_reaper([(124, 0), ChildProcessError()]):
                self.assertIs(matrix.stop_owned_children(worker_pid=123, reaped=reaped), reaped)
                self.assertEqual(reaped, {123: 7, 124: 0})
                kill.assert_not_called()

    def test_signal_failure_still_reaps_others_and_never_proves_a_live_sibling_stopped(self):
        failure = PermissionError('synthetic child signal refusal')
        reaped = {}
        def kill(pid, signum):
            if pid == 124:
                raise failure
        with patch.object(matrix, 'owned_child_pids', return_value=[123, 124, 125]), \
             patch.object(matrix.os, 'kill', side_effect=kill) as signals, \
             fake_child_reaper([(123, 7 << 8), (125, 0), (0, 0)]), \
             patch.object(matrix.time, 'monotonic', side_effect=[0, 31]):
            with self.assertRaisesRegex(RuntimeError, 'cleanup deadline') as caught:
                matrix.stop_owned_children(worker_pid=123, reaped=reaped)
            self.assertIs(caught.exception.__cause__, failure)
            self.assertEqual(reaped, {123: 7, 125: 0})
            self.assertEqual({call.args for call in signals.call_args_list},
                             {(123, signal.SIGKILL), (124, signal.SIGKILL), (125, signal.SIGKILL)})
        with patch.object(matrix, 'owned_child_pids', return_value=[124]), \
             patch.object(matrix.os, 'kill') as signals, \
             fake_child_reaper([(124, 0), ChildProcessError()]):
            self.assertIs(matrix.stop_owned_children(worker_pid=123, reaped=reaped), reaped)
            signals.assert_called_once_with(124, signal.SIGKILL)
            self.assertEqual(reaped, {123: 7, 125: 0, 124: 0})

    def test_reaping_a_nonworker_with_unreadable_inventory_is_not_empty_tree_proof(self):
        reaped = {123: 7}
        failure = PermissionError('synthetic unavailable child inventory')
        with patch.object(matrix, 'owned_child_pids', side_effect=failure), \
             patch.object(matrix.os, 'kill') as signals, \
             fake_child_reaper([(124, 0), (0, 0)]), \
             patch.object(matrix.time, 'monotonic', side_effect=[0, 31]):
            with self.assertRaisesRegex(RuntimeError, 'cleanup deadline') as caught:
                matrix.stop_owned_children(worker_pid=123, reaped=reaped)
            self.assertIs(caught.exception.__cause__, failure)
            self.assertEqual(reaped, {123: 7, 124: 0})
            signals.assert_not_called()
        with patch.object(matrix, 'owned_child_pids', side_effect=failure), \
             patch.object(matrix.os, 'kill') as signals, \
             fake_child_reaper([ChildProcessError()]):
            self.assertIs(matrix.stop_owned_children(worker_pid=123, reaped=reaped), reaped)
            signals.assert_not_called()

    def test_real_children_finish_with_unreadable_inventory_and_original_worker_result(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            child = ('import time\nfrom pathlib import Path\n'
                     'Path("child.ready").touch()\nlimit = time.monotonic() + 10\n'
                     'while not Path("release").exists() and time.monotonic() < limit: time.sleep(0.01)\n')
            driver = (
                'import json, os, signal, subprocess, sys, time\nfrom pathlib import Path\n'
                'from unittest.mock import patch\n'
                f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                'import run_mixin_fixture_matrix as m\n'
                'worker = subprocess.Popen([sys.executable, "-I", "-S", "-c", "raise SystemExit(7)"])\n'
                f'child = subprocess.Popen([sys.executable, "-I", "-S", "-c", {child!r}])\n'
                'handles = [os.pidfd_open(process.pid) for process in (worker, child)]\n'
                'reaped, calls = {}, []\noriginal_kill = os.kill\n'
                'def kill(pid, signum):\n    calls.append(pid)\n    return original_kill(pid, signum)\n'
                'try:\n'
                '    limit = time.monotonic() + 5\n'
                '    while not Path("child.ready").exists() or not m.pipe_readable(handles[0], 0):\n'
                '        if time.monotonic() >= limit: raise AssertionError("children did not become ready")\n'
                '        time.sleep(0.01)\n'
                '    with patch.object(m, "owned_child_pids", side_effect=PermissionError("hidden inventory")), '
                'patch.object(m.os, "kill", side_effect=kill):\n'
                '        try: m.stop_owned_children(timeout=0.05, worker_pid=worker.pid, reaped=reaped)\n'
                '        except RuntimeError as exc: assert "cleanup deadline" in str(exc)\n'
                '        else: raise AssertionError("live hidden child was accepted as complete")\n'
                '        assert reaped == {worker.pid: 7}\n'
                '        assert calls == [], "already exited worker was signalled"\n'
                '        assert not m.pipe_readable(handles[1], 0)\n'
                '        assert not Path("completion.json").exists()\n'
                '        Path("release").touch()\n'
                '        assert m.stop_owned_children(timeout=5, worker_pid=worker.pid, reaped=reaped) is reaped\n'
                '    assert reaped == {worker.pid: 7, child.pid: 0}\n'
                '    assert calls == [], "reaped worker was signalled"\n'
                '    assert all(m.pipe_readable(handle, 0) for handle in handles)\n'
                '    m.write_cleanup_receipt(Path("completion.json").resolve(), worker.pid, reaped[worker.pid])\n'
                '    print(json.dumps({"worker_returncode": reaped[worker.pid], "children_reaped": len(reaped), '
                '"receipt_after_echild": True, "original_handles_signalled": True}))\n'
                'finally:\n'
                '    Path("release").touch()\n'
                '    for process, handle in zip((worker, child), handles):\n'
                '        if process.pid in reaped: process.returncode = reaped[process.pid]\n'
                '        elif not m.pipe_readable(handle, 0): signal.pidfd_send_signal(handle, signal.SIGKILL)\n'
                '        process.wait(timeout=5)\n        os.close(handle)\n')
            result = subprocess.run([sys.executable, '-I', '-S', '-c', driver], cwd=root,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(json.loads(result.stdout), {'worker_returncode': 7, 'children_reaped': 2,
                             'receipt_after_echild': True, 'original_handles_signalled': True})

    def test_preflight_rejects_wrong_namespace_and_invisible_probe(self):
        with patch.object(matrix.os, 'readlink', return_value=str(os.getpid() + 1)), \
             patch.object(matrix, 'spawn_linux_probe') as fork:
            with self.assertRaisesRegex(RuntimeError, 'current PID namespace'):
                matrix.require_supported_host()
            fork.assert_not_called()
        observed = []
        spawn = matrix.spawn_linux_probe
        def capture_probe(api, descriptor, *args):
            spawn(api, descriptor, *args)
            observed.append(matrix.linux_probe_pid(descriptor.value))
        with patch.object(matrix, 'owned_child_pids', return_value=[]), \
             patch.object(matrix, 'spawn_linux_probe', side_effect=capture_probe):
            with self.assertRaisesRegex(RuntimeError, 'live containment probe'):
                matrix.require_supported_host()
        self.assertEqual(len(observed), 1)
        self.assertFalse((Path('/proc') / str(observed[0])).exists(), 'preflight left its probe unreaped')

    def test_preflight_checks_actual_enable_and_preserves_caller_subreaper_state(self):
        before = matrix.subreaper_configuration()
        with tempfile.TemporaryDirectory() as temp:
            helper = self.probe_helper(Path(temp),
                'actual = m.subreaper_configuration\n'
                'def enable(value=None):\n'
                '    if value: raise PermissionError("synthetic child-subreaper enable refusal")\n'
                '    return actual(value)\n'
                'm.subreaper_configuration = enable\n')
            with patch.object(matrix, '__file__', str(helper)):
                with self.assertRaisesRegex(RuntimeError, 'activation failed'):
                    matrix.require_supported_host()
        self.assertEqual(matrix.subreaper_configuration(), before)
        matrix.require_supported_host()
        self.assertEqual(matrix.subreaper_configuration(), before)

    def test_missing_atomic_spawn_support_creates_no_probe_or_transport(self):
        with patch.object(matrix, 'linux_probe_spawn_api',
                          side_effect=RuntimeError('pidfd_spawn is unavailable')), \
             patch.object(matrix, 'private_pipe') as pipe, \
             patch.object(matrix, 'spawn_linux_probe') as spawn:
            with self.assertRaisesRegex(RuntimeError, 'pidfd_spawn'):
                matrix.require_supported_host()
        pipe.assert_not_called()
        spawn.assert_not_called()

    def test_native_spawn_failure_keeps_empty_receipt_unconfirmed(self):
        before = set(os.listdir('/proc/self/fd'))
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            interpreter = receipt.with_name('non-executable-interpreter')
            interpreter.write_bytes(b'')
            interpreter.chmod(0o600)
            with patch.object(matrix.sys, 'executable', str(interpreter)), \
                 patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(matrix.ContainmentCleanupError, 'pidfd_spawn') as failed:
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1, completion_path=receipt)
            self.assertEqual(failed.exception.__cause__.errno, errno.EACCES)
            launch.assert_not_called()
            self.assertFalse(receipt.exists())
        self.assertEqual(set(os.listdir('/proc/self/fd')), before, 'native failed spawn leaked a descriptor')

    def test_spawn_does_not_inherit_environment_or_change_parent_descriptor_flags(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            marker = root / 'environment-checked'
            excluded = ('PREFLIGHT_ENV_SENTINEL', 'GH_TOKEN', 'GITHUB_TOKEN',
                        'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'LD_PRELOAD', 'LD_AUDIT')
            helper = self.probe_helper(root,
                f'if any(key in os.environ for key in {excluded!r}): raise AssertionError("parent environment was inherited")\n'
                'if not sys.flags.isolated or not sys.flags.no_site: raise AssertionError("Python startup was not isolated")\n'
                f'Path({str(marker)!r}).touch()\n')
            actual = matrix.spawn_linux_probe
            flags = []
            def spawn(api, descriptor, *args):
                before = [os.get_inheritable(value) for value in args]
                actual(api, descriptor, *args)
                flags.append((before, [os.get_inheritable(value) for value in args],
                              os.get_inheritable(descriptor.value)))
            with patch.object(matrix, '__file__', str(helper)), \
                 patch.object(matrix, 'spawn_linux_probe', side_effect=spawn), \
                 patch.dict(os.environ, {key: 'synthetic-not-a-credential' for key in excluded}):
                matrix.require_supported_host()
            self.assertTrue(marker.is_file())
            self.assertEqual(flags, [([False, False, False], [False, False, False], False)])

    def test_probe_helpers_support_non_ascii_checkout_and_temporary_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            checkout = root / 'checkout-\u00e9'
            (checkout / 'scripts').mkdir(parents=True)
            shutil.copyfile(ROOT / 'scripts/run_mixin_fixture_matrix.py',
                            checkout / 'scripts/run_mixin_fixture_matrix.py')
            temporary = root / 'temporary-\u00e9'
            temporary.mkdir()
            marker = temporary / 'ready'
            with patch.dict(globals(), ROOT=checkout):
                helper = self.probe_helper(temporary, f'Path({str(marker)!r}).touch()\n')
            with patch.object(matrix, '__file__', str(helper)):
                matrix.require_supported_host()
            self.assertTrue(marker.is_file())

    def native_shared_interpreter(self, root, *, non_bmp_paths=False):
        # This ELF executable enters the running CPython through Py_BytesMain.
        # Its private DT_NEEDED library must be found before Python starts;
        # the negative control verifies that no default loader path supplies it.
        import sysconfig
        compiler = shutil.which('cc')
        if compiler is None:
            self.skipTest('native loader control requires a C compiler')
        library_name = sysconfig.get_config_var('LDLIBRARY') or ''
        candidates = [Path(sys.base_prefix) / 'lib' / library_name,
                      Path(sysconfig.get_config_var('LIBDIR') or '') / library_name]
        library = next((path.resolve() for path in candidates
                        if '.so' in path.name and path.is_file()), None)
        if library is None:
            self.skipTest('native loader control requires a shared CPython library')
        program = Path(sys.executable)
        if non_bmp_paths:
            aliases = root / 'python-\U0001f3e0'
            aliases.mkdir()
            program = aliases / 'python'
            program.symlink_to(sys.executable)
            linked_library = aliases / library.name
            linked_library.symlink_to(library)
            library = linked_library

        def c_string(path):
            # JSON surrogate escapes are not C universal character names.
            # Fixed-width octal escapes encode the exact filesystem bytes,
            # including non-BMP UTF-8 and surrogate-escaped POSIX path bytes.
            return '"' + ''.join('\\%03o' % byte for byte in os.fsencode(path)) + '"'

        loader = root / 'loader'
        loader.mkdir()
        shim_name = 'libpreflight_' + root.name + '.so'
        shim = root / 'python-entry.c'
        shim.write_text('#include <dlfcn.h>\n'
                        'int preflight_python_main(int argc, char **argv) {\n'
                        f'    void *library = dlopen({c_string(library)}, RTLD_NOW | RTLD_GLOBAL);\n'
                        '    if (!library) return 101;\n'
                        '    int (*entry)(int, char **) = dlsym(library, "Py_BytesMain");\n'
                        '    if (!entry) return 102;\n'
                        f'    argv[0] = {c_string(program)};\n'
                        '    return entry(argc, argv);\n}\n', encoding='ascii')
        launcher = root / 'python-main.c'
        launcher.write_text('int preflight_python_main(int, char **);\n'
                            'int main(int argc, char **argv) { return preflight_python_main(argc, argv); }\n',
                            encoding='ascii')
        interpreter = root / 'python'
        build_environment = {'PATH': os.defpath}
        for command in ([compiler, '-shared', '-fPIC', str(shim), '-ldl', '-o', str(loader / shim_name)],
                        [compiler, str(launcher), '-L' + str(loader), '-l:' + shim_name, '-o', str(interpreter)]):
            built = subprocess.run(command, env=build_environment, capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
        return interpreter, loader, shim_name

    def test_native_probe_preserves_shared_interpreter_loader_path(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            interpreter, loader, shim_name = self.native_shared_interpreter(root)
            negative = subprocess.run([str(interpreter), '-I', '-S', '-c', 'raise SystemExit(0)'],
                                      env={}, capture_output=True, text=True, timeout=5)
            self.assertNotEqual(negative.returncode, 0)
            self.assertIn(shim_name, negative.stderr)
            loader_path = str(loader)
            if os.environ.get('LD_LIBRARY_PATH'):
                loader_path += os.pathsep + os.environ['LD_LIBRARY_PATH']
            positive = subprocess.run([str(interpreter), '-I', '-S', '-c', 'raise SystemExit(0)'],
                                      env={'LD_LIBRARY_PATH': loader_path},
                                      capture_output=True, text=True, timeout=5)
            self.assertEqual(positive.returncode, 0, positive.stdout + positive.stderr)
            marker = root / 'loader-checked'
            helper = self.probe_helper(root,
                f'if os.environ.get("LD_LIBRARY_PATH") != {loader_path!r}: raise AssertionError("loader path was not retained")\n'
                'if "PREFLIGHT_ENV_SENTINEL" in os.environ: raise AssertionError("unrelated environment was inherited")\n'
                f'Path({str(marker)!r}).touch()\n')
            with patch.object(matrix, '__file__', str(helper)), \
                 patch.object(matrix.sys, 'executable', str(interpreter)), \
                 patch.dict(os.environ, {'LD_LIBRARY_PATH': loader_path,
                                         'PREFLIGHT_ENV_SENTINEL': 'synthetic-not-a-credential'}):
                matrix.require_supported_host()
            self.assertTrue(marker.is_file())

    def test_native_launcher_preserves_non_bmp_filesystem_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            interpreter, loader, _ = self.native_shared_interpreter(root, non_bmp_paths=True)
            result = subprocess.run([str(interpreter), '-I', '-S', '-c',
                                     'import sys; assert "\\U0001f3e0" in sys.executable'],
                                    env={'LD_LIBRARY_PATH': str(loader)},
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_empty_loader_value_matches_native_loader_without_adding_caller_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            interpreter, loader, shim_name = self.native_shared_interpreter(root)
            command = [str(interpreter), '-I', '-S', '-c', 'raise SystemExit(0)']
            for value in ('', ':', ':/unavailable-preflight-library-directory'):
                with self.subTest(loader_path=value):
                    original = subprocess.run(command, cwd=loader, env={'LD_LIBRARY_PATH': value},
                                              capture_output=True, text=True, timeout=5)
                    adjusted = matrix.caller_loader_path(value, str(loader))
                    moved = subprocess.run(command, cwd=root, env={'LD_LIBRARY_PATH': adjusted},
                                           capture_output=True, text=True, timeout=5)
                    if value:
                        self.assertEqual(original.returncode, 0, original.stdout + original.stderr)
                        self.assertEqual(moved.returncode, 0, moved.stdout + moved.stderr)
                    else:
                        self.assertNotEqual(original.returncode, 0)
                        self.assertIn(shim_name, original.stderr)
                        self.assertNotEqual(moved.returncode, 0)
                        self.assertIn(shim_name, moved.stderr)
                        self.assertEqual(adjusted, '')

    def test_guardian_loader_environment_is_separate_from_selected_worker_environment(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            interpreter, loader, _ = self.native_shared_interpreter(root)
            worker_directory = root / 'worker'
            worker_directory.mkdir()
            original_directory = os.getcwd()
            try:
                os.chdir(root)
                for relative in (False, True):
                    with self.subTest(relative_loader_path=relative):
                        receipt = root / ('completion-' + str(relative) + '.json')
                        marker = worker_directory / 'worker-observed'
                        marker.unlink(missing_ok=True)
                        selected = {'SELECTED_WORKER_VALUE': 'synthetic-worker-value'}
                        command = ['/bin/sh', '-c',
                                   'test -z "${LD_LIBRARY_PATH+x}" || exit 71; '
                                   'test "$SELECTED_WORKER_VALUE" = synthetic-worker-value || exit 72; '
                                   'printf "%s" "$PWD" > worker-observed']
                        with patch.object(matrix.sys, 'executable', str(interpreter)), \
                             patch.dict(os.environ, {'LD_LIBRARY_PATH': 'loader' if relative else str(loader),
                                                     'PREFLIGHT_ENV_SENTINEL': 'synthetic'}, clear=True):
                            result = matrix.run_runtime(command, cwd=worker_directory, env=selected,
                                                        timeout=10, completion_path=receipt)
                        self.assertEqual(result, 0)
                        self.assertEqual(marker.read_text(), str(worker_directory))
                        proof = json.loads(receipt.read_text())
                        self.assertIs(type(proof['worker_pid']), int)
                        self.assertGreater(proof['worker_pid'], 0)
                        self.assertEqual(proof['worker_returncode'], 0)
                        self.assertEqual(selected, {'SELECTED_WORKER_VALUE': 'synthetic-worker-value'})
            finally:
                os.chdir(original_directory)

    def test_native_origin_suffixes_and_literal_names_keep_their_loader_meaning(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            binary = root / 'bin'
            binary.mkdir()
            interpreter, loader, shim = self.native_shared_interpreter(binary)
            (root / 'bin-libs').symlink_to(loader, target_is_directory=True)
            (root / 'bin.libs').symlink_to(loader, target_is_directory=True)
            caller = root / 'caller'
            caller.mkdir()
            (caller / '$ORIGIN_extra').symlink_to(loader, target_is_directory=True)
            command = [str(interpreter), '-I', '-S', '-c', 'raise SystemExit(0)']
            missing = subprocess.run(command, env={}, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn(shim, missing.stderr)
            for value in ('${ORIGIN}-libs', '$ORIGIN-libs', '${ORIGIN}.libs', '$ORIGIN.libs', '$ORIGIN_extra'):
                with self.subTest(value=value):
                    original = subprocess.run(command, cwd=caller, env={'LD_LIBRARY_PATH': value},
                                              capture_output=True, text=True, timeout=10)
                    adjusted = matrix.caller_loader_path(value, str(caller))
                    moved = subprocess.run(command, cwd=root, env={'LD_LIBRARY_PATH': adjusted},
                                           capture_output=True, text=True, timeout=10)
                    self.assertEqual(original.returncode, 0, original.stdout + original.stderr)
                    self.assertEqual(moved.returncode, 0, moved.stdout + moved.stderr)
                    self.assertEqual(adjusted, str(caller / value) if value == '$ORIGIN_extra' else value)

    def test_native_relative_loader_from_a_literal_token_directory_is_explicitly_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            binary = root / 'bin'
            binary.mkdir()
            interpreter, loader, _ = self.native_shared_interpreter(binary)
            caller = root / '$LIB' / 'caller'
            caller.mkdir(parents=True)
            (caller / 'loader').symlink_to(loader, target_is_directory=True)
            command = [str(interpreter), '-I', '-S', '-c', 'raise SystemExit(0)']
            original = subprocess.run(command, cwd=caller, env={'LD_LIBRARY_PATH': 'loader'},
                                      capture_output=True, text=True, timeout=10)
            self.assertEqual(original.returncode, 0, original.stdout + original.stderr)
            with self.assertRaisesRegex(ValueError, 'Relative LD_LIBRARY_PATH cannot be anchored'):
                matrix.caller_loader_path('loader', str(caller))
            self.assertEqual(matrix.caller_loader_path('${ORIGIN}-libs', str(caller)), '${ORIGIN}-libs')

    def test_worker_cwd_keeps_symlink_parent_components_for_kernel_resolution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            caller, physical = root / 'caller', root / 'physical'
            (caller / 'job').mkdir(parents=True)
            (physical / 'sub').mkdir(parents=True)
            (physical / 'job').mkdir()
            (caller / 'link').symlink_to(physical / 'sub', target_is_directory=True)
            command = [sys.executable, '-I', '-S', '-c',
                       'import os; from pathlib import Path; Path("observed-cwd").write_bytes(os.getcwdb())']
            original = os.getcwd()
            try:
                os.chdir(caller)
                for directory in ('link/../job', str(caller) + '/link/../job'):
                    with self.subTest(directory=directory):
                        result = matrix.run_runtime(command, cwd=directory, env={}, timeout=10)
                        self.assertEqual(result, 0)
                        marker = physical / 'job/observed-cwd'
                        self.assertEqual(marker.read_bytes(), os.fsencode(physical / 'job'))
                        marker.unlink()
                        self.assertFalse((caller / 'job/observed-cwd').exists())
            finally:
                os.chdir(original)

    def test_posix_handoff_keeps_filesystem_bytes_across_a_real_non_utf8_caller(self):
        environment = {'LC_ALL': 'en_US', 'PYTHONCOERCECLOCALE': '0'}
        if 'LD_LIBRARY_PATH' in os.environ:
            environment['LD_LIBRARY_PATH'] = os.environ['LD_LIBRARY_PATH']
        interpreter = [sys.executable, '-I', '-S', '-X', 'utf8=0']
        probe = subprocess.run(interpreter + ['-c', 'import os; print(os.fsencode("\\u00e9").hex())'],
                               env=environment, capture_output=True, text=True, timeout=15)
        if probe.returncode or probe.stdout.strip() != 'e9':
            self.skipTest('native filesystem-byte control requires an installed Latin-1 locale')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            driver = root / 'latin1-caller.py'
            driver.write_text(
                'import json, os, sys\nfrom pathlib import Path\n'
                f'sys.path.insert(0, os.fsdecode(bytes.fromhex({os.fsencode(ROOT / "scripts").hex()!r})))\n'
                'import run_mixin_fixture_matrix as m\n'
                'root = Path(sys.argv[1])\n'
                'assert os.fsencode("\\u00e9") == bytes([233])\n'
                'worker = "import json, os, sys; from pathlib import Path; " + '
                '"Path(sys.argv[1]).write_text(json.dumps({\\"cwd\\":os.getcwdb().hex(), " + '
                '"\\"argument\\":os.fsencode(sys.argv[2]).hex(), \\"value\\":os.environb[b\\"LABEL\\"].hex(), " + '
                '"\\"key\\":os.environb[b\\"KEY-\\" + bytes([233])].hex()}))"\n'
                'observations = []\n'
                'for suffix in ("ascii", "\\u00e9"):\n'
                '    directory = root / ("cwd-" + suffix)\n    directory.mkdir()\n'
                '    output = root / ("observed-" + suffix + ".json")\n'
                '    result = m.run_runtime([sys.executable, "-I", "-S", "-c", worker, str(output), "\\u00e9"], '
                'cwd=directory, env={"LABEL":"\\u00e9", "KEY-\\u00e9":"\\u00e9"}, timeout=15)\n'
                '    assert result == 0\n    observed = json.loads(output.read_text())\n'
                '    assert observed == {"cwd":os.fsencode(directory).hex(), "argument":"e9", '
                '"value":"e9", "key":"e9"}, observed\n'
                '    observations.append(observed)\n'
                '(root / "byte-results.json").write_text(json.dumps(observations))\n', encoding='utf-8')
            result = subprocess.run(interpreter + [str(driver), str(root)], env=environment,
                                    capture_output=True, text=True, errors='backslashreplace', timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(len(json.loads((root / 'byte-results.json').read_text())), 2)

    def test_trampoline_setup_and_exec_errors_are_fatal_after_actual_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            for name, command, directory in (
                    ('directory', [sys.executable, '-c', 'pass'], root / 'absent'),
                    ('executable', [str(root / 'absent-command')], root)):
                with self.subTest(stage=name):
                    receipt = root / (name + '.json')
                    with self.assertRaisesRegex(OSError, 'worker trampoline could not launch'):
                        matrix.run_runtime(command, cwd=directory, env={}, timeout=10, completion_path=receipt)
                    proof = json.loads(receipt.read_text())
                    self.assertEqual(proof['status'], 'stopped-and-reaped')
                    self.assertIs(type(proof['worker_pid']), int)
                    self.assertEqual(proof['worker_returncode'], 127)
            receipt = root / 'actual-exit-127.json'
            self.assertEqual(matrix.run_runtime([sys.executable, '-c', 'raise SystemExit(127)'],
                                                cwd=root, env={}, timeout=10, completion_path=receipt), 127)
            self.assertEqual(json.loads(receipt.read_text())['worker_returncode'], 127)

    def test_signal_after_trampoline_ready_is_fatal_without_claiming_fixture_start(self):
        for signum in (signal.SIGTERM, signal.SIGKILL):
            with self.subTest(signal=signum), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                helper = root / 'signal-before-exec.py'
                source = Path(matrix.__file__).read_text(encoding='utf-8')
                hook = ('POSIX_CHILD = POSIX_CHILD.replace("    with os.fdopen", '
                        f'"    os.kill(os.getpid(), {int(signum)})\\n    with os.fdopen", 1)\n\n')
                helper.write_text(source.replace("if __name__ == '__main__':", hook + "if __name__ == '__main__':"),
                                  encoding='utf-8')
                receipt = root / 'completion.json'
                marker = root / 'selected-command-started'
                command = [sys.executable, '-c', f'from pathlib import Path; Path({str(marker)!r}).touch()']
                with patch.object(matrix, '__file__', str(helper)):
                    with self.assertRaisesRegex(OSError, 'no confirmed command-start evidence'):
                        matrix.run_runtime(command, cwd=root, env={}, timeout=10, completion_path=receipt)
                self.assertFalse(marker.exists())
                proof = json.loads(receipt.read_text())
                self.assertEqual(proof['worker_returncode'], -int(signum))
                self.assertFalse((Path('/proc') / str(proof['worker_pid'])).exists())

    def test_committed_receipt_has_one_name_after_publisher_dies_before_finally(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            receipt = root / 'completion.json'
            driver = ('import os, sys\nfrom pathlib import Path\n'
                      f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                      'import run_mixin_fixture_matrix as m\n'
                      'publish = m.publish_without_replacement\n'
                      'def exit_after_publication(*args):\n'
                      '    publish(*args)\n    os._exit(67)\n'
                      'm.publish_without_replacement = exit_after_publication\n'
                      f'm.write_cleanup_receipt(Path({str(receipt)!r}), None, None)\n')
            result = subprocess.run([sys.executable, '-I', '-S', '-c', driver],
                                    env=matrix.linux_interpreter_environment(), capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 67, result.stdout + result.stderr)
            self.assertEqual(receipt.stat().st_nlink, 1)
            self.assertEqual(list(root.iterdir()), [receipt])
            self.assertEqual(matrix.matrix_state_record(receipt)['status'], 'stopped-and-reaped')
            original = receipt.read_bytes()
            with self.assertRaises(OSError):
                matrix.write_cleanup_receipt(receipt, 12, 1)
            self.assertEqual(receipt.read_bytes(), original)

    def test_private_loader_is_required_independently_by_the_trampoline_interpreter(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            interpreter, loader, shim = self.native_shared_interpreter(root)
            helper = root / 'selected-interpreter.py'
            helper.write_text(
                'import sys\nfrom pathlib import Path\n'
                f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                'import run_mixin_fixture_matrix as m\n'
                # The portable C shim uses the base interpreter's prefix for
                # standard-library discovery. Retain the selected shim again
                # inside this guardian so its actual trampoline needs DT_NEEDED.
                f'm.sys.executable = {str(interpreter)!r}\n'
                'if sys.argv[1] == "--linux-containment-probe":\n'
                '    raise SystemExit(m.linux_containment_probe(*(int(v) for v in sys.argv[2:])))\n'
                f'if Path({str(root / "drop-trampoline-loader")!r}).exists():\n'
                '    m.linux_interpreter_environment = lambda: {}\n'
                'raise SystemExit(m.posix_guardian(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), '
                'sys.argv[5] or None))\n', encoding='utf-8')
            for drop in (False, True):
                with self.subTest(drop_only_trampoline_loader=drop):
                    if drop:
                        (root / 'drop-trampoline-loader').touch()
                    receipt = root / ('trampoline-' + str(drop) + '.json')
                    command = ['/bin/sh', '-c', 'test -z "${LD_LIBRARY_PATH+x}" || exit 71; exit 0']
                    with patch.object(matrix, '__file__', str(helper)), \
                         patch.object(matrix.sys, 'executable', str(interpreter)), \
                         patch.dict(os.environ, {'LD_LIBRARY_PATH': str(loader)}, clear=True):
                        if drop:
                            with self.assertRaisesRegex(OSError, 'worker trampoline could not launch'):
                                matrix.run_runtime(command, cwd=root, env={}, timeout=10, completion_path=receipt)
                        else:
                            self.assertEqual(matrix.run_runtime(command, cwd=root, env={}, timeout=10,
                                                                completion_path=receipt), 0)
                    proof = json.loads(receipt.read_text())
                    self.assertEqual(proof['status'], 'stopped-and-reaped')
                    self.assertEqual(proof['worker_returncode'], 127 if drop else 0)

    def test_relative_loader_path_runs_probe_guardian_and_fixture_from_another_directory(self):
        with tempfile.TemporaryDirectory(prefix='fixture-\u00e9-') as temp:
            root = Path(temp).resolve()
            interpreter, loader, _ = self.native_shared_interpreter(root)
            checkout = root / 'checkout'
            metadata = checkout / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text('{"depends":{"java":">=25"}}', encoding='ascii')
            fixture = checkout / 'tests/fabric_mixin_emission.py'
            fixture.parent.mkdir()
            marker = root / 'fixture-observed.json'
            receipts = []
            fixture.write_text('import json, os\nfrom pathlib import Path\n'
                               f'Path({str(marker)!r}).write_text(json.dumps({{"pid": os.getpid(), '
                               '"cwd": os.getcwd(), "loader": os.environ.get("LD_LIBRARY_PATH"), '
                               '"credential_present": "GITHUB_TOKEN" in os.environ}))\n', encoding='utf-8')
            original_directory, original_run = os.getcwd(), matrix.run_runtime

            def run(*arguments, **keywords):
                receipts.append(keywords['completion_path'])
                return original_run(*arguments, **keywords)

            try:
                os.chdir(root)
                with patch.object(matrix, 'ROOT', checkout), \
                     patch.object(matrix.sys, 'executable', str(interpreter)), \
                     patch.object(matrix, 'runtime_home', return_value=str(root)), \
                     patch.object(matrix, 'resolve_compiler', return_value=str(root / 'compiler')), \
                     patch.object(matrix, 'run_runtime', side_effect=run), \
                     patch.dict(os.environ, {'LD_LIBRARY_PATH': 'loader', 'GITHUB_TOKEN': 'synthetic'}, clear=True), \
                     redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(matrix.main(), 0)
                self.assertEqual(len(receipts), 1)
                observed, proof = json.loads(marker.read_text()), json.loads(receipts[0].read_text())
                self.assertEqual(observed['cwd'], str(checkout))
                self.assertEqual(observed['loader'], str(loader))
                self.assertFalse(observed['credential_present'])
                self.assertEqual(observed['pid'], proof['worker_pid'])
                self.assertEqual(proof['worker_returncode'], 0)
            finally:
                os.chdir(original_directory)

    def test_local_build_wrapper_step_preserves_caller_relative_loader_path(self):
        import local_build
        with tempfile.TemporaryDirectory(prefix='wrapper-\u00e9-') as temp:
            root = Path(temp).resolve()
            interpreter, loader, _ = self.native_shared_interpreter(root)
            checkout = root / 'checkout'
            wrapper = checkout / 'scripts/verify_gradle_wrapper.py'
            wrapper.parent.mkdir(parents=True)
            marker = root / 'wrapper-observed.json'
            wrapper.write_text('import json, os\nfrom pathlib import Path\n'
                               f'Path({str(marker)!r}).write_text(json.dumps({{"pid": os.getpid(), '
                               '"cwd": os.getcwd(), "loader": os.environ.get("LD_LIBRARY_PATH"), '
                               '"credential_present": "GITHUB_TOKEN" in os.environ}))\n', encoding='utf-8')
            original_directory = os.getcwd()
            try:
                os.chdir(root)
                with patch.object(matrix.sys, 'executable', str(interpreter)), \
                     patch.object(local_build, 'gradle_command', return_value=['/bin/true']), \
                     patch.dict(os.environ, {'LD_LIBRARY_PATH': 'loader', 'GITHUB_TOKEN': 'synthetic'}, clear=True), \
                     redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(local_build.execute(checkout, ['--help']), 0)
                observed = json.loads(marker.read_text())
                self.assertEqual(observed['cwd'], str(checkout))
                self.assertEqual(observed['loader'], str(loader))
                self.assertFalse(observed['credential_present'])
                state = checkout / local_build.STATE_NAME
                journal = json.loads((state / 'latest-preview.json').read_text())
                self.assertEqual(journal['status'], 'preview-completed')
                self.assertNotIn('active_step', journal)
                receipts = [json.loads(path.read_text()) for path in
                            (state / 'preview-recovery' / journal['id']).glob('step-*.json')
                            if not path.name.endswith('.process.json')]
                self.assertEqual(len(receipts), 2)
                self.assertTrue(all(proof['status'] == 'stopped-and-reaped' and
                                    proof['worker_returncode'] == 0 for proof in receipts))
                self.assertIn(observed['pid'], [proof['worker_pid'] for proof in receipts])
            finally:
                os.chdir(original_directory)

    def test_spawn_native_cleanup_error_retains_the_parent_owned_process_handle(self):
        from types import SimpleNamespace
        ctypes, libc, Actions = matrix.linux_probe_spawn_api()
        observed = []
        def spawn(out, *args):
            result = libc.pidfd_spawn(out, *args)
            if not result:
                observed.append((out._obj.value, matrix.linux_probe_pid(out._obj.value)))
            return result
        def destroy(actions):
            self.assertEqual(libc.posix_spawn_file_actions_destroy(actions), 0)
            return 5  # Inject an uncertain native cleanup result after spawn.
        injected = SimpleNamespace(
            posix_spawn_file_actions_init=libc.posix_spawn_file_actions_init,
            posix_spawn_file_actions_adddup2=libc.posix_spawn_file_actions_adddup2,
            posix_spawn_file_actions_destroy=destroy, pidfd_spawn=spawn)
        before = set(os.listdir('/proc/self/fd'))
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            with patch.object(matrix, 'linux_probe_spawn_api', return_value=(ctypes, injected, Actions)), \
                 patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(matrix.ContainmentCleanupError, 'file-actions cleanup failed'):
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1, completion_path=receipt)
            launch.assert_not_called()
            self.assertFalse(receipt.exists())
        self.assertEqual(len(observed), 1)
        self.assertFalse((Path('/proc') / str(observed[0][1])).exists(), 'failed spawn cleanup lost its probe')
        with self.assertRaises(OSError):
            os.fstat(observed[0][0])
        self.assertEqual(set(os.listdir('/proc/self/fd')), before)

    def test_an_empty_inventory_cannot_hide_a_still_owned_process(self):
        with patch.object(matrix, 'owned_child_pids', return_value=[]), \
             fake_child_reaper([(0, 0)]), \
             patch.object(matrix.time, 'monotonic', side_effect=[0, 31]):
            with self.assertRaisesRegex(RuntimeError, 'cleanup deadline'):
                matrix.stop_owned_children()

    def test_posix_failure_before_launch_records_no_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            with patch.object(matrix.tempfile, 'TemporaryFile', side_effect=OSError('configuration refused')), \
                 patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(OSError, 'configuration refused'):
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1,
                                       completion_path=receipt)
            launch.assert_not_called()
            self.assertIsNone(json.loads(receipt.read_text())['worker_pid'])

    def test_created_guardian_without_returned_popen_never_publishes_empty_final_proof(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            receipt = root / 'completion.json'
            ready = root / 'worker.json'
            worker = ('import json,os,time\nfrom pathlib import Path\n'
                      f'ready=Path({str(ready)!r}); staged=ready.with_suffix(".tmp")\n'
                      'staged.write_text(json.dumps(os.getpid())); staged.replace(ready)\n'
                      'time.sleep(20)\n')
            original = subprocess.Popen
            guardians = []
            worker_handles = []
            observed = {}
            def ambiguous(command, **options):
                process = original(command, **options)
                guardians.append(process)
                deadline = time.monotonic() + 5
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), 'control did not create the real guardian worker')
                worker_handles.append(os.pidfd_open(json.loads(ready.read_text())))
                self.assertFalse(matrix.pipe_readable(worker_handles[-1], 0),
                                 'control did not retain the original live worker')
                raise OSError('constructor lost its return after creating the guardian')
            try:
                with patch.object(matrix.subprocess, 'Popen', side_effect=ambiguous):
                    with self.assertRaisesRegex(matrix.ContainmentCleanupError, 'launch identity is unconfirmed'):
                        matrix.run_posix_runtime([sys.executable, '-I', '-S', '-c', worker], cwd=root,
                            env=os.environ.copy(), timeout=10, check_cancellation=lambda: None,
                            completion_path=receipt, worker_observation=observed)
                self.assertEqual(observed, {}, 'ambiguous launch was rewritten as no-worker evidence')
                self.assertFalse(receipt.exists())
                self.assertEqual(len(guardians), 1)
                guardians[0].wait(timeout=10)
                sidecar = matrix.process_cleanup_path(receipt)
                proof = json.loads(sidecar.read_text())
                self.assertEqual(proof['status'], 'processes-stopped-and-reaped')
                self.assertEqual(proof['worker_pid'], json.loads(ready.read_text()))
                self.assertEqual(len(worker_handles), 1)
                self.assertTrue(matrix.pipe_readable(worker_handles[0], 0),
                                'the original worker did not exit with its guardian')
                self.assertFalse(receipt.exists(), 'surviving guardian minted caller cleanup permission')
            finally:
                for handle in worker_handles:
                    try:
                        if not matrix.pipe_readable(handle, 0):
                            signal.pidfd_send_signal(handle, signal.SIGKILL)
                            self.assertTrue(matrix.pipe_readable(handle, 10),
                                            'fallback cleanup did not stop the retained worker')
                    finally:
                        os.close(handle)
                for process in guardians:
                    process.wait(timeout=10)

    def test_postlaunch_caller_close_uncertainty_keeps_matrix_fenced_after_actual_reaping(self):
        for role in ('configuration-copy', 'lifetime-writer', 'result-reader'):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                ready = root / 'worker.json'
                worker = ('import json,os,time\nfrom pathlib import Path\n'
                          f'ready=Path({str(ready)!r}); staged=ready.with_suffix(".tmp")\n'
                          'staged.write_text(json.dumps(os.getpid())); staged.replace(ready)\n'
                          'raise SystemExit(7)\n')
                real_popen, real_close, real_pipe = subprocess.Popen, os.close, matrix.private_pipe
                guardians, pipes, retired, injected = [], [], [], []
                targets = {}
                def private_pipe():
                    pair = real_pipe()
                    pipes.append(pair)
                    return pair
                def popen(command, **options):
                    process = real_popen(command, **options)
                    guardians.append(process)
                    targets['configuration-copy'] = options['pass_fds'][-1]
                    targets['lifetime-writer'] = pipes[0][1]
                    targets['result-reader'] = pipes[1][0]
                    deadline = time.monotonic() + 5
                    while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(ready.exists(), 'control missed the live worker boundary')
                    return process
                def close(descriptor):
                    real_close(descriptor)
                    if guardians and descriptor in {value for pair in pipes for value in pair} | set(targets.values()):
                        retired.append(descriptor)
                    if descriptor == targets.get(role) and not injected:
                        injected.append(descriptor)
                        raise OSError('postlaunch descriptor close result unknown')
                try:
                    with matrix.matrix_session(root) as state:
                        with patch.object(matrix, 'require_supported_host'), \
                             patch.object(matrix, 'private_pipe', side_effect=private_pipe), \
                             patch.object(matrix.subprocess, 'Popen', side_effect=popen), \
                             patch.object(matrix.os, 'close', side_effect=close):
                            with self.assertRaises(matrix.MatrixRecoveryRequired):
                                matrix.run_matrix_runtime(state, 25, [sys.executable, '-I', '-S', '-c', worker],
                                    cwd=root, env=os.environ.copy(), timeout=10)
                        self.assertEqual(injected, [targets[role]])
                        record = matrix.matrix_state_record(state / 'active.json')
                        receipt = state / record['receipt']
                        self.assertFalse(receipt.exists())
                        proof = matrix.matrix_state_record(matrix.process_cleanup_path(receipt))
                        observed = matrix.matrix_state_record(state / 'observed.json')['worker_observation']
                        self.assertEqual(observed['worker_pid'], json.loads(ready.read_text()))
                        self.assertEqual(observed['worker_pid'], proof['worker_pid'])
                        self.assertEqual(observed['worker_returncode'], proof['worker_returncode'])
                        self.assertEqual(proof['status'], 'processes-stopped-and-reaped')
                        self.assertEqual(len(guardians), 1)
                        self.assertIsNotNone(guardians[0].returncode)
                        self.assertEqual(set(retired), {value for pair in pipes for value in pair} | set(targets.values()))
                        before = (state / 'active.json').read_bytes()
                    with patch.object(matrix, 'run_runtime') as next_worker:
                        with self.assertRaises(matrix.MatrixRecoveryRequired):
                            with matrix.matrix_session(root):
                                self.fail('process-only proof cleared caller-close uncertainty')
                    next_worker.assert_not_called()
                    self.assertEqual((state / 'active.json').read_bytes(), before)
                finally:
                    for process in guardians:
                        process.wait(timeout=10)

    def test_configuration_object_close_uncertainty_withholds_prelaunch_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            receipt = root / 'completion.json'
            source = tempfile.TemporaryFile()
            closes = []
            class Configuration:
                def __getattr__(self, name):
                    return getattr(source, name)
                def __enter__(self):
                    return self
                def __exit__(self, *ignored):
                    self.close()
                def close(self):
                    closes.append(True)
                    source.close()
                    raise OSError('configuration object close result unknown')
            before = set(os.listdir('/proc/self/fd'))
            with patch.object(matrix.tempfile, 'TemporaryFile', return_value=Configuration()), \
                 patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaises(matrix.ContainmentCleanupError):
                    matrix.run_posix_runtime(['unused'], cwd=root, env={}, timeout=1,
                        check_cancellation=lambda: None, completion_path=receipt)
            launch.assert_not_called()
            self.assertEqual(closes, [True])
            self.assertFalse(receipt.exists())
            self.assertFalse(matrix.process_cleanup_path(receipt).exists())
            self.assertLess(len(os.listdir('/proc/self/fd')), len(before))

    def test_guardian_pipe_rollback_uncertainty_never_publishes_process_or_final_proof(self):
        driver = (
            'import fcntl,json,os,sys,tempfile\nfrom pathlib import Path\nfrom unittest.mock import Mock,patch\n'
            'sys.path.insert(0,sys.argv[1])\nimport run_mixin_fixture_matrix as m\n'
            'root,uncertain=Path(sys.argv[2]),sys.argv[3]=="uncertain"\n'
            'owner_read,owner_write=os.pipe(); result_read,result_write=os.pipe()\n'
            'configuration=tempfile.TemporaryFile(); config=os.dup(configuration.fileno()); configuration.close()\n'
            'real_pipe,real_close=os.pipe,os.close\nretired=[]\n'
            'api=m.linux_descriptor_api(); native=api[1]\n'
            'os.close(0)\nacquired=real_pipe(); assert acquired[0]==0\n'
            'def pipe(slots,flags):\n'
            '    slots[0],slots[1]=acquired; return 0\n'
            'def close(descriptor):\n'
            '    real_close(descriptor)\n'
            '    if descriptor in acquired:\n'
            '        retired.append(descriptor)\n'
            '        if uncertain and descriptor==0: raise OSError("guardian rollback retirement unknown")\n'
            'launch=Mock(side_effect=AssertionError("worker entered after guardian pipe failure"))\n'
            'proof=root/"completion.json.process.json"\n'
            'with patch.object(m,"linux_descriptor_api",return_value=api),'
            'patch.object(native,"pipe2",side_effect=pipe),patch.object(m.os,"close",side_effect=close),'
            'patch.object(native,"fcntl",side_effect=MemoryError("guardian relocation refused")),'
            'patch.object(m.subprocess,"Popen",launch):\n'
            '    try: code=m.posix_guardian(owner_read,result_write,config,proof)\n'
            '    except m.ContainmentCleanupError: pass\n'
            '    else: raise AssertionError("unconfirmed duplicate acquisition produced cleanup proof")\n'
            'launch.assert_not_called(); assert sorted(acquired)==sorted(retired)\n'
            'real_close(owner_write); messages=[]\n'
            'with os.fdopen(result_read,"rb") as output:\n'
            '    messages=[json.loads(line) for line in output]\n'
            'assert any(value["event"]=="error" for value in messages)\n'
            'assert not any(value["event"]=="completed" for value in messages)\n'
            'assert not proof.exists()\n'
            'assert not (root/"completion.json").exists()\n')
        for phase in ('known-clean', 'uncertain'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                completed = subprocess.run([sys.executable, '-I', '-S', '-c', driver,
                    str(ROOT / 'scripts'), str(Path(temporary).resolve()), phase],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_high_numbered_lifetime_and_result_pipes_complete(self):
        import resource
        handles = []
        previous_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
        if previous_limit[0] < 1200:
            if previous_limit[1] != resource.RLIM_INFINITY and previous_limit[1] < 1200:
                self.skipTest('host cannot allocate descriptors above FD_SETSIZE')
            resource.setrlimit(resource.RLIMIT_NOFILE, (1200, previous_limit[1]))
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            try:
                while not handles or handles[-1] < 1100:
                    handles.append(os.open(os.devnull, os.O_RDONLY))
                result = matrix.run_runtime([sys.executable, '-c', 'raise SystemExit(7)'],
                                            cwd=temp, env=os.environ.copy(), timeout=10,
                                            completion_path=receipt)
                self.assertEqual(result, 7)
                self.assertEqual(json.loads(receipt.read_text())['worker_returncode'], 7)
            finally:
                for handle in handles:
                    os.close(handle)
                resource.setrlimit(resource.RLIMIT_NOFILE, previous_limit)

    def test_ignored_sigchld_cannot_hide_receipt_publication_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            receipt = root / 'completion.json'
            worker = ('from pathlib import Path\n'
                      f'Path({str(receipt)!r}).write_text("conflicting untrusted file")\n')
            driver = ('import os, signal, sys\nfrom pathlib import Path\n'
                      f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                      'import run_mixin_fixture_matrix as m\n'
                      'signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n'
                      'try:\n'
                      f'    m.run_runtime([sys.executable, "-c", {worker!r}], cwd={str(root)!r}, '
                      f'env=os.environ.copy(), timeout=10, completion_path=Path({str(receipt)!r}))\n'
                      'except FileExistsError as exc:\n'
                      '    assert "no-replacement receipt publication" in str(exc), str(exc)\n'
                      'else: raise AssertionError("conflicting caller completion was accepted")\n')
            result = subprocess.run([sys.executable, '-c', driver], capture_output=True, text=True,
                                    timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(receipt.read_text(), 'conflicting untrusted file')

    def fixture(self, root, *, exit_leader):
        stop, ready = root / 'stop', root / 'ready'
        child_pid, worker_pid = root / 'child.pid', root / 'worker.pid'
        child = ('import os, time\nfrom pathlib import Path\n'
                 f'Path({str(child_pid)!r}).write_text(str(os.getpid()))\n'
                 f'Path({str(ready)!r}).touch()\n'
                 f'stop = Path({str(stop)!r}); deadline = time.monotonic() + 30\n'
                 'while not stop.exists() and time.monotonic() < deadline: time.sleep(0.01)\n')
        fixture = root / 'fixture.py'
        fixture.write_text('import os, subprocess, sys, time\nfrom pathlib import Path\n'
                           f'Path({str(worker_pid)!r}).write_text(str(os.getpid()))\n'
                           f'subprocess.Popen([sys.executable, "-c", {child!r}], start_new_session=True)\n'
                           f'deadline = time.monotonic() + 30; stop = Path({str(stop)!r})\n'
                           f'while not Path({str(ready)!r}).exists() and time.monotonic() < deadline: time.sleep(0.01)\n'
                           + ('raise SystemExit(7)\n' if exit_leader else
                              'while not stop.exists() and time.monotonic() < deadline: time.sleep(0.01)\n'))
        return fixture, stop, ready, worker_pid, child_pid

    def test_each_nested_runtime_reaps_its_detached_descendants_before_return(self):
        for timeout in (False, True):
            with self.subTest(timeout=timeout), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                fixture, stop, ready, worker_pid, child_pid = self.fixture(root, exit_leader=not timeout)
                report = root / 'nested-result.json'
                nested = root / 'nested.py'
                nested.write_text('import json, os, subprocess, sys, time\nfrom pathlib import Path\n'
                                  f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                                  'import run_mixin_fixture_matrix as m\n'
                                  'original = m.wait_for_guardian\n'
                                  'def ready_wait(*args, **kwargs):\n'
                                  '    if not kwargs.get("completion"):\n'
                                  '        deadline = time.monotonic() + 10\n'
                                  f'        while not Path({str(ready)!r}).exists():\n'
                                  '            if time.monotonic() >= deadline: raise AssertionError("startup failed")\n'
                                  '            time.sleep(0.01)\n'
                                  '    return original(*args, **kwargs)\n'
                                  'm.wait_for_guardian = ready_wait\n'
                                  'failure = None; result = None\n'
                                  'try:\n'
                                  f'    result = m.run_runtime([sys.executable, {str(fixture)!r}], '
                                  f'cwd={str(root)!r}, env=os.environ.copy(), timeout={0.05 if timeout else 10})\n'
                                  'except subprocess.TimeoutExpired: failure = "TimeoutExpired"\n'
                                  f'pids = [int(Path(path).read_text()) for path in {list(map(str,(worker_pid,child_pid)))!r}]\n'
                                  f'Path({str(report)!r}).write_text(json.dumps({{"result": result, "failure": failure, '
                                  '"present_before_outer_exit": [(Path("/proc") / str(pid)).exists() for pid in pids]}))\n')
                try:
                    result = matrix.run_runtime([sys.executable, str(nested)], cwd=root,
                                                env=os.environ.copy(), timeout=15)
                    self.assertEqual(result, 0)
                    record = json.loads(report.read_text())
                    self.assertEqual(record['present_before_outer_exit'], [False, False])
                    self.assertEqual(record['result'], None if timeout else 7)
                    self.assertEqual(record['failure'], 'TimeoutExpired' if timeout else None)
                finally:
                    stop.touch()

    def test_outer_cancellation_contains_detached_test_helpers_and_guardians(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            fixture, stop, ready, worker_pid, child_pid = self.fixture(root, exit_leader=False)
            helper_pid, guardian_pid, outer_pid = (root / name for name in
                                                   ('helper.pid', 'guardian.pid', 'outer.pid'))
            helper = root / 'detached-helper.py'
            helper.write_text('import os, subprocess, sys, time\nfrom pathlib import Path\n'
                              f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                              'import run_mixin_fixture_matrix as m\n'
                              f'Path({str(helper_pid)!r}).write_text(str(os.getpid()))\n'
                              'original = subprocess.Popen\n'
                              'def launch(*args, **kwargs):\n'
                              '    process = original(*args, **kwargs)\n'
                              '    deadline = time.monotonic() + 10\n'
                              f'    while not Path({str(ready)!r}).exists():\n'
                              '        if time.monotonic() >= deadline: raise RuntimeError("startup failed")\n'
                              '        time.sleep(0.01)\n'
                              '    time.sleep(0.1)\n'
                              f'    pending = Path({str(guardian_pid.with_suffix(".pending"))!r})\n'
                              '    pending.write_text(str(process.pid))\n'
                              f'    os.replace(pending, {str(guardian_pid)!r})\n'
                              '    return process\n'
                              'm.subprocess.Popen = launch\n'
                              f'm.run_runtime([sys.executable, {str(fixture)!r}], cwd={str(root)!r}, '
                              'env=os.environ.copy(), timeout=30)\n')
            outer = ('import os, subprocess, sys, time\nfrom pathlib import Path\n'
                     f'Path({str(outer_pid)!r}).write_text(str(os.getpid()))\n'
                     f'subprocess.Popen([sys.executable, {str(helper)!r}], start_new_session=True)\n'
                     f'stop = Path({str(stop)!r}); deadline = time.monotonic() + 30\n'
                     'while not stop.exists() and time.monotonic() < deadline: time.sleep(0.01)\n')
            def cancel_when_ready():
                if ready.exists() and guardian_pid.exists():
                    raise InterruptedError('cancelled with detached test subtree active')
            try:
                with self.assertRaisesRegex(InterruptedError, 'detached test subtree'):
                    matrix.run_runtime([sys.executable, '-c', outer], cwd=root,
                                       env=os.environ.copy(), timeout=15,
                                       check_cancellation=cancel_when_ready)
                for path in (outer_pid, helper_pid, guardian_pid, worker_pid, child_pid):
                    pid = int(path.read_text())
                    self.assertFalse((Path('/proc') / str(pid)).exists(),
                                     path.name + ' remained alive or unreaped after outer cancellation')
            finally:
                stop.touch()

    def test_live_threads_in_an_exited_main_thread_are_reaped(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            ready, stop, worker_pid = root / 'thread.ready', root / 'stop', root / 'worker.pid'
            worker = ('import ctypes, os, threading, time\nfrom pathlib import Path\n'
                      f'Path({str(worker_pid)!r}).write_text(str(os.getpid()))\n'
                      'def live_thread():\n'
                      f'    pending = Path({str(ready.with_suffix(".pending"))!r})\n'
                      '    pending.write_text(str(threading.get_native_id()))\n'
                      f'    os.replace(pending, {str(ready)!r})\n'
                      f'    stop = Path({str(stop)!r}); deadline = time.monotonic() + 30\n'
                      '    while not stop.exists() and time.monotonic() < deadline: time.sleep(0.01)\n'
                      'threading.Thread(target=live_thread).start()\n'
                      'ctypes.CDLL(None).pthread_exit(None)\n')
            leader_observed = []
            def cancel_when_thread_live():
                if ready.exists():
                    pid = int(worker_pid.read_text())
                    status = (Path('/proc') / str(pid) / 'stat').read_text().rsplit(') ', 1)[1].split()[0]
                    if status == 'Z':
                        thread = Path('/proc') / str(pid) / 'task' / ready.read_text() / 'stat'
                        try:
                            thread_state = thread.read_text().rsplit(') ', 1)[1].split()[0]
                        except FileNotFoundError:
                            return
                        if thread_state in ('Z', 'X'):
                            return
                        leader_observed.append(pid)
                        raise InterruptedError('main thread exited with another thread alive')
            try:
                with self.assertRaisesRegex(InterruptedError, 'another thread alive'):
                    matrix.run_runtime([sys.executable, '-c', worker], cwd=root,
                                       env=os.environ.copy(), timeout=10,
                                       check_cancellation=cancel_when_thread_live)
                self.assertEqual(len(leader_observed), 1)
                self.assertFalse((Path('/proc') / str(leader_observed[0])).exists(),
                                 'live thread survived guardian completion')
            finally:
                stop.touch()


if __name__ == '__main__':
    unittest.main()
