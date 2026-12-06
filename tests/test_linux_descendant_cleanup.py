"""Exercise guardian cleanup against real nested and detached process trees."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import run_mixin_fixture_matrix as matrix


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


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux subreaper ownership')
class LinuxDescendantCleanupTests(unittest.TestCase):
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
                 patch.object(Path, 'read_text', return_value=status), patch.object(matrix.os, 'fork') as fork:
                with self.assertRaisesRegex(RuntimeError, 'current PID namespace'):
                    matrix.require_supported_host()
                fork.assert_not_called()
        with patch.object(matrix.os, 'readlink', return_value=pid), \
             patch.object(Path, 'read_text', return_value='Name:\tfixture\nNSpid:\t' + pid + '\n'):
            matrix.require_linux_pid_namespace()

    def test_second_probe_pipe_failure_closes_the_first_pipe(self):
        descriptors = os.pipe()
        with patch.object(matrix, 'require_linux_process_handles'), \
             patch.object(matrix.os, 'pipe', side_effect=[descriptors, OSError('second pipe refused')]), \
             patch.object(matrix.os, 'fork') as fork:
            with self.assertRaisesRegex(OSError, 'second pipe refused'):
                matrix.probe_linux_containment()
        fork.assert_not_called()
        for descriptor in descriptors:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_partial_probe_setup_close_failure_withholds_empty_receipt(self):
        descriptors = os.pipe()
        real_close = os.close
        def close(descriptor):
            if descriptor == descriptors[0]:
                raise OSError('synthetic first pipe close failure')
            real_close(descriptor)
        try:
            with tempfile.TemporaryDirectory() as temp:
                receipt = Path(temp).resolve() / 'completion.json'
                with patch.object(matrix, 'require_linux_process_handles'), \
                     patch.object(matrix.os, 'pipe', side_effect=[descriptors, OSError('second pipe refused')]), \
                     patch.object(matrix.os, 'close', side_effect=close), \
                     patch.object(matrix.subprocess, 'Popen') as launch:
                    with self.assertRaisesRegex(matrix.ContainmentCleanupError, 'cleanup was not confirmed'):
                        matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1, completion_path=receipt)
                launch.assert_not_called()
                self.assertFalse(receipt.exists())
                with self.assertRaises(OSError):
                    os.fstat(descriptors[1])
        finally:
            real_close(descriptors[0])

    def test_stopped_preflight_probes_are_killed_and_reaped_with_a_bounded_watchdog(self):
        for phase in ('before-ready', 'after-ready'):
            with self.subTest(phase=phase):
                driver = ('import os, signal, sys, time\nfrom pathlib import Path\n'
                          f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                          'import run_mixin_fixture_matrix as m\n'
                          'm.PROBE_READY_TIMEOUT = 0.05\n'
                          'm.PROBE_GRACE_TIMEOUT = 0.05\n'
                          'm.PROBE_KILL_TIMEOUT = 2\n'
                          'parent = os.getpid(); probes = []\n'
                          'real_fork, real_read, real_enable = os.fork, os.read, m.subreaper_configuration\n'
                          'def fork():\n'
                          '    pid = real_fork()\n'
                          '    if pid:\n'
                          '        probes.append(pid)\n'
                          '        deadline = time.monotonic() + 5\n'
                          '        while True:\n'
                          '            stopped = os.waitid(os.P_PID, pid, os.WSTOPPED | os.WNOHANG | os.WNOWAIT)\n'
                          '            if stopped is not None and stopped.si_status == signal.SIGSTOP: break\n'
                          '            if time.monotonic() >= deadline: raise AssertionError("probe did not enter SIGSTOP")\n'
                          '            time.sleep(0.01)\n'
                          '    return pid\n'
                          'def enable(value=None):\n'
                          f'    if value and {phase == "before-ready"!r}: os.kill(os.getpid(), signal.SIGSTOP)\n'
                          '    return real_enable(value)\n'
                          'def read(*args):\n'
                          f'    if os.getpid() != parent and {phase == "after-ready"!r}: os.kill(os.getpid(), signal.SIGSTOP)\n'
                          '    return real_read(*args)\n'
                          'm.os.fork, m.os.read, m.subreaper_configuration = fork, read, enable\n'
                          'failed = False\n'
                          'try: m.require_supported_host()\n'
                          'except RuntimeError as exc:\n'
                          '    if "activation failed" not in str(exc): raise\n'
                          '    failed = True\n'
                          f'if failed != {phase == "before-ready"!r}: raise AssertionError("wrong readiness result")\n'
                          'if len(probes) != 1: raise AssertionError("probe was not created")\n'
                          'if (Path("/proc") / str(probes[0])).exists(): raise AssertionError("probe remained unreaped")\n')
                # An outer guardian gives this intentionally stopped child an
                # independent teardown path if the inner preflight regresses.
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
        # Substitute another live child's PID for fork's parent-side result.
        # This models numeric PID reuse deterministically, without claiming a
        # kernel PID wrap occurred. The transferred handle must still identify
        # the actual probe, even when the other PID also passes parentage checks.
        driver = ('import os, signal, subprocess, sys\nfrom pathlib import Path\n'
                  f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                  'import run_mixin_fixture_matrix as m\n'
                  'signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n'
                  'other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])\n'
                  'actual = []; real_fork = os.fork; real_enable = m.subreaper_configuration\n'
                  'def fork():\n'
                  '    pid = real_fork()\n'
                  '    if pid:\n'
                  '        actual.append(pid)\n'
                  '        return other.pid\n'
                  '    return 0\n'
                  'def enable(value=None):\n'
                  '    if value: raise OSError("probe setup refused")\n'
                  '    return real_enable(value)\n'
                  'm.os.fork, m.subreaper_configuration = fork, enable\n'
                  'try:\n'
                  '    try: m.probe_linux_containment()\n'
                  '    except RuntimeError as exc:\n'
                  '        if "activation failed" not in str(exc): raise\n'
                  '    else: raise AssertionError("failed probe was accepted")\n'
                  '    if other.poll() is not None: raise AssertionError("unrelated numeric PID was signaled")\n'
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

    def test_hidden_known_worker_is_signalled_and_first_reaped_status_is_retained(self):
        with patch.object(matrix, 'owned_child_pids', return_value=[]), \
             patch.object(matrix.os, 'kill') as kill, \
             patch.object(matrix.os, 'waitpid', side_effect=[(123, 7 << 8), (123, 9), ChildProcessError()]):
            self.assertEqual(matrix.stop_owned_children(worker_pid=123), {123: 7})
        kill.assert_called_once_with(123, signal.SIGKILL)

    def test_preflight_rejects_wrong_namespace_and_invisible_probe(self):
        with patch.object(matrix.os, 'readlink', return_value=str(os.getpid() + 1)), \
             patch.object(matrix.os, 'fork') as fork:
            with self.assertRaisesRegex(RuntimeError, 'current PID namespace'):
                matrix.require_supported_host()
            fork.assert_not_called()
        observed = []
        fork = os.fork
        def capture_probe():
            pid = fork()
            if pid:
                observed.append(pid)
            return pid
        with patch.object(matrix, 'owned_child_pids', return_value=[]), \
             patch.object(matrix.os, 'fork', side_effect=capture_probe):
            with self.assertRaisesRegex(RuntimeError, 'live containment probe'):
                matrix.require_supported_host()
        self.assertEqual(len(observed), 1)
        self.assertFalse((Path('/proc') / str(observed[0])).exists(), 'preflight left its probe unreaped')

    def test_preflight_checks_actual_enable_and_preserves_caller_subreaper_state(self):
        before = matrix.subreaper_configuration()
        original = matrix.subreaper_configuration
        def refuse_enable(enabled=None):
            if enabled:
                raise PermissionError('synthetic child-subreaper enable refusal')
            return original(enabled)
        with patch.object(matrix, 'subreaper_configuration', side_effect=refuse_enable):
            with self.assertRaisesRegex(RuntimeError, 'activation failed'):
                matrix.require_supported_host()
        self.assertEqual(matrix.subreaper_configuration(), before)
        matrix.require_supported_host()
        self.assertEqual(matrix.subreaper_configuration(), before)

    def test_an_empty_inventory_cannot_hide_a_still_owned_process(self):
        with patch.object(matrix, 'owned_child_pids', return_value=[]), \
             patch.object(matrix.os, 'waitpid', return_value=(0, 0)), \
             patch.object(matrix.time, 'monotonic', side_effect=[0, 31]):
            with self.assertRaisesRegex(RuntimeError, 'cleanup deadline'):
                matrix.stop_owned_children()

    def test_posix_launch_failure_records_no_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            with patch.object(matrix.subprocess, 'Popen', side_effect=OSError('launch refused')):
                with self.assertRaisesRegex(OSError, 'launch refused'):
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1,
                                       completion_path=receipt)
            self.assertIsNone(json.loads(receipt.read_text())['worker_pid'])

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
                      'except RuntimeError as exc:\n'
                      '    assert "acknowledgement" in str(exc), str(exc)\n'
                      'else: raise AssertionError("missing guardian completion was accepted")\n')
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
