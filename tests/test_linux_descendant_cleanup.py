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
            with patch.object(matrix.subprocess, 'Popen') as launch:
                with self.assertRaises(ValueError):
                    matrix.run_runtime(['unused'], cwd=temp, env={}, timeout=1,
                                       completion_path=receipt)
            launch.assert_not_called()
            self.assertEqual(receipt.read_text(), 'existing proof')

    def test_failed_windows_job_creation_records_no_worker(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp).resolve() / 'completion.json'
            with patch.object(matrix, 'WindowsJob', side_effect=OSError('job creation refused')):
                with self.assertRaisesRegex(OSError, 'job creation refused'):
                    matrix.run_windows_runtime(['unused'], cwd=temp, env={}, timeout=1,
                                               completion_path=receipt)
            self.assertIsNone(json.loads(receipt.read_text())['worker_pid'])


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux subreaper ownership')
class LinuxDescendantCleanupTests(unittest.TestCase):
    def test_unrelated_procfs_records_are_never_read(self):
        entries = [Path('/proc/1'), Path('/proc/123'), Path('/proc/self')]
        def membership(kind, pid, options):
            if pid != 123:
                raise ChildProcessError('not owned')
            self.assertTrue(options & os.WNOWAIT)
            return None
        with patch.object(Path, 'iterdir', return_value=iter(entries)), \
             patch.object(Path, 'read_bytes', side_effect=PermissionError('hidden unrelated stat')), \
             patch.object(Path, 'read_text', side_effect=PermissionError('hidden unrelated status')), \
             patch.object(matrix.os, 'waitid', side_effect=membership):
            self.assertEqual(matrix.owned_child_pids(), [123])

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
            helper.write_text('import os, subprocess, sys\nfrom pathlib import Path\n'
                              f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                              'import run_mixin_fixture_matrix as m\n'
                              f'Path({str(helper_pid)!r}).write_text(str(os.getpid()))\n'
                              'original = subprocess.Popen\n'
                              'def launch(*args, **kwargs):\n'
                              '    process = original(*args, **kwargs)\n'
                              f'    Path({str(guardian_pid)!r}).write_text(str(process.pid))\n'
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
                if ready.exists():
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
                      f'    Path({str(ready)!r}).touch()\n'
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
