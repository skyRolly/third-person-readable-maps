"""Real process controls with independent, cooperative fixture teardown."""
from contextlib import suppress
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
from test_mixin_runtime_matrix import posix_child_running


def wait_for(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError('process fixture readiness/liveness deadline expired')
        time.sleep(0.02)


@unittest.skipIf(os.name == 'nt', 'POSIX ownership and signal controls')
class PosixRuntimeOwnershipTests(unittest.TestCase):
    def fixture(self, root, exit_leader=False):
        stop, pidfile, ready = root / 'stop', root / 'child.pid', root / 'ready'
        child = ('from pathlib import Path; import time\n'
                 f'stop = Path({str(stop)!r})\nPath({str(ready)!r}).touch()\n'
                 'while not stop.exists(): time.sleep(0.02)\n')
        fixture = root / 'fixture.py'
        fixture.write_text('from pathlib import Path\nimport subprocess, sys, time\n'
                           f'stop = Path({str(stop)!r})\n'
                           f'child = subprocess.Popen([sys.executable, "-c", {child!r}])\n'
                           f'Path({str(pidfile)!r}).write_text(str(child.pid))\n' +
                           ('' if exit_leader else 'while not stop.exists(): time.sleep(0.02)\n'))
        return fixture, stop, pidfile, ready

    def clean_fixture(self, stop, processes):
        # This independent stop path runs after all assertions. It cannot turn
        # missing production cleanup into a passing liveness assertion.
        stop.touch()
        pidfile = stop.parent / 'child.pid'
        if pidfile.is_file() and pidfile.read_text().strip().isdigit():
            pid = int(pidfile.read_text())
            deadline = time.monotonic() + 5
            while posix_child_running(pid) and time.monotonic() < deadline:
                time.sleep(0.02)
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                with suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=5)

    def test_signal_inside_popen_cannot_escape_cleanup_ownership(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture, stop, pidfile, ready = self.fixture(root)
            captured = []
            real_popen = subprocess.Popen
            def interrupted_launch(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                captured.append(process)
                wait_for(lambda: ready.exists() and pidfile.exists())
                os.kill(os.getpid(), signal.SIGTERM)
                return process
            previous = signal.signal(signal.SIGTERM, matrix.terminate_matrix)
            try:
                with patch.object(matrix.subprocess, 'Popen', side_effect=interrupted_launch):
                    with self.assertRaisesRegex(InterruptedError, 'received signal'):
                        matrix.run_runtime([sys.executable, str(fixture)], cwd=root,
                                           env=os.environ.copy(), timeout=10)
                pid = int(pidfile.read_text())
                wait_for(lambda: not posix_child_running(pid))
                self.assertIsNotNone(captured[0].returncode)
            finally:
                signal.signal(signal.SIGTERM, previous)
                self.clean_fixture(stop, captured)

    def test_second_signal_during_cleanup_does_not_abort_group_sweep(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture, stop, pidfile, ready = self.fixture(root, exit_leader=True)
            captured = []
            real_popen, real_killpg = subprocess.Popen, os.killpg
            def start(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                captured.append(process)
                wait_for(lambda: ready.exists() and pidfile.exists())
                return process
            def repeated_cancel(group, sig):
                os.kill(os.getpid(), signal.SIGTERM)
                os.kill(os.getpid(), signal.SIGTERM)
                return real_killpg(group, sig)
            previous = signal.signal(signal.SIGTERM, matrix.terminate_matrix)
            try:
                with patch.object(matrix.subprocess, 'Popen', side_effect=start), \
                     patch.object(matrix.os, 'killpg', side_effect=repeated_cancel):
                    with self.assertRaisesRegex(InterruptedError, 'received signal'):
                        matrix.run_runtime([sys.executable, str(fixture)], cwd=root,
                                           env=os.environ.copy(), timeout=10)
                wait_for(lambda: not posix_child_running(int(pidfile.read_text())))
                self.assertIsNotNone(captured[0].returncode)
            finally:
                signal.signal(signal.SIGTERM, previous)
                self.clean_fixture(stop, captured)

    def test_leader_remains_unreaped_until_group_is_signaled(self):
        real_killpg = os.killpg
        reserved = []
        def verify_reserved(group, sig):
            # A reaped leader raises ChildProcessError here. Do not exercise
            # actual PID reuse or send a signal to an unrelated process group.
            result = os.waitid(os.P_PID, group, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            self.assertIsNotNone(result)
            self.assertEqual(result.si_pid, group)
            reserved.append(group)
            return real_killpg(group, sig)
        with patch.object(matrix.os, 'killpg', side_effect=verify_reserved):
            result = matrix.run_runtime([sys.executable, '-c', 'raise SystemExit(7)'],
                                        cwd=ROOT, env=os.environ.copy(), timeout=10)
        self.assertEqual(result, 7)
        self.assertEqual(len(reserved), 1)
        with self.assertRaises(ChildProcessError):
            os.waitid(os.P_PID, reserved[0], os.WEXITED | os.WNOHANG | os.WNOWAIT)

    def test_timeout_kills_tree_with_no_java_readiness_dependency(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture, stop, pidfile, ready = self.fixture(root)
            captured = []
            real_popen = subprocess.Popen
            def start(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                captured.append(process)
                wait_for(lambda: ready.exists() and pidfile.exists())
                return process
            try:
                with patch.object(matrix.subprocess, 'Popen', side_effect=start):
                    with self.assertRaises(subprocess.TimeoutExpired):
                        matrix.run_runtime([sys.executable, str(fixture)], cwd=root,
                                           env=os.environ.copy(), timeout=0.05)
                wait_for(lambda: not posix_child_running(int(pidfile.read_text())))
            finally:
                self.clean_fixture(stop, captured)


if __name__ == '__main__':
    unittest.main()
