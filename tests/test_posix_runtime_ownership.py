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
                 'deadline = time.monotonic() + 120\n'
                 'while not stop.exists() and time.monotonic() < deadline: time.sleep(0.02)\n'
                 f'if not stop.exists(): Path({str(root / "child.natural-exit")!r}).touch()\n')
        fixture = root / 'fixture.py'
        fixture.write_text('from pathlib import Path\nimport os, subprocess, sys, time\n'
                           f'stop = Path({str(stop)!r})\n'
                           f'Path({str(root / "worker.pid")!r}).write_text(str(os.getpid()))\n'
                           f'child = subprocess.Popen([sys.executable, "-c", {child!r}])\n'
                           f'pending = Path({str(pidfile.with_suffix(".pending"))!r})\n'
                           'pending.write_text(str(child.pid))\n'
                           f'os.replace(pending, {str(pidfile)!r})\n' +
                           ('' if exit_leader else 'deadline = time.monotonic() + 120\n'
                            'while not stop.exists() and time.monotonic() < deadline: time.sleep(0.02)\n'
                            f'if not stop.exists(): Path({str(root / "worker.natural-exit")!r}).touch()\n'))
        return fixture, stop, pidfile, ready

    def clean_fixture(self, stop, processes):
        # This independent stop path runs after all assertions. It cannot turn
        # missing production cleanup into a passing liveness assertion.
        stop.touch()
        pidfile = stop.parent / 'child.pid'
        if pidfile.is_file() and pidfile.read_text().strip().isdigit():
            pid = int(pidfile.read_text())
            deadline = time.monotonic() + 35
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
                self.assertFalse((Path('/proc') / (root / 'worker.pid').read_text()).exists(),
                                 'guardian did not reap the fixture worker')
            finally:
                signal.signal(signal.SIGTERM, previous)
                self.clean_fixture(stop, captured)

    def test_second_signal_during_cleanup_does_not_abort_group_sweep(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture, stop, pidfile, ready = self.fixture(root, exit_leader=True)
            cleanup_ready, release = root / 'cleanup.ready', root / 'cleanup.release'
            guardian = root / 'guarded-matrix.py'
            guard = ('original_cleanup = stop_owned_children\n'
                     'def stop_owned_children(*args, **kwargs):\n'
                     f'    Path({str(cleanup_ready)!r}).touch()\n'
                     '    deadline = time.monotonic() + 10\n'
                     f'    while not Path({str(release)!r}).exists():\n'
                     '        if time.monotonic() >= deadline: raise RuntimeError("cleanup handshake failed")\n'
                     '        time.sleep(0.01)\n'
                     '    return original_cleanup(*args, **kwargs)\n\n')
            source = Path(matrix.__file__).read_text()
            guardian.write_text(source.replace("if __name__ == '__main__':", guard + "if __name__ == '__main__':"))
            captured = []
            real_popen, real_wait = subprocess.Popen, matrix.wait_for_guardian
            def start(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                captured.append(process)
                wait_for(lambda: ready.exists() and pidfile.exists())
                return process
            def repeated_cancel(*args, **kwargs):
                if kwargs.get('completion'):
                    wait_for(cleanup_ready.exists)
                    self.assertTrue(posix_child_running(int(pidfile.read_text())),
                                    'cleanup checkpoint did not retain a live child')
                    os.kill(os.getpid(), signal.SIGTERM)
                    os.kill(os.getpid(), signal.SIGTERM)
                    release.touch()
                return real_wait(*args, **kwargs)
            previous = signal.signal(signal.SIGTERM, matrix.terminate_matrix)
            try:
                with patch.object(matrix.subprocess, 'Popen', side_effect=start), \
                     patch.object(matrix, '__file__', str(guardian)), \
                     patch.object(matrix, 'wait_for_guardian', side_effect=repeated_cancel):
                    with self.assertRaisesRegex(InterruptedError, 'received signal'):
                        matrix.run_runtime([sys.executable, str(fixture)], cwd=root,
                                           env=os.environ.copy(), timeout=10)
                wait_for(lambda: not posix_child_running(int(pidfile.read_text())))
                self.assertIsNotNone(captured[0].returncode)
                self.assertFalse((Path('/proc') / (root / 'worker.pid').read_text()).exists(),
                                 'guardian did not reap the fixture worker')
                self.assertFalse((Path('/proc') / pidfile.read_text()).exists(),
                                 'guardian did not reap the child after repeated cancellation')
            finally:
                release.touch()
                signal.signal(signal.SIGTERM, previous)
                self.clean_fixture(stop, captured)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'inspect the guardian-owned zombie identity in procfs')
    def test_leader_remains_unreaped_until_guardian_cleanup(self):
        real_wait = matrix.wait_for_guardian
        real_popen = subprocess.Popen
        guardians = []
        reserved = []
        def start(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            guardians.append(process)
            return process
        def verify_reserved(process, stream, state, *args, **kwargs):
            result = real_wait(process, stream, state, *args, **kwargs)
            if not kwargs.get('completion'):
                # The owner has the result, but has not yet requested cleanup.
                worker = state['worker']
                fields = (Path('/proc') / str(worker) / 'stat').read_text().rsplit(') ', 1)[1].split()
                self.assertEqual(fields[0], 'Z')
                self.assertEqual(int(fields[1]), guardians[0].pid)
                self.assertIsNone(guardians[0].returncode)
                reserved.append(worker)
            return result
        with patch.object(matrix, 'wait_for_guardian', side_effect=verify_reserved), \
             patch.object(matrix.subprocess, 'Popen', side_effect=start), \
             patch.object(matrix.os, 'killpg') as group_signal:
            result = matrix.run_runtime([sys.executable, '-c', 'raise SystemExit(7)'],
                                        cwd=ROOT, env=os.environ.copy(), timeout=10)
        group_signal.assert_not_called()
        self.assertEqual(result, 7)
        self.assertEqual(len(reserved), 1)
        self.assertIsNotNone(guardians[0].returncode)
        self.assertFalse((Path('/proc') / str(reserved[0])).exists(), 'guardian did not reap its worker')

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
                self.assertFalse((Path('/proc') / pidfile.read_text()).exists(),
                                 'guardian did not reap the descendant before timeout returned')
                self.assertIsNotNone(captured[0].returncode, 'production cleanup did not reap the guardian')
                self.assertFalse((Path('/proc') / (root / 'worker.pid').read_text()).exists(),
                                 'guardian did not reap the fixture worker')
                self.assertFalse((root / 'worker.natural-exit').exists(),
                                 'natural leader exit cannot prove timeout cleanup')
                self.assertFalse((root / 'child.natural-exit').exists(),
                                 'natural child exit cannot prove timeout cleanup')
            finally:
                self.clean_fixture(stop, captured)


if __name__ == '__main__':
    unittest.main()
