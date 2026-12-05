"""Send real console Ctrl+Break to a local-build owner and prove retryability."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import local_build


def wait_for(predicate, timeout=20):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError('Windows console control did not reach the expected state')
        time.sleep(0.02)


def run_owner(root, mode):
    local_build.ROOT = root
    if mode == 'retry':
        command = [sys.executable, '-c',
                   'from pathlib import Path; p=Path("build/libs/mod.jar"); '
                   'p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(b"retry")']
    else:
        command = [sys.executable, str(root / 'fixture.py')]
    local_build.gradle_command = lambda *args: command
    if mode == 'owner':
        original = local_build.run_step
        def before_supervision(*args, **kwargs):
            (root / 'ready').touch()
            wait_for(lambda: (root / 'release').exists())
            return original(*args, **kwargs)
        local_build.run_step = before_supervision
    return local_build.main([])


def console_driver(root):
    from test_mixin_runtime_matrix import WindowsProcessHandle
    for mode in ('owner', 'supervisor'):
        directory = root / mode
        directory.mkdir()
        (directory / 'scripts').mkdir()
        (directory / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n')
        child = ('import time\nfrom pathlib import Path\n'
                 'Path("child.ready").touch()\n'
                 'deadline = time.monotonic() + 120\n'
                 'while not Path("stop").exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
        (directory / 'fixture.py').write_text(
            'import json, os, subprocess, sys, time\nfrom pathlib import Path\n'
            f'child = subprocess.Popen([sys.executable, "-c", {child!r}])\n'
            'pending = Path("ids.pending")\n'
            'pending.write_text(json.dumps({"fixture":os.getpid(), "child":child.pid}))\n'
            'os.replace(pending, "ids.json")\n'
            'deadline = time.monotonic() + 120\n'
            'while not Path("child.ready").exists() and time.monotonic() < deadline: time.sleep(0.02)\n'
            'Path("ready").touch()\n'
            'while not Path("stop").exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
        process = None
        observed = {}
        with (directory / 'owner.log').open('w') as log:
            try:
                process = subprocess.Popen([sys.executable, __file__, '--owner', str(directory), mode],
                                           cwd=directory, stdout=log, stderr=subprocess.STDOUT,
                                           creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
                wait_for(lambda: (directory / 'ready').exists())
                journal = directory / local_build.STATE_NAME / 'latest-attempt.json'
                active = json.loads(journal.read_text())['active_step']
                if mode == 'supervisor':
                    ids = json.loads((directory / 'ids.json').read_text())
                    for name, pid in ids.items():
                        observed[name] = WindowsProcessHandle(pid)
                    assert all(worker.running() for worker in observed.values()), 'fixture was not live'
                process.send_signal(signal.CTRL_BREAK_EVENT)
                (directory / 'release').touch()
                process.wait(timeout=20)
                assert process.returncode != 0, 'Ctrl+Break did not cancel the local build'
                attempt = json.loads(journal.read_text())
                assert attempt['status'] == 'failed' and not attempt.get('active_step'), attempt
                receipt = directory / local_build.STATE_NAME / active['completion_relative']
                completion = json.loads(receipt.read_text())
                assert completion['status'] == 'stopped-and-reaped', completion
                if mode == 'supervisor':
                    assert all(not worker.running() for worker in observed.values()), 'worker survived owner exit'
                    assert isinstance(completion['worker_pid'], int), completion
                else:
                    assert completion['worker_pid'] is None, completion
                retry = subprocess.run([sys.executable, __file__, '--owner', str(directory), 'retry'],
                                       cwd=directory, stdout=log, stderr=subprocess.STDOUT, timeout=20)
                assert retry.returncode == 0, 'the following build was blocked'
                assert (directory / 'build/libs/mod.jar').read_bytes() == b'retry'
                assert json.loads(journal.read_text())['status'] == 'candidate-built'
            finally:
                (directory / 'release').touch()
                (directory / 'stop').touch()
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)
                for worker in observed.values():
                    worker.close()
    return 0


@unittest.skipUnless(os.name == 'nt', 'native Windows console Ctrl+Break control')
class WindowsLocalCancellationTests(unittest.TestCase):
    def test_ctrl_break_cleans_active_jobs_and_allows_a_following_build(self):
        # A private console makes the control independent of whether the CI
        # service itself owns a console, and keeps the test runner unsignalled.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = subprocess.SW_HIDE
            with (root / 'driver.log').open('w') as log:
                result = subprocess.run([sys.executable, __file__, '--console-driver', str(root)],
                                        stdout=log, stderr=subprocess.STDOUT,
                                        creationflags=subprocess.CREATE_NEW_CONSOLE,
                                        startupinfo=startup, timeout=70)
            diagnostics = '\n'.join(path.read_text() for path in root.rglob('*.log'))
            self.assertEqual(result.returncode, 0, diagnostics)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--console-driver':
        raise SystemExit(console_driver(Path(sys.argv[2])))
    if len(sys.argv) == 4 and sys.argv[1] == '--owner':
        raise SystemExit(run_owner(Path(sys.argv[2]), sys.argv[3]))
    unittest.main()
