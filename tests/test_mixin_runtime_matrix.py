import json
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


def windows_child_running(pid):
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.OpenProcess(0x00100000, False, pid)
    if not handle:
        error = ctypes.get_last_error()
        if error == 87:  # ERROR_INVALID_PARAMETER: the process no longer exists.
            return False
        raise ctypes.WinError(error)
    try:
        status = kernel.WaitForSingleObject(handle, 0)
        if status == 0x102:
            return True
        if status == 0:
            return False
        if status == 0xffffffff:
            raise ctypes.WinError(ctypes.get_last_error())
        raise OSError('unexpected Windows process wait status: ' + str(status))
    finally:
        if not kernel.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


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

    def test_windows_job_precedes_child_release_and_requires_no_taskkill(self):
        from unittest.mock import Mock
        env = {'PATH': 'fixture'}
        process = Mock(pid=123)
        process.wait.side_effect = [subprocess.TimeoutExpired('fixture', 1), 0]
        process.poll.return_value = 0
        job = Mock()
        events = []
        job.assign.side_effect = lambda child: events.append(('assigned', child))
        process.stdin.write.side_effect = lambda value: events.append(('released', value))
        with patch.object(matrix, 'WindowsJob', return_value=job), \
             patch.object(matrix.subprocess, 'CREATE_NEW_PROCESS_GROUP', 512, create=True), \
             patch.object(matrix.subprocess, 'Popen', return_value=process) as start, \
             patch.object(matrix.subprocess, 'run', side_effect=FileNotFoundError('taskkill unavailable')) as stop:
            with self.assertRaises(subprocess.TimeoutExpired):
                matrix.run_windows_runtime(['fixture'], cwd='.', env=env, timeout=1)
            self.assertEqual(events, [('assigned', process), ('released', b'1')])
            self.assertIs(start.call_args.kwargs['env'], env)
            self.assertEqual(start.call_args.args[0][:4], [sys.executable, '-I', '-S', '-c'])
            job.close.assert_called()
            stop.assert_not_called()

    def test_windows_assignment_failure_never_releases_fixture(self):
        from unittest.mock import Mock
        process = Mock(pid=123)
        process.poll.return_value = None
        job = Mock()
        job.assign.side_effect = OSError('cannot assign job')
        with patch.object(matrix, 'WindowsJob', return_value=job), \
             patch.object(matrix.subprocess, 'CREATE_NEW_PROCESS_GROUP', 512, create=True), \
             patch.object(matrix.subprocess, 'Popen', return_value=process):
            with self.assertRaisesRegex(OSError, 'cannot assign job'):
                matrix.run_windows_runtime(['fixture'], cwd='.', env={}, timeout=1)
        process.stdin.write.assert_not_called()
        process.kill.assert_called_once()
        process.wait.assert_called_once_with(timeout=30)
        job.close.assert_called()

    def test_windows_job_uses_kill_on_close_and_the_original_process_handle(self):
        import ctypes
        from types import SimpleNamespace
        from unittest.mock import Mock
        kernel = Mock()
        kernel.CreateJobObjectW.return_value = 123
        kernel.SetInformationJobObject.return_value = 1
        kernel.AssignProcessToJobObject.return_value = 1
        kernel.CloseHandle.return_value = 1
        with patch.object(ctypes, 'WinDLL', return_value=kernel, create=True):
            job = matrix.WindowsJob()
            limits = kernel.SetInformationJobObject.call_args.args[2]._obj
            self.assertEqual(limits.BasicLimitInformation.LimitFlags, 0x2000)
            kernel.CreateJobObjectW.assert_called_once_with(None, None)
            job.assign(SimpleNamespace(_handle=0x100000001))
            kernel.AssignProcessToJobObject.assert_called_once_with(123, 0x100000001)
            job.close()
            job.close()
            kernel.CloseHandle.assert_called_once_with(123)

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
            runner = root / 'scripts/run_mixin_fixture_matrix.py'
            runner.parent.mkdir()
            runner.write_bytes((ROOT / 'scripts/run_mixin_fixture_matrix.py').read_bytes())
            pidfile = root / 'child.pid'
            start_child = ('import pathlib, subprocess, sys, time\n'
                           'child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])\n'
                           'pathlib.Path(' + repr(str(pidfile)) + ').write_text(str(child.pid))\n')
            fixture.write_text(start_child)
            self.assertEqual(matrix.run_runtime([sys.executable, str(fixture)], cwd=root,
                                                env=os.environ.copy(), timeout=10), 0)
            pid = int(pidfile.read_text())
            deadline = time.monotonic() + 10
            while posix_child_running(pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertFalse(posix_child_running(pid), 'leader exit left its child running')
            pidfile.unlink()
            fixture.write_text(start_child + 'time.sleep(60)\n')
            env = os.environ.copy()
            env['MIXIN_JAVA_25_HOME'] = str(java.parents[1])
            process = subprocess.Popen([sys.executable, str(runner)], cwd=root, env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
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
                self.assertIn('received signal', stderr)
                deadline = time.monotonic() + 10
                while posix_child_running(pid) and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertFalse(posix_child_running(pid), 'SIGTERM left its child running')
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=10)

    def test_ci_provisions_and_requires_the_real_runtime_matrix(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        build = workflow.split('\n  dependency-graph:', 1)[0]
        static = build.index('name: Test static verification')
        cache = build.index('name: Restore pinned Mixin fixture cache')
        provision = build.index('name: Provision pinned Mixin fixture artifacts')
        integration = build.index('name: Test real Mixin transformations on required runtimes')
        self.assertLess(static, cache)
        self.assertLess(cache, provision)
        self.assertLess(provision, integration)
        provision_step = build[provision:integration]
        integration_step = build[integration:].split('\n      - ', 1)[0]
        self.assertIn('python scripts/provision_mixin_fixtures.py', provision_step)
        self.assertIn('python scripts/run_mixin_fixture_matrix.py', integration_step)
        self.assertNotIn('\n        if:', provision_step)
        self.assertNotIn('\n        if:', integration_step)
        metadata = json.loads((ROOT / 'src/main/resources/fabric.mod.json').read_text(encoding='utf-8-sig'))
        for version in matrix.required_runtimes(metadata):
            if version == 25:
                self.assertIn("java-version: '25.0.5+8'", build)
            else:
                self.assertIn(f"java-version: '{version}'", build)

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
            environment = {'GH_TOKEN': 'synthetic', 'GITHUB_TOKEN': 'synthetic',
                           'INPUT_GITHUB-TOKEN': 'synthetic'}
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
                self.assertTrue(all(name not in env for name in
                                    ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN')))
                self.assertEqual({name: env[name] for name in relative}, expected_paths)
                calls.append(env['MIXIN_RUNTIME_EXPECTED_MAJOR'])
                return 1 if env['MIXIN_RUNTIME_EXPECTED_MAJOR'] == '11' else 0
            with patch.object(matrix, 'ROOT', root), patch.dict(os.environ, environment, clear=True), \
                 patch.object(matrix, 'run_runtime', side_effect=run):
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

    def test_timeout_stops_the_fixture_and_its_java_child(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'Sleeper.java'
            source.write_text('public class Sleeper { public static void main(String[] a) throws Exception '
                              '{ java.nio.file.Files.write(java.nio.file.Paths.get(a[0]), new byte[]{1}); '
                              'Thread.sleep(60000); } }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(source)], check=True, capture_output=True)
            parent = root / 'parent.py'
            parent.write_text('import pathlib, subprocess, sys, time\n'
                              'child = subprocess.Popen([sys.argv[1], "-cp", sys.argv[2], "Sleeper", sys.argv[4]])\n'
                              'pathlib.Path(sys.argv[3]).write_text(str(child.pid))\n'
                              'time.sleep(60)\n', encoding='utf-8')
            pidfile = root / 'child.pid'
            ready = root / 'java.ready'
            self.assertEqual(matrix.run_runtime([sys.executable, '-c', 'pass'], cwd=root,
                                                env=os.environ.copy(), timeout=10), 0)
            real_popen = subprocess.Popen
            def start_after_readiness(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                wait = process.wait
                def wait_after_readiness(timeout=None):
                    if timeout == 0.2:
                        deadline = time.monotonic() + 30
                        while (not ready.is_file() or not pidfile.is_file() or
                               not pidfile.read_text().strip().isdigit()):
                            if process.poll() is not None or time.monotonic() >= deadline:
                                raise RuntimeError('Java child did not become ready before cleanup test')
                            time.sleep(0.05)
                    return wait(timeout=timeout)
                process.wait = wait_after_readiness
                return process
            with patch.object(matrix.subprocess, 'Popen', side_effect=start_after_readiness), \
                 self.assertRaises(subprocess.TimeoutExpired):
                matrix.run_runtime([sys.executable, str(parent), java, str(root), str(pidfile), str(ready)],
                                   cwd=root, env=os.environ.copy(), timeout=0.2)
            self.assertTrue(ready.is_file(), 'Java readiness was not established')
            self.assertTrue(pidfile.is_file(), 'Java child PID was not recorded')
            pid = int(pidfile.read_text())
            def child_running():
                if os.name == 'nt':
                    return windows_child_running(pid)
                return posix_child_running(pid)
            deadline = time.monotonic() + 10
            while child_running() and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertFalse(child_running(), 'fixture timeout left its Java child running')


if __name__ == '__main__':
    unittest.main()
