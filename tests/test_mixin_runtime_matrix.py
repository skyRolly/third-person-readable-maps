import json
import re
from contextlib import suppress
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
             patch.object(matrix.subprocess, 'run', side_effect=FileNotFoundError('taskkill unavailable')) as stop, \
             patch.object(matrix.time, 'monotonic', side_effect=[0, 0, 2]):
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

    def test_windows_cleanup_reaps_and_observes_every_job_worker_before_confirmation(self):
        import ctypes
        from types import SimpleNamespace
        from unittest.mock import Mock
        events = []
        class NativeHandle:
            def __int__(self):
                return 456
            def Close(self):
                events.append('close-process')
        kernel = Mock()
        kernel.CreateJobObjectW.return_value = 123
        kernel.TerminateJobObject.side_effect = lambda *args: events.append('terminate-job') or 1
        active = iter((2, 1, 0))
        def accounting(handle, kind, output, size, returned):
            value = next(active)
            output._obj.ActiveProcesses = value
            events.append(('active', value))
            return 1
        kernel.QueryInformationJobObject.side_effect = accounting
        kernel.CloseHandle.side_effect = lambda handle: events.append('close-job') or 1
        process = SimpleNamespace(_handle=NativeHandle(),
                                  wait=Mock(side_effect=lambda **kwargs: events.append('reap-worker') or 0))
        with patch.object(ctypes, 'WinDLL', return_value=kernel, create=True), \
             patch.object(matrix.time, 'sleep'):
            job = matrix.WindowsJob()
            job.assign(process)
            self.assertFalse(job.cleanup_confirmed)
            job.close()
        self.assertTrue(job.cleanup_confirmed)
        self.assertEqual(events, ['terminate-job', 'reap-worker', 'close-process',
                                  ('active', 2), ('active', 1), ('active', 0), 'close-job'])
        process.wait.assert_called_once_with(timeout=30)

    def test_failed_windows_cleanup_cannot_publish_a_recovery_receipt(self):
        import ctypes
        from unittest.mock import Mock
        kernel = Mock()
        kernel.CreateJobObjectW.return_value = 123
        kernel.QueryInformationJobObject.return_value = 0
        process = Mock(pid=456, returncode=0, _handle=456)
        process.poll.return_value = 0
        process.wait.return_value = 0
        checkpoints = iter((None, None, InterruptedError('cancelled')))
        def checkpoint():
            error = next(checkpoints)
            if error:
                raise error
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp) / 'completion.json'
            with patch.object(ctypes, 'WinDLL', return_value=kernel, create=True), \
                 patch.object(ctypes, 'WinError', side_effect=lambda code: OSError(code, 'accounting failed'), create=True), \
                 patch.object(ctypes, 'get_last_error', return_value=5, create=True), \
                 patch.object(matrix.subprocess, 'CREATE_NEW_PROCESS_GROUP', 512, create=True), \
                 patch.object(matrix.subprocess, 'Popen', return_value=process):
                with self.assertRaisesRegex(OSError, 'accounting failed'):
                    matrix.run_windows_runtime(['fixture'], cwd='.', env={}, timeout=10,
                                               check_cancellation=checkpoint, completion_path=receipt)
            self.assertFalse(receipt.exists(), 'unconfirmed job cleanup published a receipt')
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
            compiler = java.with_name('javac')
            compiler.touch(); compiler.chmod(0o755)
            runner = root / 'scripts/run_mixin_fixture_matrix.py'
            runner.parent.mkdir()
            runner.write_bytes((ROOT / 'scripts/run_mixin_fixture_matrix.py').read_bytes())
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
                self.assertIn('received signal', stderr)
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
            build = parse_workflow(workflow)['jobs']['build']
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
        pinned = '0057852bfaa89a56745cba8c7296529d2fc39830'
        self.assertEqual(cache.get('id'), 'mixin-cache')
        self.assertEqual(cache.get('uses'), 'actions/cache/restore@' + pinned)
        self.assertEqual(save.get('uses'), 'actions/cache/save@' + pinned)
        self.assertEqual(cache['with']['key'], "mixin-fixtures-${{ runner.os }}-${{ hashFiles('scripts/mixin_fixture_artifacts.py') }}-${{ github.run_id }}-${{ github.run_attempt }}")
        self.assertEqual(cache['with']['restore-keys'], "mixin-fixtures-${{ runner.os }}-${{ hashFiles('scripts/mixin_fixture_artifacts.py') }}-\n")
        self.assertEqual(save['with']['key'], '${{ steps.mixin-cache.outputs.cache-primary-key }}')
        cache_path = '${{ runner.temp }}/mixin-fixtures'
        for step in (cache, save):
            self.assertEqual(step['with']['path'], cache_path)
        for step in (provision, integration):
            self.assertEqual(step['env']['MIXIN_RUNTIME_ARTIFACT_DIR'], cache_path)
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
                return 1 if env['MIXIN_RUNTIME_EXPECTED_MAJOR'] == '11' else 0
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
            self.assertEqual(matrix.run_runtime([sys.executable, '-c', 'pass'], cwd=root,
                                                env=os.environ.copy(), timeout=10), 0)
            real_popen = subprocess.Popen
            def start(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                captured.append(process)
                return process
            real_clock = time.monotonic
            armed = [False]
            def cleanup_clock():
                if not armed[0]:
                    startup_deadline = real_clock() + 30
                    while (not ready.is_file() or not pidfile.is_file() or
                           not pidfile.read_text().strip().isdigit()):
                        if real_clock() >= startup_deadline:
                            raise RuntimeError('Java child did not become ready before cleanup test')
                        time.sleep(0.05)
                    running = windows_child_running if os.name == 'nt' else posix_child_running
                    self.assertTrue(running(int((root / 'fixture.pid').read_text())),
                                    'fixture must be live before timeout starts')
                    self.assertTrue(running(int(pidfile.read_text())),
                                    'Java descendant must be live before timeout starts')
                    armed[0] = True
                return real_clock()
            try:
                with patch.object(matrix.subprocess, 'Popen', side_effect=start), \
                     patch.object(matrix.time, 'monotonic', side_effect=cleanup_clock), \
                     self.assertRaises(subprocess.TimeoutExpired):
                    matrix.run_runtime([sys.executable, str(parent), java, str(root), str(pidfile), str(ready),
                                        str(stop), str(natural_exit)],
                                       cwd=root, env=os.environ.copy(), timeout=0.2)
                self.assertTrue(ready.is_file(), 'Java readiness was not established')
                self.assertTrue(pidfile.is_file(), 'Java child PID was not recorded')
                self.assertIsNotNone(captured[0].returncode, 'production cleanup did not reap the fixture supervisor')
                self.assertFalse(natural_exit.exists(), 'Java watchdog exit cannot prove timeout cleanup')
                self.assertFalse((root / 'fixture.natural-exit').exists(),
                                 'fixture watchdog exit cannot prove timeout cleanup')
                fixture_pid = int((root / 'fixture.pid').read_text())
                if os.name == 'nt':
                    self.assertFalse(windows_child_running(fixture_pid), 'fixture process remained alive')
                else:
                    self.assertFalse((Path('/proc') / str(fixture_pid)).exists(),
                                     'guardian did not reap the fixture process')
                pid = int(pidfile.read_text())
                def child_running():
                    if os.name == 'nt':
                        return windows_child_running(pid)
                    return posix_child_running(pid)
                self.assertFalse(child_running(), 'fixture timeout left its Java child running')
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



if __name__ == '__main__':
    unittest.main()
