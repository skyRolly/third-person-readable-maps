"""The Windows entry point must never run Gradle after a failed preflight."""
import os
import json
from contextlib import contextmanager
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def locked_directory(path):
    """Deny directory rename explicitly instead of assuming child-lock semantics."""
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    # FILE_LIST_DIRECTORY participates in sharing checks. Attribute-only
    # handles do not deny rename even when FILE_SHARE_DELETE is omitted.
    handle = kernel.CreateFileW(str(path), 0x0001, 3, None, 3, 0x02000000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield
    finally:
        if not kernel.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


@unittest.skipUnless(os.name == 'nt', 'requires Windows cmd.exe')
class WindowsPreflightTests(unittest.TestCase):
    def copy_entrypoint(self, root):
        shutil.copy2(ROOT / 'Build-Windows.bat', root)
        (root / 'scripts').mkdir()
        for name in ('local_build.py', 'run_mixin_fixture_matrix.py'):
            shutil.copy2(ROOT / 'scripts' / name, root / 'scripts' / name)

    def test_preview_options_preserve_outputs_and_forward_original_arguments(self):
        cases = [(flag, [flag]) for flag in
                 ('--dry-run', '-m', '--help', '-h', '-?', '--version', '-v')]
        cases += [('"--dry-run" "-Pmessage=hello world"', ['--dry-run', '-Pmessage=hello world']),
                  ('"" -m', ['', '-m']),
                  ('--stacktrace --dry-run -Pvalue=literal!bang',
                   ['--stacktrace', '--dry-run', '-Pvalue=literal!bang'])]
        for raw, expected in cases:
            for preflight in (0, 7):
                with self.subTest(arguments=raw, preflight=preflight), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    self.copy_entrypoint(root)
                    (root / 'scripts/verify_gradle_wrapper.py').write_text(
                        'import os\nraise SystemExit(int(os.environ["TPRM_PREFLIGHT_TEST_EXIT"]))\n')
                    (root / 'capture.py').write_text(
                        'import json,sys\nfrom pathlib import Path\n'
                        'Path("gradle-arguments.json").write_text(json.dumps(sys.argv[1:]))\n')
                    (root / 'gradlew.bat').write_bytes(
                        b'@echo off\r\npython "%~dp0capture.py" %*\r\nexit /b %errorlevel%\r\n')
                    outputs = [root / 'build/libs/old.jar', root / 'build/reports/verification/mod-jar.txt']
                    for output in outputs:
                        output.parent.mkdir(parents=True, exist_ok=True)
                        output.write_bytes(b'previous artifact')
                    env = dict(os.environ, TPRM_PREFLIGHT_TEST_EXIT=str(preflight))
                    env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')
                    # A literal command line exercises cmd.exe quoting rather
                    # than pre-tokenizing the caller's arguments in Python.
                    result = subprocess.run('cmd.exe /d /c call Build-Windows.bat ' + raw,
                                            cwd=root, env=env, capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, preflight, result.stdout + result.stderr)
                    for output in outputs:
                        self.assertEqual(output.read_bytes(), b'previous artifact')
                    captured = root / 'gradle-arguments.json'
                    self.assertEqual(captured.exists(), preflight == 0)
                    if preflight == 0:
                        self.assertEqual(json.loads(captured.read_text()),
                                         ['--no-daemon', '--console=plain', 'clean', 'build'] + expected)
                    self.assertFalse((root / '.local-validation/latest-attempt.json').exists())

    def test_only_zero_exit_starts_gradle(self):
        for code in (0, 1, -1073741819):  # Last value has the bits of a Windows access violation.
            with self.subTest(preflight_exit=code), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self.copy_entrypoint(root)
                (root / 'scripts' / 'verify_gradle_wrapper.py').write_text(
                    'import os\nos._exit(int(os.environ["TPRM_PREFLIGHT_TEST_EXIT"]))\n', encoding='utf-8')
                (root / 'gradlew.bat').write_bytes(
                    b'@echo off\r\necho ran > "%~dp0gradle-called.txt"\r\nexit /b 0\r\n')
                for stale in ('build/libs/old.jar', 'build/reports/verification/mod-jar.txt'):
                    path = root / stale
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b'previous build')
                env = dict(os.environ, TPRM_PREFLIGHT_TEST_EXIT=str(code))
                env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')
                result = subprocess.run(['cmd.exe', '/d', '/c', 'call', 'Build-Windows.bat'],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual((root / 'gradle-called.txt').exists(), code == 0, result.stdout + result.stderr)
                self.assertEqual(result.returncode == 0, code == 0, result.stdout + result.stderr)
                self.assertFalse((root / 'build/libs').exists(), result.stdout + result.stderr)
                self.assertFalse((root / 'build/reports/verification').exists(), result.stdout + result.stderr)

    def test_locked_previous_output_stops_before_preflight_or_gradle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.copy_entrypoint(root)
            (root / 'scripts/verify_gradle_wrapper.py').write_text(
                'from pathlib import Path\nPath("preflight-called.txt").touch()\n', encoding='utf-8')
            (root / 'gradlew.bat').write_bytes(
                b'@echo off\r\necho ran > "%~dp0gradle-called.txt"\r\nexit /b 0\r\n')
            report = root / 'build/reports/verification/mod-jar.txt'
            report.parent.mkdir(parents=True)
            report.write_bytes(b'previous report')
            previous = root / 'build/libs/old.jar'
            previous.parent.mkdir(parents=True)
            env = dict(os.environ)
            env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')
            previous.write_bytes(b'previous build')
            with locked_directory(root / 'build'):
                # Establish a real filesystem refusal before crediting this
                # fixture with testing the helper's failure path.
                with self.assertRaises(PermissionError):
                    os.replace(root / 'build', root / 'rename-probe')
                result = subprocess.run(['cmd.exe', '/d', '/c', 'call', 'Build-Windows.bat'],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=30)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(previous.exists())
            self.assertFalse((root / 'preflight-called.txt').exists())
            self.assertFalse((root / 'gradle-called.txt').exists())
            self.assertIn('Local build failed', result.stderr)
            self.assertEqual((root / 'build/reports/verification/mod-jar.txt').read_bytes(), b'previous report')
            # Releasing the denial restores the same real rename operation.
            os.replace(root / 'build', root / 'rename-probe')
            self.assertEqual((root / 'rename-probe/libs/old.jar').read_bytes(), b'previous build')
            self.assertEqual((root / 'rename-probe/reports/verification/mod-jar.txt').read_bytes(), b'previous report')


if __name__ == '__main__':
    unittest.main()
