"""The Windows entry point must never run Gradle after a failed preflight."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == 'nt', 'requires Windows cmd.exe')
class WindowsPreflightTests(unittest.TestCase):
    def test_only_zero_exit_starts_gradle(self):
        for code in (0, 1, -1073741819):  # Last value has the bits of a Windows access violation.
            with self.subTest(preflight_exit=code), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                shutil.copy2(ROOT / 'Build-Windows.bat', root)
                (root / 'scripts').mkdir()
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
            shutil.copy2(ROOT / 'Build-Windows.bat', root)
            (root / 'scripts').mkdir()
            (root / 'scripts/verify_gradle_wrapper.py').write_text(
                'from pathlib import Path\nPath("preflight-called.txt").touch()\n', encoding='utf-8')
            (root / 'gradlew.bat').write_bytes(
                b'@echo off\r\necho ran > "%~dp0gradle-called.txt"\r\nexit /b 0\r\n')
            previous = root / 'build/libs/old.jar'
            previous.parent.mkdir(parents=True)
            env = dict(os.environ)
            env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')
            with previous.open('wb') as locked:
                locked.write(b'previous build')
                locked.flush()
                result = subprocess.run(['cmd.exe', '/d', '/c', 'call', 'Build-Windows.bat'],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=30)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(previous.exists())
            self.assertFalse((root / 'preflight-called.txt').exists())
            self.assertFalse((root / 'gradle-called.txt').exists())
            self.assertIn('Failed to invalidate previous build output', result.stderr)


if __name__ == '__main__':
    unittest.main()
