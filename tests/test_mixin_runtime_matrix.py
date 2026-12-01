import json
import os
from pathlib import Path
import sys
import tempfile
import subprocess
import time
import unittest
from unittest.mock import patch

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import run_mixin_fixture_matrix as matrix


class MixinRuntimeMatrixTests(unittest.TestCase):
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
        metadata = json.loads((ROOT / 'src/main/resources/fabric.mod.json').read_text(encoding='utf-8'))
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
                              '{ Thread.sleep(60000); } }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(source)], check=True, capture_output=True)
            parent = root / 'parent.py'
            parent.write_text('import pathlib, subprocess, sys, time\n'
                              'child = subprocess.Popen([sys.argv[1], "-cp", sys.argv[2], "Sleeper"])\n'
                              'pathlib.Path(sys.argv[3]).write_text(str(child.pid))\n'
                              'time.sleep(60)\n', encoding='utf-8')
            pidfile = root / 'child.pid'
            self.assertEqual(matrix.run_runtime([sys.executable, '-c', 'pass'], cwd=root,
                                                env=os.environ.copy(), timeout=10), 0)
            with self.assertRaises(subprocess.TimeoutExpired):
                matrix.run_runtime([sys.executable, str(parent), java, str(root), str(pidfile)],
                                   cwd=root, env=os.environ.copy(), timeout=3)
            self.assertTrue(pidfile.is_file(), 'Java child did not start before timeout')
            pid = int(pidfile.read_text())
            def child_running():
                if os.name == 'nt':
                    import ctypes
                    from ctypes import wintypes
                    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
                    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
                    kernel.OpenProcess.restype = wintypes.HANDLE
                    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
                    kernel.WaitForSingleObject.restype = wintypes.DWORD
                    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
                    handle = kernel.OpenProcess(0x00100000, False, pid)
                    if not handle:
                        return False
                    try:
                        return kernel.WaitForSingleObject(handle, 0) == 0x102
                    finally:
                        kernel.CloseHandle(handle)
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return False
                proc = Path('/proc') / str(pid) / 'stat'
                return not proc.is_file() or proc.read_text().split(') ', 1)[1].split()[0] != 'Z'
            deadline = time.monotonic() + 10
            while child_running() and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertFalse(child_running(), 'fixture timeout left its Java child running')


if __name__ == '__main__':
    unittest.main()
