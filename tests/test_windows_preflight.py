"""The Windows entry point must never run Gradle after a failed preflight."""
import os
import base64
import json
from contextlib import contextmanager
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import java_toolchain


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import gradle_launcher
import local_build
from local_build_inputs import tool_environment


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
    @classmethod
    def setUpClass(cls):
        cls.compiler_workspace = tempfile.TemporaryDirectory(prefix='windows-wrapper-argv-')
        root = Path(cls.compiler_workspace.name)
        source = root / 'CaptureMain.java'
        source.write_text('''import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
public class CaptureMain {
  static byte[] encode(String[] values) {
    StringBuilder result = new StringBuilder();
    for (String value : values) result.append(Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8))).append("\\n");
    return result.toString().getBytes(StandardCharsets.US_ASCII);
  }
  public static void main(String[] args) throws Exception {
    if ("1".equals(System.getenv("TPRM_PRIVATE_CANDIDATE_TEST"))) {
      Files.createDirectories(Paths.get("build/libs"));
      Files.write(Paths.get("build/libs/captured.jar"), new byte[] {1});
      Files.write(Paths.get("build/candidate-arguments.txt"), encode(args));
      return;
    }
    Files.write(Paths.get("gradle-arguments.txt"), encode(args));
    Files.write(Paths.get("gradle-called.txt"), new byte[] {1});
    Files.write(Paths.get("module-paths.txt"), encode(new String[] {
      System.getProperty("jdk.module.path", ""),
      System.getProperty("jdk.module.upgrade.path", "")
    }));
    Files.write(Paths.get("java-options.txt"), encode(new String[] {
      System.getProperty("fixture.java.option", ""),
      System.getProperty("fixture.gradle.option", ""),
      System.getProperty("org.gradle.appname", "")
    }));
    Files.write(Paths.get("illegal-access-option-present.txt"), Boolean.toString(
      java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments().contains("--illegal-access=permit")
    ).getBytes(StandardCharsets.US_ASCII));
    boolean preview = false;
    for (String argument : args) {
      for (String option : new String[] {"--dry-run", "--task-graph", "--help", "--version", "--status", "--stop"})
        if (argument.equals(option)) preview = true;
      if (argument.equals("-m") || argument.equals("-h") || argument.equals("-?") || argument.equals("-v")) preview = true;
    }
    if (!preview) {
      Files.createDirectories(Paths.get("build/libs"));
      Files.write(Paths.get("build/libs/captured.jar"), new byte[] {1});
    }
  }
}
''', encoding='utf-8')
        try:
            environment = tool_environment(ROOT, local_build.child_environment())
            with patch.dict(os.environ, environment, clear=True):
                compiler = java_toolchain.which('javac')
            subprocess.run([compiler, '--release', '8', str(source)], env=environment,
                           check=True, capture_output=True, text=True, timeout=60)
            cls.capture_class = (root / 'CaptureMain.class').read_bytes()
        except BaseException:
            cls.compiler_workspace.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.compiler_workspace.cleanup()

    def read_arguments(self, path):
        return [base64.b64decode(line).decode('utf-8') for line in path.read_text().splitlines()]

    def copy_entrypoint(self, root):
        shutil.copy2(ROOT / 'Build-Windows.bat', root)
        (root / 'scripts').mkdir()
        for name in ('local_build.py', 'local_build_inputs.py', 'run_mixin_fixture_matrix.py',
                     'windows_process_owner.py', 'gradle_launcher.py', 'raw_output_move.py',
                     'verify_dependency_snapshot_source.py'):
            shutil.copy2(ROOT / 'scripts' / name, root / 'scripts' / name)
        jar = root / 'gradle/wrapper/gradle-wrapper.jar'
        jar.parent.mkdir(parents=True)
        with ZipFile(jar, 'w') as archive:
            archive.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\r\nMain-Class: CaptureMain\r\n\r\n')
            archive.writestr('CaptureMain.class', self.capture_class)

    def test_preview_capture_preserves_outputs_and_forwards_original_arguments(self):
        cases = [(flag, [flag]) for flag in
                 ('--dry-run', '-m', '--help', '-h', '-?', '--version', '-v', '--status', '--stop')]
        cases += [('--task-graph', ['--task-graph']), ('--dry', ['--dry-run']),
                  ('--task-g', ['--task-graph']), ('-task-graph', ['--task-graph']),
                  ('--m', ['--dry-run']), ('-qm', ['-q', '-m'])]
        cases += [('"--dry-run" "-Pmessage=hello world"', ['--dry-run', '-Pmessage=hello world']),
                  ('--dry-run "-Pmessage=R&D"', ['--dry-run', '-Pmessage=R&D']),
                  ('--dry-run "-Dhttp.nonProxyHosts=localhost|*.example.org"',
                   ['--dry-run', '-Dhttp.nonProxyHosts=localhost|*.example.org']),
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
                    captured = root / 'gradle-arguments.txt'
                    self.assertEqual(captured.exists(), preflight == 0)
                    if preflight == 0:
                        tasks = [] if expected == ['--stop'] else ['clean', 'build']
                        self.assertEqual(self.read_arguments(captured),
                                         ['--console=plain', *tasks, *expected, '--no-daemon'])
                    if expected == ['--stop']:
                        self.assertTrue((root / '.local-validation/daemon-control/latest-preview.json').is_file())
                        self.assertFalse((root / '.local-validation/latest-preview.json').exists())
                    self.assertFalse((root / '.local-validation/latest-attempt.json').exists())

    def test_direct_python_arguments_and_jvm_options_reach_native_java_unchanged(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.copy_entrypoint(root)
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n')
            # This deliberately malformed shell command must never run: the
            # helper selects the native executable and checked JAR directly.
            (root / 'gradlew.bat').write_text('@echo shell-used > shell-used.txt\nexit /b 17\n')
            arguments = ['--dry-run', '-Pmessage=R&D', '-Dhttp.nonProxyHosts=localhost|*.example.org',
                         '-Purl=https://example.invalid/?a=1&b=2', '-Pspace=two words',
                         '-Pquote=say "hello"', '-Ppercent=%literal%', '-Pbang=literal!bang',
                         '-Predirect=a>b<c', '-Pgroup=(literal)', '']
            env = dict(os.environ,
                       JAVA_OPTS=subprocess.list2cmdline(['-Dfixture.java.option=hello world']),
                       GRADLE_OPTS=subprocess.list2cmdline(['-Dfixture.gradle.option=R&D|proxy']))
            result = subprocess.run([sys.executable, str(root / 'scripts/local_build.py'), *arguments],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(self.read_arguments(root / 'gradle-arguments.txt'),
                             ['--console=plain', 'clean', 'build', *arguments, '--no-daemon'])
            self.assertEqual(self.read_arguments(root / 'java-options.txt'), ['hello world', 'R&D|proxy', 'gradlew'])
            self.assertFalse((root / 'shell-used.txt').exists())

    def test_jvm_quote_parsing_matches_native_java_and_accepts_option_operands(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.copy_entrypoint(root)
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n')
            env = tool_environment(ROOT, local_build.child_environment())
            env.pop('GRADLE_OPTS', None)
            java = gradle_launcher.windows_java(root, env)
            jar = root / 'gradle/wrapper/gradle-wrapper.jar'
            for count in (0, 2, 4):
                raw = '-Dfixture.java.option="a' + '\\' * count + '""b"'
                option_text = raw + ' --add-opens java.base/java.lang=ALL-UNNAMED'
                # A native CreateProcess command line supplies an independent
                # oracle for Java's quote parsing; cmd.exe is never involved.
                native = subprocess.list2cmdline([java]) + ' ' + option_text + ' ' + subprocess.list2cmdline(
                    ['-jar', str(jar), '--dry-run'])
                direct = subprocess.run(native, cwd=root, env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(direct.returncode, 0, direct.stdout + direct.stderr)
                expected = self.read_arguments(root / 'java-options.txt')[0]
                self.assertEqual(expected, 'a' + '\\' * (count // 2) + '"b')
                for name in ('gradle-called.txt', 'java-options.txt', 'gradle-arguments.txt'):
                    (root / name).unlink()
                invoked = dict(env, JAVA_OPTS=option_text)
                result = subprocess.run([sys.executable, str(root / 'scripts/local_build.py'), '--dry-run'],
                                        cwd=root, env=invoked, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue((root / 'gradle-called.txt').is_file())
                self.assertTrue((root / 'gradle-arguments.txt').is_file())
                self.assertEqual(self.read_arguments(root / 'java-options.txt')[0], expected)
            for option in ('--version', '--full-version', '--help', '--list-modules', '--dry-run', '-Xlog:help'):
                (root / 'gradle-called.txt').unlink(missing_ok=True)
                # Confirm independently that Java accepts this option with a
                # zero exit while never entering the wrapper's main method.
                native = subprocess.run([java, option, '-jar', str(jar), '--dry-run'],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(native.returncode, 0, native.stdout + native.stderr)
                self.assertFalse((root / 'gradle-called.txt').exists())
                result = subprocess.run([sys.executable, str(root / 'scripts/local_build.py'), '--dry-run'],
                                        cwd=root, env=dict(env, JAVA_OPTS=option),
                                        capture_output=True, text=True, timeout=30)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse((root / 'gradle-called.txt').exists())
                self.assertNotIn('Preview command completed', result.stdout)

    def test_attached_jvm_option_operands_match_the_native_launcher(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.copy_entrypoint(root)
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n')
            env = tool_environment(ROOT, local_build.child_environment())
            for name in ('JAVA_OPTS', 'GRADLE_OPTS'):
                env.pop(name, None)
            java = gradle_launcher.windows_java(root, env)
            jar = root / 'gradle/wrapper/gradle-wrapper.jar'
            baseline = subprocess.run([java, '-jar', str(jar), '--dry-run'],
                                      cwd=root, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(baseline.returncode, 0, baseline.stdout + baseline.stderr)
            self.assertEqual((root / 'illegal-access-option-present.txt').read_text(), 'false')
            for option in ('--module-path=@modules', '--module-path=-modules',
                           '--upgrade-module-path=@modules', '--illegal-access=permit'):
                with self.subTest(option=option):
                    for name in ('gradle-called.txt', 'java-options.txt', 'gradle-arguments.txt',
                                 'illegal-access-option-present.txt'):
                        (root / name).unlink(missing_ok=True)
                    native = subprocess.run([java, option, '-jar', str(jar), '--dry-run'],
                                            cwd=root, env=env, capture_output=True, text=True, timeout=30)
                    self.assertEqual(native.returncode, 0, native.stdout + native.stderr)
                    self.assertTrue((root / 'gradle-called.txt').is_file())
                    native_paths = self.read_arguments(root / 'module-paths.txt')
                    if option.startswith('--module-path='):
                        self.assertEqual(native_paths[0], option.split('=', 1)[1])
                    elif option.startswith('--upgrade-module-path='):
                        self.assertEqual(native_paths[1], option.split('=', 1)[1])
                    else:
                        # The obsolete flag has no module-path effect. Observe
                        # the exact token in the running JVM, not merely a
                        # successful launch or a parser's proposed command.
                        self.assertEqual((root / 'illegal-access-option-present.txt').read_text(), 'true')
                    (root / 'module-paths.txt').unlink()
                    for name in ('gradle-called.txt', 'java-options.txt', 'gradle-arguments.txt',
                                 'illegal-access-option-present.txt'):
                        (root / name).unlink()
                    result = subprocess.run([sys.executable, str(root / 'scripts/local_build.py'), '--dry-run'],
                                            cwd=root, env=dict(env, JAVA_OPTS=option),
                                            capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertTrue((root / 'gradle-called.txt').is_file())
                    self.assertEqual(self.read_arguments(root / 'module-paths.txt'), native_paths)
                    if option == '--illegal-access=permit':
                        self.assertEqual((root / 'illegal-access-option-present.txt').read_text(), 'true')
                        print('TPRM_JVM_OPTION_OBSERVATION ' + json.dumps({
                            'baseline_absent': True, 'native_exact_token_present': True,
                            'helper_exact_token_present': True, 'observation_kind': 'exact-flag-presence-only',
                        }, ensure_ascii=True), flush=True)
                    self.assertEqual(self.read_arguments(root / 'gradle-arguments.txt'),
                                     ['--console=plain', 'clean', 'build', '--dry-run', '--no-daemon'])
            for name in ('gradle-called.txt', 'java-options.txt', 'gradle-arguments.txt'):
                (root / name).unlink()
            native = subprocess.run([java, '--illegal-access', 'permit', '-jar', str(jar), '--dry-run'],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(native.returncode, 0, native.stdout + native.stderr)
            result = subprocess.run([sys.executable, str(root / 'scripts/local_build.py'), '--dry-run'],
                                    cwd=root, env=dict(env, JAVA_OPTS='--illegal-access permit'),
                                    capture_output=True, text=True, timeout=30)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse((root / 'gradle-called.txt').exists())

    def test_only_zero_exit_starts_gradle(self):
        # The negative value has the bits of a Windows access violation. Test
        # failures both with preserved output and with no movement gate that
        # could conceal a helper which ignored the Wrapper's nonzero exit.
        cases = [(0, False), (0, True)] + [(code, prior_output) for code in (1, -1073741819)
                                for prior_output in (False, True)]
        for code, prior_output in cases:
            with self.subTest(preflight_exit=code, prior_output=prior_output), \
                 tempfile.TemporaryDirectory(prefix='windows build capture ') as temp:
                root = Path(temp).resolve()
                self.copy_entrypoint(root)
                (root / 'scripts' / 'verify_gradle_wrapper.py').write_text(
                    'import os\n'
                    'print("preflight=" + os.environ["TPRM_PREFLIGHT_TEST_EXIT"], flush=True)\n'
                    'os._exit(int(os.environ["TPRM_PREFLIGHT_TEST_EXIT"]))\n', encoding='utf-8')
                if prior_output:
                    for stale in ('build/libs/old.jar', 'build/reports/verification/mod-jar.txt'):
                        path = root / stale
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(b'previous build')
                else:
                    # A fresh checkout has no output displacement that could
                    # independently reject a mistakenly admitted Gradle run.
                    self.assertFalse((root / 'build').exists())
                env = dict(os.environ, TPRM_PREFLIGHT_TEST_EXIT=str(code), TPRM_PRIVATE_CANDIDATE_TEST='1')
                env.pop('JAVA_OPTS', None)
                env.pop('GRADLE_OPTS', None)
                env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')
                result = subprocess.run(['cmd.exe', '/d', '/c', 'call', 'Build-Windows.bat'],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=30)
                self.assertIn('preflight=' + str(code), result.stdout)
                self.assertEqual(result.returncode == 0, code == 0, result.stdout + result.stderr)
                self.assertEqual((root / 'build/libs/old.jar').exists(), prior_output,
                                 result.stdout + result.stderr)
                latest = json.loads((root / '.local-validation/latest-attempt.json').read_text())
                workspace = root / latest['source_snapshot']
                self.assertEqual((workspace / 'build/libs/captured.jar').is_file(), code == 0,
                                 result.stdout + result.stderr)
                self.assertEqual((root / 'build/reports/verification').exists(), prior_output,
                                 result.stdout + result.stderr)
                if code == 0:
                    captured = self.read_arguments(workspace / 'build/candidate-arguments.txt')
                    self.assertEqual(captured[:3], ['--console=plain', 'clean', 'build'])
                    self.assertIn('--no-daemon', captured)
                    self.assertEqual(captured[captured.index('--project-dir') + 1], str(workspace))
                elif prior_output:
                    self.assertEqual((root / 'build/libs/old.jar').read_bytes(), b'previous build')
                    self.assertEqual((root / 'build/reports/verification/mod-jar.txt').read_bytes(),
                                     b'previous build')
                    self.assertFalse(any((root / '.local-validation/recovery').glob('*/previous-build')))
                else:
                    self.assertFalse((root / 'build').exists(), result.stdout + result.stderr)

    def test_successful_wrapper_preserves_unlocked_prior_output(self):
        with tempfile.TemporaryDirectory(prefix='windows prior output ') as temp:
            root = Path(temp)
            self.copy_entrypoint(root)
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n', encoding='ascii')
            expected = {}
            for relative in ('build/libs/old.jar', 'build/reports/verification/mod-jar.txt'):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'previous unlocked output')
                expected[path] = path.read_bytes()
            env = dict(os.environ, TPRM_PRIVATE_CANDIDATE_TEST='1')
            env.pop('JAVA_OPTS', None)
            env.pop('GRADLE_OPTS', None)
            env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')
            result = subprocess.run(['cmd.exe', '/d', '/c', 'call', 'Build-Windows.bat'],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual({path: path.read_bytes() for path in expected}, expected)
            self.assertFalse(any((root / '.local-validation/recovery').glob('*/previous-build')))
            latest = json.loads((root / '.local-validation/latest-attempt.json').read_text())
            self.assertEqual(latest['build_mode'], 'private-candidate')
            self.assertEqual((root / latest['source_snapshot'] / 'build/libs/captured.jar').read_bytes(), b'\x01')
            self.assertNotIn('active_step', latest)
            self.assertNotIn('raw_output_move_pending', latest)

    def test_ordinary_and_candidate_batch_build_in_private_workspaces_with_prior_output(self):
        with tempfile.TemporaryDirectory(prefix='windows private candidate ') as temp:
            root = Path(temp).resolve()
            self.copy_entrypoint(root)
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n', encoding='ascii')
            previous = root / 'build/libs/old.jar'
            previous.parent.mkdir(parents=True)
            previous.write_bytes(b'unchanged public candidate')
            env = dict(os.environ, TPRM_PRIVATE_CANDIDATE_TEST='1')
            for name in ('JAVA_OPTS', 'GRADLE_OPTS'):
                env.pop(name, None)
            env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')
            attempts = []
            for ordinal in range(2):
                mode = [] if ordinal == 0 else ['--candidate']
                result = subprocess.run(['cmd.exe', '/d', '/c', 'call', 'Build-Windows.bat',
                                         *mode, '--offline', '-Pcandidate=literal'],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                latest = json.loads((root / '.local-validation/latest-attempt.json').read_text())
                attempts.append(latest)
                self.assertEqual(latest['build_mode'], 'private-candidate')
                self.assertEqual(latest['status'], 'candidate-built')
                self.assertIs(latest['validate'], False)
                workspace = root / latest['source_snapshot']
                self.assertEqual((workspace / 'build/libs/captured.jar').read_bytes(), b'\x01')
                forwarded = self.read_arguments(workspace / 'build/candidate-arguments.txt')
                self.assertEqual(forwarded[:5], ['--console=plain', 'clean', 'build', '--offline', '-Pcandidate=literal'])
                self.assertNotIn('--candidate', forwarded)
                self.assertIn('--no-daemon', forwarded)
                self.assertEqual(forwarded[forwarded.index('--project-dir') + 1], str(workspace))
                self.assertIn('Unvalidated private candidate: ' + str(workspace / 'build/libs/captured.jar'), result.stdout)
                self.assertEqual(previous.read_bytes(), b'unchanged public candidate')
                self.assertFalse((root / '.local-validation/last-validated.json').exists())
                self.assertIsNone(local_build.committed_bundle(root / '.local-validation', latest['id']))
                self.assertNotIn('active_step', latest)
                self.assertNotIn('promotion_certificate', latest)
                self.assertNotIn('raw_output_move_pending', latest)
            self.assertNotEqual(attempts[0]['id'], attempts[1]['id'])
            self.assertTrue((root / attempts[0]['source_snapshot'] / 'build/libs/captured.jar').is_file())

    def test_locked_previous_output_does_not_block_private_ordinary_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.copy_entrypoint(root)
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n', encoding='ascii')
            report = root / 'build/reports/verification/mod-jar.txt'
            report.parent.mkdir(parents=True)
            report.write_bytes(b'previous report')
            previous = root / 'build/libs/old.jar'
            previous.parent.mkdir(parents=True)
            env = dict(os.environ, TPRM_PRIVATE_CANDIDATE_TEST='1')
            env.pop('JAVA_OPTS', None)
            env.pop('GRADLE_OPTS', None)
            env['PATH'] = str(Path(sys.executable).parent) + os.pathsep + env.get('PATH', '')
            previous.write_bytes(b'previous build')
            with locked_directory(root / 'build'):
                # Establish a real filesystem refusal before crediting this
                # fixture with testing the helper's failure path.
                with self.assertRaises(PermissionError):
                    os.replace(root / 'build', root / 'rename-probe')
                result = subprocess.run(['cmd.exe', '/d', '/c', 'call', 'Build-Windows.bat'],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(previous.exists())
            latest = json.loads((root / '.local-validation/latest-attempt.json').read_text())
            self.assertEqual(latest['build_mode'], 'private-candidate')
            self.assertEqual((root / latest['source_snapshot'] / 'build/libs/captured.jar').read_bytes(), b'\x01')
            self.assertEqual((root / 'build/reports/verification/mod-jar.txt').read_bytes(), b'previous report')
            # Releasing the denial restores the same real rename operation.
            os.replace(root / 'build', root / 'rename-probe')
            self.assertEqual((root / 'rename-probe/libs/old.jar').read_bytes(), b'previous build')
            self.assertEqual((root / 'rename-probe/reports/verification/mod-jar.txt').read_bytes(), b'previous report')


class EntrypointFixtureDependencies(unittest.TestCase):
    def test_copied_entrypoint_imports_its_own_complete_dependency_chain(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = WindowsPreflightTests('test_only_zero_exit_starts_gradle')
            fixture.capture_class = b'unexecuted fixture class'
            fixture.copy_entrypoint(root)
            scripts = root / 'scripts'
            probe = (
                'import sys\nfrom pathlib import Path\n'
                'scripts = Path(sys.argv[1]).resolve()\n'
                'sys.path.insert(0, str(scripts))\n'
                'import local_build, raw_output_move, verify_dependency_snapshot_source\n'
                'for module in (local_build, raw_output_move, verify_dependency_snapshot_source):\n'
                '    assert Path(module.__file__).resolve().parent == scripts\n')
            command = [sys.executable, '-I', '-c', probe, str(scripts)]
            result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            # The fresh interpreter must not borrow these imports from the
            # real checkout. These import probes never execute the deliberately
            # stubbed Wrapper boundary or create a local build attempt.
            self.assertFalse((scripts / 'verify_gradle_wrapper.py').exists())
            self.assertFalse((root / '.local-validation').exists())
            self.assertFalse((root / 'gradle-called.txt').exists())
            for name in ('raw_output_move.py', 'verify_dependency_snapshot_source.py'):
                with self.subTest(missing=name):
                    source = scripts / name
                    retained = scripts / (name + '.missing')
                    source.rename(retained)
                    try:
                        refused = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=10)
                        self.assertNotEqual(refused.returncode, 0)
                        self.assertIn('ModuleNotFoundError', refused.stderr)
                        self.assertIn(name.removesuffix('.py'), refused.stderr)
                    finally:
                        retained.rename(source)


if __name__ == '__main__':
    unittest.main()
