import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import gradle_launcher


class GradleLauncherTests(unittest.TestCase):
    def test_packaged_bytecode_gate_is_required_on_both_ci_platforms(self):
        from workflow_contract import parse_workflow
        build = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text())['jobs']['build']
        gates = [step for step in build['steps'] if step.get('name') == 'Test packaged bytecode version gate']
        self.assertEqual(len(gates), 1)
        self.assertEqual(gates[0].get('run'), 'python tests/verify_packaged_bytecode.py')
        self.assertNotIn('if', gates[0])
        self.assertNotIn('continue-on-error', gates[0])
        self.assertEqual(set(build['strategy']['matrix']['os']), {'ubuntu-latest', 'windows-latest'})

    def test_native_option_parser_preserves_quotes_backslashes_and_metacharacters(self):
        arguments = ['-Xmx128m', '-Dmessage=R&D', '-Dproxy=localhost|*.example.org',
                     '-Dspaced=hello world', '-Dpath=C:\\cache\\', '-Dquote=say "hi"',
                     '-Dbang=literal!value', '-Dpercent=%literal%', '-Dempty=']
        self.assertEqual(gradle_launcher.windows_jvm_options(subprocess.list2cmdline(arguments)), arguments)
        self.assertEqual(gradle_launcher.windows_jvm_options('  -Xmx128m\t"-Dspaced=two words" '),
                         ['-Xmx128m', '-Dspaced=two words'])
        self.assertEqual(gradle_launcher.windows_jvm_options(''), [])

    def test_ambiguous_or_redirected_jvm_launch_is_refused(self):
        for value in ('"-Dunclosed=value', '-Dnewline=one\ntwo', '-Dnul=one\0two', '@options.txt',
                      '-jar other.jar', '--module=other', '--source=25', '-cp path', 'main.Class', '""'):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                gradle_launcher.windows_jvm_options(value)

    def test_windows_launch_uses_native_java_and_preserves_every_gradle_argument(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            executable = root / 'jdk with spaces/bin/java.exe'
            executable.parent.mkdir(parents=True)
            executable.touch()
            executable.chmod(0o755)
            environment = {'JAVA_HOME': '"' + str(executable.parents[1]) + '"',
                           'JAVA_OPTS': '"-Djava.option=hello world"',
                           'GRADLE_OPTS': '-Dgradle.option=R&D|host'}
            arguments = ['clean', 'build', '-Pmessage=R&D', '-Dhttp.nonProxyHosts=localhost|*.example.org',
                         '-Pempty=', '', '-Pspaced=two words', '-Pquote=say "hello"']
            command = gradle_launcher.gradle_command(root, arguments, environment, windows=True)
            self.assertEqual(command, [str(executable), '-Xmx64m', '-Xms64m',
                                      '-Djava.option=hello world', '-Dgradle.option=R&D|host',
                                      '-Dorg.gradle.appname=gradlew', '-jar',
                                      str(root / 'gradle/wrapper/gradle-wrapper.jar'), *arguments])
            self.assertFalse(any(value.lower().endswith(('.bat', '.cmd')) for value in command))

    def test_java_home_is_authoritative_and_path_is_bound_to_the_project(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            executable = root / 'relative-bin/java.exe'
            executable.parent.mkdir()
            executable.touch()
            executable.chmod(0o755)
            command = gradle_launcher.gradle_command(root, [], {'PATH': 'relative-bin'}, windows=True)
            self.assertEqual(command[0], str(executable))
            with self.assertRaises(FileNotFoundError):
                gradle_launcher.gradle_command(root, [], {'JAVA_HOME': 'missing', 'PATH': 'relative-bin'}, windows=True)
            with self.assertRaises(ValueError):
                gradle_launcher.gradle_command(root, [], {'JAVA_HOME': str(root), 'java_home': str(root)}, windows=True)

    def test_posix_keeps_the_wrapper_and_can_read_noexec_control_workspaces(self):
        root = Path('/fixture/project').resolve()
        arguments = ['-Pmessage=R&D', '-Dhttp.nonProxyHosts=localhost|*.example.org']
        self.assertEqual(gradle_launcher.gradle_command(root, arguments, {}, windows=False),
                         [str(root / 'gradlew'), *arguments])
        self.assertEqual(gradle_launcher.gradle_command(root, arguments, {}, windows=False, posix_shell=True),
                         ['sh', str(root / 'gradlew'), *arguments])


if __name__ == '__main__':
    unittest.main()
