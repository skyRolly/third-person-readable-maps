import copy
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
    def require_packaged_bytecode_ci(self, build, workflow=None):
        gates = [step for step in build['steps'] if step.get('name') == 'Test packaged bytecode version gate']
        self.assertEqual(len(gates), 1)
        self.assertEqual(gates[0].get('run'), 'python "$ORDINARY_WORKSPACE/tests/verify_packaged_bytecode.py"')
        self.assertEqual(gates[0].get('env', {}).get('ORDINARY_WORKSPACE'),
                         '${{ steps.ordinary-candidate.outputs.workspace }}')
        selectors = [step for step in build['steps'] if step.get('id') == 'ordinary-candidate']
        self.assertEqual(len(selectors), 1)
        self.assertNotIn('if', selectors[0])
        self.assertEqual(selectors[0].get('shell'), 'bash')
        self.assertEqual(selectors[0].get('run'), 'python scripts/select_private_candidate.py --github-output')
        self.assertLess(build['steps'].index(selectors[0]), build['steps'].index(gates[0]))
        for name, script in (('Reject non-void Mixin injection handlers', 'verify_mixin_handler_return.py'),
                             ('Reject unverified common Mixin registrations', 'verify_mixin_registration.py')):
            controls = [step for step in build['steps'] if step.get('name') == name]
            self.assertEqual(len(controls), 1)
            control = controls[0]
            self.assertEqual(control.get('if'), "runner.os == 'Linux'")
            self.assertEqual(control.get('shell'), 'bash')
            self.assertEqual(control.get('env', {}).get('ORDINARY_WORKSPACE'),
                             '${{ steps.ordinary-candidate.outputs.workspace }}')
            self.assertEqual(control.get('run'), 'python "$ORDINARY_WORKSPACE/tests/' + script + '"')
            self.assertNotIn('continue-on-error', control)
            self.assertLess(build['steps'].index(selectors[0]), build['steps'].index(control))
        workflow_run = (workflow or {}).get('defaults', {}).get('run', {})
        job_run = build.get('defaults', {}).get('run', {})
        working_directory = gates[0].get('working-directory',
                                        job_run.get('working-directory', workflow_run.get('working-directory')))
        self.assertIn(working_directory, (None, '.', '${{ github.workspace }}'))
        shell = gates[0].get('shell', job_run.get('shell', workflow_run.get('shell')))
        # Windows' default PowerShell does not expand this bash environment
        # variable syntax, so both platforms need an effective bash shell.
        self.assertEqual(shell, 'bash')
        self.assertNotIn('if', gates[0])
        self.assertNotIn('continue-on-error', gates[0])
        self.assertNotIn('if', build)
        self.assertNotIn('continue-on-error', build)
        self.assertEqual(build['runs-on'], '${{ matrix.os }}')
        self.assertEqual(set(build['strategy']['matrix']), {'os'})
        self.assertEqual(set(build['strategy']['matrix']['os']), {'ubuntu-latest', 'windows-latest'})

    def test_packaged_bytecode_gate_is_required_on_both_ci_platforms(self):
        from workflow_contract import parse_workflow, require_two_platform_build
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text())
        build = workflow['jobs']['build']
        require_two_platform_build(build)
        self.require_packaged_bytecode_ci(build, workflow)
        mutations = [lambda job: job.update({'runs-on': 'ubuntu-latest'}),
                     lambda job: job.update({'if': "runner.os == 'Linux'"}),
                     lambda job: job['strategy']['matrix'].update({'exclude': [{'os': 'windows-latest'}]}),
                     lambda job: job['strategy']['matrix'].update({'os': ['ubuntu-latest']}),
                     lambda job: next(step for step in job['steps'] if step.get('name') ==
                                      'Test packaged bytecode version gate').update(
                                          {'working-directory': '${{ runner.temp }}'}),
                     lambda job: next(step for step in job['steps'] if step.get('name') ==
                                      'Test packaged bytecode version gate').update({'shell': 'python'})]
        mutations.extend([
            lambda job: next(step for step in job['steps'] if step.get('name') ==
                             'Test packaged bytecode version gate').update({'shell': 'pwsh'}),
            lambda job: next(step for step in job['steps'] if step.get('name') ==
                             'Reject non-void Mixin injection handlers').update({'shell': 'python'}),
            lambda job: next(step for step in job['steps'] if step.get('name') ==
                             'Reject unverified common Mixin registrations').update({'if': 'false'}),
        ])
        for mutation in mutations:
            modified = copy.deepcopy(build)
            mutation(modified)
            with self.assertRaises(AssertionError):
                self.require_packaged_bytecode_ci(modified, workflow)
        for scope in ('workflow', 'job'):
            modified_workflow = copy.deepcopy(workflow)
            modified_build = modified_workflow['jobs']['build']
            gate = next(step for step in modified_build['steps'] if step.get('name') ==
                        'Test packaged bytecode version gate')
            gate.pop('shell', None)
            owner = modified_workflow if scope == 'workflow' else modified_build
            owner.setdefault('defaults', {}).setdefault('run', {})['shell'] = 'python'
            with self.assertRaises(AssertionError):
                self.require_packaged_bytecode_ci(modified_build, modified_workflow)

    def test_native_option_parser_preserves_quotes_backslashes_and_metacharacters(self):
        arguments = ['-Xmx128m', '-Dmessage=R&D', '-Dproxy=localhost|*.example.org',
                     '-Dspaced=hello world', '-Dpath=C:\\cache\\', '-Dquote=say "hi"',
                     '-Dbang=literal!value', '-Dpercent=%literal%', '-Dempty=']
        self.assertEqual(gradle_launcher.windows_jvm_options(subprocess.list2cmdline(arguments)), arguments)
        self.assertEqual(gradle_launcher.windows_jvm_options('  -Xmx128m\t"-Dspaced=two words" '),
                         ['-Xmx128m', '-Dspaced=two words'])
        self.assertEqual(gradle_launcher.windows_jvm_options(''), [])
        for count in (0, 2, 4):
            raw = '-Dmessage="a' + '\\' * count + '""b"'
            self.assertEqual(gradle_launcher.windows_jvm_options(raw),
                             ['-Dmessage=a' + '\\' * (count // 2) + '"b'])

    def test_supported_jvm_options_accept_separate_operands(self):
        options = ['--add-opens', 'java.base/java.lang=ALL-UNNAMED',
                   '--add-exports=java.base/java.util=ALL-UNNAMED',
                   '--module-path', 'module path', '-Dmessage=two words']
        self.assertEqual(gradle_launcher.windows_jvm_options(subprocess.list2cmdline(options)), options)
        for raw in ('--add-opens', '--add-opens --version', '--add-opens @options.txt'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                gradle_launcher.windows_jvm_options(raw)

    def test_attached_module_paths_keep_literal_option_and_argument_file_prefixes(self):
        for option in ('--module-path=@modules', '--module-path=-modules',
                       '--upgrade-module-path=@modules', '--upgrade-module-path=-modules'):
            with self.subTest(option=option):
                self.assertEqual(gradle_launcher.windows_jvm_options(option), [option])
        for option in ('--module-path=', '--module-path @modules', '--module-path -modules'):
            with self.subTest(option=option), self.assertRaises(ValueError):
                gradle_launcher.windows_jvm_options(option)

    def test_obsolete_illegal_access_requires_an_attached_operand(self):
        self.assertEqual(gradle_launcher.windows_jvm_options('--illegal-access=permit'),
                         ['--illegal-access=permit'])
        for option in ('--illegal-access', '--illegal-access=', '--illegal-access permit'):
            with self.subTest(option=option), self.assertRaises(ValueError):
                gradle_launcher.windows_jvm_options(option)

    def test_illegal_native_access_requires_an_attached_operand(self):
        self.assertEqual(gradle_launcher.windows_jvm_options('--illegal-native-access=deny'),
                         ['--illegal-native-access=deny'])
        for option in ('--illegal-native-access', '--illegal-native-access=',
                       '--illegal-native-access deny'):
            with self.subTest(option=option), self.assertRaises(ValueError):
                gradle_launcher.windows_jvm_options(option)

    def test_ambiguous_or_redirected_jvm_launch_is_refused(self):
        for value in ('"-Dunclosed=value', '-Dnewline=one\ntwo', '-Dnul=one\0two', '@options.txt',
                      '-jar other.jar', '--module=other', '--source=25', '-cp path', 'main.Class', '""',
                      '--version', '-version', '--full-version', '-fullversion',
                      '--help', '--help-extra', '--dry-run', '--list-modules',
                      '--describe-module=java.base', '--validate-modules', '-X', '-Xshare:dump',
                      '-Xlog:help', '--'):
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
            quoted = gradle_launcher.gradle_command(root, [], {'PATH': '"relative-bin"'}, windows=True)
            self.assertEqual(quoted[0], str(executable))
            with self.assertRaises(FileNotFoundError):
                gradle_launcher.gradle_command(root, [], {'JAVA_HOME': 'missing', 'PATH': 'relative-bin'}, windows=True)
            with self.assertRaises(ValueError):
                gradle_launcher.gradle_command(root, [], {'JAVA_HOME': str(root), 'java_home': str(root)}, windows=True)

    def test_empty_path_does_not_search_the_checkout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            executable = root / 'java.exe'
            executable.touch()
            executable.chmod(0o755)
            for environment in ({}, {'PATH': ''}):
                with self.subTest(environment=environment), self.assertRaises(FileNotFoundError):
                    gradle_launcher.windows_java(root, environment)
            self.assertEqual(gradle_launcher.windows_java(root, {'PATH': os.pathsep}), str(executable))

    def test_posix_keeps_the_wrapper_and_can_read_noexec_control_workspaces(self):
        root = Path('/fixture/project').resolve()
        arguments = ['-Pmessage=R&D', '-Dhttp.nonProxyHosts=localhost|*.example.org']
        self.assertEqual(gradle_launcher.gradle_command(root, arguments, {}, windows=False),
                         [str(root / 'gradlew'), *arguments])
        self.assertEqual(gradle_launcher.gradle_command(root, arguments, {}, windows=False, posix_shell=True),
                         ['sh', str(root / 'gradlew'), *arguments])


if __name__ == '__main__':
    unittest.main()
