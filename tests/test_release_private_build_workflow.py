"""Keep release builds on a proved private candidate with the credential guard."""
from pathlib import Path
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def workflow_step(build, name):
    marker = '      - name: ' + name + '\n'
    start = build.index(marker)
    end = build.find('\n      - ', start + len(marker))
    return build[start:] if end < 0 else build[start:end]


def check_release_contract(test, text):
    build = text.split('\n  build:\n', 1)[1].split('\n  collect:', 1)[0]
    names = ('Capture the exact product source',
             'Build a private source-bound candidate',
             'Select the proved private candidate',
             'Verify every advertised Minecraft version',
             'Recheck the proved private candidate',
             'Confirm the selected candidate is unchanged',
             'Recheck the exact product source',
             'Upload group artifact')
    steps = {name: workflow_step(build, name) for name in names}
    test.assertIn('ref: ${{ matrix.commit }}\n          path: product\n', build)
    test.assertIn('path: .coordination-tools\n', build)
    test.assertEqual([build.index(steps[name]) for name in names],
                     sorted(build.index(steps[name]) for name in names))
    for name in names[:-1]:
        test.assertNotRegex(steps[name], r'(?m)^        if:')
    capture, candidate = (steps[name] for name in names[:2])
    test.assertIn('--root product --source-sha "$EXPECTED_SOURCE" --manifest "$RUNNER_TEMP/release-source-manifest.json"', capture)
    test.assertNotIn(' --check', capture)
    test.assertIn('working-directory: product', candidate)
    test.assertIn('EXPECTED_SOURCE: ${{ matrix.commit }}', candidate)
    test.assertIn('test "$EXPECTED_SOURCE" = "$(git --no-replace-objects rev-parse HEAD)"', candidate)
    test.assertIn('[ ! -f "$script" ] || [ -L "$script" ]', candidate)
    test.assertIn('scripts/local_build.py scripts/select_private_candidate.py', candidate)
    test.assertIn('git --no-replace-objects -C "$GITHUB_WORKSPACE/.coordination-tools" show', candidate)
    test.assertIn('$GITHUB_SHA:.github/gradle/no-github-credentials.init.gradle', candidate)
    test.assertIn('$guarded_home/init.d/no-github-credentials.init.gradle', candidate)
    test.assertIn('GRADLE_USER_HOME="$guarded_home" python3 -B scripts/local_build.py --candidate', candidate)
    test.assertNotIn('./gradlew ', build)
    select, verify, recheck, confirm, source_recheck, upload = (steps[name] for name in names[2:])
    test.assertIn('id: release-candidate\n', select)
    test.assertIn('python3 -B scripts/select_private_candidate.py --github-output', select)
    test.assertIn('PRIVATE_JAR: ${{ steps.release-candidate.outputs.jar }}', verify)
    test.assertIn('PRIVATE_WORKSPACE: ${{ steps.release-candidate.outputs.workspace }}', verify)
    test.assertIn('python3 -B "$PRIVATE_WORKSPACE/scripts/verify_supported_apis.py" --jar "$PRIVATE_JAR"', verify)
    test.assertIn('id: release-candidate-final\n', recheck)
    test.assertIn('python3 -B "$PRIVATE_WORKSPACE/scripts/select_private_candidate.py" --root "$GITHUB_WORKSPACE/product" --github-output', recheck)
    test.assertIn('test "$PRIVATE_JAR" = "$RECHECKED_JAR"', confirm)
    test.assertIn('test "$PRIVATE_WORKSPACE" = "$RECHECKED_WORKSPACE"', confirm)
    test.assertIn('test -n "$PRIVATE_JAR"', confirm)
    test.assertIn('EXPECTED_GROUP: ${{ matrix.group }}', confirm)
    test.assertIn('*"-mc${EXPECTED_GROUP}.jar")', confirm)
    test.assertIn('--root product --source-sha "$EXPECTED_SOURCE" --manifest "$RUNNER_TEMP/release-source-manifest.json" --check', source_recheck)
    test.assertIn('path: ${{ steps.release-candidate-final.outputs.jar }}', upload)
    test.assertIn('include-hidden-files: true', upload)
    test.assertIn('if-no-files-found: error', upload)
    test.assertNotRegex(build, r'(?m)^\s*continue-on-error:\s*true\s*$')


class ReleasePrivateBuildWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8')

    def test_release_uses_the_same_guarded_private_candidate_for_api_and_upload(self):
        check_release_contract(self, self.text)

    def test_mutations_cannot_replace_private_output_or_remove_guard(self):
        mutations = (
            ('path: ${{ steps.release-candidate-final.outputs.jar }}', 'path: build/libs/*.jar'),
            ('GRADLE_USER_HOME="$guarded_home" python3 -B scripts/local_build.py --candidate',
             'python3 -B scripts/local_build.py --candidate'),
            ('python3 -B "$PRIVATE_WORKSPACE/scripts/verify_supported_apis.py" --jar "$PRIVATE_JAR"',
             'python3 scripts/verify_supported_apis.py --jar build/libs'),
            ('test "$PRIVATE_JAR" = "$RECHECKED_JAR"', 'true'),
            ('*"-mc${EXPECTED_GROUP}.jar")', '*.jar)'),
            ('release-source-manifest.json" --check', 'release-source-manifest.json"'),
            ('include-hidden-files: true', 'include-hidden-files: false'),
        )
        for old, new in mutations:
            with self.subTest(mutation=old):
                self.assertIn(old, self.text)
                with self.assertRaises((AssertionError, ValueError)):
                    check_release_contract(self, self.text.replace(old, new, 1))

    def test_release_environment_guard_uses_only_fixed_synthetic_values(self):
        build = self.text.split('\n  build:\n', 1)[1].split('\n  collect:', 1)[0]
        candidate = workflow_step(build, 'Build a private source-bound candidate')
        line = next(line.strip() for line in candidate.splitlines()
                    if line.strip().startswith('python3 -I -B -c '))
        arguments = shlex.split(line)
        self.assertEqual(arguments[:4], ['python3', '-I', '-B', '-c'])
        argv = [sys.executable, *arguments[1:]]
        environment = {name: os.environ[name] for name in ('SYSTEMROOT', 'WINDIR') if name in os.environ}
        clean = subprocess.run(argv, env=environment, capture_output=True, text=True)
        self.assertEqual(clean.returncode, 0)
        for name in ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN',
                     'GH_ENTERPRISE_TOKEN', 'GITHUB_API_TOKEN'):
            with self.subTest(name=name):
                synthetic = dict(environment, **{name: 'fixed-synthetic-placeholder'})
                result = subprocess.run(argv, env=synthetic, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Unexpected GitHub credential environment variable', result.stderr)
                self.assertNotIn('fixed-synthetic-placeholder', result.stdout + result.stderr)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash') and shutil.which('git'),
                         'the release build job uses Bash and Git on Linux')
    def test_candidate_step_uses_the_committed_guard_and_refuses_reuse(self):
        build = self.text.split('\n  build:\n', 1)[1].split('\n  collect:', 1)[0]
        candidate = workflow_step(build, 'Build a private source-bound candidate')
        block = candidate.split('        run: |\n', 1)[1]
        script = '\n'.join(line[10:] for line in block.splitlines() if line.startswith('          '))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            product, coordination, runner = root / 'product', root / '.coordination-tools', root / 'runner'
            for item in (product / 'scripts', coordination / '.github/gradle', runner):
                item.mkdir(parents=True)
            guard = coordination / '.github/gradle/no-github-credentials.init.gradle'
            guard.write_text('// fixed synthetic guard\n', encoding='ascii')
            builder = product / 'scripts/local_build.py'
            builder.write_text(
                'import os, pathlib, sys\n'
                'assert sys.argv[1:] == ["--candidate", "--stacktrace", "--warning-mode=fail"]\n'
                'p = pathlib.Path(os.environ["GRADLE_USER_HOME"]) / "init.d/no-github-credentials.init.gradle"\n'
                'assert p.read_text() == "// fixed synthetic guard\\n"\n'
                'pathlib.Path(os.environ["RELEASE_TEST_MARKER"]).write_text("started")\n', encoding='ascii')
            (product / 'scripts/select_private_candidate.py').write_text('# synthetic selector\n', encoding='ascii')
            environment = {'PATH': os.environ.get('PATH', os.defpath), 'GIT_CONFIG_NOSYSTEM': '1',
                           'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_TERMINAL_PROMPT': '0'}
            for checkout in (product, coordination):
                subprocess.run(['git', 'init', '-q', str(checkout)], env=environment, check=True)
                subprocess.run(['git', '-C', str(checkout), 'add', '.'], env=environment, check=True)
                subprocess.run(['git', '-C', str(checkout), '-c', 'user.name=Fixture',
                                '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'Fixture'],
                               env=environment, check=True)
            def head(checkout):
                return subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'],
                                               env=environment, text=True).strip()
            marker = runner / 'builder-started'
            environment.update(GITHUB_WORKSPACE=str(root), RUNNER_TEMP=str(runner),
                               EXPECTED_SOURCE=head(product), GITHUB_SHA=head(coordination),
                               RELEASE_TEST_MARKER=str(marker))
            synthetic = dict(environment, GH_TOKEN='fixed-synthetic-placeholder')
            denied = subprocess.run(['bash', '-e', '-c', script], cwd=product, env=synthetic,
                                    capture_output=True, text=True)
            self.assertNotEqual(denied.returncode, 0)
            self.assertFalse(marker.exists())
            self.assertNotIn('fixed-synthetic-placeholder', denied.stdout + denied.stderr)
            valid = subprocess.run(['bash', '-e', '-c', script], cwd=product, env=environment,
                                   capture_output=True, text=True)
            self.assertEqual(valid.returncode, 0, valid.stderr)
            self.assertEqual(marker.read_text(), 'started')
            self.assertEqual((runner / 'release-gradle-home/init.d/no-github-credentials.init.gradle').read_bytes(),
                             guard.read_bytes())
            marker.unlink()
            repeated = subprocess.run(['bash', '-e', '-c', script], cwd=product, env=environment,
                                      capture_output=True, text=True)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertFalse(marker.exists())
            (product / 'scripts/select_private_candidate.py').unlink()
            missing = subprocess.run(['bash', '-e', '-c', script], cwd=product, env=environment,
                                     capture_output=True, text=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn('Required private candidate interface is unavailable', missing.stderr)
            self.assertFalse(marker.exists())

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'),
                         'the release build job uses Bash on Linux')
    def test_group_and_selection_check_refuses_the_wrong_or_missing_jar(self):
        build = self.text.split('\n  build:\n', 1)[1].split('\n  collect:', 1)[0]
        step = workflow_step(build, 'Confirm the selected candidate is unchanged')
        block = step.split('        run: |\n', 1)[1]
        script = '\n'.join(line[10:] for line in block.splitlines() if line.startswith('          '))
        env = {'PRIVATE_JAR': '/private/mod-mc26.3.jar', 'RECHECKED_JAR': '/private/mod-mc26.3.jar',
               'PRIVATE_WORKSPACE': '/private', 'RECHECKED_WORKSPACE': '/private', 'EXPECTED_GROUP': '26.3'}
        def execute(values):
            return subprocess.run(['bash', '-e', '-c', script], env=values, capture_output=True, text=True)
        self.assertEqual(execute(env).returncode, 0)
        for changes in ({'EXPECTED_GROUP': '1.21.11'}, {'RECHECKED_JAR': '/private/other-mc26.3.jar'},
                        {'PRIVATE_JAR': '', 'RECHECKED_JAR': ''}, {'RECHECKED_WORKSPACE': '/other'}):
            with self.subTest(changes=changes):
                self.assertNotEqual(execute(dict(env, **changes)).returncode, 0)


if __name__ == '__main__':
    unittest.main()
