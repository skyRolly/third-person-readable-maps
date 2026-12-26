import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import local_build
import local_build_inputs as inputs


class LocalBuildInputTests(unittest.TestCase):
    def test_tracked_inputs_resolves_git_using_checkout_normalized_path(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / '.git').mkdir()
            executable = root / 'tools' / ('git.exe' if os.name == 'nt' else 'git')
            executable.parent.mkdir()
            executable.touch()
            executable.chmod(0o755)
            with patch.object(inputs.subprocess, 'run') as run:
                run.return_value.stdout = b'file.txt\0'
                tracked = inputs.tracked_inputs(root, {'PATH': 'tools', 'GIT_CONFIG': 'ignored'})
            self.assertEqual(run.call_args.args[0][0], str(executable))
            self.assertNotIn('GIT_CONFIG', run.call_args.kwargs['env'])
            self.assertEqual(tracked, {root / 'file.txt'})

    def test_many_grouped_flags_keep_attached_value_remainders(self):
        records = inputs.argument_records(['-qU'] * 1024 + ['-qPname=value'])
        tokens = [token for record in records for token in record['normalized']]
        self.assertEqual(tokens, ['-q', '-U'] * 1024 + ['-q', '-Pname=value'])

    def test_effective_cache_paths_preserve_source_and_ignore_generated_writes(self):
        forms = [(['--project-cache-dir', '.gradle-local'], {}),
                 (['--project-cache-dir=.gradle-local'], {}),
                 ([], {'GRADLE_USER_HOME': '.gradle-local'}),
                 (['-g', '.gradle-local'], {}),
                 (['-g.gradle-local'], {}),
                 (['-g=.gradle-local'], {}),
                 (['--g', '.gradle-local'], {}),
                 (['-gradle-user-home', '.gradle-local'], {}),
                 (['-Dgradle.user.home=.gradle-local'], {}),
                 (['--system-prop', 'gradle.user.home=.gradle-local'], {}),
                 ([], {'MIXIN_RUNTIME_ARTIFACT_DIR': '.cache/mixin-fixtures'})]
        for arguments, environment in forms:
            with self.subTest(arguments=arguments, environment=environment), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                (root / 'build.gradle').write_text('build input')
                policy = inputs.cache_policy(root, arguments, environment)
                self.assertEqual(policy['forwarded_arguments'], [])
                expected = '.cache/mixin-fixtures' if 'MIXIN_RUNTIME_ARTIFACT_DIR' in environment else '.gradle-local'
                self.assertIn(expected, policy['excluded'])
                before = inputs.source_identity(root, policy['excluded'])
                self.assertIn('build.gradle', before['files_sha256'])
                for relative in policy['excluded']:
                    path = root / relative / 'generated' / 'entry.bin'
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b'cache state')
                self.assertEqual(inputs.source_identity(root, policy['excluded']), before)
                (root / 'build.gradle').write_text('edited build input')
                self.assertNotEqual(inputs.source_identity(root, policy['excluded']), before)

    def test_normalization_removes_only_consumed_cache_selectors(self):
        arguments = ['--stacktrace', '-Pmessage=R&D', '--system-prop', 'other.property=value',
                     '--project-cache-dir', '.gradle-local', '-g', '.user-cache',
                     '-Dgradle.user.home=.last-user-cache', '-D', 'org.gradle.projectcachedir=.last-cache']
        parsed = inputs.path_options(arguments)
        self.assertEqual(parsed['user'], '.user-cache')
        self.assertEqual(parsed['project'], '.gradle-local')
        self.assertEqual(parsed['forwarded'], ['--stacktrace', '-Pmessage=R&D',
                                              '--system-prop', 'other.property=value'])

    def test_cache_exclusion_cannot_cover_real_tracked_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            protected = root / 'custom-cache' / 'input.txt'
            protected.parent.mkdir()
            protected.write_text('tracked build input')
            env = {key: value for key, value in local_build.child_environment().items()
                   if not key.upper().startswith('GIT_')}
            env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
            subprocess.run(['git', 'init', '-q', str(root)], check=True, env=env)
            subprocess.run(['git', '-C', str(root), 'add', 'custom-cache/input.txt'], check=True, env=env)
            with self.assertRaisesRegex(ValueError, 'tracked or protected'):
                inputs.cache_policy(root, ['--project-cache-dir', 'custom-cache'], env)

    def test_cache_cannot_hide_source_root_configuration_or_symlinks(self):
        for value in ('.', '..', 'src', 'scripts', 'gradle', '.local-validation/cache'):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                with self.assertRaises(ValueError):
                    inputs.cache_policy(root, ['--project-cache-dir', value], {})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            config = root / '.gradle-local' / 'gradle.properties'
            config.parent.mkdir()
            config.write_text('org.gradle.jvmargs=-Xmx1g')
            with self.assertRaisesRegex(ValueError, 'configuration'):
                inputs.cache_policy(root, [], {'GRADLE_USER_HOME': '.gradle-local'})
            self.assertEqual(config.read_text(), 'org.gradle.jvmargs=-Xmx1g')
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as external:
            root = Path(temp).resolve()
            link = root / 'linked-cache'
            try:
                link.symlink_to(Path(external), target_is_directory=True)
            except OSError as error:
                self.skipTest('directory symlink creation unavailable: ' + str(error))
            with self.assertRaisesRegex(ValueError, 'symlink or junction'):
                inputs.cache_policy(root, ['--project-cache-dir', str(link)], {})
            policy = inputs.cache_policy(root, ['--project-cache-dir', external], {})
            self.assertEqual(policy['project_cache'], str(Path(external).resolve()))

    def test_source_switch_and_exclusion_options_are_rejected_before_build(self):
        cases = [['--project-dir', '../other'], ['--project-dir=../other'], ['-p../other'],
                 ['--proj', '../other'], ['--settings-file=other.gradle'], ['-bother.gradle'],
                 ['--include-build', '../other'], ['-Duser.dir=../other'],
                 ['--c', 'other.gradle'], ['-settings-file', 'other.gradle'], ['--D', 'user.dir=../other'], ['-qp../other'], ['-qDuser.dir=../other'],
                 ['--system-prop=user.dir=../other'], ['--system-pro=user.dir=../other'], ['-D', 'user.dir=../other'],
                 ['-x', 'verifyMixinTarget'], ['-xverifyMixinTarget'], ['-x:verifyMixinTarget'],
                 ['--exclude-task=verifyMixinTarget'], ['--exclude-t', 'verifyMixinTarget'],
                 ['--x', 'verifyMixinTarget'], ['-exclude-task', 'verifyMixinTarget'],
                 ['--excl', 'verifyMixinTarget'], ['-Iother.gradle'], ['--init=other.gradle'],
                 ['--ini', 'other.gradle'], ['--init-script', 'other.gradle']]
        for arguments in cases:
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                output = root / 'build/libs/prior.jar'
                output.parent.mkdir(parents=True)
                output.write_bytes(b'prior')
                with patch.object(local_build, 'run_step') as run, self.assertRaises(ValueError):
                    local_build.execute(root, arguments, validate=True)
                run.assert_not_called()
                self.assertEqual(output.read_bytes(), b'prior')

    def test_relative_tool_selection_survives_private_working_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            values = {'JAVA_HOME': '../jdk', 'JAVA8_HOME': 'jdk8', 'JAVA_HOME_25_X64': 'jdk25',
                      'MIXIN_JAVA_21_HOME': 'jdk21', 'MIXIN_FIXTURE_JAVAC': 'tools/javac',
                      'PATH': os.pathsep.join(['tools', '', str(root / 'absolute-tools')])}
            resolved = inputs.tool_environment(root, values)
            for name in values.keys() - {'PATH'}:
                self.assertEqual(resolved[name], str(root / values[name]))
                self.assertTrue(Path(resolved[name]).is_absolute())
            self.assertEqual(resolved['PATH'].split(os.pathsep),
                             [str(root / 'tools'), str(root), str(root / 'absolute-tools')])
            self.assertEqual(inputs.tool_environment(root, {'PATH': ''})['PATH'], '')

    @unittest.skipIf(os.name == 'nt', 'POSIX path-list separator can be part of a directory name')
    def test_relative_path_rebinding_cannot_split_a_checkout_name(self):
        root = Path('/temporary/checkout:port')
        with self.assertRaisesRegex(ValueError, 'path-list separator'):
            inputs.tool_environment(root, {'PATH': 'tools:/usr/bin'})
        self.assertEqual(inputs.tool_environment(root, {'PATH': '/usr/bin'})['PATH'], '/usr/bin')

    @unittest.skipUnless(os.name == 'nt', 'native Windows JAVA_HOME spelling')
    def test_quoted_windows_java_home_is_unquoted_before_normalization(self):
        root = Path.cwd()
        home = root / 'jdk directory'
        self.assertEqual(inputs.tool_environment(root, {'JAVA_HOME': '"' + str(home) + '"'})['JAVA_HOME'], str(home))

    def test_jvm_source_and_cache_selectors_are_not_implicit_inputs(self):
        for name in ('JAVA_OPTS', 'GRADLE_OPTS'):
            for value in ('-Duser.dir=other', '-Dgradle.user.home=.gradle-local',
                          '"-Dorg.gradle.projectcachedir=cache directory"'):
                with self.subTest(name=name, value=value), tempfile.TemporaryDirectory() as temp:
                    with self.assertRaisesRegex(ValueError, 'explicit Gradle options'):
                        inputs.cache_policy(Path(temp).resolve(), [], {name: value})

    def test_git_worktree_pointer_is_not_copied_or_hashed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / '.git').write_text('gitdir: /unrelated/git/administration\n')
            (root / 'README.md').write_text('captured bytes')
            destination = root / local_build.STATE_NAME / 'capture'
            destination.parent.mkdir()
            policy = {'excluded': []}
            result = inputs.capture_sources(root, destination, policy)
            self.assertNotIn('.git', result['files_sha256'])
            self.assertFalse((destination / '.git').exists())
            self.assertEqual((destination / 'README.md').read_text(), 'captured bytes')

    def test_unreadable_source_walk_fails_closed(self):
        def unreadable(root, *, followlinks, onerror):
            onerror(PermissionError('enumeration refused'))
            return iter(())
        with tempfile.TemporaryDirectory() as temp, patch.object(inputs.os, 'walk', side_effect=unreadable):
            with self.assertRaisesRegex(PermissionError, 'enumeration refused'):
                inputs.source_identity(Path(temp).resolve())

    def test_capture_has_independent_file_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'input.java').write_bytes(b'original')
            destination = root / local_build.STATE_NAME / 'capture'
            destination.parent.mkdir()
            result = inputs.capture_sources(root, destination, {'excluded': []})
            (root / 'input.java').write_bytes(b'edited and reverted later')
            self.assertEqual((destination / 'input.java').read_bytes(), b'original')
            self.assertEqual(inputs.source_identity(destination), result)

    def test_short_logging_flags_are_not_source_selectors(self):
        for arguments in (['-i'], ['-s'], ['-S', '-q'], ['-is'], ['-w'], ['-sw']):
            with self.subTest(arguments=arguments):
                paths = inputs.validate_arguments(arguments, True)
                self.assertIsNone(inputs.preview_arguments(arguments))
                self.assertEqual(paths['user'], None)
        with self.assertRaises(ValueError):
            inputs.validate_arguments(['--in'], True)

    def test_dependency_refresh_alias_works_alone_and_in_groups(self):
        for arguments, expected in ((['-U'], ['-U']), (['-qU'], ['-q', '-U']),
                                    (['--refresh-dependencies'], ['--refresh-dependencies'])):
            with self.subTest(arguments=arguments):
                self.assertEqual(inputs.validate_arguments(arguments, True)['forwarded'], expected)
                self.assertEqual(inputs.normalized_arguments(arguments), expected)
        with self.assertRaisesRegex(ValueError, 'unsupported grouped'):
            inputs.validate_arguments(['-qX'], True)

    def test_single_dash_long_forms_cannot_hide_attached_cache_operands(self):
        self.assertEqual(inputs.path_options(['-group'])['user'], 'roup')
        self.assertEqual(inputs.normalized_arguments(['--group', 'example']), ['--group', 'example'])
        self.assertEqual(inputs.normalized_arguments(['-project-cache-dir=cache']),
                         ['--project-cache-dir=cache'])
        self.assertEqual(inputs.normalized_arguments(['-project-cache-dir', 'cache']),
                         ['--project-cache-dir', 'cache'])

    def test_nonbuilding_flags_are_not_detected_in_property_operands(self):
        for value in ('--status', '--stop', '--daemon', '--profile'):
            with self.subTest(value=value):
                self.assertIsNone(inputs.preview_arguments(['-Pmessage=' + value]))
                inputs.validate_arguments(['-Pmessage=' + value], True)

    def test_generated_names_only_exclude_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            for name in ('run', '.idea', '.vscode', '__pycache__'):
                (root / name).write_text('actual source file')
            self.assertEqual(set(inputs.source_identity(root)['files_sha256']),
                             {'run', '.idea', '.vscode', '__pycache__'})

    @unittest.skipUnless(os.name == 'nt', 'native case-insensitive Windows paths')
    def test_windows_generated_directory_names_preserve_tracked_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            for relative in ('RUN/log.txt', '.IDEA/workspace.xml', 'scripts/__PYCACHE__/generated.pyc',
                             'RUN/input.txt'):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('input')
            expected = inputs.source_identity(root, tracked=['run/input.txt'])
            self.assertEqual(set(expected['files_sha256']), {'RUN/input.txt'})
            (root / 'RUN/log.txt').write_text('runtime changed')
            self.assertEqual(inputs.source_identity(root, tracked=['run/input.txt']), expected)

    def test_preview_normalization_uses_option_roles(self):
        cases = [(['--dry'], ['--dry-run']), (['--m'], ['--dry-run']),
                 (['-task-graph'], ['--task-graph']), (['--task-g'], ['--task-graph']),
                 (['-qm'], ['-q', '-m']), (['-h'], ['-h']),
                 (['-qPvalue=--dry-run', '-m'], ['-q', '-Pvalue=--dry-run', '-m'])]
        for arguments, expected in cases:
            with self.subTest(arguments=arguments):
                self.assertEqual(inputs.preview_arguments(arguments), expected)
        for arguments in (['--project-cache-dir=--dry-run'], ['-Pvalue=--dry-run'],
                          ['--system-prop', 'message=--dry-run'], ['--project-prop', 'message=-x']):
            self.assertIsNone(inputs.preview_arguments(arguments))
            inputs.validate_arguments(arguments, True)
        for arguments in (['--project-cache-dir', '--dry-run'], ['-g', '--offline'],
                          ['--dry-run=false'], ['--ta'], ['--']):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                inputs.preview_arguments(arguments)

    def test_receipts_redact_entire_option_operands(self):
        for option in ('--project-cache-dir', '-g', '--system-prop', '-D', '--project-prop'):
            for value in ('--private-cache-label', '--credential=private-value', 'key=private-value'):
                with self.subTest(option=option, value=value):
                    receipt = inputs.receipt_arguments([option, value])
                    self.assertEqual(receipt[-1], '<redacted>')
                    self.assertFalse(any(value in part for part in receipt))
                    self.assertNotIn('private', json.dumps(receipt))
        self.assertEqual(inputs.receipt_arguments(['-Pmessage=private-value']),
                         ['--project-prop=<redacted>'])
        self.assertEqual(inputs.receipt_arguments(['--unrecognized-private-name']), ['<redacted>'])

    def test_user_home_cli_precedence_is_independent_of_argument_order(self):
        selectors = [['-g', '.cli-home'], ['--gradle-user-home=.cli-home']]
        properties = [['-Dgradle.user.home=.property-home'], ['--system-prop', 'gradle.user.home=.property-home']]
        for selector in selectors:
            for prop in properties:
                for arguments in (selector + prop, prop + selector):
                    with self.subTest(arguments=arguments):
                        self.assertEqual(inputs.path_options(arguments)['user'], '.cli-home')
        self.assertEqual(inputs.path_options(['-g', 'first', '-g', 'last'])['user'], 'last')

    def test_generated_directories_preserve_tracked_inputs_and_ignore_runtime_writes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            tracked = ['scripts/__pycache__/contract.py', 'run/build-input.txt', '.idea/build-input.txt']
            for relative in tracked + ['src/Untracked.java', 'run/logs/latest.log', '.vscode/settings.json',
                                       'scripts/__pycache__/generated.pyc']:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('input')
            before = inputs.source_identity(root, tracked=tracked)
            self.assertEqual(set(before['files_sha256']), set(tracked + ['src/Untracked.java']))
            (root / 'run/logs/latest.log').write_text('runtime changed')
            self.assertEqual(inputs.source_identity(root, tracked=tracked), before)
            destination = root / inputs.STATE_NAME / 'capture'
            destination.parent.mkdir()
            self.assertEqual(inputs.capture_sources(root, destination, {'excluded': [], 'tracked_source': tracked}), before)
            self.assertEqual(inputs.source_identity(destination, tracked=tracked), before)
            (root / tracked[0]).write_text('real input changed')
            self.assertNotEqual(inputs.source_identity(root, tracked=tracked), before)
            with self.assertRaisesRegex(ValueError, 'overlaps tracked'):
                inputs.source_identity(root, excluded=['run'], tracked=tracked)

    def test_real_git_scope_ignores_inherited_index_and_preserves_tracked_pycache(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            env = {key: value for key, value in local_build.child_environment().items()
                   if not key.upper().startswith('GIT_')}
            env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
            subprocess.run(['git', 'init', '-q', str(root)], check=True, env=env)
            source = root / 'scripts/__pycache__/input.py'
            source.parent.mkdir(parents=True)
            source.write_text('tracked')
            subprocess.run(['git', '-C', str(root), 'add', '-f', 'scripts/__pycache__/input.py'], check=True, env=env)
            sentinel = root.parent / (root.name + '-index-sentinel')
            sentinel.write_bytes(b'not a Git index')
            try:
                hostile = dict(env, GIT_INDEX_FILE=str(sentinel), GIT_WORK_TREE=str(root.parent), GIT_DIR=str(root.parent))
                policy = inputs.cache_policy(root, [], hostile)
                self.assertIn('scripts/__pycache__/input.py', policy['tracked_source'])
                self.assertEqual(sentinel.read_bytes(), b'not a Git index')
            finally:
                sentinel.unlink()

    @unittest.skipUnless(os.name == 'nt', 'native Windows filesystem semantics')
    def test_windows_case_and_junctions_cannot_hide_source_inputs(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as external:
            root = Path(temp).resolve() / 'checkout&R&D!'
            root.mkdir()
            target = Path(external).resolve() / 'target&cache!'
            target.mkdir()
            for name in ('SRC/cache', 'Scripts/cache', 'BuildSrc/cache'):
                with self.subTest(path=name), self.assertRaisesRegex(ValueError, 'protected'):
                    inputs.cache_policy(root, ['--project-cache-dir', name], {})
            link = root / 'junction'
            # Explicitly quoted environment expansion keeps TEMP metacharacters
            # out of cmd syntax; delayed expansion remains disabled.
            environment = dict(os.environ, FIXTURE_JUNCTION=str(link), FIXTURE_TARGET=str(target))
            subprocess.run('cmd.exe /d /v:off /c mklink /J "%FIXTURE_JUNCTION%" "%FIXTURE_TARGET%"', env=environment,
                           check=True, capture_output=True, text=True)
            try:
                with self.assertRaisesRegex(ValueError, 'junction'):
                    inputs.source_identity(root)
                with self.assertRaisesRegex(ValueError, 'junction'):
                    inputs.cache_policy(root, ['--project-cache-dir', 'junction/cache'], {})
            finally:
                link.rmdir()

    @unittest.skipUnless(os.name == 'nt', 'native Windows PATH syntax')
    def test_quoted_windows_path_entries_are_bound_without_literal_quotes(self):
        root = Path.cwd()
        directory = root / 'tool directory'
        result = inputs.tool_environment(root, {'PATH': '"' + str(directory) + '";relative'})
        self.assertEqual(result['PATH'], str(directory) + ';' + str(root / 'relative'))


if __name__ == '__main__':
    unittest.main()
