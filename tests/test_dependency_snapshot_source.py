"""Actual Git checkout controls for dependency generation source identity."""
from copy import deepcopy
import glob
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from workflow_contract import parse_workflow


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('dependency_source',
    ROOT / 'scripts/verify_dependency_snapshot_source.py')
source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(source)
REPOSITORY = 'skyRolly/third-person-readable-maps'


class DependencySourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'checkout'
        self.root.mkdir()
        self.metadata = Path(self.temporary.name) / 'metadata'
        self.metadata.mkdir()
        self.env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        self.env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME='Fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
                        GIT_COMMITTER_NAME='Fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid')
        self.git('init', '--quiet')
        (self.root / 'base.txt').write_text('base\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'base')
        self.base = self.git('rev-parse', 'HEAD')
        (self.root / 'product.txt').write_text('pinned product\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'product head')
        self.head = self.git('rev-parse', 'HEAD')
        self.event = {'repository': {'full_name': REPOSITORY}, 'number': 13, 'pull_request': {'number': 13,
            'head': {'sha': self.head},
            'base': {'repo': {'full_name': REPOSITORY}}}}
        self.env.update(GITHUB_EVENT_NAME='pull_request', GITHUB_REPOSITORY=REPOSITORY,
                        GITHUB_REF='refs/pull/13/merge', GITHUB_SHA='a' * 40)
        self.snapshot = {'sha': self.head, 'ref': self.env['GITHUB_REF']}

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.root), *args], env=self.env,
            check=True, capture_output=True, text=True).stdout.strip()

    def test_direct_head_checkout_uses_pr_head_sha_and_event_ref(self):
        self.assertEqual((self.head, 'refs/pull/13/merge'),
                         source.expected_source(self.event, self.env))
        receipt = source.verify(self.root, self.event, self.env, self.snapshot)
        self.assertEqual(self.head, receipt['actual_checkout_sha'])
        self.assertTrue(receipt['snapshot_checked'])

    def test_changed_tracked_input_is_rejected_even_when_index_hides_it(self):
        initial = source.verify(self.root, self.event, self.env, self.snapshot)
        baseline = source.canonical_json(initial['source_manifest'])
        self.git('update-index', '--assume-unchanged', 'product.txt')
        (self.root / 'product.txt').write_text('changed resolution input\n')
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.head)
        self.assertEqual(self.git('diff', '--', 'product.txt'), '')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit'):
            source.verify(self.root, self.event, self.env, self.snapshot, baseline)
        self.git('update-index', '--no-assume-unchanged', 'product.txt')
        self.git('add', 'product.txt')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_only_the_committed_batch_checkout_contract_allows_crlf(self):
        (self.root / '.gitattributes').write_bytes(source.BAT_CRLF_ATTRIBUTES)
        batch = self.root / 'Build-Windows.bat'
        batch.write_bytes(b'@echo off\necho fixture\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'batch checkout contract')
        self.head = self.git('rev-parse', 'HEAD')
        self.event['pull_request']['head']['sha'] = self.head
        self.snapshot['sha'] = self.head
        batch.write_bytes(b'@echo off\r\necho fixture\r\n')
        receipt = source.verify(self.root, self.event, self.env, self.snapshot)
        entry = next(row for row in receipt['source_manifest']['files'] if row['path'] == batch.name)
        self.assertEqual(entry['checkout_conversion'], 'committed-bat-crlf')
        self.assertEqual(entry['checkout_sha256'], hashlib.sha256(batch.read_bytes()).hexdigest())
        self.assertNotEqual(entry['checkout_sha256'], entry['sha256'])
        batch.write_bytes(b'@echo off\r\necho changed\r\n')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit'):
            source.verify(self.root, self.event, self.env, self.snapshot)
        batch.write_bytes(b'@echo off\r\necho fixture\r\n')
        # An index-only attribute edit cannot add a new accepted conversion.
        (self.root / '.gitattributes').write_bytes(b'* text eol=crlf\n')
        self.git('add', '.gitattributes')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_untracked_resolution_inputs_are_rejected_even_if_git_ignores_them(self):
        (self.root / '.git/info/exclude').write_text('buildSrc/\n')
        extra = self.root / 'buildSrc/build.gradle'
        extra.parent.mkdir()
        extra.write_text('repositories { mavenCentral() }\n')
        self.assertEqual(self.git('status', '--porcelain'), '')
        with self.assertRaisesRegex(ValueError, 'untracked dependency input: buildSrc/build.gradle'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_generated_outputs_do_not_change_the_tracked_source_manifest(self):
        before = source.verify(self.root, self.event, self.env, self.snapshot)
        for directory in (*sorted(source.GENERATED_DIRECTORIES), 'tests/__pycache__'):
            path = self.root / directory / 'generated-output'
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('generated data\n')
        after = source.verify(self.root, self.event, self.env, self.snapshot,
                              source.canonical_json(before['source_manifest']))
        self.assertEqual(before['source_manifest_sha256'], after['source_manifest_sha256'])

    @unittest.skipIf(os.name == 'nt', 'POSIX executable mode control')
    def test_file_mode_is_checked_without_trusting_core_filemode(self):
        self.git('config', 'core.filemode', 'false')
        (self.root / 'product.txt').chmod(0o755)
        self.assertEqual(self.git('diff', '--', 'product.txt'), '')
        with self.assertRaisesRegex(ValueError, 'executable mode mismatch'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_identical_source_bytes_through_a_symlink_are_rejected(self):
        original = self.root / 'product.txt'
        outside = self.metadata / 'same-product.txt'
        outside.write_bytes(original.read_bytes())
        original.unlink()
        try:
            original.symlink_to(outside)
        except OSError as error:
            if os.name == 'nt' and getattr(error, 'winerror', None) == 1314:
                self.skipTest('Windows symbolic-link privilege is unavailable')
            raise
        with self.assertRaisesRegex(ValueError, 'symbolic link'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_cli_manifest_is_exclusive_canonical_external_and_source_bound(self):
        report, command, env = self.snapshot_command()
        check = command[:-1]
        manifest = self.metadata / 'source-manifest.json'
        preflight = [*check, '--write-source-manifest', str(manifest)]
        completed = subprocess.run(preflight, env=env, capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        original = manifest.read_bytes()
        receipt = json.loads(completed.stdout)
        self.assertEqual(receipt['source_manifest_sha256'], hashlib.sha256(original).hexdigest())
        self.assertEqual(original, source.canonical_json(json.loads(original)))
        second = subprocess.run(preflight, env=env, capture_output=True, text=True)
        self.assertNotEqual(second.returncode, 0)
        self.assertEqual(manifest.read_bytes(), original)
        postflight = [*check, '--source-manifest', str(manifest), '--snapshot', str(report)]
        completed = subprocess.run(postflight, env=env, capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout)['source_manifest_sha256'], receipt['source_manifest_sha256'])
        inside = subprocess.run([*check, '--write-source-manifest', str(self.root / 'manifest.json')],
                                env=env, capture_output=True, text=True)
        self.assertNotEqual(inside.returncode, 0)
        self.assertIn('outside the project', inside.stderr)
        manifest.chmod(0o600)
        modified = json.loads(original)
        modified['extra'] = 'untrusted field'
        manifest.write_bytes(source.canonical_json(modified))
        changed = subprocess.run(postflight, env=env, capture_output=True, text=True)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn('differs from the pre-generation baseline', changed.stderr)
        manifest.write_bytes(original + b' ')
        changed = subprocess.run(postflight, env=env, capture_output=True, text=True)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn('not canonical JSON', changed.stderr)
        manifest.write_bytes(original)
        (self.root / 'product.txt').write_text('modified after generation\n')
        changed = subprocess.run(postflight, env=env, capture_output=True, text=True)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn('bytes differ from event commit', changed.stderr)

    def test_project_root_rejects_enclosing_repository_discovery(self):
        nested = self.root / 'ordinary-subdirectory'
        nested.mkdir()
        # Git accepts this directory and reports its enclosing checkout's HEAD.
        discovered = subprocess.run(['git', '-C', str(nested), 'rev-parse', 'HEAD'],
                                    env=self.env, check=True, capture_output=True, text=True)
        self.assertEqual(discovered.stdout.strip(), self.head)
        with self.assertRaisesRegex(ValueError, 'exact Git worktree root'):
            source.verify(nested, self.event, self.env, self.snapshot)
        report = nested / source.REPORT_PATH
        report.parent.mkdir()
        report.write_text(json.dumps(self.snapshot), encoding='utf-8')
        event = self.metadata / 'event.json'
        event.write_text(json.dumps(self.event), encoding='utf-8')
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/verify_dependency_snapshot_source.py'),
                                 '--project-root', str(nested), '--snapshot', str(report)],
                                env={**self.env, 'GITHUB_EVENT_PATH': str(event)},
                                capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('exact Git worktree root', result.stderr)

    def test_project_root_accepts_equivalent_spelling_and_linked_worktree(self):
        nested = self.root / 'ordinary-subdirectory'
        nested.mkdir()
        equivalent = nested / '..'
        self.assertEqual(source.verify(equivalent, self.event, self.env, self.snapshot)['source_sha'],
                         self.head)
        with tempfile.TemporaryDirectory() as temporary:
            linked = Path(temporary) / 'linked checkout'
            self.git('worktree', 'add', '--quiet', '--detach', str(linked), self.head)
            self.assertTrue((linked / '.git').is_file())
            self.assertEqual(source.verify(linked, self.event, self.env, self.snapshot)['source_sha'],
                             self.head)

    def test_base_only_addition_is_rejected_until_direct_head_is_checked_out(self):
        self.git('checkout', '--quiet', '-b', 'changed-base', self.base)
        (self.root / 'coordinator-policy.txt').write_text('base-only addition\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'base-only coordinator files')
        self.git('merge', '--no-ff', '--quiet', self.head, '-m', 'synthetic PR merge')
        merged = self.git('rev-parse', 'HEAD')
        self.assertNotEqual(self.git('rev-parse', merged + '^{tree}'),
                            self.git('rev-parse', self.head + '^{tree}'))
        with self.assertRaisesRegex(ValueError, 'exact event source'):
            source.verify(self.root, self.event, self.env, self.snapshot)
        self.git('checkout', '--quiet', '--detach', self.head)
        self.assertEqual(self.head, source.verify(self.root, self.event, self.env,
                                                 self.snapshot)['source_sha'])

    def test_snapshot_source_and_ref_are_both_required(self):
        for key, value in [('sha', 'f' * 40), ('ref', 'refs/heads/main')]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'snapshot SHA or event ref'):
                source.verify(self.root, self.event, self.env, {**self.snapshot, key: value})

    def test_push_and_manual_events_bind_event_sha_and_branch(self):
        for kind in ('push', 'workflow_dispatch'):
            env = {**self.env, 'GITHUB_EVENT_NAME': kind, 'GITHUB_REF': 'refs/heads/mc/1.21.9-1.21.10',
                   'GITHUB_SHA': self.head}
            event = {'repository': {'full_name': REPOSITORY}, 'after': self.head, 'ref': env['GITHUB_REF']}
            self.assertEqual((self.head, env['GITHUB_REF']), source.expected_source(event, env))
        env['GITHUB_EVENT_NAME'] = 'push'
        with self.assertRaisesRegex(ValueError, 'push event source'):
            source.expected_source({**event, 'after': 'f' * 40}, env)

    def test_manual_tags_are_verified_while_tag_pushes_are_rejected(self):
        env = {**self.env, 'GITHUB_EVENT_NAME': 'workflow_dispatch',
               'GITHUB_REF': 'refs/tags/1.0.0', 'GITHUB_SHA': self.head}
        event = {'repository': {'full_name': REPOSITORY}, 'ref': '1.0.0'}
        snapshot = {'sha': self.head, 'ref': env['GITHUB_REF']}
        self.assertEqual(self.head, source.verify(self.root, event, env, snapshot)['source_sha'])
        for key, value in (('sha', 'f' * 40), ('ref', 'refs/heads/main')):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'snapshot SHA or event ref'):
                source.verify(self.root, event, env, {**snapshot, key: value})
        with self.assertRaisesRegex(ValueError, 'branch ref'):
            source.expected_source({**event, 'ref': env['GITHUB_REF'], 'after': self.head},
                                   {**env, 'GITHUB_EVENT_NAME': 'push'})
        for ref in ('', 'refs/tags/', 'refs/heads/', 'refs/pull/13/merge', 'main'):
            with self.subTest(ref=ref), self.assertRaisesRegex(ValueError, 'branch or tag ref'):
                source.expected_source(event, {**env, 'GITHUB_REF': ref})

    def test_fork_push_manual_and_pull_events_bind_the_executing_repository(self):
        fork = 'alex/third-person-readable-maps'
        for kind in ('push', 'workflow_dispatch'):
            env = {**self.env, 'GITHUB_REPOSITORY': fork, 'GITHUB_EVENT_NAME': kind,
                   'GITHUB_REF': 'refs/heads/mc/1.15-1.16.5', 'GITHUB_SHA': self.head}
            event = {'repository': {'full_name': fork}, 'after': self.head, 'ref': env['GITHUB_REF']}
            snapshot = {'sha': self.head, 'ref': env['GITHUB_REF']}
            self.assertEqual(self.head, source.verify(self.root, event, env, snapshot)['source_sha'])
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'repository mismatch'):
                source.verify(self.root, {**event, 'repository': {'full_name': REPOSITORY}}, env, snapshot)
        pull = deepcopy(self.event)
        pull['repository']['full_name'] = fork
        pull['pull_request']['base']['repo']['full_name'] = fork
        pull['pull_request']['head']['repo'] = {'full_name': 'contributor/another-fork'}
        env = {**self.env, 'GITHUB_REPOSITORY': fork}
        self.assertEqual(self.head, source.verify(self.root, pull, env, self.snapshot)['source_sha'])
        pull['pull_request']['base']['repo']['full_name'] = REPOSITORY
        with self.assertRaisesRegex(ValueError, 'base repository mismatch'):
            source.verify(self.root, pull, env, self.snapshot)

    def test_pull_identity_event_ref_and_repository_are_checked(self):
        changes = [({'GITHUB_EVENT_NAME': 'pull_request_target'}, self.event),
                   ({'GITHUB_REF': 'refs/pull/14/merge'}, self.event),
                   ({'GITHUB_REPOSITORY': 'other/repo'}, self.event)]
        invalid = deepcopy(self.event)
        invalid['pull_request']['head']['sha'] = '0' * 40
        changes.append(({}, invalid))
        for env, event in changes:
            with self.subTest(env=env), self.assertRaises(ValueError):
                source.expected_source(event, {**self.env, **env})

    def test_inherited_git_selectors_cannot_redirect_checkout_verification(self):
        env = {**self.env, 'GIT_DIR': str(self.root / 'missing'),
               'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.bare', 'GIT_CONFIG_VALUE_0': 'true'}
        self.assertEqual(self.head, source.actual_head(self.root, env))

    def test_inherited_git_configuration_cannot_change_git_execution(self):
        env = {**self.env, 'GIT_CONFIG_PARAMETERS': "'unterminated"}
        # Git 2.30 understands this malformed quoting, unlike GIT_CONFIG_COUNT
        # and GIT_CONFIG_GLOBAL, which were introduced in later versions.
        # Establish real failure before proving that actual_head strips it.
        forwarded = subprocess.run(['git', '-C', str(self.root), 'rev-parse', 'HEAD'],
                                   env=env, capture_output=True)
        self.assertNotEqual(forwarded.returncode, 0)
        self.assertEqual(self.head, source.actual_head(self.root, env))

    def test_cli_binds_the_action_output_to_the_single_preserved_archive_member(self):
        event_path = self.metadata / 'event.json'
        event_path.write_text(json.dumps(self.event), encoding='utf-8')
        report = self.root / source.REPORT_PATH
        report.parent.mkdir()
        report.write_text(json.dumps(self.snapshot), encoding='utf-8')
        env = {**self.env, 'GITHUB_EVENT_PATH': str(event_path)}
        command = [sys.executable, str(ROOT / 'scripts/verify_dependency_snapshot_source.py'),
                   '--project-root', str(self.root), '--snapshot']
        for project in (self.root, self.root.resolve()):
            for path in (report, report.resolve()):
                with self.subTest(project=project, report=path):
                    result = subprocess.run([*command[:-2], str(project), '--snapshot', str(path)],
                                            env=env, capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr)
        copied = self.root / 'other.json'
        copied.write_bytes(report.read_bytes())
        for path in (copied, self.root, Path('')):
            with self.subTest(path=path):
                failed = subprocess.run([*command, str(path)], env=env, capture_output=True,
                                        text=True, check=False)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('output path mismatch', failed.stderr)

    def snapshot_command(self):
        event_path = self.metadata / 'event.json'
        event_path.write_text(json.dumps(self.event), encoding='utf-8')
        report = self.root / source.REPORT_PATH
        report.parent.mkdir()
        report.write_text(json.dumps(self.snapshot), encoding='utf-8')
        command = [sys.executable, str(ROOT / 'scripts/verify_dependency_snapshot_source.py'),
                   '--project-root', str(self.root), '--snapshot']
        return report, command, {**self.env, 'GITHUB_EVENT_PATH': str(event_path)}

    def test_cli_accepts_the_same_report_through_a_canonical_parent_alias(self):
        report, command, env = self.snapshot_command()
        if os.name == 'nt':
            import ctypes
            from ctypes import wintypes
            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            short_path = kernel.GetShortPathNameW
            short_path.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
            short_path.restype = wintypes.DWORD
            size = short_path(str(report.parent.resolve()), None, 0)
            if not size:
                raise ctypes.WinError(ctypes.get_last_error())
            buffer = ctypes.create_unicode_buffer(size)
            length = short_path(str(report.parent.resolve()), buffer, size)
            if not length or length >= size:
                raise ctypes.WinError(ctypes.get_last_error())
            parent = Path(buffer.value)
            if parent == parent.resolve():
                self.skipTest('filesystem does not provide a distinct Windows short directory name')
        else:
            # Keep the spelling alias outside the verified source inventory.
            # An extra directory link inside the checkout is an untracked input.
            parent = self.metadata / 'report-parent-alias'
            parent.symlink_to(report.parent, target_is_directory=True)
        alias = parent / report.name
        self.assertTrue(alias.samefile(report))
        self.assertNotEqual(alias.absolute(), report.resolve(), 'control must use a distinct parent spelling')
        result = subprocess.run([*command, str(alias)], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_cli_rejects_a_redirected_report_even_with_identical_payload(self):
        report, command, env = self.snapshot_command()
        other = self.root / 'other-reports' / report.name
        other.parent.mkdir()
        other.write_bytes(report.read_bytes())
        result = subprocess.run([*command, str(other)], env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('output path mismatch', result.stderr)
        report.unlink()
        try:
            report.symlink_to(other)
        except OSError as error:
            if os.name == 'nt' and getattr(error, 'winerror', None) == 1314:
                self.skipTest('Windows symbolic-link privilege is unavailable')
            raise
        result = subprocess.run([*command, str(report)], env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('output path mismatch', result.stderr)

    def require_dependency_workflow(self, workflow):
        document = parse_workflow(workflow)
        self.assertEqual(document['permissions'], {'contents': 'read'})
        build_checkout = document['jobs']['build']['steps'][0]
        self.assertEqual(build_checkout['with'], {'persist-credentials': False,
                          'ref': '${{ github.event.pull_request.head.sha || github.sha }}'})
        job = document['jobs']['dependency-graph']
        self.assertNotIn('permissions', job)
        self.assertNotIn('if', job)
        self.assertNotIn('continue-on-error', job)
        required = ['Load dependency tooling from the workflow revision', 'Verify Gradle wrapper checksums',
                    'Verify dependency producer checkout identity', 'Generate dependency snapshot',
                    'Verify generated dependency snapshot identity', 'Upload verified dependency snapshot']
        ordered = job['steps']
        self.assertEqual([step.get('name') for step in ordered], [None, None, None, *required])
        for step, action in zip(ordered[:3], ('checkout', 'setup-java', 'setup-python')):
            self.assertTrue(str(step.get('uses', '')).startswith('actions/' + action + '@'))
        self.assertEqual(ordered[0]['with'], {'persist-credentials': False,
                          'ref': '${{ github.event.pull_request.head.sha || github.sha }}'})
        uploads = [index for index, step in enumerate(ordered)
                   if str(step.get('uses', '')).startswith('actions/upload-artifact@')]
        self.assertEqual(uploads, [len(ordered) - 1], 'only the verified snapshot may be uploaded')
        steps = {step['name']: step for step in ordered[3:]}
        for step in ordered:
            self.assertNotIn('continue-on-error', step)
            self.assertNotIn('working-directory', step)
            if step is not ordered[-1]:
                self.assertNotIn('if', step)
        tooling, wrapper, preflight, generation, validation, upload = [steps[name] for name in required]
        self.assertEqual(tooling['id'], 'dependency-tooling')
        self.assertEqual(tooling['shell'], 'python')
        self.assertEqual(wrapper['run'],
                         'python "$DEPENDENCY_TOOLING/scripts/verify_gradle_wrapper.py" --root "$GITHUB_WORKSPACE"')
        check = 'python "$DEPENDENCY_TOOLING/scripts/verify_dependency_snapshot_source.py" --project-root "$GITHUB_WORKSPACE"'
        self.assertEqual(preflight['run'], check + ' --write-source-manifest "$DEPENDENCY_TOOLING/source-manifest.json"')
        self.assertEqual(validation['run'], check + ' --source-manifest "$DEPENDENCY_TOOLING/source-manifest.json"'
                         ' --snapshot "$DEPENDENCY_SNAPSHOT"')
        for step in (wrapper, preflight, validation):
            self.assertEqual(step['env']['DEPENDENCY_TOOLING'], '${{ steps.dependency-tooling.outputs.root }}')
            self.assertEqual(step['shell'], 'bash')
        self.assertEqual(validation['env']['DEPENDENCY_SNAPSHOT'],
                         '${{ steps.dependency-producer.outputs.dependency-graph-file }}')
        self.assertEqual(generation['id'], 'dependency-producer')
        self.assertEqual(generation['uses'],
                         'gradle/actions/dependency-submission@8da46b539cd8fe6ab27ca75128919a18d757604c')
        self.assertEqual(generation['with'], {
            'cache-provider': 'basic', 'cache-read-only': True, 'validate-wrappers': True,
            'build-root-directory': '${{ github.workspace }}', 'dependency-graph': 'generate', 'github-token': '',
            'additional-arguments': '--no-daemon --console=plain --stacktrace --init-script '
                                    '"${{ steps.dependency-tooling.outputs.root }}/.github/gradle/no-github-credentials.init.gradle"'})
        self.assertEqual(upload['if'], '${{ success() }}')
        self.assertEqual(upload['uses'], 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9')
        self.assertEqual(upload['with'], {
            'name': 'dependency-graph_ci-dependency-graph.json',
            'path': '${{ github.workspace }}/[d-d]ependency-graph-reports/ci-dependency-graph.json',
            'if-no-files-found': 'error', 'retention-days': 14})
        return steps

    def test_workflow_verifies_before_uploading_only_the_generated_snapshot(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        steps = self.require_dependency_workflow(workflow)
        report = self.root / source.REPORT_PATH
        report.parent.mkdir()
        report.write_text(json.dumps(self.snapshot), encoding='utf-8')
        (report.parent / 'unverified.json').write_text('{}', encoding='utf-8')
        (self.root / 'other-reports').mkdir()
        (self.root / 'other-reports' / report.name).write_text('{}', encoding='utf-8')
        pattern = steps['Upload verified dependency snapshot']['with']['path']
        self.assertEqual(glob.glob(pattern.replace('${{ github.workspace }}', str(self.root))), [str(report)])
        mutations = [
            workflow.replace('dependency-graph: generate\n', 'dependency-graph: generate-and-upload\n'),
            workflow.replace('steps.dependency-producer.outputs.dependency-graph-file', 'github.sha'),
            workflow.replace('if: ${{ success() }}', 'if: ${{ always() }}'),
            workflow.replace('[d-d]ependency-graph-reports/ci-dependency-graph.json', 'dependency-graph-reports/*.json'),
            workflow.replace('[d-d]ependency-graph-reports', '[d]ependency-graph-reports'),
            workflow.replace('name: Verify generated dependency snapshot identity\n',
                             'name: Verify generated dependency snapshot identity\n        continue-on-error: true\n'),
            workflow.replace('build-root-directory: ${{ github.workspace }}', 'build-root-directory: different-project'),
            workflow.replace('ref: ${{ github.event.pull_request.head.sha || github.sha }}', 'ref: ${{ github.sha }}'),
            workflow.replace('name: Verify dependency producer checkout identity\n',
                             'name: Verify dependency producer checkout identity\n        if: false\n'),
        ]
        for index, mutation in enumerate(mutations):
            with self.subTest(mutation=index), self.assertRaises((AssertionError, ValueError)):
                self.require_dependency_workflow(mutation)

    def test_workflow_rejects_unnamed_early_upload_and_late_checkout(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        prefix, job = workflow.split('\n  dependency-graph:\n', 1)
        checkout = re.search(r'^      - uses: actions/checkout@.*?(?=^      - )',
                             job, re.M | re.S).group()
        validation = '      - name: Verify generated dependency snapshot identity\n'
        extra = ('      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9\n'
                 '        with:\n          name: unverified\n'
                 '          path: dependency-graph-reports/*.json\n')
        for name, changed in (
                ('unnamed early upload', job.replace(validation, extra + validation)),
                ('checkout after generation', job.replace(checkout, '').replace(validation, checkout + validation))):
            with self.subTest(mutation=name), self.assertRaises((AssertionError, ValueError)):
                self.require_dependency_workflow(prefix + '\n  dependency-graph:\n' + changed)

    def test_workflow_revision_tooling_verifies_an_older_head_without_the_verifier(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        steps = self.require_dependency_workflow(workflow)
        bootstrap = steps['Load dependency tooling from the workflow revision']['run']
        files = ('scripts/verify_dependency_snapshot_source.py', 'scripts/verify_gradle_wrapper.py',
                 '.github/gradle/no-github-credentials.init.gradle')
        self.git('checkout', '--quiet', '-b', 'new-workflow-base', self.base)
        for path in files:
            destination = self.root / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / path).read_bytes())
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'workflow tooling on base only')
        self.git('merge', '--no-ff', '--quiet', self.head, '-m', 'workflow merge revision')
        workflow_sha = self.git('rev-parse', 'HEAD')
        self.git('checkout', '--quiet', '--detach', self.head)
        self.assertFalse((self.root / files[0]).exists(), 'fixture head must lack the verifier')
        event_path = self.metadata / 'event.json'
        event_path.write_text(json.dumps(self.event), encoding='utf-8')
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'output'
            env = {**self.env, 'GITHUB_WORKFLOW_SHA': workflow_sha,
                   'GITHUB_WORKFLOW_REF': REPOSITORY + '/.github/workflows/ci.yml@refs/pull/13/merge',
                   'GITHUB_WORKSPACE': str(self.root), 'RUNNER_TEMP': temporary, 'GITHUB_OUTPUT': str(output),
                   'GITHUB_EVENT_PATH': str(event_path), 'GIT_DIR': str(self.root / 'wrong.git')}
            real_run = subprocess.run
            fetches = []
            def local_transport(command, **kwargs):
                if 'fetch' in command:
                    fetches.append(command)
                    self.assertEqual(command[-2:], ['https://github.com/' + REPOSITORY + '.git', workflow_sha])
                    self.assertEqual(kwargs['env']['GIT_ALLOW_PROTOCOL'], 'https')
                    self.assertNotIn('GIT_DIR', kwargs['env'])
                    command = [*command[:-2], self.root.as_uri(), command[-1]]
                    kwargs['env'] = {**kwargs['env'], 'GIT_ALLOW_PROTOCOL': 'file'}
                return real_run(command, **kwargs)
            # Only the network transport is replaced. The workflow's Git
            # initialization, immutable fetch, object reads and CLI are real.
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(subprocess, 'run', side_effect=local_transport):
                exec(compile(bootstrap, '<dependency workflow>', 'exec'), {})
            self.assertEqual(len(fetches), 1)
            tooling = Path(output.read_text(encoding='utf-8').strip().removeprefix('root='))
            self.assertNotIn(self.root, tooling.parents)
            for path in files:
                self.assertEqual((tooling / path).read_bytes(), (ROOT / path).read_bytes())
            self.assertEqual(self.git('rev-parse', 'HEAD'), self.head)
            self.assertFalse((self.root / files[0]).exists(), 'export must not modify the project tree')
            command = [sys.executable, str(tooling / files[0]), '--project-root', str(self.root)]
            preflight = real_run(command, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(preflight.returncode, 0, preflight.stderr)
            report = self.root / source.REPORT_PATH
            report.parent.mkdir()
            for snapshot, success in ((self.snapshot, True),
                                      ({**self.snapshot, 'sha': workflow_sha}, False),
                                      ({**self.snapshot, 'ref': 'refs/heads/main'}, False)):
                report.write_text(json.dumps(snapshot), encoding='utf-8')
                result = real_run([*command, '--snapshot', str(report)], env=env, capture_output=True,
                                  text=True, check=False)
                self.assertEqual(result.returncode == 0, success, result.stderr)

    def test_workflow_tooling_rejects_unbound_repositories_refs_and_revisions_before_fetch(self):
        steps = self.require_dependency_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        bootstrap = steps['Load dependency tooling from the workflow revision']['run']
        environment = {'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_WORKFLOW_SHA': self.head,
                       'GITHUB_WORKFLOW_REF': REPOSITORY + '/.github/workflows/ci.yml@refs/heads/main'}
        invalid = [('GITHUB_WORKFLOW_SHA', value) for value in ('main', '0' * 40, self.head + ':script')]
        invalid += [('GITHUB_REPOSITORY', value) for value in ('../repo', 'other/../../repo', 'owner/.')]
        invalid += [('GITHUB_WORKFLOW_REF', 'other/repo/.github/workflows/ci.yml@refs/heads/main'),
                    ('GITHUB_WORKFLOW_REF', REPOSITORY + '/.github/workflows/ci.yml@')]
        for key, value in invalid:
            with self.subTest(key=key, value=value), mock.patch.dict(os.environ, {**environment, key: value}, clear=True), \
                 mock.patch.object(subprocess, 'run') as run, self.assertRaisesRegex(ValueError, 'workflow source identity'):
                exec(compile(bootstrap, '<dependency workflow>', 'exec'), {})
            run.assert_not_called()

    def test_source_metadata_is_bounded_and_duplicate_keys_rejected(self):
        file = self.root / 'event.json'
        file.write_text('{"number":13,"number":14}')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            source.read_json(file)
        file.write_text(json.dumps(self.event))
        with mock.patch.object(source, 'MAX_JSON', 1), self.assertRaisesRegex(ValueError, 'byte limit'):
            source.read_json(file)


if __name__ == '__main__':
    unittest.main()
