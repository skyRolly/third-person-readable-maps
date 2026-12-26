"""Ordinary unit regressions for source identity and child authority separation."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

MODULE = Path(__file__).resolve().parents[1] / 'scripts/generate_dependency_snapshot.py'
spec = importlib.util.spec_from_file_location('dependency_generator', MODULE)
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


class DependencyGeneratorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def event_environment(self, ref='refs/heads/mc/26.3'):
        sha = 'a' * 40
        event = self.root / 'event.json'
        event.write_text(json.dumps({'repository': {'full_name': generator.REPOSITORY},
                                     'after': sha, 'ref': ref}))
        return {'GITHUB_REPOSITORY': generator.REPOSITORY, 'GITHUB_EVENT_NAME': 'push',
                'GITHUB_SHA': sha, 'GITHUB_REF': ref, 'GITHUB_WORKFLOW_SHA': sha,
                'GITHUB_EVENT_PATH': str(event), 'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2'}

    def repository(self):
        root = self.root / 'source'
        root.mkdir()
        (root / '.gitattributes').write_bytes(generator.BAT_ATTRIBUTES)
        (root / 'ordinary.txt').write_bytes(b'ordinary source\n')
        (root / 'launcher.bat').write_bytes(b'@echo off\r\necho ordinary fixture\r\n')
        def run(*args):
            return subprocess.run(['/usr/bin/git', '-C', str(root), *args], check=True,
                                  capture_output=True, env=generator.tool_environment()).stdout
        run('init', '--quiet')
        run('config', 'user.name', 'Local fixture')
        run('config', 'user.email', 'fixture@example.invalid')
        run('add', '.')
        run('commit', '--quiet', '-m', 'ordinary source fixture')
        return root, run('rev-parse', 'HEAD').decode().strip()

    def test_actual_product_push_binds_controller_and_source(self):
        env = self.event_environment()
        result = generator.context('product-push', env)
        self.assertEqual(result['controller_commit'], result['source_commit'])
        self.assertEqual(result['source_ref'], 'refs/heads/mc/26.3')
        self.assertEqual(result['run_attempt'], 2)

    def test_event_mismatch_and_unapproved_branch_are_rejected(self):
        env = self.event_environment()
        env['GITHUB_SHA'] = 'b' * 40
        with self.assertRaisesRegex(ValueError, 'actual push event'):
            generator.context('product-push', env)
        env = self.event_environment('refs/heads/unapproved')
        with self.assertRaisesRegex(ValueError, 'not approved'):
            generator.context('product-push', env)

    def test_pilot_keeps_controller_and_private_component_distinct(self):
        env = self.event_environment(generator.PILOT_BRANCH)
        result = generator.context('isolated-pilot', env)
        self.assertEqual(result['source_commit'], generator.PILOT_SOURCE)
        self.assertNotEqual(result['source_commit'], result['controller_commit'])
        self.assertEqual(result['source_ref'], generator.PILOT_REF)
        with self.assertRaisesRegex(ValueError, 'not approved'):
            generator.context('product-push', env)

    def test_child_receives_metadata_but_no_authority_or_command_channels(self):
        project = self.root / 'project'
        project.mkdir()
        evidence = self.root / 'evidence'
        evidence.mkdir()
        java = self.root / 'java'
        java.mkdir()
        gradle = self.root / 'gradle'
        gradle.mkdir()
        env = self.event_environment()
        identity = generator.context('product-push', env)
        env.update(JAVA_HOME=str(java), GRADLE_USER_HOME=str(gradle),
                   GITHUB_TOKEN='fixture', ACTIONS_RUNTIME_TOKEN='fixture',
                   GITHUB_ENV='fixture', GITHUB_OUTPUT='fixture', GITHUB_PATH='fixture',
                   JAVA_TOOL_OPTIONS='fixture', PATH='/untrusted')
        child, report = generator.child_environment(project, evidence, identity, env)
        for key in ('GITHUB_TOKEN', 'ACTIONS_RUNTIME_TOKEN', 'GITHUB_ENV', 'GITHUB_OUTPUT',
                    'GITHUB_PATH', 'JAVA_TOOL_OPTIONS'):
            self.assertNotIn(key, child)
        self.assertEqual(child['GITHUB_DEPENDENCY_GRAPH_SHA'], identity['source_commit'])
        self.assertEqual(child['GITHUB_DEPENDENCY_GRAPH_REF'], identity['source_ref'])
        self.assertEqual(child['JAVA_HOME_25_X64'], str(java))
        self.assertNotIn('/untrusted', child['PATH'])
        self.assertEqual(report.name, 'pr94-dependency-split-mc_26.3.json')

    def test_inventory_accepts_only_committed_bat_conversion_and_exact_bytes(self):
        root, sha = self.repository()
        observed = generator.inventory(root, sha)
        self.assertEqual(len(observed['files']), 3)
        launcher = next(x for x in observed['files'] if x['path'] == 'launcher.bat')
        self.assertNotEqual(launcher['blob_sha256'], launcher['checkout_sha256'])
        (root / 'ordinary.txt').write_bytes(b'changed source\n')
        with self.assertRaisesRegex(ValueError, 'tracked source bytes differ'):
            generator.inventory(root, sha)

    def test_inventory_rejects_filesystem_mode_change_and_symlink(self):
        root, sha = self.repository()
        source = root / 'ordinary.txt'
        source.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'executable mode'):
            generator.inventory(root, sha)
        source.unlink()
        replacement = self.root / 'replacement.txt'
        replacement.write_bytes(b'ordinary source\n')
        source.symlink_to(replacement)
        with self.assertRaisesRegex(ValueError, 'must be regular'):
            generator.inventory(root, sha)

    def test_inventory_preserves_an_already_crlf_git_blob(self):
        root, _ = self.repository()
        def run(*args):
            return subprocess.run(['/usr/bin/git', '-C', str(root), *args], check=True,
                                  capture_output=True, env=generator.tool_environment()).stdout
        blob = run('hash-object', '-w', '--no-filters', 'launcher.bat').decode().strip()
        run('update-index', '--cacheinfo', '100644,' + blob + ',launcher.bat')
        run('commit', '--quiet', '--amend', '--no-edit')
        sha = run('rev-parse', 'HEAD').decode().strip()
        observed = generator.inventory(root, sha)
        launcher = next(x for x in observed['files'] if x['path'] == 'launcher.bat')
        self.assertEqual(launcher['blob_sha256'], launcher['checkout_sha256'])

    def test_duplicate_metadata_keys_are_rejected(self):
        path = self.root / 'duplicate.json'
        path.write_text('{"source":"first","source":"second"}')
        with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
            generator.read_json(path)

    def test_product_push_refuses_other_workflow_revision(self):
        env = self.event_environment()
        env['GITHUB_WORKFLOW_SHA'] = 'b' * 40
        with self.assertRaisesRegex(ValueError, 'actual push workflow revision'):
            generator.context('product-push', env)

    def test_pilot_refuses_unreviewed_bundle_before_running_git(self):
        bundle = self.root / 'candidate.bundle'
        bundle.write_bytes(b'unreviewed fixture')
        project = self.root / 'source'
        with mock.patch.object(generator.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'inert candidate bundle differs'):
                generator.restore_pilot(project, bundle)
        run.assert_not_called()
        self.assertFalse(project.exists())

    def generation_inputs(self):
        project = self.root / 'product'
        project.mkdir()
        java = self.root / 'java'
        java.mkdir()
        gradle = self.root / 'gradle'
        init = gradle / 'init.d/gradle-actions.github-dependency-graph.init.gradle'
        init.parent.mkdir(parents=True)
        init.write_bytes(b'graph init fixture\n')
        env = self.event_environment()
        env.update(JAVA_HOME=str(java), GRADLE_USER_HOME=str(gradle))
        inventory = {'source_commit': env['GITHUB_SHA'], 'source_tree': 'b' * 40,
                     'files': [{'path': 'settings.gradle'}]}
        snapshot = {'sha': env['GITHUB_SHA'], 'ref': env['GITHUB_REF'],
                    'job': {'id': '123', 'correlator': 'pr94-dependency-split-mc_26.3'},
                    'manifests': {'fixture': {}}}
        return project, env, inventory, snapshot

    @staticmethod
    def stub_gradle(snapshot_bytes, exit_code=0):
        def run(command, *, cwd, env, stdout, stderr, timeout):
            stdout.write(b'Gradle fixture output\n')
            if snapshot_bytes is not None:
                report = Path(env['DEPENDENCY_GRAPH_REPORT_DIR']) / (
                    env['GITHUB_DEPENDENCY_GRAPH_JOB_CORRELATOR'] + '.json')
                report.write_bytes(snapshot_bytes)
            return subprocess.CompletedProcess(command, exit_code)
        return run

    def test_generation_refuses_non_linux_before_accessing_the_project(self):
        for platform in ('darwin', 'win32'):
            with self.subTest(platform=platform), mock.patch.object(generator, 'sys', platform=platform):
                with self.assertRaisesRegex(ValueError, 'this dependency producer is a Linux workflow'):
                    generator.generate(self.root / 'absent', self.root / 'output', 'product-push')
                self.assertFalse((self.root / 'output').exists())

    # Only the stubbed producer runs use a Linux platform fixture. Keep the
    # real interpreter path and avoid changing the host interpreter's sys.
    @mock.patch.object(generator, 'sys', mock.Mock(platform='linux', executable=generator.sys.executable))
    def test_generation_preserves_original_snapshot_and_records_source_evidence(self):
        project, env, inventory, snapshot = self.generation_inputs()
        raw = json.dumps(snapshot, indent=2).encode() + b'\n'
        output = self.root / 'output'
        with (mock.patch.dict(os.environ, env, clear=True),
              mock.patch.object(generator, 'inventory', return_value=inventory) as observe,
              mock.patch.object(generator.subprocess, 'run', side_effect=self.stub_gradle(raw)) as gradle,
              redirect_stdout(io.StringIO()) as stdout):
            generator.generate(project, output, 'product-push')

        self.assertEqual(observe.call_args_list, [mock.call(project, snapshot['sha'])] * 2)
        gradle.assert_called_once()
        self.assertEqual(gradle.call_args.kwargs['cwd'], project)
        self.assertEqual(gradle.call_args.args[0][0], str(project / 'gradlew'))
        self.assertEqual({p.name for p in (output / 'snapshot').iterdir()},
                         {'snapshot.json', 'provenance.json'})
        self.assertEqual((output / 'snapshot/snapshot.json').read_bytes(), raw)
        provenance = json.loads((output / 'snapshot/provenance.json').read_bytes())
        self.assertEqual(provenance['snapshot_sha256'], generator.digest(raw))
        self.assertEqual(provenance['source_tree'], inventory['source_tree'])
        self.assertEqual(provenance['source_files'], 1)
        for phase in ('before', 'after'):
            evidence = (output / f'evidence/source-{phase}.json').read_bytes()
            self.assertEqual(json.loads(evidence), inventory)
            self.assertEqual(provenance[f'source_{phase}_sha256'], generator.digest(evidence))
        self.assertIs(json.loads(stdout.getvalue())['api_submission_performed'], False)

    @mock.patch.object(generator, 'sys', mock.Mock(platform='linux', executable=generator.sys.executable))
    def test_generation_failure_retains_diagnostics_without_emitting_snapshot(self):
        project, env, before, snapshot = self.generation_inputs()
        valid_report = json.dumps(snapshot).encode()
        wrong_job = {**snapshot, 'job': {**snapshot['job'], 'id': '124'}}
        cases = (
            ('failed-gradle', 1, before, valid_report, 'dependency generation failed'),
            ('changed-source', 0, {**before, 'files': []}, valid_report, 'tracked source changed'),
            ('missing-report', 0, before, None, 'expected snapshot was not generated'),
            ('wrong-job', 0, before, json.dumps(wrong_job).encode(), 'snapshot run identity differs'),
        )
        for name, exit_code, after, report, reason in cases:
            with self.subTest(name=name):
                output = self.root / name
                with (mock.patch.dict(os.environ, env, clear=True),
                      mock.patch.object(generator, 'inventory', side_effect=[before, after]),
                      mock.patch.object(generator.subprocess, 'run',
                                        side_effect=self.stub_gradle(report, exit_code)),
                      self.assertRaisesRegex(ValueError, reason)):
                    generator.generate(project, output, 'product-push')
                self.assertEqual(list((output / 'snapshot').iterdir()), [])
                self.assertEqual((output / 'evidence/generation.log').read_bytes(), b'Gradle fixture output\n')
                diagnostic = json.loads((output / 'evidence/generation.json').read_bytes())
                self.assertEqual(diagnostic['exit'], exit_code)
                self.assertEqual(diagnostic['source_boundaries_equal'], before == after)


if __name__ == '__main__':
    unittest.main()
