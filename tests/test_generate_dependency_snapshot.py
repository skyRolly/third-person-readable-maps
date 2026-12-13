"""Ordinary unit regressions for source identity and child authority separation."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

MODULE = Path(__file__).resolve().parents[1] / 'scripts/generate_dependency_snapshot.py'
spec = importlib.util.spec_from_file_location('dependency_generator', MODULE)
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


class DependencyGeneratorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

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


if __name__ == '__main__':
    unittest.main()
