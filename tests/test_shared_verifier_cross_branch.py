"""A candidate cannot establish cross-branch identity with its own digest table."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import check_shared_verifier_sync as sync
from verification_io import git_environment


class SharedVerifierCrossBranchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.git('init', '-q'); self.git('config', 'user.email', 'test@example.invalid')
        self.git('config', 'user.name', 'Fixture')
        for path in sync.SHARED:
            file = self.repo/path; file.parent.mkdir(parents=True, exist_ok=True); file.write_text('shared\n')
        pins = {namespace: hashlib.sha256((namespace + '\n').encode()).hexdigest()
                for namespace in ('intermediary', 'official')}
        (self.repo/sync.MANIFEST).write_text(f'ADAPTERS = {pins!r}\n')
        (self.repo/sync.ADAPTER).write_text('intermediary\n')
        self.git('add', '.'); self.git('commit', '-qm', 'intermediary')
        self.a = self.git('rev-parse', 'HEAD')
        (self.repo/sync.ADAPTER).write_text('official\n')
        self.git('commit', '-qam', 'official')
        self.b = self.git('rev-parse', 'HEAD')
        self.groups = {'a': {'new_head': self.a, 'namespace': 'intermediary'},
                       'b': {'new_head': self.b, 'namespace': 'official'}}

    def git(self, *args):
        return subprocess.run(['git', *args], cwd=self.repo, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout.strip()

    def read(self, commit, path):
        return subprocess.run(['git', 'show', commit+':'+path], cwd=self.repo, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def test_compares_committed_contents_and_permits_adapter_variants(self):
        self.assertEqual(sync.verify(self.groups, {'a', 'b'}, self.read)['groups'], 2)
        # Changing both a verifier and its own local manifest is still detectable.
        (self.repo/'scripts/game_linkage.py').write_text('drifted\n')
        (self.repo/'tests/test_shared_verifier_sync.py').write_text('updated own digest\n')
        self.git('commit', '-qam', 'drift including local digest')
        self.groups['b']['new_head'] = self.git('rev-parse', 'HEAD')
        with self.assertRaisesRegex(ValueError, 'shared file differs'):
            sync.verify(self.groups, {'a', 'b'}, self.read)

    def test_reading_a_missing_promisor_blob_requires_fetch_opt_in(self):
        self.git('config', 'uploadpack.allowFilter', 'true')
        filename = sync.SHARED[0]
        blob = self.git('rev-parse', self.a + ':' + filename)
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            clone = workspace / 'partial'
            selection = workspace / 'selection'
            transport = git_environment(allow_fetch=True)
            transport['GIT_ALLOW_PROTOCOL'] = 'file'
            subprocess.run(['git', 'clone', '-q', '--no-checkout', '--filter=blob:none',
                            self.repo.resolve().as_uri(), str(clone)],
                           env=transport, check=True, capture_output=True, timeout=30)
            for path, value in (
                ('docs/version-consistency-1.0.0/current-heads.json', self.groups),
                ('docs/legacy-candidate-evidence.json', {'a': {}, 'b': {}}),
                ('release/maintenance-targets.json', {'b': {'target': '26.3'}}),
            ):
                target = selection / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(json.dumps({'groups': value}), encoding='ascii')

            def local_blob_exists():
                return subprocess.run(['git', 'cat-file', '-e', blob], cwd=clone, env=git_environment(),
                                      capture_output=True, timeout=30).returncode == 0

            def check_read(groups, expected_groups, read_file, *, official_targets):
                self.assertEqual(read_file(groups['a']['new_head'], filename), b'shared\n')
                return {'groups': len(groups)}

            def run_cli(*args):
                with patch.object(sys, 'argv', ['check', '--repo', str(clone), *args]), \
                     patch.object(sync, 'ROOT', selection), patch.object(sync, 'verify', check_read), \
                     patch.dict(os.environ, {'GIT_ALLOW_PROTOCOL': 'file', 'GIT_NO_LAZY_FETCH': '0'}), \
                     redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    return sync.main()

            self.assertFalse(local_blob_exists(), 'fixture unexpectedly has the promised blob')
            self.assertEqual(run_cli(), 1)
            self.assertFalse(local_blob_exists(), 'inspection fetched a blob without opt-in')
            self.assertEqual(run_cli('--fetch-missing'), 0)
            self.assertTrue(local_blob_exists())

    def test_missing_groups_and_unknown_namespace_fail(self):
        with self.assertRaisesRegex(ValueError, 'groups do not match'):
            sync.verify(self.groups, {'a', 'b', 'c'}, self.read)
        self.groups['b']['namespace'] = 'unknown'
        with self.assertRaisesRegex(ValueError, 'unknown namespace'):
            sync.verify(self.groups, {'a', 'b'}, self.read)

    def test_different_fixtures_within_one_namespace_fail(self):
        self.groups['c'] = {'new_head': self.b, 'namespace': 'intermediary'}
        with self.assertRaisesRegex(ValueError, 'adapter fixture differs'):
            sync.verify(self.groups, {'a', 'b', 'c'}, self.read)

    def versioned_fixture(self):
        variants = {'intermediary': b'intermediary\n', 'official:26.1': b'JOML 1.10.8\n',
                    'official:26.3': b'JOML 1.10.9\n'}
        pins = {key: hashlib.sha256(raw).hexdigest() for key, raw in variants.items()}
        self.groups['c'] = {'new_head': 'c' * 40, 'namespace': 'official'}
        by_commit = dict(zip((self.a, self.b, 'c' * 40), variants.values(), strict=True))
        files = {(commit, path): b'shared\n' for commit in by_commit for path in sync.SHARED}
        for commit, raw in by_commit.items():
            files[commit, sync.MANIFEST] = f'ADAPTERS = {pins!r}\n'.encode()
            files[commit, sync.ADAPTER] = raw
        files[self.b, 'gradle.properties'] = b'minecraft_version=26.1\n'
        files['c' * 40, 'gradle.properties'] = b'minecraft_version=26.3\n'
        return files, {'b': '26.1', 'c': '26.3'}, pins

    def test_official_targets_select_distinct_exact_pins(self):
        files, targets, pins = self.versioned_fixture()
        read = lambda commit, path: files[commit, path]
        result = sync.verify(self.groups, self.groups, read, official_targets=targets)
        self.assertEqual(result['adapters'], pins)
        # A different approved target's bytes must still fail on this target.
        files['c' * 40, sync.ADAPTER] = files[self.b, sync.ADAPTER]
        with self.assertRaisesRegex(ValueError, 'official:26.3 adapter fixture differs'):
            sync.verify(self.groups, self.groups, read, official_targets=targets)

    def test_missing_or_incorrect_version_binding_is_rejected(self):
        files, targets, _ = self.versioned_fixture()
        read = lambda commit, path: files[commit, path]
        with self.assertRaisesRegex(ValueError, 'adapter pin keys do not match'):
            sync.verify(self.groups, self.groups, read)
        with self.assertRaisesRegex(ValueError, 'targets do not match'):
            sync.verify(self.groups, self.groups, read, official_targets={'b': '26.1'})
        targets['c'] = '26.2'
        with self.assertRaisesRegex(ValueError, 'target differs from selected source'):
            sync.verify(self.groups, self.groups, read, official_targets=targets)
        files['c' * 40, 'gradle.properties'] = b'minecraft_version=26.2\n'
        with self.assertRaisesRegex(ValueError, 'adapter pin keys do not match'):
            sync.verify(self.groups, self.groups, read, official_targets=targets)

    def test_single_branch_cannot_change_its_fixture_and_pin(self):
        files, targets, pins = self.versioned_fixture()
        raw = b'unreviewed official adapter\n'
        files['c' * 40, sync.ADAPTER] = raw
        pins['official:26.3'] = hashlib.sha256(raw).hexdigest()
        files['c' * 40, sync.MANIFEST] = f'ADAPTERS = {pins!r}\n'.encode()
        with self.assertRaisesRegex(ValueError, 'shared file differs.*test_shared_verifier_sync'):
            sync.verify(self.groups, self.groups, lambda commit, path: files[commit, path], official_targets=targets)

    def test_manifest_pins_are_literal_and_unique(self):
        pin = 'a' * 64
        for source in (f'ADAPTERS = {{"official": {pin!r}, "official": {pin!r}}}',
                       'ADAPTERS = load_pins()', 'ADAPTERS = {}\nADAPTERS = {}'):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, 'adapter pin'):
                sync.adapter_pins(source.encode())


if __name__ == '__main__':
    unittest.main()
