"""Actual Git checkout controls for dependency generation source identity."""
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('dependency_source',
    ROOT / 'scripts/verify_dependency_snapshot_source.py')
source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(source)


class DependencySourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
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
        self.event = {'number': 13, 'pull_request': {'number': 13,
            'head': {'sha': self.head},
            'base': {'repo': {'full_name': source.REPOSITORY}}}}
        self.env.update(GITHUB_EVENT_NAME='pull_request', GITHUB_REPOSITORY=source.REPOSITORY,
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
            event = {'after': self.head, 'ref': env['GITHUB_REF']}
            self.assertEqual((self.head, env['GITHUB_REF']), source.expected_source(event, env))
        env['GITHUB_EVENT_NAME'] = 'push'
        with self.assertRaisesRegex(ValueError, 'push event source'):
            source.expected_source({'after': 'f' * 40, 'ref': env['GITHUB_REF']}, env)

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
        env = {**self.env, 'GIT_CONFIG_COUNT': '1',
               'GIT_CONFIG_KEY_0': 'invalid-key-without-section', 'GIT_CONFIG_VALUE_0': 'synthetic'}
        # Establish that real Git rejects the inherited configuration. A
        # control using core.bare would leave rev-parse HEAD unchanged.
        forwarded = subprocess.run(['git', '-C', str(self.root), 'rev-parse', 'HEAD'],
                                   env=env, capture_output=True)
        self.assertNotEqual(forwarded.returncode, 0)
        self.assertEqual(self.head, source.actual_head(self.root, env))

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
