"""Validate staged maintenance event bindings without running product code."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

maintenance = load('staged_maintenance', ROOT / 'scripts/run_maintenance_validation.py')
generator = load('staged_generator', ROOT / 'scripts/generate_dependency_snapshot.py')

class StagedEventBindings(unittest.TestCase):
    def pull(self, number):
        target, branch = maintenance.MAINTENANCE_TARGETS[number]
        event = {'repository': {'full_name': maintenance.REPOSITORY}, 'number': number,
                 'pull_request': {'number': number,
                    'base': {'repo': {'full_name': maintenance.REPOSITORY}, 'ref': target, 'sha': 'b' * 40},
                    'head': {'repo': {'full_name': maintenance.REPOSITORY}, 'ref': branch, 'sha': 'c' * 40}}}
        env = {'GITHUB_REPOSITORY': maintenance.REPOSITORY, 'GITHUB_EVENT_NAME': 'pull_request',
               'GITHUB_REF': f'refs/pull/{number}/merge', 'GITHUB_SHA': 'a' * 40}
        return event, env

    def test_each_expected_pull_binds_actual_ordered_parents(self):
        for number in (92, 93):
            with self.subTest(pr=number):
                event, env = self.pull(number)
                record = maintenance.event_identity(event, env)
                self.assertEqual(record['expected_parents'], ['b' * 40, 'c' * 40])
                maintenance.bind_source(record, {'source_commit': 'a' * 40, 'source_parents': ['b' * 40, 'c' * 40]})
                with self.assertRaises(ValueError):
                    maintenance.bind_source(record, {'source_commit': 'a' * 40, 'source_parents': ['c' * 40, 'b' * 40]})

    def test_cross_group_head_and_foreign_pr_are_refused(self):
        event, env = self.pull(92)
        event['pull_request']['head']['ref'] = maintenance.MAINTENANCE_TARGETS[93][1]
        with self.assertRaises(ValueError): maintenance.event_identity(event, env)
        event, env = self.pull(92)
        event['number'] = event['pull_request']['number'] = 94
        env['GITHUB_REF'] = 'refs/pull/94/merge'
        with self.assertRaises(ValueError): maintenance.event_identity(event, env)

    def test_pull_requires_merge_ref_and_same_repository(self):
        event, env = self.pull(93); env['GITHUB_REF'] = 'refs/pull/93/head'
        with self.assertRaises(ValueError): maintenance.event_identity(event, env)
        event, env = self.pull(93); event['pull_request']['head']['repo']['full_name'] = 'other/repository'
        with self.assertRaises(ValueError): maintenance.event_identity(event, env)

    def test_each_push_binds_actual_event_and_deleted_push_is_refused(self):
        for branch in maintenance.BRANCHES:
            with self.subTest(branch=branch):
                ref = 'refs/heads/' + branch
                env = {'GITHUB_REPOSITORY': maintenance.REPOSITORY, 'GITHUB_EVENT_NAME': 'push', 'GITHUB_REF': ref, 'GITHUB_SHA': 'a' * 40}
                event = {'repository': {'full_name': maintenance.REPOSITORY}, 'after': 'a' * 40, 'ref': ref, 'deleted': False}
                self.assertEqual(maintenance.event_identity(event, env)['source_commit'], 'a' * 40)
                event['deleted'] = True
                with self.assertRaises(ValueError): maintenance.event_identity(event, env)

    def test_isolated_pilot_is_not_admitted(self):
        event, env = self.pull(92)
        with self.assertRaisesRegex(ValueError, 'isolated pilot mode'):
            maintenance.event_identity(event, env, ('d' * 40, 'e' * 40))

    def test_generator_admits_only_exact_push_branches_and_workflow_sha(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'event.json'
            for ref in generator.PRODUCT_REFS:
                with self.subTest(ref=ref):
                    path.write_text(json.dumps({'repository': {'full_name': generator.REPOSITORY}, 'after': 'a' * 40, 'ref': ref}), encoding='ascii')
                    env = {'GITHUB_REPOSITORY': generator.REPOSITORY, 'GITHUB_EVENT_NAME': 'push', 'GITHUB_REF': ref,
                           'GITHUB_SHA': 'a' * 40, 'GITHUB_WORKFLOW_SHA': 'a' * 40, 'GITHUB_EVENT_PATH': str(path),
                           'GITHUB_RUN_ID': '42', 'GITHUB_RUN_ATTEMPT': '1'}
                    self.assertEqual(generator.context('product-push', env)['source_ref'], ref)
                    env['GITHUB_WORKFLOW_SHA'] = 'b' * 40
                    with self.assertRaises(ValueError): generator.context('product-push', env)
                    env['GITHUB_WORKFLOW_SHA'] = 'a' * 40
                    with self.assertRaises(ValueError): generator.context('isolated-pilot', env)

    def test_generator_rejects_a_foreign_branch(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'event.json'; ref = 'refs/heads/unreviewed'
            path.write_text(json.dumps({'repository': {'full_name': generator.REPOSITORY}, 'after': 'a' * 40, 'ref': ref}), encoding='ascii')
            env = {'GITHUB_REPOSITORY': generator.REPOSITORY, 'GITHUB_EVENT_NAME': 'push', 'GITHUB_REF': ref,
                   'GITHUB_SHA': 'a' * 40, 'GITHUB_WORKFLOW_SHA': 'a' * 40, 'GITHUB_EVENT_PATH': str(path),
                   'GITHUB_RUN_ID': '42', 'GITHUB_RUN_ATTEMPT': '1'}
            with self.assertRaises(ValueError): generator.context('product-push', env)

if __name__ == '__main__': unittest.main()
