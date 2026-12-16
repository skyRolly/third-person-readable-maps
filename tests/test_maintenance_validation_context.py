"""Validate staged maintenance event bindings without running product code."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

maintenance = load('staged_maintenance', ROOT / 'scripts/run_maintenance_validation.py')
generator = load('staged_generator', ROOT / 'scripts/generate_dependency_snapshot.py')

class StagedEventBindings(unittest.TestCase):
    def test_cli_preserves_argparse_exit_codes(self):
        command = [sys.executable, str(ROOT / 'scripts/run_maintenance_validation.py')]
        help_result = subprocess.run([*command, '--help'], capture_output=True, text=True)
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        invalid = subprocess.run([*command, 'invalid-mode'], capture_output=True, text=True)
        self.assertEqual(invalid.returncode, 2, invalid.stderr)

    def test_source_inventory_verifier_matches_its_maintained_pin(self):
        verifier = ROOT / 'scripts/verify_dependency_snapshot_source.py'
        self.assertEqual(hashlib.sha256(verifier.read_bytes()).hexdigest(),
                         maintenance.SOURCE_VERIFIER_SHA256)

    def test_artifact_and_gate_regressions_are_required(self):
        expected = {
            'test_windows_process_owner.WindowsAcquisitionAndGateContracts.'
            'test_gate_decodes_framed_arguments_and_preserves_unsigned_exit_bits',
            'test_local_build_integrity.LocalBuildIntegrityTests.'
            'test_validation_promotion_refuses_changed_required_reports_after_bundle_commit',
            'test_local_build_integrity.LocalBuildIntegrityTests.'
            'test_optional_promotion_certificate_requires_the_receipt_bound_positive_reports',
        }
        self.assertTrue(expected.issubset(maintenance.COMMON))

    def test_debug_exit_continuation_control_is_required(self):
        self.assertIn('test_windows_process_owner.WindowsOwnershipContracts.'
                      'test_root_exit_deadline_is_checked_before_completion', maintenance.COMMON)

    def test_native_windows_wildcard_control_is_required(self):
        self.assertIn('test_windows_process_owner.NativeWindowsOwnership.'
                      'test_java_gate_keeps_wildcard_literal_when_a_file_matches', maintenance.WINDOWS)
        self.assertIn('test_windows_process_owner.NativeWindowsOwnership.'
                      'test_native_command_creation_failure_is_not_worker_exit_one', maintenance.WINDOWS)
        self.assertIn('test_windows_preflight.WindowsPreflightTests.'
                      'test_ordinary_and_candidate_batch_build_in_private_workspaces_with_prior_output',
                      maintenance.WINDOWS)
        self.assertIn('test_windows_preflight.WindowsPreflightTests.'
                      'test_locked_previous_output_does_not_block_private_ordinary_build', maintenance.WINDOWS)
        self.assertIn('test_private_ordinary_build.PrivateOrdinaryBuildTests.'
                      'test_default_build_preserves_existing_and_new_public_output', maintenance.COMMON)

    def test_api_child_success_does_not_substitute_for_complete_jar_evidence(self):
        commands = [{'name': label, 'exit': 0} for label in
                    ('maintenance-context-tests', 'selected-regressions', 'ordinary-build', 'supported-apis')]
        self.assertFalse(maintenance.ordinary_validation_passed({'commands': commands}))
        self.assertFalse(maintenance.ordinary_validation_passed({'commands': commands, 'api_phase_complete': False}))
        self.assertTrue(maintenance.ordinary_validation_passed({'commands': commands, 'api_phase_complete': True}))

    def test_jar_phase_completes_only_after_every_copy_matches(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'source'
            jars = source / 'build/libs'
            jars.mkdir(parents=True)
            (jars / 'a-mc1.21.11.jar').write_bytes(b'first')
            (jars / 'b.jar').write_bytes(b'second')
            state = {'source_mode': 'pr-merge', 'pull_request_number': 92, 'api_phase_complete': True}
            selected = maintenance.select_product_jar(source, state)
            verified_digest = maintenance.digest(selected)
            evidence = root / 'failure'
            evidence.mkdir()
            copyfile = maintenance.shutil.copyfile
            def changed_second(original, target):
                copyfile(original, target)
                if original.name == 'b.jar':
                    target.write_bytes(b'changed')
            with patch.object(maintenance.shutil, 'copyfile', side_effect=changed_second):
                with self.assertRaisesRegex(ValueError, 'copied JAR differs'):
                    maintenance.retain_verified_jars(source, evidence, state, selected, verified_digest)
            self.assertIs(state['api_phase_complete'], False)
            self.assertEqual([item['name'] for item in state['built_jars']], ['a-mc1.21.11.jar'])
            evidence = root / 'success'
            evidence.mkdir()
            maintenance.retain_verified_jars(source, evidence, state, selected, verified_digest)
            self.assertIs(state['api_phase_complete'], True)
            self.assertEqual([item['name'] for item in state['built_jars']], ['a-mc1.21.11.jar'])
            self.assertEqual([item['name'] for item in state['diagnostic_jars']], ['b.jar'])
            self.assertEqual((evidence / 'built-jars' / selected.name).read_bytes(), b'first')
            self.assertEqual((evidence / 'diagnostic-jars' / 'b.jar').read_bytes(), b'second')

    def test_product_jar_selection_is_bound_to_each_maintenance_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            jars = source / 'build/libs'
            jars.mkdir(parents=True)
            for number, name in ((92, 'product-mc1.21.11.jar'), (93, 'product-mc26.1-26.2.jar')):
                (jars / name).write_bytes(name.encode('ascii'))
                for state in ({'source_mode': 'pr-merge', 'pull_request_number': number},
                              {'source_mode': 'push-head', 'source_ref': 'refs/heads/' +
                               maintenance.MAINTENANCE_TARGETS[number][1]}):
                    self.assertEqual(maintenance.select_product_jar(source, state).name, name)
            (jars / 'other-mc1.21.11.jar').touch()
            with self.assertRaisesRegex(ValueError, 'exactly one candidate'):
                maintenance.select_product_jar(source, {'source_mode': 'pr-merge', 'pull_request_number': 92})

    def test_changed_verified_product_never_completes_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / 'source'
            jars = source / 'build/libs'
            jars.mkdir(parents=True)
            selected = jars / 'product-mc1.21.11.jar'
            selected.write_bytes(b'first')
            digest = maintenance.digest(selected)
            selected.write_bytes(b'changed')
            evidence = Path(temp) / 'evidence'
            evidence.mkdir()
            state = {}
            with self.assertRaisesRegex(ValueError, 'changed after API validation'):
                maintenance.retain_verified_jars(source, evidence, state, selected, digest)
            self.assertIs(state['api_phase_complete'], False)

    def test_windows_private_product_selection_and_diagnostics_share_one_workspace(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary).resolve() / 'source'
            private = source / '.local-validation/work' / ('a' * 32) / 'build/libs'
            private.mkdir(parents=True)
            selected = private / 'product-mc1.21.11.jar'
            selected.write_bytes(b'private product')
            (private / 'diagnostic.jar').write_bytes(b'diagnostic')
            public = source / 'build/libs/product-mc1.21.11.jar'
            public.parent.mkdir(parents=True)
            public.write_bytes(b'unrelated public output')
            state = {'source_mode': 'pr-merge', 'pull_request_number': 92}
            self.assertEqual(maintenance.select_product_jar(source, state, selected), selected)
            evidence = Path(temporary) / 'evidence'
            evidence.mkdir()
            maintenance.retain_verified_jars(source, evidence, state, selected, maintenance.digest(selected))
            self.assertEqual((evidence / 'built-jars' / selected.name).read_bytes(), b'private product')
            self.assertEqual((evidence / 'diagnostic-jars/diagnostic.jar').read_bytes(), b'diagnostic')
            self.assertEqual(public.read_bytes(), b'unrelated public output')
            self.assertEqual(len(state['built_jars']), 1)
            self.assertTrue(state['api_phase_complete'])

    def test_windows_selector_rejects_paths_outside_the_owned_workspace(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary).resolve() / 'source'
            scripts = source / 'scripts'
            scripts.mkdir(parents=True)
            workspace = source / '.local-validation/work' / ('a' * 32)
            jar = workspace / 'build/libs/product-mc1.21.11.jar'
            jar.parent.mkdir(parents=True)
            jar.write_bytes(b'candidate')
            selector = scripts / 'select_private_candidate.py'
            def write_result(value):
                selector.write_text('import json\nprint(json.dumps(' + repr(value) + '))\n', encoding='ascii')
            environment = {name: os.environ[name] for name in ('SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'PATH')
                           if name in os.environ}
            write_result({'workspace': str(workspace), 'jar': str(jar)})
            self.assertEqual(maintenance.select_ordinary_candidate(source, environment), jar)
            for value in ({'workspace': str(source), 'jar': str(jar)},
                          {'workspace': str(workspace), 'jar': str(source / 'outside.jar')}):
                with self.subTest(value=value):
                    write_result(value)
                    with self.assertRaisesRegex(ValueError, 'selection path differs'):
                        maintenance.select_ordinary_candidate(source, environment)

    def test_unreviewed_push_ref_is_refused_even_when_event_matches(self):
        ref = 'refs/heads/unreviewed'
        event = {'repository': {'full_name': maintenance.REPOSITORY}, 'after': 'a' * 40,
                 'ref': ref, 'deleted': False}
        env = {'GITHUB_REPOSITORY': maintenance.REPOSITORY, 'GITHUB_EVENT_NAME': 'push',
               'GITHUB_REF': ref, 'GITHUB_SHA': 'a' * 40}
        with self.assertRaises(ValueError):
            maintenance.event_identity(event, env)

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
