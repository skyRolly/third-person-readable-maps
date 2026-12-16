"""Ordinary event/source identity tests, without building or running the game."""
from copy import deepcopy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import re
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / 'scripts/run_maintenance_validation.py'
SPEC = importlib.util.spec_from_file_location('maintenance_validation', PATH)
maintenance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(maintenance)


class MaintenanceSourceContextTests(unittest.TestCase):
    def test_cli_preserves_argparse_exit_codes(self):
        command = [sys.executable, str(PATH)]
        help_result = subprocess.run([*command, '--help'], capture_output=True, text=True)
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        invalid = subprocess.run([*command, 'invalid-mode'], capture_output=True, text=True)
        self.assertEqual(invalid.returncode, 2, invalid.stderr)

    def test_source_inventory_verifier_matches_its_maintained_pin(self):
        verifier = PATH.parent / 'verify_dependency_snapshot_source.py'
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
            (jars / 'a-mc26.3.jar').write_bytes(b'first')
            (jars / 'b.jar').write_bytes(b'second')
            state = {'source_mode': 'pr-merge', 'pull_request_number': 94, 'api_phase_complete': True}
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
            self.assertEqual([item['name'] for item in state['built_jars']], ['a-mc26.3.jar'])
            evidence = root / 'success'
            evidence.mkdir()
            maintenance.retain_verified_jars(source, evidence, state, selected, verified_digest)
            self.assertIs(state['api_phase_complete'], True)
            self.assertEqual([item['name'] for item in state['built_jars']], ['a-mc26.3.jar'])
            self.assertEqual([item['name'] for item in state['diagnostic_jars']], ['b.jar'])
            self.assertEqual((evidence / 'built-jars' / selected.name).read_bytes(), b'first')
            self.assertEqual((evidence / 'diagnostic-jars/b.jar').read_bytes(), b'second')

    def test_product_selection_binds_all_supported_event_modes(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            jars = source / 'build/libs'
            jars.mkdir(parents=True)
            selected = jars / 'product-mc26.3.jar'
            selected.write_bytes(b'product')
            for state in ({'source_mode': 'pr-merge', 'pull_request_number': 94},
                          {'source_mode': 'push-head', 'source_ref': 'refs/heads/mc/26.3'},
                          {'source_mode': 'isolated-pilot'}):
                self.assertEqual(maintenance.select_product_jar(source, state), selected)
            with self.assertRaisesRegex(ValueError, 'does not identify'):
                maintenance.select_product_jar(source, {'source_mode': 'push-head',
                                                        'source_ref': 'refs/heads/unreviewed'})
            (jars / 'other-mc26.3.jar').touch()
            with self.assertRaisesRegex(ValueError, 'exactly one candidate'):
                maintenance.select_product_jar(source, {'source_mode': 'pr-merge',
                                                        'pull_request_number': 94})

    def test_changed_verified_product_never_completes_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary).resolve() / 'source'
            private = source / '.local-validation/work' / ('a' * 32) / 'build/libs'
            private.mkdir(parents=True)
            selected = private / 'product-mc26.3.jar'
            selected.write_bytes(b'first')
            verified_digest = maintenance.digest(selected)
            selected.write_bytes(b'changed')
            evidence = Path(temporary) / 'evidence'
            evidence.mkdir()
            state = {}
            with self.assertRaisesRegex(ValueError, 'changed after API validation'):
                maintenance.retain_verified_jars(source, evidence, state, selected, verified_digest)
            self.assertIs(state['api_phase_complete'], False)

    def test_private_selector_and_retention_use_one_owned_workspace(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary).resolve() / 'source'
            scripts = source / 'scripts'
            scripts.mkdir(parents=True)
            workspace = source / '.local-validation/work' / ('a' * 32)
            jar = workspace / 'build/libs/product-mc26.3.jar'
            jar.parent.mkdir(parents=True)
            jar.write_bytes(b'private product')
            (jar.parent / 'diagnostic.jar').write_bytes(b'diagnostic')
            public = source / 'build/libs/product-mc26.3.jar'
            public.parent.mkdir(parents=True)
            public.write_bytes(b'unrelated public output')
            selector = scripts / 'select_private_candidate.py'
            def write_result(value):
                selector.write_text('import json\nprint(json.dumps(' + repr(value) + '))\n', encoding='ascii')
            environment = {name: os.environ[name] for name in ('SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'PATH')
                           if name in os.environ}
            write_result({'workspace': str(workspace), 'jar': str(jar)})
            self.assertEqual(maintenance.select_ordinary_candidate(source, environment), jar)
            state = {'source_mode': 'pr-merge', 'pull_request_number': 94}
            self.assertEqual(maintenance.select_product_jar(source, state, jar), jar)
            evidence = Path(temporary) / 'evidence'
            evidence.mkdir()
            maintenance.retain_verified_jars(source, evidence, state, jar, maintenance.digest(jar))
            self.assertEqual((evidence / 'built-jars' / jar.name).read_bytes(), b'private product')
            self.assertEqual((evidence / 'diagnostic-jars/diagnostic.jar').read_bytes(), b'diagnostic')
            self.assertEqual(public.read_bytes(), b'unrelated public output')
            self.assertTrue(state['api_phase_complete'])
            for value in ({'workspace': str(source), 'jar': str(jar)},
                          {'workspace': str(workspace), 'jar': str(source / 'outside.jar')}):
                write_result(value)
                with self.assertRaisesRegex(ValueError, 'selection path differs'):
                    maintenance.select_ordinary_candidate(source, environment)

    def push(self):
        environment = {'GITHUB_REPOSITORY': maintenance.REPOSITORY,
                       'GITHUB_EVENT_NAME': 'push', 'GITHUB_REF': 'refs/heads/mc/26.3',
                       'GITHUB_SHA': 'a' * 40}
        event = {'repository': {'full_name': maintenance.REPOSITORY}, 'after': 'a' * 40,
                 'ref': 'refs/heads/mc/26.3', 'deleted': False}
        return event, environment

    def pull(self):
        event, environment = self.push()
        environment.update(GITHUB_EVENT_NAME='pull_request', GITHUB_REF='refs/pull/94/merge')
        event = {'repository': event['repository'], 'number': 94, 'pull_request': {
            'number': 94,
            'base': {'repo': {'full_name': maintenance.REPOSITORY},
                     'ref': 'mc/26.3', 'sha': 'b' * 40},
            'head': {'repo': {'full_name': maintenance.REPOSITORY},
                     'ref': 'fix/maintenance-26.3-verifier-safety', 'sha': 'c' * 40}}}
        return event, environment

    def test_push_uses_the_actual_event_commit(self):
        event, environment = self.push()
        expected = maintenance.event_identity(event, environment)
        self.assertEqual(expected['source_commit'], environment['GITHUB_SHA'])
        self.assertEqual(expected['source_mode'], 'push-head')
        maintenance.bind_source(expected, {'source_commit': 'a' * 40, 'source_parents': ['b' * 40]})
        with self.assertRaises(ValueError):
            maintenance.bind_source(expected, {'source_commit': 'd' * 40, 'source_parents': ['b' * 40]})

    def test_push_mismatched_event_deleted_source_and_other_branch_are_refused(self):
        changes = [
            lambda event, env: event.update(after='d' * 40),
            lambda event, env: event.update(deleted=True),
            lambda event, env: (event.update(ref='refs/heads/unreviewed'),
                                env.update(GITHUB_REF='refs/heads/unreviewed')),
            lambda event, env: env.update(GITHUB_SHA='0' * 40),
            lambda event, env: env.update(GITHUB_EVENT_NAME='workflow_dispatch')]
        for change in changes:
            with self.subTest(change=change):
                event, environment = self.push()
                change(event, environment)
                with self.assertRaises(ValueError):
                    maintenance.event_identity(event, environment)

    def test_pull_request_records_real_merge_and_ordered_head_base(self):
        event, environment = self.pull()
        expected = maintenance.event_identity(event, environment)
        self.assertEqual(expected['source_mode'], 'pr-merge')
        self.assertEqual(expected['source_commit'], 'a' * 40)
        self.assertEqual(expected['expected_parents'], ['b' * 40, 'c' * 40])
        maintenance.bind_source(expected, {'source_commit': 'a' * 40,
                                            'source_parents': ['b' * 40, 'c' * 40]})

    def test_named_report_followup_is_allowed_only_as_a_scoped_pull_request(self):
        event, environment = self.pull()
        event['number'] = event['pull_request']['number'] = 104
        environment['GITHUB_REF'] = 'refs/pull/104/merge'
        event['pull_request']['head']['ref'] = 'codex/maintenance-26.3-reports-20261215'
        expected = maintenance.event_identity(event, environment)
        self.assertEqual(expected['pull_request_number'], 104)
        self.assertEqual(expected['expected_parents'], ['b' * 40, 'c' * 40])
        maintenance.bind_source(expected, {'source_commit': 'a' * 40,
                                            'source_parents': ['b' * 40, 'c' * 40]})
        with self.assertRaises(ValueError):
            maintenance.bind_source(expected, {'source_commit': 'a' * 40,
                                                'source_parents': ['c' * 40, 'b' * 40]})
        for kind in ('fork', 'base', 'different-head'):
            altered = deepcopy(event)
            if kind == 'fork':
                altered['pull_request']['head']['repo']['full_name'] = 'other/repository'
            elif kind == 'base':
                altered['pull_request']['base']['ref'] = 'main'
            else:
                altered['pull_request']['head']['ref'] += '-other'
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                maintenance.event_identity(altered, environment)
        event, environment = self.push()
        event['ref'] = environment['GITHUB_REF'] = 'refs/heads/codex/maintenance-26.3-reports-20261215'
        with self.assertRaises(ValueError):
            maintenance.event_identity(event, environment)

    def test_workflow_guard_matches_scoped_maintenance_pr_sources(self):
        workflow = (PATH.parents[1] / '.github/workflows/maintenance-validation.yml').read_text(
            encoding='utf-8')
        match = re.search(r'(?m)^    if: >-\n((?:      [^\n]+\n)+)', workflow)
        self.assertIsNotNone(match, 'maintenance validation must have a scoped job guard')
        guard = ' '.join(line.strip() for line in match.group(1).splitlines())
        self.assertEqual(
            guard,
            "github.event_name == 'push' || "
            "(github.event.pull_request.head.repo.full_name == github.repository && "
            "(github.event.pull_request.head.ref == 'fix/maintenance-26.3-verifier-safety' || "
            "github.event.pull_request.head.ref == 'codex/maintenance-26.3-reports-20261215'))")

    def test_pull_request_cannot_substitute_head_or_reverse_merge_parents(self):
        event, environment = self.pull()
        expected = maintenance.event_identity(event, environment)
        for actual in [
            {'source_commit': 'c' * 40, 'source_parents': ['b' * 40]},
            {'source_commit': 'a' * 40, 'source_parents': ['c' * 40, 'b' * 40]},
            {'source_commit': 'a' * 40, 'source_parents': ['d' * 40, 'c' * 40]}]:
            with self.subTest(actual=actual), self.assertRaises(ValueError):
                maintenance.bind_source(expected, actual)

    def test_pull_request_scope_and_merge_ref_are_checked(self):
        changes = [
            lambda event, env: env.update(GITHUB_REF='refs/pull/94/head'),
            lambda event, env: event.update(number=95),
            lambda event, env: event['pull_request']['base'].update(ref='main'),
            lambda event, env: event['pull_request']['head'].update(ref='another-topic'),
            lambda event, env: event['pull_request']['head']['repo'].update(full_name='another/repository')]
        for change in changes:
            with self.subTest(change=change):
                event, environment = self.pull()
                change(event, environment)
                with self.assertRaises(ValueError):
                    maintenance.event_identity(event, environment)

    def test_isolated_component_keeps_actual_controller_and_component_separate(self):
        event, environment = self.push()
        ref = 'refs/heads/verification/round29-pr94-maintenance'
        event['ref'] = ref
        environment['GITHUB_REF'] = ref
        expected = maintenance.event_identity(event, environment, ('d' * 40, 'e' * 40))
        self.assertEqual(expected['controller_commit'], 'a' * 40)
        self.assertEqual(expected['controller_ref'], ref)
        self.assertEqual(expected['source_commit'], 'd' * 40)
        self.assertIsNone(expected['source_ref'])
        self.assertEqual(expected['source_mode'], 'isolated-pilot')
        maintenance.bind_source(expected, {'source_commit': 'd' * 40,
                                            'source_tree': 'e' * 40, 'source_parents': ['c' * 40]})
        with self.assertRaises(ValueError):
            maintenance.bind_source(expected, {'source_commit': 'd' * 40,
                                                'source_tree': 'f' * 40, 'source_parents': ['c' * 40]})

    def test_isolated_mode_cannot_relax_a_product_event_or_wrong_controller(self):
        event, environment = self.push()
        with self.assertRaises(ValueError):
            maintenance.event_identity(event, environment, ('d' * 40, 'e' * 40))
        ref = 'refs/heads/verification/round29-pr94-maintenance'
        event['ref'] = ref
        environment['GITHUB_REF'] = ref
        event['after'] = 'f' * 40
        with self.assertRaises(ValueError):
            maintenance.event_identity(event, environment, ('d' * 40, 'e' * 40))


if __name__ == '__main__':
    unittest.main()
