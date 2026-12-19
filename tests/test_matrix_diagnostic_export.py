"""Exercise the workflow-owned legacy diagnostic reader against real files/Git."""
import copy
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_dependency_snapshot_source import positive_export_temporary_directory


ROOT = Path(__file__).resolve().parents[1]
IDENTITY = 'a' * 32


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=True).encode('ascii')).hexdigest()


class LegacyMatrixDiagnosticExportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = positive_export_temporary_directory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.project, self.tooling, self.exports = (self.root / name for name in ('project', 'tooling', 'exports'))
        for directory in (self.project, self.tooling, self.exports):
            directory.mkdir()
        for name in ('export_retained_matrix_diagnostics.py', 'verify_dependency_snapshot_source.py'):
            shutil.copyfile(ROOT / 'scripts' / name, self.tooling / name)
        self.script = self.tooling / 'export_retained_matrix_diagnostics.py'
        self.verifier = self.tooling / 'verify_dependency_snapshot_source.py'
        (self.project / 'scripts').mkdir()
        (self.project / 'scripts/local_build.py').write_bytes(
            b'from pathlib import Path\n'
            b'(Path(__file__).resolve().parents[1] / "checkout-helper-ran").touch()\n'
            b'raise SystemExit(91)\n')
        (self.project / 'input.txt').write_bytes(b'exact fixture source\n')
        self.git_environment = {key: value for key, value in os.environ.items()
                                if not key.upper().startswith(('GIT_', 'GITHUB_'))}
        self.git_environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                                    GIT_TERMINAL_PROMPT='0', GIT_NO_LAZY_FETCH='1')
        configured_git = os.environ.get('LOCAL_VALIDATION_GIT')
        selected_git = configured_git if configured_git is not None else shutil.which('git')
        if not selected_git or not Path(selected_git).is_absolute() or not Path(selected_git).is_file():
            raise RuntimeError('diagnostic fixtures require an absolute installed Git executable')
        self.git_executable = str(Path(selected_git).resolve(strict=True))
        self.git('init', '--quiet', '--initial-branch=main')
        self.git('add', '.')
        self.git('-c', 'user.name=Diagnostic Control', '-c', 'user.email=diagnostic@example.invalid',
                 'commit', '--quiet', '--no-gpg-sign', '-m', 'Record diagnostic source fixture')
        source = self.git('rev-parse', 'HEAD').strip()
        self.event, self.output, self.manifest = (self.tooling / name for name in ('event.json', 'output', 'source-manifest.json'))
        self.event.write_text(json.dumps({'repository': {'full_name': 'control/diagnostics'},
                                         'after': source, 'ref': 'refs/heads/main'}), encoding='ascii')
        self.output.write_bytes(b'')
        self.environment = dict(self.git_environment)
        self.environment.update(GITHUB_REPOSITORY='control/diagnostics', GITHUB_EVENT_NAME='push',
                                GITHUB_REF='refs/heads/main', GITHUB_SHA=source,
                                GITHUB_EVENT_PATH=str(self.event), GITHUB_OUTPUT=str(self.output),
                                LOCAL_VALIDATION_GIT=self.git_executable)
        baseline = subprocess.run([sys.executable, '-I', str(self.verifier), '--project-root', str(self.project),
                                   '--write-source-manifest', str(self.manifest)], env=self.environment,
                                  capture_output=True, text=True, timeout=20)
        self.assertEqual(baseline.returncode, 0, baseline.stdout + baseline.stderr)
        entries = json.loads(self.manifest.read_text())['files']
        self.source_identity = {
            'files_sha256': {entry['path']: entry['checkout_sha256'] for entry in entries},
            'executable': {entry['path']: entry['checkout_executable'] for entry in entries}}
        self.source_identity['manifest_sha256'] = digest({'files': self.source_identity['files_sha256'],
                                                        'executable': self.source_identity['executable']})
        self.state = self.project / '.local-validation'
        self.recovery = self.state / 'recovery' / IDENTITY
        self.data = self.recovery / 'mixin-matrix/diagnostics-control.json'
        self.data.parent.mkdir(parents=True)
        (self.state / 'checkout.lock').write_bytes(b'0')
        self.payload = json.dumps({'schema': 1, 'messages': [
            {'stream': 'stderr', 'message': 'retained delivery failure from a legacy helper'}]},
            sort_keys=True).encode('ascii')
        self.data.write_bytes(self.payload)
        self.attempt = {'schema': 2, 'id': IDENTITY, 'status': 'failed', 'validate': True,
                        'started_at_utc': '2026-12-07T00:00:00Z', 'finished_at_utc': '2026-12-07T00:01:00Z',
                        'source_snapshot': '.local-validation/work/' + IDENTITY,
                        'source_manifest_sha256': self.source_identity['manifest_sha256'],
                        'gradle_arguments': [], 'retained_matrix_diagnostics': [
                            {'path': self.data.relative_to(self.project).as_posix(),
                             'sha256': hashlib.sha256(self.payload).hexdigest()}]}
        self.write_records()

    def git(self, *arguments):
        return subprocess.run([self.git_executable, '-C', str(self.project), *arguments], check=True,
                              env=self.git_environment, capture_output=True,
                              text=True, timeout=20).stdout

    def write_records(self, latest=None, recovered=None):
        self.output.write_bytes(b'')
        (self.state / 'latest-attempt.json').write_text(json.dumps(latest or self.attempt), encoding='ascii')
        (self.recovery / 'attempt.json').write_text(json.dumps(recovered or latest or self.attempt), encoding='ascii')

    def execute(self, *, timeout=30):
        return subprocess.run([sys.executable, '-I', str(self.script), '--project-root', str(self.project),
                               '--source-kind', 'head', '--source-manifest', str(self.manifest),
                               '--export-parent', str(self.exports)], env=self.environment,
                              capture_output=True, text=True, timeout=timeout)

    def assert_refused(self):
        result = self.execute()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.output.read_bytes(), b'')
        self.assertFalse((self.project / 'checkout-helper-ran').exists())
        return result

    def assert_exported(self, preserved=None, *, timeout=30):
        before = [(path, path.read_bytes()) for path in
                  (preserved if preserved is not None else
                   (self.state / 'latest-attempt.json', self.recovery / 'attempt.json', self.data))]
        result = self.execute(timeout=timeout)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = self.output.read_text(encoding='utf-8').splitlines()
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[0].startswith('matrix_diagnostics<<'))
        self.assertEqual(lines[-1], lines[0].split('<<', 1)[1])
        selected = Path(lines[1])
        self.assertEqual(selected.name, self.data.name)
        directory = selected.parent
        self.assertTrue(directory.is_relative_to(self.exports))
        self.assertEqual({path.name for path in directory.iterdir()},
                         {self.data.name, 'matrix-diagnostics-reference.json'})
        reference = Path(lines[2])
        self.assertEqual(reference, directory / 'matrix-diagnostics-reference.json')
        raw = reference.read_bytes()
        recorded = json.loads(raw)
        self.assertEqual(recorded['attempt_id'], self.attempt['id'])
        self.assertEqual(recorded['members'], [{'name': self.data.name, 'bytes': len(self.payload),
                                              'sha256': hashlib.sha256(self.payload).hexdigest()}])
        self.assertEqual(recorded['source']['local_source_manifest_sha256'], self.source_identity['manifest_sha256'])
        self.assertEqual(json.loads(result.stdout)['legacy_retained_diagnostics']['byte_reference'],
                         {'file': reference.name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
        self.assertEqual((directory / self.data.name).read_bytes(), self.payload)
        self.assertFalse((self.project / 'checkout-helper-ran').exists())
        for path, raw in before:
            self.assertEqual(path.read_bytes(), raw)

    def test_legacy_retained_inventory_exports_without_invoking_the_old_helper(self):
        self.assertNotIn('matrix_diagnostics_export', self.attempt)
        self.assert_exported()

    def test_checked_v1_retained_inventory_uses_workflow_owned_exact_file_selection(self):
        for capability in ('checked-v1', 'checked-v2'):
            with self.subTest(capability=capability):
                self.attempt['matrix_diagnostics_export'] = capability
                self.write_records()
                self.assert_exported()
        for capability in ('checked-v3', 'unknown', None, True):
            with self.subTest(capability=capability):
                self.attempt['matrix_diagnostics_export'] = capability
                self.write_records()
                self.assert_refused()

    def test_retained_inventory_obeys_recorded_and_present_inner_recovery_fences(self):
        # A settled immutable retained copy does not require its old workspace.
        self.assert_exported()
        for value in (True, 1, 'pending'):
            with self.subTest(recorded_fence=value):
                self.write_records(dict(self.attempt, matrix_recovery_pending=value))
                self.assert_refused()
        self.write_records()
        directory = self.project / self.attempt['source_snapshot'] / '.local-validation/mixin-matrix'
        directory.mkdir(parents=True)
        for name in ('active.json', 'observation-failed.json', 'observed.json.' + 'f' * 32 + '.tmp'):
            with self.subTest(marker=name):
                marker = directory / name
                marker.write_bytes(b'original unresolved inner evidence')
                self.assert_refused()
                self.assertEqual(marker.read_bytes(), b'original unresolved inner evidence')
                marker.unlink()
        self.assert_exported()

    def test_retained_inner_fence_is_rechecked_after_external_copy(self):
        exporter = self.exporter_module()
        export = exporter.export_entries
        marker = (self.project / self.attempt['source_snapshot'] /
                  '.local-validation/mixin-matrix/observation-failed.json')
        def add_fence(*args):
            result = export(*args)
            marker.parent.mkdir(parents=True)
            marker.write_bytes(b'late unresolved inner state')
            return result
        with patch.dict(os.environ, self.environment, clear=True), \
                patch.object(exporter, 'export_entries', side_effect=add_fence), \
                self.assertRaisesRegex(ValueError, 'matrix recovery'):
            exporter.main(['--project-root', str(self.project), '--source-kind', 'head',
                           '--source-manifest', str(self.manifest), '--export-parent', str(self.exports)])
        self.assertEqual(self.output.read_bytes(), b'')

    def test_witnessed_active_public_predecessor_requires_its_exact_cleanup_receipt(self):
        reference = {'completion_relative': 'recovery/' + IDENTITY + '/step-' + 'd' * 32 + '.json'}
        proof_path = self.state / reference['completion_relative']
        proof = {'schema': 1, 'status': 'stopped-and-reaped', 'supervisor_pid': 300,
                 'worker_pid': 301, 'worker_returncode': 17, 'completed_at_utc': '2026-12-07T00:01:00Z'}
        for status in ('running', 'cleanup-unresolved'):
            with self.subTest(status=status):
                latest = dict(self.attempt, status=status, active_step=reference,
                              matrix_diagnostics_export='checked-v2',
                              matrix_diagnostics_retention_pending=True, retained_matrix_diagnostics=[])
                latest.pop('finished_at_utc')
                if status == 'cleanup-unresolved':
                    latest['cleanup_pending'] = 'Exact cleanup receipt was not yet available.'
                recovered = dict(self.attempt, matrix_diagnostics_export='checked-v2',
                                 journal_update_pending=True, journal_predecessor_sha256=digest(latest))
                proof_path.write_text(json.dumps(proof), encoding='ascii')
                self.write_records(latest, recovered)
                self.assert_exported((self.state / 'latest-attempt.json', self.recovery / 'attempt.json',
                                      self.data, proof_path))
                for change in ({'journal_predecessor_sha256': 'f' * 64}, {'gradle_arguments': ['other']},
                               {'active_step': reference}, {'unrelated_owner_change': True}):
                    with self.subTest(change=change):
                        self.write_records(latest, dict(recovered, **change))
                        self.assert_refused()
                self.write_records(latest, recovered)
                proof_path.unlink()
                self.assert_refused()

    def test_workspace_fallback_requires_exact_final_matrix_admission_and_cleanup(self):
        source, build_proof_path, proof, record = self.pending_workspace()
        terminal = {'schema': 1, 'kind': 'matrix-validation',
                    'completion_relative': 'recovery/' + IDENTITY + '/step-' + 'e' * 32 + '.json'}
        proof_path = self.state / terminal['completion_relative']
        record.update(status='failed', validate=True, matrix_diagnostics_export='checked-v2',
                      diagnostic_admitted_step=terminal, diagnostic_terminal_step=terminal)
        proof['worker_returncode'] = 23
        proof_path.write_text(json.dumps(proof), encoding='ascii')
        self.write_records(record)
        self.assert_exported((source, proof_path, self.state / 'latest-attempt.json', self.recovery / 'attempt.json'))
        for changed in (dict(terminal, kind='gradle-build'), dict(terminal, schema=True),
                        dict(terminal, completion_relative='recovery/' + IDENTITY + '/step-' + 'f' * 32 + '.json')):
            with self.subTest(terminal=changed):
                self.write_records(dict(record, diagnostic_terminal_step=changed))
                self.assert_refused()
        self.write_records(dict(record, diagnostic_admitted_step=dict(terminal, kind='later-validation')))
        self.assert_refused()
        for schema in (True, 1.0):
            with self.subTest(admitted_schema=schema):
                self.write_records(dict(record, diagnostic_admitted_step=dict(terminal, schema=schema)))
                self.assert_refused()
        self.write_records(record)
        proof_path.write_text(json.dumps(dict(proof, worker_pid=None, worker_returncode=None)), encoding='ascii')
        self.assert_refused()
        self.assertEqual(json.loads(build_proof_path.read_text())['worker_returncode'], 0)
        self.assertEqual(source.read_bytes(), self.payload)

    def test_late_matrix_cleanup_exports_without_repairing_either_journal(self):
        source, old_proof, proof, record = self.pending_workspace()
        admitted = {'schema': 1, 'kind': 'matrix-validation',
                    'completion_relative': 'recovery/' + IDENTITY + '/step-' + 'e' * 32 + '.json'}
        active = {'completion_relative': admitted['completion_relative']}
        record.pop('raw_output_transition')
        record.update(status='cleanup-unresolved', validate=True, matrix_diagnostics_export='checked-v2',
                      diagnostic_admitted_step=admitted, active_step=active,
                      cleanup_pending='Exact matrix cleanup has not yet been observed.')
        proof_path = self.state / admitted['completion_relative']
        proof = dict(proof, worker_returncode=23)
        proof_path.write_text(json.dumps(proof), encoding='ascii')
        self.write_records(record)
        preserved = (source, proof_path, old_proof, self.state / 'latest-attempt.json',
                     self.recovery / 'attempt.json')
        self.assert_exported(preserved)
        self.assertFalse(self.data.exists(), 'read-only export repaired the retained copy')
        self.assertEqual(json.loads((self.recovery / 'attempt.json').read_text())['status'],
                         'cleanup-unresolved')
        for changes in ({'diagnostic_admitted_step': dict(admitted, kind='later-validation')},
                        {'active_step': {'completion_relative': old_proof.relative_to(self.state).as_posix()}},
                        {'validate': False}, {'matrix_diagnostics_retention_pending': False},
                        {'diagnostic_terminal_step': admitted}, {'matrix_recovery_pending': True}):
            with self.subTest(changes=changes):
                self.write_records(dict(record, **changes))
                self.assert_refused()
        self.write_records(record, dict(record, cleanup_pending='Different owner state.'))
        self.assert_refused()
        self.write_records(record)
        marker = source.parent / 'active.json'
        marker.write_bytes(b'unresolved inner matrix state')
        self.assert_refused()
        marker.unlink()
        proof_path.write_text(json.dumps(dict(proof, worker_pid=None, worker_returncode=None)), encoding='ascii')
        self.assert_refused()
        proof_path.unlink()
        self.assert_refused()
        self.assertEqual(source.read_bytes(), self.payload)
        self.assertEqual(json.loads(old_proof.read_text())['worker_returncode'], 0)

    def test_running_public_and_witnessed_unresolved_final_matrix_can_settle(self):
        source, old_proof, proof, record = self.pending_workspace()
        admitted = {'schema': 1, 'kind': 'matrix-validation',
                    'completion_relative': 'recovery/' + IDENTITY + '/step-' + 'e' * 32 + '.json'}
        record.pop('raw_output_transition')
        public = dict(record, status='running', validate=True, matrix_diagnostics_export='checked-v2',
                      diagnostic_admitted_step=admitted,
                      active_step={'completion_relative': admitted['completion_relative']})
        recovered = dict(public, status='cleanup-unresolved',
                         cleanup_pending='Process cleanup is unproven; workspace and output retained.',
                         error='RuntimeError: local build did not complete',
                         journal_update_pending=True, journal_predecessor_sha256=digest(public))
        proof_path = self.state / admitted['completion_relative']
        proof_path.write_text(json.dumps(dict(proof, worker_returncode=23)), encoding='ascii')
        self.write_records(public, recovered)
        self.assert_exported((source, old_proof, proof_path, self.state / 'latest-attempt.json',
                              self.recovery / 'attempt.json'))
        for changes in ({'journal_predecessor_sha256': 'f' * 64},
                        {'active_step': {'completion_relative': old_proof.relative_to(self.state).as_posix()}},
                        {'unrelated_owner_change': True}, {'raw_output_move_pending': True},
                        {'pending_step_completion': True}):
            with self.subTest(changes=changes):
                self.write_records(public, dict(recovered, **changes))
                self.assert_refused()
        pending_public = dict(public, pending_step_completion=True)
        pending_recovered = dict(recovered, pending_step_completion=True,
                                 journal_predecessor_sha256=digest(pending_public))
        self.write_records(pending_public, pending_recovered)
        self.assert_refused()
        self.write_records(public, recovered)
        proof_path.unlink()
        self.assert_refused()
        exporter = self.exporter_module()
        for invalid_identity in ('(', 'a' * 33):
            with self.subTest(invalid_identity=invalid_identity):
                invalid = dict(public, id=invalid_identity)
                successor = dict(recovered, id=invalid_identity, journal_predecessor_sha256=digest(invalid))
                with self.assertRaisesRegex(ValueError, 'exact terminal owner record'):
                    exporter.owner_pair(invalid, successor)

    def test_real_bookkeeping_timeout_allows_only_exact_witnessed_public_predecessor(self):
        with patch.object(sys, 'path', [str(ROOT / 'scripts'), *sys.path]):
            import local_build
        source, old_proof, _, _ = self.pending_workspace()
        attempt = dict(self.attempt, status='running', retained_matrix_diagnostics=[],
                       matrix_diagnostics_export='checked-v2')
        attempt.pop('finished_at_utc')
        self.write_records(attempt)
        original_write = local_build.atomic_json

        def complete_step(command, directory, environment, **options):
            local_build.write_cleanup_receipt(options['completion_path'], 1234, 0)

        def block_completed_public(path, value):
            if path == self.state / 'latest-attempt.json' and 'active_step' not in value:
                raise local_build.JournalLockTimeout('controlled earlier completion contention')
            return original_write(path, value)

        with patch.object(local_build, 'run_step', side_effect=complete_step), \
                patch.object(local_build, 'atomic_json', side_effect=block_completed_public):
            local_build.run_attempt_step(['controlled-earlier-step'], self.project,
                                         self.environment, self.state, self.recovery,
                                         attempt, lambda: None)
        self.assertIs(attempt['journal_update_pending'], True)
        self.assertNotIn('journal_predecessor_sha256', attempt)
        primary = subprocess.CalledProcessError(23, ['controlled-matrix-step'])

        def fail_matrix(command, directory, environment, **options):
            local_build.write_cleanup_receipt(options['completion_path'], 1234, 23)
            raise primary

        with patch.object(local_build, 'run_step', side_effect=fail_matrix), \
                self.assertRaises(subprocess.CalledProcessError) as caught:
            local_build.run_attempt_step(['controlled-matrix-step'], self.project,
                                         self.environment, self.state, self.recovery,
                                         attempt, lambda: None, diagnostic_step=True)
        self.assertIs(caught.exception, primary)
        public = json.loads((self.state / 'latest-attempt.json').read_text())
        self.assertIs(public['journal_update_pending'], True)
        self.assertNotIn('journal_predecessor_sha256', public)
        local_build.record_failed_attempt(self.state, attempt, primary)
        attempt['matrix_diagnostics_retention_pending'] = True
        attempt['finished_at_utc'] = local_build.utc_now()
        with patch.object(local_build, 'atomic_json', side_effect=block_completed_public), \
                self.assertRaises(local_build.JournalLockTimeout):
            local_build.persist_attempt_records(self.state, self.recovery, attempt)
        recovered = json.loads((self.recovery / 'attempt.json').read_text())
        self.assertEqual(recovered['journal_predecessor_sha256'], digest(public))
        proof_path = self.state / attempt['diagnostic_terminal_step']['completion_relative']
        self.assert_exported((source, proof_path, old_proof, self.state / 'latest-attempt.json',
                              self.recovery / 'attempt.json'))
        for witness in (None, True, '', 'invalid', 3):
            with self.subTest(public_witness=witness):
                malformed = dict(public, journal_predecessor_sha256=witness)
                self.write_records(malformed, dict(recovered, journal_predecessor_sha256=digest(malformed)))
                self.assert_refused()
        for changes in ({'journal_predecessor_sha256': 'f' * 64},
                        {'journal_predecessor_sha256': None}, {'journal_update_pending': False}):
            with self.subTest(recovered=changes):
                self.write_records(public, dict(recovered, **changes))
                self.assert_refused()
        self.write_records(public, recovered)
        proof_path.unlink()
        self.assert_refused()
        self.assertEqual(source.read_bytes(), self.payload)

    def assert_real_execution_withdrawal_exports(self, withdrawal):
        # Run the producer's complete failure finalizer. Worker outcomes and
        # namespace movement use explicit fixtures; source capture, admission,
        # receipt files, journal persistence and workflow export remain real.
        with patch.object(sys, 'path', [str(ROOT / 'scripts'), *sys.path]):
            import local_build
        from output_move_fixtures import synthetic_output_moves
        shutil.rmtree(self.state)
        primary = subprocess.CalledProcessError(23, ['controlled-matrix-command'])
        original_write, original_move = local_build.atomic_json, local_build.move_build
        admissions, withdrawals = [], []

        def controlled_step(command, directory, environment, **options):
            if command == ['fixture-gradle']:
                for relative in ('libs/mod.jar', 'reports/verification/mod-jar.txt',
                                 'reports/verification/mixin-target.txt'):
                    path = directory / 'build' / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b'controlled candidate output')
            if command == [sys.executable, str(directory / 'scripts/run_mixin_fixture_matrix.py')]:
                public = json.loads((self.state / 'latest-attempt.json').read_text())
                admissions.append(public)
                diagnostic = directory / '.local-validation/mixin-matrix/diagnostics-control.json'
                diagnostic.parent.mkdir(parents=True)
                diagnostic.write_bytes(self.payload)
                local_build.write_cleanup_receipt(options['completion_path'], 1234, 23)
                raise primary
            local_build.write_cleanup_receipt(options['completion_path'], 1234, 0)

        def block_terminal_public(path, record):
            if path == self.state / 'latest-attempt.json' and record.get('status') == 'failed':
                raise local_build.JournalLockTimeout('controlled terminal journal contention')
            return original_write(path, record)

        def finalize_output(directory, destination, **options):
            self.assertEqual(destination.name, 'rejected-build')
            withdrawals.append((directory, destination))
            if withdrawal == 'refused':
                raise OSError(errno.EACCES, 'controlled private output withdrawal refusal')
            return original_move(directory, destination, **options)

        with synthetic_output_moves(), patch.dict(os.environ, self.environment, clear=True), \
                patch.object(local_build, 'gradle_command', return_value=['fixture-gradle']), \
                patch.object(local_build, 'validation_commands', side_effect=lambda root, candidate: [
                    [sys.executable, str(root / 'scripts/run_mixin_fixture_matrix.py')]]), \
                patch.object(local_build, 'run_step', side_effect=controlled_step), \
                patch.object(local_build, 'move_build', side_effect=finalize_output), \
                patch.object(local_build, 'atomic_json', side_effect=block_terminal_public), \
                patch.object(local_build, 'publish_diagnostic_copy',
                             side_effect=OSError(errno.ENOSPC, 'controlled diagnostic retention refusal')), \
                self.assertRaises(subprocess.CalledProcessError) as caught:
            local_build.execute(self.project, [], validate=True)
        self.assertIs(caught.exception, primary)
        self.assertEqual(len(admissions), 1)
        self.assertEqual(len(withdrawals), 1)
        public = json.loads((self.state / 'latest-attempt.json').read_text())
        self.assertEqual(public, admissions[0])
        self.recovery = self.state / 'recovery' / public['id']
        self.attempt = json.loads((self.recovery / 'attempt.json').read_text())
        self.data = self.recovery / 'mixin-matrix/diagnostics-control.json'
        source = self.project / self.attempt['source_snapshot'] / '.local-validation/mixin-matrix' / self.data.name
        self.assertEqual(self.attempt['status'], 'failed')
        self.assertEqual(self.attempt['journal_predecessor_sha256'], digest(public))
        self.assertTrue(self.attempt['matrix_diagnostics_retention_pending'])
        self.assertNotIn('active_step', self.attempt)
        reference = self.attempt['diagnostic_terminal_step']
        self.assertEqual(reference, public['diagnostic_admitted_step'])
        proof = self.state / reference['completion_relative']
        if withdrawal == 'refused':
            self.assertEqual(self.attempt['withdrawal_error'], 'candidate output could not be moved')
            self.assertTrue((withdrawals[0][0] / 'build/libs/mod.jar').is_file())
            invalid = {'withdrawal_error': True}
        else:
            self.assertIs(self.attempt['rejected_build_retained'], True)
            self.assertTrue((withdrawals[0][1] / 'libs/mod.jar').is_file())
            invalid = {'rejected_build_retained': 1}
        preserved = (source, proof, self.state / 'latest-attempt.json', self.recovery / 'attempt.json')
        self.assert_exported(preserved)
        self.assertFalse(self.data.exists(), 'workflow export repaired the failed retained copy')
        for change in (invalid, {'journal_predecessor_sha256': 'f' * 64},
                       {'unrelated_owner_change': True}):
            with self.subTest(change=change):
                self.write_records(public, dict(self.attempt, **change))
                self.assert_refused()
        self.write_records(public, self.attempt)
        proof.unlink()
        local_build.write_cleanup_receipt(proof, None, None)
        self.assert_refused()
        self.assertEqual(source.read_bytes(), self.payload)

    def test_real_execution_exports_witnessed_retained_withdrawal_diagnostics(self):
        self.assert_real_execution_withdrawal_exports('retained')

    def test_real_execution_exports_witnessed_refused_withdrawal_diagnostics(self):
        self.assert_real_execution_withdrawal_exports('refused')

    def test_real_producer_terminal_matrix_receipt_survives_retention_and_public_journal_failure(self):
        # Exercise the producer's actual admission, failure normalization and
        # recovery-first persistence with an independent workflow reader. The
        # checkout helper remains an execution canary, never exporter authority.
        with patch.object(sys, 'path', [str(ROOT / 'scripts'), *sys.path]):
            import local_build
        source, old_build_proof, _, _ = self.pending_workspace()
        for journal_timeout in (False, True):
            with self.subTest(journal_timeout=journal_timeout):
                attempt = dict(self.attempt, status='running', retained_matrix_diagnostics=[],
                               matrix_diagnostics_export='checked-v2')
                attempt.pop('finished_at_utc')
                self.write_records(attempt)
                primary = subprocess.CalledProcessError(23, ['controlled-matrix-command'])
                admitted = []
                def fail_matrix(command, directory, environment, **options):
                    public = json.loads((self.state / 'latest-attempt.json').read_text())
                    admitted.append(public['diagnostic_admitted_step'])
                    self.assertEqual(public['active_step'], {'completion_relative':
                                     admitted[-1]['completion_relative']})
                    local_build.write_cleanup_receipt(options['completion_path'], 1234, 23)
                    raise primary
                with patch.object(local_build, 'run_step', side_effect=fail_matrix), \
                        self.assertRaises(subprocess.CalledProcessError) as caught:
                    local_build.run_attempt_step(['controlled-matrix-command'], self.project,
                                                 self.environment, self.state, self.recovery,
                                                 attempt, lambda: None, diagnostic_step=True)
                self.assertIs(caught.exception, primary)
                self.assertEqual(len(admitted), 1)
                local_build.record_failed_attempt(self.state, attempt, primary)
                self.assertEqual(attempt['diagnostic_terminal_step'], admitted[0])
                self.assertNotIn('active_step', attempt)
                attempt['finished_at_utc'] = local_build.utc_now()
                with patch.object(local_build, 'publish_diagnostic_copy',
                                  side_effect=OSError(errno.ENOSPC, 'controlled retention destination failure')), \
                        self.assertRaises(OSError) as retention_error:
                    local_build.retain_matrix_diagnostics(self.project / attempt['source_snapshot'],
                                                         self.recovery, self.project, attempt)
                self.assertEqual(retention_error.exception.errno, errno.ENOSPC)
                attempt['matrix_diagnostics_retention_pending'] = True
                if journal_timeout:
                    atomic_json = local_build.atomic_json
                    def block_public_journal(path, value):
                        if path == self.state / 'latest-attempt.json':
                            raise local_build.JournalLockTimeout('controlled terminal journal contention')
                        return atomic_json(path, value)
                    with patch.object(local_build, 'atomic_json', side_effect=block_public_journal), \
                            self.assertRaises(local_build.JournalLockTimeout):
                        local_build.persist_attempt_records(self.state, self.recovery, attempt)
                    public = json.loads((self.state / 'latest-attempt.json').read_text())
                    self.assertEqual(public['status'], 'running')
                    self.assertEqual(public['active_step'], {'completion_relative':
                                     admitted[0]['completion_relative']})
                    self.assertEqual(attempt['journal_predecessor_sha256'], digest(public))
                else:
                    local_build.persist_attempt_records(self.state, self.recovery, attempt)
                proof = self.state / admitted[0]['completion_relative']
                self.assertNotEqual(proof, old_build_proof)
                self.assert_exported((source, proof, old_build_proof,
                                      self.state / 'latest-attempt.json', self.recovery / 'attempt.json'))
                self.assertFalse(self.data.exists(), 'workflow reader repaired failed repository retention')
                self.output.write_bytes(b'')
                proof.unlink()
                local_build.write_cleanup_receipt(proof, None, None)
                self.assert_refused()

    def test_witnessed_successor_cannot_borrow_an_earlier_matrix_cleanup(self):
        terminal = {'schema': 1, 'kind': 'matrix-validation',
                    'completion_relative': 'recovery/' + IDENTITY + '/step-' + 'd' * 32 + '.json'}
        actual = {'completion_relative': 'recovery/' + IDENTITY + '/step-' + 'e' * 32 + '.json'}
        proof = {'schema': 1, 'status': 'stopped-and-reaped', 'supervisor_pid': 300,
                 'worker_pid': 301, 'worker_returncode': 23, 'completed_at_utc': '2026-12-07T00:01:00Z'}
        for reference in (terminal, actual):
            (self.state / reference['completion_relative']).write_text(json.dumps(proof), encoding='ascii')
        latest = dict(self.attempt, status='running', active_step=actual,
                      matrix_diagnostics_export='checked-v2', diagnostic_admitted_step=terminal)
        recovered = dict(self.attempt, matrix_diagnostics_export='checked-v2',
                         diagnostic_admitted_step=terminal, diagnostic_terminal_step=terminal,
                         journal_update_pending=True, journal_predecessor_sha256=digest(latest))
        self.write_records(latest, recovered)
        self.assertIn('not the exact public admission', self.assert_refused().stderr)

    def test_quarantined_bom_and_oversized_invalid_neighbors_preserve_valid_export(self):
        original = (self.project / self.attempt['source_snapshot'] /
                    '.local-validation/mixin-matrix/diagnostics-invalid.json')
        copied = self.recovery / 'mixin-matrix-quarantine' / original.name
        for raw in (b'\xef\xbb\xbf' + self.payload, b'{' + b'x' * (9 * 1024 * 1024)):
            with self.subTest(invalid_bytes=len(raw)):
                for path in (original, copied):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(raw)
                row = {'path': copied.relative_to(self.project).as_posix(),
                       'source_path': original.relative_to(self.project).as_posix(), 'bytes': len(raw),
                       'sha256': hashlib.sha256(raw).hexdigest(), 'classification': 'invalid-producer-record'}
                record = dict(self.attempt, matrix_diagnostics_export='checked-v2',
                              quarantined_matrix_diagnostics=[row])
                self.write_records(record)
                self.assert_exported((self.data, original, copied))
                self.assertNotIn(original.name, self.output.read_text(encoding='utf-8'))
                copied.write_bytes(raw + b' ')
                self.write_records(record)
                self.assert_refused()

    def test_workspace_export_supplies_a_source_bound_download_byte_reference(self):
        source, proof_path, _, _ = self.pending_workspace()
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        selection = [Path(line) for line in self.output.read_text(encoding='utf-8').splitlines()[1:-1]]
        reference = [path for path in selection if path.name == 'matrix-diagnostics-reference.json']
        self.assertEqual(len(reference), 1, 'download lacks the exact bytes the workflow reader checked')
        raw = reference[0].read_bytes()
        metadata = json.loads(raw)
        anchor = json.loads(result.stdout)['legacy_retained_diagnostics']['byte_reference']
        self.assertEqual(anchor, {'file': reference[0].name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
        self.assertEqual(metadata['attempt_id'], IDENTITY)
        self.assertEqual(metadata['source']['local_source_manifest_sha256'], self.source_identity['manifest_sha256'])
        self.assertTrue(metadata['workspace_fallback'])
        self.assertEqual(metadata['members'], [{'name': self.data.name, 'bytes': len(self.payload),
                                              'sha256': hashlib.sha256(self.payload).hexdigest()}])
        selected = next(path for path in selection if path.name == self.data.name)
        selected.write_bytes(b'changed between selection and upload')
        self.assertNotEqual(hashlib.sha256(selected.read_bytes()).hexdigest(), metadata['members'][0]['sha256'])
        self.assertEqual(source.read_bytes(), self.payload)

    def pending_workspace(self):
        source = self.project / self.attempt['source_snapshot'] / '.local-validation/mixin-matrix' / self.data.name
        source.parent.mkdir(parents=True)
        source.write_bytes(self.payload)
        self.data.unlink()
        reference = {'completion_relative': 'recovery/' + IDENTITY + '/step-' + 'd' * 32 + '.json'}
        proof_path = self.state / reference['completion_relative']
        proof = {'schema': 1, 'status': 'stopped-and-reaped', 'supervisor_pid': 300,
                 'worker_pid': 301, 'worker_returncode': 0, 'completed_at_utc': '2026-12-07T00:01:00Z'}
        proof_path.write_text(json.dumps(proof), encoding='ascii')
        record = dict(self.attempt, matrix_diagnostics_export='checked-v1',
                      matrix_diagnostics_retention_pending=True, retained_matrix_diagnostics=[],
                      status='candidate-built', validate=False,
                      raw_output_transition={'state': 'complete', 'build_step': reference})
        self.write_records(record)
        return source, proof_path, proof, record

    def test_checked_v1_pending_workspace_exports_after_proved_terminal_build(self):
        source, proof_path, _, _ = self.pending_workspace()
        invalid = source.with_name('diagnostics-truncated.json')
        invalid.write_bytes(b'{incomplete original producer record')
        preserved = (self.state / 'latest-attempt.json', self.recovery / 'attempt.json',
                     source, invalid, proof_path)
        self.assert_exported(preserved)
        self.assertFalse(self.data.exists(), 'workflow reader repaired repository retention')
        self.assertTrue(json.loads((self.state / 'latest-attempt.json').read_text())[
            'matrix_diagnostics_retention_pending'])
        self.assertNotIn(invalid.name, self.output.read_text(encoding='utf-8'))

    def test_pending_workspace_counts_invalid_diagnostics_before_content_filtering(self):
        source, proof_path, _, _ = self.pending_workspace()
        invalid = []
        for index in range(1024):
            path = source.with_name('diagnostics-invalid-%04d.json' % index)
            path.write_bytes(b'{incomplete producer record')
            invalid.append(path)
        self.assert_refused()
        self.assertEqual(source.read_bytes(), self.payload)
        self.assertEqual(invalid[0].read_bytes(), b'{incomplete producer record')
        invalid[-1].unlink()
        # Verifying 1,024 independent files can take over 30 seconds on a busy
        # Windows runner. Keep this stress control bounded without dropping it.
        self.assert_exported((source, proof_path, invalid[0], self.state / 'latest-attempt.json',
                              self.recovery / 'attempt.json'), timeout=120)

    def test_witnessed_candidate_successor_requires_the_same_public_build_admission(self):
        source, proof_path, proof, record = self.pending_workspace()
        original = record['raw_output_transition']['build_step']
        later = {'completion_relative': 'recovery/' + IDENTITY + '/step-' + 'e' * 32 + '.json'}
        later_proof = self.state / later['completion_relative']
        later_proof.write_text(json.dumps(dict(proof, worker_returncode=23)), encoding='ascii')
        for active in (original, later):
            with self.subTest(active=active):
                public = dict(record, status='running', active_step=active)
                public.pop('finished_at_utc')
                recovered = dict(record, journal_update_pending=True,
                                 journal_predecessor_sha256=digest(public))
                self.write_records(public, recovered)
                if active == original:
                    self.assert_exported((source, proof_path, later_proof,
                                          self.state / 'latest-attempt.json', self.recovery / 'attempt.json'))
                else:
                    self.assert_refused()

    def test_pending_workspace_never_infers_cleanup_from_unreferenced_or_empty_receipts(self):
        source, proof_path, proof, record = self.pending_workspace()
        unreferenced = dict(record, status='failed', validate=True)
        unreferenced.pop('raw_output_transition')
        self.write_records(unreferenced)
        result = self.assert_refused()
        self.assertIn('lack terminal build cleanup', result.stderr)
        self.assertEqual(json.loads(proof_path.read_text()), proof)
        self.write_records(record)
        for change in ({'worker_pid': None, 'worker_returncode': None}, {'worker_pid': True},
                       {'status': 'unknown'}, {'completed_at_utc': '2026-12-07T01:01:00+01:00'}):
            with self.subTest(change=change):
                proof_path.write_text(json.dumps(dict(proof, **change)), encoding='ascii')
                self.assert_refused()
                self.assertEqual(source.read_bytes(), self.payload)
        proof_path.unlink()
        self.assert_refused()

    def test_pending_failed_validation_cannot_reuse_an_earlier_positive_step(self):
        source, proof_path, proof, record = self.pending_workspace()
        # A successful build can precede another validation worker. Neither
        # that build receipt nor a stale completion reference proves the last
        # admission has settled, even when this owner has no active marker.
        record.update(status='failed', validate=True,
                      pending_step_completion=record['raw_output_transition']['build_step'])
        self.write_records(record)
        self.assertIn('lack terminal build cleanup', self.assert_refused().stderr)
        self.assertEqual(source.read_bytes(), self.payload)
        self.assertEqual(json.loads(proof_path.read_text()), proof)

    def test_pending_workspace_requires_the_same_terminal_owner_and_settled_matrix(self):
        source, _, _, record = self.pending_workspace()
        for change in ({'status': 'running'}, {'active_step': record['raw_output_transition']['build_step']},
                       {'source_snapshot': '.local-validation/work/' + 'b' * 32},
                       {'matrix_recovery_pending': True}, {'matrix_diagnostics_export': 'checked-v3'}):
            with self.subTest(change=change):
                self.write_records(dict(record, **change))
                self.assert_refused()
        self.write_records(record)
        for name in ('active.json', 'observation-failed.json', 'observed.json.' + 'f' * 32 + '.tmp'):
            with self.subTest(marker=name):
                pending = source.parent / name
                pending.write_bytes(b'original unresolved matrix state')
                self.assert_refused()
                self.assertEqual(pending.read_bytes(), b'original unresolved matrix state')
                pending.unlink()

    def test_pending_workspace_read_failure_is_not_skipped_as_invalid_json(self):
        source, _, _, record = self.pending_workspace()
        exporter = self.exporter_module()
        read = exporter.read_regular
        def fail_source(path, **kwargs):
            if path == source:
                raise PermissionError('controlled workspace diagnostic read failure')
            return read(path, **kwargs)
        with patch.object(exporter, 'read_regular', side_effect=fail_source), \
                self.assertRaisesRegex(PermissionError, 'workspace diagnostic read failure'):
            exporter.pending_workspace_entries(self.project, record)
        self.assertEqual(self.output.read_bytes(), b'')

    def test_pending_workspace_bytes_are_rechecked_before_upload_selection(self):
        source, _, _, _ = self.pending_workspace()
        exporter = self.exporter_module()
        export = exporter.export_entries
        def change_after_copy(*args):
            result = export(*args)
            source.write_bytes(json.dumps({'schema': 1, 'messages': [
                {'stream': 'stderr', 'message': 'changed after external copy'}]}).encode('ascii'))
            return result
        with patch.dict(os.environ, self.environment, clear=True), \
                patch.object(exporter, 'export_entries', side_effect=change_after_copy), \
                self.assertRaisesRegex(ValueError, 'workspace diagnostics changed'):
            exporter.main(['--project-root', str(self.project), '--source-kind', 'head',
                           '--source-manifest', str(self.manifest), '--export-parent', str(self.exports)])
        self.assertEqual(self.output.read_bytes(), b'')

    def test_path_and_descriptor_ctime_are_compared_only_with_the_same_api(self):
        spec = importlib.util.spec_from_file_location('diagnostic_export_control', self.script)
        exporter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(exporter)
        original_fstat = os.fstat
        def descriptor_state(descriptor, extra=1000000):
            value = original_fstat(descriptor)
            fields = {name: getattr(value, name) for name in (
                'st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_nlink')}
            fields['st_ctime_ns'] += extra
            return SimpleNamespace(**fields)
        with patch.object(exporter.os, 'fstat', side_effect=descriptor_state):
            self.assertEqual(exporter.read_regular(self.data), self.payload)
        calls = []
        def changing_descriptor_state(descriptor):
            calls.append(descriptor)
            return descriptor_state(descriptor, 1000000 + len(calls))
        with patch.object(exporter.os, 'fstat', side_effect=changing_descriptor_state):
            with self.assertRaisesRegex(ValueError, 'changed while reading'):
                exporter.read_regular(self.data)

    def test_exact_legacy_retention_transition_and_canonical_witness(self):
        latest = copy.deepcopy(self.attempt)
        latest.update(matrix_diagnostics_retention_pending=True, retained_matrix_diagnostics=[])
        self.write_records(latest, self.attempt)
        self.assert_exported()
        recovered = copy.deepcopy(self.attempt)
        recovered.update(finished_at_utc='2026-12-07T00:02:00Z', journal_update_pending=True,
                         journal_predecessor_sha256=digest(latest))
        self.write_records(latest, recovered)
        self.assert_exported()
        recovered['journal_predecessor_sha256'] = 'f' * 64
        self.write_records(latest, recovered)
        self.assert_refused()

    def test_checked_v2_witnessed_quarantine_retention_exports_only_the_valid_neighbor(self):
        latest = dict(self.attempt, matrix_diagnostics_export='checked-v2',
                      matrix_diagnostics_retention_pending=True, retained_matrix_diagnostics=[])
        original = (self.project / self.attempt['source_snapshot'] /
                    '.local-validation/mixin-matrix/diagnostics-incomplete.json')
        copied = self.recovery / 'mixin-matrix-quarantine' / original.name
        raw = b'{incomplete producer record'
        for path in (original, copied):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        quarantine = [{'path': copied.relative_to(self.project).as_posix(),
                       'source_path': original.relative_to(self.project).as_posix(),
                       'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                       'classification': 'invalid-producer-record'}]
        recovered = dict(self.attempt, matrix_diagnostics_export='checked-v2',
                         quarantined_matrix_diagnostics=quarantine, journal_update_pending=True,
                         journal_predecessor_sha256=digest(latest))
        self.write_records(latest, recovered)
        self.assert_exported((self.state / 'latest-attempt.json', self.recovery / 'attempt.json',
                              self.data, original, copied))
        self.assertNotIn(original.name, self.output.read_text(encoding='utf-8'))
        for changed in (original, copied):
            with self.subTest(changed=changed.name, parent=changed.parent.name):
                original.write_bytes(raw)
                copied.write_bytes(raw)
                changed.write_bytes(b'changed quarantine evidence')
                self.write_records(latest, recovered)
                self.assert_refused()
        original.write_bytes(raw)
        copied.write_bytes(raw)
        settled = {key: value for key, value in recovered.items()
                   if key not in ('journal_update_pending', 'journal_predecessor_sha256')}
        dropped = dict(settled)
        dropped.pop('quarantined_matrix_diagnostics')
        self.write_records(settled, dropped)
        self.assert_refused()

    def test_checked_v2_retention_cannot_use_an_unwitnessed_legacy_transition(self):
        latest = dict(self.attempt, matrix_diagnostics_export='checked-v2',
                      matrix_diagnostics_retention_pending=True, retained_matrix_diagnostics=[])
        recovered = dict(self.attempt, matrix_diagnostics_export='checked-v2')
        self.write_records(latest, recovered)
        self.assert_refused()
        recovered.update(journal_update_pending=True, journal_predecessor_sha256=digest(latest))
        self.write_records(latest, recovered)
        self.assert_exported()

    def test_declared_wrong_witness_cannot_use_the_legacy_retention_fallback(self):
        latest = copy.deepcopy(self.attempt)
        latest.update(matrix_diagnostics_retention_pending=True, retained_matrix_diagnostics=[])
        recovered = dict(self.attempt, journal_update_pending=True,
                         journal_predecessor_sha256='f' * 64)
        self.write_records(latest, recovered)
        self.assert_refused()
        recovered['journal_predecessor_sha256'] = digest(latest)
        self.write_records(latest, recovered)
        self.assert_exported()
        del recovered['journal_predecessor_sha256']
        del recovered['journal_update_pending']
        self.write_records(latest, recovered)
        self.assert_exported()

    def test_unchanged_recovery_payload_still_requires_its_predecessor_digest(self):
        latest = copy.deepcopy(self.attempt)
        recovered = dict(latest, journal_update_pending=True, journal_predecessor_sha256='f' * 64)
        self.write_records(latest, recovered)
        self.assert_refused()
        recovered['journal_predecessor_sha256'] = digest(latest)
        self.write_records(latest, recovered)
        self.assert_exported()
        self.write_records(recovered, copy.deepcopy(recovered))
        self.assert_refused()
        self.write_records(latest, copy.deepcopy(latest))
        self.assert_exported()

    def exporter_module(self):
        spec = importlib.util.spec_from_file_location('diagnostic_export_control', self.script)
        exporter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(exporter)
        return exporter

    def test_legacy_fallback_requires_both_records_to_omit_predecessor_witnesses(self):
        latest = copy.deepcopy(self.attempt)
        latest.update(matrix_diagnostics_retention_pending=True, retained_matrix_diagnostics=[],
                      journal_predecessor_sha256='f' * 64)
        self.write_records(latest, self.attempt)
        self.assert_refused()

    def test_source_identity_uses_the_inventory_verified_by_the_subprocess(self):
        exporter = self.exporter_module()
        run = exporter.subprocess.run
        baseline = json.loads(self.manifest.read_text(encoding='utf-8'))
        def substitute_after_verification(*args, **kwargs):
            completed = run(*args, **kwargs)
            changed = copy.deepcopy(baseline)
            changed['files'][0]['checkout_sha256'] = 'f' * 64
            self.manifest.chmod(0o600)
            self.manifest.write_text(json.dumps(changed, sort_keys=True, separators=(',', ':')) + '\n',
                                     encoding='ascii')
            return completed
        with patch.dict(os.environ, self.environment, clear=True), \
                patch.object(exporter.subprocess, 'run', side_effect=substitute_after_verification):
            observed = exporter.verify_source(self.project, 'head', self.manifest)
        self.assertEqual(observed['local_source_manifest_sha256'], self.source_identity['manifest_sha256'])
        self.assertEqual(observed['source_manifest_sha256'], hashlib.sha256(
            (json.dumps(baseline, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')).hexdigest())
        self.assertNotEqual(json.loads(self.manifest.read_text(encoding='utf-8')), baseline)

    def test_resolved_export_parent_must_remain_glob_safe(self):
        exporter = self.exporter_module()
        unsafe = self.root / 'resolved[1]'
        unsafe.mkdir()
        resolve = Path.resolve
        def substituted(path, *args, **kwargs):
            return unsafe if path == self.exports else resolve(path, *args, **kwargs)
        with patch.object(Path, 'resolve', substituted), \
                self.assertRaisesRegex(ValueError, 'unsafe diagnostic export parent'):
            exporter.export_entries(self.project, self.exports, [(self.data.name, self.payload)])
        self.assertEqual(list(unsafe.iterdir()), [])

    def test_extra_directory_member_prevents_export_acceptance(self):
        exporter = self.exporter_module()
        rename = exporter.os.rename
        def add_during_publication(staged, destination):
            rename(staged, destination)
            (destination / 'unreviewed.json').write_bytes(self.payload)
        with patch.object(exporter.os, 'rename', side_effect=add_during_publication), \
                self.assertRaisesRegex(ValueError, 'inventory differs'):
            exporter.export_entries(self.project, self.exports, [(self.data.name, self.payload)])
        self.assertEqual(self.output.read_bytes(), b'')

    def test_inventory_is_rechecked_after_final_owner_verification(self):
        exporter = self.exporter_module()
        read_object = exporter.read_object
        export_entries = exporter.export_entries
        exported = []
        def retain_destination(*args):
            result = export_entries(*args)
            exported.append(result)
            return result
        def add_after_owner_check(path):
            result = read_object(path)
            if exported and path == self.recovery / 'attempt.json':
                (exported[0] / 'late-unreviewed.json').write_bytes(self.payload)
            return result
        with patch.dict(os.environ, self.environment, clear=True), \
                patch.object(exporter, 'export_entries', side_effect=retain_destination), \
                patch.object(exporter, 'read_object', side_effect=add_after_owner_check), \
                self.assertRaisesRegex(ValueError, 'inventory differs'):
            exporter.main(['--project-root', str(self.project), '--source-kind', 'head',
                           '--source-manifest', str(self.manifest), '--export-parent', str(self.exports)])
        self.assertEqual(len(exported), 1)
        self.assertEqual(self.output.read_bytes(), b'')

    def test_membership_added_during_last_byte_read_cannot_pass_inventory(self):
        exporter = self.exporter_module()
        destination = exporter.export_entries(self.project, self.exports,
                                              [(self.data.name, self.payload)])
        read = exporter.read_regular
        injected = []
        def add_after_read(path):
            result = read(path)
            if path == destination / self.data.name and not injected:
                (destination / 'added-during-final-read.json').write_bytes(self.payload)
                injected.append(True)
            return result
        with patch.object(exporter, 'read_regular', side_effect=add_after_read), \
                self.assertRaisesRegex(ValueError, 'inventory differs'):
            exporter.check_export_inventory(destination, [(self.data.name, self.payload)])
        self.assertEqual(injected, [True])
        self.assertEqual(self.output.read_bytes(), b'')

    def test_upload_selection_names_only_checked_files_after_export_returns(self):
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = self.output.read_text(encoding='utf-8').splitlines()
        self.assertGreaterEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith('matrix_diagnostics<<'))
        self.assertEqual(lines[-1], lines[0].split('<<', 1)[1])
        selected = [Path(line) for line in lines[1:-1]]
        self.assertEqual([path.name for path in selected], [self.data.name, 'matrix-diagnostics-reference.json'])
        self.assertEqual(selected[0].read_bytes(), self.payload)
        extra = selected[0].parent / 'added-before-upload.json'
        extra.write_bytes(b'unchecked later file')
        self.assertNotIn(extra, selected)
        self.assertTrue(all(path.is_file() and path.is_absolute() for path in selected))

    def test_failed_reference_log_blocks_upload_selection(self):
        exporter = self.exporter_module()
        args = ['--project-root', str(self.project), '--source-kind', 'head',
                '--source-manifest', str(self.manifest), '--export-parent', str(self.exports)]
        with patch.dict(os.environ, self.environment, clear=True), \
                patch.object(exporter, 'print', side_effect=BrokenPipeError('reference log unavailable'),
                             create=True) as log, \
                self.assertRaisesRegex(BrokenPipeError, 'reference log unavailable'):
            exporter.main(args)
        log.assert_called_once()
        self.assertTrue(log.call_args.kwargs['flush'])
        self.assertEqual(self.output.read_bytes(), b'')
        self.assertEqual(len(list(self.exports.rglob('matrix-diagnostics-reference.json'))), 1)

    def test_helper_execution_canary_is_independent_of_the_current_directory(self):
        helper = self.project / 'scripts/local_build.py'
        result = subprocess.run([sys.executable, '-I', str(helper)], cwd=self.exports,
                                env=self.environment, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 91)
        self.assertTrue((self.project / 'checkout-helper-ran').is_file())
        self.assertFalse((self.exports / 'checkout-helper-ran').exists())

    def test_wrong_attempt_changed_owner_and_active_worker_are_rejected(self):
        for mutation in ({'id': 'b' * 32}, {'status': 'running'}, {'active_step': {}},
                         {'source_manifest_sha256': 'e' * 64}, {'preview': True},
                         {'matrix_diagnostics_export': 'checked-v1'}, {'gradle_arguments': ['changed']},
                         {'raw_output_move_pending': {'phase': 'prepared'}}):
            with self.subTest(mutation=mutation):
                recovered = dict(self.attempt, **mutation)
                self.write_records(self.attempt, recovered)
                self.assert_refused()

    def test_malformed_partial_duplicate_and_wrong_digest_payloads_are_rejected(self):
        invalid = (b'{', b'[]', b'{"schema":1,"schema":1,"messages":[]}',
                   b'{"schema":true,"messages":[]}', b'[' * 2000 + b'0' + b']' * 2000, b'{"schema":1,"messages":[]}',
                   b'{"schema":1,"messages":[{"stream":"stdin","message":"x"}]}',
                   b'{"schema":1,"messages":[{"stream":"stderr","message":1}]}')
        for raw in invalid:
            with self.subTest(payload=raw):
                self.data.write_bytes(raw)
                record = copy.deepcopy(self.attempt)
                record['retained_matrix_diagnostics'][0]['sha256'] = hashlib.sha256(raw).hexdigest()
                self.write_records(record)
                self.assert_refused()
        self.data.write_bytes(self.payload + b' ')
        self.write_records()
        self.assert_refused()

    def test_inventory_cannot_escape_attempt_duplicate_names_or_select_globs(self):
        path = self.attempt['retained_matrix_diagnostics'][0]['path']
        for selected in (path.replace(IDENTITY, 'b' * 32), path.replace('mixin-matrix/', '../mixin-matrix/'),
                         path.replace('control', '*'), path.replace('control', '[control]'),
                         path.replace('control', 'other\\control')):
            with self.subTest(path=selected):
                record = copy.deepcopy(self.attempt)
                record['retained_matrix_diagnostics'][0]['path'] = selected
                self.write_records(record)
                self.assert_refused()
        record = copy.deepcopy(self.attempt)
        record['retained_matrix_diagnostics'] *= 2
        self.write_records(record)
        self.assert_refused()

    def test_linked_diagnostic_is_refused_without_touching_its_target(self):
        outside = self.root / 'outside.json'
        outside.write_bytes(self.payload)
        self.data.unlink()
        try:
            self.data.symlink_to(outside)
        except OSError:
            self.skipTest('native symbolic link creation is unavailable')
        self.assert_refused()
        self.assertEqual(outside.read_bytes(), self.payload)

    def test_changed_source_fails_before_any_checkout_helper_can_execute(self):
        helper = self.project / 'scripts/local_build.py'
        helper.write_text(helper.read_text() + '# changed after preflight\n', encoding='ascii')
        result = self.assert_refused()
        self.assertIn('source bytes differ', result.stderr)

    def test_source_identity_and_manifest_cannot_be_rebound_to_an_older_attempt(self):
        record = dict(self.attempt, source_manifest_sha256='0' * 64)
        self.write_records(record)
        self.assert_refused()
        self.write_records()
        baseline = json.loads(self.manifest.read_text())
        baseline['source_sha'] = 'f' * 40
        self.manifest.chmod(0o600)
        self.manifest.write_text(json.dumps(baseline, sort_keys=True, separators=(',', ':')) + '\n', encoding='ascii')
        self.assert_refused()

    def test_candidate_built_requires_exact_successful_worker_cleanup(self):
        reference = {'completion_relative': 'recovery/' + IDENTITY + '/step-' + 'c' * 32 + '.json'}
        record = dict(self.attempt, status='candidate-built', validate=False,
                      raw_output_transition={'state': 'migrated', 'build_step': reference})
        self.write_records(record)
        self.assert_refused()
        proof_path = self.state / reference['completion_relative']
        proof = {'schema': 1, 'status': 'stopped-and-reaped', 'supervisor_pid': 300,
                 'worker_pid': 301, 'worker_returncode': 0, 'completed_at_utc': '2026-12-07T00:01:00Z'}
        proof_path.write_text(json.dumps(proof), encoding='ascii')
        self.assert_exported()
        for change in ({'worker_returncode': 7}, {'worker_pid': None, 'worker_returncode': None},
                       {'worker_pid': True}, {'completed_at_utc': '2026-12-07T01:01:00+01:00'}):
            with self.subTest(change=change):
                self.output.write_bytes(b'')
                proof_path.write_text(json.dumps(dict(proof, **change)), encoding='ascii')
                self.assert_refused()

    def validated_owner(self):
        bundle = self.state / 'validated' / IDENTITY
        payloads = {'files/libs/control.jar': b'fixture jar bytes',
                    'files/reports/verification/mod-jar.txt': b'positive mod report\n',
                    'files/reports/verification/mixin-target.txt': b'positive target report\n'}
        for relative, raw in payloads.items():
            path = bundle / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        files = {relative: hashlib.sha256(raw).hexdigest() for relative, raw in payloads.items()}
        receipt = {'schema': 2, 'attempt_id': IDENTITY, 'status': 'local-code-validation-passed',
                   'security_or_game_acceptance': False, 'release_authorized': False,
                   'source': self.source_identity, 'files_sha256': files,
                   'required_positive_reports': {name: files['files/reports/verification/' + name]
                                                 for name in ('mod-jar.txt', 'mixin-target.txt')}}
        (bundle / 'receipt.json').write_text(json.dumps(receipt), encoding='ascii')
        record = dict(self.attempt, status='validated', validated_bundle=bundle.relative_to(self.project).as_posix())
        return bundle, record

    def test_witnessed_inactive_running_predecessor_requires_the_exact_committed_bundle(self):
        bundle, record = self.validated_owner()
        latest = dict(self.attempt, status='running', matrix_diagnostics_export='checked-v2',
                      validation_publication='started', matrix_diagnostics_retention_pending=True,
                      retained_matrix_diagnostics=[])
        latest.pop('finished_at_utc')
        recovered = dict(record, matrix_diagnostics_export='checked-v2', validation_publication='started',
                         journal_update_pending=True, journal_predecessor_sha256=digest(latest))
        self.write_records(latest, recovered)
        self.assert_exported()
        self.write_records(latest, dict(recovered, journal_predecessor_sha256='f' * 64))
        self.assert_refused()
        self.write_records(latest, recovered)
        (bundle / 'files/libs/control.jar').write_bytes(b'changed committed payload')
        self.assert_refused()

    def test_validated_owner_requires_the_exact_source_bound_bundle(self):
        bundle, record = self.validated_owner()
        self.write_records(record)
        self.assert_exported()
        source, _, _, pending = self.pending_workspace()
        pending.pop('raw_output_transition')
        pending.update(status='validated', validate=True,
                       validated_bundle=bundle.relative_to(self.project).as_posix())
        self.write_records(pending)
        self.assert_exported((self.state / 'latest-attempt.json', self.recovery / 'attempt.json', source))
        (bundle / 'files/libs/control.jar').write_bytes(b'changed jar bytes')
        self.output.write_bytes(b'')
        self.assert_refused()


class LegacyExportEnvironmentTests(unittest.TestCase):
    def test_fixture_uses_configured_git_with_glob_temp_and_empty_path(self):
        configured = os.environ.get('LOCAL_VALIDATION_GIT')
        executable = Path(configured if configured is not None else shutil.which('git')).resolve(strict=True)
        with positive_export_temporary_directory() as temporary:
            selected = Path(temporary) / 'configured[1]'
            selected.mkdir()
            environment = dict(os.environ, TMPDIR=str(selected), TEMP=str(selected), TMP=str(selected),
                               LOCAL_VALIDATION_GIT=str(executable), PATH='',
                               PYTHONPATH=str(ROOT / 'tests'))
            result = subprocess.run([sys.executable, '-m', 'unittest',
                'test_matrix_diagnostic_export.LegacyMatrixDiagnosticExportTests.'
                'test_legacy_retained_inventory_exports_without_invoking_the_old_helper'],
                cwd=ROOT, env=environment, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('Ran 1 test', result.stderr)


if __name__ == '__main__':
    unittest.main()
