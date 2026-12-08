"""Exercise the workflow-owned legacy diagnostic reader against real files/Git."""
import copy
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

    def execute(self):
        return subprocess.run([sys.executable, '-I', str(self.script), '--project-root', str(self.project),
                               '--source-kind', 'head', '--source-manifest', str(self.manifest),
                               '--export-parent', str(self.exports)], env=self.environment,
                              capture_output=True, text=True, timeout=30)

    def assert_refused(self):
        result = self.execute()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.output.read_bytes(), b'')
        self.assertFalse((self.project / 'checkout-helper-ran').exists())
        return result

    def assert_exported(self):
        before = [(path, path.read_bytes()) for path in
                  (self.state / 'latest-attempt.json', self.recovery / 'attempt.json', self.data)]
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = self.output.read_text(encoding='utf-8').splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith('matrix_diagnostics<<'))
        self.assertEqual(lines[-1], lines[0].split('<<', 1)[1])
        selected = Path(lines[1])
        self.assertEqual(selected.name, self.data.name)
        directory = selected.parent
        self.assertTrue(directory.is_relative_to(self.exports))
        self.assertEqual([path.name for path in directory.iterdir()], [self.data.name])
        self.assertEqual((directory / self.data.name).read_bytes(), self.payload)
        self.assertFalse((self.project / 'checkout-helper-ran').exists())
        for path, raw in before:
            self.assertEqual(path.read_bytes(), raw)

    def test_legacy_retained_inventory_exports_without_invoking_the_old_helper(self):
        self.assertNotIn('matrix_diagnostics_export', self.attempt)
        self.assert_exported()

    def test_checked_v1_retained_inventory_uses_workflow_owned_exact_file_selection(self):
        self.attempt['matrix_diagnostics_export'] = 'checked-v1'
        self.write_records()
        self.assert_exported()
        for capability in ('checked-v2', 'unknown', None, True):
            with self.subTest(capability=capability):
                self.attempt['matrix_diagnostics_export'] = capability
                self.write_records()
                self.assert_refused()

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
        self.assertEqual(observed, self.source_identity['manifest_sha256'])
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
        self.assertEqual([path.name for path in selected], [self.data.name])
        self.assertEqual([path.read_bytes() for path in selected], [self.payload])
        extra = selected[0].parent / 'added-before-upload.json'
        extra.write_bytes(b'unchecked later file')
        self.assertNotIn(extra, selected)
        self.assertTrue(all(path.is_file() and path.is_absolute() for path in selected))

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

    def test_validated_owner_requires_the_exact_source_bound_bundle(self):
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
        self.write_records(record)
        self.assert_exported()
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
