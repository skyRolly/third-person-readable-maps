import contextlib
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
sys.path.insert(0, str(ROOT / 'scripts'))
import local_build
import test_local_build as helpers


class LocalBuildIntegrityTests(unittest.TestCase):
    outputs = helpers.LocalBuildTests.outputs
    state = helpers.LocalBuildTests.state
    is_gradle = helpers.LocalBuildTests.is_gradle
    command_name = helpers.LocalBuildTests.command_name
    fake_step = helpers.LocalBuildTests.fake_step

    def test_missing_positive_target_report_refuses_receipt(self):
        for missing in ('mixin-target.txt', 'mod-jar.txt'):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                original = self.fake_step(root)
                def step(command, directory, environment, **kwargs):
                    original(command, directory, environment, **kwargs)
                    if self.is_gradle(command):
                        (directory / 'build/reports/verification' / missing).unlink()
                with patch.object(local_build, 'run_step', side_effect=step):
                    with self.assertRaisesRegex(RuntimeError, 'missing current positive'):
                        local_build.execute(root, [], validate=True)
                self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_extra_jar_cannot_receive_unearned_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    (directory / 'build/libs/uninspected.jar').write_bytes(b'extra')
            with patch.object(local_build, 'run_step', side_effect=step):
                with self.assertRaisesRegex(RuntimeError, 'exactly one candidate'):
                    local_build.execute(root, [], validate=True)
            self.assertFalse((root / local_build.STATE_NAME / 'last-validated.json').exists())

    def test_reverted_live_source_edit_cannot_change_compiled_snapshot(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / 'README.md'
            source.write_bytes(b'A')
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    source.write_bytes(b'B')
                    self.outputs(directory, b'compiled:' + (directory / 'README.md').read_bytes())
                    source.write_bytes(b'A')
            with patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            bundle = root / self.state(root, 'last-validated.json')['bundle']
            self.assertEqual((bundle / 'files/libs/mod.jar').read_bytes(), b'compiled:A')
            receipt = json.loads((bundle / 'receipt.json').read_text())
            self.assertEqual(receipt['source']['files_sha256']['README.md'], hashlib.sha256(b'A').hexdigest())

    def test_api_gate_and_published_jar_use_same_private_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            seen = []
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.command_name(command) == 'verify_supported_apis.py':
                    self.outputs(root, b'competing writer')
                    inspected = Path(command[-1])
                    self.assertTrue(inspected.is_file())
                    seen.append(inspected.read_bytes())
                    self.outputs(root, b'candidate')
            with patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            bundle = root / self.state(root, 'last-validated.json')['bundle']
            self.assertEqual(seen, [(bundle / 'files/libs/mod.jar').read_bytes()])

    def test_generated_cache_changes_do_not_fail_private_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'README.md').write_text('source')
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                for name in ('GRADLE_USER_HOME', 'MIXIN_RUNTIME_ARTIFACT_DIR'):
                    path = Path(environment[name]) / 'generated' / 'entry.bin'
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(os.urandom(8))
            with patch.dict(os.environ, {'GRADLE_USER_HOME': str(root / '.gradle-local'),
                                         'MIXIN_RUNTIME_ARTIFACT_DIR': str(root / '.cache/mixin-fixtures')}), \
                 patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, ['--project-cache-dir', '.gradle-local'], validate=True), 0)
            bundle = root / self.state(root, 'last-validated.json')['bundle']
            source = json.loads((bundle / 'receipt.json').read_text())['source']['files_sha256']
            self.assertEqual(set(source), {'README.md'})

    def test_pointer_failure_preserves_committed_result_and_reconciles(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            write = local_build.atomic_json
            def fail_pointer(path, value):
                if path.name == 'last-validated.json':
                    raise PermissionError('synthetic pointer refusal')
                write(path, value)
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                 patch.object(local_build, 'atomic_json', side_effect=fail_pointer):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            attempt = self.state(root)
            self.assertEqual(attempt['status'], 'validated')
            bundle = root / attempt['validated_bundle']
            self.assertTrue((bundle / 'receipt.json').is_file())
            with patch.object(local_build, 'run_step'):
                local_build.execute(root, ['--help'])
            self.assertEqual(self.state(root, 'last-validated.json')['bundle'], attempt['validated_bundle'])

    def test_post_commit_console_failure_cannot_turn_success_into_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            def broken(*args, **kwargs):
                raise BrokenPipeError('synthetic closed console')
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), patch('builtins.print', side_effect=broken):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            self.assertEqual(self.state(root)['status'], 'validated')
            self.assertEqual(self.state(root, 'last-validated.json')['attempt_id'], self.state(root)['id'])

    def test_option_values_reach_child_but_not_journals_or_helper_logs(self):
        secret = 'synthetic-proxy-password-for-regression'
        arguments = ['-Dhttps.proxyPassword=' + secret, '-Psecret=' + secret]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            seen = []
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                seen.extend(command)
                original(command, directory, environment, **kwargs)
            output = io.StringIO()
            with patch.object(local_build, 'run_step', side_effect=step), contextlib.redirect_stdout(output):
                self.assertEqual(local_build.execute(root, arguments, validate=True), 0)
            self.assertTrue(all(value in seen for value in arguments))
            for path in (root / local_build.STATE_NAME).rglob('*.json'):
                self.assertNotIn(secret, path.read_text())
            self.assertNotIn(secret, output.getvalue())
            with patch.object(local_build, 'run_runtime', return_value=7), contextlib.redirect_stdout(output):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    local_build.run_step(['gradlew', *arguments], root, {})
            self.assertNotIn(secret, str(caught.exception))
            self.assertNotIn(secret, output.getvalue())
            with patch.object(local_build, 'run_runtime', side_effect=subprocess.TimeoutExpired(arguments, 10)), \
                 contextlib.redirect_stdout(output):
                with self.assertRaises(subprocess.TimeoutExpired) as timed_out:
                    local_build.run_step(['gradlew', *arguments], root, {})
            self.assertNotIn(secret, str(timed_out.exception))
            with patch.object(local_build, 'execute', side_effect=subprocess.TimeoutExpired(arguments, 10)), \
                 contextlib.redirect_stderr(output):
                self.assertEqual(local_build.main(arguments), 1)
            self.assertNotIn(secret, output.getvalue())

    def test_ordinary_build_does_not_scan_unrelated_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'source_identity', side_effect=AssertionError('unused source scan')), \
                 patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=False), 0)

    def test_running_owner_loss_requires_exact_cleanup_receipt_before_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            state = root / local_build.STATE_NAME
            identity = 'a' * 32
            relative = 'recovery/' + identity + '/step-' + 'b' * 32 + '.json'
            completion = state / relative
            completion.parent.mkdir(parents=True)
            (state / 'latest-attempt.json').write_text(json.dumps({'id': identity, 'status': 'running',
                'active_step': {'completion_relative': relative}}))
            with patch.object(local_build, 'run_step') as run, self.assertRaisesRegex(RuntimeError, 'cleanup receipt'):
                local_build.execute(root, ['--help'])
            run.assert_not_called()
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            completion.write_text(json.dumps({'schema': 1, 'status': 'stopped-and-reaped',
                                              'worker_pid': 123, 'worker_returncode': -9}))
            with patch.object(local_build, 'run_step'):
                self.assertEqual(local_build.execute(root, ['--help']), 0)
            self.assertEqual(self.state(root)['status'], 'interrupted')

    def test_retention_bounds_old_managed_payloads_and_keeps_current_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                for _ in range(5):
                    local_build.execute(root, [], validate=True)
            state = root / local_build.STATE_NAME
            self.assertLessEqual(len(list((state / 'recovery').iterdir())), local_build.MAX_RECOVERY_ATTEMPTS)
            self.assertLessEqual(len(list((state / 'validated').iterdir())), local_build.MAX_VALIDATED_BUNDLES)
            self.assertTrue((root / self.state(root, 'last-validated.json')['bundle']).is_dir())

    def test_retention_keeps_workspace_and_recovery_metadata_together(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp).resolve()
            for index in range(1, 5):
                identity = str(index) * 32
                work = state / 'work' / identity
                recovery = state / 'recovery' / identity
                work.mkdir(parents=True)
                recovery.mkdir(parents=True)
                (work / 'source.txt').write_text('retained source')
                metadata = recovery / 'attempt.json'
                metadata.write_text(json.dumps({'id': identity, 'status': 'failed'}))
                os.utime(metadata, (index, index))
                os.utime(recovery, (index, index))
                os.utime(work, (10 - index, 10 - index))
            local_build.managed_history(state)
            local_build.managed_history(state)
            remaining_work = {path.name for path in (state / 'work').iterdir()}
            remaining_recovery = {path.name for path in (state / 'recovery').iterdir()}
            self.assertEqual(remaining_work, remaining_recovery)
            self.assertEqual(len(remaining_work), local_build.MAX_RECOVERY_ATTEMPTS)

    def test_unsupported_process_host_refuses_before_output_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.outputs(root)
            with patch.object(local_build, 'require_supported_host', side_effect=RuntimeError('unsupported host')), \
                 patch.object(local_build, 'run_step') as run:
                with self.assertRaisesRegex(RuntimeError, 'unsupported host'):
                    local_build.execute(root, [], validate=True)
            run.assert_not_called()
            self.assertEqual((root / 'build/libs/mod.jar').read_bytes(), b'previous')
            self.assertFalse((root / local_build.STATE_NAME).exists())


if __name__ == '__main__':
    unittest.main()
