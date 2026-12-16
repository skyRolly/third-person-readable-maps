"""Exercise the default non-publishing ordinary build and its selector."""
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import local_build


class PrivateOrdinaryBuildTests(unittest.TestCase):
    def run_build(self, root, *, create_public_during_preflight=False, arguments=None):
        output = io.StringIO()
        commands = []
        def step(command, directory, environment, **kwargs):
            commands.append((command, directory))
            if 'clean' in command and 'build' in command:
                self.assertNotEqual(directory, root)
                jar = directory / 'build/libs/mod.jar'
                jar.parent.mkdir(parents=True)
                jar.write_bytes(b'private candidate')
            elif create_public_during_preflight:
                public = root / 'build/libs/external.jar'
                public.parent.mkdir(parents=True, exist_ok=True)
                public.write_bytes(b'external producer')
            local_build.write_cleanup_receipt(kwargs['completion_path'], 4321, 0)
        with patch.dict(os.environ, {'JAVA_OPTS': '', 'GRADLE_OPTS': ''}), \
             patch.object(local_build, 'require_supported_host'), \
             patch.object(local_build, 'run_step', side_effect=step), \
             patch.object(local_build, 'move_build', side_effect=AssertionError('public movement')), \
             patch.object(local_build, 'certified_output_move', side_effect=AssertionError('public promotion')), \
             patch.object(local_build.raw_output_move, 'require_certified_namespace_move',
                          side_effect=AssertionError('unnecessary public movement capability')), \
             contextlib.redirect_stdout(output):
            self.assertEqual(local_build.execute(root, ['--offline'] if arguments is None else arguments), 0)
        state = root / local_build.STATE_NAME
        attempt = json.loads((state / 'latest-attempt.json').read_text())
        jar = root / attempt['source_snapshot'] / 'build/libs/mod.jar'
        self.assertEqual(attempt['build_mode'], 'private-candidate')
        self.assertEqual(attempt['status'], 'candidate-built')
        self.assertEqual(jar.read_bytes(), b'private candidate')
        self.assertIn('Unvalidated private candidate: ' + str(jar), output.getvalue())
        self.assertEqual(local_build.select_private_candidate(root), jar)
        self.assertFalse((state / 'last-validated.json').exists())
        self.last_commands = commands
        return attempt, jar

    def test_default_build_preserves_existing_and_new_public_output(self):
        for existing in (False, True):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                (root / 'source.txt').write_text('fixed source', encoding='ascii')
                public = root / 'build/libs/external.jar'
                if existing:
                    public.parent.mkdir(parents=True)
                    public.write_bytes(b'external producer')
                first, original_jar = self.run_build(root, create_public_during_preflight=not existing)
                self.assertEqual(public.read_bytes(), b'external producer')
                second, later_jar = self.run_build(root)
                self.assertNotEqual(first['id'], second['id'])
                self.assertNotEqual(original_jar, later_jar)
                self.assertEqual(original_jar.read_bytes(), b'private candidate')
                self.assertEqual(public.read_bytes(), b'external producer')

    def test_default_build_forwards_options_to_the_owned_workspace(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / 'source.txt').write_text('fixed source', encoding='ascii')
            attempt, _ = self.run_build(root, arguments=['-qPmessage=hello', '--offline'])
            command, directory = next((command, directory) for command, directory in self.last_commands
                                      if 'clean' in command and 'build' in command)
            self.assertEqual(directory, root / attempt['source_snapshot'])
            self.assertIn('-q', command)
            self.assertIn('-Pmessage=hello', command)
            self.assertIn('--offline', command)
            self.assertIn('--no-daemon', command)
            self.assertEqual(command[command.index('--project-dir') + 1], str(directory))

    def test_default_retry_after_cancel_preserves_original_private_and_public_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / 'source.txt').write_text('fixed source', encoding='ascii')
            public = root / 'build/libs/independent.jar'
            public.parent.mkdir(parents=True)
            public.write_bytes(b'independent public output')
            def cancelled(command, directory, environment, **kwargs):
                is_build = 'clean' in command and 'build' in command
                local_build.write_cleanup_receipt(kwargs['completion_path'], 4321, 130 if is_build else 0)
                if is_build:
                    partial = directory / 'build/libs/interrupted.jar'
                    partial.parent.mkdir(parents=True)
                    partial.write_bytes(b'interrupted private output')
                    raise InterruptedError('synthetic cancellation after worker admission')
            with patch.dict(os.environ, {'JAVA_OPTS': '', 'GRADLE_OPTS': ''}), \
                 patch.object(local_build, 'require_supported_host'), \
                 patch.object(local_build, 'run_step', side_effect=cancelled), \
                 contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(InterruptedError):
                    local_build.execute(root, [])
            state = root / local_build.STATE_NAME
            previous = json.loads((state / 'latest-attempt.json').read_text())
            self.assertEqual(previous['status'], 'failed')
            self.assertEqual(previous['build_mode'], 'private-candidate')
            self.assertNotIn('active_step', previous)
            recovery = state / 'recovery' / previous['id'] / 'attempt.json'
            receipt = state / previous['raw_output_transition']['build_step']['completion_relative']
            old_recovery, old_receipt = recovery.read_bytes(), receipt.read_bytes()
            partial = root / previous['source_snapshot'] / 'build/libs/interrupted.jar'
            self.assertEqual(partial.read_bytes(), b'interrupted private output')
            current, jar = self.run_build(root)
            self.assertNotEqual(current['id'], previous['id'])
            self.assertEqual(jar.read_bytes(), b'private candidate')
            self.assertEqual(public.read_bytes(), b'independent public output')
            self.assertEqual(partial.read_bytes(), b'interrupted private output')
            self.assertEqual((recovery.read_bytes(), receipt.read_bytes()), (old_recovery, old_receipt))

    @unittest.skipUnless(sys.platform.startswith('linux'), 'requires native Linux process supervision')
    def test_real_cancel_and_retry_keep_private_and_public_output_separate(self):
        driver = r'''import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import local_build
root = Path(sys.argv[2])
mode = sys.argv[3]
local_build.ROOT = root
retry = ('from pathlib import Path; p=Path("build/libs/retry.jar"); '
         'p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(b"retry output")')
local_build.gradle_command = lambda workspace, *args: (
    [sys.executable, str(Path(workspace) / 'fixture.py')] if mode == 'cancel'
    else [sys.executable, '-c', retry])
raise SystemExit(local_build.main([]))
'''
        fixture = '''from pathlib import Path
import time
p = Path('build/libs/interrupted.jar')
p.parent.mkdir(parents=True, exist_ok=True)
p.write_bytes(b'interrupted output')
Path('worker-ready').touch()
while True:
    time.sleep(0.05)
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / 'scripts').mkdir()
            (root / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n', encoding='ascii')
            (root / 'fixture.py').write_text(fixture, encoding='ascii')
            public = root / 'build/libs/independent.jar'
            public.parent.mkdir(parents=True)
            public.write_bytes(b'independent public output')
            environment = local_build.child_environment()
            environment.pop('JAVA_OPTS', None)
            environment.pop('GRADLE_OPTS', None)
            command = [sys.executable, '-c', driver, str(ROOT / 'scripts'), str(root)]
            process = subprocess.Popen([*command, 'cancel'], env=environment,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                journal = root / local_build.STATE_NAME / 'latest-attempt.json'
                deadline = time.monotonic() + 40
                while True:
                    self.assertIsNone(process.poll(), 'the supervised candidate exited before readiness')
                    try:
                        attempt = json.loads(journal.read_text())
                        workspace = root / attempt['source_snapshot']
                        if (workspace / 'worker-ready').is_file():
                            break
                    except (OSError, ValueError, KeyError):
                        pass
                    if time.monotonic() >= deadline:
                        self.fail('the supervised private worker did not become ready')
                    time.sleep(0.02)
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=90)
                self.assertNotEqual(process.returncode, 0, stdout + stderr)
                previous = json.loads(journal.read_text())
                self.assertEqual(previous['status'], 'failed')
                self.assertNotIn('active_step', previous)
                self.assertEqual(previous['build_mode'], 'private-candidate')
                receipt = root / local_build.STATE_NAME / previous['raw_output_transition']['build_step']['completion_relative']
                proof = json.loads(receipt.read_text())
                self.assertEqual(proof['status'], 'stopped-and-reaped')
                self.assertIsInstance(proof['worker_pid'], int)
                recovery = root / local_build.STATE_NAME / 'recovery' / previous['id'] / 'attempt.json'
                old_receipt, old_recovery = receipt.read_bytes(), recovery.read_bytes()
                retry = subprocess.run([*command, 'retry'], env=environment, capture_output=True,
                                       text=True, timeout=90)
                self.assertEqual(retry.returncode, 0, retry.stdout + retry.stderr)
                current = json.loads(journal.read_text())
                self.assertNotEqual(current['id'], previous['id'])
                self.assertEqual(current['status'], 'candidate-built')
                self.assertEqual((root / current['source_snapshot'] / 'build/libs/retry.jar').read_bytes(), b'retry output')
                self.assertEqual((workspace / 'build/libs/interrupted.jar').read_bytes(), b'interrupted output')
                self.assertEqual(public.read_bytes(), b'independent public output')
                self.assertEqual((receipt.read_bytes(), recovery.read_bytes()), (old_receipt, old_recovery))
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=20)

    def test_selector_refuses_stale_or_mutated_private_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / 'source.txt').write_text('fixed source', encoding='ascii')
            attempt, jar = self.run_build(root)
            state = root / local_build.STATE_NAME
            latest = state / 'latest-attempt.json'
            recovery = state / 'recovery' / attempt['id'] / 'attempt.json'
            receipt = state / attempt['raw_output_transition']['build_step']['completion_relative']
            originals = {path: path.read_bytes() for path in (latest, recovery, receipt, jar)}
            for variant in ('failed', 'recovery', 'receipt', 'duplicate-receipt', 'pending', 'jar'):
                with self.subTest(variant=variant):
                    if variant == 'failed':
                        latest.write_text(json.dumps(dict(attempt, status='failed')), encoding='ascii')
                    elif variant == 'recovery':
                        recovery.write_text(json.dumps(dict(attempt, status='failed')), encoding='ascii')
                    elif variant == 'receipt':
                        receipt.unlink()
                    elif variant == 'duplicate-receipt':
                        receipt.write_bytes(b'{"schema":1,' + originals[receipt].lstrip()[1:])
                    elif variant == 'pending':
                        pending = json.dumps(dict(attempt, matrix_recovery_pending=True))
                        latest.write_text(pending, encoding='ascii')
                        recovery.write_text(pending, encoding='ascii')
                    else:
                        jar.write_bytes(b'changed')
                    with self.assertRaises((local_build.RecoveryRequired, ValueError, OSError)):
                        local_build.select_private_candidate(root)
                    for path, data in originals.items():
                        path.write_bytes(data)

    def test_selector_cli_emits_the_same_exact_workspace_and_jar(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / 'source.txt').write_text('fixed source', encoding='ascii')
            attempt, jar = self.run_build(root)
            output = root / 'github-output.txt'
            output.touch()
            environment = {name: os.environ[name] for name in ('SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'PATH')
                           if name in os.environ}
            environment['GITHUB_OUTPUT'] = str(output)
            result = subprocess.run([sys.executable, '-I', '-B', ROOT / 'scripts/select_private_candidate.py',
                                     '--root', root, '--github-output'], env=environment,
                                    capture_output=True, text=True, timeout=30, check=True)
            self.assertEqual(json.loads(result.stdout), {'jar': str(jar),
                                                        'workspace': str(root / attempt['source_snapshot'])})
            self.assertEqual(output.read_text().splitlines(),
                             ['jar=' + str(jar), 'workspace=' + str(root / attempt['source_snapshot'])])


if __name__ == '__main__':
    unittest.main()
