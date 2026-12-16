"""Exercise the default non-publishing ordinary build and its selector."""
import contextlib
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
