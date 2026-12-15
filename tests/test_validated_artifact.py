import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_local_build as helpers
import local_build
from select_validated_artifact import select_artifact
from workflow_contract import parse_workflow

ROOT = Path(__file__).resolve().parents[1]


class ValidatedArtifactTests(unittest.TestCase):
    outputs = helpers.LocalBuildTests.outputs
    is_gradle = helpers.LocalBuildTests.is_gradle
    fake_step = helpers.LocalBuildTests.fake_step

    def test_upload_selection_uses_committed_bytes_instead_of_raw_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                local_build.execute(root, [], validate=True)
            self.outputs(root, b'unvalidated competing raw output')
            selected = select_artifact(root)
            self.assertEqual(selected.name, 'selected-artifact.jar')
            self.assertEqual(selected.read_bytes(), b'candidate')
            receipt = json.loads((root / local_build.STATE_NAME / 'last-validated.json').read_text())
            committed = root / receipt['bundle'] / 'files/libs/mod.jar'
            committed.write_bytes(b'changed committed bytes')
            with self.assertRaisesRegex(ValueError, 'payload changed'):
                select_artifact(root)

    def test_running_journal_selects_only_its_exact_committed_bundle(self):
        for target in ('latest-attempt.json', 'attempt.json'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                write = local_build.atomic_json
                def fail_final_journal(path, value):
                    if path.name == target and value.get('status') == 'validated':
                        raise OSError('synthetic final journal denial')
                    write(path, value)
                with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)), \
                     patch.object(local_build, 'atomic_json', side_effect=fail_final_journal):
                    self.assertEqual(local_build.execute(root, [], validate=True), 0)
                journal = root / local_build.STATE_NAME / 'latest-attempt.json'
                value = json.loads(journal.read_text())
                self.assertEqual(value['status'], 'running')
                self.assertNotIn('active_step', value)
                self.assertEqual(select_artifact(root).read_bytes(), b'candidate')
                value['active_step'] = {'completion_relative': 'unresolved'}
                journal.write_text(json.dumps(value))
                with self.assertRaisesRegex(ValueError, 'latest attempt'):
                    select_artifact(root)
                value.pop('active_step')
                value['id'] = 'f' * 32
                journal.write_text(json.dumps(value))
                with self.assertRaisesRegex(ValueError, 'bundle is unavailable'):
                    select_artifact(root)

    def test_later_selection_does_not_replace_an_earlier_selected_jar(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original = self.fake_step(root)
            with patch.object(local_build, 'run_step', side_effect=original):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            first = select_artifact(root)
            self.assertEqual(first.read_bytes(), b'candidate')

            def second_step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    (directory / 'build/libs/mod.jar').write_bytes(b'second candidate')

            with patch.object(local_build, 'run_step', side_effect=second_step):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            second = select_artifact(root)
            self.assertNotEqual(first, second)
            self.assertEqual(first.read_bytes(), b'candidate')
            self.assertEqual(second.read_bytes(), b'second candidate')
    def test_upload_uses_a_literal_safe_filename_for_glob_metacharacters(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            original = self.fake_step(root)
            def step(command, directory, environment, **kwargs):
                original(command, directory, environment, **kwargs)
                if self.is_gradle(command):
                    (directory / 'build/libs/mod.jar').rename(directory / 'build/libs/mod-[dev].jar')
            with patch.object(local_build, 'run_step', side_effect=step):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            selected = select_artifact(root)
            self.assertEqual(selected.read_bytes(), b'candidate')
            self.assertEqual(list(root.glob(selected.relative_to(root).as_posix())), [selected])

    def test_failed_latest_attempt_cannot_upload_historical_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                self.assertEqual(local_build.execute(root, [], validate=True), 0)
            journal = root / local_build.STATE_NAME / 'latest-attempt.json'
            prior = json.loads(journal.read_text())
            pointer = root / local_build.STATE_NAME / 'last-validated.json'
            prior_pointer = pointer.read_bytes()
            bundle = root / prior['validated_bundle']
            original_jar = (bundle / 'files/libs/mod.jar').read_bytes()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root, fail=self.is_gradle)):
                with self.assertRaises(subprocess.CalledProcessError):
                    local_build.execute(root, [], validate=True)
            current = json.loads(journal.read_text())
            self.assertEqual(current['status'], 'failed')
            self.assertNotEqual(current['id'], prior['id'])
            self.assertEqual(pointer.read_bytes(), prior_pointer)
            self.assertEqual((bundle / 'files/libs/mod.jar').read_bytes(), original_jar)
            with self.assertRaisesRegex(ValueError, 'latest attempt'):
                select_artifact(root)

    def test_ci_upload_consumes_only_the_selected_bundle_jar(self):
        build = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text())['jobs']['build']
        steps = {step.get('name'): step for step in build['steps']}
        selected = steps['Verify exact build source and committed receipt']
        upload = steps['Upload distributable mod']
        self.assertNotIn('Select committed validated JAR', steps)
        self.assertEqual(selected['id'], 'build-source')
        self.assertEqual(selected['shell'], 'bash')
        self.assertEqual(selected['env'], {'BUILD_TOOLING': '${{ steps.build-tooling.outputs.root }}'})
        self.assertEqual(selected['run'],
            'python "$BUILD_TOOLING/scripts/verify_dependency_snapshot_source.py" '
            '--project-root "$GITHUB_WORKSPACE" --source-manifest "$BUILD_TOOLING/source-manifest.json" '
            '--build-receipt --build-artifact "$BUILD_TOOLING/selected-artifact.jar" '
            '--build-report-dir "$BUILD_TOOLING"')
        self.assertNotIn('if', selected)
        self.assertNotIn('continue-on-error', selected)
        self.assertNotIn('if', upload)
        self.assertNotIn('continue-on-error', upload)
        self.assertLess(build['steps'].index(selected), build['steps'].index(upload))
        self.assertEqual(upload['with']['path'], '${{ steps.build-source.outputs.jar }}')
        self.assertIs(upload['with']['include-hidden-files'], True)
        self.assertEqual(upload['with']['if-no-files-found'], 'error')


if __name__ == '__main__':
    unittest.main()
