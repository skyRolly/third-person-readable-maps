import json
from pathlib import Path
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
            self.assertIn('/validated/', selected.as_posix())
            self.assertEqual(selected.read_bytes(), b'candidate')
            selected.write_bytes(b'changed committed bytes')
            with self.assertRaisesRegex(ValueError, 'payload changed'):
                select_artifact(root)

    def test_failed_latest_attempt_cannot_upload_historical_success(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            with patch.object(local_build, 'run_step', side_effect=self.fake_step(root)):
                local_build.execute(root, [], validate=True)
            journal = root / local_build.STATE_NAME / 'latest-attempt.json'
            value = json.loads(journal.read_text())
            value['status'] = 'failed'
            journal.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, 'latest attempt'):
                select_artifact(root)

    def test_ci_upload_consumes_only_the_selected_bundle_jar(self):
        build = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text())['jobs']['build']
        steps = {step.get('name'): step for step in build['steps']}
        selected = steps['Select committed validated JAR']
        upload = steps['Upload distributable mod']
        self.assertEqual(selected['id'], 'validated-artifact')
        self.assertEqual(selected['run'], 'python scripts/select_validated_artifact.py')
        self.assertNotIn('if', selected)
        self.assertNotIn('continue-on-error', selected)
        self.assertNotIn('if', upload)
        self.assertNotIn('continue-on-error', upload)
        self.assertEqual(upload['with']['path'], '${{ steps.validated-artifact.outputs.jar }}')
        self.assertIs(upload['with']['include-hidden-files'], True)
        self.assertEqual(upload['with']['if-no-files-found'], 'error')


if __name__ == '__main__':
    unittest.main()
