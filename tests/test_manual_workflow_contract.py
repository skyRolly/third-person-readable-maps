"""Check the 1.17-1.19.2 CI events and the pinned dependency report name."""
import importlib.util
from pathlib import Path
import unittest

from workflow_contract import parse_workflow


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'dependency_source', ROOT / 'scripts/verify_dependency_snapshot_source.py')
source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(source)
BUILD_TIMEOUT = "${{ matrix.os == 'windows-latest' && 90 || 60 }}"


class ProductWorkflowContractTests(unittest.TestCase):
    def assert_report_contract(self, text):
        workflow = parse_workflow(text)
        self.assertEqual(workflow['name'], 'CI', 'the pinned Gradle report name depends on the workflow name')
        self.assertEqual(workflow['on'], {
            'pull_request': {
                'branches': ['mc/1.17-1.19.2'],
                'types': ['opened', 'synchronize', 'reopened', 'edited'],
            },
            'push': {'branches': ['mc/1.17-1.19.2']},
            'workflow_dispatch': None,
        })
        self.assertEqual(workflow['permissions'], {'contents': 'read'})
        for key in ('build', 'merge-integration'):
            job = workflow['jobs'][key]
            self.assertEqual(job['strategy']['matrix']['os'], ['ubuntu-latest', 'windows-latest'])
            self.assertNotIn('permissions', job)
            self.assertNotIn('continue-on-error', job)
        self.assertNotIn('if', workflow['jobs']['build'])
        self.assertEqual(workflow['jobs']['build']['timeout-minutes'], BUILD_TIMEOUT)
        integration = workflow['jobs']['merge-integration']
        self.assertEqual(integration['if'], "${{ github.event_name == 'pull_request' }}")
        self.assertEqual(integration['needs'], 'build')
        self.assertEqual(source.REPORT_PATH.as_posix(), 'dependency-graph-reports/ci-dependency-graph.json')

    def test_full_workflow_keeps_the_verified_dependency_report_name(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.assert_report_contract(workflow)
        renamed = workflow.replace('name: CI\n', 'name: Full product validation (manual)\n', 1)
        self.assertNotEqual(renamed, workflow)
        with self.assertRaisesRegex(AssertionError, 'pinned Gradle report name'):
            self.assert_report_contract(renamed)

    def test_automatic_validation_cannot_silently_disappear(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        for original, replacement in (
            ("  push:\n    branches: ['mc/1.17-1.19.2']\n", ''),
            ("  pull_request:\n    branches: ['mc/1.17-1.19.2']\n"
             "    types: [opened, synchronize, reopened, edited]\n", ''),
            ("    types: [opened, synchronize, reopened, edited]\n", ''),
            ("[opened, synchronize, reopened, edited]", "[opened, synchronize, reopened]"),
            ("[opened, synchronize, reopened, edited]", "[opened, reopened, edited]"),
            (f"timeout-minutes: {BUILD_TIMEOUT}", "timeout-minutes: 60"),
            ("if: ${{ github.event_name == 'pull_request' }}",
             "if: ${{ github.event_name == 'workflow_dispatch' }}"),
        ):
            with self.subTest(original=original):
                changed = workflow.replace(original, replacement, 1)
                self.assertNotEqual(changed, workflow)
                with self.assertRaises(AssertionError):
                    self.assert_report_contract(changed)


if __name__ == '__main__':
    unittest.main()
