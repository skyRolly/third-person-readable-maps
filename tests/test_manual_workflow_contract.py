"""The manual maintenance workflow retains the pinned report-name contract."""
import importlib.util
from pathlib import Path
import unittest

from workflow_contract import parse_workflow


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'dependency_source', ROOT / 'scripts/verify_dependency_snapshot_source.py')
source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(source)


class ManualWorkflowContractTests(unittest.TestCase):
    def assert_report_contract(self, text):
        workflow = parse_workflow(text)
        self.assertEqual(workflow['name'], 'CI', 'the pinned Gradle report name depends on the workflow name')
        self.assertEqual(workflow['on'], {'workflow_dispatch': None})
        self.assertEqual(source.REPORT_PATH.as_posix(), 'dependency-graph-reports/ci-dependency-graph.json')

    def test_manual_workflow_keeps_the_verified_dependency_report_name(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.assert_report_contract(workflow)
        renamed = workflow.replace('name: CI\n', 'name: Full product validation (manual)\n', 1)
        self.assertNotEqual(renamed, workflow)
        with self.assertRaisesRegex(AssertionError, 'pinned Gradle report name'):
            self.assert_report_contract(renamed)


if __name__ == '__main__':
    unittest.main()
