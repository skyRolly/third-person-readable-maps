"""Diagnostic client processes must be reaped after failed probe checks."""
import ast
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, call

ROOT = Path(__file__).resolve().parents[1]
HARNESSES = sorted((ROOT/'docs/verification').glob('*/run.py'))
HELPERS = [path.parent/'process_cleanup.py' for path in HARNESSES]


def load(path):
    spec = importlib.util.spec_from_file_location('probe_cleanup', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DiagnosticCleanupTests(unittest.TestCase):
    def test_each_probe_uses_the_tested_cleanup_helper(self):
        self.assertTrue(HELPERS)
        for harness in HARNESSES:
            with self.subTest(path=harness):
                helper = harness.parent/'process_cleanup.py'
                self.assertTrue(helper.is_file(), 'every client harness needs its cleanup helper')
                tree = ast.parse(harness.read_text())
                contexts = [item.context_expr for node in ast.walk(tree) if isinstance(node, ast.With)
                            for item in node.items]
                guarded = [context.args[0] for context in contexts
                           if isinstance(context, ast.Call) and isinstance(context.func, ast.Name)
                           and context.func.id == 'managed_client' and context.args]
                launches = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Attribute) and node.func.attr == 'Popen']
                self.assertTrue(launches)
                self.assertTrue(all(launch in guarded for launch in launches),
                                'every client launch must immediately enter managed cleanup')
                child = Mock()
                child.poll.return_value = None
                child.wait.side_effect = [subprocess.TimeoutExpired('client', 1), 0]
                with load(helper).managed_client(child, timeout=1):
                    pass
                child.terminate.assert_called_once_with()
                child.kill.assert_called_once_with()
                self.assertEqual(child.wait.call_args_list, [call(timeout=1), call()])

    def test_exception_terminates_and_reaps_a_real_child(self):
        for helper in HELPERS:
            for failure in (TimeoutError('probe wait failed'), AssertionError('probe sample failed'),
                            subprocess.CalledProcessError(3, 'probe-helper')):
                child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])
                try:
                    with self.subTest(helper=helper, failure=type(failure).__name__), \
                            self.assertRaises(type(failure)) as caught:
                        with load(helper).managed_client(child, timeout=10):
                            raise failure
                    self.assertIs(caught.exception, failure)
                    self.assertIsNotNone(child.poll())
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=10)


if __name__ == '__main__':
    unittest.main()
