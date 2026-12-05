"""Diagnostic client processes must be reaped after failed probe checks."""
import ast
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, call

ROOT = Path(__file__).resolve().parents[1]
HELPERS = sorted((ROOT/'docs/verification').glob('*/process_cleanup.py'))


def load(path):
    spec = importlib.util.spec_from_file_location('probe_cleanup', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DiagnosticCleanupTests(unittest.TestCase):
    def test_each_probe_uses_the_tested_cleanup_helper(self):
        self.assertTrue(HELPERS)
        for helper in HELPERS:
            with self.subTest(path=helper):
                tree = ast.parse((helper.parent/'run.py').read_text())
                contexts = [item.context_expr for node in ast.walk(tree) if isinstance(node, ast.With)
                            for item in node.items]
                self.assertTrue(any(isinstance(context, ast.Call) and isinstance(context.func, ast.Name)
                                    and context.func.id == 'managed_client' for context in contexts))
                child = Mock()
                child.poll.return_value = None
                child.wait.side_effect = [subprocess.TimeoutExpired('client', 1), 0]
                with load(helper).managed_client(child, timeout=1):
                    pass
                child.terminate.assert_called_once_with()
                child.kill.assert_called_once_with()
                self.assertEqual(child.wait.call_args_list, [call(timeout=1), call()])

    def test_exception_terminates_and_reaps_a_real_child(self):
        child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])
        try:
            with self.assertRaisesRegex(RuntimeError, 'probe failed'):
                with load(HELPERS[0]).managed_client(child, timeout=10):
                    raise RuntimeError('probe failed')
            self.assertIsNotNone(child.poll())
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)


if __name__ == '__main__':
    unittest.main()
