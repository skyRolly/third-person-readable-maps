"""Diagnostic client processes must be reaped after failed probe checks."""
import ast
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
HARNESSES = sorted((ROOT/'docs/verification').glob('*/run.py'))
HELPERS = [path.parent/'process_cleanup.py' for path in HARNESSES]


def load(path):
    spec = importlib.util.spec_from_file_location('probe_cleanup', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DiagnosticCleanupTests(unittest.TestCase):
    def require_guarded_launches(self, source):
        tree = ast.parse(source)
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        modules, launch_names, helper_names = set(), set(), set()
        bindings = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    name = alias.asname or alias.name.split('.')[0]
                    bindings.append((name, node))
                    if isinstance(node, ast.Import) and alias.name == 'subprocess':
                        modules.add(name)
                    elif isinstance(node, ast.ImportFrom) and not node.level:
                        if node.module == 'subprocess':
                            self.assertNotEqual(alias.name, '*', 'launch imports must have explicit bindings')
                            if alias.name == 'Popen':
                                launch_names.add(name)
                        if node.module == 'process_cleanup' and alias.name == 'managed_client':
                            helper_names.add(name)
        self.assertTrue(helper_names, 'the harness must import its sibling cleanup helper')
        protected = modules | launch_names | helper_names
        for name in protected:
            imports = [node for bound, node in bindings if bound == name]
            self.assertEqual(len(imports), 1, 'cleanup and launch bindings must be unambiguous')
            self.assertIn(imports[0], tree.body, 'cleanup and launch imports must be unconditional')
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                self.assertNotIn(node.id, protected, 'cleanup and launch names must not be rebound')
            elif isinstance(node, ast.arg):
                self.assertNotIn(node.arg, protected, 'cleanup and launch names must not be shadowed')
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
                self.assertNotIn(node.name, protected, 'cleanup and launch names must not be shadowed')
        contexts = [item.context_expr for node in ast.walk(tree) if isinstance(node, ast.With)
                    for item in node.items]
        guarded = [context.args[0] for context in contexts
                   if isinstance(context, ast.Call) and isinstance(context.func, ast.Name)
                   and context.func.id in helper_names and len(context.args) == 1]
        launches = []
        for node in ast.walk(tree):
            attribute = isinstance(node, ast.Attribute) and node.attr == 'Popen'
            direct = isinstance(node, ast.Name) and node.id in launch_names
            if not attribute and not direct:
                continue
            if attribute:
                self.assertIsInstance(node.value, ast.Name, 'unsupported Popen binding')
                self.assertIn(node.value.id, modules, 'Popen must resolve to the subprocess import')
            call_node = parents.get(node)
            self.assertTrue(isinstance(call_node, ast.Call) and call_node.func is node,
                            'launch aliases must be called directly')
            launches.append(call_node)
        self.assertTrue(launches, 'the harness must retain its client launch')
        self.assertTrue(all(launch in guarded for launch in launches),
                        'every client launch must immediately enter the tested cleanup helper')

    def test_each_probe_uses_the_tested_cleanup_helper(self):
        self.assertTrue(HELPERS)
        for harness in HARNESSES:
            with self.subTest(path=harness):
                helper = harness.parent/'process_cleanup.py'
                self.assertTrue(helper.is_file(), 'every client harness needs its cleanup helper')
                self.require_guarded_launches(harness.read_text())
                child = Mock()
                child.poll.return_value = None
                child.wait.side_effect = [subprocess.TimeoutExpired('client', 1), 0]
                with load(helper).managed_client(child, timeout=1):
                    pass
                child.terminate.assert_called_once_with()
                child.kill.assert_called_once_with()
                self.assertEqual(child.wait.call_args_list, [call(timeout=1), call()])

    def test_launch_import_aliases_are_guarded_and_unmanaged_direct_imports_fail(self):
        guarded = ('import subprocess as sp\n'
                   'from subprocess import Popen as launch\n'
                   'from process_cleanup import managed_client as managed\n'
                   'with managed(sp.Popen(["client"])):\n    pass\n')
        self.require_guarded_launches(guarded + 'with managed(launch(["client"])):\n    pass\n')
        for alias in ('Popen', 'direct_launch'):
            with self.subTest(alias=alias), self.assertRaisesRegex(AssertionError, 'every client launch'):
                self.require_guarded_launches(guarded +
                    'from subprocess import Popen as ' + alias + '\n' + alias + '(["client"])\n')

    def test_cleanup_name_cannot_resolve_to_a_different_helper_or_be_rebound(self):
        guarded = ('import subprocess\nfrom process_cleanup import managed_client\n'
                   'with managed_client(subprocess.Popen(["client"])):\n    pass\n')
        self.require_guarded_launches(guarded)
        mutations = [
            guarded.replace('from process_cleanup import managed_client',
                            'from contextlib import nullcontext as managed_client'),
            guarded.replace('with managed_client', 'managed_client = lambda child: child\nwith managed_client'),
        ]
        for source in mutations:
            with self.subTest(source=source), self.assertRaises(AssertionError):
                self.require_guarded_launches(source)

    def test_exception_terminates_and_reaps_a_real_child(self):
        for helper in HELPERS:
            for failure in (TimeoutError('probe wait failed'), AssertionError('probe sample failed'),
                            subprocess.CalledProcessError(3, 'probe-helper')):
                child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])
                completed_waits = []
                real_wait = child.wait
                def observe_wait(*args, **kwargs):
                    result = real_wait(*args, **kwargs)
                    completed_waits.append(result)
                    return result
                try:
                    with patch.object(child, 'wait', side_effect=observe_wait):
                        with self.subTest(helper=helper, failure=type(failure).__name__), \
                                self.assertRaises(type(failure)) as caught:
                            with load(helper).managed_client(child, timeout=10):
                                raise failure
                    self.assertIs(caught.exception, failure)
                    self.assertTrue(completed_waits, 'the helper must complete wait before test cleanup')
                    self.assertIsNotNone(child.returncode)
                    self.assertEqual(completed_waits[-1], child.returncode)
                finally:
                    if child.returncode is None:
                        child.kill()
                    child.wait(timeout=10)


if __name__ == '__main__':
    unittest.main()
