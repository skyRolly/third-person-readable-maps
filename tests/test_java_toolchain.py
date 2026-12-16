import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import java_toolchain


class JavaToolchainTests(unittest.TestCase):
    def setUp(self):
        override = patch.dict(os.environ, {'MIXIN_FIXTURE_JAVAC': ''})
        override.start()
        self.addCleanup(override.stop)

    def test_java_home_precedes_path_and_missing_tools_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'bin').mkdir()
            names = [name + ('.exe' if os.name == 'nt' else '') for name in ('java', 'javac')]
            for name in names:
                path = root / 'bin' / name
                path.touch()
                path.chmod(0o755)
            with patch.dict(os.environ, {'JAVA_HOME': str(root)}), \
                 patch.object(java_toolchain.shutil, 'which', return_value='/path/other'):
                for tool, name in zip(('java', 'javac'), names):
                    selected = Path(java_toolchain.which(tool))
                    self.assertTrue(selected.is_absolute())
                    self.assertEqual(selected.name, name)
                    self.assertEqual(selected.parent.resolve(), (root / 'bin').resolve())
                (root / 'bin' / names[1]).unlink()
                with self.assertRaisesRegex(FileNotFoundError, 'JAVA_HOME does not provide javac'):
                    java_toolchain.which('javac')

    def test_unset_java_home_uses_path(self):
        expected = str((Path.cwd() / 'path' / 'javac').resolve())
        with patch.dict(os.environ, {'JAVA_HOME': ''}), \
             patch.object(java_toolchain.shutil, 'which', return_value=expected) as search:
            self.assertEqual(java_toolchain.which('javac'), expected)
            search.assert_called_once_with('javac')
        with self.assertRaisesRegex(ValueError, 'unsupported JDK tool'):
            java_toolchain.which('other')

    def test_relative_path_entry_produces_absolute_executable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'bin').mkdir()
            executable = root / 'bin' / ('java.exe' if os.name == 'nt' else 'java')
            executable.touch()
            executable.chmod(0o755)
            previous = Path.cwd()
            try:
                os.chdir(root)
                with patch.dict(os.environ, {'JAVA_HOME': '', 'PATH': 'bin', 'PATHEXT': '.EXE'}):
                    self.assertEqual(Path(java_toolchain.which('java')), executable)
            finally:
                os.chdir(previous)

    @unittest.skipIf(os.name == 'nt', 'Unix executable-name shims')
    def test_path_symlink_preserves_the_selected_tool_name(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shim_target = root / 'dispatcher'
            shim_target.touch()
            shim_target.chmod(0o755)
            shim = root / 'javac'
            shim.symlink_to(shim_target.name)
            with patch.dict(os.environ, {'JAVA_HOME': '', 'PATH': str(root)}):
                self.assertEqual(Path(java_toolchain.which('javac')), shim.absolute())
                self.assertNotEqual(Path(java_toolchain.which('javac')), shim_target.resolve())

    @unittest.skipIf(os.name == 'nt', 'Unix executable-name shims')
    def test_java_home_symlink_preserves_the_selected_tool_name(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'bin').mkdir()
            target = root / 'bin' / 'dispatcher'
            target.touch()
            target.chmod(0o755)
            for tool in ('java', 'javac'):
                shim = root / 'bin' / tool
                shim.symlink_to(target.name)
                self.assertEqual(Path(java_toolchain.which(tool, home=root)), shim.absolute())
                self.assertNotEqual(Path(java_toolchain.which(tool, home=root)), target.resolve())

            import sys
            sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
            try:
                import run_mixin_fixture_matrix as matrix
                with patch.dict(os.environ, {'JAVA_HOME': str(root), 'MIXIN_FIXTURE_JAVAC': ''}):
                    self.assertEqual(Path(matrix.resolve_compiler()), (root / 'bin' / 'javac').absolute())
            finally:
                sys.path.pop(0)

    def test_explicit_runtime_home_does_not_replace_compiler_home(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            compiler, runtime = root / 'compiler', root / 'runtime'
            for directory, tool in ((compiler, 'javac'), (runtime, 'java')):
                (directory / 'bin').mkdir(parents=True)
                executable = directory / 'bin' / (tool + ('.exe' if os.name == 'nt' else ''))
                executable.touch()
                executable.chmod(0o755)
            with patch.dict(os.environ, {'JAVA_HOME': str(compiler)}):
                self.assertEqual(Path(java_toolchain.which('javac')).parent.resolve(), (compiler / 'bin').resolve())
                self.assertEqual(Path(java_toolchain.which('java', home=runtime)).parent.resolve(), (runtime / 'bin').resolve())
                with self.assertRaises(FileNotFoundError):
                    java_toolchain.which('javac', home=runtime)

    def test_relative_home_produces_absolute_executable_for_other_working_directories(self):
        with tempfile.TemporaryDirectory(dir='.') as temp:
            root = Path(temp)
            (root / 'bin').mkdir()
            executable = root / 'bin' / ('java.exe' if os.name == 'nt' else 'java')
            executable.touch()
            executable.chmod(0o755)
            relative_home = Path(os.path.relpath(root))
            self.assertFalse(relative_home.is_absolute())
            self.assertEqual(Path(java_toolchain.which('java', home=relative_home)), executable.resolve())


if __name__ == '__main__':
    unittest.main()
