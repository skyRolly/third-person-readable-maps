"""A handler type must remain a Throwable on every selected runtime."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage
import jvm_linkage


class ExceptionHandlerTests(unittest.TestCase):
    def test_catch_type_cannot_extend_a_final_selected_library_class(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'org/joml/Base.java': 'package org.joml; public class Base extends RuntimeException {}',
                'com/mojang/math/GameProblem.java': 'package com.mojang.math; public class GameProblem extends org.joml.Base {}',
                'app/Caller.java': 'package app; public class Caller { public static void main(String[] args) { '
                    'try { throw new com.mojang.math.GameProblem(); } catch (com.mojang.math.GameProblem expected) {} } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Caller'], check=True, capture_output=True)
            nodes = {}
            for path in (root/'com').rglob('*.class'):
                node = jvm_linkage.parse(path.read_bytes());nodes[node['name']] = dict(node, origin='game')
            node = jvm_linkage.parse((root/'org/joml/Base.class').read_bytes())
            nodes[node['name']] = dict(node, origin='library:fixture')
            game_linkage.validate_exception_type('com/mojang/math/GameProblem', 'app/Caller', nodes.get, {})
            base = root/'org/joml/Base.java'
            base.write_text('package org.joml; public final class Base extends RuntimeException {}', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(base)], check=True, capture_output=True)
            result = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Caller'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('IncompatibleClassChangeError', result.stderr)
            node = jvm_linkage.parse((root/'org/joml/Base.class').read_bytes())
            nodes[node['name']] = dict(node, origin='library:fixture')
            with self.assertRaisesRegex(ValueError, 'cannot extend final class'):
                game_linkage.validate_exception_type('com/mojang/math/GameProblem', 'app/Caller', nodes.get, {})

    def test_changed_game_catch_type_and_catch_all(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'com/mojang/math/GameProblem.java': 'package com.mojang.math; public class GameProblem extends RuntimeException {}',
                'app/Caller.java': 'package app; public class Caller { static void run() { '
                    'try { throw new com.mojang.math.GameProblem(); } catch (com.mojang.math.GameProblem expected) {} } '
                    'public static void main(String[] args) { run(); } }',
                'app/FinallyOnly.java': 'package app; public class FinallyOnly { void run() { '
                    'try { System.out.println("body"); } finally { System.out.println("cleanup"); } } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Caller'], check=True, capture_output=True)
            caller = jvm_linkage.parse((root/'app/Caller.class').read_bytes())
            finally_only = jvm_linkage.parse((root/'app/FinallyOnly.class').read_bytes())
            self.assertEqual(caller['exception_types'], ['com/mojang/math/GameProblem'])
            self.assertEqual(finally_only['exception_types'], [])
            problem = root/'com/mojang/math/GameProblem.class'
            def check():
                game_path = root/'game.jar'
                with ZipFile(game_path, 'w') as jar:
                    jar.write(problem, 'com/mojang/math/GameProblem.class')
                with ZipFile(game_path) as jar:
                    return game_linkage.verify_game_instructions({'app/Caller': caller, 'app/FinallyOnly': finally_only},
                                                                 {}, jar, {}, {}, {}, 'fixture')
            self.assertGreater(check(), 0)
            source = root/'com/mojang/math/GameProblem.java'
            source.write_text('package com.mojang.math; public class GameProblem {}', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(source)], check=True, capture_output=True)
            result = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Caller'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('VerifyError', result.stderr)
            with self.assertRaisesRegex(ValueError, 'exception handler type is not a provable Throwable'):
                check()
            with self.assertRaisesRegex(ValueError, 'not a provable Throwable'):
                game_linkage.validate_exception_type('java/lang/String', 'app/Caller', lambda _: None, {})
            game_linkage.validate_exception_type('java/lang/RuntimeException', 'app/Caller', lambda _: None, {})


if __name__ == '__main__':
    unittest.main()
