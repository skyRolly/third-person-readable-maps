"""An opaque platform interface can introduce an ambiguous default method."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import jvm_linkage


class UnresolvedInterfaceTests(unittest.TestCase):
    def test_platform_default_precedes_unrelated_game_default(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'game/Face.java': 'package game; public interface Face {}',
                'game/Api.java': 'package game; public class Api implements java.util.Iterator<Object>, Face { '
                    'public boolean hasNext() { return false; } public Object next() { return null; } }',
                'game/OwnApi.java': 'package game; public class OwnApi implements java.util.Iterator<Object>, Face { '
                    'public boolean hasNext() { return false; } public Object next() { return null; } public void remove() {} }',
                'game/FaceExt.java': 'package game; public interface FaceExt extends java.util.Iterator<Object> '
                    '{ default void remove() {} }',
                'game/ExtApi.java': 'package game; public class ExtApi implements FaceExt { '
                    'public boolean hasNext() { return false; } public Object next() { return null; } }',
                'app/Caller.java': 'package app; public class Caller { public static void main(String[] args) { '
                    'try { new game.Api().remove(); } catch (UnsupportedOperationException expected) {} } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-cp', str(root), 'app.Caller'], check=True, capture_output=True)
            face = root/'game/Face.java'
            face.write_text('package game; public interface Face { default void remove() {} }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(face)], check=True, capture_output=True)
            result = subprocess.run([java, '-cp', str(root), 'app.Caller'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('IncompatibleClassChangeError', result.stderr)
            nodes = {}
            for path in (root/'game').glob('*.class'):
                node = jvm_linkage.parse(path.read_bytes())
                nodes[node['name']] = dict(node, origin='game')
            with self.assertRaisesRegex(ValueError, 'unresolved platform interface'):
                jvm_linkage.resolve_member('game/Api', 'method', 'remove', '()V', nodes.get)
            self.assertEqual(jvm_linkage.resolve_member('game/OwnApi', 'method', 'remove', '()V', nodes.get)[0],
                             'game/OwnApi')
            self.assertEqual(jvm_linkage.resolve_member('game/ExtApi', 'method', 'remove', '()V', nodes.get)[0],
                             'game/FaceExt')


if __name__ == '__main__':
    unittest.main()
