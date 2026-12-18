"""Opaque platform interfaces can change the JVM's field resolution order."""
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


class UnresolvedFieldTests(unittest.TestCase):
    def test_platform_interface_precedes_inherited_field(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'com/mojang/math/Parent.java': 'package com.mojang.math; public class Parent { public int WIDTH = 2; }',
                'com/mojang/math/Base.java': 'package com.mojang.math; public class Base extends Parent {}',
                'com/mojang/math/Own.java': 'package com.mojang.math; public class Own extends Parent implements java.awt.image.ImageObserver { '
                    'public int WIDTH = 3; public boolean imageUpdate(java.awt.Image i, int f, int x, int y, int w, int h) { return false; } }',
                'app/Caller.java': 'package app; public class Caller { public static void main(String[] args) { '
                    'System.out.println(new com.mojang.math.Base().WIDTH); } }',
            }
            paths = []
            for name, source in sources.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-cp', str(root), 'app.Caller'], check=True, capture_output=True)
            base = root / 'com/mojang/math/Base.java'
            base.write_text('package com.mojang.math; public class Base extends Parent implements java.awt.image.ImageObserver { '
                            'public boolean imageUpdate(java.awt.Image i, int f, int x, int y, int w, int h) { return false; } }',
                            encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(base)],
                           check=True, capture_output=True)
            result = subprocess.run([java, '-cp', str(root), 'app.Caller'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('IncompatibleClassChangeError', result.stderr)
            nodes = {}
            for path in root.rglob('*.class'):
                node = jvm_linkage.parse(path.read_bytes())
                nodes[node['name']] = dict(node, origin='game')
            own = jvm_linkage.resolve_member('com/mojang/math/Own', 'field', 'WIDTH', 'I', nodes.get)
            self.assertEqual(own[0], 'com/mojang/math/Own')
            with self.assertRaisesRegex(ValueError, 'unresolved platform ancestor can shadow field'):
                jvm_linkage.resolve_member('com/mojang/math/Base', 'field', 'WIDTH', 'I', nodes.get)
            game = root / 'game.jar'
            with ZipFile(game, 'w') as jar:
                for path in (root / 'com/mojang/math').glob('*.class'):
                    jar.write(path, str(path.relative_to(root)))
            caller = dict(nodes['app/Caller'], origin='candidate')
            with ZipFile(game) as jar, self.assertRaisesRegex(ValueError, 'unresolved platform ancestor'):
                game_linkage.verify_game_instructions({'app/Caller': caller}, {}, jar, {}, {}, {}, 'fixture')


if __name__ == '__main__':
    unittest.main()
