"""A directly declared member does not make an unloadable owner valid."""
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


class MemberOwnerHierarchyTests(unittest.TestCase):
    def test_game_owner_with_missing_selected_library_superclass(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'org/joml/Base.java': 'package org.joml; public class Base {}',
                'com/mojang/math/Api.java': 'package com.mojang.math; public class Api extends org.joml.Base '
                    '{ public static void run() {} }',
                'app/Caller.java': 'package app; public class Caller { public static void main(String[] args) { '
                    'com.mojang.math.Api.run(); } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-cp', str(root), 'app.Caller'], check=True, capture_output=True)
            library = jvm_linkage.parse((root/'org/joml/Base.class').read_bytes())
            caller = jvm_linkage.parse((root/'app/Caller.class').read_bytes())
            game_path = root/'game.jar'
            with ZipFile(game_path, 'w') as jar:
                jar.write(root/'com/mojang/math/Api.class', 'com/mojang/math/Api.class')
            with ZipFile(game_path) as game:
                for available in (True, False):
                    library_lookup = lambda name: dict(library, origin='library:fixture') if available and name == 'org/joml/Base' else None
                    lookup = game_linkage.make_class_lookup({'app/Caller': caller}, game, {}, {}, {}, 'fixture', library_lookup)
                    if available:
                        self.assertTrue(game_linkage.resolve_game_reference('method', 'com/mojang/math/Api',
                                                                            'run', '()V', lookup, {'app/Caller': caller}, {}))
                        self.assertGreater(game_linkage.verify_game_instructions({'app/Caller': caller}, {}, game,
                                                                                 {}, {}, {}, 'fixture', class_lookup=lookup), 0)
                    else:
                        with self.assertRaisesRegex(ValueError, 'missing direct supertype: org/joml/Base'):
                            game_linkage.resolve_game_reference('method', 'com/mojang/math/Api', 'run', '()V',
                                                                lookup, {'app/Caller': caller}, {})
                        with self.assertRaisesRegex(ValueError, 'missing direct supertype: org/joml/Base'):
                            game_linkage.verify_game_instructions({'app/Caller': caller}, {}, game,
                                                                  {}, {}, {}, 'fixture', class_lookup=lookup)
            (root/'org/joml/Base.class').unlink()
            result = subprocess.run([java, '-cp', str(root), 'app.Caller'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('NoClassDefFoundError', result.stderr)


if __name__ == '__main__':
    unittest.main()
