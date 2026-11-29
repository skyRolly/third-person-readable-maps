"""Resolve transformed Mixin calls using the target's merged interfaces."""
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


class ContributedInterfaceTests(unittest.TestCase):
    def test_merged_default_method_and_conflicting_defaults(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'app/Face.java': 'package app; public interface Face { default void run() {} }',
                'app/OtherFace.java': 'package app; public interface OtherFace { default void run() {} }',
                'app/Mixin.java': 'package app; public class Mixin implements Face { public void invoke() { this.run(); } }',
                'game/PlainTarget.java': 'package game; public class PlainTarget {}',
                'game/PositiveTarget.java': 'package game; public class PositiveTarget implements app.Face {}',
                'game/ConflictTarget.java': 'package game; public class ConflictTarget implements app.Face, app.OtherFace '
                    '{ public void run() {} }',
                'app/Runner.java': 'package app; public class Runner { public static void main(String[] args) { '
                    'new game.PositiveTarget().run(); new game.ConflictTarget().run(); } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-cp', str(root), 'app.Runner'], check=True, capture_output=True)
            conflict = root/'game/ConflictTarget.class'
            original = conflict.read_bytes()
            self.assertEqual(original.count(b'\x00\x03run'), 1)
            conflict.write_bytes(original.replace(b'\x00\x03run', b'\x00\x03own', 1))
            result = subprocess.run([java, '-cp', str(root), 'app.Runner'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('IncompatibleClassChangeError', result.stderr)

            def read(name, origin):
                node = jvm_linkage.parse((root/(name + '.class')).read_bytes())
                return dict(node, origin=origin)
            mixin, face = read('app/Mixin', 'candidate'), read('app/Face', 'candidate')
            other = read('app/OtherFace', 'game')
            plain = read('game/PlainTarget', 'game')
            conflict_node = read('game/ConflictTarget', 'game')
            # Model the target before the Mixin contributes Face.
            conflict_node['interfaces'] = ['app/OtherFace']
            nodes = {node['name']:node for node in (mixin, face, other, plain, conflict_node)}
            mod = {'app/Mixin':mixin, 'app/Face':face}
            with ZipFile(root/'empty.jar', 'w'):
                pass
            with ZipFile(root/'empty.jar') as game:
                targets = {'app/Mixin':'game/PlainTarget'}
                self.assertTrue(game_linkage.resolve_game_reference('method', 'app/Mixin', 'run', '()V',
                                                                    nodes.get, mod, targets))
                self.assertGreater(game_linkage.verify_game_instructions(mod, targets, game, {}, {}, {}, 'fixture',
                                                                         class_lookup=nodes.get), 0)
                self.assertEqual(nodes['game/PlainTarget']['interfaces'], [])
                targets = {'app/Mixin':'game/ConflictTarget'}
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.resolve_game_reference('method', 'app/Mixin', 'run', '()V', nodes.get, mod, targets)
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.verify_game_instructions(mod, targets, game, {}, {}, {}, 'fixture', class_lookup=nodes.get)
                self.assertEqual(nodes['game/ConflictTarget']['interfaces'], ['app/OtherFace'])
                extra = dict(mixin, name='app/AnotherMixin')
                with self.assertRaisesRegex(ValueError, 'unsupported multiple Mixins'):
                    game_linkage.merged_target_lookup('game/PlainTarget', {**mod, 'app/AnotherMixin': extra},
                                                     {'app/Mixin': 'game/PlainTarget',
                                                      'app/AnotherMixin': 'game/PlainTarget'}, nodes.get)


if __name__ == '__main__':
    unittest.main()
