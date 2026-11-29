"""Resolve transformed Mixin calls using the target's merged interfaces."""
import copy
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
                'com/mojang/math/PlainTarget.java': 'package com.mojang.math; public class PlainTarget {}',
                'com/mojang/math/PositiveTarget.java': 'package com.mojang.math; public class PositiveTarget implements app.Face {}',
                'com/mojang/math/ConflictTarget.java': 'package com.mojang.math; public class ConflictTarget implements app.Face, app.OtherFace '
                    '{ public void run() {} }',
                'app/Runner.java': 'package app; public class Runner { public static void main(String[] args) { '
                    'new com.mojang.math.PositiveTarget().run(); new com.mojang.math.ConflictTarget().run(); } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-cp', str(root), 'app.Runner'], check=True, capture_output=True)
            conflict = root/'com/mojang/math/ConflictTarget.class'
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
            plain = read('com/mojang/math/PlainTarget', 'game')
            conflict_node = read('com/mojang/math/ConflictTarget', 'game')
            # Model the target before the Mixin contributes Face.
            conflict_node['interfaces'] = ['app/OtherFace']
            nodes = {node['name']:node for node in (mixin, face, other, plain, conflict_node)}
            mod = {'app/Mixin':mixin, 'app/Face':face}
            def target_owned(destination):
                clone = copy.deepcopy(mixin)
                uses = [u for u in clone['uses'] if u['owner'] == 'app/Mixin' and u['name'] == 'run']
                self.assertEqual(len(uses), 1)
                uses[0]['owner'] = destination
                return {'app/Mixin': clone, 'app/Face': face}
            with ZipFile(root/'empty.jar', 'w'):
                pass
            with ZipFile(root/'empty.jar') as game:
                targets = {'app/Mixin':'com/mojang/math/PlainTarget'}
                self.assertTrue(game_linkage.resolve_game_reference('method', 'app/Mixin', 'run', '()V',
                                                                    nodes.get, mod, targets))
                self.assertGreater(game_linkage.verify_game_instructions(mod, targets, game, {}, {}, {}, 'fixture',
                                                                         class_lookup=nodes.get), 0)
                target_mod = target_owned('com/mojang/math/PlainTarget')
                self.assertTrue(game_linkage.resolve_game_reference('method', 'com/mojang/math/PlainTarget',
                                                                    'run', '()V', nodes.get, target_mod, targets))
                self.assertGreater(game_linkage.verify_game_instructions(target_mod, targets, game, {}, {}, {}, 'fixture',
                                                                         class_lookup=nodes.get), 0)
                self.assertEqual(nodes['com/mojang/math/PlainTarget']['interfaces'], [])
                targets = {'app/Mixin':'com/mojang/math/ConflictTarget'}
                no_call = copy.deepcopy(mod)
                no_call['app/Mixin']['uses'] = []
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.validate_product_hierarchies(no_call, targets, nodes.get, 'fixture')
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.resolve_game_reference('method', 'app/Mixin', 'run', '()V', nodes.get, mod, targets)
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.verify_game_instructions(mod, targets, game, {}, {}, {}, 'fixture', class_lookup=nodes.get)
                target_mod = target_owned('com/mojang/math/ConflictTarget')
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.resolve_game_reference('method', 'com/mojang/math/ConflictTarget',
                                                        'run', '()V', nodes.get, target_mod, targets)
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.verify_game_instructions(target_mod, targets, game, {}, {}, {}, 'fixture', class_lookup=nodes.get)
                self.assertEqual(nodes['com/mojang/math/ConflictTarget']['interfaces'], ['app/OtherFace'])
                concrete_target = jvm_linkage.parse(original)
                concrete_target['interfaces'] = ['app/OtherFace']
                concrete_target['origin'] = 'game'
                concrete_nodes = {**nodes, 'com/mojang/math/ConflictTarget': concrete_target}
                game_linkage.validate_product_hierarchies(no_call, targets, concrete_nodes.get, 'fixture')
                concrete_mixin = copy.deepcopy(no_call)
                concrete_mixin['app/Mixin']['members'].append({'kind': 'method', 'name': 'run',
                                                              'descriptor': '()V', 'access': 1, 'annotations': {}})
                game_linkage.validate_product_hierarchies(concrete_mixin, targets, nodes.get, 'fixture')
                resolved_mod = target_owned('com/mojang/math/ConflictTarget')
                resolved_mod['app/Mixin']['members'].append({'kind': 'method', 'name': 'run',
                                                            'descriptor': '()V', 'access': 1, 'annotations': {}})
                resolved_lookup = lambda key: resolved_mod.get(key) or nodes.get(key)
                self.assertTrue(game_linkage.resolve_game_reference('method', 'com/mojang/math/ConflictTarget',
                                                                    'run', '()V', resolved_lookup, resolved_mod, targets))
                self.assertGreater(game_linkage.verify_game_instructions(resolved_mod, targets, game, {}, {}, {}, 'fixture',
                                                                         class_lookup=resolved_lookup), 0)
                self.assertFalse(any(m['name']=='run' for m in nodes['com/mojang/math/ConflictTarget']['members']))
                extra = dict(mixin, name='app/AnotherMixin')
                with self.assertRaisesRegex(ValueError, 'unsupported multiple Mixins'):
                    game_linkage.merged_target_lookup('com/mojang/math/PlainTarget', {**mod, 'app/AnotherMixin': extra},
                                                     {'app/Mixin': 'com/mojang/math/PlainTarget',
                                                      'app/AnotherMixin': 'com/mojang/math/PlainTarget'}, nodes.get)


if __name__ == '__main__':
    unittest.main()
