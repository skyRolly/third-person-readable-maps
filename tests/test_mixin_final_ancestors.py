"""Mixin declarations cannot override inherited final methods."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage
import jvm_linkage


class MixinFinalAncestorTests(unittest.TestCase):
    def test_inherited_final_method_and_opaque_platform_ancestor(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'com/mojang/math/Base.java': 'package com.mojang.math; public class Base { public void clash() {} }',
                'com/mojang/math/Target.java': 'package com.mojang.math; public class Target extends Base {}',
                'com/mojang/math/OpaqueTarget.java': 'package com.mojang.math; public class OpaqueTarget extends RuntimeException {}',
                'app/Mixin.java': 'package app; public class Mixin { public void clash() {} }',
                'app/PrivateMixin.java': 'package app; public class PrivateMixin { private void clash() {} }',
                'app/Combined.java': 'package app; public class Combined extends com.mojang.math.Base { '
                    'public void clash() {} public static void main(String[] args) { new Combined().clash(); } }',
            }
            paths = []
            for name, contents in sources.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(contents, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            valid = subprocess.run([java, '-cp', str(root), 'app.Combined'], capture_output=True, text=True)
            self.assertEqual(valid.returncode, 0, valid.stderr)
            nodes = {}
            for path in root.rglob('*.class'):
                node = jvm_linkage.parse(path.read_bytes())
                nodes[node['name']] = dict(node, origin='candidate' if node['name'].startswith('app/') else 'game')
            mixin, target = 'app/Mixin', 'com/mojang/math/Target'
            game_linkage.validate_product_hierarchies({mixin: nodes[mixin]}, {mixin: target}, nodes.get, 'fixture')
            ordinary = 'app/Combined'
            game_linkage.validate_product_hierarchies({ordinary: nodes[ordinary]}, {}, nodes.get, 'fixture')
            base = root / 'com/mojang/math/Base.java'
            base.write_text('package com.mojang.math; public class Base { public final void clash() {} }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(base)], check=True, capture_output=True)
            broken = subprocess.run([java, '-cp', str(root), 'app.Combined'], capture_output=True, text=True)
            self.assertNotEqual(broken.returncode, 0)
            self.assertRegex(broken.stderr, 'final method|overrides final')
            nodes['com/mojang/math/Base'] = dict(jvm_linkage.parse((root / 'com/mojang/math/Base.class').read_bytes()),
                                                origin='game')
            with self.assertRaisesRegex(ValueError, 'Mixin.*clash.*com/mojang/math/Base'):
                game_linkage.validate_product_hierarchies({mixin: nodes[mixin]}, {mixin: target}, nodes.get, 'fixture')
            with self.assertRaisesRegex(ValueError, 'Candidate.*clash.*com/mojang/math/Base'):
                game_linkage.validate_product_hierarchies({ordinary: nodes[ordinary]}, {}, nodes.get, 'fixture')
            private = 'app/PrivateMixin'
            # Private declarations do not override inherited final methods,
            # but they can still hide the original class-owned binding.
            with self.assertRaisesRegex(ValueError, 'unproven symbolic dispatch with contributed private method: clash'):
                game_linkage.validate_product_hierarchies({private: nodes[private]}, {private: target}, nodes.get, 'fixture')
            fresh_private = dict(nodes[private], members=[dict(m, name='freshHelper') if m['name'] == 'clash'
                                                        else m for m in nodes[private]['members']])
            game_linkage.validate_product_hierarchies({private: fresh_private}, {private: target}, nodes.get, 'fixture')
            base.write_text('package com.mojang.math; public class Base { private final void clash() {} }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(base)], check=True, capture_output=True)
            valid = subprocess.run([java, '-cp', str(root), 'app.Combined'], capture_output=True, text=True)
            self.assertEqual(valid.returncode, 0, valid.stderr)
            nodes['com/mojang/math/Base'] = dict(jvm_linkage.parse((root / 'com/mojang/math/Base.class').read_bytes()),
                                                origin='game')
            # A private final ancestor is not overridden, but moving its
            # symbolic binding to the new public Mixin declaration can still
            # redirect calls owned by the original declaring class.
            game_linkage.validate_final_ancestors(mixin, nodes[mixin], nodes[target], nodes.get, 'Mixin')
            with self.assertRaisesRegex(ValueError, 'changed symbolic dispatch from private ancestor method'):
                game_linkage.validate_product_hierarchies({mixin: nodes[mixin]}, {mixin: target}, nodes.get, 'fixture')
            game_linkage.validate_product_hierarchies({ordinary: nodes[ordinary]}, {}, nodes.get, 'fixture')
            opaque = 'com/mojang/math/OpaqueTarget'
            with self.assertRaisesRegex(ValueError, 'unresolved platform superclass'):
                game_linkage.validate_product_hierarchies({mixin: nodes[mixin]}, {mixin: opaque}, nodes.get, 'fixture')
            # No platform metadata proves that an inherited method is
            # absent, even for a private declaration that cannot override.
            with self.assertRaisesRegex(ValueError, 'unproven symbolic baseline class: java/lang/RuntimeException'):
                game_linkage.validate_product_hierarchies({private: nodes[private]}, {private: opaque}, nodes.get, 'fixture')
            object_final = dict(nodes[mixin], members=[dict(m) for m in nodes[mixin]['members']])
            method = next(m for m in object_final['members'] if m['name'] == 'clash')
            method.update(name='getClass', descriptor='()Ljava/lang/Class;')
            plain_target = dict(nodes[target], super='java/lang/Object')
            lookup = dict(nodes, **{target: plain_target}).get
            with self.assertRaisesRegex(ValueError, 'Mixin.*getClass.*java/lang/Object'):
                game_linkage.validate_product_hierarchies({mixin: object_final}, {mixin: target}, lookup, 'fixture')


if __name__ == '__main__':
    unittest.main()
