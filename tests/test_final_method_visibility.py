"""Final package-private methods only constrain applicable runtime packages."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import java_toolchain
import copy

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage
import jvm_linkage


class FinalMethodVisibilityTests(unittest.TestCase):
    def test_candidate_subclass_of_target_cannot_override_contributed_final(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'base/Target.java': 'package base; public class Target {}',
                'app/Child.java': 'package app; public class Child extends base.Target { '
                    'public void helper() {} public static void main(String[] args) {} }',
                'app/SafeChild.java': 'package app; public class SafeChild extends base.Target { '
                    'public void other() {} public static void main(String[] args) {} }',
                'app/Mixin.java': 'package app; public class Mixin { public final void helper() {} }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Child'], check=True, capture_output=True)
            target_class = (root/'base/Target.class').read_bytes()
            target = root/'base/Target.java'
            target.write_text('package base; public class Target { public final void helper() {} }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(target)], check=True, capture_output=True)
            subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.SafeChild'], check=True, capture_output=True)
            result = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Child'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('IncompatibleClassChangeError', result.stderr)
            nodes = {'base/Target': dict(jvm_linkage.parse(target_class), origin='game')}
            for name in ('app/Child', 'app/SafeChild', 'app/Mixin'):
                nodes[name] = dict(jvm_linkage.parse((root/(name + '.class')).read_bytes()), origin='candidate')
            targets = {'app/Mixin': 'base/Target'}
            safe = {name: nodes[name] for name in ('app/Mixin', 'app/SafeChild')}
            game_linkage.validate_product_hierarchies(safe, targets, nodes.get, 'fixture')
            invalid = {**safe, 'app/Child': nodes['app/Child']}
            with self.assertRaisesRegex(ValueError, 'final method on base/Target'):
                game_linkage.validate_product_hierarchies(invalid, targets, nodes.get, 'fixture')
            # A renamed injector does not contribute its original final name.
            renamed = copy.deepcopy(invalid)
            helper = next(m for m in renamed['app/Mixin']['members'] if m['name'] == 'helper')
            helper['annotations']['Lorg/spongepowered/asm/mixin/injection/Inject;'] = {}
            helper['visible_annotations'] = {'Lorg/spongepowered/asm/mixin/injection/Inject;': {}}
            game_linkage.validate_product_hierarchies(renamed, targets, nodes.get, 'fixture')

            # A second Mixin's renamed handler cannot override the first
            # Mixin's contributed final method on a superclass target.
            descendant_target = dict(nodes['app/SafeChild'], origin='game')
            descendant_mixin = dict(copy.deepcopy(nodes['app/Mixin']), name='app/DescendantMixin')
            descendant_nodes = {**nodes, 'app/SafeChild': descendant_target,
                                'app/DescendantMixin': descendant_mixin}
            descendant_mod = {'app/Mixin': nodes['app/Mixin'], 'app/DescendantMixin': descendant_mixin}
            descendant_targets = {'app/Mixin': 'base/Target', 'app/DescendantMixin': 'app/SafeChild'}
            with self.assertRaisesRegex(ValueError, 'final method on base/Target'):
                game_linkage.validate_product_hierarchies(descendant_mod, descendant_targets,
                                                          descendant_nodes.get, 'fixture')
            for mode in ('visible', 'invisible', 'synthetic'):
                changed = copy.deepcopy(descendant_mod)
                method = next(m for m in changed['app/DescendantMixin']['members'] if m['name'] == 'helper')
                if mode == 'synthetic':
                    method['access'] |= 0x1000
                else:
                    method['annotations']['Lorg/spongepowered/asm/mixin/injection/Inject;'] = {}
                    if mode == 'visible':
                        method['visible_annotations'] = {'Lorg/spongepowered/asm/mixin/injection/Inject;': {}}
                if mode != 'visible':
                    # Public synthetic methods and invisible injector
                    # lookalikes may retain their source name.
                    with self.assertRaisesRegex(ValueError, 'final method on base/Target'):
                        game_linkage.validate_product_hierarchies(changed, descendant_targets, descendant_nodes.get, 'fixture')
                else:
                    game_linkage.validate_product_hierarchies(changed, descendant_targets, descendant_nodes.get, 'fixture')

                # A source-name collision on the target itself is likewise
                # harmless for a method whose name is not retained there.
                direct_target = copy.deepcopy(nodes['base/Target'])
                direct_target['members'].append(copy.deepcopy(method))
                direct_nodes = {**descendant_nodes, 'base/Target': direct_target}
                if mode != 'visible':
                    with self.assertRaisesRegex(ValueError, 'Mixin member collision'):
                        game_linkage.validate_product_hierarchies({'app/DescendantMixin': changed['app/DescendantMixin']},
                            {'app/DescendantMixin': 'base/Target'}, direct_nodes.get, 'fixture')
                else:
                    game_linkage.validate_product_hierarchies({'app/DescendantMixin': changed['app/DescendantMixin']},
                        {'app/DescendantMixin': 'base/Target'}, direct_nodes.get, 'fixture')

    def test_package_private_final_method_in_same_and_different_packages(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'base/Base.java': 'package base; public class Base { void clash() {} }',
                'base/SameTarget.java': 'package base; public class SameTarget extends Base {}',
                'base/SameChild.java': 'package base; public class SameChild extends Base { '
                    'public void clash() {} public static void main(String[] args) {} }',
                'app/Target.java': 'package app; public class Target extends base.Base {}',
                'app/Child.java': 'package app; public class Child extends base.Base { '
                    'public void clash() {} public static void main(String[] args) {} }',
                'app/Mixin.java': 'package app; public class Mixin { public void clash() {} }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            base = root/'base/Base.java'
            base.write_text('package base; public class Base { final void clash() {} }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(base)], check=True, capture_output=True)
            subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Child'], check=True, capture_output=True)
            result = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'base.SameChild'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('IncompatibleClassChangeError', result.stderr)
            nodes = {}
            for path in root.rglob('*.class'):
                node = jvm_linkage.parse(path.read_bytes())
                nodes[node['name']] = dict(node, origin='candidate' if node['name'].startswith('app/') else 'game')
            nodes['base/SameChild']['origin'] = 'candidate'
            # Model the target as a game class; the Mixin's effective package is the target's package.
            nodes['app/Target']['origin'] = 'game'
            game_linkage.validate_product_hierarchies({'app/Child': nodes['app/Child']}, {}, nodes.get, 'fixture')
            game_linkage.validate_product_hierarchies({'app/Mixin': nodes['app/Mixin']},
                                                      {'app/Mixin': 'app/Target'}, nodes.get, 'fixture')
            with self.assertRaisesRegex(ValueError, 'final method on base/Base'):
                game_linkage.validate_product_hierarchies({'base/SameChild': nodes['base/SameChild']}, {}, nodes.get, 'fixture')
            with self.assertRaisesRegex(ValueError, 'final method on base/Base'):
                game_linkage.validate_product_hierarchies({'app/Mixin': nodes['app/Mixin']},
                                                          {'app/Mixin': 'base/SameTarget'}, nodes.get, 'fixture')


if __name__ == '__main__':
    unittest.main()
