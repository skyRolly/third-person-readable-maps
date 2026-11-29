"""Final package-private methods only constrain applicable runtime packages."""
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


class FinalMethodVisibilityTests(unittest.TestCase):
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
