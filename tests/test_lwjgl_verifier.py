import hashlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

import java_toolchain

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import game_linkage
from verify_supported_apis import verify_lwjgl_member, verify_lwjgl_references

REF = ('method', 'org/lwjgl/opengl/GL11', 'glIsEnabled', '(I)Z')


class LwjglReferenceTests(unittest.TestCase):
    def node(self, descriptor='(I)Z', access=9):
        return {'name': REF[1], 'super': 'java/lang/Object', 'interfaces': [],
                'members': [{'kind': 'method', 'name': 'glIsEnabled',
                                            'descriptor': descriptor, 'access': access}]}

    def test_accepts_public_static_exact_descriptor(self):
        verify_lwjgl_member(REF, '1.14', lambda name: self.node() if name == REF[1] else None)

    def test_rejects_missing_or_wrong_descriptor(self):
        for node in (None, self.node('(I)V')):
            with self.subTest(node=node), self.assertRaises(ValueError):
                verify_lwjgl_member(REF, '1.14', lambda name: node if name == REF[1] else None)

    def test_rejects_non_public_or_instance_method(self):
        for access in (8, 1):
            with self.subTest(access=access), self.assertRaises(ValueError):
                verify_lwjgl_member(REF, '1.14', lambda name: self.node(access=access) if name == REF[1] else None)

    def test_selected_core_and_opengl_archives_cover_constant_pool_references(self):
        javac = java_toolchain.which('javac')
        if not javac:
            self.skipTest('javac is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'org/lwjgl/BufferUtils.java': 'package org.lwjgl; public class BufferUtils { public static void create() {} }',
                'org/lwjgl/Base.java': 'package org.lwjgl; public class Base { public long address() { return 0; } }',
                'org/lwjgl/Child.java': 'package org.lwjgl; public class Child extends Base {}',
                'org/lwjgl/opengl/GL11.java': 'package org.lwjgl.opengl; public class GL11 { '
                    'public static boolean glIsEnabled(int x) { return true; } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)

            def archive(*names):
                data = io.BytesIO()
                with ZipFile(data, 'w') as jar:
                    for name in names:
                        jar.write(root/(name + '.class'), name + '.class')
                return data.getvalue()
            core = archive('org/lwjgl/BufferUtils', 'org/lwjgl/Base', 'org/lwjgl/Child')
            gl = archive('org/lwjgl/opengl/GL11')
            empty = archive()
            payloads = {'core': core, 'gl': gl, 'missing': empty}
            def item(coordinate, key, rules=None):
                data = payloads[key]
                result = {'name': coordinate, 'downloads': {'artifact': {
                    'url': key, 'sha1': hashlib.sha1(data).hexdigest(), 'size': len(data)}}}
                if rules is not None:
                    result['rules'] = rules
                return result
            non_osx = [{'action': 'allow'}, {'action': 'disallow', 'os': {'name': 'osx'}}]
            osx = [{'action': 'allow', 'os': {'name': 'osx'}}]
            metadata = {'libraries': [item('org.lwjgl:lwjgl:3.2.1', 'core'),
                                      item('org.lwjgl:lwjgl-opengl:3.2.1', 'gl', non_osx),
                                      item('org.lwjgl:lwjgl-opengl:3.2.1', 'missing', osx),
                                      item('org.lwjgl:lwjgl-opengl:1.0', 'missing', [{'action': 'disallow'}])]}
            requested = []
            def fetch(artifact):
                requested.append(artifact['url'])
                return payloads[artifact['url']]
            runtime = game_linkage.RuntimeLibraries(metadata, fetch, 'fixture')
            mod = {'app/Caller': {'classes': {'org/lwjgl/BufferUtils', 'org/lwjgl/opengl/GL11', 'org/lwjgl/Child'},
                                  'refs': {('method', 'org/lwjgl/BufferUtils', 'create', '()V'), REF,
                                           ('method', 'org/lwjgl/Child', 'address', '()J')}}}
            runtime.select('linux')
            self.assertEqual(verify_lwjgl_references(mod, 'linux', runtime.lookup), 3)
            self.assertEqual(set(requested), {'core', 'gl'})
            runtime.select('osx')
            with self.assertRaisesRegex(ValueError, 'missing LWJGL class'):
                verify_lwjgl_references(mod, 'osx', runtime.lookup)

            duplicate = io.BytesIO()
            with ZipFile(duplicate, 'w') as jar:
                for name in ('org/lwjgl/BufferUtils', 'org/lwjgl/Base', 'org/lwjgl/Child', 'org/lwjgl/opengl/GL11'):
                    jar.write(root/(name + '.class'), name + '.class')
            payloads['duplicate-core'] = duplicate.getvalue()
            duplicate_metadata = {'libraries': [item('org.lwjgl:lwjgl:3.2.1', 'duplicate-core'),
                                                item('org.lwjgl:lwjgl-opengl:3.2.1', 'gl')]}
            duplicate_runtime = game_linkage.RuntimeLibraries(duplicate_metadata, fetch, 'fixture')
            with self.assertRaisesRegex(ValueError, 'duplicate class across selected library archives'):
                verify_lwjgl_references(mod, 'linux', duplicate_runtime.lookup)



if __name__ == '__main__':
    unittest.main()
