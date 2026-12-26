"""Mixin only treats runtime-visible injector annotations as handlers."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import game_linkage
import jvm_linkage

INJECT = 'Lorg/spongepowered/asm/mixin/injection/Inject;'


class MixinAnnotationVisibilityTests(unittest.TestCase):
    def test_visible_injector_and_invisible_lookalike(self):
        javac = java_toolchain.which('javac')
        if not javac:
            self.skipTest('JDK is required')
        for retention in ('RUNTIME', 'CLASS'):
            with self.subTest(retention=retention), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                sources = {
                    'org/spongepowered/asm/mixin/injection/At.java':
                        'package org.spongepowered.asm.mixin.injection; public @interface At { String value(); }',
                    'org/spongepowered/asm/mixin/injection/Inject.java':
                        'package org.spongepowered.asm.mixin.injection; import java.lang.annotation.*; '
                        '@Retention(RetentionPolicy.' + retention + ') @Target(ElementType.METHOD) '
                        'public @interface Inject { String[] method(); At[] at(); }',
                    'app/Mixin.java':
                        'package app; import org.spongepowered.asm.mixin.injection.*; public class Mixin { '
                        '@Inject(method="target", at=@At("HEAD")) public void handler() {} }',
                }
                paths = []
                for name, source in sources.items():
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
                node = jvm_linkage.parse((root/'app/Mixin.class').read_bytes())
                handler = next(member for member in node['members'] if member['name'] == 'handler')
                self.assertIn(INJECT, handler['annotations'])
                if retention == 'RUNTIME':
                    self.assertIn(INJECT, handler['visible_annotations'])
                    self.assertTrue(game_linkage.is_mixin_injector(handler))
                    game_linkage.validate_mixin_semantics({'app/Mixin': node}, {'app/Mixin': 'game/Target'})
                else:
                    self.assertNotIn(INJECT, handler['visible_annotations'])
                    self.assertFalse(game_linkage.is_mixin_injector(handler))
                    with self.assertRaisesRegex(ValueError, 'runtime-visible'):
                        game_linkage.validate_mixin_semantics({'app/Mixin': node}, {'app/Mixin': 'game/Target'})


if __name__ == '__main__':
    unittest.main()
