"""The handler negative control must never mutate the normal build tree."""
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import java_toolchain
import verify_mixin_handler_return as fixture
import jvm_linkage


class HandlerFixtureIsolationTests(unittest.TestCase):
    def test_control_and_interruption_leave_compiler_output_unchanged(self):
        javac = java_toolchain.which('javac')
        if not javac:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ('build.gradle', 'settings.gradle', 'gradle.properties', 'gradlew', 'gradlew.bat', 'LICENSE'):
                (root / name).write_text('fixture', encoding='utf-8')
                # Full validation captures source files read-only. The
                # isolated Gradle control must accept those copies and clean
                # up afterward, including Windows read-only attributes.
                (root / name).chmod(0o444)
            (root / 'gradle').mkdir()
            (root / 'src').mkdir()
            sources = {
                'org/spongepowered/asm/mixin/injection/Inject.java':
                    'package org.spongepowered.asm.mixin.injection; import java.lang.annotation.*; '
                    '@Retention(RetentionPolicy.RUNTIME) @Target(ElementType.METHOD) public @interface Inject {}',
                'app/Mixin.java': 'package app; import org.spongepowered.asm.mixin.injection.Inject; '
                    'public class Mixin { @Inject public void handler(int value) {} }',
            }
            paths = []
            for name, value in sources.items():
                path = root / 'sources' / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value, encoding='utf-8')
                paths.append(str(path))
            classes = root / 'build/classes/java/main'
            classes.mkdir(parents=True)
            subprocess.run([javac, '--release', '8', '-d', str(classes), *paths], check=True, capture_output=True)
            original = classes / 'app/Mixin.class'
            expected = original.read_bytes()
            workspaces = []
            def exercise(command, *, cwd, **kwargs):
                workspaces.append(cwd)
                self.assertNotEqual(cwd, root)
                self.assertEqual(original.read_bytes(), expected)
                node = jvm_linkage.parse((cwd / 'build/classes/java/main/app/Mixin.class').read_bytes())
                handler = next(m for m in node['members'] if m['name'] == 'handler')
                self.assertEqual(handler['descriptor'], '(I)I')
                return SimpleNamespace(returncode=1, stdout='Mixin injection handler must return void')
            with patch.object(fixture, 'ROOT', root), patch.object(fixture.subprocess, 'run', side_effect=exercise):
                fixture.run()
            self.assertEqual(original.read_bytes(), expected)
            self.assertTrue(all(not p.exists() for p in workspaces))
            interrupted = []
            def fail(command, *, cwd, **kwargs):
                interrupted.append(cwd)
                raise RuntimeError('interrupted')
            with patch.object(fixture, 'ROOT', root), patch.object(fixture.subprocess, 'run', side_effect=fail):
                with self.assertRaisesRegex(RuntimeError, 'interrupted'):
                    fixture.run()
            self.assertEqual(original.read_bytes(), expected)
            self.assertEqual(len(interrupted), 1)
            self.assertFalse(interrupted[0].exists())


if __name__ == '__main__':
    unittest.main()
