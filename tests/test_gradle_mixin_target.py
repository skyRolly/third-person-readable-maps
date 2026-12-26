"""Run the real Gradle handler check on isolated compiled class fixtures."""
import os
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
import unittest
from zipfile import ZipFile

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]


def groovy_path_literal(path):
    # A Groovy single-quoted string allows Unicode but requires backslash and quote escapes.
    value = path.as_posix().replace('\\', '\\\\').replace("'", "\\'")
    return "'" + value + "'"


def fixture_build_script(asm, tree, verification):
    return (
        "buildscript { dependencies { classpath files(" + groovy_path_literal(asm) + ", " +
        groovy_path_literal(tree) + ") } }\n"
        "plugins { id 'java' }\nversion = 'fixture'\n"
        "dependencies { compileOnly files('target.jar') }\n"
        "apply from: " + groovy_path_literal(verification) + "\n")


class GradleMixinTargetTests(unittest.TestCase):
    def test_generated_script_preserves_unicode_and_escapes_path_literals(self):
        base = PurePosixPath("/tmp/crème's")
        script = fixture_build_script(base / 'asm.jar', base / 'asm-tree.jar', base / 'verification.gradle')
        self.assertIn("files('/tmp/crème\\'s/asm.jar', '/tmp/crème\\'s/asm-tree.jar')", script)
        self.assertIn("apply from: '/tmp/crème\\'s/verification.gradle'", script)
        with tempfile.TemporaryDirectory(prefix="mixin-target-crème's-") as temporary:
            generated = Path(temporary) / 'build.gradle'
            generated.write_text(script, encoding='utf-8', newline='\n')
            self.assertEqual(generated.read_bytes(), script.encode('utf-8'))

    def test_exactly_one_valid_void_handler_is_required(self):
        gradle = os.environ.get('TEST_GRADLE_EXECUTABLE')
        javac = java_toolchain.which('javac')
        if not gradle or not Path(gradle).is_file() or not javac:
            self.skipTest('an explicit Gradle executable and JDK are required')
        gradle = str(Path(gradle).resolve())
        gradle_lib = Path(gradle).parents[1] / 'lib'
        asm = list(gradle_lib.glob('asm-[0-9]*.jar'))
        tree = list(gradle_lib.glob('asm-tree-[0-9]*.jar'))
        if len(asm) != 1 or len(tree) != 1:
            self.skipTest('the selected Gradle distribution must contain ASM and ASM tree')
        verification = Path(os.environ.get('TEST_MIXIN_VERIFICATION_SCRIPT',
                                           str(ROOT / 'gradle/verification.gradle'))).resolve()
        with tempfile.TemporaryDirectory(prefix='mixin-target-control-') as temporary:
            project = Path(temporary)
            sources = project / 'sources'
            classes = project / 'build/classes/java/main'
            source_text = {
                'org/spongepowered/asm/mixin/Mixin.java':
                    'package org.spongepowered.asm.mixin; import java.lang.annotation.*; '
                    '@Retention(RetentionPolicy.RUNTIME) @Target(ElementType.TYPE) '
                    'public @interface Mixin { Class<?>[] value(); }',
                'org/spongepowered/asm/mixin/injection/Inject.java':
                    'package org.spongepowered.asm.mixin.injection; import java.lang.annotation.*; '
                    '@Retention(RetentionPolicy.RUNTIME) @Target(ElementType.METHOD) '
                    'public @interface Inject { String[] method(); }',
                'org/spongepowered/asm/mixin/injection/callback/CallbackInfo.java':
                    'package org.spongepowered.asm.mixin.injection.callback; public class CallbackInfo {}',
                'fixture/Target.java': 'package fixture; public class Target { public void call(int value) {} }',
            }
            for name, text in source_text.items():
                path = sources / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='ascii')
            mixin = sources / 'tech/rolly/thirdpersonreadablemaps/mixin/ReadableMapLayerMixin.java'
            mixin.parent.mkdir(parents=True)
            (project / 'settings.gradle').write_text("rootProject.name = 'fixture'\n", encoding='ascii')
            (project / 'gradle.properties').write_text('minecraft_version=fixture\nloader_version=fixture\n', encoding='ascii')
            (project / 'build.gradle').write_text(
                fixture_build_script(asm[0], tree[0], verification), encoding='utf-8', newline='\n')
            env = {key: value for key, value in os.environ.items()
                   if key.upper() in ('PATH', 'JAVA_HOME', 'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR',
                                      'LANG', 'LC_ALL', 'LC_CTYPE')}
            env['GRADLE_USER_HOME'] = str(project / 'gradle-home')
            for mode, expected in (('valid', None), ('multiple', 'Expected exactly one map injection handler'),
                                   ('nonvoid', 'Mixin injection handler must return void')):
                with self.subTest(mode=mode):
                    first = ('public int first(int v, CallbackInfo c) { return 0; }' if mode == 'nonvoid' else
                             'public void first(int v, CallbackInfo c) {}')
                    second = ('@Inject(method={"call"}) public void second(int v, CallbackInfo c) {}'
                              if mode == 'multiple' else '')
                    mixin.write_text('package tech.rolly.thirdpersonreadablemaps.mixin; '
                                     'import org.spongepowered.asm.mixin.Mixin; '
                                     'import org.spongepowered.asm.mixin.injection.Inject; '
                                     'import org.spongepowered.asm.mixin.injection.callback.CallbackInfo; '
                                     '@Mixin({fixture.Target.class}) public class ReadableMapLayerMixin { '
                                     '@Inject(method={"call"}) ' + first + second + ' }', encoding='ascii')
                    files = [str(path) for path in sources.rglob('*.java')]
                    subprocess.run([javac, '--release', '8', '-d', str(classes), *files],
                                   check=True, capture_output=True, timeout=60)
                    with ZipFile(project / 'target.jar', 'w') as jar:
                        jar.write(classes / 'fixture/Target.class', 'fixture/Target.class')
                    result = subprocess.run([gradle, '--offline', '--no-daemon', '--rerun-tasks',
                                             'verifyMixinTarget', '-x', 'classes', '-x', 'compileJava'],
                                            cwd=project, env=env, capture_output=True, text=True, timeout=120)
                    if expected is None:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(expected, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
