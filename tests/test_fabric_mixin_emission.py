"""Compare the verifier with actual, isolated Fabric Knot/Mixin transformations.

These are linkage fixtures, not a Minecraft client or graphical acceptance test.
The synthetic bit is deliberately set on the *Mixin input*; Knot and Mixin then
produce the target class themselves. Artifact hashes are fixed independently of
the downloaded bytes and correspond to Loader 0.20.1's launcher metadata.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import urlopen
from zipfile import ZipFile

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage
import jvm_linkage

# Loader checksum: Fabric Maven. The other checksums and lengths are from
# https://meta.fabricmc.net/v2/versions/loader/1.19.3/0.20.1 .
ARTIFACTS = (
    ('net.fabricmc', 'fabric-loader', '0.20.1', 1988880, 'd0c5a082e07410aaff9de7ab196aa6b4236002870f9ba3ad5c1260fcce5110ad'),
    ('net.fabricmc', 'sponge-mixin', '0.17.5+mixin.0.8.7', 1551593, '03f0065023bfc3045d71bfb99872451d9ad5a0800a5a0dac34ab8c7d5c134f5d'),
    ('org.ow2.asm', 'asm', '9.10.1', 126151, 'ed825d10ab1399c8c0cb669e688cf0c8c82629b4c8399b58352b68e92ca10fcb'),
    ('org.ow2.asm', 'asm-analysis', '9.10.1', 35140, 'dede75a21306b65974ecd8f87114ff6970f09fb794157a4ca09ab25c888c2bfc'),
    ('org.ow2.asm', 'asm-commons', '9.10.1', 74840, '6d0abefb7cbf972ea16edb37ec14835372505063a45f976ab7ea889ed9497895'),
    ('org.ow2.asm', 'asm-tree', '9.10.1', 51958, '3dfb0d5b6a106cd40b5b250e39935fbf2f927f4477546a5369a3ac609cf0506b'),
    ('org.ow2.asm', 'asm-util', '9.10.1', 95628, '1bb99d091fba2597dc6d51193e9bbcf0d8447e7ed96bd8f0198b18152f09655c'),
)


def verified_artifact(spec, destination):
    group, name, version, size, digest = spec
    filename = f'{name}-{version}.jar'
    explicit = os.environ.get('MIXIN_RUNTIME_ARTIFACT_DIR')
    gradle_home = Path(os.environ.get('GRADLE_USER_HOME', Path.home() / '.gradle'))
    candidates = []
    if explicit:
        candidates.append(Path(explicit) / filename)
    cache = gradle_home / 'caches' / 'modules-2' / 'files-2.1' / group / name / version
    if cache.is_dir():
        candidates.extend(cache.glob('*/' + filename))
    for candidate in candidates:
        if candidate.is_file():
            data = candidate.read_bytes()
            if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
                raise ValueError('Mixin fixture artifact checksum mismatch: ' + str(candidate))
            path = destination / filename
            path.write_bytes(data)
            return path.resolve()
    if explicit:
        raise FileNotFoundError('missing pinned Mixin fixture artifact: ' + str(Path(explicit) / filename))
    url = f'https://maven.fabricmc.net/{group.replace(".", "/")}/{name}/{version}/{filename}'
    for attempt in range(3):
        try:
            with urlopen(url, timeout=30) as response:
                data = response.read(size + 1)
            break
        except (HTTPError, URLError) as exc:
            if attempt == 2 or (isinstance(exc, HTTPError) and exc.code not in (429, 500, 502, 503, 504)):
                raise
            time.sleep(attempt + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('Mixin fixture artifact checksum mismatch: ' + filename)
    path = destination / filename
    path.write_bytes(data)
    return path


def make_jar(path, classes, resources=None):
    with ZipFile(path, 'w') as archive:
        for file in sorted(classes.rglob('*.class')):
            archive.write(file, file.relative_to(classes).as_posix())
        for name, data in (resources or {}).items():
            archive.writestr(name, data)


class FixtureArtifactIntegrityTests(unittest.TestCase):
    def test_verified_cache_bytes_are_isolated_and_corruption_fails(self):
        data = b'verified fixture artifact'
        spec = ('fixture', 'artifact', '1', len(data), hashlib.sha256(data).hexdigest())
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache, destination = root / 'cache', root / 'destination'
            cache.mkdir()
            destination.mkdir()
            original = cache / 'artifact-1.jar'
            original.write_bytes(data)
            with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': str(cache)}):
                selected = verified_artifact(spec, destination)
                original.write_bytes(b'x' * len(data))
                self.assertEqual(selected.read_bytes(), data)
                self.assertNotEqual(selected, original)
                with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                    verified_artifact(spec, destination)


class FabricMixinEmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.javac, cls.java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not cls.javac or not cls.java:
            raise RuntimeError('a Java 8-capable compiler and runtime are required for the Mixin fixture')
        version = subprocess.run([cls.java, '-XshowSettings:properties', '-version'],
                                 capture_output=True, text=True, timeout=30)
        match = re.search(r'^\s*java\.specification\.version\s*=\s*(\S+)\s*$',
                          version.stdout + version.stderr, re.MULTILINE)
        if version.returncode or not match:
            raise RuntimeError('cannot determine the fixture runtime Java version')
        cls.java_major = int(match.group(1).split('.')[-1])
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.artifacts = [verified_artifact(spec, cls.root) for spec in ARTIFACTS]
        cls.classpath = os.pathsep.join(map(str, cls.artifacts))
        provider = cls.root / 'provider'
        provider.mkdir()
        fixture = ROOT / 'tests' / 'fabric_mixin_fixture'
        cls.compile([fixture / 'FixtureProvider.java', fixture / 'MarkSynthetic.java',
                     fixture / 'RewriteHandle.java'], provider, cls.classpath)
        cls.provider_jar = cls.root / 'provider.jar'
        make_jar(cls.provider_jar, provider, {
            'META-INF/services/net.fabricmc.loader.impl.game.GameProvider': 'fixtureprovider.FixtureProvider\n',
        })

    @classmethod
    def compile(cls, sources, destination, classpath):
        result = subprocess.run([cls.javac, '--release', '8', '-proc:none', '-Xlint:-options',
                                 '-cp', str(classpath), '-d', str(destination), *map(str, sources)],
                                capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise AssertionError('fixture compilation failed:\n' + result.stdout + result.stderr)

    def fixture(self, root, kind, *, metadata_bom=False, config_bom=False):
        game_src, mixin_src = root / 'game-src', root / 'mixin-src'
        game_classes, mixin_classes = root / 'game-classes', root / 'mixin-classes'
        for directory in (game_src / 'game', mixin_src / 'mixprobe', game_classes, mixin_classes):
            directory.mkdir(parents=True)
        abstract = kind == 'public_synthetic_abstract'
        sources = {
            'Face.java': 'package game; public interface Face { default void value() { System.out.println("default"); } }',
            'Target.java': 'package game; public ' + ('abstract ' if abstract else '') +
                           'class Target { public void tick() {} }',
            'Child.java': 'package game; public final class Child extends Target implements Face {}',
            'Runner.java': 'package game; public class Runner { public static void main(String[] args) { '
                'Child c = new Child(); c.tick(); if (args[0].equals("interface")) ((Face)c).value(); '
                'else if (args[0].equals("handle")) { Runnable r = c::value; r.run(); } else c.value(); } }',
        }
        for name, source in sources.items():
            (game_src / 'game' / name).write_text(source, encoding='utf-8')
        self.compile(sorted((game_src / 'game').glob('*.java')), game_classes, self.classpath)
        marker_cp = os.pathsep.join((str(self.provider_jar), self.classpath))
        rewritten = subprocess.run([self.java, '-cp', marker_cp, 'RewriteHandle',
                                    str(game_classes / 'game' / 'Runner.class')],
                                   capture_output=True, text=True, timeout=30)
        self.assertEqual(rewritten.returncode, 0, rewritten.stdout + rewritten.stderr)
        method = {
            'ordinary_private': 'private void value() {}',
            'private_synthetic': 'private void value() {}',
            'public_synthetic_abstract': 'public abstract void value();',
            'public_synthetic_concrete': 'public void value() { System.out.println("mixin"); }',
            'injector': '@org.spongepowered.asm.mixin.injection.Inject(method="tick()V", '
                        'at=@org.spongepowered.asm.mixin.injection.At("HEAD")) '
                        'private void onTick(org.spongepowered.asm.mixin.injection.callback.CallbackInfo ci) '
                        '{ System.out.println("injected"); }',
        }[kind]
        mixin = mixin_src / 'mixprobe' / 'ProbeMixin.java'
        mixin.write_text('package mixprobe; import org.spongepowered.asm.mixin.Mixin; '
                         '@Mixin(game.Target.class) public abstract class ProbeMixin { ' + method + ' }', encoding='utf-8')
        self.compile([mixin], mixin_classes, self.classpath + os.pathsep + str(game_classes))
        mixin_class = mixin_classes / 'mixprobe' / 'ProbeMixin.class'
        if 'synthetic' in kind:
            marker = subprocess.run([self.java, '-cp', marker_cp, 'MarkSynthetic', str(mixin_class)],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(marker.returncode, 0, marker.stdout + marker.stderr)
        make_jar(root / 'game.jar', game_classes)
        resources = {
            'fabric.mod.json': '{"schemaVersion":1,"id":"mixin_probe","version":"1.0.0",'
                               '"environment":"*","mixins":["probe.mixins.json"]}',
            'probe.mixins.json': '{"required":true,"minVersion":"0.8.7","compatibilityLevel":"JAVA_8",'
                                 '"package":"mixprobe","mixins":["ProbeMixin"]}',
        }
        for name, add_bom in (('fabric.mod.json', metadata_bom), ('probe.mixins.json', config_bom)):
            if add_bom:
                resources[name] = b'\xef\xbb\xbf' + resources[name].encode('utf-8')
        make_jar(root / 'mixin.jar', mixin_classes, resources)
        return game_classes, mixin_class

    def run_fixture(self, root, mode, transformed, *, java_properties=()):
        if transformed:
            cp = self.classpath + os.pathsep + str(self.provider_jar)
            command = [self.java, '-Xverify:all', *java_properties, '-Dfabric.addMods=' + str(root / 'mixin.jar'),
                       '-Dfixture.root=' + str(root), '-Dfixture.mode=' + mode,
                       '-Dmixin.debug.export=true', '-Dmixin.debug.export.decompile=false',
                       '-cp', cp, 'net.fabricmc.loader.impl.launch.knot.KnotClient']
        else:
            command = [self.java, '-Xverify:all', '-cp', str(root / 'game.jar'), 'game.Runner', mode]
        return subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=60)

    def test_loader_bom_scope_on_windows_compatible_encoding(self):
        for resource in ('metadata', 'mixin-config'):
            with self.subTest(resource=resource), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                self.fixture(root, 'public_synthetic_concrete', metadata_bom=resource == 'metadata',
                             config_bom=resource == 'mixin-config')
                result = self.run_fixture(root, 'interface', True,
                                          java_properties=('-Dfile.encoding=windows-1252',))
                if resource == 'metadata':
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn('\nmixin\n', result.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('Error parsing or using Mixin config probe.mixins.json', result.stderr)
                    self.assertIn('Expected BEGIN_OBJECT but was STRING', result.stderr)

    def test_emitted_private_and_synthetic_dispatch(self):
        for kind in ('ordinary_private', 'private_synthetic', 'public_synthetic_abstract',
                     'public_synthetic_concrete', 'injector'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                game_classes, mixin_class = self.fixture(root, kind)
                runner = jvm_linkage.parse((game_classes / 'game' / 'Runner.class').read_bytes())
                self.assertEqual((runner['major'], runner['minor']), (52, 0))
                self.assertTrue(any(u['owner'] == 'game/Child' and u['name'] == 'value' and
                                    u['source_kind'] == 'method_handle' and u['operation'] == 'invokevirtual'
                                    for u in runner['uses']))
                mod = {'mixprobe/ProbeMixin': jvm_linkage.parse(mixin_class.read_bytes())}
                self.assertEqual((mod['mixprobe/ProbeMixin']['major'], mod['mixprobe/ProbeMixin']['minor']), (52, 0))
                targets = {'mixprobe/ProbeMixin': 'game/Target'}
                with ZipFile(root / 'game.jar') as game:
                    lookup = game_linkage.make_class_lookup(mod, game, {}, {}, {}, 'fixture')
                    self.assertIsNone(game_linkage.resolve_symbolic_baseline('game/Target', 'value', '()V', lookup))
                    self.assertEqual(game_linkage.resolve_symbolic_baseline('game/Child', 'value', '()V', lookup)[0],
                                     'game/Face')
                    args = (mod, targets, game, {}, {}, {}, 'fixture')
                    if kind in ('ordinary_private', 'public_synthetic_abstract'):
                        message = ('unproven symbolic dispatch' if kind == 'ordinary_private' else
                                   'unproven concrete contributed interface implementation')
                        with self.assertRaisesRegex(ValueError, message + '.* from game/Child'):
                            game_linkage.verify_game_instructions(*args)
                        # The target alone is valid; deleting the archive scan
                        # must remove the Child-specific rejection.
                        with patch.object(game_linkage, 'game_descendants', return_value=[]):
                            game_linkage.verify_game_instructions(*args)
                    else:
                        game_linkage.verify_game_instructions(*args)
                for mode in ('direct', 'interface', 'handle'):
                    baseline = self.run_fixture(root, mode, False)
                    self.assertEqual(baseline.returncode, 0, baseline.stderr)
                    self.assertEqual(baseline.stdout.strip(), 'default')
                    result = self.run_fixture(root, mode, True)
                    output = result.stdout + result.stderr
                    # HotSpot 8 also selects the private method for this
                    # interface invocation; later tested runtimes dispatch
                    # that call to the default. Class-owned calls fail on all.
                    if kind == 'ordinary_private' and (mode != 'interface' or self.java_major == 8):
                        self.assertNotEqual(result.returncode, 0, output)
                        self.assertIn('IllegalAccessError', output)
                    elif kind == 'public_synthetic_abstract':
                        self.assertNotEqual(result.returncode, 0, output)
                        self.assertTrue('AbstractMethodError' in output or 'IncompatibleClassChangeError' in output,
                                        output)
                    else:
                        self.assertEqual(result.returncode, 0, output)
                        expected = 'mixin' if kind == 'public_synthetic_concrete' else 'default'
                        self.assertIn(expected, [line.strip() for line in output.splitlines()])
                        if kind == 'injector':
                            self.assertIn('injected', [line.strip() for line in output.splitlines()])
                emitted = jvm_linkage.parse((root / '.mixin.out' / 'class' / 'game' / 'Target.class').read_bytes())
                self.assertEqual((emitted['major'], emitted['minor']), (52, 0))
                methods = [m for m in emitted['members'] if m['kind'] == 'method' and m['name'] != '<init>']
                if kind == 'injector':
                    handler = next(m for m in methods if m['descriptor'] ==
                                   '(Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;)V')
                    self.assertNotEqual(handler['name'], 'onTick')
                elif kind == 'private_synthetic':
                    self.assertFalse(any(m['name'] == 'value' for m in methods))
                    self.assertTrue(any(m['access'] & 0x1002 == 0x1002 for m in methods))
                else:
                    value = next(m for m in methods if m['name'] == 'value' and m['descriptor'] == '()V')
                    if kind.startswith('public_synthetic'):
                        self.assertEqual(value['access'] & 0x1001, 0x1001)
                        self.assertEqual(bool(value['access'] & 0x0400), kind.endswith('abstract'))
                    else:
                        self.assertTrue(value['access'] & 0x0002)

    def test_real_mixin_class_owned_binding_changes(self):
        cases = ('instance_to_static', 'static_to_instance', 'abstract_loss',
                 'abstract_child_override', 'private_static_fresh', 'public_static_fresh')
        for kind in cases:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                game_src, mixin_src = root / 'game-src' / 'game', root / 'mixin-src' / 'mixprobe'
                game_classes, mixin_classes = root / 'game-classes', root / 'mixin-classes'
                for path in (game_src, mixin_src, game_classes, mixin_classes):
                    path.mkdir(parents=True)
                static_base = kind == 'static_to_instance'
                abstract = kind in ('abstract_loss', 'abstract_child_override')
                sources = {
                    'Base.java': 'package game; public class Base { public ' + ('static ' if static_base else '') +
                                 'void value() { System.out.println("base"); } }',
                    'Target.java': 'package game; public ' + ('abstract ' if abstract else '') + 'class Target extends Base {}',
                    'Child.java': 'package game; public final class Child extends Target { ' +
                                  ('public void value() { System.out.println("child"); }' if kind == 'abstract_child_override' else '') + ' }',
                    'Runner.java': 'package game; public class Runner { public static void main(String[] args) { ' +
                                   ('Target.value();' if static_base else 'new Child().value();') + ' } }',
                }
                for name, source in sources.items():
                    (game_src / name).write_text(source, encoding='utf-8')
                self.compile(sorted(game_src.glob('*.java')), game_classes, self.classpath)
                method = {
                    'instance_to_static': 'private static void value() {}',
                    'static_to_instance': 'public void value() {}',
                    'abstract_loss': 'public abstract void value();',
                    'abstract_child_override': 'public abstract void value();',
                    'private_static_fresh': 'private static void freshHelper() {}',
                    'public_static_fresh': 'public static void freshHelper() {}',
                }[kind]
                source = mixin_src / 'ProbeMixin.java'
                source.write_text('package mixprobe; import org.spongepowered.asm.mixin.Mixin; '
                                  '@Mixin(game.Target.class) public abstract class ProbeMixin { ' + method + ' }',
                                  encoding='utf-8')
                self.compile([source], mixin_classes, self.classpath + os.pathsep + str(game_classes))
                make_jar(root / 'game.jar', game_classes)
                make_jar(root / 'mixin.jar', mixin_classes, {
                    'fabric.mod.json': '{"schemaVersion":1,"id":"mixin_probe","version":"1.0.0",'
                                       '"environment":"*","mixins":["probe.mixins.json"]}',
                    'probe.mixins.json': '{"required":true,"minVersion":"0.8.7","compatibilityLevel":"JAVA_8",'
                                         '"package":"mixprobe","mixins":["ProbeMixin"]}',
                })
                mixin_name = 'mixprobe/ProbeMixin'
                mod = {mixin_name: jvm_linkage.parse((mixin_classes / (mixin_name + '.class')).read_bytes())}
                targets = {mixin_name: 'game/Target'}
                baseline = self.run_fixture(root, 'direct', False)
                self.assertEqual(baseline.returncode, 0, baseline.stderr)
                expected = 'child' if kind == 'abstract_child_override' else 'base'
                self.assertEqual(baseline.stdout.strip(), expected)
                with ZipFile(root / 'game.jar') as game:
                    args = (mod, targets, game, {}, {}, {}, 'fixture')
                    if kind == 'private_static_fresh':
                        game_linkage.verify_game_instructions(*args)
                    else:
                        message = {'instance_to_static': 'unproven symbolic dispatch with contributed private method',
                                   'static_to_instance': 'changed static/instance symbolic dispatch',
                                   'abstract_loss': 'unproven concrete class-owned dispatch',
                                   'abstract_child_override': 'unproven concrete class-owned dispatch',
                                   'public_static_fresh': 'unsupported non-private static Mixin method'}[kind]
                        with self.assertRaisesRegex(ValueError, message):
                            game_linkage.verify_game_instructions(*args)
                        if kind in ('instance_to_static', 'static_to_instance', 'abstract_loss',
                                    'abstract_child_override'):
                            check_dispatch = game_linkage.validate_transformed_descendant_defaults

                            def isolate_archive(receiver, *a, **kw):
                                if receiver == 'game/Target':
                                    return  # independently rejected above
                                return check_dispatch(receiver, *a, **kw)

                            with patch.object(game_linkage, 'validate_transformed_descendant_defaults',
                                              side_effect=isolate_archive) as dispatch:
                                if kind == 'abstract_child_override':
                                    game_linkage.verify_game_instructions(*args)
                                else:
                                    with self.assertRaisesRegex(ValueError, message + '.* from game/Child'):
                                        game_linkage.verify_game_instructions(*args)
                                    self.assertTrue(any(call.args[0] == 'game/Child' for call in dispatch.call_args_list))
                                    with patch.object(game_linkage, 'game_descendants', return_value=[]):
                                        game_linkage.verify_game_instructions(*args)
                        if kind == 'abstract_child_override':
                            raw = game_linkage.make_class_lookup(mod, game, {}, {}, {}, 'fixture')
                            merged = game_linkage.transformed_targets_lookup(mod, targets, raw)
                            changes = game_linkage.contribution_deltas(mod, targets, raw, merged)
                            # The child's own concrete declaration remains
                            # valid; the abstract target is still conservative
                            # because unscanned callers may invoke its super.
                            game_linkage.validate_transformed_descendant_defaults('game/Child', changes, merged, raw)
                transformed = self.run_fixture(root, 'direct', True)
                output = transformed.stdout + transformed.stderr
                if kind in ('private_static_fresh', 'abstract_child_override'):
                    self.assertEqual(transformed.returncode, 0, output)
                    self.assertIn(expected, [line.strip() for line in output.splitlines()])
                else:
                    self.assertNotEqual(transformed.returncode, 0, output)
                    expected_errors = ('non-private static method',) if kind == 'public_static_fresh' else (
                        'IllegalAccessError', 'IncompatibleClassChangeError', 'AbstractMethodError')
                    self.assertTrue(any(error in output for error in expected_errors), output)


if __name__ == '__main__':
    unittest.main()
