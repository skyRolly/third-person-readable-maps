"""Compare the verifier with actual, isolated Fabric Knot/Mixin transformations.

These are linkage fixtures, not a Minecraft client or graphical acceptance test.
Some synthetic controls deliberately set a bit on the Mixin input; bridge
controls use unmodified javac output. Knot and Mixin produce the target classes.
Artifact hashes are fixed independently of the downloaded bytes and correspond
to Loader 0.20.1's launcher metadata.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage
import jvm_linkage

from mixin_fixture_artifacts import ARTIFACTS, verified_artifact


def fixture_env():
    return {name: value for name, value in os.environ.items()
            if name.upper() not in ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN',
                            'GH_ENTERPRISE_TOKEN', 'GITHUB_API_TOKEN',
                            'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS',
                            'JDK_JAVAC_OPTIONS', 'CLASSPATH')}


def make_jar(path, classes, resources=None):
    with ZipFile(path, 'w') as archive:
        for file in sorted(classes.rglob('*.class')):
            archive.write(file, file.relative_to(classes).as_posix())
        for name, data in (resources or {}).items():
            archive.writestr(name, data)


def make_mixin_jar(root, classes, *, include_environment, metadata_bom=False, config_bom=False):
    """Keep common Loader/Mixin defaults while preserving explicit controls."""
    environment = '"environment":"*",' if include_environment else ''
    resources = {
        'fabric.mod.json': '{"schemaVersion":1,"id":"mixin_probe","version":"1.0.0",'
                           + environment + '"mixins":["probe.mixins.json"]}',
        'probe.mixins.json': '{"required":true,"minVersion":"0.8.7","compatibilityLevel":"JAVA_8",'
                             '"package":"mixprobe","mixins":["ProbeMixin"]}',
    }
    for name, add_bom in (('fabric.mod.json', metadata_bom), ('probe.mixins.json', config_bom)):
        if add_bom:
            resources[name] = b'\xef\xbb\xbf' + resources[name].encode('utf-8')
    make_jar(root / 'mixin.jar', classes, resources)


class FabricMixinEmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.javac = java_toolchain.which('javac')
        runtime_home = os.environ.get('MIXIN_RUNTIME_JAVA_HOME')
        cls.java = java_toolchain.which('java', home=runtime_home) if runtime_home else java_toolchain.which('java')
        if not cls.javac or not cls.java:
            raise RuntimeError('a modern compiler and an explicitly available runtime are required for the Mixin fixture')
        compiler = subprocess.run([cls.javac, '-version'], capture_output=True, text=True,
                                  timeout=30, env=fixture_env())
        compiler_match = re.search(r'javac\s+(?:1\.)?(\d+)', compiler.stdout + compiler.stderr)
        if compiler.returncode or not compiler_match or int(compiler_match.group(1)) < 9:
            raise RuntimeError('Mixin fixtures require javac 9 or newer to compile --release 8')
        version = subprocess.run([cls.java, '-XshowSettings:properties', '-version'],
                                 capture_output=True, text=True, timeout=30, env=fixture_env())
        match = re.search(r'^\s*java\.specification\.version\s*=\s*(\S+)\s*$',
                          version.stdout + version.stderr, re.MULTILINE)
        if version.returncode or not match:
            raise RuntimeError('cannot determine the fixture runtime Java version')
        cls.java_major = int(match.group(1).split('.')[-1])
        cls.runtime_description = version.stdout + version.stderr
        expected = os.environ.get('MIXIN_RUNTIME_EXPECTED_MAJOR')
        if expected and (not expected.isdigit() or int(expected) != cls.java_major):
            raise RuntimeError('unexpected Mixin fixture runtime version: expected ' + expected +
                               ', got ' + str(cls.java_major))
        print('Mixin fixture compiler ' + compiler_match.group(0) + '; runtime Java ' + str(cls.java_major), flush=True)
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
                                capture_output=True, text=True, timeout=60, env=fixture_env())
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
                                   capture_output=True, text=True, timeout=30, env=fixture_env())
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
                                    capture_output=True, text=True, timeout=30, env=fixture_env())
            self.assertEqual(marker.returncode, 0, marker.stdout + marker.stderr)
        make_jar(root / 'game.jar', game_classes)
        make_mixin_jar(root, mixin_classes, include_environment=True,
                       metadata_bom=metadata_bom, config_bom=config_bom)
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
        return subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=60, env=fixture_env())

    def test_mixin_minimum_version_component_boundary_on_pinned_runtime(self):
        for value, valid in (('0.8.6.32767', True), ('0.8.6.32768', False), ('0.7.32768', False)):
            with self.subTest(value=value), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                self.fixture(root, 'public_synthetic_concrete')
                with ZipFile(root / 'mixin.jar') as archive:
                    resources = {entry.filename: archive.read(entry) for entry in archive.infolist()}
                config = json.loads(resources['probe.mixins.json'])
                config['minVersion'] = value
                resources['probe.mixins.json'] = json.dumps(config).encode('utf-8')
                with ZipFile(root / 'mixin.jar', 'w') as archive:
                    for name, data in resources.items():
                        archive.writestr(name, data)
                if valid:
                    game_linkage.validate_mixin_min_version(config)
                else:
                    with self.assertRaisesRegex(ValueError, 'unsupported Mixin minVersion'):
                        game_linkage.validate_mixin_min_version(config)
                result = self.run_fixture(root, 'interface', True)
                output = result.stdout + result.stderr
                if valid:
                    self.assertEqual(result.returncode, 0, output)
                    self.assertIn('\nmixin\n', result.stdout)
                else:
                    self.assertIn('Version parts cannot exceed 32767', output)
                    self.assertNotIn('\nmixin\n', result.stdout)

    def test_parent_configuration_on_pinned_runtime(self):
        for parent in (None, 'missing.mixins.json'):
            with self.subTest(parent=parent), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                self.fixture(root, 'public_synthetic_concrete')
                with ZipFile(root / 'mixin.jar') as archive:
                    resources = {entry.filename: archive.read(entry) for entry in archive.infolist()}
                config = json.loads(resources['probe.mixins.json'])
                if parent is not None:
                    config['parent'] = parent
                resources['probe.mixins.json'] = json.dumps(config).encode('utf-8')
                with ZipFile(root / 'mixin.jar', 'w') as archive:
                    for name, data in resources.items():
                        archive.writestr(name, data)
                if parent is None:
                    game_linkage.validate_mixin_config(config, 52)
                else:
                    with self.assertRaisesRegex(ValueError, 'Mixin parent configuration'):
                        game_linkage.validate_mixin_config(config, 52)
                result = self.run_fixture(root, 'interface', True)
                output = result.stdout + result.stderr
                if parent is None:
                    self.assertEqual(result.returncode, 0, output)
                    self.assertIn('\nmixin\n', result.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0, output)
                    self.assertIn('MixinInitialisationError', output)
                    self.assertIn('missing.mixins.json', output)
                    self.assertNotIn('\nmixin\n', result.stdout)

    def test_inherited_field_bindings_with_real_mixin(self):
        for declaration, rejected, diagnostic in (
                ('private int value;', True, 'IllegalAccessError'),
                ('private static int value;', True, 'IllegalAccessError'),
                ('public int value;', True, None),
                ('private int fresh;', False, None),
                ('private static int fresh;', False, None)):
            with self.subTest(declaration=declaration), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                source, game, mod = root / 'source', root / 'game', root / 'mod'
                for directory in (source / 'game', source / 'mixprobe', game, mod):
                    directory.mkdir(parents=True)
                sources = {
                    'game/Base.java': 'package game; public class Base { public int value = 7; }',
                    'game/Target.java': 'package game; public class Target extends Base {}',
                    'game/Child.java': 'package game; public final class Child extends Target {}',
                    'game/Runner.java': 'package game; public class Runner { public static void main(String[] a) '
                                        '{ System.out.println(new Child().value); } }',
                    'mixprobe/ProbeMixin.java': 'package mixprobe; @org.spongepowered.asm.mixin.Mixin(game.Target.class) '
                                               'public abstract class ProbeMixin { ' + declaration + ' }',
                }
                for name, text in sources.items():
                    (source / name).write_text(text, encoding='utf-8')
                self.compile(sorted((source / 'game').glob('*.java')), game, self.classpath)
                self.compile([source / 'mixprobe/ProbeMixin.java'], mod, self.classpath + os.pathsep + str(game))
                make_jar(root / 'game.jar', game)
                make_mixin_jar(root, mod, include_environment=True)
                caller = jvm_linkage.parse((game / 'game/Runner.class').read_bytes())
                self.assertTrue(any(use['kind'] == 'field' and use['owner'] == 'game/Child' and
                                    use['name'] == 'value' for use in caller['uses']))
                mixin = 'mixprobe/ProbeMixin'
                nodes = {mixin: jvm_linkage.parse((mod / (mixin + '.class')).read_bytes())}
                with ZipFile(root / 'game.jar') as archive:
                    args = (nodes, {mixin: 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    if rejected:
                        with self.assertRaisesRegex(ValueError, 'field shadows inherited binding'):
                            game_linkage.verify_game_instructions(*args)
                        with patch.object(game_linkage, 'validate_contributed_field_binding'):
                            game_linkage.verify_game_instructions(*args)
                    else:
                        game_linkage.verify_game_instructions(*args)
                baseline = self.run_fixture(root, 'direct', False)
                self.assertEqual(baseline.returncode, 0, baseline.stderr)
                self.assertEqual(baseline.stdout.strip(), '7')
                transformed = self.run_fixture(root, 'direct', True)
                output = transformed.stdout + transformed.stderr
                if diagnostic:
                    self.assertNotEqual(transformed.returncode, 0, output)
                    self.assertIn(diagnostic, output)
                else:
                    self.assertEqual(transformed.returncode, 0, output)
                    self.assertIn('0' if rejected else '7', transformed.stdout.splitlines())
                emitted = jvm_linkage.parse((root / '.mixin.out/class/game/Target.class').read_bytes())
                fields = [member for member in emitted['members'] if member['kind'] == 'field' and
                          member['name'] == ('value' if rejected else 'fresh')]
                self.assertEqual(len(fields), 1)
                self.assertEqual(bool(fields[0]['access'] & 0x0008), 'static ' in declaration)

    def test_interface_field_contributions_with_real_mixin(self):
        for kind in ('direct_conflict', 'parent_conflict', 'fresh', 'empty'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                source, game, mod = root / 'source', root / 'game', root / 'mod'
                for directory in (source / 'game', source / 'mixprobe', game, mod):
                    directory.mkdir(parents=True)
                parent = kind == 'parent_conflict'
                declaration = '' if kind == 'empty' else 'int ' + ('fresh' if kind == 'fresh' else 'value') + ' = 99;'
                sources = {
                    'game/Base.java': 'package game; public class Base { public int value = 7; }',
                    'game/Target.java': 'package game; public class Target extends Base {}',
                    'game/Child.java': 'package game; public final class Child extends Target {}',
                    'game/Parent.java': 'package game; public interface Parent { ' + (declaration if parent else '') + ' }',
                    'game/Face.java': 'package game; public interface Face ' + ('extends Parent ' if parent else '') +
                                      '{ ' + ('' if parent else declaration) + ' }',
                    'game/Runner.java': 'package game; public class Runner { public static void main(String[] a) '
                                        '{ System.out.println(new Child().value); } }',
                    'mixprobe/ProbeMixin.java': 'package mixprobe; @org.spongepowered.asm.mixin.Mixin(game.Target.class) '
                                               'public abstract class ProbeMixin implements game.Face {}',
                }
                for name, text in sources.items():
                    (source / name).write_text(text, encoding='utf-8')
                self.compile(sorted((source / 'game').glob('*.java')), game, self.classpath)
                self.compile([source / 'mixprobe/ProbeMixin.java'], mod, self.classpath + os.pathsep + str(game))
                make_jar(root / 'game.jar', game)
                make_mixin_jar(root, mod, include_environment=True)
                caller = jvm_linkage.parse((game / 'game/Runner.class').read_bytes())
                self.assertTrue(any(use['operation'] == 'getfield' and use['owner'] == 'game/Child' and
                                    use['name'] == 'value' for use in caller['uses']))
                mixin = 'mixprobe/ProbeMixin'
                candidates = {mixin: jvm_linkage.parse((mod / (mixin + '.class')).read_bytes())}
                rejected = kind.endswith('conflict')
                with ZipFile(root / 'game.jar') as archive:
                    args = (candidates, {mixin: 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    if rejected:
                        with self.assertRaisesRegex(ValueError, 'interface changes existing field binding'):
                            game_linkage.verify_game_instructions(*args)
                        with patch.object(game_linkage, 'validate_contributed_interface_fields'):
                            game_linkage.verify_game_instructions(*args)
                    else:
                        game_linkage.verify_game_instructions(*args)
                baseline = self.run_fixture(root, 'direct', False)
                self.assertEqual(baseline.returncode, 0, baseline.stderr)
                self.assertEqual(baseline.stdout.strip(), '7')
                transformed = self.run_fixture(root, 'direct', True)
                output = transformed.stdout + transformed.stderr
                if rejected:
                    self.assertNotEqual(transformed.returncode, 0, output)
                    self.assertIn('IncompatibleClassChangeError', output)
                else:
                    self.assertEqual(transformed.returncode, 0, output)
                    self.assertIn('7', transformed.stdout.splitlines())
                emitted = jvm_linkage.parse((root / '.mixin.out/class/game/Target.class').read_bytes())
                self.assertIn('game/Face', emitted['interfaces'])
                self.assertFalse(any(member['kind'] == 'field' for member in emitted['members']))

    def test_consumed_interface_field_binding_does_not_depend_on_added_order(self):
        from test_linkage_invalid_inputs import HandBuiltClass, u2
        differing_owners = []
        for kind in ('ambiguous_ba', 'ambiguous_ab', 'unique', 'shared_parent',
                     'target_field', 'original_interface'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                source, game, mod = root / 'source', root / 'game', root / 'mod'
                for directory in (source / 'game', source / 'app', source / 'mixprobe', game, mod / 'app'):
                    directory.mkdir(parents=True)
                order = ['app/A', 'app/B'] if kind == 'ambiguous_ab' else ['app/B', 'app/A']
                a_field = '' if kind == 'shared_parent' else 'int value = Integer.valueOf(11).intValue();'
                b_field = '' if kind in ('unique', 'shared_parent') else 'int value = Integer.valueOf(22).intValue();'
                parent = ' extends Root ' if kind == 'shared_parent' else ' '
                target_interfaces = ' implements Original' if kind == 'original_interface' else ''
                target_field = 'public static int value = 44;' if kind == 'target_field' else ''
                sources = {
                    'app/A.java': 'package app; public interface A' + parent + '{ ' + a_field + ' }',
                    'app/B.java': 'package app; public interface B' + parent + '{ ' + b_field + ' }',
                    'app/Root.java': 'package app; public interface Root { int value = Integer.valueOf(33).intValue(); }',
                    'app/Reader.java': 'package app; public class Reader { public static int read() { return 0; } }',
                    'game/Original.java': 'package game; public interface Original { int value = Integer.valueOf(55).intValue(); }',
                    'game/Target.java': 'package game; public class Target' + target_interfaces + ' { ' + target_field + ' }',
                    'game/Runner.java': 'package game; public class Runner { public static void main(String[] a) '
                                        '{ System.out.println("field-read:" + app.Reader.read()); } }',
                    'mixprobe/ProbeMixin.java': 'package mixprobe; @org.spongepowered.asm.mixin.Mixin(game.Target.class) '
                                               'public abstract class ProbeMixin implements ' +
                                               ', '.join(name.replace('/', '.') for name in order) + ' {}',
                }
                for name, text in sources.items():
                    (source / name).write_text(text, encoding='utf-8')
                self.compile([source / name for name in sources if not name.startswith('mixprobe/')], game,
                             self.classpath)
                # Compile the game entry point against the Reader API, then
                # package a real getstatic whose symbolic owner is the target.
                for compiled in (game / 'app').glob('*.class'):
                    (mod / 'app' / compiled.name).write_bytes(compiled.read_bytes())
                    compiled.unlink()
                reader = HandBuiltClass('app/Reader')
                reference = reader.reference(9, reader.class_name('game/Target'), 'value', 'I')
                reader.method(9, 'read', '()I', b'\xb2' + u2(reference) + b'\xac', stack=1)
                (mod / 'app/Reader.class').write_bytes(reader.build())
                self.compile([source / 'mixprobe/ProbeMixin.java'], mod,
                             os.pathsep.join((self.classpath, str(game), str(mod))))
                make_jar(root / 'game.jar', game)
                make_mixin_jar(root, mod, include_environment=True)
                candidates = {path.relative_to(mod).as_posix()[:-6]: jvm_linkage.parse(path.read_bytes())
                              for path in mod.rglob('*.class')}
                self.assertTrue(any(use['operation'] == 'getstatic' and use['owner'] == 'game/Target' and
                                    use['name'] == 'value' for use in candidates['app/Reader']['uses']))
                mixin = 'mixprobe/ProbeMixin'
                rejected = kind.startswith('ambiguous_')
                with ZipFile(root / 'game.jar') as archive:
                    args = (candidates, {mixin: 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    lookup = game_linkage.make_class_lookup(candidates, archive, {}, {}, {}, 'fixture')
                    overlay = game_linkage.transformed_targets_lookup(candidates, {mixin: 'game/Target'}, lookup)
                    predicted = jvm_linkage.resolve_member('game/Target', 'field', 'value', 'I', overlay)[0]
                    if rejected:
                        with self.assertRaisesRegex(ValueError, 'ambiguous contributed interface field binding'):
                            game_linkage.verify_game_instructions(*args)
                        # No other hierarchy or instruction gate hides this
                        # defect: the former ordered overlay accepts the read.
                        with patch.object(game_linkage, 'validate_contributed_interface_fields'):
                            game_linkage.verify_game_instructions(*args)
                    else:
                        game_linkage.verify_game_instructions(*args)
                    transformed = self.run_fixture(root, 'direct', True)
                    output = transformed.stdout + transformed.stderr
                    self.assertEqual(transformed.returncode, 0, output)
                    emitted = jvm_linkage.parse((root / '.mixin.out/class/game/Target.class').read_bytes())
                    runtime_lookup = lambda name: emitted if name == 'game/Target' else lookup(name)
                    actual = jvm_linkage.resolve_member('game/Target', 'field', 'value', 'I', runtime_lookup)[0]
                    if not rejected:
                        expected_owner = {'unique': 'app/A', 'shared_parent': 'app/Root',
                                          'target_field': 'game/Target', 'original_interface': 'game/Original'}[kind]
                        self.assertEqual(actual, expected_owner)
                        self.assertEqual(predicted, expected_owner)
                    expected_value = {'app/A': 11, 'app/B': 22, 'app/Root': 33,
                                      'game/Target': 44, 'game/Original': 55}[actual]
                    self.assertIn('field-read:' + str(expected_value), transformed.stdout.splitlines())
                    print('Interface field control ' + kind + ': declared=' + ','.join(order) +
                          '; predicted=' + predicted + '; emitted=' + ','.join(emitted['interfaces']) +
                          '; runtime=' + actual + ':' + str(expected_value), flush=True)
                    if rejected:
                        differing_owners.append(predicted != actual)
                    else:
                        self.assertEqual(predicted, actual)
        self.assertTrue(any(differing_owners), 'pinned Mixin did not expose the declaration-order mismatch')

    def test_package_private_contribution_checks_receiver_overrides(self):
        for package, rejected in (('other', True), ('game', False)):
            with self.subTest(package=package), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                source, game, mod = root / 'source', root / 'game', root / 'mod'
                for directory in {source / 'game', source / package, source / 'mixprobe', game, mod}:
                    directory.mkdir(parents=True)
                sources = {
                    'game/Base.java': 'package game; public class Base { void value() { System.out.println("base"); } }',
                    'game/Target.java': 'package game; public abstract class Target extends Base {}',
                    package + '/Child.java': 'package ' + package + '; public class Child extends game.Target { '
                                             'public void value() { System.out.println("child"); } }',
                    'game/Runner.java': 'package game; public class Runner { public static void main(String[] a) { '
                                        'Target t = new ' + package + '.Child(); t.value(); } }',
                    'mixprobe/ProbeMixin.java': 'package mixprobe; @org.spongepowered.asm.mixin.Mixin(game.Target.class) '
                                               'public abstract class ProbeMixin { abstract void value(); }',
                }
                for name, text in sources.items():
                    (source / name).write_text(text, encoding='utf-8')
                self.compile([source / name for name in sources if not name.startswith('mixprobe/')], game, self.classpath)
                self.compile([source / 'mixprobe/ProbeMixin.java'], mod, self.classpath + os.pathsep + str(game))
                make_jar(root / 'game.jar', game)
                make_mixin_jar(root, mod, include_environment=True)
                caller = jvm_linkage.parse((game / 'game/Runner.class').read_bytes())
                self.assertTrue(any(use['operation'] == 'invokevirtual' and use['owner'] == 'game/Target' and
                                    use['name'] == 'value' for use in caller['uses']))
                mixin = 'mixprobe/ProbeMixin'
                candidates = {mixin: jvm_linkage.parse((mod / (mixin + '.class')).read_bytes())}
                with ZipFile(root / 'game.jar') as archive:
                    args = (candidates, {mixin: 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    # The abstract target independently loses its inherited
                    # concrete baseline. Isolate the archive receiver check so
                    # that rejection cannot hide a missing override test.
                    with self.assertRaisesRegex(ValueError, 'unproven concrete class-owned dispatch'):
                        game_linkage.verify_game_instructions(*args)
                    original_check = game_linkage.validate_transformed_descendant_defaults
                    def check_receiver(receiver, *a, **kw):
                        if receiver != 'game/Target':
                            return original_check(receiver, *a, **kw)
                    with patch.object(game_linkage, 'validate_transformed_descendant_defaults', side_effect=check_receiver):
                        if rejected:
                            with self.assertRaisesRegex(ValueError, 'unproven concrete class-owned dispatch.*from other/Child'):
                                game_linkage.verify_game_instructions(*args)
                            with patch.object(game_linkage, 'game_descendants', return_value=[]):
                                game_linkage.verify_game_instructions(*args)
                        else:
                            game_linkage.verify_game_instructions(*args)
                baseline = self.run_fixture(root, 'direct', False)
                self.assertEqual(baseline.returncode, 0, baseline.stderr)
                self.assertEqual(baseline.stdout.strip(), 'base' if rejected else 'child')
                transformed = self.run_fixture(root, 'direct', True)
                output = transformed.stdout + transformed.stderr
                if rejected:
                    self.assertNotEqual(transformed.returncode, 0, output)
                    self.assertIn('AbstractMethodError', output)
                else:
                    self.assertEqual(transformed.returncode, 0, output)
                    self.assertIn('child', transformed.stdout.splitlines())
                emitted = jvm_linkage.parse((root / '.mixin.out/class/game/Target.class').read_bytes())
                methods = [m for m in emitted['members'] if m['kind'] == 'method' and m['name'] == 'value']
                self.assertEqual(len(methods), 1)
                self.assertTrue(methods[0]['access'] & 0x0400)
                self.assertFalse(methods[0]['access'] & (0x0001 | 0x0002 | 0x0004 | 0x0008))

    def test_injector_option_types_on_pinned_runtime(self):
        for options, valid in (({'defaultRequire': 1}, True),
                               ({'defaultRequire': 1, 'defaultGroup': 'fixture'}, True),
                               ({'defaultRequire': 1, 'defaultGroup': []}, False)):
            with self.subTest(options=options), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                self.fixture(root, 'public_synthetic_concrete')
                with ZipFile(root / 'mixin.jar') as archive:
                    resources = {entry.filename: archive.read(entry) for entry in archive.infolist()}
                config = json.loads(resources['probe.mixins.json'])
                config['injectors'] = options
                resources['probe.mixins.json'] = json.dumps(config).encode('utf-8')
                with ZipFile(root / 'mixin.jar', 'w') as archive:
                    for name, data in resources.items():
                        archive.writestr(name, data)
                if valid:
                    game_linkage.validate_mixin_config(config, 52)
                else:
                    with self.assertRaisesRegex(ValueError, 'injectors.defaultGroup'):
                        game_linkage.validate_mixin_config(config, 52)
                result = self.run_fixture(root, 'interface', True)
                output = result.stdout + result.stderr
                if valid:
                    self.assertEqual(result.returncode, 0, output)
                    self.assertIn('\nmixin\n', result.stdout)
                else:
                    # The pinned Fabric bootstrap propagates this malformed
                    # configuration before the required transformation runs.
                    self.assertNotEqual(result.returncode, 0, output)
                    self.assertIn('Error parsing or using Mixin config probe.mixins.json', output)
                    self.assertIn('Error initialising mixin config probe.mixins.json', output)
                    self.assertIn('BEGIN_ARRAY', output)
                    self.assertNotIn('\nmixin\n', result.stdout)

    def test_loader_bom_scope_on_windows_compatible_encoding(self):
        for resource in ('metadata', 'mixin-config'):
            with self.subTest(resource=resource), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                self.fixture(root, 'public_synthetic_concrete', metadata_bom=resource == 'metadata',
                             config_bom=resource == 'mixin-config')
                result = self.run_fixture(root, 'interface', True,
                                          java_properties=('-Dfile.encoding=windows-1252',
                                                           '-Dfixture.reportCharset=true'))
                self.assertIn('fixture.defaultCharset=windows-1252', result.stdout,
                              'BOM fixture requires a runtime honoring -Dfile.encoding=windows-1252; '
                              'observed output:\n' + result.stdout + result.stderr +
                              '\nruntime properties:\n' + self.runtime_description)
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

    def test_real_mixin_rewrites_synthetic_descriptors(self):
        for kind in ('final', 'phantom', 'ordinary_final'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                source, game, mod = root / 'src', root / 'game-classes', root / 'mixin-classes'
                for path in (source / 'game', source / 'mixprobe', source / 'api', game, mod):
                    path.mkdir(parents=True)
                if kind in ('final', 'ordinary_final'):
                    game_sources = {
                        'Base.java': 'package game; public class Base { public final Target value() { return null; } }',
                        'Target.java': 'package game; public class Target extends Base {}',
                        'Runner.java': 'package game; public class Runner { public static void main(String[] a) { new Target(); } }',
                    }
                else:
                    game_sources = {
                        'Target.java': 'package game; public class Target {}',
                        'Runner.java': 'package game; public class Runner { public static void main(String[] a) '
                            'throws Exception { Object target = new Target(); '
                            'Class.forName("api.Face").getDeclaredMethods()[0].invoke(target, new Object[]{null}); } }',
                    }
                if kind == 'final':
                    mod_sources = {
                        'api/Face.java': 'package api; public interface Face { mixprobe.ProbeMixin value(); }',
                        'mixprobe/ProbeMixin.java': 'package mixprobe; import org.spongepowered.asm.mixin.Mixin; '
                            '@Mixin(game.Target.class) public abstract class ProbeMixin implements api.Face { '
                            'public Nested value() { return null; } }',
                        'mixprobe/Nested.java': 'package mixprobe; public class Nested extends ProbeMixin {}',
                    }
                    source_bridge = '()Lmixprobe/ProbeMixin;'
                    emitted_bridge = '()Lgame/Target;'
                elif kind == 'phantom':
                    mod_sources = {
                        'api/Face.java': 'package api; public interface Face { Object value(mixprobe.ProbeMixin x); }',
                        'mixprobe/ProbeMixin.java': 'package mixprobe; import org.spongepowered.asm.mixin.Mixin; '
                            '@Mixin(game.Target.class) public abstract class ProbeMixin implements api.Face { '
                            'public String value(ProbeMixin x) { return "ok"; } }',
                    }
                    source_bridge = '(Lmixprobe/ProbeMixin;)Ljava/lang/Object;'
                    emitted_bridge = '(Lgame/Target;)Ljava/lang/Object;'
                else:
                    mod_sources = {'mixprobe/ProbeMixin.java':
                        'package mixprobe; import org.spongepowered.asm.mixin.Mixin; '
                        '@Mixin(game.Target.class) public abstract class ProbeMixin { '
                        'public ProbeMixin value() { return null; } }'}
                    source_bridge = '()Lmixprobe/ProbeMixin;'
                    emitted_bridge = '()Lgame/Target;'
                for name, value in game_sources.items():
                    (source / 'game' / name).write_text(value, encoding='utf-8')
                self.compile(sorted((source / 'game').glob('*.java')), game, self.classpath)
                for name, value in mod_sources.items():
                    (source / name).write_text(value, encoding='utf-8')
                self.compile([source / name for name in mod_sources], mod, self.classpath + os.pathsep + str(game))
                if kind == 'final':
                    # The compiled subtype is external to the candidate. Mixin
                    # fails on the rewritten final collision before it loads it.
                    (game / 'mixprobe').mkdir()
                    (mod / 'mixprobe/Nested.class').rename(game / 'mixprobe/Nested.class')
                make_jar(root / 'game.jar', game)
                make_mixin_jar(root, mod, include_environment=True)
                nodes = {}
                for path in mod.rglob('*.class'):
                    node = jvm_linkage.parse(path.read_bytes())
                    nodes[node['name']] = node
                bridge = next(m for m in nodes['mixprobe/ProbeMixin']['members']
                              if m['name'] == 'value' and m['descriptor'] == source_bridge)
                self.assertEqual(bridge['access'] & 0x1041, 0x0001 if kind == 'ordinary_final' else 0x1041)
                self.assertEqual(bridge['descriptor'], source_bridge)
                with ZipFile(root / 'game.jar') as archive:
                    args = (nodes, {'mixprobe/ProbeMixin': 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    with self.assertRaisesRegex(ValueError, 'unsupported Mixin contribution descriptor'):
                        game_linkage.verify_game_instructions(*args)
                    # Removing only the descriptor guard recreates the old acceptance.
                    with patch.object(game_linkage, 'validate_contribution_descriptor'):
                        game_linkage.verify_game_instructions(*args)
                run = self.run_fixture(root, 'interface', True)
                output = run.stdout + run.stderr
                self.assertNotEqual(run.returncode, 0, output)
                if kind == 'phantom':
                    self.assertIn('IllegalClassLoadError', output)
                else:
                    # HotSpot 8 reports VerifyError; newer sampled runtimes
                    # report IncompatibleClassChangeError for the same collision.
                    self.assertRegex(output, r'(VerifyError|IncompatibleClassChangeError): '
                                             r'class game.Target overrides final method')
                emitted = jvm_linkage.parse((root / '.mixin.out/class/game/Target.class').read_bytes())
                self.assertTrue(any(m['name'] == 'value' and m['descriptor'] == emitted_bridge and
                                    m['access'] & 0x1040 == (0 if kind == 'ordinary_final' else 0x1040)
                                    for m in emitted['members']))
                if kind == 'phantom':
                    face = nodes['api/Face']
                    self.assertTrue(any(m['name'] == 'value' and m['descriptor'] == source_bridge
                                        for m in face['members']))

    def test_javac_bridge_destination_on_real_mixin_targets(self):
        cases = ('abstract', 'concrete', 'abstract_target_override', 'candidate_child',
                 'native_archive_child', 'native_candidate_child', 'private_archive_child',
                 'private_candidate_child', 'static_archive_child', 'concrete_delegate_override')
        for kind in cases:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                source, game, mod = root / 'src', root / 'game-classes', root / 'mixin-classes'
                stub = root / 'compile-stub'
                for path in (source / 'game', source / 'mixprobe', source / 'api', game, mod, stub):
                    path.mkdir(parents=True)
                (source / 'api/Face.java').write_text(
                    'package api; public interface Face<T> { T value(); }', encoding='utf-8')
                self.compile([source / 'api/Face.java'], mod, self.classpath)
                target_abstract = kind == 'abstract_target_override'
                helper = kind.startswith(('private_', 'static_'))
                (source / 'game/Target.java').write_text(
                    'package game; public ' + ('abstract ' if target_abstract else '') +
                    'class Target { public void tick() {} }', encoding='utf-8')
                override = ('public Integer value() { return 11; }' if target_abstract else
                            'public native Integer value();' if kind.startswith('native_') else
                            'private Integer value() { return 13; }' if kind.startswith('private_') else
                            'public static Integer value() { return 13; }' if kind.startswith('static_') else
                            'public Integer value() { return 11; }' if kind == 'concrete_delegate_override' else '')
                (source / 'game/Child.java').write_text(
                    'package game; public final class Child extends Target { ' + override + ' }', encoding='utf-8')
                (source / 'game/Runner.java').write_text(
                    'package game; import api.Face; public class Runner { public static void main(String[] a) { '
                    'Child child = new Child(); ' + ('Target receiver = child; ' if helper else '') +
                    'if (a[0].equals("handle")) { java.util.function.Supplier<Integer> f = '
                    + ('receiver' if helper else 'child') + '::value; System.out.println(f.get()); } '
                    'else if (a[0].equals("direct")) System.out.println('
                    + ('receiver' if helper else 'child') + '.value()); '
                    'else System.out.println(((Face<Integer>)(Object)child).value()); } }', encoding='utf-8')
                self.compile([source / 'game/Target.java'], game, self.classpath + os.pathsep + str(mod))
                stub_source = root / 'stub-src/game/Target.java'
                stub_source.parent.mkdir(parents=True)
                stub_source.write_text('package game; public class Target implements api.Face<Integer> { '
                                       'public Integer value() { return 1; } public void tick() {} }', encoding='utf-8')
                self.compile([stub_source], stub, self.classpath + os.pathsep + str(mod))
                if kind.startswith('native_') or helper or kind == 'concrete_delegate_override':
                    # Compile Child against the real Target, which has no
                    # generic interface. This prevents javac from adding a
                    # second bridge to Child and isolates the Mixin bridge.
                    self.compile([source / 'game/Child.java'], game,
                                 self.classpath + os.pathsep + str(game) + os.pathsep + str(mod))
                    self.compile([source / 'game/Runner.java'], game,
                                 self.classpath + os.pathsep + str(stub) + os.pathsep + str(game) + os.pathsep + str(mod))
                    child = jvm_linkage.parse((game / 'game/Child.class').read_bytes())
                    self.assertFalse(any(m['name'] == 'value' and m['access'] & 0x0040 for m in child['members']))
                else:
                    self.compile([source / 'game/Child.java', source / 'game/Runner.java'], game,
                                 self.classpath + os.pathsep + str(stub) + os.pathsep + str(mod))
                runner = jvm_linkage.parse((game / 'game/Runner.class').read_bytes())
                self.assertEqual((runner['major'], runner['minor']), (52, 0))
                for mode, owners in (('instruction', ('game/Target',) if helper else ('game/Child',)),
                                     ('method_handle', ('game/Child', 'game/Target')),
                                     ('instruction', ('api/Face',))):
                    self.assertTrue(any(u['source_kind'] == mode and u['owner'] in owners and u['name'] == 'value'
                                        for u in runner['uses']), (mode, owners, runner['uses']))
                method = ('public Integer value() { return 7; }' if kind == 'concrete' or kind.startswith('native_')
                          or helper or kind == 'concrete_delegate_override'
                          else 'public abstract Integer value();')
                (source / 'mixprobe/ProbeMixin.java').write_text(
                    'package mixprobe; import api.Face; import org.spongepowered.asm.mixin.Mixin; '
                    '@Mixin(game.Target.class) public abstract class ProbeMixin implements Face<Integer> { '
                    + method + ' }', encoding='utf-8')
                self.compile([source / 'mixprobe/ProbeMixin.java'], mod,
                             self.classpath + os.pathsep + str(game) + os.pathsep + str(mod))
                if kind in ('candidate_child', 'native_candidate_child', 'private_candidate_child'):
                    (mod / 'game').mkdir()
                    (game / 'game/Child.class').rename(mod / 'game/Child.class')
                make_jar(root / 'game.jar', game)
                make_mixin_jar(root, mod, include_environment=True)
                nodes = {}
                for path in mod.rglob('*.class'):
                    parsed = jvm_linkage.parse(path.read_bytes())
                    self.assertEqual((parsed['major'], parsed['minor']), (52, 0))
                    nodes[parsed['name']] = parsed
                mixin = nodes['mixprobe/ProbeMixin']
                bridge = next(m for m in mixin['members'] if m['name'] == 'value' and m['access'] & 0x0040)
                self.assertEqual(bridge['access'] & 0x1041, 0x1041)
                self.assertEqual(bridge['descriptor'], '()Ljava/lang/Object;')
                self.assertEqual(bridge['bridge_opcodes'], [0x2a, 0xb6, 0xb0])
                targets = {'mixprobe/ProbeMixin': 'game/Target'}
                with ZipFile(root / 'game.jar') as archive:
                    args = (nodes, targets, archive, {}, {}, {}, 'fixture')
                    if kind == 'concrete' or helper or kind == 'concrete_delegate_override':
                        game_linkage.verify_game_instructions(*args)
                    elif kind.startswith('native_'):
                        with self.assertRaisesRegex(ValueError, 'unproven concrete Mixin bridge destination.*from game/Child'):
                            game_linkage.verify_game_instructions(*args)
                        with patch.object(game_linkage, 'require_bridge_destination'):
                            game_linkage.verify_game_instructions(*args)
                        if kind == 'native_archive_child':
                            with patch.object(game_linkage, 'game_descendants', return_value=[]):
                                game_linkage.verify_game_instructions(*args)
                    else:
                        with self.assertRaisesRegex(ValueError, 'unproven concrete'):
                            game_linkage.verify_game_instructions(*args)
                        if kind in ('abstract', 'candidate_child'):
                            # Removing precisely the new contribution and bridge checks
                            # recreates the old unsafe acceptance.
                            with patch.object(game_linkage, 'require_concrete_mixin_selection'), \
                                 patch.object(game_linkage, 'require_bridge_destination'):
                                game_linkage.verify_game_instructions(*args)
                        if kind in ('abstract', 'candidate_child'):
                            check = game_linkage.validate_transformed_descendant_defaults
                            def isolate_target(receiver, *a, **kw):
                                if receiver != 'game/Target':
                                    return check(receiver, *a, **kw)
                            child_failure = 'unproven concrete class-owned dispatch.*from game/Child'
                            with patch.object(game_linkage, 'validate_transformed_descendant_defaults',
                                              side_effect=isolate_target):
                                with self.assertRaisesRegex(ValueError, child_failure):
                                    game_linkage.verify_game_instructions(*args)
                                with patch.object(game_linkage, 'game_descendants', return_value=[]):
                                    if kind == 'abstract':
                                        game_linkage.verify_game_instructions(*args)
                                    else:
                                        with self.assertRaisesRegex(ValueError, child_failure):
                                            game_linkage.verify_game_instructions(*args)
                        if kind == 'abstract_target_override':
                            raw = game_linkage.make_class_lookup(nodes, archive, {}, {}, {}, 'fixture')
                            merged = game_linkage.transformed_targets_lookup(nodes, targets, raw)
                            changes = game_linkage.contribution_deltas(nodes, targets, raw, merged)
                            game_linkage.validate_transformed_descendant_defaults('game/Child', changes, merged, raw)
                for mode in ('direct', 'interface', 'handle'):
                    run = self.run_fixture(root, mode, True)
                    output = run.stdout + run.stderr
                    if kind in ('concrete', 'abstract_target_override', 'concrete_delegate_override') or helper:
                        self.assertEqual(run.returncode, 0, output)
                        self.assertIn('11' if kind in ('abstract_target_override', 'concrete_delegate_override') else '7',
                                      [x.strip() for x in output.splitlines()])
                    else:
                        self.assertNotEqual(run.returncode, 0, output)
                        self.assertIn('UnsatisfiedLinkError' if kind.startswith('native_') else 'AbstractMethodError', output)
                emitted = jvm_linkage.parse((root / '.mixin.out/class/game/Target.class').read_bytes())
                self.assertTrue(any(m['name'] == 'value' and m['descriptor'] == '()Ljava/lang/Object;' and
                                    m['access'] & 0x1040 == 0x1040 for m in emitted['members']))

    def test_bridge_return_requires_proven_covariance(self):
        for covariant in (True, False):
            with self.subTest(covariant=covariant), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                source, game, mod = root / 'src', root / 'game-classes', root / 'mixin-classes'
                sources = {
                    'api/Wide.java': 'package api; public class Wide {}',
                    'api/Narrow.java': 'package api; public class Narrow extends Wide {}',
                    'api/Face.java': 'package api; public interface Face { Wide value(); }',
                    'game/Target.java': 'package game; public class Target {}',
                    'game/Runner.java': 'package game; public class Runner { public static void main(String[] a) { '
                        'System.out.println(((api.Face)(Object)new Target()).value().getClass().getName()); } }',
                    'mixprobe/ProbeMixin.java': 'package mixprobe; import org.spongepowered.asm.mixin.Mixin; '
                        '@Mixin(game.Target.class) public abstract class ProbeMixin implements api.Face { '
                        'public api.Narrow value() { return new api.Narrow(); } }',
                }
                for name, contents in sources.items():
                    path = source / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(contents, encoding='utf-8')
                self.compile([source / name for name in sources if name.startswith('api/')], mod, self.classpath)
                self.compile([source / name for name in sources if name.startswith('game/')], game,
                             self.classpath + os.pathsep + str(mod))
                self.compile([source / 'mixprobe/ProbeMixin.java'], mod,
                             self.classpath + os.pathsep + str(game) + os.pathsep + str(mod))
                if not covariant:
                    # Change only the class hierarchy. The javac bridge and its
                    # concrete destination retain their original bytecode.
                    narrow = source / 'api/Narrow.java'
                    narrow.write_text('package api; public class Narrow {}', encoding='utf-8')
                    self.compile([narrow], mod, self.classpath)
                make_jar(root / 'game.jar', game)
                make_mixin_jar(root, mod, include_environment=True)
                with ZipFile(root / 'mixin.jar') as archive:
                    _, nodes = game_linkage.read_candidate_classes(archive, max_major=52)
                mixin = 'mixprobe/ProbeMixin'
                bridge = next(m for m in nodes[mixin]['members'] if m['access'] & 0x0040)
                self.assertEqual((bridge['descriptor'], bridge['access'] & 0x1041), ('()Lapi/Wide;', 0x1041))
                run = self.run_fixture(root, 'interface', True)
                output = run.stdout + run.stderr
                if covariant:
                    self.assertEqual(run.returncode, 0, output)
                    self.assertIn('api.Narrow', output.splitlines())
                else:
                    self.assertNotEqual(run.returncode, 0, output)
                    self.assertIn('VerifyError: Bad return type', output)
                emitted = jvm_linkage.parse((root / '.mixin.out/class/game/Target.class').read_bytes())
                self.assertTrue(any(m['name'] == 'value' and m['descriptor'] == bridge['descriptor']
                                    and m['access'] & 0x1040 == 0x1040 for m in emitted['members']))
                with ZipFile(root / 'game.jar') as archive:
                    args = (nodes, {mixin: 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    if covariant:
                        game_linkage.verify_game_instructions(*args)
                    else:
                        with self.assertRaisesRegex(ValueError, 'unproven Mixin bridge return type'):
                            game_linkage.verify_game_instructions(*args)
                        with patch.object(game_linkage, 'bridge_return_assignable', return_value=True):
                            game_linkage.verify_game_instructions(*args)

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
                                   ('Child.value();' if static_base else 'new Child().value();') + ' } }',
                }
                for name, source in sources.items():
                    (game_src / name).write_text(source, encoding='utf-8')
                self.compile(sorted(game_src.glob('*.java')), game_classes, self.classpath)
                if static_base:
                    caller = jvm_linkage.parse((game_classes / 'game/Runner.class').read_bytes())
                    self.assertTrue(any(u['owner'] == 'game/Child' and u['name'] == 'value' and
                                        u['operation'] == 'invokestatic' for u in caller['uses']))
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
                make_mixin_jar(root, mixin_classes, include_environment=True)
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
                    expected_error = {
                        'instance_to_static': 'IllegalAccessError',
                        'static_to_instance': 'IncompatibleClassChangeError',
                        'abstract_loss': 'AbstractMethodError',
                        'public_static_fresh': 'non-private static method',
                    }[kind]
                    self.assertIn(expected_error, output)

    def test_inherited_public_method_visibility_with_real_mixin(self):
        for access in ('public', 'protected'):
            with self.subTest(access=access), tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                source, game, mod = root / 'source', root / 'game', root / 'mod'
                for path in (source / 'game', source / 'outside', source / 'mixprobe', game, mod):
                    path.mkdir(parents=True)
                sources = {
                    'game/Base.java': 'package game; public class Base { public void value() { System.out.println("base"); } }',
                    'game/Target.java': 'package game; public class Target extends Base {}',
                    'game/Child.java': 'package game; public final class Child extends Target {}',
                    'game/Runner.java': 'package game; public class Runner { public static void main(String[] a) { outside.Caller.call(); } }',
                    'outside/Caller.java': 'package outside; public class Caller { public static void call() { new game.Child().value(); } }',
                    'mixprobe/ProbeMixin.java': 'package mixprobe; @org.spongepowered.asm.mixin.Mixin(game.Target.class) '
                        'public abstract class ProbeMixin { ' + access + ' void value() { System.out.println("mixin"); } }',
                }
                for name, text in sources.items():
                    (source / name).write_text(text, encoding='utf-8')
                self.compile(list((source / 'game').glob('*.java')) + [source / 'outside/Caller.java'], game, self.classpath)
                self.compile([source / 'mixprobe/ProbeMixin.java'], mod, self.classpath + os.pathsep + str(game))
                make_jar(root / 'game.jar', game)
                make_mixin_jar(root, mod, include_environment=False)
                nodes = {'mixprobe/ProbeMixin': jvm_linkage.parse((mod / 'mixprobe/ProbeMixin.class').read_bytes())}
                caller = jvm_linkage.parse((game / 'outside/Caller.class').read_bytes())
                self.assertTrue(any(u['owner'] == 'game/Child' and u['name'] == 'value' and
                                    u['operation'] == 'invokevirtual' for u in caller['uses']))
                with ZipFile(root / 'game.jar') as archive:
                    args = (nodes, {'mixprobe/ProbeMixin': 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    if access == 'public':
                        game_linkage.verify_game_instructions(*args)
                    else:
                        with self.assertRaisesRegex(ValueError, 'reduced inherited method access'):
                            game_linkage.verify_game_instructions(*args)
                        with patch.object(game_linkage, 'require_preserved_method_access'):
                            game_linkage.verify_game_instructions(*args)
                baseline = self.run_fixture(root, 'direct', False)
                self.assertEqual(baseline.returncode, 0, baseline.stdout + baseline.stderr)
                result = self.run_fixture(root, 'direct', True)
                emitted = jvm_linkage.parse((root / '.mixin.out/class/game/Target.class').read_bytes())
                value = next(m for m in emitted['members'] if m['name'] == 'value')
                self.assertEqual(value['access'] & 0x0005, 0x0001 if access == 'public' else 0x0004)
                if access == 'public':
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn('\nmixin\n', result.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('IllegalAccessError', result.stdout + result.stderr)

    def test_inherited_protected_access_preserves_declaring_package(self):
        for base_package, access, intermediate in (('base', 'protected', False), ('base', 'public', False),
                                                   ('game', 'protected', False), ('game', 'protected', True),
                                                   ('game', 'public', True)):
            with self.subTest(base_package=base_package, access=access, intermediate=intermediate), \
                    tempfile.TemporaryDirectory(dir=self.root) as temp:
                root = Path(temp)
                source, game, mod = root / 'source', root / 'game', root / 'mod'
                for path in (source / 'game', source / base_package, source / 'outside', source / 'mixprobe', game, mod):
                    path.mkdir(parents=True, exist_ok=True)
                sources = {
                    base_package + '/Base.java': 'package ' + base_package + '; public class Base { '
                        'protected void value() { System.out.println("base"); } }',
                    base_package + '/Caller.java': 'package ' + base_package + '; public class Caller { '
                        'public static void call() { new game.Target().value(); } }',
                    'game/Target.java': 'package game; public class Target extends '
                        + ('outside.Middle' if intermediate else base_package + '.Base') + ' {}',
                    'game/Runner.java': 'package game; public class Runner { public static void main(String[] a) { '
                        + ('outside.Middle.call(new game.Target());' if intermediate else base_package + '.Caller.call();') + ' } }',
                    'mixprobe/ProbeMixin.java': 'package mixprobe; @org.spongepowered.asm.mixin.Mixin(game.Target.class) '
                        'public abstract class ProbeMixin { ' + access + ' void value() { System.out.println("mixin"); } }',
                }
                if intermediate:
                    sources['outside/Middle.java'] = ('package outside; public class Middle extends game.Base { '
                        'public static void call(game.Target target) { target.value(); } }')
                for name, text in sources.items():
                    (source / name).write_text(text, encoding='utf-8')
                game_sources = [source / name for name in sources if not name.startswith('mixprobe/')]
                self.compile(game_sources, game, self.classpath)
                self.compile([source / 'mixprobe/ProbeMixin.java'], mod, self.classpath + os.pathsep + str(game))
                make_jar(root / 'game.jar', game)
                make_mixin_jar(root, mod, include_environment=False)
                nodes = {'mixprobe/ProbeMixin': jvm_linkage.parse((mod / 'mixprobe/ProbeMixin.class').read_bytes())}
                caller = jvm_linkage.parse((game / ('outside/Middle.class' if intermediate else
                                                    base_package + '/Caller.class')).read_bytes())
                self.assertTrue(any(u['owner'] == 'game/Target' and u['name'] == 'value' and
                                    u['operation'] == 'invokevirtual' for u in caller['uses']))
                unsafe = (base_package != 'game' or intermediate) and access == 'protected'
                with ZipFile(root / 'game.jar') as archive:
                    args = (nodes, {'mixprobe/ProbeMixin': 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    if unsafe:
                        with self.assertRaisesRegex(ValueError, 'reduced inherited method access'):
                            game_linkage.verify_game_instructions(*args)
                        # Removing the access protection must expose the old acceptance.
                        with patch.object(game_linkage, 'require_preserved_method_access'):
                            game_linkage.verify_game_instructions(*args)
                    else:
                        game_linkage.verify_game_instructions(*args)
                baseline = self.run_fixture(root, 'direct', False)
                self.assertEqual(baseline.returncode, 0, baseline.stdout + baseline.stderr)
                result = self.run_fixture(root, 'direct', True)
                emitted = jvm_linkage.parse((root / '.mixin.out/class/game/Target.class').read_bytes())
                value = next(m for m in emitted['members'] if m['name'] == 'value')
                self.assertEqual(value['access'] & 0x0005, 0x0001 if access == 'public' else 0x0004)
                if unsafe:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('IllegalAccessError', result.stdout + result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn('\nmixin\n', result.stdout)


if __name__ == '__main__':
    unittest.main()
