"""Offline controls for passive Gradle provider inventories."""
import importlib.util
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('build_providers', ROOT / 'diagnostics/gradle-providers/collect.py')
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


def archive(entries):
    data = BytesIO()
    with ZipFile(data, 'w') as jar:
        for name, raw in entries.items():
            jar.writestr(name, raw)
    return data.getvalue()


class BuildProviderTests(unittest.TestCase):
    def test_build_matrix_keeps_selected_products_and_lz4_controls(self):
        pins = json.loads(collector.SELECTION.read_bytes())['audit_followups']
        workflow = (ROOT / '.github/workflows/build-providers.yml').read_text(encoding='ascii')
        matrix = workflow.split('        product:\n', 1)[1].split('    env:\n', 1)[0]
        covered = ('1.14-1.14.4', '1.15-1.16.5', '1.17-1.19.2', '1.19.3', '1.19.4-1.20.4',
                   '1.20.5-1.20.6', '1.21-1.21.1', '1.21.2-1.21.3', '1.21.4-1.21.8',
                   '1.21.9-1.21.10', '1.21.11', '26.1-26.2', '26.3')
        self.assertEqual(set(covered), pins.keys())
        self.assertEqual(set(covered), json.loads(collector.compare_sources.PINS.read_bytes()).keys())
        self.assertEqual(matrix.splitlines(),
                         ["          - {group: '%s', commit: '%s'}" % (g, pins[g]['source_commit']) for g in covered])

    def test_pinned_comparison_for_every_selection(self):
        comp = collector.compare_sources
        games, comparisons = comp.plans()
        self.assertEqual(games.keys(), comparisons.keys())
        self.assertEqual(len(comparisons), 48)
        self.assertEqual(len({r['product'] for r in games.values()}), 13)
        for version, samples in comparisons.items():
            with self.subTest(version=version):
                self.assertFalse(any(k.startswith('io.netty:netty-all:') for k in samples))
                self.assertTrue(any(k.startswith('io.netty:netty-handler:') for k in samples))
        self.assertIn('io.netty:netty-codec-xml:4.1.142.Final', comparisons['1.14'])
        self.assertIn('at.yawk.lz4:lz4-java:1.12.1-mojang', comparisons['26.3'])

    def test_both_input_sets_bound_and_loader_asm_retained(self):
        comp = collector.compare_sources
        game = {'inventory': ['pkg:maven/org.ow2.asm/asm@9.6', 'pkg:maven/org.lz4/lz4-java@1.8.0',
                              'pkg:maven/io.netty/netty-all@4.1.25.Final']}
        sample = {'org.ow2.asm:asm:9.10.1': {'sha256': 'asm'}, 'io.netty:netty-buffer:4.1.142.Final': {'sha256': 'n'},
                  'at.yawk.lz4:lz4-java:1.12.1-mojang': {'sha256': 'l'}}
        keep = {'minecraft-merged-1.jar': 'local', 'asm-9.10.1.jar': 'asm', 'patchy-1.3.9.jar': 'p'}
        add = {'netty-buffer-4.1.142.Final.jar': 'n', 'lz4-java-1.12.1-mojang.jar': 'l'}
        stock = {**keep, 'netty-all-4.1.25.Final.jar': 'old', 'lz4-java-1.8.0.jar': 'old-lz4'}
        pins = dict(stock=comp.fingerprint(stock), alternate=comp.fingerprint({**keep, **add}))
        self.assertEqual(comp.selection(stock, game, sample, pins), (keep, add))
        with self.assertRaisesRegex(ValueError, 'original compile archives'):
            comp.selection({**stock, 'extra.jar': 'unreviewed'}, game, sample, pins)
        with self.assertRaisesRegex(ValueError, 'missing or ambiguous generated game'):
            comp.selection({**stock, 'minecraft-merged-2.jar': 'other'}, game, sample, pins)
        with self.assertRaisesRegex(ValueError, 'loader ASM'):
            comp.selection(stock, game, {**sample, 'org.ow2.asm:asm:9.10.1': {'sha256': 'other'}}, pins)
        with self.assertRaisesRegex(ValueError, 'proposed compile archives'):
            comp.selection(stock, game, {**sample, 'a:b:1': {'sha256': 'other'}}, pins)

    def test_compile_path_includes_foreign_native_variants(self):
        comp = collector.compare_sources
        game = {'inventory': ['pkg:maven/io.netty/netty-transport-native-kqueue@4.2.16.Final']}
        base = 'netty-transport-native-kqueue'
        classifiers = ('osx-aarch_64', 'osx-x86_64')
        sources = {'io.netty:' + base + ':4.2.19.Final:' + c: {'sha256': 'new-' + c} for c in classifiers}
        keep = {'minecraft-merged-deobf-26.3.jar': 'local', 'netty-other.jar': 'unrelated'}
        old = {base + '-4.2.16.Final-' + c + '.jar': 'old-' + c for c in classifiers}
        new = {base + '-4.2.19.Final-' + c + '.jar': 'new-' + c for c in classifiers}
        stock = {**keep, **old}
        expected = dict(stock=comp.fingerprint(stock), alternate=comp.fingerprint({**keep, **new}))
        self.assertEqual(comp.selection(stock, game, sources, expected), (keep, new))
        for missing in old:
            incomplete = {k: h for k, h in stock.items() if k != missing}
            with self.assertRaisesRegex(ValueError, 'missing displaced archive'):
                comp.selection(incomplete, game, sources, dict(expected, stock=comp.fingerprint(incomplete)))

    def test_generated_archive_bound_and_manifest_expansion_refused(self):
        with TemporaryDirectory() as tmp:
            jar = Path(tmp).resolve() / 'minecraft-merged-local.jar'
            jar.write_bytes(archive({'type.class': b'example'}))
            stock = {jar.name: collector.digest(jar)}
            check = collector.compare_sources.verify_files
            check([jar], stock, collector.digest)
            jar.write_bytes(archive({'META-INF/MANIFEST.MF': b'Manifest-Version: 1.0\r\nClass-Path: other.jar\r\n'}))
            with self.assertRaisesRegex(ValueError, 'different compile input'):
                check([jar], stock, collector.digest)
            with self.assertRaisesRegex(ValueError, 'manifest class path'):
                check([jar], {jar.name: collector.digest(jar)}, collector.digest)

    def test_compiler_requires_primary_class_and_correct_release(self):
        comp = collector.compare_sources
        prefix = 'tech/rolly/thirdpersonreadablemaps/'
        with TemporaryDirectory(prefix='tool path ') as temp:
            root = Path(temp).resolve()
            source = root / 'src/main/java' / prefix / 'Example.java'
            archive = root / 'read only.jar'

            def generate(cmd, **kwargs):
                self.assertIn('-proc:none', cmd)
                self.assertEqual(cmd[cmd.index('-sourcepath') + 1], root / 'empty')
                self.assertEqual(cmd[cmd.index('-classpath') + 1], str(archive))
                self.assertEqual(cmd[cmd.index('--release') + 1], '8')
                self.assertTrue(kwargs['check'])
                self.assertNotIn('shell', kwargs)
                path = cmd[cmd.index('-d') + 1] / prefix / name
                path.parent.mkdir(parents=True)
                path.write_bytes(b'\xca\xfe\xba\xbe\x00\x00\x00' + bytes([major]))

            with patch.object(comp.subprocess, 'run', side_effect=generate):
                def compile_files(label):
                    return comp.compile_set(root, root, {}, [source], [archive], 8, label, collector.digest)
                name, major = 'Example$Inner.class', 52
                with self.assertRaisesRegex(ValueError, 'incomplete compilation'):
                    compile_files('missing')
                name, major = 'Example.class', 69
                with self.assertRaisesRegex(ValueError, 'different class file version'):
                    compile_files('different')
                major = 52
                self.assertEqual(set(compile_files('good')), {prefix + name})

    def test_versioned_relocated_and_nested_entries_are_distinct(self):
        provider = 'com/fasterxml/aalto/stax/InputFactoryImpl.class'
        relocated = 'org/jetbrains/kotlin/' + provider
        versioned = 'META-INF/versions/17/' + provider
        nested = archive({provider: b'sample'})
        raw = archive({relocated: b'unrelated', versioned: b'versioned', 'aux.jar': nested, 'Other.class': b'other'})
        row = collector.inventory(BytesIO(raw))
        self.assertEqual(row['classes'], 3)
        self.assertEqual(row['entries'], {versioned: sha256(b'versioned').hexdigest(),
                                          relocated: sha256(b'unrelated').hexdigest()})
        self.assertEqual(row['nested']['aux.jar']['contents']['entries'], {provider: sha256(b'sample').hexdigest()})

    def test_lz4_decoder_does_not_stand_in_for_its_provider(self):
        decoder = 'io/netty/handler/codec/compression/Lz4FrameDecoder.class'
        factory = 'net/jpountz/lz4/LZ4Factory.class'
        versioned = 'META-INF/versions/17/' + factory
        data = archive({decoder: b'codec', 'shaded/' + factory: b'other',
                        'helper.jar': archive({versioned: b'factory'})})
        result = collector.inventory(BytesIO(data))
        self.assertEqual(result['entries'], {decoder: sha256(b'codec').hexdigest(),
                                             'shaded/' + factory: sha256(b'other').hexdigest()})
        self.assertEqual(result['nested']['helper.jar']['contents']['entries'],
                         {versioned: sha256(b'factory').hexdigest()})

    def test_engine_references_without_a_known_package(self):
        engine = b'javax/net/ssl/SSLEngine'
        context = b'javax/net/ssl/SSLContextSpi'
        unknown = 'custom/provider/Engine.class'
        derived = 'META-INF/versions/17/' + unknown
        helper = archive({'custom/Context.class': context})
        data = archive({unknown: engine, derived: b'other' + engine, 'helper.jar': helper,
                        'M.class': b'other', 'test.txt': engine})
        row = collector.inventory(BytesIO(data))
        self.assertEqual(row['entries'], {})
        self.assertEqual(row['tls_references'], {unknown: sha256(engine).hexdigest(),
                                                 derived: sha256(b'other' + engine).hexdigest()})
        child = row['nested']['helper.jar']['contents']
        self.assertEqual(child['tls_references'], {'custom/Context.class': sha256(context).hexdigest()})
        self.assertEqual(child['classes'], 1)

    def test_all_class_bytes_share_a_bound_including_nested_archives(self):
        child = archive({'other.class': b'12345'})
        data = archive({'a.class': b'aa', 'child.jar': child})
        with self.assertRaisesRegex(ValueError, 'class budget'):
            collector.inventory(BytesIO(data), class_budget=[6])
        row = collector.inventory(BytesIO(data), class_budget=[7])
        self.assertEqual(row['classes'], 1)
        self.assertEqual(row['nested']['child.jar']['contents']['classes'], 1)

    def test_jdk_extension_index_requires_both_roots_and_no_duplicate(self):
        records = ['javax/net/ssl/SSLEngine\tvendor/Engine\t' + '1' * 64,
                   'javax/net/ssl/SSLContextSpi\tvendor/Context\t' + '2' * 64]
        data = ['25000', *records]
        result = collector.parse_types(data)
        self.assertEqual(result['classes'], 25000)
        self.assertEqual(result['types']['vendor/Engine']['sha256'], '1' * 64)
        for bad in ([], ['0', *records], data[:-1], data + records, data + ['bad'],
                    ['25000', records[0][:-1], records[1]], data + ['javax/net/ssl/SSLEngine\tx\t.']):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                collector.parse_types(bad)

    def test_module_reader_uses_only_the_private_home_and_rejects_an_image_change(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            home, java = root / 'test home', root / 'test java'
            home.mkdir()
            (java / 'lib').mkdir(parents=True)
            image = java / 'lib/modules'
            image.write_bytes(b'original')
            output = ['2', 'javax/net/ssl/SSLEngine\tvendor/A\t' + '1' * 64,
                      'javax/net/ssl/SSLContextSpi\tvendor/B\t' + '2' * 64]

            def collect(args, **kwargs):
                self.assertEqual(args[-6:-1], ['-cp', home, '--source', '25', collector.READER])
                self.assertEqual(kwargs['cwd'], home)
                self.assertTrue(kwargs['check'])
                self.assertNotIn('CLASSPATH', kwargs['env'])
                self.assertNotIn('JAVA_TOOL_OPTIONS', kwargs['env'])
                self.assertEqual(args[-1].parent, home)
                args[-1].write_text('\n'.join(output), encoding='ascii')

            with patch.dict(os.environ, {'CLASSPATH': 'outside', 'JAVA_TOOL_OPTIONS': 'outside'}):
                with patch.object(collector.subprocess, 'run', side_effect=collect):
                    report = collector.jdk_types(java, home)
                self.assertEqual(report['modules'], sha256(b'original').hexdigest())
                self.assertEqual(report['reader'], collector.digest(collector.READER))
                with patch.object(collector.subprocess, 'run', side_effect=lambda *a, **kw: image.write_bytes(b'new')):
                    with self.assertRaisesRegex(ValueError, 'module input changed'):
                        collector.jdk_types(java, home)

    def test_archive_boundaries(self):
        target = 'io/netty/internal/tcnative/SSLContext.class'
        sample = archive({target: b'placeholder'})
        self.assertEqual(collector.inventory(BytesIO(sample))['entries'][target], sha256(b'placeholder').hexdigest())
        with self.assertRaisesRegex(ValueError, 'oversized'):
            collector.inventory(BytesIO(archive({'lib.jar': sample})), budget=[len(sample)])
        with self.assertRaisesRegex(ValueError, 'invalid archive member'):
            collector.inventory(BytesIO(archive({'../bad.class': b'example'})))

    def test_private_home_and_command(self):
        with TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / 'paths.json').write_text('{}', encoding='utf-8')
            with patch.dict(os.environ, {'PATH': 'local', 'JAVA_TOOL_OPTIONS': 'fixture',
                                         'GITHUB_TOKEN': 'synthetic-placeholder'}, clear=True):
                with patch.object(collector.subprocess, 'run') as run:
                    collector.resolve(home / 'java', home, home / 'source')
            cmd = run.call_args.args[0]
            kw = run.call_args.kwargs
            self.assertEqual(cmd[-5:], ['--init-script', collector.GUARD, '--init-script',
                                        collector.INIT, 'listProviderInputs'])
            self.assertNotIn('GITHUB_TOKEN', kw['env'])
            self.assertNotIn('JAVA_TOOL_OPTIONS', kw['env'])
            self.assertEqual(kw['env']['GRADLE_USER_HOME'], str(home / 'gradle'))
            self.assertTrue(kw['check'])
            self.assertNotIn('shell', kw)

    def test_scope_inventory_and_unexpected_input(self):
        with TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            dist = home / 'gradle-9.9.4'
            product = home / 'product'
            product.mkdir()
            for lib in [dist / 'lib', home / 'gradle/caches/modules-2/files-2.1',
                        home / 'gradle/caches/fabric-loom/minecraftMaven']:
                lib.mkdir(parents=True)
                (lib / 'example.jar').write_bytes(archive({'test.class': b'test'}))
            profile = dict(home=str(dist), java='25.0.5', version='9.9.4',
                           scopes={k: [str(lib / 'example.jar')] for k in collector.SCOPES})
            info = collector.files(profile, home, product)
            self.assertEqual(len(info['archives']), 1)
            self.assertEqual(set(info['scopes']), set(collector.SCOPES) | {'generated', 'distribution', 'resolved'})
            profile['scopes']['compile'] = []
            with self.assertRaisesRegex(ValueError, 'empty compile'):
                collector.files(profile, home, product)
            profile['scopes']['compile'] = [str(ROOT / 'README.md')]
            with self.assertRaisesRegex(ValueError, 'external input'):
                collector.files(profile, home, product)

    def test_unchanged_product_and_matching_source_required_before_wrapper(self):
        selection = json.loads(collector.SELECTION.read_bytes())['audit_followups']
        group, pin = next(iter(selection.items()))
        source = 'a' * 40
        with patch.object(collector.verify_gradle_wrapper, 'verify') as verify:
            for responses in ([b'b' * 40], [source.encode(), b'c' * 40],
                              [source.encode(), pin['source_commit'].encode(), pin['source_tree'].encode(), b'changed']):
                with patch.object(collector, 'git', side_effect=responses), self.assertRaises(ValueError):
                    collector.preflight(ROOT, source, group)
            verify.assert_not_called()


if __name__ == '__main__':
    unittest.main()
