"""Offline controls for the ordinary, non-authorizing origin sample."""
from hashlib import sha1
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('launcher_sample', ROOT / 'diagnostics/launcher-origins/observe.py')
sample = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sample)


class TestLauncherOrigins(unittest.TestCase):
    def test_full_selection_and_platform_subsets(self):
        pins, libraries, games = sample.source_files()
        self.assertEqual((len(games), len({g['product'] for g in games.values()})), (48, 13))
        self.assertEqual(set(pins['runtimes']), {os_name + '/' + component
                         for os_name in sample.SYSTEMS.values() for component in sample.MAJORS})
        self.assertEqual({k for v in games.values() for k in v['libraries']}, set(libraries))
        self.assertEqual(len(libraries), 126)
        version = '26.3'
        for name in games[version]['libraries']:
            row = libraries[name]
            if not row['conditional_versions']:
                self.assertTrue(sample.applicable({'name': name}, row, version, 'windows-x64'))
                self.assertIsNotNone(pins['markers'][name])
                continue
            linux = ':netty-transport-native-epoll:' in name
            item = dict(name=name, rules=[{'action': 'allow', 'os': {'name': 'linux' if linux else 'osx'}}])
            self.assertEqual(sample.applicable(item, row, version, 'linux'), linux)
            self.assertFalse(sample.applicable(item, row, version, 'windows-x64'))
            with self.assertRaisesRegex(ValueError, 'platform rules'):
                sample.applicable({'name': name}, row, version, 'linux')

    def test_release_table_and_measured_java_must_agree(self):
        path = ROOT / 'release/minecraft-runtime-requirements.json'
        table = sample.decode(path.read_bytes())
        original = Path.read_bytes
        for field, value in [('java', 8), ('metadata_sha1', '0' * 40), ('metadata_url', 'wrong')]:
            with self.subTest(field=field), patch.dict(table['versions']['26.3'], {field: value}):
                with patch.object(Path, 'read_bytes', lambda p: json.dumps(table).encode() if p == path else original(p)):
                    with self.assertRaisesRegex(ValueError, 'release requirements'):
                        sample.source_files()

    def test_missing_classifier_cannot_hide_behind_a_shared_package_url(self):
        _, libraries, games = sample.source_files()
        game = games['1.21.10']
        names = [n for n in game['libraries'] if ':netty-transport-native-epoll:' in n]
        self.assertEqual(len(names), 2)
        self.assertEqual(len({sample.package_url(n) for n in names}), 1)
        rows = []
        for n in names:
            meta = libraries[n]
            ref = dict(sha1=meta['sha1'], size=int(meta['bytes']), path='example.jar',
                       url=sample.LIBRARIES + 'example.jar')
            rows.append(dict(name=n, downloads={'artifact': ref}, rules=[dict(action='allow', os={'name': 'linux'})]))
        package = sample.package_url(names[0])
        self.assertIn(package, game['matches'])
        inputs = dict(libraries=names, inventory=[package], library_entries=2)
        for system in ('linux', 'windows-x64'):
            selected, excluded, other, positions = sample.select_libraries('1.21.10', inputs, system, libraries, rows)
            self.assertEqual((selected, excluded), (names, []) if system == 'linux' else ([], names))
            self.assertEqual(positions, {name: i for i, name in enumerate(selected)})
            self.assertFalse(other)
            with self.assertRaisesRegex(ValueError, 'unreviewed classifier'):
                sample.select_libraries('1.21.10', dict(inputs, libraries=names[:1]), system, libraries, rows)
        with self.assertRaisesRegex(ValueError, 'inventory'):
            sample.select_libraries('1.21.10', inputs, 'linux', libraries, rows[:1])

    def test_scoped_matches_retain_failures_and_warnings_once(self):
        name = 'pkg:maven/example/lib@2'
        findings = {name: ['one', 'two']}
        rows = [dict(purl=name, scopes=['runtime/1.17'], advisory=key, failing=value)
                for key, value in (('one', True), ('two', False))]
        audit = dict(findings=findings, matches=rows)
        self.assertEqual(sample.scoped_matches('1.17', audit, [name]), {name: {'one': True, 'two': False}})
        with self.assertRaisesRegex(ValueError, 'duplicate runtime finding'):
            sample.scoped_matches('1.17', dict(audit, findings={name: ['one', 'two', 'one']}), [name])
        for invalid in (rows[:1], rows + rows[:1], [rows[0], dict(rows[1], scopes=['gradle'])],
                        [dict(rows[0], failing=0), rows[1]]):
            with self.assertRaisesRegex(ValueError, 'runtime match'):
                sample.scoped_matches('1.17', dict(audit, matches=invalid), [name])

    def test_runtime_matches_include_bundled_modules_at_their_actual_origin(self):
        _, _, games = sample.source_files()
        selection = sample.decode(sample.ACTIVE.read_bytes())
        for version, game in games.items():
            pin = selection['audit_followups'][game['group']]['dependency_report']
            audit = sample.decode((ROOT / pin['path']).read_bytes())
            suffix = '/runtime/' + version
            expected = {(scope, row['purl'], row['advisory'], row['failing'])
                        for row in audit['matches'] for scope in row['scopes']
                        if scope.startswith('netty-all/') and scope.endswith(suffix)}
            modules = game.get('embedded', {})
            actual = {(entry['scope'], module, advisory, status)
                      for module, entry in modules.items() for advisory, status in entry['matches'].items()}
            with self.subTest(version=version):
                self.assertEqual(actual, expected)
                for module, item in modules.items():
                    self.assertIn(item['parent'], game['libraries'])
                    self.assertIn(module, audit['embedded_netty'][item['scope']])
                    self.assertEqual(item['scope'], 'netty-all/' + item['parent'].split(':')[2] + suffix)

    def test_embedded_matches_require_the_exact_parent_scope_and_complete_selection(self):
        version = '1.14'
        parent = 'io.netty:netty-all:4.1.25.Final'
        coordinate = sample.package_url(parent)
        table = sample.netty_markers()
        modules = sorted(table[parent])
        module = modules[0]
        scope = 'netty-all/4.1.25.Final/runtime/' + version
        match = dict(purl=module, advisory='one', scopes=[scope], failing=True)
        audit = dict(findings={module: ['one']}, matches=[match], embedded_netty={scope: modules})

        def collect(data, coords=(parent,)):
            return sample.embedded_modules(version, data, [coordinate], coords, table)

        self.assertEqual(collect(audit)[module]['matches'], {'one': True})
        self.assertEqual(collect(dict(audit, findings={}, matches=[]))[module]['matches'], {})
        shared = dict(audit, matches=[dict(match, scopes=[scope, 'runtime/1.14'])])
        self.assertEqual(sample.scoped_matches(version, shared, [module])[module],
                         collect(shared)[module]['matches'])
        for invalid in [{}, {scope: modules[1:]}, {scope: modules + [module]},
                        {scope.replace('25.Final', '68.Final'): modules}]:
            with self.assertRaisesRegex(ValueError, 'embedded'):
                collect(dict(audit, embedded_netty=invalid))
        for rows in [[], [match, match], [dict(match, scopes=['runtime/1.14'])],
                     [dict(match, failing=1)], [dict(match, scopes=[scope, scope.replace('25.', '68.')])]]:
            with self.assertRaises(ValueError):
                collect(dict(audit, matches=rows))
        with self.assertRaisesRegex(ValueError, 'aggregate'):
            collect(audit, ())

    def test_passive_companion_selection_and_conflicting_repeated_archives(self):
        row = dict(name='example:lib:2', downloads={'artifact': {'path': 'a.jar'}})
        other = dict(row, natives={'linux': 'natives-linux'})
        inputs = dict(libraries=[], inventory=['pkg:maven/example/lib@2'], library_entries=2, matches={})

        def select(*items):
            return sample.select_libraries('1.17', inputs, 'linux', {}, list(items))[2]

        self.assertEqual(select(row, other), {row['name']: row['downloads']['artifact']})
        with self.assertRaisesRegex(ValueError, 'conflicting archive'):
            select(row, dict(other, downloads={'artifact': {'path': 'b.jar'}}))
        mac = dict(other, rules=[dict(action='allow', os={'name': 'osx'})])
        self.assertEqual(select(row, mac), {row['name']: row['downloads']['artifact']})
        with self.assertRaisesRegex(ValueError, 'platform rule'):
            select(row, dict(other, rules=[dict(action='allow', features={'demo': True})]))

    def test_companion_names_checked_without_executing_or_extracting_entries(self):
        def check(entry, *, sha='correct'):
            data = BytesIO()
            with ZipFile(data, 'w') as jar:
                jar.writestr(entry, b'inert entry')
            raw = data.getvalue()
            path = 'example/lib/2/lib-2.jar'
            ref = dict(path=path, url=sample.LIBRARIES + path, size=len(raw), sha1=sha1(raw).hexdigest())
            with patch.object(sample, 'download', return_value=raw), patch.object(sample, 'execute') as execute:
                result = sample.check_companion('example:lib:2', ref,
                                                sample.digest(raw) if sha == 'correct' else sha, {'pkg/Main.class'})
                execute.assert_not_called()
                return result
        digest, classes = check('pkg/Another.class')
        self.assertEqual(len(digest), 64)
        self.assertEqual(classes, {'pkg/Another.class'})
        for entry in ('pkg/Main.class', 'META-INF/versions/17/pkg/Main.class'):
            with self.assertRaisesRegex(ValueError, 'competing marker'):
                check(entry)
        with self.assertRaisesRegex(ValueError, 'different SHA-256'):
            check('pkg/Another.class', sha='0' * 64)

    def test_competing_non_marker_classes_keep_both_sources_and_launcher_positions(self):
        def contents(*names):
            data = BytesIO()
            with ZipFile(data, 'w') as jar:
                for name in names:
                    jar.writestr(name, b'inert')
            return data.getvalue()

        library = 'example:reviewed:1'
        companion = 'example:other:2'
        shared = 'pkg/Shared.class'
        marker = 'pkg/Unique.class'
        first = contents(marker, shared, 'module-info.class', 'entry.txt')
        second = contents('META-INF/versions/17/' + shared, 'module-info.class', 'entry.txt')
        lib = dict(sha1=sha1(first).hexdigest(), bytes=len(first), conditional_versions='')

        def entry(name, data):
            path = sample.library_path(name)
            ref = dict(path=path, url=sample.LIBRARIES + path, sha1=sha1(data).hexdigest(), size=len(data))
            return dict(name=name, downloads=dict(artifact=ref))

        left = entry(library, first)
        right = entry(companion, second)
        mac = dict(right, rules=[dict(action='allow', os={'name': 'osx'})])
        game = dict(libraries=[library], library_entries=4,
                    inventory=sorted(map(sample.package_url, [library, companion])))
        for records, positions in [([mac, right, left, right], (2, 1)), ([mac, left, right, right], (1, 2))]:
            selected, _, extra, order = sample.select_libraries('1.14', game, 'linux', {library: lib}, records)
            with patch.object(sample, 'download', return_value=second), patch.object(sample, 'execute') as run:
                _, names = sample.check_companion(companion, extra[companion], sample.digest(second), {marker})
                run.assert_not_called()
            index = {companion: names, library: sample.class_names(first)}
            self.assertEqual(sample.companion_overlaps(selected, extra, order, index), [
                dict(library=library, library_position=positions[0], companion=companion,
                     companion_position=positions[1], classes=[shared])])
            self.assertEqual(sample.companion_overlaps(selected, {}, order, index), [])
            self.assertEqual(sample.companion_overlaps([], extra, order, index), [])

    def test_resource_plan_retains_all_sources_in_manifest_order(self):
        entry = 'pkg/Other$1.class'
        names = ['example:reviewed:1', 'example:last:1', 'example:first:1']
        positions = dict(zip(names, [6, 9, 0]))
        paths, hashes, entries = {}, {}, {}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in names:
                raw = BytesIO()
                with ZipFile(raw, 'w') as jar:
                    jar.writestr(entry, name.encode('ascii'))
                data = raw.getvalue()
                hashes[name] = sample.digest(data)
                path = sample.library_path(name)
                ref = dict(path=path, url=sample.LIBRARIES + path, size=len(data), sha1=sha1(data).hexdigest())
                with patch.object(sample, 'download', return_value=data):
                    _, entries[name] = sample.check_companion(name, ref, hashes[name], set(),
                                                              retain_for={entry}, directory=root)
                paths[name] = root / path
            pairs = sample.companion_overlaps(names[:1], names[1:], positions, entries)
            rows, expected, records = sample.resource_plan(pairs, positions, paths, hashes)
            self.assertEqual((len(rows), len(records)), (1, 1))
            self.assertEqual(records[0]['first'], names[2])
            ordered = [names[2], names[0], names[1]]
            self.assertEqual([r['name'] for r in records[0]['copies']], ordered)
            self.assertEqual([r['position'] for r in records[0]['copies']], [0, 6, 9])
            self.assertEqual(rows[0].split('\t')[1::3], [str(paths[n]) for n in ordered])
            self.assertEqual(expected, ['\t'.join(['COPY', entry, str(i), hashes[n],
                                                  sample.digest(n.encode('ascii'))])
                                        for i, n in enumerate(ordered)])
            with self.assertRaisesRegex(ValueError, 'ambiguous manifest'):
                sample.resource_plan(pairs, {**positions, names[0]: 0}, paths, hashes)
            paths[names[1]].write_bytes(b'changed after inspection')
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                sample.resource_plan(pairs, positions, paths, hashes)
        self.assertEqual(sample.resource_plan([], {}, {}, {}), ([], [], []))

    def test_codec_index_includes_alternate_locations_and_requires_the_entire_selection(self):
        prefix = 'io/netty/handler/codec/haproxy/'
        decoder = prefix + 'HAProxyMessageDecoder.class'
        encoder = prefix + 'HAProxyMessageEncoder.class'

        def archive(*names):
            data = BytesIO()
            with ZipFile(data, 'w') as jar:
                for name in names:
                    jar.writestr(name, b'fixture')
            return data.getvalue()

        index = {'aggregate': sample.class_names(archive(decoder)),
                 'companion': sample.class_names(archive('META-INF/versions/9/' + encoder)),
                 'excluded': sample.class_names(archive(encoder))}
        client = archive('another/package/HAProxyMessageEncoder.class')
        self.assertEqual(sample.archive_indexes(client, ['aggregate'], index)[0],
                         {'client': [], 'aggregate': [decoder]})
        index['aggregate'].add(encoder)
        self.assertEqual(sample.archive_indexes(archive(encoder), ['aggregate', 'companion'], index)[0],
                         {'client': [encoder], 'aggregate': [decoder, encoder], 'companion': [encoder]})
        del index['companion']
        with self.assertRaisesRegex(ValueError, 'missing class index'):
            sample.archive_indexes(client, ['aggregate', 'companion'], index)

    def test_tls_registry_preserves_order_and_rejects_truncation_or_ambiguity(self):
        line = 'TLS\t2\tFirst\tp.Outer$TLS\tSecond\tq.Service'
        self.assertEqual(sample.tls_services(line), [
            dict(provider='First', implementation='p.Outer$TLS'),
            dict(provider='Second', implementation='q.Service')])
        for bad in ('', 'TLS\t0', 'TLS\t1\tFirst\t', 'TLS\t1\t\tp.Service',
                    line.replace('TLS', 'OTHER'), line.replace('Second', 'First'),
                    line.replace('2', '1'), line.rsplit('\t', 1)[0], line + '\tFirst\tp.TLS',
                    line.replace('p.Outer', 'p/Outer')):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'TLS service'):
                sample.tls_services(bad)

    def test_tls_adapters_and_bridges_are_independent_of_registry_and_platform_exclusions(self):
        adapter = 'io/netty/handler/ssl/ReferenceCountedOpenSslEngine.class'
        bridge = 'io/netty/internal/tcnative/SSL.class'
        helper = 'org/conscrypt/Conscrypt.class'
        legacy = 'org/apache/tomcat/jni/SSL.class'
        data = BytesIO()
        with ZipFile(data, 'w') as jar:
            jar.writestr('META-INF/versions/17/' + helper, b'fixture')
            jar.writestr('other/' + bridge, b'fixture')
        entries = {'netty': {adapter, adapter + '.bak'}, 'empty': set(), 'excluded': {bridge},
                   'companion': {legacy, bridge}}
        names = ['netty', 'empty', 'companion']
        codecs, tls, optional = sample.archive_indexes(data.getvalue(), names, entries)
        self.assertEqual(tls, {'client': [helper], 'netty': [adapter], 'empty': [],
                               'companion': sorted((bridge, legacy))})
        self.assertEqual(codecs, {key: [] for key in tls})
        self.assertEqual(optional, codecs)
        for collision in (['empty', 'empty'], ['client']):
            with self.assertRaisesRegex(ValueError, 'ambiguous archive index'):
                sample.archive_indexes(data.getvalue(), collision, dict(entries, client=set()))

    def test_codec_resource_sources_preserve_empty_results_and_versioned_entries(self):
        factory, helper = sample.CODEC_RESOURCES[1:3]
        client = BytesIO()
        with ZipFile(client, 'w') as jar:
            jar.writestr('META-INF/versions/9/' + factory, b'fixture')
            jar.writestr('unrelated/' + helper, b'fixture')
        names = {'extra': {helper, factory + '.bak'}, 'empty': set(), 'excluded': {factory}}
        result = sample.archive_indexes(client.getvalue(), ['extra', 'empty'], names)[2]
        self.assertEqual(result, dict(client=[factory], extra=[helper], empty=[]))
        bits = ['1' if name == helper else '0' for name in sample.CODEC_RESOURCES]
        raw = 'SYSTEM\t' + '\t'.join(bits)
        self.assertEqual(sample.system_resources(raw), [helper])
        for bad in [raw[:-2], raw + '\t0', raw.replace('1', '2'), raw.replace('SYSTEM', 'TLS')]:
            with self.assertRaisesRegex(ValueError, 'JVM resource'):
                sample.system_resources(bad)

    def test_lz4_provider_is_separate_from_the_decoder_and_jvm(self):
        decoder = 'io/netty/handler/codec/compression/Lz4FrameDecoder.class'
        required = ['net/jpountz/lz4/' + name + '.class'
                    for name in ('LZ4Factory', 'LZ4FastDecompressor', 'LZ4Exception')]
        client = BytesIO()
        with ZipFile(client, 'w') as jar:
            jar.writestr('other/' + required[0], b'unrelated')
        entries = {'codec': {decoder}, 'provider': set(required), 'empty': set()}
        result = sample.archive_indexes(client.getvalue(), list(entries), entries)[2]
        self.assertEqual(result, {'client': [], 'codec': [decoder], 'provider': sorted(required), 'empty': []})
        bits = ['1' if name == required[0] else '0' for name in sample.CODEC_RESOURCES]
        self.assertEqual(sample.system_resources('SYSTEM\t' + '\t'.join(bits)), required[:1])

    def test_service_record_cannot_replace_or_extend_an_origin_record(self):
        data = BytesIO()
        with ZipFile(data, 'w') as jar:
            jar.writestr(sample.CLIENT_MARKER, b'fixture')
        raw = data.getvalue()
        game = dict(component='jre-legacy', product='product', group='group', report='report',
                    client_sha256=sample.digest(raw), launcher={'sha256': 'launcher'}, matches={})
        spec = dict(url='unused', size=len(raw), sha1=sha1(raw).hexdigest())
        header = 'JVM\t8\t1.8\t' + sample.platform.system() + '\tamd64'
        entry = '\t'.join(['DEFINED', game['client_sha256'], sample.CLIENT_MARKER, 'marker'])
        tls = 'TLS\t1\tFirst\tp.Service'
        ambient = 'SYSTEM' + '\t0' * len(sample.CODEC_RESOURCES)
        valid = [header, entry, ambient, tls]
        for records in (valid, [header, ambient, tls], [header, entry, ambient], [*valid, tls],
                        [header, ambient, tls, entry], [header, entry, ambient, 'TLS\t2\tFirst\tp.Service'],
                        [header, entry, tls], [header, entry, ambient[:-2], tls], [header, entry, tls, tls]):
            with self.subTest(records=records), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(sample, 'marker', return_value='marker'), \
                    patch.object(sample, 'download', return_value=raw), \
                    patch.object(sample, 'execute', return_value=records):
                root = Path(tmp)
                java = root / 'java'
                java.write_bytes(b'fixture')

                def measure():
                    return sample.measure('1.14', game, (spec, [], [], {}, {}), java, None,
                                          {}, {}, {}, root, entries={})

                if records == valid:
                    result = measure()
                    self.assertEqual(result['tls_services'], [{'provider': 'First', 'implementation': 'p.Service'}])
                    self.assertEqual(result['tls_classes'], {'client': []})
                    self.assertEqual(result['haproxy_classes'], {'client': []})
                    self.assertEqual(result['codec_resources'], {'client': []})
                    self.assertEqual(result['system_codec_resources'], [])
                else:
                    with self.assertRaisesRegex(ValueError, 'class origin|TLS service|JVM resource'):
                        measure()
                self.assertFalse((root / '1.14/client.jar').exists())

    def test_unconfirmed_resource_order_never_makes_a_receipt(self):
        raw = b'fixture'
        game = dict(component='jre-legacy', client_sha256=sample.digest(raw))
        spec = dict(url='ignored', size=len(raw), sha1=sha1(raw).hexdigest())
        header = 'JVM\t8\t1.8\t' + sample.platform.system() + '\tamd64'
        marker = 'DEFINED\t' + sample.digest(raw) + '\t' + sample.CLIENT_MARKER + '\tmarker'
        copies = ['COPY\ttest.class\t0\ta\tx', 'COPY\ttest.class\t1\tb\ty']
        with patch.object(sample, 'marker', return_value='marker'), patch.object(sample, 'download', return_value=raw), \
                patch.object(sample, 'resource_plan', return_value=(['plan'], copies, [{}])):
            for observed in [copies[:1], copies[::-1], [copies[0], copies[0]], copies + copies]:
                with tempfile.TemporaryDirectory() as temp, \
                        patch.object(sample, 'execute', return_value=[header, marker] + observed +
                                     ['SYSTEM' + '\t0' * len(sample.CODEC_RESOURCES), 'TLS\t1\tFirst\tp.Provider']):
                    with self.assertRaisesRegex(ValueError, 'class origin results'):
                        sample.measure('1.14', game, (spec, [], [], {}, {}), None, None, {}, {}, {}, Path(temp), entries={})
                    self.assertFalse((Path(temp) / '1.14/client.jar').exists())

    def test_runtime_manifest_switch_and_duplicate_keys(self):
        component = 'java-runtime-delta'
        raw = b'{"files":{}}'
        key = sha1(raw).hexdigest()
        ref = dict(size=len(raw), sha1=key, url=sample.META + 'packages/' + key + '/manifest.json')
        index = {'linux': {component: [dict(manifest=ref, version=dict(name='example'))]}}
        pin = dict(manifest_sha256=sample.digest(raw), version='example')
        lock = dict(runtimes={'linux/' + component: pin})
        with patch.object(sample, 'download', return_value=raw):
            self.assertEqual(sample.runtime_manifest(index, 'linux', component, lock), ({}, pin))
            with patch.dict(pin, manifest_sha256='0' * 64), self.assertRaisesRegex(ValueError, 'SHA-256'):
                sample.runtime_manifest(index, 'linux', component, lock)
            with patch.dict(pin, version='different'), self.assertRaisesRegex(ValueError, 'changed runtime'):
                sample.runtime_manifest(index, 'linux', component, lock)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            sample.decode('{"files":{},"files":{}}')

    def test_private_cached_object_is_not_trusted(self):
        raw = b'non-executable fixture'
        key = sha1(raw).hexdigest()
        spec = dict(size=len(raw), sha1=key, url=sample.DATA + key + '/example')
        item = dict(type='file', downloads=dict(raw=spec), executable=False)
        with tempfile.TemporaryDirectory() as temp, patch.object(sample, 'download', return_value=raw) as fetch:
            root = Path(temp)
            cache = root / 'cache'
            cache.mkdir()
            for windows in [True, False]:
                name = 'bin/java.exe' if windows else 'bin/java'
                files = {'bin': dict(type='directory'), name: item}
                pin = dict(files_sha256=sample.tree_digest({name: sample.digest(raw)}))
                dest = root / str(windows)
                result = sample.install(files, pin, dest, cache, windows)
                self.assertEqual(result.read_bytes(), raw)
                (cache / key).write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError, 'file set changed'):
                    sample.install(files, pin, root / (str(windows) + '-bad'), cache, windows)
                self.assertEqual(result.read_bytes(), raw)
                (cache / key).write_bytes(raw)
            fetch.assert_called_once()

    def test_paths_and_foreign_archives_are_refused(self):
        for path in ('../lib', '/bin/java', 'lib//path', 'C:/outside', 'bin/..', 'a\\b', 'lib/.'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                sample.path_parts(path)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'example.jar'
            with ZipFile(path, 'w') as jar:
                jar.writestr('test.class', b'marker')
                jar.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\r\nClass-Path: guest.jar\r\n')
            with self.assertRaisesRegex(ValueError, 'external class path'):
                sample.marker(path, sample.digest(path.read_bytes()), 'test.class')
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                sample.marker(path, '0' * 64, 'test.class')

    def test_bundle_marker_must_match_the_selected_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'bundle.jar'
            member = dict(marker='io/Example.class', sha256=sample.digest(b'example'))
            with ZipFile(path, 'w') as jar:
                jar.writestr('Primary.class', b'primary')
                jar.writestr(member['marker'], b'example')

            def read(item):
                return sample.marker(path, sample.digest(path.read_bytes()), 'Primary.class', components=[item])

            self.assertEqual(read(member), sample.digest(b'primary'))
            for bad in [dict(member, sha256='0' * 64), dict(member, marker='other.class')]:
                with self.assertRaises(ValueError):
                    read(bad)
            with ZipFile(path, 'a') as jar:
                jar.writestr('META-INF/versions/17/' + member['marker'], b'another copy')
            with self.assertRaisesRegex(ValueError, 'versioned marker'):
                read(member)

    def test_transient_retries_only_and_isolated_child_environment(self):
        target = sample.META + 'test'
        with patch.object(sample, 'build_opener') as factory, patch.object(sample.time, 'sleep') as wait:
            factory.return_value.open.side_effect = HTTPError(target, 503, 'unavailable', {}, None)
            with self.assertRaises(HTTPError):
                sample.download(target, 20)
            self.assertEqual((factory.call_count, wait.call_count), (3, 2))
            factory.return_value.open.side_effect = HTTPError(target, 404, 'missing', {}, None)
            with self.assertRaises(HTTPError):
                sample.download(target, 20)
            self.assertEqual((factory.call_count, wait.call_count), (4, 2))
            with self.assertRaises(ValueError):
                sample.download('https://example.invalid', 20)
        with patch.dict(os.environ, JAVA_TOOL_OPTIONS='unexpected', CLASSPATH='extra'):
            env = sample.java_env(ROOT)
            self.assertFalse({'CLASSPATH', 'JAVA_TOOL_OPTIONS', 'GITHUB_TOKEN', 'GITHUB_ENV'} & env.keys())

    def test_incorrect_or_missing_jvm_results_never_make_a_receipt(self):
        raw = b'fixture'
        game = dict(component='java-runtime-delta', client_sha256=sample.digest(raw))
        spec = dict(url='ignored', size=len(raw), sha1=sha1(raw).hexdigest())
        line = 'DEFINED\t' + sample.digest(raw) + '\tnet/minecraft/client/main/Main.class\tmarker'
        with patch.object(sample, 'marker', return_value='marker'), patch.object(sample, 'download', return_value=raw):
            for response in [[], ['JVM\t21\t21.0\tLinux\tamd64'],
                             ['JVM\t8\t1.8\tLinux\tamd64', line, 'SYSTEM' + '\t0' * len(sample.CODEC_RESOURCES), 'TLS\t1\tTest\tp.Service']]:
                with tempfile.TemporaryDirectory() as temp, patch.object(sample, 'execute', return_value=response):
                    with self.assertRaisesRegex(ValueError, 'class origin|JVM'):
                        sample.measure('1.21', game, (spec, [], [], {}, {}), None, None, {}, {}, {}, Path(temp), entries={})
                    self.assertFalse((Path(temp) / '1.21/client.jar').exists())
