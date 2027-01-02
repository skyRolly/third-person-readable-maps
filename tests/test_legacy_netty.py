"""Offline controls for the isolated Netty comparisons."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

HERE = Path(__file__).resolve().parents[1] / 'diagnostics/launcher-origins'
with patch.object(sys, 'path', [str(HERE), *sys.path]):
    import legacy_netty as netty
    import observe


def launchers():
    _, _, games = observe.source_files()
    records = {}
    for name, game in games.items():
        major = observe.MAJORS[game['component']]
        patchy = 'com.mojang:patchy:' + ('1.3.9' if major == 8 else '2.2.10' if name == '1.18.2' else '2.1.6')
        records[name] = dict(component=game['component'], jvm=[str(major)], companion_archives=[patchy],
                             embedded_modules=game['embedded'],
                             overlap_resources=[dict(resource='io/netty/bootstrap/Bootstrap.class',
                                                     first=patchy)] if major == 8 else [])
    return records


class NettyComparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = launchers()

    def test_group_by_exact_pair_and_keep_service_variants_separate(self):
        groups = netty.inputs(self.original)
        self.assertEqual([len(g['games']) for g in groups.values()], [14, 2, 2, 1])
        self.assertEqual(groups['java-runtime-beta-2.2.10']['games'], ['1.18.2'])
        self.assertEqual(groups['java-runtime-beta-2.1.6']['games'], ['1.18', '1.18.1'])
        self.assertEqual(sum(len(row['games']) for row in groups.values()), 19)
        self.assertEqual(len(self.original), 48)

    def test_ambiguous_caller_reordering_or_different_patch_fails(self):
        for version, change in [('1.14', dict(overlap_resources=[])),
                                ('1.14', dict(companion_archives=['com.mojang:patchy:1.3.9'] * 2)),
                                ('1.17', dict(overlap_resources=self.original['1.14']['overlap_resources'])),
                                ('1.18.2', dict(companion_archives=['com.mojang:patchy:2.1.6'])),
                                ('1.18.1', dict(embedded_modules={})),
                                ('1.14.1', dict(jvm=['16'])),
                                ('26.3', dict(embedded_modules=self.original['1.14']['embedded_modules']))]:
            with self.subTest(version=version, field=list(change)):
                records = deepcopy(self.original)
                records[version].update(change)
                with self.assertRaises(ValueError):
                    netty.inputs(records)

    def test_only_selected_companions_are_kept_for_the_separate_comparison(self):
        name = 'com.mojang:patchy:2.2.10'
        relative = observe.library_path(name)
        payload = BytesIO()
        with ZipFile(payload, 'w') as jar:
            jar.writestr('sample/Fixture.class', b'bytes')
        raw = payload.getvalue()
        ref = dict(path=relative, url=observe.LIBRARIES + relative, size=len(raw), sha1='unused')
        with tempfile.TemporaryDirectory() as d, patch.object(observe, 'download', return_value=raw):
            root = Path(d)
            observe.check_companion(name, ref, sha256(raw).hexdigest(), set(), directory=root)
            self.assertFalse((root / relative).exists())
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                observe.check_companion(name, ref, '0' * 64, set(), keep=True, directory=root)
            self.assertFalse((root / relative).exists())
            observe.check_companion(name, ref, sha256(raw).hexdigest(), set(), keep=True, directory=root)
            self.assertEqual((root / relative).read_bytes(), raw)

    def test_checkout_and_upstream_source_have_separate_identities(self):
        report = dict(source='a' * 40, run='1', attempt='1', event='pull_request',
                      system='linux', selector='b' * 64)
        values = dict(upstream_source_sha256=netty.SOURCE)
        result = observe.bind_comparison(values, report, b'origin')
        self.assertEqual(result, dict(**report, **values, origin_sha256=sha256(b'origin').hexdigest()))
        with self.assertRaises(TypeError):
            observe.bind_comparison(dict(source=netty.SOURCE), report, b'origin')

    def test_source_member_and_reviewed_anchor_are_required(self):
        def archive(content):
            buffer = BytesIO()
            with ZipFile(buffer, 'w') as out:
                out.writestr('io/netty/bootstrap/AbstractBootstrap.java', content)
            return buffer.getvalue()

        addition = (HERE / 'legacy-options.java.inc').read_bytes()
        anchor = b'    static void setChannelOptions(\n'
        sample = anchor.ljust(20094, b' ')
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            netty.insert_overload(archive(sample), addition)
        with patch.object(netty, 'SOURCE', sha256(sample).hexdigest()):
            self.assertEqual(netty.insert_overload(archive(sample), addition), addition.rstrip() + b'\n\n' + sample)
        repeated = (anchor * 2).ljust(len(sample), b' ')
        with patch.object(netty, 'SOURCE', sha256(repeated).hexdigest()), self.assertRaisesRegex(ValueError, 'method'):
            netty.insert_overload(archive(repeated), addition)

    def test_maven_comparison_requires_exact_size_and_hash(self):
        name = 'io.netty:netty-transport:4.1.142.Final:sources'
        url = 'https://repo.maven.apache.org/maven2/io/netty/netty-transport/4.1.142.Final/' \
              'netty-transport-4.1.142.Final-sources.jar'
        pins = {name: (3, sha256(b'jar').hexdigest())}
        with patch.object(observe, 'build_opener') as opener:
            reply = opener.return_value.open.return_value.__enter__.return_value
            reply.status = 200
            reply.geturl.return_value = url
            for data in (b'ja', b'jars', b'bad'):
                reply.read.return_value = data
                with self.assertRaises(ValueError):
                    observe.central_bytes(name, pins)
            reply.read.return_value = b'jar'
            self.assertEqual(observe.central_bytes(name, pins), b'jar')
            reply.read.assert_called_with(4)
            opener.return_value.open.assert_called_with(url, timeout=45)


class PlatformComparison(unittest.TestCase):
    def test_legacy_components_keep_mac_resources_and_do_not_add_linux_arm(self):
        with patch.object(sys, "path", [str(HERE), *sys.path]):
            import netty_platforms as targets
        pins = targets.catalog()
        table = observe.netty_markers()
        for parent, names in table.items():
            early = parent.endswith('4.1.25.Final')
            source = {name: dict(parent=parent) for name in names}
            files = {'libnetty_transport_native_epoll_x86_64.so',
                     'libnetty_transport_native_kqueue_x86_64.jnilib'}
            if not early:
                files |= {'libnetty_transport_native_epoll_aarch_64.so',
                          'libnetty_transport_native_kqueue_aarch_64.jnilib',
                          'libnetty_resolver_dns_native_macos_x86_64.jnilib',
                          'libnetty_resolver_dns_native_macos_aarch_64.jnilib'}
            required = {'META-INF/native/' + name for name in files}
            inputs = targets.aggregate(parent, source, required, pins)
            self.assertEqual(len(inputs), 27 if early else 32)
            self.assertEqual({pins[n]['member'] for n in inputs if n.count(':') == 3}, required)
            self.assertIn('io.netty:netty-transport-classes-kqueue:4.1.142.Final', inputs)
            self.assertIn('io.netty:netty-codec-redis:4.1.142.Final', inputs)
            self.assertIn('io.netty:netty-codec-http2:4.1.142.Final', inputs)
            with self.assertRaisesRegex(ValueError, 'component'):
                targets.aggregate(parent, dict(list(source.items())[1:]), required, pins)
            for files in (set(), required | {'META-INF/native/unexpected.so'}):
                with self.assertRaisesRegex(ValueError, 'native'):
                    targets.aggregate(parent, source, files, pins)

    def test_split_preserves_classifiers_and_rejects_mixed_lines(self):
        with patch.object(sys, "path", [str(HERE), *sys.path]):
            import netty_platforms as targets
        pins = targets.catalog()
        current = [n.replace('4.2.19.Final', '4.2.16.Final') for n in pins if ':4.2.' in n]
        expected = {n for n in pins if ':4.2.' in n}
        self.assertEqual(len(expected), 15)
        self.assertEqual(targets.split(current, pins), expected)
        for bad in (current[:-1], current + current[:1], [n.replace('4.2.16', '4.20.16') for n in current],
                    [current[0].replace('4.2.16', '4.1.97'), *current[1:]],
                    [s.replace('osx-aarch_64', 'osx-x86_64') for s in current]):
            with self.subTest(removed=len(current) - len(bad)), self.assertRaises(ValueError):
                targets.split(bad, pins)

    def test_reused_inputs_are_rechecked_and_sources_are_never_on_the_sample_path(self):
        with patch.object(sys, 'path', [str(HERE), *sys.path]):
            import netty_platforms as targets
        pins = targets.catalog()
        transport = 'io.netty:netty-transport:4.1.142.Final'
        handler = 'io.netty:netty-handler:4.2.19.Final'
        legacy = dict(inputs=[transport, transport + ':sources'])
        cohort = dict(sample=[handler, 'com.google.guava:guava:33.7.2-jre'])
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            previous = targets.reusable(root, legacy, cohort)
            self.assertEqual(previous, {transport: root / 'netty/transport.jar',
                                        handler: root / 'cohort/sample/netty-handler.jar'})
            self.assertEqual(targets.reusable(root, legacy, None), {transport: previous[transport]})
            for key, path in previous.items():
                path.parent.mkdir(parents=True)
                for extra, reason in ((1, 'size'), (0, 'SHA-256')):
                    path.write_bytes(bytes(pins[key]['size'] + extra))
                    with self.assertRaisesRegex(ValueError, reason):
                        targets.prepare(root, {key: pins[key]}, previous)
                    self.assertFalse((root / Path(observe.library_path(key)).name).exists())

    def test_cpu_and_file_kind_must_match_classifier(self):
        with patch.object(sys, "path", [str(HERE), *sys.path]):
            import netty_platforms as targets
        linux = bytes.fromhex('7f454c4602010100000000000000000003003e00')
        mac = bytes.fromhex('cffaedfe0c00000100000000060000000e000000')
        for tag, data, wrong in [('osx-aarch_64', mac, 'osx-x86_64'),
                                 ('linux-x86_64', linux, 'linux-aarch_64')]:
            targets.machine(tag, data)
            for altered in (wrong, 'windows-x64', 'linux-x86_64' if tag == 'osx-aarch_64' else 'osx-aarch_64'):
                with self.subTest(tag=tag, altered=altered), self.assertRaisesRegex(ValueError, 'architecture'):
                    targets.machine(altered, data)
            with self.assertRaises(ValueError):
                targets.machine(tag, data[:3])


class ResolvedSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.object(sys, 'path', [str(HERE), *sys.path]):
            import resolved_inputs
        cls.reader = resolved_inputs
        cls.games = {}
        cls.netty = {}
        pins = resolved_inputs.platforms.catalog()
        _, _, games = observe.source_files()
        for version, game in games.items():
            cls.games[version] = dict(component=game['component'], product=game['product'],
                                      audit_matches=game['matches'], embedded_modules=game['embedded'],
                                      launcher=game['launcher']['sha256'])
            # Reconstruct the selected component sets without fetching JARs.
            if game['embedded']:
                count = 2 if game['component'] in ('jre-legacy', 'java-runtime-alpha') else 6
                parent = next(iter(game['embedded'].values()))['parent']
                files = {p['member'] for k, p in pins.items() if ':4.1.' in k and k.count(':') == 3 and
                         (count == 6 or ('x86_64' in k and 'resolver-dns' not in k))}
                chosen = resolved_inputs.platforms.aggregate(parent, game['embedded'], files, pins)
            else:
                line = '4.2.' if version.startswith('26.') or version == '1.21.11' else '4.1.'
                modules = {'buffer', 'codec', 'common', 'handler', 'resolver', 'transport',
                           'transport-classes-epoll', 'transport-native-epoll', 'transport-native-unix-common'}
                if version in ('1.21.9', '1.21.10'):
                    modules.add('codec-http')
                chosen = {k for k in pins if ':' + line in k and
                          (line == '4.2.' or k.split(':')[1].removeprefix('netty-') in modules)}
            cls.netty[version] = sorted(chosen)

    def test_resolved_graph_keeps_the_loader_and_platform_variants(self):
        record = self.reader.catalog()
        samples = self.reader.plans(self.games, self.netty, record)
        self.assertEqual(len(samples), 12)
        per_game = {v: set(names) for (_, names), versions in samples.items() for v in versions}
        self.assertEqual(per_game.keys(), self.games.keys())
        for v, names in per_game.items():
            self.assertEqual({n for n in names if n.startswith('io.netty:')}, set(self.netty[v]))
            self.assertIn('com.google.guava:failureaccess:1.0.3', names)
            self.assertIn('org.jspecify:jspecify:1.0.1', names)
            self.assertEqual('com.fasterxml:aalto-xml:1.0.0' in names,
                             self.games[v]['component'] in ('jre-legacy', 'java-runtime-alpha', 'java-runtime-beta'))
        asm = {k for k in record['libraries'] if k.startswith('org.ow2.asm:')}
        self.assertEqual(len(asm), 5)
        for version in range(2, 11):
            selection = per_game['1.21.' + str(version)]
            self.assertTrue(asm <= selection)
            self.assertIn('net.minidev:accessors-smart:2.5.2', selection)
            self.assertIn('net.minidev:json-smart:2.5.2', selection)
        self.assertFalse(asm & per_game['26.3'])

    def test_comparison_covers_warnings_as_well_as_blocking_matches(self):
        doc = self.reader.catalog()
        plans = self.reader.plans(self.games, self.netty, doc)
        by_version = {v: names for (_, names), versions in plans.items() for v in versions}
        for version in self.games:
            matches = self.games[version]['audit_matches']
            if 'pkg:maven/org.apache.httpcomponents/httpclient@4.3.3' in matches:
                self.assertIn('org.apache.httpcomponents:httpclient:4.5.14', by_version[version])
            if 'pkg:maven/com.microsoft.azure/msal4j@1.15.0' in matches:
                self.assertIn('com.microsoft.azure:msal4j:1.17.2', by_version[version])

    def test_reject_uncovered_and_still_matched_comparison_packages(self):
        for missing in (True, False):
            for embedded in (True, False):
                games = deepcopy(self.games)
                key = 'pkg:maven/example/uncovered@1' if missing else 'pkg:maven/io.netty/netty-handler@4.1.142.Final'
                if embedded:
                    games['1.14']['embedded_modules'][key] = dict(
                        parent='io.netty:netty-all:4.1.25.Final', matches={'example': True})
                else:
                    games['1.14']['audit_matches'][key] = {'example': False}
                with self.subTest(missing=missing, embedded=embedded), self.assertRaisesRegex(
                        ValueError, 'matched library'):
                    self.reader.plans(games, self.netty, self.reader.catalog())

    def test_comparison_cannot_restore_a_version_matched_in_another_group(self):
        games = deepcopy(self.games)
        games['26.3']['audit_matches']['pkg:maven/io.netty/netty-handler@4.1.142.Final'] = {'example': True}
        with self.assertRaisesRegex(ValueError, 'retains a matched library'):
            self.reader.plans(games, self.netty, self.reader.catalog())

    def test_comparison_cannot_keep_an_aggregate_with_only_component_matches(self):
        game = self.games['1.18']
        parent = 'io.netty:netty-all:4.1.68.Final'
        self.assertNotIn(observe.package_url(parent), game['audit_matches'])
        with self.assertRaisesRegex(ValueError, 'retains the original aggregate'):
            self.reader.check_replacements(game, [parent], self.reader.matched_packages(game))

    def test_wrong_archives_missing_transitive_and_different_stock_fail(self):
        for change in ('loader', 'missing', 'swap', 'stock', 'netty', 'duplicate'):
            doc = self.reader.catalog()
            stock, netty = deepcopy(self.games), deepcopy(self.netty)
            if change == 'loader':
                profile, = [row for row in doc['profiles'] if '1.21.10' in row['versions']]
                profile['direct'].remove('org.ow2.asm:asm:9.10.1')
            if change == 'missing':
                doc['profiles'][0]['transitive'].remove('com.fasterxml:aalto-xml:1.0.0')
            if change == 'swap':
                doc['profiles'][0]['versions'][0] = '26.3'
            if change == 'stock':
                stock['1.14']['product'] = 'a' * 40
            if change == 'netty':
                netty['26.3'].pop()
            if change == 'duplicate':
                doc['profiles'][0]['direct'].append(doc['profiles'][0]['direct'][0])
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.reader.plans(stock, netty, doc)
