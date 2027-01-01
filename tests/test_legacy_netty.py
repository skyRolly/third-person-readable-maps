"""Offline controls for the isolated 4.1 transport comparison."""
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
