"""Offline checks for the private logging comparison and its source bindings."""
import importlib.util
from fnmatch import fnmatchcase
from io import BytesIO
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('logging_comparison', ROOT / 'diagnostics/launcher-logging/compare.py')
sample = importlib.util.module_from_spec(SPEC)
with patch.object(sys, 'path', sys.path.copy()):
    SPEC.loader.exec_module(sample)


class LoggingComparison(unittest.TestCase):
    def test_current_inputs_have_an_aligned_bridge_and_keep_their_providers(self):
        _, _, games = sample.origins.source_files()
        data = sample.pinned((sample.HISTORY / 'observations.zip').read_bytes(), sample.HISTORIC)
        rows = {}
        with ZipFile(BytesIO(data)) as archive:
            for v, game in games.items():
                prior = sample.decode(archive.read(v + '.json'))
                self.assertEqual(game['product'], prior['product'])
                self.assertEqual(game['launcher']['sha1'], prior['manifest'])
                self.assertEqual(game['component'], prior['component'])
                names = prior['classpath_order']
                provider = prior['appenders']['SysOut']['layout_source']
                selected = [k for k in names if k.startswith((sample.LOG, sample.FACADE)) or k == provider]
                compared = list(map(sample.comparison, selected))
                self.assertIn(provider, compared)
                self.assertEqual([n for n in compared if n.startswith(sample.FACADE)],
                                 [] if prior['java'] == 8 else [sample.FACADE + '2.0.17'])
                self.assertEqual(set(n for n in compared if n.startswith(sample.LOG)),
                                 {n for n in sample.CENTRAL if 'slf4j' not in n or prior['java'] != 8})
                rows[v] = (prior['component'], prior['config'], tuple(selected), tuple(compared))
        self.assertEqual(len(rows), 48)
        self.assertEqual(len({r[:3] for r in rows.values()}), 13)
        self.assertEqual(len({(c, xml, after) for c, xml, _, after in rows.values()}), 12)

    def test_manifest_changes_cannot_select_extra_providers(self):
        _, _, games = sample.origins.source_files()
        game = games['1.17']
        with ZipFile(sample.HISTORY / 'observations.zip') as archive:
            prior = sample.decode(archive.read('1.17.json'))
        selected = [n for n in prior['classpath_order'] if n.startswith((sample.LOG, sample.FACADE))
                    or n == prior['appenders']['SysOut']['layout_source']]
        libraries = []
        for name in selected:
            path = sample.origins.library_path(name)
            ref = dict(path=path, url=sample.origins.LIBRARIES + path)
            libraries.append(dict(name=name, downloads={'artifact': ref}))
        xml = dict(id=prior['config'], sha1='a' * 40)
        xml['url'] = sample.origins.DATA + xml['sha1'] + '/' + xml['id']
        config = dict(type='log4j2-xml', argument='-Dlog4j.configurationFile=$' + '{path}', file=xml)
        doc = dict(id='1.17', type='release', javaVersion=dict(component=game['component'], majorVersion=16),
                   logging=dict(client=config), libraries=libraries)
        self.assertEqual(sample.selected_inputs('1.17', game, prior, doc)[0], selected)
        for changed in [libraries[::-1], libraries[:-1], libraries + libraries[:1],
                        [dict(libraries[0], rules=[]), *libraries[1:]]]:
            with self.assertRaisesRegex(ValueError, 'different logging libraries'):
                sample.selected_inputs('1.17', game, prior, dict(doc, libraries=changed))
        xml['url'] = 'https://example.invalid/config.xml'
        with self.assertRaisesRegex(ValueError, 'different logging configuration'):
            sample.selected_inputs('1.17', game, prior, doc)

    def test_measurement_requires_correct_platform_origin_and_exact_layout(self):
        api, core, factory, facade = [sample.LOG + s for s in ('api:2', 'core:2', 'slf4j2-impl:2')] + [
            sample.FACADE + '2']
        names = [api, core, factory, facade]
        files = {n: Path(str(i) + '.jar') for i, n in enumerate(names)}
        case = dict(libraries=names, appenders={'File': ['App', core, 'Layout', core, 'pattern']})
        lines = ['PLATFORM\tWindows 11\tamd64', 'SLF4J\t3.jar\t' + sample.BINDING + '\t2.jar',
                 'JAVA\t17.0.1', 'API\t0.jar', 'CORE\t1.jar',
                 'ROOT\tFile\tApp\t1.jar\tLayout\t1.jar\tpattern', 'CONFIGURED']
        result = sample.check_output(lines, case, files, 'Windows')
        self.assertEqual(result['providers']['bridge'], factory)
        for old, new in [('Windows', 'Linux'), ('amd64', 'x86'), ('2.jar', '1.jar'), ('3.jar', '0.jar'),
                         (sample.BINDING, 'NoProvider'), ('pattern', 'other'), ('CONFIGURED', '')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                sample.check_output([s.replace(old, new) for s in lines], case, files, 'Windows')
        for data in (lines[:1] + lines[2:], lines + lines[-1:], lines[:-2] + lines[-1:]):
            with self.assertRaises(ValueError):
                sample.check_output(data, case, files, 'Windows')

    def test_workflows_cover_shared_inputs(self):
        inputs = {sample.origins.HERE / name for name in ('observe.py', 'netty-markers.csv', 'origins.json')}
        read = Path.read_bytes

        def collect(path):
            inputs.add(path)
            return read(path)

        with patch.object(Path, 'read_bytes', collect):
            sample.origins.source_files()
        for job, specific in {
                'origins': {sample.origins.HERE / name for name in ('Origin.java', 'companions.json')},
                'logging': {sample.HERE / 'Binding.java', sample.HERE / 'compare.py',
                            *(sample.HISTORY / name for name in ('LayoutIdentity.java', 'offline.py.txt',
                                                                 'observations.zip'))},
        }.items():
            workflow = ROOT / f'.github/workflows/launcher-{job}.yml'
            trigger = workflow.read_text(encoding='ascii').split('  pull_request:\n', 1)[1]
            paths = trigger.split('  workflow_dispatch:', 1)[0].split('    paths:\n', 1)[1]
            patterns = re.findall(r"^      - '([^']+)'$", paths, re.MULTILINE)
            for path in inputs | specific | {workflow, ROOT / f'tests/test_launcher_{job}.py'}:
                name = path.relative_to(ROOT).as_posix()
                with self.subTest(job=job, path=name):
                    self.assertTrue(any(fnmatchcase(name, pattern) for pattern in patterns), name)

    def test_utf8_provider_paths_preserve_startup_bytes_and_exact_origins(self):
        api, core, bridge = [sample.LOG + suffix for suffix in ('api:2', 'core:2', 'slf4j2-impl:2')]
        facade = sample.FACADE + '2'
        case = dict(libraries=[api, core, bridge, facade], appenders={'File': ['App', core, 'Layout', core, '-']})
        with tempfile.TemporaryDirectory(prefix='Jos\u00e9 temp-') as folder:
            paths = {key: Path(folder) / f'{i}.jar' for i, key in enumerate(case['libraries'])}
            startup = b'notice \xff\r\n'
            lines = ['BINDING\t1', 'PLATFORM\tWindows 11\tamd64',
                     f'SLF4J\t{paths[facade]}\t{sample.BINDING}\t{paths[bridge]}',
                     'JAVA\t17', f'API\t{paths[api]}', f'CORE\t{paths[core]}',
                     f'ROOT\tFile\tApp\t{paths[core]}\tLayout\t{paths[core]}\t-', 'CONFIGURED']
            for newline in ('\n', '\r\n'):
                wire = startup + (newline.join(lines) + newline).encode('utf-8')
                result = sample.read_measurement(wire, case, paths, 'Windows')
                self.assertEqual(result['startup_sha256'], sample.digest(startup))
                self.assertEqual(result['providers']['bridge'], bridge)
                for invalid in (b'\xff', b'e'):
                    with self.assertRaises(ValueError):
                        sample.read_measurement(wire.replace(b'\xc3\xa9', invalid, 1), case, paths, 'Windows')

    def test_startup_output_cannot_mask_a_missing_or_invalid_measurement(self):
        api, core = sample.LOG + 'api:2', sample.LOG + 'core:2'
        case = dict(libraries=[api, core], appenders={'File': ['App', core, 'Layout', core, 'pattern']})
        paths = {api: Path('api.jar'), core: Path('core.jar')}
        lines = [b'BINDING\t1', b'PLATFORM\tLinux\tamd64', b'JAVA\t1.8.0_202-b08',
                 b'API\tapi.jar', b'CORE\tcore.jar', b'ROOT\tFile\tApp\tcore.jar\tLayout\tcore.jar\tpattern',
                 b'CONFIGURED']

        def read(data):
            return sample.read_measurement(data, case, paths, 'Linux')

        for newline in (b'\n', b'\r\n'):
            startup = b'provider startup notice' + newline
            body = newline.join(lines) + newline
            self.assertEqual(read(body)['startup_bytes'], 0)
            report = read(startup + body)
            self.assertEqual(report['jvm'], '1.8.0_202-b08')
            self.assertEqual((report['startup_bytes'], report['startup_sha256']),
                             (len(startup), sample.digest(startup)))
            for bad in (lines[1:], lines[:1] + lines, lines[:2] + lines[3:], lines[:2] + [b'notice'] + lines[2:],
                        lines[:-1], lines + [b'extra'], [b'JAVA\tunexpected'] + lines, [b'BINDING\t2'] + lines,
                        lines[:3] + [b'API\tother.jar'] + lines[4:]):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    read(startup + newline.join(bad) + newline)

    def test_unknown_or_redirected_comparison_archive_is_rejected(self):
        key = next(iter(sample.CENTRAL))
        with patch.object(sample.origins, 'build_opener') as opener, patch.object(sample.origins.time, 'sleep') as delay:
            with self.assertRaises(KeyError):
                sample.central_bytes('other:module:1')
            opener.assert_not_called()
            opener.return_value.open.side_effect = HTTPError('unused', 302, 'redirected', {}, None)
            with self.assertRaises(HTTPError):
                sample.central_bytes(key)
            delay.assert_not_called()
            opener.return_value.open.side_effect = HTTPError('unused', 503, 'busy', {}, None)
            with self.assertRaises(HTTPError):
                sample.central_bytes(key)
            self.assertEqual(delay.call_count, 2)

    def test_reject_indirect_inputs_and_modified_private_copy_before_launch(self):
        with tempfile.TemporaryDirectory() as d, patch.object(sample.subprocess, 'run') as launch:
            folder = Path(d)
            with self.assertRaisesRegex(ValueError, 'XML'):
                sample.place(folder, 'client-1.12.xml', b'<!DOCTYPE config>')
            for entry in ['class-path: extra.jar', 'Class-Path: extra.jar']:
                raw = BytesIO()
                with ZipFile(raw, 'w') as z:
                    z.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\r' + entry + '\r')
                with self.assertRaisesRegex(ValueError, 'archive links'):
                    sample.place(folder, 'example:test:1', raw.getvalue())
            xml = 'client-1.12.xml'
            path = sample.place(folder, xml, b'one')
            path.write_bytes(b'two')
            with self.assertRaisesRegex(ValueError, 'private input changed'):
                sample.check_case(folder, None, None, {'xml': xml, 'libraries': []}, {xml: path},
                                  {xml: sample.digest(b'one')})
            launch.assert_not_called()
