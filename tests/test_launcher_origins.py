"""Offline controls for the ordinary, non-authorizing origin sample."""
from hashlib import sha1
import importlib.util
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
            for response in [[], ['JVM\t21\t21.0\tLinux\tamd64'], ['JVM\t8\t1.8\tLinux\tamd64', line]]:
                with tempfile.TemporaryDirectory() as temp, patch.object(sample, 'execute', return_value=response):
                    with self.assertRaisesRegex(ValueError, 'class origin|JVM'):
                        sample.measure('1.21', game, (spec, [], []), None, None, {}, {}, {}, Path(temp))
                    self.assertFalse((Path(temp) / '1.21/client.jar').exists())
