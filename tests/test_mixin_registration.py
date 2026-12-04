"""Fabric must load exactly the client Mixin configuration that was verified."""
from pathlib import Path
import sys
import io
from zipfile import ZipFile
import unittest
import warnings

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage


class MixinRegistrationTests(unittest.TestCase):
    def test_packaged_json_rejects_duplicate_archive_entries(self):
        for path in ('fabric.mod.json', 'thirdpersonreadablemaps.mixins.json'):
            with self.subTest(path=path):
                buf = io.BytesIO()
                with ZipFile(buf, 'w') as jar:
                    jar.writestr(path, b'{"mixins":[]}')
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore', UserWarning)
                        jar.writestr(path, b'{"mixins":["MissingMixin"]}')
                with ZipFile(io.BytesIO(buf.getvalue())) as jar:
                    with self.assertRaisesRegex(ValueError, 'missing or duplicate candidate resource'):
                        game_linkage.read_candidate_json(jar, path)

    def test_packaged_json_rejects_duplicate_registrations(self):
        for path in ('fabric.mod.json', 'thirdpersonreadablemaps.mixins.json'):
            for raw in (b'{"mixins":["MissingMixin"],"mixins":[]}',
                        b'{"nested":{"mixins":[],"mixins":[]}}'):
                with self.subTest(path=path, raw=raw):
                    buf = io.BytesIO()
                    with ZipFile(buf, 'w') as jar:
                        jar.writestr(path, raw)
                    with ZipFile(io.BytesIO(buf.getvalue())) as jar:
                        with self.assertRaisesRegex(ValueError, 'duplicate JSON key: mixins'):
                            game_linkage.read_candidate_json(jar, path)
            buf = io.BytesIO()
            with ZipFile(buf, 'w') as jar:
                jar.writestr(path, b'{"mixins":[]}')
            with ZipFile(io.BytesIO(buf.getvalue())) as jar:
                self.assertEqual(game_linkage.read_candidate_json(jar, path), {'mixins': []})

    def test_packaged_json_requires_utf8(self):
        for path in ('fabric.mod.json', 'thirdpersonreadablemaps.mixins.json'):
            for encoding in ('utf-8', 'utf-16', 'utf-32'):
                with self.subTest(path=path, encoding=encoding):
                    buf = io.BytesIO()
                    with ZipFile(buf, 'w') as jar:
                        jar.writestr(path, '{"mixins":[]}'.encode(encoding))
                    with ZipFile(io.BytesIO(buf.getvalue())) as jar:
                        if encoding == 'utf-8':
                            self.assertEqual(game_linkage.read_candidate_json(jar, path), {'mixins': []})
                        else:
                            with self.assertRaises(ValueError):
                                game_linkage.read_candidate_json(jar, path)

    def test_fabric_metadata_bom_preserves_strict_json_checks(self):
        for path, raw, valid in (
                ('fabric.mod.json', b'\xef\xbb\xbf{"mixins":[]}', True),
                ('fabric.mod.json', b'\xef\xbb\xbf{"mixins":[],"mixins":[]}', False),
                ('fabric.mod.json', b' \xef\xbb\xbf{"mixins":[]}', False),
                ('thirdpersonreadablemaps.mixins.json', b'\xef\xbb\xbf{"mixins":[]}', False)):
            with self.subTest(path=path, raw=raw):
                buf = io.BytesIO()
                with ZipFile(buf, 'w') as jar:
                    jar.writestr(path, raw)
                with ZipFile(io.BytesIO(buf.getvalue())) as jar:
                    if valid:
                        self.assertEqual(game_linkage.read_candidate_json(jar, path), {'mixins': []})
                    else:
                        with self.assertRaises(ValueError):
                            game_linkage.read_candidate_json(jar, path)

    def test_supported_and_unsupported_fabric_registrations(self):
        name = 'thirdpersonreadablemaps.mixins.json'
        for entry in (name, {'config': name}, {'config': name, 'environment': '*'},
                      {'config': name, 'environment': 'client'}):
            with self.subTest(entry=entry):
                game_linkage.validate_mixin_registration({'mixins': [entry]})
        for environment in ('*', 'client'):
            game_linkage.validate_mixin_registration({'environment': environment, 'mixins': [name]})
        for environment in ('server', 'invalid', None):
            with self.subTest(environment=environment), self.assertRaisesRegex(ValueError, 'does not permit clients'):
                game_linkage.validate_mixin_registration({'environment': environment, 'mixins': [name]})
        for value in (None, [], [name, 'other.mixins.json'], ['other.mixins.json'],
                      [{'config': name, 'environment': 'server'}],
                      [{'config': name, 'environment': 'invalid'}],
                      [{'config': name, 'unknown': True}], [None], name):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'Mixin registration'):
                game_linkage.validate_mixin_registration({'mixins': value})

    def test_mixin_minimum_version_is_bounded_by_pinned_runtime(self):
        for version in ('0.8', '0.8.7', '0.8.7.0', '0.8.6', '0.7.99'):
            with self.subTest(version=version):
                game_linkage.validate_mixin_min_version({'minVersion': version})
        for version in ('0.8.8', '0.8.10', '0.9', '1.0', '0.8.7.1', 'bad', '0.8-SNAPSHOT', None, 8):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, 'Mixin minVersion'):
                game_linkage.validate_mixin_min_version({'minVersion': version})

    def test_packaged_verifier_checks_minimum_version_before_network(self):
        import json
        import verify_supported_apis as verifier
        from unittest.mock import patch
        metadata = json.loads((ROOT / 'src/main/resources/fabric.mod.json').read_text(encoding='utf-8'))
        props = dict(line.split('=', 1) for line in (ROOT / 'gradle.properties').read_text().splitlines()
                     if '=' in line and not line.lstrip().startswith('#'))
        advertised = metadata['depends']['minecraft']
        if isinstance(advertised, str) and advertised.startswith('${'):
            advertised = props[advertised[2:-1]]
        metadata['depends']['minecraft'] = advertised
        config = json.loads((ROOT / 'src/main/resources/thirdpersonreadablemaps.mixins.json').read_text(encoding='utf-8'))
        config['minVersion'] = '0.8.10'
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'candidate.jar'
            with ZipFile(path, 'w') as jar:
                jar.writestr('fabric.mod.json', json.dumps(metadata))
                jar.writestr('thirdpersonreadablemaps.mixins.json', json.dumps(config))
            with patch.object(verifier, 'get', side_effect=AssertionError('unexpected network')):
                with self.assertRaisesRegex(ValueError, 'Mixin minVersion'):
                    verifier.verify(path, None, None)


if __name__ == '__main__':
    unittest.main()
