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

    def test_packaged_json_requires_an_object(self):
        for path in ('fabric.mod.json', 'thirdpersonreadablemaps.mixins.json'):
            for raw in (b'[]', b'null', b'"text"', b'42', b'true'):
                with self.subTest(path=path, raw=raw):
                    buf = io.BytesIO()
                    with ZipFile(buf, 'w') as jar:
                        jar.writestr(path, raw)
                    with ZipFile(io.BytesIO(buf.getvalue())) as jar:
                        with self.assertRaisesRegex(ValueError, 'JSON resource must be an object'):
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
        game_linkage.validate_mixin_min_version({})
        for version in ('0', '0.8', '0.8.7', '0.8.7.0', '0.8.6', '0.7.99',
                        '0.7.32767', '0.8.6.32767', '00000.00008.00007.00000'):
            with self.subTest(version=version):
                game_linkage.validate_mixin_min_version({'minVersion': version})
        for version in ('0.8.8', '0.8.10', '0.9', '1.0', '0.8.7.1', 'bad', '0.8-SNAPSHOT', None, 8,
                        '0.7.32768', '0.8.6.32768', '0.0.99999', '0.32768.0',
                        '0.000008', '0.8.000007', '000000', '\uff10.\uff18.\uff17', '\u0660.\u0668.\u0667',
                        '', '0.8.7.0.0', '.8', '0..8', '+0.8', '0.8\n'):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, 'Mixin minVersion'):
                game_linkage.validate_mixin_min_version({'minVersion': version})

    def test_mixin_runtime_config_requirements(self):
        for major in (52, 60, 61, 65, 69):
            with self.subTest(major=major):
                game_linkage.validate_mixin_config({}, major)
                game_linkage.validate_mixin_config({'requiredFeatures': [],
                                                    'compatibilityLevel': 'JAVA_' + str(major - 44)}, major)
                game_linkage.validate_mixin_config({'compatibilityLevel': 'JAVA_8'}, major)
                for features in (['NOT_A_MIXIN_FEATURE'], [''], '', False, {}, None):
                    with self.subTest(features=features), self.assertRaisesRegex(ValueError, 'requiredFeatures'):
                        game_linkage.validate_mixin_config({'requiredFeatures': features}, major)
                for level in ('NOT_A_LEVEL', 'JAVA_' + str(major - 43), 'JAVA_26', 'JAVA_5', None, [], 8):
                    with self.subTest(level=level), self.assertRaisesRegex(ValueError, 'compatibilityLevel'):
                        game_linkage.validate_mixin_config({'compatibilityLevel': level}, major)

    def test_mixin_parent_configurations_require_separate_modeling(self):
        game_linkage.validate_mixin_config({'required': True, 'minVersion': '0.8.7'}, 52)
        for parent in ('missing.mixins.json', '', None, False, {}, []):
            with self.subTest(parent=parent), self.assertRaisesRegex(ValueError, 'Mixin parent configuration'):
                game_linkage.validate_mixin_config({'parent': parent}, 52)

    def test_mixin_injector_options_match_supported_types(self):
        for options in ({}, {'defaultRequire': 1}, {'defaultGroup': 'default'}, {'defaultGroup': ''},
                        {'namespace': 'fixture'}, {'injectionPoints': [], 'dynamicSelectors': []},
                        {'maxShiftBy': 5}):
            with self.subTest(options=options):
                game_linkage.validate_mixin_config({'injectors': options}, 52)
        for options in (None, [], True, 1, 'default', {'defaultGroup': []}, {'defaultGroup': None},
                        {'defaultGroup': 1}, {'namespace': []}, {'namespace': None},
                        {'defaultRequire': True}, {'defaultRequire': '1'}, {'defaultRequire': 1.5},
                        {'defaultRequire': 2147483648}, {'defaultRequire': -1},
                        {'maxShiftBy': True}, {'maxShiftBy': 6}, {'maxShiftBy': -1},
                        {'injectionPoints': ['fixture.Custom']}, {'injectionPoints': {}},
                        {'dynamicSelectors': ['fixture.Custom']}, {'unknown': True}):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, 'injectors'):
                game_linkage.validate_mixin_config({'injectors': options}, 52)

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
        import tempfile
        for key, value in (('minVersion', '0.8.10'), ('minVersion', '0.7.32768'),
                           ('minVersion', '0.8.6.32768'), ('minVersion', '0.8.000007'),
                           ('minVersion', '\uff10.\uff18.\uff17'), ('requiredFeatures', ['NOT_A_MIXIN_FEATURE']),
                           ('compatibilityLevel', 'NOT_A_LEVEL'),
                           ('parent', 'missing.mixins.json'),
                           ('injectors', {'defaultRequire': 1, 'defaultGroup': []})):
            with self.subTest(key=key, value=value), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / 'candidate.jar'
                with ZipFile(path, 'w') as jar:
                    jar.writestr('fabric.mod.json', json.dumps(metadata))
                    jar.writestr('thirdpersonreadablemaps.mixins.json', json.dumps(dict(config, **{key: value})))
                with patch.object(verifier, 'get', side_effect=AssertionError('unexpected network')):
                    with self.assertRaisesRegex(ValueError, key):
                        verifier.verify(path, None, None)


if __name__ == '__main__':
    unittest.main()
