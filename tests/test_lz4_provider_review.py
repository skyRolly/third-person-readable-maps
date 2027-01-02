"""Replay the mixed component review across original audit, launcher and Gradle records."""
from copy import deepcopy
from datetime import date
import unittest

from rehearsal_inputs import decode, zip_members
from test_http_format_review import ArchiveReviewFixture, read
from verify_observed_security_runs import LegacyXmlReview, Lz4ProviderReview as Review


class Lz4ProviderTests(ArchiveReviewFixture, unittest.TestCase):
    review_day = date(2027, 1, 2)
    review = Review
    predecessor = LegacyXmlReview

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        groups = cls.meta['builds']['groups']
        cls.builds = zip_members(read(Review.DIRECTORY + 'builds.zip'),
                                 [str(h['artifact']) + '.zip' for p in groups.values() for h in p.values()], 'builds')
        hosts = cls.meta['platforms']
        origins = zip_members(read(Review.DIRECTORY + 'origins.zip'),
                              [str(h['artifact']) + '.zip' for h in hosts.values()], 'origins')
        raw = origins[str(hosts['windows-x64']['artifact']) + '.zip']
        cls.sample = decode(zip_members(raw, ['origins.json'], 'origin')['origins.json'])

    def test_mixed_review_requires_both_collections_and_unchanged_selection(self):
        result = self.replay()
        self.assertEqual((result['groups'], result['updated'], result['matches'], result['blocking'],
                          result['warnings']), (13, 5, 786, 579, 207))
        self.assertFalse(result['runtime_observed'] or result['security_accepted'] or result['authorizes_release'])
        for name in ('builds.zip', 'origins.zip', 'uploads.zip', 'classes.json', 'inputs.zip'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.replay(**{Review.DIRECTORY + name: b'changed'})
        for path in ('diagnostics/gradle-providers/collect.py', 'diagnostics/launcher-origins/observe.py',
                     '.github/workflows/build-providers.yml', 'scripts/audit_dependencies.py', Review.ACTIVE):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.replay(**{path: b'changed'})

    def test_each_embedded_or_direct_scope_is_required(self):
        old, new = (decode(x['ledger.json']) for x in (self.old, self.new))
        changed = Review.changed_keys(old, new, self.pins, self.meta['older'])
        keys = set().union(*changed.values())
        self.assertEqual(keys, self.meta['bind'].keys())
        self.assertEqual(len(keys), 8)
        for before, after in zip(old['records'], new['records']):
            if before['key'] not in keys:
                continue
            scopes = before['scopes']
            for index in range(len(scopes)):
                before['scopes'] = after['scopes'] = scopes[:index] + scopes[index + 1:]
                with self.subTest(key=before['key'], index=index), self.assertRaisesRegex(ValueError, 'scope'):
                    Review.changed_keys(old, new, self.pins, self.meta['older'])
            before['scopes'] = after['scopes'] = scopes
        removed = next(k for k in self.meta['bind'] if '4.1.97.' in k)
        new['records'] = [a if a['key'] != removed else b for a, b in zip(new['records'], old['records'])]
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            Review.changed_keys(old, new, self.pins, self.meta['older'])

    def test_only_the_omitted_empty_intermediary_map_is_added(self):
        before = decode(read(self.pins['1.19.3']['dependency_report']['path']))
        self.assertNotIn('additional_intermediary', before)
        self.assertEqual(Review.reviewed_report(before, [])['additional_intermediary'], {})
        for extra in (dict(additional_intermediary={'x': []}), dict(branch='mc/1.19.4-1.20.4'),
                      dict(scanned_on='2027-01-02')):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, 'original LZ4 scan'):
                Review.reviewed_report(dict(before, **extra), [])

    def test_identical_decoder_can_have_very_different_providers(self):
        absent, present = (self.meta['games'][v] for v in ('1.20.2', '1.20.5'))
        self.assertEqual(absent['decoder'], present['decoder'])
        self.assertFalse(absent['providers'])
        name, = present['providers']
        for version, library in [('1.20.2', 'client'), ('1.20.5', name)]:
            report = deepcopy(self.sample)
            reports = report['games'][version]['codec_resources']
            reports[library] = [] if version == '1.20.5' else [Review.REQUIRED[0] + '.class']
            with self.subTest(game=version), self.assertRaisesRegex(ValueError, 'LZ4 resource'):
                Review.check_classes(self.meta, report, self.pins, self.games)
        report = deepcopy(self.sample)
        report['games']['1.14']['system_codec_resources'].append(Review.REQUIRED[0] + '.class')
        with self.assertRaisesRegex(ValueError, 'LZ4 resource'):
            Review.check_classes(self.meta, report, self.pins, self.games)

    def test_constructor_and_supplementary_inputs_are_checked(self):
        for version in self.meta['sources']:
            meta = deepcopy(self.meta)
            meta['sources'][version]['calls'].popitem()
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, 'factory requirement'):
                Review.check_boundary(meta)
        meta = deepcopy(self.meta)
        child, = [r for entry in meta['additional'].values() for r in entry['info']['nested'].values()]
        child['info']['providers'].append(Review.REQUIRED[1] + '.class')
        with self.assertRaisesRegex(ValueError, 'competing provider'):
            Review.check_boundary(meta)
        meta = deepcopy(self.meta)
        item = next(v for k, v in meta['inventory'].items() if 'natives-osx' in k)
        item['entries'].append(Review.REQUIRED[0] + '.class')
        with self.assertRaisesRegex(ValueError, 'launcher provider'):
            Review.check_boundary(meta)

    def test_no_ambient_nested_or_multi_release_build_provider(self):
        for group in ('1.14-1.14.4', '1.19.3', '1.20.5-1.20.6'):
            host = self.meta['builds']['groups'][group]['Windows']
            raw = self.builds[str(host['artifact']) + '.zip']
            data = decode(zip_members(raw, ['inputs.json'], 'build')['inputs.json'])
            args = (self.meta, self.pins[group], self.meta['base_selection_sha256'], group, 'Windows', host)
            Review.check_build(*args, data)
            with self.assertRaisesRegex(ValueError, 'build scopes'):
                Review.check_build(*args, dict(data, scopes=dict(data['scopes'], compile=[])))
            for location in ('ordinary', 'nested', 'multi'):
                report = deepcopy(data)
                jar = next(x for x in report['archives'].values() if not x['entries'] and
                           bool(x['nested']) == (location == 'nested'))
                if location == 'nested':
                    jar = next(iter(jar['nested'].values()))['contents']
                prefix = 'META-INF/versions/11/' if location == 'multi' else ''
                jar['entries'][prefix + Review.REQUIRED[0] + '.class'] = '1' * 64
                with self.subTest(group=group, location=location):
                    with self.assertRaisesRegex(ValueError, 'provider|distribution'):
                        Review.check_build(*args, report)
