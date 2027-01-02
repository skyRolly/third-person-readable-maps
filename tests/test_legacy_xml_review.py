"""Exercise the paired build and stock game inputs for the legacy XML review."""
from copy import deepcopy
from datetime import date
import unittest

from rehearsal_inputs import decode, zip_members
from test_http_format_review import ArchiveReviewFixture, read
from verify_observed_security_runs import LegacyXmlReview as Review, OptionalProviderReview


class LegacyXmlTests(ArchiveReviewFixture, unittest.TestCase):
    review_day = date(2027, 1, 2)
    review = Review
    predecessor = OptionalProviderReview

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        hosts = cls.meta['builds']['groups']
        uploads = zip_members(read(Review.DIRECTORY + 'builds.zip'),
                              [str(h['artifact']) + '.zip' for pair in hosts.values() for h in pair.values()], 'builds')
        cls.group = '1.14-1.14.4'
        cls.host = hosts[cls.group]['Windows']
        raw = uploads[str(cls.host['artifact']) + '.zip']
        cls.sample = decode(zip_members(raw, ['inputs.json'], 'build')['inputs.json'])

    def check_build(self, report):
        Review.check_build(self.meta, self.pins[self.group], self.meta['base_selection_sha256'],
                           self.group, 'Windows', self.host, report)

    def test_replay_needs_both_hosts_and_unchanged_collector(self):
        result = self.replay()
        self.assertEqual((result['groups'], result['updated'], result['matches'], result['blocking'],
                          result['warnings']), (13, 3, 786, 587, 199))
        self.assertFalse(result['runtime_observed'] or result['security_accepted'] or result['authorizes_release'])
        for filename in ('origins.zip', 'builds.zip', 'classes.json', 'uploads.zip', 'inputs.zip'):
            with self.subTest(path=filename), self.assertRaises(ValueError):
                self.replay(**{Review.DIRECTORY + filename: b'changed'})
        for filename in ('diagnostics/gradle-providers/collect.py', 'scripts/verify_gradle_wrapper.py',
                         'diagnostics/gradle-providers/classpaths.init.gradle', '.github/workflows/build-providers.yml',
                         'diagnostics/launcher-origins/observe.py', '.github/gradle/no-github-credentials.init.gradle'):
            with self.subTest(path=filename), self.assertRaises(ValueError):
                self.replay(**{filename: b'changed'})

    def test_gradle_and_every_runtime_scope_are_mandatory(self):
        old, new = (decode(x['ledger.json']) for x in (self.old, self.new))
        changed = Review.changed_keys(old, new, self.pins, self.meta['older'])
        self.assertEqual(len(changed), 3)
        for before, after in zip(old['records'], new['records']):
            if before == after:
                continue
            self.assertEqual(changed[before['group']], {before['key']})
            scopes = before['scopes']
            for position in (0, -1):
                reduced = list(scopes)
                reduced.pop(position)
                before['scopes'] = after['scopes'] = reduced
                with self.subTest(key=before['key'], index=position), self.assertRaisesRegex(ValueError, 'scope'):
                    Review.changed_keys(old, new, self.pins, self.meta['older'])
            before['scopes'] = after['scopes'] = scopes

    def test_unrelated_or_incomplete_build_is_rejected(self):
        self.check_build(self.sample)
        for field, value in [('attempt', '2'), ('system', 'Linux'), ('authorizes_release', True)]:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'build job'):
                self.check_build(dict(self.sample, **{field: value}))
        for key in ('group', 'source', 'tree', 'guard', 'initializer', 'selector', 'wrapper', 'distribution'):
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, 'build inputs'):
                self.check_build(dict(self.sample, selection=dict(self.sample['selection'], **{key: 'other'})))
        for scope in self.sample['scopes']:
            report = deepcopy(self.sample)
            del report['scopes'][scope]
            with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, 'build scopes'):
                self.check_build(report)

    def test_compiler_relocation_does_not_cover_an_actual_provider(self):
        report = deepcopy(self.sample)
        compiler, = [entry['sha256'] for entry in report['scopes']['distribution']
                     if entry['file'].startswith('kotlin-compiler-embeddable-')]
        names = report['archives'][compiler]['entries']
        key, digest = names.popitem()
        self.assertTrue(key.startswith('org/jetbrains/kotlin/com/fasterxml/aalto/'))
        for prefix in ('', 'META-INF/versions/11/'):
            names[prefix + Review.REQUIRED[1] + '.class'] = digest
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ValueError, 'build provider'):
                self.check_build(report)
            del names[prefix + Review.REQUIRED[1] + '.class']
        report = deepcopy(self.sample)
        nested = next(item for jar in report['archives'].values() for item in jar['nested'].values())
        nested['contents']['entries'][Review.REQUIRED[0] + '.class'] = digest
        with self.assertRaisesRegex(ValueError, 'build provider'):
            self.check_build(report)

    def test_factory_reference_and_library_variants_are_checked(self):
        meta = deepcopy(self.meta)
        meta['release']['module']['requirements'][Review.DECODER]['class_symbols'].pop()
        with self.assertRaisesRegex(ValueError, 'factory requirement'):
            Review.check_boundary(meta)
        meta = deepcopy(self.meta)
        variant = next(lib for name, lib in meta['libraries'].items() if 'natives-osx' in name)
        variant['info']['providers'].append(Review.REQUIRED[0] + '.class')
        with self.assertRaisesRegex(ValueError, 'launcher library provider'):
            Review.check_boundary(meta)
        for group in self.meta['builds']['groups']:
            with self.subTest(group=group), self.assertRaisesRegex(ValueError, 'original XML scan'):
                Review.reviewed_report(dict(branch='mc/' + group, scanned_on='2026-12-31'), [])
