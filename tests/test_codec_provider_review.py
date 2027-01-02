"""Exercise the exact, runtime-only decoder provider review."""
from copy import deepcopy
from datetime import date
import unittest

from test_http_format_review import ArchiveReviewFixture, read
from rehearsal_inputs import decode, zip_members
from verify_observed_security_runs import ClientHelloReview, OptionalProviderReview as Review


class ProviderTests(ArchiveReviewFixture, unittest.TestCase):
    review_day = date(2027, 1, 2)
    review = Review
    predecessor = ClientHelloReview

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        hosts = cls.meta['platforms']
        uploads = zip_members(read(Review.DIRECTORY + 'origins.zip'),
                              [str(h['artifact']) + '.zip' for h in hosts.values()], 'origins')
        cls.hosts = {system: decode(zip_members(uploads[str(host['artifact']) + '.zip'],
                                                ['origins.json'], system)['origins.json'])
                     for system, host in hosts.items()}

    def test_three_specific_runtime_findings_without_security_authority(self):
        result = self.replay()
        self.assertEqual((result['groups'], result['updated'], result['matches'], result['blocking'],
                          result['warnings']), (13, 1, 786, 590, 196))
        self.assertFalse(result['runtime_observed'] or result['security_accepted'] or result['authorizes_release'])
        for path in ('origins.zip', 'uploads.zip', 'classes.json', 'inputs.zip'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.replay(**{Review.DIRECTORY + path: b'changed'})
        for path in ('scripts/vendor_evidence.py', 'diagnostics/launcher-origins/Origin.java',
                     Review.ACTIVE, 'release/compatibility.json'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.replay(**{path: b'changed'})

    def test_collection_day_is_specific_to_this_transition(self):
        old = dict(scanned_on='2027-01-01', matches=[])
        self.assertEqual(Review.reviewed_report(old, ['reviewed']),
                         dict(scanned_on='2027-01-02', matches=['reviewed']))
        self.assertEqual(ClientHelloReview.reviewed_report(old, []), old)
        with self.assertRaisesRegex(ValueError, 'original scan date'):
            Review.reviewed_report(dict(old, scanned_on='2026-12-31'), [])

    def test_no_gradle_scope_or_missing_game(self):
        old, new = (decode(x['ledger.json']) for x in (self.old, self.new))
        covered = self.meta['later']
        changed = Review.changed_keys(old, new, self.pins, covered)
        self.assertEqual(set(changed), {Review.GROUP})
        self.assertEqual(len(changed[Review.GROUP]), 3)
        with self.assertRaisesRegex(ValueError, 'runtime selection'):
            Review.changed_keys(old, new, self.pins, self.meta['older'])
        for before, after in zip(old['records'], new['records']):
            if after['key'] not in changed[Review.GROUP]:
                self.assertEqual(before, after)
                continue
            for row in (before, after):
                row['scopes'].append('netty-all/4.1.68.Final/gradle')
            with self.assertRaisesRegex(ValueError, 'stock runtime scopes'):
                Review.changed_keys(old, new, self.pins, covered)
            for row in (before, after):
                row['scopes'].pop()

    def test_required_reference_and_platform_classifier(self):
        meta = deepcopy(self.meta)
        entry = meta['review']['modules']['netty-codec-xml']['requirements']
        entry['io/netty/handler/codec/xml/XmlDecoder.class']['class_symbols'].clear()
        with self.assertRaisesRegex(ValueError, 'provider reference'):
            Review.check_boundary(meta)
        variants = meta['variants']
        extra = variants['games']['1.18']['extra'][0]
        variants['all'][extra]['resources'].append('com/fasterxml/aalto/stax/InputFactoryImpl.class')
        with self.assertRaisesRegex(ValueError, 'classifier'):
            Review.check_boundary(meta)

    def test_system_client_companion_and_nested_inputs(self):
        for system, host in self.hosts.items():
            for target in ('system', 'client', 'companion', 'nested', 'mod'):
                meta, observed = deepcopy(self.meta), deepcopy(host)
                game = observed['games']['1.18.1']
                provider = 'com/aayushatharva/brotli4j/Brotli4jLoader.class'
                if target == 'system':
                    game['system_codec_resources'].append(provider)
                elif target in ('client', 'companion'):
                    key = 'client' if target == 'client' else game['companion_archives'][0]
                    game['codec_resources'][key].append(provider)
                else:
                    checked = meta['review']['inspected']
                    digest = (meta['review']['games']['1.18.1']['product_sha256'] if target == 'mod'
                              else next(d for row in checked.values() for d in row['nested'].values()))
                    del checked[digest]
                with self.subTest(system=system, target=target), self.assertRaises(ValueError):
                    Review.check_classes(meta, observed, self.pins, self.games)


if __name__ == '__main__':
    unittest.main()
