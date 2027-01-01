"""Check an exact format-specific decision against both retained platform uploads."""
from datetime import date
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from rehearsal_inputs import decode, verified, zip_members
from verify_observed_security_runs import (CodecReview, HttpFormatReview as review,
                                           NativeTransportReview, PublisherReview)


def read(path):
    return (ROOT / path).read_bytes()


def snapshot(record):
    path = record.DIRECTORY
    index = decode(verified(read(path + 'index.json'), record.INDEX, 'index'))
    meta = decode(verified(read(path + 'classes.json'), index['classes_sha256'], 'classes'))
    files = verified(read(path + 'inputs.zip'), index['inputs_sha256'], 'inputs')
    return index, meta, zip_members(files, ['selection.json', 'ledger.json', 'scripts/audit_dependencies.py',
                                           *meta['selectors']], 'inputs')


class HttpFormatReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, _, cls.old = snapshot(CodecReview)
        index, meta, cls.new = snapshot(review)
        monitors = NativeTransportReview.MONITORS
        cls.fixed = {**cls.new, review.ACTIVE: cls.new['selection.json'],
                     monitors: PublisherReview.originals(read)['handoff-monitors.json']}
        previous = verified(read(review.DIRECTORY + 'previous-selection.json'),
                            index['base_selection_sha256'], 'base selection')
        cls.base = {review.ACTIVE: previous, monitors: cls.fixed[monitors]}
        cls.pins = decode(previous)['audit_followups']
        cls.games = {v: g for g, item in decode(cls.new['release/compatibility.json'])['groups'].items()
                     for v in item['minecraft']}
        inventories = {g: decode(read(pin['dependency_report']['path']))['inventories']
                       for g, pin in cls.pins.items()}

        def selection(release):
            return {v: g for v, g in cls.games.items()
                    if 'pkg:maven/io.netty/netty-all@' + release in inventories[g]['runtime/' + v]}

        cls.meta = dict(meta, base_selection_sha256=index['base_selection_sha256'],
                        older=selection('4.1.25.Final'), later=selection('4.1.68.Final'))

    def replay(self, **changed):
        fixed = {**self.fixed, **changed}
        return review.review(self.old['ledger.json'], self.new['ledger.json'],
                             lambda p: fixed[p] if p in fixed else read(p),
                             self.base.__getitem__, today=date(2027, 1, 1))

    def test_ledger_and_both_platforms_are_required(self):
        result = self.replay()
        self.assertEqual((result['groups'], result['updated'], result['matches'],
                          result['blocking'], result['warnings']), (13, 3, 786, 605, 181))
        self.assertFalse(result['runtime_observed'] or result['authorizes_release'] or result['security_accepted'])
        for path in (review.DIRECTORY + 'origins.zip', review.DIRECTORY + 'uploads.zip',
                     review.DIRECTORY + 'classes.json', '.github/workflows/dependency-audit.yml',
                     'scripts/vendor_evidence.py', review.ACTIVE):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.replay(**{path: b'changed'})

    def test_format_boundary_requires_both_handlers_and_the_later_control(self):
        for name in (review.OLDER, review.LATER):
            for protocol in ('http', 'http2'):
                item = self.meta['component'][name]['handlers'][protocol]
                bad = sorted(set(item['format_fields']) ^ {'BR'})
                for change in ({'format_fields': bad}, {'other_format': 'unknown'},
                               {'sha256': '0' * 64}):
                    with self.subTest(name=name, protocol=protocol, change=change), patch.dict(item, change):
                        with self.assertRaises(ValueError):
                            review.check_boundary(self.meta)

    def test_client_and_companions_cannot_shadow_the_aggregate(self):
        uploads = zip_members(read(review.DIRECTORY + 'origins.zip'),
                              [str(h['artifact']) + '.zip' for h in self.meta['platforms'].values()], 'origins')
        for system, host in self.meta['platforms'].items():
            data = uploads[str(host['artifact']) + '.zip']
            receipt = decode(zip_members(data, ['origins.json'], system)['origins.json'])
            game = receipt['games']['1.14']
            client, = (m for m in game['markers'] if m['name'] == 'client')
            companion = game['companion_archives'][0]
            for digest in (client['archive'], receipt['checked_companions'][companion]):
                for change in (None, {'replacement.class': '1' * 64}):
                    with self.subTest(system=system, digest=digest), patch.dict(self.meta['inspected']):
                        if change is None:
                            del self.meta['inspected'][digest]
                        else:
                            self.meta['inspected'][digest] = change
                        with self.assertRaisesRegex(ValueError, 'uninspected or competing'):
                            review.check_classes(self.meta, receipt, self.pins, self.games)

    def test_both_modules_required_in_each_group_and_later_matches_stay_blocked(self):
        old, new = (decode(snapshot['ledger.json']) for snapshot in (self.old, self.new))
        changed = review.changed_keys(old, new, self.pins, self.meta['older'])
        self.assertEqual(set(changed), set(self.meta['older'].values()))
        self.assertTrue(all(len(keys) == 2 for keys in changed.values()))
        later = 0
        for before, after in zip(old['records'], new['records']):
            if after['advisory'] != review.ADVISORY:
                continue
            if after['purl'] in review.MODULES:
                self.assertEqual(after['disposition'], 'Not applicable')
                with patch.dict(after, before, clear=True), self.assertRaisesRegex(ValueError, 'incomplete'):
                    review.changed_keys(old, new, self.pins, self.meta['older'])
            else:
                later += 1
                self.assertEqual(before, after)
                with patch.dict(after, disposition='Not applicable', applicability_review={}):
                    with self.assertRaisesRegex(ValueError, 'unrelated change'):
                        review.changed_keys(old, new, self.pins, self.meta['older'])
        self.assertEqual(later, 5)
