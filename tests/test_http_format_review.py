"""Check the exact component API decisions against both retained platform uploads."""
from datetime import date
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from rehearsal_inputs import decode, verified, zip_members
from verify_observed_security_runs import (ClientHelloReview, CodecReview, HttpFormatReview,
                                           NativeTransportReview, PublisherReview, SubnetReview)


def read(path):
    return (ROOT / path).read_bytes()


def snapshot(record):
    path = record.DIRECTORY
    index = decode(verified(read(path + 'index.json'), record.INDEX, 'index'))
    meta = decode(verified(read(path + 'classes.json'), index['classes_sha256'], 'classes'))
    files = verified(read(path + 'inputs.zip'), index['inputs_sha256'], 'inputs')
    return index, meta, zip_members(files, ['selection.json', 'ledger.json', 'scripts/audit_dependencies.py',
                                           *meta['selectors']], 'inputs')


class ArchiveReviewFixture:
    review_day = date(2027, 1, 1)

    @classmethod
    def setUpClass(cls):
        review = cls.review
        _, _, cls.old = snapshot(cls.predecessor)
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
        review = self.review
        fixed = {**self.fixed, **changed}
        return review.review(self.old['ledger.json'], self.new['ledger.json'],
                             lambda p: fixed[p] if p in fixed else read(p),
                             self.base.__getitem__, today=self.review_day)


class ArchiveReviewChecks(ArchiveReviewFixture):
    def test_ledger_and_both_platforms_are_required(self):
        review = self.review
        result = self.replay()
        self.assertEqual((result['groups'], result['updated'], result['matches'],
                          result['blocking'], result['warnings']), (13, 3, 786, self.blocked, 786 - self.blocked))
        self.assertFalse(result['runtime_observed'] or result['authorizes_release'] or result['security_accepted'])
        for path in (review.DIRECTORY + 'origins.zip', review.DIRECTORY + 'uploads.zip',
                     review.DIRECTORY + 'classes.json', '.github/workflows/dependency-audit.yml',
                     'scripts/vendor_evidence.py', review.ACTIVE):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.replay(**{path: b'changed'})

    def test_client_and_companions_cannot_shadow_the_aggregate(self):
        review = self.review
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

    def test_all_pairs_required_in_each_group_and_later_matches_unchanged(self):
        review = self.review
        old, new = (decode(snapshot['ledger.json']) for snapshot in (self.old, self.new))
        changed = review.changed_keys(old, new, self.pins, self.meta['older'])
        self.assertEqual(set(changed), set(self.meta['older'].values()))
        self.assertTrue(all(len(keys) == self.expected_per_group for keys in changed.values()))
        pairs = review.reviewed_findings()
        advisories = {name for _, name in pairs}
        later = 0
        for before, after in zip(old['records'], new['records']):
            if after['advisory'] not in advisories:
                continue
            if (after['purl'], after['advisory']) in pairs:
                self.assertEqual(after['disposition'], 'Not applicable')
                with patch.dict(after, before, clear=True), self.assertRaisesRegex(ValueError, 'incomplete'):
                    review.changed_keys(old, new, self.pins, self.meta['older'])
            else:
                later += 1
                self.assertEqual(before, after)
                with patch.dict(after, disposition='Not applicable', applicability_review={}):
                    with self.assertRaisesRegex(ValueError, 'unrelated change'):
                        review.changed_keys(old, new, self.pins, self.meta['older'])
        self.assertEqual(later, self.other_matches)


class HttpFormatReviewTests(ArchiveReviewChecks, unittest.TestCase):
    predecessor = CodecReview
    review = HttpFormatReview
    blocked = 605
    expected_per_group = 2
    other_matches = 5

    def test_format_boundary_requires_both_handlers_and_the_later_control(self):
        review = self.review
        for name in (review.OLDER, review.LATER):
            for protocol in ('http', 'http2'):
                item = self.meta['component'][name]['handlers'][protocol]
                bad = sorted(set(item['format_fields']) ^ {'BR'})
                for change in ({'format_fields': bad}, {'other_format': 'unknown'},
                               {'sha256': '0' * 64}):
                    with self.subTest(name=name, protocol=protocol, change=change), patch.dict(item, change):
                        with self.assertRaises(ValueError):
                            review.check_boundary(self.meta)


class SubnetReviewTests(ArchiveReviewChecks, unittest.TestCase):
    predecessor = HttpFormatReview
    review = SubnetReview
    blocked = 602
    expected_per_group = 1
    other_matches = 13

    def test_rule_presence_alone_cannot_distinguish_the_two_releases(self):
        path = 'io/netty/handler/ipfilter/IpSubnetFilterRule.class'
        versions = self.meta['component']
        for name in (self.review.OLDER, self.review.LATER):
            item = versions[name]
            lines = item['declarations'][path]
            self.assertIn('  public boolean matches(java.net.InetSocketAddress);', lines)
            with self.subTest(name=name), patch.dict(item['subnet'], {path: '1' * 64}):
                with self.assertRaisesRegex(ValueError, 'embedded filters'):
                    self.review.check_boundary(self.meta)
            for method in ('  int compareTo(java.net.InetSocketAddress);',
                           '    descriptor: (Ljava/net/InetSocketAddress;)I'):
                changed = lines.copy()
                if name == self.review.LATER:
                    changed.remove(method)
                else:
                    changed.append(method)
                with self.subTest(name=name, method=method), patch.dict(item['declarations'], {path: changed}):
                    with self.assertRaisesRegex(ValueError, 'subnet comparison API'):
                        self.review.check_boundary(self.meta)

    def test_both_ancestry_links_and_full_class_search_are_required(self):
        for name in ('earlier', 'later'):
            with self.subTest(name=name), patch.dict(self.meta['ancestry'][name], distance=0):
                with self.assertRaisesRegex(ValueError, 'filter history'):
                    self.review.check_boundary(self.meta)
        with patch.dict(self.meta, archive_paths=self.meta['archive_paths'][1:]):
            with self.assertRaisesRegex(ValueError, 'incomplete filter search'):
                self.review.check_boundary(self.meta)


class ClientHelloReviewTests(ArchiveReviewChecks, unittest.TestCase):
    predecessor = SubnetReview
    review = ClientHelloReview
    blocked = 593
    expected_per_group = 3
    other_matches = 32

    def test_ancestry_and_both_sides_of_the_feature_boundary_are_required(self):
        review = self.review
        links = self.meta['ancestry']['lineage']
        self.assertEqual(len(links), 3)
        for link in links:
            with patch.dict(link, distance=0), self.assertRaisesRegex(ValueError, 'buffer history'):
                review.check_boundary(self.meta)

        symbols = self.meta['buffer_symbols']
        for source, wrong in ((review.OLDER, review.LATER), (review.LATER, review.OLDER)):
            with patch.dict(symbols[source], refs=symbols[wrong]['refs']):
                with self.assertRaisesRegex(ValueError, 'assembly buffer'):
                    review.check_boundary(self.meta)
            classes = self.meta['component'][source]
            with patch.dict(classes['declarations'], clear=True):
                with self.assertRaisesRegex(ValueError, 'embedded SNI'):
                    review.check_boundary(self.meta)
            handler = 'io/netty/handler/ssl/AbstractSniHandler.class'
            with patch.dict(classes['declarations'], {handler: []}):
                with self.assertRaisesRegex(ValueError, 'buffer declaration'):
                    review.check_boundary(self.meta)

    def test_same_component_cannot_transfer_a_review_to_another_advisory(self):
        review = self.review
        old, new = (decode(state['ledger.json']) for state in (self.old, self.new))
        fallback = [r for r in new['records']
                    if r['purl'] == review.MODULE and r['advisory'] == 'GHSA-c4c3-7fpv-j4q5']
        self.assertEqual(len(fallback), 3)
        for row in fallback:
            sample = next(r for r in new['records'] if r['group'] == row['group']
                          and (r['purl'], r['advisory']) in review.reviewed_findings())
            self.assertEqual(row['disposition'], 'Further investigation')
            with patch.dict(row, disposition='Not applicable', applicability_review=sample['applicability_review']):
                with self.assertRaisesRegex(ValueError, 'unrelated change'):
                    review.changed_keys(old, new, self.pins, self.meta['older'])
        for entry in self.meta['advisories'].values():
            with patch.dict(entry['published'], cve='unrelated'), self.assertRaisesRegex(ValueError, 'advisory'):
                review.check_boundary(self.meta)
        with patch.dict(self.meta, runtime_observed=True), self.assertRaisesRegex(ValueError, 'authority'):
            review.check_boundary(self.meta)
