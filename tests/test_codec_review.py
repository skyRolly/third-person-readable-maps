"""Recheck archived inputs independently of the moving release selection."""
from datetime import date
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from rehearsal_inputs import decode, verified, zip_members
from verify_observed_security_runs import (AggregateReview, CodecReview as review,
                                           NativeTransportReview, PublisherReview)


def read(path):
    return (ROOT / path).read_bytes()


class CodecReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        index = decode(verified(read(review.DIRECTORY + 'index.json'), review.INDEX, 'codec index'))
        previous = decode(verified(read(AggregateReview.DIRECTORY + 'review.json'),
                                   AggregateReview.REVIEWED, 'aggregate index'))
        prior = verified(read(AggregateReview.DIRECTORY + 'review-inputs.zip'),
                         previous['inputs_sha256'], 'aggregate inputs')
        scripts = ['scripts/' + key + '.py' for key in previous['scanner']]
        cls.old = zip_members(prior, ['reviewed-ledger.json', 'reviewed-selection.json',
                                      'previous-selection.json', *scripts], 'aggregate inputs')
        meta = decode(verified(read(review.DIRECTORY + 'classes.json'), index['classes_sha256'], 'codec API'))
        data = verified(read(review.DIRECTORY + 'inputs.zip'), index['inputs_sha256'], 'codec inputs')
        cls.new = zip_members(data, ['ledger.json', 'selection.json', 'scripts/audit_dependencies.py',
                                     *meta['selectors']], 'codec inputs')
        earlier = PublisherReview.originals(read)
        cls.fixed = {**{p: cls.old[p] for p in scripts}, **cls.new,
                     review.ACTIVE: cls.new['selection.json'],
                     NativeTransportReview.MONITORS: earlier['handoff-monitors.json'],
                     'release/compatibility.json': earlier['compatibility.json'],
                     '.github/workflows/dependency-audit.yml': earlier['dependency-audit.yml']}
        cls.base = {**cls.fixed, review.ACTIVE: cls.old['reviewed-selection.json']}
        cls.pins = decode(cls.base[review.ACTIVE])['audit_followups']
        cls.games = {v: g for g, item in decode(cls.fixed['release/compatibility.json'])['groups'].items()
                     for v in item['minecraft']}
        cls.older = {v: g for v, g in cls.games.items() if v in (
            '1.14', '1.14.1', '1.14.2', '1.14.3', '1.14.4', '1.15', '1.15.1', '1.15.2', '1.16', '1.16.1',
            '1.16.2', '1.16.3', '1.16.4', '1.16.5', '1.17', '1.17.1')}
        cls.meta = dict(meta, base_selection_sha256=index['base_selection_sha256'], older=cls.older,
                        later={'1.18', '1.18.1', '1.18.2'})

    def replay(self, *, changed=None):
        frozen = {**self.fixed, **(changed or {})}
        return review.review(self.old['reviewed-ledger.json'], self.new['ledger.json'],
                             lambda p: frozen[p] if p in frozen else read(p),
                             lambda p: self.base[p] if p in self.base else read(p), today=date(2027, 1, 1))

    def test_actual_ledger_and_original_uploads(self):
        result = self.replay()
        self.assertEqual((result['matches'], result['blocking'], result['warnings'], result['updated']),
                         (786, 611, 175, 3))
        self.assertFalse(result['security_accepted'] or result['runtime_observed'] or result['authorizes_release'])
        for path in (review.ACTIVE, 'scripts/audit_dependencies.py', review.DIRECTORY + 'origins.zip',
                     review.DIRECTORY + 'uploads.zip', 'diagnostics/launcher-origins/observe.py'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.replay(changed={path: b'changed'})

    def test_separate_provider_is_a_counterexample_even_with_the_original_aggregate(self):
        archives = zip_members(read(review.DIRECTORY + 'origins.zip'),
                               [str(v['artifact']) + '.zip' for v in self.meta['platforms'].values()], 'platforms')
        for system in self.meta['platforms']:
            data = archives[str(self.meta['platforms'][system]['artifact']) + '.zip']
            observed = decode(zip_members(data, ['origins.json'], system)['origins.json'])
            original = observed['games']['1.14']
            older = original['haproxy_classes']
            later = observed['games']['1.18']['haproxy_classes']
            encoder = 'io/netty/handler/codec/haproxy/HAProxyMessageEncoder.class'
            self.assertIn(encoder, later[review.LATER])
            self.assertNotIn(encoder, older[review.OLDER])
            for inventory, name in ((older, 'client'), (older, original['companion_archives'][0]),
                                    (older, review.OLDER), (later, review.LATER)):
                edited = sorted(set(inventory[name]) ^ {encoder})
                with self.subTest(system=system, name=name), patch.dict(inventory, {name: edited}):
                    with self.assertRaisesRegex(ValueError, 'different codec providers'):
                        review.check_classes(self.meta, observed, self.pins, self.games)
            del older['client']
            with self.assertRaisesRegex(ValueError, 'missing launcher archive'):
                review.check_classes(self.meta, observed, self.pins, self.games)

    def test_decision_cannot_extend_to_the_later_version_or_decoder(self):
        before = decode(self.old['reviewed-ledger.json'])
        after = decode(self.new['ledger.json'])
        changed = review.changed_keys(before, after, self.pins, self.older)
        self.assertEqual(len(changed), 3)
        for row in after['records']:
            if row['advisory'] == review.ADVISORY or row['purl'] == review.MODULE:
                if row['key'] in changed.get(row['group'], ()):
                    self.assertEqual(row['disposition'], 'Not applicable')
                    continue
                self.assertEqual(row['disposition'], 'Further investigation')
                with patch.dict(row, disposition='Not applicable', applicability_review={}):
                    with self.assertRaisesRegex(ValueError, 'unrelated change'):
                        review.changed_keys(before, after, self.pins, self.older)
