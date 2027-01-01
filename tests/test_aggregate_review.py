"""Offline replay of both retained aggregate runs, including the initial failures."""
from datetime import date
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from rehearsal_inputs import decode, verified, zip_members
from verify_observed_security_runs import AggregateReview as review, PublisherReview as publisher


def read(path):
    return (ROOT / path).read_bytes()


class AggregateReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.prior = publisher.originals(read)
        index = decode(verified(read(review.DIRECTORY + 'review.json'), review.REVIEWED, 'review index'))
        raw = verified(read(review.DIRECTORY + 'review-inputs.zip'), index['inputs_sha256'], 'review inputs')
        scanners = ['scripts/' + name + '.py' for name in index['scanner']]
        cls.inputs = zip_members(raw, ['previous-selection.json', 'reviewed-selection.json',
                                      'reviewed-ledger.json', *scanners], 'review inputs')
        cls.frozen = {**{p: cls.inputs[p] for p in scanners}, review.ACTIVE: cls.inputs['reviewed-selection.json'],
                      publisher.MONITORS: cls.prior['handoff-monitors.json'],
                      'release/compatibility.json': cls.prior['compatibility.json'],
                      '.github/workflows/dependency-audit.yml': cls.prior['dependency-audit.yml']}
        cls.baseline = {**cls.frozen, review.ACTIVE: cls.inputs['previous-selection.json']}

    def replay(self, *, changes=None, prior=None, today=date(2027, 1, 1)):
        data = {**self.frozen, **(changes or {})}
        return review.review(self.prior['reviewed-ledger.json'], self.inputs['reviewed-ledger.json'],
                             lambda p: data[p] if p in data else read(p),
                             {**self.baseline, **(prior or {})}.__getitem__, today=today)

    def test_complete_handoff_of_two_failed_runs(self):
        result = self.replay()
        self.assertEqual((result['initial_run'], result['run'], result['attempt']), (53180517262, 53182444631, 1))
        self.assertEqual((result['groups'], result['updated'], result['added']), (13, 3, 296))
        self.assertEqual((result['matches'], result['blocking'], result['warnings']), (786, 614, 172))
        self.assertFalse(any(result[k] for k in ('runtime_observed', 'security_accepted', 'authorizes_release')))

    def test_reject_unbound_sources_and_expired_reviews(self):
        for name in [review.ACTIVE, publisher.MONITORS, '.github/workflows/dependency-audit.yml',
                     'scripts/vendor_evidence.py', 'scripts/audit_dependencies.py',
                     review.DIRECTORY + 'index.json', review.DIRECTORY + 'review.json',
                     review.DIRECTORY + 'original-uploads.zip', review.DIRECTORY + 'review-uploads.zip',
                     review.DIRECTORY + 'review-inputs.zip']:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.replay(changes={name: b'different'})
        with self.assertRaisesRegex(ValueError, 'selection'):
            self.replay(prior={review.ACTIVE: self.frozen[review.ACTIVE]})
        with self.assertRaisesRegex(ValueError, 'stale'):
            self.replay(today=date(2027, 2, 2))

    def test_reject_changed_decision_or_dropped_finding_inside_a_review(self):
        directory = review.DIRECTORY
        first = decode(read(directory + 'index.json'))
        group = '1.14-1.14.4'
        old = decode(self.prior['reviewed-ledger.json'])
        new = decode(self.inputs['reviewed-ledger.json'])
        config = decode(self.frozen['release/compatibility.json'])['groups']
        selection = decode(self.baseline[review.ACTIVE])['audit_followups']
        initial = review.reports(read, first, 'original-uploads.zip', config, selection, old, date(2027, 1, 1))
        row = next(m for m in initial[group][0]['matches'] if m['state'] == 'new')
        occurrence = next(m for m in new['records'] if m['key'] == row['key'])
        final = decode(self.frozen[review.ACTIVE])['audit_followups']
        reviewed = {g: (decode(read(p['dependency_report']['path'])), None) if first['groups'][g]['update']
                    else initial[g] for g, p in final.items()}

        def check():
            return review.check_additions(config, old, new, initial, reviewed, first['groups'])

        self.assertEqual(check(), 296)
        for field, value in [('disposition', 'Not applicable'), ('review_status', 'awaiting investigation'),
                             ('ownership_review', dict(occurrence['ownership_review'], runtime_observation=True))]:
            original = occurrence[field]
            occurrence[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'component or disposition'):
                check()
            occurrence[field] = original
        new['records'].append(occurrence)
        with self.assertRaisesRegex(ValueError, 'duplicate component key'):
            check()
        new['records'].pop()
        reviewed[group][0]['matches'].pop()
        with self.assertRaisesRegex(ValueError, 'outcome or input'):
            check()
