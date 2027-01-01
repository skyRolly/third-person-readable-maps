"""Admit only the historical native transport review with complete platform coverage."""
from copy import deepcopy
from datetime import date
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from verify_observed_security_runs import NativeTransportReview as review


def read(name):
    return (ROOT / name).read_bytes()


class NativeTransportReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = review.originals(read)
        cls.before = cls.inputs['previous-ledger.json']
        cls.after = cls.inputs['reviewed-ledger.json']
        cls.frozen = {
            review.ACTIVE: cls.inputs['reviewed-selection.json'],
            review.MONITORS: cls.inputs['handoff-monitors.json'],
            'release/compatibility.json': cls.inputs['compatibility.json'],
            '.github/workflows/dependency-audit.yml': cls.inputs['dependency-audit.yml'],
        }
        cls.base = {review.ACTIVE: cls.inputs['previous-selection.json'], review.MONITORS: cls.frozen[review.MONITORS]}
        prior = json.loads(cls.base[review.ACTIVE])['audit_followups']
        cls.reports = {g: json.loads(read(ref['dependency_report']['path'])) for g, ref in prior.items()}

    def replay(self, *, changed=None, after=None, base=None, today=date(2027, 1, 1)):
        files = {**self.frozen, **(changed or {})}
        return review.review(self.before, after or self.after, lambda p: files[p] if p in files else read(p),
                             (base or self.base).__getitem__, today=today)

    def test_comparison_retains_every_failure_outside_the_four_reviewed_occurrences(self):
        result = self.replay()
        self.assertEqual((result['groups'], result['original_failures'], result['blocking'], result['warnings']),
                         (13, 490, 341, 149))
        self.assertFalse(any(result[k] for k in ('security_accepted', 'runtime_observed', 'authorizes_release')))
        self.assertEqual((result['run'], result['attempt']), (53075962152, 1))
        with self.assertRaisesRegex(ValueError, 'stale'):
            self.replay(today=date(2027, 4, 30))

    def test_unreviewed_input_changes_and_missing_uploads_are_rejected(self):
        for path in self.frozen:
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.replay(changed={path: self.frozen[path] + b' '})
        for path in self.base:
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'handoff inputs'):
                self.replay(base={**self.base, path: self.base[path] + b' '})
        for name in ('run.json', 'classifiers.json', 'sources.zip', 'original-uploads.zip'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'SHA-256'):
                self.replay(changed={review.DIRECTORY + name: b'unverified'})
        pin = json.loads(self.frozen[review.ACTIVE])['audit_followups']['1.21.11']['dependency_report']
        with self.assertRaisesRegex(ValueError, 'retained report'):
            self.replay(changed={pin['path']: b'{}'})
        altered = json.loads(self.after)
        altered['records'][0]['disposition'] = 'Not applicable'
        with self.assertRaisesRegex(ValueError, 'different reviewed ledger'):
            self.replay(after=json.dumps(altered).encode('ascii'))

    def test_each_platform_and_architecture_must_match(self):
        ledger = json.loads(self.before)
        for game in review.RELEASES:
            path = 'launcher/' + game + '.json'
            for change in ('missing', 'duplicate', 'architecture', 'rule', 'archive', 'version'):
                with self.subTest(game=game, change=change):
                    files = dict(self.inputs)
                    manifest = json.loads(files[path])
                    libs = manifest['libraries']
                    item = next(x for x in libs if ':netty-transport-native-kqueue:' in x['name'])
                    if change == 'missing':
                        libs.remove(item)
                    elif change == 'duplicate':
                        libs.append(deepcopy(item))
                    elif change == 'architecture':
                        item['name'] = item['name'].split(':osx-')[0] + ':osx-invalid'
                    elif change == 'rule':
                        item['rules'].append({'action': 'allow', 'os': {'name': 'windows'}})
                    elif change == 'archive':
                        item['downloads']['artifact']['sha1'] = '0' * 40
                    else:
                        item['name'] = item['name'].replace(review.RELEASES[game], '4.1.135.Final')
                    files[path] = json.dumps(manifest).encode()
                    # Change the matching digest too so the test exercises the selector check.
                    reports = deepcopy(self.reports)
                    report, = [r for r in reports.values() if game in r['runtime_manifests']]
                    report['runtime_manifests'][game]['sha1'] = hashlib.sha1(files[path]).hexdigest()
                    with self.assertRaisesRegex(ValueError, 'Netty module version|classifier set|rule or archive'):
                        review.validate_examples(read, files, ledger, reports)
