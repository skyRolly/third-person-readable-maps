"""The historical audit measured a rejected ledger. Its 15 extra warnings cannot transfer."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from rehearsal_inputs import decode, read_zip, verified, zip_members
from vendor_evidence import unsupported


class DesktopComparisonTests(unittest.TestCase):
    def test_failed_trial_is_not_a_vendor_review(self):
        folder = ROOT / 'docs/version-consistency-1.0.0/current-validation/guava-desktop-2027-01-01'

        def pinned(name, digest):
            return verified((folder / name).read_bytes(), digest, name)

        run = decode(pinned('run.json', '7923d38c715419c36f5e35234a9f3444c7e12a77afbe993fde7007afdeca338b'))
        package = pinned('sources.zip', 'f81de6bc9243af6af51194b526afac2c72da83f80d87946dd4e8b78947a8bbbd')
        sources = read_zip(package, 'trial', expected=None)
        original = decode(sources['previous-ledger.json'])
        trial = decode(verified(sources['reviewed-ledger.json'], run['ledger_sha256'], 'trial ledger'))
        self.assertEqual(run['conclusion'], 'failure')
        self.assertFalse(run['risk_accepted'] or run['runtime_observed'] or run['release_authorized'])
        self.assertEqual(list(unsupported(original)), [])
        rejected = set(unsupported(trial))
        self.assertEqual(len(rejected), 15)
        self.assertEqual(rejected, {k for g in run['groups'].values() for k in g['changed']})
        self.assertTrue(all('|pkg:maven/com.google.guava/guava@' in key for key in rejected))
        self.assertEqual(original, dict(trial, records=original['records']))
        before = {r['key']: r for r in original['records']}
        after = {r['key']: r for r in trial['records']}
        self.assertEqual(before.keys(), after.keys())
        self.assertEqual(rejected, {k for k in before if before[k] != after[k]})
        self.assertEqual({before[k]['disposition'] for k in rejected}, {'Further investigation'})
        self.assertEqual({after[k]['disposition'] for k in rejected}, {'Upstream-dependent'})
        comparison, = {after[k]['ownership_review']['vendor_example']['comparison_sha256'] for k in rejected}
        pinned('comparison.zip', comparison)

        retry = run['partial_retry']
        attempts = read_zip(pinned('attempts.zip', retry['attempts_sha256']), 'attempts', expected=None)
        tool_only = verified(attempts[str(retry['tool_only_upload']) + '.zip'], retry['tool_only_sha256'], 'tool')
        zip_members(tool_only, ['gradle-tool-audit.json'], 'incomplete snapshot')
        records = {i: decode(attempts[str(run['id']) + suffix + '.json'])
                   for i, suffix in ((1, ''), (2, '-a2'))}
        archives = read_zip(pinned('original-uploads.zip', run['archive_sha256']), 'uploads', expected=None)
        self.assertEqual(len(archives), 26)
        matches = {}
        for group, entry in run['groups'].items():
            attempt = 2 if group == '1.21.4-1.21.8' else 1
            job, = [j for j in records[attempt]['jobs'] if j['id'] == entry['job']]
            self.assertEqual(entry['attempt'], attempt)
            self.assertEqual((job['run_attempt'], job['head_sha'], job['name'], job['conclusion']),
                             (attempt, run['head_sha'], 'Audit mc/' + group, 'failure'))
            graph = archives.pop(str(entry['graph_id']) + '.zip')
            verified(graph, entry['graph_sha256'], group)
            raw = archives.pop(str(entry['archive_id']) + '.zip')
            verified(raw, entry['archive_sha256'], group)
            contents = zip_members(raw, ['dependency-audit.json', 'gradle-tool-audit.json'], group)
            report = decode(verified(contents['dependency-audit.json'], entry['dependency_sha256'], group))
            self.assertEqual(report['source_sha'], entry['source_commit'])
            self.assertTrue(report['failing'])
            for record in report['matches']:
                self.assertNotIn(record['key'], matches)
                matches[record['key']] = record
        self.assertFalse(archives)
        self.assertEqual(matches.keys(), before.keys())
        failures = {k for k, row in matches.items() if row['failing']}
        self.assertEqual((len(matches), len(failures), len(failures | rejected)), (490, 303, 318))
        self.assertTrue(all(m['failing'] for m in matches.values() if m['severity'] in ('CRITICAL', 'HIGH')))
