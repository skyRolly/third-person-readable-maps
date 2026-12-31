"""Offline controls for the two automatic platform receipts and independent comparison."""
from copy import deepcopy
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import verify_security_continuity as gate
from verify_observed_security_runs import EvidenceError


class ContinuityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.context = dict(repository=gate.observed.REPOSITORY, source='a' * 40, checkout='b' * 40,
                            tree='c' * 40, run_id=123, attempt=2)
        self.claims = dict(pending=['unresolved'], authorizes_release=False)

    def pair(self):
        pair = {}
        for system in gate.PLATFORMS:
            directory = self.folder / ('continuity-123-2-' + system)
            directory.mkdir()
            pair[system] = directory / 'receipt.json'
            gate.observed.write_report(pair[system], gate.receipt(self.context, self.claims, system))
        return pair

    def test_real_selection_reconciles_without_granting_clearance(self):
        claims = gate.reconcile()
        self.assertEqual(len(claims['groups']), 13)
        self.assertEqual(claims['version_count'], 48)
        self.assertEqual(sum(len(g['packages']) for g in claims['groups'].values()), 61)
        rows = [r for g in claims['groups'].values() for r in g['prior_obligations'].values()]
        self.assertEqual(len(rows), claims['historical_occurrences'])
        self.assertEqual(len(rows), 490)
        self.assertEqual(claims['prior_states'], {'known': 471, 'changed': 19})
        self.assertEqual(sum(r['fingerprint'] != r['archived_fingerprint'] for r in rows), 16)
        self.assertEqual(claims['pending'], sorted(gate.current.current_selection()[-1]))
        for flag in ('authorizes_release', 'security_acceptance', 'new_scan', 'runtime_experiment'):
            self.assertIs(claims[flag], False)

    def test_archive_cannot_lose_an_obligation_or_erase_an_absent_package(self):
        purl = 'pkg:maven/example/demo@1'
        key = gate.audit.identity('example', purl, 'A')
        row = dict(group='example', purl=purl, advisory='A', key=key, scopes=['gradle'],
                   source_sha='a' * 40, state='changed', fingerprint='b' * 64)
        before = dict(inventories={'gradle': [purl]}, matches=[row])
        archive = {key: row}
        def compare():
            return gate.historical_scope('example', before, {'gradle': []}, archive)
        self.assertEqual(compare()[key]['selected_scopes'], [])
        for invalid in ([], [row, row], [dict(row, key='other')], [dict(row, scopes=[])]):
            before['matches'] = invalid
            with self.assertRaises(EvidenceError):
                compare()

    def test_receipt_pair_verified_against_fresh_checkout(self):
        pair = self.pair()
        result = gate.compare(self.folder, self.context, self.claims)
        self.assertEqual(result['receipts'], {k: gate.sha(p.read_bytes()) for k, p in pair.items()})
        self.assertIs(result['authorizes_release'], False)
        for key in self.context:
            changed = dict(self.context, **{key: 'different'})
            with self.subTest(key=key), self.assertRaises(EvidenceError):
                gate.compare(self.folder, changed, self.claims)
        for key in ('pending', 'authorizes_release'):
            with self.subTest(key=key), self.assertRaises(EvidenceError):
                gate.compare(self.folder, self.context, dict(self.claims, **{key: 0}))

    def test_identical_fabricated_receipts_and_swapped_or_truncated_files_are_refused(self):
        pair = self.pair()
        def refuse():
            with self.assertRaises(EvidenceError):
                gate.compare(self.folder, self.context, self.claims)
        for name, path in pair.items():
            path.write_bytes(gate.canonical(gate.receipt(self.context, {'pending': []}, name)))
        refuse()
        pair['Linux'].write_bytes(gate.canonical(gate.receipt(self.context, self.claims, 'Linux')))
        pair['Windows'].write_bytes(pair['Linux'].read_bytes())
        refuse()
        pair['Windows'].write_bytes(b'{')
        refuse()
        pair['Windows'].unlink()
        refuse()
        pair['Windows'].parent.rmdir()
        refuse()

    def test_duplicate_old_or_additional_files_do_not_qualify(self):
        pair = self.pair()
        for extra in (pair['Windows'].with_name('other'), self.folder / 'continuity-123-1-Linux'):
            extra.touch()
            with self.assertRaises(EvidenceError):
                gate.compare(self.folder, self.context, self.claims)
            extra.unlink()

    def test_tree_hash_rejects_changed_bytes_and_nonregular_entries(self):
        data = b'1234'
        digest = hashlib.sha1(b'blob 4\0' + data).hexdigest()
        file = self.folder / 'sample'
        file.write_bytes(data)
        def run(mode='100644'):
            listing = f'{mode} blob {digest}    4\tsample\0'.encode()
            with patch.object(gate.observed, 'git', return_value=listing), patch.object(gate.observed, 'ROOT', self.folder):
                return gate.tree_digest('a' * 40)
        self.assertEqual(len(run()), 64)
        with self.assertRaises(EvidenceError):
            run('120000')
        for content in (b'1235', b'1', b'12345'):
            file.write_bytes(content)
            with self.assertRaises(EvidenceError):
                run()

    def test_workflow_ref_and_pr_parent_binding(self):
        base, source, checkout = 'd' * 40, self.context['source'], self.context['checkout']
        repo = dict(id=gate.observed.REPOSITORY_ID, full_name=gate.observed.REPOSITORY)
        event = dict(repository=repo, number=229,
                     pull_request=dict(head=dict(sha=source, repo=repo), base=dict(sha=base, ref='main', repo=repo)))
        ref = 'refs/pull/229/merge'
        env = dict(GITHUB_EVENT_NAME='pull_request', GITHUB_REPOSITORY=repo['full_name'], GITHUB_REF=ref,
                   GITHUB_SHA=checkout, GITHUB_WORKFLOW_SHA=checkout, GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='2',
                   GITHUB_WORKFLOW_REF=repo['full_name'] + '/' + gate.WORKFLOW + '@' + ref)
        inputs = {'HEAD^{commit}': checkout, checkout+'^{tree}': 'c'*40, source+'^{tree}': 'c'*40,
                  checkout: ' '.join([checkout, base, source])}
        def git(*args):
            if args[0] == 'show':
                self.assertEqual(args[1], source + ':' + gate.WORKFLOW)
                return (gate.observed.ROOT / gate.WORKFLOW).read_bytes()
            return inputs[args[-1]].encode()
        with patch.object(gate.observed, 'git', git), patch.object(gate.observed, 'verify_workflow_source') as pins:
            self.assertEqual(gate.identity(env, event)['source'], source)
            pins.assert_called_once_with('ci', source)
            for field, value in [('GITHUB_RUN_ATTEMPT', '0'), ('GITHUB_RUN_ID', '01'), ('GITHUB_REF', 'wrong'),
                                 ('GITHUB_WORKFLOW_REF', 'other'), ('GITHUB_WORKFLOW_SHA', source)]:
                with self.subTest(field=field), self.assertRaises(EvidenceError):
                    gate.identity(dict(env, **{field: value}), event)
            changed = deepcopy(event)
            changed['pull_request']['base']['sha'] = 'f' * 40
            with self.assertRaises(EvidenceError):
                gate.identity(env, changed)
            inputs[source+'^{tree}'] = 'e' * 40
            with self.assertRaises(EvidenceError):
                gate.identity(env, event)

    def test_reviewed_automatic_workflow_has_no_experimental_route(self):
        raw = (gate.observed.ROOT / gate.WORKFLOW).read_bytes()
        self.assertEqual(gate.sha(raw), gate.WORKFLOW_SHA256)
        text = raw.decode('ascii')
        self.assertIn('  contents: read\n', text)
        self.assertIn('os: [ubuntu-latest, windows-latest]', text)
        self.assertIn('    needs: verify\n', text)
        self.assertEqual(text.count('persist-credentials: false'), 2)
        self.assertEqual(text.count('run: python -IB scripts/verify_security_continuity.py '), 2)
        for token in ('write', 'workflow_dispatch', 'pull_request_target', 'workflow_run', 'probe_',
                      'continue-on-error', 'secrets.', 'github.token'):
            self.assertNotIn(token, text)


if __name__ == '__main__':
    unittest.main()
