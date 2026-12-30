"""Offline checks of the transition format. All identities are test data."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import validate_current_evidence as evidence


class ReadOnlyInventoryTests(unittest.TestCase):
    def setUp(self):
        self.group = '1.14-1.14.4'
        self.head = dict(new_head='1' * 40, new_tree='2' * 40, previous_selected_head='3' * 40,
                         integrated_pr_head='4' * 40, integrated_pr=233, branch='mc/' + self.group)
        self.scan = dict(source_commit=self.head['new_head'], source_tree=self.head['new_tree'],
                         source_ref='refs/heads/' + self.head['branch'], snapshot_sha256='5' * 64,
                         original_log_sha256='6' * 64, resolution_run=11, resolution_attempt=1)
        self.push = dict(head_sha=self.head['new_head'], head_tree=self.head['new_tree'],
                         pr=233, event='push', run_id=12, run_attempt=2)
        self.claim = dict(source=self.head['new_head'], source_tree=self.head['new_tree'],
                          source_ref=self.scan['source_ref'], reviewed=self.head['integrated_pr_head'],
                          pr=233, push_run=12, push_attempt=2, push_graph='7' * 64,
                          controller='8' * 40, controller_ref='refs/heads/codex/legacy-owner-' + '9' * 16,
                          workflow='.github/workflows/legacy-inventories.yml', workflow_id=473404336,
                          event='push', run=11, attempt=1, job=13, status='completed', conclusion='success',
                          job_name='Resolve integrated dependencies for PR 233', job_conclusion='success',
                          upload=dict(id=14, name='legacy-review-233-11-1', size_in_bytes=1024,
                                      digest='sha256:' + 'a' * 64),
                          snapshot=self.scan['snapshot_sha256'], log=self.scan['original_log_sha256'],
                          checkout='b' * 64, submitted=False, audit_executed=False, risk_accepted=False,
                          authorizes_release=False)

    def validate(self, row, seen=None):
        evidence.validate_read_only_inspection(self.group, self.head, self.scan, self.push, row,
                                               set() if seen is None else seen)

    def test_whole_successful_inspection_preserves_separate_push_attempt(self):
        seen = set()
        self.validate(self.claim, seen)
        self.assertEqual(seen, {('job', 13), ('upload', 14)})
        self.assertNotEqual(self.claim['run'], self.push['run_id'])
        self.assertNotEqual(self.claim['attempt'], self.push['run_attempt'])

    def test_binds_product_tree_and_graph_to_both_runs(self):
        for k, value in [('source', self.head['integrated_pr_head']), ('source_tree', '7' * 40),
                         ('source_ref', 'refs/heads/main'), ('reviewed', self.head['previous_selected_head']),
                         ('push_run', 11), ('push_attempt', 1), ('snapshot', 'a' * 64), ('log', 'a' * 64),
                         ('controller', self.head['new_head']), ('controller_ref', 'refs/heads/main'),
                         ('run', 12), ('attempt', True), ('pr', 234), ('job', False), ('checkout', '')]:
            with self.subTest(field=k), self.assertRaisesRegex(ValueError, 'read-only inventory'):
                self.validate(dict(self.claim, **{k: value}))

    def test_no_relaxation_on_retry_or_when_only_the_job_succeeds(self):
        for k, value in [('status', 'in_progress'), ('conclusion', 'failure'), ('job_conclusion', 'skipped'),
                         ('event', 'pull_request'), ('workflow', '.github/workflows/ci.yml'),
                         ('workflow_id', 1), ('job_name', 'Resolve ordinary dependencies for PR 233')]:
            with self.subTest(field=k), self.assertRaisesRegex(ValueError, 'run or job'):
                self.validate(dict(self.claim, **{k: value}))
        self.scan['resolution_attempt'] = 2
        with self.assertRaisesRegex(ValueError, 'run or job'):
            self.validate(dict(self.claim, attempt=2))

    def test_no_inventory_promotion(self):
        for k in ('risk_accepted', 'audit_executed', 'submitted', 'authorizes_release', 'indexing_verified'):
            with self.subTest(field=k), self.assertRaises(ValueError):
                self.validate(dict(self.claim, **{k: True}))

    def test_unrelated_or_reused_upload(self):
        for change in ({'name': 'legacy-review-234-11-1'}, {'size_in_bytes': 0}, {'id': False},
                       {'digest': '7' * 64}):
            row = deepcopy(self.claim)
            row['upload'].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'upload'):
                self.validate(row)
        for prior in ({('job', 13)}, {('upload', 14)}):
            with self.subTest(prior=prior), self.assertRaisesRegex(ValueError, 'upload'):
                self.validate(self.claim, prior)

    def check_originals(self, claim, modify=None):
        c = self.claim
        event = dict(source_commit=c['source'], source_tree=c['source_tree'], source_ref=c['source_ref'],
                     group=self.group, review=c['pr'], run_id=c['run'], attempt=c['attempt'], event=c['event'],
                     controller=c['controller'], controller_ref=c['controller_ref'], tools='d' * 40,
                     submitted=False, audit_executed=False, production_eligible=False, release_approved=False)
        samples = ['Verified Gradle 9.9.4 wrapper checksums', 'BUILD SUCCESSFUL in 1s']
        packages = ['pkg:maven/example/module@1.0']
        directory = evidence.LEGACY_MAP_ARCHIVE + 'inventory/' + self.group + '/'
        files = {directory + 'resolution.log': ('\n'.join(samples) + '\n').encode('ascii')}
        comparison = dict(event, baseline=self.head['previous_selected_head'], integrated_from=c['reviewed'],
                          product_push_run=c['push_run'], product_push_attempt=c['push_attempt'],
                          product_push_graph=c['push_graph'], graph_sha256=c['snapshot'], checkout=c['checkout'],
                          packages=packages)
        boundary = dict(event, before=c['checkout'], after=c['checkout'], log_sha256=c['log'], cache_restored=False,
                        refresh_dependencies=True, exit=0, observed=samples)
        claims = dict(comparison=comparison, boundary=boundary, inventory=dict(inventories=dict(gradle=packages)))
        if modify:
            name, key, value = modify
            claims[name][key] = value
        scan = dict(self.scan)
        for name, item in claims.items():
            raw = json.dumps(item).encode('ascii')
            scan[name + '_sha256'] = sha256(raw).hexdigest()
            files[directory + name + '.json'] = raw
        evidence.validate_inspection_inputs(self.group, self.head, claim, scan, files.__getitem__)

    def test_push_and_clean_inventory_are_independently_bound(self):
        self.check_originals(self.claim)
        for field in ('push_graph', 'checkout'):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'process or comparison'):
                self.check_originals(dict(self.claim, **{field: 'f' * 64}))

    def test_reencoded_collection_cannot_change_process_or_package_claims(self):
        for change in [('boundary', 'cache_restored', True), ('boundary', 'after', 'f' * 64),
                       ('boundary', 'exit', 1), ('boundary', 'observed', []), ('boundary', 'submitted', True),
                       ('comparison', 'source_ref', 'refs/heads/main'), ('comparison', 'product_push_run', 7),
                       ('comparison', 'packages', []), ('comparison', 'integrated_from', self.head['new_head'])]:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'inspection'):
                self.check_originals(self.claim, change)

    def test_a_missing_pin_or_substitute_file_cannot_activate_the_transition(self):
        for pin in (None, evidence.LEGACY_MAP_DIGEST, sha256(b'{}').hexdigest()):
            pointer = {'record': evidence.LEGACY_MAP_RECORD, 'sha256': pin}
            with self.subTest(pin=pin), self.assertRaisesRegex(ValueError, 'transition digest'):
                evidence.validate_maintenance_ci({}, {}, pointer, None, lambda _: b'{}', None)


if __name__ == '__main__':
    unittest.main()
