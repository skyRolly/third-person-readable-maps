import copy
from datetime import date
import hashlib
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import audit_candidate_dependencies as candidate
from release import Invalid


class CandidateAuditTests(unittest.TestCase):
    def setUp(self):
        self.group = '1.14-1.14.4'
        self.branch = 'candidate/mc-' + self.group
        self.sha = 'a' * 40
        self.evidence = {'schema': 1, 'groups': {self.group: {
            'candidate_head': self.sha, 'versions': ['1.14', '1.14.4'],
            'pull_request': 'https://github.com/skyRolly/third-person-readable-maps/pull/23'}}}
        self.metadata = {'id': 'thirdpersonreadablemaps', 'depends': {'minecraft': ['1.14', '1.14.4']}}
        self.purl = 'pkg:maven/example/package@1.0'
        self.snapshot = {'sha': self.sha, 'ref': 'refs/heads/' + self.branch,
                         'manifests': {'build': {'resolved': {'x': {'package_url': self.purl}}}}}
        self.inventories = {'runtime/1.14': [self.purl], 'runtime/1.14.4': [self.purl]}
        self.manifests = {'1.14': {'sha1': 'b' * 40}, '1.14.4': {'sha1': 'c' * 40}}
        self.advisory = {'id': 'OSV-TEST-1', 'modified': '2026-11-05T00:00:00Z',
                         'details': 'test advisory', 'affected': [{'package': {'name': 'example'}}],
                         'database_specific': {'severity': 'HIGH'}}
        self.baseline = {self.group: {'source_sha': 'b' * 40, 'records': {},
                         'inventories': {**self.inventories, 'gradle': [self.purl]}}}

    def run_audit(self, snapshot=None, metadata=None, evidence=None, branch=None, sha=None, observed=None):
        return candidate.audit_candidate(snapshot or self.snapshot, metadata or self.metadata,
                evidence or self.evidence, self.group, branch or self.branch,
                sha or self.sha, observed or self.sha, self.baseline)

    def test_matrix_covers_reviewed_source_pins_and_rejects_overlap(self):
        matrix = candidate.candidate_matrix(self.evidence)
        self.assertEqual(matrix['include'], [{'group': self.group, 'branch': self.branch, 'sha': self.sha}])
        evidence = copy.deepcopy(self.evidence)
        evidence['groups']['1.14.4'] = {'candidate_head': 'd' * 40, 'versions': ['1.14.4'],
                                       'pull_request': self.evidence['groups'][self.group]['pull_request']}
        with self.assertRaises(Invalid):
            candidate.candidate_matrix(evidence)

    def test_manual_scope_preserves_the_existing_matrix_and_only_selects_active_groups(self):
        baseline = copy.deepcopy(self.evidence)
        baseline['groups']['1.19.3'] = {'candidate_head': 'b' * 40, 'versions': ['1.19.3'],
                                        'pull_request': 'https://github.com/skyRolly/third-person-readable-maps/pull/22'}
        matrix = candidate.candidate_matrix(baseline)
        self.assertEqual(candidate.requested_matrix(matrix, None), matrix)
        self.assertEqual(candidate.requested_matrix(matrix, self.group), {'include': [matrix['include'][0]]})
        self.assertEqual(len(matrix['include']), 2)
        for value in ('', 'mc/1.19.3', self.sha, '26.3'):
            with self.subTest(group=value), self.assertRaisesRegex(Invalid, 'active monitoring group'):
                candidate.requested_matrix(matrix, value)

    def test_integrated_transition_uses_pinned_maintenance_source(self):
        evidence = copy.deepcopy(self.evidence)
        evidence['groups'][self.group]['monitoring'] = {'state': 'integrated-transition', 'source_sha': 'd' * 40}
        registry = {'groups': {self.group: {'branch': 'mc/' + self.group,
                                            'minecraft': ['1.14', '1.14.4'],
                                            'integrated_commit': 'd' * 40}}}
        self.assertEqual(candidate.candidate_matrix(evidence, registry)['include'],
                         [{'group': self.group, 'branch': 'mc/' + self.group, 'sha': 'd' * 40}])
        with self.assertRaises(Invalid):
            candidate.candidate_matrix(evidence)
        changed = copy.deepcopy(registry); changed['groups'][self.group]['integrated_commit'] = 'e' * 40
        with self.assertRaises(Invalid):
            candidate.candidate_matrix(evidence, changed)
        snapshot = copy.deepcopy(self.snapshot)
        snapshot['sha'] = 'd' * 40; snapshot['ref'] = 'refs/heads/mc/' + self.group
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(copy.deepcopy(self.inventories), self.manifests)), \
             patch.object(candidate.scanner, 'query', return_value={}):
            report = candidate.audit_candidate(snapshot, self.metadata, evidence, self.group, 'mc/' + self.group,
                                               'd' * 40, 'd' * 40, self.baseline, registry)
        self.assertEqual(report['source_kind'], 'integrated-transition')
        self.assertEqual(report['snapshot_ref'], 'refs/heads/mc/' + self.group)
        snapshot['ref'] = 'refs/pull/23/merge'
        with self.assertRaises(Invalid):
            candidate.audit_candidate(snapshot, self.metadata, evidence, self.group, 'mc/' + self.group,
                                      'd' * 40, 'd' * 40, self.baseline, registry)

    def test_retirement_requires_authoritative_inventory_and_audit_matrix(self):
        evidence = copy.deepcopy(self.evidence)
        evidence['groups'][self.group]['monitoring'] = {'state': 'retired-authoritative'}
        registry = {'groups': {self.group: {'branch': 'mc/' + self.group,
                                            'minecraft': ['1.14', '1.14.4'],
                                            'integrated_commit': 'd' * 40}}}
        config = {'groups': {self.group: {'branch': 'mc/' + self.group, 'minecraft': ['1.14', '1.14.4']}}}
        ledger = {'inventories': {self.group: {}}}
        workflow = 'matrix:\n  branch: [mc/1.14-1.14.4]\n'
        with patch.object(candidate.audit, 'load_ledger', return_value={}):
            self.assertEqual(candidate.candidate_matrix(evidence, registry, config, ledger, workflow), {'include': []})
            with self.assertRaises(Invalid):
                candidate.candidate_matrix(evidence, registry, config, {'inventories': {}}, workflow)
            with self.assertRaises(Invalid):
                candidate.candidate_matrix(evidence, registry, config, ledger,
                                           'matrix:\n  branch: [mc/1.21.11]\n# mc/1.14-1.14.4\n')

    def test_unreviewed_candidate_includes_modules_embedded_in_a_runtime(self):
        runtime = copy.deepcopy(self.inventories)
        runtime['runtime/1.14'].append('pkg:maven/io.netty/netty-all@4.1.25.Final')
        purl = 'pkg:maven/io.netty/netty-handler@4.1.25.Final'
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(runtime, self.manifests)), \
             patch.object(candidate.scanner, 'query', return_value={purl: ['OSV-TEST-1']}) as query, \
             patch.object(candidate.audit, 'get_json', return_value=self.advisory):
            report = self.run_audit()
        self.assertIn(purl, query.call_args.args[0])
        scope = 'netty-all/4.1.25.Final/runtime/1.14'
        self.assertIn(purl, report['embedded_netty'][scope])
        match, = report['matches']
        self.assertEqual(match['scopes'], [scope])
        self.assertTrue(match['failing'])
        self.assertFalse(report['risk_acceptance'])

    def test_match_is_unreviewed_failing_and_scoped_to_each_runtime(self):
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(copy.deepcopy(self.inventories), self.manifests)), \
             patch.object(candidate.scanner, 'query', return_value={self.purl: ['OSV-TEST-1']}) as query, \
             patch.object(candidate.audit, 'get_json', return_value=self.advisory):
            report = self.run_audit()
        query.assert_called_once_with([self.purl])
        self.assertFalse(report['risk_acceptance'])
        self.assertEqual(report['snapshot_ref'], 'refs/heads/' + self.branch)
        match = report['matches'][0]
        self.assertEqual(match['scopes'], ['gradle', 'runtime/1.14', 'runtime/1.14.4'])
        self.assertEqual(match['key'], self.group + '|' + self.purl + '|OSV-TEST-1')
        self.assertEqual(match['review_status'], 'awaiting investigation')
        self.assertEqual(match['disposition'], 'Further investigation')
        self.assertTrue(match['failing'])

    def test_baseline_detects_known_changed_and_disappeared_matches(self):
        fingerprint = candidate.audit.advisory_fingerprint(self.advisory)
        key = candidate.audit.identity(self.group, self.purl, 'OSV-TEST-1')
        self.baseline[self.group]['records'][key] = {'fingerprint': fingerprint,
                                                     'scopes': ['gradle', 'runtime/1.14', 'runtime/1.14.4']}
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(copy.deepcopy(self.inventories), self.manifests)), \
             patch.object(candidate.scanner, 'query', return_value={self.purl: ['OSV-TEST-1']}), \
             patch.object(candidate.audit, 'get_json', return_value=self.advisory):
            report = self.run_audit()
            self.assertEqual(report['matches'][0]['state'], 'known')
            self.assertTrue(report['matches'][0]['failing'])
            self.baseline[self.group]['records'][key]['fingerprint'] = 'f' * 64
            self.assertEqual(self.run_audit()['matches'][0]['state'], 'changed')
            self.baseline[self.group]['records'][key] = {'fingerprint': fingerprint, 'scopes': ['gradle']}
            self.assertEqual(self.run_audit()['matches'][0]['state'], 'changed')
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(copy.deepcopy(self.inventories), self.manifests)), \
             patch.object(candidate.scanner, 'query', return_value={}):
            self.assertEqual(self.run_audit()['resolved_needing_review'], [key])

    def test_candidate_baseline_is_complete_hash_pinned_and_unreviewed(self):
        evidence = candidate.read_json(candidate.EVIDENCE)
        manifest = candidate.read_json(candidate.BASELINE)
        monitoring = dict(maintenance=candidate.read_json(candidate.MAINTENANCE),
                          authoritative=candidate.read_json(candidate.AUTHORITATIVE),
                          ledger=candidate.read_json(candidate.LEDGER),
                          audit_workflow=candidate.MAINTENANCE_WORKFLOW.read_text())
        baseline = candidate.load_baseline(manifest, evidence, today=date(2026, 11, 5), **monitoring)
        self.assertEqual(set(baseline), set(evidence['groups']))
        self.assertEqual(sum(len(group['records']) for group in baseline.values()), 385)
        self.assertTrue(all(record['failing'] and record['review_status'] == 'awaiting investigation'
                            for group in baseline.values() for record in group['records'].values()))
        broken = copy.deepcopy(manifest)
        broken['reports'][0]['sha256'] = '0' * 64
        with self.assertRaises(Invalid):
            candidate.load_baseline(broken, evidence, today=date(2026, 11, 5), **monitoring)
        with self.assertRaises(Invalid):
            candidate.load_baseline(manifest, evidence, today=date(2027, 2, 4), **monitoring)
        changed_source = copy.deepcopy(evidence)
        changed_source['groups'][self.group]['candidate_head'] = 'd' * 40
        changed_source['groups'][self.group]['source_commit'] = 'e' * 40
        advanced = candidate.load_baseline(manifest, changed_source, today=date(2026, 11, 5), **monitoring)
        self.assertEqual(advanced[self.group]['source_sha'], baseline[self.group]['source_sha'])

    def test_missing_inventory_package_fails_before_osv(self):
        self.baseline[self.group]['inventories']['gradle'].append('pkg:maven/old/missing@1')
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(copy.deepcopy(self.inventories), self.manifests)), \
             patch.object(candidate.scanner, 'query') as query, self.assertRaises(Invalid):
            self.run_audit()
        query.assert_not_called()

    def test_wrong_ref_head_metadata_and_missing_package_fail_before_osv(self):
        bad_snap = copy.deepcopy(self.snapshot)
        bad_snap['ref'] = 'refs/pull/24/merge'
        bad_sha = copy.deepcopy(self.snapshot)
        bad_sha['sha'] = 'f' * 40
        bad_meta = copy.deepcopy(self.metadata)
        bad_meta['depends']['minecraft'] = ['1.14']
        skipped = copy.deepcopy(self.snapshot)
        skipped['manifests']['build']['resolved']['unknown'] = {}
        with patch.object(candidate.scanner, 'query') as query:
            for kwargs in ({'snapshot': bad_snap}, {'snapshot': bad_sha}, {'metadata': bad_meta}, {'snapshot': skipped},
                           {'branch': 'candidate/mc-1.15'}, {'observed': 'e' * 40}):
                with self.subTest(kwargs=kwargs), self.assertRaises(Invalid):
                    self.run_audit(**kwargs)
            query.assert_not_called()

    def test_matching_pr_merge_ref_preserves_actual_ref(self):
        snapshot = copy.deepcopy(self.snapshot)
        snapshot['ref'] = 'refs/pull/23/merge'
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(copy.deepcopy(self.inventories), self.manifests)), \
             patch.object(candidate.scanner, 'query', return_value={}):
            report = self.run_audit(snapshot=snapshot)
        self.assertEqual(report['snapshot_ref'], 'refs/pull/23/merge')
        self.assertEqual(report['matches'], [])

    def test_unqueried_package_and_missing_advisory_fail(self):
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(copy.deepcopy(self.inventories), self.manifests)), \
             patch.object(candidate.scanner, 'query', return_value={'pkg:maven/other/item@1': ['OSV-TEST-1']}):
            with self.assertRaises(Invalid):
                self.run_audit()
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(copy.deepcopy(self.inventories), self.manifests)), \
             patch.object(candidate.scanner, 'query', return_value={self.purl: ['OSV-TEST-1']}), \
             patch.object(candidate.audit, 'get_json', return_value={'id': 'OSV-TEST-1'}):
            with self.assertRaises(Invalid):
                self.run_audit()

    def test_advisory_with_malformed_severity_is_incomplete(self):
        advisory = copy.deepcopy(self.advisory)
        advisory['database_specific'] = ['not', 'an', 'object']
        with patch.object(candidate.audit, 'runtime_inventories', return_value=(copy.deepcopy(self.inventories), self.manifests)), \
             patch.object(candidate.scanner, 'query', return_value={self.purl: ['OSV-TEST-1']}), \
             patch.object(candidate.audit, 'get_json', return_value=advisory):
            with self.assertRaises(Invalid):
                self.run_audit()

    def test_api_error_writes_incomplete_report_and_returns_two(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / 'source'
            path = source / 'src/main/resources/fabric.mod.json'
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(self.metadata))
            snapshot = Path(temp) / 'snapshot.json'
            snapshot.write_text(json.dumps(self.snapshot))
            evidence = Path(temp) / 'evidence.json'
            evidence.write_text(json.dumps(self.evidence))
            output = Path(temp) / 'report.json'
            argv = ['audit_candidate_dependencies.py', 'audit', '--snapshot', str(snapshot), '--source', str(source),
                    '--group', self.group, '--branch', self.branch, '--source-sha', self.sha,
                    '--output', str(output), '--evidence', str(evidence)]
            with patch.object(sys, 'argv', argv), \
                 patch.object(candidate.subprocess, 'check_output', return_value=self.sha + '\n'), \
                 patch.object(candidate.subprocess, 'check_call', return_value=0), \
                 patch.object(candidate, 'load_baseline', return_value=self.baseline), \
                 patch.object(candidate.audit, 'runtime_inventories', side_effect=OSError('unavailable')), \
                 redirect_stderr(io.StringIO()):
                self.assertEqual(candidate.main(), 2)
            self.assertEqual(json.loads(output.read_text())['status'], 'incomplete')
            with patch.object(sys, 'argv', argv), \
                 patch.object(candidate.subprocess, 'check_output', return_value=self.sha + '\n'), \
                 patch.object(candidate.subprocess, 'check_call', side_effect=candidate.subprocess.CalledProcessError(1, 'git')), \
                 patch.object(candidate, 'load_baseline', return_value=self.baseline), \
                 patch.object(candidate, 'audit_candidate') as audit_call, redirect_stderr(io.StringIO()):
                self.assertEqual(candidate.main(), 2)
                audit_call.assert_not_called()
            self.assertEqual(json.loads(output.read_text())['status'], 'incomplete')

    def test_match_returns_failure_and_writes_report(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / 'source'
            path = source / 'src/main/resources/fabric.mod.json'
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(self.metadata))
            snapshot, evidence, output = (Path(temp) / name for name in ('snapshot.json', 'evidence.json', 'report.json'))
            snapshot.write_text(json.dumps(self.snapshot))
            evidence.write_text(json.dumps(self.evidence))
            report = {'status': 'complete-unreviewed-candidate-scan', 'risk_acceptance': False,
                      'matches': [{'failing': True}], 'resolved_needing_review': []}
            argv = ['audit_candidate_dependencies.py', 'audit', '--snapshot', str(snapshot), '--source', str(source),
                    '--group', self.group, '--branch', self.branch, '--source-sha', self.sha,
                    '--output', str(output), '--evidence', str(evidence)]
            with patch.object(sys, 'argv', argv), \
                 patch.object(candidate.subprocess, 'check_output', return_value=self.sha + '\n'), \
                 patch.object(candidate.subprocess, 'check_call', return_value=0), \
                 patch.object(candidate, 'load_baseline', return_value=self.baseline), \
                 patch.object(candidate, 'audit_candidate', return_value=report), redirect_stdout(io.StringIO()):
                self.assertEqual(candidate.main(), 1)
            self.assertTrue(json.loads(output.read_text())['matches'][0]['failing'])
            report['matches'] = []
            report['resolved_needing_review'] = ['unreviewed baseline identity']
            with patch.object(sys, 'argv', argv), \
                 patch.object(candidate.subprocess, 'check_output', return_value=self.sha + '\n'), \
                 patch.object(candidate.subprocess, 'check_call', return_value=0), \
                 patch.object(candidate, 'load_baseline', return_value=self.baseline), \
                 patch.object(candidate, 'audit_candidate', return_value=report), redirect_stdout(io.StringIO()):
                self.assertEqual(candidate.main(), 1)
            self.assertEqual(json.loads(output.read_text())['resolved_needing_review'], ['unreviewed baseline identity'])

    def test_retained_live_report_binds_source_and_fails_on_every_match(self):
        evidence = ROOT / 'docs/dependency-evidence'
        snapshot = json.loads((evidence / 'candidate-audit-114-snapshot-2026-11-05.json').read_text())
        report = json.loads((evidence / 'candidate-audit-114-live-2026-11-05.json').read_text())
        self.assertEqual(report['source_sha'], snapshot['sha'])
        self.assertEqual(report['snapshot_ref'], snapshot['ref'])
        self.assertEqual(report['snapshot_ref'], 'refs/pull/23/merge')
        self.assertFalse(report['risk_acceptance'])
        self.assertTrue(report['matches'])
        purls, skipped = candidate.scanner.packages(snapshot)
        self.assertFalse(skipped)
        self.assertEqual(set(report['inventories']['gradle']), {candidate.audit.canonical(p) for p in purls})
        self.assertEqual({s for s in report['inventories'] if s.startswith('runtime/')},
                         {'runtime/1.14', 'runtime/1.14.1', 'runtime/1.14.2', 'runtime/1.14.3', 'runtime/1.14.4'})
        for match in report['matches']:
            self.assertTrue(match['failing'])
            self.assertEqual(match['review_status'], 'awaiting investigation')
            self.assertEqual(match['fingerprint'], candidate.audit.advisory_fingerprint(report['advisories'][match['advisory']]))
            self.assertEqual(match['scopes'], sorted(k for k, v in report['inventories'].items() if match['purl'] in v))

    def test_live_baseline_comparison_keeps_known_findings_failing(self):
        path = ROOT / 'docs/dependency-evidence/candidate-audit-114-baseline-live-2026-11-05.json'
        report = json.loads(path.read_text())
        self.assertEqual(report['snapshot_ref'], 'refs/pull/23/merge')
        self.assertEqual(report['source_sha'], '4ed41c5ff3a0bbd2a4eece0afc9de6c5e98ef0a8')
        self.assertEqual(report['baseline_source_sha'], 'bfa85625b10a2709fc01af26eef9e80df791dcb9')
        self.assertFalse(report['risk_acceptance'])
        self.assertEqual(len(report['matches']), 27)
        self.assertTrue(all(m['state'] == 'known' and m['failing'] for m in report['matches']))
        self.assertEqual(report['resolved_needing_review'], [])

    def test_scheduled_workflow_uses_read_only_candidate_sources_and_fails_closed(self):
        text = (ROOT / '.github/workflows/candidate-dependency-audit.yml').read_text()
        self.assertIn('schedule:', text)
        self.assertIn('contents: read', text)
        self.assertNotIn('contents: write', text)
        self.assertIn('audit_candidate_dependencies.py matrix', text)
        self.assertIn('audit_candidate_dependencies.py audit', text)
        self.assertIn('git -C source rev-parse HEAD', text)
        self.assertIn('fetch-depth: 0', text)
        self.assertIn("if: needs.candidates.outputs.has_candidates == 'true'", text)
        self.assertIn('--refresh-dependencies', text)
        self.assertIn('if: always()', text)
        self.assertIn('scope=()', text)
        self.assertIn('"$GITHUB_EVENT_NAME" == workflow_dispatch', text)
        self.assertIn('scope=(--group="$REQUESTED_AUDIT_GROUP")', text)

    def test_report_uploads_distinguish_retries_in_both_audit_matrices(self):
        for prefix, step in (('', 'Upload advisory report'),
                             ('candidate-', 'Upload candidate advisory report')):
            workflow = prefix + 'dependency-audit'
            with self.subTest(workflow=workflow):
                text = (ROOT / '.github/workflows' / (workflow + '.yml')).read_text()
                _, remainder = text.split('      - name: ' + step + '\n')
                upload = remainder.split('\n      - ', 1)[0]
                self.assertIn('        if: always()\n', upload)
                self.assertIn('        uses: actions/upload-artifact@', upload)
                names = [line.strip() for line in upload.splitlines() if line.startswith('          name:')]
                suffix = '-${{ github.run_id }}-${{ github.run_attempt }}-${{ strategy.job-index }}'
                self.assertEqual(names, ['name: ' + workflow + suffix])

    def test_both_summaries_run_after_retention_with_the_product_identity(self):
        for prefix, arg, source in (('', '', 'steps.source.outputs.sha'), ('candidate-', ' --candidate', 'matrix.sha')):
            workflow = (ROOT / f'.github/workflows/{prefix}dependency-audit.yml').read_text()
            upload, summary = workflow.split('      - name: Summarize ')
            self.assertIn('        id: reports\n        if: always()\n        uses: actions/upload-artifact@', upload)
            self.assertIn('        if: always()\n', summary)
            self.assertIn('BRANCH: ${{ matrix.branch }}', summary)
            self.assertIn('SOURCE_SHA: ${{ ' + source + ' }}', summary)
            self.assertEqual('GROUP: ${{ matrix.group }}' in summary, bool(prefix))
            self.assertIn('REPORT_ID: ${{ steps.reports.outputs.artifact-id }}', summary)
            self.assertIn('REPORT_DIGEST: ${{ steps.reports.outputs.artifact-digest }}', summary)
            self.assertIn('run: python3 scripts/summarize_audit_reports.py' + arg + ' >> "$GITHUB_STEP_SUMMARY"', summary)

    def summary(self, candidate_job, dependency, tool, *, uploaded=True):
        args = [sys.executable, '-E', str(ROOT / 'scripts/summarize_audit_reports.py')]
        prefix = ''
        if candidate_job:
            args.append('--candidate')
            prefix = 'candidate-'
        env = dict(os.environ, BRANCH='mc/' + self.group, GROUP=self.group, SOURCE_SHA=self.sha,
                   REPORT_ID='123' if uploaded else '', REPORT_DIGEST='sha256:' + 'c' * 64 if uploaded else '')
        with tempfile.TemporaryDirectory() as directory:
            for name, record in ((prefix + 'dependency-audit.json', dependency), ('gradle-tool-audit.json', tool)):
                if record is not None:
                    data = record if isinstance(record, bytes) else json.dumps(record).encode()
                    (Path(directory) / name).write_bytes(data)
            result = subprocess.run(args, cwd=directory, env=env, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.stderr, '')
        self.assertIn(self.group, result.stdout)
        self.assertIn(self.sha, result.stdout)
        self.assertIn('do not grant risk acceptance or release approval', result.stdout)
        return result.returncode, result.stdout

    def complete_reports(self, candidate_job):
        dep = dict(schema=1, source_sha=self.sha, branch='mc/' + self.group,
                   matches=[dict(state='known', failing=True)] * 2, resolved_needing_review=['previous'])
        if candidate_job:
            dep.update(group=self.group, status='complete-unreviewed-candidate-scan', risk_acceptance=False)
        else:
            dep.update(status='complete', resolved=[], failing=True)
        producer = (ROOT / 'scripts/audit_gradle_tool.py').read_bytes()
        tool = dict(schema=1, source_sha=self.sha, status='complete', gradle_version='9.9.4',
                    auditor_sha256=hashlib.sha256(producer).hexdigest(), risk_accepted=False, advisories=[], failing=False)
        return dep, tool

    def test_scheduled_workflow_summary_reports_missing_incomplete_and_complete_scans(self):
        for candidate_job in (False, True):
            dep, tool = self.complete_reports(candidate_job)
            status, summary = self.summary(candidate_job, dep, tool)
            self.assertEqual(status, 0)  # The producer retains its own failure.
            self.assertIn('Unreviewed failing matches: 2' if candidate_job else 'Failing current matches: 2', summary)
            self.assertIn('needing review: 1', summary)
            self.assertIn('Uploaded artifact: `123`', summary)
            self.assertIn('c' * 64, summary)
            for broken in (None, b'{', dict(dep, status='incomplete', error='PRIVATE_DETAIL'),
                           dict(dep, status='unknown'), dict(dep, branch='mc/26.3'), dict(dep, source_sha='b' * 40)):
                with self.subTest(candidate=candidate_job, report=broken):
                    status, summary = self.summary(candidate_job, broken, tool, uploaded=False)
                    self.assertEqual(status, 1)
                    self.assertIn('Upload identity unavailable', summary)
                    self.assertIn('Dependency report: INCOMPLETE', summary)
                    self.assertIn('Gradle 9.9.4 upstream advisory matches: 0', summary)
                    self.assertNotIn('PRIVATE_DETAIL', summary)

    def test_gradle_errors_cannot_hide_dependency_counts_or_describe_a_different_source(self):
        for candidate_job in (False, True):
            dep, tool = self.complete_reports(candidate_job)
            for broken in (None, b'{"schema": 1, "schema": 1}', dict(tool, status='incomplete'),
                           dict(tool, source_sha='b' * 40), dict(tool, auditor_sha256='d' * 64),
                           dict(tool, failing=True)):
                with self.subTest(candidate=candidate_job, report=broken):
                    status, summary = self.summary(candidate_job, dep, broken)
                    self.assertEqual(status, 1)
                    self.assertIn('needing review: 1', summary)
                    self.assertIn('Gradle tool report: INCOMPLETE', summary)
                    self.assertNotIn('Gradle 9.9.4', summary)


if __name__ == '__main__':
    unittest.main()
