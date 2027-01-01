"""Exercise the owner transition and the failed-attempt release fence."""
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import audit_dependencies as dependency_audit
import audit_gradle_tool as gradle_audit
import rehearsal_inputs
import validate_current_evidence as evidence


class AuditSchedulingTests(unittest.TestCase):
    def test_authoritative_jobs_are_bounded_without_changing_the_reviewed_scan(self):
        name = '.github/workflows/dependency-audit.yml'
        workflow = evidence.read_blob(name)
        limit = b'      max-parallel: 3\n'
        self.assertIn(b'      fail-fast: false\n' + limit + b'      matrix:\n', workflow)
        # Only the scheduling limit may differ outside the separately validated branch list.
        earlier = workflow.replace(limit, b'', 1)
        normalized, count = re.subn(rb'(?m)^        branch: \[([a-z0-9., /-]+)\]$',
                                    b'        branch: [mc/1.21.11, mc/26.1-26.2, mc/26.3]', earlier)
        self.assertEqual(count, 1)
        self.assertEqual(hashlib.sha256(normalized).hexdigest(),
                         'b8b79594a38be63cc17be89e9112489845bb1a3d6900fdd2f0b4545cafeb7a6a')
        registry = json.loads(evidence.read_blob(evidence.REGISTRY))['groups']
        evidence.validate_authoritative_monitors(registry, set(), evidence.read_blob)
        for change in (earlier, workflow.replace(limit, b'      max-parallel: 13\n'),
                       workflow.replace(b'fail-fast: false', b'fail-fast: true'),
                       workflow.replace(b'contents: read', b'contents: write'),
                       workflow.replace(b'--refresh-dependencies', b'')):
            with self.subTest(delta=hashlib.sha256(change).hexdigest()):
                with self.assertRaisesRegex(ValueError, 'audit workflow'):
                    evidence.validate_authoritative_monitors(
                        registry, set(), lambda p: change if p == name else evidence.read_blob(p))


class SelectionFixture:
    base = 'docs/version-consistency-1.0.0/'

    def blob(self, path):
        if path in self.files:
            return self.files[path]
        return evidence.read_blob(path)

    def read(self, path):
        return json.loads(self.blob(path))

    def replace(self, path, value):
        self.files[path] = json.dumps(value).encode('ascii')

    def validate(self):
        return evidence.validate(self.heads, self.versions, self.selection, self.read, self.blob)


class MaintenanceCITransitionTests(SelectionFixture, unittest.TestCase):
    directory = evidence.MAINTENANCE_CI_ARCHIVE

    def setUp(self):
        prior = evidence.MAINTENANCE_CI_COMPLETE_ARCHIVE + 'previous-'
        self.files = {path: evidence.read_blob(prior + name + '.json') for name, path in
                      (('registry', evidence.REGISTRY), ('legacy', evidence.LEGACY))}
        self.heads = self.read(prior + 'heads.json')['groups']
        self.selection = self.read(prior + 'evidence.json')
        self.versions = {g: row['minecraft'] for g, row in self.read(evidence.REGISTRY)['groups'].items()}

    def test_preserves_monitoring_and_overall_cancelled_attempt(self):
        pending = self.validate()
        self.assertIn('1.17-1.19.2: successful whole push CI', pending)
        self.assertIn('1.17-1.19.2: build', pending)
        self.assertIn('candidate rehearsal', pending)
        self.assertIn('adjacent-version negative controls', pending)
        reports = self.read(self.directory+'audits.json')
        self.assertEqual(set(reports), set(self.heads))
        self.assertEqual(sum(r['matches'] for r in reports.values()), 490)
        self.assertEqual(sum(s.endswith(': unresolved dependency advisory matches') for s in pending), 13)
        self.assertEqual(sum(s.endswith(': Gradle tool advisory review') for s in pending), 13)
        hosted = self.read(self.directory+'hosted.json')['groups']
        self.assertEqual(sum(len(self.versions[g]) for g in hosted), 40)
        self.assertNotIn('1.17-1.19.2', hosted)

    def test_cannot_promote_cancelled_attempt_or_reuse_old_platform_result(self):
        self.selection['groups']['1.17-1.19.2']['build'] = deepcopy(self.selection['groups']['1.21.11']['build'])
        with self.assertRaisesRegex(ValueError, 'build record'):
            self.validate()
        self.selection['groups']['1.17-1.19.2']['build'] = {'state': 'pending'}
        self.selection['hosted_checks'] = {'state': 'observed', 'record': self.directory+'hosted.json'}
        with self.assertRaisesRegex(ValueError, 'partial push record'):
            self.validate()
        self.selection['hosted_checks']['state'] = 'partial'
        path = self.directory+'hosted.json'
        changed = self.read(path)
        cancelled = self.read(self.directory+'nonqualifying.json')
        cancelled['conclusion'] = 'success'
        changed['groups']['1.17-1.19.2'] = cancelled
        self.replace(path, changed)
        with self.assertRaisesRegex(ValueError, 'record differs'):
            self.validate()

    def test_monitor_pin_and_archived_owner_bytes_cannot_move(self):
        predecessor = self.read(self.directory+'previous-legacy.json')
        self.replace(evidence.LEGACY, predecessor)
        with self.assertRaisesRegex(ValueError, 'monitoring pins differ'):
            self.validate()
        restore = evidence.read_blob(evidence.MAINTENANCE_CI_COMPLETE_ARCHIVE + 'previous-legacy.json')
        self.files[evidence.LEGACY] = restore
        for path in ('commits/1.21.11.json', 'previous-heads.json', 'nonqualifying.json'):
            target = self.directory + path
            self.files[target] = self.blob(target) + b' '
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'digest|differs'):
                self.validate()
            del self.files[target]

    def test_fresh_inventory_cannot_replace_review_or_change_scope(self):
        group = '26.3'
        desc = self.selection['groups'][group]['security']
        prior = deepcopy(desc)
        desc['state'] = 'retained'
        with self.assertRaisesRegex(ValueError, 'audit scope'):
            self.validate()
        self.selection['groups'][group]['security'] = prior
        path = prior['report']
        self.files[path] = self.blob(path) + b'\n'
        with self.assertRaisesRegex(ValueError, 'unresolved findings differ'):
            self.validate()


class MaintenanceCICompletionTests(SelectionFixture, unittest.TestCase):
    directory = evidence.MAINTENANCE_CI_COMPLETE_ARCHIVE
    group = evidence.MAINTENANCE_CI_PENDING

    def setUp(self):
        self.files = {}
        self.heads = self.read(evidence.SURFACE_ARCHIVE + 'previous-heads.json')['groups']
        self.files[evidence.REGISTRY] = self.blob(evidence.SURFACE_ARCHIVE + 'previous-registry.json')
        # Exercise the original pending transition even after the active
        # selector gains runtime observations, audit follow-ups or a rehearsal.
        raw = (ROOT / 'tests/fixtures/maintenance-ci-117-complete.json').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         'b800cb5bcfadb70b955424e621d76eac7fdcd7647bfc403490c3befaf42bfc49')
        self.selection = json.loads(raw)
        legacy = self.read(self.directory + 'previous-legacy.json')
        legacy['groups'][self.group]['monitoring']['source_sha'] = self.heads[self.group]['new_head']
        self.replace(evidence.LEGACY, legacy)
        self.original_files = self.files.copy()
        self.versions = {g: row['minecraft'] for g, row in self.read(evidence.REGISTRY)['groups'].items()}

    def validate_rehashed(self, name, value):
        path = self.directory + name
        transition = self.read(evidence.MAINTENANCE_CI_COMPLETE_RECORD)
        self.replace(path, value)
        transition['files'][name] = hashlib.sha256(self.blob(path)).hexdigest()
        self.replace(evidence.MAINTENANCE_CI_COMPLETE_RECORD, transition)
        digest = hashlib.sha256(self.blob(evidence.MAINTENANCE_CI_COMPLETE_RECORD)).hexdigest()
        with patch.object(evidence, 'MAINTENANCE_CI_COMPLETE_DIGEST', digest), \
             patch.dict(self.selection['integrated_selection'], {'sha256': digest}):
            return self.validate()

    def test_qualified_push_retains_all_security_and_runtime_requirements(self):
        pending = self.validate()
        self.assertEqual(sum(map(len, self.versions.values())), 48)
        self.assertNotIn(self.group + ': successful whole push CI', pending)
        self.assertNotIn('adjacent-version negative controls', pending)
        for group in self.heads:
            for requirement in ('unresolved dependency advisory matches', 'Gradle tool advisory review',
                                'runtime observations'):
                self.assertIn(group + ': ' + requirement, pending)
        self.assertIn('candidate rehearsal', pending)
        self.assertEqual(sum(row['matches'] for row in self.read(self.directory + 'audits.json').values()), 490)

    def audit_followup(self, group, *, transition=False, review_disappearances=True, gradle_matches=()):
        scan = self.read(self.directory + 'audits.json')[group]
        archived_path = self.selection['groups'][group]['security']['report']
        archived = self.read(archived_path)
        inventories = archived['inventories']
        source = scan['source_commit']
        observed = date(2026, 12, 29)
        clock = patch.object(evidence, 'datetime', wraps=datetime)
        clock.start().now.return_value = datetime(2026, 12, 29, 12, tzinfo=timezone.utc)
        self.addCleanup(clock.stop)
        when = observed.isoformat()

        def package_names(inventory):
            return {scope: sorted({dependency_audit.package_name(purl) for purl in packages})
                    for scope, packages in inventory.items()}

        baseline = package_names(inventories)
        records = []
        # These are fixture decisions for the real archived finding identities.
        # The empty OSV response is synthetic and is never selected for release.
        findings = self.read(archived['prior_report']) if archived.get('status') == 'resolution-only' else archived
        for match in findings['matches']:
            record = {field: match[field] for field in ('key', 'purl', 'advisory', 'scopes', 'fingerprint')}
            record.update(group=group, owner='fixture', follow_up='fixture', recheck_when='fixture',
                          rationale='fixture decision', reviewed_on=when,
                          review_due=(observed + timedelta(days=30)).isoformat(),
                          review_status='awaiting investigation', disposition='Further investigation')
            if review_disappearances:
                record.update(review_status='reviewed', disposition='Resolved upstream', resolution_review={
                    'source_sha': source, 'inventory_sha256': dependency_audit.inventory_fingerprint(inventories),
                    'reviewed_by': 'fixture reviewer', 'evidence_reference': 'fixture evidence',
                })
            records.append(record)
        ledger = {'schema': 1, 'inventories': {group: baseline}, 'records': records, 'reviewed_on': when}
        results = dependency_audit.compare(group, inventories, {}, {}, ledger,
                                          {group: {'minecraft': self.versions[group]}}, observed, source)
        report = dict(results, schema=1, status='complete', branch=self.heads[group]['branch'], source_sha=source,
                      scanned_on=when, inventories=inventories, findings={}, advisories={},
                      runtime_manifests={version: {'maven_packages': len(inventories['runtime/' + version])}
                                         for version in self.versions[group]})
        report['embedded_netty'] = dependency_audit.embedded_netty(inventories)
        if archived.get('status') == 'resolution-only':
            report['runtime_manifests'] = archived['runtime_manifests']
        tool = dict(schema=1, status='complete', source_sha=source, source=gradle_audit.API,
                    auditor_sha256=hashlib.sha256(self.blob('scripts/audit_gradle_tool.py')).hexdigest(),
                    gradle_version='9.9.4', risk_accepted=False, advisories=list(gradle_matches),
                    failing=bool(gradle_matches))
        followup = {field: scan[field] for field in ('source_commit', 'source_tree', 'source_ref', 'snapshot_sha256')}
        directory = self.base + 'current-validation/audit-followups/fixture/'
        # Exercise both roles even after a group moves into the release configuration.
        authorized = {g: {'minecraft': v} for g, v in self.versions.items() if not (transition and g == group)}
        self.replace('release/compatibility.json', {'schema': 1, 'groups': authorized})
        if not transition:
            for name in authorized:
                if name != group:
                    report_path = self.selection['groups'][name]['security']['report']
                    ledger['inventories'][name] = package_names(self.read(report_path)['inventories'])
            self.replace('docs/security-advisories.json', ledger)
        else:
            ledger_path = directory + group + '-ledger.json'
            self.replace(ledger_path, ledger)
            followup['reviewed_ledger'] = {
                'path': ledger_path, 'sha256': hashlib.sha256(self.blob(ledger_path)).hexdigest(),
            }
        for key, value in (('dependency_report', report), ('gradle_tool_report', tool)):
            path = directory + group + '-' + key + '.json'
            self.replace(path, value)
            followup[key] = {'path': path, 'sha256': hashlib.sha256(self.blob(path)).hexdigest()}
        followup['gradle_tool_report']['auditor_sha256'] = hashlib.sha256(
            self.blob('scripts/audit_gradle_tool.py')).hexdigest()
        self.selection['audit_followups'] = {group: followup}
        return followup

    def test_clean_followup_clears_only_its_current_audit_blockers(self):
        original = self.validate()
        for group, transition in [('26.3', False), ('1.14-1.14.4', True), ('1.14-1.14.4', False)]:
            with self.subTest(group=group, transition=transition), \
                 patch.object(gradle_audit, 'publisher_policy_active', return_value=True):
                self.files = self.original_files.copy()
                self.audit_followup(group, transition=transition)
                self.assertEqual(self.validate(), [item for item in original if item not in {
                    group + ': unresolved dependency advisory matches', group + ': Gradle tool advisory review',
                }])

    def test_followup_recomputes_additional_mapping_coverage(self):
        group = '1.14-1.14.4'
        ref = self.audit_followup(group)['dependency_report']
        report = self.read(ref['path'])
        config = self.read('release/compatibility.json')
        spec = config['groups'][group]
        spec.update(namespace='intermediary', target='1.14.4')
        self.replace('release/compatibility.json', config)
        expected = {'intermediary/' + v: ['pkg:maven/net.fabricmc/intermediary@' + v]
                    for v in spec['minecraft'] if v != spec['target']}
        self.replace_followup_report(ref, dict(report, additional_intermediary=expected))
        self.assertNotIn(group + ': unresolved dependency advisory matches', self.validate())
        self.replace_followup_report(ref, report)
        with self.assertRaisesRegex(ValueError, 'intermediary coverage'):
            self.validate()
        wrong = {**expected, 'intermediary/1.14': ['pkg:maven/net.fabricmc/intermediary@1.15']}
        for changed in ({}, None, wrong):
            with self.subTest(coverage=changed):
                self.replace_followup_report(ref, dict(report, additional_intermediary=changed))
                with self.assertRaisesRegex(ValueError, 'intermediary coverage'):
                    self.validate()

    def test_embedded_modules_required_for_a_clean_followup(self):
        group = '1.14-1.14.4'
        ref = self.audit_followup(group)['dependency_report']
        report = self.read(ref['path'])
        self.assertNotIn(group + ': unresolved dependency advisory matches', self.validate())
        modules = report.pop('embedded_netty')
        self.assertEqual(len(modules), 6)
        scope = 'netty-all/4.1.25.Final/runtime/1.14'
        for changed in (report, dict(report, embedded_netty=None), dict(report, embedded_netty={}),
                        dict(report, embedded_netty={**modules, scope: modules[scope][:-1]})):
            self.replace_followup_report(ref, changed)
            with self.assertRaisesRegex(ValueError, 'netty-all coverage'):
                self.validate()

    @staticmethod
    def applicability(report):
        return dict(source_sha=report['source_sha'], inventory_sha256=report['inventory_sha256'],
                    reviewed_by='fixture', evidence_reference='fixture evidence')

    def test_covered_module_requires_a_matching_review_on_replay(self):
        group = '1.14-1.14.4'
        ref = self.audit_followup(group)['dependency_report']
        report = self.read(ref['path'])
        purl = 'pkg:maven/io.netty/netty-handler@4.1.25.Final'
        advisory = dict(id='GHSA-test', modified='2026-12-29', details='fixture',
                        affected=[{}], database_specific={'severity': 'LOW'})
        ledger = self.read('docs/security-advisories.json')
        item = dict(key=dependency_audit.identity(group, purl, advisory['id']), purl=purl,
                    advisory=advisory['id'], scopes=sorted(report['embedded_netty']),
                    fingerprint=dependency_audit.advisory_fingerprint(advisory), disposition='Not applicable')
        ledger['records'].append(dict(item, group=group, owner='fixture', rationale='fixture',
                                      applicability_review=self.applicability(report),
                                      follow_up='fixture', recheck_when='fixture', review_status='reviewed',
                                      reviewed_on='2026-12-29', review_due='2027-01-28'))
        self.replace('docs/security-advisories.json', ledger)
        report.update(findings={purl: [advisory['id']]}, advisories={advisory['id']: advisory},
                      matches=[dict(item, state='known', severity='LOW', failing=False)])
        self.replace_followup_report(ref, report)
        self.assertNotIn(group + ': unresolved dependency advisory matches', self.validate())
        ledger['records'][-1]['scopes'] = ['gradle']
        self.replace('docs/security-advisories.json', ledger)
        with self.assertRaisesRegex(ValueError, 'follow-up does not match'):
            self.validate()

    def test_retained_mapping_audit_cannot_gain_an_unscanned_module_disappearance(self):
        group = '1.14-1.14.4'
        ref = self.audit_followup(group, review_disappearances=False)['dependency_report']
        report = self.read(ref['path'])
        modules = report.pop('embedded_netty')
        config = self.read('release/compatibility.json')
        spec = config['groups'][group]
        spec.update(namespace='intermediary', target='1.14.4')
        self.replace('release/compatibility.json', config)
        report['additional_intermediary'] = dependency_audit.additional_intermediary(spec, report['inventories'])
        self.replace_followup_report(ref, report)
        before = self.validate()
        self.assertIn(group + ': unresolved dependency advisory matches', before)
        purl = 'pkg:maven/io.netty/netty-handler@4.1.25.Final'
        ledger = self.read('docs/security-advisories.json')
        item = dict(ledger['records'][0], key=dependency_audit.identity(group, purl, 'GHSA-test'),
                    purl=purl, advisory='GHSA-test', scopes=sorted(modules))
        ledger['records'].append(item)
        self.replace('docs/security-advisories.json', ledger)
        self.assertEqual(self.validate(), before)
        self.replace_followup_report(ref, dict(report, embedded_netty=modules))
        with self.assertRaisesRegex(ValueError, 'follow-up does not match'):
            self.validate()
        report['resolved_needing_review'] = sorted(report['resolved_needing_review'] + [item['key']])
        self.replace_followup_report(ref, dict(report, embedded_netty=modules))
        self.assertEqual(self.validate(), before)

    def add_mapping_review(self, group, report):
        config = self.read('release/compatibility.json')
        spec = config['groups'][group]
        spec.update(namespace='intermediary', target='1.14.4')
        self.replace('release/compatibility.json', config)
        purl = 'pkg:maven/net.fabricmc/intermediary@1.14'
        advisory = {'id': 'GHSA-fixture', 'modified': '2026-12-29', 'details': 'fixture',
                    'database_specific': {'severity': 'MODERATE'},
                    'affected': [{'package': {'ecosystem': 'Maven', 'name': 'net.fabricmc:intermediary'}}]}
        item = dict(key=dependency_audit.identity(group, purl, advisory['id']), purl=purl, advisory=advisory['id'],
                    scopes=['intermediary/1.14'], fingerprint=dependency_audit.advisory_fingerprint(advisory),
                    disposition='Not applicable')
        ledger = self.read('docs/security-advisories.json')
        ledger['records'].append(dict(item, group=group, owner='fixture', rationale='fixture',
                                      applicability_review=self.applicability(report),
                                      follow_up='fixture', recheck_when='fixture', review_status='reviewed',
                                      reviewed_on='2026-12-29', review_due='2027-01-28'))
        self.replace('docs/security-advisories.json', ledger)
        return spec, purl, advisory, item, ledger

    def test_retained_failure_does_not_gain_an_unqueried_mapping_disappearance(self):
        group = '1.14-1.14.4'
        ref = self.audit_followup(group, review_disappearances=False)['dependency_report']
        report = self.read(ref['path'])
        pending = self.validate()
        self.assertIn(group + ': unresolved dependency advisory matches', pending)
        spec, _, _, item, _ = self.add_mapping_review(group, report)
        self.assertEqual(self.validate(), pending)

        # The same omission is invalid for a clean report or a scan that did query the mapping.
        self.replace_followup_report(ref, dict(report, failing=False))
        with self.assertRaisesRegex(ValueError, 'intermediary coverage'):
            self.validate()
        report['additional_intermediary'] = dependency_audit.additional_intermediary(spec, report['inventories'])
        self.replace_followup_report(ref, report)
        with self.assertRaisesRegex(ValueError, 'follow-up does not match'):
            self.validate()
        report['resolved_needing_review'] = sorted(report['resolved_needing_review'] + [item['key']])
        self.replace_followup_report(ref, report)
        self.assertEqual(self.validate(), pending)

    def test_followup_replays_the_exact_supplemental_mapping_review(self):
        group = '1.14-1.14.4'
        ref = self.audit_followup(group)['dependency_report']
        report = self.read(ref['path'])
        spec, purl, advisory, item, ledger = self.add_mapping_review(group, report)
        report.update(additional_intermediary=dependency_audit.additional_intermediary(spec, report['inventories']),
                      findings={purl: [advisory['id']]}, advisories={advisory['id']: advisory},
                      matches=[dict(item, state='known', severity='MODERATE', failing=False)])
        self.replace_followup_report(ref, report)
        self.assertNotIn(group + ': unresolved dependency advisory matches', self.validate())
        binding = ledger['records'][-1].pop('applicability_review')
        ledger['records'][-1]['applicability_review'] = dict(binding, source_sha='b' * 40)
        self.replace('docs/security-advisories.json', ledger)
        with self.assertRaisesRegex(ValueError, 'follow-up does not match'):
            self.validate()
        del ledger['records'][-1]['applicability_review']
        ledger['records'][-1]['review_status'] = 'awaiting investigation'
        self.replace('docs/security-advisories.json', ledger)
        with self.assertRaisesRegex(ValueError, 'follow-up does not match'):
            self.validate()
        report['failing'] = report['matches'][0]['failing'] = True
        self.replace_followup_report(ref, report)
        self.assertIn(group + ': unresolved dependency advisory matches', self.validate())

    def test_full_scope_followup_cannot_use_a_partial_ledger(self):
        self.audit_followup('26.3')
        path = 'docs/security-advisories.json'
        ledger = self.read(path)
        del ledger['inventories']['1.14-1.14.4']
        self.replace(path, ledger)
        with self.assertRaisesRegex(ValueError, 'reviewed ledger scope differs'):
            self.validate()

    def test_authoritative_followup_cannot_substitute_a_separate_ledger(self):
        followup = self.audit_followup('26.3')
        path = self.base + 'current-validation/audit-followups/fixture/26.3-ledger.json'
        self.files[path] = self.blob('docs/security-advisories.json')
        followup['reviewed_ledger'] = {'path': path, 'sha256': hashlib.sha256(self.blob(path)).hexdigest()}
        with self.assertRaisesRegex(ValueError, 'requires the authoritative ledger'):
            self.validate()

    def test_transition_followup_requires_a_pinned_reviewed_ledger_for_its_group(self):
        followup = self.audit_followup('1.14-1.14.4', transition=True)
        pinned = followup.pop('reviewed_ledger')
        with self.assertRaisesRegex(ValueError, 'requires a reviewed transition ledger'):
            self.validate()
        followup['reviewed_ledger'] = pinned
        ledger = self.read(pinned['path'])
        self.files[pinned['path']] += b' '
        with self.assertRaisesRegex(ValueError, 'transition ledger: SHA-256 mismatch'):
            self.validate()
        ledger['inventories']['26.3'] = ledger['inventories']['1.14-1.14.4']
        self.replace_followup_report(pinned, ledger)
        with self.assertRaisesRegex(ValueError, 'reviewed ledger scope differs'):
            self.validate()

    def handoff(self, groups, *, reviewed=True):
        # Reuse the unit-only follow-ups. Never alter an actual monitoring
        # source, audit outcome, ledger or workflow.
        legacy = self.read(evidence.LEGACY)
        config = self.read(rehearsal_inputs.CONFIG)
        active = {'schema': 1, 'groups': {g: config['groups'][g] for g in rehearsal_inputs.MAINTENANCE}}
        workflow_path = '.github/workflows/dependency-audit.yml'
        workflow = re.sub(rb'(?m)^        branch: \[.+\]$', b'        branch: [mc/1.21.11, mc/26.1-26.2, mc/26.3]',
                          self.blob(workflow_path))
        self.original_workflow = workflow
        reports = {}
        ledger = None
        for group in groups:
            reports[group] = self.audit_followup(group, review_disappearances=reviewed)
            tested = self.read('docs/security-advisories.json')
            if ledger is None:
                ledger = dict(tested, inventories={g: tested['inventories'][g] for g in active['groups']}, records=[])
            ledger['inventories'][group] = tested['inventories'][group]
            ledger['records'].extend(tested['records'])
            active['groups'][group] = config['groups'][group]
            ref = reports[group]['dependency_report']
            report = self.read(ref['path'])
            report['additional_intermediary'] = dependency_audit.additional_intermediary(
                config['groups'][group], report['inventories'])
            self.replace(ref['path'], report)
            ref['sha256'] = hashlib.sha256(self.blob(ref['path'])).hexdigest()
            legacy['groups'][group]['monitoring'] = {'state': 'retired-authoritative'}
        self.replace(evidence.LEGACY, legacy)
        self.replace('release/compatibility.json', active)
        self.replace('docs/security-advisories.json', ledger)
        branches = ', '.join(sorted(row['branch'] for row in active['groups'].values()))
        self.files[workflow_path] = workflow.replace(b'[mc/1.21.11, mc/26.1-26.2, mc/26.3]',
                                                     ('[' + branches + ']').encode('ascii'))
        self.selection['audit_followups'] = reports

    def test_authoritative_handoff_preserves_other_pins_and_pending_requirements(self):
        initial = self.validate()
        self.handoff(['1.14-1.14.4'])
        with patch.object(gradle_audit, 'publisher_policy_active', return_value=False):
            self.assertEqual(self.validate(), [x for x in initial if x !=
                             '1.14-1.14.4: unresolved dependency advisory matches'])

    def test_final_monitor_handoff_checks_every_authoritative_followup(self):
        groups = sorted(self.read(evidence.LEGACY)['groups'])
        self.handoff(groups)
        self.assertEqual(len(groups), 10)
        pending = self.validate()
        self.assertEqual(sum(x.endswith(': unresolved dependency advisory matches') for x in pending), 3)
        del self.selection['audit_followups'][groups[-1]]
        with self.assertRaisesRegex(ValueError, 'authoritative dependency report'):
            self.validate()

    def test_unreviewed_disappearances_cannot_retire_a_monitor(self):
        self.handoff(['1.14-1.14.4'], reviewed=False)
        with self.assertRaisesRegex(ValueError, 'reviewed authoritative inventory'):
            self.validate()

    def test_reviewed_failing_handoff_keeps_the_dependency_blocker(self):
        group = '1.14-1.14.4'
        self.handoff([group])
        reference = self.selection['audit_followups'][group]['dependency_report']
        report = self.read(reference['path'])
        ledger_path = 'docs/security-advisories.json'
        ledger = self.read(ledger_path)
        row = deepcopy(ledger['records'][0])
        row.pop('resolution_review')
        row['disposition'] = 'Further investigation'
        advisory = {'id': 'fixture-id', 'details': 'fixture only', 'affected': [{}], 'modified': '2026-12-29'}
        row.update(key=dependency_audit.identity(group, row['purl'], advisory['id']),
                   advisory=advisory['id'], fingerprint=dependency_audit.advisory_fingerprint(advisory))
        ledger['records'].append(row)
        report['advisories'] = {advisory['id']: advisory}
        report['findings'] = {row['purl']: [advisory['id']]}
        self.replace(ledger_path, ledger)
        report.update(dependency_audit.compare(group, report['inventories'], report['findings'],
                      report['advisories'], ledger, self.read('release/compatibility.json')['groups'],
                      date(2026, 12, 29), report['source_sha']))
        self.replace_followup_report(reference, report)
        self.assertIn(group + ': unresolved dependency advisory matches', self.validate())
        row['review_status'] = 'awaiting investigation'
        self.replace(ledger_path, ledger)
        with self.assertRaisesRegex(ValueError, 'reviewed authoritative inventory'):
            self.validate()

    def test_monitor_handoff_requires_current_scope_and_complete_authoritative_audit(self):
        group = '1.14-1.14.4'
        self.handoff([group])
        workflow = '.github/workflows/dependency-audit.yml'
        active = 'release/compatibility.json'
        legacy = self.read(evidence.LEGACY)
        legacy['groups'][group]['candidate_head'] = 'a' * 40
        config = self.read(active)
        config['groups'][group]['minecraft'].pop()
        for path, raw, message in (
            (workflow, self.original_workflow, 'monitoring|authoritative'),
            (workflow, self.files[workflow].replace(b'schedule:', b'disabled:'), 'audit workflow'),
            (active, json.dumps(config).encode(), 'authoritative'),
            (evidence.LEGACY, json.dumps(legacy).encode(), 'monitoring pins'),
        ):
            with self.subTest(path=path), patch.dict(self.files, {path: raw}), self.assertRaisesRegex(ValueError, message):
                self.validate()
        followup = self.selection['audit_followups'][group]
        with patch.dict(followup, {'reviewed_ledger': {}}), self.assertRaisesRegex(ValueError, 'authoritative dependency'):
            self.validate()
        report = followup['dependency_report']
        self.replace_followup_report(report, dict(self.read(report['path']), status='incomplete'))
        with self.assertRaisesRegex(ValueError, 'authoritative dependency report'):
            self.validate()

    def test_unresolved_followup_leaves_both_blockers(self):
        original = self.validate()
        self.audit_followup('26.3', review_disappearances=False, gradle_matches=({'id': 'fixture'},))
        with patch.object(gradle_audit, 'publisher_policy_active', return_value=True):
            self.assertEqual(self.validate(), original)

    def test_dependency_followup_can_clear_before_the_gradle_review(self):
        self.audit_followup('26.3')
        with patch.object(gradle_audit, 'publisher_policy_active', return_value=False):
            pending = self.validate()
        self.assertNotIn('26.3: unresolved dependency advisory matches', pending)
        self.assertIn('26.3: Gradle tool advisory review', pending)

    def test_followup_accepts_date_only_ledger_renewal(self):
        self.audit_followup('26.3')
        expected = self.validate()
        self.assertNotIn('26.3: unresolved dependency advisory matches', expected)

        ledger_path = 'docs/security-advisories.json'
        ledger = self.read(ledger_path)
        ledger['reviewed_on'] = '2026-12-30'
        for record in ledger['records']:
            record.update(reviewed_on='2026-12-30', review_due='2027-01-29')

        with patch.object(evidence, 'datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime(2026, 12, 30, 12, tzinfo=timezone.utc)
            self.replace(ledger_path, ledger)
            self.assertEqual(self.validate(), expected)

            expired = deepcopy(ledger)
            expired['records'][0].update(reviewed_on='2026-12-01', review_due='2026-12-29')
            self.replace(ledger_path, expired)
            with self.assertRaisesRegex(ValueError, 'stale or invalid review dates'):
                self.validate()

            changed = deepcopy(ledger)
            record = changed['records'][0]
            record.pop('resolution_review')
            record.update(review_status='awaiting investigation', disposition='Further investigation')
            self.replace(ledger_path, changed)
            with self.assertRaisesRegex(ValueError, 'reviewed dependency audit outcome'):
                self.validate()

    def replace_followup_report(self, reference, report):
        path = reference['path']
        self.replace(path, report)
        reference['sha256'] = hashlib.sha256(self.blob(path)).hexdigest()

    def test_gradle_followup_cannot_relabel_another_auditors_result(self):
        for group, transition in [('1.14-1.14.4', True), ('26.3', False)]:
            self.files = self.original_files.copy()
            ref = self.audit_followup(group, transition=transition)['gradle_tool_report']
            report = self.read(ref['path'])
            report.pop('auditor_sha256', None)
            for change in [{}, {'auditor_sha256': 'f' * 64}]:
                with self.subTest(group=group, change=change), \
                        patch.object(gradle_audit, 'publisher_policy_active', return_value=True):
                    self.replace_followup_report(ref, dict(report, **change))
                    with self.assertRaisesRegex(ValueError, 'Gradle report auditor'):
                        self.validate()
            # Historical incomplete reports can only retain the open requirement.
            self.replace_followup_report(ref, dict(report, status='incomplete'))
            self.assertIn(group + ': Gradle tool advisory review', self.validate())
            self.replace_followup_report(ref, dict(report, status='incomplete', auditor_sha256='f' * 64))
            with self.assertRaisesRegex(ValueError, 'Gradle report auditor'):
                self.validate()

    def test_tool_followup_requires_the_executing_policy_source(self):
        for group, transition in [('1.14-1.14.4', True), ('26.3', False)]:
            self.files = self.original_files.copy()
            self.audit_followup(group, transition=transition)
            with self.subTest(group=group), \
                    patch.object(gradle_audit, 'publisher_policy_active', return_value=True), \
                    patch.object(gradle_audit, 'AUDITOR_SHA256', '0' * 64):
                with self.assertRaisesRegex(ValueError, 'executing Gradle auditor'):
                    self.validate()

    def test_followup_rejects_wrong_source_snapshot_report_and_gradle_version(self):
        followup = self.audit_followup('26.3')
        for field in ('source_commit', 'source_tree', 'source_ref', 'snapshot_sha256'):
            with self.subTest(field=field), patch.dict(followup, {field: 'other'}), \
                 self.assertRaisesRegex(ValueError, 'follow-up audit source'):
                self.validate()
        dependency = followup['dependency_report']
        original = self.read(dependency['path'])
        self.files[dependency['path']] += b' '
        with self.assertRaisesRegex(ValueError, 'dependency follow-up: SHA-256 mismatch'):
            self.validate()
        self.replace_followup_report(dependency, dict(original, source_sha='a' * 40))
        with self.assertRaisesRegex(ValueError, 'dependency follow-up: report source'):
            self.validate()
        self.replace_followup_report(dependency, dict(original, inventories={'gradle': original['inventories']['gradle']}))
        with self.assertRaisesRegex(ValueError, 'follow-up dependency inventory'):
            self.validate()
        self.replace_followup_report(dependency, dict(original, scanned_on='2026-12-27'))
        with self.assertRaisesRegex(ValueError, 'follow-up dependency audit date'):
            self.validate()
        self.replace_followup_report(dependency, original)
        gradle = followup['gradle_tool_report']
        self.replace_followup_report(gradle, dict(self.read(gradle['path']), gradle_version='9.9.3'))
        with self.assertRaisesRegex(ValueError, 'Gradle tool outcome or distribution differs'):
            self.validate()

    def test_clean_report_cannot_omit_known_findings_or_hide_pending_review(self):
        followup = self.audit_followup('26.3')
        dependency = followup['dependency_report']
        report = self.read(dependency['path'])
        ledger = self.read('docs/security-advisories.json')
        removed = ledger['records'].pop()['key']
        self.replace('docs/security-advisories.json', ledger)
        report['resolved'].remove(removed)
        self.replace_followup_report(dependency, report)
        with self.assertRaisesRegex(ValueError, 'omits historical dependency findings'):
            self.validate()
        dependency = self.audit_followup('26.3', review_disappearances=False)['dependency_report']
        report = self.read(dependency['path'])
        report.update(failing=False, resolved_needing_review=[])
        self.replace_followup_report(dependency, report)
        with self.assertRaisesRegex(ValueError, 'reviewed dependency audit outcome'):
            self.validate()

    def test_followup_cannot_hide_a_changed_historical_audit(self):
        self.audit_followup('26.3')
        path = self.selection['groups']['26.3']['security']['report']
        self.files[path] = self.blob(path) + b' '
        with self.assertRaisesRegex(ValueError, 'maintenance audit report or unresolved findings differ'):
            self.validate()

    def test_completion_still_requires_the_separate_263_entrypoint(self):
        # Keep the replayed predecessor intact and change only the live pointer.
        pointer = self.selection['entrypoint_fixtures']
        fixtures = self.read(pointer['record'])
        pointer['record'] = str(Path(pointer['record']).with_name('alternate-entrypoints.json'))
        del fixtures['additional_official']
        self.replace(pointer['record'], fixtures)
        with self.assertRaisesRegex(ValueError, 'both official target fixtures'):
            self.validate()

    def test_successful_build_jobs_cannot_promote_failed_or_wrong_event_attempt(self):
        hosted = self.read(self.directory + 'hosted.json')
        for change, message in (({'conclusion': 'failure'}, 'successful completed push'),
                                ({'event': 'pull_request'}, 'full integrated product push'),
                                ({'run_attempt': 2}, 'integrated job or archive differs')):
            with self.subTest(change=change), patch.dict(hosted['groups'][self.group], change):
                with self.assertRaisesRegex(ValueError, message):
                    self.validate_rehashed('hosted.json', hosted)
            self.files = self.original_files.copy()

    def test_unrelated_group_cannot_change_in_the_one_group_successor(self):
        hosted = self.read(self.directory + 'hosted.json')
        hosted['groups']['26.3']['checks']['windows-latest']['archive_and_jar_verified'] = False
        with self.assertRaisesRegex(ValueError, 'changed unchanged observations'):
            self.validate_rehashed('hosted.json', hosted)

    def test_incomplete_current_adjacent_control_set_is_rejected(self):
        cases = self.read(self.directory + 'negative.json')
        del cases['1.17-1.19.2 on 1.19.3']
        with self.assertRaisesRegex(ValueError, 'adjacent-version control coverage differs'):
            self.validate_rehashed('negative.json', cases)


class MapBackingTransitionTests(SelectionFixture, unittest.TestCase):
    directory = evidence.SURFACE_ARCHIVE
    audit_followup = MaintenanceCICompletionTests.audit_followup

    def setUp(self):
        # These three products did not change legacy pins. Keep the original
        # monitor state when replaying the selection without later follow-ups.
        self.files = {evidence.LEGACY: evidence.read_blob(self.directory + 'previous-legacy.json')}
        active = self.base + 'current-evidence.json'
        if self.read(active)['integrated_selection']['record'] == evidence.LEGACY_MAP_RECORD:
            # The later cohort stores this checkpoint before moving twelve products.
            prior = evidence.LEGACY_MAP_ARCHIVE + 'previous-'
            self.files.update({active: evidence.read_blob(prior + 'evidence.json'),
                               self.base + 'current-heads.json': evidence.read_blob(prior + 'heads.json'),
                               evidence.REGISTRY: evidence.read_blob(prior + 'registry.json')})
        self.selection = self.read(active)
        self.assertEqual(self.selection['integrated_selection']['record'], evidence.SURFACE_RECORD)
        self.selection.pop('audit_followups', None)
        self.heads = self.read(self.base + 'current-heads.json')['groups']
        self.versions = {g: row['minecraft'] for g, row in self.read(evidence.REGISTRY)['groups'].items()}

    def rebind(self, name, data):
        # Exercise semantic checks even when the outer hashes have been renewed.
        self.replace(self.directory + name, data)
        transition = self.read(evidence.SURFACE_RECORD)
        transition['files'][name] = hashlib.sha256(self.blob(self.directory + name)).hexdigest()
        self.replace(evidence.SURFACE_RECORD, transition)
        digest = hashlib.sha256(self.blob(evidence.SURFACE_RECORD)).hexdigest()
        with patch.object(evidence, 'SURFACE_DIGEST', digest), \
             patch.dict(self.selection['integrated_selection'], {'sha256': digest}):
            return self.validate()

    def test_later_product_checkpoint_keeps_the_original_selection_together(self):
        active = self.base + 'current-evidence.json'
        heads = self.base + 'current-heads.json'
        prior = evidence.LEGACY_MAP_ARCHIVE + 'previous-'
        archive = {prior + name + '.json': self.blob(path) for name, path in
                   (('evidence', active), ('heads', heads), ('registry', evidence.REGISTRY))}
        original = evidence.read_blob

        def successor(path):
            if path == active:
                return json.dumps({'integrated_selection': {'record': evidence.LEGACY_MAP_RECORD}}).encode('ascii')
            if path in archive:
                return archive[path]
            if path == prior + 'registry.json':
                raise FileNotFoundError(path)
            self.assertNotIn(path, (heads, evidence.REGISTRY))
            return original(path)

        with patch.object(evidence, 'read_blob', successor):
            checkpoint = MapBackingTransitionTests()
            checkpoint.setUp()
            self.assertEqual(checkpoint.heads, self.heads)
            self.assertEqual(checkpoint.selection, self.selection)
            self.assertIn('26.3: unresolved dependency advisory matches', checkpoint.validate())
            del archive[prior + 'registry.json']
            with self.assertRaises(FileNotFoundError):
                checkpoint.setUp()

    def test_later_monitoring_handoff_is_separate_from_the_product_checkpoint(self):
        group = '1.19.3'
        pending = group + ': unresolved dependency advisory matches'
        MaintenanceCICompletionTests.handoff(self, [group])
        self.assertNotIn(pending, self.validate())
        self.replace(self.base + 'current-evidence.json', self.selection)
        original = evidence.read_blob

        def successor(path):
            return self.files[path] if path in self.files else original(path)

        with patch.object(evidence, 'read_blob', successor):
            checkpoint = MapBackingTransitionTests()
            checkpoint.setUp()
            self.assertIn(pending, checkpoint.validate())

        del self.selection['audit_followups'][group]
        with self.assertRaisesRegex(ValueError, 'authoritative dependency report'):
            self.validate()

    def test_new_inventory_keeps_old_obligations_without_claiming_a_new_audit(self):
        pending = self.validate()
        audits = self.read(self.directory + 'audits.json')
        for group in evidence.SURFACE_PRS:
            report = self.read(self.selection['groups'][group]['security']['report'])
            self.assertEqual(report['status'], 'resolution-only')
            self.assertNotIn('matches', report)
            self.assertEqual(self.read(report['prior_report'])['source_sha'],
                             self.heads[group]['previous_selected_head'])
            self.assertNotIn('matches', audits[group])
            self.assertIn(group + ': unresolved dependency advisory matches', pending)
            self.assertIn(group + ': Gradle tool advisory review', pending)

    def test_new_inventory_requires_a_review_of_disappearances_for_this_source(self):
        blocked = '26.3: unresolved dependency advisory matches'
        self.audit_followup('26.3', review_disappearances=False)
        self.assertIn(blocked, self.validate())
        self.audit_followup('26.3')
        pending = self.validate()
        self.assertNotIn(blocked, pending)
        self.assertIn('1.21.11: unresolved dependency advisory matches', pending)

    def test_followup_must_bind_the_runtime_manifest(self):
        ref = self.audit_followup('26.3')['dependency_report']
        report = self.read(ref['path'])
        report['runtime_manifests']['26.3']['sha1'] = '0' * 40
        self.replace(ref['path'], report)
        ref['sha256'] = hashlib.sha256(self.blob(ref['path'])).hexdigest()
        with self.assertRaisesRegex(ValueError, 'runtime manifest changed'):
            self.validate()

    def test_resolution_cannot_point_at_another_groups_matching_log(self):
        path = self.selection['groups']['26.3']['security']['resolution_record']
        record = self.read(path)
        record['log'] = record['log'].replace('/26.3/', '/1.21.11/')
        self.replace(path, record)
        audits = self.read(self.directory + 'audits.json')
        audits['26.3']['resolution_sha256'] = hashlib.sha256(self.blob(path)).hexdigest()
        with self.assertRaisesRegex(ValueError, 'product resolution identity differs'):
            self.rebind('audits.json', audits)

    def test_graph_omission_cannot_shrink_the_baseline(self):
        path = self.selection['groups']['26.3']['security']['report']
        report = self.read(path)
        report['inventories']['gradle'].pop()
        self.replace(path, report)
        audits = self.read(self.directory + 'audits.json')
        audits['26.3']['inventory_sha256'] = hashlib.sha256(self.blob(path)).hexdigest()
        with self.assertRaisesRegex(ValueError, 'product graph or runtime coverage differs'):
            self.rebind('audits.json', audits)

    def test_nondefault_receipt_does_not_prove_indexing(self):
        data = self.read(self.directory + 'trusted-receipts.json')
        data['26.3']['receipt']['indexing_verified'] = True
        with self.assertRaisesRegex(ValueError, 'producer or acceptance binding differs'):
            self.rebind('trusted-receipts.json', data)

    def test_previous_snapshot_or_unrelated_receipt_is_rejected(self):
        old = self.read(self.directory + 'previous-evidence.json')
        security = self.selection['groups']['1.21.11']['security']
        security['snapshot'] = old['groups']['1.21.11']['security']['snapshot']
        with self.assertRaisesRegex(ValueError, 'unexpected inventory references'):
            self.validate()

    def test_failed_overall_attempt_does_not_qualify_after_product_update(self):
        hosted = self.read(self.directory + 'hosted.json')
        hosted['groups']['1.21.11']['conclusion'] = 'failure'
        with self.assertRaisesRegex(ValueError, 'successful completed push'):
            self.rebind('hosted.json', hosted)


if __name__ == '__main__':
    unittest.main()
