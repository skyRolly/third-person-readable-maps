import copy
import csv
from datetime import date
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import audit_dependencies as audit
from verify_observed_security_runs import NativeTransportReview as native
import verify_publisher_examples as publisher
import audit_candidate_dependencies as candidate_audit
from release import Invalid
from validate_current_evidence import original_audit

TODAY = date(2026, 11, 4)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.group = '26.1-26.2'
        self.groups = {self.group: {'branch': 'mc/' + self.group, 'minecraft': ['26.1', '26.2']}}
        self.purl = 'pkg:maven/example/library@1.0'
        self.advisory = {'id': 'GHSA-example', 'modified': '2026-11-04T00:00:00Z',
                         'details': 'Untrusted input must reach the decoder.',
                         'affected': [{'package': {'name': 'example:library', 'ecosystem': 'Maven'},
                                       'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '2.0'}]}]}],
                         'database_specific': {'severity': 'MODERATE'}}
        self.inventories = {'gradle': [self.purl], 'runtime/26.1': [self.purl], 'runtime/26.2': [self.purl]}
        record = {'key': audit.identity(self.group, self.purl, self.advisory['id']),
                  'group': self.group, 'purl': self.purl, 'advisory': self.advisory['id'],
                  'fingerprint': audit.advisory_fingerprint(self.advisory), 'scopes': sorted(self.inventories),
                  'disposition': 'Upstream-dependent', 'review_status': 'reviewed',
                  'reviewed_on': TODAY.isoformat(), 'review_due': '2027-02-02',
                  'rationale': 'Requires upstream game update; mod does not package the decoder.',
                  'follow_up': 'Verify upstream runtime limits.', 'owner': 'maintainer', 'recheck_when': 'before release'}
        self.ledger = {'schema': 1, 'reviewed_on': TODAY.isoformat(),
                       'inventories': {self.group: {s: ['pkg:maven/example/library'] for s in self.inventories}},
                       'records': [record]}
        self.findings = {self.purl: ['GHSA-example']}
        self.advisories = {'GHSA-example': self.advisory}

    def compare(self, source=None):
        return audit.compare(self.group, self.inventories, self.findings, self.advisories,
                             self.ledger, self.groups, TODAY, source_sha=source)

    def applicability(self, inventories=None):
        return dict(source_sha='a' * 40, inventory_sha256=audit.inventory_fingerprint(inventories or self.inventories),
                    reviewed_by='maintainer', evidence_reference='fixture applicability evidence')

    def test_nonapplicability_requires_the_reviewed_source_and_inventory(self):
        row = self.ledger['records'][0]
        row['disposition'] = 'Not applicable'
        source = 'a' * 40
        self.assertTrue(self.compare(source)['failing'])
        row['applicability_review'] = self.applicability()
        self.assertFalse(self.compare(source)['failing'])
        for other in (None, 'b' * 40):
            with self.subTest(source=other):
                self.assertTrue(self.compare(other)['failing'])
        self.inventories['gradle'].append('pkg:maven/other/library@1.0')
        self.assertTrue(self.compare(source)['failing'])
        row['applicability_review'] = self.applicability()
        self.assertFalse(self.compare(source)['failing'])
        self.advisory['details'] = 'Updated applicability'
        self.assertTrue(self.compare(source)['failing'])

    def test_nonapplicability_rejects_incomplete_or_conflicting_reviews(self):
        row = self.ledger['records'][0]
        row.update(disposition='Not applicable', applicability_review=self.applicability())
        for field, value in (('source_sha', '0' * 40), ('inventory_sha256', '0' * 64),
                             ('reviewed_by', ''), ('evidence_reference', ' '), ('extra', 'other')):
            with self.subTest(field=field), patch.dict(row['applicability_review'], {field: value}):
                with self.assertRaisesRegex(Invalid, 'invalid applicability review'):
                    self.compare('a' * 40)
        row['disposition'] = 'Further investigation'
        with self.assertRaisesRegex(Invalid, 'invalid applicability review'):
            self.compare('a' * 40)

    def bind_upstream_review(self):
        review = {'source_sha': 'a' * 40, 'inventory_sha256': audit.inventory_fingerprint(self.inventories),
                  'reviewed_by': 'maintainer', 'evidence_reference': 'upstream review'}
        section = self.advisory['affected'][0]
        section['package']['purl'] = 'pkg:maven/example/library'
        section['versions'] = ['1.0']
        section['ranges'][0]['events'][-1] = {'fixed': '1.1'}
        row = self.ledger['records'][0]
        row['fingerprint'] = audit.advisory_fingerprint(self.advisory)
        row['upstream_review'] = review
        row['ownership_review'] = dict(review, vendor_example={
            'package': 'example/library', 'fixed': '1.1', 'adopted': '1.2', 'other_game': '26.3',
            'other_launcher_sha1': '1' * 40, 'other_report_sha256': '2' * 64,
            'other_library_sha1': '3' * 40, 'other_library_sha256': '4' * 64,
            'original_library_sha256': '5' * 64})
        return review

    def test_source_binding_cannot_replace_a_compatible_vendor_example(self):
        self.bind_upstream_review()
        row = self.ledger['records'][0]
        owner = row['ownership_review']
        for change in ('absent', 'major', 'android', 'different package', 'missing event'):
            with self.subTest(change=change):
                row['ownership_review'] = copy.deepcopy(owner)
                example = row['ownership_review']['vendor_example']
                if change == 'absent':
                    del row['ownership_review']['vendor_example']
                elif change == 'major':
                    example['adopted'] = '2.0'
                elif change == 'android':
                    example['fixed'] = '1.1-android'
                elif change == 'different package':
                    example['package'] = 'example/other'
                else:
                    example['fixed'] = '1.0.1'
                result = self.compare('a' * 40)
                self.assertTrue(result['failing'])
                self.assertEqual(len(result['matches']), 1)
                self.assertEqual(result['matches'][0]['state'], 'known')
                self.assertTrue(result['matches'][0]['failing'])

    def test_existing_reviewed_deferred_match_stays_visible(self):
        self.bind_upstream_review()
        result = self.compare('a' * 40)
        self.assertEqual(result['matches'][0]['state'], 'known')
        self.assertEqual(result['matches'][0]['disposition'], 'Upstream-dependent')
        self.assertFalse(result['failing'])
        self.assertEqual(len(result['matches']), 1)

    def test_deferred_match_needs_exact_source_and_complete_inventory(self):
        with self.subTest(missing='review'):
            self.assertTrue(self.compare('a' * 40)['failing'])
        self.bind_upstream_review()
        for source in (None, 'b' * 40):
            with self.subTest(source=source):
                self.assertTrue(self.compare(source)['failing'])
        self.inventories['gradle'].append('pkg:maven/example/another@1')
        changed = self.compare('a' * 40)
        self.assertTrue(changed['failing'])
        self.assertTrue(changed['matches'][0]['failing'])
        self.assertEqual(changed['matches'][0]['state'], 'known')

    def test_upstream_review_cannot_be_incomplete_or_override_severity(self):
        review = self.bind_upstream_review()
        for key, value in (('reviewed_by', ' '), ('evidence_reference', ''), ('source_sha', '0' * 40),
                           ('inventory_sha256', 'bad'), ('unexpected', 0)):
            with self.subTest(key=key), patch.dict(review, {key: value}), self.assertRaises(Invalid):
                self.compare('a' * 40)
        record = self.ledger['records'][0]
        for severity in ('LOW', 'MODERATE', 'HIGH', 'CRITICAL', 'UNKNOWN'):
            with self.subTest(severity=severity):
                self.advisory['database_specific']['severity'] = severity
                record['fingerprint'] = audit.advisory_fingerprint(self.advisory)
                self.assertEqual(self.compare('a' * 40)['failing'], severity not in ('LOW', 'MODERATE'))

    def test_known_unresolved_or_high_severity_still_fails(self):
        self.ledger['records'][0]['disposition'] = 'Further investigation'
        self.assertTrue(self.compare()['failing'])
        self.ledger['records'][0]['disposition'] = 'Upstream-dependent'
        self.advisory['database_specific']['severity'] = 'HIGH'
        self.ledger['records'][0]['fingerprint'] = audit.advisory_fingerprint(self.advisory)
        self.assertTrue(self.compare()['failing'])

    def test_new_advisory_on_previously_reviewed_package_fails(self):
        self.advisories['GHSA-new'] = {**self.advisory, 'id': 'GHSA-new'}
        self.findings[self.purl].append('GHSA-new')
        result = self.compare()
        self.assertTrue(result['failing'])
        self.assertEqual([m['state'] for m in result['matches']], ['known', 'new'])

    def test_newly_affected_version_is_not_covered_by_old_review(self):
        new = self.purl.replace('@1.0', '@1.1')
        self.inventories = {s: [new] for s in self.inventories}
        self.findings = {new: ['GHSA-example']}
        result = self.compare()
        self.assertEqual(result['matches'][0]['state'], 'new')
        self.assertTrue(result['failing'])
        self.assertEqual(result['resolved'], [])
        self.assertEqual(result['resolved_needing_review'], [self.ledger['records'][0]['key']])

    def test_new_affected_compatibility_group_has_no_implicit_review(self):
        new_group = '26.3'
        self.groups[new_group] = {'branch': 'mc/26.3', 'minecraft': ['26.3']}
        self.ledger['inventories'][new_group] = {'gradle': ['pkg:maven/example/library'],
                                                     'runtime/26.3': ['pkg:maven/example/library']}
        result = audit.compare(new_group, {'gradle': [self.purl], 'runtime/26.3': [self.purl]},
                               self.findings, self.advisories, self.ledger, self.groups, TODAY)
        self.assertTrue(result['failing'])
        self.assertEqual(result['matches'][0]['state'], 'new')

    def test_changed_runtime_scope_requires_new_review(self):
        self.ledger['records'][0]['scopes'].remove('runtime/26.2')
        self.assertEqual(self.compare()['matches'][0]['state'], 'changed')
        self.assertTrue(self.compare()['failing'])

    def test_affected_range_or_severity_increase_requires_review(self):
        for key, value in [('affected', [{'package': {'name': 'example:library'}, 'versions': ['1.0', '1.1']}]),
                           ('severity', [{'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}])]:
            with self.subTest(key=key):
                original = copy.deepcopy(self.advisory)
                self.advisory[key] = value
                self.assertEqual(self.compare()['matches'][0]['state'], 'changed')
                self.assertTrue(self.compare()['failing'])
                self.advisory.clear(); self.advisory.update(original)

    def test_disappeared_finding_requires_review_and_is_not_deleted(self):
        self.findings = {}
        result = self.compare()
        self.assertTrue(result['failing'])
        self.assertEqual(result['resolved'], [])
        self.assertEqual(result['resolved_needing_review'], [self.ledger['records'][0]['key']])
        self.assertEqual(len(self.ledger['records']), 1)

    def test_resolution_review_binds_source_and_complete_inventory(self):
        self.findings = {}
        record = self.ledger['records'][0]
        record['disposition'] = 'Fixed'
        record['resolution_review'] = {'source_sha': 'a' * 40,
            'inventory_sha256': audit.inventory_fingerprint(self.inventories),
            'reviewed_by': 'independent-reviewer', 'evidence_reference': 'reviewed report'}
        def compare(sha):
            return audit.compare(self.group, self.inventories, self.findings, self.advisories,
                                 self.ledger, self.groups, TODAY, source_sha=sha)
        reviewed = compare('a' * 40)
        self.assertFalse(reviewed['failing'])
        self.assertEqual(reviewed['resolved'], [record['key']])
        self.assertEqual(reviewed['resolved_needing_review'], [])
        self.assertTrue(compare('b' * 40)['failing'])
        self.inventories['gradle'].append('pkg:maven/example/another@1.0')
        self.assertTrue(compare('a' * 40)['failing'])
        record['resolution_review']['reviewed_by'] = ''
        with self.assertRaises(Invalid): compare('a' * 40)

    def test_missing_or_incomplete_advisory_data_fails(self):
        for value in [None, {}, {'id': 'GHSA-example', 'modified': '2026-11-04'}]:
            with self.subTest(value=value), self.assertRaises((Invalid, KeyError)):
                self.advisories['GHSA-example'] = value
                self.compare()

    def test_incomplete_inventory_cannot_report_findings_resolved(self):
        self.findings = {}
        for inventory in [{}, {'gradle': []}, {'gradle': ['pkg:maven/another/library@1']}]:
            with self.subTest(inventory=inventory), self.assertRaises(Invalid):
                audit.compare(self.group, inventory, {}, {}, self.ledger, self.groups, TODAY)
        self.ledger['inventories'][self.group]['gradle'].append('pkg:maven/missing/package')
        with self.assertRaises(Invalid): self.compare()

    def test_malformed_stale_and_duplicate_baselines_fail(self):
        for edit in [lambda v: v.update(schema=999),
                     lambda v: v['records'][0].update(review_due='2026-11-03'),
                     lambda v: v['records'][0].update(review_due='2028-01-01'),
                     lambda v: v['records'][0].update(fingerprint=''),
                     lambda v: v['records'][0].update(disposition='ignored'),
                     lambda v: v['records'][0].update(disposition='Risk accepted'),
                     lambda v: v['records'].append(copy.deepcopy(v['records'][0]))]:
            value = copy.deepcopy(self.ledger); edit(value)
            with self.assertRaises(Invalid): audit.load_ledger(value, self.groups, TODAY)

    def test_api_failure_and_missing_data_write_incomplete_report(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            argv = ['audit_dependencies.py', '--snapshot', 'x', '--branch', 'mc/26.1-26.2',
                    '--source-sha', 'a' * 40, '--output', str(output)]
            with HTTPError('https://api.osv.dev', 503, 'unavailable', {}, None) as error, \
                 patch.object(sys, 'argv', argv), patch.object(audit, 'read_json', return_value={'groups': self.groups}), \
                 patch.object(audit, 'audit', side_effect=error), \
                 patch('sys.stderr', new_callable=io.StringIO):
                self.assertEqual(audit.main(), 2)
            self.assertEqual(json.loads(output.read_text())['status'], 'incomplete')

    def test_netty_all_inventory_is_independent_of_gradle_and_mapping_scopes(self):
        selection = audit.read_json(audit.ROOT / 'docs/version-consistency-1.0.0/current-evidence.json')
        affected = {}
        total = set()
        for group, pin in selection['audit_followups'].items():
            report = audit.read_json(audit.ROOT / pin['dependency_report']['path'])
            inventories = report['inventories']
            digest = audit.inventory_fingerprint(inventories)
            total.update(report['runtime_manifests'])
            for scope, packages in audit.embedded_netty(inventories).items():
                prefix, version, original = scope.split('/', 2)
                self.assertEqual(prefix, 'netty-all')
                self.assertIn('pkg:maven/io.netty/netty-all@' + version, inventories[original])
                self.assertEqual(packages, sorted(set(packages)))
                self.assertEqual(len(packages), 25 if version == '4.1.25.Final' else 26)
                self.assertIn('pkg:maven/io.netty/netty-handler@' + version, packages)
                self.assertNotIn('pkg:maven/io.netty/netty-tcnative@2.0.8.Final', packages)
                if original.startswith('runtime/'):
                    affected.setdefault(group, set()).add(original.split('/')[1])
            self.assertEqual(audit.inventory_fingerprint(inventories), digest)
        self.assertEqual(set(affected), {'1.14-1.14.4', '1.15-1.16.5', '1.17-1.19.2'})
        self.assertEqual(affected['1.17-1.19.2'], {'1.17', '1.17.1', '1.18', '1.18.1', '1.18.2'})
        self.assertEqual((len(set.union(*affected.values())), len(total)), (19, 48))

    def test_netty_all_requires_a_recognized_launcher_archive(self):
        version = '4.1.25.Final'
        spec = dict(id='1.14', type='release', url='https://piston-meta.mojang.com/game', sha1='a' * 40)
        path = 'io/netty/netty-all/' + version + '/netty-all-' + version + '.jar'
        jar = dict(sha1='d0626cd3108294d1d58c05859add27b4ef21f83b', size=3823147, path=path,
                   url='https://libraries.minecraft.net/' + path)

        def scan(artifact):
            library = dict(name='io.netty:netty-all:' + version, downloads={'artifact': artifact})
            with patch.object(audit, 'get_json', side_effect=[{'versions': [spec]}, dict(id='1.14', libraries=[library])]):
                return audit.runtime_inventories(['1.14'])[0]

        self.assertEqual(scan(jar), {'runtime/1.14': ['pkg:maven/io.netty/netty-all@' + version]})
        for change in ({'sha1': 'b' * 40}, {'size': 1}, {'path': 'elsewhere'}, {'url': 'https://example.org/'}):
            with self.subTest(change=change), self.assertRaisesRegex(Invalid, 'netty-all'):
                scan(dict(jar, **change))
        with self.assertRaisesRegex(Invalid, 'netty-all'):
            audit.embedded_netty({'gradle': ['pkg:maven/io.netty/netty-all@4.1.99.Final']})

    def test_embedded_module_reviews_are_specific_to_package_parent_and_origin(self):
        version = '4.1.68.Final'
        parent = 'pkg:maven/io.netty/netty-all'
        module = 'pkg:maven/io.netty/netty-resolver-dns-native-macos@' + version
        original = 'runtime/26.1'
        self.inventories[original].append(parent + '@' + version)
        self.ledger['inventories'][self.group][original].append(parent)
        scope = 'netty-all/' + version + '/' + original
        record = self.ledger['records'][0]
        record.update(purl=module, key=audit.identity(self.group, module, record['advisory']),
                      scopes=[scope], disposition='Not applicable', applicability_review=self.applicability())

        def compare(include=True):
            return audit.compare(self.group, self.inventories, {module: [self.advisory['id']]}, self.advisories,
                                 self.ledger, self.groups, TODAY, 'a' * 40, include_netty=include)

        with self.assertRaisesRegex(Invalid, 'unqueried'):
            compare(False)
        self.assertFalse(compare()['failing'])
        for invalid in (scope.replace('68', '25'), scope.replace('26.1', '26.2'), 'netty-all/4.1.68.Final',
                        scope.replace('68', '69'), scope + '/extra'):
            record['scopes'] = [invalid]
            with self.subTest(scope=invalid), self.assertRaisesRegex(Invalid, 'invalid reviewed scopes'):
                compare()
        record['scopes'] = [scope]
        self.inventories['gradle'].append(module)
        match, = compare()['matches']
        self.assertEqual((match['state'], match['scopes'], match['failing']), ('changed', ['gradle', scope], True))
        record['scopes'] = ['gradle', scope]
        self.assertTrue(compare()['failing'])
        record['applicability_review'] = self.applicability()
        self.assertFalse(compare()['failing'])
        del record['applicability_review']
        record.update(disposition='Upstream-dependent', upstream_review={
            'source_sha': 'a' * 40, 'inventory_sha256': audit.inventory_fingerprint(self.inventories),
            'reviewed_by': 'fixture', 'evidence_reference': 'fixture'})
        with patch.object(audit, 'supports_warning', return_value=True) as direct:
            result = audit.compare(self.group, self.inventories, {module: [self.advisory['id']]},
                                   self.advisories, self.ledger, self.groups, TODAY, 'a' * 40, include_netty=True)
        self.assertTrue(result['failing'])
        direct.assert_not_called()
        self.ledger['records'].clear()
        self.assertTrue(compare()['failing'])

    def mapping_audit(self, packages, findings, records=()):
        prefix = 'pkg:maven/net.fabricmc/intermediary@'
        self.group = '1.14-1.14.4'
        self.groups = {self.group: {'branch': 'mc/' + self.group, 'minecraft': ['1.14', '1.14.1', '1.14.4'],
                                    'namespace': 'intermediary', 'target': '1.14.4'}}
        library = 'pkg:maven/example/library@1.0'
        runtime = {'runtime/' + v: [library] for v in self.groups[self.group]['minecraft']}
        snapshot = {'sha': 'a' * 40, 'ref': 'refs/heads/mc/' + self.group,
                    'manifests': {'one': {'resolved': {p: {'package_url': p} for p in packages}}}}
        names = {name: ['pkg:maven/example/library'] for name in runtime}
        names['gradle'] = ['pkg:maven/net.fabricmc/intermediary']
        ledger = dict(self.ledger, records=list(records), inventories={self.group: names})
        with patch.object(audit, 'runtime_inventories', return_value=(runtime, {})), \
             patch.object(audit.snapshot_scan, 'query', return_value=findings) as query, \
             patch.object(audit, 'get_json', return_value=self.advisory), \
             patch.object(audit, 'date', wraps=date) as clock:
            clock.today.return_value = TODAY
            report = audit.audit(snapshot, 'mc/' + self.group, 'a' * 40, ledger, self.groups)
        query.assert_called_once_with(sorted({library, prefix + '1.14', prefix + '1.14.1', prefix + '1.14.4'}))
        self.assertEqual(report['inventories']['gradle'], sorted(packages))
        return report

    def test_scan_extra_mappings_once_without_inventing_gradle_entries(self):
        prefix = 'pkg:maven/net.fabricmc/intermediary@'
        report = self.mapping_audit([prefix + '1.14.4', prefix + '1.14'], {})
        self.assertFalse(report['failing'])
        self.assertEqual(report['additional_intermediary'], {'intermediary/1.14.1': [prefix + '1.14.1']})
        self.assertEqual(report['inventory_sha256'], audit.inventory_fingerprint(report['inventories']))

    def test_supplement_only_match_fails_without_a_prior_ledger_entry(self):
        prefix = 'pkg:maven/net.fabricmc/intermediary@'
        report = self.mapping_audit([prefix + '1.14.4'], {prefix + '1.14': ['GHSA-example']})
        self.assertTrue(report['failing'])
        match, = report['matches']
        self.assertEqual((match['state'], match['scopes'], match['failing']), ('new', ['intermediary/1.14'], True))

    def mapping_record(self, version='1.14'):
        group = '1.14-1.14.4'
        purl = 'pkg:maven/net.fabricmc/intermediary@' + version
        self.advisory['affected'][0]['package']['name'] = 'net.fabricmc:intermediary'
        inventories = {'runtime/' + v: [self.purl] for v in ('1.14', '1.14.1', '1.14.4')}
        inventories['gradle'] = ['pkg:maven/net.fabricmc/intermediary@1.14.4']
        return dict(self.ledger['records'][0], group=group, purl=purl,
                    fingerprint=audit.advisory_fingerprint(self.advisory),
                    key=audit.identity(group, purl, self.advisory['id']),
                    scopes=['intermediary/' + version], disposition='Not applicable',
                    applicability_review=self.applicability(inventories))

    def test_only_an_explicit_matching_mapping_review_can_clear_the_finding(self):
        target = 'pkg:maven/net.fabricmc/intermediary@1.14.4'
        record = self.mapping_record()
        purl = record['purl']
        findings = {purl: [record['advisory']]}
        report = self.mapping_audit([target], findings, [record])
        match, = report['matches']
        self.assertEqual((match['state'], match['scopes'], match['failing']), ('known', ['intermediary/1.14'], False))
        self.assertFalse(report['failing'])
        self.assertNotIn('intermediary/1.14', report['inventories'])
        self.assertEqual(report['inventory_sha256'], audit.inventory_fingerprint(report['inventories']))
        for change in ({'review_status': 'awaiting investigation'}, {'fingerprint': '0' * 64}, {'scopes': ['gradle']}):
            with self.subTest(change=change):
                edited = dict(record, **change)
                if 'review_status' in change:
                    del edited['applicability_review']
                result = self.mapping_audit([target], findings, [edited])
                self.assertTrue(result['failing'])
        moved = self.mapping_audit([target, purl], findings, [record])
        self.assertEqual(moved['matches'][0]['state'], 'changed')
        self.assertTrue(moved['failing'])

    def test_an_older_scan_cannot_resolve_an_unqueried_mapping(self):
        target = 'pkg:maven/net.fabricmc/intermediary@1.14.4'
        record = self.mapping_record()
        initial = self.mapping_audit([target], {})
        del record['applicability_review']
        record.update(disposition='Resolved upstream', resolution_review={
            'source_sha': 'a' * 40, 'inventory_sha256': initial['inventory_sha256'],
            'reviewed_by': 'fixture', 'evidence_reference': 'fixture'})
        inventories = initial['inventories']
        names = {scope: [audit.package_name(p) for p in packages] for scope, packages in inventories.items()}
        ledger = dict(self.ledger, records=[record], inventories={self.group: names})
        partial = audit.compare(self.group, inventories, {}, {}, ledger, self.groups, TODAY, 'a' * 40)
        self.assertEqual(partial['resolved_needing_review'], [record['key']])
        self.assertTrue(partial['failing'])
        with self.assertRaisesRegex(Invalid, 'retained audit must still have a covered failure'):
            audit.compare(self.group, inventories, {}, {}, ledger, self.groups, TODAY, 'a' * 40,
                          replay_failure=True)
        covered = dict(inventories, gradle=[target, record['purl']])
        replay = audit.compare(self.group, covered, {}, {}, ledger, self.groups, TODAY, 'a' * 40,
                               replay_failure=True)
        self.assertEqual(replay['resolved_needing_review'], [record['key']])
        expanded = self.mapping_audit([target], {}, [record])
        self.assertEqual(expanded['resolved'], [record['key']])
        self.assertFalse(expanded['failing'])

    def test_mapping_review_cannot_alias_another_scope_or_coordinate(self):
        group = '1.14-1.14.4'
        spec = {'minecraft': ['1.14', '1.14.1', '1.14.4'], 'target': '1.14.4', 'namespace': 'intermediary'}
        names = {'runtime/' + v: ['pkg:maven/example/library'] for v in spec['minecraft']}
        names['gradle'] = ['pkg:maven/net.fabricmc/intermediary']
        record = self.mapping_record()
        other = 'pkg:maven/another/intermediary@1.14'
        for entry, config in (
                (self.mapping_record('1.15'), spec),
                (self.mapping_record('1.14.4'), spec),
                (dict(record, scopes=['intermediary/1.14.1']), spec),
                (dict(record, scopes=['intermediary/1.14', 'gradle']), spec),
                (dict(record, scopes=['intermediary/1.14'] * 2), spec),
                (dict(record, purl=other, key=audit.identity(group, other, record['advisory'])), spec),
                (record, dict(spec, namespace='official')),
                (record, dict(spec, target='1.15'))):
            with self.subTest(entry=entry, config=config), self.assertRaisesRegex(Invalid, 'invalid reviewed scopes'):
                audit.load_ledger(dict(self.ledger, records=[entry], inventories={group: names}), {group: config}, TODAY)
        names['intermediary/1.14'] = names['gradle']
        with self.assertRaisesRegex(Invalid, 'ledger inventory scopes differ'):
            audit.load_ledger(dict(self.ledger, records=[record], inventories={group: names}), {group: spec}, TODAY)

    def test_another_mapping_cannot_replace_the_target(self):
        prefix = 'pkg:maven/net.fabricmc/intermediary@'
        with self.assertRaisesRegex(Invalid, 'target mapping'):
            self.mapping_audit([prefix + '1.14'], {})

    def test_mapping_scopes_cover_every_supported_game_using_its_namespace(self):
        groups = audit.read_json(audit.ROOT / 'release/compatibility.json')['groups']
        active = audit.read_json(audit.ROOT / 'docs/version-consistency-1.0.0/current-evidence.json')
        prefix = 'pkg:maven/net.fabricmc/intermediary@'
        for group, spec in groups.items():
            with self.subTest(group=group):
                path = active['audit_followups'][group]['dependency_report']['path']
                inventories = audit.read_json(audit.ROOT / path)['inventories']
                actual = audit.additional_intermediary(spec, inventories)
                original = {p for p in inventories['gradle'] if p.startswith(prefix)}
                if spec['namespace'] == 'official':
                    self.assertEqual(actual, {})
                else:
                    self.assertIn(prefix + spec['target'], original)
                    self.assertEqual(actual, {'intermediary/' + v: [prefix + v]
                                              for v in spec['minecraft'] if prefix + v not in original})

    def test_runtime_metadata_hash_and_identity_checks(self):
        with patch.object(audit, 'urlopen', return_value=io.BytesIO(b'{"id":"26.1"}')):
            with self.assertRaises(Invalid): audit.get_json('https://example.test', '0' * 40)
        with patch.object(audit, 'get_json', return_value={'versions': []}):
            with self.assertRaises(Invalid): audit.runtime_inventories(['26.1'])

    def test_report_bytes_ignore_remote_object_order_but_preserve_arrays_and_failures(self):
        self.advisory['database_specific'].update(github_reviewed=True, cwe_ids=['CWE-2', 'CWE-1'])
        report = dict(self.compare(), status='complete', advisories=self.advisories)
        other = copy.deepcopy(report)
        other['advisories']['GHSA-example']['database_specific'] = dict(
            reversed(list(self.advisory['database_specific'].items())))
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            argv = ['audit_dependencies.py', '--snapshot', 'x', '--branch', 'mc/26.1-26.2',
                    '--source-sha', 'a' * 40, '--output', str(output)]
            with patch.object(sys, 'argv', argv), patch.object(audit, 'read_json', return_value={'groups': self.groups}), \
                 patch.object(audit, 'audit', side_effect=[report, other]), patch('sys.stdout', new_callable=io.StringIO):
                self.assertEqual(audit.main(), 1)
                first = output.read_bytes()
                self.assertEqual(audit.main(), 1)
                self.assertEqual(first, output.read_bytes())
            self.assertNotIn(b'\r', first)
            self.assertEqual(json.loads(first), report)

    def test_ambiguous_osv_results_cannot_erase_a_match(self):
        for payload in (b'{"results":[{"vulns":[{"id":"GHSA-one"}]}],"results":[{}]}',
                        b'{"results":[{"vulns":[{"id":"GHSA-one"}],"vulns":[]}]}',
                        b'{"error":{"code":503},"results":[{}]}'):
            with self.subTest(payload=payload), patch.object(audit.snapshot_scan, 'urlopen',
                                                          return_value=io.BytesIO(payload)):
                with self.assertRaises(Invalid):
                    audit.snapshot_scan.query([self.purl])

    def test_ambiguous_or_nonfinite_advisory_cannot_change_a_decision(self):
        for payload in (b'{"database_specific":{"severity":"HIGH","severity":"LOW"}}',
                        b'{"score":NaN}', b'{"score":1e400}'):
            with self.subTest(payload=payload), patch.object(audit, 'urlopen', return_value=io.BytesIO(payload)):
                with self.assertRaises(Invalid):
                    audit.get_json('https://example.test')

    def test_osv_error_object_does_not_mean_clean_scan(self):
        with patch.object(audit.snapshot_scan, 'urlopen', return_value=io.BytesIO(
                b'{"results":[{"error":{"code":503,"message":"unavailable"}}]}')):
            with self.assertRaises(Invalid): audit.snapshot_scan.query([self.purl])

    def test_stale_inventory_baseline_is_rejected_without_findings(self):
        self.ledger['records'] = []
        self.ledger['reviewed_on'] = '2026-01-01'
        with self.assertRaises(Invalid): audit.load_ledger(self.ledger, self.groups, TODAY)

    def test_candidate_scans_keep_every_match_unreviewed_and_source_bound(self):
        root = Path(__file__).resolve().parents[1]
        reports = sorted((root / 'docs/dependency-evidence').glob('legacy-candidate*osv-2026-11-05.json'))
        self.assertTrue(reports)
        evidence = audit.read_json(root / 'docs/legacy-candidate-evidence.json')
        candidates = evidence['groups']
        baseline = candidate_audit.load_baseline(audit.read_json(candidate_audit.BASELINE), evidence,
                                                 today=date(2026, 11, 5),
                                                 maintenance=audit.read_json(candidate_audit.MAINTENANCE),
                                                 authoritative=audit.read_json(candidate_audit.AUTHORITATIVE),
                                                 ledger=audit.read_json(candidate_audit.LEDGER),
                                                 audit_workflow=candidate_audit.MAINTENANCE_WORKFLOW.read_text())
        seen = set()
        for path in reports:
            report = audit.read_json(path)
            self.assertEqual(report['status'], 'complete-unreviewed-candidate-scan')
            self.assertFalse(report['risk_acceptance'])
            for group, entry in report['groups'].items():
                self.assertNotIn(group, seen)
                seen.add(group)
                self.assertEqual(entry['ref'], 'refs/pull/' + candidates[group]['pull_request'].rsplit('/', 1)[-1] + '/merge')
                self.assertRegex(entry['source_sha'], r'^[a-f0-9]{40}$')
                self.assertEqual(entry['source_sha'], baseline[group]['source_sha'])
                self.assertIn('gradle', entry['inventories'])
                self.assertEqual(set(entry['runtime_manifests']),
                                 {s.removeprefix('runtime/') for s in entry['inventories'] if s.startswith('runtime/')})
                queried = set().union(*map(set, entry['inventories'].values()))
                expected = {(purl, identifier) for purl, ids in report['findings'].items()
                            if purl in queried for identifier in ids}
                self.assertEqual(expected, {(m['purl'], m['advisory']) for m in entry['matches']})
                for match in entry['matches']:
                    self.assertEqual(match['key'], audit.identity(group, match['purl'], match['advisory']))
                    self.assertEqual(match['fingerprint'], audit.advisory_fingerprint(report['advisories'][match['advisory']]))
                    self.assertEqual(match['scopes'], sorted(k for k, v in entry['inventories'].items() if match['purl'] in v))
                    self.assertTrue(match['failing'])
                    self.assertEqual(match['review_status'], 'awaiting investigation')
                    self.assertEqual(match['disposition'], 'Further investigation')
        self.assertEqual(seen, set(candidates))

    def test_checked_in_ledger_covers_configured_inventories(self):
        root = Path(__file__).resolve().parents[1]
        groups = audit.read_json(root / 'release/compatibility.json')['groups']
        ledger = audit.read_json(root / 'docs/security-advisories.json')
        index = audit.load_ledger(ledger, groups)
        selected = audit.read_json(root / 'docs/version-consistency-1.0.0/current-evidence.json')['groups']
        for group in groups:
            report = audit.read_json(root / selected[group]['security']['report'])
            self.assertEqual(report['source_sha'], selected[group]['source_commit'])
            self.assertEqual(report['branch'], groups[group]['branch'])
            for scope, names in ledger['inventories'][group].items():
                self.assertEqual(set(names), {audit.package_name(p) for p in report['inventories'][scope]})
            # A fresh graph does not supply new advisory findings. Retain every
            # earlier ledger obligation while checking its current package scope.
            earlier = (audit.read_json(root / report['prior_report'])
                       if report.get('status') == 'resolution-only' else report)
            if earlier.get('status') == 'resolution-only':
                # The second inventory still owes the audit from before both updates.
                earlier = original_audit(group, earlier, lambda path: audit.read_json(root / path))
            self.assertTrue(earlier['matches'])
            for match in earlier['matches']:
                self.assertIn(match['key'], index)
                self.assertEqual(sorted(k for k, packages in report['inventories'].items()
                                        if match['purl'] in packages), match['scopes'])
                record = index[match['key']]
                self.assertEqual(record['scopes'], match['scopes'])
                self.assertEqual(record['fingerprint'],
                                 audit.advisory_fingerprint(ledger['advisories'][match['advisory']]))
                self.assertNotEqual(record['disposition'], 'Risk accepted')

    def test_distribution_sources_retain_report_members(self):
        root = Path(__file__).resolve().parents[1]
        folder = root / 'docs/version-consistency-1.0.0/current-validation/dependency-review-2026-12-31'
        reports = audit.read_json(folder / 'sources.json')['reports']
        self.assertEqual(len(reports), 13)
        members = {53027599470: ('complete', 'dependency-audit.json'),
                   53027638643: ('complete-unreviewed-candidate-scan', 'candidate-dependency-audit.json')}
        for group, report in reports.items():
            with self.subTest(group=group):
                self.assertEqual((report['dependency_status'], report['report_member']), members[report['run']])
                self.assertEqual(report['attempt'], 1)
                self.assertEqual(report['job_conclusion'], 'failure')
                self.assertRegex(report['dependency_report_sha256'], '^[a-f0-9]{64}$')

    def test_upstream_warnings_refer_to_recorded_vendor_packages(self):
        root = Path(__file__).resolve().parents[1]
        ledger = audit.read_json(root / 'docs/security-advisories.json')
        review = ledger['distribution_review']
        folder = (root / review['reference']).parent
        for name in ('README.md', 'sources.json', 'decisions.csv', 'libraries.csv'):
            self.assertEqual(hashlib.sha256((folder / name).read_bytes()).hexdigest(), review[name])
        sources = audit.read_json(folder / 'sources.json')['reports']
        with (folder / 'libraries.csv').open(encoding='ascii', newline='') as stream:
            rows = list(csv.DictReader(stream))
        libraries = {r['coordinate']: r for r in rows}
        self.assertEqual(len(libraries), len(rows))
        selected = audit.read_json(root / 'docs/version-consistency-1.0.0/current-evidence.json')['groups']
        inventories = {g: audit.read_json(root / row['security']['report']) for g, row in selected.items()}

        # These releases are controls only. They must have their own full
        # publisher inventory, OSV receipt, server cross-check and archive hashes.
        def read(path):
            return (root / path).read_bytes()

        files = publisher.originals(read)
        query = json.loads(files['query.json'])
        examples = publisher.decisions(read, ledger, {
            g: audit.read_json(root / pin['dependency_report']['path'])
            for g, pin in audit.read_json(root / native.ACTIVE)['audit_followups'].items()
        })
        verified_examples = set()
        other = publisher.EXAMPLES[-1]
        metadata = json.loads(files[other + '.json'])
        self.assertFalse(any(other in r['runtime_manifests'] for r in inventories.values()))
        inventories['publisher'] = {
            'runtime_manifests': {other: {'sha1': hashlib.sha1(files[other + '.json']).hexdigest()}},
            'inventories': {'runtime/' + other: query['packages']},
        }
        sources['publisher'] = {'dependency_report_sha256': hashlib.sha256(files['query.json']).hexdigest()}
        for archive in json.loads(files['comparison.json'])['archives']:
            if archive['name'].rsplit(':', 1)[0].replace(':', '/') not in publisher.FIXES:
                continue
            self.assertNotIn(archive['name'], libraries)
            item, = [x for x in metadata['libraries'] if x['name'] == archive['name']]
            self.assertNotIn('rules', item)
            libraries[archive['name']] = dict(archive['actual'], versions=other, conditional_versions='')

        def numeric(version):
            self.assertRegex(version, r'^[0-9]+(?:[.][0-9]+){1,3}(?:[.]Final)?$')
            return tuple(map(int, version.removesuffix('.Final').split('.')))

        for row in ledger['records']:
            if row['disposition'] != 'Upstream-dependent':
                continue
            advisory = ledger['advisories'][row['advisory']]
            if advisory['database_specific']['severity'] not in ('LOW', 'MODERATE'):
                continue
            with self.subTest(key=row['key']):
                binding = row['upstream_review']
                report = inventories[row['group']]
                self.assertEqual(binding['source_sha'], report['source_sha'])
                self.assertEqual(binding['inventory_sha256'], audit.inventory_fingerprint(report['inventories']))
                owner = row['ownership_review']
                self.assertEqual(len({'native_vendor_example', 'vendor_example'} & owner.keys()), 1)
                if 'native_vendor_example' in owner:
                    witness = owner['native_vendor_example']
                    self.assertEqual(row['advisory'], native.ADVISORY)
                    self.assertIn(row['group'], native.AFFECTED)
                    self.assertIn(witness['transport'], native.SYSTEMS)
                    self.assertEqual(witness['classifier_review_sha256'], native.CLASSIFIERS)
                    package = 'io.netty/netty-transport-native-' + witness['transport']
                    fixed, adopted = '4.2.15.Final', witness['adopted']
                else:
                    witness = owner['vendor_example']
                    package, fixed, adopted = witness['package'], witness['fixed'], witness['adopted']
                self.assertEqual(audit.package_name(row['purl']), 'pkg:maven/' + package)
                name, current = package.replace('/', ':'), row['purl'].split('@')[1]
                affected = [x for x in advisory['affected']
                            if x['package'] == {'name': name, 'ecosystem': 'Maven', 'purl': 'pkg:maven/' + package}]
                self.assertIn(fixed, [event.get('fixed') for x in affected if current in x.get('versions', [])
                                      for span in x['ranges'] for event in span['events']])
                self.assertFalse(any(adopted in x.get('versions', []) for x in affected))
                line = 2 if package.startswith('io.netty/') else 1
                upstream = adopted
                if witness['other_game'] in publisher.EXAMPLES:
                    self.assertEqual(witness, examples[row['key']])
                    self.assertEqual(binding['evidence_reference'], publisher.DIRECTORY + 'README.md')
                    self.assertFalse(query['findings'].get('pkg:maven/' + package + '@' + adopted))
                    verified_examples.add(row['key'])
                    upstream = witness['upstream_version']
                    if package == publisher.LZ4:
                        self.assertEqual((adopted, upstream), ('1.12.1-mojang', '1.12.1'))
                    else:
                        self.assertEqual(upstream, adopted)
                for version in (current, fixed):
                    self.assertEqual(numeric(version)[:line], numeric(upstream)[:line])
                    self.assertEqual(version.endswith('.Final'), upstream.endswith('.Final'))
                self.assertLess(numeric(current), numeric(fixed))
                self.assertLessEqual(numeric(fixed), numeric(upstream))
                other = witness['other_game']
                self.assertNotIn('runtime/' + other, row['scopes'])
                group, = [g for g, doc in inventories.items() if other in doc['runtime_manifests']]
                vendor = inventories[group]
                self.assertEqual(witness['other_launcher_sha1'], vendor['runtime_manifests'][other]['sha1'])
                self.assertIn('pkg:maven/' + package + '@' + adopted, vendor['inventories']['runtime/' + other])
                if 'native_vendor_example' in owner:
                    # Both architectures must be present in both distributions on the same OS.
                    self.assertEqual((current, other, adopted), ('4.2.7.Final', '26.2', '4.2.15.Final'))
                    self.assertEqual(binding['evidence_reference'], native.DIRECTORY + 'README.md')
                    original = native.originals(lambda path: (root / path).read_bytes())
                    ref = json.loads(original['previous-selection.json'])['audit_followups'][group]['dependency_report']
                    self.assertEqual(witness['other_report_sha256'], ref['sha256'])
                    self.assertEqual(hashlib.sha256((root / ref['path']).read_bytes()).hexdigest(), ref['sha256'])
                    for arch in ('aarch_64', 'x86_64'):
                        suffix = ':' + native.SYSTEMS[witness['transport']] + '-' + arch
                        actual, example = (libraries[name + ':' + v + suffix] for v in (current, adopted))
                        self.assertNotEqual(actual['sha256'], example['sha256'])
                        self.assertEqual(actual['versions'], actual['conditional_versions'])
                        self.assertTrue(set(native.AFFECTED[row['group']]) <= set(actual['versions'].split()))
                        self.assertEqual(example['conditional_versions'].split(), [other])
                    continue
                self.assertEqual(witness['other_report_sha256'], sources[group]['dependency_report_sha256'])
                actual, example = (libraries[name + ':' + v] for v in (current, adopted))
                self.assertEqual(actual['sha256'], witness['original_library_sha256'])
                self.assertEqual(example['sha256'], witness['other_library_sha256'])
                self.assertNotEqual(actual['sha256'], example['sha256'])
                self.assertEqual(example['sha1'], witness['other_library_sha1'])
                self.assertIn(other, example['versions'].split())
                self.assertNotIn(other, example['conditional_versions'].split())
        self.assertEqual(verified_examples, examples.keys())

    def historical_comparison(self, group, report):
        # Replay the dated decisions against the original reports, independently
        # of later ledger renewals. The fixture metadata never enters the ledger.
        path = 'docs/dependency-evidence/issue45-exact-source-2026-11-21-v2/finding-index.json'
        raw = (Path(__file__).resolve().parents[1] / path).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         'a31630d49a85f64f78b1cf0081cfbf8923b45e12d424e213c3affcdbf078d193')
        prior = [r for r in json.loads(raw)['records'] if r['source_kind'] == 'integrated' and r['group'] == group]
        inventories = report['inventories']
        groups = {group: {'minecraft': [s.split('/')[1] for s in inventories if s.startswith('runtime/')]}}
        baseline = {s: sorted({audit.package_name(p) for p in packages}) for s, packages in inventories.items()}
        rows = [dict(r, review_status='reviewed', owner='fixture', rationale='historical replay',
                     follow_up='fixture', recheck_when='fixture', reviewed_on='2026-11-21',
                     review_due='2026-11-22') for r in prior]
        ledger = dict(schema=1, reviewed_on='2026-11-21', inventories={group: baseline}, records=rows)
        result = audit.compare(group, inventories, report['findings'], report['advisories'],
                               ledger, groups, date(2026, 11, 21))
        self.assertEqual({m['key'] for m in result['matches']}, {m['key'] for m in prior})
        self.assertTrue(result['failing'])
        self.assertTrue(all(m['state'] == 'known' and m['failing'] for m in result['matches']))
        return result

    def test_archived_maintenance_findings_remain_known_and_failing(self):
        directory = Path(__file__).resolve().parents[1] / 'docs/dependency-evidence'
        for group, count in (('1.21.11', 41), ('26.1-26.2', 53), ('26.3', 11)):
            report = audit.read_json(directory / 'osv-rescan-2026-11-14/current_sources' / (group + '-osv.json'))
            original = audit.read_json(directory / (group + '.json'))
            self.assertEqual(original['findings'], report['findings'])
            result = self.historical_comparison(group, dict(original, advisories=report['advisories']))
            self.assertEqual(len(result['matches']), count)

    def test_runtime_only_critical_upstream_disposition_remains_failing(self):
        root = Path(__file__).resolve().parents[1]
        group = '26.1-26.2'
        evidence = (root/'docs/dependency-evidence/ghsa-c4c3-2026-11-14.json').read_bytes()
        self.assertEqual(hashlib.sha256(evidence).hexdigest(),
                         '1ef10fdd35708ed6bc960f39a884c04fb8fb702a602e18b414e819a0a9e87113')
        advisory = json.loads(evidence)
        self.assertEqual(advisory['ghsa_id'], 'GHSA-c4c3-7fpv-j4q5')
        self.assertEqual(advisory['severity'], 'critical')
        self.assertIn('4.2.17.Final', {item['first_patched_version'] for item in advisory['vulnerabilities']})
        report = audit.read_json(root/'docs/dependency-evidence/osv-rescan-2026-11-14/current_sources/26.1-26.2-osv.json')
        result = self.historical_comparison(group, report)
        key = group+'|pkg:maven/io.netty/netty-handler@4.2.15.Final|GHSA-c4c3-7fpv-j4q5'
        match = next(item for item in result['matches'] if item['key'] == key)
        self.assertEqual(match['scopes'], ['runtime/26.2'])
        self.assertEqual(match['severity'], 'CRITICAL')
        self.assertEqual(match['disposition'], 'Upstream-dependent')
        self.assertEqual(match['state'], 'known')
        self.assertTrue(match['failing'])
        self.assertTrue(result['failing'])


if __name__ == '__main__':
    unittest.main()
