import copy
from datetime import date
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import audit_maintenance_proposal as proposal
from release import Invalid


class MaintenanceProposalAuditTests(unittest.TestCase):
    def setUp(self):
        self.group = '1.21.11'
        self.sha = 'a' * 40
        self.branch = 'maintenance/mc-1.21.11-1.0.0'
        self.current = {'schema': 1, 'version': '1.0.0'}
        self.spec = {'branch': 'mc/1.21.11', 'target': '1.21.11', 'minecraft': ['1.21.11'],
                     'integrated_commit': 'b' * 40}
        self.registry = {self.group: self.spec}
        self.metadata = {'id': 'thirdpersonreadablemaps', 'version': '${version}',
                         'depends': {'minecraft': '1.21.11'}}
        self.properties = {'minecraft_version': '1.21.11', 'mod_version': '1.0.0'}
        self.snapshot = {'ref': 'refs/heads/' + self.branch, 'sha': self.sha,
                         'manifests': {'build': {'resolved': {'one': {'package_url': 'pkg:maven/example/lib@1'}}}}}
        self.snapshot['manifests']['build']['resolved']['target'] = {
            'package_url': 'pkg:maven/net.fabricmc/intermediary@1.21.11'}
        self.ledger = {}

    def run_audit(self, snapshot=None, metadata=None, properties=None, branch=None, observed=None):
        return proposal.audit_proposal(snapshot or self.snapshot, metadata or self.metadata,
            properties or self.properties, self.group, branch or self.branch, self.sha, observed or self.sha,
            self.registry, self.ledger, self.current)

    def mapping_ledger(self):
        other = '1.14-1.14.4'
        registry = proposal.read_json(proposal.ROOT / 'release/maintenance-targets.json')['groups']
        self.registry[other] = registry[other]
        inventories = {}
        for name, spec in self.registry.items():
            inventories[name] = {'runtime/' + v: ['pkg:maven/example/lib'] for v in spec['minecraft']}
            inventories[name]['gradle'] = ['pkg:maven/net.fabricmc/intermediary']
        purl = 'pkg:maven/net.fabricmc/intermediary@1.14'
        today = date.today()
        record = dict(group=other, purl=purl, advisory='GHSA-test', fingerprint='c' * 64,
                      key=proposal.audit.identity(other, purl, 'GHSA-test'), scopes=['intermediary/1.14'],
                      disposition='Not applicable', review_status='reviewed', owner='fixture', rationale='fixture',
                      follow_up='fixture', recheck_when='fixture', reviewed_on=today.isoformat(),
                      review_due=(today + date.resolution).isoformat())
        self.ledger = dict(schema=1, reviewed_on=today.isoformat(), inventories=inventories, records=[record])
        return other, record

    def test_proposal_checks_a_reviewed_mapping_in_its_own_group(self):
        self.group, record = self.mapping_ledger()
        spec = self.registry[self.group]
        self.branch = 'maintenance/mc-' + self.group + '-' + self.current['version']
        self.properties['minecraft_version'] = spec['target']
        self.metadata['depends']['minecraft'] = spec['minecraft']
        self.snapshot['ref'] = 'refs/heads/' + self.branch
        self.snapshot['manifests']['build']['resolved']['target']['package_url'] = (
            'pkg:maven/net.fabricmc/intermediary@' + spec['target'])
        runtime = {'runtime/' + v: ['pkg:maven/example/lib@1'] for v in spec['minecraft']}
        advisory = {'id': record['advisory'], 'modified': '2027-01-01', 'details': 'fixture',
                    'affected': [{}], 'database_specific': {'severity': 'LOW'}}
        record['fingerprint'] = proposal.audit.advisory_fingerprint(advisory)
        purl = record['purl']

        def query(packages):
            self.assertIn(purl, packages)
            return {purl: [advisory['id']]}

        with patch.object(proposal.audit, 'runtime_inventories', return_value=(runtime, {})), \
             patch.object(proposal.scanner, 'query', side_effect=query) as fetch, \
             patch.object(proposal.audit, 'get_json', return_value=advisory):
            for state in ('known', 'changed'):
                result = self.run_audit()
                self.assertEqual(result['additional_intermediary']['intermediary/1.14'], [purl])
                self.assertEqual(result['resolved_needing_review'], [])
                match, = result['matches']
                self.assertEqual((match['key'], match['scopes'], match['state']),
                                 (record['key'], record['scopes'], state))
                self.assertEqual((match['disposition'], match['review_status']),
                                 ('Further investigation', 'awaiting investigation'))
                self.assertTrue(match['failing'] and result['failing'])
                advisory['details'] = 'revised'
            fetch.side_effect = None
            fetch.return_value = {}
            missing = self.run_audit()
            self.assertIn(purl, fetch.call_args.args[0])
            self.assertEqual(missing['matches'], [])
            self.assertEqual(missing['resolved_needing_review'], [record['key']])
            self.assertTrue(missing['failing'])

    def test_proposal_queries_embedded_modules_and_never_inherits_approval(self):
        self.group, record = self.mapping_ledger()
        spec = self.registry[self.group]
        self.branch = 'maintenance/mc-' + self.group + '-' + self.current['version']
        self.properties['minecraft_version'] = spec['target']
        self.metadata['depends']['minecraft'] = spec['minecraft']
        self.snapshot['ref'] = 'refs/heads/' + self.branch
        resolved = self.snapshot['manifests']['build']['resolved']
        resolved['target']['package_url'] = 'pkg:maven/net.fabricmc/intermediary@' + spec['target']
        parent = 'pkg:maven/io.netty/netty-all'
        resolved['netty'] = {'package_url': parent + '@4.1.25.Final'}
        self.ledger['inventories'][self.group]['gradle'].append(parent)
        purl = 'pkg:maven/io.netty/netty-handler@4.1.25.Final'
        scope = 'netty-all/4.1.25.Final/gradle'
        advisory = {'id': record['advisory'], 'modified': '2027-01-01', 'details': 'fixture',
                    'affected': [{}], 'database_specific': {'severity': 'LOW'}}
        record.update(key=proposal.audit.identity(self.group, purl, record['advisory']), purl=purl,
                      scopes=[scope], fingerprint=proposal.audit.advisory_fingerprint(advisory))
        runtime = {'runtime/' + v: ['pkg:maven/example/lib@1'] for v in spec['minecraft']}
        with patch.object(proposal.audit, 'runtime_inventories', return_value=(runtime, {})), \
             patch.object(proposal.scanner, 'query', return_value={purl: [advisory['id']]}) as fetch, \
             patch.object(proposal.audit, 'get_json', return_value=advisory):
            result = self.run_audit()
        self.assertEqual(fetch.call_args.args[0].count(purl), 1)
        self.assertIn(purl, result['embedded_netty'][scope])
        self.assertNotIn(purl, result['inventories']['gradle'])
        self.assertEqual(result['resolved_needing_review'], [])
        match, = result['matches']
        self.assertEqual((match['scopes'], match['state'], match['review_status']),
                         ([scope], 'known', 'awaiting investigation'))
        self.assertTrue(match['failing'] and result['failing'])

    def test_proposal_validates_mapping_scopes_in_other_ledger_groups(self):
        other, record = self.mapping_ledger()
        runtime = {'runtime/1.21.11': ['pkg:maven/example/lib@1']}
        with patch.object(proposal.audit, 'runtime_inventories', return_value=(runtime, {})), \
             patch.object(proposal.scanner, 'query', return_value={}):
            self.assertFalse(self.run_audit()['failing'])
            record['scopes'] = ['intermediary/1.14.1']
            with self.assertRaisesRegex(Invalid, 'invalid reviewed scopes'):
                self.run_audit()
            self.registry[other]['target'] = '1.14'
            with self.assertRaisesRegex(Invalid, 'proposal registry differs'):
                self.run_audit()

    def test_proposal_cannot_inherit_risk_acceptance_or_automatic_resolution(self):
        match = {'key': 'old', 'purl': 'pkg:maven/example/lib@1', 'advisory': 'GHSA-test',
                 'scopes': ['gradle'], 'state': 'known', 'disposition': 'Risk accepted',
                 'failing': False, 'severity': 'LOW', 'fingerprint': 'c' * 64}
        comparison = {'matches': [match], 'resolved': ['old-resolved'], 'resolved_needing_review': [],
                      'inventory_sha256': 'd' * 64, 'failing': False}
        with patch.object(proposal.audit, 'runtime_inventories', return_value=({'runtime/1.21.11': ['pkg:maven/example/lib@1']}, {})), \
             patch.object(proposal.scanner, 'query', return_value={'pkg:maven/example/lib@1': ['GHSA-test']}), \
             patch.object(proposal.audit, 'get_json', return_value={'id': 'GHSA-test'}), \
             patch.object(proposal.audit, 'compare', return_value=comparison):
            result = self.run_audit()
        self.assertFalse(result['risk_acceptance'])
        self.assertEqual(result['source_kind'], 'maintenance-proposal')
        self.assertTrue(result['failing'])
        self.assertEqual(result['resolved_needing_review'], ['old-resolved'])
        self.assertEqual(result['matches'][0]['disposition'], 'Further investigation')
        self.assertTrue(result['matches'][0]['failing'])

    def test_proposal_queries_each_supported_mapping_and_keeps_new_matches_blocking(self):
        prefix = 'pkg:maven/net.fabricmc/intermediary@'
        registry = proposal.read_json(proposal.ROOT / 'release/maintenance-targets.json')['groups']
        config = proposal.read_json(proposal.ROOT / 'release/compatibility.json')['groups']
        for group, spec in registry.items():
            with self.subTest(group=group):
                branch = 'maintenance/mc-' + group + '-' + self.current['version']
                target = spec['target']
                versions = spec['minecraft']
                mapped = config[group]['namespace'] == 'intermediary'
                libraries = ['pkg:maven/example/lib@1'] + ([prefix + target] if mapped else [])
                resolved = {p: {'package_url': p} for p in libraries}
                snapshot = {'sha': self.sha, 'ref': 'refs/heads/' + branch,
                            'manifests': {'build': {'resolved': resolved}}}
                meta = dict(self.metadata, depends={'minecraft': versions})
                runtime = {'runtime/' + v: [libraries[0]] for v in versions}
                names = {scope: ['pkg:maven/example/lib'] for scope in runtime}
                names['gradle'] = [p.split('@')[0] for p in libraries]
                ledger = {'schema': 1, 'records': [], 'reviewed_on': date.today().isoformat(),
                          'inventories': {group: names}}
                extra = {'intermediary/' + v: [prefix + v] for v in versions if mapped and v != target}
                advisory = {'id': 'GHSA-test', 'modified': '2027-01-01', 'details': 'fixture',
                            'affected': [{}], 'database_specific': {'severity': 'LOW'}}
                expected = sorted(set(libraries).union(*extra.values()))

                def query(packages):
                    self.assertEqual(packages, expected)
                    return {p[0]: ['GHSA-test'] for p in extra.values()}

                with patch.object(proposal.audit, 'runtime_inventories', return_value=(runtime, {})), \
                     patch.object(proposal.scanner, 'query', side_effect=query) as fetch, \
                     patch.object(proposal.audit, 'get_json', return_value=advisory):
                    result = proposal.audit_proposal(snapshot, meta, dict(self.properties, minecraft_version=target),
                        group, branch, self.sha, self.sha, {group: spec}, ledger, self.current)
                fetch.assert_called_once_with(expected)
                self.assertEqual(result['additional_intermediary'], extra)
                self.assertEqual(result['failing'], bool(extra))
                self.assertEqual({m['purl']: m['scopes'] for m in result['matches']},
                                 {p[0]: [scope] for scope, p in extra.items()})
                for item in result['matches']:
                    self.assertEqual((item['state'], item['review_status'], item['failing']),
                                     ('new', 'awaiting investigation', True))
                self.assertEqual(spec['branch'], 'mc/' + group)

    def test_proposal_rejects_missing_gradle_target_and_config_drift_before_query(self):
        with patch.object(proposal.audit, 'runtime_inventories', return_value=({}, {})), \
             patch.object(proposal.scanner, 'query') as query:
            missing = copy.deepcopy(self.snapshot)
            del missing['manifests']['build']['resolved']['target']
            with self.assertRaisesRegex(Invalid, 'missing Gradle target mapping'):
                self.run_audit(snapshot=missing)
            self.spec['branch'] = 'mc/unrelated'
            with self.assertRaisesRegex(Invalid, 'proposal registry differs'):
                self.run_audit()
            query.assert_not_called()

    def test_wrong_proposal_source_ref_and_metadata_fail_before_scanning(self):
        bad_snapshot = copy.deepcopy(self.snapshot); bad_snapshot['ref'] = 'refs/heads/mc/1.21.11'
        bad_metadata = copy.deepcopy(self.metadata); bad_metadata['depends']['minecraft'] = '1.14'
        with patch.object(proposal.scanner, 'query') as query:
            for kwargs in ({'snapshot': bad_snapshot}, {'metadata': bad_metadata},
                           {'properties': {'minecraft_version': '1.21.11', 'mod_version': '0.0.2'}},
                           {'branch': 'mc/1.21.11'}, {'observed': 'f' * 40}):
                with self.subTest(kwargs=kwargs), self.assertRaises((Invalid, ValueError)):
                    self.run_audit(**kwargs)
            query.assert_not_called()


if __name__ == '__main__':
    unittest.main()
