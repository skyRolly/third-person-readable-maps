import copy
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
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
        self.ledger = {}

    def run_audit(self, snapshot=None, metadata=None, properties=None, branch=None, observed=None,
                  *, tree=None, sources=None):
        return proposal.audit_proposal(self.snapshot if snapshot is None else snapshot,
            self.metadata if metadata is None else metadata, self.properties if properties is None else properties,
            self.group, self.branch if branch is None else branch, self.sha,
            self.sha if observed is None else observed, self.registry, self.ledger, self.current,
            observed_tree=tree, proposal_sources=sources)

    def current_sources(self, tree='c' * 40):
        branch = 'fix/maintenance-' + self.group + '-verifier-safety'
        return {'schema': 1, 'round': 8, 'scope': 'unmerged-review-followup-proposals',
                'authorizes_merge': False, 'authorizes_release': False, 'risk_accepted': False,
                'groups': {self.group: {'branch': branch, 'source_commit': self.sha,
                    'source_tree': tree, 'versions': self.spec['minecraft'],
                    'pull_request': 'https://github.com/skyRolly/third-person-readable-maps/pull/92'}}}

    @contextmanager
    def completed_scan(self, runtime_packages=None):
        comparison = {'matches': [], 'resolved': [], 'resolved_needing_review': [],
                      'inventory_sha256': 'd' * 64, 'failing': False}
        with patch.object(proposal.audit, 'runtime_inventories', return_value=(
                {'runtime/1.21.11': ['pkg:maven/example/lib@1'] if runtime_packages is None else runtime_packages}, {})), \
             patch.object(proposal.scanner, 'query', return_value={}) as query, \
             patch.object(proposal.audit, 'compare', return_value=comparison):
            yield query

    def test_proposal_cannot_inherit_risk_acceptance_or_automatic_resolution(self):
        match = {'key': 'old', 'purl': 'pkg:maven/example/lib@1', 'advisory': 'GHSA-test',
                 'scopes': ['gradle'], 'state': 'known', 'disposition': 'Risk accepted',
                 'failing': False, 'severity': 'LOW', 'fingerprint': 'c' * 64}
        comparison = {'matches': [match], 'resolved': ['old-resolved'], 'resolved_needing_review': [],
                      'inventory_sha256': 'd' * 64, 'failing': False}
        sources = self.current_sources()
        branch = sources['groups'][self.group]['branch']
        for kwargs in ({}, {'snapshot': {**self.snapshot, 'ref': 'refs/pull/92/merge'},
                           'branch': branch, 'tree': 'c' * 40, 'sources': sources}):
            with self.subTest(current_proposal=bool(kwargs)), \
                 patch.object(proposal.audit, 'runtime_inventories', return_value=(
                     {'runtime/1.21.11': ['pkg:maven/example/lib@1']}, {})), \
                 patch.object(proposal.scanner, 'query', return_value={'pkg:maven/example/lib@1': ['GHSA-test']}), \
                 patch.object(proposal.audit, 'get_json', return_value={'id': 'GHSA-test'}), \
                 patch.object(proposal.audit, 'compare', return_value=copy.deepcopy(comparison)):
                result = self.run_audit(**kwargs)
            self.assertFalse(result['risk_acceptance'])
            self.assertEqual(result['source_kind'], 'maintenance-proposal')
            self.assertTrue(result['failing'])
            self.assertEqual(result['resolved_needing_review'], ['old-resolved'])
            self.assertEqual(result['matches'][0]['baseline_disposition'], 'Risk accepted')
            self.assertEqual(result['matches'][0]['disposition'], 'Further investigation')
            self.assertTrue(result['matches'][0]['failing'])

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

    def test_current_registry_admits_only_its_branch_and_exact_pull_merge_ref(self):
        sources = self.current_sources()
        branch = sources['groups'][self.group]['branch']
        for ref in ('refs/heads/' + branch, 'refs/pull/92/merge'):
            snapshot = {**self.snapshot, 'ref': ref}
            with self.subTest(ref=ref), self.completed_scan() as query:
                result = self.run_audit(snapshot=snapshot, branch=branch, tree='c' * 40, sources=sources)
            query.assert_called_once()
            self.assertEqual(result['source_sha'], self.sha)
            self.assertEqual(result['snapshot_ref'], ref)
            self.assertEqual(result['registered_proposal_source'], {
                'source_tree': 'c' * 40,
                'pull_request': 'https://github.com/skyRolly/third-person-readable-maps/pull/92',
                'registry_round': 8})
            self.assertFalse(result['risk_acceptance'])

    def test_shipped_registry_admits_each_exact_maintenance_proposal_for_scanning(self):
        # Read the same committed registry as the CLI, rather than only a
        # hand-built historical fixture that can conceal a selected-round drift.
        sources = proposal.read_json(proposal.release.CANDIDATE_SOURCES)
        registry = proposal.read_json(proposal.ROOT / 'release/maintenance-targets.json')['groups']
        current = proposal.read_json(proposal.ROOT / 'release/current-version.json')
        for group in ('1.21.11', '26.1-26.2', '26.3'):
            source, spec = sources['groups'][group], registry[group]
            pull_number = source['pull_request'].rsplit('/', 1)[1]
            properties = {'minecraft_version': spec['target'], 'mod_version': current['version']}
            metadata = {'id': 'thirdpersonreadablemaps', 'version': '${version}',
                        'depends': {'minecraft': spec['minecraft']}}
            for ref in ('refs/heads/' + source['branch'], 'refs/pull/' + pull_number + '/merge'):
                snapshot = {**self.snapshot, 'ref': ref, 'sha': source['source_commit']}
                with self.subTest(group=group, ref=ref):
                    with self.completed_scan() as query:
                        result = proposal.audit_proposal(snapshot, metadata, properties, group,
                            source['branch'], source['source_commit'], source['source_commit'],
                            registry, self.ledger, current, observed_tree=source['source_tree'])
                    query.assert_called_once()
                    self.assertEqual(result['status'], 'complete-unreviewed-maintenance-proposal')
                    self.assertEqual(result['registered_proposal_source'], {
                        'source_tree': source['source_tree'], 'pull_request': source['pull_request'],
                        'registry_round': sources['round']})
                    self.assertFalse(result['risk_acceptance'])

    def test_current_registry_mismatches_refuse_before_runtime_or_advisory_queries(self):
        sources = self.current_sources()
        branch = sources['groups'][self.group]['branch']
        changes = []
        for key, values in (('schema', (2,)),
                            ('round', (None, True, False, 0, 7, 11, 8.0, 9.0, 10.0, '8', '9', '10', [], {})),
                            ('scope', ('integrated',)),
                            ('authorizes_merge', (True, None, 0)),
                            ('authorizes_release', (True, None, 0)), ('risk_accepted', (True, None, 0))):
            for value in values:
                changed = copy.deepcopy(sources); changed[key] = value
                changes.append(changed)
        for key, values in (('branch', ('fix/maintenance-26.3-verifier-safety',)),
                            ('source_commit', ('b' * 40,)), ('source_tree', ('d' * 40,)),
                            ('versions', (['1.21.10'],)),
                            ('pull_request', ('https://github.com/other/repository/pull/92',
                                              'https://github.com/skyRolly/third-person-readable-maps/pull/092'))):
            for value in values:
                changed = copy.deepcopy(sources); changed['groups'][self.group][key] = value
                changes.append(changed)
        changed = copy.deepcopy(sources); del changed['groups'][self.group]
        changes.append(changed)
        snapshot = {**self.snapshot, 'ref': 'refs/heads/' + branch}
        with patch.object(proposal.audit, 'runtime_inventories') as runtimes, \
                patch.object(proposal.scanner, 'query') as query:
            for index, changed in enumerate(changes):
                with self.subTest(change=index), self.assertRaises(Invalid):
                    self.run_audit(snapshot=snapshot, branch=branch, tree='c' * 40, sources=changed)
            for tree in (None, '', '0' * 40, 'D' * 40, 'd' * 40):
                with self.subTest(observed_tree=tree), self.assertRaises(Invalid):
                    self.run_audit(snapshot=snapshot, branch=branch, tree=tree, sources=sources)
            runtimes.assert_not_called()
            query.assert_not_called()

    def test_current_snapshot_cannot_use_a_sibling_pull_base_or_unregistered_branch(self):
        sources = self.current_sources()
        branch = sources['groups'][self.group]['branch']
        with patch.object(proposal.audit, 'runtime_inventories') as runtimes, \
                patch.object(proposal.scanner, 'query') as query:
            for ref in ('refs/pull/93/merge', 'refs/pull/92/head', 'refs/heads/mc/1.21.11',
                        'refs/heads/' + self.branch, 'refs/heads/' + branch + '-other'):
                with self.subTest(ref=ref), self.assertRaises(Invalid):
                    self.run_audit(snapshot={**self.snapshot, 'ref': ref},
                                   branch=branch, tree='c' * 40, sources=sources)
            for other in ('fix/other', branch + '-other', 'fix/maintenance-26.3-verifier-safety'):
                with self.subTest(branch=other), self.assertRaises(Invalid):
                    self.run_audit(branch=other, tree='c' * 40, sources=sources)
            with self.assertRaises(Invalid):
                self.run_audit(snapshot={**self.snapshot, 'sha': 'b' * 40, 'ref': 'refs/pull/92/merge'},
                               branch=branch, tree='c' * 40, sources=sources)
            runtimes.assert_not_called()
            query.assert_not_called()

    def test_historical_branch_contract_does_not_depend_on_the_current_registry(self):
        with patch.object(proposal, 'read_json', side_effect=AssertionError('unexpected current registry read')), \
                self.completed_scan():
            result = self.run_audit()
        self.assertNotIn('registered_proposal_source', result)
        with patch.object(proposal.audit, 'runtime_inventories') as runtimes, self.assertRaises(Invalid):
            self.run_audit(snapshot={**self.snapshot, 'ref': 'refs/pull/92/merge'})
        runtimes.assert_not_called()

    def test_cli_observes_actual_tree_and_keeps_remote_head_revalidation(self):
        git = shutil.which('git')
        self.assertIsNotNone(git, 'git is required for the proposal source control')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checkout, remote, tooling = root / 'source', root / 'remote.git', root / 'tooling'
            checkout.mkdir(); tooling.mkdir()
            branch = 'fix/maintenance-' + self.group + '-verifier-safety'
            environment = {key: value for key, value in os.environ.items() if not key.upper().startswith('GIT_')}
            environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                               GIT_TERMINAL_PROMPT='0')

            def run_git(*arguments, data=None):
                return subprocess.check_output([git, '-C', str(checkout), *arguments],
                                               input=data, text=True, env=environment,
                                               stderr=subprocess.PIPE).strip()

            run_git('init', '-b', branch)
            run_git('config', 'user.name', 'Proposal test')
            run_git('config', 'user.email', 'proposal-test@example.invalid')
            metadata = checkout / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text(json.dumps(self.metadata), encoding='ascii')
            (checkout / 'gradle.properties').write_text('minecraft_version=1.21.11\nmod_version=1.0.0\n',
                                                      encoding='ascii')
            run_git('add', '.')
            run_git('commit', '-m', 'Exact proposal source fixture')
            sha, tree = run_git('rev-parse', 'HEAD'), run_git('rev-parse', 'HEAD^{tree}')
            subprocess.run([git, 'init', '--bare', str(remote)], check=True, env=environment,
                           capture_output=True, text=True)
            run_git('remote', 'add', 'origin', str(remote))
            run_git('push', 'origin', branch)
            sources = self.current_sources(tree)
            sources['groups'][self.group]['source_commit'] = sha
            registry_path = tooling / 'current-proposals.json'
            registry_path.write_text(json.dumps(sources), encoding='ascii')
            for name, value in (('release/maintenance-targets.json', {'schema': 1, 'groups': self.registry}),
                                ('docs/security-advisories.json', self.ledger),
                                ('release/current-version.json', self.current)):
                path = tooling / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(value), encoding='ascii')
            snapshot_path, output = root / 'snapshot.json', root / 'audit.json'
            snapshot_path.write_text(json.dumps({**self.snapshot, 'sha': sha, 'ref': 'refs/pull/92/merge'}),
                                     encoding='ascii')
            original_snapshot = snapshot_path.read_bytes()
            original_digest = hashlib.sha256(original_snapshot).hexdigest()
            arguments = ['--snapshot', str(snapshot_path), '--source', str(checkout), '--group', self.group,
                         '--branch', branch, '--source-sha', sha, '--output', str(output)]
            runtime_packages = ['pkg:maven/runtime/separate@7']
            with patch.dict(os.environ, environment, clear=True), \
                    patch.object(proposal, 'ROOT', tooling), \
                    patch.object(proposal.release, 'CANDIDATE_SOURCES', registry_path), \
                    self.completed_scan(runtime_packages) as query:
                self.assertEqual(proposal.main(arguments), 0)
            query.assert_called_once_with(['pkg:maven/example/lib@1', *runtime_packages])
            report = json.loads(output.read_text())
            self.assertEqual(report['inventories']['gradle'], ['pkg:maven/example/lib@1'])
            self.assertEqual(report['inventories']['runtime/1.21.11'], runtime_packages)
            self.assertEqual(report['source_sha'], sha)
            self.assertEqual(report['registered_proposal_source']['source_tree'], tree)
            self.assertEqual(report['snapshot_sha256'], original_digest)
            self.assertEqual(report['snapshot_bytes'], len(original_snapshot))
            self.assertEqual(report['snapshot_binding'], 'observed-only')

            bound_arguments = arguments + ['--expected-snapshot-sha256', original_digest,
                                          '--expected-snapshot-bytes', str(len(original_snapshot))]
            # Preserve the source/ref and byte count while changing inventory.
            # The earlier observed digest must still reject these different bytes.
            modified_snapshot = original_snapshot.replace(b'example/lib@1', b'example/lib@2')
            self.assertNotEqual(modified_snapshot, original_snapshot)
            self.assertEqual(len(modified_snapshot), len(original_snapshot))

            def replace_after_single_read(packages):
                self.assertIn('pkg:maven/example/lib@1', packages)
                self.assertNotIn('pkg:maven/example/lib@2', packages)
                self.assertIn(runtime_packages[0], packages)
                snapshot_path.write_bytes(modified_snapshot)
                return {}

            with patch.dict(os.environ, environment, clear=True), \
                    patch.object(proposal, 'ROOT', tooling), \
                    patch.object(proposal.release, 'CANDIDATE_SOURCES', registry_path), \
                    self.completed_scan(runtime_packages) as query:
                query.side_effect = replace_after_single_read
                self.assertEqual(proposal.main(bound_arguments), 0)
            query.assert_called_once()
            report = json.loads(output.read_text())
            self.assertEqual(report['inventories']['gradle'], ['pkg:maven/example/lib@1'])
            self.assertEqual(report['inventories']['runtime/1.21.11'], runtime_packages)
            self.assertEqual(report['snapshot_sha256'], original_digest)
            self.assertEqual(report['snapshot_bytes'], len(original_snapshot))
            self.assertEqual(report['snapshot_binding'], 'matched-expected')
            self.assertEqual(snapshot_path.read_bytes(), modified_snapshot)
            with patch.dict(os.environ, environment, clear=True), \
                    patch.object(proposal, 'ROOT', tooling), \
                    patch.object(proposal.release, 'CANDIDATE_SOURCES', registry_path), \
                    patch.object(proposal.audit, 'runtime_inventories') as runtimes, \
                    patch.object(proposal.scanner, 'query') as query:
                self.assertEqual(proposal.main(bound_arguments), 2)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'incomplete')
            self.assertEqual(report['snapshot_binding'], 'mismatch')
            self.assertEqual(report['snapshot_sha256'], hashlib.sha256(modified_snapshot).hexdigest())
            self.assertEqual(report['snapshot_bytes'], len(modified_snapshot))
            self.assertIn('differ from the expected', report['error'])
            runtimes.assert_not_called()
            query.assert_not_called()
            snapshot_path.write_bytes(original_snapshot)
            advanced = run_git('commit-tree', tree, '-p', sha, data='A later remote source\n')
            run_git('push', 'origin', advanced + ':refs/heads/' + branch)
            self.assertEqual(run_git('rev-parse', 'HEAD'), sha)
            with patch.dict(os.environ, environment, clear=True), \
                    patch.object(proposal, 'ROOT', tooling), \
                    patch.object(proposal.release, 'CANDIDATE_SOURCES', registry_path), \
                    patch.object(proposal.audit, 'runtime_inventories') as runtimes, \
                    patch.object(proposal.scanner, 'query') as query:
                self.assertEqual(proposal.main(arguments), 2)
            self.assertEqual(json.loads(output.read_text())['status'], 'incomplete')
            self.assertIn('remote head changed', json.loads(output.read_text())['error'])
            runtimes.assert_not_called()
            query.assert_not_called()

    def test_cli_fixture_ignores_inherited_git_repository_selection(self):
        git = shutil.which('git')
        self.assertIsNotNone(git)
        environment = {key: value for key, value in os.environ.items() if not key.upper().startswith('GIT_')}
        environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                           GIT_TERMINAL_PROMPT='0')
        with tempfile.TemporaryDirectory() as directory:
            foreign = Path(directory) / 'foreign'
            remote = Path(directory) / 'foreign-remote.git'
            subprocess.run([git, 'init', str(foreign)], env=environment, check=True, capture_output=True)
            subprocess.run([git, '-C', str(foreign), '-c', 'user.name=Foreign fixture',
                            '-c', 'user.email=foreign@example.invalid', 'commit', '--allow-empty',
                            '-m', 'Unrelated repository selection'],
                           env=environment, check=True, capture_output=True)
            subprocess.run([git, 'init', '--bare', str(remote)],
                           env=environment, check=True, capture_output=True)
            subprocess.run([git, '-C', str(foreign), 'remote', 'add', 'origin', str(remote)],
                           env=environment, check=True, capture_output=True)
            inherited = {'GIT_DIR': str(foreign / '.git'), 'GIT_WORK_TREE': str(foreign)}
            with patch.dict(os.environ, inherited):
                self.test_cli_observes_actual_tree_and_keeps_remote_head_revalidation()
                self.assertEqual({key: os.environ[key] for key in inherited}, inherited)


if __name__ == '__main__':
    unittest.main()
