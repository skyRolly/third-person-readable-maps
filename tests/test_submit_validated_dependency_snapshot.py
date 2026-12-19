"""Ordinary data-boundary tests for the trusted dependency writer.

Fixtures are inert JSON/ZIP bytes and a fake API. No network requests, product
code, credentials, vulnerability reproduction or inherited suites are executed.
"""
import base64
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError
import warnings
import zipfile

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/submit_validated_dependency_snapshot.py'
SPEC = importlib.util.spec_from_file_location('dependency_writer', SCRIPT)
writer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(writer)


def json_bytes(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode()


class Fixture:
    def __init__(self):
        self.run = {
            'id': 123, 'run_attempt': 1, 'repository': {
                'full_name': writer.REPOSITORY, 'id': writer.REPOSITORY_ID},
            'head_repository': {'full_name': writer.REPOSITORY, 'id': writer.REPOSITORY_ID},
            'event': 'push', 'status': 'completed', 'conclusion': 'success',
            'head_sha': 'a' * 40, 'head_branch': 'mc/26.3', 'workflow_id': 555,
            'path': writer.PRODUCER_PATH, 'name': writer.PRODUCER_NAME,
            'html_url': writer.WEB + 'actions/runs/123',
            'run_started_at': '2026-12-13T10:00:00Z',
            'updated_at': '2026-12-13T10:03:00Z'}
        self.files = {writer.PRODUCER_PATH: b'reviewed generator workflow\n',
                      'scripts/generate_dependency_snapshot.py': b'reviewed generator control\n'}
        self.policy = {'schema': 1, 'workflow_path': writer.PRODUCER_PATH,
                       'workflow_name': writer.PRODUCER_NAME,
                       'files': {p: writer.digest(b) for p, b in self.files.items()}}
        self.snapshot = {
            'version': 0, 'job': {'id': '123', 'correlator': 'pr94-dependency-split-mc_26.3',
                                 'html_url': self.run['html_url']},
            'sha': 'a' * 40, 'ref': 'refs/heads/mc/26.3',
            'detector': {'name': 'GitHub Dependency Graph Gradle Plugin', 'version': '1.5.1',
                         'url': 'https://github.com/gradle/github-dependency-graph-gradle-plugin'},
            'manifests': {'fixture': {'name': 'fixture', 'file': {'source_location': 'settings.gradle'},
                                      'resolved': {'com.example:fixture:1.0': {
                                          'package_url': 'pkg:maven/com.example/fixture@1.0',
                                          'relationship': 'direct', 'dependencies': []}}}},
            'scanned': '2026-12-13T10:01:00Z'}
        self.provenance = {
            'schema': 1, 'mode': 'product-push', 'repository': writer.REPOSITORY,
            'run_id': 123, 'run_attempt': 1, 'event': 'push', 'controller_commit': 'a' * 40,
            'source_commit': 'a' * 40, 'source_ref': 'refs/heads/mc/26.3',
            'source_tree': 'b' * 40, 'source_before_sha256': 'c' * 64,
            'source_after_sha256': 'c' * 64, 'source_files': 95, 'snapshot_sha256': ''}
        self.refresh()

    def refresh(self, *, snapshot_raw=None, entries=None):
        self.snapshot_raw = snapshot_raw if snapshot_raw is not None else json_bytes(self.snapshot)
        self.provenance['snapshot_sha256'] = writer.digest(self.snapshot_raw)
        members = entries or [('snapshot.json', self.snapshot_raw),
                              ('provenance.json', json_bytes(self.provenance))]
        stream = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                for name, data in members:
                    archive.writestr(name, data)
        self.raw = stream.getvalue()
        self.artifact = {
            'id': 456, 'name': writer.artifact_name(123, 1, self.run['head_branch']), 'size_in_bytes': len(self.raw),
            'digest': 'sha256:' + writer.digest(self.raw), 'expired': False,
            'created_at': '2026-12-13T10:02:00Z',
            'workflow_run': {'id': 123, 'head_sha': self.run['head_sha'],
                             'head_branch': self.run['head_branch'],
                             'repository_id': writer.REPOSITORY_ID,
                             'head_repository_id': writer.REPOSITORY_ID}}

    def validate(self, *, smoke_source=None):
        return writer.validate_bundle(self.raw, self.run, self.artifact, 1, self.policy,
                                      smoke_source=smoke_source)


class FakeAPI:
    def __init__(self, fixture):
        self.fixture = fixture
        self.calls, self.posts = [], []
        self.branch_sha = fixture.provenance['source_commit']
        self.tree = fixture.provenance['source_tree']
        self.files = deepcopy(fixture.files)
        self.second_attempt = None
        self.run_reads = 0
        self.branch_reads = 0
        self.second_branch_sha = None
        self.extra_artifacts = []

    def get(self, path):
        self.calls.append(('GET', path))
        f = self.fixture
        if path == 'actions/runs/123':
            self.run_reads += 1
            result = deepcopy(f.run)
            if self.run_reads == 2 and self.second_attempt is not None:
                result['run_attempt'] = self.second_attempt
            return result
        if path == 'actions/runs/123/artifacts?per_page=100':
            items = [deepcopy(f.artifact), *self.extra_artifacts]
            return {'total_count': len(items), 'artifacts': items}
        if path.startswith('git/ref/heads/'):
            self.branch_reads += 1
            current = self.branch_sha
            if self.branch_reads == 2 and self.second_branch_sha is not None:
                current = self.second_branch_sha
            return {'ref': f.provenance['source_ref'],
                    'object': {'type': 'commit', 'sha': current}}
        if path.startswith('git/commits/'):
            return {'sha': f.provenance['source_commit'], 'tree': {'sha': self.tree}}
        if path.startswith('contents/'):
            name, ref = path.removeprefix('contents/').split('?ref=')
            if ref != f.run['head_sha']:
                raise AssertionError('writer requested another control commit')
            data = self.files[name]
            return {'path': name, 'type': 'file', 'size': len(data),
                    'encoding': 'base64', 'content': base64.b64encode(data).decode() + '\n'}
        raise AssertionError('Unexpected API endpoint: ' + path)

    def download(self, artifact_id):
        self.calls.append(('DOWNLOAD', artifact_id))
        if artifact_id != self.fixture.artifact['id']:
            raise AssertionError('another artifact requested')
        return self.fixture.raw

    def submit(self, raw):
        self.posts.append(raw)
        return {'id': 789, 'result': 'SUCCESS',
                'message': 'Snapshot accepted; non-default branch indexing is not established.'}


class DataOnlyWriterTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()

    def test_reviewed_policy_retains_all_exact_successors(self):
        policy_path = SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json'
        policy = json.loads(policy_path.read_text(encoding='utf-8'))
        writer.validate_policy(policy)
        branch = 'refs/heads/fix/maintenance-26.3-verifier-safety'
        base = 'refs/heads/mc/26.3'
        sources = (
            ('f6693ccf90661e0196f56b49397db34c55dcd227',
             'dc5c4f629c45868be3944485224191d5d5451669'),
            ('24eef4e5e0a4f17aa5c8e6528509091c832b2d1a',
             '186d848ad610fa68aff7f53ec5563b4931f31e61'),
            ('a1b72f8c129f1794e03e52a23c954a29600d134e',
             '16d1b8257fe0e5ca1cd5ebeee35d3f8cb60b2de8'),
            ('a8bcc51b9ab62b4f177a7e1b800d0cae1dcc6e96',
             '4dde91d54bd68b7645513b561e60857b0c1796e5'),
        )
        for commit, tree in sources:
            with self.subTest(commit=commit):
                files = writer.selected_policy_files(policy, {'source_ref': branch,
                    'source_commit': commit, 'source_tree': tree})
                self.assertEqual(files['scripts/generate_dependency_snapshot.py'],
                                 '61d72b744d1c035d52176210600e7ab526684e0a9da0478bfc3d0756084d8875')
                self.assertEqual(writer.selected_policy_files(policy, {'source_ref': base,
                    'source_commit': 'a' * 40, 'source_tree': tree}), files)
                self.assertEqual(writer.selected_policy_files(policy, {'source_ref': branch,
                    'source_commit': 'b' * 40, 'source_tree': tree}), policy['files'])

    def test_maintenance_producers_require_the_exact_reviewed_commit_or_merge_tree(self):
        for branch, commit, tree, base in (
                ('fix/maintenance-1.21.11-verifier-safety', '5a94b76c6aa9c0acb8f251cba1b8b4b1c35af8f2',
                 '96e988d7771ed96dd0e7515d74f76242abe7e6b7', 'mc/1.21.11'),
                ('fix/maintenance-26.1-26.2-verifier-safety', '00f64ee6f9afa99f6dd60655280ca4ca8ef29d72',
                 '304feef155573d537361120920dc4ba61b5c218d', 'mc/26.1-26.2')):
            with self.subTest(branch=branch):
                policy = json.loads((SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json').read_text())
                writer.validate_policy(policy)
                candidate = {'source_ref': 'refs/heads/' + branch, 'source_commit': commit, 'source_tree': tree}
                merged = {'source_ref': 'refs/heads/' + base, 'source_commit': 'a' * 40, 'source_tree': tree}
                self.assertEqual(writer.selected_policy_files(policy, candidate),
                                 writer.selected_policy_files(policy, merged))
                for bad in (dict(candidate, source_commit='a' * 40),
                            dict(candidate, source_tree='b' * 40), dict(merged, source_tree='b' * 40)):
                    with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                        writer.selected_policy_files(policy, bad)

    def test_runtime_home_successors_pin_their_exact_sources_and_producer_controls(self):
        policy_path = SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json'
        policy = json.loads(policy_path.read_text(encoding='ascii'))
        writer.validate_policy(policy)
        sources = (
            ('1.21.11', 'e76eb45fc38ceeb8d403c7f7d1486bdcb9707180',
             '3a99ab5eb8401b89cd284cfc16fb9a3b6d65c8b8',
             '9ae523c95ec311e2d44a9a737c5dcb6c7882f25074ccab325db1612635f8d57c'),
            ('26.1-26.2', '8145c6b225c8969547d3438dc0f6e071a436cbcd',
             'b2b5b88124593c264c0addfe8808dd07c6c03ba4',
             '1781ddade5ad54f1e279bd226ec07f26ef060462773d2955a739a5a06d9b527a'),
        )
        for group, commit, tree, workflow_digest in sources:
            with self.subTest(group=group):
                candidate = {'source_ref': f'refs/heads/fix/maintenance-{group}-verifier-safety',
                             'source_commit': commit, 'source_tree': tree}
                merged = dict(candidate, source_ref=f'refs/heads/mc/{group}', source_commit='d' * 40)
                controls = {
                    writer.PRODUCER_PATH: workflow_digest,
                    'scripts/generate_dependency_snapshot.py':
                        'cd8ab144e05930085760ed39bdd2e5ede8fe75fea6c6f48ed69d94e9f7e1f419',
                }
                self.assertEqual(writer.selected_policy_files(policy, candidate), controls)
                self.assertEqual(writer.selected_policy_files(policy, merged), controls)
                other_group = next(source[0] for source in sources if source[0] != group)
                for bad in (dict(candidate, source_commit='d' * 40),
                            dict(candidate, source_tree='e' * 40),
                            dict(merged, source_tree='e' * 40),
                            dict(candidate, source_ref=f'refs/heads/mc/{other_group}')):
                    with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                        writer.selected_policy_files(policy, bad)

    def test_maintenance_data_only_admission_rejects_fallback_and_wrong_controls(self):
        for branch in sorted(writer.MAINTENANCE_BRANCHES):
            with self.subTest(branch=branch):
                fixture = Fixture()
                self.set_source(fixture, branch)
                policy = deepcopy(fixture.policy)
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    fixture.validate()
                files = {name: writer.digest(value) for name, value in fixture.files.items()}
                policy.update(schema=2, exact_sources=[{'ref': 'refs/heads/' + branch,
                              'tree': 'b' * 40, 'files': files}])
                if branch.startswith('fix/'):
                    policy['exact_sources'][0]['commit'] = 'a' * 40
                api = FakeAPI(fixture)
                receipt = writer.run_live(api, 123, 1, policy)
                self.assertEqual(receipt['source_ref'], 'refs/heads/' + branch)
                self.assertFalse(receipt['submitted'])
                self.assertEqual(api.posts, [])
                for changed in ('workflow', 'helper', 'artifact', 'tree'):
                    with self.subTest(changed=changed):
                        f = Fixture()
                        self.set_source(f, branch)
                        bad_api = FakeAPI(f)
                        if changed == 'workflow':
                            bad_api.files[writer.PRODUCER_PATH] = b'wrong workflow'
                        elif changed == 'helper':
                            bad_api.files['scripts/generate_dependency_snapshot.py'] = b'wrong helper'
                        elif changed == 'artifact':
                            f.artifact['name'] = 'pr94-dependency-snapshot-123-1'
                        else:
                            f.provenance['source_tree'] = 'c' * 40
                            f.refresh()
                            bad_api = FakeAPI(f)
                        with self.assertRaises(ValueError):
                            writer.run_live(bad_api, 123, 1, policy)
                        self.assertEqual(bad_api.posts, [])

    def test_26_3_report_followup_admits_only_the_reviewed_base_tree(self):
        policy = json.loads((SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json').read_text())
        writer.validate_policy(policy)
        ref = 'refs/heads/mc/26.3'
        tree = 'c5dd755e0c333f15e4e3b38879a228d9279c0f81'
        reviewed = {
            writer.PRODUCER_PATH: 'bf47cfa4a25a4db5fe18817b16490493a2de274c70a2ab13e998f7b26dbdc793',
            'scripts/generate_dependency_snapshot.py':
                '61d72b744d1c035d52176210600e7ab526684e0a9da0478bfc3d0756084d8875',
        }
        self.assertEqual([entry for entry in policy['exact_sources']
                          if entry['ref'] == ref and entry['tree'] == tree],
                         [{'ref': ref, 'tree': tree, 'files': reviewed}])
        identity = {'source_ref': ref, 'source_commit': 'a' * 40, 'source_tree': tree}
        self.assertEqual(writer.selected_policy_files(policy, identity), reviewed)
        for changed in (dict(identity, source_tree='b' * 40),
                        dict(identity, source_ref='refs/heads/fix/maintenance-26.3-verifier-safety'),
                        dict(identity, source_ref='refs/heads/codex/maintenance-26.3-reports-20261215')):
            with self.subTest(identity=changed):
                self.assertEqual(writer.selected_policy_files(policy, changed), policy['files'])

    def test_26_3_followup_still_binds_tree_and_both_control_files(self):
        tree = 'c5dd755e0c333f15e4e3b38879a228d9279c0f81'
        helper = 'scripts/generate_dependency_snapshot.py'
        fixture = Fixture()
        policy = deepcopy(fixture.policy)
        fixture.files[helper] = b'reviewed followup helper\n'
        self.set_source(fixture, 'mc/26.3', tree=tree)
        policy.update(schema=2, exact_sources=[{
            'ref': 'refs/heads/mc/26.3', 'tree': tree,
            'files': {name: writer.digest(value) for name, value in fixture.files.items()},
        }])
        api = FakeAPI(fixture)
        receipt = writer.run_live(api, 123, 1, policy)
        self.assertFalse(receipt['submitted'])
        self.assertFalse(receipt['repository_dependency_indexing_verified'])
        self.assertFalse(receipt['publication_ready'])
        self.assertEqual(receipt['source_ref'], 'refs/heads/mc/26.3')
        self.assertEqual(receipt['source_tree'], tree)
        self.assertEqual(api.posts, [])
        unadmitted = Fixture()
        self.set_source(unadmitted, 'codex/maintenance-26.3-reports-20261215', tree=tree)
        unadmitted_api = FakeAPI(unadmitted)
        with self.assertRaisesRegex(ValueError, 'source workflow path or branch is not admitted'):
            writer.run_live(unadmitted_api, 123, 1, policy)
        self.assertEqual(unadmitted_api.posts, [])
        for changed in ('tree', 'workflow', 'helper'):
            with self.subTest(changed=changed):
                altered = Fixture()
                altered.files[helper] = b'reviewed followup helper\n'
                self.set_source(altered, 'mc/26.3', tree=tree)
                if changed == 'tree':
                    altered.provenance['source_tree'] = 'b' * 40
                    altered.refresh()
                bad_api = FakeAPI(altered)
                if changed == 'workflow':
                    bad_api.files[writer.PRODUCER_PATH] += b'changed\n'
                elif changed == 'helper':
                    bad_api.files[helper] += b'changed\n'
                with self.assertRaisesRegex(ValueError, 'product producer control file is not the reviewed version'):
                    writer.run_live(bad_api, 123, 1, policy)
                self.assertEqual(bad_api.posts, [])

    def test_maintenance_policy_refuses_candidate_without_commit(self):
        fixture = Fixture()
        policy = deepcopy(fixture.policy)
        policy.update(schema=2, exact_sources=[{'ref': 'refs/heads/fix/maintenance-1.21.11-verifier-safety',
                      'tree': 'b' * 40, 'files': deepcopy(fixture.policy['files'])}])
        with self.assertRaisesRegex(ValueError, 'requires an exact commit'):
            writer.validate_policy(policy)

    def test_maintenance_policy_refuses_more_than_seventeen_sources(self):
        policy = deepcopy(self.fixture.policy)
        sources = [{'ref': 'refs/heads/mc/1.21.11', 'tree': f'{number:040x}',
                    'files': deepcopy(policy['files'])} for number in range(1, 19)]
        policy.update(schema=2, exact_sources=sources[:-1])
        writer.validate_policy(policy)
        policy['exact_sources'].append(sources[-1])
        with self.assertRaisesRegex(ValueError, 'invalid exact producer sources'):
            writer.validate_policy(policy)

    def successor_policy(self, fixture):
        policy = deepcopy(fixture.policy)
        policy['schema'] = 2
        files = deepcopy(policy['files'])
        files['scripts/generate_dependency_snapshot.py'] = writer.digest(b'new reviewed helper\n')
        policy['exact_sources'] = [
            {'ref': 'refs/heads/fix/maintenance-26.3-verifier-safety',
             'commit': 'a' * 40, 'tree': 'b' * 40, 'files': files},
            {'ref': 'refs/heads/mc/26.3', 'tree': 'b' * 40, 'files': deepcopy(files)}]
        return policy

    def set_source(self, fixture, branch, commit='a' * 40, tree='b' * 40):
        ref = 'refs/heads/' + branch
        fixture.run.update(head_branch=branch, head_sha=commit)
        fixture.provenance.update(source_ref=ref, source_commit=commit,
                                  controller_commit=commit, source_tree=tree)
        fixture.snapshot.update(ref=ref, sha=commit)
        fixture.snapshot['job']['correlator'] = writer.correlator(ref)
        fixture.refresh()

    def test_successor_policy_retains_original_producer_coverage(self):
        for branch in sorted(writer.BRANCHES):
            with self.subTest(branch=branch):
                fixture = Fixture()
                policy = self.successor_policy(fixture)
                self.set_source(fixture, branch, tree='d' * 40)
                api = FakeAPI(fixture)
                receipt = writer.run_live(api, 123, 1, policy)
                self.assertEqual(receipt['source_ref'], 'refs/heads/' + branch)
                self.assertTrue(receipt['live_source_verified'])
                self.assertEqual(api.posts, [])

    def test_exact_successor_and_merged_tree_are_source_bound(self):
        for branch, commit in (('fix/maintenance-26.3-verifier-safety', 'a' * 40),
                               ('mc/26.3', 'd' * 40)):
            with self.subTest(branch=branch):
                fixture = Fixture()
                policy = self.successor_policy(fixture)
                fixture.files['scripts/generate_dependency_snapshot.py'] = b'new reviewed helper\n'
                self.set_source(fixture, branch, commit=commit)
                api = FakeAPI(fixture)
                receipt = writer.run_live(api, 123, 1, policy)
                self.assertEqual(receipt['source_commit'], commit)
                self.assertEqual(receipt['source_tree'], 'b' * 40)
                self.assertEqual(receipt['source_ref'], 'refs/heads/' + branch)
                self.assertEqual(api.posts, [])

    def test_successor_rejects_wrong_identity_or_control_bytes(self):
        cases = [
            ('wrong commit', 'fix/maintenance-26.3-verifier-safety', 'd' * 40, 'b' * 40, b'new reviewed helper\n'),
            ('wrong tree', 'fix/maintenance-26.3-verifier-safety', 'a' * 40, 'd' * 40, b'new reviewed helper\n'),
            ('wrong base tree', 'mc/26.3', 'a' * 40, 'd' * 40, b'new reviewed helper\n'),
            ('wrong helper', 'fix/maintenance-26.3-verifier-safety', 'a' * 40, 'b' * 40, b'another helper\n')]
        for label, branch, commit, tree, helper in cases:
            with self.subTest(label=label):
                fixture = Fixture()
                policy = self.successor_policy(fixture)
                fixture.files['scripts/generate_dependency_snapshot.py'] = helper
                self.set_source(fixture, branch, commit=commit, tree=tree)
                api = FakeAPI(fixture)
                with self.assertRaisesRegex(ValueError, 'producer control file is not the reviewed version'):
                    writer.run_live(api, 123, 1, policy)
                self.assertEqual(api.posts, [])

    def test_successor_policy_rejects_ambiguous_or_broadened_sources(self):
        def duplicate(policy):
            policy['exact_sources'].append(deepcopy(policy['exact_sources'][0]))
        mutations = [
            lambda p: p.update(schema=1),
            lambda p: p.update(exact_sources=[]),
            lambda p: p['exact_sources'][0].update(ref='refs/heads/main'),
            lambda p: p['exact_sources'][0].update(ref=[]),
            lambda p: p['exact_sources'][0].update(tree='0' * 40),
            lambda p: p['exact_sources'][0].update(commit='0' * 40),
            lambda p: p['exact_sources'][0].update(unexpected=True),
            lambda p: p['exact_sources'][0]['files'].pop(writer.PRODUCER_PATH),
            lambda p: p['exact_sources'][0]['files'].update({'extra': 'a' * 64}),
            lambda p: p['exact_sources'][0]['files'].update({writer.PRODUCER_PATH: 'f' * 64}),
            duplicate]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                policy = self.successor_policy(Fixture())
                mutate(policy)
                with self.assertRaises(ValueError):
                    writer.validate_policy(policy)

    def test_live_dry_run_checks_control_files_without_posting(self):
        api = FakeAPI(self.fixture)
        receipt = writer.run_live(api, 123, 1, self.fixture.policy)
        self.assertTrue(receipt['live_source_verified'])
        self.assertTrue(receipt['submission_admitted'])
        self.assertFalse(receipt['submitted'])
        self.assertFalse(receipt['publication_ready'])
        self.assertFalse(receipt['repository_dependency_indexing_verified'])
        self.assertEqual(receipt['counts'], {'manifests': 1, 'dependencies': 1, 'edges': 0})
        self.assertEqual(len(receipt['reviewed_control_files']), 2)
        self.assertEqual(api.posts, [])

    def test_live_submission_sends_only_the_original_validated_snapshot(self):
        api = FakeAPI(self.fixture)
        receipt = writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
        self.assertEqual(api.posts, [self.fixture.snapshot_raw])
        self.assertTrue(receipt['submitted'])
        self.assertFalse(receipt['publication_ready'])
        self.assertFalse(receipt['repository_dependency_indexing_verified'])

    def test_admitted_push_path_variants_submit_the_original_snapshot(self):
        for branch in sorted(writer.BRANCHES):
            for suffix in ('', '@' + branch, '@refs/heads/' + branch):
                with self.subTest(branch=branch, suffix=suffix):
                    f = Fixture()
                    f.run.update(head_branch=branch, path=writer.PRODUCER_PATH + suffix)
                    f.provenance['source_ref'] = 'refs/heads/' + branch
                    f.snapshot['ref'] = f.provenance['source_ref']
                    f.snapshot['job']['correlator'] = writer.correlator(f.snapshot['ref'])
                    f.refresh()
                    api = FakeAPI(f)
                    receipt = writer.run_live(api, 123, 1, f.policy, submit=True)
                    self.assertTrue(receipt['submission_admitted'])
                    self.assertTrue(receipt['submitted'])
                    self.assertEqual(api.posts, [f.snapshot_raw])

    def test_unmatched_workflow_paths_refuse_before_download(self):
        for path in (writer.PRODUCER_PATH + '@main',
                     writer.PRODUCER_PATH + '@refs/heads/main',
                     writer.PRODUCER_PATH + '@fix/maintenance-26.3-verifier-safety',
                     writer.PRODUCER_PATH + '@refs/heads/fix/maintenance-26.3-verifier-safety',
                     writer.PRODUCER_PATH + '@mc/26.3-extra',
                     '.github/workflows/ci.yml@mc/26.3', None, 42, [], {}):
            with self.subTest(path=path):
                f = Fixture()
                f.run['path'] = path
                api = FakeAPI(f)
                with self.assertRaisesRegex(ValueError, 'source workflow path or branch is not admitted'):
                    writer.run_live(api, 123, 1, f.policy, submit=True)
                self.assertFalse(any(kind == 'DOWNLOAD' for kind, _ in api.calls))
                self.assertEqual(api.posts, [])

    def test_matching_workflow_suffix_does_not_admit_unknown_branches(self):
        branch = 'unreviewed/topic'
        for suffix in ('', '@' + branch, '@refs/heads/' + branch):
            with self.subTest(suffix=suffix):
                f = Fixture()
                f.run.update(head_branch=branch, path=writer.PRODUCER_PATH + suffix)
                api = FakeAPI(f)
                with self.assertRaisesRegex(ValueError, 'source workflow path or branch is not admitted'):
                    writer.run_live(api, 123, 1, f.policy, submit=True)
                self.assertFalse(any(kind == 'DOWNLOAD' for kind, _ in api.calls))
                self.assertEqual(api.posts, [])

    def test_failed_nonpush_fork_and_unknown_branch_runs_refuse_before_download(self):
        mutations = [('conclusion', 'failure'), ('status', 'in_progress'),
                     ('event', 'pull_request'), ('head_branch', 'unreviewed/topic'),
                     ('path', '.github/workflows/ci.yml'), ('run_attempt', 2),
                     ('head_repository', {'full_name': 'someone/else', 'id': 77})]
        for key, value in mutations:
            with self.subTest(field=key):
                f = Fixture()
                f.run[key] = value
                api = FakeAPI(f)
                with self.assertRaises(ValueError):
                    writer.run_live(api, 123, 1, f.policy, submit=True)
                self.assertFalse(any(kind == 'DOWNLOAD' for kind, _ in api.calls))
                self.assertFalse(api.posts)

    def test_wrong_artifact_digest_attempt_and_source_binding_are_refused(self):
        mutations = [
            lambda a: a.update(digest='sha256:' + '0' * 64),
            lambda a: a.update(name='pr94-dependency-snapshot-123-2'),
            lambda a: a.update(expired=True),
            lambda a: a['workflow_run'].update(head_sha='d' * 40),
            lambda a: a['workflow_run'].update(repository_id=77)]
        for change in mutations:
            with self.subTest(change=change):
                f = Fixture()
                change(f.artifact)
                with self.assertRaises(ValueError):
                    f.validate()

    def test_only_the_two_expected_regular_data_members_are_accepted(self):
        for extra_name in ('notes.txt', 'snapshot.json'):
            with self.subTest(extra_name=extra_name):
                f = Fixture()
                self.assertEqual(f.validate()[0], f.snapshot_raw)
                entries = [('snapshot.json', f.snapshot_raw),
                           ('provenance.json', json_bytes(f.provenance)),
                           (extra_name, f.snapshot_raw)]
                f.refresh(entries=entries)
                with self.assertRaisesRegex(ValueError, '^unexpected dependency artifact entries$'):
                    f.validate()

    def test_null_and_nondictionary_artifact_bindings_are_refused(self):
        for binding in (None, [], 'invalid binding', 42, False):
            with self.subTest(binding=binding):
                f = Fixture()
                f.artifact['workflow_run'] = binding
                api = FakeAPI(f)
                with self.assertRaisesRegex(ValueError, '^artifact source run differs$'):
                    writer.run_live(api, 123, 1, f.policy, submit=True)
                self.assertEqual(api.posts, [])

    def test_snapshot_digest_and_source_boundaries_must_match(self):
        f = self.fixture
        for field, value in [('snapshot_sha256', '0' * 64),
                             ('source_after_sha256', 'd' * 64), ('source_files', 0)]:
            with self.subTest(field=field):
                f = Fixture()
                f.provenance[field] = value
                entries = [('snapshot.json', f.snapshot_raw),
                           ('provenance.json', json_bytes(f.provenance))]
                f.refresh(entries=entries)
                with self.assertRaises(ValueError):
                    f.validate()

    def test_snapshot_cannot_be_relabelled_as_default_branch_or_another_source(self):
        for field, value in [('ref', 'refs/heads/main'), ('sha', 'd' * 40)]:
            with self.subTest(field=field):
                f = Fixture()
                f.snapshot[field] = value
                f.refresh()
                with self.assertRaises(ValueError):
                    f.validate()

    def test_snapshot_job_and_detector_identity_are_checked(self):
        changes = [
            lambda s: s['job'].update(id='another-run'),
            lambda s: s['job'].update(correlator='another-correlator'),
            lambda s: s['job'].update(html_url='https://example.com/another-run'),
            lambda s: s['detector'].update(name='another-detector')]
        for change in changes:
            with self.subTest(change=change):
                f = Fixture()
                change(f.snapshot)
                f.refresh()
                with self.assertRaises(ValueError):
                    f.validate()

    def test_empty_graph_and_unresolved_edge_are_refused(self):
        for change in [
            lambda s: s.update(manifests={}),
            lambda s: s['manifests']['fixture']['resolved'].clear(),
            lambda s: s['manifests']['fixture']['resolved']['com.example:fixture:1.0'].update(
                dependencies=['com.example:absent:1.0'])]:
            with self.subTest(change=change):
                f = Fixture()
                change(f.snapshot)
                f.refresh()
                with self.assertRaises(ValueError):
                    f.validate()

    def test_json_duplicate_keys_nonfinite_numbers_and_nested_metadata_refuse(self):
        for raw in (b'{"schema":1,"schema":2}', b'{"value":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                writer.bounded_json(raw)
        f = self.fixture
        f.snapshot['metadata'] = {'nested': {'ordinary': 'data'}}
        f.refresh()
        with self.assertRaises(ValueError):
            f.validate()

    def test_old_snapshot_and_late_artifact_do_not_count_as_this_run(self):
        f = self.fixture
        f.snapshot['scanned'] = '2026-12-12T10:01:00Z'
        f.refresh()
        with self.assertRaises(ValueError):
            f.validate()
        f = Fixture()
        f.artifact['created_at'] = '2026-12-14T10:01:00Z'
        with self.assertRaises(ValueError):
            f.validate()

    def test_changed_product_tip_or_commit_tree_refuses_before_post(self):
        for field in ('branch_sha', 'tree'):
            with self.subTest(field=field):
                api = FakeAPI(self.fixture)
                setattr(api, field, 'd' * 40)
                with self.assertRaises(ValueError):
                    writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
                self.assertEqual(api.posts, [])

    def test_modified_producer_control_file_refuses_before_post(self):
        for path in self.fixture.files:
            with self.subTest(path=path):
                api = FakeAPI(self.fixture)
                api.files[path] += b'changed configuration\n'
                with self.assertRaises(ValueError):
                    writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
                self.assertEqual(api.posts, [])

    def test_second_attempt_starting_during_validation_refuses_before_post(self):
        api = FakeAPI(self.fixture)
        api.second_attempt = 2
        with self.assertRaises(ValueError):
            writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
        self.assertEqual(api.posts, [])

    def test_branch_moving_during_validation_refuses_before_post(self):
        api = FakeAPI(self.fixture)
        api.second_branch_sha = 'd' * 40
        with self.assertRaises(ValueError):
            writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
        self.assertEqual(api.posts, [])

    def test_duplicate_matching_artifact_is_not_selected_ambiguously(self):
        api = FakeAPI(self.fixture)
        another = deepcopy(self.fixture.artifact)
        another['id'] = 999
        api.extra_artifacts.append(another)
        with self.assertRaises(ValueError):
            writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
        self.assertEqual(api.posts, [])

    def test_policy_requires_both_reviewed_control_files(self):
        for change in [
            lambda p: p['files'].pop('scripts/generate_dependency_snapshot.py'),
            lambda p: p.update(workflow_path='.github/workflows/another.yml')]:
            with self.subTest(change=change):
                policy = deepcopy(self.fixture.policy)
                change(policy)
                with self.assertRaises(ValueError):
                    writer.validate_policy(policy)

    def test_isolated_pilot_has_explicit_distinct_identity_and_no_production_admission(self):
        f = self.fixture
        f.run.update(path=writer.SMOKE_PATH, head_branch=writer.SMOKE_BRANCH, name='Dependency split verification')
        f.provenance.update(mode='isolated-pilot', source_commit='d' * 40,
                            source_ref='refs/heads/round28-pr94-candidate')
        f.snapshot.update(sha='d' * 40, ref='refs/heads/round28-pr94-candidate')
        f.snapshot['job']['correlator'] = writer.correlator(f.snapshot['ref'])
        f.refresh()
        for suffix in ('', '@' + writer.SMOKE_BRANCH, '@refs/heads/' + writer.SMOKE_BRANCH):
            with self.subTest(suffix=suffix):
                f.run['path'] = writer.SMOKE_PATH + suffix
                _, provenance, counts = f.validate(smoke_source=('d' * 40, f.snapshot['ref']))
                receipt = writer.make_receipt(f.run, f.artifact, provenance, counts, live=False)
                self.assertNotEqual(receipt['controller_commit'], receipt['source_commit'])
                self.assertFalse(receipt['submitted'])
                self.assertFalse(receipt['submission_admitted'])
                self.assertFalse(receipt['live_source_verified'])
                with self.assertRaises(ValueError):
                    f.validate()
                with self.assertRaises(ValueError):
                    f.validate(smoke_source=('e' * 40, f.snapshot['ref']))
        for suffix in ('@main', '@refs/heads/main', '@mc/26.3'):
            with self.subTest(rejected_suffix=suffix):
                f.run['path'] = writer.SMOKE_PATH + suffix
                with self.assertRaisesRegex(ValueError, 'source workflow path or branch is not admitted'):
                    f.validate(smoke_source=('d' * 40, f.snapshot['ref']))

    def test_offline_cli_null_binding_reports_normal_refusal(self):
        f = self.fixture
        f.artifact['workflow_run'] = None
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, value in (('policy', f.policy), ('run', f.run), ('artifact', f.artifact)):
                (root / (name + '.json')).write_bytes(json_bytes(value))
            (root / 'data.zip').write_bytes(f.raw)
            result = subprocess.run(
                [sys.executable, str(SCRIPT), '--producer-policy', str(root / 'policy.json'),
                 '--output', str(root / 'receipt.json'), '--expected-run-attempt', '1',
                 '--archive', str(root / 'data.zip'), '--run-metadata', str(root / 'run.json'),
                 '--artifact-metadata', str(root / 'artifact.json')],
                capture_output=True, text=True, check=False, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stderr, 'Dependency submission refused: artifact source run differs\n')
            self.assertEqual(result.stdout, '')
            self.assertFalse((root / 'receipt.json').exists())

    def test_offline_cli_cannot_enable_submission(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'policy.json').write_bytes(json_bytes(self.fixture.policy))
            arguments = ['writer', '--producer-policy', str(root / 'policy.json'),
                         '--output', str(root / 'receipt.json'), '--expected-run-attempt', '1',
                         '--archive', str(root / 'data.zip'), '--run-metadata', str(root / 'run.json'),
                         '--artifact-metadata', str(root / 'artifact.json'), '--submit']
            with mock.patch.object(sys, 'argv', arguments), mock.patch.object(writer, 'GitHub') as api:
                with self.assertRaises(ValueError):
                    writer.main()
                api.assert_not_called()
            self.assertFalse((root / 'receipt.json').exists())

    def test_archive_and_json_byte_limits_are_enforced(self):
        with self.assertRaises(ValueError):
            writer.validate_bundle(b' ' * (writer.MAX_ARCHIVE + 1), self.fixture.run,
                                   self.fixture.artifact, 1, self.fixture.policy)
        with self.assertRaises(ValueError):
            writer.bounded_json(b'{"ordinary":"data"}', limit=5)

    def test_api_metadata_can_contain_normal_multiline_commit_messages(self):
        value = writer.bounded_json(json_bytes({'message': 'first line\nsecond line'}))
        self.assertEqual(value['message'], 'first line\nsecond line')

    def test_valid_graph_counts_edges_across_manifests_and_preserves_payload(self):
        f = self.fixture
        first = f.snapshot['manifests']['fixture']
        child = 'com.example:transitive:2.0'
        first['resolved']['com.example:fixture:1.0']['dependencies'] = [child]
        first['resolved'][child] = {'package_url': 'pkg:maven/com.example/transitive@2.0',
                                    'relationship': 'indirect', 'scope': 'runtime'}
        f.snapshot['manifests']['second'] = {
            'name': 'second', 'resolved': {child: deepcopy(first['resolved'][child])}}
        f.snapshot['metadata'] = {'fixture': True, 'optional': None}
        raw = json.dumps(f.snapshot, indent=2).encode() + b'\n'
        f.refresh(snapshot_raw=raw)
        payload, provenance, counts = f.validate()
        self.assertEqual(payload, raw)
        self.assertEqual(provenance['snapshot_sha256'], writer.digest(raw))
        self.assertEqual(counts, {'manifests': 2, 'dependencies': 3, 'edges': 1})

    def test_manifest_bound_accepts_eight_and_refuses_nine(self):
        f = self.fixture
        fixture = f.snapshot['manifests']['fixture']
        for index in range(7):
            name = f'fixture-{index}'
            f.snapshot['manifests'][name] = {**fixture, 'name': name}
        f.refresh()
        _, _, counts = f.validate()
        self.assertEqual(counts, {'manifests': 8, 'dependencies': 8, 'edges': 0})
        f.snapshot['manifests']['extra'] = {**fixture, 'name': 'extra'}
        f.refresh()
        with self.assertRaisesRegex(ValueError, 'manifest collection is empty or oversized'):
            f.validate()

    def test_offline_cli_writes_receipt_without_constructing_live_api(self):
        f = self.fixture
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, value in (('policy', f.policy), ('run', f.run), ('artifact', f.artifact)):
                (root / (name + '.json')).write_bytes(json_bytes(value))
            (root / 'data.zip').write_bytes(f.raw)
            output = root / 'receipts/receipt.json'
            arguments = ['writer', '--producer-policy', str(root / 'policy.json'),
                         '--output', str(output), '--expected-run-attempt', '1',
                         '--archive', str(root / 'data.zip'), '--run-metadata', str(root / 'run.json'),
                         '--artifact-metadata', str(root / 'artifact.json')]
            with (mock.patch.object(sys, 'argv', arguments),
                  mock.patch.object(writer, 'GitHub') as api,
                  mock.patch('sys.stdout', new_callable=io.StringIO)):
                writer.main()
            api.assert_not_called()
            receipt = json.loads(output.read_bytes())
            self.assertEqual(receipt['source_commit'], f.snapshot['sha'])
            self.assertEqual(receipt['artifact_digest'], f.artifact['digest'])
            self.assertEqual(receipt['counts'], {'manifests': 1, 'dependencies': 1, 'edges': 0})
            for field in ('live_source_verified', 'submission_admitted', 'submitted'):
                self.assertIs(receipt[field], False, field)

    def test_live_cli_records_accepted_snapshot_without_claiming_indexing(self):
        f = self.fixture
        metadata = FakeAPI(f)
        api = writer.GitHub('synthetic-unit-test-token')
        accepted = {'id': 789, 'result': 'ACCEPTED',
                    'message': 'Snapshot created without updating repository dependencies.'}
        response = io.BytesIO(json_bytes(accepted))
        response.status = 201
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / 'policy.json'
            policy.write_bytes(json_bytes(f.policy))
            output = root / 'receipts/receipt.json'
            arguments = ['writer', '--producer-policy', str(policy), '--output', str(output),
                         '--run-id', '123', '--expected-run-attempt', '1', '--submit']
            with (mock.patch.object(sys, 'argv', arguments),
                  mock.patch.object(writer, 'GitHub', return_value=api),
                  mock.patch.object(api, 'get', side_effect=metadata.get),
                  mock.patch.object(api, 'download', side_effect=metadata.download),
                  mock.patch.object(api.opener, 'open', return_value=response) as send,
                  mock.patch('sys.stdout', new_callable=io.StringIO) as stdout):
                writer.main()
            send.assert_called_once()
            request = send.call_args.args[0]
            self.assertEqual(request.get_method(), 'POST')
            self.assertEqual(request.full_url, writer.API + 'dependency-graph/snapshots')
            self.assertEqual(request.data, f.snapshot_raw)
            receipt = json.loads(output.read_bytes())
            self.assertEqual(receipt['submission_response'], accepted)
            self.assertEqual(receipt['source_commit'], f.snapshot['sha'])
            self.assertEqual(receipt['source_ref'], f.snapshot['ref'])
            for field in ('live_source_verified', 'submission_admitted', 'submitted'):
                self.assertIs(receipt[field], True, field)
            for field in ('repository_dependency_indexing_verified', 'publication_ready'):
                self.assertIs(receipt[field], False, field)
            self.assertIs(json.loads(stdout.getvalue())['submitted'], True)

    def test_submission_requires_created_status_and_accepted_result(self):
        api = writer.GitHub('synthetic-unit-test-token')
        raw = self.fixture.snapshot_raw
        for status, body, reason in (
                (200, {'result': 'SUCCESS'}, 'snapshot submission was not created'),
                (200, {'result': 'ACCEPTED'}, 'snapshot submission was not created'),
                (202, {'result': 'ACCEPTED'}, 'snapshot submission was not created'),
                (201, {'result': 'INVALID'}, 'snapshot submission was not accepted'),
                (201, {'result': 'FAILURE'}, 'snapshot submission was not accepted'),
                (201, {'result': 'UNKNOWN'}, 'snapshot submission was not accepted'),
                (201, {'result': None}, 'snapshot submission was not accepted'),
                (201, {}, 'snapshot submission was not accepted'),
                (201, {'result': 'SUCCESS'}, None),
                (201, {'result': 'ACCEPTED'}, None)):
            body = {'id': 789, **body}
            with self.subTest(status=status, body=body):
                response = io.BytesIO(json_bytes(body))
                response.status = status
                with mock.patch.object(api.opener, 'open', return_value=response) as send:
                    if reason:
                        with self.assertRaisesRegex(ValueError, reason):
                            api.submit(raw)
                    else:
                        self.assertEqual(api.submit(raw), body)
                send.assert_called_once()
                request = send.call_args.args[0]
                self.assertEqual(request.get_method(), 'POST')
                self.assertEqual(request.full_url, writer.API + 'dependency-graph/snapshots')
                self.assertEqual(request.get_header('Content-type'), 'application/json')
                self.assertEqual(request.data, raw)

    def test_storage_redirect_does_not_receive_api_authorization(self):
        requests = []
        class Opener:
            def open(self, request, timeout):
                requests.append(request)
                if len(requests) == 1:
                    raise HTTPError(request.full_url, 302, 'Found',
                                    {'Location': 'https://artifacts.example.com/signed.zip'}, None)
                return io.BytesIO(b'bounded archive bytes')
        api = writer.GitHub('synthetic-unit-test-token')
        api.opener = Opener()
        self.assertEqual(api.download(456), b'bounded archive bytes')
        self.assertTrue(requests[0].get_header('Authorization'))
        self.assertIsNone(requests[1].get_header('Authorization'))
        self.assertTrue(requests[0].full_url.startswith(writer.API))


if __name__ == '__main__':
    unittest.main()
