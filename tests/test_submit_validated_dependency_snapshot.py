"""Ordinary data-boundary tests for the trusted dependency writer.

Fixtures are inert JSON/ZIP bytes and a fake API. No network requests, product
code, credentials, vulnerability reproduction or inherited suites are executed.
"""
import ast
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
        self.latest_attempt = None
        self.historical_override = None
        self.historical_recheck_override = None
        self.attempt_reads = 0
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
            if self.latest_attempt is not None:
                result['run_attempt'] = self.latest_attempt
            if self.run_reads == 2 and self.second_attempt is not None:
                result['run_attempt'] = self.second_attempt
            return result
        if path == 'actions/runs/123/attempts/1':
            self.attempt_reads += 1
            result = deepcopy(f.run)
            if self.historical_override is not None:
                result.update(self.historical_override)
            if self.attempt_reads == 2 and self.historical_recheck_override is not None:
                result.update(self.historical_recheck_override)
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

    def download(self, artifact_id, *, limit=writer.MAX_ARCHIVE):
        self.calls.append(('DOWNLOAD', artifact_id))
        if artifact_id != self.fixture.artifact['id']:
            raise AssertionError('another artifact requested')
        if len(self.fixture.raw) > limit:
            raise AssertionError('synthetic artifact exceeds requested limit')
        return self.fixture.raw

    def submit(self, raw):
        self.posts.append(raw)
        return {'id': 789, 'result': 'SUCCESS',
                'message': 'Snapshot accepted; non-default branch indexing is not established.'}


class DataOnlyWriterTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()

    def fixture_http_error(self, url, status, message, headers=None, body=None):
        # Injected failures bypass the transport that owns real response streams.
        error = HTTPError(url, status, message, headers, body)
        self.addCleanup(error.close)
        return error

    def retry_fixture(self):
        f = self.fixture
        api = FakeAPI(f)
        with mock.patch('sys.stderr', new_callable=io.StringIO) as log:
            accepted = writer.run_live(api, 123, 1, f.policy, submit=True)
        line = log.getvalue().split('Dependency submission acceptance: ', 1)[1]
        checkpoint = json.loads(line)
        self.assertEqual(checkpoint['snapshot_id'], accepted['submission_response']['id'])
        self.assertEqual(checkpoint['snapshot_sha256'], accepted['snapshot_sha256'])
        self.assertEqual(checkpoint['source_run_id'], 123)
        self.assertNotIn('message', checkpoint)
        self.assertEqual(len(api.posts), 1)
        controller = {'id': 456, 'run_attempt': 2, 'head_sha': 'c' * 40,
                      'head_branch': 'main', 'event': 'workflow_run', 'path': writer.WRITER_PATH,
                      'repository': deepcopy(f.run['repository']),
                      'head_repository': deepcopy(f.run['head_repository'])}
        artifact = {'id': 999, 'name': 'dependency-submission-receipt-123-1', 'expired': False,
                    'workflow_run': {'id': 456, 'head_sha': 'c' * 40, 'head_branch': 'main',
                                     'repository_id': writer.REPOSITORY_ID,
                                     'head_repository_id': writer.REPOSITORY_ID}}
        return accepted, controller, artifact

    def recover_with(self, accepted, controller, artifact, *, missing=False, corrupt=False,
                     branch_sha=None, writer_attempt=2, expired_source=False,
                     missing_source=False, writer_script_changed=False, writer_workflow_changed=False,
                     source_download_status=None, latest_attempt=None, historical_override=None,
                     historical_recheck_override=None, submit=True, cli_admission=False):
        f = self.fixture
        api = FakeAPI(f)
        api.latest_attempt = latest_attempt
        api.historical_override = historical_override
        api.historical_recheck_override = historical_recheck_override
        if branch_sha is not None:
            api.branch_sha = branch_sha
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('dependency-submission-receipt.json', json_bytes(accepted))
        raw = stream.getvalue()
        artifact.update(size_in_bytes=len(raw), digest='sha256:' + writer.digest(raw))
        if corrupt:
            artifact['digest'] = 'sha256:' + '0' * 64
        original_get, original_download = api.get, api.download
        def get(path):
            if path == 'actions/runs/456':
                return controller
            if path == 'actions/runs/456/artifacts?per_page=100':
                return {'total_count': 0 if missing else 1, 'artifacts': [] if missing else [artifact]}
            if path == 'actions/runs/123/artifacts?per_page=100' and (expired_source or missing_source):
                item = dict(f.artifact, expired=True)
                return {'total_count': 0 if missing_source else 1, 'artifacts': [] if missing_source else [item]}
            if path == 'contents/' + writer.WRITER_PATH + '?ref=' + 'c' * 40:
                data = (SCRIPT.parents[1] / writer.WRITER_PATH).read_bytes() + (b'\n' if writer_workflow_changed else b'')
                return {'path': writer.WRITER_PATH, 'type': 'file', 'size': len(data),
                        'encoding': 'base64', 'content': base64.b64encode(data).decode()}
            if path == 'contents/scripts/submit_validated_dependency_snapshot.py?ref=' + 'c' * 40:
                data = SCRIPT.read_bytes() + (b'\n' if writer_script_changed else b'')
                return {'path': 'scripts/submit_validated_dependency_snapshot.py', 'type': 'file',
                        'size': len(data), 'encoding': 'base64', 'content': base64.b64encode(data).decode()}
            if path == 'actions/runs/456/attempts/1/jobs?per_page=100':
                return {'total_count': 1, 'jobs': [{'id': 321, 'name': 'submit', 'run_id': 456,
                    'run_attempt': 1, 'head_sha': 'c' * 40, 'status': 'completed',
                    'conclusion': 'failure', 'steps': [{'name': writer.WRITER_STEP,
                                                        'status': 'completed', 'conclusion': 'failure'}]}]}
            return original_get(path)
        def download(artifact_id, *, limit=writer.MAX_ARCHIVE):
            if artifact_id == 999:
                if len(raw) > limit:
                    raise AssertionError('synthetic receipt exceeds requested limit')
                return raw
            if source_download_status is not None:
                raise self.fixture_http_error('https://example.invalid/artifact', source_download_status,
                                              'synthetic error', {}, io.BytesIO(b''))
            return original_download(artifact_id, limit=limit)
        with mock.patch.object(api, 'get', side_effect=get), mock.patch.object(api, 'download', side_effect=download), mock.patch.object(api, 'submit') as post:
            try:
                if cli_admission:
                    with tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary)
                        policy = root / 'policy.json'
                        policy.write_bytes(json_bytes(f.policy))
                        output = root / 'admission-receipt.json'
                        args = [str(SCRIPT), '--run-id', '123', '--expected-run-attempt', '1',
                                '--producer-policy', str(policy), '--output', str(output),
                                '--writer-run-id', '456', '--writer-run-attempt', str(writer_attempt),
                                '--writer-sha', 'c' * 40]
                        with mock.patch.object(sys, 'argv', args), mock.patch.object(writer, 'GitHub', return_value=api), \
                                mock.patch('sys.stdout', new_callable=io.StringIO):
                            writer.main()
                        return json.loads(output.read_bytes())
                return writer.run_live(api, 123, 1, f.policy, submit=submit,
                                       writer_run=(456, writer_attempt, 'c' * 40))
            finally:
                post.assert_not_called()

    def test_writer_retry_recovers_verified_receipt_without_post(self):
        accepted, controller, artifact = self.retry_fixture()
        for path in (writer.WRITER_PATH, writer.WRITER_PATH + '@main', writer.WRITER_PATH + '@refs/heads/main'):
            controller['path'] = path
            with self.subTest(path=path):
                self.assertEqual(self.recover_with(accepted, controller, artifact), accepted)

    def test_writer_retry_recovers_original_acceptance_after_product_branch_advances(self):
        accepted, controller, artifact = self.retry_fixture()
        later_head = 'd' * 40
        self.assertNotEqual(accepted['source_commit'], later_head)
        self.assertEqual(self.recover_with(accepted, controller, artifact, branch_sha=later_head), accepted)
        with self.assertRaisesRegex(writer.Refusal, 'prior acceptance receipt unavailable'):
            self.recover_with(accepted, controller, artifact, branch_sha=later_head, missing=True)

    def test_many_retries_can_still_recover_an_existing_receipt(self):
        accepted, controller, artifact = self.retry_fixture()
        controller['run_attempt'] = writer.MAX_WRITER_ATTEMPTS + 1
        self.assertEqual(self.recover_with(accepted, controller, artifact,
                                           writer_attempt=controller['run_attempt']), accepted)

    def self_contained_receipt(self):
        api = FakeAPI(self.fixture)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch('sys.stderr', new_callable=io.StringIO):
            receipt = writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                      writer_run=(456, 1, 'c' * 40),
                                      post_intent=Path(directory) / 'intent')
        self.assertEqual(api.posts, [self.fixture.snapshot_raw])
        self.assertIn('retained_producer', receipt)
        _, controller, artifact = self.retry_fixture()
        return receipt, controller, artifact

    def test_expired_or_removed_producer_is_recovered_from_exact_retained_bytes(self):
        accepted, controller, artifact = self.self_contained_receipt()
        for options in ({'expired_source': True}, {'missing_source': True},
                        {'expired_source': True, 'branch_sha': 'd' * 40},
                        {'source_download_status': 404}, {'source_download_status': 410}):
            with self.subTest(options=options):
                self.assertEqual(self.recover_with(accepted, controller, artifact, **options), accepted)

    def test_historical_receipt_survives_a_new_producer_attempt_without_posting(self):
        accepted, controller, artifact = self.self_contained_receipt()
        for options in ({}, {'expired_source': True}, {'missing_source': True},
                        {'source_download_status': 410}):
            with self.subTest(options=options):
                self.assertEqual(self.recover_with(accepted, controller, deepcopy(artifact),
                                                   latest_attempt=2, **options), accepted)

    def test_full_rerun_read_only_admission_recovers_the_same_accepted_receipt(self):
        accepted, controller, artifact = self.self_contained_receipt()
        cases = ({'branch_sha': 'd' * 40}, {'latest_attempt': 2},
                 {'expired_source': True}, {'missing_source': True},
                 {'source_download_status': 410},
                 {'branch_sha': 'd' * 40, 'latest_attempt': 2, 'missing_source': True})
        for options in cases:
            with self.subTest(options=options):
                self.assertEqual(self.recover_with(accepted, controller, deepcopy(artifact),
                                                   submit=False, **options), accepted)
                self.assertEqual(self.recover_with(accepted, controller, deepcopy(artifact),
                                                   submit=True, **options), accepted)
        with self.assertRaisesRegex(writer.Refusal, 'writer workflow is not the reviewed retry contract'):
            self.recover_with(accepted, controller, artifact, submit=False, writer_workflow_changed=True)
        with self.assertRaisesRegex(writer.Refusal, 'writer receipt artifact digest differs'):
            self.recover_with(accepted, controller, artifact, submit=False, corrupt=True)

    def test_full_rerun_read_only_admission_cli_recovers_with_expired_source(self):
        accepted, controller, artifact = self.self_contained_receipt()
        self.assertEqual(self.recover_with(accepted, controller, artifact, submit=False,
                                          cli_admission=True, branch_sha='d' * 40,
                                          latest_attempt=2, expired_source=True), accepted)

    def test_historical_recovery_rejects_unbound_or_changed_attempt_metadata(self):
        accepted, controller, artifact = self.self_contained_receipt()
        mutations = ({'id': 124}, {'run_attempt': 2}, {'head_sha': 'd' * 40},
                     {'conclusion': 'failure'}, {'workflow_id': 556})
        for override in mutations:
            with self.subTest(override=override), self.assertRaises(writer.Refusal):
                self.recover_with(accepted, controller, deepcopy(artifact), latest_attempt=2,
                                  historical_override=override)
        for override in ({'head_sha': 'd' * 40}, {'workflow_id': 556}, {'run_attempt': 2}):
            with self.subTest(recheck=override), self.assertRaises(writer.Refusal):
                self.recover_with(accepted, controller, deepcopy(artifact), latest_attempt=2,
                                  historical_recheck_override=override)

    def test_historical_attempt_never_authorizes_a_new_post_after_producer_rerun(self):
        api, _, _ = self.no_post_retry()
        api.latest_attempt = 2
        with tempfile.TemporaryDirectory() as directory, \
                self.assertRaisesRegex(writer.Refusal, 'source run attempt differs'):
            writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                            writer_run=(456, 2, 'c' * 40), post_intent=Path(directory) / 'intent')
        self.assertEqual(api.posts, [])

    def test_expired_producer_never_falls_back_to_an_unbound_or_corrupt_receipt(self):
        accepted, controller, artifact = self.self_contained_receipt()
        mutations = (
            lambda receipt: receipt.pop('retained_producer'),
            lambda receipt: receipt['retained_producer'].update(archive_base64=base64.b64encode(b'broken').decode()),
            lambda receipt: receipt['retained_producer']['artifact'].update(id=998),
            lambda receipt: receipt['retained_producer']['artifact'].update(digest='sha256:' + '0' * 64),
            lambda receipt: receipt['retained_producer']['artifact'].update(expired=True),
            lambda receipt: receipt['retained_producer']['artifact']['workflow_run'].update(id=999),
            lambda receipt: receipt.update(source_tree='d' * 40),
            lambda receipt: receipt.update(submitted=False),
        )
        for index, mutate in enumerate(mutations):
            changed = deepcopy(accepted)
            mutate(changed)
            with self.subTest(case=index), self.assertRaises((writer.Refusal, ValueError, zipfile.BadZipFile)):
                self.recover_with(changed, controller, deepcopy(artifact), expired_source=True)
        with self.assertRaisesRegex(writer.Refusal, 'writer script differs'):
            self.recover_with(accepted, controller, artifact, expired_source=True, writer_script_changed=True)
        with self.assertRaisesRegex(writer.Refusal, 'writer workflow is not the reviewed retry contract'):
            self.recover_with(accepted, controller, artifact, expired_source=True, writer_workflow_changed=True)
        with self.assertRaisesRegex(writer.Refusal, 'writer receipt artifact digest differs'):
            self.recover_with(accepted, controller, artifact, expired_source=True, corrupt=True)
        with self.assertRaises(HTTPError):
            self.recover_with(accepted, controller, artifact, source_download_status=403)

    def test_retained_producer_archive_remains_strictly_bounded(self):
        accepted, _, _ = self.self_contained_receipt()
        accepted['retained_producer']['archive_base64'] = 'A' * (((writer.MAX_ARCHIVE + 2) // 3) * 4 + 4)
        with self.assertRaisesRegex(writer.Refusal, 'retained producer archive exceeds byte limit'):
            writer.unpack_retained_producer(accepted)

    def test_legacy_receipt_without_retained_source_refuses_after_expiry(self):
        accepted, controller, artifact = self.retry_fixture()
        self.assertNotIn('retained_producer', accepted)
        with self.assertRaisesRegex(writer.Refusal, 'does not contain the expired producer archive'):
            self.recover_with(accepted, controller, artifact, expired_source=True)

    def test_expired_source_cannot_authorize_a_new_post(self):
        api = FakeAPI(self.fixture)
        original_get = api.get
        def get(path):
            if path == 'actions/runs/123/artifacts?per_page=100':
                return {'total_count': 1, 'artifacts': [dict(self.fixture.artifact, expired=True)]}
            return original_get(path)
        api.get = get
        with self.assertRaisesRegex(writer.Refusal, 'artifact is unavailable'):
            writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
        self.assertEqual(api.posts, [])

    def test_writer_retry_without_receipt_or_with_wrong_digest_never_posts(self):
        accepted, controller, artifact = self.retry_fixture()
        for options, reason in (({'missing': True}, 'prior acceptance receipt unavailable'),
                                ({'corrupt': True}, 'writer receipt artifact digest differs')):
            with self.subTest(options=options), self.assertRaisesRegex(writer.Refusal, reason):
                self.recover_with(accepted, controller, artifact, **options)

    def test_writer_retry_rejects_untrusted_receipt_and_controller(self):
        accepted, controller, artifact = self.retry_fixture()
        for field, value in (('submitted', False), ('source_tree', 'd' * 40),
                             ('source_run_attempt', 2), ('snapshot_sha256', '1' * 64),
                             ('publication_ready', True), ('submission_response', {'result': 'FAILURE'})):
            with self.subTest(field=field), self.assertRaises(writer.Refusal):
                self.recover_with(dict(accepted, **{field: value}), controller, artifact)
        for field, value in (('path', writer.PRODUCER_PATH), ('head_sha', 'd' * 40), ('run_attempt', 1)):
            with self.subTest(field=field), self.assertRaisesRegex(writer.Refusal, 'writer retry identity differs'):
                self.recover_with(accepted, dict(controller, **{field: value}), artifact)
        wrong = dict(artifact, workflow_run=dict(artifact['workflow_run'], id=789))
        with self.assertRaisesRegex(writer.Refusal, 'writer receipt artifact identity differs'):
            self.recover_with(accepted, controller, wrong)

    def no_post_retry(self, *, attempt=2):
        f = self.fixture
        api = FakeAPI(f)
        workflow = (SCRIPT.parents[1] / writer.WRITER_PATH).read_bytes()
        api.writer_workflow = {'path': writer.WRITER_PATH, 'type': 'file', 'size': len(workflow),
                               'encoding': 'base64', 'content': base64.b64encode(workflow).decode()}
        controller = {'id': 456, 'run_attempt': attempt, 'head_sha': 'c' * 40,
                      'head_branch': 'main', 'event': 'workflow_run', 'path': writer.WRITER_PATH,
                      'repository': deepcopy(f.run['repository']),
                      'head_repository': deepcopy(f.run['head_repository'])}
        jobs = {n: {'total_count': 1, 'jobs': [{'id': 320 + n, 'name': 'submit',
                 'run_id': 456, 'run_attempt': n, 'head_sha': 'c' * 40,
                 'status': 'completed', 'conclusion': 'failure',
                 'steps': [{'name': writer.WRITER_STEP, 'status': 'completed',
                            'conclusion': 'skipped'}]}]} for n in range(1, attempt)}
        original_get = api.get
        def get(path):
            if path == 'actions/runs/456':
                return deepcopy(controller)
            if path == 'actions/runs/456/artifacts?per_page=100':
                return {'total_count': 0, 'artifacts': []}
            if path == 'contents/' + writer.WRITER_PATH + '?ref=' + 'c' * 40:
                return deepcopy(api.writer_workflow)
            for n, listing in jobs.items():
                if path == f'actions/runs/456/attempts/{n}/jobs?per_page=100':
                    return deepcopy(listing)
            return original_get(path)
        api.get = mock.Mock(side_effect=get)
        return api, controller, jobs

    def test_no_post_proof_pins_the_exact_writer_workflow(self):
        workflow = (SCRIPT.parents[1] / writer.WRITER_PATH).read_bytes()
        self.assertEqual(writer.digest(workflow), writer.WRITER_WORKFLOW_SHA256)
        for field, value in (('path', 'other'), ('encoding', 'none'), ('size', 0),
                             ('content', base64.b64encode(b'other').decode())):
            api, _, _ = self.no_post_retry()
            api.writer_workflow[field] = value
            with tempfile.TemporaryDirectory() as directory, self.subTest(field=field), \
                    self.assertRaises(writer.Refusal):
                writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                writer_run=(456, 2, 'c' * 40), post_intent=Path(directory) / 'intent')
            self.assertEqual(api.posts, [])

    def test_writer_retry_after_proven_skipped_submit_revalidates_and_posts_once(self):
        api, _, _ = self.no_post_retry(attempt=3)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch('sys.stderr', new_callable=io.StringIO):
            intent = Path(directory) / 'post-intent'
            original_submit = api.submit
            def submit(raw):
                self.assertEqual(intent.read_bytes(), b'new submission attempt\n')
                return original_submit(raw)
            api.submit = submit
            receipt = writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                      writer_run=(456, 3, 'c' * 40), post_intent=intent)
            self.assertEqual(intent.read_bytes(), b'new submission attempt\n')
        self.assertTrue(receipt['submitted'])
        self.assertFalse(receipt['publication_ready'])
        self.assertEqual(api.posts, [self.fixture.snapshot_raw])
        self.assertEqual(api.branch_reads, 2)
        self.assertEqual(api.run_reads, 3)
        self.assertIn(mock.call('actions/runs/456/attempts/1/jobs?per_page=100'), api.get.call_args_list)
        self.assertIn(mock.call('actions/runs/456/attempts/2/jobs?per_page=100'), api.get.call_args_list)
        _, controller, artifact = self.retry_fixture()
        controller['run_attempt'] = 4
        self.assertEqual(self.recover_with(receipt, controller, artifact, writer_attempt=4), receipt)

    def test_writer_retry_cli_writes_post_intent_and_accepted_receipt(self):
        api, _, _ = self.no_post_retry()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy, intent, output = root / 'policy', root / 'intent', root / 'receipt'
            policy.write_bytes(json_bytes(self.fixture.policy))
            args = ['writer', '--producer-policy', str(policy), '--output', str(output),
                    '--run-id', '123', '--expected-run-attempt', '1', '--submit',
                    '--writer-run-id', '456', '--writer-run-attempt', '2',
                    '--writer-sha', 'c' * 40, '--post-intent', str(intent)]
            with (mock.patch.object(sys, 'argv', args), mock.patch.object(writer, 'GitHub', return_value=api),
                  mock.patch.dict(writer.os.environ, {}, clear=True),
                  mock.patch('sys.stdout', new_callable=io.StringIO),
                  mock.patch('sys.stderr', new_callable=io.StringIO)):
                writer.main()
            self.assertEqual(intent.read_bytes(), b'new submission attempt\n')
            receipt = json.loads(output.read_bytes())
            self.assertTrue(receipt['submitted'])
            self.assertFalse(receipt['publication_ready'])
            self.assertFalse(receipt['repository_dependency_indexing_verified'])
            self.assertEqual(api.posts, [self.fixture.snapshot_raw])

    def test_retry_post_interruption_keeps_intent_and_does_not_claim_success(self):
        api, _, _ = self.no_post_retry()
        with tempfile.TemporaryDirectory() as directory:
            intent = Path(directory) / 'intent'
            with mock.patch.object(api, 'submit', side_effect=OSError('synthetic')), \
                    self.assertRaises(writer.SubmissionOutcomeUnknown):
                writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                writer_run=(456, 2, 'c' * 40), post_intent=intent)
            self.assertEqual(intent.read_bytes(), b'new submission attempt\n')

    def test_full_rerun_after_whole_submit_job_skipped_admits_then_posts_once(self):
        for steps in ([], None):
            api, _, jobs = self.no_post_retry()
            job = jobs[1]['jobs'][0]
            job['conclusion'] = 'skipped'
            if steps is None:
                del job['steps']
            else:
                job['steps'] = steps
            admitted = writer.run_live(api, 123, 1, self.fixture.policy, submit=False,
                                       writer_run=(456, 2, 'c' * 40))
            self.assertTrue(admitted['submission_admitted'])
            self.assertFalse(admitted['submitted'])
            self.assertEqual(api.posts, [])
            with tempfile.TemporaryDirectory() as temporary, mock.patch('sys.stderr', new_callable=io.StringIO):
                accepted = writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                           writer_run=(456, 2, 'c' * 40), post_intent=Path(temporary) / 'intent')
                self.assertTrue(accepted['submitted'])
            self.assertEqual(api.posts, [self.fixture.snapshot_raw])

    def test_full_rerun_read_only_admission_refuses_no_receipt_when_source_not_current(self):
        for mode in ('branch', 'attempt'):
            api, _, jobs = self.no_post_retry()
            jobs[1]['jobs'][0].update(conclusion='skipped', steps=[])
            if mode == 'branch':
                api.branch_sha = 'd' * 40
            else:
                api.latest_attempt = 2
            with self.subTest(mode=mode), self.assertRaises(writer.Refusal):
                writer.run_live(api, 123, 1, self.fixture.policy, submit=False,
                                writer_run=(456, 2, 'c' * 40))
            self.assertEqual(api.posts, [])

    def test_skipped_whole_job_with_contradictory_steps_refuses(self):
        api, _, jobs = self.no_post_retry()
        job = jobs[1]['jobs'][0]
        job['conclusion'] = 'skipped'
        job['steps'][0]['conclusion'] = 'success'
        with self.assertRaisesRegex(writer.Refusal, 'skipped job has contradictory steps'):
            writer.run_live(api, 123, 1, self.fixture.policy, submit=False,
                            writer_run=(456, 2, 'c' * 40))
        self.assertEqual(api.posts, [])

    def test_writer_retry_refuses_uncertain_or_incomplete_previous_attempts(self):
        mutations = (
            lambda jobs: jobs[1].update(total_count=2),
            lambda jobs: jobs[1].update(jobs=[]),
            lambda jobs: jobs[1]['jobs'].append(deepcopy(jobs[1]['jobs'][0])),
            lambda jobs: jobs[1]['jobs'][0].update(run_id=999),
            lambda jobs: jobs[1]['jobs'][0].update(run_attempt=2),
            lambda jobs: jobs[1]['jobs'][0].update(head_sha='d' * 40),
            lambda jobs: jobs[1]['jobs'][0].update(status='in_progress'),
            lambda jobs: jobs[1]['jobs'][0].update(steps=[]),
            lambda jobs: jobs[1]['jobs'][0]['steps'][0].update(conclusion='failure'),
            lambda jobs: jobs[1]['jobs'][0]['steps'][0].update(status='in_progress'),
            lambda jobs: jobs[1]['jobs'][0]['steps'].append(deepcopy(jobs[1]['jobs'][0]['steps'][0])),
        )
        for index, mutate in enumerate(mutations):
            api, _, jobs = self.no_post_retry()
            mutate(jobs)
            # Keep the duplicate-job case structurally complete; duplicates still refuse.
            if len(jobs[1]['jobs']) == 2:
                jobs[1]['total_count'] = 2
            with tempfile.TemporaryDirectory() as directory, self.subTest(case=index), \
                    self.assertRaises(writer.Refusal):
                writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                writer_run=(456, 2, 'c' * 40), post_intent=Path(directory) / 'intent')
            self.assertEqual(api.posts, [])

    def test_proven_pre_post_retry_still_refuses_moved_source_and_existing_intent(self):
        for mode in ('branch-moved', 'branch-moved-on-recheck', 'intent-exists', 'missing-intent'):
            api, _, _ = self.no_post_retry()
            if mode == 'branch-moved':
                api.branch_sha = 'd' * 40
            if mode == 'branch-moved-on-recheck':
                api.second_branch_sha = 'd' * 40
            with tempfile.TemporaryDirectory() as directory, self.subTest(mode=mode):
                intent = Path(directory) / 'intent'
                if mode == 'intent-exists':
                    intent.write_bytes(b'prior')
                with self.assertRaises((writer.Refusal, FileExistsError)):
                    writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                    writer_run=(456, 2, 'c' * 40),
                                    post_intent=None if mode == 'missing-intent' else intent)
                if mode == 'intent-exists':
                    self.assertEqual(intent.read_bytes(), b'prior')
            self.assertEqual(api.posts, [])

    def test_writer_retry_refuses_later_execution_and_changing_writer_identity(self):
        api, _, jobs = self.no_post_retry(attempt=3)
        jobs[2]['jobs'][0]['steps'][0]['conclusion'] = 'failure'
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(writer.Refusal, 'POST cannot be excluded'):
            writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                            writer_run=(456, 3, 'c' * 40), post_intent=Path(directory) / 'intent')
        self.assertEqual(api.posts, [])

        api, controller, _ = self.no_post_retry()
        original_get = api.get.side_effect
        reads = 0
        def changing(path):
            nonlocal reads
            result = original_get(path)
            if path == 'actions/runs/456':
                reads += 1
                if reads == 3:
                    result = dict(controller, run_attempt=3)
            return result
        api.get.side_effect = changing
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(writer.Refusal, 'writer retry identity'):
            writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                            writer_run=(456, 2, 'c' * 40), post_intent=Path(directory) / 'intent')
        self.assertEqual(api.posts, [])

    def test_no_post_proof_has_a_bounded_attempt_count(self):
        api, _, _ = self.no_post_retry(attempt=writer.MAX_WRITER_ATTEMPTS + 1)
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(writer.Refusal, 'too many prior attempts'):
            writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                            writer_run=(456, writer.MAX_WRITER_ATTEMPTS + 1, 'c' * 40),
                            post_intent=Path(directory) / 'intent')
        self.assertEqual(api.posts, [])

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

    def test_maintenance_policy_refuses_candidate_without_commit_and_more_than_twenty_sources(self):
        fixture = Fixture()
        policy = deepcopy(fixture.policy)
        policy.update(schema=2, exact_sources=[{'ref': 'refs/heads/fix/maintenance-1.21.11-verifier-safety',
                      'tree': 'b' * 40, 'files': deepcopy(fixture.policy['files'])}])
        with self.assertRaisesRegex(ValueError, 'requires an exact commit'):
            writer.validate_policy(policy)
        policy['exact_sources'] *= 21
        with self.assertRaisesRegex(ValueError, 'invalid exact producer sources'):
            writer.validate_policy(policy)

    def test_pr92_policy_preserves_prior_sources_and_requires_exact_successor(self):
        policy = json.loads((SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json').read_text())
        writer.validate_policy(policy)
        encoded = json.dumps(policy['exact_sources'][:13], sort_keys=True, separators=(',', ':')).encode('ascii')
        self.assertEqual(writer.digest(encoded), '45d6ee6c08e481c44c0ebb3cfbf891cc0e2c76e478c3f23e41154c8c68e8eb5e')
        defaults = json.dumps(policy['files'], sort_keys=True, separators=(',', ':')).encode('ascii')
        self.assertEqual(writer.digest(defaults), 'ea68bdc186890c5fb86aa6db5967545bc77c20eebe3fc991eacdd6131127a07d')
        commit = 'f62f4655ed8fd5610d68ba6dec21aafef1b56421'
        tree = '9ab47aa472129ce781450762e45f7932474a627b'
        reviewed = {
            writer.PRODUCER_PATH: '9ae523c95ec311e2d44a9a737c5dcb6c7882f25074ccab325db1612635f8d57c',
            'scripts/generate_dependency_snapshot.py':
                'ac19aeebe1a91f6ace929786338a0e785248b067c2e173dae084b0f2e0a57682',
        }
        candidate_ref = 'refs/heads/fix/maintenance-1.21.11-verifier-safety'
        target_ref = 'refs/heads/mc/1.21.11'
        self.assertEqual(policy['exact_sources'][13:15], [
            {'ref': candidate_ref, 'commit': commit, 'tree': tree, 'files': reviewed},
            {'ref': target_ref, 'tree': tree, 'files': reviewed},
        ])
        candidate = {'source_ref': candidate_ref, 'source_commit': commit, 'source_tree': tree}
        target = {'source_ref': target_ref, 'source_commit': 'a' * 40, 'source_tree': tree}
        self.assertEqual(writer.selected_policy_files(policy, candidate), reviewed)
        self.assertEqual(writer.selected_policy_files(policy, target), reviewed)
        for bad in (dict(candidate, source_commit='f' * 40), dict(candidate, source_tree='f' * 40),
                    dict(target, source_tree='f' * 40),
                    dict(candidate, source_ref='refs/heads/fix/maintenance-26.1-26.2-verifier-safety')):
            with self.subTest(identity=bad), self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                writer.selected_policy_files(policy, bad)

    def test_mc263_workflow_successor_is_bound_to_its_exact_source(self):
        policy = json.loads((SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json').read_text())
        writer.validate_policy(policy)
        successor = {
            'ref': 'refs/heads/mc/26.3',
            'commit': '9101a822d24ac797e24a63c94c885730c2751864',
            'tree': '8702379573d133fc25a38400962943e75fe7950f',
            'files': {
                writer.PRODUCER_PATH: '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
                'scripts/generate_dependency_snapshot.py':
                    '61d72b744d1c035d52176210600e7ab526684e0a9da0478bfc3d0756084d8875',
            },
        }
        self.assertEqual(policy['exact_sources'][15], successor)
        identity = {'source_ref': successor['ref'], 'source_commit': successor['commit'],
                    'source_tree': successor['tree']}
        self.assertEqual(writer.selected_policy_files(policy, identity), successor['files'])
        for field, value in (('commit', 'f' * 40), ('tree', 'f' * 40)):
            bad = deepcopy(policy)
            bad['exact_sources'][15][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'invalid exact producer control digests'):
                writer.validate_policy(bad)
        for name in (writer.PRODUCER_PATH, 'scripts/generate_dependency_snapshot.py'):
            bad = deepcopy(policy)
            bad['exact_sources'][15]['files'][name] = 'f' * 64
            with self.subTest(file=name), self.assertRaisesRegex(ValueError, 'invalid exact producer control digests'):
                writer.validate_policy(bad)
        bad = deepcopy(policy)
        del bad['exact_sources'][15]['commit']
        with self.assertRaisesRegex(ValueError, 'invalid exact producer control digests'):
            writer.validate_policy(bad)
        for changed in (dict(identity, source_commit='f' * 40), dict(identity, source_tree='f' * 40)):
            with self.subTest(identity=changed):
                self.assertEqual(writer.selected_policy_files(policy, changed), policy['files'])

    def test_reconciled_maintenance_sources_preserve_prior_pins_and_exact_identity(self):
        policy = json.loads((SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json').read_text())
        writer.validate_policy(policy)
        previous = json.dumps(policy['exact_sources'][:16], sort_keys=True, separators=(',', ':')).encode('ascii')
        self.assertEqual(writer.digest(previous), 'bcb91b90aeb86e3294eadf222bb0838ac8bfd58805be68755e4b072c84564b6a')
        for offset, candidate, target, commit, tree, workflow in (
                (16, 'fix/maintenance-1.21.11-verifier-safety', 'mc/1.21.11',
                 '80d3569c2bfebb290a2cc2fc145be93c5e9f9061', '308dbb02b6ac99db0cd54a5f0b45054cf12220a7',
                 '9ae523c95ec311e2d44a9a737c5dcb6c7882f25074ccab325db1612635f8d57c'),
                (18, 'fix/maintenance-26.1-26.2-verifier-safety', 'mc/26.1-26.2',
                 'db0a5ee5d72aed5f8aec8d849fc712f84d0554f4', '7df61ab9104d78be81155b25ac643dd39f3efc2d',
                 '1781ddade5ad54f1e279bd226ec07f26ef060462773d2955a739a5a06d9b527a')):
            files = {writer.PRODUCER_PATH: workflow, 'scripts/generate_dependency_snapshot.py':
                     'ac19aeebe1a91f6ace929786338a0e785248b067c2e173dae084b0f2e0a57682'}
            candidate_ref, target_ref = 'refs/heads/' + candidate, 'refs/heads/' + target
            self.assertEqual(policy['exact_sources'][offset:offset + 2], [
                {'ref': candidate_ref, 'commit': commit, 'tree': tree, 'files': files},
                {'ref': target_ref, 'tree': tree, 'files': files},
            ])
            identity = {'source_ref': candidate_ref, 'source_commit': commit, 'source_tree': tree}
            self.assertEqual(writer.selected_policy_files(policy, identity), files)
            self.assertEqual(writer.selected_policy_files(policy, dict(identity, source_ref=target_ref)), files)
            for bad in (dict(identity, source_commit='f' * 40), dict(identity, source_tree='f' * 40),
                        dict(identity, source_ref='refs/heads/mc/26.1-26.2' if target == 'mc/1.21.11'
                             else 'refs/heads/mc/1.21.11')):
                with self.subTest(identity=bad), self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, bad)
        for ref, old_commit, old_tree in (
                ('refs/heads/fix/maintenance-1.21.11-verifier-safety',
                 '986a96834fec2a8a78bcc927a95441f7928cc4cc', '3edc64bf9d5cf2c37b62a4c04de283cff2da2cec'),
                ('refs/heads/fix/maintenance-26.1-26.2-verifier-safety',
                 '5149f00eb2a4898b40202cc6854c416603bcacbb', '4962c59f32c5ffc28c7e9ad76f8a01ceb042dc07')):
            with self.subTest(previous_proposal=old_commit), self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                writer.selected_policy_files(policy, {'source_ref': ref, 'source_commit': old_commit,
                                                       'source_tree': old_tree})

    def test_wrapper_transition_is_exact_bounded_and_preserves_prior_sources(self):
        policy = json.loads((SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json').read_text())
        policy['exact_sources'] = policy['exact_sources'][:28]
        writer.validate_policy(policy)
        self.assertEqual(len(policy['exact_sources']), 28)
        wrapper = deepcopy(policy)
        wrapper['exact_sources'] = wrapper['exact_sources'][:24]
        writer.validate_policy(wrapper)
        encoded_wrapper = json.dumps(wrapper, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True, allow_nan=False).encode('ascii')
        self.assertEqual(writer.digest(encoded_wrapper), writer.WRAPPER_TRANSITION_POLICY_SHA256)
        old = deepcopy(policy)
        old['exact_sources'] = old['exact_sources'][:20]
        writer.validate_policy(old)
        encoded = json.dumps(old['exact_sources'], sort_keys=True, separators=(',', ':')).encode('ascii')
        self.assertEqual(writer.digest(encoded), '0e58c4da7605283a33a3e300a43ae9ffe2e7d9cfa6fca6704905bb0ebff139c6')
        for offset, candidate, target, commit, tree, workflow in (
                (20, 'fix/maintenance-1.21.11-verifier-safety', 'mc/1.21.11',
                 '44bd95508ef8c0e242262b9cc6a5c40970a60923', 'da2fcb1228fdcefb3e5a02e38e2847e1358bbf81',
                 '9ae523c95ec311e2d44a9a737c5dcb6c7882f25074ccab325db1612635f8d57c'),
                (22, 'fix/maintenance-26.1-26.2-verifier-safety', 'mc/26.1-26.2',
                 '197e09ed933546b7e8abd741ed7cd919e62e5d01', 'd3600b85773d624c6dfec3f2ca9d84234826bfcb',
                 '1781ddade5ad54f1e279bd226ec07f26ef060462773d2955a739a5a06d9b527a')):
            files = {writer.PRODUCER_PATH: workflow, 'scripts/generate_dependency_snapshot.py':
                     'cd8ab144e05930085760ed39bdd2e5ede8fe75fea6c6f48ed69d94e9f7e1f419'}
            candidate_ref, target_ref = 'refs/heads/' + candidate, 'refs/heads/' + target
            self.assertEqual(policy['exact_sources'][offset:offset + 2], [
                {'ref': candidate_ref, 'commit': commit, 'tree': tree, 'files': files},
                {'ref': target_ref, 'tree': tree, 'files': files},
            ])
            identity = {'source_ref': candidate_ref, 'source_commit': commit, 'source_tree': tree}
            self.assertEqual(writer.selected_policy_files(policy, identity), files)
            self.assertEqual(writer.selected_policy_files(policy, dict(identity, source_ref=target_ref)), files)
            for bad in (dict(identity, source_commit='f' * 40), dict(identity, source_tree='f' * 40)):
                with self.subTest(identity=bad), self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, bad)
        mutations = []
        changed = deepcopy(policy); changed['exact_sources'][0]['tree'] = 'f' * 40; mutations.append(changed)
        changed = deepcopy(policy); changed['exact_sources'][20]['commit'] = 'f' * 40; mutations.append(changed)
        changed = deepcopy(policy); changed['exact_sources'][22]['files'][writer.PRODUCER_PATH] = 'f' * 64; mutations.append(changed)
        changed = deepcopy(policy); changed['files'][writer.PRODUCER_PATH] = 'f' * 64; mutations.append(changed)
        changed = deepcopy(policy); changed['exact_sources'][20], changed['exact_sources'][21] = changed['exact_sources'][21], changed['exact_sources'][20]; mutations.append(changed)
        changed = deepcopy(policy); changed['exact_sources'].append(deepcopy(changed['exact_sources'][0])); mutations.append(changed)
        changed = deepcopy(policy); changed['exact_sources'].pop(); mutations.append(changed)
        for changed in mutations:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                writer.validate_policy(changed)

    def test_runtime_home_transition_is_exact_and_preserves_the_24_source_policy(self):
        policy = json.loads((SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json').read_text())
        policy['exact_sources'] = policy['exact_sources'][:28]
        writer.validate_policy(policy)
        self.assertEqual(len(policy['exact_sources']), 28)
        for offset, previous, candidate, target, commit, tree in (
                (24, 20, 'fix/maintenance-1.21.11-verifier-safety', 'mc/1.21.11',
                 'e76eb45fc38ceeb8d403c7f7d1486bdcb9707180', '3a99ab5eb8401b89cd284cfc16fb9a3b6d65c8b8'),
                (26, 22, 'fix/maintenance-26.1-26.2-verifier-safety', 'mc/26.1-26.2',
                 '8145c6b225c8969547d3438dc0f6e071a436cbcd', 'b2b5b88124593c264c0addfe8808dd07c6c03ba4')):
            files = policy['exact_sources'][previous]['files']
            candidate_ref, target_ref = 'refs/heads/' + candidate, 'refs/heads/' + target
            self.assertEqual(policy['exact_sources'][offset:offset + 2], [
                {'ref':candidate_ref, 'commit':commit, 'tree':tree, 'files':files},
                {'ref':target_ref, 'tree':tree, 'files':files},
            ])
            identity = {'source_ref':candidate_ref, 'source_commit':commit, 'source_tree':tree}
            self.assertEqual(writer.selected_policy_files(policy, identity), files)
            self.assertEqual(writer.selected_policy_files(policy, dict(identity, source_ref=target_ref)), files)
            for bad in (dict(identity, source_commit='f' * 40), dict(identity, source_tree='f' * 40)):
                with self.subTest(identity=bad), self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, bad)
        mutations = []
        for index, field, value in ((0, 'tree', 'f' * 40), (24, 'commit', 'f' * 40),
                                    (26, 'tree', 'f' * 40)):
            changed = deepcopy(policy); changed['exact_sources'][index][field] = value; mutations.append(changed)
        changed = deepcopy(policy); changed['exact_sources'][24]['files'][writer.PRODUCER_PATH] = 'f' * 64; mutations.append(changed)
        changed = deepcopy(policy); changed['files'][writer.PRODUCER_PATH] = 'f' * 64; mutations.append(changed)
        changed = deepcopy(policy); changed['exact_sources'].append(deepcopy(changed['exact_sources'][0])); mutations.append(changed)
        changed = deepcopy(policy); changed['exact_sources'].pop(); mutations.append(changed)
        for changed in mutations:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                writer.validate_policy(changed)

    def test_263_staged_transition_admits_only_the_reviewed_maintenance_tree(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        policy['exact_sources'] = policy['exact_sources'][:29]
        writer.validate_policy(policy)
        previous = deepcopy(policy)
        record = previous['exact_sources'].pop()
        self.assertEqual(len(previous['exact_sources']), 28)
        writer.validate_policy(previous)
        self.assertEqual(record['ref'], 'refs/heads/mc/26.3')
        self.assertNotIn('commit', record)
        self.assertEqual(record['tree'], 'cc91b5bd73fe34f694a4aa4806acf372fd05b190')
        self.assertEqual(record['files'], {
            writer.PRODUCER_PATH: '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
            'scripts/generate_dependency_snapshot.py': '9cdc0911ef6c49dc5b3d6702ce5446b8f836711b3843318d9a15943f723bc591',
        })
        identity = {'source_ref': record['ref'], 'source_tree': record['tree'], 'source_commit': 'a' * 40}
        self.assertEqual(writer.selected_policy_files(policy, identity), record['files'])
        for changed in (dict(identity, source_tree='b' * 40),
                        dict(identity, source_ref='refs/heads/fix/maintenance-26.3-verifier-safety'),
                        dict(identity, source_ref='refs/heads/codex/runtime-home-263-review-20261218')):
            self.assertEqual(writer.selected_policy_files(policy, changed), policy['files'])
        for index, field, value in ((0, 'tree', 'f' * 40), (-1, 'tree', 'f' * 40),
                                    (-1, 'ref', 'refs/heads/mc/26.1-26.2')):
            changed = deepcopy(policy)
            changed['exact_sources'][index][field] = value
            with self.subTest(field=field, index=index), self.assertRaises(ValueError):
                writer.validate_policy(changed)

    def test_cleanup_policy_retains_all_staged_sources_and_binds_both_replacements(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        policy['exact_sources'] = policy['exact_sources'][:33]
        writer.validate_policy(policy)
        self.assertEqual(len(policy['exact_sources']), 33)
        previous = dict(policy, exact_sources=policy['exact_sources'][:29])
        writer.validate_policy(previous)
        for group, commit, tree, prior_offset in (
                ('1.21.11', '9b1dc422903e2bc8370bccf96be40eaa9905d7ef', '33f70914b8d79693747ec189e4b20959c0544d91', 24),
                ('26.1-26.2', '3f146643faa912b15e0838fd7d459123e0c56981', '7fa2dab14190e6ba16f255fc4bf6b6e072a3bcd3', 26)):
            files = previous['exact_sources'][prior_offset]['files']
            candidate_ref = 'refs/heads/fix/maintenance-' + group + '-verifier-safety'
            branch_ref = 'refs/heads/mc/' + group
            self.assertIn({'ref': candidate_ref, 'commit': commit, 'tree': tree, 'files': files}, policy['exact_sources'])
            self.assertIn({'ref': branch_ref, 'tree': tree, 'files': files}, policy['exact_sources'])
            source = {'source_ref': candidate_ref, 'source_commit': commit, 'source_tree': tree}
            self.assertEqual(writer.selected_policy_files(policy, source), files)
            self.assertEqual(writer.selected_policy_files(policy, dict(source, source_ref=branch_ref)), files)
            for changed in (dict(source, source_commit='a' * 40), dict(source, source_tree='b' * 40)):
                with self.subTest(group=group, changed=changed), self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, changed)
        for offset in (28, 29, 32):
            changed = deepcopy(policy)
            changed['exact_sources'][offset]['files']['scripts/generate_dependency_snapshot.py'] = 'f' * 64
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                writer.validate_policy(changed)

    def test_coordinated_policy_binds_only_the_reviewed_263_cleanup_tree(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        policy['exact_sources'] = policy['exact_sources'][:34]
        writer.validate_policy(policy)
        self.assertEqual(len(policy['exact_sources']), 34)
        previous = deepcopy(policy)
        entry = previous['exact_sources'].pop()
        writer.validate_policy(previous)
        self.assertEqual(entry['ref'], 'refs/heads/mc/26.3')
        self.assertEqual(entry['tree'], '27e1e9d982e1da4d292abb7567e8e83228ad7ad8')
        self.assertEqual(entry['files'], previous['exact_sources'][28]['files'])
        self.assertNotIn('commit', entry)
        identity = {'source_ref': entry['ref'], 'source_tree': entry['tree'], 'source_commit': 'a' * 40}
        self.assertEqual(writer.selected_policy_files(policy, identity), entry['files'])
        for field in ('tree', 'files'):
            changed = deepcopy(policy)
            if field == 'tree':
                changed['exact_sources'][-1]['tree'] = 'e' * 40
            else:
                changed['exact_sources'][-1]['files']['scripts/generate_dependency_snapshot.py'] = 'e' * 64
            with self.subTest(field=field), self.assertRaises(ValueError):
                writer.validate_policy(changed)

    def test_final_maintenance_sync_policy_preserves_sources_and_binds_only_final_trees(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        policy['exact_sources'] = policy['exact_sources'][:38]
        writer.validate_policy(policy)
        previous = dict(policy, exact_sources=policy['exact_sources'][:34])
        writer.validate_policy(previous)
        self.assertEqual(len(policy['exact_sources']), 38)
        entries = policy['exact_sources'][34:]
        self.assertEqual([(entry['ref'], entry.get('commit'), entry['tree']) for entry in entries],
                         [
                             ('refs/heads/fix/maintenance-1.21.11-verifier-safety', 'aa27add434fdbfd815119e5e822a8a8d65a0b5e6',
                              '516c8d137337dd9d147a5362b122e60894c097c1'),
                             ('refs/heads/mc/1.21.11', None,
                              '516c8d137337dd9d147a5362b122e60894c097c1'),
                             ('refs/heads/mc/26.1-26.2', None,
                              'e23e2993cd155fb572be96ced30714297934388d'),
                             ('refs/heads/mc/26.3', None,
                              'aa72611fe7607c321ab851a3db5e7a14e1bbb4fb'),
                         ])
        for entry in entries:
            identity = {'source_ref': entry['ref'], 'source_commit': entry.get('commit', 'a' * 40),
                        'source_tree': entry['tree']}
            self.assertEqual(writer.selected_policy_files(policy, identity), entry['files'])
            if entry['ref'] == 'refs/heads/mc/26.3':
                # Preserve the existing fallback contract; its distinct control
                # digests cannot authorize this alternate producer workflow.
                self.assertEqual(writer.selected_policy_files(previous, identity), previous['files'])
                self.assertNotEqual(previous['files'], entry['files'])
                self.assertEqual(writer.selected_policy_files(policy, dict(identity, source_tree='f' * 40)),
                                 policy['files'])
                for name in entry['files']:
                    changed = deepcopy(policy)
                    changed['exact_sources'][-1]['files'][name] = 'f' * 64
                    with self.assertRaisesRegex(ValueError, 'invalid exact producer control digests'):
                        writer.validate_policy(changed)
            else:
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(previous, identity)
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, dict(identity, source_tree='f' * 40))
            changed = deepcopy(policy)
            changed['exact_sources'][changed['exact_sources'].index(entry)]['tree'] = 'f' * 40
            with self.assertRaises(ValueError):
                writer.validate_policy(changed)
            if 'commit' in entry:
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, dict(identity, source_commit='f' * 40))

    def test_windows_fixture_lf_policy_preserves_sources_and_binds_corrected_trees(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        policy['exact_sources'] = policy['exact_sources'][:42]
        writer.validate_policy(policy)
        previous = dict(policy, exact_sources=policy['exact_sources'][:38])
        writer.validate_policy(previous)
        self.assertEqual(len(policy['exact_sources']), 42)
        entries = policy['exact_sources'][38:]
        self.assertEqual([(entry['ref'], entry.get('commit'), entry['tree']) for entry in entries],
                         [
                             ('refs/heads/fix/maintenance-1.21.11-verifier-safety', 'a40f7af601268dc2aceca87d588ec1f6886d9645',
                              '445b214d149be5b50b52c21fdb7c1b49f992aa10'),
                             ('refs/heads/mc/1.21.11', None,
                              '445b214d149be5b50b52c21fdb7c1b49f992aa10'),
                             ('refs/heads/mc/26.1-26.2', None,
                              'eaf8239ae6945e69f4387e1c65ca69eaa14dbaa3'),
                             ('refs/heads/mc/26.3', None,
                              '5feb175a535da2562096fa36b6c00574ef9a4356'),
                         ])
        for entry in entries:
            identity = {'source_ref': entry['ref'], 'source_commit': entry.get('commit', 'a' * 40),
                        'source_tree': entry['tree']}
            self.assertEqual(writer.selected_policy_files(policy, identity), entry['files'])
            if entry['ref'] == 'refs/heads/mc/26.3':
                # Preserve the existing fallback contract; its distinct control
                # digests cannot authorize this alternate producer workflow.
                self.assertEqual(writer.selected_policy_files(previous, identity), previous['files'])
                self.assertNotEqual(previous['files'], entry['files'])
                self.assertEqual(writer.selected_policy_files(policy, dict(identity, source_tree='f' * 40)),
                                 policy['files'])
                for name in entry['files']:
                    changed = deepcopy(policy)
                    changed['exact_sources'][-1]['files'][name] = 'f' * 64
                    with self.assertRaisesRegex(ValueError, 'invalid exact producer control digests'):
                        writer.validate_policy(changed)
            else:
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(previous, identity)
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, dict(identity, source_tree='f' * 40))
            changed = deepcopy(policy)
            changed['exact_sources'][changed['exact_sources'].index(entry)]['tree'] = 'f' * 40
            with self.assertRaises(ValueError):
                writer.validate_policy(changed)
            if 'commit' in entry:
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, dict(identity, source_commit='f' * 40))

    def test_python39_fixture_policy_admits_only_the_corrected_target_trees(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        policy['exact_sources'] = policy['exact_sources'][:45]
        writer.validate_policy(policy)
        previous = dict(policy, exact_sources=policy['exact_sources'][:42])
        writer.validate_policy(previous)
        self.assertEqual(len(policy['exact_sources']), 45)
        entries = policy['exact_sources'][42:]
        self.assertEqual([(entry['ref'], entry.get('commit'), entry['tree']) for entry in entries],
                         [
                             ('refs/heads/mc/1.21.11', None,
                              'ffa2eea447720f1c326701f8e527edc6d7b47f2a'),
                             ('refs/heads/mc/26.1-26.2', None,
                              '89da35010f0659d898f1760ee279b294b5104c8a'),
                             ('refs/heads/mc/26.3', None,
                              '880dd0964470139ac2405c7819a13805a2177381'),
                         ])
        for entry in entries:
            identity = {'source_ref': entry['ref'], 'source_commit': entry.get('commit', 'a' * 40),
                        'source_tree': entry['tree']}
            self.assertEqual(writer.selected_policy_files(policy, identity), entry['files'])
            if entry['ref'] == 'refs/heads/mc/26.3':
                # Preserve the existing fallback contract; its distinct control
                # digests cannot authorize this alternate producer workflow.
                self.assertEqual(writer.selected_policy_files(previous, identity), previous['files'])
                self.assertNotEqual(previous['files'], entry['files'])
                self.assertEqual(writer.selected_policy_files(policy, dict(identity, source_tree='f' * 40)),
                                 policy['files'])
                for name in entry['files']:
                    changed = deepcopy(policy)
                    changed['exact_sources'][-1]['files'][name] = 'f' * 64
                    with self.assertRaisesRegex(ValueError, 'invalid exact producer control digests'):
                        writer.validate_policy(changed)
            else:
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(previous, identity)
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, dict(identity, source_tree='f' * 40))
            changed = deepcopy(policy)
            changed['exact_sources'][changed['exact_sources'].index(entry)]['tree'] = 'f' * 40
            with self.assertRaises(ValueError):
                writer.validate_policy(changed)
            if 'commit' in entry:
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(policy, dict(identity, source_commit='f' * 40))

    def test_pinned_actions_policy_adds_only_the_three_maintenance_trees(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        policy['exact_sources'] = policy['exact_sources'][:48]
        previous = dict(policy, exact_sources=policy['exact_sources'][:45])
        writer.validate_policy(previous)
        writer.validate_policy(policy)
        additions = policy['exact_sources'][45:]
        self.assertEqual([(row['ref'], row.get('commit'), row['tree']) for row in additions], [
            ('refs/heads/mc/1.21.11', None, '7aeba121219a12de58025b02ae4c68bd26437cff'),
            ('refs/heads/mc/26.1-26.2', None, '1009b48781d6f0febf5c1aa8f137a86f8eb43e2a'),
            ('refs/heads/mc/26.3', None, 'ae51c60a6828970f06e2a2cdea5571111add11a2'),
        ])
        for index, row in enumerate(additions, 45):
            identity = dict(source_ref=row['ref'], source_tree=row['tree'], source_commit='a' * 40)
            with self.subTest(ref=row['ref']):
                self.assertEqual(writer.selected_policy_files(policy, identity), row['files'])
                old = previous['exact_sources'][index - 3]
                self.assertEqual(row['ref'], old['ref'])
                helper = 'scripts/generate_dependency_snapshot.py'
                self.assertEqual(row['files'][helper], old['files'][helper])
                other = dict(identity, source_tree='f' * 40)
                if row['ref'] == 'refs/heads/mc/26.3':
                    self.assertEqual(row['files'], old['files'])
                    self.assertNotEqual(row['files'], policy['files'])
                    self.assertEqual(writer.selected_policy_files(previous, identity), policy['files'])
                    self.assertEqual(writer.selected_policy_files(policy, other), policy['files'])
                else:
                    with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                        writer.selected_policy_files(previous, identity)
                    with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                        writer.selected_policy_files(policy, other)
                for name in row['files']:
                    changed = deepcopy(policy)
                    changed['exact_sources'][index]['files'][name] = 'f' * 64
                    with self.assertRaises(ValueError):
                        writer.validate_policy(changed)
                changed = deepcopy(policy)
                changed['exact_sources'][index]['tree'] = other['source_tree']
                with self.assertRaises(ValueError):
                    writer.validate_policy(changed)

    def test_full_ci_admission_adds_only_the_reviewed_263_tree(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        policy['exact_sources'] = policy['exact_sources'][:49]
        previous = dict(policy, exact_sources=policy['exact_sources'][:48])
        writer.validate_policy(previous)
        writer.validate_policy(policy)
        old = previous['exact_sources'][-1]
        self.assertEqual(policy['exact_sources'][48:], [
            dict(old, tree='801814e350dd02c1e0776d58448da2bab4d21c95')])
        row = policy['exact_sources'][48]
        identity = dict(source_ref='refs/heads/mc/26.3', source_tree=row['tree'], source_commit='b' * 40)
        self.assertEqual(writer.selected_policy_files(policy, identity), old['files'])
        self.assertNotEqual(old['files'], policy['files'])
        self.assertEqual(writer.selected_policy_files(previous, identity), policy['files'])
        for changed in (dict(identity, source_tree='f' * 40),
                        dict(identity, source_tree='9d1082e64448e2aa53e87bfe8cda4a82fa71ba08'),
                        dict(identity, source_ref='refs/heads/fix/maintenance-26.3-verifier-safety')):
            self.assertEqual(writer.selected_policy_files(policy, changed), policy['files'])
        with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
            writer.selected_policy_files(policy, dict(identity, source_ref='refs/heads/mc/1.21.11'))
        for path in row['files']:
            altered = deepcopy(policy)
            altered['exact_sources'][-1]['files'][path] = 'f' * 64
            with self.assertRaises(ValueError):
                writer.validate_policy(altered)
        for changed in (dict(row, tree='f' * 40), dict(row, ref='refs/heads/mc/1.21.11')):
            with self.assertRaises(ValueError):
                writer.validate_policy(dict(policy, exact_sources=previous['exact_sources'] + [changed]))
        with self.assertRaises(ValueError):
            writer.validate_policy(dict(policy, exact_sources=list(reversed(policy['exact_sources']))))

    def test_maintenance_pr_edits_only_admit_two_additional_product_trees(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        policy['exact_sources'] = policy['exact_sources'][:51]
        rows = policy['exact_sources']
        previous = dict(policy, exact_sources=rows[:49])
        writer.validate_policy(previous)
        writer.validate_policy(policy)
        self.assertEqual(rows[49:], [
            dict(rows[45], tree='7acec3f6fdc0b3a950f0ee2c7a1e41b13db59420'),
            dict(rows[46], tree='d226e3042a4574b9aad687be92733cf930b9c79d')])
        for index, branch in enumerate(('mc/1.21.11', 'mc/26.1-26.2'), 49):
            row = rows[index]
            source = dict(source_ref='refs/heads/' + branch, source_tree=row['tree'], source_commit='a' * 40)
            self.assertEqual(writer.selected_policy_files(policy, source), row['files'])
            with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                writer.selected_policy_files(previous, source)
            with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                writer.selected_policy_files(policy, dict(source, source_tree='f' * 40))
            for key in row['files']:
                altered = deepcopy(policy)
                altered['exact_sources'][index]['files'][key] = 'f' * 64
                with self.assertRaises(ValueError):
                    writer.validate_policy(altered)
        for changed in (rows[:-1], rows[:49] + list(reversed(rows[49:]))):
            with self.assertRaises(ValueError):
                writer.validate_policy(dict(policy, exact_sources=changed))

    def test_map_backing_policy_adds_only_the_three_reviewed_trees(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        rows = policy['exact_sources'][:54]
        previous = dict(policy, exact_sources=rows[:51])
        successor = dict(policy, exact_sources=rows)
        writer.validate_policy(previous)
        writer.validate_policy(successor)
        self.assertEqual(rows[51:], [
            dict(rows[49], tree='33ebb5af80c525ac5cd3c4fc5cf89cb2712994bc'),
            dict(rows[50], tree='ffe3f697b0fd3139e8cbb668b99189fe93bd6e2b'),
            dict(rows[48], tree='d58950d710dfed43c66a8a426246541a78310974')])
        for index, row in enumerate(rows[51:], 51):
            identity = dict(source_ref=row['ref'], source_tree=row['tree'], source_commit='a' * 40)
            self.assertEqual(writer.selected_policy_files(successor, identity), row['files'])
            wrong_tree = dict(identity, source_tree='f' * 40)
            for data, source in ((previous, identity), (successor, wrong_tree)):
                if row['ref'] == 'refs/heads/mc/26.3':
                    self.assertEqual(writer.selected_policy_files(data, source), policy['files'])
                    self.assertNotEqual(row['files'], policy['files'])
                else:
                    with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                        writer.selected_policy_files(data, source)
            for key in row['files']:
                changed = deepcopy(successor)
                changed['exact_sources'][index]['files'][key] = 'f' * 64
                with self.assertRaises(ValueError):
                    writer.validate_policy(changed)
            for change in (dict(row, tree='f' * 40), dict(row, ref=rows[index - 1]['ref'])):
                altered = rows.copy()
                altered[index] = change
                with self.assertRaises(ValueError):
                    writer.validate_policy(dict(policy, exact_sources=altered))
        for altered in (rows[:-1], rows[:51] + list(reversed(rows[51:]))):
            with self.assertRaises(ValueError):
                writer.validate_policy(dict(policy, exact_sources=altered))

    def test_range_policy_preserves_the_prior_controls_and_requires_both_new_trees(self):
        policy = writer.read_json(SCRIPT.parents[1] / '.github/dependency-submission/pr94-producer-policy.json')
        rows = policy['exact_sources'][:56]
        previous = dict(policy, exact_sources=rows[:54])
        successor = dict(policy, exact_sources=rows)
        writer.validate_policy(previous)
        writer.validate_policy(successor)
        self.assertEqual(rows[54:], [
            dict(rows[51], tree='b09544bca8deb378d751386b158f2e653ae87599'),
            dict(rows[52], tree='40d6b1b14cd669cb51ba2b8817a68aa671fcddb2')])
        for index, (row, other) in enumerate(zip(rows[54:], reversed(rows[54:])), 54):
            source = dict(source_ref=row['ref'], source_tree=row['tree'], source_commit='a' * 40)
            self.assertEqual(writer.selected_policy_files(successor, source), row['files'])
            for table, identity in ((previous, source),
                                    (successor, dict(source, source_tree='f' * 40)),
                                    (successor, dict(source, source_ref=other['ref']))):
                with self.assertRaisesRegex(ValueError, 'not an exact reviewed source'):
                    writer.selected_policy_files(table, identity)
            for key in row['files']:
                changed = deepcopy(successor)
                changed['exact_sources'][index]['files'][key] = 'f' * 64
                with self.assertRaises(ValueError):
                    writer.validate_policy(changed)
            altered = rows.copy()
            altered[index] = dict(row, tree='f' * 40)
            with self.assertRaises(ValueError):
                writer.validate_policy(dict(policy, exact_sources=altered))
        for altered in (rows[:-1], rows[:54] + list(reversed(rows[54:]))):
            with self.assertRaises(ValueError):
                writer.validate_policy(dict(policy, exact_sources=altered))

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

    def test_submission_outcome_unknown_after_fake_post_response_failure(self):
        cases = ((OSError('synthetic response interruption'), 'OSError'),
                 (ValueError('synthetic malformed response'), 'ValueError'),
                 (self.fixture_http_error('https://example.invalid/?marker=fixture', 403, 'synthetic detail'),
                  'HTTPError HTTP 403'))
        for error, category in cases:
            with self.subTest(error=type(error).__name__):
                api = FakeAPI(self.fixture)
                def interrupted(raw):
                    api.posts.append(raw)
                    raise error
                api.submit = interrupted
                with self.assertRaises(Exception) as captured:
                    writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
                self.assertEqual(type(captured.exception).__name__, 'SubmissionOutcomeUnknown')
                self.assertEqual(str(captured.exception), category)
                self.assertEqual(api.posts, [self.fixture.snapshot_raw])

    def test_review_finding_unexpected_success_status_is_reported(self):
        for status in (200, 202):
            with self.subTest(status=status):
                metadata = FakeAPI(self.fixture)
                api = writer.GitHub('synthetic-unit-test-token')
                response = io.BytesIO(json_bytes({'result': 'ACCEPTED'}))
                response.status = status
                with (mock.patch.object(api, 'get', side_effect=metadata.get),
                      mock.patch.object(api, 'download', side_effect=metadata.download),
                      mock.patch.object(api.opener, 'open', return_value=response) as send):
                    with self.assertRaises(writer.SubmissionOutcomeUnknown) as captured:
                        writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
                self.assertIn('HTTP ' + str(status), str(captured.exception))
                send.assert_called_once()
                with (mock.patch.object(writer, 'main', side_effect=captured.exception),
                      mock.patch('sys.stderr', new_callable=io.StringIO) as stderr):
                    self.assertEqual(writer.cli(), 2)
                    self.assertIn('HTTP ' + str(status), stderr.getvalue())

    def test_review_finding_invalid_status_is_not_reported_as_http(self):
        for status in (None, True, 99, 600, 'synthetic-private-status'):
            with self.subTest(status=status):
                category = writer.safe_error_category(writer.SubmissionStatusRefusal(status))
                self.assertEqual(category, 'SubmissionStatusRefusal')

    def test_review_finding_malformed_artifact_entries_fail_closed(self):
        for invalid in (None, [], 'synthetic entry'):
            with self.subTest(invalid=invalid):
                api = FakeAPI(self.fixture)
                api.extra_artifacts = [invalid]
                with self.assertRaisesRegex(writer.Refusal, 'artifact list'):
                    writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
                self.assertEqual(api.posts, [])

    def test_review_finding_unexpected_parser_errors_are_sanitized(self):
        marker = 'synthetic-private-exception-detail'
        for error in (AttributeError(marker), RuntimeError(marker)):
            with self.subTest(error=type(error).__name__), \
                 mock.patch.object(writer, 'main', side_effect=error), \
                 mock.patch('sys.stderr', new_callable=io.StringIO) as stderr:
                self.assertEqual(writer.cli(), 2)
                self.assertIn(type(error).__name__, stderr.getvalue())
                self.assertNotIn(marker, stderr.getvalue())
                self.assertNotIn('Traceback', stderr.getvalue())
        for interruption in (KeyboardInterrupt(), SystemExit(0)):
            with self.subTest(interruption=type(interruption).__name__), \
                 mock.patch.object(writer, 'main', side_effect=interruption):
                with self.assertRaises(type(interruption)):
                    writer.cli()

    def test_review_finding_interrupted_flush_preserves_interrupt(self):
        class InterruptedFlush(io.StringIO):
            def flush(self):
                raise KeyboardInterrupt()
        api = FakeAPI(self.fixture)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy, output = root / 'policy.json', root / 'receipt.json'
            policy.write_bytes(json_bytes(self.fixture.policy))
            args = ['writer', '--producer-policy', str(policy), '--output', str(output),
                    '--run-id', '123', '--expected-run-attempt', '1', '--submit']
            with (mock.patch.object(sys, 'argv', args), mock.patch.object(writer, 'GitHub', return_value=api),
                  mock.patch.dict(writer.os.environ, {}, clear=True),
                  mock.patch('sys.stdout', InterruptedFlush()),
                  mock.patch('sys.stderr', new_callable=io.StringIO) as stderr):
                with self.assertRaises(KeyboardInterrupt):
                    writer.main()
                self.assertIn('accepted and its receipt was written', stderr.getvalue())
            self.assertEqual(api.posts, [self.fixture.snapshot_raw])
            self.assertTrue(json.loads(output.read_text(encoding='ascii'))['submitted'])

    def test_review_finding_flush_failure_keeps_receipt_and_exit_status(self):
        code = '''\
import importlib.util, io, sys
spec = importlib.util.spec_from_file_location('fixture_writer', sys.argv[1])
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)
class BrokenFlush(io.TextIOBase):
    def write(self, value): return len(value)
    def flush(self): raise OSError('synthetic flush failure')
sys.stdout = BrokenFlush()
sys.__stdout__ = sys.stdout
output = sys.argv[2]
writer.read_json = lambda path: {}
writer.GitHub = lambda token: object()
writer.run_live = lambda *a, **k: {'source_commit': 'a' * 40, 'submitted': True, 'live_source_verified': True}
sys.argv = ['writer', '--producer-policy', 'unused', '--output', output, '--run-id', '123', '--expected-run-attempt', '1', '--submit']
raise SystemExit(writer.cli())
'''
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'receipt.json'
            result = subprocess.run([sys.executable, '-c', code, str(SCRIPT), str(output)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn('accepted and its receipt was written', result.stderr)
            self.assertNotIn('Exception ignored', result.stderr)
            self.assertNotIn('synthetic flush failure', result.stderr)
            self.assertTrue(json.loads(output.read_text(encoding='ascii'))['submitted'])

    def test_review_finding_closed_stdout_pipe_keeps_exit_status(self):
        code = '''\
import importlib.util, sys
spec = importlib.util.spec_from_file_location('fixture_writer', sys.argv[1])
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)
output = sys.argv[2]
writer.read_json = lambda path: {}
writer.GitHub = lambda token: object()
writer.run_live = lambda *a, **k: {'source_commit': 'a' * 40, 'submitted': True, 'live_source_verified': True}
sys.argv = ['writer', '--producer-policy', 'unused', '--output', output, '--run-id', '123', '--expected-run-attempt', '1', '--submit']
raise SystemExit(writer.cli())
'''
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'receipt.json'
            child = subprocess.Popen([sys.executable, '-c', code, str(SCRIPT), str(output)],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            child.stdout.close()
            child.stdout = None
            _, stderr = child.communicate(timeout=15)
            self.assertEqual(child.returncode, 2, stderr)
            self.assertIn('accepted and its receipt was written', stderr)
            self.assertNotIn('Exception ignored', stderr)
            self.assertTrue(json.loads(output.read_text(encoding='ascii'))['submitted'])

    def test_submission_outcome_distinguishes_accepted_receipt_write_failure(self):
        for error in (PermissionError('synthetic write failure'), ValueError('synthetic invalid path')):
            with self.subTest(error=type(error).__name__), tempfile.TemporaryDirectory() as directory:
                api = FakeAPI(self.fixture)
                root = Path(directory)
                policy = root / 'policy.json'
                policy.write_bytes(json_bytes(self.fixture.policy))
                args = ['writer', '--producer-policy', str(policy), '--output', str(root / 'receipt.json'),
                        '--run-id', '123', '--expected-run-attempt', '1', '--submit']
                with (mock.patch.object(sys, 'argv', args), mock.patch.object(writer, 'GitHub', return_value=api),
                      mock.patch.dict(writer.os.environ, {}, clear=True),
                      mock.patch.object(Path, 'write_text', side_effect=error),
                      mock.patch('sys.stderr', new_callable=io.StringIO) as log):
                    with self.assertRaises(Exception) as captured:
                        writer.main()
                self.assertEqual(type(captured.exception).__name__, 'SubmissionReceiptUnconfirmed')
                self.assertEqual(api.posts, [self.fixture.snapshot_raw])
                self.assertFalse((root / 'receipt.json').exists())
                checkpoint = json.loads(log.getvalue().split('Dependency submission acceptance: ', 1)[1])
                self.assertEqual(checkpoint['snapshot_id'], 789)
                self.assertEqual(checkpoint['snapshot_sha256'], self.fixture.provenance['snapshot_sha256'])

    def test_submission_outcome_receipt_interrupt_warns_without_masking_interrupt(self):
        api = FakeAPI(self.fixture)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / 'policy.json'
            policy.write_bytes(json_bytes(self.fixture.policy))
            args = ['writer', '--producer-policy', str(policy), '--output', str(root / 'receipt.json'),
                    '--run-id', '123', '--expected-run-attempt', '1', '--submit']
            with (mock.patch.object(sys, 'argv', args), mock.patch.object(writer, 'GitHub', return_value=api),
                  mock.patch.dict(writer.os.environ, {}, clear=True),
                  mock.patch.object(Path, 'write_text', side_effect=KeyboardInterrupt()),
                  mock.patch('sys.stderr', new_callable=io.StringIO) as stderr):
                with self.assertRaises(KeyboardInterrupt):
                    writer.main()
                self.assertIn('accepted; receipt persistence is unconfirmed', stderr.getvalue())
            self.assertEqual(api.posts, [self.fixture.snapshot_raw])

    def test_submission_outcome_partial_receipt_is_not_published(self):
        api = FakeAPI(self.fixture)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy, output = root / 'policy.json', root / 'receipt.json'
            policy.write_bytes(json_bytes(self.fixture.policy))
            args = ['writer', '--producer-policy', str(policy), '--output', str(output),
                    '--run-id', '123', '--expected-run-attempt', '1', '--submit']
            def partial(path, data, encoding):
                path.write_bytes(b'{"submitted":')
                raise OSError('synthetic partial write')
            with (mock.patch.object(sys, 'argv', args), mock.patch.object(writer, 'GitHub', return_value=api),
                  mock.patch.dict(writer.os.environ, {}, clear=True),
                  mock.patch.object(Path, 'write_text', autospec=True, side_effect=partial)):
                with self.assertRaises(writer.SubmissionReceiptUnconfirmed):
                    writer.main()
            self.assertEqual(api.posts, [self.fixture.snapshot_raw])
            self.assertFalse(output.exists())
            self.assertEqual(list(root.glob('.dependency-receipt-*')), [])

    def test_submission_outcome_receipt_publication_failure_keeps_prior_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / 'receipt.json'
            original = b'{"prior":true}\n'
            output.write_bytes(original)
            with mock.patch.object(writer.os, 'replace', side_effect=OSError('synthetic publication failure')):
                with self.assertRaises(OSError):
                    writer.write_receipt(output, {'submitted': True})
            self.assertEqual(output.read_bytes(), original)
            self.assertEqual(list(root.glob('.dependency-receipt-*')), [])

    def test_submission_outcome_short_receipt_write_keeps_prior_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / 'receipt.json'
            original = b'{"prior":true}\n'
            output.write_bytes(original)

            def short_write(path, data, encoding):
                path.write_bytes(data[:1].encode(encoding))
                return 1

            with mock.patch.object(Path, 'write_text', autospec=True, side_effect=short_write):
                with self.assertRaisesRegex(writer.Refusal, 'incomplete receipt write'):
                    writer.write_receipt(output, {'submitted': True})
            self.assertEqual(output.read_bytes(), original)
            self.assertEqual(list(root.glob('.dependency-receipt-*')), [])

    def test_submission_outcome_dry_run_write_failure_never_posts(self):
        api = FakeAPI(self.fixture)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / 'policy.json'
            policy.write_bytes(json_bytes(self.fixture.policy))
            args = ['writer', '--producer-policy', str(policy), '--output', str(root / 'receipt.json'),
                    '--run-id', '123', '--expected-run-attempt', '1']
            with (mock.patch.object(sys, 'argv', args), mock.patch.object(writer, 'GitHub', return_value=api),
                  mock.patch.dict(writer.os.environ, {}, clear=True),
                  mock.patch.object(Path, 'write_text', side_effect=PermissionError('synthetic write failure'))):
                with self.assertRaises(PermissionError):
                    writer.main()
            self.assertEqual(api.posts, [])

    def test_submission_outcome_interrupt_preserves_unknown_status(self):
        api = FakeAPI(self.fixture)
        def interrupted(raw):
            api.posts.append(raw)
            raise KeyboardInterrupt()
        api.submit = interrupted
        with mock.patch('sys.stderr', new_callable=io.StringIO) as stderr:
            with self.assertRaises(KeyboardInterrupt):
                writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
        self.assertEqual(api.posts, [self.fixture.snapshot_raw])
        self.assertIn('outcome is unknown', stderr.getvalue())
        self.assertIn('before retrying', stderr.getvalue())

    def test_submission_outcome_distinguishes_final_output_failure(self):
        class BrokenOutput:
            def __init__(self, error):
                self.error = error
            def write(self, value):
                raise self.error
            def flush(self):
                pass
        for error in (OSError('synthetic output failure'), ValueError('synthetic closed stream')):
            with self.subTest(error=type(error).__name__), tempfile.TemporaryDirectory() as directory:
                api = FakeAPI(self.fixture)
                root = Path(directory)
                policy, output = root / 'policy.json', root / 'receipt.json'
                policy.write_bytes(json_bytes(self.fixture.policy))
                args = ['writer', '--producer-policy', str(policy), '--output', str(output),
                        '--run-id', '123', '--expected-run-attempt', '1', '--submit']
                with (mock.patch.object(sys, 'argv', args), mock.patch.object(writer, 'GitHub', return_value=api),
                      mock.patch.dict(writer.os.environ, {}, clear=True), mock.patch('sys.stdout', BrokenOutput(error))):
                    with self.assertRaises(writer.SubmissionReportInterrupted):
                        writer.main()
                self.assertEqual(api.posts, [self.fixture.snapshot_raw])
                self.assertTrue(json.loads(output.read_text(encoding='ascii'))['submitted'])

    def test_submission_outcome_cli_reports_state_without_error_details(self):
        cases = (
            (writer.SubmissionOutcomeUnknown('synthetic detail'), 'outcome is unknown'),
            (writer.SubmissionOutcomeUnknown('HTTPError HTTP 403'), 'HTTPError HTTP 403'),
            (writer.SubmissionReceiptUnconfirmed('synthetic detail'), 'receipt persistence is unconfirmed'),
            (writer.SubmissionReportInterrupted('synthetic detail'), 'receipt was written'),
        )
        for error, expected in cases:
            with self.subTest(error=type(error).__name__), \
                 mock.patch.object(writer, 'main', side_effect=error), \
                 mock.patch('sys.stderr', new_callable=io.StringIO) as stderr:
                self.assertEqual(writer.cli(), 2)
                self.assertIn(expected, stderr.getvalue())
                self.assertNotIn('refused', stderr.getvalue())
                self.assertNotIn('synthetic detail', stderr.getvalue())
        with mock.patch.object(writer, 'main', side_effect=writer.Refusal('synthetic preflight')), \
             mock.patch('sys.stderr', new_callable=io.StringIO) as stderr:
            self.assertEqual(writer.cli(), 2)
            self.assertEqual(stderr.getvalue(), 'Dependency submission refused: synthetic preflight\n')

    def test_submission_outcome_cli_never_logs_untrusted_exception_values(self):
        marker = 'example.invalid/private-fixture'
        cases = (ValueError('https://' + marker), KeyError(marker),
                 self.fixture_http_error('https://' + marker, 403, 'synthetic detail'))
        for error in cases:
            with self.subTest(error=type(error).__name__), \
                 mock.patch.object(writer, 'main', side_effect=error), \
                 mock.patch('sys.stderr', new_callable=io.StringIO) as stderr:
                self.assertEqual(writer.cli(), 2)
                self.assertIn('refused before a confirmed submission', stderr.getvalue())
                self.assertIn(type(error).__name__, stderr.getvalue())
                self.assertNotIn(marker, stderr.getvalue())
                self.assertNotIn('synthetic detail', stderr.getvalue())

    def test_submission_outcome_explicit_refusal_messages_are_fixed_literals(self):
        tree = ast.parse(SCRIPT.read_text(encoding='utf-8'))
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and
                 isinstance(node.func, ast.Name) and node.func.id == 'require']
        self.assertTrue(calls)
        for call in calls:
            with self.subTest(line=call.lineno):
                self.assertGreaterEqual(len(call.args), 2)
                self.assertIsInstance(call.args[1], ast.Constant)
                self.assertIsInstance(call.args[1].value, str)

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
                                    {'Location': 'https://artifacts.example.com/signed.zip'}, io.BytesIO(b''))
                return io.BytesIO(b'bounded archive bytes')
        api = writer.GitHub('synthetic-unit-test-token')
        api.opener = Opener()
        self.assertEqual(api.download(456), b'bounded archive bytes')
        self.assertTrue(requests[0].get_header('Authorization'))
        self.assertIsNone(requests[1].get_header('Authorization'))
        self.assertTrue(requests[0].full_url.startswith(writer.API))

    def test_real_zip_transport_recovers_only_not_found_or_gone_without_posting(self):
        accepted, controller, receipt_artifact = self.self_contained_receipt()
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('dependency-submission-receipt.json', json_bytes(accepted))
        receipt_zip = stream.getvalue()
        receipt_artifact.update(size_in_bytes=len(receipt_zip), digest='sha256:' + writer.digest(receipt_zip))
        location = 'https://storage.example.invalid/retained.zip'

        cases = ((404, False), (410, False), (404, True), (410, True),
                 (403, False), (429, False), (500, False))
        for status, corrupt in cases:
            with self.subTest(status=status, corrupt=corrupt):
                api = writer.GitHub('synthetic-unit-test-token')
                metadata = FakeAPI(self.fixture)
                paths, requests = [], []
                selected_receipt = dict(receipt_artifact)
                if corrupt:
                    selected_receipt['digest'] = 'sha256:' + '0' * 64

                def get(path):
                    paths.append(path)
                    if path == 'actions/runs/456':
                        return controller
                    if path == 'actions/runs/456/artifacts?per_page=100':
                        return {'total_count': 1, 'artifacts': [selected_receipt]}
                    controls = {
                        writer.WRITER_PATH: (SCRIPT.parents[1] / writer.WRITER_PATH).read_bytes(),
                        'scripts/submit_validated_dependency_snapshot.py': SCRIPT.read_bytes(),
                    }
                    for name, data in controls.items():
                        if path == 'contents/' + name + '?ref=' + 'c' * 40:
                            return {'path': name, 'type': 'file', 'size': len(data),
                                    'encoding': 'base64', 'content': base64.b64encode(data).decode()}
                    return metadata.get(path)

                def open_request(request, timeout):
                    requests.append(request)
                    self.assertEqual(request.get_method(), 'GET')
                    if request.full_url == writer.API + 'actions/artifacts/456/zip':
                        raise HTTPError(request.full_url, status, 'synthetic', {}, io.BytesIO(b''))
                    if request.full_url == writer.API + 'actions/artifacts/999/zip':
                        raise HTTPError(request.full_url, 302, 'synthetic', {'Location': location}, io.BytesIO(b''))
                    if request.full_url == location:
                        self.assertIsNone(request.get_header('Authorization'))
                        return io.BytesIO(receipt_zip)
                    raise AssertionError('unexpected synthetic transport request')

                with (mock.patch.object(api, 'get', side_effect=get),
                      mock.patch.object(api.opener, 'open', side_effect=open_request),
                      mock.patch.object(api, 'submit') as post):
                    if status in (404, 410) and not corrupt:
                        self.assertEqual(writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                                        writer_run=(456, 2, 'c' * 40)), accepted)
                        self.assertIn('actions/runs/456/artifacts?per_page=100', paths)
                        self.assertEqual(len(requests), 3)
                    elif corrupt:
                        with self.assertRaisesRegex(writer.Refusal, 'writer receipt artifact digest differs'):
                            writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                            writer_run=(456, 2, 'c' * 40))
                        self.assertIn('actions/runs/456/artifacts?per_page=100', paths)
                        self.assertEqual(len(requests), 3)
                    else:
                        with self.assertRaisesRegex(writer.Refusal, 'expected redirect'):
                            writer.run_live(api, 123, 1, self.fixture.policy, submit=True,
                                            writer_run=(456, 2, 'c' * 40))
                        self.assertNotIn('actions/runs/456/artifacts?per_page=100', paths)
                        self.assertEqual(len(requests), 1)
                    post.assert_not_called()

    def test_zip_transport_rejects_other_statuses_and_non_redirect_success(self):
        api = writer.GitHub('synthetic-unit-test-token')
        for status in (301, 303, 307, 308, 401, 403, 429, 500):
            error = HTTPError(writer.API + 'actions/artifacts/456/zip', status, 'synthetic', {}, io.BytesIO(b''))
            with self.subTest(status=status), mock.patch.object(api.opener, 'open', side_effect=error) as send:
                with self.assertRaisesRegex(writer.Refusal, 'expected redirect'):
                    api.download(456)
                send.assert_called_once()
        for status in (200, 201, 206):
            direct = io.BytesIO(b'unexpected direct response')
            direct.status = status
            with self.subTest(status=status), mock.patch.object(api.opener, 'open', return_value=direct) as send:
                with self.assertRaisesRegex(writer.Refusal, 'expected redirect'):
                    api.download(456)
                send.assert_called_once()
            self.assertTrue(direct.closed)

        for location in ('', 'http://storage.example.invalid/file',
                         'https://storage.example.invalid/file#fragment'):
            error = HTTPError(writer.API + 'actions/artifacts/456/zip', 302, 'synthetic',
                              {'Location': location}, io.BytesIO(b''))
            with self.subTest(location=location), mock.patch.object(api.opener, 'open', side_effect=error) as send:
                with self.assertRaisesRegex(writer.Refusal, 'redirect is invalid'):
                    api.download(456)
                send.assert_called_once()

    def test_zip_not_found_and_gone_propagate_without_authorizing_a_new_post(self):
        for status in (404, 410):
            with self.subTest(status=status):
                api = writer.GitHub('synthetic-unit-test-token')
                metadata = FakeAPI(self.fixture)
                def unavailable(request, timeout):
                    raise HTTPError(request.full_url, status, 'synthetic', {}, io.BytesIO(b''))
                with (mock.patch.object(api, 'get', side_effect=metadata.get),
                      mock.patch.object(api.opener, 'open', side_effect=unavailable),
                      mock.patch.object(api, 'submit') as post):
                    with self.assertRaises(HTTPError) as caught:
                        writer.run_live(api, 123, 1, self.fixture.policy, submit=True)
                    self.assertEqual(caught.exception.code, status)
                    post.assert_not_called()


if __name__ == '__main__':
    unittest.main()
