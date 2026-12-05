"""Data-only consumer controls; all network and POST operations are mocked."""
import base64
from copy import deepcopy
from email.message import Message
import importlib.util
import io
import json
from pathlib import Path
import re
import stat
import sys
import unittest
from unittest import mock
import urllib.error
import urllib.response
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('isolated_submission', ROOT / 'scripts/submit_dependency_snapshot.py')
submission = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(submission)
FIXTURE = json.loads((ROOT / 'tests/fixtures/dependency-submission-provenance.json').read_text())
ARCHIVE = base64.b64decode((ROOT / 'tests/fixtures/dependency-submission-artifact.b64').read_text(), validate=False)
REGISTRY = json.loads((ROOT / 'docs/review-followup-round2-utc.json').read_text())
POLICY = json.loads((ROOT / 'tests/fixtures/dependency-submission-policy-round2.json').read_text())
CURRENT_POLICY = json.loads((ROOT / submission.POLICY_PATH).read_text())


def environment():
    return {
        'GITHUB_EVENT_NAME': 'workflow_run',
        'GITHUB_REPOSITORY': submission.REPOSITORY,
        'GITHUB_REF': 'refs/heads/main',
        'GITHUB_WORKFLOW_REF': submission.REPOSITORY + '/' + submission.CONSUMER_PATH + '@refs/heads/main',
        'GITHUB_SHA': 'a' * 40,
        'GITHUB_WORKFLOW_SHA': 'a' * 40,
    }


def event():
    return {
        'action': 'completed',
        'repository': {'id': submission.REPOSITORY_ID, 'full_name': submission.REPOSITORY, 'default_branch': 'main'},
        'workflow_run': deepcopy(FIXTURE['run']),
    }


class FakeAPI:
    def __init__(self):
        self.run = deepcopy(FIXTURE['run'])
        self.jobs = [deepcopy(FIXTURE['job'])]
        self.artifacts = [deepcopy(FIXTURE['artifact'])]
        self.pull = deepcopy(FIXTURE['pull'])
        self.head = deepcopy(FIXTURE['head_commit'])
        # The archived graph remains authentic. The new producer uses a modeled
        # direct head checkout here; historical merge provenance is retained in
        # FIXTURE and separately rejected by the current consumer policy.
        self.checkout = deepcopy(self.head)
        self.log_text = FIXTURE['checkout_log'].replace(
            FIXTURE['checkout_commit']['sha'], self.head['sha'])
        self.archive_raw = ARCHIVE
        self.posts = []
        self.gets = []
        self.run_reads = 0
        self.pull_reads = 0
        self.change_run_on_recheck = False
        self.change_pull_on_recheck = False
        self.rerun_during_pull_recheck = False
        self.read_archives = 0

    def get(self, path):
        self.gets.append(path)
        if path == submission.BASE + '/actions/runs/' + str(self.run['id']):
            self.run_reads += 1
            value = deepcopy(self.run)
            if self.change_run_on_recheck and self.run_reads > 1:
                value['run_attempt'] += 1
            return value
        if path == submission.BASE + '/pulls/13':
            self.pull_reads += 1
            value = deepcopy(self.pull)
            if self.change_pull_on_recheck and self.pull_reads > 1:
                value['head']['sha'] = 'f' * 40
            if self.rerun_during_pull_recheck and self.pull_reads > 1:
                self.run['run_attempt'] += 1
            return value
        if path == submission.BASE + '/git/commits/' + self.head['sha']:
            return deepcopy(self.head)
        if path == submission.BASE + '/git/commits/' + self.checkout['sha']:
            return deepcopy(self.checkout)
        raise AssertionError('Unexpected mock API path: ' + path)

    def collection(self, path, key):
        if key == 'jobs':
            expected = submission.BASE + '/actions/runs/' + str(self.run['id']) + '/attempts/' + str(self.run['run_attempt']) + '/jobs'
            assert path == expected
            return deepcopy(self.jobs)
        assert key == 'artifacts'
        assert path == submission.BASE + '/actions/runs/' + str(self.run['id']) + '/artifacts'
        return deepcopy(self.artifacts)

    def log(self, job_id):
        assert job_id == self.jobs[0]['id']
        return self.log_text

    def archive(self, artifact_id):
        assert artifact_id == self.artifacts[0]['id']
        self.read_archives += 1
        return self.archive_raw

    def submit(self, raw):
        self.posts.append(raw)
        return {'id': 1, 'result': 'SUCCESS'}


class DependencySubmissionTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeAPI()
        self.trigger = event()
        self.env = environment()
        self.registry = deepcopy(REGISTRY)
        self.policy = deepcopy(POLICY)

    def run_guard(self, submit=False):
        return submission.validate_and_submit(self.api, self.trigger, self.env, self.registry, self.policy, submit)

    def activate_mock_only(self):
        self.policy['enabled'] = True
        self.policy['monitoring_coverage_approved'] = True

    def reject(self, pattern):
        with self.assertRaisesRegex(submission.Rejected, pattern):
            self.run_guard()
        self.assertEqual([], self.api.posts)

    def replace_archive(self, entries):
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries:
                archive.writestr(name, data)
        self.api.archive_raw = output.getvalue()
        self.api.artifacts[0]['size_in_bytes'] = len(output.getvalue())
        self.api.artifacts[0]['digest'] = submission.digest(output.getvalue())

    def replace_snapshot(self, change):
        with zipfile.ZipFile(io.BytesIO(ARCHIVE)) as archive:
            snapshot = json.loads(archive.read(submission.MEMBER_NAME))
        change(snapshot)
        self.replace_archive([(submission.MEMBER_NAME, json.dumps(snapshot).encode())])

    def test_captured_graph_with_modeled_head_checkout_validates_without_submission(self):
        receipt = self.run_guard()
        self.assertEqual('validate-only', receipt['mode'])
        self.assertEqual(FIXTURE['artifact']['digest'], receipt['artifact_digest'])
        self.assertEqual(FIXTURE['head_commit']['tree']['sha'], receipt['checkout_tree'])
        self.assertGreater(receipt['nodes'], 50)
        self.assertEqual([], self.api.posts)
        self.assertEqual(1, self.api.read_archives)

    def test_current_inventory_registration_binds_every_current_proposal(self):
        registry = json.loads((ROOT / submission.REGISTRY_PATH).read_text())
        expected = {row['pull_request'].rsplit('/', 1)[-1]: row
                    for row in registry['groups'].values()}
        self.assertEqual(13, len(expected))
        self.assertEqual(set(expected), set(CURRENT_POLICY['inventory_pins']))
        for number, source in expected.items():
            with self.subTest(pr=number):
                pin = CURRENT_POLICY['inventory_pins'][number]
                self.assertEqual(source['source_commit'], pin['source_commit'])
                self.assertEqual(source['source_tree'], pin['source_tree'])
                self.assertRegex(pin['manifests_digest'], r'^sha256:[0-9a-f]{64}$')
                run = {'head_sha': source['source_commit'], 'head_branch': source['branch']}
                resolved = submission.resolve_source(run, registry, CURRENT_POLICY)
                self.assertEqual(resolved['pr'], int(number))
                self.assertEqual(resolved['manifests_digest'], pin['manifests_digest'])
        for unsupported in (1, 4, True, 2.0, '3'):
            with self.subTest(unsupported_round=unsupported), self.assertRaisesRegex(
                    submission.Rejected, 'unsupported trusted source registry'):
                submission.resolve_source(run, dict(registry, round=unsupported), CURRENT_POLICY)

    def test_inactive_policy_rejects_submit_before_api_access(self):
        with self.assertRaisesRegex(submission.Rejected, 'inactive'):
            self.run_guard(submit=True)
        self.assertEqual([], self.api.gets)
        self.assertEqual([], self.api.posts)

    def test_reviewed_mock_submission_uses_same_bytes_once(self):
        self.activate_mock_only()
        receipt = self.run_guard(submit=True)
        with zipfile.ZipFile(io.BytesIO(ARCHIVE)) as archive:
            expected = archive.read(submission.MEMBER_NAME)
        self.assertEqual([expected], self.api.posts)
        self.assertEqual(1, self.api.read_archives)
        self.assertEqual('submitted', receipt['mode'])
        self.assertFalse(receipt['risk_accepted'])

    def test_incomplete_monitoring_blocks_activation(self):
        self.policy['enabled'] = True
        with self.assertRaisesRegex(submission.Rejected, 'monitoring coverage'):
            self.run_guard(submit=True)
        self.assertEqual([], self.api.posts)

    def test_untrusted_consumer_context_is_rejected(self):
        changes = [
            ('GITHUB_EVENT_NAME', 'pull_request'),
            ('GITHUB_REPOSITORY', 'other/repository'),
            ('GITHUB_REF', 'refs/pull/13/merge'),
            ('GITHUB_WORKFLOW_SHA', 'b' * 40),
            ('GITHUB_WORKFLOW_REF', submission.REPOSITORY + '/' + submission.CONSUMER_PATH + '@refs/heads/attacker'),
        ]
        for key, value in changes:
            with self.subTest(key=key):
                self.env = environment()
                self.env[key] = value
                self.reject('consumer')

    def test_producer_workflow_and_repository_are_bound(self):
        for key, value in [('workflow_id', 1), ('path', '.github/workflows/other.yml'), ('status', 'in_progress')]:
            with self.subTest(key=key):
                self.api = FakeAPI()
                self.api.run[key] = value
                self.reject('producer')
        self.api = FakeAPI()
        self.api.run['head_repository']['id'] += 1
        self.reject('repository')

    def test_unregistered_source_event_and_head_are_rejected(self):
        self.api.run['event'] = self.trigger['workflow_run']['event'] = 'push'
        self.reject('unregistered producer event')
        self.api = FakeAPI()
        self.trigger = event()
        self.api.run['head_sha'] = self.trigger['workflow_run']['head_sha'] = 'f' * 40
        self.reject('source is not uniquely registered')

    def test_current_pull_identity_and_source_must_match(self):
        self.api.pull['head']['sha'] = 'f' * 40
        self.reject('source changed')
        self.api = FakeAPI()
        self.api.pull['head']['repo']['id'] += 1
        self.reject('source changed')
        self.api = FakeAPI()
        self.api.pull['state'] = 'closed'
        self.reject('not open')

    def test_source_and_checkout_trees_are_bound(self):
        self.api.head['tree']['sha'] = 'f' * 40
        self.reject('tree mismatch')
        self.api = FakeAPI()
        source = submission.resolve_source(self.api.run, self.registry, self.policy)
        self.api.checkout['tree']['sha'] = 'f' * 40
        with self.assertRaisesRegex(submission.Rejected, 'actual checkout tree mismatch'):
            submission.validate_checkout(source, self.api.head, self.api.checkout,
                                         self.api.head['sha'])

    def test_merge_checkout_is_rejected_even_if_it_has_the_pinned_tree(self):
        self.api.checkout = deepcopy(FIXTURE['checkout_commit'])
        self.api.log_text = FIXTURE['checkout_log']
        self.reject('not the pinned product head')
        self.assertEqual(0, self.api.read_archives)

    def test_base_only_additions_cannot_be_credited_to_the_product_head(self):
        self.api.checkout = deepcopy(FIXTURE['checkout_commit'])
        self.api.checkout['tree']['sha'] = 'f' * 40
        self.api.log_text = FIXTURE['checkout_log']
        self.reject('not the pinned product head')
        self.assertEqual(0, self.api.read_archives)

    def test_missing_or_ambiguous_checkout_log_is_rejected(self):
        self.api.log_text = ''
        self.reject('unambiguous source')
        self.api = FakeAPI()
        self.api.log_text *= 2
        self.reject('unambiguous source')

    def test_missing_duplicate_failed_or_stale_job_is_rejected(self):
        for variant in ('missing', 'duplicate', 'failed', 'attempt', 'run'):
            with self.subTest(variant=variant):
                self.api = FakeAPI()
                if variant == 'missing': self.api.jobs = []
                elif variant == 'duplicate': self.api.jobs *= 2
                elif variant == 'failed': self.api.jobs[0]['conclusion'] = 'failure'
                elif variant == 'attempt': self.api.jobs[0]['run_attempt'] += 1
                else: self.api.jobs[0]['run_id'] += 1
                self.reject('dependency job')

    def test_missing_duplicate_expired_or_stale_artifact_is_rejected(self):
        for variant in ('missing', 'duplicate', 'expired', 'head', 'run', 'time'):
            with self.subTest(variant=variant):
                self.api = FakeAPI()
                if variant == 'missing': self.api.artifacts = []
                elif variant == 'duplicate': self.api.artifacts *= 2
                elif variant == 'expired': self.api.artifacts[0]['expired'] = True
                elif variant == 'head': self.api.artifacts[0]['workflow_run']['head_sha'] = 'f' * 40
                elif variant == 'run': self.api.artifacts[0]['workflow_run']['id'] += 1
                else: self.api.artifacts[0]['created_at'] = '2020-01-01T00:00:00Z'
                self.reject('artifact')

    def test_unauthenticated_archive_digest_fails_before_json(self):
        previous_digest = self.api.artifacts[0]['digest']
        # Keep a fully parseable and otherwise valid archive. Skipping the digest
        # gate must make this exact counterfactual pass, not fail at ZIP parsing.
        self.replace_snapshot(lambda d: d.update(scanned='2026-12-05T00:09:16Z'))
        self.api.artifacts[0]['digest'] = previous_digest
        self.reject('ZIP digest')

    def test_zip_rejects_extra_path_duplicate_and_symlink_members(self):
        with zipfile.ZipFile(io.BytesIO(ARCHIVE)) as archive:
            valid = archive.read(submission.MEMBER_NAME)
        for names in ([submission.MEMBER_NAME, 'extra.py'], ['../escape'], ['/absolute'],
                      ['dependency-graph-reports\\ci-dependency-graph.json'],
                      [submission.MEMBER_NAME, submission.MEMBER_NAME]):
            with self.subTest(names=names):
                self.api = FakeAPI()
                with mock.patch('warnings.warn'):
                    self.replace_archive([(name, valid) for name in names])
                self.reject('exactly the expected JSON')
        info = zipfile.ZipInfo(submission.MEMBER_NAME)
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.replace_archive([(info, b'/etc/passwd')])
        self.reject('plain unencrypted')

    def test_zip_decompression_and_metadata_are_bounded(self):
        self.replace_archive([(submission.MEMBER_NAME, b' ' * 300)])
        with mock.patch.object(submission, 'MAX_SNAPSHOT', 100):
            self.reject('oversized artifact')
        stream = mock.Mock()
        stream.read.return_value = b'x' * 101
        with self.assertRaisesRegex(submission.Rejected, 'byte limit'):
            submission.bounded_read(stream, 100)
        stream.read.assert_called_once_with(101)

    def test_duplicate_json_keys_and_nonfinite_numbers_are_rejected(self):
        with zipfile.ZipFile(io.BytesIO(ARCHIVE)) as archive:
            valid = archive.read(submission.MEMBER_NAME).rstrip()
        duplicate = valid[:-1] + b', "sha": "' + FIXTURE['run']['head_sha'].encode() + b'"}'
        self.replace_archive([(submission.MEMBER_NAME, duplicate)])
        self.reject('invalid JSON')
        for data in (b'{"sha":"a","sha":"b"}', b'{"x":NaN}', b'{"x":Infinity}', b'\xff'):
            with self.subTest(data=data):
                self.replace_archive([(submission.MEMBER_NAME, data)])
                self.reject('invalid JSON')

    def test_snapshot_source_detector_and_job_are_bound(self):
        variants = [
            lambda d: d.update(sha='f' * 40),
            lambda d: d.update(ref='refs/heads/main'),
            lambda d: d['job'].update(id='1'),
            lambda d: d['detector'].update(version='unknown'),
        ]
        for change in variants:
            with self.subTest(change=change):
                self.api = FakeAPI()
                self.replace_snapshot(change)
                self.reject('snapshot (source|producer)')

    def test_schema_edges_and_versioned_purls_are_checked_before_inventory(self):
        def node(d): return next(iter(next(iter(d['manifests'].values()))['resolved'].values()))
        variants = [
            lambda d: d.update(executable='ignored.py'),
            lambda d: node(d).update(package_url='https://attacker.invalid/run.py'),
            lambda d: node(d).update(dependencies=['missing:dependency:1']),
            lambda d: node(d).update(scope='unsupported'),
        ]
        for change in variants:
            with self.subTest(change=change):
                self.api = FakeAPI()
                self.replace_snapshot(change)
                self.reject('schema|package URL|edges|scope')

    def test_empty_or_semantically_changed_inventory_is_rejected(self):
        self.replace_snapshot(lambda d: d.update(manifests={}))
        self.reject('empty')
        self.api = FakeAPI()
        def change(d):
            node = next(iter(next(iter(d['manifests'].values()))['resolved'].values()))
            node['relationship'] = 'indirect' if node['relationship'] == 'direct' else 'direct'
        self.replace_snapshot(change)
        self.reject('complete inventory')

    def test_reviewed_inventory_pin_cannot_be_transferred_between_sources(self):
        self.policy['inventory_pins']['13']['source_commit'] = 'f' * 40
        self.reject('reviewed inventory pin')

    def test_late_pr_advance_blocks_even_mock_submission(self):
        self.activate_mock_only()
        self.api.change_pull_on_recheck = True
        with self.assertRaisesRegex(submission.Rejected, 'source changed'):
            self.run_guard(submit=True)
        self.assertEqual([], self.api.posts)
        self.assertEqual(1, self.api.read_archives)

    def test_late_run_attempt_change_blocks_even_mock_submission(self):
        self.activate_mock_only()
        self.api.change_run_on_recheck = True
        with self.assertRaisesRegex(submission.Rejected, 'run_attempt'):
            self.run_guard(submit=True)
        self.assertEqual([], self.api.posts)

    def test_rerun_during_pull_recheck_blocks_receipt_and_mock_submission(self):
        self.activate_mock_only()
        self.api.rerun_during_pull_recheck = True
        with self.assertRaisesRegex(submission.Rejected, 'run_attempt'):
            self.run_guard(submit=True)
        self.assertEqual([], self.api.posts)

    def test_final_run_observation_follows_final_pull_observation(self):
        self.run_guard()
        self.assertEqual([submission.BASE + '/pulls/13',
                          submission.BASE + '/actions/runs/' + str(self.api.run['id'])],
                         self.api.gets[-2:])

    def test_committed_workflow_has_literal_inactive_guard(self):
        workflow = (ROOT / submission.CONSUMER_PATH).read_text()
        job = re.search(r'(?ms)^  submit-data:\n(?:(?!^  [^ ]).)*', workflow)
        self.assertIsNotNone(job)
        self.assertEqual(['${{ false }}'],
                         re.findall(r'^    if: (.+)$', job.group(0), re.MULTILINE))
        self.assertEqual(2, workflow.count('persist-credentials: false'))
        self.assertEqual(2, workflow.count('ref: ${{ github.sha }}'))
        self.assertNotIn('workflow_run.head_sha', workflow)
        self.assertNotIn('gradle/actions', workflow)
        self.assertFalse(CURRENT_POLICY['enabled'])
        self.assertFalse(CURRENT_POLICY['monitoring_coverage_approved'])


class TransportTests(unittest.TestCase):
    def test_storage_redirect_never_receives_api_authorization(self):
        requests = []
        def https_open(handler, request):
            requests.append(request)
            first = len(requests) == 1
            headers = Message()
            if first:
                headers['Location'] = 'https://artifact.blob.core.windows.net/signed?token=opaque'
            response = urllib.response.addinfourl(io.BytesIO(b'' if first else b'zip'),
                headers, request.full_url, 302 if first else 200)
            response.msg = 'Found' if first else 'OK'
            return response
        # Keep the production build_opener and NoRedirect handler. Only the
        # HTTPS transport is replaced, so losing NoRedirect leaks the mock
        # Authorization header and this control fails without using a network.
        with mock.patch.object(submission.urllib.request.HTTPSHandler, 'https_open', https_open):
            api = submission.GitHubAPI('fake-secret-never-real')
            self.assertEqual(b'zip', api.archive(1))
        self.assertEqual(2, len(requests))
        self.assertEqual('Bearer fake-secret-never-real', requests[0].get_header('Authorization'))
        self.assertIsNone(requests[1].get_header('Authorization'))
        self.assertNotIn('fake-secret-never-real', requests[1].full_url)

    def test_production_opener_rejects_a_second_storage_redirect(self):
        requests = []
        def https_open(handler, request):
            requests.append(request)
            self.assertLessEqual(len(requests), 2, 'a second storage redirect was followed')
            location = ('https://artifact.blob.core.windows.net/signed' if len(requests) == 1
                        else 'https://second.invalid/forbidden')
            headers = Message()
            headers['Location'] = location
            response = urllib.response.addinfourl(io.BytesIO(), headers, request.full_url, 302)
            response.msg = 'Found'
            return response
        with mock.patch.object(submission.urllib.request.HTTPSHandler, 'https_open', https_open):
            api = submission.GitHubAPI('fake-secret-never-real')
            with self.assertRaisesRegex(submission.Rejected, 'storage request failed'):
                api.archive(1)
        self.assertEqual(2, len(requests))
        self.assertEqual('Bearer fake-secret-never-real', requests[0].get_header('Authorization'))
        self.assertIsNone(requests[1].get_header('Authorization'))

    def test_unsafe_redirect_is_rejected(self):
        for location in ('http://artifact.invalid/data', 'https://user:pass@artifact.invalid/data',
                         'file:///etc/passwd', 'https://artifact.invalid:8443/data'):
            with self.subTest(location=location):
                opener = mock.Mock()
                opener.open.side_effect = urllib.error.HTTPError('https://api.github.com', 302,
                    'Found', {'Location': location}, io.BytesIO())
                api = submission.GitHubAPI('mock-token', opener=opener)
                with self.assertRaisesRegex(submission.Rejected, 'unsafe artifact'):
                    api.archive(1)
                self.assertEqual(1, opener.open.call_count)

    def test_client_cannot_post_without_opt_in_or_to_other_endpoint(self):
        opener = mock.Mock()
        api = submission.GitHubAPI('mock-token', opener=opener)
        with self.assertRaisesRegex(submission.Rejected, 'not authorized'):
            api.submit(b'{}')
        api.allow_submit = True
        with self.assertRaisesRegex(submission.Rejected, 'not authorized'):
            api.request(submission.BASE + '/issues', payload=b'{}')
        with self.assertRaisesRegex(submission.Rejected, 'outside fixed repository'):
            api.request('/repos/other/repo/issues', payload=b'{}')
        opener.open.assert_not_called()

    def test_incomplete_api_pagination_is_rejected(self):
        api = submission.GitHubAPI('mock-token')
        with mock.patch.object(api, 'get', return_value={'total_count': 2, 'jobs': [{}]}):
            with self.assertRaisesRegex(submission.Rejected, 'incomplete API collection'):
                api.collection(submission.BASE + '/actions/runs/1/jobs', 'jobs')


if __name__ == '__main__':
    unittest.main()
