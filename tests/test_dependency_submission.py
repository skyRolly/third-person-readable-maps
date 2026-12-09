"""Data-only consumer controls; all network and POST operations are mocked."""
import base64
from copy import deepcopy
from datetime import timedelta
from email.message import Message
import hmac
import importlib.util
import io
from itertools import product
import json
import multiprocessing
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.response
import zipfile

import git_fixture_env


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('isolated_submission', ROOT / 'scripts/submit_dependency_snapshot.py')
submission = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(submission)
FIXTURE = json.loads((ROOT / 'tests/fixtures/dependency-submission-provenance.json').read_text())
ARCHIVE = base64.b64decode((ROOT / 'tests/fixtures/dependency-submission-artifact.b64').read_text(), validate=False)
REGISTRY = json.loads((ROOT / 'docs/review-followup-round2-utc.json').read_text())
POLICY = json.loads((ROOT / 'tests/fixtures/dependency-submission-policy-round2.json').read_text())
CURRENT_POLICY = json.loads((ROOT / submission.POLICY_PATH).read_text())
ATTEMPT_PROJECTIONS = json.loads((ROOT / 'tests/fixtures/dependency-submission-attempt-projection.json').read_text())
ARTIFACT_RETRIES = json.loads((ROOT / 'tests/fixtures/dependency-submission-artifact-retry.json').read_text())
MOCK_VERIFIER_DIGESTS = {key: submission.digest(data).removeprefix('sha256:') for key, data in zip(
    submission.VERIFIER_INPUT_FIELDS, ((ROOT / 'scripts/submit_dependency_snapshot.py').read_bytes(),
                                       submission.json_bytes(POLICY), submission.json_bytes(REGISTRY), b'{}'),
    strict=True)}


def outcome_temporary_directory():
    """Use a test base that satisfies the unchanged production ancestor checks."""
    candidates = dict.fromkeys((tempfile.gettempdir(), '/tmp', '/var/tmp'))
    for candidate in candidates:
        temporary = None
        try:
            temporary = tempfile.TemporaryDirectory(dir=Path(candidate).resolve())
            submission.PublicationOutcomeStore(Path(temporary.name).resolve())
            return temporary
        except (OSError, submission.Rejected):
            if temporary is not None:
                temporary.cleanup()
    raise RuntimeError('no trusted temporary base for the publication-store fixture')


def modeled_run():
    run = deepcopy(FIXTURE['run'])
    # The preserved historical fixture omitted the API run start. Model its
    # first-attempt boundary at the observed job start without rewriting it.
    run['run_started_at'] = FIXTURE['job']['started_at']
    return run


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
        'workflow_run': modeled_run(),
    }


class FakeAPI:
    def __init__(self):
        self.run = modeled_run()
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
        self.reference = None
        self.branch_reads = 0
        self.change_branch_on_recheck = False
        self.rerun_during_branch_recheck = False
        self.change_run_on_recheck = False
        self.change_run_start_on_recheck = False
        self.change_pull_on_recheck = False
        self.rerun_during_pull_recheck = False
        self.read_archives = 0
        self.read_logs = 0

    def get(self, path):
        self.gets.append(path)
        if self.reference is not None and path == submission.BASE + '/git/ref/heads/' + self.run['head_branch']:
            self.branch_reads += 1
            value = deepcopy(self.reference)
            if self.change_branch_on_recheck and self.branch_reads > 1:
                value['object']['sha'] = 'f' * 40
            if self.rerun_during_branch_recheck and self.branch_reads > 1:
                self.run['run_attempt'] += 1
            return value
        if path == submission.BASE + '/actions/runs/' + str(self.run['id']):
            self.run_reads += 1
            value = deepcopy(self.run)
            if self.change_run_on_recheck and self.run_reads > 1:
                value['run_attempt'] += 1
            if self.change_run_start_on_recheck and self.run_reads > 1:
                value['run_started_at'] = '2026-12-05T00:10:00Z'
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
        self.read_logs += 1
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
        self.maintenance = None
        self.outcomes = None

    def run_guard(self, submit=False):
        return submission.validate_and_submit(self.api, self.trigger, self.env, self.registry, self.policy,
                                               submit, maintenance=self.maintenance, outcome_store=self.outcomes,
                                               verifier_input_digests=MOCK_VERIFIER_DIGESTS if submit else None)

    def activate_mock_only(self):
        self.policy['enabled'] = True
        self.policy['monitoring_coverage_approved'] = True
        if os.name == 'posix':
            temporary = outcome_temporary_directory()
            self.addCleanup(temporary.cleanup)
            self.outcomes = submission.PublicationOutcomeStore.initialize(Path(temporary.name).resolve())
        else:
            # The protected store targets the Linux submission job. These
            # data-only admission controls also run on other test hosts.
            self.outcomes = mock.MagicMock()
            self.outcomes._reserve.return_value = ('mock reservation', None)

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

    def checked_snapshot_observations(self, registry_round=8):
        self.registry['round'] = registry_round
        source = submission.resolve_source(self.api.run, self.registry, self.policy)
        raw, _ = submission.unpack_snapshot(self.api.archive_raw, self.api.artifacts[0])
        boundary = {'actual_checkout_sha': source['source_commit'], 'source_sha': source['source_commit'],
                    'source_tree': source['source_tree'], 'event_ref': source['ref'],
                    'snapshot_checked': False, 'source_file_count': 2, 'source_manifest_sha256': 'b' * 64}
        exported = {'schema': 1, 'source_sha': source['source_commit'], 'source_tree': source['source_tree'],
                    'event_ref': source['ref'], 'source_manifest_sha256': boundary['source_manifest_sha256'],
                    'member': submission.MEMBER_NAME, 'sha256': submission.digest(raw).removeprefix('sha256:'),
                    'bytes': len(raw)}
        stamp = self.api.jobs[0]['started_at']
        return [(stamp, boundary), (stamp, {**boundary, 'snapshot_checked': True}),
                (stamp, {'dependency_snapshot_export': exported})]

    def append_snapshot_observations(self, observations):
        self.api.log_text += '\n' + '\n'.join(stamp + ' ' + json.dumps(record, sort_keys=True)
                                             for stamp, record in observations) + '\n'

    def test_current_registry_requires_checked_snapshot_export_bytes_before_use(self):
        observations = self.checked_snapshot_observations()
        self.append_snapshot_observations(observations)
        result = self.run_guard()
        self.assertEqual(result['checked_snapshot_export'], observations[-1][1]['dependency_snapshot_export'])
        self.assertEqual(result['snapshot_digest'], 'sha256:' + result['checked_snapshot_export']['sha256'])
        self.assertEqual((self.api.read_logs, self.api.read_archives), (1, 1))
        self.assertEqual(self.api.posts, [])

    def test_successor_registry_keeps_checked_export_identity_and_byte_requirements(self):
        cases = ('valid', 'missing', 'duplicate', 'wrong-order', 'rehashed', 'wrong-source', 'wrong-digest')
        for registry_round, selected in product((9, 10), cases):
            self.setUp()
            observations = self.checked_snapshot_observations(registry_round)
            if selected == 'missing':
                observations.pop()
            elif selected == 'duplicate':
                observations.append(deepcopy(observations[-1]))
            elif selected == 'wrong-order':
                observations = [observations[index] for index in (2, 0, 1)]
            elif selected == 'wrong-source':
                observations[-1][1]['dependency_snapshot_export']['source_sha'] = 'f' * 40
            elif selected == 'wrong-digest':
                observations[-1][1]['dependency_snapshot_export']['sha256'] = 'f' * 64
            self.append_snapshot_observations(observations)
            if selected == 'rehashed':
                raw, _ = submission.unpack_snapshot(self.api.archive_raw, self.api.artifacts[0])
                self.replace_archive([(submission.MEMBER_NAME, raw + b'\n')])
            with self.subTest(registry_round=registry_round, selected=selected):
                if selected == 'valid':
                    result = self.run_guard()
                    self.assertEqual(result['checked_snapshot_export'],
                                     observations[-1][1]['dependency_snapshot_export'])
                    self.assertEqual(result['snapshot_digest'],
                                     'sha256:' + result['checked_snapshot_export']['sha256'])
                else:
                    with self.assertRaises(submission.Rejected):
                        self.run_guard()
                self.assertEqual(self.api.posts, [])

    def test_equal_timestamp_snapshot_observations_still_require_physical_log_order(self):
        observations = self.checked_snapshot_observations()
        self.assertEqual(len({stamp for stamp, _ in observations}), 1)
        self.append_snapshot_observations(observations)
        self.assertEqual(self.run_guard()['checked_snapshot_export'],
                         observations[-1][1]['dependency_snapshot_export'])
        self.assertEqual(self.api.posts, [])
        for order in ((2, 0, 1), (0, 2, 1)):
            self.setUp()
            observations = self.checked_snapshot_observations()
            self.assertEqual(len({stamp for stamp, _ in observations}), 1)
            self.append_snapshot_observations([observations[index] for index in order])
            with self.subTest(order=order):
                self.reject('checked snapshot observations are out of log order')

    def test_current_registry_rejects_missing_and_ambiguous_export_observations(self):
        for selected in ('missing export', 'duplicate export', 'missing boundary', 'duplicate boundary'):
            self.setUp()
            observations = self.checked_snapshot_observations()
            if selected == 'missing export':
                observations.pop()
            elif selected == 'duplicate export':
                observations.append(deepcopy(observations[-1]))
            elif selected == 'missing boundary':
                observations.pop(0)
            else:
                observations.insert(0, deepcopy(observations[0]))
            self.append_snapshot_observations(observations)
            with self.subTest(selected=selected):
                self.reject('missing or ambiguous')

    def test_current_registry_rejects_rehashed_archive_with_different_checked_json_bytes(self):
        observations = self.checked_snapshot_observations()
        self.append_snapshot_observations(observations)
        raw, before = submission.unpack_snapshot(self.api.archive_raw, self.api.artifacts[0])
        self.replace_archive([(submission.MEMBER_NAME, raw + b'\n')])
        changed_raw, after = submission.unpack_snapshot(self.api.archive_raw, self.api.artifacts[0])
        self.assertEqual(before, after, 'inventory equivalence must not replace checked-byte binding')
        self.assertNotEqual(raw, changed_raw)
        self.reject('downloaded snapshot differs from checked export bytes')

    def test_current_snapshot_export_rejects_wrong_source_member_length_or_digest(self):
        mutations = (
            ('schema', True), ('source_sha', 'f' * 40), ('source_tree', 'f' * 40),
            ('event_ref', 'refs/heads/unrelated'), ('source_manifest_sha256', 'c' * 64),
            ('member', 'ci-dependency-graph.json'), ('sha256', 'f' * 64),
            ('bytes', True), ('bytes', 1), ('unexpected', 'field'),
        )
        for key, value in mutations:
            self.setUp()
            observations = self.checked_snapshot_observations()
            observations[-1][1]['dependency_snapshot_export'][key] = value
            self.append_snapshot_observations(observations)
            with self.subTest(key=key, value=value):
                self.reject('(export source mismatch|differs from checked export bytes)')

    def test_current_snapshot_observations_bind_both_boundaries_and_actual_job_interval(self):
        for selected in ('changed manifest', 'changed count', 'wrong source', 'wrong checked flag',
                         'before job', 'after job', 'reversed order'):
            self.setUp()
            observations = self.checked_snapshot_observations()
            if selected == 'changed manifest':
                observations[0][1]['source_manifest_sha256'] = 'c' * 64
            elif selected == 'changed count':
                observations[0][1]['source_file_count'] += 1
            elif selected == 'wrong source':
                observations[0][1]['actual_checkout_sha'] = 'f' * 40
            elif selected == 'wrong checked flag':
                observations[0][1]['snapshot_checked'] = 0
            elif selected == 'before job':
                observations[0] = ((submission.utc_time(self.api.jobs[0]['started_at']) -
                                    timedelta(seconds=1)).isoformat(), observations[0][1])
            elif selected == 'after job':
                observations[-1] = ((submission.utc_time(self.api.jobs[0]['completed_at']) +
                                     timedelta(seconds=1)).isoformat(), observations[-1][1])
            else:
                observations[0] = (self.api.jobs[0]['completed_at'], observations[0][1])
            self.append_snapshot_observations(observations)
            with self.subTest(selected=selected):
                self.reject('(boundary (changed|mismatch)|outside the producer interval)')

    def test_current_snapshot_export_retains_bounded_staging_cleanup_observation(self):
        observations = self.checked_snapshot_observations()
        exported = observations[-1][1]['dependency_snapshot_export']
        exported.update(staging_cleanup_error='PermissionError', retained_staging_file='.selected-artifact-safe.tmp')
        self.append_snapshot_observations(observations)
        self.assertEqual(self.run_guard()['checked_snapshot_export'], exported)
        self.setUp()
        observations = self.checked_snapshot_observations()
        observations[-1][1]['dependency_snapshot_export'].update(
            staging_cleanup_error='PermissionError', retained_staging_file='../outside.tmp')
        self.append_snapshot_observations(observations)
        self.reject('invalid checked snapshot staging observation')

    def test_explicit_historical_registries_preserve_their_original_log_grammar(self):
        for retained_round in range(2, 8):
            self.setUp()
            self.registry['round'] = retained_round
            with self.subTest(retained_round=retained_round):
                result = self.run_guard()
                self.assertNotIn('checked_snapshot_export', result)
                self.assertEqual(result['source_sha'], self.api.head['sha'])
                self.assertEqual(self.api.posts, [])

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

    def test_admission_skips_coordination_and_unenrolled_push_sources(self):
        # Model the current empty push enrollment without rewriting the
        # retained round-two policy used by the authenticated graph fixture.
        self.policy['push_inventory_pins'] = {}
        self.policy['supported_events'] = ['pull_request', 'push']
        for kind, branch, pulls in (
                ('push', 'main', []), ('push', 'coordination/candidate-credential-isolation', []),
                ('push', 'mc/1.21.11', []),
                ('pull_request', 'coordination/candidate-credential-isolation', [{'number': 91}]),
                ('workflow_dispatch', self.api.run['head_branch'], [{'number': 13}])):
            with self.subTest(event=kind, branch=branch):
                trigger = deepcopy(self.trigger)
                trigger['workflow_run'].update(event=kind, head_branch=branch, pull_requests=pulls)
                result = submission.source_admission(trigger, self.env, self.registry, self.policy)
                self.assertFalse(result['admitted'])
                self.assertFalse(result['source_validated'])
                self.assertFalse(result['submission_authorized'])

    def test_admission_accepts_null_pull_requests_only_as_an_empty_collection(self):
        self.policy['push_inventory_pins'] = {}
        registered = self.api.run['head_branch']
        for pulls in (None, []):
            for branch, admitted in ((registered, True), ('unregistered-branch', False)):
                with self.subTest(pulls=pulls, branch=branch):
                    trigger = deepcopy(self.trigger)
                    trigger['workflow_run'].update(head_branch=branch, pull_requests=pulls)
                    result = submission.source_admission(trigger, self.env, self.registry, self.policy)
                    self.assertIs(result['admitted'], admitted)
                    self.assertFalse(result['source_validated'])
                    self.assertFalse(result['submission_authorized'])
        for malformed in (False, 0, '', {}, '13'):
            with self.subTest(malformed=malformed):
                trigger = deepcopy(self.trigger)
                trigger['workflow_run']['pull_requests'] = malformed
                with self.assertRaisesRegex(submission.Rejected, 'pull request collection'):
                    submission.source_admission(trigger, self.env, self.registry, self.policy)

    def test_admission_does_not_skip_enrolled_stale_failed_or_missing_graphs(self):
        for variant in ('stale', 'failed', 'missing-graph', 'fork', 'renamed-branch'):
            with self.subTest(variant=variant):
                self.setUp()
                self.policy['push_inventory_pins'] = {}
                if variant == 'stale':
                    self.api.run['head_sha'] = 'f' * 40
                elif variant == 'failed':
                    self.api.jobs[0]['conclusion'] = 'failure'
                elif variant == 'missing-graph':
                    self.api.artifacts = []
                elif variant == 'fork':
                    self.api.run['head_repository']['id'] = 1
                else:
                    self.api.run.update(head_branch='renamed-untrusted-branch', pull_requests=[{'number': 13}])
                self.trigger['workflow_run'] = deepcopy(self.api.run)
                result = submission.source_admission(self.trigger, self.env, self.registry, self.policy)
                self.assertTrue(result['admitted'])
                with self.assertRaises(submission.Rejected):
                    self.run_guard()
                self.assertEqual([], self.api.posts)

    def test_admission_keeps_enrolled_pushes_subject_to_exact_pin_validation(self):
        self.prepare_push()
        self.api.run['head_sha'] = 'f' * 40
        self.trigger['workflow_run'] = deepcopy(self.api.run)
        self.assertTrue(submission.source_admission(
            self.trigger, self.env, self.registry, self.policy)['admitted'])
        self.reject('push source differs')

    def test_admission_cli_never_constructs_an_api_client(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            trigger = deepcopy(self.trigger)
            trigger['workflow_run'].update(event='push', head_branch='main', pull_requests=[])
            event_path, receipt, output = (root / name for name in ('event.json', 'receipt.json', 'output'))
            event_path.write_text(json.dumps(trigger), encoding='ascii')
            env = dict(self.env, GITHUB_EVENT_PATH=str(event_path), GITHUB_OUTPUT=str(output))
            with mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(submission, 'GitHubAPI') as client, \
                 mock.patch('sys.stdout', new_callable=io.StringIO):
                self.assertEqual(submission.main(['--admission', '--receipt', str(receipt)]), 0)
            client.assert_not_called()
            self.assertEqual(output.read_text(encoding='ascii'), 'admitted=false\n')
            self.assertEqual(json.loads(receipt.read_text())['reason'], 'source-not-enrolled')

    def test_admission_requires_trusted_consumer_and_unambiguous_registry(self):
        for variant in ('consumer', 'duplicate', 'missing-push-policy'):
            with self.subTest(variant=variant):
                self.setUp()
                self.policy['push_inventory_pins'] = {}
                if variant == 'consumer':
                    self.env['GITHUB_WORKFLOW_SHA'] = 'f' * 40
                elif variant == 'duplicate':
                    self.registry['groups']['duplicate'] = deepcopy(next(iter(self.registry['groups'].values())))
                else:
                    self.policy.pop('push_inventory_pins')
                with self.assertRaises(submission.Rejected):
                    submission.source_admission(self.trigger, self.env, self.registry, self.policy)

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
                run = {'head_sha': source['source_commit'], 'head_branch': source['branch'],
                       'event': 'pull_request'}
                resolved = submission.resolve_source(run, registry, CURRENT_POLICY)
                self.assertEqual(resolved['pr'], int(number))
                self.assertEqual(resolved['manifests_digest'], pin['manifests_digest'])
        for unsupported in (1, 11, True, 2.0, '5'):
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
                self.assertEqual(0, self.api.read_archives,
                                 'failed or stale producer artifacts must not be downloaded')

    def test_recorded_attempt_projection_requires_actual_current_execution(self):
        for record in ATTEMPT_PROJECTIONS['records']:
            with self.subTest(pr=record['pr']):
                run, job = record['run'], record['projected_job']
                self.assertEqual(run['run_attempt'], job['run_attempt'])
                self.assertLess(submission.utc_time(job['completed_at']),
                                submission.utc_time(run['run_started_at']))
                # These are actual attempt2 job IDs and execution intervals.
                # GitHub projected each successful producer from attempt1.
                with self.assertRaisesRegex(submission.Rejected, 'did not execute in this run attempt'):
                    submission.select_job([job], run, CURRENT_POLICY)
                fresh = dict(job, started_at=run['run_started_at'], completed_at=(
                    submission.utc_time(run['run_started_at']) + timedelta(seconds=1)).isoformat())
                self.assertIs(fresh, submission.select_job([fresh], run, CURRENT_POLICY))

    def test_rerun_old_producer_rejects_before_log_or_archive_reads(self):
        self.api.run['run_attempt'] = 2
        self.api.run['run_started_at'] = '2026-12-05T00:10:00Z'
        self.api.jobs[0]['run_attempt'] = 2
        self.api.jobs[0]['id'] += 1
        self.trigger['workflow_run'] = deepcopy(self.api.run)
        # All existing archive, snapshot and inventory checks would pass: only
        # the authenticated attempt start exposes this retained execution.
        self.reject('did not execute in this run attempt')
        self.assertEqual(0, self.api.read_logs)
        self.assertEqual(0, self.api.read_archives)

    def test_current_rerun_producer_interval_validates_without_submission(self):
        self.api.run['run_attempt'] = 2
        self.api.jobs[0]['run_attempt'] = 2
        self.api.jobs[0]['id'] += 1
        self.trigger['workflow_run'] = deepcopy(self.api.run)
        receipt = self.run_guard()
        self.assertEqual('validate-only', receipt['mode'])
        self.assertEqual(self.api.run['run_started_at'], receipt['producer_run_started_at'])
        self.assertEqual(self.api.jobs[0]['started_at'], receipt['producer_job_started_at'])
        self.assertEqual(self.api.jobs[0]['completed_at'], receipt['producer_job_completed_at'])
        self.assertEqual([], self.api.posts)

    def test_producer_attempt_start_requires_utc_timestamp(self):
        for value in (None, '', 'invalid', '2026-12-05T00:08:24', '2026-12-05T00:08:24+01:00'):
            with self.subTest(value=value):
                self.api = FakeAPI()
                self.api.run['run_started_at'] = value
                self.trigger['workflow_run'] = deepcopy(self.api.run)
                self.reject('UTC timestamp|timestamp is not UTC')
                self.assertEqual(0, self.api.read_logs)
                self.assertEqual(0, self.api.read_archives)

    def test_dependency_execution_interval_requires_ordered_utc_timestamps(self):
        variants = [('started_at', None), ('completed_at', None),
                    ('started_at', 'invalid'), ('completed_at', 'invalid'),
                    ('started_at', '2026-12-05T00:08:24'),
                    ('completed_at', '2026-12-05T00:09:22+01:00'),
                    ('started_at', '2026-12-05T00:08:23Z'),
                    ('completed_at', '2026-12-05T00:08:23Z')]
        for field, value in variants:
            with self.subTest(field=field, value=value):
                self.api = FakeAPI()
                self.api.jobs[0][field] = value
                self.reject('UTC timestamp|timestamp is not UTC|did not execute in this run attempt')
                self.assertEqual(0, self.api.read_logs)
                self.assertEqual(0, self.api.read_archives)

    def test_attempt_start_change_on_final_recheck_blocks_mock_submission(self):
        self.activate_mock_only()
        self.api.change_run_start_on_recheck = True
        with self.assertRaisesRegex(submission.Rejected, 'run_started_at'):
            self.run_guard(submit=True)
        self.assertEqual(1, self.api.read_archives)
        self.assertEqual([], self.api.posts)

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

    def recorded_artifact_retry(self, index=0):
        record = deepcopy(ARTIFACT_RETRIES['records'][index])
        current = next(a for a in record['artifacts'] if a['id'] == record['expected_current_artifact_id'])
        earlier = next(a for a in record['artifacts'] if a['name'] == submission.ARTIFACT_NAME
                       and a['id'] != current['id'])
        return record['run'], record['job'], record['artifacts'], current, earlier

    def test_recorded_rerun_artifacts_select_unique_current_creation(self):
        for index, record in enumerate(ARTIFACT_RETRIES['records']):
            with self.subTest(pr=record['pr']):
                run, job, artifacts, current, earlier = self.recorded_artifact_retry(index)
                self.assertEqual(6, len(artifacts))
                submission.select_job([job], run, CURRENT_POLICY)
                self.assertLess(submission.utc_time(earlier['created_at']),
                                submission.utc_time(job['started_at']))
                self.assertIs(current, submission.select_artifact(artifacts, run, job))
                self.assertIs(current, submission.select_artifact(list(reversed(artifacts)), run, job))

    def test_recorded_rerun_without_current_artifact_rejects(self):
        for index, record in enumerate(ARTIFACT_RETRIES['records']):
            with self.subTest(pr=record['pr']):
                run, job, artifacts, current, earlier = self.recorded_artifact_retry(index)
                artifacts.remove(current)
                with self.assertRaisesRegex(submission.Rejected, 'dependency artifact'):
                    submission.select_artifact(artifacts, run, job)

    def test_current_artifact_window_rejects_duplicates_and_unexpected_names(self):
        for variant in ('duplicate', 'unexpected-name', 'expired-duplicate'):
            with self.subTest(variant=variant):
                run, job, artifacts, current, earlier = self.recorded_artifact_retry()
                duplicate = deepcopy(current)
                duplicate['id'] += 1
                if variant == 'unexpected-name': duplicate['name'] = 'dependency-graph_unexpected.json'
                if variant == 'expired-duplicate': duplicate['expired'] = True
                artifacts.append(duplicate)
                with self.assertRaisesRegex(submission.Rejected, 'ambiguous dependency artifact'):
                    submission.select_artifact(artifacts, run, job)

    def test_current_artifact_window_boundaries_are_inclusive_and_ambiguous(self):
        for boundary in ('started_at', 'completed_at'):
            with self.subTest(boundary=boundary):
                run, job, artifacts, current, earlier = self.recorded_artifact_retry()
                current['created_at'] = job[boundary]
                self.assertIs(current, submission.select_artifact(artifacts, run, job))
                earlier['created_at'] = job[boundary]
                with self.assertRaisesRegex(submission.Rejected, 'ambiguous dependency artifact'):
                    submission.select_artifact(artifacts, run, job)

    def test_invalid_current_artifact_never_falls_back_to_retained_artifact(self):
        for variant in ('id', 'expired', 'digest', 'size-zero', 'size-large', 'run',
                        'head', 'branch', 'repository', 'head-repository', 'name'):
            with self.subTest(variant=variant):
                run, job, artifacts, current, earlier = self.recorded_artifact_retry()
                if variant == 'id': current['id'] = 0
                elif variant == 'expired': current['expired'] = True
                elif variant == 'digest': current['digest'] = 'invalid'
                elif variant == 'size-zero': current['size_in_bytes'] = 0
                elif variant == 'size-large': current['size_in_bytes'] = submission.MAX_ARCHIVE + 1
                elif variant == 'run': current['workflow_run']['id'] += 1
                elif variant == 'head': current['workflow_run']['head_sha'] = 'f' * 40
                elif variant == 'branch': current['workflow_run']['head_branch'] = 'unregistered'
                elif variant == 'repository': current['workflow_run']['repository_id'] += 1
                elif variant == 'head-repository': current['workflow_run']['head_repository_id'] += 1
                else: current['name'] = 'dependency-graph_unexpected.json'
                with self.assertRaisesRegex(submission.Rejected, 'artifact'):
                    submission.select_artifact(artifacts, run, job)

    def test_updated_retained_artifact_does_not_become_current(self):
        run, job, artifacts, current, earlier = self.recorded_artifact_retry()
        for update in (job['started_at'], job['completed_at'], '2099-01-01T00:00:00Z'):
            with self.subTest(updated_at=update):
                earlier['updated_at'] = update
                self.assertIs(current, submission.select_artifact(artifacts, run, job))
        # An expired older archive is also irrelevant once its creation is
        # authenticated as preceding this producer. It is never downloaded.
        earlier.update(expired=True, digest='invalid', size_in_bytes=0)
        self.assertIs(current, submission.select_artifact(artifacts, run, job))

    def test_artifact_creation_timestamp_must_be_utc_even_for_retained_records(self):
        for target in ('current', 'earlier'):
            for value in (None, 'invalid', '2026-12-05T18:41:13', '2026-12-05T18:41:13+01:00'):
                with self.subTest(target=target, value=value):
                    run, job, artifacts, current, earlier = self.recorded_artifact_retry()
                    selected = current if target == 'current' else earlier
                    selected['created_at'] = value
                    with self.assertRaisesRegex(submission.Rejected, 'UTC timestamp|timestamp is not UTC'):
                        submission.select_artifact(artifacts, run, job)

    def test_dependency_artifact_after_current_job_always_rejects(self):
        run, job, artifacts, current, earlier = self.recorded_artifact_retry()
        later = deepcopy(current)
        later['id'] += 1
        later['created_at'] = (submission.utc_time(job['completed_at']) + timedelta(seconds=1)).isoformat()
        for collection in ([later], artifacts + [later]):
            with self.subTest(with_current=len(collection) > 1):
                with self.assertRaisesRegex(submission.Rejected, 'artifact was created after this job'):
                    submission.select_artifact(collection, run, job)

    def test_retained_artifact_history_downloads_only_current_archive(self):
        earlier = deepcopy(self.api.artifacts[0])
        earlier.update(id=earlier['id'] + 1, created_at='2020-01-01T00:00:00Z',
                       updated_at=self.api.jobs[0]['completed_at'])
        self.api.artifacts.append(earlier)
        receipt = self.run_guard()
        self.assertEqual(self.api.artifacts[0]['id'], receipt['artifact_id'])
        self.assertEqual(1, self.api.read_archives)
        self.assertEqual([], self.api.posts)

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
        self.assertEqual(3, workflow.count('persist-credentials: false'))
        self.assertEqual(3, workflow.count('ref: ${{ github.sha }}'))
        validation = re.search(r'(?ms)^  validate-data:\n(?:(?!^  [^ ]).)*', workflow).group(0)
        self.assertIn('    needs: source-scope\n', validation)
        self.assertIn("    if: ${{ needs.source-scope.outputs.admitted == 'true' }}", validation)
        admission = re.search(r'(?ms)^  source-scope:\n(?:(?!^  [^ ]).)*', workflow).group(0)
        self.assertIn('--admission --receipt', admission)
        self.assertNotIn('GH_TOKEN', admission)
        self.assertNotIn('contents: write', admission)
        self.assertNotIn('workflow_run.head_sha', workflow)
        self.assertNotIn('gradle/actions', workflow)
        self.assertFalse(CURRENT_POLICY['enabled'])
        self.assertFalse(CURRENT_POLICY['monitoring_coverage_approved'])

    def prepare_push(self, kind='maintenance'):
        branch = 'main' if kind == 'default' else 'mc/fixture'
        self.policy['supported_events'] = ['pull_request', 'push']
        self.policy['push_inventory_pins'] = {branch: dict(
            self.policy['inventory_pins']['13'], source_kind=kind)}
        self.api.run.update(event='push', head_branch=branch)
        self.trigger['workflow_run'] = deepcopy(self.api.run)
        self.api.artifacts[0]['workflow_run']['head_branch'] = branch
        self.api.reference = {'ref': 'refs/heads/' + branch,
                              'object': {'type': 'commit', 'sha': self.api.head['sha']}}
        self.maintenance = {'schema': 1, 'groups': {'fixture': {
            'branch': branch, 'integrated_commit': self.api.head['sha']}}}
        # This is a derived mock push artifact, never relabeled hosted evidence.
        self.replace_snapshot(lambda snapshot: snapshot.update(ref='refs/heads/' + branch))
        return branch

    def test_reviewed_default_and_maintenance_push_pins_validate_same_bytes(self):
        for kind in ('default', 'maintenance'):
            with self.subTest(kind=kind):
                self.setUp()
                branch = self.prepare_push(kind)
                self.activate_mock_only()
                receipt = self.run_guard(submit=True)
                self.assertEqual('push', receipt['source_event'])
                self.assertEqual('refs/heads/' + branch, receipt['source_ref'])
                self.assertEqual(kind, receipt['source_kind'])
                self.assertIsNone(receipt['pull_request'])
                self.assertEqual(3, self.api.branch_reads)
                self.assertEqual(0, self.api.pull_reads)
                with zipfile.ZipFile(io.BytesIO(self.api.archive_raw)) as archive:
                    self.assertEqual([archive.read(submission.MEMBER_NAME)], self.api.posts)
                self.assertEqual(1, self.api.read_archives)

    def test_push_sources_require_explicit_pins_and_registered_source_kind(self):
        for variant in ('missing', 'head', 'unregistered', 'changed-maintenance', 'kind',
                        'default-label', 'maintenance-default-label', 'duplicate-maintenance'):
            with self.subTest(variant=variant):
                self.setUp()
                branch = self.prepare_push('default' if variant == 'maintenance-default-label' else 'maintenance')
                pin = self.policy['push_inventory_pins'][branch]
                if variant == 'missing':
                    self.policy['push_inventory_pins'] = {}
                elif variant == 'head':
                    pin['source_commit'] = 'f' * 40
                elif variant == 'unregistered':
                    self.maintenance['groups'] = {}
                elif variant == 'changed-maintenance':
                    self.maintenance['groups']['fixture']['integrated_commit'] = 'f' * 40
                elif variant == 'kind':
                    pin['source_kind'] = 'candidate'
                elif variant == 'default-label':
                    pin['source_kind'] = 'default'
                elif variant == 'maintenance-default-label':
                    pin['source_kind'] = 'maintenance'
                else:
                    self.maintenance['groups']['duplicate'] = deepcopy(self.maintenance['groups']['fixture'])
                self.reject('push source|push inventory')
                self.assertEqual(0, self.api.read_archives)

    def test_push_branch_ref_identity_and_freshness_are_required(self):
        for variant in ('wrong-ref', 'tag', 'changed-head', 'late-advance', 'late-rerun'):
            with self.subTest(variant=variant):
                self.setUp()
                self.prepare_push()
                self.activate_mock_only()
                if variant == 'wrong-ref':
                    self.api.reference['ref'] = 'refs/heads/other'
                elif variant == 'tag':
                    self.api.reference['object']['type'] = 'tag'
                elif variant == 'changed-head':
                    self.api.reference['object']['sha'] = 'f' * 40
                elif variant == 'late-advance':
                    self.api.change_branch_on_recheck = True
                else:
                    self.api.rerun_during_branch_recheck = True
                with self.assertRaisesRegex(submission.Rejected, 'push branch|run_attempt'):
                    self.run_guard(submit=True)
                self.assertEqual([], self.api.posts)

    def test_push_snapshot_cannot_use_a_pull_request_or_tag_ref(self):
        for ref in ('refs/pull/13/merge', 'refs/tags/release', 'refs/heads/other'):
            with self.subTest(ref=ref):
                self.setUp()
                self.prepare_push()
                self.replace_snapshot(lambda snapshot: snapshot.update(ref=ref))
                self.reject('snapshot source SHA or ref')

    def test_push_final_run_observation_follows_branch_observation(self):
        branch = self.prepare_push()
        self.run_guard()
        self.assertEqual([submission.BASE + '/git/ref/heads/' + branch,
                          submission.BASE + '/actions/runs/' + str(self.api.run['id'])],
                         self.api.gets[-2:])


@unittest.skipUnless(os.name == 'posix', 'publication outcome store requires local POSIX storage')
class PublicationOutcomeTests(unittest.TestCase):
    def setUp(self):
        temporary = outcome_temporary_directory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.outcomes = submission.PublicationOutcomeStore.initialize(self.directory)
        self.raw = b'fixture snapshot data'
        self.receipt = {
            'repository': submission.REPOSITORY,
            'consumer_sha': 'a' * 40,
            'source_sha': 'b' * 40,
            'source_ref': 'refs/pull/13/merge',
            'producer_run_id': 123,
            'run_attempt': 2,
            'producer_job_id': 456,
            'artifact_id': 789,
            'snapshot_digest': submission.digest(self.raw),
            'validated_at_utc': submission.now_utc(),
            **MOCK_VERIFIER_DIGESTS,
        }
        self.api = mock.Mock()
        self.api.submit.return_value = {'id': 9, 'result': 'SUCCESS'}
        self.recheck = mock.Mock()

    def publish(self, raw=None, receipt=None, outcomes=None):
        return submission.publish_snapshot(self.api, raw if raw is not None else self.raw,
                                           receipt or self.receipt, outcomes or self.outcomes, self.recheck)[0]

    def rows(self):
        with self.outcomes._connect() as db:
            return db.execute('SELECT state, submission_id, request_digest FROM outcomes').fetchall()

    def test_replay_returns_original_ack_without_posting_again(self):
        self.assertEqual(9, self.publish())
        self.assertEqual(9, self.publish(receipt=dict(self.receipt, validated_at_utc=submission.now_utc()),
                                         outcomes=submission.PublicationOutcomeStore(self.directory)))
        self.api.submit.assert_called_once_with(self.raw)
        self.assertEqual([('committed', 9)], [row[:2] for row in self.rows()])
        with self.assertRaisesRegex(submission.Rejected, 'source already has a durable outcome'):
            self.publish(receipt=dict(self.receipt, run_attempt=3))
        self.api.submit.assert_called_once_with(self.raw)

    def test_lost_result_blocks_repeat_and_other_sources(self):
        self.api.submit.side_effect = ConnectionResetError('remote accepted the mock POST')
        with self.assertRaisesRegex(submission.PublicationOutcomeError, 'outcome-unknown'):
            self.publish()
        store = submission.PublicationOutcomeStore(self.directory)
        with self.assertRaisesRegex(submission.PublicationOutcomeError, 'outcome-unknown') as caught:
            self.publish(outcomes=store)
        self.assertEqual(self.rows()[0][2], caught.exception.request_digest)
        with self.assertRaisesRegex(submission.Rejected, 'unreconciled publication'):
            self.publish(receipt=dict(self.receipt, source_sha='c' * 40), outcomes=store)
        self.api.submit.assert_called_once_with(self.raw)
        self.assertEqual([('outcome-unknown', None)], [row[:2] for row in self.rows()])

    def test_abrupt_process_exit_inside_transport_leaves_unknown_in_new_process(self):
        def exit_during_transport():
            self.api.submit.side_effect = lambda _: os._exit(72)
            self.publish()

        worker = multiprocessing.get_context('fork').Process(target=exit_during_transport)
        worker.start()
        try:
            worker.join(5)
            self.assertEqual(72, worker.exitcode)
        finally:
            if worker.is_alive():
                worker.kill()
                worker.join(5)
        store = submission.PublicationOutcomeStore(self.directory)
        with self.assertRaisesRegex(submission.PublicationOutcomeError, 'outcome-unknown'):
            self.publish(outcomes=store)
        self.api.submit.assert_not_called()

    def test_fixture_uses_a_trusted_base_when_tmpdir_has_an_untrusted_ancestor(self):
        untrusted = self.directory / 'group-writable-temp'
        untrusted.mkdir(mode=0o770)
        untrusted.chmod(0o770)
        with mock.patch.object(tempfile, 'tempdir', str(untrusted)):
            with outcome_temporary_directory() as temporary:
                directory = Path(temporary).resolve()
                self.assertFalse(directory.is_relative_to(untrusted))
                submission.PublicationOutcomeStore.initialize(directory)

    def test_recheck_fails_after_durable_reservation_and_before_transport(self):
        def advance():
            self.assertEqual([('outcome-unknown', None)], [row[:2] for row in self.rows()])
            raise submission.Rejected('registered source changed')

        self.recheck.side_effect = advance
        with self.assertRaisesRegex(submission.Rejected, 'registered source changed'):
            self.publish()
        self.assertEqual([('not-committed', None)], [row[:2] for row in self.rows()])
        with self.assertRaisesRegex(submission.PublicationOutcomeError, 'not-committed'):
            self.publish()
        self.api.submit.assert_not_called()

    def test_recheck_terminal_write_failure_retains_request_identity_and_fence(self):
        self.recheck.side_effect = submission.Rejected('registered source changed')
        with mock.patch.object(self.outcomes, '_finish', side_effect=OSError('write refused')):
            with self.assertRaisesRegex(submission.PublicationOutcomeError,
                                        'outcome-unknown.*no POST.*terminal state') as caught:
                self.publish()
        row, = self.rows()
        self.assertEqual(('outcome-unknown', None), row[:2])
        self.assertEqual(row[2], caught.exception.request_digest)
        self.api.submit.assert_not_called()
        with self.assertRaisesRegex(submission.Rejected, 'unreconciled publication'):
            self.publish(receipt=dict(self.receipt, source_sha='c' * 40))
        self.api.submit.assert_not_called()

    def test_store_failures_are_distinct_before_and_after_remote_ack(self):
        with mock.patch.object(self.outcomes, '_reserve', side_effect=OSError('write refused')):
            with self.assertRaises(OSError):
                self.publish()
        self.api.submit.assert_not_called()
        with mock.patch.object(self.outcomes, '_finish', side_effect=OSError('write refused')):
            with self.assertRaises(submission.PublicationOutcomeError) as caught:
                self.publish()
        self.assertEqual(('committed', 9), (caught.exception.state, caught.exception.submission_id))
        self.assertEqual([('outcome-unknown', None)], [row[:2] for row in self.rows()])
        self.assertEqual(self.rows()[0][2], caught.exception.request_digest)
        with self.assertRaisesRegex(submission.PublicationOutcomeError, 'outcome-unknown'):
            self.publish()
        self.api.submit.assert_called_once_with(self.raw)

    def test_cli_reports_committed_when_local_receipt_write_fails(self):
        self.publish()
        request_digest = self.rows()[0][2]
        source = self.directory.parent / ('unwritable-receipt-' + self.directory.name) / 'missing.json'
        event_path = self.directory / 'event.json'
        event_path.write_text('{}')
        policy = dict(CURRENT_POLICY, enabled=True, monitoring_coverage_approved=True)
        real_parse = submission.parse_json

        def modeled_parse(raw):
            result = real_parse(raw)
            return policy if result == CURRENT_POLICY else result

        with mock.patch.object(submission.os, 'environ', {'GITHUB_EVENT_PATH': str(event_path),
                                                         'GH_TOKEN': 'fixture-only'}), \
                mock.patch.object(submission, 'parse_json', side_effect=modeled_parse), \
                mock.patch.object(submission, 'GitHubAPI'), \
                mock.patch.object(submission, 'validate_and_submit', return_value={
                    'mode': 'submitted', 'submission_id': 9, 'request_digest': request_digest}):
            with self.assertRaisesRegex(submission.PublicationOutcomeError,
                                        'committed.*' + request_digest + '.*receipt write failed'):
                submission.main(['--submit', '--outcome-store', str(self.directory), '--receipt', str(source)])

    def test_cli_recovers_original_receipt_after_producer_artifact_expires(self):
        api = FakeAPI()
        policy = dict(POLICY, enabled=True, monitoring_coverage_approved=True)

        def validate():
            return submission.validate_and_submit(api, event(), environment(), REGISTRY, policy,
                                                  submit=True, outcome_store=self.outcomes,
                                                  verifier_input_digests=MOCK_VERIFIER_DIGESTS)

        original = validate()
        api.artifacts[0]['expired'] = True
        with self.assertRaisesRegex(submission.Rejected, 'artifact'):
            validate()
        self.assertEqual(1, len(api.posts))
        self.assertEqual(1, api.read_archives)
        request_digest = original['request_digest']
        with self.outcomes._connect() as db:
            raw, reserved_at, terminal_at = db.execute(
                'SELECT request, reserved_at, terminal_at FROM outcomes').fetchone()
        with outcome_temporary_directory() as temporary:
            root = Path(temporary).resolve()
            # Run with no workflow variables, policy, registry, or live artifact.
            script = root / 'standalone-recovery.py'
            script.write_bytes(Path(submission.__file__).read_bytes())
            target = root / 'receipt.json'
            database = self.directory / self.outcomes.DB
            before = database.read_bytes()
            result = subprocess.run([sys.executable, '-I', '-S', str(script),
                                     '--recover-receipt', request_digest, '--outcome-store', str(self.directory),
                                     '--receipt', str(target)], env={}, capture_output=True, text=True, check=True)
            receipt = json.loads(target.read_text(encoding='ascii'))
            self.assertEqual(receipt, json.loads(result.stdout))
            self.assertEqual(before, database.read_bytes())
        self.assertEqual({'mode': 'recovered', 'request_digest': request_digest, 'state': 'committed',
                          'submission_id': original['submission_id'], 'request': json.loads(raw),
                          'reserved_at_utc': reserved_at, 'terminal_at_utc': terminal_at}, receipt)
        self.assertEqual(request_digest, submission.digest(submission.json_bytes(receipt['request'])))
        self.assertEqual(original['snapshot_digest'], receipt['request']['snapshot_digest'])

    def test_recovery_keeps_exact_live_input_digests_after_local_receipt_failure(self):
        api = FakeAPI()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            validator = root / 'scripts/submit_dependency_snapshot.py'
            validator.parent.mkdir()
            validator.write_bytes(Path(submission.__file__).read_bytes())
            files = {
                submission.POLICY_PATH: dict(POLICY, enabled=True, monitoring_coverage_approved=True),
                submission.REGISTRY_PATH: REGISTRY,
                submission.MAINTENANCE_PATH: {},
            }
            captured = [validator.read_bytes()]
            for name, value in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                # The exact file bytes matter even when the parsed value is unchanged.
                raw = b'\n' + submission.json_bytes(value) + b'\n  '
                path.write_bytes(raw)
                captured.append(raw)
            event_path = root / 'event.json'
            event_path.write_bytes(submission.json_bytes(event()))
            with mock.patch.object(submission, '__file__', str(validator)), \
                    mock.patch.object(submission.os, 'environ', dict(environment(), GITHUB_EVENT_PATH=str(event_path))), \
                    mock.patch.object(submission, 'GitHubAPI', return_value=api):
                with self.assertRaisesRegex(submission.PublicationOutcomeError, 'receipt write failed') as caught:
                    submission.main(['--submit', '--outcome-store', str(self.directory),
                                     '--receipt', str(root / 'missing/receipt.json')])
            for name in files:
                (root / name).write_text('{}', encoding='ascii')
            validator.write_text('# different source bytes', encoding='ascii')
            request = self.outcomes.recover_receipt(caught.exception.request_digest)['request']
            for key, raw in zip(submission.VERIFIER_INPUT_FIELDS, captured, strict=True):
                self.assertEqual(submission.digest(raw).removeprefix('sha256:'), request[key])
        self.assertEqual(1, len(api.posts))

    def test_recovery_preserves_historical_request_without_input_digests(self):
        self.publish()
        with self.outcomes._connect() as db:
            request = submission.parse_json(db.execute('SELECT request FROM outcomes').fetchone()[0])
            for key in submission.VERIFIER_INPUT_FIELDS:
                del request[key]
            raw = submission.json_bytes(request)
            request_digest = submission.digest(raw)
            db.execute('UPDATE outcomes SET request = ?, request_digest = ?', (raw, request_digest))
        recovered = self.outcomes.recover_receipt(request_digest)
        self.assertEqual(request, recovered['request'])
        self.assertTrue(set(submission.VERIFIER_INPUT_FIELDS).isdisjoint(recovered['request']))

    def test_recovery_rejects_invalid_missing_uncommitted_and_altered_records(self):
        self.api.submit.side_effect = ConnectionResetError()
        with self.assertRaises(submission.PublicationOutcomeError):
            self.publish()
        request_digest = self.rows()[0][2]
        for key, message in (('invalid', 'exact SHA-256'),
                             (submission.digest(b'missing'), 'unknown publication reservation'),
                             (request_digest, 'no committed receipt')):
            with self.subTest(key=key), self.assertRaisesRegex(submission.Rejected, message):
                self.outcomes.recover_receipt(key)
        with self.outcomes._connect(read_only=True) as db:
            with self.assertRaises(submission.sqlite3.OperationalError):
                db.execute('DELETE FROM outcomes')
        with self.outcomes._connect() as db:
            db.execute('UPDATE outcomes SET request = ?', (b'{}',))
        with self.assertRaisesRegex(submission.Rejected, 'bytes do not match'):
            self.outcomes.recover_receipt(request_digest)

    def test_mismatched_bytes_and_unprovisioned_or_linked_store_never_post(self):
        with self.assertRaisesRegex(submission.Rejected, 'snapshot identity mismatch'):
            self.publish(raw=b'other bytes')
        with self.assertRaises(FileNotFoundError):
            submission.PublicationOutcomeStore(self.directory / 'missing')
        db_path = self.directory / self.outcomes.DB
        alias = self.directory / 'alias.sqlite3'
        db_path.rename(alias)
        db_path.symlink_to(alias)
        with self.assertRaises(OSError):
            self.publish()
        self.api.submit.assert_not_called()

    @staticmethod
    def sign(statement):
        raw = b'dependency-publication-reconciliation-v1\n' + statement
        return hmac.digest(b'modeled reconciliation authority', raw, 'sha256')

    def terminal_statement(self, request_digest, **changes):
        return submission.json_bytes(dict({
            'repository': submission.REPOSITORY, 'request_digest': request_digest,
            'state': 'committed', 'submission_id': 9,
            'evidence_digest': submission.digest(b'modeled remote confirmation'),
            'observed_at_utc': submission.now_utc(),
        }, **changes))

    def test_authenticated_reconciliation_is_request_bound_and_idempotent(self):
        self.api.submit.side_effect = ConnectionResetError()
        with self.assertRaises(submission.PublicationOutcomeError):
            self.publish()
        request_digest = self.rows()[0][2]
        statement = self.terminal_statement(request_digest)
        proof = self.sign(statement)
        with self.assertRaisesRegex(submission.Rejected, 'authentication failed'):
            self.outcomes.reconcile(statement, proof)
        store = submission.PublicationOutcomeStore(self.directory, authenticate=lambda data, signature:
            hmac.compare_digest(hmac.digest(b'modeled reconciliation authority', data, 'sha256'), signature))
        with self.assertRaisesRegex(submission.Rejected, 'authentication failed'):
            store.reconcile(statement.replace(b'"submission_id":9', b'"submission_id":8'), proof)
        wrong_source = self.terminal_statement(submission.digest(b'another reservation'))
        with self.assertRaisesRegex(submission.Rejected, 'unknown publication reservation'):
            store.reconcile(wrong_source, self.sign(wrong_source))
        early = self.terminal_statement(request_digest, observed_at_utc='2000-01-01T00:00:00Z')
        with self.assertRaisesRegex(submission.Rejected, 'outside the observation interval'):
            store.reconcile(early, self.sign(early))
        store.reconcile(statement, proof)
        store.reconcile(statement, proof)
        with mock.patch.object(submission, 'now_utc', return_value='2000-01-01T00:00:00Z'):
            store.reconcile(statement, proof)
        self.assertEqual(9, self.publish(outcomes=store))
        conflict = self.terminal_statement(request_digest, state='not-committed', submission_id=None)
        with self.assertRaisesRegex(submission.Rejected, 'already terminal'):
            store.reconcile(conflict, self.sign(conflict))
        self.api.submit.assert_called_once_with(self.raw)

    def test_reservation_leaves_page_budget_for_maximum_terminal_outcome(self):
        with self.outcomes._connect(read_only=True) as db:
            pages = db.execute('PRAGMA page_count').fetchone()[0]
        limit = pages + self.outcomes.TERMINAL_PAGES
        self.api.submit.side_effect = ConnectionResetError()
        with mock.patch.object(self.outcomes, 'MAX_PAGES', limit):
            with self.assertRaises(submission.PublicationOutcomeError) as missing:
                self.publish()
        self.assertEqual('outcome-unknown', missing.exception.state)
        request_digest = missing.exception.request_digest
        maximum = self.outcomes.MAX_RECORD
        statement = self.terminal_statement(request_digest).ljust(maximum, b' ')
        proof = self.sign(statement).ljust(maximum, b'\0')
        store = submission.PublicationOutcomeStore(self.directory, authenticate=lambda data, signature:
            data == b'dependency-publication-reconciliation-v1\n' + statement and signature == proof)
        with mock.patch.object(store, 'MAX_PAGES', limit):
            store.reconcile(statement, proof)
            store.reconcile(statement, proof)
        self.assertEqual(9, store.recover_receipt(request_digest)['submission_id'])
        with mock.patch.object(self.outcomes, 'MAX_PAGES', limit):
            self.assertEqual(9, self.publish())
            with self.assertRaisesRegex(submission.Rejected, 'lacks terminal outcome space'):
                self.publish(receipt=dict(self.receipt, source_sha='c' * 40))
        self.recheck.assert_called_once_with()
        self.api.submit.assert_called_once_with(self.raw)
        self.assertEqual([('committed', 9, request_digest)], self.rows())

    def test_reservation_checks_page_budget_after_allocating_request(self):
        with self.outcomes._connect(read_only=True) as db:
            pages = db.execute('PRAGMA page_count').fetchone()[0]
        receipt = dict(self.receipt, fixture_metadata='x' * 7000)
        with mock.patch.object(self.outcomes, 'MAX_PAGES', pages + self.outcomes.TERMINAL_PAGES):
            with self.assertRaisesRegex(submission.Rejected, 'lacks terminal outcome space'):
                self.publish(receipt=receipt)
        self.recheck.assert_not_called()
        self.api.submit.assert_not_called()
        self.assertEqual([], self.rows())

    def test_duplicate_publication_and_reconciliation_cannot_race_transport(self):
        entered, release = threading.Event(), threading.Event()
        results = []

        def hold_response(_):
            entered.set()
            if not release.wait(5):
                raise RuntimeError('test did not release mocked response')
            return {'id': 9, 'result': 'SUCCESS'}

        self.api.submit.side_effect = hold_response
        writer = threading.Thread(target=lambda: results.append(self.publish()), daemon=True)
        writer.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaisesRegex(submission.Rejected, 'store is busy'):
                self.publish()
            # Model the configured authenticator with a deterministic callback.
            store = submission.PublicationOutcomeStore(self.directory, authenticate=lambda *_: True)
            statement = self.terminal_statement(self.rows()[0][2])
            with self.assertRaisesRegex(submission.Rejected, 'store is busy'):
                store.reconcile(statement, b'fixture proof')
        finally:
            release.set()
            writer.join(5)
        self.assertEqual([9], results)
        self.api.submit.assert_called_once_with(self.raw)

    def test_retention_cap_requires_owner_intervention_without_dropping_history(self):
        self.publish()
        with mock.patch.object(self.outcomes, 'MAX_ROWS', 1):
            with self.assertRaisesRegex(submission.Rejected, 'retention limit'):
                self.publish(receipt=dict(self.receipt, source_sha='c' * 40))
        self.assertEqual([('committed', 9)], [row[:2] for row in self.rows()])
        self.api.submit.assert_called_once_with(self.raw)


class ConsumerCheckoutTests(unittest.TestCase):
    def setUp(self):
        git_fixture_env.isolate(self)

    def test_each_trusted_sparse_checkout_can_load_the_consumer_inputs(self):
        workflow = (ROOT / submission.CONSUMER_PATH).read_text()
        selections = re.findall(r'(?m)^          sparse-checkout: \|\n'
                                r'((?:            [^\n]+\n)+)', workflow)
        self.assertEqual(3, len(selections))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'trusted'
            source.mkdir()

            def git(repo, *args, input=None):
                return subprocess.run(['git', '-C', str(repo), *args], input=input,
                                      capture_output=True, text=True, check=True)

            # Include both retained and current registries: a stale sparse list
            # must fail even though the historical file still exists in Git.
            for path in ('scripts/submit_dependency_snapshot.py', submission.POLICY_PATH,
                         submission.REGISTRY_PATH, submission.MAINTENANCE_PATH,
                         'docs/review-followup-round2-utc.json',
                         'docs/review-followup-round3-utc.json',
                         'docs/review-followup-round4-utc.json'):
                target = source / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / path).read_bytes())
            git(source, 'init', '--quiet')
            git(source, 'config', 'user.name', 'Fixture')
            git(source, 'config', 'user.email', 'fixture@example.invalid')
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'trusted consumer fixture')
            trigger = root / 'event.json'
            trigger.write_text('{}', encoding='ascii')
            env = {key: value for key, value in os.environ.items()
                   if key not in ('GH_TOKEN', 'GITHUB_TOKEN', 'GITHUB_EVENT_PATH')}
            env['GITHUB_EVENT_PATH'] = str(trigger)
            for index, selection in enumerate(selections):
                with self.subTest(checkout=index):
                    checkout = root / ('checkout-' + str(index))
                    git(root, 'clone', '--quiet', '--no-checkout', str(source), str(checkout))
                    paths = '\n'.join(line.strip() for line in selection.splitlines()) + '\n'
                    git(checkout, 'sparse-checkout', 'set', '--no-cone', '--stdin', input=paths)
                    git(checkout, 'checkout', '--quiet')
                    receipt = root / ('receipt-' + str(index) + '.json')
                    result = subprocess.run([sys.executable, '-I', '-S',
                        str(checkout / 'scripts/submit_dependency_snapshot.py'),
                        '--submit', '--receipt', str(receipt)], env=env,
                        capture_output=True, text=True)
                    # The real CLI must read every trusted input and then stop
                    # at the unchanged disabled gate, before any API client.
                    self.assertEqual(1, result.returncode)
                    self.assertEqual('Dependency snapshot rejected: submission policy is inactive\n',
                                     result.stderr)
                    self.assertEqual('', result.stdout)
                    self.assertFalse(receipt.exists())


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

    def test_post_requires_documented_201_confirmation(self):
        opener = mock.MagicMock()
        response = opener.open.return_value.__enter__.return_value
        response.read.return_value = b'{"id": 9, "result": "SUCCESS"}'
        api = submission.GitHubAPI('mock-token', allow_submit=True, opener=opener)
        response.status = 200
        with self.assertRaisesRegex(submission.Rejected, 'documented create status'):
            api.submit(b'fixture snapshot')
        response.read.assert_not_called()
        response.status = 201
        self.assertEqual({'id': 9, 'result': 'SUCCESS'}, api.submit(b'fixture snapshot'))

    def test_incomplete_api_pagination_is_rejected(self):
        api = submission.GitHubAPI('mock-token')
        with mock.patch.object(api, 'get', return_value={'total_count': 2, 'jobs': [{}]}):
            with self.assertRaisesRegex(submission.Rejected, 'incomplete API collection'):
                api.collection(submission.BASE + '/actions/runs/1/jobs', 'jobs')


if __name__ == '__main__':
    unittest.main()
