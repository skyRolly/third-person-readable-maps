"""Offline controls for exact-source security observation selection."""
import copy
from datetime import date
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verify_observed_security_runs as gate
from verify_observed_security_runs import NativeTransportReview as native
import authorize_release as auth

SOURCE = 'a' * 40
CHECKOUT = 'b' * 40
TREE = 'c' * 40
REPO = {'id': gate.REPOSITORY_ID, 'full_name': gate.REPOSITORY}


def fixture(profile, attempt=1):
    item = gate.PROFILES[profile]
    run = {'id': 123, 'workflow_id': 77, 'path': item['file'], 'event': 'workflow_dispatch',
           'head_branch': 'main',
           'head_sha': SOURCE, 'repository': REPO, 'head_repository': REPO,
           'status': 'completed', 'conclusion': 'success', 'run_attempt': attempt}
    offset = 100 * (attempt - 1)
    jobs, artifacts = [], []
    for index, platform in enumerate(gate.PLATFORMS):
        jobs.append({'id': 1000 + offset + index, 'run_id': 123, 'run_attempt': attempt, 'head_sha': SOURCE,
                     'name': item['job_prefix'] + ' (' + platform + ')',
                     'status': 'completed', 'conclusion': 'success',
                     'steps': [{'name': name, 'status': 'completed', 'conclusion': 'success'}
                               for name in item['steps']]})
        for number, prefix in enumerate(item['artifacts']):
            artifacts.append({'id': 2000 + offset + index * 10 + number,
                              'name': f'{prefix}{platform}-attempt-{attempt}',
                              'size_in_bytes': 100, 'expired': False, 'digest': 'sha256:' + 'd' * 64,
                              'workflow_run': {'id': 123, 'head_sha': SOURCE,
                                               'repository_id': gate.REPOSITORY_ID,
                                               'head_repository_id': gate.REPOSITORY_ID}})
    return {'workflow': {'id': 77, 'path': item['file'], 'state': 'active'},
            'runs': {'total_count': 1, 'workflow_runs': [run]},
            'jobs': {'total_count': len(jobs), 'jobs': jobs},
            'artifacts': {'total_count': len(artifacts), 'artifacts': artifacts}}


def getter(data):
    def get(path):
        if '/attempts/' in path:
            attempt = int(path.split('/')[3])
            if '/jobs?' not in path:
                return data.get('attempt_runs', {}).get(attempt, {})
            return data.get('attempt_jobs', {1: data['jobs']}).get(attempt, {})
        if '/artifacts?' in path:
            return data['artifacts']
        if '/runs?' in path:
            return data['runs']
        if path.startswith('runs/') and path.count('/') == 1:
            return data.get('current_run', data['runs']['workflow_runs'][0])
        return data['workflow']
    return get


def verify(profile, data):
    return gate.verify_observation(profile, SOURCE, getter(data))


def partial_rerun(profile, previous=1, reruns=1):
    data = fixture(profile, previous)
    data['attempt_runs'] = {previous: data['runs']['workflow_runs'][0]}
    data['attempt_jobs'] = {previous: data['jobs']}
    other = 'log4j' if profile == 'ci' else 'ci'
    for attempt in range(previous + 1, previous + reruns + 1):
        later = fixture(other, attempt)
        data['attempt_runs'][attempt] = later['runs']['workflow_runs'][0]
        data['attempt_jobs'][attempt] = later['jobs']
        data['artifacts']['artifacts'].extend(later['artifacts']['artifacts'])
    data['runs']['workflow_runs'][0] = dict(data['attempt_runs'][previous + reruns])
    data['artifacts']['total_count'] = len(data['artifacts']['artifacts'])
    return data


def http_failure(status, **headers):
    return HTTPError(gate.API + 'workflows/ci.yml?fixture=placeholder', status,
                     'fixture response message', headers, BytesIO(b'fixture response body'))


class ObservedSecurityRunsTests(unittest.TestCase):
    def test_metadata_credential_is_scoped_to_api_reads_and_absent_from_git_and_report(self):
        with tempfile.TemporaryDirectory() as temp:
            event = Path(temp) / 'event.json'
            event.write_bytes(b'{}')
            output = Path(temp) / 'result.json'
            env = {'GITHUB_EVENT_PATH': str(event), 'SECURITY_METADATA_TOKEN': 'fixture-job-token'}
            fetch = getter(fixture('ci'))

            def identity(environment, payload):
                self.assertNotIn('SECURITY_METADATA_TOKEN', environment)
                self.assertNotIn('SECURITY_METADATA_TOKEN', gate.git_environment())
                return SOURCE, CHECKOUT, TREE

            def respond(request, timeout):
                self.assertEqual(request.get_method(), 'GET')
                self.assertTrue(request.full_url.startswith(gate.API))
                self.assertEqual(request.get_header('Authorization'), 'Bearer fixture-job-token')
                self.assertNotIn('Authorization', request.headers)
                data = fetch(request.full_url[len(gate.API):])
                return BytesIO(json.dumps(data).encode('ascii'))

            with patch.dict(os.environ, env, clear=True), patch.object(gate, 'build_opener') as build, \
                    patch.object(gate, 'source_identity', side_effect=identity), \
                    patch.object(gate, 'verify_workflow_source'), \
                    patch.object(sys, 'argv', ['gate', '--profile', 'ci', '--output', str(output)]):
                build.return_value.open.side_effect = respond
                self.assertEqual(gate.main(), 0)
                self.assertGreater(build.return_value.open.call_count, 1)
            self.assertNotIn(b'fixture-job-token', output.read_bytes())
            self.assertEqual(json.loads(output.read_bytes())['status'], 'awaiting-artifact-verification')

    def test_public_reads_ignore_ambient_credentials_and_reject_redirects(self):
        with patch.dict(os.environ, {'GITHUB_TOKEN': 'ambient', 'GH_TOKEN': 'ambient'}, clear=True), \
                patch.object(gate, 'build_opener') as build:
            build.return_value.open.return_value = BytesIO(b'{}')
            gate.github_json('workflows/ci.yml')
            request = build.return_value.open.call_args.args[0]
            self.assertFalse(request.has_header('Authorization'))
            with self.assertRaisesRegex(gate.EvidenceError, 'redirect rejected'):
                build.call_args.args[0].redirect_request(request, None, 302, '', {}, 'https://example.invalid/')
            with self.assertRaisesRegex(gate.EvidenceError, 'invalid observation metadata credential'):
                gate.github_json('workflows/ci.yml', token='invalid\nvalue')
            build.return_value.open.assert_called_once()

    def test_permission_error_retains_only_safe_metadata_without_retry(self):
        failure = http_failure(403, **{'X-GitHub-Request-Id': 'A1:B2:C3', 'Location': 'fixture redirect'})
        with patch.object(gate, 'build_opener') as build, patch.object(gate.time, 'sleep') as sleep:
            opener = build.return_value
            opener.open.side_effect = failure
            with self.assertRaisesRegex(gate.MetadataHTTPError, r'^GitHub API workflow returned HTTP 403$') as caught:
                gate.github_json('workflows/ci.yml')
        self.assertEqual(caught.exception.details, {'endpoint': 'workflow', 'status': 403,
                                                    'rate_limited': False, 'request_id': 'A1:B2:C3'})
        opener.open.assert_called_once()
        sleep.assert_not_called()

    def test_explicit_short_rate_limit_retries_once(self):
        failure = http_failure(429, **{'Retry-After': '2', 'X-RateLimit-Remaining': '0'})
        with patch.object(gate, 'build_opener') as build, patch.object(gate.time, 'sleep') as sleep:
            opener = build.return_value
            opener.open.side_effect = [failure, BytesIO(b'{"total_count":0}')]
            self.assertEqual(gate.github_json('workflows/ci.yml/runs?per_page=100'), {'total_count': 0})
        self.assertEqual(opener.open.call_count, 2)
        sleep.assert_called_once_with(2)

    def test_transient_failure_has_one_retry_and_long_cooldown_has_none(self):
        for failures, sleeps in (([http_failure(503), http_failure(503)], [1]),
                                 ([http_failure(429, **{'Retry-After': '60'})], [])):
            with self.subTest(status=failures[-1].code):
                with patch.object(gate, 'build_opener') as build, patch.object(gate.time, 'sleep') as sleep:
                    opener = build.return_value
                    opener.open.side_effect = failures
                    with self.assertRaises(gate.MetadataHTTPError) as caught:
                        gate.github_json('runs/123/attempts/1/jobs?per_page=100')
                self.assertEqual(caught.exception.details['endpoint'], 'run-jobs')
                self.assertEqual(caught.exception.details['status'], failures[-1].code)
                self.assertEqual(opener.open.call_count, len(failures))
                self.assertEqual([call.args[0] for call in sleep.call_args_list], sleeps)

    def test_both_workflows_match_their_reviewed_byte_pins(self):
        expected = {'ci': gate.LOG4J_WORKFLOW_SHA256, 'log4j': gate.LOG4J_WORKFLOW_SHA256}
        self.assertEqual(hashlib.sha256((ROOT / '.github/workflows/ci.yml').read_bytes()).hexdigest(),
                         gate.critical.CURRENT_CI_SHA256)
        for profile, digest in expected.items():
            with self.subTest(profile=profile):
                self.assertEqual(hashlib.sha256((ROOT / gate.PROFILES[profile]['file']).read_bytes()).hexdigest(), digest)

    def test_observation_producer_labels_artifacts_with_the_run_attempt(self):
        for item in gate.PROFILES.values():
            raw = (ROOT / item['file']).read_text(encoding='utf-8')
            for prefix in item['artifacts']:
                name = 'name: ' + prefix + '${{ matrix.os }}-attempt-${{ github.run_attempt }}'
                self.assertIn(name + '\n', raw)

    def test_main_ci_observation_rejects_old_coordination_workflow(self):
        data = fixture('ci')
        self.assertEqual(gate.PROFILES['ci']['file'], gate.PROFILES['log4j']['file'])
        self.assertNotEqual(gate.PROFILES['ci']['job_prefix'], gate.PROFILES['log4j']['job_prefix'])
        # General evidence uses the independent workflow even if ordinary CI is red.
        self.assertEqual(verify('ci', data)['run_id'], 123)
        wrong = copy.deepcopy(data)
        wrong['workflow']['path'] = '.github/workflows/ci.yml'
        wrong['runs']['workflow_runs'][0]['path'] = '.github/workflows/ci.yml'
        with self.assertRaisesRegex(gate.EvidenceError, 'identity'):
            verify('ci', wrong)

    def test_matching_source_requires_both_platforms_and_all_artifacts(self):
        for profile in gate.PROFILES:
            with self.subTest(profile=profile):
                data = fixture(profile)
                result = verify(profile, data)
                self.assertEqual(result['run_id'], 123)
                self.assertEqual({row['platform'] for row in result['jobs']}, set(gate.PLATFORMS))
                self.assertEqual(len(result['artifacts']), 2 * len(gate.PROFILES[profile]['artifacts']))

    def test_ref_qualified_paths_on_listing_and_detail_for_both_profiles(self):
        for profile in gate.PROFILES:
            file = gate.PROFILES[profile]['file']
            for branch in ('main', 'coordination/example'):
                paths = [prefix + file + suffix
                         for prefix in ('', gate.REPOSITORY + '/')
                         for suffix in ('', '@' + branch, '@refs/heads/' + branch)]
                for listing_path in paths:
                    for detail_path in paths:
                        with self.subTest(profile=profile, branch=branch, listing=listing_path, detail=detail_path):
                            data = fixture(profile)
                            row = data['runs']['workflow_runs'][0]
                            row.update(path=listing_path, head_branch=branch)
                            data['current_run'] = dict(row, path=detail_path)
                            result = verify(profile, data)
                            self.assertEqual(result['run_id'], 123)
                            self.assertEqual(result['head_branch'], branch)

    def test_wrong_ref_workflow_repository_or_missing_branch_is_rejected_at_each_endpoint(self):
        for profile in gate.PROFILES:
            file = gate.PROFILES[profile]['file']
            cases = ({'path': file + '@other'}, {'path': file + '@refs/heads/other'},
                     {'path': file + '@refs/tags/main'}, {'path': file + '@main/extra'},
                     {'path': 'other/repository/' + file + '@main'},
                     {'path': '.github/workflows/other.yml@main'},
                     {'head_branch': None}, {'head_branch': ''}, {'head_branch': 1},
                     {'path': file + '@main', 'head_branch': 'other'})
            for endpoint in ('listing', 'detail'):
                for mutation in cases:
                    with self.subTest(profile=profile, endpoint=endpoint, mutation=mutation):
                        data = fixture(profile)
                        row = data['runs']['workflow_runs'][0]
                        data['current_run'] = dict(row)
                        target = row if endpoint == 'listing' else data['current_run']
                        target.update(mutation)
                        with self.assertRaises(gate.EvidenceError):
                            verify(profile, data)

    def test_ref_identity_must_remain_stable_after_initial_listing(self):
        for profile in gate.PROFILES:
            for endpoint in ('detail', 'latest_listing'):
                with self.subTest(profile=profile, endpoint=endpoint):
                    data = fixture(profile)
                    row = data['runs']['workflow_runs'][0]
                    data['current_run'] = dict(row)
                    original = getter(data)
                    listings = 0

                    def changed(path):
                        nonlocal listings
                        if '/runs?' in path:
                            listings += 1
                            if listings == 2 and endpoint == 'latest_listing':
                                copied = dict(row, head_branch='other')
                                return {'total_count': 1, 'workflow_runs': [copied]}
                        if path == 'runs/123' and endpoint == 'detail':
                            return dict(row, head_branch='other')
                        return original(path)

                    with self.assertRaises(gate.EvidenceError):
                        gate.verify_observation(profile, SOURCE, changed)

    def test_missing_or_incomplete_listing_fails_closed(self):
        for field in ('workflow', 'runs', 'jobs', 'artifacts'):
            data = fixture('ci')
            if field == 'workflow':
                data[field]['state'] = 'disabled_manually'
            else:
                data[field]['total_count'] += 1
            with self.subTest(field=field), self.assertRaises(gate.EvidenceError):
                verify('ci', data)
        data = fixture('ci')
        data['runs'] = {'total_count': 0, 'workflow_runs': []}
        with self.assertRaisesRegex(gate.EvidenceError, 'no exact-source'):
            verify('ci', data)

    def test_changed_run_source_workflow_or_repository_is_rejected(self):
        cases = (('head_sha', 'e' * 40), ('path', '.github/workflows/other.yml'),
                 ('workflow_id', 78), ('event', 'push'), ('repository', {'id': 1}),
                 ('head_repository', {'id': 1}), ('run_attempt', 2))
        for field, value in cases:
            data = fixture('ci')
            data['runs']['workflow_runs'][0][field] = value
            with self.subTest(field=field), self.assertRaises(gate.EvidenceError):
                verify('ci', data)

    def test_later_failed_or_incomplete_run_cannot_be_hidden_by_older_success(self):
        for status, conclusion in (('completed', 'failure'), ('in_progress', None)):
            data = fixture('ci')
            later = dict(data['runs']['workflow_runs'][0], id=124, status=status, conclusion=conclusion)
            data['runs']['workflow_runs'].append(later)
            data['runs']['total_count'] = 2
            with self.subTest(status=status), self.assertRaisesRegex(gate.EvidenceError, 'latest'):
                verify('ci', data)

    def test_retried_or_newer_observation_after_listing_fails_closed(self):
        for mutation in ('retry', 'newer', 'disabled-workflow'):
            data = fixture('ci')
            original = getter(data)

            def raced(path):
                if '/artifacts?' in path:
                    if mutation == 'retry':
                        data['runs']['workflow_runs'][0]['run_attempt'] = 2
                    elif mutation == 'disabled-workflow':
                        data['workflow']['state'] = 'disabled_manually'
                    else:
                        later = dict(data['runs']['workflow_runs'][0], id=124,
                                     status='in_progress', conclusion=None)
                        data['runs']['workflow_runs'].append(later)
                        data['runs']['total_count'] = 2
                return original(path)

            with self.subTest(mutation=mutation), self.assertRaises(gate.EvidenceError):
                gate.verify_observation('ci', SOURCE, raced)

    def test_run_endpoint_detects_a_retry_even_if_listing_is_stale(self):
        data = fixture('ci')
        data['current_run'] = dict(data['runs']['workflow_runs'][0], run_attempt=2)
        with self.assertRaisesRegex(gate.EvidenceError, 'changed during observation'):
            verify('ci', data)

    def test_partial_rerun_keeps_each_profiles_jobs_and_artifacts_in_one_attempt(self):
        for profile in gate.PROFILES:
            other = 'log4j' if profile == 'ci' else 'ci'
            for previous in (1, 2):
                with self.subTest(profile=profile, previous=previous):
                    data = partial_rerun(profile, previous)
                    latest = previous + 1
                    for consumer, selected, omitted in ((profile, previous, [latest]), (other, latest, [])):
                        observed = verify(consumer, data)
                        self.assertEqual(observed['run_attempt'], selected)
                        self.assertEqual(observed['latest_run_attempt'], latest)
                        self.assertEqual([row['run_attempt'] for row in observed['unexecuted_newer_attempts']], omitted)
                        self.assertEqual([job['job_id'] for job in observed['jobs']],
                                         [job['id'] for job in data['attempt_jobs'][selected]['jobs']])
                        self.assertTrue(all(artifact['name'].endswith(f'-attempt-{selected}')
                                            for artifact in observed['artifacts']))

    def test_partial_rerun_refuses_incomplete_or_changed_evidence(self):
        for mode in ('empty-job-list', 'unknown-job', 'failed-job', 'wrong-attempt-job', 'profile-job',
                     'profile-artifact', 'wrong-attempt-artifact', 'expired-artifact', 'wrong-run',
                     'failed-attempt'):
            with self.subTest(mode=mode), self.assertRaises(gate.EvidenceError):
                data = partial_rerun('ci')
                earlier, newer = data['attempt_jobs'][1], data['attempt_jobs'][2]
                artifacts = data['artifacts']
                if mode == 'empty-job-list':
                    newer.update(jobs=[], total_count=0)
                elif mode == 'unknown-job':
                    newer['jobs'][0]['name'] = 'unrelated job'
                elif mode == 'failed-job':
                    newer['jobs'][0]['conclusion'] = 'failure'
                elif mode == 'wrong-attempt-job':
                    newer['jobs'][0]['run_attempt'] = 1
                elif mode == 'profile-job':
                    newer['jobs'][0] = dict(earlier['jobs'][0], id=1300, run_attempt=2)
                elif mode == 'profile-artifact':
                    row = artifacts['artifacts'][0]
                    artifacts['artifacts'].append(
                        dict(row, id=2300, name=row['name'].removesuffix('-attempt-1') + '-attempt-2'))
                    artifacts['total_count'] += 1
                elif mode == 'wrong-attempt-artifact':
                    row = artifacts['artifacts'][0]
                    row['name'] = row['name'].removesuffix('-attempt-1') + '-attempt-3'
                elif mode == 'expired-artifact':
                    artifacts['artifacts'][0]['expired'] = True
                elif mode == 'wrong-run':
                    data['attempt_runs'][1]['id'] = 124
                else:
                    data['attempt_runs'][2]['conclusion'] = 'failure'
                verify('ci', data)

    def test_partial_rerun_revalidates_omission_after_artifact_verification(self):
        data = partial_rerun('ci')
        observed = verify('ci', data)
        for artifact in observed['artifacts']:
            artifact['bytes_verified'] = True
        staged = {'schema': 1, 'profile': 'ci', 'status': 'awaiting-run-recheck',
                  'source_commit': SOURCE, 'checkout_commit': CHECKOUT, 'source_tree': TREE,
                  'security_acceptance': False, 'authorizes_merge': False,
                  'authorizes_release': False, 'observation': observed}
        self.assertEqual(gate.confirm_observation(staged, 'ci', SOURCE, CHECKOUT, TREE,
                                                  verify('ci', data))['status'],
                         'observed-exact-source-run')
        data['attempt_jobs'][2]['jobs'][0]['id'] += 500
        with self.assertRaisesRegex(gate.EvidenceError, 'changed after artifact verification'):
            gate.confirm_observation(staged, 'ci', SOURCE, CHECKOUT, TREE, verify('ci', data))

    def test_partial_rerun_history_is_bounded(self):
        observed = verify('ci', partial_rerun('ci', reruns=3))
        self.assertEqual([row['run_attempt'] for row in observed['unexecuted_newer_attempts']], [4, 3, 2])
        with self.assertRaisesRegex(gate.EvidenceError, 'does not prove the profile was omitted'):
            verify('ci', partial_rerun('ci', reruns=4))

    def test_duplicate_run_id_is_rejected(self):
        data = fixture('ci')
        data['runs']['workflow_runs'].append(copy.deepcopy(data['runs']['workflow_runs'][0]))
        data['runs']['total_count'] = 2
        with self.assertRaisesRegex(gate.EvidenceError, 'duplicate security run'):
            verify('ci', data)

    def test_missing_failed_or_skipped_platform_step_is_rejected(self):
        for mode in ('missing-job', 'duplicate-job', 'failed-job', 'wrong-attempt', 'wrong-source',
                     'missing-step', 'skipped-step'):
            data = fixture('log4j')
            jobs = data['jobs']['jobs']
            if mode == 'missing-job':
                jobs.pop()
            elif mode == 'duplicate-job':
                jobs.append(copy.deepcopy(jobs[0]))
            elif mode == 'failed-job':
                jobs[0]['conclusion'] = 'failure'
            elif mode == 'wrong-attempt':
                jobs[0]['run_attempt'] = 2
            elif mode == 'wrong-source':
                jobs[0]['head_sha'] = 'e' * 40
            elif mode == 'missing-step':
                jobs[0]['steps'].pop()
            else:
                jobs[0]['steps'][0]['conclusion'] = 'skipped'
            data['jobs']['total_count'] = len(jobs)
            with self.subTest(mode=mode), self.assertRaises(gate.EvidenceError):
                verify('log4j', data)

    def test_missing_expired_unbound_or_duplicate_artifacts_are_rejected(self):
        cases = ('missing', 'duplicate', 'expired', 'digest', 'run', 'source', 'repository', 'size')
        for mode in cases:
            data = fixture('ci')
            rows = data['artifacts']['artifacts']
            if mode == 'missing':
                rows.pop()
            elif mode == 'duplicate':
                rows.append(copy.deepcopy(rows[0]))
            elif mode == 'expired':
                rows[0]['expired'] = True
            elif mode == 'digest':
                rows[0]['digest'] = 'unknown'
            elif mode == 'run':
                rows[0]['workflow_run']['id'] = 124
            elif mode == 'source':
                rows[0]['workflow_run']['head_sha'] = 'e' * 40
            elif mode == 'repository':
                rows[0]['workflow_run']['head_repository_id'] = 1
            else:
                rows[0]['size_in_bytes'] = 0
            data['artifacts']['total_count'] = len(rows)
            with self.subTest(mode=mode), self.assertRaises(gate.EvidenceError):
                verify('ci', data)

    def test_metadata_stage_never_claims_artifact_bytes_are_verified(self):
        for profile in gate.PROFILES:
            result = verify(profile, fixture(profile))
            self.assertTrue(result['artifacts'])
            self.assertTrue(all(row['bytes_verified'] is False for row in result['artifacts']))

    def test_matching_metadata_remains_pending_until_isolated_byte_check(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            event = root / 'event.json'
            event.write_text('{}', encoding='ascii')
            output = root / 'result.json'
            argv = ['gate', '--profile', 'ci', '--output', str(output)]
            with patch.object(sys, 'argv', argv), patch.dict(os.environ, {'GITHUB_EVENT_PATH': str(event)}, clear=True), \
                    patch.object(gate, 'source_identity', return_value=(SOURCE, CHECKOUT, TREE)), \
                    patch.object(gate, 'verify_workflow_source'), \
                    patch.object(gate, 'verify_observation', return_value=verify('ci', fixture('ci'))):
                self.assertEqual(gate.main(), 0)
            report = json.loads(output.read_bytes())
            self.assertEqual(report['status'], 'awaiting-artifact-verification')
            self.assertTrue(all(row['bytes_verified'] is False for row in report['observation']['artifacts']))
            self.assertFalse(report['security_acceptance'])
            self.assertFalse(report['authorizes_merge'])
            self.assertFalse(report['authorizes_release'])

    def test_final_confirmation_requires_unchanged_run_and_verified_bytes(self):
        observation = verify('ci', fixture('ci'))
        checked = copy.deepcopy(observation)
        for artifact in checked['artifacts']:
            artifact['bytes_verified'] = True
        staged = {'schema': 1, 'profile': 'ci', 'status': 'awaiting-run-recheck',
                  'source_commit': SOURCE, 'checkout_commit': CHECKOUT, 'source_tree': TREE,
                  'security_acceptance': False, 'authorizes_merge': False,
                  'authorizes_release': False, 'observation': checked}
        result = gate.confirm_observation(staged, 'ci', SOURCE, CHECKOUT, TREE, observation)
        self.assertEqual(result['status'], 'observed-exact-source-run')
        self.assertEqual(staged['status'], 'awaiting-run-recheck')
        for mutation in ('unverified', 'source', 'run', 'branch', 'already-final', 'acceptance'):
            changed = copy.deepcopy(staged)
            if mutation == 'unverified':
                changed['observation']['artifacts'][0]['bytes_verified'] = False
            elif mutation == 'source':
                changed['source_commit'] = 'd' * 40
            elif mutation == 'run':
                changed['observation']['run_id'] = 124
            elif mutation == 'branch':
                changed['observation']['head_branch'] = 'other'
            elif mutation == 'already-final':
                changed['status'] = 'observed-exact-source-run'
            else:
                changed['security_acceptance'] = True
            with self.subTest(mutation=mutation), self.assertRaises(gate.EvidenceError):
                gate.confirm_observation(changed, 'ci', SOURCE, CHECKOUT, TREE, observation)

    def test_confirmation_writes_a_separate_result_after_fresh_metadata_check(self):
        observation = verify('ci', fixture('ci'))
        checked = copy.deepcopy(observation)
        for artifact in checked['artifacts']:
            artifact['bytes_verified'] = True
        staged = {'schema': 1, 'profile': 'ci', 'status': 'awaiting-run-recheck',
                  'source_commit': SOURCE, 'checkout_commit': CHECKOUT, 'source_tree': TREE,
                  'security_acceptance': False, 'authorizes_merge': False,
                  'authorizes_release': False, 'observation': checked}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            event = root / 'event.json'
            event.write_text('{}', encoding='ascii')
            preliminary = root / 'preliminary.json'
            preliminary.write_text(json.dumps(staged), encoding='ascii')
            original = preliminary.read_bytes()
            output = root / 'confirmed.json'
            argv = ['gate', '--profile', 'ci', '--confirm-input', str(preliminary), '--output', str(output)]
            with patch.object(sys, 'argv', argv), patch.dict(os.environ, {'GITHUB_EVENT_PATH': str(event)}, clear=True), \
                    patch.object(gate, 'source_identity', return_value=(SOURCE, CHECKOUT, TREE)), \
                    patch.object(gate, 'verify_workflow_source'), \
                    patch.object(gate, 'verify_observation', return_value=observation) as fresh:
                self.assertEqual(gate.main(), 0)
            fresh.assert_called_once_with('ci', SOURCE)
            self.assertEqual(json.loads(output.read_bytes())['status'], 'observed-exact-source-run')
            self.assertEqual(preliminary.read_bytes(), original)
            later = copy.deepcopy(observation)
            later['run_id'] = 124
            failed = root / 'failed.json'
            argv[-1] = str(failed)
            with patch.object(sys, 'argv', argv), patch.dict(os.environ, {'GITHUB_EVENT_PATH': str(event)}, clear=True), \
                    patch.object(gate, 'source_identity', return_value=(SOURCE, CHECKOUT, TREE)), \
                    patch.object(gate, 'verify_workflow_source'), \
                    patch.object(gate, 'verify_observation', return_value=later):
                self.assertEqual(gate.main(), 1)
            self.assertEqual(json.loads(failed.read_bytes())['status'], 'incomplete')
            self.assertEqual(preliminary.read_bytes(), original)
            changed = root / 'changed.json'
            argv[-1] = str(changed)

            def replace_staged(*_):
                altered = copy.deepcopy(staged)
                altered['source_commit'] = 'd' * 40
                preliminary.write_text(json.dumps(altered), encoding='ascii')
                return observation

            with patch.object(sys, 'argv', argv), patch.dict(os.environ, {'GITHUB_EVENT_PATH': str(event)}, clear=True), \
                    patch.object(gate, 'source_identity', return_value=(SOURCE, CHECKOUT, TREE)), \
                    patch.object(gate, 'verify_workflow_source'), \
                    patch.object(gate, 'verify_observation', side_effect=replace_staged):
                self.assertEqual(gate.main(), 1)
            changed_report = json.loads(changed.read_bytes())
            self.assertEqual(changed_report['status'], 'incomplete')
            self.assertIn('changed during confirmation', changed_report['error'])

    def test_pull_request_source_and_checkout_trees_must_match(self):
        event = {'repository': dict(REPO), 'pull_request': {'head': {'sha': SOURCE, 'repo': dict(REPO)}}}
        env = {'GITHUB_REPOSITORY': gate.REPOSITORY, 'GITHUB_EVENT_NAME': 'pull_request', 'GITHUB_SHA': CHECKOUT}
        def git(*args):
            return (CHECKOUT if args[-1] == 'HEAD^{commit}' else TREE).encode()
        with patch.object(gate, 'git', side_effect=git):
            self.assertEqual(gate.source_identity(env, event), (SOURCE, CHECKOUT, TREE))
            changed = copy.deepcopy(event)
            changed['pull_request']['head']['repo']['id'] = 1
            with self.assertRaisesRegex(gate.EvidenceError, 'source repository'):
                gate.source_identity(env, changed)
        def different(*args):
            return (CHECKOUT if args[-1] == 'HEAD^{commit}' else
                    TREE if args[-1].startswith(CHECKOUT) else 'd' * 40).encode()
        with patch.object(gate, 'git', side_effect=different), \
                self.assertRaisesRegex(gate.EvidenceError, 'merge tree differs'):
            gate.source_identity(env, event)

    def test_push_identity_is_limited_to_exact_main_or_coordination_source(self):
        event = {'repository': REPO, 'after': SOURCE}
        env = {'GITHUB_REPOSITORY': gate.REPOSITORY, 'GITHUB_EVENT_NAME': 'push',
               'GITHUB_SHA': SOURCE, 'GITHUB_REF': 'refs/heads/coordination/test'}
        def git(*args):
            return (SOURCE if args[-1] == 'HEAD^{commit}' else TREE).encode()
        with patch.object(gate, 'git', side_effect=git):
            self.assertEqual(gate.source_identity(env, event), (SOURCE, SOURCE, TREE))
            self.assertEqual(gate.source_identity(dict(env, GITHUB_REF='refs/heads/main'), event),
                             (SOURCE, SOURCE, TREE))
            with self.assertRaisesRegex(gate.EvidenceError, 'unexpected automatic push'):
                gate.source_identity(dict(env, GITHUB_REF='refs/heads/unreviewed'), event)
            with self.assertRaisesRegex(gate.EvidenceError, 'unexpected automatic push'):
                gate.source_identity(env, dict(event, after='d' * 40))

    def test_workflow_and_verifier_bytes_must_match_committed_source(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / gate.PROFILES['ci']['file']
            path.parent.mkdir(parents=True)
            path.write_bytes(b'reviewed workflow\n')
            ci = root / '.github/workflows/ci.yml'
            ci.write_bytes(b'reviewed workflow\n')
            validator = root / 'scripts/validate_critical_reachability_evidence.py'
            validator.parent.mkdir()
            validator.write_bytes(b'reviewed validator\n')
            own = Path(gate.__file__).read_bytes()
            def git(*args):
                if args[-1].endswith('verify_observed_security_runs.py'):
                    return own
                if args[-1].endswith('validate_critical_reachability_evidence.py'):
                    return b'reviewed validator\n'
                return b'reviewed workflow\n'
            with patch.object(gate, 'ROOT', root), patch.object(gate, 'git', side_effect=git), \
                    patch.object(gate.critical, 'CURRENT_CI_SHA256',
                                 hashlib.sha256(ci.read_bytes()).hexdigest()), \
                    patch.object(gate, 'LOG4J_WORKFLOW_SHA256', hashlib.sha256(path.read_bytes()).hexdigest()):
                gate.verify_workflow_source('ci', SOURCE)
                path.write_bytes(b'modified workflow\n')
                with self.assertRaisesRegex(gate.EvidenceError, 'workflow differs'):
                    gate.verify_workflow_source('ci', SOURCE)
                path.write_bytes(b'reviewed workflow\n')
                validator.write_bytes(b'modified validator\n')
                with self.assertRaisesRegex(gate.EvidenceError, 'pin differs'):
                    gate.verify_workflow_source('ci', SOURCE)

    def test_event_reader_rejects_duplicate_fields_and_oversized_input(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'event.json'
            path.write_bytes(b'{"repository": {}, "repository": {}}')
            with self.assertRaisesRegex(gate.EvidenceError, 'duplicate'):
                gate.read_event(path)
            path.write_bytes(b' ' * (gate.MAX_RESPONSE + 1))
            with self.assertRaisesRegex(gate.EvidenceError, 'byte limit'):
                gate.read_event(path)

    def test_report_never_replaces_existing_file_or_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output = root / 'observation.json'
            gate.write_report(output, {'status': 'incomplete'})
            before = output.read_bytes()
            with self.assertRaises(FileExistsError):
                gate.write_report(output, {'status': 'success'})
            self.assertEqual(output.read_bytes(), before)
            if hasattr(os, 'symlink'):
                link = root / 'link.json'
                try:
                    link.symlink_to(output)
                except OSError:
                    return
                with self.assertRaises(OSError):
                    gate.write_report(link, {'status': 'success'})
                self.assertEqual(output.read_bytes(), before)

    def test_absent_observation_emits_failure_not_acceptance(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            event = root / 'event.json'
            event.write_text('{}', encoding='ascii')
            output = root / 'result.json'
            argv = ['gate', '--profile', 'ci', '--output', str(output)]
            with patch.object(sys, 'argv', argv), patch.dict(os.environ, {'GITHUB_EVENT_PATH': str(event)}, clear=True), \
                    patch.object(gate, 'source_identity', return_value=(SOURCE, CHECKOUT, TREE)), \
                    patch.object(gate, 'verify_workflow_source'), \
                    patch.object(gate, 'verify_observation', side_effect=gate.EvidenceError('no exact-source run')):
                self.assertEqual(gate.main(), 1)
            report = json.loads(output.read_bytes())
            self.assertEqual(report['status'], 'incomplete')
            self.assertFalse(report['security_acceptance'])
            self.assertFalse(report['authorizes_merge'])
            self.assertFalse(report['authorizes_release'])

    def test_http_failure_is_incomplete_source_bound_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            event = root / 'event.json'
            event.write_text('{}', encoding='ascii')
            output = root / 'result.json'
            with http_failure(404) as error:
                failure = gate.MetadataHTTPError('workflows/ci.yml/runs?per_page=100', error)
            with patch.object(sys, 'argv', ['gate', '--profile', 'ci', '--output', str(output)]), \
                    patch.dict(os.environ, {'GITHUB_EVENT_PATH': str(event)}, clear=True), \
                    patch.object(gate, 'source_identity', return_value=(SOURCE, CHECKOUT, TREE)), \
                    patch.object(gate, 'verify_workflow_source'), \
                    patch.object(gate, 'verify_observation', side_effect=failure):
                self.assertEqual(gate.main(), 1)
            report = json.loads(output.read_bytes())
            self.assertEqual(report['github_http_error'], {'endpoint': 'workflow-runs', 'status': 404,
                                                          'rate_limited': False})
            self.assertEqual((report['source_commit'], report['checkout_commit'], report['source_tree']),
                             (SOURCE, CHECKOUT, TREE))
            self.assertEqual(report['status'], 'incomplete')
            self.assertFalse(any(report[key] for key in ('security_acceptance', 'authorizes_merge',
                                                        'authorizes_release')))


class ReleaseObservationTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture('ci')
        extra = fixture('log4j')
        self.payloads = {}
        for key in ('jobs', 'artifacts'):
            for row in extra[key][key]:
                row['id'] += 50
                self.data[key][key].append(row)
                self.data[key]['total_count'] += 1
        for row in self.data['artifacts']['artifacts']:
            content = str(row['id']).encode() * 25
            row.update(size_in_bytes=len(content), digest='sha256:' + hashlib.sha256(content).hexdigest())
            self.payloads[row['id']] = content
        self.requests = []
        self.location = 'https://productionresults01.blob.core.windows.net/zip?q=fixed'
        self.status = 200
        self.env = dict(GITHUB_SHA=SOURCE, GITHUB_REF='refs/heads/main', GH_TOKEN='fixed-placeholder',
                        GITHUB_REPOSITORY=gate.REPOSITORY, GITHUB_EVENT_NAME='workflow_dispatch')

    def connection(self, host, timeout):
        case = self

        class Transport:
            def request(self, method, path, *, headers):
                case.assertEqual(method, 'GET')
                case.requests.append((host, path))
                if host == 'api.github.com':
                    case.assertEqual(headers.get('Authorization'), 'Bearer fixed-placeholder')
                    case.assertTrue(path.startswith('/repos/' + gate.REPOSITORY + '/actions/artifacts/'))
                    case.assertTrue(path.endswith('/zip'))
                    case.artifact = int(path.split('/')[-2])
                else:
                    case.assertEqual(host, 'productionresults01.blob.core.windows.net')
                    case.assertEqual(path, '/zip?q=fixed')
                    case.assertNotIn('Authorization', headers)

            def getresponse(self):
                if host == 'api.github.com':
                    r = BytesIO()
                    r.status = 302
                    r.getheader = lambda key: case.location if key == 'Location' else None
                else:
                    r = BytesIO(case.payloads[case.artifact])
                    r.status = case.status
                return r

            def close(self):
                pass
        return Transport()

    def check(self, get=None):
        def read(path, *, token):
            self.assertEqual(token, 'fixed-placeholder')
            return (get or getter(self.data))(path)
        with patch.dict(os.environ, self.env, clear=True), patch.object(gate, 'github_json', side_effect=read), \
                patch.object(auth, 'HTTPSConnection', side_effect=self.connection):
            auth.check_runtime_observations(gate.REPOSITORY, SOURCE)

    def test_release_requires_all_six_verified_archives_then_a_fresh_read(self):
        self.check()
        self.assertEqual(len(self.requests), 12)
        self.assertEqual(len(set(self.requests[::2])), 6)
        self.requests.clear()

        def changed(path):
            if len(self.requests) == 12:
                self.data['jobs']['jobs'][-1]['id'] += 1
            return getter(self.data)(path)
        with self.assertRaises(auth.Invalid):
            self.check(changed)

    def test_no_release_from_an_input_review_or_another_scope(self):
        for key, value in [('GITHUB_REF', 'refs/heads/test'), ('GITHUB_SHA', CHECKOUT),
                           ('GITHUB_EVENT_NAME', 'push'), ('GH_TOKEN', '')]:
            with patch.dict(self.env, {key: value}), self.assertRaises(auth.Invalid):
                self.check()
        for run_key, value in [('head_branch', 'proposal'), ('conclusion', 'failure'), ('head_sha', CHECKOUT)]:
            with patch.dict(self.data['runs']['workflow_runs'][0], {run_key: value}), self.assertRaises(auth.Invalid):
                self.check()
        with patch.dict(self.data['runs'], total_count=0, workflow_runs=[]), self.assertRaises(auth.Invalid):
            self.check()
        with patch.dict(self.data['artifacts']['artifacts'][-1], expired=True), self.assertRaises(auth.Invalid):
            self.check()
        with patch.dict(self.data['artifacts']['artifacts'][-1], id=2000), self.assertRaises(auth.Invalid):
            self.check()
        self.assertEqual(self.requests, [])

    def test_release_transport_fails_closed_and_never_logs_signed_locations(self):
        good = self.location
        for url in ['http://productionresults01.blob.core.windows.net/zip', good + '#fragment',
                    good.replace('.net/', '.net.other/'), good.replace('https://', 'https://user@'),
                    good.replace('.net/', '.net:444/'), good.replace('/zip', '/zip\n')]:
            self.location = url
            with self.assertRaises(auth.Invalid) as context:
                self.check()
            self.assertNotIn('q=fixed', str(context.exception))
        self.assertTrue(all(host == 'api.github.com' for host, _ in self.requests))
        self.location = good
        self.status = 302
        with self.assertRaises(auth.Invalid):
            self.check()
        self.status = 200
        original = self.payloads[2000]
        for payload in (b'', b'!' * len(original), original + b'x'):
            self.payloads[2000] = payload
            with self.assertRaises(auth.Invalid):
                self.check()


class DistributionReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with ZipFile(ROOT / gate.DISTRIBUTION / 'failed-reports.zip') as archive:
            cls.previous = archive.read('previous-ledger.json')
        # This class replays the December expansion, not subsequent review decisions.
        cls.current = native.originals(lambda p: (ROOT / p).read_bytes())['previous-ledger.json']
        if hashlib.sha256(cls.current).hexdigest() != native.PREVIOUS:
            raise ValueError('wrong ledger for the December expansion')

    def review(self, *, previous=None, current=None, replace=None, on=date(2026, 12, 31)):
        def read(name):
            if replace and name in replace:
                return replace[name]
            return (ROOT / name).read_bytes()
        return gate.review_distribution(previous or self.previous, current or self.current, read, today=on)

    def test_original_failures_cannot_disappear_or_grant_acceptance(self):
        result = self.review()
        self.assertEqual((result['groups'], result['original_failures'], result['blocking'], result['warnings']),
                         (13, 490, 345, 145))
        self.assertFalse(any(result[k] for k in ('runtime_observed', 'security_accepted', 'authorizes_release')))
        with self.assertRaisesRegex(ValueError, 'stale'):
            self.review(on=date(2027, 4, 30))
        with self.assertRaisesRegex(ValueError, 'provenance'):
            self.review(previous=self.previous + b' ')
        for name in ('failed-reports.zip', 'decisions.csv', 'sources.json', 'libraries.csv'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'SHA-256'):
                self.review(replace={gate.DISTRIBUTION + name: b'unverified'})

    def test_retained_runtime_facts_are_invariant(self):
        for change in ('evidence', 'advisory', 'observation', 'extra', 'acceptance'):
            ledger = json.loads(self.current)
            with self.subTest(change=change), self.assertRaises(gate.EvidenceError):
                if change == 'evidence':
                    ledger['critical_reachability_evidence'] = {}
                elif change == 'advisory':
                    for item in ledger['advisories'].values():
                        item.pop('source_bound_runtime_reachability', None)
                elif change == 'observation':
                    row = next(r for r in ledger['records'] if 'latest_source_observation' in r)
                    del row['latest_source_observation']
                elif change == 'extra':
                    row = next(r for r in ledger['records'] if 'latest_source_observation' not in r)
                    row['latest_source_observation'] = {}
                else:
                    ledger['distribution_review']['security_accepted'] = True
                self.review(current=json.dumps(ledger).encode())

    def test_all_selected_sources_scopes_and_advisories_stay_bound(self):
        path = gate.SELECTION + 'current-evidence.json'
        selection = json.loads((ROOT / path).read_bytes())
        selection['audit_followups']['26.3']['source_tree'] = 'a' * 40
        with self.assertRaisesRegex(gate.EvidenceError, 'source or upload'):
            self.review(replace={path: json.dumps(selection).encode()})
        for change in ('missing', 'severity', 'disposition', 'receipt', 'scope', 'warning'):
            ledger = json.loads(self.current)
            row = next(r for r in ledger['records'] if r['group'] == '1.14-1.14.4'
                       and ledger['advisories'][r['advisory']]['database_specific']['severity'] == 'HIGH')
            with self.subTest(change=change), self.assertRaises(ValueError):
                if change == 'missing':
                    ledger['records'].remove(row)
                elif change == 'severity':
                    ledger['advisories'][row['advisory']]['database_specific']['severity'] = 'LOW'
                elif change == 'disposition':
                    row.pop('upstream_review', None)
                    row['disposition'] = 'Not applicable'
                elif change == 'receipt':
                    row['ownership_review']['runtime_observation'] = True
                elif change == 'scope':
                    row['scopes'].pop()
                else:
                    warning = next(r for r in ledger['records'] if 'vendor_example' in r['ownership_review'])
                    warning['upstream_review']['inventory_sha256'] = 'a' * 64
                self.review(current=json.dumps(ledger).encode())


class PullRequestIntakeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.base = 'd' * 40
        self.event = dict(repository=REPO, number=229, pull_request=dict(
            base=dict(ref='main', sha=self.base, repo=REPO), head=dict(sha=SOURCE, repo=REPO)))
        self.environment = dict(GITHUB_REPOSITORY=gate.REPOSITORY, GITHUB_SHA=CHECKOUT,
                                GITHUB_EVENT_NAME='pull_request', GITHUB_REF='refs/pull/229/merge',
                                GITHUB_RUN_ID='1234', GITHUB_RUN_ATTEMPT='2', RUNNER_OS='Windows',
                                GITHUB_WORKFLOW_SHA=CHECKOUT, GITHUB_EVENT_PATH=str(self.root / 'event'),
                                GITHUB_STEP_SUMMARY=str(self.root / 'summary'),
                                SECURITY_METADATA_TOKEN='fixed-placeholder')
        self.data = self.empty('ci')
        self.changed = False

    @staticmethod
    def empty(profile):
        return dict(fixture(profile), runs=dict(total_count=0, workflow_runs=[]))

    def git(self, command, *args):
        if command == 'rev-parse':
            return (TREE if args[-1].endswith('^{tree}') else CHECKOUT).encode()
        if command == 'rev-list':
            return f'{CHECKOUT} {self.base} {SOURCE}'.encode()
        if command == 'ls-tree':
            return b'different' if self.changed and self.base in args else b'unchanged\0' * len(args[args.index('--') + 1:])
        self.assertEqual(command, 'show')
        return (ROOT / args[-1].split(':', 1)[1]).read_bytes()

    def invoke(self, profile='ci', staged=None, *, opt_in=True, fetch=None, main=False):
        workflow = 'ci.yml' if profile == 'ci' else 'log4j-runtime-reachability.yml'
        ref = gate.REPOSITORY + '/.github/workflows/' + workflow + '@' + self.environment['GITHUB_REF']
        env = dict(self.environment, GITHUB_WORKFLOW_REF=ref)
        Path(env['GITHUB_EVENT_PATH']).write_text(json.dumps(self.event), encoding='ascii')
        index = str(len(list(self.root.glob('*.json'))))
        output = self.root / ('result' + index + '.json')
        argv = ['gate', '--profile', profile, '--output', str(output)]
        if opt_in:
            argv.append('--pr-review')
        if main:
            argv.append('--main-review')
        if staged is not None:
            path = self.root / ('stage' + index + '.json')
            gate.write_report(path, staged)
            argv += ['--confirm-input', str(path)]
        get = fetch or getter(self.data)
        with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', argv), \
                patch.object(gate, 'git', side_effect=self.git), \
                patch.object(gate, 'github_json', side_effect=lambda p, token: get(p)):
            code = gate.main()
        if code == 0 and staged is not None and not output.exists():
            output = path.with_suffix('.main-review.json' if main else '.pr-review.json')
        return code, json.loads(output.read_bytes())

    def test_review_blob_uses_only_the_exact_tree_object_for_long_reports(self):
        path = gate.SELECTION + 'current-validation/audit-followups/1.21.11/dependency_report-' + 'c' * 64 + '.json'
        oid = 'e' * 40
        entry = f'100644 blob {oid}\t{path}\0'.encode()
        calls = [('ls-tree', '-z', SOURCE, '--', path), ('cat-file', '-s', oid), ('cat-file', 'blob', oid)]
        with patch.object(gate, 'git', side_effect=[entry, b'3\n', b'abc']) as git:
            self.assertEqual(gate.review_blob(SOURCE, path), b'abc')
            self.assertEqual([c.args for c in git.call_args_list], calls)
        for invalid in (entry + entry, entry.replace(b'100644', b'120000'), entry.replace(b'.json', b'.txt'),
                        entry.replace(oid.encode(), b'f' * 39)):
            with self.subTest(invalid=invalid), patch.object(gate, 'git', return_value=invalid) as git:
                with self.assertRaisesRegex(gate.EvidenceError, 'regular review file'):
                    gate.review_blob(SOURCE, path)
                git.assert_called_once_with(*calls[0])
        with patch.object(gate, 'git', side_effect=[entry, str(gate.MAX_RESPONSE + 1).encode()]) as git:
            with self.assertRaisesRegex(gate.EvidenceError, 'byte limit'):
                gate.review_blob(SOURCE, path)
            self.assertEqual(git.call_count, 2)
        with patch.object(gate, 'git', side_effect=[entry, b'3', b'ab']):
            with self.assertRaisesRegex(gate.EvidenceError, 'incomplete review file'):
                gate.review_blob(SOURCE, path)

    def test_git_error_identifies_operation_without_exposing_path_or_output(self):
        error = gate.subprocess.CalledProcessError(128, ['git', 'private-path'], stderr=b'internal message')
        with patch.object(gate.subprocess, 'run', side_effect=error):
            with self.assertRaises(gate.EvidenceError) as raised:
                gate.git('ls-tree', 'private-path')
        self.assertEqual(str(raised.exception), 'could not inspect exact Git source (ls-tree, CalledProcessError, 128)')

    def test_expansion_rechecked_on_pr_and_owner_merge_with_no_runtime_credit(self):
        with ZipFile(ROOT / gate.DISTRIBUTION / 'failed-reports.zip') as archive:
            previous = archive.read('previous-ledger.json')
        original = self.git
        blobs = {}
        also_changed = None

        def git(command, *args):
            if command == 'ls-tree':
                paths = args[args.index('--') + 1:]
                entries = []
                for path in paths:
                    modified = path in (gate.LEDGER, also_changed) and self.base not in args
                    oid = 'a' * 40 if modified else 'b' * 40
                    if len(paths) == 1:
                        spec = args[1] + ':' + path
                        data = previous if spec == self.base + ':' + gate.LEDGER else original('show', spec)
                        oid = hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()
                        blobs[oid] = data
                    entries.append(f'100644 blob {oid}\t{path}\0'.encode())
                return b''.join(entries)
            if command == 'cat-file':
                option, oid = args
                data = blobs[oid]
                return str(len(data)).encode() if option == '-s' else data
            return original(command, *args)

        def dated(*args):
            return review(*args, today=date(2026, 12, 31))

        review = gate.review_distribution
        frozen = self.root / 'expansion.json'
        frozen.write_bytes(native.originals(lambda p: (ROOT / p).read_bytes())['previous-ledger.json'])
        with patch.object(gate, 'LEDGER', str(frozen)), patch.object(self, 'git', side_effect=git), \
                patch.object(gate, 'review_distribution', side_effect=dated):
            for path in ('docs/dependency-evidence', 'scripts/probe_dependency_reachability.py',
                         'scripts/authorize_release.py', 'scripts/audit_dependencies.py',
                         'scripts/vendor_evidence.py'):
                also_changed = path
                with self.subTest(path=path):
                    code, result = self.invoke()
                    self.assertEqual(code, 1)
                    self.assertIn('release controls changed', result['error'])
            also_changed = None
            for scope, profile in [('pr', 'ci'), ('main', 'log4j')]:
                main = scope == 'main'
                fetch = self.merged(profile) if main else None
                code, first = self.invoke(profile, main=main, fetch=fetch)
                self.assertEqual(code, 0, first)
                staged = dict(first, status=f'awaiting-{scope}-input-recheck')
                code, final = self.invoke(profile, staged, main=main, fetch=fetch)
                self.assertEqual((code, final['status']), (0, f'{scope}-inputs-verified-runtime-unobserved'))
                self.assertNotIn('observation', final)
                self.assertFalse(final['security_acceptance'] or final['authorizes_release'])
                self.assertEqual(final['review']['ledger_transition']['blocking'], 345)
                staged['review']['ledger_transition']['blocking'] = 0
                self.assertEqual(self.invoke(profile, staged, main=main, fetch=fetch)[0], 1)

    def test_empty_listing_requires_two_reads_and_independent_input_hashes(self):
        for profile, os_name in [('ci', 'Windows'), ('log4j', 'Linux')]:
            self.environment['RUNNER_OS'] = os_name
            self.data = self.empty(profile)
            code, first = self.invoke(profile)
            self.assertEqual((code, first['status']), (0, 'awaiting-pr-input-verification'))
            self.assertEqual(first['review']['platform'], os_name)
            self.assertEqual(first['review']['matching_runs'], 0)
            self.assertEqual(first['review']['base_commit'], self.base)
            self.assertEqual(len(first['review']['inputs']), 5)
            self.assertEqual(self.invoke(profile, first)[0], 1)
            staged = dict(first, status='awaiting-pr-input-recheck')
            code, final = self.invoke(profile, staged)
            self.assertEqual((code, final['status']), (0, 'pr-inputs-verified-runtime-unobserved'))
            self.assertNotIn('observation', final)
            self.assertFalse(any(final[k] for k in ('security_acceptance', 'authorizes_merge', 'authorizes_release')))
            self.assertIn('Runtime observation pending', (self.root / 'summary').read_text())
            with self.assertRaises(gate.EvidenceError):
                gate.confirm_observation(final, profile, SOURCE, CHECKOUT, TREE, {})
            for key, value in [('attempt', 3), ('workflow_id', 71), ('platform', 'Other'),
                               ('matching_runs', False), ('inputs', {})]:
                altered = dict(staged, review=dict(staged['review'], **{key: value}))
                self.assertEqual(self.invoke(profile, altered)[0], 1)
            self.assertEqual(self.invoke(profile, dict(staged, authorizes_release=True))[0], 1)
            self.data = fixture(profile)
            self.assertEqual(self.invoke(profile, staged)[0], 1)

    def test_pr_intake_never_replaces_a_real_run_or_an_api_error(self):
        self.data = fixture('ci')
        code, report = self.invoke()
        self.assertEqual((code, report['status']), (0, 'awaiting-artifact-verification'))
        self.assertNotIn('review', report)
        self.data['artifacts']['artifacts'][0]['expired'] = True
        self.assertEqual(self.invoke()[0], 1)
        self.data = fixture('ci')
        self.data['runs']['workflow_runs'][0]['conclusion'] = 'failure'
        self.assertEqual(self.invoke()[0], 1)
        self.data = self.empty('ci')
        self.assertEqual(self.invoke(staged=dict(report, status='awaiting-run-recheck'))[0], 1)
        for count in (1, False):
            self.data['runs']['total_count'] = count
            self.assertEqual(self.invoke()[0], 1)
        self.data = self.empty('ci')
        self.data['workflow']['state'] = 'disabled_manually'
        self.assertEqual(self.invoke()[0], 1)

        def unavailable(path):
            with http_failure(403) as error:
                raise gate.MetadataHTTPError(path, error)
        self.assertEqual(self.invoke(fetch=unavailable)[0], 1)

    def test_vanishing_positive_result_is_not_an_initial_empty_listing(self):
        good = fixture('ci')
        seen = []
        def inconsistent(path):
            if '/runs?' in path:
                seen.append(path)
                if len(seen) == 2:
                    return self.data['runs']
            return getter(good)(path)
        self.assertEqual(self.invoke(fetch=inconsistent)[0], 1)
        self.assertEqual(len(seen), 2)

    def merged(self, profile):
        owner = dict(id=123, login='skyRolly')
        self.event = dict(repository=dict(REPO, owner=owner), sender=dict(owner),
                          before=self.base, after=CHECKOUT, head_commit=dict(id=CHECKOUT),
                          ref='refs/heads/main', created=False, deleted=False, forced=False)
        self.environment.update(GITHUB_EVENT_NAME='push', GITHUB_REF='refs/heads/main', GITHUB_ACTOR=owner['login'])
        self.data = self.empty(profile)
        consumer = fixture(profile)
        if profile == 'ci':
            consumer['workflow'].update(id=99, path='.github/workflows/ci.yml')
        run = consumer['runs']['workflow_runs'][0]
        run.update(event='pull_request', path=consumer['workflow']['path'], workflow_id=consumer['workflow']['id'])
        names = ('Validate source-bound Issue #45 observations', 'Verify separate exact-source security observation',
                 'Verify immutable security artifact bytes', 'Recheck exact-source security observation',
                 'Retain source-bound observation result')
        for job in consumer['jobs']['jobs']:
            if profile == 'ci':
                job['name'] = job['name'].replace('Observe general dependency reachability',
                                                  'Verify reachability experiments')
            job['steps'] = [dict(name=name, status='completed', conclusion='success') for name in names]
        self.pr = consumer

        def get(path):
            if 'workflow_dispatch' in path:
                self.assertIn('head_sha=' + CHECKOUT, path)
                return self.data['runs']
            if '/runs?' in path:
                self.assertIn('head_sha=' + SOURCE, path)
                self.assertIn('event=pull_request', path)
                self.assertIn(consumer['workflow']['path'].split('/')[-1], path)
            if path.startswith('workflows/log4j-runtime-reachability.yml') and '?' not in path:
                return self.data['workflow']
            return getter(consumer)(path)
        return get

    def test_owner_merge_checks_pending_inputs_separately_from_a_runtime_observation(self):
        for profile, platform in [('ci', 'Linux'), ('log4j', 'Windows')]:
            self.environment['RUNNER_OS'] = platform
            get = self.merged(profile)
            self.assertEqual(self.invoke(profile, fetch=get)[0], 1)
            code, first = self.invoke(profile, main=True, fetch=get)
            self.assertEqual((code, first['status']), (0, 'awaiting-main-input-verification'), first)
            self.assertEqual(first['review']['integrated_head'], SOURCE)
            self.assertEqual(first['review']['base_commit'], self.base)
            self.assertEqual(len(first['review']['pr_jobs']), 2)
            staged = dict(first, status='awaiting-main-input-recheck')
            code, final = self.invoke(profile, staged, main=True, fetch=get)
            self.assertEqual((code, final['status']), (0, 'main-inputs-verified-runtime-unobserved'))
            self.assertNotIn('observation', final)
            self.assertFalse(any(final[k] for k in ('security_acceptance', 'authorizes_merge', 'authorizes_release')))
            for key, value in [('status', 'awaiting-pr-input-recheck'), ('authorizes_release', True),
                               ('review', dict(staged['review'], matching_runs=False))]:
                self.assertEqual(self.invoke(profile, dict(staged, **{key: value}), main=True, fetch=get)[0], 1)
            self.pr['jobs']['jobs'][0]['id'] += 1
            self.assertEqual(self.invoke(profile, staged, main=True, fetch=get)[0], 1)

    def test_main_review_refuses_ambiguous_source_or_incomplete_prior_ci(self):
        get = self.merged('ci')
        listing = self.pr['runs']
        run = listing['workflow_runs'][0]
        job = self.pr['jobs']['jobs'][0]
        for record, key, value in [
                (self.event, 'forced', True), (self.event, 'before', SOURCE), (self.event, 'head_commit', {}),
                (self.event['sender'], 'id', 456), (self.environment, 'GITHUB_ACTOR', 'other'),
                (self.environment, 'GITHUB_REF', 'refs/heads/coordination/other'),
                (listing, 'total_count', 0), (listing, 'total_count', False),
                (run, 'head_sha', CHECKOUT), (run, 'event', 'push'), (run, 'workflow_id', 77),
                (run, 'head_repository', {}), (run, 'conclusion', 'failure'), (run, 'run_attempt', 2),
                (self.pr['jobs'], 'total_count', 3), (job, 'conclusion', 'skipped'), (job, 'id', 1001),
                (job['steps'][-1], 'conclusion', 'failure'), (job, 'head_sha', CHECKOUT),
                (self.data['runs'], 'total_count', 1), (self.data['runs'], 'total_count', False)]:
            with self.subTest(field=key), patch.dict(record, {key: value}):
                self.assertEqual(self.invoke(main=True, fetch=get)[0], 1)
        self.changed = True
        self.assertEqual(self.invoke(main=True, fetch=get)[0], 1)
        self.changed = False
        original = self.git
        for command, result in [('rev-list', f'{CHECKOUT} {self.base}'.encode()),
                                ('rev-parse', b'f' * 40)]:
            def altered(name, *args):
                if name == command and (name == 'rev-list' or args[-1] == SOURCE + '^{tree}'):
                    return result
                return original(name, *args)
            with patch.object(self, 'git', side_effect=altered):
                self.assertEqual(self.invoke(main=True, fetch=get)[0], 1)
        self.data['runs'] = dict(total_count=1, workflow_runs=[dict(run, head_sha=CHECKOUT,
                                 event='workflow_dispatch', workflow_id=77, path=self.data['workflow']['path'],
                                 conclusion='failure')])
        self.assertEqual(self.invoke(main=True, fetch=get)[0], 1)

    def test_no_pr_fallback_on_push_unreviewed_scope_or_wrong_identity(self):
        self.assertEqual(self.invoke(opt_in=False)[0], 1)
        with patch.dict(self.environment, SECURITY_METADATA_TOKEN=''):
            self.assertEqual(self.invoke()[0], 1)
        self.changed = True
        self.assertEqual(self.invoke()[0], 1)
        self.changed = False
        for name, value in [('GITHUB_RUN_ATTEMPT', '0'), ('GITHUB_WORKFLOW_SHA', SOURCE),
                            ('GITHUB_REF', 'refs/pull/999/merge'), ('RUNNER_OS', 'Other')]:
            with patch.dict(self.environment, {name: value}):
                self.assertEqual(self.invoke()[0], 1)
        for key, value in [('ref', 'other'), ('sha', 'e' * 40), ('repo', {})]:
            with patch.dict(self.event['pull_request']['base'], {key: value}):
                self.assertEqual(self.invoke()[0], 1)
        self.event['after'] = CHECKOUT
        self.environment['GITHUB_EVENT_NAME'] = 'push'
        for branch in ('main', 'coordination/test'):
            self.environment['GITHUB_REF'] = 'refs/heads/' + branch
            for profile in ('ci', 'log4j'):
                self.data = self.empty(profile)
                code, result = self.invoke(profile)
                self.assertEqual((code, result['status']), (1, 'incomplete'))
                self.assertIn('no exact-source', result['error'])


if __name__ == '__main__':
    unittest.main()
