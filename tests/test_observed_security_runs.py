"""Offline controls for exact-source security observation selection."""
import copy
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verify_observed_security_runs as gate

SOURCE = 'a' * 40
CHECKOUT = 'b' * 40
TREE = 'c' * 40
REPO = {'id': gate.REPOSITORY_ID, 'full_name': gate.REPOSITORY}


def fixture(profile):
    item = gate.PROFILES[profile]
    run = {'id': 123, 'workflow_id': 77, 'path': item['file'], 'event': 'workflow_dispatch',
           'head_branch': 'main',
           'head_sha': SOURCE, 'repository': REPO, 'head_repository': REPO,
           'status': 'completed', 'conclusion': 'success', 'run_attempt': 1}
    jobs, artifacts = [], []
    for index, platform in enumerate(gate.PLATFORMS):
        jobs.append({'id': 1000 + index, 'run_id': 123, 'run_attempt': 1, 'head_sha': SOURCE,
                     'name': item['job_prefix'] + ' (' + platform + ')',
                     'status': 'completed', 'conclusion': 'success',
                     'steps': [{'name': name, 'status': 'completed', 'conclusion': 'success'}
                               for name in item['steps']]})
        for number, prefix in enumerate(item['artifacts']):
            artifacts.append({'id': 2000 + index * 10 + number, 'name': prefix + platform + '-attempt-1',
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
        if path.startswith('runs/124/') and '/attempts/' in path and '/jobs?' in path:
            return data['newer_jobs']
        if path.startswith('runs/124/') and '/artifacts?' in path:
            return data['newer_artifacts']
        if '/attempts/' in path and '/jobs?' in path:
            if 'attempt_jobs' in data:
                return data['attempt_jobs'][int(path.split('/')[3])]
            return data['jobs']
        if path.startswith('runs/123/attempts/') and 'attempt_runs' in data:
            return data['attempt_runs'][int(path.split('/')[3])]
        if '/artifacts?' in path:
            return data['artifacts']
        if '/runs?' in path:
            return data['runs']
        if path.startswith('runs/') and path.count('/') == 1:
            if path == 'runs/124':
                return data.get('newer_current', next(row for row in data['runs']['workflow_runs'] if row['id'] == 124))
            return data.get('current_run', data['runs']['workflow_runs'][0])
        return data['workflow']
    return get


def verify(profile, data):
    return gate.verify_observation(profile, SOURCE, getter(data))


def partial_rerun(profile):
    data = fixture(profile)
    original = copy.deepcopy(data['runs']['workflow_runs'][0])
    other = 'log4j' if profile == 'ci' else 'ci'
    other_data = fixture(other)
    newer = other_data['jobs']
    for job in newer['jobs']:
        job['id'] += 100
        job['run_attempt'] = 2
    data['attempt_jobs'] = {1: data['jobs'], 2: newer}
    for artifact in other_data['artifacts']['artifacts']:
        artifact['id'] += 100
        artifact['name'] = artifact['name'].removesuffix('-attempt-1') + '-attempt-2'
        data['artifacts']['artifacts'].append(artifact)
    data['artifacts']['total_count'] = len(data['artifacts']['artifacts'])
    data['runs']['workflow_runs'][0]['run_attempt'] = 2
    data['attempt_runs'] = {1: original, 2: copy.deepcopy(data['runs']['workflow_runs'][0])}
    return data


def add_unstarted(data, *, status='queued', conclusion=None):
    newer = dict(data['runs']['workflow_runs'][0], id=124, status=status, conclusion=conclusion)
    data['runs']['workflow_runs'].append(newer)
    data['runs']['total_count'] = len(data['runs']['workflow_runs'])
    rows = []
    if status == 'completed':
        for index, (profile, platform) in enumerate((p, o) for p in gate.PROFILES.values() for o in gate.PLATFORMS):
            names = profile['steps']
            rows.append({'id': 3000 + index, 'run_id': 124, 'run_attempt': 1, 'head_sha': SOURCE,
                         'name': profile['job_prefix'] + ' (' + platform + ')', 'status': 'completed',
                         'conclusion': conclusion,
                         'steps': [{'name': names[0], 'status': 'completed', 'conclusion': 'success'},
                                   *[{'name': name, 'status': 'completed', 'conclusion': 'skipped'}
                                     for name in names[1:3]]]})
    data['newer_jobs'] = {'total_count': len(rows), 'jobs': rows}
    data['newer_artifacts'] = {'total_count': 0, 'artifacts': []}
    return newer


def http_failure(status, **headers):
    return HTTPError(gate.API + 'workflows/ci.yml?fixture=placeholder', status,
                     'fixture response message', headers, BytesIO(b'fixture response body'))


class ObservedSecurityRunsTests(unittest.TestCase):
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
            add_unstarted(data, status=status, conclusion=conclusion)
            data['newer_jobs'] = {'total_count': 0, 'jobs': []}
            with self.subTest(status=status), self.assertRaises(gate.EvidenceError):
                verify('ci', data)

    def test_only_proven_unstarted_newer_runs_preserve_existing_exact_evidence(self):
        for profile in gate.PROFILES:
            for status, conclusion, reason in (('queued', None, 'queued'),
                                                ('completed', 'failure', 'stopped-before-observation'),
                                                ('completed', 'cancelled', 'stopped-before-observation'),
                                                ('completed', 'timed_out', 'stopped-before-observation')):
                data = fixture(profile)
                add_unstarted(data, status=status, conclusion=conclusion)
                with self.subTest(profile=profile, status=status, conclusion=conclusion):
                    result = verify(profile, data)
                    self.assertEqual(result['run_id'], 123)
                    self.assertEqual(result['unstarted_newer_runs'], [
                        {'run_id': 124, 'status': status, 'conclusion': conclusion, 'reason': reason}])

    def test_unstarted_classification_fails_closed_on_any_security_result_or_uncertainty(self):
        mutations = (
            lambda d: d['newer_jobs']['jobs'][0]['steps'][1].update(conclusion='success'),
            lambda d: d['newer_jobs']['jobs'][0]['steps'][1].update(conclusion='failure'),
            lambda d: d['newer_jobs']['jobs'][0]['steps'][0].update(conclusion='failure'),
            lambda d: d['newer_jobs']['jobs'][0]['steps'].pop(),
            lambda d: d['newer_jobs']['jobs'][0].update(run_id=123),
            lambda d: d['newer_jobs']['jobs'][0].update(conclusion=None),
            lambda d: d['newer_jobs'].update(total_count=5),
            lambda d: d['newer_artifacts'].update(total_count=1, artifacts=[{'id': 5}]),
            lambda d: d['runs']['workflow_runs'][1].update(run_attempt=2),
        )
        for index, mutate in enumerate(mutations):
            data = fixture('ci')
            add_unstarted(data, status='completed', conclusion='failure')
            mutate(data)
            with self.subTest(case=index), self.assertRaises(gate.EvidenceError):
                verify('ci', data)

    def test_queued_run_must_stay_unstarted_during_both_metadata_checks(self):
        data = fixture('ci')
        newer = add_unstarted(data)
        data['newer_jobs'] = {'total_count': 1, 'jobs': [
            {'run_id': 124, 'run_attempt': 1, 'head_sha': SOURCE, 'status': 'in_progress',
             'conclusion': None, 'started_at': None, 'steps': []}]}
        with self.assertRaisesRegex(gate.EvidenceError, 'may already have started'):
            verify('ci', data)
        data['newer_jobs'] = {'total_count': 0, 'jobs': []}
        original = getter(data)
        def changed(path):
            if path.startswith('runs/123/') and '/artifacts?' in path:
                newer['status'] = 'in_progress'
            return original(path)
        with self.assertRaisesRegex(gate.EvidenceError, 'latest exact-source'):
            gate.verify_observation('ci', SOURCE, changed)

    def test_confirmation_rechecks_the_unstarted_newer_run(self):
        data = fixture('ci')
        newer = add_unstarted(data)
        checked = verify('ci', data)
        for artifact in checked['artifacts']:
            artifact['bytes_verified'] = True
        staged = {'schema': 1, 'profile': 'ci', 'status': 'awaiting-run-recheck',
                  'source_commit': SOURCE, 'checkout_commit': CHECKOUT, 'source_tree': TREE,
                  'security_acceptance': False, 'authorizes_merge': False,
                  'authorizes_release': False, 'observation': checked}
        self.assertEqual(gate.confirm_observation(staged, 'ci', SOURCE, CHECKOUT, TREE,
                                                  verify('ci', data))['status'], 'observed-exact-source-run')
        newer['status'] = 'in_progress'
        with self.assertRaisesRegex(gate.EvidenceError, 'latest exact-source'):
            verify('ci', data)

    def test_unstarted_run_alone_is_never_security_evidence(self):
        data = fixture('ci')
        newer = add_unstarted(data)
        data['runs']['workflow_runs'] = [newer]
        data['runs']['total_count'] = 1
        with self.assertRaisesRegex(gate.EvidenceError, 'no completed exact-source'):
            verify('ci', data)

    def test_successful_rerun_requires_jobs_and_artifacts_from_that_exact_attempt(self):
        for profile in gate.PROFILES:
            data = fixture(profile)
            data['runs']['workflow_runs'][0]['run_attempt'] = 2
            for job in data['jobs']['jobs']:
                job['run_attempt'] = 2
            for artifact in data['artifacts']['artifacts']:
                artifact['name'] = artifact['name'].removesuffix('-attempt-1') + '-attempt-2'
            paths = []
            original = getter(data)
            def get(path):
                paths.append(path)
                return original(path)
            with self.subTest(profile=profile):
                result = gate.verify_observation(profile, SOURCE, get)
                self.assertEqual(result['run_attempt'], 2)
                self.assertIn('runs/123/attempts/2/jobs?per_page=100', paths)
                for field in ('job', 'artifact'):
                    bad = copy.deepcopy(data)
                    if field == 'job':
                        bad['jobs']['jobs'][0]['run_attempt'] = 1
                    else:
                        bad['artifacts']['artifacts'][0]['name'] = (
                            bad['artifacts']['artifacts'][0]['name'].removesuffix('-attempt-2') + '-attempt-1')
                    with self.subTest(field=field), self.assertRaises(gate.EvidenceError):
                        verify(profile, bad)

    def test_partial_rerun_preserves_unexecuted_profile_without_mixing_attempts(self):
        for profile in gate.PROFILES:
            data = partial_rerun(profile)
            with self.subTest(profile=profile):
                observed = verify(profile, data)
                self.assertEqual(observed['run_attempt'], 1)
                self.assertEqual(observed['latest_run_attempt'], 2)
                self.assertEqual([entry['run_attempt'] for entry in observed['unexecuted_newer_attempts']], [2])
                self.assertTrue(all(row['name'].endswith('-attempt-1') for row in observed['artifacts']))
                for artifact in observed['artifacts']:
                    artifact['bytes_verified'] = True
                staged = {'schema': 1, 'profile': profile, 'status': 'awaiting-run-recheck',
                          'source_commit': SOURCE, 'checkout_commit': CHECKOUT, 'source_tree': TREE,
                          'security_acceptance': False, 'authorizes_merge': False,
                          'authorizes_release': False, 'observation': observed}
                self.assertEqual(gate.confirm_observation(staged, profile, SOURCE, CHECKOUT, TREE,
                                                          verify(profile, data))['status'],
                                 'observed-exact-source-run')

    def test_partial_rerun_refuses_ambiguous_or_executed_profile(self):
        for profile in gate.PROFILES:
            for mode in ('empty', 'incomplete', 'unknown-job', 'failed', 'wrong-attempt',
                         'wrong-source', 'duplicate', 'profile-job', 'profile-artifact',
                         'unknown-artifact', 'old-job', 'old-artifact', 'expired',
                         'failed-attempt', 'failed-old-attempt', 'wrong-attempt-source',
                         'invalid-job-list', 'invalid-artifact-list'):
                data = partial_rerun(profile)
                latest = data['attempt_jobs'][2]
                jobs = latest['jobs']
                artifacts = data['artifacts']['artifacts']
                if mode == 'empty':
                    jobs.clear()
                    latest['total_count'] = 0
                elif mode == 'incomplete':
                    latest['total_count'] += 1
                elif mode == 'unknown-job':
                    jobs[0]['name'] = 'unrelated job'
                elif mode == 'failed':
                    jobs[0]['conclusion'] = 'failure'
                elif mode == 'wrong-attempt':
                    jobs[0]['run_attempt'] = 1
                elif mode == 'wrong-source':
                    jobs[0]['head_sha'] = 'e' * 40
                elif mode == 'duplicate':
                    jobs.append(copy.deepcopy(jobs[0]))
                    latest['total_count'] += 1
                elif mode == 'profile-job':
                    row = copy.deepcopy(data['attempt_jobs'][1]['jobs'][0])
                    row.update(id=9999, run_attempt=2)
                    jobs.append(row)
                    latest['total_count'] += 1
                elif mode == 'profile-artifact':
                    row = copy.deepcopy(artifacts[0])
                    row.update(id=9999, name=row['name'].removesuffix('-attempt-1') + '-attempt-2')
                    artifacts.append(row)
                    data['artifacts']['total_count'] += 1
                elif mode == 'unknown-artifact':
                    artifacts[0].pop('name')
                elif mode == 'failed-attempt':
                    data['attempt_runs'][2]['conclusion'] = 'failure'
                elif mode == 'failed-old-attempt':
                    data['attempt_runs'][1]['conclusion'] = 'failure'
                elif mode == 'wrong-attempt-source':
                    data['attempt_runs'][1]['head_sha'] = 'e' * 40
                elif mode == 'invalid-job-list':
                    data['attempt_jobs'][2] = []
                elif mode == 'invalid-artifact-list':
                    data['artifacts'] = []
                elif mode == 'old-job':
                    data['attempt_jobs'][1]['jobs'].pop()
                    data['attempt_jobs'][1]['total_count'] -= 1
                elif mode == 'old-artifact':
                    artifacts.pop(0)
                    data['artifacts']['total_count'] -= 1
                else:
                    artifacts[0]['expired'] = True
                with self.subTest(profile=profile, mode=mode), self.assertRaises(gate.EvidenceError):
                    verify(profile, data)

    def test_partial_rerun_rechecks_omission_proof_after_byte_verification(self):
        data = partial_rerun('ci')
        observed = verify('ci', data)
        for artifact in observed['artifacts']:
            artifact['bytes_verified'] = True
        staged = {'schema': 1, 'profile': 'ci', 'status': 'awaiting-run-recheck',
                  'source_commit': SOURCE, 'checkout_commit': CHECKOUT, 'source_tree': TREE,
                  'security_acceptance': False, 'authorizes_merge': False,
                  'authorizes_release': False, 'observation': observed}
        data['attempt_jobs'][2]['jobs'][0]['id'] += 500
        with self.assertRaisesRegex(gate.EvidenceError, 'changed after artifact verification'):
            gate.confirm_observation(staged, 'ci', SOURCE, CHECKOUT, TREE, verify('ci', data))

    def test_partial_rerun_rejects_untrusted_attempt_identities(self):
        mutations = (('id', 124), ('workflow_id', 78), ('path', '.github/workflows/other.yml'),
                     ('event', 'push'), ('head_sha', 'e' * 40), ('head_branch', 'other'),
                     ('repository', {'id': 1}), ('head_repository', {'id': 1}),
                     ('run_attempt', 4), ('status', 'in_progress'), ('conclusion', 'failure'))
        for profile in gate.PROFILES:
            for attempt in (1, 2):
                for field, value in mutations:
                    data = partial_rerun(profile)
                    data['attempt_runs'][attempt][field] = value
                    with self.subTest(profile=profile, attempt=attempt, field=field), \
                            self.assertRaises(gate.EvidenceError):
                        verify(profile, data)

    def test_partial_rerun_history_is_bounded(self):
        data = partial_rerun('ci')
        for attempt in (3, 4, 5):
            jobs = copy.deepcopy(data['attempt_jobs'][2])
            for job in jobs['jobs']:
                job['id'] += attempt * 100
                job['run_attempt'] = attempt
            data['attempt_jobs'][attempt] = jobs
            data['attempt_runs'][attempt] = dict(data['attempt_runs'][2], run_attempt=attempt)
        data['runs']['workflow_runs'][0]['run_attempt'] = 4
        observed = verify('ci', data)
        self.assertEqual([row['run_attempt'] for row in observed['unexecuted_newer_attempts']], [4, 3, 2])
        self.assertEqual(observed['run_attempt'], 1)
        data['runs']['workflow_runs'][0]['run_attempt'] = 5
        with self.assertRaisesRegex(gate.EvidenceError, 'does not prove the profile was omitted'):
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
        for profile in gate.PROFILES:
            for mode in cases:
                data = fixture(profile)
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
                with self.subTest(profile=profile, mode=mode), self.assertRaises(gate.EvidenceError):
                    verify(profile, data)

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

    def test_same_repository_head_observation_requires_the_checkout_tree(self):
        event = {'repository': dict(REPO), 'pull_request': {'head': {'sha': SOURCE, 'repo': dict(REPO)}}}
        env = {'GITHUB_REPOSITORY': gate.REPOSITORY, 'GITHUB_EVENT_NAME': 'pull_request', 'GITHUB_SHA': CHECKOUT}
        def git(*args):
            return (CHECKOUT if args[-1] == 'HEAD^{commit}' else TREE).encode()
        with patch.object(gate, 'git', side_effect=git):
            self.assertEqual(gate.source_identity(env, event), (SOURCE, CHECKOUT, TREE))
            changed = copy.deepcopy(event)
            changed['pull_request']['head']['repo']['id'] = 1
            with self.assertRaisesRegex(gate.EvidenceError, 'integration identity is incomplete'):
                gate.source_identity(env, changed)
        def different(*args):
            return (CHECKOUT if args[-1] == 'HEAD^{commit}' else
                    TREE if args[-1].startswith(CHECKOUT) else 'd' * 40).encode()
        with patch.object(gate, 'git', side_effect=different), \
                self.assertRaisesRegex(gate.EvidenceError, 'integration identity is incomplete'):
            gate.source_identity(env, event)

    def test_fork_and_changed_tree_require_an_observed_exact_merge_commit(self):
        base = 'd' * 40
        event = {'repository': dict(REPO), 'number': 42,
                 'pull_request': {'number': 42, 'base': {'sha': base, 'repo': dict(REPO)},
                                  'head': {'sha': SOURCE, 'repo': dict(REPO)}}}
        env = {'GITHUB_REPOSITORY': gate.REPOSITORY, 'GITHUB_EVENT_NAME': 'pull_request',
               'GITHUB_SHA': CHECKOUT, 'GITHUB_REF': 'refs/pull/42/merge'}

        def git(*args):
            if args[-1] == 'HEAD^{commit}':
                return CHECKOUT.encode()
            if args[-1] == CHECKOUT + '^{tree}':
                return TREE.encode()
            if args[-1].endswith('^{tree}'):
                return ('e' * 40).encode()
            if args == ('cat-file', '-p', CHECKOUT):
                return ('tree ' + TREE + '\nparent ' + base + '\nparent ' + SOURCE + '\n\nfixture').encode()
            raise AssertionError(args)

        with patch.object(gate, 'git', side_effect=git):
            self.assertEqual(gate.source_identity(env, event), (CHECKOUT, CHECKOUT, TREE))
            fork = copy.deepcopy(event)
            fork['pull_request']['head']['repo'] = {'id': 123, 'full_name': 'fork/project'}
            self.assertEqual(gate.source_identity(env, fork), (CHECKOUT, CHECKOUT, TREE))
            for changed in (dict(env, GITHUB_REF='refs/pull/43/merge'),
                            dict(env, GITHUB_REF='refs/heads/review')):
                with self.subTest(ref=changed['GITHUB_REF']), \
                        self.assertRaisesRegex(gate.EvidenceError, 'integration identity'):
                    gate.source_identity(changed, fork)
            wrong_base = copy.deepcopy(fork)
            wrong_base['pull_request']['base']['repo'] = {'id': 123, 'full_name': 'fork/project'}
            with self.assertRaisesRegex(gate.EvidenceError, 'integration identity'):
                gate.source_identity(env, wrong_base)
            wrong_head = copy.deepcopy(fork)
            wrong_head['pull_request']['head']['sha'] = 'f' * 40
            with self.assertRaisesRegex(gate.EvidenceError, 'parents differ'):
                gate.source_identity(env, wrong_head)

        def same_tree(*args):
            if args[-1].endswith('^{tree}'):
                return TREE.encode()
            return git(*args)
        with patch.object(gate, 'git', side_effect=same_tree):
            self.assertEqual(gate.source_identity(env, fork), (SOURCE, CHECKOUT, TREE))
            wrong_head = copy.deepcopy(fork)
            wrong_head['pull_request']['head']['sha'] = 'f' * 40
            with self.assertRaisesRegex(gate.EvidenceError, 'parents differ'):
                gate.source_identity(env, wrong_head)

        for profile in gate.PROFILES:
            data = fixture(profile)
            data['runs']['workflow_runs'][0]['head_sha'] = CHECKOUT
            for job in data['jobs']['jobs']:
                job['head_sha'] = CHECKOUT
            for artifact in data['artifacts']['artifacts']:
                artifact['workflow_run']['head_sha'] = CHECKOUT
            with self.subTest(profile=profile):
                self.assertEqual(gate.verify_observation(profile, CHECKOUT, getter(data))['run_id'], 123)
                with self.assertRaisesRegex(gate.EvidenceError, 'source or workflow identity'):
                    gate.verify_observation(profile, SOURCE, getter(data))

    def test_integration_commit_must_have_the_exact_event_parents(self):
        base = 'd' * 40
        event = {'repository': dict(REPO), 'number': 42,
                 'pull_request': {'number': 42, 'base': {'sha': base, 'repo': dict(REPO)},
                                  'head': {'sha': SOURCE, 'repo': {'id': 123, 'full_name': 'fork/project'}}}}
        env = {'GITHUB_REPOSITORY': gate.REPOSITORY, 'GITHUB_EVENT_NAME': 'pull_request',
               'GITHUB_SHA': CHECKOUT, 'GITHUB_REF': 'refs/pull/42/merge'}
        for parents in ((CHECKOUT, base), (CHECKOUT, SOURCE, base),
                        (CHECKOUT, base, SOURCE, 'e' * 40)):
            def git(*args):
                if args[-1] == 'HEAD^{commit}':
                    return CHECKOUT.encode()
                if args[-1] == CHECKOUT + '^{tree}':
                    return TREE.encode()
                if args[-1].endswith('^{tree}'):
                    return ('e' * 40).encode()
                return ('tree ' + TREE + '\n' + ''.join('parent ' + value + '\n' for value in parents[1:]) +
                        '\nfixture').encode()
            with self.subTest(parents=parents), patch.object(gate, 'git', side_effect=git), \
                    self.assertRaisesRegex(gate.EvidenceError, 'parents differ'):
                gate.source_identity(env, event)

    def test_real_git_merge_binds_fork_head_and_base_to_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.run(['git', '-C', str(root), *args], check=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()
            git('init', '-q')
            git('config', 'user.name', 'Fixture User')
            git('config', 'user.email', 'fixture@example.invalid')
            (root / 'initial').write_text('initial\n', encoding='ascii')
            git('add', '.')
            git('commit', '-qm', 'Initial fixture')
            git('checkout', '-qb', 'fixture-head')
            (root / 'head').write_text('head\n', encoding='ascii')
            git('add', '.')
            git('commit', '-qm', 'Fixture head')
            head = git('rev-parse', 'HEAD')
            git('checkout', '-qb', 'fixture-base', 'HEAD^')
            (root / 'base').write_text('base\n', encoding='ascii')
            git('add', '.')
            git('commit', '-qm', 'Fixture base')
            base = git('rev-parse', 'HEAD')
            git('merge', '--no-ff', '-qm', 'Fixture merge', 'fixture-head')
            checkout = git('rev-parse', 'HEAD')
            tree = git('rev-parse', 'HEAD^{tree}')
            event = {'repository': dict(REPO), 'number': 42,
                     'pull_request': {'number': 42, 'base': {'sha': base, 'repo': dict(REPO)},
                                      'head': {'sha': head, 'repo': {'id': 123, 'full_name': 'fork/project'}}}}
            env = {'GITHUB_REPOSITORY': gate.REPOSITORY, 'GITHUB_EVENT_NAME': 'pull_request',
                   'GITHUB_SHA': checkout, 'GITHUB_REF': 'refs/pull/42/merge'}
            with patch.object(gate, 'ROOT', root):
                self.assertEqual(gate.source_identity(env, event), (checkout, checkout, tree))
                (root / '.git' / 'info' / 'grafts').write_text(checkout + ' ' + base + '\n', encoding='ascii')
                self.assertEqual(gate.source_identity(env, event), (checkout, checkout, tree))
                event['pull_request']['base']['sha'] = head
                with self.assertRaisesRegex(gate.EvidenceError, 'parents differ'):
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
            failure = gate.MetadataHTTPError('workflows/ci.yml/runs?per_page=100', http_failure(404))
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


if __name__ == '__main__':
    unittest.main()
