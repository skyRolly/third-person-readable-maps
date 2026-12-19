"""Offline controls for exact-source security observation selection."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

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
            artifacts.append({'id': 2000 + index * 10 + number, 'name': prefix + platform,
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
        if '/attempts/1/jobs?' in path:
            return data['jobs']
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


class ObservedSecurityRunsTests(unittest.TestCase):
    def test_both_workflows_match_their_reviewed_byte_pins(self):
        expected = {'ci': gate.critical.CURRENT_CI_SHA256, 'log4j': gate.LOG4J_WORKFLOW_SHA256}
        for profile, digest in expected.items():
            with self.subTest(profile=profile):
                self.assertEqual(hashlib.sha256((ROOT / gate.PROFILES[profile]['file']).read_bytes()).hexdigest(), digest)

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
                                 hashlib.sha256(path.read_bytes()).hexdigest()):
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


if __name__ == '__main__':
    unittest.main()
