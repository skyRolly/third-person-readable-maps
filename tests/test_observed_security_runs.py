"""Offline controls for exact-source security observation selection."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.error import HTTPError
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
        return data['workflow']
    return get


def verify(profile, data, download=None):
    if download is None:
        download = lambda artifact_id, digest, size: None
    return gate.verify_observation(profile, SOURCE, getter(data), download)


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

    def test_all_artifact_bytes_are_checked_and_mismatch_fails(self):
        data = fixture('ci')
        calls = []
        verify('ci', data, lambda artifact_id, digest, size: calls.append((artifact_id, digest, size)))
        self.assertEqual(len(calls), 4)
        def reject(artifact_id, digest, size):
            raise gate.EvidenceError('artifact digest differs')
        with self.assertRaisesRegex(gate.EvidenceError, 'digest differs'):
            verify('ci', data, reject)

    def test_artifact_download_hashes_bounded_bytes_and_rejects_bad_redirects(self):
        content = b'fixed non-sensitive artifact fixture'
        digest = 'sha256:' + hashlib.sha256(content).hexdigest()
        trusted = 'https://productionresults-test.blob.core.windows.net/artifact?signature=fixture'
        class Response:
            def __init__(self, data): self.stream = io.BytesIO(data)
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, size): return self.stream.read(size)
        class Redirect:
            def __init__(self, location): self.location = location
            def open(self, request, timeout):
                raise HTTPError('https://api.github.com/artifact', 302, 'redirect',
                                {'Location': self.location}, None)
        class Bytes:
            def __init__(self, raw): self.raw = raw
            def open(self, request, timeout): return Response(self.raw)
        with patch.object(gate, 'build_opener', side_effect=[Redirect(trusted), Bytes(content)]):
            gate.verify_artifact_bytes(1, digest, len(content))
        for bad in (b'other bytes', content + b'x'):
            with self.subTest(size=len(bad)), \
                    patch.object(gate, 'build_opener', side_effect=[Redirect(trusted), Bytes(bad)]), \
                    self.assertRaises(gate.EvidenceError):
                gate.verify_artifact_bytes(1, digest, len(content))
        with patch.object(gate, 'build_opener', return_value=Redirect('https://example.invalid/artifact')), \
                self.assertRaisesRegex(gate.EvidenceError, 'untrusted artifact'):
            gate.verify_artifact_bytes(1, digest, len(content))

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

    def test_push_identity_is_limited_to_exact_coordination_source(self):
        event = {'repository': REPO, 'after': SOURCE}
        env = {'GITHUB_REPOSITORY': gate.REPOSITORY, 'GITHUB_EVENT_NAME': 'push',
               'GITHUB_SHA': SOURCE, 'GITHUB_REF': 'refs/heads/coordination/test'}
        def git(*args):
            return (SOURCE if args[-1] == 'HEAD^{commit}' else TREE).encode()
        with patch.object(gate, 'git', side_effect=git):
            self.assertEqual(gate.source_identity(env, event), (SOURCE, SOURCE, TREE))
            with self.assertRaisesRegex(gate.EvidenceError, 'unexpected automatic push'):
                gate.source_identity(dict(env, GITHUB_REF='refs/heads/main'), event)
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
