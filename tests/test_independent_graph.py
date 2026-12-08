"""Independent consumer controls using pinned inputs and retained graph bytes."""
from copy import deepcopy
from email.message import Message
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import HTTPSHandler
from urllib.response import addinfourl

import test_review_followup_round10_graph as retained


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verify_independent_graph as consumer


VERIFIER_COMMIT = 'a' * 40
VERIFIER_TREE = 'b' * 40
REGISTRY = 'docs/review-followup-round10-utc.json'
SUBTREES = {'scripts': 'c' * 40, 'docs': 'd' * 40}


def https_response(body, code=200, location=None):
    headers = Message()
    if location is not None:
        headers['Location'] = location
    response = addinfourl(io.BytesIO(body), headers, 'https://api.github.com/', code)
    response.msg = 'synthetic HTTPS response'
    return response


class Replay:
    """Return original producer responses through the consumer's fixed routes."""

    def __init__(self, captured):
        self.data = captured
        self.row = captured['row']
        self.calls = []
        self.run_path = consumer.BASE + '/actions/runs/' + str(self.row['run_id'])
        self.pull_path = consumer.BASE + '/pulls/' + str(self.row['pr'])

    def get(self, path):
        previous = self.calls.count(path)
        self.calls.append(path)
        if path == self.run_path:
            return self.data['final_run' if previous else 'run']
        if path == self.pull_path:
            return self.data.get('final_pull', self.data['pull']) if previous else self.data['pull']
        if path == consumer.BASE + '/git/commits/' + self.row['source_commit']:
            return {'sha': self.row['source_commit'], 'tree': {'sha': self.row['source_tree']}}
        raise AssertionError('unexpected API route')

    def collection(self, path, key):
        self.calls.append(key)
        if key == 'jobs' and path == self.run_path + '/attempts/' + str(self.row['run_attempt']) + '/jobs':
            return self.data['jobs']['jobs']
        if key == 'artifacts' and path == self.run_path + '/artifacts':
            return self.data['artifacts']['artifacts']
        raise AssertionError('unexpected API collection')

    def log(self, job_id):
        self.calls.append('log')
        if job_id != self.row['job_id']:
            raise AssertionError('unexpected job')
        return self.data['log']

    def archive(self, artifact_id):
        self.calls.append('archive')
        if artifact_id != self.row['artifact_id']:
            raise AssertionError('unexpected archive')
        return self.data['archive']


class IndependentGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.retained = retained.RoundTenGraphObservations()
        cls.retained.setUp()
        cls.assets = {name: (ROOT / name).read_bytes() for name in (consumer.VERIFIER, consumer.POLICY, REGISTRY)}
        cls.git = {
            consumer.BASE + '/git/commits/' + VERIFIER_COMMIT: {
                'sha': VERIFIER_COMMIT, 'tree': {'sha': VERIFIER_TREE}},
            consumer.BASE + '/git/trees/' + VERIFIER_TREE: {
                'sha': VERIFIER_TREE, 'truncated': False, 'tree': [
                    {'path': directory, 'sha': sha, 'type': 'tree', 'mode': '040000'}
                    for directory, sha in SUBTREES.items()]},
        }
        for directory, sha in SUBTREES.items():
            rows = []
            for identifier, raw in cls.assets.items():
                folder, name = identifier.split('/')
                if folder == directory:
                    git_blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw,
                                            usedforsecurity=False).hexdigest()
                    rows.append({'path': name, 'type': 'blob', 'size': len(raw), 'mode': '100644', 'sha': git_blob})
            cls.git[consumer.BASE + '/git/trees/' + sha] = {'sha': sha, 'truncated': False, 'tree': rows}

    def setUp(self):
        with_temporary = tempfile.TemporaryDirectory(prefix='independent graph ')
        self.addCleanup(with_temporary.cleanup)
        self.bundle = Path(with_temporary.name)
        self.approval = self.bundle / 'approval.json'
        for name, raw in self.assets.items():
            path = self.bundle / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(raw)
        self.setup_case(next(iter(self.retained.index['groups'])))

    def setup_case(self, group):
        self.api = Replay(self.retained.observations(group))
        row = self.api.row
        self.approved = {
            'schema': 1, 'repository': consumer.REPOSITORY, 'repository_id': consumer.REPOSITORY_ID,
            'verifier_commit': VERIFIER_COMMIT, 'verifier_tree': VERIFIER_TREE,
            'assets': {name: {'bytes': len(raw), 'sha256': consumer.sha256(raw)}
                       for name, raw in self.assets.items()},
            'source': {'pr': row['pr'], 'branch': row['branch'], 'sha': row['source_commit'],
                       'tree': row['source_tree'], 'base_branch': self.api.data['pull']['base']['ref'],
                       'base_sha': self.api.data['pull']['base']['sha']},
            'graph': {key: row[key] for key in ('run_id', 'run_attempt', 'run_started_at', 'job_id', 'artifact_id')},
        }
        self.approved['graph'].update(artifact_bytes=row['artifact_size'], artifact_sha256=row['artifact_sha256'],
                                      snapshot_bytes=row['checked_snapshot_export']['bytes'],
                                      snapshot_sha256=row['checked_snapshot_export']['sha256'])

    def write_approval(self):
        raw = json.dumps(self.approved, sort_keys=True).encode('ascii')
        self.approval.write_bytes(raw)
        return consumer.sha256(raw)

    def validate(self, get_git=None, *, approval_digest=None):
        written_pin = self.write_approval()
        return consumer.validate(self.approval, approval_digest or written_pin, self.bundle,
                                 get_git or self.git.__getitem__, lambda _: self.api)

    def reject(self, reason, get_git=None, *, approval_digest=None):
        with self.assertRaisesRegex(ValueError, reason):
            self.validate(get_git, approval_digest=approval_digest)

    def test_all_thirteen_retained_graphs_pass_read_only_consumer(self):
        for group in self.retained.index['groups']:
            with self.subTest(group=group):
                self.setup_case(group)
                result = self.validate()
                self.assertEqual(result['nodes'], self.api.row['nodes'])
                self.assertEqual(result['graph']['artifact_id'], self.api.row['artifact_id'])
                self.assertEqual(result['verified_inventory_digest'], self.api.row['manifests_digest'])
                self.assertEqual(result['approval_sha256'], self.write_approval())
                self.assertIs(result['publication_authorized'], False)
                self.assertIs(result['risk_accepted'], False)
                self.assertEqual(self.api.calls[-2:], [self.api.pull_path, self.api.run_path])

    def test_wrong_owner_anchor_and_changed_approved_input_refuse_before_api(self):
        self.reject('approval differs', approval_digest='1' * 64)
        path = self.bundle / consumer.VERIFIER
        path.write_bytes(b'!' + path.read_bytes()[1:])
        self.reject('trusted verifier input differs')
        self.assertEqual(self.api.calls, [])

    def test_unrelated_git_object_refuses_before_loading_even_pinned_code(self):
        malicious = b'raise RuntimeError("unapproved verifier executed")\n'
        (self.bundle / consumer.VERIFIER).write_bytes(malicious)
        self.approved['assets'][consumer.VERIFIER] = {
            'bytes': len(malicious), 'sha256': consumer.sha256(malicious)}
        self.reject('approved verifier bytes do not belong to authenticated source')
        self.assertEqual(self.api.calls, [])

    def test_approved_tool_path_replacement_does_not_execute_replacement(self):
        def git(path):
            (self.bundle / consumer.VERIFIER).write_bytes(b'raise RuntimeError("replacement executed")\n')
            return self.git[path]

        self.assertEqual(self.validate(git)['nodes'], self.api.row['nodes'])

    def test_incomplete_git_tree_and_changed_source_tree_fail_closed(self):
        for variant in ('truncated', 'source-tree'):
            responses = deepcopy(self.git)
            if variant == 'truncated':
                responses[consumer.BASE + '/git/trees/' + VERIFIER_TREE]['truncated'] = True
            else:
                responses[consumer.BASE + '/git/commits/' + VERIFIER_COMMIT]['tree']['sha'] = 'f' * 40
            with self.subTest(variant=variant):
                self.reject('authenticated verifier', responses.__getitem__)
                self.assertEqual(self.api.calls, [])

    def test_retained_projection_and_substituted_job_are_rejected_before_download(self):
        group = next(iter(self.retained.index['groups']))
        for variant, reason in (('projected', 'did not execute'), ('job', 'actual producer job differs'),
                                ('head', 'actual producer job differs')):
            with self.subTest(variant=variant):
                self.setup_case(group)
                job = next(row for row in self.api.data['jobs']['jobs'] if row['id'] == self.api.row['job_id'])
                if variant == 'projected':
                    job['started_at'] = '2020-01-01T00:00:00Z'
                elif variant == 'job':
                    job['id'] += 1
                else:
                    job['head_sha'] = 'f' * 40
                self.reject(reason)
                self.assertNotIn('log', self.api.calls)
                self.assertNotIn('archive', self.api.calls)

    def test_failed_run_or_foreign_pr_association_rejects_before_artifact_lookup(self):
        self.api.data['run']['conclusion'] = 'failure'
        self.reject('producer run did not succeed')
        self.assertEqual(self.api.calls, [self.api.run_path])
        self.setup_case(next(iter(self.retained.index['groups'])))
        self.api.data['run']['pull_requests'][0]['head']['repo']['id'] += 1
        self.reject('authenticated run PR head or base differs')
        self.assertNotIn('artifacts', self.api.calls)

    def test_expected_archive_and_snapshot_identities_are_independent(self):
        group = next(iter(self.retained.index['groups']))
        for key, value in (('artifact_id', 1), ('artifact_bytes', 1), ('artifact_sha256', 'f' * 64),
                           ('snapshot_bytes', 1), ('snapshot_sha256', 'f' * 64)):
            with self.subTest(key=key):
                self.setup_case(group)
                self.approved['graph'][key] = value
                self.reject('differ(s)? from approval')
                self.assertEqual('archive' in self.api.calls, key.startswith('snapshot'))

    def test_archive_and_checked_export_bytes_still_require_verification(self):
        archive = self.api.data['archive']
        self.api.data['archive'] = archive[:-1] + bytes([archive[-1] ^ 1])
        self.reject('artifact ZIP digest or size mismatch')
        self.api.data['archive'] = archive
        digest = self.approved['graph']['snapshot_sha256']
        self.api.data['log'] = self.api.data['log'].replace(digest, 'f' * 64)
        self.reject('downloaded snapshot differs from checked export bytes')

    def test_final_base_change_and_rerun_are_rejected(self):
        self.api.data['final_pull'] = deepcopy(self.api.data['pull'])
        self.api.data['final_pull']['base']['sha'] = 'f' * 40
        self.reject('approved PR base changed')
        self.assertEqual(self.api.calls[-2:], [self.api.pull_path, self.api.run_path])
        self.setup_case(next(iter(self.retained.index['groups'])))
        self.api.data['final_run']['run_attempt'] += 1
        self.reject('producer run differs from trigger: run_attempt')

    def test_cli_rejects_wrong_anchor_before_needing_credentials(self):
        self.write_approval()
        system = {key: os.environ[key] for key in ('SYSTEMROOT', 'SYSTEMDRIVE') if key in os.environ}
        result = subprocess.run([sys.executable, '-I', '-S', str(ROOT / 'scripts/verify_independent_graph.py'),
            '--bundle', str(self.bundle),
            '--approval', str(self.approval), '--approval-sha256', 'f' * 64],
            env=system, capture_output=True, text=True, encoding='ascii', timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertIn('approval differs from external pin', result.stderr)

    def test_bootstrap_git_request_is_bounded_fixed_origin_get(self):
        route = consumer.BASE + '/git/commits/' + VERIFIER_COMMIT
        with patch.dict(os.environ, {'GH_TOKEN': 'synthetic-test-token'}, clear=True), \
                patch.object(HTTPSHandler, 'https_open', return_value=https_response(b'{"sha":"test"}')) as https:
            self.assertEqual(consumer.read_git_object(route), {'sha': 'test'})
            request, = https.call_args.args
            self.assertEqual((request.full_url, request.get_method()), ('https://api.github.com' + route, 'GET'))
            with self.assertRaisesRegex(consumer.Rejected, 'unsupported verifier Git object request'):
                consumer.read_git_object(consumer.BASE + '/actions/artifacts/1/zip')
            self.assertEqual(https.call_count, 1)
            response = https_response(b' ' * (consumer.MAX_GIT_RESPONSE + 1))
            https.return_value = response
            with patch.object(response, 'read', wraps=response.read) as read:
                with self.assertRaisesRegex(consumer.Rejected, 'exceeds byte limit'):
                    consumer.read_git_object(route)
                read.assert_called_once_with(consumer.MAX_GIT_RESPONSE + 1)

    def test_bootstrap_opener_does_not_follow_redirect(self):
        route = consumer.BASE + '/git/commits/' + VERIFIER_COMMIT
        responses = [https_response(b'', 302, 'https://example.invalid/'), https_response(b'{}')]
        with patch.dict(os.environ, {'GH_TOKEN': 'synthetic-test-token'}, clear=True), \
                patch.object(HTTPSHandler, 'https_open', side_effect=responses) as https:
            with self.assertRaises(HTTPError) as rejected:
                consumer.read_git_object(route)
            self.addCleanup(rejected.exception.close)
            self.assertEqual(rejected.exception.code, 302)
            https.assert_called_once()
            self.assertEqual(https.call_args.args[0].full_url, 'https://api.github.com' + route)


if __name__ == '__main__':
    unittest.main()
