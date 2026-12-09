"""Retained Git parent witnesses survive a valid squash and deleted history."""
import base64
import copy
from datetime import date
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import git_fixture_env

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_monitoring_ancestry as check
import verification_io


class CandidateAncestryProofTests(unittest.TestCase):
    def setUp(self):
        git_fixture_env.isolate(self)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.coord, self.maintenance = [self.root / name for name in ('source', 'coord', 'maintenance')]
        for repo in (self.source, self.maintenance):
            repo.mkdir()
            self.git(repo, 'init', '--bare', '--quiet')
            self.git(repo, 'config', 'user.name', 'Fixture')
            self.git(repo, 'config', 'user.email', 'fixture@example.invalid')
        self.tree = self.git(self.source, 'mktree', input='')
        self.git(self.maintenance, 'mktree', input='')
        chain = [self.commit('first')]
        self.intermediate = None
        for index in range(1, len(check.FIELDS)):
            between = self.commit('between ' + str(index), chain[-1])
            if index == 1:
                self.intermediate = between
            chain.append(self.commit('pin ' + str(index), between))
        self.row = dict(zip(check.FIELDS, chain))
        self.row['handover_previous_head'] = self.row['audited_before_remediation_head']
        self.group = '1.14-1.14.4'
        self.branch = 'mc/' + self.group
        self.git(self.source, 'update-ref', 'refs/heads/candidate', chain[-1])
        # A real independent squash-equivalent commit has the same empty
        # tree, but none of the original candidate commits as ancestors.
        self.successor = self.git(self.maintenance, 'commit-tree', self.tree, '-m', 'squashed integration')
        self.git(self.maintenance, 'update-ref', 'refs/heads/' + self.branch, self.successor)
        self.evidence = {'schema': 1, 'groups': {self.group: {
            'candidate_head': chain[-1], 'versions': ['1.14', '1.14.4'],
            'pull_request': 'https://github.com/skyRolly/third-person-readable-maps/pull/23'}}}
        self.registry = {'groups': {}}
        self.proof = check.export_proof(self.group, self.row, self.source)
        self.proof_path = 'docs/candidate-ancestry-proofs/' + self.group + '.json'
        self.persist(self.proof)
        scripts = self.coord / 'scripts'
        scripts.mkdir(parents=True)
        for name in ('check_candidate_monitoring_ancestry.py', 'verification_io.py', 'audit_candidate_dependencies.py',
                     'audit_dependencies.py', 'audit_snapshot_input.py', 'release.py', 'scan_dependency_snapshot.py'):
            shutil.copyfile(ROOT / 'scripts' / name, scripts / name)
        # Independent fixture authority is captured once, before test mutations.
        # The production authority remains the authenticated 80a6 source blob.
        authority = (json.dumps({'groups': {self.group: copy.deepcopy(self.row)}}) + '\n').encode('utf-8')
        (self.coord / check.HISTORY_PATH).write_bytes(authority)
        fixture_blob = hashlib.sha1(b'blob ' + str(len(authority)).encode('ascii') + b'\0' + authority).hexdigest()
        script = scripts / 'check_candidate_monitoring_ancestry.py'
        script.write_text(script.read_text().replace(check.HISTORY_BLOB, fixture_blob), encoding='utf-8')
        self.save_metadata()

    def git(self, repo, *args, input=None):
        return subprocess.run(['git', '--no-replace-objects', '-C', str(repo), *args],
                              input=input, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, label, parent=None):
        parents = ['-p', parent] if parent else []
        return self.git(self.source, 'commit-tree', self.tree, *parents, '-m', label)

    def write_json(self, path, value):
        destination = self.coord / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(value), encoding='utf-8')

    def persist(self, data):
        destination = self.coord / self.proof_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        self.row['ancestry_proof'] = {'path': self.proof_path, 'sha256': hashlib.sha256(data).hexdigest(),
                                     'integrated_commit': self.successor}

    def save_metadata(self):
        self.write_json('docs/legacy-candidate-evidence.json', self.evidence)
        self.write_json('docs/candidate-credential-isolation-transition.json', {'groups': {self.group: self.row}})
        self.write_json('release/maintenance-targets.json', self.registry)

    def transition(self, retired=False):
        self.registry = {'groups': {self.group: {'branch': self.branch, 'minecraft': ['1.14', '1.14.4'],
                                                'integrated_commit': self.successor}}}
        self.evidence['groups'][self.group]['monitoring'] = ({'state': 'retired-authoritative'} if retired else
            {'state': 'integrated-transition', 'source_sha': self.successor})
        if retired:
            self.write_json('release/compatibility.json', {'groups': {self.group: {
                'branch': self.branch, 'minecraft': ['1.14', '1.14.4']}}})
            self.write_json('docs/security-advisories.json', {'schema': 1, 'reviewed_on': date.today().isoformat(),
                'records': [], 'inventories': {self.group: {scope: ['pkg:maven/example/library'] for scope in
                     ('gradle', 'runtime/1.14', 'runtime/1.14.4')}}})
            workflow = self.coord / '.github/workflows/dependency-audit.yml'
            workflow.parent.mkdir(parents=True, exist_ok=True)
            workflow.write_text('matrix:\n  branch: [' + self.branch + ']\n', encoding='utf-8')
        self.save_metadata()

    def run_cli(self, repo=None, *args):
        return subprocess.run([sys.executable, str(self.coord / 'scripts/check_candidate_monitoring_ancestry.py'),
                               '--repo', str(repo or self.maintenance), *args],
                              capture_output=True, text=True, timeout=30)

    def assert_failure(self, expected, repo=None, *args):
        result = self.run_cli(repo, *args)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(expected, result.stderr)

    def test_squash_then_deleted_original_store_preserves_all_historical_bounds(self):
        self.transition()
        self.git(self.source, 'update-ref', '-d', 'refs/heads/candidate')
        shutil.rmtree(self.source)
        missing = subprocess.run(['git', '-C', str(self.maintenance), 'cat-file', '-e', self.row['candidate_head']],
                                 capture_output=True)
        self.assertNotEqual(missing.returncode, 0)
        # No origin, candidate branch, object store or source contents remain.
        result = self.run_cli(None, '--fetch-missing', '--full-history')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Ordered monitoring ancestry verified for 1 groups', result.stdout)
        self.transition(retired=True)
        result = self.run_cli(None, '--fetch-missing', '--full-history')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rehashed_proof_cannot_relabel_historical_audited_bounds(self):
        original = copy.deepcopy(self.row)
        self.transition()
        for field in ('audited_before_remediation_head', 'handover_previous_head',
                      'remediation_initial_head', 'review_followup_previous_head'):
            with self.subTest(field=field):
                self.row = copy.deepcopy(original)
                successor = ('remediation_initial_head' if field == 'handover_previous_head' else field)
                earlier = self.git(self.source, 'show', '-s', '--format=%P', self.row[successor])
                self.row[field] = earlier
                changed = check.export_proof(self.group, self.row, self.source)
                # The authentic graph and regenerated digest alone accept
                # this relabeling; the independently fixed authority does not.
                self.assertGreater(check.validate_proof(changed, self.group, self.row), 0)
                self.persist(changed)
                self.save_metadata()
                self.assert_failure('historical monitoring pin changed: ' + field)
        self.write_json(check.HISTORY_PATH, {'groups': {self.group: self.row}})
        self.assert_failure('historical monitoring authority differs')

    def test_explicit_handoff_readiness_requires_committed_current_proof_and_live_git(self):
        self.assert_failure('missing or stale prepared', self.source, '--group', self.group,
                            '--check-handoff-ready')
        self.row['prepared_ancestry_proof'] = {
            'path': self.proof_path, 'sha256': hashlib.sha256(self.proof).hexdigest(),
            'candidate_head': self.row['candidate_head']}
        self.save_metadata()
        self.git(self.coord, 'init', '--quiet')
        self.git(self.coord, 'config', 'user.name', 'Fixture')
        self.git(self.coord, 'config', 'user.email', 'fixture@example.invalid')
        self.git(self.coord, 'add', '.')
        self.git(self.coord, 'commit', '--quiet', '-m', 'retain prepared proof before integration')
        command = ('--group', self.group, '--check-handoff-ready')
        result = self.run_cli(self.source, *command)
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt['coordinator_commit'], self.git(self.coord, 'rev-parse', 'HEAD'))
        self.assertTrue(receipt['historical_proof_prepared'])
        self.assertFalse(receipt['authorizes_merge'])
        self.assertFalse(receipt['authorizes_release'])
        self.assertEqual(receipt['candidate_head'], self.row['candidate_head'])
        self.write_json('docs/candidate-credential-isolation-transition.json', {
            'groups': {self.group: self.row}, 'uncommitted': True})
        self.assert_failure('uncommitted handoff preparation', self.source, *command)
        self.save_metadata()
        self.row['prepared_ancestry_proof']['candidate_head'] = 'f' * 40
        self.save_metadata()
        self.assert_failure('missing or stale prepared', self.source, *command)
        self.row['prepared_ancestry_proof']['candidate_head'] = self.row['candidate_head']
        self.save_metadata()
        self.assert_failure('ancestry unavailable', self.maintenance, *command)
        self.transition()
        self.assert_failure('requires a current active group', self.source, *command)

    def prepare_committed_handoff(self):
        self.row['prepared_ancestry_proof'] = {
            'path': self.proof_path, 'sha256': hashlib.sha256(self.proof).hexdigest(),
            'candidate_head': self.row['candidate_head']}
        self.save_metadata()
        self.git(self.coord, 'init', '--quiet')
        self.git(self.coord, 'config', 'user.name', 'Fixture')
        self.git(self.coord, 'config', 'user.email', 'fixture@example.invalid')
        self.git(self.coord, 'add', '.')
        self.git(self.coord, 'commit', '--quiet', '-m', 'capture exact handoff inputs')
        return self.git(self.coord, 'rev-parse', 'HEAD')

    def fixture_authority_blob(self):
        raw = (self.coord / check.HISTORY_PATH).read_bytes()
        return hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()

    def test_handoff_blob_reader_uses_named_commit_and_bounds_before_materialization(self):
        commit = self.prepare_committed_handoff()
        (self.coord / self.proof_path).write_bytes(b'working copy differs from the selected source')
        actual = check.read_committed_handoff_file(self.coord, commit, self.proof_path)
        self.assertEqual(actual, self.proof)
        with patch.object(check, 'git', wraps=check.git) as invoked, \
                self.assertRaisesRegex(ValueError, 'exceeds its byte bound'):
            check.read_committed_handoff_file(self.coord, commit, self.proof_path, limit=len(actual) - 1)
        self.assertFalse(any(call.args[1:3] == ('cat-file', 'blob') for call in invoked.call_args_list))

    def test_handoff_rejects_a_nonregular_proof_in_the_named_commit(self):
        commit = self.prepare_committed_handoff()
        blob = self.git(self.coord, 'rev-parse', commit + ':' + self.proof_path)
        # Exercise Git's recorded file type without relying on host symlink
        # privileges. The actual working file remains a regular JSON file.
        self.git(self.coord, 'update-index', '--cacheinfo', '120000,' + blob + ',' + self.proof_path)
        self.git(self.coord, 'commit', '--quiet', '-m', 'retain a nonregular proof entry')
        self.assertFalse((self.coord / self.proof_path).is_symlink())
        self.assertEqual((self.coord / self.proof_path).read_bytes(), self.proof)
        self.assert_failure('committed regular file', self.source, '--group', self.group,
                            '--check-handoff-ready')

    def test_handoff_rejects_a_row_not_captured_by_the_named_commit(self):
        self.prepare_committed_handoff()
        changed = copy.deepcopy(self.row)
        changed['uncaptured_preparation'] = True
        with patch.object(check, 'HISTORY_BLOB', self.fixture_authority_blob()), \
                self.assertRaisesRegex(ValueError, 'uncommitted handoff preparation'):
            check.check_handoff_ready(self.group, changed, self.coord)

    def test_handoff_checks_committed_proof_digest_before_current_path_comparison(self):
        self.prepare_committed_handoff()
        (self.coord / self.proof_path).write_bytes(self.proof + b' ')
        self.git(self.coord, 'add', self.proof_path)
        self.git(self.coord, 'commit', '--quiet', '-m', 'retain mismatched prepared proof bytes')
        self.assert_failure('committed ancestry proof digest mismatch', self.source,
                            '--group', self.group, '--check-handoff-ready')

    def test_handoff_revalidates_the_commit_instead_of_an_earlier_worktree_read(self):
        self.prepare_committed_handoff()
        (self.coord / self.proof_path).write_bytes(self.proof + b' ')
        self.git(self.coord, 'add', self.proof_path)
        self.git(self.coord, 'commit', '--quiet', '-m', 'record a different proof byte sequence')
        # An earlier working-copy observation cannot authenticate different
        # committed bytes, even when a later working-copy comparison matches.
        with patch.object(check, 'HISTORY_BLOB', self.fixture_authority_blob()), \
                patch.object(check, 'read_proof', return_value=self.proof), \
                self.assertRaisesRegex(ValueError, 'committed ancestry proof digest mismatch'):
            check.check_handoff_ready(self.group, self.row, self.coord)

    def test_handoff_requires_an_active_lifecycle_in_the_named_commit(self):
        self.prepare_committed_handoff()
        self.registry['groups'][self.group] = {'integrated_commit': self.successor}
        self.save_metadata()
        self.git(self.coord, 'add', 'release/maintenance-targets.json')
        self.git(self.coord, 'commit', '--quiet', '-m', 'record a nonactive maintenance selection')
        with patch.object(check, 'HISTORY_BLOB', self.fixture_authority_blob()), \
                self.assertRaisesRegex(ValueError, 'committed handoff preparation requires a current active group'):
            check.check_handoff_ready(self.group, self.row, self.coord)

    def test_fetch_export_ignores_inherited_git_repository_selectors(self):
        selected, sentinel = self.root / 'selected', self.root / 'sentinel'
        for repo in (selected, sentinel):
            repo.mkdir()
            self.git(repo, 'init', '--bare', '--quiet')
        self.git(selected, 'remote', 'add', 'origin', self.source.as_uri())
        self.git(sentinel, 'remote', 'add', 'origin', 'https://invalid.example/never-fetch')
        before = (sentinel / 'config').read_bytes()
        output = self.root / 'isolated.json'
        overrides = {'GIT_DIR': str(sentinel), 'GIT_WORK_TREE': str(self.root),
                     'GIT_COMMON_DIR': str(sentinel), 'GIT_OBJECT_DIRECTORY': str(sentinel / 'objects'),
                     'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.bare', 'GIT_CONFIG_VALUE_0': 'false'}
        with patch.dict(os.environ, overrides):
            result = self.run_cli(selected, '--fetch', '--full-history', '--group', self.group,
                                  '--export-proof', str(output))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_bytes(), self.proof)
        self.assertEqual((sentinel / 'config').read_bytes(), before)
        self.assertFalse((sentinel / 'FETCH_HEAD').exists())
        self.assertFalse((selected / 'FETCH_HEAD').exists())

    def test_export_checks_byte_budget_before_materializing_all_objects(self):
        with patch.object(check, 'MAX_PROOF_BYTES', len(self.proof) // 2), \
                patch.object(check, 'git', wraps=check.git) as invoked, \
                self.assertRaisesRegex(ValueError, 'exceeds byte limit'):
            check.export_proof(self.group, self.row, self.source)
        materialized = [call for call in invoked.call_args_list if call.args[1:3] == ('cat-file', 'commit')]
        self.assertLess(len(materialized), len(json.loads(self.proof)['commits']))
        with patch.object(check, 'MAX_COMMIT_BYTES', 1), \
                patch.object(check, 'git', wraps=check.git) as invoked, \
                self.assertRaisesRegex(ValueError, 'invalid retained commit size'):
            check.export_proof(self.group, self.row, self.source)
        self.assertFalse(any(call.args[1:3] == ('cat-file', 'commit') for call in invoked.call_args_list))

    def test_proof_export_failure_leaves_no_destination_and_can_retry(self):
        output = self.root / 'retry-proof.json'
        argv = ['check', '--repo', str(self.source), '--group', self.group,
                '--export-proof', str(output)]
        with patch.object(check, 'ROOT', self.coord), patch.object(sys, 'argv', argv), \
                patch.object(verification_io.os, 'fsync', side_effect=OSError('injected storage failure')):
            self.assertEqual(check.main(), 1)
        self.assertFalse(output.exists())
        self.assertEqual(len(list(output.parent.glob('.retry-proof.json.*.tmp'))), 1)
        result = self.run_cli(self.source, *argv[3:])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_bytes(), self.proof)

    def test_committed_proof_reports_digest_and_retained_staging_separately(self):
        output = self.root / 'retained-proof.json'
        argv = ['check', '--repo', str(self.source), '--group', self.group,
                '--export-proof', str(output)]
        stdout, stderr = StringIO(), StringIO()
        with patch.object(check, 'ROOT', self.coord), patch.object(sys, 'argv', argv), \
                patch.object(sys, 'stdout', stdout), patch.object(sys, 'stderr', stderr), \
                patch.object(Path, 'unlink', side_effect=OSError('injected cleanup failure')) as unlink:
            self.assertEqual(check.main(), 0)
        unlink.assert_not_called()
        reference = json.loads(stdout.getvalue())
        self.assertEqual(set(reference), {'group', 'path', 'sha256', 'candidate_head'})
        self.assertEqual(reference['sha256'], hashlib.sha256(output.read_bytes()).hexdigest())
        self.assertEqual(output.read_bytes(), self.proof)
        self.assertGreater(check.validate_proof(output.read_bytes(), self.group, self.row), 0)
        status = json.loads(stderr.getvalue().split('Verification publication status: ', 1)[1])
        self.assertEqual(status['state'], 'committed')
        self.assertIs(status['staging_cleanup_confirmed'], False)
        self.assertTrue(Path(status['staging_path']).samefile(output))
        retry = self.run_cli(self.source, *argv[3:])
        self.assertEqual(retry.returncode, 1)
        self.assertIn('File exists', retry.stderr)
        self.assertEqual(output.read_bytes(), self.proof)

    def test_uncertain_proof_link_preserves_output_without_reporting_success(self):
        output = self.root / 'uncertain-proof.json'
        argv = ['check', '--repo', str(self.source), '--group', self.group,
                '--export-proof', str(output)]
        real_link = verification_io.os.link
        def uncertain_link(source, target):
            real_link(source, target)
            raise OSError('injected uncertain proof link')
        stdout, stderr = StringIO(), StringIO()
        with patch.object(check, 'ROOT', self.coord), patch.object(sys, 'argv', argv), \
                patch.object(sys, 'stdout', stdout), patch.object(sys, 'stderr', stderr), \
                patch.object(verification_io.os, 'link', uncertain_link):
            self.assertEqual(check.main(), 1)
        self.assertEqual(stdout.getvalue(), '')
        self.assertEqual(output.read_bytes(), self.proof)
        self.assertIn('"state": "unknown"', stderr.getvalue())
        self.assertIn('injected uncertain proof link', stderr.getvalue())
        self.assertEqual(len(list(output.parent.glob('.uncertain-proof.json.*.tmp'))), 1)

    def test_active_group_never_uses_a_prepared_proof_instead_of_git(self):
        result = self.run_cli(self.source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_failure('ancestry unavailable')
        bad = copy.deepcopy(self.row)
        bad['final_ancestor_fixture_previous_head'] = self.commit('fork', self.row[check.FIELDS[0]])
        self.row = bad
        self.save_metadata()
        self.assert_failure('not an ancestor', self.source)

    def test_group_and_candidate_head_partitions_cannot_drop_monitoring(self):
        for state in ('candidate', 'integrated-transition'):
            with self.subTest(state=state):
                if state != 'candidate':
                    self.transition()
                self.evidence['groups'][self.group]['candidate_head'] = 'f' * 40
                self.save_metadata()
                self.assert_failure('lifecycle candidate head differs')
                self.evidence['groups'][self.group]['candidate_head'] = self.row['candidate_head']
        self.save_metadata()
        self.write_json('docs/candidate-credential-isolation-transition.json', {'groups': {}})
        self.assert_failure('missing monitoring groups')
        self.write_json('docs/candidate-credential-isolation-transition.json', {'groups': {'other': self.row}})
        self.assert_failure('lifecycle groups differ')

    def test_handoff_authority_rejects_before_any_archive_is_opened(self):
        self.transition()
        self.evidence['groups'][self.group]['monitoring']['source_sha'] = 'e' * 40
        self.save_metadata()
        (self.coord / self.proof_path).unlink()
        self.assert_failure('transition must pin the registered integrated commit')
        self.transition(retired=True)
        self.write_json('docs/security-advisories.json', {'inventories': {}})
        self.assert_failure('authoritative monitoring is not active')

    def test_missing_stale_and_other_successor_references_fail(self):
        self.transition()
        reference = copy.deepcopy(self.row['ancestry_proof'])
        for replacement in (None, dict(reference, integrated_commit='e' * 40),
                            dict(reference, sha256='f' * 64), dict(reference, unexpected=True)):
            with self.subTest(reference=replacement):
                self.row['ancestry_proof'] = replacement
                self.save_metadata()
                self.assert_failure('retained ancestry proof')
        self.row['ancestry_proof'] = reference
        self.save_metadata()
        (self.coord / self.proof_path).unlink()
        self.assert_failure('No such file')

    def test_rehashed_archive_still_requires_actual_git_parents(self):
        self.transition()
        original = json.loads(self.proof)
        variants = []
        missing = copy.deepcopy(original)
        del missing['commits'][self.intermediate]
        variants.append((missing, 'do not prove ancestry'))
        modified = copy.deepcopy(original)
        pin = self.row[check.FIELDS[1]]
        raw = base64.b64decode(modified['commits'][pin])
        modified['commits'][pin] = base64.b64encode(raw.replace(
            self.intermediate.encode('ascii'), self.row[check.FIELDS[0]].encode('ascii'), 1)).decode('ascii')
        variants.append((modified, 'Git commit hash mismatch'))
        for proof, error in variants:
            with self.subTest(error=error):
                self.persist((json.dumps(proof) + '\n').encode('utf-8'))
                self.save_metadata()
                self.assert_failure(error)

    def test_other_group_pin_handover_and_divergent_graphs_fail(self):
        original = json.loads(self.proof)
        variants = [dict(original, group='1.15-1.15.2'),
                    dict(original, handover_previous_head=self.row['remediation_initial_head'])]
        changed = copy.deepcopy(original)
        changed['pins']['candidate_head'] = 'f' * 40
        variants.append(changed)
        for value in variants:
            with self.subTest(value=value['group']), self.assertRaisesRegex(ValueError, 'identity or pins mismatch'):
                check.validate_proof(json.dumps(value).encode('utf-8'), self.group, self.row)
        fork = self.commit('authentic but divergent', self.row[check.FIELDS[0]])
        row = dict(self.row, final_ancestor_fixture_previous_head=fork)
        value = copy.deepcopy(original)
        value['pins']['final_ancestor_fixture_previous_head'] = fork
        raw = subprocess.run(['git', '-C', str(self.source), 'cat-file', 'commit', fork],
                             check=True, capture_output=True).stdout
        value['commits'][fork] = base64.b64encode(raw).decode('ascii')
        with self.assertRaisesRegex(ValueError, 'do not prove ancestry'):
            check.validate_proof(json.dumps(value).encode('utf-8'), self.group, row)
        with self.assertRaisesRegex(ValueError, 'not an ancestor'):
            check.export_proof(self.group, row, self.source)

    def test_duplicate_keys_bad_base64_types_and_limits_fail_closed(self):
        text = self.proof.decode('utf-8')
        duplicate = text.replace('"schema": 1', '"schema": 1, "schema": 1')
        with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
            check.validate_proof(duplicate.encode('utf-8'), self.group, self.row)
        original = json.loads(self.proof)
        key = next(iter(original['commits']))
        encoded = original['commits'][key]
        for replacement in ('!', encoded + '\n', 1, {}, None):
            value = copy.deepcopy(original)
            value['commits'][key] = replacement
            with self.subTest(value=replacement), self.assertRaises(ValueError):
                check.validate_proof(json.dumps(value).encode('utf-8'), self.group, self.row)
        for value in (dict(original, schema=True), dict(original, commits=[]), dict(original, pins=[])):
            with self.assertRaises(ValueError):
                check.validate_proof(json.dumps(value).encode('utf-8'), self.group, self.row)
        with patch.object(check, 'MAX_PROOF_BYTES', len(self.proof) - 1), self.assertRaisesRegex(ValueError, 'size'):
            check.validate_proof(self.proof, self.group, self.row)
        with patch.object(check, 'MAX_COMMIT_BYTES', 1), self.assertRaisesRegex(ValueError, 'commit size'):
            check.validate_proof(self.proof, self.group, self.row)

    def test_path_traversal_absolute_paths_and_symlink_archives_fail(self):
        self.transition()
        reference = copy.deepcopy(self.row['ancestry_proof'])
        for path in ('../elsewhere.json', '/tmp/proof.json', 'docs/candidate-ancestry-proofs/../other.json',
                     'docs//candidate-ancestry-proofs/proof.json', 'docs\\candidate-ancestry-proofs\\proof.json'):
            self.row['ancestry_proof'] = dict(reference, path=path)
            self.save_metadata()
            self.assert_failure('invalid ancestry proof path')
        self.row['ancestry_proof'] = reference
        self.save_metadata()
        destination = self.coord / self.proof_path
        external = self.root / 'outside.json'
        external.write_bytes(self.proof)
        destination.unlink()
        destination.symlink_to(external)
        self.assert_failure('path contains a symlink')

    def test_signatures_and_messages_cannot_invent_parent_edges(self):
        fake = 'a' * 40
        real = 'b' * 40
        raw = ('tree ' + self.tree + '\nparent ' + real + '\ngpgsig example\n parent ' + fake +
               '\n\nparent ' + fake + '\n').encode('ascii')
        sha = hashlib.sha1(b'commit ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
        self.assertEqual(check.commit_parents(sha, raw), [real])

    def test_git_ignores_parent_looking_headers_after_author_or_committer(self):
        alleged = self.row[check.FIELDS[0]]
        author = 'author Fixture <fixture@example.invalid> 0 +0000\n'
        committer = 'committer Fixture <fixture@example.invalid> 0 +0000\n'
        for middle in (author + 'parent ' + alleged + '\n' + committer,
                       author + committer + 'parent ' + alleged + '\n'):
            raw = ('tree ' + self.tree + '\n' + middle + '\nnot a real parent edge\n').encode('ascii')
            sha = self.git(self.source, 'hash-object', '-t', 'commit', '--literally', '-w', '--stdin',
                           input=raw.decode('ascii'))
            with self.subTest(sha=sha):
                self.assertEqual(check.commit_parents(sha, raw), [])
                self.assertEqual(self.git(self.source, 'rev-list', '--parents', sha), sha)
                result = subprocess.run(['git', '-C', str(self.source), 'merge-base', '--is-ancestor', alleged, sha],
                                        capture_output=True)
                self.assertEqual(result.returncode, 1)

    def test_export_requires_complete_real_history_and_never_overwrites_proof(self):
        shallow = self.root / 'shallow'
        shallow.mkdir()
        self.git(shallow, 'init', '--bare', '--quiet')
        self.git(shallow, 'fetch', '--depth=2', self.source.as_uri(), self.row['candidate_head'])
        with self.assertRaisesRegex(ValueError, 'complete history'):
            check.export_proof(self.group, self.row, shallow)
        output = self.root / 'export.json'
        result = self.run_cli(self.source, '--group', self.group, '--export-proof', str(output))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_bytes(), self.proof)
        self.assertEqual(json.loads(result.stdout)['sha256'], hashlib.sha256(self.proof).hexdigest())
        before = output.read_bytes()
        self.assert_failure('File exists', self.source, '--group', self.group, '--export-proof', str(output))
        self.assertEqual(output.read_bytes(), before)
        self.assert_failure('must be provided together', self.source, '--group', self.group)
        self.git(shallow, 'remote', 'add', 'origin', self.source.as_uri())
        fetched = self.root / 'fetched-proof.json'
        result = self.run_cli(shallow, '--fetch', '--full-history', '--group', self.group,
                              '--export-proof', str(fetched))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(fetched.read_bytes(), self.proof)
        self.assertEqual(self.git(shallow, 'rev-parse', '--is-shallow-repository'), 'true')

    def test_distinct_handover_bounds_export_and_validate_by_named_fields(self):
        row = copy.deepcopy(self.row)
        row['handover_previous_head'] = self.commit('handover', row['audited_before_remediation_head'])
        row['remediation_initial_head'] = self.commit('initial', row['handover_previous_head'])
        row['review_followup_previous_head'] = self.commit('review', row['remediation_initial_head'])
        row['candidate_head'] = self.commit('tip', row['review_followup_previous_head'])
        data = check.export_proof(self.group, row, self.source)
        self.assertGreater(check.validate_proof(data, self.group, row), len(check.FIELDS))
        # A valid path may use a merge's second parent. Unrelated side
        # ancestry need not be archived when it supplies no required edge.
        unrelated = self.commit('unrelated merge side')
        row['candidate_head'] = self.git(self.source, 'commit-tree', self.tree,
            '-p', unrelated, '-p', row['review_followup_previous_head'], '-m', 'merge followup')
        data = check.export_proof(self.group, row, self.source)
        self.assertNotIn(unrelated, json.loads(data)['commits'])
        self.assertGreater(check.validate_proof(data, self.group, row), len(check.FIELDS))
        for field in ('remediation_initial_head', 'review_followup_previous_head', 'candidate_head'):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'invalid handover SHA'):
                check.validate_proof(data, self.group, dict(row, handover_previous_head=row[field]))


if __name__ == '__main__':
    unittest.main()
