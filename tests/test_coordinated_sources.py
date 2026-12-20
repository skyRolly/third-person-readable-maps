from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from check_shared_verifier_sync import ADAPTER, MANIFEST, SHARED
import verify_coordinated_sources as verify


class CoordinatedSourceTests(unittest.TestCase):
    def setUp(self):
        self.legacy, self.modern = '1.14', '26.3'
        self.old_legacy, self.new_legacy = 'a' * 40, 'b' * 40
        self.old_modern, self.new_modern = 'd' * 40, 'c' * 40
        self.groups = {
            self.legacy: {'branch': 'candidate/mc-1.14', 'target': 'mc/1.14',
                          'new_head': self.old_legacy, 'namespace': 'intermediary'},
            self.modern: {'branch': 'mc/26.3', 'target': 'mc/26.3',
                          'new_head': self.old_modern, 'namespace': 'official'},
        }
        self.legacy_registry = {self.legacy: {'versions': ['1.14']}}
        self.targets = {self.modern: {'branch': 'mc/26.3', 'target': '26.3', 'minecraft': ['26.3']}}
        self.plan = {'schema': 1, 'observed_at': datetime.now(timezone.utc).isoformat(),
                     'security_acceptance': False, 'authorizes_merge': False, 'authorizes_release': False,
                     'groups': {
                         self.legacy: {'candidate': self.new_legacy, 'tree': '1' * 40, 'versions': ['1.14'],
                                       'target_ref': 'refs/heads/mc/1.14', 'target_commit': '4' * 40,
                                       'live_ref': 'refs/heads/candidate/mc-1.14', 'live_commit': self.old_legacy,
                                       'product_pr': 23, 'pr_head': self.old_legacy, 'pr_branch': 'candidate/mc-1.14',
                                       'validation': {'branch': 'codex/legacy-review', 'run': 101}},
                         self.modern: {'candidate': self.new_modern, 'tree': '2' * 40, 'versions': ['26.3'],
                                       'target_ref': 'refs/heads/mc/26.3', 'target_commit': self.old_modern,
                                       'live_ref': 'refs/heads/mc/26.3', 'live_commit': self.old_modern,
                                       'product_pr': 124, 'pr_head': 'e' * 40, 'pr_branch': 'codex/official-review',
                                       'validation': {'branch': 'codex/modern-review', 'run': 102}},
                     }}
        self.refs = {'refs/heads/main': '3' * 40, 'refs/heads/mc/1.14': '4' * 40,
                     'refs/heads/candidate/mc-1.14': self.old_legacy, 'refs/heads/mc/26.3': self.old_modern,
                     'refs/heads/codex/official-review': 'e' * 40,
                     'refs/heads/codex/legacy-review': self.new_legacy,
                     'refs/heads/codex/modern-review': self.new_modern}
        self.controls = {verify.writer.PRODUCER_PATH: b'producer',
                         'scripts/generate_dependency_snapshot.py': b'generator'}
        files = {name: verify.writer.digest(data) for name, data in self.controls.items()}
        self.policy = {'schema': 2, 'workflow_path': verify.writer.PRODUCER_PATH,
                       'workflow_name': verify.writer.PRODUCER_NAME, 'files': files,
                       'exact_sources': [{'ref': 'refs/heads/mc/26.3', 'tree': '2' * 40, 'files': files}]}
        self.target_hash = hashlib.sha256(b'example').hexdigest()
        self.adapter_hashes = {key: hashlib.sha256(key.encode()).hexdigest()
                               for key in ('intermediary', 'official:26.3')}
        self.manifest = f'CANONICAL = {{"scripts/example.py": "{self.target_hash}"}}\nADAPTERS = {self.adapter_hashes!r}\n'.encode()
        self.pull_requests = {23: (self.old_legacy, 'candidate/mc-1.14', 'mc/1.14'),
                              124: ('e' * 40, 'codex/official-review', 'mc/26.3')}
        self.final_mode = False
        self.merge = '5' * 40

    def read(self, source, path):
        if path in self.controls:
            return self.controls[path]
        if path == 'src/main/resources/fabric.mod.json':
            return json.dumps({'depends': {'minecraft': '1.14' if source == self.new_legacy else '26.3'}}).encode()
        if path == 'gradle.properties':
            return b'minecraft_version=26.3\n'
        if path == MANIFEST:
            return self.manifest
        if path == 'scripts/example.py':
            return b'example'
        if path == ADAPTER:
            return b'intermediary' if source in (self.old_legacy, self.new_legacy) else b'official:26.3'
        if path in SHARED:
            return b'old' if source == self.old_modern else b'shared'
        self.fail('unexpected source read: ' + path)

    def api(self, path):
        if path == 'actions/workflows/ci.yml':
            return {'id': 42, 'path': verify.CI_PATH, 'state': 'active'}
        if path.startswith('pulls/'):
            number = int(path.partition('/')[2])
            sha, branch, target = self.pull_requests[number]
            integrated = self.final_mode and number == 124
            return {'state': 'closed' if integrated else 'open', 'merged': integrated,
                    'merge_commit_sha': self.merge if integrated else None,
                    'merged_by': {'login': 'skyRolly'} if integrated else None,
                    'head': {'sha': sha, 'ref': branch, 'repo': {'id': verify.writer.REPOSITORY_ID}},
                    'base': {'ref': target}}
        self.fail('unexpected API lookup: ' + path)

    def run_verification(self, ref_reader=None, tree_reader=None, *, final_live=False):
        def get_refs(names):
            return {name: self.refs[name] for name in names}

        def get_tree(source):
            return {self.new_legacy: '1' * 40, self.new_modern: '2' * 40, self.merge: '2' * 40}[source]

        def is_ancestor(before, after):
            return (before, after) in ((self.old_legacy, self.new_legacy),
                                       (self.old_modern, self.new_modern), (self.old_modern, self.merge))

        with patch.object(verify, 'verify_validation', side_effect=lambda row, branch, api, workflow: {
                'run_id': row['validation_run'], 'source': row['candidate']}):
            return verify.verify_coordinated(self.plan, self.groups, self.legacy_registry, self.targets, self.policy,
                                             ref_reader or get_refs, tree_reader or get_tree, is_ancestor,
                                             self.read, self.api, final_live=final_live)

    def test_validated_projection_is_separate_from_live_and_release_authority(self):
        result = self.run_verification()
        self.assertEqual(result['declared_versions'], 2)
        self.assertEqual(result['staged_shared_verifiers']['groups'], 2)
        self.assertIn('shared file differs', result['strict_live_shared_verifiers']['failure'])
        self.assertFalse(result['live_shared_verified'])
        self.assertFalse(result['security_acceptance'])
        self.assertFalse(result['authorizes_merge'])
        self.assertFalse(result['authorizes_release'])

    def test_deployment_report_requires_every_transitive_admission_input(self):
        paths = set(verify.ADMISSION_FILES)
        self.assertTrue({'scripts/verify_staged_maintenance.py',
                         'scripts/check_shared_verifier_sync.py',
                         'scripts/verification_io.py',
                         'docs/version-consistency-1.0.0/current-heads.json',
                         'docs/legacy-candidate-evidence.json',
                         'release/maintenance-targets.json'} <= paths)
        files = {path: path.encode('ascii') for path in paths}
        read = lambda source, path: files[path]
        self.assertTrue(verify.admission_controls_deployed('f' * 40, read, files.__getitem__))
        for path in paths:
            with self.subTest(path=path):
                self.assertFalse(verify.admission_controls_deployed(
                    'f' * 40, read, lambda name: b'changed' if name == path else files[name]))
        with patch.dict(files, {}, clear=True):
            self.assertFalse(verify.admission_controls_deployed(
                'f' * 40, lambda source, path: (_ for _ in ()).throw(ValueError('missing')), files.__getitem__))

    def test_final_live_refuses_an_unintegrated_fixture(self):
        with self.assertRaisesRegex(ValueError, 'live candidate has not advanced'):
            self.run_verification(final_live=True)

    def make_final_state(self):
        self.final_mode = True
        self.refs['refs/heads/candidate/mc-1.14'] = self.new_legacy
        self.refs['refs/heads/mc/26.3'] = self.merge
        self.pull_requests[23] = (self.new_legacy, 'candidate/mc-1.14', 'mc/1.14')
        self.pull_requests[124] = (self.new_modern, 'codex/official-review', 'mc/26.3')

    def test_final_live_checks_merged_tree_refs_and_individual_ci(self):
        self.make_final_state()
        result = self.run_verification(final_live=True)
        self.assertTrue(result['live_shared_verified'])
        self.assertEqual(result['groups'][self.modern]['observed_live_commit'], self.merge)
        self.assertEqual(result['groups'][self.modern]['observed_merge_commit'], self.merge)
        self.assertEqual(result['groups'][self.modern]['observed_pr_head'], self.new_modern)
        self.assertTrue(result['groups'][self.modern]['observed_pr_merged'])
        self.assertEqual(result['groups'][self.modern]['observed_merged_by'], 'skyRolly')
        self.assertFalse(result['security_acceptance'])
        self.assertFalse(result['authorizes_merge'])
        self.assertFalse(result['authorizes_release'])
        self.refs['refs/heads/candidate/mc-1.14'] = 'f' * 40
        with self.assertRaisesRegex(ValueError, 'live candidate has not advanced'):
            self.run_verification(final_live=True)
        self.refs['refs/heads/candidate/mc-1.14'] = self.new_legacy
        with self.assertRaisesRegex(ValueError, 'integrated maintenance source or ancestry differs'):
            self.run_verification(final_live=True, tree_reader=lambda source: {
                self.new_legacy: '1' * 40, self.new_modern: '2' * 40, self.merge: '9' * 40}[source])
        original_api = self.api
        def wrong_merge(path):
            result = original_api(path)
            if path == 'pulls/124':
                result['merge_commit_sha'] = '6' * 40
            return result
        with patch.object(self, 'api', side_effect=wrong_merge):
            with self.assertRaisesRegex(ValueError, 'maintenance PR has not integrated'):
                self.run_verification(final_live=True)
        def wrong_owner(path):
            result = original_api(path)
            if path == 'pulls/124':
                result['merged_by'] = {'login': 'different-actor'}
            return result
        with patch.object(self, 'api', side_effect=wrong_owner):
            with self.assertRaisesRegex(ValueError, 'maintenance PR has not integrated'):
                self.run_verification(final_live=True)

    def test_final_live_never_accepts_an_unmerged_maintenance_pr(self):
        self.make_final_state()
        self.final_mode = False
        with self.assertRaisesRegex(ValueError, 'maintenance PR has not integrated'):
            self.run_verification(final_live=True)

    def test_changed_live_or_validation_ref_fails_closed(self):
        for name in ('refs/heads/mc/1.14', 'refs/heads/candidate/mc-1.14', 'refs/heads/codex/modern-review'):
            with self.subTest(ref=name):
                old = self.refs[name]
                self.refs[name] = 'f' * 40
                with self.assertRaisesRegex(ValueError, 'live or staged ref changed'):
                    self.run_verification()
                self.refs[name] = old

    def test_refs_moving_during_validation_are_rejected(self):
        calls = []
        def refs(names):
            calls.append(1)
            result = {name: self.refs[name] for name in names}
            if len(calls) > 1:
                result['refs/heads/main'] = 'f' * 40
            return result
        with self.assertRaisesRegex(ValueError, 'refs moved during'):
            self.run_verification(ref_reader=refs)

    def test_failed_ref_lookup_retries_once_without_accepting_an_old_result(self):
        calls = []
        def refs(names):
            calls.append(1)
            if len(calls) == 1:
                raise subprocess.CalledProcessError(128, ['git'])
            return {name: self.refs[name] for name in names}
        with patch.object(verify.time, 'sleep') as sleep:
            self.assertFalse(self.run_verification(ref_reader=refs)['live_shared_verified'])
        self.assertEqual(len(calls), 3)
        sleep.assert_called_once_with(1)

    def test_tree_version_and_policy_are_independently_required(self):
        with self.assertRaisesRegex(ValueError, 'source tree or ancestry differs'):
            self.run_verification(tree_reader=lambda source: '9' * 40)
        self.plan['groups'][self.modern]['versions'] = ['26.2']
        with self.assertRaisesRegex(ValueError, 'versions differ'):
            self.run_verification()
        self.plan['groups'][self.modern]['versions'] = ['26.3']
        self.policy['exact_sources'][0]['tree'] = '9' * 40
        with self.assertRaisesRegex(ValueError, 'producer policy entry is missing'):
            self.run_verification()

    def test_product_pr_identity_is_bound(self):
        self.pull_requests[124] = ('f' * 40, 'codex/official-review', 'mc/26.3')
        with self.assertRaisesRegex(ValueError, 'original product PR source differs'):
            self.run_verification()

    def test_product_pr_metadata_is_rechecked_after_projection(self):
        original = self.api
        calls = []
        def moving(path):
            result = original(path)
            if path == 'pulls/23':
                calls.append(1)
                if len(calls) == 2:
                    result['base']['ref'] = 'mc/unreviewed'
            return result
        with patch.object(self, 'api', side_effect=moving):
            with self.assertRaisesRegex(ValueError, 'product PR changed during'):
                self.run_verification()

    def test_manifest_checks_duplicate_entries_and_file_bytes(self):
        original = self.manifest
        self.manifest = (f'CANONICAL = {{"scripts/example.py": "{self.target_hash}", '
                         f'"scripts/example.py": "{self.target_hash}"}}\n').encode()
        with self.assertRaisesRegex(ValueError, 'duplicate canonical verifier entry'):
            self.run_verification()
        self.manifest = original.replace(self.target_hash.encode(), b'0' * 64)
        with self.assertRaisesRegex(ValueError, 'canonical verifier differs'):
            self.run_verification()

    def test_canonical_inventory_cannot_drop_a_previously_reviewed_file(self):
        with self.assertRaisesRegex(ValueError, 'inventory removed a required file'):
            verify.verify_manifest(self.new_modern, self.read, {'scripts/example.py', 'scripts/required.py'})

    def test_ci_failure_propagates(self):
        with patch.object(verify, 'verify_validation', side_effect=ValueError('CI did not pass')):
            with self.assertRaisesRegex(ValueError, 'CI did not pass'):
                verify.verify_coordinated(self.plan, self.groups, self.legacy_registry, self.targets, self.policy,
                                          lambda names: {name: self.refs[name] for name in names},
                                          lambda source: {self.new_legacy: '1' * 40, self.new_modern: '2' * 40}[source],
                                          lambda before, after: True, self.read, self.api)

    def test_public_fetch_is_exact_bounded_and_drops_synthetic_credentials(self):
        main = '3' * 40
        with patch.dict(os.environ, {'GH_TOKEN': 'synthetic-fixed-value', 'GITHUB_TOKEN': 'synthetic-fixed-value'}), \
             patch.object(verify.subprocess, 'check_output', return_value=(main + '\trefs/heads/main\n').encode()) as lookup, \
             patch.object(verify.subprocess, 'run') as git:
            verify.fetch_public_objects(self.plan, Path('/temporary/objects.git'))
        self.assertEqual(lookup.call_count, 1)
        self.assertEqual(git.call_count, 4)
        for call in [lookup.call_args, *git.call_args_list]:
            self.assertNotIn('GH_TOKEN', call.kwargs['env'])
            self.assertNotIn('GITHUB_TOKEN', call.kwargs['env'])
            self.assertEqual(call.kwargs['env']['GIT_ALLOW_PROTOCOL'], 'https')
        fetch = git.call_args_list[1].args[0]
        self.assertIn('--depth=16', fetch)
        self.assertIn('--filter=blob:limit=600000', fetch)
        self.assertIn(verify.writer.WEB[:-1] + '.git', fetch)
        self.assertIn(self.new_legacy, fetch)
        self.assertIn(self.new_modern, fetch)
        default_fetch = git.call_args_list[3].args[0]
        self.assertIn('--depth=1', default_fetch)
        self.assertIn(main, default_fetch)
        sources = fetch[fetch.index(verify.writer.WEB[:-1] + '.git') + 1:]
        self.assertEqual(len(sources), len(set(sources)))

    def test_public_fetch_rejects_invalid_sources_before_contacting_git(self):
        self.plan['groups'][self.legacy]['candidate'] = '--upload-pack=malicious'
        with patch.object(verify.subprocess, 'check_output') as lookup, \
             patch.object(verify.subprocess, 'run') as git:
            with self.assertRaisesRegex(ValueError, 'invalid coordinated fetch commit'):
                verify.fetch_public_objects(self.plan, Path('/temporary/objects.git'))
        lookup.assert_not_called()
        git.assert_not_called()

    def test_final_live_fetch_requires_the_exact_public_candidate_first(self):
        main = '3' * 40
        live = ((self.new_legacy + '\trefs/heads/candidate/mc-1.14\n') +
                (self.merge + '\trefs/heads/mc/26.3\n')).encode()
        with patch.object(verify.subprocess, 'check_output', side_effect=[
                (main + '\trefs/heads/main\n').encode(), live]), \
             patch.object(verify.subprocess, 'run') as git:
            verify.fetch_public_objects(self.plan, Path('/temporary/objects.git'), final_live=True)
        fetch = git.call_args_list[1].args[0]
        self.assertIn(self.new_legacy, fetch)
        self.assertIn(self.new_modern, fetch)
        self.assertIn(self.merge, fetch)
        wrong = live.replace(self.new_legacy.encode(), self.old_legacy.encode())
        with patch.object(verify.subprocess, 'check_output', side_effect=[
                (main + '\trefs/heads/main\n').encode(), wrong]), \
             patch.object(verify.subprocess, 'run') as git:
            with self.assertRaisesRegex(ValueError, 'candidate has not advanced'):
                verify.fetch_public_objects(self.plan, Path('/temporary/objects.git'), final_live=True)
        git.assert_not_called()


if __name__ == '__main__':
    unittest.main()
