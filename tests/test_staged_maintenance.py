import hashlib
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from io import StringIO
from contextlib import redirect_stdout
import json


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import verify_staged_maintenance as staged
from check_shared_verifier_sync import ADAPTER, MANIFEST, SHARED


class StagedMaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.stage = {'base': 'a' * 40, 'candidate': 'b' * 40, 'tree': 'c' * 40,
                      'validation_branch': 'codex/product-review', 'validation_run': 733}
        self.group = '26.3'
        self.branch = 'mc/26.3'
        self.targets = {self.group: {'branch': self.branch, 'target': self.group}}
        self.groups = {
            '1.14-1.14.4': {'branch': 'candidate/mc-1.14-1.14.4', 'new_head': 'd' * 40,
                            'namespace': 'intermediary'},
            self.group: {'branch': self.branch, 'new_head': self.stage['base'], 'namespace': 'official'},
        }
        self.live_ref = 'refs/heads/' + self.branch
        self.review_ref = 'refs/heads/' + self.stage['validation_branch']
        self.live = {'refs/heads/main': 'e' * 40, self.live_ref: self.stage['base'],
                     self.review_ref: self.stage['candidate'], 'refs/heads/candidate/mc-1.14-1.14.4': 'd' * 40}
        self.fields = {staged.writer.PRODUCER_PATH: b'workflow', 'scripts/generate_dependency_snapshot.py': b'helper'}
        files = {name: staged.writer.digest(data) for name, data in self.fields.items()}
        self.policy = {'schema': 2, 'workflow_path': staged.writer.PRODUCER_PATH,
                       'workflow_name': staged.writer.PRODUCER_NAME, 'files': files,
                       'exact_sources': [{'ref': self.live_ref, 'tree': self.stage['tree'], 'files': dict(files)}]}
        repo = {'id': staged.writer.REPOSITORY_ID}
        self.run_path = 'actions/runs/733'
        self.run = {'id': 733, 'workflow_id': 42, 'path': staged.CI_PATH, 'event': 'workflow_dispatch',
                    'head_branch': self.stage['validation_branch'], 'head_sha': self.stage['candidate'],
                    'run_attempt': 1, 'status': 'completed', 'conclusion': 'success',
                    'repository': repo, 'head_repository': repo}
        self.jobs = []
        self.add_job('Build (ubuntu-latest)', staged.BUILD_STEPS)
        self.add_job('Build (windows-latest)', staged.BUILD_STEPS)
        self.add_job('Resolve and inspect dependency graph', ('Verify generated dependency snapshot identity',))
        self.responses = {'actions/workflows/ci.yml': {'id': 42, 'path': staged.CI_PATH, 'state': 'active'},
                          self.run_path: self.run}

    def add_job(self, name, step_names):
        self.jobs.append({'id': 100 + len(self.jobs), 'run_id': 733, 'head_sha': self.stage['candidate'],
                          'name': name, 'status': 'completed', 'conclusion': 'success',
                          'steps': [{'name': name, 'conclusion': 'success'} for name in step_names]})

    def api(self, path):
        if path == self.run_path + '/attempts/1/jobs?per_page=100':
            return {'total_count': len(self.jobs), 'jobs': self.jobs}
        return self.responses[path]

    def read(self, source, path):
        if path in self.fields:
            return self.fields[path]
        if path == 'gradle.properties':
            return b'minecraft_version=26.3\n'
        if path == MANIFEST:
            keys = ('intermediary', 'official:26.3')
            pins = {key: hashlib.sha256(key.encode()).hexdigest() for key in keys}
            return f'ADAPTERS = {pins!r}\n'.encode('ascii')
        if path == ADAPTER:
            return b'intermediary' if source == 'd' * 40 else b'official:26.3'
        if path in SHARED:
            return b'old verifier' if source == self.stage['base'] else b'reviewed verifier'
        self.fail('unexpected path read: ' + path)

    def verify(self, refs=None):
        trees = {'b' * 40: self.stage['tree'], 'f' * 40: self.stage['tree'],
                 '8' * 40: '9' * 40, '9' * 40: '9' * 40}
        relationships = {self.stage['base']: trees.keys(), 'b' * 40: {'8' * 40}}
        return staged.verify_transition({self.group: self.stage}, self.groups, self.targets, self.policy,
                                        refs or (lambda names: {name: self.live[name] for name in names}),
                                        lambda source: trees.get(source, '0' * 40),
                                        lambda base, head: head in relationships.get(base, ()),
                                        self.read, self.api, successors=getattr(self, 'successors', None))

    def test_staged_comparison_passes_before_live_alignment(self):
        report = self.verify()
        self.assertEqual(report['staged_shared_verifiers']['groups'], 2)
        self.assertIn('shared file differs', report['strict_live_shared_verifiers']['failure'])
        self.assertFalse(report['live_shared_verified'])
        self.assertFalse(report['security_acceptance'])
        self.assertFalse(report['authorizes_merge'])
        self.assertFalse(report['authorizes_release'])

    def test_matching_integrated_tree_allows_live_comparison_without_granting_authority(self):
        self.live[self.live_ref] = 'f' * 40
        report = self.verify()
        self.assertTrue(report['maintenance'][self.group]['review_tree_on_live_branch'])
        self.assertTrue(report['live_shared_verified'])
        self.assertFalse(report['authorizes_release'])

    def test_different_live_tree_is_refused(self):
        self.live[self.live_ref] = '9' * 40
        with self.assertRaisesRegex(ValueError, 'moved outside the reviewed transition'):
            self.verify()

    def test_changed_ref_during_validation_is_refused(self):
        def refs(names):
            observed = {name: self.live[name] for name in names}
            self.live['refs/heads/main'] = '9' * 40
            return observed

        with self.assertRaisesRegex(ValueError, 'refs moved during'):
            self.verify(refs)

    def test_different_control_bytes_are_refused(self):
        self.fields['scripts/generate_dependency_snapshot.py'] = b'different helper'
        with self.assertRaisesRegex(ValueError, 'producer policy entry is missing'):
            self.verify()

    def test_dispatch_run_must_match_source_attempt_and_repository(self):
        for field, value in (('head_branch', 'codex/other'), ('head_sha', '8' * 40), ('event', 'push'),
                             ('run_attempt', 2), ('status', 'in_progress'), ('head_repository', {'id': 0})):
            with self.subTest(field=field):
                original = self.run[field]
                self.run[field] = value
                with self.assertRaisesRegex(ValueError, 'ordinary CI'):
                    self.verify()
                self.run[field] = original

    def test_workflow_run_paths_accept_only_exact_repository_and_ref(self):
        branch = self.stage['validation_branch']
        for prefix in ('', staged.writer.REPOSITORY + '/'):
            for suffix in ('', '@' + branch, '@refs/heads/' + branch):
                with self.subTest(prefix=prefix, suffix=suffix):
                    self.run['path'] = prefix + staged.CI_PATH + suffix
                    self.verify()
        for path in (staged.CI_PATH + '@codex/different',
                     'other/repo/' + staged.CI_PATH, staged.CI_PATH + '@refs/tags/' + branch):
            with self.subTest(path=path):
                self.run['path'] = path
                with self.assertRaisesRegex(ValueError, 'ordinary CI'):
                    self.verify()

    def test_preflight_preserves_report_when_default_object_is_unavailable(self):
        def read(source, path):
            raise ValueError('required Git object is unavailable')
        report = {'default_head': 'e' * 40, 'live_shared_verified': False, 'authorizes_merge': False}
        registry = {'docs/maintenance-staged-sources.json': {'schema': 1, 'groups': {}},
                    'docs/version-consistency-1.0.0/current-heads.json': {'groups': {}},
                    'release/maintenance-targets.json': {'groups': {}},
                    'docs/legacy-candidate-evidence.json': {'groups': {}}, staged.POLICY: {}}
        for strict in (False, True):
            out = StringIO()
            argv = ['verify', '--objects', 'products.git'] + (['--require-live'] if strict else [])
            with patch.object(sys, 'argv', argv), patch.object(staged.writer, 'read_json',
                    side_effect=lambda path: registry[path.relative_to(staged.ROOT).as_posix()]), \
                    patch.object(staged, 'git_access', return_value=(None, None, None, read)) as access, \
                    patch.object(staged, 'verify_transition', return_value=dict(report)), redirect_stdout(out):
                self.assertEqual(staged.main(), int(strict))
            access.assert_called_once_with([Path('products.git'), staged.ROOT])
            result = json.loads(out.getvalue())
            self.assertFalse(result['admission_controls_deployed'])
            self.assertFalse(result['authorizes_merge'])

    def test_required_windows_work_cannot_be_missing_failed_or_skipped(self):
        windows = self.jobs[1]
        for conclusion in ('failure', 'skipped'):
            with self.subTest(conclusion=conclusion):
                windows['conclusion'] = conclusion
                with self.assertRaisesRegex(ValueError, r'Build \(windows-latest\) did not pass'):
                    self.verify()
        windows['conclusion'] = 'success'
        windows['steps'].pop()
        with self.assertRaisesRegex(ValueError, 'lacks Verify exact build source and committed receipt'):
            self.verify()
        self.jobs.remove(windows)
        with self.assertRaisesRegex(ValueError, 'missing or duplicate Build'):
            self.verify()

    def test_pr_run_retains_preview_binding_after_live_promotion(self):
        preview = '7' * 40
        self.stage.update(validation_pr=244, preview=preview)
        repo = {'id': staged.writer.REPOSITORY_ID}
        self.run.update(event='pull_request', pull_requests=[{
            'number': 244,
            'base': {'sha': self.stage['base'], 'ref': self.branch, 'repo': repo},
            'head': {'sha': self.stage['candidate'], 'ref': self.stage['validation_branch'], 'repo': repo},
        }])
        commit = {'sha': preview, 'tree': {'sha': self.stage['tree']},
                  'parents': [{'sha': self.stage['base']}, {'sha': self.stage['candidate']}]}
        self.responses['git/commits/' + preview] = commit
        self.add_job('Merge integration (ubuntu-latest)', staged.MERGE_STEPS)
        self.add_job('Merge integration (windows-latest)', staged.MERGE_STEPS)
        self.live[self.live_ref] = 'f' * 40
        self.assertEqual(self.verify()['maintenance'][self.group]['ordinary_ci']['event'], 'pull_request')
        commit['parents'].reverse()
        with self.assertRaisesRegex(ValueError, 'original validation PR preview differs'):
            self.verify()

    def test_cleanup_successor_needs_its_own_ordinary_evidence_and_producer_tree(self):
        followup = dict(self.stage, candidate='8' * 40, tree='9' * 40,
                        validation_branch='codex/cleanup-review', validation_run=734)
        self.successors = {self.group: followup}
        self.live['refs/heads/codex/cleanup-review'] = followup['candidate']
        self.live[self.live_ref] = followup['tree']
        successor_run = dict(self.run, id=734, head_sha=followup['candidate'],
                             head_branch=followup['validation_branch'])
        self.responses['actions/runs/734'] = successor_run
        jobs = [dict(deepcopy(job), id=job['id'] + 10, run_id=734, head_sha=followup['candidate'])
                for job in self.jobs]
        self.responses['actions/runs/734/attempts/1/jobs?per_page=100'] = {'total_count': len(jobs), 'jobs': jobs}
        with self.assertRaisesRegex(ValueError, 'producer policy entry is missing'):
            self.verify()
        self.policy['exact_sources'].append(dict(self.policy['exact_sources'][0], tree=followup['tree']))
        report = self.verify()
        observed = report['maintenance'][self.group]
        self.assertEqual(observed['ordinary_ci']['run_id'], 733)
        self.assertEqual(observed['successor']['ordinary_ci']['run_id'], 734)
        self.assertTrue(observed['review_tree_on_live_branch'])
        self.assertEqual(report['projection_sources'][self.group], self.stage['candidate'])
        successor_run['head_sha'] = self.stage['candidate']
        with self.assertRaisesRegex(ValueError, 'exact ordinary CI has not passed'):
            self.verify()


if __name__ == '__main__':
    unittest.main()
