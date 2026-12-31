import copy
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import authorize_release as auth
from release import Invalid, read_json


class SelectedScopeTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        groups = read_json(root / 'release/maintenance-targets.json')['groups']
        self.versions = {g: spec['minecraft'] for g, spec in groups.items()}
        self.assertEqual((len(groups), sum(map(len, self.versions.values()))), (13, 48))
        self.cfg = {'groups': groups}
        self.plan = {'groups': {}}
        self.heads = {}
        self.selected = {}
        for i, (name, spec) in enumerate(groups.items(), 1):
            sha = f'{i:040x}'
            self.plan['groups'][name] = {'source_branch': spec['branch'], 'commit': sha,
                                         'runtime_evidence': {v: {'report': 'fixture'} for v in spec['minecraft']}}
            self.heads[name] = {'branch': spec['branch'], 'new_head': sha}
            self.selected[name] = {'source_commit': sha, 'runtime': {'state': 'fresh'},
                                   'build': {'state': 'observed', 'artifact_sha256': f'{i:064x}'}}

    def check(self):
        current = (self.heads, self.versions, {'groups': self.selected}, [])

        def fixture_report(entry, group, minecraft):
            self.assertIn(minecraft, self.versions[group])
            return {'artifact_sha256': self.selected[group]['build']['artifact_sha256']}

        with patch.object(auth, 'current_selection', return_value=current), \
             patch.object(auth, 'evidence_record', side_effect=fixture_report) as reports:
            auth.check_current_evidence(self.cfg, self.plan)
        return [(c.args[1], c.args[2]) for c in reports.call_args_list]

    def test_full_plan_checks_every_version_once(self):
        self.assertCountEqual(self.check(), [(g, v) for g, versions in self.versions.items() for v in versions])

    def test_consistent_plan_and_config_subset_cannot_omit_selected_products(self):
        for group in self.heads:
            with self.subTest(group=group), patch.dict(self.plan['groups']), patch.dict(self.cfg['groups']):
                del self.plan['groups'][group]
                del self.cfg['groups'][group]
                with self.assertRaisesRegex(Invalid, 'every selected group'):
                    self.check()

    def test_same_jar_history_does_not_prove_a_fresh_installed_client(self):
        self.selected['1.21.11']['runtime']['state'] = 'historical-same-artifact'
        with self.assertRaisesRegex(Invalid, 'fresh runtime'):
            self.check()

    def test_all_unobserved_groups_keep_static_evidence_and_exact_jar_checks(self):
        for group, row in self.selected.items():
            row.update(runtime={'state': 'not-observed'}, static={'state': 'observed'})
            self.plan['groups'][group].update(runtime_evidence={}, artifact_sha256=row['build']['artifact_sha256'])
        current = (self.heads, self.versions, {'groups': self.selected}, [])
        with patch.object(auth, 'current_selection', return_value=current):
            auth.check_current_evidence(self.cfg, self.plan)
            for group, row in self.selected.items():
                with self.subTest(group=group):
                    for target, change in ((row['static'], {'state': 'pending'}),
                                           (row['runtime'], {'state': 'pending'}),
                                           (row['build'], {'state': 'pending'}),
                                           (self.plan['groups'][group], {'artifact_sha256': 'f' * 64})):
                        with patch.dict(target, change), self.assertRaises(Invalid):
                            auth.check_current_evidence(self.cfg, self.plan)
            for blocker in ('unresolved dependency advisory matches', 'Gradle tool advisory review',
                            'candidate rehearsal'):
                current[-1][:] = [blocker]
                with self.assertRaisesRegex(Invalid, blocker):
                    auth.check_current_evidence(self.cfg, self.plan)


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.commit = 'a' * 40
        self.head = 'b' * 40
        self.branch = 'mc/1.21.11'
        self.required = {name: auth.ACTIONS_APP for name in auth.BUILD_CHECKS}
        self.run = {'id': 10, 'created_at': '2026-11-04T00:00:00Z', 'workflow_id': 12,
                    'path': '.github/workflows/ci.yml', 'head_sha': self.commit, 'head_branch': self.branch,
                    'event': 'push', 'run_attempt': 1, 'status': 'completed', 'conclusion': 'success'}
        self.runs = [self.run]
        self.attempt_detail = None
        self.jobs = [{'id': i, 'run_id': 10, 'run_attempt': 1, 'head_sha': self.commit, 'name': n,
                      'status': 'completed', 'conclusion': 'success'}
                     for i, n in enumerate(sorted(self.required), 101)]
        self.checks = [{'id': j['id'], 'name': j['name'], 'app': {'id': auth.ACTIONS_APP},
                        'head_sha': self.commit, 'started_at': '2026-11-04T00:00:01Z',
                        'status': 'completed', 'conclusion': 'success'} for j in self.jobs]
        self.pr = {'number': 1, 'merged_at': '2026-11-04T00:00:00Z', 'merge_commit_sha': self.commit,
                   'base': {'ref': self.branch, 'repo': {'full_name': 'owner/repo'}},
                   'head': {'sha': self.head}, 'user': {'login': 'author'}, 'state': 'closed', 'merged': True,
                   'merged_by': {'login': 'owner'}}
        self.summaries = None
        self.branch_details = {'protected': False, 'commit': {'sha': self.commit}}
        self.effective_rules = []
        self.rulesets = []
        self.mock = patch.object(auth, 'api', side_effect=self.api)
        self.mock.start()

    def tearDown(self):
        self.mock.stop()

    def api(self, path, **kwargs):
        branch_path = '/branches/' + quote(self.branch, safe='')
        if branch_path in path and '/rules/' not in path:
            return self.branch_details
        if '/rules/branches/' in path:
            return self.effective_rules
        if '/rulesets?' in path:
            return self.rulesets
        if '/commits/' in path and '/pulls' in path:
            if self.summaries is not None:
                return self.summaries
            return [{key: value for key, value in self.pr.items() if key not in ('merged_by', 'merged')}]
        if path == 'repos/owner/repo/pulls/1':
            return self.pr
        if '/actions/workflows/security-continuity.yml/runs?' in path:
            self.assertIn('branch=main', path)
            self.assertIn('event=push', path)
            self.assertIn('head_sha=' + self.commit, path)
            return {'workflow_runs': self.runs}
        if path.endswith('/actions/workflows/security-continuity.yml'):
            return {'id': 13, 'path': '.github/workflows/security-continuity.yml', 'state': 'active'}
        if '/actions/workflows/ci.yml/runs?' in path:
            return {'workflow_runs': self.runs}
        if path.endswith('/actions/workflows/ci.yml'):
            return {'id': 12, 'path': '.github/workflows/ci.yml', 'state': 'active'}
        if path in ('repos/owner/repo/actions/runs/10/attempts/1', 'repos/owner/repo/actions/runs/10/attempts/2'):
            return self.runs[-1] if self.attempt_detail is None else self.attempt_detail
        if '/jobs?' in path:
            return {'jobs': self.jobs}
        if '/check-runs?' in path:
            return {'check_runs': self.checks}
        raise AssertionError(path)

    def authorize(self):
        auth.integrated_branch('owner/repo', 'owner', self.branch, self.commit)

    def test_valid_owner_integrated_unprotected_branch_without_pr_approval(self):
        self.authorize()

    def test_detail_must_identify_the_same_merged_pull_request(self):
        original = copy.deepcopy(self.pr)
        self.summaries = [original]
        self.authorize()
        for key, value in (
                ('number', 2), ('number', True), ('merged', False), ('state', 'open'),
                ('merged_at', '2026-11-05T00:00:00Z'), ('merge_commit_sha', 'd' * 40),
                ('head', {'sha': 'd' * 40}), ('base', dict(original['base'], ref='main')),
                ('base', dict(original['base'], repo={'full_name': 'other/repo'})),
                ('merged_by', None), ('merged_by', {'login': 'author'})):
            self.pr = dict(original, **{key: value})
            with self.subTest(key=key, value=value), self.assertRaises(Invalid):
                self.authorize()

    def test_ambiguous_missing_or_conflicting_summary_cannot_authorize(self):
        summary = copy.deepcopy(self.pr)
        for entries in ([summary, summary], [dict(summary, number=None)], [dict(summary, number=True)],
                        [dict(summary, number=0)], [dict(summary, head={'sha': None})],
                        [dict(summary, base=dict(summary['base'], repo={'full_name': 'other/repo'}))],
                        [dict(summary, merged_by={'login': 'someone-else'})]):
            self.summaries = entries
            with self.subTest(entries=entries), self.assertRaises(Invalid):
                self.authorize()

    def test_owner_merge_actor_is_required_without_self_approval(self):
        self.pr['merged_by'] = {'login': 'another-maintainer'}
        with self.assertRaisesRegex(Invalid, 'performed by repository owner'):
            self.authorize()

    def test_unprotected_exact_tip_and_empty_rules_are_required(self):
        self.branch_details['protected'] = True
        with self.assertRaisesRegex(Invalid, 'must be unprotected'):
            self.authorize()
        self.branch_details['protected'] = False
        self.effective_rules = [{'type': 'pull_request'}]
        with self.assertRaisesRegex(Invalid, 'effective branch rules'):
            self.authorize()
        self.effective_rules = []
        self.rulesets = [{'id': 7}]
        with self.assertRaisesRegex(Invalid, 'rulesets are present'):
            self.authorize()
        self.rulesets = []
        self.branch_details['commit']['sha'] = 'c' * 40
        with self.assertRaisesRegex(Invalid, 'HEAD must equal'):
            self.authorize()

    def test_head_must_be_one_merged_pr_into_the_same_branch(self):
        self.pr['base']['ref'] = 'other'
        with self.assertRaisesRegex(Invalid, 'unambiguous merge commit'):
            self.authorize()
        self.pr['base']['ref'] = self.branch
        self.pr['merge_commit_sha'] = 'c' * 40
        with self.assertRaisesRegex(Invalid, 'unambiguous merge commit'):
            self.authorize()
        self.pr['merge_commit_sha'] = self.commit
        self.pr['merged_at'] = None
        with self.assertRaisesRegex(Invalid, 'unambiguous merge commit'):
            self.authorize()

    def test_main_requires_coordination_and_platform_jobs(self):
        self.branch = 'main'
        self.required = {name: auth.ACTIONS_APP for name in auth.COORDINATION_CHECKS | auth.MAIN_INPUT_CHECKS}
        self.run['head_branch'] = 'main'
        self.run['path'] = '.github/workflows/ci.yml@main'
        self.assertEqual(self.required.keys(), {'Validate coordination', 'Validate live release prerequisites',
                                               'Verify reachability experiments (ubuntu-latest)',
                                               'Verify reachability experiments (windows-latest)'})
        self.jobs = [dict(self.jobs[0], name=name, id=i) for i, name in enumerate(sorted(self.required), 101)]
        self.checks = [dict(self.checks[0], name=job['name'], id=job['id']) for job in self.jobs]
        self.pr['base']['ref'] = 'main'
        self.authorize()
        for job in self.jobs:
            with self.subTest(job=job['name']), patch.dict(job, name='Build (ubuntu-latest)'), \
                    self.assertRaisesRegex(Invalid, 'missing or ambiguous'):
                self.authorize()

    def test_continuity_requires_both_producers_and_comparison_on_exact_main_attempt(self):
        self.run.update(head_branch='main', path='.github/workflows/security-continuity.yml@main', workflow_id=13)
        required = {name: auth.ACTIONS_APP for name in auth.CONTINUITY_CHECKS}
        self.assertEqual(len(required), 3)
        self.jobs = [dict(self.jobs[0], name=name, id=i) for i, name in enumerate(sorted(required), 201)]
        self.checks = [dict(self.checks[0], name=j['name'], id=j['id']) for j in self.jobs]

        def check():
            auth.check_ci('owner/repo', 'main', self.commit, required, auth.CONTINUITY_CHECKS,
                          filename='security-continuity.yml')

        check()
        for item, field, bad in [(self.run, 'event', 'pull_request'), (self.run, 'workflow_id', 12),
                                 (self.run, 'path', '.github/workflows/ci.yml'),
                                 (self.run, 'head_sha', self.head), (self.run, 'conclusion', 'failure'),
                                 (self.checks[0], 'app', {'id': 42}), (self.checks[1], 'id', 500)]:
            original = item[field]
            item[field] = bad
            with self.subTest(field=field), self.assertRaises(Invalid):
                check()
            item[field] = original
        for job in self.jobs:
            for field, bad in [('run_attempt', 2), ('name', 'other'), ('conclusion', 'skipped')]:
                original = job[field]
                job[field] = bad
                with self.subTest(job=job['id'], field=field), self.assertRaises(Invalid):
                    check()
                job[field] = original

    def test_continuity_cannot_replace_original_main_or_product_checks(self):
        with patch.object(auth, 'check_current_evidence'), patch.object(auth, 'check_owner_dispatch'), \
                patch.object(auth, 'api', return_value={'owner': {'login': 'owner'}}), \
                patch.object(auth, 'check_runtime_observations') as runtime, \
                patch.object(auth, 'integrated_branch') as integrated, patch.object(auth, 'check_ci') as checks:
            cfg = {'groups': {'game': {'branch': self.branch}}}
            plan = {'groups': {'game': {'commit': self.head}}}
            auth.authorize('owner/repo', cfg, plan, self.commit, 'release-draft')
            runtime.assert_called_once_with('owner/repo', self.commit)
            self.assertEqual([args.args for args in integrated.call_args_list],
                             [('owner/repo', 'owner', 'main', self.commit),
                              ('owner/repo', 'owner', self.branch, self.head)])
            checks.assert_called_once_with('owner/repo', 'main', self.commit,
                                           {n: auth.ACTIONS_APP for n in auth.CONTINUITY_CHECKS},
                                           auth.CONTINUITY_CHECKS, filename='security-continuity.yml')
            checks.side_effect = Invalid('missing automatic comparison')
            with self.assertRaisesRegex(Invalid, 'missing automatic comparison'):
                auth.authorize('owner/repo', cfg, plan, self.commit, 'release-publication')

    def test_game_branch_cannot_use_coordination_check_in_place_of_builds(self):
        self.checks = [dict(self.checks[0], name='Validate coordination')]
        with self.assertRaises(Invalid):
            self.authorize()
        with self.assertRaises(Invalid):
            auth.role_checks('candidate/unapproved')

    def test_ci_run_path_accepts_only_expected_workflow_and_ref(self):
        path = '.github/workflows/ci.yml'
        for value in (path, f'{path}@{self.branch}', f'{path}@refs/heads/{self.branch}',
                      f'owner/repo/{path}@{self.branch}', f'owner/repo/{path}'):
            self.runs = [dict(self.run, path=value)]
            with self.subTest(accepted=value):
                self.authorize()
        for value in (f'{path}@main', f'{path}@refs/tags/{self.branch}', f'{path}@{self.commit}',
                      f'{path}@{self.branch}@other', path + '@', path + '/extra',
                      f'other/repo/{path}@{self.branch}', f'{path}.backup@{self.branch}',
                      './' + path, ' ' + path, path + '\n', None):
            self.runs = [dict(self.run, path=value)]
            with self.subTest(rejected=value), self.assertRaises(Invalid):
                self.authorize()

    def test_latest_run_and_attempt_must_succeed(self):
        for status, conclusion in [('completed', 'failure'), ('completed', 'cancelled'), ('in_progress', None),
                                   ('queued', None)]:
            later = dict(self.run, id=20, created_at='2026-11-05T00:00:00Z', status=status, conclusion=conclusion)
            self.runs = [self.run, later]
            with self.subTest(status=status, conclusion=conclusion), self.assertRaises(Invalid):
                self.authorize()
        self.runs = []
        with self.assertRaises(Invalid):
            self.authorize()
        self.runs = [dict(self.run, run_attempt=2)]
        with self.assertRaises(Invalid):
            self.authorize()

    def test_missing_failed_cancelled_pending_or_wrong_job_fails(self):
        original = copy.deepcopy(self.jobs)
        for change in ({'conclusion': 'failure'}, {'conclusion': 'cancelled'},
                       {'status': 'in_progress', 'conclusion': None}, {'head_sha': 'c' * 40},
                       {'run_id': 99}, {'run_attempt': 2}):
            self.jobs = copy.deepcopy(original)
            self.jobs[0].update(change)
            with self.subTest(change=change), self.assertRaises(Invalid):
                self.authorize()
        self.jobs = original[:1]
        with self.assertRaises(Invalid):
            self.authorize()

    def test_selected_attempt_detail_must_prove_its_own_success(self):
        self.authorize()
        for change in ({'conclusion': 'failure'}, {'conclusion': 'cancelled'}, {'status': 'in_progress'},
                       {'head_sha': 'c' * 40}, {'id': 20}, {'run_attempt': 2}, {'workflow_id': 99},
                       {'path': '.github/workflows/other.yml'}, {'head_branch': 'main'}, {'event': 'pull_request'}):
            self.attempt_detail = dict(self.run, **change)
            with self.subTest(change=change), self.assertRaisesRegex(Invalid, 'push CI attempt'):
                self.authorize()

    def test_required_check_failure_or_missing_blocks(self):
        original = copy.deepcopy(self.checks)
        for state, conclusion in [('completed', 'failure'), ('completed', 'cancelled'), ('queued', None)]:
            self.checks = copy.deepcopy(original)
            self.checks[0].update(status=state, conclusion=conclusion)
            with self.subTest(state=state, conclusion=conclusion), self.assertRaises(Invalid):
                self.authorize()
        self.checks = original[:1]
        with self.assertRaises(Invalid):
            self.authorize()

    def test_newer_failed_check_blocks_but_old_failure_does_not_poison_rerun(self):
        older = dict(self.checks[0], id=300, started_at='2026-11-03T00:00:00Z', conclusion='failure')
        self.checks.append(older)
        self.authorize()
        older['started_at'] = '2026-11-05T00:00:00Z'
        with self.assertRaises(Invalid):
            self.authorize()

    def test_wrong_head_branch_event_and_workflow_fail(self):
        for field, value in [('head_sha', 'c' * 40), ('head_branch', 'other'), ('event', 'pull_request'),
                             ('workflow_id', 99), ('path', '.github/workflows/other.yml')]:
            self.runs = [dict(self.run, **{field: value})]
            with self.subTest(field=field), self.assertRaises(Invalid):
                self.authorize()
        self.runs = [self.run]
        self.branch_details['commit']['sha'] = 'c' * 40
        with self.assertRaises(Invalid):
            self.authorize()

    def test_only_a_live_owner_dispatch_for_the_selected_mode_can_authorize(self):
        owner = {'id': 6, 'login': 'owner'}
        repository = {'id': 21, 'full_name': 'owner/repo', 'owner': owner}
        workflow = {'id': 13, 'path': '.github/workflows/release.yml', 'state': 'active'}
        run = {'id': 123, 'workflow_id': 13, 'event': 'workflow_dispatch', 'head_branch': 'main',
               'head_sha': self.commit, 'path': workflow['path'], 'run_attempt': 1, 'status': 'in_progress',
               'repository': repository, 'head_repository': repository, 'actor': owner, 'triggering_actor': owner}
        env = {'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_JOB': 'plan',
               'GITHUB_REF': 'refs/heads/main', 'GITHUB_EVENT_NAME': 'workflow_dispatch', 'MODE': 'publish',
               'GITHUB_SHA': self.commit, 'GITHUB_WORKFLOW_SHA': self.commit, 'GITHUB_EVENT_PATH': 'event',
               'GITHUB_WORKFLOW_REF': 'owner/repo/.github/workflows/release.yml@refs/heads/main',
               'GITHUB_REPOSITORY': 'owner/repo', 'GITHUB_REPOSITORY_ID': '21'}

        def check():
            with patch.object(auth, 'api', side_effect=[workflow, run]):
                return auth.check_owner_dispatch('owner/repo', repository, 'release-publication', self.commit)

        with patch.dict(os.environ, env), patch.object(auth, 'read_json', return_value={'inputs': {'mode': 'publish'}}) as event:
            self.assertEqual(check(), run)
            event.assert_called_once_with('event')
            for key in env:
                if key == 'GITHUB_EVENT_PATH':
                    continue
                with self.subTest(context=key), patch.dict(os.environ, {key: 'other'}), self.assertRaises(Invalid):
                    check()
            for key, value in [('actor', dict(owner, id=7)), ('triggering_actor', dict(owner, login='other')),
                               ('actor', None), ('triggering_actor', None), ('run_attempt', 2), ('id', 124),
                               ('repository', dict(repository, id=22)), ('head_repository', None),
                               ('path', 'other'), ('workflow_id', 14), ('event', 'push'), ('head_branch', 'dev'),
                               ('head_sha', self.head), ('status', 'completed')]:
                with self.subTest(field=key), patch.dict(run, {key: value}), self.assertRaises(Invalid):
                    check()
            with patch.dict(workflow, state='disabled_manually'), self.assertRaises(Invalid):
                check()
            for mode in ('dry-run', 'prepare-draft', None):
                event.return_value = {'inputs': {'mode': mode}}
                with self.subTest(input=mode), self.assertRaises(Invalid):
                    check()

    def test_plan_cannot_write_or_require_a_premature_deployment(self):
        with patch.dict(os.environ, GITHUB_JOB='plan'), patch.object(auth, 'check_current_evidence'), \
                patch.object(auth, 'api', return_value={'owner': {'login': 'owner'}}), \
                patch.object(auth, 'check_owner_dispatch') as dispatch, patch.object(auth, 'check_ci'), \
                patch.object(auth, 'integrated_branch'), patch.object(auth, 'check_runtime_observations'), \
                patch.object(auth, 'check_deployment_rules') as rules:
            args = ('owner/repo', {'groups': {}}, {}, self.commit, 'release-draft')
            auth.authorize(*args)
            dispatch.assert_called_once()
            with self.assertRaisesRegex(Invalid, 'only the release job'):
                auth.authorize(*args, for_write=True)
            rules.assert_not_called()

    def test_only_explicit_environment_rules_can_establish_no_reviewer(self):
        environment = {'id': 77, 'name': 'release-publication', 'protection_rules': []}
        for rules in ([], [{'type': 'wait_timer'}]):
            with patch.object(auth, 'api', side_effect=[dict(environment, protection_rules=rules)]):
                auth.check_deployment_rules('owner/repo', 'release-publication', {})
        for bad in ({}, dict(environment, name='release-draft'), dict(environment, id=None),
                    dict(environment, protection_rules=None), dict(environment, protection_rules=[{}]),
                    dict(environment, protection_rules=[{'type': 'required_reviewers'}])):
            with self.subTest(metadata=bad), patch.object(auth, 'api', return_value=bad), self.assertRaises(Invalid):
                auth.check_deployment_rules('owner/repo', 'release-publication', {})

    def test_configured_deployment_review_is_still_enforced(self):
        environment = {'id': 77, 'name': 'release-publication', 'protection_rules': [{'type': 'required_reviewers',
                       'reviewers': [{'type': 'User', 'reviewer': {'id': 5}}], 'prevent_self_review': True}]}
        run = {'id': 123, 'actor': {'id': 6, 'login': 'owner'}}
        approval = {'state': 'approved', 'user': {'login': 'reviewer', 'id': 5},
                    'environments': [{'id': 77, 'name': 'release-publication'}]}
        args = ('owner/repo', 'release-publication', run)
        with patch.object(auth, 'api', side_effect=[environment, [approval]]) as api:
            auth.check_deployment_rules(*args)
            self.assertIn('actions/runs/123/approvals?', api.call_args.args[0])
        for bad in ([], [dict(approval, state='rejected')], [dict(approval, environments=[])],
                    [dict(approval, user={'login': 'Owner', 'id': 5})], [approval, approval],
                    [dict(approval, user={'login': 'other', 'id': 7})]):
            with self.subTest(approval=bad), patch.object(auth, 'api', side_effect=[environment, bad]), \
                    self.assertRaises(Invalid):
                auth.check_deployment_rules(*args)
        environment['protection_rules'][0]['prevent_self_review'] = False
        with patch.object(auth, 'api', return_value=environment), self.assertRaises(Invalid):
            auth.check_deployment_rules(*args)


if __name__ == '__main__':
    unittest.main()
