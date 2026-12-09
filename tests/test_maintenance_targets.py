import copy
from contextlib import contextmanager, redirect_stderr
import io
import hashlib
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
from unittest import mock

import git_fixture_env

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import validate_maintenance_targets as targets
import release


class MaintenanceTargetTests(unittest.TestCase):
    def setUp(self):
        self.registry = json.loads((ROOT / 'release/maintenance-targets.json').read_text())
        self.config = (ROOT / '.github/dependabot.yml').read_text()
        self.legacy = {'branch': 'mc/1.14-1.14.4', 'target': '1.14.4',
                       'minecraft': ['1.14', '1.14.1', '1.14.2', '1.14.3', '1.14.4'],
                       'integrated_commit': 'a' * 40}
        self.legacy_entries = '''  - package-ecosystem: gradle
    directory: /
    target-branch: mc/1.14-1.14.4
    schedule:
      interval: weekly
  - package-ecosystem: github-actions
    directory: /
    target-branch: mc/1.14-1.14.4
    schedule:
      interval: weekly
'''

    def test_candidates_do_not_activate_dependency_updates(self):
        # Neither a proposed candidate nor a placeholder name adds an active target.
        targets.validate_configuration(self.registry, self.config)
        with self.assertRaisesRegex(ValueError, 'unexpected'):
            targets.validate_configuration(self.registry, self.config + self.legacy_entries)

    def test_integrated_branch_requires_both_updates_and_matching_source(self):
        self.registry['groups']['1.14-1.14.4'] = self.legacy
        with self.assertRaisesRegex(ValueError, 'missing'):
            targets.validate_configuration(self.registry, self.config)
        targets.validate_configuration(self.registry, self.config + self.legacy_entries)
        metadata = {'id': 'thirdpersonreadablemaps', 'depends': {'minecraft': self.legacy['minecraft']}}
        props = {'minecraft_version': '1.14.4', 'minecraft_group': '1.14-1.14.4'}
        targets.validate_source('1.14-1.14.4', self.legacy, props, metadata, True)
        for changed in ({**props, 'minecraft_version': '1.21.11'}, {**props, 'minecraft_group': '1.21.11'}):
            with self.assertRaises(ValueError):
                targets.validate_source('1.14-1.14.4', self.legacy, changed, metadata, True)
        with self.assertRaisesRegex(ValueError, 'different Minecraft'):
            targets.validate_source('1.14-1.14.4', self.legacy, props,
                                    {'id': 'thirdpersonreadablemaps', 'depends': {'minecraft': '1.21.11'}}, True)
        with self.assertRaisesRegex(ValueError, 'not an ancestor'):
            targets.validate_source('1.14-1.14.4', self.legacy, props, metadata, False)

    def test_duplicate_and_stale_entries_fail(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            targets.validate_configuration(self.registry, self.config + self.config[self.config.index('  - package-ecosystem:'):])
        with self.assertRaisesRegex(ValueError, 'unexpected'):
            targets.validate_configuration(self.registry, self.config + self.legacy_entries)
        duplicate = copy.deepcopy(self.registry)
        duplicate['groups']['26.4'] = copy.deepcopy(duplicate['groups']['26.3'])
        with self.assertRaises(ValueError):
            targets.registry_entries(duplicate)

    def test_existing_single_version_template_is_checked(self):
        spec = self.registry['groups']['1.21.11']
        targets.validate_source('1.21.11', spec, {'minecraft_version': '1.21.11'},
                                {'id': 'thirdpersonreadablemaps', 'depends': {'minecraft': '${minecraft_version}'}}, True)
        with self.assertRaises(ValueError):
            targets.validate_source('1.21.11', spec, {'minecraft_version': '1.14.4'},
                                    {'id': 'thirdpersonreadablemaps', 'depends': {'minecraft': '${minecraft_version}'}}, True)

    def test_release_verifier_dependency_blocks_incomplete_source(self):
        required = {'scripts/verify_supported_apis.py', 'scripts/game_linkage.py', 'scripts/jvm_linkage.py',
                    'scripts/verify_gradle_wrapper.py', 'tests/test_jvm_linkage.py',
                    'tests/test_verify_entrypoint.py', 'tests/test_verify_gradle_wrapper.py', 'tests/test_nestmate_linkage.py',
                    'tests/test_hierarchy_linkage.py', 'tests/hierarchy_entrypoint_fixtures.py',
                    'tests/test_shared_verifier_sync.py'}
        targets.validate_release_verifier_files('1.21.11', required)
        with self.assertRaisesRegex(ValueError, 'lacks the required'):
            targets.validate_release_verifier_files('1.21.11', required - {'scripts/jvm_linkage.py'})

    def test_legacy_maintenance_retains_candidate_fixture_contract(self):
        import check_candidate_shared_sync as sync
        required = {'scripts/verify_supported_apis.py', 'scripts/game_linkage.py', 'scripts/jvm_linkage.py',
                    'scripts/verify_gradle_wrapper.py', 'tests/test_jvm_linkage.py',
                    'tests/test_verify_entrypoint.py', 'tests/test_verify_gradle_wrapper.py',
                    'tests/test_nestmate_linkage.py', 'tests/test_hierarchy_linkage.py',
                    'tests/hierarchy_entrypoint_fixtures.py', 'tests/test_shared_verifier_sync.py'}
        complete = required | set(sync.CANDIDATE_ONLY)
        targets.validate_release_verifier_files('1.14-1.14.4', complete, legacy=True)
        with self.assertRaisesRegex(ValueError, 'lacks required verifier fixtures'):
            targets.validate_release_verifier_files('1.14-1.14.4',
                complete - {'tests/test_mixin_contributed_interfaces.py'}, legacy=True)

    def test_integrated_anchor_allows_an_advancing_maintenance_head(self):
        spec = self.registry['groups']['1.21.11']
        props = {'minecraft_version': '1.21.11', 'mod_version': '1.0.0'}
        metadata = {'id':'thirdpersonreadablemaps', 'version':'${version}',
                    'depends':{'minecraft':'${minecraft_version}'}}
        targets.validate_source('1.21.11', spec, props, metadata, True)
        targets.validate_coordinated_version('1.21.11', props, metadata, {'schema':1, 'version':'1.0.0'})
        with self.assertRaisesRegex(ValueError, 'not an ancestor'):
            targets.validate_source('1.21.11', spec, props, metadata, False)

    def test_release_prerequisite_rejects_mixed_integrated_versions(self):
        current = {'schema': 1, 'version': '1.0.0'}
        metadata = {'version': '${version}'}
        targets.validate_coordinated_version('1.21.11', {'mod_version': '1.0.0'}, metadata, current)
        for props, item in [({'mod_version': '0.0.2'}, metadata), ({}, metadata),
                            ({'mod_version': '1.0.0'}, {'version': '0.0.2'})]:
            with self.subTest(props=props, metadata=item), self.assertRaisesRegex(ValueError, 'differs'):
                targets.validate_coordinated_version('1.21.11', props, item, current)

    def test_staged_maintenance_updates_keep_live_gate_failing_until_all_three(self):
        required = {'scripts/verify_supported_apis.py', 'scripts/game_linkage.py', 'scripts/jvm_linkage.py',
                    'scripts/verify_gradle_wrapper.py', 'tests/test_jvm_linkage.py',
                    'tests/test_verify_entrypoint.py', 'tests/test_verify_gradle_wrapper.py',
                    'tests/test_nestmate_linkage.py', 'tests/test_hierarchy_linkage.py',
                    'tests/hierarchy_entrypoint_fixtures.py', 'tests/test_shared_verifier_sync.py'}
        groups = ('1.21.11', '26.1-26.2', '26.3')
        for updated in range(4):
            failures = []
            for index, group in enumerate(groups):
                files = required if index < updated else required - {'scripts/jvm_linkage.py'}
                version = '1.0.0' if index < updated else '0.0.2'
                try:
                    targets.validate_release_verifier_files(group, files)
                    targets.validate_coordinated_version(group, {'mod_version':version},
                        {'version':'${version}'}, {'schema':1, 'version':'1.0.0'})
                except ValueError:
                    failures.append(group)
            self.assertEqual(failures, list(groups[updated:]))

    def test_release_plan_binding_rejects_inactive_unpinned_or_wrong_branch_sources(self):
        group = '1.21.11'
        entry = {'source_branch': 'mc/' + group, 'commit': 'a' * 40}
        invalid = [
            {}, {'1.14-1.14.4': entry},
            {group: {**entry, 'source_branch': 'candidate/mc-' + group}},
            {group: {**entry, 'commit': '0' * 40}},
            {group: {**entry, 'commit': 'a' * 39}},
        ]
        with mock.patch.object(targets, 'git') as remote:
            for sources in invalid:
                with self.subTest(sources=sources), self.assertRaises(ValueError):
                    targets.check_remote(self.registry, True, release_sources=sources)
            with self.assertRaisesRegex(ValueError, 'requires release verifier checks'):
                targets.check_remote(self.registry, release_sources={group: entry})
            remote.assert_not_called()

    def test_release_plan_option_requires_remote_and_release_verifier_gates(self):
        for options in ([], ['--verify-remote'], ['--require-release-verifiers']):
            stderr = io.StringIO()
            with self.subTest(options=options), mock.patch.object(sys, 'argv',
                    ['validate_maintenance_targets.py', '--release-plan', 'unused.json', *options]), \
                    mock.patch.object(targets, 'check_remote') as remote, redirect_stderr(stderr):
                self.assertEqual(targets.main(), 1)
                remote.assert_not_called()
                self.assertIn('requires', stderr.getvalue())

    def test_publishing_workflow_binds_maintenance_checks_to_the_selected_plan(self):
        workflow = (ROOT / '.github/workflows/release.yml').read_text()
        self.assertIn('scripts/validate_maintenance_targets.py --verify-remote '
                      '--require-release-verifiers --release-plan release/plan.json', workflow)


class LiveLegacyVerifierTests(unittest.TestCase):
    def setUp(self):
        git_fixture_env.isolate(self)

    @contextmanager
    def legacy_repositories(self):
        import check_candidate_shared_sync as sync
        import check_shared_verifier_sync as shared
        import export_legacy_verifier_contract as exporter

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, coordinator = root / 'source', root / 'coordinator'
            source.mkdir(); coordinator.mkdir()

            def git(repo, *args):
                return subprocess.run(['git', '-C', str(repo), *args], check=True,
                                      capture_output=True, text=True).stdout.strip()

            for repo in (source, coordinator):
                git(repo, 'init', '--quiet')
                git(repo, 'config', 'user.name', 'Fixture')
                git(repo, 'config', 'user.email', 'fixture@example.invalid')
            group = '1.14-1.14.4'
            branch = 'mc/' + group
            git(source, 'checkout', '--quiet', '-b', branch)
            for path in {*shared.SHARED, *sync.CANDIDATE_ONLY, 'scripts/verify_supported_apis.py'}:
                file = source / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b'canonical fixture\n')
            (source / 'gradle.properties').write_text(
                'minecraft_version=1.14.4\nminecraft_group=' + group + '\nmod_version=1.0.0\n')
            metadata = source / 'src/main/resources/fabric.mod.json'
            metadata.parent.mkdir(parents=True)
            versions = ['1.14', '1.14.1', '1.14.2', '1.14.3', '1.14.4']
            metadata.write_text(json.dumps({'id': 'thirdpersonreadablemaps', 'version': '${version}',
                                           'depends': {'minecraft': versions}}))
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'registered integration')
            integrated = git(source, 'rev-parse', 'HEAD')
            registry = {'schema': 1, 'groups': {group: {'branch': branch, 'target': '1.14.4',
                        'minecraft': versions, 'integrated_commit': integrated}}}
            candidates = {'schema': 1, 'groups': {group: {'candidate_head': integrated,
                          'versions': versions, 'monitoring': {'state': 'integrated-transition',
                                                              'source_sha': integrated}}}}
            selection = exporter.export_record(source, integrated, 1, coordinator)
            for path, value in (('release/current-version.json', {'schema': 1, 'version': '1.0.0'}),
                                ('release/legacy-verifier-contract.json', selection),
                                ('docs/legacy-candidate-evidence.json', candidates)):
                file = coordinator / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(json.dumps(value))
            git(coordinator, 'remote', 'add', 'origin', source.as_uri())
            with mock.patch.object(targets, 'ROOT', coordinator):
                yield source, coordinator, registry, git

    def test_shared_and_maintenance_checks_ignore_inherited_git_selectors(self):
        import check_candidate_shared_sync as sync
        with self.legacy_repositories() as (source, coordinator, registry, git):
            sentinel = coordinator.parent / 'sentinel'
            sentinel.mkdir()
            git(sentinel, 'init', '--bare', '--quiet')

            def snapshot():
                return {str(path.relative_to(sentinel)): hashlib.sha256(path.read_bytes()).hexdigest()
                        for path in sentinel.rglob('*') if path.is_file()}

            before = snapshot()
            group = '1.14-1.14.4'
            head = registry['groups'][group]['integrated_commit']
            evidence_path = coordinator / 'docs/legacy-candidate-evidence.json'
            old_evidence = evidence_path.read_bytes()
            evidence_path.write_text(json.dumps({'schema': 1, 'groups': {group: {
                'candidate_head': head, 'versions': ['1.14.4'],
                'pull_request': 'https://github.com/skyRolly/third-person-readable-maps/pull/23'}}}))
            (coordinator / 'release/maintenance-targets.json').write_text(json.dumps({
                'schema': 1, 'groups': {'26.3': {'integrated_commit': head}}}))
            empty = coordinator / 'empty.json'
            empty.write_text('{}')
            inherited = {'GIT_DIR': str(sentinel), 'GIT_COMMON_DIR': str(sentinel),
                         'GIT_WORK_TREE': str(coordinator.parent),
                         'GIT_OBJECT_DIRECTORY': str(sentinel / 'objects'),
                         'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.bare',
                         'GIT_CONFIG_VALUE_0': 'true'}
            with mock.patch.dict(os.environ, inherited), mock.patch.object(sync, 'ROOT', coordinator), \
                    mock.patch.object(sync.audit, 'AUTHORITATIVE', empty), \
                    mock.patch.object(sync.audit, 'LEDGER', empty), \
                    mock.patch.object(sync.audit, 'MAINTENANCE_WORKFLOW', empty), \
                    mock.patch.object(sys, 'argv', ['check', '--fetch-missing', '--require-complete']):
                self.assertEqual(sync.main(), 0)
                evidence_path.write_bytes(old_evidence)
                targets.check_remote(registry, require_release_verifiers=True)
            self.assertEqual(snapshot(), before)
            self.assertFalse((sentinel / 'FETCH_HEAD').exists())
            self.assertEqual(git(coordinator, 'show', head + ':scripts/game_linkage.py'),
                             'canonical fixture')

    def test_live_head_cannot_weaken_fixtures_after_the_final_handoff(self):
        with self.legacy_repositories() as (source, coordinator, registry, git):
            targets.check_remote(registry, require_release_verifiers=True)
            # Ordinary maintenance can advance without changing the
            # canonical verifier contract.
            (source / 'README.md').write_text('maintenance documentation\n')
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'unrelated maintenance')
            targets.check_remote(registry, require_release_verifiers=True)
            # Keep every required filename and update the local manifest
            # as well; only comparing the live bytes with an independent
            # coordinator baseline can reject this regression.
            for path in ('tests/test_mixin_registration.py', 'tests/test_shared_verifier_sync.py'):
                (source / path).write_text('weakened fixture\n')
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'weaken verifier fixtures')
            with self.assertRaisesRegex(ValueError, 'live release verifier differs from the shared contract'):
                targets.check_remote(registry, require_release_verifiers=True)

    def test_active_nonpublishing_candidate_does_not_block_maintenance_release(self):
        with self.legacy_repositories() as (source, coordinator, registry, git):
            path = coordinator / 'docs/legacy-candidate-evidence.json'
            evidence = json.loads(path.read_text())
            # The unrelated candidate's pin is deliberately unavailable. Its
            # separate monitoring gate must not become a release prerequisite.
            evidence['groups']['1.15-1.16.5'] = {'candidate_head': 'f' * 40,
                'versions': ['1.16.5'],
                'pull_request': 'https://github.com/skyRolly/third-person-readable-maps/pull/21'}
            path.write_text(json.dumps(evidence))
            group, spec = next(iter(registry['groups'].items()))
            plan = {group: {'source_branch': spec['branch'], 'commit': spec['integrated_commit']}}
            calls = []
            actual_git = targets.git
            def record(*args, **kwargs):
                calls.append(args)
                return actual_git(*args, **kwargs)
            with mock.patch.object(targets, 'git', side_effect=record):
                targets.check_remote(registry, True, release_sources=plan)
            self.assertFalse(any('f' * 40 in arg for args in calls for arg in args))
            # Live legacy maintenance remains checked even with that unrelated
            # candidate present. A changed selected verifier is still rejected.
            (source / 'scripts/game_linkage.py').write_text('weakened source\n')
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'weaken selected verifier')
            plan[group]['commit'] = git(source, 'rev-parse', 'HEAD')
            with self.assertRaisesRegex(ValueError, 'live release verifier differs'):
                targets.check_remote(registry, True, release_sources=plan)

    def test_git_replacement_cannot_relabel_selected_maintenance_bytes(self):
        with self.legacy_repositories() as (source, coordinator, registry, git):
            group, spec = next(iter(registry['groups'].items()))
            integrated = spec['integrated_commit']
            fixture = 'scripts/game_linkage.py'
            (source / fixture).write_text('weakened source\n')
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'weaken selected verifier')
            selected = git(source, 'rev-parse', 'HEAD')
            git(coordinator, 'fetch', '--quiet', 'origin', spec['branch'])
            approved_tree = git(coordinator, 'rev-parse', integrated + '^{tree}')
            replacement = git(coordinator, 'commit-tree', approved_tree, '-p', integrated,
                              '-m', 'replacement with approved files')
            git(coordinator, 'replace', selected, replacement)
            self.assertEqual('canonical fixture', git(coordinator, 'show', selected + ':' + fixture))
            self.assertEqual('weakened source', targets.git('show', selected + ':' + fixture).stdout.strip())
            before = git(coordinator, 'show-ref', '--verify', 'refs/replace/' + selected)
            with self.assertRaisesRegex(ValueError, 'live release verifier differs'):
                targets.check_remote(registry, True,
                    release_sources={group: {'source_branch': spec['branch'], 'commit': selected}})
            self.assertEqual(before, git(coordinator, 'show-ref', '--verify', 'refs/replace/' + selected))

    def test_release_plan_cannot_admit_an_unverified_branch_advance(self):
        with self.legacy_repositories() as (source, coordinator, registry, git):
            group, spec = next(iter(registry['groups'].items()))
            integrated = spec['integrated_commit']
            fixture = 'tests/test_mixin_registration.py'
            (source / fixture).write_text('weakened fixture\n')
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'unverified planned successor')
            weakened = git(source, 'rev-parse', 'HEAD')
            plan = {'groups': {group: {'source_branch': spec['branch'], 'commit': weakened}}}
            config = {'groups': {group: {**spec, 'build_jdk': '25.0.5+8'}}}
            git(source, 'reset', '--quiet', '--hard', integrated)
            compare = targets.validate_release_verifier_contents

            def advance_after_verified_bytes(name, commit, baseline, read_file):
                compare(name, commit, baseline, read_file)
                git(source, 'reset', '--quiet', '--hard', weakened)

            # Reproduce the previous two-stage false pass with actual local
            # Git objects: the first gate verifies A; the later branch check
            # observes B, which is the plan commit but has weakened bytes.
            with mock.patch.object(targets, 'validate_release_verifier_contents',
                                   side_effect=advance_after_verified_bytes):
                targets.check_remote(registry, require_release_verifiers=True)
            with mock.patch.object(release, 'subprocess') as remote:
                remote.run.side_effect = lambda command, **kwargs: subprocess.run(
                    command, cwd=coordinator, **kwargs)
                release.verify_sources(config, plan)

            # Binding the first gate to the plan rejects A even though a later
            # live read could observe B. Reading B directly must inspect B's
            # actual bytes and reject the weakened contract as well.
            git(source, 'reset', '--quiet', '--hard', integrated)
            with self.assertRaisesRegex(ValueError, 'HEAD differs from release plan commit'):
                targets.check_remote(registry, True, release_sources=plan['groups'])
            git(source, 'reset', '--quiet', '--hard', weakened)
            with self.assertRaisesRegex(ValueError, 'live release verifier differs from the shared contract'):
                targets.check_remote(registry, True, release_sources=plan['groups'])

            # A normal maintenance successor with intact verifier bytes can
            # be selected and verified at that exact immutable commit.
            git(source, 'checkout', integrated, '--', fixture)
            (source / 'README.md').write_text('unrelated maintenance documentation\n')
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'healthy planned successor')
            plan['groups'][group]['commit'] = git(source, 'rev-parse', 'HEAD')
            targets.check_remote(registry, True, release_sources=plan['groups'])

    def test_explicit_revision_allows_maintenance_fix_and_final_handoff_without_rewriting_history(self):
        import check_candidate_shared_sync as sync
        import export_legacy_verifier_contract as exporter

        with self.legacy_repositories() as (source, coordinator, original_registry, git):
            first, first_spec = next(iter(original_registry['groups'].items()))
            stale_anchor = first_spec['integrated_commit']
            historical_record = coordinator / 'release/verifier-contracts/legacy-r1.json'
            historical_bytes = historical_record.read_bytes()
            fixture = 'tests/test_mixin_contributed_interfaces.py'
            # The earlier integration has v1 of an additional legacy fixture,
            # while both unchanged live branches and the last candidate use v2.
            # Every filename remains present, so only byte comparison sees it.
            (source / fixture).write_text('updated shared fixture contract\n')
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'live maintenance verifier update')
            first_live = git(source, 'rev-parse', 'HEAD')
            last = '1.15-1.16.5'
            versions = ['1.15', '1.16.5']
            git(source, 'checkout', '--quiet', '-b', 'mc/' + last)
            (source / 'gradle.properties').write_text(
                'minecraft_version=1.16.5\nminecraft_group=' + last + '\nmod_version=1.0.0\n')
            (source / 'src/main/resources/fabric.mod.json').write_text(json.dumps({
                'id': 'thirdpersonreadablemaps', 'version': '${version}',
                'depends': {'minecraft': versions}}))
            git(source, 'add', '.')
            git(source, 'commit', '--quiet', '-m', 'last candidate with the same shared verifier')
            last_live = git(source, 'rev-parse', 'HEAD')
            git(source, 'branch', 'candidate/mc-' + last, last_live)
            branches_before = git(source, 'show-ref', '--heads')
            candidates = json.loads((coordinator / 'docs/legacy-candidate-evidence.json').read_text())
            candidates['groups'][last] = {'candidate_head': last_live, 'versions': versions,
                                          'monitoring': {'state': 'candidate'}}
            selected = {first: {'source_branch': first_spec['branch'], 'commit': first_live}}
            after_registry = copy.deepcopy(original_registry)
            after_registry['groups'][last] = {'branch': 'mc/' + last, 'target': '1.16.5',
                                              'minecraft': versions, 'integrated_commit': last_live}
            after_candidates = copy.deepcopy(candidates)
            after_candidates['groups'][last]['monitoring'] = {
                'state': 'integrated-transition', 'source_sha': last_live}

            def write_candidates(value):
                (coordinator / 'docs/legacy-candidate-evidence.json').write_text(json.dumps(value))

            # Product changes alone cannot authorize the new verifier. Before
            # handoff the active candidate is stale against revision 1; after
            # handoff the same live maintenance bytes still fail revision 1.
            for state, registry in ((candidates, original_registry), (after_candidates, after_registry)):
                write_candidates(state)
                with self.assertRaisesRegex(ValueError, '(candidate shared file|live release verifier) differs.*' + fixture):
                    targets.check_remote(registry, True, release_sources=selected)

            # A separate coordinator revision explicitly approves the complete
            # new byte contract. Its source is authenticated once by the
            # read-only exporter; integration and audit pins stay historical.
            selection = exporter.export_record(source, last_live, 2, coordinator)
            (coordinator / 'release/legacy-verifier-contract.json').write_text(json.dumps(selection))
            contract = sync.load_contract(coordinator)
            for state, registry in ((candidates, original_registry), (after_candidates, after_registry)):
                write_candidates(state)
                targets.check_remote(registry, True, release_sources=selected)
                self.assertEqual(sync.compare(state['groups'], registry['groups'],
                    lambda sha, path: subprocess.run(['git', '-C', str(source), 'show', sha + ':' + path],
                                                     check=True, capture_output=True).stdout, contract), [])
                self.assertEqual(git(source, 'show-ref', '--heads'), branches_before)
            self.assertEqual(original_registry['groups'][first]['integrated_commit'], stale_anchor)
            self.assertEqual(after_registry['groups'][first]['integrated_commit'], stale_anchor)
            self.assertEqual(candidates['groups'][first]['monitoring']['source_sha'], stale_anchor)
            self.assertEqual(historical_record.read_bytes(), historical_bytes)

            # Active candidate monitoring still rejects stale candidate bytes.
            # Maintenance release admission uses its own selected live sources
            # and does not depend on an unrelated nonpublishing candidate.
            stale_candidates = copy.deepcopy(candidates)
            stale_candidates['groups'][last]['candidate_head'] = stale_anchor
            write_candidates(stale_candidates)
            targets.check_remote(original_registry, True, release_sources=selected)
            with self.assertRaisesRegex(ValueError, 'candidate shared file differs.*' + fixture):
                sync.compare(stale_candidates['groups'], original_registry['groups'],
                    lambda sha, path: subprocess.run(['git', '-C', str(source), 'show', sha + ':' + path],
                                                     check=True, capture_output=True).stdout, contract)
            write_candidates(after_candidates)
            git(source, 'update-ref', 'refs/heads/' + first_spec['branch'], stale_anchor)
            stale_plan = {first: {'source_branch': first_spec['branch'], 'commit': stale_anchor}}
            with self.assertRaisesRegex(ValueError, 'live release verifier differs.*' + fixture):
                targets.check_remote(after_registry, True, release_sources=stale_plan)
            git(source, 'update-ref', 'refs/heads/' + first_spec['branch'], first_live)
            self.assertEqual(git(source, 'show-ref', '--heads'), branches_before)


if __name__ == '__main__':
    unittest.main()

