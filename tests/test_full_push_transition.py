"""Exercise a one-group successor in memory. No test object is an owner merge."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import rehearsal_inputs as inputs
import validate_current_evidence as evidence
import verify_integrated_inventory as inventory


class FullPushTransitionTests(unittest.TestCase):
    directory = 'docs/version-consistency-1.0.0/current-validation/full-push-26-3/'
    attempts = inventory.BASE + 'current-validation/push-attempts-2026-12-27/hosted.json'
    head = 'afc1fdcae18adda4ea2a203d4603591a948c69c4'
    tree = '801814e350dd02c1e0776d58448da2bab4d21c95'
    base = 'c87a8fb11cbb065d16e203690735df6753fb3aaf'

    def setUp(self):
        def prior(name):
            return evidence.read(self.directory + 'previous-' + name + '.json')

        self.heads = prior('heads')['groups']
        self.registry = prior('registry')
        self.legacy = prior('legacy')
        self.selection = prior('evidence')
        self.versions = {g: list(r['minecraft']) for g, r in self.registry['groups'].items()}
        self.overlay = {}
        self.scripted(self.tree, [self.base, self.head])
        # No earlier push, build or audit can follow the successor by implication.
        self.selection['hosted_checks'] = {'state': 'pending'}
        self.selection['entrypoint_fixtures'] = {'state': 'pending'}

    def scripted(self, tree, parents):
        raw = ('tree ' + tree + '\n' + ''.join('parent ' + p + '\n' for p in parents) +
               '\nSynthetic test only\n').encode('ascii')
        self.commit = inputs.git_id(b'commit', raw)
        path = self.directory + 'merge.commit.json'
        self.overlay[path] = (json.dumps(raw.decode('ascii')) + '\n').encode('ascii')
        self.selection['integrated_selection'] = dict(record=path, sha256=hashlib.sha256(self.overlay[path]).hexdigest())
        self.heads['26.3'].update(previous_selected_head=self.base,
                                  previous_selected_tree='ae51c60a6828970f06e2a2cdea5571111add11a2',
                                  integrated_pr=211, integrated_pr_head=self.head,
                                  new_head=self.commit, new_tree=tree)
        self.registry['groups']['26.3']['integrated_commit'] = self.commit
        self.selection['groups']['26.3'] = dict(source_commit=self.commit, **{
            key: {'state': 'pending'} for key in ('build', 'static', 'runtime', 'security')})

    def blob(self, path):
        if path in self.overlay:
            return self.overlay[path]
        return evidence.read_blob(path)

    def load(self, path):
        if path == 'release/maintenance-targets.json':
            return self.registry
        if path == 'docs/legacy-candidate-evidence.json':
            return self.legacy
        return json.loads(self.blob(path))

    def validate(self, **kwargs):
        with patch.object(evidence, 'FULL_PUSH_MERGE', self.commit, create=True):
            return evidence.validate(self.heads, self.versions, self.selection, self.load, self.blob, **kwargs)

    def test_one_group_changes_without_promoting_predecessor_checks(self):
        pending = self.validate()
        self.assertCountEqual(pending, [g + ': runtime observations' for g in self.heads if g != '26.3'] +
                              ['26.3: build', '26.3: security inventory', 'packaged verifier entrypoint fixtures',
                               'hosted proposal CI', 'candidate rehearsal'])
        with patch.object(evidence, 'verify_migration', return_value=[]) as old:
            self.assertCountEqual(self.validate(rehearsal_archive=Path('historical.zip')), pending)
            old.assert_called_once()
            self.assertEqual(old.call_args.args[-1], Path('historical.zip'))

    def test_unpinned_commit_or_preview_never_satisfies_transition(self):
        for commit in (None, 'a' * 40, '6e0752e3240fd205e2128d219d8818e31e6ae516',
                       'a08c0e1c3e30a680e0601da14ccc10aa0f9bf0a3'):
            with self.subTest(commit=commit), patch.object(evidence, 'FULL_PUSH_MERGE', commit):
                with self.assertRaisesRegex(ValueError, 'owner merge'):
                    evidence.validate(self.heads, self.versions, self.selection, self.load, self.blob)

    def test_rejects_wrong_tree_missing_or_reordered_parents_and_unrelated_tip(self):
        for tree, parents in ((self.tree, [self.head]), (self.tree, [self.head, self.base]),
                              ('b' * 40, [self.base, self.head]), (self.tree, [self.base, 'a' * 40])):
            self.scripted(tree, parents)
            with self.subTest(tree=tree, parents=parents), self.assertRaisesRegex(ValueError, 'tree or parents'):
                self.validate()
        self.scripted(self.tree, [self.base, self.head])
        self.heads['1.21.11']['new_head'] = 'f' * 40
        with self.assertRaisesRegex(ValueError, 'head inventory'):
            self.validate()

    def test_legacy_monitors_registry_namespaces_and_versions_are_fixed(self):
        for name, row, key, replacement in [
                ('registry', self.registry['groups']['1.19.3'], 'integrated_commit', 'e' * 40),
                ('legacy', self.legacy['groups']['1.19.3'], 'monitoring', {}),
                ('versions', self.versions, '26.3', ['26.2']),
                ('namespace', self.heads['26.3'], 'namespace', 'intermediary'),
                ('review', self.heads['26.3'], 'integrated_pr_head', 'd' * 40),
                ('pr', self.heads['26.3'], 'integrated_pr', 196)]:
            with self.subTest(name=name), patch.dict(row, {key: replacement}):
                with self.assertRaisesRegex(ValueError, 'full push'):
                    self.validate()

    def test_retained_files_must_match_and_are_only_read_once(self):
        paths = {self.directory + 'previous-' + k + '.json' for k in ('legacy', 'heads', 'registry', 'evidence')}
        seen = set()
        original = self.blob

        def once(path):
            if path in paths:
                self.assertNotIn(path, seen)
                seen.add(path)
            return original(path)
        with patch.object(self, 'blob', once):
            self.validate()
        self.assertEqual(seen, paths)
        for path in paths:
            with self.subTest(path=path), patch.dict(self.overlay, {path: self.blob(path) + b'\n'}):
                with self.assertRaisesRegex(ValueError, 'full push predecessor'):
                    self.validate()
        path = self.directory + 'merge.commit.json'
        self.overlay[path] += b'\n'
        with self.assertRaisesRegex(ValueError, 'commit digest'):
            self.validate()
        self.selection['integrated_selection']['sha256'] = hashlib.sha256(self.overlay[path]).hexdigest()
        with self.assertRaisesRegex(ValueError, 'noncanonical commit encoding'):
            self.validate()
        self.overlay[path] = (json.dumps(json.loads(self.overlay[path]) + '\n') + '\n').encode('ascii')
        self.selection['integrated_selection']['sha256'] = hashlib.sha256(self.overlay[path]).hexdigest()
        with self.assertRaisesRegex(ValueError, 'commit object identity'):
            self.validate()

    def test_existing_static_and_hosted_bindings_cannot_move_to_changed_source(self):
        old = evidence.read(self.directory + 'previous-evidence.json')
        row = copy.deepcopy(old['groups']['26.3'])
        row['source_commit'] = self.commit
        with patch.dict(self.selection['groups'], {'26.3': row}):
            with self.assertRaisesRegex(ValueError, 'build record'):
                self.validate()
        with patch.dict(self.selection, {'hosted_checks': old['hosted_checks']}):
            with self.assertRaisesRegex(ValueError, 'successful completed push attempt required'):
                self.validate()
        # The attempt readback covers the twelve unchanged groups. The old
        # bounded 26.3 push is still bound to its predecessor, not the new tip.
        with patch.dict(self.selection, {'hosted_checks': dict(old['hosted_checks'], record=self.attempts)}):
            with self.assertRaisesRegex(ValueError, 'hosted check source'):
                self.validate()

    def test_official_26_3_fixture_cannot_be_dropped_or_borrowed_from_the_predecessor(self):
        fixtures = evidence.read(self.directory + 'previous-evidence.json')['entrypoint_fixtures']
        self.selection['entrypoint_fixtures'] = fixtures
        with self.assertRaisesRegex(ValueError, 'stale fixture source'):
            self.validate()
        record = evidence.read(fixtures['record'])
        for other in (None, record['entrypoints']['official']):
            with self.subTest(missing=other is None):
                self.overlay[fixtures['record']] = json.dumps(dict(record, additional_official=other)).encode()
                with self.assertRaisesRegex(ValueError, 'both official target fixtures'):
                    self.validate()

    def test_replay_of_the_490_old_matches_requires_a_valid_new_selection(self):
        def read(path):
            if path == inventory.BASE + 'current-heads.json':
                return json.dumps({'groups': self.heads}).encode()
            if path == inventory.BASE + 'current-evidence.json':
                return json.dumps(self.selection).encode()
            if path == 'release/maintenance-targets.json':
                return json.dumps(self.registry).encode()
            if path == 'docs/legacy-candidate-evidence.json':
                return json.dumps(self.legacy).encode()
            return self.blob(path)

        with patch.object(evidence, 'FULL_PUSH_MERGE', self.commit):
            self.assertEqual(inventory.verify(read), 490)
            self.selection['groups']['26.3']['source_commit'] = self.base
            with self.assertRaisesRegex(ValueError, 'obsolete current source'):
                inventory.verify(read)

    def test_live_selection_still_validates_the_archived_inventory(self):
        self.assertEqual(inventory.verify(evidence.read_blob), 490)
        live = evidence.read(evidence.MAINTENANCE_CI_ARCHIVE + 'previous-evidence.json')
        heads = evidence.read(evidence.MAINTENANCE_CI_ARCHIVE + 'previous-heads.json')['groups']
        pointer = live['integrated_selection']
        self.assertEqual(pointer['record'], evidence.FULL_PUSH_RECORD)
        commit = evidence.read(pointer['record']).encode('ascii')
        self.assertEqual(inputs.commit_source(commit, evidence.FULL_PUSH_MERGE),
                         (self.tree, [self.base, self.head]))
        original = evidence.read(self.attempts)['groups']
        hosted = evidence.read(live['hosted_checks']['record'])['groups']
        for group, row in hosted.items():
            inputs.integrated_push(group, heads[group], row)
            if group != '26.3':
                self.assertEqual(row, original[group])
        self.assertEqual(hosted['26.3']['run_id'], 52086343438)
        self.assertEqual(hosted['26.3']['run_attempt'], 1)
        for name, expected in evidence.FULL_PUSH_PREDECESSOR.items():
            raw = evidence.read_blob(self.directory + 'previous-' + name + '.json')
            self.assertEqual(hashlib.sha256(raw).hexdigest(), expected)

    def test_historical_replay_checks_the_original_gradle_auditor_and_release_tool(self):
        live_tools = ('scripts/audit_gradle_tool.py', 'scripts/release.py', 'scripts/release_github.py')
        archive_paths = [evidence.HISTORICAL_MIGRATION_SOURCES[name][0] for name in live_tools]
        # Replay the complete checkpoint before live Gradle follow-ups were added.
        prior = evidence.MAINTENANCE_CI_ARCHIVE + 'previous-'
        checkpoint = {inventory.BASE + 'current-heads.json': prior + 'heads.json',
                      inventory.BASE + 'current-evidence.json': prior + 'evidence.json',
                      evidence.REGISTRY: prior + 'registry.json', evidence.LEGACY: prior + 'legacy.json'}

        def changed_live_source(path):
            if path in live_tools:
                return b'new release tooling\n'
            return evidence.read_blob(checkpoint.get(path, path))

        self.assertEqual(inventory.verify(changed_live_source), 490)
        for archive in archive_paths:
            def changed_archive(path):
                raw = changed_live_source(path)
                return raw + b'\n' if path == archive else raw

            with self.subTest(archive=archive), self.assertRaisesRegex(
                    ValueError, 'retained historical migration source changed'):
                inventory.verify(changed_archive)

    def test_live_followups_reject_a_changed_gradle_auditor_before_replay(self):
        def changed_auditor(path):
            raw = evidence.read_blob(path)
            return raw + b'\n' if path == 'scripts/audit_gradle_tool.py' else raw

        with self.assertRaisesRegex(ValueError, 'follow-up Gradle auditor digest differs'):
            inventory.verify(changed_auditor)

    def test_full_push_identity_accepts_twelve_existing_sources_and_refuses_cross_attribution(self):
        known = evidence.read(self.directory + 'previous-heads.json')['groups']
        push = evidence.read(self.attempts)['groups']
        self.assertEqual(set(known), set(push))
        for group in known:
            if group == '26.3':
                with self.assertRaisesRegex(ValueError, 'full integrated product push'):
                    inputs.integrated_push(group, known[group], push[group])
            else:
                inputs.integrated_push(group, known[group], push[group])
        group = '1.21.11'
        good = push[group]
        for field, value in [('event', 'pull_request'), ('base_sha', self.base),
                            ('status', 'in_progress'), ('conclusion', 'failure'),
                            ('run_attempt', good['run_attempt'] + 1), ('run_id', good['run_id'] + 1)]:
            with self.subTest(key=field), self.assertRaises(ValueError):
                inputs.integrated_push(group, known[group], {**good, field: value})
        linux = good['checks']['ubuntu-latest']
        for field, value in [('name', linux['name']), ('archive', linux['archive']),
                            ('checkout_merge_sha', self.head), ('job_id', linux['job_id']),
                            ('run_attempt', True), ('url', linux['url'])]:
            changed = copy.deepcopy(good)
            changed['checks']['windows-latest'][field] = value
            with self.subTest(key=field), self.assertRaises(ValueError):
                inputs.integrated_push(group, known[group], changed)
        bad = copy.deepcopy(good)
        for field in ('archive', 'archive_sha256'):
            bad['checks']['windows-latest'][field] = linux[field]
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            inputs.integrated_push(group, known[group], bad)
