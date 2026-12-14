import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import git_fixture_env

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_shared_sync as sync
import export_legacy_verifier_contract as exporter
import verification_io


def record(revision=1):
    return {'schema': 1, 'revision': revision, 'source_commit': 'a' * 40,
            'files_sha256': {path: hashlib.sha256(path.encode()).hexdigest()
                            for path in sync.contract_paths(revision)}}


def write_contract(root, value, *, raw=None, selected_revision=None):
    raw = (json.dumps(value, indent=2) + '\n').encode() if raw is None else raw
    revision = value['revision'] if selected_revision is None else selected_revision
    path = root / 'release/verifier-contracts' / ('legacy-r' + str(revision) + '.json')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    pointer = {'schema': 1, 'revision': revision, 'sha256': hashlib.sha256(raw).hexdigest()}
    (root / 'release/legacy-verifier-contract.json').write_text(json.dumps(pointer))
    return path


class LegacyVerifierContractTests(unittest.TestCase):
    def test_checked_in_revision_has_the_complete_legacy_contract(self):
        current = sync.load_contract(ROOT)
        self.assertEqual(set(current['files_sha256']), set(sync.contract_paths(current['revision'])))
        self.assertIn('tests/fabric_mixin_fixture/FixtureProvider.java', current['files_sha256'])

    def test_historical_revisions_and_expanded_current_paths_remain_distinct(self):
        historical = json.loads((ROOT / 'release/verifier-contracts/legacy-r1.json').read_text())
        sync.validate_contract_record(historical)
        self.assertEqual(len(historical['files_sha256']), 49)
        revision_two = json.loads((ROOT / 'release/verifier-contracts/legacy-r2.json').read_text())
        sync.validate_contract_record(revision_two)
        self.assertEqual(len(revision_two['files_sha256']), 53)
        self.assertEqual(set(sync.contract_paths(2)), set(revision_two['files_sha256']))
        self.assertEqual(set(sync.contract_paths(2)) - set(historical['files_sha256']),
                         {'Build-Windows.bat', 'scripts/local_build.py', 'tests/test_local_build.py',
                          'tests/test_posix_runtime_ownership.py'})
        self.assertEqual(set(sync.contract_paths(3)) - set(revision_two['files_sha256']),
                         set(sync.ROUND_THREE_CONTRACT_PATHS))
        revision_three = json.loads((ROOT / 'release/verifier-contracts/legacy-r3.json').read_text())
        sync.validate_contract_record(revision_three)
        self.assertEqual(len(revision_three['files_sha256']), 63)
        self.assertEqual(set(sync.contract_paths(3)), set(revision_three['files_sha256']))
        self.assertEqual(set(sync.contract_paths(4)) - set(revision_three['files_sha256']),
                         set(sync.ROUND_FOUR_CONTRACT_PATHS))
        self.assertEqual(len(sync.contract_paths(4)), 67)
        revision_four = json.loads((ROOT / 'release/verifier-contracts/legacy-r4.json').read_text())
        sync.validate_contract_record(revision_four)
        self.assertEqual(set(sync.contract_paths(4)), set(revision_four['files_sha256']))
        self.assertEqual(set(sync.contract_paths(5)) - set(revision_four['files_sha256']),
                         set(sync.ROUND_FIVE_CONTRACT_PATHS))
        self.assertEqual(len(sync.contract_paths(5)), 70)
        revision_five = json.loads((ROOT / 'release/verifier-contracts/legacy-r5.json').read_text())
        sync.validate_contract_record(revision_five)
        self.assertEqual(set(sync.contract_paths(6)), set(revision_five['files_sha256']))
        self.assertEqual(sync.contract_paths(6), sync.contract_paths(5))
        self.assertEqual(sync.contract_paths(7), sync.contract_paths(6))
        self.assertEqual(sync.contract_paths(8), sync.contract_paths(7))
        self.assertEqual(len(sync.contract_paths(9)), 75)
        self.assertEqual(sync.contract_paths(10), sync.contract_paths(9))
        self.assertEqual(sync.contract_paths(11), sync.contract_paths(10))
        self.assertEqual(sync.contract_paths(12), sync.contract_paths(11))
        for revision in (11, 12):
            current = json.loads((ROOT / ('release/verifier-contracts/legacy-r%d.json' % revision)).read_text())
            sync.validate_contract_record(current)
            self.assertEqual(set(sync.contract_paths(revision)), set(current['files_sha256']))
        self.assertEqual(set(sync.contract_paths(9)) - set(sync.contract_paths(8)),
                         set(sync.ROUND_NINE_CONTRACT_PATHS))
        for revision in range(2, 13):
            sync.validate_contract_record(record(revision))
            for path in sync.FOLLOWUP_CONTRACT_PATHS:
                changed = record(revision)
                del changed['files_sha256'][path]
                with self.subTest(revision=revision, path=path), \
                        self.assertRaisesRegex(ValueError, 'every required shared and legacy fixture path'):
                    sync.validate_contract_record(changed)
        changed = record()
        changed['files_sha256']['Build-Windows.bat'] = 'a' * 64
        with self.assertRaisesRegex(ValueError, 'every required shared and legacy fixture path'):
            sync.validate_contract_record(changed)
        for revision in (1, 2):
            for path in sync.ROUND_THREE_CONTRACT_PATHS:
                changed = record(revision)
                changed['files_sha256'][path] = 'a' * 64
                with self.subTest(revision=revision, path=path), self.assertRaises(ValueError):
                    sync.validate_contract_record(changed)
        for revision in (1, 2, 3):
            for path in sync.ROUND_FOUR_CONTRACT_PATHS:
                changed = record(revision)
                changed['files_sha256'][path] = 'a' * 64
                with self.subTest(revision=revision, path=path), self.assertRaises(ValueError):
                    sync.validate_contract_record(changed)
        for path in sync.ROUND_FOUR_CONTRACT_PATHS:
            changed = record(4)
            del changed['files_sha256'][path]
            with self.subTest(missing=path), self.assertRaises(ValueError):
                sync.validate_contract_record(changed)
        for revision in (1, 2, 3, 4):
            for path in sync.ROUND_FIVE_CONTRACT_PATHS:
                changed = record(revision)
                changed['files_sha256'][path] = 'a' * 64
                with self.subTest(revision=revision, path=path), self.assertRaises(ValueError):
                    sync.validate_contract_record(changed)
        for path in sync.ROUND_FIVE_CONTRACT_PATHS:
            changed = record(5)
            del changed['files_sha256'][path]
            with self.subTest(missing=path), self.assertRaises(ValueError):
                sync.validate_contract_record(changed)
        for path in sync.ROUND_NINE_CONTRACT_PATHS:
            changed = record(9)
            del changed['files_sha256'][path]
            with self.subTest(missing=path), self.assertRaises(ValueError):
                sync.validate_contract_record(changed)
            for revision in range(1, 9):
                changed = record(revision)
                changed['files_sha256'][path] = 'a' * 64
                with self.subTest(revision=revision, unexpected=path), self.assertRaises(ValueError):
                    sync.validate_contract_record(changed)
        with self.assertRaisesRegex(ValueError, 'invalid verifier contract revision'):
            sync.contract_paths(13)

    def test_record_tampering_or_missing_selection_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            current = record()
            path = write_contract(root, current)
            self.assertEqual(sync.load_contract(root), current)
            # A substituted provenance SHA is still a record-byte change even
            # when the verifier hashes themselves are left untouched.
            substituted = {**current, 'source_commit': 'b' * 40}
            path.write_text(json.dumps(substituted))
            with self.assertRaisesRegex(ValueError, 'revision hash mismatch'):
                sync.load_contract(root)
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                sync.load_contract(root)
            (root / 'release/legacy-verifier-contract.json').unlink()
            with self.assertRaises(FileNotFoundError):
                sync.load_contract(root)

    def test_selection_and_record_revision_must_match(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_contract(root, record(2), selected_revision=1)
            with self.assertRaisesRegex(ValueError, 'revision differs from selection'):
                sync.load_contract(root)
            for value in (True, 0, '1', '../other'):
                with self.subTest(revision=value):
                    pointer = {'schema': 1, 'revision': value, 'sha256': 'a' * 64}
                    (root / 'release/legacy-verifier-contract.json').write_text(json.dumps(pointer))
                    with self.assertRaisesRegex(ValueError, 'invalid verifier contract selection'):
                        sync.load_contract(root)

    def test_contract_cannot_omit_fixtures_or_add_unapproved_adapter_paths(self):
        for path, add in (('tests/fabric_mixin_fixture/FixtureProvider.java', False),
                          ('scripts/game_linkage.py', False), ('tests/other_namespace_adapter.py', True)):
            value = record()
            if add:
                value['files_sha256'][path] = 'a' * 64
            else:
                del value['files_sha256'][path]
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'every required shared and legacy fixture path'):
                sync.validate_contract_record(value)

    def test_schema_and_digest_values_are_strict(self):
        changes = [('schema', True), ('schema', 2), ('revision', False), ('revision', 0),
                   ('source_commit', 'HEAD'), ('source_commit', '0' * 40), ('source_commit', 'A' * 40)]
        for key, replacement in changes:
            with self.subTest(key=key, replacement=replacement), self.assertRaises(ValueError):
                sync.validate_contract_record({**record(), key: replacement})
        for digest in ('a' * 63, 'A' * 64, True):
            value = record()
            value['files_sha256'][sync.contract_paths(1)[0]] = digest
            with self.subTest(digest=digest), self.assertRaisesRegex(ValueError, 'file digest'):
                sync.validate_contract_record(value)
        with self.assertRaisesRegex(ValueError, 'record fields'):
            sync.validate_contract_record({**record(), 'approved': True})

    def test_duplicate_record_or_selection_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw = json.dumps(record()).replace('"schema": 1', '"schema": 1, "schema": 1').encode()
            write_contract(root, record(), raw=raw)
            with self.assertRaisesRegex(ValueError, 'duplicate verifier contract key'):
                sync.load_contract(root)
            write_contract(root, record())
            pointer = root / 'release/legacy-verifier-contract.json'
            pointer.write_text(pointer.read_text().replace('"revision": 1', '"revision": 1, "revision": 1'))
            with self.assertRaisesRegex(ValueError, 'duplicate verifier contract key'):
                sync.load_contract(root)
            value = record()
            path = sync.contract_paths(1)[0]
            pair = json.dumps(path) + ': ' + json.dumps(value['files_sha256'][path])
            raw = json.dumps(value).replace(pair, pair + ', ' + pair).encode()
            write_contract(root, value, raw=raw)
            with self.assertRaisesRegex(ValueError, 'duplicate verifier contract key'):
                sync.load_contract(root)


class LegacyVerifierContractExportTests(unittest.TestCase):
    def setUp(self):
        git_fixture_env.isolate(self)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'source'
        self.repo.mkdir()
        self.git('init', '--quiet')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        for path in sync.CONTRACT_PATHS:
            file = self.repo / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(path.encode())
        self.git('add', '.')
        self.git('update-index', '--chmod=+x', 'scripts/game_linkage.py')
        self.git('commit', '--quiet', '-m', 'immutable contract source')
        self.commit = self.git('rev-parse', 'HEAD')

    def git(self, *args, **kwargs):
        return subprocess.run(['git', '-C', str(self.repo), *args], check=True,
                              capture_output=True, text=True, **kwargs).stdout.strip()

    def test_exact_commit_export_preserves_existing_records_and_requires_explicit_activation(self):
        output = self.root / 'coordinator'
        old_bytes = {}
        for revision in (1, 2, 3, 4, 5):
            path = write_contract(output, record(revision))
            old_bytes[path] = path.read_bytes()
        pointer = output / 'release/legacy-verifier-contract.json'
        old_pointer = pointer.read_bytes()
        # Worktree changes cannot change what the immutable source says.
        (self.repo / 'scripts/game_linkage.py').write_text('uncommitted product changes\n')
        selection = exporter.export_record(self.repo, self.commit, 6, output)
        self.assertEqual(pointer.read_bytes(), old_pointer)
        for path, raw in old_bytes.items():
            self.assertEqual(path.read_bytes(), raw)
        pointer.write_text(json.dumps(selection))
        exported = sync.load_contract(output)
        self.assertEqual(exported['revision'], 6)
        self.assertEqual(exported['source_commit'], self.commit)
        self.assertEqual(exported['files_sha256'], record(6)['files_sha256'])
        path = output / 'release/verifier-contracts/legacy-r6.json'
        exact = path.read_bytes()
        with self.assertRaises(FileExistsError):
            exporter.export_record(self.repo, self.commit, 6, output)
        self.assertEqual(path.read_bytes(), exact)

    def test_exporter_requires_only_the_files_for_the_requested_revision(self):
        for path in sync.FOLLOWUP_CONTRACT_PATHS:
            self.git('rm', '--quiet', path)
        self.git('commit', '--quiet', '-m', 'historical source before local build contract')
        historical = self.git('rev-parse', 'HEAD')
        self.assertEqual(exporter.build_record(self.repo, historical, 1)['files_sha256'],
                         record(1)['files_sha256'])
        for revision in (2, 3, 4, 5, 6, 7, 8, 9, 10):
            with self.subTest(revision=revision), self.assertRaisesRegex(ValueError, 'canonical path'):
                exporter.build_record(self.repo, historical, revision)

    def test_revision_three_export_does_not_require_revision_four_additions(self):
        for path in sync.ROUND_FOUR_CONTRACT_PATHS:
            self.git('rm', '--quiet', path)
        self.git('commit', '--quiet', '-m', 'historical source before lineage and artifact selection controls')
        historical = self.git('rev-parse', 'HEAD')
        self.assertEqual(exporter.build_record(self.repo, historical, 3)['files_sha256'],
                         record(3)['files_sha256'])
        with self.assertRaisesRegex(ValueError, 'canonical path'):
            exporter.build_record(self.repo, historical, 4)

    def test_revision_four_export_does_not_require_revision_five_additions(self):
        for path in sync.ROUND_FIVE_CONTRACT_PATHS:
            self.git('rm', '--quiet', path)
        self.git('commit', '--quiet', '-m', 'historical source before Windows process ownership')
        historical = self.git('rev-parse', 'HEAD')
        self.assertEqual(exporter.build_record(self.repo, historical, 4)['files_sha256'],
                         record(4)['files_sha256'])
        with self.assertRaisesRegex(ValueError, 'canonical path'):
            exporter.build_record(self.repo, historical, 5)

    def test_revision_eight_export_keeps_its_original_paths_when_revision_nine_expands(self):
        self.assertEqual(exporter.build_record(self.repo, self.commit, 9)['files_sha256'],
                         record(9)['files_sha256'])
        for path in sync.ROUND_NINE_CONTRACT_PATHS:
            self.git('rm', '--quiet', path)
        self.git('commit', '--quiet', '-m', 'historical source before explicit movement and export binding')
        historical = self.git('rev-parse', 'HEAD')
        self.assertEqual(exporter.build_record(self.repo, historical, 8)['files_sha256'],
                         record(8)['files_sha256'])
        with self.assertRaisesRegex(ValueError, 'canonical path'):
            exporter.build_record(self.repo, historical, 9)

    def test_missing_tree_and_symlink_sources_fail_before_record_creation(self):
        for revision, kind in ((revision, kind) for revision in (1, 2, 3, 4, 5, 6, 7)
                               for kind in ('missing', 'tree', 'symlink')):
            path = sync.contract_paths(revision)[0]
            with self.subTest(revision=revision, kind=kind):
                self.git('reset', '--hard', '--quiet', self.commit)
                self.git('clean', '-fdq')
                self.git('rm', '--quiet', path)
                if kind == 'tree':
                    child = self.repo / path / 'child.txt'
                    child.parent.mkdir(parents=True)
                    child.write_text('not a canonical file\n')
                    self.git('add', '.')
                elif kind == 'symlink':
                    blob = self.git('hash-object', '-w', '--stdin', input='elsewhere')
                    self.git('update-index', '--add', '--cacheinfo', '120000,' + blob + ',' + path)
                self.git('commit', '--quiet', '-m', kind + ' canonical path')
                source = self.git('rev-parse', 'HEAD')
                with self.assertRaisesRegex(ValueError, 'canonical path'):
                    exporter.export_record(self.repo, source, revision, self.root / 'output')
                self.assertFalse((self.root / ('output/release/verifier-contracts/legacy-r' +
                                              str(revision) + '.json')).exists())

    def test_tags_and_symbolic_refs_cannot_substitute_for_an_exact_commit(self):
        for source in ('HEAD', 'main', '0' * 40):
            with self.subTest(source=source), self.assertRaises(ValueError):
                exporter.build_record(self.repo, source, 1)
        self.git('tag', '-a', 'annotated', '-m', 'tag object is not a commit')
        tag = self.git('rev-parse', 'annotated')
        with self.assertRaisesRegex(ValueError, 'exact commit'):
            exporter.build_record(self.repo, tag, 1)

    def test_export_ignores_inherited_repository_and_index_selectors(self):
        sentinel = self.root / 'sentinel'
        subprocess.run(['git', 'init', '--quiet', str(sentinel)], check=True)
        before = (sentinel / '.git/config').read_bytes()
        with patch.dict(os.environ, {'GIT_DIR': str(sentinel / '.git'),
                'GIT_WORK_TREE': str(sentinel), 'GIT_COMMON_DIR': str(sentinel / '.git'),
                'GIT_INDEX_FILE': str(sentinel / '.git/index'),
                'GIT_OBJECT_DIRECTORY': str(sentinel / '.git/objects'),
                'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.bare', 'GIT_CONFIG_VALUE_0': 'true'}):
            value = exporter.build_record(self.repo, self.commit, 1)
        self.assertEqual(value['files_sha256'], record()['files_sha256'])
        self.assertEqual((sentinel / '.git/config').read_bytes(), before)
        self.assertFalse((sentinel / '.git/index').exists())

    def test_partial_clone_export_never_fetches_a_missing_promisor_blob(self):
        self.git('config', 'uploadpack.allowFilter', 'true')
        partial = self.root / 'partial'
        subprocess.run(['git', 'clone', '--quiet', '--filter=blob:none', '--no-checkout',
                        self.repo.as_uri(), str(partial)], check=True, capture_output=True)
        first_path = sync.CONTRACT_PATHS[0]
        blob = self.git('rev-parse', self.commit + ':' + first_path)
        command = ['git', '-C', str(partial), 'cat-file', '-e', blob]
        missing = subprocess.run(command, env=verification_io.git_environment(), capture_output=True)
        self.assertNotEqual(missing.returncode, 0)
        trace = self.root / 'trace.jsonl'
        with patch.dict(os.environ, {'GIT_TRACE2_EVENT': str(trace)}), \
                self.assertRaises(subprocess.CalledProcessError):
            exporter.build_record(partial, self.commit, 2)
        events = [json.loads(line) for line in trace.read_text().splitlines()]
        self.assertFalse(any(event.get('event') == 'child_start' and 'fetch' in event.get('argv', [])
                             for event in events))
        self.assertNotEqual(subprocess.run(command, env=verification_io.git_environment(),
                                           capture_output=True).returncode, 0)
        # A control using ordinary Git can fetch the same real local origin.
        allowed = dict(os.environ, GIT_NO_LAZY_FETCH='0', GIT_ALLOW_PROTOCOL='file')
        self.assertEqual(subprocess.run(command, env=allowed, capture_output=True).returncode, 0)

    def test_failed_contract_publication_leaves_no_revision_and_can_retry(self):
        output = self.root / 'coordinator'
        path = output / 'release/verifier-contracts/legacy-r2.json'
        with patch.object(verification_io.os, 'fsync', side_effect=OSError('injected storage failure')), \
                self.assertRaises(OSError):
            exporter.export_record(self.repo, self.commit, 2, output)
        self.assertFalse(path.exists())
        self.assertEqual(len(list(path.parent.glob('.legacy-r2.json.*.tmp'))), 1)
        exporter.export_record(self.repo, self.commit, 2, output)
        self.assertTrue(path.is_file())

    def test_committed_contract_selection_stays_copyable_with_retained_staging(self):
        output = self.root / 'coordinator'
        path = output / 'release/verifier-contracts/legacy-r2.json'
        argv = ['export', '--repo', str(self.repo), '--source-commit', self.commit,
                '--revision', '2', '--output-root', str(output)]
        stdout, stderr = StringIO(), StringIO()
        with patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', stdout), \
                patch.object(sys, 'stderr', stderr), \
                patch.object(Path, 'unlink', side_effect=OSError('injected cleanup failure')) as unlink:
            self.assertEqual(exporter.main(), 0)
        unlink.assert_not_called()
        selection = json.loads(stdout.getvalue().split('\n', 1)[1])
        self.assertEqual(set(selection), {'schema', 'revision', 'sha256'})
        self.assertEqual(selection['sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        (output / 'release/legacy-verifier-contract.json').write_text(json.dumps(selection))
        loaded = sync.load_contract(output)
        self.assertEqual(loaded['source_commit'], self.commit)
        self.assertEqual(loaded['files_sha256'], record(2)['files_sha256'])
        status = json.loads(stderr.getvalue().split('Verification publication status: ', 1)[1])
        self.assertEqual(status['state'], 'committed')
        self.assertIs(status['staging_cleanup_confirmed'], False)
        self.assertTrue(Path(status['staging_path']).samefile(path))
        original = path.read_bytes()
        with self.assertRaises(FileExistsError):
            exporter.export_record(self.repo, self.commit, 2, output)
        self.assertEqual(path.read_bytes(), original)

    def test_uncertain_contract_link_preserves_output_without_selection(self):
        output = self.root / 'coordinator'
        path = output / 'release/verifier-contracts/legacy-r2.json'
        argv = ['export', '--repo', str(self.repo), '--source-commit', self.commit,
                '--revision', '2', '--output-root', str(output)]
        real_link = verification_io.os.link
        def uncertain_link(source, target):
            real_link(source, target)
            raise OSError('injected uncertain contract link')
        stdout, stderr = StringIO(), StringIO()
        with patch.object(sys, 'argv', argv), patch.object(sys, 'stdout', stdout), \
                patch.object(sys, 'stderr', stderr), patch.object(verification_io.os, 'link', uncertain_link):
            self.assertEqual(exporter.main(), 1)
        self.assertEqual(stdout.getvalue(), '')
        self.assertEqual(json.loads(path.read_bytes())['source_commit'], self.commit)
        self.assertIn('"state": "unknown"', stderr.getvalue())
        self.assertIn('injected uncertain contract link', stderr.getvalue())
        self.assertEqual(len(list(path.parent.glob('.legacy-r2.json.*.tmp'))), 1)

    def test_replace_refs_cannot_relabel_replacement_bytes_with_the_original_commit(self):
        path = 'scripts/game_linkage.py'
        (self.repo / path).write_text('replacement verifier bytes\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'replacement object')
        replacement = self.git('rev-parse', 'HEAD')
        self.git('replace', self.commit, replacement)
        self.assertEqual(self.git('show', self.commit + ':' + path), 'replacement verifier bytes')
        before = self.git('show-ref')
        exported = exporter.build_record(self.repo, self.commit, 1)
        self.assertEqual(exported['source_commit'], self.commit)
        self.assertEqual(exported['files_sha256'][path], hashlib.sha256(path.encode()).hexdigest())
        self.assertEqual(self.git('show-ref'), before)


if __name__ == '__main__':
    unittest.main()
