import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import git_fixture_env

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_shared_sync as sync
import export_legacy_verifier_contract as exporter


def record(revision=1):
    return {'schema': 1, 'revision': revision, 'source_commit': 'a' * 40,
            'files_sha256': {path: hashlib.sha256(path.encode()).hexdigest() for path in sync.CONTRACT_PATHS}}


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
        self.assertEqual(set(current['files_sha256']), set(sync.shared.SHARED) | set(sync.CANDIDATE_ONLY))
        self.assertIn('tests/fabric_mixin_fixture/FixtureProvider.java', current['files_sha256'])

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
            value['files_sha256'][sync.CONTRACT_PATHS[0]] = digest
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
            path = sync.CONTRACT_PATHS[0]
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
        current = record()
        old_path = write_contract(output, current)
        old_bytes = old_path.read_bytes()
        pointer = output / 'release/legacy-verifier-contract.json'
        old_pointer = pointer.read_bytes()
        # Worktree changes cannot change what the immutable source says.
        (self.repo / 'scripts/game_linkage.py').write_text('uncommitted product changes\n')
        selection = exporter.export_record(self.repo, self.commit, 2, output)
        self.assertEqual(pointer.read_bytes(), old_pointer)
        self.assertEqual(old_path.read_bytes(), old_bytes)
        pointer.write_text(json.dumps(selection))
        exported = sync.load_contract(output)
        self.assertEqual(exported['revision'], 2)
        self.assertEqual(exported['source_commit'], self.commit)
        self.assertEqual(exported['files_sha256'], current['files_sha256'])
        path = output / 'release/verifier-contracts/legacy-r2.json'
        exact = path.read_bytes()
        with self.assertRaises(FileExistsError):
            exporter.export_record(self.repo, self.commit, 2, output)
        self.assertEqual(path.read_bytes(), exact)

    def test_missing_tree_and_symlink_sources_fail_before_record_creation(self):
        path = sync.CONTRACT_PATHS[0]
        for kind in ('missing', 'tree', 'symlink'):
            with self.subTest(kind=kind):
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
                    exporter.export_record(self.repo, source, 2, self.root / 'output')
                self.assertFalse((self.root / 'output/release/verifier-contracts/legacy-r2.json').exists())

    def test_tags_and_symbolic_refs_cannot_substitute_for_an_exact_commit(self):
        for source in ('HEAD', 'main', '0' * 40):
            with self.subTest(source=source), self.assertRaises(ValueError):
                exporter.build_record(self.repo, source, 1)
        self.git('tag', '-a', 'annotated', '-m', 'tag object is not a commit')
        tag = self.git('rev-parse', 'annotated')
        with self.assertRaisesRegex(ValueError, 'exact commit'):
            exporter.build_record(self.repo, tag, 1)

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
