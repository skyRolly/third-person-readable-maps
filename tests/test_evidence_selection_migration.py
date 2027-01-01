"""Check that the coordinated cut cannot relabel prior ordinary evidence."""
import copy
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import evidence_selection_migration as cut
from rehearsal_inputs import decode, json_bytes, sha256
import validate_current_evidence as current


ARCHIVE = current.INTEGRATED_ARCHIVE


class EvidenceSelectionMigrationTests(unittest.TestCase):
    def setUp(self):
        self.heads = current.read(ARCHIVE + 'previous-heads.json')['groups']
        self.selection = current.read(ARCHIVE + 'previous-evidence.json')
        self.legacy = current.read(ARCHIVE + 'previous-legacy.json')['groups']
        maintenance = current.read(ARCHIVE + 'previous-registry.json')['groups']
        self.versions = {**{g: v['versions'] for g, v in self.legacy.items()},
                         **{g: v['minecraft'] for g, v in maintenance.items()}}
        self.overlay = {}

    def blob(self, path):
        if path in self.overlay:
            return self.overlay[path]
        if path == 'docs/legacy-candidate-evidence.json':
            path = ARCHIVE + 'previous-legacy.json'
        return current.read_blob(path)

    def read(self, path):
        return decode(self.blob(path))

    def validate(self, *, archive=None):
        return current.validate(self.heads, self.versions, self.selection, self.read, self.blob,
                                rehearsal_archive=archive)

    def replace_selected_record(self, name, data):
        """Recompute mutable hashes to test the source and role validations."""
        file = cut.path(name)
        self.overlay[file] = json_bytes(data)
        pointer = self.selection['migration']
        index = self.read(pointer['record'])
        index['selected_files'][name] = sha256(self.overlay[file])
        self.overlay[pointer['record']] = json_bytes(index)
        pointer['sha256'] = sha256(self.overlay[pointer['record']])

    def test_migration_schema_requires_an_integer_even_after_repinning(self):
        pointer = self.selection['migration']
        original = self.read(pointer['record'])
        for invalid in (True, 1.0, '1', False):
            with self.subTest(schema=invalid):
                changed = dict(original, schema=invalid)
                self.overlay[pointer['record']] = json_bytes(changed)
                pointer['sha256'] = sha256(self.overlay[pointer['record']])
                with self.assertRaisesRegex(ValueError, 'invalid selection migration baseline or controlled archive identity'):
                    self.validate()


    def test_public_records_are_consistent_with_explicit_pending_scopes(self):
        pending = set(self.validate())
        self.assertIn('controlled replay archive and original receipts', pending)
        self.assertIn('adjacent-version negative controls', pending)
        self.assertNotIn('packaged verifier entrypoint fixtures', pending)
        for group in self.heads:
            self.assertIn(f'{group}: runtime observations', pending)
            self.assertIn(f'{group}: security inventory', pending)
            if group in self.legacy:
                self.assertIn(f'{group}: monitoring on selected source', pending)
        self.assertEqual(len(pending), 38)
        self.assertIs(self.selection['authorizes_release'], False)

    def test_replacing_rehearsal_without_current_build_and_hosted_selection_fails(self):
        old = self.read(cut.path('predecessor-evidence.json'))
        old['candidate_rehearsal'] = self.selection['candidate_rehearsal']
        old['migration'] = self.selection['migration']
        self.selection = old
        self.heads = self.read(cut.path('predecessor-heads.json'))['groups']
        with self.assertRaisesRegex(ValueError, 'hosted records do not match'):
            self.validate()

    def test_wrong_tree_and_wrong_artifact_are_rejected(self):
        group = '26.3'
        self.heads[group]['new_tree'] = 'd' * 40
        with self.assertRaisesRegex(ValueError, 'migrated source, tree or ref mismatch'):
            self.validate()
        self.heads[group] = current.read(ARCHIVE + 'previous-heads.json')['groups'][group]
        self.selection['groups'][group]['build']['artifact_sha256'] = 'a' * 64
        with self.assertRaisesRegex(ValueError, 'build record does not match source and artifact'):
            self.validate()

    def test_mislabeling_maintenance_push_cannot_be_rehashed_into_pr_integration(self):
        hosted = self.read(cut.path('hosted-checks.json'))
        self.heads['1.21.11']['pr'] = 92
        with self.assertRaisesRegex(ValueError, 'selected PR identity mismatch'):
            self.validate()
        self.heads['1.21.11']['pr'] = None
        product = hosted['groups']['1.21.11']
        product['integration'] = copy.deepcopy(product['builds'])
        product['integration']['linux']['event'] = 'pull_request'
        product['integration']['linux']['role'] = 'pr-integration'
        self.replace_selected_record('hosted-checks.json', hosted)
        with self.assertRaisesRegex(ValueError, 'hosted records do not match'):
            self.validate()

    def test_successful_legacy_windows_build_does_not_establish_api_coverage(self):
        records = self.read(cut.path('static.json'))
        hosted = self.read(cut.path('hosted-checks.json'))
        group = '1.14-1.14.4'
        row = next(r.copy() for r in records['results'] if r['group'] == group)
        row['hosted_job'] = cut.job_binding(hosted['groups'][group]['builds']['windows'])
        records['windows_results'].append(row)
        self.replace_selected_record('static.json', records)
        with self.assertRaisesRegex(ValueError, 'windows: static job, version or artifact mismatch'):
            self.validate()

    def test_immutable_predecessor_cannot_be_replaced_by_repinning(self):
        predecessor = self.read(cut.path('predecessor-evidence.json'))
        predecessor['groups']['1.14-1.14.4']['security'] = {'state': 'pending'}
        self.replace_selected_record('predecessor-evidence.json', predecessor)
        with self.assertRaisesRegex(ValueError, 'predecessor snapshots must retain their original digests'):
            self.validate()

    def test_static_excerpts_must_match_the_selected_platform_inventory_and_hashes(self):
        records = self.read(cut.path('static.json'))
        original_logs = self.read(cut.path('validation-logs.json'))
        products = self.read(cut.path('hosted-checks.json'))['groups']
        cut.validate_static(records, original_logs, products)

        for log_key, platform in (('static', 'linux'), ('static_windows', 'windows')):
            for alter in (False, True):
                with self.subTest(platform=platform, alter=alter):
                    logs = copy.deepcopy(original_logs)
                    version = next(iter(logs[log_key]))
                    if alter:
                        logs[log_key][version] += 'different observation\n'
                        expected = 'excerpt integrity mismatch'
                    else:
                        # Leave the selected excerpt intact and add an unobserved version.
                        logs[log_key]['0.0.0'] = logs[log_key][version]
                        expected = 'observations differ'
                    with self.assertRaisesRegex(ValueError, f'{platform}: static {expected}'):
                        cut.validate_static(records, logs, products)


    def test_retained_adapter_bytes_are_immutable(self):
        path = 'docs/version-consistency-1.0.0/replay-sources-2026-12-19/evidence_selection_migration.py.txt'
        self.overlay[path] = self.blob(path) + b'\n'
        with self.assertRaisesRegex(ValueError, 'retained historical migration source changed: scripts/evidence_selection_migration.py'):
            self.validate()

    def test_replay_recipe_drift_remains_invalid(self):
        self.overlay['.github/workflows/release.yml'] = self.blob('.github/workflows/release.yml') + b'\n'
        with self.assertRaisesRegex(ValueError, 'coordinator code changed: .github/workflows/release.yml'):
            self.validate()

    def test_launcher_archive_is_json_and_cannot_be_discovered_as_pip_input(self):
        archive, _ = current.HISTORICAL_MIGRATION_SOURCES['release/minecraft-runtime-requirements.json']
        path = ROOT / archive
        # Dependabot tried to parse the historical JSON as a requirements file.
        self.assertEqual(list(path.parent.glob('*requirements*.txt')), [])
        self.assertEqual(path.suffix, '.json')
        self.assertEqual(len(self.read(archive)['versions']), 48)

    def test_archived_migration_sources_remain_bound_to_the_original_evidence(self):
        for original, (archive, digest) in current.HISTORICAL_MIGRATION_SOURCES.items():
            with self.subTest(original=original):
                self.assertEqual(sha256(self.blob(archive)), digest)
                self.overlay[archive] = self.blob(archive) + b'\n'
                with self.assertRaisesRegex(ValueError, 'retained historical migration source changed'):
                    self.validate()
                del self.overlay[archive]

    def test_controlled_archive_is_pinned(self):
        with TemporaryDirectory() as temp:
            archive = Path(temp) / 'unverified.zip'
            archive.write_bytes(b'not the retained archive')
            with self.assertRaisesRegex(ValueError, 'controlled original archive: SHA-256 mismatch'):
                self.validate(archive=archive)

    def test_pending_rehearsal_cannot_be_substituted_for_the_genuine_record(self):
        self.selection['candidate_rehearsal'] = {'state': 'pending'}
        with self.assertRaisesRegex(ValueError, 'exact genuine version 2 rehearsal'):
            self.validate()


if __name__ == '__main__':
    unittest.main()
