import copy
import hashlib
import json
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import validate_current_evidence as evidence
import verify_integrated_inventory as inventory

class IntegratedSelectionTests(unittest.TestCase):
    def setUp(self):
        # Keep the December 27 regression cases on their original inputs.
        self.heads = evidence.read(evidence.FULL_PUSH_ARCHIVE + 'previous-heads.json')['groups']
        self.selection = evidence.read(evidence.FULL_PUSH_ARCHIVE + 'previous-evidence.json')
        registry = evidence.read(evidence.FULL_PUSH_ARCHIVE + 'previous-registry.json')
        self.versions = {g: r['minecraft'] for g, r in registry['groups'].items()}
        self.overlay = {}

    def blob(self, name):
        if name in self.overlay:
            return self.overlay[name]
        if name == evidence.LEGACY:
            return evidence.read_blob(evidence.FULL_PUSH_ARCHIVE + 'previous-legacy.json')
        return evidence.read_blob(name)

    def live_blob(self, name):
        return self.overlay[name] if name in self.overlay else evidence.read_blob(name)

    def validate(self):
        return evidence.validate(self.heads, self.versions, self.selection, self.historical, self.blob)

    def historical(self, path, reader=None):
        if path == 'release/maintenance-targets.json':
            return evidence.read(evidence.FULL_PUSH_ARCHIVE + 'previous-registry.json')
        return json.loads((reader or self.blob)(path))

    def successor(self):
        record = self.selection['integrated_selection']['record']
        self.assertEqual(record, evidence.ACTIONS_ARCHIVE + 'integration.json')
        return json.loads(self.blob(record))

    def set_record(self, index):
        pointer = self.selection['integrated_selection']
        raw = json.dumps(index).encode()
        self.overlay[pointer['record']] = raw
        pointer['sha256'] = hashlib.sha256(raw).hexdigest()

    def test_successor_uses_the_hashed_predecessor_bytes_for_nested_validation(self):
        index = self.successor()
        paths = {spec['path'] for spec in index['predecessor'].values()}
        paths.add(evidence.INTEGRATED_ARCHIVE + 'integration.json')
        seen = set()

        def read_once(path):
            if path in paths:
                self.assertNotIn(path, seen, 'reopened a checked historical input')
                seen.add(path)
            return self.blob(path)

        pending = evidence.validate(self.heads, self.versions, self.selection,
                                    lambda path: self.historical(path, read_once), read_once)
        self.assertEqual(seen, paths)
        self.assertIn('candidate rehearsal', pending)

    def test_successor_rejects_rehashed_predecessor_or_wrong_parent(self):
        index = self.successor()
        for name, spec in index['predecessor'].items():
            with self.subTest(name=name):
                changed = copy.deepcopy(index)
                original = self.blob(spec['path'])
                self.overlay[spec['path']] = original + b'\n'
                changed['predecessor'][name]['sha256'] = hashlib.sha256(original + b'\n').hexdigest()
                self.set_record(changed)
                with self.assertRaisesRegex(ValueError, 'unexpected actions predecessor'):
                    self.validate()
                self.overlay[spec['path']] = original
        index['groups']['1.19.3']['parents'][0] = 'd' * 40
        self.set_record(index)
        with self.assertRaisesRegex(ValueError, 'successor base differs'):
            self.validate()

    def test_successor_retains_original_candidate_provenance_and_all_monitors(self):
        index = self.successor()
        path = 'docs/legacy-candidate-evidence.json'
        legacy = json.loads(self.blob(path))
        row = index['groups']['1.19.3']
        self.assertIn('candidate rehearsal', self.validate())
        for key, replacement in [('candidate_head', row['head']),
                                 ('pull_request', 'https://github.com/skyRolly/third-person-readable-maps/pull/' + str(row['pr']))]:
            with self.subTest(key=key):
                changed = copy.deepcopy(legacy)
                changed['groups']['1.19.3'][key] = replacement
                self.overlay[path] = json.dumps(changed).encode()
                with self.assertRaisesRegex(ValueError, 'historical candidate identity'):
                    self.validate()
        del legacy['groups']['1.19.3']
        self.overlay[path] = json.dumps(legacy).encode()
        with self.assertRaisesRegex(ValueError, 'monitoring group inventory'):
            self.validate()

    def test_successor_binds_the_review_head_and_retains_adapter_pins(self):
        index = self.successor()
        changed = copy.deepcopy(index)
        row = changed['groups']['1.19.3']
        row['head'] = row['parents'][1] = 'c' * 40
        self.set_record(changed)
        with self.assertRaisesRegex(ValueError, 'reviewed head differs'):
            self.validate()
        index['shared_verifiers']['adapters']['official:26.3'] = '0' * 64
        self.set_record(index)
        with self.assertRaisesRegex(ValueError, 'adapter pins differ'):
            self.validate()

    def test_integrated_sources_remain_release_pending(self):
        pending = self.validate()
        self.assertEqual(set(self.versions), set(self.heads))
        self.assertEqual(len(self.heads), 13)
        self.assertEqual(sum(map(len, self.versions.values())), 48)
        self.assertCountEqual(pending, ['candidate rehearsal'] +
                              [g + ': runtime observations' for g in self.heads])
        self.assertIs(self.selection['authorizes_release'], False)

    def test_prior_selection_preserves_all_pending_requirements(self):
        raw = self.blob(inventory.DIRECTORY + 'previous-evidence.json')
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         '77d8bad975ce86cdb40ec751802fbaff629393fd9588f13cb11213af37097a1e')
        self.selection = json.loads(raw)
        self.assertCountEqual(self.validate(), [
            'adjacent-version negative controls', 'packaged verifier entrypoint fixtures',
            'hosted proposal CI', 'candidate rehearsal',
        ] + [g + ': ' + kind for g in self.heads for kind in ('build', 'security inventory')])

    def test_integrated_inventory_retains_failures_and_checks_every_record(self):
        self.assertEqual(inventory.verify(self.live_blob), 490)
        for name in ('audit/26.3/report.json', 'audit/1.19.3/snapshot.json',
                     'official-26.3.log', 'hosted.json', 'launcher-metadata.json'):
            with self.subTest(name=name):
                path = inventory.DIRECTORY + name
                self.overlay[path] = self.blob(path) + b' '
                with self.assertRaisesRegex(ValueError, 'evidence hash mismatch'):
                    inventory.verify(self.live_blob)
                self.overlay.clear()

    def test_audit_replay_rejects_another_source_missing_match_or_clearance(self):
        group = '26.3'
        source = self.selection['groups'][group]['security']
        snapshot = self.blob(source['snapshot'])
        report = json.loads(self.blob(source['report']))
        record = json.loads(self.blob(source['resolution_record']))

        def check(**changes):
            inventory.check_group(group, self.heads[group], {**record, **changes}, report, snapshot)

        check()
        for change in (dict(source_commit='0' * 40), dict(run_id=1), dict(tool_exit=0),
                       dict(audit_exit=0), dict(security_acceptance=True), dict(authorizes_release=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(**change)
        report['matches'][0]['failing'] = False
        with self.assertRaisesRegex(ValueError, 'failure differs'):
            check()
        report['matches'].pop(0)
        with self.assertRaisesRegex(ValueError, 'incomplete inventory'):
            check()

    def test_original_archive_replay_never_falls_back_to_index_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with self.assertRaisesRegex(ValueError, 'missing service archive'):
                inventory.verify(self.live_blob, directory)
            for row in self.selection['groups'].values():
                record = json.loads(self.blob(row['security']['resolution_record']))
                (directory / (str(record['snapshot_artifact']['id']) + '.zip')).write_bytes(b'incomplete')
            with self.assertRaisesRegex(ValueError, 'service archive integrity mismatch'):
                inventory.verify(self.live_blob, directory)

    def test_cli_routes_rehearsal_archive_to_the_retained_predecessor(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / 'invalid-original.zip'
            archive.write_bytes(b'not the independently pinned original archive')
            result = subprocess.run([sys.executable, '-B', str(ROOT / 'scripts/validate_current_evidence.py'),
                                     '--rehearsal-archive', str(archive)], cwd=ROOT,
                                    capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn('controlled original archive', result.stderr)
        self.assertIn('SHA-256', result.stderr)
        self.assertNotIn('controlled archive requires a migrated selection', result.stderr)

    def test_verified_predecessor_archive_does_not_satisfy_current_rehearsal(self):
        archive = Path('independently-verified-predecessor.zip')
        with patch.object(evidence, 'verify_migration', return_value=[]) as verify:
            pending = evidence.validate(self.heads, self.versions, self.selection, self.historical, self.blob,
                                        rehearsal_archive=archive)
        verify.assert_called_once()
        self.assertEqual(verify.call_args.args[-1], archive)
        self.assertIn('candidate rehearsal', pending)
        self.assertIs(self.selection['authorizes_release'], False)

    def test_missing_record_and_wrong_tree_fail(self):
        pointer = self.selection.pop('integrated_selection')
        with self.assertRaisesRegex(ValueError, 'missing integrated selection record'):
            self.validate()
        self.selection['integrated_selection'] = pointer
        self.heads['26.3']['new_tree'] = 'a' * 40
        with self.assertRaisesRegex(ValueError, 'integrated selection source identity differs'):
            self.validate()

    def test_historical_source_and_monitoring_tamper_fail(self):
        path = evidence.INTEGRATED_ARCHIVE + 'previous-evidence.json'
        self.overlay[path] = self.blob(path) + b'\n'
        with self.assertRaisesRegex(ValueError, 'historical selection hash mismatch'):
            self.validate()
        self.overlay.clear()
        path = 'docs/legacy-candidate-evidence.json'
        legacy = json.loads(self.blob(path))
        legacy['groups']['1.19.3']['monitoring']['source_sha'] = 'b' * 40
        self.overlay[path] = json.dumps(legacy).encode()
        with self.assertRaisesRegex(ValueError, 'integrated monitoring source differs'):
            self.validate()
