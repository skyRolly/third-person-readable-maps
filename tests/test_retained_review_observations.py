"""Verify retrievable historical observations without changing their identity."""
import hashlib
import json
from pathlib import Path
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]


class RetainedReviewObservations(unittest.TestCase):
    def test_round_seven_archive_contains_every_exact_captured_graph_observation(self):
        index = json.loads((ROOT / 'docs/dependency-evidence/round7-retained-observations.json').read_text())
        source = ROOT / index['source_inventory']['path']
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), index['source_inventory']['sha256'])
        groups = json.loads(source.read_text())['groups']
        archive = ROOT / index['archive']['path']
        self.assertEqual(archive.stat().st_size, index['archive']['bytes'])
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), index['archive']['sha256'])
        records = {row['captured_path']: row for row in index['members']}
        self.assertEqual(len(records), len(index['members']))
        expected = {}
        for group in groups.values():
            graph = group['hosted_graph']
            for path, digest in (('metadata_observation_path', 'metadata_sha256'),
                                 ('archive_path', 'artifact_sha256'),
                                 ('snapshot_path', 'snapshot_sha256'),
                                 ('job_log_path', 'job_log_sha256')):
                expected[graph[path]] = graph[digest]
        self.assertEqual(set(records), set(expected))
        self.assertEqual(len(records), 52)
        with zipfile.ZipFile(archive) as retained:
            self.assertEqual(len(retained.namelist()), len(set(retained.namelist())))
            self.assertEqual(set(retained.namelist()), {row['member'] for row in records.values()})
            self.assertIsNone(retained.testzip())
            for captured_path, digest in expected.items():
                record = records[captured_path]
                raw = retained.read(record['member'])
                self.assertEqual(record['sha256'], digest)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                self.assertEqual(len(raw), record['bytes'])
        self.assertFalse(index['current_source_acceptance'])
        self.assertFalse(index['risk_accepted'])
        self.assertFalse(index['submission_performed'])
