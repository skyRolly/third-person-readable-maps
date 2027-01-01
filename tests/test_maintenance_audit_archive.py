"""Replay the first unified maintenance audit without pinning future audit outcomes."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import audit_dependencies as audit
from rehearsal_inputs import decode, read_zip, verified, zip_members

ARCHIVE = ROOT / 'docs/version-consistency-1.0.0/current-validation/maintenance-audit-2027-01-01'
INDEX_SHA256 = '87ab1a75b95b8d5d65d649f3b18d63dd003393675a4e3f5d2ce84bd0f32ef0a0'


class MaintenanceAuditArchiveTests(unittest.TestCase):
    def test_original_uploads_and_inventories(self):
        index = decode(verified((ARCHIVE / 'index.json').read_bytes(), INDEX_SHA256, 'index'))
        groups = index['groups']
        names = {str(row[key]) + '.zip' for row in groups.values() for key in ('archive_id', 'graph_id')}
        self.assertEqual(len(names), 2 * len(groups))
        raw = verified((ARCHIVE / 'original-uploads.zip').read_bytes(), index['original_uploads_sha256'], 'uploads')
        uploads = zip_members(raw, names, 'uploads')
        for group, row in groups.items():
            with self.subTest(group=group):
                reports = verified(uploads[str(row['archive_id']) + '.zip'], row['archive_sha256'], group)
                files = zip_members(reports, {'dependency-audit.json', 'gradle-tool-audit.json'}, group)
                tool = decode(verified(files['gradle-tool-audit.json'], row['tool_sha256'], group))
                report = verified(files['dependency-audit.json'], row['dependency_sha256'], group)
                path = ARCHIVE.parent / 'audit-followups' / group / ('dependency_report-' + row['dependency_sha256'] + '.json')
                self.assertEqual(path.read_bytes(), report)
                audit_run = decode(report)
                self.assertEqual(tool['source_sha'], row['product'])
                self.assertEqual(audit_run['source_sha'], row['product'])
                self.assertEqual('refs/heads/' + audit_run['branch'], row['source_ref'])
                self.assertEqual(set(audit_run['runtime_manifests']), set(row['source_versions']))
                self.assertEqual(audit_run['inventory_sha256'], row['inventory_sha256'])
                self.assertEqual(audit_run['status'], 'complete')
                self.assertEqual(len(audit_run['matches']), row['reported_matches'])
                self.assertEqual(sum(m['failing'] for m in audit_run['matches']), row['current_blocking'])

                graph = verified(uploads[str(row['graph_id']) + '.zip'], row['graph_sha256'], group)
                (name, content), = read_zip(graph, group, expected=None).items()
                snapshot = decode(content)
                self.assertEqual(name, 'dependency-graph-reports/' + snapshot['job']['correlator'] + '.json')
                self.assertEqual(snapshot['job']['id'], str(index['run']))
                self.assertEqual(snapshot['sha'], row['product'])
                self.assertEqual(snapshot['ref'], row['source_ref'])
                packages, skipped = audit.snapshot_scan.packages(snapshot)
                self.assertFalse(skipped)
                self.assertEqual(sorted({audit.canonical(p) for p in packages}), audit_run['inventories']['gradle'])
