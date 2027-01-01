"""Replay archived maintenance audits without pinning future audit outcomes."""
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

    def test_mapping_audit_extends_the_original_scope_only(self):
        directory = ARCHIVE.parent / 'mapping-coverage-2027-01-01'
        pin = 'c52fe0102e3691900ddf7c40add204cf99b788715d949e4a2831826633a6ebb3'
        index = decode(verified((directory / 'index.json').read_bytes(), pin, 'mapping audit index'))
        names = {str(row[key]) + '.zip' for row in index['groups'].values() for key in ('archive_id', 'graph_id')}
        self.assertEqual(len(names), 26)
        raw = verified((directory / 'original-uploads.zip').read_bytes(), index['original_uploads_sha256'], 'uploads')
        uploads = zip_members(raw, names, 'mapping audit')
        added = []
        for group, row in index['groups'].items():
            with self.subTest(group=group):
                data = verified(uploads[str(row['archive_id']) + '.zip'], row['archive_sha256'], group)
                files = zip_members(data, {'dependency-audit.json', 'gradle-tool-audit.json'}, group)
                report = verified(files['dependency-audit.json'], row['dependency_sha256'], group)
                result = decode(report)
                tool = decode(verified(files['gradle-tool-audit.json'], row['tool_sha256'], group))
                self.assertEqual(tool['source_sha'], row['source_commit'])
                self.assertEqual(result['source_sha'], row['source_commit'])
                graph = verified(uploads[str(row['graph_id']) + '.zip'], row['graph_sha256'], group)
                content, = read_zip(graph, group, expected=None).values()
                snapshot = decode(content)
                self.assertEqual(snapshot['job']['id'], str(index['run']))
                self.assertEqual((snapshot['ref'], snapshot['sha']), (row['source_ref'], row['source_commit']))
                packages, skipped = audit.snapshot_scan.packages(snapshot)
                self.assertFalse(skipped)
                self.assertEqual(sorted({audit.canonical(p) for p in packages}), result['inventories']['gradle'])

                spec = dict(namespace=row['namespace'], target=row['target'], minecraft=row['versions'])
                extra = audit.additional_intermediary(spec, result['inventories'])
                added.append(len(extra))
                self.assertEqual(extra, row['additional_intermediary'])
                folder = ARCHIVE.parent / 'audit-followups' / group
                prior = row['prior_report_sha256']
                previous = verified((folder / ('dependency_report-' + prior + '.json')).read_bytes(), prior, group)
                self.assertEqual(result, dict(decode(previous), additional_intermediary=extra))
                self.assertIs(result['failing'], True)
                self.assertIs(row['update'], bool(extra))
                if extra:
                    selected = folder / ('dependency_report-' + row['dependency_sha256'] + '.json')
                    self.assertEqual(selected.read_bytes(), report)
        self.assertEqual((len(added), sum(map(bool, added)), sum(added)), (13, 9, 32))
