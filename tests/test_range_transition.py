"""Review chain and audit continuity tests for the integrated range correction."""
import json
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import rehearsal_inputs
import validate_current_evidence as evidence


def commit(tree, *parents):
    text = 'tree ' + tree + '\n' + ''.join('parent ' + parent + '\n' for parent in parents) + '\nfixture\n'
    return rehearsal_inputs.git_id(b'commit', text.encode('ascii')), text


class RangeTransition(unittest.TestCase):
    group = '1.14-1.14.4'
    base = 'a' * 40
    tree = 'b' * 40

    def test_monitor_coverage_during_overlap_before_any_retirement(self):
        registry = evidence.read(evidence.REGISTRY)['groups']
        heads = evidence.read('docs/version-consistency-1.0.0/current-heads.json')['groups']
        versions = {g: row['minecraft'] for g, row in registry.items()}
        pointer = evidence.read('docs/version-consistency-1.0.0/current-evidence.json')['integrated_selection']
        legacy = evidence.read(evidence.LEGACY_MAP_ARCHIVE + 'previous-legacy.json')
        for group, row in legacy['groups'].items():
            row['monitoring'] = dict(state='integrated-transition', source_sha=heads[group]['new_head'])

        workflow = '.github/workflows/dependency-audit.yml'
        config = 'release/compatibility.json'
        specs = evidence.read(rehearsal_inputs.CONFIG)['groups']
        original = {g: specs[g] for g in rehearsal_inputs.MAINTENANCE}

        def matrix(groups):
            branches = ', '.join(sorted(spec['branch'] for spec in groups.values()))
            return re.sub(rb'(?m)^        branch: \[.+\]$', f'        branch: [{branches}]'.encode(),
                          evidence.read_blob(workflow))

        def check(groups, schedule):
            files = {workflow: schedule, config: json.dumps(dict(schema=1, groups=groups)).encode(),
                     evidence.LEGACY: json.dumps(legacy).encode()}

            def read_blob(path):
                return files[path] if path in files else evidence.read_blob(path)

            return evidence.validate_maintenance_ci(heads, versions, pointer,
                                                    lambda path: json.loads(read_blob(path)), read_blob, None)

        for groups in (original, {**original, self.group: specs[self.group]}, specs):
            with self.subTest(active=len(groups)):
                self.assertEqual(check(groups, matrix(groups)), set())
        with self.assertRaisesRegex(ValueError, 'monitoring matrix'):
            check(specs, matrix(original))
        with self.assertRaisesRegex(ValueError, 'monitoring matrix'):
            check(original, matrix(specs))
        with self.assertRaisesRegex(ValueError, 'audit workflow'):
            check(original, matrix(original).replace(b'schedule:', b'disabled:'))
        with self.assertRaisesRegex(ValueError, 'monitoring source'):
            check({**specs, self.group: dict(specs[self.group], namespace='official')}, matrix(specs))

    def test_optional_client_evidence_only_changes_the_runtime_requirement(self):
        heads, versions, selection, _ = evidence.current_selection()
        self.assertEqual(sum(map(len, versions.values())), 48)
        self.assertEqual(len(heads), 13)
        rows = selection['groups']
        for row in rows.values():
            row['runtime'] = {'state': 'not-observed'}
        current = evidence.validate(heads, versions, selection, evidence.read, evidence.read_blob)
        self.assertFalse(any(item.endswith(': runtime observations') for item in current))
        for row in rows.values():
            row['runtime'] = {'state': 'pending'}
        previous = evidence.validate(heads, versions, selection, evidence.read, evidence.read_blob)
        self.assertCountEqual(previous, current + [g + ': runtime observations' for g in heads])
        rows[self.group]['runtime'] = {'state': 'not-observed', 'record': 'old.json'}
        with self.assertRaisesRegex(ValueError, 'verified integrated build'):
            evidence.validate(heads, versions, selection, evidence.read, evidence.read_blob)

    def test_original_review_is_required_only_for_the_two_commit_topics(self):
        parent, first = commit('c' * 40, self.base)
        head, second = commit(self.tree, parent)
        objects = dict(reviewed=second, previous_review=first)
        check = evidence.review_source
        with patch.dict(evidence.RANGE_INTERMEDIATE, {self.group: parent}):
            self.assertEqual(check(self.group, self.base, head, objects, True), self.tree)
            for invalid in (dict(reviewed=second), dict(objects, extra=first),
                            dict(objects, previous_review=second), dict(objects, reviewed=second + ' ')):
                with self.subTest(invalid=sorted(invalid)), self.assertRaises(ValueError):
                    check(self.group, self.base, head, invalid, True)
            with self.assertRaisesRegex(ValueError, 'intermediate review base'):
                check(self.group, 'd' * 40, head, objects, True)
            for parents in [(self.base,), (parent, self.base), ()]:
                other, bad = commit(self.tree, *parents)
                with self.subTest(parents=parents), self.assertRaisesRegex(ValueError, 'reviewed parent'):
                    check(self.group, self.base, other, dict(objects, reviewed=bad), True)
            for group, successor in [(self.group, False), ('26.1-26.2', True)]:
                with self.assertRaisesRegex(ValueError, 'payload inventory'):
                    check(group, self.base, head, objects, successor)
                self.assertEqual(check(group, self.base, parent, dict(reviewed=first), successor), 'c' * 40)

    def test_second_inventory_preserves_original_audit_keys(self):
        def load(name):
            return json.loads(evidence.read_blob(name))

        first = load(evidence.SURFACE_ARCHIVE + 'previous-evidence.json')['groups']
        old = load(evidence.SURFACE_ARCHIVE + 'audits.json')
        for group, count in [('1.21.11', 41), ('26.1-26.2', 53)]:
            name = evidence.SURFACE_ARCHIVE + 'inventory/' + group + '/inventory.json'
            prior = load(name)
            audit = evidence.original_audit(group, prior, load)
            self.assertEqual(audit, load(first[group]['security']['report']))
            self.assertEqual(len({item['key'] for item in audit['matches']}), count)
            self.assertEqual(prior['source_sha'], old[group]['source_commit'])
            for key in ('group', 'status', 'branch', 'prior_report'):
                with self.subTest(group=group, key=key), self.assertRaisesRegex(ValueError, 'earlier audit'):
                    evidence.original_audit(group, dict(prior, **{key: 'other'}), load)

    def test_mixed_intake_cannot_replace_submission_receipts_with_inspections(self):
        prefix = evidence.LEGACY_MAP_ARCHIVE
        files = {
            prefix + 'previous-evidence.json': {'groups': {}},
            prefix + 'audits.json': {},
            prefix + 'inspections.json': dict.fromkeys(evidence.LEGACY_MAP_PRS),
            prefix + 'trusted-receipts.json': dict.fromkeys(evidence.RANGE_MODERN_PRS),
        }
        selection = dict(validation_logs=prefix + 'logs.json',
                         entrypoint_fixtures=dict(state='observed', record=prefix + 'entrypoints.json'))
        stale = dict(selection, entrypoint_fixtures=dict(state='observed',
                                                       record=evidence.SURFACE_ARCHIVE + 'entrypoints.json'))
        with self.assertRaisesRegex(ValueError, 'fixture selection'):
            evidence.validate_surface_inputs(stale, {}, files.__getitem__, None, legacy_maps=True)
        for name, group, reason in [('trusted-receipts', self.group, 'submission record scope'),
                                    ('inspections', '1.21.11', 'inspection record scope')]:
            path = prefix + name + '.json'
            for invalid in ({}, dict(files[path], **{group: {}})):
                with patch.dict(files, {path: invalid}), self.assertRaisesRegex(ValueError, reason):
                    evidence.validate_surface_inputs(selection, {}, files.__getitem__, None, legacy_maps=True)

    def test_range_archive_preserves_the_finding_set_without_moving_older_scans(self):
        # Follow only the pinned transition. Later source selections and
        # reviewed follow-ups must be free to change the active requirements.
        def load(path):
            return evidence.decode(evidence.read_blob(path))

        directory = evidence.LEGACY_MAP_ARCHIVE
        prior = load(directory + 'previous-evidence.json')['groups']
        audits = load(directory + 'audits.json')
        previous = load(evidence.SURFACE_ARCHIVE + 'audits.json')
        self.assertEqual(set(audits), set(evidence.RANGE_PRS) | {'26.3'})
        self.assertEqual(audits['26.3'], previous['26.3'])
        keys = set()
        for group in sorted(audits):
            with self.subTest(group=group):
                archive = evidence.SURFACE_ARCHIVE if group == '26.3' else directory
                inventory = load(archive + 'inventory/' + group + '/inventory.json')
                self.assertEqual(inventory['source_sha'], audits[group]['source_commit'])
                self.assertEqual(inventory['status'], 'resolution-only')
                self.assertIs(inventory['risk_acceptance'], False)
                if group != '26.3':
                    self.assertEqual(inventory['prior_report'], prior[group]['security']['report'])
                report = load(inventory['prior_report'])
                if group in evidence.RANGE_MODERN_PRS:
                    report = evidence.original_audit(group, report, load)
                self.assertNotEqual(report['source_sha'], inventory['source_sha'])
                catalogs = inventory['inventories']
                if group == '26.3':
                    # The previous product checkpoint already records this
                    # launcher variant. Do not silently reset it to the scan.
                    old = report['inventories']
                    self.assertEqual(set(catalogs), {'gradle', 'runtime/26.3'})
                    self.assertEqual(set(catalogs), set(old))
                    original = 'pkg:maven/org.lwjgl/lwjgl-shaderc@3.4.3'
                    for name, entries in catalogs.items():
                        before, after = set(old[name]), set(entries)
                        self.assertEqual(before - after, {original})
                        self.assertEqual(after - before, {original + '-mojang-2026.5-rc1'})
                else:
                    self.assertEqual(report['inventories'], catalogs)
                for row in report['matches']:
                    self.assertEqual(row['scopes'], sorted(k for k, v in catalogs.items() if row['purl'] in v))
                    self.assertNotIn(row['key'], keys)
                    keys.add(row['key'])
        self.assertEqual(len(keys), 490)
