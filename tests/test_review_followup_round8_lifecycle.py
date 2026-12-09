"""Round-eight historical proofs survive a separately authorized live handoff."""
from copy import deepcopy
from datetime import date
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_review_followup_round8 as followup


class RoundEightLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.baseline = [followup.read('tests/fixtures/' + name + '-round8.json') for name in (
            'candidate-credential-isolation-transition', 'legacy-candidate-evidence', 'maintenance-targets')]
        self.transition, self.candidates, self.maintenance = deepcopy(self.baseline)
        self.original_read = followup.read
        self.registry = followup.read('docs/review-followup-round8-utc.json')
        self.live_paths = {
            'docs/candidate-credential-isolation-transition.json',
            'docs/legacy-candidate-evidence.json',
            'release/maintenance-targets.json',
        }
        self.proofs = {}
        for group, row in self.transition['groups'].items():
            reference = row.get('prepared_ancestry_proof', row.get('ancestry_proof'))
            self.proofs[group] = deepcopy(reference)
            self.copy(reference['path'])
        self.copy(followup.ancestry.HISTORY_PATH)
        self.save()

    def copy(self, name):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((followup.ROOT / name).read_bytes())

    def write(self, name, value):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(value, sort_keys=True) + '\n', encoding='ascii')

    def save(self):
        for path, value in (
                ('docs/candidate-credential-isolation-transition.json', self.transition),
                ('docs/legacy-candidate-evidence.json', self.candidates),
                ('release/maintenance-targets.json', self.maintenance)):
            self.write(path, value)

    def handoff(self, groups, *, retired):
        authoritative, inventories, branches = {}, {}, []
        for ordinal, group in enumerate(sorted(groups), 1):
            row = self.transition['groups'][group]
            candidate = self.candidates['groups'][group]
            successor = format(ordinal, '040x')
            branch, versions = 'mc/' + group, candidate['versions']
            self.maintenance['groups'][group] = {
                'branch': branch, 'minecraft': versions, 'integrated_commit': successor}
            candidate['monitoring'] = ({'state': 'retired-authoritative'} if retired else
                {'state': 'integrated-transition', 'source_sha': successor})
            reference = row.pop('prepared_ancestry_proof', self.proofs[group])
            row['ancestry_proof'] = {
                'path': reference['path'], 'sha256': reference['sha256'],
                'integrated_commit': successor}
            authoritative[group] = {'branch': branch, 'minecraft': versions}
            inventories[group] = {
                scope: ['pkg:maven/example/lifecycle-control'] for scope in
                ['gradle'] + ['runtime/' + version for version in versions]}
            branches.append(branch)
        if retired:
            self.write('release/compatibility.json', {'groups': authoritative})
            self.write('docs/security-advisories.json', {
                'schema': 1, 'reviewed_on': date.today().isoformat(),
                'records': [], 'inventories': inventories})
            workflow = self.root / '.github/workflows/dependency-audit.yml'
            workflow.parent.mkdir(parents=True, exist_ok=True)
            workflow.write_text('matrix:\n  branch: [' + ', '.join(branches) + ']\n', encoding='ascii')
        self.save()

    def assert_live_authority(self):
        active, retained, registered = followup.ancestry.lifecycle_groups(
            self.transition['groups'], self.root)
        for group, row in retained.items():
            followup.ancestry.verify_retained(group, row, registered, self.root)
        return active, retained

    def run_historical_assertions(self):
        def current_live_read(path):
            if path in self.live_paths:
                return json.loads((self.root / path).read_bytes())
            return self.original_read(path)

        with patch.object(followup, 'read', side_effect=current_live_read):
            case = followup.ReviewFollowupRoundEight()
            case.setUp()
            case.test_all_ten_new_proofs_preserve_every_retained_authenticated_commit()
            case.test_each_advanced_source_retains_its_complete_immediate_parent_chain()

    def test_integrated_and_retired_handoffs_keep_historical_round_eight_proofs(self):
        # Model both a mixed lifecycle and the final legacy handoff. These
        # temporary registrations are not actual integrations or approvals.
        for retired in (False, True):
            for groups in (['1.14-1.14.4'], sorted(self.transition['groups'])):
                with self.subTest(retired=retired, groups=groups):
                    self.transition, self.candidates, self.maintenance = deepcopy(self.baseline)
                    self.handoff(groups, retired=retired)
                    active, retained = self.assert_live_authority()
                    self.assertEqual(set(active) | set(retained), set(self.transition['groups']))
                    self.assertEqual(len(self.maintenance['groups']), 3 + len(retained))
                    self.run_historical_assertions()
                    case = followup.ReviewFollowupRoundEight()
                    case.setUp()
                    case.assert_live_monitoring_states(self.root, source_registry=self.registry)

    def test_original_maintenance_proposals_can_become_registered_integrations(self):
        historical = followup.read('docs/review-followup-round8-utc.json')['groups']
        for group in sorted(set(historical) - set(self.transition['groups'])):
            with self.subTest(group=group):
                self.transition, self.candidates, self.maintenance = deepcopy(self.baseline)
                self.maintenance['groups'][group]['integrated_commit'] = historical[group]['source_commit']
                self.save()
                self.assert_live_authority()
                self.run_historical_assertions()

    def test_live_handoff_still_rejects_missing_authority_and_damaged_proofs(self):
        group = '1.14-1.14.4'
        self.handoff([group], retired=True)
        case = followup.ReviewFollowupRoundEight()
        case.setUp()
        case.assert_live_monitoring_states(self.root, source_registry=self.registry)
        ledger = self.root / 'docs/security-advisories.json'
        original = ledger.read_bytes()
        self.write('docs/security-advisories.json', {'inventories': {}})
        with self.assertRaisesRegex(ValueError, 'authoritative monitoring is not active'):
            case.assert_live_monitoring_states(self.root, source_registry=self.registry)
        ledger.write_bytes(original)
        row = self.transition['groups'][group]
        reference = deepcopy(row['ancestry_proof'])
        for value in (None, dict(reference, integrated_commit='f' * 40),
                      dict(reference, sha256='f' * 64)):
            with self.subTest(reference=value):
                row['ancestry_proof'] = value
                self.save()
                with self.assertRaisesRegex(ValueError, 'retained ancestry proof'):
                    case.assert_live_monitoring_states(self.root, source_registry=self.registry)
        row['ancestry_proof'] = reference
        self.save()
        proof = self.root / reference['path']
        proof.write_bytes(proof.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'retained ancestry proof digest'):
            case.assert_live_monitoring_states(self.root, source_registry=self.registry)

    def test_active_preparation_is_checked_without_becoming_handoff_authority(self):
        group = '1.14-1.14.4'
        case = followup.ReviewFollowupRoundEight()
        case.setUp()
        case.assert_live_monitoring_states(self.root, source_registry=self.registry)
        row = self.transition['groups'][group]
        row['prepared_ancestry_proof']['candidate_head'] = 'f' * 40
        self.save()
        with self.assertRaises(AssertionError):
            case.assert_live_monitoring_states(self.root, source_registry=self.registry)
        del row['prepared_ancestry_proof']
        self.save()
        # Ordinary lifecycle checking still requires active Git ancestry in
        # the CLI. Only the explicit readiness operation requires preparation.
        case.assert_live_monitoring_states(self.root, source_registry=self.registry)
        with self.assertRaisesRegex(ValueError, 'missing or stale prepared ancestry proof'):
            followup.ancestry.check_handoff_ready(group, row, self.root)

    def test_active_live_head_must_match_the_selected_source_registry(self):
        group = '1.14-1.14.4'
        self.transition['groups'][group]['candidate_head'] = 'f' * 40
        del self.transition['groups'][group]['prepared_ancestry_proof']
        self.candidates['groups'][group]['candidate_head'] = 'f' * 40
        self.save()
        case = followup.ReviewFollowupRoundEight()
        case.setUp()
        with self.assertRaises(AssertionError):
            case.assert_live_monitoring_states(self.root, source_registry=self.registry)

    def test_pending_reference_control_accepts_an_already_pending_registry(self):
        case = followup.ReviewFollowupRoundEight()
        case.setUp()
        case.index.pop('validation_evidence', None)
        case.test_missing_validation_skips_execution_checks_but_present_invalid_references_fail()


if __name__ == '__main__':
    unittest.main()
