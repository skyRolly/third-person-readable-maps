"""Historical Round 9 proof replay survives authorized lifecycle changes."""
from copy import deepcopy
from datetime import date
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_review_followup_round8 as historical
import test_review_followup_round9 as followup


class RoundNineLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.baseline = [followup.read(name) for name in (
            'tests/fixtures/candidate-credential-isolation-transition-round9.json',
            'tests/fixtures/legacy-candidate-evidence-round9.json',
            'tests/fixtures/maintenance-targets-round9.json')]
        self.transition, self.candidates, self.maintenance = deepcopy(self.baseline)
        self.copy(followup.ancestry.HISTORY_PATH)
        for group in self.transition['groups']:
            self.copy('docs/candidate-ancestry-proofs/round9-' + group + '.json')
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
        entries = [('github-actions', 'main')]
        entries.extend((ecosystem, row['branch'])
                       for row in self.maintenance['groups'].values()
                       for ecosystem in ('gradle', 'github-actions'))
        workflow = self.root / '.github/dependabot.yml'
        workflow.parent.mkdir(parents=True, exist_ok=True)
        workflow.write_text('version: 2\nupdates:\n' + ''.join(
            '  - package-ecosystem: ' + ecosystem + '\n'
            '    directory: /\n'
            '    target-branch: ' + branch + '\n'
            '    schedule:\n'
            '      interval: weekly\n' for ecosystem, branch in entries), encoding='ascii')

    def handoff(self, groups, *, retired):
        authoritative, inventories, branches = {}, {}, []
        for ordinal, group in enumerate(sorted(groups), 1):
            row = self.transition['groups'][group]
            candidate = self.candidates['groups'][group]
            successor = format(ordinal, '040x')
            branch, versions = 'mc/' + group, candidate['versions']
            self.maintenance['groups'][group] = {
                'branch': branch, 'target': versions[0],
                'minecraft': versions, 'integrated_commit': successor}
            candidate['monitoring'] = ({'state': 'retired-authoritative'} if retired else
                {'state': 'integrated-transition', 'source_sha': successor})
            reference = row.pop('prepared_ancestry_proof')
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

    def replay(self):
        case = followup.ReviewFollowupRoundNine()
        case.setUp()
        case.transition = self.transition['groups']
        case.candidates = self.candidates['groups']
        case.assert_successor_ancestry(self.root)
        # A historical digest check must never freeze current integration or
        # monitoring configuration. Supply changed live bytes if requested.
        original_sha = followup.sha
        def current_sha(name):
            if name in ('release/maintenance-targets.json', 'release/compatibility.json',
                        '.github/dependabot.yml') and (self.root / name).exists():
                return hashlib.sha256((self.root / name).read_bytes()).hexdigest()
            return original_sha(name)
        with patch.object(followup, 'sha', side_effect=current_sha):
            case.test_all_retained_round_eight_records_remain_unchanged()
        live = historical.ReviewFollowupRoundEight()
        live.setUp()
        live.assert_live_monitoring_states(self.root, source_registry=case.index)
        followup.maintenance.validate_configuration(
            self.maintenance, (self.root / '.github/dependabot.yml').read_text(encoding='ascii'))

    def test_partial_and_complete_handoffs_preserve_the_round_nine_chain(self):
        # Temporary lifecycle registrations are controls, not integrations,
        # runtime observations, or owner approvals.
        for retired in (False, True):
            for groups in (['1.14-1.14.4'], sorted(self.baseline[0]['groups'])):
                with self.subTest(retired=retired, groups=groups):
                    self.transition, self.candidates, self.maintenance = deepcopy(self.baseline)
                    self.handoff(groups, retired=retired)
                    self.replay()

    def test_original_maintenance_integrations_can_advance_without_rewriting_history(self):
        index = followup.read('docs/review-followup-round9-utc.json')
        for group in sorted(set(index['groups']) - set(self.transition['groups'])):
            with self.subTest(group=group):
                self.transition, self.candidates, self.maintenance = deepcopy(self.baseline)
                self.maintenance['groups'][group]['integrated_commit'] = index['groups'][group]['source_commit']
                self.save()
                self.replay()

    def test_handoff_still_rejects_missing_or_unbound_retained_proof(self):
        group = '1.14-1.14.4'
        self.handoff([group], retired=False)
        self.replay()
        row = self.transition['groups'][group]
        reference = deepcopy(row['ancestry_proof'])
        for value in (None, dict(reference, integrated_commit='f' * 40),
                      dict(reference, sha256='f' * 64)):
            with self.subTest(reference=value):
                row['ancestry_proof'] = value
                self.save()
                with self.assertRaisesRegex(ValueError, 'retained ancestry proof'):
                    self.replay()

    def test_retirement_still_requires_authoritative_monitoring(self):
        self.handoff(['1.14-1.14.4'], retired=True)
        self.replay()
        self.write('docs/security-advisories.json', {'inventories': {}})
        with self.assertRaisesRegex(ValueError, 'authoritative monitoring is not active'):
            self.replay()


if __name__ == '__main__':
    unittest.main()
