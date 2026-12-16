"""Exercise ancestry checks against actual local Git commit graphs."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import git_fixture_env

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_monitoring_ancestry as check


class CandidateMonitoringAncestryTests(unittest.TestCase):
    def setUp(self):
        git_fixture_env.isolate(self)

    def test_real_commit_graph_accepts_chain_and_rejects_divergence(self):
        with tempfile.TemporaryDirectory() as temp:
            def git(*args, input=None):
                return subprocess.run(['git', '-C', temp, *args], input=input,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      check=True, text=True).stdout.strip()

            git('init', '--bare', '--quiet')
            git('config', 'user.name', 'Fixture')
            git('config', 'user.email', 'fixture@example.invalid')
            tree = git('mktree', input='')

            def commit(label, parent=None):
                args = ['commit-tree', tree]
                if parent:
                    args.extend(('-p', parent))
                return git(*args, '-m', label)

            chain = [commit('root')]
            for i in range(1, len(check.FIELDS)):
                chain.append(commit(str(i), chain[-1]))
            # Non-adjacent ancestry is valid; the monitored tip can advance
            # more than one commit without relabeling historical evidence.
            chain[-1] = commit('later tip', chain[-1])
            row = dict(zip(check.FIELDS, chain))
            row['handover_previous_head'] = row['audited_before_remediation_head']
            self.assertEqual(check.verify({'fixture': row}, temp), 1)
            fork = commit('unrelated branch', chain[1])
            for bad in (
                dict(row, final_ancestor_fixture_previous_head=fork),
                dict(row, final_ancestor_fixture_previous_head=chain[3],
                     archive_descendant_fixture_previous_head=chain[2]),
                dict(row, final_ancestor_fixture_previous_head=chain[1]),
                dict(row, final_ancestor_fixture_previous_head='f' * 40),
                dict(row, handover_previous_head=fork),
                dict(row, handover_previous_head=row['remediation_initial_head']),
                dict(row, handover_previous_head=row['review_followup_previous_head']),
                dict(row, handover_previous_head=row['candidate_head']),
                dict(row, review_followup_previous_head=fork),
                dict(row, review_followup_previous_head=row['remediation_initial_head']),
                dict(row, review_followup_previous_head=row['candidate_head'],
                     candidate_head=row['review_followup_previous_head']),
            ):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError,
                        'not an ancestor|ancestry unavailable|repeated monitoring SHA|invalid handover SHA'):
                    check.verify({'fixture': bad}, temp)
            # The handover may also be a distinct commit between the audit
            # and initial remediation. Later monitoring fields must not move
            # those historical bounds by positional indexing.
            handover = commit('separate handover', row['audited_before_remediation_head'])
            initial = commit('initial remediation', handover)
            reviewed = commit('reviewed followup', initial)
            current = commit('current monitoring head', reviewed)
            self.assertEqual(check.verify({'fixture': dict(row, handover_previous_head=handover,
                remediation_initial_head=initial, review_followup_previous_head=reviewed,
                candidate_head=current)}, temp), 1)

    def test_missing_and_invalid_pins_fail_closed(self):
        with self.assertRaisesRegex(ValueError, 'missing monitoring groups'):
            check.ordered_pins({})
        with self.assertRaises(KeyError):
            check.ordered_pins({'fixture': {}})
        row = {field: format(index, '040x') for index, field in enumerate(check.FIELDS, 1)}
        row['candidate_head'] = 'bad'
        with self.assertRaisesRegex(ValueError, 'invalid monitoring SHA'):
            check.ordered_pins({'fixture': row})


if __name__ == '__main__':
    unittest.main()

