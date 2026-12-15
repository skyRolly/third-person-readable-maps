"""Check ordinary security gating without executing security experiments."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
AUTOMATED = "${{ github.event_name == 'pull_request' || (github.event_name == 'push' && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/heads/coordination/'))) }}"
MANUAL = "${{ github.event_name == 'workflow_dispatch' }}"
MANUAL_RETENTION = "${{ always() && github.event_name == 'workflow_dispatch' }}"
OBSERVATION_RETENTION = "${{ always() && (github.event_name == 'pull_request' || (github.event_name == 'push' && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/heads/coordination/')))) }}"


def check_workflow(text, job, profile, experiment_names):
    jobs = re.split(r'^  ([a-z][a-z-]*):\n', text, flags=re.MULTILINE)
    blocks = dict(zip(jobs[1::2], jobs[2::2]))
    if job not in blocks:
        raise AssertionError('required security job is missing')
    block = blocks[job]
    if re.search(r'(?m)^    if:|^\s*continue-on-error:', block):
        raise AssertionError('security job must not be optional')
    steps = re.split(r'^      - ', block, flags=re.MULTILINE)[1:]

    def named(name):
        matches = [step for step in steps if step.startswith('name: ' + name + '\n')]
        if len(matches) != 1:
            raise AssertionError('missing or duplicate step: ' + name)
        return matches[0]

    for name in experiment_names:
        step = named(name)
        if re.findall(r'(?m)^        if: (.+)$', step) != [MANUAL]:
            raise AssertionError('experiment must be manual: ' + name)
    for step in steps:
        if re.search(r'(?m)^        run: .*scripts/probe_[^\s]+', step):
            if re.findall(r'(?m)^        if: (.+)$', step) != [MANUAL]:
                raise AssertionError('unreviewed probe must be manual')
    gate_names = ('Verify separate exact-source security observation',
                  'Verify immutable security artifact bytes',
                  'Recheck exact-source security observation')
    for name in gate_names:
        step = named(name)
        if re.findall(r'(?m)^        if: (.+)$', step) != [AUTOMATED]:
            raise AssertionError('automatic evidence check is not mandatory: ' + name)
    if [steps.index(named(name)) for name in gate_names] != sorted(steps.index(named(name)) for name in gate_names):
        raise AssertionError('security evidence stages must run in order')
    source = named('Verify separate exact-source security observation')
    expected = 'python scripts/verify_observed_security_runs.py --profile ' + profile
    if expected not in source:
        raise AssertionError('security profile differs')
    recheck = named('Recheck exact-source security observation')
    if (expected not in recheck or '--confirm-input "$SECURITY_OBSERVATION_PATH"' not in recheck or
            '--output "$SECURITY_CONFIRMED_PATH"' not in recheck):
        raise AssertionError('final security observation recheck is incomplete')
    observed = named('Retain source-bound observation result')
    if (re.findall(r'(?m)^        if: (.+)$', observed) != [OBSERVATION_RETENTION] or
            '          if-no-files-found: error\n' not in observed):
        raise AssertionError('observation retention is not mandatory')
    retention = (('Retain experiment results', 'Retain Commons Compress probe results')
                 if profile == 'ci' else ('Retain exact Mojang Log4j runtime probes',))
    for name in retention:
        step = named(name)
        if (re.findall(r'(?m)^        if: (.+)$', step) != [MANUAL_RETENTION] or
                '          if-no-files-found: error\n' not in step):
            raise AssertionError('experiment retention must remain mandatory')
    historic = [x for x in steps if x.startswith("name: 'Validate source-bound Issue #45 observations'\n")]
    if len(historic) != 1 or re.search(r'(?m)^        if:', historic[0]):
        raise AssertionError('historical evidence validation is not mandatory')
    return True


class OrdinarySecurityGateTests(unittest.TestCase):
    def setUp(self):
        self.ci = (ROOT / '.github/workflows/ci.yml').read_text(encoding='ascii')
        self.log4j = (ROOT / '.github/workflows/log4j-runtime-reachability.yml').read_text(encoding='ascii')

    def test_both_automatic_workflows_require_observation_and_manual_experiments(self):
        self.assertTrue(check_workflow(self.ci, 'reachability-experiments', 'ci',
            ('Check local-only Log4j, Netty, and LZ4 behavior',
             'Check Commons Compress TAR behavior against the upstream fix')))
        self.assertTrue(check_workflow(self.log4j, 'exact-mojang-runtimes', 'log4j',
            ('Probe Log4j on exact Mojang-selected Java runtimes',
             'Validate exact Mojang Log4j runtime evidence')))

    def test_mutated_experiment_or_missing_observation_is_rejected(self):
        name = 'Check local-only Log4j, Netty, and LZ4 behavior'
        prefix = '      - name: ' + name + '\n        if: ' + MANUAL
        self.assertIn(prefix, self.ci)
        changed = self.ci.replace(prefix, '      - name: ' + name, 1)
        with self.assertRaisesRegex(AssertionError, 'experiment must be manual'):
            check_workflow(changed, 'reachability-experiments', 'ci', (name,))
        changed = self.ci.replace('Verify separate exact-source security observation', 'Removed observation', 1)
        with self.assertRaisesRegex(AssertionError, 'missing or duplicate'):
            check_workflow(changed, 'reachability-experiments', 'ci', (name,))
        changed = self.ci.replace('Recheck exact-source security observation', 'Removed recheck', 1)
        with self.assertRaisesRegex(AssertionError, 'missing or duplicate'):
            check_workflow(changed, 'reachability-experiments', 'ci', (name,))
        added = self.ci + '\n      - name: Unreviewed example\n        run: python scripts/probe_example.py\n'
        with self.assertRaisesRegex(AssertionError, 'unreviewed probe must be manual'):
            check_workflow(added, 'reachability-experiments', 'ci', (name,))


if __name__ == '__main__':
    unittest.main()
