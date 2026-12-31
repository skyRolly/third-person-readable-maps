"""Check ordinary security gating without executing security experiments."""
from pathlib import Path
import hashlib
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

    # The guarded job is not the only place code can execute. Keep the other
    # automatic jobs and the job inventory source-bound for this proposal.
    sections = text.split('\njobs:\n')
    if len(sections) != 2:
        raise AssertionError('security workflow job section differs')
    header_pins = {
        'ci': '6c354d0e8226d69208539c7fd61bcae2f0dbecc1979afbce1b1fe75aa3fcc436',
        'log4j': '4298509c2690f469e0dca4519405df0c2b880909069b1cd852c5ff1feefd26d9',
    }
    if (profile not in header_pins or
            hashlib.sha256(sections[0].encode('ascii')).hexdigest() != header_pins[profile]):
        raise AssertionError('security workflow events, permissions, or environment differ')
    job_names = re.findall(r'(?m)^  ([a-z][a-z0-9_-]*)\s*:', sections[1])
    expected_jobs = (['coordination', 'live-release-prerequisites', 'reachability-experiments']
                     if profile == 'ci' else ['exact-mojang-runtimes', 'general-dependency-observation']
                     if profile == 'log4j' else [])
    if not expected_jobs or job_names != expected_jobs:
        raise AssertionError('security workflow contains an unreviewed job')
    if profile == 'ci':
        other_pins = {
            'coordination': '9545cb601d9c46590f0b7d1a1676371f6e5b1244adcddfcd79b60aa9aa2345a3',
            'live-release-prerequisites': '03c06d6ec82342cbda59d3ce4e2a6f597f18b84f9c4a3e9f1f83439bd7fea616',
        }
        for name, digest in other_pins.items():
            if hashlib.sha256(blocks[name].encode('ascii')).hexdigest() != digest:
                raise AssertionError('other automatic job differs from the reviewed source')

    if profile == 'log4j':
        manual = blocks['general-dependency-observation']
        if hashlib.sha256(manual.encode('ascii')).hexdigest() != '5a66acedf5cd9033bcfde16ce69da39d82f96a557d2224c6be31fbcfc7bab103':
            raise AssertionError('independent manual observation job differs from the reviewed source')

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

    # An additional shell step, action, shell override, or changed matrix can
    # execute code while all named security checks still appear to pass. Keep
    # the entire protected job closed to unreviewed executable steps.
    if re.search(r'(?m)^defaults\s*:', text) or re.search(r'(?m)^    defaults\s*:', block):
        raise AssertionError('security shell defaults must remain platform defaults')
    strategies = re.findall(r'(?ms)^    strategy:\n(.*?)(?=^    [^ ]|\Z)', block)
    if (re.findall(r'(?m)^    runs-on: (.+)$', block) != ['${{ matrix.os }}'] or
            strategies != ['      fail-fast: false\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n']):
        raise AssertionError('security platform matrix differs')

    checkout = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'
    python = 'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0'
    java = 'actions/setup-java@d1374f8ac74474200d16ef8ecee22c7ae7a51880'
    transport = 'actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3'
    upload = 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'
    common = [checkout, python, 'Validate source-bound Issue #45 observations',
              'Verify separate exact-source security observation', 'Verify immutable security artifact bytes',
              'Recheck exact-source security observation', java]
    if profile == 'ci':
        expected_steps = common + ['Check local-only Log4j, Netty, and LZ4 behavior',
                                   'Check Commons Compress TAR behavior against the upstream fix',
                                   'Retain experiment results', 'Retain Commons Compress probe results',
                                   'Retain source-bound observation result']
        manual_commands = {
            'Check local-only Log4j, Netty, and LZ4 behavior':
                'python scripts/probe_dependency_reachability.py --cache .probe-cache --download --output reachability-probes.json',
            'Check Commons Compress TAR behavior against the upstream fix':
                'python scripts/probe_commons_compress_reachability.py --cache .probe-cache --download --output commons-compress-reachability.json',
        }
    elif profile == 'log4j':
        expected_steps = common + ['Probe Log4j on exact Mojang-selected Java runtimes',
                                   'Validate exact Mojang Log4j runtime evidence',
                                   'Retain exact Mojang Log4j runtime probes',
                                   'Retain source-bound observation result']
        manual_commands = {
            'Probe Log4j on exact Mojang-selected Java runtimes':
                'python scripts/probe_mojang_log4j_runtime_matrix.py --cache .probe-cache/mojang-log4j --output mojang-log4j-runtime-probes.json',
            'Validate exact Mojang Log4j runtime evidence':
                'python scripts/validate_mojang_log4j_runtime_probes.py --report mojang-log4j-runtime-probes.json --expected-analysis-commit "${{ github.sha }}"',
        }
    else:
        raise AssertionError('unknown security profile')

    def step_identity(step):
        first = step.splitlines()[0]
        if first.startswith('name: '):
            return first[len('name: '):].strip("'\"")
        if first.startswith('uses: '):
            return first[len('uses: '):].split(' #', 1)[0]
        raise AssertionError('unsupported security step')

    identities = [step_identity(step) for step in steps]
    for name in ('Verify separate exact-source security observation',
                 'Verify immutable security artifact bytes', 'Recheck exact-source security observation'):
        if identities.count(name) != 1:
            raise AssertionError('missing or duplicate step: ' + name)
    if identities != expected_steps:
        raise AssertionError('security job contains an unreviewed step')
    commands = {
        'Validate source-bound Issue #45 observations': 'python scripts/validate_critical_reachability_evidence.py',
        'Verify separate exact-source security observation':
            'python scripts/verify_observed_security_runs.py --profile ' + profile + ' --pr-review --main-review --output "$SECURITY_OBSERVATION_PATH"',
        'Recheck exact-source security observation':
            'python scripts/verify_observed_security_runs.py --profile ' + profile +
            ' --pr-review --main-review --confirm-input "$SECURITY_OBSERVATION_PATH" --output "$SECURITY_CONFIRMED_PATH"',
        **manual_commands,
    }
    actions = {'Verify immutable security artifact bytes': transport,
               'Retain experiment results': upload, 'Retain Commons Compress probe results': upload,
               'Retain exact Mojang Log4j runtime probes': upload,
               'Retain source-bound observation result': upload}
    for identity, step in zip(identities, steps):
        runs = re.findall(r'(?m)^        run\s*:\s*(.*)$', step)
        shells = re.findall(r'(?m)^        shell\s*:\s*(.*)$', step)
        uses = re.findall(r'(?m)^        uses\s*:\s*([^\s#]+)', step)
        if runs != ([commands[identity]] if identity in commands else []):
            raise AssertionError('security step command differs')
        expected_shell = ['bash'] if identity in (
            'Verify separate exact-source security observation', 'Recheck exact-source security observation') else []
        if shells != expected_shell:
            raise AssertionError('security step shell differs')
        if uses != ([actions[identity]] if identity in actions else []):
            raise AssertionError('security step action differs')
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
    for suffix in ('-confirmed.json', '.pr-review.json', '.main-review.json'):
        if observed.count('matrix.os }}' + suffix + '\n') != 1:
            raise AssertionError('missing separate observation or input review report')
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
    guarded_pins = {
        'ci': '51c27c0fdd91ee7d6820cbe598d0aec18a59b7026879ca14ba16f2c3095b5d01',
        'log4j': 'a2de5c0b472d71cc050d0b86e82f5256720a1214b4e94d3d96ffb4bd2bbf7e9a',
    }
    if hashlib.sha256(block.encode('ascii')).hexdigest() != guarded_pins[profile]:
        raise AssertionError('security job environment or action configuration differs')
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

    def test_main_pushes_keep_separate_runs_while_pr_updates_share_the_ref(self):
        # A shared group also replaces pending runs even if cancellation is off.
        header = self.ci.split('\njobs:\n', 1)[0]
        self.assertEqual(re.findall(r'^  group: (.+)$', header, re.MULTILINE), [
            "ci-${{ github.workflow }}-${{ github.event_name == 'push' && "
            "github.ref == 'refs/heads/main' && github.run_id || github.ref }}",
        ])
        self.assertIn('\n  cancel-in-progress: true\n', header)

    def test_all_coordination_events_check_the_integrated_selection(self):
        coordination = self.ci.split('  coordination:\n', 1)[1].split('  live-release-prerequisites:\n', 1)[0]
        steps = re.split(r'^      - ', coordination, flags=re.MULTILINE)
        check = 'python3 scripts/check_shared_verifier_sync.py --fetch-missing'
        selected, = [step for step in steps if check in step]
        self.assertEqual(selected.strip(), 'name: Check actual selected shared verifier copies\n        run: ' + check)
        self.assertNotIn('verify_coordinated_sources.py', coordination)
        self.assertNotIn('GH_TOKEN:', coordination)
        self.assertNotIn('github.head_ref', coordination)
        self.assertNotIn('pull-requests: read', coordination)
        experiments = ('Check local-only Log4j, Netty, and LZ4 behavior',
                       'Check Commons Compress TAR behavior against the upstream fix')
        for replacement in ('true', 'python3 scripts/verify_coordinated_sources.py --fetch-missing',
                            check + '\n        if: false'):
            with self.subTest(replacement=replacement), self.assertRaisesRegex(
                    AssertionError, 'other automatic job differs'):
                check_workflow(self.ci.replace(check, replacement, 1), 'reachability-experiments', 'ci', experiments)

    def test_synthetic_and_coordination_jobs_install_the_same_pinned_node_action(self):
        synthetic = (ROOT / '.github/workflows/synthetic-security-contract.yml').read_text(encoding='ascii')
        expected = ['actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce']
        for text in (self.ci, synthetic):
            self.assertEqual(re.findall(r'(?m)^      - uses: (actions/setup-node@\S+)', text), expected)

    def test_independent_observation_job_has_no_live_coordination_dependency(self):
        manual = self.log4j.split('  general-dependency-observation:\n', 1)[1]
        self.assertIn('    if: ' + MANUAL, manual)
        self.assertNotIn('needs:', manual)
        self.assertNotIn('check_shared_verifier_sync', manual)
        self.assertNotIn('verify_coordinated_sources', manual)
        self.assertNotIn('contents: write', manual)
        self.assertIn('Observe general dependency reachability (${{ matrix.os }})', manual)
        for name in ('Check local-only Log4j, Netty, and LZ4 behavior',
                     'Check Commons Compress TAR behavior against the upstream fix'):
            self.assertIn('      - name: ' + name + '\n        if: ' + MANUAL, manual)
        # A change that makes evidence production automatic or skips a probe is refused.
        for changed in (self.log4j.replace('  general-dependency-observation:\n    if: ' + MANUAL,
                                          '  general-dependency-observation:', 1),
                        self.log4j.replace('      - name: Retain Commons Compress probe results',
                                          '      - name: Removed retention', 1)):
            with self.assertRaisesRegex(AssertionError, 'independent manual observation job differs'):
                check_workflow(changed, 'exact-mojang-runtimes', 'log4j',
                    ('Probe Log4j on exact Mojang-selected Java runtimes',
                     'Validate exact Mojang Log4j runtime evidence'))

    def test_each_shared_verifier_script_edit_selects_log4j_pr_and_main_push(self):
        header = self.log4j.split('\njobs:\n', 1)[0]
        for event in ('pull_request', 'push'):
            with self.subTest(event=event):
                block = re.search(r'(?ms)^  ' + event + r':\n(.*?)(?=^  \S|^\S|\Z)', header)
                self.assertIsNotNone(block)
                paths = re.search(r'(?m)^    paths:\n((?:      - [^\n]+\n)+)', block.group(1))
                self.assertIsNotNone(paths)
                if event == 'push':
                    self.assertIn('    branches: [main]\n', block.group(1))
                for path in ('scripts/verify_observed_security_runs.py', 'scripts/verification_io.py',
                             'scripts/probe_dependency_reachability.py', 'scripts/probe_commons_compress_reachability.py'):
                    with self.subTest(path=path):
                        self.assertIn("      - '" + path + "'", paths.group(1).splitlines())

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

    def test_unreviewed_steps_commands_and_shells_fail_closed(self):
        profiles = (
            (self.ci, 'reachability-experiments', 'ci',
             ('Check local-only Log4j, Netty, and LZ4 behavior',
              'Check Commons Compress TAR behavior against the upstream fix')),
            (self.log4j, 'exact-mojang-runtimes', 'log4j',
             ('Probe Log4j on exact Mojang-selected Java runtimes',
              'Validate exact Mojang Log4j runtime evidence')),
        )
        for text, job, profile, experiments in profiles:
            marker = '      - name: Retain source-bound observation result\n'
            self.assertEqual(text.count(marker), 1)
            observation = ('          SECURITY_OBSERVATION_PATH: ${{ runner.temp }}/security-observation-'
                           + profile + '-${{ matrix.os }}.json\n')
            self.assertGreaterEqual(text.count(observation), 1)
            mutations = {
                'lost main review': text.replace('.main-review.json', '-confirmed.json', 1),
                'unscoped main review': text.replace("process.env.GITHUB_REF !== 'refs/heads/main'", 'false', 1),
                'lost PR review': text.replace('.pr-review.json', '-confirmed.json', 1),
                'unconditional review': text.replace("process.env.GITHUB_EVENT_NAME !== 'pull_request'", 'false', 1),
                'multiline probe': text.replace(marker,
                    '      - name: Synthetic unreviewed step\n'
                    '        run: |\n'
                    '          python scripts/probe_example.py\n' + marker, 1),
                'unknown command': text.replace(marker,
                    '      - name: Synthetic unreviewed step\n'
                    '        run: echo placeholder\n' + marker, 1),
                'unknown action': text.replace(marker,
                    '      - uses: ./synthetic-unreviewed-action\n' + marker, 1),
                'step shell': text.replace('        shell: bash\n',
                    '        shell: echo {0}\n', 1),
                'workflow default shell': text.replace('permissions:\n',
                    'defaults:\n  run:\n    shell: echo {0}\n\npermissions:\n', 1),
                'job default shell': text.replace('  ' + job + ':\n',
                    '  ' + job + ':\n    defaults:\n      run:\n        shell: echo {0}\n', 1),
                'missing platform': text.replace('        os: [ubuntu-latest, windows-latest]\n',
                    '        os: [ubuntu-latest]\n', 1),
                'unknown job': text + '\n  synthetic-unreviewed:\n    runs-on: ubuntu-latest\n'
                    '    steps:\n      - run: echo placeholder\n',
                'step environment': text.replace(observation,
                    '          BASH_ENV: /synthetic-placeholder\n' + observation, 1),
                'global environment': text.replace('permissions:\n',
                    'env:\n  BASH_ENV: /synthetic-placeholder\n\npermissions:\n', 1),
                'write permissions': text.replace('permissions:\n  contents: read\n',
                    'permissions:\n  contents: write\n', 1),
                'checkout persistence': text.replace('          persist-credentials: false\n',
                    '          persist-credentials: true\n', 1),
            }
            if profile == 'ci':
                other = '  live-release-prerequisites:\n'
                self.assertEqual(text.count(other), 1)
                mutations['other automatic job'] = text.replace(other,
                    '      - name: Synthetic unreviewed step\n'
                    '        run: echo placeholder\n\n' + other, 1)
            for name, changed in mutations.items():
                with self.subTest(profile=profile, mutation=name):
                    self.assertNotEqual(changed, text)
                    with self.assertRaises(AssertionError):
                        check_workflow(changed, job, profile, experiments)

    def test_named_manual_probe_cannot_be_replaced(self):
        marker = 'python scripts/probe_dependency_reachability.py --cache .probe-cache'
        self.assertEqual(self.ci.count(marker), 1)
        changed = self.ci.replace(marker, 'python scripts/probe_example.py --cache .probe-cache', 1)
        experiments = ('Check local-only Log4j, Netty, and LZ4 behavior',
                       'Check Commons Compress TAR behavior against the upstream fix')
        with self.assertRaises(AssertionError):
            check_workflow(changed, 'reachability-experiments', 'ci', experiments)


if __name__ == '__main__':
    unittest.main()
