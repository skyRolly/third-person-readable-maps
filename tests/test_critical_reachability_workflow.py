"""Keep historical CI provenance separate from the live required workflow."""
import copy
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import validate_critical_reachability_evidence as evidence

WORKFLOW = '.github/workflows/ci.yml'
HISTORICAL_DIGEST = '43d94700ed4460dd7e9a534daccff3302fed5eb70e870166dbd96cc6fb6666b3'
HISTORICAL_BLOB = '8f80f51099e41b4958d687d77aa969cf6e2b15bd'
AUTOMATED = "${{ github.event_name == 'pull_request' || (github.event_name == 'push' && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/heads/coordination/'))) }}"
EXPERIMENT = "${{ github.event_name == 'workflow_dispatch' }}"
EXPERIMENT_RETENTION = "${{ always() && github.event_name == 'workflow_dispatch' }}"
OBSERVATION_RETENTION = "${{ always() && (github.event_name == 'pull_request' || (github.event_name == 'push' && (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/heads/coordination/')))) }}"


class CriticalReachabilityWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        report = json.loads(evidence.EVIDENCE.read_text())
        cls.reference = next(row for row in report['supporting_evidence'] if row['path'] == WORKFLOW)
        cls.retained = (evidence.HISTORICAL_SCRIPTS / 'ci.yml').read_bytes()
        cls.current = (ROOT / WORKFLOW).read_bytes()

    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            live = root / WORKFLOW
            live.parent.mkdir(parents=True)
            live.write_bytes(self.current)
            archive = root / 'archive'
            archive.mkdir()
            retained = archive / 'ci.yml'
            retained.write_bytes(self.retained)
            with patch.object(evidence, 'ROOT', root), patch.object(evidence, 'HISTORICAL_SCRIPTS', archive):
                yield root, retained

    def test_retained_ci_matches_immutable_supporting_identity(self):
        self.assertEqual(self.reference, {'path': WORKFLOW, 'sha256': HISTORICAL_DIGEST, 'size_bytes': 3819})
        self.assertEqual(hashlib.sha256(self.retained).hexdigest(), HISTORICAL_DIGEST)
        header = b'blob ' + str(len(self.retained)).encode('ascii') + b'\0'
        self.assertEqual(hashlib.sha1(header + self.retained).hexdigest(), HISTORICAL_BLOB)
        self.assertNotEqual(hashlib.sha256(self.current).hexdigest(), HISTORICAL_DIGEST)
        evidence.validate_supporting_evidence([self.reference])

    def test_missing_changed_or_rewritten_historical_ci_is_rejected(self):
        with self.fixture() as (_, retained):
            retained.unlink()
            with self.assertRaisesRegex(ValueError, 'missing archived historical source'):
                evidence.validate_supporting_evidence([self.reference])
            changed = self.retained + b'\n# altered historical evidence\n'
            retained.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, 'historical CI workflow Git blob changed'):
                evidence.validate_supporting_evidence([self.reference])
            rewritten = copy.deepcopy(self.reference)
            rewritten.update(sha256=hashlib.sha256(changed).hexdigest(), size_bytes=len(changed))
            with self.assertRaisesRegex(ValueError, 'historical CI workflow reference changed'):
                evidence.validate_supporting_evidence([rewritten])

    def test_historical_mapping_does_not_bypass_other_supporting_files(self):
        with self.fixture() as (root, _):
            path = root / 'observation.json'
            path.write_bytes(b'original observation\n')
            row = {'path': path.name, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
            evidence.validate_supporting_evidence([self.reference, row])
            path.write_bytes(b'changed observation\n')
            with self.assertRaisesRegex(ValueError, 'supporting evidence hash mismatch: observation.json'):
                evidence.validate_supporting_evidence([self.reference, row])

    def assert_live_gates(self, workflow):
        # The archived workflow proves historical bytes only. The currently
        # executed workflow must still run both independent verification gates.
        jobs = re.split(r'^  ([a-z][a-z-]*):\n', workflow, flags=re.MULTILINE)
        blocks = dict(zip(jobs[1::2], jobs[2::2]))
        reachability = blocks['reachability-experiments']
        self.assertRegex(reachability, r'(?m)^    runs-on: \$\{\{ matrix\.os \}\}$')
        self.assertRegex(reachability, r'(?m)^        os: \[ubuntu-latest, windows-latest\]$')
        self.assertNotRegex(reachability, r'(?m)^    if:|^\s*continue-on-error:')
        self.assertIn('    permissions:\n      contents: read\n      actions: read\n', reachability)
        steps = re.split(r'^      - ', reachability, flags=re.MULTILINE)[1:]
        commands = {
            'Validate source-bound Issue #45 observations':
                'python scripts/validate_critical_reachability_evidence.py',
            'Check local-only Log4j, Netty, and LZ4 behavior':
                'python scripts/probe_dependency_reachability.py --cache .probe-cache --download --output reachability-probes.json',
            'Check Commons Compress TAR behavior against the upstream fix':
                'python scripts/probe_commons_compress_reachability.py --cache .probe-cache --download --output commons-compress-reachability.json',
        }
        for name, command in commands.items():
            # YAML treats an unquoted space followed by # as a comment; the
            # exact API step name is part of the source-bound observation.
            label = ('name: ' + name + '\n' if name != 'Validate source-bound Issue #45 observations'
                     else "name: '" + name + "'\n")
            found = [step for step in steps if step.startswith(label)]
            self.assertEqual(len(found), 1, name)
            self.assertEqual(re.findall(r'(?m)^        run: (.+)$', found[0]), [command])
            self.assertNotRegex(found[0], r'(?m)^\s*continue-on-error:')
            if name == 'Validate source-bound Issue #45 observations':
                self.assertNotRegex(found[0], r'(?m)^\s*if:')
            else:
                self.assertEqual(re.findall(r'(?m)^        if: (.+)$', found[0]), [EXPERIMENT])
        self.assert_observation_gate(steps, 'ci')
        for name in ('Retain experiment results', 'Retain Commons Compress probe results'):
            step = next(item for item in steps if item.startswith('name: ' + name + '\n'))
            self.assertEqual(re.findall(r'(?m)^        if: (.+)$', step), [EXPERIMENT_RETENTION])
            self.assertIn('uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9', step)
            self.assertIn('          if-no-files-found: error\n', step)
        coordinator = blocks['coordination']
        self.assertNotRegex(coordinator, r'(?m)^    if:|^\s*continue-on-error:')
        steps = re.split(r'^      - ', coordinator, flags=re.MULTILINE)[1:]
        checkout = [step for step in steps if step.startswith('uses: actions/checkout@')]
        self.assertEqual(len(checkout), 1)
        self.assertIn('          fetch-depth: 0\n', checkout[0])
        self.assertIn('          persist-credentials: false\n', checkout[0])
        nodes = [step for step in steps if step.startswith('uses: actions/setup-node@')]
        self.assertEqual(len(nodes), 1)
        self.assertIn('actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38', nodes[0])
        self.assertIn("          node-version: '24.12.0'\n", nodes[0])
        transport = [step for step in steps if step.startswith('name: Test synthetic artifact transport controls\n')]
        self.assertEqual(len(transport), 1)
        self.assertRegex(transport[0], r'(?m)^        run: node tests/test_security_artifact_transport\.js$')
        self.assertNotRegex(transport[0], r'(?m)^\s*if:|^\s*continue-on-error:')
        found = [step for step in steps if step.startswith('name: Verify ordered candidate monitoring ancestry\n')]
        self.assertEqual(len(found), 1)
        self.assertRegex(found[0], r'(?m)^        run: python3 scripts/check_candidate_monitoring_ancestry\.py '
                         r'--fetch-missing --full-history$')
        self.assertNotRegex(found[0], r'(?m)^\s*if:|^\s*continue-on-error:')

    def assert_observation_gate(self, steps, profile):
        source_gate = [step for step in steps if
                       step.startswith("name: 'Validate source-bound Issue #45 observations'\n")]
        self.assertEqual(len(source_gate), 1)
        self.assertIn('        run: python scripts/validate_critical_reachability_evidence.py\n', source_gate[0])
        self.assertNotRegex(source_gate[0], r'(?m)^\s*if:|^\s*continue-on-error:')
        checkout = [step for step in steps if step.startswith('uses: actions/checkout@')]
        self.assertEqual(len(checkout), 1)
        self.assertIn('          fetch-depth: 0\n', checkout[0])
        java = [step for step in steps if step.startswith('uses: actions/setup-java@')]
        self.assertEqual(len(java), 1)
        self.assertEqual(re.findall(r'(?m)^        if: (.+)$', java[0]), [EXPERIMENT])
        name = 'Verify separate exact-source security observation'
        positions = [index for index, step in enumerate(steps) if step.startswith('name: ' + name + '\n')]
        self.assertEqual(len(positions), 1)
        gate = steps[positions[0]]
        self.assertEqual(re.findall(r'(?m)^        if: (.+)$', gate), [AUTOMATED])
        self.assertRegex(gate, r'(?m)^        shell: bash$')
        self.assertIn('          SECURITY_OBSERVATION_PATH: ${{ runner.temp }}/security-observation-'
                      + profile + '-${{ matrix.os }}.json\n', gate)
        self.assertRegex(gate, r'(?m)^        run: python scripts/verify_observed_security_runs\.py '
                               r'--profile ' + profile + r' --output "\$SECURITY_OBSERVATION_PATH"$')
        self.assertNotRegex(gate, r'(?m)^\s*continue-on-error:')
        for index, step in enumerate(steps):
            if step.startswith(('name: Check local-only ', 'name: Check Commons Compress ',
                                'name: Probe Log4j on exact Mojang-selected Java runtimes')):
                self.assertLess(positions[0], index)
        byte_steps = [step for step in steps if step.startswith('name: Verify immutable security artifact bytes\n')]
        self.assertEqual(len(byte_steps), 1)
        byte_step = byte_steps[0]
        self.assertEqual(re.findall(r'(?m)^        if: (.+)$', byte_step), [AUTOMATED])
        self.assertIn('uses: actions/github-script@ed597411d8f924073f98dfc5c65a23a2325f34cd', byte_step)
        self.assertIn('          SECURITY_OBSERVATION_TOKEN: ${{ github.token }}\n', byte_step)
        self.assertIn('          SECURITY_OBSERVATION_PATH: ${{ runner.temp }}/security-observation-'
                      + profile + '-${{ matrix.os }}.json\n', byte_step)
        self.assertNotRegex(byte_step, r'(?m)^\s*continue-on-error:')
        self.assertGreater(steps.index(byte_step), positions[0])
        retained = [step for step in steps if step.startswith('name: Retain source-bound observation result\n')]
        self.assertEqual(len(retained), 1)
        self.assertEqual(re.findall(r'(?m)^        if: (.+)$', retained[0]), [OBSERVATION_RETENTION])
        self.assertIn('uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9', retained[0])
        self.assertIn('          path: ${{ runner.temp }}/security-observation-'
                      + profile + '-${{ matrix.os }}.json\n', retained[0])
        self.assertIn('          if-no-files-found: error\n', retained[0])

    def assert_runtime_gates(self, workflow):
        block = workflow.split('\n  exact-mojang-runtimes:\n', 1)[1]
        self.assertNotRegex(block, r'(?m)^    if:|^\s*continue-on-error:')
        self.assertIn('    permissions:\n      contents: read\n      actions: read\n', block)
        steps = re.split(r'^      - ', block, flags=re.MULTILINE)[1:]
        self.assert_observation_gate(steps, 'log4j')
        commands = {
            'Probe Log4j on exact Mojang-selected Java runtimes':
                'python scripts/probe_mojang_log4j_runtime_matrix.py --cache .probe-cache/mojang-log4j --output mojang-log4j-runtime-probes.json',
            'Validate exact Mojang Log4j runtime evidence':
                'python scripts/validate_mojang_log4j_runtime_probes.py --report mojang-log4j-runtime-probes.json --expected-analysis-commit "${{ github.sha }}"',
        }
        for name, command in commands.items():
            found = [step for step in steps if step.startswith('name: ' + name + '\n')]
            self.assertEqual(len(found), 1)
            self.assertEqual(re.findall(r'(?m)^        if: (.+)$', found[0]), [EXPERIMENT])
            self.assertEqual(re.findall(r'(?m)^        run: (.+)$', found[0]), [command])
            self.assertNotRegex(found[0], r'(?m)^\s*continue-on-error:')
        retained = [step for step in steps if step.startswith('name: Retain exact Mojang Log4j runtime probes\n')]
        self.assertEqual(len(retained), 1)
        self.assertEqual(re.findall(r'(?m)^        if: (.+)$', retained[0]), [EXPERIMENT_RETENTION])
        self.assertIn('uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9', retained[0])
        self.assertIn('          if-no-files-found: error\n', retained[0])

    def test_runtime_workflow_requires_the_same_observation_boundary(self):
        workflow = (ROOT / '.github/workflows/log4j-runtime-reachability.yml').read_text()
        self.assert_runtime_gates(workflow)
        mutations = [workflow.replace('        if: ' + AUTOMATED, '        if: false', 1),
                     workflow.replace('        if: ' + EXPERIMENT, '        if: true', 1),
                     workflow.replace("name: 'Validate source-bound Issue #45 observations'",
                                      'name: Validate source-bound Issue #45 observations', 1),
                     workflow.replace('run: python scripts/validate_mojang_log4j_runtime_probes.py ',
                                      'run: echo ', 1),
                     workflow.replace('          if-no-files-found: error',
                                      '          if-no-files-found: ignore', 1)]
        for mutation in mutations:
            with self.subTest(mutation=mutations.index(mutation)), self.assertRaises(AssertionError):
                self.assert_runtime_gates(mutation)

    def test_automated_and_explicit_event_scopes_do_not_overlap(self):
        def automated(event, ref):
            return event == 'pull_request' or event == 'push' and (ref == 'refs/heads/main' or ref.startswith('refs/heads/coordination/'))
        def experiment(event, ref):
            return event == 'workflow_dispatch'
        for event, ref in (('pull_request', 'refs/pull/91/merge'),
                           ('push', 'refs/heads/coordination/candidate-credential-isolation'),
                           ('push', 'refs/heads/main')):
            self.assertTrue(automated(event, ref))
            self.assertFalse(experiment(event, ref))
        for event, ref in (('workflow_dispatch', 'refs/heads/coordination/candidate-credential-isolation'),):
            self.assertFalse(automated(event, ref))
            self.assertTrue(experiment(event, ref))

    def test_live_workflow_keeps_required_ancestry_and_reachability_gates(self):
        self.assert_live_gates(self.current.decode())

    def test_archived_identity_cannot_replace_live_gate_validation(self):
        workflow = self.current.decode()
        mutations = [
            workflow.replace('run: python scripts/validate_critical_reachability_evidence.py', 'run: true'),
            workflow.replace('run: python scripts/probe_dependency_reachability.py ', 'run: echo '),
            workflow.replace('run: python scripts/probe_commons_compress_reachability.py ', 'run: echo '),
            workflow.replace('run: python3 scripts/check_candidate_monitoring_ancestry.py ', 'run: echo '),
            workflow.replace('os: [ubuntu-latest, windows-latest]', 'os: [ubuntu-latest]'),
            workflow.replace('        run: python scripts/validate_critical_reachability_evidence.py',
                             '        #        run: python scripts/validate_critical_reachability_evidence.py'),
            workflow.replace('        os: [ubuntu-latest, windows-latest]',
                             '        #        os: [ubuntu-latest, windows-latest]'),
            workflow.replace("- name: 'Validate source-bound Issue #45 observations'\n",
                             "- name: 'Validate source-bound Issue #45 observations'\n        if: false\n"),
            workflow.replace("name: 'Validate source-bound Issue #45 observations'",
                             'name: Validate source-bound Issue #45 observations', 1),
            workflow.replace('- name: Verify ordered candidate monitoring ancestry\n',
                             '- name: Verify ordered candidate monitoring ancestry\n        continue-on-error: true\n'),
            workflow.replace('        if: ' + AUTOMATED, '        if: false', 1),
            workflow.replace('        if: ' + EXPERIMENT, '        if: true', 1),
            workflow.replace('run: node tests/test_security_artifact_transport.js', 'run: true'),
            workflow.replace("node-version: '24.12.0'", "node-version: 'unreviewed'"),
            workflow.replace('          fetch-depth: 0\n', '          fetch-depth: 1\n', 1),
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutations.index(mutation)), self.assertRaises(AssertionError):
                self.assert_live_gates(mutation)


if __name__ == '__main__':
    unittest.main()
