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
            found = [step for step in steps if step.startswith('name: ' + name + '\n')]
            self.assertEqual(len(found), 1, name)
            self.assertRegex(found[0], r'(?m)^        run: ' + re.escape(command) + r'$')
            self.assertNotRegex(found[0], r'(?m)^\s*if:|^\s*continue-on-error:')
        coordinator = blocks['coordination']
        self.assertNotRegex(coordinator, r'(?m)^    if:|^\s*continue-on-error:')
        steps = re.split(r'^      - ', coordinator, flags=re.MULTILINE)[1:]
        found = [step for step in steps if step.startswith('name: Verify ordered candidate monitoring ancestry\n')]
        self.assertEqual(len(found), 1)
        self.assertRegex(found[0], r'(?m)^        run: python3 scripts/check_candidate_monitoring_ancestry\.py '
                         r'--fetch-missing --full-history$')
        self.assertNotRegex(found[0], r'(?m)^\s*if:|^\s*continue-on-error:')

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
            workflow.replace('- name: Validate source-bound Issue #45 observations\n',
                             '- name: Validate source-bound Issue #45 observations\n        if: false\n'),
            workflow.replace('- name: Verify ordered candidate monitoring ancestry\n',
                             '- name: Verify ordered candidate monitoring ancestry\n        continue-on-error: true\n'),
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutations.index(mutation)), self.assertRaises(AssertionError):
                self.assert_live_gates(mutation)


if __name__ == '__main__':
    unittest.main()
