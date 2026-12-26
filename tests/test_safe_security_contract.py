"""Verify the synthetic contract runner never forwards credential variables."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location('safe_security_contract',ROOT/'scripts/run_safe_security_contract.py')
RUNNER=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


def verify_harness_source_binding(workflow):
    names=('Verify exact review source','Run isolated synthetic evidence controls','Recheck exact review source')
    markers=['      - name: '+name+'\n' for name in names]
    if any(workflow.count(marker)!=1 for marker in markers):
        raise AssertionError('source verification step is missing or duplicated')
    positions=[workflow.index(marker) for marker in markers]
    if positions!=sorted(positions):
        raise AssertionError('source verification steps are out of order')
    expected=('        shell: bash\n'
              '        run: |\n'
              '          test "$(git rev-parse HEAD)" = "$GITHUB_SHA"\n'
              '          git diff --exit-code\n'
              '          git diff --cached --exit-code\n')
    if any(workflow.count(marker+expected)!=1 for marker in (markers[0],markers[2])):
        raise AssertionError('source verification command or shell differs')


class SafeSecurityContractTests(unittest.TestCase):
    def test_child_environment_excludes_unlisted_values(self):
        fake={'PATH':'synthetic-path','SYSTEMROOT':'synthetic-system',
              'GH_TOKEN':'synthetic-placeholder','GITHUB_TOKEN':'synthetic-placeholder',
              'ACTIONS_RUNTIME_TOKEN':'synthetic-placeholder','HOME':'synthetic-home'}
        result=RUNNER.child_environment(fake,Path('private-temp'))
        self.assertEqual(result['PATH'],'synthetic-path')
        self.assertEqual(result['SYSTEMROOT'],'synthetic-system')
        for name in ('GH_TOKEN','GITHUB_TOKEN','ACTIONS_RUNTIME_TOKEN','HOME'):
            self.assertNotIn(name,result)
        self.assertEqual(result['TMP'],str(Path('private-temp')))

    def test_only_named_offline_controls_are_selected(self):
        selected=RUNNER.commands('python-executable','node-executable')
        self.assertEqual(len(selected),5)
        self.assertEqual(selected[-1],['node-executable','tests/test_security_artifact_transport.js'])
        self.assertTrue(all('-p' in command for command in selected[:4]))
        self.assertEqual(selected[3][-2], 'test_gradle_tool_advisories.py')

    def test_checkout_owned_executable_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();executable=root/'node'
            executable.write_bytes(b'synthetic')
            with patch.object(RUNNER,'ROOT',root),self.assertRaisesRegex(ValueError,'outside the checkout'):
                RUNNER.outside_checkout(executable)

    def test_hosted_checkout_enables_windows_long_paths(self):
        workflow=(ROOT/'.github/workflows/synthetic-security-contract.yml').read_text(encoding='ascii')
        checkout=workflow.split('      - uses: actions/checkout@',1)[1].split('      - uses:',1)[0]
        self.assertIn('GIT_CONFIG_COUNT: 1',checkout)
        self.assertIn('GIT_CONFIG_KEY_0: core.longpaths',checkout)
        self.assertIn("GIT_CONFIG_VALUE_0: 'true'",checkout)
        self.assertIn('persist-credentials: false',checkout)

    def test_hosted_harness_binds_clean_source_before_and_after_controls(self):
        workflow=(ROOT/'.github/workflows/synthetic-security-contract.yml').read_text(encoding='ascii')
        verify_harness_source_binding(workflow)
        for changed in (workflow.replace('Verify exact review source','Removed source verification',1),
                        workflow.replace('"$GITHUB_SHA"','"wrong-source"',1),
                        workflow.replace('shell: bash','shell: echo {0}',1),
                        workflow.replace('Recheck exact review source','Verify exact review source',1)):
            with self.subTest(changed=changed),self.assertRaises(AssertionError):
                verify_harness_source_binding(changed)


if __name__=='__main__':unittest.main()
