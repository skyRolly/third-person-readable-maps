"""Inherited Git repository state must never redirect temporary fixtures."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import git_fixture_env

ROOT = Path(__file__).resolve().parents[1]


class GitFixtureIsolationTests(unittest.TestCase):
    def test_filter_preserves_unrelated_environment(self):
        variables = {'GIT_DIR': 'foreign', 'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.bare',
                     'GIT_CONFIG_VALUE_0': 'true', 'TPRM_FIXTURE_UNRELATED': 'present'}
        with patch.dict(os.environ, variables):
            clean = git_fixture_env.clean_environment()
        self.assertEqual(clean['TPRM_FIXTURE_UNRELATED'], 'present')
        for name in ('GIT_DIR', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0'):
            self.assertNotIn(name, clean)

    def test_fixture_suites_do_not_touch_inherited_repository(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sentinel = root / 'foreign.git'
            sentinel.mkdir()
            clean = git_fixture_env.clean_environment()
            subprocess.run(['git', '-C', str(sentinel), 'init', '--bare', '--quiet'], env=clean, check=True)
            subprocess.run(['git', '-C', str(sentinel), 'config', 'user.name', 'Sentinel'], env=clean, check=True)

            def snapshot():
                return {str(p.relative_to(sentinel)): hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in sentinel.rglob('*') if p.is_file()}

            before = snapshot()
            cases = (
                {'GIT_DIR': str(sentinel)},
                {'GIT_DIR': str(sentinel), 'GIT_WORK_TREE': str(root),
                 'GIT_INDEX_FILE': str(root / 'foreign-index')},
                {'GIT_COMMON_DIR': str(sentinel), 'GIT_OBJECT_DIRECTORY': str(sentinel / 'objects'),
                 'GIT_ALTERNATE_OBJECT_DIRECTORIES': str(sentinel / 'objects'),
                 'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.bare', 'GIT_CONFIG_VALUE_0': 'true'},
            )
            tests = ('test_candidate_monitoring_ancestry.CandidateMonitoringAncestryTests.'
                     'test_real_commit_graph_accepts_chain_and_rejects_divergence',
                     'test_repo_override_ancestry.RepoOverrideAncestryTests.'
                     'test_shared_fetch_and_ancestry_use_selected_repo')
            for variables in cases:
                with self.subTest(variables=sorted(variables)):
                    env = dict(clean, **variables)
                    result = subprocess.run([sys.executable, '-m', 'unittest', *tests],
                                            cwd=ROOT / 'tests', env=env, capture_output=True, text=True,
                                            timeout=60)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(snapshot(), before, 'fixture modified the inherited repository')
                    self.assertFalse((root / 'foreign-index').exists())


if __name__ == '__main__':
    unittest.main()
