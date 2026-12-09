"""Safe ordinary controls for exact-source owner route observations."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import run_coordinator_owner_route as route


BASE = {'commit': route.BASE, 'tree': '1' * 40, 'parents': []}
LOCAL = {'commit': '2' * 40, 'tree': '3' * 40, 'parents': [route.REVIEWED]}
MERGE = {'commit': '4' * 40, 'tree': LOCAL['tree'], 'parents': [route.BASE, LOCAL['commit']]}


class OwnerRouteControls(unittest.TestCase):
    def test_push_and_pr_source_modes_have_distinct_identity_rules(self):
        route.bind_checkout(LOCAL, LOCAL, 'push-head')
        route.bind_checkout(MERGE, LOCAL, 'pr-merge-witness')
        for witness, event in ((LOCAL, 'pr-merge-witness'), (MERGE, 'push-head')):
            with self.subTest(event=event), self.assertRaises(ValueError):
                route.bind_checkout(witness, LOCAL, event)

    def test_pr_refuses_wrong_parents_or_tree_even_with_expected_candidate(self):
        for witness in ({**MERGE, 'parents': [LOCAL['commit'], BASE['commit']]},
                        {**MERGE, 'tree': BASE['tree']}):
            with self.subTest(witness=witness), self.assertRaisesRegex(ValueError, 'parents or tree'):
                route.bind_checkout(witness, LOCAL, 'pr-merge-witness')

    def test_native_platform_plans_keep_posix_only_tests_separate(self):
        linux = route.plan('Linux')
        windows = route.plan('Windows')
        self.assertEqual(route.COMMON, windows)
        self.assertEqual(route.LINUX.keys(), linux.keys() - windows.keys())
        with self.assertRaisesRegex(ValueError, 'native Linux and Windows'):
            route.plan('unknown')

    def test_failed_timeout_and_skipped_results_remain_visible(self):
        self.assertEqual('timeout', route.observed_outcome(None, b''))
        self.assertEqual('failure', route.observed_outcome(1, b'OK\n'))
        self.assertEqual('passed-with-skips', route.observed_outcome(0, b'OK (skipped=2)\r\n'))
        self.assertEqual('test-execution-unconfirmed', route.observed_outcome(0, b'OK\n', 'tests/selected.py'))

    def test_source_blob_comparison_checks_bytes_beyond_git_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary).resolve()
            git = Path(shutil.which('git')).resolve()
            env = route.environment(git, repo.parent)

            def git_local(*args):
                return subprocess.check_output([str(git), *args], cwd=repo, env=env,
                                               stderr=subprocess.DEVNULL, timeout=20)

            git_local('init', '-q')
            (repo / '.gitignore').write_bytes(b'extra.py\n')
            source = repo / 'selected.py'
            source.write_bytes(b'original = True\n')
            git_local('add', '.')
            git_local('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                      '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture')
            commit = git_local('rev-parse', 'HEAD').decode('ascii').strip()
            self.assertEqual(route.sha(source.read_bytes()), route.checkout_files(repo, git, env, commit)['selected.py'])

            extra = repo / 'extra.py'
            extra.write_bytes(b'ignored = True\n')
            with self.assertRaisesRegex(ValueError, 'extra inputs'):
                route.checkout_files(repo, git, env, commit)
            extra.unlink()

            git_local('update-index', '--assume-unchanged', 'selected.py')
            source.write_bytes(b'original = False\n')
            self.assertFalse(git_local('status', '--porcelain'))
            with self.assertRaisesRegex(ValueError, 'bytes differ from Git'):
                route.checkout_files(repo, git, env, commit)

    def test_comparison_requires_intact_observation_files_and_has_no_publication_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            receipt = folder / 'receipt.json'
            steps, verified = [], {}
            for name, entry in route.COMMON.items():
                raw = b'Ran 1 test in 0.001s\n\nOK\n' if entry.startswith('tests/') else b'OK\n'
                names = json.dumps([entry]).encode('ascii')
                verified[entry] = route.sha(entry.encode('ascii'))
                (folder / (name + '.log')).write_bytes(raw)
                (folder / (name + '.imports.json')).write_bytes(names)
                steps.append({'id': name, 'entrypoint': entry, 'exit': 0, 'outcome': 'success',
                              'log_sha256': route.sha(raw), 'imports_sha256': route.sha(names),
                              'project_source_sha256': {entry: verified[entry]}})
            row = {'schema': 1, 'event': 'pr-merge-witness', 'system': 'Windows',
                   'candidate': LOCAL, 'checkout': MERGE, 'publication_ready': False,
                   'frozen_gate_inventory_sha256': 'frozen',
                   'verified_checkout_sha256': route.sha(route.canonical(verified)), 'results': steps}

            def compare():
                receipt.write_bytes(route.canonical(row))
                return route.validate_receipt(receipt, LOCAL, 'frozen', verified, folder, None, None)

            with mock.patch.object(route, 'identity', return_value=MERGE):
                self.assertIs(compare()['publication_ready'], False)
                row['publication_ready'] = True
                with self.assertRaisesRegex(ValueError, 'authority differs'):
                    compare()
                row['publication_ready'] = False
                (folder / 'route-controls.log').write_bytes(b'changed\n')
                with self.assertRaisesRegex(ValueError, 'command evidence differs'):
                    compare()
                (folder / 'route-controls.log').write_bytes(b'Ran 1 test in 0.001s\n\nOK\n')
                (folder / 'route-controls.imports.json').write_bytes(b'[]')
                with self.assertRaisesRegex(ValueError, 'import evidence differs'):
                    compare()


if __name__ == '__main__':
    unittest.main()
