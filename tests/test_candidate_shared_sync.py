import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_shared_sync as check


class CandidateSharedSyncTests(unittest.TestCase):
    def setUp(self):
        self.candidates = {'a': {'candidate_head': 'a' * 40}, 'b': {'candidate_head': 'b' * 40}}
        self.maintenance = {'c': {'integrated_commit': 'c' * 40}}

    def test_candidate_difference_fails_and_maintenance_difference_is_pending(self):
        self.assertEqual(check.compare(self.candidates, self.maintenance, lambda sha, path: path.encode()), [])
        def candidate_changed(sha, path):
            return (path + (' changed' if sha == 'b' * 40 and path == check.shared.SHARED[0] else '')).encode()
        with self.assertRaisesRegex(ValueError, 'candidate shared file differs'):
            check.compare(self.candidates, self.maintenance, candidate_changed)
        def maintenance_changed(sha, path):
            return (path + (' changed' if sha == 'c' * 40 and path == check.shared.SHARED[0] else '')).encode()
        self.assertEqual(check.compare(self.candidates, self.maintenance, maintenance_changed),
                         ['c: shared file differs: ' + check.shared.SHARED[0]])

    def test_maintenance_handoff_and_adapter_drift(self):
        self.candidates['b'].update(versions=['1.14'], monitoring={'state': 'integrated-transition', 'source_sha': 'd' * 40})
        self.maintenance['b'] = {'branch': 'mc/b', 'minecraft': ['1.14'], 'integrated_commit': 'd' * 40}
        self.assertEqual(check.compare(self.candidates, self.maintenance, lambda sha, path: path.encode()), [])
        def adapter_changed(sha, path):
            return (path + (' changed' if sha == 'd' * 40 and path == check.shared.ADAPTER else '')).encode()
        with self.assertRaisesRegex(ValueError, 'b: registered legacy verifier differs.*' + check.shared.ADAPTER):
            check.compare(self.candidates, self.maintenance, adapter_changed)
        self.candidates['b']['monitoring'] = {'state': 'candidate'}
        with self.assertRaisesRegex(ValueError, 'active candidate and maintenance groups overlap'):
            check.compare(self.candidates, self.maintenance, lambda sha, path: path.encode())

    def test_integrated_12111_adapter_checked_but_official_adapters_are_distinct(self):
        maintenance = {
            '1.21.11': {'integrated_commit': 'c' * 40},
            '26.1-26.2': {'integrated_commit': 'd' * 40},
            '26.3': {'integrated_commit': 'e' * 40},
        }
        def read_file(sha, path):
            if path == check.shared.ADAPTER and sha in ('c' * 40, 'd' * 40, 'e' * 40):
                return sha.encode()
            return path.encode()
        self.assertEqual(check.compare(self.candidates, maintenance, read_file),
                         ['1.21.11: shared file differs: ' + check.shared.ADAPTER])

    def test_missing_and_invalid_sources_fail_closed(self):
        with self.assertRaisesRegex(ValueError, 'groups are required'):
            check.compare({}, self.maintenance, lambda sha, path: b'')
        with self.assertRaisesRegex(ValueError, 'invalid candidate head'):
            check.compare({'a': {'candidate_head': 'bad'}}, self.maintenance, lambda sha, path: b'')

    def test_final_handoff_retains_legacy_fixture_requirements(self):
        for group, sha in (('a', 'd' * 40), ('b', 'e' * 40)):
            self.candidates[group].update(versions=['1.14'],
                monitoring={'state': 'integrated-transition', 'source_sha': sha})
            self.maintenance[group] = {'branch': 'mc/' + group, 'minecraft': ['1.14'], 'integrated_commit': sha}
        path = 'tests/test_mixin_contributed_interfaces.py'
        self.assertEqual(check.compare(self.candidates, self.maintenance, lambda sha, name: name.encode()), [])
        def changed(sha, name):
            return (name + (' changed' if sha == 'e' * 40 and name == path else '')).encode()
        with self.assertRaisesRegex(ValueError, 'b: registered legacy verifier differs.*' + path):
            check.compare(self.candidates, self.maintenance, changed)
        def missing(sha, name):
            if sha == 'e' * 40 and name == path:
                raise FileNotFoundError(name)
            return name.encode()
        with self.assertRaises(FileNotFoundError):
            check.compare(self.candidates, self.maintenance, missing)

    def test_final_handoff_reads_only_registered_sources_after_retirement(self):
        for state in ('integrated-transition', 'retired-authoritative'):
            with self.subTest(state=state):
                for group, sha in (('a', 'd' * 40), ('b', 'e' * 40)):
                    monitoring = {'state': state}
                    if state == 'integrated-transition':
                        monitoring['source_sha'] = sha
                    self.candidates[group].update(versions=['1.14'], monitoring=monitoring)
                    self.maintenance[group] = {'branch': 'mc/' + group, 'minecraft': ['1.14'], 'integrated_commit': sha}
                seen = set()
                def read_file(sha, path):
                    self.assertNotIn(sha, ('a' * 40, 'b' * 40), 'retired candidate source must not be read')
                    seen.add(sha)
                    return path.encode()
                self.assertEqual(check.compare(self.candidates, self.maintenance, read_file), [])
                self.assertTrue({'d' * 40, 'e' * 40}.issubset(seen))


if __name__ == '__main__':
    unittest.main()
