import hashlib
import json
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
        self.contract = {'schema': 1, 'revision': 9, 'source_commit': 'f' * 40,
                         'files_sha256': {path: hashlib.sha256(path.encode()).hexdigest()
                                          for path in check.CONTRACT_PATHS}}

    def test_revision_eleven_retains_all_revision_ten_paths(self):
        previous = set(check.contract_paths(10))
        self.assertEqual(len(previous), 75)
        self.assertEqual(set(check.contract_paths(11)), previous)
        record = {'schema': 1, 'revision': 11, 'source_commit': 'f' * 40,
                  'files_sha256': {path: hashlib.sha256(path.encode()).hexdigest()
                                   for path in previous}}
        self.assertEqual(check.validate_contract_record(record), record)
        record['files_sha256'].pop(next(iter(previous)))
        with self.assertRaisesRegex(ValueError, 'every required shared and legacy fixture path'):
            check.validate_contract_record(record)

    def test_revision_twelve_retains_all_revision_eleven_paths(self):
        self.assertEqual(len(check.contract_paths(11)), 75)
        self.assertEqual(set(check.contract_paths(12)), set(check.contract_paths(11)))

    def test_unselected_revision_eleven_record_is_complete(self):
        path = ROOT / 'release/verifier-contracts/legacy-r11.json'
        record = json.loads(path.read_text(encoding='ascii'))
        self.assertEqual(record['revision'], 11)
        self.assertEqual(len(check.validate_contract_record(record)['files_sha256']), 75)

    def test_candidate_difference_fails_and_maintenance_difference_is_pending(self):
        self.assertEqual(check.compare(self.candidates, self.maintenance, lambda sha, path: path.encode(), self.contract), [])
        def candidate_changed(sha, path):
            return (path + (' changed' if sha == 'b' * 40 and path == check.shared.SHARED[0] else '')).encode()
        with self.assertRaisesRegex(ValueError, 'candidate shared file differs'):
            check.compare(self.candidates, self.maintenance, candidate_changed, self.contract)
        def maintenance_changed(sha, path):
            return (path + (' changed' if sha == 'c' * 40 and path == check.shared.SHARED[0] else '')).encode()
        self.assertEqual(check.compare(self.candidates, self.maintenance, maintenance_changed, self.contract),
                         ['c: shared file differs: ' + check.shared.SHARED[0]])

    def test_current_candidates_bind_every_followup_contract_file(self):
        for changed in (*check.FOLLOWUP_CONTRACT_PATHS, *check.ROUND_THREE_CONTRACT_PATHS,
                        *check.ROUND_FOUR_CONTRACT_PATHS, *check.ROUND_FIVE_CONTRACT_PATHS,
                        *check.ROUND_NINE_CONTRACT_PATHS):
            def read_file(sha, path):
                return (path + (' changed' if sha == 'b' * 40 and path == changed else '')).encode()
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, 'candidate shared file differs'):
                check.compare(self.candidates, self.maintenance, read_file, self.contract)

    def test_historical_comparison_keeps_its_original_seventy_paths(self):
        historical = dict(self.contract, revision=8, files_sha256={
            path: self.contract['files_sha256'][path] for path in check.contract_paths(8)})
        seen = set()
        def read_file(sha, path):
            seen.add(path)
            self.assertNotIn(path, check.ROUND_NINE_CONTRACT_PATHS)
            return path.encode()
        self.assertEqual(check.compare(self.candidates, self.maintenance, read_file, historical), [])
        self.assertEqual(seen, set(check.contract_paths(8)))

    def test_maintenance_handoff_keeps_historical_anchor_separate_from_contract(self):
        self.candidates['b'].update(versions=['1.14'], monitoring={'state': 'integrated-transition', 'source_sha': 'd' * 40})
        self.maintenance['b'] = {'branch': 'mc/b', 'minecraft': ['1.14'], 'integrated_commit': 'd' * 40}
        def read_file(sha, path):
            self.assertNotIn(sha, ('b' * 40, 'd' * 40, 'f' * 40))
            return path.encode()
        self.assertEqual(check.compare(self.candidates, self.maintenance, read_file, self.contract), [])
        self.candidates['b']['monitoring'] = {'state': 'candidate'}
        with self.assertRaisesRegex(ValueError, 'active candidate and maintenance groups overlap'):
            check.compare(self.candidates, self.maintenance, lambda sha, path: path.encode(), self.contract)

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
        self.assertEqual(check.compare(self.candidates, maintenance, read_file, self.contract),
                         ['1.21.11: shared file differs: ' + check.shared.ADAPTER])

    def test_missing_and_invalid_sources_fail_closed(self):
        with self.assertRaisesRegex(ValueError, 'groups are required'):
            check.compare({}, self.maintenance, lambda sha, path: b'', self.contract)
        with self.assertRaisesRegex(ValueError, 'invalid candidate head'):
            check.compare({'a': {'candidate_head': 'bad'}}, self.maintenance, lambda sha, path: b'', self.contract)

    def test_final_handoff_retains_legacy_fixture_requirements(self):
        for group, sha in (('a', 'd' * 40), ('b', 'e' * 40)):
            self.candidates[group].update(versions=['1.14'],
                monitoring={'state': 'integrated-transition', 'source_sha': sha})
            self.maintenance[group] = {'branch': 'mc/' + group, 'minecraft': ['1.14'], 'integrated_commit': sha}
        path = 'tests/test_mixin_contributed_interfaces.py'
        self.assertEqual(check.compare(self.candidates, self.maintenance, lambda sha, name: name.encode(), self.contract), [])
        del self.contract['files_sha256'][path]
        with self.assertRaisesRegex(ValueError, 'every required shared and legacy fixture path'):
            check.compare(self.candidates, self.maintenance, lambda sha, name: name.encode(), self.contract)

    def test_final_handoff_needs_no_obsolete_source_objects(self):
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
                    self.assertEqual(sha, 'c' * 40, 'only the nonlegacy historical comparison reads source bytes')
                    seen.add(sha)
                    return path.encode()
                self.assertEqual(check.compare(self.candidates, self.maintenance, read_file, self.contract), [])
                self.assertEqual(seen, {'c' * 40})


if __name__ == '__main__':
    unittest.main()
