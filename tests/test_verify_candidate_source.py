import copy
import io
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import verify_candidate_source as source
from release import Invalid


class SourceTransitionTests(unittest.TestCase):
    def setUp(self):
        self.group = '1.14-1.14.4'
        self.branch = 'candidate/mc-' + self.group
        self.sha = 'a' * 40
        self.merged = 'b' * 40
        self.tree = 'c' * 40
        self.entry = {'candidate_head': self.sha,
                      'pull_request': 'https://github.com/skyRolly/third-person-readable-maps/pull/23'}
        self.data = {
            'branches/candidate%2Fmc-1.14-1.14.4': {'commit': {'sha': self.sha}},
            'pulls/23': {'state': 'closed', 'merged_at': '2026-11-12T00:00:00Z',
                         'merge_commit_sha': self.merged,
                         'head': {'sha': self.sha, 'ref': self.branch, 'repo': {'full_name': source.REPO}},
                         'base': {'ref': 'mc/' + self.group, 'repo': {'full_name': source.REPO}}},
            'branches/mc%2F1.14-1.14.4': {'commit': {'sha': self.merged}},
            'git/commits/' + self.sha: {'tree': {'sha': self.tree}},
            'git/commits/' + self.merged: {'tree': {'sha': self.tree}},
        }

    def verify(self, data=None, branch=None):
        values = data if data is not None else self.data
        return source.verify_live_source(self.group, branch or self.branch, self.sha, self.entry,
                                         lambda path, allow_missing=False: values.get(path))

    def test_current_pin_and_changed_or_missing_unmerged_branch(self):
        self.assertEqual(self.verify(), 'pinned-branch')
        changed = copy.deepcopy(self.data)
        changed['branches/candidate%2Fmc-1.14-1.14.4']['commit']['sha'] = 'd' * 40
        with self.assertRaises(Invalid): self.verify(changed)
        del changed['branches/candidate%2Fmc-1.14-1.14.4']
        changed['pulls/23']['merged_at'] = None
        with self.assertRaises(Invalid): self.verify(changed)

    def test_deleted_merged_candidate_remains_pinned_candidate_evidence(self):
        deleted = copy.deepcopy(self.data)
        del deleted['branches/candidate%2Fmc-1.14-1.14.4']
        self.assertEqual(self.verify(deleted), 'deleted-merged-candidate')
        for mutate in (
            lambda x: x['pulls/23']['head'].update(sha='d' * 40),
            lambda x: x['pulls/23']['base'].update(ref='mc/1.21.11'),
            lambda x: x['branches/mc%2F1.14-1.14.4']['commit'].update(sha='d' * 40),
            lambda x: x['git/commits/' + self.merged]['tree'].update(sha='d' * 40),
        ):
            broken = copy.deepcopy(deleted); mutate(broken)
            with self.subTest(broken=broken), self.assertRaises(Invalid): self.verify(broken)

    def test_successor_requires_exact_pin_and_confirmed_ancestry(self):
        successor = 'd' * 40
        entry = copy.deepcopy(self.entry)
        entry['monitoring'] = {'state': 'candidate', 'previous_source_sha': self.sha,
                               'source_sha': successor}
        values = copy.deepcopy(self.data)
        values['branches/candidate%2Fmc-1.14-1.14.4']['commit']['sha'] = successor
        key = 'compare/' + self.sha + '...' + successor + '?per_page=1&page=2'
        values[key] = {'status': 'ahead', 'ahead_by': 3, 'behind_by': 0,
                       'base_commit': {'sha': self.sha}, 'merge_base_commit': {'sha': self.sha}}
        def verify(data, selected=successor):
            return source.verify_live_source(self.group, self.branch, selected, entry,
                                             lambda path, allow_missing=False: data.get(path))
        self.assertEqual(verify(values), 'pinned-branch')
        for mutation in (
                lambda value: value[key].update(status='diverged'),
                lambda value: value[key].update(ahead_by=0),
                lambda value: value[key].update(ahead_by=True),
                lambda value: value[key].update(behind_by=1),
                lambda value: value[key].update(base_commit={'sha': 'e' * 40}),
                lambda value: value[key].update(base_commit=['malformed']),
                lambda value: value[key].update(merge_base_commit={'sha': 'e' * 40}),
                lambda value: value.pop(key),
                lambda value: value['branches/candidate%2Fmc-1.14-1.14.4']['commit'].update(sha=self.sha)):
            broken = copy.deepcopy(values)
            mutation(broken)
            with self.subTest(broken=broken), self.assertRaises(Invalid):
                verify(broken)
        with self.assertRaises(Invalid):
            verify(values, self.sha)
        branch_key = 'branches/candidate%2Fmc-1.14-1.14.4'
        count = 0
        def moved_after_comparison(path, allow_missing=False):
            nonlocal count
            if path == branch_key:
                count += 1
                if count == 2:
                    return {'commit': {'sha': self.sha}}
            return values.get(path)
        with self.assertRaisesRegex(Invalid, 'changed during verification'):
            source.verify_live_source(self.group, self.branch, successor, entry, moved_after_comparison)

    def test_deleted_successor_still_needs_ancestry_and_merged_tree_proof(self):
        successor = 'd' * 40
        entry = copy.deepcopy(self.entry)
        entry['monitoring'] = {'state': 'candidate', 'previous_source_sha': self.sha,
                               'source_sha': successor}
        values = copy.deepcopy(self.data)
        del values['branches/candidate%2Fmc-1.14-1.14.4']
        values['pulls/23']['head']['sha'] = successor
        values['git/commits/' + successor] = {'tree': {'sha': self.tree}}
        key = 'compare/' + self.sha + '...' + successor + '?per_page=1&page=2'
        values[key] = {'status': 'ahead', 'ahead_by': 1, 'behind_by': 0,
                       'base_commit': {'sha': self.sha}, 'merge_base_commit': {'sha': self.sha}}
        def verify(data):
            return source.verify_live_source(self.group, self.branch, successor, entry,
                                             lambda path, allow_missing=False: data.get(path))
        self.assertEqual(verify(values), 'deleted-merged-candidate')
        for mutation in (
                lambda value: value[key].update(status='diverged'),
                lambda value: value['pulls/23']['head'].update(sha=self.sha),
                lambda value: value['git/commits/' + self.merged]['tree'].update(sha='e' * 40)):
            broken = copy.deepcopy(values)
            mutation(broken)
            with self.subTest(broken=broken), self.assertRaises(Invalid):
                verify(broken)

    def test_missing_integrated_transition_never_falls_back(self):
        with self.assertRaises(Invalid): self.verify({}, 'mc/' + self.group)

    def test_github_metadata_is_bounded_and_rejects_duplicate_keys(self):
        cases = (b'{"status":"ahead","status":"diverged"}', b'[]',
                 b' ' * (source.MAX_API_BYTES + 1))
        with patch.dict(os.environ, {}, clear=True):
            for raw in cases:
                fake = SimpleNamespace(open=lambda request, timeout: io.BytesIO(raw))
                with self.subTest(size=len(raw)), patch.object(source, 'build_opener', return_value=fake):
                    with self.assertRaises(Invalid):
                        source.get_api('compare/' + self.sha + '...' + self.merged)
            fake = SimpleNamespace(open=lambda request, timeout: io.BytesIO(b'{"status":"ahead"}'))
            with patch.object(source, 'build_opener', return_value=fake):
                self.assertEqual(source.get_api('branches/example'), {'status': 'ahead'})
        with self.assertRaises(Invalid):
            source.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://example.invalid/')

    def test_optional_missing_branch_remains_distinct_from_required_metadata(self):
        def missing(request, timeout):
            raise HTTPError('https://api.github.com/example', 404, 'missing', None, None)
        with patch.dict(os.environ, {}, clear=True), \
             patch.object(source, 'build_opener', return_value=SimpleNamespace(open=missing)):
            self.assertIsNone(source.get_api('branches/example', allow_missing=True))
            with self.assertRaises(HTTPError):
                source.get_api('branches/example')


if __name__ == '__main__':
    unittest.main()
