"""Distinguish offline review evidence from a publication authorization."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import prepare_coordinator_publication_review as review


class CoordinatorPublicationReviewTests(unittest.TestCase):
    local_head = 'c' * 40
    merge_head = 'e' * 40

    def setUp(self):
        self.repo = Path('fixture')
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.retained_logs = Path(directory.name)
        self.objects = {
            review.BASE: ['1' * 40, []],
            review.PUBLISHED: ['2' * 40, [review.BASE]],
            self.local_head: ['3' * 40, [review.PUBLISHED]],
            self.merge_head: ['2' * 40, [review.BASE, review.PUBLISHED]],
        }
        self.workflows = {'base': {'ci.yml': '4' * 40}, 'head': {'ci.yml': '5' * 40}}
        historical_runs = []
        for index, ((workflow, path, event), checks) in enumerate(review.EXPECTED_JOBS.items(), 10):
            record = dict(id=index, path=path, event=event, workflow_id=workflow, status='completed',
                          conclusion='success', head_sha=review.PUBLISHED, run_attempt=1)
            names = enumerate(checks, 1)
            record['jobs'] = [dict(id=index * 10 + k, run_id=index, run_attempt=1, name=name,
                                   status='completed', conclusion='success', head_sha=review.PUBLISHED,
                                   retained_checkout_sha=(
                                       self.merge_head if event == 'pull_request' else review.PUBLISHED))
                              for k, name in names]
            for job in record['jobs']:
                self.write_log(job)
            historical_runs.append(record)
        self.historical = dict(schema=1, repository=review.REPOSITORY, published_head=review.PUBLISHED,
                               base=review.BASE, runs=historical_runs)

    def write_log(self, job, actual_checkout=None):
        checkout = actual_checkout or job['retained_checkout_sha']
        log = f'git log -1 --format=%H\n2026-12-09T00:00:00Z {checkout}\n'
        raw = json.dumps(dict(run=job['run_id'], attempt=job['run_attempt'], job=job['id'],
                              source=job['head_sha'], decoded_log_captured=True,
                              withheld_signed_location=False, decoded_log=log)).encode('ascii')
        job.update(retained_log_bytes=len(log), retained_log_sha256=hashlib.sha256(log.encode('ascii')).hexdigest(),
                   retained_wrapper_bytes=len(raw), retained_wrapper_sha256=hashlib.sha256(raw).hexdigest())
        (self.retained_logs / f"{job['id']}.json").write_bytes(raw)

    def git(self, repo, *args):
        self.assertEqual(repo, self.repo)
        if args[0] == 'show':
            src = args[-1]
            tree, parents = self.objects[src]
            return (' '.join((src, tree, *parents)) + '\n').encode('ascii')
        if args[0] == 'merge-base':
            self.assertEqual(args[1], '--is-ancestor')
            if args[3] == self.local_head and not self.objects[self.local_head][1]:
                raise subprocess.CalledProcessError(1, ['git', 'merge-base'])
            return b''
        if args[0] == 'rev-parse':
            return b'held policy blob\n'
        self.assertEqual(args[0], 'ls-tree')
        src = args[-3]
        selection = self.workflows['base' if src == review.BASE else 'head']
        if 'local' in self.workflows and src == self.local_head:
            selection = self.workflows['local']
        return ''.join(f'100644 blob {blob}\t.github/workflows/{path}\0'
                       for path, blob in selection.items()).encode('ascii')

    def packet(self, raw=None):
        with patch.object(review, 'git', side_effect=self.git):
            return review.packet(self.repo, self.local_head,
                                 json.dumps(self.historical).encode('ascii') if raw is None else raw,
                                 self.retained_logs)

    def test_complete_public_history_remains_separate_from_local_candidate(self):
        packet = self.packet()
        self.assertFalse(packet['publication_ready'])
        self.assertEqual(packet['public_head']['commit'], review.PUBLISHED)
        self.assertEqual(packet['local_head']['commit'], self.local_head)
        self.assertEqual(len(packet['historical_public_checks']['runs']), 6)
        self.assertEqual(len(packet['historical_public_checks']['actual_job_ids']), 15)
        self.assertEqual(packet['historical_public_checks']['retained_logs_verified'], 15)
        self.assertEqual(set(packet['historical_checkout_objects']), {review.PUBLISHED, self.merge_head})
        self.assertTrue(packet['required_equivalence_remaining'])
        self.assertIn('48 versions', packet['separate_product_publication_gate'])

    def test_modified_raw_bytes_cannot_inherit_historical_log_digest(self):
        job = self.historical['runs'][0]['jobs'][0]
        path = self.retained_logs / f"{job['id']}.json"
        path.write_bytes(path.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'wrapper length or digest differs'):
            self.packet()

    def test_rehashed_wrapper_with_wrong_checkout_marker_is_rejected(self):
        job = self.historical['runs'][0]['jobs'][0]
        self.write_log(job, actual_checkout=self.local_head)
        with self.assertRaisesRegex(ValueError, 'checkout marker differs'):
            self.packet()

    def test_candidate_sha_cannot_take_credit_for_old_jobs(self):
        self.historical['runs'][0]['jobs'][0]['head_sha'] = self.local_head
        with self.assertRaisesRegex(ValueError, 'outside the published-head scope'):
            self.packet()

    def test_second_attempt_projection_cannot_take_credit_for_first_attempt(self):
        self.historical['runs'][0]['jobs'][0]['run_attempt'] = 2
        with self.assertRaisesRegex(ValueError, 'projected from another attempt'):
            self.packet()

    def test_projected_first_attempt_boolean_is_rejected(self):
        self.historical['runs'][0]['jobs'][0]['run_attempt'] = True
        with self.assertRaisesRegex(ValueError, 'projected from another attempt'):
            self.packet()

    def test_historical_merge_needs_the_exact_original_base_and_head(self):
        self.objects[self.merge_head][1].reverse()
        with self.assertRaisesRegex(ValueError, 'exact base/head parents and matching tree'):
            self.packet()

    def test_historical_merge_needs_the_original_head_tree(self):
        self.objects[self.merge_head][0] = '4' * 40
        with self.assertRaisesRegex(ValueError, 'exact base/head parents and matching tree'):
            self.packet()

    def test_workflow_drift_requires_a_new_route_review(self):
        self.workflows['local'] = {'ci.yml': 'f' * 40}
        with self.assertRaisesRegex(ValueError, 'workflow source changed'):
            self.packet()

    def test_non_descendant_refuses_before_accepting_historical_evidence(self):
        self.objects[self.local_head][1].clear()
        with self.assertRaises(subprocess.CalledProcessError):
            self.packet()

    def test_missing_platform_job_refuses_the_route(self):
        self.historical['runs'][0]['jobs'].pop()
        with self.assertRaisesRegex(ValueError, 'job matrix differs'):
            self.packet()

    def test_duplicate_fields_cannot_override_a_published_offset(self):
        raw = json.dumps(self.historical).encode('ascii').replace(b'"schema": 1', b'"schema": 1, "schema": 1')
        with self.assertRaisesRegex(ValueError, 'duplicate evidence field'):
            self.packet(raw)


if __name__ == '__main__':
    unittest.main()
