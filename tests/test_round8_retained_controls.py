"""Refuse derived platform claims that disagree with retained raw evidence."""
from copy import deepcopy
from datetime import timedelta
import hashlib
import io
import json
from pathlib import PurePosixPath
import unittest
from unittest import mock
import zipfile

import test_round8_retained_observations as retained
from verify_retained_execution import timestamp, validate_actual_job


def encoded(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode('ascii')


def first_linux(data):
    return next(row for row in data[5]['artifact_verification']['rows'] if row['runner_os'] == 'Linux')


def replace_zip_member(data, row, member, value):
    """Model a changed archived ZIP with every affected local digest updated."""
    _, _, records, contents, _, _ = data
    artifact = row['diagnostics_artifact']
    path = str(PurePosixPath(row['metadata_observation_path']).parent / 'artifacts' /
               (str(artifact['id']) + '.zip'))
    record = records[path]
    original = contents[record['member']]
    stream = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(original)) as old, zipfile.ZipFile(stream, 'w') as new:
        for info in old.infolist():
            new.writestr(info, value if info.filename == member else old.read(info.filename))
    raw = stream.getvalue()
    record.update(bytes=len(raw), sha256=retained.sha(raw))
    contents[record['member']] = raw
    artifact.update(size_in_bytes=len(raw), digest='sha256:' + retained.sha(raw))
    for entry in artifact['members']:
        if entry['name'] == member:
            entry.update(size=len(value), sha256=retained.sha(value))


def mutate_derived_data(data, variant):
    """Mutate decoded observations after authenticating the unchanged baseline.

    The job cases retain the actual API metadata. Receipt cases rebuild the
    affected inner ZIP and its declared hashes. The tree case adds a correctly
    hashed modeled commit witness. These controls do not rewrite any archive.
    """
    _, index, records, contents, validation, reports = data
    head = first_linux(data)
    if variant == 'head-job-id':
        old = head['actual_job_id']
        head['actual_job_id'] = 999999999999
        for source in validation['groups'].values():
            for row in source['ci']['evidence']:
                if row['job_id'] == old:
                    row['job_id'] = head['actual_job_id']
        return
    if variant.startswith('receipt-'):
        artifact = head['diagnostics_artifact']
        path = str(PurePosixPath(head['metadata_observation_path']).parent / 'artifacts' /
                   (str(artifact['id']) + '.zip'))
        with zipfile.ZipFile(io.BytesIO(contents[records[path]['member']])) as archive:
            receipt = json.loads(archive.read(head['receipt_member']))
        jar = 'files/libs/' + head['original_jar_name']
        head['verified_receipt_payloads'] = [row for row in head['verified_receipt_payloads']
                                           if row['receipt_path'] != jar]
        if variant == 'receipt-missing':
            del receipt['files_sha256'][jar]
        elif variant == 'receipt-mismatch':
            receipt['files_sha256'][jar] = '0' * 64
        elif variant == 'receipt-second-jar':
            receipt['files_sha256']['files/libs/unselected.jar'] = head['jar_sha256']
        else:
            raise ValueError('unknown receipt mutation')
        raw = encoded(receipt)
        head['receipt_sha256'] = retained.sha(raw)
        for source in validation['groups'].values():
            for row in source['ci']['evidence']:
                if row['job_id'] == head['actual_job_id']:
                    row['receipt_sha256'] = head['receipt_sha256']
        replace_zip_member(data, head, head['receipt_member'], raw)
        return
    merge = next(row for row in reports['merge_verification']['rows'] if row['runner_os'] == 'Linux')
    old_job = merge['job_id']
    if variant == 'merge-job-id':
        merge['job_id'] = 999999999998
    elif variant == 'distinct-tree-marked-equal':
        proof = merge['verification']['merge_source']
        old_witness = next(row for row in index['git_witnesses']
                           if row['type'] == 'commit' and row['object_id'] == proof['merge_sha'])
        previous = contents[old_witness['member']]
        raw = ('tree ' + proof['base_tree']).encode('ascii') + previous[previous.index(b'\n'):]
        identity = hashlib.sha1(b'commit ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
        member = 'git-objects/commit/' + identity
        index['git_witnesses'].append({'type': 'commit', 'object_id': identity, 'member': member,
                                       'bytes': len(raw), 'sha256': retained.sha(raw)})
        contents[member] = raw
        proof.update(merge_sha=identity, merge_tree=proof['base_tree'], head_tree_equal=True)
        merge['verification'].update(source_sha=identity, actual_checkout_sha=identity,
                                     source_tree=proof['base_tree'])
    else:
        raise ValueError('unknown derived observation mutation')
    for source in validation['groups'].values():
        for position, row in enumerate(source['merge_integration']['evidence']):
            if row['job_id'] == old_job:
                source['merge_integration']['evidence'][position] = deepcopy(merge)


class RetainedPlatformControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = retained.RoundEightRetainedObservations().platform()

    def replay(self, data, method):
        check = retained.RoundEightRetainedObservations(method)
        with mock.patch.object(check, 'platform', return_value=data):
            getattr(check, method)()

    def test_reported_head_and_merge_ids_require_actual_metadata(self):
        for variant, method in (
                ('head-job-id', 'test_head_reports_bind_every_actual_attempt_receipt_and_downloaded_payload'),
                ('merge-job-id', 'test_merge_witnesses_and_native_reports_retain_their_separate_execution_identities')):
            with self.subTest(variant=variant):
                changed = deepcopy(self.baseline)
                mutate_derived_data(changed, variant)
                with self.assertRaisesRegex(ValueError, 'missing from retained job metadata'):
                    self.replay(changed, method)

    def test_receipt_jar_binding_is_required_when_reported_payload_list_omits_it(self):
        for variant in ('receipt-missing', 'receipt-mismatch', 'receipt-second-jar'):
            with self.subTest(variant=variant):
                changed = deepcopy(self.baseline)
                mutate_derived_data(changed, variant)
                with self.assertRaises(AssertionError):
                    self.replay(changed, 'test_head_reports_bind_every_actual_attempt_receipt_and_downloaded_payload')

    def test_valid_receipt_jar_is_independently_checked_without_reported_payload_entry(self):
        changed = deepcopy(self.baseline)
        head = first_linux(changed)
        head['verified_receipt_payloads'] = [row for row in head['verified_receipt_payloads']
                                           if row['archive_member'] != 'selected-artifact.jar']
        self.replay(changed, 'test_head_reports_bind_every_actual_attempt_receipt_and_downloaded_payload')

    def test_witnessed_distinct_merge_tree_cannot_claim_equivalence_to_skip_artifacts(self):
        changed = deepcopy(self.baseline)
        mutate_derived_data(changed, 'distinct-tree-marked-equal')
        with self.assertRaises(AssertionError):
            self.replay(changed, 'test_merge_witnesses_and_native_reports_retain_their_separate_execution_identities')


class RetainedActualJobControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = retained.RoundEightRetainedObservations().platform()
        head = first_linux(data)
        cls.metadata = json.loads(data[3][data[2][head['metadata_observation_path']]['member']])
        cls.arguments = {'run_id': head['run_id'], 'run_attempt': head['run_attempt'],
            'job_id': head['actual_job_id'], 'actual_attempt': head['actual_job_run_attempt'],
            'source_commit': head['source_commit'], 'source_branch': head['branch'],
            'runner_os': 'Linux', 'role': 'head'}

    def test_actual_metadata_positive_and_identity_or_collection_mutations(self):
        selected = validate_actual_job(self.metadata, **self.arguments)
        self.assertEqual(selected['id'], self.arguments['job_id'])
        variants = ('run-id', 'run-source', 'run-branch', 'run-repository', 'run-workflow',
                    'run-failed', 'job-id-float', 'job-run', 'job-source', 'job-branch',
                    'job-name', 'job-attempt', 'job-failed', 'truncated', 'duplicate',
                    'reported-job-float', 'reported-attempt-bool')
        for variant in variants:
            with self.subTest(variant=variant):
                changed, arguments = deepcopy(self.metadata), dict(self.arguments)
                job = next(row for row in changed['all_jobs']['jobs'] if row['id'] == arguments['job_id'])
                if variant == 'run-id': changed['run']['id'] += 1
                elif variant == 'run-source': changed['run']['head_sha'] = 'f' * 40
                elif variant == 'run-branch': changed['run']['head_branch'] += '-other'
                elif variant == 'run-repository': changed['run']['repository']['id'] += 1
                elif variant == 'run-workflow': changed['run']['workflow_id'] += 1
                elif variant == 'run-failed': changed['run']['conclusion'] = 'failure'
                elif variant == 'job-id-float': job['id'] = float(job['id'])
                elif variant == 'job-run': job['run_id'] += 1
                elif variant == 'job-source': job['head_sha'] = 'f' * 40
                elif variant == 'job-branch': job['head_branch'] += '-other'
                elif variant == 'job-name': job['name'] = 'Merge integration (ubuntu-latest)'
                elif variant == 'job-attempt': job['run_attempt'] += 1
                elif variant == 'job-failed': job['conclusion'] = 'failure'
                elif variant == 'truncated': changed['all_jobs']['total_count'] += 1
                elif variant == 'duplicate':
                    changed['all_jobs']['jobs'].append(deepcopy(job))
                    changed['all_jobs']['total_count'] += 1
                elif variant == 'reported-job-float': arguments['job_id'] = float(arguments['job_id'])
                elif variant == 'reported-attempt-bool': arguments['actual_attempt'] = True
                with self.assertRaises(ValueError):
                    validate_actual_job(changed, **arguments)

    def test_retained_first_attempt_passes_and_later_projection_cannot_relabel_it(self):
        changed, arguments = deepcopy(self.metadata), dict(self.arguments)
        previous = timestamp(changed['run']['updated_at'])
        changed['run'].update(run_attempt=2, run_started_at=(previous + timedelta(minutes=1)).isoformat(),
                              updated_at=(previous + timedelta(minutes=2)).isoformat())
        arguments['run_attempt'] = 2
        self.assertEqual(validate_actual_job(changed, **arguments)['run_attempt'], 1)
        arguments['actual_attempt'] = 2
        with self.assertRaisesRegex(ValueError, 'actual attempt'):
            validate_actual_job(changed, **arguments)
        job = next(row for row in changed['all_jobs']['jobs'] if row['id'] == arguments['job_id'])
        job['run_attempt'] = 2
        with self.assertRaisesRegex(ValueError, 'actual execution interval'):
            validate_actual_job(changed, **arguments)

    def test_retained_later_attempt_requires_its_unique_original_attempt_record(self):
        changed, arguments = deepcopy(self.metadata), dict(self.arguments)
        earlier = deepcopy(changed['run'])
        earlier['run_attempt'] = 2
        previous = timestamp(changed['run']['updated_at'])
        changed['run'].update(run_attempt=3, run_started_at=(previous + timedelta(minutes=1)).isoformat(),
                              updated_at=(previous + timedelta(minutes=2)).isoformat())
        changed['attempts'] = [earlier]
        job = next(row for row in changed['all_jobs']['jobs'] if row['id'] == arguments['job_id'])
        job['run_attempt'] = 2
        arguments.update(run_attempt=3, actual_attempt=2)
        self.assertEqual(validate_actual_job(changed, **arguments)['run_attempt'], 2)
        for variant in ('missing', 'duplicate', 'source', 'number-float', 'late-start'):
            with self.subTest(variant=variant):
                invalid = deepcopy(changed)
                if variant == 'missing': invalid['attempts'] = []
                elif variant == 'duplicate': invalid['attempts'].append(deepcopy(earlier))
                elif variant == 'source': invalid['attempts'][0]['head_sha'] = 'f' * 40
                elif variant == 'number-float': invalid['attempts'][0]['run_attempt'] = 2.0
                elif variant == 'late-start':
                    invalid['attempts'][0]['run_started_at'] = invalid['run']['run_started_at']
                with self.assertRaises(ValueError):
                    validate_actual_job(invalid, **arguments)


if __name__ == '__main__':
    unittest.main()
