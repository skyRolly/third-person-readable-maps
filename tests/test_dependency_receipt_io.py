"""Offline receipt durability and ordinary interrupted-transaction controls."""
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import unittest
from unittest import mock

from test_dependency_submission import (
    MOCK_VERIFIER_DIGESTS, outcome_temporary_directory, submission,
)


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'),
                     'protected publication receipts require POSIX')
class ReceiptIOTests(unittest.TestCase):
    def setUp(self):
        temporary = outcome_temporary_directory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.path = self.directory / 'receipt.json'
        self.raw = b'{"state":"committed","submission_id":9}\n'

    def test_receipt_replaces_existing_regular_file_through_one_directory(self):
        self.path.write_bytes(b'previous receipt\n')
        previous = self.path.stat().st_ino
        original_open = os.open
        original_replace = os.replace
        original_fsync = os.fsync
        operations = mock.Mock()
        descriptors = []

        def record_open(*args, **kwargs):
            fd = original_open(*args, **kwargs)
            descriptors.append(fd)
            return fd

        with mock.patch.object(submission.os, 'open', side_effect=record_open) as opened, \
                mock.patch.object(submission.os, 'replace', wraps=original_replace) as replaced, \
                mock.patch.object(submission.os, 'fsync', wraps=original_fsync) as synced:
            operations.attach_mock(replaced, 'replace')
            operations.attach_mock(synced, 'fsync')
            submission.write_outcome_receipt(self.path, self.raw)
        self.assertEqual(self.raw, self.path.read_bytes())
        self.assertNotEqual(previous, self.path.stat().st_ino)
        self.assertEqual(0o600, stat.S_IMODE(self.path.stat().st_mode))
        self.assertEqual(2, opened.call_count)
        parent_call, stage_call = opened.call_args_list
        self.assertEqual(self.directory, parent_call.args[0])
        self.assertTrue(parent_call.args[1] & os.O_DIRECTORY)
        self.assertTrue(parent_call.args[1] & os.O_NOFOLLOW)
        self.assertTrue(stage_call.args[1] & os.O_EXCL)
        self.assertTrue(stage_call.args[1] & os.O_NOFOLLOW)
        self.assertTrue(stage_call.args[1] & os.O_CREAT)
        self.assertEqual(0o600, stage_call.args[2])
        directory_fd, staging_fd = descriptors
        self.assertEqual(directory_fd, stage_call.kwargs['dir_fd'])
        self.assertEqual([
            mock.call.fsync(staging_fd),
            mock.call.replace(stage_call.args[0], self.path.name,
                              src_dir_fd=directory_fd, dst_dir_fd=directory_fd),
            mock.call.fsync(directory_fd),
        ], operations.mock_calls)
        self.assertEqual([], list(self.directory.glob('.receipt-*.tmp')))

    def test_receipt_requires_absolute_path_and_owned_nonwritable_parent(self):
        with self.assertRaisesRegex(submission.Rejected, 'absolute'):
            submission.write_outcome_receipt(Path('receipt.json'), self.raw)
        parent = self.directory / 'shared'
        parent.mkdir()
        parent.chmod(0o770)
        with self.assertRaisesRegex(submission.Rejected, 'not writable by other users'):
            submission.write_outcome_receipt(parent / 'receipt.json', self.raw)
        self.assertEqual([], list(parent.iterdir()))

    def test_receipt_rejects_untrusted_ancestor_before_creating_output(self):
        ancestor = self.directory / 'shared'
        ancestor.mkdir()
        ancestor.chmod(0o770)
        parent = ancestor / 'owned'
        parent.mkdir(mode=0o700)
        with self.assertRaisesRegex(submission.Rejected, 'untrusted ancestor'):
            submission.write_outcome_receipt(parent / 'receipt.json', self.raw)
        self.assertEqual([], list(parent.iterdir()))

    def test_staging_sync_failure_preserves_previous_receipt_and_diagnostic_bytes(self):
        self.path.write_bytes(b'previous receipt\n')
        with mock.patch.object(submission.os, 'fsync', side_effect=OSError('storage unavailable')):
            with self.assertRaisesRegex(OSError, 'storage unavailable'):
                submission.write_outcome_receipt(self.path, self.raw)
        self.assertEqual(b'previous receipt\n', self.path.read_bytes())
        stage, = self.directory.glob('.receipt-*.tmp')
        self.assertEqual(self.raw, stage.read_bytes())

    def test_both_committed_cli_modes_use_protected_writer(self):
        digest = 'sha256:' + 'a' * 64
        for mode in ('submitted', 'recovered'):
            with self.subTest(mode=mode):
                receipt = {'mode': mode, 'submission_id': 9, 'request_digest': digest}
                arguments = ['--receipt', str(self.path), '--outcome-store', str(self.directory)]
                arguments += ['--submit'] if mode == 'submitted' else ['--recover-receipt', digest]
                store = mock.Mock()
                store.recover_receipt.return_value = receipt
                with mock.patch.object(submission, 'live_receipt', return_value=receipt) as live, \
                        mock.patch.object(submission, 'outcome_store_for_receipt', return_value=store), \
                        mock.patch.object(submission, 'write_outcome_receipt',
                                          wraps=submission.write_outcome_receipt) as writer, \
                        mock.patch('builtins.print'):
                    self.assertEqual(0, submission.main(arguments))
                writer.assert_called_once()
                self.assertEqual(receipt, json.loads(self.path.read_bytes()))
                if mode == 'recovered':
                    live.assert_not_called()
                    store.recover_receipt.assert_called_once_with(digest)

    def test_committed_cli_write_failures_retain_remote_identity(self):
        digest = 'sha256:' + 'b' * 64
        receipt = {'mode': 'submitted', 'submission_id': 9, 'request_digest': digest}
        for failure in (OSError('storage unavailable'), submission.Rejected('untrusted output')):
            with self.subTest(failure=type(failure).__name__), \
                    mock.patch.object(submission, 'live_receipt', return_value=receipt), \
                    mock.patch.object(submission, 'write_outcome_receipt', side_effect=failure):
                with self.assertRaises(submission.PublicationOutcomeError) as caught:
                    submission.main(['--submit', '--receipt', str(self.path),
                                     '--outcome-store', str(self.directory)])
                self.assertEqual('committed', caught.exception.state)
                self.assertEqual(9, caught.exception.submission_id)
                self.assertEqual(digest, caught.exception.request_digest)
                self.assertIs(failure, caught.exception.__cause__)


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'),
                     'protected publication store requires POSIX')
class ReceiptRollbackTests(unittest.TestCase):
    def setUp(self):
        temporary = outcome_temporary_directory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.store = submission.PublicationOutcomeStore.initialize(self.directory)
        raw = b'ordinary fixture snapshot'
        receipt = {
            'repository': submission.REPOSITORY,
            'consumer_sha': 'a' * 40,
            'source_sha': 'b' * 40,
            'source_ref': 'refs/pull/13/merge',
            'producer_run_id': 123,
            'run_attempt': 2,
            'producer_job_id': 456,
            'artifact_id': 789,
            'snapshot_digest': submission.digest(raw),
            'validated_at_utc': submission.now_utc(),
            **MOCK_VERIFIER_DIGESTS,
        }
        with self.store.exclusive():
            self.request_digest, previous = self.store._reserve(receipt, raw)
            self.assertIsNone(previous)
            self.store._finish(self.request_digest, 'committed', 9)
        self.original_receipt = self.store.recover_receipt(self.request_digest)

    def test_interrupted_ordinary_transaction_requires_operator_rollback(self):
        with self.store.exclusive(), self.store._connect() as db:
            db.execute('CREATE TABLE receipt_pressure (payload BLOB NOT NULL)')
            db.executemany('INSERT INTO receipt_pressure VALUES (?)', [(b'A' * 4096,)] * 256)
        database = self.directory / self.store.DB
        # An ordinary process exit during a large uncommitted update leaves
        # rollback work. No network operation or publication is performed.
        child = '''import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute('PRAGMA cache_size = 1')
db.execute('PRAGMA synchronous = FULL')
db.execute('BEGIN IMMEDIATE')
db.execute('UPDATE receipt_pressure SET payload = ?', (b'B' * 4096,))
os._exit(72)
'''
        result = subprocess.run([sys.executable, '-I', '-S', '-c', child, str(database)],
                                capture_output=True, timeout=15, check=False)
        self.assertEqual(72, result.returncode, result.stderr)
        journal = self.directory / (self.store.DB + '-journal')
        self.assertGreater(journal.stat().st_size, 512)
        before = {path: path.read_bytes() for path in (database, journal)}
        with self.assertRaisesRegex(submission.Rejected, 'operator-controlled SQLite rollback') as caught:
            self.store.recover_receipt(self.request_digest)
        self.assertEqual(getattr(sqlite3, 'SQLITE_READONLY_ROLLBACK', 776),
                         caught.exception.__cause__.sqlite_errorcode)
        self.assertEqual(before, {path: path.read_bytes() for path in before})
        # The separately authorized operator holds the existing store lock.
        # Opening the existing store lets SQLite perform its own rollback;
        # the operator does not edit outcomes or remove a journal.
        with self.store.exclusive(), self.store._connect() as db:
            self.assertEqual(256, db.execute('SELECT count(*) FROM receipt_pressure WHERE payload = ?',
                                             (b'A' * 4096,)).fetchone()[0])
            self.assertEqual([('committed', 9)], db.execute(
                'SELECT state, submission_id FROM outcomes').fetchall())
        self.assertFalse(journal.exists())
        self.assertEqual(self.original_receipt, self.store.recover_receipt(self.request_digest))

    def test_other_sqlite_errors_keep_their_original_classification(self):
        failure = sqlite3.OperationalError('ordinary unrelated storage failure')
        failure.sqlite_errorcode = sqlite3.SQLITE_BUSY
        with mock.patch.object(self.store, '_connect', side_effect=failure):
            with self.assertRaises(sqlite3.OperationalError) as caught:
                self.store.recover_receipt(self.request_digest)
        self.assertIs(failure, caught.exception)


if __name__ == '__main__':
    unittest.main()
