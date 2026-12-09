import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
if sys.platform.startswith('linux'):
    import select

    sys.path.insert(0, str(SCRIPTS))
    from supervisor_attempt_journal import Attempt, AttemptJournal


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux owner journal pilot')
class SupervisorAttemptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.uid = os.geteuid()
        self.attempt = Attempt('1' * 32, 'host-preflight', 'a' * 40, 'b' * 64, self.uid)

    def journal(self, **options):
        return AttemptJournal(self.path, owner_uid=self.uid, **options)

    def test_same_id_cannot_change_scope_source_workspace_or_client(self):
        with self.journal() as journal:
            journal.prepare(self.attempt)
            attempts = (
                Attempt(self.attempt.identity, 'matrix-runtime', 'a' * 40, 'b' * 64, self.uid),
                Attempt(self.attempt.identity, 'host-preflight', 'c' * 40, 'b' * 64, self.uid),
                Attempt(self.attempt.identity, 'host-preflight', 'a' * 40, 'c' * 64, self.uid),
                Attempt(self.attempt.identity, 'host-preflight', 'a' * 40, 'b' * 64, self.uid + 1),
            )
            for attempt in attempts:
                with self.subTest(attempt=attempt), self.assertRaisesRegex(ValueError, 'attempt differs'):
                    journal.replay(attempt)

    def test_foreign_or_substituted_state_is_not_proof(self):
        self.path.chmod(0o755)
        with self.assertRaises(PermissionError):
            self.journal()
        self.path.chmod(0o700)
        with self.assertRaises(PermissionError):
            AttemptJournal(self.path, owner_uid=self.uid + 1)
        with self.journal() as journal:
            with self.assertRaisesRegex(ValueError, 'no owner record'):
                journal.replay(self.attempt)
            row = self.path / (self.attempt.identity + '.json')
            row.symlink_to('someone-elses-receipt.json')
            with self.assertRaises(OSError):
                journal.prepare(self.attempt)
            row.unlink()
            os.mkfifo(row, 0o600)
            with self.assertRaises(PermissionError):
                journal.replay(self.attempt)

    def test_known_native_refusal_stays_distinct_from_never_admitted(self):
        with self.journal() as journal, self.journal() as other:
            journal.prepare(self.attempt)
            self.assertTrue(journal.admit(self.attempt))
            self.assertFalse(other.admit(self.attempt))
            self.assertEqual(other.cancel_prepared(self.attempt)['state'], 'admitted')
            with self.assertRaisesRegex(ValueError, 'conflicts'):
                other.confirm_native_refusal(self.attempt)
            self.assertEqual(journal.confirm_native_refusal(self.attempt)['state'], 'native-refused')
            self.assertEqual(other.confirm_native_refusal(self.attempt), journal.replay(self.attempt))
            with self.assertRaisesRegex(ValueError, 'conflicts'):
                journal.finish(self.attempt, worker_pid=1, returncode=0)

    def test_capacity_does_not_delete_or_replace_history(self):
        other = Attempt('2' * 32, 'active-step', 'a' * 40, 'b' * 64, self.uid)
        with self.journal(maximum_attempts=1) as journal:
            journal.prepare(self.attempt)
            journal.cancel_prepared(self.attempt)
            with self.assertRaisesRegex(RuntimeError, 'journal capacity'):
                journal.prepare(other)
            self.assertEqual(journal.replay(self.attempt)['state'], 'not-admitted')

    def test_terminal_staging_survives_exhausted_admission_staging(self):
        refused = Attempt('2' * 32, 'active-step', 'a' * 40, 'b' * 64, self.uid)
        prepared = Attempt('3' * 32, 'matrix-runtime', 'a' * 40, 'b' * 64, self.uid)
        with self.journal(maximum_attempts=3) as journal:
            for attempt in (self.attempt, refused, prepared):
                journal.prepare(attempt)
            self.assertTrue(journal.admit(self.attempt))
            self.assertTrue(journal.admit(refused))
            pending = {self.path / ('pending-' + str(number)): str(number).encode('ascii')
                       for number in range(3)}
            for path, raw in pending.items():
                path.write_bytes(raw)
            with self.assertRaisesRegex(RuntimeError, 'journal staging capacity'):
                journal.admit(prepared)
            with subprocess.Popen([sys.executable, '-I', '-S', '-c', 'raise SystemExit(7)'], env={}) as worker:
                row = journal.finish(self.attempt, worker_pid=worker.pid, returncode=worker.wait(timeout=10))
            self.assertEqual((row['state'], row['returncode']), ('retired', 7))
            self.assertEqual(journal.confirm_native_refusal(refused)['state'], 'native-refused')
            self.assertEqual(journal.cancel_prepared(prepared)['state'], 'not-admitted')
            self.assertEqual({path: path.read_bytes() for path in pending}, pending)
            self.assertEqual(list(self.path.glob('terminal-*.pending')), [])
        with self.journal(maximum_attempts=3) as restarted:
            self.assertEqual(restarted.replay(self.attempt), row)
            self.assertFalse(restarted.admit(self.attempt))

    def test_occupied_terminal_slot_preserves_unknown_and_exact_staging_bytes(self):
        with self.journal() as journal:
            journal.prepare(self.attempt)
            self.assertTrue(journal.admit(self.attempt))
            pending = self.path / ('terminal-' + self.attempt.identity + '.pending')
            pending.write_bytes(b'interrupted terminal staging')
            with self.assertRaisesRegex(RuntimeError, 'terminal staging slot is occupied'):
                journal.confirm_native_refusal(self.attempt)
            self.assertEqual(pending.read_bytes(), b'interrupted terminal staging')
            self.assertEqual(journal.replay(self.attempt)['state'], 'admitted')
        with self.journal() as restarted:
            self.assertFalse(restarted.admit(self.attempt))
            with self.assertRaisesRegex(ValueError, 'conflicts'):
                restarted.confirm_native_refusal(self.attempt)

    def test_lost_directory_sync_cannot_grant_launch(self):
        with self.journal() as journal:
            journal.prepare(self.attempt)
            original = os.fsync

            def fail_directory(fd):
                if fd == journal.directory:
                    raise OSError('simulated directory sync refusal')
                original(fd)

            with patch('supervisor_attempt_journal.os.fsync', side_effect=fail_directory):
                with self.assertRaisesRegex(OSError, 'sync refusal'):
                    journal.admit(self.attempt)
            self.assertEqual(journal.replay(self.attempt)['state'], 'admitted')
            self.assertFalse(journal.admit(self.attempt))
            with self.assertRaisesRegex(ValueError, 'conflicts'):
                journal.confirm_native_refusal(self.attempt)

    def die_at(self, stage):
        code = '''
import os, subprocess, sys, time
sys.path.insert(0, sys.argv[1])
from supervisor_attempt_journal import Attempt, AttemptJournal
uid = os.geteuid()
attempt = Attempt('1' * 32, 'host-preflight', 'a' * 40, 'b' * 64, uid)
stage = sys.argv[3]
with AttemptJournal(sys.argv[2], owner_uid=uid) as owner:
    if stage == 'replay':
        assert owner.replay(attempt)['state'] == 'retired'
        assert not owner.admit(attempt)
    else:
        owner.prepare(attempt)
    if stage not in ('prepared', 'replay'):
        assert owner.admit(attempt)
    if stage in ('worker-reaped', 'terminal'):
        worker = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'raise SystemExit(7)'], env={})
        result = worker.wait(timeout=10)
        if stage == 'terminal':
            owner.finish(attempt, worker_pid=worker.pid, returncode=result)
    print(stage, flush=True)
    time.sleep(60)
'''
        child = subprocess.Popen([sys.executable, '-I', '-S', '-c', code, str(SCRIPTS), str(self.path), stage],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={})
        try:
            self.assertTrue(select.select([child.stdout], [], [], 15)[0], stage)
            self.assertEqual(child.stdout.readline().decode('ascii').strip(), stage)
        finally:
            child.kill()
            _, errors = child.communicate(timeout=10)
        self.assertEqual(child.returncode, -9, errors)

    def test_hard_death_before_admission_can_settle_without_worker(self):
        self.die_at('prepared')
        with self.journal() as restarted:
            self.assertEqual(restarted.cancel_prepared(self.attempt)['state'], 'not-admitted')
            self.assertFalse(restarted.admit(self.attempt))

    def test_hard_death_while_launch_outcome_is_missing_stays_fenced(self):
        self.die_at('admitted')
        with self.journal() as restarted:
            self.assertEqual(restarted.cancel_prepared(self.attempt)['state'], 'admitted')
            self.assertFalse(restarted.admit(self.attempt))
            with self.assertRaisesRegex(ValueError, 'conflicts'):
                restarted.confirm_native_refusal(self.attempt)

    def test_hard_death_after_reap_before_observation_keeps_unknown(self):
        self.die_at('worker-reaped')
        with self.journal() as restarted:
            self.assertEqual(restarted.replay(self.attempt)['state'], 'admitted')
            self.assertFalse(restarted.admit(self.attempt))

    def test_lost_reply_replays_same_terminal_result(self):
        self.die_at('terminal')
        self.die_at('replay')
        with self.journal() as restarted:
            row = restarted.replay(self.attempt)
            self.assertEqual((row['state'], row['returncode']), ('retired', 7))
            self.assertFalse(restarted.admit(self.attempt))
            self.assertEqual(restarted.finish(self.attempt, worker_pid=row['worker_pid'], returncode=7), row)
            with self.assertRaisesRegex(ValueError, 'conflicts'):
                restarted.finish(self.attempt, worker_pid=row['worker_pid'], returncode=0)
