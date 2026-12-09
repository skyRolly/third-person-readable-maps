"""Durable admission and terminal replay for a separately owned Linux supervisor.

This pilot has no product or workflow entry point. The owner must authenticate
clients and obtain terminal observations from its native containment backend.
"""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import json
import os
import re
import stat
import uuid


SCOPES = {'host-preflight', 'active-step', 'matrix-runtime'}
HEX = re.compile(r'[0-9a-f]+\Z')
MAX_RECORD = 4096


def hex_id(value, width):
    return isinstance(value, str) and len(value) == width and HEX.fullmatch(value) is not None


@dataclass(frozen=True)
class Attempt:
    identity: str
    scope: str
    source: str
    workspace: str
    caller_uid: int

    def __post_init__(self):
        if (not hex_id(self.identity, 32) or not isinstance(self.scope, str) or self.scope not in SCOPES
                or not hex_id(self.source, 40) or not hex_id(self.workspace, 64)
                or type(self.caller_uid) is not int or not 0 <= self.caller_uid < 2**32):
            raise ValueError('invalid supervisor attempt binding')


class AttemptJournal:
    """Owner-only local state. Hold one pinned directory for every operation."""

    def __init__(self, directory, *, owner_uid, maximum_attempts=256):
        if type(owner_uid) is not int or owner_uid != os.geteuid():
            raise PermissionError('only the configured supervisor user may open its journal')
        if type(maximum_attempts) is not int or not 1 <= maximum_attempts <= 4096:
            raise ValueError('invalid supervisor journal capacity')
        self.owner_uid = owner_uid
        self.owner_process = os.getpid()
        self.maximum_attempts = maximum_attempts
        self._admitted = set()
        self.directory = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            self._check_owner(os.fstat(self.directory), stat.S_ISDIR, 0o700)
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        os.close(self.directory)

    def _check_owner(self, info, kind, mode):
        if not kind(info.st_mode) or info.st_uid != self.owner_uid or stat.S_IMODE(info.st_mode) != mode:
            raise PermissionError('invalid supervisor journal object ownership or permissions')
        if kind is stat.S_ISREG and info.st_nlink != 1:
            raise PermissionError('supervisor journal files must have a single link')

    @contextmanager
    def _locked(self):
        if os.getpid() != self.owner_process:
            raise PermissionError('a fork cannot inherit supervisor journal authority')
        # O_NONBLOCK avoids a substituted FIFO blocking the ownership check.
        lock = os.open('journal.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=self.directory)
        try:
            self._check_owner(os.fstat(lock), stat.S_ISREG, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield
        finally:
            os.close(lock)

    def _read(self, attempt):
        try:
            descriptor = os.open(attempt.identity + '.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=self.directory)
        except FileNotFoundError:
            return None
        with os.fdopen(descriptor, 'rb') as stream:
            self._check_owner(os.fstat(stream.fileno()), stat.S_ISREG, 0o600)
            raw = stream.read(MAX_RECORD + 1)
        if len(raw) > MAX_RECORD:
            raise ValueError('supervisor journal record exceeds limit')
        row = json.loads(raw.decode('ascii'))
        if type(row) is not dict or self._bytes(row) != raw:
            raise ValueError('noncanonical supervisor journal record')
        state = row.get('state')
        if row.get('attempt') != asdict(attempt) or row.get('schema') != 1:
            raise ValueError('supervisor journal attempt differs')
        if state in ('prepared', 'admitted', 'not-admitted', 'native-refused'):
            expected = self._record(attempt, state)
        elif state == 'retired':
            expected = self._retired(attempt, row.get('worker_pid'), row.get('returncode'))
        else:
            raise ValueError('invalid supervisor journal state')
        if raw != self._bytes(expected):
            raise ValueError('invalid supervisor journal record fields')
        return row

    @staticmethod
    def _bytes(row):
        return (json.dumps(row, ensure_ascii=True, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')

    @staticmethod
    def _record(attempt, state):
        return {'schema': 1, 'attempt': asdict(attempt), 'state': state}

    @classmethod
    def _retired(cls, attempt, worker_pid, returncode):
        if (type(worker_pid) is not int or not 0 < worker_pid < 2**31
                or type(returncode) is not int or not -255 <= returncode <= 255):
            raise ValueError('a retired worker needs its native identity and outcome')
        return dict(cls._record(attempt, 'retired'), worker_pid=worker_pid, returncode=returncode)

    def _publish(self, attempt, row):
        terminal = row['state'] in ('not-admitted', 'native-refused', 'retired')
        if terminal:
            # Each existing attempt has one terminal slot independent of
            # admission staging. An interrupted slot is retained for review.
            temporary = 'terminal-' + attempt.identity + '.pending'
        else:
            with os.scandir(self.directory) as entries:
                pending = sum(entry.name.startswith('pending-') for entry in entries)
            if pending >= self.maximum_attempts:
                raise RuntimeError('supervisor journal staging capacity reached')
            temporary = 'pending-' + uuid.uuid4().hex
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=self.directory)
        except FileExistsError as error:
            if terminal:
                raise RuntimeError('supervisor terminal staging slot is occupied') from error
            raise
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(self._bytes(row))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, attempt.identity + '.json', src_dir_fd=self.directory,
                       dst_dir_fd=self.directory)
            os.fsync(self.directory)
        finally:
            try:
                os.unlink(temporary, dir_fd=self.directory)
            except FileNotFoundError:
                pass

    def prepare(self, attempt):
        """Create the exact request without granting any launch authority."""
        with self._locked():
            row = self._read(attempt)
            if row is None:
                with os.scandir(self.directory) as entries:
                    count = sum(entry.name.endswith('.json') for entry in entries)
                if count >= self.maximum_attempts:
                    raise RuntimeError('supervisor journal capacity reached')
                row = self._record(attempt, 'prepared')
                self._publish(attempt, row)
            else:
                os.fsync(self.directory)
            return row

    def admit(self, attempt):
        """Return launch authority once, only after durable admission."""
        with self._locked():
            row = self._required(attempt)
            if row['state'] != 'prepared':
                return False
            self._publish(attempt, self._record(attempt, 'admitted'))
            self._admitted.add(attempt)
            return True

    def _required(self, attempt):
        row = self._read(attempt)
        if row is None:
            raise ValueError('no owner record for exact supervisor attempt')
        return row

    def cancel_prepared(self, attempt):
        """A surviving owner can prove no launch only before transfer."""
        with self._locked():
            row = self._required(attempt)
            if row['state'] == 'prepared':
                row = self._record(attempt, 'not-admitted')
                self._publish(attempt, row)
            else:
                os.fsync(self.directory)
            return row

    def _finish(self, attempt, row):
        with self._locked():
            current = self._required(attempt)
            if current == row:
                os.fsync(self.directory)
                self._admitted.discard(attempt)
                return row
            if current['state'] != 'admitted' or attempt not in self._admitted:
                raise ValueError('supervisor terminal observation conflicts with journal')
            self._publish(attempt, row)
            self._admitted.remove(attempt)
            return row

    def finish(self, attempt, *, worker_pid, returncode):
        """Record a native observation after the worker subtree is retired."""
        return self._finish(attempt, self._retired(attempt, worker_pid, returncode))

    def confirm_native_refusal(self, attempt):
        """Record a returned native refusal with independently proved nonacquisition."""
        return self._finish(attempt, self._record(attempt, 'native-refused'))

    def replay(self, attempt):
        """Return the exact persistent state. Admitted is always unknown."""
        with self._locked():
            row = self._required(attempt)
            os.fsync(self.directory)
            return row
