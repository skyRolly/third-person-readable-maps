#!/usr/bin/env python3
"""Own local builds and publish receipts for privately captured source bytes."""
from contextlib import contextmanager, nullcontext
import ctypes
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from gradle_launcher import gradle_command
from local_build_inputs import (argument_records, cache_policy, capture_sources, is_link_or_junction,
                                normalized_arguments, preview_arguments,
                                receipt_arguments, source_identity, tool_environment, tracked_inputs,
                                validate_arguments)
from run_mixin_fixture_matrix import (ContainmentCleanupError, caller_loader_path, cancellation_signals, finish_status_streams,
                                      require_supported_host, run_runtime,
                                      write_cleanup_receipt)
from windows_process_owner import (UnsupportedWindowsHost, failed_output_streams,
                                   retained_output_delivery_failure)
import raw_output_move
import verify_dependency_snapshot_source

ROOT = Path(__file__).resolve().parents[1]
STATE_NAME = '.local-validation'
PUBLICATION_SCOPE = 'Last successful local validation; the bundle rename is the authoritative commit.'
PREVIEW_OPTIONS = {'--dry-run', '-m', '--m', '-qm', '--dry', '--task-graph', '-task-graph',
                   '--task-g', '--help', '-h', '-?', '--version', '-v', '--status', '--stop'}
MAX_RECOVERY_ATTEMPTS = 3
MAX_VALIDATED_BUNDLES = 3
MAX_HISTORY_BYTES = 2 * 1024 * 1024 * 1024
MAX_MATRIX_DIAGNOSTIC_BYTES = 8 * 1024 * 1024
MAX_MATRIX_DIAGNOSTIC_TOTAL_BYTES = 64 * 1024 * 1024
MAX_MATRIX_DIAGNOSTICS = 1024
MAX_STOP_JOURNAL_STAGING_FILES = 16
_FAILED_STATUS_PIPES = None


class RecoveryRequired(RuntimeError):
    """A fixed, non-sensitive diagnostic for an unresolved process owner."""


class RawOutputRefusal(ValueError):
    """Output migration was refused before entering the rename operation."""


class RawOutputCapabilityRefusal(RawOutputRefusal):
    """The host cannot safely provide the requested ordinary output move."""

    MESSAGE = ('Certified raw output movement is unavailable on this host. '
               'Use --candidate for a private unvalidated build, --validate for a private validated bundle, '
               'or retain the existing state for reconciliation.')


class JournalLockTimeout(RuntimeError):
    """The bounded public-journal I/O lock remained owned by another reader."""


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def status_message(message, **options):
    """Keep informational console delivery separate from the build outcome."""
    stream = options.get('file')
    if stream is None:
        stream = sys.stdout
    if any(stream is failed for failed in (_FAILED_STATUS_PIPES or ())):
        # Attempt failure and bookkeeping warnings remain in their journals.
        # A terminal delivery failure must not retry an open but full pipe.
        return
    try:
        print(message, **options)
    except InterruptedError:
        raise
    except (OSError, ValueError):
        pass


def avoid_failed_status_pipes(error):
    """Remember failed CLI destinations without redirecting active workers."""
    if _FAILED_STATUS_PIPES is None:
        return
    for stream in failed_output_streams(error, (sys.stdout, sys.stderr)):
        if not any(stream is failed for failed in _FAILED_STATUS_PIPES):
            _FAILED_STATUS_PIPES.append(stream)




def atomic_json(path, value):
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        with temporary.open('x', encoding='utf-8', newline='\n') as output:
            json.dump(value, output, indent=2, sort_keys=True)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        # Stop can inspect an ordinary journal while its owner still holds the
        # checkout lock. Windows read handles can deny replacement, so both
        # readers and final writes share a short, separate I/O lock.
        with journal_access(path):
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def is_preview(arguments):
    try:
        return preview_arguments(arguments) is not None
    except ValueError:
        return False


def child_environment():
    forbidden = {'GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN',
                 'GH_ENTERPRISE_TOKEN', 'GITHUB_API_TOKEN', 'JAVA_TOOL_OPTIONS',
                 '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS', 'JDK_JAVAC_OPTIONS', 'CLASSPATH'}
    environment = {name: value for name, value in os.environ.items() if name.upper() not in forbidden}
    if sys.platform.startswith('linux') and 'LD_LIBRARY_PATH' in environment:
        environment['LD_LIBRARY_PATH'] = caller_loader_path(environment['LD_LIBRARY_PATH'], os.getcwd())
    return environment


@contextmanager
def checkout_lock(state, *, wait=False):
    if is_link_or_junction(state):
        raise ValueError('local validation state must not be a symlink')
    state.mkdir(exist_ok=True)
    path = state / 'checkout.lock'
    if is_link_or_junction(path):
        raise ValueError('checkout lock must not be a symlink')
    with path.open('a+b') as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b'0')
            handle.flush()
        handle.seek(0)
        deadline = time.monotonic() + 10 if wait else None
        while True:
            try:
                if os.name == 'nt':
                    import msvcrt
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if not wait or exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise RuntimeError('another local build/validation owns this checkout') from exc
                if time.monotonic() >= deadline:
                    raise JournalLockTimeout('local owner journal remained busy until its I/O deadline') from exc
                time.sleep(0.01)
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def state_directory(state, name):
    directory = state / name
    if is_link_or_junction(directory):
        raise ValueError('local validation directory must not be a symlink')
    directory.mkdir(exist_ok=True)
    return directory


@contextmanager
def journal_access(path):
    """Serialize only public owner-journal I/O, never worker execution."""
    if path.name in ('latest-attempt.json', 'latest-preview.json'):
        with checkout_lock(state_directory(path.parent, 'journal-access'), wait=True):
            yield
    else:
        yield


def require_no_pending_host_probe(state):
    marker = state / 'host-preflight.json'
    if is_link_or_junction(marker) or marker.exists():
        raise RecoveryRequired('Initial Linux probe cleanup needs independent reconciliation; '
                               'preserve the host-preflight.json record and follow the README recovery procedure.')


def initial_linux_preflight(state):
    """Keep a persisted refusal if an initial probe's cleanup is not proved.

    The operation's state lock serializes this intent with later local attempts.
    A killed caller leaves the marker in place; a later caller never guesses
    that the original probe exited from a recycled PID or a missing handle.
    """
    marker = state / 'host-preflight.json'
    require_no_pending_host_probe(state)
    atomic_json(marker, {'schema': 1, 'id': uuid.uuid4().hex,
                         'status': 'cleanup-pending', 'started_at_utc': utc_now()})
    try:
        require_supported_host()
    except ContainmentCleanupError:
        # Keep the intent even when the native boundary returned no process
        # identity. Neither an errno nor a new successful probe proves cleanup
        # of the earlier attempt.
        raise
    except BaseException:
        marker.unlink()
        raise
    else:
        marker.unlink()


def independent_daemon_stop(arguments):
    """Recognize the narrow daemon-control operation that needs no build state."""
    records = argument_records(arguments)
    allowed = {'stop', 'gradle-user-home', 'console', 'quiet', 'warn', 'info',
               'debug', 'stacktrace', 'full-stacktrace', 'offline', 'no-daemon'}
    return (any(record['name'] == 'stop' for record in records) and
            all(record['name'] in allowed for record in records))


@contextmanager
def reconcile_daemon_control(root, state, *, read_only=False):
    """Check stop cleanup while holding the shared step-admission lock."""
    control = state_directory(state, 'daemon-control')
    # A live stop invocation owns this separate lock. A dead caller releases
    # the lock, but its journal still requires the original cleanup receipt.
    with checkout_lock(control):
        require_no_pending_host_probe(control)
        if read_only:
            check_previous_processes(control, 'latest-preview.json')
        else:
            reconcile_previous(root, control, 'latest-preview.json', allow_unavailable_preview_metadata=True)
            reclaim_staging(control)
        yield control


def check_previous_processes(state, journal):
    """Check prior owner proof without repairing a journal or moving output."""
    path = state / journal
    with journal_access(path):
        if is_link_or_junction(path):
            raise RecoveryRequired('Previous local owner journal must not be a link.')
        if not path.exists():
            return
        if not path.is_file():
            raise RecoveryRequired('Previous local owner journal must be a regular file.')
        previous = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(previous, dict):
        raise RecoveryRequired('Previous local owner journal must contain an object.')
    if previous.get('status') == 'cleanup-unresolved' and 'active_step' not in previous:
        raise RecoveryRequired('Unresolved local owner journal has no cleanup reference.')
    completed_step(state, previous)
    transition = previous.get('raw_output_transition')
    if (isinstance(transition, dict) and transition.get('state') in ('migration-pending', 'migrated')
            and 'build_step' in transition):
        completed_step(state, {'id': previous.get('id'), 'active_step': transition['build_step']})
    return previous


def require_proved_ordinary_steps(state):
    """Refuse stop while an admitted ordinary step lacks its completion proof.

    The caller holds the daemon-control lock. Ordinary steps publish their
    active reference under that same lock before entering the supervisor.
    This is conservative admission fencing, not a claim that intent proves
    worker creation. Reading a valid old receipt never clears its journal.
    """
    for name in ('latest-attempt.json', 'latest-preview.json'):
        try:
            check_previous_processes(state, name)
        except (OSError, ValueError, RecoveryRequired) as error:
            raise RecoveryRequired('An ordinary build or preview step has no verified completion; '
                                   'stop was not started. Wait for that step or reconcile its cleanup.') from error


def migration_origin_witness(root, destination, original):
    """Anchor the exact prior tree before the owner journals a native move."""
    nonce = uuid.uuid4().hex
    name = '.local-output-origin-' + nonce + '.json'
    marker = root / 'build' / name
    anchor = destination.parent / ('migration-anchor-' + nonce + '.json')
    raw = (json.dumps({'schema': 1, 'nonce': nonce, 'source': 'build',
                       'destination': destination.relative_to(root).as_posix()},
                      sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
    raw_output_move._write_new(marker, raw)
    marker_identity = raw_output_move.native_identity(marker, directory=False)
    os.link(marker, anchor)
    if (raw_output_move.native_identity(anchor, directory=False) != marker_identity
            or raw_output_move.native_identity(marker, directory=False) != marker_identity
            or raw_output_move.native_identity(root / 'build', directory=True) != original):
        raise RawOutputRefusal('build output origin changed before migration intent')
    witness = {'schema': 1, 'directory_identity': original, 'marker_name': name,
               'marker_identity': marker_identity, 'marker_sha256': hashlib.sha256(raw).hexdigest(),
               'marker_bytes': len(raw), 'anchor': anchor.relative_to(root).as_posix()}
    require_migration_origin(root, root / STATE_NAME,
                             {'id': destination.parent.name, 'previous_output_identity': witness}, root / 'build')
    return witness


def require_migration_origin(root, state, attempt, location):
    """Require the retained original tree, never a newly certified replacement."""
    witness = attempt.get('previous_output_identity')
    expected_fields = {'schema', 'directory_identity', 'marker_name', 'marker_identity',
                       'marker_sha256', 'marker_bytes', 'anchor'}
    if (not isinstance(witness, dict) or set(witness) != expected_fields
            or type(witness['schema']) is not int or witness['schema'] != 1
            or not isinstance(witness['marker_name'], str)
            or not re.fullmatch(r'\.local-output-origin-[0-9a-f]{32}\.json', witness['marker_name'])):
        raise RecoveryRequired('Previous raw output has no original migration identity; preserve it '
                               'and use a fresh checkout.')
    nonce = witness['marker_name'][len('.local-output-origin-'):-5]
    recovery = state / 'recovery' / attempt['id']
    anchor = recovery / ('migration-anchor-' + nonce + '.json')
    if (witness['anchor'] != anchor.relative_to(root).as_posix()
            or location not in (root / 'build', recovery / 'previous-build')):
        raise RecoveryRequired('Previous raw output origin does not identify this attempt.')
    marker = location / witness['marker_name']
    expected = (json.dumps({'schema': 1, 'nonce': nonce, 'source': 'build',
                            'destination': (recovery / 'previous-build').relative_to(root).as_posix()},
                           sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
    if (witness['marker_bytes'] != len(expected)
            or witness['marker_sha256'] != hashlib.sha256(expected).hexdigest()):
        raise RecoveryRequired('Previous raw output origin bytes cannot be verified.')
    try:
        for parent in (root, state, state / 'recovery', recovery, location):
            if is_link_or_junction(parent) or not parent.is_dir():
                raise ValueError('migration origin requires real directories')
        if raw_output_move.native_identity(location, directory=True) != witness['directory_identity']:
            raise ValueError('migration origin directory differs')
        for path in (marker, anchor):
            if (is_link_or_junction(path) or not path.is_file()
                    or raw_output_move.native_identity(path, directory=False) != witness['marker_identity']):
                raise ValueError('migration origin marker differs')
            with path.open('rb') as stream, raw_output_move.artifact_write_exclusion(stream) as check:
                raw = stream.read(len(expected) + 1)
                check()
            if raw != expected:
                raise ValueError('migration origin marker bytes differ')
    except (OSError, ValueError, raw_output_move.OutputMoveRefusal) as error:
        raise RecoveryRequired('Previous raw output does not match its original migration identity.') from error


def move_build(root, destination, *, before_move=None, before_prepare=None):
    """Displace only the retained source object without replacing a destination."""
    build = root / 'build'
    try:
        if is_link_or_junction(build):
            raise RawOutputRefusal('build output must not be a symlink')
        exists = build.exists()
        if exists and not build.is_dir():
            raise RawOutputRefusal('build output must be a directory')
    except OSError as error:
        raise RawOutputRefusal('build output could not be inspected before migration') from error
    if not exists:
        return False
    entered = False
    try:
        # Keep the original identity object alive while the preflight guard
        # closes and the mover acquires its own source handle. The namespace
        # may change in that interval, but a replacement cannot acquire the
        # original object's native identity while this reference survives.
        with raw_output_move._native_identity(build, directory=True) as original, \
             raw_output_move._native_identity(destination.parent, directory=True) as target_parent:
            inventory = raw_output_move.preflight_output_move(build, reserved_markers=2)
            if inventory['directory_identity'] != original:
                raise RawOutputRefusal('build output changed during migration preflight')
            with raw_output_move._retained_source_move(build, destination, original, target_parent) as rename:
                if before_move is not None:
                    if before_prepare is not None:
                        before_prepare(original)
                    witness = migration_origin_witness(root, destination, original)
                    before_move(witness)
                # Entry and this exact handle, not a new source-path lookup,
                # determine which directory the native operation moves.
                entered = True
                rename()
                if (raw_output_move.native_identity(destination, directory=True) != original
                        or not absent_path(build)):
                    raise RecoveryRequired('Raw output migration completion cannot be confirmed.')
    except (OSError, ValueError, raw_output_move.OutputMoveRefusal) as error:
        if not entered:
            raise RawOutputRefusal('Ordinary build output cannot be moved with the required '
                                   'recovery guarantees; original output retained.') from error
        # A failure after entering rename remains uncertain; callers cannot
        # turn it into proved pre-migration refusal from its exception type.
        if isinstance(error, RawOutputRefusal):
            raise RecoveryRequired('Raw output migration result is unconfirmed after native entry.') from error
        raise
    return True


def restore_build_without_replacement(source, destination):
    """Move raw output without replacing any existing destination path."""
    if os.name == 'nt':
        # Python's Windows rename always refuses an existing destination.
        # https://docs.python.org/3/library/os.html#os.rename
        os.rename(source, destination)
        return
    if sys.platform.startswith('linux'):
        # An exists() check followed by POSIX rename could replace a new empty
        # directory. RENAME_NOREPLACE makes refusal part of the actual rename.
        # https://man7.org/linux/man-pages/man2/rename.2.html
        try:
            rename = ctypes.CDLL(None, use_errno=True).renameat2
        except (OSError, AttributeError) as error:
            raise OSError('atomic no-replacement restoration is unavailable') from error
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
                           ctypes.c_uint)
        rename.restype = ctypes.c_int
        if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1):
            raise OSError(ctypes.get_errno(), 'atomic no-replacement restoration failed')
        return
    raise OSError('atomic no-replacement restoration is unsupported')


def run_step(command, root, environment, check_cancellation=lambda: None, completion_path=None):
    try:
        check_cancellation()
    except InterruptedError:
        # This checkpoint precedes entry into any process owner.
        try:
            write_cleanup_receipt(completion_path, None, None)
        except OSError:
            pass
        raise
    try:
        result = run_runtime(command, cwd=root, env=environment, timeout=1800,
                             check_cancellation=check_cancellation, completion_path=completion_path)
    except subprocess.TimeoutExpired as exc:
        avoid_failed_status_pipes(exc)
        raise subprocess.TimeoutExpired(['<local build step>'], exc.timeout) from None
    except subprocess.CalledProcessError as exc:
        avoid_failed_status_pipes(exc)
        # Nested owners can raise after proving cleanup, for example when
        # delivery also failed. Keep this boundary's command redaction for
        # raised failures as well as returned nonzero status codes.
        raise subprocess.CalledProcessError(exc.returncode, ['<local build step>']) from None
    except BaseException as exc:
        # Mark delivery failures before execute performs recovery bookkeeping
        # and may report warnings; native cleanup evidence remains unchanged.
        avoid_failed_status_pipes(exc)
        raise
    if result:
        raise subprocess.CalledProcessError(result, ['<local build step>'])


def validation_commands(root, candidate=None):
    python = sys.executable
    candidate = candidate or root / 'build/libs'
    return [
        [python, '-m', 'unittest', 'discover', '-s', 'tests'],
        [python, str(root / 'scripts/provision_mixin_fixtures.py'), '--repair'],
        [python, str(root / 'scripts/run_mixin_fixture_matrix.py')],
        [python, str(root / 'tests/verify_mixin_handler_return.py')],
        [python, str(root / 'tests/verify_mixin_registration.py')],
        [python, str(root / 'tests/verify_packaged_bytecode.py')],
        [python, str(root / 'scripts/verify_supported_apis.py'), '--jar', str(candidate)],
    ]


def candidate_jars(root):
    paths = sorted((root / 'build/libs').glob('*.jar'))
    if len(paths) != 1:
        raise RuntimeError('validation requires exactly one candidate JAR; extra JARs are not validated')
    if any(is_link_or_junction(path) or not path.is_file() for path in paths):
        raise ValueError('candidate JAR must be a regular file')
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


def valid_candidate_tracked_paths(tracked):
    """Use the native relative-path contract before capture and during replay."""
    return (isinstance(tracked, list) and not any(
        not isinstance(path, str) or not path or Path(path).is_absolute()
        or '..' in Path(path).parts or Path(path).as_posix() != path
        for path in tracked) and tracked == sorted(set(tracked)))


def private_candidate_mode(attempt):
    """Recognize only the explicit, non-publishing private build contract."""
    if 'build_mode' not in attempt and 'private_candidate_retained' not in attempt:
        return False
    identity = attempt.get('id')
    transition = attempt.get('raw_output_transition')
    if (attempt.get('build_mode') != 'private-candidate'
            or attempt.get('private_candidate_retained') is not True
            or attempt.get('validate') is not False
            or not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity)
            or not isinstance(transition, dict)
            or set(transition) - {'state', 'private_output', 'build_step'}
            or transition.get('state') != 'complete' or transition.get('private_output') is not True
            or attempt.get('previous_build_retained') is not False
            or any(name in attempt for name in ('validated_bundle', 'validation_publication',
                       'raw_output_move_pending', 'promotion_certificate', 'previous_output_identity',
                       'migration_preparation_identity', 'public_output_promotion'))):
        raise RecoveryRequired('Private candidate mode does not identify a non-publishing attempt.')
    expected = STATE_NAME + '/work/' + identity
    if attempt.get('source_snapshot') != expected:
        raise RecoveryRequired('Private candidate workspace does not identify its original attempt.')
    if (('source_manifest_sha256' in attempt) != ('candidate_tracked_source' in attempt)
            or 'candidate_output_jars' in attempt and 'source_manifest_sha256' not in attempt):
        raise RecoveryRequired('Private candidate capture has incomplete source identity fields.')
    if ('source_manifest_sha256' in attempt
            and (not isinstance(attempt['source_manifest_sha256'], str)
                 or not re.fullmatch('[0-9a-f]{64}', attempt['source_manifest_sha256']))):
        raise RecoveryRequired('Private candidate source identity is invalid.')
    if 'source_manifest_sha256' in attempt:
        tracked = attempt.get('candidate_tracked_source')
        if not valid_candidate_tracked_paths(tracked):
            raise RecoveryRequired('Private candidate tracked source identity is invalid.')
    if 'candidate_output_jars' in attempt:
        jars = attempt['candidate_output_jars']
        if (not isinstance(jars, dict) or len(jars) != 1
                or any(not isinstance(name, str) or Path(name).name != name or not name.endswith('.jar')
                       or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)
                       for name, digest in jars.items())):
            raise RecoveryRequired('Private candidate output inventory is invalid.')
    return True


def verify_private_candidate_output(state, attempt):
    """Check a recorded candidate without making it a validated artifact."""
    if not private_candidate_mode(attempt):
        raise RecoveryRequired('Private candidate output has no original mode record.')
    workspace = state / 'work' / attempt['id']
    for directory in (state, state / 'work', workspace, workspace / 'build', workspace / 'build/libs'):
        if is_link_or_junction(directory) or not directory.is_dir():
            raise RecoveryRequired('Private candidate output requires its original real workspace.')
    if (not isinstance(attempt.get('source_manifest_sha256'), str)
            or source_identity(workspace, tracked=attempt['candidate_tracked_source'])['manifest_sha256']
               != attempt['source_manifest_sha256']
            or candidate_jars(workspace) != attempt.get('candidate_output_jars')):
        raise RecoveryRequired('Private candidate bytes do not match their original output record.')
    return workspace


def select_private_candidate(root):
    """Select only the latest proved private build-only JAR, never a bundle."""
    root = Path(root).resolve()
    state = root / STATE_NAME
    with checkout_lock(state):
        latest = state / 'latest-attempt.json'
        if is_link_or_junction(latest) or not latest.is_file():
            raise RecoveryRequired('The latest private candidate journal is unavailable.')
        attempt = verify_dependency_snapshot_source.read_json(latest)
        if attempt.get('status') not in ('running', 'candidate-built') or not private_candidate_mode(attempt):
            raise RecoveryRequired('The latest private candidate is not a complete build-only attempt.')
        recorded = recorded_recovery_attempt(state, attempt)
        recovery = state / 'recovery' / attempt['id'] / 'attempt.json'
        if recorded is None or verify_dependency_snapshot_source.read_json(recovery) != recorded:
            raise RecoveryRequired('The private candidate recovery journal does not match.')
        if recorded != attempt:
            # A successful build can leave its exact terminal successor in
            # recovery while another reader holds the public journal lock.
            attempt = completed_candidate_recovery(state, attempt, recorded)
            if attempt is None:
                raise RecoveryRequired('The private candidate recovery journal does not match.')
        if (attempt.get('status') != 'candidate-built' or 'active_step' in attempt
                or any(key in attempt for key in ('journal_update_pending', 'journal_predecessor_sha256',
                                                   'pending_step_completion'))
                or any(attempt.get(key) for key in ('matrix_recovery_pending', 'matrix_diagnostics_retention_pending',
                                                    'raw_output_ownership_pending', 'withdrawal_error'))):
            raise RecoveryRequired('The latest private candidate is not a complete build-only attempt.')
        transition = attempt['raw_output_transition']
        reference = transition.get('build_step')
        if not isinstance(reference, dict):
            raise RecoveryRequired('The private candidate has no build cleanup reference.')
        proof = completed_step(state, {'id': attempt['id'], 'active_step': reference})
        if (proof.get('worker_pid') is None or proof.get('worker_returncode') != 0
                or verify_dependency_snapshot_source.read_json(state / reference['completion_relative']) != proof):
            raise RecoveryRequired('The private candidate has no successful build cleanup receipt.')
        workspace = verify_private_candidate_output(state, attempt)
        return workspace / 'build/libs' / next(iter(attempt['candidate_output_jars']))


def private_candidate_capture_successor(state, previous, recorded):
    """Preserve the exact recovery-first source capture before any dispatch."""
    if (not private_candidate_mode(previous) or not private_candidate_mode(recorded)
            or previous.get('status') != 'running'
            or recorded.get('status') not in ('running', 'failed', 'interrupted')
            or any(name in previous for name in ('source_manifest_sha256', 'candidate_tracked_source', 'active_step'))
            or 'active_step' in recorded
            or any('build_step' in value['raw_output_transition'] for value in (previous, recorded))
            or 'source_manifest_sha256' not in recorded):
        return False
    before, after = settled_attempt(previous), settled_attempt(recorded)
    after.pop('source_manifest_sha256', None)
    after.pop('candidate_tracked_source', None)
    if recorded['status'] != 'running':
        # Older finalizers could advance a recovery-only capture before the
        # public source fields were settled. Recognize only that exact
        # unadmitted terminal update, with no invented process observation.
        after['status'] = 'running'
        if 'error' in after:
            if (recorded['status'] != 'failed' or not isinstance(after['error'], str)
                    or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*: local build did not complete', after['error'])):
                return False
            after.pop('error')
        elif recorded['status'] == 'failed':
            return False
        for name in ('finished_at_utc', 'reconciled_at_utc'):
            if name in after:
                if (not isinstance(after[name], str) or not re.fullmatch(
                        r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z', after[name])):
                    return False
                after.pop(name)
        if 'recovery_directory' in after:
            if after['recovery_directory'] != STATE_NAME + '/recovery/' + previous['id']:
                return False
            after.pop('recovery_directory')
        if 'retained_matrix_diagnostics' in after:
            if after['retained_matrix_diagnostics'] != []:
                return False
            after.pop('retained_matrix_diagnostics')
    if before != after:
        return False
    workspace = state / 'work' / previous['id']
    for directory in (state, state / 'work', workspace):
        if is_link_or_junction(directory) or not directory.is_dir():
            raise RecoveryRequired('Private candidate capture requires its original real workspace.')
    if (source_identity(workspace, tracked=recorded['candidate_tracked_source'])['manifest_sha256']
            != recorded['source_manifest_sha256']):
        raise RecoveryRequired('Private candidate capture differs from its exact recorded source.')
    return True


def required_reports(root):
    result = {}
    for name in ('mixin-target.txt', 'mod-jar.txt'):
        path = root / 'build/reports/verification' / name
        if is_link_or_junction(path) or not path.is_file() or not path.read_bytes().strip():
            raise RuntimeError('missing current positive verification report: ' + name)
        result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def verify_final_source_inputs(root, workspace, source, policy, environment, *, operation):
    """Apply the same captured/live/index ordering before either completion."""
    if source_identity(workspace, tracked=policy['tracked_source']) != source:
        raise RuntimeError('captured source changed during ' + operation)
    live_tracked = sorted(path.relative_to(root).as_posix() for path in tracked_inputs(root, environment))
    if source_identity(root, policy['excluded'], tracked=live_tracked) != source:
        raise RuntimeError('source changed during ' + operation)
    if sorted(path.relative_to(root).as_posix() for path in tracked_inputs(root, environment)) != live_tracked:
        raise RuntimeError('Git tracked inputs changed during the final source scan')


def warn(attempt, message):
    attempt.setdefault('bookkeeping_warnings', []).append(message)
    status_message(message, file=sys.stderr)


def publication_record(root, destination, source, receipt):
    return {'attempt_id': receipt['attempt_id'], 'bundle': destination.relative_to(root).as_posix(),
            'receipt_sha256': hashlib.sha256((destination / 'receipt.json').read_bytes()).hexdigest(),
            'source_manifest_sha256': source['manifest_sha256'],
            'validated_at_utc': receipt['validated_at_utc'],
            'scope': PUBLICATION_SCOPE}


def publish_bundle(root, state, attempt, source, arguments, expected_jars, expected_reports,
                   check_cancellation=lambda: None, candidate_root=None):
    candidate_root = candidate_root or root
    if required_reports(candidate_root) != expected_reports:
        raise RuntimeError('positive verification report changed before publishing')
    if 'active_step' in attempt:
        raise RecoveryRequired('Validation publication requires every step to be complete.')
    publication = dict(attempt)
    publication['validation_publication'] = 'started'
    publication.pop('pending_step_completion', None)
    publication.pop('journal_update_pending', None)
    # Persist the possible-commit boundary and clear the last completed step
    # before publication. A bounded reader lock may refuse this transition;
    # it must never leave a committed bundle with a stale active reference.
    atomic_json(state / 'recovery' / attempt['id'] / 'attempt.json', publication)
    atomic_json(state / 'latest-attempt.json', publication)
    attempt.clear()
    attempt.update(publication)
    destination = state_directory(state, 'validated') / attempt['id']
    temporary = state / ('bundle-' + attempt['id'] + '.tmp')
    temporary.mkdir()
    try:
        payload = temporary / 'files'
        payload.mkdir()
        for directory in ('libs', 'reports', 'test-results'):
            original = candidate_root / 'build' / directory
            if is_link_or_junction(original):
                raise ValueError('candidate output must not contain symlinks')
            if directory == 'test-results' and not original.exists():
                continue
            if (not original.is_dir() or
                    any(is_link_or_junction(entry) for entry in original.rglob('*'))):
                raise ValueError('candidate output must contain only real report directories')
            shutil.copytree(original, payload / directory)
        files = {path.relative_to(temporary).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in sorted(payload.rglob('*')) if path.is_file()}
        copied_jars = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                       for path in (payload / 'libs').glob('*.jar')}
        if copied_jars != expected_jars:
            raise RuntimeError('candidate JAR changed while publishing the validated bundle')
        if any(files.get('files/reports/verification/' + name) != digest
               for name, digest in expected_reports.items()):
            raise RuntimeError('positive verification report changed while publishing')
        receipt = {'schema': 2, 'attempt_id': attempt['id'], 'validated_at_utc': utc_now(),
                   'status': 'local-code-validation-passed', 'source': source,
                   'source_scope': 'privately captured repository bytes; not a hermetic machine attestation',
                   'gradle_arguments': receipt_arguments(arguments), 'files_sha256': files,
                   'required_positive_reports': expected_reports,
                   'security_or_game_acceptance': False, 'release_authorized': False}
        atomic_json(temporary / 'receipt.json', receipt)
        check_cancellation()
        # This rename is the single authoritative commit point. Pointer,
        # attempt and console updates below can never revoke this receipt.
        os.replace(temporary, destination)
        attempt['status'] = 'validated'
        attempt['validated_bundle'] = destination.relative_to(root).as_posix()
        try:
            atomic_json(state / 'last-validated.json', publication_record(root, destination, source, receipt))
        except OSError:
            warn(attempt, 'Validated bundle committed; last-success pointer update needs reconciliation.')
        return destination
    finally:
        if temporary.exists():
            remove_tree(temporary)


def remove_tree(path):
    def writable(function, name, exc):
        os.chmod(name, 0o700)
        function(name)
    shutil.rmtree(path, onerror=writable)


def committed_bundle(state, identity):
    if not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity):
        return None
    directory = state / 'validated' / identity
    if is_link_or_junction(state / 'validated') or is_link_or_junction(directory):
        raise ValueError('committed bundle must not traverse a linked directory')
    if not directory.is_dir():
        return None
    path = directory / 'receipt.json'
    if is_link_or_junction(path) or not path.is_file():
        raise ValueError('receipt must be a regular file')
    receipt = json.loads(path.read_text())
    if (not isinstance(receipt, dict) or receipt.get('schema') != 2 or receipt.get('attempt_id') != identity or
            receipt.get('status') != 'local-code-validation-passed' or
            receipt.get('security_or_game_acceptance') is not False or receipt.get('release_authorized') is not False):
        raise ValueError('invalid committed bundle receipt')
    files = receipt.get('files_sha256')
    positive = receipt.get('required_positive_reports')
    if (not isinstance(files, dict) or not files or not isinstance(positive, dict) or
            set(positive) != {'mod-jar.txt', 'mixin-target.txt'}):
        raise ValueError('committed bundle lacks its required payload inventory')
    for relative, digest in files.items():
        if (not isinstance(relative, str) or not relative.startswith('files/') or '\\' in relative or
                any(part in ('', '.', '..') for part in relative.split('/')) or
                not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)):
            raise ValueError('invalid committed bundle payload path or digest')
        file = directory / relative
        if (any(is_link_or_junction(parent) for parent in (file, *file.parents)
                if parent == directory or directory in parent.parents) or not file.is_file()):
            raise ValueError('invalid committed bundle payload path')
        if hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            raise ValueError('committed bundle payload changed')
    jars = list((directory / 'files/libs').glob('*.jar'))
    if len(jars) != 1 or is_link_or_junction(jars[0]) or not jars[0].is_file():
        raise ValueError('committed bundle must contain exactly one regular JAR')
    if files.get(jars[0].relative_to(directory).as_posix()) != hashlib.sha256(jars[0].read_bytes()).hexdigest():
        raise ValueError('committed bundle JAR is not bound to its receipt')
    for name, digest in positive.items():
        relative = 'files/reports/verification/' + name
        if (not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest) or
                files.get(relative) != digest or not (directory / relative).read_bytes().strip()):
            raise ValueError('committed bundle lacks a receipt-bound positive report')
    return directory, receipt


def completed_step(state, attempt):
    """Require explicit cleanup proof, independently of a child exit status."""
    if not isinstance(attempt, dict):
        raise RecoveryRequired('Local build has an invalid process-cleanup record.')
    if 'active_step' not in attempt:
        return
    active = attempt['active_step']
    if not isinstance(active, dict):
        raise RecoveryRequired('Local build has an invalid process-cleanup receipt reference.')
    identity = attempt.get('id', '')
    relative = active.get('completion_relative', '')
    category = 'preview-recovery' if attempt.get('preview') is True else 'recovery'
    if (not isinstance(identity, str) or not isinstance(relative, str) or
            not re.fullmatch('[0-9a-f]{32}', identity) or
            not re.fullmatch(category + '/' + re.escape(identity) + r'/step-[0-9a-f]{32}\.json', relative)):
        raise RecoveryRequired('Local build has an invalid process-cleanup receipt reference.')
    completion = state / relative
    try:
        if (is_link_or_junction(state / category) or is_link_or_junction(completion.parent) or
                is_link_or_junction(completion) or not completion.is_file()):
            raise RecoveryRequired('Local build has no process-cleanup receipt; reconcile it before retrying.')
        result = json.loads(completion.read_text())
    except (OSError, ValueError) as error:
        raise RecoveryRequired('Local build process-cleanup receipt cannot be verified.') from error
    if (not isinstance(result, dict) or result.get('schema') != 1 or
            result.get('status') != 'stopped-and-reaped' or
            'worker_pid' not in result or 'worker_returncode' not in result or
            (result.get('worker_pid') is None and result.get('worker_returncode') is not None) or
            (result.get('worker_pid') is not None and
             (type(result.get('worker_pid')) is not int or result['worker_pid'] <= 0 or
              type(result.get('worker_returncode')) is not int))):
        raise RecoveryRequired('Local build process cleanup is not proven.')
    return result


def absent_path(path):
    """Prove absence without following a link or treating an I/O error as absence."""
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def output_move_binding(root, state, attempt, operation):
    """Capture the original receipt or paired pre-admission evidence."""
    identity = attempt['id']
    if 'active_step' in attempt:
        raise RecoveryRequired('Raw output movement requires the original active step to be complete.')
    if operation == 'private-promotion' and attempt.get('validate') is True:
        committed = committed_bundle(state, identity)
        if committed is None:
            raise RecoveryRequired('Private validation promotion requires its committed bundle.')
        path = committed[0] / 'receipt.json'
        return {'kind': 'committed-bundle', 'attempt_id': identity,
                'receipt': path.relative_to(root).as_posix(),
                'receipt_sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    transition = attempt.get('raw_output_transition', {})
    reference = transition.get('build_step')
    if reference is not None:
        proof = completed_step(state, {'id': identity, 'active_step': reference})
        if operation == 'private-promotion':
            accepted = proof['worker_pid'] is not None and proof['worker_returncode'] == 0
        else:
            accepted = proof['worker_pid'] is None and proof['worker_returncode'] is None
        if not accepted:
            raise RecoveryRequired('Raw output movement has no matching original worker outcome.')
        path = state / reference['completion_relative']
        raw = path.read_bytes()
        if json.loads(raw) != proof:
            raise RecoveryRequired('Raw output movement cleanup proof changed while binding it.')
        return {'kind': 'worker-cleanup', 'attempt_id': identity, 'build_step': reference,
                'receipt_sha256': hashlib.sha256(raw).hexdigest(),
                'worker_pid': proof['worker_pid'], 'worker_returncode': proof['worker_returncode']}
    if operation != 'previous-restoration':
        raise RecoveryRequired('Private ordinary promotion has no original build-step proof.')
    path = state / 'latest-attempt.json'
    if is_link_or_junction(path) or not path.is_file():
        raise RecoveryRequired('Pre-admission restoration has no readable owner journal.')
    public = json.loads(path.read_text(encoding='utf-8'))
    retained = recorded_recovery_attempt(state, attempt)
    binding = {'kind': 'not-admitted', 'attempt_id': identity,
               'public_before_intent': public, 'recovery_before_intent': retained}
    if not output_move_proof(root, state, attempt, operation, binding):
        raise RecoveryRequired('Pre-admission restoration has no matching durable owner records.')
    return binding


def pending_output_operation(attempt):
    pending = attempt.get('raw_output_move_pending')
    if pending is None:
        return None
    if (not isinstance(pending, dict) or set(pending) != {'operation', 'phase'}
            or pending['operation'] not in ('private-promotion', 'previous-restoration')
            or pending['phase'] not in ('preparing', 'prepared')):
        raise RecoveryRequired('Raw output move pending state is invalid; preserve its complete state.')
    return pending['operation']


def output_move_proof(root, state, attempt, operation, binding):
    """Recheck original proof; a PID or absent receipt is never sufficient."""
    if not isinstance(binding, dict) or binding.get('attempt_id') != attempt.get('id'):
        return False
    if binding.get('kind') == 'not-admitted':
        if (operation != 'previous-restoration' or 'active_step' in attempt
                or 'build_step' in attempt.get('raw_output_transition', {})
                or set(binding) != {'kind', 'attempt_id', 'public_before_intent', 'recovery_before_intent'}):
            return False
        public, retained = binding['public_before_intent'], binding['recovery_before_intent']
        for record in (public, retained):
            if (not isinstance(record, dict) or record.get('id') != attempt['id']
                    or record.get('schema', 2) != 2 or record.get('preview') is True
                    or 'active_step' in record or
                    'build_step' in record.get('raw_output_transition', {})):
                return False
        for name in ('schema', 'started_at_utc', 'source_manifest_sha256', 'source_snapshot',
                     'gradle_arguments', 'last_committed_bundle', 'validate'):
            if name in retained and retained[name] != attempt.get(name, 2 if name == 'schema' else None):
                return False
        transition = public.get('raw_output_transition')
        return (isinstance(transition, dict) and transition.get('state') in ('migration-pending', 'migrated')
                and public.get('validate') == attempt.get('validate')
                and public.get('source_snapshot') == attempt.get('source_snapshot')
                and public.get('gradle_arguments') == attempt.get('gradle_arguments')
                and retained.get('validate') == attempt.get('validate'))
    return binding == output_move_binding(root, state, attempt, operation)


def resumable_output_preparation(root, state, attempt, operation, *, allow_existing_destination=False):
    """Reprepare only when durable records prove the rename was not admitted."""
    if pending_output_operation(attempt) != operation or attempt['raw_output_move_pending']['phase'] != 'preparing':
        return False
    journal = state / 'latest-attempt.json'
    if is_link_or_junction(journal) or not journal.is_file():
        return False
    public = json.loads(journal.read_text(encoding='utf-8'))
    recorded = recorded_recovery_attempt(state, attempt)
    if not isinstance(public, dict) or recorded is None or public.get('id') != attempt['id']:
        return False
    same_pair = settled_attempt(public) == settled_attempt(recorded) == settled_attempt(attempt)
    witnessed_pair = (recorded.get('journal_update_pending') is True and
                      recorded.get('journal_predecessor_sha256') == attempt_record_digest(public) and
                      settled_attempt(recorded) == settled_attempt(attempt))
    if not (same_pair or witnessed_pair):
        return False
    key = 'restoration_certificate' if operation == 'previous-restoration' else 'promotion_certificate'
    for record in (public, recorded, attempt):
        container = record.get('raw_output_transition', {}) if operation == 'previous-restoration' else record
        if key in container:
            return False
    source = (state / 'work' / attempt['id'] / 'build' if operation == 'private-promotion' else
              state / 'recovery' / attempt['id'] / 'previous-build')
    identity = attempt.get('raw_output_preparation_identity')
    return ((allow_existing_destination or absent_path(root / 'build')) and not is_link_or_junction(source)
            and source.is_dir() and isinstance(identity, dict)
            and set(identity) == {'operation', 'directory_identity'}
            and identity['operation'] == operation
            and raw_output_move.native_identity(source, directory=True) == identity['directory_identity'])


def retire_unadmitted_optional_promotion(root, state, attempt):
    """Retain a proved unadmitted optional namespace before a new validation."""
    policy = attempt.get('raw_output_optional_promotion')
    if (attempt.get('validate') is not True or 'active_step' in attempt
            or attempt.get('raw_output_move_pending') != {'operation': 'private-promotion', 'phase': 'preparing'}
            or not isinstance(policy, dict) or set(policy) != {'schema', 'inherited_absence'}
            or type(policy['schema']) is not int or policy['schema'] != 1
            or type(policy['inherited_absence']) is not bool
            or raw_output_move._unsettled_native_moves):
        return False
    if not resumable_output_preparation(root, state, attempt, 'private-promotion', allow_existing_destination=True):
        return False
    binding = output_move_binding(root, state, attempt, 'private-promotion')
    if output_move_proof(root, state, attempt, 'private-promotion', binding) is not True:
        return False
    # Both exact durable records precede certificate admission. No movement or
    # deletion follows this retirement; every partial preparation stays pinned.
    attempt.pop('raw_output_move_pending')
    if not policy['inherited_absence']:
        attempt.pop('public_output_must_remain_absent', None)
    attempt['public_output_promotion'] = 'skipped-before-native-entry'
    persist_attempt_records(state, state / 'recovery' / attempt['id'], attempt)
    return True


def require_promotion_payload(state, attempt, directory, certificate=None):
    """Bind promoted validation output to its committed JAR and positive reports."""
    expected_reports = None
    if attempt.get('validate') is not True:
        expected = attempt.get('candidate_output_jars')
        message = 'The private ordinary candidate changed after its worker completed.'
        if not isinstance(expected, dict) or len(expected) != 1:
            raise RecoveryRequired('Private ordinary promotion requires its recorded candidate JAR.')
    else:
        committed = committed_bundle(state, attempt['id'])
        if committed is None:
            raise RecoveryRequired('Private validation promotion requires its committed bundle.')
        bundle, receipt = committed
        jars = list((bundle / 'files/libs').glob('*.jar'))
        if len(jars) != 1:
            raise RecoveryRequired('Private validation promotion requires its exact committed JAR.')
        digest = receipt['files_sha256'].get(jars[0].relative_to(bundle).as_posix())
        if digest is None:
            raise RecoveryRequired('Private validation promotion requires its exact committed JAR.')
        expected = {jars[0].name: digest}
        expected_reports = receipt['required_positive_reports']
        message = 'Private validation output differs from its committed JAR.'
    try:
        observed = candidate_jars(directory.parent)
    except (OSError, ValueError, RuntimeError) as error:
        raise RecoveryRequired(message) from error
    if observed != expected:
        raise RecoveryRequired(message)
    if expected_reports is not None:
        report_message = 'Private validation output differs from its committed positive reports.'
        try:
            observed_reports = required_reports(directory.parent)
        except (OSError, ValueError, RuntimeError) as error:
            raise RecoveryRequired(report_message) from error
        if observed_reports != expected_reports:
            raise RecoveryRequired(report_message)
    if certificate is not None:
        entries = certificate.get('inventory')
        if not isinstance(entries, list):
            raise RecoveryRequired('Output promotion certificate has no exact JAR inventory.')
        jars = [entry for entry in entries if isinstance(entry, dict) and entry.get('kind') == 'file'
                and isinstance(entry.get('path'), str) and entry['path'].startswith('libs/')
                and len(entry['path'].split('/')) == 2 and entry['path'].endswith('.jar')]
        certified = {entry['path'][len('libs/'):]: entry.get('sha256') for entry in jars}
        if len(jars) != len(expected) or certified != expected:
            raise RecoveryRequired('Output promotion certificate JAR differs from its original receipt or candidate.')
        if expected_reports is not None:
            required = {'reports/verification/' + name: digest for name, digest in expected_reports.items()}
            reports = [entry for entry in entries if isinstance(entry, dict) and entry.get('kind') == 'file'
                       and isinstance(entry.get('path'), str) and entry['path'] in required]
            certified_reports = {entry['path']: entry.get('sha256') for entry in reports}
            if len(reports) != len(required) or certified_reports != required:
                raise RecoveryRequired('Output promotion certificate positive reports differ from its committed receipt.')


def certified_output_move(root, state, attempt, operation, *, optional=False):
    """Resume only a positively identified private promotion or restoration."""
    transition = attempt.get('raw_output_transition', {})
    container = transition if operation == 'previous-restoration' else attempt
    key = 'restoration_certificate' if operation == 'previous-restoration' else 'promotion_certificate'
    reference = container.get(key)
    optional_new = (optional and operation == 'private-promotion'
                    and attempt.get('validate') is True and reference is None
                    and not attempt.get('raw_output_move_pending'))
    inherited_absence = attempt.get('public_output_must_remain_absent') is True
    verify = lambda binding: output_move_proof(root, state, attempt, operation, binding)

    def skip_unadmitted_promotion():
        # Only the live invocation that introduced this optional preparation
        # knows it never entered the mover. Persist that outcome without
        # retaining an automatically usable certificate reference.
        attempt.pop('raw_output_move_pending', None)
        attempt.pop('promotion_certificate', None)
        if not inherited_absence:
            attempt.pop('public_output_must_remain_absent', None)
        attempt['public_output_promotion'] = 'skipped-before-native-entry'
        persist_attempt_records(state, state / 'recovery' / attempt['id'], attempt)
        return 'skipped'

    try:
        if reference is None:
            source = (state / 'work' / attempt['id'] / 'build' if operation == 'private-promotion' else
                      state / 'recovery' / attempt['id'] / 'previous-build')
            if operation == 'previous-restoration':
                require_migration_origin(root, state, attempt, source)
            if attempt.get('raw_output_move_pending'):
                if not resumable_output_preparation(root, state, attempt, operation):
                    raise RecoveryRequired('Raw output move preparation is unresolved; preserve its complete state.')
                # No certified reference was admitted by either record, so the
                # mover could not run. A new immutable certificate preserves
                # all partial markers and anchors from the interrupted prepare.
                retries = attempt.get('raw_output_preparation_retries', 0)
                if type(retries) is not int or retries < 0:
                    raise RecoveryRequired('Raw output preparation retry count is invalid.')
                attempt['raw_output_preparation_retries'] = retries + 1
            if not absent_path(root / 'build'):
                raise RawOutputRefusal('Recovered output appeared before certified movement; '
                                       'source retained without replacing public output.')
            if operation == 'private-promotion':
                require_promotion_payload(state, attempt, source)
            try:
                inventory = raw_output_move.preflight_output_move(source)
            except raw_output_move.OutputMoveRefusal as error:
                if attempt.get('raw_output_move_pending'):
                    raise
                raise RawOutputRefusal('Certified output movement is unavailable; its original output '
                                       'has not been displaced.') from error
            if (operation == 'previous-restoration'
                    and inventory['directory_identity'] != attempt['previous_output_identity']['directory_identity']):
                raise RecoveryRequired('Previous raw output changed after its original identity was checked.')
            original_preparation = attempt.get('raw_output_preparation_identity')
            observed_preparation = {'operation': operation, 'directory_identity': inventory['directory_identity']}
            if original_preparation is not None and original_preparation != observed_preparation:
                raise RecoveryRequired('Raw output differs from its original preparation identity.')
            if original_preparation is None:
                attempt['raw_output_preparation_identity'] = observed_preparation
            binding = output_move_binding(root, state, attempt, operation)
            if optional_new:
                attempt['raw_output_optional_promotion'] = {
                    'schema': 1, 'inherited_absence': inherited_absence}
                attempt['public_output_must_remain_absent'] = True
            attempt['raw_output_move_pending'] = {'operation': operation, 'phase': 'preparing'}
            if operation == 'previous-restoration':
                transition['restoration_pending'] = True
            persist_attempt_records(state, state / 'recovery' / attempt['id'], attempt)
            # persist_attempt_records replaces the outer mapping; nested
            # transition objects are retained, while promotion uses that map.
            container = attempt['raw_output_transition'] if operation == 'previous-restoration' else attempt
            try:
                reference = raw_output_move.prepare_output_move(
                    root, attempt['id'], operation, binding, verify,
                    expected_identity=attempt['raw_output_preparation_identity']['directory_identity'])
            except (OSError, ValueError, raw_output_move.OutputMoveRefusal):
                if not optional_new:
                    raise
                # This invocation created the optional intent and has never
                # entered perform_output_move. Retire only this unadmitted
                # attempt; existing pending intents and caller-loss histories
                # remain fenced. Partial markers and the private tree survive.
                return skip_unadmitted_promotion()
            container[key] = reference
        try:
            _, _, _, certificate = raw_output_move._load(root, attempt['id'], operation, reference, verify)
            identity = attempt.get('raw_output_preparation_identity')
            if identity is not None and (not isinstance(identity, dict)
                    or set(identity) != {'operation', 'directory_identity'}
                    or identity['operation'] != operation
                    or certificate['directory_identity'] != identity['directory_identity']):
                raise raw_output_move.OutputMoveRefusal('certificate differs from its original preparation identity')
            if (operation == 'previous-restoration' and attempt.get('previous_output_identity') is not None
                    and certificate['directory_identity'] != attempt['previous_output_identity']['directory_identity']):
                raise raw_output_move.OutputMoveRefusal('certificate differs from the original migrated tree')
            observed = raw_output_move.inspect_output_move(root, attempt['id'], operation, reference, verify)
        except (OSError, ValueError, raw_output_move.OutputMoveRefusal):
            if not optional_new:
                raise
            return skip_unadmitted_promotion()
        if observed not in ('prepared', 'completed'):
            raise RecoveryRequired('Raw output move result is unrecognized; preserve its complete state.')
        if operation == 'private-promotion':
            try:
                require_promotion_payload(state, attempt, state / 'work' / attempt['id'] / 'build'
                                          if observed == 'prepared' else root / 'build', certificate)
            except RecoveryRequired:
                if not optional_new:
                    raise
                return skip_unadmitted_promotion()
        if observed == 'prepared':
            guarded_payload_refusal = False
            def persist(reference_to_write):
                nonlocal guarded_payload_refusal
                if operation == 'private-promotion':
                    try:
                        require_promotion_payload(state, attempt, state / 'work' / attempt['id'] / 'build', certificate)
                    except RecoveryRequired:
                        guarded_payload_refusal = True
                        raise
                target = attempt['raw_output_transition'] if operation == 'previous-restoration' else attempt
                target[key] = reference_to_write
                attempt['raw_output_move_pending'] = {'operation': operation, 'phase': 'prepared'}
                persist_attempt_records(state, state / 'recovery' / attempt['id'], attempt)
            try:
                raw_output_move.perform_output_move(root, attempt['id'], operation, reference, persist, verify)
            except RecoveryRequired:
                if not (optional_new and guarded_payload_refusal):
                    raise
                return skip_unadmitted_promotion()
        attempt.pop('raw_output_move_pending', None)
        if operation == 'previous-restoration':
            attempt['previous_build_retained'] = False
            attempt['previous_build_restored'] = True
            attempt['raw_output_transition'].pop('restoration_pending', None)
        else:
            attempt.pop('public_output_must_remain_absent', None)
            attempt['public_output_promotion'] = 'completed'
        return 'completed'
    except RawOutputRefusal:
        raise
    except (OSError, ValueError, raw_output_move.OutputMoveRefusal) as error:
        raise RecoveryRequired('Raw output move identity or completion cannot be verified; '
                               'preserve its source, destination, certificate and original proof.') from error


def restore_previous_build(root, state, attempt, previous, journal='latest-attempt.json'):
    """Restore only the exact retained source identified before its rename."""
    if journal != 'latest-attempt.json' or previous != state / 'recovery' / attempt['id'] / 'previous-build':
        raise RecoveryRequired('Raw output restoration does not identify the ordinary attempt.')
    certified_output_move(root, state, attempt, 'previous-restoration')


def reconcile_raw_output(root, state, attempt, journal='latest-attempt.json'):
    """Finish an interrupted no-worker migration without replacing live output."""
    transition = attempt.get('raw_output_transition')
    if transition is None:
        return False
    if (not isinstance(transition, dict) or transition.get('state') not in
            ('migration-preflight', 'origin-preparing', 'migration-pending', 'migrated', 'complete')):
        raise RecoveryRequired('Unrecognized raw-output transition requires reconciliation.')
    ownership_pending = attempt.get('raw_output_ownership_pending') is True
    pending_move = pending_output_operation(attempt)
    if attempt.get('previous_build_restoration_unconfirmed') is True:
        raise RecoveryRequired('Previous raw build restoration cannot be identified; preserve the complete state '
                               'and live output, then use a fresh checkout.')
    if transition['state'] == 'complete' and not ownership_pending and pending_move is None:
        return False
    if transition['state'] == 'origin-preparing':
        raise RecoveryRequired('Previous output origin preparation is unresolved; preserve its source, '
                               'partial markers and anchors and use a fresh checkout.')
    identity = attempt.get('id')
    if not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity):
        raise RecoveryRequired('Unrecognized raw-output attempt requires reconciliation.')
    if (transition.get('restoration_pending') is True and transition.get('restoration_certificate') is not None
            or pending_move == 'previous-restoration'):
        certified_output_move(root, state, attempt, 'previous-restoration')
        attempt['raw_output_transition']['state'] = 'complete'
        attempt['raw_output_transition']['reconciled_no_worker'] = True
        return True
    started_worker = False
    if 'build_step' in transition:
        proof = completed_step(state, {'id': identity, 'active_step': transition['build_step']})
        started_worker = proof['worker_pid'] is not None
    if transition.get('private_output') is True:
        expected_workspace = state / 'work' / identity
        if (attempt.get('source_snapshot') != expected_workspace.relative_to(root).as_posix()
                or attempt.get('previous_build_retained') is not False):
            raise RecoveryRequired('Private recovery build identity cannot be verified.')
        # This worker was directed at its captured checkout. Its original
        # receipt permits recovery without assigning ownership of public output.
        transition['state'] = 'complete'
        attempt.pop('raw_output_ownership_pending', None)
        return True
    category = state / 'recovery'
    recovery = category / identity
    previous = recovery / 'previous-build'
    live = root / 'build'
    try:
        if (is_link_or_junction(category) or is_link_or_junction(recovery)
                or not recovery.is_dir() or is_link_or_junction(previous)
                or is_link_or_junction(live)):
            raise RecoveryRequired('Raw-output recovery paths cannot be verified.')
        if previous.exists() and not previous.is_dir():
            raise RecoveryRequired('Retained raw build output must remain a real directory.')
        if transition['state'] == 'migration-preflight':
            if (started_worker or 'build_step' in transition or pending_move is not None or ownership_pending
                    or attempt.get('previous_output_identity') is not None
                    or attempt.get('migration_preparation_identity') is not None or not absent_path(previous)):
                raise RecoveryRequired('Raw output preflight has conflicting admission evidence.')
            # This phase precedes marker creation and every movement callback.
            # It grants no ownership of an existing public directory.
            attempt['previous_build_retained'] = False
            if absent_path(live):
                attempt['public_output_must_remain_absent'] = True
            transition.update(state='complete', reconciled_no_worker=True, migration_not_started=True)
            return True
        if (not started_worker and transition['state'] == 'migration-pending'
                and attempt.get('previous_output_identity') is not None
                and absent_path(previous) and not absent_path(live)):
            require_migration_origin(root, state, attempt, live)
            attempt['previous_build_retained'] = False
            transition.update(state='complete', reconciled_no_worker=True,
                              migration_not_started=True)
            return True
        if started_worker:
            if not absent_path(live):
                # Cleanup does not establish ownership of an existing public
                # tree. A missing live path needs no withdrawal or restoration.
                raise RecoveryRequired('Interrupted raw build output needs independent ownership reconciliation; '
                                       'preserve its recovery directory before retrying.')
            attempt['previous_build_retained'] = previous.is_dir()
            attempt.pop('raw_output_ownership_pending', None)
            transition['state'] = 'complete'
            transition['reconciled_stopped_worker_without_live_output'] = True
            return True
        if ownership_pending:
            if (attempt.get('previous_build_retained') is False and
                    absent_path(previous) and absent_path(live)):
                attempt.pop('raw_output_ownership_pending', None)
            else:
                raise RecoveryRequired('Failed ordinary raw build output needs independent ownership reconciliation; '
                                       'preserve the live and recovery directories before retrying.')
        if previous.exists():
            if not absent_path(live):
                raise RecoveryRequired('Retained raw output conflicts with live output; preserve both before retrying.')
            require_migration_origin(root, state, attempt, previous)
            attempt['previous_build_retained'] = True
            restore_previous_build(root, state, attempt, previous, journal)
        elif (attempt.get('previous_build_retained') is True or
              transition.get('restoration_pending') is True):
            # Absence disproves retention but does not identify a live tree as
            # the restored original. Persist that distinction before refusal.
            attempt['previous_build_retained'] = False
            attempt['previous_build_restoration_unconfirmed'] = True
            return True
        else:
            if not absent_path(live):
                raise RecoveryRequired('No-worker raw output conflicts with an unowned public build tree; '
                                       'preserve the live and recovery directories before retrying.')
            attempt['previous_build_retained'] = False
            attempt['public_output_must_remain_absent'] = True
        transition['state'] = 'complete'
        transition['reconciled_no_worker'] = True
    except (OSError, ValueError) as error:
        raise RecoveryRequired('Interrupted raw-output restoration cannot be confirmed.') from error
    return True


def repair_success_pointer(root, state, attempt, committed):
    directory, receipt = committed
    pointer = state / 'last-validated.json'
    if is_link_or_junction(pointer):
        raise ValueError('last-success pointer must not be a link')
    if pointer.exists() and not pointer.is_file():
        warn(attempt, 'Committed bundle retained; non-file last-success pointer was left untouched.')
        return
    expected = publication_record(root, directory, receipt['source'], receipt)
    try:
        recorded = json.loads(pointer.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError):
        recorded = None
    if recorded != expected:
        try:
            atomic_json(pointer, expected)
        except OSError:
            warn(attempt, 'Committed bundle retained; last-success pointer repair is still pending.')


def pointer_records_attempt(root, state, identity, *, require_readable=False):
    """Retain evidence of a committed attempt even when its final journal was lost."""
    if not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity):
        return False
    pointer = state / 'last-validated.json'
    if is_link_or_junction(pointer):
        raise ValueError('last-success pointer must not be a link')
    try:
        if absent_path(pointer):
            return False
        if not pointer.is_file():
            raise ValueError('last-success pointer is not a regular file')
        recorded = json.loads(pointer.read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError):
        if require_readable:
            raise RecoveryRequired('Last-success pointer cannot be checked; preserve it before retrying.') from None
        return False
    if require_readable:
        recorded_identity = recorded.get('attempt_id') if isinstance(recorded, dict) else None
        if (not isinstance(recorded_identity, str) or not re.fullmatch('[0-9a-f]{32}', recorded_identity)
                or recorded.get('bundle') !=
                (state / 'validated' / recorded_identity).relative_to(root).as_posix()
                or any(not isinstance(recorded.get(name), str) or
                       not re.fullmatch('[0-9a-f]{64}', recorded[name])
                       for name in ('receipt_sha256', 'source_manifest_sha256'))
                or not isinstance(recorded.get('validated_at_utc'), str)
                or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z',
                                    recorded['validated_at_utc'])
                or recorded.get('scope') != PUBLICATION_SCOPE):
            raise RecoveryRequired('Last-success pointer cannot be checked; preserve it before retrying.')
    return (isinstance(recorded, dict) and recorded.get('attempt_id') == identity
            and recorded.get('bundle') == (state / 'validated' / identity).relative_to(root).as_posix())


def recorded_recovery_attempt(state, previous):
    """Read only the regular recovery record belonging to this exact attempt."""
    if previous.get('preview') is True:
        return None
    identity = previous.get('id')
    if not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity):
        raise RecoveryRequired('Unrecognized local build recovery identity requires reconciliation.')
    category = state / 'recovery'
    directory = category / identity
    metadata = directory / 'attempt.json'
    try:
        for path in (category, directory):
            if is_link_or_junction(path):
                raise ValueError('recovery directory is a link')
            if absent_path(path):
                return None
            if not path.is_dir():
                raise ValueError('recovery directory is not a directory')
        if is_link_or_junction(metadata):
            raise ValueError('recovery metadata is a link')
        if absent_path(metadata):
            return None
        if not metadata.is_file():
            raise ValueError('recovery metadata is not a regular file')
        recorded = json.loads(metadata.read_text(encoding='utf-8'))
        if (not isinstance(recorded, dict) or recorded.get('id') != identity
                or recorded.get('schema', 2) != 2 or recorded.get('preview') is True
                or ('validate' in previous and 'validate' in recorded
                    and recorded['validate'] != previous['validate'])):
            raise ValueError('recovery metadata does not identify the current attempt')
        private_candidate = private_candidate_mode(previous)
        if private_candidate_mode(recorded) != private_candidate:
            raise ValueError('recovery metadata changed the private candidate mode')
        if private_candidate and any(recorded.get(name) != previous.get(name) for name in
                                     ('source_manifest_sha256', 'candidate_tracked_source')):
            # Capture writes both source fields atomically, recovery first.
            # Only its exact unadmitted successor can explain disagreement;
            # a bad or absent witness must not let generic interruption repair
            # erase the recovery record's only source binding.
            if (recorded.get('journal_update_pending') is not True
                    or recorded.get('journal_predecessor_sha256') != attempt_record_digest(previous)
                    or not private_candidate_capture_successor(state, previous, recorded)):
                raise RecoveryRequired('Private candidate source records disagree without an exact capture witness.')
        return recorded
    except (OSError, ValueError, UnicodeError):
        raise RecoveryRequired('Current attempt recovery record cannot be checked; preserve it before retrying.') from None


def completed_candidate_recovery(state, previous, recorded):
    """Recover pending bookkeeping only from a proved successful ordinary step."""
    if (not recorded or recorded.get('status') != 'candidate-built'
            or recorded.get('journal_update_pending') is not True
            or previous.get('status') != 'running'):
        return None
    transition = recorded.get('raw_output_transition')
    prior_transition = previous.get('raw_output_transition')
    if (recorded.get('validate') is not False or previous.get('validate') is not False
            or 'active_step' in recorded or recorded.get('raw_output_ownership_pending')
            or not isinstance(transition, dict) or transition.get('state') != 'complete'
            or not isinstance(prior_transition, dict)
            or not isinstance(transition.get('build_step'), dict)
            or transition['build_step'] != prior_transition.get('build_step')
            or previous.get('active_step', transition['build_step']) != transition['build_step']
            or recorded.get('last_committed_bundle') != previous.get('last_committed_bundle')):
        raise RecoveryRequired('Pending candidate completion does not match its admitted build step.')
    private_candidate = private_candidate_mode(recorded)
    if private_candidate != private_candidate_mode(previous):
        raise RecoveryRequired('Pending candidate completion changes its original mode.')
    if private_candidate:
        if (recorded.get('journal_predecessor_sha256') != attempt_record_digest(previous)
                or any(recorded.get(name) != previous.get(name) for name in
                       ('source_snapshot', 'source_manifest_sha256', 'candidate_tracked_source',
                        'started_at_utc', 'gradle_arguments'))):
            raise RecoveryRequired('Private candidate completion has no exact predecessor witness.')
        before, after = settled_attempt(previous), settled_attempt(recorded)
        for name in ('status', 'active_step', 'candidate_output_jars', 'finished_at_utc',
                     'recovery_directory', 'bookkeeping_warnings', 'matrix_diagnostics_retention_pending',
                     'retained_matrix_diagnostics', 'quarantined_matrix_diagnostics'):
            before.pop(name, None)
            after.pop(name, None)
        if before != after:
            raise RecoveryRequired('Private candidate completion changes unrelated owner fields.')
        verify_private_candidate_output(state, recorded)
        retained_diagnostic_bytes(state.parent, state, recorded)
    proof = completed_step(state, {'id': previous['id'], 'active_step': transition['build_step']})
    if proof.get('worker_pid') is None or proof.get('worker_returncode') != 0:
        raise RecoveryRequired('Pending candidate completion has no successful worker receipt.')
    recovered = dict(recorded)
    recovered.pop('journal_update_pending', None)
    recovered.pop('journal_predecessor_sha256', None)
    recovered.pop('pending_step_completion', None)
    recovered['reconciled_at_utc'] = utc_now()
    return recovered


def reconcile_previous(root, state, journal='latest-attempt.json', *, require_preview_repair=False,
                       allow_unavailable_preview_metadata=False, retain_stop_history=False):
    path = state / journal
    if not path.exists():
        return
    if is_link_or_junction(path):
        raise ValueError('attempt journal must not be a symlink')
    previous = json.loads(path.read_text())
    if not isinstance(previous, dict):
        raise RecoveryRequired('Unrecognized local build journal requires reconciliation.')
    private_candidate_mode(previous)
    had_active_step = 'active_step' in previous
    previous_cleanup_proof = None
    if had_active_step:
        previous_cleanup_proof = completed_step(state, previous)
    if private_candidate_mode(previous):
        proof = None
        if 'build_step' in previous['raw_output_transition']:
            proof = completed_step(state, {'id': previous['id'],
                'active_step': previous['raw_output_transition']['build_step']})
        if previous.get('status') == 'candidate-built':
            verify_private_candidate_output(state, previous)
            if proof is None or proof.get('worker_pid') is None or proof.get('worker_returncode') != 0:
                raise RecoveryRequired('Private candidate completion has no successful worker receipt.')
    imported_move_record = False
    if previous.get('preview') is not True:
        # The recovery copy can be the only durable owner of a pending move.
        # If it cannot be read, preserve this exact public predecessor before
        # any status repair or new admission can invalidate its witness. The
        # independently committed bundle remains available to its selector.
        move_record = recorded_recovery_attempt(state, previous)
        witnessed_record = (move_record is not None
                            and move_record.get('journal_update_pending') is True
                            and move_record.get('journal_predecessor_sha256') == attempt_record_digest(previous))
        if (witnessed_record and private_candidate_mode(previous)
                and 'source_manifest_sha256' not in previous
                and 'source_manifest_sha256' in move_record):
            if not private_candidate_capture_successor(state, previous, move_record):
                raise RecoveryRequired('Private candidate source capture has no exact unadmitted successor.')
            previous = settled_attempt(move_record)
            imported_move_record = True
            witnessed_record = False
        if (witnessed_record and move_record.get('status') in
                ('failed', 'validated', 'interrupted', 'cleanup-unresolved')):
            # The recovery-first terminal update can contain completed movement
            # and diagnostics that the public predecessor does not yet record.
            # Use the same exact-successor checks as the diagnostic retry.
            if (move_record.get('status') == 'validated'
                    and committed_bundle(state, move_record.get('id')) is None):
                raise RecoveryRequired('The recorded latest validation bundle is unavailable; '
                                       'preserve its journal and pointer.')
            previous = completed_diagnostic_record(state, previous, move_record)
            imported_move_record = True
        elif witnessed_record and (move_record.get('raw_output_move_pending') or
                (move_record.get('previous_output_identity') is not None
                 and move_record.get('raw_output_transition', {}).get('state') == 'migration-pending')
                or move_record.get('raw_output_transition', {}).get('state') == 'origin-preparing'):
            if any(move_record.get(name) != previous.get(name) for name in
                   ('id', 'validate', 'source_snapshot', 'source_manifest_sha256', 'started_at_utc',
                    'gradle_arguments', 'last_committed_bundle')):
                raise RecoveryRequired('Raw output move recovery does not match its original attempt.')
            if (move_record.get('raw_output_move_pending', {}).get('phase') == 'prepared'
                    and not prepared_output_successor(state, previous, move_record)):
                raise RecoveryRequired('Prepared output recovery has no verified original certificate.')
            previous = settled_attempt(move_record)
            imported_move_record = True
    if imported_move_record:
        # Publish the already verified successor before another preparation
        # or terminal update can advance it. A failed public write leaves the
        # existing capture, move or diagnostic witness byte-for-byte intact.
        if previous != settled_attempt(move_record):
            # Late cleanup can normalize the witnessed successor. Publish that
            # distinct update to recovery while its original public predecessor
            # still exists, so either interrupted write remains replayable.
            persist_attempt_records(state, state / 'recovery' / previous['id'], previous)
        else:
            atomic_json(path, previous)
            atomic_json(state / 'recovery' / previous['id'] / 'attempt.json', previous)
    committed = committed_bundle(state, previous.get('id'))
    if committed:
        directory, receipt = committed
        recovery_record = None
        if previous.get('public_output_must_remain_absent') is True:
            try:
                recovery_record = recorded_recovery_attempt(state, previous)
            except RecoveryRequired:
                warn(previous, 'Committed bundle retained; output promotion recovery is unconfirmed.')
        recovered_promotion = False
        certified_promotion = (previous.get('promotion_certificate') is not None or
                               pending_output_operation(previous) == 'private-promotion')
        if certified_promotion and (previous.get('raw_output_move_pending') or
                                    previous.get('public_output_must_remain_absent') is True):
            try:
                certified_output_move(root, state, previous, 'private-promotion')
            except RecoveryRequired:
                warn(previous, 'Committed bundle retained; certified raw output promotion remains unresolved.')
            else:
                recovered_promotion = True
        recovered_legacy_promotion = (not certified_promotion and
            previous.get('public_output_must_remain_absent') is True
            and recovery_record is not None
            and recovery_record.get('status') == 'validated'
            and recovery_record.get('validated_bundle') == directory.relative_to(root).as_posix()
            and recovery_record.get('public_output_promotion') == 'completed'
            and 'public_output_must_remain_absent' not in recovery_record)
        if recovered_legacy_promotion:
            previous.pop('public_output_must_remain_absent')
            previous['public_output_promotion'] = 'completed'
            recovered_promotion = True
        repair_success_pointer(root, state, previous, committed)
        if previous.get('status') != 'validated' or had_active_step or recovered_promotion or imported_move_record:
            previous.pop('active_step', None)
            previous.pop('cleanup_pending', None)
            previous.update(status='validated', validated_bundle=directory.relative_to(root).as_posix(),
                            reconciled_at_utc=utc_now())
            if certified_promotion or imported_move_record:
                persist_attempt_records(state, state / 'recovery' / previous['id'], previous)
            else:
                atomic_json(path, previous)
        return previous['id']
    if pending_output_operation(previous) == 'private-promotion':
        certified_output_move(root, state, previous, 'private-promotion')
        candidate_jars(root)
        previous['status'] = 'candidate-built'
        previous['raw_output_transition']['state'] = 'complete'
        persist_attempt_records(state, state / 'recovery' / previous['id'], previous)
    recovery_record = recorded_recovery_attempt(state, previous)
    may_have_committed = previous.get('preview') is not True and previous.get('validate') is not False
    if (previous.get('validate') is True and recovery_record is not None
            and recovery_record.get('validate') is True
            and previous.get('validation_publication') == 'not-started'
            and recovery_record.get('validation_publication') == 'not-started'):
        # Both exact durable records still precede the mandatory possible-
        # commit transition. Old or partially advanced records stay strict.
        may_have_committed = False
    if (previous.get('status') == 'validated' or 'validated_bundle' in previous or
            (recovery_record is not None and
             (recovery_record.get('status') == 'validated' or 'validated_bundle' in recovery_record)) or
            pointer_records_attempt(root, state, previous.get('id'), require_readable=may_have_committed)):
        raise RecoveryRequired('The recorded latest validation bundle is unavailable; preserve its journal and pointer.')
    recovered_candidate = completed_candidate_recovery(state, previous, recovery_record)
    if recovered_candidate is not None:
        previous = recovered_candidate
        atomic_json(path, previous)
        atomic_json(state / 'recovery' / previous['id'] / 'attempt.json', previous)
    last_committed = previous.get('last_committed_bundle')
    if last_committed is not None:
        retained = committed_bundle(state, last_committed)
        if retained is None:
            raise RecoveryRequired('The retained last-success bundle reference cannot be verified.')
        repair_success_pointer(root, state, previous, retained)
    changed = imported_move_record or 'active_step' in previous
    if 'active_step' in previous:
        failed_matrix_cleanup = (previous.get('status') == 'cleanup-unresolved'
                                 and diagnostic_step_reference(previous) is not None)
        previous.pop('active_step')
        previous.pop('cleanup_pending', None)
        if failed_matrix_cleanup:
            previous['status'] = 'failed'
            record_terminal_matrix_step(state, previous, cleanup_proof=previous_cleanup_proof)
    if previous.get('status') in ('running', 'cleanup-unresolved'):
        previous['status'] = 'interrupted'
        changed = True
    # Any restore-intent write must already contain this reconciled status.
    # A crash before its rename cannot leave cleanup-unresolved without its
    # (now proved) active reference and make the next reader reject the intent.
    changed = reconcile_raw_output(root, state, previous, journal) or changed
    transition = previous.get('raw_output_transition', {})
    if (transition.get('state') == 'complete' and transition.get('migration_not_started') is True
            and transition.get('reconciled_no_worker') is True
            and previous.get('public_output_must_remain_absent') is not True
            and absent_path(root / 'build')):
        # This is a new observation after replaying the recorded preflight
        # decision. It does not rewrite what the earlier successor observed.
        previous['public_output_must_remain_absent'] = True
        changed = True
    if changed:
        previous['reconciled_at_utc'] = utc_now()
        # Clear both durable references before retention can remove a receipt.
        # A later retry also repairs the recovery record if the second write
        # fails after the journal was committed.
        if previous.get('preview') is not True and recovery_record is not None:
            persist_attempt_records(state, state / 'recovery' / previous['id'], previous)
        else:
            atomic_json(path, previous)
    if previous.get('previous_build_restoration_unconfirmed') is True:
        raise RecoveryRequired('Previous raw build restoration cannot be identified; preserve the complete state '
                               'and live output, then use a fresh checkout.')
    if previous.get('preview') is True and 'active_step' not in previous:
        identity = previous.get('id')
        category = state / 'preview-recovery'
        if not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity):
            raise RecoveryRequired('Unrecognized preview recovery data requires reconciliation.')
        recovery = category / identity
        metadata = recovery / 'attempt.json'
        def unavailable():
            if (allow_unavailable_preview_metadata and not require_preview_repair and
                    previous.get('status') in ('preview-completed', 'failed', 'interrupted')):
                # The completed journal and proved cleanup remain authoritative.
                # Ordinary work does not replace this preview journal, and no
                # missing or wrong-type auxiliary path is traversed or pruned.
                warn(previous, 'Completed preview journal retained; auxiliary history is unavailable.')
                return last_committed
            raise RecoveryRequired('Unrecognized preview recovery data requires reconciliation.')
        try:
            for directory in (category, recovery):
                if is_link_or_junction(directory):
                    raise RecoveryRequired('Unrecognized preview recovery data requires reconciliation.')
                if not directory.is_dir():
                    return unavailable()
            if is_link_or_junction(metadata):
                raise RecoveryRequired('Unrecognized preview recovery data requires reconciliation.')
            if metadata.exists() and not metadata.is_file():
                return unavailable()
        except OSError:
            return unavailable()
        try:
            recorded = json.loads(metadata.read_text(encoding='utf-8'))
        except (OSError, ValueError, UnicodeError):
            # The reconciled journal is authoritative after cleanup has been
            # proved. Missing, unreadable or corrupt regular metadata can be
            # repaired from it only inside the existing real recovery tree.
            recorded = None
        if recorded != previous:
            try:
                atomic_json(metadata, previous)
            except OSError:
                if require_preview_repair and retain_stop_history:
                    try:
                        retain_completed_stop_journal(state, path, previous)
                    except (OSError, ValueError, RecoveryRequired) as error:
                        raise RecoveryRequired('Previous stop history could not be preserved before replacing its journal.') from error
                    warn(previous, 'Completed stop journal retained with its original recovery receipts.')
                    return last_committed
                # Auxiliary metadata cannot revoke the committed journal or
                # block an unrelated build after process cleanup is proved.
                # Keep the old record and report no filesystem exception text.
                warn(previous, 'Reconciled preview journal retained; recovery metadata repair needs attention.')
                if require_preview_repair:
                    raise RecoveryRequired('Previous preview metadata must be repaired before replacing its journal.')
    return last_committed


def retained_stop_staging_bytes(state, *, occupied=0, reserve=False):
    """Account uncertain archive copies without treating them as owner records."""
    directory = state / 'retained-preview-staging'
    total, count = 0, occupied
    if not absent_path(directory):
        if is_link_or_junction(directory) or not directory.is_dir():
            raise RecoveryRequired('Retained stop staging requires a real directory.')
        with os.scandir(directory) as entries:
            for entry in entries:
                observed = entry.stat(follow_symlinks=False)
                if (not re.fullmatch(r'\.retaining-[0-9a-f]{32}\.tmp', entry.name)
                        or not stat.S_ISREG(observed.st_mode)
                        or getattr(observed, 'st_file_attributes', 0) & 0x400):
                    raise RecoveryRequired('Retained stop staging contains an unrecognized entry.')
                count += 1
                total += observed.st_size
                if count + int(reserve) > MAX_STOP_JOURNAL_STAGING_FILES:
                    raise RecoveryRequired('Retained stop staging exceeds its entry budget.')
                if total > MAX_HISTORY_BYTES:
                    raise RecoveryRequired('Protected stop history exceeds its disk budget.')
    if count + int(reserve) > MAX_STOP_JOURNAL_STAGING_FILES:
        raise RecoveryRequired('Retained stop staging exceeds its entry budget.')
    return total


def retained_stop_history(state, *, adding=None, reserve_staging=False):
    """Account archived terminal journals together with their original receipts."""
    directory = state / 'retained-preview-journals'
    total, legacy_staging_count = 0, 0
    identities = set()
    if not absent_path(directory):
        if is_link_or_junction(directory) or not directory.is_dir():
            raise RecoveryRequired('Retained stop history requires a real directory.')
        with os.scandir(directory) as entries:
            for entry in entries:
                path = Path(entry.path)
                observed = entry.stat(follow_symlinks=False)
                if (not stat.S_ISREG(observed.st_mode)
                        or getattr(observed, 'st_file_attributes', 0) & 0x400):
                    raise RecoveryRequired('Retained stop history contains an unrecognized entry.')
                total += observed.st_size
                if total > MAX_HISTORY_BYTES:
                    raise RecoveryRequired('Protected stop history exceeds its disk budget.')
                if re.fullmatch(r'\.retaining-[0-9a-f]{32}\.tmp', path.name):
                    # Older writers staged beside completed archives. Keep
                    # those exact bytes, but never infer an owner or receipt
                    # from a partial or uncertain copy.
                    legacy_staging_count += 1
                    if legacy_staging_count + int(reserve_staging) > MAX_STOP_JOURNAL_STAGING_FILES:
                        raise RecoveryRequired('Retained stop staging exceeds its entry budget.')
                    continue
                if not re.fullmatch(r'[0-9a-f]{32}\.json', path.name):
                    raise RecoveryRequired('Retained stop history contains an unrecognized entry.')
                value = json.loads(read_matrix_diagnostic(path, MAX_MATRIX_DIAGNOSTIC_BYTES).decode('utf-8'))
                if (not isinstance(value, dict) or value.get('id') != path.stem
                        or value.get('preview') is not True or 'active_step' in value
                        or value.get('status') not in ('preview-completed', 'failed', 'interrupted')):
                    raise RecoveryRequired('Retained stop history has no completed original owner.')
                identities.add(path.stem)
                if len(identities) + 1 > MAX_RECOVERY_ATTEMPTS:
                    raise RecoveryRequired('Protected stop history exceeds its attempt budget.')
    total += retained_stop_staging_bytes(state, occupied=legacy_staging_count, reserve=reserve_staging)
    if adding is not None and adding[0] not in identities:
        identities.add(adding[0])
        total += adding[1]
    _, protected = preview_history_inventory(state, archived=identities)
    protected.update(identities)
    if protected and len(protected) + 1 > MAX_RECOVERY_ATTEMPTS:
        raise RecoveryRequired('Protected stop history exceeds its attempt budget.')
    category = state / 'preview-recovery'
    if protected and (is_link_or_junction(category) or not category.is_dir()):
        raise RecoveryRequired('Retained stop history has no original recovery directory.')
    for identity in protected:
        total += checked_history_bytes(category / identity)
    if total > MAX_HISTORY_BYTES:
        raise RecoveryRequired('Protected stop history exceeds its disk budget.')
    return identities


def retain_completed_stop_journal(state, journal, previous):
    """Preserve a terminal stop history unit before its public slot is reused."""
    if (state.name != 'daemon-control' or previous.get('preview') is not True
            or 'active_step' in previous
            or previous.get('status') not in ('preview-completed', 'failed', 'interrupted')
            or not isinstance(previous.get('id'), str)
            or not re.fullmatch('[0-9a-f]{32}', previous['id'])
            or is_link_or_junction(journal) or not journal.is_file()):
        raise RecoveryRequired('Only a completed independent stop journal can be retained.')
    raw = read_matrix_diagnostic(journal, MAX_MATRIX_DIAGNOSTIC_BYTES)
    if json.loads(raw.decode('utf-8')) != previous:
        raise RecoveryRequired('The completed stop journal changed before history preservation.')
    name = previous['id'] + '.json'
    needs_copy = absent_path(state / 'retained-preview-journals' / name)
    retained_stop_history(state, adding=(previous['id'], len(raw)), reserve_staging=needs_copy)
    directory = state_directory(state, 'retained-preview-journals')
    staging = None
    if needs_copy:
        staging = state_directory(state, 'retained-preview-staging')
        if staging.stat().st_dev != directory.stat().st_dev:
            raise RecoveryRequired('Retained stop staging must share the archive filesystem.')
    # This helper publishes exact regular bytes without replacing an existing
    # destination. Neither this copy nor an enumerated receipt grants cleanup
    # authority: the caller has already proved the current journal's cleanup.
    publish_diagnostic_copy(directory, name, raw, staging_directory=staging)
    retained_stop_history(state)


def reclaim_staging(state):
    """Only called under the checkout lock after the previous owner is reconciled."""
    for path in state.iterdir():
        if re.fullmatch(r'(?:bundle|attempt|pruned)-[0-9a-f]{32}\.tmp', path.name):
            if is_link_or_junction(path) or not path.is_dir():
                raise ValueError('local build staging path must be a real directory')
            remove_tree(path)


def initialize_recovery(state, attempt):
    category = 'preview-recovery' if attempt.get('preview') is True else 'recovery'
    recovery = state_directory(state, category) / attempt['id']
    temporary = state / ('attempt-' + attempt['id'] + '.tmp')
    temporary.mkdir()
    try:
        atomic_json(temporary / 'attempt.json', attempt)
        os.replace(temporary, recovery)
    finally:
        if temporary.exists():
            remove_tree(temporary)
    return recovery


def run_attempt_step(command, root, environment, state, recovery, attempt,
                     check_cancellation, journal='latest-attempt.json', *,
                     on_step_dispatch=lambda completion: None,
                     record_build_step=False, diagnostic_step=False, admission_guard=nullcontext):
    if diagnostic_step and (attempt.get('validate') is not True or attempt.get('preview') is True):
        raise ValueError('matrix diagnostics require an admitted validation step')
    completion = recovery / ('step-' + uuid.uuid4().hex + '.json')
    reference = {'completion_relative': completion.relative_to(state).as_posix()}
    previous_build_reference = None
    previous_diagnostic_reference = attempt.get('diagnostic_admitted_step')
    installed = False
    # Stop checks the same durable reference under this short lock. The lock
    # is released before worker execution, but stop must refuse until the
    # admitted step has its own verified completion receipt.
    try:
        with admission_guard():
            # The fallback reader may rely only on the final admitted matrix
            # worker. Persist retirement of earlier proof with every admission,
            # including a later verifier that fails before worker creation.
            attempt.pop('diagnostic_admitted_step', None)
            attempt.pop('diagnostic_terminal_step', None)
            attempt['active_step'] = reference
            if diagnostic_step:
                attempt['diagnostic_admitted_step'] = dict(reference, schema=1, kind='matrix-validation')
            installed = True
            if record_build_step and 'raw_output_transition' in attempt:
                previous_build_reference = attempt['raw_output_transition'].get('build_step')
                attempt['raw_output_transition']['build_step'] = dict(reference)
            atomic_json(state / journal, attempt)
    except BaseException:
        # This includes admission-lock exit. No supervisor has been entered,
        # even if publication completed before the lock release failed.
        if installed and attempt.get('active_step') == reference:
            rollback = dict(attempt)
            rollback.pop('active_step')
            rollback.pop('diagnostic_admitted_step', None)
            rollback.pop('diagnostic_terminal_step', None)
            transition = attempt.get('raw_output_transition')
            if record_build_step and transition is not None and transition.get('build_step') == reference:
                rollback['raw_output_transition'] = dict(transition)
                if previous_build_reference is None:
                    rollback['raw_output_transition'].pop('build_step', None)
                else:
                    rollback['raw_output_transition']['build_step'] = previous_build_reference
            try:
                atomic_json(state / journal, rollback)
            except (OSError, ValueError, RuntimeError):
                # If rollback cannot be persisted, retain its exact admission
                # reference and try the independently verifiable no-worker
                # receipt. Failure of both writes remains conservatively fenced.
                try:
                    write_cleanup_receipt(completion, None, None)
                except (OSError, ValueError, RuntimeError):
                    pass
                else:
                    # The public admission and its rollback were not confirmed.
                    # Keep the exact no-worker receipt after finalization drops
                    # active_step, including when this step retired an earlier
                    # matrix admission. A later witnessed replay can distinguish
                    # this pre-dispatch failure from an unrelated reference edit.
                    attempt['failed_step_admission'] = {
                        'schema': 1, 'completion_relative': reference['completion_relative'],
                        'matrix': diagnostic_step,
                        'previous_diagnostic_admitted_step': previous_diagnostic_reference,
                    }
            else:
                attempt.clear()
                attempt.update(rollback)
        raise
    # Dispatch begins a conservative receipt requirement, including explicit
    # no-worker proof when run_step is cancelled before supervision.
    on_step_dispatch(completion)
    run_step(command, root, environment, check_cancellation=check_cancellation,
             completion_path=completion)
    completed_step(state, attempt)
    attempt.pop('active_step')
    try:
        atomic_json(state / journal, attempt)
    except JournalLockTimeout:
        # The admitted worker completed successfully and its exact cleanup
        # receipt is already durable. A reader's bounded lock can delay this
        # bookkeeping without changing the worker outcome or admitting work.
        attempt['pending_step_completion'] = reference
        attempt['journal_update_pending'] = True
        warn(attempt, 'Completed step retained; owner journal update is pending after contention.')
        atomic_json(recovery / 'attempt.json', attempt)


def preflight_cleanup_receipts(recovery):
    """Exercise the real receipt filesystem protocol before any worker runs."""
    probe = recovery / ('preflight-' + uuid.uuid4().hex + '.json')
    try:
        write_cleanup_receipt(probe, None, None)
    finally:
        probe.unlink(missing_ok=True)


def attempt_record_digest(attempt):
    raw = json.dumps(attempt, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return hashlib.sha256(raw).hexdigest()


def settled_attempt(attempt):
    result = dict(attempt)
    for name in ('journal_update_pending', 'journal_predecessor_sha256', 'pending_step_completion'):
        result.pop(name, None)
    return result


def persist_attempt_records(state, recovery, attempt):
    """Bind a recovery-first update to the exact public journal it advances."""
    journal = state / 'latest-attempt.json'
    # The caller owns the checkout lock and is the only journal writer. Other
    # participants may read it concurrently; do not delay the first terminal
    # recovery write on their separate writer-exclusion lock.
    if is_link_or_junction(journal) or not journal.is_file():
        raise RecoveryRequired('The current owner journal cannot be advanced.')
    previous = json.loads(journal.read_text(encoding='utf-8'))
    if not isinstance(previous, dict) or previous.get('id') != attempt.get('id'):
        raise RecoveryRequired('The current owner journal does not identify this attempt.')
    completed = settled_attempt(attempt)
    pending = dict(completed, journal_update_pending=True,
                   journal_predecessor_sha256=attempt_record_digest(previous))
    atomic_json(recovery / 'attempt.json', pending)
    # The first terminal recovery record already witnesses its predecessor.
    # An abrupt exit needs no later exception handler to make it resumable.
    attempt.clear()
    attempt.update(pending)
    atomic_json(journal, completed)
    attempt.clear()
    attempt.update(completed)
    atomic_json(recovery / 'attempt.json', completed)


def validate_matrix_diagnostic(raw):
    """Reject an incomplete producer record without rewriting its source bytes."""
    if len(raw) > MAX_MATRIX_DIAGNOSTIC_BYTES:
        raise ValueError('matrix diagnostic exceeds the producer record byte limit')
    def unique_fields(pairs):
        value = {}
        for name, item in pairs:
            if name in value:
                raise ValueError('matrix diagnostic repeats a JSON field')
            value[name] = item
        return value
    try:
        # Decode explicitly: json.loads(bytes) also accepts a BOM and UTF-16,
        # which the independent workflow reader deliberately does not accept.
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_fields)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError('matrix diagnostic is not a complete JSON record') from error
    if (not isinstance(value, dict) or set(value) != {'schema', 'messages'}
            or type(value.get('schema')) is not int or value['schema'] != 1
            or not isinstance(value.get('messages'), list) or not value['messages']
            or any(not isinstance(message, dict) or set(message) != {'stream', 'message'}
                   or message.get('stream') not in ('stdout', 'stderr')
                   or not isinstance(message.get('message'), str)
                   for message in value['messages'])):
        raise ValueError('matrix diagnostic has an invalid producer record')


def read_matrix_diagnostic(path, limit=MAX_MATRIX_DIAGNOSTIC_TOTAL_BYTES):
    """Bound each retained or source read before allocating its full contents."""
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('matrix diagnostic exceeds its retained byte limit')
    return raw


def unvalidated_matrix_diagnostic_sources(workspace):
    """Read complete regular files without claiming their producer format."""
    source_state = workspace / STATE_NAME
    source = source_state / 'mixin-matrix'
    for directory in (workspace.parent, workspace, source_state, source):
        if is_link_or_junction(directory):
            raise ValueError('private matrix diagnostics directory must not be a link')
        if absent_path(directory):
            return []
        if not directory.is_dir():
            raise ValueError('private matrix diagnostics path must be a real directory')
    # Path.glob can suppress scan errors on current Python. An unsuccessful
    # scan must preserve the workspace, not masquerade as an empty directory.
    entries = []
    with os.scandir(source) as scanned:
        for entry in scanned:
            if entry.name.startswith('diagnostics-') and entry.name.endswith('.json'):
                entries.append(Path(entry.path))
                if len(entries) > MAX_MATRIX_DIAGNOSTICS:
                    raise ValueError('matrix diagnostic inventory exceeds its entry limit')
    entries.sort()
    result = []
    total = 0
    for path in entries:
        if is_link_or_junction(path) or not path.is_file():
            raise ValueError('matrix diagnostic must be a regular file')
        if not re.fullmatch(r'diagnostics-[A-Za-z0-9_.-]+\.json', path.name):
            raise ValueError('matrix diagnostic name is not safe for an artifact upload')
        raw = read_matrix_diagnostic(path, MAX_MATRIX_DIAGNOSTIC_TOTAL_BYTES)
        total += len(raw)
        if total > MAX_MATRIX_DIAGNOSTIC_TOTAL_BYTES:
            raise ValueError('matrix diagnostic inventory exceeds its retained byte limit')
        result.append((path.name, raw))
    return result


def matrix_diagnostic_sources(workspace, *, exclude_invalid=False):
    """Return validated records; optional fallback excludes only parsed invalidity."""
    entries = unvalidated_matrix_diagnostic_sources(workspace)
    result = []
    for name, raw in entries:
        try:
            validate_matrix_diagnostic(raw)
        except ValueError:
            if exclude_invalid:
                continue
            raise
        result.append((name, raw))
    return result


def private_matrix_recovery_pending(workspace):
    """Keep the inner protocol's complete state until its own fence retires."""
    directory = workspace / STATE_NAME / 'mixin-matrix'
    try:
        for path in (workspace.parent, workspace, workspace / STATE_NAME, directory):
            if is_link_or_junction(path):
                return True
            if absent_path(path):
                return False
            if not path.is_dir():
                return True
        for path in directory.iterdir():
            if (path.name in ('active.json', 'observation-failed.json') or
                    re.fullmatch(r'observed\.json\.[0-9a-f]{32}\.tmp', path.name)):
                return True
        return False
    except (OSError, ValueError):
        # Failed inspection is not proof that the inner owner retired its
        # active record. The outer cleanup receipt is a separate protocol.
        return True


def publish_diagnostic_copy(destination, name, raw, *, staging_directory=None):
    """Keep incomplete and uncertain copies outside diagnostic upload patterns."""
    target = destination / name
    if is_link_or_junction(target):
        raise ValueError('retained matrix diagnostic must not be a link')
    if not absent_path(target):
        if not target.is_file() or read_matrix_diagnostic(target, len(raw)) != raw:
            raise ValueError('retained matrix diagnostic conflicts with the source')
        return target
    temporary = (destination if staging_directory is None else staging_directory) / (
        '.retaining-' + uuid.uuid4().hex + '.tmp')
    # Preserve any failed staging copy. Path-based cleanup cannot prove that a
    # replacement still belongs to this writer after an uncertain I/O result.
    # The caller retains and accounts for these non-upload names separately.
    with temporary.open('xb') as output:
        if output.write(raw) != len(raw):
            raise OSError('retained matrix diagnostic write was incomplete')
        output.flush()
        os.fsync(output.fileno())
    if read_matrix_diagnostic(temporary, len(raw)) != raw:
        raise OSError('staged matrix diagnostic could not be verified')
    try:
        restore_build_without_replacement(temporary, target)
    except FileExistsError:
        if is_link_or_junction(target) or not target.is_file() or read_matrix_diagnostic(target, len(raw)) != raw:
            raise ValueError('retained matrix diagnostic conflicts with the source') from None
    if is_link_or_junction(target) or not target.is_file() or read_matrix_diagnostic(target, len(raw)) != raw:
        raise OSError('retained matrix diagnostic could not be verified')
    return target


def retain_matrix_diagnostics(workspace, recovery, root, attempt):
    """Retain delivery diagnostics as recovery data, never validated output."""
    entries = unvalidated_matrix_diagnostic_sources(workspace)
    retained, quarantined = [], []
    for name, raw in entries:
        try:
            validate_matrix_diagnostic(raw)
        except ValueError:
            destination = state_directory(recovery, 'mixin-matrix-quarantine')
            target = publish_diagnostic_copy(destination, name, raw)
            quarantined.append({'path': target.relative_to(root).as_posix(),
                                'source_path': (workspace / STATE_NAME / 'mixin-matrix' / name).relative_to(root).as_posix(),
                                'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                                'classification': 'invalid-producer-record'})
            continue
        destination = state_directory(recovery, 'mixin-matrix')
        target = publish_diagnostic_copy(destination, name, raw)
        retained.append({'path': target.relative_to(root).as_posix(),
                         'sha256': hashlib.sha256(raw).hexdigest()})
    original_quarantine = attempt.get('quarantined_matrix_diagnostics')
    if original_quarantine is not None and original_quarantine != quarantined:
        raise RecoveryRequired('Quarantined matrix diagnostic evidence changed; preserve its original sources.')
    if quarantined:
        attempt['quarantined_matrix_diagnostics'] = quarantined
        verify_quarantined_matrix_diagnostics(root, root / STATE_NAME, attempt)
    attempt['retained_matrix_diagnostics'] = retained


def verify_quarantined_matrix_diagnostics(root, state, attempt):
    """Keep malformed bytes and their original paths outside upload evidence."""
    inventory = attempt.get('quarantined_matrix_diagnostics', [])
    identity = attempt.get('id')
    if (not isinstance(inventory, list) or len(inventory) > MAX_MATRIX_DIAGNOSTICS
            or ('quarantined_matrix_diagnostics' in attempt and not inventory)
            or not isinstance(identity, str)
            or not re.fullmatch('[0-9a-f]{32}', identity)):
        raise RecoveryRequired('Quarantined matrix diagnostic inventory is invalid.')
    destination = state / 'recovery' / identity / 'mixin-matrix-quarantine'
    source = state / 'work' / identity / STATE_NAME / 'mixin-matrix'
    names, total = set(), 0
    for row in inventory:
        if (not isinstance(row, dict) or set(row) != {'path', 'source_path', 'bytes', 'sha256', 'classification'}
                or row['classification'] != 'invalid-producer-record'
                or type(row['bytes']) is not int or not 0 <= row['bytes'] <= MAX_MATRIX_DIAGNOSTIC_TOTAL_BYTES
                or not isinstance(row['sha256'], str) or not re.fullmatch('[0-9a-f]{64}', row['sha256'])
                or not isinstance(row['path'], str) or not isinstance(row['source_path'], str)):
            raise RecoveryRequired('Quarantined matrix diagnostic inventory is invalid.')
        name = Path(row['path']).name
        if (name in names or not re.fullmatch(r'diagnostics-[A-Za-z0-9_.-]+\.json', name)
                or row['path'] != (destination / name).relative_to(root).as_posix()
                or row['source_path'] != (source / name).relative_to(root).as_posix()):
            raise RecoveryRequired('Quarantined matrix diagnostic paths are invalid.')
        for directory in (state, state / 'recovery', destination.parent, destination,
                          state / 'work', source.parent.parent, source.parent, source):
            if is_link_or_junction(directory) or not directory.is_dir():
                raise RecoveryRequired('Quarantined matrix diagnostic source is unavailable.')
        copied, original = destination / name, source / name
        if any(is_link_or_junction(path) or not path.is_file() for path in (copied, original)):
            raise RecoveryRequired('Quarantined matrix diagnostics must remain regular files.')
        try:
            raw = read_matrix_diagnostic(copied, row['bytes'])
            original_raw = read_matrix_diagnostic(original, row['bytes'])
        except (OSError, ValueError) as error:
            raise RecoveryRequired('Quarantined matrix diagnostic bytes cannot be checked.') from error
        if (len(raw) != row['bytes'] or hashlib.sha256(raw).hexdigest() != row['sha256']
                or original_raw != raw):
            raise RecoveryRequired('Quarantined matrix diagnostic bytes differ from their retained sources.')
        total += len(raw)
        if total > MAX_MATRIX_DIAGNOSTIC_TOTAL_BYTES:
            raise RecoveryRequired('Quarantined matrix diagnostic inventory exceeds its byte limit.')
        try:
            validate_matrix_diagnostic(raw)
        except ValueError:
            pass
        else:
            raise RecoveryRequired('A valid diagnostic cannot be relabeled as malformed quarantine.')
        names.add(name)


def completed_promotion_successor(state, previous, recorded):
    """Accept only a witnessed prepared move whose exact certificate completed."""
    if (previous.get('raw_output_move_pending') !=
            {'operation': 'private-promotion', 'phase': 'prepared'}
            or previous.get('promotion_certificate') is None
            or previous.get('promotion_certificate') != recorded.get('promotion_certificate')
            or recorded.get('raw_output_move_pending') is not None
            or recorded.get('public_output_promotion') != 'completed'
            or 'public_output_must_remain_absent' in recorded):
        return False
    before, after = settled_attempt(previous), settled_attempt(recorded)
    for name in ('matrix_diagnostics_retention_pending', 'retained_matrix_diagnostics', 'quarantined_matrix_diagnostics',
                 'matrix_recovery_pending', 'raw_output_move_pending',
                 'public_output_must_remain_absent', 'public_output_promotion',
                 'finished_at_utc', 'reconciled_at_utc', 'recovery_directory', 'bookkeeping_warnings'):
        before.pop(name, None)
        after.pop(name, None)
    if before != after:
        return False
    root = state.parent
    try:
        verify = lambda binding: output_move_proof(root, state, recorded, 'private-promotion', binding)
        _, _, _, certificate = raw_output_move._load(
            root, recorded['id'], 'private-promotion', recorded['promotion_certificate'], verify)
        if raw_output_move.inspect_output_move(
                root, recorded['id'], 'private-promotion', recorded['promotion_certificate'], verify) != 'completed':
            return False
        require_promotion_payload(state, recorded, root / 'build', certificate)
        return True
    except (OSError, ValueError, RuntimeError):
        return False


def preparing_output_retry_successor(state, previous, recorded):
    """Accept exactly one unadmitted retry of the same original directory."""
    pending = previous.get('raw_output_move_pending')
    if (not isinstance(pending, dict) or set(pending) != {'operation', 'phase'}
            or pending.get('phase') != 'preparing'
            or pending.get('operation') not in raw_output_move.OPERATIONS
            or recorded.get('raw_output_move_pending') != pending):
        return False
    before_count = previous.get('raw_output_preparation_retries', 0)
    after_count = recorded.get('raw_output_preparation_retries')
    if (type(before_count) is not int or before_count < 0 or type(after_count) is not int
            or after_count != before_count + 1):
        return False
    before, after = settled_attempt(previous), settled_attempt(recorded)
    before.pop('raw_output_preparation_retries', None)
    after.pop('raw_output_preparation_retries', None)
    if before != after:
        return False
    try:
        optional_promotion = (previous.get('validate') is True
                              and pending['operation'] == 'private-promotion')
        if not resumable_output_preparation(state.parent, state, settled_attempt(recorded), pending['operation'],
                                            allow_existing_destination=optional_promotion):
            return False
        binding = output_move_binding(state.parent, state, recorded, pending['operation'])
        return output_move_proof(state.parent, state, recorded, pending['operation'], binding) is True
    except (OSError, ValueError, RuntimeError):
        return False


def starting_restoration_successor(state, previous, recorded):
    """Recognize verified retention before the first restoration certificate."""
    old_transition, new_transition = previous.get('raw_output_transition'), recorded.get('raw_output_transition')
    if (previous.get('validate') is not False or previous.get('raw_output_move_pending') is not None
            or recorded.get('raw_output_move_pending') != {'operation': 'previous-restoration', 'phase': 'preparing'}
            or (previous.get('previous_build_retained') is not None
                and previous.get('previous_build_retained') is not True)
            or recorded.get('previous_build_retained') is not True
            or not isinstance(old_transition, dict) or not isinstance(new_transition, dict)
            or old_transition.get('state') not in ('migration-pending', 'migrated')
            or new_transition.get('restoration_pending') is not True
            or 'restoration_certificate' in old_transition or 'restoration_certificate' in new_transition
            or 'active_step' in previous or 'active_step' in recorded):
        return False
    before, after = settled_attempt(previous), settled_attempt(recorded)
    before['raw_output_transition'], after['raw_output_transition'] = dict(old_transition), dict(new_transition)
    after['raw_output_transition'].pop('restoration_pending')
    for name in ('previous_build_retained', 'raw_output_move_pending', 'raw_output_preparation_identity'):
        before.pop(name, None)
        after.pop(name, None)
    if before != after:
        return False
    identity = recorded.get('raw_output_preparation_identity')
    witness = recorded.get('previous_output_identity')
    if (not isinstance(witness, dict) or identity !=
            {'operation': 'previous-restoration', 'directory_identity': witness.get('directory_identity')}):
        return False
    try:
        require_migration_origin(state.parent, state, recorded, state / 'recovery' / recorded['id'] / 'previous-build')
        if not absent_path(state.parent / 'build'):
            return False
        binding = output_move_binding(state.parent, state, recorded, 'previous-restoration')
        return output_move_proof(state.parent, state, recorded, 'previous-restoration', binding) is True
    except (OSError, ValueError, RuntimeError):
        return False


def completed_absent_output_successor(state, previous, recorded):
    """Verify a no-move transition without adopting any public output tree."""
    transition = previous.get('raw_output_transition')
    if (not isinstance(transition, dict) or transition.get('state') not in
            ('migration-preflight', 'migration-pending', 'migrated', 'complete')
            or previous.get('validate') is not False or 'active_step' in previous
            or previous.get('raw_output_move_pending') is not None
            or recorded.get('raw_output_move_pending') is not None
            or transition.get('restoration_pending') or transition.get('restoration_certificate')):
        return False
    try:
        live = state.parent / 'build'
        retained = state / 'recovery' / previous['id'] / 'previous-build'
        if is_link_or_junction(retained) or (not absent_path(retained) and not retained.is_dir()):
            return False
        expected = settled_attempt(previous)
        expected['raw_output_transition'] = dict(transition)
        advanced = expected['raw_output_transition']
        proof = (completed_step(state, {'id': previous['id'], 'active_step': transition['build_step']})
                 if 'build_step' in transition else None)
        if transition['state'] == 'complete':
            if (transition.get('migration_not_started') is not True
                    or transition.get('reconciled_no_worker') is not True
                    or previous.get('previous_build_retained') is not False
                    or previous.get('public_output_must_remain_absent') is True
                    or recorded.get('public_output_must_remain_absent') is not True
                    or not absent_path(live) or not absent_path(retained)
                    or proof is not None and proof.get('worker_pid') is not None):
                return False
            expected['public_output_must_remain_absent'] = True
        elif transition.get('private_output') is True:
            if (previous.get('previous_build_retained') is not False or previous.get('source_snapshot') !=
                    (state / 'work' / previous['id']).relative_to(state.parent).as_posix()):
                return False
            expected.pop('raw_output_ownership_pending', None)
        elif transition['state'] == 'migration-preflight':
            if ('build_step' in transition or previous.get('raw_output_ownership_pending') is True
                    or previous.get('previous_output_identity') is not None
                    or previous.get('migration_preparation_identity') is not None or not absent_path(retained)):
                return False
            expected['previous_build_retained'] = False
            if recorded.get('public_output_must_remain_absent') is True:
                if not absent_path(live):
                    return False
                expected['public_output_must_remain_absent'] = True
            advanced.update(reconciled_no_worker=True, migration_not_started=True)
        elif proof is not None and proof['worker_pid'] is not None:
            if not absent_path(live):
                return False
            expected['previous_build_retained'] = retained.is_dir()
            expected.pop('raw_output_ownership_pending', None)
            advanced['reconciled_stopped_worker_without_live_output'] = True
        else:
            if (not absent_path(live) or not absent_path(retained)
                    or previous.get('previous_build_retained') is True):
                return False
            expected['previous_build_retained'] = False
            expected['public_output_must_remain_absent'] = True
            expected.pop('raw_output_ownership_pending', None)
            advanced['reconciled_no_worker'] = True
        advanced['state'] = 'complete'
        actual = settled_attempt(recorded)
        for name in ('finished_at_utc', 'reconciled_at_utc', 'recovery_directory', 'bookkeeping_warnings'):
            expected.pop(name, None)
            actual.pop(name, None)
        return expected == actual
    except (OSError, ValueError, RuntimeError):
        return False


def prepared_output_successor(state, previous, recorded):
    """Verify a witnessed preparation advance without treating it as completion."""
    pending = previous.get('raw_output_move_pending')
    if (not isinstance(pending, dict) or set(pending) != {'operation', 'phase'}
            or pending.get('phase') != 'preparing'
            or pending.get('operation') not in ('private-promotion', 'previous-restoration')
            or recorded.get('raw_output_move_pending') !=
            {'operation': pending['operation'], 'phase': 'prepared'}):
        return False
    operation = pending['operation']
    previous_container = previous.get('raw_output_transition', {}) if operation == 'previous-restoration' else previous
    recorded_container = recorded.get('raw_output_transition', {}) if operation == 'previous-restoration' else recorded
    key = 'restoration_certificate' if operation == 'previous-restoration' else 'promotion_certificate'
    if (not isinstance(previous_container, dict) or not isinstance(recorded_container, dict)
            or key in previous_container or not isinstance(recorded_container.get(key), dict)):
        return False
    before, after = settled_attempt(previous), settled_attempt(recorded)
    if operation == 'previous-restoration':
        before['raw_output_transition'] = dict(previous_container)
        after['raw_output_transition'] = dict(recorded_container)
        after['raw_output_transition'].pop(key)
    else:
        after.pop(key)
    for name in ('matrix_diagnostics_retention_pending', 'retained_matrix_diagnostics', 'quarantined_matrix_diagnostics',
                 'matrix_recovery_pending', 'raw_output_move_pending', 'finished_at_utc',
                 'reconciled_at_utc', 'recovery_directory', 'bookkeeping_warnings'):
        before.pop(name, None)
        after.pop(name, None)
    if before != after:
        return False
    return verified_prepared_output_record(state, recorded)


def verified_prepared_output_record(state, recorded):
    """Verify prepared movement before publishing any recovered owner status."""
    pending = recorded.get('raw_output_move_pending')
    if (not isinstance(pending, dict) or set(pending) != {'operation', 'phase'}
            or pending.get('phase') != 'prepared'
            or pending.get('operation') not in ('private-promotion', 'previous-restoration')):
        return False
    operation = pending['operation']
    recorded_container = recorded.get('raw_output_transition', {}) if operation == 'previous-restoration' else recorded
    key = 'restoration_certificate' if operation == 'previous-restoration' else 'promotion_certificate'
    if not isinstance(recorded_container, dict) or not isinstance(recorded_container.get(key), dict):
        return False
    identity = recorded.get('raw_output_preparation_identity')
    if (not isinstance(identity, dict) or set(identity) != {'operation', 'directory_identity'}
            or identity['operation'] != operation):
        return False
    root = state.parent
    reference = recorded_container[key]
    try:
        verify = lambda binding: output_move_proof(root, state, recorded, operation, binding)
        _, source, destination, certificate = raw_output_move._load(
            root, recorded['id'], operation, reference, verify)
        if certificate['directory_identity'] != identity['directory_identity']:
            return False
        observed = raw_output_move.inspect_output_move(root, recorded['id'], operation, reference, verify)
        if observed not in ('prepared', 'completed'):
            return False
        location = source if observed == 'prepared' else destination
        if operation == 'private-promotion':
            require_promotion_payload(state, recorded, location, certificate)
        elif recorded.get('previous_output_identity') is not None:
            require_migration_origin(root, state, recorded, location)
        # The recorded pending phase is preserved. The caller must inspect or
        # resume the original certificate under its normal movement protocol.
        return True
    except (OSError, ValueError, RuntimeError):
        return False


def completed_restoration_successor(state, previous, recorded):
    """Verify a completed original no-worker restoration and its exact update."""
    before_transition, after_transition = previous.get('raw_output_transition'), recorded.get('raw_output_transition')
    if (previous.get('raw_output_move_pending') !=
            {'operation': 'previous-restoration', 'phase': 'prepared'}
            or recorded.get('raw_output_move_pending') is not None
            or previous.get('validate') is not False or recorded.get('validate') is not False
            or previous.get('previous_build_retained') is not True
            or previous.get('previous_build_restored') is True
            or recorded.get('previous_build_retained') is not False
            or recorded.get('previous_build_restored') is not True
            or not isinstance(before_transition, dict) or not isinstance(after_transition, dict)
            or before_transition.get('restoration_pending') is not True
            or 'restoration_pending' in after_transition or after_transition.get('state') != 'complete'
            or ('reconciled_no_worker' in after_transition and after_transition['reconciled_no_worker'] is not True)
            or before_transition.get('restoration_certificate') is None
            or before_transition.get('restoration_certificate') != after_transition.get('restoration_certificate')):
        return False
    before, after = settled_attempt(previous), settled_attempt(recorded)
    before['raw_output_transition'], after['raw_output_transition'] = dict(before_transition), dict(after_transition)
    for name in ('state', 'restoration_pending', 'reconciled_no_worker'):
        before['raw_output_transition'].pop(name, None)
        after['raw_output_transition'].pop(name, None)
    for name in ('matrix_diagnostics_retention_pending', 'retained_matrix_diagnostics', 'quarantined_matrix_diagnostics',
                 'matrix_recovery_pending', 'raw_output_move_pending', 'previous_build_retained',
                 'previous_build_restored', 'finished_at_utc', 'reconciled_at_utc',
                 'recovery_directory', 'bookkeeping_warnings'):
        before.pop(name, None)
        after.pop(name, None)
    if before != after:
        return False
    root = state.parent
    try:
        verify = lambda binding: output_move_proof(root, state, recorded, 'previous-restoration', binding)
        if raw_output_move.inspect_output_move(
                root, recorded['id'], 'previous-restoration', after_transition['restoration_certificate'],
                verify) != 'completed':
            return False
        if recorded.get('previous_output_identity') is not None:
            require_migration_origin(root, state, recorded, root / 'build')
        return True
    except (OSError, ValueError, RuntimeError):
        return False


def skipped_promotion_successor(state, previous, recorded):
    """Recognize an exact live retirement before any mover was admitted."""
    policy = previous.get('raw_output_optional_promotion')
    if (previous.get('raw_output_move_pending') !=
            {'operation': 'private-promotion', 'phase': 'preparing'}
            or previous.get('promotion_certificate') is not None
            or recorded.get('promotion_certificate') is not None
            or recorded.get('raw_output_move_pending') is not None
            or recorded.get('public_output_promotion') != 'skipped-before-native-entry'
            or previous.get('validate') is not True
            or not isinstance(policy, dict) or set(policy) != {'schema', 'inherited_absence'}
            or type(policy.get('schema')) is not int or policy['schema'] != 1
            or type(policy.get('inherited_absence')) is not bool
            or recorded.get('raw_output_optional_promotion') != policy
            or previous.get('public_output_must_remain_absent') is not True):
        return False
    if policy['inherited_absence']:
        if recorded.get('public_output_must_remain_absent') is not True:
            return False
    elif 'public_output_must_remain_absent' in recorded:
        return False
    before, after = settled_attempt(previous), settled_attempt(recorded)
    for name in ('matrix_diagnostics_retention_pending', 'retained_matrix_diagnostics', 'quarantined_matrix_diagnostics',
                 'matrix_recovery_pending', 'raw_output_move_pending',
                 'public_output_must_remain_absent', 'public_output_promotion',
                 'finished_at_utc', 'reconciled_at_utc', 'recovery_directory', 'bookkeeping_warnings'):
        before.pop(name, None)
        after.pop(name, None)
    return before == after and committed_bundle(state, recorded['id']) is not None


def diagnostic_step_reference(attempt):
    """Validate the explicit matrix admission without searching other receipts."""
    reference = attempt.get('diagnostic_admitted_step')
    if 'diagnostic_admitted_step' not in attempt:
        if 'diagnostic_terminal_step' in attempt:
            raise RecoveryRequired('Terminal matrix diagnostics have no exact admitted step.')
        return None
    identity = attempt.get('id')
    if (attempt.get('validate') is not True or attempt.get('preview') is True
            or not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity)
            or not isinstance(reference, dict) or set(reference) != {'schema', 'kind', 'completion_relative'}
            or type(reference.get('schema')) is not int or reference['schema'] != 1
            or reference.get('kind') != 'matrix-validation'
            or not isinstance(reference.get('completion_relative'), str)
            or not re.fullmatch('recovery/' + identity + r'/step-[0-9a-f]{32}\.json',
                                reference['completion_relative'])):
        raise RecoveryRequired('Matrix diagnostics have an invalid admitted step.')
    if ('active_step' in attempt and attempt['active_step'] !=
            {'completion_relative': reference['completion_relative']}):
        raise RecoveryRequired('Matrix diagnostics do not identify the current admitted step.')
    if ('diagnostic_terminal_step' in attempt and
            (attempt['diagnostic_terminal_step'] != reference or attempt.get('status') != 'failed'
             or 'active_step' in attempt)):
        raise RecoveryRequired('Terminal matrix diagnostics do not identify their exact failed owner.')
    return reference


def record_terminal_matrix_step(state, attempt, *, cleanup_proof=None):
    """Keep positive cleanup for the final matrix worker, never mere absence."""
    reference = diagnostic_step_reference(attempt)
    if reference is None or attempt.get('status') != 'failed' or 'active_step' in attempt:
        return
    proof = cleanup_proof if cleanup_proof is not None else completed_step(
        state, {'id': attempt['id'], 'active_step': {'completion_relative': reference['completion_relative']}})
    if proof.get('worker_pid') is not None and type(proof.get('worker_returncode')) is int:
        attempt['diagnostic_terminal_step'] = dict(reference)
    elif 'diagnostic_terminal_step' in attempt:
        raise RecoveryRequired('Terminal matrix diagnostics have no positive worker cleanup receipt.')


def failed_diagnostic_admission_successor(state, previous, recorded):
    """Prove an unentered matrix admission or retirement by an unentered step."""
    failure = recorded.get('failed_step_admission')
    if 'failed_step_admission' not in recorded and previous.get('diagnostic_admitted_step') is None:
        # Older records retained the new matrix reference itself. Its exact
        # no-worker receipt and public predecessor are sufficient for this
        # one admission. A retired reference has no such implicit successor
        # receipt and still requires the explicit failed-admission binding.
        admitted = recorded.get('diagnostic_admitted_step')
        if isinstance(admitted, dict):
            failure = {'schema': 1, 'completion_relative': admitted.get('completion_relative'),
                       'matrix': True, 'previous_diagnostic_admitted_step': None}
    if (not isinstance(failure, dict) or set(failure) !=
            {'schema', 'completion_relative', 'matrix', 'previous_diagnostic_admitted_step'}
            or type(failure.get('schema')) is not int or failure['schema'] != 1
            or type(failure.get('matrix')) is not bool
            or previous.get('status') != 'running' or recorded.get('status') != 'failed'
            or 'active_step' in recorded or 'diagnostic_terminal_step' in recorded
            or failure['previous_diagnostic_admitted_step'] != previous.get('diagnostic_admitted_step')):
        return False
    prior = previous.get('diagnostic_admitted_step')
    expected = ({'schema': 1, 'kind': 'matrix-validation',
                 'completion_relative': failure['completion_relative']} if failure['matrix'] else None)
    if (recorded.get('diagnostic_admitted_step') != expected
            or (failure['matrix'] and prior is not None)
            or (not failure['matrix'] and prior is None)):
        return False
    try:
        if 'active_step' in previous:
            # Any earlier completed step may still own the public slot after
            # completion bookkeeping contention. A retired matrix must still
            # identify that exact step; an earlier nonmatrix step has no matrix
            # reference. Both need their own positive successful receipt.
            if prior is not None and previous['active_step'] != {'completion_relative': prior['completion_relative']}:
                return False
            earlier = completed_step(state, previous)
            if earlier.get('worker_pid') is None or earlier.get('worker_returncode') != 0:
                return False
        proof = completed_step(state, {'id': recorded['id'],
            'active_step': {'completion_relative': failure['completion_relative']}})
        return proof.get('worker_pid') is None and proof.get('worker_returncode') is None
    except (OSError, ValueError, RuntimeError, KeyError, TypeError):
        return False


def completed_diagnostic_record(state, previous, recorded):
    """Accept only an exact owner record or a witnessed two-record update."""
    if recorded is None:
        raise RecoveryRequired('Pending matrix diagnostics have no matching completed owner record.')
    if (isinstance(recorded.get('raw_output_move_pending'), dict)
            and recorded['raw_output_move_pending'].get('phase') == 'prepared'
            and not verified_prepared_output_record(state, recorded)):
        raise RecoveryRequired('Prepared output recovery has no verified original certificate.')
    if any(recorded.get(name) != previous.get(name) for name in
           ('id', 'validate', 'build_mode', 'private_candidate_retained',
            'started_at_utc', 'source_snapshot', 'source_manifest_sha256',
            'gradle_arguments', 'last_committed_bundle')):
        raise RecoveryRequired('Pending matrix diagnostics have no matching completed owner record.')
    diagnostic_step_reference(previous)
    diagnostic_step_reference(recorded)
    witnessed_transition = (
        recorded.get('journal_update_pending') is True and
        recorded.get('journal_predecessor_sha256') == attempt_record_digest(previous))
    if (recorded.get('diagnostic_admitted_step') != previous.get('diagnostic_admitted_step')
            and not (witnessed_transition and failed_diagnostic_admission_successor(state, previous, recorded))):
        raise RecoveryRequired('Pending matrix diagnostics have no matching completed owner record.')
    if (previous.get('quarantined_matrix_diagnostics') is not None
            and recorded.get('quarantined_matrix_diagnostics') != previous['quarantined_matrix_diagnostics']):
        raise RecoveryRequired('Quarantined matrix diagnostic evidence cannot be discarded by reconciliation.')
    public_base, recovery_base = settled_attempt(previous), settled_attempt(recorded)
    for name in ('matrix_diagnostics_retention_pending', 'retained_matrix_diagnostics',
                 'quarantined_matrix_diagnostics'):
        public_base.pop(name, None)
        recovery_base.pop(name, None)
    same_completed_owner = public_base == recovery_base
    for name in ('finished_at_utc', 'reconciled_at_utc', 'recovery_directory', 'bookkeeping_warnings'):
        public_base.pop(name, None)
        recovery_base.pop(name, None)
    same_terminal_update = public_base == recovery_base
    if (previous.get('status') in ('failed', 'validated', 'candidate-built', 'interrupted')
            and 'active_step' not in previous and not same_completed_owner
            and not (witnessed_transition and (same_terminal_update or
                     preparing_output_retry_successor(state, previous, recorded) or
                     starting_restoration_successor(state, previous, recorded) or
                     completed_absent_output_successor(state, previous, recorded) or
                     prepared_output_successor(state, previous, recorded) or
                     completed_restoration_successor(state, previous, recorded) or
                     completed_promotion_successor(state, previous, recorded) or
                     skipped_promotion_successor(state, previous, recorded)))):
        witnessed_transition = False
    exact_transition = (
        recorded == previous or
        (recorded.get('journal_update_pending') is True and
         settled_attempt(recorded) == previous) or witnessed_transition)
    if (not exact_transition and previous.get('matrix_diagnostics_retention_pending') is True
            and 'journal_predecessor_sha256' not in previous
            and 'journal_predecessor_sha256' not in recorded):
        # Older helpers could commit the verified inventory to recovery before
        # clearing the public pending flag. Accept precisely that transition.
        exact_transition = (recorded.get('matrix_diagnostics_retention_pending') is not True
                            and isinstance(recorded.get('retained_matrix_diagnostics'), list)
                            and same_completed_owner)
    if (not exact_transition or recorded.get('source_snapshot') != previous.get('source_snapshot')
            or recorded.get('source_manifest_sha256') != previous.get('source_manifest_sha256')):
        raise RecoveryRequired('Pending matrix diagnostics have no matching completed owner record.')
    result = settled_attempt(recorded)
    cleanup_proof = None
    if 'active_step' in result:
        if (result.get('status') != 'cleanup-unresolved'
                or result['active_step'] != previous.get('active_step')):
            raise RecoveryRequired('Pending matrix diagnostics have no matching completed owner record.')
        cleanup_proof = completed_step(state, result)
        result.pop('active_step')
        result.pop('cleanup_pending', None)
        result['status'] = 'failed'
    if result.get('status') not in ('failed', 'validated', 'candidate-built', 'interrupted'):
        raise RecoveryRequired('Pending matrix diagnostics have no matching completed owner record.')
    if result['status'] == 'validated':
        committed = committed_bundle(state, result['id'])
        if (committed is None or result.get('validated_bundle') !=
                committed[0].relative_to(state.parent).as_posix()):
            raise RecoveryRequired('Pending matrix diagnostics have no verified committed bundle.')
    if result['status'] == 'candidate-built':
        transition = result.get('raw_output_transition', {})
        proof = completed_step(state, {'id': result['id'], 'active_step': transition.get('build_step')})
        if proof.get('worker_pid') is None or proof.get('worker_returncode') != 0:
            raise RecoveryRequired('Pending matrix diagnostics have no successful worker receipt.')
        if private_candidate_mode(result):
            verify_private_candidate_output(state, result)
    if result.get('diagnostic_admitted_step') is not None:
        record_terminal_matrix_step(state, result, cleanup_proof=cleanup_proof)
    if 'quarantined_matrix_diagnostics' in result:
        verify_quarantined_matrix_diagnostics(state.parent, state, result)
    return result


def retained_diagnostic_bytes(root, state, attempt):
    """Verify every retained inventory path and digest before exposing bytes."""
    if 'quarantined_matrix_diagnostics' in attempt:
        verify_quarantined_matrix_diagnostics(root, state, attempt)
    inventory = attempt.get('retained_matrix_diagnostics', [])
    if not isinstance(inventory, list) or len(inventory) > MAX_MATRIX_DIAGNOSTICS:
        raise RecoveryRequired('Retained matrix diagnostic inventory is invalid.')
    directory = state / 'recovery' / attempt['id'] / 'mixin-matrix'
    result, names, total = [], set(), 0
    for row in inventory:
        if not isinstance(row, dict) or set(row) != {'path', 'sha256'}:
            raise RecoveryRequired('Retained matrix diagnostic inventory is invalid.')
        relative, digest = row['path'], row['sha256']
        if (not isinstance(relative, str) or not isinstance(digest, str)
                or not re.fullmatch('[0-9a-f]{64}', digest)):
            raise RecoveryRequired('Retained matrix diagnostic inventory is invalid.')
        path = root / relative
        if (path.parent != directory or path.name in names
                or not re.fullmatch(r'diagnostics-[A-Za-z0-9_.-]+\.json', path.name)):
            raise RecoveryRequired('Retained matrix diagnostic path is invalid.')
        for parent in (state, state / 'recovery', directory.parent, directory):
            if is_link_or_junction(parent) or not parent.is_dir():
                raise RecoveryRequired('Retained matrix diagnostic directory is invalid.')
        if is_link_or_junction(path) or not path.is_file():
            raise RecoveryRequired('Retained matrix diagnostic must remain a regular file.')
        raw = read_matrix_diagnostic(path, MAX_MATRIX_DIAGNOSTIC_BYTES)
        total += len(raw)
        if total > MAX_MATRIX_DIAGNOSTIC_TOTAL_BYTES:
            raise RecoveryRequired('Retained matrix diagnostic inventory exceeds its byte limit.')
        if hashlib.sha256(raw).hexdigest() != digest:
            raise RecoveryRequired('Retained matrix diagnostic digest does not match.')
        validate_matrix_diagnostic(raw)
        names.add(path.name)
        result.append((path.name, raw))
    return result


def export_matrix_diagnostics(root, entries):
    """Expose only a complete checked export outside the project checkout."""
    requested = os.environ.get('MATRIX_DIAGNOSTICS_EXPORT_PARENT')
    if not requested or not entries:
        return
    parent = Path(requested)
    if (not parent.is_absolute() or '..' in parent.parts or
            any(character in requested for character in '\r\n[]*?') or
            any('\\' in component for component in parent.parts[1:])):
        raise ValueError('matrix diagnostic export parent must be an absolute single-line path')
    parent = parent.resolve(strict=True)
    if (not parent.is_dir() or parent == root or root in parent.parents or
            any(character in str(parent) for character in '\r\n[]*?') or
            any('\\' in component for component in parent.parts[1:])):
        raise ValueError('matrix diagnostic export parent must be outside the project checkout')
    output_file = os.environ.get('GITHUB_OUTPUT')
    if not output_file:
        raise ValueError('matrix diagnostic export requires the step output path')
    container = Path(tempfile.mkdtemp(prefix='matrix-diagnostics-', dir=parent))
    staging = container / 'staging'
    staging.mkdir()
    seen = set()
    for name, raw in entries:
        if name in seen or not re.fullmatch(r'diagnostics-[A-Za-z0-9_.-]+\.json', name):
            raise ValueError('matrix diagnostic export filename is invalid')
        validate_matrix_diagnostic(raw)
        publish_diagnostic_copy(staging, name, raw)
        seen.add(name)
    destination = container / 'files'
    restore_build_without_replacement(staging, destination)
    def check_membership():
        if is_link_or_junction(destination) or not destination.is_dir():
            raise OSError('matrix diagnostic export directory changed')
        paths = list(destination.iterdir())
        if (len(paths) != len(seen) or {path.name for path in paths} != seen
                or any(is_link_or_junction(path) or not path.is_file() for path in paths)):
            raise OSError('matrix diagnostic export membership changed')
    check_membership()
    for name, raw in entries:
        path = destination / name
        if is_link_or_junction(path) or not path.is_file() or path.read_bytes() != raw:
            raise OSError('matrix diagnostic export could not be verified')
    check_membership()
    # These are checked diagnostic bytes, not a claim of immutable filesystem
    # contents after this command returns. Consumers must validate downloads.
    with Path(output_file).open('a', encoding='utf-8', newline='\n') as output:
        delimiter = 'TPRM_CHECKED_MATRIX_DIAGNOSTIC_FILES'
        paths = [str(destination / name) for name, _ in entries]
        if not paths or delimiter in paths:
            raise ValueError('matrix diagnostic export selection is empty or ambiguous')
        output.write('matrix_diagnostics<<' + delimiter + '\n' + '\n'.join(paths) + '\n' + delimiter + '\n')


def retry_pending_matrix_diagnostics(root):
    """Retry exact-owner retention and export only checked diagnostic bytes."""
    root = Path(root).resolve()
    state = root / STATE_NAME
    if absent_path(state):
        return 0
    with checkout_lock(state):
        return retry_locked_matrix_diagnostics(root, state)


def has_matrix_diagnostic_evidence(record):
    """A declared quarantine remains evidence even without exportable entries."""
    return bool(record) and (record.get('matrix_diagnostics_retention_pending') is True
                             or ('retained_matrix_diagnostics' in record
                                 and record['retained_matrix_diagnostics'] != [])
                             or 'quarantined_matrix_diagnostics' in record)


def retry_locked_matrix_diagnostics(root, state, *, retention_only=False):
    """Finish the current owner's diagnostics before its journal is superseded."""
    previous = check_previous_processes(state, 'latest-attempt.json')
    if previous is None:
        return 0
    recorded = recorded_recovery_attempt(state, previous)
    if not any(has_matrix_diagnostic_evidence(record) for record in (previous, recorded)):
        return 0
    completed = completed_diagnostic_record(state, previous, recorded)
    identity = completed['id']
    workspace = state / 'work' / identity
    if completed.get('source_snapshot') != workspace.relative_to(root).as_posix():
        raise RecoveryRequired('Pending matrix diagnostics have no verified private workspace.')
    recovery = state / 'recovery' / identity
    if (completed.get('status') == 'failed' and 'active_step' not in completed
            and any(record.get('status') == 'cleanup-unresolved' and 'active_step' in record
                    for record in (previous, recorded) if record is not None)):
        # Exact late cleanup is independent of copying diagnostics. Persist its
        # terminal owner, retaining the pending copy flag, before a storage
        # failure can interrupt retention. The read-only exporter can then use
        # the exact terminal matrix receipt without performing reconciliation.
        persist_attempt_records(state, recovery, completed)
        previous, recorded = dict(completed), dict(completed)
    if completed.get('matrix_diagnostics_retention_pending') is True:
        if (is_link_or_junction(state / 'work') or is_link_or_junction(workspace)
                or not workspace.is_dir()):
            raise RecoveryRequired('Pending matrix diagnostics have no verified private workspace.')
        try:
            retain_matrix_diagnostics(workspace, recovery, root, completed)
        except (OSError, ValueError):
            # Storage failure in the repository does not prevent a checked
            # external diagnostic export. Preserve the original failure and
            # pending record whether or not that independent export works.
            if not retention_only:
                try:
                    export_matrix_diagnostics(root, matrix_diagnostic_sources(workspace, exclude_invalid=True))
                except (OSError, ValueError, RuntimeError):
                    status_message('Independent matrix diagnostic export also failed.', file=sys.stderr)
            raise
        completed.pop('matrix_diagnostics_retention_pending')
    entries = retained_diagnostic_bytes(root, state, completed)
    # A verified export remains available when a public-journal reader delays
    # the separate recovery bookkeeping. That delay must still be reported.
    export_failure = None
    if not retention_only:
        try:
            export_matrix_diagnostics(root, entries)
        except BaseException as error:
            export_failure = error
    try:
        if completed != previous or completed != recorded:
            persist_attempt_records(state, recovery, completed)
    except BaseException as journal_error:
        if export_failure is not None:
            raise export_failure from journal_error
        raise
    if export_failure is not None:
        raise export_failure
    # Retrying diagnostics never deletes the original workspace or treats the
    # copied files as validation inputs. Normal owner retention remains separate.
    return 0


def record_failed_attempt(state, attempt, error, *, cleanup_observation=None):
    avoid_failed_status_pipes(error)
    attempt['status'] = 'failed'
    attempt['error'] = type(error).__name__ + ': local build did not complete'
    if retained_output_delivery_failure(error) is not None:
        attempt.setdefault('bookkeeping_warnings', []).append(
            'Local build output delivery failed; console diagnostics may be incomplete.')
    attempt.pop('diagnostic_terminal_step', None)
    cleanup_proof = None
    if 'active_step' in attempt:
        try:
            if cleanup_observation is not None and attempt['active_step'] == cleanup_observation[0]:
                # The same observation drives active-step removal and output
                # withdrawal. A transient first-read failure cannot become a
                # contradictory accepted empty-worker proof on a second read.
                if cleanup_observation[1] is None:
                    raise RecoveryRequired('Local build process cleanup is not proven.')
                cleanup_proof = cleanup_observation[1]
            else:
                cleanup_proof = completed_step(state, attempt)
        except RecoveryRequired:
            attempt['status'] = 'cleanup-unresolved'
            attempt['cleanup_pending'] = 'Process cleanup is unproven; workspace and output retained.'
        else:
            attempt.pop('active_step')
    try:
        record_terminal_matrix_step(state, attempt, cleanup_proof=cleanup_proof)
    except RecoveryRequired:
        # The original worker failure remains primary. An unavailable or
        # incomplete diagnostic receipt simply grants no fallback export.
        attempt.pop('diagnostic_terminal_step', None)


def execute_preview(root, state, arguments, environment, check_cancellation, tasks=('clean', 'build'), *,
                    admission_guard=nullcontext):
    """Keep a separate owner journal without replacing the last real attempt."""
    attempt = {'schema': 2, 'id': uuid.uuid4().hex, 'started_at_utc': utc_now(),
               'status': 'running', 'preview': True, 'gradle_arguments': receipt_arguments(arguments)}
    recovery = initialize_recovery(state, attempt)
    journal = 'latest-preview.json'
    atomic_json(state / journal, attempt)
    try:
        preflight_cleanup_receipts(recovery)
        for command in ([sys.executable, str(root / 'scripts/verify_gradle_wrapper.py')],
                        gradle_command(root, ['--console=plain', *tasks, *arguments,
                                              '--no-daemon'], environment)):
            run_attempt_step(command, root, environment, state, recovery, attempt, check_cancellation, journal,
                             admission_guard=admission_guard)
        attempt['status'] = 'preview-completed'
        status_message('Preview command completed; no new validated bundle was published.')
        return 0
    except BaseException as error:
        record_failed_attempt(state, attempt, error)
        raise
    finally:
        attempt['finished_at_utc'] = utc_now()
        primary = sys.exc_info()[1]
        failures = []
        # Attempt both records, while keeping any worker failure primary.
        # An unproved active step is left in every successfully written copy.
        for label, path in (('public journal', state / journal),
                            ('recovery metadata', recovery / 'attempt.json')):
            try:
                atomic_json(path, attempt)
            except BaseException as error:
                failures.append(error)
                try:
                    status_message('Preview ' + label + ' write failed: ' + type(error).__name__, file=sys.stderr)
                except BaseException:
                    pass
        if not failures and not attempt.get('active_step'):
            try:
                prune_preview_history(state, attempt['id'])
            except (OSError, ValueError, RuntimeError):
                warn(attempt, 'Preview history cleanup needs attention before the next preview.')
        if failures and primary is None:
            raise failures[0]


def preview_history_inventory(state, *, archived=()):
    """Classify each preview owner once for both admission and pruning."""
    directories = []
    protected = set()
    category = state / 'preview-recovery'
    if absent_path(category):
        return directories, protected
    if is_link_or_junction(category) or not category.is_dir():
        raise RecoveryRequired('Preview history requires a real recovery directory.')
    for directory in category.iterdir():
        if not re.fullmatch('[0-9a-f]{32}', directory.name):
            continue
        if directory.name in archived:
            # The archive and every original receipt remain one protected
            # history unit, even if auxiliary metadata becomes writable later.
            protected.add(directory.name)
            continue
        metadata = directory / 'attempt.json'
        try:
            if (is_link_or_junction(directory) or not directory.is_dir() or
                    is_link_or_junction(metadata) or not metadata.is_file()):
                raise RecoveryRequired('Unrecognized preview recovery data requires reconciliation.')
            attempt = json.loads(metadata.read_text(encoding='utf-8'))
            if (not isinstance(attempt, dict) or attempt.get('id') != directory.name or
                    attempt.get('preview') is not True):
                raise RecoveryRequired('Unrecognized preview recovery data requires reconciliation.')
            completed_step(state, attempt)
            directories.append((metadata.stat().st_mtime, directory))
        except (OSError, ValueError, RuntimeError):
            # Preserve this record without letting it disable pruning of every
            # independently verified record. Never infer cleanup from malformed
            # or redirected metadata, and never descend into that directory.
            protected.add(directory.name)
    return directories, protected


def prune_preview_history(state, current):
    """Preview bookkeeping has its own bound and never prunes build recovery."""
    archived = retained_stop_history(state)
    directories, protected = preview_history_inventory(state, archived=archived)
    retained = 1 + len(protected)
    for _, directory in sorted(directories, reverse=True):
        if directory.name == current:
            continue
        if retained < MAX_RECOVERY_ATTEMPTS:
            retained += 1
        else:
            retire_history(state, directory)
    if protected:
        raise RecoveryRequired('Unconfirmed preview history was retained; verified history was pruned.')


def retire_history(state, directory):
    """Detach verified history before an interrupted recursive deletion can corrupt it."""
    retired = state / ('pruned-' + uuid.uuid4().hex + '.tmp')
    os.replace(directory, retired)
    remove_tree(retired)


def retained_private_output_namespace(attempt):
    """A completed move does not authorize deleting its former namespace."""
    preparation = attempt.get('raw_output_preparation_identity')
    return (attempt.get('private_candidate_retained') is True
            or attempt.get('promotion_certificate') is not None
            or attempt.get('migration_preparation_identity') is not None
            or attempt.get('previous_output_identity') is not None
            or attempt.get('rejected_build_retained') is True
            or bool(attempt.get('withdrawal_error'))
            or attempt.get('public_output_promotion') in ('completed', 'skipped-before-native-entry')
            or (isinstance(preparation, dict) and preparation.get('operation') == 'private-promotion'))


def checked_history_bytes(directory):
    """Count observed regular bytes without hiding failed directory scans."""
    pending, total = [directory], 0
    while pending:
        current = pending.pop()
        observed = current.lstat()
        if (not stat.S_ISDIR(observed.st_mode) or stat.S_ISLNK(observed.st_mode)
                or getattr(observed, 'st_file_attributes', 0) & 0x400):
            raise RecoveryRequired('History accounting requires a real directory tree.')
        with os.scandir(current) as entries:
            for entry in entries:
                observed = entry.stat(follow_symlinks=False)
                if (stat.S_ISLNK(observed.st_mode)
                        or getattr(observed, 'st_file_attributes', 0) & 0x400):
                    raise RecoveryRequired('Linked history payload requires independent accounting.')
                if stat.S_ISDIR(observed.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(observed.st_mode):
                    total += observed.st_size
                else:
                    raise RecoveryRequired('Non-regular history payload requires independent accounting.')
    return total


def managed_history(state, current=None, last_committed=None):
    pinned = {current}
    exact_owners = {current, last_committed}
    journal = state / 'latest-attempt.json'
    if not absent_path(journal):
        if is_link_or_junction(journal) or not journal.is_file():
            raise RecoveryRequired('The current owner journal cannot authorize history retirement.')
        try:
            latest = json.loads(journal.read_text(encoding='utf-8'))
            if (not isinstance(latest, dict) or not isinstance(latest.get('id'), str)
                    or not re.fullmatch('[0-9a-f]{32}', latest['id'])):
                raise ValueError('invalid current owner identity')
        except (OSError, ValueError) as error:
            raise RecoveryRequired('The current owner journal cannot authorize history retirement.') from error
        exact_owners.add(latest['id'])
    if last_committed is not None:
        if committed_bundle(state, last_committed) is None:
            raise RecoveryRequired('The retained last-success bundle reference cannot be verified.')
        pinned.add(last_committed)
    pointer = state / 'last-validated.json'
    if is_link_or_junction(pointer):
        raise ValueError('last-success pointer must not be a symlink')
    if last_committed is None and pointer.exists():
        try:
            if not pointer.is_file():
                raise ValueError('last-success pointer must be a regular file')
            recorded = json.loads(pointer.read_text())
            identity = recorded.get('attempt_id') if isinstance(recorded, dict) else None
            if not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity):
                raise ValueError('invalid last-success pointer identity')
            pinned.add(identity)
            exact_owners.add(identity)
        except (OSError, ValueError):
            raise RecoveryRequired('The last-success pointer needs independent reconciliation.')
    def directories(category):
        found = {}
        for directory in state_directory(state, category).iterdir():
            if re.fullmatch('[0-9a-f]{32}', directory.name):
                if is_link_or_junction(directory) or not directory.is_dir():
                    raise ValueError('managed history directory must be real')
                found[directory.name] = directory
        return found

    def record(identity, paths, metadata):
        if is_link_or_junction(metadata) or not metadata.is_file():
            raise RecoveryRequired('Unrecognized local build recovery data requires reconciliation.')
        size = sum(checked_history_bytes(directory) for directory in paths)
        inner_pending = any(directory.parent == state / 'work' and
                            private_matrix_recovery_pending(directory) for directory in paths)
        move_pending = diagnostics_pending = namespace_retained = opaque_history = False
        if metadata.name == 'attempt.json':
            try:
                value = json.loads(metadata.read_text(encoding='utf-8'))
                if (not isinstance(value, dict) or value.get('id') != identity
                        or value.get('schema', 2) != 2 or value.get('preview') is True):
                    raise ValueError('historical owner record identity differs')
                private_candidate_mode(value)
                status = value.get('status')
                if (status not in ('running', 'failed', 'validated', 'candidate-built', 'interrupted', 'cleanup-unresolved')
                        or (status == 'cleanup-unresolved' and 'active_step' not in value)
                        or (status == 'running' and 'active_step' not in value and identity not in exact_owners)):
                    raise ValueError('historical owner record has no recognized retirement state')
                if 'active_step' in value:
                    completed_step(state, value)
                    opaque_history = True
                if 'quarantined_matrix_diagnostics' in value:
                    verify_quarantined_matrix_diagnostics(state.parent, state, value)
            except (OSError, ValueError, RecursionError, RecoveryRequired) as error:
                if identity in exact_owners:
                    raise RecoveryRequired('The exact owner recovery record cannot be verified.') from error
                # An opaque old regular record grants no cleanup authority.
                # Account for its bytes and protect the whole unit without
                # rewriting it or adopting it as the current owner.
                value = None
                opaque_history = True
            if value is not None:
                move_pending = bool(value.get('raw_output_move_pending'))
                diagnostics_pending = (value.get('matrix_diagnostics_retention_pending') is True
                                       or bool(value.get('quarantined_matrix_diagnostics')))
                namespace_retained = retained_private_output_namespace(value)
            if move_pending or diagnostics_pending or namespace_retained or opaque_history:
                # A certificate can still depend on its original receipt and
                # anchor after completion. Neither successful movement nor a
                # newer owner proves that the old namespace stayed empty.
                pinned.add(identity)
        return (paths, size, metadata.stat().st_mtime,
                identity in pinned or inner_pending or move_pending or diagnostics_pending
                or namespace_retained or opaque_history)

    def discard(paths):
        # A workspace and its recovery metadata form one retention unit. Remove
        # the workspace first so interrupted pruning cannot leave it unowned.
        for directory in paths:
            retire_history(state, directory)

    work, recovery, validated = (directories(name) for name in ('work', 'recovery', 'validated'))
    attempts = [record(identity, [mapping[identity] for mapping in (work, recovery) if identity in mapping],
                       state / 'recovery' / identity / 'attempt.json')
                for identity in work.keys() | recovery.keys()]
    bundles = [record(identity, [directory], directory / 'receipt.json')
               for identity, directory in validated.items()]
    records = []
    for entries, limit in ((attempts, MAX_RECOVERY_ATTEMPTS), (bundles, MAX_VALIDATED_BUNDLES)):
        protected = sum(item[3] for item in entries)
        available = max(0, limit - protected)
        for item in sorted(entries, key=lambda entry: entry[2], reverse=True):
            if item[3] or available:
                records.append(item)
                if not item[3]:
                    available -= 1
            else:
                discard(item[0])
    total = sum(record[1] for record in records)
    for paths, size, modified, protected in sorted(records, key=lambda record: record[2]):
        if total <= MAX_HISTORY_BYTES:
            break
        if not protected:
            discard(paths)
            total -= size
    if total > MAX_HISTORY_BYTES:
        raise RuntimeError('protected local build history exceeds its disk budget; preserve the complete state '
                           'and use a fresh checkout without removing its active references')


def private_build_mode(candidate, validate, preview):
    """Build-only calls always enter the non-publishing candidate contract."""
    return candidate or (not validate and preview is None)


def execute(root, arguments, validate=False, check_cancellation=lambda: None, *, candidate=False):
    root = Path(root).resolve()
    if not sys.platform.startswith('linux'):
        # Unsupported Windows architectures still refuse before any journal or
        # output change. Linux's process-creating probe needs a persisted intent.
        require_supported_host()
    arguments = list(arguments)
    if any(argument in ('--candidate', '--validate', '--retain-matrix-diagnostics') for argument in arguments):
        raise ValueError('local build mode must be an exclusive leading option')
    preview = preview_arguments(arguments)
    if type(candidate) is not bool or candidate and (validate or preview is not None):
        raise ValueError('private candidate mode cannot be combined with validation or preview')
    # Ordinary build-only invocations use the existing non-publishing owner
    # contract; a public path check cannot reserve build/ until Gradle starts.
    candidate = private_build_mode(candidate, validate, preview)
    validate_arguments(arguments, (validate or candidate) and preview is None)
    state = root / STATE_NAME
    environment = tool_environment(root, child_environment())
    if independent_daemon_stop(arguments):
        # A narrow stop can run while an ordinary invocation holds the build
        # lock. It owns a separate lock, probe intent and cleanup journal.
        # An unresolved initial probe still cannot be bypassed by this route.
        state = state_directory(root, STATE_NAME)
        control = state_directory(state, 'daemon-control')
        with checkout_lock(control):
            require_no_pending_host_probe(state)
            require_no_pending_host_probe(control)
            require_proved_ordinary_steps(state)
            check_previous_processes(control, 'latest-preview.json')
            if sys.platform.startswith('linux'):
                initial_linux_preflight(control)
            reconcile_previous(root, control, 'latest-preview.json', require_preview_repair=True,
                               retain_stop_history=True)
            retained_stop_history(control)
            reclaim_staging(control)
            return execute_preview(root, control, preview, environment, check_cancellation, tasks=())
    with checkout_lock(state):
        with reconcile_daemon_control(root, state, read_only=True) as control:
            require_no_pending_host_probe(state)
            check_previous_processes(state, 'latest-attempt.json')
            check_previous_processes(state, 'latest-preview.json')
            if sys.platform.startswith('linux'):
                initial_linux_preflight(state)
            reconcile_previous(root, control, 'latest-preview.json', allow_unavailable_preview_metadata=True)
            reclaim_staging(control)
            last_committed = reconcile_previous(root, state)
            reconcile_previous(root, state, 'latest-preview.json',
                               require_preview_repair=preview is not None,
                               allow_unavailable_preview_metadata=preview is None)
        reclaim_staging(state)
        previous_journal = state / 'latest-attempt.json'
        previous_attempt = json.loads(previous_journal.read_text()) if previous_journal.is_file() else {}
        previous_recovery = recorded_recovery_attempt(state, previous_attempt) if previous_attempt else None
        if any(has_matrix_diagnostic_evidence(record) for record in (previous_attempt, previous_recovery)):
            # Quarantine-only evidence must remain pinned and checked before
            # either a build or an output-preserving preview can be admitted.
            retry_locked_matrix_diagnostics(root, state, retention_only=True)
            previous_attempt = json.loads(previous_journal.read_text(encoding='utf-8'))
        if preview is not None:
            return execute_preview(root, state, preview, environment, check_cancellation,
                                   admission_guard=lambda: reconcile_daemon_control(root, state))
        policy = cache_policy(root, arguments, environment) if validate or candidate else None
        if candidate and not valid_candidate_tracked_paths(policy['tracked_source']):
            raise ValueError('Private candidate tracked paths cannot be represented by the native path contract.')
        if (validate or candidate) and pending_output_operation(previous_attempt) == 'private-promotion':
            retire_unadmitted_optional_promotion(root, state, previous_attempt)
        if pending_output_operation(previous_attempt) is not None:
            raise RecoveryRequired('The current certified raw output move must complete before a new build; '
                                   'preserve its owner journal and original proof.')
        previous_status = previous_attempt.get('status', 'unknown')
        require_absent_output = (previous_attempt.get('public_output_must_remain_absent') is True or
                                 previous_attempt.get('raw_output_transition', {}).get(
                                     'reconciled_stopped_worker_without_live_output') is True)
        # A no-worker receipt authenticates the previous attempt, not an
        # exclusive reservation of build/ during the next journal/launch gap.
        # Every recovered ordinary build therefore retains private execution
        # and the independently required certified publication capability.
        private_ordinary = require_absent_output and not (validate or candidate)
        if private_ordinary:
            if not absent_path(root / 'build'):
                raise RawOutputRefusal('Recovered output must remain absent before replacing its owner journal.')
            if any(record['name'] == 'init-script' for record in argument_records(arguments)):
                raise ValueError('Recovered ordinary builds cannot use external initialization scripts.')
            try:
                raw_output_move.require_certified_namespace_move()
            except raw_output_move.OutputMoveRefusal as error:
                raise RawOutputCapabilityRefusal('Recovered ordinary output cannot be published on this host; '
                                                 'use --candidate, --validate or a fresh checkout before starting another worker.') from error
            policy = cache_policy(root, arguments, environment)
        attempt = {'schema': 2, 'id': uuid.uuid4().hex, 'started_at_utc': utc_now(),
                   'status': 'running', 'validate': validate,
                   'matrix_diagnostics_export': 'checked-v2',
                   'previous_output_origin_status': previous_status,
                   'previous_output_scope': 'unvalidated recovery; only a committed receipt proves validation',
                   'gradle_arguments': receipt_arguments(arguments)}
        if last_committed is not None:
            attempt['last_committed_bundle'] = last_committed
        if validate:
            attempt['validation_publication'] = 'not-started'
        if candidate:
            attempt.update(build_mode='private-candidate', private_candidate_retained=True,
                           source_snapshot=STATE_NAME + '/work/' + attempt['id'],
                           previous_build_retained=False,
                           raw_output_transition={'state': 'complete', 'private_output': True})
        if require_absent_output:
            attempt['public_output_must_remain_absent'] = True
        recovery = initialize_recovery(state, attempt)
        atomic_json(state / 'latest-attempt.json', attempt)
        # The previous public journal may still need its exact recovery record.
        # Retire that history only after this replacement is durable.
        managed_history(state, attempt['id'], last_committed=last_committed)
        workspace = None
        build_root = root
        prepared = False
        build_step_reference = None
        capture_settlement_pending = False

        def dispatching_build_step(completion):
            nonlocal build_step_reference
            build_step_reference = {'completion_relative': completion.relative_to(state).as_posix()}

        def step(command, *, build=False, diagnostic=False):
            @contextmanager
            def admission():
                with reconcile_daemon_control(root, state):
                    if (build and not (validate or candidate)
                            and attempt.get('public_output_must_remain_absent') is True
                            and not absent_path(root / 'build')):
                        raise RawOutputRefusal('Recovered output must remain absent before build admission.')
                    yield
            run_attempt_step(command, build_root, environment, state, recovery, attempt, check_cancellation,
                             on_step_dispatch=dispatching_build_step if build else lambda completion: None,
                             record_build_step=build, diagnostic_step=diagnostic,
                             admission_guard=admission)

        try:
            check_cancellation()
            preflight_cleanup_receipts(recovery)
            if validate or candidate or private_ordinary:
                workspace = state_directory(state, 'work') / attempt['id']
                source = capture_sources(root, workspace, policy)
                build_root = workspace
                environment['GRADLE_USER_HOME'] = policy['gradle_user_home']
                environment['MIXIN_RUNTIME_ARTIFACT_DIR'] = policy['fixture_cache']
                for name in list(environment):
                    if name.upper().startswith('GIT_'):
                        del environment[name]
                environment['GIT_CEILING_DIRECTORIES'] = str(workspace.parent)
                attempt['source_manifest_sha256'] = source['manifest_sha256']
                attempt['source_snapshot'] = workspace.relative_to(root).as_posix()
                if candidate:
                    attempt['candidate_tracked_source'] = policy['tracked_source']
                    capture_settlement_pending = True
                    persist_attempt_records(state, recovery, attempt)
                    capture_settlement_pending = False
                if validate or candidate:
                    for relative in source['files_sha256']:
                        path = workspace / relative
                        path.chmod(path.stat().st_mode & ~0o222)
            step([sys.executable, str(build_root / 'scripts/verify_gradle_wrapper.py')])
            check_cancellation()
            if validate:
                # The required native export controls use the default test
                # temporary volume and the private working-directory fallback.
                # Use the same supervised process context as the later build
                # and tests without changing the caller's cwd or environment.
                step([sys.executable, str(build_root / 'scripts/verify_dependency_snapshot_source.py'),
                      '--preflight-artifact-write-exclusion'])
            forwarded = (policy['forwarded_arguments'] if validate or candidate or private_ordinary
                         else normalized_arguments(arguments))
            gradle_arguments = ['--console=plain', 'clean', 'build', *forwarded,
                                '--no-daemon', '--project-dir', str(build_root)]
            if validate:
                # All positive checks are fresh and cannot be excluded by a
                # later forwarded option; the workspace has no previous build.
                gradle_arguments += ['--rerun-tasks', '--no-build-cache', '--no-configuration-cache',
                                     '--gradle-user-home', policy['gradle_user_home'],
                                     '--project-cache-dir', policy['project_cache']]
            elif private_ordinary or candidate:
                gradle_arguments += ['--gradle-user-home', policy['gradle_user_home'],
                                     '--project-cache-dir', policy['project_cache']]
            command = gradle_command(build_root, gradle_arguments, environment)
            check_cancellation()
            # A private validation workspace never needs to displace live raw
            # output. Only ordinary builds migrate it before entering Gradle.
            if validate or candidate:
                attempt['previous_build_retained'] = False
            else:
                if not private_ordinary and not absent_path(root / 'build'):
                    try:
                        raw_output_move.require_certified_namespace_move()
                    except raw_output_move.OutputMoveRefusal as error:
                        raise RawOutputCapabilityRefusal('Certified raw output movement is unavailable; '
                                                         'original output retained before build admission.') from error
                attempt['raw_output_transition'] = {
                    'state': 'migration-pending' if private_ordinary else 'migration-preflight'}
                if private_ordinary:
                    attempt['raw_output_transition']['private_output'] = True
                    attempt['previous_build_retained'] = False
                atomic_json(state / 'latest-attempt.json', attempt)
                try:
                    if require_absent_output:
                        # Reconciliation proved absence, not ownership of a
                        # tree an independent producer might create afterward.
                        # Carry that restriction through the Wrapper check.
                        if not absent_path(root / 'build'):
                            raise RawOutputRefusal('Recovered output must remain absent before build admission.')
                        attempt['previous_build_retained'] = False
                        attempt['raw_output_transition']['skipped_migration_after_recovery'] = True
                    else:
                        def preparing_migration_origin(original):
                            attempt['migration_preparation_identity'] = original
                            attempt['raw_output_transition']['state'] = 'origin-preparing'
                            persist_attempt_records(state, recovery, attempt)
                        def preserve_migration_origin(witness):
                            if witness['directory_identity'] != attempt.get('migration_preparation_identity'):
                                raise RecoveryRequired('Migration origin differs from its admitted preparation.')
                            attempt['previous_output_identity'] = witness
                            attempt['raw_output_transition']['state'] = 'migration-pending'
                            persist_attempt_records(state, recovery, attempt)
                        attempt['previous_build_retained'] = move_build(
                            root, recovery / 'previous-build', before_move=preserve_migration_origin,
                            before_prepare=preparing_migration_origin)
                        if attempt['previous_build_retained'] is False:
                            attempt['public_output_must_remain_absent'] = True
                except RawOutputRefusal:
                    if attempt.get('migration_preparation_identity') is not None:
                        # Marker/anchor creation may have begun even if the
                        # witness record write failed. Do not label that
                        # namespace a completed, mutation-free refusal.
                        attempt['raw_output_transition']['state'] = 'origin-preparing'
                    else:
                        attempt['raw_output_transition'].update(state='complete', refused_before_rename=True)
                    raise
                prepared = True
                attempt['raw_output_transition']['state'] = 'migrated'
                atomic_json(state / 'latest-attempt.json', attempt)
            prepared = True
            check_cancellation()
            step(command, build=True)
            if validate:
                expected_jars = candidate_jars(build_root)
                expected_reports = required_reports(build_root)
                validation_candidate = build_root / 'build/libs' / next(iter(expected_jars))
                for command in validation_commands(build_root, validation_candidate):
                    step(command, diagnostic=command == [sys.executable,
                         str(build_root / 'scripts/run_mixin_fixture_matrix.py')])
                    if source_identity(build_root, tracked=policy['tracked_source']) != source:
                        raise RuntimeError('captured source changed during local validation')
                    if candidate_jars(build_root) != expected_jars:
                        raise RuntimeError('private candidate JAR changed during local validation')
                    if required_reports(build_root) != expected_reports:
                        raise RuntimeError('positive verification report changed during local validation')
                verify_final_source_inputs(root, build_root, source, policy, environment,
                                           operation='local validation')
                bundle = publish_bundle(root, state, attempt, source, arguments, expected_jars, expected_reports,
                                        check_cancellation, candidate_root=build_root)
                try:
                    if is_link_or_junction(root / 'build') or (root / 'build').exists():
                        warn(attempt, 'Validated bundle committed; existing raw build output was left untouched.')
                    else:
                        candidate_output = build_root / 'build'
                        if is_link_or_junction(candidate_output) or not candidate_output.is_dir():
                            raise ValueError('private candidate output must be a real directory')
                        outcome = certified_output_move(root, state, attempt, 'private-promotion', optional=True)
                        if outcome == 'skipped':
                            warn(attempt, 'Validated bundle committed; optional raw promotion was not admitted.')
                    status_message('Validated local bundle: ' + str(bundle))
                except (OSError, ValueError, RuntimeError):
                    warn(attempt, 'Validated bundle committed; output promotion or console reporting failed.')
            elif candidate:
                verify_final_source_inputs(root, build_root, source, policy, environment,
                                           operation='private candidate build')
                attempt['candidate_output_jars'] = candidate_jars(build_root)
                verify_private_candidate_output(state, attempt)
                attempt['status'] = 'candidate-built'
                jar = build_root / 'build/libs' / next(iter(attempt['candidate_output_jars']))
                status_message('Unvalidated private candidate: ' + str(jar))
                status_message('No validation bundle was created. Run --validate before using a validated artifact.')
            else:
                built_jars = candidate_jars(build_root)
                if private_ordinary:
                    attempt['candidate_output_jars'] = built_jars
                    candidate_output = build_root / 'build'
                    if is_link_or_junction(candidate_output) or not candidate_output.is_dir():
                        raise ValueError('private candidate output must be a real directory')
                    try:
                        certified_output_move(root, state, attempt, 'private-promotion')
                    except (OSError, RecoveryRequired) as error:
                        raise RawOutputRefusal('Recovered output appeared or promotion failed; '
                                               'private candidate retained without replacing public output.') from error
                    attempt['public_output_promotion'] = 'completed'
                attempt['status'] = 'candidate-built'
                attempt['raw_output_transition']['state'] = 'complete'
                attempt.pop('public_output_must_remain_absent', None)
                status_message('Candidate output: ' + str(root / 'build/libs'))
                status_message('Run with --validate before using a local validated bundle.')
            return 0
        except BaseException as exc:
            if attempt.get('status') != 'validated' and not capture_settlement_pending:
                raw_output_reconciliation_pending = False
                no_build_worker = prepared and build_step_reference is None
                cleanup_observation = None
                if prepared and build_step_reference is not None:
                    proof = None
                    try:
                        # Later validation steps have separate receipts. An
                        # empty proof from one cannot erase this build worker.
                        proof = completed_step(state, {'id': attempt['id'],
                                                       'active_step': build_step_reference})
                    except RecoveryRequired:
                        pass
                    else:
                        no_build_worker = (proof.get('worker_pid') is None and
                                           proof.get('worker_returncode') is None)
                    cleanup_observation = (build_step_reference, proof)
                record_failed_attempt(state, attempt, exc, cleanup_observation=cleanup_observation)
                previous_build = recovery / 'previous-build'
                if (no_build_worker and not validate and not candidate and not private_ordinary
                        and attempt.get('previous_build_retained') is False):
                    attempt['public_output_must_remain_absent'] = True
                    try:
                        foreign_output = not absent_path(root / 'build')
                    except OSError:
                        foreign_output = True
                    if foreign_output:
                        attempt['raw_output_ownership_pending'] = True
                        warn(attempt, 'No-worker public output is unowned; preserve it before retrying.')
                if (no_build_worker and not attempt.get('active_step') and
                        attempt.get('previous_build_retained') and
                        not is_link_or_junction(root / 'build') and not (root / 'build').exists() and
                        not is_link_or_junction(build_root / 'build') and not (build_root / 'build').exists()):
                    try:
                        if is_link_or_junction(previous_build) or not previous_build.is_dir():
                            raise ValueError('previous raw build is unavailable for restoration')
                        restore_previous_build(root, state, attempt, previous_build)
                    except (OSError, ValueError, RecoveryRequired):
                        warn(attempt, 'Previous raw build restoration failed; retain its recovery directory.')
                if prepared and not no_build_worker and not candidate and not attempt.get('active_step'):
                    if validate or private_ordinary:
                        try:
                            if (not attempt.get('previous_build_restored')
                                    and not attempt.get('raw_output_move_pending')):
                                attempt['rejected_build_retained'] = move_build(build_root, recovery / 'rejected-build')
                        except (OSError, ValueError, RecoveryRequired, raw_output_move.OutputMoveRefusal):
                            attempt['withdrawal_error'] = 'candidate output could not be moved'
                    else:
                        # A stopped worker does not identify the current public
                        # directory's producer. Absence needs no ownership
                        # inference and never restores historical output.
                        try:
                            ownership_pending = not absent_path(root / 'build')
                        except OSError:
                            ownership_pending = True
                        if ownership_pending:
                            attempt['raw_output_ownership_pending'] = True
                            warn(attempt, 'Failed ordinary output was left in place; preserve it and previous-build '
                                          'until directory ownership is independently reconciled.')
                        else:
                            # Keep the exact completed build reference until a
                            # retry rechecks absence under the checkout lock.
                            raw_output_reconciliation_pending = True
                if ('raw_output_transition' in attempt and prepared and
                        not attempt.get('active_step') and not attempt.get('withdrawal_error') and
                        not attempt.get('raw_output_move_pending') and
                        not attempt.get('raw_output_ownership_pending') and
                        not raw_output_reconciliation_pending and
                        (not no_build_worker or not attempt.get('previous_build_retained'))):
                    attempt['raw_output_transition']['state'] = 'complete'
                    if no_build_worker and not (validate or candidate):
                        attempt['raw_output_transition']['reconciled_no_worker'] = True
            raise
        finally:
            primary_error = sys.exc_info()[1]
            attempt['finished_at_utc'] = utc_now()
            attempt['recovery_directory'] = recovery.relative_to(root).as_posix()
            if workspace is not None and workspace.exists() and not capture_settlement_pending:
                if private_matrix_recovery_pending(workspace):
                    attempt['matrix_recovery_pending'] = True
                if attempt.get('active_step'):
                    attempt['matrix_diagnostics_retention_pending'] = True
                else:
                    try:
                        retain_matrix_diagnostics(workspace, recovery, root, attempt)
                    except (OSError, ValueError, RecoveryRequired):
                        attempt['matrix_diagnostics_retention_pending'] = True
                        warn(attempt, 'Matrix diagnostics retention failed; private workspace retained for recovery.')
            records_persisted = False
            try:
                if not capture_settlement_pending:
                    persist_attempt_records(state, recovery, attempt)
                    records_persisted = True
            except (OSError, ValueError, RecoveryRequired, JournalLockTimeout) as error:
                if attempt.get('status') == 'validated':
                    warn(attempt, 'Validated bundle committed; attempt bookkeeping needs reconciliation.')
                elif isinstance(error, JournalLockTimeout) and attempt.get('status') == 'candidate-built':
                    warn(attempt, 'Successful candidate retained; owner journal update is pending after contention.')
                elif primary_error is not None:
                    warn(attempt, 'Original build failure retained; attempt bookkeeping needs reconciliation.')
                else:
                    raise
            if (workspace is not None and workspace.exists() and not attempt.get('withdrawal_error')
                    and (records_persisted or
                         (attempt.get('status') == 'validated'
                          and attempt.get('journal_update_pending') is True
                          and isinstance(attempt.get('journal_predecessor_sha256'), str)
                          and re.fullmatch('[0-9a-f]{64}', attempt['journal_predecessor_sha256'])
                          and not attempt.get('retained_matrix_diagnostics')))
                    and not attempt.get('matrix_diagnostics_retention_pending')
                    and not attempt.get('quarantined_matrix_diagnostics')
                    and not attempt.get('matrix_recovery_pending')
                    and not attempt.get('raw_output_move_pending')
                    and not retained_private_output_namespace(attempt)
                    and not attempt.get('active_step')):
                try:
                    remove_tree(workspace)
                except OSError:
                    warn(attempt, 'Private workspace cleanup failed; inspect the retained attempt directory.')
            if not attempt.get('active_step') and not capture_settlement_pending:
                try:
                    managed_history(state, attempt['id'], last_committed=last_committed)
                except (OSError, ValueError, RuntimeError):
                    warn(attempt, 'Managed history cleanup needs attention before the next build.')


def main(argv=None):
    global _FAILED_STATUS_PIPES
    arguments = list(sys.argv[1:] if argv is None else argv)
    validate = arguments[:1] == ['--validate']
    candidate = arguments[:1] == ['--candidate']
    if validate or candidate:
        arguments = arguments[1:]
    pending = [None]
    def record_signal(signum, frame):
        pending[0] = signum
    def check_cancellation():
        if pending[0] is not None:
            raise InterruptedError('local build received signal ' + str(pending[0]))
    previous = {signum: signal.signal(signum, record_signal)
                for signum in cancellation_signals()}
    previous_pipes = _FAILED_STATUS_PIPES
    _FAILED_STATUS_PIPES = []
    try:
        try:
            if arguments == ['--retain-matrix-diagnostics'] and not (validate or candidate):
                return retry_pending_matrix_diagnostics(ROOT)
            if candidate:
                return execute(ROOT, arguments, validate, check_cancellation, candidate=True)
            return execute(ROOT, arguments, validate, check_cancellation)
        except BaseException as exc:
            # Preserve cancellation and numeric worker outcomes while avoiding
            # known failed pipes before any CLI diagnostic or final flush.
            avoid_failed_status_pipes(exc)
            raise
    except subprocess.CalledProcessError as exc:
        status_message('Local build step failed with exit code ' + str(exc.returncode), file=sys.stderr)
        return exc.returncode or 1
    except RecoveryRequired as exc:
        status_message(str(exc) + ' Inspect .local-validation/latest-attempt.json and '
              '.local-validation/latest-preview.json, and daemon-control/latest-preview.json '
              'beneath the same state directory; '
              'do not remove the journal while workers may still be running.', file=sys.stderr)
        return 1
    except UnsupportedWindowsHost:
        status_message(UnsupportedWindowsHost.MESSAGE, file=sys.stderr)
        return 1
    except RawOutputCapabilityRefusal:
        status_message(RawOutputCapabilityRefusal.MESSAGE, file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        # Do not serialize arbitrary exception text that may contain a command
        # line, proxy password or other caller-controlled option value.
        status_message('Local build failed (' + type(exc).__name__ + ').', file=sys.stderr)
        return 1
    finally:
        try:
            finish_status_streams(failed_pipes=_FAILED_STATUS_PIPES)
        finally:
            _FAILED_STATUS_PIPES = previous_pipes
            for signum, handler in previous.items():
                signal.signal(signum, handler)


if __name__ == '__main__':
    sys.exit(main())
