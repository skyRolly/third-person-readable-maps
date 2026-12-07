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
import subprocess
import sys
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
from windows_process_owner import UnsupportedWindowsHost

ROOT = Path(__file__).resolve().parents[1]
STATE_NAME = '.local-validation'
PREVIEW_OPTIONS = {'--dry-run', '-m', '--m', '-qm', '--dry', '--task-graph', '-task-graph',
                   '--task-g', '--help', '-h', '-?', '--version', '-v', '--status', '--stop'}
MAX_RECOVERY_ATTEMPTS = 3
MAX_VALIDATED_BUNDLES = 3
MAX_HISTORY_BYTES = 2 * 1024 * 1024 * 1024


class RecoveryRequired(RuntimeError):
    """A fixed, non-sensitive diagnostic for an unresolved process owner."""


class RawOutputRefusal(ValueError):
    """Output migration was refused before entering the rename operation."""


class JournalLockTimeout(RuntimeError):
    """The bounded public-journal I/O lock remained owned by another reader."""


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def status_message(message, **options):
    """Keep informational console delivery separate from the build outcome."""
    try:
        print(message, **options)
    except InterruptedError:
        raise
    except (OSError, ValueError):
        pass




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


def move_build(root, destination):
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
    # A failure after entering rename remains uncertain; callers cannot turn
    # it into a proved pre-migration refusal merely from its exception type.
    os.replace(build, destination)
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
    # Values in Gradle arguments and JVM options may contain credentials.
    try:
        status_message('Running required local build step.', flush=True)
    except InterruptedError:
        # Reporting precedes entry into any process owner. Preserve explicit
        # cancellation with a no-worker receipt when the filesystem permits it.
        try:
            write_cleanup_receipt(completion_path, None, None)
        except OSError:
            pass
        raise
    try:
        result = run_runtime(command, cwd=root, env=environment, timeout=1800,
                             check_cancellation=check_cancellation, completion_path=completion_path)
    except subprocess.TimeoutExpired as exc:
        raise subprocess.TimeoutExpired(['<local build step>'], exc.timeout) from None
    except subprocess.CalledProcessError as exc:
        # Nested owners can raise after proving cleanup, for example when
        # delivery also failed. Keep this boundary's command redaction for
        # raised failures as well as returned nonzero status codes.
        raise subprocess.CalledProcessError(exc.returncode, ['<local build step>']) from None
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


def required_reports(root):
    result = {}
    for name in ('mixin-target.txt', 'mod-jar.txt'):
        path = root / 'build/reports/verification' / name
        if is_link_or_junction(path) or not path.is_file() or not path.read_bytes().strip():
            raise RuntimeError('missing current positive verification report: ' + name)
        result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def warn(attempt, message):
    attempt.setdefault('bookkeeping_warnings', []).append(message)
    status_message(message, file=sys.stderr)


def publication_record(root, destination, source, receipt):
    return {'attempt_id': receipt['attempt_id'], 'bundle': destination.relative_to(root).as_posix(),
            'receipt_sha256': hashlib.sha256((destination / 'receipt.json').read_bytes()).hexdigest(),
            'source_manifest_sha256': source['manifest_sha256'],
            'validated_at_utc': receipt['validated_at_utc'],
            'scope': 'Last successful local validation; the bundle rename is the authoritative commit.'}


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


def restore_previous_build(root, state, attempt, previous, journal='latest-attempt.json'):
    """Persist restore intent before a rename whose result may outlive this caller."""
    transition = attempt['raw_output_transition']
    transition['restoration_pending'] = True
    atomic_json(state / journal, attempt)
    restore_build_without_replacement(previous, root / 'build')
    attempt['previous_build_retained'] = False
    attempt['previous_build_restored'] = True
    transition.pop('restoration_pending')


def reconcile_raw_output(root, state, attempt, journal='latest-attempt.json'):
    """Finish an interrupted no-worker migration without replacing live output."""
    transition = attempt.get('raw_output_transition')
    if transition is None:
        return False
    if (not isinstance(transition, dict) or transition.get('state') not in
            ('migration-pending', 'migrated', 'complete')):
        raise RecoveryRequired('Unrecognized raw-output transition requires reconciliation.')
    ownership_pending = attempt.get('raw_output_ownership_pending') is True
    if attempt.get('previous_build_restoration_unconfirmed') is True:
        raise RecoveryRequired('Previous raw build restoration cannot be identified; preserve the complete state '
                               'and live output, then use a fresh checkout.')
    if transition['state'] == 'complete' and not ownership_pending:
        return False
    identity = attempt.get('id')
    if not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity):
        raise RecoveryRequired('Unrecognized raw-output attempt requires reconciliation.')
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
            raise RecoveryRequired('Failed ordinary raw build output needs independent ownership reconciliation; '
                                   'preserve the live and recovery directories before retrying.')
        if previous.exists():
            if not absent_path(live):
                raise RecoveryRequired('Retained raw output conflicts with live output; preserve both before retrying.')
            restore_previous_build(root, state, attempt, previous, journal)
        elif (attempt.get('previous_build_retained') is True or
              transition.get('restoration_pending') is True):
            # Absence disproves retention but does not identify a live tree as
            # the restored original. Persist that distinction before refusal.
            attempt['previous_build_retained'] = False
            attempt['previous_build_restoration_unconfirmed'] = True
            return True
        else:
            attempt['previous_build_retained'] = False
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
                (state / 'validated' / recorded_identity).relative_to(root).as_posix()):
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
    proof = completed_step(state, {'id': previous['id'], 'active_step': transition['build_step']})
    if proof.get('worker_pid') is None or proof.get('worker_returncode') != 0:
        raise RecoveryRequired('Pending candidate completion has no successful worker receipt.')
    recovered = dict(recorded)
    recovered.pop('journal_update_pending', None)
    recovered.pop('pending_step_completion', None)
    recovered['reconciled_at_utc'] = utc_now()
    return recovered


def reconcile_previous(root, state, journal='latest-attempt.json', *, require_preview_repair=False,
                       allow_unavailable_preview_metadata=False):
    path = state / journal
    if not path.exists():
        return
    if is_link_or_junction(path):
        raise ValueError('attempt journal must not be a symlink')
    previous = json.loads(path.read_text())
    if not isinstance(previous, dict):
        raise RecoveryRequired('Unrecognized local build journal requires reconciliation.')
    had_active_step = 'active_step' in previous
    if had_active_step:
        completed_step(state, previous)
    committed = committed_bundle(state, previous.get('id'))
    if committed:
        directory, receipt = committed
        recovery_record = None
        if previous.get('public_output_must_remain_absent') is True:
            try:
                recovery_record = recorded_recovery_attempt(state, previous)
            except RecoveryRequired:
                warn(previous, 'Committed bundle retained; output promotion recovery is unconfirmed.')
        recovered_promotion = (
            previous.get('public_output_must_remain_absent') is True
            and recovery_record is not None
            and recovery_record.get('status') == 'validated'
            and recovery_record.get('validated_bundle') == directory.relative_to(root).as_posix()
            and recovery_record.get('public_output_promotion') == 'completed'
            and 'public_output_must_remain_absent' not in recovery_record)
        if recovered_promotion:
            previous.pop('public_output_must_remain_absent')
            previous['public_output_promotion'] = 'completed'
        repair_success_pointer(root, state, previous, committed)
        if previous.get('status') != 'validated' or had_active_step or recovered_promotion:
            previous.pop('active_step', None)
            previous.pop('cleanup_pending', None)
            previous.update(status='validated', validated_bundle=directory.relative_to(root).as_posix(),
                            reconciled_at_utc=utc_now())
            atomic_json(path, previous)
        return previous['id']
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
    changed = 'active_step' in previous
    if changed:
        previous.pop('active_step')
        previous.pop('cleanup_pending', None)
    if previous.get('status') in ('running', 'cleanup-unresolved'):
        previous['status'] = 'interrupted'
        changed = True
    # Any restore-intent write must already contain this reconciled status.
    # A crash before its rename cannot leave cleanup-unresolved without its
    # (now proved) active reference and make the next reader reject the intent.
    changed = reconcile_raw_output(root, state, previous, journal) or changed
    if changed:
        previous['reconciled_at_utc'] = utc_now()
        # Clear both durable references before retention can remove a receipt.
        # A later retry also repairs the recovery record if the second write
        # fails after the journal was committed.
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
                # Auxiliary metadata cannot revoke the committed journal or
                # block an unrelated build after process cleanup is proved.
                # Keep the old record and report no filesystem exception text.
                warn(previous, 'Reconciled preview journal retained; recovery metadata repair needs attention.')
                if require_preview_repair:
                    raise RecoveryRequired('Previous preview metadata must be repaired before replacing its journal.')
    return last_committed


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
                     record_build_step=False, admission_guard=nullcontext):
    completion = recovery / ('step-' + uuid.uuid4().hex + '.json')
    reference = {'completion_relative': completion.relative_to(state).as_posix()}
    previous_build_reference = None
    installed = False
    # Stop checks the same durable reference under this short lock. The lock
    # is released before worker execution, but stop must refuse until the
    # admitted step has its own verified completion receipt.
    try:
        with admission_guard():
            attempt['active_step'] = reference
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
                attempt.clear()
                attempt.update(rollback)
        raise
    # Dispatch begins a conservative receipt requirement. run_step ignores
    # known informational progress-write failures before entering run_runtime.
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


def retain_matrix_diagnostics(workspace, recovery, root, attempt):
    """Retain delivery diagnostics as recovery data, never validated output."""
    source_state = workspace / STATE_NAME
    source = source_state / 'mixin-matrix'
    for directory in (source_state, source):
        if is_link_or_junction(directory):
            raise ValueError('private matrix diagnostics directory must not be a link')
        if absent_path(directory):
            return
        if not directory.is_dir():
            raise ValueError('private matrix diagnostics path must be a real directory')
    # Path.glob can suppress scan errors on current Python. An unsuccessful
    # scan must preserve the workspace, not masquerade as an empty directory.
    entries = sorted(path for path in source.iterdir()
                     if path.name.startswith('diagnostics-') and path.name.endswith('.json'))
    if not entries:
        return
    destination = state_directory(recovery, 'mixin-matrix')
    retained = []
    for path in entries:
        if is_link_or_junction(path) or not path.is_file():
            raise ValueError('matrix diagnostic must be a regular file')
        raw = path.read_bytes()
        target = destination / path.name
        if is_link_or_junction(target):
            raise ValueError('retained matrix diagnostic must not be a link')
        try:
            with target.open('xb') as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
        except FileExistsError:
            if not target.is_file() or target.read_bytes() != raw:
                raise ValueError('retained matrix diagnostic conflicts with the source') from None
        if target.read_bytes() != raw:
            raise OSError('retained matrix diagnostic could not be verified')
        retained.append({'path': target.relative_to(root).as_posix(),
                         'sha256': hashlib.sha256(raw).hexdigest()})
    attempt['retained_matrix_diagnostics'] = retained


def retry_pending_matrix_diagnostics(root):
    """Retry the checked recovery copy before CI uploads ordinary diagnostics."""
    root = Path(root).resolve()
    state = root / STATE_NAME
    if absent_path(state):
        return 0
    with checkout_lock(state):
        previous = check_previous_processes(state, 'latest-attempt.json')
        if previous is None or previous.get('matrix_diagnostics_retention_pending') is not True:
            return 0
        recorded = recorded_recovery_attempt(state, previous)
        if (recorded is None or recorded != previous or 'active_step' in recorded
                or recorded.get('status') not in ('failed', 'validated', 'candidate-built')):
            raise RecoveryRequired('Pending matrix diagnostics have no matching completed owner record.')
        identity = recorded['id']
        workspace = state / 'work' / identity
        if (recorded.get('source_snapshot') != workspace.relative_to(root).as_posix()
                or is_link_or_junction(state / 'work') or is_link_or_junction(workspace)
                or not workspace.is_dir()):
            raise RecoveryRequired('Pending matrix diagnostics have no verified private workspace.')
        recovery = state / 'recovery' / identity
        retain_matrix_diagnostics(workspace, recovery, root, recorded)
        recorded.pop('matrix_diagnostics_retention_pending')
        atomic_json(recovery / 'attempt.json', recorded)
        atomic_json(state / 'latest-attempt.json', recorded)
    # Retrying diagnostics never deletes the original workspace or treats the
    # copied files as validation inputs. Normal owner retention remains separate.
    return 0


def record_failed_attempt(state, attempt, error, *, cleanup_observation=None):
    attempt['status'] = 'failed'
    attempt['error'] = type(error).__name__ + ': local build did not complete'
    if 'active_step' in attempt:
        try:
            if cleanup_observation is not None and attempt['active_step'] == cleanup_observation[0]:
                # The same observation drives active-step removal and output
                # withdrawal. A transient first-read failure cannot become a
                # contradictory accepted empty-worker proof on a second read.
                if cleanup_observation[1] is None:
                    raise RecoveryRequired('Local build process cleanup is not proven.')
            else:
                completed_step(state, attempt)
        except RecoveryRequired:
            attempt['status'] = 'cleanup-unresolved'
            attempt['cleanup_pending'] = 'Process cleanup is unproven; workspace and output retained.'
        else:
            attempt.pop('active_step')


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
        atomic_json(state / journal, attempt)
        # Commit the authoritative journal first. Reconciliation can then
        # repair recovery metadata without downgrading a completed preview.
        atomic_json(recovery / 'attempt.json', attempt)
        if not attempt.get('active_step'):
            try:
                prune_preview_history(state, attempt['id'])
            except (OSError, ValueError, RuntimeError):
                warn(attempt, 'Preview history cleanup needs attention before the next preview.')


def prune_preview_history(state, current):
    """Preview bookkeeping has its own bound and never prunes build recovery."""
    directories = []
    protected = []
    for directory in state_directory(state, 'preview-recovery').iterdir():
        if not re.fullmatch('[0-9a-f]{32}', directory.name):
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
            protected.append(directory)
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


def managed_history(state, current=None, last_committed=None):
    pinned = {current}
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
        size = sum(p.stat().st_size for directory in paths for p in directory.rglob('*')
                   if p.is_file() and not is_link_or_junction(p))
        return paths, size, metadata.stat().st_mtime, identity in pinned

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


def execute(root, arguments, validate=False, check_cancellation=lambda: None):
    root = Path(root).resolve()
    if not sys.platform.startswith('linux'):
        # Unsupported Windows architectures still refuse before any journal or
        # output change. Linux's process-creating probe needs a persisted intent.
        require_supported_host()
    arguments = list(arguments)
    preview = preview_arguments(arguments)
    validate_arguments(arguments, validate and preview is None)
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
            reconcile_previous(root, control, 'latest-preview.json', require_preview_repair=True)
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
        if preview is not None:
            return execute_preview(root, state, preview, environment, check_cancellation,
                                   admission_guard=lambda: reconcile_daemon_control(root, state))
        policy = cache_policy(root, arguments, environment) if validate else None
        managed_history(state, last_committed=last_committed)
        previous_journal = state / 'latest-attempt.json'
        previous_attempt = json.loads(previous_journal.read_text()) if previous_journal.is_file() else {}
        previous_status = previous_attempt.get('status', 'unknown')
        require_absent_output = (previous_attempt.get('public_output_must_remain_absent') is True or
                                 previous_attempt.get('raw_output_transition', {}).get(
                                     'reconciled_stopped_worker_without_live_output') is True)
        private_ordinary = require_absent_output and not validate
        if private_ordinary:
            if any(record['name'] == 'init-script' for record in argument_records(arguments)):
                raise ValueError('Recovered ordinary builds cannot use external initialization scripts.')
            policy = cache_policy(root, arguments, environment)
        attempt = {'schema': 2, 'id': uuid.uuid4().hex, 'started_at_utc': utc_now(),
                   'status': 'running', 'validate': validate,
                   'previous_output_origin_status': previous_status,
                   'previous_output_scope': 'unvalidated recovery; only a committed receipt proves validation',
                   'gradle_arguments': receipt_arguments(arguments)}
        if last_committed is not None:
            attempt['last_committed_bundle'] = last_committed
        if validate:
            attempt['validation_publication'] = 'not-started'
        if require_absent_output:
            attempt['public_output_must_remain_absent'] = True
        recovery = initialize_recovery(state, attempt)
        atomic_json(state / 'latest-attempt.json', attempt)
        workspace = None
        build_root = root
        prepared = False
        build_step_reference = None

        def dispatching_build_step(completion):
            nonlocal build_step_reference
            build_step_reference = {'completion_relative': completion.relative_to(state).as_posix()}

        def step(command, *, build=False):
            @contextmanager
            def admission():
                with reconcile_daemon_control(root, state):
                    if build and not validate and require_absent_output and not absent_path(root / 'build'):
                        raise RawOutputRefusal('Recovered output must remain absent before build admission.')
                    yield
            run_attempt_step(command, build_root, environment, state, recovery, attempt, check_cancellation,
                             on_step_dispatch=dispatching_build_step if build else lambda completion: None,
                             record_build_step=build,
                             admission_guard=admission)

        try:
            check_cancellation()
            preflight_cleanup_receipts(recovery)
            if validate or private_ordinary:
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
                if validate:
                    for relative in source['files_sha256']:
                        path = workspace / relative
                        path.chmod(path.stat().st_mode & ~0o222)
            step([sys.executable, str(build_root / 'scripts/verify_gradle_wrapper.py')])
            check_cancellation()
            forwarded = policy['forwarded_arguments'] if validate or private_ordinary else normalized_arguments(arguments)
            gradle_arguments = ['--console=plain', 'clean', 'build', *forwarded,
                                '--no-daemon', '--project-dir', str(build_root)]
            if validate:
                # All positive checks are fresh and cannot be excluded by a
                # later forwarded option; the workspace has no previous build.
                gradle_arguments += ['--rerun-tasks', '--no-build-cache', '--no-configuration-cache',
                                     '--gradle-user-home', policy['gradle_user_home'],
                                     '--project-cache-dir', policy['project_cache']]
            elif private_ordinary:
                gradle_arguments += ['--gradle-user-home', policy['gradle_user_home'],
                                     '--project-cache-dir', policy['project_cache']]
            command = gradle_command(build_root, gradle_arguments, environment)
            check_cancellation()
            # A private validation workspace never needs to displace live raw
            # output. Only ordinary builds migrate it before entering Gradle.
            if validate:
                attempt['previous_build_retained'] = False
            else:
                attempt['raw_output_transition'] = {'state': 'migration-pending'}
                if private_ordinary:
                    attempt['raw_output_transition']['private_output'] = True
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
                        attempt['previous_build_retained'] = move_build(root, recovery / 'previous-build')
                except RawOutputRefusal:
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
                candidate = build_root / 'build/libs' / next(iter(expected_jars))
                for command in validation_commands(build_root, candidate):
                    step(command)
                    if source_identity(build_root, tracked=policy['tracked_source']) != source:
                        raise RuntimeError('captured source changed during local validation')
                    if candidate_jars(build_root) != expected_jars:
                        raise RuntimeError('private candidate JAR changed during local validation')
                    if required_reports(build_root) != expected_reports:
                        raise RuntimeError('positive verification report changed during local validation')
                live_tracked = sorted(path.relative_to(root).as_posix()
                                      for path in tracked_inputs(root, environment))
                if source_identity(root, policy['excluded'], tracked=live_tracked) != source:
                    raise RuntimeError('source changed during local validation')
                if sorted(path.relative_to(root).as_posix()
                          for path in tracked_inputs(root, environment)) != live_tracked:
                    raise RuntimeError('Git tracked inputs changed during the final source scan')
                bundle = publish_bundle(root, state, attempt, source, arguments, expected_jars, expected_reports,
                                        check_cancellation, candidate_root=build_root)
                try:
                    if is_link_or_junction(root / 'build') or (root / 'build').exists():
                        warn(attempt, 'Validated bundle committed; existing raw build output was left untouched.')
                    else:
                        candidate_output = build_root / 'build'
                        if is_link_or_junction(candidate_output) or not candidate_output.is_dir():
                            raise ValueError('private candidate output must be a real directory')
                        restore_build_without_replacement(candidate_output, root / 'build')
                        attempt.pop('public_output_must_remain_absent', None)
                        attempt['public_output_promotion'] = 'completed'
                    status_message('Validated local bundle: ' + str(bundle))
                except (OSError, ValueError, RuntimeError):
                    warn(attempt, 'Validated bundle committed; output promotion or console reporting failed.')
            else:
                candidate_jars(build_root)
                if private_ordinary:
                    candidate_output = build_root / 'build'
                    if is_link_or_junction(candidate_output) or not candidate_output.is_dir():
                        raise ValueError('private candidate output must be a real directory')
                    try:
                        restore_build_without_replacement(candidate_output, root / 'build')
                    except OSError as error:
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
            if attempt.get('status') != 'validated':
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
                if (no_build_worker and not attempt.get('active_step') and
                        attempt.get('previous_build_retained') and
                        not is_link_or_junction(root / 'build') and not (root / 'build').exists() and
                        not is_link_or_junction(build_root / 'build') and not (build_root / 'build').exists()):
                    try:
                        if is_link_or_junction(previous_build) or not previous_build.is_dir():
                            raise ValueError('previous raw build is unavailable for restoration')
                        restore_previous_build(root, state, attempt, previous_build)
                    except (OSError, ValueError):
                        warn(attempt, 'Previous raw build restoration failed; retain its recovery directory.')
                if prepared and not no_build_worker and not attempt.get('active_step'):
                    if validate or private_ordinary:
                        try:
                            if not attempt.get('previous_build_restored'):
                                attempt['rejected_build_retained'] = move_build(build_root, recovery / 'rejected-build')
                        except (OSError, ValueError):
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
                        not attempt.get('raw_output_ownership_pending') and
                        not raw_output_reconciliation_pending and
                        (not no_build_worker or not attempt.get('previous_build_retained'))):
                    attempt['raw_output_transition']['state'] = 'complete'
            raise
        finally:
            attempt['finished_at_utc'] = utc_now()
            attempt['recovery_directory'] = recovery.relative_to(root).as_posix()
            if workspace is not None and workspace.exists() and not attempt.get('active_step'):
                try:
                    retain_matrix_diagnostics(workspace, recovery, root, attempt)
                except (OSError, ValueError):
                    attempt['matrix_diagnostics_retention_pending'] = True
                    warn(attempt, 'Matrix diagnostics retention failed; private workspace retained for recovery.')
            try:
                atomic_json(recovery / 'attempt.json', attempt)
                atomic_json(state / 'latest-attempt.json', attempt)
            except (OSError, JournalLockTimeout) as error:
                if attempt.get('status') == 'validated':
                    warn(attempt, 'Validated bundle committed; attempt bookkeeping needs reconciliation.')
                elif isinstance(error, JournalLockTimeout) and attempt.get('status') == 'candidate-built':
                    attempt['journal_update_pending'] = True
                    warn(attempt, 'Successful candidate retained; owner journal update is pending after contention.')
                    atomic_json(recovery / 'attempt.json', attempt)
                else:
                    raise
            if (workspace is not None and workspace.exists() and not attempt.get('withdrawal_error')
                    and not attempt.get('matrix_diagnostics_retention_pending')
                    and not attempt.get('active_step')):
                try:
                    remove_tree(workspace)
                except OSError:
                    warn(attempt, 'Private workspace cleanup failed; inspect the retained attempt directory.')
            if not attempt.get('active_step'):
                try:
                    managed_history(state, attempt['id'], last_committed=last_committed)
                except (OSError, ValueError, RuntimeError):
                    warn(attempt, 'Managed history cleanup needs attention before the next build.')


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    validate = arguments[:1] == ['--validate']
    if validate:
        arguments = arguments[1:]
    pending = [None]
    def record_signal(signum, frame):
        pending[0] = signum
    def check_cancellation():
        if pending[0] is not None:
            raise InterruptedError('local build received signal ' + str(pending[0]))
    previous = {signum: signal.signal(signum, record_signal)
                for signum in cancellation_signals()}
    try:
        if arguments == ['--retain-matrix-diagnostics']:
            return retry_pending_matrix_diagnostics(ROOT)
        return execute(ROOT, arguments, validate, check_cancellation)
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
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        # Do not serialize arbitrary exception text that may contain a command
        # line, proxy password or other caller-controlled option value.
        status_message('Local build failed (' + type(exc).__name__ + ').', file=sys.stderr)
        return 1
    finally:
        try:
            finish_status_streams()
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)


if __name__ == '__main__':
    sys.exit(main())
