#!/usr/bin/env python3
"""Serialize local builds; publish a source-bound bundle only after all gates.

Raw Gradle output is candidate material. A local validated bundle does not
establish security, graphical, multiplayer or release acceptance.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import uuid

from run_mixin_fixture_matrix import run_runtime

ROOT = Path(__file__).resolve().parents[1]
STATE_NAME = '.local-validation'
PREVIEW_OPTIONS = {'--dry-run', '-m', '--help', '-h', '-?', '--version', '-v'}


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def atomic_json(path, value):
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        with temporary.open('x', encoding='utf-8', newline='\n') as output:
            json.dump(value, output, indent=2, sort_keys=True)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def is_preview(arguments):
    for argument in arguments:
        if argument == '--':
            break
        if argument in PREVIEW_OPTIONS:
            return True
    return False


def child_environment():
    forbidden = {'GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN',
                 'GH_ENTERPRISE_TOKEN', 'GITHUB_API_TOKEN', 'JAVA_TOOL_OPTIONS',
                 '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS', 'JDK_JAVAC_OPTIONS', 'CLASSPATH'}
    return {name: value for name, value in os.environ.items() if name.upper() not in forbidden}


@contextmanager
def checkout_lock(state):
    if state.is_symlink():
        raise ValueError('local validation state must not be a symlink')
    state.mkdir(exist_ok=True)
    path = state / 'checkout.lock'
    if path.is_symlink():
        raise ValueError('checkout lock must not be a symlink')
    with path.open('a+b') as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b'0')
            handle.flush()
        handle.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError('another local build/validation owns this checkout') from exc
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == 'nt':
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def source_identity(root):
    """Hash local source bytes; do not follow unrecorded external symlinks."""
    files = {}
    for directory, folders, names in os.walk(root, followlinks=False):
        excluded = {'__pycache__'}
        if Path(directory) == root:
            excluded.update({'.git', '.gradle', 'build', STATE_NAME})
        folders[:] = sorted(name for name in folders if name not in excluded)
        for name in folders + sorted(names):
            path = Path(directory) / name
            if path.is_symlink():
                raise ValueError('source identity does not follow symlinks: ' + str(path.relative_to(root)))
        for name in sorted(names):
            path = Path(directory) / name
            if path.is_file():
                files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    encoded = json.dumps(files, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return {'files_sha256': files, 'manifest_sha256': hashlib.sha256(encoded).hexdigest()}


def state_directory(state, name):
    directory = state / name
    if directory.is_symlink():
        raise ValueError('local validation directory must not be a symlink: ' + name)
    directory.mkdir(exist_ok=True)
    return directory


def move_build(root, destination):
    build = root / 'build'
    if build.is_symlink():
        raise ValueError('build output must not be a symlink')
    if build.exists():
        if not build.is_dir():
            raise ValueError('build output must be a directory')
        # A single same-filesystem rename retains the JAR/report pair as a unit.
        os.replace(build, destination)
        return True
    return False


def run_step(command, root, environment, check_cancellation=lambda: None):
    print('Running: ' + subprocess.list2cmdline([str(value) for value in command]), flush=True)
    result = run_runtime(command, cwd=root, env=environment, timeout=1800,
                         check_cancellation=check_cancellation)
    if result:
        raise subprocess.CalledProcessError(result, command)


def validation_commands(root):
    python = sys.executable
    return [
        [python, '-m', 'unittest', 'discover', '-s', 'tests'],
        [python, str(root / 'scripts/provision_mixin_fixtures.py'), '--repair'],
        [python, str(root / 'scripts/run_mixin_fixture_matrix.py')],
        [python, str(root / 'tests/verify_mixin_handler_return.py')],
        [python, str(root / 'tests/verify_mixin_registration.py')],
        [python, str(root / 'tests/verify_packaged_bytecode.py')],
        [python, str(root / 'scripts/verify_supported_apis.py'), '--jar', str(root / 'build/libs')],
    ]


def candidate_jars(root):
    paths = sorted((root / 'build/libs').glob('*.jar'))
    if not paths:
        raise RuntimeError('validation produced no candidate JAR')
    if any(path.is_symlink() or not path.is_file() for path in paths):
        raise ValueError('candidate JAR must be a regular file')
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


def publish_bundle(root, state, attempt, source, arguments, expected_jars, check_cancellation=lambda: None):
    if not list((root / 'build/libs').glob('*.jar')):
        raise RuntimeError('validation produced no candidate JAR')
    destination = state_directory(state, 'validated') / attempt['id']
    temporary = state / ('bundle-' + attempt['id'] + '.tmp')
    temporary.mkdir()
    try:
        payload = temporary / 'files'
        payload.mkdir()
        for directory in ('libs', 'reports/verification'):
            original = root / 'build' / directory
            if original.exists():
                if original.is_symlink() or any(entry.is_symlink() for entry in original.rglob('*')):
                    raise ValueError('candidate output must not contain symlinks')
                shutil.copytree(original, payload / directory)
        files = {path.relative_to(temporary).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in sorted(payload.rglob('*')) if path.is_file()}
        copied_jars = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                       for path in (payload / 'libs').glob('*.jar')}
        if copied_jars != expected_jars:
            raise RuntimeError('candidate JAR changed while publishing the validated bundle')
        receipt = {'schema': 1, 'attempt_id': attempt['id'], 'validated_at_utc': utc_now(),
                   'status': 'local-code-validation-passed', 'source': source,
                   'gradle_arguments': arguments, 'files_sha256': files,
                   'security_or_game_acceptance': False, 'release_authorized': False}
        atomic_json(temporary / 'receipt.json', receipt)
        check_cancellation()
        # Once this atomic publication begins, finish its status bookkeeping;
        # cancellation cannot turn a committed valid bundle into a failed attempt.
        os.replace(temporary, destination)
        atomic_json(state / 'last-validated.json',
                    {'attempt_id': attempt['id'], 'bundle': destination.relative_to(root).as_posix(),
                     'receipt_sha256': hashlib.sha256((destination / 'receipt.json').read_bytes()).hexdigest(),
                     'source_manifest_sha256': source['manifest_sha256'],
                     'validated_at_utc': receipt['validated_at_utc'],
                     'scope': 'Last successful local validation; not the latest attempted build.'})
        return destination
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def execute(root, arguments, validate=False, check_cancellation=lambda: None):
    root = Path(root).resolve()
    state = root / STATE_NAME
    environment = child_environment()
    preflight = [sys.executable, str(root / 'scripts/verify_gradle_wrapper.py')]
    gradle = [str(root / ('gradlew.bat' if os.name == 'nt' else 'gradlew')),
              '--no-daemon', '--console=plain', 'clean', 'build', *arguments]
    with checkout_lock(state):
        if is_preview(arguments):
            run_step(preflight, root, environment, check_cancellation=check_cancellation)
            run_step(gradle, root, environment, check_cancellation=check_cancellation)
            print('Preview completed; existing outputs and validation receipts were preserved.')
            return 0
        attempt = {'schema': 1, 'id': uuid.uuid4().hex, 'started_at_utc': utc_now(),
                   'status': 'running', 'validate': validate, 'gradle_arguments': arguments}
        recovery = state_directory(state, 'recovery') / attempt['id']
        recovery.mkdir()
        atomic_json(state / 'latest-attempt.json', attempt)
        prepared = False
        try:
            check_cancellation()
            attempt['previous_build_retained'] = move_build(root, recovery / 'previous-build')
            prepared = True
            check_cancellation()
            source = source_identity(root)
            run_step(preflight, root, environment, check_cancellation=check_cancellation)
            run_step(gradle, root, environment, check_cancellation=check_cancellation)
            if validate:
                expected_jars = candidate_jars(root)
                for command in validation_commands(root):
                    run_step(command, root, environment, check_cancellation=check_cancellation)
                if candidate_jars(root) != expected_jars:
                    raise RuntimeError('candidate JAR changed during local validation')
                if source_identity(root) != source:
                    raise RuntimeError('source changed during local validation')
                bundle = publish_bundle(root, state, attempt, source, arguments, expected_jars, check_cancellation)
                attempt['validated_bundle'] = bundle.relative_to(root).as_posix()
                attempt['status'] = 'validated'
                print('Validated local bundle: ' + str(bundle))
            else:
                attempt['status'] = 'candidate-built'
                print('Candidate output: ' + str(root / 'build/libs'))
                print('Run with --validate before using a local validated bundle.')
            return 0
        except BaseException as exc:
            attempt['status'] = 'failed'
            attempt['error'] = str(exc)
            if prepared:
                try:
                    attempt['rejected_build_retained'] = move_build(root, recovery / 'rejected-build')
                except (OSError, ValueError) as withdrawal:
                    attempt['withdrawal_error'] = str(withdrawal)
                    print('Candidate output could not be moved; raw files are not validated.', file=sys.stderr)
            raise
        finally:
            attempt['finished_at_utc'] = utc_now()
            attempt['recovery_directory'] = recovery.relative_to(root).as_posix()
            atomic_json(recovery / 'attempt.json', attempt)
            atomic_json(state / 'latest-attempt.json', attempt)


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
                for signum in (signal.SIGTERM, signal.SIGINT)}
    try:
        return execute(ROOT, arguments, validate, check_cancellation)
    except subprocess.CalledProcessError as exc:
        print('Local build failed: ' + str(exc), file=sys.stderr)
        return exc.returncode or 1
    except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as exc:
        print('Local build failed: ' + str(exc), file=sys.stderr)
        return 1
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


if __name__ == '__main__':
    sys.exit(main())
