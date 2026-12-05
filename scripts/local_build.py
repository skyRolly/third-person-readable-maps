#!/usr/bin/env python3
"""Own local builds and publish receipts for privately captured source bytes."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import uuid

from gradle_launcher import gradle_command
from local_build_inputs import (cache_policy, capture_sources, receipt_arguments,
                                source_identity, tool_environment, validate_arguments)
from run_mixin_fixture_matrix import require_supported_host, run_runtime

ROOT = Path(__file__).resolve().parents[1]
STATE_NAME = '.local-validation'
PREVIEW_OPTIONS = {'--dry-run', '-m', '--task-graph', '--help', '-h', '-?', '--version', '-v'}
MAX_RECOVERY_ATTEMPTS = 3
MAX_VALIDATED_BUNDLES = 3
MAX_HISTORY_BYTES = 2 * 1024 * 1024 * 1024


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
        name = argument.split('=', 1)[0]
        if name in PREVIEW_OPTIONS:
            return True
        # Gradle accepts unambiguous long-option abbreviations. Even an
        # ambiguous preview prefix must not invalidate existing output.
        if name.startswith('--') and len(name) > 2 and any(
                option.startswith(name) for option in PREVIEW_OPTIONS if option.startswith('--')):
            return True
    return False


def child_environment():
    forbidden = {'GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN',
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
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def state_directory(state, name):
    directory = state / name
    if directory.is_symlink():
        raise ValueError('local validation directory must not be a symlink')
    directory.mkdir(exist_ok=True)
    return directory


def move_build(root, destination):
    build = root / 'build'
    if build.is_symlink():
        raise ValueError('build output must not be a symlink')
    if build.exists():
        if not build.is_dir():
            raise ValueError('build output must be a directory')
        os.replace(build, destination)
        return True
    return False


def run_step(command, root, environment, check_cancellation=lambda: None, completion_path=None):
    # Values in Gradle arguments and JVM options may contain credentials.
    print('Running required local build step.', flush=True)
    try:
        result = run_runtime(command, cwd=root, env=environment, timeout=1800,
                             check_cancellation=check_cancellation, completion_path=completion_path)
    except subprocess.TimeoutExpired as exc:
        raise subprocess.TimeoutExpired(['<local build step>'], exc.timeout) from None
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
    if any(path.is_symlink() or not path.is_file() for path in paths):
        raise ValueError('candidate JAR must be a regular file')
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


def required_reports(root):
    result = {}
    for name in ('mixin-target.txt', 'mod-jar.txt'):
        path = root / 'build/reports/verification' / name
        if path.is_symlink() or not path.is_file() or not path.read_bytes().strip():
            raise RuntimeError('missing current positive verification report: ' + name)
        result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def warn(attempt, message):
    attempt.setdefault('bookkeeping_warnings', []).append(message)
    try:
        print(message, file=sys.stderr)
    except OSError:
        pass


def publication_record(root, destination, source, receipt):
    return {'attempt_id': receipt['attempt_id'], 'bundle': destination.relative_to(root).as_posix(),
            'receipt_sha256': hashlib.sha256((destination / 'receipt.json').read_bytes()).hexdigest(),
            'source_manifest_sha256': source['manifest_sha256'],
            'validated_at_utc': receipt['validated_at_utc'],
            'scope': 'Last successful local validation; the bundle rename is the authoritative commit.'}


def publish_bundle(root, state, attempt, source, arguments, expected_jars,
                   check_cancellation=lambda: None, candidate_root=None):
    candidate_root = candidate_root or root
    reports = required_reports(candidate_root)
    destination = state_directory(state, 'validated') / attempt['id']
    temporary = state / ('bundle-' + attempt['id'] + '.tmp')
    temporary.mkdir()
    try:
        payload = temporary / 'files'
        payload.mkdir()
        for directory in ('libs', 'reports/verification'):
            original = candidate_root / 'build' / directory
            if original.is_symlink() or any(entry.is_symlink() for entry in original.rglob('*')):
                raise ValueError('candidate output must not contain symlinks')
            shutil.copytree(original, payload / directory)
        files = {path.relative_to(temporary).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in sorted(payload.rglob('*')) if path.is_file()}
        copied_jars = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                       for path in (payload / 'libs').glob('*.jar')}
        if copied_jars != expected_jars:
            raise RuntimeError('candidate JAR changed while publishing the validated bundle')
        if any(files.get('files/reports/verification/' + name) != digest for name, digest in reports.items()):
            raise RuntimeError('positive verification report changed while publishing')
        receipt = {'schema': 2, 'attempt_id': attempt['id'], 'validated_at_utc': utc_now(),
                   'status': 'local-code-validation-passed', 'source': source,
                   'source_scope': 'privately captured repository bytes; not a hermetic machine attestation',
                   'gradle_arguments': receipt_arguments(arguments), 'files_sha256': files,
                   'required_positive_reports': reports,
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
    if directory.is_symlink() or not directory.is_dir():
        return None
    path = directory / 'receipt.json'
    if path.is_symlink():
        raise ValueError('receipt must not be a symlink')
    receipt = json.loads(path.read_text())
    if receipt.get('attempt_id') != identity or receipt.get('status') != 'local-code-validation-passed':
        raise ValueError('invalid committed bundle receipt')
    for relative, digest in receipt['files_sha256'].items():
        file = directory / relative
        if not relative.startswith('files/') or '..' in Path(relative).parts or file.is_symlink():
            raise ValueError('invalid committed bundle payload path')
        if hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            raise ValueError('committed bundle payload changed')
    return directory, receipt


def reconcile_previous(root, state):
    path = state / 'latest-attempt.json'
    if not path.exists():
        return
    if path.is_symlink():
        raise ValueError('attempt journal must not be a symlink')
    previous = json.loads(path.read_text())
    committed = committed_bundle(state, previous.get('id'))
    if committed:
        directory, receipt = committed
        atomic_json(state / 'last-validated.json', publication_record(root, directory, receipt['source'], receipt))
        if previous.get('status') != 'validated':
            previous.update(status='validated', validated_bundle=directory.relative_to(root).as_posix(),
                            reconciled_at_utc=utc_now())
            atomic_json(path, previous)
        return
    if previous.get('active_step'):
        active = previous['active_step']
        if active:
            relative = active.get('completion_relative', '')
            completion = state / relative
            if (not re.fullmatch(r'recovery/' + re.escape(previous['id']) + r'/step-[0-9a-f]{32}\.json', relative) or
                    completion.is_symlink() or not completion.is_file()):
                raise RuntimeError('previous local build has no process-cleanup receipt; reconcile it before retrying')
            result = json.loads(completion.read_text())
            if result.get('schema') != 1 or result.get('status') != 'stopped-and-reaped':
                raise RuntimeError('previous local build process cleanup is not proven')
            if result.get('worker_pid') is not None and type(result.get('worker_returncode')) is not int:
                raise RuntimeError('previous local build worker was not reaped')
    if previous.get('status') == 'running':
        previous.update(status='interrupted', reconciled_at_utc=utc_now())
        atomic_json(path, previous)


def managed_history(state, current=None):
    pinned = None
    pointer = state / 'last-validated.json'
    if pointer.exists():
        if pointer.is_symlink():
            raise ValueError('last-success pointer must not be a symlink')
        pinned = json.loads(pointer.read_text()).get('attempt_id')
    def directories(category):
        found = {}
        for directory in state_directory(state, category).iterdir():
            if re.fullmatch('[0-9a-f]{32}', directory.name):
                if directory.is_symlink() or not directory.is_dir():
                    raise ValueError('managed history directory must be real')
                found[directory.name] = directory
        return found

    def record(identity, paths, metadata):
        if metadata.is_symlink() or not metadata.is_file():
            raise RuntimeError('unrecognized local build recovery data requires reconciliation')
        size = sum(p.stat().st_size for directory in paths for p in directory.rglob('*')
                   if p.is_file() and not p.is_symlink())
        return paths, size, metadata.stat().st_mtime, identity in (current, pinned)

    def discard(paths):
        # A workspace and its recovery metadata form one retention unit. Remove
        # the workspace first so interrupted pruning cannot leave it unowned.
        for directory in paths:
            remove_tree(directory)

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
        raise RuntimeError('protected local build history exceeds its disk budget; archive it before another build')


def execute(root, arguments, validate=False, check_cancellation=lambda: None):
    root = Path(root).resolve()
    require_supported_host()
    arguments = list(arguments)
    validate_arguments(arguments, validate and not is_preview(arguments))
    state = root / STATE_NAME
    environment = tool_environment(root, child_environment())
    with checkout_lock(state):
        reconcile_previous(root, state)
        if is_preview(arguments):
            run_step([sys.executable, str(root / 'scripts/verify_gradle_wrapper.py')],
                     root, environment, check_cancellation=check_cancellation)
            run_step(gradle_command(root, ['--no-daemon', '--console=plain', 'clean', 'build', *arguments], environment),
                     root, environment, check_cancellation=check_cancellation)
            print('Preview completed; existing outputs and validation receipts were preserved.')
            return 0
        policy = cache_policy(root, arguments, environment) if validate else None
        managed_history(state)
        previous_journal = state / 'latest-attempt.json'
        previous_status = (json.loads(previous_journal.read_text()).get('status', 'unknown')
                           if previous_journal.is_file() else 'unknown')
        attempt = {'schema': 2, 'id': uuid.uuid4().hex, 'started_at_utc': utc_now(),
                   'status': 'running', 'validate': validate,
                   'previous_output_origin_status': previous_status,
                   'previous_output_scope': 'unvalidated recovery; only a committed receipt proves validation',
                   'gradle_arguments': receipt_arguments(arguments)}
        recovery = state_directory(state, 'recovery') / attempt['id']
        recovery.mkdir()
        atomic_json(recovery / 'attempt.json', attempt)
        atomic_json(state / 'latest-attempt.json', attempt)
        workspace = None
        build_root = root
        prepared = False

        def step(command):
            completion = recovery / ('step-' + uuid.uuid4().hex + '.json')
            attempt['active_step'] = {'completion_relative': completion.relative_to(state).as_posix()}
            atomic_json(state / 'latest-attempt.json', attempt)
            run_step(command, build_root, environment, check_cancellation=check_cancellation,
                     completion_path=completion)
            attempt.pop('active_step', None)
            atomic_json(state / 'latest-attempt.json', attempt)

        try:
            check_cancellation()
            if validate:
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
                for relative in source['files_sha256']:
                    path = workspace / relative
                    path.chmod(path.stat().st_mode & ~0o222)
            attempt['previous_build_retained'] = move_build(root, recovery / 'previous-build')
            prepared = True
            check_cancellation()
            step([sys.executable, str(build_root / 'scripts/verify_gradle_wrapper.py')])
            forwarded = policy['forwarded_arguments'] if validate else arguments
            gradle_arguments = ['--no-daemon', '--console=plain', 'clean', 'build', *forwarded,
                                '--project-dir', str(build_root)]
            if validate:
                # All positive checks are fresh and cannot be excluded by a
                # later forwarded option; the workspace has no previous build.
                gradle_arguments += ['--rerun-tasks', '--no-build-cache', '--no-configuration-cache',
                                     '--gradle-user-home', policy['gradle_user_home'],
                                     '--project-cache-dir', policy['project_cache']]
            step(gradle_command(build_root, gradle_arguments, environment))
            if validate:
                expected_jars = candidate_jars(build_root)
                expected_reports = required_reports(build_root)
                candidate = build_root / 'build/libs' / next(iter(expected_jars))
                for command in validation_commands(build_root, candidate):
                    step(command)
                    if source_identity(build_root) != source:
                        raise RuntimeError('captured source changed during local validation')
                    if candidate_jars(build_root) != expected_jars:
                        raise RuntimeError('private candidate JAR changed during local validation')
                    if required_reports(build_root) != expected_reports:
                        raise RuntimeError('positive verification report changed during local validation')
                if source_identity(root, policy['excluded']) != source:
                    raise RuntimeError('source changed during local validation')
                bundle = publish_bundle(root, state, attempt, source, arguments, expected_jars,
                                        check_cancellation, candidate_root=build_root)
                try:
                    if (root / 'build').exists():
                        warn(attempt, 'Validated bundle committed; concurrent raw build output was left untouched.')
                    else:
                        move_build(build_root, root / 'build')
                    print('Validated local bundle: ' + str(bundle))
                except OSError:
                    warn(attempt, 'Validated bundle committed; output promotion or console reporting failed.')
            else:
                candidate_jars(root)
                attempt['status'] = 'candidate-built'
                print('Candidate output: ' + str(root / 'build/libs'))
                print('Run with --validate before using a local validated bundle.')
            return 0
        except BaseException as exc:
            if attempt.get('status') != 'validated':
                attempt['status'] = 'failed'
                attempt['error'] = type(exc).__name__ + ': local build did not complete'
                if prepared:
                    try:
                        attempt['rejected_build_retained'] = move_build(build_root, recovery / 'rejected-build')
                    except (OSError, ValueError):
                        attempt['withdrawal_error'] = 'candidate output could not be moved'
            raise
        finally:
            attempt['finished_at_utc'] = utc_now()
            attempt['recovery_directory'] = recovery.relative_to(root).as_posix()
            try:
                atomic_json(recovery / 'attempt.json', attempt)
                atomic_json(state / 'latest-attempt.json', attempt)
            except OSError:
                if attempt.get('status') == 'validated':
                    warn(attempt, 'Validated bundle committed; attempt bookkeeping needs reconciliation.')
                else:
                    raise
            if workspace is not None and workspace.exists() and not attempt.get('withdrawal_error'):
                try:
                    remove_tree(workspace)
                except OSError:
                    warn(attempt, 'Private workspace cleanup failed; inspect the retained attempt directory.')
            try:
                managed_history(state, attempt['id'])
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
                for signum in (signal.SIGTERM, signal.SIGINT)}
    try:
        return execute(ROOT, arguments, validate, check_cancellation)
    except subprocess.CalledProcessError as exc:
        print('Local build step failed with exit code ' + str(exc.returncode), file=sys.stderr)
        return exc.returncode or 1
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        # Do not serialize arbitrary exception text that may contain a command
        # line, proxy password or other caller-controlled option value.
        print('Local build failed (' + type(exc).__name__ + ').', file=sys.stderr)
        return 1
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


if __name__ == '__main__':
    sys.exit(main())
