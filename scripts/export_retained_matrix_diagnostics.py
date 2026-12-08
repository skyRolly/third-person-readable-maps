#!/usr/bin/env python3
"""Export retained diagnostic bytes without executing checkout helpers.

This workflow-owned reader accepts exact terminal owner records and their
already-retained inventory. A supported pending workspace needs an exact
successful terminal build receipt or committed validation bundle before its
complete producer records can be exported. It neither repairs journals nor admits work. The
copied bytes are checked during this command; they are not immutable against
other code running as the same account after return.
"""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


LIMIT = 8 * 1024 * 1024
MAX_DIAGNOSTICS = 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
TERMINAL = frozenset(('failed', 'validated', 'candidate-built', 'interrupted'))
BOOKKEEPING = frozenset(('journal_update_pending', 'journal_predecessor_sha256',
                         'pending_step_completion'))
RETENTION = frozenset(('matrix_diagnostics_retention_pending', 'retained_matrix_diagnostics',
                       'quarantined_matrix_diagnostics'))
CAPABILITIES = frozenset(('checked-v1', 'checked-v2'))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate diagnostic metadata key')
        value[key] = item
    return value


def json_value(raw):
    def nonfinite(value):
        raise ValueError('nonfinite diagnostic metadata')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs, parse_constant=nonfinite)
    except (UnicodeDecodeError, RecursionError) as error:
        raise ValueError('invalid diagnostic metadata') from error


def plain_directory(path):
    for directory in (*reversed(path.parents), path):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and
                not getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0),
                'diagnostic paths require real directories')


def state_tuple(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink)


def file_identity(info):
    # Windows path and descriptor queries can expose different ctime values.
    # Keep that change observation within one API, while binding both views to
    # the same object, size, modification time and independent-file status.
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_nlink)


def open_regular(path, flags=os.O_RDONLY):
    plain_directory(path.parent)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            not getattr(before, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0),
            'diagnostic inputs must be independent regular files')
    descriptor = os.open(path, flags | getattr(os, 'O_NOFOLLOW', 0) |
                         getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
    try:
        opened = os.fstat(descriptor)
        require(file_identity(opened) == file_identity(before),
                'diagnostic input identity changed before reading')
        return descriptor, (before, opened)
    except BaseException:
        os.close(descriptor)
        raise


def read_regular(path):
    descriptor, (before, opened) = open_regular(path)
    with os.fdopen(descriptor, 'rb') as source:
        raw = source.read(LIMIT + 1)
        require(len(raw) <= LIMIT and len(raw) == before.st_size,
                'diagnostic input exceeds its size limit or changed size')
        require(state_tuple(os.fstat(source.fileno())) == state_tuple(opened) and
                state_tuple(path.lstat()) == state_tuple(before),
                'diagnostic input changed while reading')
    return raw


def read_object(path):
    value = json_value(read_regular(path))
    require(isinstance(value, dict), 'diagnostic owner metadata must be an object')
    return value


def utc_timestamp(value):
    require(isinstance(value, str), 'diagnostic timestamp must be a string')
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(parsed.tzinfo is not None and parsed.utcoffset() == timezone.utc.utcoffset(parsed),
            'diagnostic timestamp must identify UTC')


@contextmanager
def owner_lock(state):
    descriptor, _ = open_regular(state / 'checkout.lock', os.O_RDWR)
    with os.fdopen(descriptor, 'r+b', buffering=0) as handle:
        require(os.fstat(handle.fileno()).st_size >= 1, 'diagnostic owner lock is not initialized')
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == 'nt':
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def without(record, names):
    return {key: value for key, value in record.items() if key not in names}


def record_digest(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=True).encode('ascii')).hexdigest()


def owner_pair(latest, recovered):
    for record in (latest, recovered):
        identity = record.get('id')
        require(type(record.get('schema')) is int and record['schema'] == 2 and
                isinstance(identity, str) and re.fullmatch(r'[0-9a-f]{32}', identity) and
                record.get('status') in TERMINAL and type(record.get('validate')) is bool and
                'active_step' not in record and record.get('preview') is not True and
                record.get('source_snapshot') == '.local-validation/work/' + identity and
                isinstance(record.get('source_manifest_sha256'), str) and
                re.fullmatch(r'[0-9a-f]{64}', record['source_manifest_sha256']) and
                isinstance(record.get('gradle_arguments'), list),
                'legacy diagnostics require an exact terminal owner record')
        require(('matrix_diagnostics_export' not in record or
                 record['matrix_diagnostics_export'] in CAPABILITIES) and
                'raw_output_move_pending' not in record,
                'diagnostic export cannot interpret an unsupported helper capability or pending move')
        if record['status'] == 'validated':
            require(record.get('validated_bundle') == '.local-validation/validated/' + identity,
                    'legacy validated diagnostics identify a different committed bundle')
        utc_timestamp(record.get('started_at_utc'))
        if 'finished_at_utc' in record:
            utc_timestamp(record['finished_at_utc'])
        if 'journal_update_pending' in record:
            require(record['journal_update_pending'] is True and
                    isinstance(record.get('journal_predecessor_sha256'), str) and
                    re.fullmatch(r'[0-9a-f]{64}', record['journal_predecessor_sha256']),
                    'diagnostic journal witness is invalid')
    immutable = ('id', 'validate', 'started_at_utc', 'source_snapshot', 'source_manifest_sha256',
                 'gradle_arguments', 'last_committed_bundle', 'status', 'matrix_diagnostics_export')
    require(all(latest.get(key) == recovered.get(key) for key in immutable),
            'diagnostic owner records identify different attempts or sources')
    require('quarantined_matrix_diagnostics' not in latest or
            recovered.get('quarantined_matrix_diagnostics') == latest['quarantined_matrix_diagnostics'],
            'diagnostic reconciliation cannot discard or change quarantined evidence')
    public, retained = without(latest, BOOKKEEPING), without(recovered, BOOKKEEPING)
    exact = latest == recovered or (recovered.get('journal_update_pending') is True and retained == latest)
    witnessed = (recovered.get('journal_update_pending') is True and
                 recovered.get('journal_predecessor_sha256') == record_digest(latest))
    allowed = RETENTION | {'finished_at_utc', 'recovery_directory', 'bookkeeping_warnings'}
    witnessed = witnessed and without(public, allowed) == without(retained, allowed)
    legacy_retention = (latest.get('matrix_diagnostics_export') in (None, 'checked-v1') and
                        'journal_predecessor_sha256' not in latest and
                        'journal_predecessor_sha256' not in recovered and
                        latest.get('matrix_diagnostics_retention_pending') is True and
                        recovered.get('matrix_diagnostics_retention_pending') is not True and
                        isinstance(recovered.get('retained_matrix_diagnostics'), list) and
                        without(public, RETENTION) == without(retained, RETENTION))
    require(exact or witnessed or legacy_retention, 'diagnostic owner records have no exact transition witness')
    return retained


def check_step(root, attempt, reference):
    require(isinstance(reference, dict) and set(reference) == {'completion_relative'} and
            isinstance(reference['completion_relative'], str) and
            re.fullmatch('recovery/' + attempt['id'] + r'/step-[0-9a-f]{32}\.json',
                         reference['completion_relative']), 'diagnostic cleanup reference is invalid')
    proof = read_object(root / '.local-validation' / reference['completion_relative'])
    require(set(proof) == {'schema', 'status', 'supervisor_pid', 'worker_pid',
                           'worker_returncode', 'completed_at_utc'} and
            type(proof.get('schema')) is int and proof['schema'] == 1 and
            proof.get('status') == 'stopped-and-reaped' and
            type(proof.get('supervisor_pid')) is int and proof['supervisor_pid'] > 0,
            'diagnostic cleanup proof is invalid')
    worker, code = proof['worker_pid'], proof['worker_returncode']
    require((worker is None and code is None) or
            (type(worker) is int and worker > 0 and type(code) is int),
            'diagnostic worker cleanup is unconfirmed')
    utc_timestamp(proof['completed_at_utc'])
    return proof


def validate_diagnostic(raw):
    value = json_value(raw)
    require(isinstance(value, dict) and set(value) == {'schema', 'messages'} and
            type(value.get('schema')) is int and value['schema'] == 1 and
            isinstance(value.get('messages'), list) and value['messages'] and
            all(isinstance(message, dict) and set(message) == {'stream', 'message'} and
                message.get('stream') in ('stdout', 'stderr') and isinstance(message.get('message'), str)
                for message in value['messages']), 'retained diagnostic must be a complete producer record')


def retained_entries(root, attempt):
    inventory = attempt.get('retained_matrix_diagnostics')
    require(isinstance(inventory, list) and 0 < len(inventory) <= MAX_DIAGNOSTICS,
            'retained diagnostic inventory is empty or invalid')
    prefix = '.local-validation/recovery/' + attempt['id'] + '/mixin-matrix/'
    entries, names, total = [], set(), 0
    for row in inventory:
        require(isinstance(row, dict) and set(row) == {'path', 'sha256'} and
                isinstance(row['path'], str) and isinstance(row['sha256'], str) and
                re.fullmatch(r'[0-9a-f]{64}', row['sha256']), 'invalid retained diagnostic inventory row')
        require(row['path'].startswith(prefix), 'retained diagnostic belongs to another attempt')
        name = row['path'][len(prefix):]
        require(re.fullmatch(r'diagnostics-[A-Za-z0-9_.-]+\.json', name) and name not in names,
                'retained diagnostic path or filename is invalid')
        raw = read_regular(root / row['path'])
        require(hashlib.sha256(raw).hexdigest() == row['sha256'], 'retained diagnostic digest differs')
        validate_diagnostic(raw)
        total += len(raw)
        require(total <= MAX_TOTAL_BYTES, 'retained diagnostic inventory exceeds its byte limit')
        entries.append((name, raw))
        names.add(name)
    return entries


def verify_quarantined_entries(root, attempt):
    """Preserve malformed originals and copies without selecting them for upload."""
    inventory = attempt.get('quarantined_matrix_diagnostics')
    require(isinstance(inventory, list) and 0 < len(inventory) <= MAX_DIAGNOSTICS,
            'quarantined diagnostic inventory is empty or invalid')
    prefix = '.local-validation/recovery/' + attempt['id'] + '/mixin-matrix-quarantine/'
    source_prefix = attempt['source_snapshot'] + '/.local-validation/mixin-matrix/'
    names, total = set(), 0
    for row in inventory:
        require(isinstance(row, dict) and set(row) == {'path', 'source_path', 'bytes', 'sha256', 'classification'} and
                isinstance(row['path'], str) and row['path'].startswith(prefix) and
                isinstance(row['sha256'], str) and re.fullmatch(r'[0-9a-f]{64}', row['sha256']) and
                type(row['bytes']) is int and 0 <= row['bytes'] <= LIMIT and
                row['classification'] == 'invalid-producer-record',
                'quarantined diagnostic inventory row is invalid')
        name = row['path'][len(prefix):]
        require(re.fullmatch(r'diagnostics-[A-Za-z0-9_.-]+\.json', name) and name not in names and
                row['source_path'] == source_prefix + name, 'quarantined diagnostic path is invalid')
        original, copied = read_regular(root / row['source_path']), read_regular(root / row['path'])
        require(original == copied and len(original) == row['bytes'] and
                hashlib.sha256(original).hexdigest() == row['sha256'],
                'quarantined diagnostic bytes differ')
        try:
            validate_diagnostic(original)
        except ValueError:
            pass
        else:
            raise ValueError('quarantined diagnostic unexpectedly contains a complete producer record')
        total += len(original)
        require(total <= MAX_TOTAL_BYTES, 'quarantined diagnostics exceed their byte limit')
        names.add(name)


def pending_workspace_entries(root, attempt):
    """Read proved pending diagnostic data without repairing its retained copy."""
    require(attempt.get('matrix_diagnostics_export') in CAPABILITIES and
            attempt.get('matrix_diagnostics_retention_pending') is True and
            attempt.get('matrix_recovery_pending') is not True,
            'workspace diagnostics require a settled supported pending owner')
    directory = root / attempt['source_snapshot'] / '.local-validation' / 'mixin-matrix'
    plain_directory(directory)
    names = []
    with os.scandir(directory) as scanned:
        for entry in scanned:
            names.append(entry.name)
            require(len(names) <= MAX_DIAGNOSTICS + 16,
                    'workspace diagnostic directory exceeds its member limit')
    require(not any(name in ('active.json', 'observation-failed.json') or
                    re.fullmatch(r'observed\.json\.[0-9a-f]{32}\.tmp', name) for name in names),
            'workspace matrix recovery remains unresolved')
    entries, total = [], 0
    for name in sorted(names):
        if not (name.startswith('diagnostics-') and name.endswith('.json')):
            continue
        require(re.fullmatch(r'diagnostics-[A-Za-z0-9_.-]+\.json', name),
                'workspace diagnostic filename is invalid')
        raw = read_regular(directory / name)
        total += len(raw)
        require(total <= MAX_TOTAL_BYTES, 'workspace diagnostics exceed their byte limit')
        try:
            validate_diagnostic(raw)
        except ValueError:
            # Parsed invalidity is not an uploadable record. Its original
            # bytes stay in place; read/identity failures are never skipped.
            continue
        entries.append((name, raw))
        require(len(entries) <= MAX_DIAGNOSTICS, 'workspace diagnostic inventory exceeds its member limit')
    require(entries, 'workspace contains no complete diagnostic records')
    return entries


def verify_source(root, source_kind, manifest, *, validated=False):
    script = Path(__file__).resolve().with_name('verify_dependency_snapshot_source.py')
    require(script.parent != root and root not in script.parents,
            'diagnostic verifier must be loaded outside the checkout')
    read_regular(script)
    command = [sys.executable, '-I', str(script), '--project-root', str(root),
               '--source-kind', source_kind, '--source-manifest', str(manifest)]
    if validated:
        command.append('--build-receipt')
    command.append('--diagnostic-source-digest')
    completed = subprocess.run(command, check=True, timeout=120, stdout=subprocess.PIPE)
    records = [json_value(line) for line in completed.stdout.splitlines() if line.strip()]
    require(len(records) == 2 and all(isinstance(row, dict) for row in records),
            'diagnostic source verifier returned an invalid result')
    boundary, result = records
    require(set(result) == {'diagnostic_source'} and isinstance(result['diagnostic_source'], dict),
            'diagnostic source verifier omitted its verified inventory digest')
    binding = result['diagnostic_source']
    require(set(binding) == {'schema', 'source_sha', 'source_tree', 'source_manifest_sha256',
                            'local_source_manifest_sha256'} and type(binding['schema']) is int
            and binding['schema'] == 1 and
            all(binding[name] == boundary.get(name) for name in
                ('source_sha', 'source_tree', 'source_manifest_sha256')) and
            isinstance(binding['local_source_manifest_sha256'], str) and
            re.fullmatch(r'[0-9a-f]{64}', binding['local_source_manifest_sha256']),
            'diagnostic source digest does not match its verified boundary')
    return binding['local_source_manifest_sha256']


def check_export_inventory(directory, entries):
    plain_directory(directory)
    with os.scandir(directory) as scanned:
        actual = {entry.name for entry in scanned}
    require(actual == {name for name, _ in entries}, 'diagnostic export inventory differs')
    for name, raw in entries:
        require(read_regular(directory / name) == raw, 'exported diagnostic bytes differ')
    with os.scandir(directory) as scanned:
        final_names = {entry.name for entry in scanned}
    require(final_names == {name for name, _ in entries}, 'diagnostic export inventory differs')



def export_entries(root, parent, entries):
    require(parent.is_absolute() and '..' not in parent.parts and
            not any(character in str(parent) for character in '\r\n[]*?') and
            not any('\\' in part for part in parent.parts[1:]), 'unsafe diagnostic export parent')
    plain_directory(parent)
    parent = parent.resolve(strict=True)
    require(not any(character in str(parent) for character in '\r\n[]*?') and
            not any('\\' in part for part in parent.parts[1:]), 'unsafe diagnostic export parent')
    require(parent != root and root not in parent.parents, 'diagnostic export must be outside the checkout')
    container = Path(tempfile.mkdtemp(prefix='legacy-matrix-diagnostics-', dir=parent))
    staging = container / 'staging'
    staging.mkdir()
    for name, raw in entries:
        with (staging / name).open('xb') as output:
            require(output.write(raw) == len(raw), 'diagnostic export write was incomplete')
            output.flush()
            os.fsync(output.fileno())
        require(read_regular(staging / name) == raw, 'staged diagnostic bytes differ')
    check_export_inventory(staging, entries)
    destination = container / 'files'
    # A new private container owns both names. Never retry or remove an
    # uncertain publication; only a successful rename exposes an output path.
    os.rename(staging, destination)
    check_export_inventory(destination, entries)
    return destination


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, required=True)
    parser.add_argument('--source-kind', choices=('head', 'merge'), required=True)
    parser.add_argument('--source-manifest', type=Path, required=True)
    parser.add_argument('--export-parent', type=Path, required=True)
    arguments = parser.parse_args(argv)
    root = arguments.project_root.resolve(strict=True)
    state = root / '.local-validation'
    output_path = os.environ.get('GITHUB_OUTPUT')
    require(output_path, 'diagnostic export requires an Actions output file')
    with owner_lock(state):
        latest = read_object(state / 'latest-attempt.json')
        identity = latest.get('id')
        require(isinstance(identity, str) and re.fullmatch(r'[0-9a-f]{32}', identity),
                'invalid diagnostic owner identity')
        recovered = read_object(state / 'recovery' / identity / 'attempt.json')
        attempt = owner_pair(latest, recovered)
        digest = verify_source(root, arguments.source_kind, arguments.source_manifest,
                               validated=attempt['status'] == 'validated')
        require(attempt['source_manifest_sha256'] == digest,
                'retained diagnostics source differs from the current verified checkout')
        if 'quarantined_matrix_diagnostics' in attempt:
            verify_quarantined_entries(root, attempt)
        terminal_build_cleanup = attempt['status'] == 'candidate-built' and attempt['validate'] is False
        for record in (latest, recovered):
            if 'pending_step_completion' in record:
                check_step(root, attempt, record['pending_step_completion'])
            transition = record.get('raw_output_transition', {})
            require(isinstance(transition, dict), 'invalid diagnostic output transition')
            if 'build_step' in transition:
                proof = check_step(root, attempt, transition['build_step'])
            else:
                proof = None
            if record['status'] == 'candidate-built':
                require(record['validate'] is False and proof is not None and proof['worker_pid'] is not None and
                        proof['worker_returncode'] == 0, 'candidate diagnostics lack successful worker proof')
        workspace_fallback = (attempt.get('matrix_diagnostics_export') in CAPABILITIES and
                              attempt.get('matrix_diagnostics_retention_pending') is True and
                              attempt.get('retained_matrix_diagnostics', []) == [])
        if workspace_fallback:
            # An old terminal journal can omit the last step reference. Never
            # infer cleanup by enumerating unrelated receipt files or by the
            # absence of an active marker. Preserve such a refusal explicitly.
            require(terminal_build_cleanup or attempt['status'] == 'validated',
                    'pending workspace diagnostics lack terminal build cleanup or a committed validation bundle')
            entries = pending_workspace_entries(root, attempt)
        else:
            entries = retained_entries(root, attempt)
        destination = export_entries(root, arguments.export_parent, entries)
        require(read_object(state / 'latest-attempt.json') == latest and
                read_object(state / 'recovery' / identity / 'attempt.json') == recovered,
                'diagnostic owner records changed during export')
        if workspace_fallback:
            require(pending_workspace_entries(root, attempt) == entries,
                    'pending workspace diagnostics changed during export')
        if 'quarantined_matrix_diagnostics' in attempt:
            verify_quarantined_entries(root, attempt)
        check_export_inventory(destination, entries)
        with Path(output_path).open('a', encoding='utf-8', newline='\n') as output:
            # Every selected absolute path is single-line and glob-free. A
            # later directory addition cannot become a new upload selection.
            # Existing selected bytes still require downloaded-byte validation.
            delimiter = 'TPRM_CHECKED_MATRIX_DIAGNOSTIC_FILES'
            paths = [str(destination / name) for name, _ in entries]
            require(paths and delimiter not in paths, 'diagnostic upload selection is empty or ambiguous')
            output.write('matrix_diagnostics<<' + delimiter + '\n' +
                         '\n'.join(paths) + '\n' + delimiter + '\n')
    print(json.dumps({'legacy_retained_diagnostics': {'attempt_id': identity, 'files': len(entries),
                     'source_manifest_sha256': digest, 'workspace_fallback': workspace_fallback,
                     'security_or_game_acceptance': False}}, sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print('Retained matrix diagnostic export failed: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
