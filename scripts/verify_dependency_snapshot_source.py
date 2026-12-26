#!/usr/bin/env python3
"""Bind CI build inputs and read-only dependency generation to event commits."""
import argparse
from contextlib import ExitStack, contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+')
SHA = re.compile(r'[0-9a-f]{40}')
MAX_JSON = 8 * 1024 * 1024
REPORT_PATH = Path('dependency-graph-reports/ci-dependency-graph.json')
BUILD_REPORT_NAMES = ('mixin-target.txt', 'mod-jar.txt')
MAX_SOURCE_FILES = 32768
MAX_SOURCE_BYTES = 512 * 1024 * 1024
GENERATED_DIRECTORIES = frozenset(('.gradle', '.gradle-local', 'build',
                                   '.local-validation', 'dependency-graph-reports'))
# This repository's committed checkout contract is deliberately exact. Do not
# execute filters or consult mutable index, local, global or nested attributes
# to excuse changed source bytes. Unknown attribute contracts remain strict.
BAT_CRLF_ATTRIBUTES = (b'* text=auto eol=lf\n*.bat text eol=crlf\n'
                       b'gradlew text eol=lf\n*.jar binary\n')
BAT_RAW_WRAPPER_ATTRIBUTES = BAT_CRLF_ATTRIBUTES + b'gradlew.bat -text\n'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate source metadata key')
        result[key] = value
    return result


def read_json(path, *, retain_bytes=False):
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON, 'source metadata exceeds byte limit')
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs)
    require(isinstance(value, dict), 'source metadata must be an object')
    return (value, raw) if retain_bytes else value


def expected_source(event, environment):
    repository = environment.get('GITHUB_REPOSITORY', '')
    require(isinstance(repository, str) and REPOSITORY.fullmatch(repository) and
            repository.split('/')[1] not in ('.', '..'),
            'invalid dependency source repository')
    require(event.get('repository', {}).get('full_name') == repository,
            'dependency source repository mismatch')
    kind = environment.get('GITHUB_EVENT_NAME')
    ref = environment.get('GITHUB_REF', '')
    if kind == 'pull_request':
        pull = event.get('pull_request', {})
        number = event.get('number')
        require(type(number) is int and number > 0 and pull.get('number') == number,
                'invalid pull request identity')
        require(ref == 'refs/pull/' + str(number) + '/merge',
                'pull request event ref mismatch')
        require(pull.get('base', {}).get('repo', {}).get('full_name') == repository,
                'pull request base repository mismatch')
        sha = pull.get('head', {}).get('sha', '')
    else:
        require(kind in ('push', 'workflow_dispatch'), 'unsupported dependency producer event')
        prefixes = ('refs/heads/',) if kind == 'push' else ('refs/heads/', 'refs/tags/')
        require(isinstance(ref, str) and any(ref.startswith(prefix) and len(ref) > len(prefix)
                                            for prefix in prefixes),
                'dependency producer requires a branch ref' if kind == 'push' else
                'manual dependency producer requires a branch or tag ref')
        sha = environment.get('GITHUB_SHA', '')
        if kind == 'push':
            require(event.get('after') == sha and event.get('ref') == ref,
                    'push event source mismatch')
    require(isinstance(sha, str) and SHA.fullmatch(sha) and sha != '0' * 40,
            'invalid dependency source commit')
    return sha, ref


def runner_git(root, environment):
    """Select the installed runner executable without searching the checkout."""
    local = environment.get('LOCAL_VALIDATION_GIT')
    require(not local or environment.get('GITHUB_ACTIONS') != 'true',
            'local Git override is not permitted in GitHub Actions')
    if local:
        candidate = Path(local)
    elif os.name == 'nt':
        candidate = Path(environment.get('ProgramFiles') or environment.get('PROGRAMFILES', '')) / 'Git/bin/git.exe'
    else:
        candidate = Path('/usr/bin/git')
    require(candidate.is_absolute(), 'runner Git must have an absolute installed path')
    executable = candidate.resolve(strict=True)
    root = Path(root).resolve()
    require(executable.is_file() and os.access(executable, os.X_OK) and
            executable != root and root not in executable.parents,
            'runner Git must be installed outside the project checkout')
    return str(executable)


def git(root, environment, *arguments, input=None):
    # Only inspect local objects. Inherited selectors and replacement objects
    # cannot change which checkout this command verifies.
    root = Path(root).resolve()
    env = {key: value for key, value in environment.items() if not key.upper().startswith('GIT_')}
    env.update(GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0',
               GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
    return subprocess.run([runner_git(root, environment), '--no-replace-objects', '-c', 'core.fsmonitor=false',
                           '-c', 'core.untrackedCache=false', '-C', str(root), *arguments],
                          input=input, env=env, check=True, capture_output=True, timeout=60).stdout


def actual_head(root, environment):
    root = Path(root).resolve()
    worktree = os.fsdecode(git(root, environment, 'rev-parse', '--show-toplevel')).rstrip('\r\n')
    require(Path(worktree).resolve() == root,
            'dependency project root must be the exact Git worktree root')
    value = git(root, environment, 'rev-parse', '--verify', 'HEAD^{commit}').decode('ascii').strip()
    require(SHA.fullmatch(value) is not None, 'invalid checked-out commit identity')
    return value


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')


def source_inventory(root, environment, source):
    """Check persisted checkout inputs against Git objects, without clean filters.

    This observes the source at a boundary. A same-account process can modify
    and restore inputs between observations; this is not a sandbox attestation.
    Generated output/cache directories are outside this tracked-source claim.
    """
    root = Path(root).resolve()
    tree = git(root, environment, 'rev-parse', '--verify', source + '^{tree}').decode('ascii').strip()
    require(SHA.fullmatch(tree) is not None, 'invalid dependency source tree')
    records = git(root, environment, 'ls-tree', '-rz', '--full-tree', source).split(b'\0')
    require(records[-1] == b'' and len(records) <= MAX_SOURCE_FILES + 1,
            'invalid or oversized dependency source inventory')
    entries = []
    for record in records[:-1]:
        metadata, raw_path = record.split(b'\t', 1)
        mode, kind, blob = metadata.decode('ascii').split()
        path = os.fsdecode(raw_path)
        require(kind == 'blob' and mode in ('100644', '100755') and SHA.fullmatch(blob),
                'dependency source contains a non-regular Git entry')
        require(path and not path.startswith('/') and
                all(part not in ('', '.', '..', '.git') for part in path.split('/')),
                'invalid dependency source path')
        entries.append({'path': path, 'mode': mode, 'git_blob': blob})
    requests = ''.join(entry['git_blob'] + '\n' for entry in entries).encode('ascii')
    sizes = git(root, environment, 'cat-file', '--batch-check', input=requests).decode('ascii').splitlines()
    require(len(sizes) == len(entries), 'dependency source blob inventory mismatch')
    total = 0
    for entry, row in zip(entries, sizes):
        blob, kind, size = row.split()
        require(blob == entry['git_blob'] and kind == 'blob' and size.isdecimal(),
                'invalid dependency source blob metadata')
        entry['bytes'] = int(size)
        total += entry['bytes']
    require(total <= MAX_SOURCE_BYTES, 'dependency source exceeds byte limit')
    attributes = [entry for entry in entries if Path(entry['path']).name == '.gitattributes']
    bat_contract = b''
    if (len(attributes) == 1 and attributes[0]['path'] == '.gitattributes' and
            attributes[0]['bytes'] in (len(BAT_CRLF_ATTRIBUTES), len(BAT_RAW_WRAPPER_ATTRIBUTES))):
        bat_contract = git(root, environment, 'cat-file', 'blob', attributes[0]['git_blob'])
    bat_crlf = bat_contract in (BAT_CRLF_ATTRIBUTES, BAT_RAW_WRAPPER_ATTRIBUTES)
    # No --filters or --textconv: repository configuration cannot execute a
    # helper or turn changed working bytes into an apparently matching blob.
    blobs = git(root, environment, 'cat-file', '--batch', input=requests)
    offset = 0
    for entry in entries:
        newline = blobs.index(b'\n', offset)
        expected_header = f'{entry["git_blob"]} blob {entry["bytes"]}'.encode('ascii')
        require(blobs[offset:newline] == expected_header, 'dependency source blob header mismatch')
        offset = newline + 1
        expected = blobs[offset:offset + entry['bytes']]
        offset += entry['bytes']
        require(blobs[offset:offset + 1] == b'\n', 'dependency source blob delimiter mismatch')
        offset += 1
        path = root / entry['path']
        require(path.resolve() == path, 'dependency source path traverses a symbolic link')
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode), 'dependency source must remain a regular file')
        executable = bool(info.st_mode & 0o111)
        if os.name != 'nt':
            require((bool(info.st_mode & stat.S_IXUSR) if entry['mode'] == '100755' else not executable),
                    'dependency source executable mode mismatch: ' + entry['path'])
        convert_batch = (bat_crlf and entry['path'].endswith('.bat') and b'\0' not in expected and
                         (bat_contract == BAT_CRLF_ATTRIBUTES or
                          entry['path'].rsplit('/', 1)[-1] != 'gradlew.bat'))
        converted = expected.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n') if convert_batch else expected
        with path.open('rb') as stream:
            actual = stream.read(max(len(expected), len(converted)) + 1)
        require(actual in (expected, converted),
                'dependency source bytes differ from event commit: ' + entry['path'])
        entry['sha256'] = hashlib.sha256(expected).hexdigest()
        entry['checkout_bytes'] = len(actual)
        entry['checkout_sha256'] = hashlib.sha256(actual).hexdigest()
        entry['checkout_conversion'] = 'none' if actual == expected else 'committed-bat-crlf'
        # Receipt comparison must consume this exact boundary observation,
        # including the Windows filesystem's executable flag convention.
        entry['checkout_executable'] = executable
    require(offset == len(blobs), 'dependency source blob collection has trailing data')
    tracked = {entry['path'] for entry in entries}
    def scan_error(error):
        raise error
    for directory, children, files in os.walk(root, followlinks=False, onerror=scan_error):
        relative = Path(directory).relative_to(root)
        retained = []
        for name in children:
            path = Path(directory) / name
            parts = (*relative.parts, name)
            if parts == ('.git',):
                continue
            require(not path.is_symlink(), 'dependency checkout contains a symbolic-link directory')
            if ((len(parts) == 1 and name in GENERATED_DIRECTORIES) or name == '__pycache__'):
                continue
            retained.append(name)
        children[:] = retained
        for name in files:
            path = Path(directory) / name
            relative_file = path.relative_to(root).as_posix()
            if relative_file == '.git':
                continue  # Linked-worktree control file, already checked by Git.
            require(relative_file in tracked, 'untracked dependency input: ' + relative_file)
    return tree, entries


def merge_source(root, event, environment):
    """Authenticate the current PR merge tree after this run's head builds."""
    head, ref = expected_source(event, environment)
    require(environment.get('GITHUB_EVENT_NAME') == 'pull_request',
            'merge integration requires a pull request event')
    require(environment.get('EXACT_HEAD_BUILD_RESULT') == 'success',
            'merge integration requires successful exact-head builds from this workflow run')
    pull = event['pull_request']
    base = pull.get('base', {}).get('sha', '')
    merge = environment.get('GITHUB_SHA', '')
    for value in (base, merge):
        require(isinstance(value, str) and SHA.fullmatch(value) and value != '0' * 40,
                'invalid pull request merge or base commit')
    # Actions binds GITHUB_SHA to the event merge-ref commit. The webhook's
    # supplementary merge_commit_sha describes asynchronous PR mergeability
    # metadata. Retain it as an observation, not as this run's commit selector.
    # The actual checkout and ordered event base/head parents remain mandatory.
    # https://docs.github.com/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request
    reported_merge = pull.get('merge_commit_sha')
    require(reported_merge is None or (isinstance(reported_merge, str) and
            SHA.fullmatch(reported_merge) and reported_merge != '0' * 40),
            'invalid supplemental pull request merge commit')
    raw = git(root, environment, 'cat-file', 'commit', merge)
    headers = raw.split(b'\n\n', 1)[0].splitlines()
    parents = [line.removeprefix(b'parent ').decode('ascii')
               for line in headers if line.startswith(b'parent ')]
    require(parents == [base, head], 'pull request merge parents differ from the event base and head')
    trees = {}
    for role, value in (('merge', merge), ('base', base), ('head', head)):
        tree = git(root, environment, 'rev-parse', '--verify', value + '^{tree}').decode('ascii').strip()
        require(SHA.fullmatch(tree), 'invalid pull request ' + role + ' tree')
        trees[role + '_tree'] = tree
    return {'merge_sha': merge, 'base_sha': base, 'head_sha': head, 'event_ref': ref,
            'event_merge_commit_sha': reported_merge,
            **trees, 'head_tree_equal': trees['merge_tree'] == trees['head_tree'],
            'exact_head_build_result': 'success'}


def artifact_glob_syntax(path):
    # Windows separators belong to the parsed anchor/component boundaries.
    # A backslash inside a POSIX component is instead a literal glob escape.
    return (any(character in str(path) for character in '[]*?') or
            any('\\' in component for component in path.parts[1:]))


def artifact_destination(root, path, *, snapshot=False, report_name=None):
    """Check a fixed external destination before observing source or receipts."""
    path = Path(path)
    require(report_name is None or not snapshot and report_name in BUILD_REPORT_NAMES,
            'invalid build report destination')
    filename = report_name if report_name is not None else (REPORT_PATH.name if snapshot else 'selected-artifact.jar')
    require(path.is_absolute() and path.name == filename and
            (not snapshot or path.parent.name == REPORT_PATH.parent.name) and
            '..' not in path.parts and '\n' not in str(path) and '\r' not in str(path),
            ('dependency snapshot requires its absolute report destination' if snapshot else
             'build artifact requires an absolute selected-artifact.jar destination'))
    require(not artifact_glob_syntax(path),
            'build artifact destination must not contain glob metacharacters')
    for directory in (*reversed(path.parent.parents), path.parent):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and
                not getattr(info, 'st_file_attributes', 0) &
                getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0),
                'build artifact destination requires real directories')
    path = path.parent.resolve(strict=True) / path.name
    require(not artifact_glob_syntax(path),
            'resolved build artifact destination must not contain glob metacharacters')
    root = Path(root).resolve()
    require(path != root and root not in path.parents,
            'build artifact destination must be outside the project checkout')
    try:
        path.lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError('build artifact destination already exists')
    info = path.parent.stat()
    return {'root': root, 'path': path, 'parent_identity': (info.st_dev, info.st_ino)}


def artifact_file_state(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class ArtifactCleanupUnconfirmed(ValueError):
    """Portable pathname deletion cannot condition removal on an open identity."""


@contextmanager
def artifact_write_exclusion(stream):
    """Exclude content writers while verifying and publishing this open file.

    Timestamp comparisons cannot prove that an already-read chunk stayed
    unchanged. Linux read leases reject existing writers and make a pending
    or forced break observable through F_GETLEASE. Windows reopens the exact
    retained object with a sharing mode that excludes writers and deletion.
    Neither guard attests bytes after its lifetime; downloads still need the
    recorded digest. Unsupported filesystems or a lost guard fail closed.
    """
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes
        import msvcrt

        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        reopen = kernel.ReOpenFile
        reopen.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD)
        reopen.restype = wintypes.HANDLE
        close = kernel.CloseHandle
        close.argtypes = (wintypes.HANDLE,)
        close.restype = wintypes.BOOL
        # ReOpenFile binds the original object, not another pathname lookup.
        # GENERIC_READ, FILE_SHARE_READ: no write or delete sharing.
        # https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile
        handle = reopen(msvcrt.get_osfhandle(stream.fileno()), 0x80000000, 0x00000001, 0)
        if handle == ctypes.c_void_p(-1).value:
            raise ValueError('build artifact write exclusion unavailable') from ctypes.WinError(ctypes.get_last_error())

        def check():
            # The retained handle's sharing restrictions last until close.
            pass

        def release():
            if not close(handle):
                raise ctypes.WinError(ctypes.get_last_error())
    elif sys.platform == 'linux':
        import fcntl
        import signal

        require(all(hasattr(fcntl, name) for name in ('F_SETSIG', 'F_SETLEASE', 'F_GETLEASE')) and
                signal.getsignal(signal.SIGURG) in (signal.SIG_DFL, signal.SIG_IGN),
                'build artifact write exclusion unavailable')
        descriptor = stream.fileno()
        try:
            # SIGURG is ignored by default. Select it on this descriptor only;
            # do not alter a process-wide signal handler or mask. The lease
            # state, not delivery of a signal, is the authoritative check.
            fcntl.fcntl(descriptor, fcntl.F_SETSIG, signal.SIGURG)
            fcntl.fcntl(descriptor, fcntl.F_SETLEASE, fcntl.F_RDLCK)
        except OSError as error:
            raise ValueError('build artifact write exclusion unavailable') from error

        def check():
            # A pending break already returns F_UNLCK, even if the kernel is
            # still blocking the writer. Do not reacquire a broken lease.
            # https://man7.org/linux/man-pages/man2/F_GETLEASE.2const.html
            require(fcntl.fcntl(descriptor, fcntl.F_GETLEASE) == fcntl.F_RDLCK,
                    'build artifact write exclusion was lost')

        def release():
            fcntl.fcntl(descriptor, fcntl.F_SETLEASE, fcntl.F_UNLCK)
    else:
        raise ValueError('build artifact write exclusion unavailable')
    failure = None
    try:
        check()
        yield check
        check()
    except BaseException as error:
        failure = error
        raise
    finally:
        try:
            release()
        except BaseException as error:
            if failure is None:
                raise
            failure.artifact_write_exclusion_cleanup_error = error


def glob_safe_temporary_directory(*, prefix='artifact-export-tests-'):
    """Allocate a private directory on a usable glob-safe existing ancestor.

    Validation's positive export fixtures and their capability probe use this
    same selection. The working directory provides an independent fallback
    when every writable configured-temp ancestor has a glob-bearing name.
    """
    configured = Path(tempfile.gettempdir()).resolve(strict=True)
    working = Path.cwd().resolve(strict=True)
    visited = set()
    for parent in (configured, *configured.parents, working, *working.parents):
        if (parent in visited or any(character in str(parent) for character in '\r\n[]*?')
                or any('\\' in part for part in parent.parts[1:])):
            continue
        visited.add(parent)
        try:
            return tempfile.TemporaryDirectory(prefix=prefix, dir=parent)
        except OSError as error:
            if error.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
                raise
    raise OSError('positive export tests require a writable glob-safe temporary directory')


def preflight_artifact_write_exclusion():
    """Probe both native controls' temp volume and positive exports' selected volume.

    Process-containment support does not establish either filesystem capability.
    No checkout output or journal is moved by these bounded probes.
    """
    factories = (lambda: tempfile.TemporaryDirectory(prefix='artifact-exclusion-preflight-'),
                 lambda: glob_safe_temporary_directory(prefix='artifact-export-preflight-'))
    for factory in factories:
        with factory() as temporary:
            path = Path(temporary) / 'probe.bin'
            path.write_bytes(b'artifact write exclusion preflight\n')
            with path.open('rb') as stream, artifact_write_exclusion(stream) as check:
                require(stream.read() == b'artifact write exclusion preflight\n',
                        'artifact write exclusion preflight bytes changed')
                check()


def link_verified_artifact(stream, temporary, destination):
    """Create a no-replace link to the file under native write exclusion."""
    if sys.platform == 'linux':
        descriptor = stream.fileno()
        # Supplying a dir_fd selects linkat with AT_SYMLINK_FOLLOW. The
        # absolute procfs path ignores the directory anchor and identifies
        # the retained inode even if the original staging name has changed.
        os.link(f'/proc/self/fd/{descriptor}', destination, src_dir_fd=descriptor, follow_symlinks=True)
    else:
        # The Windows ReOpenFile guard denies deletion of this file while
        # the staging name is used. Other hosts cannot acquire that guard.
        os.link(temporary, destination)


def export_verified_artifact(destination, stream, digest, observed, *, snapshot=False, report_name=None):
    """Copy the retained verified file, without selecting another receipt.

    The hard link is provisional and never replaces an existing destination.
    Only the returned path/digest reference represents a verified export:
    all byte, identity and native-guard checks must finish before that return.
    Linux can forcibly break a lease; a final filename by itself is therefore
    not an accepted publication. Rejection may retain that name as uncertainty.
    Same-account writers can alter files later. Acceptance must compare the
    downloaded bytes with the recorded digest.
    """
    current = artifact_destination(destination['root'], destination['path'], snapshot=snapshot,
                                   report_name=report_name)
    require(current == destination, 'build artifact destination directory changed')
    require(artifact_file_state(os.fstat(stream.fileno())) == observed,
            'verified build JAR changed before export')
    descriptor, name = tempfile.mkstemp(prefix='.selected-artifact-', suffix='.tmp',
                                        dir=destination['path'].parent)
    temporary = Path(name)
    published = None
    linked = False
    created = None
    failure = None
    try:
        with os.fdopen(descriptor, 'wb') as output:
            created = artifact_file_state(os.fstat(output.fileno()))[:2]
            stream.seek(0)
            hasher = hashlib.sha256()
            copied = 0
            while True:
                chunk = stream.read(min(1024 * 1024, observed[2] - copied + 1))
                if not chunk:
                    break
                copied += len(chunk)
                require(copied <= observed[2], 'verified build JAR grew during export')
                require(output.write(chunk) == len(chunk), 'incomplete build artifact export write')
                hasher.update(chunk)
            require(copied == observed[2] and hasher.hexdigest() == digest and
                    artifact_file_state(os.fstat(stream.fileno())) == observed,
                    'verified build JAR changed during export')
            output.flush()
            os.fsync(output.fileno())
        # Windows may finalize last-write metadata only when the writing
        # handle closes. Bind the reopened reader to the original identity,
        # then verify the staged bytes and their post-close metadata together.
        # https://learn.microsoft.com/en-us/windows/win32/sysinfo/file-times
        info = temporary.lstat()
        require(artifact_file_state(info)[:2] == created and
                stat.S_ISREG(info.st_mode) and not getattr(info, 'st_file_attributes', 0) &
                getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0), 'staged build artifact changed')
        path_state = artifact_file_state(info)
        with temporary.open('rb') as staged_stream, artifact_write_exclusion(staged_stream) as check_exclusion:
            staged = artifact_file_state(os.fstat(staged_stream.fileno()))
            # Windows Python can expose birth time through path stat's ctime
            # and change time through fstat's ctime. Retain each full state for
            # its own API; only compare compatible fields across the APIs.
            require(staged[:4] == path_state[:4] and staged[2] == copied,
                    'staged build artifact changed')
            staged_digest = hashlib.sha256()
            staged_bytes = 0
            while True:
                chunk = staged_stream.read(min(1024 * 1024, copied - staged_bytes + 1))
                if not chunk:
                    break
                staged_bytes += len(chunk)
                require(staged_bytes <= copied, 'staged build artifact grew during verification')
                staged_digest.update(chunk)
                check_exclusion()
            check_exclusion()
            require(staged_bytes == copied and staged_digest.hexdigest() == digest and
                    artifact_file_state(os.fstat(staged_stream.fileno())) == staged,
                    'staged build artifact bytes changed')
            current = artifact_destination(destination['root'], destination['path'], snapshot=snapshot,
                                           report_name=report_name)
            require(current == destination, 'build artifact destination directory changed')
            info = temporary.lstat()
            require(artifact_file_state(info) == path_state and stat.S_ISREG(info.st_mode) and
                    not getattr(info, 'st_file_attributes', 0) &
                    getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0), 'staged build artifact changed')
            check_exclusion()
            # This name is provisional until every following check succeeds.
            # A Linux lease break between this check and link is rejected below;
            # the mere presence of a final name never authorizes upload.
            link_verified_artifact(staged_stream, temporary, destination['path'])
            linked = True
            # Bind the resulting name to the retained original reader, then
            # hash the actual published bytes before exposing its path.
            # Creating a hard link can itself change ctime, so capture a new
            # post-link state and keep subsequent comparisons within each API.
            info = destination['path'].lstat()
            export_path_state = artifact_file_state(info)
            linked_state = artifact_file_state(os.fstat(staged_stream.fileno()))
            require(stat.S_ISREG(info.st_mode) and not getattr(info, 'st_file_attributes', 0) &
                    getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0) and
                    export_path_state[:4] == linked_state[:4] == staged[:4],
                    'published build artifact identity changed')
            with destination['path'].open('rb') as exported_stream:
                exported_state = artifact_file_state(os.fstat(exported_stream.fileno()))
                require(exported_state == linked_state, 'published build artifact identity changed')
                exported_digest = hashlib.sha256()
                exported_bytes = 0
                while True:
                    chunk = exported_stream.read(min(1024 * 1024, copied - exported_bytes + 1))
                    if not chunk:
                        break
                    exported_bytes += len(chunk)
                    require(exported_bytes <= copied, 'published build artifact grew during verification')
                    exported_digest.update(chunk)
                    check_exclusion()
                check_exclusion()
                require(exported_bytes == copied and exported_digest.hexdigest() == digest and
                        artifact_file_state(os.fstat(exported_stream.fileno())) == exported_state and
                        artifact_file_state(os.fstat(staged_stream.fileno())) == linked_state and
                        artifact_file_state(destination['path'].lstat()) == export_path_state,
                        'published build artifact bytes changed')
            published = {'file': destination['path'].name, 'sha256': digest, 'bytes': copied}
        return published
    except BaseException as error:
        failure = error
        raise
    finally:
        # An inode check followed by pathname unlink is not conditional
        # deletion. The namespace can change between those operations on
        # either supported platform. Keep both names untouched and report
        # unconfirmed reclamation instead of deleting a possible replacement.
        cleanup_error = ArtifactCleanupUnconfirmed('artifact namespace reclamation is unconfirmed')
        if failure is not None:
            failure.cleanup_error = cleanup_error
            failure.artifact_cleanup_unconfirmed = {
                'status': 'unconfirmed', 'retained_staging_file': temporary.name}
            if linked:
                failure.artifact_cleanup_unconfirmed['retained_export_file'] = destination['path'].name
        elif published is not None:
            # Published-byte verification remains the commit point. Retained
            # names do not authorize later cleanup or attest later file bytes.
            published['staging_cleanup_error'] = type(cleanup_error).__name__
            published['retained_staging_file'] = temporary.name


def verify_build_receipt(root, entries, *, artifact=None, report_artifacts=None):
    """Check the authoritative bundle without importing mutable project code."""
    require(report_artifacts is None or artifact is not None and
            set(report_artifacts) == set(BUILD_REPORT_NAMES),
            'report export requires the same verified JAR and both reports')
    root = Path(root).resolve()
    state = root / '.local-validation'
    latest = state / 'latest-attempt.json'
    require(latest.resolve() == latest and stat.S_ISREG(latest.lstat().st_mode),
            'latest build attempt must be a regular file')
    attempt = read_json(latest)
    identity = attempt.get('id')
    require(isinstance(identity, str) and re.fullmatch(r'[0-9a-f]{32}', identity) and
            attempt.get('validate') is True and attempt.get('status') in ('validated', 'running') and
            'active_step' not in attempt, 'latest build attempt did not finish complete validation')
    directory = state / 'validated' / identity
    path = directory / 'receipt.json'
    require(path.resolve() == path and stat.S_ISREG(path.lstat().st_mode),
            'committed build receipt must be a regular file')
    receipt, raw = read_json(path, retain_bytes=True)
    require(receipt.get('schema') == 2 and receipt.get('attempt_id') == identity and
            receipt.get('status') == 'local-code-validation-passed' and
            receipt.get('security_or_game_acceptance') is False and receipt.get('release_authorized') is False,
            'invalid committed build receipt')
    files = {entry['path']: entry['checkout_sha256'] for entry in entries}
    require(all(type(entry.get('checkout_executable')) is bool for entry in entries),
            'source inventory lacks observed executable flags')
    modes = {entry['path']: entry['checkout_executable'] for entry in entries}
    encoded = json.dumps({'files': files, 'executable': modes}, sort_keys=True, separators=(',', ':')).encode()
    expected = {'files_sha256': files, 'executable': modes,
                'manifest_sha256': hashlib.sha256(encoded).hexdigest()}
    require(receipt.get('source') == expected and
            attempt.get('source_manifest_sha256') == expected['manifest_sha256'],
            'committed build receipt source differs from the exact event source inventory')
    payload = receipt.get('files_sha256')
    require(isinstance(payload, dict) and 0 < len(payload) <= MAX_SOURCE_FILES,
            'invalid committed build payload inventory')
    actual_jars = list((directory / 'files/libs').glob('*.jar'))
    require(len(actual_jars) == 1, 'committed build receipt requires exactly one JAR')
    jar_name = actual_jars[0].relative_to(directory).as_posix()
    with ExitStack() as retained:
        jars = []
        nonblank_reports = {}
        retained_reports = {}
        for relative, digest in payload.items():
            require(isinstance(relative, str) and relative.startswith('files/') and
                    '\\' not in relative and all(part not in ('', '.', '..') for part in relative.split('/')) and
                    isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest),
                    'invalid committed build payload identity')
            file = directory / relative
            require(file.resolve() == file and stat.S_ISREG(file.lstat().st_mode),
                    'committed build payload must be a regular file')
            # Match the producer's physical glob, including native Windows
            # case rules, rather than applying a second suffix convention.
            is_jar = relative == jar_name
            hasher = hashlib.sha256()
            nonblank = False
            stream = retained.enter_context(file.open('rb'))
            observed = artifact_file_state(os.fstat(stream.fileno()))
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                hasher.update(chunk)
                nonblank = nonblank or bool(chunk.strip())
            require(hasher.hexdigest() == digest, 'committed build payload changed')
            nonblank_reports[relative] = nonblank
            report_name = relative.removeprefix('files/reports/verification/')
            is_report = (relative == 'files/reports/verification/' + report_name and
                         report_name in BUILD_REPORT_NAMES)
            if is_jar:
                jars.append((relative, digest, stream, observed))
            elif report_artifacts is not None and is_report:
                retained_reports[report_name] = (digest, stream, observed)
            else:
                stream.close()
        require(len(jars) == 1 and
                [file.relative_to(directory).as_posix() for file in (directory / 'files/libs').glob('*.jar')]
                == [jar_name] and jars[0][0] == jar_name,
                'committed build receipt requires exactly one JAR')
        reports = receipt.get('required_positive_reports')
        require(isinstance(reports, dict) and set(reports) == set(BUILD_REPORT_NAMES) and
                all('files/reports/verification/' + name in payload and
                    payload['files/reports/verification/' + name] == digest and
                    nonblank_reports['files/reports/verification/' + name]
                    for name, digest in reports.items()), 'committed build receipt lacks positive reports')
        result = {'attempt_id': identity, 'receipt_sha256': hashlib.sha256(raw).hexdigest(),
                  'source_manifest_sha256': expected['manifest_sha256'], 'jar': jars[0][0],
                  'jar_sha256': jars[0][1], 'payload_file_count': len(payload)}
        if artifact is not None:
            result['artifact_export'] = export_verified_artifact(artifact, jars[0][2], jars[0][1], jars[0][3])
        if report_artifacts is not None:
            require(set(retained_reports) == set(BUILD_REPORT_NAMES), 'verified reports are unavailable')
            result['report_exports'] = {}
            for name in BUILD_REPORT_NAMES:
                digest, stream, observed = retained_reports[name]
                result['report_exports'][name] = export_verified_artifact(
                    report_artifacts[name], stream, digest, observed, report_name=name)
        return result


def verify(root, event, environment, snapshot=None, baseline=None, *, source_kind='head'):
    source, ref = expected_source(event, environment)
    merge = None
    require(source_kind in ('head', 'merge'), 'unsupported CI source kind')
    if source_kind == 'merge':
        require(snapshot is None, 'dependency snapshots must describe the exact head source')
        merge = merge_source(root, event, environment)
        source = merge['merge_sha']
    checked_out = actual_head(root, environment)
    require(checked_out == source, 'dependency checkout must be the exact event source commit')
    tree, entries = source_inventory(root, environment, source)
    manifest = {'schema': 2, 'repository': environment['GITHUB_REPOSITORY'],
                'source_sha': source, 'source_tree': tree, 'event_ref': ref, 'files': entries}
    if baseline is not None:
        require(baseline == canonical_json(manifest),
                'dependency source manifest differs from the pre-generation baseline')
    if snapshot is not None:
        require(snapshot.get('sha') == source and snapshot.get('ref') == ref,
                'dependency snapshot SHA or event ref mismatch')
        require(isinstance(snapshot.get('manifests'), dict) and bool(snapshot['manifests']),
                'dependency snapshot contains no manifests')
    result = {'source_sha': source, 'actual_checkout_sha': checked_out, 'source_tree': tree,
            'event_ref': ref, 'snapshot_checked': snapshot is not None,
            'source_file_count': len(entries),
            'source_manifest_sha256': hashlib.sha256(canonical_json(manifest)).hexdigest(),
            'source_manifest': manifest}
    if merge is not None:
        result['merge_source'] = merge
    return result


def manifest_path(root, path):
    path = Path(path)
    require(path.name not in ('', '.', '..') and not path.is_symlink(),
            'invalid dependency source manifest path')
    path = path.parent.resolve() / path.name
    require(path != root and root not in path.parents,
            'dependency source manifest must be outside the project checkout')
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--preflight-artifact-write-exclusion', action='store_true',
                        help='probe both fixture volumes without repository verification or export')
    parser.add_argument('--project-root', type=Path, default=Path(__file__).resolve().parents[1],
                        help='exact event-source checkout, independent of this verifier location')
    parser.add_argument('--snapshot', type=Path,
                        help='also verify the generated dependency snapshot SHA and event ref')
    parser.add_argument('--snapshot-artifact', type=Path,
                        help='export the checked snapshot bytes to an external report directory')
    parser.add_argument('--source-kind', choices=('head', 'merge'), default='head',
                        help='merge mode authenticates the PR event merge commit and both parents')
    parser.add_argument('--build-receipt', action='store_true',
                        help='also verify the latest committed complete-build receipt against exact source')
    parser.add_argument('--require-merge-result', action='store_true',
                        help='require either this run\'s head-tree equivalence or a complete merged-tree receipt')
    parser.add_argument('--build-artifact', type=Path,
                        help='export the same verified receipt JAR to an external selected-artifact.jar')
    parser.add_argument('--build-report-dir', type=Path,
                        help='export both reports from the same verified receipt to an existing external directory')
    parser.add_argument('--write-merge-output', action='store_true',
                        help='append the authenticated tree_equal decision to GITHUB_OUTPUT')
    parser.add_argument('--diagnostic-source-digest', action='store_true',
                        help='emit the local-build digest of this exact verified source inventory')
    manifests = parser.add_mutually_exclusive_group()
    manifests.add_argument('--write-source-manifest', type=Path,
                           help='exclusively create a baseline outside the project before generation')
    manifests.add_argument('--source-manifest', type=Path,
                           help='require the exact retained pre-generation source baseline')
    arguments = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(arguments)
    if args.preflight_artifact_write_exclusion:
        require(arguments == ['--preflight-artifact-write-exclusion'],
                'preflight mode accepts no other arguments')
        preflight_artifact_write_exclusion()
        print(json.dumps({'artifact_write_exclusion_preflight': {
            'default_temporary_volume_checked': True,
            'positive_export_volume_checked': True}}, sort_keys=True))
        return 0
    require(not args.diagnostic_source_digest or args.source_manifest is not None and
            args.snapshot is None and args.snapshot_artifact is None and args.build_artifact is None,
            'diagnostic source digest requires an existing source baseline and no artifact export')
    require(not args.build_receipt or args.source_manifest is not None,
            'build receipt verification requires the pre-build source baseline')
    require(not args.require_merge_result or args.source_kind == 'merge' and args.source_manifest is not None,
            'merge result verification requires merge mode and the pre-build source baseline')
    require(not args.write_merge_output or args.source_kind == 'merge' and args.write_source_manifest is not None,
            'merge output requires the authenticated pre-build merge baseline')
    require(args.snapshot is None or not (args.build_receipt or args.require_merge_result),
            'dependency and build results have separate source roles')
    require(args.build_artifact is None or args.build_receipt or args.require_merge_result,
            'build artifact export requires complete build receipt verification')
    require(args.build_report_dir is None or args.build_artifact is not None,
            'build report export requires the same verified JAR export')
    require(args.snapshot_artifact is None or args.snapshot is not None and args.source_manifest is not None,
            'snapshot export requires snapshot verification and the pre-generation source baseline')
    needs_output = (args.write_merge_output or args.build_artifact is not None or
                    args.snapshot_artifact is not None)
    output_name = os.environ.get('GITHUB_OUTPUT') if needs_output else None
    require(not needs_output or output_name or
            not args.write_merge_output and os.environ.get('GITHUB_ACTIONS') != 'true',
            'GITHUB_OUTPUT is required for the requested Actions output')
    with ExitStack() as outputs:
        # Open configured output before publication. Standalone artifact export
        # needs no Actions output file and still prints its verified result.
        output = (outputs.enter_context(Path(output_name).open('a', encoding='utf-8', newline='\n'))
                  if output_name else None)
        root = args.project_root.resolve()
        artifact = (artifact_destination(root, args.build_artifact)
                    if args.build_artifact is not None else None)
        report_artifacts = ({name: artifact_destination(root, args.build_report_dir / name, report_name=name)
                             for name in BUILD_REPORT_NAMES}
                            if args.build_report_dir is not None else None)
        snapshot_artifact = (artifact_destination(root, args.snapshot_artifact, snapshot=True)
                             if args.snapshot_artifact is not None else None)
        event = read_json(os.environ['GITHUB_EVENT_PATH'])
        snapshot = None
        snapshot_stream = None
        snapshot_export = None
        if args.snapshot is not None:
            report = args.snapshot if args.snapshot.is_absolute() else root / args.snapshot
            expected_report = root / REPORT_PATH
            # The upload pattern retains the report directory in the archive. Bind
            # it to exactly the action output that was checked, not another file
            # with matching contents or a symlink outside the checked project.
            # Resolve the parent so Windows short directory names and their long
            # spellings agree, while keeping the required filename literal.
            require(report.parent.resolve() / report.name == expected_report and report.resolve() == expected_report,
                    'dependency snapshot output path mismatch')
            report_info = report.lstat()
            require(stat.S_ISREG(report_info.st_mode) and
                    not getattr(report_info, 'st_file_attributes', 0) &
                    getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0),
                    'dependency snapshot must be a regular file')
            snapshot_stream = outputs.enter_context(report.open('rb'))
            snapshot_state = artifact_file_state(os.fstat(snapshot_stream.fileno()))
            require(snapshot_state[:4] == artifact_file_state(report_info)[:4],
                    'dependency snapshot changed before verification')
            snapshot_raw = snapshot_stream.read(MAX_JSON + 1)
            require(len(snapshot_raw) <= MAX_JSON, 'source metadata exceeds byte limit')
            snapshot = json.loads(snapshot_raw.decode('utf-8'), object_pairs_hook=unique_pairs)
            require(isinstance(snapshot, dict), 'source metadata must be an object')
            require(len(snapshot_raw) == snapshot_state[2] and
                    artifact_file_state(os.fstat(snapshot_stream.fileno())) == snapshot_state and
                    artifact_file_state(report.lstat()) == artifact_file_state(report_info),
                    'dependency snapshot changed during verification')
        baseline = None
        if args.source_manifest is not None:
            path = manifest_path(root, args.source_manifest)
            require(path.is_file(), 'dependency source manifest is unavailable')
            value, baseline = read_json(path, retain_bytes=True)
            require(baseline == canonical_json(value), 'dependency source manifest is not canonical JSON')
        receipt = verify(root, event, os.environ, snapshot, baseline, source_kind=args.source_kind)
        manifest = receipt.pop('source_manifest')
        if snapshot_artifact is not None:
            exported = export_verified_artifact(snapshot_artifact, snapshot_stream,
                                               hashlib.sha256(snapshot_raw).hexdigest(), snapshot_state,
                                               snapshot=True)
            require(exported.pop('file') == REPORT_PATH.name, 'dependency snapshot export name changed')
            snapshot_export = {'dependency_snapshot_export': {
                'schema': 1, 'source_sha': receipt['source_sha'], 'source_tree': receipt['source_tree'],
                'event_ref': receipt['event_ref'],
                'source_manifest_sha256': receipt['source_manifest_sha256'],
                'member': REPORT_PATH.as_posix(), **exported}}
        if args.build_receipt or (args.require_merge_result and not receipt['merge_source']['head_tree_equal']):
            receipt['build_validation'] = verify_build_receipt(root, manifest['files'], artifact=artifact,
                                                                report_artifacts=report_artifacts)
        if args.require_merge_result:
            receipt['integration'] = ('head-tree-equivalent' if receipt['merge_source']['head_tree_equal'] else
                                      'merged-tree-validated')
        if args.write_source_manifest is not None:
            require(snapshot is None, 'the source baseline must precede snapshot generation')
            path = manifest_path(root, args.write_source_manifest)
            data = canonical_json(manifest)
            require(len(data) <= MAX_JSON, 'dependency source manifest exceeds byte limit')
            with path.open('xb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            path.chmod(0o400)
        if args.write_merge_output:
            output.write('tree_equal=' + str(receipt['merge_source']['head_tree_equal']).lower() + '\n')
        if artifact is not None and 'build_validation' in receipt and output is not None:
            output.write('jar=' + str(artifact['path']) + '\n')
        if report_artifacts is not None and 'build_validation' in receipt and output is not None:
            checked = receipt['build_validation']
            output.write('report_mixin=' + str(report_artifacts['mixin-target.txt']['path']) + '\n')
            output.write('report_mod=' + str(report_artifacts['mod-jar.txt']['path']) + '\n')
            output.write('report_attempt=' + checked['attempt_id'] + '\n')
            output.write('report_receipt_sha256=' + checked['receipt_sha256'] + '\n')
        if snapshot_export is not None and output is not None:
            # The singleton range preserves the required directory in the ZIP
            # while matching only this verified external copy.
            pattern = snapshot_artifact['path'].parent.parent / ('[d-d]' + REPORT_PATH.parent.name[1:]) / REPORT_PATH.name
            output.write('snapshot=' + str(pattern) + '\n')
        if output is not None:
            output.flush()
        print(json.dumps(receipt, sort_keys=True))
        if args.diagnostic_source_digest:
            files = {entry['path']: entry['checkout_sha256'] for entry in manifest['files']}
            modes = {entry['path']: entry['checkout_executable'] for entry in manifest['files']}
            raw = json.dumps({'files': files, 'executable': modes}, sort_keys=True,
                             separators=(',', ':')).encode('utf-8')
            print(json.dumps({'diagnostic_source': {
                'schema': 1, 'source_sha': receipt['source_sha'], 'source_tree': receipt['source_tree'],
                'source_manifest_sha256': receipt['source_manifest_sha256'],
                'local_source_manifest_sha256': hashlib.sha256(raw).hexdigest()}}, sort_keys=True))
        if snapshot_export is not None:
            # Keep the established seven-field source boundary unchanged.
            # Consumers bind the downloaded JSON to this separate byte record.
            print(json.dumps(snapshot_export, sort_keys=True))
        return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, ValueError) else type(error).__name__
        print('Dependency source verification failed: ' + message, file=sys.stderr)
        cleanup = getattr(error, 'artifact_cleanup_unconfirmed', None)
        if cleanup is not None:
            print('Artifact cleanup unconfirmed: ' + json.dumps(cleanup, sort_keys=True), file=sys.stderr)
        sys.exit(1)
