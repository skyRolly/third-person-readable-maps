"""Validate retained raw-output records under an explicit namespace capability.

Currently implemented production hosts do not provide that capability and
refuse certification before preparation, recovery acceptance or publication.
The Windows retained-handle primitive is independently exercised; it does not
establish exclusion of directory membership changes.

This is an ordinary same-account integrity protocol, not an independent
verifier or protection against an account deliberately forging its journals.
The caller must hold its checkout lock and independently verify its original
cleanup receipt or committed bundle through verify_proof. No missing receipt
or mere absence of a process is accepted here as authorization.

The immutable certificate and a physically anchored random marker precede
the move intent. The caller persists that intent before entering a native
no-replacement rename. Recovery never deletes a path, adopts a foreign tree,
or retries a move whose namespace result is still unknown. Files are synced;
this protocol targets process interruption, not system power-loss durability.
"""

from contextlib import contextmanager, ExitStack
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

from verify_dependency_snapshot_source import artifact_write_exclusion


MAX_FILES = 32768
MAX_BYTES = 2 * 1024 * 1024 * 1024
MAX_CERTIFICATE = 16 * 1024 * 1024
MARKER_BYTE_RESERVE = 1024
OPERATIONS = ('private-promotion', 'previous-restoration')
# An interrupted or unexpectedly pending native call keeps all of its native
# arguments alive until process exit. It authorizes neither cleanup nor retry.
_unsettled_native_moves = []
_active_content_guards = []


class OutputMoveRefusal(RuntimeError):
    """The original directory move is not sufficiently identified to resume."""


def require(condition, message):
    if not condition:
        raise OutputMoveRefusal(message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')


def _plain(info, directory=False):
    return ((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            and not stat.S_ISLNK(info.st_mode)
            and not getattr(info, 'st_file_attributes', 0) &
            getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0))


def _state(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _chain(root, path, *, leaf_missing=False):
    require(path == root or root in path.parents, 'output move path escapes the checkout')
    nodes = [root]
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        nodes.append(current)
    for node in nodes:
        try:
            info = node.lstat()
        except FileNotFoundError:
            require(leaf_missing and node == path, 'output move parent is missing')
            return
        require(_plain(info, directory=True), 'output move path requires real directories')


def _directory_present(root, path):
    """Prove absence without traversing a linked or wrong-type ancestor."""
    current = root
    for part in ('', *path.relative_to(root).parts):
        if part:
            current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            return False
        require(_plain(info, directory=True), 'output move namespace contains a non-directory or link')
    return True


@contextmanager
def _native_identity(path, *, directory):
    """Retain a native identity while inspecting the current filesystem object."""
    path = Path(path)
    require(_plain(path.lstat(), directory), 'output move identity is not a plain object')
    if sys.platform == 'linux':
        flags = os.O_RDONLY | os.O_NOFOLLOW | (os.O_DIRECTORY if directory else 0)
        descriptor = os.open(path, flags)
        try:
            require(_plain(os.fstat(descriptor), directory), 'output move descriptor changed type')
            class FileHandle(ctypes.Structure):
                _fields_ = [('handle_bytes', ctypes.c_uint), ('handle_type', ctypes.c_int),
                            ('handle', ctypes.c_ubyte * 128)]
            library = ctypes.CDLL(None, use_errno=True)
            try:
                name_to_handle = library.name_to_handle_at
            except AttributeError as error:
                raise OutputMoveRefusal('persistent output directory identity is unsupported') from error
            name_to_handle.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(FileHandle),
                                      ctypes.POINTER(ctypes.c_int), ctypes.c_int)
            name_to_handle.restype = ctypes.c_int
            handle, mount = FileHandle(), ctypes.c_int()
            handle.handle_bytes = 128
            # AT_EMPTY_PATH binds the retained descriptor, never another name.
            if name_to_handle(descriptor, b'', ctypes.byref(handle), ctypes.byref(mount), 0x1000):
                raise OutputMoveRefusal('persistent output directory identity is unavailable') from OSError(
                    ctypes.get_errno(), 'name_to_handle_at failed')
            require(0 < handle.handle_bytes <= 128, 'unrecognized persistent output identity')
            boot = Path('/proc/sys/kernel/random/boot_id').read_text(encoding='ascii').strip()
            require(re.fullmatch('[0-9a-f-]{36}', boot), 'unrecognized output identity boot scope')
            info = os.fstat(descriptor)
            identity = {'kind': 'linux-file-handle-v1', 'boot_id': boot,
                        'device': info.st_dev, 'inode': info.st_ino,
                        'mount_id': mount.value, 'handle_type': handle.handle_type,
                        'handle_hex': bytes(handle.handle[:handle.handle_bytes]).hex()}
            yield identity
        finally:
            os.close(descriptor)
    elif os.name == 'nt':
        from ctypes import wintypes

        class FileIdInfo(ctypes.Structure):
            _fields_ = [('volume', ctypes.c_ulonglong), ('identifier', ctypes.c_ubyte * 16)]
        class AttributeTagInfo(ctypes.Structure):
            _fields_ = [('attributes', wintypes.DWORD), ('tag', wintypes.DWORD)]
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        create = kernel.CreateFileW
        create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                           wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
        create.restype = wintypes.HANDLE
        query = kernel.GetFileInformationByHandleEx
        query.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
        query.restype = wintypes.BOOL
        close = kernel.CloseHandle
        close.argtypes = (wintypes.HANDLE,)
        close.restype = wintypes.BOOL
        # FILE_READ_ATTRIBUTES, all sharing, OPEN_EXISTING, OPEN_REPARSE_POINT
        # and BACKUP_SEMANTICS. This identity handle does not claim exclusion.
        handle = create(str(path), 0x80, 7, None, 3, 0x00200000 | 0x02000000, None)
        if handle in (None, ctypes.c_void_p(-1).value):
            raise OutputMoveRefusal('persistent output directory identity is unavailable') from ctypes.WinError(
                ctypes.get_last_error())
        try:
            info, attributes = FileIdInfo(), AttributeTagInfo()
            if (not query(handle, 18, ctypes.byref(info), ctypes.sizeof(info))
                    or not query(handle, 9, ctypes.byref(attributes), ctypes.sizeof(attributes))):
                raise OutputMoveRefusal('persistent output directory identity is unavailable') from ctypes.WinError(
                    ctypes.get_last_error())
            raw = bytes(info.identifier)
            require(raw not in (bytes(16), b'\xff' * 16) and not attributes.attributes & 0x400
                    and bool(attributes.attributes & 0x10) == directory,
                    'unrecognized persistent output identity')
            # The retained marker anchor is also required: file IDs alone can
            # be reused after deletion, including on supported Windows hosts.
            yield {'kind': 'windows-file-id-v1', 'volume': info.volume, 'file_id': raw.hex()}
        finally:
            if not close(handle):
                raise OutputMoveRefusal('output identity handle cleanup is unconfirmed')
    else:
        raise OutputMoveRefusal('persistent output directory identity is unsupported')


def native_identity(path, *, directory):
    with _native_identity(path, directory=directory) as result:
        return result


def _layout(root, attempt_id, operation):
    root = Path(root).resolve(strict=True)
    require(isinstance(attempt_id, str) and re.fullmatch('[0-9a-f]{32}', attempt_id),
            'invalid output move attempt')
    require(operation in OPERATIONS, 'invalid output move operation')
    recovery = root / '.local-validation' / 'recovery' / attempt_id
    _chain(root, recovery)
    source = (root / '.local-validation' / 'work' / attempt_id / 'build'
              if operation == 'private-promotion' else recovery / 'previous-build')
    destination = root / 'build'
    return root, recovery, source, destination


def _inventory(path):
    """Read all plain entries with retained file write exclusion during scanning."""
    path = Path(path)
    rows, observations, checks = [], [], []
    total = 0
    with ExitStack() as retained:
        identity = retained.enter_context(_native_identity(path, directory=True))
        def visit(directory):
            nonlocal total
            info = directory.lstat()
            require(_plain(info, directory=True), 'output inventory directory is not plain')
            observations.append((directory, _state(info), True))
            relative = directory.relative_to(path).as_posix()
            rows.append({'path': relative, 'kind': 'directory',
                         'device': info.st_dev, 'inode': info.st_ino})
            for item in sorted(directory.iterdir()):
                info = item.lstat()
                require(len(rows) < MAX_FILES, 'output move inventory exceeds entry limit')
                if _plain(info, directory=True):
                    visit(item)
                    continue
                require(_plain(info), 'output move inventory contains a non-regular entry')
                stream = retained.enter_context(item.open('rb'))
                check = retained.enter_context(artifact_write_exclusion(stream))
                checks.append(check)
                observed = _state(os.fstat(stream.fileno()))
                require(observed[:4] == _state(info)[:4], 'output inventory file identity changed')
                digest, length = hashlib.sha256(), 0
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    length += len(chunk)
                    total += len(chunk)
                    require(total <= MAX_BYTES and length <= info.st_size, 'output move inventory exceeds byte limit')
                    digest.update(chunk)
                    check()
                check()
                require(length == info.st_size and _state(os.fstat(stream.fileno())) == observed,
                        'output inventory file changed')
                observations.append((item, _state(info), False))
                rows.append({'path': item.relative_to(path).as_posix(), 'kind': 'file',
                             'device': info.st_dev, 'inode': info.st_ino,
                             'bytes': length, 'sha256': digest.hexdigest()})
        visit(path)
        for item, observed, directory in observations:
            info = item.lstat()
            require(_plain(info, directory) and _state(info) == observed, 'output inventory namespace changed')
        for check in checks:
            check()
        require(native_identity(path, directory=True) == identity, 'output root identity changed during inventory')
        return {'directory_identity': identity, 'entries': sorted(rows, key=lambda row: row['path'])}


def require_source_bound_move():
    """Reject hosts without an enforced directory-object rename boundary."""
    require(not _unsettled_native_moves, 'a native output move has no confirmed terminal result')
    if os.name != 'nt':
        raise OutputMoveRefusal(
            'source-bound output movement is unavailable on this host; '
            'retain raw output and use the committed validation bundle or a fresh checkout')


def require_certified_namespace_move():
    """Require enforced membership exclusion, not only a source rename handle.

    Neither implemented host freezes child additions for the complete
    inventory-to-rename boundary. Windows directory oplock notifications do
    not delay those mutations. No journal, last-minute scan, or successful
    primitive control supplies this missing capability.
    """
    require(not _unsettled_native_moves, 'a native output move has no confirmed terminal result')
    raise OutputMoveRefusal(
        'certified raw-output movement is unavailable: no enforced directory-membership exclusion; '
        'retain raw output and use the committed validation bundle or a fresh checkout')


def _invoke_retained_rename(operation, invoke):
    """Release native argument ownership only after a non-pending return."""
    require(not _unsettled_native_moves, 'a native output move has no confirmed terminal result')
    operation['content_guards'] = tuple(_active_content_guards)
    _unsettled_native_moves.append(operation)
    # A Python interruption can arrive before the returned status is assigned.
    # Keep the operation then, even if the kernel may already have completed it.
    status = invoke()
    require(status != 0x103, 'native output movement unexpectedly remains pending')
    _unsettled_native_moves.remove(operation)
    return status


def preflight_output_move(path, *, reserved_markers=1):
    """Check native movement, actual descriptor capacity and every file lease.

    Run before displacing prior public output or recording preparation. Keep
    all inventory guards simultaneously: serial hashes are not a snapshot.
    Both the retained payload readers and the concurrent inventory readers
    must fit, including the markers that later preparation will add.
    Later scans repeat these checks; this is not a promise of future capacity.
    """
    require_certified_namespace_move()
    require(type(reserved_markers) is int and 0 <= reserved_markers <= 2,
            'invalid output move marker reservation')
    try:
        with ExitStack() as retained:
            path = Path(path)
            retained.enter_context(_retained_source_move(
                path, path.parent / '.output-move-preflight-unused',
                native_identity(path, directory=True), native_identity(path.parent, directory=True)))
            inventory = _inventory(path)
            entries = inventory['entries']
            files = [entry for entry in entries if entry['kind'] == 'file']
            require(len(entries) + reserved_markers <= MAX_FILES,
                    'output move inventory cannot reserve its recovery markers')
            require(sum(entry['bytes'] for entry in files) + reserved_markers * MARKER_BYTE_RESERVE <= MAX_BYTES,
                    'output move inventory cannot reserve its recovery marker bytes')
            for _ in range(len(files) + 2 * reserved_markers + 32):
                descriptor = os.open(os.devnull, os.O_RDONLY)
                retained.callback(os.close, descriptor)
            require(_inventory(path) == inventory, 'output move inventory changed during capacity admission')
            return inventory
    except OSError as error:
        if error.errno in (23, 24):
            raise OutputMoveRefusal(
                'output move descriptor budget is unavailable; '
                'two readers per payload and recovery marker plus 32 bookkeeping descriptors are required') from error
        raise


@contextmanager
def _retained_source_move(source, destination, expected_source_identity, expected_root_identity):
    """Hold the exact Windows source and destination directory through rename.

    DELETE access with no delete sharing excludes source replacement. The
    rename uses that handle, never a fresh lookup of the source pathname.
    Linux renameat2 pins a parent but cannot condition the source leaf on an
    open object; it must not be substituted for this boundary.
    """
    require_source_bound_move()
    from ctypes import wintypes

    class FileIdInfo(ctypes.Structure):
        _fields_ = [('volume', ctypes.c_ulonglong), ('identifier', ctypes.c_ubyte * 16)]

    class AttributeTagInfo(ctypes.Structure):
        _fields_ = [('attributes', wintypes.DWORD), ('tag', wintypes.DWORD)]

    class RenameInfo(ctypes.Structure):
        _fields_ = [('flags', wintypes.DWORD), ('root', wintypes.HANDLE),
                    ('length', wintypes.DWORD), ('name', wintypes.WCHAR * 1)]

    class IoStatusValue(ctypes.Union):
        _fields_ = [('status', ctypes.c_int32), ('pointer', ctypes.c_void_p)]

    class IoStatusBlock(ctypes.Structure):
        _fields_ = [('value', IoStatusValue), ('information', ctypes.c_size_t)]

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    query = kernel.GetFileInformationByHandleEx
    query.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    query.restype = wintypes.BOOL
    native = ctypes.WinDLL('ntdll')
    change = native.NtSetInformationFile
    change.argtypes = (wintypes.HANDLE, ctypes.POINTER(IoStatusBlock), ctypes.c_void_p,
                       wintypes.DWORD, ctypes.c_int)
    change.restype = ctypes.c_int32
    error_code = native.RtlNtStatusToDosError
    error_code.argtypes = (ctypes.c_int32,)
    error_code.restype = wintypes.ULONG
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL

    def open_directory(path, access):
        handle = create(str(path), access, 3, None, 3, 0x00200000 | 0x02000000, None)
        if handle in (None, ctypes.c_void_p(-1).value):
            raise OutputMoveRefusal('source-bound output directory admission failed') from ctypes.WinError(
                ctypes.get_last_error())
        return handle

    def identity(handle):
        info, attributes = FileIdInfo(), AttributeTagInfo()
        if (not query(handle, 18, ctypes.byref(info), ctypes.sizeof(info))
                or not query(handle, 9, ctypes.byref(attributes), ctypes.sizeof(attributes))):
            raise OutputMoveRefusal('retained output directory identity is unavailable') from ctypes.WinError(
                ctypes.get_last_error())
        raw = bytes(info.identifier)
        require(attributes.attributes & 0x10 and not attributes.attributes & 0x400
                and raw not in (bytes(16), b'\xff' * 16), 'retained output directory identity is invalid')
        return {'kind': 'windows-file-id-v1', 'volume': info.volume, 'file_id': raw.hex()}

    handles = []
    operation = None
    primary = None
    try:
        source_handle = open_directory(source, 0x10000 | 0x80 | 0x100000)
        handles.append(source_handle)
        # RootDirectory is a traversal anchor, not an extra directory writer.
        # READ_ATTRIBUTES | TRAVERSE avoids conflicting target-directory opens.
        root_handle = open_directory(destination.parent, 0x80 | 0x20)
        handles.append(root_handle)
        require(identity(source_handle) == expected_source_identity
                and identity(root_handle) == expected_root_identity,
                'retained output directory differs from the certificate')
        encoded = destination.name.encode('utf-16-le')
        buffer = ctypes.create_string_buffer(ctypes.sizeof(RenameInfo) + len(encoded) + 2)
        info = RenameInfo.from_buffer(buffer)
        info.flags = 0  # FileRenameInformation: ReplaceIfExists is FALSE.
        info.root = root_handle
        info.length = len(encoded)
        ctypes.memmove(ctypes.addressof(buffer) + RenameInfo.name.offset, encoded, len(encoded))
        io_status = IoStatusBlock()
        io_status.value.status = 0x103
        operation = {'handles': tuple(handles), 'buffer': buffer, 'io_status': io_status}

        def rename():
            require(identity(source_handle) == expected_source_identity
                    and identity(root_handle) == expected_root_identity,
                    'retained output directory changed before movement')
            # NtSetInformationFile is synchronous; class 10 accepts a retained
            # RootDirectory and relative leaf without reopening the source name.
            # Its NTSTATUS is authoritative, not Win32's last-error slot.
            status = _invoke_retained_rename(operation, lambda: change(
                source_handle, ctypes.byref(io_status), buffer, len(buffer), 10))
            if status != 0:
                raise ctypes.WinError(error_code(status))

        yield rename
    except BaseException as error:
        primary = error
        raise
    finally:
        failures = []
        retained = operation is not None and any(item is operation for item in _unsettled_native_moves)
        for handle in (() if retained else reversed(handles)):
            if not close(handle):
                failures.append(ctypes.WinError(ctypes.get_last_error()))
        if failures:
            error = OutputMoveRefusal('source-bound output handle cleanup is unconfirmed')
            error.cleanup_errors = failures
            if primary is None:
                raise error from failures[0]
            primary.output_move_cleanup_error = error


def _write_new(path, raw):
    with path.open('xb') as stream:
        require(stream.write(raw) == len(raw), 'output move metadata write was incomplete')
        stream.flush()
        os.fsync(stream.fileno())


@contextmanager
def _retained_payload_files(root, source, certificate):
    """Hold exact file guards through external links while the directory moves.

    Windows refuses a directory rename with open descendant links. Transfer
    each guard to a hard link outside that subtree before closing its original
    reader. Sharing restrictions still protect the same file object. Keep all
    anchor names as recovery evidence; they are not automatically reclaimed.
    This does not freeze additions or directory membership by the same account.
    """
    directory = (root / certificate['anchor']).parent
    require(directory != source and source not in directory.parents,
            'payload guard anchors must be outside the moved subtree')
    _chain(root, directory)
    retained = ExitStack()
    primary = None
    try:
        _active_content_guards.append(retained)
        for index, entry in enumerate(certificate['inventory']):
            if entry['kind'] != 'file':
                continue
            item = source / entry['path']
            # Reuse the certificate's unique namespace and bounded inventory
            # ordinal without adding another deeply nested Windows directory.
            anchor = directory / ('payload-' + certificate['nonce'] + '-' + format(index, '04x') + '.bin')
            # The original guard excludes writes and deletion before link
            # creation. Comparing its descriptor prevents adopting a changed
            # child before any anchor is made.
            with item.open('rb') as original, artifact_write_exclusion(original) as check:
                observed = os.fstat(original.fileno())
                require(_plain(observed) and (observed.st_dev, observed.st_ino) ==
                        (entry['device'], entry['inode']), 'payload guard source identity changed')
                require(_plain(item.lstat()) and _state(item.lstat())[:2] == _state(observed)[:2],
                        'payload guard source name changed')
                if not _present(anchor):
                    os.link(item, anchor)
                require(_plain(anchor.lstat()) and _state(anchor.lstat())[:2] == _state(observed)[:2],
                        'payload guard anchor differs from the original file')
                anchored = retained.enter_context(anchor.open('rb'))
                require(_plain(os.fstat(anchored.fileno())) and
                        _state(os.fstat(anchored.fileno()))[:2] == _state(observed)[:2],
                        'payload guard anchor descriptor differs')
                retained.enter_context(artifact_write_exclusion(anchored))
                check()
        yield
    except BaseException as error:
        primary = error
        raise
    finally:
        if retained in _active_content_guards:
            _active_content_guards.remove(retained)
        unsettled = any(any(owner is retained for owner in operation.get('content_guards', ()))
                        for operation in _unsettled_native_moves)
        if not unsettled:
            try:
                retained.close()
            except BaseException as error:
                if primary is None:
                    raise
                primary.payload_guard_cleanup_error = error


def _no_replace(source, destination):
    if os.name == 'nt':
        os.rename(source, destination)
        return
    if sys.platform == 'linux':
        try:
            rename = ctypes.CDLL(None, use_errno=True).renameat2
        except (OSError, AttributeError) as error:
            raise OutputMoveRefusal('atomic output move is unsupported') from error
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1):
            raise OSError(ctypes.get_errno(), 'atomic output move refused')
        return
    raise OutputMoveRefusal('atomic output move is unsupported')


def prepare_output_move(root, attempt_id, operation, proof_binding, verify_proof, *, expected_identity=None):
    """Create an immutable certificate; caller journals its returned reference."""
    require_certified_namespace_move()
    root, recovery, source, destination = _layout(root, attempt_id, operation)
    _chain(root, source)
    require(not _present(destination), 'output move destination already exists')
    require(isinstance(proof_binding, dict) and proof_binding, 'output move requires original proof binding')
    require(verify_proof(proof_binding) is True, 'output move original proof was not accepted')
    preflight = preflight_output_move(source)
    root_identity = native_identity(root, directory=True)
    source_identity = preflight['directory_identity']
    if expected_identity is not None:
        require(source_identity == expected_identity, 'output source differs from its original preparation identity')
        source_identity = expected_identity
    with _retained_source_move(source, destination, source_identity, root_identity):
        return _prepare_guarded_output_move(root, recovery, source, destination, attempt_id,
                                            operation, proof_binding, root_identity, source_identity)


def _prepare_guarded_output_move(root, recovery, source, destination, attempt_id, operation,
                                 proof_binding, root_identity, source_identity):
    # The original source guard is still held. Windows also refuses moving an
    # ancestor with this open descendant, so marker creation uses the guarded
    # source namespace rather than adopting another directory after preflight.
    directory = recovery / 'raw-output-moves'
    if not _present(directory):
        directory.mkdir()
    _chain(root, directory)
    nonce = secrets.token_hex(32)
    marker_name = '.local-output-move-' + nonce + '.json'
    marker = source / marker_name
    anchor = directory / ('anchor-' + nonce + '.json')
    marker_value = {'schema': 1, 'attempt_id': attempt_id, 'operation': operation, 'nonce': nonce,
                    'source': source.relative_to(root).as_posix(),
                    'destination': destination.relative_to(root).as_posix()}
    marker_raw = canonical(marker_value)
    _write_new(marker, marker_raw)
    marker_identity = native_identity(marker, directory=False)
    os.link(marker, anchor)
    require(native_identity(anchor, directory=False) == marker_identity
            and native_identity(marker, directory=False) == marker_identity,
            'output ownership marker anchor identity changed')
    inventory = _inventory(source)
    require(inventory['directory_identity'] == source_identity, 'output source identity changed before intent')
    certificate = {**marker_value, 'scope': 'ordinary-same-account-process-crash-recovery',
                   'root_identity': root_identity, 'directory_identity': source_identity,
                   'marker_name': marker_name, 'marker_sha256': hashlib.sha256(marker_raw).hexdigest(),
                   'marker_bytes': len(marker_raw), 'marker_identity': marker_identity,
                   'anchor': anchor.relative_to(root).as_posix(),
                   'inventory': inventory['entries'], 'proof_binding': proof_binding}
    raw = canonical(certificate)
    require(len(raw) <= MAX_CERTIFICATE, 'output move certificate exceeds byte limit')
    path = directory / (operation + '-' + nonce + '.json')
    # Partial preparation is retained as uncertainty, never reused or deleted.
    _write_new(path, raw)
    return {'path': path.relative_to(root).as_posix(), 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest()}


def _load(root, attempt_id, operation, reference, verify_proof):
    root, recovery, source, destination = _layout(root, attempt_id, operation)
    require(isinstance(reference, dict) and set(reference) == {'path', 'bytes', 'sha256'},
            'invalid output move certificate reference')
    relative = reference.get('path')
    prefix = (recovery / 'raw-output-moves').relative_to(root).as_posix() + '/' + operation + '-'
    require(isinstance(relative, str) and relative.startswith(prefix)
            and re.fullmatch(r'[0-9a-f]{64}\.json', relative[len(prefix):]),
            'output move certificate path differs from its attempt')
    require(type(reference.get('bytes')) is int and 0 < reference['bytes'] <= MAX_CERTIFICATE
            and isinstance(reference.get('sha256'), str)
            and re.fullmatch('[0-9a-f]{64}', reference['sha256']), 'invalid output move certificate digest')
    path = root / relative
    _chain(root, path.parent)
    require(_plain(path.lstat()), 'output move certificate must be a regular file')
    with path.open('rb') as stream, artifact_write_exclusion(stream) as check:
        raw = stream.read(MAX_CERTIFICATE + 1)
        check()
    require(len(raw) == reference['bytes'] and hashlib.sha256(raw).hexdigest() == reference['sha256'],
            'output move certificate bytes changed')
    try:
        certificate = json.loads(raw.decode('ascii'))
        canonical_bytes = canonical(certificate)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise OutputMoveRefusal('output move certificate JSON is invalid') from error
    require(isinstance(certificate, dict) and canonical_bytes == raw and certificate.get('schema') == 1
            and certificate.get('attempt_id') == attempt_id and certificate.get('operation') == operation
            and certificate.get('source') == source.relative_to(root).as_posix()
            and certificate.get('destination') == destination.relative_to(root).as_posix(),
            'output move certificate binding differs')
    nonce = relative[len(prefix):-5]
    require(certificate.get('nonce') == nonce
            and certificate.get('marker_name') == '.local-output-move-' + nonce + '.json'
            and certificate.get('anchor') == (path.parent / ('anchor-' + nonce + '.json')).relative_to(root).as_posix(),
            'output move ownership marker binding differs')
    require(native_identity(root, directory=True) == certificate.get('root_identity'),
            'output move checkout identity differs')
    require(verify_proof(certificate.get('proof_binding')) is True, 'output move original proof was not accepted')
    return root, source, destination, certificate


def _matches(root, path, certificate):
    _chain(root, path)
    require(native_identity(path, directory=True) == certificate['directory_identity'],
            'output move directory identity differs')
    marker, anchor = path / certificate['marker_name'], root / certificate['anchor']
    _chain(root, anchor.parent)
    require(native_identity(marker, directory=False) == certificate['marker_identity']
            and native_identity(anchor, directory=False) == certificate['marker_identity'],
            'output move ownership marker identity differs')
    expected_marker = canonical({key: certificate[key] for key in
                                 ('schema', 'attempt_id', 'operation', 'nonce', 'source', 'destination')})
    require(len(expected_marker) == certificate['marker_bytes'] and
            hashlib.sha256(expected_marker).hexdigest() == certificate['marker_sha256'],
            'output move ownership marker metadata differs')
    for name in (marker, anchor):
        with name.open('rb') as stream, artifact_write_exclusion(stream) as check:
            raw = stream.read(len(expected_marker) + 1)
            check()
        require(raw == expected_marker, 'output move ownership marker bytes differ')
    observed = _inventory(path)
    require(observed['directory_identity'] == certificate['directory_identity']
            and observed['entries'] == certificate['inventory'], 'output move inventory differs')


def inspect_output_move(root, attempt_id, operation, reference, verify_proof):
    """Return prepared or completed only from positive, source-bound evidence."""
    require(not _unsettled_native_moves, 'a native output move has no confirmed terminal result')
    require_certified_namespace_move()
    root, source, destination, certificate = _load(root, attempt_id, operation, reference, verify_proof)
    source_present = _directory_present(root, source)
    destination_present = _directory_present(root, destination)
    require(source_present != destination_present, 'output move result is unknown or conflicted')
    if source_present:
        _matches(root, source, certificate)
        return 'prepared'
    _matches(root, destination, certificate)
    require(not _directory_present(root, source), 'output move source reappeared during completion inspection')
    return 'completed'


def perform_output_move(root, attempt_id, operation, reference, persist_intent, verify_proof):
    """Persist caller intent, then attempt one non-replacing certified move."""
    require_certified_namespace_move()
    root, source, destination, certificate = _load(root, attempt_id, operation, reference, verify_proof)
    require(inspect_output_move(root, attempt_id, operation, reference, verify_proof) == 'prepared',
            'output move was already completed')
    with _retained_source_move(source, destination, certificate['directory_identity'],
                               certificate['root_identity']) as rename:
        with _retained_payload_files(root, source, certificate):
            persist_intent(reference)
            require(inspect_output_move(root, attempt_id, operation, reference, verify_proof) == 'prepared',
                    'output move state changed before rename')
            rename()
            require(inspect_output_move(root, attempt_id, operation, reference, verify_proof) == 'completed',
                    'output move completion cannot be verified')
    return 'completed'
