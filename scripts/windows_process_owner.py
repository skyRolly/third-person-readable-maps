"""Own Windows subprocess trees with synchronous debugger events.

Job termination requests are asynchronous. A cleanup acknowledgement instead
requires the original process handles from CREATE_PROCESS_DEBUG_EVENT to signal
after their EXIT_PROCESS_DEBUG_EVENT has been continued. One creating thread
pumps every debug chain. Nested supervisors submit bounded JSON requests to that
owner and wait for their own subtree acknowledgement before returning.

The protocol uses authenticated local named pipes and verifies client process
identity against retained debugger handles. It never unpickles a worker message.
See https://learn.microsoft.com/windows/win32/debug/debugging-events and
https://learn.microsoft.com/windows/win32/debug/process-functions-for-debugging.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import ctypes
import hashlib
import json
import math
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, answer_challenge, deliver_challenge
import os
from pathlib import Path
import queue
import secrets
import stat
import subprocess
import struct
import sys
import threading
import time


OWNER_ENV = 'TPRM_WINDOWS_PROCESS_OWNER'
# This is a capability of this process, not an option for its next child.
# Capture it before fixture tests or build code temporarily sanitize os.environ.
PROCESS_OWNER = os.environ.get(OWNER_ENV)
MAX_MESSAGE = 8 * 1024 * 1024
CLEANUP_TIMEOUT = 30.0
CONNECT_TIMEOUT = 10.0
ACCEPT_COMPLETION_TIMEOUT = 2.0
OUTPUT_DRAIN_TIMEOUT = 2.0
POLL_MILLISECONDS = 25
EVENT_BATCH = 64
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
CREATE_PROCESS = 3
EXIT_PROCESS = 5
EXCEPTION = 1
LOAD_DLL = 6
UNLOAD_DLL = 7
BREAKPOINT = 0x80000003
WOW64_BREAKPOINT = 0x4000001F
INVALID_HANDLE = 0xC0000008
EXCEPTION_NONCONTINUABLE = 1
JAVA_WINDOWS_QUOTING = r'''
def java_command_line(command):
    def quote(value):
        if '*' not in value and '?' not in value:
            return subprocess.list2cmdline([value])
        output = ['"']
        slashes = 0
        for character in value:
            if character == '\\':
                slashes += 1
                continue
            if character == '"':
                output.append('\\' * (2 * slashes + 1))
            else:
                output.append('\\' * slashes)
            output.append(character)
            slashes = 0
        output.append('\\' * (2 * slashes))
        output.append('"')
        return ''.join(output)
    return ' '.join(quote(value) for value in command)
'''

GATED_CHILD = ('import json, os, subprocess, sys\n' + JAVA_WINDOWS_QUOTING + '\n'
               'header = sys.stdin.buffer.read(4)\n'
               'if len(header) != 4: raise SystemExit(1)\n'
               'size = int.from_bytes(header, "big")\n'
               f'if not 0 < size <= {MAX_MESSAGE}: raise SystemExit(1)\n'
               'payload = sys.stdin.buffer.read(size)\n'
               'if len(payload) != size: raise SystemExit(1)\n'
               'command = json.loads(payload)\n'
               'try:\n'
               '    if os.path.basename(command[0]).lower() in ("java.exe", "javaw.exe"):\n'
               '        code = subprocess.call(java_command_line(command), executable=command[0], stdin=subprocess.DEVNULL)\n'
               '    else:\n'
               '        code = subprocess.call(command, stdin=subprocess.DEVNULL)\n'
               'except OSError:\n'
               '    os._exit(1)\n'
               'os._exit(code - (1 << 32) if code >= 1 << 31 else code)\n')


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate Windows ownership message key')
        result[key] = value
    return result


def encode_message(value):
    raw = json.dumps(value, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    if len(raw) > MAX_MESSAGE:
        raise ValueError('Windows ownership message exceeds its size limit')
    return raw


def decode_message(raw):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_MESSAGE:
        raise ValueError('invalid Windows ownership message size')
    value = json.loads(raw.decode('ascii'), object_pairs_hook=unique_object,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON number')))
    if not isinstance(value, dict):
        raise ValueError('Windows ownership message must be an object')
    return value


def request_spec(command, cwd, env, timeout):
    if not isinstance(command, (list, tuple)) or not command or any(
            not isinstance(value, str) or '\0' in value for value in command):
        raise ValueError('invalid Windows worker argument list')
    if not isinstance(env, dict) or any(not isinstance(key, str) or not isinstance(value, str)
            or '\0' in key or '\0' in value for key, value in env.items()):
        raise ValueError('invalid Windows worker environment')
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('invalid Windows worker timeout')
    root = str(Path(cwd).resolve())
    return {'command': list(command), 'cwd': root, 'env': dict(env), 'timeout': float(timeout)}


def inherited_owner(env):
    raw = env.get(OWNER_ENV)
    if raw is None:
        return None
    if not isinstance(raw, str) or len(raw) > 1024:
        raise ValueError('invalid inherited Windows process owner')
    value = decode_message(raw.encode('ascii'))
    if set(value) != {'address', 'key', 'pid'} or not isinstance(value['address'], str) or not \
            value['address'].startswith('\\\\.\\pipe\\tprm-owner-') or \
            type(value['pid']) is not int or value['pid'] <= 0 or not isinstance(value['key'], str):
        raise ValueError('invalid inherited Windows process owner')
    if len(value['key']) != 64 or any(character not in '0123456789abcdef' for character in value['key']):
        raise ValueError('invalid inherited Windows process owner key')
    return value


# Fixed-width Win32 integer types keep the layout checks meaningful off Windows.
DWORD, WORD, BOOL = ctypes.c_uint32, ctypes.c_uint16, ctypes.c_int32
HANDLE, POINTER = ctypes.c_void_p, ctypes.c_void_p


class ExceptionRecord(ctypes.Structure):
    _fields_ = [('code', DWORD), ('flags', DWORD), ('record', POINTER), ('address', POINTER),
                ('parameter_count', DWORD), ('parameters', ctypes.c_size_t * 15)]


class ExceptionInfo(ctypes.Structure):
    _fields_ = [('record', ExceptionRecord), ('first_chance', DWORD)]


class CreateProcessInfo(ctypes.Structure):
    _fields_ = [('file', HANDLE), ('process', HANDLE), ('thread', HANDLE), ('base', POINTER),
                ('debug_offset', DWORD), ('debug_size', DWORD), ('thread_local', POINTER),
                ('start', POINTER), ('image_name', POINTER), ('unicode', WORD)]


class LoadDllInfo(ctypes.Structure):
    _fields_ = [('file', HANDLE), ('base', POINTER), ('debug_offset', DWORD), ('debug_size', DWORD),
                ('image_name', POINTER), ('unicode', WORD)]


class UnloadDllInfo(ctypes.Structure):
    _fields_ = [('base', POINTER)]


class DebugUnion(ctypes.Union):
    _fields_ = [('exception', ExceptionInfo), ('create', CreateProcessInfo),
                ('exit_code', DWORD), ('dll', LoadDllInfo), ('unload', UnloadDllInfo)]


class DebugEvent(ctypes.Structure):
    _fields_ = [('kind', DWORD), ('pid', DWORD), ('tid', DWORD), ('data', DebugUnion)]


class BasicLimits(ctypes.Structure):
    _fields_ = [('process_time', ctypes.c_int64), ('job_time', ctypes.c_int64), ('flags', DWORD),
                ('minimum_working_set', ctypes.c_size_t), ('maximum_working_set', ctypes.c_size_t),
                ('active_limit', DWORD), ('affinity', ctypes.c_size_t), ('priority', DWORD), ('scheduling', DWORD)]


class IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in ('reads', 'writes', 'other', 'read_bytes', 'write_bytes', 'other_bytes')]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [('basic', BasicLimits), ('io', IoCounters), ('process_memory', ctypes.c_size_t),
                ('job_memory', ctypes.c_size_t), ('peak_process', ctypes.c_size_t), ('peak_job', ctypes.c_size_t)]


class BasicAccounting(ctypes.Structure):
    _fields_ = [('user_time', ctypes.c_int64), ('kernel_time', ctypes.c_int64),
                ('period_user_time', ctypes.c_int64), ('period_kernel_time', ctypes.c_int64),
                ('page_faults', DWORD), ('total_processes', DWORD),
                ('active_processes', DWORD), ('terminated_processes', DWORD)]


class FileInformation(ctypes.Structure):
    _fields_ = [(name, DWORD) for name in (
        'attributes', 'creation_low', 'creation_high', 'access_low', 'access_high',
        'write_low', 'write_high', 'volume', 'size_high', 'size_low',
        'links', 'index_high', 'index_low')]


class NativeCleanupFailure(OSError):
    """An acquired native object did not reach its cleanup boundary."""


class ReplyDeliveryFailure(OSError):
    """A disconnected peer rejected a write before any operation was pending."""


class OutputDeliveryFailure(RuntimeError):
    """Independently observed incomplete output or failed delivery."""

    def __init__(self, message, *, failed_destinations=None):
        super().__init__(message)
        # None preserves the conservative behavior of older/unknown sources.
        self.failed_destinations = tuple(failed_destinations) if failed_destinations else None


@dataclass(frozen=True)
class OutputDestination:
    """A caller descriptor and identities observed while its relay owned it."""

    descriptor: int
    pipe_identity: tuple | None = None
    aliases: tuple = ()
    aliases_unknown: bool = False


def output_pipe_identity(descriptor):
    """Return a useful pipe identity; zero Windows CRT inodes prove no alias."""
    try:
        observed = os.fstat(descriptor)
    except (OSError, ValueError):
        return None
    if stat.S_ISFIFO(observed.st_mode) and observed.st_ino:
        return observed.st_dev, observed.st_ino
    return None


def capture_output_destination(descriptor, *, retained_descriptor=None, native=None):
    source = descriptor if retained_descriptor is None else retained_descriptor
    identity, aliases, aliases_unknown = output_pipe_identity(source), [], False
    try:
        source_is_pipe = stat.S_ISFIFO(os.fstat(source).st_mode)
    except (OSError, ValueError):
        source_is_pipe = None
    for candidate in (1, 2):
        if candidate == descriptor:
            continue
        try:
            candidate_is_pipe = stat.S_ISFIFO(os.fstat(candidate).st_mode)
        except (OSError, ValueError):
            candidate_is_pipe = None
        if source_is_pipe is False or candidate_is_pipe is False:
            continue
        candidate_identity = output_pipe_identity(candidate)
        if identity is not None and candidate_identity is not None:
            if candidate_identity == identity:
                aliases.append(candidate)
            continue
        compare = getattr(native, 'same_output_pipe', None)
        if compare is not None:
            try:
                same_pipe = compare(source, candidate)
                if same_pipe is True:
                    aliases.append(candidate)
                    continue
                if same_pipe is False:
                    continue
            except (OSError, ValueError, AttributeError):
                pass
        # Missing identity or a failed comparison cannot prove independence.
        aliases_unknown = True
    return OutputDestination(descriptor, identity, tuple(aliases), aliases_unknown)


class OutputRelaySetupFailure(RuntimeError):
    """Relay setup failed after every acquired relay resource was retired."""

    def __init__(self, error, delivery_error=None):
        super().__init__('Windows output relay setup failed with confirmed rollback')
        self.error = error
        self.delivery_error = delivery_error


def attach_secondary_failure(error, secondary, attribute):
    """Retain an existing operational cause when another failure is observed."""
    if secondary is not None:
        setattr(error, attribute, secondary)
        if error.__cause__ is None:
            error.__cause__ = secondary
    return error


def output_delivery_failures(error):
    """Visit each typed observation once, including independent relay errors."""
    pending, seen = [error], set()
    while pending:
        current = pending.pop()
        if not isinstance(current, BaseException) or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, OutputDeliveryFailure):
            yield current
        pending.extend((current.__cause__, current.__context__,
                        getattr(current, 'output_delivery_error', None),
                        getattr(current, 'delivery_error', None),
                        getattr(current, 'connection_error', None),
                        getattr(current, 'cancellation_error', None),
                        getattr(current, 'drain_error', None)))


def retained_output_delivery_failure(error):
    """Retain typed output evidence before an independent cleanup can fail."""
    return next(output_delivery_failures(error), None)


def failed_output_streams(error, streams):
    """Select failed pipe destinations without discarding an independent pipe."""
    failures = tuple(output_delivery_failures(error))
    if not failures:
        return ()
    unknown = any(failure.failed_destinations is None for failure in failures)
    destinations = tuple(destination for failure in failures
                         for destination in (failure.failed_destinations or ()))
    unknown = unknown or any(destination.aliases_unknown for destination in destinations)
    selected = []
    for stream in streams:
        try:
            descriptor = stream.fileno()
            observed = os.fstat(descriptor)
        except (AttributeError, OSError, ValueError):
            continue
        if not stat.S_ISFIFO(observed.st_mode):
            continue
        identity = (observed.st_dev, observed.st_ino) if observed.st_ino else None
        for destination in destinations:
            if identity is not None and destination.pipe_identity is not None:
                matches = identity == destination.pipe_identity
            else:
                matches = descriptor in (destination.descriptor, *destination.aliases)
            if matches:
                break
        else:
            matches = False
        if (unknown or matches) and not any(stream is item for item in selected):
            selected.append(stream)
    return tuple(selected)


def relay_delivery_failure(message, observations):
    """Aggregate observed destinations while preserving the first I/O cause."""
    first, destinations, unknown = None, [], False
    while True:
        try:
            observation = observations.get_nowait()
        except queue.Empty:
            break
        if isinstance(observation, tuple):
            error, destination = observation
        else:
            error, destination = observation, None
        if first is None:
            first = error
        if destination is None:
            unknown = True
        elif destination not in destinations:
            destinations.append(destination)
    if first is None:
        return None
    failure = OutputDeliveryFailure(message, failed_destinations=None if unknown else destinations)
    failure.__cause__ = first
    return failure


class UnsupportedWindowsHost(RuntimeError):
    """The native debugger backend is outside its validated host scope."""

    MESSAGE = ('Windows local builds require native 64-bit AMD64 Python on AMD64 Windows '
               'with IsWow64Process2 support. ARM64, emulated and 32-bit Python hosts are unsupported.')

    def __init__(self):
        super().__init__(self.MESSAGE)


def require_supported_host(*, kernel=None):
    """Check native architecture without spawning a worker or acquiring a handle.

    Environment architecture labels can describe an emulated process. Query the
    host and current process separately using the documented native API:
    https://learn.microsoft.com/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2
    """
    if kernel is None:
        if os.name != 'nt':
            raise UnsupportedWindowsHost()
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    try:
        query = kernel.IsWow64Process2
        query.argtypes = (HANDLE, ctypes.POINTER(WORD), ctypes.POINTER(WORD))
        query.restype = BOOL
        current = kernel.GetCurrentProcess
        current.argtypes, current.restype = (), HANDLE
        process_machine, native_machine = WORD(), WORD()
        valid = query(current(), ctypes.byref(process_machine), ctypes.byref(native_machine))
    except (AttributeError, OSError) as error:
        raise UnsupportedWindowsHost() from error
    if not valid or process_machine.value != 0 or native_machine.value != 0x8664 or \
            ctypes.sizeof(POINTER) != 8:
        raise UnsupportedWindowsHost()


class RootPrelaunchFailure(Exception):
    """A root owner failed before it attempted any process creation."""

    def __init__(self, error):
        super().__init__('Windows root owner failed before process creation')
        self.error = error


class PreRegistrationFailure(RuntimeError):
    """A request was never admitted and every acquired local object closed."""

    def __init__(self, error, connection_error=None):
        super().__init__('Windows nested caller failed before registration')
        self.error = error
        self.connection_error = connection_error


class PreRegistrationCancellation(PreRegistrationFailure):
    """Caller cancellation with the same no-request cleanup proof."""


class OwnerTransportFailure(RuntimeError):
    """The listener failed, although all owner transport resources closed."""


class PipeReply:
    """Own one overlapped message write independently of its connection.

    Windows PipeConnection sends a message-mode WriteFile payload without the
    POSIX stream length prefix. Initiation can therefore share the failure gate
    without waiting for a peer to read. The original operation, buffer and
    duplicated handle remain owned until terminal completion, including after
    cancellation. No private PipeConnection send state is borrowed.
    https://github.com/python/cpython/blob/v3.15.2/Lib/multiprocessing/connection.py
    https://learn.microsoft.com/windows/win32/api/ioapiset/nf-ioapiset-cancelioex
    """

    pending_replies = set()
    pending_lock = threading.Lock()

    def __init__(self, native, raw, *, api=None):
        if api is None:
            import _winapi as api
        self.native, self.api, self.raw = native, api, raw
        self.handle = None
        self.operation = None
        self.pending = False
        self.initiation_entered = False
        self.initiation_confirmed = False
        self.delivery_error = None

    def start(self, connection):
        # Register ownership before acquisition so an unexpected exception in
        # the observer cannot release a live OVERLAPPED buffer with its frame.
        with self.pending_lock:
            self.pending_replies.add(self)
        self.handle = self.native.duplicate(connection.fileno())
        self.initiation_entered = True
        # An exception can occur while CPython constructs the returned pair
        # after entering WriteFile. No missing Python operation proves that no
        # I/O started, and the C wrapper's error cleanup has no time bound.
        try:
            self.operation, error = self.api.WriteFile(self.handle, self.raw, overlapped=True)
        except OSError as error:
            # CPython disposes its non-pending OVERLAPPED before raising these
            # synchronous native disconnect errors. A returned tuple is only
            # success or ERROR_IO_PENDING; other exceptions remain ambiguous.
            code = getattr(error, 'winerror', None)
            if type(code) is not int or code not in (109, 232, 233):
                raise
            self.initiation_confirmed = True
            self.delivery_error = ReplyDeliveryFailure('Windows reply delivery failed without a pending write')
            raise self.delivery_error from error
        self.initiation_confirmed = True
        self.pending = True
        if error not in (0, 997):
            raise NativeCleanupFailure('Windows reply initiation returned an unconfirmed outcome')

    def finish(self, stop, retain_failure):
        if self.operation is None:
            if self.delivery_error is not None:
                raise self.delivery_error
            if self.initiation_entered:
                raise NativeCleanupFailure('Windows reply initiation outcome is unconfirmed')
            return
        cancellation_requested = False
        deadline = time.monotonic() + CONNECT_TIMEOUT
        failure_reported = False
        while self.pending:
            try:
                count, error = self.operation.GetOverlappedResult(False)
            except OSError as error:
                code = getattr(error, 'winerror', None)
                if code in (109, 232, 233, 995):
                    self.pending = False
                    raise
                if code != 996 and not failure_reported:
                    failure = NativeCleanupFailure('Windows reply completion is unconfirmed')
                    failure.__cause__ = error
                    retain_failure(failure)
                    failure_reported = True
            except BaseException as error:
                if not failure_reported:
                    failure = NativeCleanupFailure('Windows reply completion is unconfirmed')
                    failure.__cause__ = error
                    retain_failure(failure)
                    failure_reported = True
            else:
                if error != 996:
                    self.pending = False
                    if error or count != len(self.raw):
                        raise OSError(error, 'Windows reply was not completely delivered')
                    return
            if not cancellation_requested and (stop.is_set() or failure_reported or time.monotonic() >= deadline):
                cancellation_requested = True
                try:
                    self.operation.cancel()
                except BaseException as error:
                    failure = NativeCleanupFailure('Windows reply cancellation is unconfirmed')
                    failure.__cause__ = error
                    retain_failure(failure)
                    failure_reported = True
            # Retain the same operation after an unconfirmed cancellation. The
            # owner has an independent bounded join and withholds its receipt;
            # the sender must not free a buffer still owned by Windows.
            time.sleep(POLL_MILLISECONDS / 1000)

    def close(self):
        if self.pending:
            raise NativeCleanupFailure('Windows reply operation is still pending')
        if self.handle is not None:
            handle, self.handle = self.handle, None
            try:
                self.native.close(handle)
            except BaseException as error:
                raise NativeCleanupFailure('Windows reply handle cleanup is unconfirmed') from error
        if self.initiation_entered and not self.initiation_confirmed:
            raise NativeCleanupFailure('Windows reply initiation outcome is unconfirmed')
        with self.pending_lock:
            self.pending_replies.discard(self)


class Listener:
    """Own the pending overlapped accept until it completes or is cancelled.

    The stdlib listener removes that handle from its close queue before waiting.
    Keep it in this accepting thread instead, cancel its overlapped operation on
    shutdown, and release it before the owner joins this thread. Authentication
    belongs to the accepted connection, not the listening endpoint.
    """

    # A failed cancellation cannot authorize releasing an OVERLAPPED structure
    # still owned by Windows. Keep its listener alive until deferred observation
    # reaches a terminal result. This is retention, never cleanup proof.
    pending_listeners = set()
    pending_lock = threading.Lock()

    def __init__(self, address, stop, *, api=None):
        if api is None:
            import _winapi as api
        self.api, self.address, self.stop = api, address, stop
        self.pending_accept = None
        self.deferred_cleanup_error = None
        self.deferred_thread = None
        self.handle = self.new_handle(first=True)

    def new_handle(self, *, first=False):
        api = self.api
        flags = api.PIPE_ACCESS_DUPLEX | api.FILE_FLAG_OVERLAPPED
        if first:
            flags |= api.FILE_FLAG_FIRST_PIPE_INSTANCE
        return api.CreateNamedPipe(self.address, flags,
            api.PIPE_TYPE_MESSAGE | api.PIPE_READMODE_MESSAGE | api.PIPE_WAIT,
            api.PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, api.NULL)

    def poll_completion(self, operation):
        """Never wait on a nonsignaled completion event.

        CPython raises OSError for terminal disconnects rather than returning
        them in the result tuple. Its already-connected named-pipe fast path
        instead sets the original manual-reset event without a pending native
        operation. GetOverlappedResult(False) can still report IO_INCOMPLETE on
        that path. As in the stdlib, read the waited result only after this
        exact event is signaled. This listener never resets or reuses it, and
        the zero-time wait cannot consume a manual-reset event's signal.
        https://github.com/python/cpython/blob/v3.15.2/Modules/_winapi.c
        https://github.com/python/cpython/blob/v3.15.2/Lib/multiprocessing/connection.py
        """
        def observe(wait):
            try:
                result = operation.GetOverlappedResult(wait)
            except OSError as error:
                code = getattr(error, 'winerror', None)
                if code == 996:
                    return None
                if code in (109, 232, 233, 995):
                    self.pending_accept = None
                    return (0, code)
                raise
            if result[1] == 996:
                return None
            if result[1] not in (0, 109, 232, 233, 995):
                raise OSError(result[1], 'Windows pipe completion outcome is unconfirmed')
            self.pending_accept = None
            return result

        result = observe(False)
        if result is not None:
            return result
        ready = self.api.WaitForMultipleObjects([operation.event], False, 0)
        if ready == 258:
            return None
        if ready != 0:
            raise OSError('unexpected Windows pipe completion event result')
        return observe(True)

    def complete(self, operation, *, cancel=False):
        failure = None
        deadline = time.monotonic() + ACCEPT_COMPLETION_TIMEOUT
        cancellation_requested = False
        result = None
        while True:
            if (cancel or self.stop.is_set()) and not cancellation_requested:
                cancellation_requested = True
                try:
                    operation.cancel()
                except BaseException as error:
                    failure = error
            try:
                result = self.poll_completion(operation)
                if result is not None:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('Windows active pipe accept did not complete within its bound')
                waited = self.api.WaitForMultipleObjects([operation.event], False,
                    max(1, min(POLL_MILLISECONDS, int(remaining * 1000))))
                if waited not in (0, 258):
                    raise OSError('unexpected Windows pipe completion wait result')
            except BaseException as error:
                failure = failure or error
                break
        if failure is not None:
            raise NativeCleanupFailure('Windows active pipe accept completion is unconfirmed') from failure
        return result

    def defer_pending_accept(self):
        """Retain a pending accept after a bounded refusal, then retire it.

        Cancellation is only a request. Neither its failure nor a timeout makes
        closing the active handle or freeing the operation safe. The accepting
        thread returns an unconfirmed failure; this observer holds both exact
        native objects until their own terminal completion is observed.
        https://learn.microsoft.com/windows/win32/api/ioapiset/nf-ioapiset-cancelioex
        """
        handle, operation = self.pending_accept
        with self.pending_lock:
            self.pending_listeners.add(self)

        def finish():
            try:
                # A failed wait can transfer ownership here before shutdown
                # ever requested cancellation. Retain both exact objects even
                # if this request fails; only completion permits retirement.
                try:
                    operation.cancel()
                except BaseException as error:
                    self.deferred_cleanup_error = error
                while self.pending_accept is not None:
                    try:
                        if self.poll_completion(operation) is not None:
                            break
                    except BaseException as error:
                        self.deferred_cleanup_error = error
                        if self.pending_accept is None:
                            break
                    # Do not trust a failing wait API, or block indefinitely on
                    # an event whose cancellation has not been acknowledged.
                    time.sleep(POLL_MILLISECONDS / 1000)
                try:
                    self.api.CloseHandle(handle)
                except BaseException as error:
                    self.deferred_cleanup_error = error
            finally:
                if self.pending_accept is None:
                    with self.pending_lock:
                        self.pending_listeners.discard(self)

        self.deferred_thread = threading.Thread(target=finish, name='tprm-pending-accept', daemon=True)
        try:
            self.deferred_thread.start()
        except BaseException as error:
            # Keep the registry entry if an observer cannot start. Reusing or
            # freeing either native identity would be less safe than retention.
            self.deferred_cleanup_error = error

    def accept(self):
        api = self.api
        while not self.stop.is_set():
            # Keep another instance available while the accepted peer is handled.
            replacement = self.new_handle()
            handle, self.handle = self.handle, replacement
            accepted = False
            try:
                try:
                    operation = api.ConnectNamedPipe(handle, overlapped=True)
                    self.pending_accept = (handle, operation)
                except OSError as error:
                    if error.winerror in (109, 232, 233):
                        continue  # The peer connected and disconnected already.
                    raise
                try:
                    while not self.stop.is_set():
                        waited = api.WaitForMultipleObjects([operation.event], False, POLL_MILLISECONDS)
                        if waited == 0:
                            break
                        if waited != 258:
                            raise OSError('unexpected Windows pipe accept wait result')
                    _, error = self.complete(operation, cancel=self.stop.is_set())
                    if self.stop.is_set():
                        return None
                    if error in (109, 232, 233):
                        continue  # A pending connection lost only its peer.
                    if error:
                        raise OSError(error, 'Windows pipe accept failed')
                except NativeCleanupFailure:
                    raise
                except BaseException:
                    self.complete(operation, cancel=True)
                    raise
                from multiprocessing.connection import PipeConnection
                connection = PipeConnection(handle)
                accepted = True
                return connection
            except OSError as error:
                if getattr(error, 'winerror', None) in (109, 232, 233):
                    continue
                raise
            finally:
                if not accepted:
                    if self.pending_accept is not None:
                        self.defer_pending_accept()
                    else:
                        try:
                            api.CloseHandle(handle)
                        except BaseException as error:
                            raise NativeCleanupFailure('Windows active pipe handle cleanup is unconfirmed') from error
        return None

    def close(self):
        # The spare is independent of any deferred active accept. A retained
        # operation remains unconfirmed even after the spare closes.
        if self.handle is not None:
            handle, self.handle = self.handle, None
            try:
                self.api.CloseHandle(handle)
            except BaseException as error:
                raise NativeCleanupFailure('Windows spare pipe handle cleanup is unconfirmed') from error
        if self.pending_accept is not None:
            raise NativeCleanupFailure('Windows active pipe accept is retained pending completion')


class PeerHandshake:
    """Bound an owned peer's authentication independently of the debug pump."""

    def __init__(self, connection, stop):
        self.connection, self.stop = connection, stop
        self.deadline = time.monotonic() + CONNECT_TIMEOUT

    def recv_bytes(self, maximum):
        while not self.stop.is_set():
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise AuthenticationError('Windows peer authentication timed out')
            if self.connection.poll(min(0.025, remaining)):
                return self.connection.recv_bytes(maximum)
        raise AuthenticationError('Windows peer authentication was cancelled')

    def send_bytes(self, value):
        # The stdlib challenge exchange emits only small messages. Their total
        # fits the dedicated 64 KiB server output buffer even if a peer stalls.
        if self.stop.is_set() or time.monotonic() >= self.deadline or len(value) > 256:
            raise AuthenticationError('Windows peer authentication exceeded its bound')
        self.connection.send_bytes(value)


def native_close_range(raw):
    """Return the exact KiRaiseUserExceptionDispatcher RUNTIME_FUNCTION range.

    PE offsets and the x64 exception directory are documented by Microsoft:
    https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
    https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64
    Export proximity and a neighboring export never define this range.
    """
    def require(condition, message):
        if not condition:
            raise ValueError(message)

    require(isinstance(raw, bytes) and 64 <= len(raw) <= 128 * 1024 * 1024,
            'native image file is outside the supported byte bound')

    def number(offset, format_):
        size = struct.calcsize(format_)
        require(0 <= offset <= len(raw) - size, 'native image integer exceeds file bounds')
        return struct.unpack_from(format_, raw, offset)[0]

    require(raw[:2] == b'MZ', 'native image lacks DOS signature')
    pe = number(0x3c, '<I')
    require(64 <= pe <= len(raw) - 24 and raw[pe:pe + 4] == b'PE\0\0',
            'native image lacks a bounded PE signature')
    machine = number(pe + 4, '<H')
    require(machine == 0x8664, 'native close origin requires an AMD64 image')
    section_count = number(pe + 6, '<H')
    require(1 <= section_count <= 96, 'native image section count is unsupported')
    optional_size = number(pe + 20, '<H')
    optional = pe + 24
    optional_end = optional + optional_size
    require(optional_size >= 144 and optional_end <= len(raw),
            'native PE optional header is truncated')
    require(number(optional, '<H') == 0x20b, 'native close origin requires PE32+')
    image_size = number(optional + 56, '<I')
    header_size = number(optional + 60, '<I')
    section_end = optional_end + 40 * section_count
    require(section_end <= header_size <= min(len(raw), image_size),
            'native image header bounds are invalid')
    directory_count = number(optional + 108, '<I')
    require(4 <= directory_count <= (optional_size - 112) // 8,
            'native image data directory count exceeds the optional header')
    sections = []
    raw_ranges = []
    for index in range(section_count):
        entry = optional_end + 40 * index
        virtual_size = number(entry + 8, '<I')
        address = number(entry + 12, '<I')
        raw_size = number(entry + 16, '<I')
        raw_offset = number(entry + 20, '<I')
        characteristics = number(entry + 36, '<I')
        mapped_size = max(virtual_size, raw_size)
        require(mapped_size > 0 and header_size <= address < image_size and
                mapped_size <= image_size - address, 'native section exceeds image bounds')
        if raw_size:
            require(header_size <= raw_offset <= len(raw) - raw_size,
                    'native section exceeds file bounds')
            raw_ranges.append((raw_offset, raw_offset + raw_size))
        sections.append((address, address + mapped_size, raw_offset, raw_size, characteristics))
    for ranges in (sorted((s[0], s[1]) for s in sections), sorted(raw_ranges)):
        require(all(previous[1] <= current[0] for previous, current in zip(ranges, ranges[1:])),
                'native image section ranges overlap')

    def file_offset(rva, size=1, executable=False):
        require(0 <= rva < image_size and size > 0 and size <= image_size - rva,
                'native image RVA exceeds image bounds')
        matches = []
        for start, end, raw_offset, raw_size, characteristics in sections:
            delta = rva - start
            if 0 <= delta and rva + size <= end and delta + size <= raw_size:
                if not executable or characteristics & 0x20000000:
                    matches.append(raw_offset + delta)
        require(len(matches) == 1, 'native image RVA lacks one complete permitted file range')
        return matches[0]

    directory = optional + 112
    export_rva = number(directory, '<I')
    export_size = number(directory + 4, '<I')
    require(export_rva and export_size >= 40, 'native image has no complete export directory')
    export_offset = file_offset(export_rva, export_size)
    function_count = number(export_offset + 20, '<I')
    name_count = number(export_offset + 24, '<I')
    require(1 <= function_count <= 100000 and 1 <= name_count <= 100000,
            'native export counts are outside the supported bound')
    function_table = file_offset(number(export_offset + 28, '<I'), 4 * function_count)
    name_table = file_offset(number(export_offset + 32, '<I'), 4 * name_count)
    ordinal_table = file_offset(number(export_offset + 36, '<I'), 2 * name_count)
    matches = []
    for index in range(name_count):
        name_rva = number(name_table + 4 * index, '<I')
        start = file_offset(name_rva)
        # Each byte through the terminator must belong to the same raw section.
        terminator = raw.find(b'\0', start, min(start + 512, len(raw)))
        require(terminator >= start, 'native export name is unbounded')
        file_offset(name_rva, terminator - start + 1)
        name = raw[start:terminator]
        require(name.isascii(), 'native export name is not ASCII')
        ordinal = number(ordinal_table + 2 * index, '<H')
        require(ordinal < function_count, 'native export ordinal exceeds its address table')
        if name == b'KiRaiseUserExceptionDispatcher':
            matches.append(number(function_table + 4 * ordinal, '<I'))
    require(len(matches) == 1, 'native close dispatcher export is missing or ambiguous')
    target = matches[0]
    require(target and not export_rva <= target < export_rva + export_size,
            'native close dispatcher export is null or forwarded')
    file_offset(target, executable=True)

    exception_rva = number(directory + 3 * 8, '<I')
    exception_size = number(directory + 3 * 8 + 4, '<I')
    require(exception_rva and exception_rva % 4 == 0 and exception_size > 0 and
            exception_size % 12 == 0 and exception_size // 12 <= 1000000,
            'native runtime-function directory is missing or malformed')
    table = file_offset(exception_rva, exception_size)
    previous_end = 0
    target_entries = []
    for offset in range(table, table + exception_size, 12):
        begin, end, unwind = struct.unpack_from('<III', raw, offset)
        require(0 < begin < end <= image_size and begin >= previous_end,
                'native runtime-function entries overlap or are not ordered')
        file_offset(begin, end - begin, executable=True)
        require(unwind and unwind % 4 == 0, 'native unwind RVA is not DWORD aligned')
        file_offset(unwind, 4)
        previous_end = end
        if begin == target:
            target_entries.append((begin, end, unwind))
    require(len(target_entries) == 1, 'native dispatcher has no unique exact runtime-function start')
    begin, end, unwind = target_entries[0]

    def validate_unwind(rva, seen):
        require(rva not in seen and len(seen) < 32, 'native unwind chain is cyclic or too deep')
        seen.add(rva)
        offset = file_offset(rva, 4)
        version_flags = raw[offset]
        version, flags = version_flags & 7, version_flags >> 3
        require(version == 1 and flags & ~7 == 0 and not (flags & 4 and flags & 3),
                'native dispatcher unwind header is unsupported')
        code_count = raw[offset + 2]
        trailer = 4 + 2 * ((code_count + 1) & ~1)
        record_size = trailer + (12 if flags & 4 else 4 if flags & 3 else 0)
        file_offset(rva, record_size)
        if flags & 4:
            chain_begin, chain_end, chain_unwind = struct.unpack_from('<III', raw, offset + trailer)
            require(0 < chain_begin < chain_end <= image_size and chain_unwind and chain_unwind % 4 == 0,
                    'native chained unwind record is invalid')
            file_offset(chain_begin, chain_end - chain_begin, executable=True)
            validate_unwind(chain_unwind, seen)
        elif flags & 3:
            handler = number(offset + trailer, '<I')
            file_offset(handler, executable=True)

    validate_unwind(unwind, set())
    return {'machine': machine, 'image_size': image_size, 'export_rva': target,
            'begin_rva': begin, 'end_rva': end, 'unwind_rva': unwind,
            'sha256': hashlib.sha256(raw).hexdigest()}


class Native:
    """Narrow documented Win32 operations; no process is reopened for exit proof."""

    def __init__(self):
        if os.name != 'nt':
            raise OSError('Windows process ownership requires native Windows')
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        require_supported_host(kernel=self.kernel)
        self.close_origin_profiles = {}
        signatures = {
            'CreateJobObjectW': ((POINTER, ctypes.c_wchar_p), HANDLE),
            'SetInformationJobObject': ((HANDLE, ctypes.c_int, POINTER, DWORD), BOOL),
            'QueryInformationJobObject': ((HANDLE, ctypes.c_int, POINTER, DWORD, POINTER), BOOL),
            'AssignProcessToJobObject': ((HANDLE, HANDLE), BOOL),
            'TerminateJobObject': ((HANDLE, ctypes.c_uint32), BOOL),
            'IsProcessInJob': ((HANDLE, HANDLE, ctypes.POINTER(BOOL)), BOOL),
            'GetCurrentProcess': ((), HANDLE),
            'GetCurrentThread': ((), HANDLE),
            'GetCurrentProcessId': ((), DWORD),
            'CancelSynchronousIo': ((HANDLE,), BOOL),
            'DuplicateHandle': ((HANDLE, HANDLE, HANDLE, ctypes.POINTER(HANDLE), DWORD, BOOL, DWORD), BOOL),
            'OpenProcess': ((DWORD, BOOL, DWORD), HANDLE),
            'WaitForSingleObject': ((HANDLE, DWORD), DWORD),
            'TerminateProcess': ((HANDLE, DWORD), BOOL),
            'CloseHandle': ((HANDLE,), BOOL),
            'WaitForDebugEvent': ((ctypes.POINTER(DebugEvent), DWORD), BOOL),
            'ContinueDebugEvent': ((DWORD, DWORD, DWORD), BOOL),
            'DebugSetProcessKillOnExit': ((BOOL,), BOOL),
            'GetNamedPipeClientProcessId': ((HANDLE, ctypes.POINTER(DWORD)), BOOL),
            'GetNamedPipeServerProcessId': ((HANDLE, ctypes.POINTER(DWORD)), BOOL),
            'GetStdHandle': ((DWORD,), HANDLE),
            'GetFileType': ((HANDLE,), DWORD),
            'PeekNamedPipe': ((HANDLE, POINTER, DWORD, POINTER, ctypes.POINTER(DWORD), POINTER), BOOL),
            'IsDebuggerPresent': ((), BOOL),
            'GetSystemDirectoryW': ((ctypes.c_wchar_p, DWORD), DWORD),
            'GetFinalPathNameByHandleW': ((HANDLE, ctypes.c_wchar_p, DWORD, DWORD), DWORD),
            'GetFileInformationByHandle': ((HANDLE, ctypes.POINTER(FileInformation)), BOOL),
            'CreateFileW': ((ctypes.c_wchar_p, DWORD, DWORD, POINTER, DWORD, DWORD, HANDLE), HANDLE),
            'SetNamedPipeHandleState': ((HANDLE, ctypes.POINTER(DWORD), POINTER, POINTER), BOOL),
            'WriteFile': ((HANDLE, POINTER, DWORD, ctypes.POINTER(DWORD), POINTER), BOOL),
            'CreateFileMappingW': ((HANDLE, POINTER, DWORD, DWORD, DWORD, ctypes.c_wchar_p), HANDLE),
            'MapViewOfFile': ((HANDLE, DWORD, DWORD, DWORD, ctypes.c_size_t), POINTER),
            'UnmapViewOfFile': ((POINTER,), BOOL),
        }
        for name, (arguments, result) in signatures.items():
            function = getattr(self.kernel, name)
            function.argtypes, function.restype = arguments, result

    @staticmethod
    def error():
        return ctypes.WinError(ctypes.get_last_error())

    def close(self, handle):
        if handle and not self.kernel.CloseHandle(handle):
            raise self.error()

    def duplicate(self, handle, source=None):
        result = HANDLE()
        current = self.kernel.GetCurrentProcess()
        if not self.kernel.DuplicateHandle(source or current, handle, current, ctypes.byref(result), 0, False, 2):
            raise self.error()
        return result.value

    def new_reply(self, raw):
        return PipeReply(self, raw)

    def file_identity(self, handle):
        value = FileInformation()
        if not self.kernel.GetFileInformationByHandle(handle, ctypes.byref(value)):
            raise self.error()
        return (int(value.volume), int(value.index_high), int(value.index_low),
                (int(value.size_high) << 32) | int(value.size_low),
                (int(value.write_high) << 32) | int(value.write_low))

    def image_bytes(self, handle, length):
        """Read an existing image without changing its shared file position."""
        if not 0 < length <= 128 * 1024 * 1024:
            raise ValueError('Windows system image exceeds its size bound')
        mapping = view = None
        cleanup_error = None
        try:
            mapping = self.kernel.CreateFileMappingW(handle, None, 2, 0, 0, None)
            if not mapping:
                raise self.error()
            view = self.kernel.MapViewOfFile(mapping, 4, 0, 0, length)
            if not view:
                raise self.error()
            return ctypes.string_at(view, length)
        finally:
            if view:
                try:
                    if not self.kernel.UnmapViewOfFile(view):
                        cleanup_error = self.error()
                except OSError as error:
                    cleanup_error = error
            if mapping:
                try:
                    self.close(mapping)
                except OSError as error:
                    cleanup_error = error
            if cleanup_error is not None:
                raise NativeCleanupFailure('Windows system image mapping cleanup is unconfirmed') from cleanup_error

    def close_origin(self, image_handle, base):
        """Bind a native dispatcher range to the actual loaded system image.

        A basename is only a cheap filter. The debug event file must have the
        same filesystem identity as ntdll.dll in the Windows system directory.
        Its exact export and x64 RUNTIME_FUNCTION provide the function bounds;
        no observer-process address, reserved flag, or nearby export is used.
        """
        source = None
        try:
            path = ctypes.create_unicode_buffer(32768)
            count = self.kernel.GetFinalPathNameByHandleW(image_handle, path, len(path), 0)
            if not count or count >= len(path):
                return None
            if path.value.replace('\\', '/').rsplit('/', 1)[-1].lower() != 'ntdll.dll':
                return None
            directory = ctypes.create_unicode_buffer(32768)
            count = self.kernel.GetSystemDirectoryW(directory, len(directory))
            if not count or count >= len(directory):
                return None
            source = self.kernel.CreateFileW(directory.value.rstrip('\\/') + '\\ntdll.dll',
                0x80000000, 7, None, 3, 0x80, None)
            if source in (None, ctypes.c_void_p(-1).value):
                source = None
                return None
            identity = self.file_identity(source)
            if identity != self.file_identity(image_handle) or not (identity[1] or identity[2]):
                return None
            profile = self.close_origin_profiles.get(identity)
            if profile is None:
                profile = native_close_range(self.image_bytes(image_handle, identity[3]))
                if identity != self.file_identity(source) or identity != self.file_identity(image_handle):
                    return None
                self.close_origin_profiles[identity] = profile
            return {**profile, 'base': int(base), 'file_identity': list(identity),
                    'identity_source': 'debug-event file matched Windows system-directory ntdll.dll'}
        except NativeCleanupFailure:
            raise
        except (OSError, ValueError, struct.error):
            return None  # Unknown origin uses the worker's normal exception path.
        finally:
            if source:
                try:
                    self.close(source)
                except OSError as error:
                    raise NativeCleanupFailure('Windows system image file cleanup is unconfirmed') from error

    def create_job(self):
        handle = self.kernel.CreateJobObjectW(None, None)
        if not handle:
            raise self.error()
        limits = ExtendedLimits()
        limits.basic.flags = 0x2000
        if not self.kernel.SetInformationJobObject(handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = self.error()
            try:
                self.close(handle)
            except BaseException as cleanup_error:
                raise NativeCleanupFailure('Windows job setup cleanup is unconfirmed') from cleanup_error
            raise error
        return handle

    def assign(self, job, handle):
        if not self.kernel.AssignProcessToJobObject(job, handle):
            raise self.error()

    def in_job(self, handle, job):
        result = BOOL()
        if not self.kernel.IsProcessInJob(handle, job, ctypes.byref(result)):
            raise self.error()
        return bool(result.value)

    def signaled(self, handle):
        result = self.kernel.WaitForSingleObject(handle, 0)
        if result == 0:
            return True
        if result == 258:
            return False
        raise self.error() if result == 0xffffffff else OSError('unexpected Windows process wait result')

    def terminate(self, handle):
        if self.signaled(handle):
            return True
        if not self.kernel.TerminateProcess(handle, 1):
            code = ctypes.get_last_error()
            if not self.signaled(handle):
                if code == 5:
                    # An exit event may already be queued. This is never exit
                    # proof: the event and the retained handle must still finish.
                    return False
                raise ctypes.WinError(code)
        return True

    def total_processes(self, job):
        accounting = BasicAccounting()
        if not self.kernel.QueryInformationJobObject(job, 1, ctypes.byref(accounting),
                                                     ctypes.sizeof(accounting), None):
            raise self.error()
        return int(accounting.total_processes)

    def emergency_stop(self, job):
        if not self.kernel.TerminateJobObject(job, 1):
            raise self.error()

    def event(self, milliseconds=POLL_MILLISECONDS):
        event = DebugEvent()
        if self.kernel.WaitForDebugEvent(ctypes.byref(event), milliseconds):
            return event
        error = ctypes.get_last_error()
        if error in (121, 258):
            return None
        raise ctypes.WinError(error)

    def continue_event(self, event, status=DBG_CONTINUE):
        if not self.kernel.ContinueDebugEvent(event.pid, event.tid, status):
            raise self.error()

    def kill_on_debugger_exit(self):
        if not self.kernel.DebugSetProcessKillOnExit(True):
            raise self.error()

    def pipe_pid(self, connection, *, server=False):
        result = DWORD()
        function = self.kernel.GetNamedPipeServerProcessId if server else self.kernel.GetNamedPipeClientProcessId
        if not function(connection.fileno(), ctypes.byref(result)):
            raise self.error()
        return result.value

    def standard_handles(self):
        invalid = ctypes.c_void_p(-1).value
        return [None if handle in (None, invalid) else int(handle)
                for handle in (self.kernel.GetStdHandle(0xfffffff5), self.kernel.GetStdHandle(0xfffffff4))]

    def output_descriptors(self, pid, handles):
        """Duplicate only caller output objects while its identity is reserved."""
        import msvcrt
        source = self.kernel.OpenProcess(0x0040, False, pid)  # PROCESS_DUP_HANDLE
        if not source:
            raise self.error()
        descriptors = []
        failure = None
        cleanup_error = None
        try:
            for handle in handles:
                if handle is None:
                    descriptors.append(subprocess.DEVNULL)
                    continue
                duplicate = self.duplicate(handle, source)
                try:
                    if self.kernel.GetFileType(duplicate) != 3:
                        raise OSError('nested Windows output must use a caller-owned pipe')
                    descriptors.append(msvcrt.open_osfhandle(duplicate, os.O_WRONLY | os.O_BINARY))
                except BaseException:
                    try:
                        self.close(duplicate)
                    except BaseException as error:
                        raise NativeCleanupFailure('Windows duplicated output handle cleanup is unconfirmed') from error
                    raise
        except BaseException as error:
            failure = error
        try:
            self.close(source)
        except BaseException as error:
            cleanup_error = error
        if failure is not None or cleanup_error is not None:
            for descriptor in descriptors:
                if descriptor >= 0:
                    try:
                        os.close(descriptor)
                    except BaseException as error:
                        cleanup_error = error
            if cleanup_error is not None:
                raise NativeCleanupFailure('Windows output acquisition cleanup is unconfirmed') from cleanup_error
            raise failure
        return descriptors

    def available_pipe_bytes(self, handle):
        available = DWORD()
        if self.kernel.PeekNamedPipe(handle, None, 0, None, ctypes.byref(available), None):
            return available.value
        error = ctypes.get_last_error()
        if error in (109, 232):  # Broken/disconnected pipe after every writer exits.
            return None
        raise ctypes.WinError(error)

    def current_thread_handle(self):
        return self.duplicate(self.kernel.GetCurrentThread())

    def open_pipe_handle(self, address):
        # A returned INVALID_HANDLE_VALUE is positive evidence that this call
        # acquired no handle. An exception without a returned result is not.
        # https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-createfilew
        handle = self.kernel.CreateFileW(address, 0xc0000000, 0, None, 3, 0x40000000, None)
        if handle == HANDLE(-1).value:
            return None, self.error()
        if not handle:
            raise NativeCleanupFailure('Windows pipe acquisition returned an invalid native identity')
        return handle, None

    def configure_pipe(self, handle):
        mode = DWORD(2)  # PIPE_READMODE_MESSAGE, matching stdlib PipeClient.
        if not self.kernel.SetNamedPipeHandleState(handle, ctypes.byref(mode), None, None):
            raise self.error()

    @staticmethod
    def pipe_connection(handle):
        from multiprocessing.connection import PipeConnection
        return PipeConnection(handle)

    def same_output_pipe(self, first, second):
        """Compare live handles, not Windows CRT's non-unique zero inode."""
        import msvcrt
        handles = msvcrt.get_osfhandle(first), msvcrt.get_osfhandle(second)
        kinds = tuple(self.kernel.GetFileType(handle) for handle in handles)
        if 0 in kinds:
            raise OSError('Windows output destination type is unknown')
        if any(kind != 3 for kind in kinds):
            return False
        # https://learn.microsoft.com/windows/win32/api/handleapi/nf-handleapi-compareobjecthandles
        compare = ctypes.WinDLL('kernelbase', use_last_error=True).CompareObjectHandles
        compare.argtypes, compare.restype = (HANDLE, HANDLE), BOOL
        return bool(compare(*handles))

    def write_output(self, descriptor, data):
        # The relay makes only its private duplicate binary before writing.
        # CRT file/console writes retain O_APPEND and the shared file offset
        # without translating worker bytes again. Pipes need native completion:
        # CRT os.write can translate ERROR_OPERATION_ABORTED into an errno.
        import msvcrt
        handle = msvcrt.get_osfhandle(descriptor)
        kind = self.kernel.GetFileType(handle)
        if kind == 0:
            error = ctypes.get_last_error()
            if error:
                raise ctypes.WinError(error)
        if kind != 3:  # FILE_TYPE_PIPE
            return os.write(descriptor, data)
        written = DWORD()
        if not self.kernel.WriteFile(handle, data, len(data), ctypes.byref(written), None):
            raise self.error()
        return written.value

    def cancel_thread_io(self, handle):
        # An original duplicated thread handle selects only this relay's I/O.
        # ERROR_NOT_FOUND is the documented race with normal completion.
        # https://learn.microsoft.com/windows/win32/api/ioapiset/nf-ioapiset-cancelsynchronousio
        if self.kernel.CancelSynchronousIo(handle):
            return True
        error = ctypes.get_last_error()
        if error != 1168:
            raise ctypes.WinError(error)
        return False


class OutputRelay:
    """Keep console/file writes in their owning caller; transfer pipe handles."""

    def __init__(self, native):
        import msvcrt
        try:
            self.native = native
            self.stop = threading.Event()
            self.writers, self.threads, self.handles = [], [], []
            self.cleanup_errors = queue.Queue()
            self.delivery_errors = queue.Queue()
            self.cancellation_errors = queue.Queue()
            self.io_threads = []
            self.io_lock = threading.Lock()
            # Reserve every descriptor slot before native acquisition. Inserting
            # into an existing list slot cannot fail by growing a resource ledger.
            self.pending_descriptors = [None, None, None, None]
            self.writers = [None, None]
            self.handles = [None, None]
        except BaseException as error:
            # No descriptor acquisition has begun during bookkeeping setup.
            raise OutputRelaySetupFailure(error) from error
        acquisition_recording_incomplete = False
        try:
            for index, destination in enumerate((1, 2)):
                output_slot, reader_slot = index * 2, index * 2 + 1
                acquisition_recording_incomplete = True
                try:
                    self.pending_descriptors[output_slot] = os.dup(destination)
                except OSError:
                    acquisition_recording_incomplete = False
                    raise  # The CRT reported no returned descriptor.
                acquisition_recording_incomplete = False
                output = self.pending_descriptors[output_slot]
                destination_record = capture_output_destination(
                    destination, retained_descriptor=output, native=native)
                # setmode changes only the duplicated CRT descriptor's text
                # mode; append and current-offset behavior remain unchanged.
                msvcrt.setmode(output, getattr(os, 'O_BINARY', 0x8000))
                acquisition_recording_incomplete = True
                # An opaque os.pipe error may follow a partial handle-to-CRT
                # transfer. No returned pair does not prove no resource exists.
                reader, writer = os.pipe()
                self.pending_descriptors[reader_slot] = reader
                self.writers[index] = writer
                acquisition_recording_incomplete = False
                self.handles[index] = msvcrt.get_osfhandle(writer)
                read_handle = msvcrt.get_osfhandle(reader)
                current_thread = {'handle': None, 'start_entered': False,
                                  'resources_closed': False, 'claim_closed': False,
                                  'delivery_complete': False, 'destination': destination_record}
                self.io_threads.append(current_thread)

                def relay(read_fd=reader, output_fd=output, handle=read_handle, current=current_thread,
                          read_slot=reader_slot, out_slot=output_slot):
                    writable = True
                    claimed = False
                    try:
                        with self.io_lock:
                            if current['claim_closed']:
                                return  # Rollback already retired these descriptors.
                            self.pending_descriptors[read_slot] = None
                            self.pending_descriptors[out_slot] = None
                            claimed = True
                            current['handle'] = native.current_thread_handle()
                        while not self.stop.is_set():
                            available = native.available_pipe_bytes(handle)
                            if available is None:
                                current['delivery_complete'] = writable
                                return
                            if not available:
                                self.stop.wait(0.01)
                                continue
                            data = os.read(read_fd, min(available, 65536))
                            if not data:
                                current['delivery_complete'] = writable
                                return
                            while writable and data and not self.stop.is_set():
                                try:
                                    size = native.write_output(output_fd, data)
                                    if size <= 0:
                                        raise OSError('Windows output relay made no progress')
                                    data = data[size:]
                                except OSError as error:
                                    # A closed user's output pipe cannot prevent
                                    # supervision or strand a nested worker.
                                    self.delivery_errors.put((error, current['destination']))
                                    writable = False
                    except OSError as error:
                        self.delivery_errors.put((error, current['destination']))
                        return
                    finally:
                        resources_closed = True
                        for descriptor in (read_fd, output_fd) if claimed else ():
                            try:
                                os.close(descriptor)
                            except OSError as error:
                                resources_closed = False
                                self.cleanup_errors.put(error)
                        # Serialize retirement with CancelSynchronousIo so an
                        # observer can never cancel through a reused handle.
                        with self.io_lock:
                            thread_handle, current['handle'] = current['handle'], None
                            if thread_handle is not None:
                                try:
                                    native.close(thread_handle)
                                except OSError as error:
                                    resources_closed = False
                                    self.cleanup_errors.put(error)
                        current['resources_closed'] = resources_closed

                thread = threading.Thread(target=relay, daemon=True)
                self.threads.append(thread)
                # The target and rollback share a locked claim. Until the
                # target claims them, the constructor retains both descriptors,
                # including when start fails before publishing a thread ident.
                current_thread['start_entered'] = True
                thread.start()
        except BaseException as error:
            delivery_error = None
            try:
                self.close(rollback=True)
            except OutputDeliveryFailure as secondary:
                delivery_error = secondary
            except BaseException as cleanup_error:
                failure = NativeCleanupFailure('Windows output relay setup cleanup is unconfirmed')
                failure.setup_error = error
                raise failure from cleanup_error
            if acquisition_recording_incomplete:
                failure = NativeCleanupFailure('Windows relay acquisition recording is unconfirmed')
                if delivery_error is not None:
                    failure.output_delivery_error = delivery_error
                raise failure from error
            raise OutputRelaySetupFailure(error, delivery_error) from error

    def close_pending_descriptors(self):
        # A late-starting target can never touch an identity retired here.
        with self.io_lock:
            for current in self.io_threads:
                current['claim_closed'] = True
            pending, self.pending_descriptors = getattr(self, 'pending_descriptors', []), []
        for descriptor in pending:
            if descriptor is None:
                continue
            try:
                os.close(descriptor)
            except OSError as error:
                self.cleanup_errors.put(error)

    def close(self, *, rollback=False):
        join_failure = None
        drain_incomplete = False
        drain_destinations = []

        def alive(thread, *, observe_drain=False, current=None):
            nonlocal join_failure, drain_incomplete
            try:
                running = thread.is_alive()
                if observe_drain and running and not (current or {}).get('delivery_complete', False):
                    drain_incomplete = True
                    drain_destinations.append((current or {}).get('destination'))
                return running
            except BaseException as error:
                join_failure = join_failure or error
                return True  # An observation error is not thread exit proof.

        def join(thread, duration):
            nonlocal join_failure
            try:
                if thread.ident is not None:
                    thread.join(duration)
            except BaseException as error:
                join_failure = join_failure or error

        if rollback:
            self.stop.set()
            self.close_pending_descriptors()
        writers, self.writers = self.writers, []
        for writer in writers:
            if writer is None:
                continue
            try:
                os.close(writer)
            except OSError as error:
                self.cleanup_errors.put(error)
        # EOF is available after the owner has proved every worker exited. The
        # bound also handles transport failure without waiting on unknown work.
        deadline = time.monotonic() + OUTPUT_DRAIN_TIMEOUT
        for thread in self.threads:
            join(thread, max(0, deadline - time.monotonic()))
        # EOF after the last delivered byte completes output independently of
        # the descriptor/thread retirement below. A relay may still be closing
        # its handles after successful delivery; that is not a drain failure.
        for index, thread in enumerate(self.threads):
            current = self.io_threads[index] if index < len(self.io_threads) else None
            alive(thread, observe_drain=True, current=current)
        self.stop.set()
        self.close_pending_descriptors()
        # The caller can keep its destination pipe open without reading it.
        # Request cancellation of the relay's synchronous write, then require
        # the actual thread to stop and close its descriptors before proof.
        deadline = time.monotonic() + CONNECT_TIMEOUT
        while any(alive(thread) for thread in self.threads):
            with self.io_lock:
                for current in self.io_threads:
                    if current['handle'] is not None and not current.get('delivery_complete', False):
                        try:
                            self.native.cancel_thread_io(current['handle'])
                        except OSError as error:
                            self.cancellation_errors.put((error, current.get('destination')))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            for thread in self.threads:
                join(thread, min(POLL_MILLISECONDS / 1000, max(0, deadline - time.monotonic())))
            if join_failure is not None:
                time.sleep(min(POLL_MILLISECONDS / 1000, max(0, deadline - time.monotonic())))
        unretired_start = any(current.get('start_entered') and not current.get('resources_closed')
                             for current in self.io_threads)
        delivery_error = relay_delivery_failure('Windows nested output delivery failed', self.delivery_errors)
        cancellation_error = relay_delivery_failure(
            'Windows nested output cancellation request failed', self.cancellation_errors)
        if cancellation_error is not None:
            if delivery_error is None:
                delivery_error = cancellation_error
            else:
                attach_secondary_failure(delivery_error, cancellation_error, 'cancellation_error')
        if drain_incomplete:
            drain_error = OutputDeliveryFailure(
                'Windows nested output did not drain before its completion bound',
                failed_destinations=None if None in drain_destinations else drain_destinations)
            if delivery_error is None:
                delivery_error = drain_error
            else:
                attach_secondary_failure(delivery_error, drain_error, 'drain_error')
        if join_failure is not None or any(alive(thread) for thread in self.threads) or \
                unretired_start or not self.cleanup_errors.empty():
            failure = NativeCleanupFailure('Windows nested output relay cleanup is unconfirmed')
            attach_secondary_failure(failure, delivery_error, 'output_delivery_error')
            raise failure from join_failure
        if delivery_error is not None:
            raise delivery_error


@dataclass
class Process:
    pid: int
    handle: int
    scopes: tuple
    initial_breakpoint: bool = True
    exit_seen: bool = False
    exit_code: int | None = None
    stopped: bool = False
    termination_requested: bool = False
    close_origins: dict = field(default_factory=dict)
    borrowed_handle: bool = False


@dataclass
class Scope:
    identity: str
    spec: dict
    lineage: tuple
    job: int
    connection: object = None
    process: object = None
    root_pid: int | None = None
    deadline: float | None = None
    cleanup_deadline: float | None = None
    status: str | None = None
    root_code: int | None = None
    root_exit_seen: bool = False
    launch_error: str | None = None
    done: bool = False
    ambiguous_launch: bool = False
    assigned_jobs: list = field(default_factory=list)
    job_members: set = field(default_factory=set)
    gate_thread: object = None
    gate_error: str | None = None
    gate_protocol: bool = False
    command_created: bool = False


class Owner:
    """A single creating thread owns launches, debug events and acknowledgements."""

    def __init__(self, native, *, popen=subprocess.Popen, clock=time.monotonic):
        self.native, self.popen, self.clock = native, popen, clock
        self.scopes, self.processes, self.roots = {}, {}, {}
        self.messages = queue.Queue()
        self.listener = None
        self.listener_thread = None
        self.listener_close_attempted = False
        self.receive_threads = []
        self.reply_threads = []
        self.connections = set()
        self.connection_lock = threading.Lock()
        self.transport_cleanup_error = None
        self.transport_failure_lock = threading.Lock()
        self.listener_error = None
        self.closed = threading.Event()
        self.failed = False
        self.pending_event = None
        self.emergency_cleanup_error = None
        self.emergency_unverified_exits = set()
        self.emergency_accepted_event = None
        self.emergency_event_exit_seen = False
        # Once Popen has been entered, even a missing returned process object
        # or empty scope map cannot establish that no worker was created.
        self._launch_attempted = False
        self.address = '\\\\.\\pipe\\tprm-owner-' + secrets.token_hex(16)
        self.key = secrets.token_bytes(32)
        self.context = {'address': self.address, 'key': self.key.hex(), 'pid': os.getpid()}

    def start_owned_thread(self, thread):
        try:
            thread.start()
        except BaseException as error:
            # Thread.start may fail after native creation but before ident is
            # published. Retain the uncertain outcome even if a later is_alive
            # observation is false; no owner receipt can discharge it.
            failure = NativeCleanupFailure('Windows owner thread startup cleanup is unconfirmed')
            failure.__cause__ = error
            self.retain_transport_failure(failure)
            raise failure

    def retain_transport_failure(self, failure):
        # Several owner threads can report close/start failures concurrently.
        # In particular an ordinary close error must never erase an earlier
        # unconfirmed native thread start and permit a subtree receipt.
        with self.transport_failure_lock:
            self._retain_transport_failure_locked(failure)

    def _retain_transport_failure_locked(self, failure):
        previous = self.transport_cleanup_error
        if previous is None or (isinstance(failure, NativeCleanupFailure) and
                                not isinstance(previous, NativeCleanupFailure)):
            self.transport_cleanup_error = failure

    def start_listener(self):
        self.listener = Listener(self.address, self.closed)

        def accept():
            while not self.closed.is_set():
                # serve() retains unexpected accept/cleanup failures even when
                # shutdown has already set closed. A joined thread alone does
                # not prove its active native handle was released.
                connection = self.listener.accept()
                if connection is None:
                    return
                with self.connection_lock:
                    self.connections.add(connection)
                try:
                    if self.closed.is_set():
                        self.close_connection(connection)
                        return
                    pid = self.native.pipe_pid(connection)
                    # Reject unrelated local processes before they can occupy an
                    # authentication wait. The main thread checks identity again
                    # for every authenticated request before launching any work.
                    self.authenticated_parent(pid)
                    handshake = PeerHandshake(connection, self.closed)
                    deliver_challenge(handshake, self.key)
                    answer_challenge(handshake, self.key)
                    if self.closed.is_set():
                        self.close_connection(connection)
                        return
                except (AuthenticationError, OSError, EOFError, ValueError):
                    self.close_connection(connection)
                    continue

                def receive(client=connection, client_pid=pid):
                    try:
                        while not self.closed.is_set():
                            if not client.poll(0.025):
                                continue
                            value = decode_message(client.recv_bytes(MAX_MESSAGE))
                            self.messages.put(('message', (client, client_pid), value))
                    except (OSError, EOFError, ValueError, UnicodeError):
                        self.messages.put(('disconnected', (client, client_pid), None))
                    finally:
                        self.close_connection(client)
                thread = threading.Thread(target=receive, name='tprm-owner-peer', daemon=True)
                self.receive_threads.append(thread)
                self.start_owned_thread(thread)

        def serve():
            try:
                accept()
            except BaseException as error:
                self.listener_error = error
                if isinstance(error, NativeCleanupFailure):
                    self.retain_transport_failure(error)
                if not self.closed.is_set():
                    self.messages.put(('listener-error', None, None))
            finally:
                # This thread has stopped using the spare accept handle. It
                # remains its owner even when shutdown could not join it.
                # A later target after an ambiguous start observes closed
                # before accepting and still retires this known resource.
                self.listener_close_attempted = True
                try:
                    self.listener.close()
                except BaseException as error:
                    if self.listener_error is None:
                        self.listener_error = error
                    failure = error
                    if not isinstance(failure, NativeCleanupFailure):
                        failure = NativeCleanupFailure('Windows listening endpoint cleanup is unconfirmed')
                        failure.__cause__ = error
                    self.retain_transport_failure(failure)
                    if not self.closed.is_set():
                        self.messages.put(('listener-error', None, None))
        self.listener_thread = threading.Thread(target=serve, name='tprm-owner-listener', daemon=True)
        self.start_owned_thread(self.listener_thread)

    def close_connection(self, connection):
        # The reply sender, receive loop and owner shutdown share one close.
        # Sending remains outside this lock so it cannot block the debug pump.
        with self.connection_lock:
            if connection in self.connections:
                # An exception can leave the native close outcome uncertain.
                # Never retry that same handle; retain the failure for shutdown.
                self.connections.remove(connection)
                try:
                    connection.close()
                except BaseException as error:
                    failure = NativeCleanupFailure('Windows connection handle cleanup is unconfirmed')
                    failure.__cause__ = error
                    self.retain_transport_failure(failure)
                    if not self.closed.is_set():
                        self.messages.put(('listener-error', None, None))
                    raise failure

    def launch(self, identity, spec, *, parent=None, connection=None, caller_pid=None, outputs=None):
        if identity in self.scopes or len(identity) != 32:
            raise ValueError('duplicate or invalid Windows worker identity')
        lineage = self.scopes[parent].lineage if parent is not None else ()
        if any(self.scopes[item].status is not None for item in lineage):
            raise RuntimeError('enclosing Windows worker is stopping')
        payload = json.dumps(spec['command'], ensure_ascii=True).encode('ascii')
        if len(payload) > MAX_MESSAGE:
            raise ValueError('Windows gate command exceeds its size limit')
        try:
            job = self.native.create_job()
        except NativeCleanupFailure:
            raise
        except OSError as error:
            if parent is None:
                raise
            # create_job reports ordinary failures only after confirming that
            # no job handle remains and before any worker creation is attempted.
            self.reply(connection, {'kind': 'result', 'identity': identity, 'cleanup_confirmed': True,
                                    'status': 'failed', 'worker_pid': None, 'returncode': None,
                                    'launch_error': type(error).__name__})
            return None
        scope = None
        try:
            scope = Scope(identity, spec, (*lineage, identity), job, connection)
            scope.gate_protocol = True
            self.scopes[identity] = scope
        except BaseException:
            # The job is locally owned until registration has completed. A
            # failing insertion may nevertheless have installed the scope.
            registration_cleanup = None
            try:
                if scope is not None and self.scopes.get(identity) is scope:
                    del self.scopes[identity]
            except BaseException as error:
                registration_cleanup = error
            try:
                self.native.close(job)
            except BaseException as error:
                registration_cleanup = registration_cleanup or error
            if registration_cleanup is not None:
                raise NativeCleanupFailure('Windows job registration cleanup is unconfirmed') from registration_cleanup
            raise
        environment = {key: value for key, value in spec['env'].items()
                       if key.upper() != OWNER_ENV}
        environment[OWNER_ENV] = encode_message(self.context).decode('ascii')
        # DEBUG_PROCESS enables heap diagnostics that otherwise disable LFH.
        # Preserve normal allocation behavior and any explicit caller override.
        if not any(key.upper() == '_NO_DEBUG_HEAP' for key in environment):
            environment['_NO_DEBUG_HEAP'] = '1'
        descriptors = []
        attempted_launch = False
        try:
            extra = {}
            if caller_pid is not None:
                descriptors = self.native.output_descriptors(caller_pid, outputs)
                extra = {'stdout': descriptors[0], 'stderr': descriptors[1]}
            attempted_launch = True
            self._launch_attempted = True
            process = self.popen([sys.executable, '-I', '-S', '-c', GATED_CHILD], cwd=spec['cwd'], env=environment,
                                 stdin=subprocess.PIPE, creationflags=0x00000001 | 0x00000200, **extra)
            scope.process, scope.root_pid = process, process.pid
            self.roots[process.pid] = identity
            self.native.kill_on_debugger_exit()
            for ancestor in scope.lineage:
                self.native.assign(self.scopes[ancestor].job, int(process._handle))
                scope.assigned_jobs.append(ancestor)
            scope.deadline = self.clock() + spec['timeout']
            def release_gate():
                try:
                    process.stdin.write(len(payload).to_bytes(4, 'big') + payload)
                except (OSError, ValueError) as error:
                    scope.gate_error = type(error).__name__
                finally:
                    try:
                        process.stdin.close()
                    except (OSError, ValueError) as error:
                        scope.gate_error = type(error).__name__
            # A large payload can fill stdin before the initial debug event is
            # continued. Keep its write off the creating/debug-pumping thread.
            scope.gate_thread = threading.Thread(target=release_gate, name='tprm-owner-gate', daemon=True)
            self.start_owned_thread(scope.gate_thread)
        except BaseException as error:
            if parent is not None and not attempted_launch and isinstance(error, NativeCleanupFailure):
                # Retire the raw handle before its one close attempt. A failed
                # close must not make emergency cleanup reuse an uncertain ID.
                del self.scopes[identity]
                try:
                    self.native.close(scope.job)
                except BaseException as cleanup_error:
                    raise NativeCleanupFailure('Windows unregistered nested job cleanup is unconfirmed') from cleanup_error
                raise
            scope.launch_error = type(error).__name__
            self.stop(scope, 'failed')
            if scope.process is None:
                scope.ambiguous_launch = attempted_launch
                scope.root_exit_seen = not attempted_launch and not isinstance(error, NativeCleanupFailure)
        finally:
            cleanup_error = None
            for descriptor in descriptors:
                if descriptor >= 0:
                    try:
                        os.close(descriptor)
                    except OSError as error:
                        cleanup_error = error
            if cleanup_error is not None:
                raise NativeCleanupFailure('Windows worker output descriptor cleanup is unconfirmed') from cleanup_error
        return scope

    def stop(self, scope, status):
        now = self.clock()
        for item in self.scopes.values():
            if scope.identity in item.lineage and not item.done and item.status is None:
                item.status = status if item.identity == scope.identity else 'cancelled'
                item.cleanup_deadline = now + CLEANUP_TIMEOUT

    def remember_close_origin(self, pid, info):
        process = self.processes.get(pid)
        base = int(getattr(info, 'base', None) or 0)
        if process is None or not base:
            return
        # Replacing an image at an address invalidates any former binding even
        # if the replacement's identity or metadata cannot be established.
        process.close_origins.pop(base, None)
        if info.file:
            origin = self.native.close_origin(info.file, base)
            if origin is not None:
                process.close_origins[base] = origin

    @staticmethod
    def native_close_notification(process, info):
        record = info.record
        if not (info.first_chance and record.code == INVALID_HANDLE and
                not (record.flags & EXCEPTION_NONCONTINUABLE) and
                record.parameter_count == 0 and not record.record):
            return False
        address = int(getattr(record, 'address', None) or 0)
        matches = [origin for origin in process.close_origins.values()
                   if origin['base'] + origin['begin_rva'] <= address < origin['base'] + origin['end_rva']]
        return len(matches) == 1

    def handle_event(self, event):
        self.pending_event = event
        status = DBG_CONTINUE
        if event.kind == CREATE_PROCESS:
            try:
                if event.pid in self.processes:
                    raise RuntimeError('Windows debugger reused a retained process identity')
                handle = self.native.duplicate(event.data.create.process)
                process = None
                try:
                    root = self.roots.get(event.pid)
                    scopes = self.scopes[root].lineage if root else tuple(
                        identity for identity, scope in self.scopes.items()
                        if not scope.done and self.native.in_job(handle, scope.job))
                    if not scopes:
                        raise RuntimeError('Windows descendant has no registered ownership scope')
                    process = Process(event.pid, handle, scopes)
                    self.processes[event.pid] = process
                    jobs = self.scopes[root].assigned_jobs if root else scopes
                    for identity in jobs:
                        self.scopes[identity].job_members.add(event.pid)
                    if root is None:
                        for identity in scopes:
                            self.scopes[identity].command_created = True
                except BaseException:
                    if process is None or self.processes.get(event.pid) is not process:
                        self.native.close(handle)
                    raise
                self.remember_close_origin(event.pid, event.data.create)
            finally:
                if event.data.create.file:
                    image_handle = event.data.create.file
                    event.data.create.file = None
                    self.native.close(image_handle)
        elif event.kind == EXIT_PROCESS:
            process = self.processes.get(event.pid)
            if process is None or process.exit_seen:
                raise RuntimeError('Windows exit event has no unique creation identity')
            process.exit_seen = True
            process.close_origins.clear()
            process.exit_code = int(event.data.exit_code)
            root = self.roots.get(event.pid)
            if root is not None:
                scope = self.scopes[root]
                scope.root_exit_seen, scope.root_code = True, process.exit_code
                if scope.status is None:
                    if scope.deadline is not None and self.clock() >= scope.deadline:
                        scope_status = 'timeout'
                    elif scope.gate_protocol and not scope.command_created:
                        # The gate must create a debug-observed command before
                        # its exit can represent that command's return code.
                        scope.launch_error = 'CommandCreationError'
                        scope_status = 'failed'
                    else:
                        scope_status = 'completed'
                    self.stop(scope, scope_status)
        elif event.kind == LOAD_DLL:
            try:
                self.remember_close_origin(event.pid, event.data.dll)
            finally:
                if event.data.dll.file:
                    image_handle = event.data.dll.file
                    event.data.dll.file = None
                    self.native.close(image_handle)
        elif event.kind == UNLOAD_DLL:
            process = self.processes.get(event.pid)
            if process is not None:
                process.close_origins.pop(int(event.data.unload.base or 0), None)
        elif event.kind == EXCEPTION:
            process = self.processes.get(event.pid)
            if process is None:
                raise RuntimeError('Windows exception lacks a retained creation identity')
            info = event.data.exception
            # Debugger startup breakpoints are handled once per process. JVM
            # access violations and console-control events keep normal handlers.
            if process.initial_breakpoint and info.first_chance and info.record.code in (BREAKPOINT, WOW64_BREAKPOINT):
                process.initial_breakpoint = False
            elif self.native_close_notification(process, info):
                # Only the identity-bound native dispatcher receives this
                # compatibility continuation. Explicit RaiseException calls and
                # every unrecognized address retain application VEH/SEH routing.
                # This is exception dispatch classification, not a boundary
                # against native worker code manufacturing exception records.
                pass
            else:
                status = DBG_EXCEPTION_NOT_HANDLED
        self.native.continue_event(event, status)
        self.pending_event = None

    def check_processes(self):
        for scope in self.scopes.values():
            if scope.gate_error is not None and not scope.done:
                scope.launch_error = scope.gate_error
                if scope.status == 'completed':
                    scope.status = 'failed'
                self.stop(scope, 'failed')
        for process in self.processes.values():
            if process.exit_seen and not process.stopped:
                process.stopped = self.native.signaled(process.handle)
            if not process.exit_seen and not process.stopped and not process.termination_requested and any(
                    self.scopes[identity].status is not None for identity in process.scopes):
                process.termination_requested = self.native.terminate(process.handle)

    def authenticated_parent(self, pid):
        process = self.processes.get(pid)
        if process is None or process.exit_seen or self.native.signaled(process.handle):
            raise ValueError('Windows pipe client is not a live owned process')
        active = [identity for identity in process.scopes if not self.scopes[identity].done]
        if not active:
            raise ValueError('Windows pipe client has no active ownership scope')
        return max(active, key=lambda identity: len(self.scopes[identity].lineage))

    def handle_messages(self):
        for _ in range(EVENT_BATCH):
            try:
                kind, client, value = self.messages.get_nowait()
            except queue.Empty:
                return
            if kind == 'listener-error':
                raise RuntimeError('Windows ownership listener failed')
            connection, pid = client
            if kind == 'disconnected':
                for scope in self.scopes.values():
                    if scope.connection is connection and not scope.done:
                        self.stop(scope, 'cancelled')
                continue
            try:
                parent = self.authenticated_parent(pid)
                if value.get('kind') == 'run' and set(value) == {'kind', 'identity', 'spec', 'outputs'}:
                    spec = request_spec(**value['spec'])
                    outputs = value['outputs']
                    if not isinstance(outputs, list) or len(outputs) != 2 or any(
                            handle is not None and (type(handle) is not int or handle <= 0) for handle in outputs):
                        raise ValueError('invalid Windows output handle record')
                    self.launch(value['identity'], spec, parent=parent, connection=connection,
                                caller_pid=pid, outputs=outputs)
                elif value.get('kind') == 'cancel' and set(value) == {'kind', 'identity'}:
                    scope = self.scopes.get(value['identity'])
                    if scope is None or scope.connection is not connection:
                        raise ValueError('unbound Windows cancellation request')
                    self.stop(scope, 'cancelled')
                else:
                    raise ValueError('invalid Windows ownership request')
            except NativeCleanupFailure:
                raise
            except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                self.reply(connection, {'kind': 'rejected', 'cleanup_confirmed': False})
                for scope in self.scopes.values():
                    if scope.connection is connection and not scope.done:
                        self.stop(scope, 'cancelled')

    def reply(self, connection, value):
        # Even a small authenticated peer response can block if its receiver
        # stops reading. Native debug pumping never waits on pipe transport.
        raw = encode_message(value)
        def send():
            transport = None
            try:
                transport = self.native.new_reply(raw)
                with self.connection_lock:
                    if connection not in self.connections:
                        return
                    with self.transport_failure_lock:
                        if value.get('cleanup_confirmed') is True and (self.failed or
                                isinstance(self.transport_cleanup_error, NativeCleanupFailure)):
                            return
                        try:
                            # This is the transmission ordering boundary. An
                            # already initiated write may finish later; no new
                            # positive write starts after a retained failure.
                            # Peer backpressure is drained outside both locks.
                            transport.start(connection)
                        except ReplyDeliveryFailure:
                            # This typed path proves no operation became
                            # pending. The duplicated handle still closes in
                            # finally; an unrelated scope keeps its own proof.
                            raise
                        except BaseException as error:
                            failure = NativeCleanupFailure('Windows reply startup cleanup is unconfirmed')
                            failure.__cause__ = error
                            self._retain_transport_failure_locked(failure)
                            raise failure
                transport.finish(self.closed, self.retain_transport_failure)
            except NativeCleanupFailure as error:
                self.retain_transport_failure(error)
            except (OSError, EOFError):
                pass
            except BaseException as error:
                failure = NativeCleanupFailure('Windows reply transport cleanup is unconfirmed')
                failure.__cause__ = error
                self.retain_transport_failure(failure)
            finally:
                if transport is not None:
                    try:
                        transport.close()
                    except BaseException as error:
                        self.retain_transport_failure(error)
                self.close_connection(connection)
        thread = threading.Thread(target=send, name='tprm-owner-reply', daemon=True)
        self.reply_threads.append(thread)
        try:
            self.start_owned_thread(thread)
        except BaseException:
            self.close_connection(connection)
            raise

    def result(self, scope):
        return {'kind': 'result', 'identity': scope.identity, 'cleanup_confirmed': True,
                'status': scope.status, 'worker_pid': scope.root_pid,
                'returncode': scope.root_code, 'launch_error': scope.launch_error}

    def finish_ready_scopes(self):
        """Use per-scope exit and lifetime-job proof, even during sibling events.

        Once all retained members have exited, no observed member can create
        another worker. The lifetime job total detects any still-unobserved
        association, including an already-exited worker with queued events.
        Unrelated scopes therefore do not need to leave the global queue idle.
        """
        if isinstance(self.transport_cleanup_error, NativeCleanupFailure):
            raise self.transport_cleanup_error
        now = self.clock()
        for scope in reversed(tuple(self.scopes.values())):
            if scope.done:
                continue
            if scope.status is None and scope.deadline is not None and now >= scope.deadline:
                self.stop(scope, 'timeout')
            if scope.status is None:
                continue
            members = [process for process in self.processes.values() if scope.identity in process.scopes]
            nested = [item for item in self.scopes.values() if item.identity != scope.identity
                      and scope.identity in item.lineage]
            if scope.root_exit_seen and all(process.exit_seen and process.stopped for process in members) and \
                    all(item.done for item in nested) and \
                    (scope.gate_thread is None or not scope.gate_thread.is_alive()):
                # The writer can fail after check_processes() sampled it. Once
                # the thread stops, this terminal read cannot miss a late error.
                if scope.gate_error is not None:
                    scope.launch_error = scope.gate_error
                    if scope.status == 'completed':
                        scope.status = 'failed'
                    self.stop(scope, 'failed')
                # DEBUG_PROCESS inheritance stops if a worker creates a new
                # debug chain. A lifetime association count catches missing
                # creation events even after an unobserved PID has disappeared.
                # This is a completeness guard, never a termination barrier.
                total = self.native.total_processes(scope.job)
                if total != len(scope.job_members):
                    if total < len(scope.job_members):
                        raise RuntimeError('Windows job history disagrees with retained creation handles')
                    if scope.cleanup_deadline is not None and now >= scope.cleanup_deadline:
                        raise RuntimeError('Windows job contains an unobserved process association')
                    continue
                if scope.process is not None:
                    scope.process.wait(timeout=0)
                else:
                    # A failed prelaunch scope has no worker handle barrier.
                    # Its empty proof must include the job acquired for it.
                    # Retire the raw identity before its single close attempt.
                    job, scope.job = scope.job, None
                    try:
                        self.native.close(job)
                    except BaseException as error:
                        raise NativeCleanupFailure('Windows empty job cleanup is unconfirmed') from error
                scope.done = True
                if scope.connection is not None and not self.failed:
                    self.reply(scope.connection, self.result(scope))
                continue
            if scope.cleanup_deadline is not None and now >= scope.cleanup_deadline:
                raise RuntimeError('Windows descendant shutdown did not reach its handle completion barrier')

    def check_deadlines(self):
        now = self.clock()
        for scope in self.scopes.values():
            if scope.done:
                continue
            if scope.status is None and scope.deadline is not None and now >= scope.deadline:
                self.stop(scope, 'timeout')
            if scope.cleanup_deadline is not None and now >= scope.cleanup_deadline:
                raise RuntimeError('Windows descendant shutdown did not reach its handle completion barrier')

    def run(self, spec, check_cancellation):
        try:
            self.start_listener()
            root = self.launch(secrets.token_hex(16), spec)
        except BaseException as error:
            if self._launch_attempted is False and not isinstance(error, NativeCleanupFailure):
                raise RootPrelaunchFailure(error) from error
            raise
        cancellation = None
        if root.ambiguous_launch:
            raise RuntimeError('Windows native launch failed without an authoritative child identity')
        if root.process is None:
            self.finish_ready_scopes()
            return self.result(root), cancellation
        while not root.done:
            try:
                check_cancellation()
            except BaseException as error:
                if cancellation is None:
                    cancellation = error
                self.stop(root, 'cancelled')
            self.handle_messages()
            self.check_processes()
            self.finish_ready_scopes()
            self.check_deadlines()
            if root.done:
                break
            event = self.native.event(POLL_MILLISECONDS)
            count = 0
            while event is not None and count < EVENT_BATCH:
                self.handle_event(event)
                self.check_processes()
                self.finish_ready_scopes()
                count += 1
                if count == EVENT_BATCH:
                    break
                event = self.native.event(0)
            self.check_processes()
            self.finish_ready_scopes()
        return self.result(root), cancellation

    def emergency_drain(self):
        """Drain debugger stops after an error, without issuing a receipt."""
        # Share the actual write-initiation boundary. Completion and pipe
        # backpressure stay outside this lock; an earlier write may finish.
        with self.transport_failure_lock:
            self.failed = True
        if not self.scopes and not self.processes and self.pending_event is None and not self.emergency_unverified_exits:
            return

        def retain(error):
            if self.emergency_cleanup_error is None:
                failure = NativeCleanupFailure('Windows emergency descendant cleanup encountered native errors')
                failure.__cause__ = error
                failure.failures = []
                self.emergency_cleanup_error = failure
            self.emergency_cleanup_error.failures.append(error)

        def attempt(operation, *arguments):
            try:
                return True, operation(*arguments)
            except OSError as error:
                retain(error)
                return False, None

        for scope in self.scopes.values():
            if not scope.done and scope.job is not None:
                attempt(self.native.emergency_stop, scope.job)
            root = scope.process
            borrowed = getattr(root, '_handle', None)
            if (scope.root_pid not in self.processes and
                    type(scope.root_pid) is int and scope.root_pid > 0 and
                    getattr(root, 'pid', None) == scope.root_pid and
                    isinstance(borrowed, int) and type(borrowed) is not bool and
                    0 < borrowed < ctypes.c_void_p(-1).value and
                    not getattr(borrowed, 'closed', False)):
                # Assignment and event acquisition can both fail before the
                # root's CREATE_PROCESS event. Its independently retained
                # Popen identity still permits termination. Scope owns the
                # sole close; a request is never an exit or receipt proof.
                self.processes[scope.root_pid] = Process(
                    scope.root_pid, int(borrowed), (), borrowed_handle=True)
        # A bounded failed sweep may be retried by its still-live owner. Keep
        # event-only exit obligations across calls until EXIT_PROCESS has been
        # continued; an empty poll never erases a known descendant.
        unverified_exits = self.emergency_unverified_exits
        deadline = time.monotonic() + CLEANUP_TIMEOUT
        while True:
            failures_before = len(self.emergency_cleanup_error.failures) if self.emergency_cleanup_error else 0
            observed = True
            event = self.pending_event
            if event is None:
                observed, event = attempt(self.native.event, POLL_MILLISECONDS)
                if observed:
                    self.pending_event = event
            if event is not None:
                continuable = True
                if event.kind == CREATE_PROCESS and event.pid not in self.processes:
                    if self.emergency_accepted_event is event:
                        # Termination was accepted while this exact CREATE
                        # event was pending. A failed continuation does not
                        # require another request through its borrowed handle.
                        continuable, handle = True, None
                    else:
                        continuable, handle = attempt(self.native.duplicate, event.data.create.process)
                    if continuable and handle is not None:
                        self.processes[event.pid] = Process(event.pid, handle, ())
                    elif not continuable:
                        root = self.scopes.get(self.roots.get(event.pid))
                        process = root.process if root is not None else None
                        borrowed = getattr(process, '_handle', None)
                        if (root is not None and root.root_pid == event.pid and
                                getattr(process, 'pid', None) == event.pid and
                                isinstance(borrowed, int) and type(borrowed) is not bool and
                                0 < borrowed < ctypes.c_void_p(-1).value and
                                not getattr(borrowed, 'closed', False)):
                            # Popen independently retains this exact root even
                            # when assignment or debugger duplication failed.
                            # Scope.process owns its one close after the sweep.
                            self.processes[event.pid] = Process(
                                event.pid, int(borrowed), (), borrowed_handle=True)
                            continuable = True
                        else:
                            # Without another retained identity, the original
                            # debugger handle is usable only while this creation
                            # event remains pending. Never close it or carry it
                            # past continuation.
                            requested, accepted = attempt(self.native.terminate, event.data.create.process)
                            continuable = requested and accepted is True
                            if continuable:
                                # Continue an accepted stop so later exit
                                # events, including other retained roots, can
                                # drain. Do not retain/use this borrowed handle
                                # after continuation or promote the request to
                                # independent cleanup proof.
                                unverified_exits.add(event.pid)
                                self.emergency_accepted_event = event
                image = event.data.create if event.kind == CREATE_PROCESS else (
                    event.data.dll if event.kind == LOAD_DLL else None)
                if image is not None and image.file:
                    image_handle = image.file
                    # Close may have consumed the handle before reporting an
                    # error. Never reuse that numeric value on a later sweep.
                    image.file = None
                    attempt(self.native.close, image_handle)
                if event.kind == EXIT_PROCESS and event.pid in self.processes:
                    self.processes[event.pid].exit_seen = True
                if continuable:
                    continued, _ = attempt(self.native.continue_event, event,
                        DBG_EXCEPTION_NOT_HANDLED if event.kind == EXCEPTION else DBG_CONTINUE)
                    if continued:
                        self.pending_event = None
                        if self.emergency_accepted_event is event:
                            self.emergency_accepted_event = None
                        if event.kind == EXIT_PROCESS:
                            if event.pid in unverified_exits:
                                self.emergency_event_exit_seen = True
                            unverified_exits.discard(event.pid)
            # Every retained identity gets its own attempt even when event
            # acquisition, continuation, or an earlier process operation failed.
            # This is essential for roots whose Job Object assignment failed.
            for process in self.processes.values():
                if process.exit_seen:
                    checked, stopped = attempt(self.native.signaled, process.handle)
                    if checked:
                        process.stopped = stopped
                elif not process.termination_requested:
                    checked, requested = attempt(self.native.terminate, process.handle)
                    if checked:
                        process.termination_requested = requested
            if observed and event is None and (self.processes or self.emergency_event_exit_seen) and not unverified_exits and all(
                    process.stopped for process in self.processes.values()):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                retain(NativeCleanupFailure('Windows emergency descendant cleanup deadline expired'))
                break
            failures_after = len(self.emergency_cleanup_error.failures) if self.emergency_cleanup_error else 0
            if failures_after > failures_before:
                # A failed API or retained debug event need not consume its
                # polling interval. Avoid a tight retry loop within the bound.
                time.sleep(min(POLL_MILLISECONDS / 1000, remaining))
        return self.emergency_cleanup_error

    def close(self):
        self.closed.set()
        error = None

        def join_thread(thread, timeout, role):
            nonlocal error
            try:
                if thread.ident is not None:
                    thread.join(timeout)
                    if not thread.is_alive():
                        return True
                failure = NativeCleanupFailure('Windows ' + role + ' shutdown is unconfirmed')
            except BaseException as cause:
                # A start can publish ident before Python marks the thread
                # joinable. Keep closing other resources after a join refusal.
                failure = NativeCleanupFailure('Windows ' + role + ' join is unconfirmed')
                failure.__cause__ = cause
            self.retain_transport_failure(failure)
            error = failure
            return False

        listener_stopped = self.listener_thread is None
        if self.listener_thread is not None:
            listener_stopped = join_thread(self.listener_thread, CONNECT_TIMEOUT, 'pipe accept')
        for scope in reversed(tuple(self.scopes.values())):
            if scope.job is None:
                continue
            if not scope.done:
                try:
                    self.native.emergency_stop(scope.job)
                except OSError as value:
                    error = value
            try:
                self.native.close(scope.job)
            except OSError as value:
                error = value
        for process in self.processes.values():
            if process.borrowed_handle:
                continue
            try:
                self.native.close(process.handle)
            except OSError as value:
                error = value
        for scope in self.scopes.values():
            if scope.process is not None:
                gate_stopped = scope.gate_thread is None
                if scope.gate_thread is not None:
                    gate_stopped = join_thread(scope.gate_thread, CONNECT_TIMEOUT, 'gate input')
                if scope.process.stdin is not None and gate_stopped:
                    try:
                        scope.process.stdin.close()
                    except OSError:
                        pass
                close = getattr(scope.process._handle, 'Close', None)
                if callable(close):
                    try:
                        close()
                    except OSError as value:
                        error = value
        for connection in tuple(self.connections):
            try:
                self.close_connection(connection)
            except OSError as value:
                error = value
        if self.listener is not None and listener_stopped and not self.listener_close_attempted:
            self.listener_close_attempted = True
            try:
                self.listener.close()
            except OSError as value:
                error = value
        deadline = time.monotonic() + CONNECT_TIMEOUT
        for kind, threads in (('receiver', self.receive_threads), ('reply', self.reply_threads)):
            for thread in threads:
                join_thread(thread, max(0, deadline - time.monotonic()), 'pipe ' + kind)
        if self.transport_cleanup_error is not None:
            error = self.transport_cleanup_error
        if error is not None:
            raise error
        if self._launch_attempted and self.listener_error is not None:
            # The listener can fail after the debug loop's last message drain.
            # Joining it establishes the final error state, as well as exit.
            raise OwnerTransportFailure('Windows owner listener failed') from self.listener_error


def validate_result(value, identity):
    if not isinstance(value, dict) or set(value) != {
            'kind', 'identity', 'cleanup_confirmed', 'status', 'worker_pid', 'returncode', 'launch_error'} or \
            value['kind'] != 'result' or value['identity'] != identity or value['cleanup_confirmed'] is not True or \
            value['status'] not in ('completed', 'timeout', 'cancelled', 'failed'):
        raise RuntimeError('Windows ownership acknowledgement is absent or unbound')
    if value['worker_pid'] is not None and (type(value['worker_pid']) is not int or value['worker_pid'] <= 0):
        raise RuntimeError('invalid Windows cleanup worker identity')
    if value['returncode'] is not None and type(value['returncode']) is not int:
        raise RuntimeError('invalid Windows cleanup exit code')
    if value['worker_pid'] is None and value['returncode'] is not None:
        raise RuntimeError('Windows cleanup has an exit code without a worker')
    if value['status'] == 'completed' and (value['worker_pid'] is None or value['returncode'] is None):
        raise RuntimeError('Windows completed worker has no exit proof')
    if value['launch_error'] is not None and not isinstance(value['launch_error'], str):
        raise RuntimeError('invalid Windows launch failure description')
    if value['status'] == 'failed' and not value['launch_error']:
        raise RuntimeError('Windows failed launch has no failure description')
    return value


def bounded_nested_result(value, identity, deadline, spec, cancellation):
    validated = validate_result(value, identity)
    if time.monotonic() >= deadline and cancellation is None:
        cancellation = subprocess.TimeoutExpired(spec['command'], spec['timeout'])
    return validated, cancellation


def nested_request(native, context, spec, check_cancellation):
    try:
        if not native.kernel.IsDebuggerPresent():
            raise RuntimeError('inherited Windows owner requires an actively debugged caller')
        # Finish fallible bookkeeping before acquiring the connection. Once
        # handoff returns, its first operation is inside the cleanup boundary.
        identity = secrets.token_hex(16)
        cancellation = None
        delivery_error = None
        failure = None
        relay = None
        relay_creation_entered = False
        validated = None
        exchange_thread = None
        exchange_start_entered = False
        exchange_start_returned = False
        exchange_finished = threading.Event()
        stop = threading.Event()
        admission_lock = threading.Lock()
        admitted = threading.Event()
        outgoing, incoming = queue.Queue(), queue.Queue()
    except BaseException as error:
        raise PreRegistrationFailure(error) from error
    connection = bounded_connection(context, check_cancellation, native=native)
    try:
        if native.pipe_pid(connection, server=True) != context['pid']:
            raise RuntimeError('Windows ownership pipe server identity mismatch')
        relay_creation_entered = True
        relay = OutputRelay(native)
        deadline = time.monotonic() + spec['timeout'] + CLEANUP_TIMEOUT + CONNECT_TIMEOUT
        request = encode_message({'kind': 'run', 'identity': identity,
                                  'spec': spec, 'outputs': relay.handles})

        def checkpoint():
            nonlocal cancellation, deadline
            # A blocked native send must not block the caller's checkpoint or
            # local deadline. If the exchange holds this lock, the run has
            # already crossed admission; cancellation then requires its result.
            exclusive = admission_lock.acquire(blocking=False)
            try:
                try:
                    check_cancellation()
                except BaseException as error:
                    if exclusive and not admitted.is_set():
                        stop.set()
                        raise PreRegistrationCancellation(error) from error
                    if cancellation is None:
                        cancellation = error
                        outgoing.put(encode_message({'kind': 'cancel', 'identity': identity}))
                        deadline = min(deadline, time.monotonic() + CLEANUP_TIMEOUT + CONNECT_TIMEOUT)
            finally:
                if exclusive:
                    admission_lock.release()

        # Recheck cancellation after the authenticated connection wait. No
        # exchange can race this first check, and later checks share admission.
        checkpoint()

        def exchange():
            try:
                with admission_lock:
                    if stop.is_set() or time.monotonic() >= deadline:
                        return
                    admitted.set()
                    connection.send_bytes(request)
                while not stop.is_set():
                    if connection.poll(0.02):
                        incoming.put(decode_message(connection.recv_bytes(MAX_MESSAGE)))
                        return
                    try:
                        message = outgoing.get_nowait()
                    except queue.Empty:
                        pass
                    else:
                        try:
                            connection.send_bytes(message)
                        except (OSError, EOFError):
                            # A result can already be buffered when the owner
                            # closes its end. Still authenticate that result.
                            continue
            except (OSError, EOFError, ValueError, UnicodeError) as error:
                incoming.put(error)
            finally:
                exchange_finished.set()

        exchange_thread = threading.Thread(target=exchange, daemon=True)
        exchange_start_entered = True
        exchange_thread.start()
        exchange_start_returned = True
        while True:
            checkpoint()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                # Closing admission cannot wait for an in-flight native send.
                # A later exchange checks both this stop and the same deadline.
                exclusive = admission_lock.acquire(blocking=False)
                try:
                    stop.set()
                finally:
                    if exclusive:
                        admission_lock.release()
                raise RuntimeError('Windows owner did not provide bounded subtree cleanup proof')
            try:
                value = incoming.get(timeout=min(0.02, remaining))
            except queue.Empty:
                continue
            if isinstance(value, Exception):
                raise RuntimeError('Windows owner transport ended without subtree cleanup proof') from value
            validated, cancellation = bounded_nested_result(value, identity, deadline, spec, cancellation)
            break
    except BaseException as error:
        failure = error
        # Both confirmed and unconfirmed constructor rollback can retain typed
        # output evidence, directly or in the rollback error chain. A separate
        # connection-close error must not hide that evidence from the caller.
        delivery_error = retained_output_delivery_failure(error) or delivery_error
    finally:
        stop.set()
        connection_cleanup_error = exchange_cleanup_error = relay_cleanup_error = None
        try:
            connection.close()
        except BaseException as error:
            connection_cleanup_error = error
        if exchange_thread is not None and exchange_start_entered:
            try:
                if not exchange_start_returned and not exchange_finished.wait(CONNECT_TIMEOUT):
                    exchange_cleanup_error = NativeCleanupFailure('Windows nested exchange startup cleanup is unconfirmed')
                    exchange_cleanup_error.__cause__ = failure
                elif exchange_thread.ident is None:
                    exchange_cleanup_error = NativeCleanupFailure('Windows nested exchange startup identity is unconfirmed')
                    exchange_cleanup_error.__cause__ = failure
                else:
                    exchange_thread.join(CONNECT_TIMEOUT)
                    if exchange_thread.is_alive():
                        exchange_cleanup_error = NativeCleanupFailure('Windows nested exchange shutdown is unconfirmed')
            except BaseException as error:
                exchange_cleanup_error = NativeCleanupFailure('Windows nested exchange join is unconfirmed')
                exchange_cleanup_error.__cause__ = error
        if relay is not None:
            try:
                relay.close()
            except OutputDeliveryFailure as error:
                delivery_error = error
            except BaseException as error:
                relay_cleanup_error = error
                retained_delivery = getattr(error, 'output_delivery_error', None)
                if isinstance(retained_delivery, OutputDeliveryFailure):
                    delivery_error = retained_delivery
        cleanup_error = exchange_cleanup_error or connection_cleanup_error or relay_cleanup_error
        if cleanup_error is not None:
            cleanup_failure = NativeCleanupFailure('Windows nested request cleanup is unconfirmed')
            cleanup_failure.connection_cleanup_error = connection_cleanup_error
            cleanup_failure.exchange_cleanup_error = exchange_cleanup_error
            cleanup_failure.relay_cleanup_error = relay_cleanup_error
            attach_secondary_failure(cleanup_failure, delivery_error, 'output_delivery_error')
            raise cleanup_failure from cleanup_error
    if failure is not None:
        if isinstance(failure, OutputRelaySetupFailure):
            delivery_error = failure.delivery_error or delivery_error
            failure = failure.error
            relay_creation_entered = False  # Explicit successful constructor rollback.
        if relay_creation_entered and relay is None and not isinstance(failure, OutputDeliveryFailure):
            raise NativeCleanupFailure('Windows output relay acquisition cleanup is unconfirmed') from failure
        if not admitted.is_set() and not isinstance(failure, NativeCleanupFailure):
            if isinstance(failure, PreRegistrationFailure):
                if delivery_error is not None:
                    failure.connection_error = delivery_error
                raise failure
            raise PreRegistrationFailure(failure, delivery_error) from failure
        if delivery_error is not None:
            attach_secondary_failure(failure, delivery_error, 'output_delivery_error')
        raise failure
    return validated, cancellation, delivery_error


def wait_for_pipe_endpoint(address, deadline, abandoned):
    """Wait for availability without acquiring a client handle."""
    import _winapi
    while not abandoned.is_set():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError('Windows owner endpoint wait timed out before pipe acquisition')
        try:
            # Zero selects the server's default timeout. Use short explicit
            # intervals within the existing connection deadline instead.
            _winapi.WaitNamedPipe(address, max(1, min(50, int(remaining * 1000))))
            return
        except OSError as error:
            if error.winerror not in (_winapi.ERROR_SEM_TIMEOUT, _winapi.ERROR_PIPE_BUSY):
                raise


def open_pipe_connection(native, address, deadline, abandoned, state_lock):
    """Own each native acquisition and use only the caller's remaining budget.

    Availability does not reserve an instance. Retry a documented no-handle
    busy result with the same deadline instead of entering Client's independent
    retry budget. Unknown native/ownership-transfer outcomes remain unproved.
    """
    while True:
        with state_lock:
            if abandoned.is_set():
                return None
            if time.monotonic() >= deadline:
                raise PreRegistrationFailure(RuntimeError(
                    'Windows owner connection timed out before pipe acquisition'))
        try:
            handle, error = native.open_pipe_handle(address)
        except BaseException as error:
            raise NativeCleanupFailure('Windows raw pipe acquisition cleanup is unconfirmed') from error
        if handle is None:
            if error is None:
                raise NativeCleanupFailure('Windows raw pipe acquisition omitted its native outcome')
            if getattr(error, 'winerror', None) not in (121, 231):
                raise PreRegistrationFailure(error) from error
            try:
                wait_for_pipe_endpoint(address, deadline, abandoned)
            except BaseException as error:
                raise PreRegistrationFailure(error) from error
            continue
        # This exact handle belongs to us until the PipeConnection transfer.
        try:
            native.configure_pipe(handle)
            with state_lock:
                expired = abandoned.is_set() or time.monotonic() >= deadline
            if expired:
                raise RuntimeError('Windows owner connection timed out after pipe acquisition')
        except BaseException as error:
            try:
                native.close(handle)
            except BaseException as close_error:
                raise NativeCleanupFailure('Windows acquired pipe cleanup is unconfirmed') from close_error
            raise PreRegistrationFailure(error) from error
        try:
            return native.pipe_connection(handle)
        except BaseException as error:
            # A constructor failure does not expose whether ownership reached
            # the partial object's destructor. Do not close a possibly reused
            # integer handle, or certify this ambiguous transfer as cleanup.
            raise NativeCleanupFailure('Windows pipe ownership transfer cleanup is unconfirmed') from error


def bounded_connection(context, check_cancellation, *, native=None):
    """Bound connection/authentication; failures join before no-request proof."""
    try:
        results = queue.Queue(maxsize=1)
        abandoned = threading.Event()
        connector_finished = threading.Event()
        state_lock = threading.Lock()
        cleanup_errors = queue.Queue()
        observed_failure = [None]
        deadline = time.monotonic() + CONNECT_TIMEOUT
        if native is None:
            native = Native()
    except BaseException as error:
        raise PreRegistrationFailure(error) from error

    def connect():
        opened = False
        acquisition_entered = False
        try:
            wait_for_pipe_endpoint(context['address'], deadline, abandoned)
            with state_lock:
                if abandoned.is_set():
                    return
                if time.monotonic() >= deadline:
                    raise RuntimeError('Windows owner connection timed out before pipe acquisition')
                acquisition_entered = True
            value = open_pipe_connection(native, context['address'], deadline, abandoned, state_lock)
            if value is None:
                return
            opened = True
            try:
                with state_lock:
                    authenticate = not abandoned.is_set() and time.monotonic() < deadline
                if authenticate:
                    key = bytes.fromhex(context['key'])
                    answer_challenge(value, key)
                    deliver_challenge(value, key)
            except BaseException:
                try:
                    value.close()
                except BaseException as error:
                    raise NativeCleanupFailure('Windows failed authentication pipe cleanup is unconfirmed') from error
                raise
        except BaseException as error:
            if isinstance(error, PreRegistrationFailure):
                error = error.error
            elif acquisition_entered and not opened and not isinstance(error, NativeCleanupFailure):
                failure = NativeCleanupFailure('Windows raw pipe acquisition cleanup is unconfirmed')
                failure.__cause__ = error
                error = failure
            if isinstance(error, NativeCleanupFailure):
                cleanup_errors.put(error)
            value = error
        with state_lock:
            if isinstance(value, BaseException):
                observed_failure[0] = value
            discard = abandoned.is_set()
            if not discard:
                results.put_nowait(value)
        if discard and not isinstance(value, BaseException):
            try:
                value.close()
            except BaseException as error:
                cleanup_errors.put(error)

    def connector_target():
        try:
            connect()
        finally:
            connector_finished.set()

    try:
        connector = threading.Thread(target=connector_target, name='tprm-owner-connector', daemon=True)
    except BaseException as error:
        # No start call or transport acquisition has occurred in this stage.
        raise PreRegistrationFailure(error) from error
    cancellation = None
    taken = None
    start_returned = False
    try:
        connector.start()
        start_returned = True
        while True:
            try:
                check_cancellation()
            except BaseException as error:
                cancellation = error
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError('Windows owner connection or authentication timed out')
            try:
                value = results.get(timeout=min(0.05, remaining))
            except queue.Empty:
                continue
            if isinstance(value, BaseException):
                raise value
            taken = value
            connector.join(CONNECT_TIMEOUT)
            if connector.is_alive():
                raise NativeCleanupFailure('Windows connection handoff thread did not stop')
            # A result queued at the deadline cannot bypass the bound. The
            # caller still owns it, so the failure path closes it explicitly.
            if time.monotonic() >= deadline:
                raise RuntimeError('Windows owner connection or authentication timed out')
            return value
    except BaseException as failure:
        with state_lock:
            abandoned.set()
            try:
                value = results.get_nowait()
            except queue.Empty:
                value = None
        for connection in (taken, value):
            if connection is not None and not isinstance(connection, BaseException):
                try:
                    connection.close()
                except BaseException as error:
                    cleanup_errors.put(error)
        # Timeout and ordinary refusal need the same final connector outcome
        # as cancellation. A late raw failure cannot disappear in a queue.
        # An exception from Thread.start (including an ordinary Exception)
        # cannot establish whether native creation occurred before Python
        # published ident. Wait for the actual target's finalization, then join
        # its retained Thread object; otherwise keep the outcome unconfirmed.
        if not start_returned and not connector_finished.wait(CONNECT_TIMEOUT):
            raise NativeCleanupFailure('Windows connector startup cleanup is unconfirmed') from failure
        if connector.ident is None:
            raise NativeCleanupFailure('Windows connector startup identity is unconfirmed') from failure
        connector.join(CONNECT_TIMEOUT)
        if connector.is_alive():
            raise NativeCleanupFailure('Windows pre-registration connection cleanup is unconfirmed') from failure
        try:
            cleanup_error = cleanup_errors.get_nowait()
        except queue.Empty:
            cleanup_error = None
        if cleanup_error is not None:
            raise NativeCleanupFailure('Windows pre-registration connection cleanup is unconfirmed') from cleanup_error
        if isinstance(failure, NativeCleanupFailure):
            raise
        if cancellation is not None:
            raise PreRegistrationCancellation(cancellation, observed_failure[0]) from cancellation
        raise PreRegistrationFailure(failure) from failure


def supervise(command, *, cwd, env, timeout, check_cancellation=lambda: None,
              on_cleanup=lambda pid, code: None):
    """Return only after this request's complete descendant tree has stopped.

The callback is the sole receipt boundary. It proves process and resource
cleanup, not successful output, transport or worker status. Cancellation and
timeout invoke it after proved cleanup and then raise. A validated root result
can also have a fatal late listener failure after all resources close; output
delivery failures can likewise coexist with cleanup proof. An admitted request
without an authenticated result, or unconfirmed native/resource cleanup, never
invokes it. Known root startup and nested prelaunch failures have an empty proof
only after acquired resources close successfully. A cancellation before a nested
run request has an empty proof after its connecting thread has stopped.
"""
    spec = request_spec(command, cwd, env, timeout)
    try:
        context = inherited_owner({OWNER_ENV: PROCESS_OWNER} if PROCESS_OWNER is not None else {})
    except BaseException:
        # Parsing has not opened a pipe or submitted any request.
        on_cleanup(None, None)
        raise
    try:
        check_cancellation()
    except BaseException:
        # No request has been connected, registered or sent in either owner
        # context. This step owns no new worker, even when its caller is owned.
        on_cleanup(None, None)
        raise
    try:
        native = Native()
    except BaseException:
        # Native initialization only binds API functions. No process creation
        # or root-owner registration is possible before it returns.
        on_cleanup(None, None)
        raise
    delivery_error = None
    if context is not None:
        try:
            result, cancellation, delivery_error = nested_request(native, context, spec, check_cancellation)
        except PreRegistrationFailure as failure:
            try:
                on_cleanup(None, None)
            except BaseException as error:
                # A receipt write is still primary. Preserve independently
                # observed delivery loss so diagnostics avoid the same pipe.
                if isinstance(failure.connection_error, OutputDeliveryFailure):
                    attach_secondary_failure(error, failure.connection_error, 'output_delivery_error')
                raise
            if failure.connection_error is not None:
                attach_secondary_failure(failure.error, failure.connection_error, 'connection_error')
            raise failure.error
    else:
        if native.kernel.IsDebuggerPresent():
            on_cleanup(None, None)
            raise RuntimeError('already-debugged Windows caller has no authenticated inherited owner')
        try:
            owner = Owner(native)
        except BaseException:
            # Construction initializes bookkeeping and credentials only. The
            # listener and native job acquisition begin in Owner.run.
            on_cleanup(None, None)
            raise
        closed = False
        primary_failure = None
        try:
            try:
                result, cancellation = owner.run(spec, check_cancellation)
            except BaseException as failure:
                primary_failure = failure.error if isinstance(failure, RootPrelaunchFailure) else failure
                try:
                    emergency_error = owner.emergency_drain()
                except BaseException as emergency_error:
                    attach_secondary_failure(primary_failure, emergency_error, 'emergency_cleanup_error')
                else:
                    attach_secondary_failure(primary_failure, emergency_error, 'emergency_cleanup_error')
                raise
            finally:
                try:
                    owner.close()
                except OwnerTransportFailure as error:
                    if primary_failure is None:
                        delivery_error = error
                    else:
                        attach_secondary_failure(primary_failure, error, 'close_error')
                    closed = True
                except BaseException as error:
                    if primary_failure is None:
                        raise
                    attach_secondary_failure(primary_failure, error, 'close_error')
                else:
                    closed = True
        except RootPrelaunchFailure as failure:
            if closed:
                on_cleanup(None, None)
            raise failure.error
        result = validate_result(result, result['identity'])
    try:
        on_cleanup(result['worker_pid'], result['returncode'])
    except BaseException as error:
        # The worker identity/result is already known. Receipt persistence is
        # still primary, but losing output must not trigger a report/flush to
        # the same blocked destination while this attempt remains fenced.
        attach_secondary_failure(error, delivery_error, 'output_delivery_error')
        raise
    terminal_error = cancellation
    if terminal_error is None and result['status'] == 'timeout':
        terminal_error = subprocess.TimeoutExpired(command, timeout)
    if terminal_error is None and result['status'] == 'cancelled':
        terminal_error = InterruptedError('enclosing Windows supervisor cancelled this worker')
    if terminal_error is None and result['status'] == 'failed':
        terminal_error = OSError('Windows worker launch failed: ' + str(result['launch_error']))
    if terminal_error is not None:
        if delivery_error is not None:
            attach_secondary_failure(terminal_error, delivery_error, 'output_delivery_error')
        raise terminal_error
    if delivery_error is not None:
        delivery_error.worker_pid = result['worker_pid']
        delivery_error.worker_returncode = result['returncode']
        if result['returncode'] and not isinstance(delivery_error, OwnerTransportFailure):
            raise subprocess.CalledProcessError(result['returncode'], command) from delivery_error
        raise delivery_error
    return result['returncode']
