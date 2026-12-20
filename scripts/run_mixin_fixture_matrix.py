#!/usr/bin/env python3
"""Run real-Mixin fixtures on the runtime families required by this branch.

Linux guardians own the complete descendant lineage as child subreapers. A
private lifetime pipe requests cleanup if an owner dies, and each nested launch
gets its own cleanup boundary. Uncatchable guardian death fails without proof.
"""
import array
import json
from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import select
import signal
import socket
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid

if os.name == 'nt':
    # Bind the inherited owner before callers construct filtered child
    # environments or tests temporarily replace the process environment.
    import windows_process_owner

ROOT = Path(__file__).resolve().parents[1]
RUNTIMES = {
    8: (8, 11, 25),
    16: (16, 17, 25),  # This branch spans both 1.17 and 1.18+.
    17: (17, 25),
    21: (21, 25),
    25: (25,),
}
GROUP_OWNER_ENV = '_MIXIN_RUNTIME_GROUP_OWNER'
MATRIX_STATE_PARTS = ('.local-validation', 'mixin-matrix')
PROBE_READY_TIMEOUT = 5
PROBE_GRACE_TIMEOUT = 1
PROBE_KILL_TIMEOUT = 5
_FAILED_STATUS_PIPES = []
_STATUS_DIAGNOSTICS = []
_FAILED_MATRIX_OBSERVATIONS = {}
# Exec preserves the worker identity. Session isolation controls terminal
# signals; Linux subreaper ownership also follows later detached descendants.
POSIX_CHILD = ('import json, os, signal, sys\n'
               'launch = int(sys.argv[3])\n'
               'try:\n'
               '    os.set_inheritable(launch, False)\n'
               '    if os.write(launch, b"R") != 1: raise RuntimeError("launch handshake failed")\n'
               '    for signum in (signal.SIGTERM, signal.SIGINT): signal.signal(signum, signal.SIG_DFL)\n'
               '    with os.fdopen(int(sys.argv[2]), "rb") as source: spec = json.load(source)\n'
               '    environment = {bytes.fromhex(k): bytes.fromhex(v) for k, v in spec["environment"].items()}\n'
               '    environment[os.fsencode(sys.argv[1])] = str(os.getpid()).encode("ascii")\n'
               '    os.chdir(bytes.fromhex(spec["cwd"]))\n'
               '    command = [bytes.fromhex(part) for part in spec["command"]]\n'
               '    os.execvpe(command[0], command, environment)\n'
               'except BaseException:\n'
               '    try: os.write(launch, b"E")\n'
               '    finally: os._exit(127)\n')


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('duplicate JSON key: ' + name)
        result[name] = value
    return result


def required_runtimes(metadata):
    depends = metadata.get('depends') if isinstance(metadata, dict) else None
    requirement = depends.get('java') if isinstance(depends, dict) else None
    match = re.fullmatch(r'>=(\d+)', requirement) if isinstance(requirement, str) else None
    if not match or int(match.group(1)) not in RUNTIMES:
        raise ValueError('unsupported declared Java runtime requirement: ' + str(requirement))
    return RUNTIMES[int(match.group(1))]


def runtime_home(version, environment):
    home = (environment.get(f'MIXIN_JAVA_{version}_HOME') or
            environment.get(f'JAVA_HOME_{version}_X64') or
            (environment.get('JAVA8_HOME') if version == 8 else None) or
            (environment.get('JAVA_HOME') if version == 25 else None))
    executable = Path(home) / 'bin' / ('java.exe' if os.name == 'nt' else 'java') if home else None
    if executable is None or not executable.is_file() or not os.access(executable, os.X_OK):
        raise FileNotFoundError(f'required Java {version} runtime is unavailable')
    return str(Path(home).resolve())


def run_windows_runtime(command, *, cwd, env, timeout, check_cancellation=lambda: None,
                        completion_path=None, worker_observation=None):
    # Debug creation events retain every process identity before it executes.
    # Nested calls share that owner, but each waits for its own subtree's native
    # exit proof before this callback may publish a cleanup receipt.
    from windows_process_owner import supervise

    def completed(pid, code):
        if worker_observation is not None:
            worker_observation.update(worker_pid=pid, worker_returncode=code)
        write_cleanup_receipt(completion_path, pid, code)

    return supervise(command, cwd=cwd, env=env, timeout=timeout,
                     check_cancellation=check_cancellation,
                     on_cleanup=completed)


def cancellation_signals():
    """Console cancellation must reach the same deferred ownership boundary."""
    return (signal.SIGTERM, signal.SIGINT) + ((signal.SIGBREAK,) if hasattr(signal, 'SIGBREAK') else ())


@contextmanager
def deferred_cancellation():
    """Record signals; raise only at explicit cancellation checkpoints."""
    pending = [None]
    previous = {}

    def cancel(signum, frame):
        pending[0] = signum

    def check():
        if pending[0] is not None:
            raise InterruptedError('Mixin fixture matrix received signal ' + str(pending[0]))

    try:
        for signum in cancellation_signals():
            previous[signum] = signal.signal(signum, cancel)
        yield check
    finally:
        # Handlers never raise asynchronously during acquisition or cleanup.
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    # A signal recorded while restoring either handler must not be lost. On
    # exceptional exit, preserve the original exception after restoration.
    check()


def wait_without_reaping(process, timeout, check_cancellation=lambda: None):
    """Keep the group leader's PID reserved until its group has been swept."""
    deadline = time.monotonic() + timeout
    while True:
        check_cancellation()
        result = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if result is not None:
            if result.si_code == os.CLD_EXITED:
                return result.si_status
            if result.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
                return -result.si_status
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(process.args, timeout)
        time.sleep(min(0.05, remaining))


def subreaper_configuration(enabled=None):
    """Read or set Linux child-subreaper state without exposing native handles."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                          ctypes.c_ulong, ctypes.c_ulong)
    libc.prctl.restype = ctypes.c_int
    current = ctypes.c_int()
    if libc.prctl(37, ctypes.addressof(current), 0, 0, 0):  # PR_GET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), 'child subreaper query failed')
    value = current.value if enabled is None else int(enabled)
    if libc.prctl(36, value, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), 'child subreaper configuration failed')
    return current.value


def owned_child_pids():
    """Identify direct children without reading unrelated process records.

    waitid with WNOWAIT proves parentage and reserves each child's identity until
    this single-threaded guardian reaps it. Linux subreaper adoption makes every
    orphaned descendant, including detached sessions, a direct child eventually.
    The final ECHILD check still fails closed if procfs conceals a live child.
    """
    children = []
    # The guardian is single-threaded. Its own kernel child inventory includes
    # children hidden by procfs visibility rules for unrelated process records.
    try:
        inventory = Path('/proc/thread-self/children').read_text().split()
    except FileNotFoundError:
        # Some supported virtualized kernels omit the optional children file.
        # The disposable non-dumpable probe must prove this fallback visible.
        inventory = [entry.name for entry in Path('/proc').iterdir() if entry.name.isdecimal()]
    for value in inventory:
        if not value.isdecimal() or int(value) <= 0:
            raise RuntimeError('invalid owned process inventory')
        pid = int(value)
        try:
            os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except (ChildProcessError, ProcessLookupError):
            continue
        children.append(pid)
    return children


class ContainmentCleanupError(RuntimeError):
    """A preflight process or native resource has no complete cleanup proof."""


def require_linux_pid_namespace():
    """Require procfs to number every child in this process's PID namespace."""
    # Equal numeric PIDs in two namespaces can be coincidental. NSpid records
    # the complete hierarchy starting at the namespace owning the proc mount.
    # Exactly one entry proves that procfs and waitid share the same namespace.
    fields = [line.split()[1:] for line in Path('/proc/self/status').read_text().splitlines()
              if line.startswith('NSpid:')]
    if (os.readlink('/proc/self') != str(os.getpid()) or
            fields != [[str(os.getpid())]]):
        raise RuntimeError('procfs must describe the current PID namespace without an ancestor hierarchy')


def linux_pidfd_open_api():
    """Use the native return value to distinguish refusal from lost handoff."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        opening = libc.pidfd_open
    except AttributeError as error:
        raise RuntimeError('Linux containment preflight requires native pidfd_open') from error
    opening.argtypes = (ctypes.c_int, ctypes.c_uint)
    opening.restype = ctypes.c_int
    return opening, ctypes.get_errno


def require_linux_process_handles():
    """Verify retained-handle signaling and waiting before creating a probe."""
    opening, get_errno = linux_pidfd_open_api()
    descriptor = None
    try:
        try:
            descriptor = opening(os.getpid(), 0)
        except BaseException as error:
            # The native call may have acquired a descriptor before its result
            # was lost. No ordinary retry may certify that uncertain handoff.
            raise ContainmentCleanupError('preflight process-handle acquisition is unconfirmed') from error
        if descriptor < 0:
            code = get_errno()
            descriptor = None
            raise OSError(code, 'preflight process-handle acquisition failed')
        signal.pidfd_send_signal(descriptor, 0)
        try:
            os.waitid(os.P_PIDFD, descriptor, os.WEXITED | os.WNOHANG)
        except ChildProcessError:
            pass  # This process is not its own child; the operation is supported.
        else:
            raise RuntimeError('unexpected retained process handle wait result')
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError as exc:
                raise ContainmentCleanupError('preflight process-handle cleanup failed') from exc


def reap_linux_probe(descriptor, timeout):
    """Wait and reap the retained probe identity, without a blocking waitpid."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            result = os.waitid(os.P_PIDFD, descriptor, os.WEXITED | os.WNOHANG)
        except ChildProcessError:
            # SIGCHLD=SIG_IGN can reap the child automatically. Its retained
            # handle must still signal exit before that is accepted as proof.
            if pipe_readable(descriptor, 0):
                return True
        else:
            if result is not None:
                return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        pipe_readable(descriptor, min(0.05, remaining))


def receive_linux_probe_handle(channel):
    """Receive the probe's self-opened pidfd through the private Unix socket."""
    handles = array.array('i')
    data, ancillary, flags, _ = channel.recvmsg(1, socket.CMSG_SPACE(handles.itemsize),
                                               socket.MSG_CMSG_CLOEXEC)
    malformed = False
    decode_error = None
    try:
        for level, kind, payload in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                complete = len(payload) - len(payload) % handles.itemsize
                handles.frombytes(payload[:complete])
                malformed = malformed or complete != len(payload)
            else:
                malformed = True
        if data == b'P' and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) and not malformed and len(handles) == 1:
            return handles[0]
    except BaseException as exc:
        decode_error = exc
    # Decode the original ancillary bytes independently, including when the
    # array conversion failed before transferring ownership to `handles`.
    failures = []
    try:
        for level, kind, payload in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                complete = len(payload) - len(payload) % struct.calcsize('i')
                for (descriptor,) in struct.iter_unpack('i', payload[:complete]):
                    try:
                        os.close(descriptor)
                    except OSError as exc:
                        failures.append(exc)
    except BaseException as exc:
        raise ContainmentCleanupError('preflight process-handle retirement could not be confirmed') from exc
    if failures:
        raise ContainmentCleanupError('invalid preflight process-handle transfer could not be closed') from failures[0]
    if decode_error is not None:
        raise decode_error
    raise RuntimeError('invalid preflight process-handle transfer')


def linux_probe_spawn_api():
    """Resolve GNU's atomic pidfd spawn without running Python after raw clone."""
    import ctypes
    libc = ctypes.CDLL(None)
    try:
        # The public GNU ABI is defined in glibc posix/spawn.h. Do not guess
        # another C library's opaque file-actions layout or emulate pidfd_spawn
        # by opening a numeric PID after an ordinary spawn.
        libc.gnu_get_libc_version
        spawn = libc.pidfd_spawn
    except AttributeError as exc:
        raise RuntimeError('Linux containment preflight requires glibc 2.39 or later '
                           'with working atomic pidfd_spawn') from exc

    class FileActions(ctypes.Structure):
        _fields_ = [('allocated', ctypes.c_int), ('used', ctypes.c_int),
                    ('actions', ctypes.c_void_p), ('padding', ctypes.c_int * 16)]

    actions_pointer = ctypes.POINTER(FileActions)
    libc.posix_spawn_file_actions_init.argtypes = (actions_pointer,)
    libc.posix_spawn_file_actions_init.restype = ctypes.c_int
    libc.posix_spawn_file_actions_adddup2.argtypes = (actions_pointer, ctypes.c_int, ctypes.c_int)
    libc.posix_spawn_file_actions_adddup2.restype = ctypes.c_int
    libc.posix_spawn_file_actions_destroy.argtypes = (actions_pointer,)
    libc.posix_spawn_file_actions_destroy.restype = ctypes.c_int
    spawn.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, actions_pointer,
                      ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_char_p))
    spawn.restype = ctypes.c_int
    return ctypes, libc, FileActions


def linux_interpreter_environment():
    """Carry only the current interpreter's dynamic-loader search path."""
    return ({'LD_LIBRARY_PATH': os.environ['LD_LIBRARY_PATH']}
            if 'LD_LIBRARY_PATH' in os.environ else {})


def spawn_linux_probe(api, process_handle, ready, owner, channel):
    """Exec a fresh probe while libc atomically acquires its parent-owned pidfd.

    The native spawn call itself is not a bounded operation. Once it returns,
    a stop or exit at the first Python instruction cannot prevent cleanup.
    libc owns pre-exec setup; Python never resumes in a raw-clone child with
    inherited libc thread state. Parent SIGCHLD and descriptor flags are kept.
    """
    ctypes, libc, FileActions = api
    arguments = [os.fsencode(value) for value in
                 (sys.executable, '-I', '-S', str(Path(__file__).resolve()),
                  '--linux-containment-probe', str(ready), str(owner), str(channel))]
    argv = (ctypes.c_char_p * (len(arguments) + 1))(*arguments, None)
    # The dynamic loader runs before Python processes -I/-S. A shared Python
    # installation can require this search path even with an absolute binary
    # path. Keep its exact value, without inheriting Python startup settings,
    # credentials, preload hooks or unrelated launcher configuration.
    environment = [os.fsencode(name + '=' + value)
                   for name, value in linux_interpreter_environment().items()]
    envp = (ctypes.c_char_p * (len(environment) + 1))(*environment, None)
    actions = FileActions()
    result = libc.posix_spawn_file_actions_init(ctypes.byref(actions))
    if result:
        raise OSError(result, 'preflight spawn file-actions setup failed')
    try:
        for descriptor in (ready, owner, channel):
            # POSIX dup2 actions clear FD_CLOEXEC even for equal descriptors;
            # the parent's non-inheritable originals remain unchanged.
            result = libc.posix_spawn_file_actions_adddup2(ctypes.byref(actions), descriptor, descriptor)
            if result:
                raise OSError(result, 'preflight spawn descriptor setup failed')
        result = libc.pidfd_spawn(ctypes.byref(process_handle), arguments[0], ctypes.byref(actions),
                                 None, argv, envp)
        if result:
            raise ContainmentCleanupError(
                'preflight pidfd_spawn did not confirm native cleanup; atomic Linux process handles are required'
            ) from OSError(result, 'native pidfd_spawn failed')
    finally:
        result = libc.posix_spawn_file_actions_destroy(ctypes.byref(actions))
        if result:
            # process_handle was filled directly by libc, so the caller still
            # owns and cleans the probe if native file-actions cleanup fails.
            raise ContainmentCleanupError('preflight spawn file-actions cleanup failed')


def linux_containment_probe(ready, owner, channel):
    """Disposable exec child; the parent already owns its creation-bound pidfd."""
    transfer = socket.socket(fileno=channel)
    try:
        self_handle = os.pidfd_open(os.getpid())
        try:
            sent = transfer.sendmsg([b'P'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                            array.array('i', [self_handle]))])
            if sent != 1:
                raise RuntimeError('incomplete preflight process-handle transfer')
        finally:
            os.close(self_handle)
        transfer.close()
        try:
            subreaper_configuration(True)
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.prctl(4, 0, 0, 0, 0):  # PR_SET_DUMPABLE
                raise OSError(ctypes.get_errno(), 'non-dumpable probe setup failed')
        except BaseException:
            os.write(ready, b'0')
        else:
            os.write(ready, b'1')
        os.read(owner, 1)
    except BaseException:
        return 1
    finally:
        transfer.close()
        os.close(ready)
        os.close(owner)
    return 0


def linux_probe_pid(descriptor):
    """Read a live pidfd's PID only for the independent procfs visibility test."""
    fields = [line.split()[1:] for line in
              Path('/proc/self/fdinfo', str(descriptor)).read_text().splitlines()
              if line.startswith('Pid:')]
    if len(fields) != 1 or len(fields[0]) != 1 or not fields[0][0].lstrip('-').isdecimal():
        raise RuntimeError('invalid preflight process-handle identity metadata')
    return int(fields[0][0])


def probe_linux_containment():
    """Enable subreaping in a disposable child and prove it is visible and reaped."""
    # A missing interpreter detected here precedes all native acquisition.
    # Native failures after this check still require their own cleanup proof.
    os.stat(sys.executable)
    # Reserve diagnostic slots before acquiring native resources. Recording one
    # cleanup error must not allocate a growing list and bypass later retirement.
    failures = [None] * 10
    cleanup_error = ContainmentCleanupError('Linux containment preflight cleanup was not confirmed')
    cleanup_error.cleanup_errors = ()
    subreaper_configuration()
    require_linux_process_handles()
    api = linux_probe_spawn_api()
    # Keep the native out-parameter in caller-owned state before launch. Native
    # cleanup or a Python callback failure cannot discard an acquired pidfd.
    process_handle = api[0].c_int(-1)
    ready_read = ready_write = owner_read = owner_write = None
    handle_owner = handle_probe = None
    transferred_handle = None
    ready_confirmed = False
    early_close_failure = None
    try:
        ready_read, ready_write = private_pipe()
        owner_read, owner_write = private_pipe()
        handle_owner, handle_probe = private_socketpair()
        handle_owner.settimeout(PROBE_READY_TIMEOUT)
        spawn_linux_probe(api, process_handle, ready_write, owner_read, handle_probe.fileno())
        if process_handle.value < 0:
            raise ContainmentCleanupError('preflight spawn returned no retained process identity')
        channel, handle_probe = handle_probe, None
        try:
            channel.close()
        except BaseException as error:
            early_close_failure = error
            raise
        transferred_handle = receive_linux_probe_handle(handle_owner)
        try:
            os.waitid(os.P_PIDFD, transferred_handle, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            if not pipe_readable(transferred_handle, 0):
                # A rejected handoff is not itself uncertain cleanup. The
                # birth handle still owns the real probe; finally must prove
                # its exit and close every native resource before this ordinary
                # rejection can permit an empty backend receipt.
                raise RuntimeError('preflight process handle does not identify an owned probe')
        # The handoff must identify this still-live creation, not merely some
        # other direct child. A live birth handle reserves the numeric identity
        # across both fdinfo reads; that number is never used for signaling.
        if pipe_readable(process_handle.value, 0) or pipe_readable(transferred_handle, 0):
            raise RuntimeError('preflight handle transfer has no live creation identity')
        birth_pid = linux_probe_pid(process_handle.value)
        if (birth_pid <= 0 or linux_probe_pid(transferred_handle) != birth_pid or
                pipe_readable(process_handle.value, 0)):
            raise RuntimeError('preflight handle transfer does not match the live creation identity')
        descriptor, ready_write = ready_write, None
        try:
            os.close(descriptor)
            descriptor, owner_read = owner_read, None
            os.close(descriptor)
        except BaseException as error:
            early_close_failure = error
            raise
        ready = select.poll()
        ready.register(ready_read, select.POLLIN | select.POLLHUP)
        if not ready.poll(int(PROBE_READY_TIMEOUT * 1000)) or os.read(ready_read, 1) != b'1':
            raise RuntimeError('Linux child-subreaper activation failed during preflight')
        # Neither a transferred handle nor a recycled numeric PID substitutes
        # for the creation-bound identity. The live interval binds procfs only;
        # all signaling and waiting use the original parent-owned pidfd.
        if (pipe_readable(process_handle.value, 0) or
                linux_probe_pid(process_handle.value) not in owned_child_pids() or
                pipe_readable(process_handle.value, 0)):
            raise RuntimeError('procfs does not expose the live containment probe')
        ready_confirmed = True
    finally:
        failures[0] = first_failure = early_close_failure
        if owner_write is not None:
            descriptor, owner_write = owner_write, None
            try:
                os.close(descriptor)
            except BaseException as exc:
                failures[1] = exc
                if first_failure is None:
                    first_failure = exc
        try:
            if process_handle.value >= 0:
                if not ready_confirmed or not reap_linux_probe(process_handle.value, PROBE_GRACE_TIMEOUT):
                    try:
                        signal.pidfd_send_signal(process_handle.value, signal.SIGKILL)
                    except ProcessLookupError:
                        pass  # The retained process has already exited.
                    if not reap_linux_probe(process_handle.value, PROBE_KILL_TIMEOUT):
                        raise ContainmentCleanupError('preflight probe did not exit before cleanup deadline')
        except BaseException as exc:
            failures[2] = exc
            if first_failure is None:
                first_failure = exc
        failure_slot = 3
        for descriptor in (ready_read, ready_write, owner_read, transferred_handle,
                           process_handle.value if process_handle.value >= 0 else None):
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except BaseException as exc:
                    failures[failure_slot] = exc
                    if first_failure is None:
                        first_failure = exc
            failure_slot += 1
        for channel in (handle_owner, handle_probe):
            if channel is not None:
                try:
                    channel.close()
                except BaseException as exc:
                    failures[failure_slot] = exc
                    if first_failure is None:
                        first_failure = exc
            failure_slot += 1
        if first_failure is not None:
            try:
                cleanup_error.cleanup_errors = tuple(error for error in failures if error is not None)
            except BaseException:
                # Rich diagnostics are optional after all retirement attempts.
                # Their allocation cannot downgrade uncertain cleanup to an
                # ordinary preflight failure that could authorize a receipt.
                pass
            raise cleanup_error from first_failure


def require_supported_host():
    """Reject unavailable containment before a local build can move outputs."""
    if os.name == 'nt':
        import windows_process_owner
        windows_process_owner.require_supported_host()
        return
    if (not sys.platform.startswith('linux') or
            not all(hasattr(os, name) for name in
                    ('waitid', 'WNOWAIT', 'WEXITED', 'WNOHANG', 'P_PID', 'P_PIDFD', 'pidfd_open')) or
            not hasattr(select, 'poll') or not hasattr(signal, 'pidfd_send_signal') or
            not all(hasattr(socket, name) for name in ('AF_UNIX', 'SCM_RIGHTS', 'MSG_CMSG_CLOEXEC')) or
            not all(hasattr(socket.socket, name) for name in ('sendmsg', 'recvmsg'))):
        raise RuntimeError('local process supervision is unavailable on ' + sys.platform +
                           ': Linux child subreapers, retained process handles and non-reaping waitid are required; '
                           'the validated local-build hosts are Linux and Windows')
    require_linux_pid_namespace()
    probe_linux_containment()


def stop_owned_children(timeout=30, worker_pid=None, *, reaped=None):
    """Kill and reap the full guardian lineage, including every live thread.

    No unrelated procfs record is needed. waitpid reports a process exited only
    after all its threads have stopped. ECHILD is the completion proof; a leader
    zombie, an empty intermediate snapshot, or an unreadable owned inventory is
    not a substitute for it. A caller retrying a failed sweep retains the same
    reaped map, so a previously reaped worker never becomes a numeric signal
    target again and its first observed exit status remains authoritative.
    """
    deadline = time.monotonic() + timeout
    if reaped is None:
        reaped = {}
    while True:
        inventory_error = None
        signal_error = None
        try:
            targets = set(owned_child_pids())
        except (OSError, RuntimeError) as exc:
            # Inventory is only a source of still-owned signal targets. Even
            # if procfs is unreadable, waitpid can reap exited descendants and
            # prove ECHILD. A live hidden child still keeps this sweep pending.
            inventory_error = exc
            targets = set()
        targets.difference_update(reaped)
        if worker_pid is not None and worker_pid not in reaped and worker_pid not in targets:
            try:
                observed = os.waitid(os.P_PID, worker_pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError as error:
                raise ContainmentCleanupError('worker exit result is unavailable') from error
            if observed is None:
                # waitid proved this still belongs to the guardian. Its PID
                # remains reserved until this single-threaded owner reaps it.
                targets.add(worker_pid)
        for pid in targets:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass  # The unreaped child identity remains reserved until waitpid.
            except OSError as exc:
                # One refused signal does not release custody or prevent us
                # reaping other children whose original identities exited.
                signal_error = signal_error or exc
        while True:
            try:
                observed = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                if worker_pid is not None and worker_pid not in reaped:
                    raise ContainmentCleanupError('worker exit result is unavailable')
                return reaped
            if observed is None:
                break
            if observed.si_code not in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
                raise ContainmentCleanupError('unexpected owned child exit status')
            pid = observed.si_pid
            code = observed.si_status if observed.si_code == os.CLD_EXITED else -observed.si_status
            # WNOWAIT preserves the identity and result until both have been
            # recorded. A lost waitpid result must not lose the worker status.
            reaped.setdefault(pid, code)
            waited, _ = os.waitpid(pid, os.WNOHANG)
            if waited != pid:
                raise ContainmentCleanupError('owned child reaping was not confirmed')
        if time.monotonic() >= deadline:
            raise RuntimeError('owned descendant processes did not stop before cleanup deadline') from (inventory_error or signal_error)
        time.sleep(0.02)


def validate_completion_destination(path):
    if path is None:
        return
    target = Path(path)
    if not target.is_absolute() or not target.parent.is_dir() or os.path.lexists(target):
        raise ValueError('supervisor completion path must be a new absolute path in an existing directory')


def publish_without_replacement(source, destination):
    """Commit one name atomically, without a crash window containing aliases."""
    if os.name == 'nt':
        # Windows rename refuses an existing destination, including on exFAT.
        os.rename(source, destination)
        return
    if sys.platform.startswith('linux'):
        import ctypes
        try:
            rename = ctypes.CDLL(None, use_errno=True).renameat2
        except (OSError, AttributeError) as exc:
            raise OSError('atomic no-replacement receipt publication is unavailable') from exc
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
                           ctypes.c_uint)
        rename.restype = ctypes.c_int
        if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1):
            raise OSError(ctypes.get_errno(), 'atomic no-replacement receipt publication failed')
        return
    raise OSError('atomic no-replacement receipt publication is unsupported')


def write_cleanup_receipt(path, worker, returncode, *, process_only=False):
    if path is None:
        return
    if worker is not None and type(returncode) is not int:
        raise RuntimeError('cannot publish cleanup before the worker has been reaped')
    destination = Path(path)
    if not destination.is_absolute():
        raise ValueError('supervisor completion path must be absolute')
    temporary = destination.with_name(destination.name + '.' + uuid.uuid4().hex + '.tmp')
    record = {'schema': 1, 'status': 'processes-stopped-and-reaped' if process_only else 'stopped-and-reaped',
              'supervisor_pid': os.getpid(),
              'worker_pid': worker, 'worker_returncode': returncode,
              'completed_at_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')}
    try:
        with temporary.open('x', encoding='utf-8') as output:
            json.dump(record, output, sort_keys=True)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        # The caller journals a unique step path. Never overwrite a preexisting
        # receipt or follow a destination link to publish an ambiguous result.
        # A successful no-replace rename leaves only the committed name. A
        # caller/guardian death immediately after publication must not turn an
        # otherwise exact receipt into a rejected, multiply linked state file.
        publish_without_replacement(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def guardian_message(output, value):
    message = (json.dumps(value, separators=(',', ':')) + '\n').encode('ascii')
    if os.write(output, message) != len(message):
        raise RuntimeError('incomplete supervisor control message')


def pipe_readable(descriptor, timeout):
    poller = select.poll()
    poller.register(descriptor, select.POLLIN | select.POLLHUP | select.POLLERR)
    events = poller.poll(max(0, int(timeout * 1000)))
    if any(flags & select.POLLNVAL for _, flags in events):
        raise RuntimeError('invalid supervisor control descriptor')
    return bool(events)


def owner_pipe_closed(owner, timeout=0.05):
    return pipe_readable(owner, timeout) and os.read(owner, 1) == b''


def linux_descriptor_api():
    """Bind native descriptor results before acquiring guardian resources."""
    import ctypes
    import fcntl
    libc = ctypes.CDLL(None, use_errno=True)
    libc.pipe2.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.c_int)
    libc.pipe2.restype = ctypes.c_int
    libc.socketpair.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                ctypes.POINTER(ctypes.c_int))
    libc.socketpair.restype = ctypes.c_int
    # This invocation uses the integer argument of the variadic fcntl API.
    libc.fcntl.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_int)
    libc.fcntl.restype = ctypes.c_int
    return ctypes, libc, fcntl.F_DUPFD_CLOEXEC


def retire_native_descriptor_pair(descriptors, additional=None):
    """Read each native owner independently and retire each known number once."""
    first = second = None
    first_read = second_read = first_close = second_close = additional_close = None
    try:
        try:
            first = descriptors[0]
            descriptors[0] = -1
        except BaseException as failure:
            first_read = failure
        try:
            second = descriptors[1]
            descriptors[1] = -1
        except BaseException as failure:
            second_read = failure
        if first is not None and first >= 0:
            try:
                os.close(first)
            except BaseException as failure:
                first_close = failure
        if second is not None and second >= 0 and second != first:
            try:
                os.close(second)
            except BaseException as failure:
                second_close = failure
        if (additional is not None and additional >= 0 and
                additional != first and additional != second):
            try:
                os.close(additional)
            except BaseException as failure:
                additional_close = failure
        failures = tuple(failure for failure in
                         (first_read, second_read, first_close, second_close, additional_close)
                         if failure is not None)
        if failures:
            error = ContainmentCleanupError('native descriptor rollback could not confirm every owner retirement')
            error.cleanup_errors = failures
            raise error from failures[0]
    except ContainmentCleanupError:
        raise
    except BaseException as failure:
        raise ContainmentCleanupError('native descriptor rollback outcome is unconfirmed') from failure


def private_socketpair():
    """Separate a confirmed native refusal from an uncertain socket adoption."""
    ctypes, libc, _ = linux_descriptor_api()
    descriptors = (ctypes.c_int * 2)(-1, -1)
    owner = probe = None
    refused = False
    error = ContainmentCleanupError('preflight socket acquisition outcome is unconfirmed')
    failures = [None, None, None]
    try:
        result = libc.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC,
                                 0, descriptors)
        if type(result) is int and result == -1 and descriptors[0] == descriptors[1] == -1:
            refused = True
            raise OSError(ctypes.get_errno(), 'native preflight socket creation refused')
        if (type(result) is not int or result != 0 or descriptors[0] < 0 or
                descriptors[1] < 0 or descriptors[0] == descriptors[1]):
            raise ContainmentCleanupError('preflight socket returned an unconfirmed native result')
        # A Python wrapper can consume its descriptor before returning or
        # raising. Relinquish raw close authority before each adoption; only
        # an actually returned wrapper supplies authority to close it again.
        first = descriptors[0]
        descriptors[0] = -1
        owner = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM, 0, first)
        second = descriptors[1]
        descriptors[1] = -1
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM, 0, second)
        return owner, probe
    except BaseException as failure:
        try:
            retire_native_descriptor_pair(descriptors)
        except BaseException as cleanup_failure:
            failures[0] = cleanup_failure
        if owner is not None:
            try:
                owner.close()
            except BaseException as cleanup_failure:
                failures[1] = cleanup_failure
        if probe is not None:
            try:
                probe.close()
            except BaseException as cleanup_failure:
                failures[2] = cleanup_failure
        if refused and failures[0] is None and failures[1] is None and failures[2] is None:
            raise
        # Recording secondary diagnostics must not replace the uncertainty
        # classification after each known resource has been visited.
        try:
            error.cleanup_errors = tuple(failure for failure in failures if failure is not None)
        except BaseException:
            pass
        raise error from failure


def private_pipe():
    """Keep guardian control channels outside the standard descriptor slots."""
    ctypes, libc, _ = linux_descriptor_api()
    # Caller-owned native slots survive a Python failure after pipe2 acquired
    # endpoints. Only a returned native refusal with untouched slots proves
    # nonacquisition; neither OSError nor its errno alone supplies that proof.
    # https://man7.org/linux/man-pages/man2/pipe.2.html
    descriptors = (ctypes.c_int * 2)(-1, -1)
    replacement = None
    close_pending = False
    try:
        try:
            result = libc.pipe2(descriptors, os.O_CLOEXEC)
        except BaseException as failure:
            raise ContainmentCleanupError('private pipe acquisition outcome is unconfirmed') from failure
        if type(result) is int and result == -1 and descriptors[0] == descriptors[1] == -1:
            raise OSError(ctypes.get_errno(), 'native private pipe creation refused')
        if (type(result) is not int or result != 0 or descriptors[0] < 0 or
                descriptors[1] < 0 or descriptors[0] == descriptors[1]):
            raise ContainmentCleanupError('private pipe returned an unconfirmed native result')
        for index in (0, 1):
            descriptor = descriptors[index]
            if descriptor < 3:
                # F_DUPFD_CLOEXEC allocates at or above 3 without occupying a
                # closed caller stream or changing its inherited meaning.
                replacement = duplicate_private_descriptor(descriptor)
                # A failed close may already have consumed this number. Do
                # not retry it and accidentally close a later reused handle.
                close_pending = True
                descriptors[index] = -1
                os.close(descriptor)
                close_pending = False
                # The duplicate remains separately owned until the native
                # slot accepts it, including an interrupted caller handoff.
                descriptors[index] = replacement
                replacement = None
        return descriptors[0], descriptors[1]
    except BaseException as failure:
        rollback_failure = None
        try:
            retire_native_descriptor_pair(descriptors, replacement)
        except BaseException as error:
            rollback_failure = error
        if close_pending or rollback_failure is not None:
            error = ContainmentCleanupError('private pipe rollback could not confirm every descriptor close')
            error.cleanup_errors = tuple(value for value in (failure if close_pending else None, rollback_failure)
                                         if value is not None)
            raise error from failure
        raise


def duplicate_private_descriptor(descriptor):
    """Distinguish native refusal from an unreturned descriptor acquisition."""
    ctypes, libc, command = linux_descriptor_api()
    native_refused = False
    result = None
    try:
        result = libc.fcntl(descriptor, command, 3)
        if type(result) is int and result == -1:
            # https://man7.org/linux/man-pages/man2/F_DUPFD.2const.html
            native_refused = True
            raise OSError(ctypes.get_errno(), 'native private descriptor duplication refused')
        if type(result) is not int or result < 3:
            raise ContainmentCleanupError('private descriptor duplication returned an unconfirmed native result')
        return result
    except BaseException as failure:
        if native_refused:
            raise
        close_failure = None
        if type(result) is int and result >= 3:
            try:
                os.close(result)
            except BaseException as error:
                close_failure = error
        # fcntl has no native output slot: a bridge exception can still lose
        # a successfully acquired duplicate. A returned result is still ours
        # until handoff and must be retired, while a lost return remains fenced.
        error = ContainmentCleanupError('private descriptor duplication outcome is unconfirmed')
        if close_failure is not None:
            error.cleanup_errors = (close_failure,)
        raise error from failure


def detach_guardian_status_streams():
    """Retire only this guardian's inherited capture writers after handoff."""
    descriptor = os.open(os.devnull, os.O_WRONLY)
    try:
        for target in (1, 2):
            if descriptor != target:
                os.dup2(descriptor, target)
    finally:
        if descriptor not in (1, 2):
            os.close(descriptor)


def posix_guardian(owner, output, configuration, completion_path):
    """Own and reap descendants even after caller death or session detachment."""
    process = None
    failed = False
    launch_read = launch_write = None
    launch_close_failed = False
    launch_attempted = False
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, signal.SIG_IGN)
    try:
        require_linux_pid_namespace()
        subreaper_configuration(True)
        owned_child_pids()
        # Both Python executables start in the caller's directory with the
        # caller interpreter's loader path. The trampoline changes directory
        # and installs the independently selected worker environment only at
        # exec. The anonymous descriptor keeps that environment out of argv.
        launch_read, launch_write = private_pipe()
        launch = [sys.executable, '-I', '-S', '-c', POSIX_CHILD,
                  GROUP_OWNER_ENV, str(configuration), str(launch_write)]
        launch_environment = linux_interpreter_environment()
        launch_descriptors = (configuration, launch_write)
        launch_attempted = True
        process = subprocess.Popen(launch, env=launch_environment,
                                   start_new_session=True, close_fds=True,
                                   pass_fds=launch_descriptors)
        # The worker has inherited its own writers. This surviving cleanup
        # owner uses only the private control descriptor, so it must not hold
        # a parent's communicate() open after a bounded caller has failed.
        detach_guardian_status_streams()
        descriptor = launch_write
        launch_write = None
        try:
            os.close(descriptor)
        except BaseException:
            launch_close_failed = True
            raise
        guardian_message(output, {'event': 'started', 'pid': process.pid})
        reported = False
        launch_complete = False
        launch_status = b''
        while not owner_pipe_closed(owner):
            if not launch_complete and pipe_readable(launch_read, 0):
                chunk = os.read(launch_read, 3)
                if chunk:
                    launch_status += chunk
                    if launch_status not in (b'R', b'E', b'RE'):
                        raise RuntimeError('invalid worker trampoline launch response')
                else:
                    launch_complete = True
                    if launch_status != b'R':
                        # No traceback, command or environment crosses this
                        # channel. The caller receives a fatal launch category
                        # only after the normal descendant cleanup boundary.
                        guardian_message(output, {'event': 'launch-error'})
                        reported = True
            if launch_complete and not reported:
                result = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if result is not None and result.si_code in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
                    code = result.si_status if result.si_code == os.CLD_EXITED else -result.si_status
                    if result.si_code != os.CLD_EXITED:
                        # EOF also follows pre-exec signal death. The R byte
                        # proves only that the trampoline began; it cannot
                        # establish that exec succeeded. Keep an ambiguous
                        # signal termination fatal instead of aggregating it
                        # as a fixture result and launching the next JVM.
                        guardian_message(output, {'event': 'startup-unconfirmed'})
                    else:
                        guardian_message(output, {'event': 'exited', 'returncode': code})
                    reported = True
    except BaseException as exc:
        if isinstance(exc, ContainmentCleanupError):
            launch_close_failed = True
        failed = not isinstance(exc, BrokenPipeError)
        try:
            if failed:
                guardian_message(output, {'event': 'error', 'kind': type(exc).__name__})
        except OSError:
            pass
    finally:
        try:
            reaped = {}
            cleanup_reported = False
            while True:
                try:
                    stop_owned_children(worker_pid=process.pid if process is not None else None,
                                        reaped=reaped)
                    break
                except BaseException:
                    # A bounded caller may fail, but this surviving guardian
                    # must not abandon its children at a cleanup deadline.
                    # Retain every reaped identity/result across retries, so
                    # a completed worker PID can never become a signal target
                    # after the kernel makes that numeric PID reusable.
                    failed = True
                    if not cleanup_reported:
                        cleanup_reported = True
                        try:
                            guardian_message(output, {'event': 'error', 'kind': 'ContainmentCleanupError'})
                        except BaseException:
                            pass
                    time.sleep(0.05)
            code = reaped.get(process.pid) if process is not None else None
            if process is not None:
                if type(code) is not int:
                    raise RuntimeError('guardian did not reap its fixture worker')
                process.returncode = code
            descriptor = configuration
            configuration = None
            os.close(descriptor)
            for name in ('launch_read', 'launch_write'):
                descriptor = launch_read if name == 'launch_read' else launch_write
                if name == 'launch_read':
                    launch_read = None
                else:
                    launch_write = None
                if descriptor is not None:
                    os.close(descriptor)
            if launch_close_failed:
                raise ContainmentCleanupError('worker launch pipe cleanup was not confirmed')
            if launch_attempted and process is None:
                raise ContainmentCleanupError('guardian worker launch identity is unconfirmed')
            # This retained proof covers the guardian's process subtree only.
            # The caller publishes its distinct retry-authorizing receipt after
            # closing every caller-owned configuration and control descriptor.
            write_cleanup_receipt(completion_path, process.pid if process is not None else None, code,
                                  process_only=True)
            try:
                guardian_message(output, {'event': 'completed', 'supervisor_pid': os.getpid(),
                                         'worker_pid': process.pid if process is not None else None,
                                         'worker_returncode': code})
            except BrokenPipeError:
                pass  # Owner death retains process proof, not caller cleanup permission.
        finally:
            if configuration is not None:
                descriptor = configuration
                configuration = None
                os.close(descriptor)
            for descriptor in (launch_read, launch_write):
                if descriptor is not None:
                    os.close(descriptor)
            os.close(owner)
            os.close(output)
    return 1 if failed else 0


def wait_for_guardian(process, stream, state, timeout, check_cancellation, *, completion=False):
    deadline = time.monotonic() + timeout
    while True:
        check_cancellation()
        while b'\n' in state['buffer']:
            line, state['buffer'] = state['buffer'].split(b'\n', 1)
            try:
                record = json.loads(line, object_pairs_hook=unique_object)
            except (ValueError, TypeError, RecursionError) as error:
                state['invalid_result'] = True
                raise RuntimeError('invalid process guardian control message') from error
            if not isinstance(record, dict):
                state['invalid_result'] = True
                raise RuntimeError('invalid process guardian control message')
            event = record.get('event')
            if event == 'started' and state['worker'] is None:
                worker = record.get('pid')
                if type(worker) is not int or worker <= 0:
                    state['invalid_result'] = True
                    raise RuntimeError('invalid process guardian identity')
                state['worker'] = worker
                if state.get('worker_observation') is not None:
                    state['worker_observation']['worker_pid'] = worker
            elif event == 'exited' and state['worker'] is not None:
                code = record.get('returncode')
                if type(code) is not int or ('returncode' in state and code != state['returncode']):
                    state['invalid_result'] = True
                    raise RuntimeError('invalid process guardian result')
                state['returncode'] = code
                if state.get('worker_observation') is not None:
                    state['worker_observation']['worker_returncode'] = code
                if not completion:
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(process.args, timeout)
                    return code
            elif event == 'completed' and completion:
                worker, code = record.get('worker_pid'), record.get('worker_returncode')
                if (record.get('supervisor_pid') != process.pid or worker != state['worker'] or
                        (worker is not None and type(code) is not int) or
                        (worker is None and code is not None) or
                        ('returncode' in state and code != state['returncode'])):
                    state['invalid_result'] = True
                    raise RuntimeError('invalid process guardian cleanup confirmation')
                state['completed'] = True
                # Cancellation can make completed the first observed exit
                # result. Sidecar verification uses this internal evidence
                # even when a local-build caller supplies no observation dict.
                state['returncode'] = code
                if state.get('worker_observation') is not None:
                    state['worker_observation'].update(worker_pid=worker, worker_returncode=code)
                if state['buffer']:
                    state['invalid_result'] = True
                    raise RuntimeError('unexpected data follows guardian completion')
            elif event == 'error':
                state['error'] = True
                if not completion:
                    raise RuntimeError('process guardian could not complete the command')
            elif event == 'launch-error' and state['worker'] is not None and not state.get('launch_error'):
                state['launch_error'] = True
                if not completion:
                    raise OSError('worker trampoline could not launch the selected command')
            elif event == 'startup-unconfirmed' and state['worker'] is not None and not state.get('startup_unconfirmed'):
                state['startup_unconfirmed'] = True
                if not completion:
                    raise OSError('signal-terminated worker has no confirmed command-start evidence')
            else:
                state['invalid_result'] = True
                raise RuntimeError('unexpected process guardian control message')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(process.args, timeout)
        if not pipe_readable(stream, min(0.05, remaining)):
            continue
        chunk = os.read(stream, 1024)
        if not chunk:
            if state['buffer']:
                state['invalid_result'] = True
            elif state['completed']:
                return
            raise RuntimeError('process guardian exited without a complete cleanup acknowledgement')
        if state['completed']:
            state['invalid_result'] = True
            raise RuntimeError('unexpected data follows guardian completion')
        state['buffer'] += chunk
        if len(state['buffer']) > 4096:
            state['invalid_result'] = True
            raise RuntimeError('oversized process guardian result')


def process_cleanup_path(completion_path):
    if completion_path is None:
        return None
    path = Path(completion_path)
    return path.with_name(path.name + '.process.json')


def verified_process_cleanup(path, process, state):
    """Read process-only evidence without treating it as a caller receipt."""
    if state.get('invalid_result'):
        # A sidecar agreeing with the first observation cannot erase a later
        # invalid control message. Missing acknowledgement and operational
        # failure messages remain distinct from a contradictory protocol.
        raise ContainmentCleanupError('guardian control observations are invalid or inconsistent')
    record = matrix_state_record(path)
    if (not isinstance(record, dict) or
            set(record) != {'schema', 'status', 'supervisor_pid', 'worker_pid',
                            'worker_returncode', 'completed_at_utc'} or
            type(record['schema']) is not int or record['schema'] != 1 or
            record['status'] != 'processes-stopped-and-reaped' or
            type(record['supervisor_pid']) is not int or record['supervisor_pid'] != process.pid or
            not isinstance(record['completed_at_utc'], str)):
        raise ContainmentCleanupError('invalid guardian process-only cleanup proof')
    worker, code = record['worker_pid'], record['worker_returncode']
    if ((worker is None and code is not None) or
            (worker is not None and (type(worker) is not int or worker <= 0 or type(code) is not int)) or
            worker != state['worker'] or ('returncode' in state and code != state['returncode'])):
        raise ContainmentCleanupError('guardian process proof does not match the observed worker')
    if worker is not None and ('returncode' not in state or type(state['returncode']) is not int):
        raise ContainmentCleanupError('guardian process proof has no independently observed worker result')
    completed = datetime.fromisoformat(record['completed_at_utc'].replace('Z', '+00:00'))
    if completed.tzinfo is None or completed.utcoffset() != timezone.utc.utcoffset(completed):
        raise ContainmentCleanupError('invalid guardian process cleanup timestamp')
    return record


def run_posix_runtime(command, *, cwd, env, timeout, check_cancellation, completion_path,
                      worker_observation=None):
    owner_read = owner_write = result_read = result_write = None
    configuration = None
    process = None
    launch_attempted = False
    failure = None
    descriptor_errors = []
    descriptor_cleanup_unconfirmed = False
    process_proof = process_cleanup_path(completion_path)
    # A preexisting sidecar belongs to uncertain history, not to a proved
    # prelaunch failure in this invocation. Preserve both names unchanged.
    validate_completion_destination(process_proof)

    def close_once(descriptor):
        nonlocal descriptor_cleanup_unconfirmed
        try:
            os.close(descriptor)
        except BaseException as error:
            descriptor_cleanup_unconfirmed = True
            descriptor_errors.append(error)
            raise ContainmentCleanupError('guardian control descriptor cleanup is unconfirmed') from error

    def close_configuration(source):
        nonlocal descriptor_cleanup_unconfirmed
        try:
            source.close()
        except BaseException as error:
            descriptor_cleanup_unconfirmed = True
            descriptor_errors.append(error)
            raise ContainmentCleanupError('guardian configuration file cleanup is unconfirmed') from error

    state = {'worker': None, 'buffer': b'', 'completed': False, 'invalid_result': False,
             'worker_observation': worker_observation}
    try:
        owner_read, owner_write = private_pipe()
        result_read, result_write = private_pipe()
        caller_directory = os.getcwd()
        # Preserve filesystem bytes in the caller's encoding and retain '..'
        # for the kernel to resolve after symbolic links. The isolated helper
        # can use a different locale; it must not re-encode selected inputs.
        worker_directory = os.fsencode(cwd if cwd is not None else caller_directory)
        specification = {'command': [os.fsencode(part).hex() for part in command], 'cwd': worker_directory.hex(),
                         'environment': {os.fsencode(name).hex(): os.fsencode(value).hex()
                                         for name, value in (os.environ if env is None else env).items()}}
        configuration = tempfile.TemporaryFile()
        configuration.write(json.dumps(specification, ensure_ascii=True).encode('ascii'))
        configuration.flush()
        configuration.seek(0)
        configuration_descriptor = duplicate_private_descriptor(configuration.fileno())
        try:
            # A temporary file can occupy a closed standard descriptor. Retire
            # it exactly once before launch; a failed close is not empty proof.
            source, configuration = configuration, None
            close_configuration(source)
            launch = [sys.executable, '-I', '-S', str(Path(__file__).resolve()), '--posix-guardian',
                      str(owner_read), str(result_write), str(configuration_descriptor),
                      str(process_proof) if process_proof is not None else '']
            launch_environment = linux_interpreter_environment()
            launch_descriptors = (owner_read, result_write, configuration_descriptor)
            # Popen can create a child before raising while reading/closing its
            # exec-status channel. A missing returned object cannot prove that
            # no guardian or worker ran. The durable attempt stays fenced.
            launch_attempted = True
            process = subprocess.Popen(launch, cwd=caller_directory, env=launch_environment,
                                       start_new_session=True,
                                       pass_fds=launch_descriptors)
        finally:
            close_once(configuration_descriptor)
        descriptor, owner_read = owner_read, None
        close_once(descriptor)
        descriptor, result_write = result_write, None
        close_once(descriptor)
        check_cancellation()
        return wait_for_guardian(process, result_read, state, timeout, check_cancellation)
    except BaseException as error:
        failure = error
        raise
    finally:
        # Only the guardian signals its retained child identities. The owner
        # never signals a remembered PID/PGID after guardian death or PID reuse.
        if configuration is not None:
            source, configuration = configuration, None
            try:
                close_configuration(source)
            except ContainmentCleanupError:
                pass
        for descriptor in (owner_read, owner_write, result_write):
            if descriptor is not None:
                try:
                    close_once(descriptor)
                except ContainmentCleanupError:
                    pass
        cleanup_failure = None
        cleanup_wait_expired = False
        cleanup_deadline = time.monotonic() + 35
        try:
            if process is not None:
                try:
                    wait_for_guardian(process, result_read, state, 35, lambda: None, completion=True)
                except subprocess.TimeoutExpired:
                    # A later sidecar is retained process evidence, but this
                    # caller's expired proof boundary cannot authorize retry.
                    cleanup_wait_expired = True
                    raise
                finally:
                    code = process.wait(timeout=35)
                if not state['completed'] or code or state.get('error'):
                    raise RuntimeError('process guardian cleanup did not complete successfully')
        except BaseException as error:
            cleanup_failure = error
        finally:
            if result_read is not None:
                try:
                    close_once(result_read)
                except ContainmentCleanupError:
                    pass
        if descriptor_cleanup_unconfirmed:
            error = ContainmentCleanupError('guardian control descriptor cleanup is unconfirmed')
            error.cleanup_errors = tuple(descriptor_errors)
            raise error from (cleanup_failure or failure or (descriptor_errors[0] if descriptor_errors else None))
        if launch_attempted and process is None:
            raise ContainmentCleanupError('guardian launch identity is unconfirmed') from failure
        if process is not None and process_proof is not None:
            if cleanup_wait_expired or time.monotonic() >= cleanup_deadline:
                raise ContainmentCleanupError('guardian cleanup proof was not confirmed before the deadline') from cleanup_failure
            try:
                proof = verified_process_cleanup(process_proof, process, state)
                if process.returncode is None:
                    raise ContainmentCleanupError('guardian exit was not confirmed')
                if time.monotonic() >= cleanup_deadline:
                    raise ContainmentCleanupError('guardian cleanup proof was not confirmed before the deadline')
                write_cleanup_receipt(completion_path, proof['worker_pid'], proof['worker_returncode'])
            except BaseException as proof_failure:
                if cleanup_failure is not None:
                    raise cleanup_failure from proof_failure
                raise
        if cleanup_failure is not None:
            raise cleanup_failure
        if not launch_attempted and not isinstance(failure, ContainmentCleanupError):
            # All acquired endpoints, including rollback inside private_pipe,
            # must be retired before a known prelaunch failure has empty proof.
            if worker_observation is not None:
                worker_observation.update(worker_pid=None, worker_returncode=None)
            write_cleanup_receipt(completion_path, None, None)


def run_runtime(command, *, cwd, env, timeout, check_cancellation=lambda: None,
                completion_path=None, worker_observation=None):
    """Supervise each fixture lineage and require cleanup proof for completion."""
    validate_completion_destination(completion_path)
    worker_failure = None
    try:
        with deferred_cancellation() as check_signal:
            def checkpoint():
                check_signal()
                check_cancellation()
            try:
                checkpoint()
                require_supported_host()
                checkpoint()
            except ContainmentCleanupError:
                # Preflight itself can own a probe or handle. Never publish empty
                # proof when its cleanup is uncertain, even before backend entry.
                raise
            except BaseException:
                # No backend worker started. Any preflight probe and acquired
                # native resources were proved cleaned before this rejection.
                if worker_observation is not None:
                    worker_observation.update(worker_pid=None, worker_returncode=None)
                write_cleanup_receipt(completion_path, None, None)
                raise
            try:
                backend = run_windows_runtime if os.name == 'nt' else run_posix_runtime
                result = backend(command, cwd=cwd, env=env, timeout=timeout,
                                 check_cancellation=checkpoint, completion_path=completion_path,
                                 worker_observation=worker_observation)
            except subprocess.CalledProcessError as exc:
                # This backend result already has worker/subtree cleanup proof.
                # Leave the deferred context normally so a signal recorded
                # during late cleanup or handler restoration wins over an
                # otherwise recoverable failed JVM. Other errors still leave
                # exceptionally, preserving unconfirmed cleanup and timeouts.
                worker_failure = exc
    except InterruptedError as exc:
        if worker_failure is not None:
            raise exc from worker_failure
        raise
    if worker_failure is not None:
        raise worker_failure
    return result


def resolve_compiler():
    home = os.environ.get('JAVA_HOME')
    if home:
        path = Path(home) / 'bin' / ('javac.exe' if os.name == 'nt' else 'javac')
        if not path.is_file() or not os.access(path, os.X_OK):
            raise FileNotFoundError('JAVA_HOME does not provide javac: ' + str(path))
        return str(path.absolute())
    found = shutil.which('javac')
    if found is None:
        raise FileNotFoundError('the fixture compiler javac is unavailable')
    # Preserve a PATH shim's filename; following its symlink can change dispatch.
    return str(Path(found).absolute())


def terminate_matrix(signum, frame):
    raise InterruptedError('Mixin fixture matrix received signal ' + str(signum))


def caller_loader_path(value, directory):
    """Keep caller-relative search directories when fixtures change cwd.

    The GNU loader accepts colon or semicolon separators and treats an empty
    entry in a nonempty value as the current directory. An entirely empty value
    adds no search directory. An initial ORIGIN token is already based on the
    executable, not cwd. Other tokens are retained for the loader to expand
    after a relative directory is anchored without resolving symlinks.
    """
    if value == '':
        return value
    parts = re.split('([:;])', value)
    for index in range(0, len(parts), 2):
        entry = parts[index]
        if (os.path.isabs(entry) or
                re.match(r'^\$(?:ORIGIN(?![A-Za-z0-9_])|\{ORIGIN\})', entry)):
            continue
        if ':' in directory or ';' in directory or '$' in directory:
            raise ValueError('Relative LD_LIBRARY_PATH cannot be anchored from a caller directory containing '
                             '":", ";", or "$"; use an absolute loader search path or change the caller directory.')
        parts[index] = directory + ('/' + entry if entry else '')
    return ''.join(parts)


def finish_status_streams(*, failed_pipes=()):
    """Prevent a failed CLI diagnostic flush from changing interpreter status.

    Run only after execute has returned or raised, so a status-write failure
    cannot redirect an active worker's inherited output to a sink.
    """
    for name in ('stdout', 'stderr'):
        stream = getattr(sys, name)
        if stream is None:
            continue
        try:
            if any(stream is failed for failed in failed_pipes):
                # A delivery failure can leave a pipe open but full. Do not
                # attempt even the first flush to that destination. Work and
                # cleanup have finished, so redirect only this CLI descriptor
                # before draining any already-buffered diagnostic bytes.
                descriptor = stream.fileno()
                sink = os.open(os.devnull, os.O_WRONLY)
                if sink != descriptor:
                    try:
                        os.dup2(sink, descriptor)
                    finally:
                        os.close(sink)
            stream.flush()
        except InterruptedError:
            raise
        except (OSError, ValueError):
            try:
                descriptor = stream.fileno()
                sink = os.open(os.devnull, os.O_WRONLY)
                if sink != descriptor:
                    try:
                        os.dup2(sink, descriptor)
                    finally:
                        os.close(sink)
                stream.flush()
            except InterruptedError:
                raise
            except (OSError, ValueError, AttributeError):
                # Closed or custom streams may have no usable descriptor.
                # CPython must not retry that same stream during finalization.
                setattr(sys, name, None)


def status_message(message, *, error=False, flush=False):
    """A closed informational stream cannot change a proved worker outcome."""
    stream = sys.stderr if error else sys.stdout
    if any(stream is failed for failed in _FAILED_STATUS_PIPES):
        _STATUS_DIAGNOSTICS.append({'stream': 'stderr' if error else 'stdout', 'message': message})
        return
    try:
        print(message, file=stream, flush=flush)
    except InterruptedError:
        raise
    except (OSError, ValueError):
        pass


def avoid_failed_status_pipes(error):
    """Do not retry diagnostics through a pipe whose delivery is unproved."""
    backend = sys.modules.get('windows_process_owner')
    select = getattr(backend, 'failed_output_streams', None)
    if select is None:
        return
    for stream in select(error, (sys.stdout, sys.stderr)):
        if not any(stream is failed for failed in _FAILED_STATUS_PIPES):
            _FAILED_STATUS_PIPES.append(stream)


def has_output_delivery_failure(error):
    """Find a typed delivery failure without changing the primary outcome."""
    # The POSIX standalone runner need not import the native Windows backend.
    # An instance of its exception can exist only after that module loaded;
    # synthetic Windows controls on Linux retain the same typed detection.
    backend = sys.modules.get('windows_process_owner')
    detect = getattr(backend, 'retained_output_delivery_failure', None)
    return detect is not None and detect(error) is not None


def retain_status_diagnostics(directory):
    if directory is None or not _STATUS_DIAGNOSTICS:
        return
    path = directory / ('diagnostics-' + uuid.uuid4().hex + '.json')
    try:
        # Only a fully written record receives the diagnostic upload suffix.
        # A failed staging write must not expose a valid-looking JSON prefix.
        publish_matrix_state(path, {'schema': 1, 'messages': _STATUS_DIAGNOSTICS})
    except (OSError, ValueError):
        # A secondary diagnostics failure cannot authorize another runtime or
        # replace the already failed matrix outcome. Never retry a failed pipe.
        pass


class MatrixRecoveryRequired(RuntimeError):
    """An earlier matrix attempt has no matching complete cleanup proof."""


def matrix_state_directory(root, *, create=True):
    # local_build imports this module. Import only its independent path helper,
    # never the build driver or its checkout lock: nested matrix runs must not
    # wait for a lock held by their own parent validation command.
    from local_build_inputs import is_link_or_junction
    directory = Path(root)
    for part in MATRIX_STATE_PARTS:
        directory /= part
        if is_link_or_junction(directory):
            raise MatrixRecoveryRequired('matrix state must not traverse a symlink or junction')
        if create:
            directory.mkdir(exist_ok=True)
        if is_link_or_junction(directory) or not directory.is_dir():
            raise MatrixRecoveryRequired('matrix state must use real directories')
    return directory


def matrix_state_file(path, flags):
    """Open a regular state file without following a link or blocking on a FIFO."""
    from local_build_inputs import is_link_or_junction
    if is_link_or_junction(path):
        raise MatrixRecoveryRequired('matrix state files must not be symlinks or junctions')
    descriptor = os.open(path, flags | getattr(os, 'O_NOFOLLOW', 0) |
                         getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0), 0o600)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise MatrixRecoveryRequired('matrix state files must be independent regular files')
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def matrix_state_record(path):
    with os.fdopen(matrix_state_file(path, os.O_RDONLY), 'rb') as source:
        payload = source.read(4097)
    if len(payload) > 4096:
        raise ValueError('oversized matrix state record')
    return json.loads(payload.decode('utf-8'), object_pairs_hook=unique_object)


def validate_matrix_attempt_record(record):
    """Require exact types before equality can authorize a phase transition."""
    if (not isinstance(record, dict) or
            type(record.get('schema')) is not int or record['schema'] not in (1, 2) or
            set(record) != ({'schema', 'status', 'attempt_id', 'runtime_major', 'receipt'} |
                            ({'observation_phase'} if record['schema'] == 2 else set())) or
            (record['schema'] == 2 and record['observation_phase'] not in ('unentered', 'required')) or
            record['status'] != 'running' or
            not isinstance(record['attempt_id'], str) or
            not re.fullmatch('[0-9a-f]{32}', record['attempt_id']) or
            type(record['runtime_major']) is not int or record['runtime_major'] <= 0 or
            record['receipt'] != 'cleanup-' + record['attempt_id'] + '.json'):
        raise ValueError('invalid matrix attempt identity')
    return record


def publish_matrix_state(path, value, *, retain_on_error=False, previous=None):
    """Publish a complete record, replacing only an exact locked phase record."""
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    completed = False
    try:
        descriptor = matrix_state_file(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(descriptor, 'w', encoding='ascii', newline='\n') as output:
            json.dump(value, output, sort_keys=True)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        if previous is None:
            publish_without_replacement(temporary, path)
        else:
            validate_matrix_attempt_record(previous)
            validate_matrix_attempt_record(value)
            if validate_matrix_attempt_record(matrix_state_record(path)) != previous:
                raise MatrixRecoveryRequired('matrix phase changed before observation admission')
            os.replace(temporary, path)
        completed = True
    finally:
        if completed or not retain_on_error:
            temporary.unlink(missing_ok=True)


def observe_matrix_result(directory, expected, worker_result, worker_observation=None):
    """Persist the caller's evidence before a receipt can be accepted/rejected.

    The active attempt requires this record before entering any runtime that
    can observe worker evidence. Later reconciliation must apply that evidence
    rather than forgetting a rejected mismatch on retry.
    Publish only a fully flushed observation. Any observation staging record
    means evidence may already have been seen, including when its bytes are
    partial. A caught publication failure retains an explicit fence and the
    attempted bytes. If storage cannot create either record, the already
    committed observation phase still refuses receipt-only recovery after
    process loss. The in-memory record supplies additional live diagnostics.
    """
    path = directory / 'observed.json'
    observation = {'schema': 2, 'attempt': expected,
                   'worker_result': list(worker_result) if worker_result is not None else None,
                   'worker_observation': {} if worker_observation is None else worker_observation}
    try:
        publish_matrix_state(path, observation, retain_on_error=True)
    except BaseException as exc:
        _FAILED_MATRIX_OBSERVATIONS[str(directory.absolute())] = observation
        try:
            # Presence is sufficient to refuse, including partial or unsynced
            # bytes after another I/O failure. Never replace an earlier fence.
            descriptor = matrix_state_file(directory / 'observation-failed.json',
                                           os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            with os.fdopen(descriptor, 'w', encoding='ascii', newline='\n') as output:
                json.dump({'schema': 1, 'status': 'observation-publication-failed',
                           'observation': observation}, output, sort_keys=True)
                output.write('\n')
                output.flush()
                os.fsync(output.fileno())
        except BaseException as secondary:
            exc.observation_fence_error = secondary
        raise


def require_matrix_staging_access(directory):
    """Inspect staging before admission and after committing caller evidence."""
    try:
        for path in directory.iterdir():
            if not re.fullmatch(r'observed\.json\.[0-9a-f]{32}\.tmp', path.name):
                continue
            raise MatrixRecoveryRequired(
                'Matrix worker observation publication failed or was interrupted after staging; '
                'preserve the active attempt and staging record for independent recovery.')
    except OSError as exc:
        raise MatrixRecoveryRequired('Matrix observation staging cannot be enumerated; preserve the active attempt.') from exc


def reconcile_matrix_attempt(directory, expected=None, worker_result=None, worker_observation=None):
    """Clear only the unique receipt bound to a persisted attempt, under lock.

    The marker survives caller/process crashes. Its file is fsynced before any
    process-creating preflight; this is not a power-loss durability guarantee.
    Missing processes, old timestamps and unrelated receipts are never proof.
    """
    matrix_state_directory(directory.parents[1], create=False)
    if (str(directory.absolute()) in _FAILED_MATRIX_OBSERVATIONS or
            os.path.lexists(directory / 'observation-failed.json')):
        raise MatrixRecoveryRequired(
            'Matrix worker observation publication failed; preserve the active attempt, '
            'observation-failed.json and staging records for independent recovery.')
    active = directory / 'active.json'
    # Persist the current evidence before directory enumeration can fail. Its
    # exact name remains writable even when listing permission was revoked.
    try:
        if expected is not None:
            observe_matrix_result(directory, expected, worker_result, worker_observation)
    except (OSError, UnicodeError, ValueError, TypeError, RuntimeError) as exc:
        raise MatrixRecoveryRequired(
            'Matrix cleanup is unconfirmed; worker observation publication failed; preserve the active attempt.') from exc
    # A caught failure can also prevent creation of the explicit refusal marker.
    # Even incomplete staged bytes mean caller evidence may have been observed
    # before the writer failed. Do not treat a missing publication as proof that
    # nothing was observed, and do not read/follow the uncertain staging entry.
    require_matrix_staging_access(directory)
    if not os.path.lexists(active) and expected is None:
        return
    try:
        observed = directory / 'observed.json'
        observation_present = os.path.lexists(observed)
        if observation_present:
            observation = matrix_state_record(observed)
            if (not isinstance(observation, dict) or
                    type(observation.get('schema')) is not int or observation['schema'] not in (1, 2) or
                    set(observation) != ({'schema', 'attempt', 'worker_result'} |
                                         ({'worker_observation'} if observation['schema'] == 2 else set())) or
                    not isinstance(observation['attempt'], dict) or
                    (observation['schema'] == 2 and not isinstance(observation['worker_observation'], dict)) or
                    (observation['worker_result'] is not None and
                     (not isinstance(observation['worker_result'], list) or
                      len(observation['worker_result']) != 1))):
                raise ValueError('invalid matrix result observation')
            expected = observation['attempt']
            validate_matrix_attempt_record(expected)
            worker_result = observation['worker_result']
            # Legacy result constraints remain readable, but only schema two
            # can prove an independently observed worker PID and exit status.
            worker_observation = observation.get('worker_observation', {})
        if worker_observation is not None:
            if (not isinstance(worker_observation, dict) or
                    not set(worker_observation).issubset({'worker_pid', 'worker_returncode'}) or
                    ('worker_pid' in worker_observation and
                     worker_observation['worker_pid'] is not None and
                     (type(worker_observation['worker_pid']) is not int or worker_observation['worker_pid'] <= 0)) or
                    ('worker_returncode' in worker_observation and
                     worker_observation['worker_returncode'] is not None and
                     type(worker_observation['worker_returncode']) is not int) or
                    ('worker_returncode' in worker_observation and worker_observation['worker_returncode'] is None and
                     ('worker_pid' not in worker_observation or worker_observation['worker_pid'] is not None)) or
                    ('worker_pid' in worker_observation and worker_observation['worker_pid'] is None and
                     worker_observation.get('worker_returncode') is not None)):
                raise ValueError('invalid observed matrix worker identity or result')
        record = validate_matrix_attempt_record(matrix_state_record(active))
        if expected is not None and record != validate_matrix_attempt_record(expected):
            raise ValueError('invalid matrix attempt identity')
        receipt = matrix_state_record(directory / record['receipt'])
        if (not isinstance(receipt, dict) or
                set(receipt) != {'schema', 'status', 'supervisor_pid', 'worker_pid',
                                 'worker_returncode', 'completed_at_utc'} or
                type(receipt['schema']) is not int or receipt['schema'] != 1 or
                receipt['status'] != 'stopped-and-reaped' or
                type(receipt['supervisor_pid']) is not int or receipt['supervisor_pid'] <= 0 or
                not isinstance(receipt['completed_at_utc'], str)):
            raise ValueError('invalid matrix cleanup receipt')
        worker, code = receipt['worker_pid'], receipt['worker_returncode']
        if ((worker is None and code is not None) or
                (worker is not None and (type(worker) is not int or worker <= 0 or type(code) is not int))):
            raise ValueError('invalid matrix worker cleanup proof')
        if not observation_present and not (record['schema'] == 2 and
                                             record['observation_phase'] == 'unentered' and
                                             worker is None and code is None):
            # Only the durable pre-runtime phase and an exact no-worker proof
            # establish that no caller comparison could have been lost. Legacy
            # attempts and every entered runtime need their complete observation.
            raise MatrixRecoveryRequired(
                'Matrix worker observation publication failed or caller evidence may have been lost; '
                'preserve the active attempt and exact cleanup receipt for independent recovery.')
        if worker_result is not None and (type(worker_result[0]) is not int or worker is None or
                                          code != worker_result[0]):
            raise ValueError('matrix cleanup receipt does not match the worker result')
        if worker is not None and (worker_observation is None or
                                   set(worker_observation) != {'worker_pid', 'worker_returncode'}):
            raise ValueError('matrix cleanup receipt needs the complete observed worker identity and result')
        if worker_observation is not None and any(receipt[key] != value
                                                   for key, value in worker_observation.items()):
            raise ValueError('matrix cleanup receipt does not match the observed worker identity or result')
        completed = datetime.fromisoformat(receipt['completed_at_utc'].replace('Z', '+00:00'))
        if completed.tzinfo is None or completed.utcoffset() != timezone.utc.utcoffset(completed):
            raise ValueError('invalid matrix cleanup timestamp')
        # Retain the completed receipt for diagnosis. A crash before unlink is
        # recoverable from this same receipt; a crash after unlink cannot leave
        # an unproved worker because proof was validated before this point.
        active.unlink()
    except (InterruptedError, MatrixRecoveryRequired):
        raise
    except (OSError, UnicodeError, ValueError, TypeError, RuntimeError) as exc:
        raise MatrixRecoveryRequired(
            'Matrix cleanup is unconfirmed; preserve .local-validation/mixin-matrix/ and '
            'obtain independent process cleanup before operator recovery. Do not remove '
            'active.json based on a missing PID, age, or a receipt from another attempt.') from exc


@contextmanager
def matrix_session(root):
    """Serialize independent matrix commands without taking the build lock."""
    directory = matrix_state_directory(root)
    descriptor = matrix_state_file(directory / 'matrix.lock', os.O_RDWR | os.O_CREAT)
    with os.fdopen(descriptor, 'r+b', buffering=0) as lock:
        if not os.fstat(lock.fileno()).st_size:
            lock.write(b'0')
        lock.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except InterruptedError:
            raise
        except OSError as exc:
            raise RuntimeError('Another Mixin fixture matrix command holds the matrix lock') from exc
        try:
            reconcile_matrix_attempt(directory)
            # Exercise the actual publication protocol before the first intent
            # or process-creating preflight. A writable directory alone does
            # not establish filesystem support for atomic no-replace commit.
            probe = directory / ('receipt-probe-' + uuid.uuid4().hex + '.json')
            try:
                write_cleanup_receipt(probe, None, None)
                matrix_state_record(probe)
            finally:
                probe.unlink(missing_ok=True)
            yield directory
        finally:
            lock.seek(0)
            if os.name == 'nt':
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def begin_matrix_attempt(directory, version):
    matrix_state_directory(directory.parents[1], create=False)
    require_matrix_staging_access(directory)
    if os.path.lexists(directory / 'active.json'):
        raise MatrixRecoveryRequired('a matrix attempt is already active')
    observed = directory / 'observed.json'
    if os.path.lexists(observed):
        # The active marker is removed only after reconciliation succeeds.
        # Retire the prior observation only while no attempt is outstanding.
        descriptor = matrix_state_file(observed, os.O_RDONLY)
        os.close(descriptor)
        observed.unlink()
    attempt = uuid.uuid4().hex
    record = {'schema': 2, 'status': 'running', 'attempt_id': attempt,
              'observation_phase': 'unentered',
              'runtime_major': version, 'receipt': 'cleanup-' + attempt + '.json'}
    validate_matrix_attempt_record(record)
    if os.path.lexists(directory / record['receipt']):
        raise MatrixRecoveryRequired('matrix cleanup receipt identity is already in use')
    # No preflight or worker is entered until this complete exclusive intent
    # is published. A partial temporary file is never an admitted attempt.
    # Caller loss after publication still requires the exact cleanup proof.
    publish_matrix_state(directory / 'active.json', record)
    return record


def run_matrix_runtime(directory, version, command, *, cwd, env, timeout):
    worker_failure = None
    try:
        with deferred_cancellation() as check_signal:
            record = begin_matrix_attempt(directory, version)
            worker_result, worker_observation = None, {}
            try:
                # Commit the refusal state before any backend can acquire or
                # expose a worker identity/result. A later filesystem outage
                # cannot turn missing observation files into permission to
                # discard this phase and trust a contradictory receipt.
                entered = dict(record, observation_phase='required')
                try:
                    publish_matrix_state(directory / 'active.json', entered, previous=record)
                except BaseException:
                    # The matrix lock is still held and no backend was entered.
                    # A failed publication may have committed either complete
                    # phase. Verify that exact state before recording this
                    # live no-worker knowledge; ambiguous bytes stay fenced.
                    committed = validate_matrix_attempt_record(matrix_state_record(directory / 'active.json'))
                    if committed not in (record, entered):
                        raise MatrixRecoveryRequired('matrix observation admission has an unknown phase')
                    record = committed
                    worker_observation.update(worker_pid=None, worker_returncode=None)
                    write_cleanup_receipt(directory / record['receipt'], None, None)
                    raise
                record = entered
                result = run_runtime(command, cwd=cwd, env=env, timeout=timeout,
                                     check_cancellation=check_signal,
                                     completion_path=directory / record['receipt'],
                                     worker_observation=worker_observation)
                worker_result = (result,)
            except subprocess.CalledProcessError as exc:
                worker_result = (exc.returncode,)
                # This failure is recoverable only after reconciliation and
                # the outer deferred signal checkpoint complete normally.
                worker_failure = exc
            except InterruptedError as exc:
                if isinstance(exc.__cause__, subprocess.CalledProcessError):
                    worker_result = (exc.__cause__.returncode,)
                raise
            finally:
                # Backend observations survive fatal cleanup/output errors.
                # Reconciliation failures remain primary and keep the fence.
                reconcile_matrix_attempt(directory, expected=record, worker_result=worker_result,
                                         worker_observation=worker_observation)
    except BaseException as exc:
        if worker_failure is not None:
            # A saved numeric worker failure is no longer the active exception
            # while reconciliation runs. Preserve its delivery evidence when
            # observation publication or signal restoration fails, so the CLI
            # can avoid a known full pipe before reporting the primary error.
            raise exc from worker_failure
        raise
    if worker_failure is not None:
        raise worker_failure
    return result


def main():
    global _FAILED_STATUS_PIPES, _STATUS_DIAGNOSTICS
    previous_term = signal.signal(signal.SIGTERM, terminate_matrix)
    previous_pipes, previous_diagnostics = _FAILED_STATUS_PIPES, _STATUS_DIAGNOSTICS
    _FAILED_STATUS_PIPES, _STATUS_DIAGNOSTICS = [], []
    directory = None
    try:
        with matrix_session(ROOT) as directory:
            return run_matrix(directory)
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.TimeoutExpired) as exc:
        if has_output_delivery_failure(exc):
            avoid_failed_status_pipes(exc)
        status_message('Mixin fixture matrix failed: ' + str(exc), error=True)
        return 1
    except BaseException as exc:
        # Catchable interruption must keep its original outcome, but final
        # flushing must not retry an independently known failed output pipe.
        if has_output_delivery_failure(exc):
            avoid_failed_status_pipes(exc)
        raise
    finally:
        try:
            retain_status_diagnostics(directory)
            finish_status_streams(failed_pipes=_FAILED_STATUS_PIPES)
        finally:
            _FAILED_STATUS_PIPES, _STATUS_DIAGNOSTICS = previous_pipes, previous_diagnostics
            signal.signal(signal.SIGTERM, previous_term)


def run_matrix(directory):
    metadata = json.loads((ROOT / 'src/main/resources/fabric.mod.json').read_text(encoding='utf-8-sig'),
                          object_pairs_hook=unique_object)
    versions = required_runtimes(metadata)
    # Resolve every prerequisite before running; a missing runtime is not a skip.
    homes = {version: runtime_home(version, os.environ) for version in versions}
    compiler = resolve_compiler()
    failures = []
    for version in versions:
        env = {name: value for name, value in os.environ.items()
               if name.upper() not in ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN')}
        # Child fixtures run from ROOT. Preserve the caller's meaning for
        # relative compiler, explicit-artifact and default-cache paths.
        for name in ('JAVA_HOME', 'MIXIN_RUNTIME_ARTIFACT_DIR', 'GRADLE_USER_HOME',
                     'XDG_CACHE_HOME', 'LOCALAPPDATA'):
            if env.get(name):
                env[name] = str(Path(env[name]).resolve())
        if env.get('PATH'):
            env['PATH'] = os.pathsep.join(
                entry if Path(entry).is_absolute() else str(Path(entry or '.').absolute())
                for entry in env['PATH'].split(os.pathsep))
        if sys.platform.startswith('linux') and 'LD_LIBRARY_PATH' in env:
            env['LD_LIBRARY_PATH'] = caller_loader_path(env['LD_LIBRARY_PATH'], os.getcwd())
        env.update(MIXIN_RUNTIME_JAVA_HOME=homes[version], MIXIN_RUNTIME_EXPECTED_MAJOR=str(version),
                   MIXIN_FIXTURE_JAVAC=compiler)
        status_message(f'Running pinned Knot/Mixin fixtures on Java {version}', flush=True)
        try:
            result = run_matrix_runtime(directory, version,
                                        [sys.executable, str(ROOT / 'tests/fabric_mixin_emission.py'), '-v'],
                                        cwd=ROOT, env=env, timeout=600)
        except subprocess.CalledProcessError as exc:
            # A proved worker exit can retain an output-delivery failure
            # as its cause. It is still this JVM's failed fixture result;
            # launch, timeout, cancellation and cleanup errors remain fatal.
            failures.append(version)
            if has_output_delivery_failure(exc):
                avoid_failed_status_pipes(exc)
            status_message(f'Mixin fixtures on Java {version} exited with status {exc.returncode}', error=True)
            if exc.__cause__ is not None:
                status_message('Additional runtime failure: ' + type(exc.__cause__).__name__, error=True)
            continue
        if result:
            failures.append(version)
    if failures:
        raise RuntimeError('Mixin fixture runtimes failed: ' + ', '.join(map(str, failures)))
    return 0


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == '--linux-containment-probe':
        sys.exit(linux_containment_probe(*(int(value) for value in sys.argv[2:])))
    if len(sys.argv) == 6 and sys.argv[1] == '--posix-guardian':
        sys.exit(posix_guardian(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5] or None))
    sys.exit(main())
