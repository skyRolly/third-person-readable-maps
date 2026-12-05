#!/usr/bin/env python3
"""Run real-Mixin fixtures on the runtime families required by this branch.

Linux guardians own the complete descendant lineage as child subreapers. A
private lifetime pipe requests cleanup if an owner dies, and each nested launch
gets its own cleanup boundary. Uncatchable guardian death fails without proof.
"""
import json
from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import select
import signal
import shutil
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
RUNTIMES = {
    8: (8, 11, 25),
    16: (16, 17, 25),  # This branch spans both 1.17 and 1.18+.
    17: (17, 25),
    21: (21, 25),
    25: (25,),
}
GROUP_OWNER_ENV = '_MIXIN_RUNTIME_GROUP_OWNER'
# Exec preserves the worker identity. Session isolation controls terminal
# signals; Linux subreaper ownership also follows later detached descendants.
POSIX_CHILD = ('import json, os, signal, sys\n'
               'os.environ[sys.argv[1]] = str(os.getpid())\n'
               'for signum in (signal.SIGTERM, signal.SIGINT): signal.signal(signum, signal.SIG_DFL)\n'
               'command = json.loads(sys.argv[2])\n'
               'os.execvpe(command[0], command, os.environ)\n')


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


class WindowsJob:
    """Own a non-inheritable job whose last handle closes the whole process tree."""
    def __init__(self):
        import ctypes
        from ctypes import wintypes

        class BasicLimits(ctypes.Structure):
            _fields_ = [('PerProcessUserTimeLimit', ctypes.c_longlong),
                        ('PerJobUserTimeLimit', ctypes.c_longlong),
                        ('LimitFlags', wintypes.DWORD),
                        ('MinimumWorkingSetSize', ctypes.c_size_t),
                        ('MaximumWorkingSetSize', ctypes.c_size_t),
                        ('ActiveProcessLimit', wintypes.DWORD),
                        ('Affinity', ctypes.c_size_t), ('PriorityClass', wintypes.DWORD),
                        ('SchedulingClass', wintypes.DWORD)]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in
                        ('ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount',
                         'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [('BasicLimitInformation', BasicLimits), ('IoInfo', IoCounters),
                        ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t),
                        ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]

        class BasicAccounting(ctypes.Structure):
            _fields_ = [('TotalUserTime', ctypes.c_longlong), ('TotalKernelTime', ctypes.c_longlong),
                        ('ThisPeriodTotalUserTime', ctypes.c_longlong), ('ThisPeriodTotalKernelTime', ctypes.c_longlong),
                        ('TotalPageFaultCount', wintypes.DWORD), ('TotalProcesses', wintypes.DWORD),
                        ('ActiveProcesses', wintypes.DWORD), ('TotalTerminatedProcesses', wintypes.DWORD)]

        self.ctypes = ctypes
        self.accounting_type = BasicAccounting
        self.assigned = []
        self.cleanup_confirmed = False
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        signatures = {
            'CreateJobObjectW': ((wintypes.LPVOID, wintypes.LPCWSTR), wintypes.HANDLE),
            'SetInformationJobObject': ((wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD), wintypes.BOOL),
            'AssignProcessToJobObject': ((wintypes.HANDLE, wintypes.HANDLE), wintypes.BOOL),
            'TerminateJobObject': ((wintypes.HANDLE, wintypes.UINT), wintypes.BOOL),
            'QueryInformationJobObject': ((wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
                                          wintypes.DWORD, wintypes.LPVOID), wintypes.BOOL),
            'CloseHandle': ((wintypes.HANDLE,), wintypes.BOOL),
        }
        for name, (arguments, result) in signatures.items():
            function = getattr(self.kernel, name)
            function.argtypes, function.restype = arguments, result
        self.handle = self.kernel.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        try:
            if not self.kernel.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
                raise ctypes.WinError(ctypes.get_last_error())
        except BaseException:
            self.close()
            raise

    def assign(self, process):
        # Popen retains the original native process handle on Windows. Using
        # it also avoids reopening a PID that could have already been reused.
        if not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
            raise self.ctypes.WinError(self.ctypes.get_last_error())
        self.assigned.append(process)

    def close(self):
        if self.handle:
            try:
                if not self.kernel.TerminateJobObject(self.handle, 1):
                    raise self.ctypes.WinError(self.ctypes.get_last_error())
                for process in self.assigned:
                    if callable(getattr(process, 'wait', None)):
                        process.wait(timeout=30)
                    # Windows accounting may retain a terminated process while
                    # our native handle is open. Reap before closing that handle.
                    close = getattr(process._handle, 'Close', None)
                    if callable(close):
                        close()
                deadline = time.monotonic() + 30
                while True:
                    accounting = self.accounting_type()
                    if not self.kernel.QueryInformationJobObject(self.handle, 1, self.ctypes.byref(accounting),
                                                                  self.ctypes.sizeof(accounting), None):
                        raise self.ctypes.WinError(self.ctypes.get_last_error())
                    if accounting.ActiveProcesses == 0:
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError('Windows fixture job still has active processes after termination')
                    time.sleep(0.02)
            finally:
                # Keep kill-on-close as the failure fallback as well.
                if not self.kernel.CloseHandle(self.handle):
                    raise self.ctypes.WinError(self.ctypes.get_last_error())
                self.handle = None
            self.cleanup_confirmed = True


# Isolated Python blocks before importing or running the fixture. The parent
# assigns this wrapper to its kill-on-close Job Object before releasing it,
# so even an immediately spawned JVM cannot escape the job-assignment window.
WINDOWS_CHILD = ('import sys\n'
                 'if sys.stdin.buffer.read(1) != b"1": raise SystemExit(1)\n'
                 'import json, subprocess\n'
                 'raise SystemExit(subprocess.call(json.loads(sys.argv[1]), stdin=subprocess.DEVNULL))\n')


def run_windows_runtime(command, *, cwd, env, timeout, check_cancellation=lambda: None, completion_path=None):
    job, process = None, None
    reaped = False
    try:
        job = WindowsJob()
        process = subprocess.Popen([sys.executable, '-I', '-S', '-c', WINDOWS_CHILD, json.dumps(command)],
                                   cwd=cwd, env=env, stdin=subprocess.PIPE,
                                   creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        check_cancellation()
        job.assign(process)
        check_cancellation()
        process.stdin.write(b'1')
        process.stdin.close()
        deadline = time.monotonic() + timeout
        while True:
            check_cancellation()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                result = process.wait(timeout=min(0.1, remaining))
                reaped = True
                return result
            except subprocess.TimeoutExpired:
                pass
    except BaseException:
        try:
            # This does not depend on taskkill, PATH, or a still-running parent.
            if job is not None:
                job.close()
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=30)
                reaped = True
        raise
    finally:
        try:
            if job is not None:
                job.close()
        finally:
            if process is None:
                write_cleanup_receipt(completion_path, None, None)
            if process is not None and process.stdin is not None:
                try:
                    process.stdin.close()
                except BrokenPipeError:
                    pass  # Cleanup may have already terminated the gated child.
        if process is not None and not reaped:
            process.wait(timeout=30)
        # A failed accounting query can still close and terminate the job, but
        # it does not prove the process tree has stopped. Recovery must retain
        # the unresolved attempt instead of trusting a completion receipt.
        if process is not None and job.cleanup_confirmed is True:
            write_cleanup_receipt(completion_path, process.pid if process is not None else None,
                                  process.returncode if process is not None else None)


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


def probe_linux_containment():
    """Enable subreaping in a disposable child and prove it is visible and reaped."""
    # Resolve ctypes and preflight the query in the parent before fork. The
    # actual enable operation belongs exclusively to the disposable child.
    subreaper_configuration()
    ready_read, ready_write = os.pipe()
    owner_read, owner_write = os.pipe()
    pid = None
    try:
        pid = os.fork()
        if pid == 0:
            try:
                os.close(ready_read)
                os.close(owner_write)
                try:
                    subreaper_configuration(True)
                    import ctypes
                    libc = ctypes.CDLL(None, use_errno=True)
                    if libc.prctl(4, 0, 0, 0, 0):  # PR_SET_DUMPABLE
                        raise OSError(ctypes.get_errno(), 'non-dumpable probe setup failed')
                except BaseException:
                    os.write(ready_write, b'0')
                else:
                    os.write(ready_write, b'1')
                os.read(owner_read, 1)
            except BaseException:
                os._exit(1)
            os._exit(0)
        os.close(ready_write)
        ready_write = None
        os.close(owner_read)
        owner_read = None
        ready = select.poll()
        ready.register(ready_read, select.POLLIN | select.POLLHUP)
        if not ready.poll(5000) or os.read(ready_read, 1) != b'1':
            raise RuntimeError('Linux child-subreaper activation failed during preflight')
        if pid not in owned_child_pids():
            raise RuntimeError('procfs does not expose the live containment probe')
    finally:
        os.close(owner_write)
        owner_write = None
        if pid not in (None, 0):
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass  # An inherited SIGCHLD ignore may already have reaped it.
        for descriptor in (ready_read, ready_write, owner_read, owner_write):
            if descriptor is not None:
                os.close(descriptor)


def require_supported_host():
    """Reject unavailable containment before a local build can move outputs."""
    if os.name == 'nt':
        return
    if (not sys.platform.startswith('linux') or
            not all(hasattr(os, name) for name in ('waitid', 'WNOWAIT', 'WEXITED', 'WNOHANG', 'P_PID', 'fork')) or
            not hasattr(select, 'poll')):
        raise RuntimeError('local process supervision is unavailable on ' + sys.platform +
                           ': Linux child subreapers and non-reaping waitid are required; '
                           'the validated local-build hosts are Linux and Windows')
    if os.readlink('/proc/self') != str(os.getpid()):
        raise RuntimeError('procfs must describe the current PID namespace')
    probe_linux_containment()


def stop_owned_children(timeout=30, worker_pid=None):
    """Kill and reap the full guardian lineage, including every live thread.

    No unrelated procfs record is needed. waitpid reports a process exited only
    after all its threads have stopped. ECHILD is the completion proof; a leader
    zombie, an empty intermediate snapshot, or an unreadable owned inventory is
    not a substitute for it.
    """
    deadline = time.monotonic() + timeout
    reaped = {}
    while True:
        targets = set(owned_child_pids())
        if worker_pid is not None and worker_pid not in reaped:
            targets.add(worker_pid)
        for pid in targets:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass  # The unreaped child identity remains reserved until waitpid.
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return reaped
            if pid == 0:
                break
            reaped.setdefault(pid, os.waitstatus_to_exitcode(status))
        if time.monotonic() >= deadline:
            raise RuntimeError('owned descendant processes did not stop before cleanup deadline')
        time.sleep(0.02)


def validate_completion_destination(path):
    if path is None:
        return
    target = Path(path)
    if not target.is_absolute() or not target.parent.is_dir() or os.path.lexists(target):
        raise ValueError('supervisor completion path must be a new absolute path in an existing directory')


def write_cleanup_receipt(path, worker, returncode):
    if path is None:
        return
    if worker is not None and type(returncode) is not int:
        raise RuntimeError('cannot publish cleanup before the worker has been reaped')
    destination = Path(path)
    if not destination.is_absolute():
        raise ValueError('supervisor completion path must be absolute')
    temporary = destination.with_name(destination.name + '.' + uuid.uuid4().hex + '.tmp')
    record = {'schema': 1, 'status': 'stopped-and-reaped', 'supervisor_pid': os.getpid(),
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
        if os.name == 'nt':
            # Windows rename refuses an existing destination and also works on
            # filesystems such as exFAT that do not support hard links.
            os.rename(temporary, destination)
        else:
            os.link(temporary, destination)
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


def posix_guardian(owner, output, command, completion_path):
    """Own and reap descendants even after caller death or session detachment."""
    process = None
    failed = False
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, signal.SIG_IGN)
    try:
        subreaper_configuration(True)
        owned_child_pids()
        launch = [sys.executable, '-I', '-S', '-c', POSIX_CHILD,
                  GROUP_OWNER_ENV, json.dumps(command)]
        process = subprocess.Popen(launch, start_new_session=True, close_fds=True)
        guardian_message(output, {'event': 'started', 'pid': process.pid})
        reported = False
        while not owner_pipe_closed(owner):
            if not reported:
                result = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if result is not None and result.si_code in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
                    code = result.si_status if result.si_code == os.CLD_EXITED else -result.si_status
                    guardian_message(output, {'event': 'exited', 'returncode': code})
                    reported = True
    except BaseException as exc:
        failed = not isinstance(exc, BrokenPipeError)
        try:
            if failed:
                guardian_message(output, {'event': 'error', 'kind': type(exc).__name__})
        except OSError:
            pass
    finally:
        try:
            reaped = stop_owned_children(worker_pid=process.pid if process is not None else None)
            code = reaped.get(process.pid) if process is not None else None
            if process is not None:
                if type(code) is not int:
                    raise RuntimeError('guardian did not reap its fixture worker')
                process.returncode = code
            write_cleanup_receipt(completion_path, process.pid if process is not None else None, code)
            try:
                guardian_message(output, {'event': 'completed', 'supervisor_pid': os.getpid(),
                                         'worker_pid': process.pid if process is not None else None,
                                         'worker_returncode': code})
            except BrokenPipeError:
                pass  # Owner death still leaves an authoritative cleanup receipt.
        finally:
            os.close(owner)
            os.close(output)
    return 1 if failed else 0


def wait_for_guardian(process, stream, state, timeout, check_cancellation, *, completion=False):
    deadline = time.monotonic() + timeout
    while True:
        check_cancellation()
        while b'\n' in state['buffer']:
            line, state['buffer'] = state['buffer'].split(b'\n', 1)
            record = json.loads(line)
            event = record.get('event')
            if event == 'started' and state['worker'] is None:
                worker = record.get('pid')
                if type(worker) is not int or worker <= 0:
                    raise RuntimeError('invalid process guardian identity')
                state['worker'] = worker
            elif event == 'exited' and state['worker'] is not None:
                code = record.get('returncode')
                if type(code) is not int:
                    raise RuntimeError('invalid process guardian result')
                state['returncode'] = code
                if not completion:
                    return code
            elif event == 'completed' and completion:
                worker, code = record.get('worker_pid'), record.get('worker_returncode')
                if (record.get('supervisor_pid') != process.pid or worker != state['worker'] or
                        (worker is not None and type(code) is not int) or
                        (worker is None and code is not None) or
                        ('returncode' in state and code != state['returncode'])):
                    raise RuntimeError('invalid process guardian cleanup confirmation')
                state['completed'] = True
                return
            elif event == 'error':
                state['error'] = True
                if not completion:
                    raise RuntimeError('process guardian could not complete the command')
            else:
                raise RuntimeError('unexpected process guardian control message')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(process.args, timeout)
        if not pipe_readable(stream, min(0.05, remaining)):
            continue
        chunk = os.read(stream, 1024)
        if not chunk:
            raise RuntimeError('process guardian exited without a complete cleanup acknowledgement')
        state['buffer'] += chunk
        if len(state['buffer']) > 4096:
            raise RuntimeError('oversized process guardian result')


def run_posix_runtime(command, *, cwd, env, timeout, check_cancellation, completion_path):
    owner_read = owner_write = result_read = result_write = None
    process = None
    state = {'worker': None, 'buffer': b'', 'completed': False}
    try:
        owner_read, owner_write = os.pipe()
        result_read, result_write = os.pipe()
        launch = [sys.executable, '-I', '-S', str(Path(__file__).resolve()), '--posix-guardian',
                  str(owner_read), str(result_write), json.dumps([os.fspath(part) for part in command]),
                  str(completion_path) if completion_path is not None else '']
        process = subprocess.Popen(launch, cwd=cwd, env=env, start_new_session=True,
                                   pass_fds=(owner_read, result_write))
        os.close(owner_read); owner_read = None
        os.close(result_write); result_write = None
        check_cancellation()
        return wait_for_guardian(process, result_read, state, timeout, check_cancellation)
    finally:
        # Only the guardian signals its retained child identities. The owner
        # never signals a remembered PID/PGID after guardian death or PID reuse.
        for descriptor in (owner_read, owner_write, result_write):
            if descriptor is not None:
                os.close(descriptor)
        try:
            if process is None:
                write_cleanup_receipt(completion_path, None, None)
            else:
                try:
                    wait_for_guardian(process, result_read, state, 35, lambda: None, completion=True)
                finally:
                    code = process.wait(timeout=35)
                if not state['completed'] or code or state.get('error'):
                    raise RuntimeError('process guardian cleanup did not complete successfully')
        finally:
            if result_read is not None:
                os.close(result_read)


def run_runtime(command, *, cwd, env, timeout, check_cancellation=lambda: None, completion_path=None):
    """Stop and reap each fixture lineage before returning, even when nested."""
    validate_completion_destination(completion_path)
    with deferred_cancellation() as check_signal:
        def checkpoint():
            check_signal()
            check_cancellation()
        try:
            checkpoint()
            require_supported_host()
            checkpoint()
        except BaseException:
            # The caller may have journalled this step, but no backend was
            # entered and no process could have started. Preserve retryability.
            write_cleanup_receipt(completion_path, None, None)
            raise
        if os.name == 'nt':
            return run_windows_runtime(command, cwd=cwd, env=env, timeout=timeout,
                                       check_cancellation=checkpoint, completion_path=completion_path)
        return run_posix_runtime(command, cwd=cwd, env=env, timeout=timeout,
                                 check_cancellation=checkpoint, completion_path=completion_path)


def resolve_compiler():
    home = os.environ.get('JAVA_HOME')
    if home:
        path = Path(home) / 'bin' / ('javac.exe' if os.name == 'nt' else 'javac')
        if not path.is_file() or not os.access(path, os.X_OK):
            raise FileNotFoundError('JAVA_HOME does not provide javac: ' + str(path))
        return str(path.resolve())
    found = shutil.which('javac')
    if found is None:
        raise FileNotFoundError('the fixture compiler javac is unavailable')
    # Preserve a PATH shim's filename; following its symlink can change dispatch.
    return str(Path(found).absolute())


def terminate_matrix(signum, frame):
    raise InterruptedError('Mixin fixture matrix received signal ' + str(signum))


def main():
    previous_term = signal.signal(signal.SIGTERM, terminate_matrix)
    try:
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
            env.update(MIXIN_RUNTIME_JAVA_HOME=homes[version], MIXIN_RUNTIME_EXPECTED_MAJOR=str(version),
                       MIXIN_FIXTURE_JAVAC=compiler)
            print(f'Running pinned Knot/Mixin fixtures on Java {version}', flush=True)
            result = run_runtime([sys.executable, str(ROOT / 'tests/fabric_mixin_emission.py'), '-v'],
                                 cwd=ROOT, env=env, timeout=600)
            if result:
                failures.append(version)
        if failures:
            raise RuntimeError('Mixin fixture runtimes failed: ' + ', '.join(map(str, failures)))
        return 0
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print('Mixin fixture matrix failed: ' + str(exc), file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous_term)


if __name__ == '__main__':
    if len(sys.argv) == 6 and sys.argv[1] == '--posix-guardian':
        sys.exit(posix_guardian(int(sys.argv[2]), int(sys.argv[3]), json.loads(sys.argv[4]), sys.argv[5] or None))
    sys.exit(main())
