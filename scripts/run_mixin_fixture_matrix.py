#!/usr/bin/env python3
"""Run real-Mixin fixtures on the runtime families required by this branch.

POSIX SIGTERM and Python interruptions unwind the process-group cleanup. An
uncatchable SIGKILL still requires an outer CI supervisor to reap descendants.
"""
import json
from contextlib import contextmanager
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
RUNTIMES = {
    8: (8, 11, 25),
    16: (16, 17, 25),  # This branch spans both 1.17 and 1.18+.
    17: (17, 25),
    21: (21, 25),
    25: (25,),
}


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

        self.ctypes = ctypes
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        signatures = {
            'CreateJobObjectW': ((wintypes.LPVOID, wintypes.LPCWSTR), wintypes.HANDLE),
            'SetInformationJobObject': ((wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD), wintypes.BOOL),
            'AssignProcessToJobObject': ((wintypes.HANDLE, wintypes.HANDLE), wintypes.BOOL),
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

    def close(self):
        if self.handle:
            if not self.kernel.CloseHandle(self.handle):
                raise self.ctypes.WinError(self.ctypes.get_last_error())
            self.handle = None


# Isolated Python blocks before importing or running the fixture. The parent
# assigns this wrapper to its kill-on-close Job Object before releasing it,
# so even an immediately spawned JVM cannot escape the job-assignment window.
WINDOWS_CHILD = ('import sys\n'
                 'if sys.stdin.buffer.read(1) != b"1": raise SystemExit(1)\n'
                 'import json, subprocess\n'
                 'raise SystemExit(subprocess.call(json.loads(sys.argv[1]), stdin=subprocess.DEVNULL))\n')


def run_windows_runtime(command, *, cwd, env, timeout, check_cancellation=lambda: None):
    job, process = WindowsJob(), None
    try:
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
                return process.wait(timeout=min(0.1, remaining))
            except subprocess.TimeoutExpired:
                pass
    except BaseException:
        try:
            # This does not depend on taskkill, PATH, or a still-running parent.
            job.close()
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=30)
        raise
    finally:
        try:
            job.close()
        finally:
            if process is not None and process.stdin is not None:
                try:
                    process.stdin.close()
                except BrokenPipeError:
                    pass  # Cleanup may have already terminated the gated child.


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
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous[signum] = signal.signal(signum, cancel)
        yield check
        check()
    finally:
        # Handlers never raise asynchronously during acquisition or cleanup.
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def wait_without_reaping(process, timeout, check_cancellation=lambda: None):
    """Keep the group leader's PID reserved until its group has been swept."""
    deadline = time.monotonic() + timeout
    while True:
        check_cancellation()
        result = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if result is not None:
            if result.si_code == os.CLD_EXITED:
                return result.si_status
            return -result.si_status
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(process.args, timeout)
        time.sleep(min(0.05, remaining))


def run_runtime(command, *, cwd, env, timeout, check_cancellation=lambda: None):
    """Terminate the fixture process tree on timeout or interrupted execution."""
    with deferred_cancellation() as check_signal:
        def checkpoint():
            check_signal()
            check_cancellation()
        checkpoint()
        if os.name == 'nt':
            return run_windows_runtime(command, cwd=cwd, env=env, timeout=timeout,
                                       check_cancellation=checkpoint)
        if not all(hasattr(os, name) for name in ('waitid', 'WNOWAIT', 'WEXITED', 'WNOHANG', 'P_PID')):
            raise RuntimeError('POSIX fixture cleanup requires a non-reaping waitid implementation')
        process = None
        try:
            # Signal handlers cannot raise before Popen returns ownership.
            process = subprocess.Popen(command, cwd=cwd, env=env, start_new_session=True)
            checkpoint()
            return wait_without_reaping(process, timeout, checkpoint)
        finally:
            # A second cancellation cannot interrupt group termination/reaping.
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                finally:
                    # Never poll/wait before killpg: an unreaped leader reserves
                    # the process-group identity even after normal leader exit.
                    process.wait(timeout=30)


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
        failures = []
        for version in versions:
            env = {name: value for name, value in os.environ.items()
                   if name not in ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN')}
            # Child fixtures run from ROOT. Preserve the caller's meaning for
            # relative compiler, explicit-artifact and default-cache paths.
            for name in ('JAVA_HOME', 'MIXIN_RUNTIME_ARTIFACT_DIR', 'GRADLE_USER_HOME',
                         'XDG_CACHE_HOME', 'LOCALAPPDATA'):
                if env.get(name):
                    env[name] = str(Path(env[name]).resolve())
            if 'PATH' in env:
                env['PATH'] = os.pathsep.join(
                    entry if Path(entry).is_absolute() else str(Path(entry or '.').absolute())
                    for entry in env['PATH'].split(os.pathsep))
            env.update(MIXIN_RUNTIME_JAVA_HOME=homes[version], MIXIN_RUNTIME_EXPECTED_MAJOR=str(version))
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
    sys.exit(main())
