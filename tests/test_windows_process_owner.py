"""Exercise Windows ownership proof, nested protocol and native console output."""
from collections import deque
from contextlib import contextmanager
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import queue
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import windows_process_owner as owner
from java_toolchain import which


A, B = 'a' * 32, 'b' * 32


def event(kind, pid=101, *, code=0, first=1, file=None, flags=0, parameters=0, linked=None,
          address=None, base=None):
    return SimpleNamespace(kind=kind, pid=pid, tid=pid + 1, data=SimpleNamespace(
        create=SimpleNamespace(process=pid, file=file, base=base), dll=SimpleNamespace(file=file, base=base),
        unload=SimpleNamespace(base=base),
        exit_code=code, exception=SimpleNamespace(record=SimpleNamespace(
            code=code, flags=flags, parameter_count=parameters, record=linked, address=address), first_chance=first)))


def result(identity=A, *, status='completed', pid=101, code=0, error=None):
    return {'kind': 'result', 'identity': identity, 'cleanup_confirmed': True,
            'status': status, 'worker_pid': pid, 'returncode': code, 'launch_error': error}


class FakeNative:
    def __init__(self):
        self.calls, self.events = [], deque()
        self.signals, self.memberships, self.totals = {}, {}, {}
        self.kernel = SimpleNamespace(IsDebuggerPresent=lambda: False)
        self.next_job = 1

    def create_job(self):
        value = self.next_job
        self.next_job += 1
        self.totals[value] = 0
        return value

    def duplicate(self, handle):
        self.calls.append(('duplicate', handle))
        return handle + 1000

    def close(self, handle):
        self.calls.append(('close', handle))

    def new_reply(self, raw):
        # Native initiation is nonblocking. Existing protocol controls model
        # peer backpressure only in the separate completion phase.
        class Reply:
            def start(self, connection):
                self.connection = connection
            def finish(self, stop, retain_failure):
                self.connection.send_bytes(raw)
            def close(self):
                pass
        return Reply()

    def assign(self, job, handle):
        self.calls.append(('assign', job, handle))
        self.totals[job] += 1

    def in_job(self, handle, job):
        return job in self.memberships.get(handle, set())

    def signaled(self, handle):
        self.calls.append(('signaled', handle))
        return self.signals.get(handle, False)

    def terminate(self, handle):
        self.calls.append(('terminate', handle))
        return True

    def total_processes(self, job):
        return self.totals[job]

    def continue_event(self, value, status):
        self.calls.append(('continue', value.kind, value.pid, status))

    def event(self, milliseconds):
        return self.events.popleft() if self.events else None

    def emergency_stop(self, job):
        self.calls.append(('emergency', job))

    def kill_on_debugger_exit(self):
        self.calls.append(('debug-kill-on-exit',))

    def close_origin(self, image_handle, base):
        return None


PE = 0x80
OPTIONAL = PE + 24
DIRECTORIES = OPTIONAL + 112
SECTIONS = OPTIONAL + 240
EXPORT = 0x800
FUNCTIONS = 0x840
NAMES = 0x850
ORDINALS = 0x860
PDATA = 0xc00
XDATA = 0xe00


def put(raw, offset, format_, *values):
    struct.pack_into(format_, raw, offset, *values)


def synthetic_image():
    raw = bytearray(0x1000)
    raw[:2] = b'MZ'
    put(raw, 0x3c, '<I', PE)
    raw[PE:PE + 4] = b'PE\0\0'
    put(raw, PE + 4, '<HH', 0x8664, 4)
    put(raw, PE + 20, '<H', 240)
    put(raw, OPTIONAL, '<H', 0x20b)
    put(raw, OPTIONAL + 56, '<II', 0x5000, 0x400)
    put(raw, OPTIONAL + 108, '<I', 16)
    put(raw, DIRECTORIES, '<II', 0x2000, 0x200)
    put(raw, DIRECTORIES + 24, '<II', 0x3000, 24)
    for index, (name, rva, offset, size, flags) in enumerate((
            (b'.text', 0x1000, 0x400, 0x400, 0x60000020),
            (b'.rdata', 0x2000, 0x800, 0x400, 0x40000040),
            (b'.pdata', 0x3000, 0xc00, 0x200, 0x40000040),
            (b'.xdata', 0x4000, 0xe00, 0x200, 0x40000040))):
        entry = SECTIONS + 40 * index
        raw[entry:entry + 8] = name.ljust(8, b'\0')
        put(raw, entry + 8, '<IIII', size, rva, size, offset)
        put(raw, entry + 36, '<I', flags)
    put(raw, EXPORT + 20, '<IIIII', 3, 3, 0x2040, 0x2050, 0x2060)
    put(raw, FUNCTIONS, '<III', 0x1100, 0x1000, 0x1200)
    put(raw, NAMES, '<III', 0x2080, 0x20b0, 0x20d0)
    put(raw, ORDINALS, '<HHH', 0, 1, 2)
    for offset, name in ((0x880, b'KiRaiseUserExceptionDispatcher'),
                         (0x8b0, b'NtEarlier'), (0x8d0, b'NtLater')):
        raw[offset:offset + len(name) + 1] = name + b'\0'
    put(raw, PDATA, '<IIIIII', 0x1000, 0x1080, 0x4000, 0x1100, 0x1140, 0x4004)
    raw[XDATA] = 1
    raw[XDATA + 4] = 1
    return raw


class WindowsHostContracts(unittest.TestCase):
    @staticmethod
    def kernel(process_machine=0, native_machine=0x8664, valid=True):
        def query(handle, process, native):
            ctypes.cast(process, ctypes.POINTER(owner.WORD))[0] = process_machine
            ctypes.cast(native, ctypes.POINTER(owner.WORD))[0] = native_machine
            return valid
        return SimpleNamespace(IsWow64Process2=Mock(side_effect=query),
                               GetCurrentProcess=Mock(return_value=-1))

    def test_native_amd64_host_is_accepted_without_opening_any_handle(self):
        kernel = self.kernel()
        owner.require_supported_host(kernel=kernel)
        kernel.GetCurrentProcess.assert_called_once_with()
        self.assertEqual(kernel.IsWow64Process2.call_args.args[0], -1)

    def test_native_query_rejects_arm64_emulation_x86_and_unknown_hosts(self):
        for process, native in ((0, 0xaa64), (0x8664, 0xaa64), (0x14c, 0xaa64),
                                (0x14c, 0x8664), (0, 0x14c), (0, 0), (0, 0xffff)):
            with self.subTest(process=process, native=native), \
                 self.assertRaises(owner.UnsupportedWindowsHost):
                owner.require_supported_host(kernel=self.kernel(process, native))
        for kernel in (self.kernel(valid=False), SimpleNamespace(GetCurrentProcess=Mock())):
            with self.assertRaises(owner.UnsupportedWindowsHost):
                owner.require_supported_host(kernel=kernel)
        with patch.object(owner.ctypes, 'sizeof', return_value=4), \
             self.assertRaises(owner.UnsupportedWindowsHost):
            owner.require_supported_host(kernel=self.kernel())

    def test_unsupported_windows_cli_preserves_outputs_journal_and_receipt(self):
        import local_build
        # The child invokes the real CLI parser and error handling. Only the
        # kernel architecture observation is replaced, so this runs on Linux
        # too and cannot accidentally rely on this test machine's architecture.
        script = '''import ctypes, sys
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
import local_build, windows_process_owner as owner
machines = int(sys.argv[3]), int(sys.argv[4])
def query(handle, process, native):
    ctypes.cast(process, ctypes.POINTER(owner.WORD))[0] = machines[0]
    ctypes.cast(native, ctypes.POINTER(owner.WORD))[0] = machines[1]
    return 1
class Function:
    def __init__(self, body): self.body = body
    def __call__(self, *args): return self.body(*args)
kernel = SimpleNamespace(IsWow64Process2=Function(query), GetCurrentProcess=Function(lambda: -1))
local_build.require_supported_host = lambda: owner.require_supported_host(kernel=kernel)
local_build.sys.platform = 'win32'
local_build.ROOT = Path(sys.argv[2])
def forbidden(*args, **kwargs): raise AssertionError('worker launched on unsupported host')
local_build.run_step = forbidden
sys.argv = ['local_build.py', '--validate']
raise SystemExit(local_build.main())
'''
        environment = local_build.child_environment()
        for process, native in ((0, 0xaa64), (0x8664, 0xaa64), (0x14c, 0x8664)):
            with self.subTest(process=process, native=native), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                retained = {}
                for name in ('build/libs/old.jar', 'build/reports/verification/mod-jar.txt',
                             '.local-validation/latest-attempt.json', '.local-validation/last-validated.json'):
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    retained[name] = ('retained ' + name).encode('ascii')
                    path.write_bytes(retained[name])
                completed = subprocess.run([sys.executable, '-c', script, str(ROOT / 'scripts'), str(root),
                                            str(process), str(native)], env=environment, capture_output=True,
                                           text=True, timeout=15)
                self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
                self.assertEqual(completed.stderr.strip(), owner.UnsupportedWindowsHost.MESSAGE)
                self.assertEqual({path.relative_to(root).as_posix(): path.read_bytes()
                                  for path in root.rglob('*') if path.is_file()}, retained)


class NativeClosePeTests(unittest.TestCase):
    def test_exact_runtime_range_does_not_extend_to_neighboring_export(self):
        raw = bytes(synthetic_image())
        value = owner.native_close_range(raw)
        self.assertEqual(value, {'machine': 0x8664, 'image_size': 0x5000,
            'export_rva': 0x1100, 'begin_rva': 0x1100, 'end_rva': 0x1140,
            'unwind_rva': 0x4004, 'sha256': hashlib.sha256(raw).hexdigest()})
        self.assertLess(value['end_rva'], 0x1200)

    def check_change(self, offset, format_, value):
        raw = synthetic_image()
        put(raw, offset, format_, value)
        with self.assertRaises(ValueError):
            owner.native_close_range(bytes(raw))

    def test_rejects_unsupported_headers_and_counts(self):
        for offset, format_, value in (
                (PE + 4, '<H', 0x14c), (OPTIONAL, '<H', 0x10b),
                (PE + 6, '<H', 0), (PE + 6, '<H', 97),
                (PE + 20, '<H', 143), (OPTIONAL + 108, '<I', 3),
                (OPTIONAL + 108, '<I', 17), (OPTIONAL + 56, '<I', 0x4100),
                (OPTIONAL + 60, '<I', 0x100), (EXPORT + 20, '<I', 100001),
                (EXPORT + 24, '<I', 100001), (ORDINALS, '<H', 3)):
            with self.subTest(offset=offset, value=value):
                self.check_change(offset, format_, value)

    def test_rejects_missing_ambiguous_and_forwarded_export(self):
        raw = synthetic_image()
        raw[0x880] = ord('X')
        with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
            owner.native_close_range(bytes(raw))
        raw = synthetic_image()
        put(raw, NAMES + 4, '<I', 0x2080)
        with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
            owner.native_close_range(bytes(raw))
        for target in (0, 0x2080):
            with self.subTest(target=target):
                self.check_change(FUNCTIONS, '<I', target)

    def test_export_must_be_exact_runtime_start(self):
        for target in (0x1101, 0x1080, 0x10ff, 0x1140):
            with self.subTest(target=target):
                self.check_change(FUNCTIONS, '<I', target)

    def test_rejects_overlapping_or_unordered_function_table(self):
        for entries in (
                (0x1100, 0x1140, 0x4004, 0x1000, 0x1080, 0x4000),
                (0x1000, 0x1120, 0x4000, 0x1100, 0x1140, 0x4004),
                (0x1100, 0x1140, 0x4004, 0x1100, 0x1140, 0x4004),
                (0x1000, 0x1080, 0x4000, 0x1100, 0x1100, 0x4004)):
            raw = synthetic_image()
            put(raw, PDATA, '<IIIIII', *entries)
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                owner.native_close_range(bytes(raw))

    def test_rejects_nonexecutable_or_unbacked_function_and_section_overlap(self):
        for offset, format_, value in (
                (SECTIONS + 36, '<I', 0x40000040),
                (PDATA + 16, '<I', 0x1500),
                (SECTIONS + 16, '<I', 0x120),
                (SECTIONS + 40 + 12, '<I', 0x1200),
                (SECTIONS + 40 + 20, '<I', 0x500),
                (SECTIONS + 40 + 20, '<I', 0xf00),
                (DIRECTORIES, '<I', 0x4ff0),
                (EXPORT + 28, '<I', 0x2fff),
                (NAMES, '<I', 0x2fff)):
            with self.subTest(offset=offset, value=value):
                self.check_change(offset, format_, value)

    def test_rejects_missing_unaligned_or_partial_exception_directory(self):
        for offset, value in ((DIRECTORIES + 24, 0), (DIRECTORIES + 24, 0x3001),
                              (DIRECTORIES + 28, 0), (DIRECTORIES + 28, 23),
                              (DIRECTORIES + 28, 0x1000000),
                              (PDATA + 20, 0), (PDATA + 20, 0x4005),
                              (PDATA + 20, 0x4ffc)):
            with self.subTest(offset=offset, value=value):
                self.check_change(offset, '<I', value)

    def test_rejects_unsupported_or_unbounded_unwind_record(self):
        for version_flags in (0, 2, 3, 0x41, 0x29, 0x39):
            with self.subTest(version_flags=version_flags):
                self.check_change(XDATA + 4, '<B', version_flags)
        raw = synthetic_image()
        put(raw, PDATA + 20, '<I', 0x41fc)
        raw[0xffc] = 1
        raw[0xffe] = 2
        with self.assertRaises(ValueError):
            owner.native_close_range(bytes(raw))

    def test_validates_exception_handler_and_chained_unwind_trailers(self):
        raw = synthetic_image()
        raw[XDATA + 4] = 9  # Version one with UNW_FLAG_EHANDLER.
        put(raw, XDATA + 8, '<I', 0x1200)
        self.assertEqual(owner.native_close_range(bytes(raw))['end_rva'], 0x1140)
        put(raw, XDATA + 8, '<I', 0x2080)
        with self.assertRaises(ValueError):
            owner.native_close_range(bytes(raw))
        raw = synthetic_image()
        raw[XDATA + 4] = 33  # Version one with UNW_FLAG_CHAININFO.
        put(raw, XDATA + 8, '<III', 0x1000, 0x1080, 0x4000)
        self.assertEqual(owner.native_close_range(bytes(raw))['end_rva'], 0x1140)
        put(raw, XDATA + 16, '<I', 0x4004)
        with self.assertRaisesRegex(ValueError, 'cyclic'):
            owner.native_close_range(bytes(raw))

    def test_rejects_truncated_or_incorrect_input(self):
        raw = bytes(synthetic_image())
        for value in (b'', raw[:63], raw[:0x100], raw[:0xfff], bytearray(raw), b'ZZ' + raw[2:]):
            with self.subTest(length=len(value)), self.assertRaises(ValueError):
                owner.native_close_range(value)


class WindowsOwnershipContracts(unittest.TestCase):
    def setUp(self):
        self.native = FakeNative()
        self.now = 0.0
        self.supervisor = owner.Owner(self.native, clock=lambda: self.now)
        self.supervisor.reply = lambda connection, value: connection.send_bytes(owner.encode_message(value))
        self.spec = owner.request_spec(['fixture'], Path.cwd(), {}, 10)

    def test_java_wildcard_arguments_remain_quoted_in_the_process_gate(self):
        import gradle_launcher
        namespace = {'subprocess': subprocess}
        exec(owner.JAVA_WINDOWS_QUOTING, namespace)
        arguments = ['-Dproxy=localhost|*.example.org', '-Dpath=C:\\dir with space\\*.txt\\',
                     '-Dquote=say "*.txt"']
        command_line = namespace['java_command_line'](arguments)
        self.assertEqual(gradle_launcher.windows_jvm_options(command_line), arguments)
        for argument in arguments:
            encoded = namespace['java_command_line']([argument])
            self.assertTrue(encoded.startswith('"') and encoded.endswith('"'))

    def test_nested_job_creation_failure_reports_only_confirmed_empty_cleanup(self):
        self.scope()
        connection = Mock()
        self.supervisor.reply = Mock()
        with patch.object(self.native, 'create_job', side_effect=OSError('job unavailable')):
            self.assertIsNone(self.supervisor.launch(B, self.spec, parent=A, connection=connection))
        response = self.supervisor.reply.call_args.args[1]
        self.assertEqual(owner.validate_result(response, B)['status'], 'failed')
        self.assertIsNone(response['worker_pid'])
        self.assertIsNone(response['returncode'])
        self.assertNotIn(B, self.supervisor.scopes)
        with patch.object(self.native, 'create_job', side_effect=owner.NativeCleanupFailure('unknown')):
            with self.assertRaises(owner.NativeCleanupFailure):
                self.supervisor.launch(B, self.spec, parent=A, connection=connection)
        self.supervisor.reply.assert_called_once()

    def test_root_exit_deadline_is_checked_before_completion(self):
        for observed, expected in ((9.999, 'completed'), (10.0, 'timeout'), (10.001, 'timeout')):
            with self.subTest(observed=observed):
                native = FakeNative()
                supervisor = owner.Owner(native, clock=lambda: observed)
                job = native.create_job()
                scope = owner.Scope(A, self.spec, (A,), job, root_pid=101, deadline=10)
                supervisor.scopes[A] = scope
                supervisor.roots[101] = A
                supervisor.handle_event(event(owner.CREATE_PROCESS, 101))
                supervisor.handle_event(event(owner.EXIT_PROCESS, 101))
                self.assertTrue(scope.root_exit_seen)
                self.assertEqual(scope.status, expected)
                self.assertIn(('continue', owner.EXIT_PROCESS, 101, owner.DBG_CONTINUE), native.calls)

    def test_gate_creation_failure_is_distinct_from_worker_exit_one(self):
        for command_started in (False, True):
            with self.subTest(command_started=command_started):
                self.setUp()
                scope = self.scope()
                scope.gate_protocol = True
                if command_started:
                    self.child(201)
                    self.exit(201, 1)
                self.exit(101, 1)
                record = owner.validate_result(self.supervisor.result(scope), A)
                self.assertEqual(record['returncode'], 1)
                if command_started:
                    self.assertEqual(record['status'], 'completed')
                    self.assertIsNone(record['launch_error'])
                else:
                    self.assertEqual(record['status'], 'failed')
                    self.assertEqual(record['launch_error'], 'CommandCreationError')

    def test_late_nested_result_remains_cleanup_proof_but_is_a_timeout(self):
        proof = result(B, pid=201, code=0)
        for observed, late in ((9.9, False), (10.0, True)):
            with self.subTest(observed=observed), patch.object(owner.time, 'monotonic', return_value=observed):
                validated, cancellation = owner.bounded_nested_result(proof, B, 10, self.spec, None)
                self.assertEqual(validated, proof)
                self.assertEqual(isinstance(cancellation, subprocess.TimeoutExpired), late)

    def scope(self, identity=A, pid=101, parent=None):
        job = self.native.create_job()
        lineage = self.supervisor.scopes[parent].lineage if parent else ()
        scope = owner.Scope(identity, self.spec, (*lineage, identity), job)
        scope.root_pid = pid
        scope.process = Mock(pid=pid)
        scope.assigned_jobs = list(scope.lineage)
        scope.deadline = 10
        self.supervisor.scopes[identity] = scope
        self.supervisor.roots[pid] = identity
        for ancestor in scope.lineage:
            self.native.totals[self.supervisor.scopes[ancestor].job] += 1
        self.supervisor.handle_event(event(owner.CREATE_PROCESS, pid))
        return scope

    def child(self, pid, scopes=(A,)):
        jobs = {self.supervisor.scopes[identity].job for identity in scopes}
        self.native.memberships[pid + 1000] = jobs
        for job in jobs:
            self.native.totals[job] += 1
        self.supervisor.handle_event(event(owner.CREATE_PROCESS, pid))

    def test_failed_job_membership_recording_leaves_process_handle_owned(self):
        scope = self.scope()
        pid, handle = 201, 1201
        scope.job_members = Mock()
        scope.job_members.add.side_effect = MemoryError('cannot record job member')
        with self.assertRaisesRegex(MemoryError, 'cannot record job member'):
            self.child(pid)
        self.assertEqual(self.supervisor.processes[pid].handle, handle)
        self.assertNotIn(('close', handle), self.native.calls)
        self.native.events.append(event(owner.EXIT_PROCESS, pid))
        self.native.signals[handle] = self.native.signals[1101] = True
        self.native.events.append(event(owner.EXIT_PROCESS, 101))
        self.assertIsNone(self.supervisor.emergency_drain())
        self.assertIn(('terminate', handle), self.native.calls)
        self.assertIn(('signaled', handle), self.native.calls)
        self.supervisor.close()
        self.assertEqual(self.native.calls.count(('close', handle)), 1)

    def test_unregistered_process_handle_is_closed_on_scope_failure(self):
        with self.assertRaisesRegex(RuntimeError, 'no registered ownership scope'):
            self.supervisor.handle_event(event(owner.CREATE_PROCESS, 201))
        self.assertNotIn(201, self.supervisor.processes)
        self.assertEqual(self.native.calls.count(('close', 1201)), 1)

    def exit(self, pid, code=0, *, signaled=True):
        self.supervisor.handle_event(event(owner.EXIT_PROCESS, pid, code=code))
        self.native.signals[pid + 1000] = signaled
        self.supervisor.check_processes()

    def test_native_structures_match_win32_layouts(self):
        self.assertEqual(ctypes.sizeof(owner.BasicAccounting), 48)
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertEqual(ctypes.sizeof(owner.DebugEvent), 176)
            self.assertEqual(owner.DebugEvent.data.offset, 16)
            self.assertEqual(ctypes.sizeof(owner.ExceptionRecord), 152)
            self.assertEqual(ctypes.sizeof(owner.CreateProcessInfo), 72)
            self.assertEqual(ctypes.sizeof(owner.ExtendedLimits), 144)

    def test_native_launch_defaults_to_the_normal_heap_without_mutating_caller_environment(self):
        environment = {'FIXTURE_SETTING': 'retained'}
        spec = owner.request_spec(['fixture'], Path.cwd(), environment, 10)
        process = Mock(pid=101, _handle=101)
        self.supervisor.popen = Mock(return_value=process)
        self.supervisor.launch(A, spec)
        launched = self.supervisor.popen.call_args.kwargs['env']
        self.assertEqual(launched['_NO_DEBUG_HEAP'], '1')
        self.assertEqual(launched['FIXTURE_SETTING'], 'retained')
        self.assertIn(owner.OWNER_ENV, launched)
        self.assertEqual(environment, {'FIXTURE_SETTING': 'retained'})
        self.assertEqual(spec['env'], environment)

    def test_native_launch_preserves_case_insensitive_explicit_heap_settings(self):
        for name, value in (('_NO_DEBUG_HEAP', '0'), ('_no_debug_heap', '1'),
                            ('_No_DeBuG_HeAp', ''), ('_no_debug_HEAP', 'explicit')):
            with self.subTest(name=name, value=value):
                native = FakeNative()
                process = Mock(pid=101, _handle=101)
                launch = Mock(return_value=process)
                supervisor = owner.Owner(native, popen=launch)
                environment = {name: value}
                spec = owner.request_spec(['fixture'], Path.cwd(), environment, 10)
                supervisor.launch(A, spec)
                launched = launch.call_args.kwargs['env']
                selected = {key: item for key, item in launched.items()
                            if key.upper() == '_NO_DEBUG_HEAP'}
                self.assertEqual(selected, environment)
                self.assertEqual(spec['env'], environment)

    def test_native_launch_replaces_every_case_insensitive_owner_key(self):
        environment = {owner.OWNER_ENV: 'old canonical', owner.OWNER_ENV.lower(): 'stale alias', 'KEEP': 'value'}
        self.supervisor.popen = Mock(return_value=Mock(pid=101, _handle=101))
        scope = self.supervisor.launch(A, owner.request_spec(['fixture'], Path.cwd(), environment, 10))
        scope.gate_thread.join(1)
        launched = self.supervisor.popen.call_args.kwargs['env']
        selected = {key: value for key, value in launched.items() if key.upper() == owner.OWNER_ENV}
        self.assertEqual(selected, {owner.OWNER_ENV: owner.encode_message(self.supervisor.context).decode('ascii')})
        self.assertEqual(launched['KEEP'], 'value')
        self.assertEqual(environment[owner.OWNER_ENV.lower()], 'stale alias')

    def test_failed_nested_output_registration_returns_bound_empty_proof_after_rollback(self):
        self.scope()
        connection = Mock()
        self.native.output_descriptors = Mock(side_effect=OSError('caller output unavailable'))
        self.supervisor.popen = Mock()
        request = {'kind': 'run', 'identity': B, 'spec': self.spec, 'outputs': [1, 2]}
        self.supervisor.messages.put(('message', (connection, 101), request))
        self.supervisor.handle_messages()
        self.supervisor.finish_ready_scopes()
        self.supervisor.popen.assert_not_called()
        self.assertEqual(owner.decode_message(connection.send_bytes.call_args.args[0]),
                         result(B, status='failed', pid=None, code=None, error='OSError'))
        self.assertTrue(self.supervisor.scopes[B].done)
        self.assertEqual(self.native.calls.count(('close', 2)), 1)
        self.assertIsNone(self.supervisor.scopes[B].job)
        self.supervisor.close()
        self.assertEqual(self.native.calls.count(('close', 2)), 1)

    def test_unconfirmed_nested_output_cleanup_is_an_owner_failure(self):
        self.scope()
        connection = Mock()
        self.native.output_descriptors = Mock(side_effect=owner.NativeCleanupFailure('unclosed output handle'))
        self.supervisor.popen = Mock()
        request = {'kind': 'run', 'identity': B, 'spec': self.spec, 'outputs': [1, 2]}
        self.supervisor.messages.put(('message', (connection, 101), request))
        with self.assertRaises(owner.NativeCleanupFailure):
            self.supervisor.handle_messages()
        self.supervisor.popen.assert_not_called()
        connection.send_bytes.assert_not_called()
        self.assertNotIn(B, self.supervisor.scopes)

    def test_empty_nested_job_close_failure_withholds_receipt_without_reusing_handle(self):
        self.scope()
        connection = Mock()
        self.native.output_descriptors = Mock(side_effect=OSError('caller output unavailable'))
        self.supervisor.popen = Mock()
        original_close = self.native.close
        def close(handle):
            original_close(handle)
            if handle == 2:
                raise OSError('empty job close outcome is unknown')
        self.native.close = close
        self.supervisor.launch(B, self.spec, parent=A, connection=connection, caller_pid=101, outputs=[1, 2])
        with self.assertRaisesRegex(owner.NativeCleanupFailure, 'empty job'):
            self.supervisor.finish_ready_scopes()
        self.assertFalse(self.supervisor.scopes[B].done)
        self.assertIsNone(self.supervisor.scopes[B].job)
        connection.send_bytes.assert_not_called()
        self.supervisor.close()
        self.assertEqual(self.native.calls.count(('close', 2)), 1)
        self.assertNotIn(('emergency', 2), self.native.calls)

    def test_unregistered_job_close_failure_is_never_reused_by_emergency_cleanup(self):
        self.scope()
        connection = Mock()
        self.native.output_descriptors = Mock(side_effect=owner.NativeCleanupFailure('rollback failed'))
        original_close = self.native.close
        def close(handle):
            original_close(handle)
            if handle == 2:
                raise OSError('job close outcome unknown')
        self.native.close = close
        self.supervisor.popen = Mock()
        with self.assertRaisesRegex(owner.NativeCleanupFailure, 'unregistered nested job'):
            self.supervisor.launch(B, self.spec, parent=A, connection=connection, caller_pid=101, outputs=[1, 2])
        self.assertNotIn(B, self.supervisor.scopes)
        self.supervisor.popen.assert_not_called()
        self.native.event = Mock(side_effect=OSError('stop emergency observation'))
        clock = iter(index * owner.CLEANUP_TIMEOUT / 4 for index in range(8))
        with patch.object(owner.time, 'monotonic', side_effect=lambda: next(clock)), \
             patch.object(owner.time, 'sleep'):
            self.supervisor.emergency_drain()
        self.supervisor.close()
        self.assertEqual(self.native.calls.count(('close', 2)), 1)
        self.assertNotIn(('emergency', 2), self.native.calls)
        connection.send_bytes.assert_not_called()

    def test_emergency_drain_retries_unaccepted_termination_on_the_same_retained_handle(self):
        for assigned in (False, True):
            with self.subTest(job_assigned=assigned):
                native = FakeNative()
                supervisor = owner.Owner(native)
                job = native.create_job()
                scope = owner.Scope(A, self.spec, (A,), job)
                scope.process, scope.root_pid = Mock(pid=101), 101
                scope.assigned_jobs = [A] if assigned else []
                supervisor.scopes[A] = scope
                process = owner.Process(101, 1101, (A,) if assigned else ())
                supervisor.processes[101] = process
                native.events.extend((None, None, event(owner.EXIT_PROCESS, 101), None))
                native.signals[1101] = False
                next_event = native.event
                ticks = []
                def clock():
                    ticks.append(True)
                    return len(ticks) * owner.CLEANUP_TIMEOUT / 10
                def observe_event(milliseconds):
                    value = next_event(milliseconds)
                    if value is not None and value.kind == owner.EXIT_PROCESS:
                        native.signals[1101] = True
                    return value
                native.event = observe_event
                native.terminate = Mock(side_effect=[False, True])
                with patch.object(owner.time, 'monotonic', side_effect=clock):
                    supervisor.emergency_drain()
                self.assertEqual([call.args for call in native.terminate.call_args_list], [(1101,), (1101,)])
                self.assertTrue(process.termination_requested)
                self.assertTrue(process.exit_seen and process.stopped)
                self.assertTrue(supervisor.failed)
                self.assertFalse(scope.done, 'emergency drain cannot issue a normal cleanup receipt')
                self.assertNotIn(('close', 1101), native.calls)
                self.assertLessEqual(len(ticks), 12, 'clock progress must not depend on another event poll')

    def test_emergency_retained_roots_are_targeted_before_any_creation_event(self):
        for polling_failure in (False, True):
            with self.subTest(polling_failure=polling_failure):
                native = FakeNative()
                supervisor = owner.Owner(native)
                closed = []
                class Handle(int):
                    def Close(self):
                        closed.append(int(self))
                for identity, pid in ((A, 101), (B, 201)):
                    scope = owner.Scope(identity, self.spec, (identity,), native.create_job())
                    scope.process = SimpleNamespace(pid=pid, _handle=Handle(pid + 7000), stdin=io.BytesIO())
                    scope.root_pid = pid
                    supervisor.scopes[identity] = scope
                completed = owner.Process(101, 7101, (), exit_seen=True, stopped=True, borrowed_handle=True)
                supervisor.processes[101] = completed
                supervisor.scopes[A].done = True
                native.signals[7101] = True
                native.event = Mock(side_effect=OSError('creation event unavailable')) if polling_failure else Mock(return_value=None)
                native.terminate = Mock(side_effect=[False, True])
                ticks = []
                def clock():
                    ticks.append(True)
                    return len(ticks) * owner.CLEANUP_TIMEOUT / 6
                with patch.object(owner.time, 'monotonic', side_effect=clock), patch.object(owner.time, 'sleep'):
                    failure = supervisor.emergency_drain()
                self.assertIsInstance(failure, owner.NativeCleanupFailure)
                self.assertEqual([call.args for call in native.terminate.call_args_list], [(7201,), (7201,)])
                retained = supervisor.processes[201]
                self.assertTrue(retained.borrowed_handle and retained.termination_requested)
                self.assertFalse(retained.exit_seen or retained.stopped)
                self.assertFalse(supervisor.scopes[B].done)
                self.assertGreater(native.event.call_count, 1, 'a completed sibling cannot discharge an unseen root')
                self.assertEqual(closed, [])
                supervisor.close()
                self.assertEqual(sorted(closed), [7101, 7201])
                self.assertNotIn(('close', 7101), native.calls)
                self.assertNotIn(('close', 7201), native.calls)

    def test_emergency_native_errors_do_not_skip_other_retained_processes(self):
        for operation in ('job', 'poll', 'duplicate', 'image-close', 'continue', 'terminate', 'signaled'):
            with self.subTest(operation=operation):
                native = FakeNative()
                supervisor = owner.Owner(native)
                job = native.create_job()
                scope = owner.Scope(A, self.spec, (A,), job)
                scope.root_pid = 101
                supervisor.scopes[A] = scope
                # The root can be outside every job after failed assignment.
                supervisor.processes[101] = owner.Process(101, 1101, ())
                supervisor.processes[201] = owner.Process(201, 1201, (A,))
                failure = OSError('controlled emergency ' + operation + ' failure')
                current = event(owner.LOAD_DLL, file=901)
                native.events.append(current)
                if operation == 'job':
                    native.emergency_stop = Mock(side_effect=failure)
                elif operation == 'poll':
                    native.event = Mock(side_effect=failure)
                elif operation == 'duplicate':
                    native.events.clear()
                    current = event(owner.CREATE_PROCESS, 401, file=901)
                    supervisor.pending_event = current
                    native.duplicate = Mock(side_effect=failure)
                elif operation == 'image-close':
                    native.close = Mock(side_effect=failure)
                elif operation == 'continue':
                    supervisor.pending_event = current
                    native.events.clear()
                    native.continue_event = Mock(side_effect=failure)
                elif operation == 'terminate':
                    original = native.terminate
                    def terminate(handle):
                        if handle == 1101:
                            raise failure
                        return original(handle)
                    native.terminate = terminate
                else:
                    supervisor.processes[101].exit_seen = True
                    native.signaled = Mock(side_effect=failure)
                ticks = []
                def clock():
                    ticks.append(True)
                    return len(ticks) * owner.CLEANUP_TIMEOUT / 5
                with patch.object(owner.time, 'monotonic', side_effect=clock), \
                     patch.object(owner.time, 'sleep'):
                    cleanup_error = supervisor.emergency_drain()
                self.assertIsInstance(cleanup_error, owner.NativeCleanupFailure)
                self.assertIn(failure, cleanup_error.failures)
                self.assertIn(('terminate', 1201), native.calls)
                self.assertTrue(supervisor.processes[201].termination_requested)
                if operation not in ('terminate', 'signaled'):
                    self.assertIn(('terminate', 1101), native.calls)
                    self.assertTrue(supervisor.processes[101].termination_requested)
                if operation == 'image-close':
                    native.close.assert_called_once_with(901)
                    self.assertIn(('continue', owner.LOAD_DLL, 101, owner.DBG_CONTINUE), native.calls)
                    self.assertIsNone(current.data.dll.file)
                if operation == 'continue':
                    self.assertIs(supervisor.pending_event, current)
                    self.assertEqual(native.calls.count(('close', 901)), 1)
                    self.assertGreater(native.continue_event.call_count, 1)
                if operation == 'duplicate':
                    self.assertIsNot(supervisor.pending_event, current)
                    self.assertIn(('terminate', 401), native.calls)
                    self.assertIn(('continue', owner.CREATE_PROCESS, 401, owner.DBG_CONTINUE), native.calls)
                    self.assertNotIn(('close', 401), native.calls)
                self.assertLessEqual(len(ticks), 7, 'emergency retries must honor their finite deadline')
                self.assertFalse(scope.done, 'partial emergency progress cannot publish a cleanup receipt')
                self.assertTrue(supervisor.failed)
                self.assertFalse(any(call == ('close', 1101) or call == ('close', 1201) for call in native.calls))

    def test_emergency_borrowed_creation_handle_is_used_only_before_continuation(self):
        native = FakeNative()
        supervisor = owner.Owner(native)
        scope = owner.Scope(A, self.spec, (A,), native.create_job())
        supervisor.scopes[A] = scope
        supervisor.processes[101] = owner.Process(101, 1101, ())
        creation = event(owner.CREATE_PROCESS, 401, file=901)
        supervisor.pending_event = creation
        native.events.extend((event(owner.EXIT_PROCESS, 401), event(owner.EXIT_PROCESS, 101), None))
        failure = OSError('first creation handle duplicate failed')
        duplicate_attempts, order, continued = [], [], []
        def duplicate(handle):
            self.assertEqual(handle, 401)
            self.assertIs(supervisor.pending_event, creation)
            duplicate_attempts.append(handle)
            order.append(('duplicate', len(duplicate_attempts)))
            if len(duplicate_attempts) == 1:
                raise failure
            return 1401
        def terminate(handle):
            if handle == 401:
                self.assertIs(supervisor.pending_event, creation)
                self.assertFalse(continued, 'borrowed identity cannot be reused after continuation')
            order.append(('terminate', handle))
            return handle != 401
        original_continue, original_event = native.continue_event, native.event
        def continue_event(value, status):
            if value is creation:
                continued.append(True)
                order.append(('continued-creation', value.pid))
            return original_continue(value, status)
        def next_event(milliseconds):
            self.assertTrue(continued, 'pending creation must retain its original handle until duplicated')
            value = original_event(milliseconds)
            if value is not None and value.kind == owner.EXIT_PROCESS:
                native.signals[value.pid + 1000] = True
            return value
        native.duplicate, native.terminate = duplicate, terminate
        native.continue_event, native.event = continue_event, next_event
        ticks = []
        def clock():
            ticks.append(True)
            return float(len(ticks))
        with patch.object(owner.time, 'monotonic', side_effect=clock), patch.object(owner.time, 'sleep'):
            cleanup_error = supervisor.emergency_drain()
        self.assertEqual(cleanup_error.failures, [failure])
        self.assertEqual(duplicate_attempts, [401, 401])
        self.assertEqual(order[:5], [('duplicate', 1), ('terminate', 401), ('terminate', 1101),
                                   ('duplicate', 2), ('continued-creation', 401)])
        self.assertEqual(order.count(('terminate', 401)), 1)
        self.assertIn(('terminate', 1401), order)
        self.assertEqual(supervisor.processes[401].handle, 1401)
        self.assertTrue(all(process.exit_seen and process.stopped for process in supervisor.processes.values()))
        self.assertEqual(native.calls.count(('close', 901)), 1)
        self.assertNotIn(('close', 401), native.calls)
        self.assertIsNone(supervisor.pending_event)
        self.assertFalse(scope.done)

    def test_emergency_accepted_descendant_stop_does_not_block_other_exit_events(self):
        native = FakeNative()
        supervisor = owner.Owner(native)
        supervisor.processes[101] = owner.Process(101, 1101, ())
        creation = event(owner.CREATE_PROCESS, 401, file=901)
        supervisor.pending_event = creation
        native.events.extend((event(owner.EXIT_PROCESS, 101), event(owner.EXIT_PROCESS, 401), None))
        duplicate_error = OSError('descendant duplication never recovers')
        native.duplicate = Mock(side_effect=duplicate_error)
        requests, continued = [], []
        def terminate(handle):
            if handle == 401:
                self.assertIs(supervisor.pending_event, creation)
                self.assertFalse(continued)
            requests.append(handle)
            return handle != 401 or requests.count(401) == 2
        original_continue = native.continue_event
        def continue_event(value, status):
            if value is creation:
                continued.append(True)
            if value.kind == owner.EXIT_PROCESS and value.pid == 101:
                native.signals[1101] = True
            return original_continue(value, status)
        native.terminate, native.continue_event = terminate, continue_event
        ticks = []
        def clock():
            ticks.append(True)
            return float(len(ticks))
        with patch.object(owner.time, 'monotonic', side_effect=clock), patch.object(owner.time, 'sleep'):
            failure = supervisor.emergency_drain()
        self.assertEqual(failure.failures, [duplicate_error, duplicate_error])
        self.assertEqual(requests, [401, 1101, 401])
        self.assertEqual(native.duplicate.call_count, 2)
        self.assertNotIn(401, supervisor.processes, 'accepted termination is not a retained identity')
        self.assertTrue(supervisor.processes[101].exit_seen and supervisor.processes[101].stopped)
        self.assertIn(('continue', owner.EXIT_PROCESS, 101, owner.DBG_CONTINUE), native.calls)
        self.assertIn(('continue', owner.EXIT_PROCESS, 401, owner.DBG_CONTINUE), native.calls)
        self.assertIsNone(supervisor.pending_event)
        self.assertNotIn(('close', 401), native.calls)

    def test_emergency_root_uses_its_popen_handle_when_debug_duplication_keeps_failing(self):
        for continuation_failure in (False, True):
            with self.subTest(continuation_failure=continuation_failure):
                native = FakeNative()
                closed, order = [], []
                class Handle(int):
                    def Close(self):
                        closed.append(int(self))
                handle = Handle(7101)
                process = SimpleNamespace(pid=101, _handle=handle, stdin=io.BytesIO())
                supervisor = owner.Owner(native, popen=Mock(return_value=process))
                native.assign = Mock(side_effect=OSError('root job assignment refused'))
                scope = supervisor.launch(A, self.spec)
                self.assertEqual(scope.assigned_jobs, [])
                duplicate_error = OSError('persistent debugger handle duplication failure')
                native.duplicate = Mock(side_effect=duplicate_error)
                creation = event(owner.CREATE_PROCESS, 101, file=901)
                with self.assertRaises(OSError):
                    supervisor.handle_event(creation)
                native.events.extend((event(owner.EXIT_PROCESS, 101), None))
                original_continue, original_terminate, original_event = (
                    native.continue_event, native.terminate, native.event)
                continued, refused = [], []
                def continue_event(value, status):
                    order.append(('continue', value.kind))
                    if value is creation:
                        if continuation_failure and not refused:
                            refused.append(True)
                            raise OSError('first emergency continuation refused')
                        continued.append(True)
                    elif value.kind == owner.EXIT_PROCESS:
                        native.signals[7101] = True
                    return original_continue(value, status)
                def terminate(value):
                    self.assertEqual(value, 7101)
                    self.assertEqual(closed, [])
                    order.append(('terminate', value))
                    return original_terminate(value)
                def next_event(milliseconds):
                    self.assertTrue(continued)
                    self.assertIn(('terminate', 7101), order)
                    return original_event(milliseconds)
                native.continue_event, native.terminate, native.event = continue_event, terminate, next_event
                ticks = []
                def clock():
                    ticks.append(True)
                    return float(len(ticks))
                with patch.object(owner.time, 'monotonic', side_effect=clock), patch.object(owner.time, 'sleep'):
                    cleanup_error = supervisor.emergency_drain()
                if continuation_failure:
                    self.assertIn('first emergency continuation refused', str(cleanup_error.failures[0]))
                else:
                    self.assertIsNone(cleanup_error)
                self.assertEqual(native.duplicate.call_count, 1)
                retained = supervisor.processes[101]
                self.assertEqual(retained.handle, 7101)
                self.assertTrue(retained.borrowed_handle)
                self.assertTrue(retained.exit_seen and retained.stopped)
                self.assertFalse(scope.done)
                self.assertIsNone(supervisor.pending_event)
                self.assertEqual(closed, [])
                self.assertEqual(native.calls.count(('close', 901)), 1)
                supervisor.close()
                self.assertEqual(closed, [7101])
                self.assertNotIn(('close', 7101), native.calls)
                self.assertNotIn(('close', 101), native.calls)

    def test_emergency_retry_remembers_descendant_exit_after_borrowed_stop_acceptance(self):
        native = FakeNative()
        supervisor = owner.Owner(native)
        supervisor.processes[101] = owner.Process(101, 1101, (), exit_seen=True, stopped=True)
        native.signals[1101] = True
        supervisor.pending_event = event(owner.CREATE_PROCESS, 401)
        native.duplicate = Mock(side_effect=OSError('unavailable descendant duplicate'))
        ticks = iter((0.0, owner.CLEANUP_TIMEOUT - 1, owner.CLEANUP_TIMEOUT + 1))
        with patch.object(owner.time, 'monotonic', side_effect=lambda: next(ticks)), patch.object(owner.time, 'sleep'):
            first = supervisor.emergency_drain()
        self.assertIsInstance(first, owner.NativeCleanupFailure)
        self.assertEqual(supervisor.emergency_unverified_exits, {401})
        self.assertIsNone(supervisor.pending_event)
        native.events.extend((None, event(owner.EXIT_PROCESS, 401), None))
        original_event = native.event
        native.event = Mock(side_effect=original_event)
        second_ticks = []
        def clock():
            self.assertLess(len(second_ticks), 64, 'emergency retry exhausted its bounded test clock')
            second_ticks.append(True)
            return float(len(second_ticks))
        with patch.object(owner.time, 'monotonic', side_effect=clock), patch.object(owner.time, 'sleep'):
            self.assertIs(supervisor.emergency_drain(), first)
        self.assertEqual(native.event.call_count, 3)
        self.assertEqual(supervisor.emergency_unverified_exits, set())
        self.assertIn(('continue', owner.EXIT_PROCESS, 401, owner.DBG_CONTINUE), native.calls)
        self.assertEqual(native.calls.count(('terminate', 401)), 1)
        self.assertNotIn(('close', 401), native.calls)

    def test_accepted_event_only_stop_retries_continuation_without_reusing_its_handle(self):
        native = FakeNative()
        supervisor = owner.Owner(native)
        supervisor.processes[101] = owner.Process(101, 1101, (), exit_seen=True, stopped=True)
        native.signals[1101] = True
        creation = event(owner.CREATE_PROCESS, 401)
        supervisor.pending_event = creation
        duplicate_error = OSError('duplicate unavailable for pending descendant')
        continuation_error = OSError('first continuation failed after accepted stop')
        native.duplicate = Mock(side_effect=duplicate_error)
        native.terminate = Mock(side_effect=[True, AssertionError('accepted stop was requested again')])
        original_continue = native.continue_event
        attempts = []
        def continue_event(value, status):
            attempts.append(value)
            if value is creation and attempts.count(creation) == 1:
                raise continuation_error
            return original_continue(value, status)
        native.continue_event = continue_event
        native.events.extend((event(owner.EXIT_PROCESS, 401), None))
        ticks = []
        def clock():
            self.assertLess(len(ticks), 64, 'emergency continuation exhausted its bounded test clock')
            ticks.append(True)
            return float(len(ticks))
        with patch.object(owner.time, 'monotonic', side_effect=clock), patch.object(owner.time, 'sleep'):
            failure = supervisor.emergency_drain()
        self.assertEqual(failure.failures, [duplicate_error, continuation_error])
        native.duplicate.assert_called_once_with(401)
        native.terminate.assert_called_once_with(401)
        self.assertEqual(attempts.count(creation), 2)
        self.assertEqual(supervisor.emergency_unverified_exits, set())
        self.assertIsNone(supervisor.pending_event)
        self.assertIsNone(supervisor.emergency_accepted_event)
        self.assertNotIn(('close', 401), native.calls)

    def test_emergency_event_only_exit_can_finish_but_an_unobserved_queue_cannot(self):
        for observed_worker in (False, True):
            with self.subTest(observed_worker=observed_worker):
                native = FakeNative()
                supervisor = owner.Owner(native)
                scope = owner.Scope(A, self.spec, (A,), None, ambiguous_launch=True)
                supervisor.scopes[A] = scope
                duplicate_error = OSError('ambiguous root duplicate unavailable')
                native.duplicate = Mock(side_effect=duplicate_error)
                if observed_worker:
                    native.events.extend((event(owner.CREATE_PROCESS, 401), event(owner.EXIT_PROCESS, 401), None))
                ticks = []
                def clock():
                    self.assertLess(len(ticks), 64, 'emergency drain exhausted its bounded test clock')
                    ticks.append(True)
                    return float(len(ticks))
                with patch.object(owner, 'CLEANUP_TIMEOUT', 5), \
                     patch.object(owner.time, 'monotonic', side_effect=clock), patch.object(owner.time, 'sleep'):
                    failure = supervisor.emergency_drain()
                self.assertIsInstance(failure, owner.NativeCleanupFailure)
                self.assertFalse(scope.done)
                self.assertEqual(supervisor.processes, {})
                self.assertEqual(supervisor.emergency_unverified_exits, set())
                if observed_worker:
                    self.assertEqual(failure.failures, [duplicate_error])
                    self.assertEqual(native.calls.count(('terminate', 401)), 1)
                    self.assertIn(('continue', owner.EXIT_PROCESS, 401, owner.DBG_CONTINUE), native.calls)
                    self.assertLess(len(ticks), 5)
                else:
                    self.assertIn('deadline expired', str(failure.failures[-1]))
                    native.duplicate.assert_not_called()

    def test_completed_nested_scope_is_acknowledged_during_busy_sibling_events(self):
        root = self.scope()
        nested = self.scope(B, 201, A)
        nested.connection = Mock()
        self.supervisor.start_listener = Mock()
        self.supervisor.launch = Mock(return_value=root)
        budget = [owner.EVENT_BATCH + 2]
        in_batch_acknowledgements = []
        def event_source(milliseconds):
            budget[0] -= 1
            if budget[0] < 0:
                raise AssertionError('debug checkpoint was starved')
            if budget[0] == 1:
                self.native.signals[1101] = True
                return event(owner.EXIT_PROCESS, 101)
            if budget[0] == 0:
                return None
            if budget[0] == owner.EVENT_BATCH + 1:
                self.native.signals[1201] = True
                return event(owner.EXIT_PROCESS, 201)
            if budget[0] == owner.EVENT_BATCH:
                in_batch_acknowledgements.append(nested.done and nested.connection.send_bytes.call_count == 1)
            return event(8)
        self.native.event = event_source
        checks = []
        def check():
            checks.append(True)
            if len(checks) > 1:
                raise InterruptedError('stop root')
        final, cancellation = self.supervisor.run(self.spec, check)
        self.assertEqual(final['status'], 'cancelled')
        self.assertIsInstance(cancellation, InterruptedError)
        self.assertTrue(nested.done)
        self.assertEqual(in_batch_acknowledgements, [True])
        nested.connection.send_bytes.assert_called_once()
        acknowledged = owner.decode_message(nested.connection.send_bytes.call_args.args[0])
        self.assertTrue(acknowledged['cleanup_confirmed'])
        self.assertEqual(acknowledged['status'], 'completed')

    def test_gate_error_recorded_after_process_check_cannot_publish_completed(self):
        scope = self.scope()
        scope.connection = Mock()
        self.exit(101)
        self.assertEqual(scope.status, 'completed')
        self.assertIsNone(scope.launch_error)
        scope.gate_thread = Mock()
        def finished():
            scope.gate_error = 'BrokenPipeError'
            return False
        scope.gate_thread.is_alive.side_effect = finished
        self.supervisor.finish_ready_scopes()
        self.assertTrue(scope.done)
        self.assertEqual(owner.decode_message(scope.connection.send_bytes.call_args.args[0]),
                         result(status='failed', error='BrokenPipeError'))

    def test_creation_duplicates_original_handle_before_continue(self):
        self.scope()
        self.assertLess(self.native.calls.index(('duplicate', 101)),
                        self.native.calls.index(('continue', owner.CREATE_PROCESS, 101, owner.DBG_CONTINUE)))
        self.assertEqual(self.supervisor.processes[101].handle, 1101)

    def test_exit_is_continued_before_original_handle_can_prove_completion(self):
        scope = self.scope()
        self.exit(101, signaled=False)
        self.supervisor.finish_ready_scopes()
        self.assertFalse(scope.done)
        self.assertNotIn(('terminate', 1101), self.native.calls)
        continued = self.native.calls.index(('continue', owner.EXIT_PROCESS, 101, owner.DBG_CONTINUE))
        waited = self.native.calls.index(('signaled', 1101))
        self.assertLess(continued, waited)
        self.native.signals[1101] = True
        self.supervisor.check_processes()
        self.supervisor.finish_ready_scopes()
        self.assertTrue(scope.done)

    def test_root_exit_cannot_substitute_for_its_java_child(self):
        scope = self.scope()
        self.child(202)
        self.exit(101)
        self.supervisor.finish_ready_scopes()
        self.assertFalse(scope.done)
        self.assertIn(('terminate', 1202), self.native.calls)
        self.exit(202, signaled=False)
        self.supervisor.finish_ready_scopes()
        self.assertFalse(scope.done)
        self.native.signals[1202] = True
        self.supervisor.check_processes()
        self.supervisor.finish_ready_scopes()
        self.assertTrue(scope.done)

    def test_new_descendant_during_cancellation_joins_the_existing_scope(self):
        scope = self.scope()
        self.supervisor.stop(scope, 'cancelled')
        self.child(202)
        self.supervisor.check_processes()
        self.assertIn(('terminate', 1202), self.native.calls)
        self.exit(101)
        self.supervisor.finish_ready_scopes()
        self.assertFalse(scope.done)
        self.exit(202)
        self.supervisor.finish_ready_scopes()
        self.assertTrue(scope.done)

    def test_nested_acknowledgement_waits_for_its_own_descendant(self):
        enclosing = self.scope()
        nested = self.scope(B, 201, A)
        nested.connection = Mock()
        self.child(202, (A, B))
        self.exit(201)
        self.supervisor.finish_ready_scopes()
        nested.connection.send_bytes.assert_not_called()
        self.exit(202)
        self.supervisor.finish_ready_scopes()
        self.assertTrue(nested.done)
        self.assertFalse(enclosing.done)
        payload = owner.decode_message(nested.connection.send_bytes.call_args.args[0])
        self.assertEqual(payload, result(B, pid=201))

    def test_enclosing_cancel_also_stops_active_nested_requests(self):
        enclosing = self.scope()
        nested = self.scope(B, 201, A)
        self.supervisor.stop(enclosing, 'timeout')
        self.supervisor.check_processes()
        self.assertEqual(enclosing.status, 'timeout')
        self.assertEqual(nested.status, 'cancelled')
        self.assertIn(('terminate', 1101), self.native.calls)
        self.assertIn(('terminate', 1201), self.native.calls)

    def test_missing_debug_creation_event_blocks_receipt_even_after_pid_disappears(self):
        scope = self.scope()
        scope.connection = Mock()
        self.native.totals[scope.job] += 1
        self.exit(101)
        self.supervisor.finish_ready_scopes()
        self.assertFalse(scope.done)
        scope.connection.send_bytes.assert_not_called()
        self.now = owner.CLEANUP_TIMEOUT + 1
        with self.assertRaises(RuntimeError):
            self.supervisor.check_deadlines()
        scope.connection.send_bytes.assert_not_called()

    def test_accounting_count_cannot_replace_nonsignaled_process_handles(self):
        scope = self.scope()
        self.exit(101, signaled=False)
        self.assertEqual(self.native.total_processes(scope.job), len(scope.job_members))
        self.supervisor.finish_ready_scopes()
        self.assertFalse(scope.done)

    def test_jvm_exceptions_and_console_controls_are_not_consumed(self):
        self.scope()
        for code in (0xc0000005, 0x40010005, 0x40010008):
            for first in (0, 1):
                self.supervisor.handle_event(event(owner.EXCEPTION, code=code, first=first))
                self.assertEqual(self.native.calls[-1][-1], owner.DBG_EXCEPTION_NOT_HANDLED)
        self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.BREAKPOINT))
        self.assertEqual(self.native.calls[-1][-1], owner.DBG_CONTINUE)
        self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.BREAKPOINT))
        self.assertEqual(self.native.calls[-1][-1], owner.DBG_EXCEPTION_NOT_HANDLED)

    def test_second_chance_breakpoint_is_not_a_startup_breakpoint(self):
        self.scope()
        self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.BREAKPOINT, first=0))
        self.assertEqual(self.native.calls[-1][-1], owner.DBG_EXCEPTION_NOT_HANDLED)

    def test_debugger_only_invalid_close_notification_does_not_prove_cleanup(self):
        scope = self.scope()
        self.supervisor.processes[101].close_origins[0x1000] = {
            'base': 0x1000, 'begin_rva': 0x200, 'end_rva': 0x250}
        for flags in (0, 0x80):  # The captured native notification has a system-reserved flag.
            with self.subTest(flags=flags):
                self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.INVALID_HANDLE,
                                                   flags=flags, address=0x123a))
                self.assertEqual(self.native.calls[-1][-1], owner.DBG_CONTINUE)
                self.supervisor.finish_ready_scopes()
                self.assertFalse(scope.done)
                self.assertFalse(self.supervisor.processes[101].exit_seen)
        self.assertTrue(self.supervisor.processes[101].initial_breakpoint)

    def test_invalid_handle_exception_shapes_outside_close_notification_are_not_consumed(self):
        self.scope()
        self.supervisor.processes[101].close_origins[0x1000] = {
            'base': 0x1000, 'begin_rva': 0x200, 'end_rva': 0x250}
        for arguments in ({'first': 0}, {'flags': owner.EXCEPTION_NONCONTINUABLE},
                          {'flags': 0x80 | owner.EXCEPTION_NONCONTINUABLE},
                          {'parameters': 1}, {'linked': 1234}):
            with self.subTest(arguments=arguments):
                self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.INVALID_HANDLE,
                                                   address=0x123a, **arguments))
                self.assertEqual(self.native.calls[-1][-1], owner.DBG_EXCEPTION_NOT_HANDLED)

    def test_invalid_handle_without_positive_origin_keeps_application_handlers(self):
        self.scope()
        process = self.supervisor.processes[101]
        for address in (0, 0x123a, 0x5000):
            with self.subTest(origin='absent', address=address):
                self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.INVALID_HANDLE,
                                                   address=address, flags=0x80))
                self.assertEqual(self.native.calls[-1][-1], owner.DBG_EXCEPTION_NOT_HANDLED)
        process.close_origins[0x1000] = {'base': 0x1000, 'begin_rva': 0x200, 'end_rva': 0x250}
        for address in (0, 0x11ff, 0x1250, 0x5000):
            with self.subTest(origin='outside', address=address):
                self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.INVALID_HANDLE,
                                                   address=address, flags=0x80))
                self.assertEqual(self.native.calls[-1][-1], owner.DBG_EXCEPTION_NOT_HANDLED)

    def test_loaded_origin_is_bound_to_child_base_and_invalidated_on_unload_or_exit(self):
        self.scope()
        process = self.supervisor.processes[101]
        self.native.close_origin = Mock(return_value={'base': 0x7000, 'begin_rva': 0x200, 'end_rva': 0x250})
        self.supervisor.handle_event(event(owner.LOAD_DLL, file=901, base=0x7000))
        self.native.close_origin.assert_called_once_with(901, 0x7000)
        self.assertIn(('close', 901), self.native.calls)
        self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.INVALID_HANDLE, address=0x723a))
        self.assertEqual(self.native.calls[-1][-1], owner.DBG_CONTINUE)
        self.supervisor.handle_event(event(owner.UNLOAD_DLL, base=0x7000))
        self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.INVALID_HANDLE, address=0x723a))
        self.assertEqual(self.native.calls[-1][-1], owner.DBG_EXCEPTION_NOT_HANDLED)
        self.supervisor.handle_event(event(owner.LOAD_DLL, file=902, base=0x7000))
        self.exit(101)
        self.assertFalse(process.close_origins)

    def test_unrecognized_replacement_image_removes_the_old_origin_binding(self):
        self.scope()
        process = self.supervisor.processes[101]
        process.close_origins[0x1000] = {'base': 0x1000, 'begin_rva': 0x200, 'end_rva': 0x250}
        self.supervisor.handle_event(event(owner.LOAD_DLL, file=901, base=0x1000))
        self.assertFalse(process.close_origins)

    def test_origin_resource_cleanup_failure_cannot_be_treated_as_unknown_metadata(self):
        self.scope()
        failure = owner.NativeCleanupFailure('system image file did not close')
        self.native.close_origin = Mock(side_effect=failure)
        with self.assertRaises(owner.NativeCleanupFailure) as caught:
            self.supervisor.handle_event(event(owner.LOAD_DLL, file=901, base=0x1000))
        self.assertIs(caught.exception, failure)
        self.assertIn(('close', 901), self.native.calls)
        self.assertIsNotNone(self.supervisor.pending_event)

    def test_failed_image_handle_close_is_not_retried_when_draining_pending_event(self):
        for kind in (owner.CREATE_PROCESS, owner.LOAD_DLL):
            with self.subTest(kind=kind):
                native = FakeNative()
                supervisor = owner.Owner(native)
                job = native.create_job()
                supervisor.scopes[A] = owner.Scope(A, self.spec, (A,), job, assigned_jobs=[A])
                supervisor.roots[101] = A
                if kind == owner.LOAD_DLL:
                    supervisor.handle_event(event(owner.CREATE_PROCESS))
                failure = OSError('debug image handle close outcome is uncertain')
                native.close = Mock(side_effect=failure)
                current = event(kind, file=901)
                with self.assertRaises(OSError) as caught:
                    supervisor.handle_event(current)
                self.assertIs(caught.exception, failure)
                self.assertIs(supervisor.pending_event, current)
                info = current.data.create if kind == owner.CREATE_PROCESS else current.data.dll
                self.assertIsNone(info.file)
                native.signals[1101] = True
                native.events.append(event(owner.EXIT_PROCESS))
                supervisor.emergency_drain()
                native.close.assert_called_once_with(901)
                self.assertIsNone(supervisor.pending_event)

    def test_authentication_uses_the_still_retained_original_identity(self):
        self.scope()
        self.assertEqual(self.supervisor.authenticated_parent(101), A)
        with self.assertRaises(ValueError):
            self.supervisor.authenticated_parent(909)
        self.exit(101)
        self.native.signals[1101] = False  # A different live PID cannot revive this exited identity.
        with self.assertRaises(ValueError):
            self.supervisor.authenticated_parent(101)

    def test_caller_death_stops_only_its_registered_request(self):
        self.scope()
        nested = self.scope(B, 201, A)
        connection = Mock()
        nested.connection = connection
        self.supervisor.messages.put(('disconnected', (connection, 101), None))
        self.supervisor.handle_messages()
        self.assertEqual(nested.status, 'cancelled')
        self.assertIsNone(self.supervisor.scopes[A].status)

    def test_unknown_pipe_client_cannot_register_work(self):
        self.scope()
        connection = Mock()
        request = {'kind': 'run', 'identity': B, 'spec': self.spec, 'outputs': [1, 2]}
        self.supervisor.messages.put(('message', (connection, 909), request))
        self.supervisor.handle_messages()
        self.assertNotIn(B, self.supervisor.scopes)
        self.assertFalse(owner.decode_message(connection.send_bytes.call_args.args[0])['cleanup_confirmed'])

    def test_partial_native_launch_failure_never_becomes_empty_cleanup_proof(self):
        self.supervisor.start_listener = Mock()
        self.supervisor.popen = Mock(side_effect=OSError('post-CreateProcess handle cleanup failed'))
        with self.assertRaisesRegex(RuntimeError, 'authoritative child identity'):
            self.supervisor.run(self.spec, lambda: None)
        scope = next(iter(self.supervisor.scopes.values()))
        self.assertTrue(scope.ambiguous_launch)
        self.assertFalse(scope.root_exit_seen)
        self.assertFalse(scope.done)

    def test_gated_worker_is_assigned_before_release(self):
        events = []
        process = Mock(pid=101, _handle=7)
        process.stdin.write.side_effect = lambda value: events.append(('release', value))
        self.supervisor.popen = Mock(return_value=process)
        self.native.assign = lambda job, handle: events.append(('assign', job, handle))
        scope = self.supervisor.launch(A, self.spec)
        scope.gate_thread.join(1)
        self.assertFalse(scope.gate_thread.is_alive())
        payload = json.dumps(self.spec['command']).encode('ascii')
        self.assertEqual(events, [('assign', scope.job, 7),
                                  ('release', len(payload).to_bytes(4, 'big') + payload)])
        self.assertEqual(self.supervisor.popen.call_args.args[0][-1], owner.GATED_CHILD)
        arguments = self.supervisor.popen.call_args.kwargs
        self.assertEqual(arguments['creationflags'] & 1, 1)
        self.assertEqual(owner.inherited_owner(arguments['env']), self.supervisor.context)

    def test_continuous_debug_events_cannot_starve_cancellation_or_deadlines(self):
        scope = self.scope()
        self.supervisor.start_listener = Mock()
        self.supervisor.launch = Mock(return_value=scope)
        remaining = [owner.EVENT_BATCH + 2]
        def next_event(milliseconds):
            remaining[0] -= 1
            if remaining[0] < 0:
                raise AssertionError('the debug pump skipped its bounded checkpoint')
            return event(8)
        self.native.event = Mock(side_effect=next_event)
        checks = []
        def check():
            checks.append(True)
            self.now += owner.CLEANUP_TIMEOUT + 1
            raise InterruptedError('cancel')
        with self.assertRaisesRegex(RuntimeError, 'shutdown'):
            self.supervisor.run(self.spec, check)
        self.assertGreaterEqual(len(checks), 2)
        self.assertLessEqual(self.native.event.call_count, owner.EVENT_BATCH + 1)

    def test_message_flood_is_bounded_before_the_next_debug_checkpoint(self):
        self.scope()
        connection = Mock()
        for _ in range(owner.EVENT_BATCH + 5):
            self.supervisor.messages.put(('disconnected', (connection, 909), None))
        self.supervisor.handle_messages()
        self.assertEqual(self.supervisor.messages.qsize(), 5)

    def test_continuation_failure_does_not_close_consumed_image_handle_twice(self):
        job = self.native.create_job()
        scope = owner.Scope(A, self.spec, (A,), job)
        scope.root_pid = 101
        scope.assigned_jobs = [A]
        self.supervisor.scopes[A] = scope
        self.supervisor.roots[101] = A
        original = self.native.continue_event
        first = [True]
        def continue_once(value, status):
            if first[0]:
                first[0] = False
                raise OSError('continuation failed')
            return original(value, status)
        self.native.continue_event = continue_once
        creation = event(owner.CREATE_PROCESS, file=777)
        with self.assertRaises(OSError):
            self.supervisor.handle_event(creation)
        self.assertIsNone(creation.data.create.file)
        self.native.signals[1101] = True
        self.native.events.append(event(owner.EXIT_PROCESS))
        self.supervisor.emergency_drain()
        self.assertEqual(self.native.calls.count(('close', 777)), 1)
        self.assertTrue(self.supervisor.failed)
        self.assertFalse(scope.done)


class WindowsPrelaunchRecovery(unittest.TestCase):
    @contextmanager
    def root_owner(self, native, *, native_error=None, constructor_error=None, listener_error=None):
        real_owner = owner.Owner
        instances = []
        launch = Mock(side_effect=AssertionError('unexpected worker launch'))
        listener = Mock()
        listener.accept.return_value = None
        def construct(value):
            with patch.object(owner.secrets, 'token_bytes', wraps=owner.secrets.token_bytes,
                              side_effect=constructor_error):
                instance = real_owner(value, popen=launch)
            instances.append(instance)
            return instance
        with patch.object(owner, 'PROCESS_OWNER', None), \
             patch.object(owner, 'Native', return_value=native, side_effect=native_error), \
             patch.object(owner, 'Owner', side_effect=construct), \
             patch.object(owner, 'Listener', return_value=listener, side_effect=listener_error):
            yield SimpleNamespace(instances=instances, launch=launch, listener=listener)

    def test_root_prelaunch_failures_publish_receipts_and_allow_journal_reconciliation(self):
        import local_build
        import run_mixin_fixture_matrix as matrix
        create_job = owner.Native.create_job
        for phase in ('native', 'constructor', 'listener', 'job', 'job-setup'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                native = FakeNative()
                error = OSError('refused ' + phase + ' before launching a worker')
                if phase in ('job', 'job-setup'):
                    native.kernel.CreateJobObjectW = lambda *args: 0 if phase == 'job' else 42
                    native.kernel.SetInformationJobObject = lambda *args: False
                    native.error = lambda: error
                    native.create_job = lambda: create_job(native)
                root = Path(temporary).resolve()
                state = root / local_build.STATE_NAME
                state.mkdir()
                attempt = {'id': A, 'status': 'running'}
                recovery = local_build.initialize_recovery(state, attempt)
                with self.root_owner(native, native_error=error if phase == 'native' else None,
                                     constructor_error=error if phase == 'constructor' else None,
                                     listener_error=error if phase == 'listener' else None) as control, \
                     patch.object(local_build, 'run_runtime', matrix.run_windows_runtime):
                    with self.assertRaises(OSError) as caught:
                        local_build.run_attempt_step(['unused'], root, {}, state, recovery,
                                                     attempt, lambda: None)
                    self.assertIs(caught.exception, error)
                control.launch.assert_not_called()
                if phase == 'job-setup':
                    self.assertIn(('close', 42), native.calls)
                journal = json.loads((state / 'latest-attempt.json').read_text())
                receipt = state / journal['active_step']['completion_relative']
                proof = json.loads(receipt.read_text())
                self.assertEqual(proof['status'], 'stopped-and-reaped')
                self.assertIsNone(proof['worker_pid'])
                self.assertIsNone(proof['worker_returncode'])
                local_build.reconcile_previous(root, state)
                reconciled = json.loads((state / 'latest-attempt.json').read_text())
                self.assertNotIn('active_step', reconciled)
                self.assertEqual(reconciled['status'], 'interrupted')

    def test_ambiguous_popen_attempt_never_becomes_empty_cleanup_proof(self):
        for discard_scope in (False, True):
            with self.subTest(discard_scope=discard_scope):
                native = FakeNative()
                native.event = Mock(side_effect=OSError('native observation unavailable'))
                callback = Mock()
                with self.root_owner(native) as control:
                    def ambiguous_launch(*args, **kwargs):
                        if discard_scope:
                            control.instances[0].scopes.clear()
                        raise OSError('process creation outcome is unconfirmed')
                    control.launch.side_effect = ambiguous_launch
                    with self.assertRaisesRegex(RuntimeError, 'authoritative child identity'):
                        owner.supervise(['unused'], cwd=Path.cwd(), env={}, timeout=1,
                                        on_cleanup=callback)
                control.launch.assert_called_once()
                callback.assert_not_called()

    def test_post_attempt_failure_with_empty_scopes_cannot_claim_empty_cleanup(self):
        callback = Mock()
        error = OSError('shutdown clock unavailable after a process creation attempt')
        with self.root_owner(FakeNative()) as control:
            def ambiguous_launch(*args, **kwargs):
                instance = control.instances[0]
                instance.scopes.clear()
                instance.clock = Mock(side_effect=error)
                raise OSError('process creation outcome is unconfirmed')
            control.launch.side_effect = ambiguous_launch
            with self.assertRaises(OSError) as caught:
                owner.supervise(['unused'], cwd=Path.cwd(), env={}, timeout=1,
                                on_cleanup=callback)
            self.assertIs(caught.exception, error)
        control.launch.assert_called_once()
        self.assertEqual(control.instances[0].scopes, {})
        callback.assert_not_called()

    def test_prelaunch_close_failure_cannot_publish_empty_cleanup_proof(self):
        for phase in ('job', 'listener'):
            with self.subTest(phase=phase):
                native = FakeNative()
                close_error = OSError('injected native close failure')
                if phase == 'job':
                    native.kernel.CreateJobObjectW = lambda *args: 42
                    native.kernel.SetInformationJobObject = lambda *args: False
                    native.error = lambda: OSError('job setup failed')
                    native.close = Mock(side_effect=close_error)
                else:
                    native.create_job = Mock(side_effect=OSError('job creation failed'))
                callback = Mock()
                # Bind the production acquisition method before replacing only
                # Native construction; the failed-close branch must stay real.
                create_job = owner.Native.create_job
                if phase == 'job':
                    native.create_job = lambda: create_job(native)
                with self.root_owner(native) as control:
                    if phase == 'listener':
                        control.listener.close.side_effect = close_error
                    with self.assertRaises(OSError) as caught:
                        owner.supervise(['unused'], cwd=Path.cwd(), env={}, timeout=1,
                                        on_cleanup=callback)
                if phase == 'job':
                    native.close.assert_called_once_with(42)
                    self.assertIs(caught.exception.__cause__, close_error)
                else:
                    control.listener.close.assert_called_once_with()
                    self.assertEqual(str(caught.exception), 'job creation failed')
                    self.assertIsInstance(caught.exception.close_error, owner.NativeCleanupFailure)
                    self.assertIs(caught.exception.close_error.__cause__, close_error)
                control.launch.assert_not_called()
                callback.assert_not_called()

    def test_inherited_owner_native_initialization_failure_has_no_request(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
             patch.object(owner, 'Native', side_effect=OSError('native initialization failed')), \
             self.assertRaises(OSError):
            owner.supervise(['unused'], cwd=Path.cwd(), env={}, timeout=1, on_cleanup=callback)
        callback.assert_called_once_with(None, None)

    def test_listener_start_uncertainty_retains_endpoint_until_late_target_stops(self):
        callback = Mock()
        listener = Mock()
        failure = RuntimeError('listener thread could not start')
        targets = []
        class AmbiguousThread:
            ident = None
            def __init__(self, target, **kwargs):
                targets.append(target)
            def start(self):
                raise failure
            def is_alive(self):
                return False
        with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=FakeNative()), \
             patch.object(owner, 'Listener', return_value=listener), \
             patch.object(threading, 'Thread', AmbiguousThread), \
             self.assertRaises(owner.NativeCleanupFailure) as caught:
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        self.assertIs(caught.exception.__cause__, failure)
        listener.close.assert_not_called()
        targets[0]()
        listener.accept.assert_not_called()
        listener.close.assert_called_once()
        callback.assert_not_called()

    def test_foreign_debugger_refusal_reconciles_the_same_journal_before_retry(self):
        import local_build
        import run_mixin_fixture_matrix as matrix
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            attempt = {'id': A, 'status': 'running'}
            recovery = local_build.initialize_recovery(state, attempt)
            with self.root_owner(native) as control, \
                 patch.object(local_build, 'run_runtime', matrix.run_windows_runtime):
                with self.assertRaisesRegex(RuntimeError, 'authenticated inherited owner'):
                    local_build.run_attempt_step(['unused'], root, {}, state, recovery, attempt, lambda: None)
                self.assertEqual(control.instances, [])
                control.launch.assert_not_called()
            journal = json.loads((state / 'latest-attempt.json').read_text())
            receipt = json.loads((state / journal['active_step']['completion_relative']).read_text())
            self.assertIsNone(receipt['worker_pid'])
            local_build.reconcile_previous(root, state)
            self.assertNotIn('active_step', json.loads((state / 'latest-attempt.json').read_text()))
            native.kernel.IsDebuggerPresent = lambda: False
            instance = Mock()
            instance.run.return_value = (result(), None)
            with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=native), \
                 patch.object(owner, 'Owner', return_value=instance), \
                 patch.object(local_build, 'run_runtime', matrix.run_windows_runtime):
                local_build.run_attempt_step(['retry'], root, {}, state, recovery, attempt, lambda: None)
            self.assertNotIn('active_step', json.loads((state / 'latest-attempt.json').read_text()))


class WindowsListenerContracts(unittest.TestCase):
    class Endpoint:
        def __init__(self, stop):
            self.stop = stop
            self.items = queue.Queue()
            self.entered = threading.Event()
            self.closed = False

        def accept(self):
            self.entered.set()
            while not self.stop.is_set():
                try:
                    value = self.items.get(timeout=0.01)
                except queue.Empty:
                    continue
                if isinstance(value, Exception):
                    raise value
                return value
            return None

        def close(self):
            self.closed = True

    def test_peer_authentication_and_identity_failures_do_not_fail_listener(self):
        supervisor = owner.Owner(FakeNative())
        endpoint = self.Endpoint(supervisor.closed)
        rejected, accepted = Mock(), Mock()
        receiver_started = threading.Event()
        accepted.poll.side_effect = lambda timeout: receiver_started.set() or False
        supervisor.native.pipe_pid = Mock(return_value=101)
        supervisor.authenticated_parent = Mock(return_value=A)
        authenticated = threading.Event()
        def challenge(connection, key):
            if connection.connection is rejected:
                raise owner.AuthenticationError('bad authentication')
            authenticated.set()
        endpoint.items.put(rejected)
        endpoint.items.put(accepted)
        with patch.object(owner, 'Listener', return_value=endpoint), \
             patch.object(owner, 'deliver_challenge', side_effect=challenge), \
             patch.object(owner, 'answer_challenge'):
            supervisor.start_listener()
            try:
                self.assertTrue(authenticated.wait(2), 'listener did not accept the next valid peer')
                self.assertTrue(receiver_started.wait(2), 'valid peer receiver did not start')
                self.assertTrue(supervisor.listener_thread.is_alive())
                self.assertTrue(supervisor.messages.empty())
                self.assertEqual(len(supervisor.receive_threads), 1)
            finally:
                supervisor.close()
        rejected.close.assert_called_once()
        rejected.poll.assert_not_called()
        accepted.close.assert_called_once()
        self.assertFalse(supervisor.listener_thread.is_alive())
        self.assertTrue(endpoint.closed)

    def test_unknown_pid_is_rejected_before_any_authentication_wait(self):
        supervisor = owner.Owner(FakeNative())
        endpoint = self.Endpoint(supervisor.closed)
        rejected, accepted = Mock(), Mock()
        dropped, authenticated, receiver_started = threading.Event(), threading.Event(), threading.Event()
        rejected.close.side_effect = dropped.set
        accepted.poll.side_effect = lambda timeout: receiver_started.set() or False
        supervisor.native.pipe_pid = Mock(side_effect=[999, 101])
        def parent(pid):
            if pid == 999:
                raise ValueError('unowned identity')
            return A
        supervisor.authenticated_parent = Mock(side_effect=parent)
        endpoint.items.put(rejected)
        endpoint.items.put(accepted)
        def challenge(peer, key):
            self.assertIs(peer.connection, accepted)
            authenticated.set()
        with patch.object(owner, 'Listener', return_value=endpoint), \
             patch.object(owner, 'deliver_challenge', side_effect=challenge) as auth, \
             patch.object(owner, 'answer_challenge'):
            supervisor.start_listener()
            try:
                self.assertTrue(dropped.wait(2))
                self.assertTrue(authenticated.wait(2), 'listener did not accept the next valid peer')
                self.assertTrue(receiver_started.wait(2), 'valid peer receiver did not start')
                self.assertEqual(auth.call_count, 1)
                self.assertEqual(len(supervisor.receive_threads), 1)
                rejected.poll.assert_not_called()
                self.assertTrue(supervisor.messages.empty())
            finally:
                supervisor.close()
        rejected.close.assert_called_once()
        accepted.close.assert_called_once()

    def test_listening_endpoint_failure_still_fails_owner(self):
        supervisor = owner.Owner(FakeNative())
        endpoint = self.Endpoint(supervisor.closed)
        endpoint.items.put(OSError('listening endpoint failed'))
        with patch.object(owner, 'Listener', return_value=endpoint):
            supervisor.start_listener()
            supervisor.listener_thread.join(2)
            self.assertFalse(supervisor.listener_thread.is_alive())
            with self.assertRaisesRegex(RuntimeError, 'listener failed'):
                supervisor.handle_messages()
            supervisor.close()
            self.assertIsInstance(supervisor.listener_error, OSError)
            self.assertIsNone(supervisor.transport_cleanup_error)

    def test_shutdown_joins_idle_listener_and_closes_late_accepted_connection(self):
        supervisor = owner.Owner(FakeNative())
        endpoint = self.Endpoint(supervisor.closed)
        connection = Mock()
        def accept():
            endpoint.entered.set()
            supervisor.closed.wait(2)
            return connection
        endpoint.accept = accept
        with patch.object(owner, 'Listener', return_value=endpoint):
            supervisor.start_listener()
            self.assertTrue(endpoint.entered.wait(2))
            supervisor.close()
        connection.close.assert_called_once()
        self.assertFalse(supervisor.listener_thread.is_alive())
        self.assertFalse(supervisor.connections)

    def test_listener_retires_spare_after_shutdown_cannot_join_it(self):
        for refused in ('timeout', 'join-error'):
            with self.subTest(refused=refused):
                supervisor = owner.Owner(FakeNative())
                entered, release = threading.Event(), threading.Event()
                endpoint = Mock()
                def accept():
                    entered.set()
                    release.wait()
                    return None
                endpoint.accept.side_effect = accept
                retired_by = []
                endpoint.close.side_effect = lambda: retired_by.append(threading.get_ident())
                with patch.object(owner, 'Listener', return_value=endpoint):
                    supervisor.start_listener()
                thread = supervisor.listener_thread
                try:
                    self.assertTrue(entered.wait(1))
                    with patch.object(owner, 'CONNECT_TIMEOUT', 0), \
                         patch.object(thread, 'join', wraps=thread.join,
                                      side_effect=RuntimeError('join refused') if refused == 'join-error' else None), \
                         self.assertRaises(owner.NativeCleanupFailure) as caught:
                        supervisor.close()
                    endpoint.close.assert_not_called()
                    self.assertTrue(thread.is_alive())
                    release.set()
                    thread.join(2)
                    self.assertFalse(thread.is_alive())
                    endpoint.close.assert_called_once()
                    self.assertEqual(retired_by, [thread.ident])
                    with self.assertRaises(owner.NativeCleanupFailure) as retained:
                        supervisor.finish_ready_scopes()
                    self.assertIs(retained.exception, caught.exception)
                    with self.assertRaises(owner.NativeCleanupFailure):
                        supervisor.close()
                    endpoint.close.assert_called_once()
                finally:
                    release.set()
                    thread.join(2)

    def test_positive_reply_checks_retained_failure_on_its_actual_sender(self):
        supervisor = owner.Owner(FakeNative())
        connection = Mock()
        supervisor.connections.add(connection)
        prepared, release = threading.Event(), threading.Event()
        transport = Mock()
        def prepare(raw):
            prepared.set()
            release.wait(2)
            return transport
        supervisor.native.new_reply = prepare
        failure = owner.NativeCleanupFailure('another native thread start is unconfirmed')
        supervisor.reply(connection, result())
        try:
            self.assertTrue(prepared.wait(1))
            supervisor.retain_transport_failure(failure)
            release.set()
            supervisor.reply_threads[0].join(2)
            self.assertFalse(supervisor.reply_threads[0].is_alive())
            transport.start.assert_not_called()
            transport.finish.assert_not_called()
            transport.close.assert_called_once()
            connection.close.assert_called_once()
            with self.assertRaises(owner.NativeCleanupFailure) as caught:
                supervisor.close()
            self.assertIs(caught.exception, failure)
        finally:
            release.set()
            supervisor.reply_threads[0].join(2)

    def test_retention_does_not_wait_for_an_already_initiated_reply_to_drain(self):
        supervisor = owner.Owner(FakeNative())
        first, second = Mock(), Mock()
        supervisor.connections.update((first, second))
        started, release = threading.Event(), threading.Event()
        transports = [Mock(), Mock()]
        transports[0].finish.side_effect = lambda *args: (started.set(), release.wait(2))
        supervisor.native.new_reply = Mock(side_effect=transports)
        failure = owner.NativeCleanupFailure('later startup failed')
        supervisor.reply(first, result())
        try:
            self.assertTrue(started.wait(1))
            before = time.monotonic()
            supervisor.retain_transport_failure(failure)
            self.assertLess(time.monotonic() - before, 0.2)
            supervisor.reply(second, result(B))
            supervisor.reply_threads[1].join(1)
            self.assertFalse(supervisor.reply_threads[1].is_alive())
            transports[0].start.assert_called_once_with(first)
            transports[1].start.assert_not_called()
            self.assertTrue(supervisor.reply_threads[0].is_alive())
        finally:
            release.set()
            for thread in supervisor.reply_threads:
                thread.join(2)
        with self.assertRaises(owner.NativeCleanupFailure) as caught:
            supervisor.close()
        self.assertIs(caught.exception, failure)

    def test_emergency_failure_and_positive_reply_initiation_have_one_order(self):
        supervisor = owner.Owner(FakeNative())
        first, second = Mock(), Mock()
        supervisor.connections.update((first, second))
        checked, release_check = threading.Event(), threading.Event()
        acquiring, emergency_done = threading.Event(), threading.Event()
        draining, release_drain = threading.Event(), threading.Event()
        starts = []
        transports = [Mock(), Mock()]
        transports[0].start.side_effect = lambda connection: starts.append(supervisor.failed is True)
        transports[0].finish.side_effect = lambda *args: (draining.set(), release_drain.wait(2))
        supervisor.native.new_reply = Mock(side_effect=transports)
        lock = threading.Lock()
        owned_by = []
        class ObservedGate:
            def __enter__(self):
                if threading.current_thread().name == 'controlled-emergency':
                    acquiring.set()
                lock.acquire()
                owned_by.append(threading.get_ident())
            def __exit__(self, *args):
                owned_by.clear()
                lock.release()
        class CheckedFailure:
            def __bool__(self):
                if owned_by != [threading.get_ident()]:
                    raise AssertionError('reply failure check ran outside the transmission gate')
                checked.set()
                if not release_check.wait(2):
                    raise AssertionError('reply gate control was not released')
                return False
        supervisor.transport_failure_lock = ObservedGate()
        supervisor.failed = CheckedFailure()
        def emergency():
            supervisor.emergency_drain()
            emergency_done.set()
        thread = threading.Thread(target=emergency, name='controlled-emergency')
        supervisor.reply(first, result())
        try:
            self.assertTrue(checked.wait(1))
            thread.start()
            self.assertTrue(acquiring.wait(1))
            self.assertFalse(emergency_done.is_set())
            self.assertIsNot(supervisor.failed, True)
            release_check.set()
            self.assertTrue(draining.wait(1))
            self.assertTrue(emergency_done.wait(1))
            self.assertEqual(starts, [False])
            self.assertTrue(supervisor.reply_threads[0].is_alive())
            supervisor.reply(second, result(B))
            supervisor.reply_threads[1].join(1)
            self.assertFalse(supervisor.reply_threads[1].is_alive())
            transports[1].start.assert_not_called()
            transports[1].close.assert_called_once()
        finally:
            release_check.set()
            release_drain.set()
            if thread.ident is not None:
                thread.join(2)
            for sender in supervisor.reply_threads:
                sender.join(2)
        self.assertFalse(thread.is_alive())
        self.assertIs(supervisor.failed, True)
        supervisor.close()

    def test_terminal_reply_disconnect_does_not_suppress_a_later_scope(self):
        for code in (109, 232, 233):
            with self.subTest(winerror=code):
                native = FakeNative()
                supervisor = owner.Owner(native)
                first, second = Mock(), Mock()
                first.fileno.return_value = 76
                supervisor.connections.update((first, second))
                failure = OSError('controlled disconnected peer')
                failure.winerror = code
                transport = owner.PipeReply(native, owner.encode_message(result()),
                    api=SimpleNamespace(WriteFile=Mock(side_effect=failure)))
                ordinary = native.new_reply(owner.encode_message(result(B)))
                native.new_reply = Mock(side_effect=[transport, ordinary])
                supervisor.reply(first, result())
                supervisor.reply_threads[0].join(2)
                self.assertFalse(supervisor.reply_threads[0].is_alive())
                self.assertIsNone(supervisor.transport_cleanup_error)
                self.assertFalse(transport.pending)
                self.assertNotIn(transport, owner.PipeReply.pending_replies)
                self.assertEqual(native.calls.count(('close', 1076)), 1)
                first.close.assert_called_once()
                supervisor.reply(second, result(B))
                supervisor.reply_threads[1].join(2)
                self.assertFalse(supervisor.reply_threads[1].is_alive())
                second.send_bytes.assert_called_once_with(owner.encode_message(result(B)))
                second.close.assert_called_once()
                supervisor.close()

    def test_disconnected_reply_handle_close_failure_still_blocks_other_scopes(self):
        native = FakeNative()
        supervisor = owner.Owner(native)
        first, second = Mock(), Mock()
        first.fileno.return_value = 78
        supervisor.connections.update((first, second))
        failure = OSError('controlled native disconnect')
        failure.winerror = 109
        close_error = OSError('duplicated reply handle cleanup is unknown')
        native.close = Mock(side_effect=close_error)
        transport = owner.PipeReply(native, owner.encode_message(result()),
            api=SimpleNamespace(WriteFile=Mock(side_effect=failure)))
        later = Mock()
        native.new_reply = Mock(side_effect=[transport, later])
        try:
            supervisor.reply(first, result())
            supervisor.reply_threads[0].join(2)
            self.assertFalse(supervisor.reply_threads[0].is_alive())
            retained = supervisor.transport_cleanup_error
            self.assertIsInstance(retained, owner.NativeCleanupFailure)
            self.assertIs(retained.__cause__, close_error)
            supervisor.reply(second, result(B))
            supervisor.reply_threads[1].join(2)
            self.assertFalse(supervisor.reply_threads[1].is_alive())
            later.start.assert_not_called()
            later.close.assert_called_once()
            native.close.assert_called_once_with(1078)
            with self.assertRaises(owner.NativeCleanupFailure) as caught:
                supervisor.close()
            self.assertIs(caught.exception, retained)
        finally:
            # The fake close had no native handle. Real uncertain closure is
            # retained and has no corresponding discharge operation.
            with owner.PipeReply.pending_lock:
                owner.PipeReply.pending_replies.discard(transport)

    def test_reply_initiation_failure_is_retained_before_unlocking_the_gate(self):
        supervisor = owner.Owner(FakeNative())
        connection = Mock()
        supervisor.connections.add(connection)
        transport = Mock()
        failure = OSError('native write initiation failed')
        transport.start.side_effect = failure
        supervisor.native.new_reply = Mock(return_value=transport)
        original = supervisor.transport_failure_lock
        observations = []
        class ObservedGate:
            def __enter__(self):
                original.acquire()
            def __exit__(self, *args):
                observations.append(supervisor.transport_cleanup_error)
                original.release()
        supervisor.transport_failure_lock = ObservedGate()
        supervisor.reply(connection, result())
        supervisor.reply_threads[0].join(2)
        self.assertFalse(supervisor.reply_threads[0].is_alive())
        self.assertIsInstance(observations[0], owner.NativeCleanupFailure)
        self.assertIs(observations[0].__cause__, failure)
        transport.finish.assert_not_called()
        transport.close.assert_called_once()
        with self.assertRaises(owner.NativeCleanupFailure):
            supervisor.close()

    def test_connection_close_is_serialized_between_reply_and_shutdown(self):
        supervisor = owner.Owner(FakeNative())
        connection = Mock()
        entered, release, competing = threading.Event(), threading.Event(), threading.Event()
        class ObservedLock:
            def __init__(self):
                self.lock = threading.Lock()
                self.attempts = 0
            def __enter__(self):
                self.attempts += 1
                if self.attempts == 2:
                    competing.set()
                self.lock.acquire()
            def __exit__(self, *args):
                self.lock.release()
        supervisor.connection_lock = ObservedLock()
        def close():
            entered.set()
            release.wait()
        connection.close.side_effect = close
        supervisor.connections.add(connection)
        first = threading.Thread(target=supervisor.close_connection, args=(connection,))
        second = threading.Thread(target=supervisor.close_connection, args=(connection,))
        first.start()
        try:
            self.assertTrue(entered.wait(2))
            second.start()
            self.assertTrue(competing.wait(2), 'the second close never reached the contested lock')
            connection.close.assert_called_once()
        finally:
            release.set()
            first.join(2)
            if second.ident is not None:
                second.join(2)
        self.assertFalse(first.is_alive() or second.is_alive())
        connection.close.assert_called_once()

    def test_shutdown_closes_connection_and_joins_its_reply_sender(self):
        supervisor = owner.Owner(FakeNative())
        connection = Mock()
        entered, release = threading.Event(), threading.Event()
        def send(raw):
            entered.set()
            release.wait()
        connection.send_bytes.side_effect = send
        connection.close.side_effect = release.set
        supervisor.connections.add(connection)
        supervisor.reply(connection, result())
        try:
            self.assertTrue(entered.wait(2))
            supervisor.close()
            self.assertEqual(len(supervisor.reply_threads), 1)
            self.assertFalse(supervisor.reply_threads[0].is_alive())
            connection.close.assert_called_once()
        finally:
            release.set()
            for thread in supervisor.reply_threads:
                thread.join(2)

    def test_incomplete_reply_sender_shutdown_prevents_cleanup_confirmation(self):
        supervisor = owner.Owner(FakeNative())
        connection = Mock()
        entered, release = threading.Event(), threading.Event()
        def send(raw):
            entered.set()
            release.wait(2)
        connection.send_bytes.side_effect = send
        supervisor.connections.add(connection)
        supervisor.reply(connection, result())
        try:
            self.assertTrue(entered.wait(2))
            with patch.object(owner, 'CONNECT_TIMEOUT', 0.01), \
                 self.assertRaisesRegex(owner.NativeCleanupFailure, 'reply shutdown'):
                supervisor.close()
            self.assertTrue(supervisor.reply_threads[0].is_alive())
            connection.close.assert_called_once()
        finally:
            release.set()
            for thread in supervisor.reply_threads:
                thread.join(2)

    def test_reply_thread_start_failure_closes_connection_without_claiming_thread_cleanup(self):
        supervisor = owner.Owner(FakeNative())
        connection = Mock()
        supervisor.connections.add(connection)
        failure = RuntimeError('reply thread could not start')
        with patch.object(threading.Thread, 'start', side_effect=failure), \
             self.assertRaises(owner.NativeCleanupFailure) as caught:
            supervisor.reply(connection, result())
        self.assertIs(caught.exception.__cause__, failure)
        self.assertEqual(len(supervisor.reply_threads), 1)
        self.assertIsNone(supervisor.reply_threads[0].ident)
        with self.assertRaises(owner.NativeCleanupFailure) as close_failure:
            supervisor.close()
        self.assertIs(close_failure.exception, caught.exception)
        connection.close.assert_called_once()

    def test_listener_that_does_not_stop_prevents_cleanup_confirmation(self):
        supervisor = owner.Owner(FakeNative())
        supervisor.listener_thread = Mock()
        supervisor.listener_thread.is_alive.return_value = True
        with self.assertRaisesRegex(owner.NativeCleanupFailure, 'accept shutdown'):
            supervisor.close()
        supervisor.listener_thread.join.assert_called_once_with(owner.CONNECT_TIMEOUT)

    def test_stalled_authentication_observes_owner_shutdown(self):
        closed = threading.Event()
        connection = Mock()
        connection.poll.side_effect = lambda timeout: closed.set() or False
        with self.assertRaisesRegex(owner.AuthenticationError, 'cancelled'):
            owner.PeerHandshake(connection, closed).recv_bytes(256)
        connection.recv_bytes.assert_not_called()

    def test_pending_native_accept_is_cancelled_and_reaped_before_handle_close(self):
        stop = threading.Event()
        calls = []
        operation = Mock(event=77)
        operation.cancel.side_effect = lambda: calls.append('cancel')
        operation.GetOverlappedResult.side_effect = lambda wait: calls.append('completed') or (0, 995)
        api = SimpleNamespace(PIPE_ACCESS_DUPLEX=3, FILE_FLAG_OVERLAPPED=0x40000000,
            FILE_FLAG_FIRST_PIPE_INSTANCE=0x80000, PIPE_TYPE_MESSAGE=4,
            PIPE_READMODE_MESSAGE=2, PIPE_WAIT=0, PIPE_UNLIMITED_INSTANCES=255, NULL=0,
            CreateNamedPipe=Mock(side_effect=[11, 12]), ConnectNamedPipe=Mock(return_value=operation),
            WaitForMultipleObjects=Mock(side_effect=lambda *args: stop.set() or 258),
            CloseHandle=Mock(side_effect=lambda handle: calls.append(('close', handle))))
        listener = owner.Listener('fixture', stop, api=api)
        self.assertIsNone(listener.accept())
        self.assertEqual(calls, ['cancel', 'completed', ('close', 11)])
        listener.close()
        self.assertEqual(calls[-1], ('close', 12))
        self.assertIsNone(listener.handle)

    def test_active_accept_cleanup_failures_survive_shutdown_and_withhold_receipt(self):
        listener_type = owner.Listener
        for failure in (None, 'cancel', 'drain', 'close'):
            with self.subTest(failure=failure):
                native = FakeNative()
                supervisor = owner.Owner(native)
                entered, terminal = threading.Event(), threading.Event()
                calls = []
                def cancel():
                    calls.append('cancel')
                    if failure == 'cancel':
                        raise OSError('injected cancellation failure')
                def drain(wait):
                    calls.append('drain')
                    if failure == 'drain' and not terminal.is_set():
                        raise OSError('injected drain failure')
                    return (0, 995)
                operation = Mock(event=77)
                operation.cancel.side_effect = cancel
                operation.GetOverlappedResult.side_effect = drain
                def wait(*args):
                    entered.set()
                    if not supervisor.closed.wait(2):
                        raise RuntimeError('owner did not start shutdown')
                    return 258
                def close(handle):
                    calls.append(('close', handle))
                    if failure == 'close' and handle == 11:
                        raise OSError('injected active close failure')
                api = SimpleNamespace(PIPE_ACCESS_DUPLEX=3, FILE_FLAG_OVERLAPPED=0x40000000,
                    FILE_FLAG_FIRST_PIPE_INSTANCE=0x80000, PIPE_TYPE_MESSAGE=4,
                    PIPE_READMODE_MESSAGE=2, PIPE_WAIT=0, PIPE_UNLIMITED_INSTANCES=255, NULL=0,
                    CreateNamedPipe=Mock(side_effect=[11, 12]), ConnectNamedPipe=Mock(return_value=operation),
                    WaitForMultipleObjects=Mock(side_effect=wait), CloseHandle=Mock(side_effect=close))
                def run(*args):
                    supervisor.start_listener()
                    if not entered.wait(2):
                        raise RuntimeError('accept never entered its pending wait')
                    return result(), None
                supervisor.run = run
                callback = Mock()
                try:
                    with patch.object(owner, 'PROCESS_OWNER', None), \
                         patch.object(owner, 'Native', return_value=native), \
                         patch.object(owner, 'Owner', return_value=supervisor), \
                         patch.object(owner, 'Listener', side_effect=lambda address, stop:
                                      listener_type(address, stop, api=api)):
                        if failure is None:
                            self.assertEqual(owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                                             on_cleanup=callback), 0)
                            callback.assert_called_once_with(101, 0)
                        else:
                            with self.assertRaises(owner.NativeCleanupFailure):
                                owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                            callback.assert_not_called()
                            self.assertIsInstance(supervisor.transport_cleanup_error, owner.NativeCleanupFailure)
                    self.assertFalse(supervisor.listener_thread.is_alive())
                    if failure == 'drain':
                        self.assertNotIn(('close', 11), calls)
                        self.assertIsNotNone(supervisor.listener.pending_accept)
                        terminal.set()
                        supervisor.listener.deferred_thread.join(2)
                        self.assertFalse(supervisor.listener.deferred_thread.is_alive())
                        self.assertEqual(calls[-1], ('close', 11))
                    else:
                        self.assertEqual(calls, ['cancel', 'drain', ('close', 11), ('close', 12)])
                finally:
                    terminal.set()
                    thread = getattr(supervisor.listener, 'deferred_thread', None)
                    if thread is not None and thread.ident is not None:
                        thread.join(2)

    def test_pending_accept_peer_disconnect_keeps_listening(self):
        stop = threading.Event()
        first, second = Mock(event=1), Mock(event=2)
        disconnected = OSError('the peer disconnected')
        disconnected.winerror = 232
        first.GetOverlappedResult.side_effect = disconnected
        second.GetOverlappedResult.return_value = (0, 995)
        def wait(handles, all_handles, milliseconds):
            if handles == [2]:
                stop.set()
                return 258
            return 0
        api = SimpleNamespace(PIPE_ACCESS_DUPLEX=3, FILE_FLAG_OVERLAPPED=0x40000000,
            FILE_FLAG_FIRST_PIPE_INSTANCE=0x80000, PIPE_TYPE_MESSAGE=4,
            PIPE_READMODE_MESSAGE=2, PIPE_WAIT=0, PIPE_UNLIMITED_INSTANCES=255, NULL=0,
            CreateNamedPipe=Mock(side_effect=[11, 12, 13]), ConnectNamedPipe=Mock(side_effect=[first, second]),
            WaitForMultipleObjects=Mock(side_effect=wait), CloseHandle=Mock())
        listener = owner.Listener('fixture', stop, api=api)
        self.assertIsNone(listener.accept())
        self.assertEqual(api.ConnectNamedPipe.call_count, 2)
        self.assertEqual([call.args[0] for call in api.CloseHandle.call_args_list], [11, 12])
        listener.close()
        api.CloseHandle.assert_called_with(13)

    def test_all_raised_peer_disconnect_codes_are_terminal_without_hiding_cancel_failure(self):
        for code in (109, 232, 233):
            for cancellation_failed in (False, True):
                with self.subTest(code=code, cancellation_failed=cancellation_failed):
                    error = OSError('peer disconnected')
                    error.winerror = code
                    operation = Mock(event=77)
                    operation.GetOverlappedResult.side_effect = error
                    if cancellation_failed:
                        operation.cancel.side_effect = OSError('cancellation outcome unknown')
                    listener = owner.Listener.__new__(owner.Listener)
                    listener.pending_accept = (11, operation)
                    listener.stop = threading.Event()
                    if cancellation_failed:
                        with self.assertRaises(owner.NativeCleanupFailure):
                            listener.complete(operation, cancel=True)
                    else:
                        self.assertEqual(listener.complete(operation), (0, code))
                    self.assertIsNone(listener.pending_accept)
                    operation.GetOverlappedResult.assert_called_once_with(False)

    def test_signaled_preconnected_accept_requires_original_event_before_waited_result(self):
        for cancel_failure in (False, True):
            with self.subTest(cancel_failure=cancel_failure):
                operation = Mock(event=77)
                operation.GetOverlappedResult.side_effect = lambda wait: (0, 0 if wait else 996)
                if cancel_failure:
                    operation.cancel.side_effect = OSError('cancellation failed')
                listener = owner.Listener.__new__(owner.Listener)
                listener.pending_accept = (11, operation)
                listener.stop = threading.Event()
                listener.api = SimpleNamespace(WaitForMultipleObjects=Mock(return_value=0))
                if cancel_failure:
                    with self.assertRaises(owner.NativeCleanupFailure):
                        listener.complete(operation, cancel=True)
                else:
                    self.assertEqual(listener.complete(operation), (0, 0))
                listener.api.WaitForMultipleObjects.assert_called_once_with([77], False, 0)
                self.assertEqual([call.args for call in operation.GetOverlappedResult.call_args_list],
                                 [(False,), (True,)])
                self.assertIsNone(listener.pending_accept)

    def test_nonsignaled_or_failed_completion_wait_never_uses_waited_result(self):
        for waited in (258, 1, 0xffffffff):
            with self.subTest(waited=waited):
                operation = Mock(event=77)
                operation.GetOverlappedResult.return_value = (0, 996)
                listener = owner.Listener.__new__(owner.Listener)
                listener.pending_accept = (11, operation)
                listener.api = SimpleNamespace(WaitForMultipleObjects=Mock(return_value=waited))
                if waited == 258:
                    self.assertIsNone(listener.poll_completion(operation))
                else:
                    with self.assertRaises(OSError):
                        listener.poll_completion(operation)
                operation.GetOverlappedResult.assert_called_once_with(False)
                self.assertIs(listener.pending_accept[1], operation)

    def test_shutdown_during_completion_poll_requests_cancellation_before_next_observation(self):
        stop = threading.Event()
        calls = []
        operation = Mock(event=77)
        def observed(wait):
            calls.append(('result', wait))
            if operation.cancel.called:
                return (0, 995)
            stop.set()
            return (0, 996)
        operation.GetOverlappedResult.side_effect = observed
        operation.cancel.side_effect = lambda: calls.append('cancel')
        listener = owner.Listener.__new__(owner.Listener)
        listener.pending_accept = (11, operation)
        listener.stop = stop
        listener.api = SimpleNamespace(WaitForMultipleObjects=Mock(return_value=258))
        self.assertEqual(listener.complete(operation), (0, 995))
        operation.cancel.assert_called_once_with()
        self.assertEqual(calls, [('result', False), 'cancel', ('result', False)])
        self.assertIsNone(listener.pending_accept)

    def test_pending_accept_retains_native_objects_after_failed_cancel_until_terminal_result(self):
        for cancel_failure in (False, True):
            with self.subTest(cancel_failure=cancel_failure):
                stop, completed = threading.Event(), threading.Event()
                clock = [0.0]
                operation = Mock(event=77)
                operation.GetOverlappedResult.side_effect = lambda wait: (0, 995 if completed.is_set() else 996)
                if cancel_failure:
                    operation.cancel.side_effect = OSError('cancel failed while still pending')
                def wait(*args):
                    stop.set()
                    clock[0] += 1
                    return 258
                api = SimpleNamespace(PIPE_ACCESS_DUPLEX=3, FILE_FLAG_OVERLAPPED=0x40000000,
                    FILE_FLAG_FIRST_PIPE_INSTANCE=0x80000, PIPE_TYPE_MESSAGE=4,
                    PIPE_READMODE_MESSAGE=2, PIPE_WAIT=0, PIPE_UNLIMITED_INSTANCES=255, NULL=0,
                    CreateNamedPipe=Mock(side_effect=[11, 12]), ConnectNamedPipe=Mock(return_value=operation),
                    WaitForMultipleObjects=Mock(side_effect=wait), CloseHandle=Mock())
                listener = owner.Listener('fixture', stop, api=api)
                try:
                    with patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]), \
                         self.assertRaises(owner.NativeCleanupFailure):
                        listener.accept()
                    self.assertIs(listener.pending_accept[1], operation)
                    self.assertIn(listener, owner.Listener.pending_listeners)
                    api.CloseHandle.assert_not_called()
                    with self.assertRaisesRegex(owner.NativeCleanupFailure, 'retained pending'):
                        listener.close()
                    api.CloseHandle.assert_called_once_with(12)
                    self.assertTrue(all(call.args == (False,) for call in operation.GetOverlappedResult.call_args_list))
                finally:
                    completed.set()
                    if listener.deferred_thread is not None:
                        listener.deferred_thread.join(2)
                self.assertFalse(listener.deferred_thread.is_alive())
                self.assertIsNone(listener.pending_accept)
                self.assertNotIn(listener, owner.Listener.pending_listeners)
                self.assertEqual([call.args[0] for call in api.CloseHandle.call_args_list], [12, 11])

    def test_replacement_allocation_failure_does_not_erase_closed_root_prelaunch_proof(self):
        native = FakeNative()
        supervisor = owner.Owner(native)
        root_failure = OSError('root job unavailable')
        def create_job():
            supervisor.listener_thread.join(2)
            self.assertFalse(supervisor.listener_thread.is_alive())
            raise root_failure
        native.create_job = create_job
        api = SimpleNamespace(PIPE_ACCESS_DUPLEX=3, FILE_FLAG_OVERLAPPED=0x40000000,
            FILE_FLAG_FIRST_PIPE_INSTANCE=0x80000, PIPE_TYPE_MESSAGE=4,
            PIPE_READMODE_MESSAGE=2, PIPE_WAIT=0, PIPE_UNLIMITED_INSTANCES=255, NULL=0,
            CreateNamedPipe=Mock(side_effect=[11, OSError('replacement pipe unavailable')]),
            ConnectNamedPipe=Mock(), CloseHandle=Mock())
        listener_type = owner.Listener
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=native), \
             patch.object(owner, 'Owner', return_value=supervisor), \
             patch.object(owner, 'Listener', side_effect=lambda address, stop: listener_type(address, stop, api=api)), \
             self.assertRaises(OSError) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(caught.exception, root_failure)
        callback.assert_called_once_with(None, None)
        api.CloseHandle.assert_called_once_with(11)
        api.ConnectNamedPipe.assert_not_called()
        self.assertIsNone(supervisor.transport_cleanup_error)
        self.assertIsInstance(supervisor.listener_error, OSError)


class PipeReplyContracts(unittest.TestCase):
    def test_synchronous_reply_disconnect_is_terminal_delivery_failure(self):
        for code in (109, 232, 233):
            with self.subTest(winerror=code):
                native, connection = FakeNative(), Mock()
                connection.fileno.return_value = 76
                failure = OSError('controlled disconnected native pipe')
                failure.winerror = code
                transport = owner.PipeReply(native, b'message', api=SimpleNamespace(
                    WriteFile=Mock(side_effect=failure)))
                try:
                    with self.assertRaises(OSError) as caught:
                        transport.start(connection)
                    self.assertTrue(transport.initiation_confirmed)
                    self.assertFalse(transport.pending)
                    self.assertIsNone(transport.operation)
                    self.assertNotIsInstance(caught.exception, owner.NativeCleanupFailure)
                    self.assertIs(caught.exception.__cause__, failure)
                    retained = Mock()
                    with self.assertRaises(OSError) as observed:
                        transport.finish(threading.Event(), retained)
                    self.assertIs(observed.exception, caught.exception)
                    retained.assert_not_called()
                    transport.close()
                    transport.close()
                    self.assertEqual(native.calls.count(('close', 1076)), 1)
                    self.assertNotIn(transport, owner.PipeReply.pending_replies)
                finally:
                    # This control allocated no native operation. Do not leave
                    # a failed old implementation's synthetic retention alive.
                    with owner.PipeReply.pending_lock:
                        owner.PipeReply.pending_replies.discard(transport)

    def test_unclassified_write_exception_keeps_uncertain_startup_proof(self):
        for code in (None, 5, 109.0):
            with self.subTest(winerror=code):
                native, connection = FakeNative(), Mock()
                connection.fileno.return_value = 77
                failure = OSError('unclassified native write outcome')
                if code is not None:
                    failure.winerror = code
                transport = owner.PipeReply(native, b'x', api=SimpleNamespace(
                    WriteFile=Mock(side_effect=failure)))
                try:
                    with self.assertRaises(OSError) as caught:
                        transport.start(connection)
                    self.assertIs(caught.exception, failure)
                    self.assertFalse(transport.initiation_confirmed)
                    self.assertIsNone(transport.operation)
                    with self.assertRaises(owner.NativeCleanupFailure):
                        transport.finish(threading.Event(), Mock())
                    with self.assertRaises(owner.NativeCleanupFailure):
                        transport.close()
                    self.assertEqual(native.calls.count(('close', 1077)), 1)
                    self.assertIn(transport, owner.PipeReply.pending_replies)
                finally:
                    with owner.PipeReply.pending_lock:
                        owner.PipeReply.pending_replies.discard(transport)

    def test_message_payload_and_original_operation_survive_connection_close(self):
        native = FakeNative()
        raw = owner.encode_message(result())
        connection = Mock()
        connection.fileno.return_value = 71
        operation = Mock()
        operation.GetOverlappedResult.return_value = (len(raw), 0)
        api = SimpleNamespace(WriteFile=Mock(return_value=(operation, 997)))
        transport = owner.PipeReply(native, raw, api=api)
        transport.start(connection)
        self.assertEqual(transport.handle, 1071)
        api.WriteFile.assert_called_once_with(1071, raw, overlapped=True)
        self.assertIs(transport.raw, raw)
        connection.close()
        failure = Mock()
        transport.finish(threading.Event(), failure)
        operation.GetOverlappedResult.assert_called_once_with(False)
        operation.cancel.assert_not_called()
        failure.assert_not_called()
        self.assertNotIn(('close', 1071), native.calls)
        transport.close()
        self.assertEqual(native.calls, [('duplicate', 71), ('close', 1071)])

    def test_cancelled_reply_keeps_buffer_and_handle_until_actual_completion(self):
        native, connection = FakeNative(), Mock()
        connection.fileno.return_value = 72
        raw = b'owned message'
        release, cancelled, stopped = threading.Event(), threading.Event(), threading.Event()
        stopped.set()
        operation = Mock()
        operation.GetOverlappedResult.side_effect = lambda wait: (0, 995) if release.is_set() else (0, 996)
        operation.cancel.side_effect = cancelled.set
        api = SimpleNamespace(WriteFile=Mock(return_value=(operation, 997)))
        transport = owner.PipeReply(native, raw, api=api)
        transport.start(connection)
        errors, retained = [], Mock()
        def finish():
            try:
                transport.finish(stopped, retained)
            except BaseException as error:
                errors.append(error)
            finally:
                transport.close()
        thread = threading.Thread(target=finish)
        thread.start()
        try:
            self.assertTrue(cancelled.wait(1))
            self.assertTrue(thread.is_alive())
            self.assertIs(transport.operation, operation)
            self.assertIs(transport.raw, raw)
            with self.assertRaises(owner.NativeCleanupFailure):
                transport.close()
            self.assertNotIn(('close', 1072), native.calls)
        finally:
            release.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], OSError)
        retained.assert_not_called()
        operation.cancel.assert_called_once()
        self.assertEqual(native.calls.count(('close', 1072)), 1)
        self.assertFalse(transport.pending)

    def test_cancel_or_observation_failure_remains_retained_after_completion(self):
        for phase in ('cancel', 'observation'):
            with self.subTest(phase=phase):
                native, connection = FakeNative(), Mock()
                connection.fileno.return_value = 73
                operation = Mock()
                failure = OSError('native ' + phase + ' failure')
                operation.GetOverlappedResult.side_effect = [
                    failure if phase == 'observation' else (0, 996), (0, 995)]
                if phase == 'cancel':
                    operation.cancel.side_effect = failure
                transport = owner.PipeReply(native, b'message', api=SimpleNamespace(
                    WriteFile=Mock(return_value=(operation, 997))))
                transport.start(connection)
                stopped, retained = threading.Event(), Mock()
                stopped.set()
                with self.assertRaises(OSError):
                    transport.finish(stopped, retained)
                transport.close()
                retained.assert_called_once()
                self.assertIsInstance(retained.call_args.args[0], owner.NativeCleanupFailure)
                self.assertIs(retained.call_args.args[0].__cause__, failure)
                operation.cancel.assert_called_once()
                self.assertEqual(native.calls.count(('close', 1073)), 1)

    def test_known_reply_handle_close_is_attempted_once_and_failure_is_not_hidden(self):
        native, connection = FakeNative(), Mock()
        connection.fileno.return_value = 74
        operation = Mock()
        operation.GetOverlappedResult.return_value = (1, 0)
        transport = owner.PipeReply(native, b'x', api=SimpleNamespace(
            WriteFile=Mock(return_value=(operation, 0))))
        transport.start(connection)
        transport.finish(threading.Event(), Mock())
        failure = OSError('handle close outcome is unknown')
        native.close = Mock(side_effect=failure)
        with self.assertRaises(owner.NativeCleanupFailure) as caught:
            transport.close()
        self.assertIs(caught.exception.__cause__, failure)
        self.assertIsNone(transport.handle)
        transport.close()
        native.close.assert_called_once_with(1074)

    def test_opaque_write_start_does_not_turn_missing_operation_into_empty_proof(self):
        native, connection = FakeNative(), Mock()
        connection.fileno.return_value = 75
        failure = MemoryError('native write entered before its return tuple was available')
        transport = owner.PipeReply(native, b'x', api=SimpleNamespace(
            WriteFile=Mock(side_effect=failure)))
        try:
            with self.assertRaises(MemoryError) as caught:
                transport.start(connection)
            self.assertIs(caught.exception, failure)
            self.assertTrue(transport.initiation_entered)
            self.assertFalse(transport.initiation_confirmed)
            self.assertIsNone(transport.operation)
            with self.assertRaises(owner.NativeCleanupFailure):
                transport.finish(threading.Event(), Mock())
            with self.assertRaises(owner.NativeCleanupFailure):
                transport.close()
            self.assertIn(transport, owner.PipeReply.pending_replies)
            self.assertEqual(native.calls.count(('close', 1075)), 1)
        finally:
            # This fixture acquired no native object. Remove only its retained
            # fake observation; production has no such discharge operation.
            with owner.PipeReply.pending_lock:
                owner.PipeReply.pending_replies.discard(transport)


class WindowsAcquisitionAndGateContracts(unittest.TestCase):
    def test_scope_registration_failure_rolls_back_root_and_nested_job_handles(self):
        class FailingInsertion(dict):
            def __setitem__(self, key, value):
                super().__setitem__(key, value)
                raise ValueError('injected registration failure')

        for nested in (False, True):
            for phase in ('construct', 'insert'):
                for close_fails in (False, True):
                    with self.subTest(nested=nested, phase=phase, close_fails=close_fails):
                        native = FakeNative()
                        native.close = Mock(side_effect=OSError('close unconfirmed') if close_fails else None)
                        supervisor = owner.Owner(native, popen=Mock())
                        if nested:
                            supervisor.scopes[A] = owner.Scope(A, {}, (A,), 99)
                        if phase == 'insert':
                            supervisor.scopes = FailingInsertion(supervisor.scopes)
                        spec = owner.request_spec(['worker'], Path.cwd(), {}, 10)
                        fail_scope = patch.object(owner, 'Scope', side_effect=ValueError('construction failed')) \
                            if phase == 'construct' else unittest.mock.patch.object(owner, 'Scope', wraps=owner.Scope)
                        with fail_scope, self.assertRaises(owner.NativeCleanupFailure if close_fails else ValueError):
                            supervisor.launch(B, spec, parent=A if nested else None)
                        native.close.assert_called_once_with(1)
                        self.assertNotIn(B, supervisor.scopes)
                        supervisor.popen.assert_not_called()
                        self.assertFalse(supervisor._launch_attempted)

    def image_native(self):
        native = owner.Native.__new__(owner.Native)
        def set_path(handle, buffer, capacity, flags):
            buffer.value = r'C:\Windows\System32\ntdll.dll'
            return len(buffer.value)
        def set_directory(buffer, capacity):
            buffer.value = r'C:\Windows\System32'
            return len(buffer.value)
        native.kernel = SimpleNamespace(
            GetFinalPathNameByHandleW=Mock(side_effect=set_path),
            GetSystemDirectoryW=Mock(side_effect=set_directory),
            CreateFileW=Mock(return_value=701))
        raw = bytes(synthetic_image())
        native.file_identity = Mock(return_value=(13, 0, 42, len(raw), 19))
        native.image_bytes = Mock(return_value=raw)
        native.close = Mock()
        native.close_origin_profiles = {}
        return native

    def test_native_origin_requires_system_file_identity_and_uses_child_base(self):
        native = self.image_native()
        origin = native.close_origin(902, 0x70000000)
        self.assertEqual(origin['base'], 0x70000000)
        self.assertEqual((origin['begin_rva'], origin['end_rva']), (0x1100, 0x1140))
        self.assertEqual(origin['sha256'], hashlib.sha256(bytes(synthetic_image())).hexdigest())
        self.assertEqual(origin['file_identity'], [13, 0, 42, 0x1000, 19])
        native.image_bytes.assert_called_once_with(902, 0x1000)
        native.close.assert_called_once_with(701)
        self.assertEqual(native.kernel.CreateFileW.call_args.args[0], r'C:\Windows\System32\ntdll.dll')
        native.close.reset_mock()
        # A second child mapping uses its own observed base, never the first's.
        self.assertEqual(native.close_origin(903, 0x50000000)['base'], 0x50000000)
        native.image_bytes.assert_called_once()
        native.close.assert_called_once_with(701)

    def test_matching_dll_basename_cannot_replace_system_file_identity(self):
        native = self.image_native()
        native.file_identity.side_effect = [(13, 0, 42, 0x1000, 19), (13, 0, 43, 0x1000, 19)]
        self.assertIsNone(native.close_origin(902, 0x70000000))
        native.image_bytes.assert_not_called()
        self.assertFalse(native.close_origin_profiles)
        native.close.assert_called_once_with(701)

    def test_each_image_identity_recheck_independently_prevents_range_caching(self):
        before, after = (13, 0, 42, 0x1000, 19), (13, 0, 42, 0x1000, 20)
        for changed_handle in (701, 902):
            with self.subTest(changed_handle=changed_handle):
                native = self.image_native()
                observations = {701: 0, 902: 0}
                def identity(handle):
                    observations[handle] += 1
                    return after if handle == changed_handle and observations[handle] == 2 else before
                native.file_identity.side_effect = identity
                self.assertIsNone(native.close_origin(902, 0x70000000))
                self.assertEqual(observations[changed_handle], 2)
                self.assertFalse(native.close_origin_profiles)
                native.close.assert_called_once_with(701)

    def test_unknown_image_metadata_forwards_but_cleanup_failure_propagates(self):
        for failure in (ValueError('unsupported image'), OSError('image unavailable')):
            with self.subTest(failure=type(failure).__name__):
                native = self.image_native()
                native.image_bytes.side_effect = failure
                self.assertIsNone(native.close_origin(902, 0x70000000))
                native.close.assert_called_once_with(701)
        native = self.image_native()
        native.image_bytes.side_effect = owner.NativeCleanupFailure('mapping did not close')
        with self.assertRaises(owner.NativeCleanupFailure):
            native.close_origin(902, 0x70000000)
        native.close.assert_called_once_with(701)
        native = self.image_native()
        native.close.side_effect = OSError('system file close uncertain')
        with self.assertRaises(owner.NativeCleanupFailure):
            native.close_origin(902, 0x70000000)
        native.close.assert_called_once_with(701)

    def test_image_mapping_cleanup_attempts_both_resources_and_blocks_proof(self):
        for unmap_raises in (False, True):
            with self.subTest(unmap_raises=unmap_raises):
                native = self.image_native()
                native.kernel.CreateFileMappingW = Mock(return_value=801)
                native.kernel.MapViewOfFile = Mock(return_value=901)
                native.kernel.UnmapViewOfFile = Mock(return_value=False,
                    side_effect=OSError('unmap uncertain') if unmap_raises else None)
                native.error = Mock(return_value=OSError('unmap uncertain'))
                with patch.object(ctypes, 'string_at', return_value=b'image'), \
                     self.assertRaises(owner.NativeCleanupFailure):
                    owner.Native.image_bytes(native, 902, 5)
                native.kernel.UnmapViewOfFile.assert_called_once_with(901)
                native.close.assert_called_once_with(801)
        native = self.image_native()
        native.kernel.CreateFileMappingW = Mock(return_value=801)
        native.kernel.MapViewOfFile = Mock(return_value=901)
        native.kernel.UnmapViewOfFile = Mock(return_value=True)
        native.close.side_effect = OSError('mapping handle close uncertain')
        with patch.object(ctypes, 'string_at', return_value=b'image'), \
             self.assertRaises(owner.NativeCleanupFailure):
            owner.Native.image_bytes(native, 902, 5)
        native.kernel.UnmapViewOfFile.assert_called_once_with(901)
        native.close.assert_called_once_with(801)

    def test_failed_source_close_rolls_back_every_transferred_descriptor(self):
        native = FakeNative()
        native.kernel.OpenProcess = Mock(return_value=42)
        native.kernel.GetFileType = Mock(return_value=3)
        native.duplicate = Mock(side_effect=[101, 102])
        failure = OSError('source handle close failed')
        native.close = Mock(side_effect=failure)
        runtime = SimpleNamespace(open_osfhandle=Mock(side_effect=[7, 8]))
        with patch.dict(sys.modules, {'msvcrt': runtime}), patch.object(os, 'O_BINARY', 0, create=True), \
             patch.object(os, 'close') as close, self.assertRaises(owner.NativeCleanupFailure) as caught:
            owner.Native.output_descriptors(native, 123, [1, 2])
        self.assertIs(caught.exception.__cause__, failure)
        self.assertEqual([call.args[0] for call in close.call_args_list], [7, 8])
        native.close.assert_called_once_with(42)

    def test_descriptor_rollback_attempts_every_close_even_if_one_fails(self):
        native = FakeNative()
        native.kernel.OpenProcess = Mock(return_value=42)
        native.kernel.GetFileType = Mock(return_value=3)
        native.duplicate = Mock(side_effect=[101, 102])
        native.close = Mock(side_effect=OSError('source handle close failed'))
        runtime = SimpleNamespace(open_osfhandle=Mock(side_effect=[7, 8]))
        with patch.dict(sys.modules, {'msvcrt': runtime}), patch.object(os, 'O_BINARY', 0, create=True), \
             patch.object(os, 'close', side_effect=[OSError('descriptor close failed'), None]) as close, \
             self.assertRaises(owner.NativeCleanupFailure):
            owner.Native.output_descriptors(native, 123, [1, 2])
        self.assertEqual([call.args[0] for call in close.call_args_list], [7, 8])

    def test_gate_decodes_framed_arguments_and_preserves_unsigned_exit_bits(self):
        class GateExit(BaseException):
            pass
        arguments = ['worker', '\u00e9' * 6000, '', 'with spaces!']
        payload = json.dumps(arguments).encode('ascii')
        for status, expected in ((0, 0), (1, 1), (7, 7), (0x80000000, -2147483648),
                                 (0xc0000005, -1073741819), (0xffffffff, -1)):
            with self.subTest(status=status):
                child = Mock(call=Mock(return_value=status), DEVNULL=subprocess.DEVNULL)
                process = SimpleNamespace(stdin=SimpleNamespace(buffer=io.BytesIO(len(payload).to_bytes(4, 'big') + payload)))
                operating = SimpleNamespace(_exit=Mock(side_effect=GateExit), path=os.path)
                modules = {'json': json, 'os': operating, 'subprocess': child, 'sys': process}
                with self.assertRaises(GateExit):
                    exec(owner.GATED_CHILD, {'__builtins__': {**vars(__import__('builtins')),
                         '__import__': lambda name, *args, **kwargs: modules[name]}})
                child.call.assert_called_once_with(arguments, stdin=subprocess.DEVNULL)
                operating._exit.assert_called_once_with(expected)

        child = Mock(call=Mock(side_effect=OSError('command creation failed')), DEVNULL=subprocess.DEVNULL)
        process = SimpleNamespace(stdin=SimpleNamespace(buffer=io.BytesIO(len(payload).to_bytes(4, 'big') + payload)))
        operating = SimpleNamespace(_exit=Mock(side_effect=GateExit), path=os.path)
        modules = {'json': json, 'os': operating, 'subprocess': child, 'sys': process}
        with self.assertRaises(GateExit):
            exec(owner.GATED_CHILD, {'__builtins__': {**vars(__import__('builtins')),
                 '__import__': lambda name, *args, **kwargs: modules[name]}})
        operating._exit.assert_called_once_with(1)

    def test_large_gate_payload_does_not_block_the_debug_creating_thread(self):
        native = FakeNative()
        process = Mock(pid=101, _handle=101)
        entered, release = threading.Event(), threading.Event()
        def write(value):
            entered.set()
            if not release.wait(2):
                raise AssertionError('the test did not release the gate writer')
        process.stdin.write.side_effect = write
        supervisor = owner.Owner(native, popen=Mock(return_value=process))
        spec = owner.request_spec(['worker', '\u00e9' * 6000], Path.cwd(), {}, 10)
        scope = None
        try:
            scope = supervisor.launch(A, spec)
            self.assertTrue(entered.wait(2))
            self.assertTrue(scope.gate_thread.is_alive())
            self.assertLess(len(subprocess.list2cmdline(supervisor.popen.call_args.args[0])), 32768)
        finally:
            release.set()
            if scope is not None and scope.gate_thread is not None and scope.gate_thread.ident is not None:
                scope.gate_thread.join(2)
        self.assertFalse(scope.gate_thread.is_alive())

    def test_live_output_thread_keeps_cleanup_unconfirmed(self):
        relay = owner.OutputRelay.__new__(owner.OutputRelay)
        relay.writers, relay.threads, relay.stop = [], [Mock()], threading.Event()
        relay.cleanup_errors = queue.Queue()
        relay.delivery_errors = queue.Queue()
        relay.cancellation_errors = queue.Queue()
        relay.io_threads, relay.io_lock = [], threading.Lock()
        relay.threads[0].is_alive.return_value = True
        with patch.object(owner, 'CONNECT_TIMEOUT', 0.01), \
             self.assertRaisesRegex(owner.NativeCleanupFailure, 'output relay cleanup'):
            relay.close()
        self.assertTrue(relay.stop.is_set())

    def test_stopped_relay_reports_incomplete_delivery_separately_from_cleanup(self):
        relay = owner.OutputRelay.__new__(owner.OutputRelay)
        relay.writers, relay.threads, relay.stop = [], [Mock()], threading.Event()
        relay.cleanup_errors = queue.Queue()
        relay.delivery_errors = queue.Queue()
        relay.cancellation_errors = queue.Queue()
        relay.io_threads, relay.io_lock = [], threading.Lock()
        relay.threads[0].is_alive.side_effect = [True, False, False]
        with self.assertRaisesRegex(owner.OutputDeliveryFailure, 'output did not drain'):
            relay.close()
        self.assertTrue(relay.stop.is_set())

    def test_delivered_eof_is_independent_of_a_thread_still_retiring_resources(self):
        for cleanup_error in (None, OSError('retained descriptor close failed')):
            with self.subTest(cleanup_error=cleanup_error):
                relay = owner.OutputRelay.__new__(owner.OutputRelay)
                relay.writers, relay.stop = [], threading.Event()
                relay.cleanup_errors, relay.delivery_errors, relay.cancellation_errors = (
                    queue.Queue(), queue.Queue(), queue.Queue())
                current = {'handle': 201, 'start_entered': True, 'resources_closed': False,
                           'claim_closed': False, 'delivery_complete': True}
                relay.io_threads, relay.io_lock = [current], threading.Lock()
                relay.pending_descriptors = []
                live = [True]
                def join(timeout):
                    if relay.stop.is_set():
                        retired, current['handle'] = current['handle'], None
                        if retired is not None:
                            relay.native.close(retired)
                        current['resources_closed'] = cleanup_error is None
                        if cleanup_error is not None:
                            relay.cleanup_errors.put(cleanup_error)
                        live[0] = False
                thread = SimpleNamespace(ident=101, join=join, is_alive=lambda: live[0])
                relay.threads = [thread]
                relay.native = Mock()
                relay.native.cancel_thread_io.side_effect = OSError('completed delivery must not be cancelled')
                with patch.object(owner, 'OUTPUT_DRAIN_TIMEOUT', 0):
                    if cleanup_error is None:
                        relay.close()
                    else:
                        with self.assertRaises(owner.NativeCleanupFailure) as caught:
                            relay.close()
                        from run_mixin_fixture_matrix import has_output_delivery_failure
                        self.assertFalse(has_output_delivery_failure(caught.exception))
                self.assertFalse(thread.is_alive())
                self.assertTrue(current['delivery_complete'])
                relay.native.cancel_thread_io.assert_not_called()
                relay.native.close.assert_called_once_with(201)

    def test_relay_close_failures_cannot_become_delivery_only_failures(self):
        relay = owner.OutputRelay.__new__(owner.OutputRelay)
        relay.writers, relay.threads, relay.stop = [31, 32], [], threading.Event()
        relay.cleanup_errors = queue.Queue()
        relay.delivery_errors = queue.Queue()
        relay.cancellation_errors = queue.Queue()
        relay.io_threads, relay.io_lock = [], threading.Lock()
        with patch.object(owner.os, 'close', side_effect=[OSError('unknown close'), None]) as close, \
             self.assertRaises(owner.NativeCleanupFailure):
            relay.close()
        self.assertEqual([call.args[0] for call in close.call_args_list], [31, 32])
        self.assertEqual(relay.writers, [])

    def test_relay_reports_io_failures_after_closure_and_drains_a_broken_destination(self):
        class InlineThread:
            ident = 1
            def __init__(self, target, **kwargs):
                self.target = target
            def start(self):
                self.target()
            def join(self, timeout):
                pass
            def is_alive(self):
                return False
        for phase in ('peek', 'read', 'write', 'eof', 'success'):
            with self.subTest(phase=phase):
                failure = OSError('injected ' + phase + ' failure')
                observations = iter([4, 4, None] if phase == 'write' else [4, None])
                def available(handle):
                    if handle == 22:
                        return None
                    if phase == 'peek':
                        raise failure
                    return next(observations)
                def read(descriptor, size):
                    if phase == 'read':
                        raise failure
                    return b'' if phase == 'eof' else b'data'
                def write(descriptor, data):
                    if phase == 'write':
                        raise failure
                    return len(data)
                native = Mock(available_pipe_bytes=Mock(side_effect=available), write_output=Mock(side_effect=write))
                with patch.dict(sys.modules, {'msvcrt': SimpleNamespace(get_osfhandle=lambda fd: fd, setmode=lambda fd, mode: 0)}), \
                     patch.object(owner.os, 'dup', side_effect=[11, 21]), \
                     patch.object(owner.os, 'pipe', side_effect=[(12, 13), (22, 23)]), \
                     patch.object(owner.os, 'read', side_effect=read) as reader, \
                     patch.object(native, 'write_output', side_effect=write) as writer, \
                     patch.object(owner.os, 'close') as close, \
                     patch.object(owner.threading, 'Thread', InlineThread):
                    relay = owner.OutputRelay(native)
                    if phase in ('peek', 'read', 'write'):
                        with self.assertRaises(owner.OutputDeliveryFailure) as caught:
                            relay.close()
                        self.assertIs(caught.exception.__cause__, failure)
                    else:
                        relay.close()
                    self.assertEqual([current['delivery_complete'] for current in relay.io_threads],
                                     [phase in ('eof', 'success'), True])
                    self.assertEqual(sorted(call.args[0] for call in close.call_args_list),
                                     [11, 12, 13, 21, 22, 23])
                    if phase == 'write':
                        self.assertEqual(reader.call_count, 2)
                        self.assertEqual(writer.call_count, 1)


class WindowsOwnershipProtocol(unittest.TestCase):
    def test_messages_reject_duplicates_nonfinite_numbers_and_oversize(self):
        for raw in (b'{"kind":"run","kind":"cancel"}', b'{"timeout":NaN}', b'[]', b''):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                owner.decode_message(raw)
        with patch.object(owner, 'MAX_MESSAGE', 10), self.assertRaises(ValueError):
            owner.encode_message({'message': 'too large'})

    def test_worker_arguments_are_bounded_and_structured(self):
        valid = owner.request_spec(['java', '-Pmessage=R&D'], Path.cwd(), {'A': 'B'}, 10)
        self.assertEqual(valid['command'][-1], '-Pmessage=R&D')
        for timeout in (0, -1, float('inf'), float('nan'), True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                owner.request_spec(['java'], Path.cwd(), {}, timeout)
        with self.assertRaises(ValueError):
            owner.request_spec(['bad\0argument'], Path.cwd(), {}, 10)

    def test_results_require_matching_request_and_explicit_cleanup(self):
        self.assertEqual(owner.validate_result(result(), A), result())
        mutations = ({'identity': B}, {'cleanup_confirmed': False}, {'worker_pid': None},
                     {'returncode': None}, {'worker_pid': True}, {'status': 'running'})
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                owner.validate_result({**result(), **mutation}, A)
        with self.assertRaises(RuntimeError):
            owner.validate_result({'kind': 'rejected', 'cleanup_confirmed': False}, A)

    def test_receipt_callback_follows_cleanup_before_pending_cancellation_is_raised(self):
        cancelled = InterruptedError('requested cancellation')
        native = FakeNative()
        instance = Mock()
        events = []
        instance.run.return_value = (result(status='cancelled', code=1), cancelled)
        instance.close.side_effect = lambda: events.append('closed')
        callback = lambda pid, code: events.append(('receipt', pid, code))
        with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=native), \
             patch.object(owner, 'Owner', return_value=instance), self.assertRaises(InterruptedError) as caught:
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        self.assertIs(caught.exception, cancelled)
        self.assertEqual(events, ['closed', ('receipt', 101, 1)])

    def test_timeout_is_raised_only_after_the_cleanup_callback(self):
        instance = Mock()
        instance.run.return_value = (result(status='timeout', code=1), None)
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=FakeNative()), \
             patch.object(owner, 'Owner', return_value=instance), self.assertRaises(subprocess.TimeoutExpired):
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        callback.assert_called_once_with(101, 1)

    def test_failed_receipt_callback_preserves_independently_observed_output_failure(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        for code in (0, 7):
            with self.subTest(worker_returncode=code):
                delivery = owner.OutputDeliveryFailure('nested output pipe did not drain')
                receipt_error = OSError('cleanup receipt publication failed')
                callback = Mock(side_effect=receipt_error)
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
                     patch.object(owner, 'Native', return_value=FakeNative()), \
                     patch.object(owner, 'nested_request', return_value=(result(code=code), None, delivery)), \
                     self.assertRaises(OSError) as caught:
                    owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
                self.assertIs(caught.exception, receipt_error)
                self.assertIs(caught.exception.output_delivery_error, delivery)
                from run_mixin_fixture_matrix import has_output_delivery_failure
                self.assertTrue(has_output_delivery_failure(caught.exception))
                callback.assert_called_once_with(101, code)

    def test_native_proof_failure_never_calls_receipt_callback(self):
        instance = Mock()
        instance.run.side_effect = RuntimeError('missing original handle')
        instance.emergency_drain.return_value = None
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=FakeNative()), \
             patch.object(owner, 'Owner', return_value=instance), self.assertRaises(RuntimeError):
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        instance.emergency_drain.assert_called_once()
        instance.close.assert_called_once()
        callback.assert_not_called()

    def test_emergency_errors_preserve_the_original_owner_failure_and_cause(self):
        native = FakeNative()
        instance = owner.Owner(native)
        specification = owner.request_spec(['fixture'], Path.cwd(), {}, 10)
        instance.scopes[A] = owner.Scope(A, specification, (A,), native.create_job())
        instance.processes[101] = owner.Process(101, 1101, ())
        original = RuntimeError('original native ownership failure')
        original_cause = OSError('original ownership cause')
        original.__cause__ = original_cause
        emergency_error = OSError('emergency event acquisition failed')
        instance.run = Mock(side_effect=original)
        native.event = Mock(side_effect=emergency_error)
        callback = Mock()
        ticks = []
        def clock():
            ticks.append(True)
            return len(ticks) * owner.CLEANUP_TIMEOUT / 5
        with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=native), \
             patch.object(owner, 'Owner', return_value=instance), \
             patch.object(owner.time, 'monotonic', side_effect=clock), patch.object(owner.time, 'sleep'), \
             self.assertRaises(RuntimeError) as caught:
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        self.assertIs(caught.exception, original)
        self.assertIs(original.__cause__, original_cause)
        self.assertIn(emergency_error, original.emergency_cleanup_error.failures)
        self.assertIn(('terminate', 1101), native.calls)
        self.assertIn(('close', 1101), native.calls)
        callback.assert_not_called()

    def test_final_native_handle_close_error_cannot_publish_receipt(self):
        instance = Mock()
        instance.run.return_value = (result(), None)
        instance.close.side_effect = OSError('native handle closure failed')
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=FakeNative()), \
             patch.object(owner, 'Owner', return_value=instance), self.assertRaises(OSError):
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        callback.assert_not_called()

    def test_primary_owner_failure_survives_both_emergency_and_final_close_errors(self):
        for close_error in (OSError('native final close failed'), owner.OwnerTransportFailure('late listener failed')):
            with self.subTest(error=type(close_error).__name__):
                original = RuntimeError('original owner observation failed')
                cause = OSError('original observation cause')
                original.__cause__ = cause
                emergency = owner.NativeCleanupFailure('emergency stop also failed')
                instance = Mock()
                instance.run.side_effect = original
                instance.emergency_drain.return_value = emergency
                instance.close.side_effect = close_error
                callback = Mock()
                with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=FakeNative()), \
                     patch.object(owner, 'Owner', return_value=instance), self.assertRaises(RuntimeError) as caught:
                    owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
                self.assertIs(caught.exception, original)
                self.assertIs(original.__cause__, cause)
                self.assertIs(original.emergency_cleanup_error, emergency)
                self.assertIs(original.close_error, close_error)
                callback.assert_not_called()

    def test_requested_child_environment_cannot_drop_or_replace_caller_ownership(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        native = FakeNative()
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
             patch.object(owner, 'Native', return_value=native), \
             patch.object(owner, 'nested_request', return_value=(result(), None, None)) as nested, \
             patch.object(owner, 'Owner') as fresh:
            for environment in ({}, {owner.OWNER_ENV: 'untrusted replacement'}):
                owner.supervise(['fixture'], cwd=Path.cwd(), env=environment, timeout=10, on_cleanup=callback)
                self.assertEqual(nested.call_args.args[1], context)
            fresh.assert_not_called()

    def test_foreign_debugger_without_authenticated_owner_is_rejected(self):
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=native), \
             patch.object(owner, 'Owner') as fresh, self.assertRaisesRegex(RuntimeError, 'authenticated inherited owner'):
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        fresh.assert_not_called()
        callback.assert_called_once_with(None, None)

    def test_transport_failure_never_calls_receipt_callback(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
             patch.object(owner, 'Native', return_value=FakeNative()), \
             patch.object(owner, 'nested_request', side_effect=RuntimeError('unacknowledged transport')), \
             self.assertRaises(RuntimeError):
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        callback.assert_not_called()

    def test_inherited_cancellation_before_registration_produces_empty_cleanup(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), patch.object(owner, 'Native') as native, \
             self.assertRaises(InterruptedError):
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10,
                            check_cancellation=Mock(side_effect=InterruptedError('cancel')), on_cleanup=callback)
        callback.assert_called_once_with(None, None)
        native.assert_not_called()

    def test_inherited_pre_registration_cancellation_reconciles_the_same_journal(self):
        import local_build
        import run_mixin_fixture_matrix as matrix
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            attempt = {'id': A, 'status': 'running'}
            recovery = local_build.initialize_recovery(state, attempt)
            with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
                 patch.object(owner, 'Native') as native, \
                 patch.object(local_build, 'run_runtime', matrix.run_windows_runtime), \
                 self.assertRaises(InterruptedError):
                local_build.run_attempt_step(['unused'], root, {}, state, recovery, attempt,
                    Mock(side_effect=InterruptedError('cancel before registration')))
            native.assert_not_called()
            journal = json.loads((state / 'latest-attempt.json').read_text())
            proof = json.loads((state / journal['active_step']['completion_relative']).read_text())
            self.assertIsNone(proof['worker_pid'])
            self.assertIsNone(proof['worker_returncode'])
            local_build.reconcile_previous(root, state)
            self.assertNotIn('active_step', json.loads((state / 'latest-attempt.json').read_text()))

    def test_nested_output_failure_preserves_only_validated_and_fully_closed_cleanup(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        for proof, failure in ((True, owner.OutputDeliveryFailure('delivery incomplete')),
                               (True, owner.NativeCleanupFailure('relay still active')),
                               (False, owner.OutputDeliveryFailure('delivery incomplete'))):
            with self.subTest(proof=proof, failure=type(failure).__name__):
                native = FakeNative()
                native.kernel.IsDebuggerPresent = lambda: True
                native.pipe_pid = Mock(return_value=42)
                connection = Mock()
                connection.poll.return_value = True
                value = result() if proof else {'kind': 'rejected', 'cleanup_confirmed': False}
                connection.recv_bytes.return_value = owner.encode_message(value)
                relay = Mock(handles=[1, 2])
                relay.close.side_effect = failure
                callback = Mock()
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
                     patch.object(owner, 'Native', return_value=native), \
                     patch.object(owner, 'bounded_connection', return_value=connection), \
                     patch.object(owner, 'OutputRelay', return_value=relay), \
                     patch.object(owner.secrets, 'token_hex', return_value=A), \
                     self.assertRaises(type(failure) if proof else RuntimeError) as caught:
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                if not proof:
                    self.assertIs(type(caught.exception), RuntimeError)
                    self.assertEqual(str(caught.exception), 'Windows ownership acknowledgement is absent or unbound')
                    self.assertIs(caught.exception.__cause__, failure)
                    self.assertIs(caught.exception.output_delivery_error, failure)
                if proof and isinstance(failure, owner.OutputDeliveryFailure):
                    callback.assert_called_once_with(101, 0)
                else:
                    callback.assert_not_called()
                connection.close.assert_called_once_with()

    def test_nested_delivery_failure_preserves_worker_terminal_status_and_receipt(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        cases = [('completed', 0, None, owner.OutputDeliveryFailure),
                 ('completed', 7, None, subprocess.CalledProcessError),
                 ('timeout', 1, None, subprocess.TimeoutExpired),
                 ('cancelled', 1, None, InterruptedError),
                 ('failed', None, 'launch refused', OSError)]
        for status, code, error, expected in cases:
            with self.subTest(status=status, code=code):
                native = FakeNative()
                native.kernel.IsDebuggerPresent = lambda: True
                native.pipe_pid = Mock(return_value=42)
                connection = Mock()
                connection.poll.return_value = True
                value = result(status=status, pid=None if error else 101, code=code, error=error)
                connection.recv_bytes.return_value = owner.encode_message(value)
                failure = owner.OutputDeliveryFailure('delivery incomplete')
                relay = Mock(handles=[1, 2])
                relay.close.side_effect = failure
                callback = Mock()
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
                     patch.object(owner, 'Native', return_value=native), \
                     patch.object(owner, 'bounded_connection', return_value=connection), \
                     patch.object(owner, 'OutputRelay', return_value=relay), \
                     patch.object(owner.secrets, 'token_hex', return_value=A), \
                     self.assertRaises(expected) as caught:
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                callback.assert_called_once_with(value['worker_pid'], code)
                if status == 'completed' and code == 0:
                    self.assertIs(caught.exception, failure)
                else:
                    self.assertIs(caught.exception.__cause__, failure)
                if status == 'completed' and code:
                    self.assertEqual(caught.exception.returncode, code)

    def test_caller_cancellation_keeps_delivery_failure_as_secondary_cause(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        cancellation = InterruptedError('caller cancelled')
        failure = owner.OutputDeliveryFailure('delivery incomplete')
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
             patch.object(owner, 'Native', return_value=FakeNative()), \
             patch.object(owner, 'nested_request', return_value=(result(status='timeout', code=1), cancellation, failure)), \
             self.assertRaises(InterruptedError) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(caught.exception, cancellation)
        self.assertIs(caught.exception.__cause__, failure)
        callback.assert_called_once_with(101, 1)

    def test_connection_checkpoint_cancellation_waits_for_late_close_before_empty_receipt(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        for close_fails in (False, True):
            with self.subTest(close_fails=close_fails):
                entered, release = threading.Event(), threading.Event()
                close_entered, close_release, closed = threading.Event(), threading.Event(), threading.Event()
                connection = Mock()
                def close():
                    close_entered.set()
                    if not close_release.wait(3):
                        raise AssertionError('the explicit close-completion barrier was not released')
                    closed.set()
                    if close_fails:
                        raise OSError('late connection close outcome unknown')
                connection.close.side_effect = close
                def connect(*args, **kwargs):
                    entered.set()
                    if not release.wait(3):
                        raise AssertionError('abandonment did not release the late factory')
                    return connection
                cancellation = InterruptedError('cancel while connecting')
                checks, receipts, failures = [], [], []
                def check():
                    checks.append(True)
                    if len(checks) > 1:
                        self.assertTrue(entered.wait(2))
                        raise cancellation
                def callback(pid, code):
                    self.assertTrue(closed.is_set())
                    receipts.append((pid, code))
                native = FakeNative()
                native.kernel.IsDebuggerPresent = lambda: True
                original_join = threading.Thread.join
                def join(thread, timeout=None):
                    if thread.name == 'tprm-owner-connector':
                        # bounded_connection has set abandoned before its join.
                        release.set()
                    return original_join(thread, timeout)
                def run():
                    try:
                        owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                        check_cancellation=check, on_cleanup=callback)
                    except BaseException as error:
                        failures.append(error)
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
                     patch.object(owner, 'Native', return_value=native), \
                     patch.object(owner, 'wait_for_pipe_endpoint'), \
                     patch.object(owner, 'open_pipe_connection', side_effect=connect), \
                     patch.object(owner, 'answer_challenge') as answer, \
                     patch.object(owner, 'deliver_challenge') as deliver, \
                     patch.object(threading.Thread, 'join', new=join):
                    caller = threading.Thread(target=run, daemon=True)
                    caller.start()
                    try:
                        self.assertTrue(close_entered.wait(2))
                        self.assertFalse(closed.is_set())
                        self.assertEqual(receipts, [])
                        self.assertTrue(caller.is_alive())
                    finally:
                        release.set()
                        close_release.set()
                        original_join(caller, 3)
                    self.assertFalse(caller.is_alive())
                    answer.assert_not_called()
                    deliver.assert_not_called()
                self.assertTrue(closed.is_set())
                self.assertEqual(len(failures), 1)
                connection.send_bytes.assert_not_called()
                connection.close.assert_called_once_with()
                if close_fails:
                    self.assertIsInstance(failures[0], owner.NativeCleanupFailure)
                    self.assertEqual(receipts, [])
                else:
                    self.assertIs(failures[0], cancellation)
                    self.assertEqual(receipts, [(None, None)])

    def test_connection_cancellation_with_live_connector_withholds_empty_receipt(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        entered, release, closed = threading.Event(), threading.Event(), threading.Event()
        connection = Mock()
        connection.close.side_effect = closed.set
        def connect(*args, **kwargs):
            entered.set()
            release.wait()
            return connection
        checks = []
        def check():
            checks.append(True)
            if len(checks) > 1:
                self.assertTrue(entered.wait(2))
                raise InterruptedError('cancel stalled connector')
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        callback = Mock()
        try:
            with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
                 patch.object(owner, 'Native', return_value=native), \
                 patch.object(owner, 'wait_for_pipe_endpoint'), \
                 patch.object(owner, 'open_pipe_connection', side_effect=connect), \
                 patch.object(owner, 'CONNECT_TIMEOUT', 0.01), \
                 patch.object(owner.time, 'monotonic', return_value=0.0), \
                 self.assertRaisesRegex(owner.NativeCleanupFailure, 'pre-registration connection'):
                owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                check_cancellation=check, on_cleanup=callback)
            callback.assert_not_called()
            self.assertFalse(closed.is_set())
        finally:
            release.set()
        self.assertTrue(closed.wait(2))
        connection.send_bytes.assert_not_called()

    def test_failed_authentication_closes_retained_connection_and_preserves_failures(self):
        context = {'address': 'fixture', 'key': 'a' * 64, 'pid': 42}
        for stage in ('answer', 'deliver'):
            for close_fails in (False, True):
                with self.subTest(stage=stage, close_fails=close_fails):
                    connection = Mock()
                    failure = owner.AuthenticationError('actual authentication failure')
                    close_error = OSError('native pipe close outcome unknown')
                    if close_fails:
                        connection.close.side_effect = close_error
                    with patch.object(owner, 'wait_for_pipe_endpoint'), \
                         patch.object(owner, 'open_pipe_connection', return_value=connection) as factory, \
                         patch.object(owner, 'answer_challenge', side_effect=failure if stage == 'answer' else None), \
                         patch.object(owner, 'deliver_challenge', side_effect=failure if stage == 'deliver' else None), \
                         self.assertRaises(owner.NativeCleanupFailure if close_fails else RuntimeError) as caught:
                        owner.bounded_connection(context, lambda: None, native=FakeNative())
                    self.assertEqual(factory.call_args.args[1], 'fixture')
                    connection.close.assert_called_once_with()
                    if close_fails:
                        self.assertIs(caught.exception.__cause__.__cause__, close_error)
                        self.assertIs(close_error.__context__, failure)
                    else:
                        self.assertIs(caught.exception.__cause__, failure)

    def test_real_authentication_failure_and_cancellation_close_pipe_before_empty_receipt(self):
        from multiprocessing import Pipe
        from multiprocessing.connection import answer_challenge, deliver_challenge
        client, server = Pipe()
        entered, release = threading.Event(), threading.Event()
        errors, peer_errors, receipts = [], [], []
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': (b'w' * 32).hex(), 'pid': 42}
        def peer():
            try:
                deliver_challenge(server, b'k' * 32)
            except owner.AuthenticationError as error:
                peer_errors.append(error)
        remote = threading.Thread(target=peer, daemon=True)
        remote.start()
        def answer(connection, key):
            class ResponseBarrier:
                def recv_bytes(self, maximum):
                    return connection.recv_bytes(maximum)
                def send_bytes(self, payload):
                    entered.set()
                    self_test.assertTrue(release.wait(2))
                    return connection.send_bytes(payload)
            self_test = self
            try:
                return answer_challenge(ResponseBarrier(), key)
            except owner.AuthenticationError as error:
                errors.append(error)
                raise
        cancellation = InterruptedError('cancel during real authentication')
        checks = []
        def check():
            checks.append(True)
            if len(checks) > 1:
                self.assertTrue(entered.wait(2))
                release.set()
                raise cancellation
        def receipt(pid, code):
            self.assertTrue(client.closed, 'the original connection is still retained by this test')
            receipts.append((pid, code))
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        try:
            with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
                 patch.object(owner, 'Native', return_value=native), \
                 patch.object(owner, 'wait_for_pipe_endpoint'), \
                 patch.object(owner, 'open_pipe_connection', return_value=client) as factory, \
                 patch.object(owner, 'answer_challenge', side_effect=answer), \
                 patch.object(owner, 'OutputRelay') as relay, \
                 self.assertRaises(InterruptedError) as caught:
                owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                check_cancellation=check, on_cleanup=receipt)
            self.assertIs(caught.exception, cancellation)
            self.assertEqual(len(errors), 1)
            self.assertIs(caught.exception.__cause__, errors[0])
            self.assertIsNotNone(errors[0].__traceback__)
            self.assertTrue(client.closed)
            self.assertEqual(receipts, [(None, None)])
            self.assertEqual(factory.call_args.args[1], context['address'])
            relay.assert_not_called()
        finally:
            release.set()
            client.close()
            remote.join(2)
            server.close()
        self.assertFalse(remote.is_alive())
        self.assertEqual(len(peer_errors), 1)

    def test_explicit_preopen_refusal_and_cancellation_prove_no_acquisition(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()
        refusal = OSError('known availability refusal before raw construction')
        refusal.winerror = 2
        def wait(*args):
            entered.set()
            try:
                self.assertTrue(release.wait(2))
                raise refusal
            finally:
                finished.set()
        cancellation = InterruptedError('cancel explicit endpoint wait')
        checks, receipts = [], []
        def check():
            checks.append(True)
            if len(checks) > 1:
                self.assertTrue(entered.wait(2))
                release.set()
                raise cancellation
        def receipt(pid, code):
            self.assertTrue(finished.is_set())
            receipts.append((pid, code))
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        try:
            with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
                 patch.object(owner, 'Native', return_value=native), \
                 patch.object(owner, 'wait_for_pipe_endpoint', side_effect=wait), \
                 patch.object(owner, 'open_pipe_connection') as factory, \
                 patch.object(owner, 'answer_challenge') as answer, \
                 self.assertRaises(InterruptedError) as caught:
                owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                check_cancellation=check, on_cleanup=receipt)
            self.assertIs(caught.exception, cancellation)
            self.assertIs(caught.exception.__cause__, refusal)
            self.assertEqual(receipts, [(None, None)])
            factory.assert_not_called()
            answer.assert_not_called()
        finally:
            release.set()

    def test_explicit_endpoint_wait_uses_short_intervals_and_existing_deadline(self):
        for stop in ('available', 'abandoned', 'deadline'):
            with self.subTest(stop=stop):
                abandoned = threading.Event()
                busy = OSError('all native pipe instances are busy')
                busy.winerror = 121
                api = Mock(ERROR_SEM_TIMEOUT=121, ERROR_PIPE_BUSY=231)
                calls = []
                clock = [0.0]
                def wait(address, milliseconds):
                    calls.append((address, milliseconds))
                    if len(calls) == 1:
                        if stop == 'abandoned':
                            abandoned.set()
                        elif stop == 'deadline':
                            clock[0] = 2.0
                        raise busy
                api.WaitNamedPipe.side_effect = wait
                with patch.dict(sys.modules, {'_winapi': api}), \
                     patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]):
                    if stop == 'deadline':
                        with self.assertRaisesRegex(RuntimeError, 'before pipe acquisition'):
                            owner.wait_for_pipe_endpoint('fixture', 1.0, abandoned)
                    else:
                        owner.wait_for_pipe_endpoint('fixture', 1.0, abandoned)
                self.assertEqual(len(calls), 2 if stop == 'available' else 1)
                self.assertTrue(all(address == 'fixture' and 0 < interval <= 50 for address, interval in calls))

    def test_unknown_raw_connection_failure_during_cancellation_withholds_empty_receipt(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        entered, release = threading.Event(), threading.Event()
        raw_error = OSError('raw construction did not expose its resource outcome')
        raw_error.winerror = 2
        def connect(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(2))
            raise raw_error
        checks = []
        def check():
            checks.append(True)
            if len(checks) > 1:
                self.assertTrue(entered.wait(2))
                release.set()
                raise InterruptedError('cancel raw construction')
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        callback = Mock()
        try:
            with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
                 patch.object(owner, 'Native', return_value=native), \
                 patch.object(owner, 'wait_for_pipe_endpoint'), \
                 patch.object(owner, 'open_pipe_connection', side_effect=connect), \
                 patch.object(owner, 'answer_challenge') as answer, \
                 self.assertRaises(owner.NativeCleanupFailure) as caught:
                owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                check_cancellation=check, on_cleanup=callback)
            callback.assert_not_called()
            answer.assert_not_called()
            self.assertIs(caught.exception.__cause__.__cause__, raw_error)
        finally:
            release.set()

    def test_failed_cancellation_write_still_reads_buffered_cleanup_result(self):
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        native.pipe_pid = Mock(return_value=42)
        connection = Mock()
        attempted, run_sent = threading.Event(), threading.Event()
        def send(raw):
            if owner.decode_message(raw)['kind'] == 'run':
                run_sent.set()
            if owner.decode_message(raw)['kind'] == 'cancel':
                attempted.set()
                raise OSError('owner already sent its result and closed')
        connection.send_bytes.side_effect = send
        connection.poll.side_effect = lambda timeout: attempted.is_set()
        connection.recv_bytes.return_value = owner.encode_message(result())
        relay = Mock(handles=[1, 2])
        context = {'address': 'fixture', 'key': 'a' * 64, 'pid': 42}
        cancellation = InterruptedError('cancel')
        with patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.object(owner, 'OutputRelay', return_value=relay), \
             patch.object(owner.secrets, 'token_hex', return_value=A):
            value, pending, delivery = owner.nested_request(native, context,
                owner.request_spec(['fixture'], Path.cwd(), {}, 10),
                lambda: (_ for _ in ()).throw(cancellation) if run_sent.is_set() else None)
        self.assertTrue(attempted.is_set())
        self.assertEqual(value, result())
        self.assertIs(pending, cancellation)
        self.assertIsNone(delivery)
        connection.recv_bytes.assert_called_once_with(owner.MAX_MESSAGE)

    def test_stalled_connection_has_a_local_bound_and_closes_late_success(self):
        release, closed, entered = threading.Event(), threading.Event(), threading.Event()
        connection = Mock()
        connection.close.side_effect = closed.set
        def connect(*args, **kwargs):
            entered.set()
            release.wait()
            return connection
        context = {'address': 'fixture', 'key': 'a' * 64, 'pid': 42}
        clock = [0.0]
        def check():
            self.assertTrue(entered.wait(2), 'the fake connector never started')
            clock[0] = 20.0
        try:
            with patch.object(owner, 'wait_for_pipe_endpoint'), \
                 patch.object(owner, 'open_pipe_connection', side_effect=connect), \
                 patch.object(owner, 'CONNECT_TIMEOUT', 0.01), \
                 patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]), \
                 self.assertRaisesRegex(owner.NativeCleanupFailure, 'pre-registration connection'):
                owner.bounded_connection(context, check, native=FakeNative())
            self.assertFalse(closed.is_set())
        finally:
            release.set()
        self.assertTrue(closed.wait(2), 'a late connection leaked after timeout')

    def test_pipe_server_identity_is_checked_before_any_launch_request(self):
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        native.pipe_pid = Mock(return_value=99)
        connection = Mock()
        context = {'address': 'fixture', 'key': 'a' * 64, 'pid': 42}
        spec = owner.request_spec(['fixture'], Path.cwd(), {}, 10)
        with patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.object(owner, 'OutputRelay') as relay, self.assertRaises(owner.PreRegistrationFailure) as caught:
            owner.nested_request(native, context, spec, lambda: None)
        self.assertIn('server identity', str(caught.exception.error))
        connection.send_bytes.assert_not_called()
        relay.assert_not_called()

    def test_stalled_authenticated_send_and_receive_have_local_deadlines(self):
        for stalled in ('send', 'receive', 'cancel'):
            with self.subTest(stalled=stalled):
                # An independent process deadline kills a broken implementation
                # even if it stops calling the cancellation checkpoint entirely.
                completed = subprocess.run([sys.executable, __file__, '--stalled-transport-probe', stalled],
                    capture_output=True, text=True, timeout=8)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_owner_response_write_cannot_block_the_debug_creating_thread(self):
        started, release, closed = threading.Event(), threading.Event(), threading.Event()
        connection = Mock()
        def send(raw):
            started.set()
            release.wait(2)
        connection.send_bytes.side_effect = send
        connection.close.side_effect = closed.set
        supervisor = owner.Owner(FakeNative())
        supervisor.connections.add(connection)
        try:
            before = time.monotonic()
            supervisor.reply(connection, result())
            self.assertLess(time.monotonic() - before, 0.2)
            self.assertTrue(started.wait(1))
            self.assertFalse(closed.is_set())
        finally:
            release.set()
        self.assertTrue(closed.wait(1))


def console_probe(directory):
    """Run a real nested request whose output destination is a console buffer."""
    import msvcrt
    native = owner.Native()
    kernel = native.kernel
    kernel.SetStdHandle.argtypes, kernel.SetStdHandle.restype = (owner.DWORD, owner.HANDLE), owner.BOOL
    kernel.GetConsoleMode.argtypes, kernel.GetConsoleMode.restype = (owner.HANDLE, ctypes.POINTER(owner.DWORD)), owner.BOOL
    kernel.ReadConsoleOutputCharacterW.argtypes = (owner.HANDLE, ctypes.c_wchar_p, owner.DWORD,
                                                   owner.DWORD, ctypes.POINTER(owner.DWORD))
    kernel.ReadConsoleOutputCharacterW.restype = owner.BOOL
    marker = 'TPRM_NESTED_CONSOLE_' + directory.name
    descriptor = os.open('CONOUT$', os.O_RDWR | os.O_BINARY)
    try:
        os.dup2(descriptor, 1)
        handle = msvcrt.get_osfhandle(1)
        if not kernel.SetStdHandle(0xfffffff5, handle):
            raise native.error()
        mode = owner.DWORD()
        if not kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            raise native.error()
        nested = ('import os, sys\nfrom pathlib import Path\n'
                  f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                  'import windows_process_owner as owner\n'
                  'environment = dict(os.environ)\n'
                  'environment.pop(owner.OWNER_ENV, None)\n'
                  f'owner.supervise([sys.executable, "-c", {("print(" + repr(marker) + ", flush=True)")!r}], '
                  f'cwd={str(directory)!r}, env=environment, timeout=15)\n')
        receipts = []
        code = owner.supervise([sys.executable, '-c', nested], cwd=directory, env=dict(os.environ),
                               timeout=40, on_cleanup=lambda pid, result: receipts.append((pid, result)))
        text = ctypes.create_unicode_buffer(32768)
        read = owner.DWORD()
        if not kernel.ReadConsoleOutputCharacterW(handle, text, len(text) - 1, 0, ctypes.byref(read)):
            raise native.error()
        observation = {'exit_code': code, 'receipt_count': len(receipts),
                       'console_output_observed': marker in text[:read.value],
                       'destination_is_console': True}
        (directory / 'console-result.json').write_text(json.dumps(observation), encoding='utf-8')
        if code != 0 or len(receipts) != 1 or not observation['console_output_observed']:
            raise RuntimeError('nested Windows output did not reach its original console')
    finally:
        os.close(descriptor)
    return 0


def heap_probe(output):
    """Verify LFH support through independent native heap APIs in a worker."""
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    size = ctypes.c_size_t
    kernel.HeapCreate.argtypes, kernel.HeapCreate.restype = (owner.DWORD, size, size), owner.HANDLE
    kernel.HeapDestroy.argtypes, kernel.HeapDestroy.restype = (owner.HANDLE,), owner.BOOL
    kernel.HeapSetInformation.argtypes = (owner.HANDLE, ctypes.c_int, ctypes.c_void_p, size)
    kernel.HeapSetInformation.restype = owner.BOOL
    kernel.HeapQueryInformation.argtypes = (owner.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                           size, ctypes.POINTER(size))
    kernel.HeapQueryInformation.restype = owner.BOOL
    heap = kernel.HeapCreate(0, 0, 0)
    if not heap:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        compatibility = owner.DWORD(2)  # HeapCompatibilityInformation: LFH
        if not kernel.HeapSetInformation(heap, 0, ctypes.byref(compatibility),
                                         ctypes.sizeof(compatibility)):
            raise ctypes.WinError(ctypes.get_last_error())
        observed = owner.DWORD()
        returned = size()
        if not kernel.HeapQueryInformation(heap, 0, ctypes.byref(observed),
                                           ctypes.sizeof(observed), ctypes.byref(returned)):
            raise ctypes.WinError(ctypes.get_last_error())
        observation = {'heap_compatibility': observed.value,
                       'returned_bytes': returned.value,
                       'no_debug_heap': os.environ.get('_NO_DEBUG_HEAP')}
        output.write_text(json.dumps(observation), encoding='utf-8')
        if observed.value != 2 or returned.value != ctypes.sizeof(observed):
            raise RuntimeError('supervised Windows worker cannot use the normal low-fragmentation heap')
    finally:
        if not kernel.HeapDestroy(heap):
            raise ctypes.WinError(ctypes.get_last_error())
    return 0


def invalid_close_probe(output):
    """Keep the native failure result for debugger-only close notifications."""
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CloseHandle.argtypes, kernel.CloseHandle.restype = (owner.HANDLE,), owner.BOOL
    kernel.CreateEventW.argtypes = (ctypes.c_void_p, owner.BOOL, owner.BOOL, ctypes.c_wchar_p)
    kernel.CreateEventW.restype = owner.HANDLE
    kernel.IsDebuggerPresent.argtypes, kernel.IsDebuggerPresent.restype = (), owner.BOOL
    observation = {'debugger_present': bool(kernel.IsDebuggerPresent())}
    ctypes.set_last_error(0)
    observation['null_handle'] = {
        'result': int(kernel.CloseHandle(owner.HANDLE())),
        'last_error': ctypes.get_last_error(),
    }
    handle = kernel.CreateEventW(None, False, False, None)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    if not kernel.CloseHandle(handle):
        raise ctypes.WinError(ctypes.get_last_error())
    ctypes.set_last_error(0)
    observation['closed_handle'] = {
        'result': int(kernel.CloseHandle(handle)),
        'last_error': ctypes.get_last_error(),
    }
    output.write_text(json.dumps(observation), encoding='utf-8')
    return 0


TARGET_MODULES = frozenset(('ntdll.dll', 'kernel32.dll', 'kernelbase.dll'))
MAX_IMAGE_FILE = 128 * 1024 * 1024
MAX_EXPORTS = 100000


def _pe_image(raw):
    """Parse enough of a bounded PE file for data-only diagnostic evidence."""
    def integer(offset, fmt):
        size = struct.calcsize(fmt)
        if offset < 0 or offset + size > len(raw):
            raise ValueError('PE integer exceeds file bounds')
        return struct.unpack_from(fmt, raw, offset)[0]

    if raw[:2] != b'MZ':
        raise ValueError('image lacks DOS signature')
    pe = integer(0x3c, '<I')
    if raw[pe:pe + 4] != b'PE\0\0':
        raise ValueError('image lacks PE signature')
    machine = integer(pe + 4, '<H')
    count = integer(pe + 6, '<H')
    optional_size = integer(pe + 20, '<H')
    optional = pe + 24
    optional_end = optional + optional_size
    if optional_end > len(raw) or count > 96:
        raise ValueError('PE header exceeds diagnostic bounds')
    magic = integer(optional, '<H')
    if magic not in (0x10b, 0x20b):
        raise ValueError('unsupported PE optional header')
    directory = optional + (96 if magic == 0x10b else 112)
    number_offset = optional + (92 if magic == 0x10b else 108)
    if directory + 8 > optional_end:
        raise ValueError('PE export directory header is truncated')
    image_size = integer(optional + 56, '<I')
    header_size = integer(optional + 60, '<I')
    sections = []
    for index in range(count):
        section = optional_end + 40 * index
        if section + 40 > len(raw):
            raise ValueError('PE section table is truncated')
        virtual_size = integer(section + 8, '<I')
        address = integer(section + 12, '<I')
        raw_size = integer(section + 16, '<I')
        raw_offset = integer(section + 20, '<I')
        sections.append((address, virtual_size, raw_size, raw_offset))

    def file_offset(rva, size=1):
        if rva < 0 or size < 0:
            raise ValueError('negative PE range')
        if rva < header_size and rva + size <= min(header_size, len(raw)):
            return rva
        for address, virtual_size, raw_size, raw_offset in sections:
            delta = rva - address
            if 0 <= delta and delta + size <= raw_size:
                offset = raw_offset + delta
                if offset + size <= len(raw):
                    return offset
        raise ValueError('RVA has no complete on-disk range')

    def rva_integer(rva, fmt):
        return integer(file_offset(rva, struct.calcsize(fmt)), fmt)

    def rva_name(rva):
        start = file_offset(rva)
        end = raw.find(b'\0', start, min(start + 512, len(raw)))
        if end < 0:
            raise ValueError('PE export name exceeds diagnostic bounds')
        return raw[start:end].decode('ascii')

    exports = []
    if integer(number_offset, '<I'):
        export_rva = integer(directory, '<I')
        export_size = integer(directory + 4, '<I')
        if export_rva and export_size:
            export = file_offset(export_rva, 40)
            functions = integer(export + 20, '<I')
            names = integer(export + 24, '<I')
            function_table = integer(export + 28, '<I')
            name_table = integer(export + 32, '<I')
            ordinal_table = integer(export + 36, '<I')
            if max(functions, names) > MAX_EXPORTS:
                raise ValueError('PE exports exceed diagnostic bounds')
            for index in range(names):
                ordinal = rva_integer(ordinal_table + 2 * index, '<H')
                if ordinal >= functions:
                    raise ValueError('PE export ordinal is outside function table')
                address = rva_integer(function_table + 4 * ordinal, '<I')
                name = rva_name(rva_integer(name_table + 4 * index, '<I'))
                exports.append({'name': name, 'rva': address,
                    'forwarded': export_rva <= address < export_rva + export_size})
    return {'machine': machine, 'optional_header_magic': magic,
            'size_of_image': image_size, 'exports': exports,
            'file_offset': file_offset}


def make_origin_observer(native_class, phase_path):
    """Return (Native subclass, observation list, diagnostic-error list).

    All debug events and continuation decisions remain under the original
    supervisor. Failures are recorded and do not suppress the original event.
    Consumers must treat missing native image evidence as unknown origin.
    """
    observations, diagnostics = [], []
    phase_path = Path(phase_path)

    class ObservedNative(native_class):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.origin_modules = {}
            self.origin_ranges = {}
            self.origin_current_event = None
            # Separate function wrappers avoid changing Native's own signatures.
            self.origin_kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            pointer = ctypes.c_void_p
            dword = ctypes.c_uint32
            signatures = {
                'GetFinalPathNameByHandleW': ((pointer, ctypes.c_wchar_p, dword, dword), dword),
                'GetFileSizeEx': ((pointer, ctypes.POINTER(ctypes.c_int64)), ctypes.c_int32),
                'CreateFileMappingW': ((pointer, pointer, dword, dword, dword, ctypes.c_wchar_p), pointer),
                'MapViewOfFile': ((pointer, dword, dword, dword, ctypes.c_size_t), pointer),
                'UnmapViewOfFile': ((pointer,), ctypes.c_int32),
            }
            for name, (arguments, result) in signatures.items():
                function = getattr(self.origin_kernel, name)
                function.argtypes, function.restype = arguments, result

        def origin_error(self, stage, event, error):
            # No paths or environment values are emitted by diagnostic failures.
            diagnostics.append({'stage': stage, 'pid': int(event.pid),
                'event_kind': int(event.kind), 'error_type': type(error).__name__,
                'winerror': getattr(error, 'winerror', None)})

        def origin_image(self, event, info):
            if not info.file:
                return
            duplicate = mapping = view = None
            try:
                duplicate = self.duplicate(info.file)
                kernel = self.origin_kernel
                path_buffer = ctypes.create_unicode_buffer(32768)
                count = kernel.GetFinalPathNameByHandleW(duplicate, path_buffer,
                                                        len(path_buffer), 0)
                if not count or count >= len(path_buffer):
                    raise ctypes.WinError(ctypes.get_last_error())
                basename = path_buffer.value.replace('\\', '/').rsplit('/', 1)[-1].lower()
                if basename not in TARGET_MODULES:
                    return
                length = ctypes.c_int64()
                if not kernel.GetFileSizeEx(duplicate, ctypes.byref(length)):
                    raise ctypes.WinError(ctypes.get_last_error())
                if not 0 < length.value <= MAX_IMAGE_FILE:
                    raise ValueError('image file exceeds diagnostic bounds')
                mapping = kernel.CreateFileMappingW(duplicate, None, 2, 0, 0, None)
                if not mapping:
                    raise ctypes.WinError(ctypes.get_last_error())
                view = kernel.MapViewOfFile(mapping, 4, 0, 0, length.value)
                if not view:
                    raise ctypes.WinError(ctypes.get_last_error())
                raw = ctypes.string_at(view, length.value)
                parsed = _pe_image(raw)
                metadata = {'kind': 'module', 'pid': int(event.pid),
                    'module': basename, 'base': int(info.base or 0),
                    'machine': parsed['machine'],
                    'optional_header_magic': parsed['optional_header_magic'],
                    'size_of_image': parsed['size_of_image'],
                    'file_size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                    'identity_source': 'debug-event duplicated file handle',
                    'address_source': 'debug-event child image base'}
                if basename == 'ntdll.dll':
                    try:
                        metadata['close_dispatcher_structure'] = owner.native_close_range(raw)
                    except ValueError as error:
                        metadata['close_dispatcher_structure'] = {'accepted': False,
                            'reason': str(error)[:200]}
                self.origin_modules[(int(event.pid), metadata['base'])] = (metadata, parsed, raw)
                observations.append(metadata.copy())
            finally:
                if view and not self.origin_kernel.UnmapViewOfFile(view):
                    self.origin_error('unmap-image', event, ctypes.WinError(ctypes.get_last_error()))
                if mapping:
                    try:
                        self.close(mapping)
                    except OSError as error:
                        self.origin_error('close-mapping', event, error)
                if duplicate:
                    try:
                        self.close(duplicate)
                    except OSError as error:
                        self.origin_error('close-duplicate', event, error)

        def origin_exception(self, event):
            info = event.data.exception
            record = info.record
            address = int(record.address or 0)
            try:
                phase = phase_path.read_text(encoding='ascii').strip()
            except (OSError, UnicodeError):
                phase = 'unavailable'
            value = {'kind': 'invalid-handle', 'pid': int(event.pid),
                'tid': int(event.tid), 'phase': phase,
                'first_chance': int(info.first_chance), 'code': int(record.code),
                'flags': int(record.flags), 'address': address,
                'chained_record': int(record.record or 0),
                'parameter_count': int(record.parameter_count),
                'parameters': [int(record.parameters[index])
                               for index in range(min(15, int(record.parameter_count)))],
                'module': None, 'export_proximity_proves_origin': False}
            matching = [profile for (pid, _), profile in self.origin_ranges.items()
                        if pid == int(event.pid) and
                        profile['base'] + profile['begin_rva'] <= address < profile['base'] + profile['end_rva']]
            value['native_dispatcher_identity_verified'] = len(matching) == 1
            value['classification_range'] = matching[0] if len(matching) == 1 else None
            for (pid, base), (metadata, parsed, raw) in self.origin_modules.items():
                if pid != int(event.pid) or not base <= address < base + metadata['size_of_image']:
                    continue
                rva = address - base
                value.update({'module': metadata['module'], 'module_base': base,
                    'module_sha256': metadata['sha256'], 'machine': metadata['machine'],
                    'size_of_image': metadata['size_of_image'], 'rva': rva})
                exports = [entry for entry in parsed['exports'] if not entry['forwarded']]
                preceding = sorted((entry for entry in exports if entry['rva'] <= rva),
                                   key=lambda entry: (-entry['rva'], entry['name']))[:8]
                following = sorted((entry for entry in exports if entry['rva'] > rva),
                                   key=lambda entry: (entry['rva'], entry['name']))[:8]
                value['nearby_exports'] = [dict(entry, exception_delta=rva - entry['rva'])
                                           for entry in preceding + following]
                value['nearby_exports_scope'] = 'proximity only; no function-boundary claim'
                try:
                    start = max(0, rva - 16)
                    offset = parsed['file_offset'](start, 48)
                    value['disk_bytes'] = {'start_rva': start,
                        'hex': raw[offset:offset + 48].hex(),
                        'scope': 'on-disk bytes; not process memory'}
                except ValueError:
                    value['disk_bytes'] = None
                break
            observations.append(value)

        def close_origin(self, image_handle, base):
            profile = super().close_origin(image_handle, base)
            current = self.origin_current_event
            if current is not None:
                self.origin_ranges.pop((int(current.pid), int(base)), None)
                if profile is not None:
                    self.origin_ranges[(int(current.pid), int(base))] = profile
                    observations.append({'kind': 'native-close-origin', 'pid': int(current.pid), **profile})
            return profile

        def continue_event(self, event, status=owner.DBG_CONTINUE):
            super().continue_event(event, status)
            if event.kind == owner.EXCEPTION and event.data.exception.record.code == owner.INVALID_HANDLE:
                observations.append({'kind': 'invalid-handle-continuation', 'pid': int(event.pid),
                    'tid': int(event.tid), 'address': int(event.data.exception.record.address or 0),
                    'first_chance': int(event.data.exception.first_chance), 'status': int(status)})

        def event(self, *args, **kwargs):
            event = super().event(*args, **kwargs)
            if event is None:
                return None
            self.origin_current_event = event
            try:
                if event.kind in (3, 6):
                    self.origin_image(event, event.data.create if event.kind == 3 else event.data.dll)
                elif event.kind == 1 and event.data.exception.record.code == 0xc0000008:
                    self.origin_exception(event)
                elif event.kind == 7:
                    # UNLOAD_DLL_DEBUG_INFO starts with the child image base.
                    base = ctypes.cast(ctypes.byref(event.data),
                                       ctypes.POINTER(ctypes.c_void_p))[0]
                    self.origin_modules.pop((int(event.pid), int(base or 0)), None)
                    self.origin_ranges.pop((int(event.pid), int(base or 0)), None)
                elif event.kind == owner.EXIT_PROCESS:
                    self.origin_ranges = {key: value for key, value in self.origin_ranges.items()
                                          if key[0] != int(event.pid)}
                    self.origin_modules = {key: value for key, value in self.origin_modules.items()
                                           if key[0] != int(event.pid)}
            except Exception as error:
                self.origin_error('observe-event', event, error)
            return event

    return ObservedNative, observations, diagnostics


def invalid_handle_origin_probe(output):
    """Observe actual CloseHandle and application RaiseException separately."""
    native = owner.Native()
    kernel = native.kernel
    class ExceptionPointers(ctypes.Structure):
        _fields_ = [('record', ctypes.POINTER(owner.ExceptionRecord)), ('context', ctypes.c_void_p)]
    handler_type = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.POINTER(ExceptionPointers))
    kernel.AddVectoredExceptionHandler.argtypes = (owner.DWORD, handler_type)
    kernel.AddVectoredExceptionHandler.restype = owner.HANDLE
    kernel.RemoveVectoredExceptionHandler.argtypes = (owner.HANDLE,)
    kernel.RemoveVectoredExceptionHandler.restype = owner.DWORD
    kernel.RaiseException.argtypes = (owner.DWORD, owner.DWORD, owner.DWORD, ctypes.c_void_p)
    kernel.RaiseException.restype = None
    kernel.CreateEventW.argtypes = (ctypes.c_void_p, owner.BOOL, owner.BOOL, ctypes.c_wchar_p)
    kernel.CreateEventW.restype = owner.HANDLE
    phase_file = output.with_suffix('.phase')
    phase = ['initial']
    counts = {}
    @handler_type
    def handler(pointers):
        if pointers.contents.record.contents.code == owner.INVALID_HANDLE:
            counts[phase[0]] = counts.get(phase[0], 0) + 1
            return -1  # EXCEPTION_CONTINUE_EXECUTION from the worker's own handler.
        return 0
    registration = kernel.AddVectoredExceptionHandler(1, handler)
    if not registration:
        raise native.error()
    observations = {'debugger_present': bool(kernel.IsDebuggerPresent()), 'phases': {}}
    try:
        for name in ('close-null', 'close-twice', 'raise-application'):
            phase[0] = name
            phase_file.write_text(name, encoding='ascii')
            ctypes.set_last_error(0)
            if name == 'close-null':
                returned = bool(kernel.CloseHandle(None))
            elif name == 'close-twice':
                handle = kernel.CreateEventW(None, False, False, None)
                if not handle:
                    raise native.error()
                native.close(handle)
                returned = bool(kernel.CloseHandle(handle))
            else:
                kernel.RaiseException(owner.INVALID_HANDLE, 0, 0, None)
                returned = True
            observations['phases'][name] = {'returned': returned,
                'last_error': ctypes.get_last_error(), 'handler_calls': counts.get(name, 0)}
    finally:
        if not kernel.RemoveVectoredExceptionHandler(registration):
            raise native.error()
    observations['application_handler_observed'] = counts.get('raise-application', 0) == 1
    output.write_text(json.dumps(observations, ensure_ascii=True), encoding='ascii')
    return 0


def unhandled_invalid_handle_probe(output):
    """Raise an unhandled native status on a thread without a ctypes call frame."""
    native = owner.Native()
    kernel = native.kernel
    ntdll = ctypes.WinDLL('ntdll', use_last_error=True)
    ntdll.RtlRaiseStatus.argtypes, ntdll.RtlRaiseStatus.restype = (ctypes.c_int32,), None
    kernel.CreateThread.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                                   ctypes.c_void_p, owner.DWORD, ctypes.POINTER(owner.DWORD))
    kernel.CreateThread.restype = owner.HANDLE
    kernel.ResumeThread.argtypes, kernel.ResumeThread.restype = (owner.HANDLE,), owner.DWORD
    kernel.SetErrorMode.argtypes, kernel.SetErrorMode.restype = (owner.DWORD,), owner.DWORD
    kernel.SetErrorMode(2)  # SEM_NOGPFAULTERRORBOX: never await an interactive crash dialog.
    # On the required native AMD64 ABI, the first integer/pointer argument is in
    # RCX and its low 32 bits carry NTSTATUS. RtlRaiseStatus does not return: it
    # raises a noncontinuable exception, with no Python/ctypes handler on this
    # native thread. Exact second-chance evidence below verifies that path.
    address = ctypes.cast(ntdll.RtlRaiseStatus, ctypes.c_void_p).value
    thread_id = owner.DWORD()
    thread = kernel.CreateThread(None, 0, address, owner.INVALID_HANDLE, 4, ctypes.byref(thread_id))
    if not thread:
        raise native.error()
    try:
        witness = {'entry_point': 'RtlRaiseStatus', 'exception_code': owner.INVALID_HANDLE,
                   'pid': os.getpid(), 'tid': thread_id.value, 'before_resume': True,
                   'debugger_present': bool(kernel.IsDebuggerPresent())}
        output.with_suffix('.before-raise.json').write_text(
            json.dumps(witness, ensure_ascii=True), encoding='ascii')
        output.with_suffix('.phase').write_text('native-unhandled-status', encoding='ascii')
        if kernel.ResumeThread(thread) != 1:
            raise native.error()
        waited = kernel.WaitForSingleObject(thread, 10000)
        if waited != 0:
            raise RuntimeError('native unhandled exception did not terminate its process')
        output.write_text('native status thread incorrectly returned\n', encoding='ascii')
        raise RuntimeError('native unhandled status unexpectedly returned')
    finally:
        native.close(thread)


def hold_authentication_response(connection, authkey):
    """Validate the real challenge without sending its prepared response."""
    from multiprocessing.connection import answer_challenge
    observation = {}

    class ResponseHeld(Exception):
        pass

    class ReadChallengeOnly:
        def recv_bytes(self, maximum):
            if observation:
                raise AssertionError('authentication observer read beyond the challenge')
            if not connection.poll(3):
                raise AssertionError('the raw client did not receive an authentication challenge before its deadline')
            challenge = connection.recv_bytes(min(maximum, 256))
            observation['challenge_bytes'] = len(challenge)
            return challenge

        def send_bytes(self, response):
            if not observation.get('challenge_bytes') or not response:
                raise AssertionError('authentication response preceded a valid challenge')
            # answer_challenge has parsed the actual frame and prepared its
            # digest. Intercept before transport I/O so the owner still waits
            # for authentication; no private stdlib protocol constants needed.
            observation['challenge_validated_by_stdlib'] = True
            observation['challenge_response_withheld'] = True
            raise ResponseHeld()

    try:
        answer_challenge(ReadChallengeOnly(), authkey)
    except ResponseHeld:
        return observation
    raise AssertionError('authentication observer unexpectedly completed authentication')


class AuthenticationChallengeControl(unittest.TestCase):
    def test_real_challenge_is_validated_without_sending_its_response(self):
        from multiprocessing import Pipe
        from multiprocessing.connection import deliver_challenge
        client, server = Pipe()
        errors = []
        received = threading.Event()
        def deliver():
            try:
                deliver_challenge(server, b'fixture-key')
                received.set()
            except (EOFError, OSError) as error:
                errors.append(type(error).__name__)
        peer = threading.Thread(target=deliver, daemon=True)
        class ReadOnlyClient:
            poll = client.poll
            recv_bytes = client.recv_bytes
            def send_bytes(self, value):
                raise AssertionError('challenge observer sent an authentication response')
        peer.start()
        try:
            observed = hold_authentication_response(ReadOnlyClient(), b'fixture-key')
            self.assertGreater(observed['challenge_bytes'], 0)
            self.assertTrue(observed['challenge_validated_by_stdlib'])
            self.assertTrue(observed['challenge_response_withheld'])
            self.assertFalse(received.is_set())
        finally:
            client.close()
            peer.join(2)
            server.close()
        self.assertFalse(peer.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertFalse(received.is_set())
        client, server = Pipe()
        try:
            server.send_bytes(b'not-an-authentication-challenge')
            with self.assertRaises((owner.AuthenticationError, AssertionError)):
                hold_authentication_response(client, b'fixture-key')
            self.assertFalse(server.poll(0), 'malformed challenge produced a response')
        finally:
            client.close()
            server.close()


def native_preconnected_pipe_control(address):
    """Connect a real client before the listener issues ConnectNamedPipe."""
    import _winapi
    stop = threading.Event()
    observed = {'client_connected_before_accept': False}

    class ObservedApi:
        def __getattr__(self, name):
            return getattr(_winapi, name)

        def ConnectNamedPipe(self, handle, *, overlapped):
            if not observed['client_connected_before_accept']:
                raise AssertionError('the native client did not connect before accept')
            operation = _winapi.ConnectNamedPipe(handle, overlapped=overlapped)
            observed['preconnected_event_wait'] = _winapi.WaitForMultipleObjects([operation.event], False, 0)
            observed['preconnected_initial_result'] = list(operation.GetOverlappedResult(False))
            if observed['preconnected_event_wait'] != 0:
                raise AssertionError('the preconnected native operation did not signal its original event')
            return operation

    listener = owner.Listener(address, stop, api=ObservedApi())
    client = accepted = None
    try:
        client = owner.Client(address, family='AF_PIPE', authkey=None)
        observed['client_connected_before_accept'] = True
        accepted = listener.accept()
        if accepted is None:
            raise AssertionError('the preconnected client was not accepted')
        client.send_bytes(b'preconnected-pipe-control')
        if not accepted.poll(3) or accepted.recv_bytes(64) != b'preconnected-pipe-control':
            raise AssertionError('the preconnected native pipe did not deliver its control frame')
        observed['preconnected_pipe_accepted'] = True
    finally:
        stop.set()
        try:
            if accepted is not None:
                accepted.close()
        finally:
            try:
                if client is not None:
                    client.close()
            finally:
                listener.close()
    observed['preconnected_resources_closed'] = (client.closed and accepted.closed and
        listener.handle is None and listener.pending_accept is None)
    if not observed['preconnected_resources_closed']:
        raise AssertionError('the preconnected native control left unconfirmed resources')
    return observed


def native_preopen_cancel_probe(context, observed):
    """Observe a real missing-endpoint refusal before raw pipe acquisition."""
    import _winapi
    missing = dict(context)
    missing['address'] = context['address'] + '-absent-' + owner.secrets.token_hex(8)
    original_wait = _winapi.WaitNamedPipe
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    failures, checks, receipts = [], [], []
    cancellation = InterruptedError('native pre-acquisition cancellation')

    def wait(address, milliseconds):
        entered.set()
        if not release.wait(5):
            raise AssertionError('native pre-acquisition cancellation missed its checkpoint')
        try:
            return original_wait(address, milliseconds)
        except OSError as error:
            failures.append(error)
            raise
        finally:
            finished.set()

    def check():
        checks.append(True)
        if len(checks) > 1:
            if not entered.wait(5):
                raise AssertionError('native availability wait did not start')
            release.set()
            raise cancellation

    def receipt(pid, code):
        if not finished.is_set():
            raise AssertionError('empty pre-acquisition receipt preceded native wait completion')
        observed['native_preopen_wait_finished_before_receipt'] = True
        receipts.append((pid, code))

    try:
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(missing)), \
             patch.object(_winapi, 'WaitNamedPipe', side_effect=wait), \
             patch.object(owner, 'open_pipe_connection', side_effect=AssertionError('raw pipe acquisition was entered')) as factory, \
             patch.object(owner, 'OutputRelay', side_effect=AssertionError('a worker registration was reached')) as relay:
            try:
                owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                check_cancellation=check, on_cleanup=receipt)
            except InterruptedError as error:
                if error is not cancellation or len(failures) != 1 or error.__cause__ is not failures[0]:
                    raise AssertionError('native pre-acquisition failure or cancellation causality changed')
                observed['native_preopen_cancellation_preserved'] = True
                observed['native_preopen_error_retained'] = bool(failures[0].__traceback__)
            else:
                raise AssertionError('native pre-acquisition cancellation did not propagate')
            factory.assert_not_called()
            relay.assert_not_called()
        if receipts != [(None, None)] or failures[0].winerror != 2:
            raise AssertionError('native missing-endpoint refusal did not produce one exact empty receipt')
        observed.update(native_preopen_refusal_no_acquisition=True,
            preopen_receipt_count=len(receipts), preopen_winerror=failures[0].winerror)
    finally:
        release.set()


def native_auth_cancel_probe(output):
    """Race a real failed AF_PIPE handshake with cancellation under a debugger."""
    native = owner.Native()
    context = owner.inherited_owner({owner.OWNER_ENV: owner.PROCESS_OWNER})
    if context is None or not native.kernel.IsDebuggerPresent():
        raise AssertionError('the native authentication race requires its actual process owner')
    wrong = dict(context)
    wrong['key'] = ('0' if context['key'][0] != '0' else '1') + context['key'][1:]
    original_open, original_answer = owner.open_pipe_connection, owner.answer_challenge
    connections, failures, receipts = [], [], []
    entered, release = threading.Event(), threading.Event()
    cancellation = InterruptedError('native authentication race cancellation')
    observed = {'native_debugger_present': True}

    def connect(*args, **kwargs):
        connection = original_open(*args, **kwargs)
        if connection is None:
            raise AssertionError('native raw acquisition ended before authentication control')
        connections.append(connection)
        observed['raw_factory_authentication_disabled'] = True
        observed['native_raw_acquisition_owned'] = True
        return connection

    def answer(connection, key):
        class ResponseBarrier:
            def recv_bytes(self, maximum):
                return connection.recv_bytes(maximum)
            def send_bytes(self, payload):
                # answer_challenge has validated the actual server challenge
                # and prepared its response before calling this public method.
                observed['valid_challenge_observed_before_cancellation'] = True
                observed['challenge_response_prepared_by_stdlib'] = True
                entered.set()
                if not release.wait(5):
                    raise AssertionError('native authentication cancellation missed the response barrier')
                return connection.send_bytes(payload)
        try:
            return original_answer(ResponseBarrier(), key)
        except (owner.AuthenticationError, EOFError, OSError) as error:
            failures.append(error)
            raise

    checks = []
    def check():
        checks.append(True)
        if len(checks) > 1:
            if not entered.wait(5):
                raise AssertionError('native authentication protocol did not start')
            release.set()
            raise cancellation

    def receipt(pid, code):
        if len(connections) != 1 or not connections[0].closed:
            raise AssertionError('empty native receipt preceded closing the original retained pipe')
        observed['original_connection_closed_before_receipt'] = True
        receipts.append((pid, code))

    try:
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(wrong)), \
             patch.object(owner, 'open_pipe_connection', side_effect=connect), \
             patch.object(owner, 'answer_challenge', side_effect=answer), \
             patch.object(owner, 'OutputRelay', side_effect=AssertionError('a worker registration was reached')) as relay:
            try:
                owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                check_cancellation=check, on_cleanup=receipt)
            except InterruptedError as error:
                if error is not cancellation or len(failures) != 1 or error.__cause__ is not failures[0]:
                    raise AssertionError('native authentication or cancellation causality changed')
                observed['caller_cancellation_preserved'] = True
                observed['authentication_failure_is_cancellation_cause'] = True
            else:
                raise AssertionError('native authentication cancellation did not propagate')
            relay.assert_not_called()
        if receipts != [(None, None)] or len(connections) != 1 or not connections[0].closed:
            raise AssertionError('native authentication cleanup did not publish one exact empty receipt')
        observed.update(original_connection_retained=True, authentication_failure_retained=bool(failures[0].__traceback__),
            authentication_error_type=type(failures[0]).__name__, protocol_challenge_entered=entered.is_set(),
            receipt_count=len(receipts), no_worker_registration=True)
    finally:
        release.set()
        for connection in connections:
            if not connection.closed:
                connection.close()
    native_preopen_cancel_probe(context, observed)
    missing = dict(context)
    missing['address'] += '-uncancelled-absent-' + owner.secrets.token_hex(8)
    empty_receipts = []
    with patch.object(owner, 'PROCESS_OWNER', json.dumps(missing)), \
         patch.object(owner, 'open_pipe_connection', side_effect=AssertionError('raw acquisition entered')) as factory:
        try:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                on_cleanup=lambda pid, code: empty_receipts.append((pid, code)))
        except OSError as error:
            if error.winerror != 2:
                raise
            observed['native_uncancelled_preopen_refusal_retained'] = bool(error.__traceback__)
            observed['uncancelled_preopen_winerror'] = error.winerror
        else:
            raise AssertionError('the missing native endpoint was accepted')
        factory.assert_not_called()
    if empty_receipts != [(None, None)]:
        raise AssertionError('uncancelled native pre-open refusal lacked its exact empty receipt')
    observed['native_uncancelled_preopen_empty_receipt'] = True
    observed['uncancelled_preopen_receipt_count'] = len(empty_receipts)
    output.write_text(json.dumps(observed, ensure_ascii=True), encoding='ascii')
    return 0


def native_auth_cancel_driver(output):
    """Provide a real debugger owner inside the outer test process deadline."""
    return owner.supervise([sys.executable, __file__, '--native-auth-cancel-probe', str(output)],
                           cwd=ROOT, env=dict(os.environ), timeout=20)


def native_authentication_probe(output):
    """Exercise all pipe handshakes inside an independently timed child process."""
    supervisor = owner.Owner(owner.Native())
    # Permit this test process to reach authentication. Production also checks
    # the retained worker identity before authentication and every request.
    supervisor.authenticated_parent = Mock(return_value=A)
    baseline = {thread.ident for thread in threading.enumerate()
                if thread.name.startswith('tprm-owner-')}
    clients = []
    observation = native_preconnected_pipe_control(supervisor.address + '-preconnected')
    supervisor.start_listener()
    try:
        original_open = owner.open_pipe_connection
        def retained_client(*args, **kwargs):
            connection = original_open(*args, **kwargs)
            clients.append(connection)
            return connection
        with patch.object(owner, 'open_pipe_connection', side_effect=retained_client):
            try:
                wrong_key = bytes([supervisor.key[0] ^ 1]) + supervisor.key[1:]
                owner.bounded_connection({'address': supervisor.address, 'key': wrong_key.hex()}, lambda: None)
            except RuntimeError as error:
                if not isinstance(error, owner.PreRegistrationFailure) or not isinstance(error.__cause__,
                        (owner.AuthenticationError, EOFError, OSError)):
                    raise
                observation['wrong_key_rejected'] = True
                observation['wrong_key_error_type'] = type(error.__cause__).__name__
            else:
                raise AssertionError('the native listener accepted an incorrect authentication key')
        observation['failed_authentication_connection_closed'] = len(clients) == 1 and clients[0].closed
        if not observation['failed_authentication_connection_closed']:
            raise AssertionError('the rejected native authentication pipe was not explicitly closed')
        valid = owner.Client(supervisor.address, family='AF_PIPE', authkey=supervisor.key)
        clients.append(valid)
        valid.close()
        observation['valid_client_closed'] = valid.closed
        if not supervisor.listener_thread.is_alive():
            raise AssertionError('the native listener stopped after a rejected peer')
        supervisor.handle_messages()
        stalled = owner.Client(supervisor.address, family='AF_PIPE', authkey=None)
        clients.append(stalled)
        observation.update(hold_authentication_response(stalled, supervisor.key))
        with supervisor.connection_lock:
            retained = len(supervisor.connections)
        observation['stalled_authentication_reached'] = True
        observation['retained_connections_before_shutdown'] = retained
        observation['listener_alive_before_shutdown'] = supervisor.listener_thread.is_alive()
        if not retained or not observation['listener_alive_before_shutdown']:
            raise AssertionError('the intended stalled peer was not retained at shutdown')
    finally:
        try:
            supervisor.close()
        finally:
            for client in clients:
                if not client.closed:
                    client.close()
    threads = [supervisor.listener_thread, *supervisor.receive_threads, *supervisor.reply_threads]
    observation.update(listener_stopped=not supervisor.listener_thread.is_alive(),
                       listening_handle_closed=supervisor.listener.handle is None,
                       retained_connections_after_shutdown=len(supervisor.connections),
                       transport_cleanup_confirmed=supervisor.transport_cleanup_error is None,
                       all_owned_threads_stopped=all(not thread.is_alive() for thread in threads),
                       all_clients_closed=all(client.closed for client in clients),
                       no_owner_threads_added={thread.ident for thread in threading.enumerate()
                           if thread.name.startswith('tprm-owner-')} == baseline)
    required = ('failed_authentication_connection_closed', 'valid_client_closed', 'stalled_authentication_reached', 'challenge_validated_by_stdlib',
                'challenge_response_withheld', 'listener_stopped',
                'listening_handle_closed', 'transport_cleanup_confirmed', 'all_owned_threads_stopped',
                'all_clients_closed', 'no_owner_threads_added')
    if not all(observation[name] for name in required) or supervisor.connections:
        raise AssertionError('native authentication shutdown left an unconfirmed transport resource')
    output.write_text(json.dumps(observation, ensure_ascii=True), encoding='ascii')
    return 0


def native_output_backpressure_probe(output):
    """Observe real WriteFile cancellation and native handle closure in a timed child."""
    import msvcrt
    native = owner.Native()
    blocked_reader, blocked_writer = os.pipe()
    saved = [os.dup(1), os.dup(2)]
    relay = None
    observation = {}
    cancellations, acquired, closed, write_failures, destination_reads = [], [], [], [], []
    writer_descriptors, writer_closures = [], []
    cancel, thread_handle, close = native.cancel_thread_io, native.current_thread_handle, native.close
    write, read, close_descriptor = native.write_output, os.read, os.close
    def observe_thread():
        handle = thread_handle()
        acquired.append({'handle': handle, 'thread': threading.get_ident()})
        return handle
    def observe_close(handle):
        close(handle)
        closed.append({'handle': handle, 'thread': threading.get_ident()})
    def observe_cancel(handle):
        requested = cancel(handle)
        cancellations.append({'handle': handle, 'requested': requested})
        return requested
    def observe_write(descriptor, data):
        try:
            return write(descriptor, data)
        except OSError as error:
            write_failures.append({'thread': threading.get_ident(), 'winerror': getattr(error, 'winerror', None)})
            raise
    def unread_destination(descriptor, size):
        if descriptor == blocked_reader:
            destination_reads.append(True)
            raise AssertionError('the backpressure destination must remain unread')
        return read(descriptor, size)
    def observe_descriptor_close(descriptor):
        close_descriptor(descriptor)
        if descriptor in writer_descriptors:
            writer_closures.append(descriptor)
    native.current_thread_handle = observe_thread
    native.close = observe_close
    native.cancel_thread_io = observe_cancel
    native.write_output = observe_write
    try:
        query = native.kernel.GetNamedPipeInfo
        query.argtypes = (owner.HANDLE, ctypes.POINTER(owner.DWORD), ctypes.POINTER(owner.DWORD),
                          ctypes.POINTER(owner.DWORD), ctypes.POINTER(owner.DWORD))
        query.restype = owner.BOOL
        capacity = owner.DWORD()
        if not query(msvcrt.get_osfhandle(blocked_writer), None, ctypes.byref(capacity), None, None):
            raise native.error()
        if not 0 < capacity.value <= 1024 * 1024:
            raise AssertionError('unexpected native output pipe capacity')
        with patch.object(os, 'read', side_effect=unread_destination), \
             patch.object(os, 'close', side_effect=observe_descriptor_close):
            try:
                os.dup2(blocked_writer, 1)
                os.dup2(blocked_writer, 2)
                relay = owner.OutputRelay(native)
                writer_descriptors.extend(relay.writers)
            finally:
                os.dup2(saved[0], 1)
                os.dup2(saved[1], 2)
            payload = b'x' * (capacity.value + 1)
            written = os.write(relay.writers[0], payload)
            if written != len(payload):
                raise AssertionError('native backpressure input was not fully written')
            deadline = time.monotonic() + 5
            while native.available_pipe_bytes(msvcrt.get_osfhandle(blocked_reader)) < capacity.value:
                if time.monotonic() >= deadline:
                    raise AssertionError('native destination never filled')
                time.sleep(0.01)
            started = time.monotonic()
            try:
                relay.close()
            except owner.OutputDeliveryFailure:
                observation['delivery_failure_retained'] = True
            else:
                raise AssertionError('a blocked output destination was reported as complete delivery')
        aborted_threads = {row['thread'] for row in write_failures if row['winerror'] == 995}
        cancelled_handles = {row['handle'] for row in cancellations if row['requested'] is True}
        matched = [row for row in acquired if row['thread'] in aborted_threads and row['handle'] in cancelled_handles]
        exact_closure = len(acquired) == 2 and len(closed) == 2 and all(closed.count(row) == 1 for row in acquired)
        exact_writer_closure = len(writer_descriptors) == 2 and len(writer_closures) == 2 and \
            all(writer_closures.count(descriptor) == 1 for descriptor in writer_descriptors)
        observation.update(pipe_capacity=capacity.value, bytes_written=written,
            cancellation_requests=len(cancellations), successful_cancellation_requests=sum(row['requested'] is True for row in cancellations),
            write_operation_aborted_count=sum(row['winerror'] == 995 for row in write_failures),
            write_operation_aborted_winerror=995 if matched else None,
            cancelled_write_matches_original_thread=bool(matched),
            acquired_original_thread_handle_count=len(acquired), successful_original_thread_handle_close_count=len(closed),
            original_thread_handles_closed_exactly_once=exact_closure,
            destination_read_calls=len(destination_reads), destination_remained_unread=not destination_reads,
            elapsed_seconds=time.monotonic() - started,
            all_relay_threads_stopped=all(not thread.is_alive() for thread in relay.threads),
            original_thread_handles_closed=exact_closure,
            retired_thread_handle_slots=all(current['handle'] is None for current in relay.io_threads),
            native_cleanup_errors=relay.cleanup_errors.qsize(), cancellation_request_errors=relay.cancellation_errors.qsize(),
            acquired_writer_descriptor_count=len(writer_descriptors),
            successful_writer_descriptor_close_count=len(writer_closures),
            writer_descriptors_closed_exactly_once=exact_writer_closure,
            retired_writer_descriptor_slots=not relay.writers,
            writer_descriptors_closed=exact_writer_closure)
        required = ('cancelled_write_matches_original_thread', 'original_thread_handles_closed_exactly_once',
                    'destination_remained_unread', 'all_relay_threads_stopped', 'retired_thread_handle_slots',
                    'writer_descriptors_closed', 'writer_descriptors_closed_exactly_once',
                    'retired_writer_descriptor_slots')
        if not all(observation[name] for name in required) or observation['native_cleanup_errors'] or \
                observation['cancellation_request_errors']:
            raise AssertionError('native output cancellation did not prove actual aborted I/O and local cleanup')
    finally:
        os.close(blocked_reader)
        os.close(blocked_writer)
        for descriptor in saved:
            os.close(descriptor)
        if relay is not None:
            relay.stop.set()
            for thread in relay.threads:
                thread.join(2)
    output.write_text(json.dumps(observation, ensure_ascii=True), encoding='ascii')
    return 0


def native_nested_output_mode_worker(path):
    """Send real nested output through a caller-owned text/append descriptor."""
    import msvcrt
    if owner.PROCESS_OWNER is None or not owner.Native().kernel.IsDebuggerPresent():
        raise AssertionError('the output control requires a real inherited debugger owner')
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_TEXT)
    saved = os.dup(1)
    receipts = []
    try:
        os.dup2(descriptor, 1)
        os.lseek(1, 0, os.SEEK_SET)
        payload = b'worker-crlf\r\nworker-lf\n'
        code = owner.supervise([sys.executable, '-I', '-S', '-c',
                               'import sys; sys.stdout.buffer.write(' + repr(payload) + '); sys.stdout.flush()'],
                              cwd=ROOT, env=dict(os.environ), timeout=10,
                              on_cleanup=lambda pid, result: receipts.append((pid, result)))
        original_mode = msvcrt.setmode(1, os.O_TEXT)
        if code != 0 or len(receipts) != 1 or type(receipts[0][0]) is not int or receipts[0][1] != 0:
            raise AssertionError('nested output control lacks its exact worker cleanup proof')
        if original_mode != os.O_TEXT:
            raise AssertionError('the relay changed its caller destination mode')
    finally:
        os.dup2(saved, 1)
        os.close(saved)
        os.close(descriptor)
    path.with_suffix('.proof.json').write_text(json.dumps({'worker_pid': receipts[0][0],
        'worker_returncode': receipts[0][1], 'caller_text_mode_preserved': True}), encoding='ascii')
    return 0


def native_file_output_mode_probe(output):
    """Exercise actual CRT append/text and ordinary seeked destinations."""
    import msvcrt
    native = owner.Native()
    append_path = output.with_suffix('.append.bin')
    seeked_path = output.with_suffix('.seeked.bin')
    prefix, first, other, last = b'prefix:', b'first\r\n', b'peer:', b'last\r\n'
    first_bytes, last_bytes = b'first\r\n', b'last\r\n'
    append_path.write_bytes(prefix)
    seeked_path.write_bytes(b'abcdef')
    append_descriptor = os.open(append_path, os.O_WRONLY | os.O_APPEND | os.O_TEXT)
    seeked_descriptor = os.open(seeked_path, os.O_WRONLY | os.O_BINARY)
    saved = [os.dup(1), os.dup(2)]
    relay, relay_closed = None, False
    observation = {}
    def wait_bytes(path, expected):
        deadline = time.monotonic() + 5
        while True:
            actual = path.read_bytes()
            if actual == expected:
                return actual
            if time.monotonic() >= deadline:
                raise AssertionError('native output bytes differ: ' + actual.hex() + ' != ' + expected.hex())
            time.sleep(0.01)
    try:
        native_types = [native.kernel.GetFileType(msvcrt.get_osfhandle(descriptor))
                        for descriptor in (append_descriptor, seeked_descriptor)]
        if native_types != [1, 1]:
            raise AssertionError('native file output controls did not use disk handles')
        os.lseek(append_descriptor, 0, os.SEEK_SET)
        os.lseek(seeked_descriptor, 2, os.SEEK_SET)
        try:
            os.dup2(append_descriptor, 1)
            os.dup2(seeked_descriptor, 2)
            relay = owner.OutputRelay(native)
        finally:
            os.dup2(saved[0], 1)
            os.dup2(saved[1], 2)
        if os.write(relay.writers[0], first) != len(first):
            raise AssertionError('first append relay input was incomplete')
        wait_bytes(append_path, prefix + first_bytes)
        original_position = os.lseek(append_descriptor, 0, os.SEEK_CUR)
        independent_descriptor = os.open(append_path, os.O_WRONLY | os.O_APPEND | os.O_BINARY)
        try:
            if os.write(independent_descriptor, other) != len(other):
                raise AssertionError('independent append input was incomplete')
        finally:
            os.close(independent_descriptor)
        after_independent = wait_bytes(append_path, prefix + first_bytes + other)
        stale_position = os.lseek(append_descriptor, 0, os.SEEK_CUR)
        if stale_position != original_position or stale_position >= len(after_independent):
            raise AssertionError('independent writer did not leave the retained append position stale')
        if os.write(relay.writers[0], last) != len(last):
            raise AssertionError('second append relay input was incomplete')
        append_bytes = wait_bytes(append_path, prefix + first_bytes + other + last_bytes)
        if os.write(relay.writers[1], b'XY') != 2:
            raise AssertionError('ordinary seeked relay input was incomplete')
        seeked_bytes = wait_bytes(seeked_path, b'abXYef')
        relay.close()
        relay_closed = True
        observation.update(native_file_types=native_types,
            append_prefix_preserved=append_bytes.startswith(prefix),
            append_each_write_at_eof=append_bytes == prefix + first_bytes + other + last_bytes,
            original_append_position_was_stale=stale_position < len(after_independent),
            worker_crlf_preserved=append_bytes.count(b'\r\n') == 2,
            nonappend_current_position_preserved=seeked_bytes == b'abXYef',
            append_write_count=2, independent_write_count=1,
            original_append_position_after_first=original_position,
            append_size_after_independent_write=len(after_independent),
            append_file_hex=append_bytes.hex(), seeked_file_hex=seeked_bytes.hex(),
            all_relay_threads_stopped=all(not thread.is_alive() for thread in relay.threads),
            writer_descriptor_slots_retired=not relay.writers,
            native_cleanup_errors=relay.cleanup_errors.qsize(),
            cancellation_request_errors=relay.cancellation_errors.qsize())
        required = ('append_prefix_preserved', 'append_each_write_at_eof',
                    'original_append_position_was_stale', 'worker_crlf_preserved',
                    'nonappend_current_position_preserved', 'all_relay_threads_stopped',
                    'writer_descriptor_slots_retired')
        if not all(observation[name] for name in required) or observation['native_cleanup_errors'] or \
                observation['cancellation_request_errors']:
            raise AssertionError('native file output did not preserve destination modes and cleanup')
    finally:
        try:
            if relay is not None and not relay_closed:
                relay.close()
        finally:
            for descriptor in (append_descriptor, seeked_descriptor, *saved):
                os.close(descriptor)
    payload = b'worker-crlf\r\nworker-lf\n'
    direct, nested = output.with_suffix('.direct.bin'), output.with_suffix('.nested.bin')
    direct.write_bytes(prefix)
    nested.write_bytes(prefix)
    descriptor = os.open(direct, os.O_WRONLY | os.O_APPEND | os.O_TEXT)
    try:
        # Popen inherits the native handle, not this descriptor's CRT append
        # flag. Set the baseline position explicitly; the relay and nested
        # controls above independently require append from a stale offset.
        os.lseek(descriptor, 0, os.SEEK_END)
        baseline = subprocess.run([sys.executable, '-I', '-S', '-c',
                                   'import sys; sys.stdout.buffer.write(' + repr(payload) + '); sys.stdout.flush()'],
                                  stdout=descriptor, stderr=subprocess.PIPE, timeout=10)
        if baseline.returncode != 0:
            raise AssertionError('direct output control failed: ' + repr(baseline.stderr))
    finally:
        os.close(descriptor)
    code = owner.supervise([sys.executable, __file__, '--native-nested-output-mode-worker', str(nested)],
                          cwd=ROOT, env=dict(os.environ), timeout=20)
    proof = json.loads(nested.with_suffix('.proof.json').read_text(encoding='ascii'))
    if code != 0 or direct.read_bytes() != prefix + payload or nested.read_bytes() != direct.read_bytes():
        raise AssertionError('nested output differs from direct launch bytes')
    observation.update(nested_matches_direct_bytes=True, direct_file_hex=direct.read_bytes().hex(),
                       nested_file_hex=nested.read_bytes().hex(), nested_cleanup_proof=proof)
    output.write_text(json.dumps(observation, ensure_ascii=True), encoding='ascii')
    return 0


class WindowsAdmissionRegressions(unittest.TestCase):
    def context(self):
        return {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}

    def native(self):
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        native.pipe_pid = Mock(return_value=42)
        return native

    def test_connection_close_failure_blocks_a_later_positive_reply_initiation(self):
        supervisor = owner.Owner(self.native())
        original, later = Mock(), Mock()
        supervisor.connections.update((original, later))
        close_error = OSError('native connection close outcome is unconfirmed')
        original.close.side_effect = close_error
        with self.assertRaises(owner.NativeCleanupFailure) as recorded:
            supervisor.close_connection(original)
        self.assertIs(recorded.exception.__cause__, close_error)
        transport = Mock()
        supervisor.native.new_reply = Mock(return_value=transport)
        supervisor.reply(later, result())
        supervisor.reply_threads[0].join(2)
        self.assertFalse(supervisor.reply_threads[0].is_alive())
        transport.start.assert_not_called()
        transport.finish.assert_not_called()
        transport.close.assert_called_once()
        original.close.assert_called_once()
        later.close.assert_called_once()
        with self.assertRaises(owner.NativeCleanupFailure) as scope:
            supervisor.finish_ready_scopes()
        self.assertIs(scope.exception, recorded.exception)
        with self.assertRaises(owner.NativeCleanupFailure) as shutdown:
            supervisor.close()
        self.assertIs(shutdown.exception, recorded.exception)
        original.close.assert_called_once()

    def test_nested_join_refusal_still_closes_relay_and_retains_secondary_failures(self):
        for secondary in ('none', 'relay', 'connection-and-relay', 'delivery', 'connection-and-delivery',
                          'relay-and-delivery', 'connection-relay-and-delivery'):
            with self.subTest(secondary=secondary):
                connection, relay, callback = Mock(), Mock(handles=[31, 32]), Mock()
                join_error = RuntimeError('thread identity published before join became available')
                relay_error = OSError('relay native closure is unconfirmed')
                delivery_error = owner.OutputDeliveryFailure('open output pipe did not drain')
                connection_error = OSError('connection native closure is unconfirmed')
                connection.poll.return_value = True
                connection.recv_bytes.return_value = owner.encode_message(result(A))
                if secondary in ('delivery', 'connection-and-delivery'):
                    relay.close.side_effect = delivery_error
                elif secondary in ('relay-and-delivery', 'connection-relay-and-delivery'):
                    relay_error.output_delivery_error = delivery_error
                    relay.close.side_effect = relay_error
                elif secondary != 'none':
                    relay.close.side_effect = relay_error
                if secondary in ('connection-and-relay', 'connection-and-delivery', 'connection-relay-and-delivery'):
                    connection.close.side_effect = connection_error
                class CompletedUnjoinableExchange:
                    ident = 123
                    def __init__(self, target, **kwargs):
                        self.target = target
                    def start(self):
                        self.target()
                    def join(self, timeout):
                        raise join_error
                    def is_alive(self):
                        return False
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
                     patch.object(owner, 'Native', return_value=self.native()), \
                     patch.object(owner, 'bounded_connection', return_value=connection), \
                     patch.object(owner, 'OutputRelay', return_value=relay), \
                     patch.object(owner.secrets, 'token_hex', return_value=A), \
                     patch.object(owner.threading, 'Thread', CompletedUnjoinableExchange), \
                     self.assertRaises(owner.NativeCleanupFailure) as caught:
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                connection.send_bytes.assert_called_once()
                connection.close.assert_called_once()
                relay.close.assert_called_once()
                callback.assert_not_called()
                self.assertIs(caught.exception.exchange_cleanup_error.__cause__, join_error)
                self.assertIs(caught.exception.__cause__, caught.exception.exchange_cleanup_error)
                self.assertIs(caught.exception.relay_cleanup_error,
                              relay_error if secondary in ('relay', 'connection-and-relay', 'relay-and-delivery',
                                                           'connection-relay-and-delivery') else None)
                self.assertIs(caught.exception.connection_cleanup_error,
                              connection_error if secondary in ('connection-and-relay', 'connection-and-delivery',
                                                                'connection-relay-and-delivery') else None)
                if secondary in ('delivery', 'connection-and-delivery', 'relay-and-delivery',
                                 'connection-relay-and-delivery'):
                    from run_mixin_fixture_matrix import has_output_delivery_failure
                    self.assertIs(caught.exception.output_delivery_error, delivery_error)
                    self.assertTrue(has_output_delivery_failure(caught.exception))

    def test_relay_join_or_observation_refusal_does_not_skip_known_resource_cleanup(self):
        for phase, queued_delivery in (('join', False), ('join', True), ('observation', False), ('observation', True)):
            with self.subTest(phase=phase, queued_delivery=queued_delivery):
                native = self.native()
                native.cancel_thread_io = Mock()
                native.close = Mock()
                failure = RuntimeError('relay thread ' + phase + ' is unconfirmed')
                relay = owner.OutputRelay.__new__(owner.OutputRelay)
                relay.native, relay.stop = native, threading.Event()
                relay.writers = [31, 32]
                relay.cleanup_errors, relay.delivery_errors, relay.cancellation_errors = (
                    queue.Queue(), queue.Queue(), queue.Queue())
                output_error = OSError('independently observed failed output write')
                if queued_delivery:
                    relay.delivery_errors.put(output_error)
                relay.pending_descriptors = [41, 42, None, None]
                unclaimed = {'handle': None, 'start_entered': True, 'resources_closed': False,
                             'claim_closed': False}
                claimed = {'handle': 701, 'start_entered': True, 'resources_closed': False,
                           'claim_closed': False}
                relay.io_threads, relay.io_lock = [unclaimed, claimed], threading.Lock()
                thread = SimpleNamespace(ident=123,
                    join=Mock(side_effect=failure if phase == 'join' else None),
                    is_alive=Mock(side_effect=failure if phase == 'observation' else None,
                                  return_value=True))
                relay.threads = [thread]
                with patch.object(owner.os, 'close') as close, \
                     patch.object(owner, 'CONNECT_TIMEOUT', 0), \
                     self.assertRaises(owner.NativeCleanupFailure) as caught:
                    relay.close()
                self.assertIs(caught.exception.__cause__, failure)
                self.assertTrue(relay.stop.is_set())
                self.assertEqual([call.args[0] for call in close.call_args_list], [31, 32, 41, 42])
                self.assertEqual(relay.writers, [])
                self.assertEqual(relay.pending_descriptors, [])
                self.assertTrue(unclaimed['claim_closed'] and claimed['claim_closed'])
                native.cancel_thread_io.assert_called_once_with(701)
                native.close.assert_not_called()
                self.assertEqual(claimed['handle'], 701)
                self.assertFalse(claimed['resources_closed'])
                from run_mixin_fixture_matrix import has_output_delivery_failure
                self.assertEqual(has_output_delivery_failure(caught.exception),
                                 queued_delivery or phase == 'join')
                if queued_delivery:
                    self.assertIs(caught.exception.output_delivery_error.__cause__, output_error)

    def test_expired_endpoint_success_cannot_enter_raw_acquisition(self):
        class InlineConnector:
            ident = 1
            def __init__(self, target, **kwargs):
                self.target = target
            def start(self):
                self.target()
            def join(self, timeout):
                pass
            def is_alive(self):
                return False
        clock = [0.0]
        def wait(*args):
            clock[0] = owner.CONNECT_TIMEOUT + 1
        with patch.object(owner.threading, 'Thread', InlineConnector), \
             patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]), \
             patch.object(owner, 'wait_for_pipe_endpoint', side_effect=wait), \
             patch.object(owner, 'open_pipe_connection') as factory, \
             patch.object(owner, 'answer_challenge'), patch.object(owner, 'deliver_challenge'), \
             self.assertRaises(owner.PreRegistrationFailure):
            owner.bounded_connection(self.context(), lambda: None, native=self.native())
        factory.assert_not_called()

    def test_raw_busy_retry_uses_the_same_remaining_deadline(self):
        busy = OSError('the available instance was taken before CreateFileW')
        busy.winerror = 231
        native = self.native()
        native.open_pipe_handle = Mock(return_value=(None, busy))
        clock = [0.0]
        def wait(address, deadline, abandoned):
            self.assertEqual(deadline, 1.0)
            clock[0] = 1.0
        with patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]), \
             patch.object(owner, 'wait_for_pipe_endpoint', side_effect=wait) as waiting, \
             self.assertRaises(owner.PreRegistrationFailure):
            owner.open_pipe_connection(native, 'fixture', 1.0, threading.Event(), threading.Lock())
        native.open_pipe_handle.assert_called_once_with('fixture')
        waiting.assert_called_once()

    def test_raw_acquisition_tracks_no_handle_owned_handle_and_uncertain_transfer(self):
        for stage in ('refused', 'configure', 'expired', 'close', 'transfer', 'unknown', 'success'):
            with self.subTest(stage=stage):
                native = self.native()
                error = OSError('native ' + stage)
                error.winerror = 2
                clock = [0.0]
                def opened(address):
                    if stage == 'unknown':
                        raise error
                    if stage == 'expired':
                        clock[0] = 2.0
                    return (None, error) if stage == 'refused' else (701, None)
                native.open_pipe_handle = Mock(side_effect=opened)
                native.configure_pipe = Mock(side_effect=error if stage in ('configure', 'close') else None)
                native.close = Mock(side_effect=OSError('unproved close') if stage == 'close' else None)
                connection = Mock()
                native.pipe_connection = Mock(side_effect=error if stage == 'transfer' else None,
                                              return_value=connection)
                with patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]):
                    if stage == 'success':
                        self.assertIs(owner.open_pipe_connection(native, 'fixture', 1.0,
                            threading.Event(), threading.Lock()), connection)
                    else:
                        expected = owner.NativeCleanupFailure if stage in ('close', 'transfer', 'unknown') else owner.PreRegistrationFailure
                        with self.assertRaises(expected):
                            owner.open_pipe_connection(native, 'fixture', 1.0, threading.Event(), threading.Lock())
                if stage in ('configure', 'expired', 'close'):
                    native.close.assert_called_once_with(701)
                    native.pipe_connection.assert_not_called()
                else:
                    native.close.assert_not_called()
                if stage in ('refused', 'unknown'):
                    native.configure_pipe.assert_not_called()

    def test_native_write_uses_original_crt_destination_and_reports_exact_completion(self):
        native = owner.Native.__new__(owner.Native)
        failure = OSError('native WriteFile completion failed')
        failure.winerror = 995
        native.error = Mock(return_value=failure)
        def write(handle, data, size, written, overlapped):
            self.assertEqual((handle, data, size, overlapped), (701, b'abcd', 4, None))
            written._obj.value = 2
            return True
        native.kernel = SimpleNamespace(WriteFile=Mock(side_effect=write), GetFileType=Mock(return_value=3))
        crt = SimpleNamespace(get_osfhandle=Mock(return_value=701))
        with patch.dict(sys.modules, {'msvcrt': crt}):
            self.assertEqual(native.write_output(31, b'abcd'), 2)
            crt.get_osfhandle.assert_called_once_with(31)
            native.error.assert_not_called()
            native.kernel.WriteFile.side_effect = None
            native.kernel.WriteFile.return_value = False
            with self.assertRaises(OSError) as caught:
                native.write_output(31, b'abcd')
            self.assertIs(caught.exception, failure)
            self.assertEqual(caught.exception.winerror, 995)
            native.error.assert_called_once_with()

    def test_native_write_preserves_crt_file_and_console_modes(self):
        native = owner.Native.__new__(owner.Native)
        crt = SimpleNamespace(get_osfhandle=Mock(return_value=701))
        for kind in (1, 2, 0):
            with self.subTest(kind=kind):
                native.kernel = SimpleNamespace(GetFileType=Mock(return_value=kind), WriteFile=Mock())
                with patch.dict(sys.modules, {'msvcrt': crt}), \
                     patch.object(owner.ctypes, 'get_last_error', return_value=0, create=True), \
                     patch.object(owner.os, 'write', return_value=3) as written:
                    self.assertEqual(native.write_output(31, b'abc\n'), 3)
                written.assert_called_once_with(31, b'abc\n')
                native.kernel.WriteFile.assert_not_called()
        native.kernel.GetFileType.return_value = 0
        failure = OSError('invalid original output handle')
        with patch.dict(sys.modules, {'msvcrt': crt}), \
             patch.object(owner.ctypes, 'get_last_error', return_value=6, create=True), \
             patch.object(owner.ctypes, 'WinError', return_value=failure, create=True), \
             patch.object(owner.os, 'write') as written, self.assertRaises(OSError) as caught:
            native.write_output(31, b'abc')
        self.assertIs(caught.exception, failure)
        written.assert_not_called()

    def test_transport_failure_keeps_original_pipe_cause_and_secondary_delivery_failure(self):
        pipe_error = EOFError('owner pipe disconnected')
        delivery_error = owner.OutputDeliveryFailure('unread output')
        connection, relay = Mock(), Mock(handles=[1, 2])
        connection.send_bytes.side_effect = pipe_error
        relay.close.side_effect = delivery_error
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.object(owner, 'OutputRelay', return_value=relay), \
             self.assertRaisesRegex(RuntimeError, '^Windows owner transport ended without subtree cleanup proof$') as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(type(caught.exception), RuntimeError)
        self.assertIs(caught.exception.__cause__, pipe_error)
        self.assertIs(caught.exception.output_delivery_error, delivery_error)
        callback.assert_not_called()
        connection.close.assert_called_once()
        relay.close.assert_called_once()

    def test_expired_nested_deadline_closes_both_admission_windows(self):
        real_error = RuntimeError
        for phase in ('before-timeout-choice', 'during-timeout-error'):
            with self.subTest(phase=phase):
                clock, checks, entered, targets = [0.0], [], [], []
                expired = 1 + owner.CLEANUP_TIMEOUT + owner.CONNECT_TIMEOUT + 1
                connection, relay, callback = Mock(), Mock(handles=[1, 2]), Mock()
                class ControlledExchange:
                    ident = 1
                    def __init__(self, target, **kwargs):
                        targets.append(target)
                    def start(self):
                        if phase == 'before-timeout-choice':
                            clock[0] = expired
                            entered.append(True)
                            targets[0]()
                    def join(self, timeout):
                        pass
                    def is_alive(self):
                        return False
                def check():
                    checks.append(True)
                    if len(checks) == 3:
                        clock[0] = expired
                def error(message):
                    if message == 'Windows owner did not provide bounded subtree cleanup proof' and \
                            phase == 'during-timeout-error':
                        entered.append(True)
                        targets[0]()
                    return real_error(message)
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
                     patch.object(owner, 'Native', return_value=self.native()), \
                     patch.object(owner, 'bounded_connection', return_value=connection), \
                     patch.object(owner, 'OutputRelay', return_value=relay), \
                     patch.object(owner.threading, 'Thread', ControlledExchange), \
                     patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]), \
                     patch.object(owner, 'RuntimeError', side_effect=error, create=True), \
                     self.assertRaisesRegex(real_error, '^Windows owner did not provide bounded subtree cleanup proof$'):
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                    check_cancellation=check, on_cleanup=callback)
                self.assertEqual(entered, [True])
                connection.send_bytes.assert_not_called()
                connection.close.assert_called_once()
                relay.close.assert_called_once()
                callback.assert_called_once_with(None, None)

    def test_connector_construction_failure_has_no_transport_acquisition(self):
        failure = MemoryError('connector bookkeeping allocation refused')
        callback = Mock()
        native = self.native()
        native.open_pipe_handle = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=native), \
             patch.object(owner.threading, 'Thread', side_effect=failure), \
             self.assertRaises(MemoryError) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(caught.exception, failure)
        callback.assert_called_once_with(None, None)
        native.open_pipe_handle.assert_not_called()

    def test_connector_start_exception_without_target_completion_has_no_empty_proof(self):
        for failure in (RuntimeError('thread start refused or interrupted'), KeyboardInterrupt()):
            with self.subTest(failure=type(failure).__name__):
                targets, waits = [], []
                class AmbiguousConnector:
                    ident = None
                    def __init__(self, target, **kwargs):
                        targets.append(target)
                    def start(self):
                        raise failure
                    def is_alive(self):
                        return False
                    def join(self, timeout):
                        raise AssertionError('an unpublished Python ident cannot prove no native thread')
                def endpoint(address, deadline, abandoned):
                    waits.append(abandoned.is_set())
                callback, native = Mock(), self.native()
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
                     patch.object(owner, 'Native', return_value=native), \
                     patch.object(owner.threading, 'Thread', AmbiguousConnector), \
                     patch.object(owner, 'CONNECT_TIMEOUT', 0), \
                     patch.object(owner, 'wait_for_pipe_endpoint', side_effect=endpoint), \
                     patch.object(owner, 'open_pipe_connection') as opened:
                    with self.assertRaises(owner.NativeCleanupFailure) as caught:
                        owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                    self.assertIs(caught.exception.__cause__, failure)
                    targets[0]()  # A late target must still observe abandonment.
                self.assertEqual(waits, [True])
                opened.assert_not_called()
                callback.assert_not_called()

    def test_connector_start_error_after_actual_target_cleanup_can_publish_empty_proof(self):
        failure = RuntimeError('start interrupted after target completed')
        connection, callback = Mock(), Mock()
        joined = []
        class CompletedConnector:
            ident = 1
            def __init__(self, target, **kwargs):
                self.target = target
            def start(self):
                self.target()
                raise failure
            def join(self, timeout):
                joined.append(True)
            def is_alive(self):
                return False
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner.threading, 'Thread', CompletedConnector), \
             patch.object(owner.time, 'monotonic', return_value=0), \
             patch.object(owner, 'wait_for_pipe_endpoint'), \
             patch.object(owner, 'open_pipe_connection', return_value=connection), \
             patch.object(owner, 'answer_challenge'), patch.object(owner, 'deliver_challenge'), \
             self.assertRaises(RuntimeError) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(caught.exception, failure)
        self.assertEqual(joined, [True])
        connection.close.assert_called_once()
        callback.assert_called_once_with(None, None)

    def test_relay_known_empty_and_partial_constructor_rollback_preserve_retry_proof(self):
        for phase in ('first-dup', 'handle', 'thread-constructor', 'second-dup'):
            with self.subTest(phase=phase):
                failure = OSError('known relay setup ' + phase)
                events, duplicates = [], []
                native, connection = self.native(), Mock()
                native.available_pipe_bytes = Mock(return_value=None)
                native.current_thread_handle = Mock(return_value=701)
                native.close = Mock(side_effect=lambda handle: events.append(('thread-close', handle)))
                connection.close.side_effect = lambda: events.append(('connection-close',))
                def duplicate(destination):
                    if phase == 'first-dup' or (phase == 'second-dup' and duplicates):
                        raise failure
                    duplicates.append(destination)
                    return 11
                def handle(descriptor):
                    if phase == 'handle' and descriptor == 12:
                        raise failure
                    return descriptor
                class InlineThread:
                    ident = 1
                    def __init__(self, target, **kwargs):
                        if phase == 'thread-constructor':
                            raise failure
                        self.target = target
                    def start(self):
                        self.target()
                    def join(self, timeout):
                        pass
                    def is_alive(self):
                        return False
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
                     patch.object(owner, 'Native', return_value=native), \
                     patch.object(owner, 'bounded_connection', return_value=connection), \
                     patch.dict(sys.modules, {'msvcrt': SimpleNamespace(get_osfhandle=handle, setmode=lambda fd, mode: 0)}), \
                     patch.object(owner.os, 'dup', side_effect=duplicate), \
                     patch.object(owner.os, 'pipe', side_effect=failure if phase == 'pipe' else None,
                                  return_value=(12, 13)), \
                     patch.object(owner.os, 'close', side_effect=lambda fd: events.append(('fd-close', fd))), \
                     patch.object(owner.threading, 'Thread', InlineThread), self.assertRaises(OSError) as caught:
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                                    on_cleanup=lambda pid, code: events.append(('receipt', pid, code)))
                self.assertIs(caught.exception, failure)
                expected = [] if phase == 'first-dup' else [11] if phase == 'pipe' else [11, 12, 13]
                self.assertEqual(sorted(event[1] for event in events if event[0] == 'fd-close'), expected)
                self.assertEqual(events[-2:], [('connection-close',), ('receipt', None, None)])
                connection.send_bytes.assert_not_called()

    def test_relay_setup_delivery_evidence_survives_connection_close_failure(self):
        from run_mixin_fixture_matrix import has_output_delivery_failure
        for observed_delivery in (False, True):
            with self.subTest(observed_delivery=observed_delivery):
                original = OSError('relay setup failed after confirmed rollback')
                delivery = owner.OutputDeliveryFailure('relay output was not delivered') if observed_delivery else None
                setup = owner.OutputRelaySetupFailure(original, delivery)
                close_error = OSError('connection cleanup is unconfirmed')
                connection, callback = Mock(), Mock()
                connection.close.side_effect = close_error
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
                     patch.object(owner, 'Native', return_value=self.native()), \
                     patch.object(owner, 'bounded_connection', return_value=connection), \
                     patch.object(owner, 'OutputRelay', side_effect=setup), \
                     self.assertRaises(owner.NativeCleanupFailure) as caught:
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                self.assertIs(caught.exception.__cause__, close_error)
                self.assertIs(caught.exception.connection_cleanup_error, close_error)
                self.assertIs(getattr(caught.exception, 'output_delivery_error', None), delivery)
                self.assertEqual(has_output_delivery_failure(caught.exception), observed_delivery)
                connection.close.assert_called_once()
                connection.send_bytes.assert_not_called()
                callback.assert_not_called()

    def test_delivery_detection_follows_secondary_connection_error(self):
        from run_mixin_fixture_matrix import has_output_delivery_failure

        primary = InterruptedError('cancelled before worker registration')
        original_cause = OSError('primary transport stopped')
        primary.__cause__ = original_cause
        delivery = owner.OutputDeliveryFailure('relay output was not delivered')
        self.assertFalse(has_output_delivery_failure(primary))
        primary.connection_error = delivery
        self.assertIs(owner.retained_output_delivery_failure(primary), delivery)
        self.assertTrue(has_output_delivery_failure(primary))
        self.assertIs(primary.__cause__, original_cause)

    def test_relay_setup_delivery_evidence_survives_empty_receipt_failure(self):
        from run_mixin_fixture_matrix import has_output_delivery_failure
        for failure_kind in (OSError, InterruptedError):
            with self.subTest(failure_kind=failure_kind.__name__):
                original = OSError('relay setup failed after confirmed rollback')
                delivery = owner.OutputDeliveryFailure('relay output was not delivered')
                setup = owner.OutputRelaySetupFailure(original, delivery)
                receipt_error = failure_kind('empty receipt publication failed')
                retained_cause = RuntimeError('existing receipt failure cause')
                receipt_error.__cause__ = retained_cause
                connection, callback = Mock(), Mock(side_effect=receipt_error)
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
                     patch.object(owner, 'Native', return_value=self.native()), \
                     patch.object(owner, 'bounded_connection', return_value=connection), \
                     patch.object(owner, 'OutputRelay', side_effect=setup), \
                     self.assertRaises(failure_kind) as caught:
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                self.assertIs(caught.exception, receipt_error)
                self.assertIs(caught.exception.__cause__, retained_cause)
                self.assertIs(caught.exception.output_delivery_error, delivery)
                self.assertTrue(has_output_delivery_failure(caught.exception))
                callback.assert_called_once_with(None, None)
                connection.close.assert_called_once()
                connection.send_bytes.assert_not_called()

    def test_uncertain_relay_delivery_evidence_survives_connection_close_failure(self):
        for placement in ('direct', 'rollback-cause', 'rollback-context', 'cycle'):
            for observed_delivery in (False, True):
                with self.subTest(placement=placement, observed_delivery=observed_delivery):
                    if placement == 'cycle':
                        # A traversal regression must terminate this child, not hang discovery.
                        driver = (
                            'import sys\n'
                            'sys.path.insert(0, sys.argv[1])\n'
                            'from test_windows_process_owner import WindowsAdmissionRegressions\n'
                            'WindowsAdmissionRegressions().check_uncertain_relay_delivery(\n'
                            '    "cycle", sys.argv[2] == "true")\n'
                            'print("cycle assertions completed")\n')
                        completed = subprocess.run(
                            [sys.executable, '-B', '-c', driver, str(ROOT / 'tests'),
                             'true' if observed_delivery else 'false'],
                            cwd=ROOT, capture_output=True, text=True, timeout=15)
                        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                        self.assertIn('cycle assertions completed', completed.stdout)
                    else:
                        self.check_uncertain_relay_delivery(placement, observed_delivery)

    def check_uncertain_relay_delivery(self, placement, observed_delivery):
        from run_mixin_fixture_matrix import has_output_delivery_failure
        setup = owner.NativeCleanupFailure('relay construction cleanup is unconfirmed')
        rollback = owner.NativeCleanupFailure('relay descriptor close is unconfirmed')
        delivery = owner.OutputDeliveryFailure('relay output was not delivered') if observed_delivery else None
        if placement == 'direct':
            setup.output_delivery_error = delivery
        else:
            rollback.output_delivery_error = delivery
            if placement == 'rollback-context':
                setup.__context__ = rollback
            else:
                setup.__cause__ = rollback
            if placement == 'cycle':
                rollback.__cause__ = setup
        close_error = OSError('connection cleanup is independently unconfirmed')
        connection, callback = Mock(), Mock()
        connection.close.side_effect = close_error
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.object(owner, 'OutputRelay', side_effect=setup), \
             self.assertRaises(owner.NativeCleanupFailure) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(caught.exception.__cause__, close_error)
        self.assertIs(caught.exception.connection_cleanup_error, close_error)
        self.assertIs(getattr(caught.exception, 'output_delivery_error', None), delivery)
        self.assertEqual(has_output_delivery_failure(caught.exception), observed_delivery)
        connection.close.assert_called_once()
        connection.send_bytes.assert_not_called()
        callback.assert_not_called()

    def test_relay_constructor_close_failure_or_unknown_start_cannot_publish_empty_proof(self):
        for phase in ('close', 'unknown-start'):
            with self.subTest(phase=phase):
                setup_error, close_error = OSError('setup failure'), OSError('rollback close failed')
                native, connection, callback = self.native(), Mock(), Mock()
                native.available_pipe_bytes = Mock(return_value=None)
                native.current_thread_handle = Mock(return_value=701)
                native.close = Mock()
                targets, closed = [], []
                class AmbiguousThread:
                    ident = None
                    def __init__(self, target, **kwargs):
                        targets.append(target)
                    def start(self):
                        raise setup_error
                    def is_alive(self):
                        return False
                def close(descriptor):
                    if phase == 'close':
                        raise close_error
                    closed.append(descriptor)
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
                     patch.object(owner, 'Native', return_value=native), \
                     patch.object(owner, 'bounded_connection', return_value=connection), \
                     patch.dict(sys.modules, {'msvcrt': SimpleNamespace(get_osfhandle=lambda fd: fd, setmode=lambda fd, mode: 0)}), \
                     patch.object(owner.os, 'dup', return_value=11), \
                     patch.object(owner.os, 'pipe', side_effect=setup_error if phase == 'close' else None,
                                  return_value=(12, 13)), \
                     patch.object(owner.os, 'close', side_effect=close), \
                     patch.object(owner.threading, 'Thread', AmbiguousThread):
                    with self.assertRaises(owner.NativeCleanupFailure):
                        owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                    if phase == 'unknown-start':
                        self.assertEqual(sorted(closed), [11, 12, 13])
                        targets[0]()  # A late target cannot claim descriptors retired by rollback.
                        self.assertEqual(sorted(closed), [11, 12, 13])
                        native.current_thread_handle.assert_not_called()
                callback.assert_not_called()
                connection.close.assert_called_once()
                connection.send_bytes.assert_not_called()

    def test_relay_bookkeeping_failure_precedes_every_native_acquisition(self):
        original_relay = owner.OutputRelay
        for phase in ('pending_descriptors', 'writers', 'handles'):
            with self.subTest(phase=phase):
                failure = MemoryError('resource ledger allocation failed')
                callback, connection = Mock(), Mock()
                class UnrecordableRelay(original_relay):
                    def __setattr__(self, name, value):
                        if name == phase and value and all(item is None for item in value):
                            raise failure
                        super().__setattr__(name, value)
                with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
                     patch.object(owner, 'Native', return_value=self.native()), \
                     patch.object(owner, 'bounded_connection', return_value=connection), \
                     patch.object(owner, 'OutputRelay', UnrecordableRelay), \
                     patch.dict(sys.modules, {'msvcrt': SimpleNamespace(get_osfhandle=lambda fd: fd,
                                                                      setmode=lambda fd, mode: 0)}), \
                     patch.object(owner.os, 'dup') as duplicate, patch.object(owner.os, 'pipe') as pipe, \
                     patch.object(owner.os, 'close') as close, self.assertRaises(MemoryError) as caught:
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                self.assertIs(caught.exception, failure)
                duplicate.assert_not_called()
                pipe.assert_not_called()
                close.assert_not_called()
                connection.close.assert_called_once()
                connection.send_bytes.assert_not_called()
                callback.assert_called_once_with(None, None)

    def test_opaque_pipe_error_withholds_receipt_but_closes_known_descriptor(self):
        callback, connection = Mock(), Mock()
        failure = OSError('pipe transfer failed after an unobservable partial acquisition')
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.dict(sys.modules, {'msvcrt': SimpleNamespace(get_osfhandle=lambda fd: fd,
                                                              setmode=lambda fd, mode: 0)}), \
             patch.object(owner.os, 'dup', return_value=11), \
             patch.object(owner.os, 'pipe', side_effect=failure), \
             patch.object(owner.os, 'close') as close, \
             self.assertRaises(owner.NativeCleanupFailure) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(caught.exception.__cause__.__cause__, failure)
        close.assert_called_once_with(11)
        connection.close.assert_called_once()
        connection.send_bytes.assert_not_called()
        callback.assert_not_called()

    def test_exchange_start_exception_without_target_finalization_cannot_publish_empty_proof(self):
        failure = RuntimeError('exchange start failed before ident publication')
        targets = []
        connection, relay, callback = Mock(), Mock(handles=[1, 2]), Mock()
        class AmbiguousExchange:
            ident = None
            def __init__(self, target, **kwargs):
                targets.append(target)
            def start(self):
                raise failure
            def is_alive(self):
                return False
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.object(owner, 'OutputRelay', return_value=relay), \
             patch.object(owner.threading, 'Thread', AmbiguousExchange), \
             patch.object(owner, 'CONNECT_TIMEOUT', 0):
            with self.assertRaises(owner.NativeCleanupFailure) as caught:
                owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
            self.assertIs(caught.exception.__cause__.__cause__, failure)
            targets[0]()  # The retained target must observe the closed admission.
        connection.send_bytes.assert_not_called()
        connection.close.assert_called_once()
        relay.close.assert_called_once()
        callback.assert_not_called()

    def test_owner_thread_start_failure_cannot_become_empty_or_scope_cleanup_proof(self):
        failure = RuntimeError('native creation outcome not published')
        supervisor = owner.Owner(self.native())
        thread = SimpleNamespace(start=Mock(side_effect=failure), ident=None,
                                 is_alive=lambda: False)
        with self.assertRaises(owner.NativeCleanupFailure) as caught:
            supervisor.start_owned_thread(thread)
        self.assertIs(caught.exception.__cause__, failure)
        with self.assertRaises(owner.NativeCleanupFailure) as scope_failure:
            supervisor.finish_ready_scopes()
        self.assertIs(scope_failure.exception, caught.exception)
        with self.assertRaises(owner.NativeCleanupFailure) as close_failure:
            supervisor.close()
        self.assertIs(close_failure.exception, caught.exception)

    def test_owner_start_refusal_survives_both_serial_connection_close_orders(self):
        for close_first in (False, True):
            with self.subTest(close_first=close_first):
                supervisor = owner.Owner(self.native())
                connection = Mock()
                connection.close.side_effect = OSError('a separate connection close failed')
                supervisor.connections.add(connection)
                thread = SimpleNamespace(start=Mock(side_effect=RuntimeError('thread start uncertain')))
                if close_first:
                    with self.assertRaises(owner.NativeCleanupFailure) as closed:
                        supervisor.close_connection(connection)
                with self.assertRaises(owner.NativeCleanupFailure) as startup:
                    supervisor.start_owned_thread(thread)
                if not close_first:
                    with self.assertRaises(owner.NativeCleanupFailure) as closed:
                        supervisor.close_connection(connection)
                primary = closed.exception if close_first else startup.exception
                with self.assertRaises(owner.NativeCleanupFailure) as scope:
                    supervisor.finish_ready_scopes()
                self.assertIs(scope.exception, primary)
                with self.assertRaises(owner.NativeCleanupFailure) as shutdown:
                    supervisor.close()
                self.assertIs(shutdown.exception, primary)
                connection.close.assert_called_once()

    def test_overlapping_failure_reporters_lock_every_failure_slot_access(self):
        class ObservedLock:
            def __init__(self):
                self.lock = threading.Lock()
                self.holder = None
                self.reporters = []
            def __enter__(self):
                self.lock.acquire()
                self.holder = threading.get_ident()
                self.reporters.append(self.holder)
            def __exit__(self, *args):
                self.holder = None
                self.lock.release()
        class WatchedOwner(owner.Owner):
            watch_slot = False
            def __getattribute__(self, name):
                if name == 'transport_cleanup_error' and object.__getattribute__(self, 'watch_slot'):
                    lock = object.__getattribute__(self, 'transport_failure_lock')
                    if lock.holder != threading.get_ident():
                        raise AssertionError('failure slot read outside its lock')
                return object.__getattribute__(self, name)
            def __setattr__(self, name, value):
                if name == 'transport_cleanup_error' and self.watch_slot:
                    if self.transport_failure_lock.holder != threading.get_ident():
                        raise AssertionError('failure slot write outside its lock')
                object.__setattr__(self, name, value)
        supervisor = WatchedOwner(self.native())
        supervisor.transport_failure_lock = ObservedLock()
        supervisor.watch_slot = True
        ready = threading.Barrier(3)
        unexpected = []
        ordinary = OSError('ordinary delivery error')
        startup = owner.NativeCleanupFailure('startup uncertain')
        def report(error):
            ready.wait(2)
            try:
                supervisor.retain_transport_failure(error)
            except BaseException as error:
                unexpected.append(error)
        reporters = [threading.Thread(target=report, args=(error,)) for error in (ordinary, startup)]
        for reporter in reporters:
            reporter.start()
        ready.wait(2)
        for reporter in reporters:
            reporter.join(2)
            self.assertFalse(reporter.is_alive())
        supervisor.watch_slot = False
        self.assertEqual(unexpected, [])
        self.assertEqual(set(supervisor.transport_failure_lock.reporters), {item.ident for item in reporters})
        self.assertIs(supervisor.transport_cleanup_error, startup)
        with self.assertRaises(owner.NativeCleanupFailure) as caught:
            supervisor.finish_ready_scopes()
        self.assertIs(caught.exception, startup)
        with self.assertRaises(owner.NativeCleanupFailure):
            supervisor.close()

    def test_unjoinable_listener_does_not_skip_other_owned_resource_closes(self):
        native = self.native()
        supervisor = owner.Owner(native)
        failure = RuntimeError('ident was published before thread became joinable')
        supervisor.listener_thread = SimpleNamespace(ident=123, join=Mock(side_effect=failure),
                                                     is_alive=Mock(return_value=False))
        process = Mock(pid=101, stdin=Mock(), _handle=Mock())
        supervisor.scopes[A] = owner.Scope(A, {}, (A,), 801, process=process)
        supervisor.processes[101] = owner.Process(101, 901, (A,))
        connection = Mock()
        supervisor.connections.add(connection)
        with self.assertRaises(owner.NativeCleanupFailure) as caught:
            supervisor.close()
        self.assertIs(caught.exception.__cause__, failure)
        self.assertEqual([call[1] for call in native.calls if call[0] == 'close'], [801, 901])
        self.assertIn(('emergency', 801), native.calls)
        process.stdin.close.assert_called_once()
        process._handle.Close.assert_called_once()
        connection.close.assert_called_once()
        self.assertFalse(supervisor.connections)
        # A false is_alive before Python's started event is not exit proof.
        supervisor.listener_thread.is_alive.assert_not_called()

    def test_native_cancel_distinguishes_requested_no_pending_and_failure(self):
        native = owner.Native.__new__(owner.Native)
        native.kernel = SimpleNamespace(CancelSynchronousIo=Mock(return_value=True))
        self.assertIs(native.cancel_thread_io(701), True)
        native.kernel.CancelSynchronousIo.return_value = False
        with patch.object(owner.ctypes, 'get_last_error', return_value=1168, create=True):
            self.assertIs(native.cancel_thread_io(701), False)
        failure = OSError('native cancellation access denied')
        with patch.object(owner.ctypes, 'get_last_error', return_value=5, create=True), \
             patch.object(owner.ctypes, 'WinError', return_value=failure, create=True), \
             self.assertRaises(OSError) as caught:
            native.cancel_thread_io(701)
        self.assertIs(caught.exception, failure)

    def test_native_raw_open_failure_uses_returned_invalid_handle_without_type_inference(self):
        native = owner.Native.__new__(owner.Native)
        error = OSError('CreateFileW returned INVALID_HANDLE_VALUE')
        native.error = Mock(return_value=error)
        native.kernel = SimpleNamespace(CreateFileW=Mock(return_value=owner.HANDLE(-1).value))
        self.assertEqual(native.open_pipe_handle('fixture'), (None, error))
        native.kernel.CreateFileW.assert_called_once_with('fixture', 0xc0000000, 0, None, 3, 0x40000000, None)
        native.kernel.CreateFileW.return_value = 701
        self.assertEqual(native.open_pipe_handle('fixture'), (701, None))
        native.kernel.CreateFileW.side_effect = error
        with self.assertRaises(OSError) as caught:
            native.open_pipe_handle('fixture')
        self.assertIs(caught.exception, error)

    def test_uncancelled_endpoint_refusal_publishes_empty_receipt_and_original_failure(self):
        error = OSError('native missing endpoint')
        error.winerror = 2
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner, 'wait_for_pipe_endpoint', side_effect=error), \
             patch.object(owner, 'open_pipe_connection') as factory, \
             self.assertRaises(OSError) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(caught.exception, error)
        callback.assert_called_once_with(None, None)
        factory.assert_not_called()

    def test_endpoint_success_after_cancellation_never_enters_raw_factory(self):
        entered, finished = threading.Event(), threading.Event()
        error = InterruptedError('cancel successful endpoint wait')
        def wait(address, deadline, abandoned):
            entered.set()
            if not abandoned.wait(2):
                raise AssertionError('caller never abandoned the successful wait')
            finished.set()
        checks, receipts = [], []
        def check():
            checks.append(True)
            if len(checks) > 1:
                self.assertTrue(entered.wait(2))
                raise error
        def receipt(pid, code):
            self.assertTrue(finished.is_set())
            receipts.append((pid, code))
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner, 'wait_for_pipe_endpoint', side_effect=wait), \
             patch.object(owner, 'open_pipe_connection') as factory, \
             patch.object(owner, 'answer_challenge') as answer, \
             self.assertRaises(InterruptedError) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1,
                            check_cancellation=check, on_cleanup=receipt)
        self.assertIs(caught.exception, error)
        self.assertEqual(receipts, [(None, None)])
        factory.assert_not_called()
        answer.assert_not_called()

    def test_timeout_joins_and_retains_late_unknown_raw_failure(self):
        entered, release = threading.Event(), threading.Event()
        clock = [0.0]
        failure = OSError('late raw factory outcome unknown')
        def connect(*args):
            entered.set()
            if not release.wait(2):
                raise AssertionError('timeout did not join the connector')
            raise failure
        def check():
            self.assertTrue(entered.wait(2))
            clock[0] = 20.0
        original_join = threading.Thread.join
        def join(thread, timeout=None):
            if thread.name == 'tprm-owner-connector':
                release.set()
            return original_join(thread, timeout)
        try:
            with patch.object(owner, 'wait_for_pipe_endpoint'), \
                 patch.object(owner, 'open_pipe_connection', side_effect=connect), \
                 patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]), \
                 patch.object(threading.Thread, 'join', new=join), \
                 self.assertRaises(owner.NativeCleanupFailure) as caught:
                owner.bounded_connection(self.context(), check, native=self.native())
            self.assertIs(caught.exception.__cause__.__cause__, failure)
        finally:
            release.set()

    def test_nested_bookkeeping_failure_occurs_before_pipe_acquisition(self):
        failure = OSError('identity allocation failed')
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner.secrets, 'token_hex', side_effect=failure), \
             patch.object(owner, 'bounded_connection') as connect, \
             self.assertRaises(OSError) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(caught.exception, failure)
        connect.assert_not_called()
        callback.assert_called_once_with(None, None)

    def test_opaque_output_constructor_failure_withholds_empty_proof(self):
        failure = OSError('partial output constructor cleanup is not exposed')
        callback, connection = Mock(), Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.object(owner, 'OutputRelay', side_effect=failure), \
             self.assertRaises(owner.NativeCleanupFailure) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
        self.assertIs(caught.exception.__cause__, failure)
        callback.assert_not_called()
        connection.send_bytes.assert_not_called()
        connection.close.assert_called_once()

    def test_invalid_and_stale_inherited_context_refusals_have_empty_proof(self):
        for value in ('not json', json.dumps({**self.context(), 'key': 'invalid'}), json.dumps(self.context())):
            with self.subTest(value=value):
                callback = Mock()
                native = FakeNative()  # A valid context with no debugger is stale.
                with patch.object(owner, 'PROCESS_OWNER', value), patch.object(owner, 'Native', return_value=native), \
                     patch.object(owner, 'bounded_connection') as connect, \
                     self.assertRaises((ValueError, RuntimeError)):
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                connect.assert_not_called()
                callback.assert_called_once_with(None, None)

    def test_cancellation_after_authenticated_wait_closes_before_empty_receipt(self):
        connection = Mock()
        relay = Mock(handles=[1, 2])
        cancellation = InterruptedError('cancel after authenticated wait')
        checks, events = [], []
        connection.close.side_effect = lambda: events.append('connection-closed')
        relay.close.side_effect = lambda: events.append('relay-closed')
        def check():
            checks.append(True)
            if len(checks) > 1:
                raise cancellation
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
             patch.object(owner, 'Native', return_value=self.native()), \
             patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.object(owner, 'OutputRelay', return_value=relay), \
             self.assertRaises(InterruptedError) as caught:
            owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, check_cancellation=check,
                            on_cleanup=lambda pid, code: events.append(('receipt', pid, code)))
        self.assertIs(caught.exception, cancellation)
        connection.send_bytes.assert_not_called()
        self.assertEqual(events, ['connection-closed', 'relay-closed', ('receipt', None, None)])

    def test_cancellation_wins_before_delayed_exchange_admission(self):
        connection, relay = Mock(), Mock(handles=[1, 2])
        released = threading.Event()
        original_thread = threading.Thread
        def delayed_thread(*, target, **kwargs):
            def delayed():
                released.wait()
                target()
            return original_thread(target=delayed, **kwargs)
        connection.close.side_effect = released.set
        checks, receipts = [], []
        cancellation = InterruptedError('cancel before exchange admission')
        def check():
            checks.append(True)
            if len(checks) == 3:  # supervise, pre-thread check, then delayed exchange.
                raise cancellation
        try:
            with patch.object(owner, 'PROCESS_OWNER', json.dumps(self.context())), \
                 patch.object(owner, 'Native', return_value=self.native()), \
                 patch.object(owner, 'bounded_connection', return_value=connection), \
                 patch.object(owner, 'OutputRelay', return_value=relay), \
                 patch.object(owner.threading, 'Thread', side_effect=delayed_thread), \
                 self.assertRaises(InterruptedError) as caught:
                owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, check_cancellation=check,
                                on_cleanup=lambda pid, code: receipts.append((pid, code)))
            self.assertIs(caught.exception, cancellation)
            self.assertEqual(receipts, [(None, None)])
            connection.send_bytes.assert_not_called()
            connection.close.assert_called_once()
            relay.close.assert_called_once()
        finally:
            released.set()

    def test_unknown_accept_result_keeps_operation_until_deferred_cancel_completion(self):
        for failure in ('raised', 'returned', 'wait'):
            with self.subTest(failure=failure):
                operation = Mock(event=77)
                terminal = threading.Event()
                native_error = OSError('unrecognized native observation')
                native_error.winerror = 6
                def observed(wait):
                    if terminal.is_set():
                        return (0, 995)
                    if failure == 'raised':
                        raise native_error
                    return (0, 6 if failure == 'returned' else 996)
                operation.GetOverlappedResult.side_effect = observed
                listener = owner.Listener.__new__(owner.Listener)
                listener.pending_accept = (11, operation)
                listener.stop = threading.Event()
                listener.deferred_cleanup_error = None
                listener.api = SimpleNamespace(WaitForMultipleObjects=Mock(return_value=0xffffffff), CloseHandle=Mock())
                with self.assertRaises(OSError):
                    listener.poll_completion(operation)
                self.assertIs(listener.pending_accept[1], operation)
                operation.cancel.side_effect = terminal.set
                listener.defer_pending_accept()
                listener.deferred_thread.join(2)
                self.assertFalse(listener.deferred_thread.is_alive())
                operation.cancel.assert_called_once()
                listener.api.CloseHandle.assert_called_once_with(11)
                self.assertIsNone(listener.pending_accept)
                self.assertNotIn(listener, owner.Listener.pending_listeners)

    def test_final_listener_failure_after_result_is_fatal_after_confirmed_cleanup(self):
        for code in (0, 7):
            with self.subTest(worker_returncode=code):
                native = FakeNative()
                supervisor = owner.Owner(native)
                late_error = OSError('listener failed after the final message drain')
                def run(*args):
                    supervisor._launch_attempted = True
                    def late():
                        self.assertTrue(supervisor.closed.wait(2))
                        supervisor.listener_error = late_error
                    supervisor.listener_thread = threading.Thread(target=late, daemon=True)
                    supervisor.listener_thread.start()
                    return result(code=code), None
                supervisor.run = run
                callback = Mock()
                with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=native), \
                     patch.object(owner, 'Owner', return_value=supervisor), self.assertRaises(owner.OwnerTransportFailure) as caught:
                    owner.supervise(['unused'], cwd=ROOT, env={}, timeout=1, on_cleanup=callback)
                self.assertIs(type(caught.exception), owner.OwnerTransportFailure)
                self.assertIs(caught.exception.__cause__, late_error)
                self.assertEqual(caught.exception.worker_returncode, code)
                callback.assert_called_once_with(101, code)
                self.assertFalse(supervisor.listener_thread.is_alive())

    def test_failed_io_cancel_request_remains_delivery_failure_after_actual_cleanup(self):
        for still_alive, close_fails in ((False, False), (True, False), (False, True)):
            with self.subTest(still_alive=still_alive, close_fails=close_fails):
                relay = owner.OutputRelay.__new__(owner.OutputRelay)
                relay.writers, relay.stop = [], threading.Event()
                relay.cleanup_errors, relay.delivery_errors, relay.cancellation_errors = queue.Queue(), queue.Queue(), queue.Queue()
                relay.io_lock, relay.io_threads = threading.Lock(), [{'handle': 701}]
                thread = Mock()
                live = [True]
                clock, retired, refused_close = [0.0], [], []
                def joined(timeout):
                    if relay.stop.is_set():
                        clock[0] += max(0.05, timeout)
                    if relay.stop.is_set() and not still_alive:
                        live[0] = False
                        relay.io_threads[0]['handle'] = None
                        retired.append(True)
                        if close_fails:
                            refused_close.append(True)
                            relay.cleanup_errors.put(OSError('original thread handle close failed'))
                thread.join.side_effect = joined
                thread.is_alive.side_effect = lambda: live[0]
                relay.threads = [thread]
                failure = OSError('CancelSynchronousIo request failed')
                def cancel(handle):
                    raise failure
                relay.native = Mock(cancel_thread_io=Mock(side_effect=cancel))
                with patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]), \
                     patch.object(owner, 'CONNECT_TIMEOUT', 1), patch.object(owner, 'OUTPUT_DRAIN_TIMEOUT', 0), \
                     self.assertRaises(owner.NativeCleanupFailure if still_alive or close_fails else owner.OutputDeliveryFailure) as caught:
                    relay.close()
                self.assertGreater(relay.native.cancel_thread_io.call_count, 0)
                self.assertEqual(len(retired), 0 if still_alive else 1)
                self.assertEqual(len(refused_close), 1 if close_fails else 0)
                if not still_alive and not close_fails:
                    self.assertIs(caught.exception.__cause__, failure)
                    self.assertTrue(relay.cleanup_errors.empty())
                else:
                    self.assertIsInstance(caught.exception, owner.NativeCleanupFailure)
                    self.assertIsInstance(caught.exception.output_delivery_error, owner.OutputDeliveryFailure)
                    self.assertIs(caught.exception.output_delivery_error.__cause__, failure)
                    from run_mixin_fixture_matrix import has_output_delivery_failure
                    self.assertTrue(has_output_delivery_failure(caught.exception))


def stalled_transport_probe(stalled):
    release, entered, run_sent = threading.Event(), threading.Event(), threading.Event()
    native = FakeNative()
    native.kernel.IsDebuggerPresent = lambda: True
    native.pipe_pid = Mock(return_value=42)
    connection = Mock()
    def send(raw):
        kind = owner.decode_message(raw)['kind']
        if kind == 'run':
            run_sent.set()
        if stalled == 'send' or (stalled == 'cancel' and kind == 'cancel'):
            entered.set()
            release.wait()
    def receive(maximum):
        entered.set()
        release.wait()
        return owner.encode_message(result())
    connection.send_bytes.side_effect = send
    connection.poll.return_value = stalled == 'receive'
    connection.recv_bytes.side_effect = receive
    connection.close.side_effect = release.set
    relay = Mock(handles=[1, 2])
    context = {'address': 'fixture', 'key': 'a' * 64, 'pid': 42}
    clock, checkpoints = [0.0], []
    def check():
        checkpoints.append(True)
        if entered.is_set():
            clock[0] = 100.0
        if stalled == 'cancel' and run_sent.is_set():
            raise InterruptedError('cancel admitted run')
    try:
        with patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.object(owner, 'OutputRelay', return_value=relay), \
             patch.object(owner.time, 'monotonic', side_effect=lambda: clock[0]), \
             patch.object(owner.secrets, 'token_hex', return_value=A):
            try:
                owner.nested_request(native, context, owner.request_spec(['fixture'], ROOT, {}, 0.02), check)
            except RuntimeError as error:
                if 'bounded subtree cleanup' not in str(error):
                    raise
            else:
                raise AssertionError('stalled transport was accepted without bounded cleanup proof')
        if not entered.is_set() or len(checkpoints) < 2:
            raise AssertionError('the transport control never reached its blocked native operation')
        connection.close.assert_called_once()
        relay.close.assert_called_once()
    finally:
        release.set()
    return 0


def denied_native_reply_observation(peer, initiation_count):
    """Accept an empty/closed peer only when the actual sender never started."""
    if type(initiation_count) is not int or initiation_count != 0:
        raise AssertionError('a positive native reply write was initiated after retained failure')
    try:
        ready = peer.poll(1)
    except BrokenPipeError as error:
        # PeekNamedPipe reports ERROR_BROKEN_PIPE after the denied sender closes
        # its original endpoint. Other errors do not prove a closed empty peer.
        if getattr(error, 'winerror', None) != 109:
            raise
        return 'broken-pipe-without-write'
    if ready:
        try:
            peer.recv_bytes(owner.MAX_MESSAGE)
        except EOFError:
            return 'end-of-file-without-write'
        raise AssertionError('a positive message followed retained failure')
    return 'no-message-without-write'


class NativeReplyObservationTests(unittest.TestCase):
    def test_native_disconnect_records_the_actual_synchronous_or_completion_mode(self):
        for phase in ('synchronous-initiation', 'asynchronous-completion'):
            for code in (109, 232, 233):
                with self.subTest(phase=phase, code=code):
                    transport = owner.PipeReply(FakeNative(), b'payload', api=SimpleNamespace())
                    transport.initiation_confirmed = True
                    original = object() if phase == 'asynchronous-completion' else None
                    transport.operation = original
                    native_error = OSError(code, 'known disconnected peer')
                    native_error.winerror = code
                    error = native_error
                    if phase == 'synchronous-initiation':
                        error = owner.ReplyDeliveryFailure('no pending write')
                        error.__cause__ = native_error
                    observed = native_disconnect_observation(transport, phase, error, original)
                    synchronous = phase == 'synchronous-initiation'
                    self.assertEqual(observed['peer_disconnect_mode'], phase)
                    self.assertEqual(observed['peer_disconnect_winerror'], code)
                    self.assertEqual(observed['peer_disconnect_operation_started'], not synchronous)
                    self.assertIs(observed['peer_disconnect_operation_terminal'], True)
                    self.assertIs(observed['synchronous_disconnect_is_delivery_only'], synchronous)
                    self.assertIs(observed['synchronous_disconnect_has_no_pending_operation'], synchronous)
                    self.assertEqual(observed['synchronous_disconnect_winerror'], code if synchronous else None)
                    if not synchronous:
                        transport.operation = object()
                        with self.assertRaisesRegex(AssertionError, 'original operation'):
                            native_disconnect_observation(transport, phase, error, original)
                        transport.operation = original
                    transport.pending = True
                    with self.assertRaisesRegex(AssertionError, 'terminal'):
                        native_disconnect_observation(transport, phase, error, original)

    def test_denied_reply_accepts_only_known_empty_or_closed_states_without_initiation(self):
        class Peer:
            def __init__(self, state):
                self.state = state
            def poll(self, timeout):
                if self.state == 'broken':
                    error = BrokenPipeError(32, 'controlled ended message pipe')
                    error.winerror = 109
                    raise error
                return self.state == 'eof'
            def recv_bytes(self, maximum):
                raise EOFError
        for state, expected in (('empty', 'no-message-without-write'),
                                ('eof', 'end-of-file-without-write'),
                                ('broken', 'broken-pipe-without-write')):
            with self.subTest(state=state):
                self.assertEqual(denied_native_reply_observation(Peer(state), 0), expected)

    def test_denied_reply_refuses_any_started_write_or_delivered_frame(self):
        class Peer:
            def poll(self, timeout):
                return True
            def recv_bytes(self, maximum):
                return b''
        for count in (1, True, 0.0):
            with self.subTest(count=count), self.assertRaisesRegex(AssertionError, 'write was initiated'):
                denied_native_reply_observation(Peer(), count)
        with self.assertRaisesRegex(AssertionError, 'positive message'):
            denied_native_reply_observation(Peer(), 0)

    def test_denied_reply_does_not_hide_unknown_pipe_or_handle_errors(self):
        errors = [BrokenPipeError(32, 'no native broken-pipe identity'),
                  OSError(6, 'controlled invalid handle')]
        class Peer:
            def __init__(self, error):
                self.error = error
            def poll(self, timeout):
                raise self.error
        for error in errors:
            with self.subTest(kind=type(error).__name__), self.assertRaises(OSError) as raised:
                denied_native_reply_observation(Peer(error), 0)
            self.assertIs(raised.exception, error)


def native_disconnect_observation(transport, phase, error, original_operation):
    synchronous = phase == 'synchronous-initiation'
    if phase not in ('synchronous-initiation', 'asynchronous-completion'):
        raise AssertionError('unknown native disconnect phase')
    if synchronous:
        if (not isinstance(error, owner.ReplyDeliveryFailure) or original_operation is not None
                or transport.operation is not None):
            raise AssertionError('synchronous disconnect did not prove absence of an operation')
        error = error.__cause__
    elif original_operation is None or transport.operation is not original_operation:
        raise AssertionError('completion disconnect did not retain the original operation')
    code = getattr(error, 'winerror', None)
    if code is None:
        code = getattr(error, 'errno', None)
    if type(code) is not int or code not in (109, 232, 233):
        raise AssertionError('the native disconnect outcome differs')
    if (not transport.initiation_confirmed or transport.pending or transport.handle is not None
            or transport in owner.PipeReply.pending_replies):
        raise AssertionError('the disconnected native reply lacks terminal resource proof')
    return {
        'reply_observation_schema': 2,
        'peer_disconnect_mode': phase,
        'peer_disconnect_winerror': code,
        'peer_disconnect_is_delivery_only': True,
        'peer_disconnect_operation_started': not synchronous,
        'peer_disconnect_operation_terminal': True,
        'peer_disconnect_original_operation_preserved': None if synchronous else True,
        # Preserve the meaning of these older fields. An asynchronous native
        # completion is never reported as a synchronous initiation failure.
        'synchronous_disconnect_is_delivery_only': synchronous,
        'synchronous_disconnect_has_no_pending_operation': synchronous,
        'synchronous_disconnect_winerror': code if synchronous else None,
    }


def native_reply_probe(output):
    """Exercise the actual message-mode write, cancel/drain and failure gate."""
    from multiprocessing import Pipe
    native = owner.Native()
    closed_handles = []
    close = native.close
    def observed_close(handle):
        close(handle)
        closed_handles.append(handle)
    native.close = observed_close
    observations = {}
    connection, peer = Pipe(duplex=True)
    transport = None
    try:
        if type(connection).__name__ != 'PipeConnection':
            raise AssertionError('the native control requires a Windows message pipe')
        payload = owner.encode_message(result())
        transport = owner.PipeReply(native, payload)
        transport.start(connection)
        private_handle = transport.handle
        connection.close()
        failures = []
        transport.finish(threading.Event(), failures.append)
        if failures or not peer.poll(2) or peer.recv_bytes(owner.MAX_MESSAGE) != payload:
            raise AssertionError('native reply payload or completion differs')
        transport.close()
        if closed_handles.count(private_handle) != 1 or transport in owner.PipeReply.pending_replies:
            raise AssertionError('the reply did not retire its own duplicated handle')
        observations['exact_message_payload_and_private_handle_cleanup'] = True
    finally:
        connection.close()
        peer.close()
        if transport is not None and not transport.pending:
            transport.close()
    connection, peer = Pipe(duplex=True)
    transport = None
    try:
        pending_observed = False
        for _ in range(32):
            transport = owner.PipeReply(native, b'x' * 65536)
            transport.start(connection)
            _, state = transport.operation.GetOverlappedResult(False)
            if state == 996:
                pending_observed = True
                break
            if state:
                raise AssertionError('unexpected native write observation')
            transport.finish(threading.Event(), lambda error: (_ for _ in ()).throw(error))
            transport.close()
        if not pending_observed:
            raise AssertionError('the unread peer never produced a pending write')
        private_handle = transport.handle
        prior_closes = closed_handles.count(private_handle)
        original = transport.operation
        original.cancel()
        stopped, failures = threading.Event(), []
        stopped.set()
        outcome = 'completed-before-cancellation'
        try:
            transport.finish(stopped, failures.append)
        except OSError as error:
            if error.errno != 995 and getattr(error, 'winerror', None) != 995:
                raise
            outcome = 'cancelled'
        if failures or transport.pending or transport.operation is not original:
            raise AssertionError('native cancellation did not preserve terminal operation proof')
        transport.close()
        if closed_handles.count(private_handle) != prior_closes + 1 or transport in owner.PipeReply.pending_replies:
            raise AssertionError('cancelled reply handle was not retired')
        observations['pending_write_observed'] = True
        observations['original_operation_cancel_requested_and_terminal'] = True
        observations['cancellation_outcome'] = outcome
    finally:
        connection.close()
        peer.close()
        if transport is not None and not transport.pending:
            transport.close()
    connection, peer = Pipe(duplex=True)
    supervisor = owner.Owner(native)
    supervisor.connections.add(connection)
    failure = owner.NativeCleanupFailure('native control retained an earlier cleanup failure')
    starts = []
    original_start = owner.PipeReply.start
    def observed_start(transport, target):
        starts.append(transport)
        return original_start(transport, target)
    try:
        supervisor.retain_transport_failure(failure)
        with patch.object(owner.PipeReply, 'start', observed_start):
            supervisor.reply(connection, result())
            supervisor.reply_threads[0].join(2)
            if supervisor.reply_threads[0].is_alive():
                raise AssertionError('denied reply sender did not stop')
            observations['denied_peer_observation'] = denied_native_reply_observation(peer, len(starts))
        observations['positive_write_initiations_after_failure'] = len(starts)
        try:
            supervisor.close()
        except owner.NativeCleanupFailure as error:
            if error is not failure:
                raise
        else:
            raise AssertionError('retained failure was discarded during shutdown')
        observations['retained_failure_blocks_positive_reply'] = True
    finally:
        connection.close()
        peer.close()
    connection, peer = Pipe(duplex=True)
    later, reader = Pipe(duplex=True)
    supervisor = owner.Owner(native)
    supervisor.connections.update((connection, later))
    transports, terminal, duplicated, operations = [], [], [], []
    original_start, original_finish, duplicate = owner.PipeReply.start, owner.PipeReply.finish, native.duplicate
    def prepare(raw):
        transport = owner.PipeReply(native, raw)
        transports.append(transport)
        return transport
    def checked_start(transport, target):
        try:
            return original_start(transport, target)
        except owner.ReplyDeliveryFailure as error:
            terminal.append(('synchronous-initiation', error))
            raise
        finally:
            operations.append(transport.operation)
    def checked_finish(transport, *arguments):
        try:
            return original_finish(transport, *arguments)
        except OSError as error:
            terminal.append(('asynchronous-completion', error))
            raise
    def record_duplicate(handle, source=None):
        value = duplicate(handle, source=source)
        duplicated.append(value)
        return value
    try:
        peer.close()
        prior_closes = len(closed_handles)
        with patch.object(native, 'new_reply', prepare), \
             patch.object(native, 'duplicate', record_duplicate), \
             patch.object(owner.PipeReply, 'start', checked_start), \
             patch.object(owner.PipeReply, 'finish', checked_finish):
            supervisor.reply(connection, result())
            supervisor.reply_threads[0].join(2)
            if supervisor.reply_threads[0].is_alive() or len(transports) != 1 or len(terminal) != 1:
                raise AssertionError('the disconnected peer did not reach an observed terminal write failure')
            transport = transports[0]
            if (supervisor.transport_cleanup_error is not None or len(operations) != 1 or len(duplicated) != 1
                    or closed_handles[prior_closes:] != duplicated):
                raise AssertionError('the disconnected reply did not retire its exact native handle once')
            observations.update(native_disconnect_observation(transport, *terminal[0], operations[0]))
            observations['peer_disconnect_handle_closed_once'] = True
            supervisor.reply(later, result(B))
            supervisor.reply_threads[1].join(2)
            if (supervisor.reply_threads[1].is_alive() or len(transports) != 2
                    or len(terminal) != 1 or len(duplicated) != 2
                    or closed_handles[prior_closes:] != duplicated
                    or transports[1].pending or transports[1].handle is not None
                    or transports[1] in owner.PipeReply.pending_replies
                    or supervisor.transport_cleanup_error is not None
                    or not reader.poll(2) or reader.recv_bytes(owner.MAX_MESSAGE) != owner.encode_message(result(B))):
                raise AssertionError('a definite peer disconnect suppressed or corrupted the next scope reply')
        supervisor.close()
        observations['later_scope_reply_survives_peer_disconnect'] = True
    finally:
        connection.close()
        peer.close()
        later.close()
        reader.close()
        if not supervisor.closed.is_set():
            supervisor.close()
    output.write_text(json.dumps(observations, sort_keys=True) + '\n', encoding='ascii')
    return 0


@unittest.skipUnless(os.name == 'nt', 'native Windows debugger and console controls')
class NativeWindowsOwnership(unittest.TestCase):
    def test_native_command_creation_failure_is_not_worker_exit_one(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            receipts = []
            missing = root / 'missing-command.exe'
            environment = {name: os.environ[name] for name in ('SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'PATH',
                                                                  'PATHEXT', 'COMSPEC', 'USERPROFILE')
                           if name in os.environ}
            with self.assertRaisesRegex(OSError, 'Windows worker launch failed'):
                owner.supervise([str(missing)], cwd=root, env=environment, timeout=20,
                                on_cleanup=lambda pid, code: receipts.append((pid, code)))
            self.assertEqual(len(receipts), 1)
            self.assertIsInstance(receipts[0][0], int)
            self.assertEqual(receipts[0][1], 1)
            receipts.clear()
            result = owner.supervise([sys.executable, '-I', '-S', '-c', 'raise SystemExit(1)'],
                                     cwd=root, env=environment, timeout=20,
                                     on_cleanup=lambda pid, code: receipts.append((pid, code)))
            self.assertEqual(result, 1)
            self.assertEqual(len(receipts), 1)
            self.assertIsInstance(receipts[0][0], int)
            self.assertEqual(receipts[0][1], 1)

    def test_java_gate_keeps_wildcard_literal_when_a_file_matches(self):
        javac, java = which('javac'), which('java')
        if not javac or not java:
            self.skipTest('JDK is required for native Java argument control')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source = root / 'WildcardControl.java'
            source.write_text('import java.nio.file.*; public class WildcardControl { '
                              'public static void main(String[] a) throws Exception { '
                              'Files.write(Paths.get(a[1]), a[0].getBytes("UTF-8")); } }', encoding='ascii')
            subprocess.run([javac, '--release', '8', str(source)], cwd=root,
                           check=True, capture_output=True, timeout=60)
            (root / 'matching.txt').write_text('matching fixture', encoding='ascii')
            output = root / 'observed.bin'
            allowed = {'PATH', 'JAVA_HOME', 'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP'}
            environment = {key: value for key, value in os.environ.items() if key.upper() in allowed}
            receipts = []
            code = owner.supervise([java, '-cp', str(root), 'WildcardControl', '*.txt', str(output)],
                                   cwd=root, env=environment, timeout=30,
                                   on_cleanup=lambda pid, result: receipts.append((pid, result)))
            self.assertEqual(code, 0)
            self.assertEqual(output.read_bytes(), b'*.txt')
            self.assertEqual(len(receipts), 1)

    @unittest.skipIf(owner.PROCESS_OWNER is not None, 'standalone debugger ownership fault control')
    def test_native_unassigned_root_is_targeted_without_a_creation_event(self):
        driver = (
            'import json,os,sys\nfrom pathlib import Path\nfrom unittest.mock import patch\n'
            'sys.path.insert(0,sys.argv[1])\nimport windows_process_owner as w\n'
            'assert w.PROCESS_OWNER is None\n'
            'w.require_supported_host()\n'
            'native=w.Native(); supervisor=w.Owner(native)\n'
            'process_machine,native_machine=w.WORD(),w.WORD()\n'
            'assert native.kernel.IsWow64Process2(native.kernel.GetCurrentProcess(),'
            'w.ctypes.byref(process_machine),w.ctypes.byref(native_machine))\n'
            'assert process_machine.value==0 and native_machine.value==0x8664\n'
            'spec=w.request_spec([sys.executable,"-I","-S","-c","raise SystemExit(0)"],'
            'Path.cwd(),dict(os.environ),10)\n'
            'requests=[]; terminate=native.terminate\n'
            'def request(handle):\n'
            '    accepted=terminate(handle); requests.append((handle,accepted)); return accepted\n'
            'native.terminate=request\n'
            'try:\n'
            '    with patch.object(native,"assign",side_effect=OSError("injected assignment refusal")):\n'
            '        scope=supervisor.launch("e"*32,spec)\n'
            '    retained=int(scope.process._handle)\n'
            '    assert not scope.assigned_jobs and scope.root_pid not in supervisor.processes\n'
            '    with patch.object(native,"event",side_effect=OSError("injected unreadable creation event")),'
            'patch.object(w,"CLEANUP_TIMEOUT",0.2):\n'
            '        failure=supervisor.emergency_drain()\n'
            '    first=list(requests); outstanding=not scope.done\n'
            'finally:\n'
            '    try:\n'
            '        with patch.object(w,"CLEANUP_TIMEOUT",5): supervisor.emergency_drain()\n'
            '        assert native.signaled(int(scope.process._handle)),"native root did not exit after event drain"\n'
            '    finally: supervisor.close()\n'
            'assert first==[(retained,True)],first\n'
            'assert isinstance(failure,w.NativeCleanupFailure) and outstanding\n'
            'assert supervisor.processes[scope.root_pid].borrowed_handle\n'
            'assert scope.process._handle.closed is True and not scope.done\n'
            'observation={"schema":1,"control":"unassigned-root-before-create-event","scope":"standalone",'
            '"owner_pid":os.getpid(),"worker_pid":scope.root_pid,"pointer_bits":w.ctypes.sizeof(w.ctypes.c_void_p)*8,'
            '"process_machine":process_machine.value,"native_machine":native_machine.value,'
            '"native_host_support_checked":True,"windows_version":list(sys.getwindowsversion()[:3]),'
            '"request_accepted":True,"retained_root_handle_targeted":True,'
            '"creation_event_unobserved_during_request":True,"native_exit_after_drain":True,'
            '"retained_handle_closed":True}\n'
            '(Path(sys.argv[2])/"native-root.json").write_text(json.dumps(observation),encoding="ascii")\n')
        with tempfile.TemporaryDirectory() as temporary:
            completed = subprocess.run([sys.executable, '-I', '-S', '-c', driver,
                                        str(ROOT / 'scripts'), temporary],
                                       capture_output=True, text=True, timeout=15)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            observed = json.loads((Path(temporary) / 'native-root.json').read_text(encoding='ascii'))
            self.assertEqual(set(observed), {'schema', 'control', 'scope', 'owner_pid', 'worker_pid',
                'pointer_bits', 'process_machine', 'native_machine', 'native_host_support_checked', 'windows_version', 'request_accepted',
                'retained_root_handle_targeted', 'creation_event_unobserved_during_request',
                'native_exit_after_drain', 'retained_handle_closed'})
            self.assertIs(type(observed['schema']), int)
            self.assertEqual(observed['schema'], 1)
            self.assertEqual(observed['control'], 'unassigned-root-before-create-event')
            self.assertEqual(observed['scope'], 'standalone')
            self.assertIs(type(observed['pointer_bits']), int)
            self.assertEqual(observed['pointer_bits'], 64)
            for name, expected in (('process_machine', 0), ('native_machine', 0x8664)):
                self.assertIs(type(observed[name]), int)
                self.assertEqual(observed[name], expected)
            for name in ('owner_pid', 'worker_pid'):
                self.assertIs(type(observed[name]), int)
                self.assertGreater(observed[name], 0)
            self.assertNotEqual(observed['owner_pid'], observed['worker_pid'])
            self.assertEqual(len(observed['windows_version']), 3)
            self.assertTrue(all(type(value) is int and value >= 0 for value in observed['windows_version']))
            for name in ('native_host_support_checked', 'request_accepted', 'retained_root_handle_targeted',
                         'creation_event_unobserved_during_request', 'native_exit_after_drain', 'retained_handle_closed'):
                self.assertIs(observed[name], True)
            print('TPRM_EMERGENCY_ROOT_OBSERVATION ' + json.dumps(observed, ensure_ascii=True, sort_keys=True), flush=True)

    def test_native_reply_preserves_message_mode_and_cancellation_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'native-reply.json'
            completed = subprocess.run([sys.executable, __file__, '--native-reply-probe', str(output)],
                capture_output=True, text=True, timeout=20)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            observation = json.loads(output.read_text())
            for name in ('exact_message_payload_and_private_handle_cleanup', 'pending_write_observed',
                         'original_operation_cancel_requested_and_terminal', 'retained_failure_blocks_positive_reply',
                         'peer_disconnect_is_delivery_only', 'peer_disconnect_operation_terminal',
                         'peer_disconnect_handle_closed_once',
                         'later_scope_reply_survives_peer_disconnect'):
                self.assertIs(observation[name], True)
            self.assertIn(observation['cancellation_outcome'], ('cancelled', 'completed-before-cancellation'))
            self.assertIs(type(observation['positive_write_initiations_after_failure']), int)
            self.assertEqual(observation['positive_write_initiations_after_failure'], 0)
            self.assertIn(observation['denied_peer_observation'], (
                'broken-pipe-without-write', 'end-of-file-without-write', 'no-message-without-write'))
            self.assertEqual(observation['reply_observation_schema'], 2)
            self.assertIn(observation['peer_disconnect_mode'], ('synchronous-initiation', 'asynchronous-completion'))
            synchronous = observation['peer_disconnect_mode'] == 'synchronous-initiation'
            self.assertIs(observation['peer_disconnect_operation_started'], not synchronous)
            self.assertIs(observation['peer_disconnect_original_operation_preserved'], None if synchronous else True)
            self.assertIs(observation['synchronous_disconnect_is_delivery_only'], synchronous)
            self.assertIs(observation['synchronous_disconnect_has_no_pending_operation'], synchronous)
            self.assertIs(type(observation['peer_disconnect_winerror']), int)
            self.assertIn(observation['peer_disconnect_winerror'], (109, 232, 233))
            self.assertEqual(observation['synchronous_disconnect_winerror'],
                             observation['peer_disconnect_winerror'] if synchronous else None)
            print('TPRM_NATIVE_REPLY_OBSERVATION ' + json.dumps(observation, ensure_ascii=True), flush=True)
    def test_native_authentication_failure_closes_original_pipe_before_empty_cancellation_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'auth-cancel-cleanup.json'
            completed = subprocess.run([sys.executable, __file__, '--native-auth-cancel-driver', str(output)],
                                      capture_output=True, text=True, timeout=35)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            observed = json.loads(output.read_text(encoding='ascii'))
            print('TPRM_AUTH_CANCEL_CLEANUP_OBSERVATION ' + json.dumps(observed, ensure_ascii=True), flush=True)
            for name in ('native_debugger_present', 'raw_factory_authentication_disabled',
                         'original_connection_closed_before_receipt', 'caller_cancellation_preserved',
                         'authentication_failure_is_cancellation_cause', 'original_connection_retained',
                         'authentication_failure_retained', 'protocol_challenge_entered', 'no_worker_registration',
                         'native_preopen_refusal_no_acquisition', 'native_preopen_wait_finished_before_receipt',
                         'native_preopen_cancellation_preserved', 'native_preopen_error_retained',
                         'native_raw_acquisition_owned', 'valid_challenge_observed_before_cancellation',
                         'challenge_response_prepared_by_stdlib', 'native_uncancelled_preopen_refusal_retained',
                         'native_uncancelled_preopen_empty_receipt'):
                self.assertTrue(observed[name], name)
            self.assertEqual(observed['receipt_count'], 1)
            self.assertEqual(observed['preopen_receipt_count'], 1)
            self.assertEqual(observed['preopen_winerror'], 2)
            self.assertEqual(observed['uncancelled_preopen_receipt_count'], 1)
            self.assertEqual(observed['uncancelled_preopen_winerror'], 2)

    def test_native_blocked_output_cancels_io_and_retains_delivery_failure_after_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'output-backpressure.json'
            completed = subprocess.run([sys.executable, __file__, '--native-output-backpressure-probe', str(output)],
                capture_output=True, text=True, timeout=25)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            observed = json.loads(output.read_text(encoding='ascii'))
            print('TPRM_OUTPUT_BACKPRESSURE_OBSERVATION ' + json.dumps(observed, ensure_ascii=True), flush=True)
            for key in ('delivery_failure_retained', 'all_relay_threads_stopped',
                        'original_thread_handles_closed', 'writer_descriptors_closed',
                        'original_thread_handles_closed_exactly_once', 'retired_thread_handle_slots',
                        'cancelled_write_matches_original_thread', 'destination_remained_unread',
                        'writer_descriptors_closed_exactly_once', 'retired_writer_descriptor_slots'):
                self.assertTrue(observed[key])
            self.assertGreater(observed['cancellation_requests'], 0)
            self.assertGreater(observed['successful_cancellation_requests'], 0)
            self.assertGreater(observed['write_operation_aborted_count'], 0)
            self.assertEqual(observed['write_operation_aborted_winerror'], 995)
            self.assertEqual(observed['acquired_original_thread_handle_count'], 2)
            self.assertEqual(observed['successful_original_thread_handle_close_count'], 2)
            self.assertEqual(observed['acquired_writer_descriptor_count'], 2)
            self.assertEqual(observed['successful_writer_descriptor_close_count'], 2)
            self.assertEqual(observed['destination_read_calls'], 0)
            self.assertEqual(observed['cancellation_request_errors'], 0)

            self.assertEqual(observed['native_cleanup_errors'], 0)
            self.assertGreater(observed['bytes_written'], observed['pipe_capacity'])

    def test_native_file_output_preserves_append_text_and_nonappend_positions(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'file-output-mode.json'
            completed = subprocess.run([sys.executable, __file__, '--native-file-output-mode-probe', str(output)],
                capture_output=True, text=True, timeout=45)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            observed = json.loads(output.read_text(encoding='ascii'))
            print('TPRM_FILE_OUTPUT_MODE_OBSERVATION ' + json.dumps(observed, ensure_ascii=True), flush=True)
            for key in ('append_prefix_preserved', 'append_each_write_at_eof',
                        'original_append_position_was_stale', 'worker_crlf_preserved',
                        'nonappend_current_position_preserved', 'all_relay_threads_stopped',
                        'writer_descriptor_slots_retired'):
                self.assertTrue(observed[key], key)
            self.assertEqual(observed['native_file_types'], [1, 1])
            self.assertEqual(observed['append_write_count'], 2)
            self.assertEqual(observed['independent_write_count'], 1)
            self.assertEqual(observed['append_file_hex'], b'prefix:first\r\npeer:last\r\n'.hex())
            self.assertEqual(observed['seeked_file_hex'], b'abXYef'.hex())
            self.assertLess(observed['original_append_position_after_first'],
                            observed['append_size_after_independent_write'])
            self.assertEqual(observed['native_cleanup_errors'], 0)
            self.assertEqual(observed['cancellation_request_errors'], 0)
            self.assertTrue(observed['nested_matches_direct_bytes'])
            self.assertTrue(observed['nested_cleanup_proof']['caller_text_mode_preserved'])
            self.assertEqual(observed['nested_cleanup_proof']['worker_returncode'], 0)
            self.assertEqual(observed['nested_file_hex'], observed['direct_file_hex'])

    def test_native_close_origin_preserves_application_handler_and_native_results(self):
        if owner.PROCESS_OWNER is not None:
            self.skipTest('origin observation requires the standalone Windows debugger harness')
        self.assertFalse(owner.Native().kernel.IsDebuggerPresent())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            baseline = root / 'baseline-origin.json'
            completed = subprocess.run([sys.executable, __file__, '--invalid-handle-origin-probe', str(baseline)],
                cwd=root, capture_output=True, text=True, timeout=20)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            direct = json.loads(baseline.read_text(encoding='ascii'))
            self.assertFalse(direct['debugger_present'])
            self.assertTrue(direct['application_handler_observed'], 'the independent worker handler control failed')
            output = root / 'supervised-origin.json'
            observed_native, events, errors = make_origin_observer(owner.Native, output.with_suffix('.phase'))
            code, failure, observed = None, None, None
            try:
                with patch.object(owner, 'Native', observed_native):
                    code = owner.supervise([sys.executable, __file__, '--invalid-handle-origin-probe', str(output)],
                        cwd=root, env=dict(os.environ), timeout=30)
            except Exception as error:
                failure = error
            finally:
                try:
                    if output.exists():
                        observed = json.loads(output.read_text(encoding='ascii'))
                except (OSError, ValueError) as error:
                    errors.append({'stage': 'read-probe-output', 'error_type': type(error).__name__})
                evidence = {'purpose': 'native close origin classification and application handler acceptance',
                    'windows_build': list(sys.getwindowsversion()[:3]),
                    'python_version': sys.version, 'pointer_bits': ctypes.sizeof(ctypes.c_void_p) * 8,
                    'baseline': direct, 'supervised': observed, 'supervised_returncode': code,
                    'supervisor_error_type': type(failure).__name__ if failure else None,
                    'events': events, 'diagnostic_errors': errors}
                print('TPRM_INVALID_HANDLE_ORIGIN_OBSERVATION ' + json.dumps(evidence, ensure_ascii=True), flush=True)
            if failure is not None:
                raise failure
            self.assertEqual(code, 0)
            self.assertIsNotNone(observed, 'native origin probe did not finish writing its results')
            self.assertTrue(observed['debugger_present'])
            self.assertTrue(observed['application_handler_observed'], 'supervision bypassed the worker handler')
            for phase in ('close-null', 'close-twice'):
                self.assertEqual(observed['phases'][phase],
                    {'returned': False, 'last_error': 6, 'handler_calls': 0})
            self.assertFalse(errors, 'native origin collection was incomplete')
            phases = {event['phase'] for event in events if event['kind'] == 'invalid-handle'}
            # A null close can return ERROR_INVALID_HANDLE without a debug event.
            self.assertTrue({'close-twice', 'raise-application'} <= phases)
            for phase, expected in (('close-twice', True), ('raise-application', False)):
                relevant = [event for event in events if event['kind'] == 'invalid-handle' and event['phase'] == phase]
                self.assertTrue(relevant)
                self.assertTrue(all(event['native_dispatcher_identity_verified'] is expected for event in relevant))
                for event in relevant:
                    continuations = [value for value in events if value['kind'] == 'invalid-handle-continuation'
                                     and value['pid'] == event['pid'] and value['address'] == event['address']]
                    self.assertTrue(continuations)
                    self.assertTrue(all(value['status'] == (owner.DBG_CONTINUE if expected else
                                                           owner.DBG_EXCEPTION_NOT_HANDLED)
                                        for value in continuations))

    def test_unhandled_application_invalid_handle_preserves_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            baseline = root / 'baseline-after-raise.txt'
            command = [sys.executable, __file__, '--unhandled-invalid-handle-probe']
            direct = None
            witnesses = {}
            if not owner.Native().kernel.IsDebuggerPresent():
                direct = subprocess.run([*command, str(baseline)], cwd=root,
                    capture_output=True, text=True, timeout=20)
                self.assertEqual(direct.returncode, owner.INVALID_HANDLE, direct.stdout + direct.stderr)
                witnesses['standalone'] = json.loads(baseline.with_suffix('.before-raise.json').read_text(encoding='ascii'))
                self.assertFalse(baseline.exists())
            output = root / 'supervised-after-raise.txt'
            receipts = []
            observed_native, events, errors = make_origin_observer(owner.Native, output.with_suffix('.phase'))
            standalone_owner = owner.PROCESS_OWNER is None
            code = None
            try:
                with patch.object(owner, 'Native', observed_native if standalone_owner else owner.Native):
                    code = owner.supervise([*command, str(output)], cwd=root, env=dict(os.environ), timeout=20,
                        on_cleanup=lambda pid, value: receipts.append((pid, value)))
            finally:
                try:
                    witnesses['supervised'] = json.loads(output.with_suffix('.before-raise.json').read_text(encoding='ascii'))
                except (OSError, ValueError) as error:
                    errors.append({'stage': 'read-before-raise-witness', 'error_type': type(error).__name__})
                print('TPRM_UNHANDLED_NATIVE_STATUS_OBSERVATION ' + json.dumps({
                    'entry_point': 'RtlRaiseStatus', 'exception_code': owner.INVALID_HANDLE,
                    'witnesses': witnesses, 'returncode': code, 'receipts': receipts,
                    'standalone_debugger_observed': standalone_owner, 'events': events,
                    'diagnostic_errors': errors}, ensure_ascii=True), flush=True)
            self.assertEqual(code, owner.INVALID_HANDLE)
            if direct is not None:
                self.assertEqual(code, direct.returncode)
            self.assertIn('supervised', witnesses, 'native worker did not write its pre-raise witness')
            for witness in witnesses.values():
                self.assertEqual(witness['entry_point'], 'RtlRaiseStatus')
                self.assertEqual(witness['exception_code'], owner.INVALID_HANDLE)
                self.assertTrue(witness['before_resume'])
                self.assertGreater(witness['pid'], 0)
                self.assertGreater(witness['tid'], 0)
            if direct is not None:
                self.assertFalse(witnesses['standalone']['debugger_present'])
            self.assertTrue(witnesses['supervised']['debugger_present'])
            self.assertFalse(output.exists(), 'supervision resumed past an unhandled application raise')
            self.assertEqual(len(receipts), 1)
            self.assertIsInstance(receipts[0][0], int)
            self.assertEqual(receipts[0][1], code)
            if standalone_owner:
                self.assertFalse(errors, 'native unhandled exception observation was incomplete')
                witness = witnesses['supervised']
                raised = [event for event in events if event['kind'] == 'invalid-handle'
                          and event['pid'] == witness['pid'] and event['tid'] == witness['tid']]
                self.assertEqual({event['first_chance'] for event in raised}, {0, 1})
                self.assertTrue(all(event['code'] == owner.INVALID_HANDLE for event in raised))
                self.assertTrue(all(event['flags'] & 1 for event in raised))
                self.assertTrue(all(event['phase'] == 'native-unhandled-status' for event in raised))
                continued = [event for event in events if event['kind'] == 'invalid-handle-continuation'
                             and event['pid'] == witness['pid'] and event['tid'] == witness['tid']]
                self.assertEqual({event['first_chance'] for event in continued}, {0, 1})
                self.assertTrue(all(event['status'] == owner.DBG_EXCEPTION_NOT_HANDLED for event in continued))

    def test_successive_root_steps_join_each_listener_before_returning(self):
        if owner.PROCESS_OWNER is not None:
            self.skipTest('root listener lifecycle is exercised by the standalone Windows test job')
        original = owner.Owner
        instances = []
        def construct(native):
            instance = original(native)
            instances.append(instance)
            return instance
        baseline = {thread.ident for thread in threading.enumerate() if thread.name == 'tprm-owner-listener'}
        with patch.object(owner, 'Owner', side_effect=construct):
            for _ in range(3):
                self.assertEqual(owner.supervise([sys.executable, '-c', 'pass'], cwd=ROOT,
                    env=dict(os.environ), timeout=20), 0)
                self.assertFalse(instances[-1].listener_thread.is_alive())
                self.assertIsNone(instances[-1].listener.handle)
                active = {thread.ident for thread in threading.enumerate() if thread.name == 'tprm-owner-listener'}
                self.assertEqual(active, baseline)

    def test_native_failed_and_stalled_authentication_do_not_leak_listener(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            output = root / 'authentication-result.json'
            # Every synchronous Client handshake, raw receive and shutdown runs
            # inside this process deadline. subprocess.run kills and reaps the
            # child on timeout, including its listener and client threads.
            completed = subprocess.run([sys.executable, __file__, '--native-authentication-probe', str(output)],
                cwd=root, capture_output=True, text=True, timeout=20)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            observed = json.loads(output.read_text(encoding='ascii'))
            print('TPRM_AUTHENTICATION_OBSERVATION ' + json.dumps(observed, ensure_ascii=True), flush=True)
            self.assertTrue(observed['wrong_key_rejected'])
            for name in ('client_connected_before_accept', 'preconnected_pipe_accepted', 'preconnected_resources_closed',
                         'failed_authentication_connection_closed', 'valid_client_closed', 'stalled_authentication_reached', 'listener_alive_before_shutdown',
                         'challenge_validated_by_stdlib', 'challenge_response_withheld',
                         'listener_stopped', 'listening_handle_closed', 'transport_cleanup_confirmed',
                         'all_owned_threads_stopped', 'all_clients_closed', 'no_owner_threads_added'):
                self.assertTrue(observed[name], name)
            self.assertGreater(observed['retained_connections_before_shutdown'], 0)
            self.assertEqual(observed['retained_connections_after_shutdown'], 0)

    def test_native_gate_accepts_long_unicode_arguments_and_preserves_high_bit_exit(self):
        arguments = '\u00e9' * 6000
        code = 'import sys; assert sys.argv[1] == chr(233) * 6000'
        self.assertEqual(owner.supervise([sys.executable, '-c', code, arguments], cwd=ROOT,
                                         env=dict(os.environ), timeout=20), 0)
        receipts = []
        status = owner.supervise([sys.executable, '-c',
            'import ctypes; ctypes.windll.kernel32.ExitProcess(0xc0000005)'],
            cwd=ROOT, env=dict(os.environ), timeout=20,
            on_cleanup=lambda pid, value: receipts.append(value))
        self.assertEqual(status, 0xc0000005)
        self.assertEqual(receipts, [0xc0000005])

    def test_invalid_native_close_keeps_failure_result_and_completed_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            baseline = root / 'baseline.json'
            undebugged = not owner.Native().kernel.IsDebuggerPresent()
            if undebugged:
                completed = subprocess.run([sys.executable, __file__, '--invalid-close-probe', str(baseline)],
                                           cwd=root, capture_output=True, text=True, timeout=20)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
                self.assertFalse(json.loads(baseline.read_text())['debugger_present'])
            supervised = root / 'supervised.json'
            receipts = []
            code = owner.supervise([sys.executable, __file__, '--invalid-close-probe', str(supervised)],
                                   cwd=root, env=dict(os.environ), timeout=20,
                                   on_cleanup=lambda pid, result: receipts.append((pid, result)))
            self.assertEqual(code, 0)
            self.assertEqual(len(receipts), 1)
            self.assertIsInstance(receipts[0][0], int)
            self.assertEqual(receipts[0][1], 0)
            for path in ((baseline, supervised) if undebugged else (supervised,)):
                observed = json.loads(path.read_text())
                self.assertEqual(observed['null_handle'], {'result': 0, 'last_error': 6})
                self.assertEqual(observed['closed_handle'], {'result': 0, 'last_error': 6})
            self.assertTrue(json.loads(supervised.read_text())['debugger_present'])

    def test_java_shared_standard_handles_close_without_debugger_fatal_error(self):
        java, javac = which('java'), which('javac')
        self.assertIsNotNone(java, 'native Java close control requires java')
        self.assertIsNotNone(javac, 'native Java close control requires javac')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / 'SharedStandardHandles.java'
            source.write_text(r'''
import java.io.File;
import java.io.FileDescriptor;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public class SharedStandardHandles {
    public static void main(String[] args) throws Exception {
        if (args[0].equals("parent")) {
            String java = new File(new File(System.getProperty("java.home"), "bin"), "java.exe").getPath();
            Process child = new ProcessBuilder(java,
                "--add-opens=java.base/java.io=ALL-UNNAMED",
                "-cp", System.getProperty("java.class.path"),
                SharedStandardHandles.class.getName(), "child", args[1])
                .redirectErrorStream(true).start();
            try (InputStream output = child.getInputStream()) {
                byte[] buffer = new byte[4096];
                int count;
                while ((count = output.read(buffer)) != -1) {
                    System.out.write(buffer, 0, count);
                }
            }
            System.exit(child.waitFor());
        }
        Field handle = FileDescriptor.class.getDeclaredField("handle");
        handle.setAccessible(true);
        long stdout = handle.getLong(FileDescriptor.out);
        long stderr = handle.getLong(FileDescriptor.err);
        if (stdout == -1 || stdout != stderr) {
            throw new AssertionError("the native standard handles must alias");
        }
        System.out.close();
        System.err.close();
        boolean closeError = System.err.checkError();
        if (!closeError) {
            throw new AssertionError("the second close must retain its ordinary I/O error");
        }
        Files.write(Paths.get(args[1]), "{\"shared_handles\":true,\"close_error\":true}"
                    .getBytes(StandardCharsets.UTF_8));
    }
}
''', encoding='ascii')
            compiled = subprocess.run([javac, '--release', '8', str(source)], cwd=root,
                                      capture_output=True, text=True, timeout=40)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            baseline = root / 'baseline-java.json'
            command = [java, '-cp', str(root), 'SharedStandardHandles', 'parent']
            undebugged = not owner.Native().kernel.IsDebuggerPresent()
            if undebugged:
                completed = subprocess.run([*command, str(baseline)], cwd=root,
                                           capture_output=True, text=True, timeout=30)
                self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            supervised = root / 'supervised-java.json'
            receipts = []
            code = owner.supervise([*command, str(supervised)], cwd=root, env=dict(os.environ),
                                   timeout=30, on_cleanup=lambda pid, result: receipts.append((pid, result)))
            self.assertEqual(code, 0)
            self.assertEqual(len(receipts), 1)
            self.assertIsInstance(receipts[0][0], int)
            self.assertEqual(receipts[0][1], 0)
            for path in ((baseline, supervised) if undebugged else (supervised,)):
                self.assertEqual(json.loads(path.read_text()), {'shared_handles': True, 'close_error': True})

    def test_supervised_child_keeps_native_low_fragmentation_heap_support(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            output = root / 'heap-result.json'
            environment = {key: value for key, value in os.environ.items()
                           if key.upper() != '_NO_DEBUG_HEAP'}
            receipts = []
            code = owner.supervise([sys.executable, __file__, '--heap-probe', str(output)],
                                   cwd=root, env=environment, timeout=20,
                                   on_cleanup=lambda pid, result: receipts.append((pid, result)))
            self.assertEqual(code, 0)
            self.assertEqual(len(receipts), 1)
            self.assertEqual(receipts[0][1], 0)
            observed = json.loads(output.read_text())
            self.assertEqual(observed['no_debug_heap'], '1')
            self.assertEqual(observed['heap_compatibility'], 2)
            self.assertEqual(observed['returned_bytes'], ctypes.sizeof(owner.DWORD))

    def test_nested_worker_keeps_its_actual_console_destination(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = subprocess.SW_HIDE
            with (root / 'driver.log').open('w') as log:
                completed = subprocess.run([sys.executable, __file__, '--console-probe', str(root)],
                    stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NEW_CONSOLE,
                    startupinfo=startup, timeout=70)
            self.assertEqual(completed.returncode, 0, (root / 'driver.log').read_text())
            observed = json.loads((root / 'console-result.json').read_text())
            self.assertTrue(observed['destination_is_console'])
            self.assertTrue(observed['console_output_observed'])
            self.assertEqual(observed['receipt_count'], 1)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--native-reply-probe':
        raise SystemExit(native_reply_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--stalled-transport-probe':
        raise SystemExit(stalled_transport_probe(sys.argv[2]))
    if len(sys.argv) == 3 and sys.argv[1] == '--native-auth-cancel-driver':
        raise SystemExit(native_auth_cancel_driver(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--native-auth-cancel-probe':
        raise SystemExit(native_auth_cancel_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--native-output-backpressure-probe':
        raise SystemExit(native_output_backpressure_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--native-file-output-mode-probe':
        raise SystemExit(native_file_output_mode_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--native-nested-output-mode-worker':
        raise SystemExit(native_nested_output_mode_worker(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--native-authentication-probe':
        raise SystemExit(native_authentication_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--unhandled-invalid-handle-probe':
        raise SystemExit(unhandled_invalid_handle_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--invalid-handle-origin-probe':
        raise SystemExit(invalid_handle_origin_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--console-probe':
        raise SystemExit(console_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--heap-probe':
        raise SystemExit(heap_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--invalid-close-probe':
        raise SystemExit(invalid_close_probe(Path(sys.argv[2])))
    unittest.main()
