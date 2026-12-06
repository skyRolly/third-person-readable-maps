"""Exercise Windows ownership proof, nested protocol and native console output."""
from collections import deque
from contextlib import contextmanager
import ctypes
import json
import os
from pathlib import Path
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


def event(kind, pid=101, *, code=0, first=1, file=None, flags=0, parameters=0, linked=None):
    return SimpleNamespace(kind=kind, pid=pid, tid=pid + 1, data=SimpleNamespace(
        create=SimpleNamespace(process=pid, file=file), dll=SimpleNamespace(file=file),
        exit_code=code, exception=SimpleNamespace(record=SimpleNamespace(
            code=code, flags=flags, parameter_count=parameters, record=linked), first_chance=first)))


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


class WindowsOwnershipContracts(unittest.TestCase):
    def setUp(self):
        self.native = FakeNative()
        self.now = 0.0
        self.supervisor = owner.Owner(self.native, clock=lambda: self.now)
        self.supervisor.reply = lambda connection, value: connection.send_bytes(owner.encode_message(value))
        self.spec = owner.request_spec(['fixture'], Path.cwd(), {}, 10)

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
        for flags in (0, 0x80):  # The captured native notification has a system-reserved flag.
            with self.subTest(flags=flags):
                self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.INVALID_HANDLE, flags=flags))
                self.assertEqual(self.native.calls[-1][-1], owner.DBG_CONTINUE)
                self.supervisor.finish_ready_scopes()
                self.assertFalse(scope.done)
                self.assertFalse(self.supervisor.processes[101].exit_seen)
        self.assertTrue(self.supervisor.processes[101].initial_breakpoint)

    def test_invalid_handle_exception_shapes_outside_close_notification_are_not_consumed(self):
        self.scope()
        for arguments in ({'first': 0}, {'flags': owner.EXCEPTION_NONCONTINUABLE},
                          {'flags': 0x80 | owner.EXCEPTION_NONCONTINUABLE},
                          {'parameters': 1}, {'linked': 1234}):
            with self.subTest(arguments=arguments):
                self.supervisor.handle_event(event(owner.EXCEPTION, code=owner.INVALID_HANDLE, **arguments))
                self.assertEqual(self.native.calls[-1][-1], owner.DBG_EXCEPTION_NOT_HANDLED)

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
        self.assertEqual(events, [('assign', scope.job, 7), ('release', b'1')])
        arguments = self.supervisor.popen.call_args.kwargs
        self.assertEqual(arguments['creationflags'] & 1, 1)
        self.assertEqual(owner.inherited_owner(arguments['env']), self.supervisor.context)

    def test_continuous_debug_events_cannot_starve_cancellation_or_deadlines(self):
        scope = self.scope()
        self.supervisor.start_listener = Mock()
        self.supervisor.launch = Mock(return_value=scope)
        self.native.event = Mock(return_value=event(8))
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
        listener.accept.side_effect = EOFError('no native client in this control')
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
                if phase == 'job':
                    native.kernel.CreateJobObjectW = lambda *args: 42
                    native.kernel.SetInformationJobObject = lambda *args: False
                    native.error = lambda: OSError('job setup failed')
                    native.close = Mock(side_effect=OSError('native job close failed'))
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
                        control.listener.close.side_effect = OSError('listener close failed')
                    with self.assertRaises(OSError):
                        owner.supervise(['unused'], cwd=Path.cwd(), env={}, timeout=1,
                                        on_cleanup=callback)
                control.launch.assert_not_called()
                callback.assert_not_called()

    def test_inherited_owner_native_failure_cannot_claim_empty_cleanup(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
             patch.object(owner, 'Native', side_effect=OSError('native initialization failed')), \
             self.assertRaises(OSError):
            owner.supervise(['unused'], cwd=Path.cwd(), env={}, timeout=1, on_cleanup=callback)
        callback.assert_not_called()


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

    def test_native_proof_failure_never_calls_receipt_callback(self):
        instance = Mock()
        instance.run.side_effect = RuntimeError('missing original handle')
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', None), patch.object(owner, 'Native', return_value=FakeNative()), \
             patch.object(owner, 'Owner', return_value=instance), self.assertRaises(RuntimeError):
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        instance.emergency_drain.assert_called_once()
        instance.close.assert_called_once()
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

    def test_requested_child_environment_cannot_drop_or_replace_caller_ownership(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        native = FakeNative()
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
             patch.object(owner, 'Native', return_value=native), \
             patch.object(owner, 'nested_request', return_value=(result(), None)) as nested, \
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
        callback.assert_not_called()

    def test_transport_failure_never_calls_receipt_callback(self):
        context = {'address': r'\\.\pipe\tprm-owner-fixture', 'key': 'a' * 64, 'pid': 42}
        callback = Mock()
        with patch.object(owner, 'PROCESS_OWNER', json.dumps(context)), \
             patch.object(owner, 'Native', return_value=FakeNative()), \
             patch.object(owner, 'nested_request', side_effect=RuntimeError('unacknowledged transport')), \
             self.assertRaises(RuntimeError):
            owner.supervise(['fixture'], cwd=Path.cwd(), env={}, timeout=10, on_cleanup=callback)
        callback.assert_not_called()

    def test_stalled_connection_has_a_local_bound_and_closes_late_success(self):
        release, closed = threading.Event(), threading.Event()
        connection = Mock()
        connection.close.side_effect = closed.set
        def connect(*args, **kwargs):
            release.wait(2)
            return connection
        context = {'address': 'fixture', 'key': 'a' * 64, 'pid': 42}
        try:
            with patch.object(owner, 'Client', side_effect=connect), patch.object(owner, 'CONNECT_TIMEOUT', 0.02), \
                 self.assertRaisesRegex(RuntimeError, 'timed out'):
                owner.bounded_connection(context, lambda: None)
        finally:
            release.set()
        self.assertTrue(closed.wait(1), 'a late connection leaked after timeout')

    def test_pipe_server_identity_is_checked_before_any_launch_request(self):
        native = FakeNative()
        native.kernel.IsDebuggerPresent = lambda: True
        native.pipe_pid = Mock(return_value=99)
        connection = Mock()
        context = {'address': 'fixture', 'key': 'a' * 64, 'pid': 42}
        spec = owner.request_spec(['fixture'], Path.cwd(), {}, 10)
        with patch.object(owner, 'bounded_connection', return_value=connection), \
             patch.object(owner, 'OutputRelay') as relay, self.assertRaisesRegex(RuntimeError, 'server identity'):
            owner.nested_request(native, context, spec, lambda: None)
        connection.send_bytes.assert_not_called()
        relay.assert_not_called()

    def test_stalled_authenticated_send_and_receive_have_local_deadlines(self):
        for stalled in ('send', 'receive', 'cancel'):
            with self.subTest(stalled=stalled):
                release, entered = threading.Event(), threading.Event()
                native = FakeNative()
                native.kernel.IsDebuggerPresent = lambda: True
                native.pipe_pid = Mock(return_value=42)
                connection = Mock()
                def send(raw):
                    kind = owner.decode_message(raw)['kind']
                    if stalled == 'send' or (stalled == 'cancel' and kind == 'cancel'):
                        entered.set()
                        release.wait(2)
                def receive(maximum):
                    entered.set()
                    release.wait(2)
                    return owner.encode_message(result())
                connection.send_bytes.side_effect = send
                connection.poll.return_value = stalled == 'receive'
                connection.recv_bytes.side_effect = receive
                relay = Mock(handles=[1, 2])
                context = {'address': 'fixture', 'key': 'a' * 64, 'pid': 42}
                spec = owner.request_spec(['fixture'], Path.cwd(), {}, 0.02)
                checkpoints = []
                def check():
                    checkpoints.append(True)
                    if stalled == 'cancel':
                        raise InterruptedError('cancel')
                started = time.monotonic()
                try:
                    with patch.object(owner, 'bounded_connection', return_value=connection), \
                         patch.object(owner, 'OutputRelay', return_value=relay), \
                         patch.object(owner, 'CLEANUP_TIMEOUT', 0.02), patch.object(owner, 'CONNECT_TIMEOUT', 0.02), \
                         patch.object(owner.secrets, 'token_hex', return_value=A), \
                         self.assertRaisesRegex(RuntimeError, 'bounded subtree cleanup'):
                        owner.nested_request(native, context, spec, check)
                    self.assertLess(time.monotonic() - started, 0.5)
                    self.assertTrue(entered.is_set(), 'the transport operation never stalled')
                    self.assertGreater(len(checkpoints), 1)
                    connection.close.assert_called_once()
                    relay.close.assert_called_once()
                finally:
                    release.set()

    def test_owner_response_write_cannot_block_the_debug_creating_thread(self):
        started, release, closed = threading.Event(), threading.Event(), threading.Event()
        connection = Mock()
        def send(raw):
            started.set()
            release.wait(2)
        connection.send_bytes.side_effect = send
        connection.close.side_effect = closed.set
        supervisor = owner.Owner(FakeNative())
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


@unittest.skipUnless(os.name == 'nt', 'native Windows debugger and console controls')
class NativeWindowsOwnership(unittest.TestCase):
    def test_invalid_native_close_keeps_failure_result_and_completed_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            baseline = root / 'baseline.json'
            completed = subprocess.run([sys.executable, __file__, '--invalid-close-probe', str(baseline)],
                                       cwd=root, capture_output=True, text=True, timeout=20)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            supervised = root / 'supervised.json'
            receipts = []
            code = owner.supervise([sys.executable, __file__, '--invalid-close-probe', str(supervised)],
                                   cwd=root, env=dict(os.environ), timeout=20,
                                   on_cleanup=lambda pid, result: receipts.append((pid, result)))
            self.assertEqual(code, 0)
            self.assertEqual(len(receipts), 1)
            self.assertIsInstance(receipts[0][0], int)
            self.assertEqual(receipts[0][1], 0)
            for path in (baseline, supervised):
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
            for path in (baseline, supervised):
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
    if len(sys.argv) == 3 and sys.argv[1] == '--console-probe':
        raise SystemExit(console_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--heap-probe':
        raise SystemExit(heap_probe(Path(sys.argv[2])))
    if len(sys.argv) == 3 and sys.argv[1] == '--invalid-close-probe':
        raise SystemExit(invalid_close_probe(Path(sys.argv[2])))
    unittest.main()
