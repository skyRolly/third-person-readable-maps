"""Keep healthy diagnostics available after a different output pipe fails."""
from contextlib import ExitStack, contextmanager, nullcontext
import io
import os
from pathlib import Path
import queue
import stat
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import local_build
import run_mixin_fixture_matrix as matrix
import windows_process_owner as owner


class PipeStream:
    def __init__(self, descriptor):
        self.descriptor, self.text, self.flushes = descriptor, [], 0

    def fileno(self):
        return self.descriptor

    def write(self, value):
        self.text.append(value)
        return len(value)

    def flush(self):
        self.flushes += 1


@contextmanager
def pipe_streams(*, alias=False):
    with ExitStack() as stack:
        read_first, write_first = os.pipe()
        stack.callback(os.close, read_first)
        stack.callback(os.close, write_first)
        if alias:
            write_second = os.dup(write_first)
            stack.callback(os.close, write_second)
        else:
            read_second, write_second = os.pipe()
            stack.callback(os.close, read_second)
            stack.callback(os.close, write_second)
        yield PipeStream(write_first), PipeStream(write_second)


def delivery(destination):
    return owner.OutputDeliveryFailure('fixture output unavailable', failed_destinations=(destination,))


class OutputDestinationRouting(unittest.TestCase):
    def test_separate_stderr_keeps_recovery_message_in_both_clis(self):
        for module in (local_build, matrix):
            with self.subTest(module=module.__name__), pipe_streams() as (stdout, stderr):
                # These freshly created fixture pipes are independent of the
                # process standard descriptors, including on zero-inode CRTs.
                native = SimpleNamespace(same_output_pipe=lambda left, right: False)
                error = delivery(owner.capture_output_destination(stdout.fileno(), native=native))
                outer = RuntimeError('worker failed')
                outer.__cause__ = error
                with patch.object(sys, 'stdout', stdout), patch.object(sys, 'stderr', stderr), \
                     patch.object(module, '_FAILED_STATUS_PIPES', []), \
                     patch.object(matrix, '_STATUS_DIAGNOSTICS', []):
                    module.avoid_failed_status_pipes(outer)
                    self.assertEqual(module._FAILED_STATUS_PIPES, [stdout])
                    if module is local_build:
                        module.status_message('recovery remains required', file=stderr)
                        module.status_message('failed stdout must not be retried')
                    else:
                        module.status_message('recovery remains required', error=True)
                        module.status_message('failed stdout must not be retried')
                    self.assertEqual(''.join(stderr.text), 'recovery remains required\n')
                    self.assertEqual(stdout.text, [])
                    with patch.object(matrix.os, 'open', return_value=10001), \
                         patch.object(matrix.os, 'dup2') as redirect, patch.object(matrix.os, 'close'):
                        matrix.finish_status_streams(failed_pipes=module._FAILED_STATUS_PIPES)
                    redirect.assert_called_once_with(10001, stdout.fileno())
                    self.assertEqual(stderr.flushes, 1)

    def test_known_pipe_alias_is_suppressed_in_both_clis(self):
        for module in (local_build, matrix):
            with self.subTest(module=module.__name__), pipe_streams(alias=True) as (stdout, stderr):
                captured = owner.capture_output_destination(stdout.fileno())
                # This fixture owns the os.dup above, so the alias is proved
                # even on hosts whose pipe stat metadata has a zero inode.
                error = delivery(owner.OutputDestination(
                    captured.descriptor, captured.pipe_identity, (stderr.fileno(),)))
                with patch.object(sys, 'stdout', stdout), patch.object(sys, 'stderr', stderr), \
                     patch.object(module, '_FAILED_STATUS_PIPES', []):
                    module.avoid_failed_status_pipes(error)
                    module.avoid_failed_status_pipes(error)
                    self.assertEqual(module._FAILED_STATUS_PIPES, [stdout, stderr])

    def test_unknown_destination_remains_conservative_but_plain_errors_do_not(self):
        with pipe_streams() as (stdout, stderr):
            unknown = owner.OutputDeliveryFailure('destination unavailable')
            self.assertEqual(owner.failed_output_streams(unknown, (stdout, stderr, io.StringIO())),
                             (stdout, stderr))
            self.assertEqual(owner.failed_output_streams(RuntimeError('output delivery failed'),
                                                        (stdout, stderr)), ())

    def test_reused_descriptor_does_not_override_captured_pipe_identity(self):
        stdout, old_alias = PipeStream(31), PipeStream(32)
        identities = {31: 501, 32: 501}
        def observe(descriptor):
            return SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=9,
                                   st_ino=identities.get(descriptor, 1000 + descriptor))
        with patch.object(owner.os, 'fstat', side_effect=observe):
            failure = delivery(owner.capture_output_destination(stdout.fileno()))
            identities[31] = 502
            self.assertEqual(owner.failed_output_streams(failure, (stdout, old_alias)), (old_alias,))

    def test_zero_inodes_do_not_make_distinct_windows_pipes_aliases(self):
        observed = SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=0, st_ino=0)
        first, second = PipeStream(1), PipeStream(2)
        native = SimpleNamespace(same_output_pipe=lambda left, right: False)
        with patch.object(owner.os, 'fstat', return_value=observed):
            destination = owner.capture_output_destination(1, retained_descriptor=11, native=native)
            self.assertIsNone(destination.pipe_identity)
            self.assertEqual(destination.aliases, ())
            self.assertFalse(destination.aliases_unknown)
            self.assertEqual(owner.failed_output_streams(delivery(destination), (first, second)), (first,))

    def test_unknown_zero_inode_aliases_keep_conservative_pipe_suppression(self):
        observed = SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=0, st_ino=0)
        first, second = PipeStream(1), PipeStream(2)
        cases = [None, SimpleNamespace(), SimpleNamespace(same_output_pipe=Mock(return_value=None))]
        cases.extend(SimpleNamespace(same_output_pipe=Mock(side_effect=error))
                     for error in (OSError('comparison failed'), ValueError('closed descriptor'),
                                   AttributeError('comparison unavailable')))
        for native in cases:
            with self.subTest(native_type=type(native).__name__), \
                 patch.object(owner.os, 'fstat', return_value=observed):
                destination = owner.capture_output_destination(1, retained_descriptor=11, native=native)
                self.assertTrue(destination.aliases_unknown)
                self.assertEqual(owner.failed_output_streams(delivery(destination), (first, second)),
                                 (first, second))

    def test_native_alias_proof_survives_zero_windows_inodes(self):
        observed = SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=0, st_ino=0)
        first, second = PipeStream(1), PipeStream(2)
        native = SimpleNamespace(same_output_pipe=Mock(return_value=True))
        with patch.object(owner.os, 'fstat', return_value=observed):
            destination = owner.capture_output_destination(1, retained_descriptor=11, native=native)
            native.same_output_pipe.assert_called_once_with(11, 2)
            self.assertEqual(destination.aliases, (2,))
            self.assertFalse(destination.aliases_unknown)
            self.assertEqual(owner.failed_output_streams(delivery(destination), (first, second)), (first, second))

    def test_native_comparison_uses_pipe_handles_and_documented_object_comparison(self):
        native = owner.Native.__new__(owner.Native)
        native.kernel = SimpleNamespace(GetFileType=Mock(return_value=3))
        compare = Mock(return_value=1)
        with patch.dict(sys.modules, {'msvcrt': SimpleNamespace(get_osfhandle=lambda fd: fd * 10)}), \
             patch.object(owner.ctypes, 'WinDLL', create=True,
                          return_value=SimpleNamespace(CompareObjectHandles=compare)):
            self.assertTrue(native.same_output_pipe(11, 2))
            compare.assert_called_once_with(110, 20)
            self.assertEqual(compare.argtypes, (owner.HANDLE, owner.HANDLE))
            native.kernel.GetFileType.return_value = 1
            self.assertFalse(native.same_output_pipe(11, 2))
            self.assertEqual(compare.call_count, 1)
            native.kernel.GetFileType.return_value = 0
            with self.assertRaisesRegex(OSError, 'type is unknown'):
                native.same_output_pipe(11, 2)
            self.assertEqual(compare.call_count, 1)

    def test_all_independent_failures_and_cycles_are_visited_once(self):
        with pipe_streams() as (stdout, stderr):
            first = delivery(owner.capture_output_destination(stdout.fileno()))
            second = delivery(owner.capture_output_destination(stderr.fileno()))
            first.cancellation_error = second
            second.drain_error = first
            outer = RuntimeError('cleanup failed')
            outer.output_delivery_error = first
            outer.__context__ = outer
            self.assertEqual(owner.failed_output_streams(outer, (stdout, stderr)), (stdout, stderr))
            self.assertEqual(tuple(owner.output_delivery_failures(outer)), (first, second))
            first.drain_error = owner.OutputDeliveryFailure('unknown second observation')
            self.assertEqual(owner.failed_output_streams(outer, (stdout, stderr)), (stdout, stderr))

    def test_unknown_failure_adds_unmatched_pipes_to_known_failure(self):
        for zero_inode in (False, True):
            with self.subTest(zero_inode=zero_inode), pipe_streams() as (stdout, stderr):
                observed = SimpleNamespace(st_mode=stat.S_IFIFO, st_dev=0, st_ino=0)
                mocked = patch.object(owner.os, 'fstat', return_value=observed) if zero_inode else nullcontext()
                # The two fixture pipes are independent of each other and of
                # the process standard descriptors, even with zero CRT inodes.
                native = SimpleNamespace(same_output_pipe=lambda left, right: False)
                with mocked:
                    destination = owner.capture_output_destination(stdout.fileno(), native=native)
                    self.assertFalse(destination.aliases_unknown)
                    known = delivery(destination)
                    self.assertEqual(owner.failed_output_streams(known, (stdout, stderr)), (stdout,))
                    known.drain_error = owner.OutputDeliveryFailure('unknown output destination')
                    self.assertEqual(owner.failed_output_streams(known, (stdout, stderr)), (stdout, stderr))

    def test_multiple_relay_failures_preserve_destinations_and_original_io_cause(self):
        with pipe_streams() as (stdout, stderr):
            first, second = OSError('first output write'), OSError('second output write')
            observations = queue.Queue()
            observations.put((first, owner.capture_output_destination(stdout.fileno())))
            observations.put((second, owner.capture_output_destination(stderr.fileno())))
            failure = owner.relay_delivery_failure('delivery failed', observations)
            self.assertIs(failure.__cause__, first)
            self.assertEqual(owner.failed_output_streams(failure, (stdout, stderr)), (stdout, stderr))
            self.assertTrue(observations.empty())
            observations.put(first)
            self.assertIsNone(owner.relay_delivery_failure('legacy observation', observations).failed_destinations)


class RelayDestinationEvidence(unittest.TestCase):
    def test_each_relay_io_error_keeps_its_original_caller_destination(self):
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
        for phase in ('peek', 'read', 'write'):
            with self.subTest(phase=phase):
                failure = OSError('injected ' + phase)
                available = iter([4, None])
                def inspect(handle):
                    if handle == 22:
                        return None
                    if phase == 'peek':
                        raise failure
                    return next(available)
                def read(descriptor, count):
                    if phase == 'read':
                        raise failure
                    return b'data'
                def write(descriptor, data):
                    if phase == 'write':
                        raise failure
                    return len(data)
                native = Mock(available_pipe_bytes=Mock(side_effect=inspect), write_output=Mock(side_effect=write))
                with patch.dict(sys.modules, {'msvcrt': SimpleNamespace(get_osfhandle=lambda fd: fd,
                                                                       setmode=lambda fd, mode: 0)}), \
                     patch.object(owner, 'capture_output_destination',
                                  side_effect=lambda descriptor, **kwargs: owner.OutputDestination(descriptor)), \
                     patch.object(owner.os, 'dup', side_effect=[11, 21]), \
                     patch.object(owner.os, 'pipe', side_effect=[(12, 13), (22, 23)]), \
                     patch.object(owner.os, 'read', side_effect=read), patch.object(owner.os, 'close'), \
                     patch.object(owner.threading, 'Thread', InlineThread):
                    relay = owner.OutputRelay(native)
                    with self.assertRaises(owner.OutputDeliveryFailure) as caught:
                        relay.close()
                self.assertIs(caught.exception.__cause__, failure)
                self.assertEqual(caught.exception.failed_destinations, (owner.OutputDestination(1),))

    def test_incomplete_drain_only_marks_the_incomplete_destination(self):
        relay = owner.OutputRelay.__new__(owner.OutputRelay)
        relay.writers, relay.stop = [], threading.Event()
        relay.cleanup_errors, relay.delivery_errors, relay.cancellation_errors = (
            queue.Queue(), queue.Queue(), queue.Queue())
        relay.io_lock = threading.Lock()
        relay.io_threads = [{'handle': None, 'delivery_complete': False,
                             'destination': owner.OutputDestination(1)},
                            {'handle': None, 'delivery_complete': True,
                             'destination': owner.OutputDestination(2)}]
        first = Mock(ident=1, is_alive=Mock(side_effect=[True, False, False]))
        second = Mock(ident=2, is_alive=Mock(return_value=False))
        relay.threads = [first, second]
        with self.assertRaises(owner.OutputDeliveryFailure) as caught:
            relay.close()
        self.assertEqual(caught.exception.failed_destinations, (owner.OutputDestination(1),))

    def test_cancel_failure_keeps_the_affected_destination(self):
        relay = owner.OutputRelay.__new__(owner.OutputRelay)
        relay.writers, relay.stop = [], threading.Event()
        relay.cleanup_errors, relay.delivery_errors, relay.cancellation_errors = (
            queue.Queue(), queue.Queue(), queue.Queue())
        relay.io_lock = threading.Lock()
        current = {'handle': 701, 'destination': owner.OutputDestination(1)}
        relay.io_threads = [current]
        thread = Mock(ident=1, is_alive=Mock(side_effect=[True, True, False, False]))
        relay.threads = [thread]
        failure = OSError('cancel request failed')
        relay.native = SimpleNamespace(cancel_thread_io=Mock(side_effect=failure))
        with self.assertRaises(owner.OutputDeliveryFailure) as caught:
            relay.close()
        self.assertIs(caught.exception.__cause__, failure)
        self.assertEqual(caught.exception.failed_destinations, (owner.OutputDestination(1),))
        self.assertEqual(caught.exception.drain_error.failed_destinations, (owner.OutputDestination(1),))
        relay.native.cancel_thread_io.assert_called_once_with(701)


if __name__ == '__main__':
    unittest.main()
