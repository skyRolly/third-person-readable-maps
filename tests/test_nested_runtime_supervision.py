"""Exercise the local validation step, nested runner and independently live child."""
from contextlib import suppress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import run_mixin_fixture_matrix as matrix
import local_build
from test_mixin_runtime_matrix import posix_child_running


def wait_for(predicate, timeout=35):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError('nested fixture did not reach its expected state')
        time.sleep(0.02)


class SupervisorBoundaryTests(unittest.TestCase):
    def test_signal_recorded_during_handler_restoration_is_not_lost(self):
        original = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}
        real = signal.signal
        def restore(sig, handler):
            if sig == signal.SIGTERM and handler is original[sig]:
                signal.getsignal(sig)(sig, None)
            return real(sig, handler)
        with patch.object(matrix.signal, 'signal', side_effect=restore):
            with self.assertRaisesRegex(InterruptedError, 'received signal'):
                with matrix.deferred_cancellation():
                    pass
        for sig, handler in original.items():
            self.assertEqual(signal.getsignal(sig), handler)

    def test_handler_handoff_does_not_replace_an_existing_error(self):
        original = signal.getsignal(signal.SIGTERM)
        real = signal.signal
        def restore(sig, handler):
            if sig == signal.SIGTERM and handler is original:
                signal.getsignal(sig)(sig, None)
            return real(sig, handler)
        with patch.object(matrix.signal, 'signal', side_effect=restore):
            with self.assertRaisesRegex(ValueError, 'original failure'):
                with matrix.deferred_cancellation():
                    raise ValueError('original failure')
        self.assertEqual(signal.getsignal(signal.SIGTERM), original)

    @unittest.skipIf(os.name == 'nt', 'POSIX waitid status handling')
    def test_stopped_notification_is_not_an_exit(self):
        process = SimpleNamespace(pid=123, args=['fixture'])
        stopped = SimpleNamespace(si_code=os.CLD_STOPPED, si_status=signal.SIGSTOP)
        exited = SimpleNamespace(si_code=os.CLD_EXITED, si_status=7)
        with patch.object(matrix.os, 'waitid', side_effect=[stopped, exited]), \
             patch.object(matrix.time, 'sleep'):
            self.assertEqual(matrix.wait_without_reaping(process, 10), 7)
        with patch.object(matrix.os, 'waitid', return_value=stopped), \
             patch.object(matrix.time, 'monotonic', side_effect=[0, 11]):
            with self.assertRaises(subprocess.TimeoutExpired):
                matrix.wait_without_reaping(process, 10)

    @unittest.skipIf(os.name == 'nt', 'POSIX capability refusal')
    def test_unsupported_host_is_named_before_any_launch(self):
        with patch.object(matrix.os, 'waitid'), patch.object(matrix.sys, 'platform', 'darwin'), \
             patch.object(matrix.subprocess, 'Popen') as start:
            del matrix.os.waitid
            with self.assertRaisesRegex(RuntimeError, 'darwin.*non-reaping waitid'):
                matrix.require_supported_host()
            start.assert_not_called()

    @unittest.skipIf(os.name == 'nt', 'POSIX inherited SIGCHLD disposition')
    def test_guardian_retains_the_worker_when_the_caller_ignores_sigchld(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            receipt = root / 'completion.json'
            code = ('import os, signal, sys\nfrom pathlib import Path\n'
                    f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                    'from run_mixin_fixture_matrix import run_runtime\n'
                    'signal.signal(signal.SIGCHLD, signal.SIG_IGN)\n'
                    f'result = run_runtime([sys.executable, "-c", "raise SystemExit(7)"], cwd={str(root)!r}, '
                    f'env=os.environ.copy(), timeout=10, completion_path=Path({str(receipt)!r}))\n'
                    'assert result == 7, result\n')
            environment = os.environ.copy()
            environment.pop(matrix.GROUP_OWNER_ENV, None)
            result = subprocess.run([sys.executable, '-c', code], env=environment,
                                    start_new_session=True, capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            record = json.loads(receipt.read_text())
            self.assertEqual(record['status'], 'stopped-and-reaped')
            self.assertEqual(record['worker_returncode'], 7)


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux nested containment and process-state controls')
class NestedRuntimeSupervisionTests(unittest.TestCase):
    def exercise(self, mode, use_java=False):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            stop = root / 'stop'
            ready = root / 'child.ready'
            ids = root / 'ids.json'
            after = root / 'after-step.json'
            timeout_ack = root / 'timeout.ack'
            state = root / 'state'
            state.mkdir()
            attempt_id = uuid.uuid4().hex
            receipt = state / 'recovery' / attempt_id / ('step-' + uuid.uuid4().hex + '.json')
            receipt.parent.mkdir(parents=True)
            # This low-level fixture has no durable local-build attempt. The
            # reference exercises the real final-receipt reader at its exact
            # path; it does not claim to model the complete restart protocol.
            reader_attempt = {'id': attempt_id, 'active_step': {
                'completion_relative': receipt.relative_to(state).as_posix()}}
            if use_java:
                javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
                if not javac or not java:
                    self.skipTest('JDK required for the nested Java descendant control')
                source = root / 'NestedSleeper.java'
                source.write_text('public class NestedSleeper { public static void main(String[] a) throws Exception {'
                                  'java.nio.file.Files.write(java.nio.file.Paths.get(a[0]), new byte[]{1});'
                                  'long deadline = System.nanoTime() + 30000000000L;'
                                  'while (!java.nio.file.Files.exists(java.nio.file.Paths.get(a[1])) && System.nanoTime() < deadline)'
                                  '{ Thread.sleep(20); } } }', encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-d', str(root), str(source)],
                               check=True, capture_output=True)
                child_command = [java, '-cp', str(root), 'NestedSleeper', str(ready), str(stop)]
            else:
                child_command = [sys.executable, '-c',
                    'from pathlib import Path; import time\n'
                    f'stop = Path({str(stop)!r}); Path({str(ready)!r}).touch()\n'
                    'deadline = time.monotonic() + 30\n'
                    'while not stop.exists() and time.monotonic() < deadline: time.sleep(0.02)\n']
            fixture = root / 'fixture.py'
            fixture.write_text(
                'import json, os, subprocess, sys, time\nfrom pathlib import Path\n'
                f'child = subprocess.Popen({child_command!r})\n'
                f'pending = Path({str(ids.with_suffix(".pending"))!r})\n'
                'pending.write_text(json.dumps({"fixture":os.getpid(),"child":child.pid,"group":os.getpgrp()}))\n'
                f'os.replace(pending, {str(ids)!r})\n'
                'child.wait(timeout=35)\n')
            nested = root / 'nested.py'
            nested.write_text(
                'import os, signal, sys\nfrom pathlib import Path\n'
                f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                'import run_mixin_fixture_matrix as matrix\n'
                f'Path({str(root / "matrix.pid")!r}).write_text(str(os.getpid()))\n'
                'def ignore_term():\n'
                '    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                'try:\n'
                f'    result = matrix.run_runtime([sys.executable, {str(fixture)!r}], cwd={str(root)!r}, '
                'env=os.environ.copy(), timeout=40, check_cancellation=ignore_term)\n'
                'except (OSError, RuntimeError):\n'
                '    result = 1\n'
                'raise SystemExit(result)\n')
            helper = root / 'helper.py'
            helper.write_text(
                'import json, os, signal, subprocess, sys, time\nfrom pathlib import Path\n'
                f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                'import local_build\nimport run_mixin_fixture_matrix as matrix\n'
                f'root = Path({str(root)!r}); ready = Path({str(ready)!r}); ids = Path({str(ids)!r})\n'
                'actual = matrix.run_runtime\n'
                'def supervised(command, **kwargs):\n'
                f'    kwargs["completion_path"] = Path({str(receipt)!r})\n'
                + ('    kwargs["timeout"] = 0.1\n' if mode == 'timeout' else '') +
                '    return actual(command, **kwargs)\n'
                'local_build.run_runtime = supervised\n'
                'protocol_observation = {}\n'
                'original_wait = matrix.wait_for_guardian\n'
                'def wait_observed(guardian, stream, state, *args, **kwargs):\n'
                + ('    deadline = time.monotonic() + 30\n'
                   f'    while not Path({str(timeout_ack)!r}).exists():\n'
                   '        if time.monotonic() >= deadline: raise RuntimeError("startup failed")\n'
                   '        time.sleep(0.02)\n' if mode == 'timeout' else '') +
                '    try:\n'
                '        return original_wait(guardian, stream, state, *args, **kwargs)\n'
                '    finally:\n'
                '        protocol_observation["supervisor_pid"] = guardian.pid\n'
                '        protocol_observation["worker_pid"] = state["worker"]\n'
                '        protocol_observation["completed"] = state["completed"]\n'
                '        protocol_observation["external_observation_supplied"] = state["worker_observation"] is not None\n'
                '        if "returncode" in state:\n'
                '            protocol_observation["worker_returncode"] = state["returncode"]\n'
                'matrix.wait_for_guardian = wait_observed\n'
                'def running(pid):\n'
                '    try:\n'
                '        os.kill(pid, 0)\n'
                '        return Path("/proc", str(pid), "stat").read_text().rsplit(") ",1)[1].split()[0] not in ("Z","X")\n'
                '    except (FileNotFoundError, ProcessLookupError): return False\n'
                'result = 0; failure = None\n'
                'with local_build.checkout_lock(root / "state"):\n'
                '    try:\n'
                f'        local_build.run_step([sys.executable, {str(nested)!r}], root, os.environ.copy())\n'
                '    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:\n'
                '        result = 1; failure = type(exc).__name__\n'
                '    finally:\n'
                '        if ids.exists():\n'
                '            values = json.loads(ids.read_text())\n'
                '            values["matrix"] = int((root / "matrix.pid").read_text())\n'
                f'            Path({str(after)!r}).write_text(json.dumps({{"running": {{key:running(values[key]) for key in ("matrix","fixture","child")}}, "error": failure, "protocol_observation": protocol_observation}}))\n'
                'raise SystemExit(result)\n')
            # Model an independent local-build owner. The helper establishes
            # its own guardian. Nested guardians use separate sessions, while
            # outer subreaper adoption still contains every detached descendant.
            environment = os.environ.copy()
            environment.pop(matrix.GROUP_OWNER_ENV, None)
            process = subprocess.Popen([sys.executable, str(helper)], stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True, env=environment,
                                       start_new_session=True)
            values = None
            try:
                wait_for(lambda: ready.exists() and ids.exists() and (root / 'matrix.pid').read_text().strip().isdigit())
                values = json.loads(ids.read_text())
                values['matrix'] = int((root / 'matrix.pid').read_text())
                self.assertTrue(all(posix_child_running(values[key]) for key in ('matrix', 'fixture', 'child')))
                # Independently bind the process-only proof to the outer
                # guardian while its matrix worker is still alive.
                matrix_status = (Path('/proc') / str(values['matrix']) / 'stat').read_text().rsplit(') ', 1)[1].split()
                values['guardian'] = int(matrix_status[1])
                self.assertNotIn(values['guardian'], (process.pid, values['matrix'], values['fixture'], values['child']))
                self.assertTrue(posix_child_running(values['guardian']))
                if mode == 'timeout':
                    # Arm the timeout only after this independent observer has
                    # established all three processes are live.
                    timeout_ack.touch()
                else:
                    process.send_signal({'term': signal.SIGTERM, 'interrupt': signal.SIGINT,
                                         'owner-kill': signal.SIGKILL}[mode])
                # Observe helper exit separately from pipe EOF. An orphan can
                # retain stdout/stderr; it must fail the liveness assertions
                # below instead of hiding that result in communicate().
                process.wait(timeout=15)
                self.assertNotEqual(process.returncode, 0, 'cancellation did not fail the local validation step')
                if mode == 'owner-kill':
                    # The guardian can reap every descendant after caller
                    # death, but cannot certify the dead caller's resources.
                    wait_for(matrix.process_cleanup_path(receipt).exists, timeout=15)
                    self.assertEqual(process.returncode, -signal.SIGKILL)
                    self.assertFalse(receipt.exists(), 'guardian minted a final caller cleanup receipt')
                    self.assertFalse(after.exists(), 'killed caller unexpectedly completed its finally block')
                    with self.assertRaisesRegex(local_build.RecoveryRequired, 'no process-cleanup receipt'):
                        local_build.completed_step(state, reader_attempt)
                else:
                    self.assertTrue(receipt.exists(), 'cleanup receipt missing when the helper returned')
                    observed = json.loads(after.read_text())
                    self.assertEqual(observed['running'],
                                     {'matrix': False, 'fixture': False, 'child': False})
                    if mode == 'timeout':
                        self.assertEqual(observed['error'], 'TimeoutExpired')
                self.assertTrue(all(not posix_child_running(values[key]) for key in ('matrix', 'fixture', 'child')),
                                'nested workers survived outer supervisor completion')
                sidecar = matrix.process_cleanup_path(receipt)
                proof_bytes = sidecar.read_bytes()
                # A live PID observation and a process-only sidecar do not
                # supply the caller's missing exit result. This remains a
                # refusal even when every independent liveness check passed.
                with self.assertRaisesRegex(matrix.ContainmentCleanupError,
                                            'no independently observed worker result'):
                    matrix.verified_process_cleanup(sidecar,
                        SimpleNamespace(pid=values['guardian']), {'worker': values['matrix']})
                cleanup = json.loads(proof_bytes)
                self.assertEqual(cleanup['status'], 'processes-stopped-and-reaped')
                self.assertEqual(cleanup['supervisor_pid'], values['guardian'])
                self.assertEqual(cleanup['worker_pid'], values['matrix'])
                self.assertIs(type(cleanup['worker_returncode']), int)
                if mode != 'owner-kill':
                    # Capture the live helper's original control-channel
                    # observation, including completed-first cancellation.
                    # Never recover the comparison value from either receipt.
                    observation = observed['protocol_observation']
                    self.assertEqual(observation['supervisor_pid'], values['guardian'])
                    self.assertEqual(observation['worker_pid'], values['matrix'])
                    self.assertIs(type(observation['worker_returncode']), int)
                    self.assertIs(observation['completed'], True)
                    self.assertIs(observation['external_observation_supplied'], False)
                    independently_observed = {'worker': values['matrix'],
                                              'returncode': observation['worker_returncode']}
                    self.assertEqual(matrix.verified_process_cleanup(sidecar,
                        SimpleNamespace(pid=values['guardian']), independently_observed), cleanup)
                    mismatched = dict(independently_observed,
                                      returncode=observation['worker_returncode'] + 1)
                    with self.assertRaisesRegex(matrix.ContainmentCleanupError,
                                                'does not match the observed worker'):
                        matrix.verified_process_cleanup(sidecar,
                            SimpleNamespace(pid=values['guardian']), mismatched)
                    final = local_build.completed_step(state, reader_attempt)
                    self.assertEqual(final, json.loads(receipt.read_text()))
                    self.assertEqual(final['status'], 'stopped-and-reaped')
                    self.assertEqual(final['supervisor_pid'], process.pid)
                    self.assertEqual(final['worker_pid'], cleanup['worker_pid'])
                    self.assertEqual(final['worker_returncode'], cleanup['worker_returncode'])
                self.assertEqual(sidecar.read_bytes(), proof_bytes)
                self.assertEqual(values['group'], values['fixture'])
                self.assertFalse((Path('/proc') / str(values['matrix'])).exists(),
                                 'outer guardian did not reap its matrix worker')
                self.assertFalse((Path('/proc') / str(values['fixture'])).exists(),
                                 'fixture worker was not reaped')
                self.assertFalse((Path('/proc') / str(values['child'])).exists(),
                                 'nested leaf was not reaped')
                process.communicate(timeout=5)
            finally:
                # This path is independent of production signalling. Bounded
                # workers stop cooperatively; keep their stop file until exit.
                stop.touch()
                if process.poll() is None:
                    process.kill()
                with suppress(subprocess.TimeoutExpired):
                    process.communicate(timeout=10)
                if values is None and ids.exists():
                    with suppress(ValueError, json.JSONDecodeError):
                        values = json.loads(ids.read_text())
                if values:
                    wait_for(lambda: all(not posix_child_running(values[key]) for key in ('fixture', 'child')), timeout=40)

    def test_local_validation_cancellation_stops_nested_fixture_before_unlock(self):
        for mode in ('term', 'interrupt', 'timeout'):
            with self.subTest(mode=mode):
                self.exercise(mode)

    def test_owner_sigkill_retains_process_only_proof_without_final_receipt(self):
        self.exercise('owner-kill')

    def test_nested_java_child_stops_on_cancellation_and_owner_death(self):
        for mode in ('term', 'owner-kill'):
            with self.subTest(mode=mode):
                self.exercise(mode, use_java=True)


if __name__ == '__main__':
    unittest.main()
