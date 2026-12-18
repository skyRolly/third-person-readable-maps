"""Send real Ctrl+Break and distinguish cleanup from raw-output ownership."""
import ast
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import local_build
import windows_process_owner

WAIT_TIMEOUT = 20
PROCESS_TIMEOUT = 20
CLEANUP_TIMEOUT = 10
# A cancellation may use its cleanup deadline and an emergency drain before
# transport shutdown finishes. Also cover nested exchange/relay joins without
# extending the independent retry or fixture-readiness deadlines.
OWNER_EXIT_TIMEOUT = (2 * windows_process_owner.CLEANUP_TIMEOUT +
                      3 * windows_process_owner.CONNECT_TIMEOUT +
                      windows_process_owner.OUTPUT_DRAIN_TIMEOUT + 10)
DRIVER_TIMEOUT = 3 * (WAIT_TIMEOUT + OWNER_EXIT_TIMEOUT + 2 * PROCESS_TIMEOUT + CLEANUP_TIMEOUT) + WAIT_TIMEOUT + 20


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def wait_for(predicate, timeout=WAIT_TIMEOUT):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError('Windows console control did not reach the expected state')
        time.sleep(0.02)


def private_attempt_workspace(directory):
    journal = directory / local_build.STATE_NAME / 'latest-attempt.json'
    try:
        # Match the writer's short I/O lock. On Windows an uncoordinated read
        # can prevent its atomic replacement while this driver polls readiness.
        with local_build.journal_access(journal):
            current = json.loads(journal.read_text())
        identity = current['id']
        if (not isinstance(identity, str) or not re.fullmatch('[0-9a-f]{32}', identity) or
                current.get('build_mode') != 'private-candidate' or
                current.get('source_snapshot') != local_build.STATE_NAME + '/work/' + identity):
            return None
        return directory / current['source_snapshot']
    except (OSError, ValueError, KeyError, TypeError):
        return None


def require_stopped_worker_reconciliation(before, after):
    """Permit only the proved absent-output settlement of this old attempt."""
    expected, actual = json.loads(before), json.loads(after)
    expected['raw_output_transition'].update(state='complete',
        reconciled_stopped_worker_without_live_output=True)
    expected['previous_build_retained'] = False
    timestamp = actual.pop('reconciled_at_utc', None)
    require(isinstance(timestamp, str) and timestamp.endswith('Z'),
            'stopped-worker reconciliation omitted its completion time')
    from datetime import datetime, timezone
    completed = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    require(completed.tzinfo is not None and completed.utcoffset() == timezone.utc.utcoffset(completed),
            'stopped-worker reconciliation time is not UTC')
    require(actual == expected, 'refused retry changed evidence beyond the exact stopped-worker settlement')


def run_owner(root, mode):
    require(sys.prefix == sys.base_prefix,
            'native cancellation control owners must use the base interpreter')
    local_build.ROOT = root
    if mode == 'retry':
        command = [sys.executable, '-c',
                   'from pathlib import Path; p=Path("build/libs/mod.jar"); '
                   'p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(b"retry")']
        original = local_build.run_step
        def record_retry_admission(*args, **kwargs):
            (root / local_build.STATE_NAME / 'retry-step-entered').touch()
            return original(*args, **kwargs)
        local_build.run_step = record_retry_admission
    else:
        command = None
    local_build.gradle_command = lambda workspace, *args: (
        command if command is not None else [sys.executable, str(Path(workspace) / 'fixture.py')])
    if mode == 'owner':
        original = local_build.run_step
        def before_supervision(*args, **kwargs):
            handler = signal.getsignal(signal.SIGBREAK)
            require(callable(handler), 'local build cancellation handler is not installed')
            def record_and_acknowledge(signum, frame):
                handler(signum, frame)
                (root / 'cancel-recorded').touch()
            signal.signal(signal.SIGBREAK, record_and_acknowledge)
            (root / 'ready').touch()
            wait_for(lambda: (root / 'release').exists())
            return original(*args, **kwargs)
        local_build.run_step = before_supervision
    return local_build.main([])


def console_driver(root):
    from test_mixin_runtime_matrix import WindowsProcessHandle
    # A Windows venv executable is a launcher, so the fixture's immediate
    # parent need not be the original gate recorded in the cleanup receipt.
    # Keep this identity control on the actual base interpreter throughout the
    # owner/gate/fixture chain, even when its outer driver runs from a venv.
    interpreter = str(Path(getattr(sys, '_base_executable', sys.executable)).resolve(strict=True))
    for mode in ('owner', 'supervisor', 'supervisor-output'):
        directory = root / mode
        directory.mkdir()
        (directory / 'scripts').mkdir()
        (directory / 'scripts/verify_gradle_wrapper.py').write_text('raise SystemExit(0)\n')
        public = directory / 'build/libs/independent.jar'
        public.parent.mkdir(parents=True)
        public.write_bytes(b'independent public output')
        # The output case creates its partial tree in the private workspace.
        child = ('import time\nfrom pathlib import Path\n'
                 'Path("child.ready").touch()\n'
                 'deadline = time.monotonic() + 120\n'
                 'while not Path("stop").exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
        (directory / 'fixture.py').write_text(
            'import json, os, subprocess, sys, time\nfrom pathlib import Path\n'
            + ('Path("build/libs").mkdir(parents=True,exist_ok=True)\n'
               'Path("build/libs/worker.jar").write_bytes(b"interrupted-worker")\n'
               if mode == 'supervisor-output' else '') +
            f'child = subprocess.Popen([sys.executable, "-c", {child!r}])\n'
            'pending = Path("ids.pending")\n'
            'pending.write_text(json.dumps({"gate":os.getppid(), "fixture":os.getpid(), "child":child.pid}))\n'
            'os.replace(pending, "ids.json")\n'
            'deadline = time.monotonic() + 120\n'
            'while not Path("child.ready").exists() and time.monotonic() < deadline: time.sleep(0.02)\n'
            'Path("ready").touch()\n'
            'while not Path("stop").exists() and time.monotonic() < deadline: time.sleep(0.02)\n')
        process = None
        observed = {}
        ids = None
        workspace = None
        with (root / (mode + '-owner.log')).open('w') as log:
            try:
                process = subprocess.Popen([interpreter, __file__, '--owner', str(directory), mode],
                                           cwd=directory, stdout=log, stderr=subprocess.STDOUT,
                                           creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
                journal = directory / local_build.STATE_NAME / 'latest-attempt.json'
                def private_worker_ready():
                    candidate = private_attempt_workspace(directory)
                    return candidate is not None and (candidate / 'ready').exists()
                if mode == 'owner':
                    wait_for(lambda: (directory / 'ready').exists())
                else:
                    wait_for(private_worker_ready)
                workspace = private_attempt_workspace(directory)
                require(workspace is not None, 'private worker workspace was not recorded')
                active = json.loads(journal.read_text())['active_step']
                if mode.startswith('supervisor'):
                    ids = json.loads((workspace / 'ids.json').read_text())
                    require(set(ids) == {'gate', 'fixture', 'child'} and
                            all(type(pid) is int and pid > 0 for pid in ids.values()) and
                            len(set(ids.values())) == 3,
                            {'mode': mode, 'invalid_process_ids': ids})
                    (root / (mode + '-ownership.log')).write_text(json.dumps({
                        'stage': 'identities-recorded', 'mode': mode,
                        'process_ids': ids, 'caller_pid': process.pid,
                    }, sort_keys=True) + '\n', encoding='ascii')
                    for name, pid in ids.items():
                        observed[name] = WindowsProcessHandle(pid)
                    require(all(worker.running() for worker in observed.values()),
                            {'mode': mode, 'process_ids': ids, 'error': 'owned process was not live'})
                process.send_signal(signal.CTRL_BREAK_EVENT)
                if mode == 'owner':
                    wait_for(lambda: (directory / 'cancel-recorded').exists())
                (directory / 'release').touch()
                process.wait(timeout=OWNER_EXIT_TIMEOUT)
                require(process.returncode != 0, 'Ctrl+Break did not cancel the local build')
                attempt = json.loads(journal.read_text())
                require(attempt['status'] == 'failed' and not attempt.get('active_step'), attempt)
                receipt = directory / local_build.STATE_NAME / active['completion_relative']
                completion = json.loads(receipt.read_text())
                with (root / (mode + '-ownership.log')).open('a', encoding='ascii') as diagnostics:
                    diagnostics.write(json.dumps({'stage': 'completion-read', 'mode': mode,
                        'process_ids': ids, 'completion': completion}, sort_keys=True) + '\n')
                require(completion['status'] == 'stopped-and-reaped', completion)
                if mode.startswith('supervisor'):
                    evidence = {'mode': mode, 'expected_process_ids': ids, 'completion': completion}
                    require(all(not worker.running() for worker in observed.values()), evidence)
                    # The Windows ownership scope retains the gated launcher.
                    # The fixture and its child are separate descendants of
                    # that gate; all three original native handles must signal.
                    require(type(completion['worker_pid']) is int and completion['worker_pid'] == ids['gate'],
                            evidence)
                else:
                    require(completion['worker_pid'] is None, completion)
                (directory / 'cancellation-observation.json').write_text(json.dumps({
                    'mode': mode, 'cleanup_status': completion['status'],
                    'receipt_worker_pid': completion['worker_pid'],
                    'expected_worker_pid': ids['gate'] if mode.startswith('supervisor') else None,
                    'process_ids': ids,
                    'receipt_expected_identity_basis': 'base-interpreter-fixture-parent',
                    'owner_interpreter': interpreter,
                    'driver_in_virtual_environment': sys.prefix != sys.base_prefix,
                    'original_worker_handles_signalled': all(not worker.running() for worker in observed.values()),
                }, sort_keys=True) + '\n', encoding='ascii')
                before_receipt = receipt.read_bytes()
                recovery_record = directory / local_build.STATE_NAME / 'recovery' / attempt['id'] / 'attempt.json'
                before_recovery = recovery_record.read_bytes()
                retry = subprocess.run([interpreter, __file__, '--owner', str(directory), 'retry'],
                                       cwd=directory, capture_output=True, text=True, encoding='utf-8',
                                       timeout=PROCESS_TIMEOUT)
                log.write(retry.stdout + retry.stderr)
                log.flush()
                require(not attempt.get('raw_output_ownership_pending'), attempt)
                require(attempt.get('build_mode') == 'private-candidate', attempt)
                require(retry.returncode == 0, 'the private retry after proved cleanup failed')
                current = json.loads(journal.read_text())
                require(current.get('id') != attempt['id'] and current.get('status') == 'candidate-built' and
                        current.get('build_mode') == 'private-candidate', 'retry did not complete a new private candidate')
                require((directory / current['source_snapshot'] / 'build/libs/mod.jar').read_bytes() == b'retry',
                        'private retry artifact is absent')
                require((directory / local_build.STATE_NAME / 'retry-step-entered').is_file(),
                        'native private retry did not dispatch')
                require(receipt.read_bytes() == before_receipt and recovery_record.read_bytes() == before_recovery,
                        'private retry changed original cleanup evidence')
                require(public.read_bytes() == b'independent public output', 'private retry changed public output')
                if mode == 'supervisor-output':
                    require((workspace / 'build/libs/worker.jar').read_bytes() == b'interrupted-worker',
                            'private retry changed interrupted private output')
            finally:
                (directory / 'release').touch()
                (directory / 'stop').touch()
                workspace = workspace or private_attempt_workspace(directory)
                if workspace is not None and workspace.is_dir():
                    (workspace / 'stop').touch()
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait(timeout=CLEANUP_TIMEOUT)
                for worker in observed.values():
                    worker.close()
    return 0


class DriverCheckTests(unittest.TestCase):
    def test_worker_workspace_read_waits_for_the_public_journal_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            identity = 'a' * 32
            journal = state / 'latest-attempt.json'
            local_build.atomic_json(journal, {'id': identity, 'build_mode': 'private-candidate',
                                   'source_snapshot': local_build.STATE_NAME + '/work/' + identity})
            started, finished, results = threading.Event(), threading.Event(), []

            def read_workspace():
                started.set()
                try:
                    results.append(private_attempt_workspace(root))
                except BaseException as error:
                    results.append(error)
                finally:
                    finished.set()

            reader = threading.Thread(target=read_workspace, daemon=True)
            try:
                with local_build.journal_access(journal):
                    reader.start()
                    self.assertTrue(started.wait(2), 'the reader did not start')
                    self.assertFalse(finished.wait(0.5), 'the reader ignored the journal I/O lock')
            finally:
                if reader.ident is not None:
                    reader.join(10)
            self.assertFalse(reader.is_alive(), 'the reader remained blocked after lock release')
            self.assertEqual(results, [state / 'work' / identity])

    def test_worker_workspace_requires_the_exact_private_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state = root / local_build.STATE_NAME
            state.mkdir()
            identity = 'a' * 32
            journal = state / 'latest-attempt.json'
            valid = {'id': identity, 'build_mode': 'private-candidate',
                     'source_snapshot': local_build.STATE_NAME + '/work/' + identity}
            local_build.atomic_json(journal, valid)
            self.assertEqual(private_attempt_workspace(root), state / 'work' / identity)
            for replacement in ({'id': '../other'}, {'build_mode': 'ordinary'},
                                {'source_snapshot': local_build.STATE_NAME + '/work/' + 'b' * 32}):
                local_build.atomic_json(journal, dict(valid, **replacement))
                self.assertIsNone(private_attempt_workspace(root))

    def test_historical_direct_worker_with_live_output_still_requires_reconciliation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state = root / local_build.STATE_NAME
            identity = 'a' * 32
            recovery = state / 'recovery' / identity
            recovery.mkdir(parents=True)
            receipt = recovery / ('step-' + 'b' * 32 + '.json')
            local_build.write_cleanup_receipt(receipt, 1234, 9)
            reference = {'completion_relative': receipt.relative_to(state).as_posix()}
            attempt = {'schema': 2, 'id': identity, 'status': 'failed', 'validate': False,
                       'previous_build_retained': False, 'raw_output_ownership_pending': True,
                       'raw_output_transition': {'state': 'migrated', 'build_step': reference}}
            public = root / 'build/libs/independent.jar'
            public.parent.mkdir(parents=True)
            public.write_bytes(b'independent public output')
            journal = state / 'latest-attempt.json'
            metadata = recovery / 'attempt.json'
            local_build.atomic_json(journal, attempt)
            local_build.atomic_json(metadata, attempt)
            originals = {path: path.read_bytes() for path in (journal, metadata, receipt, public)}
            with self.assertRaises(local_build.RecoveryRequired):
                local_build.reconcile_previous(root, state)
            self.assertEqual({path: path.read_bytes() for path in originals}, originals)

    def test_stopped_worker_retry_allows_only_the_actual_absent_output_settlement(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            state = root / local_build.STATE_NAME
            identity = 'a' * 32
            recovery = state / 'recovery' / identity
            recovery.mkdir(parents=True)
            receipt = recovery / ('step-' + 'b' * 32 + '.json')
            local_build.write_cleanup_receipt(receipt, 1234, 9)
            reference = {'completion_relative': receipt.relative_to(state).as_posix()}
            attempt = {'schema': 2, 'id': identity, 'status': 'failed', 'validate': False,
                       'previous_build_retained': False,
                       'raw_output_transition': {'state': 'migrated', 'build_step': reference}}
            journal = state / 'latest-attempt.json'
            local_build.atomic_json(journal, attempt)
            local_build.atomic_json(recovery / 'attempt.json', attempt)
            before, proof = journal.read_bytes(), receipt.read_bytes()
            local_build.reconcile_previous(root, state)
            after = journal.read_bytes()
            require_stopped_worker_reconciliation(before, after)
            self.assertNotEqual(before, after)
            self.assertEqual(receipt.read_bytes(), proof)
            self.assertEqual(json.loads((recovery / 'attempt.json').read_text()), json.loads(after))
            local_build.reconcile_previous(root, state)
            self.assertEqual(journal.read_bytes(), after)
            self.assertFalse((root / 'build').exists())
            for field, value in (('id', 'c' * 32), ('status', 'candidate-built'),
                                 ('previous_build_retained', True)):
                with self.subTest(field=field):
                    changed = dict(json.loads(after), **{field: value})
                    with self.assertRaises(AssertionError):
                        require_stopped_worker_reconciliation(before, json.dumps(changed))

    def test_driver_checks_remain_enabled_under_optimization(self):
        # Compile the actual guard under the requested optimization. Importing
        # the complete driver in a timed subprocess adds interpreter startup
        # and unrelated build imports to a control of this one function.
        source = ast.parse(Path(__file__).read_text(encoding='utf-8'))
        guards = [node for node in source.body
                  if isinstance(node, ast.FunctionDef) and node.name == 'require']
        self.assertEqual(len(guards), 1)
        self.assertEqual(guards[0].decorator_list, [])
        for optimization in (1, 2):
            with self.subTest(optimization=optimization):
                namespace = {}
                compiled = compile(ast.Module(body=guards, type_ignores=[]), __file__, 'exec',
                                   optimize=optimization)
                exec(compiled, namespace)
                self.assertIsNone(namespace['require'](True, 'valid optimized driver control'))
                with self.assertRaisesRegex(AssertionError, '^optimized driver control$'):
                    namespace['require'](False, 'optimized driver control')


@unittest.skipUnless(os.name == 'nt', 'native Windows console Ctrl+Break control')
class WindowsLocalCancellationTests(unittest.TestCase):
    def test_ctrl_break_proves_cleanup_and_preserves_raw_output_ownership(self):
        # A private console makes the control independent of whether the CI
        # service itself owns a console, and keeps the test runner unsignalled.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            import venv
            venv.EnvBuilder(with_pip=False).create(root / 'venv')
            interpreter = root / 'venv/Scripts/python.exe'
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = subprocess.SW_HIDE
            with (root / 'driver.log').open('w') as log:
                result = subprocess.run([str(interpreter), __file__, '--console-driver', str(root)],
                                        stdout=log, stderr=subprocess.STDOUT,
                                        creationflags=subprocess.CREATE_NEW_CONSOLE,
                                        startupinfo=startup, timeout=DRIVER_TIMEOUT)
            diagnostics = '\n'.join(path.read_text() for path in root.rglob('*.log'))
            self.assertEqual(result.returncode, 0, diagnostics)
            for mode in ('owner', 'supervisor', 'supervisor-output'):
                observation = json.loads((root / mode / 'cancellation-observation.json').read_text(encoding='ascii'))
                self.assertEqual(observation['receipt_worker_pid'], observation['expected_worker_pid'])
                self.assertIs(observation['original_worker_handles_signalled'], True)
                self.assertIs(observation['driver_in_virtual_environment'], True)
                self.assertEqual(observation['receipt_expected_identity_basis'], 'base-interpreter-fixture-parent')
                print('TPRM_LOCAL_CANCELLATION_OBSERVATION ' + json.dumps(observation, ensure_ascii=True), flush=True)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--console-driver':
        raise SystemExit(console_driver(Path(sys.argv[2])))
    if len(sys.argv) == 4 and sys.argv[1] == '--owner':
        raise SystemExit(run_owner(Path(sys.argv[2]), sys.argv[3]))
    unittest.main()
