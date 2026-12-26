"""Certified output moves: process-crash models and native platform controls."""

import hashlib
import inspect
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import raw_output_move as moves
from output_move_fixtures import synthetic_output_moves


def native_write_open_error(path):
    """Observe the native writer-open result without the CRT errno mapping."""
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    # GENERIC_WRITE, all sharing modes, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL.
    # Never create or truncate the payload, even if the guard is missing.
    handle = kernel.CreateFileW(str(path), 0x40000000, 7, None, 3, 0x80, None)
    error = ctypes.get_last_error()
    if handle == ctypes.c_void_p(-1).value:
        return error
    if handle in (None, 0):
        raise AssertionError('native writer probe returned an unexpected null handle')
    if not kernel.CloseHandle(handle):
        raise ctypes.WinError(ctypes.get_last_error())
    return 0


class NativeWriteProbeTests(unittest.TestCase):
    def test_denied_probe_keeps_native_error_and_never_closes_an_invalid_handle(self):
        import ctypes
        kernel = mock.Mock()
        kernel.CreateFileW.return_value = ctypes.c_void_p(-1).value
        with mock.patch.object(ctypes, 'WinDLL', return_value=kernel, create=True), \
             mock.patch.object(ctypes, 'get_last_error', return_value=32, create=True):
            self.assertEqual(native_write_open_error(Path('fixture-payload')), 32)
        kernel.CreateFileW.assert_called_once_with('fixture-payload', 0x40000000, 7, None, 3, 0x80, None)
        kernel.CloseHandle.assert_not_called()

    def test_admitted_probe_retires_the_handle_and_does_not_reuse_stale_error(self):
        import ctypes
        kernel = mock.Mock()
        kernel.CreateFileW.return_value = 101
        kernel.CloseHandle.return_value = True
        with mock.patch.object(ctypes, 'WinDLL', return_value=kernel, create=True), \
             mock.patch.object(ctypes, 'get_last_error', return_value=32, create=True):
            self.assertEqual(native_write_open_error(Path('fixture-payload')), 0)
        kernel.CloseHandle.assert_called_once_with(101)


class NativeMoveLifetimeTests(unittest.TestCase):
    def setUp(self):
        self.operations = []
        self.patch = mock.patch.object(moves, '_unsettled_native_moves', self.operations)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def test_pending_keeps_arguments_and_refuses_a_second_native_entry(self):
        operation = {'buffer': bytearray(b'pending native buffer'), 'handles': (101, 102)}
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'remains pending'):
            moves._invoke_retained_rename(operation, lambda: 0x103)
        self.assertIs(self.operations[0], operation)
        second = mock.Mock(return_value=0)
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'no confirmed terminal'):
            moves._invoke_retained_rename({}, second)
        second.assert_not_called()

    def test_interruption_keeps_arguments_without_inventing_a_terminal_status(self):
        operation = {'buffer': bytearray(b'unknown result'), 'handles': (201, 202)}
        interrupt = KeyboardInterrupt('native return was interrupted')
        with self.assertRaises(KeyboardInterrupt) as caught:
            moves._invoke_retained_rename(operation, mock.Mock(side_effect=interrupt))
        self.assertIs(caught.exception, interrupt)
        self.assertIs(self.operations[0], operation)

    def test_terminal_failure_releases_arguments_but_preserves_the_error_status(self):
        status = -1073741771  # STATUS_OBJECT_NAME_COLLISION, not success.
        self.assertEqual(moves._invoke_retained_rename({}, lambda: status), status)
        self.assertEqual(self.operations, [])

    def test_unsettled_native_move_cannot_be_inspected_as_a_completed_certificate(self):
        self.operations.append({'handles': (101, 102)})
        with mock.patch.object(moves, '_load') as load, self.assertRaisesRegex(
                moves.OutputMoveRefusal, 'no confirmed terminal'):
            moves.inspect_output_move(Path('.'), 'a' * 32, 'private-promotion', {}, lambda _: True)
        load.assert_not_called()

    @unittest.skipUnless(os.name == 'nt', 'actual Windows retained directory handles')
    def test_injected_pending_or_interruption_keeps_real_handles_after_context_exit(self):
        # The status is injected before kernel entry. Real directory handles
        # exercise the finalizer; this does not simulate completed native I/O.
        program = inspect.getsource(native_write_open_error) + '''
import ctypes, json, os, sys
from ctypes import wintypes
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import raw_output_move as moves
root, mode = Path(sys.argv[2]), sys.argv[3]
source, parent = root / 'source', root / 'destination-root'
source.mkdir()
parent.mkdir()
(source / 'payload').write_bytes(b'original source')
assert native_write_open_error(source / 'payload') == 0
destination = parent / 'published'
source_identity = moves.native_identity(source, directory=True)
parent_identity = moves.native_identity(parent, directory=True)
(root / 'records').mkdir()
certificate = {'anchor': 'records/anchor.json', 'nonce': 'a' * 64,
               'inventory': moves._inventory(source)['entries']}
original_invoke = moves._invoke_retained_rename
captured = []
def inject(operation, unused_native_call):
    captured.append((id(operation), ctypes.addressof(operation['buffer']),
                     ctypes.addressof(operation['io_status'])))
    def status_without_kernel_entry():
        if mode == 'pending':
            return 0x103
        raise KeyboardInterrupt('injected native-return interruption')
    return original_invoke(operation, status_without_kernel_entry)
moves._invoke_retained_rename = inject
try:
    with moves._retained_source_move(source, destination, source_identity, parent_identity) as rename:
        with moves._retained_payload_files(root, source, certificate):
            rename()
except moves.OutputMoveRefusal as error:
    assert mode == 'pending' and 'remains pending' in str(error), repr(error)
except KeyboardInterrupt as error:
    assert mode == 'interrupted' and 'injected native-return' in str(error), repr(error)
else:
    raise AssertionError('the injected nonterminal result was accepted')
assert len(moves._unsettled_native_moves) == len(captured) == 1
operation = moves._unsettled_native_moves[0]
assert captured[0] == (id(operation), ctypes.addressof(operation['buffer']),
                       ctypes.addressof(operation['io_status']))
assert operation['io_status'].value.status == 0x103
assert len(operation['handles']) == 2 and len(operation['buffer']) > 0
assert len(operation['content_guards']) == 1
get_handle = ctypes.WinDLL('kernel32', use_last_error=True).GetHandleInformation
get_handle.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
get_handle.restype = wintypes.BOOL
for handle in operation['handles']:
    flags = wintypes.DWORD()
    if not get_handle(handle, ctypes.byref(flags)):
        raise ctypes.WinError(ctypes.get_last_error())
try:
    os.rename(source, root / 'displaced')
except OSError as error:
    assert error.winerror == 32, repr(error)
else:
    raise AssertionError('retained source handle was closed during context exit')
child_write_error = native_write_open_error(source / 'payload')
assert child_write_error == 32, ('payload guard native write-open result', child_write_error)
try:
    with moves._retained_source_move(source, destination, source_identity, parent_identity):
        raise AssertionError('another native movement was admitted')
except moves.OutputMoveRefusal as error:
    assert 'no confirmed terminal' in str(error), repr(error)
assert len(captured) == 1 and len(moves._unsettled_native_moves) == 1
assert (source / 'payload').read_bytes() == b'original source'
assert not destination.exists() and not (root / 'displaced').exists()
print(json.dumps({'injected_result': mode, 'retained_native_handles': 2,
                  'retained_content_guard_owners': 1, 'kernel_rename_called': False}, sort_keys=True))
'''
        for mode in ('pending', 'interrupted'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                result = subprocess.run([sys.executable, '-I', '-c', program, str(ROOT / 'scripts'),
                                         temporary, mode], capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    'injected_result': mode, 'retained_native_handles': 2,
                    'retained_content_guard_owners': 1, 'kernel_rename_called': False})


class OutputMoveTests(unittest.TestCase):
    def setUp(self):
        native = self._testMethodName in (
            'test_retained_source_cannot_be_replaced_before_the_handle_rename',
            'test_native_rename_refuses_a_destination_created_after_handle_admission')
        if not native:
            self.model = synthetic_output_moves()
            self.model.__enter__()
            self.addCleanup(self.model.__exit__, None, None, None)
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.identity = 'a' * 32
        self.recovery = self.root / '.local-validation/recovery' / self.identity
        self.recovery.mkdir(parents=True)
        self.proof = self.recovery / ('step-' + 'b' * 32 + '.json')
        self.proof.write_bytes(moves.canonical({'fixture': 'successful original cleanup receipt'}))
        self.binding = {'path': self.proof.relative_to(self.root).as_posix(),
                        'sha256': hashlib.sha256(self.proof.read_bytes()).hexdigest()}
        self.journal = self.root / '.local-validation/latest-attempt.json'
        self.destination = self.root / 'build'

    def verify_proof(self, binding):
        return (binding == self.binding and self.proof.is_file()
                and hashlib.sha256(self.proof.read_bytes()).hexdigest() == binding['sha256'])

    def source(self, operation):
        source = (self.root / '.local-validation/work' / self.identity / 'build'
                  if operation == 'private-promotion' else self.recovery / 'previous-build')
        (source / 'libs').mkdir(parents=True)
        (source / 'libs/mod.jar').write_bytes(b'fixture output bytes')
        (source / 'empty').mkdir()
        return source

    def prepare(self, operation='private-promotion'):
        source = self.source(operation)
        reference = moves.prepare_output_move(self.root, self.identity, operation, self.binding, self.verify_proof)
        return source, reference

    def intent(self, reference):
        with self.journal.open('wb') as stream:
            stream.write(moves.canonical({'attempt_id': self.identity, 'output_move': reference}))
            stream.flush()
            os.fsync(stream.fileno())

    def inspect(self, reference, operation='private-promotion'):
        return moves.inspect_output_move(self.root, self.identity, operation, reference, self.verify_proof)

    def perform(self, reference, operation='private-promotion', persist=None):
        return moves.perform_output_move(self.root, self.identity, operation, reference,
                                         persist or self.intent, self.verify_proof)

    def test_private_promotion_preserves_the_immutable_certificate_and_exact_output(self):
        source, reference = self.prepare()
        raw = (self.root / reference['path']).read_bytes()
        self.assertEqual(self.inspect(reference), 'prepared')
        self.assertEqual(self.perform(reference), 'completed')
        self.assertFalse(source.exists())
        self.assertEqual(self.inspect(reference), 'completed')
        self.assertEqual((self.destination / 'libs/mod.jar').read_bytes(), b'fixture output bytes')
        self.assertEqual((self.root / reference['path']).read_bytes(), raw)
        self.assertEqual(json.loads(self.journal.read_bytes())['output_move'], reference)

    def test_preflight_source_replacement_is_rejected_before_foreign_marker_creation(self):
        source = self.source('private-promotion')
        original = self.root / 'retained-preflight-source'
        preflight = moves.preflight_output_move
        def replace_after_preflight(path):
            inventory = preflight(path)
            os.rename(source, original)
            source.mkdir()
            (source / 'foreign').write_bytes(b'unrelated tree')
            return inventory
        with mock.patch.object(moves, 'preflight_output_move', replace_after_preflight):
            with self.assertRaisesRegex(moves.OutputMoveRefusal, 'source identity differs|differs from the certificate'):
                moves.prepare_output_move(self.root, self.identity, 'private-promotion',
                                          self.binding, self.verify_proof)
        self.assertEqual([path.name for path in source.iterdir()], ['foreign'])
        self.assertEqual((source / 'foreign').read_bytes(), b'unrelated tree')
        self.assertEqual((original / 'libs/mod.jar').read_bytes(), b'fixture output bytes')
        self.assertFalse((self.recovery / 'raw-output-moves').exists())

    def test_original_journal_identity_is_checked_before_preparing_a_replacement(self):
        source = self.source('private-promotion')
        original_identity = moves.native_identity(source, directory=True)
        retained = self.root / 'original-private-output'
        os.rename(source, retained)
        source.mkdir()
        (source / 'foreign').write_bytes(b'unrelated replacement')
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'original preparation identity'):
            moves.prepare_output_move(self.root, self.identity, 'private-promotion', self.binding,
                                      self.verify_proof, expected_identity=original_identity)
        self.assertEqual(list(source.iterdir()), [source / 'foreign'])
        self.assertFalse((self.recovery / 'raw-output-moves').exists())
        self.assertEqual((retained / 'libs/mod.jar').read_bytes(), b'fixture output bytes')

    def test_no_worker_restore_uses_its_own_bound_operation(self):
        source, reference = self.prepare('previous-restoration')
        self.assertEqual(self.perform(reference, 'previous-restoration'), 'completed')
        self.assertFalse(source.exists())
        self.assertEqual(self.inspect(reference, 'previous-restoration'), 'completed')
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'path differs'):
            self.inspect(reference)

    def crash_at_rename(self, operation, after):
        source, reference = self.prepare(operation)
        input_path = self.root / 'fixture-input.json'
        input_path.write_bytes(moves.canonical({'attempt': self.identity, 'operation': operation,
                                               'reference': reference, 'binding': self.binding}))
        program = (
            'import hashlib, json, os, sys\n'
            'from pathlib import Path\n'
            'sys.path[:0] = sys.argv[1:3]\n'
            'import raw_output_move as moves\n'
            'sys.path.insert(0, str(Path(moves.__file__).parents[1] / "tests"))\n'
            'from contextlib import contextmanager\n'
            'from output_move_fixtures import enable_synthetic_output_moves\n'
            'model = enable_synthetic_output_moves()\n'
            'root = Path(sys.argv[3])\n'
            'data = json.loads((root / "fixture-input.json").read_bytes())\n'
            'def verify(binding):\n'
            '    return binding == data["binding"] and hashlib.sha256((root / binding["path"]).read_bytes()).hexdigest() == binding["sha256"]\n'
            'def persist(reference):\n'
            '    path = root / ".local-validation/latest-attempt.json"\n'
            '    with path.open("wb") as stream:\n'
            '        stream.write(moves.canonical({"attempt_id": data["attempt"], "output_move": reference}))\n'
            '        stream.flush()\n'
            '        os.fsync(stream.fileno())\n'
            'retained = moves._retained_source_move\n'
            '@contextmanager\n'
            'def interrupt(*args):\n'
            '    with retained(*args) as rename:\n'
            '        def move():\n'
            '            if sys.argv[4] == "after":\n'
            '                rename()\n'
            '            os._exit(73)\n'
            '        yield move\n'
            'moves._retained_source_move = interrupt\n'
            'moves.perform_output_move(root, data["attempt"], data["operation"], data["reference"], persist, verify)\n')
        import verify_dependency_snapshot_source
        result = subprocess.run([sys.executable, '-I', '-c', program, str(Path(moves.__file__).parent),
                                 str(Path(verify_dependency_snapshot_source.__file__).parent),
                                 str(self.root), 'after' if after else 'before'],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 73, result.stderr)
        recovered = json.loads(self.journal.read_bytes())['output_move']
        self.assertEqual(recovered, reference)
        self.assertEqual(self.inspect(recovered, operation), 'completed' if after else 'prepared')
        if after:
            with self.assertRaisesRegex(moves.OutputMoveRefusal, 'already completed'):
                self.perform(recovered, operation)
            self.assertFalse(source.exists())
        else:
            self.assertEqual(self.perform(recovered, operation), 'completed')
        self.assertEqual((self.destination / 'libs/mod.jar').read_bytes(), b'fixture output bytes')

    def test_process_loss_before_private_promotion_preserves_resumable_intent(self):
        self.crash_at_rename('private-promotion', False)

    def test_process_loss_after_private_promotion_recovers_without_completion_write(self):
        self.crash_at_rename('private-promotion', True)

    def test_process_loss_before_restoration_preserves_resumable_intent(self):
        self.crash_at_rename('previous-restoration', False)

    def test_process_loss_after_restoration_recovers_without_completion_write(self):
        self.crash_at_rename('previous-restoration', True)

    def test_intent_write_failure_cannot_enter_the_rename(self):
        source, reference = self.prepare()
        entered = []
        retained = moves._retained_source_move
        @contextmanager
        def observed(*arguments):
            with retained(*arguments) as rename:
                def invoked():
                    entered.append(True)
                    return rename()
                yield invoked
        def fail(_):
            raise OSError('controlled intent I/O failure')
        with mock.patch.object(moves, '_retained_source_move', observed), self.assertRaisesRegex(OSError, 'intent I/O'):
            self.perform(reference, persist=fail)
        self.assertEqual(entered, [])
        self.assertTrue(source.is_dir())
        self.assertFalse(self.destination.exists())
        self.assertEqual(self.inspect(reference), 'prepared')

    def test_competing_destination_is_never_replaced_or_deleted(self):
        source, reference = self.prepare()
        def compete(ref):
            self.intent(ref)
            self.destination.mkdir()
            (self.destination / 'foreign').write_bytes(b'foreign output')
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'unknown or conflicted'):
            self.perform(reference, persist=compete)
        self.assertTrue(source.is_dir())
        self.assertEqual((self.destination / 'foreign').read_bytes(), b'foreign output')

    def test_neither_original_name_is_not_treated_as_a_completed_move(self):
        source, reference = self.prepare()
        retained = self.root / 'independent-retained-output'
        os.rename(source, retained)
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'unknown or conflicted'):
            self.inspect(reference)
        self.assertEqual((retained / 'libs/mod.jar').read_bytes(), b'fixture output bytes')

    def test_complete_byte_copy_and_nonce_copy_do_not_prove_original_directory_identity(self):
        source, reference = self.prepare()
        original = self.root / 'original-output'
        os.rename(source, original)
        shutil.copytree(original, source)
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'directory identity differs'):
            self.inspect(reference)
        self.assertTrue(original.is_dir())
        self.assertFalse(self.destination.exists())

    def test_marker_anchor_rejects_byte_copy_even_if_directory_identity_is_reused(self):
        source, reference = self.prepare()
        certificate = json.loads((self.root / reference['path']).read_bytes())
        marker = source / certificate['marker_name']
        previous = self.root / 'retained-original-marker'
        os.rename(marker, previous)
        marker.write_bytes(previous.read_bytes())
        # Root identity is unchanged; copied nonce bytes cannot replace the
        # original file still reserved by the physical recovery anchor.
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'marker identity differs'):
            self.inspect(reference)
        self.assertEqual(marker.read_bytes(), previous.read_bytes())

    def test_same_length_file_change_with_preserved_mtime_is_rejected(self):
        source, reference = self.prepare()
        jar = source / 'libs/mod.jar'
        info = jar.stat()
        jar.write_bytes(b'x' * info.st_size)
        os.utime(jar, ns=(info.st_atime_ns, info.st_mtime_ns))
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'inventory differs'):
            self.inspect(reference)
        self.assertEqual(jar.stat().st_mtime_ns, info.st_mtime_ns)

    def test_inventory_includes_empty_directories(self):
        source, reference = self.prepare()
        (source / 'additional-empty').mkdir()
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'inventory differs'):
            self.inspect(reference)

    def test_completion_refuses_a_source_recreated_during_destination_inspection(self):
        source, reference = self.prepare()
        self.perform(reference)
        matches = moves._matches
        def recreate(root, path, certificate):
            matches(root, path, certificate)
            if path == self.destination:
                source.mkdir()
                (source / 'foreign').write_bytes(b'independent output')
        with mock.patch.object(moves, '_matches', recreate), self.assertRaisesRegex(
                moves.OutputMoveRefusal, 'source reappeared'):
            self.inspect(reference)
        self.assertEqual((source / 'foreign').read_bytes(), b'independent output')
        self.assertEqual((self.destination / 'libs/mod.jar').read_bytes(), b'fixture output bytes')

    @unittest.skipUnless(os.name == 'nt', 'native Windows source sharing control')
    def test_retained_source_cannot_be_replaced_before_the_handle_rename(self):
        # Exercise the real retained-handle primitive without entering the
        # unavailable certified directory-membership protocol.
        source = self.source('private-promotion')
        anchors = self.recovery / 'native-primitive-anchors'
        anchors.mkdir()
        certificate = {'anchor': (anchors / 'anchor.json').relative_to(self.root).as_posix(),
                       'nonce': 'a' * 64, 'inventory': moves._inventory(source)['entries']}
        self.assertEqual(native_write_open_error(source / 'libs/mod.jar'), 0)
        blocked = []
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'directory-membership exclusion'):
            moves.require_certified_namespace_move()
        with moves._retained_source_move(source, self.destination,
                                        moves.native_identity(source, directory=True),
                                        moves.native_identity(self.root, directory=True)) as rename:
            with moves._retained_payload_files(self.root, source, certificate):
                try:
                    os.rename(source, self.root / 'displaced')
                except OSError as error:
                    self.assertEqual(error.winerror, 32)
                    blocked.append('source')
                else:
                    self.fail('retained native source was replaceable')
                self.assertEqual(native_write_open_error(source / 'libs/mod.jar'), 32)
                blocked.append('payload')
                rename()
        self.assertEqual(blocked, ['source', 'payload'])
        self.assertFalse(source.exists())
        self.assertEqual((self.destination / 'libs/mod.jar').read_bytes(), b'fixture output bytes')
        import platform
        print('TPRM_NATIVE_OUTPUT_MOVE_OBSERVATION ' + json.dumps({
            'schema': 1, 'control': 'retained-source-no-replace',
            'pid': os.getpid(), 'machine': platform.machine(),
            'source_replacement_winerror': 32, 'source_absent': not source.exists(),
            'child_write_winerror': 32,
            'certified_publication_supported': False,
            'destination_identity': moves.native_identity(self.destination, directory=True),
            'destination_payload_sha256': hashlib.sha256(
                (self.destination / 'libs/mod.jar').read_bytes()).hexdigest(),
        }, sort_keys=True, ensure_ascii=True), flush=True)

    @unittest.skipUnless(os.name == 'nt', 'native Windows no-replacement rename')
    def test_native_rename_refuses_a_destination_created_after_handle_admission(self):
        source = self.source('private-promotion')
        original_inventory = moves._inventory(source)
        source_identity = moves.native_identity(source, directory=True)
        parent_identity = moves.native_identity(self.destination.parent, directory=True)
        with moves._retained_source_move(source, self.destination, source_identity, parent_identity) as rename:
            self.destination.mkdir()
            foreign = self.destination / 'foreign'
            foreign.write_bytes(b'independent destination')
            destination_identity = moves.native_identity(self.destination, directory=True)
            with self.assertRaises(OSError) as caught:
                rename()
            self.assertIn(caught.exception.winerror, (80, 183), repr(caught.exception))
        self.assertEqual(moves._inventory(source), original_inventory)
        self.assertEqual(moves.native_identity(source, directory=True), source_identity)
        self.assertEqual(moves.native_identity(self.destination, directory=True), destination_identity)
        self.assertEqual(list(self.destination.iterdir()), [foreign])
        self.assertEqual(foreign.read_bytes(), b'independent destination')

    def test_missing_original_proof_blocks_recovery_of_an_otherwise_exact_destination(self):
        _, reference = self.prepare()
        self.perform(reference)
        self.proof.unlink()
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'original proof was not accepted'):
            self.inspect(reference)
        self.assertEqual((self.destination / 'libs/mod.jar').read_bytes(), b'fixture output bytes')

    def test_false_or_absent_proof_callback_result_is_not_authorization(self):
        source = self.source('private-promotion')
        before = set(source.iterdir())
        for result in (False, None, {}, 'accepted'):
            with self.subTest(result=result), self.assertRaisesRegex(moves.OutputMoveRefusal, 'proof was not accepted'):
                moves.prepare_output_move(self.root, self.identity, 'private-promotion', self.binding,
                                          lambda binding: result)
        self.assertEqual(set(source.iterdir()), before)
        self.assertFalse((self.recovery / 'raw-output-moves').exists())

    def test_unsupported_native_identity_fails_before_source_or_journal_mutation(self):
        source = self.source('private-promotion')
        before = set(source.iterdir())
        with mock.patch.object(moves, 'native_identity', side_effect=moves.OutputMoveRefusal('unsupported')), \
                self.assertRaisesRegex(moves.OutputMoveRefusal, 'unsupported'):
            moves.prepare_output_move(self.root, self.identity, 'private-promotion', self.binding, self.verify_proof)
        self.assertEqual(set(source.iterdir()), before)
        self.assertFalse(self.journal.exists())
        self.assertFalse((self.recovery / 'raw-output-moves').exists())

    def test_certificate_edit_is_not_reinterpreted_as_a_new_operation(self):
        source, reference = self.prepare()
        path = self.root / reference['path']
        raw = path.read_bytes()
        path.write_bytes(raw.replace(b'private-promotion', b'private-promotion-modified'))
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'certificate bytes changed'):
            self.inspect(reference)
        self.assertTrue(source.is_dir())
        self.assertFalse(self.destination.exists())

    def test_symlink_payload_is_refused_without_publishing_a_certificate(self):
        source = self.source('private-promotion')
        foreign = self.root / 'foreign'
        foreign.write_bytes(b'preserved foreign bytes')
        try:
            (source / 'link').symlink_to(foreign)
        except OSError:
            if os.name == 'nt':
                self.skipTest('native Windows symlink privilege is unavailable')
            raise
        with self.assertRaisesRegex(moves.OutputMoveRefusal, 'non-regular entry'):
            moves.prepare_output_move(self.root, self.identity, 'private-promotion', self.binding, self.verify_proof)
        self.assertEqual(foreign.read_bytes(), b'preserved foreign bytes')
        self.assertFalse(self.destination.exists())
        self.assertFalse(list((self.recovery / 'raw-output-moves').glob('private-promotion-*.json')))

    def test_inventory_capacity_reserves_both_migration_and_restoration_markers(self):
        source = self.source('previous-restoration')
        inventory = moves._inventory(source)
        before = sorted(path.relative_to(source).as_posix() for path in source.rglob('*'))
        with mock.patch.object(moves, 'MAX_FILES', len(inventory['entries']) + 1):
            self.assertEqual(moves.preflight_output_move(source, reserved_markers=1), inventory)
            with self.assertRaisesRegex(moves.OutputMoveRefusal, 'reserve its recovery markers'):
                moves.preflight_output_move(source, reserved_markers=2)
        file_bytes = sum(row['bytes'] for row in inventory['entries'] if row['kind'] == 'file')
        with mock.patch.object(moves, 'MAX_BYTES', file_bytes + moves.MARKER_BYTE_RESERVE):
            with self.assertRaisesRegex(moves.OutputMoveRefusal, 'recovery marker bytes'):
                moves.preflight_output_move(source, reserved_markers=2)
        self.assertEqual(sorted(path.relative_to(source).as_posix() for path in source.rglob('*')), before)
        self.assertFalse((self.recovery / 'raw-output-moves').exists())


@unittest.skipUnless(sys.platform == 'linux', 'actual Linux movement refusal and descriptor limits')
class LinuxMoveAdmissionTests(unittest.TestCase):
    def test_native_source_bound_move_refuses_before_output_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'build'
            source.mkdir()
            (source / 'existing').write_bytes(b'preserved existing output')
            with mock.patch.object(moves, '_no_replace') as rename, self.assertRaisesRegex(
                    moves.OutputMoveRefusal, 'directory-membership exclusion'):
                moves.preflight_output_move(source)
            rename.assert_not_called()
            self.assertEqual(list(source.iterdir()), [source / 'existing'])
            self.assertEqual((source / 'existing').read_bytes(), b'preserved existing output')

    def test_low_descriptor_limit_is_reported_before_preparation_mutates_source(self):
        import resource
        _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < 16:
            self.skipTest('inherited descriptor hard limit is too low to create the fixture')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            program = '''import os, resource, sys
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
import raw_output_move as moves
from output_move_fixtures import synthetic_output_moves
root = Path(sys.argv[3])
identity = 'a' * 32
source = root / '.local-validation/work' / identity / 'build'
source.mkdir(parents=True)
(root / '.local-validation/recovery' / identity).mkdir(parents=True)
for index in range(100):
    (source / str(index)).write_bytes(b'payload')
hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
limit = 64 if hard == resource.RLIM_INFINITY else min(64, hard)
resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
with synthetic_output_moves():
    try:
        moves.prepare_output_move(root, identity, 'private-promotion', {'proof': True}, lambda _: True)
    except moves.OutputMoveRefusal as error:
        assert 'descriptor budget' in str(error), str(error)
    else:
        raise AssertionError('descriptor exhaustion was not checked')
assert len(list(source.iterdir())) == 100
assert not (root / '.local-validation/recovery' / identity / 'raw-output-moves').exists()
assert not (root / 'build').exists()
print('descriptor-budget-refused-before-preparation')
'''
            result = subprocess.run([sys.executable, '-I', '-c', program, str(ROOT / 'scripts'),
                                     str(ROOT / 'tests'), str(root)], capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('descriptor-budget-refused-before-preparation', result.stdout)

    def test_combined_payload_and_inventory_reader_peak_is_checked_before_preparation(self):
        program = '''import errno, json, os, resource, sys
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
import raw_output_move as moves
from output_move_fixtures import synthetic_output_moves
root = Path(sys.argv[3])
requested_hard = int(sys.argv[4])
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
if requested_hard:
    hard = requested_hard if hard == resource.RLIM_INFINITY else min(hard, requested_hard)
    soft = hard if soft == resource.RLIM_INFINITY else min(soft, hard)
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
limit = 150 if hard == resource.RLIM_INFINITY else min(150, hard)
resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
assert resource.getrlimit(resource.RLIMIT_NOFILE) == (limit, hard)
# Measure actual available slots in this isolated child. Inherited hard limits
# may be lower than 150, and a numeric descriptor budget is not permission to
# raise them. Leave room for one inventory and the complete reserved set,
# while making their overlapping peak exceed the real descriptor limit.
available = []
try:
    while True:
        available.append(os.open(os.devnull, os.O_RDONLY))
except OSError as error:
    assert error.errno == errno.EMFILE, error
finally:
    for descriptor in available:
        os.close(descriptor)
reserved = 2 + 32
remaining = len(available) - reserved
if remaining < 4:
    print('no valid single-inventory and overlapping-reader descriptor range')
    raise SystemExit(77)
count = remaining // 2 + 1
assert count + reserved < len(available) < 2 * count + reserved
identity = 'a' * 32
source = root / '.local-validation/work' / identity / 'build'
source.mkdir(parents=True)
(root / '.local-validation/recovery' / identity).mkdir(parents=True)
for index in range(count):
    (source / str(index)).write_bytes(b'payload')
with synthetic_output_moves():
    inventory = moves._inventory(source)
    assert len([row for row in inventory['entries'] if row['kind'] == 'file']) == count
    reserved_only = []
    try:
        for _ in range(count + reserved):
            reserved_only.append(os.open(os.devnull, os.O_RDONLY))
    finally:
        for descriptor in reserved_only:
            os.close(descriptor)
    try:
        moves.prepare_output_move(root, identity, 'private-promotion', {'proof': True}, lambda _: True)
    except moves.OutputMoveRefusal as error:
        assert 'descriptor budget' in str(error), str(error)
    else:
        raise AssertionError('one inventory fitted but the overlapping reader set was not reserved')
assert len(list(source.iterdir())) == count
assert not (root / '.local-validation/recovery' / identity / 'raw-output-moves').exists()
assert not (root / 'build').exists()
print(json.dumps({'control': 'combined-descriptor-budget-refused-before-preparation',
                  'hard_limit': hard, 'soft_limit': limit, 'payload_count': count,
                  'available_slots': len(available), 'requested_hard_limit': requested_hard}))
'''
        for requested_hard in (0, 128):
            with self.subTest(requested_hard=requested_hard), tempfile.TemporaryDirectory() as temporary:
                result = subprocess.run([sys.executable, '-I', '-c', program, str(ROOT / 'scripts'),
                                         str(ROOT / 'tests'), temporary, str(requested_hard)],
                                        capture_output=True, text=True, timeout=20)
                if result.returncode == 77:
                    self.skipTest(result.stdout.strip())
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                observed = json.loads(result.stdout)
                self.assertEqual(observed['control'], 'combined-descriptor-budget-refused-before-preparation')
                self.assertEqual(observed['requested_hard_limit'], requested_hard)
                self.assertGreater(observed['payload_count'], 0)
                if requested_hard:
                    import resource
                    original_hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
                    expected = requested_hard if original_hard == resource.RLIM_INFINITY else min(
                        original_hard, requested_hard)
                    self.assertEqual(observed['hard_limit'], expected)


class CertifiedNamespaceAdmissionTests(unittest.TestCase):
    def test_no_current_host_certifies_directory_membership_before_reading_or_mutating(self):
        # A source handle or a directory oplock does not exclude additions.
        # No current platform implementation may reach preparation or recovery
        # merely because its lower-level rename primitive is available.
        for operation in ('preflight', 'prepare', 'inspect', 'perform'):
            with self.subTest(operation=operation), \
                    mock.patch.object(moves, 'require_source_bound_move'), \
                    mock.patch.object(moves, '_layout') as layout, \
                    mock.patch.object(moves, '_load') as load, \
                    self.assertRaisesRegex(moves.OutputMoveRefusal, 'directory-membership exclusion'):
                args = (Path('.'), 'a' * 32, 'private-promotion', {}, lambda _: True)
                if operation == 'preflight':
                    moves.preflight_output_move(Path('.'))
                elif operation == 'prepare':
                    moves.prepare_output_move(*args)
                elif operation == 'inspect':
                    moves.inspect_output_move(*args)
                else:
                    moves.perform_output_move(*args[:-1], lambda _: None, args[-1])
            layout.assert_not_called()
            load.assert_not_called()


if __name__ == '__main__':
    unittest.main()
