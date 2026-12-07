"""Certified output moves: process-crash models and native platform controls."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import raw_output_move as moves
from output_move_fixtures import synthetic_output_moves


class OutputMoveTests(unittest.TestCase):
    def setUp(self):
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
        def fail(_):
            raise OSError('controlled intent I/O failure')
        with mock.patch.object(moves, '_no_replace') as rename, self.assertRaisesRegex(OSError, 'intent I/O'):
            self.perform(reference, persist=fail)
        rename.assert_not_called()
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
        source, reference = self.prepare()
        blocked = []
        def persist(ref):
            self.intent(ref)
            try:
                os.rename(source, self.root / 'displaced')
            except OSError as error:
                self.assertEqual(error.winerror, 32)
                blocked.append(True)
            else:
                self.fail('retained native source was replaceable')
        self.assertEqual(self.perform(reference, persist=persist), 'completed')
        self.assertEqual(blocked, [True])
        self.assertFalse(source.exists())
        self.assertEqual((self.destination / 'libs/mod.jar').read_bytes(), b'fixture output bytes')
        import platform
        print('TPRM_NATIVE_OUTPUT_MOVE_OBSERVATION ' + json.dumps({
            'schema': 1, 'control': 'retained-source-no-replace',
            'pid': os.getpid(), 'machine': platform.machine(),
            'source_replacement_winerror': 32, 'source_absent': not source.exists(),
            'destination_identity': moves.native_identity(self.destination, directory=True),
            'destination_payload_sha256': hashlib.sha256(
                (self.destination / 'libs/mod.jar').read_bytes()).hexdigest(),
        }, sort_keys=True, ensure_ascii=True), flush=True)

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


@unittest.skipUnless(sys.platform == 'linux', 'actual Linux movement refusal and descriptor limits')
class LinuxMoveAdmissionTests(unittest.TestCase):
    def test_native_source_bound_move_refuses_before_output_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'build'
            source.mkdir()
            (source / 'existing').write_bytes(b'preserved existing output')
            with mock.patch.object(moves, '_no_replace') as rename, self.assertRaisesRegex(
                    moves.OutputMoveRefusal, 'source-bound output movement is unavailable'):
                moves.preflight_output_move(source)
            rename.assert_not_called()
            self.assertEqual(list(source.iterdir()), [source / 'existing'])
            self.assertEqual((source / 'existing').read_bytes(), b'preserved existing output')

    def test_low_descriptor_limit_is_reported_before_preparation_mutates_source(self):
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
resource.setrlimit(resource.RLIMIT_NOFILE, (64, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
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


if __name__ == '__main__':
    unittest.main()
