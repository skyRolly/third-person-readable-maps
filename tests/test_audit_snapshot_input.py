"""Exact-byte analysis controls for mutable dependency snapshot paths."""
import argparse
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import json
import math
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import audit_snapshot_input as snapshot_input
import audit_dependencies as maintenance
import audit_candidate_dependencies as candidate
import scan_dependency_snapshot as scanner


class SnapshotFixture:
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / 'snapshot.json'
        self.snapshot = {'sha': 'a' * 40, 'ref': 'refs/heads/mc/1.21.11',
                         'manifests': {'build': {'resolved': {
                             'library': {'package_url': 'pkg:maven/example/one@1'}}}}}
        self.raw = (json.dumps(self.snapshot, indent=2) + '\n').encode('ascii')
        self.path.write_bytes(self.raw)
        self.sha256 = hashlib.sha256(self.raw).hexdigest()

    def expected(self):
        return snapshot_input.read_snapshot(self.path, self.sha256, len(self.raw))


class SnapshotInputTests(SnapshotFixture, unittest.TestCase):
    def test_same_raw_bytes_supply_parsed_inventory_and_reported_identity(self):
        for expected in (False, True):
            with self.subTest(expected=expected):
                snapshot, evidence = self.expected() if expected else snapshot_input.read_snapshot(self.path)
                self.assertEqual(snapshot, self.snapshot)
                self.assertEqual(evidence, {'snapshot_sha256': self.sha256, 'snapshot_bytes': len(self.raw),
                    'snapshot_binding': 'matched-expected' if expected else 'observed-only'})

    def test_same_length_rewrite_with_restored_mtime_rejects_original_expectation(self):
        stamp = self.path.stat()
        changed = self.raw.replace(b'example/one@1', b'example/two@1')
        self.assertEqual(len(changed), len(self.raw))
        self.path.write_bytes(changed)
        os.utime(self.path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        self.assertEqual(self.path.stat().st_mtime_ns, stamp.st_mtime_ns)
        with self.assertRaises(snapshot_input.SnapshotInputError) as caught:
            self.expected()
        self.assertEqual(caught.exception.evidence, {'snapshot_sha256': hashlib.sha256(changed).hexdigest(),
            'snapshot_bytes': len(changed), 'snapshot_binding': 'mismatch'})

    def test_replacement_after_read_cannot_change_the_parsed_snapshot(self):
        original = os.fdopen
        reads = []
        changed = self.raw.replace(b'example/one@1', b'example/two@1')

        @contextmanager
        def rewrite_after_read(*args, **kwargs):
            with original(*args, **kwargs) as stream:
                class ReadOnce:
                    def read(inner, limit):
                        reads.append(limit)
                        self.assertEqual(len(reads), 1, 'snapshot reopened or read a second time')
                        raw = stream.read(limit)
                        self.path.write_bytes(changed)
                        return raw
                yield ReadOnce()

        with patch.object(snapshot_input.os, 'fdopen', side_effect=rewrite_after_read):
            snapshot, evidence = self.expected()
        self.assertEqual(reads, [snapshot_input.MAX_JSON_BYTES + 1])
        self.assertEqual(snapshot, self.snapshot)
        self.assertEqual(evidence['snapshot_sha256'], self.sha256)
        self.assertEqual(evidence['snapshot_binding'], 'matched-expected')
        self.assertEqual(self.path.read_bytes(), changed)

    def test_digest_and_size_are_independent_required_checks(self):
        for digest, count in (('0' * 64, len(self.raw)), (self.sha256, len(self.raw) + 1)):
            with self.subTest(digest=digest, count=count), self.assertRaises(
                    snapshot_input.SnapshotInputError) as caught:
                snapshot_input.read_snapshot(self.path, digest, count)
            self.assertEqual(caught.exception.evidence['snapshot_binding'], 'mismatch')

    def test_expected_pair_rejects_partial_or_noncanonical_values_before_file_open(self):
        invalid = [(self.sha256, None), (None, len(self.raw)), ('ABCDEF' * 10 + 'ABCD', len(self.raw)),
                   ('g' * 64, len(self.raw)), (self.sha256, True), (self.sha256, str(len(self.raw))),
                   (self.sha256, -1), (self.sha256, snapshot_input.MAX_JSON_BYTES + 1)]
        with patch.object(snapshot_input.os, 'open') as opened:
            for digest, count in invalid:
                with self.subTest(digest=digest, count=count), self.assertRaises(snapshot_input.SnapshotInputError):
                    snapshot_input.read_snapshot(self.path, digest, count)
            opened.assert_not_called()
        parser = argparse.ArgumentParser()
        snapshot_input.add_snapshot_binding_arguments(parser)
        for count in ('01', '+1', '-1', ' 1', '1.0', '1e2', '9' * 5000):
            with self.subTest(count=count[:20]), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                parser.parse_args(['--expected-snapshot-bytes', count])
            self.assertEqual(caught.exception.code, 2)
        self.assertEqual(parser.parse_args(['--expected-snapshot-bytes', str(len(self.raw))]).expected_snapshot_bytes,
                         len(self.raw))

    def test_invalid_json_keeps_complete_input_identity_and_never_silently_normalizes(self):
        invalid = [b'[]', b'{"sha":1,"sha":2}', b'{"nested":{"x":1,"x":2}}',
                   b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}', b'{', b'\xff',
                   b'\xef\xbb\xbf{}', b'{"x":' + b'[' * 10000 + b'0' + b']' * 10000 + b'}']
        for raw in invalid:
            self.path.write_bytes(raw)
            with self.subTest(raw=raw[:40]):
                with self.assertRaises(snapshot_input.SnapshotInputError) as caught:
                    snapshot_input.read_snapshot(self.path)
                self.assertEqual(caught.exception.evidence['snapshot_sha256'], hashlib.sha256(raw).hexdigest())
                self.assertEqual(caught.exception.evidence['snapshot_bytes'], len(raw))

    def test_oversized_prefix_is_never_reported_as_complete_snapshot_identity(self):
        self.path.write_bytes(b' ' * 129)
        with patch.object(snapshot_input, 'MAX_JSON_BYTES', 128), self.assertRaises(
                snapshot_input.SnapshotInputError) as caught:
            snapshot_input.read_snapshot(self.path)
        self.assertEqual(caught.exception.evidence, {})

    def test_overflowing_float_tokens_refuse_with_complete_input_identity(self):
        for token in (b'1e999', b'-1e999', b'1.7976931348623159e308', b'-1.7976931348623159e308'):
            with self.subTest(token=token):
                raw = b'{"x":' + token + b'}'
                self.path.write_bytes(raw)
                digest = hashlib.sha256(raw).hexdigest()
                with self.assertRaisesRegex(snapshot_input.SnapshotInputError, 'non-finite') as caught:
                    snapshot_input.read_snapshot(self.path, digest, len(raw))
                self.assertEqual(caught.exception.evidence,
                                 {'snapshot_sha256': digest, 'snapshot_bytes': len(raw),
                                  'snapshot_binding': 'matched-expected'})

    def test_finite_float_boundaries_and_underflow_keep_exact_input_identity(self):
        controls = ((b'1.7976931348623157e308', sys.float_info.max),
                    (b'-1.7976931348623157e308', -sys.float_info.max),
                    (b'5e-324', float.fromhex('0x0.0000000000001p-1022')),
                    (b'-5e-324', -float.fromhex('0x0.0000000000001p-1022')),
                    (b'1e-999', 0.0), (b'-1e-999', -0.0))
        for token, expected in controls:
            with self.subTest(token=token):
                raw = b'{"x":' + token + b'}'
                self.path.write_bytes(raw)
                digest = hashlib.sha256(raw).hexdigest()
                observed, evidence = snapshot_input.read_snapshot(self.path, digest, len(raw))
                self.assertTrue(math.isfinite(observed['x']))
                self.assertEqual(observed['x'], expected)
                self.assertEqual(math.copysign(1.0, observed['x']), math.copysign(1.0, expected))
                self.assertEqual(evidence, {'snapshot_sha256': digest, 'snapshot_bytes': len(raw),
                                           'snapshot_binding': 'matched-expected'})

    def test_explicit_nesting_limit_accepts_boundary_and_refuses_before_parser(self):
        limit = snapshot_input.MAX_JSON_DEPTH
        forms = (lambda depth: b'{"x":' + b'[' * (depth - 1) + b'0' + b']' * (depth - 1) + b'}',
                 lambda depth: b'{"x":' * depth + b'0' + b'}' * depth)
        for nested in forms:
            allowed = nested(limit)
            self.path.write_bytes(allowed)
            observed, evidence = snapshot_input.read_snapshot(self.path)
            self.assertIsInstance(observed, dict)
            self.assertEqual(evidence['snapshot_bytes'], len(allowed))
            denied = nested(limit + 1)
            self.path.write_bytes(denied)
            digest = hashlib.sha256(denied).hexdigest()
            with patch.object(snapshot_input.json, 'loads') as parser:
                with self.assertRaisesRegex(snapshot_input.SnapshotInputError, 'nesting exceeds') as caught:
                    snapshot_input.read_snapshot(self.path, digest, len(denied))
                parser.assert_not_called()
            self.assertEqual(caught.exception.evidence,
                             {'snapshot_sha256': digest, 'snapshot_bytes': len(denied),
                              'snapshot_binding': 'matched-expected'})

    def test_nesting_ignores_structural_characters_inside_escaped_strings(self):
        for suffix in ('\\', '\\"', '"\\'):
            expected = {'text': '[{}]' * (snapshot_input.MAX_JSON_DEPTH + 1) + suffix,
                        'after': [{'nested': {}}]}
            raw = json.dumps(expected).encode('ascii')
            self.path.write_bytes(raw)
            observed, evidence = snapshot_input.read_snapshot(self.path)
            self.assertEqual(observed, expected)
            self.assertEqual(evidence['snapshot_sha256'], hashlib.sha256(raw).hexdigest())

    @unittest.skipUnless(hasattr(os, 'mkfifo') and hasattr(os, 'O_NONBLOCK'), 'requires POSIX named pipes')
    def test_nonregular_input_refuses_before_read_without_waiting_for_a_writer(self):
        fifo = self.root / 'snapshot-pipe'
        os.mkfifo(fifo)
        with patch.object(snapshot_input.os, 'fdopen') as opened:
            with self.assertRaisesRegex(snapshot_input.SnapshotInputError, 'regular file'):
                snapshot_input.read_snapshot(fifo)
            opened.assert_not_called()


class SnapshotAuditCliTests(SnapshotFixture, unittest.TestCase):
    def binding_arguments(self):
        return ['--expected-snapshot-sha256', self.sha256, '--expected-snapshot-bytes', str(len(self.raw))]

    def test_standalone_scan_preserves_input_when_output_names_an_alias(self):
        changed = self.raw.replace(b'example/one@1', b'example/two@1')
        for kind in ('same-path', 'normalized-path', 'hard-link', 'symbolic-link'):
            self.path.write_bytes(changed)
            output = self.path if kind == 'same-path' else self.root / ('alias-' + kind + '.json')
            if kind == 'normalized-path':
                output = self.path.parent / '.' / self.path.name
            elif kind in ('hard-link', 'symbolic-link'):
                try:
                    if kind == 'hard-link':
                        os.link(self.path, output)
                    else:
                        output.symlink_to(self.path)
                except (OSError, NotImplementedError):
                    continue
            arguments = ['scan_dependency_snapshot.py', '--snapshot', str(self.path), '--branch', 'mc/1.21.11',
                         '--source-sha', self.snapshot['sha'], '--output', str(output), *self.binding_arguments()]
            with self.subTest(kind=kind), patch.object(sys, 'argv', arguments), \
                    patch.object(scanner, 'query') as query, redirect_stderr(io.StringIO()):
                self.assertEqual(scanner.main(), 2)
                self.assertEqual(self.path.read_bytes(), changed)
                self.assertEqual(output.read_bytes(), changed)
                query.assert_not_called()
            if kind in ('hard-link', 'symbolic-link'):
                output.unlink()

    def test_all_monitoring_clis_refuse_changed_bytes_before_external_analysis(self):
        changed = self.raw.replace(b'example/one@1', b'example/two@1')
        self.path.write_bytes(changed)
        for module, command in ((maintenance, []), (candidate, ['audit']), (scanner, [])):
            with self.subTest(module=module.__name__):
                output = self.root / (module.__name__ + '.json')
                arguments = [module.__name__ + '.py', *command, '--snapshot', str(self.path),
                             '--branch', 'mc/1.21.11', '--source-sha', self.snapshot['sha'],
                             '--output', str(output), *self.binding_arguments()]
                if module is candidate:
                    arguments += ['--source', str(self.root / 'unused'), '--group', '1.21.11']
                with patch.object(sys, 'argv', arguments), patch.object(scanner, 'query') as query, \
                        patch.object(maintenance, 'runtime_inventories') as runtimes, \
                        patch.object(maintenance, 'audit') as audit, \
                        patch.object(candidate, 'audit_candidate') as candidate_audit, redirect_stderr(io.StringIO()):
                    self.assertEqual(module.main(), 2)
                    query.assert_not_called()
                    runtimes.assert_not_called()
                    audit.assert_not_called()
                    candidate_audit.assert_not_called()
                report = json.loads(output.read_bytes())
                self.assertEqual(report['status'], 'incomplete')
                self.assertEqual(report['snapshot_binding'], 'mismatch')
                self.assertEqual(report['snapshot_sha256'], hashlib.sha256(changed).hexdigest())
                self.assertEqual(report['snapshot_bytes'], len(changed))

    def test_standalone_scan_records_actual_analyzed_bytes_and_keeps_findings_failing(self):
        output = self.root / 'scan.json'
        arguments = ['scan_dependency_snapshot.py', '--snapshot', str(self.path), '--branch', 'mc/1.21.11',
                     '--source-sha', self.snapshot['sha'], '--output', str(output), *self.binding_arguments()]
        changed = self.raw.replace(b'example/one@1', b'example/two@1')
        def query(packages):
            self.assertEqual(packages, ['pkg:maven/example/one@1'])
            self.path.write_bytes(changed)
            return {packages[0]: ['OSV-TEST-1']}
        with patch.object(sys, 'argv', arguments), patch.object(scanner, 'query', side_effect=query), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(scanner.main(), 1)
        report = json.loads(output.read_bytes())
        self.assertEqual(report['snapshot_binding'], 'matched-expected')
        self.assertEqual(report['snapshot_sha256'], self.sha256)
        self.assertEqual(report['snapshot_bytes'], len(self.raw))
        self.assertEqual(report['scanned_purls'], ['pkg:maven/example/one@1'])
        self.assertEqual(self.path.read_bytes(), changed)


if __name__ == '__main__':
    unittest.main()
