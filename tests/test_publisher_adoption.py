"""Reproduce the two dated review transitions without networking or running publisher code."""
from datetime import date
import json
from pathlib import Path
import runpy
import struct
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verify_publisher_examples as examples
from verify_observed_security_runs import NativeTransportReview as native, PublisherReview as review


def read(path):
    return (ROOT / path).read_bytes()


class PublisherAdoptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = review.originals(read)
        cls.earlier = native.originals(read)
        cls.archives = examples.originals(read)
        cls.frozen = {
            review.ACTIVE: cls.inputs['reviewed-selection.json'],
            review.MONITORS: cls.inputs['handoff-monitors.json'],
            'release/compatibility.json': cls.inputs['compatibility.json'],
            '.github/workflows/dependency-audit.yml': cls.inputs['dependency-audit.yml'],
        }
        selected = json.loads(cls.frozen[review.ACTIVE])['audit_followups']
        cls.reports = {g: json.loads(read(v['dependency_report']['path'])) for g, v in selected.items()}
        cls.ledger = json.loads(cls.inputs['previous-ledger.json'])

    def replay(self, stacked=False, *, changes=None, monitors=None, today=date(2027, 1, 1)):
        inputs = self.earlier if stacked else self.inputs
        base = {review.ACTIVE: inputs['previous-selection.json'],
                review.MONITORS: monitors or inputs['handoff-monitors.json']}
        files = {**self.frozen, **(changes or {})}
        return review.followup(inputs['previous-ledger.json'], self.inputs['reviewed-ledger.json'],
                               lambda p: files[p] if p in files else read(p), base.__getitem__, today=today)

    def test_direct_and_stacked_replay_retain_all_findings(self):
        direct = self.replay()
        stacked = self.replay(stacked=True)
        predecessor = stacked.pop('predecessor')
        self.assertEqual(predecessor['blocking'], 341)
        self.assertEqual(predecessor['selection_sha256'], direct['base_selection_sha256'])
        self.assertEqual(direct, stacked)
        self.assertEqual((direct['run'], direct['attempt']), (53079572337, 1))
        self.assertEqual((direct['groups'], direct['original_failures'], direct['blocking'], direct['warnings']),
                         (13, 490, 318, 172))
        self.assertFalse(any(direct[k] for k in ('security_accepted', 'runtime_observed', 'authorizes_release')))

    def test_reject_unbound_sources_artifacts_and_dates(self):
        for name in (review.ACTIVE, 'scripts/verify_publisher_examples.py', review.DIRECTORY + 'comparison.zip',
                     review.DIRECTORY + 'compare_payloads.py', review.DIRECTORY + 'original-uploads.zip',
                     native.DIRECTORY + 'original-uploads.zip'):
            with self.subTest(path=name), self.assertRaises(ValueError):
                self.replay(stacked=name.startswith(native.DIRECTORY), changes={name: b'changed'})
        with self.assertRaisesRegex(ValueError, 'handoff'):
            self.replay(monitors=b'changed')
        with self.assertRaisesRegex(ValueError, 'stale'):
            self.replay(today=date(2027, 4, 30))

    def test_archives_and_exact_version_boundaries(self):
        def reject(path, mutate, reason):
            data = json.loads(self.archives[path])
            mutate(data)
            files = {**self.archives, path: json.dumps(data).encode()}
            with patch.object(examples, 'originals', return_value=files), self.assertRaisesRegex(ValueError, reason):
                examples.decisions(read, self.ledger, self.reports)

        package = 'pkg:maven/' + examples.LZ4 + '@'
        reject('26.4-server.json', lambda d: d['libraries']['at.yawk.lz4:lz4-java:1.12.1-mojang'].update(
            sha256='0' * 64), 'different client or server')
        reject('query.json', lambda d: d['packages'].remove(package + '1.12.1-mojang'), 'incomplete reference')
        reject('endpoints.json', lambda d: d['packages'].remove(package + '1.12.1'), 'affected reference')
        reject('endpoints.json', lambda d: d['findings'].setdefault(package + '1.11.1', []).append(
            'GHSA-xx22-p4ch-683r'), 'affected upstream boundary')
        reject('payloads.json', lambda d: d.update(identical=116), 'missing LZ4 payload')
        with self.assertRaisesRegex(ValueError, 'unexpected release'):
            examples.numeric('1.12.1-arbitrary')

    def test_severity_and_selection_cannot_be_rebound(self):
        for name in ('26.1-26.2', '26.3', '1.21.11'):
            row = self.reports[name]
            advisory = row['advisories']['GHSA-xx22-p4ch-683r']['database_specific']
            with patch.dict(advisory, severity='HIGH'), self.assertRaisesRegex(ValueError, 'low or moderate'):
                examples.decisions(read, self.ledger, self.reports)
            manifest = next(iter(row['runtime_manifests'].values()))
            with patch.dict(manifest, sha1='0' * 40), self.assertRaisesRegex(ValueError, 'different selected launcher'):
                examples.decisions(read, self.ledger, self.reports)

    def test_windows_comparison_rejects_changed_payload_or_alignment(self):
        compare = runpy.run_path(str(ROOT / examples.DIRECTORY / 'compare_payloads.py'))['pe_comparison']
        original = bytearray(402)
        original[:2] = b'MZ'
        struct.pack_into('<I', original, 60, 64)
        original[64:70] = b'PE\0\0\x64\x86'
        original[88:90] = b'\x0b\x02'
        vendor = original + bytes(6) + struct.pack('<IHH', 8, 0x200, 2)
        struct.pack_into('<II', vendor, 88 + 144, 408, 8)
        vendor[88 + 64] = 1
        self.assertFalse(compare(original, vendor)['signature_trust_checked'])
        for offset in (401, 402, 408):
            changed = vendor.copy()
            changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                compare(original, changed)
