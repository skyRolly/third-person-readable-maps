"""Release-line controls independent of the online scanner and the version-specific archived cases."""
import copy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from rehearsal_inputs import decode
from vendor_evidence import supports_warning, unsupported


class VendorEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ledger = decode((ROOT / 'docs/security-advisories.json').read_bytes())

    def control(self):
        row = copy.deepcopy(next(r for r in self.ledger['records']
                                 if r['purl'].startswith('pkg:maven/io.netty/netty-common@') and
                                 r.get('ownership_review', {}).get('vendor_example')))
        advisory = copy.deepcopy(self.ledger['advisories'][row['advisory']])
        self.assertTrue(supports_warning(row, advisory))
        return row, advisory, row['ownership_review']['vendor_example']

    def test_every_selected_warning_has_a_supported_vendor_line(self):
        self.assertEqual(list(unsupported(self.ledger)), [])

    def test_missing_and_mismatched_evidence(self):
        for change in ('deleted', 'source', 'inventory', 'combined', 'unaffected', 'higher', 'original'):
            row, advisory, example = self.control()
            owner = row['ownership_review']
            if change == 'deleted':
                del owner['vendor_example']
            elif change == 'source':
                owner['source_sha'] = '1' * 40
            elif change == 'inventory':
                owner['inventory_sha256'] = '2' * 64
            elif change == 'combined':
                owner['native_vendor_example'] = {}
            elif change == 'unaffected':
                advisory['affected'] = []
            elif change == 'higher':
                advisory['database_specific']['severity'] = 'HIGH'
            else:
                example['original_library_sha256'] = example['other_library_sha256']
            with self.subTest(change=change):
                self.assertFalse(supports_warning(row, advisory))

    def test_wrong_line_flavor_or_boundary(self):
        for key, value in [('adopted', '4.2.19.Final'), ('adopted', '4.1.999-jre'),
                           ('adopted', '4.1.999'), ('adopted', '5.1.0.Final'),
                           ('fixed', '4.1.0.Final'), ('fixed', '32.0.0-android'),
                           ('upstream_version', '4.1.999.Final'), ('package', 'io.netty/netty-all')]:
            row, advisory, example = self.control()
            example[key] = value
            with self.subTest(key=key, value=value):
                self.assertFalse(supports_warning(row, advisory))

    def test_no_splicing_between_sections_of_one_advisory(self):
        row, advisory, example = self.control()
        original = row['purl'].split('@')[1]
        matching, = [x for x in advisory['affected'] if original in x.get('versions', [])
                     and x['package']['purl'] == row['purl'].split('@')[0]]
        unrelated = copy.deepcopy(matching)
        unrelated['versions'] = ['4.1.999.Final']
        advisory['affected'].append(unrelated)
        matching['ranges'] = []
        self.assertFalse(supports_warning(row, advisory))
