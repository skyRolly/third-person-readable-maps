"""Retain source-bound pre-remediation and handover identities."""
import json
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_monitoring_ancestry as ancestry
EXPECTED = {
    '1.14-1.14.4': ('8952f541a07fce65751a9d171f24daf68acc73fe', '7d2deeb690c4f2145bdf2edceba5408780972034'),
    '1.15-1.16.5': ('fe6945c276e8c7206e0b3b1bfa8849f222b1f7d4', '480d4e768023264b8fa31f340eaf4ca0053ed7b6'),
    '1.17-1.19.2': ('dc22138aa93bc5d7f25c028d7a5770377742d783', 'dc22138aa93bc5d7f25c028d7a5770377742d783'),
    '1.19.3': ('762887cf96a28385c0e4c055d554b3f228ad734c', 'ef4574c66b6a28aaa9537ebefb5e37f0a0922f27'),
    '1.19.4-1.20.4': ('800c8309b61b3d34ddd7dadae0ced47e9b4b82be', '800c8309b61b3d34ddd7dadae0ced47e9b4b82be'),
    '1.20.5-1.20.6': ('a073470f53e7e33ac522d4d6d33c59e73a22037f', 'a073470f53e7e33ac522d4d6d33c59e73a22037f'),
    '1.21-1.21.1': ('8826af8521b293e119aad60b65fe814c1dda832e', '8826af8521b293e119aad60b65fe814c1dda832e'),
    '1.21.2-1.21.3': ('816c96430b08dd640b5b85fb1c7638ada4fc626a', '816c96430b08dd640b5b85fb1c7638ada4fc626a'),
    '1.21.4-1.21.8': ('58da3525665a1dc29f828f23ae24666fa7018281', '58da3525665a1dc29f828f23ae24666fa7018281'),
    '1.21.9-1.21.10': ('3d4c5b51847aa9ba1f9dbfa995dcbb5f9b1b1c0d', 'dff6f18420ffd30dd87c4f0b5853cae25d6f5c95'),
}


INITIAL_REMEDIATION = {
    '1.14-1.14.4': '8fc670431d4ece4391d6f6290f8580fb168dcc75',
    '1.15-1.16.5': '11ce6fe4d8b2d59a836bd10aeab18de7203c65dd',
    '1.17-1.19.2': '05307bc482b3708b13c06851cd89241d55096477',
    '1.19.3': '0bdff9b342bd700d896a8fe16653672cefa364cc',
    '1.19.4-1.20.4': '11f17521e81bb7874695210517c9dd1812dcb10b',
    '1.20.5-1.20.6': '53350b4a06587de4c68df0e2ab1c2ec5118c04ff',
    '1.21-1.21.1': '87a647a14c2072ba69245faa6835b08681f706d6',
    '1.21.2-1.21.3': 'f6535f50e76a3cc9d186865293e42c0a28daf794',
    '1.21.4-1.21.8': '78a4219c4b1115b0d2235a15c904efdb313e397f',
    '1.21.9-1.21.10': '4942776975f9841e516aa20ebe448b15f2296fb3',
}

REVIEW_FOLLOWUP_PREVIOUS = {
    '1.14-1.14.4': '8f3e5c880ef142b88e4c0294269b0d9a647016e6',
    '1.15-1.16.5': '8232227903faa526ad2bb6005c6db07c5a00844f',
    '1.17-1.19.2': 'c3341c06f5e2fd968e060e6d79958427ced197d2',
    '1.19.3': '65a65ee6a87f660846c14b13cef040818e051cb1',
    '1.19.4-1.20.4': 'd736ad5faab419f0e6fe2ca6ccdd336d3ed8bc7b',
    '1.20.5-1.20.6': '8c3a1ba7d5070ca70c0f31f370d31e67718f7352',
    '1.21-1.21.1': '9944c994e3c1f5ad9e419654684e108801fa41ed',
    '1.21.2-1.21.3': 'b0488ffda332fbd85f7e44aae7eb34fce15121e2',
    '1.21.4-1.21.8': 'e7fc6935b0ac9e1db865aa526d50612904d1a703',
    '1.21.9-1.21.10': '379c4342bc8a7561ad6a48e1e384f4d85da1abf3',
}

MAINTENANCE_PROPOSAL_PREVIOUS = {
    '1.21.11': '47fa2c3cb7b473cb68b13dc9a69745cd07d9fd59',
    '26.1-26.2': 'c5eef56dce56b9402b4124aaa4b157171152e9b2',
    '26.3': 'c9418438e52815224809267f1fa8b668404eaffd',
}

class HandoverPins(unittest.TestCase):
    def test_production_authority_retains_the_independent_source_identity(self):
        self.assertEqual(ancestry.HISTORY_SOURCE, '80a6411c5dc22ebbc5a6a8ee627631e4a3721e6f')
        self.assertEqual(ancestry.HISTORY_BLOB, '7360b734ad7ef06ae0a57746833032e37637b582')
        raw = (ROOT / ancestry.HISTORY_PATH).read_bytes()
        self.assertEqual(hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest(),
                         '7360b734ad7ef06ae0a57746833032e37637b582')
        rows = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())['groups']
        for group, row in rows.items():
            ancestry.verify_historical_pins(group, row, ROOT)

    def test_preceding_audited_and_handover_heads_are_unchanged(self):
        rows = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())['groups']
        self.assertEqual(set(rows), set(EXPECTED))
        for group, expected in EXPECTED.items():
            self.assertEqual((rows[group]['audited_before_remediation_head'],
                              rows[group]['handover_previous_head']), expected)
            self.assertEqual(rows[group]['remediation_initial_head'], INITIAL_REMEDIATION[group])

    def test_review_followup_retains_preceding_proposals_and_requires_fresh_evidence(self):
        transition = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())['groups']
        candidates = json.loads((ROOT / 'docs/legacy-candidate-evidence.json').read_text())['groups']
        maintenance = json.loads((ROOT / 'release/maintenance-targets.json').read_text())['groups']
        authority = json.loads((ROOT / ancestry.HISTORY_PATH).read_text())['groups']
        raw = (ROOT / 'docs/review-followup-evidence-2026-12-05.json').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         'beb46b5eda101f6c63bb56524f11ba5aef5760d7130a5a3977b5f774694b9256')
        index = json.loads(raw)
        self.assertEqual(index['scope'], 'unmerged-review-followup-proposals')
        self.assertFalse(index['authorizes_release'])
        self.assertFalse(index['risk_accepted'])
        expected = {**REVIEW_FOLLOWUP_PREVIOUS, **MAINTENANCE_PROPOSAL_PREVIOUS}
        self.assertEqual(set(index['groups']), set(expected))
        for group, previous in expected.items():
            row = index['groups'][group]
            self.assertEqual(row['previous_head'], previous)
            self.assertRegex(row['source_commit'], r'^[0-9a-f]{40}$')
            self.assertNotEqual(row['source_commit'], previous)
            for field in ('build', 'static', 'mixin_runtime_matrix', 'security', 'rehearsal',
                          'runtime_acceptance', 'independent_review'):
                self.assertEqual(row[field]['state'], 'pending')
            self.assertFalse(row['security']['risk_accepted'])
            if group in candidates:
                self.assertEqual(transition[group]['review_followup_previous_head'], previous)
                self.assertEqual(authority[group]['candidate_head'], row['source_commit'])
                self.assertEqual(row['versions'], candidates[group]['versions'])
            else:
                self.assertNotEqual(row['source_commit'], maintenance[group]['integrated_commit'])
                self.assertEqual(row['versions'], maintenance[group]['minecraft'])


if __name__ == "__main__":
    unittest.main()

