"""Retain source-bound pre-remediation and handover identities."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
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


class HandoverPins(unittest.TestCase):
    def test_preceding_audited_and_handover_heads_are_unchanged(self):
        rows = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())['groups']
        self.assertEqual(set(rows), set(EXPECTED))
        for group, expected in EXPECTED.items():
            self.assertEqual((rows[group]['audited_before_remediation_head'],
                              rows[group]['handover_previous_head']), expected)


if __name__ == "__main__":
    unittest.main()
