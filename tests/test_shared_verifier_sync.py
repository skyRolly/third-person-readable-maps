"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    'tests/test_java_toolchain.py': '518ac476311fe8f2b4dcf875fe4fa0cc2f5cb69181bfcd9a48ef2f833e9c5989',
    'tests/java_toolchain.py': 'd977d0dddb52117746305cdbad0a2cbaf79bf65ff4c2d1ecc2882ebf2a070405',
    'scripts/jvm_linkage.py': '19ce67750378f1928c8c6b355d1837a18e5faa6d1980a6255c6480c9aea55ef1',
    'scripts/game_linkage.py': '735b9963f63992b79b1f08b2e9956eadd9badb4b9573bc9e314bc2bc8bd507db',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_hierarchy_linkage.py': 'a0ecc7879b071b24f8ba7ca548ba9effb6820773cf7913b506cbc9eefcba520f',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'tests/test_verify_gradle_wrapper.py': 'b4eeb0608cb5aca42226096c1178fbf3fed72f69158eba2cc349be96702c69cc',
    'tests/test_nestmate_linkage.py': 'bf6bef36cba8b473b657c554860caab6ebc63dad16605b3ae4b611e9256a6185',
    'docs/verification/linkage-contract.md': 'b4d0211613a1cdd25eda4aa6e37d3523042ed2713a1065bd33f5e54d9fa588d4',
}
ADAPTERS = {
    'intermediary': '0aac2b3fd213f907ae10ba11646c693a8f70d6fc55aac511b71b7e41d880c048',
    'official': 'f2e45d52b33a198a6078d3c85d7fa45a989c2fa4d1b02da9c9c3ee32b028a437',
}


class SharedVerifierSync(unittest.TestCase):
    def test_shared_files_match_reviewed_contract(self):
        for name, expected in CANONICAL.items():
            with self.subTest(path=name):
                self.assertEqual(hashlib.sha256((ROOT/name).read_bytes()).hexdigest(), expected,
                                 'Propagate and review shared changes across affected groups')

    def test_namespace_entrypoint_fixtures_match_reviewed_adapter(self):
        props = dict(line.split('=', 1) for line in (ROOT/'gradle.properties').read_text().splitlines()
                     if '=' in line and not line.lstrip().startswith('#'))
        namespace = 'official' if props['minecraft_version'].startswith('26.') else 'intermediary'
        digest = hashlib.sha256((ROOT/'tests/test_verify_entrypoint.py').read_bytes()).hexdigest()
        self.assertEqual(digest, ADAPTERS[namespace], 'Propagate the applicable namespace fixture')


if __name__ == '__main__':
    unittest.main()
