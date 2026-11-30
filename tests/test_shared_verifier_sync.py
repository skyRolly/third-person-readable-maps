"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    'tests/test_mixin_final_ancestors.py': '9a5bb2fb50ad41696a80babbad164fc62ec07d54421a4a45eac556efbb9d1ada',
    'tests/test_platform_library_pins.py': '92893768cc4c9baecbe42a162fa247bf93016d0f3d2dd776cf9bb3ea30d7a42c',
    'tests/verify_mixin_registration.py': '3ce709b949d745184aaefb37dad95e3406a962476db0b9dec8437b0ac6b9c06a',
    'tests/test_mixin_contributed_interfaces.py': '0d8932e258cd37b86cbf292e42d5ca10c76edde6dd11d0774e5b6e16cfb702d3',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_java_toolchain.py': '518ac476311fe8f2b4dcf875fe4fa0cc2f5cb69181bfcd9a48ef2f833e9c5989',
    'tests/java_toolchain.py': 'd977d0dddb52117746305cdbad0a2cbaf79bf65ff4c2d1ecc2882ebf2a070405',
    'scripts/jvm_linkage.py': '14cfea0095f2dcbdb0d289fa42f895b7f64d1cb681dcc5021205a12e8f6bc53d',
    'scripts/game_linkage.py': '40bcb348a666903cd738629096d33b72bc76361744b063d3e27310e3241743ac',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_hierarchy_linkage.py': '5120299ed0a354d1361baa0091de7795847e7443908b7fba9b005e50ff2ca246',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'tests/test_verify_gradle_wrapper.py': 'b4eeb0608cb5aca42226096c1178fbf3fed72f69158eba2cc349be96702c69cc',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'docs/verification/linkage-contract.md': 'f103ac24fcb2cc9a8f687e1f8e80cd1221eb4f8d9178b300fc5282d6c2a10551',
}
ADAPTERS = {
    'intermediary': '8cb07f66e062e51e13840be410074a0f87ba52e8dbda817d1ad1c90395f93d13',
    # Official fixtures intentionally differ with the launcher-selected JOML pin.
    'official:26.1': '37045c856d3aa236a962bbc4a5d06b8f9435a3c7e3ead30be93f0477e23e3e53',
    'official:26.3': '2b436f3214c688af93716d6a5a64f4a159677f5b66e93431285719948e9abbc3',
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
        version = props['minecraft_version']
        adapter = f'official:{version}' if version.startswith('26.') else 'intermediary'
        self.assertIn(adapter, ADAPTERS, 'Review and pin the applicable namespace fixture')
        digest = hashlib.sha256((ROOT/'tests/test_verify_entrypoint.py').read_bytes()).hexdigest()
        self.assertEqual(digest, ADAPTERS[adapter], 'Propagate the applicable namespace fixture')


if __name__ == '__main__':
    unittest.main()
