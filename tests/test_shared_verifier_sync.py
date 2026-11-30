"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    'tests/test_mixin_final_ancestors.py': '9a5bb2fb50ad41696a80babbad164fc62ec07d54421a4a45eac556efbb9d1ada',
    'tests/test_platform_library_pins.py': '92893768cc4c9baecbe42a162fa247bf93016d0f3d2dd776cf9bb3ea30d7a42c',
    'tests/verify_mixin_registration.py': '3ce709b949d745184aaefb37dad95e3406a962476db0b9dec8437b0ac6b9c06a',
    'tests/test_mixin_contributed_interfaces.py': '2422bc1504530374bd162588ffedb2e142270f6ee696e224dc56815079554dcd',
    'tests/test_fabric_mixin_emission.py': 'f92a819e1cfe89ddff2f5a8b648acf30ea3dcfd42e9d118cf9b81f6a8cd177d3',
    'tests/test_linkage_invalid_inputs.py': '11a620d0f1168c0aa9c7abb9e88b714e5b5960681e9cfd05b368c934d43c5404',
    'tests/test_mixin_registration.py': '85a327ca08b067b2288e172025a66d7514118ff523c3aea31f8a71fe2bb2bc97',
    'tests/fabric_mixin_fixture/FixtureProvider.java': '34425d1f1e60418ffcbf34ffcd53e640eb85f3534b6df190ef68453dfc111013',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_java_toolchain.py': '518ac476311fe8f2b4dcf875fe4fa0cc2f5cb69181bfcd9a48ef2f833e9c5989',
    'tests/java_toolchain.py': 'd977d0dddb52117746305cdbad0a2cbaf79bf65ff4c2d1ecc2882ebf2a070405',
    'scripts/jvm_linkage.py': '02992c7eb59adc0db5694c8c32741bfc551faf565d4244bafb9224f12ad81c12',
    'scripts/game_linkage.py': 'b5a54a331e2aef1bce77de0da32c39aa69e1198bc0877feada4548c7e1bf5304',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_hierarchy_linkage.py': '5120299ed0a354d1361baa0091de7795847e7443908b7fba9b005e50ff2ca246',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'tests/test_verify_gradle_wrapper.py': 'b4eeb0608cb5aca42226096c1178fbf3fed72f69158eba2cc349be96702c69cc',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'docs/verification/linkage-contract.md': '9b4ae9e8ab12395dccf0eff00cfb0fcb7e501e00b2c2fa6782d8a273794b7f9c',
}
ADAPTERS = {
    'intermediary': '8cb07f66e062e51e13840be410074a0f87ba52e8dbda817d1ad1c90395f93d13',
    # Official fixtures intentionally differ with the launcher-selected JOML pin.
    'official:26.1': 'bb2c8d736f18652d76526a3125a52fa11dd3bd9c1d57aecb74990743fdbdb80c',
    'official:26.3': '22d6d20d20d940b6ef09d373a6b3a021a755533512e34c390f5ea5b279049b08',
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
