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
    'tests/test_fabric_mixin_emission.py': '277699d4cd541fa97f91ad9b2dc081cb089b1e50807f469137ccb505df253ec2',
    'tests/fabric_mixin_emission.py': 'e71f02c7edd761984332e617d60a3b8933c220046fe528f2d346e0caa8644e9c',
    'tests/test_linkage_invalid_inputs.py': '24114d8f0daab9b788ffa7d7f7b094e3a990fd1782d59266c731d964e9258a96',
    'tests/test_mixin_registration.py': '85a327ca08b067b2288e172025a66d7514118ff523c3aea31f8a71fe2bb2bc97',
    'tests/fabric_mixin_fixture/FixtureProvider.java': 'b758ce8ff3cd04bc1c8f0487c192764b4fbf5ac7d2b566ea274b7b9c0ebf52e4',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_java_toolchain.py': 'b7e206fe4895f9e2f84f3b536e52ca1bba6bdf87f1f9efbf57c0d87ad026072b',
    'tests/java_toolchain.py': '5631df51240997d7e26c6166f92a2662974af1abcecbc970142f023d06bc8792',
    'scripts/jvm_linkage.py': '422a4ad119040cf96db66e123032073357b2177281df81e338202c2a0a65440a',
    'scripts/game_linkage.py': '454958e275c7e8c38b3d9aa5f0606d884b81a400658753f267e420c49526e981',
    'scripts/mixin_fixture_artifacts.py': '0dba33fb6f7671412d35149dd799f08eed6e37c9c131b2925caba4a4a0ed3951',
    'scripts/provision_mixin_fixtures.py': '933707425dc51d084c75d15a2f2558f5fac840b5d690c77eb0be14d9972d8ab9',
    'scripts/run_mixin_fixture_matrix.py': 'eb2b8d07419415c8b82063356f7ca54ee82dc1679240cb8c641509fa67a8b2c5',
    'tests/test_mixin_handler_isolation.py': '3eb36e204623ed0bbe4e689bfbe8539e43d81786285e3ab10b72b96388061887',
    'tests/test_mixin_runtime_matrix.py': 'faf8fb4008a0bbd22958e8b8f4c95517285e92b447db822a58ce1eb99a1e801a',
    'tests/verify_mixin_handler_return.py': '581226a5614bcab13267d5f1faca33ed8f1b69cd993b4d73f8203a4b6fd6f716',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_hierarchy_linkage.py': '5120299ed0a354d1361baa0091de7795847e7443908b7fba9b005e50ff2ca246',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'tests/test_verify_gradle_wrapper.py': 'b4eeb0608cb5aca42226096c1178fbf3fed72f69158eba2cc349be96702c69cc',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'docs/verification/linkage-contract.md': '510157282c556984d3d4483da569fe09dd05595c0b5c044f0928c0b74687e566',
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
