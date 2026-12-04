"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    'tests/test_mixin_field_bindings.py': '2a430956bf3f5dadabc90adda5face8a3b1952341988a9bb474c62bda139d0a6',
    'tests/test_mixin_final_ancestors.py': '3af875a34f61f1c5c31d5ec86ea64a31f6f9145139e68b55d4f06bbd48141594',
    'tests/test_platform_library_pins.py': '92893768cc4c9baecbe42a162fa247bf93016d0f3d2dd776cf9bb3ea30d7a42c',
    'tests/verify_mixin_registration.py': '00cb3c35f296daf306f2cb8f6200ccebca3a29a8f30c6dc92ff53f783dede190',
    'tests/test_mixin_contributed_interfaces.py': '2ca44e719dc56df4b3cab3fa81dbe1e1c78c3292f25f10aff40d9a2cdcf50b2b',
    'tests/test_fabric_mixin_emission.py': '42bc3f0b39148d1213b84a5b5fc5f54fc99dcaf57a26ed941bd94bc420241286',
    'tests/fabric_mixin_emission.py': '6ede56ab2f65ac78ec43643e995bd22a24b2d12694ff88a33bbfbd9e2b8765ba',
    'tests/test_linkage_invalid_inputs.py': '081c7cd066fdeb9791b1221c70dbbe66371173dc98622ce81a864d975d7abb41',
    'tests/test_mixin_registration.py': '6956a683af84c525ec642b66734a658fa742f9314fec7f9f1d2a70f8f7566f08',
    'tests/fabric_mixin_fixture/FixtureProvider.java': 'b758ce8ff3cd04bc1c8f0487c192764b4fbf5ac7d2b566ea274b7b9c0ebf52e4',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_java_toolchain.py': 'e2358b25dc424256efbd78edebeddf917e584d6c58647d9f216cc91198341085',
    'tests/java_toolchain.py': '9b0745007f23ab13197034e5fd4802c2355437ee1154e46034a9c535c798a692',
    'scripts/jvm_linkage.py': '46476a9ef587db852633cdfb6b32c148a36c110204aff5f434f1caf0bb43bf47',
    'scripts/game_linkage.py': '228041955f3bd98094b4144c7d15407c19c0eaed0d5dee976bac4e1592019aa2',
    'scripts/mixin_fixture_artifacts.py': 'eb8850b04ab4c6545ad6064cf113c4c6290d8edaa115365a51a108886ea81f6f',
    'scripts/provision_mixin_fixtures.py': 'd287065e00ab623799dddbd2f71946421b8335a48e666e2af7e8f843cd24a048',
    'scripts/run_mixin_fixture_matrix.py': '65689407c2a33b1c398f7468f479eb6575f9497e3bd8e6c76b1999cdbb9fec99',
    'tests/test_mixin_handler_isolation.py': '3eb36e204623ed0bbe4e689bfbe8539e43d81786285e3ab10b72b96388061887',
    'tests/test_mixin_runtime_matrix.py': 'af0cc1af347182712d6177e58b1f06d13db5e2f1e1f6be35412e200e27148960',
    'tests/verify_mixin_handler_return.py': '581226a5614bcab13267d5f1faca33ed8f1b69cd993b4d73f8203a4b6fd6f716',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_hierarchy_linkage.py': '5120299ed0a354d1361baa0091de7795847e7443908b7fba9b005e50ff2ca246',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'tests/test_verify_gradle_wrapper.py': 'b4eeb0608cb5aca42226096c1178fbf3fed72f69158eba2cc349be96702c69cc',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'docs/verification/linkage-contract.md': 'f7aadc3bd2152599ccca9cfe539c203dd7f0895726138388b99b1f44193cd778',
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
