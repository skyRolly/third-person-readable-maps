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
    'tests/test_fabric_mixin_emission.py': '682e9a4176f739e75fa22d703de8d252cb4c2f00bd93ff2e7244a236c82a634e',
    'tests/fabric_mixin_emission.py': '5cf2eaf2f232d51926a287689e4605e4e5235e1bded4b711a3a1b54c3a8685f9',
    'tests/test_linkage_invalid_inputs.py': '22568d8d0a07146678f462028782272312f91ce45336852d8296263660e124cd',
    'tests/test_mixin_registration.py': '85a327ca08b067b2288e172025a66d7514118ff523c3aea31f8a71fe2bb2bc97',
    'tests/fabric_mixin_fixture/FixtureProvider.java': '34425d1f1e60418ffcbf34ffcd53e640eb85f3534b6df190ef68453dfc111013',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_java_toolchain.py': '468d266f90b29299c7e53327ca9c8da4d556731a8312a5a9ed8b086f34616780',
    'tests/java_toolchain.py': 'b4611da5ce42eb3c614723bac27348d8235fd9f4e4f29b187148861eb44201d9',
    'scripts/jvm_linkage.py': 'b7c0d7ab415afd87acedf8a6b2679f47ae3fdb5fc5f489a2dbcdb48162887602',
    'scripts/game_linkage.py': 'd05cb566c03cae31e3edd1705d203fa4ae204575f2c15aaddd954ec6742cc1c5',
    'scripts/mixin_fixture_artifacts.py': '7743d150ec4855f056f7c803c071c088cded1f02f19bc04b780bae7def359447',
    'scripts/provision_mixin_fixtures.py': '9f1d330d628091c216d81ded98cc048ba278526814303f2b9b00ed1707bedee0',
    'scripts/run_mixin_fixture_matrix.py': 'db4afd526ca87e683c67516d6b5b6bd80768b699ef8df15124f920d07cc04f2c',
    'tests/test_mixin_handler_isolation.py': '5c8bbbcbb591ad9a8fe6ce9bf6c59f5b554180d543157a6cfbb3fa03628b564d',
    'tests/test_mixin_runtime_matrix.py': 'f82b73ca3c82e3134e7aab1504f7be20e76ca424fff87cc556ad3c9c921cbb78',
    'tests/verify_mixin_handler_return.py': '581226a5614bcab13267d5f1faca33ed8f1b69cd993b4d73f8203a4b6fd6f716',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_hierarchy_linkage.py': '5120299ed0a354d1361baa0091de7795847e7443908b7fba9b005e50ff2ca246',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'tests/test_verify_gradle_wrapper.py': 'b4eeb0608cb5aca42226096c1178fbf3fed72f69158eba2cc349be96702c69cc',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'docs/verification/linkage-contract.md': '705e7bf851afba80ed726b24f7999dcf59e9eb935a2c89c977f1d1f1fe2ae2f9',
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
