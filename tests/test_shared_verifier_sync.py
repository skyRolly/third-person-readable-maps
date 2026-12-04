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
    'tests/test_fabric_mixin_emission.py': '5118cfc05417b8b0414dce2b2a27ab72fa4e6a5b36b72606866f5c5044ef2476',
    'tests/fabric_mixin_emission.py': 'a86fadfa7b399aa08b476147d43b7b4eb0d611cda8f3642382926da016639e8f',
    'tests/test_linkage_invalid_inputs.py': '1c609a5870477a0e56d2a85b68b48442a8ed768e27214f0edf2d93e5da3d3e8a',
    'tests/test_mixin_registration.py': '05969e204a2450d1f5fe08b83d4c0bfe80493461b7043e1821c3c026590c996b',
    'tests/fabric_mixin_fixture/FixtureProvider.java': 'b758ce8ff3cd04bc1c8f0487c192764b4fbf5ac7d2b566ea274b7b9c0ebf52e4',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_java_toolchain.py': '684c6b1e5b60f57bf6f8da16992937eb695e33c290b8f8a56666fb18e8d58236',
    'tests/java_toolchain.py': '2b6ea479b43163a27a22145274de95a07ccad64100012ffe0f64f600cac3cc13',
    'scripts/jvm_linkage.py': 'b8c18af2f3f2c1153cfe8d50fa9e5831b2b460d87b111e09efc75be2fdbc3b45',
    'scripts/game_linkage.py': '8808803b6f11cf9f24989d10d15ca5f10b6ae1d81cc5d22623f5d901f9d5fc10',
    'scripts/mixin_fixture_artifacts.py': 'c0fea152fdca006f2cab18d21bd78dd3bae3337d6e933d63dbced8d1f8d321c8',
    'scripts/provision_mixin_fixtures.py': '933707425dc51d084c75d15a2f2558f5fac840b5d690c77eb0be14d9972d8ab9',
    'scripts/run_mixin_fixture_matrix.py': '03c512dd172a4970de8ec0b2d1b4116915cce9f1e582a11f9549d563e00bfe88',
    'tests/test_mixin_handler_isolation.py': '3eb36e204623ed0bbe4e689bfbe8539e43d81786285e3ab10b72b96388061887',
    'tests/test_mixin_runtime_matrix.py': 'b80dd877cf4f3af9df0cab1ab05ed7307bc628fa23882c7c868894b59afd52c9',
    'tests/verify_mixin_handler_return.py': '581226a5614bcab13267d5f1faca33ed8f1b69cd993b4d73f8203a4b6fd6f716',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_hierarchy_linkage.py': '5120299ed0a354d1361baa0091de7795847e7443908b7fba9b005e50ff2ca246',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'tests/test_verify_gradle_wrapper.py': 'b4eeb0608cb5aca42226096c1178fbf3fed72f69158eba2cc349be96702c69cc',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'docs/verification/linkage-contract.md': '281d279f9cee9585c70a5f160cb9bff12bcddc144a6b558452e106a512a48b3e',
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
