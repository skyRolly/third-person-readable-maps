"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    'tests/test_raw_output_move.py': '5ade0df93cdc29f913c0d510b6c20e53b53d1e18a6eaff97594e12b3ffc74fff',
    'scripts/raw_output_move.py': 'e87740408aa4d7d4f28a95baeb75bcd29d3bacc8a94c019bcb47d231a4835d6b',
    '.github/gradle/no-github-credentials.init.gradle': '27b3fe80b948b934f0e472959d41287aaf8d1933c4584ee3faa5067c838ab3bb',
    'Build-Windows.bat': '577de7522f11335bfab0bd22f632538a5ee4fda91bb36697109bc898cc78eebb',
    'docs/verification/linkage-contract.md': '31c8c8748f494deda0a28ca56d78a369c8bc7b444013a4819089e82801d0463d',
    'scripts/game_linkage.py': 'c0cc4f02c151d14ff8a4b5bf2834a427dee67deef0ede9ae467431eef979c476',
    'scripts/gradle_launcher.py': '1e5843aa2fceb3ddf854eae4430396c840a4936a10b163163cd494d0678461bb',
    'scripts/jvm_linkage.py': '59a91d19d9f3493ad14ed2b935ec1ed75a5ab9d5cfede439ac6fe89cf39b6073',
    'scripts/local_build.py': '397988ea1beec2a42b923c0edad51722f68062f583e4db8bc7475d947dfd517d',
    'scripts/local_build_inputs.py': 'a674d3a4f2fc6eb825e140343e9e3adc816597645668aa80127facf6a7f5c818',
    'scripts/mixin_fixture_artifacts.py': '2021c93aafa31c6cb05b63cbc09531b31213b4d399e5cc49ff0464f3640719aa',
    'scripts/provision_mixin_fixtures.py': '24d72f519d59b285ef43773b3415c68ec3114648298ffd8bc6c1f4640e483e83',
    'scripts/run_mixin_fixture_matrix.py': 'd303784c86d25f8a7377d1566a63628d21b93fe3ca8cc59e768961a793a8a9e0',
    'scripts/select_validated_artifact.py': '19fb91d8782a524af30e388fc34a28b4c9191e619acf36a04a6a0721856f8c4a',
    'scripts/verify_dependency_snapshot_source.py': '2246e282b1fc928ecb0e25c041886a9f5d40131fa18ad3b3198bc71becc986c7',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'scripts/windows_process_owner.py': '6b6a21ed8eea9c992b976ab0b4c5997d3c804782591e6a33be1c81819481ee09',
    'tests/fabric_mixin_emission.py': 'd19647dfe2e2ac8d392a4452cdf3b1962b30fd906733c3dd8d20d0d55ad77e87',
    'tests/fabric_mixin_fixture/FixtureProvider.java': 'b758ce8ff3cd04bc1c8f0487c192764b4fbf5ac7d2b566ea274b7b9c0ebf52e4',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'tests/java_toolchain.py': '15de03bcaf0a68e0859200325a83bb382622a945b54445cf2adcc1f4c25b3dea',
    'tests/test_dependency_snapshot_source.py': 'fcf553c2f8ec338873abf8c3dec79f19bc082eae9e769c1cb71d93246ce6dea4',
    'tests/test_fabric_mixin_emission.py': '5b2f180104474891ac04f4ead8c4df4e4cba827b1f70c941a31c141061fb119a',
    'tests/test_gradle_launcher.py': 'f62bbfaea197ed3b8069ce8baf9b19d8227b3f51b0f8e3182f1523a5e99ef548',
    'tests/test_hierarchy_linkage.py': '5120299ed0a354d1361baa0091de7795847e7443908b7fba9b005e50ff2ca246',
    'tests/test_java_toolchain.py': '099b946f732cee76e31041158eca245ee58c8d0a735f4017330a94fd937987c2',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_linkage_invalid_inputs.py': 'a5fc99068185ed2d20784941bfa6dd73958ede8af259d1bb16ace3e686316b3f',
    'tests/test_linux_descendant_cleanup.py': '0c75f4ca7dfb7c16effa80f3b05c01cad15dac811b0305c04ac3ed424443cf94',
    'tests/test_local_build.py': 'c570046d122be51b6c03e0071f0ca58923e2320d396acaac677eae9dc61d9b90',
    'tests/test_local_build_inputs.py': '596963df33a61b81ef3ba7cea248f524776e7575c3b8bf9d9558496a10a9e68d',
    'tests/test_local_build_integrity.py': '745f04feb5cf7234f9ead0b25076f242b8e92ab041f4e7582ea70b66c2b86360',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_mixin_contributed_interfaces.py': 'e77eb3c74a4f72d3f66d8d6470d08567adf254975efad34d9850a55a51a1a9ed',
    'tests/test_mixin_field_bindings.py': '51733913774deb47ab0b1c69ca14ca0e09ac3ec3214246d5339aa2d62f231914',
    'tests/test_mixin_final_ancestors.py': '3af875a34f61f1c5c31d5ec86ea64a31f6f9145139e68b55d4f06bbd48141594',
    'tests/test_mixin_handler_isolation.py': 'fbfcb022162e3f0a178edd37f5ab26fa3f32b3d95f098d51fddc9a220c865ff6',
    'tests/test_mixin_registration.py': '29a7f04f1c0e4c5655a3f9f8d21f9dc06789d950804f538ab5e108c4cecfced2',
    'tests/test_mixin_runtime_matrix.py': 'deb3d7be819ea8ef37c8cfaf02db658ed161a5da18a709c2036804dcb9659aea',
    'tests/test_nested_runtime_supervision.py': '28e90e0ff6e92a662890c2f3c3e85bda7e14ce55c2fcc22288fdc4881c5f96fc',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'tests/test_platform_library_pins.py': '92893768cc4c9baecbe42a162fa247bf93016d0f3d2dd776cf9bb3ea30d7a42c',
    'tests/test_posix_runtime_ownership.py': '1927f75d81a8b824b0b27b968aa2de66399112893cd6bffa91bd174a056ef5a2',
    'tests/test_validated_artifact.py': 'ece34e4a27a0b2f68312e6955fb06002ff4a1fcd7414564ea5dff615d468de16',
    'tests/test_verify_gradle_wrapper.py': 'b6366cdb8173fb19fd1fe2666d26c1737515f13e170af814d6dd371214d8fce1',
    'tests/test_windows_local_cancellation.py': '5e2539f66b168bf0f133aff50f3c66acfb9920ff16ef4240e1a09865d9e29067',
    'tests/test_windows_preflight.py': '4e1bb8d69c58c7cd4261440df5ffb93b2ab1029293e7e7ee327ab842c34662ee',
    'tests/test_windows_process_owner.py': 'dea7796144d9c76a47022143afc2b3d48c485c079e918b7c90e9207b919443d0',
    'tests/test_workflow_contract.py': 'ca09d9c6bb02ea3c753823d622ea4eb3f7288ce21aa82a004281bacfd41cdaca',
    'tests/verify_mixin_handler_return.py': '4cd62ea9026829119cf2a28c361257d7a7f54ef36b794ced3e1f72679050099c',
    'tests/verify_mixin_registration.py': 'ea351276b97b8c4436f096f90bd13914a8b0826e5d23f1eda6f5b6f690840bae',
    'tests/verify_packaged_bytecode.py': '3a092e43559390fe9b33a76268911e91ee18e59bd9554857bd4229283fa03d1b',
    'tests/workflow_contract.py': '55ebb8d6bddbd9ad332be381e771508124e213c5d3a054452c4dffe23726f96d',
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
                raw = (ROOT/name).read_bytes()
                if name.endswith('.bat'):
                    # .gitattributes checks batch files out as CRLF on Windows;
                    # the reviewed contract records their canonical Git bytes.
                    raw = raw.replace(b'\r\n', b'\n')
                self.assertEqual(hashlib.sha256(raw).hexdigest(), expected,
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
