"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    '.github/gradle/no-github-credentials.init.gradle': '27b3fe80b948b934f0e472959d41287aaf8d1933c4584ee3faa5067c838ab3bb',
    'Build-Windows.bat': '577de7522f11335bfab0bd22f632538a5ee4fda91bb36697109bc898cc78eebb',
    'docs/verification/linkage-contract.md': '821889401a0a78a787d08bbca2f8c69d6499bb98bf3bffb8f591a87c17a33ea5',
    'scripts/export_retained_matrix_diagnostics.py': '8dfa9ec03bf6a3a3c30006017eca582a5de30997ab12a2fce56c3b30d55665ac',
    'scripts/game_linkage.py': 'c0cc4f02c151d14ff8a4b5bf2834a427dee67deef0ede9ae467431eef979c476',
    'scripts/gradle_launcher.py': '1e5843aa2fceb3ddf854eae4430396c840a4936a10b163163cd494d0678461bb',
    'scripts/jvm_linkage.py': '59a91d19d9f3493ad14ed2b935ec1ed75a5ab9d5cfede439ac6fe89cf39b6073',
    'scripts/local_build.py': 'ccab37a4a9b67bd99af8741ef45e09b36751710a06716e6e372ce86e099c6a2b',
    'scripts/local_build_inputs.py': 'a674d3a4f2fc6eb825e140343e9e3adc816597645668aa80127facf6a7f5c818',
    'scripts/mixin_fixture_artifacts.py': '2021c93aafa31c6cb05b63cbc09531b31213b4d399e5cc49ff0464f3640719aa',
    'scripts/provision_mixin_fixtures.py': '24d72f519d59b285ef43773b3415c68ec3114648298ffd8bc6c1f4640e483e83',
    'scripts/raw_output_move.py': 'd78088ea7a80a6e51d10a2cdbfca6af6c283065035ee787b8a9c683c572fe042',
    'scripts/run_mixin_fixture_matrix.py': '21dd03989dd5aa3cbbc5763144b97a94cb82728e54bf16e94a00ccb2c1ea9992',
    'scripts/select_validated_artifact.py': '19fb91d8782a524af30e388fc34a28b4c9191e619acf36a04a6a0721856f8c4a',
    'scripts/verify_dependency_snapshot_source.py': 'a412b57b34561e2787a8b186db2facd04f641b08864b0e3ae92558b807b186e9',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'scripts/windows_process_owner.py': '70fe595d99fb25683248314afd216fb3052b4c9858ba4b60c346c71edd106bf9',
    'tests/fabric_mixin_emission.py': 'd19647dfe2e2ac8d392a4452cdf3b1962b30fd906733c3dd8d20d0d55ad77e87',
    'tests/fabric_mixin_fixture/FixtureProvider.java': 'b758ce8ff3cd04bc1c8f0487c192764b4fbf5ac7d2b566ea274b7b9c0ebf52e4',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'tests/java_toolchain.py': '15de03bcaf0a68e0859200325a83bb382622a945b54445cf2adcc1f4c25b3dea',
    'tests/output_move_fixtures.py': '2775baae8c89034b5c4e9a2706971c1d5d32190574a1d9e8a7d2b6bb49b8cc92',
    'tests/test_dependency_snapshot_source.py': '3e6ee0f23975cda8728671ad7da9a51a47f8d081a21cd46ed9cc37be85aa7b3e',
    'tests/test_fabric_mixin_emission.py': '5b2f180104474891ac04f4ead8c4df4e4cba827b1f70c941a31c141061fb119a',
    'tests/test_gradle_launcher.py': 'f62bbfaea197ed3b8069ce8baf9b19d8227b3f51b0f8e3182f1523a5e99ef548',
    'tests/test_hierarchy_linkage.py': '5120299ed0a354d1361baa0091de7795847e7443908b7fba9b005e50ff2ca246',
    'tests/test_java_toolchain.py': '099b946f732cee76e31041158eca245ee58c8d0a735f4017330a94fd937987c2',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_linkage_invalid_inputs.py': 'a5fc99068185ed2d20784941bfa6dd73958ede8af259d1bb16ace3e686316b3f',
    'tests/test_linux_descendant_cleanup.py': 'b491a71bab3fd54ce32545d8c9e3ce825bcb58f83464c6402920933423fc5361',
    'tests/test_local_build.py': '82f782794cce3454c414c3c36a57c78a481959abebf84d31f8e7b0558f624884',
    'tests/test_local_build_inputs.py': '596963df33a61b81ef3ba7cea248f524776e7575c3b8bf9d9558496a10a9e68d',
    'tests/test_local_build_integrity.py': '8313dbe53561db317d13f134a0e9be295cb322dd116f0deac7e86f16daab7a55',
    'tests/test_matrix_diagnostic_export.py': 'dee750f1f9380e1b5f469b84cd3cf69a69bea1ae240b62ccaa9da0f499a9541e',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_mixin_contributed_interfaces.py': 'e77eb3c74a4f72d3f66d8d6470d08567adf254975efad34d9850a55a51a1a9ed',
    'tests/test_mixin_field_bindings.py': '51733913774deb47ab0b1c69ca14ca0e09ac3ec3214246d5339aa2d62f231914',
    'tests/test_mixin_final_ancestors.py': '3af875a34f61f1c5c31d5ec86ea64a31f6f9145139e68b55d4f06bbd48141594',
    'tests/test_mixin_handler_isolation.py': 'fbfcb022162e3f0a178edd37f5ab26fa3f32b3d95f098d51fddc9a220c865ff6',
    'tests/test_mixin_registration.py': '29a7f04f1c0e4c5655a3f9f8d21f9dc06789d950804f538ab5e108c4cecfced2',
    'tests/test_mixin_runtime_matrix.py': '936e89311f6db49d58b5648d468574ccc99c835e5dde5cb7fe267f6c00553095',
    'tests/test_nested_runtime_supervision.py': 'd544465d14a750c82393f92823ba5eab1877d0acb0a2a841ee8130e0c892dffd',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'tests/test_platform_library_pins.py': '92893768cc4c9baecbe42a162fa247bf93016d0f3d2dd776cf9bb3ea30d7a42c',
    'tests/test_posix_runtime_ownership.py': '1927f75d81a8b824b0b27b968aa2de66399112893cd6bffa91bd174a056ef5a2',
    'tests/test_raw_output_move.py': '812a30459a5f8877ca6aee5e00781743795608d0cfcd7bb36f89e73982d7b53d',
    'tests/test_validated_artifact.py': 'ece34e4a27a0b2f68312e6955fb06002ff4a1fcd7414564ea5dff615d468de16',
    'tests/test_verify_gradle_wrapper.py': 'c932cb5b2fc84b5e8aca5b98e4a2ec3efd2655aa37d359f769afeabb7e04d36a',
    'tests/test_windows_local_cancellation.py': '5c17c710d8a93defb5e3f36b21e22125603f45290186efe979c7e5548545bf88',
    'tests/test_windows_preflight.py': '581dd769dc12e30971262f2bbd0fd27799e31b5564d6094bd4bc74c02edac96f',
    'tests/test_windows_process_owner.py': '195902e0078154cc39bbc4e44c368abf796ea14ac0fcc04f00ca9ce0ceced125',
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
