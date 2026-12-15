"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    '.github/gradle/no-github-credentials.init.gradle': '27b3fe80b948b934f0e472959d41287aaf8d1933c4584ee3faa5067c838ab3bb',
    'Build-Windows.bat': '577de7522f11335bfab0bd22f632538a5ee4fda91bb36697109bc898cc78eebb',
    'docs/verification/linkage-contract.md': '390aeb7771f77dde739ac4cfc0ca73fdedbcd96b726f377f16e8f3440b3dd0a2',
    'scripts/export_retained_matrix_diagnostics.py': '65c3e3f03ed8aa7e6552f1eddef47268ff4be6c563f34452483f7f4e4c57a3b2',
    'scripts/game_linkage.py': '46f27fabe60dbea81863638131b102532be8646465b3adbf75f3a9919148abb6',
    'scripts/gradle_launcher.py': '1e5843aa2fceb3ddf854eae4430396c840a4936a10b163163cd494d0678461bb',
    'scripts/jvm_linkage.py': '7794964b133f8d9ebd101df0152ade13c0e52f0c147827dbaaec83652dd4bbd1',
    'scripts/local_build.py': '76f9598713173f4ea62f87a087456545fc7ae628a5fcd5e6ee58841a555b553f',
    'scripts/local_build_inputs.py': 'f7484d1fb060f1a99ddeb87f32f5c708967d727d6302b6b441f8b097fa1f1fbc',
    'scripts/mixin_fixture_artifacts.py': '2021c93aafa31c6cb05b63cbc09531b31213b4d399e5cc49ff0464f3640719aa',
    'scripts/provision_mixin_fixtures.py': '24d72f519d59b285ef43773b3415c68ec3114648298ffd8bc6c1f4640e483e83',
    'scripts/raw_output_move.py': 'd78088ea7a80a6e51d10a2cdbfca6af6c283065035ee787b8a9c683c572fe042',
    'scripts/run_mixin_fixture_matrix.py': 'd71d74e24f97dbb5ad6fb1a1311a9945ce3dd1cb8c8b916c4d4958dd77a8509d',
    'scripts/select_validated_artifact.py': '30f6607f203eaa42beb4a5d4783a05db9fa06c7f477dacefc29436629e7d9ff1',
    'scripts/verify_dependency_snapshot_source.py': '22977525388fcf9d76beabdf54ebeb045c5f47b4289c5e143d90a13050f3e58f',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'scripts/windows_process_owner.py': '2364d0c9f2f1421bba3450ff3b80112b008ffd8026d0d214b2d5c62a5e8f7a06',
    'tests/fabric_mixin_emission.py': 'd19647dfe2e2ac8d392a4452cdf3b1962b30fd906733c3dd8d20d0d55ad77e87',
    'tests/fabric_mixin_fixture/FixtureProvider.java': 'b758ce8ff3cd04bc1c8f0487c192764b4fbf5ac7d2b566ea274b7b9c0ebf52e4',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'tests/java_toolchain.py': '15de03bcaf0a68e0859200325a83bb382622a945b54445cf2adcc1f4c25b3dea',
    'tests/output_move_fixtures.py': '2775baae8c89034b5c4e9a2706971c1d5d32190574a1d9e8a7d2b6bb49b8cc92',
    'tests/test_dependency_snapshot_source.py': '2d5bb936cdb8ee6ee02488984b8303ff47b8dc944dd4d88a695d26d69b951f43',
    'tests/test_fabric_mixin_emission.py': 'c38329a3f23a07c89ce482b8b2062469eeac88f1e5e0a23a93d6d30cc4e9d358',
    'tests/test_gradle_launcher.py': '94290461009232d5ff2ac8009747eab7569304dfa038fa86566f44e2d56cd61a',
    'tests/test_hierarchy_linkage.py': 'e93eb1bcf9590b23d634b7e34cba5451bc1ce87ca76f8c82ffe1456eccc72bdb',
    'tests/test_java_toolchain.py': '099b946f732cee76e31041158eca245ee58c8d0a735f4017330a94fd937987c2',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_linkage_invalid_inputs.py': '8845bde8fa6669ec783d5b90effa13148e6e08211dcb369edbc19ea00c3c2fe5',
    'tests/test_linux_descendant_cleanup.py': '4728d780a5e81c213c02917b9714d9b0fe336f599108ce48ac77eb4a74789669',
    'tests/test_local_build.py': 'd6e42b4face29bf79929b16fd1ac2b9b088a15bdc72dace41e379b8c53769ebd',
    'tests/test_local_build_inputs.py': '32acfb8559e53b757a5a236ae9fe892f28cb8a71831abebb9a7fbeca90c7ebf1',
    'tests/test_local_build_integrity.py': '62fb7f952641e96070d76d69f6de235e883726f38b09b999f59b16c58d17347b',
    'tests/test_matrix_diagnostic_export.py': '52d627de73c0b7d221b1d72fbf3f03915a612e80f8d07d86bdd5a6dcb64f6de7',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_mixin_contributed_interfaces.py': 'e77eb3c74a4f72d3f66d8d6470d08567adf254975efad34d9850a55a51a1a9ed',
    'tests/test_mixin_field_bindings.py': '51733913774deb47ab0b1c69ca14ca0e09ac3ec3214246d5339aa2d62f231914',
    'tests/test_mixin_final_ancestors.py': '3af875a34f61f1c5c31d5ec86ea64a31f6f9145139e68b55d4f06bbd48141594',
    'tests/test_mixin_handler_isolation.py': 'fbfcb022162e3f0a178edd37f5ab26fa3f32b3d95f098d51fddc9a220c865ff6',
    'tests/test_mixin_registration.py': '29a7f04f1c0e4c5655a3f9f8d21f9dc06789d950804f538ab5e108c4cecfced2',
    'tests/test_mixin_runtime_matrix.py': 'f515901d6faaeea4c760b8537fae2987ae632037126e9bc495b2d2662b4051d2',
    'tests/test_nested_runtime_supervision.py': 'b4fbf21df91d5b5146780abfe3bc1f6c2fc4c17c7e6af5298387acadb9228109',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'tests/test_output_delivery_destinations.py': 'efac2b6d760e2643d4ba1161c380103b8bbcdf2f08f2b14a26dc60c58883157c',
    'tests/test_platform_library_pins.py': '92893768cc4c9baecbe42a162fa247bf93016d0f3d2dd776cf9bb3ea30d7a42c',
    'tests/test_posix_runtime_ownership.py': '1927f75d81a8b824b0b27b968aa2de66399112893cd6bffa91bd174a056ef5a2',
    'tests/test_raw_output_move.py': 'f221231ebffaca38c7928a4255ad4ecc31ed43b770d14f937411dc92d6239588',
    'tests/test_validated_artifact.py': '4faf06f928dbba7538afa2c4f81a0cfcb4a39ff4f1b8bdecf29e20d43bf6fda5',
    'tests/test_verify_gradle_wrapper.py': '18223595b06702d9a8d506624917f862f56c4a97796e0dc25dd35f5350cefc18',
    'tests/test_windows_local_cancellation.py': '8e6fecc41bef890914e88291ea09a366e78f66906fbb618bf1129d5433a72ab4',
    'tests/test_windows_preflight.py': '8c66cadbcae21307db27a0a86348a8414778d80d303da2f1e63be9c8c7391e42',
    'tests/test_windows_process_owner.py': '0d081c73676c1db21b23d7050c2985312823128512fe53edce5d9ad37fce5960',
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
