"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    '.github/gradle/no-github-credentials.init.gradle': '27b3fe80b948b934f0e472959d41287aaf8d1933c4584ee3faa5067c838ab3bb',
    'Build-Windows.bat': '577de7522f11335bfab0bd22f632538a5ee4fda91bb36697109bc898cc78eebb',
    'docs/verification/linkage-contract.md': '37fc99995cb3a593e17c1b60ab32378e16e6415d5bcaa0653d208b7f8347904f',
    'scripts/export_retained_matrix_diagnostics.py': '7ccc3dbe4fd089e8db4abf188cf81b93fc4b94675638802d637e0c33f8562b58',
    'scripts/game_linkage.py': '46f27fabe60dbea81863638131b102532be8646465b3adbf75f3a9919148abb6',
    'scripts/gradle_launcher.py': '12c4ffea97bebda0f6e82dfe04626676e8878a02e00680c4177618cd5f892f44',
    'scripts/jvm_linkage.py': '7794964b133f8d9ebd101df0152ade13c0e52f0c147827dbaaec83652dd4bbd1',
    'scripts/local_build.py': 'd2ec0f955a3301a4a7bd02c07b376136979d802f2f3142e00c89cf9cf793649f',
    'scripts/local_build_inputs.py': 'f7484d1fb060f1a99ddeb87f32f5c708967d727d6302b6b441f8b097fa1f1fbc',
    'scripts/mixin_fixture_artifacts.py': '486112f94df5db52e3652e4ab8ac53e607f45d57d1cb8b3447156e052f637e90',
    'scripts/provision_mixin_fixtures.py': '24d72f519d59b285ef43773b3415c68ec3114648298ffd8bc6c1f4640e483e83',
    'scripts/raw_output_move.py': 'd78088ea7a80a6e51d10a2cdbfca6af6c283065035ee787b8a9c683c572fe042',
    'scripts/run_mixin_fixture_matrix.py': '1a6e147128deada2ce74cc9b5a38fe5d6ed480b29eccc9c7ed095fbf60bbec55',
    'scripts/select_private_candidate.py': 'e6cce2aaa88dff1809140097ab942fe10acd7d4e2a9c4af70ffe8784586b2403',
    'scripts/select_validated_artifact.py': '30f6607f203eaa42beb4a5d4783a05db9fa06c7f477dacefc29436629e7d9ff1',
    'scripts/verify_dependency_snapshot_source.py': '4d5cb46375e4b96dabd3f88a928a1500cdf14024d26aaf811de9b4f511f61c9a',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'scripts/windows_process_owner.py': '402482291e50db3f9e28ab1e7b9f83646b3423dbdd2cbe590c777a4c0b9a6430',
    'tests/fabric_mixin_emission.py': '30df71ab61bc85ab981bdb8de7ac0f69ddc325e3ca4384fb12be134b8c41c8ac',
    'tests/fabric_mixin_fixture/FixtureProvider.java': 'b758ce8ff3cd04bc1c8f0487c192764b4fbf5ac7d2b566ea274b7b9c0ebf52e4',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'tests/java_toolchain.py': 'ca8f7eaaf0acc83db6f79f46c450de32d69829ab0cf9b04557eae3cbc4152c01',
    'tests/output_move_fixtures.py': '6eb5b2316b4dc3711ec8400f464bc03fd20e6346472e46525804436c313e9039',
    'tests/test_dependency_snapshot_source.py': 'fe558ed79995676c3f5100ea29b16bfde52667eb13396310d3cb942b55495a40',
    'tests/test_fabric_mixin_emission.py': '0301f6e06db62dde944f505a8ea3fdae5ad9a15641fa44ae1b13d64e2ed56798',
    'tests/test_gradle_launcher.py': 'c5ec89f84ebd98895eff3f194e1e4a04d33364faf38c7ee9638a75a1b79ebc0c',
    'tests/test_hierarchy_linkage.py': '69adcf9d663802b1aa5534a15ca94295cba0a39961763d887742d642148469a1',
    'tests/test_java_toolchain.py': '9cd6d493ad0cf24cba66436ddc5f87a793c199fc192bca451baef95839e5ffb8',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_linkage_invalid_inputs.py': '8845bde8fa6669ec783d5b90effa13148e6e08211dcb369edbc19ea00c3c2fe5',
    'tests/test_linux_descendant_cleanup.py': '2964ed4265873875f48eda4ce9b9be4aee95e1e47bfea4e84fc8f391946954b9',
    'tests/test_local_build.py': '7ec9cd4d65e6dfcaee348e36854fe3c767986df801635a743440fbfad805dcbe',
    'tests/test_local_build_inputs.py': '32acfb8559e53b757a5a236ae9fe892f28cb8a71831abebb9a7fbeca90c7ebf1',
    'tests/test_local_build_integrity.py': '6e8000eab475079a79e1303eb4917597cf2ac366db7ba770e9cd1955125c1ed4',
    'tests/test_matrix_diagnostic_export.py': '954fbcdac6505e18aafde02b07bf8072d4f5d67a786b8bcfb02e453c8789c8b5',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_mixin_contributed_interfaces.py': 'e77eb3c74a4f72d3f66d8d6470d08567adf254975efad34d9850a55a51a1a9ed',
    'tests/test_mixin_field_bindings.py': '51733913774deb47ab0b1c69ca14ca0e09ac3ec3214246d5339aa2d62f231914',
    'tests/test_mixin_final_ancestors.py': '3af875a34f61f1c5c31d5ec86ea64a31f6f9145139e68b55d4f06bbd48141594',
    'tests/test_mixin_handler_isolation.py': 'fbfcb022162e3f0a178edd37f5ab26fa3f32b3d95f098d51fddc9a220c865ff6',
    'tests/test_mixin_registration.py': '29a7f04f1c0e4c5655a3f9f8d21f9dc06789d950804f538ab5e108c4cecfced2',
    'tests/test_mixin_runtime_matrix.py': 'f515901d6faaeea4c760b8537fae2987ae632037126e9bc495b2d2662b4051d2',
    'tests/test_nested_runtime_supervision.py': 'b4fbf21df91d5b5146780abfe3bc1f6c2fc4c17c7e6af5298387acadb9228109',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'tests/test_output_delivery_destinations.py': '381872d47fa4d1d10ebfed5dc1315ab4386e94cfecbc29c3f1281a853eb1dbbf',
    'tests/test_platform_library_pins.py': '92893768cc4c9baecbe42a162fa247bf93016d0f3d2dd776cf9bb3ea30d7a42c',
    'tests/test_posix_runtime_ownership.py': '1927f75d81a8b824b0b27b968aa2de66399112893cd6bffa91bd174a056ef5a2',
    'tests/test_private_ordinary_build.py': 'c5ef7fd7372b75a28299d5f0a1b067cfa7f1a88b14b71c7b2ed27f37d5a76d3a',
    'tests/test_raw_output_move.py': 'f221231ebffaca38c7928a4255ad4ecc31ed43b770d14f937411dc92d6239588',
    'tests/test_validated_artifact.py': '4faf06f928dbba7538afa2c4f81a0cfcb4a39ff4f1b8bdecf29e20d43bf6fda5',
    'tests/test_verify_gradle_wrapper.py': 'fc059a76f2c150d7e7f891c18be3222652364ac9c42c35f24035842356cbc2bd',
    'tests/test_windows_local_cancellation.py': '786492e2b90386ab2ab05ee77a1b1224b32457c53b1735ed7156ccad34ab2b0c',
    'tests/test_windows_preflight.py': '74482292c3abecafc2080f01fca2963501a3ccbab59e5111acb5669aca0627a0',
    'tests/test_windows_process_owner.py': '43111e3ad96900a2e6291c0cca6eb55a1e1e432035f8974522e80dde3d001a71',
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
