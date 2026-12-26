"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    '.github/gradle/no-github-credentials.init.gradle': '27b3fe80b948b934f0e472959d41287aaf8d1933c4584ee3faa5067c838ab3bb',
    'Build-Windows.bat': '577de7522f11335bfab0bd22f632538a5ee4fda91bb36697109bc898cc78eebb',
    'docs/verification/linkage-contract.md': '625ab90a661113aaee52d10649edd60b49200833608cb25fb0f84589615d4505',
    'scripts/export_retained_matrix_diagnostics.py': '7ccc3dbe4fd089e8db4abf188cf81b93fc4b94675638802d637e0c33f8562b58',
    'scripts/game_linkage.py': '46f27fabe60dbea81863638131b102532be8646465b3adbf75f3a9919148abb6',
    'scripts/gradle_launcher.py': '12c4ffea97bebda0f6e82dfe04626676e8878a02e00680c4177618cd5f892f44',
    'scripts/jvm_linkage.py': '9840b7371f23162131fffd5870c25466e03b33959a2ae18652dfea0891fda1dc',
    'scripts/local_build.py': '18a2673b050dfc756c794c7216c804db3cf7ff6c8cf95921f648594febdeaf39',
    'scripts/local_build_inputs.py': 'f7484d1fb060f1a99ddeb87f32f5c708967d727d6302b6b441f8b097fa1f1fbc',
    'scripts/mixin_fixture_artifacts.py': '486112f94df5db52e3652e4ab8ac53e607f45d57d1cb8b3447156e052f637e90',
    'scripts/provision_mixin_fixtures.py': '24d72f519d59b285ef43773b3415c68ec3114648298ffd8bc6c1f4640e483e83',
    'scripts/raw_output_move.py': 'd78088ea7a80a6e51d10a2cdbfca6af6c283065035ee787b8a9c683c572fe042',
    'scripts/run_mixin_fixture_matrix.py': 'fdee87ebb612614219b0b1224d930b123ca8991f4b3a976eee288ec8eb783f80',
    'scripts/select_private_candidate.py': 'e6cce2aaa88dff1809140097ab942fe10acd7d4e2a9c4af70ffe8784586b2403',
    'scripts/select_validated_artifact.py': '30f6607f203eaa42beb4a5d4783a05db9fa06c7f477dacefc29436629e7d9ff1',
    'scripts/verify_dependency_snapshot_source.py': '5e9a8992e29660b6426bda61e5ee6d75e6e4b669441bfb6c8b6231f0ffabedcf',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'scripts/windows_process_owner.py': 'a7624a7d0e704b8530f05a5cbc6a0650afe9a6e00794831c50a3127ed3c21e1c',
    'tests/fabric_mixin_emission.py': '30df71ab61bc85ab981bdb8de7ac0f69ddc325e3ca4384fb12be134b8c41c8ac',
    'tests/fabric_mixin_fixture/FixtureProvider.java': 'b758ce8ff3cd04bc1c8f0487c192764b4fbf5ac7d2b566ea274b7b9c0ebf52e4',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'tests/java_toolchain.py': 'ca8f7eaaf0acc83db6f79f46c450de32d69829ab0cf9b04557eae3cbc4152c01',
    'tests/output_move_fixtures.py': '6eb5b2316b4dc3711ec8400f464bc03fd20e6346472e46525804436c313e9039',
    'tests/test_dependency_snapshot_source.py': 'cc6ff3dee77a0fc3328ac577730bf0f4a035c593ebdc1eb5b8cc46be51760b99',
    'tests/test_fabric_mixin_emission.py': '0301f6e06db62dde944f505a8ea3fdae5ad9a15641fa44ae1b13d64e2ed56798',
    'tests/test_gradle_launcher.py': 'c5ec89f84ebd98895eff3f194e1e4a04d33364faf38c7ee9638a75a1b79ebc0c',
    'tests/test_hierarchy_linkage.py': '69adcf9d663802b1aa5534a15ca94295cba0a39961763d887742d642148469a1',
    'tests/test_java_toolchain.py': '9cd6d493ad0cf24cba66436ddc5f87a793c199fc192bca451baef95839e5ffb8',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_linkage_invalid_inputs.py': 'd83839f95283f45f2871f6b53498a80e2cda6f1e30e9110a3352fe9e1daf2057',
    'tests/test_linux_descendant_cleanup.py': '075add855756074e5816c0046125643bc58646576c61191c9fa2cc7691037ed2',
    'tests/test_local_build.py': '7ec9cd4d65e6dfcaee348e36854fe3c767986df801635a743440fbfad805dcbe',
    'tests/test_local_build_inputs.py': '32acfb8559e53b757a5a236ae9fe892f28cb8a71831abebb9a7fbeca90c7ebf1',
    'tests/test_local_build_integrity.py': 'a4c7bcca7371a83af5cdb29ef7268172955ce447294f108c7355c28f63d803e5',
    'tests/test_matrix_diagnostic_export.py': '954fbcdac6505e18aafde02b07bf8072d4f5d67a786b8bcfb02e453c8789c8b5',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_mixin_contributed_interfaces.py': 'e77eb3c74a4f72d3f66d8d6470d08567adf254975efad34d9850a55a51a1a9ed',
    'tests/test_mixin_field_bindings.py': '51733913774deb47ab0b1c69ca14ca0e09ac3ec3214246d5339aa2d62f231914',
    'tests/test_mixin_final_ancestors.py': '3af875a34f61f1c5c31d5ec86ea64a31f6f9145139e68b55d4f06bbd48141594',
    'tests/test_mixin_handler_isolation.py': 'fbfcb022162e3f0a178edd37f5ab26fa3f32b3d95f098d51fddc9a220c865ff6',
    'tests/test_mixin_registration.py': '29a7f04f1c0e4c5655a3f9f8d21f9dc06789d950804f538ab5e108c4cecfced2',
    'tests/test_mixin_runtime_matrix.py': '10482e66effdeef7ec4e4277b3f6910a382a32e39c81d7285cc7f4db4a2d3573',
    'tests/test_nested_runtime_supervision.py': 'b4fbf21df91d5b5146780abfe3bc1f6c2fc4c17c7e6af5298387acadb9228109',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'tests/test_output_delivery_destinations.py': '381872d47fa4d1d10ebfed5dc1315ab4386e94cfecbc29c3f1281a853eb1dbbf',
    'tests/test_platform_library_pins.py': '92893768cc4c9baecbe42a162fa247bf93016d0f3d2dd776cf9bb3ea30d7a42c',
    'tests/test_posix_runtime_ownership.py': '1927f75d81a8b824b0b27b968aa2de66399112893cd6bffa91bd174a056ef5a2',
    'tests/test_private_ordinary_build.py': 'c5ef7fd7372b75a28299d5f0a1b067cfa7f1a88b14b71c7b2ed27f37d5a76d3a',
    'tests/test_raw_output_move.py': 'f221231ebffaca38c7928a4255ad4ecc31ed43b770d14f937411dc92d6239588',
    'tests/test_validated_artifact.py': '4faf06f928dbba7538afa2c4f81a0cfcb4a39ff4f1b8bdecf29e20d43bf6fda5',
    'tests/test_verify_gradle_wrapper.py': 'fc059a76f2c150d7e7f891c18be3222652364ac9c42c35f24035842356cbc2bd',
    'tests/test_windows_local_cancellation.py': 'bec1556ab5b05600d3f54b95cf3bc3cbb6b19e32fef31516cfed5c4002639195',
    'tests/test_windows_preflight.py': '74482292c3abecafc2080f01fca2963501a3ccbab59e5111acb5669aca0627a0',
    'tests/test_windows_process_owner.py': '11b6a5400d860b07d6ea96a1f108da21ba1d4b56be4f587cab641fbe42d1dbcb',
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
