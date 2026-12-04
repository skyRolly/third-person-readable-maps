"""Detect unreviewed drift in the verifier copied to each maintenance group."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = {
    'Build-Windows.bat': '577de7522f11335bfab0bd22f632538a5ee4fda91bb36697109bc898cc78eebb',
    'docs/verification/linkage-contract.md': '0312688eb474406eb69f1bfdfcd28706ccc7a3e9b39378a0ea9eac80be777d49',
    'scripts/game_linkage.py': 'a41abe90abd9f2c5c1df57ebb5c705f162b6e164ceec5754b085e13dfac5873a',
    'scripts/jvm_linkage.py': 'aca8d781a787d78ce6f37b7c3e03884de359c12fba205ed4a69518f76e24511e',
    'scripts/local_build.py': '8acdcae4a78a45b7e50d82d415e69d5bc77be3552bba89aa84a42f15afbbce9e',
    'scripts/mixin_fixture_artifacts.py': 'a77e05a0129dba249a41fbe4ccd2bc36b17f692f0932ad62d25409a0c9c52af5',
    'scripts/provision_mixin_fixtures.py': '617868ac530c79502cb60ac9137b8c845d6eebcb817927384d9fc63e7802bd8e',
    'scripts/run_mixin_fixture_matrix.py': 'bba810519319d273e6485a596bd5c92b3b208be82abfa96aa7a61822c403f646',
    'scripts/verify_gradle_wrapper.py': '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481',
    'tests/fabric_mixin_emission.py': 'c96e3627a3fb69f668af21fd4e12079caef5e24a68049ef29aca58865b245843',
    'tests/fabric_mixin_fixture/FixtureProvider.java': 'b758ce8ff3cd04bc1c8f0487c192764b4fbf5ac7d2b566ea274b7b9c0ebf52e4',
    'tests/fabric_mixin_fixture/MarkSynthetic.java': '7ce180b040466e8ec227b3c7308a53b89529aee35b0b503171c12de5e0093a97',
    'tests/fabric_mixin_fixture/RewriteHandle.java': 'c7f956ec734d520b7290eededc0fd37b926c0b94b41fc43ce434b843fc1cddf8',
    'tests/hierarchy_entrypoint_fixtures.py': '996360319c65aa6c6be74036e07a7ba2b4a18a9752da0ce6205cd99f97f6e216',
    'tests/java_toolchain.py': '9b0745007f23ab13197034e5fd4802c2355437ee1154e46034a9c535c798a692',
    'tests/test_fabric_mixin_emission.py': 'd0a19ecb88f7fb2a4a8868a63d445fa595849a03ded597a52502e7104dad4e8d',
    'tests/test_hierarchy_linkage.py': '5120299ed0a354d1361baa0091de7795847e7443908b7fba9b005e50ff2ca246',
    'tests/test_java_toolchain.py': 'e2358b25dc424256efbd78edebeddf917e584d6c58647d9f216cc91198341085',
    'tests/test_jvm_linkage.py': '650d1560b6e37a857e66bbbb08aaae42f7e1e83444492ba31eeedcb5114e60dc',
    'tests/test_linkage_invalid_inputs.py': 'f3504c3336c48ae5e4a08e0699cd229060dca1390f8a2f31c72e95af7b8c1d40',
    'tests/test_local_build.py': 'a03b66bd38dde0d9fdafec39e5d81331c28111b48c5759ef4890a64ee6dc083c',
    'tests/test_mixin_annotation_visibility.py': '3840d0e4170daddc427adcbddd9b4c25909218bff75bae4799a6de374c535fcc',
    'tests/test_mixin_contributed_interfaces.py': 'e77eb3c74a4f72d3f66d8d6470d08567adf254975efad34d9850a55a51a1a9ed',
    'tests/test_mixin_field_bindings.py': '854d30563827d808a53bb715124be304668b278e784fc4c803a0042f3d289f74',
    'tests/test_mixin_final_ancestors.py': '3af875a34f61f1c5c31d5ec86ea64a31f6f9145139e68b55d4f06bbd48141594',
    'tests/test_mixin_handler_isolation.py': '3eb36e204623ed0bbe4e689bfbe8539e43d81786285e3ab10b72b96388061887',
    'tests/test_mixin_registration.py': 'a88b1b3ac5cbc704e4ab261f8e6cefb09e119a7fbbab7576c8d203c3ebb3f829',
    'tests/test_mixin_runtime_matrix.py': 'f8cfe1274022b7b73395d3f659368d6cda3da99dea6c72b69ff8b425e40bc1ad',
    'tests/test_nestmate_linkage.py': 'c74843266312e071b7aa9d8c444599ac4a3d046346143650fb6e5f02ea4d236f',
    'tests/test_platform_library_pins.py': '92893768cc4c9baecbe42a162fa247bf93016d0f3d2dd776cf9bb3ea30d7a42c',
    'tests/test_posix_runtime_ownership.py': '1c1fc462f0d25afb79341930c6504acbedb12b1f2ebc5f09ea1ef6a90f127ef4',
    'tests/test_verify_gradle_wrapper.py': '6b40026d8db0da2eb7a0868a794ae5877806ecf26f6e67b94f2a7b07c585d3aa',
    'tests/test_windows_preflight.py': '426c7181318083da525a46d809fce26ca5ca10d3940759c90c7bdf38ca092545',
    'tests/verify_mixin_handler_return.py': '581226a5614bcab13267d5f1faca33ed8f1b69cd993b4d73f8203a4b6fd6f716',
    'tests/verify_mixin_registration.py': '00cb3c35f296daf306f2cb8f6200ccebca3a29a8f30c6dc92ff53f783dede190',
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
