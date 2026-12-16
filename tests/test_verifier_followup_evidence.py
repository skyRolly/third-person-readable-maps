"""Keep advanced-head build and smoke-test evidence source-bound."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILDS = ROOT / 'docs/builds-verifier-followup-2026-11-13'
RUNTIME = ROOT / 'docs/runtime-smoke-verifier-followup-2026-11-13'
sys.path.insert(0, str(ROOT / 'scripts'))
import audit_candidate_dependencies as candidate_audit


class VerifierFollowupEvidenceTests(unittest.TestCase):
    def test_local_multiplayer_observation_is_source_bound_and_partial(self):
        directory = ROOT / 'docs/multiplayer-smoke-2026-11-14'
        index = json.loads((directory / 'index.json').read_text())
        build = json.loads((BUILDS / 'index.json').read_text())['groups']['1.21.11']
        result = json.loads((directory / 'view-retry/result.json').read_text())
        self.assertTrue(index['status'].startswith('PARTIAL'))
        self.assertFalse(index['cache_instrumented'])
        self.assertFalse(index['full_multiplayer_acceptance'])
        for key in ('source_commit', 'artifact_sha256'):
            expected = build['sha256'] if key == 'artifact_sha256' else build[key]
            self.assertEqual(index[key], expected)
            self.assertEqual(result[key], expected)
        self.assertEqual(index['artifact'], build['artifact'])
        self.assertIn('not instrumented', result['limitation'])
        self.assertIn('after the run', index['fixture_sample_provenance'])
        self.assertIn('manually', index['operator_intervention'])
        self.assertTrue({'view-retry/observer-before-map.png', 'view-retry/observer-held-map.png',
                         'view-retry/observer-after-map.png', 'view-retry/loopback-auth-failure.png',
                         'edge-on-attempt/observer-after-map.png', 'port-parser-attempt/runner.log'}
                        <= set(index['files_sha256']))
        for name, digest in index['files_sha256'].items():
            raw = (directory / name).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest, name)
            if name.endswith('.png'):
                self.assertTrue(raw.startswith(b'\x89PNG\r\n\x1a\n'), name)
        host = (directory / 'view-retry/host.log').read_text(errors='replace')
        observer = (directory / 'view-retry/observer.log').read_text(errors='replace')
        runner = (directory / 'view-retry/runner.log').read_text()
        for log in (host, observer):
            self.assertIn('thirdpersonreadablemaps 1.0.0', log)
            self.assertFalse(any(error in log for error in
                                 ('MixinApplyError', 'InvalidInjectionException', 'NoSuchMethodError',
                                  'MixinTransformerError')))
        self.assertIn('MapObserver joined the game', host)
        self.assertIn('MapObserver (/127.0.0.1:', host)
        self.assertIn('Connecting to 127.0.0.1', observer)
        self.assertIn('/give MapObserver minecraft:filled_map[minecraft:map_id=2]', runner)
        self.assertIn('Captured observer-held-map', runner)
        self.assertIn('MULTIPLAYER CAPTURE COMPLETE', runner)
        self.assertIn('KeyboardInterrupt', (directory / 'port-parser-attempt/runner.log').read_text())

    def test_candidate_monitoring_pins_credential_isolation_heads(self):
        refs = json.loads((ROOT / 'docs/candidate-credential-isolation-previous-heads.json').read_text())['groups']
        evidence = json.loads((ROOT / 'docs/legacy-candidate-evidence.json').read_text())
        transition = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())
        self.assertEqual(transition['schema'], 1)
        changes = transition['groups']
        self.assertEqual(len(changes), 10)
        self.assertEqual(set(changes), set(refs))
        for group, change in changes.items():
            self.assertEqual(change['previous_head'], refs[group]['new_head'])
            self.assertEqual(evidence['groups'][group]['candidate_head'], change['candidate_head'])
            self.assertNotEqual(change['candidate_head'], change['previous_head'])
            self.assertEqual(change['branch'], refs[group]['branch'])

    def test_retained_symbolic_monitoring_pins_are_immutable(self):
        # These are historical monitoring identities, not evidence that the
        # corresponding commits passed a build, audit or runtime acceptance.
        transition = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())
        expected = {
            '1.14-1.14.4': ('c31189244134041720d28af2959ab97f42d4793c',
                             'e8acdd2566c9c9fcf62116deb184ca39a193ffaf'),
            '1.15-1.16.5': ('8f4db390afbf0e9ca1b9a4f779b0c12f03c3262f',
                             'beb17ababf5a3ccbf929d3f9c6932df2ba965fd4'),
            '1.17-1.19.2': ('eebe7a1ce50061268ae580d973f3c3d5827a5278',
                             'ed1f5343188fd2defbdeb0b57f4db15f618a2bed'),
            '1.19.3': ('39a06a36853cbdb21ee7787d85c8028e19dad31f',
                        '28a77e095de483cd8ff137fd375d309ed7c6eb70'),
            '1.19.4-1.20.4': ('41e16c1e1d82279256026ac707bb85f28a688662',
                               'c825dea92e9837db1c7bdaa7a948ca47e3b90632'),
            '1.20.5-1.20.6': ('4bcb9325228cb1f338cb30b09189be835da956ce',
                               'b5cae875bf37f7d7711177c18817e24a33de97b9'),
            '1.21-1.21.1': ('6b270ba9acad594509ac44c816b76da0f8c5efab',
                             'b744654f7ab63ffc31d43a1725153fb2ef7221cb'),
            '1.21.2-1.21.3': ('bf4c832ae19dbe4c9703ce5bcce24da4443fa3a8',
                               'c0005957e4651c20407bf5d052601595c22e86b9'),
            '1.21.4-1.21.8': ('630b42c54d7559569496dbf71b8f4cffa062114c',
                               '3313bf7b06a3db796d9026a6c72b5521f257dc1d'),
            '1.21.9-1.21.10': ('6e31ac60f3074dab1dac2ff84d013b0ac7354d07',
                                'c0eae72714165b41fc2bdeace124928463a14f9b'),
        }
        self.assertEqual(set(transition['groups']), set(expected))
        for group, (symbolic, class_only) in expected.items():
            with self.subTest(group=group):
                row = transition['groups'][group]
                self.assertEqual(row['symbolic_resolution_previous_head'], symbolic)
                self.assertEqual(row['class_only_symbolic_previous_head'], class_only)
                self.assertNotEqual(symbolic, class_only)
                self.assertNotIn(row['candidate_head'], (symbolic, class_only))

    def test_retained_final_ancestor_fixture_monitoring_pins(self):
        transition = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())
        expected = {
            '1.14-1.14.4': '1c6a39f8f119d67b5bff4f13a59db5dd06f375fb',
            '1.15-1.16.5': 'd51e5532ef6c7163e0bc56e698a7f959558a1876',
            '1.17-1.19.2': '98e1b7bb7c30859787a764d0e8df480853ff0b45',
            '1.19.3': '924bdbb2928e7d8d6696fa9fd99bb6bf1bc79f17',
            '1.19.4-1.20.4': '6b283bf692cc825d7523aaddeb18663dadff4b39',
            '1.20.5-1.20.6': '1b1c0f45b30cb66e1ccf416351868330d359caf8',
            '1.21-1.21.1': '621a390a0a4d7c65fc1c18c4f29622718139d406',
            '1.21.2-1.21.3': 'ea2c0de4fc61ea2bed0a16dbe448d5180fee9ba3',
            '1.21.4-1.21.8': '5a538b3166ca4d4d2931c8b69a7cd3ca732f618f',
            '1.21.9-1.21.10': '670998b6bbcfa5abe6a6ac057c9e3f71faa1f780',
        }
        self.assertEqual(set(transition['groups']), set(expected))
        for group, sha in expected.items():
            with self.subTest(group=group):
                row = transition['groups'][group]
                self.assertEqual(row['final_ancestor_fixture_previous_head'], sha)
                self.assertNotEqual(row['candidate_head'], sha)

    def test_retained_archive_descendant_fixture_monitoring_pins(self):
        transition = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())
        expected = {
            '1.14-1.14.4': 'edc1d8b4e912abd9b9cd9e9ba648d8cb746a74ea',
            '1.15-1.16.5': 'be179dbad22397ea4606e53fcc9c7f6a6b007cec',
            '1.17-1.19.2': 'f2e074434787f1bb2090339060f9699999ebfedf',
            '1.19.3': 'dd99e6d97533d022b35a861e4497b46fa0717c78',
            '1.19.4-1.20.4': '7ffdf426ed1d8c39a742f700c4f23951239c5cd3',
            '1.20.5-1.20.6': 'bfdf69bab6bd6162c9b7c637e0945c1660e3bfa7',
            '1.21-1.21.1': '023153f935768ccbb7478e3891ceefec0f7a0cda',
            '1.21.2-1.21.3': '9146ea08085602c9cddac7140f0ffb6c52bcb82f',
            '1.21.4-1.21.8': 'd5ea5b4089beb86e8b67789c7a001dd4e6ae3485',
            '1.21.9-1.21.10': 'e9a34d775f5e6d37b943010f8368dd60b0b00c9d',
        }
        self.assertEqual(set(transition['groups']), set(expected))
        for group, sha in expected.items():
            with self.subTest(group=group):
                row = transition['groups'][group]
                self.assertEqual(row['archive_descendant_fixture_previous_head'], sha)
                self.assertNotEqual(row['candidate_head'], sha)

    def test_retained_utf8_bom_previous_monitoring_pins(self):
        # These identities keep the preceding candidate audits source-bound.
        transition = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())
        expected = {
            '1.14-1.14.4': '27c58b4bfd4784e2e1d019312c74b95f5a7e1339',
            '1.15-1.16.5': 'ab64bd1dd5af20cef1e9c39c6c4d512bc7e4d1d8',
            '1.17-1.19.2': '2c22fb1315fb65ca5d78eab0ea44434945f01436',
            '1.19.3': 'a4c5608cf3e701f057dff2bbf02e575ca47070ef',
            '1.19.4-1.20.4': 'e13dc4dfbda50cfb5aee4a63ef0e4c2eca811314',
            '1.20.5-1.20.6': 'c76e09c1f000a4af74c8d38d03faf659a9438175',
            '1.21-1.21.1': '88a83af0ea5b15f8a4c377de6d9714a04f54dec3',
            '1.21.2-1.21.3': '96eaded26d54d9caa289f11bdd5ef282749a9fdc',
            '1.21.4-1.21.8': '1aa3b834bcab9ad1c76cae4c6dd949113b0d2473',
            '1.21.9-1.21.10': '03170b3c89cd4be820708750c3b36b823007ee96',
        }
        self.assertEqual(set(transition['groups']), set(expected))
        for group, sha in expected.items():
            with self.subTest(group=group):
                row = transition['groups'][group]
                self.assertEqual(row['utf8_bom_previous_head'], sha)
                self.assertNotEqual(row['candidate_head'], sha)

    def test_retained_class_owned_binding_previous_monitoring_pins(self):
        # Retain the pre-review heads as identities, not as new audit evidence.
        transition = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())
        expected = {
            '1.14-1.14.4': '32ada51995f8815e62e56d5487c62aa48651514c',
            '1.15-1.16.5': '5406af4acaad74e186ba045b3cedd428c280fa37',
            '1.17-1.19.2': 'f160629c155434f808d154e66c724bb1cd44699f',
            '1.19.3': '1aa21ace6eb8ffa92a4d3703b6df1ca2c62dd4e6',
            '1.19.4-1.20.4': '87980703a468933052c25bf42d1a1f0e36b38ee2',
            '1.20.5-1.20.6': 'd6ed2f0969721ae1a9b62984ef8b6947794c0fed',
            '1.21-1.21.1': 'dee76436e4caeac20bdfe3c2cd1efce7a3b43ee0',
            '1.21.2-1.21.3': '059f0771ba0f4628785b679b153ad17e5b4233d8',
            '1.21.4-1.21.8': '8eee66c0676eb7e198aeb4f63d2170885c8d1f85',
            '1.21.9-1.21.10': '8982f58e99bf1f1d0645350434b7113ff9ca3370',
        }
        self.assertEqual(set(transition['groups']), set(expected))
        for group, sha in expected.items():
            with self.subTest(group=group):
                row = transition['groups'][group]
                self.assertEqual(row['class_owned_binding_previous_head'], sha)
                self.assertNotEqual(row['candidate_head'], sha)

    def test_retained_synthetic_dispatch_previous_monitoring_pins(self):
        # These are prior monitoring identities, not new build or audit evidence.
        transition = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())
        expected = {
            '1.14-1.14.4': '2163be1b71eb95121ed9900969dc0e8cce3cb4b8',
            '1.15-1.16.5': 'cad59b00cc95422061fd275c9a989f468243876c',
            '1.17-1.19.2': 'f4155c0d522f2b5e6dde01e19651bcea19fc9ebb',
            '1.19.3': '19f8160b9ee3f5eb300cd22cd1aa5618a2e913cf',
            '1.19.4-1.20.4': 'd3102f03b926d653a96f2b241ed38d5c8c0202ae',
            '1.20.5-1.20.6': 'afbbdb156d13a4211f35e27acd34e542af86236a',
            '1.21-1.21.1': '9d0ef02b3b3c777600a3b1cc33d2ce8deebb7033',
            '1.21.2-1.21.3': '7324822c72edd961102562756bcb2cae7898ae80',
            '1.21.4-1.21.8': '7c2f9ccc8c3c219389e3476aeac2515a3b574f13',
            '1.21.9-1.21.10': 'cc59ab98533b14faa9e228902b3acef8a950d853',
        }
        self.assertEqual(set(transition['groups']), set(expected))
        for group, sha in expected.items():
            with self.subTest(group=group):
                row = transition['groups'][group]
                self.assertEqual(row['synthetic_dispatch_previous_head'], sha)
                self.assertNotEqual(row['candidate_head'], sha)

    def test_adjacent_version_negative_controls_match_new_sources(self):
        directory = ROOT / 'docs/negative-verifier-followup-2026-11-13'
        refs = json.loads((ROOT / 'docs/source-head-transition-2026-11-13.json').read_text())['groups']
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        manifest = json.loads((ROOT / 'docs/legacy-dry-run-1.0.0/release-manifest.json').read_text())
        groups = {row['id']: row for row in manifest['groups']}
        evidence = json.loads((directory / 'index.json').read_text())
        self.assertEqual(len(evidence), 9)
        for key, row in evidence.items():
            with self.subTest(case=key):
                group = row['group']
                self.assertEqual(row['source_commit'], refs[group]['new_head'])
                self.assertEqual(row['artifact_sha256'], builds[group]['sha256'])
                self.assertNotIn(row['unsupported_version'], groups[group]['minecraft'])
                self.assertNotEqual(row['exit_code'], 0)
                self.assertTrue(row['discriminating_rejection'])
                raw = (directory / row['log']).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), row['log_sha256'])
                self.assertTrue(any(needle in raw for needle in (b'missing Mixin target', b'missing classes',
                                b'missing game members', b'missing game or descriptor classes')))

    def test_clean_build_records_match_advanced_source_heads(self):
        refs = json.loads((ROOT / 'docs/source-head-transition-2026-11-13.json').read_text())['groups']
        evidence = json.loads((BUILDS / 'index.json').read_text())
        self.assertEqual(set(evidence['groups']), set(refs))
        self.assertEqual(hashlib.sha256((BUILDS / 'run.py').read_bytes()).hexdigest(), evidence['runner_sha256'])
        for group, row in evidence['groups'].items():
            with self.subTest(group=group):
                self.assertEqual(row['source_commit'], refs[group]['new_head'])
                self.assertEqual(row['branch'], refs[group]['branch'])
                self.assertTrue(row['same_as_previous'])
                self.assertEqual(row['sha256'], refs[group]['artifact_sha256_before_rebuild'])
                self.assertIn(row['runner_variant'], {'initial runner, exact source not retained', 'retained resumed runner'})
                raw = (BUILDS / (group + '-build.log')).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), row['log_sha256'])
                self.assertIn(b'BUILD SUCCESSFUL', raw)

    def test_runtime_observations_match_new_heads_and_artifacts(self):
        refs = json.loads((ROOT / 'docs/source-head-transition-2026-11-13.json').read_text())['groups']
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        manifest = json.loads((ROOT / 'docs/historical-verifier-followup-2026-11-13/release-manifest.json').read_text())
        expected = {version: group['id'] for group in manifest['groups'] for version in group['minecraft']}
        index = json.loads((RUNTIME / 'index.json').read_text())
        self.assertEqual(len(expected), 48)
        self.assertEqual(set(index['expected_versions']), set(expected))
        self.assertTrue(index['versions'])
        self.assertEqual(set(index['pending_versions']), set(expected) - set(index['versions']))
        if not index['pending_versions']:
            self.assertTrue(index['status'].startswith('COMPLETE version coverage'))
        for name, digest in index['harness_sha256'].items():
            self.assertEqual(hashlib.sha256((RUNTIME / 'harness' / name).read_bytes()).hexdigest(), digest)
        for version, row in index['versions'].items():
            with self.subTest(version=version):
                group = expected[version]
                self.assertEqual(row['group'], group)
                self.assertEqual(row['source_commit'], refs[group]['new_head'])
                self.assertEqual(row['artifact_sha256'], builds[group]['sha256'])
                required = {'movement.json', 'ending-player.dat', 'walking-1.png', 'walking-2.png', 'client.log'}
                self.assertTrue(required <= set(row['files_sha256']))
                self.assertLessEqual(set(row['files_sha256']) - required,
                                     {'launcher-pins.json', 'operator-note.txt', 'world-upgrade-prompt.png',
                                      'world-upgrade-ocr.txt', 'world-upgrade-completed-prompt.png',
                                      'world-upgrade-completed-ocr.txt'})
                for name, digest in row['files_sha256'].items():
                    self.assertEqual(hashlib.sha256((RUNTIME / version / name).read_bytes()).hexdigest(), digest)
                if 'launcher-pins.json' in row['files_sha256']:
                    pins = json.loads((RUNTIME / version / 'launcher-pins.json').read_text())
                    self.assertTrue(pins['libraries'])
                    for library in pins['libraries']:
                        self.assertRegex(library['sha1'], r'^[0-9a-f]{40}$')
                        self.assertRegex(library['sha256'], r'^[0-9a-f]{64}$')
                movement = json.loads((RUNTIME / version / 'movement.json').read_text())
                self.assertEqual(movement['source_commit'], row['source_commit'])
                self.assertEqual(movement['candidate_sha256'], row['artifact_sha256'])
                self.assertGreater(movement['horizontal_distance'], 0.5)
                log = (RUNTIME / version / 'client.log').read_text(errors='replace')
                self.assertIn('MapSmokeTest joined the game', log)
                self.assertFalse(any(err in log for err in ('MixinApplyError', 'InvalidInjectionException', 'NoSuchMethodError', 'MixinTransformerError')))

    def test_failed_initialization_attempt_remains_separate(self):
        attempt = RUNTIME / '1.21.11-initialization-attempt'
        row = json.loads((attempt / 'index.json').read_text())
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        self.assertEqual(row['source_commit'], builds['1.21.11']['source_commit'])
        self.assertEqual(row['artifact_sha256'], builds['1.21.11']['sha256'])
        self.assertIn('FAILED', row['result'])
        for name, digest in row['files_sha256'].items():
            self.assertEqual(hashlib.sha256((attempt / name).read_bytes()).hexdigest(), digest)
        self.assertIn('No mixin global property service is available', (attempt / 'client.log').read_text())

    def test_world_upgrade_timeout_remains_separate(self):
        attempt = RUNTIME / '26.1-upgrade-timeout-attempt'
        row = json.loads((attempt / 'index.json').read_text())
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        self.assertEqual(row['source_commit'], builds['26.1-26.2']['source_commit'])
        self.assertEqual(row['artifact_sha256'], builds['26.1-26.2']['sha256'])
        self.assertIn('NOT COMPLETED', row['result'])
        for name, digest in row['files_sha256'].items():
            self.assertEqual(hashlib.sha256((attempt / name).read_bytes()).hexdigest(), digest)
        self.assertIn('timeouterror', (attempt / 'runner.log').read_text().lower())

    def test_inconclusive_item_loading_probe_is_preserved(self):
        directory = ROOT / 'docs/component-map-id-item-loading-2026-11-13/playerdata-only-attempt'
        index = json.loads((directory / 'index.json').read_text())
        self.assertTrue(index['status'].startswith('INCONCLUSIVE'))
        for name, digest in index['files_sha256'].items():
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), digest)
        self.assertIn('level.dat', index['explanation'])

    def test_corrected_item_loading_probe_is_source_bound(self):
        directory = ROOT / 'docs/component-map-id-item-loading-2026-11-13/host-inventory-attempt'
        index = json.loads((directory / 'index.json').read_text())
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        self.assertEqual(index['source_commit'], builds['1.21.11']['source_commit'])
        self.assertEqual(index['artifact_sha256'], builds['1.21.11']['sha256'])
        self.assertEqual(index['selected_slot'], 3)
        self.assertGreater(index['map_zero_nonblank_color_count'], 1000)
        for name, digest in index['files_sha256'].items():
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), digest)
        before, after = index['input_inventory'], index['saved_inventory']
        self.assertEqual((before['1']['value'], after['1']['value']), (0, 0))
        self.assertEqual((before['2']['value'], after['2']['value']), (7, 7))
        self.assertEqual((before['3']['tag'], before['3']['value']), ('Double', 0.5))
        self.assertEqual((before['4']['tag'], before['4']['value']), ('Long', 4294967296))
        self.assertEqual((after['3']['tag'], after['3']['value']), ('Int', 0))
        self.assertEqual((after['4']['tag'], after['4']['value']), ('Int', 0))
        self.assertIsNone(before['8']['value'])
        self.assertIsNone(after['8']['value'])

    def test_no_mod_item_loading_control_uses_the_same_inputs(self):
        root = ROOT / 'docs/component-map-id-item-loading-2026-11-13'
        candidate = json.loads((root / 'host-inventory-attempt/index.json').read_text())
        directory = root / 'no-mod-control'
        control = json.loads((directory / 'index.json').read_text())
        self.assertEqual(control['paired_candidate_source_commit'], candidate['source_commit'])
        self.assertEqual(control['paired_candidate_artifact_sha256'], candidate['artifact_sha256'])
        for name in ('level', 'player', 'map_zero'):
            self.assertEqual(control['input_' + name + '_sha256'],
                             candidate['files_sha256']['input-' + name.replace('_', '-') + '.dat'])
        self.assertEqual(control['saved_inventory'], candidate['saved_inventory'])
        for name, digest in control['files_sha256'].items():
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), digest)
        log = (directory / 'client.log').read_text(errors='replace')
        self.assertIn('Loading 4 mods:', log)
        self.assertNotIn('thirdpersonreadablemaps', log)

    def test_foreground_item_controls_retain_identity_and_failed_attempt(self):
        directory = ROOT / 'docs/foreground-item-entities-2026-11-13'
        index = json.loads((directory / 'index.json').read_text())
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        self.assertEqual(set(index['variants']), {'candidate', 'control'})
        for name in ('foreground-items-104.py', 'x11-foreground-items-104.py'):
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(),
                             index[name + '_sha256'])
        for variant, row in index['variants'].items():
            self.assertEqual(row['source_commit'], builds['1.21.11']['source_commit'])
            self.assertEqual(row['paired_candidate_sha256'], builds['1.21.11']['sha256'])
            self.assertEqual(row['mod_installed'], variant == 'candidate')
            self.assertEqual(row['nearest_item'], 'minecraft:wheat_seeds')
            self.assertEqual(row['item_entities_cleared'], 8)
            for name, digest in row['files_sha256'].items():
                self.assertEqual(hashlib.sha256((directory / variant / name).read_bytes()).hexdigest(), digest)
            log = (directory / variant / 'client.log').read_text(errors='replace')
            self.assertIn('Wheat Seeds has the following entity data', log)
            self.assertIn('Killed 8 entities', log)
            self.assertEqual('thirdpersonreadablemaps 1.0.0' in log, variant == 'candidate')
        failed = directory / 'invalid-selector-attempt'
        row = json.loads((failed / 'index.json').read_text())
        self.assertTrue(row['status'].startswith('INCONCLUSIVE'))
        for name, digest in row['files_sha256'].items():
            self.assertEqual(hashlib.sha256((failed / name).read_bytes()).hexdigest(), digest)

    def test_managed_submission_runs_do_not_imply_settings_access(self):
        path = ROOT / 'docs/dependency-evidence/automatic-submission-2026-11-13.json'
        index = json.loads(path.read_text())
        refs = json.loads((ROOT / 'docs/source-head-transition-2026-11-13.json').read_text())['groups']
        self.assertEqual(set(index['runs']), set(refs))
        self.assertIn('settings access remains unavailable', index['description'])
        for group, run in index['runs'].items():
            self.assertEqual(run['headSha'], refs[group]['new_head'])
            self.assertEqual(run['workflowName'], 'Automatic Dependency Submission')
            self.assertEqual((run['event'], run['status'], run['conclusion']), ('dynamic', 'completed', 'success'))
        steps = [step for job in index['example_job']['jobs'] for step in job['steps']]
        self.assertIn({'name': 'submit-dependency-snapshot', 'conclusion': 'success'}, steps)
        latest = json.loads((ROOT / 'docs/dependency-evidence/automatic-submission-state-2026-11-14.json').read_text())
        self.assertEqual(latest['workflow']['path'], 'dynamic/dependency-graph/auto-submission')
        self.assertEqual(latest['workflow']['state'], 'active')
        self.assertIn('does not expose', latest['limitation'])

    def test_pr_snapshot_identifies_products_and_separate_bot_updates(self):
        index = json.loads((ROOT / 'docs/pr-checks-2026-11-14.json').read_text())
        refs = json.loads((ROOT / 'docs/source-head-transition-2026-11-13.json').read_text())['groups']
        candidates = json.loads((ROOT / 'docs/legacy-candidate-evidence.json').read_text())['groups']
        mapping = {str(row['pull_request'].rstrip('/').split('/')[-1]): group for group, row in candidates.items()}
        mapping.update({'31': '1.21.11', '32': '26.1-26.2', '33': '26.3'})
        self.assertEqual(set(index['pull_requests']), {str(n) for n in range(13, 34)})
        for number, group in mapping.items():
            row = index['pull_requests'][number]
            self.assertEqual(row['headRefOid'], refs[group]['new_head'])
            self.assertEqual(row['state'], 'OPEN')
            self.assertTrue(row['isDraft'])
            self.assertIsNone(row['autoMergeRequest'])
            builds = {c['name']: c['conclusion'] for c in row['checks'] if c['name'].startswith('Build (')}
            self.assertEqual(builds, {'Build (ubuntu-latest)': 'SUCCESS', 'Build (windows-latest)': 'SUCCESS'})
        for number in range(24, 31):
            row = index['pull_requests'][str(number)]
            self.assertEqual(row['state'], 'OPEN')
            self.assertIsNone(row['autoMergeRequest'])
            self.assertNotIn('gradle.properties', {entry['filename'] for entry in row['changed_files']})
            self.assertTrue(row['checks'] and all(c['conclusion'] == 'SUCCESS' for c in row['checks']))
        self.assertEqual(index['upstream_recheck']['setup_java_v6.2.0_commit'],
                         '77dd5b2ce225ea11469928ac317850245a74ae78')
        self.assertFalse(index['upstream_recheck']['gradle_9.9.0']['prerelease'])

    def test_november_14_candidate_rehearsal_binds_sources_and_checksums(self):
        directory = ROOT / 'docs/legacy-dry-run-1.0.0-2026-11-14'
        manifest_raw = (directory / 'release-manifest.json').read_bytes()
        manifest = json.loads(manifest_raw)
        plan = json.loads((directory / 'candidate-plan.json').read_text())
        matrix = json.loads((directory / 'candidate-matrix.json').read_text())
        negatives = json.loads((directory / 'negative-controls.json').read_text())
        refs = json.loads((ROOT / 'docs/source-head-transition-2026-11-13.json').read_text())['groups']
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        self.assertTrue(manifest['candidate'])
        self.assertEqual(manifest['version'], '1.0.0')
        self.assertEqual(manifest['coordinator_sha'], 'a8f53c353204ff6120a5daf5c3f65f703f0fe0e6')
        self.assertEqual(len(manifest['groups']), 13)
        self.assertEqual(len(matrix), 13)
        versions = [v for group in manifest['groups'] for v in group['minecraft']]
        self.assertEqual(len(versions), 48)
        self.assertEqual(len(set(versions)), 48)
        checksums = dict(line.split('  ', 1)[::-1] for line in (directory / 'SHA256SUMS').read_text().splitlines())
        self.assertEqual(checksums['release-manifest.json'], hashlib.sha256(manifest_raw).hexdigest())
        self.assertEqual(len(checksums), 14)
        for group in manifest['groups']:
            name = group['id']
            self.assertEqual(group['source_commit'], refs[name]['new_head'])
            self.assertEqual(group['branch'], refs[name]['branch'])
            self.assertEqual(group['sha256'], builds[name]['sha256'])
            self.assertEqual(checksums[group['artifact']], group['sha256'])
            self.assertEqual(plan['groups'][name]['runtime_evidence'], {})
        self.assertEqual(len(negatives), 15)
        self.assertTrue({'missing-group', 'duplicate-artifact', 'wrong-mod-version',
                         'missing-strict-runtime-evidence', 'candidate-publication',
                         'changed-artifact-after-checksum', 'wrong-remote-source-commit'} <= set(negatives))
        self.assertIn('REHEARSAL COMPLETE 13 groups; 48 versions', (directory / 'rehearsal.log').read_text())

    def test_protected_access_trace_uses_all_archived_product_sources(self):
        directory = ROOT / 'docs/protected-access-trace-2026-11-14'
        index = json.loads((directory / 'index.json').read_text())
        manifest = json.loads((ROOT / 'docs/legacy-dry-run-1.0.0-2026-11-14/release-manifest.json').read_text())
        expected = {version: group['id'] for group in manifest['groups'] for version in group['minecraft']}
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        self.assertEqual(set(index['versions']), set(expected))
        for name in ('worker.py', 'run.py', 'run.log'):
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), index[name + '_sha256'])
        for version, row in index['versions'].items():
            group = expected[version]
            self.assertEqual(row['group'], group)
            self.assertEqual(row['source_commit'], builds[group]['source_commit'])
            self.assertEqual(row['artifact_sha256'], builds[group]['sha256'])
            self.assertGreater(row['validated_uses'], 0)
            self.assertEqual(row['protected_uses'], 0)
            for suffix, label in (('.json', 'result'), ('.log', 'log')):
                raw = (directory / (version + suffix)).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), row[label + '_sha256'])
                if label == 'result':
                    result = json.loads(raw)
            self.assertEqual(result['exit_code'], 0)
            self.assertEqual(result['source_commit'], row['source_commit'])
            self.assertEqual(result['protected_uses'], [])
            self.assertIn('jvm_linkage.py', result['archived_script_sha256'])

    def test_version_inventory_distinguishes_targets_from_proposals(self):
        index = json.loads((ROOT / 'docs/version-consistency-1.0.0/index.json').read_text())
        refs = json.loads((ROOT / 'docs/source-head-transition-2026-11-13.json').read_text())['groups']
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        candidates = json.loads((ROOT / 'docs/legacy-candidate-evidence.json').read_text())['groups']
        runtime = json.loads((RUNTIME / 'index.json').read_text())['versions']
        self.assertEqual(set(index['groups']), set(refs))
        for group, row in index['groups'].items():
            self.assertEqual(row['target_mod_version'], '0.0.2')
            self.assertEqual(row['proposed_mod_version'], '1.0.0')
            self.assertEqual(row['proposed_head'], refs[group]['new_head'])
            self.assertEqual(row['sha256'], builds[group]['sha256'])
            self.assertEqual(row['local_world_observations'], len(row['advertised_versions']))
            self.assertTrue(all(runtime[v]['source_commit'] == row['proposed_head'] for v in row['advertised_versions']))
            if group in candidates:
                self.assertEqual(row['target_minecraft_version'], '1.21.11')
                self.assertIn('placeholder', row['target_status'])
            else:
                self.assertIn('integrated maintenance', row['target_status'])

    def test_artifact_operation_inventory_matches_proposed_sources(self):
        path = ROOT / 'docs/artifact-linkage-inventory-2026-11-13/index.json'
        index = json.loads(path.read_text())
        builds = json.loads((BUILDS / 'index.json').read_text())['groups']
        self.assertEqual(set(index['groups']), set(builds))
        self.assertRegex(index['parser_sha256'], r'^[0-9a-f]{64}$')
        for group, row in index['groups'].items():
            with self.subTest(group=group):
                self.assertEqual(row['source_commit'], builds[group]['source_commit'])
                self.assertEqual(row['artifact'], builds[group]['artifact'])
                self.assertEqual(row['artifact_sha256'], builds[group]['sha256'])
                self.assertGreater(row['class_count'], 0)
                self.assertEqual(row['external_or_inherited_field_writes'], [])
                self.assertEqual(row['external_or_inherited_nonconstructor_invokespecial'], [])

    def test_tracked_tree_inventory_is_bound_to_all_product_heads(self):
        path = ROOT / 'docs/repository-file-inventory-2026-11-13/index.json'
        index = json.loads(path.read_text())
        refs = json.loads((ROOT / 'docs/source-head-transition-2026-11-13.json').read_text())['groups']
        products = {group: row for group, row in index['sources'].items()
                    if row['kind'] == 'proposed-product-head'}
        self.assertEqual(set(products), set(refs))
        for group, source in products.items():
            self.assertEqual(source['commit'], refs[group]['new_head'])
            self.assertEqual(source['mod_version'], '1.0.0')
            self.assertTrue(source['readme_title_and_introduction_match'])
            self.assertTrue(source['readme_branch_badge_matches'])
            self.assertEqual(source['tracked_files'], sum(group in row['product_objects']
                                                           for row in index['paths'].values()))
        common = [row for row in index['paths'].values() if len(row['product_objects']) == len(products)]
        self.assertEqual(index['product_common_paths'], len(common))
        identical = [row for row in common
                     if len({(v['mode'], v['type'], v['object']) for v in row['product_objects'].values()}) == 1]
        self.assertEqual(index['product_common_identical_paths'], len(identical))
        self.assertEqual(index['sources']['coordination-snapshot']['commit'],
                         '28a707a1adab682cfd3984ca7b69ca80f6c00552')


if __name__ == '__main__':
    unittest.main()
