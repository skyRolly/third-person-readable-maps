"""Bind successor proposals without reassigning historical acceptance evidence."""
import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_monitoring_ancestry as ancestry
import check_candidate_shared_sync as sync
import release
import submit_dependency_snapshot as submission
import validate_maintenance_targets as maintenance


HISTORICAL_SHA256 = {
    "tests/fixtures/dependabot-round8.yml": "12c024676c1ded5c0d1a9f6562dc76db7db3fcc0afde3d52d3e4a6cec0fc40f6",
    "docs/candidate-ancestry-proofs/round8-1.14-1.14.4.json": "eb17bccd8439e120bd2c82d4d451bcd4d220981a2a7f2674071256d1f2fdc11b",
    "docs/candidate-ancestry-proofs/round8-1.15-1.16.5.json": "54b138b746fda9b07b0f76c28207877284d1e7ed3dd412c64e07f9d0124bcfdb",
    "docs/candidate-ancestry-proofs/round8-1.17-1.19.2.json": "c2a0fd5a3f12eb09ac8c278f4a7f7351f2685f14c81e61179490588af9d09678",
    "docs/candidate-ancestry-proofs/round8-1.19.3.json": "90d07998042bf88adf57b71957054862a827f43dcb580a28f353b41b2413f8fa",
    "docs/candidate-ancestry-proofs/round8-1.19.4-1.20.4.json": "1d372bfa782e323f9814db5ac18b94e2ee39c9314b29cb98b066a744e9a2775d",
    "docs/candidate-ancestry-proofs/round8-1.20.5-1.20.6.json": "bf3d999d5e9532bbe739c1f7efd6c1b10dcc31847f497aca1430b9c287145c5f",
    "docs/candidate-ancestry-proofs/round8-1.21-1.21.1.json": "a7ff16006cd2b88322742d296c30137fee923bd115a8ba077644cb01e28ff162",
    "docs/candidate-ancestry-proofs/round8-1.21.2-1.21.3.json": "9f5d4642f746dbfcfeef5b89cff81668e050c277f14f593b3eb5c97dc1d7e9a6",
    "docs/candidate-ancestry-proofs/round8-1.21.4-1.21.8.json": "0ae4061cd662be6af858c2743fc435e5433f33561a7bcbc0b026fc72ec010738",
    "docs/candidate-ancestry-proofs/round8-1.21.9-1.21.10.json": "f9ba294ae037b377bc72768a873895be584f92b34a82d0f94f5efe9fa95c6d93",
    "docs/candidate-ancestry-proofs/round8-maintenance-followup-commits.json": "4c3eae0ad78dab79bd2d698e35c9ec87cf2c52663b8e030438ac186717f7b477",
    "docs/dependency-evidence/review-followup-round8-source-and-inventory.json": "772b758dd16dcab63c01bd73a127d4328d5f8f8f066228c0135ed216bc3a0da8",
    "docs/dependency-evidence/round8-retained-graph-observations.json": "329a27cc8495048496c9767a54921e60a9d1e070debe3e69dcfe573a1f929e95",
    "docs/dependency-evidence/round8-retained-graph-observations.zip": "de2f5a76b56e3ae5f0aa15fa009340cbd4291cd96702b65535f1bb2e9d015314",
    "docs/dependency-evidence/round8-retained-platform-observations.json": "148ce13a7e4e8fcbcde8517dbca8cd995c2723518bf0aaba5c010f7143d0efaf",
    "docs/dependency-evidence/round8-retained-platform-observations.zip": "2ecff404661fed0ff1a7c39d184b2485695a355a2a649b5a88dc7c280285c622",
    "docs/review-followup-round8-utc.json": "0547940ed273e2d8704000bae967bb72a46e56ff5106a6a4e760e0ae6c1c4274",
    "docs/review-followup-round8-validation.json": "bae2de12ebd7221974579dfd22ea34d9b12e5687a970103c13c0e698a2bcd366",
    "docs/review-followup-round8.md": "f628ca3f3ffaf9411e63a9ea0e0ae48dd1f761106695ed223936e044dd45732e",
    "tests/fixtures/compatibility-round8.json": "e76f2f2cb6d1998001bfe4d24512a867e4b743da573de0729b8478af8ef5907f",
    "release/verifier-contracts/legacy-r8.json": "3ac1ac750ff1d569664d364cb1fb114c6f409438e55e7bfa70a93eb56f6b5041",
    "tests/fixtures/candidate-credential-isolation-transition-round8.json": "0ed00f89e1fb6467fb048751eca1cda28c22f1e8037074688149f4f689aea5de",
    "tests/fixtures/dependency-submission-policy-round8.json": "8f14b042cd5fce66d23d64cadd6cdb03b9b71f5e4b6cbe5b43f7479d318b907d",
    "tests/fixtures/legacy-candidate-evidence-round8.json": "05a58bf26a168de30163471eba9f36a2400e1cbba41a0414d120c66c22109621",
    "tests/fixtures/legacy-verifier-contract-round8.json": "c7a6f2ae932f9495422d80177781cddee7eee7b7cdb66e1fa8ba380adb88e9ba",
    "tests/fixtures/maintenance-targets-round8.json": "2bba71d00ec0d69f3818b4a043d58767aebac85a10d7b3c608f71b4276c35068"
}

ROUND_NINE_FIXTURE_SHA256 = {
    'candidate-credential-isolation-transition-round9.json':
        '8150477debbe734756859d9b5351f361bcdccfaf833b0d2e2a3c1e423d85e6d7',
    'legacy-candidate-evidence-round9.json':
        '4c6d4354049b235b85a1caf4587093d9cb2d8ca3830815ffcd210c59543e6b80',
    'maintenance-targets-round9.json':
        '2bba71d00ec0d69f3818b4a043d58767aebac85a10d7b3c608f71b4276c35068',
    'dependency-submission-policy-round9.json':
        '388ee79460a68c00eba7e33c18b2eb86889842289b4112d96e7e07c078c58ad7',
    'legacy-verifier-contract-round9.json':
        '0ef53758f4f5893b200f4dcddd3b37479a71529b6989d3a91f413ad74996eb72',
    'dependency-submission-isolated-round9.yml':
        '1f1ce81a5994f09a75bf6920469665b31743938a4cdefd0c2d7eaaae3dc30fd8',
}


def read(name):
    return json.loads((ROOT / name).read_text(encoding='ascii'))


def sha(name):
    return hashlib.sha256((ROOT / name).read_bytes()).hexdigest()


class ReviewFollowupRoundNine(unittest.TestCase):
    def setUp(self):
        self.index = read('docs/review-followup-round9-utc.json')
        self.previous = read('docs/review-followup-round8-utc.json')
        self.transition = read('tests/fixtures/candidate-credential-isolation-transition-round9.json')['groups']
        self.candidates = read('tests/fixtures/legacy-candidate-evidence-round9.json')['groups']
        self.old_transition = read('tests/fixtures/candidate-credential-isolation-transition-round8.json')['groups']
        self.policy = read('tests/fixtures/dependency-submission-policy-round9.json')

    def historical_lifecycle_root(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        files = {
            'docs/candidate-credential-isolation-transition.json':
                'tests/fixtures/candidate-credential-isolation-transition-round9.json',
            'docs/legacy-candidate-evidence.json': 'tests/fixtures/legacy-candidate-evidence-round9.json',
            'release/maintenance-targets.json': 'tests/fixtures/maintenance-targets-round9.json',
            ancestry.HISTORY_PATH: ancestry.HISTORY_PATH,
        }
        for row in self.transition.values():
            name = row['prepared_ancestry_proof']['path']
            files[name] = name
        for name, source in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / source).read_bytes())
        return root

    def bound(self, reference):
        self.assertEqual(set(reference), {'path', 'sha256'})
        self.assertEqual(sha(reference['path']), reference['sha256'])
        return read(reference['path'])

    def assert_publication(self, index, publication):
        rows = {row['pr']: row for row in publication['products']}
        self.assertEqual(len(rows), len(publication['products']))
        self.assertEqual(len(rows), 13)
        previous = None
        if 'previous_publication' in publication:
            retained = self.bound(publication['previous_publication'])
            self.assertNotIn('previous_publication', retained)
            self.assertEqual(retained['input_manifest_sha256'],
                             publication['previous_publication_input_manifest_sha256'])
            previous = {item['pr']: item for item in retained['products']}
            self.assertEqual(len(retained['products']), 13)
            self.assertEqual(set(previous), set(rows))
        for group, row in index['groups'].items():
            number = int(row['pull_request'].rsplit('/', 1)[1])
            observed = rows[number]
            for field in ('source_commit', 'source_tree', 'branch'):
                self.assertEqual(observed[field], row[field])
            self.assertEqual(observed['source_parent'], row['immediate_parent'])
            raw = base64.b64decode(observed['raw_commit_base64'], validate=True)
            self.assertEqual(base64.b64encode(raw).decode('ascii'), observed['raw_commit_base64'])
            self.assertEqual(len(raw), observed['raw_commit_bytes'])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), observed['raw_commit_sha256'])
            self.assertEqual(ancestry.commit_parents(row['source_commit'], raw), [row['immediate_parent']])
            self.assertEqual(raw.split(b'\n', 1)[0], ('tree ' + row['source_tree']).encode('ascii'))
            branch = observed['branch_ref_observation']
            self.assertEqual(branch['ref'], 'refs/heads/' + row['branch'])
            self.assertEqual(branch['object']['sha'], row['source_commit'])
            self.assertEqual(branch['object']['type'], 'commit')
            pull = observed['pull_request_observation']
            self.assertEqual(pull['head_sha'], row['source_commit'])
            self.assertEqual(pull['head'], row['branch'])
            self.assertEqual(pull['base'], observed['base_branch'])
            self.assertEqual(pull['base_sha'], observed['base_sha'])
            self.assertEqual(pull['head_repo_id'], 1444647729)
            self.assertEqual(pull['head_repo_full_name'], 'skyRolly/third-person-readable-maps')
            self.assertEqual(pull['state'], 'open')
            self.assertIs(pull['merged'], False)
            for field in ('independent_git_authentication',
                          'all_changed_blob_bytes_match_prepared_source', 'ref_updated'):
                self.assertIs(observed[field], True)
            if previous is None:
                self.assertIs(observed['direct_parent_is_original_head'], True)
                self.assertNotIn('direct_parent_is_prepublication_head', observed)
                self.assertNotIn('previous_round9_source_commit', observed)
            else:
                preceding = previous[number]
                self.assertNotIn('direct_parent_is_original_head', observed)
                self.assertIs(observed['direct_parent_is_prepublication_head'], True)
                self.assertEqual(observed['previous_round9_source_commit'], preceding['source_commit'])
                self.assertEqual(observed['source_parent'], preceding['source_commit'])
                for field in ('branch', 'base_branch', 'base_sha'):
                    self.assertEqual(observed[field], preceding[field])
                old_raw = base64.b64decode(preceding['raw_commit_base64'], validate=True)
                self.assertEqual(ancestry.commit_parents(preceding['source_commit'], old_raw),
                                 [preceding['source_parent']])
                self.assertEqual(hashlib.sha256(old_raw).hexdigest(), preceding['raw_commit_sha256'])
                self.assertEqual(old_raw.split(b'\n', 1)[0], ('tree ' + preceding['source_tree']).encode('ascii'))

    def test_current_consumers_select_only_the_successor_registry(self):
        self.assertEqual(release.CANDIDATE_SOURCES, ROOT / submission.REGISTRY_PATH)
        workflow = (ROOT / '.github/workflows/dependency-submission-isolated.yml').read_text(encoding='ascii')
        self.assertEqual(workflow.count('            ' + submission.REGISTRY_PATH), 3)
        selected = read(submission.REGISTRY_PATH)
        self.assertNotIn(selected['historical_followup_index']['path'], workflow)
        self.assertIn('    if: ${{ false }}', workflow)
        self.assertEqual(selected['scope'], 'unmerged-review-followup-proposals')
        for field in ('authorizes_merge', 'authorizes_release', 'risk_accepted'):
            self.assertIs(selected[field], False)

    def test_historical_round_nine_registry_retains_its_identity_and_publication(self):
        workflow = (ROOT / 'tests/fixtures/dependency-submission-isolated-round9.yml').read_text(encoding='ascii')
        self.assertEqual(workflow.count('            docs/review-followup-round9-utc.json'), 3)
        self.assertNotIn('docs/review-followup-round8-utc.json', workflow)
        self.assertIn('    if: ${{ false }}', workflow)
        self.assertEqual((self.index['schema'], self.index['round']), (1, 9))
        self.assertEqual(self.index['coordinator_source_commit'], 'f89be4d61165a7400b15ea04594aca4ef5241cec')
        self.assertEqual(self.index['scope'], 'unmerged-review-followup-proposals')
        self.assertEqual(len(self.index['groups']), 13)
        self.assertEqual(set(self.index['groups']), set(self.previous['groups']))
        self.assertEqual(sum(len(row['versions']) for row in self.index['groups'].values()), 48)
        self.assertTrue(self.index['observed_at_utc'].endswith('Z'))
        for field in ('authorizes_merge', 'authorizes_release', 'risk_accepted'):
            self.assertIs(self.index[field], False)
        publication = self.bound(self.index['source_publication'])
        self.assert_publication(self.index, publication)
        for field in ('merged', 'auto_merge_enabled', 'force_push', 'base_refs_changed',
                      'comments_posted', 'security_clearance'):
            self.assertIs(publication[field], False)

    def test_current_source_metadata_cannot_relabel_a_tree_parent_or_old_head(self):
        publication = self.bound(self.index['source_publication'])
        group = '1.21.9-1.21.10'
        for field, value in (('source_tree', 'f' * 40), ('immediate_parent', 'f' * 40),
                             ('source_commit', self.previous['groups'][group]['source_commit'])):
            changed = deepcopy(self.index)
            changed['groups'][group][field] = value
            with self.subTest(field=field), self.assertRaises((AssertionError, ValueError)):
                self.assert_publication(changed, publication)

    def test_second_publication_cannot_skip_or_relabel_its_first_published_parent(self):
        publication = self.bound(self.index['source_publication'])
        if 'previous_publication' not in publication:
            self.skipTest('A second product publication has not been registered yet')
        for field, value in (('previous_round9_source_commit', 'f' * 40),
                             ('direct_parent_is_prepublication_head', False),
                             ('direct_parent_is_original_head', True)):
            changed = deepcopy(publication)
            changed['products'][0][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                self.assert_publication(self.index, changed)

    def assert_chain(self, row, previous, commits):
        parent = previous['source_commit']
        self.assertEqual(row['starting_baseline_head'], parent)
        self.assertEqual(row['starting_baseline_tree'], previous['source_tree'])
        generations = row['followup_generations']
        self.assertTrue(generations)
        self.assertEqual([item['generation'] for item in generations], list(range(1, len(generations) + 1)))
        for item in generations:
            raw = base64.b64decode(commits[item['source_commit']], validate=True)
            self.assertEqual(ancestry.commit_parents(item['source_commit'], raw), [parent])
            self.assertEqual(item['immediate_parent'], parent)
            self.assertEqual(raw.split(b'\n', 1)[0], ('tree ' + item['source_tree']).encode('ascii'))
            self.assertTrue(item['committed_at_utc'].endswith('Z'))
            parent = item['source_commit']
        self.assertEqual(row['first_followup_commit'], generations[0]['source_commit'])
        self.assertEqual(row['first_followup_tree'], generations[0]['source_tree'])
        for field in ('source_commit', 'source_tree', 'immediate_parent', 'source_commit_url'):
            self.assertEqual(row[field], generations[-1][field])

    def assert_successor_ancestry(self, root):
        active, retained, registered = ancestry.lifecycle_groups(self.transition, root)
        witnesses = self.bound(self.index['maintenance_commit_witnesses'])
        self.assertEqual((witnesses['schema'], witnesses['round']), (1, 9))
        self.assertEqual(set(witnesses['groups']), set(self.index['groups']) - set(self.transition))
        for group, row in self.index['groups'].items():
            previous = self.previous['groups'][group]
            for field in ('branch', 'pull_request', 'versions'):
                self.assertEqual(row[field], previous[field])
            if group in self.transition:
                current = self.transition[group]
                self.assertEqual(current['candidate_head'], row['source_commit'])
                self.assertEqual(self.candidates[group]['candidate_head'], row['source_commit'])
                ancestry.verify_historical_pins(group, current, root)
                if group in active:
                    reference = current['prepared_ancestry_proof']
                    self.assertEqual(reference['candidate_head'], row['source_commit'])
                else:
                    self.assertIn(group, retained)
                    ancestry.verify_retained(group, current, registered, root)
                    reference = current['ancestry_proof']
                self.assertEqual(reference['path'], 'docs/candidate-ancestry-proofs/round9-' + group + '.json')
                raw = ancestry.read_proof(group, reference, root)
                ancestry.validate_proof(raw, group, current)
                proof = json.loads(raw)
                old = read(self.old_transition[group]['prepared_ancestry_proof']['path'])
                for identity, encoded in old['commits'].items():
                    self.assertEqual(proof['commits'][identity], encoded)
            else:
                proof = witnesses['groups'][group]
                self.assertEqual(proof['source_commit'], row['source_commit'])
                self.assertEqual(proof['source_tree'], row['source_tree'])
                with patch.object(release, 'CANDIDATE_SOURCES', ROOT / 'docs/review-followup-round9-utc.json'):
                    self.assertTrue(release.registered_maintenance_candidate(group, row['branch'], row['source_commit']))
                    with self.assertRaises(release.Invalid):
                        release.registered_maintenance_candidate(group, row['branch'], previous['source_commit'])
            self.assert_chain(row, previous, proof['commits'])

    def test_successor_ancestry_keeps_all_retained_commits_and_actual_parent_edges(self):
        self.assert_successor_ancestry(self.historical_lifecycle_root())

    def test_round_nine_selection_fixtures_retain_exact_published_bytes(self):
        for name, expected in ROUND_NINE_FIXTURE_SHA256.items():
            with self.subTest(path=name):
                self.assertEqual(sha('tests/fixtures/' + name), expected)

    def test_skipped_current_parent_or_tampered_raw_witness_fails(self):
        group = '1.21.9-1.21.10'
        # This mutation targets the historical chain, independent of a later
        # live lifecycle transition or preparation-pointer replacement.
        proof = read('docs/candidate-ancestry-proofs/round9-' + group + '.json')
        row, previous = self.index['groups'][group], self.previous['groups'][group]
        changed = deepcopy(row)
        self.assertGreater(len(changed['followup_generations']), 1)
        changed['followup_generations'].pop(0)
        changed['followup_generations'][0]['immediate_parent'] = previous['source_commit']
        for number, item in enumerate(changed['followup_generations'], 1):
            item['generation'] = number
        changed['first_followup_commit'] = changed['followup_generations'][0]['source_commit']
        changed['first_followup_tree'] = changed['followup_generations'][0]['source_tree']
        with self.assertRaises(AssertionError):
            self.assert_chain(changed, previous, proof['commits'])
        corrupted = deepcopy(proof['commits'])
        identity = row['source_commit']
        raw = base64.b64decode(corrupted[identity], validate=True)
        corrupted[identity] = base64.b64encode(raw + b'changed').decode('ascii')
        with self.assertRaisesRegex(ValueError, 'retained Git commit hash mismatch'):
            self.assert_chain(row, previous, corrupted)

    def test_all_retained_round_eight_records_remain_unchanged(self):
        self.assertGreater(len(HISTORICAL_SHA256), 20)
        for name, expected in HISTORICAL_SHA256.items():
            with self.subTest(path=name):
                self.assertEqual(sha(name), expected)
        self.assertEqual(self.index['historical_followup_index'],
                         {'path': 'docs/review-followup-round8-utc.json',
                          'sha256': HISTORICAL_SHA256['docs/review-followup-round8-utc.json']})

    def test_live_monitoring_uses_current_lifecycle_authority(self):
        import test_review_followup_round8 as historical
        case = historical.ReviewFollowupRoundEight()
        case.setUp()
        case.assert_live_monitoring_states(ROOT)
        maintenance.validate_configuration(read('release/maintenance-targets.json'),
                                           (ROOT / '.github/dependabot.yml').read_text(encoding='ascii'))

    def test_live_monitoring_cannot_fall_back_to_the_historical_source_registry(self):
        import test_review_followup_round8 as historical
        case = historical.ReviewFollowupRoundEight()
        case.setUp()
        case.assert_live_monitoring_states(ROOT)
        old_read = ancestry.read_json
        transition_path = ROOT / 'docs/candidate-credential-isolation-transition.json'
        candidates_path = ROOT / 'docs/legacy-candidate-evidence.json'
        maintenance_path = ROOT / 'release/maintenance-targets.json'
        paths = (transition_path, candidates_path, maintenance_path)
        live = {path: old_read(path) for path in paths}
        live_active, _, _ = ancestry.lifecycle_groups(live[transition_path]['groups'], ROOT)
        # The frozen evidence keeps this active-registry control meaningful
        # even after the live repository has handed off every candidate.
        frozen = {path: read('tests/fixtures/' + path.stem + '-round9.json') for path in paths}
        cases = [('frozen active sources', frozen, self.index)]
        if live_active:
            cases.append(('live active sources', live, None))
        for label, values, registry in cases:
            def recorded(path):
                return values[path] if path in values else old_read(path)
            with self.subTest(lifecycle=label), patch.object(ancestry, 'read_json', side_effect=recorded):
                case.assert_live_monitoring_states(ROOT, source_registry=registry)
                active, _, _ = ancestry.lifecycle_groups(values[transition_path]['groups'], ROOT)
                group = min(active)
                stale_head = self.previous['groups'][group]['source_commit']
                self.assertNotEqual(active[group]['candidate_head'], stale_head)
                active[group]['candidate_head'] = stale_head
                values[candidates_path]['groups'][group]['candidate_head'] = stale_head
                # A prepared proof is optional for active candidates. Validate
                # the stale source against its registry before considering it.
                active[group].pop('prepared_ancestry_proof', None)
                with self.assertRaisesRegex(AssertionError, stale_head):
                    case.assert_live_monitoring_states(ROOT, source_registry=registry)

    def test_live_monitoring_rejects_broken_publication_chain(self):
        import test_review_followup_round8 as historical
        case = historical.ReviewFollowupRoundEight()
        case.setUp()
        publication = read('docs/candidate-monitoring-publication-2026-12-14.json')['groups']
        followup = read('docs/candidate-monitoring-timeout-followup-2026-12-14.json')['groups']
        groups = read('docs/candidate-credential-isolation-transition.json')['groups']
        registry = read(submission.REGISTRY_PATH)
        group = min(groups)
        case.assert_current_publication(group, groups[group], registry, publication, followup)
        for phase, field in (('publication', 'previous_head'), ('publication', 'candidate_head'),
                             ('followup', 'previous_head'), ('followup', 'candidate_head')):
            published, latest = deepcopy(publication), deepcopy(followup)
            changed = published if phase == 'publication' else latest
            changed[group][field] = '0' * 40
            with self.subTest(phase=phase, field=field), self.assertRaises(AssertionError):
                case.assert_current_publication(group, groups[group], registry, published, latest)

    def test_new_contract_retains_seventy_historical_paths_and_adds_five_explicit_controls(self):
        contract = sync.validate_contract_record(read('release/verifier-contracts/legacy-r9.json'))
        self.assertEqual(contract['revision'], 9)
        self.assertEqual(len(contract['files_sha256']), 75)
        historical = read('release/verifier-contracts/legacy-r8.json')
        self.assertEqual(set(contract['files_sha256']), set(historical['files_sha256']) |
                         set(sync.ROUND_NINE_CONTRACT_PATHS))
        reference = self.index['verifier_contract']
        selection = read('tests/fixtures/legacy-verifier-contract-round9.json')
        self.assertEqual(reference['sha256'], selection['sha256'])
        self.assertEqual(sha(reference['record']), reference['sha256'])
        self.assertEqual(reference['required_paths'], 75)
        self.assertEqual(reference['source_commit'], contract['source_commit'])
        self.assertEqual(contract['source_commit'], self.index['groups']['1.21.9-1.21.10']['source_commit'])
        for revision in range(1, 9):
            record = sync.validate_contract_record(read('release/verifier-contracts/legacy-r' + str(revision) + '.json'))
            self.assertEqual(set(record['files_sha256']), set(sync.contract_paths(revision)))

    def test_all_thirteen_source_inventories_keep_exact_shared_files_and_version_adapters(self):
        inventory = self.bound(self.index['shared_verifier_inventory'])
        self.assertEqual(inventory['canonical_path_count'], 58)
        self.assertEqual(len(inventory['canonical_sha256']), 58)
        self.assertEqual(set(inventory['groups']), set(self.index['groups']))
        contract = sync.validate_contract_record(read('release/verifier-contracts/legacy-r9.json'))
        self.assertEqual(inventory['registry_file_sha256'], contract['files_sha256']['tests/test_shared_verifier_sync.py'])
        variants, first = set(), None
        for group, row in inventory['groups'].items():
            source = self.index['groups'][group]
            for field in ('source_commit', 'source_tree'):
                self.assertEqual(row[field], source[field])
            self.assertEqual(set(row['files']), set(inventory['canonical_sha256']))
            for name, details in row['files'].items():
                self.assertEqual(details['canonical_sha256'], inventory['canonical_sha256'][name])
                self.assertRegex(details['sha256'], r'^[0-9a-f]{64}$')
                self.assertRegex(details['git_blob'], r'^[0-9a-f]{40}$')
                self.assertIn(details['mode'], ('100644', '100755'))
                self.assertEqual(details['type'], 'blob')
                self.assertIs(type(details['bytes']), int)
                self.assertGreaterEqual(details['bytes'], 0)
            if first is None:
                first = row['files']
            else:
                self.assertEqual(row['files'], first)
            adapter = row['namespace_adapter']
            variants.add(adapter['key'])
            self.assertEqual(adapter['sha256'], inventory['adapters_sha256'][adapter['key']])
            self.assertIs(type(adapter['bytes']), int)
            self.assertGreater(adapter['bytes'], 0)
            self.assertIn(row['compilation_target'], source['versions'])
            if row['declared_version_group'] is not None:
                self.assertEqual(row['declared_version_group'], group)
        self.assertEqual(variants, {'intermediary', 'official:26.1', 'official:26.3'})

    def test_technical_observations_do_not_fill_independent_acceptance(self):
        validation = self.bound(self.index['validation_evidence']) if 'validation_evidence' in self.index else None
        for group, row in self.index['groups'].items():
            for field in ('security', 'rehearsal', 'runtime_acceptance', 'independent_review'):
                self.assertEqual(row[field]['state'], 'pending')
            self.assertIs(row['security']['risk_accepted'], False)
            for field in ('ci', 'build', 'static', 'mixin_runtime_matrix', 'merge_integration'):
                if validation is None:
                    self.assertEqual(row[field], {'state': 'pending'})
                elif row[field]['state'] == 'observed':
                    observed = validation['groups'][group]
                    for identity in ('source_commit', 'source_tree'):
                        self.assertEqual(row[field][identity], row[identity])
                        self.assertEqual(observed[identity], row[identity])
                    self.assertEqual(row[field]['result'], observed[field]['result'])
                    self.assertEqual(row[field]['evidence'],
                                     dict(self.index['validation_evidence'], group=group, section=field))
                else:
                    self.assertEqual(row[field], {'state': 'pending'})
        self.assertIs(self.policy['enabled'], False)
        self.assertIs(self.policy['monitoring_coverage_approved'], False)
        self.assertEqual(self.policy['push_inventory_pins'], {})


if __name__ == '__main__':
    unittest.main()
