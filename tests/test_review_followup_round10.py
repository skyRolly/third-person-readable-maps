"""Bind Round10 successors while preserving every retained Round9 identity."""
import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_monitoring_ancestry as ancestry
import check_candidate_shared_sync as shared
import release
import submit_dependency_snapshot as consumer


HISTORICAL_SHA256 = {
    "docs/candidate-ancestry-proofs/round9-1.14-1.14.4.json": "128c526a2a3ca8ad7b8cfff88d1f5e19223ee2f9fd51e64b7ef64ebb0019f24e",
    "docs/candidate-ancestry-proofs/round9-1.15-1.16.5.json": "7deb85f670f9d8d09195272d4fc311a7b5320ca1c3fd0294597583fd98e48390",
    "docs/candidate-ancestry-proofs/round9-1.17-1.19.2.json": "5e0693ef5d34fb3d72de464e85cae52a48aefa891624117958e3bd90c7ec6fea",
    "docs/candidate-ancestry-proofs/round9-1.19.3.json": "2b445b5d2b4afe9a7c2f4461cc37641eccf8cb586e4ee7258c953aa4ea4e1e93",
    "docs/candidate-ancestry-proofs/round9-1.19.4-1.20.4.json": "27252315de43d9bfa29812205f373bd53c06fd5de3ef37cf244967f081490e58",
    "docs/candidate-ancestry-proofs/round9-1.20.5-1.20.6.json": "83b0488397246177d52bb105883bdaf3d3b5e4f71385a4be748b44ea973c30cc",
    "docs/candidate-ancestry-proofs/round9-1.21-1.21.1.json": "ce182f38a1414416efdf0043253e082f6ce47d23221e0901761572702b0a16ca",
    "docs/candidate-ancestry-proofs/round9-1.21.2-1.21.3.json": "c631ed79af27592683cbdbbdfd371d357d006a60333385db9b4622492601184f",
    "docs/candidate-ancestry-proofs/round9-1.21.4-1.21.8.json": "01c6512c4ca091d7486e7ae1f6d1f70e3acfd45e742cb467906040e7b1783221",
    "docs/candidate-ancestry-proofs/round9-1.21.9-1.21.10.json": "75de857b83ade38b39a3ac0a4fbccc91678ad81972d6126a2592a186af720340",
    "docs/candidate-ancestry-proofs/round9-maintenance-followup-commits.json": "ec28295c2a8e1fe1ab7f0e0b60e952b462a2478cca39a71be25a91b50e57c8fa",
    "docs/dependency-evidence/review-followup-round9-source-and-inventory.json": "f1be745749a5e3334d5027a53253a6d42463c1d4e17cc2e19e43205881dc57d8",
    "docs/dependency-evidence/round9-retained-graph-observations.json": "401ac1928216c25e85e0fa023c2a10af26d5bfff09ce43a0c4eb9cd4c7c4373c",
    "docs/dependency-evidence/round9-retained-graph-observations.zip": "0fc26c93bb2ab8231f8b1baf8cf87bb2a6d3c78a5abdc3eefda0d3c33c0c97bc",
    "docs/dependency-evidence/round9-retained-platform-observations.json": "7de1af1f6e28e6822ec05fbce3d225514e7d883b73e16ea6465c85d416ca16e6",
    "docs/dependency-evidence/round9-retained-platform-observations.zip": "87c99a1cc0f469ce5f516703cebe548e8a220e417e57fe616feb28e84d41db9a",
    "docs/review-followup-round9-initial-publication.json": "6618bc968aecb03b1c9e57f35049eda21410bdf0e7e3de9de2f32613bd560e23",
    "docs/review-followup-round9-publication.json": "baf9bbf75d6793268a45a1fd43432d4352774f00cfe56bd34c4c838c84578133",
    "docs/review-followup-round9-shared-verifier.json": "fb6e6f53c08cf083de58404912c2fe72dc682604687b86298432bb4da17b4ee2",
    "docs/review-followup-round9-utc.json": "ad48fc4a962aa7f967936ce78a706b5d70a6a7b8dd3c3dbeddb4730c75dc5f03",
    "docs/review-followup-round9-validation.json": "745e696ece8bf355e8fc618b1528e602227bcd2267bd273731ee201d60197b8d",
    "docs/review-followup-round9.md": "530ad588eec23f8fc54e12f30493f9086224f40638619ce7293b39ec25907288",
    "release/verifier-contracts/legacy-r9.json": "3471ceb5735383d9343446cecec309b95417e82d9a85c85bd45ef3cbe5523ca4"
}


def read(name):
    return json.loads((ROOT / name).read_bytes(), object_pairs_hook=ancestry.unique_object)


def observed_api(value):
    if 'result' not in value and 'structuredContent' not in value:
        return value
    value = value.get('result', value)
    if value.get('status') == 'fulfilled':
        value = value['value']
    if value.get('isError'):
        raise ValueError('retained publication observation failed')
    return json.loads(value['structuredContent']['content'])


class ReviewFollowupRoundTen(unittest.TestCase):
    def setUp(self):
        self.index = read('docs/review-followup-round10-utc.json')
        self.previous = read('docs/review-followup-round9-utc.json')
        self.old_transition = read('tests/fixtures/candidate-credential-isolation-transition-round9.json')['groups']
        self.old_policy = read('tests/fixtures/dependency-submission-policy-round9.json')

    def bound(self, reference):
        self.assertEqual(set(reference), {'path', 'sha256'})
        raw = (ROOT / reference['path']).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), reference['sha256'])
        return json.loads(raw, object_pairs_hook=ancestry.unique_object)

    def test_round_nine_records_keep_their_original_bytes(self):
        self.assertEqual(len(HISTORICAL_SHA256), 23)
        for name, expected in HISTORICAL_SHA256.items():
            with self.subTest(path=name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), expected)
        self.assertEqual(self.index['historical_followup_index'], {
            'path': 'docs/review-followup-round9-utc.json',
            'sha256': HISTORICAL_SHA256['docs/review-followup-round9-utc.json']})

    def test_publication_is_bound_to_raw_commit_and_exact_proposal_ref(self):
        self.assertEqual((self.index['schema'], self.index['round']), (1, 10))
        self.assertEqual(self.index['scope'], 'unmerged-review-followup-proposals')
        for flag in ('authorizes_release', 'authorizes_merge', 'risk_accepted'):
            self.assertIs(self.index[flag], False)
        self.assertEqual(set(self.index['groups']), set(self.previous['groups']))
        self.assertEqual(len(self.index['groups']), 13)
        self.assertEqual(sum(len(row['versions']) for row in self.index['groups'].values()), 48)
        publication = self.bound(self.index['source_publication'])
        self.assertEqual(publication['coordinator_source_commit'], self.index['publication_coordinator_source_commit'])
        products = {row['pr']: row for row in publication['products']}
        self.assertEqual(len(products), len(publication['products']))
        self.assertEqual(len(products), 13)
        for group, source in self.index['groups'].items():
            number = int(source['pull_request'].rsplit('/', 1)[1])
            published = products[number]
            self.assertIs(published['published'], True)
            self.assertIs(published['force'], False)
            self.assert_ref_update_succeeded(published)
            for key in ('branch', 'source_commit', 'source_tree'):
                self.assertEqual(published[key], source[key])
            raw = base64.b64decode(published['raw_commit_base64'], validate=True)
            self.assertEqual(ancestry.commit_parents(source['source_commit'], raw), [source['immediate_parent']])
            self.assertEqual(raw.split(b'\n', 1)[0], ('tree ' + source['source_tree']).encode('ascii'))
            self.assertEqual(published['source_parent'], source['immediate_parent'])
            self.assert_predecessor_pull(observed_api(published['before']), source, published)
            observed = observed_api(published['ref_observation'])
            self.assertEqual(observed['ref'], 'refs/heads/' + source['branch'])
            self.assertEqual(observed['object']['type'], 'commit')
            self.assertEqual(observed['object']['sha'], source['source_commit'])

    def assert_ref_update_succeeded(self, published):
        result = published['ref_update']
        self.assertIs(result['isError'], False, 'retained ref update reported an error')
        self.assertIs(result['structuredContent']['success'], True, 'retained ref update did not succeed')

    def test_failed_ref_update_cannot_be_promoted_by_a_later_matching_ref_read(self):
        publication = self.bound(self.index['source_publication'])
        original = next(row for row in publication['products'] if row['pr'] == 13)
        self.assert_ref_update_succeeded(original)
        for field in ('isError', 'success'):
            changed = deepcopy(original)
            if field == 'isError':
                changed['ref_update']['isError'] = True
            else:
                changed['ref_update']['structuredContent']['success'] = False
            with self.subTest(field=field), self.assertRaisesRegex(AssertionError, 'retained ref update'):
                self.assert_ref_update_succeeded(changed)

    def assert_predecessor_pull(self, before, source, published):
        self.assertEqual(before['html_url'], source['pull_request'], 'predecessor PR URL differs')
        consumer.validate_pull(before, {'pr': published['pr'], 'source_commit': source['immediate_parent'],
                                        'branch': source['branch']})
        self.assertEqual(before['base']['sha'], published['base_sha'])
        self.assertEqual(before['base']['ref'], published['base_branch'])

    def test_predecessor_pull_remains_bound_to_the_registered_repository(self):
        source = self.index['groups']['1.21.9-1.21.10']
        publication = self.bound(self.index['source_publication'])
        published = next(row for row in publication['products'] if row['pr'] == 13)
        original = observed_api(published['before'])
        for side in ('head', 'base'):
            with self.subTest(side=side), self.assertRaisesRegex(consumer.Rejected, 'another repository'):
                changed = deepcopy(original)
                changed[side]['repo']['id'] += 1
                self.assert_predecessor_pull(changed, source, published)
        with self.assertRaisesRegex(AssertionError, 'predecessor PR URL differs'):
            self.assert_predecessor_pull(dict(original, html_url=source['pull_request'] + '4'), source, published)

    def assert_chain(self, source, old, commits):
        self.assertEqual(source['starting_baseline_head'], old['source_commit'])
        self.assertEqual(source['starting_baseline_tree'], old['source_tree'])
        current = old['source_commit']
        chain = source['followup_generations']
        self.assertTrue(chain)
        self.assertEqual([row['generation'] for row in chain], list(range(1, len(chain) + 1)))
        for row in chain:
            raw = base64.b64decode(commits[row['source_commit']], validate=True)
            self.assertEqual(ancestry.commit_parents(row['source_commit'], raw), [current])
            self.assertEqual(row['immediate_parent'], current)
            self.assertEqual(raw.split(b'\n', 1)[0], ('tree ' + row['source_tree']).encode('ascii'))
            self.assertTrue(row['committed_at_utc'].endswith('Z'))
            current = row['source_commit']
        for key in ('source_commit', 'source_tree', 'immediate_parent', 'source_commit_url'):
            self.assertEqual(source[key], chain[-1][key])
        self.assertEqual(source['first_followup_commit'], chain[0]['source_commit'])
        self.assertEqual(source['first_followup_tree'], chain[0]['source_tree'])

    def test_every_successor_edge_and_all_earlier_raw_commits_are_retained(self):
        witnesses = self.bound(self.index['maintenance_commit_witnesses'])
        self.assertEqual((witnesses['schema'], witnesses['round']), (1, 10))
        self.assertEqual(set(witnesses['groups']), set(self.index['groups']) - set(self.old_transition))
        for group, source in self.index['groups'].items():
            old = self.previous['groups'][group]
            for key in ('pull_request', 'branch', 'versions'):
                self.assertEqual(source[key], old[key])
            if group in self.old_transition:
                selected = deepcopy(self.old_transition[group])
                old_proof = self.bound({key: selected['prepared_ancestry_proof'][key] for key in ('path', 'sha256')})
                selected['candidate_head'] = source['source_commit']
                ancestry.verify_historical_pins(group, selected, ROOT)
                proof_raw = (ROOT / ('docs/candidate-ancestry-proofs/round10-' + group + '.json')).read_bytes()
                ancestry.validate_proof(proof_raw, group, selected)
                proof = json.loads(proof_raw)
                for identity, raw in old_proof['commits'].items():
                    self.assertEqual(proof['commits'][identity], raw)
            else:
                proof = witnesses['groups'][group]
                self.assertEqual(proof['source_commit'], source['source_commit'])
                self.assertEqual(proof['source_tree'], source['source_tree'])
            self.assert_chain(source, old, proof['commits'])

    def test_missing_or_forged_successor_parent_is_rejected(self):
        group = '1.21.9-1.21.10'
        source, old = self.index['groups'][group], self.previous['groups'][group]
        proof = read('docs/candidate-ancestry-proofs/round10-' + group + '.json')
        altered = deepcopy(source)
        altered['followup_generations'][-1]['immediate_parent'] = old['source_commit']
        self.assertGreater(len(source['followup_generations']), 1)
        with self.assertRaises(AssertionError):
            self.assert_chain(altered, old, proof['commits'])
        corrupted = deepcopy(proof['commits'])
        identity = source['source_commit']
        raw = base64.b64decode(corrupted[identity], validate=True)
        corrupted[identity] = base64.b64encode(raw + b'changed').decode('ascii')
        with self.assertRaisesRegex(ValueError, 'retained Git commit hash mismatch'):
            self.assert_chain(source, old, corrupted)

    def test_revision_ten_preserves_complete_paths_and_all_shared_adapters(self):
        reference = self.index['verifier_contract']
        raw = (ROOT / reference['record']).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), reference['sha256'])
        contract = shared.validate_contract_record(json.loads(raw))
        self.assertEqual(contract['revision'], 10)
        self.assertEqual(reference['required_paths'], 75)
        self.assertEqual(len(contract['files_sha256']), 75)
        self.assertEqual(set(contract['files_sha256']), set(read('release/verifier-contracts/legacy-r9.json')['files_sha256']))
        self.assertEqual(contract['source_commit'], self.index['groups']['1.21.9-1.21.10']['source_commit'])
        inventory = self.bound(self.index['shared_verifier_inventory'])
        self.assertEqual(set(inventory['groups']), set(self.index['groups']))
        self.assertEqual(inventory['canonical_path_count'], 58)
        self.assertEqual(len(inventory['canonical_sha256']), 58)
        self.assertEqual(inventory['registry_file_sha256'], contract['files_sha256']['tests/test_shared_verifier_sync.py'])
        variants, baseline = set(), None
        for group, row in inventory['groups'].items():
            source = self.index['groups'][group]
            for key in ('source_commit', 'source_tree'):
                self.assertEqual(row[key], source[key])
            self.assertEqual(set(row['files']), set(inventory['canonical_sha256']))
            for name, item in row['files'].items():
                self.assertEqual(item['sha256'], inventory['canonical_sha256'][name])
                self.assertEqual(item['sha256'], item['canonical_sha256'])
                self.assertEqual(item['sha256'], contract['files_sha256'][name])
                self.assertRegex(item['git_blob'], '^[0-9a-f]{40}$')
                self.assertEqual(item['type'], 'blob')
                self.assertIn(item['mode'], ('100644', '100755'))
            if baseline is None:
                baseline = row['files']
            else:
                self.assertEqual(row['files'], baseline)
            adapter = row['namespace_adapter']
            self.assertEqual(adapter['sha256'], inventory['adapters_sha256'][adapter['key']])
            variants.add(adapter['key'])
            self.assertIn(row['compilation_target'], source['versions'])
            if row['declared_version_group'] is not None:
                self.assertEqual(row['declared_version_group'], group)
        self.assertEqual(variants, {'intermediary', 'official:26.1', 'official:26.3'})

    def test_live_selection_is_coherent_and_keeps_submission_inactive(self):
        self.assertEqual(release.CANDIDATE_SOURCES, ROOT / consumer.REGISTRY_PATH)
        current = read(consumer.REGISTRY_PATH)
        policy = read(consumer.POLICY_PATH)
        self.assertIs(policy['enabled'], False)
        self.assertIs(policy['monitoring_coverage_approved'], False)
        self.assertEqual(policy['push_inventory_pins'], {})
        workflow = (ROOT / '.github/workflows/dependency-submission-isolated.yml').read_text(encoding='ascii')
        self.assertIn('if: ${{ false }}', workflow)
        self.assertEqual(workflow.count('            ' + consumer.REGISTRY_PATH + '\n'), 3)
        for group, row in current['groups'].items():
            number = row['pull_request'].rsplit('/', 1)[1]
            pin = policy['inventory_pins'][number]
            self.assertEqual(pin['source_commit'], row['source_commit'])
            self.assertEqual(pin['source_tree'], row['source_tree'])
            run = {'event': 'pull_request', 'head_sha': row['source_commit'], 'head_branch': row['branch']}
            self.assertEqual(consumer.resolve_source(run, current, policy)['source_commit'], row['source_commit'])
            changed = dict(run, head_sha=self.previous['groups'][group]['source_commit'])
            if changed['head_sha'] != run['head_sha']:
                with self.assertRaises(consumer.Rejected):
                    consumer.resolve_source(changed, current, policy)

    def test_independent_acceptance_is_not_inferred_from_technical_observations(self):
        validation = self.bound(self.index['validation_evidence']) if 'validation_evidence' in self.index else None
        for group, row in self.index['groups'].items():
            for name in ('security', 'rehearsal', 'runtime_acceptance', 'independent_review'):
                self.assertEqual(row[name]['state'], 'pending')
            self.assertIs(row['security']['risk_accepted'], False)
            for name in ('ci', 'build', 'static', 'mixin_runtime_matrix', 'merge_integration'):
                if row[name]['state'] == 'observed':
                    self.assertIsNotNone(validation)
                    actual = validation['groups'][group]
                    for key in ('source_commit', 'source_tree'):
                        self.assertEqual(actual[key], row[key])
                        self.assertEqual(row[name][key], row[key])
                    self.assertEqual(row[name]['result'], actual[name]['result'])
                    self.assertEqual(row[name]['evidence'], dict(self.index['validation_evidence'], group=group, section=name))
                else:
                    self.assertEqual(row[name], {'state': 'pending'})


if __name__ == '__main__':
    unittest.main()
