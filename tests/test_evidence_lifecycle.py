"""Current candidate evidence can advance without rewriting old observations."""
import copy
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path, PureWindowsPath
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import validate_current_evidence as evidence


class EvidenceLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.current, self.old, self.scan = 'a'*40, 'b'*40, 'c'*40
        self.digest, self.changed = 'd'*64, 'e'*64
        self.heads = {'g': {'new_head': self.current, 'namespace':'intermediary'}}
        self.versions = {'g': ['v1', 'v2']}
        self.files = {
            'build': {'g': {'source_commit': self.current, 'sha256': self.digest, 'artifact':'fixture.jar',
                            'log_sha256': hashlib.sha256(b'build').hexdigest()}},
            'metadata': {'g': {'source_commit':self.current, 'artifact_sha256':self.digest,
                               'mod_id':'thirdpersonreadablemaps', 'mod_version':'1.0.0',
                               'minecraft':['v1', 'v2'], 'namespace':'intermediary',
                               'artifact':'fixture.jar', 'bytecode_majors':[52], 'java':8}},
            'previous': {'g': {'source_commit': self.old, 'sha256': self.digest}},
            'static': {'results': [{'group':'g', 'version':v, 'source_commit':self.current,
                                    'artifact_sha256':self.digest, 'exit_code':0,
                                    'log_sha256':hashlib.sha256(v.encode()).hexdigest()} for v in self.versions['g']]},
            'logs': {'builds': {'g':'build'}, 'static': {v:v for v in self.versions['g']},
                     'negative': {'unsupported':'rejected'}},
            'negative': {'unsupported': {'group':'g', 'source_commit':self.current,
                         'artifact_sha256':self.digest, 'exit_code':1, 'discriminating_rejection':True,
                         'log_sha256':hashlib.sha256(b'rejected').hexdigest()}},
            'runtime': {'versions': {v:{'group':'g', 'source_commit':self.old, 'artifact_sha256':self.digest}
                                     for v in self.versions['g']}},
            'report': {'source_sha': self.scan}, 'snapshot': {'sha':self.current},
        }
        self.blobs = {'snapshot': json.dumps(self.files['snapshot']).encode(), 'resolution.log': b'BUILD SUCCESSFUL'}
        self.selection = {'schema':1, 'scope':'candidate', 'mod_version':'1.0.0', 'authorizes_release':False, 'validation_logs':'logs',
                          'negative_controls':{'state':'observed', 'record':'negative'}, 'groups':{'g':{
            'source_commit':self.current,
            'build':{'state':'observed', 'record':'build', 'metadata_record':'metadata', 'artifact_sha256':self.digest,
                     'continuity':'same', 'previous_sha256':self.digest,
                     'previous_record':'previous', 'previous_source':self.old},
            'static':{'state':'observed', 'record':'static'},
            'runtime':{'state':'historical-same-artifact', 'record':'runtime'},
            'security':{'state':'retained', 'source_commit':self.scan, 'report':'report',
                        'resolution_kind':'retained-snapshot', 'risk_accepted':False},
        }}}

    def validate(self):
        return evidence.validate(self.heads, self.versions, self.selection, self.files.__getitem__, self.blobs.__getitem__)

    def test_historical_integrity_does_not_read_mutable_current_heads(self):
        import test_hierarchy_historical_evidence as historical
        original = Path.read_text
        def changed_head(path, *args, **kwargs):
            if path.name == 'current-heads.json':
                data = json.loads(original(path, *args, **kwargs))
                for row in data['groups'].values(): row['new_head'] = 'f'*40
                return json.dumps(data)
            return original(path, *args, **kwargs)
        with patch.object(Path, 'read_text', changed_head):
            historical.HierarchyHistoricalEvidenceTests('test_builds_and_static_checks_bind_historical_sources').debug()

    def test_same_artifact_continuity_is_recognized_without_approving_release(self):
        self.assertEqual(self.validate(), ['g: current-source security resolution', 'packaged verifier entrypoint fixtures',
                                           'hosted proposal CI', 'candidate rehearsal'])
        self.selection['authorizes_release'] = True
        with self.assertRaisesRegex(ValueError, 'cannot authorize release'): self.validate()

    def test_changed_artifact_marks_old_runtime_missing_without_changing_it(self):
        old = copy.deepcopy(self.files['runtime'])
        row = self.selection['groups']['g']; row['build'].update(artifact_sha256=self.changed, continuity='different')
        self.files['build']['g']['sha256'] = self.changed
        self.files['metadata']['g']['artifact_sha256'] = self.changed
        for result in self.files['static']['results']: result['artifact_sha256'] = self.changed
        self.files['negative']['unsupported']['artifact_sha256'] = self.changed
        row['runtime'] = {'state':'pending'}
        self.assertIn('g: runtime observations', self.validate())
        self.assertEqual(self.files['runtime'], old)

    def test_stale_source_wrong_hash_and_missing_static_are_detected(self):
        row = self.selection['groups']['g']; row['source_commit'] = self.old
        with self.assertRaisesRegex(ValueError, 'obsolete current source'): self.validate()
        row['source_commit'] = self.current; row['build']['artifact_sha256'] = self.changed
        with self.assertRaisesRegex(ValueError, 'build record does not match'): self.validate()
        row['build']['artifact_sha256'] = self.digest; row['static'] = {'state':'pending'}
        self.assertIn('g: static verification', self.validate())

    def test_continuity_can_use_a_grouped_historical_index(self):
        self.files['historical-index'] = {'groups': self.files['previous']}
        build = self.selection['groups']['g']['build']
        build['previous_record'] = 'historical-index'
        build['previous_record_field'] = 'groups'
        self.validate()
        build['previous_record_field'] = 'unexpected'
        with self.assertRaisesRegex(ValueError, 'invalid historical build index'):
            self.validate()

    def test_historical_runtime_cannot_be_relabelled_fresh(self):
        self.selection['groups']['g']['runtime']['state'] = 'fresh'
        with self.assertRaisesRegex(ValueError, 'cannot be relabeled fresh'): self.validate()
        for obs in self.files['runtime']['versions'].values():
            obs.update(source_commit=self.current, execution_kind='fresh')
        self.validate()

    def test_security_report_keeps_scan_source_and_requery_is_not_resolution(self):
        security = self.selection['groups']['g']['security']
        security['source_commit'] = self.current
        with self.assertRaisesRegex(ValueError, 'security report source mismatch'): self.validate()
        security['source_commit'] = self.scan
        security['state'] = 'fresh-resolution'; security['resolution_kind'] = 'osv-requery'
        with self.assertRaisesRegex(ValueError, 'not a fresh dependency resolution'): self.validate()

    def test_fresh_resolution_needs_source_bound_snapshot_and_log(self):
        security = self.selection['groups']['g']['security']
        self.files['report']['source_sha'] = self.current
        security.update(state='fresh-resolution', source_commit=self.current,
                        resolution_kind='fresh-gradle-resolution', snapshot='snapshot', resolution_record='resolution')
        self.files['resolution'] = {'source_commit':self.current, 'kind':'fresh-gradle-resolution',
                                    'log':'resolution.log', 'log_sha256':hashlib.sha256(self.blobs['resolution.log']).hexdigest(),
                                    'snapshot_sha256':hashlib.sha256(self.blobs['snapshot']).hexdigest()}
        self.assertNotIn('g: current-source security resolution', self.validate())
        self.blobs['resolution.log'] = b'not the recorded run'
        with self.assertRaisesRegex(ValueError, 'resolution evidence hash mismatch'): self.validate()

    def test_bundled_fresh_audit_checks_source_scope_and_failing_status(self):
        self.heads['g']['branch'] = 'candidate/mc-g'
        snapshot = json.dumps({'sha':self.current, 'ref':'refs/heads/candidate/mc-g'})
        report = json.dumps({'source_sha':self.current, 'group':'g', 'risk_acceptance':False,
                             'snapshot_ref':'refs/heads/candidate/mc-g',
                             'status':'complete-unreviewed-candidate-scan',
                             'matches':[{'failing':True}], 'resolved_needing_review':[]})
        log, audit_log = 'Verified Gradle wrapper checksums\nBUILD SUCCESSFUL', 'unresolved findings'
        entry = {'snapshot':snapshot, 'report':report, 'resolution_log':log, 'audit_log':audit_log,
                 'resolution':{'source_commit':self.current, 'kind':'fresh-gradle-resolution', 'audit_exit':1,
                               'snapshot_sha256':hashlib.sha256(snapshot.encode()).hexdigest(),
                               'log_sha256':hashlib.sha256(log.encode()).hexdigest(),
                               'report_sha256':hashlib.sha256(report.encode()).hexdigest(),
                               'audit_log_sha256':hashlib.sha256(audit_log.encode()).hexdigest()}}
        security = self.selection['groups']['g']['security']
        security.update(state='fresh-resolution', source_commit=self.current, bundle='bundle',
                        resolution_kind='fresh-gradle-resolution')
        def write_bundle():
            self.blobs['bundle'] = gzip.compress(json.dumps({'schema':1, 'groups':{'g':entry}}).encode(), mtime=0)
            security['bundle_sha256'] = hashlib.sha256(self.blobs['bundle']).hexdigest()
        write_bundle()
        self.assertNotIn('g: current-source security resolution', self.validate())
        entry['resolution']['audit_exit'] = 0; write_bundle()
        with self.assertRaisesRegex(ValueError, 'does not reflect unresolved findings'): self.validate()
        entry['resolution']['audit_exit'] = 1; entry['resolution_log'] = log + ' modified'; write_bundle()
        with self.assertRaisesRegex(ValueError, 'resolution evidence hash mismatch'): self.validate()
        entry['resolution_log'] = log; entry['snapshot'] = snapshot.replace('candidate/mc-g', 'candidate/other'); write_bundle()
        with self.assertRaisesRegex(ValueError, 'snapshot branch mismatch'): self.validate()
        self.blobs['bundle'] += b'corrupt'
        with self.assertRaises((ValueError, OSError)): self.validate()

    def test_logs_and_continuity_references_are_checked(self):
        self.files['logs']['static']['v1'] = 'altered'
        with self.assertRaisesRegex(ValueError, 'static log hash mismatch'): self.validate()
        self.files['logs']['static']['v1'] = 'v1'
        self.files['previous']['g']['sha256'] = self.changed
        with self.assertRaisesRegex(ValueError, 'continuity reference'): self.validate()

    def test_pending_build_is_visible_and_cannot_carry_a_fresh_claim(self):
        row = self.selection['groups']['g']; row['build'] = {'state':'pending'}
        row['static'] = {'state':'pending'}; row['runtime'] = {'state':'pending'}
        self.selection['negative_controls'] = {'state':'pending'}
        self.assertIn('g: build', self.validate())
        row['static'] = {'state':'observed'}
        with self.assertRaisesRegex(ValueError, 'require an observed artifact'): self.validate()

    def observe_integrated_push(self):
        jar = b'not executable; synthetic artifact bytes'
        digest = hashlib.sha256(jar).hexdigest()
        self.files = json.loads(json.dumps(self.files).replace(self.digest, digest))
        self.selection = json.loads(json.dumps(self.selection).replace(self.digest, digest))
        self.heads['g'].update(branch='mc/g', target='mc/g')
        result = {'event':'push', 'source_ref':'refs/heads/mc/g', 'head_sha':self.current,
                  'head_tree':'f'*40, 'run_id':11, 'run_attempt':2, 'checks':{}}
        for i, platform in enumerate(('ubuntu-latest', 'windows-latest'), 1):
            output = BytesIO()
            with ZipFile(output, 'w') as archive:
                archive.writestr('fixture.jar', jar)
            raw = output.getvalue()
            path = platform + '.zip'
            self.blobs[path] = raw
            result['checks'][platform] = {'conclusion':'SUCCESS', 'run_id':11, 'run_attempt':i,
                'job_id':i, 'checkout_sha':self.current, 'checkout_tree':'f'*40,
                'archive_artifact_id':100+i, 'archive_path':path,
                'archive_sha256':hashlib.sha256(raw).hexdigest(), 'artifact_sha256':digest,
                'archive_and_jar_verified':True}
        self.files['hosted'] = {'groups':{'g':result}}
        self.selection['hosted_checks'] = {'state':'observed', 'record':'hosted'}
        return result

    def observe_current_pull_request(self):
        result = self.observe_integrated_push()
        self.heads['g'].update(branch='candidate/mc-g', target='mc/g', pr=23)
        result.update(event='pull_request', source_ref='refs/pull/23/merge', pr=23,
                      base_sha=self.old, merge_sha=self.scan, merge_tree=result['head_tree'],
                      event_merge_commit_sha='e'*40)
        for i, check in enumerate(result['checks'].values(), 1):
            output = BytesIO()
            with ZipFile(output, 'w') as archive:
                archive.writestr('selected-artifact.jar', b'not executable; synthetic artifact bytes')
            self.blobs[check['archive_path']] = output.getvalue()
            check.update(archive_sha256=hashlib.sha256(output.getvalue()).hexdigest(),
                         archive_member='selected-artifact.jar', head_job_id=10+i, merge_job_id=20+i,
                         head_job_attempt=i, merge_job_attempt=i, head_conclusion='SUCCESS',
                         staging_cleanup_error='ArtifactCleanupUnconfirmed',
                         checkout_head_sha=self.current, checkout_head_tree=result['head_tree'],
                         checkout_merge_sha=self.scan, checkout_merge_tree=result['merge_tree'])
        return result

    def test_selected_integrated_push_evidence_keeps_attempts_and_pending_rehearsal(self):
        self.observe_integrated_push()
        pending = self.validate()
        self.assertNotIn('hosted proposal CI', pending)
        self.assertIn('candidate rehearsal', pending)
        self.assertFalse(self.selection['authorizes_release'])

    def test_push_evidence_cannot_replace_candidate_pr_merge_checks(self):
        self.observe_integrated_push()
        self.heads['g']['branch'] = 'candidate/mc-g'
        with self.assertRaisesRegex(ValueError, 'selected integrated target'): self.validate()

    def test_push_evidence_cannot_invent_merge_identity(self):
        result = self.observe_integrated_push()
        result['merge_sha'] = self.current
        with self.assertRaisesRegex(ValueError, 'fabricated merge fields'): self.validate()
        del result['merge_sha']
        del result['source_ref']
        with self.assertRaisesRegex(ValueError, 'not the preserved historical record'): self.validate()

    def test_push_evidence_requires_matching_branch_commit_and_attempt(self):
        result = self.observe_integrated_push()
        result['source_ref'] = 'refs/heads/mc/other'
        with self.assertRaisesRegex(ValueError, 'invalid push identity'): self.validate()
        result['source_ref'] = 'refs/heads/mc/g'
        result['head_sha'] = self.old
        with self.assertRaisesRegex(ValueError, 'invalid push identity'): self.validate()
        result['head_sha'] = self.current
        check = result['checks']['windows-latest']
        for key, wrong in [('checkout_tree','e'*40), ('run_id',12), ('run_attempt',3),
                           ('conclusion','FAILURE'), ('archive_artifact_id',101)]:
            with self.subTest(key=key):
                original = check[key]
                check[key] = wrong
                with self.assertRaisesRegex(ValueError, 'push artifact or checkout mismatch'): self.validate()
                check[key] = original

    def test_push_evidence_verifies_real_archive_bytes_and_jar(self):
        result = self.observe_integrated_push()
        check = result['checks']['ubuntu-latest']
        self.blobs[check['archive_path']] += b'altered'
        with self.assertRaisesRegex(ValueError, 'push archive digest mismatch'): self.validate()
        output = BytesIO()
        with ZipFile(output, 'w') as archive:
            archive.writestr('fixture.jar', b'wrong artifact')
        self.blobs[check['archive_path']] = output.getvalue()
        check['archive_sha256'] = hashlib.sha256(output.getvalue()).hexdigest()
        with self.assertRaisesRegex(ValueError, 'push archive content mismatch'): self.validate()

    def test_push_evidence_accepts_unambiguous_maintenance_archive(self):
        result = self.observe_integrated_push()
        check = result['checks']['ubuntu-latest']
        output = BytesIO()
        with ZipFile(output, 'w') as archive:
            archive.writestr('built-jars/fixture.jar', b'not executable; synthetic artifact bytes')
            archive.writestr('maintenance.json', '{}')
        self.blobs[check['archive_path']] = output.getvalue()
        check['archive_member'] = 'built-jars/fixture.jar'
        check['archive_sha256'] = hashlib.sha256(output.getvalue()).hexdigest()
        self.validate()

        check['archive_member'] = '../built-jars/fixture.jar'
        with self.assertRaisesRegex(ValueError, 'push archive content mismatch'): self.validate()
        check['archive_member'] = 'built-jars/fixture.jar'

        output = BytesIO()
        with ZipFile(output, 'w') as archive:
            archive.writestr('built-jars/fixture.jar', b'not executable; synthetic artifact bytes')
            archive.writestr('built-jars/other.jar', b'other artifact')
        self.blobs[check['archive_path']] = output.getvalue()
        check['archive_sha256'] = hashlib.sha256(output.getvalue()).hexdigest()
        with self.assertRaisesRegex(ValueError, 'push archive content mismatch'): self.validate()

        output = BytesIO()
        with ZipFile(output, 'w') as archive:
            archive.writestr('built-jars/fixture.jar', b'not executable; synthetic artifact bytes')
            with self.assertWarnsRegex(UserWarning, 'Duplicate name'):
                archive.writestr('built-jars/fixture.jar', b'not executable; synthetic artifact bytes')
        self.blobs[check['archive_path']] = output.getvalue()
        check['archive_sha256'] = hashlib.sha256(output.getvalue()).hexdigest()
        with self.assertRaisesRegex(ValueError, 'push archive content mismatch'): self.validate()

    def test_pull_request_merge_tree_requirement_is_unchanged(self):
        result = self.observe_current_pull_request()
        result['merge_tree'] = 'e'*40
        with self.assertRaisesRegex(ValueError, 'hosted check source or tree mismatch'): self.validate()
        result['merge_tree'] = result['head_tree']
        self.validate()

    def test_current_pr_event_rejects_corrupted_head_archive(self):
        result = self.observe_current_pull_request()
        self.validate()
        path = result['checks']['ubuntu-latest']['archive_path']
        self.blobs[path] += b'corrupt'
        with self.assertRaisesRegex(ValueError, 'PR archive digest mismatch'):
            self.validate()

    def test_current_pr_event_requires_distinct_source_bound_jobs(self):
        result = self.observe_current_pull_request()
        self.validate()
        result['checks']['windows-latest']['merge_job_id'] = result['checks']['ubuntu-latest']['merge_job_id']
        with self.assertRaisesRegex(ValueError, 'PR artifact or checkout mismatch'):
            self.validate()

    def test_unpinned_legacy_shaped_pr_record_is_rejected(self):
        result = self.observe_integrated_push()
        result.update(event='pull_request', base_sha=self.old, merge_sha=self.scan, merge_tree=result['head_tree'])
        self.heads['g'].update(branch='candidate/mc-g', pr=23)
        for check in result['checks'].values():
            check['checkout_merge_sha'] = self.scan
        with self.assertRaisesRegex(ValueError, 'incomplete PR event evidence'):
            self.validate()

    def test_current_pr_event_rejects_invalid_event_and_checkout_identity(self):
        mutations = (
            ('event ref', lambda result, check: result.update(source_ref='refs/pull/24/merge')),
            ('run id', lambda result, check: check.update(run_id=12)),
            ('boolean attempt', lambda result, check: check.update(run_attempt=True)),
            ('head checkout', lambda result, check: check.update(checkout_head_sha=self.old)),
            ('merge tree', lambda result, check: check.update(checkout_merge_tree='e'*40)),
            ('future attempt', lambda result, check: check.update(merge_job_attempt=3)),
            ('wrong member', lambda result, check: check.update(archive_member='fixture.jar')),
            ('invalid supplemental merge', lambda result, check: result.update(event_merge_commit_sha='0'*40)),
            ('missing cleanup status', lambda result, check: check.pop('staging_cleanup_error')),
        )
        for name, mutate in mutations:
            with self.subTest(name=name):
                self.setUp()
                result = self.observe_current_pull_request()
                mutate(result, result['checks']['ubuntu-latest'])
                with self.assertRaises(ValueError):
                    self.validate()

    def test_current_pr_event_checks_archive_contents_after_matching_digest(self):
        mutations = (
            ('extra entry', [('selected-artifact.jar', b'not executable; synthetic artifact bytes'), ('other.txt', b'x')]),
            ('wrong payload', [('selected-artifact.jar', b'wrong bytes')]),
            ('wrong member', [('other.jar', b'not executable; synthetic artifact bytes')]),
        )
        for name, entries in mutations:
            with self.subTest(name=name):
                self.setUp()
                result = self.observe_current_pull_request()
                check = result['checks']['ubuntu-latest']
                output = BytesIO()
                with ZipFile(output, 'w') as archive:
                    for member, data in entries:
                        archive.writestr(member, data)
                self.blobs[check['archive_path']] = output.getvalue()
                check['archive_sha256'] = hashlib.sha256(output.getvalue()).hexdigest()
                with self.assertRaisesRegex(ValueError, 'PR archive content mismatch'):
                    self.validate()

    def test_legacy_push_record_requires_preserved_bytes(self):
        result = self.observe_integrated_push()
        del result['source_ref']
        result.update(base_sha=self.old, merge_sha=self.current, merge_tree=result['head_tree'])
        for check in result['checks'].values(): check['checkout_merge_sha'] = self.current
        path = evidence.LEGACY_PUSH_RECORD
        self.files[path] = self.files['hosted']
        self.blobs[path] = json.dumps(self.files[path]).encode()
        self.selection['hosted_checks']['record'] = path
        with patch.object(evidence, 'LEGACY_PUSH_RECORD_SHA256', hashlib.sha256(self.blobs[path]).hexdigest()):
            self.validate()
            self.blobs[path] += b'changed'
            with self.assertRaisesRegex(ValueError, 'not the preserved historical record'): self.validate()

    def test_legacy_push_checks_the_same_bytes_that_were_hashed(self):
        result = self.observe_integrated_push()
        del result['source_ref']
        result.update(base_sha=self.old, merge_sha=self.current, merge_tree=result['head_tree'])
        for check in result['checks'].values(): check['checkout_merge_sha'] = self.current
        path = evidence.LEGACY_PUSH_RECORD
        self.files[path] = copy.deepcopy(self.files['hosted'])
        preserved = copy.deepcopy(self.files[path])
        preserved['groups']['g']['checks']['ubuntu-latest']['conclusion'] = 'FAILURE'
        self.blobs[path] = json.dumps(preserved).encode()
        self.selection['hosted_checks']['record'] = path
        with patch.object(evidence, 'LEGACY_PUSH_RECORD_SHA256', hashlib.sha256(self.blobs[path]).hexdigest()):
            with self.assertRaisesRegex(ValueError, 'hosted artifact or checkout mismatch'):
                self.validate()

    def test_preserved_hosted_record_validates_without_claiming_a_current_rehearsal(self):
        heads = evidence.read('docs/version-consistency-1.0.0/current-heads.json')['groups']
        versions = {k: v['versions'] for k, v in
                    evidence.read('docs/legacy-candidate-evidence.json')['groups'].items()}
        versions.update({k: v['minecraft'] for k, v in
                         evidence.read('release/maintenance-targets.json')['groups'].items()})
        selection = evidence.read('docs/version-consistency-1.0.0/current-evidence.json')
        selection['candidate_rehearsal'] = {'state': 'pending'}
        pending = evidence.validate(heads, versions, selection, evidence.read, evidence.read_blob)
        self.assertNotIn('hosted proposal CI', pending)
        self.assertIn('candidate rehearsal', pending)
        self.assertEqual(len(heads), 13)
        self.assertEqual(sum(map(len, versions.values())), 48)

    def observe_candidate_rehearsal(self):
        self.heads['g']['branch'] = 'candidate/mc-g'
        self.files['plan'] = {'version':'1.0.0', 'groups':{'g':{'commit':self.current,
                                                               'source_branch':'candidate/mc-g'}}}
        self.files['manifest'] = {'candidate':True, 'version':'1.0.0', 'coordinator_sha':self.old,
                                  'groups':[{'id':'g', 'branch':'candidate/mc-g', 'source_commit':self.current,
                                             'sha256':self.digest, 'artifact':'fixture.jar', 'java':8,
                                             'namespace':'intermediary', 'minecraft':['v1','v2']}]}
        self.files['config'] = {'groups':{'g':{'minecraft':['v1','v2'], 'namespace':'intermediary',
                                                'java':8, 'build_jdk':'fixture'}}}
        self.blobs.update({'manifest':json.dumps(self.files['manifest']).encode(), 'release.py':b'release',
                           'config':json.dumps(self.files['config']).encode(), 'base-runner':b'old-input',
                           'rehearsal/rehearsal.log':b'complete'})
        matrix = (json.dumps(evidence.release.matrix(self.files['config'], self.files['plan']), indent=2)+'\n').encode()
        self.files['rehearsal/index.json'] = {
            'candidate':True, 'authorizes_release':False, 'coordinator_code_commit':self.old,
            'coordinator_code_sha256':{'release.py':hashlib.sha256(b'release').hexdigest()},
            'runner_base':'base-runner', 'runner_base_sha256':hashlib.sha256(b'old-input').hexdigest(),
            'runner_substitutions':{'old':'new'}, 'runner_sha256':hashlib.sha256(b'new-input').hexdigest(),
            'candidate_compatibility_record':'config',
            'candidate_compatibility_sha256':hashlib.sha256(self.blobs['config']).hexdigest(),
            'candidate_matrix_sha256':hashlib.sha256(matrix).hexdigest(),
            'log_sha256':hashlib.sha256(b'complete').hexdigest(),
            'harness_controls':['missing-static-evidence','failed-static-evidence','missing-wrapper-preflight-evidence'],
            'other_controls':1}
        self.files['controls'] = {name:'rejected' for name in
                                  ('missing-static-evidence','failed-static-evidence',
                                   'missing-wrapper-preflight-evidence','production-control')}
        self.blobs['checksums'] = (self.digest+'  fixture.jar\n'+
                                   hashlib.sha256(self.blobs['manifest']).hexdigest()+'  release-manifest.json\n').encode()
        self.selection['candidate_rehearsal'] = {'state':'observed', 'index':'rehearsal/index.json',
                                                  'manifest':'manifest', 'plan':'plan',
                                                  'checksums':'checksums', 'controls':'controls'}

    def test_candidate_rehearsal_checks_manifest_checksums_and_code(self):
        self.observe_candidate_rehearsal()
        self.validate()
        index = self.files['rehearsal/index.json']
        index['runner_substitutions'] = {}
        index['runner_sha256'] = index['runner_base_sha256']
        self.validate()
        original = self.blobs['checksums']; self.blobs['checksums'] = original.replace(self.digest.encode(), self.changed.encode())
        with self.assertRaisesRegex(ValueError, 'candidate rehearsal source or artifact mismatch'): self.validate()
        self.blobs['checksums'] = original; self.blobs['release.py'] = b'changed'
        with self.assertRaisesRegex(ValueError, 'coordinator code changed'): self.validate()

    def test_candidate_rehearsal_uses_portable_log_paths(self):
        self.observe_candidate_rehearsal()
        with patch.object(evidence, 'Path', PureWindowsPath):
            self.validate()

    def test_candidate_rehearsal_accepts_pr_selected_artifact_when_bound_to_hosted_job(self):
        hosted = self.observe_current_pull_request()
        self.digest = hosted['checks']['ubuntu-latest']['artifact_sha256']
        self.observe_candidate_rehearsal()
        check = hosted['checks']['ubuntu-latest']
        record = {'source_commit':self.current, 'artifact_sha256':self.digest,
                  'archive_sha256':check['archive_sha256'], 'archive_path':check['archive_path'],
                  'archive_member':'selected-artifact.jar', 'source_kind':'pull_request',
                  'run_id':11, 'run_attempt':check['head_job_attempt'], 'job_id':check['head_job_id'],
                  'artifact_id':check['archive_artifact_id'], 'archive_and_jar_verified':True}
        raw = json.dumps({'schema':1, 'groups':{'g':record}}).encode()
        self.blobs['inputs'] = raw
        self.files['rehearsal/index.json'].update(input_record='inputs', input_record_sha256=hashlib.sha256(raw).hexdigest())
        self.validate()
        record['job_id'] += 1
        raw = json.dumps({'schema':1, 'groups':{'g':record}}).encode()
        self.blobs['inputs'] = raw
        self.files['rehearsal/index.json']['input_record_sha256'] = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(ValueError, 'selected PR artifact lacks matching hosted evidence'):
            self.validate()

    def test_checked_in_current_selection_is_consistent(self):
        heads = evidence.read('docs/version-consistency-1.0.0/current-heads.json')['groups']
        candidates = evidence.read('docs/legacy-candidate-evidence.json')['groups']
        maintenance = evidence.read('release/maintenance-targets.json')['groups']
        versions = {group: row['versions'] for group, row in candidates.items()}
        versions.update({group: row['minecraft'] for group, row in maintenance.items()})
        selection = evidence.read('docs/version-consistency-1.0.0/current-evidence.json')
        evidence.validate(heads, versions, selection, evidence.read, evidence.read_blob)


if __name__ == '__main__':
    unittest.main()
