import copy
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import os
import json
import shutil
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile
from urllib.parse import parse_qs, unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import authorize_release
import rehearsal_inputs
import release
import release_github
import validate_current_evidence


class ReleaseValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.root_patch = patch.object(release, 'ROOT', self.root)
        self.root_patch.start()
        self.config = release.read_json(ROOT / 'release/compatibility.json')
        self.plan = {'schema': 1, 'version': '1.0.0', 'release_date': '2026-11-04',
                     'changes': ['Fix map rendering'], 'known_limitations': [], 'groups': {}}
        for name in self.config['groups']:
            self.plan['groups'][name] = {'source_branch': self.config['groups'][name]['branch'],
                                         'commit': 'a' * 40, 'verified_changes': ['Fix map rendering'],
                                         'runtime_evidence': {v: {'report': f'release/evidence/mc-{v.replace(".", "-")}.json'}
                                                              for v in self.config['groups'][name]['minecraft']}}
            for mc, ref in self.plan['groups'][name]['runtime_evidence'].items():
                report = self.root / ref['report']
                report.parent.mkdir(parents=True, exist_ok=True)
                report.write_text(json.dumps({'group': name, 'minecraft': mc, 'source_commit': 'a' * 40,
                                              'artifact_sha256': 'b' * 64, 'installed_jar': 'Installed with Loader',
                                              'graphical': 'Observed map terrain'}), encoding='utf-8')
        self.path = self.root / 'plan.json'
        self.write_plan()

    def tearDown(self):
        self.root_patch.stop()
        self.tmp.cleanup()

    def write_plan(self):
        self.path.write_text(json.dumps(self.plan), encoding='utf-8')

    def validate(self, candidate=False):
        self.write_plan()
        return release.load_plan(self.path, candidate)

    def jar(self, name='1.21.11', *, major=65, namespace=None, version='1.0.0', duplicate=False):
        settings = self.config['groups'][name]
        path = self.root / release.archive_name('1.0.0', name)
        metadata = {'schemaVersion': 1, 'id': release.ID, 'version': version, 'environment': 'client',
                    'license': 'MIT', 'mixins': ['thirdpersonreadablemaps.mixins.json'],
                    'depends': {'minecraft': settings['minecraft'][0] if len(settings['minecraft']) == 1 else settings['minecraft'],
                                'java': f">={settings['java']}",
                                'fabricloader': f">={settings['loader']}"}}
        mixin = {'required': True, 'compatibilityLevel': f"JAVA_{settings['java']}",
                 'injectors': {'defaultRequire': 1}, 'client': settings['mixins'],
                 'package': 'tech.rolly.thirdpersonreadablemaps.mixin'}
        target = b'net/minecraft/class_123' if settings['namespace'] == 'intermediary' else b'net/minecraft/client/renderer/entity/layers/ItemInHandLayer'
        with ZipFile(path, 'w') as jar:
            jar.writestr('fabric.mod.json', json.dumps(metadata))
            jar.writestr('thirdpersonreadablemaps.mixins.json', json.dumps(mixin))
            jar.writestr('META-INF/MANIFEST.MF', f"Manifest-Version: 1.0\nFabric-Mapping-Namespace: {namespace or settings['namespace']}\nFabric-Minecraft-Version: {settings['target']}\n\n")
            jar.writestr('LICENSE', 'MIT')
            for mixin_name in settings['mixins']:
                jar.writestr(release.MIXIN_DIR + mixin_name + '.class', b'\xca\xfe\xba\xbe\x00\x00' + struct.pack('>H', major) + target)
            if duplicate:
                with self.assertWarns(UserWarning):
                    jar.writestr('fabric.mod.json', json.dumps(metadata))
        return path

    def test_release_plan_rejects_invalid_tags_and_version_drift(self):
        self.validate()
        for invalid in ('v1.0.0', '0.0.02', '0.0', '1.2.3-rc1'):
            self.plan['version'] = invalid
            with self.subTest(version=invalid), self.assertRaises(release.Invalid):
                self.validate()
        self.plan['version'] = '0.0.2'
        with self.assertRaisesRegex(release.Invalid, 'coordinated current version'):
            self.validate(candidate=True)
        self.plan['version'] = '1.0.0'
        self.plan['groups']['26.3']['verified_changes'] = []
        with self.assertRaises(release.Invalid):
            self.validate()

    def test_release_sources_require_exact_current_branch_heads(self):
        def remote(command, **kwargs):
            ref = command[-1]
            return subprocess.CompletedProcess(command, 0, 'a'*40+'\t'+ref+'\n', '')
        with patch.object(release.subprocess, 'run', side_effect=remote):
            release.verify_sources(self.config, self.plan)
            self.plan['groups']['1.21.11']['commit'] = 'b'*40
            with self.assertRaisesRegex(release.Invalid, 'HEAD differs from the plan'):
                release.verify_sources(self.config, self.plan)

    def test_all_groups_source_revisions_and_artifact_binding_required(self):
        self.plan['groups']['26.3']['commit'] = '0' * 40
        with self.assertRaises(release.Invalid):
            self.validate(candidate=True)
        self.plan['groups']['26.3']['commit'] = 'b' * 40
        self.plan['groups']['26.3']['runtime_evidence'] = {}
        self.plan['groups']['26.3']['source_branch'] = 'candidate/mc-26.3'
        self.validate(candidate=True)
        with self.assertRaises(release.Invalid):
            self.validate()
        self.plan['groups']['26.3']['source_branch'] = 'mc/26.3'
        with self.assertRaises(release.Invalid):
            self.validate()
        del self.plan['groups']['26.3']
        with self.assertRaises(release.Invalid):
            self.validate(candidate=True)

    def test_maintenance_heads_are_allowed_only_for_nonpublishing_candidates(self):
        self.plan['groups']['26.3']['source_branch'] = 'maintenance/26.3-2026-11-04'
        self.validate(candidate=True)
        with self.assertRaises(release.Invalid):
            self.validate()
        self.plan['groups']['26.3']['source_branch'] = 'feature/unapproved'
        with self.assertRaises(release.Invalid):
            self.validate(candidate=True)
        for wrong in ('candidate/mc-1.21.11', 'maintenance/mc-1.21.11-1.0.0',
                      'maintenance/26.30-1.0.0'):
            self.plan['groups']['26.3']['source_branch'] = wrong
            with self.subTest(branch=wrong), self.assertRaises(release.Invalid):
                self.validate(candidate=True)

    def test_jar_rejects_wrong_version_new_bytecode_namespace_and_duplicates(self):
        spec = self.config['groups']['1.21.11']
        good = self.jar()
        self.assertEqual(len(release.inspect_jar(good, '1.0.0', '1.21.11', spec)), 64)
        for kwargs in ({'version': '0.0.1'}, {'version': '0.0.2'}, {'major': 69}, {'namespace': 'named'}, {'duplicate': True}):
            with self.subTest(kwargs=kwargs):
                path = self.jar(**kwargs)
                with self.assertRaises(release.Invalid):
                    release.inspect_jar(path, '1.0.0', '1.21.11', spec)

    def test_mod_dependency_boundary_covers_classes_metadata_and_manifest(self):
        spec = self.config['groups']['1.21.11']
        path = self.jar()
        with ZipFile(path) as archive:
            valid = {n: archive.read(n) for n in archive.namelist()}
        metadata = json.loads(valid['fabric.mod.json'])
        mixin = valid[release.MIXIN_CLASS]
        for member, value in [
                ('vendor/Library.class', mixin),
                ('META-INF/versions/21/vendor/Library.class', mixin),
                ('nested.JAR', b'library'),
                ('fabric.mod.json', json.dumps(dict(metadata, depends=dict(metadata['depends'], extra='*')))),
                ('fabric.mod.json', json.dumps(dict(metadata, jars=[{'file': 'other.bin'}]))),
                ('META-INF/MANIFEST.MF', b'Class-Path: other.jar\n' + valid['META-INF/MANIFEST.MF'])]:
            with self.subTest(member=member, value=value), ZipFile(path, 'w') as archive:
                for name, data in {**valid, member: value}.items():
                    archive.writestr(name, data)
            with self.subTest(member=member, value=value), self.assertRaisesRegex(
                    release.Invalid, 'unexpected (JAR member|dependency|class path)'):
                release.inspect_jar(path, '1.0.0', '1.21.11', spec)

    def test_legacy_java_targets_are_bounded_by_mojang_runtime_and_pinned_build_jdk(self):
        for version, java in [('1.14', 8), ('1.17', 16), ('1.20.1', 17), ('1.21.9', 21)]:
            with self.subTest(version=version):
                config = copy.deepcopy(self.config)
                name = next((g for g, row in config['groups'].items() if version in row['minecraft']), '1.21.11')
                spec = config['groups'][name]
                spec.update(target=version, minecraft=[version], java=java)
                path = self.root / 'compatibility.json'
                path.write_text(json.dumps(config), encoding='utf-8')
                release.load_plan(self.path, candidate=True, config_path=path)
                spec['java'] = 25
                path.write_text(json.dumps(config), encoding='utf-8')
                with self.assertRaises(release.Invalid):
                    release.load_plan(self.path, candidate=True, config_path=path)
                spec['java'] = java
                spec['build_jdk'] = 'latest'
                path.write_text(json.dumps(config), encoding='utf-8')
                with self.assertRaises(release.Invalid):
                    release.load_plan(self.path, candidate=True, config_path=path)
        config = copy.deepcopy(self.config)
        config['groups']['1.21.11'].update(target='1.12', minecraft=['1.12'])
        path = self.root / 'compatibility.json'
        path.write_text(json.dumps(config), encoding='utf-8')
        with self.assertRaises(release.Invalid):
            release.load_plan(self.path, candidate=True, config_path=path)

    def test_all_configured_mixins_are_required_and_checked(self):
        spec = self.config['groups']['1.21.11']
        spec['mixins'] = ['ArmedEntityRenderStateMixin', 'ReadableMapLayerMixin']
        jar = self.jar()
        self.assertEqual(len(release.inspect_jar(jar, '1.0.0', '1.21.11', spec)), 64)
        with ZipFile(jar) as source:
            files = {item: source.read(item) for item in source.namelist()
                     if not item.endswith('ArmedEntityRenderStateMixin.class')}
        with ZipFile(jar, 'w') as target:
            for name, value in files.items():
                target.writestr(name, value)
        with self.assertRaises(release.Invalid):
            release.inspect_jar(jar, '1.0.0', '1.21.11', spec)

    def test_build_matrix_selects_each_reviewed_jdk(self):
        rows = release.matrix(self.config, self.plan)
        self.assertTrue(all(row['build_jdk'] == self.config['groups'][row['group']]['build_jdk'] for row in rows))
        workflow = (ROOT / '.github/workflows/release.yml').read_text()
        self.assertIn('java-version: ${{ matrix.build_jdk }}', workflow)

    def test_duplicate_json_keys_rejected(self):
        self.path.write_text('{"schema":1,"schema":1}', encoding='utf-8')
        with self.assertRaises(release.Invalid):
            release.read_json(self.path)

    def test_overlapping_game_versions_are_rejected(self):
        config = copy.deepcopy(self.config)
        config['groups']['26.3']['minecraft'].append('26.2')
        path = self.root / 'compatibility.json'
        path.write_text(json.dumps(config), encoding='utf-8')
        with self.assertRaises(release.Invalid):
            release.load_plan(self.path, candidate=True, config_path=path)

    def test_aggregate_rechecks_artifacts_and_detects_tampering(self):
        cfg, plan = self.validate()
        artifacts = self.root / 'artifacts'
        for name, settings in cfg['groups'].items():
            directory = artifacts / name
            directory.mkdir(parents=True)
            source = self.jar(name, major=settings['java'] + 44)
            source.rename(directory / source.name)
            digest = release.inspect_jar(directory / source.name, plan['version'], name, settings)
            for ref in plan['groups'][name]['runtime_evidence'].values():
                report = self.root / ref['report']
                data = json.loads(report.read_text())
                data['artifact_sha256'] = digest
                report.write_text(json.dumps(data), encoding='utf-8')
        bundle = self.root / 'bundle'
        release.aggregate(cfg, plan, artifacts, bundle, coordinator_sha='c' * 40)
        files = release_github.verified_files(cfg, plan, bundle, 'c' * 40)
        self.assertEqual(len(files), len(cfg['groups']) + 2)
        for filename, digest in files.items():
            self.assertEqual(digest, hashlib.sha256((bundle / filename).read_bytes()).hexdigest())
        checksums = bundle / 'SHA256SUMS'
        lines = checksums.read_bytes()
        self.assertNotIn(b'\r', lines)
        windows = lines.replace(b'\n', b'\r\n')
        checksums.write_bytes(windows)
        previous = release_github.verified_files(cfg, plan, bundle, 'c' * 40)
        self.assertEqual(previous['SHA256SUMS'], hashlib.sha256(windows).hexdigest())
        checksums.write_bytes(lines.replace(b'\n', b'\r\n', 1))
        with self.assertRaisesRegex(release.Invalid, 'checksum file differs'):
            release_github.verified_files(cfg, plan, bundle, 'c' * 40)
        checksums.write_bytes(lines)
        with (bundle / release.archive_name('1.0.0', '1.21.11')).open('ab') as jar:
            jar.write(b'tampered')
        with self.assertRaises(release.Invalid):
            release_github.verified_files(cfg, plan, bundle, 'c' * 40)

    def test_candidate_can_omit_a_pin_but_cannot_supply_a_placeholder(self):
        entry = self.plan['groups']['1.21.11']
        entry['runtime_evidence'] = {}
        self.validate(candidate=True)
        with self.assertRaises(release.Invalid):
            self.validate()
        for bad in (None, '', '0' * 64, 'B' * 64, 'b' * 63, 1):
            entry['artifact_sha256'] = bad
            with self.subTest(pin=bad), self.assertRaisesRegex(release.Invalid, 'artifact SHA-256'):
                self.validate(candidate=True)

    def test_candidate_checks_each_explicit_pin_before_copying_the_jar(self):
        artifacts = self.root / 'artifacts'
        for name, spec in self.config['groups'].items():
            directory = artifacts / name
            directory.mkdir(parents=True)
            jar = self.jar(name, major=spec['java'] + 44)
            self.plan['groups'][name].update(runtime_evidence={},
                                             artifact_sha256=hashlib.sha256(jar.read_bytes()).hexdigest())
            jar.rename(directory / jar.name)
        cfg, plan = self.validate(candidate=True)
        for name, entry in plan['groups'].items():
            dest = self.root / name
            with self.subTest(group=name), patch.dict(entry, artifact_sha256='d' * 64):
                with self.assertRaisesRegex(release.Invalid, 'artifact pin'):
                    release.aggregate(cfg, plan, artifacts, dest, candidate=True, coordinator_sha='c' * 40)
                self.assertFalse((dest / release.archive_name(plan['version'], name)).exists())
                self.assertFalse((dest / 'release-manifest.json').exists())
        for label in ('pinned', 'unbound'):
            if label == 'unbound':
                del plan['groups']['1.21.11']['artifact_sha256']
            dest = self.root / label
            release.aggregate(cfg, plan, artifacts, dest, candidate=True, coordinator_sha='c' * 40)
            manifest = release.read_json(dest / 'release-manifest.json')
            self.assertIs(manifest['candidate'], True)
            self.assertTrue(all(row['runtime_evidence'] == {} for row in manifest['groups']))

    def test_aggregate_refuses_a_short_copy_before_writing_the_manifest(self):
        name = '1.21.11'
        folder = self.root / 'artifacts' / name
        folder.mkdir(parents=True)
        jar = self.jar(name)
        jar.rename(folder / jar.name)
        cfg = {'groups': {name: self.config['groups'][name]}}
        copyfile = shutil.copyfile

        def short_copy(source, target):
            copyfile(source, target)
            with target.open('r+b') as stream:
                stream.truncate(10)

        bundle = self.root / 'bundle'
        with patch.object(shutil, 'copyfile', short_copy), self.assertRaisesRegex(release.Invalid, 'digest'):
            release.aggregate(cfg, self.plan, folder.parent, bundle, candidate=True, coordinator_sha='c' * 40)
        self.assertFalse((bundle / 'release-manifest.json').exists())
        self.assertFalse((bundle / 'SHA256SUMS').exists())

    def test_release_asset_limit_and_digest_apply_to_the_returned_bytes(self):
        path = self.root / 'asset'
        path.write_bytes(b'abcd')
        digest = hashlib.sha256(b'abcd').hexdigest()
        with patch.object(release, 'ASSET_LIMIT', 4):
            self.assertEqual(release.asset_bytes(path, digest), b'abcd')
            path.write_bytes(b'abce')
            with self.assertRaisesRegex(release.Invalid, 'digest'):
                release.asset_bytes(path, digest)
            path.write_bytes(b'abcde')
            with self.assertRaisesRegex(release.Invalid, 'exceeds verification limit'):
                release.asset_bytes(path)

    def test_unobserved_plan_keeps_exact_artifact_binding_and_disclosure(self):
        name = '26.1-26.2'
        entry = self.plan['groups'][name]
        reports = entry.pop('runtime_evidence')
        for bad in (None, '', '0' * 64, 'B' * 64, 'b' * 63):
            entry['artifact_sha256'] = bad
            with self.subTest(digest=bad), self.assertRaises(release.Invalid):
                self.validate()
        entry['artifact_sha256'] = 'c' * 64
        cfg, plan = self.validate()
        for version in cfg['groups'][name]['minecraft']:
            self.assertEqual(release.evidence_record(entry, name, version), {
                'group': name, 'minecraft': version, 'source_commit': entry['commit'],
                'artifact_sha256': 'c' * 64, 'attestation': 'not-observed'})
        notes = release_github.release_body(cfg, plan)
        self.assertIn('No installed-client, hardware GPU or multiplayer testing is claimed for '
                      'Minecraft 26.1, 26.1.1, 26.1.2, 26.2.', notes)
        for invalid in ({'26.2': reports['26.2']}, {'other': reports['26.2']}, reports):
            entry['runtime_evidence'] = invalid
            with self.subTest(keys=list(invalid)), self.assertRaises(release.Invalid):
                self.validate()

    def test_unobserved_artifacts_are_checked_before_and_after_aggregation(self):
        artifacts = self.root / 'artifacts'
        for name, spec in self.config['groups'].items():
            folder = artifacts / name
            folder.mkdir(parents=True)
            jar = self.jar(name, major=spec['java'] + 44)
            self.plan['groups'][name].update(runtime_evidence={},
                                              artifact_sha256=hashlib.sha256(jar.read_bytes()).hexdigest())
            jar.rename(folder / jar.name)
        cfg, plan = self.validate()
        bundle = self.root / 'bundle'
        release.aggregate(cfg, plan, artifacts, bundle, coordinator_sha='c' * 40)
        release_github.verified_files(cfg, plan, bundle, 'c' * 40)
        with patch.dict(plan['groups']['26.3'], artifact_sha256='d' * 64):
            with self.assertRaises(release.Invalid):
                release.aggregate(cfg, plan, artifacts, self.root / 'second', coordinator_sha='c' * 40)
            with self.assertRaises(release.Invalid):
                release_github.verified_files(cfg, plan, bundle, 'c' * 40)
        manifest = bundle / 'release-manifest.json'
        data = release.read_json(manifest)
        group = data['groups'][0]
        group['runtime_evidence'][group['minecraft'][0]]['attestation'] = 'reviewed-report-not-machine-proof'
        manifest.write_text(json.dumps(data), encoding='ascii')
        with self.assertRaisesRegex(release.Invalid, 'runtime evidence differs'):
            release_github.verified_files(cfg, plan, bundle, 'c' * 40)

    def test_simulated_prepare_and_publish_check_the_complete_authorization_boundary(self):
        self.simulate_publication(observed=True)

    def test_simulated_unobserved_release_preserves_every_write_guard(self):
        self.simulate_publication(observed=False)

    def simulate_publication(self, *, observed):
        # Exercise actual plan, bundle, owner integration/CI and deployment checks;
        # only GitHub's API and the final HTTP writes are simulated in memory.
        coordinator = 'c' * 40
        branch_shas = {'main': coordinator}
        for i, (name, entry) in enumerate(self.plan['groups'].items()):
            entry['commit'] = f'{i + 1:040x}'
            branch_shas[entry['source_branch']] = entry['commit']
            for ref in entry['runtime_evidence'].values():
                report = self.root / ref['report']
                data = json.loads(report.read_text())
                data['source_commit'] = entry['commit']
                report.write_text(json.dumps(data))
        cfg, plan = self.validate()
        artifacts = self.root / 'integration-artifacts'
        for name, spec in cfg['groups'].items():
            directory = artifacts / name
            directory.mkdir(parents=True)
            source = self.jar(name, major=spec['java'] + 44)
            source.rename(directory / source.name)
            digest = release.inspect_jar(directory / source.name, plan['version'], name, spec)
            for ref in plan['groups'][name]['runtime_evidence'].values():
                report = self.root / ref['report']
                data = json.loads(report.read_text())
                data['artifact_sha256'] = digest
                report.write_text(json.dumps(data))
            if not observed:
                self.plan['groups'][name].update(runtime_evidence={}, artifact_sha256=digest)
        if not observed:
            cfg, plan = self.validate()
        bundle = self.root / 'integration-bundle'
        release.aggregate(cfg, plan, artifacts, bundle, coordinator_sha=coordinator)
        files = release_github.verified_files(cfg, plan, bundle, coordinator)
        sha_branches = {sha: branch for branch, sha in branch_shas.items()}
        branches = list(branch_shas)
        run_ids = {branch: 100 + index for index, branch in enumerate(branches)}
        ids_branches = {value: key for key, value in run_ids.items()}
        continuity_id = 500
        ids_branches[continuity_id] = 'main'
        continuity = 'actions/workflows/security-continuity.yml'
        selected = {
            name: {'source_commit': entry['commit'], 'runtime': {'state': 'fresh' if observed else 'not-observed'},
                   'static': {'state': 'observed'},
                   'build': {'state': 'observed', 'artifact_sha256': files[release.archive_name('1.0.0', name)]}}
            for name, entry in plan['groups'].items()
        }
        current_files = {
            'docs/version-consistency-1.0.0/current-heads.json': {'groups': {
                name: {'new_head': entry['commit'], 'branch': entry['source_branch']}
                for name, entry in plan['groups'].items()
            }},
            'docs/legacy-candidate-evidence.json': {'groups': {}},
            'release/maintenance-targets.json': cfg,
            'docs/version-consistency-1.0.0/current-evidence.json': {'groups': selected, 'mod_version': '1.0.0'},
            'release/current-version.json': {'version': '1.0.0'},
        }
        owner = {'id': 6, 'login': 'owner'}
        repository = {'id': 21, 'full_name': 'owner/repo', 'owner': owner}
        event = self.path.with_name('dispatch.json')
        env = {'GITHUB_REPOSITORY': 'owner/repo', 'GITHUB_RUN_ID': '999', 'GITHUB_RUN_ATTEMPT': '1',
               'GITHUB_REPOSITORY_ID': '21', 'GITHUB_WORKFLOW_SHA': coordinator, 'GITHUB_SHA': coordinator,
               'GITHUB_WORKFLOW_REF': 'owner/repo/.github/workflows/release.yml@refs/heads/main',
               'GITHUB_EVENT_PATH': str(event), 'GITHUB_JOB': 'release',
               'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REF': 'refs/heads/main',
               'GH_TOKEN': 'write-token', 'RELEASE_AUDITOR_TOKEN': 'audit-token'}
        state = {'protected': True, 'actor': owner, 'environment': 'release-draft',
                 'deployment_path': '.github/workflows/release.yml@main',
                 'failure': None, 'continuity_failure': False, 'runtime_failure': False, 'no_approval': False,
                 'pending': [], 'writes': [], 'tag': False, 'draft': None}

        def release_jobs(branch):
            checks = authorize_release.role_checks(branch)
            return checks | authorize_release.MAIN_INPUT_CHECKS if branch == 'main' else checks

        def api(path, **kwargs):
            parsed = urlsplit(path)
            if parsed.path == 'repos/owner/repo':
                return repository
            route = parsed.path.removeprefix('repos/owner/repo/')
            query = parse_qs(parsed.query)
            if not route:
                return repository
            if route.startswith('environments/'):
                self.assertEqual(route, 'environments/' + state['environment'])
                if not state['protected']:
                    return {'id': 77, 'name': state['environment'], 'protection_rules': []}
                return {'id': 77, 'name': state['environment'], 'protection_rules': [{'type': 'required_reviewers',
                    'reviewers': [{'type': 'User', 'reviewer': {'id': 5}}], 'prevent_self_review': True}]}
            if route.startswith(('rules/branches/', 'rulesets')):
                return []
            if route.startswith('branches/'):
                branch = unquote(route[len('branches/'):])
                return {'protected': False, 'commit': {'sha': branch_shas[branch]}}
            if route.startswith('pulls/') or (route.startswith('commits/') and route.endswith('/pulls')):
                detail = route.startswith('pulls/')
                key = route.split('/')[1]
                branch = ids_branches[int(key)] if detail else sha_branches[key]
                pr = {'number': run_ids[branch], 'merged_at': '2026-11-04T00:00:00Z',
                      'merge_commit_sha': branch_shas[branch], 'state': 'closed',
                      'base': {'ref': branch, 'repo': {'full_name': 'owner/repo'}}, 'head': {'sha': 'b' * 40}}
                return dict(pr, merged=True, merged_by={'login': 'owner'}) if detail else [pr]
            if route == 'actions/workflows/ci.yml':
                return {'id': 12, 'path': '.github/workflows/ci.yml', 'state': 'active'}
            if route == continuity:
                return {'id': 14, 'path': '.github/workflows/security-continuity.yml', 'state': 'active'}
            if route == 'actions/workflows/release.yml':
                return {'id': 13, 'path': '.github/workflows/release.yml', 'state': 'active'}
            attempt_detail = route.startswith('actions/runs/') and route.endswith('/attempts/1')
            if route in (continuity + '/runs', f'actions/runs/{continuity_id}/attempts/1'):
                if not attempt_detail:
                    self.assertEqual(query['branch'], ['main'])
                    self.assertEqual(query['event'], ['push'])
                    self.assertEqual(query['head_sha'], [coordinator])
                run = {'id': continuity_id, 'created_at': '2026-11-04T00:00:00Z',
                       'workflow_id': 14, 'path': '.github/workflows/security-continuity.yml@main',
                       'head_sha': coordinator, 'head_branch': 'main', 'event': 'push', 'run_attempt': 1,
                       'status': 'completed', 'conclusion': 'failure' if state['continuity_failure'] else 'success'}
                return run if attempt_detail else {'workflow_runs': [run]}
            if route == 'actions/workflows/ci.yml/runs' or attempt_detail:
                branch = ids_branches[int(route.split('/')[2])] if attempt_detail else query['branch'][0]
                run = {'id': run_ids[branch], 'created_at': '2026-11-04T00:00:00Z',
                    'workflow_id': 12, 'path': '.github/workflows/ci.yml@' + branch,
                    'head_sha': branch_shas[branch], 'head_branch': branch, 'event': 'push', 'run_attempt': 1,
                    'status': 'completed', 'conclusion': state['failure'] or 'success'}
                return run if attempt_detail else {'workflow_runs': [run]}
            if route.startswith('actions/runs/') and '/attempts/' in route and route.endswith('/jobs'):
                run_id = int(route.split('/')[2])
                branch = ids_branches[run_id]
                sha = branch_shas[branch]
                required = sorted(authorize_release.CONTINUITY_CHECKS if run_id == continuity_id
                                  else release_jobs(branch))
                return {'jobs': [{'id': run_id * 10 + i, 'run_id': run_id, 'run_attempt': 1, 'head_sha': sha,
                                  'name': name, 'status': 'completed', 'conclusion': 'success'}
                                 for i, name in enumerate(required)]}
            if route.startswith('commits/') and route.endswith('/check-runs'):
                sha = route.split('/')[1]
                branch = sha_branches[sha]
                runs = {run_ids[branch]: release_jobs(branch)}
                if branch == 'main':
                    runs[continuity_id] = authorize_release.CONTINUITY_CHECKS
                return {'check_runs': [{'id': run_id * 10 + i, 'name': name, 'app': {'id': 15368},
                    'head_sha': sha, 'started_at': '2026-11-04T00:00:01Z', 'status': 'completed',
                    'conclusion': 'success'} for run_id, names in runs.items() for i, name in enumerate(sorted(names))]}
            if route == 'actions/runs/999':
                return {'id': 999, 'workflow_id': 13, 'event': 'workflow_dispatch', 'head_branch': 'main',
                        'head_sha': coordinator, 'path': state['deployment_path'], 'run_attempt': 1,
                        'status': 'in_progress', 'repository': repository, 'head_repository': repository,
                        'actor': state['actor'], 'triggering_actor': state['actor']}
            if route == 'actions/runs/999/approvals':
                self.assertTrue(state['protected'])
                return [] if state['no_approval'] else [{'state': 'approved', 'user': {'id': 5, 'login': 'reviewer'},
                    'environments': [{'id': 77, 'name': state['environment']}]}]
            if route == 'releases/tags/1.0.0':
                # The tag endpoint only promises published releases.
                if state['draft'] and not state['draft']['draft']:
                    return dict(copy.deepcopy(state['draft']), **state.get('public_changes', {}))
                if kwargs.get('allow_missing'):
                    return None
                raise release.Invalid('release not found by tag')
            if route == 'releases':
                self.assertEqual(query, {'per_page': ['100'], 'page': ['1']})
                if not state['draft']:
                    return []
                row = copy.deepcopy(state['draft'])
                if 'read_ids' in state:
                    row['id'] = next(state['read_ids'])
                return [row]
            if route == 'git/ref/tags/1.0.0':
                return {'object': {'type': 'tag', 'sha': 'tag-object'}} if state['tag'] else None
            if route == 'git/tags/tag-object':
                target = coordinator
                if state['draft'] and not state['draft']['draft']:
                    target = state.get('public_target', coordinator)
                return {'tag': plan['version'], 'object': {'type': 'commit', 'sha': target}}
            self.fail('Unexpected GitHub API path: ' + path)

        def fake_urlopen(request, timeout):
            # Only the intended fake upload / publish endpoints may be called.
            url = urlsplit(request.full_url)
            self.assertEqual(os.environ['GH_TOKEN'], 'write-token')
            result = {}
            if url.netloc == 'api.github.com' and url.path == '/repos/owner/repo/git/tags' and request.method == 'POST':
                data = json.loads(request.data)
                self.assertEqual((data['tag'], data['object'], data['type']), (plan['version'], coordinator, 'commit'))
                result = {'sha': 'tag-object'}
            elif url.netloc == 'api.github.com' and url.path == '/repos/owner/repo/git/refs' and request.method == 'POST':
                self.assertEqual(json.loads(request.data), {'ref': 'refs/tags/1.0.0', 'sha': 'tag-object'})
                state['tag'] = True
            elif url.netloc == 'api.github.com' and url.path == '/repos/owner/repo/releases' and request.method == 'POST':
                data = json.loads(request.data)
                self.assertTrue(state['tag'])
                self.assertEqual(data, {'tag_name': plan['version'], 'name': plan['version'],
                                        'body': release_github.release_body(cfg, plan), 'draft': True, 'prerelease': False})
                state['draft'] = dict(data, id=8, assets=[])
                result = copy.deepcopy(state['draft'])
            elif url.netloc == 'uploads.github.com' and request.method == 'POST':
                name = parse_qs(url.query)['name'][0]
                digest = hashlib.sha256(request.data).hexdigest()
                self.assertEqual(digest, files[name])
                state['draft']['assets'].append({'name': name, 'digest': 'sha256:' + digest})
            elif url.netloc == 'api.github.com' and url.path == '/repos/owner/repo/releases/8' and request.method == 'PATCH':
                self.assertEqual(json.loads(request.data), {'draft': False})
                if not state.get('unchanged'):
                    state['draft'].update(draft=False, published_at='2027-01-02T00:00:00Z')
                result = copy.deepcopy(state.get('response', state['draft']))
            else:
                self.fail('Unexpected HTTP write: ' + request.full_url)
            state['writes'].append((request.method, url.path))
            return io.BytesIO(json.dumps(result).encode())

        def invoke(mode):
            event.write_text(json.dumps({'inputs': {'mode': mode}}), encoding='ascii')
            argv = ['release_github.py', mode, '--plan', str(self.path), '--bundle', str(bundle),
                    '--coordinator-sha', coordinator]
            with patch.dict(os.environ, MODE=mode), patch.object(sys, 'argv', argv), \
                 redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                code = release_github.main()
                if mode == 'publish':
                    self.assertEqual('Published previously reviewed release' in output.getvalue(), code == 0)
                    if code and state['writes'] and state['writes'][-1][0] == 'PATCH':
                        self.assertIn('Publication unconfirmed', errors.getvalue())
                return code

        def runtime(repo, sha):
            self.assertEqual((repo, sha), ('owner/repo', coordinator))
            self.assertEqual(os.environ['GH_TOKEN'], 'audit-token')
            if state['runtime_failure']:
                raise authorize_release.Invalid('runtime observation missing')

        with patch.dict(os.environ, env), patch.object(authorize_release, 'api', side_effect=api), \
             patch.object(authorize_release, 'check_runtime_observations', side_effect=runtime), \
             patch.object(release_github, 'api', side_effect=api), \
             patch.object(validate_current_evidence, 'read', side_effect=current_files.__getitem__), \
             patch.object(validate_current_evidence, 'validate', side_effect=lambda *args, **kw: state['pending']), \
             patch.object(release_github, 'urlopen', side_effect=fake_urlopen):
            state['pending'] = ['26.3: unresolved dependency advisory matches']
            self.assertEqual(invoke('prepare-draft'), 1)
            self.assertEqual(state['writes'], [])
            state['pending'] = []

            if not observed:
                with patch.dict(selected['26.3']['static'], {'state': 'pending'}):
                    self.assertEqual(invoke('prepare-draft'), 1)
                    self.assertEqual(state['writes'], [])
                with patch.dict(selected['26.3']['runtime'], {'state': 'fresh'}):
                    self.assertEqual(invoke('prepare-draft'), 1)
                    self.assertEqual(state['writes'], [])

            with patch.dict(selected['26.3']['runtime'], {'state': 'historical-same-artifact'}):
                self.assertEqual(invoke('prepare-draft'), 1)
                self.assertEqual(state['writes'], [])

            with patch.dict(selected['26.3']['build'], {'artifact_sha256': '0' * 64}):
                self.assertEqual(invoke('prepare-draft'), 1)
                self.assertEqual(state['writes'], [])

            with patch.dict(selected['26.3'], {'source_commit': '9' * 40}):
                self.assertEqual(invoke('prepare-draft'), 1)
                self.assertEqual(state['writes'], [])

            for field, value in [('failure', 'failure'), ('continuity_failure', True),
                                 ('runtime_failure', True), ('no_approval', True),
                                 ('actor', {'id': 8, 'login': 'other'})]:
                original_value = state[field]
                state[field] = value
                with self.subTest(blocked_prepare=field):
                    self.assertEqual(invoke('prepare-draft'), 1)
                    self.assertEqual(state['writes'], [])
                    self.assertFalse(state['tag'])
                    self.assertIsNone(state['draft'])
                state[field] = original_value
            # Exercise owner-only dispatch as well as a protected environment.
            state['protected'] = observed
            self.assertEqual(invoke('prepare-draft'), 0)
            self.assertTrue(state['tag'])
            self.assertEqual(len(state['draft']['assets']), len(files))
            self.assertEqual(len(state['writes']), 3 + len(files))
            # A partial draft can be resumed without creating a new tag or draft.
            missing = state['draft']['assets'].pop()
            # The resumed upload must use the digest from the verified bundle.
            path = bundle / missing['name']
            original = path.read_bytes()
            path.write_bytes(b'incomplete copy')
            with patch.object(release_github, 'verified_files', return_value=files):
                self.assertEqual(invoke('prepare-draft'), 1)
            self.assertEqual(len(state['writes']), 3 + len(files))
            path.write_bytes(original)
            self.assertEqual(invoke('prepare-draft'), 0)
            self.assertEqual(len(state['draft']['assets']), len(files))
            self.assertEqual(len(state['writes']), 4 + len(files))
            self.assertEqual(state['writes'][-1], ('POST', '/repos/owner/repo/releases/8/assets'))
            with patch.dict(state, read_ids=iter([8, 9])):
                self.assertEqual(invoke('prepare-draft'), 1)
                self.assertEqual(len(state['writes']), 4 + len(files))
            state['protected'] = True
            state['environment'] = 'release-publication'
            state['deployment_path'] = '.github/workflows/release.yml'  # observed bare form
            count = len(state['writes'])
            with patch.dict(state, read_ids=iter([8, 9])):
                self.assertEqual(invoke('publish'), 1)
                self.assertEqual(len(state['writes']), count)
                self.assertTrue(state['draft']['draft'])
            state['pending'] = ['candidate rehearsal']
            self.assertEqual(invoke('publish'), 1)
            self.assertEqual(len(state['writes']), count)
            self.assertTrue(state['draft']['draft'])
            state['pending'] = []
            for field, value in [('failure', 'failure'), ('continuity_failure', True),
                                 ('runtime_failure', True), ('no_approval', True),
                                 ('actor', {'id': 8, 'login': 'other'})]:
                original_value = state[field]
                state[field] = value
                count = len(state['writes'])
                with self.subTest(blocked=field):
                    self.assertEqual(invoke('publish'), 1)
                    self.assertEqual(len(state['writes']), count)
                    self.assertTrue(state['draft']['draft'])
                state[field] = original_value
            state['protected'] = observed
            reviewed = copy.deepcopy(state['draft'])
            changed = copy.deepcopy(reviewed['assets'])
            changed[0]['digest'] = 'sha256:' + '0' * 64
            for change in ({'unchanged': True}, {'response': {}}, {'public_changes': {'id': 9}},
                           {'public_changes': {'body': 'different'}}, {'public_changes': {'assets': []}},
                           {'public_changes': {'assets': changed}}, {'public_changes': {'published_at': None}},
                           {'public_changes': {'published_at': '2027-01-02T00:00:01Z'}},
                           {'public_target': 'f' * 40}):
                with self.subTest(result=change), patch.dict(state, draft=copy.deepcopy(reviewed), writes=[], **change):
                    self.assertEqual(invoke('publish'), 1)
                    self.assertEqual(state['writes'], [('PATCH', '/repos/owner/repo/releases/8')])
            self.assertEqual(invoke('publish'), 0)
            self.assertFalse(state['draft']['draft'])
            self.assertEqual(state['writes'][-1], ('PATCH', '/repos/owner/repo/releases/8'))

    def test_draft_lookup_reads_all_pages_even_after_a_match(self):
        row = {'id': 8, 'tag_name': '1.0.0', 'draft': True, 'assets': []}
        older = [{'tag_name': f'0.0.{i}'} for i in range(100)]
        path = 'repos/owner/repo/releases'
        with patch.object(release_github, 'api', return_value=None) as tagged, \
             patch.object(authorize_release, 'api', side_effect=[older, [row]]) as listing:
            self.assertEqual(release_github.find_draft('owner/repo', '1.0.0'), row)
            tagged.assert_called_once_with(path + '/tags/1.0.0', allow_missing=True)
            self.assertEqual([c.args[0] for c in listing.call_args_list],
                             [path + '?per_page=100&page=1', path + '?per_page=100&page=2'])
        with patch.object(release_github, 'api', return_value=None), \
             patch.object(authorize_release, 'api', side_effect=[[row] + older[1:], [dict(row, id=9)]]):
            with self.assertRaisesRegex(release.Invalid, 'ambiguous'):
                release_github.find_draft('owner/repo', '1.0.0')

    def test_draft_lookup_requires_one_consistent_identity(self):
        first = {'name': 'file.jar', 'digest': 'sha256:' + 'a' * 64, 'download_count': 0}
        second = {'name': 'SHA256SUMS', 'digest': 'sha256:' + 'b' * 64}
        row = {'id': 8, 'tag_name': '1.0.0', 'draft': True, 'assets': [first, second]}
        public = dict(row, draft=False)
        listed = dict(row, assets=[second, dict(first, download_count=1)])
        with patch.object(release_github, 'api', return_value=row), \
             patch.object(authorize_release, 'api', return_value=[listed]):
            self.assertEqual(release_github.find_draft('owner/repo', '1.0.0', 8), listed)
        for tagged, listing, expected in (
            (None, [public], None), (public, [row], None), (row, [], None),
            (None, [], 8), (None, [row], 9), (dict(row, id=9), [row], None),
            (dict(row, assets=[first]), [row], None), (None, [{}], None),
            (row, [dict(row, assets=[first, first, second])], None),
            (row, [dict(row, assets=[first, dict(second, digest='different')])], None),
            (None, [dict(row, id=True)], None), (None, [dict(row, id=0)], None),
        ):
            with self.subTest(tagged=tagged, listing=listing, expected=expected), \
                 patch.object(release_github, 'api', return_value=tagged), \
                 patch.object(authorize_release, 'api', return_value=listing), \
                 self.assertRaises(release.Invalid):
                release_github.find_draft('owner/repo', '1.0.0', expected)
        with self.assertRaisesRegex(release.Invalid, 'asset inventory'):
            release_github.check_assets({}, {'file.jar': 'a' * 64}, False)

    def test_runtime_reports_reject_urls_malformed_paths_and_wrong_associations(self):
        item = self.plan['groups']['26.3']['runtime_evidence']['26.3']
        for value in ('https://evil.example/report', 'https://github.com/owner/repo/issues/1',
                      'release/evidence/../other.json', 'release/evidence/x.json?redirect=evil',
                      'release/evidence/%2e%2e.json', '//github.com/owner/repo'):
            item['report'] = value
            with self.subTest(value=value), self.assertRaises((release.Invalid, OSError)):
                self.validate()
        item['report'] = 'release/evidence/mc-26-3.json'
        report = self.root / item['report']
        original = json.loads(report.read_text())
        for field, value in [('group', '1.21.11'), ('minecraft', '26.2'),
                             ('source_commit', 'b' * 40), ('artifact_sha256', 'x' * 64),
                             ('installed_jar', ''), ('graphical', '')]:
            data = dict(original, **{field: value})
            report.write_text(json.dumps(data))
            with self.subTest(field=field), self.assertRaises(release.Invalid):
                self.validate()
        report.write_text(json.dumps(original))
        self.validate()

    def test_runtime_evidence_hash_and_fields_use_one_bounded_read(self):
        entry = self.plan['groups']['26.3']
        minecraft = '26.3'
        report = self.root / entry['runtime_evidence'][minecraft]['report']
        raw = report.read_bytes()
        updated = json.dumps(dict(json.loads(raw), installed_jar='Different attestation')).encode('utf-8')
        open_file = Path.open
        sizes = []

        class Capture(io.BytesIO):
            def read(self, size=-1):
                sizes.append(size)
                return super().read(size)

        def open_report(path, *args, **kwargs):
            if path != report:
                return open_file(path, *args, **kwargs)
            if sizes:
                return io.StringIO(updated.decode('utf-8'))
            return Capture(raw)

        with patch.object(Path, 'open', open_report):
            evidence = release.evidence_record(entry, '26.3', minecraft, self.root)
        self.assertEqual(sizes, [100_001])
        self.assertEqual(evidence['installed_jar'], json.loads(raw)['installed_jar'])
        self.assertEqual(evidence['report_sha256'], hashlib.sha256(raw).hexdigest())

        sizes.clear()
        with patch.object(Path, 'open', return_value=Capture(b' ' * 100_001)):
            with self.assertRaisesRegex(release.Invalid, 'report is too large'):
                release.evidence_record(entry, '26.3', minecraft, self.root)
        self.assertEqual(sizes, [100_001])

    def test_evidence_artifact_digest_must_match_aggregate(self):
        cfg, plan = self.validate()
        artifacts = self.root / 'artifacts'
        for name, spec in cfg['groups'].items():
            directory = artifacts / name
            directory.mkdir(parents=True)
            source = self.jar(name, major=spec['java'] + 44)
            source.rename(directory / source.name)
        with self.assertRaisesRegex(release.Invalid, 'runtime-tested'):
            release.aggregate(cfg, plan, artifacts, self.root / 'bundle', coordinator_sha='c' * 40)

    def test_changed_authorization_prevents_each_write(self):
        calls = []
        def guard():
            calls.append('checked')
            raise release.Invalid('branch head changed')
        with patch.object(release_github, 'WRITE_GUARD', guard), \
             patch.object(release_github, 'urlopen') as request, \
             patch.dict(os.environ, {'GH_TOKEN': 'write-token'}):
            with self.assertRaises(release.Invalid):
                release_github.mutate('repos/owner/repo/releases', 'POST', {})
            request.assert_not_called()
        self.assertEqual(calls, ['checked'])

    def test_download_notes_distinguish_game_runtimes_for_a_shared_jar(self):
        groups = {'1.17-1.19.2': {'java': 16, 'loader': '0.20.1',
                                  'minecraft': ['1.17', '1.17.1', '1.18', '1.18.1', '1.18.2',
                                                '1.19', '1.19.1', '1.19.2']},
                  '1.21.11': self.config['groups']['1.21.11']}
        self.plan['groups']['1.17-1.19.2'] = {'artifact_sha256': 'd' * 64}
        notes = release_github.release_body({'groups': groups}, self.plan)
        downloads = [line for line in notes.splitlines() if line.startswith('- Minecraft ')]
        self.assertEqual(downloads, [
            '- Minecraft 1.17, 1.17.1: `third-person-readable-maps-1.0.0-mc1.17-1.19.2.jar` '
            '(Java 16+, Fabric Loader 0.20.1+)',
            '- Minecraft 1.18, 1.18.1, 1.18.2, 1.19, 1.19.1, 1.19.2: '
            '`third-person-readable-maps-1.0.0-mc1.17-1.19.2.jar` (Java 17+, Fabric Loader 0.20.1+)',
            '- Minecraft 1.21.11: `third-person-readable-maps-1.0.0-mc1.21.11.jar` '
            f"(Java 21+, Fabric Loader {groups['1.21.11']['loader']}+)",
        ])
        self.assertEqual(groups['1.17-1.19.2']['java'], 16)

    def test_download_inventory_maps_every_selected_game_to_its_jar(self):
        cfg = release.read_json(ROOT / rehearsal_inputs.CONFIG)
        targets = release.read_json(ROOT / 'release/maintenance-targets.json')['groups']
        runtimes = release.read_json(release.RUNTIME_REQUIREMENTS)['versions']
        plan = dict(self.plan, groups={name: {} for name in targets})
        body = release_github.release_body(cfg, plan)
        downloads = body.split('## Downloads and requirements\n\n')[1].split('\n\n## Known limitations')[0]
        selected = {}
        for line in downloads.splitlines():
            self.assertTrue(line.startswith('- Minecraft '))
            versions, details = line[len('- Minecraft '):].split(': ')
            for version in versions.split(', '):
                self.assertNotIn(version, selected)
                selected[version] = details
        expected = {}
        for name, target in targets.items():
            filename = release.archive_name(plan['version'], name)
            loader = cfg['groups'][name]['loader']
            for version in target['minecraft']:
                expected[version] = f"`{filename}` (Java {runtimes[version]['java']}+, Fabric Loader {loader}+)"
        self.assertEqual(selected, expected)
        self.assertEqual(len({details.split('`')[1] for details in selected.values()}), len(targets))

    def test_draft_notes_and_nonpublishing_modes_are_guarded(self):
        cfg, plan = self.validate()
        body = release_github.release_body(cfg, plan)
        self.assertTrue(body.startswith(f"Planned for {plan['release_date']}."))
        self.assertNotIn('\nRelease date:', '\n' + body)
        draft = {'draft': True, 'tag_name': plan['version'], 'name': plan['version'],
                 'body': body, 'prerelease': False}
        release_github.check_draft(draft, plan['version'], body)
        with self.assertRaises(release.Invalid):
            release_github.check_draft(dict(draft, body='changed'), plan['version'], body)
        workflow = (ROOT / '.github/workflows/release.yml').read_text()
        self.assertIn("if: inputs.mode != 'dry-run' && github.ref == 'refs/heads/main'", workflow)
        with patch.object(release_github, 'mutate') as mutate, patch.object(sys, 'argv',
                ['release_github.py', 'dry-run', '--plan', str(self.path), '--bundle', str(self.root),
                 '--coordinator-sha', 'a' * 40]), self.assertRaises(SystemExit):
            release_github.main()
        mutate.assert_not_called()

    def test_every_release_group_uses_checked_out_verifier_and_failure_propagates(self):
        workflow = (ROOT / '.github/workflows/release.yml').read_text()
        build = workflow.split('  build:\n', 1)[1].split('  collect:\n', 1)[0]
        self.assertIn('ref: ${{ matrix.commit }}', build)
        command = 'python3 scripts/verify_supported_apis.py --jar build/libs'
        self.assertIn('run: ' + command, build)
        self.assertNotIn('if: matrix.multi_version', build)
        self.assertLess(build.index('ref: ${{ matrix.commit }}'), build.index(command))
        self.assertLess(build.index(command), build.index('Upload group artifact'))
        multi = [e['group'] for e in release.matrix(self.config, self.plan) if e['multi_version']]
        self.assertIn('26.1-26.2', multi)
        self.assertCountEqual(multi, [g for g, spec in self.config['groups'].items() if len(spec['minecraft']) > 1])
        (self.root / 'scripts').mkdir()
        self.assertNotEqual(subprocess.run(command, cwd=self.root, shell=True, capture_output=True).returncode, 0)
        script = self.root / 'scripts/verify_supported_apis.py'
        script.write_text('import sys\nsys.exit(1)\n')
        self.assertNotEqual(subprocess.run(command, cwd=self.root, shell=True, capture_output=True).returncode, 0)
        script.write_text('import sys\nsys.exit(0 if sys.argv[1:] == ["--jar", "build/libs"] else 1)\n')
        self.assertEqual(subprocess.run(command, cwd=self.root, shell=True, capture_output=True).returncode, 0)

    def test_conflicting_or_lightweight_release_tag_is_rejected(self):
        with patch.object(release_github, 'tag_target', return_value='b' * 40), \
             patch.object(release_github, 'mutate') as mutate:
            with self.assertRaises(release.Invalid):
                release_github.ensure_tag('owner/repo', '1.0.0', 'a' * 40, True)
            mutate.assert_not_called()
        with patch.object(release_github, 'api', return_value={'object': {'type': 'commit', 'sha': 'a' * 40}}):
            with self.assertRaises(release.Invalid):
                release_github.tag_target('owner/repo', '1.0.0')

    def test_protected_source_is_rejected_before_release(self):
        def api(path, **kwargs):
            if '/branches/' in path:
                return {'protected': True, 'commit': {'sha': 'a' * 40}}
            if '/rules/branches/' in path or '/rulesets?' in path:
                return []
            self.fail('Unexpected authorization API path: ' + path)
        with patch.object(authorize_release, 'api', side_effect=api):
            with self.assertRaisesRegex(release.Invalid, 'must be unprotected'):
                authorize_release.check_unprotected_policy('owner/repo', 'mc/1.21.11', 'a' * 40)

    def test_conflicting_draft_asset_is_rejected(self):
        release_data = {'assets': [{'name': 'file.jar', 'digest': 'sha256:' + 'b' * 64}]}
        with self.assertRaises(release.Invalid):
            release_github.check_assets(release_data, {'file.jar': 'a' * 64}, False)


if __name__ == '__main__':
    unittest.main()
