"""Exercise input validation and a complete non-publishing synthetic replay."""
from contextlib import redirect_stderr, redirect_stdout
import copy
from io import BytesIO, StringIO
import json
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import warnings
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import rehearsal_inputs as contract
import release
import run_candidate_rehearsal as runner
import validate_current_evidence as current
from rehearsal_inputs import json_bytes, sha256


def zipped(files):
    output = BytesIO()
    with ZipFile(output, 'w') as archive:
        for name, data in files:
            archive.writestr(name, data)
    return output.getvalue()


def synthetic_jar(spec):
    java = spec['java']
    minecraft = spec['minecraft']
    metadata = {'schemaVersion': 1, 'id': release.ID, 'version': '1.0.0', 'environment': 'client',
                'license': 'MIT', 'mixins': ['thirdpersonreadablemaps.mixins.json'],
                'depends': {'minecraft': minecraft[0] if len(minecraft) == 1 else minecraft, 'java': f'>={java}',
                            'fabricloader': '>=' + spec['loader']}}
    manifest = f"Fabric-Mapping-Namespace: {spec['namespace']}\nFabric-Minecraft-Version: {spec['target']}\n\n"
    mixin = {'required': True, 'compatibilityLevel': f'JAVA_{java}', 'injectors': {'defaultRequire': 1},
             'package': 'tech.rolly.thirdpersonreadablemaps.mixin', 'client': spec['mixins']}
    target = (b'net/minecraft/class_example' if spec['namespace'] == 'intermediary' else
              b'net/minecraft/client/renderer/entity/layers/ItemInHandLayer')
    klass = b'\xca\xfe\xba\xbe\x00\x00' + (java + 44).to_bytes(2, 'big') + target
    return zipped([('fabric.mod.json', json_bytes(metadata)), ('META-INF/MANIFEST.MF', manifest.encode('ascii')),
                   ('thirdpersonreadablemaps.mixins.json', json_bytes(mixin)), ('LICENSE', b'synthetic fixture'),
                   *[(release.MIXIN_DIR + name + '.class', klass) for name in spec['mixins']]])


class CandidateRehearsalInputTests(unittest.TestCase):
    @staticmethod
    def coordinator(source, objects, extra=None):
        files = {name: (ROOT / name).read_bytes() for name in contract.CODE}
        files.update(extra or {})
        for name, data in files.items():
            dest = source / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        git = ['git', '-C', str(source)]
        subprocess.run([*git, 'init', '-q', '--template='], check=True, capture_output=True)
        subprocess.run([*git, '-c', 'core.autocrlf=false', 'add', '.'], check=True, capture_output=True)
        subprocess.run([*git, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@invalid.test',
                        '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Synthetic source'], check=True)
        commit, tree = runner.snapshot(source)
        objects[f'objects/{commit}.commit'] = subprocess.check_output([*git, 'cat-file', 'commit', commit])
        for oid in {tree, *subprocess.check_output([*git, 'ls-tree', '-rtd', '--object-only', tree]).decode().split()}:
            objects[f'objects/{oid}.tree'] = subprocess.check_output([*git, 'cat-file', 'tree', oid])
        return {'commit': commit, 'tree': tree, 'files': {name: sha256(data) for name, data in files.items()}}

    @classmethod
    def setUpClass(cls):
        cls.workspace = TemporaryDirectory()
        cls.addClassCleanup(cls.workspace.cleanup)
        cls.root = Path(cls.workspace.name)
        cls.code = cls.root / 'source'
        cls.code.mkdir()
        cls.input = cls.root / 'originals'
        cls.input.mkdir()
        cls.config = json.loads((ROOT / contract.CONFIG).read_text())
        cls.objects = {}
        coordinator = cls.coordinator(cls.code, cls.objects)
        cls.jobs = {}
        cls.jars = {}
        rows = {}
        for index, (group, spec) in enumerate(sorted(cls.config['groups'].items()), start=1):
            token = f'{index:040x}'
            head = cls.product_commit(token, [], 'head')
            pr = None
            if group in contract.PULLS:
                base_tree = f'{index + 20:040x}'
                base = cls.product_commit(base_tree, [], 'base')
                older = cls.product_commit(base_tree, [], 'older head')
                pr = {'number': contract.PULLS[group], 'base_commit': base, 'base_tree': base_tree,
                      'event_merge_commit': cls.product_commit(base_tree, [base, older], 'reported merge'),
                      'checkout_merge_commit': cls.product_commit(token, [base, head], 'rerun')}
            product = {'ref': f'refs/heads/candidate/mc-{group}' if pr else f'refs/heads/mc/{group}',
                       'commit': head, 'tree': token, 'versions': spec['minecraft'], 'pull_request': pr,
                       'builds': {}, 'integration': {} if pr else None}
            jar = synthetic_jar(spec)
            name = release.archive_name('1.0.0', group)
            cls.jars[group] = jar
            for variant, platform in enumerate(contract.PLATFORMS):
                run_id = index * 1000 if pr else index * 1000 + variant
                job_id = index * 100 + variant * 10
                job = cls.job(product, platform, 'product-head' if pr else 'maintenance-push', run_id, job_id)
                if group == '1.21.9-1.21.10' and platform == 'windows':
                    job['run_attempt'] = 1
                job['wrapper_verified'] = True
                job['api_versions'] = spec['minecraft']
                artifact_id = job_id + 5000
                if group == '26.3':
                    members = {key: b'fixture' for key in contract.DIAGNOSTICS_26_3}
                    if platform == 'linux':
                        members['wrapper-preflight.log'] = b'wrapper verified'
                    members['built-jars/' + name] = jar
                    boundary = json_bytes({'source_commit': head, 'source_tree': token,
                                           'files': ['synthetic input']})
                    members['source-before.json'] = members['source-after.json'] = boundary
                    phases = ['ordinary-build', 'supported-apis']
                    if platform == 'linux':
                        phases.append('wrapper-preflight')
                    members['maintenance.json'] = json_bytes({
                        'schema': 1, 'source_commit': head, 'source_tree': token, 'source_ref': job['event_ref'],
                        'workflow_event': 'push', 'run_id': str(run_id), 'run_attempt': '2',
                        'ordinary_validation_passed': True, 'api_phase_complete': True, 'source_boundaries_equal': True,
                        'publication_ready': False,
                        'commands': [{'name': phase, 'exit': 0, 'log_sha256': sha256(members[phase + '.log'])}
                                     for phase in phases],
                        'built_jars': [{'name': name, 'bytes': len(jar), 'sha256': sha256(jar)}],
                    })
                else:
                    members = {'selected-artifact.jar' if pr else name: jar}
                raw = zipped(members.items())
                cls.objects[f'artifacts/{artifact_id}.zip'] = raw
                job['archive'] = {'id': artifact_id, 'sha256': sha256(raw), 'jar_sha256': sha256(jar)}
                if pr:
                    report_files = {'mod-jar.txt': sha256(b'jar report'),
                                    'mixin-target.txt': sha256(b'mixin report')}
                    source_files = {'build.gradle': sha256(b'synthetic')}
                    inventory = json.dumps({'files': source_files, 'executable': []},
                                           sort_keys=True, separators=(',', ':')).encode('ascii')
                    manifest = sha256(inventory)
                    attempt = 'a' * 32
                    receipt = json_bytes({'schema': 2, 'attempt_id': attempt,
                                          'status': 'local-code-validation-passed', 'release_authorized': False,
                                          'security_or_game_acceptance': False,
                                          'source': {'files_sha256': source_files, 'executable': [],
                                                     'manifest_sha256': manifest},
                                          'required_positive_reports': report_files,
                                          'files_sha256': {f'files/libs/{name}': sha256(jar), **{
                                              f'files/reports/verification/{n}': d for n, d in report_files.items()}}})
                    cls.objects[f'receipts/{job_id}.json'] = receipt
                    job['receipt'] = {'attempt_id': attempt, 'sha256': sha256(receipt),
                                      'source_manifest_sha256': manifest}
                    job['cleanup'] = 'ArtifactCleanupUnconfirmed'
                    integration = cls.job(product, platform, 'pr-integration', run_id, job_id + 1)
                    cls.witness(integration, product)
                    product['integration'][platform] = integration
                else:
                    job['receipt'] = 'not-produced'
                cls.witness(job, product)
                product['builds'][platform] = job
            rows[group] = product
        cls.manifest = {'schema': 2, 'repository': contract.REPOSITORY, 'candidate': True, 'authorizes_release': False,
                        'version': '1.0.0', 'coordinator': coordinator,
                        'groups': rows}
        cls.digest = sha256(json_bytes(cls.manifest))
        for name, data in {**cls.objects, 'inputs.json': json_bytes(cls.manifest)}.items():
            path = cls.input / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    @classmethod
    def product_commit(cls, tree, parents, message, store=None):
        raw = ('tree ' + tree + '\n' + ''.join(f'parent {sha}\n' for sha in parents)
               + 'author Fixture <fixture@invalid.test> 0 +0000\n'
                 'committer Fixture <fixture@invalid.test> 0 +0000\n\n' + message + '\n').encode('ascii')
        sha = contract.git_id(b'commit', raw)
        (cls.objects if store is None else store)[f'objects/{sha}.commit'] = raw
        return sha

    @staticmethod
    def job(product, platform, role, run, job):
        pr = product['pull_request']
        return {'role': role, 'platform': platform, 'run_id': run, 'run_attempt': 2, 'job_id': job,
                'event': 'pull_request' if pr else 'push',
                'event_ref': f'refs/pull/{pr["number"]}/merge' if pr else product['ref'],
                'run_head': product['commit'], 'checkout_tree': product['tree'], 'conclusion': 'success',
                'checkout_commit': pr['checkout_merge_commit'] if role == 'pr-integration' else product['commit'],
                'archive': None, 'receipt': None, 'wrapper_verified': False, 'api_versions': [],
                'cleanup': 'not-reported'}

    @classmethod
    def witness(cls, job, product, store=None):
        observed = {k: job[k] for k in ('role', 'platform', 'event', 'event_ref', 'run_id', 'run_attempt', 'job_id',
                                        'run_head', 'conclusion')}
        integration = None
        if job['role'] == 'pr-integration':
            integration = {**product['pull_request'], 'head_commit': product['commit'], 'head_tree': product['tree'],
                           'head_build_result': 'success', 'result': 'head-tree-equivalent'}
        log = json_bytes({'url': f'https://github.com/{contract.REPOSITORY}/actions/runs/{job["run_id"]}/job/{job["job_id"]}',
                          'observation': observed, 'setup': 'retained-job-log-extracts', 'detail': 'synthetic fixture',
                          'source': {k: job[k] for k in ('checkout_commit', 'checkout_tree')},
                          'steps': {k: job[k] for k in ('api_versions', 'wrapper_verified', 'archive', 'receipt', 'cleanup')},
                          'integration': integration})
        target = cls.objects if store is None else store
        target[f'jobs/{job["job_id"]}.json'] = log
        job['log_sha256'] = sha256(log)

    def verify(self, manifest=None, files=None, reader=None):
        raw = json_bytes(self.manifest if manifest is None else manifest)
        return contract.input_inventory(raw, sha256(raw), self.config,
                                        (self.objects if files is None else files).__getitem__,
                                        reader or (lambda path: (self.code / path).read_bytes()))

    def integrated_fixture(self, root, *, conclusion='success'):
        path = 'docs/version-consistency-1.0.0/current-validation/test/hosted.json'
        inputs = dict(copy.deepcopy(self.manifest), schema=3, hosted_record=path)
        files = dict(self.objects)
        heads, pushes = {}, {}
        sample = inputs['groups']['1.14-1.14.4']['builds']['linux']['job_id']
        for number, (group, product) in enumerate(inputs['groups'].items(), 1):
            tree, head = product['tree'], product['commit']
            base = self.product_commit(f'{number + 40:040x}', [], 'base', files)
            commit = self.product_commit(tree, [base, head], 'integrated', files)
            branch = 'mc/' + group
            heads[group] = dict(branch=branch, integrated_pr=number, previous_selected_head=base,
                                integrated_pr_head=head, new_head=commit, new_tree=tree)
            product.update(ref='refs/heads/' + branch, commit=commit, pull_request=None, integration=None)
            run = number * 1000
            checks = {}
            pushes[group] = dict(pr=number, branch=branch, event='push', workflow='.github/workflows/ci.yml',
                                 status='completed', conclusion=conclusion if group == '26.3' else 'success',
                                 coverage='full push CI', head_sha=commit, merge_sha=commit, head_tree=tree,
                                 merge_tree=tree, base_sha=base, run_id=run, run_attempt=2, checks=checks)
            jar, name = self.jars[group], release.archive_name('1.0.0', group)
            for platform, runner_os in zip(contract.PLATFORMS, ('ubuntu-latest', 'windows-latest')):
                job = product['builds'][platform]
                job.update(role='integrated-push', event='push', event_ref=product['ref'], run_id=run,
                           run_attempt=2, run_head=commit, checkout_commit=commit, cleanup='ArtifactCleanupUnconfirmed')
                archive_id = job['archive']['id']
                archive = zipped([('selected-artifact.jar', jar)])
                files[f'artifacts/{archive_id}.zip'] = archive
                job['archive']['sha256'] = sha256(archive)
                receipt = json.loads(files[f'receipts/{sample}.json'])
                receipt['attempt_id'] = f'{job["job_id"]:032x}'
                source = receipt['source']
                source['executable'] = {path: False for path in source['files_sha256']}
                inventory = {'files': source['files_sha256'], 'executable': source['executable']}
                source['manifest_sha256'] = sha256(json.dumps(inventory, sort_keys=True, separators=(',', ':')).encode())
                payload = receipt['files_sha256']
                del payload[next(key for key in payload if key.endswith('.jar'))]
                payload['files/libs/' + name] = sha256(jar)
                raw = json_bytes(receipt)
                files[f'receipts/{job["job_id"]}.json'] = raw
                job['receipt'] = dict(attempt_id=receipt['attempt_id'], sha256=sha256(raw),
                                      source_manifest_sha256=receipt['source']['manifest_sha256'])
                self.witness(job, product, files)
                checks[runner_os] = dict(name=f'Build ({runner_os})', job_id=job['job_id'], run_attempt=2,
                    url=f'https://github.com/{contract.REPOSITORY}/actions/runs/{run}/job/{job["job_id"]}',
                    artifact_filename=name, reports_sha256=receipt['required_positive_reports'],
                    conclusion='SUCCESS', checkout_merge_sha=commit, archive_and_jar_verified=True,
                    archive=dict(id=archive_id, digest='sha256:' + sha256(archive)), archive_sha256=sha256(archive),
                    artifact_sha256=sha256(jar), receipt_sha256=sha256(raw), validation_attempt=receipt['attempt_id'],
                    temporary_name_reclamation=['ArtifactCleanupUnconfirmed'])
        inputs['coordinator'] = self.coordinator(root, files, {
            contract.HEADS: json_bytes({'groups': heads}), path: json_bytes({'groups': pushes})})
        return inputs, files

    def test_integrated_pushes_require_committed_heads_and_cross_platform_receipts(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs, files = self.integrated_fixture(root)

            def read(name):
                return (root / name).read_bytes()

            checked, jars = self.verify(inputs, files, read)
            self.assertEqual(jars, self.jars)
            self.assertFalse(checked['authorizes_release'])
            plan = runner.candidate_plan(checked, '2026-12-31T00:00:00+00:00')
            self.assertEqual({g: entry.get('artifact_sha256') for g, entry in plan['groups'].items()},
                             {g: sha256(jar) for g, jar in jars.items()})
            for path in (contract.HEADS, inputs['hosted_record']):
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'coordinator code changed'):
                    self.verify(inputs, files, lambda name: read(name) + (b'\n' if name == path else b''))
            # Even rehashed job excerpts must agree with the reviewed push.
            for group in ('1.14-1.14.4', '1.21.11', '26.1-26.2', '26.3'):
                for field, value, reason in (
                        ('run_attempt', 1, 'integrated job'), ('run_id', 999, 'integrated job'),
                        ('event', 'pull_request', 'workflow event'), ('api_versions', [], 'API evidence'),
                        ('receipt', 'not-produced', 'receipt'), ('cleanup', 'confirmed', 'cleanup result')):
                    changed = copy.deepcopy(inputs)
                    product = changed['groups'][group]
                    job = product['builds']['windows']
                    job[field] = value
                    updated = dict(files)
                    self.witness(job, product, updated)
                    with self.subTest(group=group, field=field), self.assertRaisesRegex(ValueError, reason):
                        self.verify(changed, updated, read)
            for field, value in (('pull_request', {}), ('integration', {}), ('ref', 'refs/heads/main')):
                changed = copy.deepcopy(inputs)
                changed['groups']['26.3'][field] = value
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'full integrated product push'):
                    self.verify(changed, files, read)
            with self.assertRaises(ValueError):
                self.verify(dict(inputs, schema=2), files, read)
            with self.assertRaises(ValueError):
                self.verify(dict(self.manifest, schema=3), files, read)

    def test_retained_attempts_preserve_the_original_push_observations(self):
        directory = ROOT / 'docs/version-consistency-1.0.0/current-validation'
        original = directory / 'owner-integrated-2026-12-27/hosted.json'
        record = json.loads((directory / 'push-attempts-2026-12-27/hosted.json').read_bytes())
        self.assertEqual(record['previous_record']['path'], original.relative_to(ROOT).as_posix())
        self.assertEqual(record['previous_record']['sha256'], sha256(original.read_bytes()))
        for group, attempt in record['groups'].items():
            with self.subTest(group=group):
                self.assertEqual(attempt.pop('status'), 'completed')
                self.assertEqual(attempt.pop('conclusion'), 'success')
                self.assertEqual(attempt['coverage'], 'bounded maintenance' if group == '26.3' else 'full push CI')
        self.assertEqual(record['groups'], json.loads(original.read_bytes())['groups'])

    def test_successful_builds_do_not_qualify_a_failed_push_attempt(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # A sibling job, such as the dependency graph, failed after both builds passed.
            inputs, files = self.integrated_fixture(root, conclusion='failure')
            push = json.loads((root / inputs['hosted_record']).read_bytes())['groups']['26.3']
            self.assertEqual({name: job['conclusion'] for name, job in push['checks'].items()},
                             {'ubuntu-latest': 'SUCCESS', 'windows-latest': 'SUCCESS'})
            with self.assertRaisesRegex(ValueError, '26.3: successful completed push attempt required'):
                self.verify(inputs, files, lambda path: (root / path).read_bytes())

    def test_integrated_push_cannot_substitute_a_bounded_run_or_another_checkout(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            inputs, files = self.integrated_fixture(root)
            group = '26.3'
            product = inputs['groups'][group]
            head = json.loads((root / contract.HEADS).read_bytes())['groups'][group]
            push = json.loads((root / inputs['hosted_record']).read_bytes())['groups'][group]

            def check(record):
                return contract.validate_group(group, product, self.config['groups'][group], '1.0.0', set(),
                    files.__getitem__, lambda oid: files[f'objects/{oid}.commit'], integrated=(head, record))

            for field, value in (('status', 'in_progress'), ('status', None),
                                 ('conclusion', None), ('conclusion', 'cancelled'), ('conclusion', 'skipped')):
                with self.subTest(field=field, value=value), self.assertRaisesRegex(
                        ValueError, 'successful completed push attempt required'):
                    check(dict(push, **{field: value}))
            for field in ('status', 'conclusion'):
                with self.subTest(missing=field), self.assertRaisesRegex(
                        ValueError, 'successful completed push attempt required'):
                    check({k: v for k, v in push.items() if k != field})
            for field, value in (('workflow', '.github/workflows/maintenance-validation.yml'),
                                 ('coverage', 'bounded maintenance'), ('event', 'pull_request'),
                                 ('base_sha', 'f' * 40), ('head_tree', 'f' * 40)):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    check(dict(push, **{field: value}))
            for field, value in (('archive_sha256', 'a' * 64), ('receipt_sha256', 'b' * 64),
                                 ('conclusion', 'FAILURE'), ('reports_sha256', {})):
                changed = copy.deepcopy(push)
                changed['checks']['windows-latest'][field] = value
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'integrated job'):
                    check(changed)

            # A consistent local receipt still cannot describe different checkout bytes.
            job = product['builds']['windows']
            path = f'receipts/{job["job_id"]}.json'
            receipt = json.loads(files[path])
            source = receipt['source']
            source['files_sha256']['build.gradle'] = sha256(b'changed')
            inventory = {'files': source['files_sha256'], 'executable': source['executable']}
            source['manifest_sha256'] = sha256(json.dumps(inventory, sort_keys=True, separators=(',', ':')).encode())
            files[path] = json_bytes(receipt)
            job['receipt'].update(sha256=sha256(files[path]), source_manifest_sha256=source['manifest_sha256'])
            push['checks']['windows-latest']['receipt_sha256'] = job['receipt']['sha256']
            self.witness(job, product, files)
            with self.assertRaisesRegex(ValueError, 'platform sources differ'):
                check(push)

    def test_integrated_replay_rejects_jar_drift_before_recording_success(self):
        code = self.root / 'integrated-source'
        inputs, files = self.integrated_fixture(code)
        originals = self.root / 'integrated-inputs'
        raw = json_bytes(inputs)
        for name, data in {**files, 'inputs.json': raw}.items():
            path = originals / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        group = '1.14-1.14.4'
        filename = release.archive_name(inputs['version'], group)
        aggregate = release.aggregate

        def change_staged_jar(cfg, plan, artifacts, *args, **kwargs):
            path = artifacts / group / filename
            with ZipFile(path, 'a') as jar:
                jar.comment = b'changed after input verification'
            digest = release.inspect_jar(path, inputs['version'], group, cfg['groups'][group])
            self.assertNotEqual(digest, sha256(self.jars[group]))
            aggregate(cfg, plan, artifacts, *args, **kwargs)

        destination = self.root / 'integrated-drift'
        with patch.object(release, 'aggregate', change_staged_jar), redirect_stdout(StringIO()), \
                self.assertRaisesRegex(ValueError, 'built JAR differs from the plan artifact pin'):
            runner.run(originals, sha256(raw), destination, root=code)
        self.assertFalse((destination / 'bundle' / filename).exists())
        self.assertFalse((destination / 'record.json').exists())

        # The original pair of verified archives must still assemble.
        intact = self.root / 'integrated-intact'
        with redirect_stdout(StringIO()):
            record = runner.run(originals, sha256(raw), intact, root=code)
        self.assertFalse(record['authorizes_release'])
        self.assertEqual((intact / 'bundle' / filename).read_bytes(), self.jars[group])

    def test_full_replay_passes_current_source_consistency(self):
        destination = self.root / 'replayed'
        with redirect_stdout(StringIO()):
            result = runner.run(self.input, self.digest, destination, root=self.code)
        self.assertFalse(result['authorizes_release'])
        self.assertEqual(result['input_sha256'], self.digest)
        legacy_plan = json.loads((destination / 'candidate-plan.json').read_bytes())
        self.assertTrue(all('artifact_sha256' not in e for e in legacy_plan['groups'].values()))
        self.assertEqual(result['coordinator_commit'], self.manifest['coordinator']['commit'])
        selection = {'state': 'observed', 'record': 'replayed/record.json', 'input_sha256': self.digest,
                     'record_sha256': sha256((destination / 'record.json').read_bytes())}
        heads, versions, rows = {}, {}, {}
        cfg = self.config['groups']
        for group, product in self.manifest['groups'].items():
            heads[group] = {'branch': product['ref'][len('refs/heads/'):], 'new_head': product['commit'],
                            'namespace': cfg[group]['namespace']}
            versions[group] = product['versions']
            rows[group] = {'source_commit': product['commit'],
                           'build': {'state': 'observed', 'artifact_sha256': sha256(self.jars[group])}}

        def read(path):
            return ((self.root if path.startswith('replayed/') else self.code) / path).read_bytes()

        runner.validate_rehearsal_v2(selection, heads, versions, rows, '1.0.0', read)
        # Retain byte-exact signed Git objects, receipts and binary outputs in
        # a single archive. No missing member can fall back to a loose file.
        payload = {p.relative_to(destination).as_posix(): p.read_bytes()
                   for p in destination.rglob('*') if p.is_file() and p != destination / 'record.json'}
        packed = destination / 'payload.zip'

        def validate_archive(contents, digest=None):
            raw = zipped(contents)
            packed.write_bytes(raw)
            receipt = dict(selection, payload_sha256=digest or sha256(raw))
            runner.validate_rehearsal_v2(receipt, heads, versions, rows, '1.0.0', read)

        validate_archive(payload.items())
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            validate_archive(payload.items(), 'b' * 64)
        with self.assertRaisesRegex(ValueError, 'missing rehearsal member'):
            validate_archive([(k, v) for k, v in payload.items() if k != 'input/inputs.json'])
        for unexpected in ('../record.json', 'record.json', 'unused'):
            with self.subTest(unexpected=unexpected), self.assertRaisesRegex(ValueError, 'unused rehearsal'):
                validate_archive([*payload.items(), (unexpected, b'other')])
        with warnings.catch_warnings(), self.assertRaisesRegex(ValueError, 'duplicate ZIP members'):
            warnings.simplefilter('ignore', UserWarning)
            validate_archive([*payload.items(), ('rehearsal.log', b'other')])
        with self.assertRaisesRegex(ValueError, 'checksum list differs'):
            validate_archive({**payload, 'bundle/SHA256SUMS': b'other'}.items())
        with self.assertRaisesRegex(ValueError, 'coordinator code changed'):
            receipt = dict(selection, payload_sha256=sha256(packed.read_bytes()))
            runner.validate_rehearsal_v2(receipt, heads, versions, rows, '1.0.0',
                                         lambda p: b'changed' if p == 'scripts/release.py' else read(p))
        checksums = destination / 'bundle' / 'SHA256SUMS'
        original = checksums.read_bytes()
        lf = original.replace(b'\r\n', b'\n')
        for exact in (lf, lf.replace(b'\n', b'\r\n')):
            checksums.write_bytes(exact)
            runner.validate_rehearsal_v2(selection, heads, versions, rows, '1.0.0', read)
        checksums.write_bytes(lf.replace(b'\n', b'\r\n', 1))
        with self.assertRaisesRegex(ValueError, 'candidate checksum list differs'):
            runner.validate_rehearsal_v2(selection, heads, versions, rows, '1.0.0', read)
        checksums.write_bytes(original)
        with self.assertRaisesRegex(ValueError, 'coordinator code changed'):
            runner.validate_rehearsal_v2(selection, heads, versions, rows, '1.0.0',
                                         lambda path: b'updated' if path == '.github/workflows/release.yml' else read(path))
        heads['26.3']['new_head'] = 'f' * 40
        with self.assertRaisesRegex(ValueError, 'selected build is stale'):
            runner.validate_rehearsal_v2(selection, heads, versions, rows, '1.0.0', read)
        with self.assertRaisesRegex(ValueError, 'already exists'):
            runner.run(self.input, self.digest, destination, root=self.code)

    def test_output_must_be_new_and_outside_checkout_and_inputs(self):
        for path in (self.input / 'unwanted', self.code / 'unwanted', self.input):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'output must be isolated'):
                runner.run(self.input, self.digest, path, root=self.code)
        with self.assertRaisesRegex(ValueError, 'input manifest: SHA-256 mismatch'):
            runner.run(self.input, '1' * 64, self.root / 'wrong-pin', root=self.code)
        self.assertFalse((self.root / 'wrong-pin').exists())

    def test_unreported_current_rehearsal_fails_strict_readiness(self):
        groups = {'26.3': {'source_commit': 'a' * 40, 'build': {'state': 'pending'}, 'static': {'state': 'pending'},
                           'runtime': {'state': 'pending'}, 'security': {'state': 'pending'}}}
        evidence = {'schema': 1, 'scope': 'candidate', 'authorizes_release': False, 'mod_version': '1.0.0',
                    'groups': groups, 'candidate_rehearsal': {'state': 'pending'}}
        selections = {'docs/version-consistency-1.0.0/current-heads.json': {'groups': {'26.3': {'new_head': 'a' * 40}}},
                      'docs/legacy-candidate-evidence.json': {'groups': {}},
                      'release/maintenance-targets.json': {'groups': {'26.3': {'minecraft': ['26.3']}}},
                      'release/current-version.json': {'version': '1.0.0'},
                      'docs/version-consistency-1.0.0/current-evidence.json': evidence}
        output = StringIO()
        with patch.object(current, 'read', selections.__getitem__), redirect_stdout(output), redirect_stderr(StringIO()):
            with patch.object(sys, 'argv', ['validate_current_evidence.py']):
                self.assertEqual(current.main(), 0)
            with patch.object(sys, 'argv', ['validate_current_evidence.py', '--require-complete']):
                self.assertEqual(current.main(), 1)
        self.assertIn('PENDING:', output.getvalue())
        self.assertIn('candidate rehearsal', output.getvalue())

    def test_replay_does_not_certify_output_if_coordinator_changes_during_assembly(self):
        destination = self.root / 'source-drift'
        aggregate = release.aggregate
        coordinator = self.manifest['coordinator']
        original_identity = (coordinator['commit'], coordinator['tree'])
        for drift, message in (
            ('code', 'coordinator code changed during rehearsal'),
            ('commit', 'coordinator commit/tree changed during rehearsal'),
        ):
            with self.subTest(drift=drift):
                output = destination / drift
                destination.mkdir(exist_ok=True)
                source = self.code / contract.CONFIG
                original = source.read_bytes()
                final_identity = original_identity if drift == 'code' else ('f' * 40, coordinator['tree'])

                def aggregate_with_drift(*args, **kwargs):
                    aggregate(*args, **kwargs)
                    if drift == 'code':
                        source.write_bytes(original + b'\n')

                with patch.object(runner, 'snapshot', side_effect=[original_identity, final_identity]), \
                        patch.object(release, 'aggregate', side_effect=aggregate_with_drift), \
                        redirect_stdout(StringIO()), self.assertRaisesRegex(ValueError, message):
                    try:
                        runner.run(self.input, self.digest, output, root=self.code)
                    finally:
                        source.write_bytes(original)
                self.assertTrue((output / 'bundle/release-manifest.json').is_file())
                self.assertFalse((output / 'record.json').exists())


    def test_missing_and_misattributed_job_or_receipt_cannot_pass(self):
        group = '1.21.9-1.21.10'
        for field, value, message in (
            ('event', 'push', 'workflow event mismatch'),
            ('checkout_commit', 'f' * 40, 'actual checkout mismatch'),
            ('log_sha256', 'f' * 64, 'retained job log'),
            ('receipt', None, 'receipt: invalid fields'),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, message):
                manifest = copy.deepcopy(self.manifest)
                product = manifest['groups'][group]
                job = product['builds']['linux']
                job[field] = value
                if field == 'receipt':
                    files = dict(self.objects)
                    self.witness(job, product, files)
                    self.verify(manifest, files)
                else:
                    self.verify(manifest)
        manifest = copy.deepcopy(self.manifest)
        files = dict(self.objects)
        product = manifest['groups'][group]
        job = product['integration']['linux']
        job['archive'] = product['builds']['linux']['archive']
        self.witness(job, product, files)
        with self.assertRaisesRegex(ValueError, 'cannot claim its JAR'):
            self.verify(manifest, files)
        job = self.manifest['groups'][group]['builds']['linux']
        files = {**self.objects, f'receipts/{job["job_id"]}.json': b'altered'}
        with self.assertRaisesRegex(ValueError, 'build receipt: SHA-256 mismatch'):
            self.verify(files=files)

    def test_omitted_group_version_and_tree_substitution_fail(self):
        manifest = copy.deepcopy(self.manifest)
        del manifest['groups']['26.3']
        with self.assertRaisesRegex(ValueError, 'cover all 13'):
            self.verify(manifest)
        manifest = copy.deepcopy(self.manifest)
        manifest['groups']['1.14-1.14.4']['versions'].pop()
        with self.assertRaisesRegex(ValueError, 'version inventory mismatch'):
            self.verify(manifest)
        manifest = copy.deepcopy(self.manifest)
        path = '.github/workflows/release.yml'
        manifest['coordinator']['files'][path] = sha256(b'forged')
        with self.assertRaisesRegex(ValueError, 'differs from committed source'):
            self.verify(manifest, reader=lambda name: b'forged' if name == path else (self.code / name).read_bytes())

    def test_rejects_bad_nested_archive_members_and_report(self):
        group = '26.3'
        job = copy.deepcopy(self.manifest['groups'][group]['builds']['linux'])
        good = self.objects[f'artifacts/{job["archive"]["id"]}.zip']
        canonical = 'built-jars/' + release.archive_name('1.0.0', group)
        with ZipFile(BytesIO(good)) as archive:
            entries = [(ent, archive.read(ent)) for ent in archive.namelist()]
        self.assertEqual(contract.product_archive(good, group, '1.0.0', job), self.jars[group])

        link = ZipInfo(canonical)
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with warnings.catch_warnings():
            warnings.filterwarnings('ignore', message='Duplicate name:')
            for label, changed, message in (
                ('root', zipped([(canonical.split('/')[1] if name == canonical else name, data)
                                 for name, data in entries]), 'unexpected'),
                ('duplicate', zipped(entries + [entries[-1]]), 'duplicate'),
                ('unrelated', zipped(entries + [('unrelated.txt', b'noise')]), 'unexpected'),
                ('alternate case', zipped([(name.upper() if name == canonical else name, data)
                                           for name, data in entries]), 'unexpected'),
                ('symlink', zipped([(link if name == canonical else name, data) for name, data in entries]),
                 'non-regular'),
                ('changed jar', zipped([(name, b'bad' if name == canonical else data)
                                        for name, data in entries]), 'selected JAR'),
                ('wrong event', zipped([(name, data.replace(b'"push"', b'"pull_request"')
                                         if name == 'maintenance.json' else data) for name, data in entries]),
                 'report source, run, event or phase mismatch'),
                ('bad CRC', good.replace(b'wrapper verified', b'wrapper corrupt!'), 'malformed ZIP'),
                ('invalid ZIP', b'Malformed', 'malformed ZIP'),
            ):
                with self.subTest(label=label), self.assertRaisesRegex(ValueError, message):
                    job['archive']['sha256'] = sha256(changed)
                    contract.product_archive(changed, group, '1.0.0', job)
        with self.assertRaisesRegex(ValueError, 'archive: SHA-256 mismatch'):
            contract.product_archive(good, group, '1.0.0', job)


if __name__ == '__main__':
    unittest.main()
