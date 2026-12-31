"""Offline verification of retained inputs for a non-publishing rehearsal."""
import hashlib
from io import BytesIO
import json
from pathlib import PurePosixPath
import re
import stat
from zipfile import BadZipFile, ZipFile
import zlib

from release import archive_name, require, unique_object

REPOSITORY = 'skyRolly/third-person-readable-maps'
CONFIG = 'docs/legacy-dry-run-1.0.0-2026-11-14/hierarchy-2026-11-15/candidate-compatibility.json'
CODE = frozenset({
    '.github/workflows/ci.yml', '.github/workflows/release.yml',
    'scripts/release.py', 'scripts/release_github.py', 'scripts/verify_gradle_wrapper.py',
    'scripts/audit_gradle_tool.py', 'scripts/authorize_release.py',
    'scripts/validate_current_evidence.py', 'scripts/rehearsal_inputs.py',
    'scripts/run_candidate_rehearsal.py', 'scripts/verification_io.py',
    'release/current-version.json', 'release/minecraft-runtime-requirements.json', CONFIG,
})
PLATFORMS = ('linux', 'windows')
HEADS = 'docs/version-consistency-1.0.0/current-heads.json'
PULLS = {'1.21.9-1.21.10': 13, '1.21.4-1.21.8': 14, '1.21.2-1.21.3': 16,
         '1.21-1.21.1': 17, '1.20.5-1.20.6': 18, '1.19.4-1.20.4': 19,
         '1.17-1.19.2': 20, '1.15-1.16.5': 21, '1.19.3': 22, '1.14-1.14.4': 23}
MAINTENANCE = frozenset({'1.21.11', '26.1-26.2', '26.3'})
DIAGNOSTICS_26_3 = frozenset({
    'clone-actual-checkout.log', 'checkout-actual-source.log', 'enable-long-paths.log',
    'maintenance-context-tests.log', 'maintenance.json', 'ordinary-build.log',
    'selected-regressions.json', 'selected-regressions.log', 'set-checkout-policy.log',
    'source-after.json', 'source-after.log', 'source-before.json', 'source-before.log',
    'supported-apis.log',
})
MAX_BLOB = 50_000_000


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode('ascii')


def decode(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)


def object_fields(value, fields, label):
    require(type(value) is dict and set(value) == set(fields.split()), f'{label}: invalid fields')


def hex_id(value, size, label):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{' + str(size) + '}', value)
            and value != '0' * size, f'{label}: invalid identity')


def positive_id(value, label):
    require(type(value) is int and value > 0, f'{label}: invalid positive ID')


def verified(raw, digest, label):
    hex_id(digest, 64, label)
    require(len(raw) <= MAX_BLOB, f'{label}: exceeds verification limit')
    require(sha256(raw) == digest, f'{label}: SHA-256 mismatch')
    return raw


def zip_members(raw, names, label):
    """Read every expected member once. Accept only regular files and exact names."""
    return read_zip(raw, label, expected=set(names))


def read_zip(raw, label, *, expected):
    """A replay package derives its exact member set during validation."""
    try:
        with ZipFile(BytesIO(raw)) as archive:
            entries = archive.infolist()
            names = {entry.filename for entry in entries}
            require(len(entries) == len(names) and (expected is None or names == expected),
                    f'{label}: unexpected or duplicate ZIP members')
            require(all(entry.orig_filename == entry.filename and not entry.is_dir()
                        and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG)
                        and not entry.flag_bits & 1 for entry in entries),
                    f'{label}: ZIP contains non-regular or encrypted members')
            require(sum(entry.file_size for entry in entries) <= MAX_BLOB, f'{label}: ZIP exceeds verification limit')
            return {entry.filename: archive.read(entry) for entry in entries}
    except (BadZipFile, NotImplementedError, OSError, RuntimeError, EOFError, zlib.error) as exc:
        raise ValueError(f'{label}: malformed ZIP') from exc


def product_archive(raw, group, version, job):
    """Validate the original outer archive and return its immutable JAR bytes."""
    archive = job['archive']
    verified(raw, archive['sha256'], f'{group}: artifact archive')
    name = archive_name(version, group)
    role = job['role']
    if role == 'maintenance-push' and group == '26.3':
        member = 'built-jars/' + name
        members = DIAGNOSTICS_26_3 | {member}
        if job['platform'] == 'linux':
            members |= {'wrapper-preflight.log'}
    elif role in ('product-head', 'integrated-push'):
        member = 'selected-artifact.jar'
        members = {member}
    else:
        member = name
        members = {member}
    files = zip_members(raw, members, f'{group} {job["platform"]}')
    jar = verified(files[member], archive['jar_sha256'], f'{group}: selected JAR')
    if role == 'maintenance-push' and group == '26.3':
        maintenance_report(files, name, jar, job)
    return jar


def maintenance_report(files, name, jar, job):
    report = decode(files['maintenance.json'])
    require(report['schema'] == 1 and report['source_commit'] == job['checkout_commit']
            and report['source_tree'] == job['checkout_tree'] and report['source_ref'] == job['event_ref']
            and report['workflow_event'] == 'push' and report['run_id'] == str(job['run_id'])
            and report['run_attempt'] == str(job['run_attempt']) and report['ordinary_validation_passed'] is True
            and report['api_phase_complete'] is True and report['source_boundaries_equal'] is True
            and report['publication_ready'] is False,
            '26.3: maintenance report source, run, event or phase mismatch')
    require(report['built_jars'] == [{'name': name, 'bytes': len(jar), 'sha256': sha256(jar)}],
            '26.3: maintenance report JAR mismatch')
    before = decode(files['source-before.json'])
    require(files['source-before.json'] == files['source-after.json'] and before['files']
            and before['source_commit'] == job['checkout_commit'] and before['source_tree'] == job['checkout_tree'],
            '26.3: retained source boundaries differ')
    commands = {item['name']: item for item in report['commands']}
    required = {'ordinary-build', 'supported-apis'}
    if job['platform'] == 'linux':
        required.add('wrapper-preflight')
    require(len(commands) == len(report['commands']) and required <= set(commands),
            '26.3: maintenance phase inventory mismatch')
    for phase in required:
        require(type(commands[phase]['exit']) is int and commands[phase]['exit'] == 0,
                '26.3: maintenance phase failed: ' + phase)
        verified(files[phase + '.log'], commands[phase]['log_sha256'], '26.3: ' + phase)


def build_receipt(raw, job, name):
    record = job['receipt']
    receipt = decode(verified(raw, record['sha256'], 'build receipt'))
    require(receipt['schema'] == 2 and receipt['status'] == 'local-code-validation-passed'
            and receipt['release_authorized'] is False and receipt['security_or_game_acceptance'] is False
            and receipt['attempt_id'] == record['attempt_id'], 'build receipt identity or scope mismatch')
    source = receipt['source']
    source_manifest = {'files': source['files_sha256'], 'executable': source['executable']}
    canon = json.dumps(source_manifest, sort_keys=True, separators=(',', ':')).encode('ascii')
    require(sha256(canon) == source['manifest_sha256'] == record['source_manifest_sha256'],
            'build receipt source manifest mismatch')
    files = receipt['files_sha256']
    jar_path = 'files/libs/' + name
    require([path for path in files if path.lower().endswith('.jar')] == [jar_path]
            and files[jar_path] == job['archive']['jar_sha256'], 'build receipt JAR mismatch')
    reports = receipt['required_positive_reports']
    require(set(reports) == {'mod-jar.txt', 'mixin-target.txt'}
            and all(files.get('files/reports/verification/' + path) == digest
                    for path, digest in reports.items()), 'build receipt positive reports mismatch')
    for digest in (*files.values(), *source['files_sha256'].values()):
        hex_id(digest, 64, 'receipt file')
    return receipt


def git_id(kind, raw):
    return hashlib.sha1(kind + b' ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()


def commit_source(raw, commit):
    """Verify immutable Git bytes and recover the tree and original parent order."""
    hex_id(commit, 40, 'commit')
    require(commit == git_id(b'commit', raw), 'Git commit object identity mismatch')
    headers, sep, _ = raw.partition(b'\n\n')
    header = headers.splitlines()
    require(sep and header and header[0].startswith(b'tree '), 'invalid Git commit headers')
    tree = header[0][5:].decode('ascii')
    hex_id(tree, 40, 'Git tree')
    parents = [line[7:].decode('ascii') for line in header[1:] if line.startswith(b'parent ')]
    for parent in parents:
        hex_id(parent, 40, 'parent commit')
    return tree, parents


def tree_entries(raw, tree):
    require(git_id(b'tree', raw) == tree, 'coordinator Git tree object identity mismatch')
    entries = {}
    cursor = 0
    while cursor < len(raw):
        nul = raw.find(b'\0', cursor)
        require(nul >= cursor and nul + 21 <= len(raw), 'malformed coordinator Git tree')
        mode, sep, name = raw[cursor:nul].partition(b' ')
        require(sep and name and b'/' not in name and name not in entries, 'invalid coordinator Git tree entry')
        entries[name] = mode, raw[nul + 1:nul + 21].hex()
        cursor = nul + 21
    return entries


def validate_coordinator(coordinator, read_code, read_commit, read_tree, extra=()):
    object_fields(coordinator, 'commit tree files', 'coordinator')
    tree, _ = commit_source(read_commit(coordinator['commit']), coordinator['commit'])
    require(tree == coordinator['tree'], 'coordinator tree mismatch')
    require(type(coordinator['files']) is dict and set(coordinator['files']) == CODE.union(extra),
            'incomplete coordinator code inventory')
    trees = {}
    retained = {}
    for path, digest in coordinator['files'].items():
        data = verified(read_code(path), digest, 'coordinator code changed: ' + path)
        mode, oid = b'40000', tree
        for component in PurePosixPath(path).parts:
            require(mode == b'40000', 'coordinator path is not a directory: ' + path)
            if oid not in trees:
                trees[oid] = tree_entries(read_tree(oid), oid)
            mode, oid = trees[oid].get(component.encode('ascii'), (None, None))
        require(mode in (b'100644', b'100755') and oid == git_id(b'blob', data),
                'coordinator file differs from committed source: ' + path)
        if path in extra:
            retained[path] = decode(data)
    return retained


def read_job(job, role, platform, product, seen, read, read_commit):
    object_fields(job, 'role platform event event_ref run_id run_attempt job_id run_head checkout_commit checkout_tree '
                  'conclusion log_sha256 api_versions wrapper_verified archive receipt cleanup', 'job')
    label = f'{role} {platform}'
    require(job['role'] == role and job['platform'] == platform and job['conclusion'] == 'success',
            f'{label}: role, platform or conclusion mismatch')
    for field in ('run_id', 'run_attempt', 'job_id'):
        positive_id(job[field], f'{label}: {field}')
    require(job['job_id'] not in seen, f'{label}: duplicate job ID')
    seen.add(job['job_id'])
    require(job['event'] == ('push' if role in ('maintenance-push', 'integrated-push') else 'pull_request'),
            f'{label}: workflow event mismatch')
    pr = product['pull_request']
    require(job['event_ref'] == (product['ref'] if pr is None else f'refs/pull/{pr["number"]}/merge')
            and job['run_head'] == product['commit'], f'{label}: event ref or run head mismatch')
    checkout = pr['checkout_merge_commit'] if role == 'pr-integration' else product['commit']
    tree, _ = commit_source(read_commit(checkout), checkout)
    require(job['checkout_commit'] == checkout and job['checkout_tree'] == tree,
            f'{label}: actual checkout mismatch')
    log = verified(read(f'jobs/{job["job_id"]}.json'), job['log_sha256'], f'{label}: retained job log')
    log = decode(log)
    object_fields(log, 'url observation setup steps source detail integration', f'{label}: log')
    require(log['url'] == f'https://github.com/{REPOSITORY}/actions/runs/{job["run_id"]}/job/{job["job_id"]}'
            and log['observation'] == {k: job[k] for k in ('role', 'platform', 'event', 'event_ref', 'run_id',
                                                          'run_attempt', 'job_id', 'run_head', 'conclusion')}
            and log['source'] == {'checkout_commit': checkout, 'checkout_tree': tree},
            f'{label}: job evidence identity mismatch')
    require(log['setup'] in ('retained-job-log', 'retained-job-log-extracts'), f'{label}: unknown log provenance')
    require(type(log['detail']) is str and log['detail'].strip(), f'{label}: empty original job excerpt')
    expected_integration = None
    if role == 'pr-integration':
        expected_integration = {**pr, 'head_commit': product['commit'], 'head_tree': product['tree'],
                                'head_build_result': 'success', 'result': 'head-tree-equivalent'}
    require(log['integration'] == expected_integration, f'{label}: integration observation mismatch')
    require(log['steps'] == {key: job[key] for key in ('api_versions', 'wrapper_verified', 'archive', 'receipt',
                                                     'cleanup')}, f'{label}: job observation mismatch')
    require(job['cleanup'] in ('confirmed', 'ArtifactCleanupUnconfirmed', 'not-reported'),
            f'{label}: unknown cleanup status')
    require(type(job['wrapper_verified']) is bool and type(job['api_versions']) is list,
            f'{label}: invalid ordinary validation status')


def integrated_push(group, head, push):
    """Validate the committed push identity before checking individual receipts."""
    branch = 'mc/' + group
    require(push['branch'] == head['branch'] == branch and
            push['workflow'] == '.github/workflows/ci.yml' and push['event'] == 'push' and
            push['coverage'] == 'full push CI' and set(push['checks']) == {'ubuntu-latest', 'windows-latest'},
            f'{group}: full integrated product push required')
    positive_id(head['integrated_pr'], 'integrated PR')
    positive_id(push['pr'], 'push PR')
    positive_id(push['run_id'], 'push run')
    positive_id(push['run_attempt'], 'push attempt')
    require(push.get('status') == 'completed' and push.get('conclusion') == 'success',
            f'{group}: successful completed push attempt required')
    require(push['pr'] == head['integrated_pr'] and
            head['new_head'] == push['head_sha'] == push['merge_sha'] and
            head['new_tree'] == push['head_tree'] == push['merge_tree'] and
            push['base_sha'] == head['previous_selected_head'],
            f'{group}: integrated source or reviewed tree mismatch')
    for runner, item in push['checks'].items():
        for number in (item['job_id'], item['run_attempt'], item['archive']['id']):
            positive_id(number, 'integrated build identity')
        url = f'https://github.com/{REPOSITORY}/actions/runs/{push["run_id"]}/job/{item["job_id"]}'
        require(item['name'] == f'Build ({runner})' and item['conclusion'] == 'SUCCESS' and
                item['run_attempt'] == push['run_attempt'] and item['url'] == url and
                item['checkout_merge_sha'] == head['new_head'] and item['archive_and_jar_verified'] is True and
                item['archive']['digest'] == 'sha256:' + item['archive_sha256'],
                f'{group} {runner}: integrated job or archive differs')
    linux, windows = push['checks']['ubuntu-latest'], push['checks']['windows-latest']
    require(linux['job_id'] != windows['job_id'] and linux['archive']['id'] != windows['archive']['id'],
            f'{group}: duplicate integrated job or archive')


def integrated_source(group, product, integrated, parents, read_commit):
    head, push = integrated
    require(product['pull_request'] is None and product['integration'] is None and
            product['ref'] == 'refs/heads/' + head['branch'],
            f'{group}: full integrated product push required')
    integrated_push(group, head, push)
    require(product['commit'] == head['new_head'] and product['tree'] == head['new_tree'] and
            parents == [head['previous_selected_head'], head['integrated_pr_head']] and
            commit_source(read_commit(parents[1]), parents[1])[0] == product['tree'],
            f'{group}: integrated source or reviewed tree mismatch')


def integrated_job(group, platform, job, push, proof, filename):
    runner = 'ubuntu-latest' if platform == 'linux' else 'windows-latest'
    check = push['checks'][runner]
    require(check['checkout_merge_sha'] == job['checkout_commit'] and check['job_id'] == job['job_id'] and
            push['run_id'] == job['run_id'] and push['run_attempt'] == check['run_attempt'] == job['run_attempt'] and
            check['artifact_filename'] == filename and check['archive']['id'] == job['archive']['id'] and
            check['archive_sha256'] == job['archive']['sha256'] and check['artifact_sha256'] == job['archive']['jar_sha256'] and
            check['reports_sha256'] == proof['required_positive_reports'] and
            check['receipt_sha256'] == job['receipt']['sha256'] and
            check['validation_attempt'] == job['receipt']['attempt_id'],
            f'{group} {platform}: integrated job, archive or receipt differs')
    cleanup = check['temporary_name_reclamation']
    require(type(cleanup) is list and set(cleanup) <= {'confirmed', 'ArtifactCleanupUnconfirmed'},
            f'{group} {platform}: invalid recorded cleanup')
    expected = ('ArtifactCleanupUnconfirmed' if 'ArtifactCleanupUnconfirmed' in cleanup
                else 'confirmed' if cleanup else 'not-reported')
    require(job['cleanup'] == expected, f'{group} {platform}: cleanup result changed')
    source = proof['source']
    modes = source['executable']
    require(type(modes) is dict and set(modes) == set(source['files_sha256']) and
            all(type(value) is bool for value in modes.values()), f'{group} {platform}: incomplete checkout modes')


def validate_group(group, product, spec, version, seen, read, read_commit, *, integrated=None):
    object_fields(product, 'ref commit tree versions pull_request builds integration', group)
    require(product['versions'] == spec['minecraft'], f'{group}: version inventory mismatch')
    tree, parents = commit_source(read_commit(product['commit']), product['commit'])
    require(tree == product['tree'], f'{group}: product tree mismatch')
    role = 'maintenance-push'
    pr = product['pull_request']
    if integrated is not None:
        integrated_source(group, product, integrated, parents, read_commit)
        role = 'integrated-push'
    elif group in PULLS:
        object_fields(pr, 'number base_commit base_tree event_merge_commit checkout_merge_commit', f'{group}: PR')
        require(pr['number'] == PULLS[group] and product['ref'] == f'refs/heads/candidate/mc-{group}',
                f'{group}: product PR or branch mismatch')
        # The webhook's merge_commit_sha is supplemental mergeability metadata.
        # GitHub can report an earlier head here. Only the actual checkout is
        # authorized to prove the ordered event base and head and equal tree.
        if pr['event_merge_commit'] is not None:
            hex_id(pr['event_merge_commit'], 40, f'{group}: reported merge SHA')
        base_tree, _ = commit_source(read_commit(pr['base_commit']), pr['base_commit'])
        require(base_tree == pr['base_tree'] and pr['base_commit'] != product['commit']
                and commit_source(read_commit(pr['checkout_merge_commit']), pr['checkout_merge_commit'])
                == (product['tree'], [pr['base_commit'], product['commit']]),
                f'{group}: PR merge source, parents or tree mismatch')
        role = 'product-head'
        object_fields(product['integration'], 'linux windows', f'{group}: PR integration')
    else:
        require(pr is None and product['integration'] is None and product['ref'] == f'refs/heads/mc/{group}',
                f'{group}: maintenance push is not a PR integration check')

    object_fields(product['builds'], 'linux windows', f'{group}: builds')
    jars = {}
    sources = {}
    for platform in PLATFORMS:
        job = product['builds'][platform]
        read_job(job, role, platform, product, seen, read, read_commit)
        require(job['wrapper_verified'] and
                (job['api_versions'] == spec['minecraft'] or
                 (role == 'product-head' and platform == 'windows' and job['api_versions'] == [])),
                f'{group} {platform}: missing wrapper or API evidence')
        archive = job['archive']
        object_fields(archive, 'id sha256 jar_sha256', f'{group}: artifact')
        positive_id(archive['id'], f'{group}: artifact ID')
        key = ('artifact', archive['id'])
        require(key not in seen, f'{group}: duplicate artifact ID')
        seen.add(key)
        jars[platform] = product_archive(read(f'artifacts/{archive["id"]}.zip'), group, version, job)
        if role in ('product-head', 'integrated-push'):
            receipt = job['receipt']
            object_fields(receipt, 'attempt_id sha256 source_manifest_sha256', f'{group}: receipt')
            require(isinstance(receipt['attempt_id'], str) and re.fullmatch('[0-9a-f]{32}', receipt['attempt_id']),
                    f'{group}: invalid build receipt attempt')
            proof = build_receipt(read(f'receipts/{job["job_id"]}.json'), job, archive_name(version, group))
            if role == 'integrated-push':
                integrated_job(group, platform, job, integrated[1], proof, archive_name(version, group))
                # The receipt binds executable flags per host. Compare checkout bytes across hosts.
                sources[platform] = proof['source']['files_sha256']
                continue
            integration = product['integration'][platform]
            read_job(integration, 'pr-integration', platform, product, seen, read, read_commit)
            require(integration['run_id'] == job['run_id'] and integration['run_attempt'] >= job['run_attempt']
                    and integration['archive'] is None and integration['receipt'] is None
                    and integration['api_versions'] == [] and integration['wrapper_verified'] is False,
                    f'{group}: integration must refer to the matching head build and cannot claim its JAR')
        else:
            require(job['receipt'] == 'not-produced', f'{group}: unknown maintenance receipt status')
    if integrated is not None:
        require(sources['linux'] and sources['linux'] == sources['windows'], f'{group}: platform sources differ')
    require(jars['linux'] == jars['windows'], f'{group}: platform JARs differ')
    return jars['linux']


def input_inventory(raw, digest, config, read, read_code):
    inputs = decode(verified(raw, digest, 'reviewed input manifest'))
    integrated = isinstance(inputs, dict) and inputs.get('schema') == 3
    fields = 'schema repository candidate authorizes_release version coordinator groups'
    object_fields(inputs, fields + (' hosted_record' if integrated else ''), 'inputs')
    require(type(inputs['schema']) is int and inputs['schema'] in (2, 3) and inputs['repository'] == REPOSITORY
            and inputs['candidate'] is True and inputs['authorizes_release'] is False, 'invalid rehearsal scope')
    version = inputs['version']
    require(version == decode(read_code('release/current-version.json'))['version'], 'coordinated version mismatch')

    def read_commit(sha):
        hex_id(sha, 40, 'commit path')
        return read(f'objects/{sha}.commit')

    extra = ()
    if integrated:
        record = inputs['hosted_record']
        require(isinstance(record, str) and re.fullmatch(
            r'docs/version-consistency-1\.0\.0/current-validation/[a-z0-9-]+/hosted\.json', record),
            'invalid integrated push record path')
        extra = (HEADS, record)
    retained = validate_coordinator(inputs['coordinator'], read_code, read_commit,
                                    lambda sha: read(f'objects/{sha}.tree'), extra)
    groups = config['groups']
    require(type(inputs['groups']) is dict and set(inputs['groups']) == set(groups) == PULLS.keys() | MAINTENANCE,
            'rehearsal must cover all 13 configured groups')
    versions = [v for spec in groups.values() for v in spec['minecraft']]
    require(len(versions) == len(set(versions)) == 48, 'rehearsal must cover all 48 configured versions')
    if integrated:
        heads, pushes = (retained[path]['groups'] for path in extra)
        require(set(heads) == set(pushes) == set(groups), 'integrated source inventory differs')
    seen = set()
    jars = {group: validate_group(group, inputs['groups'][group], spec, version, seen, read, read_commit,
                                  integrated=(heads[group], pushes[group]) if integrated else None)
            for group, spec in sorted(groups.items())}
    return inputs, jars


def under(prefix, name):
    """Resolve a canonical relative evidence path within a caller-selected root."""
    require(isinstance(name, str) and re.fullmatch(r'[a-zA-Z0-9_./-]+', name), 'invalid evidence path')
    path = PurePosixPath(name)
    require(not path.is_absolute() and '..' not in path.parts and path.as_posix() == name and name != '.',
            'non-canonical evidence path')
    return prefix / path
