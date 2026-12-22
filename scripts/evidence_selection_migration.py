"""Check the December 19 cut without bundling private build receipts."""
from contextlib import contextmanager
from io import BytesIO
from pathlib import PurePosixPath
from zipfile import BadZipFile, ZipFile

from audit_candidate_dependencies import candidate_matrix
from release import parse_manifest

from rehearsal_inputs import (
    CODE, CONFIG, MAX_BLOB, PULLS, commit_source, decode, object_fields, require,
    sha256, validate_coordinator, verified, zip_members,
)
from run_candidate_rehearsal import assembly_log, candidate_plan, validate_rehearsal_v2

DATA = 'docs/version-consistency-1.0.0/current-validation/selection-2026-12-19'
ORIGINAL_VALIDATOR = 'scripts/validate_current_evidence.py'
ADAPTER = 'scripts/evidence_selection_migration.py'
BASELINE = '386af3903e020a0a974d04a581c27fcca12eccf9'
REPLAY_COMMIT = 'eafaea45f3a5605384100cf5093157f0f2d2d355'
ARCHIVE_SHA256 = '0c86f8aa883f1c53e7e5a03b45dd3fb4802d173d5d7471e60f54e781c49c1958'
REPLAY_SHA256 = '6c0b19e065b4806b8035a9d6787b75c66c7fcc5b54d7e51f3bb039a2b145d7fb'
INPUT_SHA256 = '4116075686b4fcc80e631dde8d2d10608e1996a3943286d0e853691ef0821537'
PUBLIC_REPLAY_FILES = frozenset({
    'record.json', 'input/inputs.json', 'candidate-plan.json', 'bundle/release-manifest.json',
    'bundle/SHA256SUMS', 'rehearsal.log', 'original-validator.txt',
})
PREDECESSOR_SHA256 = {
    'predecessor-heads.json': '49e23765f2bbe912112cf18198b2d6b2933e479b2d3568b7bcd6a92fb676eb13',
    'predecessor-evidence.json': '4dc9b9b4df2edfc5c6851d0dc03ef2264e3499d1858a065ec62cec8cc8c42d9a',
}
SELECTED_FILES = frozenset({
    'predecessor-heads.json', 'predecessor-evidence.json', 'builds.json',
    'artifact-metadata.json', 'static.json', 'hosted-checks.json', 'validation-logs.json',
})


def path(name):
    return DATA + '/' + name


def job_binding(job):
    return {key: job[key] for key in ('platform', 'role', 'event', 'event_ref', 'run_id', 'run_attempt',
                                      'job_id', 'checkout_commit', 'checkout_tree', 'log_sha256')}


def hosted_binding(product):
    return {'head_sha': product['commit'], 'head_tree': product['tree'],
            'ref': product['ref'], 'pull_request': product['pull_request'],
            'builds': product['builds'], 'integration': product['integration']}


def rehearsal_reference():
    return {'state': 'observed', 'record': path('replay/record.json'),
            'record_sha256': REPLAY_SHA256, 'input_sha256': INPUT_SHA256}


def api_excerpts(raw, job):
    """Project only positively identified API verifier lines from the retained job."""
    detail = decode(verified(raw, job['log_sha256'], 'retained API job'))['detail']
    data = decode(detail.encode())['api_log']
    versions = job['api_versions']
    if not versions:
        require(data is None, 'unexpected job API version evidence')
        return {}
    if isinstance(data, dict):
        data = data['observations']
    snippets = {version: [] for version in versions}
    for row in data:
        if isinstance(row, dict):
            lines = row['lines'] if 'lines' in row else row['instruction_observations'] + row['mixin_observations']
            snippets[row['version']].extend(line['text'] for line in lines)
        else:
            prefix, sep, message = row.partition(': ')
            if sep:
                version = prefix.split()[-1]
                if version in snippets:
                    snippets[version].append(message)
    require(all(lines and all(line.isascii() and line.endswith(' verified') for line in lines)
                for lines in snippets.values()), 'incomplete retained API observations')
    return {version: '\n'.join(lines) + '\n' for version, lines in snippets.items()}


def jar_metadata(raw, item, product):
    """Read the actual selected JAR's metadata without executing it."""
    verified(raw, item['sha256'], 'selected JAR metadata source')
    with ZipFile(BytesIO(raw)) as jar:
        meta = decode(jar.read('fabric.mod.json'))
        manifest = parse_manifest(jar.read('META-INF/MANIFEST.MF'))
        depends = meta['depends']
        minecraft = depends['minecraft']
        if isinstance(minecraft, str):
            minecraft = [minecraft]
        majors = sorted({int.from_bytes(jar.read(name)[6:8], 'big')
                         for name in jar.namelist() if name.endswith('.class')})
    return {'artifact': item['artifact'], 'artifact_sha256': item['sha256'], 'source_commit': product['commit'],
            'source_tree': product['tree'], 'mod_id': meta['id'], 'mod_version': meta['version'],
            'minecraft': minecraft, 'namespace': manifest['fabric-mapping-namespace'],
            'compile_target': manifest['fabric-minecraft-version'], 'java': int(depends['java'].removeprefix('>=')),
            'bytecode_majors': majors}


def build_excerpt(product):
    return '\n'.join(
        f"{job['platform']}: {job['role']} {job['event']} run {job['run_id']} attempt {job['run_attempt']} "
        f"job {job['job_id']} checkout {job['checkout_commit']} tree {job['checkout_tree']} "
        f"archive {job['archive']['id']} sha256 {job['archive']['sha256']} cleanup {job['cleanup']}"
        for job in product['builds'].values()
    ) + '\n'


def validate_static(records, logs, products):
    for platform, field, log_field in (('linux', 'results', 'static'),
                                       ('windows', 'windows_results', 'static_windows')):
        seen = set()
        require(type(records[field]) is list and type(logs[log_field]) is dict, 'invalid static evidence inventory')
        for row in records[field]:
            group, version = row['group'], row['version']
            job = products[group]['builds'][platform]
            require(version in job['api_versions'] and version not in seen
                    and row['source_commit'] == job['checkout_commit'] and type(row['exit_code']) is int
                    and row['exit_code'] == 0 and row['artifact_sha256'] == job['archive']['jar_sha256']
                    and row['hosted_job'] == job_binding(job),
                    f'{group} {platform}: static job, version or artifact mismatch')
            excerpt = logs[log_field][version]
            require(isinstance(excerpt, str) and excerpt.strip() and sha256(excerpt.encode()) == row['log_sha256'],
                    f'{group} {platform}: static excerpt integrity mismatch')
            seen.add(version)
        require(seen == set(logs[log_field]) == {
            version for product in products.values() for version in product['builds'][platform]['api_versions']
        }, f'{platform}: static observations differ from the original API evidence scope')


def monitoring_pending(legacy, products, before):
    pins = {row['group']: row for row in candidate_matrix(legacy)['include']}
    require(set(pins) == set(PULLS), 'candidate monitoring inventory mismatch')
    pending = []
    for group, pin in sorted(pins.items()):
        product = products[group]
        require('refs/heads/' + pin['branch'] == product['ref'], f'{group}: monitoring branch mismatch')
        require(pin['sha'] == before[group]['new_head'], f'{group}: monitoring pin changed outside this evidence migration')
        if pin['sha'] != product['commit']:
            pending.append(f'{group}: monitoring on selected source')
    return pending

@contextmanager
def controlled_reader(archive_path):
    """Use only the independently pinned original local evidence ZIP."""
    with archive_path.open('rb') as stream:
        raw = verified(stream.read(MAX_BLOB + 1), ARCHIVE_SHA256, 'controlled original archive')
    try:
        with ZipFile(BytesIO(raw)) as archive:
            def read(name):
                entry = archive.getinfo('real-rehearsal/' + str(PurePosixPath(name)))
                require(entry.file_size <= MAX_BLOB, 'controlled replay member exceeds verification limit')
                return archive.read(entry)
            yield read
    except (BadZipFile, OSError, KeyError) as exc:
        raise ValueError('controlled original replay evidence could not be read') from exc


def verify_migration(selection, heads, versions, read_blob, archive_path):
    require(read_blob is not None, 'selection migration requires file-integrity checks')
    pointer = selection['migration']
    object_fields(pointer, 'record sha256', 'selection migration reference')
    require(pointer['record'] == path('migration.json'), 'unexpected selection migration path')
    migration = decode(verified(read_blob(pointer['record']), pointer['sha256'], 'selection migration'))
    require(type(migration['schema']) is int and migration['schema'] == 1
            and migration['baseline_main'] == BASELINE
            and migration['controlled_archive_sha256'] == ARCHIVE_SHA256,
            'invalid selection migration baseline or controlled archive identity')
    require(set(migration['selected_files']) == SELECTED_FILES and
            set(migration['review_code']) == {ORIGINAL_VALIDATOR, ADAPTER}, 'migration file inventory mismatch')
    require(all(migration['selected_files'][name] == digest for name, digest in PREDECESSOR_SHA256.items()),
            'migration predecessor snapshots must retain their original digests')
    files = {name: decode(verified(read_blob(path(name)), digest, 'selected file ' + name))
             for name, digest in migration['selected_files'].items()}
    for file, digest in migration['review_code'].items():
        verified(read_blob(file), digest, 'reviewed selection code changed: ' + file)

    actual = selection['candidate_rehearsal']
    require(actual == rehearsal_reference(), 'selection must use the exact genuine version 2 rehearsal')
    members = migration['public_replay_members']
    require(len(members) == len(set(members)) and PUBLIC_REPLAY_FILES <= set(members)
            and all(name in PUBLIC_REPLAY_FILES or name.startswith(('input/objects/', 'predecessors/'))
                    for name in members), 'unexpected public rehearsal file inventory')
    public = zip_members(verified(read_blob(path('replay-provenance.zip')), migration['public_replay_sha256'],
                                  'public replay provenance'), set(members), 'public replay provenance')
    record = decode(verified(public['record.json'], REPLAY_SHA256, 'original replay record'))
    inputs = decode(verified(public['input/inputs.json'], INPUT_SHA256, 'original replay inputs'))
    coordinator = inputs['coordinator']
    require(record['schema'] == 2 and record['candidate'] is True and record['authorizes_release'] is False
            and record['input_sha256'] == INPUT_SHA256 and
            record['coordinator_commit'] == coordinator['commit'] == REPLAY_COMMIT
            and record['coordinator_tree'] == coordinator['tree'], 'original rehearsal source or scope mismatch')
    # This cut preserves the already-executed replay. Authenticate the exact
    # old selector implementation for that execution only. All other original
    # recipe paths must still match the checkout, and the new selection code
    # has its own pins above. The original v2 verifier remains intact.
    require(ORIGINAL_VALIDATOR in CODE, 'missing original selector source requirement')

    def replay_code(name):
        if name == ORIGINAL_VALIDATOR:
            return public['original-validator.txt']
        return read_blob(name)

    def read_commit(oid):
        return public[f'input/objects/{oid}.commit']

    validate_coordinator(coordinator, replay_code, read_commit, lambda oid: public[f'input/objects/{oid}.tree'])
    manifest = decode(verified(public['bundle/release-manifest.json'], record['manifest_sha256'], 'original manifest'))
    require(manifest['candidate'] is True and manifest['coordinator_sha'] == REPLAY_COMMIT
            and manifest['version'] == inputs['version'] == selection['mod_version'],
            'original candidate manifest source or version mismatch')
    require(decode(public['candidate-plan.json']) == candidate_plan(inputs, record['executed_at_utc'])
            and verified(public['rehearsal.log'], record['log_sha256'], 'original replay log')
            == assembly_log(inputs, INPUT_SHA256, record['manifest_sha256']), 'original replay plan or log mismatch')
    manifests = {row['id']: row for row in manifest['groups']}
    products = inputs['groups']
    before = files['predecessor-heads.json']['groups']
    old_rows = files['predecessor-evidence.json']['groups']
    rows = selection['groups']
    config = decode(read_blob(CONFIG))['groups']
    transitions = migration['groups']
    require(set(products) == set(manifests) == set(heads) == set(before) == set(old_rows) == set(rows)
            == set(config) == set(transitions) == set(files['builds.json']) == set(files['artifact-metadata.json'])
            and len(manifests) == len(manifest['groups']) == 13, 'migration group inventory mismatch')
    require(set(files['validation-logs.json']['builds']) == set(rows), 'build log group inventory mismatch')
    require(selection['hosted_checks'] == {'state': 'observed', 'record': path('hosted-checks.json')}
            and files['hosted-checks.json'] == {
                'schema': 2, 'groups': {group: hosted_binding(product) for group, product in products.items()}
            }, 'hosted records do not match the original build and integration roles')
    require(selection['validation_logs'] == path('validation-logs.json'), 'selection uses unrelated validation logs')

    sums = []
    for group, product in sorted(products.items()):
        head, previous, row = heads[group], before[group], rows[group]
        item, spec, transition = manifests[group], config[group], transitions[group]
        old = previous['new_head']
        require(transition['old_commit'] == old == old_rows[group]['source_commit']
                and commit_source(public[f'predecessors/{old}.commit'], old)[0] == transition['old_tree']
                and head['previous_selected_head'] == old and head['previous_selected_tree'] == transition['old_tree'],
                f'{group}: predecessor source or tree mismatch')
        pr = product['pull_request']
        require(head['pr'] == (pr['number'] if pr else None), f'{group}: selected PR identity mismatch')
        require(product['commit'] == transition['new_commit'] == head['new_head'] == row['source_commit']
                and product['tree'] == transition['new_tree'] == head['new_tree']
                and commit_source(read_commit(product['commit']), product['commit'])[0] == product['tree']
                and transition['ref'] == product['ref'] == 'refs/heads/' + head['branch']
                and head['branch'] == previous['branch'],
                f'{group}: migrated source, tree or ref mismatch')
        require(product['versions'] == spec['minecraft'] == item['minecraft'] == versions[group]
                and item['branch'] == head['branch'] and item['namespace'] == head['namespace'] == spec['namespace']
                and item['source_commit'] == product['commit'] and item['runtime_evidence'] == {},
                f'{group}: candidate manifest coverage or source mismatch')
        digest = product['builds']['linux']['archive']['jar_sha256']
        build = row['build']
        recorded = files['builds.json'][group]
        metadata = files['artifact-metadata.json'][group]
        previous_build = old_rows[group]['build']
        expected_builds = {platform: job_binding(job) for platform, job in product['builds'].items()}
        require(files['validation-logs.json']['builds'][group] == build_excerpt(product),
                f'{group}: build excerpt does not describe the original jobs')
        require(build['state'] == 'observed' and build['record'] == path('builds.json')
                and build['metadata_record'] == path('artifact-metadata.json')
                and row['static'] == {'state': 'observed', 'record': path('static.json')}
                and digest == item['sha256'] == build['artifact_sha256']
                == product['builds']['windows']['archive']['jar_sha256']
                and recorded['source_tree'] == metadata['source_tree'] == product['tree']
                and recorded['hosted_jobs'] == expected_builds
                and build['previous_record'] == previous_build['record']
                and build['previous_source'] == old and build['previous_sha256'] == previous_build['artifact_sha256']
                and metadata['java'] == item['java'] == spec['java']
                and metadata['compile_target'] == item['compile_target'] == spec['target'],
                f'{group}: migrated build, artifact, metadata or job binding mismatch')
        sums.append(f'{digest}  {item["artifact"]}\n')
    sums.append(f'{record["manifest_sha256"]}  release-manifest.json\n')
    require(public['bundle/SHA256SUMS'] == ''.join(sums).encode('ascii'), 'original candidate checksum list mismatch')
    validate_static(files['static.json'], files['validation-logs.json'], products)

    pending = monitoring_pending(decode(read_blob('docs/legacy-candidate-evidence.json')), products, before)
    if archive_path is None:
        return pending + ['controlled replay archive and original receipts']

    with controlled_reader(archive_path) as read_replay:
        for name in set(public) - {'original-validator.txt'}:
            if not name.startswith('predecessors/'):
                require(read_replay(name) == public[name], 'controlled replay differs from public provenance: ' + name)

        def read_original(name):
            prefix = path('replay/')
            if name.startswith(prefix):
                return read_replay(name[len(prefix):])
            return replay_code(name)

        validate_rehearsal_v2(actual, heads, versions, rows, inputs['version'], read_original)
        logs = files['validation-logs.json']
        for group, product in products.items():
            item = manifests[group]
            jar = read_replay('bundle/' + item['artifact'])
            require(jar_metadata(jar, item, product) == files['artifact-metadata.json'][group],
                    f'{group}: projected metadata differs from the original JAR')
            for platform, field in (('linux', 'static'), ('windows', 'static_windows')):
                job = product['builds'][platform]
                original = api_excerpts(read_replay(f'input/jobs/{job["job_id"]}.json'), job)
                require(original == {v: logs[field][v] for v in job['api_versions']},
                        f'{group} {platform}: selected API excerpts differ from the original job')
    return pending
