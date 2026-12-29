"""Read-only archive parity on PR 229. This cannot satisfy a security observation."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import platform
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

HEAD = 'c56040c3da763a07772e603c0b5b0ae5f5998976'
TREE = '7d658f69e62c0cdf2ed4bd5a9a86fb68d38296ae'
PREVIEW = '1b43daa9a58174ffeb5ff95239d91d71a54f93a4'
HOSTED = 'docs/version-consistency-1.0.0/current-validation/maintenance-ci-117-complete/hosted.json'
CI = 52493380060
GUARD = 52493379918
PLATFORMS = ('ubuntu-latest', 'windows-latest')
# Run and platform to (artifact id, original ZIP length, original ZIP digest).
RETAINED = {
    CI: {
        'ubuntu-latest': (18133725879, 446, 'a33059704a1fa62b74a551cfbf24d48fe693deb03a0bf60e6e861ae2d35791a1'),
        'windows-latest': (18131798782, 448, 'bd4402d4bfcd44b589d4009ca37af1d9a857c67687fde875c37df0b7aaeec11c'),
    },
    GUARD: {
        'ubuntu-latest': (18132902142, 3818, '2a2c89ded545a7a7268d631cacf2b22e9955b616f0d4f53631840ce0a0bcc439'),
        'windows-latest': (18133950907, 3829, '538b75aff16004e4eedac4681f6a52896a8cfc73d03ffb5c11c710d0a7ef0521'),
    },
}


def require(condition, why):
    if not condition:
        raise ValueError(why)


def git(*args):
    return subprocess.check_output(['git', '--no-replace-objects', *args], timeout=90).decode('ascii').strip()


def check_source():
    require(git('rev-parse', 'HEAD') == HEAD and git('rev-parse', 'HEAD^{tree}') == TREE,
            'Wrong reviewed source')
    require(not git('status', '--porcelain=v1', '--untracked-files=all'), 'Checkout changed')


def archives(root, run, expected):
    """Use only fixed digests under the expected workflow run. Never extract ZIP paths."""
    rows = {}
    for path in (root / str(run)).rglob('*'):
        meta = path.lstat()
        require(not stat.S_ISLNK(meta.st_mode) and not getattr(meta, 'st_file_attributes', 0) & 1024,
                'Linked inputs are not supported')
        if stat.S_ISDIR(meta.st_mode):
            continue
        require(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= 64 * 1024, 'Unexpected archive bounds')
        data = path.read_bytes()
        digest = sha256(data).hexdigest()
        require(digest not in rows and len(rows) < 2, 'Duplicate or extra archive')
        rows[digest] = data
    require(set(expected) == set(PLATFORMS) and len(rows) == 2 and
            set(rows) == {r[2] for r in expected.values()}, 'Original ZIP inventory differs')
    require(all(len(rows[digest]) == size for _, size, digest in expected.values()), 'ZIP length differs')
    return {label: rows[entry[2]] for label, entry in expected.items()}


def members(raw, expected):
    with ZipFile(BytesIO(raw)) as z:
        names = z.namelist()
        require(len(names) == len(expected) and set(names) == set(expected), 'Unexpected retained ZIP member')
        require(all(0 < entry.file_size <= 128 * 1024 and not entry.flag_bits & 1 for entry in z.infolist()),
                'Unexpected member size or encryption')
        return {name: z.read(name) for name in names}


def compare_pr_records(root, release):
    identity = {}
    for run, expected in RETAINED.items():
        for label, raw in archives(root, run, expected).items():
            if run == CI:
                name = 'security-observation-ci-' + label + '.json'
                receipt = json.loads(members(raw, {name})[name], object_pairs_hook=release.unique_object)
                require(receipt == dict(schema=1, status='incomplete', profile='ci', source_commit=HEAD,
                                        checkout_commit=PREVIEW, source_tree=TREE, security_acceptance=False,
                                        authorizes_merge=False, authorizes_release=False,
                                        error='no exact-source manually observed security run'),
                        'Original incomplete diagnostic changed')
            else:
                records = members(raw, {'identity-j21.json', 'identity-j25.json'})
                for major in (21, 25):
                    report = json.loads(records[f'identity-j{major}.json'], object_pairs_hook=release.unique_object)
                    require(report['schema'] == 'issue45-compiled-build-identity/v1' and report['os'] == label and
                            report['run'] == str(run) and report['attempt'] == '1' and report['checkout'] == PREVIEW
                            and report['java_major'] == major, 'Guard identity differs')
                    same = identity.setdefault(major, report['agent'])
                    require(same == report['agent'], 'Cross-platform agent identity differs')
    return {major: record['jar_sha256'] for major, record in identity.items()}


def compare_products(root, release, inputs, current):
    heads, versions, selection, pending = current.current_selection()
    config = release.read_json(Path(inputs.CONFIG))['groups']
    hosted = release.read_json(Path(HOSTED))['groups']
    require(config.keys() == versions.keys() == heads.keys() == hosted.keys() == selection['groups'].keys()
            and len(hosted) == 13 and sum(map(len, versions.values())) == 48, 'Wrong product scope')
    confirmed = {}
    for group, record in sorted(hosted.items()):
        inputs.integrated_push(group, heads[group], record)
        checks = record['checks']
        expected = {name: (r['archive']['id'], r['archive']['size_in_bytes'], r['archive_sha256'])
                    for name, r in checks.items()}
        copies = archives(root, record['run_id'], expected)
        jars = {members(raw, {'selected-artifact.jar'})['selected-artifact.jar'] for raw in copies.values()}
        require(len(jars) == 1, group + ': hosted platform outputs differ')
        jar, = jars
        chosen = selection['groups'][group]
        build = chosen['build']
        original = release.read_json(Path(build['record']))[group]
        require(versions[group] == config[group]['minecraft'] and original['run_id'] == record['run_id'] and
                original['source_commit'] == chosen['source_commit'] == record['merge_sha'] and
                build['state'] == 'observed' and original['bytes'] == len(jar), group + ': build scope differs')
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / release.archive_name(selection['mod_version'], group)
            path.write_bytes(jar)
            digest = release.inspect_jar(path, selection['mod_version'], group, config[group])
        require(digest == original['sha256'] == build['artifact_sha256'] and
                all(r['artifact_sha256'] == digest for r in checks.values()), group + ': JAR differs')
        confirmed[group] = dict(source=record['merge_sha'], tree=record['merge_tree'], sha256=digest,
                                versions=versions[group], run=record['run_id'], attempt=record['run_attempt'],
                                archives=expected)
    return confirmed, pending


def review(root):
    check_source()
    sys.path.insert(0, str(Path.cwd() / 'scripts'))
    import rehearsal_inputs as inputs
    import release
    import validate_current_evidence as current
    import verify_observed_security_runs as verifier
    for profile in verifier.PROFILES:
        verifier.verify_workflow_source(profile, HEAD)
    products, pending = compare_products(root, release, inputs, current)
    agent = compare_pr_records(root, release)
    check_source()
    return dict(scope='Retained archive parity only', inspected_source=HEAD, inspected_tree=TREE,
                pull_request_preview=PREVIEW, ci_run=CI, guard_run=GUARD, original_pr_archives=RETAINED,
                original_security_observation='incomplete', compiled_agent_digests=agent,
                pending_release_requirements=pending, products=products, game_started=False,
                security_acceptance=False, authorizes_merge=False, authorizes_release=False)


def main():
    root, output = map(Path, sys.argv[1:])
    evidence = review(root)
    digest = sha256(json.dumps(evidence, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()
    with output.open('x', encoding='ascii', newline='\n') as handle:
        json.dump(dict(platform=platform.system(), payload_sha256=digest, evidence=evidence),
                  handle, sort_keys=True, indent=2)
        handle.write('\n')
    print('Archive parity only:', HEAD, TREE, digest)
    print('13 pairs, 48 versions, four retained PR records. Original security observation incomplete.')
    print('Pending release requirements:', len(evidence['pending_release_requirements']))
    print('No runtime acceptance, merge or release authority.')


if __name__ == '__main__':
    main()
