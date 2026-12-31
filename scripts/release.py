#!/usr/bin/env python3
"""Validate a coordinated release and collect independently built Fabric JARs.

This script does not create tags or publish anything. A production plan
binds each JAR by digest. Optional installed-client reports retain their
original source and version checks. Missing observations are disclosed.
"""
import argparse
from datetime import date
import hashlib
from io import BytesIO
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile, BadZipFile

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.compile(r'(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\Z')
SHA = re.compile(r'[0-9a-f]{40}\Z')
SHA256 = re.compile(r'[0-9a-f]{64}\Z')
ID = 'thirdpersonreadablemaps'
PREFIX = 'third-person-readable-maps'
MOD_DIR = 'tech/rolly/thirdpersonreadablemaps/'
MIXIN_DIR = MOD_DIR + 'mixin/'
# These optional helpers vary across the supported Minecraft adapters.
MOD_HELPERS = {MOD_DIR + name + '.class' for name in (
    'MapBacking', 'MapBacking$1', 'MapBacking$Vertex', 'ReadableMapHands', 'ReadableMapSurface',
)}
MIXIN_CLASS = MIXIN_DIR + 'ReadableMapLayerMixin.class'
RUNTIME_REQUIREMENTS = ROOT / 'release/minecraft-runtime-requirements.json'
CURRENT_VERSION = ROOT / 'release/current-version.json'
JAVA_TARGETS = (8, 16, 17, 21, 25)
NOT_OBSERVED = 'not-observed'
ASSET_LIMIT = 50_000_000


class Invalid(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Invalid(message)


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, f'duplicate JSON key: {key}')
        value[key] = item
    return value


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=unique_object)
    except (OSError, ValueError) as exc:
        raise Invalid(f'cannot read {path}: {exc}') from exc


def load_plan(path, candidate=False, config_path=ROOT / 'release/compatibility.json'):
    cfg = read_json(config_path)
    plan = read_json(path)
    require(cfg.get('schema') == plan.get('schema') == 1, 'unsupported schema')
    version = plan.get('version')
    require(isinstance(version, str) and VERSION.fullmatch(version), 'version must be X.X.X without a v prefix')
    current = read_json(CURRENT_VERSION)
    require(isinstance(current, dict) and set(current) == {'schema', 'version'} and current['schema'] == 1 and
            isinstance(current['version'], str) and VERSION.fullmatch(current['version']),
            'invalid coordinated current version')
    require(version == current['version'], 'plan version differs from coordinated current version')
    groups = cfg.get('groups')
    selected = plan.get('groups')
    require(isinstance(groups, dict) and isinstance(selected, dict) and groups, 'missing groups')
    require(set(groups) == set(selected), 'plan must contain every configured group exactly once')
    changes = plan.get('changes')
    require(isinstance(changes, list) and changes and all(isinstance(x, str) and x.strip() for x in changes),
            'plan must list the shared changes')
    require(len(changes) == len(set(changes)), 'duplicate shared change')
    try:
        release_date = plan.get('release_date')
        require(isinstance(release_date, str) and date.fromisoformat(release_date).isoformat() == release_date,
                'release_date must be an ISO date')
    except ValueError as exc:
        raise Invalid('release_date must be an ISO date') from exc
    limitations = plan.get('known_limitations')
    require(isinstance(limitations, list) and all(isinstance(x, str) and x.strip() for x in limitations),
            'known_limitations must be a list of nonempty strings')
    runtime = read_json(RUNTIME_REQUIREMENTS)
    require(runtime.get('schema') == 1 and isinstance(runtime.get('versions'), dict), 'invalid runtime requirements inventory')
    seen_minecraft = set()
    for name, spec in groups.items():
        require(re.fullmatch(r'\d+(?:\.\d+)+(?:-\d+(?:\.\d+)+)?', name) is not None, f'unsafe group id: {name}')
        entry = selected[name]
        require(isinstance(entry, dict), f'{name}: invalid entry')
        commit = entry.get('commit')
        require(isinstance(commit, str) and SHA.fullmatch(commit) and commit != '0' * 40,
                f'{name}: source commit must be a full nonzero SHA')
        require(entry.get('verified_changes') == changes, f'{name}: shared changes are not synchronized')
        require(spec.get('branch') == f'mc/{name}', f'{name}: invalid maintenance branch')
        branch = entry.get('source_branch')
        require(isinstance(branch, str) and re.fullmatch(r'[a-z0-9][a-z0-9./_-]{0,99}', branch) and
                '..' not in branch and '//' not in branch and not branch.endswith(('/', '.', '.lock')),
                f'{name}: invalid source branch')
        candidate_source = (branch == f'candidate/mc-{name}' or
                            re.fullmatch(r'maintenance/(?:mc-)?' + re.escape(name) + r'-[a-z0-9][a-z0-9._-]*', branch))
        require(branch == spec['branch'] or (candidate and candidate_source),
                f'{name}: source must be its maintenance branch or its own non-publishing candidate branch')
        minecraft = spec.get('minecraft')
        require(isinstance(minecraft, list) and minecraft and
                all(isinstance(v, str) and re.fullmatch(r'\d+(?:\.\d+)+', v) for v in minecraft) and
                len(set(minecraft)) == len(minecraft) and spec.get('target') in minecraft,
                f'{name}: invalid explicit Minecraft versions or compilation target')
        require(not (seen_minecraft & set(minecraft)), f'{name}: Minecraft versions overlap another group')
        seen_minecraft.update(minecraft)
        java = spec.get('java')
        require(type(java) is int and java in JAVA_TARGETS and spec.get('namespace') in ('intermediary', 'official'),
                f'{name}: invalid Java or namespace')
        for mc in minecraft:
            requirement = runtime['versions'].get(mc)
            require(isinstance(requirement, dict) and type(requirement.get('java')) is int and
                    requirement['java'] in JAVA_TARGETS and java <= requirement['java'],
                    f'{name}: Java target exceeds or lacks Mojang runtime requirement for {mc}')
        build_jdk = spec.get('build_jdk')
        require(isinstance(build_jdk, str) and re.fullmatch(r'(?:8|16|17|21|25)\.\d+\.\d+(?:\.\d+)?\+\d+', build_jdk),
                f'{name}: build JDK must be an explicitly pinned supported version')
        require(int(build_jdk.split('.')[0]) >= java, f'{name}: build JDK is older than the Java target')
        mixins = spec.get('mixins')
        require(isinstance(mixins, list) and 1 <= len(mixins) <= 8 and
                all(isinstance(x, str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{1,79}', x) for x in mixins) and
                len(set(mixins)) == len(mixins), f'{name}: invalid expected Mixin list')
        require(re.fullmatch(r'\d+\.\d+\.\d+', spec.get('loader', '')) is not None, f'{name}: invalid loader')
        if 'artifact_sha256' in entry:
            pin = entry['artifact_sha256']
            require(isinstance(pin, str) and SHA256.fullmatch(pin) and pin != '0' * 64,
                    f'{name}: invalid artifact SHA-256')
        evidence = entry.get('runtime_evidence', {})
        require(isinstance(evidence, dict), f'{name}: invalid runtime evidence')
        if not candidate:
            require(not evidence or set(evidence) == set(minecraft),
                    f'{name}: incomplete version-by-version runtime evidence')
            for mc in spec['minecraft']:
                evidence_record(entry, name, mc)
    return cfg, plan


def evidence_record(entry, group, minecraft, root=None):
    """Bind an explicit JAR digest or read the original report without inventing observations."""
    root = root or ROOT
    references = entry.get('runtime_evidence', {})
    pin = entry.get('artifact_sha256')
    if not references:
        require(references == {} and isinstance(pin, str) and SHA256.fullmatch(pin) and pin != '0' * 64,
                f'{group}: a reviewed artifact SHA-256 is required without client reports')
        return {'group': group, 'minecraft': minecraft, 'source_commit': entry['commit'],
                'artifact_sha256': pin, 'attestation': NOT_OBSERVED}
    reference = references[minecraft]
    require(isinstance(reference, dict) and set(reference) == {'report'},
            f'{group}: evidence for {minecraft} must identify one repository report')
    path = reference['report']
    require(isinstance(path, str) and re.fullmatch(r'release/evidence/[A-Za-z0-9_-]+\.json', path),
            f'{group}: invalid evidence report path for {minecraft}')
    report_path = root / path
    require(not (root / 'release').is_symlink() and not (root / 'release/evidence').is_symlink() and
            not report_path.is_symlink() and report_path.is_file() and
            report_path.resolve().parent == (root / 'release/evidence').resolve(),
            f'{group}: evidence report must be a repository file')
    limit = 100_000
    with report_path.open('rb') as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, f'{group}: evidence report is too large')
    try:
        report = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    except ValueError as exc:
        raise Invalid(f'cannot read {report_path}: {exc}') from exc
    require(isinstance(report, dict) and set(report) == {'group', 'minecraft', 'source_commit', 'artifact_sha256',
                                                       'installed_jar', 'graphical'},
            f'{group}: invalid evidence report fields')
    require(report['group'] == group and report['minecraft'] == minecraft and
            report['source_commit'] == entry['commit'], f'{group}: evidence source or version mismatch')
    require(isinstance(report['artifact_sha256'], str) and SHA256.fullmatch(report['artifact_sha256']),
            f'{group}: evidence requires a SHA-256 artifact digest')
    require('artifact_sha256' not in entry or pin == report['artifact_sha256'],
            f'{group}: artifact pin differs from runtime report')
    for kind in ('installed_jar', 'graphical'):
        require(isinstance(report[kind], str) and report[kind].strip(), f'{group}: missing {kind} test account')
    return {'report': path, 'report_sha256': hashlib.sha256(raw).hexdigest(),
            'attestation': 'reviewed-report-not-machine-proof',
            'external_references': 'unverified', **report}


def matrix(cfg, plan):
    return [{'group': name, 'commit': plan['groups'][name]['commit'],
             'branch': plan['groups'][name]['source_branch'], 'build_jdk': spec['build_jdk'],
             'multi_version': len(spec['minecraft']) > 1}
            for name, spec in sorted(cfg['groups'].items())]


def verify_sources(cfg, plan):
    for entry in matrix(cfg, plan):
        ref = 'refs/heads/' + entry['branch']
        result = subprocess.run(['git', 'ls-remote', '--exit-code', '--heads', 'origin', ref],
                                check=False, capture_output=True, text=True, timeout=60)
        rows = [line.split('\t') for line in result.stdout.splitlines()]
        require(result.returncode == 0 and rows == [[entry['commit'], ref]],
                f"{entry['group']}: source branch is missing or its HEAD differs from the plan")
    print('All pinned commits match their source branch heads.')


def archive_name(version, group):
    return f'{PREFIX}-{version}-mc{group}.jar'


def parse_manifest(raw):
    # JAR manifest continuation lines start with a single space.
    unfolded = re.sub(r'\r?\n ', '', raw.decode('utf-8'))
    result = {}
    for line in unfolded.splitlines():
        if not line:
            break  # only the main section describes the JAR
        key, sep, value = line.partition(': ')
        require(sep and key.lower() not in result, 'invalid or duplicate JAR manifest attribute')
        result[key.lower()] = value
    return result


def asset_bytes(path, expected=None):
    """Read a single bounded snapshot and optionally verify its approved digest."""
    with path.open('rb') as stream:
        raw = stream.read(ASSET_LIMIT + 1)
    require(len(raw) <= ASSET_LIMIT, f'{path.name}: asset exceeds verification limit')
    if expected is not None:
        require(hashlib.sha256(raw).hexdigest() == expected, f'{path.name}: asset digest differs')
    return raw


def write_metadata(path, payload):
    digest = hashlib.sha256(payload).hexdigest()
    path.write_bytes(payload)
    asset_bytes(path, digest)
    return digest


def inspect_jar(path, version, name, spec):
    require(path.name == archive_name(version, name), f'{name}: unexpected JAR filename: {path.name}')
    raw = asset_bytes(path)
    try:
        with ZipFile(BytesIO(raw)) as jar:
            entries = jar.infolist()
            names = [x.filename for x in entries]
            require(len(names) == len(set(names)), f'{name}: duplicate ZIP entries')
            require(len(entries) <= 2000 and sum(x.file_size for x in entries) <= ASSET_LIMIT,
                    f'{name}: JAR exceeds verification limits')
            require(jar.testzip() is None, f'{name}: invalid ZIP checksum')
            required = {'fabric.mod.json', 'META-INF/MANIFEST.MF', 'LICENSE', 'thirdpersonreadablemaps.mixins.json',
                        *(MIXIN_DIR + item + '.class' for item in spec['mixins'])}
            for member in sorted(required):
                require(member in names, f'{name}: missing {member}')
            allowed = required | MOD_HELPERS
            for entry in entries:
                require(entry.orig_filename == entry.filename and
                        (entry.filename in allowed or (entry.is_dir() and not entry.file_size and
                         any(item.startswith(entry.filename) for item in allowed))),
                        f'{name}: unexpected JAR member {entry.filename}')
            metadata = json.loads(jar.read('fabric.mod.json'), object_pairs_hook=unique_object)
            require(metadata.get('schemaVersion') == 1 and metadata.get('id') == ID and
                    metadata.get('version') == version and metadata.get('environment') == 'client',
                    f'{name}: wrong mod identity, version, or environment')
            depends = metadata.get('depends', {})
            require(isinstance(depends, dict) and set(depends) == {'minecraft', 'java', 'fabricloader'}
                    and 'jars' not in metadata, f'{name}: unexpected dependency metadata')
            expected_minecraft = spec['minecraft'][0] if len(spec['minecraft']) == 1 else spec['minecraft']
            require(depends.get('minecraft') == expected_minecraft and depends.get('java') == f">={spec['java']}" and
                    depends.get('fabricloader') == f">={spec['loader']}", f'{name}: wrong dependency metadata')
            require(metadata.get('license') == 'MIT' and metadata.get('mixins') == ['thirdpersonreadablemaps.mixins.json'],
                    f'{name}: wrong license or Mixin registration')
            mixin = json.loads(jar.read(metadata['mixins'][0]), object_pairs_hook=unique_object)
            require(mixin.get('required') is True and mixin.get('compatibilityLevel') == f"JAVA_{spec['java']}" and
                    mixin.get('injectors', {}).get('defaultRequire') == 1 and
                    mixin.get('package') == 'tech.rolly.thirdpersonreadablemaps.mixin' and
                    mixin.get('client') == spec['mixins'], f'{name}: Mixin is not strictly required')
            manifest = parse_manifest(jar.read('META-INF/MANIFEST.MF'))
            require('class-path' not in manifest, f'{name}: unexpected class path in manifest')
            require(manifest.get('fabric-mapping-namespace') == spec['namespace'] and
                    manifest.get('fabric-minecraft-version') == spec['target'], f'{name}: wrong namespace or build target')
            classes = [x for x in names if x.endswith('.class')]
            require(classes, f'{name}: no classes')
            major = spec['java'] + 44
            for cls in classes:
                data = jar.read(cls)
                require(len(data) >= 8 and data[:4] == b'\xca\xfe\xba\xbe', f'{name}: invalid class {cls}')
                require(struct.unpack('>H', data[4:6])[0] != 65535, f'{name}: preview class requires special runtime flags')
                require(struct.unpack('>H', data[6:8])[0] <= major, f'{name}: {cls} needs a newer Java runtime')
            for mixin_name in spec['mixins']:
                target = jar.read(MIXIN_DIR + mixin_name + '.class')
                require(struct.unpack('>H', target[6:8])[0] == major,
                        f'{name}: unexpected Mixin bytecode target: {mixin_name}')
                expected = (b'net/minecraft/class_' if spec['namespace'] == 'intermediary' else
                            b'net/minecraft/client/renderer/entity/layers/ItemInHandLayer'
                            if mixin_name == 'ReadableMapLayerMixin' else b'net/minecraft/')
                require(expected in target, f'{name}: Mixin target is in the wrong namespace: {mixin_name}')
    except (KeyError, BadZipFile, json.JSONDecodeError, UnicodeError) as exc:
        raise Invalid(f'{name}: malformed JAR: {exc}') from exc
    return hashlib.sha256(raw).hexdigest()


def aggregate(cfg, plan, artifacts, output, candidate=False, coordinator_sha=None):
    require(isinstance(coordinator_sha, str) and SHA.fullmatch(coordinator_sha) and coordinator_sha != '0' * 40,
            'a full nonzero coordinator SHA is required')
    artifacts, output = Path(artifacts), Path(output)
    require(not output.exists() or (output.is_dir() and not any(output.iterdir())), 'output directory must be empty')
    output.mkdir(parents=True, exist_ok=True)
    result = {'schema': 1, 'version': plan['version'], 'tag': plan['version'], 'coordinator_sha': coordinator_sha,
              'candidate': candidate, 'release_date': plan['release_date'], 'changes': plan['changes'],
              'known_limitations': plan['known_limitations'], 'groups': []}
    sums = []
    for entry in matrix(cfg, plan):
        name = entry['group']
        directory = artifacts / name
        jars = sorted(directory.glob('*.jar'))
        require(len(jars) == 1, f'{name}: expected exactly one JAR, found {len(jars)}')
        spec = cfg['groups'][name]
        digest = inspect_jar(jars[0], plan['version'], name, spec)
        source = plan['groups'][name]
        require('artifact_sha256' not in source or source['artifact_sha256'] == digest,
                f'{name}: built JAR differs from the plan artifact pin')
        evidence = {} if candidate else {mc: evidence_record(source, name, mc) for mc in spec['minecraft']}
        require(candidate or all(r['artifact_sha256'] == digest for r in evidence.values()),
                f'{name}: built artifact differs from the reviewed pin or runtime-tested artifact')
        shutil.copyfile(jars[0], output / jars[0].name)
        asset_bytes(output / jars[0].name, digest)
        sums.append(f'{digest}  {jars[0].name}')
        result['groups'].append({'id': name, 'branch': entry['branch'], 'source_commit': entry['commit'],
                                 'minecraft': spec['minecraft'], 'compile_target': spec['target'],
                                 'java': spec['java'], 'loader': spec['loader'],
                                 'namespace': spec['namespace'], 'artifact': jars[0].name, 'sha256': digest,
                                 'runtime_evidence': evidence})
    manifest = output / 'release-manifest.json'
    payload = (json.dumps(result, indent=2) + '\n').encode('utf-8')
    digest = write_metadata(manifest, payload)
    sums.append(f'{digest}  {manifest.name}')
    checksums = ('\n'.join(sums) + '\n').encode('ascii')
    write_metadata(output / 'SHA256SUMS', checksums)
    print(f"Validated {len(result['groups'])} artifacts for {plan['version']} (candidate={candidate})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['validate', 'matrix', 'verify-sources', 'aggregate'])
    parser.add_argument('--plan', required=True)
    parser.add_argument('--candidate', action='store_true', help='allow missing runtime evidence; never use for release')
    parser.add_argument('--candidate-config', help='alternative configuration for non-publishing candidate validation only')
    parser.add_argument('--artifacts')
    parser.add_argument('--output')
    parser.add_argument('--coordinator-sha')
    args = parser.parse_args()
    try:
        require(not args.candidate_config or args.candidate, '--candidate-config requires --candidate')
        config_path = Path(args.candidate_config) if args.candidate_config else ROOT / 'release/compatibility.json'
        cfg, plan = load_plan(args.plan, args.candidate, config_path=config_path)
        if args.command == 'matrix':
            print(json.dumps({'include': matrix(cfg, plan)}, separators=(',', ':')))
        elif args.command == 'verify-sources':
            verify_sources(cfg, plan)
        elif args.command == 'aggregate':
            require(args.artifacts and args.output, 'aggregate requires --artifacts and --output')
            aggregate(cfg, plan, args.artifacts, args.output, args.candidate, args.coordinator_sha)
        else:
            print(f"Validated plan for {plan['version']} (candidate={args.candidate})")
    except (Invalid, OSError, ValueError, TypeError, subprocess.TimeoutExpired) as exc:
        print(f'release validation failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
