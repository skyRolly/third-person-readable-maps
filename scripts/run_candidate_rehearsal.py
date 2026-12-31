#!/usr/bin/env python3
"""Replay a reviewed, local-only candidate aggregation without invoking builds."""
import argparse
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile

import release
from rehearsal_inputs import (
    CONFIG, MAX_BLOB, decode, input_inventory, json_bytes, object_fields, read_zip, require, sha256, under, verified,
)
from verification_io import git_environment

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_LIMIT = 150_000_000


def read_local(root, name):
    path = under(root, name)
    require(path.resolve().is_relative_to(root) and path.is_file() and not path.is_symlink(),
            'missing, non-regular or displaced evidence file: ' + name)
    with path.open('rb') as stream:
        raw = stream.read(MAX_BLOB + 1)
    require(len(raw) <= MAX_BLOB, 'evidence file exceeds byte limit: ' + name)
    return raw


def stamp(value):
    when = datetime.fromisoformat(value)
    require(when.utcoffset() == timezone.utc.utcoffset(None) and when.isoformat() == value,
            'rehearsal timestamp must be canonical UTC')
    return when.date().isoformat()


def candidate_plan(inputs, when):
    changes = ['Non-publishing candidate aggregation using retained source-bound builds']
    groups = {}
    for group, product in sorted(inputs['groups'].items()):
        entry = {'commit': product['commit'], 'source_branch': product['ref'][len('refs/heads/'):],
                 'verified_changes': changes}
        if inputs['schema'] == 3:
            # Input verification already proved both platform JARs identical.
            # Keep the original schema 2 plan unchanged for historical replay.
            entry['artifact_sha256'] = product['builds']['linux']['archive']['jar_sha256']
        groups[group] = entry
    return {'schema': 1, 'version': inputs['version'], 'release_date': stamp(when), 'changes': changes,
            'known_limitations': ['Ordinary hosted build and API evidence only',
                                  'Runtime, security and release authorization are separate'],
            'groups': groups}


def assembly_log(inputs, digest, manifest_digest):
    return json_bytes({'state': 'candidate-aggregation-complete', 'repository': inputs['repository'],
                       'coordinator_commit': inputs['coordinator']['commit'],
                       'coordinator_tree': inputs['coordinator']['tree'],
                       'input_sha256': digest, 'manifest_sha256': manifest_digest,
                       'groups': 13, 'declared_versions': 48,
                       'cleanup': {group: {platform: job['cleanup'] for platform, job in product['builds'].items()}
                                   for group, product in inputs['groups'].items()},
                       'authorizes_release': False})


def snapshot(root):
    result = subprocess.run(
        ['git', '-C', str(root), 'show', '-s', '--format=%H%n%T', 'HEAD'],
        check=True, capture_output=True, text=True, env=git_environment(), timeout=30,
    )
    commit, tree = result.stdout.splitlines()
    return commit, tree


def run(input_root, input_sha256, destination, root=ROOT):
    input_root, root = input_root.resolve(strict=True), root.resolve(strict=True)
    destination = destination.parent.resolve(strict=True) / destination.name
    for directory in (root, input_root):
        require(not destination.is_relative_to(directory) and not directory.is_relative_to(destination),
                'output must be isolated from the checkout and original inputs')
    require(not destination.exists() and not destination.is_symlink(), 'output directory already exists')
    files = {}
    total = 0

    def capture(name):
        nonlocal total
        if name not in files:
            raw = read_local(input_root, name)
            total += len(raw)
            require(total <= PACKAGE_LIMIT, 'rehearsal input package exceeds byte limit')
            files[name] = raw
        return files[name]

    def read_code(name):
        return read_local(root, name)

    raw = capture('inputs.json')
    config = decode(read_code(CONFIG))
    initial = snapshot(root)
    inputs, jars = input_inventory(raw, input_sha256, config, capture, read_code)
    coordinator = inputs['coordinator']
    require(initial == (coordinator['commit'], coordinator['tree']), 'runner is not on the reviewed coordinator commit/tree')
    executed_at = datetime.now(timezone.utc).isoformat()
    plan = candidate_plan(inputs, executed_at)

    destination.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='assembly-', dir=destination) as work:
        work = Path(work)
        plan_path = work / 'plan.json'
        plan_path.write_bytes(json_bytes(plan))
        cfg, _ = release.load_plan(plan_path, candidate=True, config_path=root / CONFIG)
        artifacts = work / 'artifacts'
        for group, jar in jars.items():
            directory = artifacts / group
            directory.mkdir(parents=True)
            (directory / release.archive_name(inputs['version'], group)).write_bytes(jar)
        bundle = destination / 'bundle'
        release.aggregate(cfg, plan, artifacts, bundle, candidate=True, coordinator_sha=coordinator['commit'])

    for name, data in files.items():
        path = under(destination / 'input', name)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(data)
    (destination / 'candidate-plan.json').write_bytes(json_bytes(plan))
    manifest_digest = sha256(read_local(destination, 'bundle/release-manifest.json'))
    log = assembly_log(inputs, input_sha256, manifest_digest)
    (destination / 'rehearsal.log').write_bytes(log)
    for name, digest in coordinator['files'].items():
        verified(read_code(name), digest, 'coordinator code changed during rehearsal: ' + name)
    require(snapshot(root) == initial, 'coordinator commit/tree changed during rehearsal')
    record = {'schema': 2, 'candidate': True, 'authorizes_release': False, 'executed_at_utc': executed_at,
              'coordinator_commit': coordinator['commit'], 'coordinator_tree': coordinator['tree'],
              'input_sha256': input_sha256, 'manifest_sha256': manifest_digest, 'log_sha256': sha256(log)}
    with (destination / 'record.json').open('xb') as stream:
        stream.write(json_bytes(record))
    return record


def validate_rehearsal_v2(selection, heads, versions, rows, version, read_blob):
    packed = 'payload_sha256' in selection
    fields = 'state record record_sha256 input_sha256' + (' payload_sha256' if packed else '')
    object_fields(selection, fields, 'current rehearsal selection')
    path = under(PurePosixPath('.'), selection['record'])
    require(path.name == 'record.json', 'unexpected rehearsal record name')

    # A packed replay keeps binary inputs and signed Git objects byte-exact.
    # Never extract members, fall back to loose inputs or load code from them.
    used = set()
    if packed:
        raw = verified(read_blob(str(path.parent / 'payload.zip')), selection['payload_sha256'], 'rehearsal payload')
        payload = read_zip(raw, 'rehearsal payload', expected=None)

    def read_result(name):
        location = under(path.parent, name)
        if not packed or name == 'record.json':
            return read_blob(str(location))
        require(name in payload, 'missing rehearsal member: ' + name)
        used.add(name)
        return payload[name]

    record = decode(verified(read_result('record.json'), selection['record_sha256'], 'current rehearsal record'))
    object_fields(record, 'schema candidate authorizes_release executed_at_utc coordinator_commit coordinator_tree '
                  'input_sha256 manifest_sha256 log_sha256', 'current rehearsal record')
    require(type(record['schema']) is int and record['schema'] == 2 and record['candidate'] is True
            and record['authorizes_release'] is False and record['input_sha256'] == selection['input_sha256'],
            'invalid current rehearsal scope or input pin')

    def read_input(name):
        return read_result('input/' + name)

    config = decode(read_blob(CONFIG))
    inputs, jars = input_inventory(read_input('inputs.json'), record['input_sha256'], config, read_input, read_blob)
    coordinator = inputs['coordinator']
    require(inputs['version'] == version and record['coordinator_commit'] == coordinator['commit']
            and record['coordinator_tree'] == coordinator['tree'] and set(jars) == set(rows) == set(heads) == set(versions),
            'current rehearsal version, source or group mismatch')
    actual_plan = decode(read_result('candidate-plan.json'))
    require(actual_plan == candidate_plan(inputs, record['executed_at_utc']), 'candidate plan differs from reviewed inputs')
    manifest_raw = verified(read_result('bundle/release-manifest.json'), record['manifest_sha256'], 'candidate manifest')
    manifest = decode(manifest_raw)
    require(type(manifest['schema']) is int and manifest['schema'] == 1 and manifest['candidate'] is True
            and manifest['coordinator_sha'] == coordinator['commit'] and manifest['version'] == manifest['tag'] == version
            and all(manifest[key] == actual_plan[key] for key in ('release_date', 'changes', 'known_limitations')),
            'candidate manifest source, version or scope mismatch')
    items = {row['id']: row for row in manifest['groups']}
    require(len(items) == len(manifest['groups']) and set(items) == set(rows), 'candidate manifest group mismatch')
    checksums = []
    for group, jar in sorted(jars.items()):
        spec, product = config['groups'][group], inputs['groups'][group]
        build = rows[group]['build']
        name = release.archive_name(version, group)
        digest = sha256(jar)
        branch = heads[group]['branch']
        require(product['commit'] == rows[group]['source_commit'] == heads[group]['new_head']
                and product['ref'] == 'refs/heads/' + branch and product['versions'] == versions[group]
                and spec['namespace'] == heads[group]['namespace'] and build['state'] == 'observed'
                and build['artifact_sha256'] == digest, f'{group}: rehearsal source or selected build is stale')
        require(items[group] == {'id': group, 'branch': branch, 'source_commit': product['commit'],
                                 'minecraft': versions[group], 'compile_target': spec['target'], 'java': spec['java'],
                                 'loader': spec['loader'], 'namespace': spec['namespace'], 'artifact': name,
                                 'sha256': digest, 'runtime_evidence': {}}, f'{group}: candidate manifest mismatch')
        require(read_result('bundle/' + name) == jar, f'{group}: collected JAR differs from verified input')
        checksums.append(f'{digest}  {name}\n')
    checksums.append(f'{sha256(manifest_raw)}  release-manifest.json\n')
    expected_checksums = ''.join(checksums).encode('ascii')
    # Historical/Windows text writers may emit CRLF; accept only either exact serialization.
    require(read_result('bundle/SHA256SUMS') in (expected_checksums, expected_checksums.replace(b'\n', b'\r\n')),
            'candidate checksum list differs')
    log = verified(read_result('rehearsal.log'), record['log_sha256'], 'candidate rehearsal log')
    require(log == assembly_log(inputs, record['input_sha256'], sha256(manifest_raw)), 'candidate log observation mismatch')
    if packed:
        require(used == payload.keys(), 'unused rehearsal payload members')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-dir', type=Path, required=True)
    parser.add_argument('--input-sha256', required=True, help='independently reviewed digest of inputs.json')
    parser.add_argument('--output-dir', type=Path, required=True, help='new directory outside input and checkout')
    args = parser.parse_args()
    try:
        run(args.input_dir, args.input_sha256, args.output_dir)
        print('Non-publishing rehearsal record SHA-256: ' + sha256((args.output_dir / 'record.json').read_bytes()))
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print('Candidate rehearsal failed: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
