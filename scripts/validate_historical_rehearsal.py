#!/usr/bin/env python3
"""Verify the original November 22 rehearsal against its archived source."""
from pathlib import PurePosixPath
import sys

from rehearsal_inputs import decode, git_id, require, sha256, verified, zip_members
from validate_current_evidence import read_blob, validate_rehearsal_v1

DIRECTORY = 'docs/version-consistency-1.0.0/current-validation/rehearsal-2026-11-22-credential-guard'
ARCHIVE = 'docs/version-consistency-1.0.0/rehearsal-source-2026-11-22.zip'
COMMIT = '2abc17ccc0761e363ce66411b28671a2112d558b'
TREE = '2811dc3600ca58a655401ce98f81b557a26c8925'
INDEX_SHA256 = '5fd151b6d78dd0b52d488d515778eea0a881c4d2f54975f660c75a4661cecb85'
ARCHIVE_SHA256 = '212b50560b44cc0fd9f5654ecc55d61613e04467549a7dd0565fd3d996a37779'


def verify(read=read_blob):
    index_path = DIRECTORY + '/index.json'
    index = decode(verified(read(index_path), INDEX_SHA256, 'historical index'))
    code = index['coordinator_code_sha256']
    archived = zip_members(verified(read(ARCHIVE), ARCHIVE_SHA256, 'historical source archive'),
                           set(code) | {'source.json'}, 'historical source archive')
    source = decode(archived.pop('source.json'))
    require(source['source_commit'] == index['coordinator_code_commit'] == COMMIT
            and source['source_tree'] == TREE and source['historical_index_sha256'] == INDEX_SHA256,
            'historical coordinator source mismatch')
    require(set(source['blobs']) == set(code), 'historical source archive inventory mismatch')
    for path, digest in code.items():
        data = verified(archived[path], digest, f'historical source {path}')
        require(source['blobs'][path] == {'git_blob': git_id(b'blob', data), 'bytes': len(data), 'sha256': digest},
                f'historical Git blob identity mismatch: {path}')
    for path, digest in source['historical_evidence'].items():
        verified(read(path), digest, f'historical evidence {path}')

    selection = {key: DIRECTORY + '/' + name for key, name in {
        'index': 'index.json', 'manifest': 'bundle/release-manifest.json', 'plan': 'candidate-plan.json',
        'checksums': 'bundle/SHA256SUMS', 'controls': 'negative-controls.json'}.items()}
    manifest = decode(read(selection['manifest']))
    artifacts = {item['id']: item for item in manifest['groups']}
    inputs = decode(read(index['input_record']))['groups']
    require(set(artifacts) == set(inputs) and len(artifacts) == 13, 'historical product groups mismatch')
    heads, rows, versions = {}, {}, {}
    for group, item in artifacts.items():
        row = inputs[group]
        heads[group] = {'branch': item['branch'], 'namespace': item['namespace']}
        rows[group] = {'source_commit': item['source_commit'],
                       'build': {'state': 'observed', 'artifact_sha256': item['sha256'], 'metadata_record': ''}}
        versions[group] = item['minecraft']
        for prefix in ('', 'windows_'):
            raw = verified(read(row[prefix + 'archive_path']), row[prefix + 'archive_sha256'], 'historical artifact')
            name = item['artifact']
            jar = zip_members(raw, {name}, 'historical artifact')[name]
            verified(jar, item['sha256'], 'historical JAR')
    all_versions = [v for group in versions.values() for v in group]
    require(len(all_versions) == len(set(all_versions)) == 48, 'historical product versions mismatch')

    def historical_blob(path):
        if path in archived:
            return archived[path]
        return read(path)

    def historical_json(path):
        return decode(historical_blob(path)) if path else artifacts

    validate_rehearsal_v1(selection, heads, versions, rows, manifest['version'], historical_json, historical_blob)
    snapshots = decode(read(str(PurePosixPath(DIRECTORY) / 'superseded-current-state/index.json')))
    require(sha256(read(DIRECTORY + '/superseded-current-state/index.json'))
            == source['historical_snapshot_index_sha256'], 'historical snapshot index mismatch')
    for item in snapshots['files'].values():
        verified(read(item['snapshot_path']), item['sha256'], 'historical snapshot')
    return COMMIT


def main():
    try:
        print('Verified historical rehearsal for ' + verify() + ' with 13 groups and 48 versions.')
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print('Historical rehearsal is inconsistent: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
