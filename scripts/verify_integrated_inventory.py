#!/usr/bin/env python3
"""Replay the December 27 observation index offline, optionally with original service ZIPs."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from zipfile import BadZipFile, ZipFile

import audit_dependencies as audit
from release import require, unique_object
import validate_current_evidence as current

BASE = 'docs/version-consistency-1.0.0/'
DIRECTORY = BASE + 'current-validation/owner-integrated-2026-12-27/'
INDEX_SHA256 = 'e796fd65267b95716a5cf71bf0774c02afd5eeeaa1812a1a7b680119b8d6a037'


def digest(raw):
    return sha256(raw).hexdigest()


def original(directory, artifact, expected):
    """Read only the exact pinned ZIP and never extract its members to disk."""
    path = directory / (str(artifact['id']) + '.zip')
    size = artifact['size_in_bytes']
    require(path.is_file() and not path.is_symlink() and 0 < size <= 4 * 1024 * 1024,
            'invalid or missing service archive ' + path.name)
    with path.open('rb') as stream:
        raw = stream.read(size + 1)
    require(len(raw) == size and 'sha256:' + digest(raw) == artifact['digest'],
            'service archive integrity mismatch ' + path.name)
    with ZipFile(BytesIO(raw)) as archive:
        require(sorted(archive.namelist()) == sorted(expected) and
                sum(i.file_size for i in archive.infolist()) <= 8 * 1024 * 1024,
                'unexpected service archive contents')
        return {name: archive.read(name) for name in expected}


def compare_originals(directory, record, report, snapshot):
    name = record['snapshot_member']
    graph = original(directory, record['snapshot_artifact'], [name])
    require(graph[name] == snapshot, 'original graph differs')
    name = record['report_member']
    files = original(directory, record['report_artifact'], [name, 'gradle-tool-audit.json'])
    tool = files['gradle-tool-audit.json']
    require(digest(files[name]) == record['original_report_sha256'] and
            digest(tool) == record['tool_sha256'] and json.loads(tool) == record['tool_report'],
            'original audit report differs')
    raw = json.loads(files[name])
    advisories = raw.pop('advisories')
    projected = dict(report)
    hashes = projected.pop('advisory_sha256')
    projected.pop('representation')
    require(projected == raw and hashes == {
        key: digest(json.dumps(value, sort_keys=True, separators=(',', ':')).encode('ascii'))
        for key, value in advisories.items()
    }, 'report projection differs from original')
    for match in raw['matches']:
        require(audit.advisory_fingerprint(advisories[match['advisory']]) == match['fingerprint'],
                'original advisory fingerprint mismatch')


def check_group(group, head, record, report, snapshot):
    graph = json.loads(snapshot)
    branch = 'refs/heads/' + head['branch']
    require(record['source_commit'] == report['source_sha'] == graph['sha'] == head['new_head'] and
            record['source_tree'] == head['new_tree'] and report['branch'] == head['branch'] and
            record['source_ref'] == graph['ref'] == branch and graph['job']['id'] == str(record['run_id']) and
            record['run_attempt'] > 0 and record['job_id'] > 0, group + ': source or run differs')
    require(record['tool_report']['source_sha'] == head['new_head'] and
            record['job_conclusion'] == 'failure' and record['audit_exit'] == 1 and
            record['tool_exit'] == 2 and record['tool_report']['status'] == 'incomplete' and
            record['security_acceptance'] is False and record['authorizes_release'] is False,
            group + ': original failed audit or incomplete tool check lost')
    packages, skipped = audit.snapshot_scan.packages(graph)
    inventories = report['inventories']
    require(not skipped and sorted({audit.canonical(p) for p in packages}) == inventories['gradle'],
            group + ': resolved graph differs')
    expected = {audit.identity(group, p, aid) for p, ids in report['findings'].items() for aid in ids}
    matches = report['matches']
    require(len(expected) == len(matches) == record['matches'] and
            {row['key'] for row in matches} == expected, group + ': incomplete inventory')
    for match in matches:
        purl = match['purl']
        scopes = sorted(k for k, packages in inventories.items() if purl in packages)
        require(scopes and match['scopes'] == scopes and match['failing'] is True and
                match['key'] == audit.identity(group, purl, match['advisory']),
                group + ': match identity, scope or failure differs')


def verify(read, archives=None):
    raw = read(DIRECTORY + 'index.json')
    require(digest(raw) == INDEX_SHA256, 'integrated observation index changed')
    index = json.loads(raw)
    heads = read(BASE + 'current-heads.json')
    selected = read(BASE + 'current-evidence.json')
    if current.FULL_PUSH_MERGE is not None:
        # Never silently fall back from a broken current selection. Validate
        # the entire successor before replaying the pinned historical audit.
        retained = {}

        def blob(name):
            if name not in retained:
                retained[name] = read(name)
            return retained[name]

        def load(name):
            return json.loads(blob(name), object_pairs_hook=unique_object)

        live = json.loads(selected, object_pairs_hook=unique_object)
        require(live['integrated_selection']['record'] in
                (current.FULL_PUSH_RECORD, current.MAINTENANCE_CI_RECORD,
                 current.MAINTENANCE_CI_COMPLETE_RECORD, current.SURFACE_RECORD, current.LEGACY_MAP_RECORD),
                'missing source-bound push integration')
        registry = load('release/maintenance-targets.json')['groups']
        versions = {g: r['minecraft'] for g, r in registry.items()}
        current.validate(json.loads(heads, object_pairs_hook=unique_object)['groups'], versions, live, load, blob)
        heads = retained[current.FULL_PUSH_ARCHIVE + 'previous-heads.json']
        selected = retained[current.FULL_PUSH_ARCHIVE + 'previous-evidence.json']
    require(digest(heads) == index['source_heads_sha256'] and digest(selected) == index['selected_sha256'],
            'selected inputs differ from the December 27 checkpoint')
    files = {}
    for path, expected in index['sha256'].items():
        data = read(DIRECTORY + path)
        require(digest(data) == expected, 'integrated evidence hash mismatch: ' + path)
        files[DIRECTORY + path] = data
    groups = json.loads(heads)['groups']
    count = 0
    for group, row in json.loads(selected)['groups'].items():
        source = row['security']
        record = json.loads(files[source['resolution_record']])
        report = files[source['report']]
        graph = files[source['snapshot']]
        require(digest(report) == record['projection_sha256'] and digest(graph) == record['snapshot_sha256'] and
                digest(files[record['log']]) == record['log_sha256'], group + ': audit digest mismatch')
        data = json.loads(report)
        check_group(group, groups[group], record, data, graph)
        if archives is not None:
            compare_originals(archives, record, data, graph)
        count += len(data['matches'])
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-archives', type=Path, help='Directory of original ZIPs named <artifact-id>.zip')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        total = verify(lambda name: (root / name).read_bytes(), args.audit_archives)
    except (OSError, ValueError, KeyError, TypeError, BadZipFile) as error:
        sys.exit('Inventory replay failed: ' + str(error))
    print('Checked historical December 27 ' + ('index and original ZIPs' if args.audit_archives else 'index only') +
          f'. {total} failing matches. No security clearance.')
