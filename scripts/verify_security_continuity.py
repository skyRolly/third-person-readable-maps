#!/usr/bin/env python3
"""Reconcile the exact checkout, retained Issue #45 records and selected product inventories offline."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import audit_dependencies as audit
import validate_current_evidence as current
import verify_observed_security_runs as observed
from verify_observed_security_runs import require

WORKFLOW = '.github/workflows/security-continuity.yml'
WORKFLOW_SHA256 = 'b3ceb11ab750328a486f5a504d7113a8408ac17d459691b87644c1010502ef57'
PLATFORMS = {'Linux': 'ubuntu-latest', 'Windows': 'windows-latest'}
MAX_REPORT = 2 * 1024 * 1024


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('ascii')


def checked_file(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, 'expected a bounded regular file')
    with path.open('rb') as handle:
        raw = handle.read(limit + 1)
    require(len(raw) == info.st_size, 'file changed during verification')
    return raw


def tree_digest(tree):
    """Bind actual tracked bytes, including binary archives, without relying on index timestamps."""
    listing = observed.git('ls-tree', '-rlz', tree)
    result = hashlib.sha256()
    for line in listing.removesuffix(b'\0').split(b'\0'):
        meta, name = line.split(b'\t', 1)
        mode, kind, blob, size = meta.split()
        require(kind == b'blob' and mode in (b'100644', b'100755'), 'unsupported tree entry')
        path = observed.ROOT / name.decode('utf-8')
        require(path.resolve() == path, 'indirect entry in checkout')
        raw = checked_file(path, int(size))
        require(len(raw) == int(size) and
                hashlib.sha1(b'blob ' + size + b'\0' + raw).hexdigest().encode() == blob,
                'working bytes differ from reviewed tree')
        result.update(line + b'\0' + hashlib.sha256(raw).digest())
    return result.hexdigest()


def identity(environment, event):
    source, checkout, tree = observed.source_identity(environment, event)
    ref = environment['GITHUB_REF']
    if environment['GITHUB_EVENT_NAME'] == 'pull_request':
        pr = event['pull_request']
        number = event['number']
        require(type(number) is int and number > 0 and ref == f'refs/pull/{number}/merge' and
                pr['base']['ref'] == 'main' and observed.valid_repo(pr['base']['repo']) and
                observed.git('rev-list', '--parents', '-n1', checkout).decode('ascii').split() ==
                [checkout, pr['base']['sha'], source], 'wrong integration parents or base')
    else:
        require(event['ref'] == ref, 'push ref differs from event')
    require(environment['GITHUB_WORKFLOW_SHA'] == checkout and
            environment['GITHUB_WORKFLOW_REF'] == observed.REPOSITORY + '/' + WORKFLOW + '@' + ref,
            'wrong verification workflow or revision')
    run, attempt = environment['GITHUB_RUN_ID'], environment['GITHUB_RUN_ATTEMPT']
    require(all(re.fullmatch('[1-9][0-9]{0,19}', value) for value in (run, attempt)),
            'invalid run identity')
    observed.verify_workflow_source('ci', source)
    require(sha(observed.git('show', source + ':' + WORKFLOW)) == WORKFLOW_SHA256,
            'unreviewed continuity workflow')
    return dict(repository=observed.REPOSITORY, repository_id=observed.REPOSITORY_ID,
                source=source, checkout=checkout, tree=tree, event=environment['GITHUB_EVENT_NAME'],
                ref=ref, run_id=int(run), attempt=int(attempt), workflow=WORKFLOW,
                workflow_sha256=WORKFLOW_SHA256)


def historical_scope(group, previous, inventories, archive):
    """Keep every original key and fingerprint, including rows on a changed or absent package."""
    obligations = {}
    for item in previous['matches']:
        key = audit.identity(group, item['purl'], item['advisory'])
        require(key == item['key'] and key not in obligations, group + ': inconsistent prior identity')
        prior = sorted(scope for scope, packages in previous['inventories'].items() if item['purl'] in packages)
        require(prior and prior == sorted(item['scopes']), group + ': wrong original package scope')
        selected = sorted(scope for scope, packages in inventories.items() if item['purl'] in packages)
        require(key in archive and archive[key]['group'] == group and
                archive[key]['purl'] == item['purl'] and archive[key]['advisory'] == item['advisory'],
                group + ': historical occurrence differs')
        original = archive[key]
        obligations[key] = dict(archived_commit=original['source_sha'],
                                archived_fingerprint=original['fingerprint'],
                                archived_scopes=sorted(original['scopes']),
                                fingerprint=item['fingerprint'], prior_state=item['state'],
                                prior_scopes=prior, selected_scopes=selected)
    require(obligations.keys() == {k for k, v in archive.items() if v['group'] == group},
            group + ': missing previous audit rows')
    return obligations


def reconcile():
    historical_count, focused_count = observed.critical.validate()
    records = observed.critical.load(observed.critical.ARCHIVE / 'finding-index.json')['records']
    archive = {row['key']: row for row in records}
    require(len(archive) == historical_count, 'ambiguous historical audit index')
    heads, versions, selection, pending = current.current_selection()
    require(selection['integrated_selection']['record'] == current.LEGACY_MAP_RECORD,
            'unrecognized selection for continuity verification')
    scans = current.read(current.LEGACY_MAP_ARCHIVE + 'audits.json')
    hosted = current.read(current.LEGACY_MAP_ARCHIVE + 'hosted.json')['groups']
    targets = current.read(current.REGISTRY)['groups']
    active = current.read('release/compatibility.json')['groups']
    ledger = current.read('docs/security-advisories.json')
    audit.load_ledger(ledger, active, datetime.now(timezone.utc).date())
    require(heads.keys() == scans.keys() == hosted.keys() == versions.keys() == targets.keys() ==
            selection['groups'].keys() and selection['authorizes_release'] is False,
            'selected source coverage differs')
    all_versions = [v for values in versions.values() for v in values]
    require(len(all_versions) == len(set(all_versions)), 'overlapping release versions')
    groups, states = {}, Counter()
    for group, head in heads.items():
        row, scan, push = selection['groups'][group], scans[group], hosted[group]
        commit = head['new_head']
        require(row['source_commit'] == scan['source_commit'] == targets[group]['integrated_commit'] ==
                push['head_sha'] == commit and head['new_tree'] == push['head_tree'] == scan['source_tree'] and
                versions[group] == targets[group]['minecraft'] and
                push['event'] == 'push' and push['status'] == 'completed' and push['conclusion'] == 'success',
                group + ': different source, version or build attempt')
        report = current.product_inventory(group, head, versions, row['security'], scan,
                                           current.read, current.read_blob,
                                           range_update=group in current.RANGE_MODERN_PRS)
        previous = report['previous_audit']
        scopes = report['inventories']
        obligations = historical_scope(group, previous, scopes, archive)
        states.update(item['prior_state'] for item in obligations.values())
        checks = {}
        for label in PLATFORMS.values():
            check = push['checks'][label]
            require(check['artifact_sha256'] == row['build']['artifact_sha256'] and
                    check['archive_and_jar_verified'] is True and check['conclusion'] == 'SUCCESS' and
                    check['run_attempt'] == push['run_attempt'], group + ': inconsistent product evidence')
            checks[label] = dict(job=check['job_id'], archive_sha256=check['archive_sha256'])
        groups[group] = dict(commit=commit, tree=head['new_tree'], versions=versions[group],
                             runtime_state=row['runtime']['state'], jar_sha256=row['build']['artifact_sha256'],
                             build_run=push['run_id'], build_attempt=push['run_attempt'], builds=checks,
                             resolution_run=scan['resolution_run'], resolution_attempt=scan['resolution_attempt'],
                             snapshot_sha256=scan['snapshot_sha256'], inventory_sha256=scan['inventory_sha256'],
                             packages={scope: len(values) for scope, values in scopes.items()},
                             original_audit_source=previous['source_sha'], prior_obligations=obligations)
    require(sum(states.values()) == historical_count, 'incomplete audit coverage')
    return dict(groups=groups, version_count=len(all_versions), historical_occurrences=historical_count,
                historical_focused=focused_count, prior_states=dict(states), pending=sorted(pending),
                ledger_sha256=sha(current.read_blob('docs/security-advisories.json')),
                security_acceptance=False, new_scan=False, runtime_experiment=False, authorizes_release=False)


def receipt(context, claims, platform):
    require(platform in PLATFORMS, 'unrecognized runner')
    return dict(schema=1, identity=context, platform=platform, runner=PLATFORMS[platform],
                coverage=claims, coverage_sha256=sha(canonical(claims)))


def compare(directory, context, claims):
    require(directory.is_dir() and not directory.is_symlink(), 'invalid receipt root')
    expected = {f"continuity-{context['run_id']}-{context['attempt']}-{os_name}": os_name
                for os_name in PLATFORMS}
    require({path.name for path in directory.iterdir()} == expected.keys(), 'incomplete platform pair')
    digests = {}
    for name, platform in expected.items():
        folder = directory / name
        require(folder.is_dir() and not folder.is_symlink() and
                [path.name for path in folder.iterdir()] == ['receipt.json'], 'invalid receipt contents')
        raw = checked_file(folder / 'receipt.json', MAX_REPORT)
        require(raw == canonical(receipt(context, claims, platform)), 'receipt differs from exact recomputation')
        digests[platform] = sha(raw)
    return dict(schema=1, identity=context, receipts=digests, coverage_sha256=sha(canonical(claims)),
                security_acceptance=False, authorizes_release=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compare', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    event = observed.read_event(os.environ['GITHUB_EVENT_PATH'])
    context = identity(os.environ, event)
    context['checkout_sha256'] = tree_digest(context['tree'])
    claims = reconcile()
    if args.compare:
        result = compare(args.compare, context, claims)
    else:
        result = receipt(context, claims, os.environ['RUNNER_OS'])
    require(len(canonical(result)) <= MAX_REPORT, 'oversized receipt')
    observed.write_report(args.output, result)
    print(f"Verified {len(claims['groups'])} groups and {claims['version_count']} versions. "
          f"Previous audit rows: {sum(claims['prior_states'].values())}. Pending: {len(claims['pending'])}.")
    print('This check cannot grant security acceptance or authorize a release.')


if __name__ == '__main__':
    main()
