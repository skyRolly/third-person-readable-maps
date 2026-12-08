#!/usr/bin/env python3
"""Audit an exact, unmerged maintenance proposal without accepting ledger risk."""
import argparse
from datetime import date
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import quote

import audit_dependencies as audit
from audit_snapshot_input import add_snapshot_binding_arguments, read_snapshot, SnapshotInputError
import release
import scan_dependency_snapshot as scanner
import validate_maintenance_targets as targets
from release import Invalid, read_json, require

ROOT = Path(__file__).resolve().parents[1]
SHA = re.compile(r'[a-f0-9]{40}')
PULL = re.compile(r'https://github\.com/skyRolly/third-person-readable-maps/pull/([1-9][0-9]*)')


def proposal_source(group, branch, source_sha, observed_tree, spec, current, sources=None):
    """Keep the historical ref contract and admit only the registered current proposal."""
    if branch == 'maintenance/mc-' + group + '-' + current['version']:
        return {'refs/heads/' + branch}, None
    require(branch == 'fix/maintenance-' + group + '-verifier-safety',
            'proposal branch is not a registered maintenance proposal')
    sources = read_json(release.CANDIDATE_SOURCES) if sources is None else sources
    # Keep the same explicitly supported registry generations as the candidate
    # release gate; a new generation still requires a reviewed contract change.
    require(isinstance(sources, dict) and sources.get('schema') == 1 and
            type(sources.get('round')) is int and sources['round'] in (8, 9, 10) and
            sources.get('scope') == 'unmerged-review-followup-proposals' and
            all(sources.get(name) is False for name in ('authorizes_merge', 'authorizes_release', 'risk_accepted')) and
            isinstance(sources.get('groups'), dict), 'invalid current proposal source registry')
    entry = sources['groups'].get(group)
    require(isinstance(entry, dict) and entry.get('branch') == branch and
            entry.get('source_commit') == source_sha and entry.get('versions') == spec['minecraft'] and
            isinstance(observed_tree, str) and SHA.fullmatch(observed_tree) and observed_tree != '0' * 40 and
            entry.get('source_tree') == observed_tree and isinstance(entry.get('pull_request'), str),
            'proposal source does not match the registered branch, commit, tree and versions')
    pull = PULL.fullmatch(entry['pull_request'])
    require(pull is not None, 'proposal pull request is outside the registered repository')
    return {'refs/heads/' + branch, 'refs/pull/' + pull.group(1) + '/merge'}, {
        'source_tree': observed_tree, 'pull_request': entry['pull_request'], 'registry_round': sources['round']}


def audit_proposal(snapshot, metadata, properties, group, branch, source_sha, observed_sha, registry, ledger, current,
                   *, observed_tree=None, proposal_sources=None):
    require(group in registry and source_sha == observed_sha and isinstance(source_sha, str) and
            SHA.fullmatch(source_sha) and source_sha != '0' * 40,
            'proposal group, branch or source identity mismatch')
    spec = registry[group]
    refs, registration = proposal_source(group, branch, source_sha, observed_tree, spec, current, proposal_sources)
    targets.validate_source(group, spec, properties, metadata, True)
    targets.validate_coordinated_version(group, properties, metadata, current)
    require(snapshot.get('ref') in refs and snapshot.get('sha') == source_sha,
            'snapshot is not bound to the proposal source')
    packages, skipped = scanner.packages(snapshot)
    require(not skipped, 'unscanned snapshot entries: ' + ', '.join(skipped))
    inventories, manifests = audit.runtime_inventories(spec['minecraft'])
    inventories['gradle'] = sorted({audit.canonical(p) for p in packages})
    all_packages = sorted(set().union(*map(set, inventories.values())))
    findings = scanner.query(all_packages)
    advisories = {identifier: audit.get_json('https://api.osv.dev/v1/vulns/' + quote(identifier, safe=''))
                  for identifier in sorted({item for values in findings.values() for item in values})}
    comparison = audit.compare(group, inventories, findings, advisories, ledger, registry, source_sha=source_sha)
    for item in comparison['matches']:
        item['baseline_disposition'] = item['disposition']
        item['disposition'] = 'Further investigation'
        item['review_status'] = 'awaiting investigation'
        item['failing'] = True
    pending = sorted(comparison['resolved'] + comparison['resolved_needing_review'])
    result = {'schema': 1, 'status': 'complete-unreviewed-maintenance-proposal', 'source_kind': 'maintenance-proposal',
            'group': group, 'branch': branch, 'source_sha': source_sha, 'snapshot_ref': snapshot['ref'],
            'scanned_on': date.today().isoformat(), 'risk_acceptance': False, 'inventories': inventories,
            'inventory_sha256': comparison['inventory_sha256'], 'runtime_manifests': manifests,
            'findings': findings, 'advisories': advisories, 'matches': comparison['matches'],
            'resolved_needing_review': pending, 'failing': bool(comparison['matches'] or pending)}
    if registration is not None:
        result['registered_proposal_source'] = registration
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('snapshot', 'source', 'group', 'branch', 'source-sha', 'output'):
        parser.add_argument('--' + name, required=True)
    add_snapshot_binding_arguments(parser)
    args = parser.parse_args(argv)
    snapshot_evidence = {}
    try:
        observed = subprocess.check_output(['git', '-C', args.source, 'rev-parse', 'HEAD'], text=True).strip()
        observed_tree = subprocess.check_output(['git', '-C', args.source, 'rev-parse', 'HEAD^{tree}'],
                                                text=True).strip()
        ref = 'refs/heads/' + args.branch
        remote = subprocess.run(['git', '-C', args.source, 'ls-remote', '--exit-code', '--heads', 'origin', ref],
                                check=True, capture_output=True, text=True, timeout=60)
        require(remote.stdout.splitlines() == [args.source_sha + '\t' + ref], 'proposal remote head changed')
        props = {}
        for line in (Path(args.source) / 'gradle.properties').read_text().splitlines():
            if '=' in line and not line.lstrip().startswith('#'):
                key, value = line.split('=', 1)
                require(key.strip() not in props, 'duplicate Gradle property')
                props[key.strip()] = value.strip()
        snapshot, snapshot_evidence = read_snapshot(args.snapshot, args.expected_snapshot_sha256,
                                                    args.expected_snapshot_bytes)
        result = audit_proposal(snapshot, read_json(Path(args.source) / 'src/main/resources/fabric.mod.json'),
            props, args.group, args.branch, args.source_sha, observed, read_json(ROOT / 'release/maintenance-targets.json')['groups'],
            read_json(ROOT / 'docs/security-advisories.json'), read_json(ROOT / 'release/current-version.json'),
            observed_tree=observed_tree)
        print(args.group + ': ' + str(len(result['matches'])) + ' unreviewed proposal matches; '
              + str(len(result['resolved_needing_review'])) + ' disappeared matches need review')
        status = 1 if result['failing'] else 0
    except (Invalid, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        if isinstance(exc, SnapshotInputError):
            snapshot_evidence = exc.evidence
        result = {'schema': 1, 'status': 'incomplete', 'source_kind': 'maintenance-proposal',
                  'group': args.group, 'branch': args.branch, 'source_sha': args.source_sha, 'error': str(exc)}
        print('Maintenance proposal audit incomplete: ' + str(exc), file=sys.stderr)
        status = 2
    result.update(snapshot_evidence)
    Path(args.output).write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return status


if __name__ == '__main__':
    sys.exit(main())
