#!/usr/bin/env python3
"""Audit an exact, unmerged maintenance proposal without accepting ledger risk."""
import argparse
from pathlib import Path
import re
import subprocess
import sys

import audit_dependencies as audit
import scan_dependency_snapshot as scanner
import validate_maintenance_targets as targets
from release import Invalid, read_json, require

ROOT = Path(__file__).resolve().parents[1]


def audit_proposal(snapshot, metadata, properties, group, branch, source_sha, observed_sha, registry, ledger, current):
    require(group in registry and branch == 'maintenance/mc-' + group + '-' + current['version'] and
            source_sha == observed_sha and re.fullmatch(r'[a-f0-9]{40}', source_sha),
            'proposal group, branch or source identity mismatch')
    # The ledger covers every group. Bind each mapping namespace to the
    # matching maintenance target before validating any supplemental scope.
    releases = read_json(ROOT / 'release/compatibility.json')['groups']
    for name, entry in registry.items():
        release = releases.get(name)
        require(isinstance(release, dict) and entry['branch'] != branch and
                all(release.get(k) == entry[k] for k in ('branch', 'target', 'minecraft')),
                'proposal registry differs from release configuration')
    registry = {name: dict(entry, namespace=releases[name]['namespace']) for name, entry in registry.items()}
    spec = registry[group]
    targets.validate_source(group, spec, properties, metadata, True)
    targets.validate_coordinated_version(group, properties, metadata, current)
    require(snapshot.get('ref') == 'refs/heads/' + branch and snapshot.get('sha') == source_sha,
            'snapshot is not bound to the proposal source')
    groups = {**registry, group: dict(spec, branch=branch)}
    report = audit.audit(snapshot, branch, source_sha, ledger, groups)
    for item in report['matches']:
        item['baseline_disposition'] = item['disposition']
        item['disposition'] = 'Further investigation'
        item['review_status'] = 'awaiting investigation'
        item['failing'] = True
    pending = sorted(report.pop('resolved') + report['resolved_needing_review'])
    report.update(status='complete-unreviewed-maintenance-proposal', source_kind='maintenance-proposal',
                  group=group, snapshot_ref=snapshot['ref'], risk_acceptance=False,
                  resolved_needing_review=pending, failing=bool(report['matches'] or pending))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('snapshot', 'source', 'group', 'branch', 'source-sha', 'output'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    try:
        observed = subprocess.check_output(['git', '-C', args.source, 'rev-parse', 'HEAD'], text=True).strip()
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
        result = audit_proposal(read_json(args.snapshot), read_json(Path(args.source) / 'src/main/resources/fabric.mod.json'),
            props, args.group, args.branch, args.source_sha, observed, read_json(ROOT / 'release/maintenance-targets.json')['groups'],
            read_json(ROOT / 'docs/security-advisories.json'), read_json(ROOT / 'release/current-version.json'))
        print(args.group + ': ' + str(len(result['matches'])) + ' unreviewed proposal matches; '
              + str(len(result['resolved_needing_review'])) + ' disappeared matches need review')
        status = 1 if result['failing'] else 0
    except (Invalid, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        result = {'schema': 1, 'status': 'incomplete', 'source_kind': 'maintenance-proposal',
                  'group': args.group, 'branch': args.branch, 'source_sha': args.source_sha, 'error': str(exc)}
        print('Maintenance proposal audit incomplete: ' + str(exc), file=sys.stderr)
        status = 2
    scanner.write_report(args.output, result)
    return status


if __name__ == '__main__':
    sys.exit(main())
