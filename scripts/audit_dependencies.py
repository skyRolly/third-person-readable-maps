#!/usr/bin/env python3
"""Audit resolved Gradle and authoritative game-runtime inventories against a reviewed ledger."""
import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote, unquote
from urllib.request import urlopen

from release import Invalid, read_json, require
import scan_dependency_snapshot as snapshot_scan
from vendor_evidence import supports_warning

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'https://piston-meta.mojang.com/mc/game/version_manifest_v2.json'
INTERMEDIARY = 'pkg:maven/net.fabricmc/intermediary@'
# Reviewed class and native-resource comparisons are in netty-coverage-2027-01-01.
# Do not infer module contents from a version range or metadata-only entries.
NETTY_ALL = 'pkg:maven/io.netty/netty-all'
NETTY_MODULES = (
    'netty-buffer', 'netty-codec', 'netty-codec-dns', 'netty-codec-haproxy', 'netty-codec-http',
    'netty-codec-http2', 'netty-codec-memcache', 'netty-codec-mqtt', 'netty-codec-redis',
    'netty-codec-smtp', 'netty-codec-socks', 'netty-codec-stomp', 'netty-codec-xml', 'netty-common',
    'netty-handler', 'netty-handler-proxy', 'netty-resolver', 'netty-resolver-dns', 'netty-transport',
    'netty-transport-native-epoll', 'netty-transport-native-kqueue',
    'netty-transport-native-unix-common', 'netty-transport-rxtx', 'netty-transport-sctp',
    'netty-transport-udt',
)
NETTY_ARCHIVES = {
    '4.1.25.Final': ('d0626cd3108294d1d58c05859add27b4ef21f83b', 3823147,
                     NETTY_MODULES),
    '4.1.68.Final': ('b8266a3c93c1c051109f71d3449e5dcd5d60b333', 4515045,
                     NETTY_MODULES + ('netty-resolver-dns-native-macos',)),
}
DISPOSITIONS = {'Fixed', 'Actionable', 'Upstream-dependent', 'Not applicable', 'Risk accepted',
                'Further investigation', 'Resolved upstream'}


def canonical(purl):
    require(isinstance(purl, str), 'invalid package URL')
    value = unquote(purl.split('?', 1)[0])
    require(re.fullmatch(r'pkg:maven/[^\s/@]+/[^\s/@]+@[^\s/@]+', value), 'invalid Maven package URL')
    return value


def package_name(purl):
    return canonical(purl).split('@')[0]


def get_json(url, sha1=None):
    with urlopen(url, timeout=60) as response:
        raw = response.read()
    if sha1:
        require(hashlib.sha1(raw).hexdigest() == sha1, 'Mojang metadata SHA-1 mismatch')
    value = snapshot_scan.response_json(raw)
    require(isinstance(value, dict), 'invalid JSON object from ' + url)
    return value


def netty_modules(version):
    require(version in NETTY_ARCHIVES, 'unreviewed netty-all version: ' + version)
    return sorted('pkg:maven/io.netty/' + name + '@' + version for name in NETTY_ARCHIVES[version][2])


def embedded_netty(inventories):
    """Keep each aggregate and its original inventory intact. Query its components separately."""
    result = {}
    for scope, packages in inventories.items():
        for package in packages:
            if package_name(package) == NETTY_ALL:
                version = canonical(package).split('@')[1]
                result[f'netty-all/{version}/{scope}'] = netty_modules(version)
    return result


def runtime_inventories(versions):
    manifest = get_json(MANIFEST)
    result, evidence = {}, {}
    for version in versions:
        matches = [x for x in manifest['versions'] if x.get('id') == version and x.get('type') == 'release']
        require(len(matches) == 1, version + ': stable runtime metadata unavailable')
        spec = matches[0]
        require(spec['url'].startswith('https://piston-meta.mojang.com/') and
                re.fullmatch(r'[a-f0-9]{40}', spec['sha1']), 'untrusted Mojang metadata reference')
        metadata = get_json(spec['url'], spec['sha1'])
        require(metadata.get('id') == version and isinstance(metadata.get('libraries'), list) and
                metadata['libraries'], version + ': missing runtime inventory')
        purls = set()
        for library in metadata['libraries']:
            parts = library['name'].split(':')
            require(len(parts) in (3, 4), version + ': invalid runtime coordinate')
            if parts[:2] == ['io.netty', 'netty-all']:
                v = parts[2]
                require(len(parts) == 3 and v in NETTY_ARCHIVES, 'unreviewed netty-all coordinate')
                digest, size, _ = NETTY_ARCHIVES[v]
                path = f'io/netty/netty-all/{v}/netty-all-{v}.jar'
                require(library.get('downloads', {}).get('artifact') == {
                    'path': path, 'url': 'https://libraries.minecraft.net/' + path,
                    'sha1': digest, 'size': size}, version + ': unreviewed netty-all archive')
            # A Maven classifier is a platform variant of the same advisory package.
            purls.add(canonical(f'pkg:maven/{parts[0]}/{parts[1]}@{parts[2]}'))
        result['runtime/' + version] = sorted(purls)
        evidence[version] = {'url': spec['url'], 'sha1': spec['sha1'],
                             'library_entries': len(metadata['libraries']),
                             'maven_packages': len(purls),
                             'scope': 'all listed platform variants; native code advisories may be absent from OSV'}
    return result, evidence


def advisory_fingerprint(advisory):
    require(isinstance(advisory, dict) and advisory.get('id') and advisory.get('modified') and
            advisory.get('details') and isinstance(advisory.get('affected'), list) and advisory['affected'],
            'incomplete advisory data')
    # Any changed applicability, severity vector, or vulnerability description needs review.
    fields = {k: advisory.get(k) for k in ('id', 'aliases', 'affected', 'severity', 'details', 'withdrawn')}
    fields['severity_label'] = (advisory.get('database_specific') or {}).get('severity')
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def identity(group, purl, advisory):
    return group + '|' + canonical(purl) + '|' + advisory


def supplemental_mappings(spec):
    """Only non-target games can have a separate mapping scope."""
    versions = spec['minecraft']
    if spec.get('namespace') != 'intermediary' or spec.get('target') not in versions:
        return {}
    return {'intermediary/' + v: INTERMEDIARY + v for v in versions if v != spec['target']}


def load_ledger(value, groups, today=None):
    today = today or date.today()
    require(isinstance(value, dict) and value.get('schema') == 1 and isinstance(value.get('records'), list)
            and isinstance(value.get('inventories'), dict), 'malformed advisory ledger')
    require(set(value['inventories']) == set(groups), 'ledger compatibility groups differ')
    reviewed = date.fromisoformat(value['reviewed_on'])
    require(0 <= (today - reviewed).days <= 90, 'stale inventory baseline')
    index = {}
    for group, spec in groups.items():
        inventories = value['inventories'][group]
        expected = {'gradle'} | {'runtime/' + v for v in spec['minecraft']}
        require(isinstance(inventories, dict) and set(inventories) == expected, 'ledger inventory scopes differ')
        for names in inventories.values():
            require(isinstance(names, list) and names and len(names) == len(set(names)) and
                    all(isinstance(n, str) and package_name(n + '@0') == n for n in names),
                    'malformed inventory baseline')
    for record in value['records']:
        require(isinstance(record, dict), 'malformed advisory record')
        group, purl, advisory = record.get('group'), record.get('purl'), record.get('advisory')
        require(group in groups and isinstance(advisory, str) and re.fullmatch(r'[A-Za-z0-9._-]+', advisory),
                'invalid advisory identity')
        key = identity(group, purl, advisory)
        require(record.get('key') == key and key not in index, 'duplicate or inconsistent ledger identity')
        require(record.get('disposition') in DISPOSITIONS and
                record.get('review_status') in ('reviewed', 'awaiting investigation'), 'invalid disposition')
        require(all(isinstance(record.get(k), str) and record[k].strip()
                    for k in ('rationale', 'follow_up', 'owner', 'recheck_when')), 'missing review rationale or follow-up')
        reviewed, due = date.fromisoformat(record['reviewed_on']), date.fromisoformat(record['review_due'])
        require(reviewed <= today <= due and 0 < (due - reviewed).days <= 90, 'stale or invalid review dates')
        require(re.fullmatch(r'[a-f0-9]{64}', record.get('fingerprint', '')), 'invalid advisory fingerprint')
        scopes = record.get('scopes')
        require(isinstance(scopes, list) and scopes and all(isinstance(s, str) for s in scopes)
                and len(scopes) == len(set(scopes)), 'invalid reviewed scopes')
        # A mapping can only have one supplemental scope. An embedded module
        # may also occur directly or in several distinct parent inventories.
        baseline = value['inventories'][group]
        for scope in set(scopes) - baseline.keys():
            if scope.startswith('netty-all/'):
                parts = scope.split('/', 2)
                require(len(parts) == 3 and NETTY_ALL in baseline.get(parts[2], ()) and
                        parts[1] in NETTY_ARCHIVES and purl in netty_modules(parts[1]), 'invalid reviewed scopes')
            else:
                require(len(scopes) == 1 and supplemental_mappings(groups[group]).get(scope) == purl,
                        'invalid reviewed scopes')
        if record['disposition'] == 'Risk accepted':
            require(record.get('acceptance_reference') and record.get('accepted_by'), 'risk acceptance lacks authorization')
        for field, dispositions in (('resolution_review', ('Fixed', 'Resolved upstream')),
                                    ('applicability_review', ('Not applicable',)),
                                    ('upstream_review', ('Upstream-dependent',))):
            if field not in record:
                continue
            review = record[field]
            require(isinstance(review, dict) and set(review) ==
                    {'source_sha', 'inventory_sha256', 'reviewed_by', 'evidence_reference'} and
                    record['review_status'] == 'reviewed' and record['disposition'] in dispositions and
                    isinstance(review['source_sha'], str) and re.fullmatch(r'[a-f0-9]{40}', review['source_sha']) and
                    review['source_sha'] != '0' * 40 and isinstance(review['inventory_sha256'], str) and
                    re.fullmatch(r'[a-f0-9]{64}', review['inventory_sha256']) and
                    review['inventory_sha256'] != '0' * 64 and
                    all(isinstance(review[k], str) and review[k].strip()
                        for k in ('reviewed_by', 'evidence_reference')), 'invalid ' + field.replace('_', ' '))
        index[key] = record
    return index


def inventory_fingerprint(inventories):
    """Stable digest of the complete scoped package inventory, excluding job timestamps."""
    canonical_inventory = {scope: sorted(packages) for scope, packages in inventories.items()}
    raw = json.dumps(canonical_inventory, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


def additional_intermediary(spec, inventories):
    """Cover the other supported mapping versions, never backfill missing Gradle resolution."""
    namespace = spec.get('namespace')
    require(namespace in ('intermediary', 'official'), 'unknown mapping namespace')
    if namespace == 'official':
        return {}
    require(spec.get('target') in spec['minecraft'] and INTERMEDIARY + spec['target'] in inventories['gradle'],
            'missing Gradle target mapping')
    recorded = set().union(*inventories.values())
    return {scope: [purl] for scope, purl in supplemental_mappings(spec).items() if purl not in recorded}


def compare(group, inventories, findings, advisories, ledger, groups, today=None, source_sha=None,
            *, include_intermediary=False, include_netty=False, replay_failure=False):
    index = load_ledger(ledger, groups, today)
    require(set(inventories) == set(ledger['inventories'][group]), 'incomplete dependency inventory scopes')
    for scope, purls in inventories.items():
        require(purls and len(purls) == len(set(purls)), 'empty or duplicated inventory')
        actual = {package_name(p) for p in purls}
        missing = set(ledger['inventories'][group][scope]) - actual
        require(not missing, f'{scope}: incomplete inventory; missing {sorted(missing)}; review legitimate removals')
    inventory_sha256 = inventory_fingerprint(inventories)
    # The ledger fingerprint describes the original Gradle and launcher scopes.
    # Supplemental scopes cannot inherit those decisions.
    additional = additional_intermediary(groups[group], inventories) if include_intermediary else {}
    embedded = embedded_netty(inventories) if include_netty else {}
    scanned = {**inventories, **additional, **embedded}
    queried = set().union(*scanned.values())
    require(set(findings) <= queried, 'OSV returned an unqueried dependency')
    current = {}
    for purl, identifiers in findings.items():
        require(isinstance(identifiers, list) and identifiers, 'invalid advisory list')
        for identifier in identifiers:
            advisory = advisories.get(identifier)
            require(advisory and advisory['id'] == identifier, 'missing advisory data: ' + identifier)
            fingerprint = advisory_fingerprint(advisory)
            key = identity(group, purl, identifier)
            scopes = sorted(s for s, packages in scanned.items() if purl in packages)
            old = index.get(key)
            state = 'new' if old is None else ('changed' if old['fingerprint'] != fingerprint or
                    old['scopes'] != scopes else 'known')
            disposition = old['disposition'] if old else 'Further investigation'
            # A reviewed ledger is not risk acceptance. Unknown, actionable, high/critical
            # upstream risk and previously fixed findings always remain failing.
            severity = (advisory.get('database_specific') or {}).get('severity', 'UNKNOWN')
            # A product can change its dependency use without changing this
            # particular package, advisory fingerprint or list of scopes.
            field = 'applicability_review' if disposition == 'Not applicable' else 'upstream_review'
            review = old.get(field) if old else None
            bound = (review is not None and review['source_sha'] == source_sha and
                     review['inventory_sha256'] == inventory_sha256)
            visible_only = old and old['review_status'] == 'reviewed' and (
                disposition == 'Risk accepted' or
                (disposition == 'Not applicable' and bound) or
                (disposition == 'Upstream-dependent' and bound and severity in ('LOW', 'MODERATE') and
                 not any(s in embedded for s in scopes) and supports_warning(old, advisory)))
            failing = state != 'known' or not visible_only
            require(key not in current, 'duplicate advisory identity in scan')
            current[key] = {'key': key, 'purl': purl, 'advisory': identifier, 'scopes': scopes,
                            'state': state, 'disposition': disposition, 'failing': failing,
                            'severity': severity, 'fingerprint': fingerprint}
    absent = sorted(key for key, record in index.items() if record['group'] == group and key not in current)
    resolved = []
    pending = []
    for key in absent:
        record = index[key]
        # Historical failures cannot establish disappearance outside their query.
        # Still count a key if it was observed through any other covered scope.
        scopes = record['scopes']
        if any((s.startswith('intermediary/') and not include_intermediary) or
               (s.startswith('netty-all/') and not include_netty) for s in scopes):
            if not replay_failure or record['purl'] in queried or any(s in scanned for s in scopes):
                pending.append(key)
            continue
        review = record.get('resolution_review') or {}
        if (record['review_status'] == 'reviewed' and record['disposition'] in ('Fixed', 'Resolved upstream') and
                source_sha is not None and review.get('source_sha') == source_sha and
                review.get('inventory_sha256') == inventory_sha256):
            resolved.append(key)
        else:
            pending.append(key)
    failing = bool(pending) or any(x['failing'] for x in current.values())
    require(not replay_failure or failing, group + ': retained audit must still have a covered failure')
    return {'matches': list(current.values()), 'resolved': resolved, 'resolved_needing_review': pending,
            'inventory_sha256': inventory_sha256, 'failing': failing}


def audit(snapshot, branch, source_sha, ledger, groups):
    require(branch in {x['branch'] for x in groups.values()} and
            re.fullmatch(r'[a-f0-9]{40}', source_sha), 'invalid branch or source commit')
    group = next(g for g, spec in groups.items() if spec['branch'] == branch)
    require(snapshot.get('sha') == source_sha and snapshot.get('ref') == 'refs/heads/' + branch,
            'snapshot does not identify checked-out maintenance branch and commit')
    purls, skipped = snapshot_scan.packages(snapshot)
    require(not skipped, 'unscanned snapshot entries: ' + ', '.join(skipped))
    inventories, evidence = runtime_inventories(groups[group]['minecraft'])
    inventories['gradle'] = sorted({canonical(p) for p in purls})
    additional = additional_intermediary(groups[group], inventories)
    embedded = embedded_netty(inventories)
    all_packages = sorted(set().union(*inventories.values(), *additional.values(), *embedded.values()))
    findings = snapshot_scan.query(all_packages)
    advisories = {}
    for identifier in sorted({i for ids in findings.values() for i in ids}):
        advisories[identifier] = get_json('https://api.osv.dev/v1/vulns/' + quote(identifier, safe=''))
    comparison = compare(group, inventories, findings, advisories, ledger, groups,
                         source_sha=source_sha, include_intermediary=True, include_netty=True)
    return {'schema': 1, 'status': 'complete', 'branch': branch, 'source_sha': source_sha,
            'scanned_on': date.today().isoformat(), 'inventories': inventories,
            'runtime_manifests': evidence, 'additional_intermediary': additional,
            **({'embedded_netty': embedded} if embedded else {}),
            'findings': findings, 'advisories': advisories, **comparison}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ('snapshot', 'branch', 'source-sha', 'output'):
        parser.add_argument('--' + argument, required=True)
    parser.add_argument('--ledger', default=str(ROOT / 'docs/security-advisories.json'))
    parser.add_argument('--config', default=str(ROOT / 'release/compatibility.json'))
    args = parser.parse_args()
    try:
        report = audit(read_json(args.snapshot), args.branch, args.source_sha,
                       read_json(args.ledger), read_json(args.config)['groups'])
        counts = {state: sum(m['state'] == state for m in report['matches']) for state in ('new', 'changed', 'known')}
        print(f"{args.branch} at {args.source_sha}: {counts}; reviewed resolved: {len(report['resolved'])}; "
              f"disappeared needing review: {len(report['resolved_needing_review'])}; "
              f"unresolved/failing matches: {sum(m['failing'] for m in report['matches'])}")
        for match in report['matches']:
            print(f"{match['state']} | {match['key']} | {match['severity']} | {match['disposition']}")
        result = 1 if report['failing'] else 0
    except (Invalid, OSError, ValueError, TypeError, KeyError) as exc:
        report = {'schema': 1, 'status': 'incomplete', 'branch': args.branch,
                  'source_sha': args.source_sha, 'error': str(exc)}
        print('Dependency audit incomplete: ' + str(exc), file=sys.stderr)
        result = 2
    snapshot_scan.write_report(args.output, report)
    return result


if __name__ == '__main__':
    sys.exit(main())
