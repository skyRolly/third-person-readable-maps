"""Validate dated publisher examples offline. Never add them to the product selection."""
import csv
from hashlib import sha1
import re

from rehearsal_inputs import decode, require, sha256, verified, zip_members

DIRECTORY = 'docs/version-consistency-1.0.0/current-validation/publisher-adoption-2027-01-01/'
ARCHIVE = 'bf735cc6e62c947cca15d08800a0c61197c8165f2493f792897719984bbc8a46'
EXAMPLES = ('26.4', '26.4.1')
SELECTED = {'1.21.11': '1.21.11', '26.1': '26.1-26.2', '26.1.1': '26.1-26.2',
            '26.1.2': '26.1-26.2', '26.2': '26.1-26.2', '26.3': '26.3'}
LZ4 = 'at.yawk.lz4/lz4-java'
FIXES = {
    'io.netty/netty-codec-http': {'GHSA-8c42-7qj2-3j46': '4.2.17.Final'},
    'io.netty/netty-handler': {'GHSA-fccg-mwvh-qqg4': '4.2.17.Final'},
    LZ4: {'GHSA-343h-94h5-c4wr': '1.11.4', 'GHSA-4v53-57pg-c464': '1.11.2',
          'GHSA-6cx8-rjf8-pr8g': '1.11.2', 'GHSA-gm45-99xc-r7wv': '1.11.4',
          'GHSA-xx22-p4ch-683r': '1.11.1'},
}


def originals(read):
    names = ['version_manifest_v2.json', 'launcher-compare.json', 'compare_payloads.py', 'comparison.json',
             'endpoints.json', 'payloads.json', 'query.json']
    names.extend(game + suffix for game in EXAMPLES for suffix in ('.json', '-server.json'))
    names.extend('selected/' + game + '.json' for game in SELECTED)
    archive = verified(read(DIRECTORY + 'comparison.zip'), ARCHIVE, 'publisher package')
    files = zip_members(archive, names, 'publisher package')
    require(read(DIRECTORY + 'compare_payloads.py') == files['compare_payloads.py'], 'different PE comparison')
    return files


def modules(data):
    items = [row for row in data['libraries'] if row['name'].startswith(('io.netty:', 'at.yawk.lz4:'))]
    result = {}
    for item in items:
        group, name, version, *classifier = item['name'].split(':')
        result[(group, name, *classifier)] = (item.get('rules'), version)
    require(len(result) == len(items) == 16, 'missing or duplicate library or classifier')
    return result


def publisher(files):
    catalogue = files['version_manifest_v2.json']
    require(sha256(catalogue) == decode(files['launcher-compare.json'])['sha256'], 'different publisher index')
    entries = decode(catalogue)['versions']
    query = decode(files['query.json'])
    rows = decode(files['comparison.json'])['archives']
    archives = {r['name']: r for r in rows}
    require(len(archives) == len(rows) == 18, 'different publisher components')
    expected = {}
    for game in EXAMPLES:
        record, = [x for x in entries if x['id'] == game and x['type'] == 'release']
        raw = files[game + '.json']
        launcher = decode(raw)
        server = decode(files[game + '-server.json'])
        require(sha1(raw).hexdigest() == record['sha1'] and launcher['id'] == server['version'] == game
                and server['client_manifest'] == sha256(raw) and server['publisher'] == launcher['downloads']['server']
                and server['server_run'] is False, 'different reference source')
        inventory = set()
        for row in launcher['libraries']:
            group, name, version, *_ = row['name'].split(':')
            inventory.add(f'pkg:maven/{group}/{name}@{version}')
        require(sorted(inventory) == query['packages'] and set(query['findings']) <= inventory,
                'incomplete reference package query')
        matching = [x for x in launcher['libraries'] if x['name'].startswith(('io.netty:', 'at.yawk.lz4:',
                                                                          'com.google.guava:'))]
        require(len(matching) == len(rows) and {x['name'] for x in matching} == archives.keys(),
                'different reference library set')
        for item in matching:
            name = item['name']
            ref, library = archives[name], server['libraries'][name]
            asset = item['downloads']['artifact']
            require(asset == ref['manifest'] and library['identical'] is True and
                    library['sha1'] == ref['actual']['sha1'] == asset['sha1'] and
                    library['bytes'] == ref['actual']['bytes'] == asset['size'] and
                    library['sha256'] == ref['actual']['sha256'], 'different client or server library')
        layout = modules(launcher)
        require(not expected or layout == expected, 'inconsistent example platform rules')
        expected = layout
    require(all(v == ('4.2.19.Final' if k[0] == 'io.netty' else '1.12.1-mojang')
                for k, (_, v) in expected.items()), 'mixed publisher versions')
    for package in FIXES:
        name = tuple(package.split('/'))
        rule, version = expected[name]
        entry = archives[':'.join((*name, version))]
        require(rule is None, 'conditional publisher example')
        if package != LZ4:
            require(entry['identical'] is True and entry['actual'] == entry['reference'], 'different Netty payload')
        else:
            match = decode(files['payloads.json'])
            require(match['central'] == entry['reference']['sha256'] and
                    match['publisher'] == entry['actual']['sha256'] and
                    entry['different'] == [match['changed']] == ['net/jpountz/util/windows/amd64/liblz4-java.dll'] and
                    match['entries'] == match['identical'] + 1 == 118 and match['class_count'] == 85 and
                    match['native_count'] == 9 and match['pe']['signature_trust_checked'] is False,
                    'missing LZ4 payload comparison')
    return expected, archives


def numeric(version):
    require(re.fullmatch(r'[0-9]+[.][0-9]+[.][0-9]+(?:[.]Final)?', version), 'unexpected release version')
    return tuple(map(int, version.removesuffix('.Final').split('.')))


def decisions(read, old, reports):
    """Reconstruct witnesses from the original sources and comparison-only inventories."""
    files = originals(read)
    layout, archives = publisher(files)
    review = old['distribution_review']
    path = review['reference'].rsplit('/', 1)[0] + '/libraries.csv'
    csv_data = verified(read(path), review['libraries.csv'], 'original library inventory')
    original = {r['coordinate']: r for r in csv.DictReader(csv_data.decode('ascii').splitlines())}
    query = decode(files['query.json'])
    ends = decode(files['endpoints.json'])
    require(not set(EXAMPLES).intersection(v for r in reports.values() for v in r['runtime_manifests']),
            'reference game entered the release selection')
    expected = {}
    for game, group in SELECTED.items():
        raw = files['selected/' + game + '.json']
        report = reports[group]
        data = decode(raw)
        require(data['id'] == game and sha1(raw).hexdigest() == report['runtime_manifests'][game]['sha1'],
                'different selected launcher')
        selected = modules(data)
        require({k: rule for k, (rule, _) in selected.items()} == {k: rule for k, (rule, _) in layout.items()},
                'different platform rule or classifier')
        for package, fixes in FIXES.items():
            pair = tuple(package.split('/'))
            version = selected[pair][1]
            adopted = layout[pair][1]
            upstream = '1.12.1' if package == LZ4 else adopted
            name = ':'.join(pair)
            ref = archives[name + ':' + adopted]
            actual = original[name + ':' + version]
            item, = [x for x in data['libraries'] if x['name'] == name + ':' + version]
            purl = 'pkg:maven/' + package + '@' + version
            require(purl in report['inventories']['runtime/' + game] and game in actual['versions'].split()
                    and not actual['conditional_versions'] and actual['sha1'] == item['downloads']['artifact']['sha1']
                    and actual['sha256'] != ref['actual']['sha256'], 'different selected library')
            for identifier, fixed in fixes.items():
                require(identifier in report['findings'][purl], 'original finding absent')
                advisory = report['advisories'][identifier]
                ranges = [a for a in advisory['affected'] if a['package']['name'] == name
                          and a['package']['ecosystem'] == 'Maven']
                affected, = [a for a in ranges if version in a['versions']]
                require(advisory['database_specific']['severity'] in ('MODERATE', 'LOW') and
                        any(e.get('fixed') == fixed for r in affected['ranges'] for e in r['events']) and
                        not any(v in a['versions'] for a in ranges for v in (upstream, adopted)),
                        'not a low or moderate same-package update')
                line = 1 if package == LZ4 else 2
                require(numeric(version) < numeric(fixed) <= numeric(upstream) and
                        numeric(version)[:line] == numeric(fixed)[:line] == numeric(upstream)[:line] and
                        version.endswith('.Final') == fixed.endswith('.Final') == upstream.endswith('.Final'),
                        'different release line')
                # A boundary for one ID can still match other advisories. Only the
                # later publisher examples require a completely empty result.
                boundary = 'pkg:maven/' + package + '@' + fixed
                require(boundary in ends['packages'] and identifier not in ends['findings'].get(boundary, []),
                        'affected upstream boundary')
                for v, response in ((adopted, query), (upstream, ends if package == LZ4 else query)):
                    candidate = 'pkg:maven/' + package + '@' + v
                    require(candidate in response['packages'] and not response['findings'].get(candidate),
                            'missing or affected reference package')
                key = '|'.join((group, purl, identifier))
                expected[key] = dict(package=package, fixed=fixed, adopted=adopted, other_game=EXAMPLES[-1],
                                     other_launcher_sha1=sha1(files[EXAMPLES[-1] + '.json']).hexdigest(),
                                     other_library_sha1=ref['actual']['sha1'], other_library_sha256=ref['actual']['sha256'],
                                     original_library_sha256=actual['sha256'], other_report_sha256=sha256(files['query.json']),
                                     upstream_version=upstream, upstream_sha256=ref['reference']['sha256'])
    require(len(expected) == 23, 'incomplete publisher decision set')
    return expected
