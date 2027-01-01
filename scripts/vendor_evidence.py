"""Conservative release-line checks for upstream warnings. A match is never a local upgrade."""
import re


def _parts(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,9}(?:[.][0-9]{1,9}){1,3}(?:[.]Final)?', value):
        return ()
    return tuple(int(part) for part in value.removesuffix('.Final').split('.'))


def supports_warning(row, advisory):
    """Check the package, range and vendor line independently of the reviewer's classification."""
    owner = row.get('ownership_review')
    review = row.get('upstream_review')
    if (not isinstance(owner, dict) or not isinstance(review, dict) or
            row.get('disposition') != 'Upstream-dependent' or row.get('review_status') != 'reviewed' or
            row['advisory'] != advisory.get('id') or advisory.get('withdrawn') or
            advisory.get('database_specific', {}).get('severity') not in ('LOW', 'MODERATE')):
        return False
    if any(not review.get(k) or review[k] != owner.get(k) for k in ('source_sha', 'inventory_sha256')):
        return False
    names = {'vendor_example', 'native_vendor_example'} & owner.keys()
    if len(names) != 1:
        return False
    field = names.pop()
    example = owner[field]
    if not isinstance(example, dict) or not isinstance(example.get('other_game'), str) or not example['other_game']:
        return False
    if 'runtime/' + example['other_game'] in row['scopes']:
        return False
    purl, _, current = row['purl'].partition('@')
    package = purl.removeprefix('pkg:maven/')
    if not (re.fullmatch('[a-f0-9]{40}', str(example.get('other_launcher_sha1'))) and
            re.fullmatch('[a-f0-9]{64}', str(example.get('other_report_sha256')))):
        return False
    adopted = example.get('adopted')
    if field == 'native_vendor_example':
        transport = example.get('transport')
        if (transport not in ('epoll', 'kqueue') or package != 'io.netty/netty-transport-native-' + transport
                or advisory['id'] != 'GHSA-w573-9ffj-6ff9' or adopted != '4.2.15.Final' or
                current != '4.2.7.Final' or example['other_game'] != '26.2' or
                example.get('classifier_review_sha256') !=
                '2ebcf886256e8358c3825b5c7713c8c0afbbd155ea7be1fe5d237755d986d57c'):
            return False
        fixed = upstream = adopted
    else:
        if (example.get('package') != package or not re.fullmatch('[a-f0-9]{40}', str(example.get('other_library_sha1')))
                or not all(re.fullmatch('[a-f0-9]{64}', str(example.get(k))) for k in
                           ('original_library_sha256', 'other_library_sha256'))
                or example['original_library_sha256'] == example['other_library_sha256']):
            return False
        fixed = example.get('fixed')
        upstream = example.get('upstream_version', adopted)
        if upstream != adopted:
            # The only suffixed publisher build with a separately reviewed byte comparison.
            if (package, adopted, upstream, example.get('other_library_sha256'), example.get('upstream_sha256')) != (
                    'at.yawk.lz4/lz4-java', '1.12.1-mojang', '1.12.1',
                    'a810a2a0c9f06dfb0a654fdc95d4c065336e71118bc794c7f04b3f4f39e72a3e',
                    'c75bfbc6980e8b90ee76c75ec5b67058b6b9bfa1e19af6a3cf75dccde533e750'):
                return False
    start, boundary, witness = map(_parts, (current, fixed, upstream))
    line = 2 if package.startswith('io.netty/') else 1
    if not (start and boundary and witness and start < boundary <= witness and
            start[:line] == boundary[:line] == witness[:line] and
            current.endswith('.Final') == fixed.endswith('.Final') == upstream.endswith('.Final')):
        return False
    matches = [s for s in advisory['affected'] if s.get('package') == {
        'name': package.replace('/', ':'), 'ecosystem': 'Maven', 'purl': purl}]
    if any(adopted in s.get('versions', ()) or upstream in s.get('versions', ()) for s in matches):
        return False
    return any(event.get('fixed') == fixed for s in matches if current in s.get('versions', ())
               for span in s.get('ranges', ()) for event in span.get('events', ()))


def unsupported(ledger):
    for row in ledger['records']:
        if row['disposition'] != 'Upstream-dependent' or 'upstream_review' not in row:
            continue
        advisory = ledger['advisories'][row['advisory']]
        if (advisory['database_specific']['severity'] in ('LOW', 'MODERATE')
                and not supports_warning(row, advisory)):
            yield row['key']
