"""Check split Netty class and resource origins without initializing transports."""
from collections import defaultdict
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from observe import (HERE, LIBRARIES, MAJORS, central_bytes, decode, digest, download, execute,
                     library_path, marker, netty_markers, now, pinned, require, tls_services)

LOCK = '474ebb82ae7e7c72c98b31c0386edaec9a226721b2a4236d544da35d3f206577'
TARGET = {'4.1': '4.1.142.Final', '4.2': '4.2.19.Final'}
SPLIT = {'netty-transport-native-epoll', 'netty-transport-native-kqueue', 'netty-resolver-dns-native-macos'}


def catalog():
    return decode(pinned((HERE / 'netty-platforms.json').read_bytes(), LOCK))


def aggregate(parent, modules, resources, pins):
    require(parent in ('io.netty:netty-all:4.1.25.Final', 'io.netty:netty-all:4.1.68.Final'),
            'unsupported aggregate')
    expected = netty_markers()[parent]
    require(expected.keys() == modules.keys() and all(row['parent'] == parent for row in modules.values()),
            'different aggregate components')
    # Native transports now put the Java classes in distinct artifacts.
    version = TARGET['4.1']
    selected = set()
    for purl in expected:
        name = purl.split('/')[-1].split('@')[0]
        if name in SPLIT:
            name = name.replace('-native-', '-classes-')
        selected.add('io.netty:' + name + ':' + version)
    variants = {info['member']: key for key, info in pins.items()
                if key.count(':') == 3 and key.split(':')[2] == version}
    required = set(variants)
    if parent.endswith(':4.1.25.Final'):
        required = {k for k in variants if k.endswith(('_x86_64.jnilib', '_x86_64.so')) and 'resolver_dns' not in k}
    require(len(required) == (6 if parent.endswith(':4.1.68.Final') else 2) and resources == required,
            'different aggregate native resources')
    require(selected <= pins.keys() and len(selected) == len(expected), 'missing component replacement')
    return selected | {variants[n] for n in resources}


def split(originals, pins):
    versions = {name.split(':')[2] for name in originals}
    require(len(versions) == 1 and len(originals) == len(set(originals)), 'mixed or duplicate Netty inputs')
    line = versions.pop().rsplit('.', 2)[0]
    require(line in TARGET, 'unsupported Netty line')
    selected = set()
    for name in originals:
        group, module, _, *classifier = name.split(':')
        selected.add(':'.join([group, module, TARGET[line], *classifier]))
    if line == '4.2':
        require(selected == {n for n in pins if n.split(':')[2] == TARGET[line]}, 'different 4.2 distribution')
    else:
        # The selected 4.1 launchers differ in whether they include the HTTP module.
        base = {'buffer', 'codec', 'common', 'handler', 'resolver', 'transport',
                'transport-classes-epoll', 'transport-native-unix-common'}
        prefix = 'io.netty:netty-'
        expected = {prefix + n + ':' + TARGET[line] for n in base}
        expected.update(prefix + 'transport-native-epoll:' + TARGET[line] + ':linux-' + arch
                        for arch in ('x86_64', 'aarch_64'))
        require(selected in (expected, expected | {prefix + 'codec-http:' + TARGET[line]}),
                'different 4.1 distribution')
    require(selected <= pins.keys(), 'missing split replacement')
    return selected


def machine(classifier, data):
    # ELF64 little-endian shared objects and 64-bit Mach-O dynamic libraries.
    if classifier.startswith('linux-'):
        cpu = {'linux-x86_64': 62, 'linux-aarch_64': 183}
        valid = (data[:7] == b'\x7fELF\x02\x01\x01' and data[16:18] == b'\x03\x00' and
                 int.from_bytes(data[18:20], 'little') == cpu.get(classifier))
    else:
        cpu = {'osx-x86_64': 0x1000007, 'osx-aarch_64': 0x100000c}
        valid = (data[:4] == b'\xcf\xfa\xed\xfe' and data[12:16] == b'\x06\x00\x00\x00' and
                 int.from_bytes(data[4:8], 'little') == cpu.get(classifier))
    require(len(data) >= 20 and valid, 'different native architecture or file type')


def reusable(work, legacy, cohort):
    previous = {key: work / 'netty' / (key.split(':')[1].removeprefix('netty-') + '.jar')
                for key in legacy['inputs'] if key.count(':') == 2}
    if cohort is not None:
        previous.update({key: work / 'cohort' / 'sample' / (key.split(':')[1] + '.jar')
                         for key in cohort['sample'] if key.startswith('io.netty:')})
    return previous


def prepare(work, pins, previous):
    inputs = {}
    for name, row in pins.items():
        filename = Path(library_path(name)).name
        if name in previous:
            with previous[name].open('rb') as stream:
                data = stream.read(row['size'] + 1)
        elif 'publisher_sha1' in row:
            data = download(LIBRARIES + library_path(name), row['size'], row['publisher_sha1'])
        else:
            data = central_bytes(name, {name: (row['size'], row['sha256'])})
        require(len(data) == row['size'], 'different Netty input size')
        pinned(data, row['sha256'])
        path = work / filename
        with path.open('xb') as stream:
            stream.write(data)
        entry = row['member']
        require(marker(path, row['sha256'], entry) == row['member_sha256'], 'different Netty marker')
        if name.count(':') == 3:
            with ZipFile(BytesIO(data)) as jar:
                machine(name.split(':')[3], jar.read(entry))
        inputs[name] = path
    return inputs


def plans(games, paths, hashes, pins):
    require(len(games) == 48 and {r['component'] for r in games.values()} == MAJORS.keys(),
            'different Netty comparison coverage')
    groups = defaultdict(list)
    embedded = {}
    for game, record in games.items():
        names = [*record['companion_archives'], *record['other_platform'], *(r['name'] for r in record['markers'])]
        originals = [n for n in names if n.startswith('io.netty:')]
        if record['embedded_modules']:
            require(len(originals) == 1 and originals[0] in netty_markers(), 'unexpected aggregate selection')
            parent = originals[0]
            if parent not in embedded:
                with ZipFile(BytesIO(pinned(paths[parent].read_bytes(), hashes[parent]))) as jar:
                    entries = [n for n in jar.namelist() if n.startswith('META-INF/native/') and not n.endswith('/')]
                    require(len(entries) == len(set(entries)), 'duplicate native resource')
                    embedded[parent] = set(entries)
            selected = aggregate(parent, record['embedded_modules'], embedded[parent], pins)
        else:
            selected = split(originals, pins)
            if any(':4.1.' in n for n in selected):
                require((len(selected) == 11) == (game in ('1.21.9', '1.21.10')), 'different HTTP selection')
        groups[record['component'], tuple(sorted(selected))].append(game)
    require({k for _, components in groups for k in components} == pins.keys(), 'uncovered sample archive')
    return groups


def measure(work, games, runtimes, classes, pins, groups, inputs):
    """One origin check per distinct JVM component and ordered archive set."""
    empty = work / 'empty.tsv'
    empty.write_bytes(b'')
    results = []
    for (component, names), versions in sorted(groups.items()):
        java = runtimes[component]
        jvm = digest(java.read_bytes())
        require(all(games[v]['java'] == jvm for v in versions), 'different sample JVM')
        rows, expected = [], []
        for name in names:
            item = pins[name]
            require(not any(c in str(inputs[name]) for c in '\t\r\n'), 'invalid sample path')
            fields = [item['sha256'], item['member'], item['member_sha256']]
            rows.append('\t'.join([str(inputs[name]), *fields]))
            kind = 'DEFINED' if item['member'].endswith('.class') else 'RESOURCE'
            expected.append('\t'.join([kind, *fields]))
        plan = work / (str(len(results)) + '.tsv')
        plan.write_bytes(('\n'.join(rows) + '\n').encode('utf-8'))
        lines = execute([java, '-XX:-UsePerfData', '-Xmx192m', '-Djava.library.path=' + str(work),
                         '-Djava.io.tmpdir=' + str(work), '-Duser.home=' + str(work),
                         '-cp', classes, 'Origin', MAJORS[component], plan, empty], work)
        require(len(lines) == len(expected) + 3 and lines[1:-2] == expected and lines[-2] == 'SYSTEM',
                'different comparison origins')
        services = tls_services(lines[-1])
        require(all(lines[0].split('\t') == ['JVM', *games[v]['jvm']] and
                    games[v]['tls_services'] == services for v in versions), 'different runtime identity')
        results.append(dict(java=jvm, component=component, versions=sorted(versions), archives=names,
                            origins=digest(('\n'.join(expected) + '\n').encode('ascii'))))
    return results


def compare(work, games, runtimes, classes, paths, hashes, previous):
    started = now()
    pins = catalog()
    groups = plans(games, paths, hashes, pins)
    work.mkdir()
    inputs = prepare(work, pins, previous)
    results = measure(work, games, runtimes, classes, pins, groups, inputs)
    return dict(started=started, completed=now(), catalog=LOCK, samples=results, native_loaded=False,
                installed=False, game_started=False, production_observation=False, authorizes_release=False)
