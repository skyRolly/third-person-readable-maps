"""Measure launcher class origins. No game entry point, security probe or release authority."""
import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha1, sha256
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPRedirectHandler
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REVIEW = ROOT / 'docs/version-consistency-1.0.0/current-validation/dependency-review-2026-12-31'
ACTIVE = ROOT / 'docs/version-consistency-1.0.0/current-evidence.json'
LOCK = '486d7f0e7918a15269a23461a211215586b62d2e343625f9473c9ed024ec6a23'
COMPANIONS = 'b88842d0c7c66b6133fa8a8a25364cd04a0882393ff841a0bb08a9ede008eaa0'
NETTY_MARKERS = '2e7bff5c484576ea68b72e2e9ff29a526d3af598022fbf82821ab103c66d83b4'
CLIENT_MARKER = 'net/minecraft/client/main/Main.class'
META = 'https://piston-meta.mojang.com/v1/'
DATA = 'https://piston-data.mojang.com/v1/objects/'
LIBRARIES = 'https://libraries.minecraft.net/'
INDEX = META + 'products/java-runtime/2ec0cc96c44e5a76b9c8b7c39df7210883d12871/all.json'
MAJORS = {'jre-legacy': 8, 'java-runtime-alpha': 16, 'java-runtime-beta': 17,
          'java-runtime-gamma': 17, 'java-runtime-delta': 21, 'java-runtime-epsilon': 25}
SYSTEMS = {'Linux': 'linux', 'Windows': 'windows-x64'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON key')
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(raw, expected):
    require(digest(raw) == expected, 'different SHA-256')
    return raw


def now():
    return datetime.now(timezone.utc).isoformat()


class Direct(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def download(url, limit, expected=None):
    """Only public publisher objects, fixed maximum sizes and bounded transient retries."""
    require(url.startswith((META, DATA, LIBRARIES)) and '..' not in url and 0 <= limit <= 100_000_000,
            'unexpected download location or size')
    for attempt in range(3):
        try:
            with build_opener(Direct()).open(url, timeout=60) as response:
                require(response.status == 200 and response.geturl() == url, 'unexpected response')
                raw = response.read(limit + 1)
                require(len(raw) <= limit, 'oversized response')
                if expected:
                    require(len(raw) == limit and sha1(raw).hexdigest() == expected, 'different publisher bytes')
                return raw
        except (URLError, TimeoutError, ConnectionError) as exc:
            if attempt == 2 or (isinstance(exc, HTTPError) and exc.code not in (429, 500, 502, 503, 504)):
                raise
            delay = 2 ** attempt
            if isinstance(exc, HTTPError) and 'Retry-After' in exc.headers:
                value = exc.headers['Retry-After']
                if not value.isdecimal() or int(value) > 30:
                    raise
                delay = max(delay, int(value))
            print('Transient read failure, retrying in', delay, 'seconds', flush=True)
            time.sleep(delay)


def central_bytes(name, pins):
    size, expected = pins[name]
    url = 'https://repo.maven.apache.org/maven2/' + library_path(name)
    for attempt in range(3):
        try:
            with build_opener(Direct()).open(url, timeout=45) as response:
                data = response.read(size + 1)
                require(response.geturl() == url and response.status == 200 and len(data) == size,
                        'unexpected Central response')
                return pinned(data, expected)
        except (URLError, TimeoutError, ConnectionError) as exc:
            if attempt == 2 or (isinstance(exc, HTTPError) and exc.code not in (429, 500, 502, 503, 504)):
                raise
            delay = (exc.headers or {}).get('Retry-After', '0') if isinstance(exc, HTTPError) else '0'
            if not delay.isdecimal() or int(delay) > 30:
                raise
            time.sleep(max(2 ** attempt, int(delay)))


def package_url(name):
    parts = name.split(':')
    require(len(parts) in (3, 4) and all(parts), 'invalid library coordinate')
    return 'pkg:maven/' + parts[0] + '/' + parts[1] + '@' + parts[2]


def scoped_matches(version, audit, inventory, *, embedded_scope=None):
    scope = embedded_scope or 'runtime/' + version
    queried = [(p, a) for p in inventory for a in audit['findings'].get(p, ())]
    expected = set(queried)
    require(len(queried) == len(expected), version + ': duplicate runtime finding')
    scoped = {}
    for row in audit['matches']:
        if scope not in row['scopes']:
            continue
        key = (row['purl'], row['advisory'])
        require(key in expected and type(row['failing']) is bool, version + ': unexpected runtime match')
        expected.remove(key)
        scoped.setdefault(key[0], {})[key[1]] = row['failing']
    require(not expected and (scoped or embedded_scope is not None), version + ': incomplete runtime matches')
    return scoped


def netty_markers():
    data = pinned((HERE / 'netty-markers.csv').read_bytes(), NETTY_MARKERS)
    result = {}
    for row in csv.DictReader(data.decode('ascii').splitlines()):
        version = row['version']
        parent = 'io.netty:netty-all:' + version
        module = package_url('io.netty:' + row['module'] + ':' + version)
        entries = result.setdefault(parent, {})
        require(module not in entries and row['marker'].endswith('.class'), 'invalid embedded marker')
        entries[module] = (row['marker'], row['sha256'])
    return result


def embedded_modules(version, audit, inventory, coords, table):
    # A component is a scope within the launcher JAR, not a second class path entry.
    jars = [n for n in coords if n.startswith('io.netty:netty-all:')]
    parents = [p for p in inventory if p.startswith('pkg:maven/io.netty/netty-all@')]
    require(len(jars) <= 1 and all(n in table for n in jars) and
            [package_url(n) for n in jars] == parents, version + ': different aggregate selection')
    suffix = '/runtime/' + version
    expected = {'netty-all/' + n.split(':')[2] + suffix: sorted(table[n]) for n in jars}
    reported = {s: keys for s, keys in audit.get('embedded_netty', {}).items() if s.endswith(suffix)}
    scopes = {s for row in audit['matches'] for s in row['scopes']
              if s.startswith('netty-all/') and s.endswith(suffix)}
    require(reported == expected and scopes <= expected.keys(), version + ': different embedded scope')
    if not jars:
        return {}
    parent, = jars
    scope, = expected
    matches = scoped_matches(version, audit, expected[scope], embedded_scope=scope)
    return {key: dict(parent=parent, scope=scope, marker=entry, sha256=sha, matches=matches.get(key, {}))
            for key, (entry, sha) in table[parent].items()}


def source_files():
    modules = netty_markers()
    lock = decode(pinned((HERE / 'origins.json').read_bytes(), LOCK))
    sources = decode(pinned((REVIEW / 'sources.json').read_bytes(), lock['source_index_sha256']))
    inventory = pinned((REVIEW / 'libraries.csv').read_bytes(), lock['libraries_sha256'])
    rows = list(csv.DictReader(inventory.decode('ascii').splitlines()))
    libraries = {r['coordinate']: r for r in rows}
    require(libraries.keys() == lock['markers'].keys() and len(libraries) == len(rows), 'library set changed')
    config = decode((ROOT / 'release/compatibility.json').read_bytes())['groups']
    active = decode(ACTIVE.read_bytes())
    requirements = decode((ROOT / 'release/minecraft-runtime-requirements.json').read_bytes())['versions']
    require(requirements.keys() == sources['launcher'].keys(), 'release requirements coverage differs')
    require(config.keys() == sources['reports'].keys() == active['audit_followups'].keys() and
            len(config) == 13, 'product set changed')
    games = {}
    for group, spec in config.items():
        row = active['audit_followups'][group]
        source = row['source_commit']
        pin = row['dependency_report']
        require(re.fullmatch(r'docs/version-consistency-1\.0\.0/current-validation/audit-followups/'
                             + re.escape(group) + r'/dependency_report-[0-9a-f]{64}\.json', pin['path']),
                'unexpected report path')
        audit = decode(pinned((ROOT / pin['path']).read_bytes(), pin['sha256']))
        require(source == sources['reports'][group]['source_commit'] == active['groups'][group]['source_commit']
                == audit['source_sha'] and audit['status'] == 'complete' and
                set(spec['minecraft']) == audit['runtime_manifests'].keys(), group + ': different product')
        for version in spec['minecraft']:
            item = sources['launcher'][version]
            manifest = audit['runtime_manifests'][version]
            require(version not in games and item['group'] == group and manifest['sha1'] == item['sha1'] and
                    manifest['url'] == item['url'] == META + 'packages/' + item['sha1'] + '/' + version + '.json',
                    version + ': different launcher')
            runtime = lock['games'][version]
            require(requirements[version] == dict(java=MAJORS[runtime['component']], metadata_sha1=item['sha1'],
                                                  metadata_url=item['url']), version + ': release requirements differ')
            inventory = audit['inventories']['runtime/' + version]
            matches = scoped_matches(version, audit, inventory)
            coords = [k for k, r in libraries.items() if version in r['versions'].split()]
            require(matches.keys() <= {package_url(k) for k in coords}, version + ': missing matched library')
            games[version] = dict(group=group, product=source, report=pin['sha256'], launcher=item,
                                  libraries=coords, matches=matches, inventory=inventory,
                                  embedded=embedded_modules(version, audit, inventory, coords, modules),
                                  library_entries=manifest['library_entries'], **runtime)
    require(len(games) == 48 and games.keys() == sources['launcher'].keys() == lock['games'].keys()
            and {r['component'] for r in games.values()} == MAJORS.keys(), 'version coverage changed')
    return lock, libraries, games


def runtime_manifest(index, platform_id, component, lock):
    pin = lock['runtimes'][platform_id + '/' + component]
    row, = index[platform_id][component]
    ref = row['manifest']
    require(row['version']['name'] == pin['version'] and ref['size'] <= 500000 and
            ref['url'] == META + 'packages/' + ref['sha1'] + '/manifest.json', 'changed runtime reference')
    raw = download(ref['url'], ref['size'], ref['sha1'])
    return decode(pinned(raw, pin['manifest_sha256']))['files'], pin


def path_parts(name):
    parts = name.split('/')
    require(all(re.fullmatch('[A-Za-z0-9_+@.=-]+', p) and not p.endswith('.') for p in parts),
            'unsafe runtime path')
    return parts


def tree_digest(mapping):
    return digest(json.dumps(mapping, sort_keys=True, separators=(',', ':')).encode('ascii'))


def install(files, pin, dest, cache, windows):
    """A private tree per component. Verify every file before any invocation."""
    require(len(files) == len({k.casefold() for k in files}), 'ambiguous runtime paths')
    requests, links = {}, {}
    dest.mkdir()
    for name, item in files.items():
        path = dest.joinpath(*path_parts(name))
        if item['type'] == 'directory':
            path.mkdir(parents=True, exist_ok=True)
        elif item['type'] == 'link':
            require(not windows and not Path(item['target']).is_absolute(), 'unexpected runtime link')
            links[path] = item['target']
        else:
            require(item['type'] == 'file', 'unexpected runtime entry')
            request = item['downloads']['raw']
            key, url = request['sha1'], request['url']
            require(re.fullmatch('[0-9a-f]{40}', key) and url.startswith(DATA + key + '/') and
                    re.fullmatch('[a-zA-Z0-9+_.$@%=-]+', url[len(DATA + key + '/'):]), 'unexpected object URL')
            require(requests.setdefault(key, request)['size'] == request['size'], 'inconsistent object size')

    def collect(key):
        path = cache / key
        if not path.exists():
            ref = requests[key]
            data = download(ref['url'], ref['size'], key)
            with path.open('xb') as stream:
                stream.write(data)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(collect, requests))
    hashes = {}
    for name, item in files.items():
        if item['type'] == 'file':
            raw = (cache / item['downloads']['raw']['sha1']).read_bytes()
            target = dest / name
            with target.open('xb') as stream:
                stream.write(raw)
            if item['executable'] and not windows:
                target.chmod(0o500)
            hashes[name] = digest(target.read_bytes())
    require(tree_digest(hashes) == pin['files_sha256'], 'runtime file set changed')
    for path, target in links.items():
        resolved = (path.parent / target).resolve(strict=True)
        require(dest in resolved.parents, 'external runtime link')
        path.symlink_to(target)
    java = dest / ('bin/java.exe' if windows else 'bin/java')
    require(java.is_file() and not java.is_symlink(), 'missing launcher')
    return java


def applicable(item, row, version, system):
    rules = item.get('rules', [])
    if version not in row['conditional_versions'].split():
        require(not rules, 'unexpected conditional library')
        return True
    os_name = {'netty-transport-native-epoll': 'linux', 'netty-transport-native-kqueue': 'osx'}[
        item['name'].split(':')[1]]
    require(rules == [{'action': 'allow', 'os': {'name': os_name}}], 'different native platform rules')
    return os_name == system


def launcher(version, game, system, libraries):
    spec = game['launcher']
    raw = pinned(download(spec['url'], 2_000_000), spec['sha256'])
    require(sha1(raw).hexdigest() == spec['sha1'], 'launcher SHA-1 differs')
    doc = decode(raw)
    component = game['component']
    require(doc['id'] == version and doc['type'] == 'release' and
            doc['javaVersion'] == {'component': component, 'majorVersion': MAJORS[component]},
            version + ': different Java requirement')
    client = doc['downloads']['client']
    require(client['url'] == DATA + client['sha1'] + '/client.jar', 'unexpected client location')
    return (client, *select_libraries(version, game, system, libraries, doc['libraries']))


def companion_applies(item, system):
    # These are the only rule forms in the pinned launchers. Legacy
    # classifiers for separate native extraction are not Java archives.
    rules = item.get('rules', [])
    if rules == []:
        return True
    if rules == [{'action': 'allow'}, {'action': 'disallow', 'os': {'name': 'osx'}}]:
        return True
    for name in ('osx', 'linux', 'windows'):
        if rules == [{'action': 'allow', 'os': {'name': name}}]:
            return system == {'linux': 'linux', 'windows': 'windows-x64', 'osx': 'osx'}[name]
    raise ValueError('unknown companion platform rule')


def select_libraries(version, game, system, libraries, entries):
    require(system in SYSTEMS.values(), 'unsupported system')
    require(len(entries) == game['library_entries'] and
            sorted({package_url(i['name']) for i in entries}) == game['inventory'],
            version + ': launcher inventory differs')
    reviewed = {package_url(n) for n in game['libraries']}
    selected, excluded, companions, positions = [], [], {}, {}
    for index, item in enumerate(entries):
        name = item['name']
        ref = item['downloads']['artifact']
        if name not in game['libraries']:
            # A package URL collapses classifiers. Check every matching
            # coordinate before applying OS exclusions, including on Windows.
            require(package_url(name) not in reviewed, version + ': unreviewed classifier ' + name)
            if companion_applies(item, system):
                require(companions.setdefault(name, ref) == ref, 'conflicting archive: ' + name)
                positions.setdefault(name, index)
            continue
        row = libraries[name]
        require(ref['sha1'] == row['sha1'] and ref['size'] == int(row['bytes']) and
                ref['url'] == LIBRARIES + ref['path'], 'different library source')
        if applicable(item, row, version, system):
            selected.append(name)
            positions[name] = index
        else:
            excluded.append(name)
    require(sorted(selected + excluded) == sorted(game['libraries']), version + ': incomplete library selection')
    return selected, excluded, companions, positions


def library_path(name):
    group, module, version, *classifiers = name.split(':')
    filename = '-'.join([module, version, *classifiers]) + '.jar'
    relative = '/'.join([group.replace('.', '/'), module, version, filename])
    path_parts(relative)
    return relative


def class_names(raw, name='', markers=()):
    classes = set()
    with ZipFile(BytesIO(raw)) as jar:
        # Include versioned entries even when this VM would select the base.
        for entry in jar.namelist():
            target = re.sub(r'^META-INF/versions/[0-9]+/', '', entry)
            require(target not in markers, name + ': competing marker ' + target)
            if target.endswith('.class') and target != 'module-info.class':
                classes.add(target)
    return classes


CODEC_RESOURCES = (
    'com/fasterxml/aalto/AsyncXMLInputFactory.class',
    'com/fasterxml/aalto/stax/InputFactoryImpl.class',
    'com/aayushatharva/brotli4j/Brotli4jLoader.class',
    'com/aayushatharva/brotli4j/decoder/DecoderJNI.class',
    'com/github/luben/zstd/Zstd.class',
    'io/netty/handler/codec/xml/XmlDecoder.class',
    'io/netty/handler/codec/xml/XmlFrameDecoder.class',
    'io/netty/handler/codec/compression/BrotliDecoder.class',
    'io/netty/handler/codec/compression/SnappyFrameDecoder.class',
    'io/netty/handler/codec/compression/ZstdDecoder.class',
    'net/jpountz/lz4/LZ4Factory.class',
    'net/jpountz/lz4/LZ4FastDecompressor.class',
    'net/jpountz/lz4/LZ4Exception.class',
    'io/netty/handler/codec/compression/Lz4FrameDecoder.class',
)


def system_resources(line):
    tag, *items = line.split('\t')
    require(tag == 'SYSTEM' and len(items) == len(CODEC_RESOURCES) and set(items) <= {'0', '1'},
            'incomplete JVM resource record')
    return [key for key, present in zip(CODEC_RESOURCES, items) if present == '1']


def archive_indexes(client, names, entries):
    """Preserve empty inventories, including companions outside the marker loader."""
    require(set(names) <= entries.keys(), 'missing class index')
    require('client' not in names and len(names) == len(set(names)), 'ambiguous archive index')
    roots = {'client': class_names(client), **{name: entries[name] for name in names}}
    haproxy = {name: sorted(c for c in classes if c.startswith('io/netty/handler/codec/haproxy/'))
               for name, classes in roots.items()}
    bridges = ('io/netty/internal/tcnative/', 'org/apache/tomcat/jni/', 'org/conscrypt/')
    adapters = {'io/netty/handler/ssl/' + cls + '.class' for cls in
                ('SslHandler', 'JdkSslEngine', 'OpenSslEngine', 'ReferenceCountedOpenSslEngine')}
    tls = {name: sorted(c for c in classes if c in adapters or c.startswith(bridges))
           for name, classes in roots.items()}
    optional = {name: sorted(classes.intersection(CODEC_RESOURCES)) for name, classes in roots.items()}
    return haproxy, tls, optional


def tls_services(line):
    """Read the publisher JVM's TLS service list in registry order."""
    fields = line.split('\t')
    require(len(fields) >= 4, 'missing TLS service record')
    tag, count, *values = fields
    require(tag == 'TLS' and len(values) % 2 == 0 and count == str(len(values) // 2),
            'incomplete TLS service record')
    providers = []
    seen = set()
    for name, implementation in zip(values[::2], values[1::2]):
        require(re.fullmatch(r'[A-Za-z0-9_.-]+', name) and name not in seen and
                re.fullmatch(r'[A-Za-z0-9_.$]+', implementation), 'invalid TLS service registration')
        seen.add(name)
        providers.append(dict(provider=name, implementation=implementation))
    return providers


def companion_overlaps(selected, companions, positions, classes):
    """Record possible alternatives, without inferring a runtime winner from manifest order."""
    result = []
    for name in selected:
        for other in companions:
            common = classes[name] & classes[other]
            if common:
                result.append(dict(library=name, library_position=positions[name], companion=other,
                                   companion_position=positions[other], classes=sorted(common)))
    return result


def check_companion(name, ref, expected, markers, *, retain_for=(), directory=None, keep=False):
    """Keep verified copies outside the marker loader for overlaps and requested comparisons."""
    path = library_path(name)
    require(ref['path'] == path and ref['url'] == LIBRARIES + path, 'unexpected companion source')
    raw = pinned(download(ref['url'], ref['size'], ref['sha1']), expected)
    entries = class_names(raw, name, markers)
    if keep or not entries.isdisjoint(retain_for):
        dest = directory / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open('xb') as stream:
            stream.write(raw)
    return expected, entries


def library_archive(name, row, directory):
    relative = library_path(name)
    filename = relative.rsplit('/', 1)[1]
    raw = download(LIBRARIES + relative, int(row['bytes']), row['sha1'])
    with (directory / filename).open('xb') as stream:
        stream.write(pinned(raw, row['sha256']))
    return directory / filename, class_names(raw)


def marker(path, expected, name, *, components=()):
    # Read every marker from the same verified copy, including aggregate members.
    with ZipFile(BytesIO(pinned(path.read_bytes(), expected))) as jar:
        names = set(jar.namelist())
        require(len(names) == len(jar.infolist()), 'ambiguous marker archive')
        if 'META-INF/MANIFEST.MF' in names:
            require(b'\nclass-path:' not in jar.read('META-INF/MANIFEST.MF').lower(), 'external class path')
        if 'META-INF/INDEX.LIST' in names:
            lines = jar.read('META-INF/INDEX.LIST').decode('ascii').splitlines()
            require([s for s in lines if s.endswith('.jar')] == [path.name], 'external archive index')
        versioned = [s for s in names if s.startswith('META-INF/versions/')]
        for entry in [name, *(item['marker'] for item in components)]:
            require(entry in names and not any(s.endswith('/' + entry) for s in versioned),
                    'missing or versioned marker')
        for item in components:
            require(digest(jar.read(item['marker'])) == item['sha256'], 'different embedded class bytes')
        return digest(jar.read(name))


def resource_plan(overlaps, positions, paths, hashes):
    """One manifest-ordered resource lookup per shared name, including every competing archive."""
    owners = {}
    for pair in overlaps:
        for entry in pair['classes']:
            owners.setdefault(entry, set()).update([pair['library'], pair['companion']])
    rows, expected, records = [], [], []
    for entry, names in sorted(owners.items()):
        require(re.fullmatch(r'[a-zA-Z0-9_$/-]+[.]class', entry) and not entry.startswith('/'),
                'unsupported resource name')
        require(len({positions[n] for n in names}) == len(names) >= 2, 'ambiguous manifest positions')
        fields, copies = [entry], []
        for i, name in enumerate(sorted(names, key=positions.__getitem__)):
            path, archive = paths[name], hashes[name]
            require(not any(c in str(path) for c in '\r\n\t'), 'invalid resource path')
            value = marker(path, archive, entry)
            fields.extend([str(path), archive, value])
            expected.append('\t'.join(['COPY', entry, str(i), archive, value]))
            copies.append(dict(name=name, position=positions[name], archive=archive, digest=value))
        rows.append('\t'.join(fields))
        records.append(dict(resource=entry, first=copies[0]['name'], copies=copies))
    return rows, expected, records


def java_env(work):
    # Nothing from the runner environment is forwarded except the Windows system root.
    env = dict(HOME=str(work), USERPROFILE=str(work), TMP=str(work), TEMP=str(work), LANG='C', TZ='UTC')
    if os.name == 'nt':
        env['SystemRoot'] = os.environ['SystemRoot']
        env['PATH'] = str(Path(env['SystemRoot']) / 'System32')
    else:
        # Older JVMs also use the native locale to decode filesystem paths.
        env['LANG'] = 'C.UTF-8'
        env['PATH'] = '/usr/bin:/bin'
    return env


def execute(command, work, timeout=60):
    result = subprocess.run([str(x) for x in command], env=java_env(work), stdin=subprocess.DEVNULL,
                            cwd=work, timeout=timeout, capture_output=True)
    if result.returncode:
        raise ValueError('Java tool failed: ' + result.stderr.decode('ascii', 'replace')[:600])
    return result.stdout.decode('ascii').splitlines()


def compile_reader(home, work):
    classes = work / 'classes'
    classes.mkdir()
    javac = home / 'bin' / ('javac.exe' if os.name == 'nt' else 'javac')
    require(javac.is_absolute() and javac.is_file(), 'missing JDK compiler')
    execute([javac, '-proc:none', '-encoding', 'US-ASCII', '--release', '8', '-classpath', classes,
             '-d', classes, HERE / 'Origin.java'], work)
    data = (classes / 'Origin.class').read_bytes()
    require(data[:8] == bytes.fromhex('cafebabe00000034'), 'unexpected reader class version')
    return classes, digest(data)


def measure(version, game, choice, java, classes, paths, libraries, lock, parent, *, entries, overlaps=(), hashes=None):
    spec, selected, excluded, companions, positions = choice
    component = game['component']
    major = MAJORS[component]
    work = parent / version
    work.mkdir()
    client = work / 'client.jar'
    rows, expected, measured = [], [], []
    try:
        raw = download(spec['url'], spec['size'], spec['sha1'])
        client.write_bytes(pinned(raw, game['client_sha256']))
        targets = [('client', client, game['client_sha256'], CLIENT_MARKER)]
        targets.extend((n, paths[n], libraries[n]['sha256'], lock['markers'][n]) for n in selected)
        embedded = game.get('embedded', {})
        require(all(item['parent'] in selected for item in embedded.values()),
                version + ': missing aggregate on this platform')
        for name, path, archive, entry in targets:
            require(entry and '\t' not in str(path) and '\n' not in str(path), 'invalid marker')
            members = [item for item in embedded.values() if item['parent'] == name]
            receipt = marker(path, archive, entry, components=members)
            kind = 'DEFINED' if entry.endswith('.class') else 'RESOURCE'
            rows.append('\t'.join([str(path), archive, entry, receipt]))
            expected.append('\t'.join([kind, archive, entry, receipt]))
            measured.append(dict(name=name, archive=archive, marker=entry, digest=receipt, kind=kind))
        for item in embedded.values():
            name, entry, receipt = item['parent'], item['marker'], item['sha256']
            archive = libraries[name]['sha256']
            rows.append('\t'.join([str(paths[name]), archive, entry, receipt]))
            expected.append('\t'.join(['DEFINED', archive, entry, receipt]))
        resources, checks, copies = resource_plan(overlaps, positions, paths, hashes)
        plan = work / 'resources.tsv'
        plan.write_bytes(''.join(row + '\n' for row in resources).encode('utf-8'))
        expected.extend(checks)
        manifest = work / 'inputs.tsv'
        manifest.write_bytes(('\n'.join(rows) + '\n').encode('utf-8'))
        lines = execute([java, '-XX:-UsePerfData', '-Xmx192m', '-Djava.library.path=' + str(work),
                         '-Djava.io.tmpdir=' + str(work), '-Duser.home=' + str(work),
                         '-cp', classes, 'Origin', major, manifest, plan, *CODEC_RESOURCES], work)
        require(len(lines) == len(expected) + 3 and lines[1:-2] == expected,
                version + ': different class origin results')
        heading = lines[0].split('\t')
        require(len(heading) == 5 and heading[:2] == ['JVM', str(major)] and heading[2]
                and heading[3].startswith(platform.system()) and heading[4].lower() in ('amd64', 'x86_64'),
                version + ': wrong JVM platform or version')
        services = tls_services(lines[-1])
        ambient = system_resources(lines[-2])
        haproxy, tls, optional = archive_indexes(raw, [*selected, *companions], entries)
        return dict(minecraft=version, group=game['group'], product=game['product'], audit=game['report'],
                    launcher=game['launcher']['sha256'], component=component, jvm=heading[1:],
                    java=digest(java.read_bytes()), markers=measured, other_platform=excluded,
                    companion_class_overlaps=list(overlaps), overlap_resources=copies,
                    audit_matches=game['matches'], embedded_modules=embedded,
                    haproxy_classes=haproxy, tls_classes=tls, tls_services=services,
                    codec_resources=optional, system_codec_resources=ambient,
                    companion_archives=sorted(companions), utc=now())
    finally:
        client.unlink(missing_ok=True)


def observe(base, work, *, compare=None, cohort=None, callback=None):
    system = SYSTEMS[platform.system()]
    require(platform.machine().lower() in ('amd64', 'x86_64'), 'requires native x64 host')
    lock, libraries, games = source_files()
    pins = decode(pinned((HERE / 'companions.json').read_bytes(), COMPANIONS))
    index = download(INDEX, 4_000_000)
    classes, reader = compile_reader(Path(os.environ['JAVA_HOME']), work)
    cache = work / 'objects'
    cache.mkdir()
    libdir = work / 'libraries'
    libdir.mkdir()
    with ThreadPoolExecutor(max_workers=5) as pool:
        versions = sorted(games)
        choices = dict(zip(versions, pool.map(lambda v: launcher(v, games[v], system, libraries), versions)))
        companions, markers = {}, {}
        for version, (_, chosen, _, extra, _) in choices.items():
            visible = {lock['markers'][n] for n in chosen} | {CLIENT_MARKER}
            visible.update(item['marker'] for item in games[version]['embedded'].values())
            for name, item in extra.items():
                require(companions.setdefault(name, item) == item, 'conflicting archive: ' + name)
                markers.setdefault(name, set()).update(visible)
        require(companions.keys() <= pins.keys(), 'unreviewed companion archive')

        verified, paths, entries = {}, {}, {}
        active = sorted({name for _, names, _, _, _ in choices.values() for name in names})
        require(companions.keys().isdisjoint(active), 'ambiguous companion role')
        archives = pool.map(lambda n: library_archive(n, libraries[n], libdir), active)
        for name, (path, names) in zip(active, archives):
            paths[name], entries[name] = path, names
        needed = set().union(*entries.values())
        directory = work / 'companions'

        keep = set()
        if cohort is not None:
            from cohort import plan
            keep.update(r['original'] for r in plan())

        def check(name):
            return check_companion(name, companions[name], pins[name], markers[name],
                                   retain_for=needed, directory=directory,
                                   keep=name in keep or (compare is not None and name.startswith('com.mojang:patchy:')))

        for name, (archive, names) in zip(companions, pool.map(check, companions)):
            verified[name], entries[name] = archive, names
            paths[name] = directory / library_path(name)
    hashes = {**verified, **{n: libraries[n]['sha256'] for n in active}}

    def sample(version, runtime):
        _, selected, _, extra, positions = choices[version]
        overlaps = companion_overlaps(selected, extra, positions, entries)
        return measure(version, games[version], choices[version], runtime, classes, paths, libraries,
                       lock, work, entries=entries, overlaps=overlaps, hashes=hashes)

    results, runtimes, executables = {}, {}, {}
    for component in MAJORS:
        files, pin = runtime_manifest(decode(index), system, component, lock)
        java = install(files, pin, work / component, cache, system == 'windows-x64')
        runtimes[component] = pin
        executables[component] = java
        subset = [v for v in versions if games[v]['component'] == component]
        print(system, component, pin['version'], len(subset), 'launchers', flush=True)
        with ThreadPoolExecutor(max_workers=3) as pool:
            for row in pool.map(sample, subset, [java] * len(subset)):
                results[row['minecraft']] = row
    require(results.keys() == games.keys(), 'incomplete sample')
    if compare is not None:
        from legacy_netty import compare as run_netty
        compare.update(run_netty(work / 'netty', results, executables, paths, hashes))
    if cohort is not None:
        from cohort import compare as run_cohort
        game = results['26.3']
        cohort.update(run_cohort(work / 'cohort', game, executables[game['component']], paths, hashes))
    if callback is not None:
        from legacy_callback import compare as run_callback
        callback.update(run_callback(work / 'callback', results, executables, paths, hashes))
    if compare is not None:
        import netty_platforms
        previous = netty_platforms.reusable(work, compare, cohort)
        compare['platforms'] = netty_platforms.compare(work / 'platforms', results, executables, classes,
                                                       paths, hashes, previous)
        if cohort is not None and callback is not None:
            import resolved_inputs
            compare['resolved'] = resolved_inputs.compare(work, results, executables, classes,
                                                           compare['platforms'], cohort, callback)
    return dict(base, completed=now(), kind='publisher-class-origins-only', system=system, games=results,
                selector=digest(ACTIVE.read_bytes()), reader=reader, lock=LOCK, runtime_index=digest(index),
                embedded_pins=NETTY_MARKERS,
                index_changed=digest(index) != lock['original_index_sha256'], runtimes=runtimes,
                companion_pins=COMPANIONS, checked_companions=verified, companion_classes_loaded=False,
                game_started=False, mod_loaded=False, risk_accepted=False,
                production_observation=False, authorizes_release=False)


def bind_comparison(comparison, report, origin_bytes):
    # Duplicate keyword names must fail instead of overwriting either identity.
    return dict(**comparison, origin_sha256=digest(origin_bytes),
                **{k: report[k] for k in ('source', 'run', 'attempt', 'event', 'system', 'selector')})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compare-netty', type=Path, help='Separate output for the temporary ABI comparison')
    parser.add_argument('--compare-cohort', type=Path, help='Private 26.3 library comparison output')
    parser.add_argument('--compare-callback', type=Path, help='Guava callback compatibility output')
    args = parser.parse_args()
    require(re.fullmatch('[0-9a-f]{40}', args.source), 'expected a full commit')

    def check_source():
        git = ['git', '-c', 'core.longpaths=true']
        head = subprocess.check_output([*git, 'rev-parse', 'HEAD'], cwd=ROOT).decode('ascii').strip()
        require(head == args.source, 'unexpected checkout')
        subprocess.run([*git, 'diff', '--quiet', 'HEAD', '--'], cwd=ROOT, check=True)

    check_source()
    source = dict(source=args.source, started=now(), run=os.getenv('GITHUB_RUN_ID'),
                  attempt=os.getenv('GITHUB_RUN_ATTEMPT'), event=os.getenv('GITHUB_EVENT_NAME'))
    with tempfile.TemporaryDirectory(prefix='origins-') as folder:
        comparison = {} if args.compare_netty else None
        cohort = {} if args.compare_cohort else None
        callback = {} if args.compare_callback else None
        if comparison is not None or cohort is not None or callback is not None:
            sys.path.insert(0, str(HERE))
        report = observe(source, Path(folder).resolve(), compare=comparison, cohort=cohort, callback=callback)
    check_source()
    with args.output.open('x', encoding='ascii') as out:
        json.dump(report, out, sort_keys=True, indent=2)
        out.write('\n')
    for path, values in [(args.compare_netty, comparison), (args.compare_cohort, cohort),
                         (args.compare_callback, callback)]:
        if values is None:
            continue
        bound = bind_comparison(values, report, args.output.read_bytes())
        with path.open('x', encoding='ascii') as out:
            json.dump(bound, out, sort_keys=True, indent=2)
            out.write('\n')
    print('Measured class origins for 48 launchers. No game execution or release credit.')


if __name__ == '__main__':
    main()
