"""Measure launcher class origins. No game entry point, security probe or release authority."""
import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import platform
import re
import subprocess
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


def source_files():
    lock = decode(pinned((HERE / 'origins.json').read_bytes(), LOCK))
    sources = decode(pinned((REVIEW / 'sources.json').read_bytes(), lock['source_index_sha256']))
    inventory = pinned((REVIEW / 'libraries.csv').read_bytes(), lock['libraries_sha256'])
    rows = list(csv.DictReader(inventory.decode('ascii').splitlines()))
    libraries = {r['coordinate']: r for r in rows}
    require(libraries.keys() == lock['markers'].keys() and len(libraries) == len(rows), 'library set changed')
    config = decode((ROOT / 'release/compatibility.json').read_bytes())['groups']
    active = decode(ACTIVE.read_bytes())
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
            require(version not in games and item['group'] == group and
                    audit['runtime_manifests'][version]['sha1'] == item['sha1'] and
                    item['url'] == META + 'packages/' + item['sha1'] + '/' + version + '.json',
                    version + ': different launcher')
            packages = {m['purl'] for m in audit['matches'] if 'runtime/' + version in m['scopes']}
            coords = [k for k, r in libraries.items() if version in r['versions'].split()]
            purls = {'pkg:maven/' + k.replace(':', '/', 1).replace(':', '@', 1).split(':')[0] for k in coords}
            require(packages and packages <= purls, version + ': missing matched library')
            games[version] = dict(group=group, product=source, report=pin['sha256'], launcher=item,
                                  libraries=coords, **lock['games'][version])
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
    selected, excluded = [], []
    for item in doc['libraries']:
        name = item['name']
        if name not in game['libraries']:
            continue
        row = libraries[name]
        ref = item['downloads']['artifact']
        require(ref['sha1'] == row['sha1'] and ref['size'] == int(row['bytes']) and
                ref['url'] == LIBRARIES + ref['path'], 'different library source')
        (selected if applicable(item, row, version, system) else excluded).append(name)
    require(sorted(selected + excluded) == sorted(game['libraries']), version + ': incomplete library selection')
    return client, selected, excluded


def library_archive(name, row, directory):
    group, module, version, *classifiers = name.split(':')
    filename = '-'.join([module, version, *classifiers]) + '.jar'
    relative = '/'.join([group.replace('.', '/'), module, version, filename])
    path_parts(relative)
    raw = download(LIBRARIES + relative, int(row['bytes']), row['sha1'])
    with (directory / filename).open('xb') as stream:
        stream.write(pinned(raw, row['sha256']))
    return directory / filename


def marker(path, expected, name):
    pinned(path.read_bytes(), expected)
    with ZipFile(path) as jar:
        names = jar.namelist()
        require(len(names) == len(set(names)) and name in names, 'missing or ambiguous marker')
        if 'META-INF/MANIFEST.MF' in names:
            require(b'\nclass-path:' not in jar.read('META-INF/MANIFEST.MF').lower(), 'external class path')
        if 'META-INF/INDEX.LIST' in names:
            lines = jar.read('META-INF/INDEX.LIST').decode('ascii').splitlines()
            require([s for s in lines if s.endswith('.jar')] == [path.name], 'external archive index')
        require(not any(s.startswith('META-INF/versions/') and s.endswith('/' + name) for s in names),
                'versioned marker needs separate review')
        return digest(jar.read(name))


def java_env(work):
    # Nothing from the runner environment is forwarded except the Windows system root.
    env = dict(HOME=str(work), USERPROFILE=str(work), TMP=str(work), TEMP=str(work), LANG='C', TZ='UTC')
    if os.name == 'nt':
        env['SystemRoot'] = os.environ['SystemRoot']
        env['PATH'] = str(Path(env['SystemRoot']) / 'System32')
    else:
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


def measure(version, game, choice, java, classes, paths, libraries, lock, parent):
    spec, selected, excluded = choice
    component = game['component']
    major = MAJORS[component]
    work = parent / version
    work.mkdir()
    client = work / 'client.jar'
    rows, expected, measured = [], [], []
    try:
        raw = download(spec['url'], spec['size'], spec['sha1'])
        client.write_bytes(pinned(raw, game['client_sha256']))
        targets = [('client', client, game['client_sha256'], 'net/minecraft/client/main/Main.class')]
        targets.extend((n, paths[n], libraries[n]['sha256'], lock['markers'][n]) for n in selected)
        for name, path, archive, entry in targets:
            require(entry and '\t' not in str(path) and '\n' not in str(path), 'invalid marker')
            receipt = marker(path, archive, entry)
            kind = 'DEFINED' if entry.endswith('.class') else 'RESOURCE'
            rows.append('\t'.join([str(path), archive, entry, receipt]))
            expected.append('\t'.join([kind, archive, entry, receipt]))
            measured.append(dict(name=name, archive=archive, marker=entry, digest=receipt, kind=kind))
        manifest = work / 'inputs.tsv'
        manifest.write_bytes(('\n'.join(rows) + '\n').encode('utf-8'))
        lines = execute([java, '-XX:-UsePerfData', '-Xmx192m', '-Djava.library.path=' + str(work),
                         '-Djava.io.tmpdir=' + str(work), '-cp', classes, 'Origin', major, manifest], work)
        require(lines and lines[1:] == expected, version + ': different class origin results')
        heading = lines[0].split('\t')
        require(len(heading) == 5 and heading[:2] == ['JVM', str(major)] and heading[2]
                and heading[3].startswith(platform.system()) and heading[4].lower() in ('amd64', 'x86_64'),
                version + ': wrong JVM platform or version')
        return dict(minecraft=version, group=game['group'], product=game['product'], audit=game['report'],
                    launcher=game['launcher']['sha256'], component=component, jvm=heading[1:],
                    java=digest(java.read_bytes()), markers=measured, other_platform=excluded, utc=now())
    finally:
        client.unlink(missing_ok=True)


def observe(base, work):
    system = SYSTEMS[platform.system()]
    require(platform.machine().lower() in ('amd64', 'x86_64'), 'requires native x64 host')
    lock, libraries, games = source_files()
    index = download(INDEX, 4_000_000)
    classes, reader = compile_reader(Path(os.environ['JAVA_HOME']), work)
    cache = work / 'objects'
    cache.mkdir()
    libdir = work / 'libraries'
    libdir.mkdir()
    with ThreadPoolExecutor(max_workers=5) as pool:
        versions = sorted(games)
        choices = dict(zip(versions, pool.map(lambda v: launcher(v, games[v], system, libraries), versions)))
        active = sorted({name for _, names, _ in choices.values() for name in names})
        paths = dict(zip(active, pool.map(lambda n: library_archive(n, libraries[n], libdir), active)))
    results, runtimes = {}, {}
    for component in MAJORS:
        files, pin = runtime_manifest(decode(index), system, component, lock)
        java = install(files, pin, work / component, cache, system == 'windows-x64')
        runtimes[component] = pin
        subset = [v for v in versions if games[v]['component'] == component]
        print(system, component, pin['version'], len(subset), 'launchers', flush=True)
        with ThreadPoolExecutor(max_workers=3) as pool:
            reports = pool.map(lambda v: measure(v, games[v], choices[v], java, classes, paths, libraries, lock, work),
                               subset)
            for row in reports:
                results[row['minecraft']] = row
    require(results.keys() == games.keys(), 'incomplete sample')
    return dict(base, completed=now(), kind='publisher-class-origins-only', system=system, games=results,
                selector=digest(ACTIVE.read_bytes()), reader=reader, lock=LOCK, runtime_index=digest(index),
                index_changed=digest(index) != lock['original_index_sha256'], runtimes=runtimes,
                game_started=False, mod_loaded=False, risk_accepted=False,
                production_observation=False, authorizes_release=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True)
    parser.add_argument('--output', type=Path, required=True)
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
        report = observe(source, Path(folder).resolve())
    check_source()
    with args.output.open('x', encoding='ascii') as out:
        json.dump(report, out, sort_keys=True, indent=2)
        out.write('\n')
    print('Measured class origins for 48 launchers. No game execution or release credit.')


if __name__ == '__main__':
    main()
