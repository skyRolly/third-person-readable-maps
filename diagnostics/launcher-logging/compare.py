"""Compare logging provider selection in private JVMs without a client, mod or log messages."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha1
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
from urllib.request import build_opener
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'launcher-origins'))
import observe as origins
from observe import decode, digest, now, pinned, require

HISTORY = origins.ROOT / 'docs/version-consistency-1.0.0/current-validation/default-logging-2027-01-01'
HISTORIC = '07d87c1d61963288ea083a29d732db6a77915c08c0d16d245aff1584aabc769a'
READER = '627f3224dddec8caf986424cd720aee6d767cad8b488d3d291ba5b5694f16c3b'
FILTER = 'f11a269176e1d7b927a0308eeb7ecb5610ff8f8d06b1cad1f898d04e9e495425'
LOG = 'org.apache.logging.log4j:log4j-'
FACADE = 'org.slf4j:slf4j-api:'
CENTRAL = {
    LOG + 'api:2.26.1': (351428, 'f1810a4704ccce019d02bba029dc02a4f2ac0c997f647b465e7d409c1927f822'),
    LOG + 'core:2.26.1': (2015459, '2ec8c3bf5a6d7c89be8620116a2fc973f7dda1ad0261ad393c4d4726edfd3dcb'),
    LOG + 'slf4j2-impl:2.26.1': (30212, 'cbdfb4c2bcc10f0927c61036db54924250f3924ecd13ea913cefe4f99c08fa66'),
}
BINDING = 'org.apache.logging.slf4j.Log4jLoggerFactory'


def comparison(name):
    if name.startswith(LOG + 'slf4j'):
        return LOG + 'slf4j2-impl:2.26.1'
    if name.startswith(FACADE):
        return FACADE + '2.0.17'
    if name.startswith(LOG):
        return name.rsplit(':', 1)[0] + ':2.26.1'
    return name


def selected_inputs(version, game, history, metadata):
    """Check only the logging subset. Require unconditional libraries in their original order."""
    require(history['version'] == metadata['id'] == version and metadata['type'] == 'release'
            and history['manifest'] == game['launcher']['sha1'] and history['product'] == game['product']
            and history['group'] == game['group'] and history['component'] == game['component']
            and metadata['javaVersion'] == {'component': game['component'], 'majorVersion': history['java']}
            and history['java'] == origins.MAJORS[game['component']], version + ': source differs')
    config = metadata['logging']['client']
    xml = config['file']
    require(config['type'] == 'log4j2-xml' and config['argument'] == '-Dlog4j.configurationFile=$' + '{path}'
            and xml['id'] == history['config'] and xml['id'] in ('client-1.12.xml', 'client-1.21.2.xml')
            and xml['url'] == origins.DATA + xml['sha1'] + '/' + xml['id'], 'different logging configuration')
    provider = history['appenders']['SysOut']['layout_source']
    require(provider.startswith(('com.mojang:patchy:', 'com.mojang:logging:')), 'unexpected layout provider')
    wanted = [name for name in history['classpath_order'] if name == provider or name.startswith((LOG, FACADE))]
    actual = [row for row in metadata['libraries']
              if row['name'] == provider or row['name'].startswith((LOG, FACADE))]
    require([r['name'] for r in actual] == wanted and len(set(wanted)) == len(wanted)
            and provider in wanted and set(history['sources'].values()) <= set(wanted)
            and all('rules' not in r for r in actual), version + ': different logging libraries')
    refs = {xml['id']: (xml, history['xml_sha256'])}
    for row in actual:
        name = row['name']
        ref = row['downloads']['artifact']
        require(ref['path'] == origins.library_path(name) and ref['url'] == origins.LIBRARIES + ref['path'],
                'unexpected logging archive')
        refs[name] = (ref, history['classpath'][name])
    return wanted, refs


def plan(games, fetch):
    archive = pinned((HISTORY / 'observations.zip').read_bytes(), HISTORIC)
    refs, cases, mapping = {}, {}, {}
    with ZipFile(BytesIO(archive)) as z:
        for version, game in games.items():
            history = decode(z.read(version + '.json'))
            raw = pinned(fetch(game['launcher']['url'], 2_000_000), game['launcher']['sha256'])
            require(sha1(raw).hexdigest() == game['launcher']['sha1'], 'different launcher SHA-1')
            selected, inputs = selected_inputs(version, game, history, decode(raw))
            for name, item in inputs.items():
                require(refs.setdefault(name, item) == item, 'conflicting logging inputs')
            links = dict(product=game['product'], group=game['group'], audit=game['report'],
                         launcher=game['launcher']['sha256'])
            for mode, libraries in [('selected', selected), ('comparison', list(map(comparison, selected)))]:
                spec = dict(component=game['component'], xml=history['config'], libraries=libraries)
                case = digest(json.dumps(spec, sort_keys=True).encode('ascii'))
                expected = {}
                for key, entry in history['appenders'].items():
                    values = [entry['appender'], entry['app_source'], entry['layout'], entry['layout_source'],
                              history['selected'][key][1]]
                    if mode == 'comparison':
                        values[1], values[3] = comparison(values[1]), comparison(values[3])
                    expected[key] = values
                item = dict(spec, appenders=expected)
                require(cases.setdefault(case, item) == item, 'inconsistent provider expectations')
                links[mode] = case
            mapping[version] = links
    require(set().union(*(set(t['libraries']) for t in cases.values())) | {t['xml'] for t in cases.values()}
            == refs.keys() | CENTRAL.keys(), 'unbound logging input')
    return refs, cases, mapping


def central_bytes(name):
    size, expected = CENTRAL[name]
    url = 'https://repo.maven.apache.org/maven2/' + origins.library_path(name)
    for attempt in range(3):
        try:
            with build_opener(origins.Direct()).open(url, timeout=45) as response:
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


def place(root, name, raw):
    if name.endswith('.xml'):
        require(name in ('client-1.12.xml', 'client-1.21.2.xml') and b'<!' not in raw and b'$' + b'{' not in raw,
                'unexpected XML source')
        path = root / name
    else:
        path = root / origins.library_path(name).rsplit('/', 1)[1]
        with ZipFile(BytesIO(raw)) as jar:
            names = jar.namelist()
            info = jar.read('META-INF/MANIFEST.MF').lower().replace(b'\r', b'\n')
            require(len(names) == len(set(names)) and 'META-INF/INDEX.LIST' not in names and
                    b'\nclass-path:' not in b'\n' + info, 'unexpected archive links or duplicate entries')
    with path.open('xb') as f:
        f.write(raw)
    return path


def one(names, prefix):
    match, = [n for n in names if n.startswith(prefix)]
    return match


def check_output(lines, case, paths, host):
    """Require exact file identities for both the facade binding and all configured root appenders."""
    names = case['libraries']
    require(len(lines) >= 5, 'missing JVM output')
    info = lines[0].split('\t')
    require(len(info) == 3 and info[0] == 'PLATFORM' and info[1].startswith(host)
            and info[2].lower() in ('amd64', 'x86_64'), 'wrong platform')
    providers = {'API': one(names, LOG + 'api:'), 'CORE': one(names, LOG + 'core:')}
    index = 1
    if any(n.startswith(FACADE) for n in names):
        api = one(names, FACADE)
        binding = one(names, LOG + 'slf4j')
        require(lines[index].split('\t') == ['SLF4J', str(paths[api]), BINDING, str(paths[binding])],
                'different SLF4J provider')
        providers.update(slf4j=api, factory=BINDING, bridge=binding)
        index += 1
    java = lines[index].split('\t')
    require(len(java) == 2 and java[0] == 'JAVA' and java[1], 'missing JVM version')
    expected = [mode + '\t' + str(paths[providers[mode]]) for mode in ('API', 'CORE')]
    for key, (app, origin, layout, source, pattern) in sorted(case['appenders'].items()):
        require(source in names and origin in names, 'external provider')
        expected.append('\t'.join(['ROOT', key, app, str(paths[origin]), layout, str(paths[source]), pattern]))
    require(lines[index+1:] == expected + ['CONFIGURED'], 'different logging configuration or origins')
    return dict(jvm=java[1], os=info[1], arch=info[2], providers=providers)


def read_measurement(raw, case, paths, host):
    """Count startup diagnostics separately. Do not search for valid-looking subsets."""
    lines = raw.splitlines(keepends=True)
    marker = b'BINDING\t1'
    starts = [i for i, line in enumerate(lines) if line.rstrip(b'\r\n') == marker]
    require(len(starts) == 1, 'missing or duplicate binding header')
    start, = starts
    names = {b'PLATFORM', b'SLF4J', b'JAVA', b'API', b'CORE', b'ROOT', b'CONFIGURED', b'BINDING'}
    require(all(line.rstrip(b'\r\n').split(b'\t', 1)[0] not in names for line in lines[:start]),
            'measurement record before binding header')
    startup = b''.join(lines[:start])
    body = [line.rstrip(b'\r\n').decode('utf-8') for line in lines[start+1:]]
    result = check_output(body, case, paths, host)
    return dict(result, startup_bytes=len(startup), startup_sha256=digest(startup))


def check_case(root, java, classes, case, paths, hashes):
    start = now()
    items = case['libraries']
    xml = paths[case['xml']]
    for key in [case['xml'], *items]:
        path = paths[key]
        require(path.is_file() and not path.is_symlink() and digest(path.read_bytes()) == hashes[key],
                'private input changed')
    with tempfile.TemporaryDirectory(dir=root) as private:
        work = Path(private)
        args = [java, '-XX:-UsePerfData', '-Xmx192m', '-Djava.awt.headless=true', '-Duser.home=' + private,
                '-Djava.io.tmpdir=' + private, '-Djava.library.path=' + private,
                '-Dlog4j.configurationFile=' + str(xml), '-cp',
                os.pathsep.join(str(p) for p in [classes, *(paths[n] for n in items)]),
                'Binding', xml, str(origins.MAJORS[case['component']]),
                'slf4j' if any(n.startswith(FACADE) for n in items) else 'legacy']
        if sys.platform == 'linux':
            firewall = HISTORY / 'offline.py.txt'
            pinned(firewall.read_bytes(), FILTER)
            args = [sys.executable, '-IB', firewall, *args]
        proc = subprocess.run(args, env=origins.java_env(work), cwd=work, stdin=subprocess.DEVNULL,
                              timeout=60, capture_output=True)
        require(proc.returncode == 0, 'logging reader failed, exit ' + str(proc.returncode))
        result = read_measurement(proc.stdout, case, paths, platform.system())
        if result['startup_bytes']:
            print('Provider startup output (bytes, SHA-256)', result['startup_bytes'],
                  result['startup_sha256'], flush=True)
        return dict(case, **result, start=start, end=now(), java=digest(java.read_bytes()),
                    stdout=digest(proc.stdout), stderr=digest(proc.stderr), stderr_bytes=len(proc.stderr))


def compile_reader(root):
    home = Path(os.environ['JAVA_HOME'])
    compiler = home / 'bin' / ('javac.exe' if os.name == 'nt' else 'javac')
    require(compiler.is_absolute() and compiler.is_file(), 'JDK required')
    folder = root / 'classes'
    folder.mkdir()
    helper = HISTORY / 'LayoutIdentity.java'
    pinned(helper.read_bytes(), READER)
    origins.execute([compiler, '-proc:none', '-encoding', 'US-ASCII', '--release', '8',
                     '-cp', folder, '-d', folder, helper, HERE / 'Binding.java'], root)
    hashes = {}
    for file in ('LayoutIdentity.class', 'Binding.class'):
        data = (folder / file).read_bytes()
        require(data[:8] == bytes.fromhex('cafebabe00000034'), 'different class target')
        hashes[file] = digest(data)
    return folder, hashes


def run(root):
    host = platform.system()
    system = origins.SYSTEMS[host]
    require(platform.machine().lower() in ('amd64', 'x86_64') and
            not any(c in str(root) for c in (os.pathsep, '*', '?', '\t', '\r', '\n')), 'unsafe runtime path or host')
    lock, _, games = origins.source_files()
    classes, readers = compile_reader(root)
    refs, cases, mapping = plan(games, origins.download)
    cache = root / 'cache'
    cache.mkdir()
    hashes = {k: v[1] for k, v in {**refs, **CENTRAL}.items()}

    def stage(key):
        if key in CENTRAL:
            return place(root, key, central_bytes(key))
        ref, expected = refs[key]
        return place(root, key, pinned(origins.download(ref['url'], ref['size'], ref['sha1']), expected))

    with ThreadPoolExecutor(max_workers=4) as pool:
        paths = dict(zip(hashes, pool.map(stage, hashes)))
    index = origins.download(origins.INDEX, 4_000_000)
    runtimes, results = {}, {}
    for component in origins.MAJORS:
        files, pin = origins.runtime_manifest(decode(index), system, component, lock)
        java = origins.install(files, pin, root / component, cache, os.name == 'nt')
        runtimes[component] = pin
        for key, case in cases.items():
            if case['component'] == component:
                print(component, key, flush=True)
                results[key] = check_case(root, java, classes, case, paths, hashes)
    require(results.keys() == cases.keys(), 'missing measurement')
    return dict(selector=digest(origins.ACTIVE.read_bytes()), history=HISTORIC, games=mapping, inputs=hashes,
                classes=readers, cases=results, system=system, index=digest(index), runtimes=runtimes,
                game_started=False, changes_installed=False, security_accepted=False, authorizes_release=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and not sys.flags.optimize and re.fullmatch('[0-9a-f]{40}', args.source),
            'expected isolated Python and a full source SHA')

    def check():
        git = ['git', '-c', 'core.longpaths=true']
        require(subprocess.check_output([*git, 'rev-parse', 'HEAD'], cwd=origins.ROOT).decode().strip() == args.source,
                'checkout changed')
        subprocess.run([*git, 'diff', '--quiet', 'HEAD', '--'], cwd=origins.ROOT, check=True)

    check()
    start = now()
    with tempfile.TemporaryDirectory(prefix='binding-') as folder:
        result = run(Path(folder).resolve())
    check()
    result.update(source=args.source, run=os.getenv('GITHUB_RUN_ID'), attempt=os.getenv('GITHUB_RUN_ATTEMPT'),
                  event=os.getenv('GITHUB_EVENT_NAME'), start=start, end=now())
    with args.output.open('x', encoding='ascii') as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write('\n')
    print(len(result['cases']), 'provider checks across', len(result['games']), 'launcher selections.')


if __name__ == '__main__':
    main()
