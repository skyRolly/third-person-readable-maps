"""Compare mod class bytes in private compiler outputs, never changing a Gradle configuration."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ORIGINS = HERE.parent / 'launcher-origins'
ROOT = HERE.parents[1]
sys.path.insert(0, str(ORIGINS))
import netty_platforms
import observe
import resolved_inputs
from observe import require

CONFIG = ROOT / 'release/compatibility.json'
PINS = HERE / 'compile-inputs.json'


def netty_plan(record, catalog):
    """Use the published class and native variants in the launcher comparison."""
    if record['embedded']:
        parent, = {entry['parent'] for entry in record['embedded'].values()}
        # The launcher job reads the real native entries. Here we only plan the same sample.
        members = {info['member'] for name, info in catalog.items()
                   if ':4.1.' in name and name.count(':') == 3}
        if parent.endswith(':4.1.25.Final'):
            members = {m for m in members if 'resolver_dns' not in m and '_x86_64.' in m}
        return sorted(netty_platforms.aggregate(parent, record['embedded'], members, catalog))
    originals = []
    for package in record['inventory']:
        if not package.startswith('pkg:maven/io.netty/'):
            continue
        module, version = package.split('/')[-1].split('@')
        matches = [k for k in catalog if k.split(':')[1] == module and k.split(':')[2][:4] == version[:4]]
        require(matches, 'unknown Netty module')
        originals.extend(k.replace(k.split(':')[2], version) for k in matches)
    return sorted(netty_platforms.split(originals, catalog))


def plans():
    _, _, games = observe.source_files()
    catalog = netty_platforms.catalog()
    info = resolved_inputs.catalog()
    netty = {key: netty_plan(row, catalog) for key, row in games.items()}
    inputs = {key: dict(row, launcher=row['launcher']['sha256'], audit_matches=row['matches'],
                        embedded_modules=row['embedded']) for key, row in games.items()}
    groups = resolved_inputs.plans(inputs, netty, info)
    catalog.update(info['libraries'])
    return games, {v: {k: catalog[k] for k in names} for (_, names), versions in groups.items() for v in versions}


def fingerprint(entries):
    data = sorted((name, value) for name, value in entries.items() if not name.startswith('minecraft-merged-'))
    return observe.digest(json.dumps(data, separators=(',', ':')).encode('ascii'))


def selection(stock, game, samples, expected):
    """Remove the original module versions only in the second javac command."""
    require(fingerprint(stock) == expected['stock'], 'different original compile archives')
    require(sum(k.startswith('minecraft-merged-') for k in stock) == 1, 'missing or ambiguous generated game')
    # Loom already resolves the loader's newer ASM in place of the game's request.
    replacements = {':'.join(k.split(':')[:2]) for k in samples if not k.startswith('org.ow2.asm:')}
    if 'at.yawk.lz4:lz4-java' in replacements:
        replacements.add('org.lz4:lz4-java')
    remove = set()
    for package in game['inventory']:
        module, version = package.removeprefix('pkg:maven/').replace('/', ':').split('@')
        if module == 'io.netty:netty-all' or module in replacements:
            # Loom includes both macOS kqueue variants even on Linux and Windows hosts.
            variants = {k.split(':')[3] for k in samples if k.startswith(module + ':') and k.count(':') == 3}
            for suffix in variants or {None}:
                key = module + ':' + version + (':' + suffix if suffix else '')
                remove.add(Path(observe.library_path(key)).name)
    require(remove and remove <= stock.keys(), 'missing displaced archive')
    retained = {n: h for n, h in stock.items() if n not in remove}
    additions = {}
    for key, record in samples.items():
        name = Path(observe.library_path(key)).name
        if key.startswith('org.ow2.asm:'):
            require(retained.get(name) == record['sha256'], 'different loader ASM')
            continue
        require(name not in additions and name not in retained, 'duplicate compile archive')
        additions[name] = record['sha256']
    alternate = {**retained, **additions}
    require(fingerprint(alternate) == expected['alternate'], 'different proposed compile archives')
    return retained, additions


def verify_files(paths, expected, digest):
    require(len(paths) == len(expected) and {p.name for p in paths} == expected.keys(), 'compile input set changed')
    for path in paths:
        require(path.resolve(strict=True) == path and path.is_file() and path.suffix == '.jar'
                and not any(c in str(path) for c in (os.pathsep, '*', '?', '\n', '\r'))
                and digest(path) == expected[path.name], 'different compile input')
        with ZipFile(path) as jar:
            if 'META-INF/MANIFEST.MF' in jar.namelist():
                manifest = jar.read('META-INF/MANIFEST.MF')
                require(not any(s.lower().startswith(b'class-path:') for s in manifest.splitlines()),
                        'untracked manifest class path')


def compile_set(root, java, environ, files, archives, release, label, digest):
    output = root / label
    output.mkdir()
    compiler = java / 'bin' / ('javac.exe' if os.name == 'nt' else 'javac')
    command = [compiler, '-J-Duser.home=' + str(root), '-J-Djava.io.tmpdir=' + str(root),
               '-proc:none', '-implicit:none', '-encoding', 'UTF-8', '-sourcepath', root / 'empty',
               '--release', str(release), '-classpath', os.pathsep.join(map(str, archives)),
               '-d', output, *files]
    subprocess.run(command, cwd=root, env=environ, stdin=subprocess.DEVNULL, check=True, timeout=120)
    classes = {}
    for file in output.rglob('*'):
        if file.is_dir():
            continue
        key = file.relative_to(output).as_posix()
        require(file.resolve() == file and key.startswith('tech/rolly/thirdpersonreadablemaps/')
                and key.endswith('.class'), 'unexpected compiler output')
        with file.open('rb') as stream:
            header = stream.read(8)
        require(header[:4] == b'\xca\xfe\xba\xbe' and int.from_bytes(header[6:8], 'big') == 44 + release,
                'different class file version')
        classes[key] = digest(file)
    expected = {p.relative_to(root / 'src/main/java').with_suffix('.class').as_posix() for p in files}
    require(expected <= classes.keys(), 'incomplete compilation')
    return classes


def compare(home, java, product, group, profile, inventory, git, environment, digest):
    spec = observe.decode(CONFIG.read_bytes())['groups'][group]
    version, release = spec['target'], spec['java']
    games, samples = plans()
    game, sample = games[version], samples[version]
    require(game['group'] == group and game['product'] == git(product, 'rev-parse', 'HEAD').decode().strip(),
            'different compilation target')
    expected = observe.decode(PINS.read_bytes())[group]
    source_names = git(product, 'ls-tree', '-r', '--name-only', 'HEAD', '--', 'src').decode('ascii').splitlines()
    sources = {name: git(product, 'show', 'HEAD:' + name) for name in source_names if name.endswith('.java')}
    require(sources and all(re.fullmatch(r'src/main/java/tech/rolly/thirdpersonreadablemaps/[A-Za-z0-9_/]+\.java',
                                         name) for name in sources), 'unexpected product source')
    root = home / 'compilation'
    root.mkdir()
    (root / 'empty').mkdir()
    files = []
    for name, data in sources.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(data)
        files.append(target)
    stock = {r['file']: r['sha256'] for r in inventory['scopes']['compile']}
    paths = [Path(p) for p in profile['scopes']['compile']]
    require(len(stock) == len(paths), 'duplicate compiler input')
    retained, additions = selection(stock, game, sample, expected)
    verify_files(paths, stock, digest)
    originals = {p.name: p for p in paths}
    requests = {k: r for k, r in sample.items() if not k.startswith('org.ow2.asm:')}
    reuse = {k: originals[name] for k, r in requests.items()
             if stock.get(name := Path(observe.library_path(k)).name) == r['sha256']}
    work = root / 'dependencies'
    work.mkdir()
    proposed = netty_platforms.prepare(work, requests, reuse)
    alternate = [p for p in paths if p.name in retained] + list(proposed.values())
    verify_files(alternate, {**retained, **additions}, digest)
    compiler = java / 'bin' / ('javac.exe' if os.name == 'nt' else 'javac')
    before = digest(compiler)
    runs = {}
    for label, archives in [('original', paths), ('alternate', alternate)]:
        result = compile_set(root, java, environment(root, java), files, archives, release, label, digest)
        require(digest(compiler) == before and all(f.read_bytes() == sources[f.relative_to(root).as_posix()]
                                                   for f in files), 'compiler or source changed')
        verify_files(archives, stock if label == 'original' else {**retained, **additions}, digest)
        runs[label] = dict(order=[p.name for p in archives], classes=result)
    verify_files(paths, stock, digest)
    require(runs['original']['classes'] == runs['alternate']['classes'], 'different product classes')
    return dict(version=version, release=release, compiler=before, inputs=expected, runs=runs,
                removed=sorted(stock.keys() - retained.keys()), added=additions,
                sources={k: observe.digest(v) for k, v in sources.items()},
                resolved=resolved_inputs.LOCK, netty=netty_platforms.LOCK, processors=False,
                product_changed=False, installed=False, security_accepted=False)
