"""Restore a removed API only in a private source comparison for Guava 21.0 callers."""
from io import BytesIO
import os
from pathlib import Path
from zipfile import ZipFile

from observe import HERE, central_bytes, digest, execute, now, pinned, require

ORIGINAL = 'com.google.guava:guava:21.0'
CANDIDATE = 'com.google.guava:guava:33.7.2-jre'
SUPPORT = 'com.google.guava:failureaccess:1.0.3'
MEMBER = 'com/google/common/util/concurrent/Futures.java'
SOURCE = '001f7c4507a3185a555154c7dd8534ab0ea61cfa2416cbfa6b9dcad07b6d3375'
RESULT = 'immediate deferred failure cancelled explicit-executor'
PINS = {
    'com.google.errorprone:error_prone_annotations:2.50.0':
        (20252, '4667724877f1d37a689202da191e23efa7657c62eef93ccdac406eccfe5cdd0a'),
    'com.google.guava:failureaccess:1.0.3':
        (10763, 'cbfc3906b19b8f55dd7cfd6dfe0aa4532e834250d7f080bd8d211a3e246b59cb'),
    'com.google.guava:guava:33.7.2-jre':
        (3057659, 'b530942257fb935f8b2cfaa5f8eb5bd59c555fd8e8d01b8ce98912e077ea606c'),
    'com.google.guava:guava:33.7.2-jre:sources':
        (1899515, 'ab6a8934d352629e6d87087a79808b827b64ed18cff6c6b551be99cd8e03244c'),
    'com.google.j2objc:j2objc-annotations:3.1':
        (16762, '84d3a150518485f8140ea99b8a985656749629f6433c92b80c75b36aba3b099b'),
    'org.jspecify:jspecify:1.0.1':
        (3064, '070d75f261fe4c5b8202508366715f7f2d4660f88c8ef7e6d3575e48c9683b66'),
}


def revise(archive, addition):
    with ZipFile(BytesIO(archive)) as jar:
        require(jar.namelist().count(MEMBER) == 1 and jar.getinfo(MEMBER).file_size == 65685,
                'unexpected Futures source archive')
        source = pinned(jar.read(MEMBER), SOURCE)
    require(source.count(b'\n}') == 1 and source.endswith(b'\n}\n'), 'unexpected Futures class boundary')
    return source[:-2] + b'\n' + addition.rstrip() + b'\n}\n'


def select(games, archive):
    selection = {'jre-legacy': [], 'java-runtime-alpha': []}
    for version, game in games.items():
        found = [m for m in game['markers'] if m['name'].startswith('com.google.guava:guava:')]
        require(len(found) == 1, 'different Guava selection')
        if found[0]['name'] != ORIGINAL:
            continue
        component = game['component']
        require(found[0]['archive'] == archive and component in selection, 'different Guava archive or runtime')
        selection[component].append(version)
    require(len(selection['jre-legacy']) == 14 and sorted(selection['java-runtime-alpha']) == ['1.17', '1.17.1'],
            'different Guava 21.0 scope')
    return {k: sorted(v) for k, v in selection.items()}


def compare(work, games, runtimes, paths, hashes):
    started = now()
    work.mkdir()
    selected = select(games, hashes[ORIGINAL])
    raw = pinned(paths[ORIGINAL].read_bytes(), hashes[ORIGINAL])
    (work / 'original.jar').write_bytes(raw)
    fragment = (HERE / 'legacy-callback.java.inc').read_bytes()
    sources = central_bytes(CANDIDATE + ':sources', PINS)
    code = revise(sources, fragment)
    (work / 'Futures.java').write_bytes(code)
    control = (HERE / 'LegacyCallback.java').read_bytes()
    (work / 'LegacyCallback.java').write_bytes(control)
    jars = {}
    for name in PINS:
        if not name.endswith(':sources'):
            jars[name] = name.split(':')[1] + '.jar'
            (work / jars[name]).write_bytes(central_bytes(name, PINS))
    compiler = Path(os.environ['JAVA_HOME']) / 'bin' / ('javac.exe' if os.name == 'nt' else 'javac')
    require(compiler.is_absolute() and compiler.is_file(), 'missing compiler')
    for output, source, dependencies in (('control', 'LegacyCallback.java', ['original.jar']),
                                         ('revision', 'Futures.java', list(jars.values()))):
        (work / output).mkdir()
        execute([compiler, '-proc:none', '-implicit:none', '--release', '8', '-encoding', 'UTF-8',
                 '-cp', os.pathsep.join(dependencies), '-d', output, source], work)
    compiled = {}
    for f in work.rglob('*.class'):
        data = f.read_bytes()
        require(data[:8] == bytes.fromhex('cafebabe00000034'), 'unexpected class version')
        compiled[f.relative_to(work).as_posix()] = digest(data)
    with ZipFile(work / jars[CANDIDATE]) as jar:
        prefix = MEMBER[:-5]
        expected = {name for name in jar.namelist() if name == prefix + '.class' or name.startswith(prefix + '$')}
        require({k.split('/', 1)[1] for k in compiled if k.startswith('revision/')} == expected,
                'different Futures class family')

    sample = [jars[CANDIDATE], jars[SUPPORT]]
    results = {}
    for component, versions in selected.items():
        java = runtimes[component]
        spec = '1.8' if component == 'jre-legacy' else '16'
        binary = digest(java.read_bytes())
        require(all(games[v]['java'] == binary for v in versions), 'different Java binary')
        records = {}
        for role, inputs, expected in (('original', ['original.jar'], RESULT),
                                       ('unmodified', sample, 'no-two-argument-callback'),
                                       ('revision', ['revision', *sample], RESULT)):
            lines = execute([java, '-Xmx96m', '-XX:-UsePerfData', '-Djava.io.tmpdir=.', '-Duser.home=.',
                             '-cp', os.pathsep.join(['control', *inputs]), 'LegacyCallback', inputs[0], spec], work)
            require(lines == [expected], component + ': unexpected callback result for ' + role)
            records[role] = lines[0]
        results[component] = dict(java=binary, games=versions, results=records)
    return dict(started=started, completed=now(), control=digest(control), original=hashes[ORIGINAL],
                candidate=CANDIDATE, inputs=PINS, upstream_source_sha256=SOURCE, fragment=digest(fragment),
                revision=digest(code), compiled=compiled, samples=results, installed=False, game_started=False,
                production_observation=False, risk_accepted=False, authorizes_release=False)
