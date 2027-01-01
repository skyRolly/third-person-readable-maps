"""Check the old Patchy ABI in disposable class paths. Never install or distribute a library."""
from io import BytesIO
import os
from pathlib import Path
import re
from zipfile import ZipFile

from observe import HERE, central_bytes, digest, execute, now, pinned, require

TARGET = '4.1.142.Final'
COMPONENTS = {
    'buffer': (365950, 'f7752cc28b39be7191cc01bcb29f9cf681fb302543850764bd0f75b7df88ad20'),
    'common': (742245, '1779a6861449e82bdd3e3604b7e6ff48f1164d9ca0029ba07ff010fc3eb5343f'),
    'resolver': (37908, '99370e6f227acc1a2cdbc9d25b1527c2aa73732b42eb744a7bc0af2c27971d6d'),
    'transport': (524519, 'ff4c784a8dad33f5cb39b2b6e316e421f9b52aad64c6e55e452f9f889d89db08'),
    'transport:sources': (345409, '27e9ac65b90a1ab8e761305a92efd4e4f05e03e8320ac65bdc30386135fbbcee'),
}
SOURCE = '1c52e3841bcd2d18130e21f6e076318df3f489f6d8f286c7e4fa481bfe2fdbbb'
CALL = ('setChannelOptions:(Lio/netty/channel/Channel;Ljava/util/Map;'
        'Lio/netty/util/internal/logging/InternalLogger;)V')
# The service-based distribution does not carry an overriding Bootstrap.
PAIRS = {
    ('jre-legacy', '1.3.9'): (8, '4.1.25.Final', 14),
    ('java-runtime-alpha', '2.1.6'): (16, '4.1.25.Final', 2),
    ('java-runtime-beta', '2.1.6'): (17, '4.1.68.Final', 2),
    ('java-runtime-beta', '2.2.10'): (17, '4.1.68.Final', 1),
}


def inputs(games):
    selected = {}
    for (component, patchy), (major, version, count) in PAIRS.items():
        patch = 'com.mojang:patchy:' + patchy
        parent = 'io.netty:netty-all:' + version
        names = []
        for name, game in games.items():
            if game['component'] != component:
                continue
            candidates = [n for n in game['companion_archives'] if n.startswith('com.mojang:patchy:')]
            require(len(candidates) == 1, 'ambiguous Patchy selection')
            if candidates[0] != patch:
                continue
            modules = game['embedded_modules']
            require(game['jvm'][0] == str(major) and
                    {m['parent'] for m in modules.values()} == {parent}, 'different launcher combination')
            winners = [r['first'] for r in game['overlap_resources']
                       if r['resource'] == 'io/netty/bootstrap/Bootstrap.class']
            require(winners == ([patch] if major == 8 else []), 'unexpected Bootstrap selection')
            names.append(name)
        require(len(names) == count, 'different number of legacy launchers')
        selected[component + '-' + patchy] = dict(runtime=component, major=major, patch=patch,
                                                parent=parent, games=sorted(names))
    require({v for item in selected.values() for v in item['games']} ==
            {v for v, g in games.items() if g['embedded_modules']}, 'unaccounted aggregate')
    return selected


def insert_overload(archive, addition):
    name = 'io/netty/bootstrap/AbstractBootstrap.java'
    with ZipFile(BytesIO(archive)) as jar:
        require(jar.namelist().count(name) == 1 and jar.getinfo(name).file_size == 20094,
                'unexpected source archive')
        source = pinned(jar.read(name), SOURCE)
    anchor = b'    static void setChannelOptions(\n'
    require(source.count(anchor) == 1, 'unexpected method declarations')
    return source.replace(anchor, addition.rstrip() + b'\n\n' + anchor)


def compare(work, games, runtimes, paths, hashes):
    started = now()
    work.mkdir()
    selection = inputs(games)
    jars = []
    pins = {}
    for key, pin in COMPONENTS.items():
        artifact, _, classifier = key.partition(':')
        name = 'io.netty:netty-' + artifact + ':' + TARGET + (':' + classifier if classifier else '')
        pins[name] = pin
        raw = central_bytes(name, pins)
        if classifier:
            source_archive = raw
        else:
            jars.append(artifact + '.jar')
            (work / jars[-1]).write_bytes(raw)

    tools = Path(os.environ['JAVA_HOME']) / 'bin'
    suffix = '.exe' if os.name == 'nt' else ''
    javac, javap = (tools / (name + suffix) for name in ('javac', 'javap'))
    require(tools.is_absolute() and javac.is_file() and javap.is_file(), 'missing compiler tools')
    fragment = (HERE / 'legacy-options.java.inc').read_bytes()
    revised = insert_overload(source_archive, fragment)
    (work / 'AbstractBootstrap.java').write_bytes(revised)
    (work / 'LegacyOptions.java').write_bytes((HERE / 'LegacyOptions.java').read_bytes())
    for dest, name, deps in [('revision', 'AbstractBootstrap', jars),
                             ('control', 'LegacyOptions', ['revision', *jars])]:
        (work / dest).mkdir()
        execute([javac, '-proc:none', '-implicit:none', '--release', '8', '-encoding', 'UTF-8',
                 '-classpath', os.pathsep.join(deps), '-d', dest, name + '.java'], work)
    compiled = {f.relative_to(work).as_posix(): digest(f.read_bytes()) for f in work.rglob('*.class')}
    require(all(f.read_bytes()[:8] == bytes.fromhex('cafebabe00000034') for f in work.rglob('*.class')),
            'expected Java 8 classes')
    for component, row in selection.items():
        java = runtimes[row['runtime']]
        major = row['major']
        spec = '1.8' if major == 8 else str(major)
        patch = component + '-patchy.jar'
        original = component + '-aggregate.jar'
        for key, local in [(row['patch'], patch), (row['parent'], original)]:
            (work / local).write_bytes(pinned(paths[key].read_bytes(), hashes[key]))
        row.update(java=digest(java.read_bytes()), patch_sha256=hashes[row['patch']],
                   parent_sha256=hashes[row['parent']], results={},
                   inherited=['EventLoop.execute'] + (['ChannelFuture.isDone', 'Future.isDone'] if major == 8 else []))

        def check(role, deps, arguments, expected):
            output = execute([java, '-Xmx128m', '-XX:-UsePerfData', '-Djava.io.tmpdir=.', '-Duser.home=.',
                              '-cp', os.pathsep.join(['control', *deps]), 'io.netty.bootstrap.LegacyOptions',
                              spec, *arguments], work)
            require(output == [expected], component + ': unexpected ' + role + ' result')
            row['results'][role] = output[0]

        if major == 8:
            code = execute([javap, '-c', '-p', '-classpath', patch, 'io.netty.bootstrap.Bootstrap'], work)
            require(sum(bool(re.fullmatch(r'\s*\d+: invokestatic\s+#\d+\s+// Method ' + re.escape(CALL), line))
                        for line in code) == 1, 'different Patchy call site')
            check('original', [patch, original], ['legacy', patch, original], 'map-entry')
            check('unmodified', [patch, *jars], ['legacy', patch, 'transport.jar'], 'missing-map-entry')
            check('revision', [patch, 'revision', *jars], ['legacy', patch, 'revision'], 'map-entry')
            check('options', ['revision', *jars], ['exercise', 'revision'], 'empty-and-ordered-options')
        else:
            check('original', [patch, original], ['modern', original, original], 'array-entry')
            check('unmodified', [patch, *jars], ['modern', 'transport.jar', 'transport.jar'], 'array-entry')
    return dict(started=started, completed=now(), samples=selection, candidate=TARGET, call=CALL,
                upstream_source_sha256=SOURCE, fragment=digest(fragment), revision=digest(revised), inputs=pins,
                compiled=compiled, installed=False, game_started=False, production_observation=False,
                risk_accepted=False, authorizes_release=False)
