"""Check the reviewed Gradle input sets on publisher JVMs without executing a build or a game."""
from collections import defaultdict
import json
from pathlib import Path

import netty_platforms as platforms
from observe import HERE, decode, digest, library_path, now, package_url, pinned, require

LOCK = '7d21c3405578ebf9c21b0f1ef076e3a26c09f3c37331b38cd964e71d53ab798b'


def catalog():
    return decode(pinned((HERE / 'resolved-libraries.json').read_bytes(), LOCK))


def matched_packages(game):
    return set(game['audit_matches']) | {
        p for p, row in game['embedded_modules'].items() if row['matches']
    }


def check_replacements(game, selection, known):
    """Check coverage against the selected audit, including warnings. This is not a new scan."""
    packages = {package_url(name) for name in selection}
    modules = {p.split('@')[0] for p in packages}
    require(not packages.intersection(known), 'comparison retains a matched library')
    embedded = game['embedded_modules']
    matched = matched_packages(game)
    # The platform planner verifies every member and native variant of a split aggregate.
    if embedded:
        parent, = {package_url(row['parent']) for row in embedded.values()}
        require(parent not in packages, 'comparison retains the original aggregate')
        matched.discard(parent)
    for package in matched:
        module = package.split('@')[0]
        if module == 'pkg:maven/org.lz4/lz4-java':
            module = 'pkg:maven/at.yawk.lz4/lz4-java'
        require(module in modules, 'no comparison for matched library ' + package)


def plans(games, netty, record):
    require(len(games) == 48 and games.keys() == netty.keys(), 'different reviewed game set')
    extras = record['libraries']
    known = set().union(*(matched_packages(game) for game in games.values()))
    groups = defaultdict(list)
    seen = set()
    for profile in record['profiles']:
        versions = profile['versions']
        require(versions == sorted(set(versions)) and versions and games.keys() >= set(versions) and
                seen.isdisjoint(versions), 'overlapping or unknown game selection')
        seen.update(versions)
        roots, dependencies = profile['direct'], profile['transitive']
        source = [[v, games[v]['product'], games[v]['launcher'], games[v]['component'], netty[v]]
                  for v in versions]
        fingerprint = digest(json.dumps([source, roots, dependencies], separators=(',', ':')).encode('ascii'))
        require(fingerprint == profile['selection'], 'reviewed dependency selection changed')
        names = roots + dependencies
        require(extras.keys() >= set(names) and len({n.rsplit(':', 1)[0] for n in names}) == len(names),
                'missing or conflicting library')
        for v in versions:
            selection = tuple(sorted([*netty[v], *names]))
            check_replacements(games[v], selection, known)
            groups[games[v]['component'], selection].append(v)
    require(seen == games.keys() and {k for _, names in groups for k in names} ==
            extras.keys() | platforms.catalog().keys(), 'uncovered game or library')
    return groups


def compare(root, games, runtimes, classes, platform_result, cohort, callback):
    started = now()
    info = catalog()
    work = root / 'resolved'
    work.mkdir()
    netty = {}
    for sample in platform_result['samples']:
        for v in sample['versions']:
            require(v not in netty and games[v]['component'] == sample['component'], 'different Netty grouping')
            netty[v] = sample['archives']
    groups = plans(games, netty, info)
    # The original unmodified archives are kept apart from private compatibility classes.
    extras = info['libraries']
    previous = {name: root / 'callback' / (name.split(':')[1] + '.jar')
                for name in callback['inputs'] if name in extras}
    for name, sha in cohort['sample'].items():
        if name in extras:
            require(sha == extras[name]['sha256'], 'different cohort hash')
            previous[name] = root / 'cohort' / 'sample' / (name.split(':')[1] + '.jar')
    inputs = platforms.prepare(work, extras, previous)
    pins = platforms.catalog()
    inputs.update({key: root / 'platforms' / Path(library_path(key)).name for key in pins})
    rows = platforms.measure(work, games, runtimes, classes, {**pins, **extras}, groups, inputs)
    return dict(started=started, completed=now(), catalog=LOCK, netty_catalog=platforms.LOCK,
                gradle_basis=info['gradle'], loader_basis=info['fabric_loader'], samples=rows,
                gradle_executed=False, native_loaded=False, installed=False, game_started=False,
                production_observation=False, authorizes_release=False)
