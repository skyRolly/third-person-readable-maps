#!/usr/bin/env python3
"""Compare shared bytes and reviewed adapter pins at the selected Git commits."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from verification_io import git_environment

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'tests/test_shared_verifier_sync.py'
SHARED = (
    'scripts/jvm_linkage.py', 'scripts/game_linkage.py',
    'scripts/verify_gradle_wrapper.py', 'tests/test_jvm_linkage.py',
    'tests/test_nestmate_linkage.py', 'tests/test_hierarchy_linkage.py',
    'tests/hierarchy_entrypoint_fixtures.py', 'tests/test_verify_gradle_wrapper.py',
    MANIFEST, 'docs/verification/linkage-contract.md',
)
ADAPTER = 'tests/test_verify_entrypoint.py'
SHA = re.compile(r'^[0-9a-f]{40}$')
DIGEST = re.compile(r'^[0-9a-f]{64}$')
VERSION = re.compile(r'[0-9]+(?:\.[0-9]+)+')


def adapter_pins(source):
    """Read the shared literal pin table without importing a product test."""
    try:
        statements = ast.parse(source).body
    except (SyntaxError, ValueError) as exc:
        raise ValueError('invalid shared verifier manifest') from exc
    assignments = [node for node in statements if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'ADAPTERS' for target in node.targets)]
    if len(assignments) != 1 or not isinstance(assignments[0].value, ast.Dict):
        raise ValueError('shared verifier manifest must declare one literal adapter pin table')
    table = assignments[0].value
    pins = {}
    for key, value in zip(table.keys, table.values):
        if (not isinstance(key, ast.Constant) or not isinstance(key.value, str) or key.value in pins
                or not isinstance(value, ast.Constant) or not isinstance(value.value, str)
                or not DIGEST.fullmatch(value.value)):
            raise ValueError('invalid or duplicated adapter pin in shared verifier manifest')
        pins[key.value] = value.value
    return pins


def verify(groups, expected_groups, read_file, *, official_targets=None):
    """Verify all common bytes, then check each adapter against its exact pin.

    The historical namespace-only manifest can be checked without a target
    registry. The live check supplies the official compilation targets.
    """
    if set(groups) != set(expected_groups) or not groups:
        raise ValueError('current source groups do not match the candidate and maintenance registries')
    canonical = {}
    raw_manifest = None
    namespaces = set()
    for group, row in sorted(groups.items()):
        commit, namespace = row.get('new_head'), row.get('namespace')
        if not isinstance(commit, str) or not SHA.fullmatch(commit):
            raise ValueError(group + ': invalid pinned commit')
        if namespace not in ('intermediary', 'official'):
            raise ValueError(group + ': unknown namespace')
        namespaces.add(namespace)
        for path in SHARED:
            raw = read_file(commit, path)
            digest = hashlib.sha256(raw).hexdigest()
            if path in canonical and canonical[path][1] != digest:
                raise ValueError(group + ': shared file differs from ' + canonical[path][0] + ': ' + path)
            canonical.setdefault(path, (group, digest))
            if path == MANIFEST and raw_manifest is None:
                raw_manifest = raw
    if namespaces != {'intermediary', 'official'}:
        raise ValueError('both namespace adapters must be represented')
    pins = adapter_pins(raw_manifest)
    keys = {group: row['namespace'] for group, row in groups.items()}
    if official_targets is not None:
        official_groups = {group for group, namespace in keys.items() if namespace == 'official'}
        if (set(official_targets) != official_groups or any(not isinstance(target, str) or not VERSION.fullmatch(target)
                                                         for target in official_targets.values())):
            raise ValueError('official adapter compilation targets do not match the selected groups')
        for group, target in official_targets.items():
            properties = read_file(groups[group]['new_head'], 'gradle.properties').decode('utf-8')
            versions = [value.strip() for key, _, value in (line.partition('=') for line in properties.splitlines())
                        if key.strip() == 'minecraft_version']
            if versions != [target]:
                raise ValueError(group + ': official adapter target differs from selected source')
            keys[group] = 'official:' + target
    if set(pins) != set(keys.values()):
        raise ValueError('adapter pin keys do not match the selected namespace and compilation targets')
    for group, key in sorted(keys.items()):
        actual = hashlib.sha256(read_file(groups[group]['new_head'], ADAPTER)).hexdigest()
        if actual != pins[key]:
            raise ValueError(group + ': ' + key + ' adapter fixture differs from the reviewed pin')
    return {'groups': len(groups), 'shared': {p: value[1] for p, value in canonical.items()},
            'adapters': pins}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=ROOT)
    parser.add_argument('--fetch-missing', action='store_true',
                        help='permit fetching missing pinned Git objects without executing their contents')
    args = parser.parse_args()
    try:
        groups = json.loads((ROOT/'docs/version-consistency-1.0.0/current-heads.json').read_text())['groups']
        candidates = json.loads((ROOT/'docs/legacy-candidate-evidence.json').read_text())['groups']
        maintenance = json.loads((ROOT/'release/maintenance-targets.json').read_text())['groups']
        commits = [row.get('new_head') for row in groups.values()]
        if any(not isinstance(c, str) or not SHA.fullmatch(c) for c in commits):
            raise ValueError('invalid pinned commit')
        local_env = git_environment()
        read_env = local_env
        if args.fetch_missing:
            read_env = git_environment(allow_fetch=True)
            # Opt-in permits promisor reads, subject to the caller's Git setting.
            if 'GIT_NO_LAZY_FETCH' in os.environ:
                read_env['GIT_NO_LAZY_FETCH'] = os.environ['GIT_NO_LAZY_FETCH']
            else:
                read_env.pop('GIT_NO_LAZY_FETCH')
        missing = [c for c in commits if subprocess.run(
            ['git', 'cat-file', '-e', c + '^{commit}'], cwd=args.repo, env=local_env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode]
        if missing:
            if not args.fetch_missing:
                raise ValueError('pinned commit is missing locally: ' + missing[0])
            subprocess.run(['git', 'fetch', '--no-tags', '--depth=1', 'origin', *missing],
                           cwd=args.repo, env=read_env, check=True, stdout=subprocess.DEVNULL)
        def read_file(commit, path):
            return subprocess.run(['git', 'show', commit + ':' + path], cwd=args.repo,
                                  env=read_env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        official_targets = {group: maintenance[group]['target'] for group, row in groups.items()
                            if row['namespace'] == 'official'}
        result = verify(groups, set(candidates) | set(maintenance), read_file, official_targets=official_targets)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        print('Shared verifier comparison failed: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
