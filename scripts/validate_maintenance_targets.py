#!/usr/bin/env python3
"""Validate active dependency-update targets independently of release admission.

An entry names an already integrated commit. The remote check verifies that the
commit is an ancestor of the current maintenance branch and that the current
source metadata still describes the intended game versions. Candidate evidence
and placeholder branch names are deliberately not sufficient for activation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from verification_io import git_environment

ROOT = Path(__file__).resolve().parents[1]
GROUP = re.compile(r'[0-9]+(?:\.[0-9]+)*(?:-[0-9]+(?:\.[0-9]+)*)?')
SHA = re.compile(r'[0-9a-f]{40}')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def registry_entries(registry):
    require(isinstance(registry, dict) and registry.get('schema') == 1 and
            isinstance(registry.get('groups'), dict) and registry['groups'], 'invalid maintenance target registry')
    branches, versions = set(), set()
    for group, spec in registry['groups'].items():
        require(isinstance(group, str) and GROUP.fullmatch(group) and isinstance(spec, dict), 'invalid maintenance group')
        require(set(spec) == {'branch', 'target', 'minecraft', 'integrated_commit'}, group + ': invalid fields')
        require(spec['branch'] == 'mc/' + group and spec['branch'] not in branches, group + ': invalid or duplicate branch')
        require(isinstance(spec['minecraft'], list) and spec['minecraft'] and
                all(isinstance(v, str) and re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', v) for v in spec['minecraft']) and
                len(set(spec['minecraft'])) == len(spec['minecraft']) and spec['target'] in spec['minecraft'],
                group + ': invalid game versions')
        require(not versions.intersection(spec['minecraft']), group + ': overlapping game versions')
        require(isinstance(spec['integrated_commit'], str) and SHA.fullmatch(spec['integrated_commit']),
                group + ': invalid integrated commit')
        branches.add(spec['branch']); versions.update(spec['minecraft'])
    return {('github-actions', 'main')} | {(eco, branch) for branch in branches for eco in ('gradle', 'github-actions')}


def dependabot_entries(text):
    blocks = re.split(r'(?m)^  - package-ecosystem: ', text)[1:]
    require(blocks, 'no Dependabot entries')
    entries = []
    for block in blocks:
        ecosystem = block.splitlines()[0].strip()
        branch = re.findall(r'(?m)^    target-branch: (.+)$', block)
        require(ecosystem in ('gradle', 'github-actions') and len(branch) <= 1 and
                re.search(r'(?m)^    directory: /$', block) and
                re.search(r'(?m)^      interval: weekly$', block), 'invalid Dependabot entry')
        entries.append((ecosystem, branch[0] if branch else 'main'))
    require(len(entries) == len(set(entries)), 'duplicate Dependabot entry')
    return set(entries)


def validate_configuration(registry, dependabot):
    expected = registry_entries(registry)
    actual = dependabot_entries(dependabot)
    require(actual == expected, 'Dependabot targets differ from integrated maintenance registry: '
            f'missing={sorted(expected-actual)}, unexpected={sorted(actual-expected)}')


def validate_source(group, spec, properties, metadata, integrated_is_ancestor):
    require(integrated_is_ancestor, group + ': recorded integrated commit is not an ancestor of branch HEAD')
    require(properties.get('minecraft_version') == spec['target'], group + ': wrong compilation target')
    require(metadata.get('id') == 'thirdpersonreadablemaps' and isinstance(metadata.get('depends'), dict),
            group + ': invalid Fabric metadata')
    declared = metadata['depends'].get('minecraft')
    if declared == '${minecraft_version}':
        declared = properties['minecraft_version']
    if isinstance(declared, str):
        declared = [declared]
    require(declared == spec['minecraft'], group + ': source declares different Minecraft versions')
    if 'minecraft_group' in properties:
        require(properties['minecraft_group'] == group, group + ': wrong artifact group')


def git(*args, check=True, text=True):
    return subprocess.run(['git', '--no-replace-objects', '-C', str(ROOT), *args], check=check, text=text,
                          env=git_environment(allow_fetch=bool(args) and args[0] == 'fetch'),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def validate_release_verifier_files(group, files, *, legacy=False):
    required = {'scripts/verify_supported_apis.py', 'scripts/jvm_linkage.py', 'scripts/game_linkage.py',
                'scripts/verify_gradle_wrapper.py', 'tests/test_jvm_linkage.py',
                'tests/test_verify_entrypoint.py', 'tests/test_verify_gradle_wrapper.py', 'tests/test_nestmate_linkage.py',
                'tests/test_hierarchy_linkage.py', 'tests/hierarchy_entrypoint_fixtures.py',
                'tests/test_shared_verifier_sync.py'}
    require(required.issubset(files), group + ': integrated source lacks the required release API verifier')
    if legacy:
        # A transitioned legacy candidate retains the additional fixture
        # contract used by the candidate/maintenance comparison.
        from check_candidate_shared_sync import CANDIDATE_ONLY
        require(set(CANDIDATE_ONLY).issubset(files), group + ': integrated legacy source lacks required verifier fixtures')


def validate_release_verifier_contents(group, source, baseline, read_file):
    """Bind the legacy fixture contract to the actual source selected for release."""
    for path, digest in baseline.items():
        require(hashlib.sha256(read_file(source, path)).hexdigest() == digest,
                group + ': live release verifier differs from the shared contract: ' + path)


def validate_coordinated_version(group, properties, metadata, current):
    require(isinstance(current, dict) and set(current) == {'schema', 'version'} and current['schema'] == 1 and
            isinstance(current['version'], str) and re.fullmatch(r'(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)', current['version']),
            'invalid coordinated version')
    require(properties.get('mod_version') == current['version'] and
            metadata.get('version') in ('${version}', current['version']),
            group + ': integrated mod version differs from the coordinated version')


def check_remote(registry, require_release_verifiers=False, *, release_sources=None):
    # General maintenance CI follows live heads. A publishing plan additionally
    # binds those checks to the exact immutable commits its build matrix uses.
    require(release_sources is None or require_release_verifiers,
            'release source binding requires release verifier checks')
    if release_sources is not None:
        require(isinstance(release_sources, dict) and release_sources and
                set(release_sources).issubset(registry['groups']),
                'release plan selects an inactive maintenance group')
        for group, entry in release_sources.items():
            require(isinstance(entry, dict) and
                    entry.get('source_branch') == registry['groups'][group]['branch'] and
                    isinstance(entry.get('commit'), str) and SHA.fullmatch(entry['commit']) and
                    entry['commit'] != '0' * 40,
                    group + ': release plan does not select a pinned maintenance source')
    current = json.loads((ROOT / 'release/current-version.json').read_text()) if require_release_verifiers else None
    legacy = (json.loads((ROOT / 'docs/legacy-candidate-evidence.json').read_text())['groups']
              if require_release_verifiers else {})
    available = set()

    def read_source_file(source, path):
        if source not in available:
            if git('cat-file', '-e', source + '^{commit}', check=False).returncode:
                git('fetch', '--no-tags', 'origin', source)
            available.add(source)
        return git('show', source + ':' + path, text=False).stdout

    baseline = None
    if require_release_verifiers and set(legacy).intersection(registry['groups']):
        from check_candidate_shared_sync import load_contract
        # The selected contract is a complete, hash-pinned local record. Active
        # candidates are monitored separately and are not publishing sources.
        # Release admission still checks every live registered legacy source.
        baseline = dict(load_contract(ROOT)['files_sha256'])
    for group, spec in registry['groups'].items():
        ref = 'refs/tprm-maintenance-check/' + group
        git('fetch', '--no-tags', 'origin', '+' + 'refs/heads/' + spec['branch'] + ':' + ref)
        source = git('rev-parse', ref + '^{commit}').stdout.strip()
        if release_sources is not None and group in release_sources:
            require(source == release_sources[group]['commit'],
                    group + ': verified maintenance HEAD differs from release plan commit')
        ancestor = git('merge-base', '--is-ancestor', spec['integrated_commit'], source, check=False).returncode == 0
        props_text = git('show', source + ':gradle.properties').stdout
        properties = {}
        for line in props_text.splitlines():
            if '=' in line and not line.lstrip().startswith('#'):
                key, value = line.split('=', 1)
                require(key not in properties, group + ': duplicate Gradle property')
                properties[key.strip()] = value.strip()
        metadata = json.loads(git('show', source + ':src/main/resources/fabric.mod.json').stdout)
        validate_source(group, spec, properties, metadata, ancestor)
        if require_release_verifiers:
            files = set(git('ls-tree', '-r', '--name-only', source, '--',
                            '.github', 'Build-Windows.bat', 'scripts', 'tests').stdout.splitlines())
            validate_release_verifier_files(group, files, legacy=group in legacy)
            if group in legacy:
                validate_release_verifier_contents(group, source, baseline, read_source_file)
            validate_coordinated_version(group, properties, metadata, current)
        print(group + ': integrated source is an ancestor and current metadata matches')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-remote', action='store_true')
    parser.add_argument('--require-release-verifiers', action='store_true')
    parser.add_argument('--release-plan', help='bind publishing prerequisite checks to this strict release plan')
    args = parser.parse_args()
    try:
        registry = json.loads((ROOT / 'release/maintenance-targets.json').read_text())
        validate_configuration(registry, (ROOT / '.github/dependabot.yml').read_text())
        require(not args.require_release_verifiers or args.verify_remote,
                '--require-release-verifiers requires --verify-remote')
        require(not args.release_plan or (args.verify_remote and args.require_release_verifiers),
                '--release-plan requires --verify-remote and --require-release-verifiers')
        release_sources = None
        if args.release_plan:
            from release import load_plan
            _, plan = load_plan(args.release_plan)
            release_sources = plan['groups']
        if args.verify_remote:
            check_remote(registry, args.require_release_verifiers, release_sources=release_sources)
        print('Active Dependabot targets match the integrated maintenance registry')
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print('Maintenance target validation failed: ' + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

