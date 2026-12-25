#!/usr/bin/env python3
"""Verify every staged product source before the separate live release gate."""

import argparse
import ast
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from check_shared_verifier_sync import verify as verify_shared
import submit_validated_dependency_snapshot as writer
from verify_staged_maintenance import (CI_PATH, CONTROLLER_FILES, git_access,
                                       require_producer_pins, verify_validation)
from verification_io import git_environment


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'tests/test_shared_verifier_sync.py'
REVIEW_BRANCH = re.compile(r'codex/[a-z0-9/-]+')
ADMISSION_FILES = CONTROLLER_FILES + ('scripts/verify_coordinated_sources.py',
                                      'scripts/verify_staged_maintenance.py',
                                      'scripts/check_shared_verifier_sync.py',
                                      'scripts/verification_io.py',
                                      'docs/coordinated-sources.json',
                                      'docs/version-consistency-1.0.0/current-heads.json',
                                      'docs/legacy-candidate-evidence.json',
                                      'release/maintenance-targets.json',
                                      'scripts/validate_current_evidence.py',
                                      'scripts/validate_critical_reachability_evidence.py')


def fetch_public_objects(plan, destination, *, final_live=False):
    """Fetch only bounded exact commit IDs into a disposable public object store."""
    rows = plan.get('groups')
    writer.require(isinstance(rows, dict) and 1 <= len(rows) <= 64, 'invalid coordinated fetch inventory')
    identities = {row[key] for row in rows.values() for key in ('candidate', 'live_commit', 'target_commit', 'pr_head')}
    writer.require(all(writer.sha(commit) and commit != '0' * 40 for commit in identities),
                   'invalid coordinated fetch commit')
    commits = {row['candidate'] for row in rows.values()}
    env = git_environment(allow_fetch=True)
    env.update(GIT_ALLOW_PROTOCOL='https', GIT_TERMINAL_PROMPT='0',
               GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
    for name in ('GH_TOKEN', 'GITHUB_TOKEN'):
        env.pop(name, None)
    remote = writer.WEB[:-1] + '.git'
    lines = subprocess.check_output(['git', '-c', 'credential.helper=', 'ls-remote', '--refs', remote, 'refs/heads/main'],
                                    env=env, timeout=60).decode('ascii').splitlines()
    writer.require(len(lines) == 1 and lines[0].endswith('\trefs/heads/main'),
                   'default branch source is unavailable')
    main = lines[0].split('\t')[0]
    writer.require(writer.sha(main), 'default branch source is invalid')
    if final_live:
        names = {row['live_ref'] for row in rows.values()}
        writer.require(all(isinstance(name, str) and
                           re.fullmatch(r'refs/heads/(?:candidate/)?mc[-/][0-9.\-]+', name)
                           for name in names) and len(names) == len(rows),
                       'invalid live product ref inventory')
        live_lines = subprocess.check_output(
            ['git', '-c', 'credential.helper=', 'ls-remote', '--refs', remote, *sorted(names)],
            env=env, timeout=60).decode('ascii').splitlines()
        live = {}
        for line in live_lines:
            sha, ref = line.split('\t')
            writer.require(writer.sha(sha) and ref in names and ref not in live,
                           'invalid live product ref readback')
            live[ref] = sha
        writer.require(live.keys() == names, 'live product ref inventory differs')
        for row in rows.values():
            if row['live_ref'].startswith('refs/heads/candidate/'):
                writer.require(live[row['live_ref']] == row['candidate'],
                               row['live_ref'] + ': candidate has not advanced to the reviewed source')
        commits.update(live.values())
    subprocess.run(['git', 'init', '--bare', '--quiet', str(destination)], env=env, check=True, timeout=30)
    subprocess.run(['git', '-C', str(destination), '-c', 'credential.helper=', 'fetch', '--quiet', '--no-tags',
                    '--no-recurse-submodules', '--depth=16', '--filter=blob:limit=600000', remote, *sorted(commits)],
                   env=env, check=True, timeout=240)
    default_store = destination.with_name('default.git')
    subprocess.run(['git', 'init', '--bare', '--quiet', str(default_store)], env=env, check=True, timeout=30)
    subprocess.run(['git', '-C', str(default_store), '-c', 'credential.helper=', 'fetch', '--quiet', '--no-tags',
                    '--no-recurse-submodules', '--depth=1', '--filter=blob:limit=600000', remote, main],
                   env=env, check=True, timeout=120)
    return destination, default_store


def manifest_entries(source, read):
    """Read one literal canonical table without importing product code."""
    parsed = ast.parse(read(source, MANIFEST))
    tables = [node.value for node in parsed.body if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == 'CANONICAL' for target in node.targets)]
    writer.require(len(tables) == 1 and isinstance(tables[0], ast.Dict), 'invalid canonical verifier manifest')
    table = {}
    for key, value in zip(tables[0].keys, tables[0].values):
        writer.require(isinstance(key, ast.Constant) and isinstance(key.value, str) and key.value not in table and
                       isinstance(value, ast.Constant) and isinstance(value.value, str),
                       'invalid or duplicate canonical verifier entry')
        table[key.value] = value.value
    writer.require(1 <= len(table) <= 256, 'invalid canonical verifier inventory')
    return table


def verify_manifest(source, read, required_paths):
    """Verify each declared canonical file against its committed Git bytes."""
    table = manifest_entries(source, read)
    writer.require(required_paths <= table.keys(), 'canonical verifier inventory removed a required file')
    for path, expected in table.items():
        writer.relative_path(path)
        writer.require(writer.sha(expected, writer.SHA256), 'invalid canonical verifier digest')
        raw = read(source, path)
        if path.endswith('.bat'):
            raw = raw.replace(b'\r\n', b'\n')
        writer.require(hashlib.sha256(raw).hexdigest() == expected, path + ': canonical verifier differs')
    return len(table)


def read_refs_with_retry(names, lookup):
    """Retry one failed read-only Git ref request without accepting stale refs."""
    try:
        return lookup(names)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        print('Read-only Git ref lookup failed; retrying once.', file=sys.stderr)
        time.sleep(1)
        return lookup(names)


def admission_controls_deployed(source, read, local_read):
    """Require the selected default source to contain every admission input."""
    try:
        return all(read(source, path) == local_read(path) for path in ADMISSION_FILES)
    except (OSError, ValueError):
        return False


def pull_identity(pull):
    """Retain only source and integration fields relevant to this decision."""
    head = pull.get('head') or {}
    base = pull.get('base') or {}
    actor = pull.get('merged_by') or {}
    return (pull.get('state'), pull.get('merged'), pull.get('merge_commit_sha'), actor.get('login'),
            head.get('sha'), head.get('ref'), (head.get('repo') or {}).get('id'), base.get('ref'))


def declared_versions(source, read):
    metadata = json.loads(read(source, 'src/main/resources/fabric.mod.json').decode('utf-8-sig'))
    versions = metadata['depends']['minecraft']
    if versions == '${minecraft_version}':
        properties = read(source, 'gradle.properties').decode('utf-8-sig').splitlines()
        values = [value.strip() for key, sep, value in (line.partition('=') for line in properties)
                  if sep and key.strip() == 'minecraft_version']
        writer.require(len(values) == 1, 'compilation target is missing or ambiguous')
        versions = values[0]
    return [versions] if isinstance(versions, str) else versions


def verify_coordinated(plan, groups, legacy, targets, policy, refs, tree, ancestor, read, api, *, final_live=False):
    writer.keys(plan, ('schema', 'observed_at', 'groups', 'security_acceptance',
                       'authorizes_merge', 'authorizes_release'))
    writer.require(plan['schema'] == 1 and plan['security_acceptance'] is False and
                   plan['authorizes_merge'] is False and plan['authorizes_release'] is False,
                   'coordinated plan has an invalid scope')
    writer.timestamp(plan['observed_at'])
    rows = plan['groups']
    writer.require(isinstance(rows, dict) and set(rows) == set(groups) == set(legacy) | set(targets)
                   and not set(legacy) & set(targets), 'coordinated product inventory differs')
    writer.validate_policy(policy)
    names = {'refs/heads/main'}
    for group, row in rows.items():
        writer.keys(row, ('candidate', 'tree', 'versions', 'target_ref', 'target_commit',
                          'live_ref', 'live_commit', 'product_pr', 'pr_head', 'pr_branch', 'validation'))
        writer.keys(row['validation'], ('branch', 'run'), ('pr', 'preview', 'base'))
        writer.require(all(writer.sha(row[key]) for key in ('candidate', 'tree', 'target_commit', 'live_commit', 'pr_head'))
                       and writer.positive_int(row['product_pr']) and writer.positive_int(row['validation']['run'])
                       and isinstance(row['validation']['branch'], str)
                       and REVIEW_BRANCH.fullmatch(row['validation']['branch']) is not None,
                       group + ': malformed staged identity')
        writer.require(row['live_ref'] == 'refs/heads/' + groups[group]['branch'] and
                       row['live_commit'] == groups[group]['new_head'] and
                       row['target_ref'] == 'refs/heads/' + groups[group]['target'],
                       group + ': selected live source differs')
        writer.require(isinstance(row['pr_branch'], str) and
                       re.fullmatch(r'(?:candidate|fix|codex)/[a-z0-9/.-]+', row['pr_branch']) is not None,
                       group + ': invalid product PR source ref')
        names.update((row['live_ref'], row['target_ref'], 'refs/heads/' + row['validation']['branch']))
        if not final_live or group in legacy:
            names.add('refs/heads/' + row['pr_branch'])
    actual = read_refs_with_retry(names, refs)
    workflow = api('actions/workflows/ci.yml')
    writer.require(writer.positive_int(workflow.get('id')) and workflow.get('path') == CI_PATH and
                   workflow.get('state') == 'active', 'ordinary CI workflow identity differs')
    writer.require(bool(legacy) and bool(targets), 'both legacy and maintenance products are required')
    reference = min(legacy)
    required_paths = set(manifest_entries(groups[reference]['new_head'], read))
    live = {}
    projected = {}
    observations = {}
    pulls = {}
    count = 0
    for group, row in sorted(rows.items()):
        branch = groups[group]['target']
        source = row['candidate']
        expected_versions = legacy[group]['versions'] if group in legacy else targets[group]['minecraft']
        writer.require(isinstance(expected_versions, list) and expected_versions and
                       row['versions'] == expected_versions and declared_versions(source, read) == expected_versions,
                       group + ': declared product versions differ')
        writer.require(actual['refs/heads/' + row['validation']['branch']] == source,
                       group + ': live or staged ref changed')
        actual_live = actual[row['live_ref']]
        if final_live and group in targets:
            writer.require(actual_live == actual[row['target_ref']] and tree(actual_live) == row['tree'] and
                           ancestor(row['target_commit'], actual_live),
                           group + ': integrated maintenance source or ancestry differs')
        elif final_live:
            writer.require(actual_live == source and actual[row['target_ref']] == row['target_commit'] and
                           actual['refs/heads/' + row['pr_branch']] == source,
                           group + ': live candidate has not advanced to the reviewed source')
        else:
            writer.require(actual_live == row['live_commit'] and
                           actual[row['target_ref']] == row['target_commit'] and
                           actual['refs/heads/' + row['pr_branch']] == row['pr_head'],
                           group + ': live or staged ref changed')
        writer.require(tree(source) == row['tree'] and ancestor(row['live_commit'], source),
                       group + ': reviewed source tree or ancestry differs')
        pull = api('pulls/' + str(row['product_pr']))
        pulls[group] = pull_identity(pull)
        if final_live and group in targets:
            writer.require(pull.get('state') == 'closed' and pull.get('merged') is True and
                           pull.get('merge_commit_sha') == actual_live and
                           isinstance(pull.get('merged_by'), dict) and
                           isinstance(pull['merged_by'].get('login'), str) and
                           pull['merged_by']['login'].casefold() == writer.REPOSITORY.split('/')[0].casefold(),
                           group + ': reviewed maintenance PR has not integrated the live source')
        else:
            writer.require(pull.get('state') == 'open' and pull.get('merged') is False,
                           group + ': original product PR is not open')
        writer.require(pull.get('head', {}).get('sha') == (source if final_live else row['pr_head']) and
                       pull.get('head', {}).get('ref') == row['pr_branch'] and
                       pull.get('head', {}).get('repo', {}).get('id') == writer.REPOSITORY_ID and
                       pull.get('base', {}).get('ref') == branch,
                       group + ': original product PR source differs')
        validation = row['validation']
        binding = {'candidate': source, 'tree': row['tree'], 'validation_branch': validation['branch'],
                   'validation_run': validation['run']}
        if 'pr' in validation:
            writer.require(set(validation) == {'branch', 'run', 'pr', 'preview', 'base'} and
                           writer.positive_int(validation['pr']) and writer.sha(validation['preview']) and
                           validation['base'] == row['target_commit'], group + ': invalid PR validation identity')
            binding.update(validation_pr=validation['pr'], preview=validation['preview'], base=validation['base'])
        else:
            writer.require(set(validation) == {'branch', 'run'}, group + ': invalid dispatch validation identity')
        if group in targets:
            require_producer_pins(policy, group, branch, binding, read)
        observed = verify_validation(binding, branch, api, workflow['id'])
        inventory = verify_manifest(source, read, required_paths)
        live[group] = dict(groups[group], new_head=actual_live)
        projected[group] = dict(groups[group], new_head=source)
        observations[group] = {'source': source, 'tree': row['tree'], 'versions': expected_versions,
                               'canonical_files': inventory, 'original_pr': row['product_pr'],
                               'observed_live_commit': actual_live,
                               'observed_target_commit': actual[row['target_ref']],
                               'observed_pr_head': pull['head']['sha'],
                               'observed_pr_merged': pull['merged'],
                               'observed_merged_by': (pull.get('merged_by') or {}).get('login'),
                               'observed_merge_commit': pull.get('merge_commit_sha'),
                               'ordinary_ci': observed}
        count += len(expected_versions)
    official = {group: targets[group]['target'] for group, row in groups.items() if row['namespace'] == 'official'}
    staged = verify_shared(projected, set(groups), read, official_targets=official)
    try:
        strict = verify_shared(live, set(groups), read, official_targets=official)
    except ValueError as error:
        strict = {'failure': str(error)}
    if final_live:
        writer.require('failure' not in strict, 'integrated live shared verifiers differ')
    for group, row in sorted(rows.items()):
        writer.require(pull_identity(api('pulls/' + str(row['product_pr']))) == pulls[group],
                       group + ': product PR changed during coordinated verification')
    writer.require(read_refs_with_retry(names, refs) == actual, 'refs moved during coordinated verification')
    return {'scope': 'integrated live coordinated sources' if final_live else 'coordinated source verification',
            'default_head': actual['refs/heads/main'],
            'groups': observations, 'declared_versions': count, 'staged_shared_verifiers': staged,
            'strict_live_shared_verifiers': strict, 'live_shared_verified': 'failure' not in strict,
            'security_acceptance': False, 'authorizes_merge': False, 'authorizes_release': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, action='append', help='Git object store, repeat as needed')
    parser.add_argument('--fetch-missing', action='store_true', help='fetch exact public objects to a temporary store')
    parser.add_argument('--require-live', action='store_true', help='also require strict live shared-file equality')
    parser.add_argument('--final-live', action='store_true',
                        help='verify the exact reviewed sources after the owner-integrated transition')
    args = parser.parse_args()

    def api(path):
        raw = subprocess.check_output(['gh', 'api', f'repos/{writer.REPOSITORY}/{path}'], timeout=30)
        return writer.bounded_json(raw, writer.MAX_API_JSON)

    try:
        load = lambda name: writer.read_json(ROOT / name)
        plan = load('docs/coordinated-sources.json')
        with ExitStack() as cleanup:
            repositories = list(args.objects or [ROOT])
            if args.fetch_missing:
                temporary = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix='coordinated-sources-')))
                repositories.extend(fetch_public_objects(plan, temporary / 'objects.git', final_live=args.final_live))
            refs, tree, ancestor, read = git_access(repositories)
            report = verify_coordinated(plan,
                                        load('docs/version-consistency-1.0.0/current-heads.json')['groups'],
                                        load('docs/legacy-candidate-evidence.json')['groups'],
                                        load('release/maintenance-targets.json')['groups'],
                                        load('.github/dependency-submission/pr94-producer-policy.json'),
                                        refs, tree, ancestor, read, api, final_live=args.final_live)
            report['admission_controls_deployed'] = admission_controls_deployed(
                report['default_head'], read, lambda path: (ROOT / path).read_bytes())
        report['observed_at'] = datetime.now(timezone.utc).isoformat()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1 if args.require_live and not report['live_shared_verified'] else 0
    except (KeyError, OSError, TypeError, ValueError, SyntaxError, subprocess.SubprocessError) as error:
        print('Coordinated source verification refused: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
