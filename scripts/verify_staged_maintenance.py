#!/usr/bin/env python3
"""Check staged maintenance admission separately from the live release gate."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys

from authorize_release import workflow_run_path_matches
from check_shared_verifier_sync import verify as verify_shared
import submit_validated_dependency_snapshot as writer
from verification_io import git_environment


ROOT = Path(__file__).resolve().parents[1]
CI_PATH = '.github/workflows/ci.yml'
POLICY = '.github/dependency-submission/pr94-producer-policy.json'
CONTROLLER_FILES = (POLICY, '.github/workflows/dependency-split-submit.yml',
                    'scripts/submit_validated_dependency_snapshot.py', CI_PATH,
                    '.github/workflows/log4j-runtime-reachability.yml',
                    'scripts/verify_observed_security_runs.py', 'scripts/authorize_release.py', 'scripts/release.py')
BUILD_STEPS = ('Verify exact build source before execution', 'Verify Gradle wrapper checksums',
               'Verify packaged game and library APIs', 'Verify exact build source and committed receipt')
MERGE_STEPS = ('Verify current PR merge source and tree', 'Verify complete PR merge integration')


def verify_validation(row, branch, api, workflow_id):
    source = row['candidate']
    run_id = row['validation_run']
    pull_number = row.get('validation_pr')
    event = 'pull_request' if pull_number is not None else 'workflow_dispatch'
    prefix = f'actions/runs/{run_id}'
    run = api(prefix)
    writer.require(run.get('id') == run_id and run.get('workflow_id') == workflow_id and
                   workflow_run_path_matches(run.get('path'), writer.REPOSITORY, CI_PATH,
                                             row['validation_branch']) and run.get('event') == event and
                   run.get('head_branch') == row['validation_branch'] and run.get('head_sha') == source and
                   run.get('run_attempt') == 1 and run.get('status') == 'completed' and
                   run.get('conclusion') == 'success', f'{branch}: exact ordinary CI has not passed')
    for role in ('repository', 'head_repository'):
        writer.require(run.get(role, {}).get('id') == writer.REPOSITORY_ID,
                       f'{branch}: ordinary CI repository differs')
    required = {'Build (ubuntu-latest)': BUILD_STEPS, 'Build (windows-latest)': BUILD_STEPS,
                'Resolve and inspect dependency graph': ('Verify generated dependency snapshot identity',)}
    if pull_number is not None:
        # The original run binding survives a later change to the draft's live merge preview.
        bound = [pr for pr in run.get('pull_requests', []) if pr.get('number') == pull_number]
        writer.require(len(bound) == 1, f'{branch}: original run does not identify the validation PR')
        head = bound[0].get('head', {})
        base = bound[0].get('base', {})
        preview = api('git/commits/' + row['preview'])
        writer.require(head.get('sha') == source and head.get('ref') == row['validation_branch'] and
                       base.get('sha') == row['base'] and base.get('ref') == branch and
                       all(ref.get('repo', {}).get('id') == writer.REPOSITORY_ID for ref in (base, head)) and
                       preview.get('sha') == row['preview'] and preview.get('tree', {}).get('sha') == row['tree'] and
                       [parent.get('sha') for parent in preview.get('parents', [])] == [row['base'], source],
                       f'{branch}: original validation PR preview differs')
        for platform in ('ubuntu-latest', 'windows-latest'):
            required[f'Merge integration ({platform})'] = MERGE_STEPS
    listed = api(prefix + '/attempts/1/jobs?per_page=100')
    jobs = listed['jobs']
    writer.require(listed['total_count'] == len(jobs) <= 100, f'{branch}: incomplete ordinary CI job listing')
    observed = {}
    for name, steps in required.items():
        matches = [job for job in jobs if job.get('name') == name]
        writer.require(len(matches) == 1, f'{branch}: missing or duplicate {name}')
        job = matches[0]
        writer.require(writer.positive_int(job.get('id')) and job.get('run_id') == run_id and
                       job.get('head_sha') == source and job.get('status') == 'completed' and
                       job.get('conclusion') == 'success', f'{branch}: {name} did not pass at the reviewed source')
        for step in steps:
            found = [value for value in job['steps'] if value.get('name') == step]
            writer.require(len(found) == 1 and found[0].get('conclusion') == 'success',
                           f'{branch}: {name} lacks {step}')
        observed[name] = job['id']
    return {'run_id': run_id, 'attempt': 1, 'event': event, 'jobs': observed}


def require_producer_pins(policy, group, branch, row, read):
    source = row['candidate']
    files = {path: writer.digest(read(source, path)) for path in policy['files']}
    bindings = [('refs/heads/' + branch, None)]
    if group != '26.3':
        bindings.append(('refs/heads/fix/maintenance-' + group + '-verifier-safety', source))
    for ref, commit in bindings:
        exact = {'ref': ref, 'tree': row['tree'], 'files': files}
        if commit is not None:
            exact['commit'] = commit
        writer.require(exact in policy['exact_sources'], f'{branch}: exact producer policy entry is missing')


def verify_stage(group, branch, base, stage, actual, tree, ancestor, read, api, policy, workflow_id):
    source = stage['candidate']
    writer.require(stage['base'] == base and all(writer.sha(stage[field]) for field in ('base', 'candidate', 'tree')) and
                   source != base and writer.positive_int(stage['validation_run']) and
                   (('validation_pr' not in stage and 'preview' not in stage) or
                    (writer.positive_int(stage.get('validation_pr')) and writer.sha(stage.get('preview')))) and
                   re.fullmatch(r'codex/[a-z0-9/-]+', stage['validation_branch']) and
                   actual['refs/heads/' + stage['validation_branch']] == source and
                   tree(source) == stage['tree'] and ancestor(base, source),
                   f'{branch}: stage or base differs from reviewed source')
    require_producer_pins(policy, group, branch, stage, read)
    return {'stage': source, 'tree': stage['tree'], 'ordinary_ci': verify_validation(stage, branch, api, workflow_id)}


def verify_transition(stages, groups, targets, policy, refs, tree, ancestor, read, api, *, successors=None):
    writer.validate_policy(policy)
    successors = {} if successors is None else successors
    writer.require(set(stages) == set(targets) and successors.keys() <= stages.keys(),
                   'staged maintenance inventory differs')
    ref_names = {'refs/heads/main'} | {'refs/heads/' + row['branch'] for row in groups.values()}
    for stage in (*stages.values(), *successors.values()):
        ref_names.add('refs/heads/' + stage['validation_branch'])
    actual = refs(ref_names)
    live = {group: dict(row, new_head=actual['refs/heads/' + row['branch']]) for group, row in groups.items()}
    staged = {group: dict(row) for group, row in groups.items()}
    official = {group: targets[group]['target'] for group, row in groups.items() if row['namespace'] == 'official'}
    workflow = api('actions/workflows/ci.yml')
    writer.require(writer.positive_int(workflow.get('id')) and workflow.get('path') == CI_PATH and
                   workflow.get('state') == 'active', 'ordinary CI workflow identity differs')
    result = {}
    for group, row in groups.items():
        branch = row['branch']
        head = live[group]['new_head']
        if group not in stages:
            writer.require(head == row['new_head'], f'{branch}: unrelated candidate moved')
            continue
        base = row['new_head']
        writer.require(targets[group]['branch'] == branch, f'{branch}: maintenance ref differs')
        stages_for_group = [stages[group]]
        if group in successors:
            stages_for_group.append(successors[group])
        primary, *followups = [verify_stage(group, branch, base, stage, actual, tree, ancestor, read,
                                            api, policy, workflow['id']) for stage in stages_for_group]
        if followups:
            successor, = followups
            writer.require(successor['stage'] != primary['stage'] and ancestor(primary['stage'], successor['stage']),
                           f'{branch}: replacement does not descend from the preserved stage')
            primary['successor'] = successor
        promoted = head != base
        if promoted:
            writer.require(tree(head) in {stage['tree'] for stage in stages_for_group} and ancestor(base, head),
                           f'{branch}: live branch moved outside the reviewed transition')
        staged[group]['new_head'] = primary['stage']
        result[group] = {**primary, 'live_head': head, 'review_tree_on_live_branch': promoted}
    projected = verify_shared(staged, set(groups), read, official_targets=official)
    try:
        strict_live = verify_shared(live, set(groups), read, official_targets=official)
    except ValueError as error:
        strict_live = {'failure': str(error)}
    writer.require(refs(ref_names) == actual, 'refs moved during staged maintenance verification')
    return {'scope': 'staged producer admission preflight', 'staged_shared_verifiers': projected,
            'projection_sources': {group: row['new_head'] for group, row in staged.items()},
            'strict_live_shared_verifiers': strict_live, 'live_shared_verified': 'failure' not in strict_live,
            'maintenance': result, 'default_head': actual['refs/heads/main'],
            'authorizes_merge': False, 'authorizes_release': False, 'security_acceptance': False}


def git_access(repositories):
    environment = git_environment()
    for name in ('GH_TOKEN', 'GITHUB_TOKEN'):
        environment.pop(name, None)

    def objects(*args):
        for repo in repositories:
            result = subprocess.run(['git', '-C', str(repo), *args], env=environment,
                                    capture_output=True, timeout=30)
            if result.returncode == 0:
                return result.stdout
        raise ValueError('required Git object is unavailable in the supplied stores')

    def refs(names):
        remote = subprocess.check_output(['git', 'ls-remote', '--refs', writer.WEB[:-1] + '.git', *sorted(names)],
                                         env={**environment, 'GIT_ALLOW_PROTOCOL': 'https'}, timeout=30)
        result = {}
        for line in remote.decode('ascii').splitlines():
            commit, ref = line.split('\t')
            writer.require(writer.sha(commit) and ref not in result, 'invalid live ref readback')
            result[ref] = commit
        writer.require(result.keys() == names, 'live ref inventory differs')
        return result

    def ancestor(base, source):
        try:
            objects('merge-base', '--is-ancestor', base, source)
        except ValueError:
            return False
        return True

    return refs, lambda source: objects('rev-parse', source + '^{tree}').decode().strip(), ancestor, \
        lambda source, path: objects('show', source + ':' + path)


def admission_controls_deployed(source, read, local_read):
    """Report deployment only when all default-branch control bytes are available and equal."""
    try:
        return all(read(source, path) == local_read(path) for path in CONTROLLER_FILES)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, action='append', help='Git object store, repeat as needed')
    parser.add_argument('--require-live', action='store_true', help='also require strict live shared-file equality')
    args = parser.parse_args()

    def api(path):
        raw = subprocess.check_output(['gh', 'api', f'repos/{writer.REPOSITORY}/{path}'], timeout=30)
        return writer.bounded_json(raw, writer.MAX_API_JSON)

    try:
        load = lambda name: writer.read_json(ROOT / name)
        plan = load('docs/maintenance-staged-sources.json')
        writer.require(plan.get('schema') == 1, 'unsupported staged maintenance plan')
        groups = load('docs/version-consistency-1.0.0/current-heads.json')['groups']
        targets = load('release/maintenance-targets.json')['groups']
        legacy = load('docs/legacy-candidate-evidence.json')['groups']
        writer.require(set(groups) == legacy.keys() | targets.keys(), 'maintained product inventory differs')
        refs, tree, ancestor, read = git_access([*(args.objects or []), ROOT])
        report = verify_transition(plan['groups'], groups, targets, load(POLICY),
                                   refs, tree, ancestor, read, api, successors=plan.get('successors'))
        report['admission_controls_deployed'] = admission_controls_deployed(
            report['default_head'], read, lambda path: (ROOT / path).read_bytes())
        report['observed_at'] = datetime.now(timezone.utc).isoformat()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1 if args.require_live and not report['live_shared_verified'] else 0
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f'Staged maintenance verification refused: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
