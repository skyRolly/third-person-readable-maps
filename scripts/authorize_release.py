#!/usr/bin/env python3
"""Fail closed unless exact integrated sources, CI and environments qualify."""
import argparse
import hashlib
from http.client import HTTPException, HTTPSConnection
import json
import os
import re
import sys
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen
from release import NOT_OBSERVED, SHA, Invalid, evidence_record, load_plan, read_json, require
from validate_current_evidence import current_selection
import verify_observed_security_runs as security

ACTIONS_APP = 15368
BUILD_CHECKS = {'Build (ubuntu-latest)', 'Build (windows-latest)'}
COORDINATION_CHECKS = {'Validate coordination', 'Validate live release prerequisites'}
MAIN_INPUT_CHECKS = {'Verify reachability experiments (ubuntu-latest)',
                     'Verify reachability experiments (windows-latest)'}
CONTINUITY_CHECKS = {'Verify security continuity (ubuntu-latest)',
                     'Verify security continuity (windows-latest)', 'Recompute security continuity'}


def role_checks(branch):
    if branch == 'main':
        return COORDINATION_CHECKS
    require(branch.startswith('mc/'), f'{branch}: unsupported branch role')
    return BUILD_CHECKS


def api(path, *, allow_missing=False):
    token = os.environ.get('GH_TOKEN')
    require(bool(token), 'GH_TOKEN is required for release authorization')
    request = Request('https://api.github.com/' + path, headers={
        'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'readable-maps-release'})
    try:
        with urlopen(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as exc:
        if exc.code == 404 and allow_missing:
            return None
        raise Invalid(f'GitHub authorization query failed with HTTP {exc.code}: {path}') from exc


def page_list(path, key=None):
    result = []
    for page in range(1, 101):
        data = api(path + ('&' if '?' in path else '?') + urlencode({'per_page': 100, 'page': page}))
        items = data.get(key) if key and isinstance(data, dict) else data
        require(isinstance(items, list), f'expected GitHub list: {path}')
        result.extend(items)
        if len(items) < 100:
            return result
    raise Invalid(f'too many pages: {path}')


def check_unprotected_policy(repo, branch, commit):
    """Require the stated owner policy: exact branch head and no active rules."""
    base = f'repos/{repo}'
    encoded = quote(branch, safe='')
    details = api(f'{base}/branches/{encoded}')
    require(details.get('protected') is False and details.get('commit', {}).get('sha') == commit,
            f'{branch}: branch must be unprotected and HEAD must equal the pinned commit')
    effective = page_list(f'{base}/rules/branches/{encoded}')
    require(not effective, f'{branch}: effective branch rules are present')
    rulesets = page_list(f'{base}/rulesets?includes_parents=true')
    require(not rulesets, 'repository or inherited rulesets are present')


def workflow_run_path_matches(path, repo, workflow_path, branch):
    """Accept documented run-path spellings for only this repository and ref."""
    if not isinstance(path, str):
        return False
    paths = (workflow_path, f'{repo}/{workflow_path}')
    return path in {candidate + suffix for candidate in paths
                    for suffix in ('', '@' + branch, '@refs/heads/' + branch)}


def check_ci(repo, branch, commit, required, role_required, *, filename='ci.yml'):
    require(filename in ('ci.yml', 'security-continuity.yml'), 'unexpected workflow')
    workflow_path = '.github/workflows/' + filename
    base = f'repos/{repo}'
    workflow = api(f'{base}/actions/workflows/{filename}')
    require(workflow.get('id') and workflow.get('path') == workflow_path and
            workflow.get('state') == 'active', f'{branch}: CI workflow unavailable')

    def matches_push(record):
        return (isinstance(record, dict) and type(record.get('id')) is int and record['id'] > 0 and
                record.get('workflow_id') == workflow['id'] and
                workflow_run_path_matches(record.get('path'), repo, workflow_path, branch) and
                record.get('head_sha') == commit and record.get('head_branch') == branch and
                record.get('event') == 'push')

    runs = page_list(f"{base}/actions/workflows/{filename}/runs?" + urlencode({
        'head_sha': commit, 'branch': branch, 'event': 'push'}), 'workflow_runs')
    require(runs, f'{branch}: no push CI run for pinned HEAD')
    require(all(matches_push(r) and r.get('created_at') for r in runs), f'{branch}: inconsistent CI run identity')
    run = max(runs, key=lambda r: (r['created_at'], r['id']))
    attempt = run.get('run_attempt')
    require(type(attempt) is int and attempt > 0 and run.get('status') == 'completed' and
            run.get('conclusion') == 'success', f'{branch}: latest push CI run is not successful')
    attempt_path = f"{base}/actions/runs/{run['id']}/attempts/{attempt}"
    detail = api(attempt_path)
    require(matches_push(detail) and detail['id'] == run['id'] and
            type(detail.get('run_attempt')) is int and detail['run_attempt'] == attempt and
            detail.get('status') == 'completed' and detail.get('conclusion') == 'success',
            f'{branch}: exact push CI attempt is not successful or has a different identity')
    jobs = page_list(attempt_path + '/jobs', 'jobs')
    for name in role_required:
        matching = [j for j in jobs if j.get('name') == name]
        require(len(matching) == 1, f'{branch}: missing or ambiguous {name} job')
        job = matching[0]
        require(job.get('run_id') == run['id'] and job.get('run_attempt') == attempt and
                job.get('head_sha') == commit and job.get('status') == 'completed' and
                job.get('conclusion') == 'success', f'{branch}: {name} is not successful on latest attempt')
    checks = page_list(f'{base}/commits/{commit}/check-runs?filter=latest', 'check_runs')
    for name, app_id in required.items():
        matching = [c for c in checks if c.get('name') == name and (c.get('app') or {}).get('id') == app_id]
        require(matching and all(c.get('head_sha') == commit and c.get('started_at') for c in matching),
                f'{branch}: required check {name} is missing or has an unavailable start time')
        if name in role_required:
            job_id = next(j['id'] for j in jobs if j.get('name') == name)
            own = [c for c in matching if c.get('id') == job_id]
            require(len(own) == 1, f'{branch}: {name} does not match push CI job')
            relevant = [c for c in matching if c['started_at'] >= own[0]['started_at']]
        else:
            latest = max(c['started_at'] for c in matching)
            relevant = [c for c in matching if c['started_at'] == latest]
        require(all(c.get('status') == 'completed' and c.get('conclusion') == 'success' for c in relevant),
                f'{branch}: current required check {name} is not successful')


def integrated_branch(repo, owner, branch, commit):
    """Verify an exact owner-merged PR tip and its voluntary branch-role CI."""
    check_unprotected_policy(repo, branch, commit)
    base = f'repos/{repo}'
    pulls = page_list(f'{base}/commits/{commit}/pulls')
    pulls = [p for p in pulls if p.get('merged_at') and p.get('merge_commit_sha') == commit and
             p.get('base', {}).get('ref') == branch]
    require(len(pulls) == 1, f'{branch}: HEAD must be the unambiguous merge commit of a PR into this branch')
    # The commit association lists summaries and can omit the merger. Bind
    # the authoritative PR detail to the exact integration before using it.
    summary = pulls[0]
    number = summary.get('number')
    head = (summary.get('head') or {}).get('sha')
    target = (summary['base'].get('repo') or {}).get('full_name')
    require(type(number) is int and number > 0 and isinstance(target, str) and
            target.casefold() == repo.casefold() and isinstance(head, str) and
            SHA.fullmatch(head) and head != '0' * 40, f'{branch}: invalid PR identity')
    pr = api(f'{base}/pulls/{number}')
    require(isinstance(pr, dict) and type(pr.get('number')) is int and pr['number'] == number and
            pr.get('state') == 'closed' and pr.get('merged') is True and
            pr.get('merged_at') == summary['merged_at'] and pr.get('merge_commit_sha') == commit and
            (pr.get('head') or {}).get('sha') == head and
            (pr.get('base') or {}).get('ref') == branch and
            (pr['base'].get('repo') or {}).get('full_name') == target,
            f'{branch}: PR detail does not match the integrated source')
    actor = (pr.get('merged_by') or {}).get('login')
    listed = (summary.get('merged_by') or {}).get('login')
    require(isinstance(actor, str) and actor.casefold() == owner.casefold() and
            ('merged_by' not in summary or (isinstance(listed, str) and listed.casefold() == actor.casefold())),
            f'{branch}: PR integration must be performed by repository owner {owner}')
    # Require both input verifiers for release without changing the documented
    # branch-role defaults or imposing any repository rules.
    jobs = role_checks(branch) | (MAIN_INPUT_CHECKS if branch == 'main' else set())
    check_ci(repo, branch, commit, {name: ACTIONS_APP for name in jobs}, jobs)


def positive_id(value):
    return type(value) is int and value > 0


def check_owner_dispatch(repo, repository, environment, coordinator_sha):
    """A manual draft and a manual publication are separate owner decisions."""
    mode = {'release-draft': 'prepare-draft', 'release-publication': 'publish'}.get(environment)
    context = os.environ
    run_id = context.get('GITHUB_RUN_ID', '')
    workflow_path = '.github/workflows/release.yml'
    require(mode and context.get('MODE') == mode and context.get('GITHUB_EVENT_NAME') == 'workflow_dispatch'
            and context.get('GITHUB_JOB') in ('plan', 'release') and context.get('GITHUB_REPOSITORY') == repo
            and context.get('GITHUB_REF') == 'refs/heads/main' and context.get('GITHUB_SHA') == coordinator_sha
            and context.get('GITHUB_WORKFLOW_SHA') == coordinator_sha
            and context.get('GITHUB_WORKFLOW_REF') == f'{repo}/{workflow_path}@refs/heads/main'
            and re.fullmatch('[1-9][0-9]*', run_id) and context.get('GITHUB_RUN_ATTEMPT') == '1',
            'expected a first-attempt release dispatch on main for the requested operation')
    event = read_json(context.get('GITHUB_EVENT_PATH', ''))
    require(isinstance(event, dict) and isinstance(event.get('inputs'), dict)
            and event['inputs'].get('mode') == mode, 'release dispatch input does not match the operation')
    owner = repository.get('owner') or {}
    require(positive_id(repository.get('id')) and str(repository['id']) == context.get('GITHUB_REPOSITORY_ID')
            and repository.get('full_name') == repo and positive_id(owner.get('id'))
            and owner.get('login') == repo.split('/')[0], 'repository or owner identity does not match')
    workflow = api(f'repos/{repo}/actions/workflows/release.yml')
    require(positive_id(workflow.get('id')) and workflow.get('path') == workflow_path and
            workflow.get('state') == 'active', 'release workflow unavailable')
    run = api(f'repos/{repo}/actions/runs/{run_id}')
    require(run.get('id') == int(run_id) and run.get('workflow_id') == workflow['id'] and
            run.get('event') == 'workflow_dispatch' and run.get('head_branch') == 'main' and
            run.get('head_sha') == coordinator_sha and run.get('status') == 'in_progress' and
            workflow_run_path_matches(run.get('path'), repo, workflow_path, 'main') and
            run.get('run_attempt') == 1, 'release workflow run identity does not match')
    for field in ('repository', 'head_repository'):
        source = run.get(field) or {}
        require(source.get('id') == repository['id'] and source.get('full_name') == repo,
                'release dispatch repository does not match')
    for field in ('actor', 'triggering_actor'):
        actor = run.get(field) or {}
        require(actor.get('id') == owner['id'] and actor.get('login') == owner['login'],
                'only the repository owner may dispatch a release')
    return run


def check_deployment_rules(repo, environment, run):
    # GitHub binds the environment to the release job, not the plan job.
    # Only an explicit rule list can establish that no reviewer is configured.
    details = api(f'repos/{repo}/environments/{quote(environment, safe="")}')
    rules = details.get('protection_rules')
    require(positive_id(details.get('id')) and details.get('name') == environment and
            isinstance(rules, list) and all(isinstance(r, dict) and isinstance(r.get('type'), str)
                                            and r['type'] for r in rules),
            f'environment {environment} identity or protection rules unavailable')
    review_rules = [r for r in rules if r['type'] == 'required_reviewers']
    if not review_rules:
        return
    require(len(review_rules) == 1 and review_rules[0].get('prevent_self_review') is True,
            f'environment {environment} reviewer policy is ambiguous or permits self-review')
    reviewers = {r.get('reviewer', {}).get('id') for r in review_rules[0].get('reviewers', [])
                 if r.get('type') == 'User' and positive_id(r.get('reviewer', {}).get('id'))}
    require(reviewers, f'environment {environment} needs an explicitly listed user reviewer')
    approvals = page_list(f"repos/{repo}/actions/runs/{run['id']}/approvals")
    relevant = [a for a in approvals if any(e.get('id') == details['id'] and e.get('name') == environment
                                           for e in a.get('environments', []))]
    require(len(relevant) == 1 and relevant[0].get('state') == 'approved',
            f'environment {environment} lacks a unique approval for this run')
    user = relevant[0].get('user') or {}
    require(isinstance(user.get('login'), str) and user['login'] and
            user['login'].casefold() != run['actor']['login'].casefold() and
            positive_id(user.get('id')) and user['id'] in reviewers and user['id'] != run['actor']['id'],
            f'environment {environment} lacks its configured independent approval')


def check_current_evidence(cfg, plan):
    heads, versions, selection, pending = current_selection()
    require(not pending, 'current release evidence is incomplete: ' + '; '.join(pending))
    require(plan['groups'].keys() == cfg['groups'].keys() == heads.keys() ==
            versions.keys() == selection['groups'].keys(), 'release plan must include every selected group')
    for group, entry in plan['groups'].items():
        source = heads.get(group)
        recorded = selection['groups'].get(group)
        require(source is not None and recorded is not None and
                entry['commit'] == source['new_head'] == recorded['source_commit'] and
                entry['source_branch'] == source['branch'] and cfg['groups'][group]['minecraft'] == versions[group],
                f'{group}: release plan differs from current source evidence')
        if recorded['runtime']['state'] == NOT_OBSERVED:
            require(recorded['static']['state'] == 'observed' and not entry.get('runtime_evidence'),
                    f'{group}: unobserved clients require static checks and no runtime claims')
        else:
            require(recorded['runtime']['state'] == 'fresh' and entry.get('runtime_evidence'),
                    f'{group}: client reports require fresh runtime observations')
        build = recorded['build']
        require(build['state'] == 'observed' and all(
            evidence_record(entry, group, minecraft)['artifact_sha256'] == build['artifact_sha256']
            for minecraft in versions[group]
        ), f'{group}: release artifact differs from current build evidence')


def verify_runtime_archive(artifact, token):
    """Hash one bounded stream. The second connection never receives the auditor token."""
    headers = {'User-Agent': 'readable-maps-source-evidence'}
    api_host = HTTPSConnection('api.github.com', timeout=20)
    try:
        api_host.request('GET', f"/repos/{security.REPOSITORY}/actions/artifacts/{artifact['artifact_id']}/zip",
                         headers={**headers, 'Authorization': 'Bearer ' + token,
                                  'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'})
        with api_host.getresponse() as response:
            require(response.status == 302, 'runtime archive unavailable')
            location = response.getheader('Location')
    finally:
        api_host.close()
    require(isinstance(location, str) and 0 < len(location) <= 16384 and
            re.fullmatch(r'[!-~]+', location) and not any(c in location for c in '#\\'),
            'invalid runtime archive location')
    url = urlsplit(location)
    require(url.scheme == 'https' and re.fullmatch(
            r'productionresults[a-z0-9-]+\.blob\.core\.windows\.net(?::443)?', url.netloc) and
            url.path.startswith('/') and not url.path.startswith('//'), 'untrusted runtime archive host')
    blob = HTTPSConnection(url.hostname, timeout=20)
    try:
        blob.request('GET', url.path + ('?' + url.query if url.query else ''), headers=headers)
        with blob.getresponse() as response:
            require(response.status == 200, 'runtime archive download failed')
            digest = hashlib.sha256()
            remaining = artifact['bytes']
            while True:
                chunk = response.read(min(65536, remaining + 1))
                if not chunk:
                    break
                remaining -= len(chunk)
                require(remaining >= 0, 'oversized runtime archive')
                digest.update(chunk)
            require(remaining == 0 and 'sha256:' + digest.hexdigest() == artifact['digest'],
                    'runtime archive contents differ')
    finally:
        blob.close()


def check_runtime_observations(repo, coordinator_sha):
    """Ordinary input reviews cannot authorize production, even on the exact main SHA."""
    token = os.environ.get('GH_TOKEN')
    require(repo == security.REPOSITORY == os.environ.get('GITHUB_REPOSITORY') and
            os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch' and
            os.environ.get('GITHUB_REF') == 'refs/heads/main' and
            SHA.fullmatch(coordinator_sha) and os.environ.get('GITHUB_SHA') == coordinator_sha and
            token and re.fullmatch(r'[!-~]+', token), 'invalid runtime authorization context')

    def read():
        return [security.verify_observation(profile, coordinator_sha,
                                            get=lambda path: security.github_json(path, token=token))
                for profile in ('ci', 'log4j')]

    try:
        reports = read()
        require(all(r['head_branch'] == 'main' for r in reports) and
                all(reports[0][key] == reports[1][key] for key in ('workflow_id', 'run_id', 'latest_run_attempt')),
                'runtime observations do not identify one main dispatch')
        archives = [a for report in reports for a in report['artifacts']]
        require(len({j['job_id'] for report in reports for j in report['jobs']}) == 4 and
                len(archives) == len({a['artifact_id'] for a in archives}) == 6,
                'runtime jobs or archives are missing or duplicated')
        for artifact in archives:
            verify_runtime_archive(artifact, token)
        require(read() == reports, 'runtime observation changed while verifying archives')
    except security.EvidenceError as error:
        raise Invalid('runtime observation unavailable: ' + str(error)) from None
    except Invalid:
        raise
    except (OSError, HTTPException, ValueError, TypeError, KeyError):
        # Never include signed locations or transport details in release logs.
        raise Invalid('runtime observation could not be verified') from None


def authorize(repo, cfg, plan, coordinator_sha, environment, *, for_write=False):
    check_current_evidence(cfg, plan)
    repository = api(f'repos/{repo}')
    run = check_owner_dispatch(repo, repository, environment, coordinator_sha)
    require(not for_write or os.environ.get('GITHUB_JOB') == 'release', 'only the release job may write')
    if os.environ.get('GITHUB_JOB') == 'release':
        check_deployment_rules(repo, environment, run)
    owner = (repository.get('owner') or {}).get('login')
    require(owner, 'repository owner identity is unavailable')
    integrated_branch(repo, owner, 'main', coordinator_sha)
    # The separate comparison must also have run on the integrated main SHA.
    # A PR receipt cannot replace either main workflow.
    check_ci(repo, 'main', coordinator_sha, {name: ACTIONS_APP for name in CONTINUITY_CHECKS},
             CONTINUITY_CHECKS, filename='security-continuity.yml')
    for name, spec in cfg['groups'].items():
        integrated_branch(repo, owner, spec['branch'], plan['groups'][name]['commit'])
    check_runtime_observations(repo, coordinator_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', required=True)
    parser.add_argument('--coordinator-sha', required=True)
    parser.add_argument('--environment', required=True, choices=['release-draft', 'release-publication'])
    args = parser.parse_args()
    try:
        cfg, plan = load_plan(args.plan)
        repo = os.environ.get('GITHUB_REPOSITORY', '')
        require(repo and repo.count('/') == 1, 'GITHUB_REPOSITORY is missing')
        authorize(repo, cfg, plan, args.coordinator_sha, args.environment)
        print('Owner dispatch, integrated sources, CI and applicable environment checks passed.')
    except (Invalid, OSError, ValueError, TypeError, KeyError) as exc:
        print(f'release authorization failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
