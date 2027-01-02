#!/usr/bin/env python3
"""Verify existing exact-source security workflow runs without executing them."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from verification_io import git_environment
import validate_critical_reachability_evidence as critical

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = 'skyRolly/third-person-readable-maps'
REPOSITORY_ID = 1444647729
API = 'https://api.github.com/repos/' + REPOSITORY + '/actions/'
SHA = re.compile(r'[0-9a-f]{40}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
MAX_RESPONSE = 4 * 1024 * 1024
LOG4J_WORKFLOW_SHA256 = 'a86b485389f5f739dd1d19fdad280d4cb943980402e76e6382b88d02a4148195'

# These names identify the same required matrix jobs and artifact producers as
# the registered observation workflow. Its manual run has only evidence-producing jobs.
# A successful metadata observation is not a security
# disposition, release authorization, or evidence that a game was executed.
PROFILES = {
    'ci': {
        'file': '.github/workflows/log4j-runtime-reachability.yml',
        'job_prefix': 'Observe general dependency reachability',
        'steps': ('Validate source-bound Issue #45 observations',
                  'Check local-only Log4j, Netty, and LZ4 behavior',
                  'Check Commons Compress TAR behavior against the upstream fix',
                  'Retain experiment results', 'Retain Commons Compress probe results'),
        'artifacts': ('reachability-probes-', 'commons-compress-probe-'),
    },
    'log4j': {
        'file': '.github/workflows/log4j-runtime-reachability.yml',
        'job_prefix': 'Probe exact Mojang runtimes',
        'steps': ('Validate source-bound Issue #45 observations',
                  'Probe Log4j on exact Mojang-selected Java runtimes',
                  'Validate exact Mojang Log4j runtime evidence',
                  'Retain exact Mojang Log4j runtime probes'),
        'artifacts': ('mojang-log4j-runtime-probes-',),
    },
}
PLATFORMS = ('ubuntu-latest', 'windows-latest')


class EvidenceError(ValueError):
    pass


class EmptyDispatchListing(EvidenceError):
    """Only the first complete query for an active workflow can signal absence."""
    def __init__(self, workflow_id):
        super().__init__('no exact-source manually observed security run')
        self.workflow_id = workflow_id


class MetadataHTTPError(EvidenceError):
    def __init__(self, path, error):
        resource = path.split('?', 1)[0]
        if resource.startswith('workflows/'):
            endpoint = 'workflow-runs' if resource.endswith('/runs') else 'workflow'
        elif resource.endswith('/jobs'):
            endpoint = 'run-jobs'
        elif resource.endswith('/artifacts'):
            endpoint = 'run-artifacts'
        else:
            endpoint = 'run'
        headers = error.headers or {}
        status = error.code
        retry = headers.get('Retry-After', '')
        delay = int(retry) if re.fullmatch(r'[0-9]{1,9}', retry) else None
        rate_limited = status == 429 or (status == 403 and
                                       (headers.get('X-RateLimit-Remaining') == '0' or delay is not None))
        self.details = {'endpoint': endpoint, 'status': status, 'rate_limited': rate_limited}
        if delay is not None:
            self.details['retry_after_seconds'] = delay
        request_id = headers.get('X-GitHub-Request-Id', '')
        if re.fullmatch(r'[A-Fa-f0-9:]{1,64}', request_id):
            self.details['request_id'] = request_id
        self.retry_delay = None
        if status in (502, 503, 504) or rate_limited:
            if delay is not None and delay <= 3:
                self.retry_delay = delay
            elif not rate_limited and not retry:
                self.retry_delay = 1
        message = f'GitHub API {endpoint} returned HTTP {status}'
        super().__init__(message + (' (rate limited)' if rate_limited else ''))


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate GitHub API field')
        result[key] = value
    return result


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        raise EvidenceError('GitHub API redirect rejected')


def github_json(path, *, token=None):
    require(isinstance(path, str) and not path.startswith('/') and '..' not in path,
            'invalid GitHub API path')
    request = Request(API + path, headers={'Accept': 'application/vnd.github+json',
                                          'User-Agent': 'readable-maps-source-evidence',
                                          'X-GitHub-Api-Version': '2022-11-28'})
    if token:
        require(isinstance(token, str) and re.fullmatch(r'[!-~]+', token),
                'invalid observation metadata credential')
        request.add_unredirected_header('Authorization', 'Bearer ' + token)
    opener = build_opener(NoRedirect())
    for attempt in range(2):
        try:
            with opener.open(request, timeout=20) as response:
                raw = response.read(MAX_RESPONSE + 1)
            break
        except HTTPError as error:
            diagnostic = MetadataHTTPError(path, error)
            error.close()
            if attempt or diagnostic.retry_delay is None:
                raise diagnostic from error
            time.sleep(diagnostic.retry_delay)
        except (OSError, URLError) as error:
            raise EvidenceError('GitHub API evidence unavailable: ' + type(error).__name__) from error
    require(len(raw) <= MAX_RESPONSE, 'GitHub API response exceeds byte limit')
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise EvidenceError('invalid GitHub API response') from error
    require(isinstance(value, dict), 'GitHub API response must be an object')
    return value


def valid_repo(value):
    return isinstance(value, dict) and value.get('id') == REPOSITORY_ID and value.get('full_name') == REPOSITORY


def git(*arguments):
    try:
        # Match checkout on Windows without restoring runner-supplied configuration.
        paths = ['-c', 'core.longpaths=true'] if os.name == 'nt' else []
        return subprocess.run(['git', '--no-replace-objects', *paths, '-C', str(ROOT), *arguments],
                              env=git_environment(), check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=30).stdout
    except (OSError, subprocess.SubprocessError) as error:
        # Keep paths, raw errors and any environment values out of the receipt.
        known = ('rev-list', 'rev-parse', 'ls-tree', 'cat-file', 'show')
        operation = arguments[0] if arguments and arguments[0] in known else 'git'
        code = getattr(error, 'returncode', getattr(error, 'errno', None))
        raise EvidenceError(f'could not inspect exact Git source ({operation}, {type(error).__name__}, {code})') from error


def source_identity(environment, event):
    require(isinstance(event, dict) and environment.get('GITHUB_REPOSITORY') == REPOSITORY and
            valid_repo(event.get('repository')),
            'unexpected GitHub repository')
    event_name = environment.get('GITHUB_EVENT_NAME')
    checkout = environment.get('GITHUB_SHA', '')
    require(SHA.fullmatch(checkout) is not None and checkout != '0' * 40, 'invalid checkout commit')
    if event_name == 'pull_request':
        pull = event.get('pull_request')
        require(isinstance(pull, dict) and isinstance(pull.get('head'), dict) and
                valid_repo(pull['head'].get('repo')), 'pull request source repository differs')
        source = pull['head'].get('sha')
    elif event_name == 'push':
        source = event.get('after')
        ref = environment.get('GITHUB_REF', '')
        require(source == checkout and (ref == 'refs/heads/main' or ref.startswith('refs/heads/coordination/')),
                'unexpected automatic push source')
    else:
        raise EvidenceError('unsupported automatic evidence event')
    require(isinstance(source, str) and SHA.fullmatch(source) is not None and source != '0' * 40,
            'invalid source commit')
    require(git('rev-parse', '--verify', 'HEAD^{commit}').decode('ascii').strip() == checkout,
            'checked out commit differs from event')
    checkout_tree = git('rev-parse', '--verify', checkout + '^{tree}').decode('ascii').strip()
    source_tree = git('rev-parse', '--verify', source + '^{tree}').decode('ascii').strip()
    require(checkout_tree == source_tree, 'pull request merge tree differs from reviewed source')
    return source, checkout, source_tree


def verify_workflow_source(profile, source):
    item = PROFILES[profile]
    # The producer is independent of ordinary coordination CI. Preserve the
    # consumer CI pin as well, including its input review policy.
    paths = [(item['file'], LOG4J_WORKFLOW_SHA256)]
    if profile == 'ci':
        paths.append(('.github/workflows/ci.yml', critical.CURRENT_CI_SHA256))
    for path, expected in paths:
        current = (ROOT / path).read_bytes()
        committed = git('show', source + ':' + path)
        require(current == committed and hashlib.sha256(committed).hexdigest() == expected,
                'security workflow differs from reviewed exact-source policy')
    own = Path(__file__).read_bytes()
    require(own == git('show', source + ':scripts/verify_observed_security_runs.py'),
            'security evidence verifier differs from reviewed source')
    validator = ROOT / 'scripts/validate_critical_reachability_evidence.py'
    require(validator.read_bytes() == git('show', source + ':scripts/validate_critical_reachability_evidence.py'),
            'security workflow pin differs from reviewed source')


def workflow_run_path_matches(run, workflow_path):
    """Accept exact run-path spellings for this repository and the run's own branch."""
    branch = run.get('head_branch')
    path = run.get('path')
    if not isinstance(branch, str) or not branch or not isinstance(path, str):
        return False
    paths = (workflow_path, REPOSITORY + '/' + workflow_path)
    return path in {candidate + suffix for candidate in paths
                    for suffix in ('', '@' + branch, '@refs/heads/' + branch)}


def latest_successful_run(item, filename, source, workflow_id, get, *, event='workflow_dispatch', initial=False):
    query = urlencode({'event': event, 'head_sha': source, 'per_page': 100})
    listing = get('workflows/' + filename + '/runs?' + query)
    require(isinstance(listing, dict), 'security workflow run listing is incomplete')
    runs = listing.get('workflow_runs')
    require(type(listing.get('total_count')) is int and 0 <= listing['total_count'] <= 100 and
            isinstance(runs, list) and len(runs) == listing['total_count'],
            'security workflow run listing is incomplete')
    if initial and event == 'workflow_dispatch' and not runs:
        raise EmptyDispatchListing(workflow_id)
    require(bool(runs), 'no exact-source manually observed security run' if event == 'workflow_dispatch' else
            'no exact-head pull request workflow run')
    identities = set()
    for run in runs:
        require(isinstance(run, dict) and type(run.get('id')) is int and run['id'] > 0 and
                run.get('workflow_id') == workflow_id and workflow_run_path_matches(run, item['file']) and
                run.get('event') == event and run.get('head_sha') == source and
                valid_repo(run.get('repository')) and valid_repo(run.get('head_repository')),
                'security run source or workflow identity differs')
        require(run['id'] not in identities, 'duplicate security run identity')
        identities.add(run['id'])
    run = max(runs, key=lambda value: value['id'])
    require(run.get('status') == 'completed' and run.get('conclusion') == 'success',
            'latest exact-source security run is not successful')
    require(type(run.get('run_attempt')) is int and 0 < run['run_attempt'] <= 1000,
            'security run attempt is not independently bound')
    return run


def completed_attempt_matches(record, run, workflow_path, attempt):
    return (isinstance(record, dict) and record.get('id') == run['id'] and
            record.get('workflow_id') == run['workflow_id'] and workflow_run_path_matches(record, workflow_path) and
            record.get('head_branch') == run['head_branch'] and record.get('event') == 'workflow_dispatch' and
            record.get('head_sha') == run['head_sha'] and valid_repo(record.get('repository')) and
            valid_repo(record.get('head_repository')) and record.get('status') == 'completed' and
            record.get('conclusion') == 'success' and type(record.get('run_attempt')) is int and
            record['run_attempt'] == attempt)


def artifact_name(prefix, platform, attempt):
    return f'{prefix}{platform}-attempt-{attempt}'


def attempt_jobs(endpoint, get):
    jobs = get(endpoint + '/jobs?per_page=100')
    require(isinstance(jobs, dict), 'security job listing is incomplete')
    rows = jobs.get('jobs')
    require(type(jobs.get('total_count')) is int and 0 <= jobs['total_count'] <= 100 and
            isinstance(rows, list) and len(rows) == jobs['total_count'] and
            all(isinstance(job, dict) and isinstance(job.get('name'), str) for job in rows),
            'security job listing is incomplete')
    return rows


def profile_attempt(item, run, latest_attempt, artifacts, get):
    """Find one complete attempt and account for every newer omission of this profile."""
    run_id = run['id']
    own_jobs = {f"{item['job_prefix']} ({platform})" for platform in PLATFORMS}
    other_jobs = {f"{profile['job_prefix']} ({platform})"
                  for profile in PROFILES.values() for platform in PLATFORMS} - own_jobs
    omitted = []
    attempt = latest_attempt
    while True:
        endpoint = f'runs/{run_id}/attempts/{attempt}'
        rows = attempt_jobs(endpoint, get)
        if latest_attempt > 1:
            require(completed_attempt_matches(get(endpoint), run, item['file'], attempt),
                    'security attempt identity or conclusion differs')
        # Any execution of this profile supersedes its old evidence. The
        # selected attempt must then pass the complete profile checks.
        if attempt == 1 or any(job['name'] in own_jobs for job in rows):
            return attempt, rows, omitted
        require(len(omitted) < 3 and 0 < len(rows) <= len(other_jobs) and
                all(job['name'] in other_jobs and type(job.get('id')) is int and job['id'] > 0 and
                    job.get('run_id') == run_id and type(job.get('run_attempt')) is int and
                    job['run_attempt'] == attempt and job.get('head_sha') == run['head_sha'] and
                    job.get('status') == 'completed' and job.get('conclusion') == 'success' and
                    isinstance(job.get('steps'), list) and
                    all(isinstance(step, dict) for step in job['steps']) for job in rows) and
                len({job['id'] for job in rows}) == len(rows) and len({job['name'] for job in rows}) == len(rows),
                'newer security attempt does not prove the profile was omitted')
        own_artifacts = {artifact_name(prefix, platform, attempt)
                         for prefix in item['artifacts'] for platform in PLATFORMS}
        require(all(isinstance(row, dict) and isinstance(row.get('name'), str) and
                    row['name'] not in own_artifacts for row in artifacts),
                'newer security attempt has a profile artifact or unknown metadata')
        omitted.append({'run_attempt': attempt, 'jobs': sorted(
            ({'job_id': job['id'], 'name': job['name']} for job in rows), key=lambda job: job['job_id'])})
        attempt -= 1


def platform_jobs(item, source, run_id, attempt, rows):
    observed_jobs = []
    for platform in PLATFORMS:
        name = item['job_prefix'] + ' (' + platform + ')'
        matches = [row for row in rows if isinstance(row, dict) and row.get('name') == name]
        require(len(matches) == 1, 'required security platform job is missing or duplicated')
        job = matches[0]
        require(type(job.get('id')) is int and job['id'] > 0 and job.get('run_id') == run_id and
                type(job.get('run_attempt')) is int and job['run_attempt'] == attempt and job.get('head_sha') == source and
                job.get('status') == 'completed' and job.get('conclusion') == 'success' and
                isinstance(job.get('steps'), list), 'required security platform job did not succeed')
        for step_name in item['steps']:
            steps = [step for step in job['steps'] if isinstance(step, dict) and step.get('name') == step_name]
            require(len(steps) == 1 and steps[0].get('status') == 'completed' and
                    steps[0].get('conclusion') == 'success', 'required security step did not succeed')
        observed_jobs.append({'platform': platform, 'job_id': job['id']})
    require(len({job['job_id'] for job in observed_jobs}) == len(PLATFORMS), 'duplicate security platform job')
    return observed_jobs


def verify_observation(profile, source, get=github_json):
    item = PROFILES[profile]
    filename = item['file'].rsplit('/', 1)[1]
    workflow = get('workflows/' + filename)
    require(isinstance(workflow, dict), 'security workflow identity is unavailable')
    workflow_id = workflow.get('id')
    require(type(workflow_id) is int and workflow_id > 0 and workflow.get('path') == item['file'] and
            workflow.get('state') == 'active', 'security workflow identity is unavailable')
    run = latest_successful_run(item, filename, source, workflow_id, get, initial=True)
    run_id = run['id']
    latest_attempt = run['run_attempt']
    artifacts = get('runs/' + str(run_id) + '/artifacts?per_page=100')
    require(isinstance(artifacts, dict), 'security artifact listing is incomplete')
    artifact_rows = artifacts.get('artifacts')
    require(type(artifacts.get('total_count')) is int and 0 <= artifacts['total_count'] <= 100 and
            isinstance(artifact_rows, list) and len(artifact_rows) == artifacts['total_count'],
            'security artifact listing is incomplete')
    attempt, rows, omitted = profile_attempt(item, run, latest_attempt, artifact_rows, get)
    observed_jobs = platform_jobs(item, source, run_id, attempt, rows)
    observed_artifacts = []
    for prefix in item['artifacts']:
        for platform in PLATFORMS:
            name = artifact_name(prefix, platform, attempt)
            matches = [row for row in artifact_rows if isinstance(row, dict) and row.get('name') == name]
            require(len(matches) == 1, 'required security artifact is missing or duplicated')
            artifact = matches[0]
            binding = artifact.get('workflow_run')
            require(type(artifact.get('id')) is int and artifact['id'] > 0 and
                    type(artifact.get('size_in_bytes')) is int and 0 < artifact['size_in_bytes'] <= 100 * 1024 * 1024 and
                    artifact.get('expired') is False and isinstance(artifact.get('digest'), str) and
                    DIGEST.fullmatch(artifact['digest']) is not None and isinstance(binding, dict) and
                    binding.get('id') == run_id and binding.get('head_sha') == source and
                    binding.get('repository_id') == REPOSITORY_ID and binding.get('head_repository_id') == REPOSITORY_ID,
                    'security artifact provenance is incomplete or expired')
            observed_artifacts.append({'name': name, 'artifact_id': artifact['id'],
                                       'digest': artifact['digest'], 'bytes': artifact['size_in_bytes'],
                                       'bytes_verified': False})
    # A retry or a later run may appear while job and artifact metadata are
    # being read. Check both the selected run and the latest listing again.
    current = get('runs/' + str(run_id))
    require(completed_attempt_matches(current, run, item['file'], latest_attempt),
            'selected security run changed during observation')
    current_workflow = get('workflows/' + filename)
    require(isinstance(current_workflow, dict) and current_workflow.get('id') == workflow_id and
            current_workflow.get('path') == item['file'] and
            current_workflow.get('state') == 'active', 'security workflow changed during observation')
    latest = latest_successful_run(item, filename, source, workflow_id, get)
    require(latest['id'] == run_id and latest['run_attempt'] == latest_attempt and
            latest['head_branch'] == run['head_branch'],
            'latest security run changed during observation')
    return {'run_id': run_id, 'run_attempt': attempt, 'latest_run_attempt': latest_attempt,
            'unexecuted_newer_attempts': omitted, 'workflow_id': workflow_id,
            'head_branch': run['head_branch'],
            'jobs': observed_jobs, 'artifacts': observed_artifacts}


def confirm_observation(staged, profile, source, checkout, tree, fresh):
    require(isinstance(staged, dict) and staged.get('schema') == 1 and
            staged.get('profile') == profile and staged.get('status') == 'awaiting-run-recheck' and
            staged.get('source_commit') == source and staged.get('checkout_commit') == checkout and
            staged.get('source_tree') == tree and staged.get('security_acceptance') is False and
            staged.get('authorizes_merge') is False and staged.get('authorizes_release') is False,
            'staged security observation differs')
    observed = copy.deepcopy(staged.get('observation'))
    require(isinstance(observed, dict) and isinstance(observed.get('artifacts'), list) and
            bool(observed['artifacts']), 'staged security artifacts are missing')
    for artifact in observed['artifacts']:
        require(isinstance(artifact, dict) and artifact.get('bytes_verified') is True,
                'security artifact bytes are not verified')
        artifact['bytes_verified'] = False
    require(observed == fresh, 'security observation changed after artifact verification')
    confirmed = copy.deepcopy(staged)
    confirmed['status'] = 'observed-exact-source-run'
    return confirmed


def write_report(path, report):
    data = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode('ascii')
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, 'wb', closefd=False) as stream:
            stream.write(data)
    finally:
        os.close(descriptor)


def read_event(path):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    descriptor = os.open(path, flags)
    try:
        require(stat.S_ISREG(os.fstat(descriptor).st_mode), 'GitHub event must be a regular file')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            raw = stream.read(MAX_RESPONSE + 1)
    finally:
        os.close(descriptor)
    require(len(raw) <= MAX_RESPONSE, 'GitHub event exceeds byte limit')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs)


def pr_review(report, event, workflow_id, environment):
    """Bind a PR-only input review to a complete empty listing. Never issue an observation."""
    pr = event['pull_request']
    number = event['number']
    base = pr['base']
    ref = environment['GITHUB_REF']
    source, checkout = report['source_commit'], report['checkout_commit']
    require(type(number) is int and number > 0 and ref == f'refs/pull/{number}/merge' and
            isinstance(base, dict) and base.get('ref') == 'main' and valid_repo(base.get('repo')) and
            SHA.fullmatch(base['sha']) and
            git('rev-list', '--parents', '-n1', checkout).decode('ascii').split() ==
            [checkout, base['sha'], source], 'wrong integration parents or base')
    return dict(input_review(report, base['sha'], workflow_id, environment), pull_request=number)


def main_review(report, event, workflow_id, environment, get):
    """Review the merged inputs only. An empty listing never proves runtime behavior."""
    ref = 'refs/heads/main'
    source = report['source_commit']
    owner = event['repository']['owner']
    actor = REPOSITORY.split('/')[0]
    base = event['before']
    require(event['ref'] == environment['GITHUB_REF'] == ref and
            all(event[k] is False for k in ('created', 'deleted', 'forced')) and
            event['after'] == event['head_commit']['id'] == source == report['checkout_commit'] and
            owner['login'] == event['sender']['login'] == environment['GITHUB_ACTOR'] == actor and
            type(owner['id']) is int and owner['id'] > 0 and type(event['sender']['id']) is int and
            event['sender']['id'] == owner['id'] and SHA.fullmatch(base) and base != '0' * 40,
            'not an ordinary owner push to main')
    parents = git('rev-list', '--parents', '-n1', source).decode('ascii').split()
    require(len(parents) == 3 and parents[:2] == [source, base] and SHA.fullmatch(parents[2]) and
            len(set(parents)) == 3, 'wrong main integration parents')
    head = parents[2]
    require(git('rev-parse', '--verify', head + '^{tree}').decode('ascii').strip() == report['source_tree'],
            'main integration tree differs from reviewed head')
    review = input_review(report, base, workflow_id, environment)
    path = review['consumer']
    filename = path.rsplit('/', 1)[1]
    workflow = get('workflows/' + filename)
    require(isinstance(workflow, dict) and type(workflow.get('id')) is int and workflow['id'] > 0 and
            workflow.get('path') == path and workflow.get('state') == 'active' and
            (report['profile'] == 'ci' or workflow_id == workflow['id']), 'consumer workflow changed')
    # A PR run can lose its pull_requests association after merge. Select by
    # the actual second parent and bind both platform jobs of one PR attempt.
    item = dict(file=path, job_prefix=('Verify reachability experiments' if report['profile'] == 'ci'
                                      else 'Probe exact Mojang runtimes'),
                steps=('Validate source-bound Issue #45 observations', 'Verify separate exact-source security observation',
                       'Verify immutable security artifact bytes', 'Recheck exact-source security observation',
                       'Retain source-bound observation result'))
    run = latest_successful_run(item, filename, head, workflow['id'], get, event='pull_request')
    run_id, attempt = run['id'], run['run_attempt']
    rows = attempt_jobs(f'runs/{run_id}/attempts/{attempt}', get)
    return dict(review, integrated_head=head, pr_run_id=run_id, pr_run_attempt=attempt,
                pr_workflow_id=workflow['id'], pr_jobs=platform_jobs(item, head, run_id, attempt, rows))


LEDGER = 'docs/security-advisories.json'
SELECTION = 'docs/version-consistency-1.0.0/'
DISTRIBUTION = SELECTION + 'current-validation/dependency-review-2026-12-31/'
# Historical failing uploads, their run identities and the original three-group
# ledger. This is not a digest of the proposed ledger or of a passing audit.
FAILED_REPORTS_SHA256 = 'e6908aed6a5524ee00c7aba6b01c5b8b473460dcf596eea3c8bb45b21e881c73'


def review_distribution(previous, current, read, *, today=None):
    """Reconcile a maintenance expansion without granting a runtime observation."""
    import csv
    import audit_dependencies as audit
    from rehearsal_inputs import decode, verified, sha256, zip_members

    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')

    old, new = decode(previous), decode(current)
    review = new['distribution_review']
    files = {name: verified(read(DISTRIBUTION + name), review[name], name)
             for name in ('README.md', 'sources.json', 'decisions.csv', 'libraries.csv')}
    sources = decode(files['sources.json'])
    reports = sources['reports']
    decisions = list(csv.DictReader(files['decisions.csv'].decode('ascii').splitlines()))
    table = {row['key']: row for row in decisions}
    require(len(table) == len(decisions) and
            canonical(sources['prior_ledger']) == canonical({k: v for k, v in review.items() if k not in files}) and
            review['reference'] == DISTRIBUTION + 'README.md' and
            review['previous_ledger_sha256'] == sha256(previous) and review['security_accepted'] is False and
            all(sources[k] is False for k in ('risk_accepted', 'runtime_observed', 'release_authorized')),
            'invalid distribution review provenance')
    archive = verified(read(DISTRIBUTION + 'failed-reports.zip'), FAILED_REPORTS_SHA256, 'original failed audits')
    payload = zip_members(archive, ['previous-ledger.json', 'retained-source-join.json'] +
                          [str(r['archive_id']) + '.zip' for r in reports.values()], 'retained audits')
    require(previous == payload['previous-ledger.json'], 'wrong ledger predecessor')
    uploads = decode(payload['retained-source-join.json'])
    groups = decode(read('release/compatibility.json'))['groups']
    targets = decode(read('release/maintenance-targets.json'))['groups']
    selected = decode(read(SELECTION + 'current-evidence.json'))['audit_followups']
    require(set(old['inventories']) < set(groups) == set(targets) == set(selected) == set(reports) == set(uploads)
            and all(new['inventories'][g] == v for g, v in old['inventories'].items()) and
            sorted({x['run'] for x in uploads.values()}) == review['original_runs'] and
            review['original_attempt'] == 1, 'wrong maintenance coverage or original runs')

    # Preserve the complete historical evidence and all keyed runtime facts.
    changed = {'scope', 'reviewed_on', 'inventories', 'records', 'advisories', 'distribution_review'}

    def observations(ledger):
        return canonical([{k: v for k, v in ledger.items() if k not in changed},
                          {r['key']: r['latest_source_observation'] for r in ledger['records']
                           if 'latest_source_observation' in r},
                          {k: v['source_bound_runtime_reachability'] for k, v in ledger['advisories'].items()
                           if 'source_bound_runtime_reachability' in v}])

    require(observations(old) == observations(new), 'runtime facts differ from historical ledger')
    index = audit.load_ledger(new, groups, today)
    require({r['key'] for r in old['records']} <= set(index) == set(table),
            'advisory review dropped a previous record or decision')
    for row in old['records']:
        record = index[row['key']]
        prior = record['ownership_review']
        require(record['scopes'] == row['scopes'] and prior['prior_record_commit'] == review['previous_commit']
                and prior['prior_record_sha256'] == sha256(canonical(row)), 'lost prior advisory or scope')

    pending = 0
    originals = set()
    for group, receipt in uploads.items():
        retained, spec, target, active = reports[group], groups[group], targets[group], selected[group]
        require(receipt['group'] == group and receipt['attempt'] == 1 and receipt['job_conclusion'] == 'failure'
                and receipt['security_accepted'] is False and receipt['source_commit'] == target['integrated_commit']
                and receipt['source_ref'] == 'refs/heads/' + spec['branch'] == 'refs/heads/' + target['branch']
                and receipt['versions'] == spec['minecraft'] == target['minecraft'] == retained['launcher_versions']
                and all(receipt[k] == active[k] for k in ('source_commit', 'source_tree', 'source_ref', 'snapshot_sha256'))
                and all(receipt[k] == retained[k] for k in ('source_commit', 'source_tree', 'source_ref', 'run',
                        'attempt', 'job', 'job_conclusion', 'archive_id', 'archive_sha256', 'dependency_report_sha256',
                        'dependency_status', 'matches')), group + ': original source or upload changed')
        member = retained['report_member']
        raw = verified(payload[str(receipt['archive_id']) + '.zip'], receipt['archive_sha256'], group)
        parts = zip_members(raw, [member, 'gradle-tool-audit.json'], group)
        require(sha256(parts['gradle-tool-audit.json']) == receipt['tool_report_sha256'] ==
                active['gradle_tool_report']['sha256'], group + ': wrong companion tool report')
        report = decode(verified(parts[member], receipt['dependency_report_sha256'], group))
        matches = {m['key']: m for m in report['matches']}
        require(report['source_sha'] == active['source_commit'] and report['branch'] == spec['branch']
                and report['status'] == receipt['dependency_status'] and
                len(matches) == len(report['matches']) == receipt['matches'] and
                all(m['failing'] is True for m in matches.values()) and
                all(set(new['inventories'][group][s]) == set(map(audit.package_name, ps))
                    for s, ps in report['inventories'].items()), group + ': incomplete original failures or inventory')
        for identifier, advisory in report['advisories'].items():
            actual = dict(new['advisories'][identifier])
            actual.pop('source_bound_runtime_reachability', None)
            require(canonical(actual) == canonical(advisory), group + ': changed advisory')
        outcome = audit.compare(group, report['inventories'], report['findings'], report['advisories'],
                                new, groups, today, report['source_sha'])
        require(outcome['failing'] and not outcome['resolved'] and not outcome['resolved_needing_review']
                and outcome['inventory_sha256'] == retained['inventory_sha256']
                and {m['key'] for m in outcome['matches']} == set(matches) <= set(index),
                group + ': missing blocking audit')
        for match in outcome['matches']:
            key = match['key']
            record, row = index[key], table[key]
            owner = record['ownership_review']
            require(match['state'] == 'known' and match['disposition'] in ('Further investigation', 'Upstream-dependent')
                    and all(match[k] == matches[key][k] for k in ('scopes', 'severity', 'fingerprint'))
                    and owner['runtime_observation'] is False and owner['evidence_reference'] == review['reference']
                    and owner['source_sha'] == row['source'] == report['source_sha']
                    and owner['inventory_sha256'] == outcome['inventory_sha256']
                    and owner['report_sha256'] == row['original_report'] == receipt['dependency_report_sha256']
                    and row['current_fingerprint'] == match['fingerprint'] and row['scope'].split() == match['scopes']
                    and row['recorded_severity'] == match['severity'] and row['disposition'] == match['disposition']
                    and row['runtime'] == 'unobserved' and row['risk_accepted'] == 'False' and row['prior_failed'] == 'True'
                    and row['retained_as_warning'] == str(not match['failing'])
                    and (match['failing'] or (match['severity'] in ('MODERATE', 'LOW') and owner.get('vendor_example'))),
                    group + ': advisory decision or runtime claim changed')
            pending += int(match['failing'])
        originals.update(matches)
    require(originals == set(index) == set(table) and len(originals) == review['original_failures']
            and set(new['advisories']) == {r['advisory'] for r in index.values()}, 'incomplete advisory review')
    return dict(previous_sha256=sha256(previous), current_sha256=sha256(current), reports_sha256=FAILED_REPORTS_SHA256,
                groups=len(groups), original_failures=len(originals), blocking=pending, warnings=len(index) - pending,
                runtime_observed=False, security_accepted=False, authorizes_release=False)


class NativeTransportReview:
    """Reconcile one dated ledger transition. No runtime or production authority."""
    DIRECTORY = SELECTION + 'current-validation/native-transport-review-2027-01-01/'
    ACTIVE = SELECTION + 'current-evidence.json'
    MONITORS = 'docs/legacy-candidate-evidence.json'
    PREVIOUS = '2adeeabf20b9a421bf23dcc0845ed46bef01eba2c41bd0e7f40e774a9a072a7d'
    SOURCES = 'cd19a83187e2c6453b9551ef1ddbc924b5b94f387ad2937d1e730bad54a5efee'
    CLASSIFIERS = '2ebcf886256e8358c3825b5c7713c8c0afbbd155ea7be1fe5d237755d986d57c'
    EXAMPLE_DIGEST = CLASSIFIERS
    ADVISORY = 'GHSA-w573-9ffj-6ff9'
    AFFECTED = {'1.21.11': ('1.21.11',), '26.1-26.2': ('26.1', '26.1.1', '26.1.2')}
    SYSTEMS = {'epoll': 'linux', 'kqueue': 'osx'}
    RELEASES = {**{v: '4.2.7.Final' for versions in AFFECTED.values() for v in versions},
                '26.2': '4.2.15.Final', '26.3': '4.2.16.Final'}

    # Both the PR before the handoff and the owner integration after it must
    # preserve the exact inputs reviewed in the earlier maintenance transition.
    BASE_INPUTS = {
        ('0d61673554c10f8a3d96f20db08ebb93a355f9fe6026fcf4aaa67cf20f6efba2',
         'dfec8ae8c311e707e0969146f331d23bca663964bd5528d5229ac56e9e51865c'),
        ('6dd5905eb5f17bc4e7a7457831d6c800398a25469098e4a9382dfe218fed438b',
         'd5a20cd0ce244f3c904b04878c0b4dd3114e556fc5cb7633c512cf72e89fb595'),
    }
    RUN_INDEX = '2caf90378ad1bb4c1c99321afe29afbbc5012a457af75564acd03423881b7371'

    @classmethod
    def originals(cls, read):
        from rehearsal_inputs import verified, zip_members

        bundle = verified(read(cls.DIRECTORY + 'sources.zip'), cls.SOURCES, 'original follow-up inputs')
        names = ['previous-ledger.json', 'previous-selection.json', 'reviewed-ledger.json', 'reviewed-selection.json',
                 'handoff-monitors.json', 'compatibility.json', 'dependency-audit.yml']
        names.extend('launcher/' + v + '.json' for v in cls.RELEASES)
        return zip_members(bundle, names, 'native transport inputs')

    @classmethod
    def check_classifiers(cls, manifests, inventories, archives, libraries):
        """Require the entire per-OS matrix in each distribution, including both architectures."""
        seen = set()
        for game, version in cls.RELEASES.items():
            data = manifests[game]
            modules = [item for item in data['libraries'] if item['name'].startswith('io.netty:')]
            require(data['id'] == game and {item['name'].split(':')[2] for item in modules} == {version},
                    game + ': different Netty module version')
            report = inventories[game]
            for transport, system in cls.SYSTEMS.items():
                name = 'io.netty:netty-transport-native-' + transport
                coordinate = name + ':' + version
                purl = 'pkg:maven/' + name.replace(':', '/') + '@' + version
                require(purl in report['inventories']['runtime/' + game] and
                        (cls.ADVISORY in report['findings'].get(purl, [])) == (version == '4.2.7.Final'),
                        game + ': different transport inventory or finding')
                matches = [item for item in modules if item['name'].startswith(name + ':')]
                required = {coordinate + ':' + system + '-' + arch for arch in ('aarch_64', 'x86_64')}
                require(len(matches) == len(required) and {item['name'] for item in matches} == required,
                        game + ': incomplete native classifier set')
                for item in matches:
                    key = item['name']
                    entry, library = archives[key], libraries[key]
                    asset = item['downloads']['artifact']
                    require(item['rules'] == [{'action': 'allow', 'os': {'name': system}}] and
                            key.endswith(':' + entry['os'] + '-' + entry['arch']) and entry['os'] == system and
                            game in entry['games'] and game in library['conditional_versions'].split() and
                            asset['url'] == entry['url'] and asset['sha1'] == entry['sha1'] == library['sha1'] and
                            asset['size'] == entry['size'] == int(library['bytes']) and
                            entry['sha256'] == library['sha256'], game + ': transport rule or archive differs')
                    seen.add(key)
        require(seen == set(archives) and len({a['member_sha256'] for a in archives.values()}) == len(seen),
                'unexpected or repeated native library')

    @classmethod
    def validate_examples(cls, read, files, previous, reports):
        """Match each platform rule with a reviewed launcher and its exact archive."""
        import csv
        from rehearsal_inputs import decode, verified

        rows = decode(verified(read(cls.DIRECTORY + 'classifiers.json'), cls.CLASSIFIERS, 'native classifier inventory'))
        original = previous['distribution_review']
        raw = verified(read(original['reference'].rsplit('/', 1)[0] + '/libraries.csv'),
                       original['libraries.csv'], 'distribution libraries')
        libraries = {row['coordinate']: row for row in csv.DictReader(raw.decode('ascii').splitlines())}
        manifests, inventories = {}, {}
        for game in cls.RELEASES:
            report, = [r for r in reports.values() if game in r['runtime_manifests']]
            data = files['launcher/' + game + '.json']
            require(hashlib.sha1(data).hexdigest() == report['runtime_manifests'][game]['sha1'],
                    game + ': different launcher manifest')
            manifests[game] = decode(data)
            inventories[game] = report
        cls.check_classifiers(manifests, inventories, rows['archives'], libraries)

    @classmethod
    def check_reports(cls, read, run, selection, original, previous, current, today):
        """Replay both decisions. No original finding, input or producer can be substituted."""
        import audit_dependencies as audit
        from rehearsal_inputs import decode, read_zip, sha256, verified, zip_members

        names = [str(r[k]) + '.zip' for r in run['groups'].values() for k in ('archive_id', 'graph_id')]
        data = verified(read(cls.DIRECTORY + 'original-uploads.zip'), run['archive_sha256'], 'review uploads')
        archives = zip_members(data, names, 'review uploads')
        groups = decode(read('release/compatibility.json'))['groups']
        require(groups.keys() == run['groups'].keys() == original.keys() and len(archives) == 2 * len(groups),
                'incomplete review groups or uploads')
        reports = {}
        for group, row in run['groups'].items():
            pin = original[group]
            source = pin['source_commit']
            require(source == row['source_commit'] and row['job_conclusion'] == 'failure' and
                    pin['dependency_report']['sha256'] == row['previous_report_sha256'] and
                    pin['gradle_tool_report']['sha256'] == row['tool_sha256'], group + ': different producer')
            upload = verified(archives[str(row['archive_id']) + '.zip'], row['archive_sha256'], group)
            files = zip_members(upload, ['dependency-audit.json', 'gradle-tool-audit.json'], group)
            verified(files['gradle-tool-audit.json'], row['tool_sha256'], group)
            raw = verified(files['dependency-audit.json'], row['dependency_sha256'], group)
            report = decode(raw)
            ref = pin['dependency_report']
            prior = decode(verified(read(ref['path']), ref['sha256'], group))
            require(prior['source_sha'] == source and prior['status'] == 'complete' and
                    prior == dict(report, matches=prior['matches']), group + ': different audit inputs')
            graph = verified(archives[str(row['graph_id']) + '.zip'], row['graph_sha256'], group)
            (name, content), = read_zip(graph, group, expected=None).items()
            snapshot = decode(content)
            packages, skipped = audit.snapshot_scan.packages(snapshot)
            require(snapshot['sha'] == source and snapshot['ref'] == pin['source_ref'] and
                    snapshot['job']['id'] == str(run['id']) and not skipped and
                    name == 'dependency-graph-reports/' + snapshot['job']['correlator'] + '.json' and
                    sorted({audit.canonical(p) for p in packages}) == report['inventories']['gradle'],
                    group + ': different graph')
            for record, ledger in ((prior, previous), (report, current)):
                outcome = audit.compare(group, record['inventories'], record['findings'], record['advisories'],
                                        ledger, groups, today, source)
                require(all(record[k] == v for k, v in outcome.items()) and outcome['failing'] is True and
                        not outcome['resolved'] and not outcome['resolved_needing_review'] and
                        all(m['state'] == 'known' for m in outcome['matches']), group + ': different audit outcome')
            if group in cls.AFFECTED:
                name = SELECTION + 'current-validation/audit-followups/' + group + '/dependency_report-' + sha256(raw) + '.json'
                require(read(name) == raw, group + ': different retained report')
                pin = dict(pin, dependency_report={'path': name, 'sha256': sha256(raw)})
            else:
                require(prior == report, group + ': unrelated audit changed')
            require(selection[group] == pin, group + ': unexpected report selection')
            reports[group] = report
        return reports

    @classmethod
    def review(cls, previous, current, read, read_base, *, today=None):
        """Verify the pinned transition without granting runtime or release authority."""
        from rehearsal_inputs import decode, sha256, verified

        files = cls.originals(read)
        require(files['previous-ledger.json'] == previous and sha256(previous) == cls.PREVIOUS,
                'different follow-up predecessor')
        base = (sha256(read_base(cls.ACTIVE)), sha256(read_base(cls.MONITORS)))
        require(base in cls.BASE_INPUTS and read(cls.MONITORS) == files['handoff-monitors.json'],
                'different handoff inputs')
        raw = read(cls.ACTIVE)
        original, selection = decode(files['previous-selection.json']), decode(raw)
        require(raw == files['reviewed-selection.json'] and
                selection['audit_followups'].keys() == original['audit_followups'].keys() and
                selection == dict(original, audit_followups=selection['audit_followups']),
                'different selected evidence')
        run = decode(verified(read(cls.DIRECTORY + 'run.json'), cls.RUN_INDEX, 'follow-up run'))
        require(current == files['reviewed-ledger.json'] and run['ledger_sha256'] == sha256(current) and
                run['conclusion'] == 'failure' and read('release/compatibility.json') == files['compatibility.json'] and
                run['workflow_sha256'] == sha256(read(run['path'])), 'different reviewed ledger or workflow')
        old, new = decode(previous), decode(current)
        reports = cls.check_reports(read, run, selection['audit_followups'], original['audit_followups'], old, new, today)
        expected = cls.verify_decisions(read, files, old, new, original, reports)
        matches = [m for report in reports.values() for m in report['matches']]
        warnings = {m['key'] for m in matches if not m['failing']}
        changed = set().union(*(row['changed'] for row in run['groups'].values()))
        require(changed == expected and changed <= warnings and
                all(m['failing'] or m['severity'] in ('MODERATE', 'LOW') for m in matches),
                'unexpected change to blocking severity')
        return dict(previous_sha256=cls.PREVIOUS, current_sha256=sha256(current), reports_sha256=run['archive_sha256'],
                    source_archive_sha256=cls.SOURCES, review_sha256=cls.EXAMPLE_DIGEST, selection_sha256=sha256(raw),
                    base_selection_sha256=base[0], base_monitoring_sha256=base[1], run=run['id'], attempt=run['run_attempt'],
                    groups=len(reports), original_failures=len(matches), blocking=len(matches) - len(warnings),
                    warnings=len(warnings), runtime_observed=False, security_accepted=False, authorizes_release=False)

    @classmethod
    def verify_decisions(cls, read, files, old, new, original, reports):
        cls.validate_examples(read, files, old, reports)
        return cls.check_changes(old, new, original, files)

    @classmethod
    def check_changes(cls, old, new, original, files):
        vendor_report = original['audit_followups']['26.1-26.2']['dependency_report']
        launcher = hashlib.sha1(files['launcher/26.2.json']).hexdigest()
        expected = {g + '|pkg:maven/io.netty/netty-transport-native-' + t + '@4.2.7.Final|' + cls.ADVISORY
                    for g in cls.AFFECTED for t in cls.SYSTEMS}
        changes = set()
        for before, after in zip(old['records'], new['records']):
            if before == after:
                continue
            key = before['key']
            owner = before['ownership_review']
            witness = after['ownership_review']['native_vendor_example']
            binding = after['upstream_review']
            require(key in expected and before['disposition'] == 'Further investigation' and
                    after == dict(before, disposition='Upstream-dependent', reviewed_on='2027-01-01',
                                  rationale=after['rationale'], upstream_review=binding,
                                  ownership_review=dict(owner, native_vendor_example=witness)) and
                    after['rationale'].startswith(before['rationale']) and
                    all(binding[k] == owner[k] for k in ('inventory_sha256', 'source_sha')) and
                    witness['classifier_review_sha256'] == cls.CLASSIFIERS and
                    binding['evidence_reference'] == cls.DIRECTORY + 'README.md' and
                    witness['transport'] in cls.SYSTEMS and witness['other_game'] == '26.2' and
                    after['purl'] == 'pkg:maven/io.netty/netty-transport-native-' + witness['transport'] + '@4.2.7.Final' and
                    witness['adopted'] == cls.RELEASES[witness['other_game']] and
                    witness['other_report_sha256'] == vendor_report['sha256'] and
                    witness['other_launcher_sha1'] == launcher,
                    'different native transport decision')
            changes.add(key)
        require(old == dict(new, records=old['records']) and len(old['records']) == len(new['records']) and
                changes == expected, 'unrelated ledger changes')
        return changes


class PublisherReview(NativeTransportReview):
    """Use the same receipt and inventory replay for a second, precisely bound comparison."""
    DIRECTORY = SELECTION + 'current-validation/publisher-adoption-2027-01-01/'
    PREVIOUS = '97063e1222cf5abe986c14e52673b792115aeead5d0ec1b96c55015243c87947'
    CURRENT = 'd08f334b3af03c25980ab9b416574e551e833c5cd844a9606ffb2bb44b422db3'
    SOURCES = '03fa6174ec5ab52bc0b2a86a6abea2b607f36185a47fcd7f09c0ff2b2fba590d'
    RUN_INDEX = 'bba662aea279479ae38c52dbd461cf21fdcaf5e66d656736900ad627e0cc258c'
    EXAMPLE_DIGEST = 'bf735cc6e62c947cca15d08800a0c61197c8165f2493f792897719984bbc8a46'
    CHECKER = '2feb105c64b469452d030a1319d48656adfb0d5bf8cb57356a3777da75285efe'
    BASE_INPUTS = {('ede2596247d381e4969ef88d79fefb0efaecd00401f09e9c41fda58d1595a709',
                    'd5a20cd0ce244f3c904b04878c0b4dd3114e556fc5cb7633c512cf72e89fb595')}
    RELEASES = ()  # Selected and comparison manifests are in the separate, pinned comparison archive.
    AFFECTED = ('1.21.11', '26.1-26.2', '26.3')

    @classmethod
    def verify_decisions(cls, read, files, old, new, original, reports):
        from rehearsal_inputs import verified
        verified(read('scripts/verify_publisher_examples.py'), cls.CHECKER, 'publisher verifier')
        import verify_publisher_examples as publisher

        require(publisher.ARCHIVE == cls.EXAMPLE_DIGEST and publisher.DIRECTORY == cls.DIRECTORY,
                'different publisher inputs')
        expected = publisher.decisions(read, old, reports)
        changes = set()
        for before, after in zip(old['records'], new['records']):
            if before == after:
                continue
            key = before['key']
            owner = before['ownership_review']
            binding = after['upstream_review']
            require(key in expected and before['disposition'] == 'Further investigation' and
                    after == dict(before, disposition='Upstream-dependent', reviewed_on='2027-01-01',
                                  rationale=after['rationale'], upstream_review=binding,
                                  ownership_review=dict(owner, vendor_example=expected[key])) and
                    after['rationale'].startswith(before['rationale']) and
                    all(binding[k] == owner[k] for k in ('inventory_sha256', 'source_sha')) and
                    binding['evidence_reference'] == cls.DIRECTORY + 'README.md', 'different publisher decision')
            changes.add(key)
        require(old == dict(new, records=old['records']) and len(old['records']) == len(new['records']) and
                changes == expected.keys(), 'unrelated ledger changes')
        return changes

    @classmethod
    def followup(cls, previous, current, read, read_base, *, today=None):
        """A stacked PR must prove both transitions, including the archived intermediate selection."""
        if hashlib.sha256(previous).hexdigest() == cls.PREVIOUS:
            return cls.review(previous, current, read, read_base, today=today)
        archived = NativeTransportReview.originals(read)

        def intermediate(path):
            return archived['reviewed-selection.json'] if path == cls.ACTIVE else read(path)

        ledger = archived['reviewed-ledger.json']
        first = NativeTransportReview.review(previous, ledger, intermediate, read_base, today=today)
        last = cls.review(ledger, current, read, intermediate, today=today)
        require(first['current_sha256'] == last['previous_sha256'] and
                first['selection_sha256'] == last['base_selection_sha256'], 'unconnected publisher comparison')
        return dict(last, predecessor=first)


class AggregateReview:
    """Verify a precise expansion of a failing audit without clearing any finding."""
    DIRECTORY = SELECTION + 'current-validation/aggregate-audit-2027-01-01/'
    ACTIVE = SELECTION + 'current-evidence.json'
    PREVIOUS = PublisherReview.CURRENT
    CURRENT = 'aee32d146366204562535293f314f7fe7c1433a903395aaa0370d240f2e5e4d3'
    INITIAL = '236271ecb45cbc352fd76270e24f4764496387ae535e320715a9b7fdca604c78'
    REVIEWED = '9b4c546a97859f538207ef7c27ba2533579dbb867ca136dd439c5795c23a3cba'

    @classmethod
    def reports(cls, read, index, filename, groups, pins, ledger, today, *, affected=None):
        import audit_dependencies as audit
        from rehearsal_inputs import decode, read_zip, verified, zip_members

        rows = index['groups']
        names = {str(row[k]) + '.zip' for row in rows.values() for k in ('archive_id', 'graph_id')}
        expected = groups.keys() if affected is None else affected
        require(rows.keys() == expected and pins.keys() == groups.keys() and len(names) == 2 * len(rows) and
                index['conclusion'] == 'failure' and index['attempt'] == 1 and not index['release_authorized'],
                'different audit groups, outcome or uploads')
        raw = verified(read(cls.DIRECTORY + filename), index['original_uploads_sha256'], filename)
        uploads = zip_members(raw, names, filename)
        results = {}
        for group, row in rows.items():
            pin = pins[group]
            data = verified(uploads[str(row['archive_id']) + '.zip'], row['archive_sha256'], group)
            files = zip_members(data, ['dependency-audit.json', 'gradle-tool-audit.json'], group)
            raw = verified(files['dependency-audit.json'], row['dependency_sha256'], group)
            report = decode(raw)
            tool = decode(verified(files['gradle-tool-audit.json'], row['tool_sha256'], group))
            source = row['source_commit']
            require(all(pin[k] == row[k] for k in ('source_commit', 'source_tree', 'source_ref')) and
                    tool['source_sha'] == report['source_sha'] == source and
                    row['source_ref'] == 'refs/heads/' + report['branch'] and
                    report['status'] == tool['status'] == 'complete' and tool['failing'] is False and
                    row['tool_sha256'] == pin['gradle_tool_report']['sha256'] and
                    groups[group]['minecraft'] == row['versions'] and
                    set(row['versions']) == report['runtime_manifests'].keys(), group + ': different audit source')
            graph = verified(uploads[str(row['graph_id']) + '.zip'], row['graph_sha256'], group)
            (name, content), = read_zip(graph, group, expected=None).items()
            snapshot = decode(content)
            packages, skipped = audit.snapshot_scan.packages(snapshot)
            inventories = report['inventories']
            require(snapshot['sha'] == source and snapshot['ref'] == row['source_ref'] and
                    snapshot['job']['id'] == str(index['run']) and not skipped and
                    name == 'dependency-graph-reports/' + snapshot['job']['correlator'] + '.json' and
                    sorted({audit.canonical(p) for p in packages}) == inventories['gradle'] and
                    report['additional_intermediary'] == audit.additional_intermediary(groups[group], inventories) and
                    report.get('embedded_netty', {}) == audit.embedded_netty(inventories),
                    group + ': different graph or supplemental coverage')
            outcome = audit.compare(group, inventories, report['findings'], report['advisories'],
                                    ledger, groups, today, source, include_intermediary=True, include_netty=True)
            require(all(report[k] == v for k, v in outcome.items()) and outcome['failing'] is True and
                    not outcome['resolved'] and not outcome['resolved_needing_review'] and
                    row['inventory_sha256'] == outcome['inventory_sha256'], group + ': different audit outcome')
            results[group] = (report, raw)
        return results

    @staticmethod
    def check_additions(groups, old, new, initial, reviewed, index):
        """New keys must be exact component matches with a still-blocking outcome."""
        import audit_dependencies as audit

        previous = old['records']
        require(new == dict(old, records=new['records'], advisories=new['advisories']) and
                new['records'][:len(previous)] == previous and
                all(new['advisories'].get(k) == v for k, v in old['advisories'].items()),
                'unrelated ledger change')
        extra = {r['key']: r for r in new['records'][len(previous):]}
        require(len(extra) == len(new['records']) - len(previous), 'duplicate component key')
        seen = set()
        for group in groups:
            before, after = initial[group][0], reviewed[group][0]
            require(after == dict(before, matches=[dict(m, state='known') for m in before['matches']]),
                    group + ': reviewed report changed an outcome or input')
            for m in before['matches']:
                if m['state'] == 'known':
                    continue
                record = extra.get(m['key'])
                binding = record and record.get('ownership_review')
                advisory = new['advisories'].get(m['advisory'])
                package, version = m['purl'].split('@')
                require(m['state'] == 'new' and m['failing'] is True and m['scopes'] and
                        all(m['purl'] in before['embedded_netty'].get(s, []) for s in m['scopes']) and
                        record and record['review_status'] == 'reviewed' and
                        record['disposition'] == 'Further investigation' and
                        binding and binding['source_sha'] == before['source_sha'] and
                        binding['inventory_sha256'] == before['inventory_sha256'] and
                        binding['report_sha256'] == index[group]['dependency_sha256'] and
                        binding['runtime_observation'] is False and
                        binding['evidence_reference'] == AggregateReview.DIRECTORY + 'index.json' and
                        advisory and audit.advisory_fingerprint(advisory) == m['fingerprint'] and
                        any(r['package'].get('purl') == package and version in r.get('versions', ())
                            for r in advisory['affected']),
                        group + ': different component or disposition')
                seen.add(m['key'])
        require(seen == extra.keys() and len(seen) == 296 and
                set(new['advisories']) == {r['advisory'] for r in new['records']}, 'incomplete component review')
        return len(seen)

    @classmethod
    def review(cls, previous, current, read, read_base, *, today=None):
        import audit_dependencies as audit
        from rehearsal_inputs import decode, sha256, verified, zip_members

        first = decode(verified(read(cls.DIRECTORY + 'index.json'), cls.INITIAL, 'initial audit'))
        last = decode(verified(read(cls.DIRECTORY + 'review.json'), cls.REVIEWED, 'follow-up audit'))
        old, new = decode(previous), decode(current)
        require(sha256(previous) == first['ledger_sha256'] == cls.PREVIOUS and
                sha256(current) == last['ledger_sha256'] == cls.CURRENT and
                first['scanner'] == last['scanner'] and
                all(sha256(read('scripts/' + key + '.py')) == value for key, value in last['scanner'].items()) and
                sha256(read(last['path'])) == last['workflow_sha256'], 'different ledger or audit policy')
        files = PublisherReview.originals(read)
        config = read('release/compatibility.json')
        monitors = read(NativeTransportReview.MONITORS)
        require(config == files['compatibility.json'] and
                monitors == read_base(NativeTransportReview.MONITORS) == files['handoff-monitors.json'],
                'different handoff inputs')
        bundle = verified(read(cls.DIRECTORY + 'review-inputs.zip'), last['inputs_sha256'], 'review inputs')
        scanners = ['scripts/' + name + '.py' for name in last['scanner']]
        frozen = zip_members(bundle, ['reviewed-ledger.json', 'previous-selection.json',
                                      'reviewed-selection.json', *scanners], 'review inputs')
        require(all(frozen[name] == read(name) for name in scanners), 'different archived scanner')
        prior, active = read_base(cls.ACTIVE), read(cls.ACTIVE)
        require(previous == files['reviewed-ledger.json'] and current == frozen['reviewed-ledger.json'] and
                prior == frozen['previous-selection.json'] and active == frozen['reviewed-selection.json'],
                'different review selection')
        groups = decode(config)['groups']
        expected = decode(prior)
        pins = expected['audit_followups']
        initial = cls.reports(read, first, 'original-uploads.zip', groups, pins, old, today)
        # Only the three expanded groups need a new report. Replay the unchanged
        # failures against the new ledger as well. Never splice in a retry.
        affected = {g for g, (report, _) in initial.items() if report.get('embedded_netty')}
        require(len(affected) == 3, 'different set of aggregate groups')
        changed = cls.reports(read, last, 'review-uploads.zip', groups, pins, new, today, affected=affected)
        reviewed = {**initial, **changed}
        added = cls.check_additions(groups, old, new, initial, reviewed, first['groups'])
        for group, pin in pins.items():
            report, raw = reviewed[group]
            prev = pin['dependency_report']
            original = decode(verified(read(prev['path']), prev['sha256'], group))
            former = {m['key']: m for m in original['matches']}
            matches = {m['key']: m for m in report['matches']}
            updated = ('advisories', 'findings')
            shared = ('schema', 'branch', 'status', 'source_sha', 'inventory_sha256', 'inventories',
                      'runtime_manifests', 'additional_intermediary')
            require(former.items() <= matches.items() and
                    all(original[k].items() <= report[k].items() for k in updated) and
                    all(original.get(k, {}) == report[k] for k in shared) and
                    original['failing'] is True and
                    prev['sha256'] == first['groups'][group]['prior_report_sha256'],
                    group + ': original report was not retained')
            if report.get('embedded_netty'):
                require(all((m['key'] in former) == (m['state'] == 'known')
                            for m in initial[group][0]['matches']), group + ': different initial matches')
                name = (SELECTION + 'current-validation/audit-followups/' + group +
                        '/dependency_report-' + sha256(raw) + '.json')
                require(read(name) == raw, group + ': different selected report')
                pin['dependency_report'] = dict(path=name, sha256=sha256(raw))
            else:
                replay = audit.compare(group, report['inventories'], report['findings'], report['advisories'],
                                       new, groups, today, pin['source_commit'],
                                       include_intermediary=True, include_netty=True)
                require(all(report[k] == v for k, v in replay.items()) and
                        report == dict(original, additional_intermediary=report['additional_intermediary']),
                        group + ': unrelated report changed')
        require(expected == decode(active), 'different selected evidence')
        matches = [m for report, _ in reviewed.values() for m in report['matches']]
        blocked = sum(m['failing'] for m in matches)
        require((len(matches), blocked) == (786, 614), 'review did not retain all blocking matches')
        return dict(previous_sha256=cls.PREVIOUS, current_sha256=cls.CURRENT, selection_sha256=sha256(active),
                    base_selection_sha256=sha256(prior), base_monitoring_sha256=sha256(monitors),
                    initial_run=first['run'], initial_reports_sha256=first['original_uploads_sha256'],
                    run=last['run'], attempt=last['attempt'], reports_sha256=last['original_uploads_sha256'],
                    groups=len(groups), updated=len(changed), added=added, matches=len(matches), blocking=blocked,
                    warnings=len(matches) - blocked, runtime_observed=False, security_accepted=False,
                    authorizes_release=False)


class CodecReview(AggregateReview):
    """Replay the outbound encoder decision without transferring it to any other API."""
    DIRECTORY = SELECTION + 'current-validation/codec-review-2027-01-01/'
    PREVIOUS = AggregateReview.CURRENT
    CURRENT = 'd4e9aa38948379edcaed572f0de579f2d84df652dbca1a6f6cc5cd187014028a'
    INDEX = '7d65420a431e6bc12486d2a451f1aecd27478c763504fbe9605ec537616f7fce'
    ADVISORY = 'GHSA-wh89-7897-x99h'
    MODULE = 'pkg:maven/io.netty/netty-codec-haproxy@4.1.25.Final'
    MODULES = (MODULE,)
    SEVERITY = 'MODERATE'
    BLOCKING = 611
    TARGET_RELEASE = '4.1.25.Final'
    GROUP_COUNT = 3
    OLDER = 'io.netty:netty-all:4.1.25.Final'
    LATER = 'io.netty:netty-all:4.1.68.Final'

    @classmethod
    def check_origin(cls, manifest, observed, games):
        require(observed['games'].keys() == games.keys() and
                observed['selector'] == manifest['base_selection_sha256'] and
                observed['game_started'] is observed['production_observation'] is
                observed['risk_accepted'] is observed['authorizes_release'] is False,
                'different launcher selection or authority')

    @classmethod
    def check_classes(cls, manifest, observed, pins, games):
        cls.check_origin(manifest, observed, games)
        for version, group in games.items():
            record = observed['games'][version]
            selected = pins[group]
            archives = {m['name']: m['archive'] for m in record['markers']}
            classes = record['haproxy_classes']
            require(record['minecraft'] == version and record['group'] == group and
                    record['product'] == selected['source_commit'] and
                    record['audit'] == selected['dependency_report']['sha256'] and
                    'client' in archives and len(archives) == len(record['markers']) and
                    classes.keys() == archives.keys() | set(record['companion_archives']) and
                    all(isinstance(entries, list) for entries in classes.values()),
                    version + ': missing launcher archive or different source')
            expected = {}
            for name, jar in manifest['component'].items():
                if name in archives:
                    require(archives[name] == jar['archive'], version + ': different aggregate')
                    expected[name] = sorted(jar['classes'])
            require({k: v for k, v in classes.items() if v} == expected, version + ': different codec providers')
            if version in manifest['older']:
                require(set(expected) == {cls.OLDER}, version + ': expected the decoder-only package')
            elif version in manifest['later']:
                require(set(expected) == {cls.LATER}, version + ': expected the encoder control')
            else:
                require(not expected, version + ': unexpected codec package')

    @classmethod
    def check_boundary(cls, meta):
        prefix = 'io/netty/handler/codec/haproxy/HAProxyMessage'
        for name, count in ((cls.OLDER, 13), (cls.LATER, 19)):
            jar = meta['component'][name]
            require(len(jar['classes']) == count and prefix + 'Decoder.class' in jar['classes'] and
                    (prefix + 'Encoder.class' in jar['classes']) == (name == cls.LATER) and
                    len(jar['public_constructors']) == (0 if name == cls.OLDER else 2),
                    'different encoder boundary')
        require(meta['advisory'] == cls.ADVISORY and meta['coordinate'] == cls.MODULE,
                'different observed components or collector')

    @classmethod
    def verify_hosts(cls, read, index, meta, pins, games):
        from rehearsal_inputs import decode, verified, zip_members

        cls.check_boundary(meta)
        hosts = meta['platforms']
        require(set(hosts) == {'linux', 'windows-x64'} and
                hosts['linux']['run'] == hosts['windows-x64']['run'] and
                hosts['linux']['job'] != hosts['windows-x64']['job'], 'different collector platforms')
        raw = verified(read(cls.DIRECTORY + 'origins.zip'), meta['archives_sha256'], 'codec origins')
        names = [str(h['artifact']) + '.zip' for h in hosts.values()]
        uploads = zip_members(raw, names, 'codec uploads')
        for system, host in hosts.items():
            archive = verified(uploads[str(host['artifact']) + '.zip'], host['zip_sha256'], system)
            data = zip_members(archive, ['origins.json'], system)['origins.json']
            result = decode(verified(data, host['report_sha256'], system))
            require(result['source'] == host['source'] == meta['source'] and result['system'] == system and
                    result['run'] == str(host['run']) and result['attempt'] == str(host['attempt']) == '1' and
                    result['event'] == 'pull_request', 'different origin job')
            cls.check_classes(dict(meta, base_selection_sha256=index['base_selection_sha256'],
                                   older=index['older'], later=index['later']), result, pins, games)

    @staticmethod
    def reviewed_report(before, matches):
        return dict(before, matches=matches)

    @classmethod
    def reviewed_findings(cls):
        return {(package, cls.ADVISORY): cls.SEVERITY for package in cls.MODULES}

    @classmethod
    def valid_scope(cls, group, pair, scopes, covered):
        return (all(s.startswith('netty-all/' + cls.TARGET_RELEASE + '/') for s in scopes) and
                {s.split('/')[-1] for s in scopes if '/runtime/' in s} == {v for v in covered if covered[v] == group})

    @classmethod
    def complete_groups(cls, changed, covered, required):
        return (len(changed) == cls.GROUP_COUNT and changed.keys() == set(covered.values()) and
                all(items.keys() == required.keys() for items in changed.values()))

    @staticmethod
    def valid_decision(before, after, review):
        return (before['disposition'] == 'Further investigation' and
                after == dict(before, disposition='Not applicable', rationale=after['rationale'],
                              follow_up=after['follow_up'], applicability_review=review))

    @classmethod
    def changed_keys(cls, previous, current, pins, covered):
        # A review may cover multiple advisories on one component or one on several.
        required = cls.reviewed_findings()
        old, new = previous['records'], current['records']
        require(current == dict(previous, records=new) and len(old) == len(new), 'different advisory set')
        changed = {}
        for before, after in zip(old, new):
            if before == after:
                continue
            group = before['group']
            review = after.get('applicability_review')
            require(isinstance(review, dict), 'unrelated change without an applicability review')
            scopes = before['scopes']
            records = changed.setdefault(group, {})
            pair = (before['purl'], before['advisory'])
            require(group in pins and pair not in records and pair in required and
                    before['review_status'] == 'reviewed' and cls.valid_decision(before, after, review) and
                    review.get('evidence_reference') == cls.DIRECTORY + 'classes.json' and
                    review.get('source_sha') == pins[group]['source_commit'] and
                    review.get('inventory_sha256') == before['ownership_review']['inventory_sha256'] and
                    cls.valid_scope(group, pair, scopes, covered),
                    'unrelated change to advisory or scope')
            records[pair] = before['key']
        require(cls.complete_groups(changed, covered, required), 'incomplete codec review')
        return {group: set(items.values()) for group, items in changed.items()}

    @classmethod
    def review(cls, previous, current, read, read_base, *, today=None):
        import audit_dependencies as audit
        from rehearsal_inputs import decode, sha256, verified, zip_members

        index = decode(verified(read(cls.DIRECTORY + 'index.json'), cls.INDEX, 'codec review'))
        prior, active = read_base(cls.ACTIVE), read(cls.ACTIVE)
        monitors = read(NativeTransportReview.MONITORS)
        require(sha256(previous) == index['base_ledger_sha256'] == cls.PREVIOUS and
                sha256(current) == index['ledger_sha256'] == cls.CURRENT and
                sha256(prior) == index['base_selection_sha256'] and sha256(active) == index['selection_sha256'] and
                monitors == read_base(NativeTransportReview.MONITORS) and
                all(sha256(read('scripts/' + k + '.py')) == v for k, v in index['scanner'].items()) and
                sha256(read(index['path'])) == index['workflow_sha256'], 'different codec inputs')
        meta = decode(verified(read(cls.DIRECTORY + 'classes.json'), index['classes_sha256'], 'codec classes'))
        inputs = ['scripts/audit_dependencies.py', *meta['selectors']]
        names = ['selection.json', 'ledger.json', *inputs]
        archived = zip_members(verified(read(cls.DIRECTORY + 'inputs.zip'), index['inputs_sha256'], 'codec inputs'),
                               names, 'codec inputs')
        require(archived['selection.json'] == active and archived['ledger.json'] == current and
                all(read(k) == archived[k] for k in inputs) and
                all(sha256(archived[k]) == v for k, v in meta['selectors'].items()), 'different retained codec inputs')
        expected = decode(prior)
        pins = expected['audit_followups']
        groups = decode(read('release/compatibility.json'))['groups']
        games = {v: g for g, spec in groups.items() for v in spec['minecraft']}
        require(len(games) == 48 and len(groups) == 13 and groups.keys() == pins.keys(), 'different compatibility')
        old, new = decode(previous), decode(current)
        original = {}
        for g, pin in pins.items():
            ref = pin['dependency_report']
            report = decode(verified(read(ref['path']), ref['sha256'], g))
            result = audit.compare(g, report['inventories'], report['findings'], report['advisories'],
                                   old, groups, today, pin['source_commit'], include_intermediary=True, include_netty=True)
            require(report['source_sha'] == pin['source_commit'] and result['failing'] is True and
                    all(report[k] == v for k, v in result.items()), g + ': original audit changed')
            original[g] = report

        def versions(release):
            purl = audit.NETTY_ALL + '@' + release
            return {v: g for v, g in games.items() if purl in original[g]['inventories']['runtime/' + v]}

        older, later = versions('4.1.25.Final'), versions('4.1.68.Final')
        require(len(older) == 16 and len(later) == 3 and older.keys().isdisjoint(later), 'different provider scopes')
        cls.verify_hosts(read, dict(index, older=older, later=later), meta, pins, games)
        changed = cls.changed_keys(old, new, pins, versions(cls.TARGET_RELEASE))
        for row in old['records']:
            if row['key'] in changed.get(row['group'], ()):
                record = meta['advisories'][row['advisory']] if 'advisories' in meta else meta
                if 'fingerprint' in record:
                    require(row['fingerprint'] == record['fingerprint'], 'codec advisory fingerprint changed')
        reviewed_pairs = cls.reviewed_findings()
        reports = cls.reports(read, index, 'uploads.zip', groups, pins, new, today, affected=changed.keys())
        total = blocked = 0
        for g, before in original.items():
            after = before
            if g in changed:
                reviewed = []
                for match in before['matches']:
                    if match['key'] in changed[g]:
                        pair = (match['purl'], match['advisory'])
                        require(pair in reviewed_pairs and match['severity'] == reviewed_pairs[pair] and
                                match['state'] == 'known' and match['failing'] is True,
                                g + ': unexpected starting disposition')
                        match = dict(match, disposition='Not applicable', failing=False)
                    reviewed.append(match)
                require(changed[g] <= {m['key'] for m in reviewed}, g + ': missing reviewed codec match')
                after, raw = reports[g]
                require(after == cls.reviewed_report(before, reviewed), g + ': unrelated audit change')
                path = (SELECTION + 'current-validation/audit-followups/' + g +
                        '/dependency_report-' + sha256(raw) + '.json')
                require(read(path) == raw, g + ': different selected codec report')
                pins[g]['dependency_report'] = dict(path=path, sha256=sha256(raw))
            else:
                result = audit.compare(g, before['inventories'], before['findings'], before['advisories'],
                                       new, groups, today, pins[g]['source_commit'],
                                       include_intermediary=True, include_netty=True)
                require(all(before[k] == v for k, v in result.items()), g + ': unrelated report changed')
            total += len(after['matches'])
            blocked += sum(m['failing'] for m in after['matches'])
        require(expected == decode(active) and (total, blocked) == (786, cls.BLOCKING),
                'different codec selection or outcomes')
        return dict(previous_sha256=cls.PREVIOUS, current_sha256=cls.CURRENT, selection_sha256=sha256(active),
                    base_selection_sha256=sha256(prior), base_monitoring_sha256=sha256(monitors),
                    classes_sha256=index['classes_sha256'], run=index['run'], attempt=index['attempt'],
                    reports_sha256=index['original_uploads_sha256'], groups=len(groups), updated=len(changed),
                    matches=total, blocking=blocked, warnings=total - blocked, runtime_observed=False,
                    security_accepted=False, authorizes_release=False)


class ArchiveProviderReview(CodecReview):
    """Bind a component-specific decision to every matching archive on both systems."""
    @classmethod
    def check_boundary(cls, meta):
        require(meta['advisory'] == meta['version_range']['ghsa'] == cls.ADVISORY and
                meta['version_range']['cve'] == cls.CVE and 'fingerprint' in meta and
                meta['coordinates'] == list(cls.MODULES) and set(meta['component']) == {cls.OLDER, cls.LATER} and
                meta['runtime_observed'] is meta['security_accepted'] is meta['authorizes_release'] is
                meta['api_invoked'] is False, 'different component scope or authority')

    @classmethod
    def check_classes(cls, manifest, observed, pins, games):
        cls.check_origin(manifest, observed, games)
        older, later = manifest['older'], manifest['later']
        covered = set()
        count = 0
        for version, group in games.items():
            record = observed['games'][version]
            selected = pins[group]
            archives = {item['name']: item['archive'] for item in record['markers']}
            require(record['minecraft'] == version and record['group'] == group and
                    record['product'] == selected['source_commit'] and
                    record['audit'] == selected['dependency_report']['sha256'] and
                    'client' in archives and len(archives) == len(record['markers']),
                    version + ': different component product selection')
            parents = archives.keys() & manifest['component'].keys()
            if version not in older and version not in later:
                require(not parents, version + ': unexpected component aggregate')
                continue
            parent = cls.OLDER if version in older else cls.LATER
            companions = record['companion_archives']
            require(parents == {parent} and archives[parent] == manifest['component'][parent]['archive'] and
                    len(companions) == len(set(companions)) and archives.keys().isdisjoint(companions) and
                    set(companions) <= observed['checked_companions'].keys(),
                    version + ': incomplete component archive inventory')
            archives.update({name: observed['checked_companions'][name] for name in companions})
            for name, digest in archives.items():
                require(digest in manifest['inspected'] and
                        bool(manifest['inspected'][digest]) == (name == parent),
                        version + ': uninspected or competing component provider')
                covered.add(digest)
                count += 1
        require(covered == manifest['inspected'].keys() and
                count == manifest['inspection_counts'][observed['system']], 'component archive set changed')


class HttpFormatReview(ArchiveProviderReview):
    """Review only the two stock HTTP selectors in the older embedded distribution."""
    DIRECTORY = SELECTION + 'current-validation/http-codec-review-2027-01-01/'
    PREVIOUS = CodecReview.CURRENT
    CURRENT = '2a471acd92a36aad2e09c4c104253c0c67a709fe1535c9022be5f2d2a9e8fdf5'
    INDEX = '5d2e4f1ac8777db54285ab34378de827124d356fb8e87503024833da89b745da'
    ADVISORY = 'GHSA-f6hv-jmp6-3vwv'
    CVE = 'CVE-2026-42587'
    MODULES = ('pkg:maven/io.netty/netty-codec-http@4.1.25.Final',
               'pkg:maven/io.netty/netty-codec-http2@4.1.25.Final')
    SEVERITY = 'HIGH'
    BLOCKING = 605

    @classmethod
    def check_boundary(cls, meta):
        super().check_boundary(meta)
        paths = {'http': 'HttpContentDecompressor', 'http2': 'DelegatingDecompressorFrameListener'}
        for name, counts in ((cls.OLDER, (338, 250)), (cls.LATER, (379, 273))):
            jar = meta['component'][name]
            handlers = jar['handlers']
            expected = ['GZIP', 'X_GZIP', 'DEFLATE', 'X_DEFLATE']
            if name == cls.LATER:
                expected.append('BR')
            require(handlers.keys() == paths.keys(), 'missing HTTP selector')
            entries = {}
            for (scheme, handler), count in zip(paths.items(), counts):
                item = handlers[scheme]
                entry = 'io/netty/handler/codec/' + scheme + '/' + handler + '.class'
                require(item['entry'] == entry and item['module'] == 'netty-codec-' + scheme and
                        item['matched_class_count'] == count and item['format_fields'] == expected and
                        item['other_format'] == 'null', 'different HTTP format support')
                entries[entry] = item['sha256']
            require(meta['inspected'].get(jar['archive']) == entries, 'different embedded HTTP classes')

class SubnetReview(ArchiveProviderReview):
    """A rule with matches alone cannot supply the socket address comparator."""
    DIRECTORY = SELECTION + 'current-validation/subnet-review-2027-01-01/'
    PREVIOUS = HttpFormatReview.CURRENT
    CURRENT = '70c47e15231b25789342d27c3a881a882d39668f2616acb8b29454c94fa64447'
    INDEX = '33afd4da7e419137e0b2f89d3a612dae8a122609719e35c12d2323aa4eaf8912'
    ADVISORY = 'GHSA-3qp7-7mw8-wx86'
    CVE = 'CVE-2026-44249'
    MODULES = ('pkg:maven/io.netty/netty-handler@4.1.25.Final',)
    SEVERITY = 'HIGH'
    BLOCKING = 602

    @classmethod
    def check_boundary(cls, meta):
        super().check_boundary(meta)
        introduction = '5d27a3d0bbf763ec49d2e08893f20d37d78b1195'
        history = meta['ancestry']
        components = meta['component']
        for key, first, last in (('earlier', components[cls.OLDER]['source']['sha'], introduction),
                                 ('later', introduction, components[cls.LATER]['source']['sha'])):
            link = history[key]
            require(history['commit'] == introduction and link['first'] == link['base'] == first and
                    link['second'] == last and first != last and link['distance'] > 0, 'different filter history')

        prefix = 'io/netty/handler/ipfilter/IpSubnetFilter'
        rule = prefix + 'Rule.class'
        common = {rule, prefix + 'Rule$1.class', prefix + 'Rule$Ip4SubnetFilterRule.class',
                  prefix + 'Rule$Ip6SubnetFilterRule.class'}
        extra = {prefix + '.class', prefix + 'RuleComparator.class'}
        require(set(meta['archive_paths']) == common | extra, 'incomplete filter search')
        for name, count in ((cls.OLDER, 237), (cls.LATER, 332)):
            jar = components[name]
            later = name == cls.LATER
            expected = common | extra if later else common
            api = jar['declarations']
            require(jar['module'] == 'netty-handler' and jar['matched_class_count'] == count and
                    jar['subnet'].keys() == api.keys() == expected and
                    meta['inspected'].get(jar['archive']) == jar['subnet'], 'different embedded filters')
            lines = [line.strip() for line in api[rule]]
            require('public boolean matches(java.net.InetSocketAddress);' in lines and
                    ('int compareTo(java.net.InetSocketAddress);' in lines) == later and
                    ('descriptor: (Ljava/net/InetSocketAddress;)I' in lines) == later and
                    any('compareTo(' in s for methods in api.values() for s in methods) == later,
                    'different subnet comparison API')


class ClientHelloReview(ArchiveProviderReview):
    """Check only the three assembly-buffer findings in the older embedded component."""
    DIRECTORY = SELECTION + 'current-validation/hello-review-2027-01-01/'
    PREVIOUS = SubnetReview.CURRENT
    CURRENT = '966645ab9bf33e5e90565dbd0e8433c9f7f53809a925aea2320e854a69e4e1ab'
    INDEX = 'ccb8601fdb8bc2832986417c00bdbdb93c220d598d9ded150f9c1db2e89a3561'
    MODULE = 'pkg:maven/io.netty/netty-handler@4.1.25.Final'
    FINDINGS = {
        'GHSA-6mjq-h674-j845': ('CVE-2023-34462', 'MODERATE'),
        'GHSA-x4gw-5cx5-pgmh': ('CVE-2026-45416', 'HIGH'),
        'GHSA-fccg-mwvh-qqg4': ('CVE-2026-75596', 'MODERATE'),
    }
    BLOCKING = 593

    @classmethod
    def reviewed_findings(cls):
        return {(cls.MODULE, name): severity for name, (_, severity) in cls.FINDINGS.items()}

    @classmethod
    def check_boundary(cls, meta):
        details = meta['advisories']
        components = meta['component']
        require(details.keys() == cls.FINDINGS.keys() and meta['coordinates'] == [cls.MODULE] and
                set(components) == {cls.OLDER, cls.LATER} == set(meta['buffer_symbols']) and
                meta['runtime_observed'] is meta['security_accepted'] is meta['authorizes_release'] is
                meta['api_invoked'] is False, 'different buffer review scope or authority')
        for ghsa, (cve, severity) in cls.FINDINGS.items():
            row = details[ghsa]
            require(row['published']['cve'] == cve and row['published']['ghsa'] == ghsa and
                    row['severity'] == severity and re.fullmatch('[0-9a-f]{64}', row['fingerprint']),
                    'different buffer advisory')

        # Fragment support predates extraction of the separate base class.
        commits = ['9ba13f0afc27f4847ba0f4140b03d44e0df789f6', '77effdc4da76cb967b9c214b0682b742e90b4203']
        history = meta['ancestry']
        chain = [components[cls.OLDER]['source']['sha'], *commits, components[cls.LATER]['source']['sha']]
        require([item['commit'] for item in history['features']] == commits and len(history['lineage']) == 3 and
                all(link['first'] == link['base'] == first and link['second'] == last and
                    first != last and link['distance'] > 0
                    for first, last, link in zip(chain, chain[1:], history['lineage'])), 'different buffer history')

        prefix = 'io/netty/handler/ssl/'
        sni, decoder, handler = [prefix + k for k in ('SniHandler', 'AbstractSniHandler', 'SslClientHelloHandler')]
        common = {sni, sni + '$1', sni + '$Selection', sni + '$AsyncMappingAdapter', decoder}
        earlier = common | {decoder + '$1'}
        later = common | {handler, handler + '$1'}
        require(set(meta['archive_paths']) == {k + '.class' for k in earlier | later}, 'incomplete SNI search')
        for name, count, expected in ((cls.OLDER, 237, earlier), (cls.LATER, 332, later)):
            jar = components[name]
            present = name == cls.LATER
            api = jar['declarations']
            symbols = meta['buffer_symbols'][name]
            require(jar['module'] == 'netty-handler' and jar['matched_class_count'] == count and
                    jar['family'].keys() == {k + '.class' for k in expected} and
                    meta['inspected'].get(jar['archive']) == jar['family'] and
                    set(symbols['classes']) == {k.replace('/', '.') for k in expected} and
                    api.keys() == {k + '.class' for k in expected if '$' not in k},
                    'different embedded SNI classes')
            base = 'io.netty.handler.ssl.SslClientHelloHandler' if present else 'io.netty.handler.codec.ByteToMessageDecoder'
            require(any('extends io.netty.handler.ssl.AbstractSniHandler' in line for line in api[sni + '.class']) and
                    any('extends ' + base in line for line in api[decoder + '.class']) and
                    any('io.netty.buffer.ByteBuf handshakeBuffer;' in line
                        for lines in api.values() for line in lines) == present, 'different buffer declaration')
            refs = symbols['refs']
            require(refs and all(any(ref.startswith('io/netty/buffer/' + op + ':') for ref in refs) == present
                                 for op in ('ByteBufAllocator.buffer', 'ByteBuf.writeBytes')),
                    'different assembly buffer API')


def review_blob(revision, path):
    # A revision:path argument can exceed the Windows path limit even when
    # the file fits in the checkout. Read only the exact tree entry's blob.
    entry = git('ls-tree', '-z', revision, '--', path)
    match = re.fullmatch(rb'100644 blob ([0-9a-f]{40})\t' + re.escape(path.encode('ascii')) + b'\0', entry)
    require(match is not None, 'not a regular review file: ' + path)
    oid = match[1].decode('ascii')
    size = int(git('cat-file', '-s', oid))
    require(0 < size <= MAX_RESPONSE, 'review file exceeds byte limit: ' + path)
    data = git('cat-file', 'blob', oid)
    require(len(data) == size, 'incomplete review file: ' + path)
    return data


class OptionalProviderReview(CodecReview):
    """Cover only stock runtime entries where a required implementation is absent."""
    DIRECTORY = SELECTION + 'current-validation/codec-provider-review-2027-01-01/'
    PREVIOUS = ClientHelloReview.CURRENT
    CURRENT = '5cdfd71342ea68a7610ec4e50dea608dedca550aacef043e3c140d93dfdacdfc'
    INDEX = 'e342c9ce49f0552892e67d92e38dff4555a195724289a9833559c9efcf243e9f'
    TARGET_RELEASE = '4.1.68.Final'
    GROUP_COUNT = 1
    GROUP = '1.17-1.19.2'
    GAMES = ('1.18', '1.18.1', '1.18.2')
    XML = 'GHSA-4qhr-g3c6-fcfx'
    HTTP = 'GHSA-f6hv-jmp6-3vwv'
    BLOCKING = 590

    @staticmethod
    def reviewed_report(before, matches):
        # Only this pinned collection crossed UTC midnight.
        require(before['scanned_on'] == '2027-01-01', 'different original scan date')
        return dict(before, matches=matches, scanned_on='2027-01-02')

    @classmethod
    def reviewed_findings(cls):
        return {('pkg:maven/io.netty/netty-codec-' + suffix + '@' + cls.TARGET_RELEASE,
                 cls.XML if suffix == 'xml' else cls.HTTP): 'HIGH' for suffix in ('xml', 'http', 'http2')}

    @classmethod
    def changed_keys(cls, previous, current, pins, covered):
        require(covered == dict.fromkeys(cls.GAMES, cls.GROUP), 'different runtime selection')
        changed = super().changed_keys(previous, current, pins, covered)
        expected = ['netty-all/' + cls.TARGET_RELEASE + '/runtime/' + v for v in cls.GAMES]
        require(all(r['scopes'] == expected for r in current['records'] if r['key'] in changed[cls.GROUP]),
                'review must cover only the three stock runtime scopes')
        return changed

    @classmethod
    def check_boundary(cls, meta):
        facts, library = meta['review'], meta['variants']
        require(meta['group'] == cls.GROUP and meta['runtime_observed'] is meta['security_accepted'] is
                meta['authorizes_release'] is facts['api_invoked'] is library['native_loaded'] is
                library['provider_loaded'] is False, 'different provider review scope or authority')
        for name, cve in ((cls.XML, 'CVE-2026-56817'), (cls.HTTP, 'CVE-2026-42587')):
            item = meta['advisories'][name]
            require(item['severity'] == 'HIGH' and item['published']['ghsa'] == name and
                    item['published']['cve'] == cve and re.fullmatch('[0-9a-f]{64}', item['fingerprint']),
                    'different provider advisory')
        available = library['all']
        root = 'io/netty/handler/codec/'
        resources = sorted(root + ending + '.class' for ending in
                           ('xml/XmlDecoder', 'xml/XmlFrameDecoder', 'compression/BrotliDecoder',
                            'compression/SnappyFrameDecoder'))
        require(len(available) == 83 and available[cls.LATER]['sha256'] == facts['archive'] and
                {n: v['resources'] for n, v in available.items() if v['resources']} == {cls.LATER: resources} and
                set(cls.GAMES) == library['games'].keys() == facts['games'].keys() and
                set(available) == {n for r in library['games'].values() for n in r['all']},
                'different provider or incomplete classifier coverage')
        modules = facts['modules']
        checks = [('xml', 'xml/XmlDecoder', 'com/fasterxml/aalto/stax/InputFactoryImpl', 'new InputFactoryImpl()'),
                  ('', 'compression/Brotli', 'com/aayushatharva/brotli4j/Brotli4jLoader', 'Brotli4jLoader.isAvailable()'),
                  ('http', 'http/HttpContentDecompressor', root + 'compression/Brotli', 'Brotli.isAvailable()'),
                  ('http2', 'http2/DelegatingDecompressorFrameListener', root + 'compression/Brotli', 'Brotli.isAvailable()')]
        aggregate = facts['inspected'][facts['archive']]['requirements']
        for suffix, path, symbol, call in checks:
            entry = root + path + '.class'
            requirement = modules['netty-codec' + ('-' + suffix if suffix else '')]['requirements'][entry]
            require(requirement['class_sha256'] == aggregate[entry] and symbol in requirement['class_symbols'] and
                    requirement['source_lines'].get(call), 'missing mandatory provider reference')
        controls = {c for p in facts['positive'].values() for c in p['classes']}
        require(all(symbol + '.class' in controls for _, _, symbol, _ in checks[:2]) and
                all(p['sha256'] not in facts['inspected'] for p in facts['positive'].values()),
                'provider control missing or selected')

    @classmethod
    def verify_hosts(cls, read, index, meta, pins, games):
        from rehearsal_inputs import decode, verified

        facts = meta['review']
        selectors = decode(verified(read(HttpFormatReview.DIRECTORY + 'classes.json'),
                                    facts['previous_http_sha256'], 'HTTP selectors'))['component'][cls.LATER]
        aggregate = facts['inspected'][facts['archive']]['requirements']
        require(selectors['archive'] == facts['archive'] and set(selectors['handlers']) == {'http', 'http2'} and
                all(h['format_fields'] == ['GZIP', 'X_GZIP', 'DEFLATE', 'X_DEFLATE', 'BR'] and
                    aggregate[h['entry']] == h['sha256'] for h in selectors['handlers'].values()),
                'different compression selectors')
        super().verify_hosts(read, index, meta, pins, games)

    @classmethod
    def check_classes(cls, manifest, observed, pins, games):
        cls.check_origin(manifest, observed, games)
        facts, library = manifest['review'], manifest['variants']
        selected = pins[cls.GROUP]
        covered = set(facts['tools'].values())
        require(manifest['later'] == dict.fromkeys(cls.GAMES, cls.GROUP) and
                set(cls.GAMES) == {v for v, data in observed['games'].items()
                                   if any(m['name'] == cls.LATER for m in data['markers'])},
                'different runtime provider inventory')
        for version in cls.GAMES:
            data = observed['games'][version]
            item = facts['games'][version]
            variants = library['games'][version]
            archives = {m['name']: m['archive'] for m in data['markers']}
            extra = data['companion_archives']
            require(data['minecraft'] == version and data['group'] == cls.GROUP and
                    data['product'] == item['product'] == selected['source_commit'] and
                    data['audit'] == selected['dependency_report']['sha256'] and
                    data['launcher'] == variants['launcher_sha256'] and
                    data['component'] == 'java-runtime-beta' and data['jvm'][0] == '17' and
                    data['system_codec_resources'] == [], version + ': different JVM, system provider or source')
            require(len(archives) == len(data['markers']) and 'client' in archives and
                    len(extra) == len(set(extra)) and archives.keys().isdisjoint(extra) and
                    set(extra) <= observed['checked_companions'].keys(), version + ': different archive list')
            archives.update({k: observed['checked_companions'][k] for k in extra})
            additional = set(variants['extra'])
            require(archives == variants['selected'] == item['archives'] and len(additional) == 32 and
                    archives.keys().isdisjoint(additional) and
                    set(variants['all']) == (archives.keys() - {'client'}) | additional and
                    all(library['all'][k]['sha256'] == h for k, h in archives.items() if k != 'client') and
                    data['codec_resources'] == {k: library['all'][k]['resources'] if k != 'client' else []
                                                for k in archives}, version + ': different provider or archive')
            covered.update(archives.values())
            covered.update((item['product_sha256'], item['client_namespace']))
        inspected = facts['inspected']
        require(covered <= inspected.keys(), 'missing companion or product inspection')
        nested = {h for key in covered for h in inspected[key]['nested'].values()}
        require(len(inspected) == 64 and covered | nested == inspected.keys() and
                all(bool(v['requirements']) == (h == facts['archive']) for h, v in inspected.items()),
                'incomplete inspection or competing provider')


class PairedBuildReview(CodecReview):
    """Verify the product selection and both retained build jobs alongside launcher inputs."""
    @classmethod
    def build_archives(cls, manifest, pin, selection, group, platform, host, report):
        build, selectors = manifest['builds'], manifest['selectors']
        require(host['source'] == build['source'] == report['source'] and
                report['event'] == 'pull_request' and report['system'] == host['platform'] == platform and
                report['run'] == str(build['run']) == str(host['run']) and
                report['attempt'] == str(host['attempt']) == '1' and report['schema'] == 1 and
                report['java'] == '25.0.5' and report['gradle'] == '9.9.4' and
                report['game_started'] is report['runtime_observed'] is report['security_accepted'] is
                report['authorizes_release'] is False, 'different build job or authority')
        require(report['selection'] == dict(
            source=pin['source_commit'], tree=pin['source_tree'], group=group, selector=selection,
            guard=selectors['.github/gradle/no-github-credentials.init.gradle'],
            initializer=selectors['diagnostics/gradle-providers/classpaths.init.gradle'],
            wrapper='621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8',
            distribution='d866931d452c84851451e6c844d224a669cf89b98c78737f02599c4afba2b8b4'),
            group + ': different product or build inputs')
        scopes, jars = report['scopes'], report['archives']
        counts = {k: len(v) for k, v in scopes.items()}
        summary = host['summary']
        require(set(scopes) == {'buildscript', 'compile', 'runtime', 'processor', 'resolved', 'generated',
                                'distribution'} and counts == summary['counts'] and counts['distribution'] == 350 and
                jars.keys() == {r['sha256'] for entries in scopes.values() for r in entries} and
                len(jars) == summary['archives'], group + ': incomplete build scopes')
        return scopes, jars

    @classmethod
    def verify_hosts(cls, read, index, meta, pins, games):
        from rehearsal_inputs import decode, verified, zip_members

        super().verify_hosts(read, index, meta, pins, games)
        build = meta['builds']
        rows = build['groups']
        hosts = [h for pair in rows.values() for h in pair.values()]
        expected = cls.build_groups(index)
        require(expected == rows.keys() and
                all(set(pair) == {'Linux', 'Windows'} for pair in rows.values()) and
                len({h['job'] for h in hosts}) == len({h['artifact'] for h in hosts}) == 2 * len(expected),
                'different build groups or hosts')
        raw = verified(read(cls.DIRECTORY + 'builds.zip'), build['archives_sha256'], 'provider builds')
        uploads = zip_members(raw, [str(h['artifact']) + '.zip' for h in hosts], 'build uploads')
        for group, pair in rows.items():
            for platform, host in pair.items():
                archive = verified(uploads[str(host['artifact']) + '.zip'], host['zip_sha256'], platform)
                data = zip_members(archive, ['inputs.json'], group)['inputs.json']
                report = decode(verified(data, host['report_sha256'], group))
                cls.check_build(meta, pins[group], index['base_selection_sha256'], group, platform, host, report)


class LegacyXmlReview(PairedBuildReview):
    """Bind the 4.1.25 XML decision to its Gradle and runtime scopes together."""
    DIRECTORY = SELECTION + 'current-validation/legacy-xml-review-2027-01-02/'
    PREVIOUS = OptionalProviderReview.CURRENT
    CURRENT = '592bef3d2a8754d7c6dfe46420ffade895168309eeac28c91bdcf5ca1e89c53d'
    INDEX = '117da16ebbae5a06ff379808e53e8fc0bec8435c43cd06ff77174858502fd6d5'
    ADVISORY = OptionalProviderReview.XML
    MODULE = 'pkg:maven/io.netty/netty-codec-xml@4.1.25.Final'
    MODULES = (MODULE,)
    SEVERITY = 'HIGH'
    BLOCKING = 587
    DECODER = 'io/netty/handler/codec/xml/XmlDecoder.class'
    REQUIRED = ['com/fasterxml/aalto/AsyncXMLInputFactory', 'com/fasterxml/aalto/stax/InputFactoryImpl']

    @staticmethod
    def reviewed_report(before, matches):
        # The 1.17 group already received a January 2 report in the previous review.
        original = {'mc/1.14-1.14.4': '2027-01-01', 'mc/1.15-1.16.5': '2027-01-01',
                    'mc/1.17-1.19.2': '2027-01-02'}
        require(before['branch'] in original and before['scanned_on'] == original[before['branch']],
                'different original XML scan')
        return dict(before, matches=matches, scanned_on='2027-01-02')

    @classmethod
    def changed_keys(cls, previous, current, pins, covered):
        changed = super().changed_keys(previous, current, pins, covered)
        for row in previous['records']:
            group = row['group']
            if row['key'] in changed.get(group, ()):
                scopes = ['gradle', *('runtime/' + v for v in covered if covered[v] == group)]
                require(row['scopes'] == ['netty-all/' + cls.TARGET_RELEASE + '/' + s for s in scopes],
                        'different XML build or runtime scope')
        return changed

    @classmethod
    def check_boundary(cls, meta):
        release = meta['release']
        decoder = release['module']['requirements'][cls.DECODER]
        digest = release['aggregate']
        parent = meta['libraries'][cls.OLDER]
        require(release['api_invoked'] is False and release['module']['classes'] == 16 and
                release['positive']['classes'] == [s + '.class' for s in cls.REQUIRED] and
                decoder['class_symbols'] == cls.REQUIRED and decoder['source_lines'] == {'new InputFactoryImpl()': [38]}
                and parent['sha256'] == digest and decoder['class_sha256'] ==
                parent['info']['requirements'][cls.DECODER] == meta['archives'][digest]['resources'][cls.DECODER],
                'different XML factory requirement')
        for name, lib in meta['libraries'].items():
            detail = lib['info']
            require(lib['name'] == name and not detail['providers'] and not detail['nested'] and
                    bool(detail['requirements']) == (name == cls.OLDER), 'unexpected launcher library provider')

    @classmethod
    def check_classes(cls, manifest, observed, pins, games):
        cls.check_origin(manifest, observed, games)
        covered = manifest['older']
        require(covered == {v: item['group'] for v, item in manifest['games'].items()} and
                set(covered) == {v for v, data in observed['games'].items()
                                 if any(m['name'] == cls.OLDER for m in data['markers'])},
                'different XML game selection')
        inspected, libraries = manifest['archives'], manifest['libraries']
        inputs = set(manifest['tools'].values())
        variants = set()
        for version, group in covered.items():
            data = observed['games'][version]
            item = manifest['games'][version]
            component = ('java-runtime-alpha', '16') if version.startswith('1.17') else ('jre-legacy', '8')
            require(data['minecraft'] == version and data['group'] == games[version] == group and
                    data['product'] == item['product'] == pins[group]['source_commit'] and
                    data['audit'] == pins[group]['dependency_report']['sha256'] and data['launcher'] == item['launcher']
                    and (data['component'], data['jvm'][0]) == component and data['system_codec_resources'] == [],
                    version + ': different source, JVM or system provider')
            archives = {m['name']: m['archive'] for m in data['markers']}
            extra = data['companion_archives']
            require(len(archives) == len(data['markers']) and 'client' in archives and
                    len(extra) == len(set(extra)) and archives.keys().isdisjoint(extra) and
                    set(extra) <= observed['checked_companions'].keys(), version + ': different archive list')
            archives.update({k: observed['checked_companions'][k] for k in extra})
            require(archives == item['archives'] and archives.keys() - {'client'} <= set(item['libraries']) and
                    all(libraries[k]['sha256'] == h for k, h in archives.items() if k != 'client') and
                    data['codec_resources'] == {k: sorted(inspected[h]['resources']) for k, h in archives.items()},
                    version + ': different XML resources')
            variants.update(item['libraries'])
            inputs.update(archives.values())
            inputs.update((item['client_namespace'], item['product_sha256']))
        nested = {h for key in inputs for h in inspected[key]['nested'].values()}
        require(len(variants) == 105 and variants == libraries.keys() and len(inspected) == 104 and
                inputs | nested == inspected.keys() and
                all(bool(v['resources']) == (h == manifest['release']['aggregate']) for h, v in inspected.items()),
                'incomplete XML inventory or competing provider')

    @classmethod
    def build_groups(cls, index):
        return set(index['older'].values())

    @classmethod
    def check_build(cls, manifest, pin, selection, group, platform, host, report):
        scopes, jars = cls.build_archives(manifest, pin, selection, group, platform, host, report)
        digest = manifest['release']['aggregate']
        require({k for k, items in scopes.items() if any(row['sha256'] == digest for row in items)} ==
                {'compile', 'runtime', 'resolved'} and
                jars[digest]['entries'] == manifest['libraries'][cls.OLDER]['info']['requirements'],
                group + ': different build decoder')
        # The Kotlin compiler embeds relocated classes. Only that package in
        # that distribution JAR can account for these additional entries.
        kotlin = {a['sha256'] for a in scopes['distribution'] if a['file'] == 'kotlin-compiler-embeddable-2.4.21-min.jar'}
        found = {h for h, jar in jars.items() if jar['entries']}
        require(len(kotlin) == 1 and found == kotlin | {digest} and
                all(len(jars[h]['entries']) == 52 and
                    all(k.startswith('org/jetbrains/kotlin/com/fasterxml/aalto/') for k in jars[h]['entries'])
                    for h in kotlin) and
                all(not child['contents']['entries'] and not child['contents']['nested']
                    for jar in jars.values() for child in jar['nested'].values()), group + ': unexpected build provider')


class Lz4ProviderReview(PairedBuildReview):
    """Require an absent external LZ4 provider on every reviewed scope, with present controls."""
    DIRECTORY = SELECTION + 'current-validation/lz4-provider-review-2027-01-02/'
    PREVIOUS = LegacyXmlReview.CURRENT
    CURRENT = 'ecc8a567b63bee29925114ad8d13f6bd9cabd7df1bbc8272b5d9729a25d782b1'
    INDEX = '6827c212a737ed73fb70944a9e539f4b2224dc1f8e423fea9af9320d2b705d96'
    ADVISORY = 'GHSA-mj4r-2hfc-f8p6'
    SEVERITY = 'HIGH'
    BLOCKING = 579
    DECODER = 'io/netty/handler/codec/compression/Lz4FrameDecoder.class'
    REQUIRED = ['net/jpountz/lz4/LZ4Factory', 'net/jpountz/lz4/LZ4FastDecompressor', 'net/jpountz/lz4/LZ4Exception']
    SCOPES = {
        '1.14-1.14.4': {25: 'gradle 1.14 1.14.1 1.14.2 1.14.3 1.14.4'},
        '1.15-1.16.5': {25: 'gradle 1.15 1.15.1 1.15.2 1.16 1.16.1 1.16.2 1.16.3 1.16.4 1.16.5'},
        '1.17-1.19.2': {25: 'gradle 1.17 1.17.1', 68: '1.18 1.18.1 1.18.2', 77: '1.19 1.19.1 1.19.2'},
        '1.19.3': {82: 'gradle 1.19.3'},
        '1.19.4-1.20.4': {82: 'gradle 1.19.4 1.20 1.20.1', 97: '1.20.2 1.20.3 1.20.4'}}
    CONTROLS = {'1.20.5-1.20.6', '1.21-1.21.1', '1.21.2-1.21.3', '1.21.4-1.21.8'}

    @classmethod
    def plan(cls):
        for group, versions in cls.SCOPES.items():
            for patch, coverage in versions.items():
                version = '4.1.%d.Final' % patch
                module = 'pkg:maven/io.netty/netty-codec@' + version
                prefix = 'netty-all/' + version + '/' if patch in (25, 68) else ''
                scopes = [prefix + (s if s == 'gradle' else 'runtime/' + s) for s in coverage.split()]
                yield group, (module, cls.ADVISORY), scopes

    @classmethod
    def reviewed_findings(cls):
        return {pair: cls.SEVERITY for _, pair, _ in cls.plan()}

    @classmethod
    def valid_scope(cls, group, pair, scopes, covered):
        return (group, pair, scopes) in cls.plan()

    @classmethod
    def complete_groups(cls, changed, covered, required):
        expected = {(g, pair) for g, pair, _ in cls.plan()}
        earlier = {v: g for g, parts in cls.SCOPES.items() for v in parts.get(25, '').split() if v != 'gradle'}
        return covered == earlier and {(g, pair) for g, pairs in changed.items() for pair in pairs} == expected

    @classmethod
    def reviewed_report(cls, before, matches):
        group = before['branch'].removeprefix('mc/')
        earlier = group in ('1.19.3', '1.19.4-1.20.4')
        require(group in cls.SCOPES and before['branch'] == 'mc/' + group and
                before['scanned_on'] == ('2027-01-01' if earlier else '2027-01-02') and
                ('additional_intermediary' in before) == (group != '1.19.3'), 'different original LZ4 scan')
        if group == '1.19.3':
            # The old report omitted the empty map. The new scanner writes it.
            before = dict(before, additional_intermediary={})
        return dict(before, matches=matches, scanned_on='2027-01-02')

    @classmethod
    def check_boundary(cls, meta):
        classes, sources = meta['inventory'], meta['sources']
        versions = {25: 197, 68: 212, 77: 212, 82: 212, 97: 214}
        require(len(sources) == len(versions) and set(meta['advisories']) == {cls.ADVISORY} and
                meta['runtime_observed'] is meta['security_accepted'] is meta['authorizes_release'] is False,
                'different LZ4 review or authority')
        factory = 'net.jpountz.lz4.LZ4Factory'
        for patch, matched in versions.items():
            version = '4.1.%d.Final' % patch
            source = sources[version]
            name = ('io.netty:netty-all:' if patch in (25, 68) else 'io.netty:netty-codec:') + version
            calls = set(source['calls'].values())
            overload = 'this(factory, validateChecksums ?'
            delegate = 'factory' if patch == 25 else 'ObjectUtil.checkNotNull(factory, "factory")'
            if patch != 25:
                overload += ' new Lz4XXHash32(DEFAULT_SEED) : null);'
            require(source['matched'] == matched and source['label'] == name and source['entry'] == cls.DECODER and
                    source['archive'] == classes[name]['sha256'] and source['sha256'] == classes[name]['decoder'] and
                    source['dependencies'] == cls.REQUIRED and source['api_called'] is False and
                    source['signatures'] == ['', 'boolean', factory + ', boolean', factory + ', java.util.zip.Checksum']
                    and calls == {'this(false);', 'this(LZ4Factory.fastestInstance(), validateChecksums);', overload,
                                  'decompressor = ' + delegate + '.fastDecompressor();'},
                    version + ': different LZ4 factory requirement')
        controls = {'org.lz4:lz4-java:1.8.0', 'at.yawk.lz4:lz4-java:1.8.1', 'at.yawk.lz4:lz4-java:1.10.1'}
        required = sorted(k + '.class' for k in cls.REQUIRED)
        require(len(classes) == 699 and set(meta['providers']) == controls and all(
            x['name'] == name and x['entries'] ==
            (required if name in controls else [cls.DECODER] if x['decoder'] else [])
            for name, x in classes.items()), 'different LZ4 launcher provider')
        for group, pair, scopes in cls.plan():
            row = meta['bind']['|'.join((group, *pair))]
            require(row['scopes'] == scopes and (row['purl'], row['advisory']) == pair and row['group'] == group and
                    row['version'] == pair[0].split('@')[1], 'different LZ4 coverage')
        extra = meta['additional']
        archives = set(meta['tools'].values()) | {
            data[k] for data in meta['games'].values() for k in ('client', 'mapped', 'product_archive')}
        records = [entry['info'] for entry in extra.values()]
        nested = [child['info'] for entry in records for child in entry['nested'].values()]
        require(len(meta['bind']) == 8 and len(extra) == 111 and archives == extra.keys() and len(nested) == 1 and
                not nested[0]['nested'] and all(not x['providers'] and not x['requirements'] for x in records + nested),
                'different LZ4 input or competing provider')

    @classmethod
    def check_classes(cls, manifest, observed, pins, games):
        cls.check_origin(manifest, observed, games)
        classes = manifest['inventory']
        names = {cls.DECODER, *(n + '.class' for n in cls.REQUIRED)}
        versions = {v: (g, patch) for g, parts in cls.SCOPES.items() for patch, tokens in parts.items()
                    for v in tokens.split() if v != 'gradle'}
        require(len(versions) == 29 and manifest['games'].keys() == games.keys() and
                all({v: g for v, (g, n) in versions.items() if n == patch} == manifest[label]
                    for patch, label in ((25, 'older'), (68, 'later'))), 'different LZ4 groups')
        variants = set()
        for game, group in games.items():
            item, record = manifest['games'][game], observed['games'][game]
            pin = pins[group]
            libraries = set(item['libraries'])
            variants.update(libraries)
            archives = {r['name']: r['archive'] for r in record['markers']}
            archives.update({n: observed['checked_companions'][n] for n in record['companion_archives']})
            require(record['minecraft'] == game and record['group'] == item['group'] == group and
                    record['launcher'] == item['launcher'] and record['product'] == pin['source_commit'] and
                    record['audit'] == pin['dependency_report']['sha256'] and archives.get('client') == item['client']
                    and len(archives) == len(record['markers']) + len(record['companion_archives']) and
                    archives.keys() - {'client'} <= libraries <= classes.keys() and
                    all(classes[k]['sha256'] == h for k, h in archives.items() if k != 'client'),
                    game + ': different LZ4 source or archive')
            providers = set(manifest['providers']) & libraries
            decoders = {n: classes[n]['decoder'] for n in libraries if classes[n]['decoder']}
            require(decoders == item['decoder'] and len(decoders) == 1 and providers == set(item['providers']) and
                    len(providers) == (0 if game in versions else 1) and providers | decoders.keys() <= archives.keys()
                    and not record['system_codec_resources'] and
                    {n: sorted(names.intersection(entries)) for n, entries in record['codec_resources'].items()} ==
                    {n: classes[n]['entries'] if n != 'client' else [] for n in archives},
                    game + ': unexpected LZ4 resource')
            if game in versions:
                selected, patch = versions[game]
                require(selected == group and manifest['sources']['4.1.%d.Final' % patch]['label'] in decoders,
                        game + ': different LZ4 component')
        require(variants == classes.keys(), 'incomplete LZ4 variants')

    @classmethod
    def build_groups(cls, index):
        return cls.SCOPES.keys() | cls.CONTROLS

    @classmethod
    def check_build(cls, manifest, pin, selection, group, platform, host, report):
        scopes, jars = cls.build_archives(manifest, pin, selection, group, platform, host, report)
        summary, build = host['summary'], manifest['builds']
        require(summary['product'] == pin['source_commit'] and build['source'] == manifest['source'] and
                len(summary['decoder']) == 1 and all(items or k == 'processor' for k, items in scopes.items()),
                group + ': different build selection')
        name, = summary['decoder']
        library = manifest['inventory'][name]
        require(summary['decoder'][name] == dict(entry=library['decoder'], sha256=library['sha256']) and
                jars[library['sha256']]['entries'].get(cls.DECODER) == library['decoder'] and library['decoder'],
                group + ': different build decoder')
        if group in cls.SCOPES:
            patch, = [n for n, words in cls.SCOPES[group].items() if 'gradle' in words.split()]
            require(manifest['sources']['4.1.%d.Final' % patch]['label'] == name, group + ': different Gradle scope')
        require(set(summary['providers']) == ({'org.lz4:lz4-java:1.8.0'} if group in cls.CONTROLS else set()),
                group + ': different LZ4 build provider')
        allowed = {}
        if group in cls.CONTROLS:
            provider = 'org.lz4:lz4-java:1.8.0'
            digest = manifest['inventory'][provider]['sha256']
            require(summary['providers'][provider]['sha256'] == digest, group + ': different LZ4 provider archive')
            allowed[digest] = set(summary['providers'][provider]['names'])
        for digest in set(allowed) | {library['sha256']}:
            require({s for s, items in scopes.items() if any(r['sha256'] == digest for r in items)} ==
                    {'compile', 'runtime', 'resolved'}, group + ': incomplete LZ4 class paths')
        # The distribution supplies a Kotlin relocation. Do not exempt other
        # compiler entries, versioned names or nested providers.
        for digest, info in build['gradle']['details'].items():
            require(jars[digest]['entries'] == info['entries'] and jars[digest]['nested'] == info['nested'],
                    group + ': different distribution entries')
        actual = {digest: {k for k in jar['entries'] if 'jpountz/' in k} for digest, jar in jars.items()}
        relocated = {digest: {k for k in info['entries'] if 'jpountz/' in k}
                     for digest, info in build['gradle']['details'].items() if info['entries']}
        require(len(relocated) == 1 and all(len(names) == 42 and all(
            n.startswith('org/jetbrains/kotlin/net/jpountz/') for n in names) for names in relocated.values()) and
            all({k + '.class' for k in cls.REQUIRED} <= entries for entries in allowed.values()) and
            {h: entries for h, entries in actual.items() if entries} == {**relocated, **allowed} and
            {h for h, jar in jars.items() for n in jar['entries'] if n.endswith(cls.DECODER)} == {library['sha256']}
            and all(not child['contents']['entries'] and not child['contents']['nested']
                    for jar in jars.values() for child in jar['nested'].values()), group + ': unexpected LZ4 provider')


class TlsEngineReview(PairedBuildReview):
    """Review the native engine prerequisite only on the exact stock class paths."""
    DIRECTORY = SELECTION + 'current-validation/tls-engine-review-2027-01-02/'
    PREVIOUS = Lz4ProviderReview.CURRENT
    CURRENT = '1a1eebdc6d916e5b331f2526a25c7243134bb58dd5b4c3383d2c4bf6f97b9199'
    INDEX = '1fcdf52c3d4b81ec7c65b8267954a757f06f5227a743fd4bb87fd9d117e3e20b'
    ADVISORY = 'GHSA-4g8c-wm8x-jfhw'
    SEVERITY = 'HIGH'
    BLOCKING = 574
    SCOPES = {
        '1.19.4-1.20.4': ('97', '1.20.2 1.20.3 1.20.4'),
        '1.20.5-1.20.6': ('97', 'gradle 1.20.5 1.20.6'),
        '1.21-1.21.1': ('97', 'gradle 1.21 1.21.1'),
        '1.21.2-1.21.3': ('97', 'gradle 1.21.2 1.21.3'),
        '1.21.4-1.21.8': ('115', 'gradle 1.21.4')}
    ENGINE = 'javax/net/ssl/SSLEngine'
    CONTEXT = 'javax/net/ssl/SSLContextSpi'
    JSSE = {'sun/security/ssl/SSLEngineImpl': ENGINE, 'sun/security/ssl/SSLContextImpl': CONTEXT}
    SSL = 'io/netty/handler/ssl/'
    BRIDGE = 'io/netty/internal/tcnative/SSL'
    CONSCRYPT = 'org/conscrypt/Conscrypt'

    @classmethod
    def plan(cls):
        for group, (patch, coverage) in cls.SCOPES.items():
            package = 'pkg:maven/io.netty/netty-handler@4.1.' + patch + '.Final'
            yield group, (package, cls.ADVISORY), [
                s if s == 'gradle' else 'runtime/' + s for s in coverage.split()]

    @classmethod
    def reviewed_findings(cls):
        return {pair: cls.SEVERITY for _, pair, _ in cls.plan()}

    @classmethod
    def valid_scope(cls, group, pair, scopes, covered):
        return (group, pair, scopes) in cls.plan()

    @classmethod
    def complete_groups(cls, changed, covered, required):
        return changed.keys() == cls.SCOPES.keys() and all(
            changed[group].keys() == {pair} for group, pair, _ in cls.plan())

    @staticmethod
    def valid_decision(before, after, review):
        previous = before.copy()
        upstream = previous.pop('upstream_review', None)
        return (previous['disposition'] == 'Upstream-dependent' and isinstance(upstream, dict) and
                all(upstream[k] == review.get(k) for k in ('inventory_sha256', 'source_sha')) and
                after == dict(previous, reviewed_on='2027-01-02', disposition='Not applicable',
                              rationale=after['rationale'], follow_up=after['follow_up'], applicability_review=review))

    @classmethod
    def reviewed_report(cls, before, matches):
        group = before['branch'].removeprefix('mc/')
        day = '2027-01-02' if group == '1.19.4-1.20.4' else '2027-01-01'
        require(group in cls.SCOPES and before['branch'] == 'mc/' + group and before['scanned_on'] == day and
                'additional_intermediary' in before, 'different original native engine scan')
        return dict(before, matches=matches, scanned_on='2027-01-02')

    @classmethod
    def check_images(cls, meta):
        images = meta['runtimes']
        platforms = {'linux', 'mac-os', 'mac-os-arm64', 'windows-x64', 'windows-arm64'}
        expected = {p + '-java-runtime-' + release for p in platforms for release in ('gamma', 'delta')}
        require(images.keys() == expected | {'windows-x86-java-runtime-gamma'} and
                {im['fs']['sha1'] for im in images.values()} == meta['companions'].keys(),
                'missing publisher image or companion')
        for name, image in images.items():
            companion = meta['companions'][image['fs']['sha1']]
            extra = companion['inspection']
            parents = {item['name']: item['parent'] for item in image['parents'].values()
                       if item['parent'] in (cls.ENGINE, cls.CONTEXT)}
            require(name == image['platform'] + '-' + image['component'] and not image['bridges'] and
                    image['executed'] is False and parents == cls.JSSE and companion['ref'] == image['fs'] and
                    not any(extra[k] for k in ('engine_roots', 'known_classes', 'external', 'nested', 'registered')),
                    name + ': different Java engine or context')

    @classmethod
    def check_boundary(cls, meta):
        launcher, controls = meta['launcher'], meta['controls']
        files = launcher['files']
        require(launcher['issue'] == cls.ADVISORY and set(meta['advisories']) == {cls.ADVISORY} and
                meta['advisories'][cls.ADVISORY]['severity'] == cls.SEVERITY and
                controls['collector'] == meta['selectors']['diagnostics/gradle-providers/collect.py'] and
                meta['runtime_observed'] is meta['security_accepted'] is meta['authorizes_release'] is
                controls['loaded'] is launcher['client_started'] is False, 'different engine review or authority')
        cls.check_images(meta)
        artifacts = meta['artifacts']
        require(set(artifacts) == {'97', '115'} and len(meta['decisions']) == len(cls.SCOPES),
                'different Netty versions or decisions')
        for group, pair, scopes in cls.plan():
            row = meta['decisions']['|'.join((group, *pair))]
            require(row['scopes'] == scopes and row['group'] == group and row['purl'] == pair[0],
                    'different native engine coverage')
        handlers = {release['archive'] for release in artifacts.values()}
        for patch, entry in artifacts.items():
            api = entry['api']
            version = '4.1.' + patch + '.Final'
            pom = controls['poms'][version]
            optional = controls['optional']
            bridge = optional['io.netty:netty-tcnative-classes:' + pom['tcnative']]
            provider = optional['org.conscrypt:conscrypt-openjdk-uber:' + pom['conscrypt']]
            require(cls.BRIDGE + '.class' in bridge['witnesses'] and cls.CONSCRYPT + '.class' in provider['witnesses']
                    and {x['parent'] for x in provider['roots'].values()} == {cls.ENGINE, cls.CONTEXT},
                    'missing positive provider control')
            roots = files[entry['archive']]['engine_roots']
            bases = {cls.SSL + n for n in ('JdkSslEngine', 'ReferenceCountedOpenSslEngine')}
            require(entry['version'] == version and entry['name'] == 'io.netty:netty-handler:' + version and
                    entry['class_loaded'] is False and
                    {x['name'] for x in roots.values() if x['parent'] in (cls.ENGINE, cls.CONTEXT)} == bases and
                    all(roots[n + '.class']['parent'] == cls.ENGINE and
                        roots[n + '.class']['sha256'] == entry['engine_references'][n + '.class'] ==
                        api[n.rsplit('/', 1)[1]]['hash'] for n in bases) and
                    'private final SSLEngine engine;' in entry['sources']['JdkSslEngine']['declarations'].values()
                    and api['OpenSslEngine']['parent'] == cls.SSL + 'ReferenceCountedOpenSslEngine' and
                    all(cls.BRIDGE in api[key]['external'] for key in ('OpenSsl', 'ReferenceCountedOpenSslEngine'))
                    and cls.CONSCRYPT in api['ConscryptAlpnSslEngine']['external'], 'different Netty engine requirement')
        nested = [child['data'] for f in files.values() for child in f['nested'].values()]
        require(len(files) == 250 and {h for h, f in files.items() if f['engine_roots'] or f['external']} == handlers
                and all(not (x['engine_roots'] or x['nested'] or x['external']) for x in nested)
                and all(not (f['registered'] or f['known_classes']) and
                        not any(t in n.lower() for t in ('ssl', 'tcnative', 'conscrypt') for n in f['native'])
                        for f in [*files.values(), *nested]), 'competing launcher provider')

    @classmethod
    def check_classes(cls, manifest, observed, pins, games):
        cls.check_origin(manifest, observed, games)
        table, files = manifest['launcher']['table'], manifest['launcher']['files']
        expected = {s[8:]: (group, pair) for group, pair, scopes in cls.plan()
                    for s in scopes if s.startswith('runtime/')}
        require(table.keys() == expected.keys() and observed['runtime_index'] == manifest['index'] and
                observed['index_changed'] is False and
                {digest for j in table.values() for digest in j['have'].values()} == files.keys(),
                'different launcher or runtime selection')
        services = [dict(implementation='sun.security.ssl.SSLContextImpl$TLSContext', provider='SunJSSE')]
        names = [cls.SSL + n + '.class' for n in
                 ('JdkSslEngine', 'OpenSslEngine', 'ReferenceCountedOpenSslEngine', 'SslHandler')]
        for game, (group, pair) in expected.items():
            item, record = table[game], observed['games'][game]
            key = '|'.join((group, *pair))
            decision, pin = manifest['decisions'][key], pins[group]
            release = manifest['artifacts'][cls.SCOPES[group][0]]
            image = manifest['runtimes'][observed['system'] + '-' + item['component']]
            archives = {r['name']: r['archive'] for r in record['markers']}
            archives.update({k: observed['checked_companions'][k] for k in record['companion_archives']})
            have = item['have']
            require(record['minecraft'] == item['version'] == game and record['group'] == item['group'] ==
                    games[game] == group and record['launcher'] == item['launcher'] and record['product'] ==
                    pin['source_commit'] == item['source'] == decision['upstream_review']['source_sha'] and
                    record['audit'] == pin['dependency_report']['sha256'] and item['review'] == key and
                    record['audit_matches'][pair[0]][cls.ADVISORY] is True and
                    record['component'] == image['component'] == item['component'] and
                    observed['runtimes'][item['component']] == image['scope'] and
                    len(archives) == len(record['markers']) + len(record['companion_archives']) and
                    archives.keys() - {'client'} <= set(item['libraries']) and 'client' in archives and
                    have.keys() == set(item['libraries']) | manifest['tools'].keys() | {'product', 'mapped', 'client'}
                    and all(have[k] == h for k, h in {**manifest['tools'], **archives}.items()),
                    game + ': different launcher identity')
            require(record['tls_services'] == services and item['handler'] == release['name'] and
                    archives.get(item['handler']) == release['archive'] and
                    record['tls_classes'] == {k: names if k == item['handler'] else [] for k in archives},
                    game + ': different TLS services or classes')

    @classmethod
    def build_groups(cls, index):
        return {g for g, _, scopes in cls.plan() if 'gradle' in scopes}

    @classmethod
    def check_build(cls, manifest, pin, selection, group, platform, host, report):
        scopes, jars = cls.build_archives(manifest, pin, selection, group, platform, host, report)
        jdk = report['jdk']
        require(host['summary']['product'] == pin['source_commit'] and
                jdk == host['summary']['jdk'] and jdk['reader'] ==
                manifest['selectors']['diagnostics/gradle-providers/EngineTypes.java'] and
                {k: v['parent'] for k, v in jdk['types'].items()} == cls.JSSE, group + ': different build JDK')
        handler = manifest['artifacts'][cls.SCOPES[group][0]]
        extra = manifest['extra']
        # HttpCore has a reference in a method signature, not an engine implementation.
        key = 'org/apache/http/ssl/SSLContextBuilder$KeyManagerDelegate.class'
        require(extra['parent'] == 'javax/net/ssl/X509ExtendedKeyManager' and
                set(extra['references']) == {key} and extra['name'] == 'org.apache.httpcomponents:httpcore:4.4.16'
                and {k for k, rows in scopes.items() if any(r['sha256'] == handler['archive'] for r in rows)}
                == {'compile', 'runtime', 'resolved'}, group + ': different engine inputs')
        expected = {handler['archive']: handler['engine_references'], extra['archive']: extra['references']}
        providers = ('io/netty/internal/tcnative/', 'org/conscrypt/', 'org/wildfly/openssl/',
                     'org/apache/tomcat/jni/', 'org/bouncycastle/jsse/')
        require({k: j['tls_references'] for k, j in jars.items() if j['tls_references']} == expected and
                not any(p in name for j in jars.values() for name in j['entries'] for p in providers) and
                not any(child['contents'][field] for j in jars.values() for child in j['nested'].values()
                        for field in ('entries', 'tls_references', 'nested')), group + ': unexpected build provider')


def ledger_transition(base, source, protected):
    # No other observation input may change. Bind the comparison code, selected
    # maintenance sources and production gates to the same base, too.
    vendor_policy = 'scripts/vendor_evidence.py'
    fixed = tuple(path for path in protected if path != LEDGER) + (
        SELECTION + 'current-heads.json', SELECTION + 'current-evidence.json', 'release/maintenance-targets.json',
        'scripts/validate_critical_reachability_evidence.py', 'scripts/rehearsal_inputs.py',
        'scripts/audit_dependencies.py', vendor_policy, 'scripts/scan_dependency_snapshot.py', 'scripts/release.py',
        'scripts/authorize_release.py', 'scripts/release_github.py', 'scripts/validate_current_evidence.py',
        'scripts/verify_security_continuity.py', '.github/workflows/ci.yml', PROFILES['log4j']['file'],
        '.github/workflows/release.yml', '.github/workflows/security-continuity.yml',
        '.github/workflows/candidate-dependency-audit.yml')
    # Dated comparisons changing reports verify both complete selections by digest.
    selection = SELECTION + 'current-evidence.json'
    new_reports = git('ls-tree', '-z', base, '--', selection) != git('ls-tree', '-z', source, '--', selection)
    if new_reports:
        fixed = tuple(path for path in fixed if path != selection) + (
            'release/compatibility.json', '.github/workflows/dependency-audit.yml', DISTRIBUTION.rstrip('/'))
    bindings = git('ls-tree', '-z', base, '--', *fixed)
    require(bindings.count(b'\0') == len(fixed) and bindings == git('ls-tree', '-z', source, '--', *fixed),
            'runtime observation inputs or release controls changed since the base')

    def read(path, revision=source):
        data = review_blob(revision, path)
        if revision == source:
            local = ROOT / path
            require(stat.S_ISREG(local.lstat().st_mode) and local.stat().st_size == len(data) and
                    local.read_bytes() == data, 'checkout differs from committed review: ' + path)
        return data

    # Reject incomplete or cross-line vendor examples before replaying either transition.
    from rehearsal_inputs import decode, verified
    verified(read(vendor_policy),
             '922e22bc20e1ffb581b6edf0559d447e5a1b13d833c60e1e1958fbbcd0cb9f2e',
             'vendor line verifier')
    from vendor_evidence import unsupported

    current = read(LEDGER)
    invalid = next(unsupported(decode(current)), None)
    require(invalid is None, 'unsupported upstream warning: ' + str(invalid))
    if new_reports:
        handlers = {PublisherReview.CURRENT: PublisherReview.followup,
                    AggregateReview.CURRENT: AggregateReview.review,
                    CodecReview.CURRENT: CodecReview.review,
                    HttpFormatReview.CURRENT: HttpFormatReview.review,
                    SubnetReview.CURRENT: SubnetReview.review,
                    ClientHelloReview.CURRENT: ClientHelloReview.review,
                    OptionalProviderReview.CURRENT: OptionalProviderReview.review,
                    LegacyXmlReview.CURRENT: LegacyXmlReview.review,
                    Lz4ProviderReview.CURRENT: Lz4ProviderReview.review,
                    TlsEngineReview.CURRENT: TlsEngineReview.review}
        review = handlers.get(hashlib.sha256(current).hexdigest(), NativeTransportReview.review)
        result = review(read(LEDGER, base), current, read, lambda path: read(path, base))
    else:
        result = review_distribution(read(LEDGER, base), current, read)
    return dict(result, unchanged_inputs_sha256=hashlib.sha256(bindings).hexdigest())


def input_review(report, base, workflow_id, environment):
    source, checkout = report['source_commit'], report['checkout_commit']
    ref = environment['GITHUB_REF']
    workflow = '.github/workflows/ci.yml' if report['profile'] == 'ci' else PROFILES['log4j']['file']
    run, attempt = environment['GITHUB_RUN_ID'], environment['GITHUB_RUN_ATTEMPT']
    platform = environment['RUNNER_OS']
    require(environment['GITHUB_WORKFLOW_SHA'] == checkout and
            environment['GITHUB_WORKFLOW_REF'] == REPOSITORY + '/' + workflow + '@' + ref and
            all(re.fullmatch('[1-9][0-9]{0,19}', value) for value in (run, attempt)) and
            platform in ('Linux', 'Windows'), 'invalid input review identity')

    # The reviewed runtime evidence and experiment inputs must stay intact.
    protected = ('.gitattributes', 'docs/dependency-evidence', LEDGER,
                 'scripts/verification_io.py', 'scripts/inspect_issue45_review_artifacts.py',
                 'tests/fixtures/critical_reachability',
                 'scripts/probe_dependency_reachability.py', 'scripts/probe_commons_compress_reachability.py',
                 'scripts/probe_mojang_log4j_runtime_matrix.py', 'scripts/validate_mojang_log4j_runtime_probes.py')
    before = git('ls-tree', '-z', base, '--', *protected)
    listing = git('ls-tree', '-z', source, '--', *protected)
    require(before.count(b'\0') == listing.count(b'\0') == len(protected),
            'runtime observation inputs changed since the base')
    extra = {}
    if before != listing:
        delta = ledger_transition(base, source, protected)
        extra['ledger_transition'] = dict(delta, previous_protected_sha256=hashlib.sha256(before).hexdigest())
    inputs = {}
    for path, digest in ((critical.REVIEW_INSPECTION, critical.REVIEW_INSPECTION_SHA256),
                         (critical.LOG4J_ATTRIBUTION, critical.LOG4J_ATTRIBUTION_SHA256),
                         (critical.EXACT_RUNTIME, critical.EXACT_RUNTIME_SHA256)):
        inputs[path.relative_to(ROOT).as_posix()] = digest
    for name in ('current-heads.json', 'current-evidence.json'):
        path = 'docs/version-consistency-1.0.0/' + name
        inputs[path] = hashlib.sha256(git('show', source + ':' + path)).hexdigest()
    return dict(repository=REPOSITORY, base_commit=base, platform=platform,
                consumer=workflow, run_id=int(run), attempt=int(attempt), workflow_id=workflow_id,
                protected_sha256=hashlib.sha256(listing).hexdigest(), inputs=inputs, matching_runs=0, **extra)


def check_metadata(args, report, staged, event, token):
    try:
        if token is None:
            observation = verify_observation(args.profile, report['source_commit'])
        else:
            require(bool(token), 'missing observation metadata credential')
            observation = verify_observation(args.profile, report['source_commit'],
                                             get=lambda path: github_json(path, token=token))
    except EmptyDispatchListing as empty:
        name = os.environ.get('GITHUB_EVENT_NAME')
        if token and name == 'pull_request' and args.pr_review:
            scope = 'pr'
            review = pr_review(report, event, empty.workflow_id, os.environ)
        elif token and name == 'push' and args.main_review:
            scope = 'main'
            review = main_review(report, event, empty.workflow_id, os.environ,
                                 lambda path: github_json(path, token=token))
        else:
            raise
        if args.confirm_input is None:
            return dict(report, review=review, status=f'awaiting-{scope}-input-verification')
        expected = dict(report, review=review, status=f'awaiting-{scope}-input-recheck')
        require(json.dumps(staged, sort_keys=True) == json.dumps(expected, sort_keys=True),
                'staged input review or live listing changed')
        return dict(report, review=review, status=f'{scope}-inputs-verified-runtime-unobserved')
    if args.confirm_input is not None:
        return confirm_observation(staged, args.profile, report['source_commit'], report['checkout_commit'],
                                   report['source_tree'], observation)
    return dict(report, observation=observation, status='awaiting-artifact-verification')


def main():
    # Never pass the job credential to Git or read ambient CLI credentials.
    token = os.environ.pop('SECURITY_METADATA_TOKEN', None)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=sorted(PROFILES), required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--pr-review', action='store_true',
                        help='allow a PR-only input review if the exact dispatch listing is empty')
    parser.add_argument('--main-review', action='store_true',
                        help='allow input review of an owner-integrated PR only on a complete empty listing')
    parser.add_argument('--confirm-input', help='byte-verified preliminary report to confirm')
    args = parser.parse_args()
    report = {'schema': 1, 'profile': args.profile, 'status': 'incomplete',
              'security_acceptance': False, 'authorizes_merge': False, 'authorizes_release': False}
    exit_code = 1
    try:
        event = read_event(Path(os.environ['GITHUB_EVENT_PATH']))
        source, checkout, tree = source_identity(os.environ, event)
        report.update(source_commit=source, checkout_commit=checkout, source_tree=tree)
        verify_workflow_source(args.profile, source)
        staged = read_event(Path(args.confirm_input)) if args.confirm_input is not None else None
        result = check_metadata(args, report, staged, event, token)
        if args.confirm_input is not None:
            require(read_event(Path(args.confirm_input)) == staged,
                    'staged security observation changed during confirmation')
            if 'review' in result:
                # Keep missing observations out of the confirmed-artifact namespace.
                scope = 'main' if 'integrated_head' in result['review'] else 'pr'
                args.output = Path(args.confirm_input).with_suffix(f'.{scope}-review.json')
                with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
                    summary.write('### Runtime observation pending\n\n'
                                  f"{scope.upper()} input bytes verified for {args.profile} on {result['review']['platform']} "
                                  f"at {source}. No matching dispatch was listed. "
                                  "No runtime evidence, security acceptance or release authority.\n")
        report = result
        exit_code = 0
    except (EvidenceError, OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError) as error:
        report['error'] = str(error)
        if isinstance(error, MetadataHTTPError):
            report['github_http_error'] = error.details
    try:
        write_report(args.output, report)
    except OSError:
        print('Could not retain the source-bound security evidence report.', file=sys.stderr)
        return 1
    if exit_code:
        print('Required exact-source security observation unavailable: ' + report.get('error', 'unknown'), file=sys.stderr)
    elif 'review' in report:
        print('::warning::Runtime observation pending. Input review only. No security or release acceptance.')
    else:
        if args.confirm_input:
            print('Verified the exact-source observation after artifact verification.')
        else:
            print('Located exact-source security metadata; artifact verification remains required.')
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
