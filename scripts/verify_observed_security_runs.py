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
LOG4J_WORKFLOW_SHA256 = '01d4bb948e05a6e6bf8181cc5981307abf33cc8d73771c9650a5e40f11ba9234'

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


def github_json(path):
    require(isinstance(path, str) and not path.startswith('/') and '..' not in path,
            'invalid GitHub API path')
    request = Request(API + path, headers={'Accept': 'application/vnd.github+json',
                                          'User-Agent': 'readable-maps-source-evidence',
                                          'X-GitHub-Api-Version': '2022-11-28'})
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
        return subprocess.run(['git', '--no-replace-objects', '-C', str(ROOT), *arguments],
                              env=git_environment(), check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=30).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise EvidenceError('could not inspect exact Git source') from error


def source_identity(environment, event):
    require(isinstance(event, dict) and environment.get('GITHUB_REPOSITORY') == REPOSITORY and
            valid_repo(event.get('repository')),
            'unexpected GitHub repository')
    event_name = environment.get('GITHUB_EVENT_NAME')
    checkout = environment.get('GITHUB_SHA', '')
    require(SHA.fullmatch(checkout) is not None and checkout != '0' * 40, 'invalid checkout commit')
    if event_name == 'pull_request':
        pull = event.get('pull_request')
        require(isinstance(pull, dict) and isinstance(pull.get('head'), dict),
                'invalid pull request source')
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
    if event_name == 'pull_request':
        source_tree = git('rev-parse', '--verify', source + '^{tree}').decode('ascii').strip()
        if valid_repo(pull['head'].get('repo')) and checkout_tree == source_tree:
            return source, checkout, source_tree

        # A fork or changed integration tree must first prove the PR merge
        # parents. A same-tree head may then use an exact head observation;
        # otherwise require an independently observed exact merge commit.
        # verify_observation still requires a trusted same-repository run.
        base = pull.get('base')
        number = event.get('number')
        require(isinstance(base, dict) and valid_repo(base.get('repo')) and
                type(number) is int and number > 0 and pull.get('number') == number and
                environment.get('GITHUB_REF') == f'refs/pull/{number}/merge',
                'pull request integration identity is incomplete')
        base_sha = base.get('sha')
        require(isinstance(base_sha, str) and SHA.fullmatch(base_sha) is not None and
                base_sha != '0' * 40, 'invalid pull request base commit')
        commit = git('cat-file', '-p', checkout)
        require(b'\n\n' in commit, 'invalid pull request integration commit')
        parents = [line[7:] for line in commit.split(b'\n\n', 1)[0].splitlines()
                   if line.startswith(b'parent ')]
        require(parents == [base_sha.encode('ascii'), source.encode('ascii')],
                'pull request integration commit parents differ from event')
        if checkout_tree == source_tree:
            return source, checkout, source_tree
        return checkout, checkout, checkout_tree
    source_tree = git('rev-parse', '--verify', source + '^{tree}').decode('ascii').strip()
    require(checkout_tree == source_tree, 'push tree differs from reviewed source')
    return source, checkout, source_tree


def verify_workflow_source(profile, source):
    item = PROFILES[profile]
    # The producer is independent of ordinary coordination CI. Preserve the
    # consumer CI pin as well; main and PR checks retain their strict controls.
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


def latest_observation_run(item, filename, source, workflow_id, get):
    query = urlencode({'event': 'workflow_dispatch', 'head_sha': source, 'per_page': 100})
    listing = get('workflows/' + filename + '/runs?' + query)
    runs = listing.get('workflow_runs')
    require(type(listing.get('total_count')) is int and 0 <= listing['total_count'] <= 100 and
            isinstance(runs, list) and len(runs) == listing['total_count'],
            'security workflow run listing is incomplete')
    require(bool(runs), 'no exact-source manually observed security run')
    identities = set()
    for run in runs:
        require(isinstance(run, dict) and type(run.get('id')) is int and run['id'] > 0 and
                run.get('workflow_id') == workflow_id and workflow_run_path_matches(run, item['file']) and
                run.get('event') == 'workflow_dispatch' and run.get('head_sha') == source and
                valid_repo(run.get('repository')) and valid_repo(run.get('head_repository')),
                'security run source or workflow identity differs')
        require(run['id'] not in identities, 'duplicate security run identity')
        identities.add(run['id'])
    run = max(runs, key=lambda value: value['id'])
    require(run.get('status') == 'completed' and run.get('conclusion') == 'success',
            'latest exact-source security run is not successful')
    # Artifact metadata is associated with a run but does not identify an
    # attempt. Restrict acceptance to the first attempt rather than borrowing
    # artifacts from an earlier or later retry.
    require(type(run.get('run_attempt')) is int and run['run_attempt'] == 1,
            'security run attempt is not independently bound')
    return run


def verify_observation(profile, source, get=github_json):
    item = PROFILES[profile]
    filename = item['file'].rsplit('/', 1)[1]
    workflow = get('workflows/' + filename)
    require(isinstance(workflow, dict), 'security workflow identity is unavailable')
    workflow_id = workflow.get('id')
    require(type(workflow_id) is int and workflow_id > 0 and workflow.get('path') == item['file'] and
            workflow.get('state') == 'active', 'security workflow identity is unavailable')
    run = latest_observation_run(item, filename, source, workflow_id, get)
    run_id = run['id']
    jobs = get('runs/' + str(run_id) + '/attempts/1/jobs?per_page=100')
    rows = jobs.get('jobs')
    require(type(jobs.get('total_count')) is int and 0 <= jobs['total_count'] <= 100 and
            isinstance(rows, list) and len(rows) == jobs['total_count'], 'security job listing is incomplete')
    observed_jobs = []
    for platform in PLATFORMS:
        name = item['job_prefix'] + ' (' + platform + ')'
        matches = [row for row in rows if isinstance(row, dict) and row.get('name') == name]
        require(len(matches) == 1, 'required security platform job is missing or duplicated')
        job = matches[0]
        require(type(job.get('id')) is int and job['id'] > 0 and job.get('run_id') == run_id and
                type(job.get('run_attempt')) is int and job['run_attempt'] == 1 and job.get('head_sha') == source and
                job.get('status') == 'completed' and job.get('conclusion') == 'success' and
                isinstance(job.get('steps'), list), 'required security platform job did not succeed')
        for step_name in item['steps']:
            steps = [step for step in job['steps'] if isinstance(step, dict) and step.get('name') == step_name]
            require(len(steps) == 1 and steps[0].get('status') == 'completed' and
                    steps[0].get('conclusion') == 'success', 'required security step did not succeed')
        observed_jobs.append({'platform': platform, 'job_id': job['id']})
    artifacts = get('runs/' + str(run_id) + '/artifacts?per_page=100')
    rows = artifacts.get('artifacts')
    require(type(artifacts.get('total_count')) is int and 0 <= artifacts['total_count'] <= 100 and
            isinstance(rows, list) and len(rows) == artifacts['total_count'],
            'security artifact listing is incomplete')
    observed_artifacts = []
    for prefix in item['artifacts']:
        for platform in PLATFORMS:
            name = prefix + platform
            matches = [row for row in rows if isinstance(row, dict) and row.get('name') == name]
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
    require(isinstance(current, dict) and current.get('id') == run_id and
            current.get('workflow_id') == workflow_id and workflow_run_path_matches(current, item['file']) and
            current.get('head_branch') == run['head_branch'] and
            current.get('event') == 'workflow_dispatch' and current.get('head_sha') == source and
            valid_repo(current.get('repository')) and valid_repo(current.get('head_repository')) and
            current.get('status') == 'completed' and current.get('conclusion') == 'success' and
            type(current.get('run_attempt')) is int and current['run_attempt'] == 1,
            'selected security run changed during observation')
    current_workflow = get('workflows/' + filename)
    require(isinstance(current_workflow, dict) and current_workflow.get('id') == workflow_id and
            current_workflow.get('path') == item['file'] and
            current_workflow.get('state') == 'active', 'security workflow changed during observation')
    latest = latest_observation_run(item, filename, source, workflow_id, get)
    require(latest['id'] == run_id and latest['head_branch'] == run['head_branch'],
            'latest security run changed during observation')
    return {'run_id': run_id, 'run_attempt': 1, 'workflow_id': workflow_id,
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=sorted(PROFILES), required=True)
    parser.add_argument('--output', required=True)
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
        staged = read_event(Path(args.confirm_input)) if args.confirm_input else None
        observation = verify_observation(args.profile, source)
        if args.confirm_input:
            require(read_event(Path(args.confirm_input)) == staged,
                    'staged security observation changed during confirmation')
            report = confirm_observation(staged, args.profile, source, checkout, tree, observation)
        else:
            report['observation'] = observation
            # The isolated action step must independently hash every artifact
            # before a final source and run recheck can succeed.
            report['status'] = 'awaiting-artifact-verification'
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
    else:
        if args.confirm_input:
            print('Verified the exact-source observation after artifact verification.')
        else:
            print('Located exact-source security metadata; artifact verification remains required.')
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
