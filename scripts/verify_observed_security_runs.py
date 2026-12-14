#!/usr/bin/env python3
"""Verify existing exact-source security workflow runs without executing them."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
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
LOG4J_WORKFLOW_SHA256 = '265f66ea001941f251df4967f247062185c36c8ac9163ac119f3ef29b3498352'

# These names identify the same required matrix jobs and artifact producers as
# the original workflows. A successful metadata observation is not a security
# disposition, release authorization, or evidence that a game was executed.
PROFILES = {
    'ci': {
        'file': '.github/workflows/ci.yml',
        'job_prefix': 'Verify reachability experiments',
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


class NoFollow(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


def github_json(path):
    require(isinstance(path, str) and not path.startswith('/') and '..' not in path,
            'invalid GitHub API path')
    request = Request(API + path, headers={'Accept': 'application/vnd.github+json',
                                          'User-Agent': 'readable-maps-source-evidence',
                                          'X-GitHub-Api-Version': '2022-11-28'})
    try:
        with build_opener(NoRedirect()).open(request, timeout=20) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except (OSError, HTTPError, URLError) as error:
        raise EvidenceError('GitHub API evidence unavailable: ' + type(error).__name__) from error
    require(len(raw) <= MAX_RESPONSE, 'GitHub API response exceeds byte limit')
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise EvidenceError('invalid GitHub API response') from error
    require(isinstance(value, dict), 'GitHub API response must be an object')
    return value


def artifact_location(value):
    require(isinstance(value, str) and len(value) <= 16384, 'invalid artifact download location')
    location = urlsplit(value)
    require(location.scheme == 'https' and location.hostname is not None and
            re.fullmatch(r'productionresults[a-z0-9-]+\.blob\.core\.windows\.net', location.hostname) is not None and
            location.username is None and location.password is None and location.port in (None, 443) and
            not location.fragment, 'untrusted artifact download location')
    return value


def verify_artifact_bytes(artifact_id, expected_digest, expected_size):
    """Hash the bounded artifact ZIP without storing or displaying its contents."""
    require(type(artifact_id) is int and artifact_id > 0 and isinstance(expected_digest, str) and
            DIGEST.fullmatch(expected_digest) is not None and type(expected_size) is int and
            0 < expected_size <= 100 * 1024 * 1024, 'invalid artifact identity')
    request = Request(API + 'artifacts/' + str(artifact_id) + '/zip',
                      headers={'Accept': 'application/vnd.github+json',
                               'User-Agent': 'readable-maps-source-evidence',
                               'X-GitHub-Api-Version': '2022-11-28'})
    try:
        with build_opener(NoFollow()).open(request, timeout=20):
            raise EvidenceError('GitHub artifact endpoint did not provide a redirect')
    except HTTPError as error:
        require(error.code == 302, 'GitHub artifact download is unavailable')
        location = artifact_location(error.headers.get('Location'))
    except (OSError, URLError) as error:
        raise EvidenceError('GitHub artifact download is unavailable: ' + type(error).__name__) from error
    digest, size = hashlib.sha256(), 0
    try:
        with build_opener(NoRedirect()).open(Request(location, headers={
                'User-Agent': 'readable-maps-source-evidence'}), timeout=20) as response:
            while True:
                chunk = response.read(min(65536, expected_size - size + 1))
                if not chunk:
                    break
                size += len(chunk)
                require(size <= expected_size, 'security artifact exceeds recorded size')
                digest.update(chunk)
    except (OSError, HTTPError, URLError) as error:
        raise EvidenceError('security artifact bytes are unavailable: ' + type(error).__name__) from error
    require(size == expected_size and 'sha256:' + digest.hexdigest() == expected_digest,
            'security artifact bytes differ from recorded digest or size')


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
        require(isinstance(pull, dict) and isinstance(pull.get('head'), dict) and
                valid_repo(pull['head'].get('repo')), 'pull request source repository differs')
        source = pull['head'].get('sha')
    elif event_name == 'push':
        source = event.get('after')
        require(source == checkout and environment.get('GITHUB_REF', '').startswith('refs/heads/coordination/'),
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
    expected = critical.CURRENT_CI_SHA256 if profile == 'ci' else LOG4J_WORKFLOW_SHA256
    current = (ROOT / item['file']).read_bytes()
    committed = git('show', source + ':' + item['file'])
    require(current == committed and hashlib.sha256(committed).hexdigest() == expected,
            'security workflow differs from reviewed exact-source policy')
    own = Path(__file__).read_bytes()
    require(own == git('show', source + ':scripts/verify_observed_security_runs.py'),
            'security evidence verifier differs from reviewed source')
    validator = ROOT / 'scripts/validate_critical_reachability_evidence.py'
    require(validator.read_bytes() == git('show', source + ':scripts/validate_critical_reachability_evidence.py'),
            'security workflow pin differs from reviewed source')


def verify_observation(profile, source, get=github_json, download=verify_artifact_bytes):
    item = PROFILES[profile]
    filename = item['file'].rsplit('/', 1)[1]
    workflow = get('workflows/' + filename)
    workflow_id = workflow.get('id')
    require(type(workflow_id) is int and workflow_id > 0 and workflow.get('path') == item['file'] and
            workflow.get('state') == 'active', 'security workflow identity is unavailable')
    query = urlencode({'event': 'workflow_dispatch', 'head_sha': source, 'per_page': 100})
    listing = get('workflows/' + filename + '/runs?' + query)
    runs = listing.get('workflow_runs')
    require(type(listing.get('total_count')) is int and 0 <= listing['total_count'] <= 100 and
            isinstance(runs, list) and len(runs) == listing['total_count'],
            'security workflow run listing is incomplete')
    require(bool(runs), 'no exact-source manually observed security run')
    for run in runs:
        require(isinstance(run, dict) and type(run.get('id')) is int and run['id'] > 0 and
                run.get('workflow_id') == workflow_id and run.get('path') == item['file'] and
                run.get('event') == 'workflow_dispatch' and run.get('head_sha') == source and
                valid_repo(run.get('repository')) and valid_repo(run.get('head_repository')),
                'security run source or workflow identity differs')
    run = max(runs, key=lambda value: value['id'])
    require(run.get('status') == 'completed' and run.get('conclusion') == 'success',
            'latest exact-source security run is not successful')
    # Artifact metadata is associated with a run but does not identify an
    # attempt. Restrict acceptance to the first attempt rather than borrowing
    # artifacts from an earlier or later retry.
    require(type(run.get('run_attempt')) is int and run['run_attempt'] == 1,
            'security run attempt is not independently bound')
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
                                       'digest': artifact['digest'], 'bytes': artifact['size_in_bytes']})
    for artifact in observed_artifacts:
        download(artifact['artifact_id'], artifact['digest'], artifact['bytes'])
        artifact['bytes_verified'] = True
    return {'run_id': run_id, 'run_attempt': 1, 'workflow_id': workflow_id,
            'jobs': observed_jobs, 'artifacts': observed_artifacts}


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
    args = parser.parse_args()
    report = {'schema': 1, 'profile': args.profile, 'status': 'incomplete',
              'security_acceptance': False, 'authorizes_merge': False, 'authorizes_release': False}
    exit_code = 1
    try:
        event = read_event(Path(os.environ['GITHUB_EVENT_PATH']))
        source, checkout, tree = source_identity(os.environ, event)
        report.update(source_commit=source, checkout_commit=checkout, source_tree=tree)
        verify_workflow_source(args.profile, source)
        report['observation'] = verify_observation(args.profile, source)
        report['status'] = 'observed-exact-source-run'
        exit_code = 0
    except (EvidenceError, OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError) as error:
        report['error'] = str(error)
    try:
        write_report(args.output, report)
    except OSError:
        print('Could not retain the source-bound security evidence report.', file=sys.stderr)
        return 1
    if exit_code:
        print('Required exact-source security observation unavailable: ' + report.get('error', 'unknown'), file=sys.stderr)
    else:
        print('Observed existing exact-source security workflow run; no acceptance is implied.')
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
