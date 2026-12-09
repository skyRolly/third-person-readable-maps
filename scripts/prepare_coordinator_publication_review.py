#!/usr/bin/env python3
"""Assemble a read-only coordinator review packet from exact local objects."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from verification_io import git_environment


REPOSITORY = 'skyRolly/third-person-readable-maps'
PUBLISHED = '07d61cd9014ceb8155a55abe8e8baa21b2c052c3'
BASE = '589f313fde7266a093acde39c63e3a3287237445'
WORKFLOWS = '.github/workflows'
MATRIX = ('ubuntu-latest', 'windows-latest')
COMMIT = re.compile(r'[0-9a-f]{40}')
DIGEST = re.compile(r'[0-9a-f]{64}')
CHECKOUT = re.compile(r'log -1 --format=%H\r?\n[0-9T:.Z-]+ ([0-9a-f]{40})')
MAX_RETAINED_WRAPPER = 1024 * 1024
ROLE_CHECKS = ('Validate coordination', 'Validate live release prerequisites')
REACHABILITY = tuple(f'Verify reachability experiments ({os})' for os in MATRIX)
GUARD = tuple(f'Verify Gradle credential guard ({os})' for os in MATRIX)
MOJANG = tuple(f'Probe exact Mojang runtimes ({os})' for os in MATRIX)
EXPECTED_JOBS = {
    (406332813, f'{WORKFLOWS}/ci.yml', 'pull_request'): ROLE_CHECKS + REACHABILITY,
    (406332813, f'{WORKFLOWS}/ci.yml', 'push'): ROLE_CHECKS + REACHABILITY,
    (426739936, f'{WORKFLOWS}/credential-guard-tests.yml', 'pull_request'):
        GUARD + ('Compare compiled diagnostic identities',),
    (426554246, f'{WORKFLOWS}/log4j-runtime-reachability.yml', 'pull_request'): MOJANG,
    (433565615, f'{WORKFLOWS}/candidate-selection.yml', 'pull_request'):
        ('Validate evidence freshness reporting',),
    (433565615, f'{WORKFLOWS}/candidate-selection.yml', 'push'):
        ('Validate evidence freshness reporting',),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def exact_sha(value):
    require(isinstance(value, str) and COMMIT.fullmatch(value), 'expected a full commit SHA')
    return value


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate evidence field')
        result[key] = value
    return result


def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args], env=git_environment(), timeout=20)


def commit(repo, sha):
    src = exact_sha(sha)
    fields = git(repo, 'show', '-s', '--no-show-signature', '--format=%H %T %P', src).decode('ascii').split()
    require(len(fields) >= 2 and fields[0] == src, 'commit object does not match requested source')
    return {'commit': src, 'tree': exact_sha(fields[1]), 'parents': list(map(exact_sha, fields[2:]))}


def inventory(repo, src):
    raw = git(repo, 'ls-tree', '-rz', exact_sha(src), '--', WORKFLOWS)
    result = {}
    for record in raw.split(b'\0'):
        if record:
            descriptor, path = record.decode('ascii').split('\t', 1)
            mode, kind, blob = descriptor.split()
            require(mode == '100644' and kind == 'blob', 'expected regular workflow source')
            result[path] = exact_sha(blob)
    require(result, 'no workflow source objects')
    return dict(sorted(result.items()))


def actual_positive_id(value):
    return type(value) is int and value > 0


def checked_digest(raw, size, expected):
    return (type(size) is int and size == len(raw) and isinstance(expected, str) and
            DIGEST.fullmatch(expected) and hashlib.sha256(raw).hexdigest() == expected)


def verify_retained_log(directory, job):
    with (directory / f"{job['id']}.json").open('rb') as stream:
        raw = stream.read(MAX_RETAINED_WRAPPER + 1)
    require(len(raw) <= MAX_RETAINED_WRAPPER and
            checked_digest(raw, job['retained_wrapper_bytes'], job['retained_wrapper_sha256']),
            'retained job wrapper length or digest differs')
    retained = json.loads(raw, object_pairs_hook=unique_object)
    require((retained['run'], retained['attempt'], retained['job'], retained['source']) ==
            (job['run_id'], job['run_attempt'], job['id'], job['head_sha']) and
            type(retained['attempt']) is int and
            retained['decoded_log_captured'] is True and retained['withheld_signed_location'] is False,
            'retained job wrapper identity or capture status differs')
    log = retained['decoded_log']
    require(checked_digest(log.encode('utf-8'), job['retained_log_bytes'], job['retained_log_sha256']),
            'retained decoded job log length or digest differs')
    require(CHECKOUT.findall(log) == [job['retained_checkout_sha']], 'retained job checkout marker differs')


def historical_jobs(records, published, base, lookup_commit, retained_logs):
    require(type(records['schema']) is int and records['schema'] == 1 and records['repository'] == REPOSITORY,
            'historical evidence repository or schema differs')
    require(records['published_head'] == published['commit'] and records['base'] == base['commit'],
            'historical evidence source differs')
    runs, jobs, routes = set(), set(), set()
    for run in records['runs']:
        require(actual_positive_id(run['id']) and run['id'] not in runs and
                type(run['run_attempt']) is int and run['run_attempt'] == 1,
                'historical run lacks unique attempt-one identity')
        runs.add(run['id'])
        require(run['head_sha'] == published['commit'] and
                (run['status'], run['conclusion']) == ('completed', 'success'),
                'historical run is outside the successful published-head scope')
        route = (run['workflow_id'], run['path'], run['event'])
        require(route in EXPECTED_JOBS and route not in routes, 'unexpected or repeated workflow route')
        routes.add(route)
        require(Counter(job['name'] for job in run['jobs']) == Counter(EXPECTED_JOBS[route]),
                'historical job matrix differs')
        for job in run['jobs']:
            require(actual_positive_id(job['id']) and job['id'] not in jobs and
                    job['run_id'] == run['id'] and job['head_sha'] == published['commit'] and
                    type(job['run_attempt']) is int and job['run_attempt'] == run['run_attempt'] and
                    (job['status'], job['conclusion']) == ('completed', 'success'),
                    'job is repeated, projected from another attempt, or outside the published-head scope')
            jobs.add(job['id'])
            verify_retained_log(retained_logs, job)
            checkout = lookup_commit(job['retained_checkout_sha'])
            check_source = checkout['commit']
            check_parents = checkout['parents']
            tree = checkout['tree']
            if run['event'] == 'pull_request':
                require(check_parents == [base['commit'], published['commit']] and tree == published['tree'],
                        'historical PR checkout lacks exact base/head parents and matching tree')
            else:
                require(check_source == published['commit'], 'historical push checkout differs')
    require(routes == EXPECTED_JOBS.keys(), 'incomplete historical workflow coverage')
    return {'runs': sorted(runs), 'actual_job_ids': sorted(jobs), 'retained_logs_verified': len(jobs),
            'scope': 'Published-head historical jobs only. No successor job was executed.'}


def packet(repo, candidate, raw, retained_logs):
    require(len(raw) <= 128 * 1024, 'historical CI record exceeds the supported size')
    data = json.loads(raw, object_pairs_hook=unique_object)
    base, published, local = (commit(repo, sha) for sha in (BASE, PUBLISHED, candidate))
    require(published['commit'] != local['commit'], 'a distinct local review commit is required')
    git(repo, 'merge-base', '--is-ancestor', base['commit'], published['commit'])
    git(repo, 'merge-base', '--is-ancestor', published['commit'], local['commit'])
    public_workflows = inventory(repo, published['commit'])
    require(inventory(repo, local['commit']) == public_workflows,
            'workflow source changed: review the automatic routes again')
    guard = 'docs/dependency-submission-policy.json'
    require(git(repo, 'rev-parse', f'{PUBLISHED}:{guard}') == git(repo, 'rev-parse', f'{candidate}:{guard}'),
            'submission policy source changed: review the activation gates again')
    checkouts = {}

    def lookup(checkout):
        if checkout not in checkouts:
            checkouts[checkout] = commit(repo, checkout)
        return checkouts[checkout]

    return {
        'schema': 1, 'repository': REPOSITORY, 'observed_at_utc': datetime.now(timezone.utc).isoformat(),
        'base': base, 'public_head': published, 'local_head': local,
        'public_and_local_workflow_blobs': public_workflows,
        'base_workflow_blobs': inventory(repo, base['commit']),
        'historical_input_sha256': hashlib.sha256(raw).hexdigest(),
        'historical_public_checks': historical_jobs(data, published, base, lookup, retained_logs),
        'historical_checkout_objects': checkouts,
        'publication_ready': False,
        'required_equivalence_remaining': [
            'Exact-head safe hosted route approved and verified by the owner',
            'Issue 45 defensive runtime behavior coverage and evidence equivalence',
        ],
        'separate_product_publication_gate': 'Owner-verified managed dependency workflow isolation for all 13 products and 48 versions',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path.cwd())
    parser.add_argument('--candidate', required=True)
    parser.add_argument('--historical-ci', type=Path, required=True)
    parser.add_argument('--retained-logs', type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.historical_ci.open('rb') as stream:
            result = packet(args.repo, args.candidate, stream.read(128 * 1024 + 1), args.retained_logs)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'coordinator publication review refused: {type(error).__name__}: {error}\n')
    print(json.dumps(result, ensure_ascii=True, indent=2) + '\n', end='')


if __name__ == '__main__':
    main()
