#!/usr/bin/env python3
"""Bind read-only dependency generation to the actual event source commit."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys


REPOSITORY = 'skyRolly/third-person-readable-maps'
SHA = re.compile(r'[0-9a-f]{40}')
MAX_JSON = 8 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate source metadata key')
        result[key] = value
    return result


def read_json(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON, 'source metadata exceeds byte limit')
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs)
    require(isinstance(value, dict), 'source metadata must be an object')
    return value


def expected_source(event, environment):
    require(environment.get('GITHUB_REPOSITORY') == REPOSITORY,
            'dependency source repository mismatch')
    kind = environment.get('GITHUB_EVENT_NAME')
    ref = environment.get('GITHUB_REF', '')
    if kind == 'pull_request':
        pull = event.get('pull_request', {})
        number = event.get('number')
        require(type(number) is int and number > 0 and pull.get('number') == number,
                'invalid pull request identity')
        require(ref == 'refs/pull/' + str(number) + '/merge',
                'pull request event ref mismatch')
        require(pull.get('base', {}).get('repo', {}).get('full_name') == REPOSITORY,
                'pull request base repository mismatch')
        sha = pull.get('head', {}).get('sha', '')
    else:
        require(kind in ('push', 'workflow_dispatch'), 'unsupported dependency producer event')
        require(ref.startswith('refs/heads/') and len(ref) > len('refs/heads/'),
                'dependency producer requires a branch ref')
        sha = environment.get('GITHUB_SHA', '')
        if kind == 'push':
            require(event.get('after') == sha and event.get('ref') == ref,
                    'push event source mismatch')
    require(isinstance(sha, str) and SHA.fullmatch(sha) and sha != '0' * 40,
            'invalid dependency source commit')
    return sha, ref


def actual_head(root, environment):
    # Only inspect local objects. Inherited selectors and replacement objects
    # cannot change which checkout this command verifies.
    env = {key: value for key, value in environment.items() if not key.startswith('GIT_')}
    env.update(GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0')
    value = subprocess.run(['git', '--no-replace-objects', '-C', str(root),
                            'rev-parse', '--verify', 'HEAD^{commit}'],
                           env=env, check=True, capture_output=True, text=True).stdout.strip()
    require(SHA.fullmatch(value) is not None, 'invalid checked-out commit identity')
    return value


def verify(root, event, environment, snapshot=None):
    source, ref = expected_source(event, environment)
    checked_out = actual_head(root, environment)
    require(checked_out == source, 'dependency checkout must be the exact event source commit')
    if snapshot is not None:
        require(snapshot.get('sha') == source and snapshot.get('ref') == ref,
                'dependency snapshot SHA or event ref mismatch')
    return {'source_sha': source, 'actual_checkout_sha': checked_out,
            'event_ref': ref, 'snapshot_checked': snapshot is not None}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', type=Path,
                        help='also verify the generated dependency snapshot SHA and event ref')
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    event = read_json(os.environ['GITHUB_EVENT_PATH'])
    snapshot = read_json(args.snapshot) if args.snapshot is not None else None
    print(json.dumps(verify(root, event, os.environ, snapshot), sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        message = str(error) if isinstance(error, ValueError) else type(error).__name__
        print('Dependency source verification failed: ' + message, file=sys.stderr)
        sys.exit(1)
