#!/usr/bin/env python3
"""Validate one owner-pinned PR graph in a separately administered consumer."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types
import urllib.request


REPOSITORY = 'skyRolly/third-person-readable-maps'
REPOSITORY_ID = 1444647729
BASE = '/repos/' + REPOSITORY
VERIFIER = 'scripts/submit_dependency_snapshot.py'
POLICY = 'docs/dependency-submission-policy.json'
REGISTRY = re.compile(r'docs/review-followup-round[1-9][0-9]{0,3}-utc\.json')
SHA = re.compile(r'[0-9a-f]{40}')
SHA256 = re.compile(r'[0-9a-f]{64}')
MAX_APPROVAL = 8 * 1024
MAX_ASSET = 1024 * 1024
MAX_GIT_RESPONSE = 8 * 1024 * 1024


class Rejected(ValueError):
    """Rejection with a fixed diagnostic safe for the evidence log."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def read_regular(path, limit):
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0)
    flags |= getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        status = os.fstat(stream.fileno())
        require(stat.S_ISREG(status.st_mode) and 0 < status.st_size <= limit,
                'approval input is not a bounded regular file')
        raw = stream.read(limit + 1)
        require(len(raw) == status.st_size, 'approval input length changed during capture')
        return raw


def object_pairs(pairs):
    output = {}
    for key, value in pairs:
        require(key not in output, 'duplicate key in approval')
        output[key] = value
    return output


def reject_number(_):
    raise Rejected('approval must use finite integer counts')


def fields(value, keys, reason):
    require(type(value) is dict and set(value) == set(keys.split()), reason)


def matches(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def positive(value):
    return type(value) is int and value > 0


def load_approval(path, expected_digest):
    require(matches(expected_digest, SHA256), 'invalid external approval pin')
    raw = read_regular(path, MAX_APPROVAL)
    require(sha256(raw) == expected_digest, 'approval differs from external pin')
    approval = json.loads(raw.decode('ascii'), object_pairs_hook=object_pairs,
                          parse_float=reject_number, parse_constant=reject_number)
    fields(approval, 'schema repository repository_id verifier_commit verifier_tree assets source graph',
           'unsupported approval schema')
    require(type(approval['schema']) is int and approval['schema'] == 1
            and approval['repository'] == REPOSITORY and approval['repository_id'] == REPOSITORY_ID,
            'approval names the wrong schema or repository')
    require(all(matches(approval[key], SHA) and approval[key] != '0' * 40
                for key in ('verifier_commit', 'verifier_tree')), 'invalid approved verifier source')
    assets = approval['assets']
    require(type(assets) is dict and len(assets) == 3 and {VERIFIER, POLICY} <= set(assets)
            and all(key in (VERIFIER, POLICY) or matches(key, REGISTRY) for key in assets),
            'approval must pin the complete verifier input set')
    for identity in assets.values():
        fields(identity, 'bytes sha256', 'unsupported verifier input identity')
        require(positive(identity['bytes']) and identity['bytes'] <= MAX_ASSET
                and matches(identity['sha256'], SHA256), 'invalid verifier input identity')
    source = approval['source']
    fields(source, 'pr branch sha tree base_branch base_sha', 'unsupported source approval')
    require(positive(source['pr']) and all(matches(source[key], SHA) and source[key] != '0' * 40
            for key in ('sha', 'tree', 'base_sha')), 'invalid approved PR identity')
    require(all(isinstance(source[key], str) and len(source[key]) <= 200
                and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./-]*', source[key])
                for key in ('branch', 'base_branch')), 'invalid approved branch name')
    graph = approval['graph']
    fields(graph, 'run_id run_attempt run_started_at job_id artifact_id artifact_bytes artifact_sha256 '
           'snapshot_bytes snapshot_sha256', 'unsupported graph approval')
    require(all(positive(graph[key]) for key in ('run_id', 'run_attempt', 'job_id', 'artifact_id',
                                               'artifact_bytes', 'snapshot_bytes'))
            and all(matches(graph[key], SHA256) for key in ('artifact_sha256', 'snapshot_sha256')),
            'invalid approved graph identity')
    return approval


def load_assets(root, approval):
    assets = {}
    for name, expected in approval['assets'].items():
        raw = read_regular(root / name, expected['bytes'])
        require(len(raw) == expected['bytes'] and sha256(raw) == expected['sha256'],
                'trusted verifier input differs from external approval')
        assets[name] = raw
    return assets


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        return None


def read_git_object(path):
    """Read only fixed origin Git-object metadata before loading approved code."""
    require(re.fullmatch(re.escape(BASE) + r'/git/(?:commits|trees)/[0-9a-f]{40}', path),
            'unsupported verifier Git object request')
    headers = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
               'User-Agent': 'independent-graph-consumer',
               'Authorization': 'Bearer ' + os.environ['GH_TOKEN']}
    request = urllib.request.Request('https://api.github.com' + path, headers=headers)
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
        raw = response.read(MAX_GIT_RESPONSE + 1)
    require(len(raw) <= MAX_GIT_RESPONSE, 'verifier Git metadata exceeds byte limit')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=object_pairs)


def verify_git_assets(get_git, approval, assets):
    commit_sha, tree_sha = approval['verifier_commit'], approval['verifier_tree']
    commit = get_git(BASE + '/git/commits/' + commit_sha)
    require(commit.get('sha') == commit_sha and commit.get('tree', {}).get('sha') == tree_sha,
            'authenticated verifier commit/tree differs from approval')
    trees = {}

    def entries(sha):
        if sha not in trees:
            response = get_git(BASE + '/git/trees/' + sha)
            rows = response.get('tree')
            require(response.get('sha') == sha and response.get('truncated') is False
                    and isinstance(rows, list) and all(isinstance(row, dict)
                        and isinstance(row.get('path'), str) for row in rows),
                    'invalid authenticated verifier tree')
            by_path = {row['path']: row for row in rows}
            require(len(by_path) == len(rows), 'ambiguous authenticated verifier tree')
            trees[sha] = by_path
        return trees[sha]

    for identifier, raw in assets.items():
        directory, name = identifier.split('/')
        subtree = entries(tree_sha).get(directory, {})
        require(subtree.get('type') == 'tree' and subtree.get('mode') == '040000'
                and matches(subtree.get('sha'), SHA), 'missing trusted verifier subtree')
        blob = entries(subtree['sha']).get(name, {})
        git_blob = hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw,
                                usedforsecurity=False).hexdigest()
        require(blob.get('type') == 'blob' and blob.get('mode') in ('100644', '100755')
                and blob.get('sha') == git_blob and blob.get('size') == len(raw),
                'approved verifier bytes do not belong to authenticated source')


def validate_association(verifier, pull, run, source, approved):
    verifier.validate_pull(pull, source)
    require(pull['base'].get('ref') == approved['base_branch']
            and pull['base'].get('sha') == approved['base_sha'], 'approved PR base changed')
    associations = run.get('pull_requests')
    require(isinstance(associations, list) and all(isinstance(row, dict) for row in associations),
            'missing authenticated PR association')
    matching = [row for row in associations if row.get('number') == approved['pr']]
    require(len(matching) == 1 and positive(pull.get('id')) and matching[0].get('id') == pull['id'],
            'ambiguous or wrong authenticated PR association')
    for side in ('base', 'head'):
        associated = matching[0].get(side, {})
        require(associated.get('repo', {}).get('id') == REPOSITORY_ID
                and all(associated.get(key) == pull[side][key] for key in ('sha', 'ref')),
                'authenticated run PR head or base differs from live PR')


def verify_graph(api, verifier, policy, registry, approval):
    """Use read-only API observations and the independently pinned byte identities."""
    expected, approved = approval['graph'], approval['source']
    require(policy.get('schema') == 1, 'unsupported trusted inventory policy')
    trigger = {'workflow_run': {'id': expected['run_id'], 'run_attempt': expected['run_attempt'],
                               'run_started_at': expected['run_started_at'],
                               'workflow_id': policy['producer_workflow_id'], 'event': 'pull_request',
                               'head_sha': approved['sha'], 'head_branch': approved['branch']}}
    run_path = verifier.BASE + '/actions/runs/' + str(expected['run_id'])
    pull_path = verifier.BASE + '/pulls/' + str(approved['pr'])

    def successful_run(run):
        verifier.validate_run(run, trigger, policy)
        require(run.get('conclusion') == 'success', 'approved producer run did not succeed')

    run = api.get(run_path)
    successful_run(run)
    source = verifier.resolve_source(run, registry, policy)
    require(source['pr'] == approved['pr'] and source['source_tree'] == approved['tree'],
            'approved PR or tree differs from registered source')
    validate_association(verifier, api.get(pull_path), run, source, approved)
    jobs = api.collection(run_path + '/attempts/' + str(expected['run_attempt']) + '/jobs', 'jobs')
    job = verifier.select_job(jobs, run, policy)
    require(job['id'] == expected['job_id'] and job.get('head_sha') == approved['sha']
            and job.get('head_branch') == approved['branch'], 'actual producer job differs from approval')
    log = api.log(job['id'])
    checkout = verifier.checkout_from_log(log)
    head = api.get(verifier.BASE + '/git/commits/' + approved['sha'])
    verifier.validate_checkout(source, head, head, checkout)
    artifact = verifier.select_artifact(api.collection(run_path + '/artifacts', 'artifacts'), run, job)
    require(artifact['id'] == expected['artifact_id'] and artifact['size_in_bytes'] == expected['artifact_bytes']
            and artifact['digest'] == 'sha256:' + expected['artifact_sha256'],
            'authenticated artifact identity differs from approval')
    archive = api.archive(artifact['id'])
    raw, snapshot = verifier.unpack_snapshot(archive, artifact)
    require(len(raw) == expected['snapshot_bytes'] and sha256(raw) == expected['snapshot_sha256'],
            'downloaded snapshot bytes differ from approval')
    exported = verifier.validate_snapshot_export(log, source, job, raw)
    nodes = verifier.validate_snapshot(snapshot, source, run, job)
    # Read the run last to detect a rerun begun during the final PR read.
    pull, final_run = api.get(pull_path), api.get(run_path)
    successful_run(final_run)
    validate_association(verifier, pull, final_run, source, approved)
    return {'scope': 'read-only technical graph verification', 'repository': REPOSITORY,
            'repository_id': REPOSITORY_ID, 'source': approved, 'graph': expected,
            'verifier_commit': approval['verifier_commit'], 'verifier_tree': approval['verifier_tree'],
            'verifier_inputs': approval['assets'], 'checked_snapshot_export': exported,
            'verified_inventory_digest': verifier.inventory_digest(snapshot), 'nodes': nodes,
            'validated_at_utc': datetime.now(timezone.utc).isoformat(), 'risk_accepted': False,
            'publication_authorized': False}


def validate(approval_path, approval_digest, bundle, get_git, api_factory):
    approval = load_approval(approval_path, approval_digest)
    assets = load_assets(bundle, approval)
    verify_git_assets(get_git, approval, assets)
    # Execute only the captured bytes pinned by the external approval. Never
    # import from the bundle or reopen its verified module path for execution.
    verifier = types.ModuleType('_approved_dependency_verifier')
    exec(compile(assets[VERIFIER], '<approved dependency verifier>', 'exec'), verifier.__dict__)
    require(verifier.REPOSITORY == REPOSITORY and verifier.REPOSITORY_ID == REPOSITORY_ID and verifier.BASE == BASE
            and verifier.POLICY_PATH == POLICY and verifier.REGISTRY_PATH in assets
            and matches(verifier.REGISTRY_PATH, REGISTRY), 'approved verifier contract mismatch')
    policy = verifier.parse_json(assets[POLICY])
    registry = verifier.parse_json(assets[verifier.REGISTRY_PATH])
    api = api_factory(verifier)
    receipt = verify_graph(api, verifier, policy, registry, approval)
    receipt['approval_sha256'] = approval_digest
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--approval', type=Path, required=True)
    parser.add_argument('--approval-sha256', required=True)
    parser.add_argument('--bundle', type=Path, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated and sys.flags.no_site, 'use an owner-trusted Python with -I -S')
    result = validate(args.approval, args.approval_sha256, args.bundle, read_git_object,
                      lambda verifier: verifier.GitHubAPI(os.environ.get('GH_TOKEN', ''), allow_submit=False))
    print(json.dumps(result, sort_keys=True, ensure_ascii=True))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        # API, filesystem and parser errors can contain sensitive input text.
        reason = str(error) if isinstance(error, Rejected) else type(error).__name__
        print('Independent graph verification rejected: ' + reason, file=sys.stderr)
        sys.exit(1)
