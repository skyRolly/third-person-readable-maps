#!/usr/bin/env python3
"""Validate pinned dependency data using trusted consumer code; submission is opt-in.

The workflow and policy are deliberately inactive. No producer checkout, Gradle,
cache, executable artifact, shell command, or artifact URL is executed here.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile


REPOSITORY = 'skyRolly/third-person-readable-maps'
REPOSITORY_ID = 1444647729
API_ROOT = 'https://api.github.com'
BASE = '/repos/' + REPOSITORY
CONSUMER_PATH = '.github/workflows/dependency-submission-isolated.yml'
REGISTRY_PATH = 'docs/review-followup-round10-utc.json'
POLICY_PATH = 'docs/dependency-submission-policy.json'
MAINTENANCE_PATH = 'release/maintenance-targets.json'
ARTIFACT_NAME = 'dependency-graph_ci-dependency-graph.json'
MEMBER_NAME = 'dependency-graph-reports/ci-dependency-graph.json'
MAX_JSON = 8 * 1024 * 1024
MAX_ARCHIVE = 8 * 1024 * 1024
MAX_SNAPSHOT = 4 * 1024 * 1024
MAX_LOG = 16 * 1024 * 1024
SHA = re.compile(r'[0-9a-f]{40}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
DETECTOR = {
    'name': 'GitHub Dependency Graph Gradle Plugin',
    'version': '1.5.1',
    'url': 'https://github.com/gradle/github-dependency-graph-gradle-plugin',
}


class Rejected(ValueError):
    """Fail-closed policy rejection, safe to display without input data."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def reject_constant(value):
    raise Rejected('non-finite JSON number')


def parse_json(raw):
    try:
        result = json.loads(raw.decode('utf-8'), object_pairs_hook=object_pairs,
                            parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise Rejected('invalid JSON') from error
    require(isinstance(result, dict), 'JSON root must be an object')
    return result


def bounded_read(stream, limit):
    raw = stream.read(limit + 1)
    require(len(raw) <= limit, 'response exceeds byte limit')
    return raw


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def inventory_digest(snapshot):
    raw = json.dumps(snapshot['manifests'], sort_keys=True,
                     separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return digest(raw)


def utc_time(value):
    require(isinstance(value, str), 'missing UTC timestamp')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as error:
        raise Rejected('invalid UTC timestamp') from error
    require(parsed.tzinfo is not None and parsed.utcoffset().total_seconds() == 0,
            'timestamp is not UTC')
    return parsed


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        return None


class GitHubAPI:
    """Only a fixed API origin receives credentials; storage redirects never do."""

    def __init__(self, token, allow_submit=False, opener=None):
        require(bool(token), 'missing GitHub API token')
        self.token = token
        self.allow_submit = allow_submit
        self.opener = opener or urllib.request.build_opener(NoRedirect())

    def request(self, path, limit=MAX_JSON, payload=None, storage=False):
        require(path.startswith(BASE + '/') and '..' not in path and '\\' not in path,
                'API path outside fixed repository')
        if payload is not None:
            require(self.allow_submit and path == BASE + '/dependency-graph/snapshots',
                    'submission not authorized')
        headers = {
            'Accept': 'application/vnd.github+json',
            'Authorization': 'Bearer ' + self.token,
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'isolated-dependency-snapshot-proposal',
        }
        if payload is not None:
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(API_ROOT + path, data=payload, headers=headers,
                                         method='POST' if payload is not None else 'GET')
        try:
            with self.opener.open(request, timeout=30) as response:
                return bounded_read(response, limit)
        except urllib.error.HTTPError as error:
            if not (storage and payload is None and error.code in (301, 302, 303, 307, 308)):
                raise Rejected('GitHub API request failed with status ' + str(error.code)) from error
            location = error.headers.get('Location', '')
            error.close()
        url = urllib.parse.urlsplit(location)
        require(url.scheme == 'https' and url.hostname and url.username is None
                and url.password is None and url.port in (None, 443) and not url.fragment,
                'unsafe artifact storage redirect')
        # The URL comes only from the authenticated, fixed GitHub API endpoint.
        # A fresh request intentionally has no Authorization or other API headers.
        external = urllib.request.Request(location, headers={'User-Agent': headers['User-Agent']})
        try:
            with self.opener.open(external, timeout=30) as response:
                return bounded_read(response, limit)
        except urllib.error.HTTPError as error:
            # A second redirect is rejected by NoRedirect, not followed with credentials.
            raise Rejected('artifact storage request failed with status ' + str(error.code)) from error

    def get(self, path):
        return parse_json(self.request(path))

    def collection(self, path, key):
        result = []
        for page in range(1, 11):
            suffix = '&' if '?' in path else '?'
            value = self.get(path + suffix + 'per_page=100&page=' + str(page))
            items = value.get(key)
            require(isinstance(items, list) and len(items) <= 100, 'invalid API collection')
            result.extend(items)
            total = value.get('total_count')
            if len(items) < 100:
                require(total is None or total == len(result), 'incomplete API collection')
                return result
        raise Rejected('API collection exceeds page limit')

    def archive(self, artifact_id):
        return self.request(BASE + '/actions/artifacts/' + str(artifact_id) + '/zip',
                            MAX_ARCHIVE, storage=True)

    def log(self, job_id):
        return self.request(BASE + '/actions/jobs/' + str(job_id) + '/logs',
                            MAX_LOG, storage=True).decode('utf-8', errors='strict')

    def submit(self, raw):
        return parse_json(self.request(BASE + '/dependency-graph/snapshots', payload=raw))


def positive_id(value, reason):
    require(type(value) is int and value > 0, reason)
    return value


def validate_context(event, environment):
    repository = event.get('repository', {})
    default_branch = repository.get('default_branch')
    require(repository.get('id') == REPOSITORY_ID and repository.get('full_name') == REPOSITORY,
            'event repository identity mismatch')
    require(isinstance(default_branch, str) and re.fullmatch(r'[A-Za-z0-9_./-]+', default_branch),
            'invalid default branch')
    require(event.get('action') == 'completed' and environment.get('GITHUB_EVENT_NAME') == 'workflow_run',
            'consumer requires completed workflow_run event')
    require(environment.get('GITHUB_REPOSITORY') == REPOSITORY,
            'consumer repository mismatch')
    require(environment.get('GITHUB_REF') == 'refs/heads/' + default_branch,
            'consumer is not on the trusted default branch')
    require(environment.get('GITHUB_WORKFLOW_REF') == REPOSITORY + '/' + CONSUMER_PATH
            + '@refs/heads/' + default_branch, 'consumer workflow identity mismatch')
    sha = environment.get('GITHUB_SHA', '')
    require(SHA.fullmatch(sha) and environment.get('GITHUB_WORKFLOW_SHA') == sha,
            'consumer code revision mismatch')
    return sha


def validate_run(run, event, policy):
    trigger = event.get('workflow_run', {})
    for key in ('id', 'run_attempt', 'run_started_at', 'workflow_id', 'head_sha', 'head_branch', 'event'):
        require(run.get(key) == trigger.get(key), 'producer run differs from trigger: ' + key)
    positive_id(run.get('id'), 'invalid run id')
    positive_id(run.get('run_attempt'), 'invalid run attempt')
    utc_time(run.get('run_started_at'))
    require(run.get('workflow_id') == policy['producer_workflow_id']
            and run.get('path') == policy['producer_workflow_path'], 'producer workflow mismatch')
    require(run.get('repository', {}).get('id') == REPOSITORY_ID
            and run.get('repository', {}).get('full_name') == REPOSITORY
            and run.get('head_repository', {}).get('id') == REPOSITORY_ID,
            'producer repository mismatch')
    require(run.get('status') == 'completed', 'producer run is incomplete')
    events = policy.get('supported_events')
    require(isinstance(events, list) and events and len(set(events)) == len(events)
            and all(item in ('pull_request', 'push') for item in events),
            'invalid supported producer events')
    require(run.get('event') in events, 'unregistered producer event')
    require(SHA.fullmatch(run.get('head_sha', '')), 'invalid producer source SHA')


def source_admission(event, environment, registry, policy):
    """Select enrolled source families without accepting their mutable evidence.

    A stale head, failed run or missing graph on an enrolled source must reach
    the full validator and fail there. This read-only selector therefore does
    not compare commits, conclusions or artifacts and never creates an API
    client. Coordination CI and unregistered push branches are out of scope.
    """
    consumer_sha = validate_context(event, environment)
    require(policy.get('schema') == 1, 'unsupported submission policy')
    groups = registry.get('groups')
    require(registry.get('schema') == 1 and isinstance(groups, dict) and groups,
            'invalid trusted admission registry')
    branches, numbers = set(), set()
    for row in groups.values():
        require(isinstance(row, dict), 'invalid trusted admission source')
        branch = row.get('branch')
        match = re.fullmatch(r'https://github\.com/' + re.escape(REPOSITORY) + r'/pull/([1-9][0-9]*)',
                             row.get('pull_request', ''))
        require(isinstance(branch, str) and branch and match is not None,
                'invalid trusted admission source')
        number = int(match.group(1))
        require(branch not in branches and number not in numbers, 'ambiguous trusted admission source')
        branches.add(branch)
        numbers.add(number)
    pushes = policy.get('push_inventory_pins')
    events = policy.get('supported_events')
    require(isinstance(pushes, dict), 'invalid trusted push inventory registry')
    require(isinstance(events, list) and events and len(set(events)) == len(events)
            and all(item in ('pull_request', 'push') for item in events),
            'invalid supported producer events')
    run = event.get('workflow_run')
    require(isinstance(run, dict), 'missing producer event')
    kind = run.get('event')
    admitted = False
    if kind in events:
        branch = run.get('head_branch')
        if kind == 'push':
            admitted = isinstance(branch, str) and branch in pushes
        else:
            pulls = run.get('pull_requests', [])
            if pulls is None:
                pulls = []
            require(isinstance(pulls, list), 'invalid producer pull request collection')
            # Either known identity is enough for admission. A renamed branch,
            # forged identity or fork cannot turn an enrolled PR into a skip;
            # the full authenticated validator still rejects invalid sources.
            admitted = (isinstance(branch, str) and branch in branches) or any(
                isinstance(pull, dict) and type(pull.get('number')) is int
                and pull['number'] in numbers for pull in pulls)
    return {'mode': 'source-admission-only', 'admitted': admitted,
            'reason': 'enrolled-source-requires-validation' if admitted else 'source-not-enrolled',
            'consumer_sha': consumer_sha, 'source_validated': False,
            'submission_authorized': False, 'risk_accepted': False}


def resolve_push_source(run, policy, maintenance, default_branch):
    """Admit only a separately reviewed immutable branch/inventory tuple."""
    branch = run.get('head_branch', '')
    require(isinstance(branch, str) and re.fullmatch(r'[A-Za-z0-9_-]+(?:[./][A-Za-z0-9_-]+)*', branch),
            'invalid push source branch')
    pins = policy.get('push_inventory_pins', {})
    require(isinstance(pins, dict), 'invalid trusted push inventory registry')
    pin = pins.get(branch)
    require(isinstance(pin, dict) and set(pin) == {
        'source_commit', 'source_tree', 'manifests_digest', 'source_kind'},
        'push source has no reviewed inventory pin')
    require(pin.get('source_commit') == run['head_sha']
            and SHA.fullmatch(pin.get('source_tree', ''))
            and DIGEST.fullmatch(pin.get('manifests_digest', '')),
            'push source differs from reviewed inventory pin')
    kind = pin.get('source_kind')
    if kind == 'default':
        require(branch == default_branch, 'default push source is not the trusted default branch')
    elif kind == 'maintenance':
        require(isinstance(maintenance, dict) and maintenance.get('schema') == 1
                and isinstance(maintenance.get('groups'), dict), 'missing trusted maintenance registry')
        matches = [row for row in maintenance['groups'].values()
                   if isinstance(row, dict) and row.get('branch') == branch]
        require(len(matches) == 1 and matches[0].get('integrated_commit') == run['head_sha'],
                'push source is not the registered maintenance commit')
        require(branch != default_branch, 'maintenance push source cannot relabel the default branch')
    else:
        raise Rejected('unsupported push source kind')
    return dict(pin, branch=branch, event='push', ref='refs/heads/' + branch, pr=None)


def resolve_source(run, registry, policy, maintenance=None, default_branch=None):
    if run.get('event') == 'push':
        return resolve_push_source(run, policy, maintenance, default_branch)
    require(run.get('event') == 'pull_request', 'unregistered producer event')
    # The trusted on-disk selection is current; retained round-2 through round-9 registries
    # remain readable for historical data-only controls. No producer supplies
    # this registry or authorizes an older source pin.
    require(registry.get('schema') == 1 and type(registry.get('round')) is int
            and registry['round'] in (2, 3, 4, 5, 6, 7, 8, 9, 10),
            'unsupported trusted source registry')
    matches = []
    for group in registry.get('groups', {}).values():
        if group.get('source_commit') == run['head_sha'] and group.get('branch') == run['head_branch']:
            matches.append(group)
    require(len(matches) == 1, 'producer source is not uniquely registered')
    source = dict(matches[0])
    match = re.fullmatch(r'https://github\.com/' + re.escape(REPOSITORY) + r'/pull/([1-9][0-9]*)',
                         source.get('pull_request', ''))
    require(match is not None and SHA.fullmatch(source.get('source_tree', '')),
            'invalid trusted source registration')
    source['pr'] = int(match.group(1))
    pin = policy.get('inventory_pins', {}).get(str(source['pr']), {})
    require(pin.get('source_commit') == source['source_commit']
            and pin.get('source_tree') == source['source_tree']
            and DIGEST.fullmatch(pin.get('manifests_digest', '')), 'missing reviewed inventory pin')
    source['manifests_digest'] = pin['manifests_digest']
    source.update(event='pull_request', ref='refs/pull/' + str(source['pr']) + '/merge',
                  source_kind='pull-request')
    return source


def validate_pull(pull, source):
    require(pull.get('number') == source['pr'] and pull.get('state') == 'open',
            'registered pull request is not open')
    head = pull.get('head', {})
    require(head.get('sha') == source['source_commit'] and head.get('ref') == source['branch']
            and head.get('repo', {}).get('id') == REPOSITORY_ID
            and pull.get('base', {}).get('repo', {}).get('id') == REPOSITORY_ID,
            'pull request source changed or came from another repository')


def validate_current_source(api, source):
    if source['event'] == 'pull_request':
        validate_pull(api.get(BASE + '/pulls/' + str(source['pr'])), source)
        return
    # Branch names were bounded to plain Git path components in the trusted
    # registry resolution. The API origin and repository remain fixed.
    reference = api.get(BASE + '/git/ref/heads/' + source['branch'])
    require(reference.get('ref') == source['ref']
            and reference.get('object', {}).get('type') == 'commit'
            and reference.get('object', {}).get('sha') == source['source_commit'],
            'registered push branch changed or has the wrong ref identity')


def checkout_from_log(log):
    # Only checkout's exact command followed immediately by its SHA is accepted.
    matches = re.findall(r'^\S+ \[command\][^\r\n]*[/\\]git(?:\.exe)? log -1 --format=%H\r?\n'
                         r'\S+ ([0-9a-f]{40})\r?$', log, re.MULTILINE)
    require(len(matches) == 1, 'checkout log lacks one unambiguous source commit')
    return matches[0]


def validate_checkout(source, head, checkout, actual):
    require(actual == source['source_commit'],
            'dependency checkout is not the pinned product head')
    require(head.get('sha') == source['source_commit']
            and head.get('tree', {}).get('sha') == source['source_tree'], 'product commit tree mismatch')
    require(checkout.get('sha') == actual
            and checkout.get('tree', {}).get('sha') == source['source_tree'], 'actual checkout tree mismatch')


def select_job(jobs, run, policy):
    matches = [job for job in jobs if job.get('name') == policy['producer_job_name']]
    require(len(matches) == 1, 'missing or ambiguous dependency job')
    job = matches[0]
    positive_id(job.get('id'), 'invalid dependency job id')
    require(job.get('run_id') == run['id'] and job.get('run_attempt') == run['run_attempt']
            and job.get('status') == 'completed' and job.get('conclusion') == 'success',
            'dependency job did not succeed in this run attempt')
    # GitHub can project a retained successful job into a later attempt with a
    # new ID and run_attempt while preserving its original execution interval.
    # Only a producer that actually ran after this attempt began is current.
    require(utc_time(run.get('run_started_at')) <= utc_time(job.get('started_at'))
            <= utc_time(job.get('completed_at')),
            'dependency job did not execute in this run attempt')
    return job


def select_artifact(artifacts, run, job):
    started, completed = utc_time(job.get('started_at')), utc_time(job.get('completed_at'))
    require(started <= completed, 'dependency job interval is reversed')
    matches = []
    for item in artifacts:
        if not item.get('name', '').startswith('dependency-graph_'):
            continue
        created = utc_time(item.get('created_at'))
        # A run retains earlier artifacts after a producer rerun. Only creation
        # in this successful job's interval establishes attribution; updated_at
        # cannot promote a retained artifact. A later creation is not history.
        require(created <= completed, 'dependency artifact was created after this job attempt')
        if created >= started:
            matches.append(item)
    require(len(matches) == 1 and matches[0].get('name') == ARTIFACT_NAME,
            'missing or ambiguous dependency artifact')
    artifact = matches[0]
    positive_id(artifact.get('id'), 'invalid dependency artifact id')
    require(artifact.get('expired') is False and DIGEST.fullmatch(artifact.get('digest', '')),
            'artifact is expired or has no authenticated digest')
    require(type(artifact.get('size_in_bytes')) is int and 0 < artifact['size_in_bytes'] <= MAX_ARCHIVE,
            'artifact exceeds archive byte limit')
    attached = artifact.get('workflow_run', {})
    require(attached.get('id') == run['id'] and attached.get('head_sha') == run['head_sha']
            and attached.get('head_branch') == run['head_branch']
            and attached.get('repository_id') == REPOSITORY_ID
            and attached.get('head_repository_id') == REPOSITORY_ID, 'artifact run identity mismatch')
    require(utc_time(job['started_at']) <= utc_time(artifact['created_at'])
            <= utc_time(job['completed_at']), 'artifact was not created during this job attempt')
    return artifact


def unpack_snapshot(raw, artifact):
    require(len(raw) == artifact['size_in_bytes'] and digest(raw) == artifact['digest'],
            'artifact ZIP digest or size mismatch')
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            require(len(entries) == 1 and entries[0].filename == MEMBER_NAME,
                    'artifact must contain exactly the expected JSON member')
            entry = entries[0]
            mode = (entry.external_attr >> 16) & 0xffff
            require(not stat.S_ISLNK(mode) and not entry.is_dir() and not entry.flag_bits & 1,
                    'artifact member is not a plain unencrypted file')
            require(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    and 0 < entry.file_size <= MAX_SNAPSHOT, 'unsupported or oversized artifact member')
            with archive.open(entry) as stream:
                snapshot_raw = bounded_read(stream, MAX_SNAPSHOT)
            require(len(snapshot_raw) == entry.file_size, 'artifact member size mismatch')
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as error:
        raise Rejected('invalid dependency artifact ZIP') from error
    return snapshot_raw, parse_json(snapshot_raw)


def validate_snapshot_export(log, source, job, snapshot_raw):
    """Bind downloaded bytes to the current producer's checked external copy.

    These authenticated job-log observations are not an independent sandbox
    attestation. The producer account can still modify its tools and output.
    """
    require(isinstance(log, str) and len(log.encode('utf-8')) <= MAX_LOG,
            'producer log exceeds byte limit')
    boundaries, exports = [], []
    for index, line in enumerate(log.splitlines()):
        stamp, separator, text = line.partition(' ')
        if not separator:
            continue
        if text.startswith('{"actual_checkout_sha":'):
            boundaries.append((index, utc_time(stamp), parse_json(text.encode('utf-8'))))
        elif text.startswith('{"dependency_snapshot_export":'):
            exports.append((index, utc_time(stamp), parse_json(text.encode('utf-8'))))
    require(len(boundaries) == 2 and len(exports) == 1,
            'missing or ambiguous checked snapshot export observations')
    expected = {'source_sha': source['source_commit'], 'actual_checkout_sha': source['source_commit'],
                'source_tree': source['source_tree'], 'event_ref': source['ref']}
    keys = {*expected, 'snapshot_checked', 'source_file_count', 'source_manifest_sha256'}
    for checked, (_, _, boundary) in zip((False, True), boundaries):
        require(set(boundary) == keys and all(boundary[key] == value for key, value in expected.items())
                and boundary['snapshot_checked'] is checked
                and type(boundary['source_file_count']) is int and 0 < boundary['source_file_count'] <= 32768
                and isinstance(boundary['source_manifest_sha256'], str)
                and re.fullmatch(r'[0-9a-f]{64}', boundary['source_manifest_sha256']),
                'checked snapshot source boundary mismatch')
    require(boundaries[0][2]['source_manifest_sha256'] == boundaries[1][2]['source_manifest_sha256']
            and boundaries[0][2]['source_file_count'] == boundaries[1][2]['source_file_count'],
            'checked snapshot source boundary changed')
    export_index, stamp, outer = exports[0]
    require(boundaries[0][0] < boundaries[1][0] < export_index,
            'checked snapshot observations are out of log order')
    require(set(outer) == {'dependency_snapshot_export'}
            and isinstance(outer['dependency_snapshot_export'], dict),
            'unsupported checked snapshot export record')
    exported = outer['dependency_snapshot_export']
    required = {'schema', 'source_sha', 'source_tree', 'event_ref', 'source_manifest_sha256',
                'member', 'sha256', 'bytes'}
    optional = {'staging_cleanup_error', 'retained_staging_file'}
    require(set(exported) in (required, required | optional)
            and type(exported['schema']) is int and exported['schema'] == 1
            and all(exported[key] == expected[key] for key in ('source_sha', 'source_tree', 'event_ref'))
            and exported['source_manifest_sha256'] == boundaries[1][2]['source_manifest_sha256']
            and exported['member'] == MEMBER_NAME,
            'checked snapshot export source mismatch')
    require(type(exported['bytes']) is int and exported['bytes'] == len(snapshot_raw)
            and 0 < exported['bytes'] <= MAX_SNAPSHOT
            and exported['sha256'] == hashlib.sha256(snapshot_raw).hexdigest(),
            'downloaded snapshot differs from checked export bytes')
    if optional <= set(exported):
        require(isinstance(exported['staging_cleanup_error'], str)
                and re.fullmatch(r'[A-Za-z][A-Za-z0-9]*', exported['staging_cleanup_error'])
                and isinstance(exported['retained_staging_file'], str)
                and re.fullmatch(r'\.selected-artifact-[A-Za-z0-9_-]+\.tmp', exported['retained_staging_file']),
                'invalid checked snapshot staging observation')
    require(utc_time(job['started_at']) <= boundaries[0][1] <= boundaries[1][1]
            <= stamp <= utc_time(job['completed_at']),
            'checked snapshot observations are outside the producer interval')
    return exported


def validate_snapshot(snapshot, source, run, job):
    require(set(snapshot) == {'version', 'job', 'sha', 'ref', 'detector', 'manifests', 'scanned'}
            and type(snapshot['version']) is int and snapshot['version'] == 0,
            'unsupported snapshot schema')
    require(snapshot['sha'] == source['source_commit']
            and snapshot['ref'] == source['ref'],
            'snapshot source SHA or ref mismatch')
    require(snapshot['job'] == {'id': str(run['id']), 'correlator': 'ci-dependency-graph'}
            and snapshot['detector'] == DETECTOR, 'snapshot producer identity mismatch')
    require(utc_time(job['started_at']) <= utc_time(snapshot['scanned'])
            <= utc_time(job['completed_at']), 'snapshot time is outside producer job')
    manifests = snapshot['manifests']
    require(isinstance(manifests, dict) and 0 < len(manifests) <= 32, 'empty or excessive manifests')
    nodes = 0
    for key, manifest in manifests.items():
        require(isinstance(manifest, dict) and set(manifest) == {'name', 'file', 'resolved'}
                and manifest['name'] == key and manifest['file'] == {'source_location': 'settings.gradle'},
                'unsupported manifest schema')
        resolved = manifest['resolved']
        require(isinstance(resolved, dict) and resolved, 'empty manifest inventory')
        nodes += len(resolved)
        require(nodes <= 10000, 'excessive dependency inventory')
        for node_id, node in resolved.items():
            require(isinstance(node_id, str) and 0 < len(node_id) <= 1024 and isinstance(node, dict)
                    and set(node) in ({'package_url', 'relationship', 'dependencies'},
                                      {'package_url', 'relationship', 'dependencies', 'scope'}),
                    'unsupported dependency node schema')
            purl = node['package_url']
            require(isinstance(purl, str) and len(purl) <= 4096 and purl.isascii()
                    and re.fullmatch(r'pkg:maven/[A-Za-z0-9_.%+-]+/[A-Za-z0-9_.%+-]+@'
                                     r'[A-Za-z0-9_.%+~-]+(?:\?[A-Za-z0-9_.%=&:+/-]+)?', purl),
                    'dependency requires a supported versioned Maven package URL')
            require(node['relationship'] in ('direct', 'indirect')
                    and node.get('scope', 'runtime') in ('runtime', 'development'),
                    'invalid dependency relationship or scope')
            dependencies = node['dependencies']
            require(isinstance(dependencies, list) and len(dependencies) <= 10000
                    and all(isinstance(item, str) and item in resolved for item in dependencies)
                    and len(set(dependencies)) == len(dependencies), 'invalid dependency edges')
    require(inventory_digest(snapshot) == source['manifests_digest'],
            'complete inventory differs from reviewed source pin')
    return nodes


def validate_and_submit(api, event, environment, registry, policy, submit=False, maintenance=None):
    require(policy.get('schema') == 1, 'unsupported submission policy')
    if submit:
        require(policy.get('enabled') is True and policy.get('monitoring_coverage_approved') is True,
                'submission is inactive pending reviewed activation and monitoring coverage')
    consumer_sha = validate_context(event, environment)
    trigger_id = positive_id(event.get('workflow_run', {}).get('id'), 'invalid triggering run id')
    run = api.get(BASE + '/actions/runs/' + str(trigger_id))
    validate_run(run, event, policy)
    source = resolve_source(run, registry, policy, maintenance,
                            event.get('repository', {}).get('default_branch'))
    validate_current_source(api, source)
    jobs = api.collection(BASE + '/actions/runs/' + str(run['id']) + '/attempts/'
                          + str(run['run_attempt']) + '/jobs', 'jobs')
    job = select_job(jobs, run, policy)
    log = api.log(job['id'])
    actual = checkout_from_log(log)
    head = api.get(BASE + '/git/commits/' + source['source_commit'])
    checkout = head if actual == source['source_commit'] else api.get(BASE + '/git/commits/' + actual)
    validate_checkout(source, head, checkout, actual)
    artifacts = api.collection(BASE + '/actions/runs/' + str(run['id']) + '/artifacts', 'artifacts')
    artifact = select_artifact(artifacts, run, job)
    raw, snapshot = unpack_snapshot(api.archive(artifact['id']), artifact)
    # Current trusted registry selection requires the new checked-byte export.
    # Explicit retained round-2..7 registries keep their historical grammar;
    # no producer can select that local registry or relax this requirement.
    exported = (validate_snapshot_export(log, source, job, raw)
                 if registry.get('round') in (8, 9, 10) else None)
    nodes = validate_snapshot(snapshot, source, run, job)
    # Recheck mutable PR/branch state immediately before using the validated bytes.
    validate_current_source(api, source)
    # Read the run last: a rerun begun while rechecking the source must be observed.
    # This is an observation immediately before receipt creation, not an atomic
    # transaction with GitHub's later dependency-submission endpoint.
    current_run = api.get(BASE + '/actions/runs/' + str(trigger_id))
    validate_run(current_run, event, policy)
    receipt = {
        'mode': 'validate-only', 'repository': REPOSITORY, 'pull_request': source['pr'],
        'source_event': source['event'], 'source_ref': source['ref'], 'source_kind': source['source_kind'],
        'consumer_sha': consumer_sha, 'producer_run_id': run['id'], 'run_attempt': run['run_attempt'],
        'producer_run_started_at': run['run_started_at'], 'producer_job_id': job['id'],
        'producer_job_started_at': job['started_at'], 'producer_job_completed_at': job['completed_at'],
        'source_sha': source['source_commit'],
        'source_tree': source['source_tree'], 'actual_checkout_sha': actual,
        'checkout_tree': checkout['tree']['sha'], 'artifact_id': artifact['id'],
        'artifact_digest': artifact['digest'], 'snapshot_digest': digest(raw),
        'manifests_digest': inventory_digest(snapshot), 'nodes': nodes,
        'validated_at_utc': datetime.now(timezone.utc).isoformat(),
        'risk_accepted': False,
    }
    if exported is not None:
        receipt['checked_snapshot_export'] = exported
    if submit:
        # This is the same JSON byte string validated above, with no re-download.
        response = api.submit(raw)
        require(type(response.get('id')) is int and response['id'] > 0
                and response.get('result') == 'SUCCESS', 'dependency API did not confirm submission')
        receipt.update(mode='submitted', submission_id=response['id'])
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--submit', action='store_true', help='requires reviewed activation; default is validation only')
    mode.add_argument('--admission', action='store_true', help='select enrolled sources without network access')
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    policy = parse_json((root / POLICY_PATH).read_bytes())
    registry = parse_json((root / REGISTRY_PATH).read_bytes())
    maintenance = parse_json((root / MAINTENANCE_PATH).read_bytes())
    event_path = Path(os.environ['GITHUB_EVENT_PATH'])
    with event_path.open('rb') as stream:
        event = parse_json(bounded_read(stream, MAX_JSON))
    # Do not even construct a write-capable client before the independent policy gate.
    require(not args.submit or (policy.get('enabled') is True
            and policy.get('monitoring_coverage_approved') is True), 'submission policy is inactive')
    if args.admission:
        receipt = source_admission(event, os.environ, registry, policy)
    else:
        api = GitHubAPI(os.environ.get('GH_TOKEN', ''), allow_submit=args.submit)
        receipt = validate_and_submit(api, event, os.environ, registry, policy, submit=args.submit,
                                      maintenance=maintenance)
    receipt['validator_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    receipt['policy_sha256'] = hashlib.sha256((root / POLICY_PATH).read_bytes()).hexdigest()
    receipt['registry_sha256'] = hashlib.sha256((root / REGISTRY_PATH).read_bytes()).hexdigest()
    receipt['maintenance_registry_sha256'] = hashlib.sha256((root / MAINTENANCE_PATH).read_bytes()).hexdigest()
    args.receipt.write_text(json.dumps(receipt, indent=2) + '\n', encoding='ascii')
    if args.admission:
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='ascii') as stream:
            stream.write('admitted=' + str(receipt['admitted']).lower() + '\n')
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (Rejected, KeyError, TypeError, UnicodeError, OSError, zipfile.BadZipFile) as error:
        # Never echo artifact content, URLs, tokens, or response bodies on rejection.
        message = str(error) if isinstance(error, Rejected) else type(error).__name__
        print('Dependency snapshot rejected: ' + message, file=sys.stderr)
        sys.exit(1)
