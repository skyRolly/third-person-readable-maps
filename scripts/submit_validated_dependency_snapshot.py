#!/usr/bin/env python3
"""Validate a bounded dependency artifact and optionally submit its data.

The trusted writer never imports, checks out, extracts, or executes product
code. Production admission is restricted to explicit product push branches and
a reviewed generator policy. Offline and isolated-pilot observations cannot POST.
Acceptance by GitHub is not a claim of default-branch indexing or release safety.
"""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile

REPOSITORY = 'skyRolly/third-person-readable-maps'
REPOSITORY_ID = 1444647729
API = 'https://api.github.com/repos/' + REPOSITORY + '/'
WEB = 'https://github.com/' + REPOSITORY + '/'
PRODUCER_PATH = '.github/workflows/dependency-split-generate.yml'
PRODUCER_NAME = 'Generate dependency snapshot (read only)'
WRITER_PATH = '.github/workflows/dependency-split-submit.yml'
WRITER_STEP = 'Validate the completed run and data artifact, then submit only the snapshot'
WRITER_WORKFLOW_SHA256 = '42642e6e082bda27e521e0f394f181e01e5d1882e9f050753b8762d1b5002ff9'
MAX_WRITER_ATTEMPTS = 20
SMOKE_PATH = '.github/workflows/round29-dependency-split.yml'
SMOKE_BRANCH = 'verification/round29-dependency-split'
BRANCHES = frozenset(('mc/26.3', 'fix/maintenance-26.3-verifier-safety'))
MAINTENANCE_BRANCHES = frozenset((
    'mc/1.21.11', 'fix/maintenance-1.21.11-verifier-safety',
    'mc/26.1-26.2', 'fix/maintenance-26.1-26.2-verifier-safety',
))
EXACT_263_WORKFLOW_SUCCESSORS = frozenset((
    ('refs/heads/mc/26.3', '9101a822d24ac797e24a63c94c885730c2751864',
     '8702379573d133fc25a38400962943e75fe7950f',
     '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
     '61d72b744d1c035d52176210600e7ab526684e0a9da0478bfc3d0756084d8875'),
    ('refs/heads/mc/26.3', None, 'cc91b5bd73fe34f694a4aa4806acf372fd05b190',
     '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
     '9cdc0911ef6c49dc5b3d6702ce5446b8f836711b3843318d9a15943f723bc591'),
    ('refs/heads/mc/26.3', None, '27e1e9d982e1da4d292abb7567e8e83228ad7ad8',
     '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
     '9cdc0911ef6c49dc5b3d6702ce5446b8f836711b3843318d9a15943f723bc591'),
    ('refs/heads/mc/26.3', None, 'aa72611fe7607c321ab851a3db5e7a14e1bbb4fb',
     '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
     '9cdc0911ef6c49dc5b3d6702ce5446b8f836711b3843318d9a15943f723bc591'),
    ('refs/heads/mc/26.3', None, '5feb175a535da2562096fa36b6c00574ef9a4356',
     '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
     '9cdc0911ef6c49dc5b3d6702ce5446b8f836711b3843318d9a15943f723bc591'),
    ('refs/heads/mc/26.3', None, '880dd0964470139ac2405c7819a13805a2177381',
     '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
     '9cdc0911ef6c49dc5b3d6702ce5446b8f836711b3843318d9a15943f723bc591'),
    ('refs/heads/mc/26.3', None, 'ae51c60a6828970f06e2a2cdea5571111add11a2',
     '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
     '9cdc0911ef6c49dc5b3d6702ce5446b8f836711b3843318d9a15943f723bc591'),
    ('refs/heads/mc/26.3', None, '801814e350dd02c1e0776d58448da2bab4d21c95',
     '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
     '9cdc0911ef6c49dc5b3d6702ce5446b8f836711b3843318d9a15943f723bc591'),
    ('refs/heads/mc/26.3', None, 'd58950d710dfed43c66a8a426246541a78310974',
     '2c53dcfe424a1447ea8c0639f19a313b5a6f4f6178e2fb744f9da883b7e8c665',
     '9cdc0911ef6c49dc5b3d6702ce5446b8f836711b3843318d9a15943f723bc591'),
))
# Each bounded proposal retains previous sources and adds only exact reviewed
# identities. Other policies retain the existing twenty-source bound.
WRAPPER_TRANSITION_POLICY_SHA256 = '7743764c38ade431a05f71f2c074a799dcfc03527cef0b1e364f4c845cc99866'
RUNTIME_HOME_TRANSITION_POLICY_SHA256 = '7427687a2f569f149f384eb09c84e054a72c519465518e504d3770f9fd2fd73e'
STAGED_263_TRANSITION_POLICY_SHA256 = '3bb578093868a0d1e593f445387eabd49e82084043de11c408211196f468b0c7'
STAGED_CLEANUP_POLICY_SHA256 = 'd4071462386f72d398e93cdd88a8f6567fd50bce8c64f68d2139ac838fea9431'
COORDINATED_CLEANUP_POLICY_SHA256 = 'f7b107c68d6a23a27918e5287d50324810ee1b16832bb29ed982b8c50a5acd52'
FINAL_MAINTENANCE_SYNC_POLICY_SHA256 = 'f91de3f8f1e08f6532cdc61ede06282902d583a31ea7d4a1389c33043d0adc1d'
WINDOWS_FIXTURE_LF_POLICY_SHA256 = 'fdae1f3894196a86884d08e7f4df70251ee81716c349313abe3cc69521dddefc'
PYTHON39_FIXTURE_POLICY_SHA256 = '8e3d935288b5ab17ce81c5e21106f05fbbbcb3aba16f9164fb04352f1202f584'
PINNED_ACTIONS_POLICY_SHA256 = '6a2c20419be974c1cb4f3dc9876d1ddb2a02278b97e26e47f07309ef5252d024'
FULL_CI_263_POLICY_SHA256 = 'ea14f34a3739fa73a015072b8f187516b4cfe84bff6711b76078d10fdddc7680'
MAINTENANCE_PR_EDITS_SHA256 = '8af594eb80bcf48230819718b8ec32ae7423ecb4b65b9e64dae8d5684d79cdc9'
MAP_BACKING_POLICY_SHA256 = 'ba2a8e19ba27e1606acb9d42be12cee482721f76d63eb9d3f00a166ac6abfc77'
MAP_RANGE_POLICY_SHA256 = '315a4992f8542f7a70c118a201130e3f9c0863243526ebdf096b17420bb309d0'
LARGE_POLICY_DIGESTS = {24: WRAPPER_TRANSITION_POLICY_SHA256,
                        28: RUNTIME_HOME_TRANSITION_POLICY_SHA256,
                        29: STAGED_263_TRANSITION_POLICY_SHA256,
                        33: STAGED_CLEANUP_POLICY_SHA256,
                        34: COORDINATED_CLEANUP_POLICY_SHA256,
                        38: FINAL_MAINTENANCE_SYNC_POLICY_SHA256,
                        42: WINDOWS_FIXTURE_LF_POLICY_SHA256,
                        45: PYTHON39_FIXTURE_POLICY_SHA256,
                        48: PINNED_ACTIONS_POLICY_SHA256,
                        49: FULL_CI_263_POLICY_SHA256,
                        51: MAINTENANCE_PR_EDITS_SHA256,
                        54: MAP_BACKING_POLICY_SHA256,
                        56: MAP_RANGE_POLICY_SHA256}
SHA = re.compile(r'[0-9a-f]{40}')
SHA256 = re.compile(r'[0-9a-f]{64}')
MAX_ARCHIVE = 4 * 1024 * 1024
MAX_SNAPSHOT = 8 * 1024 * 1024
MAX_METADATA = 256 * 1024
MAX_API_JSON = 8 * 1024 * 1024
MAX_RECEIPT_JSON = ((MAX_ARCHIVE + 2) // 3) * 4 + 2 * MAX_METADATA
MAX_RECEIPT_ARCHIVE = MAX_RECEIPT_JSON + 64 * 1024
PROVENANCE_KEYS = frozenset((
    'schema', 'mode', 'repository', 'run_id', 'run_attempt', 'event',
    'controller_commit', 'source_commit', 'source_ref', 'source_tree',
    'source_before_sha256', 'source_after_sha256', 'source_files',
    'snapshot_sha256'))


class Refusal(ValueError):
    """A refusal with a fixed, non-sensitive diagnostic."""


class SubmissionStatusRefusal(Refusal):
    """The server returned a non-created response to a submission."""
    def __init__(self, status):
        super().__init__('snapshot submission was not created')
        self.status = status


class SubmissionOutcomeUnknown(RuntimeError):
    """The submission was attempted but its acceptance is not confirmed."""


class SubmissionReceiptUnconfirmed(RuntimeError):
    """GitHub accepted the submission but receipt persistence is uncertain."""


class SubmissionReportInterrupted(RuntimeError):
    """GitHub accepted the submission and receipt, but final output failed."""


def warn_interruption(message):
    try:
        print(message, file=sys.stderr)
    except Exception:
        pass


def safe_error_category(error):
    name = type(error).__name__
    if re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,63}', name) is None:
        name = 'Exception'
    if isinstance(error, HTTPError) and type(error.code) is int and 100 <= error.code <= 599:
        return name + ' HTTP ' + str(error.code)
    if isinstance(error, SubmissionStatusRefusal) and type(error.status) is int and 100 <= error.status <= 599:
        return name + ' HTTP ' + str(error.status)
    return name


def require(condition, message):
    if not condition:
        raise Refusal(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON object key')
        result[key] = value
    return result


def invalid_constant(_):
    raise Refusal('non-finite JSON number')


def bounded_json(raw, limit=MAX_METADATA, *, max_string=8192):
    require(len(raw) <= limit, 'JSON exceeds byte limit')
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs,
                       parse_constant=invalid_constant)
    require(isinstance(value, dict), 'JSON root must be an object')
    pending = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        require(count <= 200000 and depth <= 32, 'JSON structure exceeds limit')
        if isinstance(item, dict):
            for key, child in item.items():
                text_value(key, 4096)
                pending.append((child, depth + 1))
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
        elif isinstance(item, str):
            require(len(item) <= max_string, 'JSON string exceeds limit')
        elif isinstance(item, float):
            require(math.isfinite(item), 'non-finite JSON number')
    return value


def read_json(path, limit=MAX_METADATA):
    with Path(path).open('rb') as stream:
        return bounded_json(stream.read(limit + 1), limit)


def text_value(value, limit=1024, *, empty=False):
    require(isinstance(value, str) and len(value) <= limit and
            (empty or bool(value)) and not any(ord(c) < 32 or ord(c) == 127 for c in value),
            'invalid bounded text field')


def keys(value, required, optional=()):
    require(isinstance(value, dict) and set(required) <= value.keys() and
            value.keys() <= set(required) | set(optional), 'unexpected object schema')


def positive_int(value):
    return type(value) is int and value > 0


def sha(value, expression=SHA):
    return isinstance(value, str) and expression.fullmatch(value) is not None


def timestamp(value):
    text_value(value, 64)
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(result.tzinfo is not None, 'timestamp requires a timezone')
    return result.astimezone(timezone.utc)


def relative_path(value):
    text_value(value, 512)
    path = PurePosixPath(value)
    require(not value.startswith('/') and '\\' not in value and
            str(path) == value and all(p not in ('', '.', '..', '.git') for p in path.parts),
            'invalid repository-relative data path')


def artifact_name(run_id, attempt, branch=None):
    prefix = 'maintenance' if branch in MAINTENANCE_BRANCHES else 'pr94'
    return f'{prefix}-dependency-snapshot-{run_id}-{attempt}'


def correlator(ref):
    branch = ref.removeprefix('refs/heads/')
    prefix = 'maintenance' if branch in MAINTENANCE_BRANCHES else 'pr94'
    return prefix + '-dependency-split-' + branch.replace('/', '_')


def validate_policy(policy):
    keys(policy, ('schema', 'workflow_path', 'workflow_name', 'files'), ('exact_sources',))
    require(policy['schema'] in (1, 2) and type(policy['schema']) is int and
            policy['workflow_path'] == PRODUCER_PATH and
            policy['workflow_name'] == PRODUCER_NAME, 'unexpected trusted producer policy')
    require(('exact_sources' in policy) == (policy['schema'] == 2),
            'trusted producer policy version differs')
    files = policy['files']
    require(isinstance(files, dict) and 2 <= len(files) <= 8 and
            PRODUCER_PATH in files and 'scripts/generate_dependency_snapshot.py' in files,
            'producer policy must pin the workflow and control helper')
    for name, value in files.items():
        relative_path(name)
        require(sha(value, SHA256), 'invalid reviewed producer digest')
    if policy['schema'] == 2:
        sources = policy['exact_sources']
        require(isinstance(sources, list), 'invalid exact producer sources')
        require(1 <= len(sources) <= 20 or len(sources) in LARGE_POLICY_DIGESTS,
                'invalid exact producer sources')
        identities = set()
        for source in sources:
            keys(source, ('ref', 'tree', 'files'), ('commit',))
            require(isinstance(source['ref'], str) and
                    source['ref'] in {'refs/heads/' + branch for branch in BRANCHES | MAINTENANCE_BRANCHES} and
                    sha(source['tree']) and source['tree'] != '0' * 40,
                    'invalid exact producer source identity')
            if 'commit' in source:
                require(sha(source['commit']) and source['commit'] != '0' * 40,
                        'invalid exact producer commit')
            if source['ref'].startswith('refs/heads/fix/maintenance-'):
                require('commit' in source, 'candidate producer requires an exact commit')
            identity = (source['ref'], source['tree'])
            require(identity not in identities, 'duplicate exact producer source')
            identities.add(identity)
            alternate = source['files']
            require(isinstance(alternate, dict) and alternate.keys() == files.keys() and
                    all(sha(value, SHA256) for value in alternate.values()) and
                    (source['ref'].removeprefix('refs/heads/') in MAINTENANCE_BRANCHES or
                     alternate[PRODUCER_PATH] == files[PRODUCER_PATH] or
                     (source['ref'], source.get('commit'), source['tree'], alternate[PRODUCER_PATH],
                      alternate['scripts/generate_dependency_snapshot.py']) in EXACT_263_WORKFLOW_SUCCESSORS),
                    'invalid exact producer control digests')
        expected = LARGE_POLICY_DIGESTS.get(len(sources))
        if expected is not None:
            try:
                encoded = json.dumps(policy, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True, allow_nan=False).encode('ascii')
            except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError) as error:
                raise Refusal('invalid exact producer sources') from error
            require(digest(encoded) == expected,
                    'invalid exact producer sources')


def selected_policy_files(policy, provenance):
    """Keep the original producer policy and admit only listed exact successors."""
    for source in policy.get('exact_sources', ()):
        if (source['ref'] == provenance['source_ref'] and
                source['tree'] == provenance['source_tree'] and
                ('commit' not in source or source['commit'] == provenance['source_commit'])):
            return source['files']
    require(provenance['source_ref'].removeprefix('refs/heads/') not in MAINTENANCE_BRANCHES,
            'maintenance producer is not an exact reviewed source')
    return policy['files']


def validate_run(run, attempt, *, smoke=False):
    require(positive_int(attempt) and positive_int(run.get('id')) and
            run.get('run_attempt') == attempt and type(run['run_attempt']) is int,
            'source run attempt differs')
    for field in ('repository', 'head_repository'):
        repo = run.get(field, {})
        require(repo.get('full_name') == REPOSITORY and repo.get('id') == REPOSITORY_ID,
                'source run repository differs')
    require(run.get('event') == 'push' and run.get('status') == 'completed' and
            run.get('conclusion') == 'success', 'source must be a successful completed push')
    require(sha(run.get('head_sha')) and run['head_sha'] != '0' * 40 and
            positive_int(run.get('workflow_id')), 'invalid source run identity')
    expected_path = SMOKE_PATH if smoke else PRODUCER_PATH
    allowed = (SMOKE_BRANCH,) if smoke else BRANCHES | MAINTENANCE_BRANCHES
    head_branch, path = run.get('head_branch'), run.get('path')
    require(isinstance(head_branch, str) and head_branch in allowed and
            isinstance(path, str) and path in (
                expected_path, f'{expected_path}@{head_branch}',
                f'{expected_path}@refs/heads/{head_branch}'),
            'source workflow path or branch is not admitted')
    if not smoke:
        require(run.get('name') == PRODUCER_NAME, 'source workflow name differs')
    require(run.get('html_url') == WEB + 'actions/runs/' + str(run['id']),
            'source run URL differs')
    start, end = timestamp(run['run_started_at']), timestamp(run['updated_at'])
    require(start <= end, 'source run timestamps are reversed')
    return start, end


def read_source_run(api, run_id, attempt, *, historical=False):
    """Bind receipt recovery to the original attempt, not the latest rerun."""
    require(positive_int(run_id) and positive_int(attempt), 'invalid source run identity')
    path = f'actions/runs/{run_id}'
    run = api.get(path + f'/attempts/{attempt}' if historical else path)
    require(run.get('id') == run_id, 'GitHub returned another source run')
    validate_run(run, attempt)
    if historical:
        latest = api.get(path)
        fields = ('id', 'workflow_id', 'head_sha', 'head_branch', 'event', 'path', 'name', 'html_url')
        require(all(latest.get(field) == run.get(field) for field in fields) and
                positive_int(latest.get('run_attempt')) and latest['run_attempt'] >= attempt and
                all(isinstance(latest.get(field), dict) and
                    latest[field].get('id') == run[field].get('id') and
                    latest[field].get('full_name') == run[field].get('full_name')
                    for field in ('repository', 'head_repository')),
                'historical source run identity differs from the current run')
    return run


def validate_snapshot(snapshot, provenance, run, start, end):
    keys(snapshot, ('version', 'job', 'sha', 'ref', 'detector', 'manifests', 'scanned'),
         ('metadata',))
    require(type(snapshot['version']) is int and snapshot['version'] == 0,
            'unsupported dependency snapshot schema')
    require(snapshot['sha'] == provenance['source_commit'] and
            snapshot['ref'] == provenance['source_ref'], 'snapshot source identity differs')
    job = snapshot['job']
    keys(job, ('id', 'correlator'), ('html_url',))
    require(job['id'] == str(run['id']) and job['correlator'] == correlator(snapshot['ref']),
            'snapshot job identity differs')
    if 'html_url' in job:
        require(job['html_url'] == run['html_url'], 'snapshot job URL differs')
    detector = snapshot['detector']
    keys(detector, ('name', 'version', 'url'))
    require(detector['name'] == 'GitHub Dependency Graph Gradle Plugin' and
            detector['url'] == 'https://github.com/gradle/github-dependency-graph-gradle-plugin',
            'snapshot detector differs')
    text_value(detector['version'], 64)
    scanned = timestamp(snapshot['scanned'])
    require(start - timedelta(minutes=5) <= scanned <= end + timedelta(minutes=5),
            'snapshot is outside its producer run time window')
    metadata = [snapshot.get('metadata', {})]
    manifests = snapshot['manifests']
    require(isinstance(manifests, dict) and 1 <= len(manifests) <= 8,
            'snapshot manifest collection is empty or oversized')
    total, edges = 0, 0
    for name, manifest in manifests.items():
        text_value(name, 512)
        keys(manifest, ('name', 'resolved'), ('file', 'metadata'))
        require(manifest['name'] == name, 'manifest name differs from its key')
        metadata.append(manifest.get('metadata', {}))
        if 'file' in manifest:
            keys(manifest['file'], ('source_location',))
            relative_path(manifest['file']['source_location'])
        resolved = manifest['resolved']
        require(isinstance(resolved, dict) and bool(resolved), 'manifest has no dependency records')
        total += len(resolved)
        require(total <= 20000, 'snapshot has too many dependencies')
        for key, dependency in resolved.items():
            text_value(key, 2048)
            keys(dependency, ('package_url',), ('relationship', 'scope', 'dependencies', 'metadata'))
            purl = dependency['package_url']
            text_value(purl, 4096)
            require(re.fullmatch(r'pkg:maven/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[^?#\s]+(?:\?[^#\s]+)?', purl),
                    'expected a versioned Maven package URL')
            if 'relationship' in dependency:
                require(dependency['relationship'] in ('direct', 'indirect'), 'invalid dependency relationship')
            if 'scope' in dependency:
                require(dependency['scope'] in ('runtime', 'development'), 'invalid dependency scope')
            children = dependency.get('dependencies', [])
            require(isinstance(children, list) and all(isinstance(v, str) for v in children) and
                    len(children) == len(set(children)), 'invalid dependency edge list')
            edges += len(children)
            require(edges <= 100000 and all(child in resolved for child in children),
                    'dependency edges exceed bounds or reference absent records')
            metadata.append(dependency.get('metadata', {}))
    for item in metadata:
        require(isinstance(item, dict) and len(item) <= 8 and
                all(v is None or type(v) in (str, int, float, bool) for v in item.values()),
                'invalid snapshot scalar metadata')
    return {'manifests': len(manifests), 'dependencies': total, 'edges': edges}


def validate_bundle(raw, run, artifact, attempt, policy, *, smoke_source=None):
    validate_policy(policy)
    start, end = validate_run(run, attempt, smoke=smoke_source is not None)
    require(len(raw) <= MAX_ARCHIVE and positive_int(artifact.get('id')) and
            artifact.get('size_in_bytes') == len(raw) and artifact.get('expired') is False,
            'artifact size, ID or expiration is invalid')
    require(artifact.get('name') == artifact_name(run['id'], attempt, run['head_branch']) and
            artifact.get('digest') == 'sha256:' + digest(raw), 'artifact name or digest differs')
    binding = artifact.get('workflow_run', {})
    require(isinstance(binding, dict) and binding.get('id') == run['id'] and
            binding.get('head_sha') == run['head_sha'] and
            binding.get('head_branch') == run['head_branch'] and
            binding.get('repository_id') == REPOSITORY_ID and
            binding.get('head_repository_id') == REPOSITORY_ID, 'artifact source run differs')
    created = timestamp(artifact['created_at'])
    require(start - timedelta(minutes=5) <= created <= end + timedelta(minutes=5),
            'artifact is outside its source run time window')
    payloads = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        require(len(entries) == 2 and {x.filename for x in entries} ==
                {'snapshot.json', 'provenance.json'}, 'unexpected dependency artifact entries')
        for entry in entries:
            limit = MAX_SNAPSHOT if entry.filename == 'snapshot.json' else MAX_METADATA
            mode = entry.external_attr >> 16
            require(not entry.is_dir() and not entry.flag_bits & 1 and
                    (stat.S_IFMT(mode) in (0, stat.S_IFREG)) and
                    entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and
                    0 < entry.file_size <= limit, 'unsupported or oversized artifact entry')
            with archive.open(entry) as stream:
                data = stream.read(limit + 1)
                require(len(data) == entry.file_size and len(data) <= limit and not stream.read(1),
                        'artifact entry bytes differ')
            payloads[entry.filename] = data
    provenance = bounded_json(payloads['provenance.json'])
    require(set(provenance) == PROVENANCE_KEYS, 'unexpected provenance schema')
    require(provenance['schema'] == 1 and type(provenance['schema']) is int and
            provenance['repository'] == REPOSITORY and provenance['run_id'] == run['id'] and
            type(provenance['run_id']) is int and provenance['run_attempt'] == attempt and
            type(provenance['run_attempt']) is int and provenance['event'] == 'push' and
            provenance['controller_commit'] == run['head_sha'], 'provenance run identity differs')
    require(sha(provenance['source_commit']) and sha(provenance['source_tree']) and
            sha(provenance['source_before_sha256'], SHA256) and
            provenance['source_before_sha256'] == provenance['source_after_sha256'] and
            positive_int(provenance['source_files']) and provenance['source_files'] <= 32768,
            'source boundary observations are incomplete or differ')
    if smoke_source is None:
        require(provenance['mode'] == 'product-push' and
                provenance['source_commit'] == run['head_sha'] and
                provenance['source_ref'] == 'refs/heads/' + run['head_branch'],
                'product source does not match the actual push')
        if run['head_branch'] in MAINTENANCE_BRANCHES:
            selected_policy_files(policy, provenance)
    else:
        expected_sha, expected_ref = smoke_source
        require(sha(expected_sha) and expected_ref == 'refs/heads/round28-pr94-candidate' and
                provenance['mode'] == 'isolated-pilot' and
                provenance['source_commit'] == expected_sha and
                provenance['source_ref'] == expected_ref, 'isolated pilot source differs')
    require(provenance['snapshot_sha256'] == digest(payloads['snapshot.json']),
            'snapshot bytes differ from provenance')
    snapshot = bounded_json(payloads['snapshot.json'], MAX_SNAPSHOT)
    counts = validate_snapshot(snapshot, provenance, run, start, end)
    return payloads['snapshot.json'], provenance, counts


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class GitHub:
    """Only fixed repository API paths get Authorization; storage gets none."""
    def __init__(self, token):
        require(bool(token), 'GH_TOKEN is required for live GitHub metadata')
        self.token = token
        self.opener = build_opener(NoRedirect())

    def request(self, method, path, body=None):
        require(not path.startswith('/') and '://' not in path, 'invalid internal API path')
        headers = {'Authorization': 'Bearer ' + self.token,
                   'Accept': 'application/vnd.github+json',
                   'X-GitHub-Api-Version': '2022-11-28',
                   'User-Agent': 'tprm-data-only-dependency-writer'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        return self.opener.open(Request(API + path, data=body, method=method, headers=headers), timeout=30)

    def get(self, path):
        with self.request('GET', path) as response:
            return bounded_json(response.read(MAX_API_JSON + 1), MAX_API_JSON,
                                max_string=MAX_METADATA * 2)

    def download(self, artifact_id, *, limit=MAX_ARCHIVE):
        require(positive_int(artifact_id), 'invalid artifact ID')
        require(limit in (MAX_ARCHIVE, MAX_RECEIPT_ARCHIVE), 'invalid artifact byte limit')
        try:
            response = self.request('GET', f'actions/artifacts/{artifact_id}/zip')
        except HTTPError as error:
            if error.code in (404, 410):
                error.close()
                raise
            try:
                require(error.code == 302, 'artifact download did not return its expected redirect')
                location = (error.headers or {}).get('Location', '')
            finally:
                error.close()
            parsed = urlsplit(location)
            require(parsed.scheme == 'https' and parsed.hostname and not parsed.username and
                    not parsed.password and not parsed.fragment and parsed.port in (None, 443),
                    'artifact download redirect is invalid')
            # The Location comes only from the authenticated fixed GitHub API.
            # A separate request does not forward its Authorization header.
            response = self.opener.open(Request(location, headers={
                'User-Agent': 'tprm-data-only-dependency-writer'}), timeout=30)
        else:
            response.close()
            raise Refusal('artifact download did not return its expected redirect')
        with response:
            raw = response.read(limit + 1)
        require(len(raw) <= limit, 'artifact ZIP exceeds byte limit')
        return raw

    def submit(self, raw):
        with self.request('POST', 'dependency-graph/snapshots', raw) as response:
            if response.status != 201:
                raise SubmissionStatusRefusal(response.status)
            result = bounded_json(response.read(MAX_METADATA + 1))
        require(result.get('result') in ('SUCCESS', 'ACCEPTED'), 'snapshot submission was not accepted')
        return result


def live_source_checks(api, run, provenance, policy):
    commit = api.get('git/commits/' + provenance['source_commit'])
    require(commit.get('sha') == provenance['source_commit'] and
            commit.get('tree', {}).get('sha') == provenance['source_tree'],
            'product commit tree differs')
    checked = []
    for path, expected in sorted(selected_policy_files(policy, provenance).items()):
        response = api.get('contents/' + quote(path, safe='/') + '?ref=' + run['head_sha'])
        require(response.get('type') == 'file' and response.get('encoding') == 'base64' and
                response.get('path') == path and type(response.get('size')) is int and
                0 < response['size'] <= MAX_METADATA, 'producer control file metadata differs')
        encoded = response.get('content')
        require(isinstance(encoded, str) and len(encoded) <= MAX_METADATA * 2,
                'producer control file exceeds byte limit')
        data = base64.b64decode(encoded.replace('\n', ''), validate=True)
        require(len(data) == response['size'] and digest(data) == expected,
                'product producer control file is not the reviewed version')
        checked.append({'path': path, 'sha256': expected})
    return checked


def current_branch_check(api, run, provenance):
    head = api.get('git/ref/heads/' + quote(run['head_branch'], safe=''))
    require(head.get('ref') == provenance['source_ref'] and
            head.get('object', {}).get('type') == 'commit' and
            head['object'].get('sha') == provenance['source_commit'],
            'product branch moved after this producer run')


def validate_writer_retry(api, writer_run):
    run_id, attempt, head = writer_run
    require(positive_int(run_id) and positive_int(attempt) and attempt > 1 and
            sha(head) and head != '0' * 40, 'invalid writer retry identity')
    run = api.get(f'actions/runs/{run_id}')
    require(positive_int(run.get('id')) and run['id'] == run_id and
            positive_int(run.get('run_attempt')) and run['run_attempt'] == attempt and
            attempt > 1 and run.get('head_sha') == head and run.get('event') == 'workflow_run' and
            run.get('path') in (WRITER_PATH, WRITER_PATH + '@main', WRITER_PATH + '@refs/heads/main') and
            run.get('head_branch') == 'main' and all(
                run.get(field, {}).get('id') == REPOSITORY_ID and
                run.get(field, {}).get('full_name') == REPOSITORY
                for field in ('repository', 'head_repository')), 'writer retry identity differs')
    return run


def retained_producer(artifact, raw):
    fields = ('id', 'name', 'size_in_bytes', 'digest', 'expired', 'created_at', 'workflow_run')
    require(isinstance(artifact, dict) and all(field in artifact for field in fields) and
            isinstance(artifact['workflow_run'], dict), 'producer artifact metadata is incomplete')
    binding = ('id', 'head_sha', 'head_branch', 'repository_id', 'head_repository_id')
    require(all(field in artifact['workflow_run'] for field in binding),
            'producer artifact binding is incomplete')
    saved = {field: artifact[field] for field in fields if field != 'workflow_run'}
    saved['workflow_run'] = {field: artifact['workflow_run'][field] for field in binding}
    require(len(raw) <= MAX_ARCHIVE, 'producer archive exceeds byte limit')
    return {'artifact': saved, 'archive_base64': base64.b64encode(raw).decode('ascii')}


def unpack_retained_producer(receipt):
    saved = receipt.get('retained_producer')
    keys(saved, ('artifact', 'archive_base64'))
    encoded = saved['archive_base64']
    require(isinstance(encoded, str) and len(encoded) <= ((MAX_ARCHIVE + 2) // 3) * 4,
            'retained producer archive exceeds byte limit')
    raw = base64.b64decode(encoded, validate=True)
    require(retained_producer(saved['artifact'], raw) == saved,
            'retained producer archive metadata differs')
    return saved['artifact'], raw


def read_prior_receipt(api, source_run_id, source_attempt, writer_run, *, allow_missing=False):
    """Read an immutable receipt artifact belonging to the trusted writer run."""
    run_id, _, head = writer_run
    validate_writer_retry(api, writer_run)
    # The exact trusted workflow requires successful read-only admission
    # before producing a submission receipt. Confirm that contract on retries.
    verify_writer_workflow(api, head)
    listed = api.get(f'actions/runs/{run_id}/artifacts?per_page=100')
    items = listed.get('artifacts')
    require(isinstance(items, list) and type(listed.get('total_count')) is int and
            len(items) == listed['total_count'] <= 100 and all(isinstance(a, dict) for a in items),
            'writer receipt artifact list is incomplete')
    name = f'dependency-submission-receipt-{source_run_id}-{source_attempt}'
    matches = [a for a in items if a.get('name') == name]
    if not matches and allow_missing:
        return None
    require(len(matches) == 1, 'prior acceptance receipt unavailable; reconcile without another POST')
    artifact = matches[0]
    binding = artifact.get('workflow_run', {})
    require(positive_int(artifact.get('id')) and artifact.get('expired') is False and
            binding.get('id') == run_id and binding.get('head_sha') == head and
            binding.get('head_branch') == 'main' and binding.get('repository_id') == REPOSITORY_ID and
            binding.get('head_repository_id') == REPOSITORY_ID, 'writer receipt artifact identity differs')
    raw = api.download(artifact['id'], limit=MAX_RECEIPT_ARCHIVE)
    require(len(raw) == artifact.get('size_in_bytes') and len(raw) <= MAX_RECEIPT_ARCHIVE and
            artifact.get('digest') == 'sha256:' + digest(raw), 'writer receipt artifact digest differs')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        require(len(entries) == 1, 'unexpected writer receipt ZIP entries')
        entry = entries[0]
        require(entry.filename == 'dependency-submission-receipt.json' and
                not entry.flag_bits & 1 and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG) and
                entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and
                0 < entry.file_size <= MAX_RECEIPT_JSON, 'invalid writer receipt ZIP entry')
        with archive.open(entry) as stream:
            content = stream.read(MAX_RECEIPT_JSON + 1)
            require(len(content) == entry.file_size and not stream.read(1), 'writer receipt bytes differ')
            receipt = bounded_json(content, MAX_RECEIPT_JSON, max_string=MAX_RECEIPT_JSON)
    # The larger string allowance is only for the bounded retained archive.
    ordinary = dict(receipt)
    ordinary.pop('retained_producer', None)
    bounded_json(json.dumps(ordinary, sort_keys=True).encode('utf-8'))
    return receipt


def check_prior_receipt(receipt, expected, *, retained=None):
    response = receipt.get('submission_response')
    require(isinstance(response, dict) and positive_int(response.get('id')) and
            response.get('result') in ('SUCCESS', 'ACCEPTED'), 'prior receipt does not confirm acceptance')
    expected = dict(expected, submitted=True, submission_response=response)
    if 'retained_producer' in receipt:
        require(retained is not None and receipt['retained_producer'] == retained,
                'retained producer archive differs from verified source')
        expected['retained_producer'] = retained
    require(json.dumps(receipt, sort_keys=True) == json.dumps(expected, sort_keys=True),
            'prior receipt does not match the validated source')
    return receipt


def recover_submission(api, expected, writer_run, *, allow_missing=False, retained=None):
    """Recover an accepted receipt from this trusted workflow run, never POST."""
    receipt = read_prior_receipt(api, expected['source_run_id'], expected['source_run_attempt'],
                                 writer_run, allow_missing=allow_missing)
    if receipt is None:
        return None
    return check_prior_receipt(receipt, expected, retained=retained)


def writer_control_bytes(api, head, path):
    control = api.get('contents/' + quote(path, safe='/') + '?ref=' + head)
    require(control.get('type') == 'file' and control.get('encoding') == 'base64' and
            control.get('path') == path and type(control.get('size')) is int and
            0 < control['size'] <= MAX_METADATA, 'writer workflow metadata differs')
    encoded = control.get('content')
    require(isinstance(encoded, str) and len(encoded) <= MAX_METADATA * 2,
            'writer workflow exceeds byte limit')
    raw = base64.b64decode(encoded.replace('\n', ''), validate=True)
    require(len(raw) == control['size'], 'writer control bytes differ')
    return raw


def verify_writer_workflow(api, head):
    require(digest(writer_control_bytes(api, head, WRITER_PATH)) == WRITER_WORKFLOW_SHA256,
            'writer workflow is not the reviewed retry contract')


def prove_no_previous_post(api, writer_run):
    """Require complete job evidence that no prior submission step executed."""
    run_id, attempt, head = writer_run
    require(attempt <= MAX_WRITER_ATTEMPTS,
            'prior acceptance receipt unavailable; too many prior attempts to verify')
    validate_writer_retry(api, writer_run)
    verify_writer_workflow(api, head)
    for previous in range(1, attempt):
        listing = api.get(f'actions/runs/{run_id}/attempts/{previous}/jobs?per_page=100')
        jobs = listing.get('jobs')
        require(type(listing.get('total_count')) is int and 0 < listing['total_count'] <= 100 and
                isinstance(jobs, list) and len(jobs) == listing['total_count'] and
                all(isinstance(job, dict) for job in jobs),
                'prior acceptance receipt unavailable; prior job listing is incomplete')
        matches = [job for job in jobs if job.get('name') == 'submit']
        require(len(matches) == 1, 'prior acceptance receipt unavailable; prior submit job is unknown')
        job = matches[0]
        require(positive_int(job.get('id')) and job.get('run_id') == run_id and
                type(job.get('run_attempt')) is int and job['run_attempt'] == previous and
                job.get('head_sha') == head and job.get('status') == 'completed' and
                job.get('conclusion') in ('skipped', 'failure', 'cancelled', 'timed_out', 'startup_failure'),
                'prior acceptance receipt unavailable; prior submit job identity is uncertain')
        if job['conclusion'] == 'skipped':
            # A whole job skipped by the pinned needs/admit condition did not
            # execute. If GitHub includes steps, contradictory records refuse.
            steps = job.get('steps', [])
            require(isinstance(steps, list) and all(isinstance(step, dict) and
                    step.get('status') == 'completed' and step.get('conclusion') == 'skipped'
                    for step in steps),
                    'prior acceptance receipt unavailable; skipped job has contradictory steps')
            continue
        require(isinstance(job.get('steps'), list) and all(isinstance(step, dict) for step in job['steps']),
                'prior acceptance receipt unavailable; prior submit job identity is uncertain')
        steps = [step for step in job['steps'] if step.get('name') == WRITER_STEP]
        require(len(steps) == 1 and steps[0].get('status') == 'completed' and
                steps[0].get('conclusion') == 'skipped',
                'prior acceptance receipt unavailable; a previous POST cannot be excluded')
    validate_writer_retry(api, writer_run)


def write_post_intent(path):
    """Mark a new POST before it can occur, so its receipt is retained on retries."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        require(stream.write(b'new submission attempt\n') == len(b'new submission attempt\n'),
                'could not record submission intent')
        stream.flush()
        os.fsync(stream.fileno())


def log_acceptance(receipt):
    # A trusted job log can survive loss of the local receipt. Do not print
    # server message text, tokens or artifact download URLs. Log delivery is
    # best-effort and cannot prove acceptance if the runner dies before it.
    response = receipt['submission_response']
    if positive_int(response.get('id')):
        checkpoint = {key: receipt[key] for key in (
            'repository', 'source_run_id', 'source_run_attempt', 'source_commit',
            'source_ref', 'source_tree', 'artifact_id', 'artifact_digest', 'snapshot_sha256')}
        checkpoint.update(snapshot_id=response['id'], result=response['result'])
        try:
            print('Dependency submission acceptance: ' + json.dumps(checkpoint, sort_keys=True),
                  file=sys.stderr, flush=True)
        except Exception:
            pass


def recover_with_retained_producer(api, run, attempt, policy, writer_run, source_artifact):
    """Revalidate the source bytes retained with an already accepted receipt."""
    prior = read_prior_receipt(api, run['id'], attempt, writer_run)
    require('retained_producer' in prior,
            'prior receipt does not contain the expired producer archive')
    saved_artifact, raw = unpack_retained_producer(prior)
    if source_artifact is not None:
        current_artifact = dict(source_artifact, expired=False)
        require(retained_producer(current_artifact, raw)['artifact'] == saved_artifact,
                'expired producer metadata differs from retained source')
    verify_writer_workflow(api, writer_run[2])
    require(writer_control_bytes(api, writer_run[2], 'scripts/submit_validated_dependency_snapshot.py') ==
            Path(__file__).read_bytes(), 'writer script differs from the trusted run')
    _, provenance, counts = validate_bundle(raw, run, saved_artifact, attempt, policy)
    controls = live_source_checks(api, run, provenance, policy)
    current = read_source_run(api, run['id'], attempt, historical=True)
    require(current['head_sha'] == run['head_sha'] and current['workflow_id'] == run['workflow_id'],
            'source run changed during validation')
    validate_writer_retry(api, writer_run)
    expected = make_receipt(run, saved_artifact, provenance, counts, live=True)
    expected['reviewed_control_files'] = controls
    return check_prior_receipt(prior, expected, retained=retained_producer(saved_artifact, raw))


def run_live(api, run_id, attempt, policy, *, submit=False, writer_run=None, post_intent=None):
    require(positive_int(run_id), 'invalid source run ID')
    # Full workflow reruns also re-enter the read-only admission job. Both
    # jobs must validate the original accepted receipt, or prove no prior POST
    # and revalidate a current source. Admission itself never submits.
    recovering = writer_run is not None and writer_run[1] > 1
    validate_policy(policy)
    run = read_source_run(api, run_id, attempt, historical=recovering)
    listed = api.get(f'actions/runs/{run_id}/artifacts?per_page=100')
    require(type(listed.get('total_count')) is int and listed['total_count'] <= 100 and
            isinstance(listed.get('artifacts'), list) and
            len(listed['artifacts']) == listed['total_count'] and
            all(isinstance(item, dict) for item in listed['artifacts']), 'artifact list is incomplete')
    matches = [a for a in listed['artifacts']
               if a.get('name') == artifact_name(run_id, attempt, run['head_branch'])]
    require(len(matches) <= 1, 'expected one source-bound dependency artifact')
    if not matches or matches[0].get('expired') is True:
        require(recovering, 'source-bound dependency artifact is unavailable')
        return recover_with_retained_producer(api, run, attempt, policy, writer_run,
                                              matches[0] if matches else None)
    artifact = matches[0]
    require(artifact.get('expired') is False, 'source-bound dependency artifact expiration is unknown')
    try:
        raw = api.download(artifact['id'])
    except HTTPError as error:
        if recovering and error.code in (404, 410):
            error.close()
            return recover_with_retained_producer(api, run, attempt, policy, writer_run, artifact)
        raise
    snapshot, provenance, counts = validate_bundle(raw, run, artifact, attempt, policy)
    # Admission and a new POST require a current branch; recovery authenticates
    # a retained acceptance of the historical exact source, not its liveness.
    if not recovering:
        current_branch_check(api, run, provenance)
    controls = live_source_checks(api, run, provenance, policy)
    # Recheck the exact producer run and attempt for both paths.
    current = read_source_run(api, run_id, attempt, historical=recovering)
    require(current['head_sha'] == run['head_sha'] and current['workflow_id'] == run['workflow_id'],
            'source run changed during validation')
    if not recovering:
        current_branch_check(api, current, provenance)
    receipt = make_receipt(run, artifact, provenance, counts, live=True)
    receipt['reviewed_control_files'] = controls
    if recovering:
        recovered = recover_submission(api, receipt, writer_run, allow_missing=True,
                                       retained=retained_producer(artifact, raw))
        if recovered is not None:
            return recovered
        prove_no_previous_post(api, writer_run)
        # Recovery of an old receipt can tolerate branch movement. A new POST
        # cannot: repeat both live checks after the no-POST proof.
        current_branch_check(api, run, provenance)
        current = read_source_run(api, run_id, attempt)
        require(current['head_sha'] == run['head_sha'] and current['workflow_id'] == run['workflow_id'],
                'source run changed during validation')
        current_branch_check(api, current, provenance)
    if submit:
        if writer_run is not None:
            require(post_intent is not None, 'writer submission intent path is required')
            receipt['retained_producer'] = retained_producer(artifact, raw)
            write_post_intent(post_intent)
        try:
            receipt['submission_response'] = api.submit(snapshot)
            receipt['submitted'] = True
            log_acceptance(receipt)
        except Exception as error:
            raise SubmissionOutcomeUnknown(safe_error_category(error)) from error
        except BaseException:
            warn_interruption('Dependency submission interrupted after the attempt; outcome is unknown. '
                              'Reconcile with GitHub before retrying.')
            raise
    return receipt


def make_receipt(run, artifact, provenance, counts, *, live):
    return {'schema': 1, 'repository': REPOSITORY, 'source_run_id': run['id'],
            'source_run_attempt': run['run_attempt'], 'controller_commit': run['head_sha'],
            'source_commit': provenance['source_commit'], 'source_ref': provenance['source_ref'],
            'source_tree': provenance['source_tree'], 'source_files': provenance['source_files'],
            'artifact_id': artifact['id'], 'artifact_digest': artifact['digest'],
            'snapshot_sha256': provenance['snapshot_sha256'], 'mode': provenance['mode'],
            'counts': counts, 'live_source_verified': live, 'submitted': False,
            'submission_admitted': live and provenance['mode'] == 'product-push',
            'publication_ready': False, 'repository_dependency_indexing_verified': False,
            'scope': 'Data-only validation; no product code executed. Submission acceptance is not indexing, advisory clearance, risk acceptance, game validation or release approval.'}


def write_receipt(output, receipt):
    """Publish only a complete receipt to the workflow's artifact path."""
    output.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(receipt, sort_keys=True, indent=2) + '\n'
    with tempfile.TemporaryDirectory(prefix='.dependency-receipt-', dir=output.parent) as directory:
        staged = Path(directory) / 'receipt.tmp'
        require(staged.write_text(data, encoding='ascii') == len(data), 'incomplete receipt write')
        os.replace(staged, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-id', type=int)
    parser.add_argument('--expected-run-attempt', type=int, required=True)
    parser.add_argument('--producer-policy', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--submit', action='store_true')
    parser.add_argument('--writer-run-id', type=int)
    parser.add_argument('--writer-run-attempt', type=int)
    parser.add_argument('--writer-sha')
    parser.add_argument('--post-intent', type=Path)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--run-metadata', type=Path)
    parser.add_argument('--artifact-metadata', type=Path)
    parser.add_argument('--smoke-source-sha')
    parser.add_argument('--smoke-source-ref')
    args = parser.parse_args()
    policy = read_json(args.producer_policy)
    offline = any((args.archive, args.run_metadata, args.artifact_metadata))
    writer_run = (args.writer_run_id, args.writer_run_attempt, args.writer_sha)
    if any(value is not None for value in writer_run):
        require(not offline and positive_int(args.writer_run_id) and
                positive_int(args.writer_run_attempt) and sha(args.writer_sha), 'invalid writer run identity')
    else:
        writer_run = None
    require(args.post_intent is None or (args.submit and writer_run is not None),
            'submission intent is only valid for a trusted writer run')
    smoke = None
    if args.smoke_source_sha or args.smoke_source_ref:
        require(args.smoke_source_sha and args.smoke_source_ref and offline and not args.submit,
                'isolated pilot admission is offline and cannot submit')
        smoke = (args.smoke_source_sha, args.smoke_source_ref)
    if offline:
        require(args.archive and args.run_metadata and args.artifact_metadata and
                args.run_id is None and not args.submit, 'offline validation requires all data files and cannot submit')
        run, artifact = read_json(args.run_metadata), read_json(args.artifact_metadata)
        with args.archive.open('rb') as stream:
            raw = stream.read(MAX_ARCHIVE + 1)
        _, provenance, counts = validate_bundle(raw, run, artifact, args.expected_run_attempt,
                                               policy, smoke_source=smoke)
        receipt = make_receipt(run, artifact, provenance, counts, live=False)
    else:
        require(args.run_id is not None and smoke is None, 'live validation requires a source run')
        options = {'submit': args.submit}
        if writer_run is not None:
            options['writer_run'] = writer_run
            options['post_intent'] = args.post_intent
        receipt = run_live(GitHub(os.environ.get('GH_TOKEN', '')), args.run_id,
                           args.expected_run_attempt, policy, **options)
    try:
        write_receipt(args.output, receipt)
    except Exception as error:
        if receipt['submitted']:
            raise SubmissionReceiptUnconfirmed('accepted submission receipt persistence is unconfirmed') from error
        raise
    except BaseException:
        if receipt['submitted']:
            warn_interruption('Dependency submission was accepted; receipt persistence is unconfirmed. '
                              'Reconcile with GitHub before retrying.')
        raise
    try:
        print(json.dumps({'source_commit': receipt['source_commit'], 'submitted': receipt['submitted'],
                          'live_source_verified': receipt['live_source_verified'],
                          'receipt': str(args.output)}, sort_keys=True), flush=True)
    except Exception as error:
        # A second flush during interpreter shutdown can otherwise replace the
        # classified error status with an uninformative output failure.
        sys.stdout = None
        if receipt['submitted']:
            raise SubmissionReportInterrupted('accepted submission final output failed') from error
        raise
    except BaseException:
        sys.stdout = None
        if receipt['submitted']:
            warn_interruption('Dependency submission was accepted and its receipt was written; '
                              'the final output was interrupted.')
        raise


def cli():
    try:
        main()
    except SubmissionOutcomeUnknown as error:
        category = str(error)
        if re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,63}(?: HTTP [1-5][0-9]{2})?', category) is None:
            category = 'unavailable'
        print('Dependency submission outcome is unknown after the attempt; '
              'reconcile with GitHub before retrying. Error category: ' + category + '.', file=sys.stderr)
        return 2
    except SubmissionReceiptUnconfirmed:
        print('Dependency submission was accepted, but receipt persistence is unconfirmed; '
              'do not trust a partial receipt and reconcile with GitHub before retrying.', file=sys.stderr)
        return 2
    except SubmissionReportInterrupted:
        print('Dependency submission was accepted and its receipt was written, '
              'but the final output failed; check the receipt before retrying.', file=sys.stderr)
        return 2
    except Refusal as error:
        print('Dependency submission refused: ' + str(error), file=sys.stderr)
        return 2
    except Exception as error:
        print('Dependency submission refused before a confirmed submission. Error category: ' +
              safe_error_category(error) + '.', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(cli())
