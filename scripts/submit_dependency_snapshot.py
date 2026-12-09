#!/usr/bin/env python3
"""Validate pinned dependency data using trusted consumer code; submission is opt-in.

The workflow and policy are deliberately inactive. No producer checkout, Gradle,
cache, executable artifact, shell command, or artifact URL is executed here.
"""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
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
VERIFIER_INPUT_FIELDS = ('validator_sha256', 'policy_sha256', 'registry_sha256', 'maintenance_registry_sha256')
DETECTOR = {
    'name': 'GitHub Dependency Graph Gradle Plugin',
    'version': '1.5.1',
    'url': 'https://github.com/gradle/github-dependency-graph-gradle-plugin',
}


class Rejected(ValueError):
    """Fail-closed policy rejection, safe to display without input data."""


class PublicationOutcomeError(Rejected):
    """Publication status remains available even when local bookkeeping fails."""

    def __init__(self, state, reason, submission_id=None, request_digest=None):
        self.state = state
        self.submission_id = submission_id
        self.request_digest = request_digest
        detail = ' (submission ' + str(submission_id) + ')' if submission_id is not None else ''
        if request_digest is not None:
            detail += ' (request ' + request_digest + ')'
        super().__init__('publication ' + state + detail + ': ' + reason)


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


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def validate_verifier_inputs(inputs):
    require(isinstance(inputs, dict) and set(inputs) == set(VERIFIER_INPUT_FIELDS)
            and all(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value)
                    for value in inputs.values()), 'missing or invalid verifier input digest binding')


class PublicationOutcomeStore:
    """Local durable journal for a separately protected publication service.

    The store does not provision that service or authenticate its deployment.
    This contract requires a private, persistent, local POSIX filesystem.
    """

    MAX_ROWS = 1024
    MAX_RECORD = 8192
    MAX_PAGES = 8192
    # One terminal update can store two hex-encoded MAX_RECORD inputs plus
    # the original request and row metadata. Keep ample room for its overflow
    # pages and table B-tree changes, even on SQLite's smallest page size.
    TERMINAL_PAGES = 512
    APP_ID = 0x5450524d
    DB = 'publication.sqlite3'
    LOCK = 'publication.lock'

    def __init__(self, directory, authenticate=None):
        require(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'),
                'publication outcomes require a local POSIX store')
        require(directory.is_absolute() and directory.resolve(strict=True) == directory,
                'publication store path must be absolute and free of links')
        self.directory = directory
        self.authenticate = authenticate
        owner = os.geteuid()
        info = directory.stat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner
                and stat.S_IMODE(info.st_mode) == 0o700, 'publication store directory must be private')
        for parent in directory.parents:
            info = parent.stat()
            require(info.st_uid in (0, owner) and (not info.st_mode & 0o022
                    or info.st_mode & stat.S_ISVTX), 'publication store has an untrusted ancestor')

    def _open_file(self, name, *, create=False):
        options = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        if create:
            options = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(self.directory / name, options, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                    'publication store file must be a private regular file')
        except BaseException:
            os.close(fd)
            raise
        return fd

    @classmethod
    def initialize(cls, directory):
        """Explicit provisioning inside a pre-created private service directory."""
        store = cls(directory)
        os.close(store._open_file(cls.LOCK, create=True))
        with store.exclusive():
            os.close(store._open_file(cls.DB, create=True))
            with store._connect(initialize=True) as db:
                db.execute('CREATE TABLE outcomes ('
                           'source_key TEXT PRIMARY KEY, request_digest TEXT UNIQUE NOT NULL, '
                           'request BLOB NOT NULL, reserved_at TEXT NOT NULL, '
                           'state TEXT NOT NULL CHECK(state IN (\'outcome-unknown\',\'committed\','
                           '\'not-committed\')), submission_id INTEGER, '
                           'terminal_at TEXT, reconciliation BLOB)')
                db.execute('PRAGMA application_id = ' + str(cls.APP_ID))
                db.execute('PRAGMA user_version = 1')
            # SQLite commits the database contents. Persist the initial names as well.
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        return store

    @contextmanager
    def exclusive(self):
        # Separate from the database transaction so an unknown record commits
        # before network I/O, while reconciliation cannot race a live POST.
        import fcntl

        with os.fdopen(self._open_file(self.LOCK), 'rb') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise Rejected('publication store is busy') from error
            yield

    @contextmanager
    def _connect(self, *, initialize=False, read_only=False):
        os.close(self._open_file(self.DB))
        uri = (self.directory / self.DB).as_uri() + ('?mode=ro' if read_only else '?mode=rw')
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db, db:
            db.execute('PRAGMA trusted_schema = OFF')
            if not read_only:
                db.execute('PRAGMA synchronous = EXTRA')
                db.execute('PRAGMA max_page_count = ' + str(self.MAX_PAGES))
            require(db.execute('PRAGMA journal_mode').fetchone()[0] == 'delete',
                    'publication store requires rollback-journal mode')
            if not initialize:
                require(db.execute('PRAGMA application_id').fetchone()[0] == self.APP_ID
                        and db.execute('PRAGMA user_version').fetchone()[0] == 1,
                        'invalid publication store identity')
            db.execute('BEGIN' if read_only else 'BEGIN IMMEDIATE')
            yield db

    def _reserve(self, receipt, raw):
        require(receipt['repository'] == REPOSITORY and receipt['snapshot_digest'] == digest(raw),
                'publication reservation snapshot identity mismatch')
        validate_verifier_inputs({key: receipt.get(key) for key in VERIFIER_INPUT_FIELDS})
        binding = {key: value for key, value in receipt.items() if key != 'validated_at_utc'}
        binding.update(schema=1, repository_id=REPOSITORY_ID, snapshot_bytes=len(raw))
        request = json_bytes(binding)
        require(len(request) <= self.MAX_RECORD, 'publication reservation exceeds size limit')
        request_digest = digest(request)
        source_key = receipt['source_ref'] + '\n' + receipt['source_sha']
        with self._connect() as db:
            previous = db.execute('SELECT request_digest, state, submission_id FROM outcomes '
                                  'WHERE source_key = ?', (source_key,)).fetchone()
            if previous is not None:
                old_digest, state, submission_id = previous
                if state == 'committed' and old_digest == request_digest:
                    return request_digest, submission_id
                raise PublicationOutcomeError(state, 'source already has a durable outcome',
                                              submission_id, old_digest)
            require(db.execute("SELECT 1 FROM outcomes WHERE state = 'outcome-unknown' LIMIT 1")
                    .fetchone() is None, 'an unreconciled publication fences this repository')
            require(db.execute('SELECT count(*) FROM outcomes').fetchone()[0] < self.MAX_ROWS,
                    'publication retention limit reached')
            db.execute("INSERT INTO outcomes VALUES (?, ?, ?, ?, 'outcome-unknown', NULL, NULL, NULL)",
                       (source_key, request_digest, request, now_utc()))
            # No other admission can consume this budget while the row is
            # unknown. SQLite can reuse the freelist as well as grow the file.
            pages = db.execute('PRAGMA page_count').fetchone()[0]
            free = db.execute('PRAGMA freelist_count').fetchone()[0]
            require(pages <= self.MAX_PAGES and pages - free <= self.MAX_PAGES - self.TERMINAL_PAGES,
                    'publication store lacks terminal outcome space')
        return request_digest, None

    def _finish(self, request_digest, state, submission_id=None, reconciliation=None, observed_at=None):
        with self._connect() as db:
            row = db.execute('SELECT state, submission_id, reconciliation, reserved_at FROM outcomes '
                             'WHERE request_digest = ?', (request_digest,)).fetchone()
            require(row is not None, 'unknown publication reservation')
            if row[:3] == (state, submission_id, reconciliation):
                return
            require(row[0] == 'outcome-unknown', 'publication outcome already terminal')
            if observed_at is not None:
                require(utc_time(row[3]) <= observed_at <= utc_time(now_utc()),
                        'publication reconciliation is outside the observation interval')
            changed = db.execute("UPDATE outcomes SET state = ?, submission_id = ?, terminal_at = ?, "
                                 "reconciliation = ? WHERE request_digest = ? AND state = 'outcome-unknown'",
                                 (state, submission_id, now_utc(), reconciliation, request_digest))
            require(changed.rowcount == 1, 'publication outcome already terminal')

    def recover_receipt(self, request_digest):
        """Recover a committed receipt by exact durable request identity."""
        require(isinstance(request_digest, str) and DIGEST.fullmatch(request_digest),
                'publication recovery requires an exact SHA-256 request digest')
        try:
            with self._connect(read_only=True) as db:
                row = db.execute('SELECT CASE WHEN typeof(request) = \'blob\' AND length(request) <= ? '
                                 'THEN request END, reserved_at, state, submission_id, terminal_at '
                                 'FROM outcomes WHERE request_digest = ?',
                                 (self.MAX_RECORD, request_digest)).fetchone()
        except sqlite3.OperationalError as error:
            if (getattr(error, 'sqlite_errorcode', None) ==
                    getattr(sqlite3, 'SQLITE_READONLY_ROLLBACK', 776)):
                raise Rejected('protected publication store needs operator-controlled SQLite rollback '
                               'under the store lock; receipt recovery stayed read-only; '
                               'do not resend the snapshot or delete the rollback journal') from error
            raise
        require(row is not None, 'unknown publication reservation')
        raw, reserved_at, state, submission_id, terminal_at = row
        require(isinstance(raw, bytes) and digest(raw) == request_digest,
                'publication request bytes do not match the recovery digest')
        request = parse_json(raw)
        require(type(request.get('schema')) is int and request['schema'] == 1
                and request.get('repository_id') == REPOSITORY_ID and request.get('repository') == REPOSITORY,
                'invalid publication request identity')
        require(state == 'committed', 'publication reservation has no committed receipt')
        require(type(submission_id) is int and 0 < submission_id < 2**63,
                'invalid committed publication outcome')
        utc_time(reserved_at)
        utc_time(terminal_at)
        return {'mode': 'recovered', 'request_digest': request_digest, 'state': state,
                'submission_id': submission_id, 'request': request,
                'reserved_at_utc': reserved_at, 'terminal_at_utc': terminal_at}

    def reconcile(self, statement, proof):
        """Accept terminal proof only through an independently configured authority."""
        require(isinstance(statement, bytes) and isinstance(proof, bytes)
                and 0 < len(statement) <= self.MAX_RECORD and 0 < len(proof) <= self.MAX_RECORD,
                'invalid publication reconciliation envelope')
        require(self.authenticate is not None and self.authenticate(
            b'dependency-publication-reconciliation-v1\n' + statement, proof) is True,
            'publication reconciliation authentication failed')
        value = parse_json(statement)
        require(set(value) == {'repository', 'request_digest', 'state', 'submission_id',
                              'evidence_digest', 'observed_at_utc'}
                and value['repository'] == REPOSITORY
                and all(isinstance(value[key], str) and DIGEST.fullmatch(value[key])
                        for key in ('request_digest', 'evidence_digest')),
                'publication reconciliation identity mismatch')
        observed_at = utc_time(value['observed_at_utc'])
        state, submission_id = value['state'], value['submission_id']
        require((state == 'committed' and type(submission_id) is int and 0 < submission_id < 2**63)
                or (state == 'not-committed' and submission_id is None),
                'publication reconciliation has no terminal result')
        with self.exclusive():
            self._finish(value['request_digest'], state, submission_id, json_bytes({
                'statement': statement.hex(), 'proof': proof.hex(),
            }), observed_at)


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
                require(payload is None or response.status == 201,
                        'dependency API did not return its documented create status')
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


def publish_snapshot(api, raw, receipt, outcomes, recheck):
    submission_id = None
    request_digest = None
    try:
        with outcomes.exclusive():
            request_digest, submission_id = outcomes._reserve(receipt, raw)
            if submission_id is not None:
                return submission_id, request_digest
            try:
                recheck()
            except Exception:
                # This process has not entered transport. If bookkeeping fails,
                # the earlier durable unknown record still fences the repository.
                try:
                    outcomes._finish(request_digest, 'not-committed')
                except (OSError, sqlite3.Error, Rejected) as error:
                    raise PublicationOutcomeError(
                        'outcome-unknown', 'no POST was attempted; terminal state could not be persisted',
                        request_digest=request_digest) from error
                raise
            try:
                response = api.submit(raw)
                require(isinstance(response, dict) and type(response.get('id')) is int
                        and 0 < response['id'] < 2**63 and response.get('result') == 'SUCCESS',
                        'dependency API did not confirm submission')
                submission_id = response['id']
            except Exception as error:
                raise PublicationOutcomeError('outcome-unknown', 'dependency API did not confirm the outcome',
                                              request_digest=request_digest) from error
            outcomes._finish(request_digest, 'committed', submission_id)
            return submission_id, request_digest
    except (OSError, sqlite3.Error, Rejected) as error:
        if submission_id is not None:
            raise PublicationOutcomeError('committed', 'local outcome bookkeeping failed',
                                          submission_id, request_digest) from error
        raise


def validate_and_submit(api, event, environment, registry, policy, submit=False, maintenance=None,
                        outcome_store=None, verifier_input_digests=None):
    require(policy.get('schema') == 1, 'unsupported submission policy')
    if submit:
        require(policy.get('enabled') is True and policy.get('monitoring_coverage_approved') is True,
                'submission is inactive pending reviewed activation and monitoring coverage')
        require(outcome_store is not None, 'submission requires a protected durable outcome store')
    if submit or verifier_input_digests is not None:
        validate_verifier_inputs(verifier_input_digests)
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
    def recheck_source():
        validate_current_source(api, source)
        # Read the run last: a rerun begun while rechecking the source must be observed.
        # These observations do not form a transaction with the publication API.
        current_run = api.get(BASE + '/actions/runs/' + str(trigger_id))
        validate_run(current_run, event, policy)

    recheck_source()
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
        'validated_at_utc': now_utc(),
        'risk_accepted': False,
    }
    if exported is not None:
        receipt['checked_snapshot_export'] = exported
    if verifier_input_digests is not None:
        receipt.update(verifier_input_digests)
    if submit:
        # This is the same JSON byte string validated above, with no re-download.
        submission_id, request_digest = publish_snapshot(api, raw, receipt, outcome_store, recheck_source)
        receipt.update(mode='submitted', submission_id=submission_id, request_digest=request_digest)
    return receipt


def outcome_store_for_receipt(args):
    require(args.outcome_store is not None, 'submission requires a protected durable outcome store')
    outcomes = PublicationOutcomeStore(args.outcome_store)
    require(not args.receipt.resolve().is_relative_to(outcomes.directory),
            'submission receipt must be separate from the protected outcome store')
    return outcomes


def write_outcome_receipt(path, raw):
    """Replace a receipt name through an owned POSIX directory descriptor.

    The protected publication store already requires this platform boundary.
    A same-account or privileged process is outside this directory-ownership
    boundary. Unconfirmed staging names are retained after I/O failure.
    """
    require(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_DIRECTORY'),
            'publication receipts require a local POSIX directory')
    require(path.is_absolute() and path.name not in ('', '.', '..'),
            'publication receipt path must be absolute')
    parent = path.parent
    require(parent.resolve(strict=True) == parent,
            'publication receipt directory must be canonical and free of links')
    owner = os.geteuid()
    expected = parent.stat(follow_symlinks=False)
    require(stat.S_ISDIR(expected.st_mode) and expected.st_uid == owner
            and not expected.st_mode & 0o022,
            'publication receipt directory must be owned and not writable by other users')
    for ancestor in parent.parents:
        info = ancestor.stat(follow_symlinks=False)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, owner)
                and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
                'publication receipt directory has an untrusted ancestor')
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        actual = os.fstat(directory)
        require((actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino)
                and actual.st_uid == owner and not actual.st_mode & 0o022,
                'publication receipt directory changed before opening')
        temporary = '.receipt-' + secrets.token_hex(16) + '.tmp'
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=directory)
        with os.fdopen(descriptor, 'wb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1,
                    'publication receipt staging file is not independently owned')
            require(stream.write(raw) == len(raw), 'publication receipt write was incomplete')
            stream.flush()
            os.fsync(stream.fileno())
        # Replacing a directory entry does not follow an existing link or
        # truncate another inode. Both names resolve through the pinned owner.
        os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        os.close(directory)


def live_receipt(args):
    root = Path(__file__).resolve().parents[1]
    policy_raw, registry_raw, maintenance_raw = ((root / path).read_bytes() for path in (
        POLICY_PATH, REGISTRY_PATH, MAINTENANCE_PATH))
    policy, registry, maintenance = map(parse_json, (policy_raw, registry_raw, maintenance_raw))
    inputs = {key: hashlib.sha256(raw).hexdigest() for key, raw in zip(VERIFIER_INPUT_FIELDS, (
        Path(__file__).read_bytes(), policy_raw, registry_raw, maintenance_raw), strict=True)}
    event_path = Path(os.environ['GITHUB_EVENT_PATH'])
    with event_path.open('rb') as stream:
        event = parse_json(bounded_read(stream, MAX_JSON))
    # Do not even construct a write-capable client before the independent policy gate.
    require(not args.submit or (policy.get('enabled') is True
            and policy.get('monitoring_coverage_approved') is True), 'submission policy is inactive')
    require(args.submit == (args.outcome_store is not None),
            'submission requires a protected durable outcome store')
    if args.admission:
        receipt = source_admission(event, os.environ, registry, policy)
        receipt.update(inputs)
    else:
        outcomes = outcome_store_for_receipt(args) if args.submit else None
        api = GitHubAPI(os.environ.get('GH_TOKEN', ''), allow_submit=args.submit)
        receipt = validate_and_submit(api, event, os.environ, registry, policy, submit=args.submit,
                                      maintenance=maintenance, outcome_store=outcomes,
                                      verifier_input_digests=inputs)
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--submit', action='store_true', help='requires reviewed activation; default is validation only')
    mode.add_argument('--admission', action='store_true', help='select enrolled sources without network access')
    mode.add_argument('--recover-receipt', metavar='SHA256', help='recover a committed receipt from the local store')
    parser.add_argument('--receipt', type=Path, required=True)
    parser.add_argument('--outcome-store', type=Path, help='pre-provisioned durable store for submission or recovery')
    args = parser.parse_args(argv)
    if args.recover_receipt is not None:
        receipt = outcome_store_for_receipt(args).recover_receipt(args.recover_receipt)
    else:
        receipt = live_receipt(args)
    try:
        raw = (json.dumps(receipt, indent=2) + '\n').encode('ascii')
        if receipt['mode'] in ('submitted', 'recovered'):
            write_outcome_receipt(args.receipt, raw)
        else:
            args.receipt.write_text(raw.decode('ascii'), encoding='ascii')
        print(json.dumps(receipt, indent=2))
    except (OSError, Rejected) as error:
        if receipt['mode'] in ('submitted', 'recovered'):
            raise PublicationOutcomeError('committed', 'local receipt write failed',
                                          receipt['submission_id'], receipt['request_digest']) from error
        raise
    if args.admission:
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='ascii') as stream:
            stream.write('admitted=' + str(receipt['admitted']).lower() + '\n')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (Rejected, KeyError, TypeError, UnicodeError, OSError, sqlite3.Error, zipfile.BadZipFile) as error:
        # Never echo artifact content, URLs, tokens, or response bodies on rejection.
        message = str(error) if isinstance(error, Rejected) else type(error).__name__
        print('Dependency snapshot rejected: ' + message, file=sys.stderr)
        sys.exit(1)
