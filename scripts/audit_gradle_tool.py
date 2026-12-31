#!/usr/bin/env python3
"""Check the pinned Wrapper distribution against Gradle's upstream advisories.

This supplements the OSV dependency scan; it neither accepts risks nor proves
that an advisory is exploitable in a particular build environment.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.request import HTTPRedirectHandler, Request, build_opener

import verify_gradle_wrapper as wrapper

# Keep the producing script identity with the report, including pending reviews.
AUDITOR_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
API = 'https://api.github.com/repos/gradle/gradle/security-advisories'
SHA = re.compile(r'[a-f0-9]{40}')
NUMBER = r'\d+(?:\.\d+){0,2}'
# Previously observed upstream records may not silently disappear or change.
# Updating these observations requires an explicit advisory review.
# This proposal only takes effect when the owner reviews and integrates
# this exact producer on main. See docs/gradle-publisher-policy.md.
METADATA_PATH = (Path(__file__).resolve().parents[1] / 'docs/dependency-evidence' /
                 'gradle-upstream-feed-2026-12-16-metadata.json')
POLICY_SHA256 = '2d51f309f649ebb4150917d81b9374530812728a51d19ff256f5c79202a1d49c'
KNOWN_UPDATES = {
    'GHSA-3cfg-jpcr-gfp3': '2026-12-01T16:47:44Z',
    'GHSA-gqrr-4j89-5267': '2026-12-02T10:38:25Z',
    'GHSA-pcp8-98xm-c6pr': '2026-12-02T10:42:00Z',
    'GHSA-99wf-vhq9-wm2x': '2026-12-01T16:48:10Z',
    'GHSA-7f7r-77ff-fr6f': '2026-12-01T16:48:38Z',
    'GHSA-4mf6-7pm2-6wm8': '2026-12-01T16:49:02Z',
    'GHSA-35pj-rg5r-8rpv': '2026-12-02T10:37:06Z',
    'GHSA-57jm-8cq8-3rhh': '2026-12-07T09:53:00Z',
    'GHSA-586q-8676-p43g': '2026-12-10T15:19:49Z',
    'GHSA-882j-w269-vr32': '2026-12-10T15:20:10Z',
}
# Canonical row digests from gradle-upstream-feed-2026-12-16-metadata.json.
KNOWN_METADATA_SHA256 = {
    'GHSA-3cfg-jpcr-gfp3': '2f500b40f1101076b4b0f93c0102aecd8afe143bd02b0dfc7f32f4ae86434e22',
    'GHSA-gqrr-4j89-5267': '0e4d9dd5ac111c3da324919706dfd507a795fdf552fa6ae9ad3db32d1280e653',
    'GHSA-pcp8-98xm-c6pr': 'c08a0adf58eb70a73f824daf0644f2be870683d9a3c4a1409e1f27ee57fa63ea',
    'GHSA-99wf-vhq9-wm2x': 'ef7e69410a80766fef8078cb0141aff8e089e8202c6d5254fa20e7f3b25faa61',
    'GHSA-7f7r-77ff-fr6f': 'a0b0c60763b3e4b06e3aa4a9ed81d30ef7b9b64039a62d17fc69117653addc41',
    'GHSA-4mf6-7pm2-6wm8': '150e1b187c4a509c78e02b312671687f7671f1bd159e114787bdad1d6b848fa3',
    'GHSA-35pj-rg5r-8rpv': '74ef4ba22d26ec23d30c3b62c82d496168eaf3b8524eaaf7c907d9b1993fd543',
    'GHSA-57jm-8cq8-3rhh': '2b71451063dde77008c000540c8b2e31dc7fe629b82e335fc0fc26b2985016cf',
    'GHSA-586q-8676-p43g': '3593541f754380970177f08c1d6832545e84304fb33c4dbb34b54d1836c23427',
    'GHSA-882j-w269-vr32': '690472d42f76726f4e2d00952d4e8394b2a050adfbf01c5f68550d7e3d479408',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git_inspection_environment():
    """Inspect local Git objects without inherited repository or token settings."""
    allowed = {'PATH', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT',
               'TEMP', 'TMP', 'TMPDIR', 'HOME', 'USERPROFILE', 'APPDATA',
               'LOCALAPPDATA', 'LANG', 'LC_ALL', 'LC_CTYPE'}
    env = {name: os.environ[name] for name in os.environ if name.upper() in allowed}
    env.update({'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1',
                'GIT_ALLOW_PROTOCOL': '', 'GIT_OPTIONAL_LOCKS': '0',
                'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
                'GIT_TERMINAL_PROMPT': '0'})
    return env


def version(value):
    require(isinstance(value, str) and re.fullmatch(NUMBER, value), 'unsupported Gradle version: ' + str(value))
    return tuple((list(map(int, value.split('.'))) + [0, 0])[:3])


def affected(value, expression):
    """Interpret the upstream numeric range forms; reject unknown syntax."""
    current = version(value)
    require(isinstance(expression, str) and expression.strip(), 'missing advisory version range')
    expression = expression.strip()
    between = re.fullmatch(r'(' + NUMBER + r')\s+(?:to|through)\s+(' + NUMBER + r')(\.x)?', expression)
    if between:
        lower, upper = version(between[1]), version(between[2])
        if between[3]:
            upper = (upper[0], upper[1], sys.maxsize)
        return lower <= current <= upper
    # Historical upstream records use a union of one comparison and one
    # inclusive interval; commas between ordinary comparisons mean AND.
    union = re.fullmatch(r'(.+?),\s*\[(' + NUMBER + r'),\s*(' + NUMBER + r')\]', expression)
    if union:
        return affected(value, union[1]) or version(union[2]) <= current <= version(union[3])
    clauses = expression.split(',')
    results = []
    for clause in clauses:
        match = re.fullmatch(r'\s*(<=|>=|<|>|=)?\s*(' + NUMBER + r')\s*', clause)
        require(match is not None, 'unsupported advisory version range: ' + expression)
        op, target = match[1] or '=', version(match[2])
        results.append({'<': current < target, '<=': current <= target,
                        '>': current > target, '>=': current >= target,
                        '=': current == target}[op])
    return all(results)


class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('unexpected upstream advisory redirect')


def open_request(request):
    # Never forward a workflow token to a redirect destination.
    return build_opener(RejectRedirect()).open(request, timeout=60)


def fetch_page(page):
    headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'readable-maps-gradle-audit',
               'X-GitHub-Api-Version': '2022-11-28'}
    token = os.environ.get('GH_TOKEN')
    if token:
        headers['Authorization'] = 'Bearer ' + token
    request = Request(API + '?per_page=100&page=' + str(page), headers=headers)
    with open_request(request) as response:
        raw = response.read(4 * 1024 * 1024 + 1)
    require(len(raw) <= 4 * 1024 * 1024, 'upstream advisory response is too large')
    data = json.loads(raw)
    require(isinstance(data, list), 'invalid upstream advisory response')
    return data


def canonical_metadata(row):
    return json.dumps(row, sort_keys=True, separators=(',', ':'))


def integrated_producer(root, digest):
    """Match the actual producer to main without fetching or reading credentials."""
    name = 'scripts/audit_gradle_tool.py'
    env = git_inspection_environment()

    def git(*args):
        return subprocess.check_output(['git', '--no-replace-objects', '-C', str(root), *args],
                                       env=env, stderr=subprocess.DEVNULL, timeout=30).strip()

    try:
        raw = (root / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            return False
        # Use the remote-tracking ref for offline inspection, never a local
        # branch named main. Actions can have only the dispatched commit.
        revision = 'refs/remotes/origin/main'
        if os.environ.get('GITHUB_ACTIONS') == 'true':
            if (os.environ.get('GITHUB_REPOSITORY') != 'skyRolly/third-person-readable-maps' or
                    os.environ.get('GITHUB_REPOSITORY_ID') != '1444647729'):
                return False
            if os.environ.get('GITHUB_REF') == 'refs/heads/main':
                revision = os.environ.get('GITHUB_SHA', '')
                if not SHA.fullmatch(revision) or git('rev-parse', 'HEAD') != revision.encode('ascii'):
                    return False
        oid = hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
        return git('ls-tree', revision, '--', name) == f'100644 blob {oid}\t{name}'.encode('ascii')
    except (OSError, subprocess.SubprocessError):
        return False


def publisher_policy_active():
    """The separate owner decision covers one retained feed and one set of pins."""
    if KNOWN_UPDATES.keys() != KNOWN_METADATA_SHA256.keys():
        return False
    try:
        feed = hashlib.sha256(METADATA_PATH.read_bytes()).hexdigest()
    except OSError:
        return False
    pins = {key: [KNOWN_UPDATES[key], digest] for key, digest in KNOWN_METADATA_SHA256.items()}
    scope = canonical_metadata({'feed_sha256': feed, 'pins': pins}).encode('ascii')
    return (hashlib.sha256(scope).hexdigest() == POLICY_SHA256 and
            integrated_producer(Path(__file__).resolve().parents[1], AUDITOR_SHA256))


def advisory_metadata_sha256(row):
    """Hash the public fields retained for the independent advisory review."""
    description = row.get('description')
    require(isinstance(description, str), 'missing upstream advisory description: ' + row['ghsa_id'])
    projected = {key: row[key] for key in ('ghsa_id', 'state', 'withdrawn_at', 'summary', 'severity', 'updated_at')}
    projected['description_sha256'] = hashlib.sha256(description.encode('utf-8')).hexdigest()
    projected['vulnerabilities'] = sorted(
        ({key: item[key] for key in ('package', 'vulnerable_version_range', 'patched_versions')}
         for item in row['vulnerabilities']), key=canonical_metadata)
    return hashlib.sha256(canonical_metadata(projected).encode('ascii')).hexdigest()


def upstream(version_string, fetch=fetch_page, required=None):
    version(version_string)
    metadata_pins = {}
    if required is None:
        required, metadata_pins = KNOWN_UPDATES, KNOWN_METADATA_SHA256
        require(set(metadata_pins) == set(required), 'inconsistent upstream advisory pins')
    matches, seen = [], set()
    for page in range(1, 21):
        rows = fetch(page)
        require(isinstance(rows, list) and len(rows) <= 100, 'invalid upstream advisory page')
        for row in rows:
            require(isinstance(row, dict) and isinstance(row.get('ghsa_id'), str) and
                    re.fullmatch(r'GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}', row['ghsa_id']) and
                    isinstance(row.get('vulnerabilities'), list), 'invalid upstream advisory')
            identifier = row['ghsa_id']
            require(identifier not in seen, 'duplicate upstream advisory: ' + identifier)
            seen.add(identifier)
            if identifier in required:
                require(row.get('state') == 'published' and row.get('withdrawn_at') is None and
                        row.get('updated_at') == required[identifier],
                        'upstream advisory changed or was withdrawn; review required: ' + identifier)
                if identifier in metadata_pins:
                    require(advisory_metadata_sha256(row) == metadata_pins[identifier],
                            'upstream advisory metadata changed; review required: ' + identifier)
            require(row.get('state') in ('published', 'withdrawn', 'closed'),
                    'unknown upstream advisory state: ' + identifier)
            if row['state'] != 'published' or row.get('withdrawn_at') is not None:
                continue
            require(row['vulnerabilities'], 'missing upstream affected versions: ' + identifier)
            ranges, recognized = [], False
            for item in row['vulnerabilities']:
                require(isinstance(item, dict) and isinstance(item.get('package'), dict), 'invalid advisory package')
                package = item['package']
                if not (package.get('name') == 'Gradle' or
                        (package.get('name') == 'org.gradle:gradle-core' and package.get('ecosystem') == 'maven')):
                    continue
                recognized = True
                expression = item.get('vulnerable_version_range')
                if affected(version_string, expression):
                    ranges.append({'range': expression, 'fixed': item.get('patched_versions')})
            require(recognized, 'unsupported upstream advisory package: ' + identifier)
            if ranges:
                require(isinstance(row.get('summary'), str) and row['summary'] and
                        row.get('severity') in ('low', 'medium', 'moderate', 'high', 'critical') and
                        isinstance(row.get('updated_at'), str) and row['updated_at'],
                        'incomplete upstream advisory: ' + identifier)
                matches.append({'id': identifier, 'summary': row['summary'], 'severity': row['severity'],
                                'updated_at': row['updated_at'], 'ranges': ranges,
                                'url': 'https://github.com/gradle/gradle/security/advisories/' + identifier})
        if len(rows) < 100:
            require(set(required) <= seen, 'upstream advisories disappeared; review required: ' +
                    ', '.join(sorted(set(required) - seen)))
            return sorted(matches, key=lambda item: item['id'])
    raise ValueError('too many upstream advisory pages')


def audit(root, source_sha, fetch=fetch_page):
    require(isinstance(source_sha, str) and SHA.fullmatch(source_sha), 'invalid source commit')
    root = Path(root)
    git = ['git', '--no-replace-objects', '-C', str(root)]
    env = git_inspection_environment()
    head = subprocess.check_output(git + ['rev-parse', 'HEAD'], env=env, text=True, timeout=30).strip()
    require(head == source_sha, 'checked-out source does not match requested commit')
    name = 'gradle/wrapper/gradle-wrapper.properties'
    raw = (root / name).read_bytes()
    committed = subprocess.check_output(git + ['show', source_sha + ':' + name], env=env, timeout=30)
    require(raw == committed, 'Wrapper properties differ from the pinned commit')
    properties = wrapper.canonical_properties(raw)
    distribution = wrapper.URL.fullmatch(properties['distributionUrl']).group(1)
    require(publisher_policy_active(),
            'upstream advisory metadata refresh awaits independent security review on main')
    matches = upstream(distribution, fetch)
    return {'schema': 1, 'status': 'complete', 'source_sha': source_sha, 'gradle_version': distribution,
            'auditor_sha256': AUDITOR_SHA256, 'source': API, 'risk_accepted': False,
            'advisories': matches, 'failing': bool(matches)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        report = audit(args.root, args.source_sha)
        print('Gradle ' + report['gradle_version'] + ': ' + str(len(report['advisories'])) +
              ' upstream advisory match(es) at ' + args.source_sha)
        for row in report['advisories']:
            print(row['id'] + ' | ' + row['severity'] + ' | ' + row['summary'])
        code = 1 if report['failing'] else 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        report = {'schema': 1, 'status': 'incomplete', 'source_sha': args.source_sha,
                  'auditor_sha256': AUDITOR_SHA256, 'error': str(exc)}
        print('Gradle upstream advisory audit incomplete: ' + str(exc), file=sys.stderr)
        code = 2
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return code


if __name__ == '__main__':
    sys.exit(main())
