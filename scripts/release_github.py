#!/usr/bin/env python3
"""Create/retry a reviewed draft or publish the exact reviewed draft on GitHub."""
import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen
from release import (RUNTIME_REQUIREMENTS, Invalid, archive_name, asset_bytes, evidence_record,
                     inspect_jar, load_plan, read_json, require, unique_object)
from authorize_release import api, authorize, page_list


WRITE_GUARD = None


def mutate(path, method, data, content_type='application/json'):
    require(callable(WRITE_GUARD), 'write authorization guard is missing')
    WRITE_GUARD()
    token = os.environ.get('GH_TOKEN')
    require(bool(token), 'GH_TOKEN is required')
    payload = json.dumps(data).encode() if content_type == 'application/json' else data
    req = Request(path if path.startswith('https://') else 'https://api.github.com/' + path,
                  data=payload, method=method, headers={
                      'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json',
                      'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'readable-maps-release',
                      'Content-Type': content_type})
    try:
        with urlopen(req, timeout=120) as response:
            return json.load(response)
    except HTTPError as exc:
        raise Invalid(f'GitHub write failed with HTTP {exc.code}') from exc


def verified_files(cfg, plan, directory, coordinator_sha):
    directory = Path(directory)
    manifest_bytes = asset_bytes(directory / 'release-manifest.json')
    try:
        manifest = json.loads(manifest_bytes.decode('utf-8'), object_pairs_hook=unique_object)
    except ValueError as exc:
        raise Invalid(f'cannot read release-manifest.json: {exc}') from exc
    require(set(manifest) == {'schema', 'version', 'tag', 'coordinator_sha', 'candidate', 'release_date',
                              'changes', 'known_limitations', 'groups'} and manifest.get('schema') == 1,
            'release manifest schema or fields are invalid')
    require(manifest.get('version') == manifest.get('tag') == plan['version'] and manifest.get('candidate') is False and
            manifest.get('coordinator_sha') == coordinator_sha,
            'release manifest version or candidate flag is invalid')
    require(manifest.get('changes') == plan['changes'] and manifest.get('release_date') == plan['release_date'] and
            manifest.get('known_limitations') == plan['known_limitations'], 'release notes differ from plan')
    groups = manifest.get('groups', [])
    require(len(groups) == len(cfg['groups']) and {x.get('id') for x in groups} == set(cfg['groups']),
            'release manifest groups differ from plan')
    digests = {}
    sums = []
    for group in sorted(groups, key=lambda x: x['id']):
        require(set(group) == {'id', 'branch', 'source_commit', 'minecraft', 'compile_target', 'java',
                               'loader', 'namespace', 'artifact', 'sha256', 'runtime_evidence'},
                'release manifest group fields are invalid')
        name = group['id']
        spec = cfg['groups'][name]
        source = plan['groups'][name]
        require(group.get('branch') == spec['branch'] == source['source_branch'] and group.get('source_commit') == source['commit'] and
                group.get('minecraft') == spec['minecraft'] and group.get('java') == spec['java'] and
                group.get('compile_target') == spec['target'] and
                group.get('loader') == spec['loader'] and group.get('namespace') == spec['namespace'] and
                group.get('runtime_evidence') == {mc: evidence_record(source, name, mc) for mc in spec['minecraft']},
                f'{name}: source or runtime evidence differs from plan')
        filename = group.get('artifact', '')
        require(Path(filename).name == filename, 'unsafe artifact filename')
        digest = inspect_jar(directory / filename, plan['version'], name, spec)
        require(group.get('sha256') == digest and all(r['artifact_sha256'] == digest for r in group['runtime_evidence'].values()),
                f'{name}: artifact hash differs from manifest or runtime report')
        digests[filename] = digest
        sums.append(f'{digest}  {filename}')
    digests['release-manifest.json'] = hashlib.sha256(manifest_bytes).hexdigest()
    sums.append(f"{digests['release-manifest.json']}  release-manifest.json")
    checksums = asset_bytes(directory / 'SHA256SUMS')
    expected = ('\n'.join(sums) + '\n').encode('ascii')
    require(checksums in (expected, expected.replace(b'\n', b'\r\n')), 'checksum file differs')
    digests['SHA256SUMS'] = hashlib.sha256(checksums).hexdigest()
    require({p.name for p in directory.iterdir() if p.is_file()} == set(digests), 'unexpected release bundle files')
    return digests


def tag_target(repo, version):
    ref = api(f'repos/{repo}/git/ref/tags/{version}', allow_missing=True)
    if ref is None:
        return None
    obj = ref.get('object', {})
    require(obj.get('type') == 'tag', 'existing release tag is not annotated')
    tag = api(f"repos/{repo}/git/tags/{obj['sha']}")
    require(tag.get('tag') == version and tag.get('object', {}).get('type') == 'commit', 'invalid tag object')
    return tag['object']['sha']


def ensure_tag(repo, version, commit, allow_create):
    target = tag_target(repo, version)
    if target is None:
        require(allow_create, 'release tag does not exist')
        tag = mutate(f'repos/{repo}/git/tags', 'POST', {'tag': version, 'message': f'Release {version}',
                                                        'object': commit, 'type': 'commit'})
        try:
            mutate(f'repos/{repo}/git/refs', 'POST', {'ref': f'refs/tags/{version}', 'sha': tag['sha']})
        except Invalid:
            # A concurrent retry is safe only if it created the identical annotated tag.
            require(tag_target(repo, version) == commit, 'tag creation raced with a conflicting tag')
        target = tag_target(repo, version)
    require(target == commit, 'existing release tag points to another commit')


def asset_digests(release):
    assets = release.get('assets')
    require(isinstance(assets, list) and all(isinstance(a, dict) and isinstance(a.get('name'), str)
                                             and a['name'] for a in assets), 'invalid release asset inventory')
    digests = {a['name']: a.get('digest') for a in assets}
    require(len(digests) == len(assets), 'duplicate release assets')
    return digests


def check_assets(release, expected, complete):
    digests = asset_digests(release)
    for name, digest in digests.items():
        require(name in expected and digest == 'sha256:' + expected[name],
                f'conflicting, unexpected or unverifiable release asset: {name}')
    if complete:
        require(digests.keys() == expected.keys(), 'draft release assets are incomplete')
    return set(digests)


def release_body(cfg, plan):
    notes = '\n'.join(f'- {change}' for change in plan['changes'])
    # A shared JAR can target older bytecode than some of its games require.
    runtimes = read_json(RUNTIME_REQUIREMENTS)['versions']
    lines = []
    for group, spec in sorted(cfg['groups'].items()):
        filename = archive_name(plan['version'], group)
        by_java = {}
        for version in spec['minecraft']:
            by_java.setdefault(runtimes[version]['java'], []).append(version)
        for java, versions in by_java.items():
            lines.append(f"- Minecraft {', '.join(versions)}: `{filename}` "
                         f"(Java {java}+, Fabric Loader {spec['loader']}+)")
    downloads = '\n'.join(lines)
    entries = list(plan['known_limitations'])
    unobserved = [mc for name, spec in sorted(cfg['groups'].items())
                  if not plan['groups'][name].get('runtime_evidence') for mc in spec['minecraft']]
    if unobserved:
        entries.append('No installed-client, hardware GPU or multiplayer testing is claimed for '
                       'Minecraft ' + ', '.join(unobserved) + '.')
    limitations = '\n'.join(f'- {item}' for item in entries) or '- None recorded.'
    return (f"Planned for {plan['release_date']}. GitHub records the actual publication time.\n\n"
            f"## Changes\n\n{notes}\n\n"
            f'## Downloads and requirements\n\n{downloads}\n\n## Known limitations\n\n{limitations}\n\n'
            'See release-manifest.json and SHA256SUMS for source and integrity details.')


def check_draft(release, version, body):
    require(release.get('draft') is True and release.get('tag_name') == version and
            release.get('name') == version and release.get('body') == body and
            release.get('prerelease') is False, 'draft metadata differs from reviewed plan')


def check_publication(release, identity, version, body, files):
    require(isinstance(release, dict) and type(release.get('id')) is int and release['id'] == identity and
            release.get('draft') is False and release.get('prerelease') is False and
            release.get('tag_name') == release.get('name') == version and release.get('body') == body,
            'published release differs from reviewed draft')
    check_assets(release, files, True)
    stamp = release.get('published_at')
    require(isinstance(stamp, str) and len(stamp) == 20, 'missing publication time')
    datetime.strptime(stamp, '%Y-%m-%dT%H:%M:%SZ')
    return stamp


def draft_id(release, version):
    require(isinstance(release, dict) and release.get('draft') is True and
            release.get('tag_name') == version and type(release.get('id')) is int and release['id'] > 0,
            'expected an identified draft for the exact release tag')
    return release['id']


def find_draft(repo, version, expected_id=None):
    # GitHub only promises published releases by tag. The paginated listing
    # includes drafts for the release job's existing write identity.
    path = f'repos/{repo}/releases'
    tagged = api(f'{path}/tags/{version}', allow_missing=True)
    releases = page_list(path)
    require(all(isinstance(row, dict) and isinstance(row.get('tag_name'), str) for row in releases),
            'invalid release listing')
    matches = [row for row in releases if row['tag_name'] == version]
    if not matches:
        require(tagged is None and expected_id is None, 'release missing from listing')
        return None
    require(len(matches) == 1, 'ambiguous release tag')
    draft = matches[0]
    identity = draft_id(draft, version)
    require(expected_id is None or identity == expected_id, 'release draft identity changed')
    if tagged is not None:
        # Download counts and list order can change between the two reads.
        require(draft_id(tagged, version) == identity and
                all(tagged.get(k) == draft.get(k) for k in ('name', 'body', 'prerelease')) and
                asset_digests(tagged) == asset_digests(draft),
                'release listing and tag lookup disagree')
    return draft


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare-draft', 'publish'])
    parser.add_argument('--plan', required=True)
    parser.add_argument('--bundle', required=True)
    parser.add_argument('--coordinator-sha', required=True)
    args = parser.parse_args()
    try:
        cfg, plan = load_plan(args.plan)
        repo = os.environ.get('GITHUB_REPOSITORY', '')
        require(repo and repo.count('/') == 1, 'GITHUB_REPOSITORY is missing')
        files = verified_files(cfg, plan, args.bundle, args.coordinator_sha)
        environment = 'release-publication' if args.mode == 'publish' else 'release-draft'
        auditor = os.environ.get('RELEASE_AUDITOR_TOKEN')
        require(bool(auditor), 'RELEASE_AUDITOR_TOKEN is required for every write')
        def guard():
            write_token = os.environ.get('GH_TOKEN')
            try:
                os.environ['GH_TOKEN'] = auditor
                authorize(repo, cfg, plan, args.coordinator_sha, environment, for_write=True)
            finally:
                if write_token is None:
                    os.environ.pop('GH_TOKEN', None)
                else:
                    os.environ['GH_TOKEN'] = write_token
        global WRITE_GUARD
        WRITE_GUARD = guard
        version = plan['version']
        body = release_body(cfg, plan)
        release = find_draft(repo, version)
        if release is not None:
            require(tag_target(repo, version) is not None,
                    'an existing draft has no tag; repair it manually before retrying')
        ensure_tag(repo, version, args.coordinator_sha, args.mode == 'prepare-draft' and release is None)
        if release is None:
            require(args.mode == 'prepare-draft', 'draft release does not exist')
            release = mutate(f'repos/{repo}/releases', 'POST', {'tag_name': version, 'name': version,
                                                                 'body': body, 'draft': True, 'prerelease': False})
        identity = draft_id(release, version)
        check_draft(release, version, body)
        existing = check_assets(release, files, args.mode == 'publish')
        if args.mode == 'prepare-draft':
            for filename in sorted(set(files) - existing):
                upload = f"https://uploads.github.com/repos/{repo}/releases/{identity}/assets?name={quote(filename, safe='')}"
                payload = asset_bytes(Path(args.bundle) / filename, files[filename])
                mutate(upload, 'POST', payload, 'application/octet-stream')
            # GitHub computes asset digests asynchronously on some installations.
            for attempt in range(5):
                release = find_draft(repo, version, identity)
                check_draft(release, version, body)
                try:
                    check_assets(release, files, True)
                    break
                except Invalid:
                    if attempt == 4:
                        raise
                    time.sleep(2)
            print(f'Prepared draft release {version}; human review is still required.')
        else:
            # Re-read the draft and tag just before publishing; the write guard then
            # repeats authorization immediately before the PATCH.
            release = find_draft(repo, version, identity)
            check_draft(release, version, body)
            check_assets(release, files, True)
            require(tag_target(repo, version) == args.coordinator_sha, 'release tag changed')
            # A write may have taken effect even if the response or readback fails.
            # Do not retry the PATCH or claim success without confirming the public record.
            try:
                result = mutate(f'repos/{repo}/releases/{identity}', 'PATCH', {'draft': False})
                stamp = check_publication(result, identity, version, body, files)
                public = api(f'repos/{repo}/releases/tags/{version}')
                require(check_publication(public, identity, version, body, files) == stamp,
                        'publication time changed')
                require(tag_target(repo, version) == args.coordinator_sha, 'release tag changed after publication')
            except (Invalid, OSError, ValueError, TypeError, KeyError) as exc:
                raise Invalid(f'Publication unconfirmed. Inspect release {identity} and tag {version} '
                              f'before retrying. {exc}') from exc
            print(f'Published previously reviewed release {version} at {stamp}.')
    except (Invalid, OSError, ValueError, TypeError, KeyError) as exc:
        print(f'GitHub release failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
