#!/usr/bin/env python3
"""Bind read-only dependency generation to the actual event source commit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+')
SHA = re.compile(r'[0-9a-f]{40}')
MAX_JSON = 8 * 1024 * 1024
REPORT_PATH = Path('dependency-graph-reports/ci-dependency-graph.json')
MAX_SOURCE_FILES = 32768
MAX_SOURCE_BYTES = 512 * 1024 * 1024
GENERATED_DIRECTORIES = frozenset(('.gradle', '.gradle-local', 'build',
                                   '.local-validation', 'dependency-graph-reports'))
# This repository's committed checkout contract is deliberately exact. Do not
# execute filters or consult mutable index, local, global or nested attributes
# to excuse changed source bytes. Unknown attribute contracts remain strict.
BAT_CRLF_ATTRIBUTES = (b'* text=auto eol=lf\n*.bat text eol=crlf\n'
                       b'gradlew text eol=lf\n*.jar binary\n')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate source metadata key')
        result[key] = value
    return result


def read_json(path, *, retain_bytes=False):
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON, 'source metadata exceeds byte limit')
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs)
    require(isinstance(value, dict), 'source metadata must be an object')
    return (value, raw) if retain_bytes else value


def expected_source(event, environment):
    repository = environment.get('GITHUB_REPOSITORY', '')
    require(isinstance(repository, str) and REPOSITORY.fullmatch(repository) and
            repository.split('/')[1] not in ('.', '..'),
            'invalid dependency source repository')
    require(event.get('repository', {}).get('full_name') == repository,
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
        require(pull.get('base', {}).get('repo', {}).get('full_name') == repository,
                'pull request base repository mismatch')
        sha = pull.get('head', {}).get('sha', '')
    else:
        require(kind in ('push', 'workflow_dispatch'), 'unsupported dependency producer event')
        prefixes = ('refs/heads/',) if kind == 'push' else ('refs/heads/', 'refs/tags/')
        require(isinstance(ref, str) and any(ref.startswith(prefix) and len(ref) > len(prefix)
                                            for prefix in prefixes),
                'dependency producer requires a branch ref' if kind == 'push' else
                'manual dependency producer requires a branch or tag ref')
        sha = environment.get('GITHUB_SHA', '')
        if kind == 'push':
            require(event.get('after') == sha and event.get('ref') == ref,
                    'push event source mismatch')
    require(isinstance(sha, str) and SHA.fullmatch(sha) and sha != '0' * 40,
            'invalid dependency source commit')
    return sha, ref


def git(root, environment, *arguments, input=None):
    # Only inspect local objects. Inherited selectors and replacement objects
    # cannot change which checkout this command verifies.
    root = Path(root).resolve()
    env = {key: value for key, value in environment.items() if not key.upper().startswith('GIT_')}
    env.update(GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0',
               GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
    return subprocess.run(['git', '--no-replace-objects', '-c', 'core.fsmonitor=false',
                           '-c', 'core.untrackedCache=false', '-C', str(root), *arguments],
                          input=input, env=env, check=True, capture_output=True, timeout=60).stdout


def actual_head(root, environment):
    root = Path(root).resolve()
    worktree = os.fsdecode(git(root, environment, 'rev-parse', '--show-toplevel')).rstrip('\r\n')
    require(Path(worktree).resolve() == root,
            'dependency project root must be the exact Git worktree root')
    value = git(root, environment, 'rev-parse', '--verify', 'HEAD^{commit}').decode('ascii').strip()
    require(SHA.fullmatch(value) is not None, 'invalid checked-out commit identity')
    return value


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')


def source_inventory(root, environment, source):
    """Check persisted checkout inputs against Git objects, without clean filters.

    This observes the source at a boundary. A same-account process can modify
    and restore inputs between observations; this is not a sandbox attestation.
    Generated output/cache directories are outside this tracked-source claim.
    """
    root = Path(root).resolve()
    tree = git(root, environment, 'rev-parse', '--verify', source + '^{tree}').decode('ascii').strip()
    require(SHA.fullmatch(tree) is not None, 'invalid dependency source tree')
    records = git(root, environment, 'ls-tree', '-rz', '--full-tree', source).split(b'\0')
    require(records[-1] == b'' and len(records) <= MAX_SOURCE_FILES + 1,
            'invalid or oversized dependency source inventory')
    entries = []
    for record in records[:-1]:
        metadata, raw_path = record.split(b'\t', 1)
        mode, kind, blob = metadata.decode('ascii').split()
        path = os.fsdecode(raw_path)
        require(kind == 'blob' and mode in ('100644', '100755') and SHA.fullmatch(blob),
                'dependency source contains a non-regular Git entry')
        require(path and not path.startswith('/') and
                all(part not in ('', '.', '..', '.git') for part in path.split('/')),
                'invalid dependency source path')
        entries.append({'path': path, 'mode': mode, 'git_blob': blob})
    requests = ''.join(entry['git_blob'] + '\n' for entry in entries).encode('ascii')
    sizes = git(root, environment, 'cat-file', '--batch-check', input=requests).decode('ascii').splitlines()
    require(len(sizes) == len(entries), 'dependency source blob inventory mismatch')
    total = 0
    for entry, row in zip(entries, sizes):
        blob, kind, size = row.split()
        require(blob == entry['git_blob'] and kind == 'blob' and size.isdecimal(),
                'invalid dependency source blob metadata')
        entry['bytes'] = int(size)
        total += entry['bytes']
    require(total <= MAX_SOURCE_BYTES, 'dependency source exceeds byte limit')
    attributes = [entry for entry in entries if Path(entry['path']).name == '.gitattributes']
    bat_crlf = (len(attributes) == 1 and attributes[0]['path'] == '.gitattributes' and
                attributes[0]['bytes'] == len(BAT_CRLF_ATTRIBUTES) and
                git(root, environment, 'cat-file', 'blob', attributes[0]['git_blob']) == BAT_CRLF_ATTRIBUTES)
    # No --filters or --textconv: repository configuration cannot execute a
    # helper or turn changed working bytes into an apparently matching blob.
    blobs = git(root, environment, 'cat-file', '--batch', input=requests)
    offset = 0
    for entry in entries:
        newline = blobs.index(b'\n', offset)
        expected_header = f'{entry["git_blob"]} blob {entry["bytes"]}'.encode('ascii')
        require(blobs[offset:newline] == expected_header, 'dependency source blob header mismatch')
        offset = newline + 1
        expected = blobs[offset:offset + entry['bytes']]
        offset += entry['bytes']
        require(blobs[offset:offset + 1] == b'\n', 'dependency source blob delimiter mismatch')
        offset += 1
        path = root / entry['path']
        require(path.resolve() == path, 'dependency source path traverses a symbolic link')
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode), 'dependency source must remain a regular file')
        if os.name != 'nt':
            require(bool(info.st_mode & 0o111) == (entry['mode'] == '100755'),
                    'dependency source executable mode mismatch: ' + entry['path'])
        converted = (expected.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
                     if bat_crlf and entry['path'].endswith('.bat') and b'\0' not in expected else expected)
        with path.open('rb') as stream:
            actual = stream.read(max(len(expected), len(converted)) + 1)
        require(actual in (expected, converted),
                'dependency source bytes differ from event commit: ' + entry['path'])
        entry['sha256'] = hashlib.sha256(expected).hexdigest()
        entry['checkout_bytes'] = len(actual)
        entry['checkout_sha256'] = hashlib.sha256(actual).hexdigest()
        entry['checkout_conversion'] = 'none' if actual == expected else 'committed-bat-crlf'
    require(offset == len(blobs), 'dependency source blob collection has trailing data')
    tracked = {entry['path'] for entry in entries}
    for directory, children, files in os.walk(root, followlinks=False):
        relative = Path(directory).relative_to(root)
        retained = []
        for name in children:
            path = Path(directory) / name
            parts = (*relative.parts, name)
            if parts == ('.git',):
                continue
            require(not path.is_symlink(), 'dependency checkout contains a symbolic-link directory')
            if ((len(parts) == 1 and name in GENERATED_DIRECTORIES) or name == '__pycache__'):
                continue
            retained.append(name)
        children[:] = retained
        for name in files:
            path = Path(directory) / name
            relative_file = path.relative_to(root).as_posix()
            if relative_file == '.git':
                continue  # Linked-worktree control file, already checked by Git.
            require(relative_file in tracked, 'untracked dependency input: ' + relative_file)
    return tree, entries


def verify(root, event, environment, snapshot=None, baseline=None):
    source, ref = expected_source(event, environment)
    checked_out = actual_head(root, environment)
    require(checked_out == source, 'dependency checkout must be the exact event source commit')
    tree, entries = source_inventory(root, environment, source)
    manifest = {'schema': 1, 'repository': environment['GITHUB_REPOSITORY'],
                'source_sha': source, 'source_tree': tree, 'event_ref': ref, 'files': entries}
    if baseline is not None:
        require(baseline == canonical_json(manifest),
                'dependency source manifest differs from the pre-generation baseline')
    if snapshot is not None:
        require(snapshot.get('sha') == source and snapshot.get('ref') == ref,
                'dependency snapshot SHA or event ref mismatch')
    return {'source_sha': source, 'actual_checkout_sha': checked_out, 'source_tree': tree,
            'event_ref': ref, 'snapshot_checked': snapshot is not None,
            'source_file_count': len(entries),
            'source_manifest_sha256': hashlib.sha256(canonical_json(manifest)).hexdigest(),
            'source_manifest': manifest}


def manifest_path(root, path):
    path = Path(path)
    require(path.name not in ('', '.', '..') and not path.is_symlink(),
            'invalid dependency source manifest path')
    path = path.parent.resolve() / path.name
    require(path != root and root not in path.parents,
            'dependency source manifest must be outside the project checkout')
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=Path(__file__).resolve().parents[1],
                        help='exact event-source checkout, independent of this verifier location')
    parser.add_argument('--snapshot', type=Path,
                        help='also verify the generated dependency snapshot SHA and event ref')
    manifests = parser.add_mutually_exclusive_group()
    manifests.add_argument('--write-source-manifest', type=Path,
                           help='exclusively create a baseline outside the project before generation')
    manifests.add_argument('--source-manifest', type=Path,
                           help='require the exact retained pre-generation source baseline')
    args = parser.parse_args(argv)
    root = args.project_root.resolve()
    event = read_json(os.environ['GITHUB_EVENT_PATH'])
    snapshot = None
    if args.snapshot is not None:
        report = args.snapshot if args.snapshot.is_absolute() else root / args.snapshot
        expected_report = root / REPORT_PATH
        # The upload pattern retains the report directory in the archive. Bind
        # it to exactly the action output that was checked, not another file
        # with matching contents or a symlink outside the checked project.
        # Resolve the parent so Windows short directory names and their long
        # spellings agree, while keeping the required filename literal.
        require(report.parent.resolve() / report.name == expected_report and report.resolve() == expected_report,
                'dependency snapshot output path mismatch')
        snapshot = read_json(report)
    baseline = None
    if args.source_manifest is not None:
        path = manifest_path(root, args.source_manifest)
        require(path.is_file(), 'dependency source manifest is unavailable')
        value, baseline = read_json(path, retain_bytes=True)
        require(baseline == canonical_json(value), 'dependency source manifest is not canonical JSON')
    receipt = verify(root, event, os.environ, snapshot, baseline)
    manifest = receipt.pop('source_manifest')
    if args.write_source_manifest is not None:
        require(snapshot is None, 'the source baseline must precede snapshot generation')
        path = manifest_path(root, args.write_source_manifest)
        data = canonical_json(manifest)
        require(len(data) <= MAX_JSON, 'dependency source manifest exceeds byte limit')
        with path.open('xb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        path.chmod(0o400)
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, ValueError) else type(error).__name__
        print('Dependency source verification failed: ' + message, file=sys.stderr)
        sys.exit(1)
