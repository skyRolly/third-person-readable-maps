#!/usr/bin/env python3
"""Verify an audit producer's exact snapshot before publishing its artifact."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
REPORT_DIRECTORY = 'dependency-graph-reports'
MAX_JSON_BYTES = 8 * 1024 * 1024
SHA = re.compile(r'[0-9a-f]{40}')
FILENAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,220}\.json')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate snapshot JSON key')
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError('non-finite snapshot JSON number')


def git_environment(environment):
    env = {key: value for key, value in environment.items()
           if not key.upper().startswith('GIT_')}
    env.update(GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0')
    return env


def verify_snapshot(workspace, project_root, snapshot_path, source_sha, source_ref, environment):
    """Bind one generated file to the expected checkout and full branch ref."""
    workspace = Path(workspace).resolve()
    project_root = Path(project_root)
    if not project_root.is_absolute():
        project_root = workspace / project_root
    require(not project_root.is_symlink() and project_root.is_dir(),
            'audit source must be a real checkout directory')
    project_root = project_root.resolve()
    require(isinstance(source_sha, str) and SHA.fullmatch(source_sha) and source_sha != '0' * 40,
            'invalid audit source commit')
    require(isinstance(source_ref, str) and source_ref.isascii() and
            source_ref.startswith('refs/heads/') and len(source_ref) <= 1024,
            'audit source requires a full branch ref')
    env = git_environment(environment)
    ref_check = subprocess.run(['git', 'check-ref-format', source_ref], env=env,
                               capture_output=True, text=True, check=False)
    require(ref_check.returncode == 0, 'invalid audit source branch ref')
    worktree = subprocess.run(['git', '--no-replace-objects', '-C', str(project_root),
                               'rev-parse', '--show-toplevel'],
                              env=env, capture_output=True, text=True, check=True).stdout.rstrip('\r\n')
    require(Path(worktree).resolve() == project_root,
            'audit project root must be the exact Git worktree root')
    checkout = subprocess.run(['git', '--no-replace-objects', '-C', str(project_root),
                               'rev-parse', '--verify', 'HEAD^{commit}'],
                              env=env, capture_output=True, text=True, check=True).stdout.strip()
    require(checkout == source_sha, 'audit checkout does not match the expected source commit')

    require(isinstance(snapshot_path, (str, Path)) and str(snapshot_path),
            'missing generated audit snapshot path')
    selected = Path(snapshot_path)
    if not selected.is_absolute():
        selected = workspace / selected
    require(FILENAME.fullmatch(selected.name) is not None,
            'unsafe generated audit snapshot filename')
    reports = workspace / REPORT_DIRECTORY
    require(not reports.is_symlink() and reports.is_dir(),
            'audit snapshot directory must be a real directory')
    require(selected == reports / selected.name and not selected.is_symlink() and selected.is_file(),
            'audit snapshot must be the generated file in the report directory')
    snapshots = [path for path in reports.iterdir() if path.suffix == '.json']
    require(snapshots == [selected], 'audit requires exactly one generated snapshot')
    with selected.open('rb') as stream:
        raw = stream.read(MAX_JSON_BYTES + 1)
    require(len(raw) <= MAX_JSON_BYTES, 'audit snapshot exceeds the byte limit')
    snapshot = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs,
                          parse_constant=reject_constant)
    require(isinstance(snapshot, dict), 'audit snapshot must be a JSON object')
    require(snapshot.get('sha') == source_sha and snapshot.get('ref') == source_ref,
            'audit snapshot source SHA or branch ref mismatch')
    return {'source_sha': source_sha, 'source_ref': source_ref,
            'snapshot': REPORT_DIRECTORY + '/' + selected.name,
            'snapshot_sha256': hashlib.sha256(raw).hexdigest(),
            'artifact-name': 'dependency-graph_' + selected.name,
            # The first wildcard preserves the report directory in the archive.
            # The single-character range still matches only this literal file.
            'upload-path': '[d-d]ependency-graph-reports/' + selected.name}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, default=ROOT)
    parser.add_argument('--project-root', type=Path, required=True)
    parser.add_argument('--snapshot', required=True)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--source-ref', required=True)
    args = parser.parse_args(argv)
    result = verify_snapshot(args.workspace, args.project_root, args.snapshot,
                             args.source_sha, args.source_ref, os.environ)
    if os.environ.get('GITHUB_OUTPUT'):
        with Path(os.environ['GITHUB_OUTPUT']).open('a', encoding='utf-8', newline='\n') as output:
            for name in ('artifact-name', 'upload-path'):
                output.write(name + '=' + result[name] + '\n')
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print('Audit snapshot source verification failed: ' + str(error), file=sys.stderr)
        sys.exit(1)
