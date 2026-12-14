#!/usr/bin/env python3
"""Restore one pinned maintenance component for an actual isolated push run.

The controller is the real verification-branch event commit. The component is
the reviewed detached product commit below. Restoration executes Git only;
the workflow subsequently invokes that component's bounded ordinary runner.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

REPOSITORY = 'skyRolly/third-person-readable-maps'
BRANCH = 'refs/heads/verification/round29-pr94-maintenance'
WORKFLOW = '.github/workflows/round29-pr94-maintenance.yml'
HELPER = 'scripts/restore_round29_maintenance_source.py'
BUNDLE_PATH = 'verification/round29-sources/pr94-regression-controls-candidate.bundle'
BUNDLE_SHA256 = '5e5b4003d86ed3f7cf13d9d1ffd7b7649e83c691ae8d30d1d184c061b4200b49'
BUNDLE_BYTES = 153983
SOURCE_COMMIT = 'f6693ccf90661e0196f56b49397db34c55dcd227'
SOURCE_TREE = 'dc5c4f629c45868be3944485224191d5d5451669'
SOURCE_PARENT = '7fbad64d5b23d15f0b272eb742f09ff38d44f21c'
BUNDLE_REF = 'refs/heads/round29-pr94-maintenance-reviewed'
PUBLIC_COMMITS = (
    '538bc7abec0f2b7ff2ffb2d4346451cc5e93513a',
    '4970ce62eab73a99f27a8d01c23c42fc2d206d95',
)
SHA = re.compile(r'[0-9a-f]{40}')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def context(environment, event):
    commit = environment.get('GITHUB_SHA', '')
    require(environment.get('GITHUB_REPOSITORY') == REPOSITORY and
            event.get('repository', {}).get('full_name') == REPOSITORY,
            'unexpected verification repository')
    require(environment.get('GITHUB_EVENT_NAME') == 'push' and
            environment.get('GITHUB_REF') == BRANCH and event.get('ref') == BRANCH and
            SHA.fullmatch(commit) and commit != '0' * 40 and
            event.get('after') == commit and not event.get('deleted'),
            'restoration requires the actual dedicated verification push')
    require(environment.get('GITHUB_WORKFLOW_REF') == REPOSITORY + '/' + WORKFLOW + '@' + BRANCH and
            environment.get('GITHUB_WORKFLOW_SHA') == commit,
            'workflow controller differs from the actual push')
    return commit


def bundle_bytes(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == BUNDLE_BYTES,
            'inert component bundle size/type differs')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == BUNDLE_SHA256, 'inert component bundle digest differs')
    header = raw.split(b'\n\n', 1)[0].decode('utf-8').splitlines()
    require(header[0] == '# v2 git bundle' and len(header) == 4 and
            tuple(row[1:].split(' ', 1)[0] for row in header[1:3]) == PUBLIC_COMMITS and
            header[3] == SOURCE_COMMIT + ' ' + BUNDLE_REF,
            'inert component bundle source/prerequisites differ')
    return raw


def tool_environment(slot, git):
    home = slot / 'home'
    home.mkdir()
    allowed = {'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMDATA'}
    result = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    paths = [str(git.parent), str(Path(sys.executable).resolve().parent)]
    if os.name == 'nt':
        paths.append(str(Path(result.get('SYSTEMROOT', 'C:/Windows')) / 'System32'))
    else:
        paths.extend(('/usr/bin', '/bin'))
    result.update(PATH=os.pathsep.join(paths), HOME=str(home), USERPROFILE=str(home),
                  TMPDIR=str(slot), TMP=str(slot), TEMP=str(slot),
                  GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                  GIT_TERMINAL_PROMPT='0', GCM_INTERACTIVE='never',
                  GIT_NO_REPLACE_OBJECTS='1', GIT_ALLOW_PROTOCOL='https:file',
                  GIT_LFS_SKIP_SMUDGE='1', LANG='C.UTF-8', LC_ALL='C.UTF-8')
    require(not any(key.startswith(('GITHUB_', 'ACTIONS_')) or 'TOKEN' in key for key in result),
            'Git restoration environment contains authority variables')
    return result


def main():
    workspace = Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True)
    require(Path(__file__).resolve() == workspace / HELPER, 'restoration helper is outside controller checkout')
    event_path = Path(os.environ['GITHUB_EVENT_PATH'])
    require(event_path.stat().st_size <= 8 * 1024 * 1024, 'event exceeds size limit')
    controller = context(os.environ, json.loads(event_path.read_bytes()))
    raw = bundle_bytes(workspace / BUNDLE_PATH)
    temporary = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    evidence = temporary / 'maintenance-restore-evidence'
    source = temporary / 'round29-maintenance-component'
    require(not evidence.exists() and not source.exists(), 'restoration requires fresh directories')
    evidence.mkdir()
    git = Path(shutil.which('git') or '').resolve(strict=True)
    environment = tool_environment(evidence, git)
    operations = []
    receipt = {'schema': 1, 'repository': REPOSITORY, 'controller_commit': controller,
               'controller_ref': BRANCH, 'source_commit': SOURCE_COMMIT, 'source_tree': SOURCE_TREE,
               'source_ref': None, 'source_mode': 'isolated-pilot', 'public_prerequisites': PUBLIC_COMMITS,
               'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': os.environ['GITHUB_RUN_ATTEMPT'],
               'workflow_ref': os.environ['GITHUB_WORKFLOW_REF'],
               'workflow_sha': os.environ['GITHUB_WORKFLOW_SHA'],
               'bundle_bytes': len(raw), 'bundle_sha256': BUNDLE_SHA256,
               'restoration_passed': False, 'production_event_validation': False,
               'publication_ready': False, 'operations': operations}

    def execute(*args):
        output = subprocess.run([str(git), '--no-replace-objects', *map(str, args)], env=environment,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240)
        operations.append({'args': [str(arg) for arg in args], 'exit': output.returncode,
                           'output': output.stdout.decode('utf-8', errors='replace')})
        require(output.returncode == 0, 'Git restoration failed; see original restoration operations')
        return output.stdout

    try:
        actual = execute('-C', workspace, 'show', '-s', '--format=%H %T %P', 'HEAD').decode().strip().split()
        require(actual[0] == controller, 'actual controller checkout differs from event')
        receipt.update(controller_tree=actual[1], controller_parents=actual[2:])
        require(execute('-C', workspace, 'show', 'HEAD:' + HELPER) == Path(__file__).read_bytes(),
                'restoration helper differs from actual controller commit')
        execute('-c', 'init.templateDir=', 'init', '--initial-branch=restored-component', source)
        execute('-C', source, 'remote', 'add', 'origin', 'https://github.com/' + REPOSITORY + '.git')
        for number, sha in enumerate(PUBLIC_COMMITS):
            execute('-C', source, 'fetch', '--no-tags', 'origin', sha + ':refs/remotes/public/prerequisite-' + str(number))
            require(execute('-C', source, 'rev-parse', sha + '^{commit}').decode().strip() == sha,
                    'public prerequisite commit differs')
        execute('-C', source, 'bundle', 'verify', workspace / BUNDLE_PATH)
        require(execute('-C', source, 'bundle', 'list-heads', workspace / BUNDLE_PATH).decode().strip() ==
                SOURCE_COMMIT + ' ' + BUNDLE_REF, 'bundle advertises a different component')
        execute('-C', source, 'fetch', '--no-tags', workspace / BUNDLE_PATH, BUNDLE_REF + ':' + BUNDLE_REF)
        execute('-C', source, 'config', 'core.autocrlf', 'false')
        execute('-C', source, 'config', 'core.longpaths', 'true')
        execute('-C', source, 'checkout', '--detach', SOURCE_COMMIT)
        actual_source = execute('-C', source, 'show', '-s', '--format=%H %T %P', 'HEAD').decode().strip().split()
        require(actual_source == [SOURCE_COMMIT, SOURCE_TREE, SOURCE_PARENT], 'restored source identity differs')
        receipt.update(restoration_passed=True, source_parents=actual_source[2:])
    finally:
        (evidence / 'restoration.json').write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    print('Restored pinned maintenance component; actual verification event identity is unchanged.', flush=True)


if __name__ == '__main__':
    main()
