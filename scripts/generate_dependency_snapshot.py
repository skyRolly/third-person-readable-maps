#!/usr/bin/env python3
"""Generate one source-bound dependency snapshot without repository write authority.

Production runs bind to an actual product push. The isolated pilot restores an
explicitly reviewed inert bundle and labels its source separately from the
controller; its output is never eligible for production submission.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

REPOSITORY = 'skyRolly/third-person-readable-maps'
PRODUCT_REFS = frozenset(('refs/heads/mc/26.3', 'refs/heads/fix/maintenance-26.3-verifier-safety'))
PILOT_BRANCH = 'refs/heads/verification/round29-dependency-split'
PILOT_SOURCE = 'a50c1b4405e8679b698da2c25069165bbfcef8e5'
PILOT_TREE = '6721295bce1103e2ccd743070a9702bda4f408be'
PILOT_REF = 'refs/heads/round28-pr94-candidate'
PILOT_BUNDLE_SHA256 = '93e4286db41bbd0214c2cc2978897e5d0ff087a75037b8ff23f9a9ee4bd8b81b'
PUBLIC_PR = '538bc7abec0f2b7ff2ffb2d4346451cc5e93513a'
PUBLIC_BASE = '4970ce62eab73a99f27a8d01c23c42fc2d206d95'
SHA = re.compile(r'[0-9a-f]{40}')
BAT_ATTRIBUTES = b'* text=auto eol=lf\n*.bat text eol=crlf\ngradlew text eol=lf\n*.jar binary\n'
BAT_RAW_WRAPPER_ATTRIBUTES = BAT_ATTRIBUTES + b'gradlew.bat -text\n'
MAX_JSON = 8 * 1024 * 1024
MAX_SOURCE_BYTES = 64 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')


def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate JSON key')
        value[key] = item
    return value


def read_json(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON, 'JSON exceeds size bound')
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs)
    require(isinstance(value, dict), 'JSON root must be an object')
    return value, raw


def tool_environment():
    return {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
            'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_REPLACE_OBJECTS': '1',
            'GIT_OPTIONAL_LOCKS': '0', 'GIT_ALLOW_PROTOCOL': '', 'GIT_NO_LAZY_FETCH': '1'}


def git(root, *args):
    return subprocess.run(['/usr/bin/git', '--no-replace-objects', '-c', 'core.fsmonitor=false',
                           '-C', str(root), *args], env=tool_environment(), check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120).stdout


def inventory(root, source):
    root = Path(root).resolve(strict=True)
    require(git(root, 'rev-parse', '--verify', 'HEAD^{commit}').decode().strip() == source,
            'checkout does not match the selected source')
    require(Path(os.fsdecode(git(root, 'rev-parse', '--show-toplevel')).strip()).resolve() == root,
            'project must be the exact Git worktree root')
    tree = git(root, 'rev-parse', source + '^{tree}').decode().strip()
    require(SHA.fullmatch(tree), 'invalid source tree')
    records = git(root, 'ls-tree', '-rz', '--full-tree', source).split(b'\0')
    require(records[-1] == b'' and 1 < len(records) <= 2049, 'source file count outside bound')
    attributes_object = source + ':.gitattributes'
    attributes_size = int(git(root, 'cat-file', '-s', attributes_object))
    require(0 <= attributes_size <= MAX_SOURCE_BYTES, 'source inventory exceeds byte bound')
    attributes = git(root, 'cat-file', 'blob', attributes_object)
    require(len(attributes) == attributes_size, 'source blob size changed')
    files = []
    total = 0
    for row in records[:-1]:
        header, raw_path = row.split(b'\t', 1)
        mode, kind, blob = header.decode('ascii').split()
        relative = raw_path.decode('utf-8')
        require(kind == 'blob' and mode in ('100644', '100755') and SHA.fullmatch(blob),
                'source contains a non-regular Git entry')
        require(relative and not relative.startswith('/') and '\\' not in relative and
                all(part not in ('', '.', '..', '.git') for part in relative.split('/')),
                'invalid source path')
        path = root / relative
        for parent in path.parents:
            if parent == root:
                break
            require(not parent.is_symlink(), 'source parent must not be a symlink')
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and not path.is_symlink(), 'source file must be regular')
        require(bool(info.st_mode & 0o100) if mode == '100755' else not bool(info.st_mode & 0o111),
                'source executable mode differs')
        blob_size = int(git(root, 'cat-file', '-s', blob))
        require(0 <= blob_size <= MAX_SOURCE_BYTES - total, 'source inventory exceeds byte bound')
        raw = git(root, 'cat-file', 'blob', blob)
        require(len(raw) == blob_size, 'source blob size changed')
        remaining = MAX_SOURCE_BYTES - total - blob_size
        with path.open('rb') as stream:
            actual = stream.read(remaining + 1)
        require(len(actual) <= remaining, 'source inventory exceeds byte bound')
        total += len(raw) + len(actual)
        require(total <= MAX_SOURCE_BYTES, 'source inventory exceeds byte bound')
        expected = raw
        convert_batch = (relative.endswith('.bat') and
                         (attributes == BAT_ATTRIBUTES or
                          (attributes == BAT_RAW_WRAPPER_ATTRIBUTES and
                           relative.rsplit('/', 1)[-1] != 'gradlew.bat' and b'\0' not in raw)))
        if actual != raw and convert_batch:
            expected = raw.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
        require(actual == expected, 'tracked source bytes differ: ' + relative)
        files.append({'path': relative, 'mode': mode, 'git_blob': blob,
                      'blob_sha256': digest(raw), 'checkout_sha256': digest(actual), 'bytes': len(actual)})
    return {'source_commit': source, 'source_tree': tree, 'files': files}


def context(mode, environment):
    require(environment.get('GITHUB_REPOSITORY') == REPOSITORY, 'unexpected repository')
    require(environment.get('GITHUB_EVENT_NAME') == 'push', 'only actual push observations are supported')
    controller = environment.get('GITHUB_SHA', '')
    ref = environment.get('GITHUB_REF', '')
    require(SHA.fullmatch(controller) and controller != '0' * 40, 'invalid controller commit')
    event, _ = read_json(environment['GITHUB_EVENT_PATH'])
    require(event.get('repository', {}).get('full_name') == REPOSITORY and
            event.get('after') == controller and event.get('ref') == ref,
            'actual push event identity differs')
    run_id, attempt = int(environment['GITHUB_RUN_ID']), int(environment['GITHUB_RUN_ATTEMPT'])
    require(run_id > 0 and attempt > 0, 'invalid run identity')
    if mode == 'product-push':
        require(ref in PRODUCT_REFS, 'source branch is not approved for this rollout')
        require(environment.get('GITHUB_WORKFLOW_SHA') == controller,
                'product generator must execute its actual push workflow revision')
        source, source_ref = controller, ref
    else:
        require(mode == 'isolated-pilot' and ref == PILOT_BRANCH, 'unexpected isolated pilot context')
        source, source_ref = PILOT_SOURCE, PILOT_REF
    return {'schema': 1, 'mode': mode, 'repository': REPOSITORY, 'run_id': run_id,
            'run_attempt': attempt, 'event': 'push', 'controller_commit': controller,
            'source_commit': source, 'source_ref': source_ref}


def child_environment(project, evidence, identity, environment):
    java = Path(environment['JAVA_HOME']).resolve(strict=True)
    gradle_home = Path(environment['GRADLE_USER_HOME']).resolve(strict=True)
    require(gradle_home != project and project not in gradle_home.parents,
            'Gradle home must be outside product source')
    home, temporary, reports = evidence / 'home', evidence / 'temporary', evidence / 'graph'
    for path in (home, temporary, reports):
        path.mkdir(parents=True, exist_ok=False)
    correlator = 'pr94-dependency-split-' + identity['source_ref'].removeprefix('refs/heads/').replace('/', '_')
    result = tool_environment()
    result.update(PATH=str(java / 'bin') + ':' + str(Path(sys.executable).resolve().parent) + ':/usr/bin:/bin',
                  HOME=str(home), TMPDIR=str(temporary), TMP=str(temporary), TEMP=str(temporary),
                  JAVA_HOME=str(java), JAVA_HOME_25_X64=str(java), GRADLE_USER_HOME=str(gradle_home), TZ='UTC',
                  PYTHONDONTWRITEBYTECODE='1', PYTHONUTF8='1',
                  GITHUB_DEPENDENCY_GRAPH_ENABLED='true', GITHUB_DEPENDENCY_GRAPH_CONTINUE_ON_FAILURE='false',
                  GITHUB_DEPENDENCY_GRAPH_JOB_ID=str(identity['run_id']),
                  GITHUB_DEPENDENCY_GRAPH_JOB_CORRELATOR=correlator,
                  GITHUB_DEPENDENCY_GRAPH_SHA=identity['source_commit'],
                  GITHUB_DEPENDENCY_GRAPH_REF=identity['source_ref'],
                  GITHUB_DEPENDENCY_GRAPH_WORKSPACE=str(project), DEPENDENCY_GRAPH_REPORT_DIR=str(reports))
    require(not any('TOKEN' in name or name.startswith('ACTIONS_') or
                    name in ('GITHUB_ENV', 'GITHUB_OUTPUT', 'GITHUB_PATH', 'GITHUB_STEP_SUMMARY', 'GITHUB_STATE')
                    for name in result), 'candidate environment contains an authority or command channel')
    return result, reports / (correlator + '.json')


def restore_pilot(project, bundle):
    project, bundle = Path(project).resolve(), Path(bundle).resolve(strict=True)
    require(not project.exists(), 'pilot refuses to reuse a source directory')
    require(digest(bundle.read_bytes()) == PILOT_BUNDLE_SHA256, 'inert candidate bundle differs')
    env = tool_environment()
    env['GIT_ALLOW_PROTOCOL'] = 'https:file'
    env.pop('GIT_NO_LAZY_FETCH')
    def execute(*args):
        subprocess.run(['/usr/bin/git', '--no-replace-objects', *args], env=env, check=True, timeout=240)
    execute('clone', '--no-checkout', '--single-branch', '--branch', 'main',
            'https://github.com/' + REPOSITORY + '.git', str(project))
    for sha in (PUBLIC_PR, PUBLIC_BASE):
        execute('-C', str(project), 'fetch', '--no-tags', 'origin', sha)
    execute('-C', str(project), 'bundle', 'verify', str(bundle))
    execute('-C', str(project), 'fetch', '--no-tags', str(bundle), PILOT_REF + ':' + PILOT_REF)
    execute('-C', str(project), 'config', 'core.autocrlf', 'false')
    execute('-C', str(project), 'checkout', '--detach', PILOT_SOURCE)
    require(git(project, 'rev-parse', 'HEAD^{tree}').decode().strip() == PILOT_TREE,
            'restored pilot tree differs')


def generate(project, destination, mode):
    require(sys.platform == 'linux', 'this dependency producer is a Linux workflow')
    project, destination = Path(project).resolve(strict=True), Path(destination).resolve()
    require(destination != project and project not in destination.parents and not destination.exists(),
            'output must be a fresh directory outside product source')
    identity = context(mode, os.environ)
    destination.mkdir(parents=True)
    envelope, evidence = destination / 'snapshot', destination / 'evidence'
    envelope.mkdir(); evidence.mkdir()
    before = inventory(project, identity['source_commit'])
    before_raw = canonical(before)
    (evidence / 'source-before.json').write_bytes(before_raw)
    environment, snapshot_path = child_environment(project, evidence, identity, os.environ)
    init = Path(environment['GRADLE_USER_HOME']) / 'init.d' / 'gradle-actions.github-dependency-graph.init.gradle'
    require(init.is_file() and not init.is_symlink(), 'pinned setup-gradle graph init script is missing')
    command = [str(project / 'gradlew'), '--no-daemon', '--no-configuration-cache', '--console=plain',
               '--stacktrace', '-Dorg.gradle.configureondemand=false',
               '-Dorg.gradle.unsafe.isolated-projects=false', '-Dorg.gradle.isolated-projects=false',
               ':ForceDependencyResolutionPlugin_resolveAllDependencies']
    started = datetime.now(timezone.utc).isoformat()
    with (evidence / 'generation.log').open('xb') as log:
        subprocess.run([sys.executable, '-I', '-B', str(project / 'scripts/verify_gradle_wrapper.py'),
                        '--root', str(project)], cwd=project, env=environment, stdout=log,
                       stderr=subprocess.STDOUT, check=True, timeout=120)
        result = subprocess.run(command, cwd=project, env=environment, stdout=log,
                                stderr=subprocess.STDOUT, timeout=1200)
    after = inventory(project, identity['source_commit'])
    after_raw = canonical(after)
    (evidence / 'source-after.json').write_bytes(after_raw)
    (evidence / 'generation.json').write_bytes(canonical({'started_at_utc': started,
        'completed_at_utc': datetime.now(timezone.utc).isoformat(), 'exit': result.returncode,
        'command': command, 'child_environment_names': sorted(environment),
        'gradle_init_sha256': digest(init.read_bytes()), 'source_boundaries_equal': before_raw == after_raw,
        'scope': 'Read-only dependency resolution, with no build/test/reproduction or API submission.'}))
    require(result.returncode == 0, 'dependency generation failed; inspect retained generation.log')
    require(before_raw == after_raw, 'tracked source changed during dependency generation')
    require(snapshot_path.is_file() and not snapshot_path.is_symlink(), 'expected snapshot was not generated')
    snapshot, raw = read_json(snapshot_path)
    require(snapshot.get('sha') == identity['source_commit'] and snapshot.get('ref') == identity['source_ref'],
            'snapshot source identity differs')
    require(snapshot.get('job', {}).get('id') == str(identity['run_id']) and
            snapshot.get('job', {}).get('correlator') == environment['GITHUB_DEPENDENCY_GRAPH_JOB_CORRELATOR'],
            'snapshot run identity differs')
    require(isinstance(snapshot.get('manifests'), dict) and bool(snapshot['manifests']), 'snapshot has no manifests')
    (envelope / 'snapshot.json').write_bytes(raw)
    identity.update(source_tree=before['source_tree'], source_files=len(before['files']),
                    source_before_sha256=digest(before_raw), source_after_sha256=digest(after_raw),
                    snapshot_sha256=digest(raw))
    (envelope / 'provenance.json').write_bytes(canonical(identity))
    print(json.dumps({'mode': mode, 'source': identity['source_commit'], 'tree': identity['source_tree'],
                      'source_files': len(before['files']), 'snapshot_sha256': digest(raw),
                      'snapshot_bytes': len(raw), 'api_submission_performed': False}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('restore-pilot', 'generate'))
    parser.add_argument('--project-root', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--mode', choices=('product-push', 'isolated-pilot'), default='product-push')
    args = parser.parse_args()
    if args.operation == 'restore-pilot':
        require(args.bundle is not None, 'pilot bundle is required')
        restore_pilot(args.project_root, args.bundle)
    else:
        require(args.output_dir is not None, 'output directory is required')
        generate(args.project_root, args.output_dir, args.mode)


if __name__ == '__main__':
    main()
