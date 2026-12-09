#!/usr/bin/env python3
"""Collect and compare ordinary coordinator observations on isolated hosts."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile

BASE = '589f313fde7266a093acde39c63e3a3287237445'
PUBLIC = '07d61cd9014ceb8155a55abe8e8baa21b2c052c3'
REVIEWED = 'b93ce40f313b938c4fc0efe0f8db85aba061d179'
PLATFORMS = ('Linux', 'Windows')
EVENTS = ('push-head', 'pr-merge-witness')
FROZEN = ('.github/workflows', 'docs/dependency-submission-policy.json',
          'docs/owner-only-integration-policy.md', 'scripts/authorize_release.py')
RUNNER_PATH = 'scripts/run_coordinator_owner_route.py'
CONTROL_PATH = 'tests/test_coordinator_owner_route.py'
ROUTE_PATHS = {'docs/worklogs/coordinator-owner-route.md', RUNNER_PATH, CONTROL_PATH}
# Recomputed after the route control sources are reviewed.
CONTROL_SHA256 = '4546bb1c6098b3e31e324da688fa00cf0fca40b656373ce722fa1b77ab9431d3'
COMMON = {
    'route-controls': CONTROL_PATH,
    'publication-review': 'tests/test_coordinator_publication_review.py',
    'workflow-static': 'tests/test_critical_reachability_workflow.py',
    'evidence-lifecycle': 'tests/test_evidence_lifecycle.py',
    'retained-issue45': 'scripts/validate_critical_reachability_evidence.py',
    'selected-evidence': 'scripts/check_candidate_evidence_selection.py',
}
LINUX = {
    'receipt-durability': 'tests/test_dependency_receipt_io.py',
    'supervisor-ordinary': 'tests/test_supervisor_attempt_journal.py',
}
OID = re.compile(r'[0-9a-f]{40}')
SHA256 = re.compile(r'[0-9a-f]{64}')
MACHINE = re.compile(r'[A-Za-z0-9_.-]+')
PYTHON_VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:(?:a|b|rc)[0-9]+)?\+?')
UTC_TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
                      r'(?:\.[0-9]{1,6})?(?:Z|\+00:00)')
BOOTSTRAP = '''
import json
from pathlib import Path
import runpy
import sys

entry, imports = sys.argv[1:]
root = Path.cwd().resolve()
try:
    if entry.startswith('tests/'):
        sys.argv = ['unittest', 'discover', '-s', 'tests', '-p', Path(entry).name, '-v']
        runpy.run_module('unittest', run_name='__main__')
    else:
        sys.path.insert(0, str(root / 'scripts'))
        sys.argv = [entry]
        runpy.run_path(entry, run_name='__main__')
finally:
    sources = set()
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name and Path(name).resolve().is_relative_to(root):
            sources.add(Path(name).resolve().relative_to(root).as_posix())
    with Path(imports).open('x', encoding='ascii') as stream:
        json.dump(sorted(sources | {entry}), stream, ensure_ascii=True)
'''


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + '\n').encode('ascii')


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def environment(git, temporary):
    # Pass only platform paths needed to launch the reviewed tools. In
    # particular, do not copy the caller environment or emit its values.
    env = {key: os.environ[key] for key in ('SYSTEMROOT', 'WINDIR') if key in os.environ}
    trusted_path = [str(git.parent)]
    if os.name == 'nt' and 'SYSTEMROOT' in env:
        trusted_path.append(str(Path(env['SYSTEMROOT']) / 'System32'))
    elif os.name == 'posix':
        trusted_path.extend(('/bin', '/usr/bin'))
    env.update(PATH=os.pathsep.join(trusted_path), TEMP=str(temporary),
               TMP=str(temporary), TMPDIR=str(temporary), GIT_CONFIG_NOSYSTEM='1',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS='1',
               GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0',
               GIT_TERMINAL_PROMPT='0', PYTHONDONTWRITEBYTECODE='1')
    return env


def git_read(repo, git, env, *args):
    return subprocess.check_output([str(git), '-C', str(repo), *args], env=env, timeout=40)


def identity(repo, git, env, requested):
    require(OID.fullmatch(requested), 'a full source identity is required')
    commit, tree, *parents = git_read(repo, git, env, 'show', '-s', '--no-show-signature',
                                      '--format=%H %T %P', requested).decode('ascii').split()
    require(commit == requested and all(OID.fullmatch(oid) for oid in (tree, *parents)),
            'Git did not return the requested object identity')
    return {'commit': commit, 'tree': tree, 'parents': parents}


def bind_checkout(checkout, candidate, event):
    if event == 'push-head':
        require(checkout == candidate, 'push observation must check out the exact candidate')
    else:
        require(checkout['parents'] == [BASE, candidate['commit']] and
                checkout['tree'] == candidate['tree'], 'PR witness parents or tree differ')


def bind_review_inputs(raw_diff, runner, controls):
    fields = raw_diff.decode('utf-8').split('\0')
    require(fields[-1] == '' and len(fields) == 2 * len(ROUTE_PATHS) + 1,
            'candidate changes paths beyond the reviewed overlay')
    require(set(zip(fields[:-1:2], fields[1:-1:2])) == {('A', path) for path in ROUTE_PATHS},
            'candidate changes paths beyond the reviewed overlay')
    require(runner == Path(__file__).read_bytes() and sha(controls) == CONTROL_SHA256,
            'candidate runner or its reviewed control bytes differ')


def sources(repo, git, env, candidate):
    for previous, successor in ((BASE, PUBLIC), (PUBLIC, REVIEWED), (REVIEWED, candidate)):
        require(OID.fullmatch(successor), 'a full successor identity is required')
        git_read(repo, git, env, 'merge-base', '--is-ancestor', previous, successor)
    current = git_read(repo, git, env, 'ls-tree', '-rz', candidate, '--', *FROZEN)
    prior = git_read(repo, git, env, 'ls-tree', '-rz', REVIEWED, '--', *FROZEN)
    require(current == prior, 'workflow or integration gate differs from the reviewed source')
    changes = git_read(repo, git, env, 'diff', '--no-renames', '--name-status', '-z', REVIEWED, candidate)
    bind_review_inputs(changes, git_read(repo, git, env, 'show', f'{candidate}:{RUNNER_PATH}'),
                       git_read(repo, git, env, 'show', f'{candidate}:{CONTROL_PATH}'))
    return identity(repo, git, env, candidate), sha(current)


def checkout_files(repo, git, env, commit):
    require(not git_read(repo, git, env, 'status', '--porcelain=v1', '-z', '-uall',
                         '--ignored=matching'), 'checkout contains changed or extra inputs')
    entries = git_read(repo, git, env, 'ls-tree', '-rz', commit).decode('utf-8').split('\0')
    verified = {}
    directory_entries = {}
    for entry in filter(None, entries):
        descriptor, name = entry.split('\t', 1)
        mode, kind, oid = descriptor.split()
        path = repo
        for component in name.split('/'):
            directory = path.as_posix()
            if directory not in directory_entries:
                directory_entries[directory] = {child.name for child in path.iterdir()}
            require(component in directory_entries[directory],
                    'checkout lacks exact path spelling: ' + name)
            path /= component
        require(kind == 'blob' and mode in ('100644', '100755') and
                path.resolve() == path and stat.S_ISREG(path.lstat().st_mode),
                'tracked source path is not a regular file: ' + name)
        raw = path.read_bytes()
        header = b'blob ' + str(len(raw)).encode('ascii') + b'\0'
        require(hashlib.sha1(header + raw).hexdigest() == oid,
                'checked-out bytes differ from Git: ' + name)
        verified[name] = sha(raw)
    require(verified, 'no exact-source files found')
    return verified


def plan(system):
    require(system in PLATFORMS, 'only native Linux and Windows observations have route slots')
    return COMMON | (LINUX if system == 'Linux' else {})


def observed_outcome(exit_code, log, entry=''):
    if exit_code is None:
        return 'timeout'
    if exit_code != 0:
        return 'failure'
    if re.search(rb'(?m)^OK \(skipped=[1-9][0-9]*\)\r?$', log):
        return 'passed-with-skips'
    if entry.startswith('tests/') and (not re.search(rb'(?m)^Ran [1-9][0-9]* tests? in ', log) or
                                      not re.search(rb'(?m)^OK\r?$', log)):
        return 'test-execution-unconfirmed'
    return 'success'


def observe(repo, out, env, entries, verified):
    results = []
    for name, entry in entries.items():
        imports = out / (name + '.imports.json')
        command = [sys.executable, '-I', '-S', '-B', '-X', 'utf8', '-c', BOOTSTRAP, entry, str(imports)]
        start = timestamp()
        try:
            child = subprocess.run(command, cwd=repo, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=90)
            exit_code, raw = child.returncode, child.stdout
        except subprocess.TimeoutExpired as timeout:
            exit_code, raw = None, timeout.stdout or b''
        (out / (name + '.log')).write_bytes(raw)
        import_bytes = imports.read_bytes() if imports.is_file() else None
        names = json.loads(import_bytes) if import_bytes is not None else []
        require(all(path in verified for path in names), 'import outside exact tracked inputs')
        result = {'id': name, 'entrypoint': entry, 'started_at_utc': start, 'ended_at_utc': timestamp(),
                  'exit': exit_code, 'outcome': observed_outcome(exit_code, raw, entry), 'log_sha256': sha(raw),
                  'imports_sha256': sha(import_bytes) if import_bytes is not None else None,
                  'project_source_sha256': {path: verified[path] for path in names}}
        if exit_code == 0:
            require(entry in names, 'successful step lacks its entrypoint witness')
        results.append(result)
    return results


def receipt_time(value):
    require(isinstance(value, str) and UTC_TIME.fullmatch(value), 'invalid route UTC timestamp')
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as error:
        raise ValueError('invalid route UTC timestamp') from error


def validate_observation_metadata(row):
    machine, python = row.get('machine'), row.get('python')
    require(isinstance(machine, str) and MACHINE.fullmatch(machine) and
            isinstance(python, str) and PYTHON_VERSION.fullmatch(python),
            'invalid route machine or Python version')
    for key in ('python_sha256', 'git_sha256'):
        digest = row.get(key)
        require(isinstance(digest, str) and SHA256.fullmatch(digest), 'invalid route executable digest: ' + key)
    observed = receipt_time(row.get('observed_at_utc'))
    previous_end = None
    for result in row['results']:
        start = receipt_time(result.get('started_at_utc'))
        end = receipt_time(result.get('ended_at_utc'))
        require(start <= end <= observed and (previous_end is None or previous_end <= start),
                'invalid route command chronology: ' + result['id'])
        previous_end = end


def validate_receipt(path, candidate, frozen, verified, repo, git, env):
    row = json.loads(path.read_bytes())
    require(row['candidate'] == candidate and row['frozen_gate_inventory_sha256'] == frozen,
            'route observation source differs')
    require(type(row['schema']) is int and row['schema'] == 1 and
            row['event'] in EVENTS and row['publication_ready'] is False,
            'route observation event or authority differs')
    checkout = identity(repo, git, env, row['checkout']['commit'])
    require(row['checkout'] == checkout, 'route checkout object differs')
    bind_checkout(checkout, candidate, row['event'])
    expected = plan(row['system'])
    require(row['verified_checkout_sha256'] == sha(canonical(verified)), 'checkout file inventory differs')
    require([entry['id'] for entry in row['results']] == list(expected), 'route command scope differs')
    validate_observation_metadata(row)
    for entry in row['results']:
        name = entry['id']
        raw = (path.parent / (name + '.log')).read_bytes()
        imports = entry['project_source_sha256']
        artifact = path.parent / (name + '.imports.json')
        import_bytes = artifact.read_bytes() if artifact.is_file() else None
        names = json.loads(import_bytes) if import_bytes is not None else []
        require((sha(import_bytes) if import_bytes is not None else None) == entry['imports_sha256'] and
                names == sorted(imports), 'route import evidence differs: ' + name)
        require(entry['exit'] is None or type(entry['exit']) is int, 'invalid route exit status')
        require(entry['entrypoint'] == expected[name] and entry['log_sha256'] == sha(raw) and
                entry['outcome'] == observed_outcome(entry['exit'], raw, expected[name]) and
                all(p in verified and verified[p] == digest for p, digest in imports.items()),
                'route command evidence differs: ' + name)
        require(entry['exit'] != 0 or expected[name] in imports, 'missing actual source witness')
    return row


def summarize(rows, candidate):
    slots = {(row['system'], row['event']) for row in rows}
    require(len(slots) == len(rows), 'repeat receipt for one platform and source mode')
    passed = {(row['system'], row['event']) for row in rows
              if all(result['outcome'] == 'success' for result in row['results'])}
    requested = {(system, event) for system in PLATFORMS for event in EVENTS}
    return {'candidate': candidate, 'reported_slots': sorted(slots), 'passed_slots': sorted(passed),
            'failed_or_incomplete_slots': sorted(slots - passed), 'missing_slots': sorted(requested - slots),
            'publication_ready': False,
            'scope': 'Local evidence consistency only. Independently verify host and original execution.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--candidate', required=True)
    modes = parser.add_subparsers(dest='mode', required=True)
    run = modes.add_parser('run')
    run.add_argument('--event', choices=EVENTS, required=True)
    run.add_argument('--output', type=Path, required=True)
    compare = modes.add_parser('compare')
    compare.add_argument('receipts', nargs='+', type=Path)
    args = parser.parse_args()
    try:
        repo = args.repo.resolve(strict=True)
        git = Path(shutil.which('git') or '').resolve(strict=True)
        python = Path(sys.executable).resolve(strict=True)
        require(all(tool.is_file() and not tool.is_relative_to(repo) for tool in (git, python)),
                'trusted Git and Python executables must be outside the checkout')
        with tempfile.TemporaryDirectory(prefix='coordinator-owner-') as temporary:
            env = environment(git, temporary)
            candidate, frozen = sources(repo, git, env, args.candidate)
            checked = git_read(repo, git, env, 'rev-parse', '--verify', 'HEAD').decode('ascii').strip()
            checkout = identity(repo, git, env, checked)
            verified = checkout_files(repo, git, env, checkout['commit'])
            require(checkout['tree'] == candidate['tree'], 'local file source tree differs')
            if args.mode == 'run':
                bind_checkout(checkout, candidate, args.event)
                out = args.output.resolve()
                require(not out.is_relative_to(repo), 'observation directory must be outside the checkout')
                out.mkdir(mode=0o700)
                system = platform.system()
                results = observe(repo, out, env, plan(system), verified)
                require(checkout_files(repo, git, env, checkout['commit']) == verified,
                        'changed input after ordinary controls')
                receipt = {'schema': 1, 'event': args.event, 'system': system, 'observed_at_utc': timestamp(),
                           'machine': platform.machine(),
                           'python': platform.python_version(), 'python_sha256': sha(Path(sys.executable).read_bytes()),
                           'git_sha256': sha(git.read_bytes()),
                           'candidate': candidate, 'checkout': checkout, 'publication_ready': False,
                           'frozen_gate_inventory_sha256': frozen, 'verified_checkout_sha256': sha(canonical(verified)),
                           'results': results}
                validate_observation_metadata(receipt)
                (out / 'receipt.json').write_bytes(canonical(receipt))
                return 0 if all(row['outcome'] == 'success' for row in results) else 1
            rows = [validate_receipt(path, candidate, frozen, verified, repo, git, env) for path in args.receipts]
            print(canonical(summarize(rows, candidate)).decode('ascii'), end='')
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f'coordinator owner route refused: {type(error).__name__}: {error}\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
