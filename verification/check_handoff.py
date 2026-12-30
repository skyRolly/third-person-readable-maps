"""Exact checkout verification plus an isolated Windows requirements control."""
from contextlib import redirect_stdout
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import unittest

root = Path.cwd()
HEAD = '8c11386f5ceb1a34c96295f44349a500ff0ee6f2'
TREE = 'd22fb89970a2b5f6dee97080dec3fc67cb01f298'
PINS = {
    "docs/legacy-dry-run-1.0.0-2026-11-14/hierarchy-2026-11-15/candidate-compatibility.json": "7964647b689799a5bba7378ded64fe3364df2aa568710561f62e9b99716202b7",
    "release/compatibility.json": "e76f2f2cb6d1998001bfe4d24512a867e4b743da573de0729b8478af8ef5907f",
    "release/maintenance-targets.json": "cd3f79b1149aab840d0bce59c426bef348cb26beb15e7aab84895ad131cfa043",
    "release/minecraft-runtime-requirements.json": "894b2176d050f35ecb9bb205e3b7a2b97cdd229c289198709d81ed5012a12c11",
    "scripts/release.py": "f969235b9d2d95cd849957522d80e2050807519f4d79a4d642b99aa0a38aad45",
    "scripts/release_github.py": "9d014d38850bf699702ff2915a8018c1ce2933dee3f19095918460bed626e69f",
    "tests/test_release.py": "dd7a1f8ca6ae61d49fc28cb0b347b0e8b354ac057dfa2204a393b6e10054ea2b"
}
TESTS = [
    "test_release.ReleaseValidationTests.test_download_notes_distinguish_game_runtimes_for_a_shared_jar"
]


def git(*args):
    return subprocess.check_output(['git', '--no-replace-objects', '-c', 'core.longpaths=true',
                                    '-c', 'core.autocrlf=false', *args], timeout=90)


def verify():
    if sys.flags.optimize or sys.version_info[:3] != (3, 15, 2) or platform.system() != 'Windows':
        raise ValueError('unexpected Python runtime')
    if git('rev-parse', 'HEAD', 'HEAD^{tree}').decode().split() != [HEAD, TREE]:
        raise ValueError('commit or tree differs')
    status = git('status', '--porcelain', '-z', '--untracked-files=all')
    if status:
        raise ValueError('dirty source under checkout settings: ' + str(len(status.split(b"\0")) - 1))
    for name, pin in PINS.items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != pin:
            raise ValueError(name)


def compare_worktree():
    """Use the checked tree as a byte inventory, independently of Git status caching."""
    listing = git('ls-tree', '-rz', '--full-tree', HEAD)
    base = Path('\\\\?\\' + str(root)) if platform.system() == 'Windows' else root
    lengths = {}
    for entry in listing.rstrip(b'\0').split(b'\0'):
        meta, rel = entry.split(b'\t', 1)
        mode, kind, blob = meta.split()
        path = rel.decode('ascii')
        if (mode != b'100644' or kind != b'blob' or rel in lengths or
                any(p in ('', '.', '..') for p in path.split('/')) or '\\' in path or ':' in path):
            raise ValueError('unexpected source index')
        src = base / path
        if not src.is_file() or src.is_symlink() or src.stat().st_size > 32 * 1024 * 1024:
            raise ValueError('source item missing or unsupported: ' + path)
        raw = src.read_bytes()
        if hashlib.sha1(b'blob %d\0' % len(raw) + raw).hexdigest().encode('ascii') != blob:
            raise ValueError('working bytes differ: ' + path)
        lengths[rel] = len(str(root / path))
    if len(lengths) != 2822:
        raise ValueError('different source coverage')
    long_names = {p for p, size in lengths.items() if size >= 260}
    return dict(files=len(lengths), tree_listing_sha256=hashlib.sha256(listing).hexdigest(),
                max_chars=max(lengths.values()), over_limit=len(long_names), configured_changes=0)


def offline():
    attempts = []

    def reject_external(event, args):
        if event.startswith(('socket.', 'http.client.', 'urllib.', 'subprocess.', 'os.exec',
                             'os.system', 'os.spawn', 'os.startfile', 'os.posix_spawn',
                             '_winapi.CreateProcess')):
            attempts.append(event)
            raise RuntimeError('no external calls in test child')

    sys.addaudithook(reject_external)
    sys.path[:0] = [str(root/'tests'), str(root/'scripts')]
    with redirect_stdout(io.StringIO()):
        cases = unittest.defaultTestLoader.loadTestsFromNames(TESTS)
        result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(cases)
        if (not result.wasSuccessful() or result.testsRun != len(TESTS) or
                result.skipped or result.expectedFailures or result.unexpectedSuccesses):
            raise ValueError('offline controls incomplete')
        import rehearsal_inputs
        import release
        import release_github
        # Use the reviewed compatibility inventory as a read-only projection.
        # No plan, release file, installation or eligibility record is created.
        cfg = release.read_json(rehearsal_inputs.CONFIG)
        active = release.read_json('release/compatibility.json')
        source = release.read_json('release/maintenance-targets.json')['groups']
        games = release.read_json(release.RUNTIME_REQUIREMENTS)['versions']
        if set(cfg['groups']) != set(source) or len(source) != 13 or len(active['groups']) != 3:
            raise ValueError('product groups changed')
        segments = {}
        for name, spec in cfg['groups'].items():
            if spec['minecraft'] != source[name]['minecraft']:
                raise ValueError('game inventory differs')
            if name in active['groups'] and active['groups'][name] != spec:
                raise ValueError('compatibility differs')
            for game in spec['minecraft']:
                if game in segments or games[game]['java'] < spec['java']:
                    raise ValueError('runtime mapping is not unique or compatible')
                segments[game] = [games[game]['java'], spec['loader']]
        notes = release_github.release_body(cfg, dict(changes=['Offline check'], release_date='2026-12-30',
                                                     known_limitations=[]))
        lines = notes.split('## Downloads and requirements\n\n')[1].split('\n\n## Known limitations')[0]
        actual = {}
        for line in lines.splitlines():
            targets, versions = line.removeprefix('- Minecraft ').split(': Java ')
            runtime, loader = versions.removesuffix('+').split('+, Fabric Loader ')
            for game in targets.split(', '):
                if game in actual:
                    raise ValueError('duplicate game')
                actual[game] = [int(runtime), loader]
        if actual != segments or len(actual) != 48 or len(lines.splitlines()) != 14:
            raise ValueError('stated requirements differ')
        if attempts:
            raise ValueError('unexpected external call')
    print(json.dumps(dict(passed=result.testsRun, tests=TESTS, attempts=attempts, groups=sorted(source),
                          version_count=len(actual), projection=lines, scope='requirements-only'), sort_keys=True))


def parent(path):
    verify()
    before = compare_worktree()
    environment = {k: os.environ[k] for k in ('SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP') if k in os.environ}
    child = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--offline'],
                           env=environment, stdout=subprocess.PIPE, timeout=300)
    child.check_returncode()
    record = json.loads(child.stdout)
    if record['tests'] != TESTS or record['passed'] != len(TESTS) or record['attempts']:
        raise ValueError('incomplete child report')
    verify()
    if before != compare_worktree():
        raise ValueError('checkout changed')
    record.update(comparison=before, source=HEAD, tree=TREE, files=PINS, platform=platform.system(),
                  python=platform.python_version(), utc=datetime.now(timezone.utc).isoformat(),
                  release_authorized=False, approval=False, installed_runtime=False,
                  reachability_observed=False, new_audit=False, mode='offline-simulation')
    with path.open('x', encoding='ascii') as dest:
        json.dump(record, dest, indent=2, sort_keys=True)
        dest.write('\n')
    print('Windows requirements control passed for', record['version_count'], 'versions.')


if __name__ == '__main__':
    if (len(sys.argv) != 2 or not sys.flags.isolated or sys.flags.optimize or
            sys.version_info[:3] != (3, 15, 2) or platform.system() != 'Windows'):
        raise ValueError('unexpected invocation')
    if sys.argv[1] == '--offline':
        offline()
    else:
        parent(Path(sys.argv[1]))
