"""Exact checkout verification plus isolated Windows release-policy controls."""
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
HEAD = 'a27ce66ce69c500de11bc45e223e97b1b2624f4e'
TREE = '1abd38f49dc358b2367bd09553f30f81a2d04d61'
PINS = {
    "README.md": "08ca4b305f044d4d48a93786afb9505e822274a91d08c8749f3892669c9f3ced",
    "docs/compatibility.md": "7b1a7d8c4fbeee7df5d019b803a9f633698a0365d91b55df88dd73699ae9a07e",
    "docs/legacy-dry-run-1.0.0-2026-11-14/hierarchy-2026-11-15/candidate-compatibility.json": "7964647b689799a5bba7378ded64fe3364df2aa568710561f62e9b99716202b7",
    "docs/owner-only-integration-policy.md": "32b77bfd3fe9bba61b1b6a894bfcf57a9d82cf2f0493e49a593ccb069a84e8c4",
    "docs/releasing.md": "a2cc825256536321465d2b8e8e7bc8503423b3bb964cb251e6606105b7179f28",
    "docs/version-consistency-1.0.0/current-evidence.json": "5f396826a632c232edb907a9d99a90c25fd8797fa1897fc8630a9d2f0cbff075",
    "release/compatibility.json": "e76f2f2cb6d1998001bfe4d24512a867e4b743da573de0729b8478af8ef5907f",
    "release/maintenance-targets.json": "cd3f79b1149aab840d0bce59c426bef348cb26beb15e7aab84895ad131cfa043",
    "release/minecraft-runtime-requirements.json": "894b2176d050f35ecb9bb205e3b7a2b97cdd229c289198709d81ed5012a12c11",
    "release/plan.example.json": "399f6c06a71dc8b063652b8926cac08a410b1a20c40047d15fe2522f5332e986",
    "scripts/authorize_release.py": "a14455a812e9287108a01ff36a1d0c54c8dedbf428e569a221c07d7b959bc673",
    "scripts/release.py": "5b65a280e1ccd09d9b3226b295f0200fdd96f4c15ab63c80fd80a2f929dd5c9c",
    "scripts/release_github.py": "acffdc0b45951cd57fc3d0b4229f48ee619f7cc31111adb260e60053623b72ce",
    "scripts/validate_current_evidence.py": "08ce0ed8e229f632baeb611f2ce9783bb29a7ed1369a833eed4888686499917c",
    "tests/test_authorize_release.py": "e7655e056cd240fe8e2d2a5f84b04ff3288a92cacb16e26ae4bd0305af6e7029",
    "tests/test_evidence_lifecycle.py": "c05251a99b4a9388888f72e58ecff2fe966732b17a28297c63f16d55483ae6c1",
    "tests/test_range_transition.py": "9afc7bb0e04d6710c96b0080dfef9d8d2bd450c78d2eeca336efa4df9cdf0b4f",
    "tests/test_release.py": "9b600c6dda3b7774109a29714994d1ef29157c3145c8493b954e0766913ed073"
}
TESTS = [
    "test_release.ReleaseValidationTests.test_unobserved_plan_keeps_exact_artifact_binding_and_disclosure",
    "test_release.ReleaseValidationTests.test_unobserved_artifacts_are_checked_before_and_after_aggregation",
    "test_release.ReleaseValidationTests.test_simulated_unobserved_release_preserves_every_write_guard",
    "test_authorize_release.SelectedScopeTests.test_all_unobserved_groups_keep_static_evidence_and_exact_jar_checks",
    "test_evidence_lifecycle.EvidenceLifecycleTests.test_no_observation_is_not_a_way_to_retire_incomplete_verification",
    "test_range_transition.RangeTransition.test_optional_client_evidence_only_changes_the_runtime_requirement"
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
        import validate_current_evidence as evidence
        heads, versions, selection, pending = evidence.current_selection()
        if (len(heads) != 13 or sum(map(len, versions.values())) != 48 or len(pending) != 27 or
                set(pending) != {g + ': ' + key for g in heads for key in
                                 ('unresolved dependency advisory matches', 'Gradle tool advisory review')}
                | {'candidate rehearsal'}):
            raise ValueError('release requirements changed')
        bindings = {}
        for name, row in selection['groups'].items():
            if row['runtime'] != {'state': 'not-observed'} or row['static']['state'] != 'observed':
                raise ValueError('invalid observation state')
            group = dict(commit=row['source_commit'], artifact_sha256=row['build']['artifact_sha256'])
            for version in versions[name]:
                record = release.evidence_record(group, name, version)
                if (version in bindings or record['source_commit'] != heads[name]['new_head'] or
                        record['attestation'] != 'not-observed' or 'report' in record or
                        record['artifact_sha256'] != row['build']['artifact_sha256']):
                    raise ValueError('invalid version record')
                bindings[version] = record
        if len(bindings) != 48 or attempts:
            raise ValueError('incomplete controls or attempted external calls')
    print(json.dumps(dict(passed=result.testsRun, tests=TESTS, attempts=attempts, groups=sorted(heads),
                          version_count=len(bindings), bindings=bindings, pending=pending,
                          scope='unobserved-jar-binding'), sort_keys=True))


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
    print('Windows release policy checks passed for', record['version_count'], 'versions.')


if __name__ == '__main__':
    if (len(sys.argv) != 2 or not sys.flags.isolated or sys.flags.optimize or
            sys.version_info[:3] != (3, 15, 2) or platform.system() != 'Windows'):
        raise ValueError('unexpected invocation')
    if sys.argv[1] == '--offline':
        offline()
    else:
        parent(Path(sys.argv[1]))
