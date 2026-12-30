"""Exact checkout verification plus nine isolated Windows regression controls."""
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
HEAD = '042ef738d2097f07dedf023ebb7c09186f8e6607'
TREE = '0e02a27f499f3a8a846234597b4eb51832126e9a'
PINS = {
    ".github/workflows/release.yml": "4f64301ef95c8365f1bb1cd679b8768fbfe93711d34ade5b90a9a2c6e0df75ce",
    "docs/version-consistency-1.0.0/current-evidence.json": "e56a4fd3eb1872bb750faf34fc95265210d52d82a5135774f90ce062394e3162",
    "docs/version-consistency-1.0.0/current-heads.json": "4a8fbcee5f918a8851d79c1a0f1aa1942dbbd2ce4096b535d5faa984f9e41d30",
    "docs/version-consistency-1.0.0/replay-sources-2026-12-19/release_github.py.txt": "2fb37ad4f166743082d78cd44ba12d87cbf63b94979af53095901b0f89a4eb1b",
    "release/compatibility.json": "e76f2f2cb6d1998001bfe4d24512a867e4b743da573de0729b8478af8ef5907f",
    "scripts/authorize_release.py": "3659ef5e0001db993e4316411e0a2ff72738efd7b3e8181da5ceed9f9b12278f",
    "scripts/release.py": "f969235b9d2d95cd849957522d80e2050807519f4d79a4d642b99aa0a38aad45",
    "scripts/release_github.py": "a0095190b3a3ea687ad2e8e0abf5eabd558b4b7993354e5989ede48d7de6f22b",
    "scripts/validate_current_evidence.py": "74bc3f76c8599845d645491778f39d0449f3b0724c97ee79c4d9d735fa0d27d0",
    "scripts/verify_integrated_inventory.py": "16a083cd12ed8e67d00871d88eaa5d4b76fb9ae44024c044c1193ca253fa8f9f",
    "tests/test_evidence_selection_migration.py": "fdce74b9a0156323ef44fca8ba38d5610e3c1a06232cf9921b9c3a0d359f04f3",
    "tests/test_full_push_transition.py": "674dfdfa4e914668d0198d6a23dbc8ffb46a61bb1f8d20f24415795f17ab02c7",
    "tests/test_release.py": "cb028bf786d88b2d0d1f56d030ed8c861e268f96ba11343040ca964d81042608"
}
TESTS = [
    "test_release.ReleaseValidationTests.test_simulated_prepare_and_publish_check_the_complete_authorization_boundary",
    "test_release.ReleaseValidationTests.test_draft_lookup_reads_all_pages_even_after_a_match",
    "test_release.ReleaseValidationTests.test_draft_lookup_requires_one_consistent_identity",
    "test_release.ReleaseValidationTests.test_changed_authorization_prevents_each_write",
    "test_release.ReleaseValidationTests.test_draft_notes_and_nonpublishing_modes_are_guarded",
    "test_release.ReleaseValidationTests.test_conflicting_or_lightweight_release_tag_is_rejected",
    "test_release.ReleaseValidationTests.test_conflicting_draft_asset_is_rejected",
    "test_full_push_transition.FullPushTransitionTests.test_historical_replay_checks_the_original_gradle_auditor_and_release_tool",
    "test_evidence_selection_migration.EvidenceSelectionMigrationTests.test_archived_migration_sources_remain_bound_to_the_original_evidence"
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
        import validate_current_evidence as current
        heads, versions, selection, pending = current.current_selection()
        expected = {'candidate rehearsal'} | {
            group + ': ' + reason for group in heads for reason in
            ('runtime observations', 'unresolved dependency advisory matches', 'Gradle tool advisory review')}
        if (len(heads) != 13 or set(heads) != set(versions) or
                len({v for targets in versions.values() for v in targets}) != 48 or
                len(pending) != 40 or set(pending) != expected or attempts):
            raise ValueError('guard or scope changed')
    print(json.dumps(dict(passed=result.testsRun, tests=TESTS, pending=sorted(pending),
                          attempts=attempts, groups=sorted(heads), version_count=48), sort_keys=True))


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
    print(len(TESTS), 'Windows controls passed. All', len(record['pending']), 'pending items kept.')


if __name__ == '__main__':
    if (len(sys.argv) != 2 or not sys.flags.isolated or sys.flags.optimize or
            sys.version_info[:3] != (3, 15, 2) or platform.system() != 'Windows'):
        raise ValueError('unexpected invocation')
    if sys.argv[1] == '--offline':
        offline()
    else:
        parent(Path(sys.argv[1]))
