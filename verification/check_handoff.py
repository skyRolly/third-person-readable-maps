"""Measure only the monitor checkpoint change with in-memory, non-release data."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path.cwd()
HEAD = '51b7f893beecdc3f386b5d22ca7fa70be1a67d21'
TREE = 'c48cf3bac41f6ca54fac32d9519b2ac0ef111ba4'
INPUTS = {
    'scripts/validate_current_evidence.py': 'a3adfaad0226087c7f14ececb08597590868fce50c4bda96fa62e28f673e752d',
    'docs/version-consistency-1.0.0/current-evidence.json': '397ab9a77d4d335dd331b79f808fb2f7263166694795056ca6842d771f2c7c4c',
    'tests/test_maintenance_ci_transition.py': '1f483b3bbc8a0d923c38f03d7f4b07e81518dd7848a75d18f4ef652849cc6fc6',
}


def need(ok, label):
    if not ok:
        raise ValueError(label)


def git(*args):
    return subprocess.check_output(['git', '--no-replace-objects', *args], timeout=60).decode('ascii').strip()


def source():
    need(git('rev-parse', 'HEAD', 'HEAD^{tree}').splitlines() == [HEAD, TREE] and
         not git('status', '--porcelain'), 'unexpected repository state')
    for name, digest in INPUTS.items():
        need(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name)


def exercise(t, groups, baseline):
    evidence = t.evidence
    case = t.MapBackingTransitionTests()
    try:
        case.setUp()
        t.MaintenanceCICompletionTests.handoff(case, groups)
        reduced = [s for s in baseline if s not in
                   {g + ': unresolved dependency advisory matches' for g in groups}]
        need(case.validate() == reduced, 'unexpected change in unrelated obligations')
        case.replace(case.base + 'current-evidence.json', case.selection)
        original = evidence.read_blob

        def read(path):
            return case.files[path] if path in case.files else original(path)

        with patch.object(evidence, 'read_blob', read):
            replay = t.MapBackingTransitionTests()
            try:
                replay.setUp()
                need(replay.validate() == baseline, 'replay did not recover original obligations')
            finally:
                replay.doCleanups()
        missing = groups[-1]
        del case.selection['audit_followups'][missing]
        with case.assertRaisesRegex(ValueError, 'authoritative dependency report'):
            case.validate()
        print('Test-only transfer', groups, 'replay', len(baseline), 'refused missing report', missing)
        return dict(groups=groups, pending_after_fixture=len(reduced),
                    original_pending_after_replay=len(baseline), missing_report_rejected=missing)
    finally:
        case.doCleanups()


def measure():
    source()
    need(sys.version_info[:3] == (3, 15, 2) and platform.system() in ('Linux', 'Windows'), 'runtime')
    sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'scripts')]
    import test_maintenance_ci_transition as t
    live = t.MapBackingTransitionTests()
    try:
        live.setUp()
        groups = sorted(live.read(t.evidence.LEGACY)['groups'])
        pending = live.validate()
        need(len(groups) == 10 and len(pending) == 40 and 'candidate rehearsal' in pending, 'unexpected baseline')
    finally:
        live.doCleanups()
    # Only Windows needs the changed class here. PR coordination runs it on Linux.
    windows_tests = []
    if platform.system() == 'Windows':
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(t.MapBackingTransitionTests)
        windows_tests = [test.id() for test in suite]
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        need(len(windows_tests) == result.testsRun == 9 and result.wasSuccessful() and not result.skipped,
             'Windows regression class')
    scopes = [groups[:k] for k in range(2, 10)] + [groups[::2], groups[1::2]]
    results = [exercise(t, s, pending) for s in scopes]
    source()
    return dict(utc=datetime.now(timezone.utc).isoformat(), system=platform.system(),
                python=platform.python_version(), commit=HEAD, tree=TREE, inputs=INPUTS,
                windows_tests=windows_tests, synthetic_multi_group_controls=results,
                actual_handoff=False, security_observation=False, release_authorized=False)


if __name__ == '__main__':
    result = measure()
    with Path(sys.argv[1]).open('x', encoding='ascii') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
