"""Inspect one exact transition and its rejected substitutions without starting a producer."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import unittest

ROOT = Path.cwd()
HEAD = '9e5a3ce1b0ac4fc45bd2bf42e84c082d08ea8859'
TREE = 'fcdb0b871c9cff9943b61b142c4e2aae70ffb50e'
INPUTS = {
    "docs/legacy-candidate-evidence.json": "dfec8ae8c311e707e0969146f331d23bca663964bd5528d5229ac56e9e51865c",
    "docs/version-consistency-1.0.0/current-evidence.json": "e56a4fd3eb1872bb750faf34fc95265210d52d82a5135774f90ce062394e3162",
    "docs/version-consistency-1.0.0/current-heads.json": "4a8fbcee5f918a8851d79c1a0f1aa1942dbbd2ce4096b535d5faa984f9e41d30",
    "docs/version-consistency-1.0.0/current-validation/legacy-map-backing/transition.json": "20ab4e1842332c08eb36ae25499c2e12fc48482b4f53f5f592be5806352d671d",
    "release/maintenance-targets.json": "cd3f79b1149aab840d0bce59c426bef348cb26beb15e7aab84895ad131cfa043",
    "scripts/validate_current_evidence.py": "a2c1638d03e02b0c2f8616a46d7f831c464d966b2f2a8018fb447d07c19a2fb0",
    "tests/test_maintenance_ci_transition.py": "ea0f122d24222a7dfdbf5130a8635d28941598d0f393171d7d2e544b6b6e8c0b",
    "tests/test_range_transition.py": "1b5e211a05269a63c7a7dbabc413088fd32126987ea9ffc04b9d51635983c15c",
    "tests/test_read_only_inventory.py": "ed1e9fb91b1847d545e3b09464d2ce347026cb95e91f54cf3048931d4fc96cfb"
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


def measure():
    source()
    need(sys.version_info[:3] == (3, 15, 2) and platform.system() in ('Linux', 'Windows'), 'runtime')
    sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'scripts')]
    import validate_current_evidence as v
    heads, versions, selection, pending = v.current_selection()
    expected = {'candidate rehearsal'} | {
        group + ': ' + reason for group in heads for reason in
        ('runtime observations', 'unresolved dependency advisory matches', 'Gradle tool advisory review')}
    need(len(pending) == len(expected) == 40 and expected == set(pending), 'pending gate coverage')
    need(len(versions) == 13 and len({item for group in versions.values() for item in group}) == 48,
         'unexpected coverage')
    need(selection['integrated_selection'] == {'record': v.LEGACY_MAP_RECORD, 'sha256': v.LEGACY_MAP_DIGEST},
         'inactive source')
    archive = v.LEGACY_MAP_ARCHIVE
    ordinary = archive + 'inspections.json'
    trusted = archive + 'trusted-receipts.json'
    receipts = v.read(trusted)
    inspections = v.read(ordinary)
    legacy = v.read(v.LEGACY)['groups']
    need(set(legacy) == set(inspections) == set(v.LEGACY_MAP_PRS) and
         set(receipts) == set(v.RANGE_MODERN_PRS) and len(receipts) == 2 and len(inspections) == 10,
         'unverified portfolio')
    need(all(legacy[g]['monitoring'] == {'state': 'integrated-transition', 'source_sha': heads[g]['new_head']}
             for g in legacy), 'wrong monitor scope')
    vetoes = {}

    def rejected(kind, group, path, revised, error):
        def read(name):
            return revised if name == path else v.read(name)
        try:
            v.validate_surface_inputs(selection, heads, read, v.read_blob, legacy_maps=True)
        except ValueError as exc:
            need(str(exc) == group + ': ' + error, 'unrelated failure: ' + str(exc))
            vetoes[group + '/' + kind] = str(exc)
        else:
            raise ValueError('invalid source accepted for ' + group)

    # Change one in-memory claim, retaining every original file and pin.
    for group in sorted(inspections):
        old = heads[group]['previous_selected_head']
        need(old != inspections[group]['source'], 'stale baseline')
        for name, values in [('old-source', {'source': old}), ('false-submission', {'submitted': True})]:
            changed = dict(inspections)
            changed[group] = dict(inspections[group], **values)
            rejected(name, group, ordinary, changed, 'read-only inventory source, graph or scope differs')
    for group in sorted(receipts):
        for name in ('indexed', 'mixed-attempt'):
            changed = deepcopy(receipts)
            if name == 'indexed':
                changed[group]['receipt']['indexing_verified'] = True
            else:
                changed[group]['bounded']['windows-latest']['attempt'] += 1
            rejected(name, group, trusted, changed, 'producer or acceptance binding differs')
    need(len(vetoes) == 24, 'negative control coverage')
    tests = []
    if platform.system() == 'Windows':
        import test_range_transition as r
        import test_read_only_inventory as i
        import test_maintenance_ci_transition as h
        for cls, count in [(r.RangeTransition, 4), (i.ReadOnlyInventoryTests, 8), (h.MapBackingTransitionTests, 10)]:
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(cls)
            tests.extend(test.id() for test in suite)
            result = unittest.TextTestRunner(verbosity=2).run(suite)
            need(result.testsRun == count and result.wasSuccessful() and not result.skipped, 'Windows regression')
    source()
    return dict(utc=datetime.now(timezone.utc).isoformat(), platform=platform.system(), python=platform.python_version(),
                source=HEAD, tree=TREE, files=INPUTS, transition=v.LEGACY_MAP_DIGEST, rejected=vetoes,
                windows_tests=tests, pending=sorted(pending), installed_runtime=False, security_observation=False,
                monitoring_changed=False, acceptance=False, release_authorized=False)


if __name__ == '__main__':
    result = measure()
    print('Rejected', len(result['rejected']), 'substitutions and kept', len(result['pending']), 'requirements.')
    with Path(sys.argv[1]).open('x', encoding='ascii') as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write('\n')
