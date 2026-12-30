"""Test unmodified ledger checks against one in-memory binding error per input."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

import platform
import subprocess

root = Path.cwd()
HEAD = '224c408853433b70fcc33d94df04842979c3f23c'
TREE = 'f3ebb8b6825a739cd79c3a612414eb997ef869dc'
PINS = {
    "docs/security-advisories.json": "3eeac885a31e7d3db0240982642b2d6cc148287fd667fad4e24760498dfcb154",
    "docs/version-consistency-1.0.0/current-evidence.json": "e56a4fd3eb1872bb750faf34fc95265210d52d82a5135774f90ce062394e3162",
    "release/compatibility.json": "e76f2f2cb6d1998001bfe4d24512a867e4b743da573de0729b8478af8ef5907f",
    "scripts/audit_dependencies.py": "9186506dc49db5dd2e9866ebb15592852f7b2de12040170c30ffed3e7c47711c",
    "scripts/validate_current_evidence.py": "a2c1638d03e02b0c2f8616a46d7f831c464d966b2f2a8018fb447d07c19a2fb0",
    "tests/test_dependency_audit.py": "0157c4fead513b6a6414c03f65a16a232a0719bbbb7ca0ceb730b3c8466ba8e0"
}


def verify():
    def git(*args):
        return subprocess.check_output(['git', '--no-replace-objects', *args], timeout=60)
    if sys.flags.optimize or sys.version_info[:3] != (3, 15, 2) or platform.system() not in ('Linux', 'Windows'):
        raise ValueError('unexpected Python runtime')
    if git('rev-parse', 'HEAD', 'HEAD^{tree}').decode().split() != [HEAD, TREE] or git('status', '--porcelain'):
        raise ValueError('unexpected checkout')
    for name, pin in PINS.items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != pin:
            raise ValueError(name)


verify()
sys.path[:0] = [str(root/'tests'), str(root/'scripts')]
import test_dependency_audit as t

test = t.AuditTests('test_checked_in_ledger_covers_configured_inventories')
test.setUp()
test.test_checked_in_ledger_covers_configured_inventories()
load = t.audit.read_json
selected = load(root/'docs/version-consistency-1.0.0/current-evidence.json')['groups']
ledger = root/'docs/security-advisories.json'
cases = {}
coverage = {}
for group, count in [('1.21.11', 41), ('26.1-26.2', 53), ('26.3', 11)]:
    path = root/selected[group]['security']['report']
    item = load(path)
    chain = []
    while item.get('status') == 'resolution-only':
        assert item['group'] == group and item['branch'] == 'mc/' + group
        assert item['source_sha'] not in chain
        chain.append(item['source_sha'])
        previous = path
        path = root/item['prior_report']
        item = load(path)
    assert len(chain) == (1 if group == '26.3' else 2)
    assert item['branch'] == 'mc/' + group and len(item['matches']) == count
    key = item['matches'][0]['key']
    coverage[group] = dict(inventories=chain, retained=item['source_sha'], count=count)

    def veto(name, target, mutate, exc, message):
        def changed(p):
            obj = load(p)
            if Path(p) == target:
                mutate(obj)
            return obj
        with patch.object(t.audit,'read_json',changed):
            try:
                test.test_checked_in_ledger_covers_configured_inventories()
            except exc as e:
                if message and message not in str(e):
                    raise
                cases[group+'/'+name] = type(e).__name__
            else:
                raise AssertionError('invalid input was accepted')

    def omit(obj):
        obj['records'] = [r for r in obj['records'] if r['key'] != key]
    veto('dropped-record', ledger, omit, AssertionError, key)
    veto('lost-scope', path, lambda d: d['matches'][0].update(scopes=[]), AssertionError, 'Lists differ')
    if len(chain) == 2:
        veto('different-branch', previous, lambda d: d.update(branch='mc/26.3'), ValueError,
             'earlier audit identity differs')
        veto('substituted-audit', previous, lambda d: d.update(prior_report=selected['26.3']['security']['report']),
             ValueError, 'earlier audit reference differs')
assert len(cases) == 10

import validate_current_evidence as current
heads, versions, selection, pending = current.current_selection()
expected = {'candidate rehearsal'} | {
    group + ': ' + reason for group in heads for reason in
    ('runtime observations', 'unresolved dependency advisory matches', 'Gradle tool advisory review')}
assert len(pending) == len(expected) == 40 and set(pending) == expected
assert len(versions) == 13 and len({v for targets in versions.values() for v in targets}) == 48
verify()
result = dict(source=HEAD, tree=TREE, files=PINS, platform=platform.system(), python=platform.python_version(),
              utc=datetime.now(timezone.utc).isoformat(), original_test=test.id(), coverage=coverage,
              rejections=cases, pending=sorted(pending), release_authorized=False, approval=False,
              installed_runtime=False, reachability_observed=False, new_audit=False)
with Path(sys.argv[1]).open('x', encoding='ascii') as f:
    json.dump(result, f, indent=2, sort_keys=True)
    f.write('\n')
print(test.id(), 'passed. Rejected', len(cases), 'substitutions. Kept', len(pending), 'open items.')
