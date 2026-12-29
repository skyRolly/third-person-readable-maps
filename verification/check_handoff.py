"""Read an exact product transition as data. No experiments or service writes."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import unittest

SOURCE = '4e30e1ae5ff7b7a3f2aad3efde71e7d6628f0341'
TREE = '6c33ea9c6f481568dbdbe77d44819ca4862eacea'
TRANSITION = '8c930f1ba72b724321e16d795486563dc052664255536f5237a29e32ad1309a3'
ROOT = Path.cwd()


def need(condition, message):
    if not condition:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(['git', '--no-replace-objects', *args], timeout=60).decode('ascii').strip()


def check_source():
    need(git('rev-parse', 'HEAD') == SOURCE and git('rev-parse', 'HEAD^{tree}') == TREE
         and not git('status', '--porcelain'), 'wrong or dirty checkout')


def test_windows():
    names = ['test_maintenance_ci_transition.MapBackingTransitionTests',
             'test_maintenance_ci_transition.MaintenanceCICompletionTests.'
             'test_completion_still_requires_the_separate_263_entrypoint',
             'test_dependency_audit.AuditTests.test_checked_in_ledger_covers_configured_inventories',
             'test_evidence_lifecycle.EvidenceLifecycleTests.test_checked_in_current_selection_is_consistent']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromNames(names))
    need(result.wasSuccessful() and result.testsRun == 11 and not result.skipped, 'Windows validation incomplete')
    return result.testsRun


def observe():
    check_source()
    sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'tests')]
    import audit_candidate_dependencies as tracking
    import audit_gradle_tool
    import validate_current_evidence as gate
    import verify_observed_security_runs as passive
    import verify_integrated_inventory as replay
    from rehearsal_inputs import commit_source, decode

    for kind in ('ci', 'log4j'):
        passive.verify_workflow_source(kind, SOURCE)
    selected = gate.read_blob(gate.SURFACE_RECORD)
    need(sha256(selected).hexdigest() == gate.SURFACE_DIGEST == TRANSITION, 'wrong product record')
    transition = decode(selected)
    heads, versions, selection, pending = gate.current_selection()
    prior = gate.read(gate.MAINTENANCE_CI_COMPLETE_ARCHIVE + 'audits.json')
    grants = gate.read('release/compatibility.json')
    pins = tracking.candidate_matrix(gate.read(gate.LEGACY), gate.read(gate.REGISTRY), grants,
        gate.read('docs/security-advisories.json'), tracking.MAINTENANCE_WORKFLOW.read_text())['include']
    need(len(heads) == 13 and len({v for vs in versions.values() for v in vs}) == 48 and
         len(pending) == 40 and sum(row['matches'] for row in prior.values()) == 490 and
         not audit_gradle_tool.UPSTREAM_REFRESH_REVIEWED and not selection['authorizes_release'],
         'safety obligations or versions changed')
    need(len(pins) == 10 and len(grants['groups']) == 3 and
         {row['group'] for row in pins} == heads.keys() - grants['groups'].keys() and
         all(p['sha'] == heads[p['group']]['new_head'] and p['branch'] == heads[p['group']]['branch']
             for p in pins), 'monitoring changed')
    need(replay.verify(gate.read_blob) == 490, 'historical replay differs')

    receipts = gate.read(gate.SURFACE_ARCHIVE + 'trusted-receipts.json')
    hosted = gate.read(selection['hosted_checks']['record'])['groups']
    table = {}
    for group, base in transition['merges'].items():
        current = heads[group]
        body = gate.read(gate.SURFACE_ARCHIVE + 'commits/' + group + '.json')
        tree, parents = commit_source(body['owner'].encode('ascii'), base['source'])
        reviewed, ancestors = commit_source(body['reviewed'].encode('ascii'), base['head'])
        need(tree == reviewed == current['new_tree'] and parents == [base['previous'], base['head']]
             and ancestors == [base['previous']], 'unconfirmed integration')
        entry = selection['groups'][group]
        push = hosted[group]
        summaries = push['checks']
        scan = gate.read(entry['security']['report'])
        need(scan['status'] == 'resolution-only' and 'matches' not in scan and
             scan['source_sha'] == current['new_head'] == push['head_sha'] == base['source'] and
             push['status'] == 'completed' and push['conclusion'] == 'success', 'unexpected evidence kind')
        former = gate.read(scan['prior_report'])
        need(former['source_sha'] == base['previous'] and len(former['matches']) == prior[group]['matches'],
             'missing historical findings')
        for match in former['matches']:
            need(sorted(k for k, packages in scan['inventories'].items() if match['purl'] in packages)
                 == match['scopes'], 'earlier package scope differs')
        jar = entry['build']['artifact_sha256']
        actual = receipts[group]
        need(set(summaries) == set(actual['bounded']) == {'ubuntu-latest', 'windows-latest'} and
             all(summaries[key]['artifact_sha256'] == actual['bounded'][key]['jar_sha256'] == jar
                 for key in summaries) and not actual['receipt']['indexing_verified'], 'different binaries or indexing')
        table[group] = dict(commit=base['source'], tree=tree, run=push['run_id'], attempt=push['run_attempt'],
                            jar_sha256=jar, receipt=actual['receipt']['submission_id'],
                            historical_matches=prior[group]['matches'], indexing_verified=False)
    need(set(table) == set(receipts) == set(grants['groups']), 'unexpected product selection')
    tests = test_windows() if sys.platform == 'win32' else None
    check_source()
    return dict(source=SOURCE, tree=TREE, transition=TRANSITION, observed_utc=datetime.now(timezone.utc).isoformat(),
        controller=os.environ.get('GITHUB_SHA'), event=os.environ.get('GITHUB_EVENT_NAME'),
        run=os.environ.get('GITHUB_RUN_ID'), attempt=os.environ.get('GITHUB_RUN_ATTEMPT'),
        host=platform.system(), python=platform.python_version(), native_windows_tests=tests,
        products=table, pending=pending, monitoring_pins={r['group']: r['sha'] for r in pins},
        independent_security=False, installed_runtime=False, release_authorized=False, merge_authorized=False)


if __name__ == '__main__':
    data = observe()
    with Path(sys.argv[1]).open('x', encoding='ascii') as out:
        json.dump(data, out, indent=2, sort_keys=True)
        out.write('\n')
    print('Verified source-bound inputs with all current obligations retained.')
