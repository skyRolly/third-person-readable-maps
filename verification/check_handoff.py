"""One-shot, offline cross-platform check of PR 229. No game or security experiment."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import unittest

SOURCE = '763f0af2c5e1aafd7c1db01c08f8221390b6a91b'
TREE = 'b796b14ac4577cb98465e46bd0370c5209b7c190'
PREVIOUS = 'c56040c3da763a07772e603c0b5b0ae5f5998976'
ROOT = Path.cwd()
ORIGINAL = 'b800cb5bcfadb70b955424e621d76eac7fdcd7647bfc403490c3befaf42bfc49'


def git(*args):
    return subprocess.check_output(['git','--no-replace-objects',*args],timeout=60).decode().strip()


def require(test, reason):
    if not test:
        raise ValueError(reason)


def assert_source():
    require(git('rev-parse','HEAD') == SOURCE and git('rev-parse','HEAD^{tree}') == TREE and
            git('status','--porcelain') == '', 'Review checkout differs')
    for path in ('scripts/validate_current_evidence.py','tests/test_maintenance_ci_transition.py',
                 '.github/workflows/dependency-audit.yml','docs/security-advisories.json',
                 'docs/legacy-candidate-evidence.json','release/compatibility.json',
                 'release/maintenance-targets.json','tests/fixtures/maintenance-ci-117-complete.json'):
        require(git('hash-object','--no-filters',path)==git('rev-parse','HEAD:'+path), 'Different input: '+path)


def windows_suite():
    names = ['test_maintenance_ci_transition','test_dependency_audit','test_candidate_dependency_audit',
             'test_verifier_followup_evidence.VerifierFollowupEvidenceTests.test_candidate_monitoring_pins_stay_bound_until_handoff',
             'test_evidence_lifecycle.EvidenceLifecycleTests.test_checked_in_current_selection_is_consistent']
    suite=unittest.defaultTestLoader.loadTestsFromNames(names)
    runs=unittest.TextTestRunner(verbosity=2).run(suite)
    require(runs.wasSuccessful() and not runs.skipped and runs.testsRun==63, 'Native Windows unit suite incomplete')
    return runs.testsRun


def check():
    assert_source()
    sys.path[:0]=[str(ROOT/'scripts'),str(ROOT/'tests')]
    import test_maintenance_ci_transition as tests
    import audit_candidate_dependencies as tracking
    import audit_gradle_tool as tool
    import validate_current_evidence as current
    import verify_observed_security_runs as observed

    for profile in observed.PROFILES:
        observed.verify_workflow_source(profile,SOURCE)
    require(tool.UPSTREAM_REFRESH_REVIEWED is False,'Upstream review state changed')
    path='docs/version-consistency-1.0.0/current-evidence.json'
    require(sha256(current.read_blob(path)).hexdigest()==ORIGINAL, 'Original selection changed')
    heads,versions,selection,requirements=current.current_selection()
    audits=current.read(current.MAINTENANCE_CI_COMPLETE_ARCHIVE+'audits.json')
    active=current.read('release/compatibility.json')
    sources=tracking.candidate_matrix(current.read(current.LEGACY),current.read(current.REGISTRY),active,
            current.read('docs/security-advisories.json'),tracking.MAINTENANCE_WORKFLOW.read_text())['include']
    require(len(heads)==len(audits)==13 and sum(map(len,versions.values()))==48 and
            len(requirements)==40 and sum(x['matches'] for x in audits.values())==490 and
            len(sources)==10 and len(active['groups'])==3,'Current scope differs')
    keyset={r['group'] for r in sources}
    require(keyset.isdisjoint(active['groups']) and keyset|active['groups'].keys()==heads.keys() and
            all(row['sha']==heads[row['group']]['new_head'] and row['branch']==heads[row['group']]['branch']
                for row in sources),'Current source pins differ')
    rows={}
    # Each independent fixture is scoped to one group. Never write any test
    # outcome back to the reviewed checkout or the authoritative ledger.
    for name in sorted(keyset):
        case=tests.MaintenanceCICompletionTests()
        try:
            case.setUp()
            case.handoff([name])
            expected=[item for item in requirements if item!=name+': unresolved dependency advisory matches']
            require(case.validate()==expected and len(expected)==39,'Other requirements lost: '+name)
            scope=case.selection['audit_followups'][name]
            rejected=[]
            for field in ('source_commit','source_tree','source_ref','snapshot_sha256'):
                original=scope[field]
                try:
                    scope[field]='wrong-test-input'
                    try:
                        case.validate()
                    except ValueError as exc:
                        require('follow-up audit source' in str(exc),'Unexpected rejection')
                        rejected.append(field)
                    else:
                        raise ValueError('Accepted a different source')
                finally:
                    scope[field]=original
            del case.selection['audit_followups'][name]
            try:
                case.validate()
            except ValueError as exc:
                require('authoritative dependency report' in str(exc),'Unexpected absence diagnostic')
                rejected.append('missing_report')
            else:
                raise ValueError('Accepted an unobserved handoff')
            rows[name]=dict(source=heads[name]['new_head'],versions=versions[name],
                            synthetic_input_rejections=rejected,other_requirements_retained=len(expected))
        finally:
            case.doCleanups()
    require(current.current_selection()[-1]==requirements and tool.UPSTREAM_REFRESH_REVIEWED is False,
            'Fixture changed live requirements')
    native=windows_suite() if sys.platform=='win32' else None
    assert_source()
    return dict(source=SOURCE,source_tree=TREE,parent=PREVIOUS,os=platform.system(),
        python=platform.python_version(),native_windows_tests=native,
        observed_utc=datetime.now(timezone.utc).isoformat(),
        controller=os.environ.get('GITHUB_SHA'),event=os.environ.get('GITHUB_EVENT_NAME'),
        workflow_run=os.environ.get('GITHUB_RUN_ID'),attempt=os.environ.get('GITHUB_RUN_ATTEMPT'),
        result=dict(groups=13,versions=48,pending=requirements,archived_failures=490,selection_sha256=ORIGINAL,
                    test_only_handoffs=rows,monitors_transferred=0,workflow_sources_verified=True,
                    security_observation_verified=False,runtime_observed=False,
                    release_authorized=False,security_accepted=False,merge_authorized=False))


if __name__=='__main__':
    output=Path(sys.argv[1]).resolve()
    require(not output.is_relative_to(ROOT),'Keep review evidence outside source')
    report=check()
    with output.open('x',encoding='ascii',newline='\n') as file:
        file.write(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print('Verified the proposal, 10 isolated handoff cases and 50 rejections.')
    print('Current requirements remain incomplete. No acceptance or release authorization.')
