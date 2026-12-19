#!/usr/bin/env python3
"""Run bounded ordinary maintenance checks for the actual push/PR merge source.

The controller records real event/source identity and uses an allowlisted
child environment. It does not run broad legacy discovery, vulnerability
reproduction, credential exercises, game acceptance or dependency submission.
This is not a hostile same-account filesystem sandbox or release approval.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import traceback
import unittest

REPOSITORY = 'skyRolly/third-person-readable-maps'
BRANCHES = frozenset(('mc/26.3', 'fix/maintenance-26.3-verifier-safety'))
SHA = re.compile(r'[0-9a-f]{40}')
SOURCE_VERIFIER_SHA256 = '16a649c3c86ab2bfa7cb16f7e9d3d04c18dd52fff780cbb56f3e0c6d7f68ce4c'

COMMON = '''
test_private_ordinary_build.PrivateOrdinaryBuildTests.test_default_build_preserves_existing_and_new_public_output
test_private_ordinary_build.PrivateOrdinaryBuildTests.test_default_build_forwards_options_to_the_owned_workspace
test_private_ordinary_build.PrivateOrdinaryBuildTests.test_default_retry_after_cancel_preserves_original_private_and_public_output
test_private_ordinary_build.PrivateOrdinaryBuildTests.test_selector_refuses_stale_or_mutated_private_evidence
test_private_ordinary_build.PrivateOrdinaryBuildTests.test_selector_cli_emits_the_same_exact_workspace_and_jar
test_windows_local_cancellation.DriverCheckTests.test_worker_workspace_requires_the_exact_private_attempt
test_windows_local_cancellation.DriverCheckTests.test_historical_direct_worker_with_live_output_still_requires_reconciliation
test_windows_process_owner.WindowsAcquisitionAndGateContracts.test_gate_decodes_framed_arguments_and_preserves_unsigned_exit_bits
test_local_build_integrity.LocalBuildIntegrityTests.test_validation_promotion_refuses_changed_required_reports_after_bundle_commit
test_local_build_integrity.LocalBuildIntegrityTests.test_optional_promotion_certificate_requires_the_receipt_bound_positive_reports
test_windows_process_owner.WindowsOwnershipContracts.test_root_exit_deadline_is_checked_before_completion
test_output_delivery_destinations
test_shared_verifier_sync
test_verify_gradle_wrapper.WrapperChecks.test_current_and_dependabot_canonical_versions
test_verify_gradle_wrapper.WrapperChecks.test_canonical_effective_values_match_java_properties
test_windows_process_owner.WindowsAdmissionRegressions.test_delivery_detection_follows_secondary_connection_error
test_windows_process_owner.WindowsAdmissionRegressions.test_uncertain_relay_delivery_evidence_survives_connection_close_failure
test_local_build_integrity.LocalBuildIntegrityTests.test_cli_full_output_pipes_do_not_block_failure_bookkeeping_or_final_flush
test_local_build_integrity.LocalBuildIntegrityTests.test_stop_history_handoff_refuses_conflicting_or_unwritable_archive
test_local_build_integrity.LocalBuildIntegrityTests.test_stop_archive_copy_failure_after_creation_allows_a_bounded_retry
test_local_build_integrity.LocalBuildIntegrityTests.test_stop_archive_staging_is_accounted_without_becoming_cleanup_proof
test_local_build_integrity.LocalBuildIntegrityTests.test_stop_archive_retry_preserves_legacy_incomplete_staging
test_local_build_integrity.LocalBuildIntegrityTests.test_matrix_diagnostic_inventory_stops_the_stream_at_its_limit
test_local_build_integrity.LocalBuildIntegrityTests.test_failed_unentered_matrix_admission_and_later_retirement_replay_exact_receipts
test_local_build_integrity.LocalBuildIntegrityTests.test_stop_admission_counts_opaque_older_owners_before_archiving_current
test_local_build_integrity.LocalBuildIntegrityTests.test_failed_prepared_successor_keeps_both_owner_bytes_when_certificate_is_unreadable
test_local_build_integrity.LocalBuildIntegrityTests.test_late_matrix_cleanup_is_persisted_before_a_retained_copy_failure
test_local_build_integrity.LocalBuildIntegrityTests.test_late_cleanup_pending_witness_survives_first_public_replacement_failure
test_matrix_diagnostic_export.LegacyMatrixDiagnosticExportTests.test_workspace_fallback_requires_exact_final_matrix_admission_and_cleanup
test_matrix_diagnostic_export.LegacyMatrixDiagnosticExportTests.test_late_matrix_cleanup_exports_without_repairing_either_journal
test_matrix_diagnostic_export.LegacyMatrixDiagnosticExportTests.test_real_bookkeeping_timeout_allows_only_exact_witnessed_public_predecessor
test_matrix_diagnostic_export.LegacyMatrixDiagnosticExportTests.test_real_execution_exports_witnessed_retained_withdrawal_diagnostics
test_matrix_diagnostic_export.LegacyMatrixDiagnosticExportTests.test_real_execution_exports_witnessed_refused_withdrawal_diagnostics
test_matrix_diagnostic_export.LegacyMatrixDiagnosticExportTests.test_pending_workspace_counts_invalid_diagnostics_before_content_filtering
test_matrix_diagnostic_export.LegacyMatrixDiagnosticExportTests.test_witnessed_candidate_successor_requires_the_same_public_build_admission
test_matrix_diagnostic_export.LegacyMatrixDiagnosticExportTests.test_failed_reference_log_blocks_upload_selection
'''.split()
WINDOWS = '''
test_windows_process_owner.NativeWindowsOwnership.test_native_command_creation_failure_is_not_worker_exit_one
test_windows_process_owner.NativeWindowsOwnership.test_java_gate_keeps_wildcard_literal_when_a_file_matches
test_windows_process_owner.NativeWindowsOwnership.test_native_blocked_output_cancels_io_and_retains_delivery_failure_after_cleanup
test_windows_process_owner.NativeWindowsOwnership.test_native_file_output_preserves_append_text_and_nonappend_positions
test_windows_process_owner.NativeWindowsOwnership.test_java_shared_standard_handles_close_without_debugger_fatal_error
test_windows_process_owner.NativeWindowsOwnership.test_nested_worker_keeps_its_actual_console_destination
test_windows_preflight.WindowsPreflightTests.test_only_zero_exit_starts_gradle
test_windows_preflight.WindowsPreflightTests.test_ordinary_and_candidate_batch_build_in_private_workspaces_with_prior_output
test_windows_preflight.WindowsPreflightTests.test_locked_previous_output_does_not_block_private_ordinary_build
test_windows_local_cancellation.WindowsLocalCancellationTests.test_ctrl_break_proves_cleanup_and_preserves_raw_output_ownership
'''.split()
LINUX = '''
test_private_ordinary_build.PrivateOrdinaryBuildTests.test_real_cancel_and_retry_keep_private_and_public_output_separate
test_dependency_snapshot_generator.GeneratorSourceTests.test_json_reads_at_most_the_bound_plus_one
test_dependency_snapshot_generator.GeneratorSourceTests.test_inventory_preflights_blobs_and_rejects_wrong_execute_modes
test_dependency_snapshot_generator.GeneratorSourceTests.test_wrapper_failure_stops_before_gradle_launch
test_local_build.LocalBuildTests.test_private_candidate_uses_the_same_native_tracked_path_contract_on_replay
test_linux_descendant_cleanup.LinuxDescriptorAcquisitionTests.test_native_socketpair_keeps_datagrams_and_close_on_exec
test_linux_descendant_cleanup.LinuxDescriptorAcquisitionTests.test_actual_socketpair_refusal_retires_pipes_and_requires_confirmed_cleanup
test_linux_descendant_cleanup.LinuxDescriptorAcquisitionTests.test_socketpair_populated_slots_or_lost_result_never_certify_nonacquisition
test_linux_descendant_cleanup.LinuxDescriptorAcquisitionTests.test_post_native_duplicate_handoff_failure_keeps_receipt_fenced
test_linux_descendant_cleanup.LinuxDescriptorAcquisitionTests.test_relocation_caller_handoff_keeps_duplicate_under_rollback_ownership
test_linux_descendant_cleanup.LinuxDescriptorAcquisitionTests.test_rollback_slot_read_failure_fences_receipt_and_retires_other_known_owner
test_linux_descendant_cleanup.LinuxDescendantCleanupTests.test_final_receipt_compares_sidecar_with_independently_received_exit_result
test_linux_descendant_cleanup.LinuxDescendantCleanupTests.test_conflicting_guardian_results_cannot_clear_the_matrix_fence
test_linux_descendant_cleanup.LinuxDescendantCleanupTests.test_guardian_decoder_recursion_failure_fences_sidecar_acceptance
test_linux_descendant_cleanup.LinuxDescendantCleanupTests.test_preflight_error_recording_cannot_bypass_later_resource_retirement
test_linux_descendant_cleanup.LinuxDescendantCleanupTests.test_preflight_close_failures_attempt_every_resource_and_preserve_uncertainty
'''.split()


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    hasher = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            hasher.update(chunk)
    return hasher.hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n', encoding='ascii')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def ordinary_validation_passed(state):
    return state.get('api_phase_complete') is True and all(
        any(row['name'] == label and row.get('exit') == 0 for row in state['commands'])
        for label in ('maintenance-context-tests', 'selected-regressions', 'ordinary-build', 'supported-apis'))


def select_product_jar(source, state, private_candidate=None):
    mode = state.get('source_mode')
    require(mode in ('pr-merge', 'push-head', 'isolated-pilot'),
            'maintenance source does not identify a product')
    if mode == 'push-head':
        require(state.get('source_ref') in {'refs/heads/' + branch for branch in BRANCHES},
                'maintenance push does not identify one product')
    elif mode == 'pr-merge':
        require(type(state.get('pull_request_number')) is int and state['pull_request_number'] > 0,
                'maintenance pull request does not identify one product')
    directory = source / 'build/libs' if private_candidate is None else private_candidate.parent
    jars = sorted(directory.glob('*-mc26.3.jar'))
    require(len(jars) == 1, 'expected exactly one candidate JAR')
    require(private_candidate is None or jars[0] == private_candidate,
            'private candidate differs from the selected product JAR')
    require(jars[0].is_file() and not jars[0].is_symlink(), 'built JAR must be a regular file')
    return jars[0]


def retain_verified_jars(source, evidence, state, selected, verified_digest):
    state['api_phase_complete'] = False
    require(selected.is_relative_to(source), 'selected product JAR is outside the source workspace')
    jars = sorted(selected.parent.glob('*.jar'))
    require(selected in jars, 'verified product JAR is no longer available')
    output = evidence / 'built-jars'
    output.mkdir()
    state['built_jars'] = []
    state['diagnostic_jars'] = []
    for jar in [selected] + [item for item in jars if item != selected]:
        require(jar.is_file() and not jar.is_symlink(), 'built JAR must be a regular file')
        if jar == selected:
            require(digest(jar) == verified_digest, 'verified product JAR changed after API validation')
            target = output / jar.name
            rows = state['built_jars']
        else:
            diagnostics = evidence / 'diagnostic-jars'
            diagnostics.mkdir(exist_ok=True)
            target = diagnostics / jar.name
            rows = state['diagnostic_jars']
        shutil.copyfile(jar, target)
        require(digest(jar) == digest(target), 'copied JAR differs from built bytes')
        require(jar != selected or digest(target) == verified_digest,
                'verified product JAR changed during evidence retention')
        rows.append({'name': jar.name, 'bytes': jar.stat().st_size, 'sha256': digest(target)})
    state['api_phase_complete'] = True


def select_ordinary_candidate(source, environment):
    """Read the private build-only selection in an unprivileged child."""
    result = subprocess.run([sys.executable, '-I', '-B', source / 'scripts/select_private_candidate.py',
                             '--root', source], cwd=source, env=environment, check=True,
                            capture_output=True, text=True, encoding='utf-8', timeout=60)
    value = json.loads(result.stdout)
    require(isinstance(value, dict) and set(value) == {'jar', 'workspace'},
            'private candidate selection output is invalid')
    jar, workspace = Path(value['jar']), Path(value['workspace'])
    require(jar.is_absolute() and workspace.is_absolute() and
            workspace.parent == source / '.local-validation/work' and
            re.fullmatch('[0-9a-f]{32}', workspace.name) and
            jar.parent == workspace / 'build/libs' and jar.is_file() and not jar.is_symlink(),
            'private candidate selection path differs')
    return jar


def event_identity(event, environment, isolated_source=None):
    require(environment.get('GITHUB_REPOSITORY') == REPOSITORY and
            event.get('repository', {}).get('full_name') == REPOSITORY,
            'maintenance repository differs')
    kind, ref, source = (environment.get(name, '') for name in
                         ('GITHUB_EVENT_NAME', 'GITHUB_REF', 'GITHUB_SHA'))
    require(SHA.fullmatch(source) and source != '0' * 40, 'invalid maintenance commit')
    identity = {'workflow_event': kind, 'source_ref': ref, 'source_commit': source,
                'controller_commit': source, 'controller_ref': ref, 'expected_tree': None}
    if isolated_source is not None:
        component, tree = isolated_source
        require(kind == 'push' and ref == 'refs/heads/verification/round29-pr94-maintenance' and
                event.get('after') == source and event.get('ref') == ref and not event.get('deleted'),
                'isolated maintenance validation requires its dedicated real push event')
        require(SHA.fullmatch(component) and component != '0' * 40 and
                SHA.fullmatch(tree) and tree != '0' * 40, 'invalid isolated component identity')
        identity.update(source_mode='isolated-pilot', source_commit=component, source_ref=None,
                        expected_tree=tree, expected_parents=None)
        return identity
    if kind == 'push':
        require(ref in {'refs/heads/' + branch for branch in BRANCHES} and
                event.get('after') == source and event.get('ref') == ref and not event.get('deleted'),
                'maintenance push source differs')
        identity.update(source_mode='push-head', expected_parents=None)
    else:
        require(kind == 'pull_request', 'maintenance validation requires push or pull_request')
        pull, number = event.get('pull_request', {}), event.get('number')
        require(type(number) is int and number > 0 and pull.get('number') == number and
                ref == f'refs/pull/{number}/merge', 'pull request merge event differs')
        base, head = pull.get('base', {}), pull.get('head', {})
        require(base.get('repo', {}).get('full_name') == REPOSITORY and
                head.get('repo', {}).get('full_name') == REPOSITORY and
                base.get('ref') == 'mc/26.3' and
                head.get('ref') in {'fix/maintenance-26.3-verifier-safety',
                                    'codex/maintenance-26.3-reports-20261215'} and
                SHA.fullmatch(base.get('sha', '')) and SHA.fullmatch(head.get('sha', '')),
                'pull request source is outside this maintenance scope')
        identity.update(source_mode='pr-merge', expected_parents=[base['sha'], head['sha']],
                        pull_request_number=number, pull_request_head=head['sha'],
                        pull_request_base=base['sha'])
    return identity


def source_identity(root, git, environment):
    value = subprocess.check_output([str(git), '-C', str(root), 'show', '-s',
                                     '--format=%H %T %P', 'HEAD'], env=environment,
                                    text=True, timeout=30).strip().split()
    require(len(value) >= 2 and all(SHA.fullmatch(v) for v in value), 'invalid actual Git source')
    return {'source_commit': value[0], 'source_tree': value[1], 'source_parents': value[2:]}


def bind_source(expected, actual):
    require(expected['source_commit'] == actual['source_commit'], 'checkout differs from actual event SHA')
    if expected['expected_parents'] is not None:
        require(actual['source_parents'] == expected['expected_parents'],
                'actual PR merge parents differ from its event head/base')
    if expected['expected_tree'] is not None:
        require(actual['source_tree'] == expected['expected_tree'], 'isolated component tree differs')


def paths():
    slot = Path(os.environ['RUNNER_TEMP']).resolve() / 'maintenance-validation'
    source = Path(Path(os.environ['RUNNER_TEMP']).anchor) / 'm94' if os.name == 'nt' else Path('/tmp/m94')
    return slot, source, slot / 'evidence'


def child_environment(slot):
    java = Path(os.environ['JAVA_HOME']).resolve(strict=True)
    git = Path(shutil.which('git') or '').resolve(strict=True)
    home = slot / 'home'
    temporary = slot / 'temporary'
    for path in (home, temporary, home / 'appdata', home / 'localappdata', home / 'gradle'):
        path.mkdir(parents=True, exist_ok=True)
    executable_paths = [str(Path(sys.executable).resolve().parent), str(java / 'bin'), str(git.parent)]
    allowed = {'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMDATA'}
    environment = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    if os.name == 'nt':
        executable_paths.append(str(Path(environment.get('SYSTEMROOT', 'C:/Windows')) / 'System32'))
    else:
        executable_paths.extend(('/usr/bin', '/bin'))
    environment.update(PATH=os.pathsep.join(executable_paths), HOME=str(home), USERPROFILE=str(home),
                       APPDATA=str(home / 'appdata'), LOCALAPPDATA=str(home / 'localappdata'),
                       TMPDIR=str(temporary), TMP=str(temporary), TEMP=str(temporary),
                       GRADLE_USER_HOME=str(home / 'gradle'), JAVA_HOME=str(java), JAVA_HOME_25_X64=str(java),
                       PYTHONDONTWRITEBYTECODE='1', PYTHONUTF8='1', PYTHONIOENCODING='utf-8',
                       LANG='C.UTF-8', LC_ALL='C.UTF-8', TZ='UTC',
                       GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_TERMINAL_PROMPT='0', GCM_INTERACTIVE='never', GIT_NO_REPLACE_OBJECTS='1')
    require(not any(key.startswith(('GITHUB_', 'ACTIONS_')) or 'TOKEN' in key for key in environment),
            'candidate environment unexpectedly contains an authority variable')
    return environment, git


def load_state(evidence, expected):
    state = json.loads((evidence / 'maintenance.json').read_text(encoding='ascii'))
    require(all(state[key] == expected[key] for key in expected) and
            state['run_id'] == os.environ['GITHUB_RUN_ID'] and
            state['run_attempt'] == os.environ['GITHUB_RUN_ATTEMPT'], 'state belongs to another event/run')
    return state


def command(state, evidence, name, argv, cwd, environment):
    row = {'name': name, 'argv': [str(x) for x in argv], 'started_at_utc': now()}
    state['commands'].append(row)
    write_json(evidence / 'maintenance.json', state)
    log = evidence / (name + '.log')
    print(name + ': started', flush=True)
    try:
        with log.open('xb') as output:
            completed = subprocess.run([str(x) for x in argv], cwd=cwd, env=environment,
                                       stdout=output, stderr=subprocess.STDOUT)
        row['exit'] = completed.returncode
        row['log_sha256'] = digest(log)
        row['ended_at_utc'] = now()
        print(name + ': exit ' + str(completed.returncode), flush=True)
        require(completed.returncode == 0, name + ' failed; retain its original log')
    finally:
        write_json(evidence / 'maintenance.json', state)


def source_child(source, destination, expected_sha):
    require(SHA.fullmatch(expected_sha), 'invalid expected source commit')
    verifier_path = source / 'scripts/verify_dependency_snapshot_source.py'
    require(digest(verifier_path) == SOURCE_VERIFIER_SHA256, 'source inventory tool bytes differ')
    spec = importlib.util.spec_from_file_location('pilot_source_verifier', verifier_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    head = module.actual_head(source, os.environ)
    tree, files = module.source_inventory(source, os.environ, expected_sha)
    require(head == expected_sha, 'actual source differs from recorded event')
    write_json(destination, {'source_commit': head, 'source_tree': tree, 'files': files,
                            'scope': 'Original tracked bytes and the committed BAT CRLF conversion contract. No GitHub event is fabricated.'})


def tests_child(source, destination):
    sys.path[:0] = [str(source / 'tests'), str(source / 'scripts')]
    native = WINDOWS if os.name == 'nt' else LINUX
    selected = COMMON + native
    suite = unittest.defaultTestLoader.loadTestsFromNames(selected)
    requested_count = suite.countTestCases()
    class Result(unittest.TextTestResult):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.observations = []
        def addSuccess(self, test):
            self.observations.append({'id': test.id(), 'outcome': 'success'})
            super().addSuccess(test)
        def addSkip(self, test, reason):
            self.observations.append({'id': test.id(), 'outcome': 'skipped', 'reason': reason})
            super().addSkip(test, reason)
        def addFailure(self, test, error):
            self.observations.append({'id': test.id(), 'outcome': 'failure'})
            super().addFailure(test, error)
        def addError(self, test, error):
            self.observations.append({'id': test.id(), 'outcome': 'error'})
            super().addError(test, error)
    result = unittest.TextTestRunner(verbosity=2, resultclass=Result).run(suite)
    missing_native = sorted(set(native) - {row['id'] for row in result.observations if row['outcome'] == 'success'})
    write_json(destination, {'selected': selected, 'requested_test_count': requested_count,
                            'tests_run': result.testsRun, 'observations': result.observations,
                            'missing_or_failed_native_methods': missing_native,
                            'scope': 'Explicit ordinary regressions only. Fixture event data in unit tests is not execution provenance.'})
    require(result.wasSuccessful() and result.testsRun == requested_count and not missing_native,
            'selected regressions did not finish successfully on their native platform')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('prepare', 'context', 'regressions', 'build', 'api',
                                        'finalize', 'source-child', 'tests-child'))
    parser.add_argument('--source', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--expected-source-sha')
    parser.add_argument('--isolated-source-root', type=Path)
    parser.add_argument('--isolated-source-sha')
    parser.add_argument('--isolated-source-tree')
    args = parser.parse_args()
    if args.mode in ('source-child', 'tests-child'):
        require(args.source is not None and args.output is not None, 'child paths are required')
        require(not any(key.startswith(('GITHUB_', 'ACTIONS_')) or 'TOKEN' in key for key in os.environ),
                'maintenance child inherited an authority variable')
        if args.mode == 'source-child':
            source_child(args.source.resolve(), args.output.resolve(), args.expected_source_sha or '')
        else:
            tests_child(args.source.resolve(), args.output.resolve())
        return
    with Path(os.environ['GITHUB_EVENT_PATH']).open('rb') as stream:
        event_raw = stream.read(8 * 1024 * 1024 + 1)
    require(len(event_raw) <= 8 * 1024 * 1024, 'maintenance event exceeds size limit')
    isolated = any((args.isolated_source_root, args.isolated_source_sha, args.isolated_source_tree))
    require(not isolated or all((args.isolated_source_root, args.isolated_source_sha, args.isolated_source_tree)),
            'isolated mode requires root, commit and tree together')
    component_identity = (args.isolated_source_sha, args.isolated_source_tree) if isolated else None
    expected = event_identity(json.loads(event_raw), os.environ, component_identity)
    require(platform.python_version() == '3.15.2', 'actual CI Python version differs')
    slot, source, evidence = paths()
    actual_workspace = Path(os.environ['GITHUB_WORKSPACE']).resolve()
    checkout = args.isolated_source_root.resolve() if isolated else actual_workspace
    controller = Path(__file__).resolve()
    require(controller == checkout / 'scripts/run_maintenance_validation.py',
            'runner must come from the selected tracked source checkout')
    if args.mode == 'prepare':
        require(not slot.exists() and not source.exists(), 'refusing to reuse maintenance workspace')
        evidence.mkdir(parents=True)
        state = {'schema': 1, **expected, 'runner_source_commit': expected['source_commit'],
                 'workflow_ref': os.environ.get('GITHUB_WORKFLOW_REF'),
                 'workflow_sha': os.environ.get('GITHUB_WORKFLOW_SHA'),
                 'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': os.environ['GITHUB_RUN_ATTEMPT'],
                 'system': platform.system(), 'machine': platform.machine(),
                 'python': platform.python_version(), 'python_sha256': digest(sys.executable),
                 'controller_sha256': digest(controller), 'commands': [], 'publication_ready': False,
                 'production_event_validation': not isolated,
                 'scope': ('Isolated component on an actual verification-branch push; not a product push or PR merge event. '
                           if isolated else 'Actual product push or PR merge content. ') +
                          'Bounded ordinary regression/build/API validation; no broad legacy suite, game execution, dependency acceptance or release approval.'}
        write_json(evidence / 'maintenance.json', state)
    else:
        state = load_state(evidence, expected)
        require(digest(controller) == state['controller_sha256'], 'maintenance controller changed')
    environment, git = child_environment(slot)
    py = [sys.executable, '-I', '-B', '-X', 'utf8']
    def run(name, argv, cwd=source):
        command(state, evidence, name, argv, cwd, environment)
    def inventory(label):
        run(label, [*py, controller, 'source-child', '--source', source,
                    '--expected-source-sha', state['source_commit'],
                    '--output', evidence / (label + '.json')])
    try:
        if args.mode == 'prepare':
            controller_source = source_identity(actual_workspace, git, environment)
            require(controller_source['source_commit'] == expected['controller_commit'],
                    'actual verification/controller checkout differs from its real event')
            state['workflow_controller_tree'] = controller_source['source_tree']
            state['workflow_controller_parents'] = controller_source['source_parents']
            original = source_identity(checkout, git, environment)
            bind_source(expected, original)
            state.update(original)
            state['child_environment_names'] = sorted(environment)
            state['git_sha256'] = digest(git)
            # Local Git transport copies the actual checked-out objects. It
            # does not fetch an unpinned branch or retain GitHub credentials.
            run('clone-actual-checkout', [git, 'clone', '--no-local', '--no-checkout',
                                          str(checkout), str(source)], cwd=slot)
            run('set-checkout-policy', [git, '-C', source, 'config', 'core.autocrlf', 'false'])
            run('enable-long-paths', [git, '-C', source, 'config', 'core.longpaths', 'true'])
            run('checkout-actual-source', [git, '-C', source, 'checkout', '--detach', state['source_commit']])
            actual = source_identity(source, git, environment)
            require(actual == original, 'short-path clone differs from actual Actions source')
            inventory('source-before')
        elif args.mode == 'context':
            run('maintenance-context-tests', [sys.executable, '-B', '-X', 'utf8', '-m', 'unittest',
                                              'discover', '-s', 'tests', '-p',
                                              'test_maintenance_validation_context.py', '-v'])
        elif args.mode == 'regressions':
            run('selected-regressions', [*py, controller, 'tests-child', '--source', source,
                                        '--output', evidence / 'selected-regressions.json'])
        elif args.mode == 'build':
            require(not (source / 'build').exists(), 'ordinary build requires a fresh output directory')
            if os.name == 'nt':
                run('ordinary-build', [environment.get('COMSPEC', str(Path(environment['SYSTEMROOT']) / 'System32/cmd.exe')),
                                      '/d', '/c', str(source / 'Build-Windows.bat'), '--stacktrace', '--warning-mode=all'], cwd=slot)
            else:
                run('wrapper-preflight', [sys.executable, '-B', '-X', 'utf8', source / 'scripts/verify_gradle_wrapper.py'])
                run('ordinary-build', [sys.executable, '-B', '-X', 'utf8', source / 'scripts/local_build.py',
                                      '--stacktrace', '--warning-mode=all'])
        elif args.mode == 'api':
            state['api_phase_complete'] = False
            private_candidate = select_ordinary_candidate(source, environment)
            selected = select_product_jar(source, state, private_candidate)
            state['ordinary_candidate_relative'] = private_candidate.relative_to(source).as_posix()
            verified_digest = digest(selected)
            run('supported-apis', [sys.executable, '-B', '-X', 'utf8', source / 'scripts/verify_supported_apis.py',
                                   '--jar', selected])
            retain_verified_jars(source, evidence, state, selected, verified_digest)
        elif args.mode == 'finalize':
            inventory('source-after')
            before = json.loads((evidence / 'source-before.json').read_text())
            after = json.loads((evidence / 'source-after.json').read_text())
            require(before == after and before['source_tree'] == state['source_tree'],
                    'tracked source changed during maintenance validation')
            state['source_boundaries_equal'] = True
            state['completed_utc'] = now()
            state['ordinary_validation_passed'] = ordinary_validation_passed(state)
            require(state['ordinary_validation_passed'], 'a requested maintenance phase did not succeed')
    except BaseException as error:
        state.setdefault('failures', []).append({'phase': args.mode, 'time_utc': now(),
                                                 'type': type(error).__name__, 'message': str(error)})
        raise
    finally:
        write_json(evidence / 'maintenance.json', state)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)
