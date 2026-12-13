#!/usr/bin/env python3
"""Run a bounded ordinary build pilot for one fixed product source.

This controller's Actions check belongs to the verification branch. It does
not manufacture a PR event, complete PR checks, clear advisories, or approve
integration. Candidate commands receive a new home and an allowlisted process
environment. This is not a hostile same-account filesystem sandbox.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import traceback
import unittest

REPOSITORY = 'skyRolly/third-person-readable-maps'
BRANCH = 'verification/round28-pr94-pilot'
SOURCE = 'a50c1b4405e8679b698da2c25069165bbfcef8e5'
TREE = '6721295bce1103e2ccd743070a9702bda4f408be'
PARENT = 'f28ba845fae257583d23c8e17c89d50d80c822fc'
PUBLIC_HEAD = '538bc7abec0f2b7ff2ffb2d4346451cc5e93513a'
PUBLIC_BASE = '4970ce62eab73a99f27a8d01c23c42fc2d206d95'
BUNDLE = 'verification/round28-sources/round28-pr94-candidate.bundle'
BUNDLE_SHA256 = '93e4286db41bbd0214c2cc2978897e5d0ff087a75037b8ff23f9a9ee4bd8b81b'
SOURCE_VERIFIER_SHA256 = 'a412b57b34561e2787a8b186db2facd04f641b08864b0e3ae92558b807b186e9'

COMMON = '''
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
test_windows_process_owner.NativeWindowsOwnership.test_native_blocked_output_cancels_io_and_retains_delivery_failure_after_cleanup
test_windows_process_owner.NativeWindowsOwnership.test_native_file_output_preserves_append_text_and_nonappend_positions
test_windows_process_owner.NativeWindowsOwnership.test_java_shared_standard_handles_close_without_debugger_fatal_error
test_windows_process_owner.NativeWindowsOwnership.test_nested_worker_keeps_its_actual_console_destination
test_windows_preflight.WindowsPreflightTests.test_only_zero_exit_starts_gradle
test_windows_local_cancellation.WindowsLocalCancellationTests.test_ctrl_break_proves_cleanup_and_preserves_raw_output_ownership
'''.split()
LINUX = '''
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
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n', encoding='ascii')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def paths():
    slot = Path(os.environ['RUNNER_TEMP']).resolve() / 'pr94-pilot'
    source = Path(Path(os.environ['RUNNER_TEMP']).anchor) / 'p94' if os.name == 'nt' else Path('/tmp/p94')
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


def load_state(evidence):
    state = json.loads((evidence / 'pilot.json').read_text(encoding='ascii'))
    require(state['source_commit'] == SOURCE and state['source_tree'] == TREE and
            state['controller_commit'] == os.environ['GITHUB_SHA'], 'pilot state identity differs')
    return state


def command(state, evidence, name, argv, cwd, environment):
    row = {'name': name, 'argv': [str(x) for x in argv], 'started_at_utc': now()}
    state['commands'].append(row)
    write_json(evidence / 'pilot.json', state)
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
        write_json(evidence / 'pilot.json', state)


def source_child(source, destination):
    verifier_path = source / 'scripts/verify_dependency_snapshot_source.py'
    require(digest(verifier_path) == SOURCE_VERIFIER_SHA256, 'source inventory tool bytes differ')
    spec = importlib.util.spec_from_file_location('pilot_source_verifier', verifier_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    head = module.actual_head(source, os.environ)
    tree, files = module.source_inventory(source, os.environ, SOURCE)
    require(head == SOURCE and tree == TREE, 'actual source differs')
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
    parser.add_argument('mode', choices=('prepare', 'regressions', 'build', 'api', 'finalize', 'source-child', 'tests-child'))
    parser.add_argument('--source', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.mode in ('source-child', 'tests-child'):
        require(args.source is not None and args.output is not None, 'child paths are required')
        require(not any(key.startswith(('GITHUB_', 'ACTIONS_')) or 'TOKEN' in key for key in os.environ),
                'candidate child inherited an authority variable')
        (source_child if args.mode == 'source-child' else tests_child)(args.source.resolve(), args.output.resolve())
        return
    require(os.environ.get('GITHUB_REPOSITORY') == REPOSITORY and
            os.environ.get('GITHUB_REF') == 'refs/heads/' + BRANCH, 'pilot branch identity differs')
    require(platform.python_version() == '3.15.2', 'the actual CI Python version differs')
    slot, source, evidence = paths()
    controller = Path(__file__).resolve()
    if args.mode == 'prepare':
        require(not slot.exists() and not source.exists(), 'refusing to reuse a pilot source or output directory')
        evidence.mkdir(parents=True)
        state = {'schema': 1, 'source_commit': SOURCE, 'source_tree': TREE,
                 'controller_commit': os.environ['GITHUB_SHA'], 'workflow_event': os.environ['GITHUB_EVENT_NAME'],
                 'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': os.environ['GITHUB_RUN_ATTEMPT'],
                 'system': platform.system(), 'machine': platform.machine(), 'python': platform.python_version(),
                 'python_sha256': digest(sys.executable), 'commands': [], 'publication_ready': False,
                 'scope': 'Bounded native ordinary build, selected regressions and API linkage for exact PR94 candidate. Not full PR CI, merge-preview verification, dependency acceptance, game execution or release approval.'}
        write_json(evidence / 'pilot.json', state)
    else:
        state = load_state(evidence)
    environment, git = child_environment(slot)
    py = [sys.executable, '-I', '-B', '-X', 'utf8']
    def run(name, argv, cwd=source):
        command(state, evidence, name, argv, cwd, environment)
    def inventory(label):
        run(label, [*py, controller, 'source-child', '--source', source, '--output', evidence / (label + '.json')])
    try:
        if args.mode == 'prepare':
            bundle = Path(os.environ['GITHUB_WORKSPACE']) / BUNDLE
            require(digest(bundle) == BUNDLE_SHA256, 'candidate bundle bytes differ')
            state['bundle_sha256'] = BUNDLE_SHA256
            state['child_environment_names'] = sorted(environment)
            state['git_sha256'] = digest(git)
            run('clone-public-base', [git, 'clone', '--no-checkout', '--single-branch', '--branch', BRANCH,
                                    'https://github.com/' + REPOSITORY + '.git', source], cwd=slot)
            for label, sha in (('head', PUBLIC_HEAD), ('base', PUBLIC_BASE)):
                run('fetch-public-' + label, [git, '-C', source, 'fetch', '--no-tags', 'origin',
                                             sha + ':refs/pr94-pilot/public-' + label])
            run('verify-candidate-bundle', [git, '-C', source, 'bundle', 'verify', bundle])
            run('import-candidate-bundle', [git, '-C', source, 'fetch', '--no-tags', '--no-write-fetch-head', bundle,
                                           'refs/heads/round28-pr94-candidate:refs/pr94-pilot/candidate'])
            run('set-exact-checkout-policy', [git, '-C', source, 'config', 'core.autocrlf', 'false'])
            run('enable-long-paths', [git, '-C', source, 'config', 'core.longpaths', 'true'])
            run('checkout-candidate', [git, '-C', source, 'checkout', '--detach', SOURCE])
            actual = subprocess.check_output([str(git), '-C', str(source), 'show', '-s', '--format=%H %T %P', 'HEAD'],
                                             env=environment, text=True).strip()
            require(actual == ' '.join((SOURCE, TREE, PARENT)), 'candidate commit, tree or ordered parents differ')
            state['actual_checkout'] = actual
            inventory('source-before')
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
                run('ordinary-build', [source / 'gradlew', '--no-daemon', '--console=plain', '--stacktrace',
                                      '--warning-mode=all', 'clean', 'build'])
        elif args.mode == 'api':
            run('supported-apis', [sys.executable, '-B', '-X', 'utf8', source / 'scripts/verify_supported_apis.py',
                                   '--jar', source / 'build/libs'])
            jars = sorted((source / 'build/libs').glob('*.jar'))
            require(bool(jars), 'no built JAR was available')
            output = evidence / 'built-jars'
            output.mkdir()
            state['built_jars'] = []
            for jar in jars:
                require(jar.is_file() and not jar.is_symlink(), 'built JAR must be a regular file')
                target = output / jar.name
                shutil.copyfile(jar, target)
                require(digest(jar) == digest(target), 'copied JAR differs from built bytes')
                state['built_jars'].append({'name': jar.name, 'bytes': jar.stat().st_size, 'sha256': digest(target)})
        elif args.mode == 'finalize':
            inventory('source-after')
            before = json.loads((evidence / 'source-before.json').read_text())
            after = json.loads((evidence / 'source-after.json').read_text())
            require(before == after, 'tracked source changed during this pilot')
            state['source_boundaries_equal'] = True
            state['completed_utc'] = now()
            state['ordinary_pilot_passed'] = all(any(row['name'] == label and row.get('exit') == 0
                                                    for row in state['commands'])
                                                for label in ('selected-regressions', 'ordinary-build', 'supported-apis'))
            require(state['ordinary_pilot_passed'], 'one or more requested pilot phases did not succeed')
    except BaseException as error:
        state.setdefault('failures', []).append({'phase': args.mode, 'time_utc': now(),
                                                 'type': type(error).__name__, 'message': str(error)})
        raise
    finally:
        write_json(evidence / 'pilot.json', state)


if __name__ == '__main__':
    try:
        main()
    except BaseException:
        traceback.print_exc()
        raise SystemExit(1)
