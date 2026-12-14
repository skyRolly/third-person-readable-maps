#!/usr/bin/env python3
"""Compare current pinned candidate verifier copies and report maintenance drift."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from verification_io import git_environment

import check_shared_verifier_sync as shared
import audit_candidate_dependencies as audit


ROOT = Path(__file__).resolve().parents[1]
REVISION_ONE_CANDIDATE_ONLY = (shared.ADAPTER, 'tests/test_invokedynamic_cp.py',
                  'tests/test_annotation_constants.py', 'tests/test_windows_preflight.py',
                  'tests/test_modified_utf8.py', 'tests/test_unused_mixin_collision.py',
                  'tests/test_array_clone_linkage.py', 'tests/java_toolchain.py',
                  'tests/test_java_toolchain.py', 'tests/test_linkage_invalid_inputs.py',
                  'tests/test_candidate_jar_identity.py', 'tests/verify_mixin_registration.py',
                  'tests/test_unresolved_superclass_linkage.py', 'tests/test_mixin_final_ancestors.py',
                  'tests/verify_mixin_handler_return.py', 'tests/test_platform_library_pins.py',
                  'tests/test_unresolved_field_linkage.py', 'tests/test_mixin_registration.py',
                  'tests/verify_packaged_bytecode.py', 'tests/test_verify_cli.py',
                  'tests/test_member_owner_hierarchy.py', 'tests/test_exception_handler_linkage.py',
                  'tests/test_legacy_minor_version.py', 'tests/test_mixin_contributed_interfaces.py',
                  'tests/test_unresolved_interface_linkage.py', 'tests/test_exception_handler_offsets.py',
                  'tests/test_final_method_visibility.py', 'tests/test_mixin_annotation_visibility.py',
                  'tests/test_fabric_mixin_emission.py', 'tests/fabric_mixin_fixture/FixtureProvider.java',
                  'tests/fabric_mixin_fixture/MarkSynthetic.java', 'tests/fabric_mixin_fixture/RewriteHandle.java',
                  'scripts/mixin_fixture_artifacts.py', 'scripts/provision_mixin_fixtures.py',
                  'scripts/run_mixin_fixture_matrix.py', 'tests/fabric_mixin_emission.py',
                  'tests/test_mixin_handler_isolation.py', 'tests/test_mixin_runtime_matrix.py',
                  'tests/test_mixin_field_bindings.py')
FOLLOWUP_CONTRACT_PATHS = ('Build-Windows.bat', 'scripts/local_build.py', 'tests/test_local_build.py',
                           'tests/test_posix_runtime_ownership.py')
REVISION_ONE_CONTRACT_PATHS = tuple(sorted(set(shared.SHARED) | set(REVISION_ONE_CANDIDATE_ONLY)))
REVISION_TWO_CONTRACT_PATHS = tuple(sorted(set(REVISION_ONE_CONTRACT_PATHS) | set(FOLLOWUP_CONTRACT_PATHS)))
ROUND_THREE_CONTRACT_PATHS = ('.github/gradle/no-github-credentials.init.gradle',
                             'scripts/gradle_launcher.py', 'scripts/local_build_inputs.py',
                             'scripts/verify_dependency_snapshot_source.py',
                             'tests/test_gradle_launcher.py', 'tests/workflow_contract.py',
                             'tests/test_local_build_inputs.py', 'tests/test_local_build_integrity.py',
                             'tests/test_dependency_snapshot_source.py',
                             'tests/test_nested_runtime_supervision.py')
REVISION_THREE_CONTRACT_PATHS = tuple(sorted(set(REVISION_TWO_CONTRACT_PATHS) |
                                            set(ROUND_THREE_CONTRACT_PATHS)))
ROUND_FOUR_CONTRACT_PATHS = ('scripts/select_validated_artifact.py', 'tests/test_validated_artifact.py',
                            'tests/test_workflow_contract.py', 'tests/test_linux_descendant_cleanup.py')
REVISION_FOUR_CONTRACT_PATHS = tuple(sorted(set(REVISION_THREE_CONTRACT_PATHS) |
                                           set(ROUND_FOUR_CONTRACT_PATHS)))
ROUND_FIVE_CONTRACT_PATHS = ('scripts/windows_process_owner.py',
                            'tests/test_windows_process_owner.py',
                            'tests/test_windows_local_cancellation.py')
CANDIDATE_ONLY = (*REVISION_ONE_CANDIDATE_ONLY, *FOLLOWUP_CONTRACT_PATHS, *ROUND_THREE_CONTRACT_PATHS,
                  *ROUND_FOUR_CONTRACT_PATHS, *ROUND_FIVE_CONTRACT_PATHS)
REVISION_FIVE_CONTRACT_PATHS = tuple(sorted(set(shared.SHARED) | set(CANDIDATE_ONLY)))
# Revisions six through eight retain their original seventy-path contract.
# Revision nine directly binds the movement and diagnostic export paths that
# were previously present only in the product's canonical digest registry.
# Revisions ten and eleven retain all seventy-five paths.
ROUND_NINE_CONTRACT_PATHS = ('scripts/export_retained_matrix_diagnostics.py',
                             'scripts/raw_output_move.py', 'tests/output_move_fixtures.py',
                             'tests/test_matrix_diagnostic_export.py', 'tests/test_raw_output_move.py')
CANDIDATE_ONLY = (*CANDIDATE_ONLY, *ROUND_NINE_CONTRACT_PATHS)
CONTRACT_PATHS = tuple(sorted(set(REVISION_FIVE_CONTRACT_PATHS) | set(ROUND_NINE_CONTRACT_PATHS)))
DIGEST = re.compile(r'[0-9a-f]{64}\Z')


def contract_paths(revision):
    """Keep historical records interpretable when the reviewed path set expands."""
    if type(revision) is not int or revision not in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12):
        raise ValueError('invalid verifier contract revision')
    return {1: REVISION_ONE_CONTRACT_PATHS, 2: REVISION_TWO_CONTRACT_PATHS,
            3: REVISION_THREE_CONTRACT_PATHS, 4: REVISION_FOUR_CONTRACT_PATHS,
            5: REVISION_FIVE_CONTRACT_PATHS, 6: REVISION_FIVE_CONTRACT_PATHS,
            7: REVISION_FIVE_CONTRACT_PATHS, 8: REVISION_FIVE_CONTRACT_PATHS,
            9: CONTRACT_PATHS, 10: CONTRACT_PATHS, 11: CONTRACT_PATHS, 12: CONTRACT_PATHS}[revision]


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate verifier contract key: ' + key)
        result[key] = value
    return result


def validate_contract_record(record):
    if not isinstance(record, dict) or set(record) != {'schema', 'revision', 'source_commit', 'files_sha256'}:
        raise ValueError('invalid verifier contract record fields')
    if type(record['schema']) is not int or record['schema'] != 1 or \
            type(record['revision']) is not int or record['revision'] < 1:
        raise ValueError('invalid verifier contract schema or revision')
    if not isinstance(record['source_commit'], str) or not shared.SHA.fullmatch(record['source_commit']) or \
            record['source_commit'] == '0' * 40:
        raise ValueError('invalid verifier contract source commit')
    files = record['files_sha256']
    if not isinstance(files, dict) or set(files) != set(contract_paths(record['revision'])):
        raise ValueError('verifier contract must contain every required shared and legacy fixture path exactly')
    if any(not isinstance(value, str) or not DIGEST.fullmatch(value) for value in files.values()):
        raise ValueError('invalid verifier contract file digest')
    return record


def load_contract(root=None):
    """Read the coordinator's pinned revision; its source SHA is provenance only.

    The complete digest map is retained here so retiring a source branch cannot
    make contract verification depend on fetching an obsolete commit.
    """
    root = ROOT if root is None else Path(root)
    index = json.loads((root / 'release/legacy-verifier-contract.json').read_text(encoding='utf-8'),
                       object_pairs_hook=unique_object)
    if not isinstance(index, dict) or set(index) != {'schema', 'revision', 'sha256'} or \
            type(index['schema']) is not int or index['schema'] != 1 or \
            type(index['revision']) is not int or index['revision'] < 1 or \
            not isinstance(index['sha256'], str) or not DIGEST.fullmatch(index['sha256']):
        raise ValueError('invalid verifier contract selection')
    path = root / 'release/verifier-contracts' / ('legacy-r' + str(index['revision']) + '.json')
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != index['sha256']:
        raise ValueError('verifier contract revision hash mismatch')
    record = validate_contract_record(json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object))
    if record['revision'] != index['revision']:
        raise ValueError('verifier contract revision differs from selection')
    return record


def canonical_hashes(candidates, maintenance, read_file, contract):
    """Check active candidates against the explicitly selected contract revision."""
    if not isinstance(candidates, dict) or not candidates or not isinstance(maintenance, dict) or not maintenance:
        raise ValueError('candidate and maintenance groups are required')
    baseline = dict(validate_contract_record(contract)['files_sha256'])
    effective = {group: audit.effective_monitoring_pin(group, row, maintenance)
                 for group, row in candidates.items()}
    for group, row in sorted(candidates.items()):
        if group in maintenance:
            continue  # registered integration commits retain ancestry/provenance, not current approval
        sha = effective[group]
        for path, digest in baseline.items():
            if hashlib.sha256(read_file(sha, path)).hexdigest() != digest:
                raise ValueError(group + ': candidate shared file differs from verifier contract: ' + path)
    return baseline


def compare(candidates, maintenance, read_file, contract):
    baseline = canonical_hashes(candidates, maintenance, read_file, contract)
    pending = []
    for group, row in sorted(maintenance.items()):
        sha = row.get('integrated_commit') if isinstance(row, dict) else None
        if not isinstance(sha, str) or not shared.SHA.fullmatch(sha):
            raise ValueError(group + ': invalid integrated head')
        # Historical legacy integration bytes are not a current approval
        # record. The mandatory maintenance prerequisite checks actual fetched
        # legacy sources against this same revision, including plan binding.
        if group in candidates:
            continue
        paths = (*shared.SHARED, shared.ADAPTER) if not group.startswith('26.') else shared.SHARED
        for path in paths:
            if hashlib.sha256(read_file(sha, path)).hexdigest() != baseline[path]:
                pending.append(group + ': shared file differs: ' + path)
    return pending


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch-missing', action='store_true')
    parser.add_argument('--require-complete', action='store_true')
    args = parser.parse_args()
    try:
        candidates = json.loads((ROOT / 'docs/legacy-candidate-evidence.json').read_text())['groups']
        maintenance = json.loads((ROOT / 'release/maintenance-targets.json').read_text())['groups']
        contract = load_contract()
        # Validate retirement against the authoritative registry, ledger and audit workflow.
        audit.candidate_matrix({'schema': 1, 'groups': candidates}, {'groups': maintenance},
                               audit.read_json(audit.AUTHORITATIVE), audit.read_json(audit.LEDGER),
                               audit.MAINTENANCE_WORKFLOW.read_text())
        shas = [audit.effective_monitoring_pin(group, row, maintenance)
                for group, row in candidates.items() if group not in maintenance]
        shas += [row.get('integrated_commit') for group, row in maintenance.items() if group not in candidates]
        if any(not isinstance(sha, str) or not shared.SHA.fullmatch(sha) for sha in shas):
            raise ValueError('invalid pinned source')
        missing = [sha for sha in shas if subprocess.run(
            ['git', 'cat-file', '-e', sha + '^{commit}'], cwd=ROOT,
            env=git_environment(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode]
        if missing and args.fetch_missing:
            subprocess.run(['git', 'fetch', '--no-tags', '--depth=1', 'origin', *missing],
                           cwd=ROOT, env=git_environment(allow_fetch=True),
                           check=True, stdout=subprocess.DEVNULL)
        def read_file(sha, path):
            return subprocess.run(['git', 'show', sha + ':' + path], cwd=ROOT, check=True,
                                  env=git_environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        pending = compare(candidates, maintenance, read_file, contract)
        print('Verifier contract revision ' + str(contract['revision']) + ': active candidate copies verified; '
              'nonlegacy maintenance ' + ('PENDING: ' + '; '.join(pending) if pending else 'consistent') +
              '; live legacy sources require maintenance release verification')
        return 1 if args.require_complete and pending else 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print('Pinned shared verifier comparison failed: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())

