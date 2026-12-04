#!/usr/bin/env python3
"""Compare current pinned candidate verifier copies and report maintenance drift."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import check_shared_verifier_sync as shared
import audit_candidate_dependencies as audit


ROOT = Path(__file__).resolve().parents[1]
CANDIDATE_ONLY = (shared.ADAPTER, 'tests/test_invokedynamic_cp.py',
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


def canonical_hashes(candidates, maintenance, read_file):
    """Read a coherent legacy contract without executing any product code.

    Registered legacy copies must already match the active candidate contract.
    Otherwise the final handoff could silently select an older contract from
    the first registered source after the last candidate disappears.
    """
    if not isinstance(candidates, dict) or not candidates or not isinstance(maintenance, dict) or not maintenance:
        raise ValueError('candidate and maintenance groups are required')
    effective = {group: audit.effective_monitoring_pin(group, row, maintenance)
                 for group, row in candidates.items()}
    baseline = {}
    for group, row in sorted(candidates.items()):
        if group in maintenance:
            continue  # transitioned or retired rows are checked at maintenance pins below
        sha = effective[group]
        for path in (*shared.SHARED, *CANDIDATE_ONLY):
            digest = hashlib.sha256(read_file(sha, path)).hexdigest()
            if path in baseline and baseline[path] != digest:
                raise ValueError(group + ': candidate shared file differs: ' + path)
            baseline[path] = digest
    if not baseline:
        # Once all ports are integrated, use a legacy intermediary maintenance
        # source as the comparison baseline rather than obsolete candidate pins.
        group = next(iter(sorted(candidates)))
        for path in (*shared.SHARED, *CANDIDATE_ONLY):
            baseline[path] = hashlib.sha256(read_file(effective[group], path)).hexdigest()
    for group in sorted(set(candidates).intersection(maintenance)):
        for path, digest in baseline.items():
            if hashlib.sha256(read_file(effective[group], path)).hexdigest() != digest:
                raise ValueError(group + ': registered legacy verifier differs from the shared contract: ' + path)
    return baseline


def compare(candidates, maintenance, read_file):
    baseline = canonical_hashes(candidates, maintenance, read_file)
    pending = []
    for group, row in sorted(maintenance.items()):
        sha = row.get('integrated_commit') if isinstance(row, dict) else None
        if not isinstance(sha, str) or not shared.SHA.fullmatch(sha):
            raise ValueError(group + ': invalid integrated head')
        # canonical_hashes strictly checks every registered legacy source,
        # including its additional fixtures, before release admission. Only
        # the three pre-existing nonlegacy lines retain reporting-only drift.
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
        # Validate retirement against the authoritative registry, ledger and audit workflow.
        audit.candidate_matrix({'schema': 1, 'groups': candidates}, {'groups': maintenance},
                               audit.read_json(audit.AUTHORITATIVE), audit.read_json(audit.LEDGER),
                               audit.MAINTENANCE_WORKFLOW.read_text())
        shas = [audit.effective_monitoring_pin(group, row, maintenance) for group, row in candidates.items()]
        shas += [row.get('integrated_commit') for row in maintenance.values()]
        if any(not isinstance(sha, str) or not shared.SHA.fullmatch(sha) for sha in shas):
            raise ValueError('invalid pinned source')
        missing = [sha for sha in shas if subprocess.run(
            ['git', 'cat-file', '-e', sha + '^{commit}'], cwd=ROOT,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode]
        if missing and args.fetch_missing:
            subprocess.run(['git', 'fetch', '--no-tags', '--depth=1', 'origin', *missing],
                           cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        def read_file(sha, path):
            return subprocess.run(['git', 'show', sha + ':' + path], cwd=ROOT, check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        pending = compare(candidates, maintenance, read_file)
        print('Pinned shared verifier copies: ' + ('PENDING: ' + '; '.join(pending) if pending else 'consistent'))
        return 1 if args.require_complete and pending else 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print('Pinned shared verifier comparison failed: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())

