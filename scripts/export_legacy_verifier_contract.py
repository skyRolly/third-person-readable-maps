#!/usr/bin/env python3
"""Create a new verifier contract record from a local immutable Git commit.

This command performs no fetch, executes no product code and does not activate
the record. Review the new record and explicitly update the printed selection
in release/legacy-verifier-contract.json as a separate coordinator change.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import check_candidate_shared_sync as sync
from verification_io import git_environment, publish_new, report_publication


def git(repo, *args):
    return subprocess.run(['git', '--no-replace-objects', '-C', str(repo), *args], check=True,
                          env=git_environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def build_record(repo, source_commit, revision):
    if not isinstance(source_commit, str) or not sync.shared.SHA.fullmatch(source_commit) or \
            source_commit == '0' * 40 or type(revision) is not int or revision < 1:
        raise ValueError('an immutable nonzero commit SHA and positive revision are required')
    if git(repo, 'rev-parse', '--verify', source_commit + '^{commit}').decode().strip() != source_commit:
        raise ValueError('source must name the exact commit, not a tag object')
    digests = {}
    for path in sync.contract_paths(revision):
        entries = git(repo, 'ls-tree', '-z', source_commit, '--', path).split(b'\0')
        if len(entries) != 2 or entries[1]:
            raise ValueError('missing or ambiguous canonical path: ' + path)
        header, name = entries[0].split(b'\t', 1)
        mode, kind, object_id = header.split()
        if name.decode() != path or kind != b'blob' or mode not in (b'100644', b'100755'):
            raise ValueError('canonical path is not a regular Git blob: ' + path)
        digests[path] = hashlib.sha256(git(repo, 'cat-file', 'blob', object_id.decode())).hexdigest()
    return sync.validate_contract_record({'schema': 1, 'revision': revision,
                                         'source_commit': source_commit, 'files_sha256': digests})


def export_record(repo, source_commit, revision, output_root, *, publication=None):
    record = build_record(repo, source_commit, revision)
    raw = (json.dumps(record, indent=2) + '\n').encode('utf-8')
    path = Path(output_root) / 'release/verifier-contracts' / ('legacy-r' + str(revision) + '.json')
    # Never replace an existing revision, even when its bytes happen to match.
    publication = publish_new(path, raw, publication=publication)
    report_publication(publication)
    return {'schema': 1, 'revision': revision, 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=sync.ROOT)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--revision', type=int, required=True)
    parser.add_argument('--output-root', type=Path, default=sync.ROOT)
    args = parser.parse_args()
    publication = {}
    try:
        selection = export_record(args.repo, args.source_commit, args.revision, args.output_root,
                                  publication=publication)
        print('Created an inactive verifier contract revision. Review it, then explicitly select it with:')
        print(json.dumps(selection, indent=2))
        return 0
    except KeyboardInterrupt as exc:
        observed = getattr(exc, 'verification_publication', None) or publication
        if observed:
            try:
                report_publication(observed)
            except BaseException:
                pass  # A second reporting interruption cannot replace cancellation.
        # Keep cancellation as the primary result. A reported unknown link
        # outcome does not authorize deletion, replacement or another export.
        raise
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        observed = getattr(exc, 'verification_publication', None) or publication
        if observed:
            report_publication(observed)
        print('Verifier contract export failed: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
