#!/usr/bin/env python3
"""Prove ordered historical monitoring pins using Git commit ancestry.

No pinned source is checked out or executed. Read-only fetches use a fresh
temporary bare repository and leave the coordination checkout unchanged.
History is bounded by default; complete history requires an explicit opt-in.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SHA = re.compile(r'^[0-9a-f]{40}$')
FIELDS = ('symbolic_resolution_previous_head', 'class_only_symbolic_previous_head',
          'final_ancestor_fixture_previous_head', 'archive_descendant_fixture_previous_head',
          'synthetic_dispatch_previous_head', 'class_owned_binding_previous_head',
          'utf8_bom_previous_head', 'audited_before_remediation_head',
          'remediation_initial_head', 'review_followup_previous_head', 'candidate_head')


def ordered_pins(groups):
    if not isinstance(groups, dict) or not groups:
        raise ValueError('missing monitoring groups')
    result = {}
    for group, row in sorted(groups.items()):
        pins = tuple(row[field] for field in FIELDS)
        if any(not isinstance(pin, str) or not SHA.fullmatch(pin) for pin in pins):
            raise ValueError(group + ': invalid monitoring SHA')
        if len(set(pins)) != len(pins):
            raise ValueError(group + ': repeated monitoring SHA')
        handover = row.get('handover_previous_head')
        if (not isinstance(handover, str) or not SHA.fullmatch(handover) or
                handover in (row['remediation_initial_head'], row['review_followup_previous_head'],
                             row['candidate_head'])):
            raise ValueError(group + ': invalid handover SHA')
        result[group] = pins
    return result


def git(repo, *args, **kwargs):
    return subprocess.run(['git', '--no-replace-objects', '-C', str(repo), *args],
                          **kwargs)


def verify(groups, repo):
    """Require strict ancestry between consecutive retained pins."""
    pins = ordered_pins(groups)
    for group, chain in pins.items():
        for field, base, head in zip(FIELDS, chain, chain[1:]):
            result = git(repo, 'merge-base', '--is-ancestor', base, head,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if result.returncode != 0:
                detail = 'not an ancestor' if result.returncode == 1 else 'ancestry unavailable'
                raise ValueError(group + ': ' + field + ': ' + detail + ' (' + base + ' -> ' + head + ')')
        row = groups[group]
        handover = row['handover_previous_head']
        for base, head in ((row['audited_before_remediation_head'], handover),
                           (handover, row['remediation_initial_head'])):
            result = git(repo, 'merge-base', '--is-ancestor', base, head,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if result.returncode != 0:
                detail = 'not an ancestor' if result.returncode == 1 else 'ancestry unavailable'
                raise ValueError(group + ': handover: ' + detail + ' (' + base + ' -> ' + head + ')')
    return len(pins)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=ROOT,
                        help='Git repository supplying commits or the fetch origin')
    fetch_mode = parser.add_mutually_exclusive_group()
    fetch_mode.add_argument('--fetch', action='store_true', help='read-only fetch into a temporary bare repository')
    fetch_mode.add_argument('--fetch-missing', action='store_true',
                            help='use local ancestry first, fetching only when it cannot be proven')
    history = parser.add_mutually_exclusive_group()
    history.add_argument('--depth', type=int, default=64,
                         help='maximum fetched history depth (default: 64); insufficient history fails closed')
    history.add_argument('--full-history', action='store_true',
                         help='explicitly fetch all history reachable from the monitored candidate tips')
    args = parser.parse_args()
    try:
        if not args.full_history and args.depth < 2:
            raise ValueError('fetch depth must be at least 2')
        groups = json.loads((ROOT / 'docs/candidate-credential-isolation-transition.json').read_text())['groups']
        pins = ordered_pins(groups)
        count = None
        if args.fetch_missing:
            try:
                count = verify(groups, args.repo)
            except ValueError:
                # A shallow or incomplete checkout may contain the tips but
                # lack the paths between them. Fetch only to obtain proof;
                # an unsuccessful local check never counts as acceptance.
                pass
        if args.fetch or (args.fetch_missing and count is None):
            origin = git(args.repo, 'remote', 'get-url', 'origin', check=True,
                         stdout=subprocess.PIPE, text=True).stdout.strip()
            # Git resolves a relative filesystem remote from the directory in
            # which fetch runs. Preserve that meaning when fetching from the
            # temporary repository; URL and scp-style remotes are unchanged.
            if not os.path.isabs(origin) and not re.match(r'^[^/\\]+:', origin):
                origin = str((args.repo / origin).resolve())
            with tempfile.TemporaryDirectory() as temp:
                git(temp, 'init', '--bare', '--quiet', check=True)
                git(temp, 'remote', 'add', 'origin', origin, check=True)
                # The fresh bare repository has no shallow boundaries to
                # preserve. Omitting --depth here deliberately fetches the
                # complete reachable graph, without unshallowing args.repo.
                depth = [] if args.full_history else ['--depth=' + str(args.depth)]
                git(temp, 'fetch', '--no-tags', '--filter=tree:0', *depth,
                    'origin', *sorted({chain[-1] for chain in pins.values()}), check=True)
                count = verify(groups, temp)
        elif count is None:
            count = verify(groups, args.repo)
        print(f'Ordered monitoring ancestry verified for {count} groups')
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print('Candidate monitoring ancestry check failed: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
