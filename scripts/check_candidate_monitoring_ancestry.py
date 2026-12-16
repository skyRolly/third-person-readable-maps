#!/usr/bin/env python3
"""Prove ordered historical monitoring pins using Git commit ancestry.

No pinned source is checked out or executed. Read-only fetches use a fresh
temporary bare repository and leave the coordination checkout unchanged.
History is bounded by default; complete history requires an explicit opt-in.
After a registered handoff, reviewed raw commit witnesses retain historical
ancestry without requiring the original candidate branch to remain fetchable.
"""
import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from verification_io import git_environment, publish_new, report_publication

ROOT = Path(__file__).resolve().parents[1]
SHA = re.compile(r'^[0-9a-f]{40}$')
SHA256 = re.compile(r'^[0-9a-f]{64}$')
MAX_PROOF_BYTES = 16 * 1024 * 1024
MAX_COMMIT_BYTES = 1024 * 1024
MAX_PROOF_OBJECTS = 20000
HISTORY_SOURCE = '80a6411c5dc22ebbc5a6a8ee627631e4a3721e6f'
HISTORY_BLOB = '7360b734ad7ef06ae0a57746833032e37637b582'
HISTORY_PATH = 'docs/candidate-monitoring-history-80a6.json'
FIELDS = ('symbolic_resolution_previous_head', 'class_only_symbolic_previous_head',
          'final_ancestor_fixture_previous_head', 'archive_descendant_fixture_previous_head',
          'synthetic_dispatch_previous_head', 'class_owned_binding_previous_head',
          'utf8_bom_previous_head', 'audited_before_remediation_head',
          'remediation_initial_head', 'review_followup_previous_head', 'candidate_head')


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key: ' + key)
        result[key] = value
    return result


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_object)


def verify_historical_pins(group, row, root):
    """Keep earlier identities bound to the separately retained source blob."""
    with (root / HISTORY_PATH).open('rb') as stream:
        raw = stream.read(65537)
    verify_historical_pin_bytes(group, row, raw)


def verify_historical_pin_bytes(group, row, raw):
    """Validate the exact historical authority bytes selected by the caller."""
    actual = hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
    if len(raw) > 65536 or actual != HISTORY_BLOB:
        raise ValueError('historical monitoring authority differs from ' + HISTORY_SOURCE)
    authority = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)['groups']
    expected = authority.get(group)
    if not isinstance(expected, dict):
        raise ValueError(group + ': no historical monitoring authority')
    for field in (*FIELDS[:-1], 'handover_previous_head'):
        if row.get(field) != expected.get(field):
            raise ValueError(group + ': historical monitoring pin changed: ' + field)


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
                          env=git_environment(allow_fetch=bool(args) and args[0] == 'fetch'), **kwargs)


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


def required_edges(row):
    chain = tuple(row[field] for field in FIELDS)
    return list(zip(chain, chain[1:])) + [
        (row['audited_before_remediation_head'], row['handover_previous_head']),
        (row['handover_previous_head'], row['remediation_initial_head'])]


def commit_parents(sha, raw):
    """Authenticate a Git commit and read parents only from its real headers."""
    if not raw or len(raw) > MAX_COMMIT_BYTES:
        raise ValueError('invalid retained commit size: ' + sha)
    actual = hashlib.sha1(b'commit ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
    if actual != sha:
        raise ValueError('retained Git commit hash mismatch: ' + sha)
    header, separator, _ = raw.partition(b'\n\n')
    lines = header.split(b'\n')
    if not separator or not re.fullmatch(rb'tree [0-9a-f]{40}', lines[0]):
        raise ValueError('invalid retained commit header: ' + sha)
    parents = []
    for line in lines[1:]:
        # Git reads only the contiguous parent block immediately after tree.
        # A parent-looking header after author/committer or a signature is
        # not part of the commit graph, even though it precedes the message.
        if not line.startswith(b'parent '):
            break
        if not re.fullmatch(rb'parent [0-9a-f]{40}', line):
            raise ValueError('invalid retained commit parent: ' + sha)
        parents.append(line[7:].decode('ascii'))
    return parents


def validate_proof(data, group, row):
    """Prove the original ordered pins from authenticated parent-edge paths."""
    ordered_pins({group: row})
    if not isinstance(data, bytes) or not data or len(data) > MAX_PROOF_BYTES:
        raise ValueError(group + ': invalid ancestry proof size')
    proof = json.loads(data.decode('utf-8'), object_pairs_hook=unique_object)
    if (not isinstance(proof, dict) or
            set(proof) != {'schema', 'group', 'pins', 'handover_previous_head', 'commits'} or
            type(proof['schema']) is not int or proof['schema'] != 1 or proof['group'] != group or
            proof['pins'] != {field: row[field] for field in FIELDS} or
            proof['handover_previous_head'] != row['handover_previous_head']):
        raise ValueError(group + ': ancestry proof identity or pins mismatch')
    commits = proof['commits']
    if not isinstance(commits, dict) or not 1 <= len(commits) <= MAX_PROOF_OBJECTS:
        raise ValueError(group + ': invalid ancestry proof object count')
    parents = {}
    for sha, encoded in commits.items():
        if not isinstance(sha, str) or not SHA.fullmatch(sha) or not isinstance(encoded, str):
            raise ValueError(group + ': invalid ancestry proof object')
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError(group + ': invalid ancestry proof base64') from exc
        if base64.b64encode(raw).decode('ascii') != encoded:
            raise ValueError(group + ': noncanonical ancestry proof base64')
        parents[sha] = commit_parents(sha, raw)
    for base, head in required_edges(row):
        if base not in parents or head not in parents:
            raise ValueError(group + ': ancestry proof is missing a pinned commit')
        pending, seen = [head], set()
        while pending:
            current = pending.pop()
            if current == base:
                break
            if current not in seen:
                seen.add(current)
                pending.extend(parents.get(current, []))
        else:
            raise ValueError(group + ': retained commits do not prove ancestry (' + base + ' -> ' + head + ')')
    return len(parents)


def export_proof(group, row, repo):
    """Capture sufficient real commit objects before candidate history expires."""
    shallow = git(repo, 'rev-parse', '--is-shallow-repository', check=True,
                  stdout=subprocess.PIPE, text=True).stdout.strip()
    if shallow != 'false':
        raise ValueError('proof export requires complete history; use --fetch --full-history')
    verify({group: row}, repo)
    objects = set(row[field] for field in FIELDS)
    objects.add(row['handover_previous_head'])
    for base, head in required_edges(row):
        result = git(repo, 'rev-list', '--ancestry-path', '--max-count=' + str(MAX_PROOF_OBJECTS + 1),
                     base + '..' + head, check=True,
                     stdout=subprocess.PIPE, text=True)
        objects.update(result.stdout.splitlines())
        if len(objects) > MAX_PROOF_OBJECTS:
            raise ValueError(group + ': ancestry proof exceeds object limit')
    commits = {}
    proof = {'schema': 1, 'group': group, 'pins': {field: row[field] for field in FIELDS},
             'handover_previous_head': row['handover_previous_head'], 'commits': commits}
    serialized_size = len((json.dumps(proof, indent=2, sort_keys=True) + '\n').encode('utf-8'))
    for sha in sorted(objects):
        size = int(git(repo, 'cat-file', '-s', sha, check=True,
                       stdout=subprocess.PIPE, text=True).stdout)
        if not 0 < size <= MAX_COMMIT_BYTES:
            raise ValueError('invalid retained commit size: ' + sha)
        encoded_size = 4 * ((size + 2) // 3)
        # The first item expands {}, then each later item adds comma/newline
        # and one four-space-indented key/value row. All contents are ASCII.
        increment = encoded_size + (54 if not commits else 52)
        if serialized_size + increment > MAX_PROOF_BYTES:
            raise ValueError(group + ': ancestry proof exceeds byte limit')
        raw = git(repo, 'cat-file', 'commit', sha, check=True, stdout=subprocess.PIPE).stdout
        if len(raw) != size:
            raise ValueError('retained commit size changed: ' + sha)
        commit_parents(sha, raw)
        commits[sha] = base64.b64encode(raw).decode('ascii')
        serialized_size += increment
    data = (json.dumps(proof, indent=2, sort_keys=True) + '\n').encode('utf-8')
    if len(data) != serialized_size:
        raise ValueError(group + ': ancestry proof byte accounting mismatch')
    validate_proof(data, group, row)
    return data


def lifecycle_groups(groups, root):
    """Apply existing handoff authority before selecting a retained proof."""
    evidence = read_json(root / 'docs/legacy-candidate-evidence.json')
    maintenance = read_json(root / 'release/maintenance-targets.json')
    entries = evidence.get('groups') if isinstance(evidence, dict) else None
    registered = maintenance.get('groups') if isinstance(maintenance, dict) else None
    if not isinstance(entries, dict) or set(entries) != set(groups) or not isinstance(registered, dict):
        raise ValueError('monitoring and candidate lifecycle groups differ')
    active, retained = {}, {}
    for group, row in groups.items():
        entry = entries[group]
        if not isinstance(entry, dict) or entry.get('candidate_head') != row['candidate_head']:
            raise ValueError(group + ': lifecycle candidate head differs from monitoring pin')
        monitoring = entry.get('monitoring', {'state': 'candidate'})
        if not isinstance(monitoring, dict):
            raise ValueError(group + ': invalid monitoring lifecycle')
        state = monitoring.get('state')
        if state == 'candidate':
            if set(monitoring) != {'state'} or group in registered:
                raise ValueError(group + ': invalid active monitoring lifecycle')
            active[group] = row
        elif state in ('integrated-transition', 'retired-authoritative'):
            retained[group] = row
        else:
            raise ValueError(group + ': invalid monitoring lifecycle')
    if retained:
        # The existing validator checks registered successor identity and,
        # for retirement, authoritative inventory, ledger and audit coverage.
        # It runs before any retained proof can replace the Git lookup.
        import audit_candidate_dependencies as audit
        retired = any(entries[group]['monitoring']['state'] == 'retired-authoritative'
                      for group in retained)
        authoritative = read_json(root / 'release/compatibility.json') if retired else None
        ledger = read_json(root / 'docs/security-advisories.json') if retired else None
        workflow = (root / '.github/workflows/dependency-audit.yml').read_text(encoding='utf-8') if retired else ''
        audit.candidate_matrix(evidence, maintenance, authoritative, ledger, workflow)
    return active, retained, registered


def verify_retained(group, row, registered, root):
    verify_historical_pins(group, row, root)
    reference = row.get('ancestry_proof')
    if (not isinstance(reference, dict) or set(reference) != {'path', 'sha256', 'integrated_commit'} or
            not isinstance(reference.get('sha256'), str) or not SHA256.fullmatch(reference['sha256']) or
            not isinstance(reference.get('integrated_commit'), str) or
            not SHA.fullmatch(reference['integrated_commit']) or
            reference['integrated_commit'] != registered[group]['integrated_commit']):
        raise ValueError(group + ': missing or unbound retained ancestry proof')
    return validate_proof(read_proof(group, reference, root), group, row)


def proof_relative_path(group, reference):
    value = reference['path']
    if not isinstance(value, str) or '\\' in value:
        raise ValueError(group + ': invalid ancestry proof path')
    path = Path(value)
    if (path.is_absolute() or path.as_posix() != value or '..' in path.parts or
            path.parts[:2] != ('docs', 'candidate-ancestry-proofs') or path.suffix != '.json'):
        raise ValueError(group + ': invalid ancestry proof path')
    return path


def read_proof(group, reference, root):
    path = proof_relative_path(group, reference)
    root = root.resolve()
    source = root
    for part in path.parts:
        source = source / part
        if source.is_symlink():
            raise ValueError(group + ': ancestry proof path contains a symlink')
    if not source.resolve(strict=True).is_relative_to(root):
        raise ValueError(group + ': ancestry proof escapes repository')
    with source.open('rb') as stream:
        data = stream.read(MAX_PROOF_BYTES + 1)
    if len(data) > MAX_PROOF_BYTES or hashlib.sha256(data).hexdigest() != reference['sha256']:
        raise ValueError(group + ': retained ancestry proof digest or size mismatch')
    return data


def read_committed_handoff_file(root, commit, path, limit=MAX_PROOF_BYTES):
    """Read a bounded regular Git blob from one immutable coordinator tree."""
    entry = git(root, 'ls-tree', '-z', commit, '--', path, check=True,
                stdout=subprocess.PIPE).stdout
    match = re.fullmatch(rb'(?:100644|100755) blob ([0-9a-f]{40})\t' +
                         re.escape(path.encode('utf-8')) + rb'\x00', entry)
    if match is None:
        raise ValueError('handoff source must be one committed regular file: ' + path)
    blob = match.group(1).decode('ascii')
    size = int(git(root, 'cat-file', '-s', blob, check=True,
                   stdout=subprocess.PIPE, text=True).stdout)
    if not 0 < size <= limit:
        raise ValueError('committed handoff file exceeds its byte bound: ' + path)
    raw = git(root, 'cat-file', 'blob', blob, check=True, stdout=subprocess.PIPE).stdout
    actual = hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()
    if len(raw) != size or actual != blob:
        raise ValueError('committed handoff file identity differs: ' + path)
    return raw


def check_handoff_ready(group, row, root):
    """Require a valid proof committed in the coordinator before manual merge."""
    reference = row.get('prepared_ancestry_proof')
    if (not isinstance(reference, dict) or set(reference) != {'path', 'sha256', 'candidate_head'} or
            not isinstance(reference.get('sha256'), str) or not SHA256.fullmatch(reference['sha256']) or
            reference.get('candidate_head') != row['candidate_head']):
        raise ValueError(group + ': missing or stale prepared ancestry proof')
    proof_relative_path(group, reference)
    commit = git(root, 'rev-parse', '--verify', 'HEAD^{commit}', check=True,
                 stdout=subprocess.PIPE, text=True).stdout.strip()
    if not SHA.fullmatch(commit):
        raise ValueError('handoff preparation requires an immutable coordinator commit')
    paths = (reference['path'], HISTORY_PATH, 'docs/candidate-credential-isolation-transition.json',
             'docs/legacy-candidate-evidence.json', 'release/maintenance-targets.json')
    committed = {path: read_committed_handoff_file(root, commit, path,
                  65536 if path == HISTORY_PATH else MAX_PROOF_BYTES) for path in paths}
    transition = json.loads(committed[paths[2]].decode('utf-8'), object_pairs_hook=unique_object)
    groups = transition.get('groups') if isinstance(transition, dict) else None
    if not isinstance(groups, dict) or groups.get(group) != row:
        raise ValueError(group + ': uncommitted handoff preparation: ' + paths[2])
    ordered_pins(groups)
    verify_historical_pin_bytes(group, row, committed[HISTORY_PATH])
    evidence = json.loads(committed[paths[3]].decode('utf-8'), object_pairs_hook=unique_object)
    maintenance = json.loads(committed[paths[4]].decode('utf-8'), object_pairs_hook=unique_object)
    entries = evidence.get('groups') if isinstance(evidence, dict) else None
    registered = maintenance.get('groups') if isinstance(maintenance, dict) else None
    if not isinstance(entries, dict) or set(entries) != set(groups) or not isinstance(registered, dict):
        raise ValueError('committed monitoring and candidate lifecycle groups differ')
    selected = entries[group]
    if (not isinstance(selected, dict) or selected.get('candidate_head') != row['candidate_head'] or
            selected.get('monitoring', {'state': 'candidate'}) != {'state': 'candidate'} or
            group in registered):
        raise ValueError('committed handoff preparation requires a current active group: ' + group)
    data = committed[reference['path']]
    if hashlib.sha256(data).hexdigest() != reference['sha256']:
        raise ValueError(group + ': committed ancestry proof digest mismatch')
    validate_proof(data, group, row)
    # Current preparation must still agree, but a later path read is never
    # substituted for the committed bytes whose semantics were validated.
    for path in paths:
        source = root
        for part in Path(path).parts:
            source = source / part
            if source.is_symlink():
                raise ValueError(group + ': handoff preparation path contains a symlink: ' + path)
        with source.open('rb') as stream:
            current = stream.read(len(committed[path]) + 1)
        if committed[path] != current:
            raise ValueError(group + ': uncommitted handoff preparation: ' + path)
    return {'group': group, 'candidate_head': row['candidate_head'], 'coordinator_commit': commit,
            'proof_path': reference['path'], 'proof_sha256': reference['sha256'],
            'historical_proof_prepared': True, 'authorizes_merge': False, 'authorizes_release': False}


def verify_git_groups(groups, args, consumer=None):
    """Prove active history in the selected repo or a fresh read-only fetch."""
    if not groups:
        return 0
    pins = ordered_pins(groups)

    def inspect(repo):
        count = verify(groups, repo)
        if consumer is not None:
            consumer(repo)
        return count

    if args.fetch_missing:
        try:
            return inspect(args.repo)
        except ValueError:
            # Missing/shallow local history never counts as acceptance.
            pass
    if args.fetch or args.fetch_missing:
        origin = git(args.repo, 'remote', 'get-url', 'origin', check=True,
                     stdout=subprocess.PIPE, text=True).stdout.strip()
        if not os.path.isabs(origin) and not re.match(r'^[^/\\]+:', origin):
            origin = str((args.repo / origin).resolve())
        with tempfile.TemporaryDirectory() as temp:
            git(temp, 'init', '--bare', '--quiet', check=True)
            git(temp, 'remote', 'add', 'origin', origin, check=True)
            # A fresh repository has no old shallow boundary to preserve.
            depth = [] if args.full_history else ['--depth=' + str(args.depth)]
            git(temp, 'fetch', '--no-tags', '--filter=tree:0', *depth,
                'origin', *sorted({chain[-1] for chain in pins.values()}), check=True)
            return inspect(temp)
    return inspect(args.repo)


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
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument('--export-proof', type=Path,
                           help='write a new raw-commit ancestry proof for --group; never changes lifecycle metadata')
    operation.add_argument('--check-handoff-ready', action='store_true',
                           help='require a committed prepared proof for --group before any manual merge or deletion')
    parser.add_argument('--group', help='single group selected for proof export or explicit handoff readiness')
    args = parser.parse_args()
    publication = {}
    try:
        if not args.full_history and args.depth < 2:
            raise ValueError('fetch depth must be at least 2')
        if bool(args.export_proof or args.check_handoff_ready) != bool(args.group):
            raise ValueError('--group and --export-proof or --check-handoff-ready must be provided together')
        groups = read_json(ROOT / 'docs/candidate-credential-isolation-transition.json')['groups']
        ordered_pins(groups)
        active, retained, registered = lifecycle_groups(groups, ROOT)
        if args.check_handoff_ready:
            if args.group not in active:
                raise ValueError('handoff preparation requires a current active group: ' + args.group)
            # A prepared archive never substitutes for current active Git ancestry.
            verify_git_groups({args.group: active[args.group]}, args)
            print(json.dumps(check_handoff_ready(args.group, active[args.group], ROOT), sort_keys=True))
            return 0
        if args.export_proof:
            if args.group not in groups:
                raise ValueError('unknown proof export group: ' + args.group)
            output = []
            verify_git_groups({args.group: groups[args.group]}, args,
                              lambda repo: output.append(export_proof(args.group, groups[args.group], repo)))
            publish_new(args.export_proof, output[0], publication=publication)
            report_publication(publication)
            print(json.dumps({'group': args.group, 'path': str(args.export_proof),
                              'sha256': hashlib.sha256(output[0]).hexdigest(),
                              'candidate_head': groups[args.group]['candidate_head']}))
            return 0
        for group, row in retained.items():
            verify_retained(group, row, registered, ROOT)
        count = len(retained) + verify_git_groups(active, args)
        print(f'Ordered monitoring ancestry verified for {count} groups')
        return 0
    except KeyboardInterrupt as exc:
        observed = getattr(exc, 'verification_publication', None) or publication
        if observed:
            try:
                report_publication(observed)
            except BaseException:
                pass  # Preserve the original cancellation if reporting also stops.
        # Preserve cancellation and any unknown publication state together.
        # The retained names never grant retry or pathname cleanup authority.
        raise
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        observed = getattr(exc, 'verification_publication', None) or publication
        if observed:
            report_publication(observed)
        print('Candidate monitoring ancestry check failed: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
