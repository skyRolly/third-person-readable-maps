#!/usr/bin/env python3
"""Validate selected candidate evidence without turning it into release approval.

Historical records retain their own source identities. This validator checks
that the mutable selection describes the selected current sources and reports
missing evidence as pending. Strict production authorization is separate.
"""
import argparse
from datetime import date, datetime, timezone
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
import sys
import zlib
from zipfile import ZipFile, BadZipFile
import audit_dependencies
import audit_gradle_tool
import release
from evidence_selection_migration import verify_migration
from rehearsal_inputs import CONFIG, commit_source, decode, integrated_push, object_fields, under, verified
from run_candidate_rehearsal import validate_rehearsal_v2

ROOT = Path(__file__).resolve().parents[1]
COMMIT = re.compile(r'^[0-9a-f]{40}$')
DIGEST = re.compile(r'^[0-9a-f]{64}$')
# These original bytes are used only for the December 19 rehearsal migration.
HISTORICAL_MIGRATION_SOURCES = {
    'release/minecraft-runtime-requirements.json': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/launcher-runtime.json',
        '894b2176d050f35ecb9bb205e3b7a2b97cdd229c289198709d81ed5012a12c11'),
    'scripts/rehearsal_inputs.py': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/rehearsal_inputs.py.txt',
        'e81759b73b2cd8c359606109cb51e1e3230663d18413ee75d6dcc0d343ca0ae1'),
    'scripts/authorize_release.py': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/authorize_release.py.txt',
        '8975706cf6076701b0ff0c2d04611cb493b2c192eeb038ae2ae098813ef46ca4'),
    'scripts/audit_gradle_tool.py': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/audit_gradle_tool.py.txt',
        '96ecd84ac9bb9669efe5759fceb255fc4470bffca10a7f92f17723514ce8dd95'),
    'scripts/release.py': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/release.py.txt',
        '071213a3f00eda4fc94316cb1e5c67e76895eafa7429aaeee7da198ec0a4ffc8'),
    'scripts/release_github.py': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/release_github.py.txt',
        '2fb37ad4f166743082d78cd44ba12d87cbf63b94979af53095901b0f89a4eb1b'),
    'scripts/evidence_selection_migration.py': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/evidence_selection_migration.py.txt',
        '70d7b28d42c851bb42963c716d71e06ec8b7e80fe1256cc970181644764faf93'),
    'scripts/run_candidate_rehearsal.py': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/run_candidate_rehearsal.py.txt',
        '86113d3b9283fa71108e161295b06acc6654b0b9f7f62a103444d85448beb485'),
    '.github/workflows/ci.yml': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/ci.yml.txt',
        '3c5476cfbe9b5e7936e9245e9241e9fe2d607eda22c98d3f0a8c2a93e66009c6'),
    '.github/workflows/release.yml': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/release.yml.txt',
        '4f64301ef95c8365f1bb1cd679b8768fbfe93711d34ade5b90a9a2c6e0df75ce'),
    'scripts/validate_current_evidence.py': (
        'docs/version-consistency-1.0.0/replay-sources-2026-12-19/validate_current_evidence.py.txt',
        'c669eaa4283d1fa30ecd15622461fc56dcb770ff6dc489747a149f40a896b287'),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checked_id(value, pattern, message):
    require(isinstance(value, str) and pattern.fullmatch(value), message)



# The earlier selected evidence is immutable historical material, not evidence
# for the new owner-integrated source identities.
INTEGRATED_ARCHIVE = 'docs/version-consistency-1.0.0/current-validation/integrated-2026-12-26/'
ACTIONS_ARCHIVE = 'docs/version-consistency-1.0.0/current-validation/integrated-actions-sync/'
# Only the four selected inputs from the December 26 integration may be
# predecessors of this transition. Never follow arbitrary archive chains.
ACTIONS_PREDECESSOR = {
    'heads': 'a6556e112f14b492e9b79b33aaa0352ceeea410892c62e14ab9bfc03f90023c7',
    'evidence': 'a22da31a9de2310118039c58783d486b15040c4795ed77d91a2dc787c44421be',
    'legacy': 'f524ab854991f58246355a0b877623ab19306702f43b359fbb67f572c5bab6a4',
    'registry': '5ef208d36790947ae40c915332ec68ee5021b43924a9aef2aa5c0f138fc31832',
}

# A one-group successor must retain the exact December 27 selection. The PR
# event, including a tree-equivalent preview, cannot supply a push identity.
FULL_PUSH_ARCHIVE = 'docs/version-consistency-1.0.0/current-validation/full-push-26-3/'
FULL_PUSH_RECORD = FULL_PUSH_ARCHIVE + 'merge.commit.json'
FULL_PUSH_PREDECESSOR = {
    'heads': '82306f5acfb1ab1a8d20436c58a058eb8e6edf727cd0fed3aa4221f61bd6ac89',
    'evidence': 'cbefe970d0c713a71dfbb7a6f0206c3553e84e4f87ec154a195661ddbf5683e7',
    'legacy': '3288c4673c81c39395a277ef2d990565325ec345775c963c314f40762c135c37',
    'registry': '2733e6729747cb308db5e2827b3b150607b9459d798396d012a9d73f4f727def',
}
FULL_PUSH_MERGE = 'b11d204e72a2710825005069fffd9eaac044b1e8'
FULL_PUSH_HEAD = 'afc1fdcae18adda4ea2a203d4603591a948c69c4'
FULL_PUSH_TREE = '801814e350dd02c1e0776d58448da2bab4d21c95'

MAINTENANCE_CI_ARCHIVE = 'docs/version-consistency-1.0.0/current-validation/maintenance-ci-2026-12-28/'
MAINTENANCE_CI_RECORD = MAINTENANCE_CI_ARCHIVE + 'transition.json'
MAINTENANCE_CI_DIGEST = '1ffd410780c256732b89d522f2a1fa7920d9d43520fae617883a2dc2cdc056d6'
MAINTENANCE_CI_PENDING = '1.17-1.19.2'
MAINTENANCE_CI_COMPLETE_ARCHIVE = 'docs/version-consistency-1.0.0/current-validation/maintenance-ci-117-complete/'
MAINTENANCE_CI_COMPLETE_RECORD = MAINTENANCE_CI_COMPLETE_ARCHIVE + 'transition.json'
MAINTENANCE_CI_COMPLETE_DIGEST = 'af1413928488433a100ffdc8f12a5ad4375f38b5bd9766a6638fc6a949e96f92'
SURFACE_ARCHIVE = 'docs/version-consistency-1.0.0/current-validation/map-backing-2026-12-29/'
SURFACE_RECORD = SURFACE_ARCHIVE + 'transition.json'
SURFACE_DIGEST = '8c930f1ba72b724321e16d795486563dc052664255536f5237a29e32ad1309a3'
SURFACE_PRS = {'1.21.11': 230, '26.3': 231, '26.1-26.2': 232}
LEGACY_MAP_ARCHIVE = 'docs/version-consistency-1.0.0/current-validation/legacy-map-backing/'
LEGACY_MAP_RECORD = LEGACY_MAP_ARCHIVE + 'transition.json'
LEGACY_MAP_DIGEST = '20ab4e1842332c08eb36ae25499c2e12fc48482b4f53f5f592be5806352d671d'
LEGACY_MAP_PRS = {
    '1.14-1.14.4': 233, '1.15-1.16.5': 234, '1.21-1.21.1': 235,
    '1.17-1.19.2': 236, '1.19.3': 237, '1.19.4-1.20.4': 238,
    '1.20.5-1.20.6': 239, '1.21.2-1.21.3': 240, '1.21.4-1.21.8': 241,
    '1.21.9-1.21.10': 242,
}
RANGE_MODERN_PRS = {'1.21.11': 244, '26.1-26.2': 245}
# The two-stage legacy reviews retain the original backing commit.
# Each correction has that one parent. Modern reviews start at their owner merge.
RANGE_INTERMEDIATE = {
    '1.14-1.14.4': '355b51901645da42a57ffe0e3ca4b9faa42b3216',
    '1.15-1.16.5': '71697d6d4770987565cef645c2c28bc37755e390',
    '1.17-1.19.2': 'a6aed98849cf25139cff2a4ca4a430bbe2f65dce',
    '1.19.3': 'b649166c17c5884760c81f0382d9d97bbca4f95d',
    '1.19.4-1.20.4': '2bf8c9ec371ed8cf97c154f1d4f68632a4c8dc28',
    '1.20.5-1.20.6': '808a015a3c05e631c802a952eca77ad3857a5b23',
    '1.21-1.21.1': '64b5aaffd6c4429c59e429d3d49e268dd45fee44',
    '1.21.2-1.21.3': '5340277f9e56b6fad1e399d72e949ef7e63f2dc7',
    '1.21.4-1.21.8': 'd2e63f4e86df4c556ff8f8548dee0f0db3d29afc',
    '1.21.9-1.21.10': 'b1d31303e8d01c4e3c3a39dc4d63d8e6158add9c',
}
RANGE_PRS = {**LEGACY_MAP_PRS, **RANGE_MODERN_PRS}
REGISTRY = 'release/maintenance-targets.json'
LEGACY = 'docs/legacy-candidate-evidence.json'
ADJACENT_CONTROLS = 'docs/version-consistency-1.0.0/current-validation/negative.json'
AUDIT_FOLLOWUP_DIRECTORY = 'docs/version-consistency-1.0.0/current-validation/audit-followups'
RELEASE_WORKFLOW_SHA256 = '4a8e98d50f73cd3d6da0228861fedc45584bdaec354cb007ffe5a626a7eb7cb2'
AUDIT_WORKFLOW_SHA256 = '7d532fa0d7318ddef798c9722c1bab892165902644ce1d9cb2932b8f14f8e112'
COMPATIBILITY_SHA256 = '7964647b689799a5bba7378ded64fe3364df2aa568710561f62e9b99716202b7'


def monitoring_retirements(expected, live, read_blob):
    """Allow only the documented transfer of a pinned monitor to the same maintenance source."""
    require(isinstance(live, dict) and isinstance(live.get('groups'), dict) and
            decode(read_blob(LEGACY)) == live, 'maintenance CI monitoring pins differ')
    groups = expected['groups'].copy()
    retired = set()
    for group, row in groups.items():
        successor = dict(row, monitoring={'state': 'retired-authoritative'})
        if live['groups'].get(group) == successor:
            retired.add(group)
            groups[group] = successor
    require(retired and live == dict(expected, groups=groups), 'maintenance CI monitoring pins differ')
    return retired


def validate_authoritative_monitors(registry, transitioning, read_blob):
    """Require coverage for every admitted group, including overlap before retirement."""
    release_config = decode(read_blob('release/compatibility.json'))
    require(isinstance(release_config, dict) and type(release_config.get('schema')) is int and
            release_config['schema'] == 1, 'invalid authoritative monitoring configuration')
    config = release_config.get('groups')
    specs = decode(verified(read_blob(CONFIG), COMPATIBILITY_SHA256, 'candidate compatibility'))['groups']
    required = registry.keys() - transitioning
    require(isinstance(config, dict) and required <= config.keys() <= registry.keys() and
            all(row == specs[group] and all(row[key] == registry[group][key]
                                            for key in ('branch', 'target', 'minecraft'))
                for group, row in config.items()), 'authoritative monitoring source or versions differ')

    # Only the explicit branch list may vary. Preserve the schedule, source
    # checkout, read-only graph generation, audit steps and failure policy.
    workflow = read_blob('.github/workflows/dependency-audit.yml')
    matrix = re.findall(rb'(?m)^        branch: \[([a-z0-9., /-]+)\]$', workflow)
    require(len(matrix) == 1 and sorted(matrix[0].decode('ascii').split(', ')) ==
            sorted(row['branch'] for row in config.values()), 'authoritative monitoring matrix differs')
    normalized = workflow.replace(b'branch: [' + matrix[0] + b']',
                                  b'branch: [mc/1.21.11, mc/26.1-26.2, mc/26.3]', 1)
    verified(normalized, AUDIT_WORKFLOW_SHA256, 'authoritative audit workflow')


def review_source(group, base, head, objects, range_update):
    """Check the full pinned review lineage without relaxing earlier one-commit transitions."""
    expected = base
    if range_update and group in LEGACY_MAP_PRS:
        require(set(objects) == {'reviewed', 'previous_review'}, group + ': missing intermediate review')
        expected = RANGE_INTERMEDIATE[group]
        _, parents = commit_source(objects['previous_review'].encode('ascii'), expected)
        require(parents == [base], group + ': intermediate review base differs')
    else:
        require(set(objects) == {'reviewed'}, group + ': commit payload inventory')
    tree, parents = commit_source(objects['reviewed'].encode('ascii'), head)
    require(parents == [expected], group + ': reviewed parent differs')
    return tree


def validate_maintenance_ci(heads, versions, pointer, load, read_blob, rehearsal_archive):
    complete = pointer['record'] == MAINTENANCE_CI_COMPLETE_RECORD
    surface = pointer['record'] == SURFACE_RECORD
    legacy_maps = pointer['record'] == LEGACY_MAP_RECORD
    directory, digest, predecessor = (
        (LEGACY_MAP_ARCHIVE, LEGACY_MAP_DIGEST, SURFACE_RECORD) if legacy_maps else
        (SURFACE_ARCHIVE, SURFACE_DIGEST, MAINTENANCE_CI_COMPLETE_RECORD) if surface else
        (MAINTENANCE_CI_COMPLETE_ARCHIVE, MAINTENANCE_CI_COMPLETE_DIGEST, MAINTENANCE_CI_RECORD) if complete else
        (MAINTENANCE_CI_ARCHIVE, MAINTENANCE_CI_DIGEST, FULL_PUSH_RECORD)
    )
    record_path = directory + 'transition.json'
    raw = read_blob(record_path)
    require(pointer == {'record': record_path, 'sha256': digest} and
            hashlib.sha256(raw).hexdigest() == digest, 'maintenance CI transition digest mismatch')
    record = json.loads(raw, object_pairs_hook=release.unique_object)
    require(record['schema'] == 1 and record['risk_acceptance'] is False and record['authorizes_release'] is False,
            'maintenance CI transition scope')
    previous = {}
    for name in ('heads', 'evidence', 'registry', 'legacy'):
        data = read_blob(directory + 'previous-' + name + '.json')
        require(hashlib.sha256(data).hexdigest() == record['predecessor'][name],
                'maintenance CI predecessor differs: ' + name)
        previous[name] = json.loads(data, object_pairs_hook=release.unique_object)

    prior_heads = previous['heads']['groups']
    prior_registry = previous['registry']['groups']
    prior_monitors = previous['legacy']['groups']
    merge_groups = {MAINTENANCE_CI_PENDING} if complete else set(prior_heads) - {'26.3'}
    numbers = (227,) if complete else range(215, 227)
    if surface or legacy_maps:
        products = RANGE_PRS if legacy_maps else SURFACE_PRS
        merge_groups = set(products)
        numbers = products.values()
        require({g: m['number'] for g, m in record['merges'].items()} == products,
                'unexpected product pull request')
        if legacy_maps:
            require(set(LEGACY_MAP_PRS) == set(RANGE_INTERMEDIATE) == set(prior_monitors) ==
                    set(prior_heads) - set(SURFACE_PRS) and merge_groups == set(prior_heads) - {'26.3'},
                    'legacy monitoring coverage differs')
    require(set(prior_heads) == set(prior_registry) and set(record['merges']) == merge_groups and
            versions == {g: row['minecraft'] for g, row in prior_registry.items()},
            'maintenance CI version or merge inventory differs')

    next_heads = dict(prior_heads)
    next_registry = dict(prior_registry)
    next_monitors = dict(prior_monitors)
    for group, merge in record['merges'].items():
        before = prior_heads[group]
        source = merge['source']
        reviewed = merge['head']
        checked_id(source, COMMIT, 'invalid owner merge')
        checked_id(reviewed, COMMIT, 'invalid reviewed head')
        previous_tip = before['new_head']
        require(source not in (previous_tip, reviewed, merge['pr_preview']) and
                merge['previous'] == previous_tip and
                merge['branch'] == before['branch'] == 'mc/' + group and
                type(merge['number']) is int and merge['number'] in numbers and
                merge['owner'] == 'skyRolly', group + ': invalid owner transition')
        encoded = read_blob(directory + 'commits/' + group + '.json')
        require(hashlib.sha256(encoded).hexdigest() == merge['objects_sha256'], group + ': commit payload digest')
        objects = json.loads(encoded, object_pairs_hook=release.unique_object)
        require('owner' in objects, group + ': commit payload inventory')
        tree, parents = commit_source(objects.pop('owner').encode('ascii'), source)
        reviewed_tree = review_source(group, previous_tip, reviewed, objects, legacy_maps)
        require(tree == reviewed_tree == merge['tree'] and parents == [previous_tip, reviewed],
                group + ': owner merge tree or parents differ')
        next_heads[group] = dict(before, previous_selected_head=previous_tip, previous_selected_tree=before['new_tree'],
                                 new_head=source, new_tree=tree, integrated_pr=merge['number'], integrated_pr_head=reviewed)
        next_registry[group] = dict(prior_registry[group], integrated_commit=source)
        if group in prior_monitors:
            monitor = prior_monitors[group]
            require(monitor['monitoring'] == {'state': 'integrated-transition', 'source_sha': previous_tip},
                    group + ': previous monitoring source differs')
            next_monitors[group] = dict(monitor, monitoring={'state': 'integrated-transition', 'source_sha': source})
    expected = dict(previous['legacy'], groups=next_monitors)
    live = load(LEGACY)
    require(heads == next_heads and load(REGISTRY) == dict(previous['registry'], groups=next_registry) and
            (complete or surface or legacy_maps or live == expected),
            'maintenance CI heads, registry or monitoring pins differ')
    retired = monitoring_retirements(expected, live, read_blob) if live != expected else set()
    # The current selection must also check the schedule before the first
    # retirement. Do not apply today's matrix to unchanged historical inputs.
    if legacy_maps or retired:
        validate_authoritative_monitors(next_registry, next_monitors.keys() - retired, read_blob)

    required_files = {'hosted.json', 'audits.json', 'static.json', 'logs.json', 'builds.json', 'metadata.json'}
    if legacy_maps:
        required_files |= {'negative.json', 'inspections.json', 'trusted-receipts.json', 'entrypoints.json'}
    elif surface:
        required_files |= {'negative.json', 'trusted-receipts.json', 'entrypoints.json'}
    elif complete:
        required_files.add('negative.json')
    else:
        required_files |= {'nonqualifying.json', 'trusted-receipts.json'}
    require(set(record['files']) == required_files, 'maintenance CI record inventory differs')
    for name, expected in record['files'].items():
        require(hashlib.sha256(read_blob(directory + name)).hexdigest() == expected,
                'maintenance CI record differs: ' + name)
    if surface or legacy_maps:
        for name, key in (('hosted.json', 'groups'), ('audits.json', None)):
            prior_path = (SURFACE_ARCHIVE if legacy_maps else MAINTENANCE_CI_COMPLETE_ARCHIVE) + name
            old = load(prior_path)
            new = load(directory + name)
            if key:
                require(new['previous_record'] == dict(path=prior_path,
                                                       sha256=hashlib.sha256(read_blob(prior_path)).hexdigest()),
                        'product CI predecessor differs')
                old, new = old[key], new[key]
            require(set(new) == set(old) == set(next_heads) and
                    all(new[g] == old[g] for g in old.keys() - merge_groups),
                    'changed earlier product observations: ' + name)
    if complete:
        for name, key in (('hosted.json', 'groups'), ('audits.json', None)):
            old = load(MAINTENANCE_CI_ARCHIVE + name)
            new = load(directory + name)
            if key is not None:
                previous_hosted = MAINTENANCE_CI_ARCHIVE + name
                require(new['previous_record'] == {'path': previous_hosted, 'sha256': hashlib.sha256(read_blob(previous_hosted)).hexdigest()},
                        'maintenance CI hosted predecessor differs')
                old, new = old[key], new[key]
            require({g: data for g, data in new.items() if g != MAINTENANCE_CI_PENDING} ==
                    {g: data for g, data in old.items() if g != MAINTENANCE_CI_PENDING},
                    'maintenance CI changed unchanged observations: ' + name)

    def historical(path):
        if path == REGISTRY:
            return previous['registry']
        if path == LEGACY:
            return previous['legacy']
        return load(path)

    require(previous['evidence']['integrated_selection']['record'] == predecessor,
            'unexpected predecessor for maintenance CI transition')
    validate(prior_heads, versions, previous['evidence'], historical, read_blob, rehearsal_archive=rehearsal_archive)
    return retired


def validate_full_push(heads, versions, pointer, load, read_blob, rehearsal_archive):
    require(isinstance(FULL_PUSH_MERGE, str) and heads['26.3']['new_head'] == FULL_PUSH_MERGE and
            FULL_PUSH_MERGE not in ('6e0752e3240fd205e2128d219d8818e31e6ae516',
                                    'a08c0e1c3e30a680e0601da14ccc10aa0f9bf0a3'),
            '26.3: missing or different full push owner merge')
    encoded = read_blob(FULL_PUSH_RECORD)
    require(pointer == {'record': FULL_PUSH_RECORD, 'sha256': hashlib.sha256(encoded).hexdigest()},
            '26.3: full push commit digest mismatch')
    # A signed Git commit has significant space-only lines in its signature.
    # A single JSON string preserves those lines and the exact end of file.
    raw = json.loads(encoded)
    require(isinstance(raw, str) and raw.isascii() and
            encoded == (json.dumps(raw) + '\n').encode('ascii'), '26.3: noncanonical commit encoding')
    tree, parents = commit_source(raw.encode('ascii'), FULL_PUSH_MERGE)
    old = {}
    for key, digest in FULL_PUSH_PREDECESSOR.items():
        data = read_blob(FULL_PUSH_ARCHIVE + 'previous-' + key + '.json')
        require(hashlib.sha256(data).hexdigest() == digest, 'full push predecessor differs: ' + key)
        old[key] = json.loads(data, object_pairs_hook=release.unique_object)

    previous = old['heads']['groups']
    before = previous['26.3']
    require(tree == FULL_PUSH_TREE and parents == [before['new_head'], FULL_PUSH_HEAD],
            '26.3: full push tree or parents differ')
    require(heads == {**previous, '26.3': dict(before, previous_selected_head=before['new_head'],
            previous_selected_tree=before['new_tree'], integrated_pr=211, integrated_pr_head=FULL_PUSH_HEAD,
            new_head=FULL_PUSH_MERGE, new_tree=tree)}, 'full push head inventory changed')
    registry = 'release/maintenance-targets.json'
    legacy = 'docs/legacy-candidate-evidence.json'
    prior = old['registry']['groups']
    current = {**prior, '26.3': dict(prior['26.3'], integrated_commit=FULL_PUSH_MERGE)}
    require(load(registry) == dict(old['registry'], groups=current) and load(legacy) == old['legacy'] and
            versions == {g: row['minecraft'] for g, row in prior.items()},
            'full push registry, monitors or versions differ')

    def historical(path):
        if path == registry:
            return old['registry']
        if path == legacy:
            return old['legacy']
        return load(path)

    # This fixed predecessor is itself fully replayed, including both
    # historical transitions. Its observations cannot cover this successor.
    validate(previous, versions, old['evidence'], historical, read_blob, rehearsal_archive=rehearsal_archive)


def validate_integrated_selection(heads, versions, selection, load, read_blob, *, rehearsal_archive=None):
    pointer = selection['integrated_selection']
    if pointer['record'] in (MAINTENANCE_CI_RECORD, MAINTENANCE_CI_COMPLETE_RECORD, SURFACE_RECORD, LEGACY_MAP_RECORD):
        require(read_blob is not None, 'maintenance CI transition requires Git object bytes')
        return validate_maintenance_ci(heads, versions, pointer, load, read_blob, rehearsal_archive)
    if pointer['record'] == FULL_PUSH_RECORD:
        require(read_blob is not None, 'full push requires Git object bytes')
        return validate_full_push(heads, versions, pointer, load, read_blob, rehearsal_archive)
    successor = pointer['record'] == ACTIONS_ARCHIVE + 'integration.json'
    directory = ACTIONS_ARCHIVE if successor else INTEGRATED_ARCHIVE
    require(read_blob is not None and pointer['record'] == directory + 'integration.json',
            'integrated selection requires the retained integration record')
    raw = read_blob(pointer['record'])
    require(hashlib.sha256(raw).hexdigest() == pointer['sha256'], 'integrated selection record hash mismatch')
    index = json.loads(raw)
    require(index['schema'] == 1 and index['authorizes_release'] is False and index['risk_acceptance'] is False,
            'integrated selection cannot authorize release or accept risk')
    require(set(index['predecessor']) == {'heads', 'evidence', 'legacy', 'registry'}, 'historical selection inventory differs')
    old = {}
    retained = {}
    historical_paths = {'legacy': 'docs/legacy-candidate-evidence.json', 'registry': 'release/maintenance-targets.json'}
    for name, spec in index['predecessor'].items():
        require(spec['path'] == directory + 'previous-' + name + '.json', 'invalid historical selection path')
        content = read_blob(spec['path'])
        require(hashlib.sha256(content).hexdigest() == spec['sha256'], 'historical selection hash mismatch: ' + name)
        if successor:
            require(spec['sha256'] == ACTIONS_PREDECESSOR[name], 'unexpected actions predecessor: ' + name)
        old[name] = json.loads(content)
        if name in historical_paths:
            retained[historical_paths[name]] = content
    old_versions = {g: r['versions'] for g, r in old['legacy']['groups'].items()}
    old_versions.update({g: r['minecraft'] for g, r in old['registry']['groups'].items()})
    if successor:
        previous_record = INTEGRATED_ARCHIVE + 'integration.json'
        require(old['evidence']['integrated_selection']['record'] == previous_record, 'unexpected actions predecessor record')
        retained[previous_record] = read_blob(previous_record)
    else:
        require('integrated_selection' not in old['evidence'], 'recursive historical selection')

    def old_blob(path):
        # Reuse the same bytes for the digest check and nested validation.
        return retained[path] if path in retained else read_blob(path)

    validate(old['heads']['groups'], old_versions, old['evidence'],
             lambda path: json.loads(old_blob(path)), old_blob, rehearsal_archive=rehearsal_archive)
    registry = load('release/maintenance-targets.json')['groups']
    legacy = load('docs/legacy-candidate-evidence.json')['groups']
    require(set(index['groups']) == set(heads) == set(registry) == set(versions) == set(old['heads']['groups']),
            'integrated selection group inventory differs')
    if successor:
        require(set(legacy) == set(old['legacy']['groups']), 'monitoring group inventory differs')
        previous = json.loads(retained[previous_record])
        require(index['shared_verifiers']['adapters'] == previous['shared_verifiers']['adapters'],
                'successor adapter pins differ')
    for group, row in index['groups'].items():
        head, target = heads[group], registry[group]
        require(all(isinstance(row[k], str) and COMMIT.fullmatch(row[k]) for k in ('commit', 'head', 'tree')) and
                isinstance(row['pr'], int) and row['pr'] > 0 and len(row['parents']) == 2 and
                all(isinstance(sha, str) and COMMIT.fullmatch(sha) for sha in row['parents']) and row['parents'][1] == row['head'],
                group + ': invalid integrated commit identity')
        if successor:
            require(row['parents'][0] == old['heads']['groups'][group]['new_head'],
                    group + ': successor base differs')
            require(row['head'] == head.get('integrated_pr_head'), group + ': reviewed head differs')
        require(row['branch'] == head['branch'] == head['target'] == target['branch'] == 'mc/' + group and
                row['commit'] == head['new_head'] == target['integrated_commit'] and row['tree'] == head['new_tree'] and
                row['pr'] == head['integrated_pr'] and head['pr'] is None and
                row['versions'] == target['minecraft'] == versions[group] and
                head['previous_selected_head'] == old['heads']['groups'][group]['new_head'] and
                head['previous_selected_tree'] == old['heads']['groups'][group]['new_tree'],
                group + ': integrated selection source identity differs')
        if group in legacy:
            require(legacy[group]['monitoring'] == {'state': 'integrated-transition', 'source_sha': row['commit']},
                    group + ': integrated monitoring source differs')
            if successor:
                # The retained advisory reports refer to the original candidate PRs.
                # Only the active maintenance pin moves with the successor.
                require(legacy[group] == {**old['legacy']['groups'][group], 'monitoring': legacy[group]['monitoring']},
                        group + ': historical candidate identity changed')
            else:
                require(legacy[group]['candidate_head'] == row['head'], group + ': integrated monitoring source differs')
                for key in ('source_commit', 'sha256', 'artifact', 'per_version'):
                    require(legacy[group][key] == old['legacy']['groups'][group][key], group + ': historical artifact identity changed')


def read_followup_json(reference, label, read_blob, *, extra_fields=''):
    object_fields(reference, ('path sha256 ' + extra_fields).strip(), label)
    path = under(PurePosixPath('.'), reference['path'])
    require(path.is_relative_to(AUDIT_FOLLOWUP_DIRECTORY) and path.suffix == '.json',
            label + ': invalid evidence location')
    return decode(verified(read_blob(path.as_posix()), reference['sha256'], label))


def followup_report(group, reference, kind, scan, read_blob, *, extra_fields=''):
    label = f'{group}: {kind} follow-up'
    report = read_followup_json(reference, label, read_blob, extra_fields=extra_fields)
    require(isinstance(report, dict) and type(report.get('schema')) is int and report['schema'] == 1 and
            report.get('status') in ('complete', 'incomplete') and report.get('source_sha') == scan['source_commit'],
            label + ': report source or status differs')
    return report


def followup_ledger(group, ledger_reference, versions, read_blob):
    authoritative = decode(read_blob('release/compatibility.json'))['groups']
    if group in authoritative:
        require(ledger_reference is None, group + ': follow-up requires the authoritative ledger')
        ledger = decode(read_blob('docs/security-advisories.json'))
        config = authoritative
    else:
        require(ledger_reference is not None, group + ': follow-up requires a reviewed transition ledger')
        ledger = read_followup_json(ledger_reference, group + ': reviewed transition ledger', read_blob)
        config = {group: {'minecraft': versions[group]}}
    require(isinstance(ledger, dict) and isinstance(ledger.get('inventories'), dict) and
            ledger['inventories'].keys() == config.keys() and
            all(spec['minecraft'] == versions.get(name) for name, spec in config.items()),
            group + ': follow-up reviewed ledger scope differs')
    return ledger, config


def dependency_followup_clear(group, reference, ledger_reference, scan, archived, versions, read_blob, *, handoff=False):
    report = followup_report(group, reference, 'dependency', scan, read_blob)
    require(report.get('branch') == archived['branch'], group + ': follow-up dependency branch differs')
    if report['status'] == 'incomplete':
        require(not handoff, group + ': incomplete authoritative dependency report')
        return False

    # The original verified snapshot and runtime inventory define this exact
    # source's scope. A status change cannot hide dropped packages or versions.
    inventories = report.get('inventories')
    manifests = report.get('runtime_manifests')
    require(inventories == archived['inventories'] and isinstance(manifests, dict) and
            set(manifests) == set(versions[group]) and all(
                isinstance(manifests[version], dict) and
                manifests[version].get('maven_packages') == len(inventories['runtime/' + version])
                for version in versions[group]),
            group + ': follow-up dependency inventory or runtime coverage differs')
    require(report.get('risk_acceptance', False) is False and isinstance(report.get('findings'), dict) and
            isinstance(report.get('advisories'), dict), group + ': invalid follow-up dependency outcome')

    # Recompute the result with the current reviewed ledger. The existing audit
    # policy binds a resolved disappearance to the exact SHA and inventory.
    ledger, config = followup_ledger(group, ledger_reference, versions, read_blob)
    scanned = date.fromisoformat(report['scanned_on'])
    if 'inventory_observed_utc' in scan:
        for version, metadata in archived['runtime_manifests'].items():
            require(all(manifests[version].get(key) == metadata[key]
                        for key in ('url', 'sha1', 'library_entries', 'maven_packages')),
                    group + ': follow-up runtime manifest changed')
        baseline_date = scan['inventory_observed_utc']
    else:
        baseline_date = scan['report']['created_at']
    archived_on = datetime.fromisoformat(baseline_date.replace('Z', '+00:00')).date()
    today = datetime.now(timezone.utc).date()
    require(archived_on <= scanned <= today, group + ': follow-up dependency audit date differs from the active period')
    # Older failures still block on their original evidence. A clean result
    # must cover the selected mappings and the modules in reviewed aggregates.
    expanded = 'additional_intermediary' in report
    if expanded or (report.get('failing') is False and config[group].get('namespace') == 'intermediary'):
        expected = audit_dependencies.additional_intermediary(config[group], inventories)
        require(report.get('additional_intermediary', {}) == expected,
                group + ': follow-up intermediary coverage differs')
    embedded = 'embedded_netty' in report
    if embedded or report.get('failing') is False:
        require(report.get('embedded_netty', {}) == audit_dependencies.embedded_netty(inventories),
                group + ': follow-up netty-all coverage differs')
    outcome = audit_dependencies.compare(group, inventories, report['findings'], report['advisories'],
                                         ledger, config, today, scan['source_commit'], include_intermediary=expanded,
                                         include_netty=embedded,
                                         replay_failure=not (expanded and embedded) and report.get('failing') is True)
    require(report.get('failing') is outcome['failing'] and
            all(report.get(field) == value for field, value in outcome.items()),
            group + ': follow-up does not match the reviewed dependency audit outcome')

    def advisory_keys(record):
        return ({row['key'] for row in record['matches']} | set(record.get('resolved', ())) |
                set(record['resolved_needing_review']))

    history = archived['previous_audit'] if 'inventory_observed_utc' in scan else archived
    require(advisory_keys(history) <= advisory_keys(outcome), group + ': follow-up omits historical dependency findings')
    if handoff:
        reviews = {entry['key']: entry for entry in ledger['records'] if entry['group'] == group}
        require(not outcome['resolved_needing_review'] and
                all(row['state'] == 'known' and reviews[row['key']]['review_status'] == 'reviewed' and
                    row['disposition'] != 'Risk accepted' for row in outcome['matches']) and
                all(set(ledger['inventories'][group][scope]) == {audit_dependencies.package_name(p) for p in packages}
                    for scope, packages in inventories.items()),
                group + ': handoff requires a reviewed authoritative inventory and findings')
    return not outcome['failing'] and all(row['disposition'] != 'Risk accepted' for row in outcome['matches'])


def gradle_followup_clear(group, reference, scan, resolution_log, read_blob):
    report = followup_report(group, reference, 'Gradle tool', scan, read_blob, extra_fields='auditor_sha256')
    require(hashlib.sha256(read_blob('scripts/audit_gradle_tool.py')).hexdigest() == reference['auditor_sha256'],
            group + ': follow-up Gradle auditor digest differs')
    # An old incomplete report without a producer digest can only stay pending.
    if report['status'] == 'complete' or 'auditor_sha256' in report:
        require(report.get('auditor_sha256') == reference['auditor_sha256'],
                group + ': Gradle report auditor differs from the reviewed source')
    if report['status'] == 'incomplete':
        return False

    require(reference['auditor_sha256'] == audit_gradle_tool.AUDITOR_SHA256,
            group + ': follow-up differs from the executing Gradle auditor')
    versions = re.findall(rb'(?m)\bVerified Gradle ([0-9]+\.[0-9]+\.[0-9]+) wrapper checksums\r?$', resolution_log)
    require(len(versions) == 1 and report.get('gradle_version') == versions[0].decode('ascii') and
            report.get('source') == audit_gradle_tool.API and report.get('risk_accepted') is False and
            isinstance(report.get('advisories'), list) and report.get('failing') is bool(report['advisories']),
            group + ': follow-up Gradle tool outcome or distribution differs')
    return not report['failing'] and audit_gradle_tool.publisher_policy_active()


def audit_followup_requirements(group, followup, scan, archived, versions, resolution_log, read_blob, *, handoff=False):
    source_fields = {'source_commit', 'source_tree', 'source_ref', 'snapshot_sha256'}
    report_fields = {'dependency_report', 'gradle_tool_report'}
    allowed = source_fields | report_fields | {'reviewed_ledger'}
    require(isinstance(followup, dict) and source_fields <= followup.keys() <= allowed and
            not report_fields.isdisjoint(followup) and
            ('reviewed_ledger' not in followup or 'dependency_report' in followup) and
            all(followup[field] == scan[field] for field in source_fields),
            group + ': follow-up audit source, snapshot, or report inventory differs')
    pending = []
    require(not handoff or ('dependency_report' in followup and 'reviewed_ledger' not in followup),
            group + ': handoff requires an authoritative dependency report')
    if 'dependency_report' not in followup or not dependency_followup_clear(
            group, followup['dependency_report'], followup.get('reviewed_ledger'),
            scan, archived, versions, read_blob, handoff=handoff):
        pending.append(group + ': unresolved dependency advisory matches')
    if 'gradle_tool_report' not in followup or not gradle_followup_clear(
            group, followup['gradle_tool_report'], scan, resolution_log, read_blob):
        pending.append(group + ': Gradle tool advisory review')
    return pending


def original_audit(group, prior, load):
    """Retain the audit behind the first resolution-only inventory on an updated maintenance branch."""
    original = load(SURFACE_ARCHIVE + 'previous-evidence.json')['groups'][group]
    path = original['security']['report']
    require(prior['status'] == 'resolution-only' and prior['group'] == group and
            prior['prior_report'] == path, group + ': earlier audit reference differs')
    audit = load(path)
    require(audit['source_sha'] == original['source_commit'] and audit['branch'] == prior['branch'] and
            isinstance(audit['matches'], list) and audit['matches'], group + ': earlier audit identity differs')
    return audit


def product_inventory(group, head, versions, security, scan, load, read_blob, *, range_update=False):
    """Bind a new resolution to the previous review obligations without attributing a scan."""
    archive = LEGACY_MAP_ARCHIVE if group in LEGACY_MAP_PRS or range_update else SURFACE_ARCHIVE
    directory = archive + 'inventory/' + group + '/'
    require(security == dict(state='fresh-resolution', resolution_kind='fresh-gradle-resolution',
                             source_commit=head['new_head'], risk_accepted=False,
                             resolution_record=directory + 'resolution.json',
                             snapshot=directory + 'snapshot.json', report=directory + 'inventory.json'),
            group + ': unexpected inventory references')
    require(scan['kind'] == 'resolution-only' and scan['source_commit'] == head['new_head'] and
            scan['source_tree'] == head['new_tree'] and scan['source_ref'] == 'refs/heads/' + head['branch'] and
            scan['risk_acceptance'] is False and scan['authorizes_release'] is False,
            group + ': product inventory source differs')
    inventory = decode(verified(read_blob(security['report']), scan['inventory_sha256'], 'product inventory'))
    snapshot = decode(verified(read_blob(security['snapshot']), scan['snapshot_sha256'], 'product snapshot'))
    resolution = decode(verified(read_blob(security['resolution_record']), scan['resolution_sha256'],
                                 'product resolution'))
    require(resolution['log'] == directory + 'resolution.log' and
            resolution['run'] == scan['resolution_run'] and resolution['attempt'] == scan['resolution_attempt'] and
            resolution['original_log_sha256'] == scan['original_log_sha256'] and
            DIGEST.fullmatch(scan['original_log_sha256']), group + ': product resolution identity differs')
    excerpt = verified(read_blob(resolution['log']), scan['log_sha256'], 'product resolution excerpt')
    require(excerpt.startswith(b'Verified Gradle 9.9.4 wrapper checksums\nBUILD SUCCESSFUL in '),
            group + ': resolution or wrapper verification missing')
    packages, skipped = audit_dependencies.snapshot_scan.packages(snapshot)
    scopes = inventory['inventories']
    if group in LEGACY_MAP_PRS:
        job = f"legacy-review-pr-{LEGACY_MAP_PRS[group]}-attempt-{scan['resolution_attempt']}"
        require(snapshot['job']['correlator'] == job and set(snapshot['manifests']) == {job} and
                snapshot['manifests'][job]['name'] == job, group + ': inspection manifest differs')
    require(inventory['status'] == 'resolution-only' and inventory['group'] == group and
            inventory['source_sha'] == head['new_head'] and
            inventory['branch'] == head['branch'] and inventory['risk_acceptance'] is False and
            snapshot['sha'] == head['new_head'] and snapshot['ref'] == scan['source_ref'] and
            snapshot['job']['id'] == str(scan['resolution_run']) and not skipped and packages and
            scopes['gradle'] == sorted({audit_dependencies.canonical(p) for p in packages}) and
            set(scopes) == {'gradle'} | {'runtime/' + v for v in versions[group]} and
            set(inventory['runtime_manifests']) == set(versions[group]),
            group + ': product graph or runtime coverage differs')
    for version in versions[group]:
        metadata = inventory['runtime_manifests'][version]
        entries = scopes['runtime/' + version]
        require(metadata['url'] == 'https://piston-meta.mojang.com/v1/packages/' +
                metadata['sha1'] + '/' + version + '.json' and COMMIT.fullmatch(metadata['sha1']) and
                DIGEST.fullmatch(metadata['digest']) and
                metadata['library_entries'] >= metadata['maven_packages'] == len(entries) > 0 and
                entries == sorted({audit_dependencies.canonical(p) for p in entries}),
                group + ': incorrect runtime inventory')
    # Original findings stay on their original sources. A reviewed follow-up
    # must account for all of their keys, including any disappearing package.
    old = load(archive + 'previous-evidence.json')['groups'][group]
    prior = load(old['security']['report'])
    require(prior['source_sha'] == head['previous_selected_head'] and
            inventory['prior_report'] == old['security']['report'], group + ': historical report changed')
    if range_update:
        require(group in RANGE_MODERN_PRS, group + ': unexpected second maintenance inventory')
        prior = original_audit(group, prior, load)
    return dict(inventory, previous_audit=prior)


def validate_read_only_inspection(group, head, scan, hosted, record, seen):
    """A clean inventory is separate from the ordinary push and never claims a submission."""
    label = group + ': read-only inventory'
    object_fields(record, 'source source_tree source_ref reviewed pr push_run push_attempt push_graph '
                  'controller controller_ref workflow workflow_id event run attempt job job_name '
                  'status conclusion job_conclusion upload snapshot log checkout submitted '
                  'audit_executed risk_accepted authorizes_release', label)
    require(record['source'] == head['new_head'] == hosted['head_sha'] == scan['source_commit'] and
            record['source_tree'] == head['new_tree'] == hosted['head_tree'] == scan['source_tree'] and
            record['source_ref'] == scan['source_ref'] == 'refs/heads/' + head['branch'] and
            record['pr'] == LEGACY_MAP_PRS[group] == head['integrated_pr'] == hosted['pr'] and
            record['reviewed'] == head['integrated_pr_head'] and record['push_run'] == hosted['run_id'] and
            record['push_attempt'] == hosted['run_attempt'] and hosted['event'] == 'push' and
            record['snapshot'] == scan['snapshot_sha256'] and record['log'] == scan['original_log_sha256'] and
            all(record[field] is False for field in
                ('submitted', 'audit_executed', 'risk_accepted', 'authorizes_release')),
            label + ' source, graph or scope differs')
    checked_id(record['controller'], COMMIT, label + ' controller')
    for field in ('push_graph', 'snapshot', 'log', 'checkout'):
        checked_id(record[field], DIGEST, label + ' ' + field)
    require(record['controller'] not in ('0' * 40, record['source'], record['reviewed'], head['previous_selected_head'])
            and re.fullmatch(r'refs/heads/codex/legacy-owner-[a-f0-9]{16}', record['controller_ref'])
            and record['workflow'] == '.github/workflows/legacy-inventories.yml'
            and record['workflow_id'] == 473404336 and record['event'] == 'push'
            and record['run'] == scan['resolution_run'] != record['push_run']
            and record['attempt'] == scan['resolution_attempt'] == 1
            and all(type(record[k]) is int and record[k] > 0
                    for k in ('run', 'attempt', 'job', 'push_run', 'push_attempt', 'pr'))
            and record['job_name'] == 'Resolve integrated dependencies for PR ' + str(record['pr'])
            and record['status'] == 'completed' and record['conclusion'] == record['job_conclusion'] == 'success',
            label + ' run or job differs')
    upload = record['upload']
    object_fields(upload, 'id name size_in_bytes digest', label + ' artifact')
    require(type(upload['id']) is int and upload['id'] > 0 and
            upload['name'] == f"legacy-review-{record['pr']}-{record['run']}-{record['attempt']}" and
            type(upload['size_in_bytes']) is int and 0 < upload['size_in_bytes'] <= 1000000 and
            re.fullmatch(r'sha256:[0-9a-f]{64}', upload['digest']) and
            ('job', record['job']) not in seen and ('upload', upload['id']) not in seen,
            label + ' duplicate or mismatched upload')
    seen.update({('job', record['job']), ('upload', upload['id'])})


def validate_inspection_inputs(group, head, record, scan, read_blob):
    """Join the original process summary and comparison to the selected inspection."""
    label = group + ': inspection'
    directory = LEGACY_MAP_ARCHIVE + 'inventory/' + group + '/'

    def original(name):
        return decode(verified(read_blob(directory + name + '.json'), scan[name + '_sha256'], label + ' ' + name))

    match, boundary = original('comparison'), original('boundary')
    for value in (match, boundary):
        require(value['source_commit'] == record['source'] and value['source_tree'] == record['source_tree']
                and value['source_ref'] == record['source_ref'] and value['group'] == group
                and value['review'] == record['pr'] and value['run_id'] == record['run']
                and value['attempt'] == record['attempt'] and value['event'] == record['event']
                and value['controller'] == record['controller'] and value['controller_ref'] == record['controller_ref']
                and all(value[k] is False for k in
                        ('audit_executed', 'submitted', 'production_eligible', 'release_approved')),
                label + ' source or scope differs')
    require(match['baseline'] == head['previous_selected_head'] and match['integrated_from'] == record['reviewed']
            and match['product_push_run'] == record['push_run'] and match['product_push_attempt'] == record['push_attempt']
            and match['product_push_graph'] == record['push_graph'] and match['graph_sha256'] == record['snapshot']
            and match['checkout'] == boundary['before'] == boundary['after'] == record['checkout']
            and match['tools'] == boundary['tools'] and boundary['log_sha256'] == record['log']
            and boundary['cache_restored'] is False and boundary['refresh_dependencies'] is True
            and type(boundary['exit']) is int and boundary['exit'] == 0
            and ('\n'.join(boundary['observed']) + '\n').encode('ascii') == read_blob(directory + 'resolution.log'),
            label + ' process or comparison differs')
    inventory = decode(verified(read_blob(directory + 'inventory.json'), scan['inventory_sha256'], label + ' inventory'))
    require(match['packages'] == inventory['inventories']['gradle'], label + ' package set differs')


def validate_surface_inputs(selection, heads, load, read_blob, *, legacy_maps=False):
    """Require complete new push evidence and keep the other products on their original records."""
    directory = LEGACY_MAP_ARCHIVE if legacy_maps else SURFACE_ARCHIVE
    products = RANGE_PRS if legacy_maps else SURFACE_PRS
    require(selection['validation_logs'] == directory + 'logs.json' and
            selection['entrypoint_fixtures'] == dict(state='observed', record=directory + 'entrypoints.json'),
            'product log or verifier fixture selection differs')
    previous = load(directory + 'previous-evidence.json')['groups']
    receipts = load(directory + 'trusted-receipts.json')
    resolutions = load(directory + 'audits.json')
    require(set(receipts) == set(RANGE_MODERN_PRS if legacy_maps else SURFACE_PRS),
            'product submission record scope differs')
    if legacy_maps:
        inspections = load(directory + 'inspections.json')
        require(set(inspections) == set(LEGACY_MAP_PRS), 'product inspection record scope differs')
        hosted = load(directory + 'hosted.json')['groups']
        seen = set()
    for group, row in selection['groups'].items():
        before = previous[group]
        if group not in products:
            require(all(row[k] == before[k] for k in ('build', 'static', 'security')),
                    group + ': unrelated product evidence changed')
            continue
        head = heads[group]
        build = row['build']
        require(build['state'] == 'observed' and build['record'] == directory + 'builds.json' and
                build['metadata_record'] == directory + 'metadata.json' and
                build['continuity'] == 'different' and build['previous_record'] == before['build']['record'] and
                build['previous_source'] == before['source_commit'] and
                build['previous_sha256'] == before['build']['artifact_sha256'] and
                row['static'] == dict(state='observed', record=directory + 'static.json'),
                group + ': product build or continuity selection differs')
        if legacy_maps and group in LEGACY_MAP_PRS:
            claim = inspections[group]
            validate_read_only_inspection(group, head, resolutions[group], hosted[group], claim, seen)
            validate_inspection_inputs(group, head, claim, resolutions[group], read_blob)
            continue
        claim = receipts[group]
        receipt = claim['receipt']
        require(claim['group'] == group and claim['commit'] == head['new_head'] and
                claim['tree'] == head['new_tree'] and claim['authorizes_release'] is False and
                claim['independent_security'] is False and receipt['indexing_verified'] is False and
                'not for the default branch' in receipt['message'] and
                type(receipt['submission_id']) is int and receipt['submission_id'] > 0 and
                claim['generation']['producer'] == resolutions[group]['resolution_run'] and
                claim['generation']['attempt'] == resolutions[group]['resolution_attempt'] and
                claim['generation']['snapshot_sha256'] == resolutions[group]['snapshot_sha256'] and
                set(claim['bounded']) == {'ubuntu-latest', 'windows-latest'} and
                all(item['jar_sha256'] == build['artifact_sha256'] for item in claim['bounded'].values()) and
                len({(item['run'], item['attempt']) for item in claim['bounded'].values()}) == 1,
                group + ': producer or acceptance binding differs')


def validate(heads, versions, selection, load, read_blob=None, *, rehearsal_archive=None):
    """Return outstanding requirements; reject contradictory current claims."""
    require(selection.get('schema') == 1 and selection.get('scope') == 'candidate', 'invalid evidence scope')
    require(selection.get('authorizes_release') is False, 'candidate evidence cannot authorize release')
    rows = selection.get('groups')
    integrated_record = selection.get('integrated_selection', {}).get('record')
    partial_maintenance_ci = integrated_record == MAINTENANCE_CI_RECORD
    surface = integrated_record == SURFACE_RECORD
    legacy_maps = integrated_record == LEGACY_MAP_RECORD
    complete_maintenance_ci = surface or legacy_maps or integrated_record == MAINTENANCE_CI_COMPLETE_RECORD
    maintenance_ci = partial_maintenance_ci or complete_maintenance_ci
    audit_archive = MAINTENANCE_CI_COMPLETE_ARCHIVE if complete_maintenance_ci else MAINTENANCE_CI_ARCHIVE
    if surface:
        audit_archive = SURFACE_ARCHIVE
    elif legacy_maps:
        audit_archive = LEGACY_MAP_ARCHIVE
    require(isinstance(rows, dict) and set(rows) == set(heads) == set(versions), 'current group mismatch')
    if any('integrated_pr' in head for head in heads.values()):
        require('integrated_selection' in selection, 'missing integrated selection record')
    retired = set()
    if 'integrated_selection' in selection:
        retired = validate_integrated_selection(heads, versions, selection, load, read_blob,
                                                rehearsal_archive=rehearsal_archive) or set()
        # The archive belongs exclusively to the retained predecessor. It does
        # not establish rehearsal evidence for the integrated sources.
        rehearsal_archive = None
    if surface or legacy_maps:
        validate_surface_inputs(selection, heads, load, read_blob, legacy_maps=legacy_maps)
    pending = []
    security_bundles = {}
    audits = load(audit_archive + 'audits.json') if maintenance_ci else {}
    if complete_maintenance_ci:
        require(set(audits) == set(rows), 'incomplete maintenance audit coverage')
    elif partial_maintenance_ci:
        require(set(audits) <= set(rows), 'unexpected maintenance audit group')
    followups = selection.get('audit_followups', {})
    require(isinstance(followups, dict) and followups.keys() <= audits.keys(),
            'unexpected follow-up maintenance audit group')
    require(retired <= followups.keys(), 'monitoring handoff requires an authoritative dependency report per group')
    for group, row in sorted(rows.items()):
        source = row.get('source_commit')
        checked_id(source, COMMIT, group + ': invalid source commit')
        require(source == heads[group]['new_head'], group + ': obsolete current source')
        build = row['build']; state = build['state']
        require(state in ('pending', 'observed'), group + ': invalid build state')
        if state == 'pending':
            pending.append(group + ': build')
            require(row['static']['state'] == 'pending' and row['runtime']['state'] == 'pending',
                    group + ': evidence claims require an observed artifact')
        else:
            builds = load(build['record'])
            require(group in builds, group + ': missing group build record')
            recorded = builds[group]
            logs = load(selection['validation_logs'])
            digest = build['artifact_sha256']
            checked_id(digest, DIGEST, group + ': invalid artifact hash')
            require(recorded['source_commit'] == source and recorded['sha256'] == digest,
                    group + ': build record does not match source and artifact')
            metadata = load(build['metadata_record'])[group]
            require(metadata['source_commit'] == source and metadata['artifact_sha256'] == digest and
                    metadata['mod_id'] == 'thirdpersonreadablemaps' and
                    metadata['mod_version'] == selection['mod_version'] and
                    metadata['minecraft'] == versions[group] and
                    metadata['namespace'] == heads[group]['namespace'] and
                    metadata['artifact'] == recorded['artifact'] and metadata['bytecode_majors'] and
                    max(metadata['bytecode_majors']) <= metadata['java'] + 44,
                    group + ': packaged metadata does not match current claim')
            require(hashlib.sha256(logs['builds'][group].encode()).hexdigest() == recorded['log_sha256'],
                    group + ': build log hash mismatch')
            continuity = build['continuity']
            require(continuity in ('same', 'different', 'not-compared'), group + ': invalid continuity state')
            if continuity != 'not-compared':
                previous = build['previous_sha256']; checked_id(previous, DIGEST, group + ': invalid previous hash')
                prior = load(build['previous_record'])
                field = build.get('previous_record_field')
                if field is not None:
                    require(field == 'groups' and isinstance(prior, dict) and isinstance(prior.get(field), dict),
                            group + ': invalid historical build index')
                    prior = prior[field]
                prior = prior[group]
                require(prior['sha256'] == previous and prior['source_commit'] == build['previous_source'],
                        group + ': continuity reference does not match historical build')
                require((digest == previous) == (continuity == 'same'), group + ': incorrect continuity claim')
            static = row['static']
            require(static['state'] in ('pending', 'observed'), group + ': invalid static state')
            if static['state'] == 'pending':
                pending.append(group + ': static verification')
            else:
                entries = [x for x in load(static['record'])['results'] if x['group'] == group]
                require(len(entries) == len(versions[group]) and
                        {x['version'] for x in entries} == set(versions[group]), group + ': incomplete static coverage')
                require(all(x['source_commit'] == source and x['artifact_sha256'] == digest and x['exit_code'] == 0
                            for x in entries), group + ': static record does not match current artifact and verifier')
                require(all(hashlib.sha256(logs['static'][x['version']].encode()).hexdigest() == x['log_sha256']
                            for x in entries), group + ': static log hash mismatch')
            runtime = row['runtime']
            require(runtime['state'] in ('pending', 'historical-same-artifact', 'fresh', release.NOT_OBSERVED),
                    group + ': invalid runtime state')
            if runtime['state'] == 'pending':
                pending.append(group + ': runtime observations')
            elif runtime['state'] == release.NOT_OBSERVED:
                require(runtime == {'state': release.NOT_OBSERVED} and complete_maintenance_ci and
                        static['state'] == 'observed' and selection['hosted_checks']['state'] == 'observed',
                        group + ': unobserved clients require a verified integrated build without a runtime claim')
            else:
                observations = load(runtime['record'])['versions']
                for version in versions[group]:
                    obs = observations.get(version, {})
                    require(obs.get('group') == group and obs.get('artifact_sha256') == digest,
                            group + ': runtime observation does not match artifact for ' + version)
                    checked_id(obs.get('source_commit'), COMMIT, group + ': invalid runtime source')
                    if runtime['state'] == 'fresh':
                        require(obs['source_commit'] == source and obs.get('execution_kind') == 'fresh',
                                group + ': historical observation cannot be relabeled fresh')
        security = row['security']
        require(security['state'] in ('pending', 'retained', 'fresh-resolution'), group + ': invalid security state')
        scan = audits.get(group)
        if maintenance_ci:
            require((security['state'] == 'fresh-resolution') == (scan is not None),
                    group + ': maintenance audit scope differs')
            if legacy_maps or (surface and group in SURFACE_PRS):
                current_report = product_inventory(group, heads[group], versions, security, scan, load, read_blob,
                                                   range_update=legacy_maps and group in RANGE_MODERN_PRS)
            elif scan is not None:
                require(scan['source_commit'] == source and scan['source_tree'] == heads[group]['new_tree'] and
                        scan['source_ref'] == 'refs/heads/' + heads[group]['branch'] and
                        scan['risk_acceptance'] is False and scan['authorizes_release'] is False and
                        scan['audit_exit'] == 1 and scan['tool_exit'] == 2 and scan['tool_state'] == 'incomplete',
                        group + ': maintenance audit outcome or source differs')
                report_raw = read_blob(security['report'])
                current_report = json.loads(report_raw, object_pairs_hook=release.unique_object)
                matches = current_report['matches']
                require(hashlib.sha256(report_raw).hexdigest() == scan['report_sha256'] and
                        type(scan['matches']) is int and scan['matches'] > 0 and scan['matches'] == len(matches) and
                        all(item['failing'] is True for item in matches),
                        group + ': maintenance audit report or unresolved findings differ')
                tool_archive = (MAINTENANCE_CI_COMPLETE_ARCHIVE
                                if complete_maintenance_ci and group == MAINTENANCE_CI_PENDING
                                else MAINTENANCE_CI_ARCHIVE)
                tool = read_blob(tool_archive + 'audit/' + group + '/gradle-tool-audit.json')
                tool_status = json.loads(tool, object_pairs_hook=release.unique_object)
                require(hashlib.sha256(tool).hexdigest() == scan['tool_sha256'] and
                        tool_status['source_sha'] == source and tool_status['status'] == 'incomplete',
                        group + ': maintenance Gradle tool report differs')
        if security['state'] == 'pending':
            pending.append(group + ': security inventory')
        else:
            scanned = security['source_commit']; checked_id(scanned, COMMIT, group + ': invalid scanned source')
            bundle_path = security.get('bundle')
            if bundle_path:
                require(security['state'] == 'fresh-resolution' and read_blob is not None,
                        group + ': bundled security evidence requires a fresh resolution')
                checked_id(security.get('bundle_sha256'), DIGEST, group + ': invalid security bundle hash')
                if bundle_path not in security_bundles:
                    raw = read_blob(bundle_path)
                    try:
                        decoded = json.loads(gzip.decompress(raw))
                    except (OSError, EOFError, zlib.error, ValueError) as exc:
                        raise ValueError(group + ': invalid security bundle') from exc
                    security_bundles[bundle_path] = (hashlib.sha256(raw).hexdigest(), decoded)
                digest, bundle = security_bundles[bundle_path]
                require(digest == security['bundle_sha256'] and bundle.get('schema') == 1,
                        group + ': security bundle integrity mismatch')
                entry = bundle['groups'][group]
                report = json.loads(entry['report'])
            else:
                report = load(security['report'])
            require(report['source_sha'] == scanned, group + ': security report source mismatch')
            require(security.get('risk_accepted') is False, group + ': risk acceptance requires separate owner approval')
            if security['state'] == 'fresh-resolution':
                require(scanned == source and security.get('resolution_kind') == 'fresh-gradle-resolution',
                        group + ': OSV re-query is not a fresh dependency resolution')
                if bundle_path:
                    snapshot_bytes = entry['snapshot'].encode()
                    log_bytes = entry['resolution_log'].encode()
                    snapshot = json.loads(snapshot_bytes)
                    resolution = entry['resolution']
                    require(report.get('group') == group and report.get('risk_acceptance') is False and
                            report.get('status') in ('complete-unreviewed-candidate-scan',
                                                     'complete-unreviewed-maintenance-proposal'),
                            group + ': incomplete or incorrectly scoped security report')
                    require(snapshot.get('ref') == report.get('snapshot_ref') == 'refs/heads/' + heads[group]['branch'],
                            group + ': dependency snapshot branch mismatch')
                    require(isinstance(report.get('matches'), list) and
                            all(isinstance(x, dict) for x in report['matches']) and
                            resolution.get('audit_exit') == (1 if any(x.get('failing') for x in report['matches'])
                                                             or report.get('resolved_needing_review') else 0),
                            group + ': audit result does not reflect unresolved findings')
                    require(b'BUILD SUCCESSFUL' in log_bytes and b'Verified Gradle ' in log_bytes,
                            group + ': dependency resolution or wrapper preflight was not successful')
                    require(hashlib.sha256(entry['report'].encode()).hexdigest() == resolution.get('report_sha256') and
                            hashlib.sha256(entry['audit_log'].encode()).hexdigest() == resolution.get('audit_log_sha256'),
                            group + ': security report or audit log hash mismatch')
                else:
                    snapshot = load(security['snapshot'])
                    resolution = load(security['resolution_record'])
                    require(read_blob is not None, group + ': dependency resolution needs integrity checks')
                    snapshot_bytes = read_blob(security['snapshot'])
                    log_bytes = read_blob(resolution['log'])
                if scan is not None:
                    require(scan['snapshot_sha256'] == resolution['snapshot_sha256'] and
                            scan['log_sha256'] == resolution['log_sha256'],
                            group + ': maintenance audit snapshot or job log differs')
                require(snapshot['sha'] == source, group + ': dependency snapshot source mismatch')
                require(resolution.get('source_commit') == source and
                        resolution.get('kind') == 'fresh-gradle-resolution', group + ': missing resolution evidence')
                checked_id(resolution.get('log_sha256'), DIGEST, group + ': invalid resolution log hash')
                checked_id(resolution.get('snapshot_sha256'), DIGEST, group + ': invalid snapshot hash')
                require(hashlib.sha256(log_bytes).hexdigest() == resolution['log_sha256'] and
                        hashlib.sha256(snapshot_bytes).hexdigest() == resolution['snapshot_sha256'],
                        group + ': dependency resolution evidence hash mismatch')
            else:
                require(security.get('resolution_kind') != 'fresh-gradle-resolution',
                        group + ': retained inventory cannot be relabeled fresh')
                pending.append(group + ': current-source security resolution')
        if scan is not None:
            if group in followups:
                pending.extend(audit_followup_requirements(
                    group, followups[group], scan, current_report, versions, log_bytes, read_blob,
                    handoff=group in retired))
            else:
                pending.append(group + ': unresolved dependency advisory matches')
                pending.append(group + ': Gradle tool advisory review')
    controls = selection.get('negative_controls', {'state': 'pending'})
    require(controls['state'] in ('observed', 'pending'), 'invalid negative-control state')
    if complete_maintenance_ci:
        require(controls == {'state': 'observed', 'record': audit_archive + 'negative.json'},
                'maintenance CI requires current adjacent-version controls')
    if controls['state'] == 'pending':
        pending.append('adjacent-version negative controls')
    else:
        records = load(controls['record']); logs = load(selection['validation_logs'])['negative']
        require(bool(records), 'no negative controls recorded')
        if complete_maintenance_ci:
            def cases(entries):
                return {name: (item['group'], item['unsupported_version']) for name, item in entries.items()}

            require(cases(records) == cases(load(ADJACENT_CONTROLS)), 'adjacent-version control coverage differs')
        for name, result in records.items():
            group = result['group']; checked_id(result.get('artifact_sha256'), DIGEST, 'invalid control artifact hash')
            require(group in rows and rows[group]['build']['state'] == 'observed' and
                    result['source_commit'] == rows[group]['source_commit'] and
                    result['artifact_sha256'] == rows[group]['build']['artifact_sha256'] and
                    result['exit_code'] != 0 and result['discriminating_rejection'],
                    'negative control does not match current source and artifact: ' + name)
            if complete_maintenance_ci:
                require(result['source_tree'] == heads[group]['new_tree'] and result['exit_code'] == 1 and
                        result['discriminating_rejection'] is True and
                        result['unsupported_version'] not in versions[group],
                        'adjacent-version control source or result differs: ' + name)
            require(hashlib.sha256(logs[name].encode()).hexdigest() == result['log_sha256'],
                    'negative control log hash mismatch: ' + name)
    fixtures = selection.get('entrypoint_fixtures', {'state': 'pending'})
    require(fixtures['state'] in ('observed', 'pending'), 'invalid entrypoint fixture state')
    if fixtures['state'] == 'pending':
        pending.append('packaged verifier entrypoint fixtures')
    else:
        require(read_blob is not None, 'entrypoint fixtures require file-integrity checks')
        fixture_record = load(fixtures['record'])
        entries = fixture_record['entrypoints']
        require(set(entries) == {'intermediary', 'official'}, 'both namespace fixtures are required')
        checks = list(entries.items())
        if maintenance_ci or integrated_record == FULL_PUSH_RECORD:
            additional = fixture_record.get('additional_official')
            require(isinstance(additional, dict) and additional.get('group') == '26.3' and
                    entries['official']['group'] == '26.1-26.2', 'both official target fixtures are required')
            checks.append(('official', additional))
        if legacy_maps:
            earlier = load(SURFACE_ARCHIVE + 'entrypoints.json')
            require(fixture_record['additional_official'] == earlier['additional_official'],
                    '26.3: unchanged entrypoint result differs')
            for namespace, entry in entries.items():
                prior = earlier['entrypoints'][namespace]
                group = prior['group']
                require(entry['group'] == group and entry['namespace'] == namespace and
                        entry['tree'] == heads[group]['new_tree'] and entry['exit_code'] == 0 and
                        all(entry[k] == prior[k] for k in ('tests', 'command', 'test_sha256', 'adapter_sha256', 'log')),
                        group + ': entrypoint check differs from the reviewed adapter')
        for namespace, entry in checks:
            group = entry['group']
            require(group in heads and heads[group]['namespace'] == namespace and
                    heads[group]['new_head'] == entry['source_commit'], namespace + ': stale fixture source')
            path = str(Path(fixtures['record']).parent/entry['log'])
            log = read_blob(path)
            require(hashlib.sha256(log).hexdigest() == entry['log_sha256'] and b'\nOK\n' in log,
                    namespace + ': fixture result or log hash mismatch')
    if 'migration' in selection:
        require(read_blob is not None, 'selection migration requires file-integrity checks')

        # Keep the live recipe pinned separately from the immutable replay input.
        verified(read_blob('.github/workflows/release.yml'), RELEASE_WORKFLOW_SHA256,
                 'coordinator code changed: .github/workflows/release.yml')

        def historical_source(path):
            if path in HISTORICAL_MIGRATION_SOURCES:
                archive, digest = HISTORICAL_MIGRATION_SOURCES[path]
                raw = read_blob(archive)
                require(hashlib.sha256(raw).hexdigest() == digest,
                        'retained historical migration source changed: ' + path)
                return raw
            return read_blob(path)

        pending.extend(verify_migration(selection, heads, versions, historical_source, rehearsal_archive))
        return pending

    require(rehearsal_archive is None, 'controlled archive requires a migrated selection')
    hosted = selection.get('hosted_checks', {'state': 'pending'})
    if partial_maintenance_ci:
        require(hosted == {'state': 'partial', 'record': MAINTENANCE_CI_ARCHIVE + 'hosted.json'},
                'maintenance CI must retain the partial push record')
        missing = MAINTENANCE_CI_PENDING
        attempt = load(MAINTENANCE_CI_ARCHIVE + 'nonqualifying.json')
        require(attempt['status'] == 'completed' and attempt['conclusion'] == 'cancelled' and
                attempt['event'] == 'push' and attempt['workflow'] == '.github/workflows/ci.yml' and
                attempt['head_sha'] == heads[missing]['new_head'] and attempt['head_tree'] == heads[missing]['new_tree'] and
                attempt['pr'] == heads[missing]['integrated_pr'] and set(attempt['checks']) == {'ubuntu-latest'} and
                rows[missing]['build']['state'] == 'pending',
                'maintenance CI has no successful whole push for ' + missing)
        pending.append(missing + ': successful whole push CI')
    elif complete_maintenance_ci:
        require(hosted == {'state': 'observed', 'record': audit_archive + 'hosted.json'},
                'maintenance CI requires all current push records')
    else:
        require(hosted['state'] in ('observed', 'pending'), 'invalid hosted check state')
    if hosted['state'] == 'pending':
        pending.append('hosted proposal CI')
    else:
        results = load(hosted['record'])['groups']
        expected = set(rows) - ({MAINTENANCE_CI_PENDING} if partial_maintenance_ci else set())
        require(set(results) == expected, 'hosted check group mismatch')
        for group, result in results.items():
            for key in ('base_sha', 'merge_sha', 'head_tree', 'merge_tree'):
                checked_id(result.get(key), COMMIT, group + ': invalid hosted ' + key)
            require(result['head_sha'] == rows[group]['source_commit'] and
                    result['head_tree'] == result['merge_tree'] and
                    set(result['checks']) == {'ubuntu-latest', 'windows-latest'},
                    group + ': hosted check source or tree mismatch')
            if maintenance_ci or integrated_record == FULL_PUSH_RECORD:
                integrated_push(group, heads[group], result)
            for check in result['checks'].values():
                checked_id(check['archive_sha256'], DIGEST, group + ': invalid archive hash')
                require(rows[group]['build']['state'] == 'observed' and check['conclusion'] == 'SUCCESS' and
                        check['checkout_merge_sha'] == result['merge_sha'] and
                        isinstance(check['run_attempt'], int) and check['run_attempt'] > 0 and
                        check['artifact_sha256'] == rows[group]['build']['artifact_sha256'] and
                        check['archive_and_jar_verified'], group + ': hosted artifact or checkout mismatch')
    rehearsal = selection.get('candidate_rehearsal', {'state': 'pending'})
    require(rehearsal['state'] in ('observed', 'pending'), 'invalid candidate rehearsal state')
    if rehearsal['state'] == 'pending':
        pending.append('candidate rehearsal')
    else:
        require(read_blob is not None, 'candidate rehearsal requires file-integrity checks')
        if 'record' in rehearsal:
            validate_rehearsal_v2(rehearsal, heads, versions, rows, selection['mod_version'], read_blob)
        else:
            validate_rehearsal_v1(rehearsal, heads, versions, rows, selection['mod_version'], load, read_blob)
    return pending


def validate_rehearsal_v1(rehearsal, heads, versions, rows, version, load, read_blob):
    """Check the original rehearsal with either current or separately archived code bytes."""
    index, manifest, plan = (load(rehearsal[name]) for name in ('index', 'manifest', 'plan'))
    require(index['candidate'] and index['authorizes_release'] is False and manifest['candidate'] and
            manifest['version'] == version and
            plan['version'] == version and
            manifest['coordinator_sha'] == index['coordinator_code_commit'],
            'candidate rehearsal cannot establish production authorization')
    items = {item['id']: item for item in manifest['groups']}
    require(len(items) == len(manifest['groups']) and set(items) == set(rows) == set(plan['groups']),
            'candidate rehearsal group mismatch')
    config_path = index['candidate_compatibility_record']
    require(hashlib.sha256(read_blob(config_path)).hexdigest() == index['candidate_compatibility_sha256'],
            'candidate rehearsal compatibility configuration changed')
    config = load(config_path)
    require(set(config['groups']) == set(rows), 'candidate rehearsal compatibility group mismatch')
    matrix = (json.dumps(release.matrix(config, plan), indent=2) + '\n').encode()
    require(hashlib.sha256(matrix).hexdigest() == index['candidate_matrix_sha256'],
            'candidate rehearsal matrix mismatch')
    checksum_lines = read_blob(rehearsal['checksums']).decode().splitlines()
    checksums = {}
    for line in checksum_lines:
        parts = line.split('  ', 1)
        require(len(parts) == 2 and parts[1] not in checksums, 'invalid or duplicate rehearsal checksum')
        checked_id(parts[0], DIGEST, 'invalid rehearsal checksum digest')
        checksums[parts[1]] = parts[0]
    require(set(checksums) == {item['artifact'] for item in items.values()} | {'release-manifest.json'} and
            checksums['release-manifest.json'] == hashlib.sha256(read_blob(rehearsal['manifest'])).hexdigest(),
            'candidate rehearsal checksum inventory mismatch')
    for group, item in items.items():
        build = rows[group]['build']
        require(build['state'] == 'observed', group + ': candidate rehearsal lacks a current build')
        metadata = load(build['metadata_record'])[group]
        require(item['source_commit'] == rows[group]['source_commit'] and
                plan['groups'][group]['commit'] == rows[group]['source_commit'] and
                item['branch'] == heads[group]['branch'] and
                plan['groups'][group]['source_branch'] == heads[group]['branch'] and
                item['sha256'] == build['artifact_sha256'] and item['minecraft'] == versions[group] and
                item['namespace'] == heads[group]['namespace'] and
                item['artifact'] == metadata['artifact'] and item['java'] == metadata['java'] and
                config['groups'][group]['minecraft'] == versions[group] and
                config['groups'][group]['namespace'] == item['namespace'] and
                config['groups'][group]['java'] == item['java'] and
                checksums[item['artifact']] == item['sha256'],
                group + ': candidate rehearsal source or artifact mismatch')
    input_record = index.get('input_record')
    if input_record is not None:
        input_raw = read_blob(input_record)
        require(hashlib.sha256(input_raw).hexdigest() == index.get('input_record_sha256'),
                'candidate rehearsal artifact input record changed')
        inputs = json.loads(input_raw)
        input_groups = inputs.get('groups')
        require(inputs.get('schema') == 1 and isinstance(input_groups, dict) and set(input_groups) == set(items),
                'candidate rehearsal artifact input groups mismatch')
        for group, record in input_groups.items():
            checked_id(record.get('archive_sha256'), DIGEST, group + ': invalid input archive digest')
            checked_id(record.get('artifact_sha256'), DIGEST, group + ': invalid input artifact digest')
            require(record.get('source_commit') == rows[group]['source_commit'] and
                    record.get('artifact_sha256') == items[group]['sha256'] and
                    isinstance(record.get('run_id'), int) and record['run_id'] > 0 and
                    isinstance(record.get('artifact_id'), int) and record['artifact_id'] > 0 and
                    record.get('archive_and_jar_verified') is True,
                    group + ': artifact archive identity differs from selected build')
            archive = read_blob(record['archive_path'])
            require(hashlib.sha256(archive).hexdigest() == record['archive_sha256'],
                    group + ': source artifact archive digest mismatch')
            try:
                with ZipFile(BytesIO(archive)) as zipped:
                    names = [name for name in zipped.namelist() if name.endswith('.jar')]
                    require(names == [items[group]['artifact']] and
                            hashlib.sha256(zipped.read(names[0])).hexdigest() == record['artifact_sha256'],
                            group + ': source artifact archive content mismatch')
            except (BadZipFile, KeyError, OSError, IndexError) as exc:
                raise ValueError(group + ': source artifact archive is invalid') from exc
    for path, digest in index['coordinator_code_sha256'].items():
        require(hashlib.sha256(read_blob(path)).hexdigest() == digest,
                'candidate rehearsal coordinator code changed: ' + path)
    base = read_blob(index['runner_base'])
    require(hashlib.sha256(base).hexdigest() == index['runner_base_sha256'], 'rehearsal runner base changed')
    runner = base
    substitutions = index['runner_substitutions']
    require(isinstance(substitutions, dict), 'invalid rehearsal runner substitutions')
    for old, new in substitutions.items():
        require(isinstance(old, str) and isinstance(new, str) and old and new and old.encode() in runner,
                'invalid rehearsal runner substitution')
        runner = runner.replace(old.encode(), new.encode())
    require(bool(substitutions) or index['runner_sha256'] == index['runner_base_sha256'],
            'unsubstituted rehearsal runner digest mismatch')
    require(hashlib.sha256(runner).hexdigest() == index['runner_sha256'], 'rehearsal runner mismatch')
    log_path = str(Path(rehearsal['index']).parent/'rehearsal.log')
    require(hashlib.sha256(read_blob(log_path)).hexdigest() == index['log_sha256'], 'rehearsal log hash mismatch')
    controls = load(rehearsal['controls'])
    harness = set(index['harness_controls'])
    require(harness == {'missing-static-evidence', 'failed-static-evidence', 'missing-wrapper-preflight-evidence'}
            and harness <= set(controls) and len(set(controls)-harness) == index['other_controls'],
            'rehearsal controls do not distinguish harness checks')


def read(path):
    return json.loads(read_blob(path))


def read_blob(path):
    file = (ROOT/path).resolve()
    require(file.is_relative_to(ROOT), 'evidence path is outside the repository')
    return file.read_bytes()


def current_selection(*, rehearsal_archive=None):
    """Load and check the current candidate selection and return pending requirements."""
    heads = read('docs/version-consistency-1.0.0/current-heads.json')['groups']
    candidates = read('docs/legacy-candidate-evidence.json')['groups']
    maintenance = read('release/maintenance-targets.json')['groups']
    versions = {k: v['versions'] for k, v in candidates.items()}
    for group, row in maintenance.items():
        if group in versions:
            require(versions[group] == row['minecraft'], group + ': conflicting current version coverage')
        versions[group] = row['minecraft']
    selection = read('docs/version-consistency-1.0.0/current-evidence.json')
    require(selection['mod_version'] == read('release/current-version.json')['version'],
            'current evidence version differs from coordinated version')
    pending = validate(heads, versions, selection, read, read_blob, rehearsal_archive=rehearsal_archive)
    return heads, versions, selection, pending


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-complete', action='store_true')
    parser.add_argument('--rehearsal-archive', type=Path, help='local immutable archive containing controlled receipts')
    args = parser.parse_args()
    try:
        _, _, _, pending = current_selection(rehearsal_archive=args.rehearsal_archive)
        print('Current candidate evidence: ' + ('PENDING: ' + '; '.join(pending) if pending else 'consistent'))
        return 1 if args.require_complete and pending else 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print('Current evidence is inconsistent: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
