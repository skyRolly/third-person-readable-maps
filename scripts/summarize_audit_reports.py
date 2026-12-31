#!/usr/bin/env python3
"""Summarize the two original job reports independently. Never grant clearance."""
import argparse
import hashlib
import os
from pathlib import Path
import re

from release import SHA, SHA256, VERSION, read_json, require


def dependency_counts(report, branch, group):
    require(report['branch'] == branch, 'branch differs')
    matches = report['matches']
    pending = report['resolved_needing_review']
    require(isinstance(matches, list) and isinstance(pending, list), 'invalid counts')
    if group is not None:
        require(report['status'] == 'complete-unreviewed-candidate-scan' and report['group'] == group
                and report['risk_acceptance'] is False and all(m['failing'] is True for m in matches),
                'invalid candidate report')
        return (f'Unreviewed failing matches: {len(matches)}. '
                f'Previously observed matches no longer returned and needing review: {len(pending)}.')
    require(report['status'] == 'complete' and isinstance(report['resolved'], list)
            and all(m['state'] in ('new', 'changed', 'known') and type(m['failing']) is bool
                    for m in matches), 'invalid maintenance report')
    failures = sum(m['failing'] for m in matches)
    require(report['failing'] is bool(failures or pending), 'inconsistent maintenance result')
    counts = ', '.join(f"{state}: {sum(m['state'] == state for m in matches)}"
                       for state in ('new', 'changed', 'known'))
    return (f"{counts}. Reviewed resolved: {len(report['resolved'])}. "
            f"Disappeared and needing review: {len(pending)}. Failing current matches: {failures}.")


def gradle_counts(report):
    producer = Path(__file__).with_name('audit_gradle_tool.py')
    require(report['status'] == 'complete' and VERSION.fullmatch(report['gradle_version'])
            and report['auditor_sha256'] == hashlib.sha256(producer.read_bytes()).hexdigest()
            and report['risk_accepted'] is False and isinstance(report['advisories'], list)
            and report['failing'] is bool(report['advisories']), 'invalid Gradle report')
    return f"Gradle {report['gradle_version']} upstream advisory matches: {len(report['advisories'])}."


def summarize(path, source, counts):
    # Never print arbitrary report fields, parser errors or upstream responses.
    if not path.exists():
        return 'INCOMPLETE: no report was produced.', False
    try:
        report = read_json(path)
        if not (isinstance(report, dict) and type(report['schema']) is int and report['schema'] == 1
                and SHA.fullmatch(source) and report['source_sha'] == source):
            return 'INCOMPLETE: report schema or source differs.', False
        if report['status'] == 'incomplete':
            return 'INCOMPLETE: see the retained report and producer step.', False
        return counts(report), True
    except (KeyError, TypeError, ValueError, OSError, RecursionError):
        return 'INCOMPLETE: unreadable or inconsistent report.', False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', action='store_true')
    args = parser.parse_args()
    branch, source = os.environ['BRANCH'], os.environ['SOURCE_SHA']
    group = os.environ['GROUP'] if args.candidate else None
    name = 'candidate-dependency-audit.json' if args.candidate else 'dependency-audit.json'
    print(f'## Dependency audit for {group or branch}')
    if SHA.fullmatch(source):
        print(f'Product source: `{source}`\n')
    archive = os.environ.get('REPORT_ID', '')
    digest = os.environ.get('REPORT_DIGEST', '').removeprefix('sha256:')
    if re.fullmatch('[1-9][0-9]*', archive) and SHA256.fullmatch(digest):
        print(f'Uploaded artifact: `{archive}`. Archive SHA-256: `{digest}`.\n')
    else:
        print('Upload identity unavailable. Check the upload step.\n')
    dependency, dep_ok = summarize(Path(name), source, lambda r: dependency_counts(r, branch, group))
    tool, tool_ok = summarize(Path('gradle-tool-audit.json'), source, gradle_counts)
    print('- Dependency report: ' + dependency)
    print('- Gradle tool report: ' + tool)
    print('\nThese counts do not grant risk acceptance or release approval.')
    return 0 if dep_ok and tool_ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
