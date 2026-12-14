#!/usr/bin/env python3
"""Observe only safe metadata checks against one exact candidate source."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

SOURCE = '94c6f146e533cd10bd375aae5d6a34b5baa9d2a6'
TREE = '061551ae05a28d1a938a3b4564f6949c8d43bc7a'
REPOSITORY = 'skyRolly/third-person-readable-maps'
REPOSITORY_ID = 1444647729



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True)
    parser.add_argument('--temporary', required=True)
    parser.add_argument('--evidence', required=True)
    args = parser.parse_args()
    source = Path(args.source)
    temporary = Path(args.temporary)
    evidence = Path(args.evidence)
    event = temporary / 'synthetic-security-push.json'
    event.write_text(json.dumps({'repository': {'id': REPOSITORY_ID, 'full_name': REPOSITORY},
                                 'after': SOURCE}) + '\n', encoding='ascii')
    allowed = ('PATH', 'SYSTEMROOT', 'WINDIR', 'HOME', 'TMP', 'TEMP', 'TMPDIR',
               'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL', 'GIT_TERMINAL_PROMPT',
               'GIT_OPTIONAL_LOCKS', 'PYTHONDONTWRITEBYTECODE')
    child = {name: os.environ[name] for name in allowed if name in os.environ}
    child.update(GITHUB_REPOSITORY=REPOSITORY, GITHUB_EVENT_NAME='push', GITHUB_SHA=SOURCE,
                 GITHUB_REF='refs/heads/coordination/candidate-credential-isolation',
                 GITHUB_EVENT_PATH=str(event))
    outputs = []
    for profile in ('ci', 'log4j'):
        output = evidence / ('synthetic-' + profile + '-observation.json')
        command = [sys.executable, '-S', '-B', str(source / 'scripts/verify_observed_security_runs.py'),
                   '--profile', profile, '--output', str(output)]
        completed = subprocess.run(command, cwd=source, env=child, capture_output=True, timeout=90)
        record = json.loads(output.read_text(encoding='ascii'))
        allowed_errors = {'no exact-source manually observed security run',
                          'GitHub API evidence unavailable: HTTPError',
                          'GitHub API evidence unavailable: URLError'}
        if (completed.returncode != 1 or record.get('status') != 'incomplete' or
                record.get('source_commit') != SOURCE or record.get('checkout_commit') != SOURCE or
                record.get('source_tree') != TREE or
                record.get('error') not in allowed_errors or
                record.get('security_acceptance') is not False or record.get('authorizes_merge') is not False or
                record.get('authorizes_release') is not False):
            raise RuntimeError('The synthetic event did not fail closed for ' + profile)
        outputs.append({'profile': profile, 'exit': completed.returncode, 'status': record['status'],
                        'reason': record['error']})
    result = {'source': SOURCE, 'tree': TREE, 'event': 'synthetic-push', 'results': outputs,
              'security_acceptance': False, 'artifact_download_attempted': False,
              'scope': 'No security experiment or authenticated artifact request was executed.'}
    (evidence / 'security-boundary-network-proof.json').write_text(
        json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='ascii')
    print('Synthetic missing-evidence controls passed without authenticated artifact access.')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Errors are intentionally reduced to type and the verifier's fixed
        # diagnostic. Redirect URLs and inherited credentials are not logged.
        diagnostics = {
            'GitHub artifact download is unavailable',
            'GitHub artifact download is unavailable: HTTPError',
            'GitHub artifact download is unavailable: URLError',
            'untrusted artifact download location',
            'security artifact bytes are unavailable: HTTPError',
            'security artifact bytes are unavailable: URLError',
            'security artifact bytes differ from recorded digest or size',
        }
        detail = str(error)
        suffix = ': ' + detail if detail in diagnostics else ''
        print('Security boundary observation failed: ' + type(error).__name__ + suffix, file=sys.stderr)
        sys.exit(1)
