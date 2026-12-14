#!/usr/bin/env python3
"""Observe only safe metadata checks against one exact candidate source."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

SOURCE = '1278fbf40c9e244027d58db2d394cea5a2b08f9d'
TREE = 'e06d17c1245f1570a2444fff0f0bfd619ebac2ce'
REPOSITORY = 'skyRolly/third-person-readable-maps'
REPOSITORY_ID = 1444647729
SAFE_ARTIFACT = 16734177805
SAFE_DIGEST = 'sha256:f7df8bdaf9a5fe8a2ce95cdf75ac80c1d7c1ef11d2a617c5eb90ba12d96c7195'
SAFE_BYTES = 5891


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
        if (completed.returncode != 1 or record.get('status') != 'incomplete' or
                record.get('source_commit') != SOURCE or record.get('checkout_commit') != SOURCE or
                record.get('source_tree') != TREE or
                record.get('error') != 'no exact-source manually observed security run' or
                record.get('security_acceptance') is not False or record.get('authorizes_merge') is not False or
                record.get('authorizes_release') is not False):
            raise RuntimeError('The synthetic event did not fail closed for ' + profile)
        outputs.append({'profile': profile, 'exit': completed.returncode, 'status': record['status']})
    # This artifact came from the earlier isolated ordinary-test controller;
    # it contains no security experiment or real credentials.
    sys.path.insert(0, str(source / 'scripts'))
    import verify_observed_security_runs as verifier
    verifier.verify_artifact_bytes(SAFE_ARTIFACT, SAFE_DIGEST, SAFE_BYTES)
    result = {'source': SOURCE, 'tree': TREE, 'event': 'synthetic-push', 'results': outputs,
              'ordinary_artifact_id': SAFE_ARTIFACT, 'ordinary_artifact_digest': SAFE_DIGEST,
              'ordinary_artifact_bytes_verified': True, 'security_acceptance': False,
              'scope': 'No security experiment was executed.'}
    (evidence / 'security-boundary-network-proof.json').write_text(
        json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='ascii')
    print('Synthetic missing-evidence controls and ordinary artifact transport passed.')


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
