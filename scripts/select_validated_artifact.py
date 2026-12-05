#!/usr/bin/env python3
"""Select the exact committed validation JAR for a subsequent CI upload."""
import hashlib
import json
import os
from pathlib import Path
import sys

from local_build import STATE_NAME, committed_bundle


def select_artifact(root):
    root = Path(root).resolve()
    state = root / STATE_NAME
    latest = state / 'latest-attempt.json'
    if latest.is_symlink() or not latest.is_file():
        raise ValueError('missing latest validation attempt')
    attempt = json.loads(latest.read_text(encoding='utf-8'))
    if attempt.get('status') != 'validated' or attempt.get('active_step'):
        raise ValueError('latest attempt did not commit completed validation')
    result = committed_bundle(state, attempt.get('id'))
    if result is None:
        raise ValueError('latest validation bundle is unavailable')
    directory, receipt = result
    jars = list((directory / 'files/libs').glob('*.jar'))
    if len(jars) != 1 or jars[0].is_symlink() or not jars[0].is_file():
        raise ValueError('validated bundle must contain exactly one regular JAR')
    jar = jars[0]
    relative = jar.relative_to(directory).as_posix()
    if receipt['files_sha256'].get(relative) != hashlib.sha256(jar.read_bytes()).hexdigest():
        raise ValueError('selected JAR is not bound to the validation receipt')
    return jar


def main():
    root = Path(__file__).resolve().parents[1]
    jar = select_artifact(root)
    relative = jar.relative_to(root).as_posix()
    if any(character in relative for character in '\r\n'):
        raise ValueError('unsupported artifact path')
    with Path(os.environ['GITHUB_OUTPUT']).open('a', encoding='utf-8', newline='\n') as output:
        output.write('jar=' + relative + '\n')
    print('Selected the receipt-bound JAR from the latest validated bundle.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
