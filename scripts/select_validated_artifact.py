#!/usr/bin/env python3
"""Select the exact committed validation JAR for a subsequent CI upload."""
import hashlib
import json
import os
from pathlib import Path
import sys
import uuid

from local_build import STATE_NAME, checkout_lock, committed_bundle


def select_artifact(root):
    root = Path(root).resolve()
    state = root / STATE_NAME
    with checkout_lock(state):
        return select_locked_artifact(state)


def select_locked_artifact(state):
    latest = state / 'latest-attempt.json'
    if latest.is_symlink() or not latest.is_file():
        raise ValueError('missing latest validation attempt')
    attempt = json.loads(latest.read_text(encoding='utf-8'))
    if attempt.get('status') not in ('validated', 'running') or 'active_step' in attempt:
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
    payload = jar.read_bytes()
    digest = receipt['files_sha256'].get(relative)
    if digest != hashlib.sha256(payload).hexdigest():
        raise ValueError('selected JAR is not bound to the validation receipt')
    # upload-artifact interprets its path as a glob. A literal candidate name
    # such as mod-[dev].jar must not select another file or disappear. Export
    # the verified bytes under a fixed name, without modifying the bundle.
    selections = state / 'selected-artifacts'
    selections.mkdir(exist_ok=True)
    if selections.is_symlink() or not selections.is_dir():
        raise ValueError('artifact selection directory must be a regular directory')
    selection = selections / uuid.uuid4().hex
    selection.mkdir()
    selected = selection / 'selected-artifact.jar'
    temporary = selection / 'selected-artifact.tmp'
    try:
        with temporary.open('xb') as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        if hashlib.sha256(temporary.read_bytes()).hexdigest() != digest:
            raise ValueError('selected upload copy differs from the validation receipt')
        os.replace(temporary, selected)
    finally:
        temporary.unlink(missing_ok=True)
    return selected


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
