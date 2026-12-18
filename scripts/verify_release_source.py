#!/usr/bin/env python3
"""Bind a release product checkout to its reviewed source at two boundaries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import types


# Exact historical and proposed shared verifiers. The successor requires
# independent review; retaining the older pin preserves historical sources.
SOURCE_VERIFIER_SHA256 = '4d5cb46375e4b96dabd3f88a928a1500cdf14024d26aaf811de9b4f511f61c9a'
SOURCE_VERIFIER_SUCCESSOR_SHA256 = '16a649c3c86ab2bfa7cb16f7e9d3d04c18dd52fff780cbb56f3e0c6d7f68ce4c'
VERIFIER_PATH = 'scripts/verify_dependency_snapshot_source.py'
MAX_VERIFIER_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
SHA = re.compile(r'[0-9a-f]{40}')


def git_environment():
    # This adapter only reads local Git objects and forwards no authority.
    return {'PATH': '/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_NO_LAZY_FETCH': '1',
            'GIT_ALLOW_PROTOCOL': '', 'GIT_TERMINAL_PROMPT': '0'}


def git(root, *arguments):
    return subprocess.run(['/usr/bin/git', '--no-replace-objects', '-c', 'core.fsmonitor=false',
                           '-C', str(root), *arguments], env=git_environment(),
                          check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=60).stdout


def load_reviewed_verifier(root, source):
    selector = source + ':' + VERIFIER_PATH
    size = git(root, 'cat-file', '-s', selector).decode('ascii').strip()
    if not size.isdecimal() or not 0 < int(size) <= MAX_VERIFIER_BYTES:
        raise ValueError('reviewed source verifier has an invalid size')
    raw = git(root, 'cat-file', 'blob', selector)
    if (len(raw) != int(size) or hashlib.sha256(raw).hexdigest() not in
            (SOURCE_VERIFIER_SHA256, SOURCE_VERIFIER_SUCCESSOR_SHA256)):
        raise ValueError('product source verifier does not match the reviewed pin')
    module = types.ModuleType('_reviewed_release_source_verifier')
    module.__file__ = str(root / VERIFIER_PATH)
    exec(compile(raw, '<reviewed-release-source-verifier>', 'exec'), module.__dict__)
    return module


def inspect(root, source):
    if not isinstance(source, str) or SHA.fullmatch(source) is None or source == '0' * 40:
        raise ValueError('release source must be an exact nonzero commit')
    root = Path(root).resolve(strict=True)
    verifier = load_reviewed_verifier(root, source)
    environment = git_environment()
    if verifier.actual_head(root, environment) != source:
        raise ValueError('release product checkout differs from the plan source')
    tree, files = verifier.source_inventory(root, environment, source)
    return root, {'source_commit': source, 'source_tree': tree, 'files': files}


def validate(root, source, manifest, check=False):
    root, inventory = inspect(root, source)
    manifest = Path(manifest)
    if not manifest.is_absolute():
        raise ValueError('release source manifest must have an absolute path')
    manifest = manifest.parent.resolve(strict=True) / manifest.name
    if manifest.is_relative_to(root):
        raise ValueError('release source manifest must be outside the product checkout')
    raw = (json.dumps(inventory, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError('release source manifest exceeds its byte limit')
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    if check:
        fd = os.open(manifest, os.O_RDONLY | nofollow | getattr(os, 'O_NONBLOCK', 0))
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MANIFEST_BYTES:
                raise ValueError('release source manifest is not a bounded regular file')
            previous = stream.read(MAX_MANIFEST_BYTES + 1)
        if previous != raw:
            raise ValueError('release product source changed after the first boundary')
    else:
        fd = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    return {'status': 'verified' if check else 'captured', 'source_commit': source,
            'source_tree': inventory['source_tree'], 'source_file_count': len(inventory['files']),
            'manifest_sha256': hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    try:
        print(json.dumps(validate(args.root, args.source_sha, args.manifest, args.check), sort_keys=True))
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as error:
        print('Release source verification failed: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
