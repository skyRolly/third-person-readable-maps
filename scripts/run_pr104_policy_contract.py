#!/usr/bin/env python3
"""Run source-bound policy tests in a filtered, network-denied child process."""
from pathlib import Path
import os
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PARENTS = frozenset((
    '2001517841e92bace8c948313d65756d746a974e',
    '0ebaaf72b9c0beddbc0e72270d2f9929fd5ccdee',
))
EXPECTED_CHANGES = frozenset((
    '.github/workflows/pr104-policy-contract.yml',
    'scripts/run_pr104_policy_contract.py',
))
PASS_ENV = frozenset(('PATH', 'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR',
                      'COMSPEC', 'PATHEXT', 'LANG', 'LC_ALL'))


def main():
    environment = {key: value for key, value in os.environ.items() if key.upper() in PASS_ENV}
    git = shutil.which('git', path=environment.get('PATH', ''))
    if not git or Path(git).resolve().is_relative_to(ROOT) or Path(sys.executable).resolve().is_relative_to(ROOT):
        raise RuntimeError('Git and Python must resolve outside the checkout')
    def output(*args):
        return subprocess.run([git, *args], cwd=ROOT, env=environment, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True).stdout.strip()
    parent = output('rev-parse', 'HEAD^')
    if parent not in PARENTS:
        raise RuntimeError('Validation source does not descend from an approved policy proposal')
    changed = frozenset(output('diff', '--name-only', '--no-renames', parent, 'HEAD').splitlines())
    if changed != EXPECTED_CHANGES:
        raise RuntimeError('Validation commit changed proposal source or unexpected files')
    print('Policy proposal parent:', parent, flush=True)
    print('Validation commit contains only the isolated workflow and runner.', flush=True)
    print('Tests receive a filtered environment and denied socket connections.', flush=True)
    child = r'''import socket, ssl, sys, unittest
class OfflineSocket(socket.socket):
    def connect(self, *args, **kwargs):
        raise RuntimeError("network access is disabled in policy tests")
    def connect_ex(self, *args, **kwargs):
        raise RuntimeError("network access is disabled in policy tests")
def refuse(*args, **kwargs):
    raise RuntimeError("network access is disabled in policy tests")
socket.socket = OfflineSocket
socket.create_connection = refuse
socket.getaddrinfo = refuse
suite = unittest.defaultTestLoader.discover("tests", pattern=sys.argv[1])
result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
'''
    for pattern in ('test_submit_validated_dependency_snapshot.py',
                    'test_dependency_split_workflow_contract.py'):
        subprocess.run([sys.executable, '-I', '-B', '-c', child, pattern],
                       cwd=ROOT, env=environment, check=True)
    print('Offline policy contract checks passed.', flush=True)


if __name__ == '__main__':
    main()
