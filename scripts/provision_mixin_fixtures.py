#!/usr/bin/env python3
"""Explicitly provision the pinned Fabric/Mixin fixture cache."""
import argparse
from http.client import IncompleteRead
import os
import signal
import sys

import mixin_fixture_artifacts as artifacts


def terminate_provisioning(signum, _frame):
    # Resource-owning scopes temporarily replace this handler with recording
    # handlers for both SIGTERM and SIGINT until their cleanup has completed.
    signal.signal(signum, signal.SIG_IGN)
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=str)
    parser.add_argument('--repair', action='store_true',
                        help='atomically replace corrupt cached files with newly verified pinned bytes')
    args = parser.parse_args()
    previous = signal.getsignal(signal.SIGTERM) if os.name == 'posix' else None
    try:
        if os.name == 'posix':
            signal.signal(signal.SIGTERM, terminate_provisioning)
        try:
            directory = args.directory if args.directory is not None else str(artifacts.default_directory())
            artifacts.provision(directory, repair=args.repair)
        except (OSError, ValueError, RuntimeError, IncompleteRead) as exc:
            print('Mixin fixture provisioning failed: ' + str(exc), file=sys.stderr)
            return 1
        print('Verified pinned Mixin fixture artifacts in ' + directory)
        return 0
    finally:
        if os.name == 'posix':
            signal.signal(signal.SIGTERM, previous)


if __name__ == '__main__':
    sys.exit(main())
