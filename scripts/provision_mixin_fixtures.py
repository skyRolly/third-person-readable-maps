#!/usr/bin/env python3
"""Explicitly provision the pinned Fabric/Mixin fixture cache."""
import argparse
from http.client import IncompleteRead
import sys

import mixin_fixture_artifacts as artifacts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=str)
    parser.add_argument('--repair', action='store_true',
                        help='atomically replace corrupt cached files with newly verified pinned bytes')
    args = parser.parse_args()
    try:
        directory = args.directory if args.directory is not None else str(artifacts.default_directory())
        artifacts.provision(directory, repair=args.repair)
    except (OSError, ValueError, RuntimeError, IncompleteRead) as exc:
        print('Mixin fixture provisioning failed: ' + str(exc), file=sys.stderr)
        return 1
    print('Verified pinned Mixin fixture artifacts in ' + directory)
    return 0


if __name__ == '__main__':
    sys.exit(main())
