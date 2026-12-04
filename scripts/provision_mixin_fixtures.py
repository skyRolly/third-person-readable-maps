#!/usr/bin/env python3
"""Explicitly provision the pinned Fabric/Mixin fixture cache."""
import argparse
from http.client import IncompleteRead
import sys

import mixin_fixture_artifacts as artifacts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=str, default=str(artifacts.default_directory()))
    args = parser.parse_args()
    try:
        artifacts.provision(args.directory)
    except (OSError, ValueError, IncompleteRead) as exc:
        print('Mixin fixture provisioning failed: ' + str(exc), file=sys.stderr)
        return 1
    print('Verified pinned Mixin fixture artifacts in ' + args.directory)
    return 0


if __name__ == '__main__':
    sys.exit(main())
