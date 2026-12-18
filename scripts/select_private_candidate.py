#!/usr/bin/env python3
"""Select the latest proved private build-only JAR without validating it."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from local_build import select_private_candidate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--github-output', action='store_true')
    args = parser.parse_args()
    jar = select_private_candidate(args.root)
    values = {'jar': str(jar), 'workspace': str(jar.parents[2])}
    if any('\n' in value or '\r' in value for value in values.values()):
        raise ValueError('private candidate path contains a line break')
    if args.github_output:
        with Path(os.environ['GITHUB_OUTPUT']).open('a', encoding='utf-8', newline='\n') as stream:
            for name, value in values.items():
                stream.write(name + '=' + value + '\n')
    print(json.dumps(values, sort_keys=True, ensure_ascii=True))


if __name__ == '__main__':
    main()
