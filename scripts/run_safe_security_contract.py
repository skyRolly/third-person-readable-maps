#!/usr/bin/env python3
"""Run only offline synthetic evidence-gate controls in an isolated child environment."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
SYSTEM=('PATH','SYSTEMROOT','WINDIR','COMSPEC','PATHEXT')


def child_environment(inherited, temporary):
    """Pass only OS execution paths and a private temporary directory."""
    result={key:inherited[key] for key in SYSTEM if key in inherited}
    result.update(TEMP=str(temporary),TMP=str(temporary),TMPDIR=str(temporary),
                  PYTHONNOUSERSITE='1',PYTHONDONTWRITEBYTECODE='1')
    return result


def commands(python, node):
    return [[python,'-B','-m','unittest','discover','-s','tests','-p','test_observed_security_runs.py','-v'],
            [python,'-B','-m','unittest','discover','-s','tests','-p','test_ordinary_security_gate_contract.py','-v'],
            [python,'-B','-m','unittest','discover','-s','tests','-p','test_safe_security_contract.py','-v'],
            [python,'-B','-m','unittest','discover','-s','tests','-p','test_gradle_tool_advisories.py','-v'],
            [node,'tests/test_security_artifact_transport.js']]


def outside_checkout(value):
    executable=Path(value).resolve(strict=True)
    if not executable.is_file() or executable==ROOT or ROOT in executable.parents:
        raise ValueError('Synthetic contract executable must be installed outside the checkout')
    return str(executable)


def main():
    node=shutil.which('node')
    if not node:
        raise ValueError('Node is required for synthetic transport controls')
    python=outside_checkout(sys.executable)
    node=outside_checkout(node)
    with tempfile.TemporaryDirectory(prefix='synthetic-security-contract-') as directory:
        environment=child_environment(os.environ,Path(directory))
        for command in commands(python,node):
            subprocess.run(command,cwd=ROOT,env=environment,timeout=120,check=True)
    print('Synthetic security contract controls passed; no security or release acceptance is claimed.')


if __name__=='__main__':main()
