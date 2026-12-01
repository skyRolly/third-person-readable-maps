#!/usr/bin/env python3
"""Run real-Mixin fixtures on the runtime families required by this branch."""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
RUNTIMES = {
    8: (8, 11, 25),
    16: (16, 17, 25),  # This branch spans both 1.17 and 1.18+.
    17: (17, 25),
    21: (21, 25),
    25: (25,),
}


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('duplicate JSON key: ' + name)
        result[name] = value
    return result


def required_runtimes(metadata):
    depends = metadata.get('depends') if isinstance(metadata, dict) else None
    requirement = depends.get('java') if isinstance(depends, dict) else None
    match = re.fullmatch(r'>=(\d+)', requirement) if isinstance(requirement, str) else None
    if not match or int(match.group(1)) not in RUNTIMES:
        raise ValueError('unsupported declared Java runtime requirement: ' + str(requirement))
    return RUNTIMES[int(match.group(1))]


def runtime_home(version, environment):
    home = (environment.get(f'MIXIN_JAVA_{version}_HOME') or
            environment.get(f'JAVA_HOME_{version}_X64') or
            (environment.get('JAVA8_HOME') if version == 8 else None) or
            (environment.get('JAVA_HOME') if version == 25 else None))
    executable = Path(home) / 'bin' / ('java.exe' if os.name == 'nt' else 'java') if home else None
    if executable is None or not executable.is_file() or not os.access(executable, os.X_OK):
        raise FileNotFoundError(f'required Java {version} runtime is unavailable')
    return str(Path(home).resolve())


def run_runtime(command, *, cwd, env, timeout):
    """Terminate the fixture process tree on timeout or interrupted execution."""
    options = ({'creationflags': subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == 'nt'
               else {'start_new_session': True})
    process = subprocess.Popen(command, cwd=cwd, env=env, **options)
    try:
        return process.wait(timeout=timeout)
    except BaseException:
        try:
            if os.name == 'nt':
                stopped = subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         timeout=30, check=False)
                if stopped.returncode:
                    raise RuntimeError('could not terminate Mixin fixture process tree')
            else:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
        raise


def main():
    try:
        metadata = json.loads((ROOT / 'src/main/resources/fabric.mod.json').read_text(encoding='utf-8-sig'),
                              object_pairs_hook=unique_object)
        versions = required_runtimes(metadata)
        # Resolve every prerequisite before running; a missing runtime is not a skip.
        homes = {version: runtime_home(version, os.environ) for version in versions}
        failures = []
        for version in versions:
            env = {name: value for name, value in os.environ.items()
                   if name not in ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN')}
            env.update(MIXIN_RUNTIME_JAVA_HOME=homes[version], MIXIN_RUNTIME_EXPECTED_MAJOR=str(version))
            print(f'Running pinned Knot/Mixin fixtures on Java {version}', flush=True)
            result = run_runtime([sys.executable, str(ROOT / 'tests/fabric_mixin_emission.py'), '-v'],
                                 cwd=ROOT, env=env, timeout=600)
            if result:
                failures.append(version)
        if failures:
            raise RuntimeError('Mixin fixture runtimes failed: ' + ', '.join(map(str, failures)))
        return 0
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print('Mixin fixture matrix failed: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
