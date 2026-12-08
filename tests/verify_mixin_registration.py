"""Prove verifyModJar rejects a common Mixin in the built distributable."""
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import warnings
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from gradle_launcher import gradle_command
CONFIG = 'thirdpersonreadablemaps.mixins.json'


def verify_release_task_wiring(workspace, jar, invalids, env):
    """Exercise build/check lifecycle wiring on isolated positive/negative JARs.

    Exclude only the archive producer so Gradle consumes the prebuilt fixture
    at its normal archive location. No release-task override or fixture
    property is exposed to production builds.
    """
    workspace.mkdir()
    for name in ('build.gradle', 'settings.gradle', 'gradle.properties',
                 'gradlew', 'gradlew.bat', 'LICENSE'):
        shutil.copy2(ROOT / name, workspace / name)
    for name in ('gradle', 'src'):
        shutil.copytree(ROOT / name, workspace / name)
    properties = dict(line.split('=', 1) for line in
                      (workspace / 'gradle.properties').read_text().splitlines()
                      if '=' in line and not line.lstrip().startswith('#'))
    producer = 'jar' if properties['minecraft_version'].startswith('26.') else 'remapJar'
    candidate = workspace / 'build/libs' / jar.name
    candidate.parent.mkdir(parents=True)
    report = workspace / 'build/reports/verification/mod-jar.txt'
    # Read the wrapper through a shell on POSIX, including noexec temp mounts.
    wrapper = gradle_command(workspace, [], env, posix_shell=True)
    command = wrapper + ['--no-daemon', '--console=plain', 'check',
                         '--exclude-task', producer, '--rerun-tasks']
    for source, diagnostic in [(jar, None), *invalids]:
        shutil.copyfile(source, candidate)
        report.unlink(missing_ok=True)
        result = subprocess.run(command, cwd=workspace, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=600)
        if diagnostic is None:
            if (result.returncode or not report.is_file()
                    or 'Verified distributable: ' + jar.name not in report.read_text()):
                raise RuntimeError('isolated release-task positive failed:\n' + result.stdout[-5000:])
        elif (result.returncode == 0 or report.exists()
              or diagnostic not in result.stdout):
            raise RuntimeError('isolated release-task negative failed:\n' + result.stdout[-5000:])
        if candidate.read_bytes() != source.read_bytes():
            raise RuntimeError('release task unexpectedly modified its fixture input')
    # The ordinary build must also include the check lifecycle and verifier.
    result = subprocess.run(wrapper + ['--no-daemon', '--console=plain', 'build', '--dry-run'],
                            cwd=workspace, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=300)
    if result.returncode or not all(':' + task + ' SKIPPED' in result.stdout
                                   for task in ('check', 'verifyModJar')):
        raise RuntimeError('build lifecycle lost release verification:\n' + result.stdout[-5000:])
    print('Actual isolated check/verifyModJar lifecycle controls: PASS', flush=True)


def run():
    jars = [path for path in (ROOT / 'build/libs').glob('*-mc*.jar')
            if not path.name.endswith(('-sources.jar', '-dev.jar'))]
    if len(jars) != 1:
        raise RuntimeError('expected exactly one built distributable JAR')
    jar = jars[0]
    report = ROOT / 'build/reports/verification/mod-jar.txt'
    original_jar, original_report = jar.read_bytes(), report.read_bytes()
    env = {key: value for key, value in os.environ.items()
           if key.upper() not in ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN',
                                  'GH_ENTERPRISE_TOKEN', 'GITHUB_API_TOKEN')}
    with tempfile.TemporaryDirectory() as temp:
        fixture = Path(temp) / 'fixture.jar'
        invalids = []
        for key, value, diagnostic in (('mixins', ['MissingMixin'], 'Unsupported common Mixin registration'),
                                       ('required', 'false', 'Mixin must be required')):
            invalid = Path(temp) / (key + '.jar')
            with ZipFile(jar) as original, ZipFile(invalid, 'w') as modified:
                found = 0
                for entry in original.infolist():
                    data = original.read(entry)
                    if entry.filename == CONFIG:
                        config = json.loads(data)
                        config[key] = value
                        data = json.dumps(config).encode()
                        found += 1
                    modified.writestr(entry, data)
                if found != 1:
                    raise RuntimeError('expected one Mixin configuration')
            invalids.append((invalid, diagnostic))
        verify_release_task_wiring(Path(temp) / 'release-project', jar, invalids, env)
        for resource in ('fabric.mod.json', CONFIG):
            with ZipFile(jar) as original, ZipFile(fixture, 'w') as modified:
                found = 0
                for entry in original.infolist():
                    data = original.read(entry)
                    if entry.filename == resource:
                        config = json.loads(data)
                        if resource == CONFIG:
                            config.setdefault('mixins', [])
                        # Preserve the original effective registration under
                        # last-value-wins parsing, but retain the hidden array.
                        data = ('{"mixins":["MissingMixin"],' + json.dumps(config)[1:]).encode('utf-8')
                        if json.loads(data) != config:
                            raise RuntimeError('duplicate registration fixture is invalid')
                        found += 1
                    modified.writestr(entry, data)
                if found != 1:
                    raise RuntimeError('expected one metadata resource: ' + resource)
            result = subprocess.run(
                [sys.executable, str(ROOT / 'scripts/verify_supported_apis.py'), '--jar', str(fixture)],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
            if (result.returncode == 0 or 'duplicate JSON key: mixins' not in result.stderr
                    or 'Traceback' in result.stderr):
                raise RuntimeError('duplicate registration CLI control failed:\n' + result.stderr[-5000:])
            print(resource + ' duplicate registration CLI control: PASS', flush=True)
            with ZipFile(jar) as original, ZipFile(fixture, 'w') as modified:
                # writestr mutates ZipInfo offsets; read the duplicate bytes
                # before reusing the source entries in the output archive.
                duplicate = original.read(resource)
                for entry in original.infolist():
                    modified.writestr(entry, original.read(entry))
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore', UserWarning)
                    modified.writestr(resource, duplicate)
            result = subprocess.run(
                [sys.executable, str(ROOT / 'scripts/verify_supported_apis.py'), '--jar', str(fixture)],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
            if (result.returncode == 0 or 'missing or duplicate candidate resource: ' + resource not in result.stderr
                    or 'Traceback' in result.stderr):
                raise RuntimeError('duplicate resource CLI control failed:\n' + result.stderr[-5000:])
            print(resource + ' duplicate archive entry CLI control: PASS', flush=True)
    if jar.read_bytes() != original_jar or report.read_bytes() != original_report:
        raise RuntimeError('fixture controls modified the distributable or its verification report')
    print('Distributable and verification report unchanged: PASS', flush=True)


if __name__ == '__main__':
    run()
