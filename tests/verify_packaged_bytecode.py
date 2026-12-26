"""Exercise verifyModJar against a valid older class and a preview class."""
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from test_linkage_invalid_inputs import handle_fixture
import java_toolchain


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from gradle_launcher import gradle_command


def run():
    jars = [path for path in (ROOT / 'build/libs').glob('*-mc*.jar')
            if not path.name.endswith(('-sources.jar', '-dev.jar'))]
    if len(jars) != 1:
        raise RuntimeError('expected exactly one built distributable JAR')
    jar = jars[0]
    report = ROOT / 'build/reports/verification/mod-jar.txt'
    original_jar, original_report = jar.read_bytes(), report.read_bytes()
    match = re.search(r'options\.release\s*=\s*(\d+)', (ROOT / 'build.gradle').read_text())
    if not match:
        raise RuntimeError('unrecognized Java release target')
    maximum = int(match.group(1)) + 44
    env = {key: value for key, value in os.environ.items()
           if key.upper() not in ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN',
                                  'GH_ENTERPRISE_TOKEN', 'GITHUB_API_TOKEN')}
    javac = java_toolchain.which('javac')
    if not javac:
        raise FileNotFoundError('packaged bytecode controls require javac')
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        source = root / 'Fixture.java'
        source.write_text('public class Fixture {}\n', encoding='utf-8')
        subprocess.run([javac, '--release', '8', str(source)], check=True, env=env, timeout=60)
        older = (root / 'Fixture.class').read_bytes()
        if older[4:8] != b'\x00\x00\x00\x34':
            raise RuntimeError('fixture is not ordinary Java 8 bytecode')
        # Older formats can use nonzero minors, but the runtime's maximum major cannot.
        legacy = older[:4] + struct.pack('>HH', 1, min(52, maximum - 1)) + older[8:]
        max_minor = older[:4] + struct.pack('>HH', 1, maximum) + older[8:]
        preview = older[:4] + struct.pack('>HH', 65535, maximum) + older[8:]
        newer = older[:4] + struct.pack('>HH', 0, maximum + 1) + older[8:]
        fixture = root / 'fixture.jar'
        variants = [('older', older, True), ('legacy-minor', legacy, True),
                    ('max-major-minor', max_minor, False), ('newer', newer, False)]
        if maximum >= 56:
            variants.append(('preview', preview, False))
        for label, payload, should_pass in variants:
            shutil.copyfile(jar, fixture)
            with ZipFile(fixture, 'a') as archive:
                archive.writestr('Fixture.class', payload)
            result = subprocess.run(
                gradle_command(ROOT, ['--no-daemon', '--console=plain', 'verifyModJarFixture',
                 '-PverificationFixtureJar=' + str(fixture), '--rerun-tasks'], env, posix_shell=True), cwd=ROOT, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
            if (result.returncode == 0) != should_pass:
                raise RuntimeError(label + ' class produced an unexpected result:\n' + result.stdout[-5000:])
            reasons = ('Unsupported class version or preview bytecode: Fixture.class',
                       'Unsupported class file major version')
            if not should_pass and not any(reason in result.stdout for reason in reasons):
                raise RuntimeError(label + ' class failed for a different reason:\n' + result.stdout[-5000:])
            print(label + ' bytecode control: PASS', flush=True)
        # Actual packaged CLI must reject a platform-owned malformed handle
        # before attempting any remote game or library resolution.
        shutil.copyfile(jar, fixture)
        with ZipFile(fixture, 'a') as archive:
            archive.writestr('fixture/Caller.class', handle_fixture(7))
        result = subprocess.run(
            [sys.executable, str(ROOT / 'scripts/verify_supported_apis.py'), '--jar', str(fixture)],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
        if (result.returncode == 0 or 'invalid constructor invocation in method handle' not in result.stderr
                or 'Traceback' in result.stderr):
            raise RuntimeError('malformed constructor handle CLI control failed:\n' + result.stderr[-5000:])
        print('Malformed platform constructor handle CLI control: PASS', flush=True)
    if jar.read_bytes() != original_jar or report.read_bytes() != original_report:
        raise RuntimeError('fixture controls modified the distributable or its verification report')
    print('Distributable and verification report unchanged: PASS', flush=True)


if __name__ == '__main__':
    run()
