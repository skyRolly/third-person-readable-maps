"""Exercise verifyModJar against a valid older class and a preview class."""
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]


def run():
    jars = [path for path in (ROOT / 'build/libs').glob('*-mc*.jar')
            if not path.name.endswith(('-sources.jar', '-dev.jar'))]
    if len(jars) != 1:
        raise RuntimeError('expected exactly one built distributable JAR')
    jar = jars[0]
    gradle_script = (ROOT / 'gradle/verification.gradle').read_text()
    if "dependsOn tasks.named('remapJar')" in gradle_script:
        producer = 'remapJar'
    elif "dependsOn tasks.named('jar')" in gradle_script:
        producer = 'jar'
    else:
        raise RuntimeError('unrecognized distributable JAR producer')
    match = re.search(r'options\.release\s*=\s*(\d+)', (ROOT / 'build.gradle').read_text())
    if not match:
        raise RuntimeError('unrecognized Java release target')
    maximum = int(match.group(1)) + 44
    env = {key: value for key, value in os.environ.items()
           if key not in ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN')}
    javac = str(Path(env['JAVA_HOME']) / 'bin' / 'javac') if env.get('JAVA_HOME') else 'javac'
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
        backup = root / 'original.jar'
        shutil.copyfile(jar, backup)
        try:
            variants = [('older', older, True), ('legacy-minor', legacy, True),
                        ('max-major-minor', max_minor, False), ('newer', newer, False)]
            if maximum >= 56:
                variants.append(('preview', preview, False))
            for label, payload, should_pass in variants:
                shutil.copyfile(backup, jar)
                with ZipFile(jar, 'a') as archive:
                    archive.writestr('Fixture.class', payload)
                result = subprocess.run(
                    ['./gradlew', '--no-daemon', '--console=plain', 'verifyModJar',
                     '-x', producer, '--rerun-tasks'], cwd=ROOT, env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
                if (result.returncode == 0) != should_pass:
                    raise RuntimeError(label + ' class produced an unexpected result:\n' + result.stdout[-5000:])
                reasons = ('Unsupported class version or preview bytecode: Fixture.class',
                           'Unsupported class file major version')
                if not should_pass and not any(reason in result.stdout for reason in reasons):
                    raise RuntimeError(label + ' class failed for a different reason:\n' + result.stdout[-5000:])
                print(label + ' bytecode control: PASS', flush=True)
        finally:
            shutil.copyfile(backup, jar)


if __name__ == '__main__':
    run()
