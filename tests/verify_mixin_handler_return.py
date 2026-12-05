"""Exercise verifyMixinTarget with a non-void handler descriptor."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import jvm_linkage
from gradle_launcher import gradle_command

INJECT = 'Lorg/spongepowered/asm/mixin/injection/Inject;'


def run():
    classes = ROOT / 'build/classes/java/main'
    matches = []
    for path in classes.rglob('*.class'):
        node = jvm_linkage.parse(path.read_bytes())
        for member in node['members']:
            if INJECT in member['annotations']:
                matches.append((path, member['descriptor']))
    if not matches:
        raise RuntimeError('no compiled Mixin injection handler found')
    path, descriptor = matches[0]
    if not descriptor.endswith(')V'):
        raise RuntimeError('expected the original handler to return void')
    raw = path.read_bytes()
    before, after = descriptor.encode('utf-8'), (descriptor[:-1] + 'I').encode('utf-8')
    if raw.count(before) != 1:
        raise RuntimeError('handler descriptor is not uniquely encoded')
    env = {key: value for key, value in os.environ.items()
           if key.upper() not in ('GH_TOKEN', 'GITHUB_TOKEN', 'INPUT_GITHUB-TOKEN', 'INPUT_GITHUB_TOKEN',
                                  'GH_ENTERPRISE_TOKEN', 'GITHUB_API_TOKEN')}
    with tempfile.TemporaryDirectory(prefix='mixin-handler-control-') as temp:
        workspace = Path(temp)
        for name in ('build.gradle', 'settings.gradle', 'gradle.properties', 'gradlew', 'gradlew.bat', 'LICENSE'):
            shutil.copy2(ROOT / name, workspace / name)
        for name in ('gradle', 'src'):
            shutil.copytree(ROOT / name, workspace / name)
        isolated_classes = workspace / 'build/classes/java/main'
        isolated_classes.parent.mkdir(parents=True)
        shutil.copytree(classes, isolated_classes)
        isolated_path = isolated_classes / path.relative_to(classes)
        if isolated_path.read_bytes() != raw:
            raise RuntimeError('compiled Mixin changed while making the isolated fixture')
        isolated_path.write_bytes(raw.replace(before, after, 1))
        result = subprocess.run(
            gradle_command(workspace, ['--no-daemon', '--console=plain', 'verifyMixinTarget',
                       '-x', 'classes', '-x', 'compileJava', '--rerun-tasks'], env, posix_shell=True), cwd=workspace, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
        if result.returncode == 0 or 'Mixin injection handler must return void' not in result.stdout:
            raise RuntimeError('non-void handler did not fail for the expected reason:\n' + result.stdout[-5000:])
        print('Non-void Mixin handler control: PASS', flush=True)
    if path.read_bytes() != raw:
        raise RuntimeError('original compiled Mixin changed during isolated fixture control')


if __name__ == '__main__':
    run()
