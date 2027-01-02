"""Inventory optional providers in freshly resolved build inputs without loading their classes."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(HERE))
import verify_gradle_wrapper
import compare_sources

SELECTION = ROOT / 'docs/version-consistency-1.0.0/current-evidence.json'
GUARD = ROOT / '.github/gradle/no-github-credentials.init.gradle'
INIT = HERE / 'classpaths.init.gradle'
READER = HERE / 'EngineTypes.java'
TLS_ROOTS = ('javax/net/ssl/SSLEngine', 'javax/net/ssl/SSLContextSpi')
TLS_SYMBOLS = tuple(root.encode('ascii') for root in TLS_ROOTS)
PACKAGES = ('net/jpountz/lz4/', 'com/fasterxml/aalto/', 'io/netty/internal/tcnative/', 'org/apache/tomcat/jni/',
            'org/conscrypt/', 'org/wildfly/openssl/', 'org/bouncycastle/jsse/')
CLASSES = ('io/netty/handler/codec/compression/Lz4FrameDecoder.class',
           'io/netty/handler/codec/xml/XmlDecoder.class', 'io/netty/handler/ssl/OpenSsl.class',
           'io/netty/handler/ssl/ReferenceCountedOpenSslEngine.class')
SCOPES = ('buildscript', 'compile', 'runtime', 'processor')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    with path.open('rb') as stream:
        h = sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def inventory(stream, depth=0, budget=None, class_budget=None):
    """Record full entry names, including relocated, nested and multi-release classes."""
    require(depth <= 5, 'nested archive depth exceeded')
    if budget is None:
        budget = [256 * 1024 * 1024]
    if class_budget is None:
        class_budget = [512 * 1024 * 1024]
    classes = 0
    relevant, nested, references = {}, {}, {}
    names = set()
    with ZipFile(stream) as jar:
        for entry in jar.infolist():
            name = entry.filename
            require(entry.orig_filename == name and not entry.flag_bits & 1 and
                    not name.startswith('/') and '\\' not in name and '..' not in name.split('/'),
                    'invalid archive member')
            plain = re.sub(r'^META-INF/versions/[0-9]+/', '', name)
            is_class = name.endswith('.class')
            if not is_class and not name.lower().endswith(('.jar', '.zip')):
                continue
            require(name not in names and 0 < entry.file_size <= 96 * 1024 * 1024,
                    'duplicate or oversized input')
            names.add(name)
            if is_class:
                classes += 1
                class_budget[0] -= entry.file_size
                require(class_budget[0] >= 0, 'class budget exceeded')
            selected = plain in CLASSES or any(prefix in plain for prefix in PACKAGES)
            if not is_class or selected:
                budget[0] -= entry.file_size
                require(budget[0] >= 0, 'oversized input')
            data = jar.read(entry)
            require(len(data) == entry.file_size, 'incomplete archive entry')
            if is_class:
                if selected:
                    relevant[name] = sha256(data).hexdigest()
                # A direct superclass has a constant pool name, independent of
                # the package of the subclass. Retain other references too.
                if any(symbol in data for symbol in TLS_SYMBOLS):
                    references[name] = sha256(data).hexdigest()
            else:
                nested[name] = dict(sha256=sha256(data).hexdigest(),
                                    contents=inventory(BytesIO(data), depth + 1, budget, class_budget))
    return dict(classes=classes, entries=relevant, nested=nested, tls_references=references)


def environment(home, java):
    allowed = ('PATH', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT', 'SYSTEMDRIVE',
               'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE')
    result = {name: os.environ[name] for name in allowed if name in os.environ}
    result.update(JAVA_HOME=str(java), HOME=str(home), USERPROFILE=str(home),
                  TMP=str(home), TEMP=str(home), TMPDIR=str(home), LANG='C', TZ='UTC',
                  GRADLE_USER_HOME=str(home / 'gradle'), PROVIDER_PATHS=str(home / 'paths.json'))
    return result


def git(path, *args):
    return subprocess.check_output(['git', '-C', str(path), *args], stdin=subprocess.DEVNULL, timeout=60)


def preflight(product, source, group):
    selection = json.loads(SELECTION.read_bytes())
    pin = selection['audit_followups'][group]
    require(re.fullmatch('[0-9a-f]{40}', source) and git(ROOT, 'rev-parse', 'HEAD').decode().strip() == source,
            'different coordinator checkout')
    require(git(product, 'rev-parse', 'HEAD').decode().strip() == pin['source_commit'] and
            git(product, 'rev-parse', 'HEAD^{tree}').decode().strip() == pin['source_tree'] and
            pin['source_ref'] == 'refs/heads/mc/' + group, 'different product checkout')
    require(not git(product, 'status', '--porcelain', '--ignored', '--untracked-files=all'),
            'expected a fresh source checkout')
    for path in (INIT, GUARD, SELECTION, READER, HERE / 'collect.py', ROOT / 'scripts/verify_gradle_wrapper.py',
                 HERE / 'compare_sources.py', compare_sources.PINS, compare_sources.CONFIG,
                 *(compare_sources.ORIGINS / name for name in ('observe.py', 'netty_platforms.py',
                                                                'resolved_inputs.py'))):
        require(path.read_bytes() == git(ROOT, 'show', 'HEAD:' + path.relative_to(ROOT).as_posix()),
                'different collector input')
    require(verify_gradle_wrapper.verify(product) == '9.9.4', 'unexpected Wrapper version')
    return dict(source=pin['source_commit'], tree=pin['source_tree'], group=group,
                selector=digest(SELECTION), guard=digest(GUARD), initializer=digest(INIT),
                wrapper=digest(product / 'gradle/wrapper/gradle-wrapper.jar'),
                distribution=digest(product / 'gradle/wrapper/gradle-wrapper.properties'))


def parse_types(lines):
    require(lines and re.fullmatch('[1-9][0-9]{0,8}', lines[0]), 'invalid module class count')
    types = {}
    for line in lines[1:]:
        parts = line.split('\t')
        require(len(parts) == 3, 'incomplete module type')
        parent, name, value = parts
        require(parent in TLS_ROOTS and re.fullmatch(r'[a-zA-Z0-9_$]+(?:/[a-zA-Z0-9_$]+)*', name) and
                name not in types and re.fullmatch('[a-f0-9]{64}', value), 'invalid module type')
        types[name] = dict(parent=parent, sha256=value)
    require(len(types) <= int(lines[0]) and {t['parent'] for t in types.values()} == set(TLS_ROOTS),
            'missing module types')
    return dict(classes=int(lines[0]), types=types)


def jdk_types(java, home):
    target = home / 'module-types.tsv'
    modules = java / 'lib/modules'
    before, reader = digest(modules), digest(READER)
    command = [java / 'bin' / ('java.exe' if os.name == 'nt' else 'java'), '-Duser.home=' + str(home),
               '-Djava.io.tmpdir=' + str(home), '-cp', home, '--source', '25', READER, target]
    subprocess.run(command, env=environment(home, java), cwd=home, stdin=subprocess.DEVNULL, check=True, timeout=120)
    require(digest(modules) == before and digest(READER) == reader, 'module input changed')
    return dict(reader=reader, modules=before, **parse_types(target.read_text(encoding='ascii').splitlines()))


def resolve(java, home, product):
    jar = product / 'gradle/wrapper/gradle-wrapper.jar'
    command = [java / 'bin' / ('java.exe' if os.name == 'nt' else 'java'), '-Duser.home=' + str(home),
               '-classpath', jar, 'org.gradle.wrapper.GradleWrapperMain',
               '--no-daemon', '--no-build-cache', '--no-configuration-cache', '--no-scan', '--console=plain',
               '--max-workers=2', '--init-script', GUARD, '--init-script', INIT, 'listProviderInputs']
    subprocess.run(command, env=environment(home, java), cwd=product, stdin=subprocess.DEVNULL,
                   check=True, timeout=1200)
    return json.loads((home / 'paths.json').read_bytes())


def files(profile, home, product):
    require(set(profile['scopes']) == set(SCOPES) and profile['version'] == '9.9.4' and
            profile['java'] == '25.0.5', 'different dependency resolution')
    distribution = Path(profile['home']).resolve(strict=True)
    require(distribution.is_relative_to(home) and distribution.name == 'gradle-9.9.4',
            'unexpected Gradle distribution')
    records = {}
    completed = {}
    scopes = {}

    def inspect(path):
        resolved = path.resolve(strict=True)
        require(resolved.is_relative_to(home) or resolved.is_relative_to(product), 'external input')
        if resolved not in completed:
            require(stat.S_ISREG(path.lstat().st_mode) and path.suffix == '.jar' and
                    path.stat().st_size <= 160 * 1024 * 1024, 'unexpected build input')
            key = digest(path)
            if key not in records:
                records[key] = inventory(path)
            require(digest(path) == key, 'changed build input')
            completed[resolved] = key
        return dict(file=path.name, sha256=completed[resolved])

    for scope, entries in profile['scopes'].items():
        require(scope == 'processor' or entries, 'empty ' + scope + ' class path')
        scopes[scope] = [inspect(Path(path)) for path in entries]
    for scope, path in [('distribution', distribution / 'lib'),
                        ('resolved', home / 'gradle/caches/modules-2/files-2.1'),
                        ('generated', home / 'gradle/caches/fabric-loom/minecraftMaven')]:
        scopes[scope] = [inspect(f) for f in sorted(path.rglob('*.jar'))]
        require(scopes[scope], 'missing ' + scope + ' archives')
    return dict(scopes=scopes, archives=records, java=profile['java'], gradle=profile['version'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    start = now()
    product = (ROOT / 'source').resolve(strict=True)
    source = os.environ['INPUT_SOURCE']
    initial = preflight(product, source, args.group)
    with TemporaryDirectory(prefix='origins-') as path:
        home = Path(path).resolve()
        java = Path(os.environ['JAVA_HOME']).resolve(strict=True)
        jdk = jdk_types(java, home)
        profile = resolve(java, home, product)
        results = files(profile, home, product)
        results['compilation'] = compare_sources.compare(
            home, java, product, args.group, profile, results, git, environment, digest)
        require(jdk['modules'] == digest(java / 'lib/modules') and jdk['reader'] == digest(READER),
                'module evidence changed')
    require(not git(product, 'diff', 'HEAD', '--name-only'), 'product changed during resolution')
    doc = dict(schema=1, source=source, selection=initial, system=os.environ['RUNNER_OS'],
               run=os.environ['GITHUB_RUN_ID'], attempt=os.environ['GITHUB_RUN_ATTEMPT'],
               event=os.environ['GITHUB_EVENT_NAME'], started=start, completed=now(), jdk=jdk, **results,
               game_started=False, runtime_observed=False, security_accepted=False, authorizes_release=False)
    with args.output.open('x', encoding='ascii') as stream:
        json.dump(doc, stream, sort_keys=True, separators=(',', ':'))
        stream.write('\n')


if __name__ == '__main__':
    main()
