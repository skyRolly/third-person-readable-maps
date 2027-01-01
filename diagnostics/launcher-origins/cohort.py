"""Link selected 26.3 Java APIs against one private replacement set, never the launcher."""
from io import BytesIO
import os
from pathlib import Path
import re
import subprocess
from zipfile import ZipFile

from observe import (HERE, LIBRARIES, central_bytes, decode, digest, download, execute, java_env,
                     library_path, now, pinned, require)

LOCK = '08f36970552e9ef8d0f87c7125436df81a0abbbed18ffc6d19cdde67f72f2943'
DLL = 'net/jpountz/util/windows/amd64/liblz4-java.dll'
DLL_HASH = '33862b76d0efdbfb757bb30eb9747c87d5dc550c041e06214a93c613aead2411'
SIGNER = 'bb76b209594a15aeb8810d0b77fa8b61a1b355f8add130127b55643490a7c6f3'
RESULT = '25 origins=12 providers=2 collections pure-java-lz4 embedded-channel'


def plan():
    return decode(pinned((HERE / 'cohort-26.3.json').read_bytes(), LOCK))


def validate_selection(rows, game, hashes):
    require(game['minecraft'] == '26.3' and game['component'] == 'java-runtime-epsilon' and
            game['jvm'][0] == '25', 'unexpected 26.3 runtime')
    originals = {r['original'] for r in rows}
    modules = {name.split(':')[1] for name in originals}
    require(len(rows) == len(originals) == len(modules) == 18 and
            sum('replacement' in r for r in rows) == 16, 'incomplete comparison')
    names = game['companion_archives'] + [m['name'] for m in game['markers']]
    relevant = [n for n in names if n.count(':') == 2 and n.split(':')[1] in modules]
    require(sorted(relevant) == sorted(originals), 'ambiguous or missing comparison inputs')
    for row in rows:
        key = row['original']
        require(hashes.get(key) == row['sha256'], 'different selected archive')
        require(row.get('replacement', key).split(':')[:-1] == key.split(':')[:2],
                'comparison changes module or adds classifier')


def replacement(row):
    name = row['replacement']
    size, expected = row['bytes'], row['replacement_sha256']
    if 'publisher_sha1' in row:
        data = download(LIBRARIES + library_path(name), size, row['publisher_sha1'])
        return pinned(data, expected)
    return central_bytes(name, {name: (size, expected)})


def windows_identity(work):
    # No DLL is loaded. Keep the argument and the shell program independent of the archive name.
    root = Path(os.environ['SystemRoot']) / 'System32' / 'WindowsPowerShell' / 'v1.0'
    tool = root / 'powershell.exe'
    require(tool.is_absolute() and tool.is_file(), 'Windows PowerShell unavailable')
    env = java_env(work)
    env['PSModulePath'] = str(root / 'Modules')
    script = r"""
$ErrorActionPreference = 'Stop'
$s = Get-AuthenticodeSignature -LiteralPath .\witness.dll
if ($s.Status -ne 'Valid' -or $s.SignatureType -ne 'Authenticode' -or !$s.TimeStamperCertificate) {
    throw ("Invalid timestamped signature: " + $s.Status + " " + $s.SignatureType)
}
$hash = [System.Security.Cryptography.SHA256]::Create()
foreach ($cert in @($s.SignerCertificate, $s.TimeStamperCertificate)) {
    [BitConverter]::ToString($hash.ComputeHash($cert.RawData)).Replace('-', '').ToLowerInvariant()
}
"""
    result = subprocess.run([str(tool), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script],
                            cwd=work, env=env, timeout=90, stdin=subprocess.DEVNULL, capture_output=True)
    require(result.returncode == 0, 'Windows signature check failed: ' +
            result.stderr.decode('ascii', 'replace')[:500])
    return result.stdout.decode('ascii').splitlines()


def check_member(archive, work):
    with ZipFile(BytesIO(archive)) as jar:
        require(jar.namelist().count(DLL) == 1 and jar.getinfo(DLL).file_size == 282056,
                'unexpected LZ4 member')
        data = pinned(jar.read(DLL), DLL_HASH)
    info = dict(member=DLL, sha256=DLL_HASH, loaded=False, windows_checked=False)
    if os.name == 'nt':
        work.mkdir()
        with (work / 'witness.dll').open('xb') as stream:
            stream.write(data)
        lines = windows_identity(work)
        require(len(lines) == 2 and lines[0] == SIGNER and re.fullmatch('[0-9a-f]{64}', lines[1]),
                'different Mojang signing certificate or missing timestamp')
        pinned((work / 'witness.dll').read_bytes(), DLL_HASH)
        info.update(windows_checked=True, signer=lines[0], timestamper=lines[1])
    return info


def compare(work, game, java, paths, hashes):
    started = now()
    rows = plan()
    validate_selection(rows, game, hashes)
    require(digest(java.read_bytes()) == game['java'], 'different launcher JVM')
    work.mkdir()
    for name in ('classes', 'original', 'sample'):
        (work / name).mkdir()
    jars, inputs, sample = [], {}, {}
    for row in rows:
        name = row['original']
        target = row.get('replacement', name)
        jar = name.split(':')[1] + '.jar'
        jars.append(jar)
        data = pinned(paths[name].read_bytes(), row['sha256'])
        (work / 'original' / jar).write_bytes(data)
        inputs[name] = digest(data)
        trial = replacement(row) if 'replacement' in row else data
        if jar == 'lz4-java.jar':
            dll = check_member(trial, work / 'signature')
        (work / 'sample' / jar).write_bytes(trial)
        sample[target] = digest(trial)

    def path(folder):
        return os.pathsep.join(str(Path(folder) / jar) for jar in jars)

    control = (HERE / 'Cohort.java').read_bytes()
    (work / 'Cohort.java').write_bytes(control)
    compiler = Path(os.environ['JAVA_HOME']) / 'bin' / ('javac.exe' if os.name == 'nt' else 'javac')
    require(compiler.is_absolute() and compiler.is_file(), 'missing compiler')
    execute([compiler, '-proc:none', '-implicit:none', '--release', '25', '-encoding', 'US-ASCII',
             '-classpath', path('original'), '-d', 'classes', 'Cohort.java'], work)
    binary = (work / 'classes' / 'Cohort.class').read_bytes()
    require(binary[:8] == bytes.fromhex('cafebabe00000045'), 'expected Java 25 control')
    lines = execute([java, '-Xmx128m', '-XX:-UsePerfData', '-Djava.io.tmpdir=.', '-Duser.home=.',
                     '-Dio.netty.transport.noNative=true', '-Dio.netty.noUnsafe=true', '-cp',
                     'classes' + os.pathsep + path('sample'), 'Cohort'], work)
    require(lines == [RESULT], 'unexpected 26.3 comparison output')
    return dict(started=started, completed=now(), minecraft='26.3', product=game['product'],
                audit=game['audit'], java=game['java'], jvm=game['jvm'], pins=LOCK, control=digest(control),
                compiled=digest(binary), compile_inputs=inputs, sample=sample, result=lines[0], lz4=dll,
                native_transport=False, installed=False, game_started=False, mod_loaded=False,
                production_observation=False, risk_accepted=False, authorizes_release=False)
