"""Resolve local build inputs before output changes and capture private sources."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import shlex
import subprocess

STATE_NAME = '.local-validation'
PROTECTED_ROOTS = {'src', 'scripts', 'tests', 'gradle', 'buildSrc', '.github',
                   'docs', 'release', '.git', 'build', STATE_NAME}
USER_HOME_INPUTS = ('gradle.properties', 'init.gradle', 'init.gradle.kts', 'init.d')


def tool_environment(root, environment):
    """Preserve tool selection when validation changes to a private directory."""
    result = dict(environment)
    for name, value in environment.items():
        upper = name.upper()
        if value and (upper in ('JAVA_HOME', 'JAVA8_HOME', 'MIXIN_RUNTIME_JAVA_HOME', 'MIXIN_FIXTURE_JAVAC') or
                      re.fullmatch(r'(?:MIXIN_JAVA_[0-9]+_HOME|JAVA_HOME_[0-9]+_X64)', upper)):
            if os.name == 'nt' and upper == 'JAVA_HOME':
                if value.startswith('"') and value.endswith('"'):
                    value = value[1:-1]
                if not value or '"' in value or any(ord(character) < 32 for character in value):
                    raise ValueError('JAVA_HOME has unsupported quoting')
            path = Path(value).expanduser()
            result[name] = str(path if path.is_absolute() else root / path)
        elif upper == 'PATH' and value:
            # Keep a wholly empty PATH empty; an empty entry in a nonempty PATH
            # still denotes the original working directory. Keep shim names.
            entries = [str(Path(part) if Path(part).is_absolute() else root / (part or '.'))
                       for part in value.split(os.pathsep)]
            if any(os.pathsep in entry for entry in entries):
                raise ValueError('relative PATH entries cannot be rebound through a path-list separator; '
                                 'use absolute PATH entries and explicit Java homes')
            result[name] = os.pathsep.join(entries)
    return result


def absolute_path(value, root):
    path = Path(value).expanduser()
    path = path if path.is_absolute() else root / path
    # Do not silently let an in-checkout symlink change the exclusion boundary.
    lexical = Path(os.path.abspath(path))
    if lexical.is_relative_to(root):
        cursor = root
        for part in lexical.relative_to(root).parts:
            cursor /= part
            if cursor.is_symlink():
                raise ValueError('generated cache path must not traverse a source symlink')
    return lexical.resolve()


def tracked_inputs(root, environment):
    if (root / '.git').is_symlink():
        raise ValueError('Git administration marker must not be a symlink')
    if not (root / '.git').exists():
        return set()
    env = {key: value for key, value in environment.items() if not key.upper().startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
               GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1')
    result = subprocess.run(['git', '-C', str(root), 'ls-files', '--cached', '-z'],
                            env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=30)
    return {root / os.fsdecode(name) for name in result.stdout.split(b'\0') if name}


def path_options(arguments):
    """Read supported directory forms; reject source-switching/task exclusions."""
    values = {'user': None, 'project': None, 'forwarded': []}
    index = 0
    while index < len(arguments):
        start = index
        arg = arguments[index]
        if arg == '--':
            raise ValueError('the local build helper does not accept a Gradle option separator')
        name, separator, attached = arg.partition('=')
        long_name = '--' + name.lstrip('-') if name.startswith('-') else name
        forbidden = ('--project-dir', '--settings-file', '--build-file', '--include-build')
        if (any(long_name == option or (len(long_name) > 2 and option.startswith(long_name))
                for option in forbidden) or name in ('--p', '--b', '--c') or
                arg.startswith(('-p', '-b', '-c')) and not arg.startswith('--')):
            raise ValueError('Gradle arguments must not switch the selected source checkout')
        target = None
        if long_name in ('--gradle-user-home', '--project-cache-dir') or name == '--g':
            target = 'project' if long_name == '--project-cache-dir' else 'user'
            if not separator:
                index += 1
                if index == len(arguments):
                    raise ValueError('missing Gradle cache directory')
                attached = arguments[index]
        elif arg == '-g' or arg.startswith('-g') and not arg.startswith('--'):
            target = 'user'
            attached = arg[2:].removeprefix('=')
            if not attached:
                index += 1
                if index == len(arguments):
                    raise ValueError('missing Gradle user home')
                attached = arguments[index]
        elif arg.startswith('-Duser.dir='):
            raise ValueError('Gradle arguments must not switch the selected source checkout')
        elif arg.startswith('-Dgradle.user.home='):
            target, attached = 'user', arg.split('=', 1)[1]
        elif arg.startswith('-Dorg.gradle.projectcachedir='):
            target, attached = 'project', arg.split('=', 1)[1]
        elif name in ('-D', '--D') or long_name == '--system-prop':
            if not separator:
                index += 1
                if index == len(arguments):
                    raise ValueError('missing Gradle system property')
                attached = arguments[index]
            property_name, equal, property_value = attached.partition('=')
            if property_name == 'user.dir':
                raise ValueError('Gradle arguments must not switch the selected source checkout')
            if equal and property_name in ('gradle.user.home', 'org.gradle.projectcachedir'):
                target = 'user' if property_name == 'gradle.user.home' else 'project'
                attached = property_value
        elif name.startswith('-') and len(long_name) > 2 and any(
                option.startswith(long_name) for option in ('--gradle-user-home', '--project-cache-dir', '--system-prop')):
            raise ValueError('spell cache and system-property options in full for local validation')
        if target:
            if not attached:
                raise ValueError('empty Gradle cache directory')
            values[target] = attached
        else:
            values['forwarded'].extend(arguments[start:index + 1])
        index += 1
    return values


def validate_arguments(arguments, validate):
    paths = path_options(arguments)
    if validate:
        for arg in arguments:
            name = arg.split('=', 1)[0]
            long_name = '--' + name.lstrip('-') if name.startswith('-') else name
            if (arg.startswith('-x') and not arg.startswith('--') or name == '--x'
                    or len(long_name) > 2 and '--exclude-task'.startswith(long_name)):
                raise ValueError('full validation cannot exclude Gradle tasks')
            if (arg.startswith('-I') or name == '--I' or len(long_name) > 2
                    and '--init-script'.startswith(long_name)):
                raise ValueError('full validation does not accept external initialization scripts')
    return paths


def cache_policy(root, arguments, environment):
    from gradle_launcher import windows_jvm_options
    for name in ('JAVA_OPTS', 'GRADLE_OPTS'):
        value = environment.get(name, '')
        parsed = windows_jvm_options(value) if os.name == 'nt' else shlex.split(value)
        if any(option.split('=', 1)[0] in ('-Duser.dir', '-Dgradle.user.home', '-Dorg.gradle.projectcachedir')
               for option in parsed):
            raise ValueError('declare validation cache paths through explicit Gradle options, not JVM options')
    options = path_options(arguments)
    user = options['user'] or environment.get('GRADLE_USER_HOME')
    if user is None:
        user = str(Path.home() / '.gradle')
    user = absolute_path(user, root)
    project = absolute_path(options['project'] or '.gradle', root)
    fixture_value = environment.get('MIXIN_RUNTIME_ARTIFACT_DIR')
    if not fixture_value:
        cache = environment.get('LOCALAPPDATA') if os.name == 'nt' else environment.get('XDG_CACHE_HOME')
        fixture_value = str((Path(cache) if cache else Path.home() / '.cache') /
                            'third-person-readable-maps' / 'mixin-fixtures')
    fixture = absolute_path(fixture_value, root)
    tracked = tracked_inputs(root, environment)
    excluded = []
    for kind, path in (('Gradle user home', user), ('Gradle project cache', project),
                       ('default project cache', root / '.gradle'), ('Mixin fixture cache', fixture)):
        if path == root or root.is_relative_to(path):
            raise ValueError(kind + ' must not contain the source checkout')
        if path.is_relative_to(root):
            relative = path.relative_to(root)
            if relative.parts[0] in PROTECTED_ROOTS or any(p == path or p.is_relative_to(path) for p in tracked):
                raise ValueError(kind + ' overlaps tracked or protected source inputs')
            if path.exists() and not path.is_dir():
                raise ValueError(kind + ' is not a directory')
            # A dedicated generated cache must not conceal Gradle input files.
            if any((path / name).exists() for name in USER_HOME_INPUTS):
                raise ValueError(kind + ' contains build configuration; choose a dedicated generated cache')
            excluded.append(relative.as_posix())
    return {'excluded': sorted(set(excluded)), 'gradle_user_home': str(user),
            'forwarded_arguments': options['forwarded'],
            'project_cache': str(project), 'fixture_cache': str(fixture)}


def source_identity(root, excluded=()):
    root = Path(root).resolve()
    ignored = {root / path for path in excluded}
    ignored.update(root / name for name in ('.git', '.gradle', 'build', STATE_NAME))
    files = {}
    modes = {}
    def fail(error):
        raise error
    for directory, folders, names in os.walk(root, followlinks=False, onerror=fail):
        folders[:] = sorted(name for name in folders if name != '__pycache__' and Path(directory) / name not in ignored)
        names = sorted(name for name in names if Path(directory) / name not in ignored)
        for name in folders + sorted(names):
            path = Path(directory) / name
            if path.is_symlink():
                raise ValueError('source identity does not follow symlinks: ' + str(path.relative_to(root)))
        for name in sorted(names):
            path = Path(directory) / name
            if not path.is_file():
                raise ValueError('source identity requires regular files')
            relative = path.relative_to(root).as_posix()
            files[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
            modes[relative] = bool(path.stat().st_mode & 0o111)
    encoded = json.dumps({'files': files, 'executable': modes}, sort_keys=True, separators=(',', ':')).encode()
    return {'files_sha256': files, 'executable': modes, 'manifest_sha256': hashlib.sha256(encoded).hexdigest()}


def capture_sources(root, destination, policy):
    source = source_identity(root, policy['excluded'])
    destination.mkdir()
    for relative, digest in source['files_sha256'].items():
        original, copied = root / relative, destination / relative
        copied.parent.mkdir(parents=True, exist_ok=True)
        # Copy bytes, never a hardlink into the live checkout.
        shutil.copy2(original, copied, follow_symlinks=False)
        if copied.is_symlink() or hashlib.sha256(copied.read_bytes()).hexdigest() != digest:
            raise RuntimeError('source changed while capturing the private build workspace')
    if source_identity(root, policy['excluded']) != source or source_identity(destination) != source:
        raise RuntimeError('source changed while capturing the private build workspace')
    return source


def receipt_arguments(arguments):
    """Persist option names only: caller-controlled values can contain credentials."""
    return [arg.split('=', 1)[0] + '=<redacted>' if '=' in arg else
            arg if arg.startswith('--') or arg in ('-m', '-v', '-h', '-?') else '<redacted>'
            for arg in arguments]
