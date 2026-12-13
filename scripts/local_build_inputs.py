"""Resolve local build inputs before output changes and capture private sources."""
import hashlib
from collections import deque
import json
import os
from pathlib import Path
import re
import shutil
import shlex
import subprocess
import stat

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
            parts = value.split(os.pathsep)
            if os.name == 'nt':
                parts = [part[1:-1] if len(part) >= 2 and part.startswith(chr(34)) and part.endswith(chr(34)) else part
                         for part in parts]
                if any(chr(34) in part for part in parts):
                    raise ValueError('PATH has unsupported quoting')
            entries = [str(Path(part) if Path(part).is_absolute() else root / (part or '.')) for part in parts]
            if any(os.pathsep in entry for entry in entries):
                raise ValueError('relative PATH entries cannot be rebound through a path-list separator; '
                                 'use absolute PATH entries and explicit Java homes')
            result[name] = os.pathsep.join(entries)
    return result


def is_link_or_junction(path):
    """Reject link-like source traversal, including Windows directory junctions."""
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))


def absolute_path(value, root):
    path = Path(value).expanduser()
    path = path if path.is_absolute() else root / path
    # Do not silently let an in-checkout symlink change the exclusion boundary.
    lexical = Path(os.path.abspath(path))
    if lexical.is_relative_to(root):
        cursor = root
        for part in lexical.relative_to(root).parts:
            cursor /= part
            if is_link_or_junction(cursor):
                raise ValueError('generated cache path must not traverse a source symlink or junction')
    return lexical.resolve()


def tracked_inputs(root, environment):
    if is_link_or_junction(root / '.git'):
        raise ValueError('Git administration marker must not be a symlink')
    if not (root / '.git').exists():
        return set()
    env = {key: value for key, value in environment.items() if not key.upper().startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
               GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1')
    normalized = tool_environment(root, env)
    search_path = next((value for key, value in normalized.items() if key.upper() == 'PATH'), None)
    if search_path is None:
        search_path = tool_environment(root, {'PATH': os.defpath})['PATH']
    if os.name == 'nt':
        # shutil.which may prepend the process working directory on Windows,
        # which is not necessarily the checkout whose PATH was normalized.
        candidates = (Path(entry) / 'git.exe' for entry in search_path.split(os.pathsep) if entry)
        git = next((str(path) for path in candidates if path.is_file() and os.access(path, os.X_OK)), None)
    else:
        git = shutil.which('git', path=search_path)
    if not git:
        raise FileNotFoundError('Git executable is unavailable')
    result = subprocess.run([str(Path(git).absolute()), '-C', str(root), 'ls-files', '--cached', '-z'],
                            env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=30)
    return {root / os.fsdecode(name) for name in result.stdout.split(b'\0') if name}


# Gradle global options with operands. Keeping role parsing shared makes source
# selection, receipt redaction and preview detection agree on token boundaries.
VALUE_OPTIONS = {
    'gradle-user-home': 'g', 'project-cache-dir': '', 'system-prop': 'D',
    'project-prop': 'P', 'project-dir': 'p', 'settings-file': 'c',
    'build-file': 'b', 'include-build': '', 'exclude-task': 'x', 'init-script': 'I',
    'console': '', 'warning-mode': '', 'max-workers': '', 'priority': '',
    'dependency-verification': 'F', 'write-verification-metadata': 'M',
    'update-locks': '', 'configuration-cache-problems': '',
    'dependency': '', 'configuration': '', 'task': '', 'tests': '',
    'args': '', 'property': '', 'group': '', 'java-version': '',
}
FLAG_OPTIONS = {
    'dry-run': 'm', 'task-graph': '', 'help': 'h?', 'version': 'v',
    'quiet': 'q', 'warn': 'w', 'info': 'i', 'debug': 'd', 'stacktrace': 's',
    'full-stacktrace': 'S', 'show-version': 'V', 'continuous': 't',
    'offline': '', 'no-daemon': '', 'daemon': '', 'status': '', 'stop': '',
    'foreground': '', 'rerun-tasks': '', 'continue': '', 'no-continue': '',
    'build-cache': '', 'no-build-cache': '', 'configuration-cache': '',
    'no-configuration-cache': '', 'parallel': '', 'no-parallel': '',
    'configure-on-demand': '', 'no-configure-on-demand': '', 'scan': '',
    'no-scan': '', 'profile': '', 'watch-fs': '', 'no-watch-fs': '',
    'refresh-dependencies': 'U', 'refresh-keys': '', 'write-locks': '',
    'export-keys': '', 'no-rebuild': 'a', 'no-search-upward': 'u',
    'isolated-projects': '', 'no-isolated-projects': '',
}
PREVIEW_NAMES = {'dry-run', 'task-graph', 'help', 'version', 'status', 'stop'}
TASK_VALUE_OPTIONS = {'dependency', 'configuration', 'task', 'tests', 'args',
                      'property', 'group', 'java-version'}
SOURCE_OPTIONS = {'project-dir', 'settings-file', 'build-file', 'include-build'}


def argument_records(arguments, *, strict=True):
    """Parse supported option roles without interpreting task/property values.

    Unambiguous preview abbreviations are a helper convenience and are expanded
    before execution; Gradle itself need not recognize these abbreviations.
    Unrecognized option names are forwarded, but never retained in receipts.
    """
    aliases = {alias: name for name, names in {**VALUE_OPTIONS, **FLAG_OPTIONS}.items()
               for alias in names}
    known = set(VALUE_OPTIONS) | set(FLAG_OPTIONS)
    records = []
    pending = deque(arguments)
    while pending:
        original = pending.popleft()
        consumed = [original]
        name, equal, value = original.partition('=')
        canonical = None
        normalized = [original]
        option = original.startswith('-') and original != '-'
        attached = bool(equal)
        if original == '--':
            if strict:
                raise ValueError('the local build helper does not accept a Gradle option separator')
            remaining = [original, *pending]
            records.append({'name': None, 'value': None, 'tokens': remaining,
                            'normalized': remaining, 'attached': False})
            break
        if option:
            stripped = name.lstrip('-')
            if stripped in known and (original.startswith('--') or stripped not in TASK_VALUE_OPTIONS):
                canonical = stripped
                # The helper accepts some historical single-dash long forms.
                # Canonicalize them so Gradle cannot reinterpret them as an
                # attached operand of -p, -g or another short option.
                if not original.startswith('--'):
                    normalized = ['--' + stripped + ('=' + value if equal else '')]
            elif stripped in aliases:
                canonical = aliases[stripped]
            elif original.startswith('-') and not original.startswith('--') and original[1:2] in aliases and aliases[original[1]] in VALUE_OPTIONS:
                canonical = aliases[original[1]]
                value, attached = original[2:].removeprefix('='), len(original) > 2
            elif not original.startswith('--') and len(original) > 2 and original[1:2] in aliases:
                expanded = []
                for position, character in enumerate(original[1:], 1):
                    if character not in aliases:
                        if strict:
                            raise ValueError('unsupported grouped Gradle short options')
                        expanded = []
                        break
                    if aliases[character] in VALUE_OPTIONS:
                        expanded.append('-' + original[position:])
                        break
                    expanded.append('-' + character)
                if expanded:
                    # Expand only a token already known to occupy an option
                    # position. Values of -P/-D/cache options are never split.
                    pending.extendleft(reversed(expanded))
                    continue
            else:
                # Never confuse ordinary one-letter short flags with long
                # abbreviations. Refuse ambiguous source/cache selectors.
                matches = {candidate for candidate in known if candidate.startswith(stripped)} if len(name) > 2 else set()
                sensitive = SOURCE_OPTIONS | {'gradle-user-home', 'project-cache-dir', 'system-prop', 'exclude-task', 'init-script'}
                if matches & sensitive:
                    if strict:
                        raise ValueError('spell source, cache and validation options in full')
                elif matches & PREVIEW_NAMES:
                    if len(matches) != 1:
                        if strict:
                            raise ValueError('ambiguous preview option')
                    else:
                        canonical = next(iter(matches))
        if canonical in VALUE_OPTIONS:
            if not attached:
                if not pending:
                    if strict:
                        raise ValueError('missing Gradle option value')
                    value = None
                else:
                    value = pending.popleft()
                    consumed.append(value)
                    if strict and len(value) > 1 and value.startswith('-'):
                        raise ValueError('missing Gradle option value; use an attached value for a leading dash')
            normalized += consumed[1:]
        elif canonical in FLAG_OPTIONS:
            if attached and strict:
                raise ValueError('Gradle flag does not accept a value')
            value = None
            if canonical in PREVIEW_NAMES and not (name == '--' + canonical or
                    len(name) == 2 and name[0] == '-' and name[1] in FLAG_OPTIONS[canonical]):
                normalized = ['--' + canonical]
        records.append({'name': canonical, 'value': value if canonical in VALUE_OPTIONS else None,
                        'tokens': consumed, 'normalized': normalized,
                        'attached': attached})
    return records


def preview_arguments(arguments):
    """Return executable preview arguments, or None for an ordinary build."""
    records = argument_records(list(arguments))
    if any(record['name'] in PREVIEW_NAMES for record in records):
        return [token for record in records for token in record['normalized']]
    return None


def normalized_arguments(arguments):
    """Preserve every operand while forwarding the grammar already validated."""
    return [token for record in argument_records(list(arguments)) for token in record['normalized']]


def path_options(arguments):
    """Resolve cache selectors using Gradle precedence; preserve other roles."""
    values = {'user': None, 'project': None, 'forwarded': []}
    properties = {}
    for record in argument_records(list(arguments)):
        name, value = record['name'], record['value']
        if name in SOURCE_OPTIONS:
            raise ValueError('Gradle arguments must not switch the selected source checkout')
        target = None
        if name in ('gradle-user-home', 'project-cache-dir'):
            target = 'user' if name == 'gradle-user-home' else 'project'
        elif name == 'system-prop':
            prop, equal, prop_value = value.partition('=')
            if prop == 'user.dir':
                raise ValueError('Gradle arguments must not switch the selected source checkout')
            if equal and prop in ('gradle.user.home', 'org.gradle.projectcachedir'):
                target = 'user' if prop == 'gradle.user.home' else 'project'
                if not prop_value:
                    raise ValueError('empty Gradle cache directory')
                properties[target] = prop_value
                continue
        if target:
            if not value:
                raise ValueError('empty Gradle cache directory')
            values[target] = value
        else:
            values['forwarded'].extend(record['normalized'])
    for target, value in properties.items():
        # Gradle's explicit CLI directory options override its system properties,
        # irrespective of the order in which those selectors appeared.
        if values[target] is None:
            values[target] = value
    return values


def validate_arguments(arguments, validate):
    paths = path_options(arguments)
    records = argument_records(list(arguments))
    if any(record['name'] in ('daemon', 'foreground') for record in records):
        raise ValueError('supervised builds and previews cannot start or reuse a Gradle daemon')
    if any(record['name'] in PREVIEW_NAMES for record in records) and any(
            record['name'] == 'profile' for record in records):
        raise ValueError('preview profiling would modify existing build reports')
    if validate:
        for record in records:
            if record['name'] == 'exclude-task':
                raise ValueError('full validation cannot exclude Gradle tasks')
            if record['name'] == 'init-script':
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
            if os.path.normcase(relative.parts[0]) in {os.path.normcase(name) for name in PROTECTED_ROOTS} or any(p == path or p.is_relative_to(path) for p in tracked):
                raise ValueError(kind + ' overlaps tracked or protected source inputs')
            if path.exists() and not path.is_dir():
                raise ValueError(kind + ' is not a directory')
            # A dedicated generated cache must not conceal Gradle input files.
            if any((path / name).exists() for name in USER_HOME_INPUTS):
                raise ValueError(kind + ' contains build configuration; choose a dedicated generated cache')
            excluded.append(relative.as_posix())
    return {'excluded': sorted(set(excluded)),
            'tracked_source': sorted(path.relative_to(root).as_posix() for path in tracked),
            'gradle_user_home': str(user),
            'forwarded_arguments': options['forwarded'],
            'project_cache': str(project), 'fixture_cache': str(fixture)}


def source_identity(root, excluded=(), tracked=()):
    """Hash product inputs, preserving tracked files in generated directories.

    Untracked run/IDE state and Python bytecode caches are generated content.
    Other untracked files remain source inputs. Explicit cache, output and state
    exclusions cannot hide tracked inputs; such a configuration is refused.
    """
    root = Path(root).resolve()
    tracked_paths = {root / relative for relative in tracked}
    ignored = {root / path for path in excluded}
    ignored.update(root / name for name in ('.git', '.gradle', 'build', STATE_NAME))
    if any(path == directory or path.is_relative_to(directory)
           for path in tracked_paths for directory in ignored):
        raise ValueError('generated directory overlaps tracked source inputs')
    files = {}
    modes = {}
    def fail(error):
        raise error
    def generated(path, directory):
        parts = tuple(os.path.normcase(part) for part in path.relative_to(root).parts)
        directory_parts = parts if directory else parts[:-1]
        return bool(directory_parts) and (directory_parts[0] in ('run', '.idea', '.vscode') or
                                          '__pycache__' in directory_parts)
    def retained(path, directory=False):
        if path in ignored:
            return False
        if not generated(path, directory):
            return True
        return path in tracked_paths or directory and any(p.is_relative_to(path) for p in tracked_paths)
    for directory, folders, names in os.walk(root, followlinks=False, onerror=fail):
        folders[:] = sorted(name for name in folders if retained(Path(directory) / name, directory=True))
        names = sorted(name for name in names if retained(Path(directory) / name))
        for name in folders + names:
            path = Path(directory) / name
            if is_link_or_junction(path):
                raise ValueError('source identity does not follow symlinks or junctions: ' + str(path.relative_to(root)))
        for name in names:
            path = Path(directory) / name
            if not path.is_file():
                raise ValueError('source identity requires regular files')
            relative = path.relative_to(root).as_posix()
            files[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
            modes[relative] = bool(path.stat().st_mode & 0o111)
    encoded = json.dumps({'files': files, 'executable': modes}, sort_keys=True, separators=(',', ':')).encode()
    return {'files_sha256': files, 'executable': modes, 'manifest_sha256': hashlib.sha256(encoded).hexdigest()}


def capture_sources(root, destination, policy):
    tracked = policy.get('tracked_source', ())
    source = source_identity(root, policy['excluded'], tracked)
    destination.mkdir()
    for relative, digest in source['files_sha256'].items():
        original, copied = root / relative, destination / relative
        copied.parent.mkdir(parents=True, exist_ok=True)
        # Copy bytes, never a hardlink into the live checkout.
        if is_link_or_junction(original):
            raise RuntimeError('source changed while capturing the private build workspace')
        shutil.copy2(original, copied, follow_symlinks=False)
        if is_link_or_junction(copied) or hashlib.sha256(copied.read_bytes()).hexdigest() != digest:
            raise RuntimeError('source changed while capturing the private build workspace')
    if source_identity(root, policy['excluded'], tracked) != source or source_identity(destination, tracked=tracked) != source:
        raise RuntimeError('source changed while capturing the private build workspace')
    return source


def receipt_arguments(arguments):
    """Persist recognized option names only, never option or task operands."""
    result = []
    for record in argument_records(list(arguments), strict=False):
        name = record['name']
        if name is None:
            result.extend('<redacted>' for token in record['tokens'])
        elif name in VALUE_OPTIONS:
            result.append('--' + name + ('=<redacted>' if record['attached'] else ''))
            if not record['attached'] and len(record['tokens']) > 1:
                result.append('<redacted>')
        else:
            result.append('--' + name)
    return result
