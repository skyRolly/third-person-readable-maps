"""Launch the checked Gradle Wrapper without reparsing Windows arguments.

The caller must verify the wrapper before executing the returned command. On
Windows the checked wrapper JAR is the launcher; parsed Gradle arguments never
round-trip through cmd.exe. JAVA_OPTS/GRADLE_OPTS use native Windows argument
quoting (double quotes and backslash-before-quote rules), not shell expansion.
Unclosed quotes, control characters and argument-file indirection are refused.
"""
import os
from pathlib import Path


def windows_jvm_options(value):
    """Parse the supported native Windows argv subset for JVM option strings."""
    if not isinstance(value, str) or len(value) > 32767:
        raise ValueError('unsupported JVM option string')
    if any(ord(char) < 32 and char != '\t' for char in value) or '\x7f' in value:
        raise ValueError('control character in JVM options')
    arguments = []
    index = 0
    while index < len(value):
        while index < len(value) and value[index] in ' \t':
            index += 1
        if index == len(value):
            break
        token, quoted = [], False
        while index < len(value) and (quoted or value[index] not in ' \t'):
            if value[index] == '\\':
                start = index
                while index < len(value) and value[index] == '\\':
                    index += 1
                count = index - start
                if index < len(value) and value[index] == '"':
                    token.append('\\' * (count // 2))
                    if count % 2:
                        token.append('"')
                    elif quoted and index + 1 < len(value) and value[index + 1] == chr(34):
                        # Native Java treats a doubled quote inside quotes as
                        # literal even after an even backslash run.
                        token.append(chr(34))
                        index += 1
                    else:
                        quoted = not quoted
                    index += 1
                else:
                    token.append('\\' * count)
            elif value[index] == '"':
                if quoted and index + 1 < len(value) and value[index + 1] == '"':
                    token.append('"')
                    index += 2
                else:
                    quoted = not quoted
                    index += 1
            else:
                token.append(value[index])
                index += 1
        if quoted:
            raise ValueError('unclosed quote in JVM options')
        argument = ''.join(token)
        arguments.append(argument)
    # Tokenization and option roles are separate: supported module options can
    # have a non-option operand, while standalone operands select another main.
    operand_options = {'--add-opens', '--add-exports', '--add-reads', '--add-modules',
                       '--limit-modules', '--patch-module', '--module-path', '-p',
                       '--upgrade-module-path', '--enable-native-access',
                       '--illegal-native-access'}
    denied = {'--', '-jar', '-m', '--module', '--source', '-cp', '-classpath', '--class-path',
              '-version', '--version', '-help', '--help', '-h', '-?', '-X',
              '--help-extra', '--list-modules', '--describe-module', '-d',
              '--validate-modules', '--dry-run', '-fullversion', '--full-version', '-Xinternalversion',
              '-Xshare:dump', '-Xlog:help', '-XX:+PrintFlagsInitial'}
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        name, equal, operand = argument.partition('=')
        if not argument.startswith('-') or name in denied:
            raise ValueError('unsupported launcher argument in JVM options')
        if name in {'--illegal-access', '--illegal-native-access'} and (not equal or not operand):
            # The supported JVMs require attached values for these VM options.
            # Do not consume a main-class token as a launcher operand.
            raise ValueError('unsupported JVM option operand')
        if name in operand_options:
            if not equal:
                index += 1
                if index == len(arguments):
                    raise ValueError('missing JVM option operand')
                operand = arguments[index]
                if operand.startswith(('-', '@')):
                    raise ValueError('unsupported JVM option operand')
            # An attached operand is part of one launcher token: @ and - are
            # literal path characters, not argument-file or option prefixes.
            if not operand:
                raise ValueError('unsupported JVM option operand')
        index += 1
    return arguments


def _value(environment, name):
    # Windows environment variable names are case-insensitive, including when
    # a caller supplies an ordinary dict rather than os.environ.
    matches = [value for key, value in environment.items() if key.upper() == name]
    if len(matches) > 1:
        raise ValueError('duplicate environment variable: ' + name)
    return matches[0] if matches else ''


def windows_java(root, environment):
    home = _value(environment, 'JAVA_HOME')
    if home:
        if home.startswith('"') and home.endswith('"'):
            home = home[1:-1]
        if not home or '"' in home or any(ord(char) < 32 for char in home):
            raise ValueError('invalid JAVA_HOME')
        directory = Path(home)
        if not directory.is_absolute():
            directory = root / directory
        executable = directory / 'bin/java.exe'
        if not executable.is_file():
            raise FileNotFoundError('JAVA_HOME does not provide java.exe')
        return str(executable.absolute())
    # Resolve PATH before the supervisor changes cwd, and never select a .bat
    # or .cmd shim. Java itself is the only native launcher for the wrapper JAR.
    path = _value(environment, 'PATH')
    paths = []
    for entry in path.split(os.pathsep) if path else ():
        if len(entry) >= 2 and entry.startswith(chr(34)) and entry.endswith(chr(34)):
            entry = entry[1:-1]
        if chr(34) in entry or any(ord(char) < 32 for char in entry):
            raise ValueError('invalid quoted PATH entry')
        directory = Path(entry) if entry else root
        paths.append(str(directory if directory.is_absolute() else root / directory))
    for directory in paths:
        executable = Path(directory) / 'java.exe'
        if executable.is_file() and os.access(executable, os.X_OK):
            return str(executable.absolute())
    raise FileNotFoundError('JAVA_HOME is unset and PATH does not provide java.exe')


def gradle_command(root, arguments, environment, *, windows=None, posix_shell=False):
    root = Path(root).resolve()
    windows = os.name == 'nt' if windows is None else windows
    arguments = [str(argument) for argument in arguments]
    if not windows:
        launcher = ['sh', str(root / 'gradlew')] if posix_shell else [str(root / 'gradlew')]
        return launcher + arguments
    java = windows_java(root, environment)
    options = ['-Xmx64m', '-Xms64m']
    for name in ('JAVA_OPTS', 'GRADLE_OPTS'):
        options.extend(windows_jvm_options(_value(environment, name)))
    return [java, *options, '-Dorg.gradle.appname=gradlew', '-jar',
            str(root / 'gradle/wrapper/gradle-wrapper.jar'), *arguments]
