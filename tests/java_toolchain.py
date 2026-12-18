"""Resolve fixture tools from JAVA_HOME, or PATH when it is unset."""
import os
from pathlib import Path
import shutil


def which(name, *, home=None):
    if name not in ('java', 'javac'):
        raise ValueError('unsupported JDK tool: ' + name)
    explicit = os.environ.get('MIXIN_FIXTURE_JAVAC') if name == 'javac' and home is None else None
    if explicit:
        executable = Path(explicit)
        if not executable.is_absolute() or not executable.is_file() or not os.access(executable, os.X_OK):
            raise FileNotFoundError('MIXIN_FIXTURE_JAVAC is not an executable absolute path')
        return str(executable)
    home = os.environ.get('JAVA_HOME') if home is None else home
    if home:
        executable = Path(home) / 'bin' / (name + ('.exe' if os.name == 'nt' else ''))
        if not executable.is_file() or not os.access(executable, os.X_OK):
            raise FileNotFoundError('JAVA_HOME does not provide ' + name + ': ' + str(executable))
        return str(executable.absolute())
    found = shutil.which(name)
    return str(Path(found).absolute()) if found is not None else None
