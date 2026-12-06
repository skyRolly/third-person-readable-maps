"""Local verification I/O with explicit Git repository and publication bounds."""
import os
from pathlib import Path
import tempfile


REPOSITORY_VARIABLES = frozenset({
    'GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE',
    'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES',
    'GIT_GRAFT_FILE', 'GIT_SHALLOW_FILE', 'GIT_NAMESPACE', 'GIT_PREFIX',
    'GIT_IMPLICIT_WORK_TREE', 'GIT_QUARANTINE_PATH', 'GIT_CEILING_DIRECTORIES',
    'GIT_CONFIG', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_COUNT', 'GIT_REPLACE_REF_BASE',
})


def git_environment(*, allow_fetch=False):
    """Keep -C authoritative and prevent an inspection from fetching objects."""
    env = {key: value for key, value in os.environ.items()
           if key not in REPOSITORY_VARIABLES and
           not key.startswith(('GIT_CONFIG_KEY_', 'GIT_CONFIG_VALUE_'))}
    env['GIT_NO_LAZY_FETCH'] = '1'
    env['GIT_OPTIONAL_LOCKS'] = '0'
    # Exact commit inspections must read their real objects, including callers
    # that invoke Git without a separate --no-replace-objects command flag.
    env['GIT_NO_REPLACE_OBJECTS'] = '1'
    if not allow_fetch:
        # This is also a no-transport backstop on older Git versions.
        env['GIT_ALLOW_PROTOCOL'] = ''
    return env


def publish_new(path, data):
    """Publish a fully written local file atomically without replacing a name."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='wb', prefix='.' + path.name + '.',
                                         suffix='.tmp', dir=path.parent,
                                         delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # A same-directory hard link is atomic and fails if the destination
        # exists. Unlike replace(), it cannot overwrite an existing record.
        os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
