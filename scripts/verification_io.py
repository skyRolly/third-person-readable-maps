"""Local verification I/O with explicit Git repository and publication bounds."""
import json
import os
from pathlib import Path
import sys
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
    """Publish without replacing a name, retaining unconfirmed staging names.

    A successful hard link is the publication commit point. Portable pathname
    APIs cannot conditionally unlink only the file created by this invocation;
    an identity check followed by unlink still races a replacement. Retain the
    staging name on success and failure instead of deleting an unproved name.
    The retained name is not authority to delete or reuse its current content.
    This result does not claim crash-durable directory metadata or cleanup.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    phase = 'create'
    status = {'state': 'not_committed', 'path': str(path),
              'staging_path': None, 'staging_cleanup_confirmed': False,
              'staging_policy': 'retain_name_without_pathname_unlink'}
    try:
        stream = tempfile.NamedTemporaryFile(mode='wb', prefix='.' + path.name + '.',
                                             suffix='.tmp', dir=path.parent, delete=False)
        temporary = Path(stream.name)
        status['staging_path'] = str(temporary)
        try:
            phase = 'write'
            stream.write(data)
            phase = 'flush'
            stream.flush()
            phase = 'fsync'
            os.fsync(stream.fileno())
        except BaseException as primary:
            try:
                stream.close()
            except BaseException as close_error:
                # Preserve the first write/flush/fsync error even when closing
                # the original stream also fails. Never publish after either.
                primary.verification_close_error = close_error
                status['secondary_close_error'] = type(close_error).__name__ + ': ' + str(close_error)
            raise
        phase = 'close'
        stream.close()
        # A same-directory hard link is atomic and fails if the destination
        # exists. Unlike replace(), it cannot overwrite an existing record.
        phase = 'link'
        os.link(temporary, path)
    except BaseException as exc:
        if phase == 'link':
            # An error does not prove that an initiated link had no effect.
            # Preserve any final name and never authorize an automatic retry.
            status['state'] = 'unknown'
        status['phase'] = phase
        exc.verification_publication = status
        raise
    status.update(state='committed', phase='link_confirmed')
    return status


def report_publication(status):
    """Report retained staging separately from copyable reference JSON.

    A secondary diagnostic stream failure must not replace the publication
    result or its original error. The caller still reports its normal digest
    or primary failure through its existing interface.
    """
    try:
        print('Verification publication status: ' + json.dumps(status, sort_keys=True),
              file=sys.stderr)
    except Exception:
        return False
    return True
