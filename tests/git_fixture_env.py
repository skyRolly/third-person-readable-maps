"""Keep temporary Git fixtures independent of an inherited repository."""
import os
from unittest.mock import patch


REPOSITORY_VARIABLES = frozenset({
    'GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE',
    'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES',
    'GIT_GRAFT_FILE', 'GIT_SHALLOW_FILE', 'GIT_NAMESPACE', 'GIT_PREFIX',
    'GIT_IMPLICIT_WORK_TREE', 'GIT_QUARANTINE_PATH', 'GIT_CEILING_DIRECTORIES',
    'GIT_CONFIG', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_COUNT', 'GIT_REPLACE_REF_BASE',
})


def clean_environment():
    return {key: value for key, value in os.environ.items()
            if key not in REPOSITORY_VARIABLES and
            not key.startswith(('GIT_CONFIG_KEY_', 'GIT_CONFIG_VALUE_'))}


def isolate(test_case):
    """Also cover production helpers and nested CLI processes spawned by a test."""
    environment = patch.dict(os.environ, clean_environment(), clear=True)
    environment.start()
    test_case.addCleanup(environment.stop)
