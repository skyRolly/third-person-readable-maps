"""Explicit cooperative namespace model for journal tests on every host.

This adapter does not attest native identity or membership exclusion. Actual
host refusal and Windows handle-bound primitives have separate controls.
"""

from contextlib import contextmanager, ExitStack
import os
import sys
from unittest import mock

import raw_output_move


@contextmanager
def synthetic_output_moves(*, legacy_ordinary=False):
    with ExitStack() as patches:
        if legacy_ordinary:
            # Exercise historical cooperative move/recovery records only.
            # Production ordinary dispatch always uses the private path.
            local_build = sys.modules.get('local_build')
            if local_build is not None:
                patches.enter_context(mock.patch.object(local_build, 'private_build_mode',
                                                       side_effect=lambda candidate, validate, preview: candidate))
        @contextmanager
        def identity(path, *, directory):
            info = path.lstat()
            raw_output_move.require(raw_output_move._plain(info, directory),
                                    'synthetic identity requires a plain object')
            yield {'kind': 'synthetic-file-identity-v1', 'device': info.st_dev, 'inode': info.st_ino}
        @contextmanager
        def retained(source, destination, expected_source, expected_root):
            if (raw_output_move.native_identity(source, directory=True) != expected_source
                    or raw_output_move.native_identity(destination.parent, directory=True) != expected_root):
                raise raw_output_move.OutputMoveRefusal('synthetic mover source identity differs')
            yield lambda: raw_output_move._no_replace(source, destination)
        patches.enter_context(mock.patch.object(raw_output_move, 'require_certified_namespace_move'))
        patches.enter_context(mock.patch.object(raw_output_move, 'require_source_bound_move'))
        patches.enter_context(mock.patch.object(raw_output_move, '_native_identity', identity))
        patches.enter_context(mock.patch.object(raw_output_move, '_retained_source_move', retained))
        yield


def enable_synthetic_output_moves():
    """Keep the explicitly labeled model active for an isolated test process."""
    active = synthetic_output_moves(legacy_ordinary=True)
    active.__enter__()
    return active
