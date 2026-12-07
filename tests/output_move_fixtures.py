"""Explicit cooperative mover model for journal tests on non-Windows hosts.

This adapter does not attest a native source-namespace boundary. Actual Linux
refusal and actual Windows handle-bound moves have separate native controls.
"""

from contextlib import contextmanager, ExitStack
import os
from unittest import mock

import raw_output_move


@contextmanager
def synthetic_output_moves():
    with ExitStack() as patches:
        if os.name != 'nt':
            @contextmanager
            def retained(source, destination, expected_source, expected_root):
                if (raw_output_move.native_identity(source, directory=True) != expected_source
                        or raw_output_move.native_identity(destination.parent, directory=True) != expected_root):
                    raise raw_output_move.OutputMoveRefusal('synthetic mover source identity differs')
                yield lambda: raw_output_move._no_replace(source, destination)
            patches.enter_context(mock.patch.object(raw_output_move, 'require_source_bound_move'))
            patches.enter_context(mock.patch.object(raw_output_move, '_retained_source_move', retained))
        yield


def enable_synthetic_output_moves():
    """Keep the explicitly labeled model active for an isolated test process."""
    active = synthetic_output_moves()
    active.__enter__()
    return active
