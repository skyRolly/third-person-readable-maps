"""Read and identify the exact bounded bytes used by a dependency audit.

An expected digest and byte length bind this read to an earlier observation.
They do not authenticate that observation's producer, isolate a same-account
writer, or identify bytes that a later artifact uploader opens independently.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat


MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_JSON_DEPTH = 128
SHA256 = re.compile(r'[0-9a-f]{64}')


class SnapshotInputError(ValueError):
    """Invalid input, with identity evidence only for completely read bytes."""

    def __init__(self, message, evidence=None):
        super().__init__(message)
        self.evidence = dict(evidence or {})


def canonical_byte_count(value):
    if not isinstance(value, str) or re.fullmatch(r'0|[1-9][0-9]*', value) is None:
        raise argparse.ArgumentTypeError('snapshot byte length must be a canonical nonnegative integer')
    # Check the decimal length before conversion, including Python's integer
    # string limit. An expected input larger than the read bound is invalid.
    if len(value) > len(str(MAX_JSON_BYTES)) or int(value) > MAX_JSON_BYTES:
        raise argparse.ArgumentTypeError('snapshot byte length exceeds the input limit')
    return int(value)


def add_snapshot_binding_arguments(parser):
    parser.add_argument('--expected-snapshot-sha256',
                        help='SHA-256 from the earlier snapshot verification; requires its byte length')
    parser.add_argument('--expected-snapshot-bytes', type=canonical_byte_count,
                        help='exact byte length from the earlier snapshot verification; requires its SHA-256')


def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate snapshot JSON key')
        value[key] = item
    return value


def reject_constant(value):
    raise ValueError('non-finite snapshot JSON number')


def finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError('non-finite snapshot JSON number')
    return number


def check_json_depth(raw):
    """Bound container nesting before parsing, independently of Python's stack."""
    depth = 0
    in_string = False
    escaped = False
    for value in raw:
        if in_string:
            if escaped:
                escaped = False
            elif value == 92:
                escaped = True
            elif value == 34:
                in_string = False
        elif value == 34:
            in_string = True
        elif value in (91, 123):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError('snapshot JSON nesting exceeds ' + str(MAX_JSON_DEPTH))
        elif value in (93, 125):
            depth -= 1
            if depth < 0:
                raise ValueError('invalid snapshot JSON container nesting')
    # The JSON decoder remains responsible for all other syntax validation.


def read_snapshot(path, expected_sha256=None, expected_bytes=None):
    """Return the parsed object and identity of the same single byte buffer."""
    expected = expected_sha256 is not None or expected_bytes is not None
    if expected and (not isinstance(expected_sha256, str) or SHA256.fullmatch(expected_sha256) is None
                     or type(expected_bytes) is not int or not 0 <= expected_bytes <= MAX_JSON_BYTES):
        raise SnapshotInputError('expected snapshot SHA-256 and byte length must be a valid pair')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0)
    descriptor = os.open(Path(path), flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise SnapshotInputError('audit snapshot must be a regular file')
        # The descriptor is retired by the outer finally even if fdopen fails.
        # Hashing and parsing below never reopen the pathname.
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            raw = stream.read(MAX_JSON_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(raw) > MAX_JSON_BYTES:
        # This is only a bounded prefix. Do not report its digest or length as
        # though the complete snapshot had been read and identified.
        raise SnapshotInputError('audit snapshot exceeds the byte limit')
    evidence = {'snapshot_sha256': hashlib.sha256(raw).hexdigest(), 'snapshot_bytes': len(raw),
                'snapshot_binding': 'matched-expected' if expected else 'observed-only'}
    if expected and (evidence['snapshot_sha256'] != expected_sha256 or len(raw) != expected_bytes):
        evidence['snapshot_binding'] = 'mismatch'
        raise SnapshotInputError('audit snapshot bytes differ from the expected SHA-256 or byte length', evidence)
    try:
        check_json_depth(raw)
        snapshot = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs,
                              parse_constant=reject_constant, parse_float=finite_float)
        if not isinstance(snapshot, dict):
            raise ValueError('audit snapshot must be a JSON object')
    except (ValueError, UnicodeError, RecursionError) as error:
        raise SnapshotInputError('invalid audit snapshot JSON: ' + str(error), evidence) from error
    return snapshot, evidence
