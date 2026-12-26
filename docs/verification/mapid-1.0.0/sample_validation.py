"""Validate all three recorded repetitions of each map-identity probe case."""
from collections import Counter
import re

CASES = ('absent', 'empty', 'malformed', 'zero', 'nonzero', 'unavailable')


def validate_samples(samples, mode):
    if mode not in ('old', 'fixed') or len(samples) < 18:
        raise ValueError('expected at least 18 map probe samples')
    rows = [dict(re.findall(r'(case|lookup|data)=([a-z]+)', line)) for line in samples[:18]]
    if any(set(row) != {'case', 'lookup', 'data'} for row in rows):
        raise ValueError('malformed map probe sample')
    if Counter(row['case'] for row in rows) != Counter({case: 3 for case in CASES}):
        raise ValueError('expected three repetitions of each map probe case')
    for row in rows:
        case = row['case']
        if case in ('absent', 'empty', 'malformed'):
            expected = ('true', 'true') if mode == 'old' else ('false', 'false')
        elif case in ('zero', 'nonzero'):
            expected = ('true', 'true')
        else:
            expected = ('true', 'false')
        if (row['lookup'], row['data']) != expected:
            raise ValueError('unexpected map probe result for ' + case)
    return rows
