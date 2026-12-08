"""Require every numeric map-identity case to have three observations."""
from collections import Counter

CASES = ('absent', 'empty', 'text', 'fraction', 'overflow', 'nan',
         'zero', 'shortzero', 'nonzero', 'unavailable')


def validate_sample_counts(rows):
    if len(rows) != 30:
        raise ValueError('expected 30 numeric map probe samples')
    if any(set(row) != {'case', 'lookup', 'data'} for row in rows):
        raise ValueError('malformed numeric map probe sample')
    if Counter(row['case'] for row in rows) != Counter({case: 3 for case in CASES}):
        raise ValueError('expected three repetitions of each numeric map probe case')

