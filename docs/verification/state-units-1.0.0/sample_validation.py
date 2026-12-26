"""Validate every emitted state-probe sample and its programmed conditions."""
from collections import Counter

FIELDS = {'sample', 'expected_unit', 'actual_unit', 'expected_binding',
          'actual_binding', 'expected_lighting', 'actual_lighting'}


def validate_sample_coverage(rows, *, alternate_units=False):
    if len(rows) != 8:
        raise ValueError('expected eight state probe samples')
    if any(set(row) != FIELDS for row in rows):
        raise ValueError('malformed state probe sample')
    if Counter(row['sample'] for row in rows) != Counter(str(i) for i in range(8)):
        raise ValueError('expected each state probe sample ID exactly once')
    for row in rows:
        sample = int(row['sample'])
        if row['expected_lighting'] != ('true' if sample % 2 == 0 else 'false'):
            raise ValueError('state probe lighting does not match the programmed sample')
        if alternate_units and row['expected_unit'] != str(33984 + ((sample // 2) & 1)):
            raise ValueError('state probe unit does not match the programmed sample')

