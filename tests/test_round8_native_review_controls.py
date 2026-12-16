"""Exercise reported reader gaps using retained native bytes and modeled mutations."""
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verify_round8_native_observations as reader

ORIGIN = 'TPRM_INVALID_HANDLE_ORIGIN_OBSERVATION'
STATUS = 'TPRM_UNHANDLED_NATIVE_STATUS_OBSERVATION'
FILES = 'TPRM_FILE_OUTPUT_MODE_OBSERVATION'
MARKER = re.compile(r'(TPRM_[A-Z_]+_OBSERVATION) (.*)$')
STATIC = 'Test static verification'
LOCAL = 'Validate complete local build through Windows entry point'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def retained_cases():
    registry = json.loads((ROOT / 'docs/review-followup-round8-utc.json').read_bytes())
    reference = registry['retained_platform_observations']
    index_raw = (ROOT / reference['path']).read_bytes()
    assert digest(index_raw) == reference['sha256']
    index = json.loads(index_raw)
    archive_raw = (ROOT / index['archive']['path']).read_bytes()
    assert digest(archive_raw) == index['archive']['sha256']
    records = {item['captured_path']: item for item in index['members']}
    with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
        def captured(path):
            record = records[path]
            raw = archive.read(record['member'])
            assert len(raw) == record['bytes'] and digest(raw) == record['sha256']
            return raw
        reports = {key: json.loads(captured(value['path']))
                   for key, value in index['supporting_evidence'].items()}
        heads = {row['actual_job_id']: row for row in reports['artifact_verification']['rows']}
        cases = []
        for row in reports['native_windows_verification']['rows']:
            head = heads[row['job_id']]
            metadata = json.loads(captured(head['metadata_observation_path']))
            cases.append((captured(row['log_path']), metadata, row))
    assert len(cases) == 13
    return cases


def mutate_payload(case, marker, change, predicate=lambda value: True):
    raw, metadata, row = copy.deepcopy(case)
    lines = []
    for line in raw.decode('utf-8-sig').splitlines():
        match = MARKER.search(line)
        if match and match[1] == marker:
            value = json.loads(match[2])
            if predicate(value):
                change(value)
                line = line[:match.start(2)] + json.dumps(value, ensure_ascii=True)
        lines.append(line)
    if marker in (ORIGIN, STATUS):
        values = row['observations'][marker]
    else:
        values = [row['observations'][key][marker]
                  for key in ('static_controls', 'local_validation_controls')]
    for value in values:
        if predicate(value):
            change(value)
    return ('\n'.join(lines) + '\n').encode('utf-8'), metadata, row


def relocate_marker(case, marker, new_stamp, predicate=lambda value: True):
    raw, metadata, row = copy.deepcopy(case)
    lines = []
    for line in raw.decode('utf-8-sig').splitlines():
        match = MARKER.search(line)
        if match and match[1] == marker and predicate(json.loads(match[2])):
            line = new_stamp + ' ' + line.split(' ', 1)[1]
        lines.append(line)
    return ('\n'.join(lines) + '\n').encode('utf-8'), metadata, row


def touching_phases(case, shared_markers):
    """Model adjacent API seconds; these are not new hosted observations."""
    _, metadata, row = copy.deepcopy(case)
    job = next(item for item in metadata['all_jobs']['jobs'] if item['id'] == row['job_id'])
    steps = [item for item in job['steps'] if item['name'] in (STATIC, LOCAL)]
    steps[0]['completed_at'] = '2026-12-07T10:45:00Z'
    steps[1]['started_at'] = '2026-12-07T10:45:00Z'
    job['steps'] = steps
    observations = row['observations']
    lines = []
    def add(stamp, marker, value):
        lines.append(stamp + ' ' + marker + ' ' + json.dumps(value, ensure_ascii=True))
    add('2026-12-07T10:44:00Z', ORIGIN, observations[ORIGIN][0])
    add('2026-12-07T10:44:01Z', STATUS, observations[STATUS][0])
    add('2026-12-07T10:46:00Z', STATUS, observations[STATUS][1])
    if shared_markers:
        observations['local_validation_controls'] = copy.deepcopy(observations['static_controls'])
    phases = [('static_controls', '2026-12-07T10:45:00.500Z' if shared_markers
               else '2026-12-07T10:44:59.500Z')]
    if not shared_markers:
        phases.append(('local_validation_controls', '2026-12-07T10:45:01.500Z'))
    for phase, stamp in phases:
        for marker, value in observations[phase].items():
            for item in value if isinstance(value, list) else [value]:
                add(stamp, marker, item)
    lines.sort(key=lambda line: line.split(' ', 1)[0])
    return ('\n'.join(lines) + '\n').encode('utf-8'), metadata, row


def reported_mutations(case):
    def change_continuation(value, field):
        next(item for item in value['events']
             if item['kind'] == 'invalid-handle-continuation')[field] += 1
    def wrong_second_address(value):
        next(item for item in value['events'] if item['kind'] == 'invalid-handle-continuation'
             and item['first_chance'] == 0)['address'] += 1
    def omit_files(value):
        del value['nested_file_hex']
        del value['direct_file_hex']
    return {
        '4825433259_origin_thread': mutate_payload(case, ORIGIN, lambda value: change_continuation(value, 'tid')),
        '4825433259_origin_chance': mutate_payload(case, ORIGIN, lambda value: change_continuation(value, 'first_chance')),
        '4825433274_status_address': mutate_payload(case, STATUS, wrong_second_address,
                                                  lambda value: value['standalone_debugger_observed']),
        '4825433295_missing_byte_strings': mutate_payload(case, FILES, omit_files),
        '4825433304_origin_in_mixin_step': relocate_marker(case, ORIGIN, '2026-12-07T10:50:00Z'),
        '4825433315_one_set_for_both_steps': touching_phases(case, True),
    }


class NativeReviewControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = retained_cases()
        cls.case = next(case for case in cls.cases if case[2]['pr'] == 13)

    def refused(self, case):
        with self.assertRaises((ValueError, KeyError, TypeError)):
            reader.validate(*case)

    def test_all_thirteen_original_retained_logs_still_replay(self):
        for case in self.cases:
            with self.subTest(pr=case[2]['pr']):
                self.assertEqual(reader.validate(*case), case[2]['observations'])

    def test_each_reported_mutation_is_refused_after_rebinding_its_report(self):
        for name, case in reported_mutations(self.case).items():
            with self.subTest(mutation=name):
                self.refused(case)

    def test_continuation_identity_cannot_use_numeric_equal_nonintegers(self):
        for marker, field in ((ORIGIN, 'tid'), (ORIGIN, 'first_chance'), (STATUS, 'address')):
            def change(value):
                event = next(item for item in value['events'] if item['kind'] == 'invalid-handle-continuation')
                event[field] = float(event[field])
            with self.subTest(marker=marker, field=field):
                self.refused(mutate_payload(self.case, marker, change,
                    lambda value: marker == ORIGIN or value['standalone_debugger_observed']))

    def test_nested_bytes_must_be_nonempty_valid_hex_and_equal(self):
        for bad in (None, '', ' ', '0', 'gg', 17, False, [], {}):
            def change(value):
                value['nested_file_hex'] = value['direct_file_hex'] = bad
            with self.subTest(value=repr(bad)):
                self.refused(mutate_payload(self.case, FILES, change))
        self.refused(mutate_payload(self.case, FILES,
            lambda value: value.update(nested_file_hex='00', direct_file_hex='01')))

    def test_hexadecimal_case_does_not_change_compared_bytes(self):
        def change(value):
            value['nested_file_hex'] = value['nested_file_hex'].upper()
            value['direct_file_hex'] = value['direct_file_hex'].lower()
        case = mutate_payload(self.case, FILES, change)
        self.assertEqual(reader.validate(*case), case[2]['observations'])

    def test_status_contexts_must_belong_to_their_actual_validation_phase(self):
        self.refused(relocate_marker(self.case, STATUS, '2026-12-07T11:00:00Z',
            lambda value: value['standalone_debugger_observed']))
        self.refused(relocate_marker(self.case, STATUS, '2026-12-07T10:45:00Z',
            lambda value: not value['standalone_debugger_observed']))

    def test_origin_without_a_timestamp_is_not_a_phase_observation(self):
        raw, metadata, row = self.case
        lines = [line.split(' ', 1)[1] if ORIGIN + ' ' in line else line
                 for line in raw.decode('utf-8-sig').splitlines()]
        self.refused(('\n'.join(lines).encode('utf-8'), metadata, row))

    def test_distinct_evidence_at_touching_phase_boundaries_remains_valid(self):
        case = touching_phases(self.case, False)
        self.assertEqual(reader.validate(*case), case[2]['observations'])


if __name__ == '__main__':
    unittest.main()
