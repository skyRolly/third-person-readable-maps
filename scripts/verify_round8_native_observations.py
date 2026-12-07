"""Revalidate retained round-eight native observations from their exact job bytes.

This current-only reader verifies observed controls and execution identities.
It does not run a native test, attest an isolated account, or accept game risks.
"""
from datetime import datetime, timedelta, timezone
import json
import re


MAX_LOG = 64 * 1024 * 1024
MAX_JSON = 32 * 1024 * 1024
STAMP = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z) (.*)$')
ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
NATIVE_MARKERS = (
    'TPRM_INVALID_HANDLE_ORIGIN_OBSERVATION', 'TPRM_UNHANDLED_NATIVE_STATUS_OBSERVATION',
    'TPRM_NATIVE_REPLY_OBSERVATION', 'TPRM_JVM_OPTION_OBSERVATION',
    'TPRM_AUTH_CANCEL_CLEANUP_OBSERVATION', 'TPRM_OUTPUT_BACKPRESSURE_OBSERVATION',
    'TPRM_FILE_OUTPUT_MODE_OBSERVATION', 'TPRM_AUTHENTICATION_OBSERVATION',
    'TPRM_LOCAL_CANCELLATION_OBSERVATION',
)


def require(value, message):
    if not value:
        raise ValueError(message)


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate native JSON key: ' + key)
        value[key] = item
    return value


def json_bytes(raw):
    require(isinstance(raw, bytes) and len(raw) <= MAX_JSON, 'native JSON exceeds byte limit')
    def invalid(value):
        raise ValueError('non-finite native JSON number: ' + value)
    return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_object, parse_constant=invalid)


def positive_id(value, label):
    require(type(value) is int and value > 0, 'invalid ' + label)


def exception_identity(event):
    for field in ('pid', 'tid', 'address'):
        positive_id(event[field], 'native exception ' + field)
    require(type(event['first_chance']) is int and event['first_chance'] in (0, 1),
            'invalid native exception chance')
    return tuple(event[field] for field in ('pid', 'tid', 'first_chance', 'address'))


def require_continuation(events, exception, status):
    identity = exception_identity(exception)
    continued = [item for item in events if item['kind'] == 'invalid-handle-continuation'
                 and exception_identity(item) == identity]
    require(continued and all(type(item['status']) is int and item['status'] == status
                              for item in continued), 'native continuation identity or status differs')


def nonempty_hex(value):
    require(isinstance(value, str) and re.fullmatch(r'(?:[0-9a-fA-F]{2})+', value),
            'native output bytes are missing or not nonempty hexadecimal')
    return bytes.fromhex(value)


def timestamp(value):
    require(isinstance(value, str), 'native time is not a string')
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0), 'native time is not UTC')
    return parsed.astimezone(timezone.utc)


def inside(value, start, end):
    at = timestamp(value) if isinstance(value, str) else value
    return timestamp(start) <= at < timestamp(end) + timedelta(seconds=1)


def attempt_start(metadata, number):
    run = metadata['run']
    if number == run['run_attempt']:
        return timestamp(run['run_started_at'])
    if number == 1:
        return timestamp(run['created_at'])
    attempts = metadata.get('attempts', [])
    values = list(attempts.values()) if isinstance(attempts, dict) else attempts
    matches = [item for item in values if item.get('id') == run['id']
               and item.get('run_attempt') == number]
    require(len(matches) == 1, 'retained native execution needs its authenticated attempt metadata')
    attempt = matches[0]
    positive_id(attempt['id'], 'retained native attempt run identity')
    positive_id(attempt['run_attempt'], 'retained native attempt number')
    require(attempt['head_sha'] == run['head_sha'], 'retained native attempt source differs')
    return timestamp(attempt['run_started_at'])


def native_observations(log):
    observations = {}
    for marker in ('TPRM_INVALID_HANDLE_ORIGIN_OBSERVATION', 'TPRM_UNHANDLED_NATIVE_STATUS_OBSERVATION'):
        values = []
        for line in log.splitlines():
            if marker + ' ' in line:
                value = json_bytes(line.split(marker + ' ', 1)[1].encode('utf-8'))
                values.append(value)
        observations[marker] = values
    origins = observations['TPRM_INVALID_HANDLE_ORIGIN_OBSERVATION']
    require(len(origins) == 1, 'native origin observation is missing or duplicated')
    origin = origins[0]
    require(origin['pointer_bits'] == 64 and 'AMD64' in origin['python_version'], 'native Windows observation is not AMD64')
    require(origin['supervised_returncode'] == 0 and origin['supervisor_error_type'] is None
            and not origin['diagnostic_errors'], 'native origin observation failed')
    require(origin['baseline']['application_handler_observed'] and origin['supervised']['application_handler_observed'],
            'application exception handler acceptance is missing')
    for phase in ('close-null', 'close-twice'):
        require(origin['supervised']['phases'][phase] == {'returned': False, 'last_error': 6, 'handler_calls': 0},
                'invalid close did not return the ordinary native error')
    for phase, expected, status in (('close-twice', True, 65538), ('raise-application', False, 2147549185)):
        events = [event for event in origin['events'] if event['kind'] == 'invalid-handle' and event['phase'] == phase]
        require(events and all(event['native_dispatcher_identity_verified'] is expected for event in events),
                'native exception classification differs')
        for event in events:
            require_continuation(origin['events'], event, status)
    unhandled = observations['TPRM_UNHANDLED_NATIVE_STATUS_OBSERVATION']
    require(len(unhandled) == 2, 'standalone and inherited unhandled-native observations are required')
    for item in unhandled:
        require(type(item['standalone_debugger_observed']) is bool, 'native observation context is not boolean')
        require(item['entry_point'] == 'RtlRaiseStatus' and item['exception_code'] == 3221225480
                and item['returncode'] == 3221225480 and not item['diagnostic_errors'],
                'unhandled native status observation failed')
        witness = item['witnesses'].get('supervised')
        require(witness and witness['before_resume'] and witness['debugger_present'],
                'native worker did not establish its pre-resume witness')
        require(len(item['receipts']) == 1 and item['receipts'][0][1] == 3221225480,
                'unhandled native result lacks its exact cleanup receipt')
        if item['standalone_debugger_observed']:
            events = [event for event in item['events'] if event['kind'] == 'invalid-handle'
                      and event['pid'] == witness['pid'] and event['tid'] == witness['tid']]
            require({event['first_chance'] for event in events} == {0, 1}, 'native first/second chance evidence missing')
            require(all(event['code'] == 3221225480 and event['flags'] & 1
                        and event['phase'] == 'native-unhandled-status' for event in events),
                    'native unhandled status identity, flags or phase differ')
            continued = [event for event in item['events'] if event['kind'] == 'invalid-handle-continuation'
                         and event['pid'] == witness['pid'] and event['tid'] == witness['tid']]
            require({event['first_chance'] for event in continued} == {0, 1}
                    and all(event['status'] == 2147549185 for event in continued),
                    'unhandled native exception was incorrectly continued')
            for event in events:
                require_continuation(item['events'], event, 2147549185)
    require(sum(bool(item['standalone_debugger_observed']) for item in unhandled) == 1,
            'native observation contexts differ')
    return observations


def native_additional_evidence(text):
    result = {}
    specifications = {
        'TPRM_NATIVE_REPLY_OBSERVATION': (
            'exact_message_payload_and_private_handle_cleanup', 'pending_write_observed',
            'original_operation_cancel_requested_and_terminal', 'retained_failure_blocks_positive_reply',
            'synchronous_disconnect_is_delivery_only', 'synchronous_disconnect_has_no_pending_operation',
            'later_scope_reply_survives_peer_disconnect'),
        'TPRM_JVM_OPTION_OBSERVATION': (
            'baseline_absent', 'native_exact_token_present', 'helper_exact_token_present'),
        'TPRM_AUTH_CANCEL_CLEANUP_OBSERVATION': (
            'native_debugger_present', 'raw_factory_authentication_disabled',
            'original_connection_closed_before_receipt', 'caller_cancellation_preserved',
            'authentication_failure_is_cancellation_cause', 'original_connection_retained',
            'authentication_failure_retained', 'protocol_challenge_entered', 'no_worker_registration',
            'native_preopen_refusal_no_acquisition', 'native_preopen_wait_finished_before_receipt',
            'native_preopen_cancellation_preserved', 'native_preopen_error_retained',
            'native_raw_acquisition_owned', 'valid_challenge_observed_before_cancellation',
            'challenge_response_prepared_by_stdlib', 'native_uncancelled_preopen_refusal_retained',
            'native_uncancelled_preopen_empty_receipt'),
        'TPRM_OUTPUT_BACKPRESSURE_OBSERVATION': (
            'delivery_failure_retained', 'all_relay_threads_stopped', 'original_thread_handles_closed',
            'writer_descriptors_closed', 'original_thread_handles_closed_exactly_once',
            'retired_thread_handle_slots', 'cancelled_write_matches_original_thread',
            'destination_remained_unread', 'writer_descriptors_closed_exactly_once',
            'retired_writer_descriptor_slots'),
        'TPRM_FILE_OUTPUT_MODE_OBSERVATION': (
            'append_prefix_preserved', 'append_each_write_at_eof', 'original_append_position_was_stale',
            'worker_crlf_preserved', 'nonappend_current_position_preserved', 'all_relay_threads_stopped',
            'writer_descriptor_slots_retired', 'nested_matches_direct_bytes'),
        'TPRM_AUTHENTICATION_OBSERVATION': (
            'wrong_key_rejected', 'client_connected_before_accept', 'preconnected_pipe_accepted',
            'preconnected_resources_closed', 'failed_authentication_connection_closed',
            'valid_client_closed', 'stalled_authentication_reached', 'listener_alive_before_shutdown',
            'challenge_validated_by_stdlib', 'challenge_response_withheld', 'listener_stopped',
            'listening_handle_closed', 'transport_cleanup_confirmed', 'all_owned_threads_stopped',
            'all_clients_closed', 'no_owner_threads_added'),
    }
    for marker, flags in specifications.items():
        values = [json_bytes(line.split(marker + ' ', 1)[1].encode('utf-8'))
                  for line in text.splitlines() if marker + ' ' in line]
        require(len(values) == 1, 'native observation missing or ambiguous: ' + marker)
        value = values[0]
        require(all(value.get(flag) is True for flag in flags), 'native positive control failed: ' + marker)
        result[marker] = value
    require(result['TPRM_NATIVE_REPLY_OBSERVATION'].get('cancellation_outcome') in
            ('cancelled', 'completed-before-cancellation'),
            'native reply operation has no terminal cancellation outcome')
    denied = result['TPRM_NATIVE_REPLY_OBSERVATION']
    require(type(denied.get('synchronous_disconnect_winerror')) is int and
            denied['synchronous_disconnect_winerror'] in (109, 232, 233),
            'native synchronous peer disconnect lacks its exact definite error code')
    require(type(denied.get('positive_write_initiations_after_failure')) is int and
            denied['positive_write_initiations_after_failure'] == 0 and
            denied.get('denied_peer_observation') in ('broken-pipe-without-write',
                'end-of-file-without-write', 'no-message-without-write'),
            'retained failure did not prevent every native positive write initiation')
    require(result['TPRM_JVM_OPTION_OBSERVATION'].get('observation_kind') == 'exact-flag-presence-only',
            'JVM option evidence overstates effective launcher semantics')
    marker = 'TPRM_LOCAL_CANCELLATION_OBSERVATION'
    observations = [json_bytes(line.split(marker + ' ', 1)[1].encode('utf-8'))
                    for line in text.splitlines() if marker + ' ' in line]
    require(len(observations) == 3 and {row.get('mode') for row in observations} ==
            {'owner', 'supervisor', 'supervisor-output'},
            'native cancellation modes are missing, duplicated or unexpected')
    for observation in observations:
        require({'receipt_worker_pid', 'expected_worker_pid', 'process_ids'} <= set(observation),
                'native cancellation proof omits an explicit worker identity')
        require(observation.get('cleanup_status') == 'stopped-and-reaped' and
                observation.get('original_worker_handles_signalled') is True and
                observation.get('receipt_worker_pid') == observation.get('expected_worker_pid'),
                'native cancellation proof differs from its original worker identity')
        if observation['mode'] == 'owner':
            require(observation.get('receipt_worker_pid') is None and
                    observation.get('expected_worker_pid') is None and observation['process_ids'] is None,
                    'direct owner cancellation must retain explicit no-worker proof')
        else:
            positive_id(observation.get('expected_worker_pid'), 'native cancelled worker id')
            positive_id(observation.get('receipt_worker_pid'), 'native cancellation receipt worker id')
            process_ids = observation['process_ids']
            require(isinstance(process_ids, dict) and set(process_ids) == {'gate', 'fixture', 'child'},
                    'native cancellation process mapping is incomplete or ambiguous')
            for role, pid in process_ids.items():
                positive_id(pid, 'native cancellation ' + role + ' process id')
            require(len(set(process_ids.values())) == 3 and
                    process_ids['gate'] == observation['expected_worker_pid'],
                    'native cancellation receipt does not identify the independently observed gated root')
    result[marker] = observations
    cancel = result['TPRM_AUTH_CANCEL_CLEANUP_OBSERVATION']
    require(all(cancel.get(key) == 1 for key in ('receipt_count', 'preopen_receipt_count',
                                               'uncancelled_preopen_receipt_count')) and
            cancel.get('preopen_winerror') == cancel.get('uncancelled_preopen_winerror') == 2,
            'native authentication cancellation or preopen receipt differs')
    backpressure = result['TPRM_OUTPUT_BACKPRESSURE_OBSERVATION']
    require(all(backpressure.get(key, 0) > 0 for key in ('cancellation_requests',
                'successful_cancellation_requests', 'write_operation_aborted_count')) and
            backpressure.get('write_operation_aborted_winerror') == 995 and
            all(backpressure.get(key) == 2 for key in ('acquired_original_thread_handle_count',
                'successful_original_thread_handle_close_count', 'acquired_writer_descriptor_count',
                'successful_writer_descriptor_close_count')) and
            all(backpressure.get(key) == 0 for key in ('destination_read_calls',
                'cancellation_request_errors', 'native_cleanup_errors')) and
            backpressure['bytes_written'] > backpressure['pipe_capacity'],
            'native output cancellation resource counts differ')
    files = result['TPRM_FILE_OUTPUT_MODE_OBSERVATION']
    require(files.get('native_file_types') == [1, 1] and files.get('append_write_count') == 2 and
            files.get('independent_write_count') == 1 and
            files.get('append_file_hex') == b'prefix:first\r\npeer:last\r\n'.hex() and
            files.get('seeked_file_hex') == b'abXYef'.hex() and
            files['original_append_position_after_first'] < files['append_size_after_independent_write'] and
            files.get('native_cleanup_errors') == files.get('cancellation_request_errors') == 0 and
            files['nested_cleanup_proof'].get('caller_text_mode_preserved') is True and
            files['nested_cleanup_proof'].get('worker_returncode') == 0 and
            nonempty_hex(files.get('nested_file_hex')) == nonempty_hex(files.get('direct_file_hex')),
            'native append/text/nonappend output evidence differs')
    authentication = result['TPRM_AUTHENTICATION_OBSERVATION']
    require(authentication['retained_connections_before_shutdown'] > 0 and
            authentication['retained_connections_after_shutdown'] == 0,
            'native authentication retained connections did not drain')
    return result


def validate(log_raw, metadata, row):
    """Reproduce the collector's current controls from already bound raw bytes."""
    require(isinstance(log_raw, bytes) and 0 < len(log_raw) <= MAX_LOG,
            'missing bounded native job log')
    run = metadata['run']
    for field in ('run_id', 'run_attempt', 'job_id', 'actual_execution_attempt'):
        positive_id(row[field], 'reported native ' + field)
    for field in ('id', 'run_attempt', 'workflow_id'):
        positive_id(run[field], 'retained native workflow ' + field)
    for field in ('repository', 'head_repository'):
        positive_id(run[field]['id'], 'retained native ' + field + ' identity')
    require(run['status'] == 'completed' and run['conclusion'] == 'success'
            and run['id'] == row['run_id'] and run['run_attempt'] == row['run_attempt']
            and row['actual_execution_attempt'] <= row['run_attempt']
            and run['head_sha'] == row['source_commit']
            and run['repository']['id'] == run['head_repository']['id'] == 1444647729
            and run['event'] == 'pull_request' and run['path'] == '.github/workflows/ci.yml'
            and run['workflow_id'] == 406332813,
            'retained native workflow differs from the reported final source')
    require(timestamp(run['created_at']) <= timestamp(run['run_started_at']) <= timestamp(run['updated_at']),
            'retained native workflow interval is inconsistent')
    all_jobs = metadata['all_jobs']
    require(type(all_jobs['total_count']) is int and all_jobs['total_count'] == len(all_jobs['jobs']),
            'truncated retained native job collection')
    selected = [item for item in all_jobs['jobs'] if item['id'] == row['job_id']]
    require(len(selected) == 1, 'native execution identity is missing or ambiguous')
    job = selected[0]
    for field in ('id', 'run_id', 'run_attempt'):
        positive_id(job[field], 'retained native job ' + field)
    require(job['status'] == 'completed' and job['conclusion'] == 'success'
            and job['run_id'] == row['run_id'] and job['run_attempt'] == row['actual_execution_attempt']
            and job['head_sha'] == row['source_commit'] and job['name'] == 'Build (windows-latest)'
            and job['started_at'] == row['job_started_at_utc']
            and job['completed_at'] == row['job_completed_at_utc']
            and timestamp(job['started_at']) <= timestamp(job['completed_at']),
            'retained native job does not match the reported actual execution')
    require(timestamp(run['created_at']) <= attempt_start(metadata, job['run_attempt'])
            <= timestamp(job['started_at']) <= timestamp(job['completed_at']) <= timestamp(run['updated_at']),
            'retained native job cannot establish the reported actual attempt interval')
    phase_steps = {}
    prior_step = None
    for key, name in (('static_controls', 'Test static verification'),
                      ('local_validation_controls', 'Validate complete local build through Windows entry point')):
        steps = [item for item in job['steps'] if item['name'] == name]
        require(len(steps) == 1, 'native validation step is missing or ambiguous')
        step = steps[0]
        positive_id(step['number'], 'native validation step number')
        require(step['status'] == 'completed' and step['conclusion'] == 'success'
                and inside(step['started_at'], job['started_at'], job['completed_at'])
                and inside(step['completed_at'], step['started_at'], job['completed_at']),
                'retained native validation step did not pass within its job')
        if prior_step is not None:
            require(prior_step['number'] < step['number'] and
                    timestamp(prior_step['completed_at']) <= timestamp(step['started_at']),
                    'retained native validation phases overlap or are out of order')
        phase_steps[key] = step
        prior_step = step
    log = log_raw.decode('utf-8-sig')
    lines = []
    phase_lines = {key: [] for key in phase_steps}
    for line in log.splitlines():
        marked = any(marker + ' ' in line for marker in NATIVE_MARKERS)
        match = STAMP.fullmatch(line)
        require(match or not marked, 'native marker has no authenticated timestamp')
        if not match:
            continue
        at, content = timestamp(match[1]), ANSI.sub('', match[2])
        lines.append((at, content))
        if marked:
            # API timestamps have second precision. A marker in a shared boundary
            # second cannot prove which step produced it; never credit it twice.
            owners = [step for step in job['steps'] if step.get('started_at')
                      and step.get('completed_at') and inside(at, step['started_at'], step['completed_at'])]
            require(len(owners) == 1, 'native marker step attribution is missing or ambiguous')
            keys = [key for key, step in phase_steps.items() if step is owners[0]]
            require(len(keys) == 1, 'native marker appeared outside its validation phases')
            phase_lines[keys[0]].append(content)
    require(lines and all(inside(at, job['started_at'], job['completed_at']) for at, _ in lines),
            'retained native log is outside its authenticated job interval')
    result = native_observations(log)
    phase_values = {}
    for key, contents in phase_lines.items():
        text = '\n'.join(contents)
        result[key] = native_additional_evidence(text)
        phase_values[key] = {
            marker: [json_bytes(line.split(marker + ' ', 1)[1].encode('utf-8'))
                     for line in contents if marker + ' ' in line]
            for marker in NATIVE_MARKERS[:2]
        }
    origin_marker, status_marker = NATIVE_MARKERS[:2]
    static, local = phase_values['static_controls'], phase_values['local_validation_controls']
    require(static[origin_marker] == result[origin_marker] and not local[origin_marker],
            'native origin observation did not come from static verification')
    require(len(static[status_marker]) == len(local[status_marker]) == 1
            and static[status_marker][0]['standalone_debugger_observed'] is True
            and local[status_marker][0]['standalone_debugger_observed'] is False
            and static[status_marker] + local[status_marker] == result[status_marker],
            'native standalone and inherited observations do not match their validation phases')
    require(result == row['observations'], 'retained native report differs from its actual marker bytes')
    return result
