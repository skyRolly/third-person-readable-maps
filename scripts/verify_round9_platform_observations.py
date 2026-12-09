"""Replay retained product observations without executing archived source code.

GitHub API responses and decoded logs are authenticated retained observations,
not attestations of hostile same-account isolation. All payload bytes, source
inventories, actual execution identities and native phase observations are
rechecked before technical evidence can be registered.
"""
import hashlib
import io
import json
from pathlib import PurePosixPath
import re
import stat
import zipfile

import check_candidate_monitoring_ancestry as ancestry
import verify_round8_native_observations as native
from verify_retained_execution import REPOSITORY_ID, validate_actual_job

REPOSITORY = 'skyRolly/third-person-readable-maps'
ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
STAMP = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z) (.*)$')
RUNTIMES = {8: [8, 11, 25], 16: [16, 17, 25], 17: [17, 25], 21: [21, 25], 25: [25]}
API_STEP_NAMES = ('Verify APIs in every declared Minecraft version', 'Verify packaged game and library APIs')
API_COMMAND = 'python scripts/verify_supported_apis.py --jar build/libs'
STATIC_COMMAND = 'python -m unittest discover -s tests'
HEAD_STEPS = ('Load build source verifier from the workflow revision', 'Verify exact build source before execution',
              'Verify Gradle wrapper checksums', 'Test static verification', 'Provision pinned Mixin fixture artifacts',
              'Test real Mixin transformations on required runtimes', 'Test packaged bytecode version gate',
              'Verify APIs in every declared Minecraft version', 'Verify exact build source and committed receipt',
              'Upload distributable mod', 'Upload verification reports and failure diagnostics')

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def split_log(log):
    rows = []
    for number, raw in enumerate(log.splitlines(), 1):
        match = STAMP.fullmatch(raw)
        rows.append({'line': number, 'time': match[1] if match else None,
                     'text': ANSI.sub('', match[2] if match else raw)})
    return rows

def describe_log(log):
    rows = split_log(log)
    output = {'checkouts': [], 'source_boundaries': [], 'test_summaries': [],
              'runtime_announcements': [], 'uploaded_artifacts': []}
    command = None
    for position, row in enumerate(rows):
        text = row['text']
        if text.startswith('##[group]Run '):
            command = text.removeprefix('##[group]Run ')
        if '[command]' in text and 'log -1 --format=%H' in text:
            for candidate in rows[position + 1:position + 5]:
                if re.fullmatch('[0-9a-f]{40}', candidate['text']):
                    output['checkouts'].append({'sha': candidate['text'], 'line': candidate['line']})
        if text.startswith('{') and text.endswith('}'):
            try:
                value = json.loads(text)
            except ValueError:
                pass
            else:
                if isinstance(value, dict) and {'actual_checkout_sha', 'source_sha', 'source_tree'} <= set(value):
                    output['source_boundaries'].append({'line': row['line'], 'time': row['time'],
                                                        'command': command, 'value': value})
        match = re.search(r'\bRan (\d+) tests? in ([0-9.]+)s', text)
        if match:
            result = None
            result_time = None
            for item in rows[position + 1:position + 8]:
                candidate = item['text']
                if (candidate.startswith(('##[group]', '##[endgroup]')) or
                        re.search(r'\bRan \d+ tests? in [0-9.]+s|'
                                  r'Running pinned Knot/Mixin fixtures on Java \d+|'
                                  r'Mixin fixture compiler javac \d+', candidate)):
                    break
                if re.match(r'^(OK|FAILED)(?:\b|$)', candidate):
                    result = candidate
                    result_time = item['time']
                    break
            skipped = re.search(r'skipped=(\d+)', result or '')
            output['test_summaries'].append({'line': row['line'], 'time': row['time'], 'command': command,
                                             'tests': int(match[1]), 'seconds': match[2],
                                             'skipped': int(skipped[1]) if skipped else 0, 'result': result,
                                             'result_time': result_time})
        match = re.search(r'Running pinned Knot/Mixin fixtures on Java (\d+)', text)
        if match:
            output['runtime_announcements'].append({'java': int(match[1]), 'line': row['line'],
                                                    'time': row['time'], 'command': command})
        match = re.fullmatch(r'Artifact (.+) has been successfully uploaded! Final size is (\d+) bytes\. Artifact ID is (\d+)', text)
        if match:
            output['uploaded_artifacts'].append({'name': match[1], 'bytes': int(match[2]),
                                                 'artifact_id': int(match[3]), 'line': row['line']})
    return output

def receipt_source_entries(receipt, canonical, runner_os):
    source = receipt['source']
    require(set(source) == {'files_sha256', 'executable', 'manifest_sha256'}, 'receipt source fields differ')
    files, modes = source['files_sha256'], source['executable']
    require(set(files) == set(modes) == {entry['path'] for entry in canonical}, 'receipt source path set differs from Git tree')
    entries = []
    for original in canonical:
        entry = {key: original[key] for key in ('path', 'mode', 'git_blob', 'bytes', 'sha256')}
        path = entry['path']
        require(type(modes[path]) is bool, 'receipt source executable flag is not boolean')
        if runner_os == 'Linux':
            require(modes[path] == (entry['mode'] == '100755'), 'Linux receipt executable flag differs from Git mode')
        require(files[path] in original['allowed_checkout_values'], 'receipt source bytes differ from exact Git blob: ' + path)
        selected = original['allowed_checkout_values'][files[path]]
        entry.update(checkout_bytes=selected['bytes'], checkout_sha256=files[path],
                     checkout_conversion=selected['conversion'], checkout_executable=modes[path])
        entries.append(entry)
    raw = json.dumps({'files': files, 'executable': modes}, sort_keys=True, separators=(',', ':')).encode()
    require(sha(raw) == source['manifest_sha256'], 'receipt source digest differs from its own complete inventory')
    return entries

def inspect_mod_jar(raw, source):
    """Read every packaged byte and bind embedded metadata to exact source inputs."""
    entries, names, total, metadata, class_majors = [], set(), 0, None, []
    canonical = {row['path']: row for row in source['entries']}
    source_metadata = source['source_metadata']
    replacements = {'version': source['gradle_properties']['mod_version'],
                    'loader_version': source['gradle_properties']['loader_version'],
                    'minecraft_version': source['gradle_properties']['minecraft_version']}
    rendered = json.dumps(source_metadata, ensure_ascii=True)
    for key, value in replacements.items():
        rendered = rendered.replace('${' + key + '}', value)
    expected_metadata = json.loads(rendered)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for entry in archive.infolist():
            name = entry.filename
            require(name and not name.startswith('/') and '\\' not in name and '\x00' not in name
                    and all(part not in ('', '.', '..') for part in name.rstrip('/').split('/')),
                    'unsafe nested JAR member name')
            require(name.casefold() not in names, 'duplicate or case-colliding nested JAR member')
            names.add(name.casefold())
            require(not entry.flag_bits & 1 and (entry.external_attr >> 16) & 0o170000 != 0o120000,
                    'encrypted or linked nested JAR member')
            if entry.is_dir():
                continue
            total += entry.file_size
            require(total <= 64 * 1024 * 1024 and entry.file_size <= 16 * 1024 * 1024, 'nested JAR exceeds inspection bound')
            payload = archive.read(entry)
            record = {'name': name, 'bytes': len(payload), 'sha256': sha(payload), 'crc32': format(entry.CRC, '08x')}
            if name == 'fabric.mod.json':
                metadata = json.loads(payload)
                require(metadata == expected_metadata, 'packaged mod metadata differs from expanded exact source declaration')
            if name.endswith('.class'):
                require(len(payload) >= 8 and payload[:4] == b'\xca\xfe\xba\xbe', 'invalid packaged class header')
                record['class_major'] = int.from_bytes(payload[6:8], 'big')
                class_majors.append(record['class_major'])
            if name in source_metadata.get('mixins', []):
                expected = canonical['src/main/resources/' + name]['sha256']
                require(sha(payload) == expected, 'packaged Mixin configuration differs from exact Git source')
                record['mixin_configuration_matches_git_blob'] = True
            entries.append(record)
    require(metadata is not None and class_majors, 'mod metadata or classes are absent from JAR')
    required_mixins = set(source_metadata.get('mixins', []))
    require(required_mixins <= {row['name'] for row in entries}, 'declared Mixin configuration missing from JAR')
    return {'result': 'pass', 'bytes': len(raw), 'sha256': sha(raw), 'member_files': len(entries),
            'expanded_bytes': total, 'members': entries, 'fabric_mod_metadata': metadata,
            'class_major_versions': sorted(set(class_majors)), 'all_nested_crc_reads_passed': True,
            'scope': 'Actual nested JAR byte/metadata/Mixin-configuration inspection; hosted API and bytecode gate execution is separately bound by job evidence.'}


def json_bytes(raw):
    return native.json_bytes(raw)


def api_observation(raw, *, log=False, job=None):
    capture = json_bytes(raw)
    if log:
        require(isinstance(job, dict) and
                all(type(capture.get(field)) is int and capture[field] == job[field]
                    for field in ('run_id', 'run_attempt')) and
                type(capture.get('job_id')) is int and capture['job_id'] == job['id'] and
                capture.get('source_commit') == job['head_sha'] and
                capture.get('url') == 'https://api.github.com/repos/' + REPOSITORY +
                    '/actions/jobs/' + str(job['id']) + '/logs',
                'retained log capture does not identify the selected actual job')
    value = capture['result']
    if value.get('status') == 'fulfilled':
        value = value['value']
    require(not value.get('isError'), 'retained API observation failed')
    content = value['structuredContent']['content']
    require(isinstance(content, str), 'retained API observation has no exact decoded content')
    return content if log else json_bytes(content.encode('utf-8'))


def verify_pr_association(pull, run, product, selected):
    """Bind retained PR and run observations to the registered repository/ref."""
    number = product['pr']
    url = 'https://api.github.com/repos/' + REPOSITORY + '/pulls/' + str(number)
    require(type(pull.get('number')) is int and pull['number'] == number and
            pull.get('url') == url and pull.get('html_url') == selected['pull_request'] and
            pull['head']['ref'] == selected['branch'],
            'retained PR identity or head ref differs from the registered product')
    for side in ('head', 'base'):
        repository = pull[side].get('repo')
        require(isinstance(repository, dict) and type(repository.get('id')) is int and
                repository['id'] == REPOSITORY_ID and repository.get('full_name') == REPOSITORY,
                'retained PR repository differs from the registered repository')
    associations = run.get('pull_requests')
    require(isinstance(associations, list) and all(isinstance(row, dict) for row in associations),
            'retained run has no PR association collection')
    matches = [row for row in associations if type(row.get('number')) is int and row['number'] == number]
    require(len(matches) == 1, 'retained run has no unique registered PR association')
    associated = matches[0]
    require(type(pull.get('id')) is int and type(associated.get('id')) is int and
            associated['id'] == pull['id'] and associated.get('url') == url,
            'retained run PR association identifies another PR')
    for side in ('head', 'base'):
        value = associated.get(side)
        require(isinstance(value, dict) and
                all(value.get(field) == pull[side][field] for field in ('ref', 'sha')) and
                isinstance(value.get('repo'), dict) and type(value['repo'].get('id')) is int and
                value['repo']['id'] == REPOSITORY_ID,
                'retained run PR association differs from the observed PR source or repository')


def inventory_tree(entries):
    """Reconstruct the complete Git path/mode/object mapping, without running Git.

    Directory entries use Git's basename ordering, which compares a trailing
    slash for a tree and a terminating NUL for a file. Object payload digests
    and checkout conversions remain separate observations of those objects.
    """
    require(isinstance(entries, list) and 0 < len(entries) <= 100000,
            'Git source inventory is empty or exceeds its entry limit')
    root = {}
    for entry in entries:
        require(isinstance(entry, dict) and isinstance(entry.get('path'), str),
                'Git source inventory entry has no path')
        path = entry['path']
        parts = path.split('/')
        require('\0' not in path and all(part not in ('', '.', '..') for part in parts) and
                len(parts) <= 128 and entry.get('mode') in ('100644', '100755') and
                isinstance(entry.get('git_blob'), str) and re.fullmatch('[0-9a-f]{40}', entry['git_blob']),
                'Git source inventory path, mode or object is invalid')
        try:
            names = [part.encode('utf-8') for part in parts]
        except UnicodeEncodeError as error:
            raise ValueError('Git source inventory path is not valid UTF-8') from error
        directory = root
        for name in names[:-1]:
            child = directory.setdefault(name, {})
            require(isinstance(child, dict), 'Git source inventory has a file/directory conflict')
            directory = child
        require(names[-1] not in directory, 'Git source inventory has a duplicate or conflicting path')
        directory[names[-1]] = (entry['mode'].encode('ascii'), bytes.fromhex(entry['git_blob']))

    def tree(directory):
        contents = []
        for name, value in sorted(directory.items(),
                                  key=lambda item: item[0] + (b'/' if isinstance(item[1], dict) else b'\0')):
            mode, identity = (b'40000', tree(value)) if isinstance(value, dict) else value
            contents.append(mode + b' ' + name + b'\0' + identity)
        raw = b''.join(contents)
        return hashlib.sha1(b'tree ' + str(len(raw)).encode('ascii') + b'\0' + raw).digest()

    return tree(root).hex()


def archive_members(raw):
    """Read bounded regular ZIP members, including every original CRC check."""
    require(isinstance(raw, bytes) and len(raw) <= 128 * 1024 * 1024, 'artifact archive exceeds its byte limit')
    members, folded, total = {}, set(), 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(len(archive.infolist()) <= 4096, 'artifact archive has too many members')
        for entry in archive.infolist():
            name = entry.filename
            path = PurePosixPath(name.rstrip('/'))
            require(name and not path.is_absolute() and path.as_posix() == name.rstrip('/')
                    and '\\' not in name and '\x00' not in name
                    and all(part not in ('', '.', '..') for part in name.rstrip('/').split('/')),
                    'unsafe artifact archive member name')
            require(name.casefold() not in folded and not entry.flag_bits & 1,
                    'duplicate, case-colliding or encrypted artifact archive member')
            mode = stat.S_IFMT(entry.external_attr >> 16)
            require(mode in (0, stat.S_IFREG, stat.S_IFDIR) and
                    (mode != stat.S_IFDIR or entry.is_dir()), 'linked or special artifact member')
            folded.add(name.casefold())
            total += entry.file_size
            require(entry.file_size <= 64 * 1024 * 1024 and total <= 128 * 1024 * 1024,
                    'expanded artifact exceeds its byte limit')
            value = archive.read(entry)
            if not entry.is_dir():
                members[name] = value
    return members


def selected_step(job, name):
    values = [row for row in job['steps'] if row['name'] == name]
    require(len(values) == 1, 'required execution step is missing or ambiguous')
    step = values[0]
    require(step['status'] == 'completed' and
            native.inside(step['started_at'], job['started_at'], job['completed_at']) and
            native.inside(step['completed_at'], step['started_at'], job['completed_at']),
            'execution step is outside its actual job interval')
    return step


def static_test_results(description, job):
    step = selected_step(job, 'Test static verification')
    start, end = step['started_at'], step['completed_at']
    rows = [row for row in description['test_summaries']
            if row.get('command') == STATIC_COMMAND and row['time'] and native.inside(row['time'], start, end)]
    require(rows and all(row['result'] and row['result'].startswith('OK') and row['result_time'] and
                         native.inside(row['result_time'], start, end) and
                         native.timestamp(row['time']) <= native.timestamp(row['result_time']) for row in rows),
            'actual static test result is missing, unsuccessful or outside its step')
    # Use the terminal timestamp to authenticate the result, then retain the
    # existing summary format for comparison with historical observations.
    return [{key: value for key, value in row.items() if key != 'result_time'} for row in rows]


def api_verification_step(source, workflow_reference, workflow_raw, job, log):
    """Bind the preserved API-check label to exact source bytes and its execution."""
    records = [entry for entry in source['entries'] if entry['path'] == '.github/workflows/ci.yml']
    require(len(records) == 1, 'API-check workflow source is missing or ambiguous')
    entry = records[0]
    require(isinstance(workflow_raw, bytes) and len(workflow_raw) == entry['bytes'] == workflow_reference['bytes']
            and sha(workflow_raw) == entry['sha256'] == workflow_reference['sha256']
            and hashlib.sha1(b'blob ' + str(len(workflow_raw)).encode('ascii') + b'\0' + workflow_raw).hexdigest()
                == entry['git_blob'], 'API-check workflow bytes differ from the authenticated Git inventory')
    workflow = workflow_raw.decode('utf-8')
    roots = list(re.finditer(r'(?m)^jobs:\s*$', workflow))
    require(len(roots) == 1, 'API-check workflow has no unique jobs section')
    headers = list(re.finditer(r'(?m)^  ([A-Za-z0-9_-]+):[ \t]*$', workflow[roots[0].end():]))
    builds = [index for index, match in enumerate(headers) if match[1] == 'build']
    require(len(builds) == 1, 'API-check workflow has no unique build job')
    index = builds[0]
    begin = roots[0].end() + headers[index].end()
    end = roots[0].end() + headers[index + 1].start() if index + 1 < len(headers) else len(workflow)
    build = workflow[begin:end]
    names = re.findall(r'(?m)^      - name: (' + '|'.join(map(re.escape, API_STEP_NAMES)) + r')[ \t]*$', build)
    commands = re.findall(r'(?m)^        run: (python scripts/verify_supported_apis\.py[^\r\n]*)$', build)
    blocks = re.findall(r'(?m)^      - name: (' + '|'.join(map(re.escape, API_STEP_NAMES)) +
                        r')\r?\n        run: ' + re.escape(API_COMMAND) + r'\r?$', build)
    require(len(names) == len(blocks) == 1 and names == blocks and commands == [API_COMMAND],
            'API-check workflow needs one supported exact name/command block inside build')
    actual = [step for step in job['steps'] if step['name'] in API_STEP_NAMES]
    require(len(actual) == 1 and actual[0]['name'] == names[0],
            'Actual API-check step is missing, ambiguous or differs from its workflow source')
    step = selected_step(job, names[0])
    require(step['conclusion'] == 'success', 'Actual API-check step did not succeed')
    observations = [row for row in split_log(log) if row['text'] == '##[group]Run ' + API_COMMAND]
    require(len(observations) == 1 and observations[0]['time'] and native.inside(
                native.timestamp(observations[0]['time']), step['started_at'], step['completed_at']),
            'Actual API-check command is missing, ambiguous or outside its step interval')
    return {'name': names[0], 'command': API_COMMAND, 'workflow_source': workflow_reference,
            'workflow_git_blob': entry['git_blob'], 'command_observation': observations[0]}


def runtime_results(log, job, name, required):
    step = selected_step(job, name)
    require(step['conclusion'] == 'success', 'required runtime step did not pass')
    rows = [row for row in split_log(log) if row['time'] and native.inside(
        native.timestamp(row['time']), step['started_at'], step['completed_at'])]
    current, summary_index, summary_time, results = None, None, None, []
    for index, row in enumerate(rows):
        if re.search(r'Running pinned Knot/Mixin fixtures on Java \d+', row['text']):
            require(current is None, 'runtime fixture has no preceding terminal test result')
        match = re.search(r'Mixin fixture compiler javac (\d+)[^;]*; runtime Java (\d+)', row['text'])
        if match:
            require(current is None, 'runtime fixture has no preceding terminal test result')
            current = {'compiler': int(match[1]), 'java': int(match[2]), 'line': row['line'], 'time': row['time']}
        summary = re.search(r'\bRan (\d+) tests? in ([0-9.]+)s', row['text'])
        if summary and current is not None:
            require(summary_index is None, 'runtime fixture has multiple summaries before its terminal result')
            current.update(tests=int(summary[1]), seconds=summary[2], skipped=0)
            summary_index = index
            summary_time = native.timestamp(row['time'])
            require(native.timestamp(current['time']) <= summary_time,
                    'runtime fixture summary precedes its compiler marker')
        if re.match(r'^(OK|FAILED)(?:\b|$)', row['text']) and current is not None:
            require(summary_index is not None and 0 < index - summary_index <= 7 and row['text'] == 'OK'
                    and summary_time <= native.timestamp(row['time']),
                    'runtime fixture was unsuccessful, incomplete or skipped controls')
            current['result'] = row['text']
            results.append(current)
            current, summary_index, summary_time = None, None, None
    require(current is None and [row['java'] for row in results] == required and
            all(row['compiler'] >= 9 and row['tests'] > 0 for row in results),
            'required actual runtime executions are missing, duplicated or reordered')
    return results


def verified_bundle(product, platform, source, jars, diagnostics, boundaries, read):
    require(set(jars) == {'selected-artifact.jar'}, 'distributable must contain exactly the selected JAR')
    require(not any(name.lower().endswith('.jar') for name in diagnostics), 'diagnostic archive contains a JAR')
    latest_raw = diagnostics['.local-validation/latest-attempt.json']
    latest = json_bytes(latest_raw)
    identity = latest.get('id')
    require(isinstance(identity, str) and re.fullmatch('[0-9a-f]{32}', identity) and
            latest.get('validate') is True and latest.get('status') in ('validated', 'running') and
            'active_step' not in latest, 'latest downloaded owner is not a completed validation')
    prefix = '.local-validation/validated/' + identity + '/'
    receipt_raw = diagnostics[prefix + 'receipt.json']
    receipt = json_bytes(receipt_raw)
    require(type(receipt.get('schema')) is int and receipt['schema'] == 2 and
            receipt.get('attempt_id') == identity and receipt.get('status') == 'local-code-validation-passed'
            and receipt.get('security_or_game_acceptance') is False and receipt.get('release_authorized') is False,
            'downloaded committed receipt has another owner or authority')
    entries = receipt_source_entries(receipt, source['entries'], platform['runner_os'])
    require(latest.get('source_manifest_sha256') == receipt['source']['manifest_sha256'],
            'downloaded latest owner source differs from its committed receipt')
    manifest = {'schema': 2, 'repository': REPOSITORY, 'source_sha': product['source_commit'],
                'source_tree': product['source_tree'], 'event_ref': 'refs/pull/' + str(product['pr']) + '/merge',
                'files': entries}
    manifest_raw = (json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
    bundle = platform['bundle_verification']
    require(read(bundle['reconstructed_source_manifest']) == manifest_raw,
            'reconstructed manifest differs from exact Git and downloaded receipt inventory')
    require(len(boundaries) == 2 and 'build_validation' not in boundaries[0]
            and 'build_validation' in boundaries[1], 'source phase order does not bind the committed receipt')
    for value in boundaries:
        require(value['source_sha'] == value['actual_checkout_sha'] == product['source_commit'] and
                value['source_tree'] == product['source_tree'] and value['event_ref'] == manifest['event_ref'] and
                value['source_file_count'] == len(entries) and value['source_manifest_sha256'] == sha(manifest_raw),
                'job source boundary differs from reconstructed exact source')
    payload = receipt.get('files_sha256')
    require(isinstance(payload, dict) and 0 < len(payload) <= 20000, 'committed payload inventory is invalid')
    jar_names, nonblank, verified_payloads = [], {}, []
    for relative, digest in payload.items():
        require(isinstance(relative, str) and relative.startswith('files/') and '\\' not in relative
                and all(part not in ('', '.', '..') for part in relative.split('/'))
                and isinstance(digest, str) and re.fullmatch('[0-9a-f]{64}', digest),
                'committed payload identity is invalid')
        if relative.startswith('files/libs/') and len(relative.split('/')) == 3 and relative.endswith('.jar'):
            value = jars['selected-artifact.jar']
            jar_names.append(relative)
        else:
            value = diagnostics[prefix + relative]
        require(sha(value) == digest, 'downloaded payload differs from its committed receipt')
        nonblank[relative] = bool(value.strip())
        verified_payloads.append((relative, len(value), digest))
    require(len(jar_names) == 1, 'committed receipt must identify exactly one selected JAR')
    reports = receipt.get('required_positive_reports')
    require(isinstance(reports, dict) and set(reports) == {'mixin-target.txt', 'mod-jar.txt'} and
            all(payload.get('files/reports/verification/' + name) == digest and
                nonblank.get('files/reports/verification/' + name) for name, digest in reports.items()),
            'committed receipt lacks both independently bound nonblank positive reports')
    result = {'attempt_id': identity, 'receipt_sha256': sha(receipt_raw),
              'source_manifest_sha256': receipt['source']['manifest_sha256'], 'jar': jar_names[0],
              'jar_sha256': payload[jar_names[0]], 'payload_file_count': len(payload)}
    require(all(bundle.get(key) == value for key, value in result.items()) and bundle['result'] == 'pass' and
            bundle['receipt_member'] == prefix + 'receipt.json' and bundle['receipt_bytes'] == len(receipt_raw)
            and bundle['required_positive_reports'] == reports and bundle['source_tree'] == product['source_tree']
            and bundle['source_boundary_manifest_sha256'] == sha(manifest_raw)
            and bundle['source_file_count'] == len(entries), 'derived bundle summary differs from downloaded bytes')
    require(sorted((row['receipt_path'], row['bytes'], row['sha256']) for row in bundle['payloads']) ==
            sorted(verified_payloads), 'reported payload list omits or changes a committed member')
    reported = boundaries[1]['build_validation']
    require(all(reported.get(key) == value for key, value in result.items()),
            'actual job receipt selection differs from downloaded committed bundle')
    exported = reported['artifact_export']
    require(exported['file'] == 'selected-artifact.jar' and exported['sha256'] == result['jar_sha256']
            and exported['bytes'] == len(jars['selected-artifact.jar']), 'downloaded JAR differs from checked export')
    pointer_raw = diagnostics['.local-validation/last-validated.json']
    pointer = json_bytes(pointer_raw)
    require(pointer['attempt_id'] == identity and pointer['bundle'] == prefix.rstrip('/') and
            pointer['receipt_sha256'] == sha(receipt_raw) and
            pointer['source_manifest_sha256'] == receipt['source']['manifest_sha256'] and
            pointer['validated_at_utc'] == receipt['validated_at_utc'], 'last-success pointer differs from selected bundle')
    recovery_raw = diagnostics['.local-validation/recovery/' + identity + '/attempt.json']
    recovery = json_bytes(recovery_raw)
    require(recovery.get('id') == identity and 'active_step' not in recovery and
            recovery.get('source_manifest_sha256') == receipt['source']['manifest_sha256'],
            'downloaded recovery owner differs or remains active')
    for field, raw in (('last_validated_sha256', pointer_raw), ('latest_attempt_sha256', latest_raw),
                       ('recovery_attempt_sha256', recovery_raw)):
        require(bundle[field] == sha(raw), 'reported owner record digest differs')
    return result


def validate_report(report, registry, read, commit_witness):
    """Return source-bound technical observations, preserving other pending gates."""
    require(report.get('schema') == 1 and report.get('result') == 'pass' and not report.get('pending')
            and not report.get('errors') and report.get('repository') == REPOSITORY,
            'current platform observations are incomplete or unsuccessful')
    require(all(report['authority'].get(field) is False for field in
                ('security_or_game_acceptance', 'risk_accepted', 'authorizes_merge', 'authorizes_release',
                 'independent_head_approval')), 'technical observations assert separate acceptance')
    require(report['counts'] == {'verified_products': 13, 'verified_platform_jobs': 26, 'verified_merge_jobs': 26,
            'verified_native_windows_jobs': 13, 'verified_jar_pairs': 13, 'pending_products': 0,
            'failed_verifications': 0}, 'current platform observation counts differ')
    products = {row['pr']: row for row in report['products']}
    require(len(report['products']) == len(products) == 13 and len(registry['groups']) == 13,
            'current source observation membership is incomplete')
    shared = json_bytes(read(registry['shared_verifier_inventory']))
    require(shared['canonical_path_count'] == 58 and set(shared['groups']) == set(registry['groups']),
            'current shared source inventory is incomplete')
    all_jobs, all_artifacts, groups = set(), set(), {}
    for group, selected in registry['groups'].items():
        number = int(selected['pull_request'].rsplit('/', 1)[1])
        product = products[number]
        require(product.get('result') == 'pass' and
                all(product[key] == selected[key] for key in ('source_commit', 'source_tree', 'branch')) and
                product['source_parent'] == selected['immediate_parent'], 'platform report belongs to another source')
        raw_commit = commit_witness(product['source_commit'])
        require(ancestry.commit_parents(product['source_commit'], raw_commit) == [product['source_parent']]
                and raw_commit.split(b'\n', 1)[0] == ('tree ' + product['source_tree']).encode('ascii'),
                'actual product commit witness differs')
        run, jobs, artifacts = (api_observation(read(product[name])) for name in
                                ('raw_run', 'raw_jobs', 'raw_artifacts'))
        pull = api_observation(read(product['observed_pr']))
        verify_pr_association(pull, run, product, selected)
        require(pull['head']['sha'] == product['source_commit'] and pull['base']['sha'] == product['base_sha']
                and pull['state'] == 'open' and pull['merged'] is False and pull.get('auto_merge') is None,
                'retained PR observation has changed source, base or publication authority')
        require(jobs['total_count'] == len(jobs['jobs']) and artifacts['total_count'] == len(artifacts['artifacts']),
                'retained job or artifact collection is truncated')
        require(len({row['id'] for row in artifacts['artifacts']}) == len(artifacts['artifacts']),
                'retained artifact identity is duplicated')
        source = json_bytes(read(product['exact_git_source_inventory']))
        require(all(source[key] == product[key] for key in ('pr', 'source_commit', 'source_tree', 'source_parent')),
                'exact source inventory belongs to another product commit')
        canonical = {entry['path']: entry for entry in source['entries']}
        require(len(canonical) == len(source['entries']) and list(canonical) == sorted(canonical),
                'exact Git source inventory has duplicated or unordered paths')
        require(inventory_tree(source['entries']) == product['source_tree'],
                'complete source inventory differs from the witnessed Git tree')
        for name, expected in shared['groups'][group]['files'].items():
            require(all(canonical[name][field] == expected[field] for field in
                        ('mode', 'git_blob', 'bytes', 'sha256')), 'current shared source bytes differ from registered Git objects')
        required = RUNTIMES[int(re.fullmatch(r'>=(\d+)', source['source_metadata']['depends']['java'])[1])]
        require(product['required_runtime_majors'] == required, 'runtime requirement differs from declared Java support')
        require(len(product['platforms']) == len(product['merge_executions']) == 2 and
                {row['runner_os'] for row in product['platforms']} == {'Linux', 'Windows'} and
                {row['runner_os'] for row in product['merge_executions']} == {'Linux', 'Windows'},
                'both distinct platform and merge executions are required')
        evidence, static_results, runtime_records, merges, jar_hashes = [], [], [], [], set()
        for platform in product['platforms']:
            runner_os = platform['runner_os']
            metadata = {'run': run, 'all_jobs': jobs}
            job = validate_actual_job(metadata, run_id=product['run_id'], run_attempt=product['run_attempt'],
                job_id=platform['actual_job_id'], actual_attempt=platform['actual_execution_attempt'],
                source_commit=selected['source_commit'], source_branch=selected['branch'], runner_os=runner_os, role='head')
            require(job['id'] not in all_jobs and (job['started_at'], job['completed_at']) ==
                    (platform['job_started_at'], platform['job_completed_at']), 'reported head job identity is reused or differs')
            all_jobs.add(job['id'])
            log = api_observation(read(platform['log']), log=True, job=job)
            description = describe_log(log)
            require(product['source_commit'] in [row['sha'] for row in description['checkouts']] and
                    platform['observed_checkout_shas'] == description['checkouts'] and
                    platform['source_boundary_observations'] == [row['value'] for row in description['source_boundaries']],
                    'actual head checkout or source log observations differ')
            api_reported = platform['api_verification_step']
            api_step = api_verification_step(source, api_reported['workflow_source'],
                read(api_reported['workflow_source']), job, log)
            require(api_step == api_reported, 'Reported API-check source or execution differs from actual evidence')
            critical = [*(api_step['name'] if name == API_STEP_NAMES[0] else name for name in HEAD_STEPS),
                        'Clean build and verify mod (Linux)' if runner_os == 'Linux' else 'Clean build through Windows entry point',
                        'Validate complete local build and receipt (Linux)' if runner_os == 'Linux'
                        else 'Validate complete local build through Windows entry point']
            if runner_os == 'Linux':
                critical += ['Reject non-void Mixin injection handlers', 'Reject unverified common Mixin registrations']
            require(platform['required_successful_steps'] == critical, 'required head validation steps were omitted or relabeled')
            for name in critical:
                require(selected_step(job, name)['conclusion'] == 'success', 'required actual head step did not pass')
            boundaries = []
            for flag, name in (('--write-source-manifest', 'Verify exact build source before execution'),
                               ('--build-receipt', 'Verify exact build source and committed receipt')):
                candidates = [row for row in description['source_boundaries']
                              if 'verify_dependency_snapshot_source.py' in (row['command'] or '') and flag in row['command']]
                require(len(candidates) == 1, 'source phase observation is missing or duplicated')
                phase, step = candidates[0], selected_step(job, name)
                require(phase['time'] and native.inside(native.timestamp(phase['time']), step['started_at'], step['completed_at']),
                        'source observation does not belong to its actual step interval')
                boundaries.append(phase)
            require(boundaries == platform['required_source_phase_observations'] and
                    boundaries[0]['line'] < boundaries[1]['line'] and
                    native.timestamp(boundaries[0]['time']) < native.timestamp(boundaries[1]['time']),
                    'source phase ordering or reported observation differs')
            bundles = {}
            for role in ('jar_artifact', 'diagnostics_artifact'):
                artifact = platform[role]
                matches = [item for item in artifacts['artifacts'] if item['id'] == artifact['artifact_id']]
                require(len(matches) == 1 and artifact['artifact_id'] not in all_artifacts,
                        'artifact identity is missing, duplicated or reused')
                all_artifacts.add(artifact['artifact_id'])
                api = matches[0]
                raw = read({'path': artifact['archive_path'], 'bytes': artifact['actual_bytes'],
                            'sha256': artifact['actual_sha256']})
                require(api['size_in_bytes'] == len(raw) and api['digest'] == 'sha256:' + sha(raw)
                        and artifact['run_id'] == run['id'] and artifact['run_attempt'] == job['run_attempt']
                        and artifact['head_sha'] == product['source_commit'], 'artifact byte or execution identity differs')
                uploads = [row for row in description['uploaded_artifacts'] if row['artifact_id'] == api['id']]
                require(len(uploads) == 1 and uploads[0]['name'] == api['name'] and uploads[0]['bytes'] == len(raw),
                        'downloaded archive has no exact upload observation in its actual job')
                bundles[role] = archive_members(raw)
            selected_bundle = verified_bundle(product, platform, source, bundles['jar_artifact'],
                bundles['diagnostics_artifact'], [row['value'] for row in boundaries], read)
            jar = bundles['jar_artifact']['selected-artifact.jar']
            require(inspect_mod_jar(jar, source) == platform['jar_content_inspection'],
                    'nested JAR content, metadata or Mixin configuration differs')
            jar_hashes.add((len(jar), sha(jar)))
            static = static_test_results(description, job)
            require(static == platform['static_test_summaries'], 'actual static test result differs')
            runtime = runtime_results(log, job, 'Test real Mixin transformations on required runtimes', required)
            local_name = ('Validate complete local build and receipt (Linux)' if runner_os == 'Linux'
                          else 'Validate complete local build through Windows entry point')
            local_runtime = runtime_results(log, job, local_name, required)
            require(runtime == platform['runtime_matrix_results'] and local_runtime == platform['local_validation_runtime_results'],
                    'reported runtime matrix differs from actual job phase observations')
            if runner_os == 'Windows':
                windows = platform['native_windows_verification']
                require(windows['result'] == 'pass' and windows['source_tree'] == product['source_tree'] and
                        native.validate(log.encode('utf-8'), metadata, windows) == windows['observations'],
                        'native Windows observations do not reproduce from actual job phases')
            evidence.append({'runner_os': runner_os, 'run_id': run['id'], 'run_attempt': run['run_attempt'],
                'job_id': job['id'], 'actual_execution_attempt': job['run_attempt'],
                'jar_artifact_id': platform['jar_artifact']['artifact_id'],
                'diagnostics_artifact_id': platform['diagnostics_artifact']['artifact_id'],
                'local_attempt_id': selected_bundle['attempt_id'], 'receipt_sha256': selected_bundle['receipt_sha256']})
            static_results.append({'runner_os': runner_os, 'summaries': static})
            runtime_records.append({'runner_os': runner_os, 'results': runtime,
                                    'complete_local_validation_results': local_runtime})
        require(len(jar_hashes) == 1 and product['linux_windows_jar_pair_equal'] is True,
                'actual Linux and Windows distributable bytes differ')
        for merge in product['merge_executions']:
            job = validate_actual_job({'run': run, 'all_jobs': jobs}, run_id=run['id'], run_attempt=run['run_attempt'],
                job_id=merge['actual_job_id'], actual_attempt=merge['actual_execution_attempt'], source_commit=selected['source_commit'],
                source_branch=selected['branch'], runner_os=merge['runner_os'], role='merge')
            require(job['id'] not in all_jobs, 'merge execution reuses another actual job')
            all_jobs.add(job['id'])
            log = api_observation(read(merge['log']), log=True, job=job)
            description = describe_log(log)
            boundaries = [row['value'] for row in description['source_boundaries']]
            require(len(boundaries) == 2 and boundaries[0]['merge_source'] == boundaries[1]['merge_source']
                    and boundaries == merge['source_boundary_observations'], 'merge source boundaries differ')
            for observed, name in zip(description['source_boundaries'],
                    ('Verify current PR merge source and tree', 'Verify complete PR merge integration')):
                step = selected_step(job, name)
                require(observed['time'] and native.inside(native.timestamp(observed['time']),
                        step['started_at'], step['completed_at']), 'merge source observation is outside its actual step')
            proof = boundaries[0]['merge_source']
            raw = commit_witness(proof['merge_sha'])
            require(ancestry.commit_parents(proof['merge_sha'], raw) == [product['base_sha'], product['source_commit']]
                    and raw.split(b'\n', 1)[0] == ('tree ' + proof['merge_tree']).encode('ascii'),
                    'merge Git witness has different ordered parents or tree')
            require(proof['head_sha'] == product['source_commit'] and proof['head_tree'] == product['source_tree']
                    and proof['base_sha'] == product['base_sha'] and proof['exact_head_build_result'] == 'success'
                    and proof['event_ref'] == 'refs/pull/' + str(number) + '/merge'
                    and proof['merge_sha'] in [row['sha'] for row in description['checkouts']],
                    'actual merge checkout does not bind this source and base')
            require(all(value['actual_checkout_sha'] == value['source_sha'] == proof['merge_sha']
                        and value['source_tree'] == proof['merge_tree'] and value['event_ref'] == proof['event_ref']
                        and value['source_file_count'] == len(source['entries'])
                        and re.fullmatch('[0-9a-f]{64}', value['source_manifest_sha256']) for value in boundaries)
                    and boundaries[0]['source_manifest_sha256'] == boundaries[1]['source_manifest_sha256'],
                    'merge source identity or complete inventory changed across phases')
            require(proof['head_tree_equal'] is True and proof['merge_tree'] == proof['head_tree'] and
                    boundaries[-1]['integration'] == merge['integration'] == 'head-tree-equivalent'
                    and merge['full_additional_build'] is False,
                    'unequal merge trees require independent full validation; no equivalence credit is allowed')
            for name in ('Verify current PR merge source and tree', 'Verify complete PR merge integration'):
                require(selected_step(job, name)['conclusion'] == 'success', 'actual merge source check did not pass')
            for name in ('Validate complete merged tree (Linux)', 'Validate complete merged tree (Windows)',
                         'Upload verified merged-tree JAR'):
                require(next(row for row in job['steps'] if row['name'] == name)['conclusion'] == 'skipped',
                        'equivalent merge improperly claims an additional full build')
            require(all(merge[key] == value for key, value in proof.items()), 'derived merge summary differs from actual source log')
            merges.append(merge)
        groups[group] = {'pr': number, 'source_commit': selected['source_commit'], 'source_tree': selected['source_tree'],
                         'branch': selected['branch'], 'result': 'passed',
                         'ci': {'result': 'passed', 'evidence': evidence},
                         'build': {'result': 'passed', 'evidence': evidence},
                         'static': {'result': 'passed', 'evidence': evidence, 'test_results': static_results},
                         'mixin_runtime_matrix': {'result': 'passed', 'evidence': evidence, 'runtime_results': runtime_records},
                         'merge_integration': {'result': 'passed', 'evidence': merges}}
    require(len(all_jobs) == 52 and len(all_artifacts) == 52, 'actual execution or artifact membership differs')
    return groups
