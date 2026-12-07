"""Bind a reported platform execution to its retained GitHub job metadata."""
from datetime import datetime, timedelta, timezone
import re


REPOSITORY = 'skyRolly/third-person-readable-maps'
REPOSITORY_ID = 1444647729
WORKFLOW_ID = 406332813
RUNNERS = {'Linux': 'ubuntu-latest', 'Windows': 'windows-latest'}
ROLES = {'head': 'Build', 'merge': 'Merge integration'}


def require(value, message):
    if not value:
        raise ValueError(message)


def positive_id(value, label):
    require(type(value) is int and value > 0, 'invalid retained execution ' + label)


def timestamp(value):
    require(isinstance(value, str), 'retained execution time is not a string')
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0),
            'retained execution time is not UTC')
    return parsed.astimezone(timezone.utc)


def attempt_start(metadata, number):
    run = metadata['run']
    if number == run['run_attempt']:
        return timestamp(run['run_started_at'])
    if number == 1:
        return timestamp(run['created_at'])
    attempts = metadata.get('attempts', [])
    values = list(attempts.values()) if isinstance(attempts, dict) else attempts
    require(isinstance(values, list) and all(isinstance(item, dict) for item in values),
            'invalid retained execution attempt collection')
    matches = [item for item in values if item.get('id') == run['id']
               and item.get('run_attempt') == number]
    require(len(matches) == 1, 'retained execution needs its unique actual attempt metadata')
    attempt = matches[0]
    positive_id(attempt['id'], 'attempt run identity')
    positive_id(attempt['run_attempt'], 'attempt number')
    positive_id(attempt['workflow_id'], 'attempt workflow ID')
    for field in ('head_sha', 'head_branch', 'workflow_id', 'path', 'event'):
        require(attempt.get(field) == run[field], 'retained execution attempt source or workflow differs')
    return timestamp(attempt['run_started_at'])


def validate_actual_job(metadata, *, run_id, run_attempt, job_id, actual_attempt,
                        source_commit, source_branch, runner_os, role):
    """Return the unique actual job, preserving correctly retained earlier attempts.

    The caller must first authenticate the metadata bytes against its retained
    archive. The observed workflow attempt and the selected job's actual
    execution attempt are separate identities. This function never substitutes
    a projected job or treats a later workflow label as a fresh execution.
    """
    for label, value in (('reported run ID', run_id), ('reported run attempt', run_attempt),
                         ('reported job ID', job_id), ('reported actual attempt', actual_attempt)):
        positive_id(value, label)
    require(runner_os in RUNNERS and role in ROLES, 'unsupported retained execution role or platform')
    require(isinstance(source_commit, str) and re.fullmatch(r'[0-9a-f]{40}', source_commit)
            and isinstance(source_branch, str) and source_branch,
            'invalid retained execution source identity')
    require(isinstance(metadata, dict) and isinstance(metadata.get('run'), dict),
            'missing retained workflow metadata')
    run = metadata['run']
    for field in ('id', 'run_attempt', 'workflow_id'):
        positive_id(run[field], 'workflow ' + field)
    for field in ('repository', 'head_repository'):
        repository = run.get(field)
        require(isinstance(repository, dict), 'missing retained execution repository')
        positive_id(repository['id'], field + ' ID')
        require(repository['id'] == REPOSITORY_ID and repository.get('full_name') == REPOSITORY,
                'retained execution repository differs')
    require(run['id'] == run_id and run['run_attempt'] == run_attempt
            and actual_attempt <= run_attempt and run['head_sha'] == source_commit
            and run['head_branch'] == source_branch and run['name'] == 'CI'
            and run['workflow_id'] == WORKFLOW_ID and run['path'] == '.github/workflows/ci.yml'
            and run['event'] == 'pull_request' and run['status'] == 'completed'
            and run['conclusion'] == 'success',
            'retained workflow differs from the reported successful source')
    require(timestamp(run['created_at']) <= timestamp(run['run_started_at']) <= timestamp(run['updated_at']),
            'retained workflow interval is inconsistent')
    collection = metadata.get('all_jobs')
    require(isinstance(collection, dict) and isinstance(collection.get('jobs'), list)
            and type(collection.get('total_count')) is int
            and collection['total_count'] == len(collection['jobs']),
            'retained execution job collection is incomplete')
    jobs = collection['jobs']
    require(all(isinstance(item, dict) for item in jobs), 'invalid retained execution job record')
    for item in jobs:
        positive_id(item['id'], 'job collection ID')
    require(len({item['id'] for item in jobs}) == len(jobs), 'duplicate retained execution job identity')
    selected = [item for item in jobs if item['id'] == job_id]
    require(len(selected) == 1, 'reported execution is missing from retained job metadata')
    job = selected[0]
    for field in ('id', 'run_id', 'run_attempt'):
        positive_id(job[field], 'job ' + field)
    expected_name = ROLES[role] + ' (' + RUNNERS[runner_os] + ')'
    require(job['run_id'] == run_id and job['run_attempt'] == actual_attempt
            and job['head_sha'] == source_commit and job['head_branch'] == source_branch
            and job['name'] == expected_name and job['workflow_name'] == 'CI'
            and job['status'] == 'completed' and job['conclusion'] == 'success',
            'retained job differs from the reported role, source or actual attempt')
    require(timestamp(run['created_at']) <= attempt_start(metadata, actual_attempt)
            <= timestamp(job['started_at']) <= timestamp(job['completed_at']) <= timestamp(run['updated_at']),
            'retained job cannot establish its actual execution interval')
    return job
