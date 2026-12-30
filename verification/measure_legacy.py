"""Collect ordinary uncached dependency resolution on the listed owner-integrated sources.

The controller observes a separate checkout. This is not the product generator,
an audit, a writer input, or a release approval. It has no submission mode.
"""
from datetime import datetime, timezone
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
CONTROL = HERE.parent
REPOSITORY = 'skyRolly/third-person-readable-maps'
BRANCH = 'codex/legacy-owner-1fd751bdf2abf346'
TOOL_COMMIT = '7349fa8b7dd2560bcf26f0ce5490c230f67f725a'
TOOLS = {
    'generate_dependency_snapshot': 'cd8ab144e05930085760ed39bdd2e5ede8fe75fea6c6f48ed69d94e9f7e1f419',
    'verify_dependency_snapshot_source': '5e9a8992e29660b6426bda61e5ee6d75e6e4b669441bfb6c8b6231f0ffabedcf',
}
INDEX_PIN = '1fd751bdf2abf3466149174e61a92ffb42b8305dd6d2efe47ba5c4ba03d9a65c'
WRAPPER = '2730fb13bf46b091a141f8adbbb178b299bb0f67831aaeffd2f3fc4a91402481'
FILTER = '27b3fe80b948b934f0e472959d41287aaf8d1933c4584ee3faa5067c838ab3bb'
TASK = ':ForceDependencyResolutionPlugin_resolveAllDependencies'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def checked(path, expected):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 1048576, 'review input type')
    raw = path.read_bytes()
    require(digest(raw) == expected, 'unexpected review input ' + path.name)
    return raw


def library(root, name):
    location = root / 'scripts' / (name + '.py')
    checked(location, TOOLS[name])
    spec = importlib.util.spec_from_file_location(name, location)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def slot(pr):
    slots = json.loads(checked(HERE / 'legacy-inputs.json', INDEX_PIN))
    require(set(slots) == set(('233', '235', '238', '239', '240')) and pr in slots, 'unexpected review request')
    item = slots[pr]
    require(item['branch'] == 'mc/' + item['group'] and
            re.fullmatch('[0-9a-f]{40}', item['source']) and item['source'] not in (item['base'], item['reviewed']), 'source selection')
    return item


def context(pr, item, env, event):
    ref = 'refs/heads/' + BRANCH
    controller = env['GITHUB_SHA']
    require(env['GITHUB_EVENT_NAME'] == 'push' and env['GITHUB_REPOSITORY'] == REPOSITORY and
            event['repository']['full_name'] == REPOSITORY and env['GITHUB_REF'] == event['ref'] == ref and
            controller == env['GITHUB_WORKFLOW_SHA'] == event['after'] and re.fullmatch('[0-9a-f]{40}', controller)
            and controller != '0' * 40 and not event['deleted'] and not event['forced'], 'controller event')
    run = int(env['GITHUB_RUN_ID'])
    attempt = int(env['GITHUB_RUN_ATTEMPT'])
    require(run > 0 and attempt > 0 and controller != item['source'], 'controller run')
    return dict(event='push', controller=controller, controller_ref=ref, run_id=run, attempt=attempt,
                review=int(pr), source_commit=item['source'], source_tree=item['tree'],
                source_ref='refs/heads/' + item['branch'], group=item['group'], tools=TOOL_COMMIT,
                submitted=False, audit_executed=False, production_eligible=False, release_approved=False)


def inventory(project, item, tools, verifier):
    env = tools.tool_environment()
    require(verifier.actual_head(project, env) == item['source'], 'review source moved')
    tree, entries = verifier.source_inventory(project, env, item['source'])
    raw = tools.canonical(dict(source_commit=item['source'], source_tree=tree, files=entries))
    require(tree == item['tree'] and len(entries) == item['files'] and digest(raw) == item['checkout_sha256'],
            'reviewed source inputs differ')
    return raw


def catalog(graph, identity, label):
    job = graph.get('job', {})
    require(graph['sha'] == identity['source_commit'] and graph['ref'] == identity['source_ref'] and
            job.get('id') == str(identity['run_id']) and job.get('correlator') == label, 'graph source or job')
    manifests = graph.get('manifests')
    require(isinstance(manifests, dict) and manifests, 'missing manifests')
    coords = set()
    for document in manifests.values():
        components = document['resolved']
        require(isinstance(components, dict) and components, 'empty manifest')
        for package in components.values():
            purl = package['package_url']
            require(re.fullmatch(r'pkg:maven/[^\s@]+@[^\s?#]+(?:\?[^\s#]+)?', purl), 'unknown package')
            coordinate = unquote(purl.split('?', 1)[0])
            require(re.fullmatch(r'pkg:maven/[^\s/@]+/[^\s/@]+@[^\s/@]+', coordinate), 'unknown coordinate')
            coords.add(coordinate)
    return sorted(coords)


def final_bounds(packages, item, tools):
    require(item['missing'] in packages, 'intermediary absent from clean review graph')
    require(len(packages) == item['expected_count'] and
            digest(tools.canonical(packages)) == item['gradle_packages_sha256'],
            'review package selection changed')


def main(pr):
    require(sys.platform == 'linux', 'Linux resolution required')
    item = slot(pr)
    root = Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True)
    require(root / 'control' == CONTROL, 'controller path')
    source = root / 'product'
    code = root / 'tools'
    tools = library(code, 'generate_dependency_snapshot')
    verifier = library(code, 'verify_dependency_snapshot_source')
    env = tools.tool_environment()
    require(verifier.actual_head(code, env) == TOOL_COMMIT, 'tool checkout')
    event, _ = tools.read_json(os.environ['GITHUB_EVENT_PATH'])
    identity = context(pr, item, os.environ, event)
    require(verifier.actual_head(CONTROL, env) == identity['controller'], 'controller checkout')
    output = Path(os.environ['RUNNER_TEMP']).resolve(strict=True) / 'legacy-review'
    require(not output.exists() and root not in output.parents, 'output scope')
    output.mkdir()
    proof = output / 'observations'
    proof.mkdir()
    wrapper = CONTROL / 'scripts/verify_gradle_wrapper.py'
    guard = CONTROL / '.github/gradle/no-github-credentials.init.gradle'
    checked(wrapper, WRAPPER)
    checked(source / 'scripts/verify_gradle_wrapper.py', WRAPPER)
    checked(guard, FILTER)
    checked(source / '.github/gradle/no-github-credentials.init.gradle', FILTER)
    initial = inventory(source, item, tools, verifier)
    (proof / 'checkout.json').write_bytes(initial)
    # Reuse the maintained allowlisted process environment. The review uses
    # a distinct graph label and never creates a submission envelope.
    child, location = tools.child_environment(source, output, identity, os.environ)
    label = 'legacy-review-pr-' + pr + '-attempt-' + str(identity['attempt'])
    child['GITHUB_DEPENDENCY_GRAPH_JOB_CORRELATOR'] = label
    graph = location.parent / (label + '.json')
    init = Path(child['GRADLE_USER_HOME']) / 'init.d/gradle-actions.github-dependency-graph.init.gradle'
    require(not graph.exists() and init.is_file() and not init.is_symlink(), 'graph setup')
    command = [str(source / 'gradlew'), '--no-daemon', '--no-configuration-cache', '--console=plain',
               '--refresh-dependencies', '--init-script', str(guard), '-Dorg.gradle.configureondemand=false',
               '-Dorg.gradle.unsafe.isolated-projects=false', '-Dorg.gradle.isolated-projects=false', TASK]
    started = datetime.now(timezone.utc).isoformat()
    log_path = output / 'private.log'
    with log_path.open('xb') as stream:
        for args, seconds in (([sys.executable, '-I', '-B', str(wrapper), '--root', str(source)], 120),
                              (command, 1200)):
            task = subprocess.run(args, cwd=source, env=child, stdout=stream, stderr=subprocess.STDOUT,
                                  stdin=subprocess.DEVNULL, timeout=seconds)
            if task.returncode != 0:
                break
    require(log_path.stat().st_size <= 16777216, 'unexpected diagnostic length')
    log = log_path.read_bytes()
    final = inventory(source, item, tools, verifier)
    require(initial == final, 'tracked source boundary changed')
    # Keep raw build output private to the runner. Only selected status lines
    # and numeric HTTP statuses may be carried into review artifacts.
    excerpts = [s.decode('ascii') for s in log.splitlines()
                if re.fullmatch(rb'Verified Gradle 9\.9\.4 wrapper checksums|BUILD SUCCESSFUL in [0-9hms ]+', s)]
    result = dict(identity, before=digest(initial), after=digest(final), wrapper_sha256=WRAPPER, guard_sha256=FILTER,
                  observed=excerpts, init_sha256=digest(init.read_bytes()), exit=task.returncode, started=started,
                  completed=datetime.now(timezone.utc).isoformat(), process_environment=sorted(child),
                  log_sha256=digest(log), task=TASK, cache_restored=False, refresh_dependencies=True,
                  http_statuses=sorted(set(int(n) for n in re.findall(rb'status code ([0-9]{3})', log))))
    (proof / 'boundary.json').write_bytes(tools.canonical(result))
    require(task.returncode == 0 and len(excerpts) == 2 and excerpts[0] == 'Verified Gradle 9.9.4 wrapper checksums'
            and excerpts[1].startswith('BUILD SUCCESSFUL in '), 'wrapper or clean resolution failure')
    require(graph.is_file() and not graph.is_symlink(), 'missing dependency report')
    parsed, raw = tools.read_json(graph)
    packages = catalog(parsed, identity, label)
    (proof / 'gradle-inventory.json').write_bytes(raw)
    observed = dict(identity, packages=packages, graph_sha256=digest(raw), checkout=digest(initial),
                    previous_ordinary_pr_graph=item['ordinary_graph_sha256'], baseline=item['base'],
                    integrated_from=item['reviewed'], product_push_graph=item['push_graph'],
                    product_push_run=item['push_run'], product_push_attempt=item['push_attempt'])
    (proof / 'comparison.json').write_bytes(tools.canonical(observed))
    final_bounds(packages, item, tools)
    print('Exact review inventory verified', pr, item['source'], len(packages), digest(raw))


if __name__ == '__main__':
    main(sys.argv[1])
