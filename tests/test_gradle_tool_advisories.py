"""Exercise the source-bound upstream Gradle advisory gate and its workflow wiring."""
from copy import deepcopy
import contextlib
import hashlib
import io
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import audit_gradle_tool as audit


def advisory(identifier, expression, severity='high', name='org.gradle:gradle-core'):
    return {'ghsa_id': identifier, 'state': 'published', 'withdrawn_at': None,
            'summary': 'Example build-tool issue', 'severity': severity,
            'updated_at': '2026-11-21T00:00:00Z',
            'vulnerabilities': [{'package': {'name': name, 'ecosystem': 'maven'},
                                 'vulnerable_version_range': expression,
                                 'patched_versions': '9.9.2'}]}


class Response:
    def __init__(self, value): self.value = value
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self, size): return json.dumps(self.value).encode()


class GradleToolAdvisoryTests(unittest.TestCase):
    def test_git_source_inspection_ignores_inherited_git_and_token_settings(self):
        inherited={'PATH':'synthetic-path','GIT_DIR':'synthetic-directory',
                   'git_replace_ref_base':'synthetic-replacement',
                   'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'synthetic-config',
                   'GH_TOKEN':'fixed-synthetic-placeholder',
                   'GITHUB_TOKEN':'fixed-synthetic-placeholder'}
        with patch.dict(os.environ,inherited,clear=True):
            env=audit.git_inspection_environment()
        self.assertEqual(env['PATH'],'synthetic-path')
        for name in ('GIT_DIR','git_replace_ref_base','GIT_CONFIG_COUNT','GIT_CONFIG_KEY_0',
                     'GH_TOKEN','GITHUB_TOKEN'):
            self.assertNotIn(name,env)
        self.assertEqual(env['GIT_NO_REPLACE_OBJECTS'],'1')
        self.assertEqual(env['GIT_NO_LAZY_FETCH'],'1')
        self.assertEqual(env['GIT_ALLOW_PROTOCOL'],'')
        self.assertEqual(env['GIT_CONFIG_NOSYSTEM'],'1')
        self.assertEqual(env['GIT_CONFIG_GLOBAL'],os.devnull)

    def test_source_audit_uses_isolated_git_for_both_source_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            path=root/'gradle/wrapper/gradle-wrapper.properties'
            path.parent.mkdir(parents=True)
            raw=(b'distributionBase=GRADLE_USER_HOME\n'
                 b'distributionPath=wrapper/dists\n'
                 b'distributionSha256Sum='+b'a'*64+b'\n'
                 b'distributionUrl=https\\://services.gradle.org/distributions/gradle-9.9.4-bin.zip\n'
                 b'zipStoreBase=GRADLE_USER_HOME\nzipStorePath=wrapper/dists\n')
            path.write_bytes(raw)
            source='a'*40
            fake={'PATH':'synthetic-path','GIT_DIR':'synthetic-directory',
                  'GH_TOKEN':'fixed-synthetic-placeholder'}
            with patch.dict(os.environ,fake,clear=True), \
                    patch.object(audit, 'publisher_policy_active', return_value=False), \
                    patch.object(audit.subprocess,'check_output',side_effect=[source+'\n',raw]) as git:
                with self.assertRaisesRegex(ValueError,'awaits independent security review'):
                    audit.audit(root,source)
            self.assertEqual(git.call_count,2)
            for call in git.call_args_list:
                self.assertEqual(call.args[0][:4],['git','--no-replace-objects','-C',str(root)])
                self.assertNotIn('GIT_DIR',call.kwargs['env'])
                self.assertNotIn('GH_TOKEN',call.kwargs['env'])
                self.assertEqual(call.kwargs['env']['GIT_NO_REPLACE_OBJECTS'],'1')
                self.assertEqual(call.kwargs['timeout'],30)

    def test_metadata_decision_requires_the_integrated_source(self):
        # A proposal and a local branch label are insufficient.
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ, audit.git_inspection_environment(), clear=True):
            checkout = Path(directory)
            path = checkout / 'scripts/audit_gradle_tool.py'
            path.parent.mkdir()
            git = ['git', '-C', directory, '-c', 'user.name=Test', '-c', 'user.email=fixture@example.invalid']
            subprocess.run(git + ['init', '-q', '-b', 'main'], check=True)

            def save(contents):
                path.write_bytes(contents)
                subprocess.run(git + ['add', '.'], check=True)
                subprocess.run(git + ['commit', '-qm', 'fixture'], check=True)
                return subprocess.check_output(git + ['rev-parse', 'HEAD'], text=True).strip()

            old = save(b'previous producer\n')
            new = save(b'proposed producer\n')
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertFalse(audit.integrated_producer(checkout, digest))
            # A detached checkout on the exact main event is used by release builds.
            main = dict(GITHUB_ACTIONS='true', GITHUB_REPOSITORY='skyRolly/third-person-readable-maps',
                        GITHUB_REPOSITORY_ID='1444647729', GITHUB_REF='refs/heads/main', GITHUB_SHA=new)
            with patch.dict(os.environ, main):
                self.assertTrue(audit.integrated_producer(checkout, digest))
                for key, value in [('GITHUB_SHA', old), ('GITHUB_SHA', 'HEAD'),
                                   ('GITHUB_REF', 'refs/pull/1/merge'),
                                   ('GITHUB_REPOSITORY', 'another/repository'), ('GITHUB_REPOSITORY_ID', '1')]:
                    with self.subTest(field=key), patch.dict(os.environ, {key: value}):
                        self.assertFalse(audit.integrated_producer(checkout, digest))
            review = dict(main, GITHUB_REF='refs/heads/reviewed')
            with patch.dict(os.environ, review):
                self.assertFalse(audit.integrated_producer(checkout, digest))
            subprocess.run(git + ['update-ref', 'refs/remotes/origin/main', old], check=True)
            self.assertFalse(audit.integrated_producer(checkout, digest))
            with patch.dict(os.environ, review):
                self.assertFalse(audit.integrated_producer(checkout, digest))
            subprocess.run(git + ['update-ref', 'refs/remotes/origin/main', new], check=True)
            self.assertTrue(audit.integrated_producer(checkout, digest))
            with patch.dict(os.environ, review):
                self.assertTrue(audit.integrated_producer(checkout, digest))
            with patch.dict(os.environ, dict(main, GITHUB_REF='refs/pull/1/merge')):
                self.assertTrue(audit.integrated_producer(checkout, digest))
            self.assertFalse(audit.integrated_producer(checkout, '0' * 64))
            path.write_bytes(b'changed after approval\n')
            self.assertFalse(audit.integrated_producer(checkout, digest))

    def test_admission_binds_the_complete_metadata_policy(self):
        with patch.object(audit, 'integrated_producer', return_value=True):
            self.assertTrue(audit.publisher_policy_active())
            key = next(iter(audit.KNOWN_UPDATES))
            for pin, value in [('KNOWN_UPDATES', '2031-02-01T00:00:00Z'), ('KNOWN_METADATA_SHA256', '0' * 64)]:
                changed = dict(getattr(audit, pin))
                changed[key] = value
                for altered in [changed, {}, {k: v for k, v in changed.items() if k != key}]:
                    with self.subTest(pin=pin, count=len(altered)), patch.object(audit, pin, altered):
                        self.assertFalse(audit.publisher_policy_active())
            with patch.object(audit, 'METADATA_PATH', ROOT / 'README.md'):
                self.assertFalse(audit.publisher_policy_active())
        with patch.object(audit, 'integrated_producer', return_value=False):
            self.assertFalse(audit.publisher_policy_active())

    def test_git_timeout_reports_incomplete_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory)/'audit.json'
            argv=['audit_gradle_tool.py','--root',directory,'--source-sha','a'*40,'--output',str(output)]
            with patch.object(sys,'argv',argv), \
                    patch.object(audit,'audit',side_effect=subprocess.TimeoutExpired('git',30)), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(audit.main(),2)
            self.assertEqual(json.loads(output.read_text())['status'],'incomplete')

    def test_numeric_and_historical_upstream_ranges(self):
        for current, expression, expected in [
            ('9.8.2', '>= 9.0.0, <= 9.9.0', True),
            ('9.9.1', '>= 9.0.0, <= 9.9.0', False),
            ('9.9.1', '>= 9.0.0, <= 9.9.1', True),
            ('9.9.2', '>= 9.0.0, <= 9.9.1', False),
            ('8.1.1', '<7.6.1, [8.0,8.1.1]', True),
            ('8.2.0', '<7.6.1, [8.0,8.1.1]', False),
            ('6.4.9', '4.5 through 6.4.x', True),
            ('6.5.0', '4.5 through 6.4.x', False),
            ('7.6.0', '6.2 to 7.6', True),
            ('8.12.0', '8.12', True),
        ]:
            with self.subTest(current=current, expression=expression):
                self.assertEqual(audit.affected(current, expression), expected)
        with self.assertRaisesRegex(ValueError, 'unsupported advisory version range'):
            audit.affected('9.9.2', 'something ambiguous')

    def test_upstream_filter_and_fail_closed_pages(self):
        rows = [advisory('GHSA-aaaa-bbbb-cccc', '>= 9.0.0, <= 9.9.0', 'critical'),
                advisory('GHSA-dddd-eeee-ffff', '>= 9.0.0, <= 9.9.1'),
                advisory('GHSA-gggg-hhhh-jjjj', '< 6.0', name='Gradle')]
        self.assertEqual(len(audit.upstream('9.8.2', lambda page: rows, {})), 2)
        self.assertEqual(len(audit.upstream('9.9.1', lambda page: rows, {})), 1)
        self.assertEqual(audit.upstream('9.9.2', lambda page: rows, {}), [])
        with self.assertRaisesRegex(ValueError, 'duplicate upstream advisory'):
            audit.upstream('9.8.2', lambda page: [rows[0], rows[0]], {})
        bad = advisory('GHSA-kkkk-mmmm-nnnn', 'not a supported range')
        with self.assertRaisesRegex(ValueError, 'unsupported advisory version range'):
            audit.upstream('9.9.2', lambda page: [bad], {})
        bad = dict(rows[0], state='unknown')
        with self.assertRaisesRegex(ValueError, 'unknown upstream advisory state'):
            audit.upstream('9.9.2', lambda page: [bad], {})
        bad = dict(rows[0], vulnerabilities=[])
        with self.assertRaisesRegex(ValueError, 'missing upstream affected versions'):
            audit.upstream('9.9.2', lambda page: [bad], {})
        bad = advisory('GHSA-pppp-qqqq-rrrr', '< 9.0', name='unexpected-package')
        with self.assertRaisesRegex(ValueError, 'unsupported upstream advisory package'):
            audit.upstream('9.9.2', lambda page: [bad], {})
        with self.assertRaisesRegex(ValueError, 'disappeared; review required'):
            audit.upstream('9.9.2', lambda page: [], {'GHSA-aaaa-bbbb-cccc': '2026-11-21T00:00:00Z'})
        with self.assertRaisesRegex(ValueError, 'changed or was withdrawn; review required'):
            audit.upstream('9.9.2', lambda page: [rows[0]], {'GHSA-aaaa-bbbb-cccc': 'older'})

    def test_medium_upstream_severity_remains_a_failing_match(self):
        row = advisory('GHSA-aaaa-bbbb-cccc', '< 6.7', 'medium')
        matches = audit.upstream('6.6', lambda page: [row], {})
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]['severity'], 'medium')
        self.assertEqual(audit.upstream('6.7', lambda page: [row], {}), [])
        row['severity'] = 'unexpected'
        with self.assertRaisesRegex(ValueError, 'incomplete upstream advisory'):
            audit.upstream('6.6', lambda page: [row], {})

    def test_captured_upstream_metadata_still_rejects_new_or_changed_findings(self):
        path = ROOT / 'docs/dependency-evidence/gradle-upstream-feed-2026-12-16-metadata.json'
        evidence = json.loads(path.read_text(encoding='ascii'))
        self.assertEqual(evidence['independent_security_review'], 'pending')
        self.assertIs(evidence['security_acceptance'], False)
        rows = evidence['advisories']
        captured = {}
        for row in rows:
            if row['ghsa_id'] in audit.KNOWN_UPDATES:
                normalized = dict(row, vulnerabilities=sorted(row['vulnerabilities'], key=audit.canonical_metadata))
                captured[row['ghsa_id']] = hashlib.sha256(audit.canonical_metadata(normalized).encode('ascii')).hexdigest()
        self.assertEqual(audit.KNOWN_METADATA_SHA256, captured)
        self.assertEqual(audit.upstream('9.9.4', lambda page: rows, audit.KNOWN_UPDATES), [])
        changed = [dict(row, updated_at='changed') if row['ghsa_id'] == 'GHSA-3cfg-jpcr-gfp3' else row
                   for row in rows]
        with self.assertRaisesRegex(ValueError, 'changed or was withdrawn; review required'):
            audit.upstream('9.9.4', lambda page: changed, audit.KNOWN_UPDATES)
        missing = [row for row in rows if row['ghsa_id'] != 'GHSA-3cfg-jpcr-gfp3']
        with self.assertRaisesRegex(ValueError, 'disappeared; review required'):
            audit.upstream('9.9.4', lambda page: missing, audit.KNOWN_UPDATES)
        added = rows + [advisory('GHSA-aaaa-bbbb-cccc', '<= 9.9.4', 'medium')]
        matches = audit.upstream('9.9.4', lambda page: added, audit.KNOWN_UPDATES)
        self.assertEqual([item['id'] for item in matches], ['GHSA-aaaa-bbbb-cccc'])

    def test_pinned_metadata_is_checked_even_when_timestamp_is_unchanged(self):
        identifier = 'GHSA-aaaa-bbbb-cccc'
        row = advisory(identifier, '< 9.9.4')
        row['description'] = 'Synthetic advisory description'
        reviewed = dict(row, description_sha256=hashlib.sha256(row['description'].encode()).hexdigest())
        del reviewed['description']
        raw = json.dumps(reviewed, sort_keys=True, separators=(',', ':')).encode('ascii')
        with patch.object(audit, 'KNOWN_UPDATES', {identifier: row['updated_at']}), \
             patch.object(audit, 'KNOWN_METADATA_SHA256', {identifier: hashlib.sha256(raw).hexdigest()}, create=True):
            self.assertEqual(audit.upstream('9.9.4', lambda page: [row]), [])
            changes = [dict(row, description='Updated synthetic description'), dict(row, severity='medium')]
            changed_range = deepcopy(row)
            changed_range['vulnerabilities'][0]['vulnerable_version_range'] = '< 9.9.1'
            changes.append(changed_range)
            for current in changes:
                with self.subTest(current=current), self.assertRaisesRegex(ValueError, 'advisory metadata changed'):
                    audit.upstream('9.9.4', lambda page: [current])

    def test_real_cli_rejects_affected_version_and_invalid_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); path = root / 'gradle/wrapper/gradle-wrapper.properties'
            path.parent.mkdir(parents=True)
            path.write_bytes(('distributionBase=GRADLE_USER_HOME\ndistributionPath=wrapper/dists\n'
                              'distributionSha256Sum=' + 'a' * 64 + '\n'
                              'distributionUrl=https\\://services.gradle.org/distributions/gradle-9.8.2-bin.zip\n'
                              'zipStoreBase=GRADLE_USER_HOME\nzipStorePath=wrapper/dists\n').encode('ascii'))
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            subprocess.run(['git', '-C', str(root), 'add', '.'], check=True)
            subprocess.run(['git', '-C', str(root), '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                            'commit', '-qm', 'fixture'], check=True)
            sha = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
            self.assertEqual(path.read_bytes(), subprocess.check_output([
                'git', '-C', str(root), 'show', sha + ':gradle/wrapper/gradle-wrapper.properties']))
            output = root / 'report.json'; row = advisory('GHSA-aaaa-bbbb-cccc', '<= 9.9.0', 'critical')
            argv = ['audit_gradle_tool.py', '--root', str(root), '--source-sha', sha, '--output', str(output)]
            with patch.object(sys, 'argv', argv), patch.object(audit, 'publisher_policy_active', return_value=False), \
                    patch.object(audit, 'open_request') as request, \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(audit.main(), 2)
                request.assert_not_called()
            pending = json.loads(output.read_text())
            self.assertEqual(pending['status'], 'incomplete')
            producer = hashlib.sha256((ROOT / 'scripts/audit_gradle_tool.py').read_bytes()).hexdigest()
            self.assertEqual(pending['auditor_sha256'], producer)
            self.assertIn('awaits independent security review', pending['error'])
            for severity in ('critical', 'medium'):
                with self.subTest(severity=severity):
                    row['severity'] = severity
                    with patch.object(sys, 'argv', argv), patch.object(audit, 'KNOWN_UPDATES', {}), \
                            patch.object(audit, 'KNOWN_METADATA_SHA256', {}), \
                            patch.object(audit, 'publisher_policy_active', return_value=True), \
                            patch.object(audit, 'open_request', return_value=Response([row])), \
                            contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(audit.main(), 1)
                    report = json.loads(output.read_text()); self.assertEqual(report['source_sha'], sha)
                    self.assertEqual(report['auditor_sha256'], producer)
                    self.assertEqual(report['advisories'][0]['severity'], severity)
                    self.assertTrue(report['failing'])
                    self.assertFalse(report['risk_accepted'])
            path.write_bytes(path.read_bytes().replace(b'9.8.2', b'9.9.2'))
            subprocess.run(['git', '-C', str(root), 'add', '.'], check=True)
            subprocess.run(['git', '-C', str(root), '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                            'commit', '-qm', 'fixed fixture'], check=True)
            sha = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
            argv[argv.index('--source-sha') + 1] = sha
            with patch.object(sys, 'argv', argv), patch.object(audit, 'KNOWN_UPDATES', {}), \
                    patch.object(audit, 'KNOWN_METADATA_SHA256', {}), \
                    patch.object(audit, 'publisher_policy_active', return_value=True), \
                    patch.object(audit, 'open_request', return_value=Response([row])), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(audit.main(), 0)
            report = json.loads(output.read_text())
            self.assertEqual(report['advisories'], [])
            self.assertEqual(report['auditor_sha256'], producer)
            with patch.object(sys, 'argv', argv), patch.object(audit, 'publisher_policy_active', return_value=True), \
                    patch.object(audit, 'open_request', side_effect=OSError('offline')), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(audit.main(), 2)
            self.assertEqual(json.loads(output.read_text())['status'], 'incomplete')
            path.write_bytes(path.read_bytes() + b'# uncommitted change\n')
            with patch.object(sys, 'argv', argv), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(audit.main(), 2)
            dirty = json.loads(output.read_text())
            self.assertEqual(dirty['status'], 'incomplete')
            self.assertEqual(dirty['error'], 'Wrapper properties differ from the pinned commit')

    def test_api_failure_is_incomplete_and_not_a_passing_scan(self):
        with patch.object(audit, 'open_request', side_effect=OSError('network unavailable')):
            with self.assertRaisesRegex(OSError, 'network unavailable'):
                audit.upstream('9.9.2')
        with self.assertRaisesRegex(ValueError, 'unexpected upstream advisory redirect'):
            audit.RejectRedirect().redirect_request(None, None, 302, '', {}, 'https://other.example/')

    def test_off_main_producer_check_uses_the_coordination_checkout(self):
        for name, label in [('ci.yml', 'Checkout coordination tools'),
                            ('dependency-audit.yml', 'Checkout coordination tools'),
                            ('candidate-dependency-audit.yml', 'Checkout coordination tools'),
                            ('release.yml', 'Checkout coordination preflight')]:
            with self.subTest(workflow=name):
                workflow = (ROOT / '.github/workflows' / name).read_text(encoding='ascii')
                if name == 'ci.yml':
                    job = re.search(r'(?ms)^  coordination:\n(.*?)(?=^  \S|\Z)', workflow)
                    self.assertIsNotNone(job)
                    workflow = job[1]
                    self.assertIn('run: python3 scripts/validate_current_evidence.py', workflow)
                marker = '      - name: ' + label + '\n'
                self.assertEqual(workflow.count(marker), 1)
                step = workflow.split(marker)[1].split('\n      - ', 1)[0]
                self.assertRegex(step, r'^        uses: actions/checkout@[a-f0-9]{40}\b')
                expected = []
                if name == 'release.yml':
                    expected.extend(['ref: ${{ github.sha }}', 'path: .coordination-tools'])
                expected.extend(["fetch-depth: ${{ github.ref == 'refs/heads/main' && '1' || '0' }}",
                                 'persist-credentials: false'])
                self.assertEqual(step.split('\n        with:\n')[1].splitlines(),
                                 ['          ' + line for line in expected])

    def test_audits_and_release_execute_the_source_bound_check(self):
        for name, label in [('dependency-audit.yml', 'dependency-audit.json'),
                            ('candidate-dependency-audit.yml', 'candidate-dependency-audit.json')]:
            workflow = (ROOT / '.github/workflows' / name).read_text()
            self.assertIn('audit_gradle_tool.py --root source --source-sha "$SOURCE_SHA"', workflow)
            self.assertIn('gradle-tool-audit.json', workflow)
            self.assertIn(label, workflow)
            self.assertIn('if: always()', workflow[workflow.index('Query upstream Gradle build-tool advisories'):])
        workflow = (ROOT / '.github/workflows/release.yml').read_text()
        check = workflow.index('audit_gradle_tool.py --root . --source-sha "$SOURCE_SHA"')
        self.assertLess(workflow.index('verify_gradle_wrapper.py --root .'), check)
        self.assertLess(check, workflow.index('./gradlew', check))


if __name__ == '__main__':
    unittest.main()
