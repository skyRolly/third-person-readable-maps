"""Actual checkout and publication-order controls for both audit producers."""
from copy import deepcopy
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verify_audit_snapshot_source as source
import audit_snapshot_input as snapshot_input


class AuditSnapshotSourceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name).resolve()
        self.project = self.workspace / 'source'
        self.project.mkdir()
        self.environment = {key: value for key, value in os.environ.items()
                            if not key.upper().startswith('GIT_')}
        self.environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                                GIT_AUTHOR_NAME='Fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
                                GIT_COMMITTER_NAME='Fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid')
        self.git('init', '--quiet')
        (self.project / 'source.txt').write_text('source\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'fixture source')
        self.sha = self.git('rev-parse', 'HEAD')
        self.ref = 'refs/heads/candidate/mc-1.21.9-1.21.10'
        self.reports = self.workspace / source.REPORT_DIRECTORY
        self.reports.mkdir()
        self.report = self.reports / ('legacy_candidate_dependency_audit-audit-1219-' + self.sha + '.json')
        self.snapshot = {'version': 0, 'sha': self.sha, 'ref': self.ref, 'manifests': {}}
        self.report.write_text(json.dumps(self.snapshot), encoding='utf-8')

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.project), *args], env=self.environment,
                              capture_output=True, text=True, check=True).stdout.strip()

    def verify(self, **changes):
        args = {'workspace': self.workspace, 'project_root': self.project,
                'snapshot_path': str(self.report), 'source_sha': self.sha,
                'source_ref': self.ref, 'environment': self.environment}
        args.update(changes)
        return source.verify_snapshot(**args)

    def test_current_source_binds_exact_action_path_name_archive_and_bytes(self):
        original = self.report.read_bytes()
        for report in (self.report, self.report.relative_to(self.workspace)):
            with self.subTest(path=report):
                result = self.verify(snapshot_path=report)
                self.assertEqual(result['source_sha'], self.sha)
                self.assertEqual(result['source_ref'], self.ref)
                self.assertEqual(result['snapshot_sha256'], hashlib.sha256(original).hexdigest())
                self.assertEqual(result['snapshot_bytes'], len(original))
                self.assertEqual(result['snapshot_binding'], 'observed-only')
                self.assertEqual(result['artifact-name'], 'dependency-graph_' + self.report.name)
                self.assertEqual(result['snapshot'], 'dependency-graph-reports/' + self.report.name)
                self.assertEqual(result['upload-path'], '[d-d]ependency-graph-reports/' + self.report.name)
                self.assertEqual(glob.glob(result['upload-path'], root_dir=self.workspace),
                                 [result['snapshot']])
                self.assertEqual(self.report.read_bytes(), original)

    def test_project_root_is_the_worktree_not_an_ordinary_subdirectory(self):
        nested = self.project / 'ordinary-subdirectory'
        nested.mkdir()
        discovered = subprocess.run(['git', '-C', str(nested), 'rev-parse', 'HEAD'],
                                    env=self.environment, capture_output=True, text=True, check=True)
        self.assertEqual(discovered.stdout.strip(), self.sha)
        with self.assertRaisesRegex(ValueError, 'exact Git worktree root'):
            self.verify(project_root=nested)
        self.assertEqual(self.verify(project_root=nested / '..')['source_sha'], self.sha)

    def test_linked_worktree_is_accepted_at_its_own_root(self):
        linked = self.workspace / 'linked checkout'
        self.git('worktree', 'add', '--quiet', '--detach', str(linked), self.sha)
        self.assertTrue((linked / '.git').is_file())
        self.assertEqual(self.verify(project_root=linked)['source_sha'], self.sha)

    def test_source_and_snapshot_sha_and_full_branch_ref_must_all_match(self):
        for changes in ({'source_sha': 'a' * 40}, {'source_sha': '0' * 40},
                        {'source_sha': 'abc'}, {'source_ref': 'candidate/mc-1.21.9-1.21.10'},
                        {'source_ref': 'refs/tags/1.0.0'}, {'source_ref': 'refs/heads/'},
                        {'source_ref': 'refs/heads/invalid..ref'},
                        {'source_ref': 'refs/heads/other'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.verify(**changes)
        for field, value in (('sha', 'b' * 40), ('ref', 'refs/heads/other')):
            changed = deepcopy(self.snapshot)
            changed[field] = value
            self.report.write_text(json.dumps(changed), encoding='utf-8')
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'SHA or branch ref'):
                self.verify()
        self.report.write_text(json.dumps(self.snapshot), encoding='utf-8')
        (self.project / 'source.txt').write_text('changed source\n')
        self.git('commit', '--quiet', '-am', 'changed fixture source')
        with self.assertRaisesRegex(ValueError, 'checkout'):
            self.verify()

    def test_action_path_cannot_redirect_to_a_copy_alias_or_glob(self):
        copy = self.workspace / 'copy.json'
        copy.write_bytes(self.report.read_bytes())
        paths = [copy, self.reports, self.reports / '*.json', '',
                 self.reports / '..' / source.REPORT_DIRECTORY / self.report.name]
        for path in paths:
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.verify(snapshot_path=path)

    def test_report_filenames_cannot_inject_globs_or_action_outputs(self):
        original = self.report.read_bytes()
        self.report.unlink()
        for name in ('maps[dev].json', 'maps*.json', 'maps?.json', 'maps!.json',
                     'name\nartifact=other.json', '.hidden.json', '\u00e9.json'):
            path = self.reports / name
            path.write_bytes(original)
            try:
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'filename'):
                    self.verify(snapshot_path=path)
            finally:
                path.unlink()

    def test_missing_duplicate_or_symlinked_snapshots_are_rejected(self):
        other = self.reports / 'duplicate.json'
        other.write_bytes(self.report.read_bytes())
        with self.assertRaisesRegex(ValueError, 'exactly one'):
            self.verify()
        other.unlink()
        original = self.report.read_bytes()
        self.report.unlink()
        with self.assertRaisesRegex(ValueError, 'generated file'):
            self.verify()
        other.write_bytes(original)
        try:
            self.report.symlink_to(other)
        except OSError:
            self.skipTest('symlink creation requires filesystem permission')
        with self.assertRaisesRegex(ValueError, 'generated file'):
            self.verify()
        self.report.unlink()
        other.unlink()
        self.report.write_bytes(original)
        relocated = self.workspace / 'relocated-reports'
        self.reports.rename(relocated)
        self.reports.symlink_to(relocated, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'real directory'):
            self.verify()

    def test_json_is_bounded_unambiguous_and_an_object(self):
        raw_cases = ['[]', '{"sha":"a","sha":"b"}',
                     '{"nested":{"value":1,"value":2}}', '{"value":NaN}',
                     '{"sha":', '\ufeff{}']
        for raw in raw_cases:
            self.report.write_text(raw, encoding='utf-8')
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.verify()
        self.report.write_bytes(b' ' * 129)
        with patch.object(snapshot_input, 'MAX_JSON_BYTES', 128), self.assertRaisesRegex(ValueError, 'byte limit'):
            self.verify()

    def test_inherited_git_selectors_and_configuration_do_not_redirect_verification(self):
        env = {**self.environment, 'GIT_DIR': str(self.workspace / 'missing'),
               'GIT_WORK_TREE': str(self.workspace), 'GIT_CONFIG_PARAMETERS': "'unterminated"}
        self.assertEqual(self.verify(environment=env)['source_sha'], self.sha)

    def test_cli_emits_upload_inputs_only_after_successful_verification(self):
        output = self.workspace / 'github-output.txt'
        output.write_text('previous=value\n', encoding='utf-8')
        env = dict(self.environment, GITHUB_OUTPUT=str(output))
        command = [sys.executable, str(ROOT / 'scripts/verify_audit_snapshot_source.py'),
                   '--workspace', str(self.workspace), '--project-root', str(self.project),
                   '--snapshot', str(self.report), '--source-sha', self.sha, '--source-ref', self.ref]
        for key in ('sha', 'ref'):
            changed = deepcopy(self.snapshot)
            changed[key] = 'different'
            self.report.write_text(json.dumps(changed), encoding='utf-8')
            rejected = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(output.read_text(), 'previous=value\n')
        self.report.write_text(json.dumps(self.snapshot), encoding='utf-8')
        accepted = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertEqual(output.read_text().splitlines(), [
            'previous=value', 'artifact-name=dependency-graph_' + self.report.name,
            'upload-path=[d-d]ependency-graph-reports/' + self.report.name,
            'snapshot-sha256=' + hashlib.sha256(self.report.read_bytes()).hexdigest(),
            'snapshot-bytes=' + str(len(self.report.read_bytes()))])


def scalar(text, key, indentation):
    matches = re.findall(r'^' + ' ' * indentation + re.escape(key) + r':\s*(.*?)\s*$', text, re.M)
    if len(matches) != 1:
        raise AssertionError('expected one scalar: ' + key)
    return matches[0]


def mapping(step, key):
    matches = re.findall(r'^        ' + re.escape(key) + r':\n((?:          .*\n|\n)+)', step, re.M)
    if len(matches) != 1:
        raise AssertionError('expected one mapping: ' + key)
    return matches[0]


def audit_invocation(step, command):
    blocks = re.findall(r'^        run: \|[ \t]*\n((?:          .*\n|\n)+)', step, re.M)
    if len(blocks) != 1:
        raise AssertionError('expected one audit shell block')
    prefix = shlex.split('python3 ' + command)
    commands = []
    for line in blocks[0].replace('\\\n', '').splitlines():
        lexer = shlex.shlex(line, posix=True, punctuation_chars=';&|<>()')
        lexer.whitespace_split = True
        tokens = list(lexer)
        if tokens:
            commands.append(tokens)
    invocations = [tokens for tokens in commands if tokens[:len(prefix)] == prefix]
    if len(invocations) != 1:
        raise AssertionError('expected one audit invocation')
    setup = [['set', '-euo', 'pipefail']]
    if command == 'scripts/audit_dependencies.py --snapshot':
        setup.append(['test', '$(git -C source rev-parse HEAD)', '=', '$SOURCE_SHA'])
    if commands != [*setup, invocations[0]] or any(
            token and set(token) <= set(';&|<>()') for token in invocations[0]):
        raise AssertionError('audit must be standalone and preserve its failure status')
    return invocations[0]


class AuditSnapshotWorkflowTests(unittest.TestCase):
    WORKFLOWS = ('candidate-dependency-audit.yml', 'dependency-audit.yml')

    def assert_publication_contract(self, workflow, text):
        self.assertEqual(text.count('\n  audit:\n'), 1)
        job = text.split('\n  audit:\n', 1)[1]
        steps = re.findall(r'^      - .*?(?=^      - |\Z)', job, re.M | re.S)
        def one(fragment):
            found = [(index, step) for index, step in enumerate(steps) if fragment in step]
            self.assertEqual(len(found), 1, fragment)
            return found[0]
        generated_at, generated = one('uses: gradle/actions/dependency-submission@')
        verified_at, verified = one('run: python3 scripts/verify_audit_snapshot_source.py ')
        uploaded_at, uploaded = one('- name: Upload verified dependency snapshot\n')
        audit_command = ('scripts/audit_candidate_dependencies.py audit' if workflow.startswith('candidate-')
                         else 'scripts/audit_dependencies.py --snapshot')
        audited_at, audited = one(audit_command)
        self.assertLess(generated_at, verified_at)
        self.assertLess(verified_at, uploaded_at)
        self.assertLess(uploaded_at, audited_at)
        for step in (generated, verified, uploaded, audited):
            self.assertNotIn('continue-on-error:', step)
        self.assertEqual(scalar(generated, 'id', 8), 'dependencies')
        settings = mapping(generated, 'with')
        self.assertEqual(scalar(settings, 'dependency-graph', 10), 'generate')
        self.assertEqual(scalar(settings, 'github-token', 10), "''")
        self.assertEqual(scalar(settings, 'cache-read-only', 10), 'true')
        self.assertIn('no-github-credentials.init.gradle', settings)
        self.assertEqual(scalar(verified, 'id', 8), 'snapshot')
        action_output = '${{ steps.dependencies.outputs.dependency-graph-file }}'
        self.assertEqual(scalar(mapping(verified, 'env'), 'SNAPSHOT_PATH', 10), action_output)
        expected_sha = '${{ matrix.sha }}' if workflow.startswith('candidate-') else '${{ steps.source.outputs.sha }}'
        self.assertEqual(scalar(mapping(verified, 'env'), 'SOURCE_SHA', 10), expected_sha)
        self.assertEqual(scalar(mapping(verified, 'env'), 'SOURCE_REF', 10), 'refs/heads/${{ matrix.branch }}')
        self.assertEqual(scalar(verified, 'run', 8),
                         'python3 scripts/verify_audit_snapshot_source.py --project-root source '
                         '--snapshot "$SNAPSHOT_PATH" --source-sha "$SOURCE_SHA" --source-ref "$SOURCE_REF"')
        self.assertEqual(scalar(uploaded, 'if', 8), 'success()')
        self.assertRegex(scalar(uploaded, 'uses', 8), r'^actions/upload-artifact@[0-9a-f]{40}(?: #.*)?$')
        settings = mapping(uploaded, 'with')
        self.assertEqual(scalar(settings, 'name', 10), '${{ steps.snapshot.outputs.artifact-name }}')
        self.assertEqual(scalar(settings, 'path', 10), '${{ steps.snapshot.outputs.upload-path }}')
        self.assertEqual(scalar(settings, 'if-no-files-found', 10), 'error')
        self.assertEqual(scalar(settings, 'retention-days', 10), '14')
        self.assertEqual(scalar(mapping(audited, 'env'), 'SNAPSHOT_PATH', 10), action_output)
        self.assertEqual(scalar(mapping(audited, 'env'), 'SNAPSHOT_SHA256', 10),
                         '${{ steps.snapshot.outputs.snapshot-sha256 }}')
        self.assertEqual(scalar(mapping(audited, 'env'), 'SNAPSHOT_BYTES', 10),
                         '${{ steps.snapshot.outputs.snapshot-bytes }}')
        invocation = audit_invocation(audited, audit_command)
        for option, value in (('--snapshot', '$SNAPSHOT_PATH'), ('--expected-snapshot-sha256', '$SNAPSHOT_SHA256'),
                              ('--expected-snapshot-bytes', '$SNAPSHOT_BYTES')):
            self.assertEqual([invocation[i + 1:i + 2] for i, token in enumerate(invocation) if token == option],
                             [[value]], 'audit invocation must pass exactly one bound ' + option)
        self.assertNotIn('snapshots=(', audited)
        diagnostics_at, diagnostics = one('- name: Upload candidate advisory report\n' if workflow.startswith('candidate-')
                                          else '- name: Upload advisory report\n')
        upload_positions = [index for index, step in enumerate(steps)
                            if re.search(r'^        uses: actions/upload-artifact@|^      - uses: actions/upload-artifact@',
                                         step, re.M)]
        self.assertEqual(upload_positions, [uploaded_at, diagnostics_at],
                         'only the verified snapshot and advisory diagnostics may be uploaded')
        self.assertLess(audited_at, diagnostics_at)
        self.assertEqual(scalar(diagnostics, 'if', 8), 'always()')
        self.assertIn('gradle-tool-audit.json', mapping(diagnostics, 'with'))
        self.assertEqual(scalar(mapping(diagnostics, 'with'), 'retention-days', 10), '30')

    def test_both_audits_verify_before_upload_then_keep_security_failures_visible(self):
        for workflow in self.WORKFLOWS:
            with self.subTest(workflow=workflow):
                self.assert_publication_contract(workflow, (ROOT / '.github/workflows' / workflow).read_text())

    def test_audit_shell_cannot_mask_or_detach_the_audit_exit_status(self):
        for workflow in self.WORKFLOWS:
            text = (ROOT / '.github/workflows' / workflow).read_text()
            output = 'candidate-dependency-audit.json' if workflow.startswith('candidate-') else 'dependency-audit.json'
            marker = '--output ' + output + '\n'
            self.assertEqual(text.count(marker), 1)
            for suffix in (' || true', '||true', ' ; true', ' | cat', ' &'):
                with self.subTest(workflow=workflow, suffix=suffix), self.assertRaisesRegex(
                        AssertionError, 'standalone and preserve'):
                    self.assert_publication_contract(workflow, text.replace(marker, marker.rstrip('\n') + suffix + '\n'))

    def test_mutations_cannot_publish_unverified_or_different_snapshots(self):
        for workflow in self.WORKFLOWS:
            text = (ROOT / '.github/workflows' / workflow).read_text()
            replacements = [('dependency-graph: generate\n', 'dependency-graph: generate-and-upload\n'),
                            ('id: dependencies\n', 'id: other\n'),
                            ('id: snapshot\n', 'id: unrelated\n'),
                            ('if: success()\n', 'if: always()\n'),
                            ('--source-ref "$SOURCE_REF"', '--source-ref "$SOURCE_SHA"'),
                            ('SOURCE_REF: refs/heads/${{ matrix.branch }}', 'SOURCE_REF: refs/tags/1.0.0'),
                            ('path: ${{ steps.snapshot.outputs.upload-path }}', 'path: dependency-graph-reports/*.json'),
                            ('retention-days: 14', 'retention-days: 7'),
                            ('id: snapshot\n', 'id: snapshot\n        continue-on-error: true\n'),
                            ('SNAPSHOT_SHA256: ${{ steps.snapshot.outputs.snapshot-sha256 }}',
                             'SNAPSHOT_SHA256: ${{ steps.dependencies.outputs.snapshot-sha256 }}'),
                            ('SNAPSHOT_BYTES: ${{ steps.snapshot.outputs.snapshot-bytes }}',
                             'SNAPSHOT_BYTES: 0'),
                            ('--expected-snapshot-sha256 "$SNAPSHOT_SHA256"', ''),
                            ('--expected-snapshot-bytes "$SNAPSHOT_BYTES"', ''),
                            ('--snapshot "$SNAPSHOT_PATH"', '--snapshot other.json')]
            for before, after in replacements:
                with self.subTest(workflow=workflow, mutation=after):
                    self.assertIn(before, text)
                    with self.assertRaises(AssertionError):
                        self.assert_publication_contract(workflow, text.replace(before, after))
            verified = re.search(r'^      - name: Verify generated audit snapshot source\n.*?(?=^      - )',
                                 text, re.M | re.S).group()
            uploaded = re.search(r'^      - name: Upload verified dependency snapshot\n.*?(?=^      - )',
                                 text, re.M | re.S).group()
            with self.subTest(workflow=workflow, mutation='upload before verification'), self.assertRaises(AssertionError):
                self.assert_publication_contract(workflow, text.replace(verified + uploaded, uploaded + verified))
            with self.subTest(workflow=workflow, mutation='missing verifier'), self.assertRaises(AssertionError):
                self.assert_publication_contract(workflow, text.replace(verified, ''))
            extra = ('      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9\n'
                     '        with:\n          name: unverified\n'
                     '          path: dependency-graph-reports/*.json\n')
            with self.subTest(workflow=workflow, mutation='unnamed early upload'), self.assertRaises(AssertionError):
                self.assert_publication_contract(workflow, text.replace(verified, extra + verified))

    def test_snapshot_identity_arguments_in_a_shell_comment_do_not_bind_the_invocation(self):
        flags = '--expected-snapshot-sha256 "$SNAPSHOT_SHA256" --expected-snapshot-bytes "$SNAPSHOT_BYTES"'
        next_step = '      - name: Query upstream Gradle build-tool advisories\n'
        for workflow in self.WORKFLOWS:
            original = (ROOT / '.github/workflows' / workflow).read_text()
            self.assertEqual(original.count(flags), 1)
            changed = original.replace(flags, ' ').replace(next_step, '          # ' + flags + '\n' + next_step)
            self.assertIn(flags, changed)
            with self.subTest(workflow=workflow), self.assertRaisesRegex(AssertionError, 'bound --expected-snapshot'):
                self.assert_publication_contract(workflow, changed)


if __name__ == '__main__':
    unittest.main()
