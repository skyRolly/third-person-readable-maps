"""Exercise the hosted shared-verifier entrypoint with distinct Git origins."""
import json
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import git_fixture_env

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_candidate_monitoring_ancestry as ancestry
import check_shared_verifier_sync as shared


class RepoOverrideAncestryTests(unittest.TestCase):
    def setUp(self):
        git_fixture_env.isolate(self)

    def test_shared_fetch_and_ancestry_use_selected_repo(self):
        for origin_kind in ('file_uri', 'relative_path'):
            with self.subTest(origin_kind=origin_kind):
                self.check_selected_repo(origin_kind)

    def check_selected_repo(self, origin_kind):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, selected, coord, unrelated = (root / name for name in
                                                  ('source', 'selected', 'coord', 'unrelated'))
            for repo in (source, selected, coord, unrelated):
                repo.mkdir()

            def git(repo, *args):
                return subprocess.run(['git', '-C', str(repo), *args], check=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      text=True).stdout.strip()

            git(source, 'init', '--quiet')
            git(source, 'config', 'user.name', 'Fixture')
            git(source, 'config', 'user.email', 'fixture@example.invalid')
            for path in (*shared.SHARED, shared.ADAPTER):
                file = source / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text('fixture\n', encoding='utf-8')
            git(source, 'add', '.')
            chain = []
            for index in range(len(ancestry.FIELDS)):
                git(source, 'commit', '--quiet', '--allow-empty', '-m', str(index))
                chain.append(git(source, 'rev-parse', 'HEAD'))
            for repo in (selected, coord, unrelated):
                git(repo, 'init', '--bare', '--quiet')
            origin = source.as_uri() if origin_kind == 'file_uri' else os.path.relpath(source, selected)
            git(selected, 'remote', 'add', 'origin', origin)
            git(coord, 'remote', 'add', 'origin', unrelated.as_uri())
            # Store scripts and authoritative manifests in the coordination
            # directory; only commit lookup and fetch origin are overridden.
            scripts = coord / 'scripts'
            scripts.mkdir()
            for name in ('check_shared_verifier_sync.py', 'check_candidate_monitoring_ancestry.py',
                         'verification_io.py'):
                shutil.copyfile(ROOT / 'scripts' / name, scripts / name)

            def manifest(path, groups):
                file = coord / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(json.dumps({'groups': groups}), encoding='utf-8')

            manifest('docs/version-consistency-1.0.0/current-heads.json', {
                name: {'new_head': chain[-1], 'namespace': name}
                for name in ('intermediary', 'official')})
            manifest('docs/legacy-candidate-evidence.json', {'intermediary': {'candidate_head': chain[-1]}})
            manifest('release/maintenance-targets.json', {'official': {}})
            def monitoring_manifest():
                row = dict(zip(ancestry.FIELDS, chain))
                row['handover_previous_head'] = row['audited_before_remediation_head']
                manifest('docs/candidate-credential-isolation-transition.json', {'intermediary': row})
                manifest('docs/legacy-candidate-evidence.json', {
                    'intermediary': {'candidate_head': chain[-1]}})
            command = [sys.executable, str(scripts / 'check_shared_verifier_sync.py'),
                       '--repo', 'selected', '--fetch-missing']
            ancestry_command = [sys.executable, str(scripts / 'check_candidate_monitoring_ancestry.py'),
                                '--repo', 'selected', '--fetch-missing']
            # Byte comparison retrieves its missing tip without consulting
            # the separate monitoring manifest or requiring its history.
            before = {str(path.relative_to(unrelated)): hashlib.sha256(path.read_bytes()).hexdigest()
                      for path in unrelated.rglob('*') if path.is_file()}
            inherited = dict(os.environ, GIT_DIR=str(unrelated), GIT_COMMON_DIR=str(unrelated),
                             GIT_WORK_TREE=str(root), GIT_INDEX_FILE=str(root / 'foreign-index'),
                             GIT_OBJECT_DIRECTORY=str(unrelated / 'objects'))
            result = subprocess.run(command, cwd=root, env=inherited, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['groups'], 2)
            self.assertNotIn('monitoring ancestry', result.stderr)
            after = {str(path.relative_to(unrelated)): hashlib.sha256(path.read_bytes()).hexdigest()
                     for path in unrelated.rglob('*') if path.is_file()}
            self.assertEqual(before, after, 'shared verifier touched the inherited repository')
            self.assertFalse((root / 'foreign-index').exists())
            self.assertEqual(git(selected, 'rev-parse', '--is-shallow-repository'), 'true')
            monitoring_manifest()
            result = subprocess.run(ancestry_command, cwd=root, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Ordered monitoring ancestry verified for 1 groups', result.stdout)

            # Fetching less history than the ordered pins require must fail
            # closed, including when the selected origin is a relative path.
            shallow = subprocess.run([sys.executable, str(scripts / 'check_candidate_monitoring_ancestry.py'),
                                      '--repo', str(selected), '--fetch', '--depth', '2'],
                                     cwd=root, capture_output=True, text=True)
            self.assertNotEqual(shallow.returncode, 0)
            self.assertIn('Candidate monitoring ancestry check failed', shallow.stderr)

            # The available shared tip remains comparable with a broken
            # origin. The deliberately requested ancestry proof must fail.
            git(selected, 'remote', 'set-url', 'origin', unrelated.as_uri())
            result = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['groups'], 2)
            result = subprocess.run(ancestry_command, cwd=root, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Candidate monitoring ancestry check failed', result.stderr)
            self.assertEqual(result.stdout, '')

            # A shallow checkout with a span over 64 commits still compares
            # the verifier bytes. Bounded ancestry fails closed, while an
            # explicit larger limit or full-history fetch supplies the proof.
            for index in range(70):
                git(source, 'commit', '--quiet', '--allow-empty', '-m', 'advance ' + str(index))
            chain[-1] = git(source, 'rev-parse', 'HEAD')
            git(selected, 'remote', 'set-url', 'origin', origin)
            manifest('docs/version-consistency-1.0.0/current-heads.json', {
                name: {'new_head': chain[-1], 'namespace': name}
                for name in ('intermediary', 'official')})
            monitoring_manifest()
            result = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['groups'], 2)
            result = subprocess.run(ancestry_command, cwd=root, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Candidate monitoring ancestry check failed', result.stderr)
            for history in (['--depth', '128'], ['--full-history']):
                result = subprocess.run(ancestry_command + history, cwd=root, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('Ordered monitoring ancestry verified for 1 groups', result.stdout)
                self.assertEqual(git(selected, 'rev-parse', '--is-shallow-repository'), 'true')

            # Full history supplies proof material; it cannot excuse an
            # invalid ordering of the retained pins.
            chain[0], chain[1] = chain[1], chain[0]
            monitoring_manifest()
            result = subprocess.run(ancestry_command + ['--full-history'], cwd=root,
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('not an ancestor', result.stderr)
            chain[0], chain[1] = chain[1], chain[0]
            monitoring_manifest()

            # Complete local ancestry remains sufficient without a working
            # origin, even when the default fetched depth would be too small.
            git(selected, 'fetch', '--quiet', '--unshallow', source.as_uri(), chain[-1])
            git(selected, 'remote', 'set-url', 'origin', unrelated.as_uri())
            self.assertEqual(git(selected, 'rev-parse', '--is-shallow-repository'), 'false')
            result = subprocess.run(ancestry_command, cwd=root, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('Ordered monitoring ancestry verified for 1 groups', result.stdout)

    def test_hosted_monitoring_ancestry_is_an_explicit_gate(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()
        self.assertIn('python3 scripts/check_shared_verifier_sync.py --fetch-missing\n', workflow)
        self.assertIn('run: python3 scripts/check_candidate_monitoring_ancestry.py '
                      '--fetch-missing --full-history\n', workflow)


if __name__ == '__main__':
    unittest.main()
