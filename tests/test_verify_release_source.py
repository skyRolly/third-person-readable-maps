"""Exercise the release adapter with fixed local Git fixtures."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verify_release_source as release_source


FAKE_VERIFIER = b'''import hashlib
import subprocess

def actual_head(root, environment):
    assert not any('TOKEN' in name for name in environment)
    return subprocess.check_output(['/usr/bin/git', '-C', str(root), 'rev-parse', 'HEAD'],
                                   env=environment, text=True).strip()

def source_inventory(root, environment, source):
    tree = subprocess.check_output(['/usr/bin/git', '-C', str(root), 'rev-parse', source + '^{tree}'],
                                   env=environment, text=True).strip()
    return tree, [{'path': 'data.txt', 'sha256': hashlib.sha256((root / 'data.txt').read_bytes()).hexdigest()}]
'''


@unittest.skipUnless(sys.platform.startswith('linux') and Path('/usr/bin/git').is_file(),
                     'the release build job uses installed Git on Linux')
class ReleaseSourceVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        base = Path(self.temporary.name)
        self.root = base / 'product root'
        (self.root / 'scripts').mkdir(parents=True)
        (self.root / 'scripts/verify_dependency_snapshot_source.py').write_bytes(FAKE_VERIFIER)
        (self.root / 'data.txt').write_bytes(b'original source')
        environment = release_source.git_environment()
        subprocess.run(['/usr/bin/git', 'init', '-q', str(self.root)], env=environment, check=True)
        subprocess.run(['/usr/bin/git', '-C', str(self.root), 'add', '.'], env=environment, check=True)
        subprocess.run(['/usr/bin/git', '-C', str(self.root), '-c', 'user.name=Fixture',
                        '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'Fixture'],
                       env=environment, check=True)
        self.source = subprocess.check_output(['/usr/bin/git', '-C', str(self.root), 'rev-parse', 'HEAD'],
                                              env=environment, text=True).strip()
        self.manifest = base / 'release source.json'
        self.pin = hashlib.sha256(FAKE_VERIFIER).hexdigest()

    def test_exact_capture_and_recheck_refuse_changed_source(self):
        with patch.object(release_source, 'SOURCE_VERIFIER_SHA256', self.pin), \
             patch.dict(os.environ, {'GH_TOKEN': 'fixed-synthetic-placeholder'}, clear=True):
            first = release_source.validate(self.root, self.source, self.manifest)
            saved = self.manifest.read_bytes()
            self.assertEqual(first['status'], 'captured')
            self.assertEqual(release_source.validate(self.root, self.source, self.manifest, check=True)['status'],
                             'verified')
            (self.root / 'data.txt').write_bytes(b'changed source')
            with self.assertRaisesRegex(ValueError, 'source changed'):
                release_source.validate(self.root, self.source, self.manifest, check=True)
            self.assertEqual(self.manifest.read_bytes(), saved)

    def test_unreviewed_verifier_and_wrong_commit_are_refused(self):
        with patch.object(release_source, 'SOURCE_VERIFIER_SHA256', '0' * 64):
            with self.assertRaisesRegex(ValueError, 'reviewed pin'):
                release_source.validate(self.root, self.source, self.manifest)
        self.assertFalse(self.manifest.exists())
        with patch.object(release_source, 'SOURCE_VERIFIER_SHA256', self.pin):
            with self.assertRaises((ValueError, subprocess.SubprocessError)):
                release_source.validate(self.root, 'a' * 40, self.manifest)
        self.assertFalse(self.manifest.exists())

    def test_successor_requires_its_exact_additional_pin(self):
        with patch.object(release_source, 'SOURCE_VERIFIER_SHA256', '0' * 64), \
             patch.object(release_source, 'SOURCE_VERIFIER_SUCCESSOR_SHA256', self.pin):
            self.assertEqual(release_source.validate(self.root, self.source, self.manifest)['status'], 'captured')
        self.manifest.unlink()
        with patch.object(release_source, 'SOURCE_VERIFIER_SHA256', '0' * 64), \
             patch.object(release_source, 'SOURCE_VERIFIER_SUCCESSOR_SHA256', 'f' * 64):
            with self.assertRaisesRegex(ValueError, 'reviewed pin'):
                release_source.validate(self.root, self.source, self.manifest)
        self.assertFalse(self.manifest.exists())

    def test_capture_never_replaces_an_existing_manifest(self):
        with patch.object(release_source, 'SOURCE_VERIFIER_SHA256', self.pin):
            release_source.validate(self.root, self.source, self.manifest)
            saved = self.manifest.read_bytes()
            with self.assertRaises(FileExistsError):
                release_source.validate(self.root, self.source, self.manifest)
            self.assertEqual(self.manifest.read_bytes(), saved)

    def test_recheck_refuses_a_nonregular_manifest(self):
        with patch.object(release_source, 'SOURCE_VERIFIER_SHA256', self.pin):
            release_source.validate(self.root, self.source, self.manifest)
            self.manifest.unlink()
            os.mkfifo(self.manifest)
            with self.assertRaisesRegex(ValueError, 'bounded regular file'):
                release_source.validate(self.root, self.source, self.manifest, check=True)


if __name__ == '__main__':
    unittest.main()
