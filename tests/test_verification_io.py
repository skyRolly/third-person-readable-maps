"""A failed or racing export cannot leave a partial published record."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import git_fixture_env

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verification_io as io


class GitObjectIdentityTests(unittest.TestCase):
    def setUp(self):
        git_fixture_env.isolate(self)

    def test_shared_environment_keeps_real_bytes_for_inspection_and_checkout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            def git(*args, env=None):
                return subprocess.run(['git', '-C', str(root), *args], env=env, check=True,
                                      capture_output=True, text=True).stdout.strip()

            git('init', '--quiet')
            git('config', 'user.name', 'Fixture')
            git('config', 'user.email', 'fixture@example.invalid')
            path = root / 'verified.txt'
            path.write_text('original source\n')
            git('add', '.')
            git('commit', '--quiet', '-m', 'original immutable source')
            original = git('rev-parse', 'HEAD')
            path.write_text('replacement source\n')
            git('commit', '--quiet', '-am', 'replacement source')
            replacement = git('rev-parse', 'HEAD')
            git('replace', original, replacement)
            plain = {key: value for key, value in os.environ.items()
                     if key != 'GIT_NO_REPLACE_OBJECTS'}
            self.assertEqual(git('show', original + ':verified.txt', env=plain),
                             'replacement source')
            for allow_fetch in (False, True):
                with self.subTest(allow_fetch=allow_fetch), \
                        patch.dict(os.environ, {'GIT_NO_REPLACE_OBJECTS': ''}):
                    env = io.git_environment(allow_fetch=allow_fetch)
                    self.assertEqual(git('show', original + ':verified.txt', env=env),
                                     'original source')
                    git('checkout', '--quiet', '--detach', original, env=env)
                    self.assertEqual(path.read_text(), 'original source\n')
                    git('checkout', '--quiet', '--detach', replacement, env=env)


class PublicationTests(unittest.TestCase):
    def test_write_or_close_failure_removes_only_the_temporary_file(self):
        real_temporary = io.tempfile.NamedTemporaryFile
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            for phase in ('write', 'close'):
                class FaultyFile:
                    def __init__(self, **kwargs):
                        self.real = real_temporary(**kwargs)
                        self.name = self.real.name

                    def __enter__(self):
                        return self

                    def write(self, data):
                        if phase == 'write':
                            self.real.write(data[:3])
                            raise OSError('injected partial write')
                        return self.real.write(data)

                    def flush(self):
                        return self.real.flush()

                    def fileno(self):
                        return self.real.fileno()

                    def __exit__(self, *args):
                        self.real.__exit__(*args)
                        if phase == 'close':
                            raise OSError('injected close failure')

                with self.subTest(phase=phase), patch.object(io.tempfile, 'NamedTemporaryFile', FaultyFile), \
                        self.assertRaises(OSError):
                    io.publish_new(destination, b'complete record')
                self.assertFalse(destination.exists())
                self.assertEqual(list(Path(temp).iterdir()), [])
            io.publish_new(destination, b'complete record')
            with self.assertRaises(FileExistsError):
                io.publish_new(destination, b'replacement')
            self.assertEqual(destination.read_bytes(), b'complete record')
            self.assertEqual(list(Path(temp).iterdir()), [destination])

    def test_concurrent_publish_has_one_complete_winner_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            contents = [b'a' * 100000, b'b' * 100000]
            def publish(data):
                try:
                    io.publish_new(destination, data)
                    return True
                except FileExistsError:
                    return False
            with ThreadPoolExecutor(max_workers=2) as executor:
                results = list(executor.map(publish, contents))
            self.assertEqual(sorted(results), [False, True])
            self.assertIn(destination.read_bytes(), contents)
            self.assertEqual(list(Path(temp).iterdir()), [destination])


if __name__ == '__main__':
    unittest.main()
