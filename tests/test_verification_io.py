"""A failed or racing export cannot leave a partial published record."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verification_io as io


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
