"""Offline provisioning and integrity controls for real-Mixin fixtures."""
import hashlib
import io
from datetime import datetime, timedelta, timezone
from http.client import IncompleteRead
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import mixin_fixture_artifacts as artifacts
import provision_mixin_fixtures as provision_cli


class FixtureArtifactIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.data = b'verified fixture artifact'
        self.spec = ('fixture', 'artifact', '1', len(self.data), hashlib.sha256(self.data).hexdigest())
        self.temp = tempfile.TemporaryDirectory(prefix='fixture cache with spaces ')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_explicit_provision_then_offline_private_copy(self):
        cache, destination = self.root / 'cache', self.root / 'private copy'
        destination.mkdir()
        transient = HTTPError('https://example.invalid', 429, 'retry', {}, None)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'urlopen', side_effect=[transient, io.BytesIO(self.data)]) as fetch, \
             patch.object(artifacts.time, 'sleep') as delay:
            artifacts.provision(cache, (self.spec,))
            self.assertEqual(fetch.call_count, 2)
            delay.assert_called_once_with(1)
        with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': str(cache)}), \
             patch.object(artifacts, 'urlopen', side_effect=AssertionError('unexpected network')):
            artifacts.provision(cache, (self.spec,))
            selected = artifacts.verified_artifact(self.spec, destination)
            original = cache / 'artifact-1.jar'
            original.write_bytes(b'x' * len(self.data))
            self.assertEqual(selected.read_bytes(), self.data)
            self.assertNotEqual(selected, original)
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.verified_artifact(self.spec, destination)
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.provision(cache, (self.spec,))

    def test_explicit_missing_directory_never_falls_back_or_downloads(self):
        cache, destination = self.root / 'incomplete', self.root / 'destination'
        cache.mkdir()
        destination.mkdir()
        alternate = self.root / 'artifact-1.jar'
        alternate.write_bytes(self.data)
        with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': str(cache)}), \
             patch.object(artifacts, 'gradle_candidates', return_value=[alternate]), \
             patch.object(artifacts, 'urlopen', side_effect=AssertionError('unexpected network')):
            with self.assertRaisesRegex(FileNotFoundError, 'missing pinned Mixin fixture artifact'):
                artifacts.verified_artifact(self.spec, destination)

    def test_permanent_http_failure_is_not_retried(self):
        error = HTTPError('https://example.invalid', 404, 'missing', {}, None)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'urlopen', side_effect=error) as fetch:
            with self.assertRaises(HTTPError):
                artifacts.provision(self.root / 'cache', (self.spec,))
            self.assertEqual(fetch.call_count, 1)

    def test_gradle_cache_fallback_is_verified_and_offline(self):
        gradle, destination = self.root / 'gradle', self.root / 'destination'
        cached = gradle / 'caches/modules-2/files-2.1/fixture/artifact/1/hash/artifact-1.jar'
        cached.parent.mkdir(parents=True)
        cached.write_bytes(self.data)
        destination.mkdir()
        with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': '', 'GRADLE_USER_HOME': str(gradle),
                                     'XDG_CACHE_HOME': str(self.root / 'empty'),
                                     'LOCALAPPDATA': str(self.root / 'empty')}), \
             patch.object(artifacts, 'urlopen', side_effect=AssertionError('unexpected network')):
            selected = artifacts.verified_artifact(self.spec, destination)
            self.assertEqual(selected.read_bytes(), self.data)
            artifacts.provision(self.root / 'persistent', (self.spec,))
            cached.write_bytes(b'x' * len(self.data))
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.verified_artifact(self.spec, destination)

    def test_corrupt_gradle_candidate_does_not_hide_a_verified_pin(self):
        destination = self.root / 'destination'
        destination.mkdir()
        bad, good = self.root / 'a.jar', self.root / 'z.jar'
        bad.write_bytes(b'x' * len(self.data))
        good.write_bytes(self.data)
        with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': '', 'XDG_CACHE_HOME': str(self.root / 'empty'),
                                     'LOCALAPPDATA': str(self.root / 'empty')}), \
             patch.object(artifacts, 'gradle_candidates', return_value=[bad, good]), \
             patch.object(artifacts, 'urlopen', side_effect=AssertionError('unexpected network')):
            self.assertEqual(artifacts.verified_artifact(self.spec, destination).read_bytes(), self.data)
            artifacts.provision(self.root / 'persistent', (self.spec,))
            self.assertEqual((self.root / 'persistent' / artifacts.filename(self.spec)).read_bytes(), self.data)
            good.write_bytes(b'x' * len(self.data))
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.verified_artifact(self.spec, destination)
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.provision(self.root / 'another', (self.spec,))

    def test_incomplete_downloads_retry_without_caching_unverified_bytes(self):
        incomplete = IncompleteRead(b'partial', len(self.data))
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'urlopen', side_effect=[incomplete, io.BytesIO(self.data)]) as fetch, \
             patch.object(artifacts.time, 'sleep'):
            artifacts.provision(self.root / 'cache', (self.spec,))
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual((self.root / 'cache' / artifacts.filename(self.spec)).read_bytes(), self.data)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'urlopen', side_effect=incomplete) as fetch, \
             patch.object(artifacts.time, 'sleep'):
            with self.assertRaises(IncompleteRead):
                artifacts.provision(self.root / 'exhausted', (self.spec,))
            self.assertEqual(fetch.call_count, 3)
            self.assertFalse((self.root / 'exhausted' / artifacts.filename(self.spec)).exists())
        with patch.object(artifacts, 'provision', side_effect=incomplete), \
             patch.object(sys, 'argv', ['provision_mixin_fixtures.py']), \
             patch('sys.stderr', new_callable=io.StringIO) as stderr:
            self.assertEqual(provision_cli.main(), 1)
            self.assertIn('Mixin fixture provisioning failed', stderr.getvalue())

    def test_short_body_and_reset_are_retried_before_publishing(self):
        class ResetResponse(io.BytesIO):
            def read(self, size=-1):
                raise ConnectionResetError('reset while reading')
        for first in (io.BytesIO(self.data[:-1]), ResetResponse()):
            with self.subTest(first=type(first).__name__), \
                 tempfile.TemporaryDirectory(dir=self.root) as directory, \
                 patch.object(artifacts, 'gradle_candidates', return_value=[]), \
                 patch.object(artifacts, 'urlopen', side_effect=[first, io.BytesIO(self.data)]) as fetch, \
                 patch.object(artifacts.time, 'sleep'):
                artifacts.provision(directory, (self.spec,))
                self.assertEqual(fetch.call_count, 2)
                self.assertEqual((Path(directory) / artifacts.filename(self.spec)).read_bytes(), self.data)

        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'urlopen', side_effect=lambda *a, **kw: io.BytesIO(self.data[:-1])) as fetch, \
             patch.object(artifacts.time, 'sleep'):
            with self.assertRaises(IncompleteRead):
                artifacts.provision(self.root / 'short', (self.spec,))
            self.assertEqual(fetch.call_count, 3)
            self.assertFalse((self.root / 'short' / artifacts.filename(self.spec)).exists())

    def test_transient_retries_are_bounded(self):
        error = HTTPError('https://example.invalid', 503, 'busy', {}, None)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'urlopen', side_effect=error) as fetch, \
             patch.object(artifacts.time, 'sleep') as delay:
            with self.assertRaises(HTTPError):
                artifacts.provision(self.root / 'cache', (self.spec,))
            self.assertEqual(fetch.call_count, 3)
            self.assertEqual(delay.call_count, 2)

    def test_retry_after_is_honored_or_fails_without_early_retry(self):
        for wait, attempts in (('5', 2), ('120', 1)):
            error = HTTPError('https://example.invalid', 429, 'busy', {'Retry-After': wait}, None)
            with self.subTest(wait=wait), patch.object(artifacts, 'gradle_candidates', return_value=[]), \
                 patch.object(artifacts, 'urlopen', side_effect=[error, io.BytesIO(self.data)]) as fetch, \
                 patch.object(artifacts.time, 'sleep') as delay:
                if attempts == 2:
                    artifacts.provision(self.root / ('cache-' + wait), (self.spec,))
                    delay.assert_called_once_with(5)
                else:
                    with self.assertRaises(HTTPError):
                        artifacts.provision(self.root / ('cache-' + wait), (self.spec,))
                    delay.assert_not_called()
                self.assertEqual(fetch.call_count, attempts)

    def test_retry_after_asctime_uses_utc_and_respects_the_limit(self):
        future = (datetime.now(timezone.utc) + timedelta(minutes=2)).strftime('%a %b %d %H:%M:%S %Y')
        error = HTTPError('https://example.invalid', 429, 'busy', {'Retry-After': future}, None)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'urlopen', side_effect=error) as fetch, \
             patch.object(artifacts.time, 'sleep') as delay:
            with self.assertRaises(HTTPError):
                artifacts.provision(self.root / 'future', (self.spec,))
            self.assertEqual(fetch.call_count, 1)
            delay.assert_not_called()


if __name__ == '__main__':
    unittest.main()
