"""Offline HTTP-only regressions for bounded upstream artifact retries."""
from datetime import datetime, timezone, timedelta
from email.utils import format_datetime
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import probe_dependency_reachability as download
import probe_commons_compress_reachability as compress
import probe_mojang_log4j_runtime_matrix as runtime

URL = 'https://repo.maven.apache.org/maven2/example.jar'
HOSTS = {'repo.maven.apache.org'}
DATA = b'ordinary synthetic artifact bytes'


class Response(io.BytesIO):
    def __init__(self, data=DATA, url=URL):
        super().__init__(data)
        self.url = url
        self.read_sizes = []

    def geturl(self):
        return self.url

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)


def refusal(code=429, retry_after=None):
    headers = {} if retry_after is None else {'Retry-After': retry_after}
    return HTTPError(URL, code, 'synthetic upstream refusal', headers, io.BytesIO())


def artifact_spec():
    return {'coordinate': 'ordinary:synthetic:1', 'url': URL, 'size': len(DATA),
            'sha1': hashlib.sha1(DATA).hexdigest(), 'sha256': hashlib.sha256(DATA).hexdigest()}


class EvidenceHttpRetryTests(unittest.TestCase):
    def test_retry_preserves_exact_request_bound_read_and_error_retirement(self):
        for code in (429, 503):
            with self.subTest(code=code):
                error = refusal(code, '5')
                response = Response()
                opener = Mock()
                opener.open.side_effect = [error, response]
                with patch.object(download, 'build_opener', return_value=opener) as factory, \
                        patch.object(download.time, 'sleep') as sleep:
                    self.assertEqual(download.fetch_https(URL, HOSTS, len(DATA)), DATA)
                self.assertEqual(opener.open.call_args_list, [((URL,), {'timeout': 60})] * 2)
                self.assertEqual(factory.call_count, 1)
                self.assertIsInstance(factory.call_args.args[0], download.RejectRedirects)
                self.assertEqual(response.read_sizes, [len(DATA) + 1])
                sleep.assert_called_once_with(5)
                self.assertTrue(error.fp.closed)
                self.assertTrue(response.closed)

    def test_repeated_refusal_is_bounded_and_never_publishes_a_cache_entry(self):
        errors = [refusal() for _ in range(3)]
        opener = Mock()
        opener.open.side_effect = errors
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(download, 'build_opener', return_value=opener), \
                patch.object(download.time, 'sleep') as sleep:
            cache = Path(temporary)
            with self.assertRaises(HTTPError) as caught:
                download.verified_artifact(artifact_spec(), cache, True)
            self.assertIs(caught.exception, errors[-1])
            self.assertEqual(list(cache.iterdir()), [])
        self.assertEqual(opener.open.call_count, 3)
        self.assertEqual(sleep.call_args_list, [((2,), {}), ((4,), {})])
        self.assertTrue(all(error.fp.closed for error in errors))

    def test_retry_after_date_is_respected_with_fixed_clock(self):
        now = datetime(2026, 12, 9, tzinfo=timezone.utc)
        for seconds, expected in ((10, 10), (-10, 2), (60, 60), (61, None)):
            with self.subTest(seconds=seconds), patch.object(download, 'datetime') as clock:
                clock.now.return_value = now
                header = format_datetime(now + timedelta(seconds=seconds), usegmt=True)
                self.assertEqual(download.http_retry_delay(refusal(429, header), 0), expected)
                clock.now.assert_called_once_with(timezone.utc)

    def test_over_budget_or_invalid_retry_after_refuses_without_early_retry(self):
        for header in ('61', '999999999', '-1', '1.5', 'not-a-date', '', '9' * 129,
                       'Wed, 09 Dec 2026 00:00:10'):
            error = refusal(429, header)
            opener = Mock()
            opener.open.side_effect = error
            with self.subTest(header=header), \
                    patch.object(download, 'build_opener', return_value=opener), \
                    patch.object(download.time, 'sleep') as sleep:
                with self.assertRaises(HTTPError):
                    download.fetch_https(URL, HOSTS, len(DATA))
                sleep.assert_not_called()
                opener.open.assert_called_once()
                self.assertTrue(error.fp.closed)

    def test_permanent_errors_and_read_errors_are_not_retried(self):
        for code in (400, 401, 403, 404, 500):
            opener = Mock()
            opener.open.side_effect = refusal(code)
            with self.subTest(code=code), patch.object(download, 'build_opener', return_value=opener), \
                    patch.object(download.time, 'sleep') as sleep:
                with self.assertRaises(HTTPError):
                    download.fetch_https(URL, HOSTS, len(DATA))
                self.assertEqual(opener.open.call_count, 1)
                sleep.assert_not_called()
        response = Response()
        response.read = Mock(side_effect=OSError('synthetic interrupted read'))
        opener = Mock()
        opener.open.return_value = response
        with patch.object(download, 'build_opener', return_value=opener), \
                patch.object(download.time, 'sleep') as sleep:
            with self.assertRaises(OSError):
                download.fetch_https(URL, HOSTS, len(DATA))
            self.assertEqual(opener.open.call_count, 1)
            sleep.assert_not_called()
            self.assertTrue(response.closed)

    def test_retry_does_not_admit_wrong_bytes_or_redirected_responses(self):
        for response in (Response(b'X' * len(DATA)), Response(DATA, 'https://other.invalid/object')):
            opener = Mock()
            opener.open.side_effect = [refusal(), response]
            with tempfile.TemporaryDirectory() as temporary, \
                    patch.object(download, 'build_opener', return_value=opener), \
                    patch.object(download.time, 'sleep'):
                with self.assertRaises(ValueError):
                    download.verified_artifact(artifact_spec(), Path(temporary), True)
                self.assertEqual(list(Path(temporary).iterdir()), [])
                self.assertEqual(opener.open.call_count, 2)

    def test_retry_keeps_size_bound_and_source_rejection(self):
        opener = Mock()
        opener.open.side_effect = [refusal(), Response(DATA + b'overflow')]
        with patch.object(download, 'build_opener', return_value=opener), \
                patch.object(download.time, 'sleep'):
            with self.assertRaisesRegex(ValueError, 'maximum size'):
                download.fetch_https(URL, HOSTS, len(DATA))
        with patch.object(download, 'build_opener') as factory:
            with self.assertRaisesRegex(ValueError, 'untrusted source URL'):
                download.fetch_https('https://other.invalid/object', HOSTS, 100)
            factory.assert_not_called()

    def test_commons_download_uses_the_same_retry_and_integrity_checks(self):
        opener = Mock()
        opener.open.side_effect = [refusal(), Response()]
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(download, 'build_opener', return_value=opener), \
                patch.object(download.time, 'sleep') as sleep:
            path = compress.download_verified(artifact_spec(), Path(temporary), True)
            self.assertEqual(path.read_bytes(), DATA)
            self.assertEqual(opener.open.call_count, 2)
            sleep.assert_called_once_with(2)

    def test_commons_sidecar_uses_its_existing_timeout_and_bounded_read(self):
        spec = artifact_spec()
        spec['sha1_sidecar'] = URL + '.sha1'
        sidecar = Response(spec['sha1'].encode(), spec['sha1_sidecar'])
        opener = Mock()
        opener.open.side_effect = [Response(), refusal(), sidecar]
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(download, 'build_opener', return_value=opener), \
                patch.object(download.time, 'sleep'):
            self.assertEqual(compress.download_verified(spec, Path(temporary), True).read_bytes(), DATA)
        self.assertEqual(opener.open.call_args_list[-2:],
                         [((spec['sha1_sidecar'],), {'timeout': 30})] * 2)
        self.assertEqual(sidecar.read_sizes, [1025])

    def test_runtime_download_preserves_expected_size_hash_and_timeout(self):
        url = 'https://piston-data.mojang.com/v1/objects/example'
        response = Response(DATA, url)
        opener = Mock()
        opener.open.side_effect = [refusal(), response]
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(download, 'build_opener', return_value=opener), \
                patch.object(download.time, 'sleep'):
            self.assertEqual(runtime.verify_download(url, len(DATA), hashlib.sha1(DATA).hexdigest(),
                                                     Path(temporary)), DATA)
        self.assertEqual(opener.open.call_args_list, [((url,), {'timeout': 90})] * 2)
        self.assertEqual(response.read_sizes, [len(DATA) + 1])


if __name__ == '__main__':
    unittest.main()
