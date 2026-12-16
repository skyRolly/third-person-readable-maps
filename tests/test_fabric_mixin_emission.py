"""Offline provisioning and integrity controls for real-Mixin fixtures."""
import hashlib
import io
import json
from datetime import datetime, timezone
from http.client import IncompleteRead
import os
from pathlib import Path
import signal
import shutil
import sys
import tempfile
import time
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import mixin_fixture_artifacts as artifacts
import provision_mixin_fixtures as provision_cli
import fabric_mixin_emission as fixture


class FixtureArtifactIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.data = b'verified fixture artifact'
        self.spec = ('fixture', 'artifact', '1', len(self.data), hashlib.sha256(self.data).hexdigest())
        self.temp = tempfile.TemporaryDirectory(prefix='fixture cache with spaces ')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_config_update_preserves_other_fixture_jar_entries(self):
        jar = self.root / 'fixture.jar'
        with ZipFile(jar, 'w') as archive:
            archive.writestr('probe.mixins.json', '{"required": true}')
            archive.writestr('fixture/class.bin', b'\x00\xfffixture')
            archive.writestr('fabric.mod.json', '{"id":"fixture"}')
        updated = fixture.update_mixin_config(jar, {'minVersion': '0.8.7'})
        self.assertEqual(updated, {'required': True, 'minVersion': '0.8.7'})
        with ZipFile(jar) as archive:
            self.assertEqual(archive.namelist(), ['probe.mixins.json', 'fixture/class.bin', 'fabric.mod.json'])
            self.assertEqual(archive.read('fixture/class.bin'), b'\x00\xfffixture')
            self.assertEqual(archive.read('fabric.mod.json'), b'{"id":"fixture"}')
            self.assertEqual(json.loads(archive.read('probe.mixins.json')), updated)

    def test_explicit_provision_then_offline_private_copy(self):
        cache, destination = self.root / 'cache', self.root / 'private copy'
        destination.mkdir()
        transient = HTTPError('https://example.invalid', 429, 'retry', {}, None)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', side_effect=[transient, self.data]) as fetch, \
             patch.object(artifacts.time, 'sleep') as delay:
            artifacts.provision(cache, (self.spec,))
            self.assertEqual(fetch.call_count, 2)
            delay.assert_called_once_with(1)
        with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': str(cache)}), \
             patch.object(artifacts, 'download_bytes', side_effect=AssertionError('unexpected network')):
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
             patch.object(artifacts, 'download_bytes', side_effect=AssertionError('unexpected network')):
            with self.assertRaisesRegex(FileNotFoundError, 'missing pinned Mixin fixture artifact'):
                artifacts.verified_artifact(self.spec, destination)

    def test_permanent_http_failure_is_not_retried(self):
        error = HTTPError('https://example.invalid', 404, 'missing', {}, None)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', side_effect=error) as fetch:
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
             patch.object(artifacts, 'download_bytes', side_effect=AssertionError('unexpected network')):
            selected = artifacts.verified_artifact(self.spec, destination)
            self.assertEqual(selected.read_bytes(), self.data)
            artifacts.provision(self.root / 'persistent', (self.spec,))
            cached.write_bytes(b'x' * len(self.data))
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.verified_artifact(self.spec, destination)

    def test_unavailable_implicit_cache_falls_back_to_verified_gradle_bytes(self):
        destination = self.root / 'destination'
        destination.mkdir()
        with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': ''}), \
             patch.object(artifacts, 'default_directory', side_effect=RuntimeError('no home')), \
             patch.object(artifacts, 'verified_gradle_bytes', return_value=self.data):
            self.assertEqual(artifacts.verified_artifact(self.spec, destination).read_bytes(), self.data)
        with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': str(self.root / 'explicit')}), \
             patch.object(artifacts, 'default_directory', side_effect=RuntimeError('invalid explicit cache')), \
             patch.object(artifacts, 'verified_gradle_bytes') as alternate:
            with self.assertRaisesRegex(RuntimeError, 'invalid explicit cache'):
                artifacts.verified_artifact(self.spec, destination)
            alternate.assert_not_called()

    def test_corrupt_gradle_candidate_does_not_hide_a_verified_pin(self):
        destination = self.root / 'destination'
        destination.mkdir()
        bad, good = self.root / 'a.jar', self.root / 'z.jar'
        bad.write_bytes(b'x' * len(self.data))
        good.write_bytes(self.data)
        with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': '', 'XDG_CACHE_HOME': str(self.root / 'empty'),
                                     'LOCALAPPDATA': str(self.root / 'empty')}), \
             patch.object(artifacts, 'gradle_candidates', return_value=[bad, good]), \
             patch.object(artifacts, 'download_bytes', side_effect=AssertionError('unexpected network')):
            self.assertEqual(artifacts.verified_artifact(self.spec, destination).read_bytes(), self.data)
            artifacts.provision(self.root / 'persistent', (self.spec,))
            self.assertEqual((self.root / 'persistent' / artifacts.filename(self.spec)).read_bytes(), self.data)
            good.write_bytes(b'x' * len(self.data))
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.verified_artifact(self.spec, destination)

    def test_incomplete_downloads_retry_without_caching_unverified_bytes(self):
        incomplete = IncompleteRead(b'partial', len(self.data))
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', side_effect=[incomplete, self.data]) as fetch, \
             patch.object(artifacts.time, 'sleep'):
            artifacts.provision(self.root / 'cache', (self.spec,))
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual((self.root / 'cache' / artifacts.filename(self.spec)).read_bytes(), self.data)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', side_effect=incomplete) as fetch, \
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
        for first in (self.data[:-1], ConnectionResetError('reset while reading')):
            with self.subTest(first=type(first).__name__), \
                 tempfile.TemporaryDirectory(dir=self.root) as directory, \
                 patch.object(artifacts, 'gradle_candidates', return_value=[]), \
                 patch.object(artifacts, 'download_bytes', side_effect=[first, self.data]) as fetch, \
                 patch.object(artifacts.time, 'sleep'):
                artifacts.provision(directory, (self.spec,))
                self.assertEqual(fetch.call_count, 2)
                self.assertEqual((Path(directory) / artifacts.filename(self.spec)).read_bytes(), self.data)

        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', side_effect=lambda *a, **kw: self.data[:-1]) as fetch, \
             patch.object(artifacts.time, 'sleep'):
            with self.assertRaises(IncompleteRead):
                artifacts.provision(self.root / 'short', (self.spec,))
            self.assertEqual(fetch.call_count, 3)
            self.assertFalse((self.root / 'short' / artifacts.filename(self.spec)).exists())

    def test_transient_retries_are_bounded(self):
        error = HTTPError('https://example.invalid', 503, 'busy', {}, None)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', side_effect=error) as fetch, \
             patch.object(artifacts.time, 'sleep') as delay:
            with self.assertRaises(HTTPError):
                artifacts.provision(self.root / 'cache', (self.spec,))
            self.assertEqual(fetch.call_count, 3)
            self.assertEqual(delay.call_count, 2)

    def test_retry_after_is_honored_or_fails_without_early_retry(self):
        for wait, attempts in (('5', 2), ('120', 1)):
            error = HTTPError('https://example.invalid', 429, 'busy', {'Retry-After': wait}, None)
            with self.subTest(wait=wait), patch.object(artifacts, 'gradle_candidates', return_value=[]), \
                 patch.object(artifacts, 'download_bytes', side_effect=[error, self.data]) as fetch, \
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
        fixed = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        error = HTTPError('https://example.invalid', 429, 'busy',
                          {'Retry-After': 'Mon Dec  7 12:02:00 2026'}, None)
        with patch.object(artifacts, 'datetime') as clock, \
             patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', side_effect=error) as fetch, \
             patch.object(artifacts.time, 'sleep') as delay:
            clock.now.return_value = fixed
            with self.assertRaises(HTTPError):
                artifacts.provision(self.root / 'future', (self.spec,))
            self.assertEqual(fetch.call_count, 1)
            delay.assert_not_called()

        # A fixed in-range timestamp makes the delay observable. A non-UTC
        # process timezone catches accidental local interpretation on UTC CI.
        fixed = datetime(2026, 12, 7, 12, 0, 0, 500000, tzinfo=timezone.utc)
        error = HTTPError('https://example.invalid', 429, 'busy',
                          {'Retry-After': 'Mon Dec  7 12:00:05 2026'}, None)
        try:
            with patch.dict(os.environ, {'TZ': 'UTC+07'}):
                if hasattr(time, 'tzset'):
                    time.tzset()
                with patch.object(artifacts, 'datetime') as clock, \
                     patch.object(artifacts, 'gradle_candidates', return_value=[]), \
                     patch.object(artifacts, 'download_bytes', side_effect=[error, self.data]) as fetch, \
                     patch.object(artifacts.time, 'sleep') as delay:
                    clock.now.return_value = fixed
                    artifacts.provision(self.root / 'asctime', (self.spec,))
                    self.assertEqual(fetch.call_count, 2)
                    delay.assert_called_once_with(5)
        finally:
            if hasattr(time, 'tzset'):
                time.tzset()

    def test_configured_gradle_cache_does_not_need_a_default_home(self):
        gradle = self.root / 'gradle'
        cached = gradle / 'caches/modules-2/files-2.1/fixture/artifact/1/hash/artifact-1.jar'
        cached.parent.mkdir(parents=True)
        cached.write_bytes(self.data)
        with patch.dict(os.environ, {'GRADLE_USER_HOME': str(gradle)}), \
             patch.object(Path, 'home', side_effect=RuntimeError('no home')):
            self.assertEqual(artifacts.verified_gradle_bytes(self.spec), self.data)

    def test_explicit_cli_directory_can_download_without_a_default_gradle_home(self):
        provision = artifacts.provision
        def explicit_specs(directory, *, repair):
            provision(directory, (self.spec,), repair=repair)
        with patch.dict(os.environ, {'GRADLE_USER_HOME': ''}), \
             patch.object(Path, 'home', side_effect=RuntimeError('no home')), \
             patch.object(artifacts, 'provision', side_effect=explicit_specs), \
             patch.object(artifacts, 'download_bytes', return_value=self.data) as fetch, \
             patch.object(sys, 'argv', ['provision_mixin_fixtures.py', '--directory', str(self.root)]), \
             patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(provision_cli.main(), 0)
        fetch.assert_called_once()
        self.assertEqual((self.root / artifacts.filename(self.spec)).read_bytes(), self.data)

    def test_cache_reads_are_bounded_and_reject_a_valid_prefix_with_trailing_data(self):
        class BoundedReader(io.BytesIO):
            def read(stream, size=-1):
                self.assertEqual(size, len(self.data) + 1)
                return super().read(size)
        target = self.root / 'oversized.jar'
        with patch.object(Path, 'open', return_value=BoundedReader(self.data + b'excess')):
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.checked_bytes(target, self.spec)
        with patch.object(Path, 'open', return_value=BoundedReader(self.data)):
            self.assertEqual(artifacts.checked_bytes(target, self.spec), self.data)

    def test_explicit_cli_directory_and_help_do_not_resolve_default_home(self):
        with patch.object(artifacts, 'default_directory', side_effect=RuntimeError('no home')) as default, \
             patch.object(artifacts, 'provision') as provision, \
             patch.object(sys, 'argv', ['provision_mixin_fixtures.py', '--directory', str(self.root)]), \
             patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(provision_cli.main(), 0)
            provision.assert_called_once_with(str(self.root), repair=False)
            default.assert_not_called()
        with patch.object(artifacts, 'default_directory', side_effect=RuntimeError('no home')) as default, \
             patch.object(sys, 'argv', ['provision_mixin_fixtures.py', '--help']), \
             patch('sys.stdout', new_callable=io.StringIO), self.assertRaises(SystemExit) as exit_info:
            provision_cli.main()
        self.assertEqual(exit_info.exception.code, 0)
        default.assert_not_called()
        with patch.object(artifacts, 'default_directory', side_effect=RuntimeError('no home')), \
             patch.object(sys, 'argv', ['provision_mixin_fixtures.py']), \
             patch('sys.stderr', new_callable=io.StringIO) as error:
            self.assertEqual(provision_cli.main(), 1)
            self.assertIn('Mixin fixture provisioning failed: no home', error.getvalue())

    def test_unreadable_gradle_entry_does_not_hide_a_verified_entry(self):
        bad, good = self.root / 'bad.jar', self.root / 'good.jar'
        bad.touch()
        good.write_bytes(self.data)
        checked = artifacts.checked_bytes
        def read(path, spec):
            if path == bad:
                raise PermissionError('unreadable cache entry')
            return checked(path, spec)
        with patch.object(artifacts, 'gradle_candidates', return_value=[bad, good]), \
             patch.object(artifacts, 'checked_bytes', side_effect=read):
            self.assertEqual(artifacts.verified_gradle_bytes(self.spec), self.data)
        with patch.object(artifacts, 'gradle_candidates', return_value=[bad]), \
             patch.object(artifacts, 'checked_bytes', side_effect=read):
            with self.assertRaisesRegex(PermissionError, 'unreadable cache entry'):
                artifacts.verified_gradle_bytes(self.spec)

    def test_explicit_provision_repairs_bad_gradle_fallback_with_pinned_bytes(self):
        bad = self.root / 'bad.jar'
        bad.write_bytes(b'not the pinned bytes')
        with patch.object(artifacts, 'gradle_candidates', return_value=[bad]), \
             patch.object(artifacts, 'download_bytes', return_value=self.data) as fetch:
            artifacts.provision(self.root / 'repaired', (self.spec,))
            fetch.assert_called_once()
            self.assertEqual((self.root / 'repaired' / artifacts.filename(self.spec)).read_bytes(), self.data)
        with patch.object(artifacts, 'gradle_candidates', return_value=[bad]), \
             patch.object(artifacts, 'download_bytes', return_value=b'x' * len(self.data)):
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.provision(self.root / 'failed-repair', (self.spec,))
            self.assertFalse((self.root / 'failed-repair' / artifacts.filename(self.spec)).exists())

    def test_explicit_repair_replaces_only_verified_persistent_cache_bytes(self):
        cache = self.root / 'persistent'
        cache.mkdir()
        target = cache / artifacts.filename(self.spec)
        rejected = b'rejected persistent cache entry'
        target.write_bytes(rejected)
        def download(*args, **kwargs):
            self.assertEqual(target.read_bytes(), rejected)
            return self.data
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', side_effect=download) as fetch:
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.provision(cache, (self.spec,))
            fetch.assert_not_called()
            artifacts.provision(cache, (self.spec,), repair=True)
            fetch.assert_called_once()
        self.assertEqual(target.read_bytes(), self.data)
        for replacement in (b'truncated', b'x' * len(self.data)):
            with self.subTest(replacement=replacement):
                target.write_bytes(rejected)
                with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
                     patch.object(artifacts, 'download_bytes', return_value=replacement), \
                     patch.object(artifacts.time, 'sleep'):
                    with self.assertRaises((ValueError, IncompleteRead)):
                        artifacts.provision(cache, (self.spec,), repair=True)
                self.assertEqual(target.read_bytes(), rejected)
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', return_value=self.data), \
             patch.object(artifacts.os, 'replace', side_effect=PermissionError('publication refused')):
            with self.assertRaisesRegex(PermissionError, 'publication refused'):
                artifacts.provision(cache, (self.spec,), repair=True)
        self.assertEqual(target.read_bytes(), rejected)
        self.assertEqual(list(cache.glob('.mixin-*')), [])
        destination = self.root / 'offline'
        destination.mkdir()
        with patch.dict(os.environ, {'MIXIN_RUNTIME_ARTIFACT_DIR': str(cache)}), \
             patch.object(artifacts, 'download_bytes', side_effect=AssertionError('unexpected network')):
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.verified_artifact(self.spec, destination)
        with patch.object(artifacts, 'provision') as provision, \
             patch.object(sys, 'argv', ['provision_mixin_fixtures.py', '--directory', str(cache), '--repair']), \
             patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(provision_cli.main(), 0)
        provision.assert_called_once_with(str(cache), repair=True)

    def test_download_worker_bounds_output_and_preserves_retry_after(self):
        output, error = io.BytesIO(), io.StringIO()
        with patch.object(artifacts, 'urlopen', return_value=io.BytesIO(self.data)) as fetch, \
             patch.object(sys, 'stdout', SimpleNamespace(buffer=output)):
            self.assertEqual(artifacts.download_worker('https://example.invalid', 5), 0)
        self.assertEqual(output.getvalue(), self.data[:5])
        fetch.assert_called_once_with('https://example.invalid', timeout=30)
        failure = HTTPError('https://example.invalid', 429, 'busy', {'Retry-After': '7'}, None)
        with patch.object(artifacts, 'urlopen', side_effect=failure), patch.object(sys, 'stderr', error):
            self.assertEqual(artifacts.download_worker('https://example.invalid', 5), 1)
        process = Mock(returncode=1)
        process.communicate.return_value = (b'', error.getvalue().encode())
        process.poll.return_value = 1
        with patch.object(artifacts.subprocess, 'Popen', return_value=process):
            with self.assertRaises(HTTPError) as raised:
                artifacts.download_bytes('https://example.invalid', 5)
        self.assertEqual(raised.exception.code, 429)
        self.assertEqual(artifacts.retry_delay(raised.exception, 0), 7)

    def test_provision_rejects_downloaded_pinned_prefix_with_one_trailing_byte(self):
        def read_limited(_url, limit):
            return (self.data + b'x')[:limit]
        with patch.object(artifacts, 'gradle_candidates', return_value=[]), \
             patch.object(artifacts, 'download_bytes', side_effect=read_limited):
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                artifacts.provision(self.root / 'oversized', (self.spec,))
        self.assertFalse((self.root / 'oversized' / artifacts.filename(self.spec)).exists())

    def test_download_process_has_a_total_deadline_and_no_credentials(self):
        process = Mock(returncode=0)
        process.communicate.return_value = (self.data, b'')
        process.poll.return_value = 0
        with patch.dict(os.environ, {'GH_TOKEN': 'test-only', 'INPUT_GITHUB_TOKEN': 'test-only',
                                     'JDK_JAVA_OPTIONS': '-test-only'}), \
             patch.object(artifacts.subprocess, 'Popen', return_value=process) as launch:
            self.assertEqual(artifacts.download_bytes('https://example.invalid', len(self.data)), self.data)
        args, kwargs = launch.call_args
        self.assertEqual(args[0][1:3], ['-I', '-S'])
        process.communicate.assert_called_once_with(timeout=0.1)
        process.wait.assert_called_once_with()
        self.assertNotIn('GH_TOKEN', kwargs['env'])
        self.assertNotIn('INPUT_GITHUB_TOKEN', kwargs['env'])
        self.assertNotIn('JDK_JAVA_OPTIONS', kwargs['env'])

    def test_download_timeout_reaps_the_worker(self):
        # The actual child does no network I/O. Check that timeout terminates
        # and reaps a hung reader rather than leaving a background process.
        worker = self.root / 'blocked-worker.py'
        worker.write_text('import time\ntime.sleep(30)\n', encoding='utf-8')
        original_popen, children = subprocess.Popen, []
        def popen(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            children.append(child)
            return child
        try:
            with patch.object(artifacts, '__file__', str(worker)), \
                 patch.object(artifacts.subprocess, 'Popen', side_effect=popen), \
                 self.assertRaisesRegex(TimeoutError, 'total deadline'):
                artifacts.download_bytes('https://example.invalid', 1, timeout=0.2)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].returncode, 'download_bytes did not reap its worker')
        finally:
            for child in children:
                if child.returncode is None:
                    child.kill()
                    child.wait(timeout=10)

    def test_actual_download_interpreter_disables_site_startup(self):
        worker = self.root / 'startup-worker.py'
        worker.write_text('import sys\n'
                          'assert sys.flags.isolated == 1\n'
                          'assert sys.flags.no_site == 1\n'
                          'assert "site" not in sys.modules\n'
                          'sys.stdout.buffer.write(b"isolated without site")\n', encoding='utf-8')
        with patch.object(artifacts, '__file__', str(worker)):
            self.assertEqual(artifacts.download_bytes('https://example.invalid', 1),
                             b'isolated without site')

    def test_download_interruptions_kill_and_reap_the_worker(self):
        worker = self.root / 'interrupted-worker.py'
        worker.write_text('import time\ntime.sleep(30)\n', encoding='utf-8')
        original_popen = subprocess.Popen
        for interruption in (KeyboardInterrupt(), SystemExit(143), RuntimeError('interrupted read')):
            children = []
            def launch(*args, **kwargs):
                child = original_popen(*args, **kwargs)
                children.append(child)
                child.communicate = Mock(side_effect=interruption)
                return child
            try:
                with self.subTest(interruption=type(interruption).__name__), \
                     patch.object(artifacts, '__file__', str(worker)), \
                     patch.object(artifacts.subprocess, 'Popen', side_effect=launch), \
                     self.assertRaises(type(interruption)):
                    artifacts.download_bytes('https://example.invalid', 1)
                self.assertEqual(len(children), 1)
                self.assertIsNotNone(children[0].returncode, 'interruption left an unreaped worker')
            finally:
                for child in children:
                    if child.returncode is None:
                        child.kill()
                        child.wait(timeout=10)

    @unittest.skipUnless(os.name == 'posix', 'requires POSIX signals')
    def test_cli_restores_sigterm_handler_after_success_failure_and_cancellation(self):
        previous = signal.getsignal(signal.SIGTERM)
        def cancel(*args, **kwargs):
            provision_cli.terminate_provisioning(signal.SIGTERM, None)
        for outcome in (None, RuntimeError('failed'), cancel):
            with self.subTest(outcome=outcome), \
                 patch.object(artifacts, 'provision', side_effect=outcome), \
                 patch.object(sys, 'argv', ['provision_mixin_fixtures.py', '--directory', str(self.root)]), \
                 patch('sys.stdout', new_callable=io.StringIO), \
                 patch('sys.stderr', new_callable=io.StringIO):
                try:
                    if outcome is cancel:
                        with self.assertRaises(SystemExit) as raised:
                            provision_cli.main()
                        self.assertEqual(raised.exception.code, 128 + signal.SIGTERM)
                    else:
                        self.assertEqual(provision_cli.main(), 0 if outcome is None else 1)
                    self.assertEqual(signal.getsignal(signal.SIGTERM), previous)
                finally:
                    signal.signal(signal.SIGTERM, previous)

    @unittest.skipUnless(os.name == 'posix', 'requires POSIX signals')
    def test_staging_acquisition_and_unlink_defer_cancellation(self):
        cache = self.root / 'stage-cancellation'
        cache.mkdir()
        target = cache / artifacts.filename(self.spec)
        previous = b'previous cache entry'
        original_temporary = artifacts.tempfile.NamedTemporaryFile
        original_unlink = Path.unlink
        original_replace = artifacts.os.replace
        for phase in ('acquire', 'unlink'):
            target.write_bytes(previous)
            def temporary(*args, **kwargs):
                stream = original_temporary(*args, **kwargs)
                # The unlink case must enter cleanup with no earlier signal.
                if phase == 'acquire':
                    os.kill(os.getpid(), signal.SIGTERM)
                return stream
            unlinked = []
            def unlink(path, *args, **kwargs):
                if phase == 'unlink' and path.name.startswith('.mixin-'):
                    unlinked.append(path)
                    os.kill(os.getpid(), signal.SIGINT)
                    os.kill(os.getpid(), signal.SIGTERM)
                return original_unlink(path, *args, **kwargs)
            with self.subTest(phase=phase), \
                 patch.object(artifacts, 'verified_gradle_bytes', return_value=self.data), \
                 patch.object(artifacts.tempfile, 'NamedTemporaryFile', side_effect=temporary), \
                 patch.object(Path, 'unlink', unlink), \
                 patch.object(artifacts.os, 'replace',
                              side_effect=OSError('publication failed before commit')
                              if phase == 'unlink' else original_replace), \
                 self.assertRaises(SystemExit) as raised:
                artifacts.provision(cache, (self.spec,), repair=True)
            self.assertEqual(128 + (signal.SIGTERM if phase == 'acquire' else signal.SIGINT), raised.exception.code)
            if phase == 'unlink':
                self.assertTrue(unlinked, 'unlink was not the first cancellation point')
            self.assertEqual(previous, target.read_bytes())
            self.assertEqual([], list(cache.glob('.mixin-*')))

    @unittest.skipUnless(os.name == 'posix', 'requires POSIX signals')
    def test_cancellation_recorded_during_handler_restoration_is_observed(self):
        original = signal.signal
        old = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
        restoring = False
        def restore(number, handler):
            nonlocal restoring
            if restoring and number == signal.SIGINT:
                # SIGTERM is still handled by the scope's recording handler.
                os.kill(os.getpid(), signal.SIGTERM)
            return original(number, handler)
        try:
            with patch.object(signal, 'signal', side_effect=restore), self.assertRaises(SystemExit) as raised:
                with artifacts.deferred_cancellation():
                    restoring = True
            self.assertEqual(128 + signal.SIGTERM, raised.exception.code)
            for number, handler in old.items():
                self.assertEqual(handler, signal.getsignal(number))
        finally:
            for number, handler in old.items():
                original(number, handler)

    @unittest.skipUnless(os.name == 'posix' and hasattr(signal, 'pthread_sigmask'), 'requires POSIX signal masks')
    def test_second_signal_during_restoration_preserves_first_cancellation(self):
        original = signal.signal
        old = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        restoring = False
        def restore(number, handler):
            if restoring and number == signal.SIGTERM:
                os.kill(os.getpid(), signal.SIGINT)
            return original(number, handler)
        try:
            with patch.object(signal, 'signal', side_effect=restore), self.assertRaises(SystemExit) as raised:
                with artifacts.deferred_cancellation():
                    os.kill(os.getpid(), signal.SIGTERM)
                    restoring = True
            self.assertEqual(raised.exception.code, 128 + signal.SIGTERM)
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), mask)
            for number, handler in old.items():
                self.assertEqual(signal.getsignal(number), handler)
        finally:
            for number, handler in old.items():
                original(number, handler)

    @unittest.skipUnless(os.name == 'posix', 'requires POSIX signals')
    def test_sigterm_to_provisioning_parent_reaps_reader_including_during_launch(self):
        for phase in ('launch', 'wait', 'cleanup'):
            with self.subTest(phase=phase):
                root = Path(tempfile.mkdtemp(prefix='fixture-reader-'))
                ready, worker = root / 'reader.pid', root / 'reader.py'
                stop, stopped = root / 'stop-reader', root / 'reader-stopped'
                entered, reaped = root / 'communicate-entered', root / 'reader-reaped'
                owned = root / 'reader-owned.pid'
                worker.write_text(
                    'import os, time\nfrom pathlib import Path\n'
                    f'ready, stop, stopped = map(Path, {list(map(str, (ready, stop, stopped)))!r})\n'
                    'pending = ready.with_suffix(".pending")\n'
                    'pending.write_text(str(os.getpid()), encoding="ascii")\n'
                    'os.replace(pending, ready)\n'
                    'deadline = time.monotonic() + 20\n'
                    'while not stop.exists() and time.monotonic() < deadline: time.sleep(0.01)\n'
                    'stopped.write_text("stopped", encoding="ascii")\n', encoding='utf-8')
                driver = root / 'provision-parent.py'
                driver.write_text(
                    'import inspect, json, os, signal, subprocess, sys, time\nfrom pathlib import Path\n'
                    f'sys.path.insert(0, {str(ROOT / "scripts")!r})\n'
                    'import mixin_fixture_artifacts as artifacts\n'
                    'import provision_mixin_fixtures as cli\n'
                    f'artifacts.__file__ = {str(worker)!r}\n'
                    'artifacts.gradle_candidates = lambda spec: []\n'
                    'provision = artifacts.provision\n'
                    'artifacts.provision = lambda directory, repair=False: '
                    f'provision(directory, ({self.spec!r},), repair=repair)\n'
                    f'phase = {phase!r}\n'
                    'popen, children = subprocess.Popen, []\n'
                    'def launch(*args, **kwargs):\n'
                    '    child = popen(*args, **kwargs)\n'
                    '    children.append(child)\n'
                    f'    Path({str(owned)!r}).write_text(str(child.pid), encoding="ascii")\n'
                    '    communicate = child.communicate\n'
                    '    def communicating(*args, **kwargs):\n'
                    f'        Path({str(entered)!r}).write_text("entered", encoding="ascii")\n'
                    '        if phase == "cleanup": raise TimeoutError("injected timeout before cleanup")\n'
                    '        return communicate(*args, **kwargs)\n'
                    '    child.communicate = communicating\n'
                    '    until = time.monotonic() + 10\n'
                    f'    while not Path({str(ready)!r}).is_file() and time.monotonic() < until: time.sleep(0.01)\n'
                    '    if phase == "launch": os.kill(os.getpid(), signal.SIGTERM)\n'
                    '    return child\n'
                    'artifacts.subprocess.Popen = launch\n'
                    'source, first_line = inspect.getsourcelines(artifacts.download_bytes)\n'
                    'cleanup_line = first_line + next(index for index, line in enumerate(source) '
                    'if line.strip() == "if process is not None:")\n'
                    'def trace(frame, event, arg):\n'
                    '    if (phase == "cleanup" and event == "line" '
                    'and frame.f_code is artifacts.download_bytes.__code__ '
                    'and frame.f_lineno == cleanup_line):\n'
                    '        sys.settrace(None)\n'
                    '        os.kill(os.getpid(), signal.SIGTERM)\n'
                    '        os.kill(os.getpid(), signal.SIGINT)\n'
                    '    return trace\n'
                    'if phase == "cleanup": sys.settrace(trace)\n'
                    'try:\n'
                    '    raise SystemExit(cli.main())\n'
                    'finally:\n'
                    '    sys.settrace(None)\n'
                    f'    Path({str(reaped)!r}).write_text(json.dumps([p.returncode for p in children]), encoding="ascii")\n',
                    encoding='utf-8')
                parent, reader_pid = None, None
                try:
                    parent = subprocess.Popen([sys.executable, '-I', '-S', str(driver),
                                               '--directory', str(root / 'cache')],
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    until = time.monotonic() + 10
                    marker = entered if phase == 'wait' else ready
                    while not marker.is_file() and parent.poll() is None and time.monotonic() < until:
                        time.sleep(0.01)
                    self.assertTrue(marker.is_file(), 'driver did not reach ' + phase)
                    self.assertTrue(ready.is_file(), 'reader did not report readiness')
                    reader_pid = int(ready.read_text(encoding='ascii'))
                    if phase == 'wait':
                        parent.terminate()
                    output, error = parent.communicate(timeout=10)
                    self.assertTrue(reaped.is_file(), (output, error))
                    returncodes = json.loads(reaped.read_text(encoding='ascii'))
                    self.assertEqual(1, len(returncodes))
                    self.assertIsNotNone(returncodes[0], 'download_bytes did not reap its reader')
                    try:
                        os.kill(reader_pid, 0)
                    except ProcessLookupError:
                        reader_pid = None
                    self.assertIsNone(reader_pid, 'parent cancellation left its reader running or unreaped')
                    self.assertEqual(parent.returncode, 128 + signal.SIGTERM, (output, error))
                    self.assertFalse((root / 'cache' / artifacts.filename(self.spec)).exists())
                    self.assertEqual(list((root / 'cache').glob('.mixin-*')), [])
                finally:
                    # Fallback is cooperative and follows the liveness/reaping
                    # assertions. Never signal a numeric PID whose owner exited.
                    stop.touch()
                    if parent is not None:
                        if parent.poll() is None:
                            parent.terminate()
                        try:
                            parent.communicate(timeout=10)
                        except subprocess.TimeoutExpired:
                            parent.kill()
                            parent.communicate(timeout=10)
                    reaped_confirmed = False
                    if reaped.is_file():
                        try:
                            codes = json.loads(reaped.read_text(encoding='ascii'))
                            reaped_confirmed = len(codes) == 1 and type(codes[0]) is int
                        except (ValueError, TypeError, OSError):
                            pass
                    if reader_pid is None:
                        for marker in (owned, ready):
                            if marker.is_file():
                                reader_pid = int(marker.read_text(encoding='ascii'))
                                break
                    until = time.monotonic() + 21
                    while (reader_pid is not None and not reaped_confirmed and not stopped.is_file()
                           and time.monotonic() < until):
                        try:
                            os.kill(reader_pid, 0)
                        except ProcessLookupError:
                            reader_pid = None
                        else:
                            time.sleep(0.01)
                    confirmed = reaped_confirmed or stopped.is_file() or (reader_pid is None and parent is None)
                    if reader_pid is None and owned.is_file():
                        confirmed = True  # The reported identity no longer exists.
                    if confirmed:
                        shutil.rmtree(root)
                    else:
                        self.fail('reader cleanup remains unconfirmed; retained stop marker at ' + str(root))


if __name__ == '__main__':
    unittest.main()
