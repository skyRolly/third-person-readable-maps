"""Exercise the local evidence publication and Git inspection contracts."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verification_io


class VerificationIOTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name) / 'reports' / 'evidence.json'
        self.data = b'{"state":"observed"}\n'

    def test_publication_preserves_both_names_and_reports_the_exact_payload(self):
        observation = {}
        result = verification_io.publish_new(self.output, self.data, publication=observation)
        self.assertIs(result, observation)
        self.assertEqual(result['state'], 'committed')
        self.assertEqual(result['path'], str(self.output))
        self.assertEqual(result['bytes'], len(self.data))
        self.assertEqual(result['sha256'], hashlib.sha256(self.data).hexdigest())
        self.assertFalse(result['staging_cleanup_confirmed'])
        staged = Path(result['staging_path'])
        self.assertEqual(staged.parent, self.output.parent)
        self.assertEqual(staged.read_bytes(), self.data)
        self.assertTrue(staged.samefile(self.output))
        self.assertEqual(self.output.read_bytes(), self.data)

    def test_existing_evidence_survives_a_second_publication_attempt(self):
        first = verification_io.publish_new(self.output, self.data)
        second = {}
        with self.assertRaises(FileExistsError) as failure:
            verification_io.publish_new(self.output, b'new observation', publication=second)
        self.assertIs(failure.exception.verification_publication, second)
        self.assertEqual(second['state'], 'unknown')
        self.assertEqual(self.output.read_bytes(), self.data)
        self.assertNotEqual(second['staging_path'], first['staging_path'])
        self.assertEqual(Path(second['staging_path']).read_bytes(), b'new observation')

    def test_link_interruption_preserves_published_bytes_and_uncertainty(self):
        link = os.link
        interruption = KeyboardInterrupt()

        def link_then_interrupt(source, destination):
            link(source, destination)
            raise interruption

        observation = {}
        with patch.object(verification_io.os, 'link', side_effect=link_then_interrupt) as publish:
            with self.assertRaises(KeyboardInterrupt) as failure:
                verification_io.publish_new(self.output, self.data, publication=observation)
        self.assertIs(failure.exception, interruption)
        self.assertIs(interruption.verification_publication, observation)
        publish.assert_called_once()
        self.assertEqual(observation['state'], 'unknown')
        self.assertTrue(Path(observation['staging_path']).samefile(self.output))
        self.assertEqual(self.output.read_bytes(), self.data)

    def test_sync_failure_remains_primary_even_if_closing_the_stream_fails(self):
        sync_failure = OSError('sync failed')
        close_failure = OSError('close failed')
        observed = {}

        def fail_close(stream):
            close_stream = stream.close

            def close():
                close_stream()
                raise close_failure

            stream.close = close
            return stream

        create = verification_io.tempfile.NamedTemporaryFile
        with patch.object(verification_io.tempfile, 'NamedTemporaryFile',
                          side_effect=lambda **options: fail_close(create(**options))), \
                patch.object(verification_io.os, 'fsync', side_effect=sync_failure), \
                patch.object(verification_io.os, 'link') as publish:
            with self.assertRaises(OSError) as failure:
                verification_io.publish_new(self.output, self.data, publication=observed)
        publish.assert_not_called()
        self.assertIs(failure.exception, sync_failure)
        self.assertIs(sync_failure.verification_close_error, close_failure)
        self.assertEqual((observed['state'], observed['phase']), ('not_committed', 'fsync'))
        self.assertTrue(Path(observed['staging_path']).is_file())
        self.assertFalse(self.output.exists())

    def test_rejects_reusing_an_observation_before_staging_or_publishing(self):
        result = verification_io.publish_new(self.output, self.data, publication={})
        another = self.output.with_name('another.json')
        prior_names = set(self.output.parent.iterdir())
        with self.assertRaisesRegex(ValueError, 'fresh empty dictionary'):
            verification_io.publish_new(another, b'new observation', publication=result)
        self.assertEqual(set(self.output.parent.iterdir()), prior_names)
        self.assertEqual(result['state'], 'committed')

    def test_publication_diagnostics_are_separate_and_best_effort(self):
        observation = {'state': 'unknown', 'path': str(self.output)}
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertTrue(verification_io.report_publication(observation))
        self.assertEqual(stdout.getvalue(), '')
        prefix = 'Verification publication status: '
        self.assertTrue(stderr.getvalue().startswith(prefix))
        self.assertEqual(json.loads(stderr.getvalue()[len(prefix):]), observation)

        with patch.object(stderr, 'write', side_effect=BrokenPipeError), redirect_stderr(stderr):
            self.assertFalse(verification_io.report_publication(observation))

    def test_git_inspection_keeps_repository_selection_and_transport_explicit(self):
        overrides = {'GIT_DIR': 'other.git', 'GIT_WORK_TREE': 'other', 'GIT_INDEX_FILE': 'other-index',
                     'GIT_ALTERNATE_OBJECT_DIRECTORIES': 'other-objects', 'GIT_REPLACE_REF_BASE': 'refs/other/',
                     'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.worktree',
                     'GIT_CONFIG_VALUE_0': 'other', 'GIT_NAMESPACE': 'other'}
        inherited = dict(overrides, PATH='example-bin', GIT_ALLOW_PROTOCOL='https',
                         GIT_NO_LAZY_FETCH='0', GIT_NO_REPLACE_OBJECTS='0', GIT_OPTIONAL_LOCKS='1')
        with patch.dict(os.environ, inherited, clear=True):
            for fetch, protocols in ((False, ''), (True, 'https')):
                with self.subTest(allow_fetch=fetch):
                    environment = verification_io.git_environment(allow_fetch=fetch)
                    self.assertTrue(overrides.keys().isdisjoint(environment))
                    self.assertEqual(environment['PATH'], inherited['PATH'])
                    self.assertEqual(environment['GIT_ALLOW_PROTOCOL'], protocols)
                    self.assertEqual(environment['GIT_NO_LAZY_FETCH'], '1')
                    self.assertEqual(environment['GIT_NO_REPLACE_OBJECTS'], '1')
                    self.assertEqual(environment['GIT_OPTIONAL_LOCKS'], '0')
            self.assertEqual(dict(os.environ), inherited)


if __name__ == '__main__':
    unittest.main()
