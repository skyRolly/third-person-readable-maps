"""Publication, retained staging and uncertain link outcomes stay distinct."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from io import StringIO
from pathlib import Path
import json
import inspect
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import git_fixture_env

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import verification_io as io
import check_candidate_monitoring_ancestry as ancestry
import export_legacy_verifier_contract as contract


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
    def test_interrupt_after_link_confirmation_preserves_committed_outcome(self):
        lines, start = inspect.getsourcelines(io.publish_new)
        confirmed_line = start + next(index for index, line in enumerate(lines)
                                      if line.strip() == "status.update(state='committed', phase=phase)")
        primary = KeyboardInterrupt('confirmed link interrupted before status update')
        interrupted = []
        original_trace = sys.gettrace()

        def stop_at_confirmed_status(frame, event, argument):
            if (frame.f_code is io.publish_new.__code__ and event == 'line'
                    and frame.f_lineno == confirmed_line and not interrupted):
                interrupted.append(True)
                raise primary
            return stop_at_confirmed_status

        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            publication = {}
            try:
                sys.settrace(stop_at_confirmed_status)
                with self.assertRaises(KeyboardInterrupt) as caught:
                    io.publish_new(destination, b'complete immutable proof\n', publication=publication)
            finally:
                sys.settrace(original_trace)
            self.assertEqual(interrupted, [True])
            self.assertIs(caught.exception, primary)
            self.assertIs(primary.verification_publication, publication)
            self.assertEqual(publication['state'], 'committed')
            self.assertEqual(publication['phase'], 'link_confirmed')
            self.assertIs(publication['staging_cleanup_confirmed'], False)
            self.assertTrue(Path(publication['staging_path']).samefile(destination))
            self.assertEqual(destination.read_bytes(), b'complete immutable proof\n')

    def test_interrupt_after_link_before_status_assignment_keeps_outcome_evidence(self):
        lines, start = inspect.getsourcelines(io.publish_new)
        link_line = start + next(index for index, line in enumerate(lines) if 'os.link(temporary, path)' in line)
        primary = KeyboardInterrupt('link returned before status assignment')
        interrupted = []
        original_trace = sys.gettrace()

        def stop_after_link(frame, event, argument):
            if (frame.f_code is io.publish_new.__code__ and event == 'line'
                    and frame.f_lineno > link_line and not interrupted):
                interrupted.append(True)
                raise primary
            return stop_after_link

        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            try:
                sys.settrace(stop_after_link)
                with self.assertRaises(KeyboardInterrupt) as caught:
                    io.publish_new(destination, b'complete immutable proof\n')
            finally:
                sys.settrace(original_trace)
            self.assertEqual(interrupted, [True])
            self.assertIs(caught.exception, primary)
            status = primary.verification_publication
            self.assertEqual(status['state'], 'unknown')
            self.assertEqual(status['phase'], 'link')
            self.assertIs(status['staging_cleanup_confirmed'], False)
            self.assertTrue(Path(status['staging_path']).samefile(destination))
            self.assertEqual(destination.read_bytes(), b'complete immutable proof\n')

    def test_export_clis_report_committed_interrupt_after_publisher_returns(self):
        for command in ('contract', 'ancestry'):
            for phase in ('publisher-return', 'before-status-report'):
                with self.subTest(command=command, phase=phase), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    stdout, stderr = StringIO(), StringIO()
                    primary = KeyboardInterrupt('interrupted after link confirmation')
                    real_publish = io.publish_new
                    reports = []

                    def publish(*args, **kwargs):
                        result = real_publish(*args, **kwargs)
                        if phase == 'publisher-return':
                            raise primary
                        return result

                    def report(status):
                        reports.append(dict(status))
                        if phase == 'before-status-report' and len(reports) == 1:
                            raise primary
                        return io.report_publication(status)

                    with ExitStack() as stack:
                        stack.enter_context(patch.object(sys, 'stdout', stdout))
                        stack.enter_context(patch.object(sys, 'stderr', stderr))
                        unlink = stack.enter_context(patch.object(Path, 'unlink', side_effect=AssertionError('unsafe cleanup')))
                        if command == 'contract':
                            module = contract
                            destination = root / 'release/verifier-contracts/legacy-r5.json'
                            stack.enter_context(patch.object(contract, 'build_record', return_value={'schema': 1}))
                            stack.enter_context(patch.object(sys, 'argv', ['export', '--source-commit', 'a' * 40,
                                '--revision', '5', '--output-root', str(root)]))
                        else:
                            module = ancestry
                            destination = root / 'proof.json'
                            groups = {'fixture': {'candidate_head': 'a' * 40}}
                            stack.enter_context(patch.object(ancestry, 'read_json', return_value={'groups': groups}))
                            stack.enter_context(patch.object(ancestry, 'ordered_pins'))
                            stack.enter_context(patch.object(ancestry, 'lifecycle_groups', return_value=(groups, {}, {})))
                            stack.enter_context(patch.object(ancestry, 'export_proof', return_value=b'complete proof\n'))
                            stack.enter_context(patch.object(ancestry, 'verify_git_groups',
                                side_effect=lambda selected, args, callback: callback(root)))
                            stack.enter_context(patch.object(sys, 'argv', ['export', '--export-proof',
                                str(destination), '--group', 'fixture']))
                        published = stack.enter_context(patch.object(module, 'publish_new', side_effect=publish))
                        stack.enter_context(patch.object(module, 'report_publication', side_effect=report))
                        with self.assertRaises(KeyboardInterrupt) as caught:
                            module.main()
                        self.assertIs(caught.exception, primary)
                        published.assert_called_once()
                        unlink.assert_not_called()
                    self.assertEqual(stdout.getvalue(), '')
                    prefix = 'Verification publication status: '
                    self.assertTrue(stderr.getvalue().startswith(prefix), stderr.getvalue())
                    status = json.loads(stderr.getvalue()[len(prefix):])
                    self.assertEqual(status['state'], 'committed')
                    self.assertEqual(status['phase'], 'link_confirmed')
                    self.assertEqual(status['path'], str(destination))
                    self.assertIs(status['staging_cleanup_confirmed'], False)
                    staging = Path(status['staging_path'])
                    self.assertTrue(staging.samefile(destination))
                    original = destination.read_bytes()
                    with self.assertRaises(FileExistsError):
                        io.publish_new(destination, b'no replacement is authorized')
                    self.assertEqual(destination.read_bytes(), original)

    def test_export_clis_report_uncertain_interrupt_without_replacing_cancellation(self):
        for command in ('contract', 'ancestry'):
            for linked in (False, True):
                with self.subTest(command=command, linked=linked), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    stdout, stderr = StringIO(), StringIO()
                    primary = KeyboardInterrupt('injected publication interrupt')
                    real_link = io.os.link

                    def interrupted_link(source, destination):
                        if linked:
                            real_link(source, destination)
                        raise primary

                    with ExitStack() as stack:
                        stack.enter_context(patch.object(sys, 'stdout', stdout))
                        stack.enter_context(patch.object(sys, 'stderr', stderr))
                        link = stack.enter_context(patch.object(io.os, 'link', side_effect=interrupted_link))
                        unlink = stack.enter_context(patch.object(Path, 'unlink', side_effect=AssertionError('unsafe cleanup')))
                        if command == 'contract':
                            destination = root / 'release/verifier-contracts/legacy-r5.json'
                            stack.enter_context(patch.object(contract, 'build_record', return_value={'schema': 1}))
                            stack.enter_context(patch.object(sys, 'argv', ['export', '--source-commit', 'a' * 40,
                                '--revision', '5', '--output-root', str(root)]))
                            main = contract.main
                        else:
                            destination = root / 'proof.json'
                            groups = {'fixture': {'candidate_head': 'a' * 40}}
                            stack.enter_context(patch.object(ancestry, 'read_json', return_value={'groups': groups}))
                            stack.enter_context(patch.object(ancestry, 'ordered_pins'))
                            stack.enter_context(patch.object(ancestry, 'lifecycle_groups', return_value=(groups, {}, {})))
                            stack.enter_context(patch.object(ancestry, 'export_proof', return_value=b'complete proof\n'))
                            stack.enter_context(patch.object(ancestry, 'verify_git_groups',
                                side_effect=lambda selected, args, callback: callback(root)))
                            stack.enter_context(patch.object(sys, 'argv', ['export', '--export-proof',
                                str(destination), '--group', 'fixture']))
                            main = ancestry.main
                        with self.assertRaises(KeyboardInterrupt) as caught:
                            main()
                        self.assertIs(caught.exception, primary)
                        link.assert_called_once()
                        unlink.assert_not_called()
                    self.assertEqual(stdout.getvalue(), '')
                    prefix = 'Verification publication status: '
                    self.assertTrue(stderr.getvalue().startswith(prefix), stderr.getvalue())
                    status = json.loads(stderr.getvalue()[len(prefix):])
                    self.assertEqual(status, primary.verification_publication)
                    self.assertEqual(status['state'], 'unknown')
                    self.assertEqual(status['phase'], 'link')
                    self.assertIs(status['staging_cleanup_confirmed'], False)
                    staging = Path(status['staging_path'])
                    self.assertTrue(staging.is_file())
                    self.assertEqual(destination.exists(), linked)
                    if linked:
                        self.assertTrue(staging.samefile(destination))
                        self.assertEqual(staging.read_bytes(), destination.read_bytes())

    def test_write_or_close_failure_retains_staging_without_publishing(self):
        real_temporary = io.tempfile.NamedTemporaryFile
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            for phase in ('write', 'close'):
                class FaultyFile:
                    def __init__(self, **kwargs):
                        self.real = real_temporary(**kwargs)
                        self.name = self.real.name

                    def write(self, data):
                        if phase == 'write':
                            self.real.write(data[:3])
                            raise OSError('injected partial write')
                        return self.real.write(data)

                    def flush(self):
                        return self.real.flush()

                    def fileno(self):
                        return self.real.fileno()

                    def close(self):
                        self.real.close()
                        if phase == 'close':
                            raise OSError('injected close failure')

                with self.subTest(phase=phase), patch.object(io.tempfile, 'NamedTemporaryFile', FaultyFile), \
                        self.assertRaises(OSError) as caught:
                    io.publish_new(destination, b'complete record')
                self.assertFalse(destination.exists())
                status = caught.exception.verification_publication
                self.assertEqual(status['state'], 'not_committed')
                self.assertEqual(status['phase'], phase)
                staging = Path(status['staging_path'])
                self.assertTrue(staging.is_file())
                self.assertEqual(staging.read_bytes(),
                                 b'com' if phase == 'write' else b'complete record')
            published = io.publish_new(destination, b'complete record')
            self.assertEqual(published['state'], 'committed')
            with self.assertRaises(FileExistsError):
                io.publish_new(destination, b'replacement')
            self.assertEqual(destination.read_bytes(), b'complete record')
            self.assertEqual(len(list(Path(temp).glob('.proof.json.*.tmp'))), 4)

    def test_success_retains_staging_and_never_attempts_pathname_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            with patch.object(Path, 'unlink', side_effect=OSError('injected cleanup failure')) as unlink:
                status = io.publish_new(destination, b'complete record')
            unlink.assert_not_called()
            self.assertEqual(status['state'], 'committed')
            self.assertEqual(status['phase'], 'link_confirmed')
            self.assertIs(status['staging_cleanup_confirmed'], False)
            staging = Path(status['staging_path'])
            self.assertEqual(staging.read_bytes(), destination.read_bytes())
            self.assertTrue(staging.samefile(destination))

    def test_link_side_effect_then_error_preserves_unknown_outcome_and_names(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            real_link = io.os.link
            primary = OSError('injected uncertain link completion')
            def uncertain_link(source, target):
                real_link(source, target)
                raise primary
            with patch.object(io.os, 'link', uncertain_link), \
                    patch.object(Path, 'unlink', side_effect=AssertionError('unsafe cleanup')) as unlink, \
                    self.assertRaises(OSError) as caught:
                io.publish_new(destination, b'complete record')
            self.assertIs(caught.exception, primary)
            status = caught.exception.verification_publication
            self.assertEqual(status['state'], 'unknown')
            self.assertEqual(status['phase'], 'link')
            self.assertIs(status['staging_cleanup_confirmed'], False)
            self.assertEqual(destination.read_bytes(), b'complete record')
            self.assertTrue(Path(status['staging_path']).samefile(destination))
            unlink.assert_not_called()
            with self.assertRaises(FileExistsError):
                io.publish_new(destination, b'cannot replace an uncertain result')
            self.assertEqual(destination.read_bytes(), b'complete record')

    def test_replaced_staging_name_is_never_deleted_or_claimed_as_owned(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            real_link = io.os.link
            moved = Path(temp) / 'moved-created-file'
            def replace_staging_after_link(source, target):
                real_link(source, target)
                Path(source).rename(moved)
                Path(source).write_bytes(b'foreign replacement')
            with patch.object(io.os, 'link', replace_staging_after_link), \
                    patch.object(Path, 'unlink', side_effect=AssertionError('unsafe cleanup')) as unlink:
                status = io.publish_new(destination, b'complete record')
            self.assertEqual(destination.read_bytes(), b'complete record')
            self.assertEqual(Path(status['staging_path']).read_bytes(), b'foreign replacement')
            self.assertTrue(moved.samefile(destination))
            self.assertIs(status['staging_cleanup_confirmed'], False)
            unlink.assert_not_called()

    def test_primary_write_error_survives_a_secondary_close_error(self):
        real_temporary = io.tempfile.NamedTemporaryFile
        primary = OSError('original partial write error')
        secondary = OSError('secondary close error')
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            class FaultyFile:
                def __init__(self, **kwargs):
                    self.real = real_temporary(**kwargs)
                    self.name = self.real.name
                def write(self, data):
                    self.real.write(data[:3])
                    raise primary
                def close(self):
                    self.real.close()
                    raise secondary
            with patch.object(io.tempfile, 'NamedTemporaryFile', FaultyFile), \
                    patch.object(io.os, 'link') as link, self.assertRaises(OSError) as caught:
                io.publish_new(destination, b'complete record')
            self.assertIs(caught.exception, primary)
            self.assertIs(caught.exception.verification_close_error, secondary)
            self.assertEqual(caught.exception.verification_publication['phase'], 'write')
            self.assertIn('secondary close error', caught.exception.verification_publication['secondary_close_error'])
            self.assertFalse(destination.exists())
            link.assert_not_called()

    def test_secondary_diagnostic_failure_does_not_replace_committed_result(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp) / 'proof.json'
            status = io.publish_new(destination, b'complete record')
            stream = Mock()
            stream.write.side_effect = OSError('diagnostic stream unavailable')
            with patch.object(sys, 'stderr', stream):
                self.assertFalse(io.report_publication(status))
            self.assertEqual(destination.read_bytes(), b'complete record')
            self.assertEqual(status['state'], 'committed')
            output = StringIO()
            with patch.object(sys, 'stderr', output):
                self.assertTrue(io.report_publication(status))
            self.assertIn('"staging_cleanup_confirmed": false', output.getvalue())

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
            self.assertEqual(len(list(Path(temp).glob('.proof.json.*.tmp'))), 2)


if __name__ == '__main__':
    unittest.main()
