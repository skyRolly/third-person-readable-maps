"""Actual Git checkout controls for dependency generation source identity."""
from copy import deepcopy
from contextlib import contextmanager, nullcontext, redirect_stdout
import errno
import glob
import hashlib
import importlib.util
import io
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from workflow_contract import parse_workflow


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('dependency_source',
    ROOT / 'scripts/verify_dependency_snapshot_source.py')
source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(source)
REPOSITORY = 'skyRolly/third-person-readable-maps'


def positive_export_temporary_directory():
    """Use the same selected filesystem that validation preflight probes."""
    return source.glob_safe_temporary_directory(prefix='tprm-export-tests-')


@contextmanager
def chdir(directory):
    """Keep working-directory controls available on Python 3.9 and 3.10."""
    previous = Path.cwd()
    os.chdir(directory)
    try:
        yield
    finally:
        os.chdir(previous)


def blocked_artifact_write(test, path, offset=0):
    """Attempt a real write open without waiting for a Linux lease timeout."""
    flags = os.O_WRONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    info = path.stat()
    try:
        if os.name == 'nt':
            import ctypes
            from ctypes import wintypes
            import msvcrt

            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            create = kernel.CreateFileW
            create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                               wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
            create.restype = wintypes.HANDLE
            close = kernel.CloseHandle
            close.argtypes = (wintypes.HANDLE,)
            close.restype = wintypes.BOOL
            # GENERIC_WRITE, all sharing, OPEN_EXISTING. The CRT can reduce
            # ERROR_SHARING_VIOLATION to EACCES, so require the native reason.
            handle = create(str(path), 0x40000000, 7, None, 3, 0x80, None)
            if handle in (None, ctypes.c_void_p(-1).value):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                descriptor = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
            except BaseException:
                if not close(handle):
                    raise ctypes.WinError(ctypes.get_last_error())
                raise
        else:
            descriptor = os.open(path, flags)
    except OSError as error:
        if os.name == 'nt':
            test.assertEqual(error.winerror, 32, 'require a real Windows sharing violation')
        else:
            test.assertEqual(error.errno, errno.EAGAIN, 'require a real pending Linux lease break')
    else:
        try:
            os.lseek(descriptor, offset, os.SEEK_SET)
            os.write(descriptor, b'x' * min(16, info.st_size - offset))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        test.fail('native artifact write exclusion admitted a content writer')


@unittest.skipUnless(sys.platform == 'linux' or os.name == 'nt', 'native Linux or Windows artifact guard')
class ArtifactWriteExclusionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'artifact.bin'
        self.original = b'original artifact bytes\n'
        self.path.write_bytes(self.original)

    def test_validation_preflight_exercises_the_actual_temporary_volume(self):
        source.preflight_artifact_write_exclusion()
        visited = []
        def refuse(reader):
            visited.append(Path(reader.name).parent.parent.resolve())
            raise ValueError('controlled native lease refusal')
        with mock.patch.object(source, 'artifact_write_exclusion', side_effect=refuse), \
                self.assertRaisesRegex(ValueError, 'controlled native lease refusal'):
            source.preflight_artifact_write_exclusion()
        self.assertEqual(visited, [Path(tempfile.gettempdir()).resolve()])

    def test_preflight_also_probes_the_selected_positive_export_volume(self):
        selected = Path(self.temporary.name) / 'selected-volume'
        selected.mkdir()
        visited = []
        @contextmanager
        def guarded(reader):
            parent = Path(reader.name).parent.resolve()
            visited.append(parent)
            if parent == selected.resolve():
                raise ValueError('selected positive export volume refused')
            yield lambda: None
        with mock.patch.object(source, 'glob_safe_temporary_directory',
                               return_value=nullcontext(str(selected))) as allocate, \
                mock.patch.object(source, 'artifact_write_exclusion', guarded), \
                self.assertRaisesRegex(ValueError, 'selected positive export volume refused'):
            source.preflight_artifact_write_exclusion()
        self.assertEqual(len(visited), 2)
        self.assertEqual(visited[-1], selected.resolve())
        allocate.assert_called_once()

    def test_native_guard_rejects_a_preexisting_writer(self):
        with self.path.open('r+b'), self.path.open('rb') as reader, \
                self.assertRaisesRegex(ValueError, '^build artifact write exclusion unavailable$'):
            with source.artifact_write_exclusion(reader):
                self.fail('an existing writer must prevent verification admission')
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_native_guard_rejects_a_python_writable_mapping(self):
        # CPython can duplicate the file handle inside mmap. The separate
        # raw-Win32 control below closes every originating handle as well.
        with self.path.open('r+b') as writer:
            mapping = mmap.mmap(writer.fileno(), 0, access=mmap.ACCESS_WRITE)
        try:
            with self.path.open('rb') as reader, self.assertRaisesRegex(
                    ValueError, '^build artifact write exclusion unavailable$'):
                with source.artifact_write_exclusion(reader):
                    self.fail('a retained writable mapping must prevent verification admission')
        finally:
            mapping.close()
        self.assertEqual(self.path.read_bytes(), self.original)

    @unittest.skipUnless(os.name == 'nt', 'native Windows mapped view without remaining file handles')
    def test_windows_guard_rejects_a_raw_writable_view_after_all_handles_close(self):
        import ctypes
        from ctypes import wintypes
        import msvcrt

        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        mapping_create = kernel.CreateFileMappingW
        mapping_create.argtypes = (wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                  wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR)
        mapping_create.restype = wintypes.HANDLE
        view_create = kernel.MapViewOfFile
        view_create.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                               wintypes.DWORD, ctypes.c_size_t)
        view_create.restype = ctypes.c_void_p
        flush = kernel.FlushViewOfFile
        flush.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
        flush.restype = wintypes.BOOL
        unmap = kernel.UnmapViewOfFile
        unmap.argtypes = (ctypes.c_void_p,)
        unmap.restype = wintypes.BOOL
        close = kernel.CloseHandle
        close.argtypes = (wintypes.HANDLE,)
        close.restype = wintypes.BOOL
        view = None
        try:
            with self.path.open('r+b') as writer:
                mapping = mapping_create(msvcrt.get_osfhandle(writer.fileno()), None, 0x04, 0, 0, None)
                if not mapping:
                    raise ctypes.WinError(ctypes.get_last_error())
                try:
                    view = view_create(mapping, 0x0002, 0, 0, len(self.original))
                    if not view:
                        raise ctypes.WinError(ctypes.get_last_error())
                finally:
                    if not close(mapping):
                        raise ctypes.WinError(ctypes.get_last_error())
            # Both the file handle and file-mapping handle are now closed;
            # only the raw mapped view remains. Prove it can still write.
            changed = b'x' * len(self.original)
            ctypes.memmove(view, changed, len(changed))
            if not flush(view, len(changed)):
                raise ctypes.WinError(ctypes.get_last_error())
            self.assertEqual(self.path.read_bytes(), changed)
            ctypes.memmove(view, self.original, len(self.original))
            if not flush(view, len(self.original)):
                raise ctypes.WinError(ctypes.get_last_error())
            with self.path.open('rb') as reader, self.assertRaisesRegex(
                    ValueError, '^build artifact write exclusion unavailable$'):
                with source.artifact_write_exclusion(reader):
                    self.fail('native artifact guard admitted an existing writable Win32 view')
        finally:
            if view and not unmap(view):
                raise ctypes.WinError(ctypes.get_last_error())

    def test_native_guard_blocks_another_process_through_a_hard_link(self):
        alias = self.path.with_name('published.bin')
        program = '''import ctypes, json, os, sys
from ctypes import wintypes
try:
    if os.name == 'nt':
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        create = kernel.CreateFileW
        create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                           wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
        create.restype = wintypes.HANDLE
        close = kernel.CloseHandle
        close.argtypes = (wintypes.HANDLE,)
        close.restype = wintypes.BOOL
        handle = create(sys.argv[1], 0x40000000, 7, None, 3, 0x80, None)
        if handle in (None, ctypes.c_void_p(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())
        if not close(handle):
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        descriptor = os.open(sys.argv[1], os.O_WRONLY | os.O_NONBLOCK)
        os.close(descriptor)
except OSError as error:
    print(json.dumps({'blocked': True, 'errno': error.errno,
                      'winerror': getattr(error, 'winerror', None)}))
else:
    print(json.dumps({'blocked': False}))
'''
        expectation = (self.assertRaisesRegex(ValueError, '^build artifact write exclusion was lost$')
                       if sys.platform == 'linux' else nullcontext())
        observations = []
        with self.path.open('rb') as reader, expectation:
            with source.artifact_write_exclusion(reader) as check:
                # Publication itself must work with the native guard held.
                os.link(self.path, alias)
                check()
                result = subprocess.run([sys.executable, '-I', '-c', program, str(alias)],
                                        capture_output=True, text=True, timeout=10, check=True)
                observation = json.loads(result.stdout)
                observations.append(observation)
                self.assertTrue(observation['blocked'], result.stdout)
                self.assertEqual(observation['winerror'] if os.name == 'nt' else observation['errno'],
                                 32 if os.name == 'nt' else errno.EAGAIN)
                self.assertEqual(reader.read(), self.original)
                check()
        self.assertEqual(len(observations), 1, 'the independent child must actually attempt its write')
        self.assertIs(observations[0]['blocked'], True)
        self.assertEqual(observations[0]['winerror'] if os.name == 'nt' else observations[0]['errno'],
                         32 if os.name == 'nt' else errno.EAGAIN)
        self.assertEqual(alias.read_bytes(), self.original)
        # The guard is scoped to verification and publication. Downloaded-byte
        # validation remains mandatory after its handle or lease is released.
        alias.write_bytes(b'changed after guard release\n')
        self.assertNotEqual(hashlib.sha256(alias.read_bytes()).digest(),
                            hashlib.sha256(self.original).digest())

    @unittest.skipUnless(sys.platform == 'linux', 'native Linux read lease control')
    def test_lost_lease_rejects_same_length_rewrite_without_reacquisition(self):
        import fcntl

        real_fcntl = fcntl.fcntl
        acquisitions = []

        def observed_fcntl(descriptor, operation, *args):
            if operation == fcntl.F_SETLEASE and args == (fcntl.F_RDLCK,):
                acquisitions.append(True)
            return real_fcntl(descriptor, operation, *args)

        before = self.path.stat()
        with self.path.open('rb') as reader, mock.patch.object(fcntl, 'fcntl', observed_fcntl), \
                self.assertRaisesRegex(ValueError, '^build artifact write exclusion was lost$') as raised:
            with source.artifact_write_exclusion(reader) as check:
                real_fcntl(reader.fileno(), fcntl.F_SETLEASE, fcntl.F_UNLCK)
                self.path.write_bytes(b'x' * len(self.original))
                os.utime(self.path, ns=(before.st_atime_ns, before.st_mtime_ns))
                check()
        self.assertEqual(acquisitions, [True])
        self.assertEqual(self.path.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(self.path.stat().st_size, len(self.original))
        self.assertIsInstance(raised.exception.artifact_write_exclusion_cleanup_error, OSError)
        self.assertNotEqual(self.path.read_bytes(), self.original)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux filesystem lease support refusal')
    def test_unsupported_filesystem_cannot_fall_back_to_timestamp_checks(self):
        import fcntl

        real_fcntl = fcntl.fcntl
        attempted = []

        def unsupported(descriptor, operation, *args):
            if operation == fcntl.F_SETLEASE and args == (fcntl.F_RDLCK,):
                attempted.append(True)
                raise OSError(errno.EOPNOTSUPP, 'controlled unsupported filesystem')
            return real_fcntl(descriptor, operation, *args)

        with self.path.open('rb') as reader, mock.patch.object(fcntl, 'fcntl', unsupported), \
                self.assertRaisesRegex(ValueError, '^build artifact write exclusion unavailable$') as raised:
            with source.artifact_write_exclusion(reader):
                self.fail('unsupported native exclusion must not yield a best-effort verifier')
        self.assertEqual(attempted, [True])
        self.assertEqual(raised.exception.__cause__.errno, errno.EOPNOTSUPP)


class ExportFixturePathTests(unittest.TestCase):
    def test_positive_snapshot_export_runs_with_globs_in_the_configured_temp_path(self):
        with positive_export_temporary_directory() as temporary:
            configured = Path(temporary) / 'configured[1]'
            configured.mkdir()
            environment = dict(os.environ, TMPDIR=str(configured), TEMP=str(configured),
                               TMP=str(configured), PYTHONPATH=str(ROOT / 'tests'))
            result = subprocess.run([
                sys.executable, '-m', 'unittest',
                'test_dependency_snapshot_source.DependencySourceTests.'
                'test_snapshot_export_copies_the_checked_bytes_and_emits_a_separate_binding',
                'test_dependency_snapshot_source.ExportFixturePathTests.'
                'test_glob_safe_working_directory_is_an_independent_fallback',
            ], cwd=ROOT, env=environment, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('Ran 2 tests', result.stderr)

    def test_fixture_preflight_cli_has_no_repository_or_export_side_effects(self):
        with mock.patch.object(source, 'preflight_artifact_write_exclusion') as probe, \
                mock.patch.object(source, 'verify') as verify, \
                mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(source.main(['--preflight-artifact-write-exclusion']), 0)
        probe.assert_called_once_with()
        verify.assert_not_called()
        for extra in (['--project-root', str(ROOT)], ['--build-receipt'],
                      ['--source-kind', 'merge'], ['--write-source-manifest', 'unexpected.json']):
            with self.subTest(extra=extra), \
                    mock.patch.object(source, 'preflight_artifact_write_exclusion') as probe, \
                    self.assertRaisesRegex(ValueError, 'preflight mode accepts no other arguments'):
                source.main(['--preflight-artifact-write-exclusion', *extra])
            probe.assert_not_called()

    def test_glob_safe_working_directory_is_an_independent_fallback(self):
        with positive_export_temporary_directory() as temporary:
            base = Path(temporary).resolve()
            configured, working = base / 'configured[1]', base / 'working'
            configured.mkdir()
            working.mkdir()
            allocate = tempfile.TemporaryDirectory
            attempts = []
            def selective(*args, **kwargs):
                parent = Path(kwargs['dir'])
                attempts.append(parent)
                if parent != working:
                    raise PermissionError(errno.EACCES, 'controlled ancestor refusal')
                return allocate(*args, **kwargs)
            with mock.patch.object(tempfile, 'gettempdir', return_value=str(configured)), \
                    mock.patch.object(Path, 'cwd', return_value=working), \
                    mock.patch.object(tempfile, 'TemporaryDirectory', side_effect=selective), \
                    positive_export_temporary_directory() as selected:
                self.assertEqual(Path(selected).parent, working)
            self.assertEqual(attempts[-1], working)
            self.assertNotIn(working, configured.parents)

    def test_unwritable_safe_ancestors_fail_without_skipping_the_control(self):
        with tempfile.TemporaryDirectory() as temporary:
            configured = Path(temporary) / 'configured[1]'
            configured.mkdir()
            denied = PermissionError(errno.EACCES, 'controlled fixture directory refusal')
            with mock.patch.object(tempfile, 'gettempdir', return_value=str(configured)), \
                    mock.patch.object(tempfile, 'TemporaryDirectory', side_effect=denied) as create, \
                    self.assertRaisesRegex(OSError, 'writable glob-safe temporary directory'):
                positive_export_temporary_directory()
            self.assertGreater(create.call_count, 0)
            self.assertTrue(all(not any(character in str(call.kwargs['dir']) for character in '[]*?')
                                for call in create.call_args_list))


class DependencySourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = positive_export_temporary_directory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'checkout'
        self.root.mkdir()
        # Windows temporary paths can use short names. The verifier resolves
        # its root, so directory-injection controls must use that same path.
        self.root = self.root.resolve()
        self.metadata = Path(self.temporary.name) / 'metadata'
        self.metadata.mkdir()
        configured_git = os.environ.get('LOCAL_VALIDATION_GIT') or shutil.which('git')
        if not configured_git or not Path(configured_git).is_absolute():
            raise RuntimeError('local verification fixtures require an absolute external Git executable')
        self.git_executable = Path(configured_git).resolve(strict=True)
        if (not self.git_executable.is_file() or not os.access(self.git_executable, os.X_OK) or
                ROOT == self.git_executable or ROOT in self.git_executable.parents or
                self.root == self.git_executable or self.root in self.git_executable.parents):
            raise RuntimeError('local verification fixtures require Git outside the project checkout')
        self.env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        self.env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME='Fixture', GIT_AUTHOR_EMAIL='fixture@example.invalid',
                        GIT_COMMITTER_NAME='Fixture', GIT_COMMITTER_EMAIL='fixture@example.invalid',
                        LOCAL_VALIDATION_GIT=str(self.git_executable), GITHUB_ACTIONS='false')
        self.git('init', '--quiet')
        (self.root / 'base.txt').write_text('base\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'base')
        self.base = self.git('rev-parse', 'HEAD')
        (self.root / 'product.txt').write_text('pinned product\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'product head')
        self.head = self.git('rev-parse', 'HEAD')
        self.event = {'repository': {'full_name': REPOSITORY}, 'number': 13, 'pull_request': {'number': 13,
            'head': {'sha': self.head},
            'base': {'repo': {'full_name': REPOSITORY}}}}
        self.env.update(GITHUB_EVENT_NAME='pull_request', GITHUB_REPOSITORY=REPOSITORY,
                        GITHUB_REF='refs/pull/13/merge', GITHUB_SHA='a' * 40)
        self.snapshot = {'sha': self.head, 'ref': self.env['GITHUB_REF'],
                         'manifests': {'fixture': {'resolved': {'fixture': {
                             'package_url': 'pkg:maven/example/fixture@1.0'}}}}}

    def git(self, *args):
        return subprocess.run([str(self.git_executable), '-C', str(self.root), *args], env=self.env,
            check=True, capture_output=True, text=True).stdout.strip()

    def assert_retained_staging(self, directory, exported=None, expected=None):
        staged = list(directory.glob('.selected-artifact-*.tmp'))
        self.assertEqual(len(staged), 1)
        self.assertTrue(staged[0].is_file())
        if exported is not None:
            self.assertEqual(exported['staging_cleanup_error'], 'ArtifactCleanupUnconfirmed')
            self.assertEqual(exported['retained_staging_file'], staged[0].name)
        if expected is not None:
            self.assertEqual(staged[0].read_bytes(), expected)
        return staged[0]

    @contextmanager
    def installed_runner_git(self, enabled=True):
        """Map only the fixed runner installation to this fixture's real Git.

        A local host can support an explicit override without having the hosted
        installation layout. This mapping does not alter PATH or resolve a
        checkout decoy; every subprocess still uses the real external Git.
        """
        fixed = (Path(self.env.get('ProgramFiles') or self.env.get('PROGRAMFILES', '')) / 'Git/bin/git.exe'
                 if os.name == 'nt' else Path('/usr/bin/git'))
        real_resolve = Path.resolve
        selected = []

        def resolve(path, *args, **kwargs):
            if str(path) == str(fixed):
                selected.append(str(path))
                return self.git_executable
            return real_resolve(path, *args, **kwargs)

        if enabled:
            with mock.patch.object(Path, 'resolve', resolve):
                yield selected
        else:
            yield selected

    def merge_fixture(self, *, different):
        self.git('checkout', '--quiet', '-b', 'integration-base', self.base)
        if different:
            (self.root / 'base-only.txt').write_text('base integration change\n')
            self.git('add', '.')
            self.git('commit', '--quiet', '-m', 'independent base change')
        self.event['pull_request']['base']['sha'] = self.git('rev-parse', 'HEAD')
        self.git('merge', '--quiet', '--no-ff', self.head, '-m', 'event merge commit')
        merge = self.git('rev-parse', 'HEAD')
        self.event['pull_request']['merge_commit_sha'] = merge
        self.env.update(GITHUB_SHA=merge, EXACT_HEAD_BUILD_RESULT='success')
        return merge

    def build_receipt_fixture(self, entries):
        identity = 'b' * 32
        state = self.root / '.local-validation'
        directory = state / 'validated' / identity
        payload = {'files/libs/test.jar': b'validated jar\n',
                   'files/reports/verification/mixin-target.txt': b'positive mixin target\n',
                   'files/reports/verification/mod-jar.txt': b'positive mod jar\n'}
        for relative, data in payload.items():
            path = directory / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        files = {entry['path']: entry['checkout_sha256'] for entry in entries}
        modes = {entry['path']: bool((self.root / entry['path']).stat().st_mode & 0o111) for entry in entries}
        digest = hashlib.sha256(json.dumps({'files': files, 'executable': modes}, sort_keys=True,
                                          separators=(',', ':')).encode()).hexdigest()
        recorded = {'files_sha256': files, 'executable': modes, 'manifest_sha256': digest}
        receipt = {'schema': 2, 'attempt_id': identity, 'status': 'local-code-validation-passed',
                   'source': recorded, 'files_sha256': {path: hashlib.sha256(data).hexdigest()
                                                      for path, data in payload.items()},
                   'required_positive_reports': {Path(path).name: hashlib.sha256(data).hexdigest()
                                                 for path, data in payload.items() if path.endswith('.txt')},
                   'security_or_game_acceptance': False, 'release_authorized': False}
        receipt_path = directory / 'receipt.json'
        receipt_path.write_text(json.dumps(receipt), encoding='utf-8')
        attempt = {'id': identity, 'validate': True, 'status': 'validated',
                   'source_manifest_sha256': digest}
        (state / 'latest-attempt.json').write_text(json.dumps(attempt), encoding='utf-8')
        return receipt_path, receipt, attempt

    def source_cli(self, *arguments, actions_output=True):
        event_path = self.metadata / 'event.json'
        event_path.write_text(json.dumps(self.event), encoding='utf-8')
        environment = {**self.env, 'GITHUB_EVENT_PATH': str(event_path)}
        environment.pop('GITHUB_OUTPUT', None)
        if actions_output:
            environment['GITHUB_OUTPUT'] = str(self.metadata / 'github-output')
        return subprocess.run([sys.executable, str(ROOT / 'scripts/verify_dependency_snapshot_source.py'),
                               '--project-root', str(self.root), *map(str, arguments)],
                              env=environment,
                              capture_output=True, text=True, check=False)

    def test_exact_build_baseline_precedes_work_and_receipt_must_match_that_source(self):
        manifest = self.metadata / 'build-source.json'
        before = self.source_cli('--write-source-manifest', manifest)
        self.assertEqual(before.returncode, 0, before.stderr)
        entries = json.loads(manifest.read_text())['files']
        path, receipt, attempt = self.build_receipt_fixture(entries)
        command = ('--source-manifest', manifest, '--build-receipt')
        accepted = self.source_cli(*command)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertEqual(json.loads(accepted.stdout)['build_validation']['attempt_id'], attempt['id'])
        # A persisted Gradle edit cannot become a later accepted capture merely
        # because HEAD and the index retain their original identities.
        self.git('update-index', '--assume-unchanged', 'product.txt')
        (self.root / 'product.txt').write_text('changed by earlier Gradle execution\n')
        self.assertEqual(self.git('diff', '--', 'product.txt'), '')
        changed = self.source_cli(*command)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn('bytes differ from event commit', changed.stderr)
        (self.root / 'product.txt').write_text('pinned product\n')
        receipt['source']['files_sha256']['product.txt'] = 'f' * 64
        path.write_text(json.dumps(receipt), encoding='utf-8')
        restored = self.source_cli(*command)
        self.assertNotEqual(restored.returncode, 0)
        self.assertIn('receipt source differs', restored.stderr)

    def test_build_receipt_uses_own_committed_attempt_even_with_stale_running_journal(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, receipt, attempt = self.build_receipt_fixture(entries)
        latest = self.root / '.local-validation/latest-attempt.json'
        attempt['status'] = 'running'
        latest.write_text(json.dumps(attempt), encoding='utf-8')
        self.assertEqual(source.verify_build_receipt(self.root, entries)['attempt_id'], attempt['id'])
        for active in ({'completion_relative': 'unproved'}, {}, None, False, '', []):
            attempt['active_step'] = active
            latest.write_text(json.dumps(attempt), encoding='utf-8')
            with self.subTest(active=active), self.assertRaisesRegex(ValueError, 'did not finish complete validation'):
                source.verify_build_receipt(self.root, entries)
        attempt.pop('active_step')
        attempt['id'] = 'c' * 32
        latest.write_text(json.dumps(attempt), encoding='utf-8')
        with self.assertRaises(OSError):
            source.verify_build_receipt(self.root, entries)

    def test_report_export_binds_the_same_receipt_attempt_and_jar(self):
        manifest = self.metadata / 'build-source.json'
        self.assertEqual(self.source_cli('--write-source-manifest', manifest).returncode, 0)
        entries = json.loads(manifest.read_text())['files']
        path, receipt, attempt = self.build_receipt_fixture(entries)
        other = self.root / '.local-validation/validated' / ('c' * 32) / 'files/reports/verification'
        other.mkdir(parents=True)
        (other / 'mixin-target.txt').write_bytes(b'unrelated attempt')
        ordinary = self.root / 'build/reports/verification'
        ordinary.mkdir(parents=True)
        (ordinary / 'mixin-target.txt').write_bytes(b'ordinary build')
        target = self.metadata / 'selected-artifact.jar'
        result = self.source_cli('--source-manifest', manifest, '--build-receipt',
                                 '--build-artifact', target, '--build-report-dir', self.metadata)
        self.assertEqual(result.returncode, 0, result.stderr)
        checked = json.loads(result.stdout)['build_validation']
        self.assertEqual(checked['attempt_id'], attempt['id'])
        self.assertEqual(checked['receipt_sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(checked['jar_sha256'], receipt['files_sha256']['files/libs/test.jar'])
        for name in source.BUILD_REPORT_NAMES:
            expected = path.parent / 'files/reports/verification' / name
            exported = self.metadata / name
            self.assertEqual(exported.read_bytes(), expected.read_bytes())
            self.assertEqual(checked['report_exports'][name]['sha256'],
                             receipt['required_positive_reports'][name])
        self.assertEqual((self.metadata / 'github-output').read_text().splitlines(), [
            'jar=' + str(target.resolve()),
            'report_mixin=' + str((self.metadata / 'mixin-target.txt').resolve()),
            'report_mod=' + str((self.metadata / 'mod-jar.txt').resolve()),
            'report_attempt=' + attempt['id'],
            'report_receipt_sha256=' + hashlib.sha256(path.read_bytes()).hexdigest()])

    def test_report_export_refuses_missing_or_changed_report_without_authorizing_upload(self):
        manifest = self.metadata / 'build-source.json'
        self.assertEqual(self.source_cli('--write-source-manifest', manifest).returncode, 0)
        entries = json.loads(manifest.read_text())['files']
        target = self.metadata / 'selected-artifact.jar'
        for mode in ('missing', 'changed'):
            with self.subTest(mode=mode):
                path, _, _ = self.build_receipt_fixture(entries)
                report = path.parent / 'files/reports/verification/mod-jar.txt'
                if mode == 'missing':
                    report.unlink()
                else:
                    report.write_bytes(b'changed report')
                result = self.source_cli('--source-manifest', manifest, '--build-receipt',
                                         '--build-artifact', target, '--build-report-dir', self.metadata)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.metadata / 'github-output').read_text(), '')
                self.assertFalse(target.exists())
                self.assertFalse((self.metadata / 'mixin-target.txt').exists())
                self.assertFalse((self.metadata / 'mod-jar.txt').exists())

    def test_report_export_retains_checked_receipt_when_journal_changes(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, receipt, attempt = self.build_receipt_fixture(entries)
        original_digest = hashlib.sha256(path.read_bytes()).hexdigest()
        jar = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        reports = {name: source.artifact_destination(self.root, self.metadata / name, report_name=name)
                   for name in source.BUILD_REPORT_NAMES}
        export = source.export_verified_artifact
        def change_journal(destination, stream, digest, observed, **kwargs):
            result = export(destination, stream, digest, observed, **kwargs)
            if not kwargs:
                attempt['id'] = 'c' * 32
                (self.root / '.local-validation/latest-attempt.json').write_text(json.dumps(attempt))
                path.write_text('{}')
            return result
        with mock.patch.object(source, 'export_verified_artifact', side_effect=change_journal):
            checked = source.verify_build_receipt(self.root, entries, artifact=jar, report_artifacts=reports)
        self.assertEqual(checked['attempt_id'], 'b' * 32)
        self.assertEqual(checked['receipt_sha256'], original_digest)
        for name in source.BUILD_REPORT_NAMES:
            self.assertEqual(checked['report_exports'][name]['sha256'], receipt['required_positive_reports'][name])

    def test_report_export_rejects_mutation_after_receipt_verification(self):
        manifest = self.metadata / 'build-source.json'
        self.assertEqual(self.source_cli('--write-source-manifest', manifest).returncode, 0)
        entries = json.loads(manifest.read_text())['files']
        path, _, _ = self.build_receipt_fixture(entries)
        target = self.metadata / 'selected-artifact.jar'
        output = self.metadata / 'github-output'
        output.write_text('preserved=old\n', encoding='utf-8')
        environment = {**self.env, 'GITHUB_EVENT_PATH': str(self.metadata / 'event.json'),
                       'GITHUB_OUTPUT': str(output)}
        export = source.export_verified_artifact
        def change_report(destination, stream, digest, observed, **kwargs):
            if kwargs.get('report_name') == 'mixin-target.txt':
                (path.parent / 'files/reports/verification/mixin-target.txt').write_bytes(b'changed')
            return export(destination, stream, digest, observed, **kwargs)
        printed = io.StringIO()
        with mock.patch.object(source, 'export_verified_artifact', side_effect=change_report), \
                mock.patch.dict(os.environ, environment, clear=True), redirect_stdout(printed), \
                self.assertRaisesRegex(ValueError, 'changed before export'):
            source.main(['--project-root', str(self.root), '--source-manifest', str(manifest),
                         '--build-receipt', '--build-artifact', str(target),
                         '--build-report-dir', str(self.metadata)])
        self.assertEqual(output.read_text(encoding='utf-8'), 'preserved=old\n')
        self.assertEqual(printed.getvalue(), '')
        self.assertFalse((self.metadata / 'mixin-target.txt').exists())
        self.assertFalse((self.metadata / 'mod-jar.txt').exists())

    def test_report_export_requires_the_jar_role(self):
        result = self.source_cli('--build-report-dir', self.metadata)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('requires the same verified JAR export', result.stderr)

    @unittest.skipIf(os.name == 'nt', 'POSIX executable mode control')
    def test_receipt_flags_are_bound_to_the_same_inventory_observation(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        (self.root / 'product.txt').chmod(0o755)
        # Simulate a producer capturing modes after the independent boundary.
        self.build_receipt_fixture(entries)
        with self.assertRaisesRegex(ValueError, 'receipt source differs'):
            source.verify_build_receipt(self.root, entries)
        (self.root / 'product.txt').chmod(0o644)
        self.build_receipt_fixture(entries)
        source.verify_build_receipt(self.root, entries)

    def test_positive_reports_must_be_verified_members_of_the_payload(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, original, _ = self.build_receipt_fixture(entries)
        for name in ('mixin-target.txt', 'mod-jar.txt'):
            receipt = deepcopy(original)
            del receipt['files_sha256']['files/reports/verification/' + name]
            receipt['required_positive_reports'][name] = None
            path.write_text(json.dumps(receipt), encoding='utf-8')
            with self.subTest(report=name), self.assertRaisesRegex(ValueError, 'lacks positive reports'):
                source.verify_build_receipt(self.root, entries)
        path.write_text(json.dumps(original), encoding='utf-8')
        source.verify_build_receipt(self.root, entries)

    def test_positive_reports_reject_receipt_bound_whitespace(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        for name in ('mixin-target.txt', 'mod-jar.txt'):
            for data in (b'', b' \r\n\t\v\f', b' ' * (1024 * 1024) + b'\n', b' positive report \n'):
                with self.subTest(report=name, size=len(data)):
                    path, receipt, _ = self.build_receipt_fixture(entries)
                    relative = 'files/reports/verification/' + name
                    (path.parent / relative).write_bytes(data)
                    digest = hashlib.sha256(data).hexdigest()
                    receipt['files_sha256'][relative] = digest
                    receipt['required_positive_reports'][name] = digest
                    path.write_text(json.dumps(receipt), encoding='utf-8')
                    if data.strip():
                        source.verify_build_receipt(self.root, entries)
                    else:
                        with self.assertRaisesRegex(ValueError, 'lacks positive reports'):
                            source.verify_build_receipt(self.root, entries)

    def test_report_nonblank_rule_uses_the_hashed_stream_before_later_path_replacement(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, receipt, _ = self.build_receipt_fixture(entries)
        relative = 'files/reports/verification/mod-jar.txt'
        report = path.parent / relative
        report.write_bytes(b'')
        digest = hashlib.sha256(b'').hexdigest()
        receipt['files_sha256'][relative] = digest
        receipt['required_positive_reports']['mod-jar.txt'] = digest
        path.write_text(json.dumps(receipt), encoding='utf-8')
        real_open = Path.open
        replaced = []

        class ReplaceAfterRead:
            def __init__(self, stream):
                self.stream = stream

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

            def fileno(self):
                return self.stream.fileno()

            def read(self, size):
                return self.stream.read(size)

            def close(self):
                if not self.stream.closed:
                    self.stream.close()
                    with real_open(report, 'wb') as writer:
                        writer.write(b'later positive report')
                    replaced.append(True)

        def open_payload(file, *args, **kwargs):
            stream = real_open(file, *args, **kwargs)
            return ReplaceAfterRead(stream) if file == report and args == ('rb',) else stream

        with mock.patch.object(Path, 'open', open_payload), self.assertRaisesRegex(ValueError, 'lacks positive reports'):
            source.verify_build_receipt(self.root, entries)
        self.assertEqual(replaced, [True])
        self.assertEqual(report.read_bytes(), b'later positive report')

    def test_receipt_jar_matching_uses_the_native_producer_glob(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, receipt, _ = self.build_receipt_fixture(entries)
        original = path.parent / 'files/libs/test.jar'
        original.rename(original.with_suffix('.JAR'))
        receipt['files_sha256']['files/libs/test.JAR'] = receipt['files_sha256'].pop('files/libs/test.jar')
        path.write_text(json.dumps(receipt), encoding='utf-8')
        physical = list((path.parent / 'files/libs').glob('*.jar'))
        if physical:
            self.assertEqual(source.verify_build_receipt(self.root, entries)['jar'], 'files/libs/test.JAR')
        else:
            with self.assertRaisesRegex(ValueError, 'exactly one JAR'):
                source.verify_build_receipt(self.root, entries)

    def test_receipt_jar_key_must_match_the_exact_native_glob_spelling(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, receipt, _ = self.build_receipt_fixture(entries)
        alternate = 'files/LIBS/test.jar'
        different = path.parent / alternate
        different.parent.mkdir(exist_ok=True)
        different.write_bytes(b'payload named only by the mismatched receipt key\n')
        receipt['files_sha256'].pop('files/libs/test.jar')
        receipt['files_sha256'][alternate] = hashlib.sha256(different.read_bytes()).hexdigest()
        path.write_text(json.dumps(receipt), encoding='utf-8')
        physical = list((path.parent / 'files/libs').glob('*.jar'))
        self.assertEqual([file.relative_to(path.parent).as_posix() for file in physical], ['files/libs/test.jar'])
        # Windows Path equality folds case even when the directory supports
        # case-sensitive names. Model that comparison on the real local files
        # so the same negative control is also exercised by POSIX runners.
        concrete = type(self.root)
        real_equal = concrete.__eq__

        def windows_equal(left, right):
            if isinstance(right, Path):
                return str(left).casefold() == str(right).casefold()
            return real_equal(left, right)

        with mock.patch.object(concrete, '__eq__', windows_equal):
            self.assertEqual(different, physical[0])
            with self.assertRaisesRegex(ValueError, 'exactly one JAR'):
                source.verify_build_receipt(self.root, entries)

    def test_receipt_rejects_an_unlisted_second_physical_jar(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, _, _ = self.build_receipt_fixture(entries)
        extra = path.parent / 'files/libs/unlisted.jar'
        extra.write_bytes(b'unlisted payload')
        with self.assertRaisesRegex(ValueError, 'exactly one JAR'):
            source.verify_build_receipt(self.root, entries)
        extra.unlink()
        source.verify_build_receipt(self.root, entries)

    def test_build_artifact_cli_exports_the_same_verified_receipt_jar(self):
        manifest = self.metadata / 'build-source.json'
        before = self.source_cli('--write-source-manifest', manifest)
        self.assertEqual(before.returncode, 0, before.stderr)
        entries = json.loads(manifest.read_text())['files']
        path, receipt, attempt = self.build_receipt_fixture(entries)
        original = path.parent / 'files/libs/test.jar'
        data = original.read_bytes()
        target = self.metadata / 'selected-artifact.jar'
        after = self.source_cli('--source-manifest', manifest, '--build-receipt', '--build-artifact', target)
        self.assertEqual(after.returncode, 0, after.stderr)
        self.assertEqual(len(after.stdout.splitlines()), 1)
        checked = json.loads(after.stdout)['build_validation']
        self.assertEqual(checked['attempt_id'], attempt['id'])
        self.assertEqual(checked['receipt_sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(checked['jar'], 'files/libs/test.jar')
        staged = self.assert_retained_staging(self.metadata, checked['artifact_export'], data)
        self.assertEqual(checked['artifact_export'], {'file': 'selected-artifact.jar',
                         'sha256': receipt['files_sha256']['files/libs/test.jar'], 'bytes': len(data),
                         'staging_cleanup_error': 'ArtifactCleanupUnconfirmed',
                         'retained_staging_file': staged.name})
        self.assertEqual(target.read_bytes(), data)
        self.assertEqual((self.metadata / 'github-output').read_text(), 'jar=' + str(target.resolve()) + '\n')
        self.assertTrue(staged.samefile(target))
        original.write_bytes(b'changed after export\n')
        self.assertEqual(target.read_bytes(), data, 'the export must copy, not hard-link the checkout JAR')

    def test_build_artifact_export_requires_receipt_verification_and_all_payload_checks(self):
        target = self.metadata / 'selected-artifact.jar'
        missing_role = self.source_cli('--build-artifact', target)
        self.assertNotEqual(missing_role.returncode, 0)
        self.assertIn('requires complete build receipt verification', missing_role.stderr)
        manifest = self.metadata / 'build-source.json'
        self.assertEqual(self.source_cli('--write-source-manifest', manifest).returncode, 0)
        entries = json.loads(manifest.read_text())['files']
        path, _, _ = self.build_receipt_fixture(entries)
        (path.parent / 'files/reports/verification/mod-jar.txt').write_bytes(b'changed report')
        rejected = self.source_cli('--source-manifest', manifest, '--build-receipt', '--build-artifact', target)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn('committed build payload changed', rejected.stderr)
        self.assertEqual(rejected.stdout, '')
        self.assertFalse(target.exists())
        self.assertEqual((self.metadata / 'github-output').read_text(), '', 'a rejected receipt must emit no artifact path')
        self.assertEqual(list(self.metadata.glob('.selected-artifact-*.tmp')), [])

    def test_standalone_export_needs_no_actions_output_and_ci_checks_it_before_publication(self):
        manifest = self.metadata / 'build-source.json'
        self.assertEqual(self.source_cli('--write-source-manifest', manifest).returncode, 0)
        self.build_receipt_fixture(json.loads(manifest.read_text())['files'])
        target = self.metadata / 'selected-artifact.jar'
        command = ('--source-manifest', manifest, '--build-receipt', '--build-artifact', target)
        with mock.patch.dict(self.env, {'GITHUB_ACTIONS': 'true'}):
            missing = self.source_cli(*command, actions_output=False)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('GITHUB_OUTPUT is required', missing.stderr)
        self.assertFalse(target.exists())
        output = self.metadata / 'github-output'
        output.mkdir()
        unavailable = self.source_cli(*command)
        self.assertNotEqual(unavailable.returncode, 0)
        self.assertFalse(target.exists())
        output.rmdir()
        standalone = self.source_cli(*command, actions_output=False)
        self.assertEqual(standalone.returncode, 0, standalone.stderr)
        self.assertEqual(json.loads(standalone.stdout)['build_validation']['artifact_export']['sha256'],
                         hashlib.sha256(target.read_bytes()).hexdigest())
        self.assertFalse(output.exists())

    def test_build_artifact_destination_refuses_unsafe_or_existing_paths_before_source_reads(self):
        selected = self.metadata / 'selected-artifact.jar'
        regular = self.metadata / 'regular'
        regular.write_bytes(b'preserved parent file')
        existing_directory = self.metadata / 'existing'
        existing_directory.mkdir()
        (existing_directory / selected.name).mkdir()
        cases = [
            ('relative', Path('selected-artifact.jar')),
            ('wrong basename', self.metadata / 'other.jar'),
            ('checkout', self.root / selected.name),
            ('missing parent', self.metadata / 'missing' / selected.name),
            ('non-directory parent', regular / selected.name),
            ('existing directory', existing_directory / selected.name),
        ]
        selected.write_bytes(b'preserved artifact')
        cases.append(('existing file', selected))
        for label, path in cases:
            with self.subTest(path=label), mock.patch.object(source, 'read_json') as read, \
                    self.assertRaises((ValueError, OSError)):
                try:
                    source.main(['--project-root', str(self.root), '--source-manifest', str(self.metadata / 'unused'),
                                 '--build-receipt', '--build-artifact', str(path)])
                finally:
                    read.assert_not_called()
        self.assertEqual(selected.read_bytes(), b'preserved artifact')
        self.assertEqual(regular.read_bytes(), b'preserved parent file')

    def test_artifact_destination_rejects_traversal_and_newline_without_other_refusals(self):
        unused = self.metadata / 'unused'
        unused.mkdir()
        newline = self.metadata / 'line\nbreak'
        if os.name != 'nt':
            newline.mkdir()
        cases = (unused / '..' / 'unused' / 'selected-artifact.jar',
                 newline / 'selected-artifact.jar')
        for path in cases:
            with self.subTest(path=str(path)), self.assertRaisesRegex(
                    ValueError, '^build artifact requires an absolute selected-artifact.jar destination$'):
                source.artifact_destination(self.root, path)
        self.assertEqual(list(unused.iterdir()), [])

    def test_build_artifact_destination_rejects_symlinks_or_junctions(self):
        real = self.metadata / 'real'
        real.mkdir()
        alias = self.metadata / 'alias'
        if os.name == 'nt':
            result = subprocess.run(['cmd', '/d', '/c', 'mklink', '/J', str(alias), str(real)],
                                    capture_output=True, text=True, check=False)
            if result.returncode != 0:
                self.skipTest('creating the native directory junction is unavailable')
            self.addCleanup(alias.rmdir)
        else:
            alias.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'real directories'):
            source.artifact_destination(self.root, alias / 'selected-artifact.jar')
        if os.name != 'nt':
            target = real / 'selected-artifact.jar'
            target.symlink_to(self.metadata / 'missing.jar')
            with self.assertRaisesRegex(ValueError, 'already exists'):
                source.artifact_destination(self.root, target)

    def test_build_artifact_export_does_not_reselect_changed_latest_attempt_or_receipt(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, receipt, attempt = self.build_receipt_fixture(entries)
        original_receipt = path.read_bytes()
        original_jar = (path.parent / 'files/libs/test.jar').read_bytes()
        target = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        export = source.export_verified_artifact

        def replace_selection(destination, stream, digest, observed):
            replacement = path.parent.parent / ('c' * 32)
            shutil.copytree(path.parent, replacement)
            replacement_jar = b'later independently selected jar\n'
            (replacement / 'files/libs/test.jar').write_bytes(replacement_jar)
            newer = deepcopy(receipt)
            newer['attempt_id'] = replacement.name
            newer['files_sha256']['files/libs/test.jar'] = hashlib.sha256(replacement_jar).hexdigest()
            (replacement / 'receipt.json').write_text(json.dumps(newer), encoding='utf-8')
            (self.root / '.local-validation/latest-attempt.json').write_text(
                json.dumps(dict(attempt, id=replacement.name)), encoding='utf-8')
            # Both files read by the former selector now name a different
            # valid attempt. The retained descriptor and parsed receipt must
            # still determine this invocation's exported bytes and identity.
            path.write_text(json.dumps(newer), encoding='utf-8')
            return export(destination, stream, digest, observed)

        with mock.patch.object(source, 'export_verified_artifact', side_effect=replace_selection):
            result = source.verify_build_receipt(self.root, entries, artifact=target)
        self.assertEqual(result['attempt_id'], attempt['id'])
        self.assertEqual(result['receipt_sha256'], hashlib.sha256(original_receipt).hexdigest())
        self.assertEqual(result['artifact_export']['sha256'], hashlib.sha256(original_jar).hexdigest())
        self.assertEqual(target['path'].read_bytes(), original_jar)
        self.assertNotEqual(result['receipt_sha256'], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_build_artifact_export_refuses_selected_jar_changes_after_verification(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        export = source.export_verified_artifact
        for replacement in (False, True):
            with self.subTest(replace_inode=replacement):
                path, _, _ = self.build_receipt_fixture(entries)
                jar = path.parent / 'files/libs/test.jar'
                output_directory = self.metadata / ('replace' if replacement else 'rewrite')
                output_directory.mkdir()
                target = source.artifact_destination(self.root, output_directory / 'selected-artifact.jar')
                entered_export = []
                replacement_blocked = []

                def change_jar(destination, stream, digest, observed):
                    if replacement:
                        changed = jar.with_suffix('.new')
                        changed.write_bytes(b'new selected jar\n')
                        try:
                            os.replace(changed, jar)
                        except PermissionError:
                            if os.name != 'nt':
                                raise
                            replacement_blocked.append(True)
                    else:
                        jar.write_bytes(b'changed selected jar\n')
                    entered_export.append(True)
                    return export(destination, stream, digest, observed)

                with mock.patch.object(source, 'export_verified_artifact', side_effect=change_jar):
                    try:
                        source.verify_build_receipt(self.root, entries, artifact=target)
                    except ValueError as error:
                        self.assertFalse(replacement_blocked)
                        self.assertIn('verified build JAR changed', str(error))
                        self.assertFalse(target['path'].exists())
                    else:
                        self.assertTrue(replacement and os.name == 'nt')
                        self.assertEqual(replacement_blocked, [True])
                        self.assertEqual(target['path'].read_bytes(), b'validated jar\n')
                self.assertEqual(entered_export, [True], 'a failed mutation must not satisfy export rejection')
                if replacement_blocked:
                    self.assert_retained_staging(output_directory, expected=b'validated jar\n')
                else:
                    self.assertEqual(list(output_directory.glob('.selected-artifact-*.tmp')), [])

    def test_build_artifact_export_refuses_mutation_during_actual_copy(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        export = source.export_verified_artifact
        for position in (0, 2 * 1024 * 1024):
            with self.subTest(changed_offset=position):
                path, receipt, _ = self.build_receipt_fixture(entries)
                jar = path.parent / 'files/libs/test.jar'
                data = b'a' * (2 * 1024 * 1024 + 256)
                jar.write_bytes(data)
                receipt['files_sha256']['files/libs/test.jar'] = hashlib.sha256(data).hexdigest()
                path.write_text(json.dumps(receipt), encoding='utf-8')
                output_directory = self.metadata / str(position)
                output_directory.mkdir()
                target = source.artifact_destination(self.root, output_directory / 'selected-artifact.jar')

                class MutatingReader:
                    def __init__(self, stream):
                        self.stream = stream
                        self.changed = False

                    def fileno(self):
                        return self.stream.fileno()

                    def seek(self, offset):
                        return self.stream.seek(offset)

                    def read(self, size):
                        chunk = self.stream.read(size)
                        if chunk and not self.changed:
                            self.changed = True
                            with jar.open('r+b') as writer:
                                writer.seek(position)
                                writer.write(b'changed during copy')
                                writer.flush()
                                os.fsync(writer.fileno())
                        return chunk

                def mutate_copy(destination, stream, digest, observed):
                    return export(destination, MutatingReader(stream), digest, observed)

                with mock.patch.object(source, 'export_verified_artifact', side_effect=mutate_copy), \
                        self.assertRaisesRegex(ValueError, 'changed during export'):
                    source.verify_build_receipt(self.root, entries, artifact=target)
                self.assertFalse(target['path'].exists())
                self.assert_retained_staging(output_directory)

    def test_build_artifact_publication_is_atomic_and_does_not_replace_a_competing_file(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, _, _ = self.build_receipt_fixture(entries)
        data = (path.parent / 'files/libs/test.jar').read_bytes()
        link = source.link_verified_artifact
        for competing in (False, True):
            with self.subTest(competing_output=competing):
                output_directory = self.metadata / ('competing' if competing else 'alone')
                output_directory.mkdir()
                target = source.artifact_destination(self.root, output_directory / 'selected-artifact.jar')

                def publish(reader, staged, destination):
                    self.assertFalse(destination.exists(), 'partial output must not be published')
                    self.assertEqual(Path(staged).read_bytes(), data)
                    if competing:
                        destination.write_bytes(b'preserve competing file')
                    return link(reader, staged, destination)

                with mock.patch.object(source, 'link_verified_artifact', side_effect=publish):
                    if competing:
                        with self.assertRaises(FileExistsError):
                            source.verify_build_receipt(self.root, entries, artifact=target)
                    else:
                        source.verify_build_receipt(self.root, entries, artifact=target)
                self.assertEqual(target['path'].read_bytes(), b'preserve competing file' if competing else data)
                self.assert_retained_staging(output_directory, expected=data)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux descriptor-bound publication')
    def test_linux_artifact_link_uses_the_verified_descriptor(self):
        with tempfile.TemporaryDirectory() as temporary:
            staged = Path(temporary) / 'verified.bin'
            target = staged.with_name('published.bin')
            staged.write_bytes(b'verified sample')
            with staged.open('rb') as reader:
                source.link_verified_artifact(reader, staged, target)
                self.assertEqual(target.stat().st_ino, os.fstat(reader.fileno()).st_ino)
                self.assertEqual(target.read_bytes(), b'verified sample')
                with mock.patch.object(os, 'link') as link:
                    source.link_verified_artifact(reader, staged, target)
                descriptor = reader.fileno()
                link.assert_called_once_with(f'/proc/self/fd/{descriptor}', target,
                                             src_dir_fd=descriptor, follow_symlinks=True)

    def test_export_rejects_staging_name_substitution_at_the_link_boundary(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, _, _ = self.build_receipt_fixture(entries)
        expected = (path.parent / 'files/libs/test.jar').read_bytes()
        target = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        real_link, substituted, blocked = source.link_verified_artifact, [], []

        def substitute(reader, staged, destination):
            replacement = Path(staged).with_suffix('.replacement')
            replacement.write_bytes(b'a different file reached the staging name\n')
            try:
                os.replace(replacement, staged)
            except PermissionError:
                if os.name != 'nt':
                    raise
                blocked.append(True)
                replacement.unlink()
            else:
                substituted.append(True)
            return real_link(reader, staged, destination)

        with mock.patch.object(source, 'link_verified_artifact', side_effect=substitute):
            try:
                result = source.verify_build_receipt(self.root, entries, artifact=target)
            except FileNotFoundError as error:
                self.assertEqual(substituted, [True], 'a failed mutation must not count as export rejection')
                self.assertFalse(blocked)
                self.assertIsInstance(error.cleanup_error, source.ArtifactCleanupUnconfirmed)
                self.assertEqual(error.artifact_cleanup_unconfirmed['status'], 'unconfirmed')
                self.assertFalse(target['path'].exists())
                retained = list(self.metadata.glob('.selected-artifact-*.tmp'))
                self.assertEqual(len(retained), 1)
                self.assertEqual(retained[0].read_bytes(), b'a different file reached the staging name\n')
                return
            else:
                self.assertEqual(blocked, [True])
                self.assertEqual(os.name, 'nt')
                self.assertFalse(substituted)
                self.assertEqual(target['path'].read_bytes(), expected)
                self.assertEqual(result['artifact_export']['sha256'], hashlib.sha256(expected).hexdigest())
        self.assertTrue(self.assert_retained_staging(self.metadata).samefile(target['path']))

    def test_export_cleanup_preserves_a_replacement_before_the_first_destination_observation(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, _, _ = self.build_receipt_fixture(entries)
        expected = (path.parent / 'files/libs/test.jar').read_bytes()
        target = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        foreign = b'an independent early replacement\n'
        real_link, replaced, blocked = source.link_verified_artifact, [], []

        def link_then_replace(reader, staging, destination):
            result = real_link(reader, staging, destination)
            replacement = self.metadata / 'foreign-early-replacement'
            replacement.write_bytes(foreign)
            try:
                os.replace(replacement, destination)
            except PermissionError:
                if os.name != 'nt':
                    raise
                blocked.append(True)
                replacement.unlink()
            else:
                replaced.append(True)
            return result

        with mock.patch.object(source, 'link_verified_artifact', side_effect=link_then_replace):
            try:
                result = source.verify_build_receipt(self.root, entries, artifact=target)
            except ValueError as error:
                self.assertEqual(replaced, [True])
                self.assertFalse(blocked)
                self.assertEqual(str(error), 'published build artifact identity changed')
                self.assertIsInstance(error.cleanup_error, source.ArtifactCleanupUnconfirmed)
                self.assertEqual(target['path'].read_bytes(), foreign)
            else:
                self.assertEqual(os.name, 'nt')
                self.assertEqual(blocked, [True])
                self.assertFalse(replaced)
                self.assertEqual(target['path'].read_bytes(), expected)
                self.assertEqual(result['artifact_export']['sha256'], hashlib.sha256(expected).hexdigest())
        self.assert_retained_staging(self.metadata, expected=expected)

    def test_export_write_exclusion_covers_both_sides_of_link_publication(self):
        manifest = self.metadata / 'build-source.json'
        before = self.source_cli('--write-source-manifest', manifest)
        self.assertEqual(before.returncode, 0, before.stderr)
        entries = json.loads(manifest.read_text())['files']
        path, _, _ = self.build_receipt_fixture(entries)
        expected = (path.parent / 'files/libs/test.jar').read_bytes()
        output = self.metadata / 'output-after-publication'
        environment = {**self.env, 'GITHUB_EVENT_PATH': str(self.metadata / 'event.json'),
                       'GITHUB_OUTPUT': str(output)}
        real_link = source.link_verified_artifact
        for timing in ('before_link', 'after_link'):
            with self.subTest(timing=timing):
                directory = self.metadata / timing
                directory.mkdir()
                destination = directory / 'selected-artifact.jar'
                output.write_text('retained=old\n', encoding='utf-8')
                blocked = []

                def mutate(path):
                    blocked_artifact_write(self, path)
                    blocked.append(True)

                def publish(reader, staged, selected):
                    if timing == 'before_link':
                        mutate(Path(staged))
                    real_link(reader, staged, selected)
                    if timing == 'after_link':
                        mutate(selected)

                printed = io.StringIO()
                with mock.patch.object(source, 'link_verified_artifact', side_effect=publish), \
                        mock.patch.dict(os.environ, environment, clear=True), redirect_stdout(printed):
                    command = ['--project-root', str(self.root), '--source-manifest', str(manifest),
                               '--build-receipt', '--build-artifact', str(destination)]
                    if sys.platform == 'linux':
                        with self.assertRaisesRegex(ValueError, '^build artifact write exclusion was lost$'):
                            source.main(command)
                    else:
                        self.assertEqual(source.main(command), 0)
                self.assertEqual(blocked, [True])
                if sys.platform == 'linux':
                    self.assertEqual(printed.getvalue(), '')
                    self.assertEqual(output.read_text(encoding='utf-8'), 'retained=old\n')
                else:
                    exported = json.loads(printed.getvalue())['build_validation']['artifact_export']
                    self.assertEqual(exported['sha256'], hashlib.sha256(expected).hexdigest())
                    self.assertEqual(output.read_text(encoding='utf-8'),
                                     'retained=old\njar=' + str(destination.resolve()) + '\n')
                self.assertTrue(destination.is_file())
                self.assertEqual(destination.read_bytes(), expected)
                self.assertTrue(self.assert_retained_staging(directory).samefile(destination))

    @unittest.skipUnless(sys.platform == 'linux', 'native forced-lease-loss publication control')
    def test_forced_guard_loss_before_provisional_link_emits_no_verified_reference(self):
        import fcntl
        manifest = self.metadata / 'forced-loss-source.json'
        before = self.source_cli('--write-source-manifest', manifest)
        self.assertEqual(before.returncode, 0, before.stderr)
        entries = json.loads(manifest.read_text())['files']
        receipt, _, _ = self.build_receipt_fixture(entries)
        original = (receipt.parent / 'files/libs/test.jar').read_bytes()
        output = self.metadata / 'forced-loss-output'
        output.write_text('preserved=old\n', encoding='utf-8')
        destination = self.metadata / 'selected-artifact.jar'
        real_guard, real_link = source.artifact_write_exclusion, source.link_verified_artifact
        descriptors, changed = [], []
        @contextmanager
        def retain(reader):
            with real_guard(reader) as check:
                descriptors.append(reader.fileno())
                yield check
        def lose_then_link(reader, staged, selected):
            fcntl.fcntl(descriptors[-1], fcntl.F_SETLEASE, fcntl.F_UNLCK)
            path = Path(staged)
            info = path.stat()
            path.write_bytes(b'x' * len(original))
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
            changed.append(True)
            return real_link(reader, staged, selected)
        printed = io.StringIO()
        environment = {**self.env, 'GITHUB_EVENT_PATH': str(self.metadata / 'event.json'),
                       'GITHUB_OUTPUT': str(output)}
        with mock.patch.object(source, 'artifact_write_exclusion', retain), \
                mock.patch.object(source, 'link_verified_artifact', lose_then_link), \
                mock.patch.dict(os.environ, environment, clear=True), redirect_stdout(printed), \
                self.assertRaises(ValueError):
            source.main(['--project-root', str(self.root), '--source-manifest', str(manifest),
                         '--build-receipt', '--build-artifact', str(destination)])
        self.assertEqual(changed, [True])
        self.assertEqual(destination.read_bytes(), b'x' * len(original))
        self.assertEqual(printed.getvalue(), '')
        self.assertEqual(output.read_text(encoding='utf-8'), 'preserved=old\n')

    @unittest.skipUnless(sys.platform == 'linux', 'native lease-loss-only publication control')
    def test_forced_guard_loss_without_byte_changes_emits_no_verified_reference(self):
        import fcntl
        manifest = self.metadata / 'lease-loss-only-source.json'
        before = self.source_cli('--write-source-manifest', manifest)
        self.assertEqual(before.returncode, 0, before.stderr)
        entries = json.loads(manifest.read_text(encoding='utf-8'))['files']
        receipt, _, _ = self.build_receipt_fixture(entries)
        original = (receipt.parent / 'files/libs/test.jar').read_bytes()
        output = self.metadata / 'lease-loss-only-output'
        output.write_text('preserved=old\n', encoding='utf-8')
        destination = self.metadata / 'selected-artifact.jar'
        real_guard, real_link = source.artifact_write_exclusion, source.link_verified_artifact
        descriptors, lost = [], []
        @contextmanager
        def retain(reader):
            with real_guard(reader) as check:
                descriptors.append(reader.fileno())
                yield check
        def lose_without_writing(reader, staged, selected):
            fcntl.fcntl(descriptors[-1], fcntl.F_SETLEASE, fcntl.F_UNLCK)
            self.assertEqual(Path(staged).read_bytes(), original)
            lost.append(True)
            return real_link(reader, staged, selected)
        printed = io.StringIO()
        environment = {**self.env, 'GITHUB_EVENT_PATH': str(self.metadata / 'event.json'),
                       'GITHUB_OUTPUT': str(output)}
        with mock.patch.object(source, 'artifact_write_exclusion', retain), \
                mock.patch.object(source, 'link_verified_artifact', lose_without_writing), \
                mock.patch.dict(os.environ, environment, clear=True), redirect_stdout(printed), \
                self.assertRaisesRegex(ValueError, 'write exclusion was lost'):
            source.main(['--project-root', str(self.root), '--source-manifest', str(manifest),
                         '--build-receipt', '--build-artifact', str(destination)])
        self.assertEqual(lost, [True])
        self.assertEqual(destination.read_bytes(), original)
        self.assertEqual(printed.getvalue(), '')
        self.assertEqual(output.read_text(encoding='utf-8'), 'preserved=old\n')

    def test_export_excludes_same_length_rewrites_during_the_published_file_hash(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        real_open = Path.open
        for position in (0, 2 * 1024 * 1024):
            with self.subTest(changed_offset=position):
                path, receipt, _ = self.build_receipt_fixture(entries)
                jar = path.parent / 'files/libs/test.jar'
                data = b'a' * (2 * 1024 * 1024 + 256)
                jar.write_bytes(data)
                receipt['files_sha256']['files/libs/test.jar'] = hashlib.sha256(data).hexdigest()
                path.write_text(json.dumps(receipt), encoding='utf-8')
                directory = self.metadata / ('published-read-' + str(position))
                directory.mkdir()
                destination = source.artifact_destination(self.root, directory / 'selected-artifact.jar')
                blocked = []
                case = self

                class PublishedReader:
                    def __init__(self, stream):
                        self.stream = stream

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        self.stream.close()

                    def fileno(self):
                        return self.stream.fileno()

                    def read(self, size):
                        chunk = self.stream.read(size)
                        if chunk and not blocked:
                            blocked_artifact_write(case, destination['path'], position)
                            blocked.append(True)
                        return chunk

                def open_file(file, *args, **kwargs):
                    stream = real_open(file, *args, **kwargs)
                    return PublishedReader(stream) if file == destination['path'] and args == ('rb',) else stream

                with mock.patch.object(Path, 'open', open_file):
                    if sys.platform == 'linux':
                        with self.assertRaisesRegex(ValueError, '^build artifact write exclusion was lost$'):
                            source.verify_build_receipt(self.root, entries, artifact=destination)
                    else:
                        result = source.verify_build_receipt(self.root, entries, artifact=destination)
                        self.assertEqual(result['artifact_export']['sha256'], hashlib.sha256(data).hexdigest())
                self.assertEqual(blocked, [True])
                self.assertTrue(destination['path'].is_file())
                self.assertEqual(destination['path'].read_bytes(), data)
                self.assertTrue(self.assert_retained_staging(directory).samefile(destination['path']))

    def test_failed_export_retains_unconfirmed_cleanup_without_pathname_unlink(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        self.build_receipt_fixture(entries)
        target = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        real_open, real_unlink = Path.open, Path.unlink
        closed = []
        failed_reads = []

        def fail_published_read(path, *args, **kwargs):
            if path == target['path'] and args == ('rb',):
                failed_reads.append(True)
                raise ValueError('controlled published artifact read failure')
            return real_open(path, *args, **kwargs)

        def refuse_cleanup(path, *args, **kwargs):
            if path == target['path']:
                closed.append(path)
                raise PermissionError('controlled unverified export cleanup failure')
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(Path, 'open', fail_published_read), \
                mock.patch.object(Path, 'unlink', refuse_cleanup), \
                self.assertRaisesRegex(ValueError, '^controlled published artifact read failure$') as raised:
            source.verify_build_receipt(self.root, entries, artifact=target)
        self.assertEqual(failed_reads, [True])
        self.assertEqual(closed, [], 'export cleanup must never enter pathname deletion')
        self.assertIsInstance(raised.exception.cleanup_error, source.ArtifactCleanupUnconfirmed)
        self.assertEqual(raised.exception.artifact_cleanup_unconfirmed['retained_export_file'], target['path'].name)
        self.assertTrue(target['path'].exists())
        self.assertTrue(self.assert_retained_staging(self.metadata).samefile(target['path']))

    def test_export_cleanup_does_not_remove_a_later_destination_replacement(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        path, _, _ = self.build_receipt_fixture(entries)
        expected = (path.parent / 'files/libs/test.jar').read_bytes()
        target = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        real_lstat = Path.lstat
        attempted, replaced, blocked = [], [], []
        foreign = b'a later independent destination\n'

        def observe(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if path == target['path'] and not attempted:
                attempted.append(True)
                replacement = self.metadata / 'foreign-replacement'
                replacement.write_bytes(foreign)
                try:
                    os.replace(replacement, path)
                except PermissionError:
                    if os.name != 'nt':
                        raise
                    blocked.append(True)
                    replacement.unlink()
                else:
                    replaced.append(True)
            return info

        with mock.patch.object(Path, 'lstat', observe):
            try:
                result = source.verify_build_receipt(self.root, entries, artifact=target)
            except ValueError as error:
                self.assertEqual(replaced, [True])
                self.assertFalse(blocked)
                self.assertIn('published build artifact identity changed', str(error))
                self.assertIsInstance(error.cleanup_error, source.ArtifactCleanupUnconfirmed)
                self.assertEqual(target['path'].read_bytes(), foreign)
            else:
                self.assertEqual(os.name, 'nt')
                self.assertEqual(blocked, [True])
                self.assertFalse(replaced)
                self.assertEqual(target['path'].read_bytes(), expected)
                self.assertEqual(result['artifact_export']['sha256'], hashlib.sha256(expected).hexdigest())
        self.assertEqual(attempted, [True])
        self.assert_retained_staging(self.metadata, expected=expected)

    def test_staged_artifact_accepts_timestamps_finalized_when_the_writer_closes(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        self.build_receipt_fixture(entries)
        target = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        real_mkstemp, real_fdopen = tempfile.mkstemp, os.fdopen
        stages = []
        finalized = []

        def stage(*args, **kwargs):
            descriptor, name = real_mkstemp(*args, **kwargs)
            stages.append(Path(name))
            return descriptor, name

        @contextmanager
        def close_writer(descriptor, *args, **kwargs):
            with real_fdopen(descriptor, *args, **kwargs) as output:
                yield output
            info = stages[-1].stat()
            os.utime(stages[-1], ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
            finalized.append(True)

        with mock.patch.object(source.tempfile, 'mkstemp', side_effect=stage), \
                mock.patch.object(source.os, 'fdopen', side_effect=close_writer):
            result = source.verify_build_receipt(self.root, entries, artifact=target)
        self.assertEqual(finalized, [True])
        self.assertEqual(result['artifact_export']['sha256'], hashlib.sha256(target['path'].read_bytes()).hexdigest())
        self.assert_retained_staging(self.metadata, result['artifact_export'])

    def staged_ctime_observation(self, mutation=None):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        receipt_path, _, _ = self.build_receipt_fixture(entries)
        expected = (receipt_path.parent / 'files/libs/test.jar').read_bytes()
        target = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        real_mkstemp, real_fstat, real_lstat = tempfile.mkstemp, os.fstat, Path.lstat
        staged, descriptor_states, path_states = {}, [], []

        class ObservedTime:
            def __init__(self, info, ctime):
                self.info = info
                self.st_ctime_ns = ctime

            def __getattr__(self, name):
                return getattr(self.info, name)

        def stage(*args, **kwargs):
            descriptor, name = real_mkstemp(*args, **kwargs)
            info = real_fstat(descriptor)
            staged.update(path=Path(name), identity=(info.st_dev, info.st_ino))
            return descriptor, name

        def descriptor_state(descriptor):
            info = real_fstat(descriptor)
            if (info.st_dev, info.st_ino) == staged.get('identity'):
                # Model the Windows fstat change-time convention separately
                # from path stat's compatibility birth-time convention.
                changed = mutation == 'descriptor' and len(descriptor_states) >= 2
                info = ObservedTime(info, info.st_ctime_ns + 10_000_000_000 + int(changed))
                descriptor_states.append(source.artifact_file_state(info))
            return info

        def path_state(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if path == staged.get('path'):
                changed = mutation == 'path' and bool(path_states)
                info = ObservedTime(info, info.st_ctime_ns + int(changed))
                path_states.append(source.artifact_file_state(info))
            return info

        with mock.patch.object(source.tempfile, 'mkstemp', side_effect=stage), \
                mock.patch.object(source.os, 'fstat', side_effect=descriptor_state), \
                mock.patch.object(Path, 'lstat', path_state):
            if mutation is None:
                result = source.verify_build_receipt(self.root, entries, artifact=target)
            else:
                reason = 'staged build artifact bytes changed' if mutation == 'descriptor' else 'staged build artifact changed'
                with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
                    source.verify_build_receipt(self.root, entries, artifact=target)
        self.assertEqual(len(descriptor_states), 7 if mutation is None else 3)
        # Reclamation does not make a racy pathname observation or deletion.
        self.assertEqual(len(path_states), 1 if mutation == 'descriptor' else 2)
        self.assertEqual(descriptor_states[1][:4], path_states[0][:4])
        self.assertNotEqual(descriptor_states[1][4], path_states[0][4])
        if mutation is None:
            self.assertEqual(target['path'].read_bytes(), expected)
            self.assertEqual(result['artifact_export'], {
                'file': 'selected-artifact.jar', 'bytes': len(expected),
                'sha256': hashlib.sha256(expected).hexdigest(),
                'staging_cleanup_error': 'ArtifactCleanupUnconfirmed',
                'retained_staging_file': staged['path'].name})
        else:
            self.assertFalse(target['path'].exists())
        self.assert_retained_staging(self.metadata, expected=expected)

    def test_staged_artifact_accepts_distinct_stable_path_and_descriptor_ctimes(self):
        self.staged_ctime_observation()

    def test_staged_artifact_rejects_descriptor_ctime_change_during_hashing(self):
        self.staged_ctime_observation('descriptor')

    def test_staged_artifact_rejects_path_ctime_change_before_publication(self):
        self.staged_ctime_observation('path')

    def test_staged_artifact_is_rehashed_after_actual_copy_and_flush(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        self.build_receipt_fixture(entries)
        target = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        real_mkstemp, real_fsync = tempfile.mkstemp, os.fsync
        staged = {}
        mutations = []

        def stage(*args, **kwargs):
            descriptor, name = real_mkstemp(*args, **kwargs)
            staged.update(descriptor=descriptor, path=Path(name))
            return descriptor, name

        def corrupt_after_flush(descriptor):
            real_fsync(descriptor)
            if descriptor == staged.get('descriptor'):
                with staged['path'].open('r+b') as writer:
                    original = writer.read()
                    writer.seek(0)
                    writer.write(b'x' * len(original))
                    writer.flush()
                    real_fsync(writer.fileno())
                mutations.append(True)

        with mock.patch.object(source.tempfile, 'mkstemp', side_effect=stage), \
                mock.patch.object(source.os, 'fsync', side_effect=corrupt_after_flush), \
                self.assertRaisesRegex(ValueError, '^staged build artifact bytes changed$'):
            source.verify_build_receipt(self.root, entries, artifact=target)
        self.assertEqual(mutations, [True])
        self.assertFalse(target['path'].exists())
        self.assert_retained_staging(self.metadata)

    def test_successful_export_reports_unconfirmed_staging_cleanup_without_pathname_unlink(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        self.build_receipt_fixture(entries)
        target = source.artifact_destination(self.root, self.metadata / 'selected-artifact.jar')
        unlink = Path.unlink
        retained = []

        def sharing_failure(path, *args, **kwargs):
            if path.name.startswith('.selected-artifact-'):
                retained.append(path)
                raise PermissionError('controlled staging cleanup sharing failure')
            return unlink(path, *args, **kwargs)

        with mock.patch.object(Path, 'unlink', sharing_failure):
            result = source.verify_build_receipt(self.root, entries, artifact=target)
        exported = result['artifact_export']
        self.assertEqual(retained, [], 'cleanup must not enter a replaceable pathname unlink')
        staged = self.assert_retained_staging(self.metadata, exported)
        self.assertEqual(exported['sha256'], hashlib.sha256(target['path'].read_bytes()).hexdigest())
        self.assertEqual(target['path'].read_bytes(), staged.read_bytes())

    def test_export_does_not_enter_the_identity_check_to_unlink_replacement_window(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        self.build_receipt_fixture(entries)
        real_open, real_unlink = Path.open, Path.unlink
        for role in ('destination', 'staging'):
            directory = self.metadata / ('unlink-window-' + role)
            directory.mkdir()
            target = source.artifact_destination(self.root, directory / 'selected-artifact.jar')
            entered_unlink = []

            def fail_published_read(path, *args, **kwargs):
                if role == 'destination' and path == target['path'] and args == ('rb',):
                    raise ValueError('controlled published artifact read failure')
                return real_open(path, *args, **kwargs)

            def replace_before_unlink(path, *args, **kwargs):
                chosen = path == target['path'] if role == 'destination' else path.name.startswith('.selected-artifact-')
                if chosen:
                    # The former implementation already checked this name's
                    # inode before entering unlink. This interval is unsafe:
                    # the pathname can now identify a foreign publisher.
                    retained = path.with_name(path.name + '.original')
                    os.replace(path, retained)
                    path.write_bytes(b'foreign publisher replacement')
                    entered_unlink.append(path)
                return real_unlink(path, *args, **kwargs)

            with self.subTest(role=role), mock.patch.object(Path, 'open', fail_published_read), \
                    mock.patch.object(Path, 'unlink', replace_before_unlink):
                if role == 'destination':
                    with self.assertRaisesRegex(ValueError, '^controlled published artifact read failure$') as raised:
                        source.verify_build_receipt(self.root, entries, artifact=target)
                    self.assertIsInstance(raised.exception.cleanup_error, source.ArtifactCleanupUnconfirmed)
                    self.assertEqual(raised.exception.artifact_cleanup_unconfirmed['retained_export_file'],
                                     target['path'].name)
                else:
                    checked = source.verify_build_receipt(self.root, entries, artifact=target)
                    self.assertEqual(checked['artifact_export']['staging_cleanup_error'],
                                     'ArtifactCleanupUnconfirmed')
            self.assertEqual(entered_unlink, [], 'no cleanup may enter the non-atomic deletion window')
            self.assertTrue(self.assert_retained_staging(directory).samefile(target['path']))

    def test_build_artifact_destination_identity_is_rechecked_after_source_and_receipt_validation(self):
        entries = source.verify(self.root, self.event, self.env)['source_manifest']['files']
        self.build_receipt_fixture(entries)
        output_directory = self.metadata / 'output'
        output_directory.mkdir()
        target = source.artifact_destination(self.root, output_directory / 'selected-artifact.jar')
        export = source.export_verified_artifact

        def replace_directory(destination, stream, digest, observed):
            output_directory.rename(self.metadata / 'retained-output')
            output_directory.mkdir()
            return export(destination, stream, digest, observed)

        with mock.patch.object(source, 'export_verified_artifact', side_effect=replace_directory), \
                self.assertRaisesRegex(ValueError, 'destination directory changed'):
            source.verify_build_receipt(self.root, entries, artifact=target)
        self.assertEqual(list(output_directory.iterdir()), [])
        self.assertEqual(list((self.metadata / 'retained-output').iterdir()), [])

    def test_equal_merge_tree_reuses_only_current_successful_head_builds(self):
        merge = self.merge_fixture(different=False)
        manifest = self.metadata / 'merge-source.json'
        before = self.source_cli('--source-kind', 'merge', '--write-source-manifest', manifest,
                                 '--write-merge-output')
        self.assertEqual(before.returncode, 0, before.stderr)
        observation = json.loads(before.stdout)
        self.assertEqual(observation['source_sha'], merge)
        self.assertEqual(observation['merge_source']['head_sha'], self.head)
        self.assertTrue(observation['merge_source']['head_tree_equal'])
        self.assertEqual((self.metadata / 'github-output').read_text(), 'tree_equal=true\n')
        target = self.metadata / 'selected-artifact.jar'
        after = self.source_cli('--source-kind', 'merge', '--source-manifest', manifest, '--require-merge-result',
                                '--build-artifact', target, '--build-report-dir', self.metadata)
        self.assertEqual(after.returncode, 0, after.stderr)
        self.assertEqual(json.loads(after.stdout)['integration'], 'head-tree-equivalent')
        self.assertNotIn('build_validation', json.loads(after.stdout))
        self.assertFalse((self.root / '.local-validation').exists())
        self.assertFalse(target.exists())
        self.assertFalse((self.metadata / 'mixin-target.txt').exists())
        self.assertFalse((self.metadata / 'mod-jar.txt').exists())
        self.assertEqual((self.metadata / 'github-output').read_text(), 'tree_equal=true\n')
        for outcome in ('failure', 'cancelled', 'skipped', ''):
            with self.subTest(outcome=outcome), self.assertRaisesRegex(ValueError, 'successful exact-head builds'):
                source.verify(self.root, self.event, {**self.env, 'EXACT_HEAD_BUILD_RESULT': outcome},
                              source_kind='merge')
        with self.assertRaisesRegex(ValueError, 'exact event source commit'):
            source.verify(self.root, self.event, self.env)
        with self.assertRaisesRegex(ValueError, 'snapshots must describe the exact head'):
            source.verify(self.root, self.event, self.env, self.snapshot, source_kind='merge')

    def test_different_merge_tree_requires_complete_merged_source_receipt(self):
        merge = self.merge_fixture(different=True)
        manifest = self.metadata / 'merge-source.json'
        before = self.source_cli('--source-kind', 'merge', '--write-source-manifest', manifest,
                                 '--write-merge-output')
        self.assertEqual(before.returncode, 0, before.stderr)
        self.assertFalse(json.loads(before.stdout)['merge_source']['head_tree_equal'])
        self.assertEqual((self.metadata / 'github-output').read_text(), 'tree_equal=false\n')
        target = self.metadata / 'selected-artifact.jar'
        command = ('--source-kind', 'merge', '--source-manifest', manifest, '--require-merge-result',
                   '--build-artifact', target, '--build-report-dir', self.metadata)
        missing = self.source_cli(*command)
        self.assertNotEqual(missing.returncode, 0, 'a differing merge tree cannot reuse only the head build')
        entries = json.loads(manifest.read_text())['files']
        path, receipt, attempt = self.build_receipt_fixture(entries)
        after = self.source_cli(*command)
        self.assertEqual(after.returncode, 0, after.stderr)
        result = json.loads(after.stdout)
        self.assertEqual(result['source_sha'], merge)
        self.assertEqual(result['integration'], 'merged-tree-validated')
        self.assertEqual(result['build_validation']['attempt_id'], attempt['id'])
        self.assertEqual(target.read_bytes(), (path.parent / 'files/libs/test.jar').read_bytes())
        self.assertEqual(result['build_validation']['artifact_export']['sha256'],
                         receipt['files_sha256']['files/libs/test.jar'])
        for name in source.BUILD_REPORT_NAMES:
            self.assertEqual(hashlib.sha256((self.metadata / name).read_bytes()).hexdigest(),
                             receipt['required_positive_reports'][name])
        self.assertEqual((self.metadata / 'github-output').read_text(),
                         'tree_equal=false\njar=' + str(target.resolve()) + '\n' +
                         'report_mixin=' + str((self.metadata / 'mixin-target.txt').resolve()) + '\n' +
                         'report_mod=' + str((self.metadata / 'mod-jar.txt').resolve()) + '\n' +
                         'report_attempt=' + attempt['id'] + '\n' +
                         'report_receipt_sha256=' + hashlib.sha256(path.read_bytes()).hexdigest() + '\n')
        target.unlink()
        for name in source.BUILD_REPORT_NAMES:
            (self.metadata / name).unlink()
        receipt['source']['files_sha256'].pop('base-only.txt')
        path.write_text(json.dumps(receipt), encoding='utf-8')
        head_only = self.source_cli(*command)
        self.assertNotEqual(head_only.returncode, 0)
        self.assertIn('receipt source differs', head_only.stderr)

    def test_merge_identity_requires_exact_event_merge_base_head_and_parent_order(self):
        merge = self.merge_fixture(different=True)
        source.verify(self.root, self.event, self.env, source_kind='merge')
        for omitted in (False, True):
            nullable = deepcopy(self.event)
            nullable['pull_request'].pop('merge_commit_sha')
            if not omitted:
                nullable['pull_request']['merge_commit_sha'] = None
            with self.subTest(merge_metadata='missing' if omitted else 'null'):
                verified = source.verify(self.root, nullable, self.env, source_kind='merge')
                self.assertEqual(verified['merge_source']['merge_sha'], merge)
                self.assertEqual(verified['merge_source']['head_sha'], self.head)
        for field, value in (('base', self.head), ('head', self.base)):
            invalid = deepcopy(self.event)
            invalid['pull_request'][field]['sha'] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                source.verify(self.root, invalid, self.env, source_kind='merge')
        tree = self.git('rev-parse', merge + '^{tree}')
        reversed_merge = self.git('commit-tree', tree, '-p', self.head,
                                 '-p', self.event['pull_request']['base']['sha'], '-m', 'reversed parents')
        self.git('checkout', '--quiet', '--detach', reversed_merge)
        self.event['pull_request']['merge_commit_sha'] = reversed_merge
        self.env['GITHUB_SHA'] = reversed_merge
        with self.assertRaisesRegex(ValueError, 'merge parents differ'):
            source.verify(self.root, self.event, self.env, source_kind='merge')

    def test_merge_commit_uses_actions_sha_and_retains_supplemental_metadata(self):
        merge = self.merge_fixture(different=True)
        tree = self.git('rev-parse', merge + '^{tree}')
        other_merge = self.git('commit-tree', tree,
            '-p', self.event['pull_request']['base']['sha'], '-p', self.head,
            '-m', 'another mergeability observation')
        self.assertNotEqual(other_merge, merge)
        for reported in (None, merge, other_merge):
            self.event['pull_request']['merge_commit_sha'] = reported
            with self.subTest(reported=reported):
                verified = source.verify(self.root, self.event, self.env, source_kind='merge')
                self.assertEqual(verified['actual_checkout_sha'], merge)
                self.assertEqual(verified['merge_source']['merge_sha'], merge)
                self.assertEqual(verified['merge_source']['event_merge_commit_sha'], reported)
        self.env['GITHUB_SHA'] = other_merge
        with self.assertRaisesRegex(ValueError, 'checkout must be the exact event source'):
            source.verify(self.root, self.event, self.env, source_kind='merge')
        self.env['GITHUB_SHA'] = merge
        self.git('checkout', '--quiet', '--detach', other_merge)
        with self.assertRaisesRegex(ValueError, 'checkout must be the exact event source'):
            source.verify(self.root, self.event, self.env, source_kind='merge')

    def test_merge_supplemental_metadata_must_be_null_or_a_valid_commit_id(self):
        self.merge_fixture(different=False)
        for reported in ('', '0' * 40, 'z' * 40, True, [], {}):
            self.event['pull_request']['merge_commit_sha'] = reported
            with self.subTest(reported=reported), self.assertRaisesRegex(
                    ValueError, 'invalid supplemental pull request merge commit'):
                source.verify(self.root, self.event, self.env, source_kind='merge')

    def test_direct_head_checkout_uses_pr_head_sha_and_event_ref(self):
        self.assertEqual((self.head, 'refs/pull/13/merge'),
                         source.expected_source(self.event, self.env))
        receipt = source.verify(self.root, self.event, self.env, self.snapshot)
        self.assertEqual(self.head, receipt['actual_checkout_sha'])
        self.assertTrue(receipt['snapshot_checked'])

    def test_changed_tracked_input_is_rejected_even_when_index_hides_it(self):
        initial = source.verify(self.root, self.event, self.env, self.snapshot)
        baseline = source.canonical_json(initial['source_manifest'])
        self.git('update-index', '--assume-unchanged', 'product.txt')
        (self.root / 'product.txt').write_text('changed resolution input\n')
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.head)
        self.assertEqual(self.git('diff', '--', 'product.txt'), '')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit'):
            source.verify(self.root, self.event, self.env, self.snapshot, baseline)
        self.git('update-index', '--no-assume-unchanged', 'product.txt')
        self.git('add', 'product.txt')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_only_the_committed_batch_checkout_contract_allows_crlf(self):
        # write_text uses native newlines. Establish a deliberate LF Git blob
        # before the later CRLF rewrite, including on a Windows test host.
        (self.root / 'product.txt').write_bytes(b'pinned product\n')
        (self.root / '.gitattributes').write_bytes(source.BAT_CRLF_ATTRIBUTES)
        batch = self.root / 'Build-Windows.bat'
        batch.write_bytes(b'@echo off\necho fixture\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'batch checkout contract')
        self.head = self.git('rev-parse', 'HEAD')
        self.event['pull_request']['head']['sha'] = self.head
        self.snapshot['sha'] = self.head
        self.assertEqual(subprocess.check_output(
            [str(self.git_executable), '-C', str(self.root), 'cat-file', 'blob', self.head + ':product.txt'],
            env=self.env), b'pinned product\n')
        batch.write_bytes(b'@echo off\r\necho fixture\r\n')
        receipt = source.verify(self.root, self.event, self.env, self.snapshot)
        entry = next(row for row in receipt['source_manifest']['files'] if row['path'] == batch.name)
        self.assertEqual(entry['checkout_conversion'], 'committed-bat-crlf')
        self.assertEqual(entry['checkout_sha256'], hashlib.sha256(batch.read_bytes()).hexdigest())
        self.assertNotEqual(entry['checkout_sha256'], entry['sha256'])
        batch.write_bytes(b'@echo off\r\necho changed\r\n')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit'):
            source.verify(self.root, self.event, self.env, self.snapshot)
        batch.write_bytes(b'@echo off\r\necho fixture\r\n')
        # An index-only attribute edit cannot add a new accepted conversion.
        (self.root / '.gitattributes').write_bytes(b'* text eol=crlf\n')
        self.git('add', '.gitattributes')
        self.assertEqual(self.git('show', ':.gitattributes'), '* text eol=crlf')
        (self.root / '.gitattributes').write_bytes(source.BAT_CRLF_ATTRIBUTES)
        (self.root / 'product.txt').write_bytes(b'pinned product\r\n')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit: product.txt'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_raw_wrapper_contract_preserves_other_batch_conversion(self):
        attributes = source.BAT_CRLF_ATTRIBUTES + b'gradlew.bat -text\n'
        (self.root / '.gitattributes').write_bytes(attributes)
        wrapper = self.root / 'gradlew.bat'
        batch = self.root / 'Build-Windows.bat'
        wrapper.write_bytes(b'@echo off\r\necho wrapper\r\n')
        batch.write_bytes(b'@echo off\necho fixture\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'raw wrapper contract')
        self.head = self.git('rev-parse', 'HEAD')
        self.event['pull_request']['head']['sha'] = self.head
        self.snapshot['sha'] = self.head
        batch.write_bytes(b'@echo off\r\necho fixture\r\n')
        self.assertEqual(self.git('status', '--porcelain', '--', 'gradlew.bat'), '')
        receipt = source.verify(self.root, self.event, self.env, self.snapshot)
        files = {row['path']: row for row in receipt['source_manifest']['files']}
        self.assertEqual(files['gradlew.bat']['checkout_conversion'], 'none')
        self.assertEqual(files['Build-Windows.bat']['checkout_conversion'], 'committed-bat-crlf')
        wrapper.write_bytes(b'@echo off\necho wrapper\n')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit: gradlew.bat'):
            source.verify(self.root, self.event, self.env, self.snapshot)
        wrapper.write_bytes(b'@echo off\r\necho wrapper\r\n')
        batch.write_bytes(b'@echo off\n\0fixture\n')
        self.git('add', batch.name)
        self.git('commit', '--quiet', '-m', 'binary batch fixture')
        self.head = self.git('rev-parse', 'HEAD')
        self.event['pull_request']['head']['sha'] = self.head
        self.snapshot['sha'] = self.head
        batch.write_bytes(b'@echo off\r\n\0fixture\r\n')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit: Build-Windows.bat'):
            source.verify(self.root, self.event, self.env, self.snapshot)
        batch.write_bytes(b'@echo off\necho fixture\n')
        (self.root / '.gitattributes').write_bytes(attributes + b'# unknown contract\n')
        self.git('add', '.gitattributes', batch.name)
        self.git('commit', '--quiet', '-m', 'unknown attribute contract')
        self.head = self.git('rev-parse', 'HEAD')
        self.event['pull_request']['head']['sha'] = self.head
        self.snapshot['sha'] = self.head
        batch.write_bytes(b'@echo off\r\necho fixture\r\n')
        with self.assertRaisesRegex(ValueError, 'bytes differ from event commit: Build-Windows.bat'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_untracked_resolution_inputs_are_rejected_even_if_git_ignores_them(self):
        (self.root / '.git/info/exclude').write_text('buildSrc/\n')
        extra = self.root / 'buildSrc/build.gradle'
        extra.parent.mkdir()
        extra.write_text('repositories { mavenCentral() }\n')
        self.assertEqual(self.git('status', '--porcelain'), '')
        with self.assertRaisesRegex(ValueError, 'untracked dependency input: buildSrc/build.gradle'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_generated_outputs_do_not_change_the_tracked_source_manifest(self):
        before = source.verify(self.root, self.event, self.env, self.snapshot)
        for directory in (*sorted(source.GENERATED_DIRECTORIES), 'tests/__pycache__'):
            path = self.root / directory / 'generated-output'
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('generated data\n')
        after = source.verify(self.root, self.event, self.env, self.snapshot,
                              source.canonical_json(before['source_manifest']))
        self.assertEqual(before['source_manifest_sha256'], after['source_manifest_sha256'])

    def test_source_scan_errors_refuse_incomplete_inventory_but_excluded_directories_are_pruned(self):
        retained = self.root / 'ordinary-empty'
        retained.mkdir()
        before = source.verify(self.root, self.event, self.env, self.snapshot)
        baseline = source.canonical_json(before['source_manifest'])
        scan = os.scandir
        refused = PermissionError('synthetic source directory scan refusal')
        (retained / 'untracked-input.txt').write_text('unobserved input\n')
        denied = []
        def deny_retained(path):
            if Path(path) == retained:
                denied.append(Path(path))
                raise refused
            return scan(path)
        for original in (None, baseline):
            with self.subTest(baseline=original is not None):
                denied.clear()
                with mock.patch.object(source.os, 'scandir', side_effect=deny_retained), \
                     self.assertRaises(PermissionError) as caught:
                    source.verify(self.root, self.event, self.env, self.snapshot, original)
                self.assertEqual(denied, [retained])
                self.assertIs(caught.exception, refused)
        (retained / 'untracked-input.txt').unlink()
        excluded = [self.root / name for name in source.GENERATED_DIRECTORIES]
        excluded.append(self.root / 'tests/__pycache__')
        for directory in excluded:
            directory.mkdir(parents=True, exist_ok=True)
            (directory / 'generated').write_text('outside source inventory\n')
        visited = []
        def deny_excluded(path):
            visited.append(Path(path))
            if Path(path) in excluded:
                raise PermissionError('excluded directory must not be scanned')
            return scan(path)
        with mock.patch.object(source.os, 'scandir', side_effect=deny_excluded):
            after = source.verify(self.root, self.event, self.env, self.snapshot, baseline)
        self.assertEqual(after['source_manifest_sha256'], before['source_manifest_sha256'])
        self.assertIn(retained, visited)
        self.assertFalse(set(excluded) & set(visited))

    @unittest.skipIf(os.name == 'nt', 'POSIX executable mode control')
    def test_file_mode_is_checked_without_trusting_core_filemode(self):
        self.git('config', 'core.filemode', 'false')
        (self.root / 'product.txt').chmod(0o755)
        self.assertEqual(self.git('diff', '--', 'product.txt'), '')
        with self.assertRaisesRegex(ValueError, 'executable mode mismatch'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    @unittest.skipIf(os.name == 'nt', 'POSIX owner executable mode control')
    def test_owner_execute_bit_cannot_be_replaced_by_group_or_other_execute(self):
        wrapper = self.root / 'gradlew'
        wrapper.write_bytes(b'#!/bin/sh\nexit 0\n')
        wrapper.chmod(0o755)
        self.git('add', 'gradlew')
        self.git('commit', '--quiet', '-m', 'executable wrapper')
        self.head = self.git('rev-parse', 'HEAD')
        self.event['pull_request']['head']['sha'] = self.head
        self.snapshot['sha'] = self.head
        before = source.verify(self.root, self.event, self.env, self.snapshot)
        baseline = source.canonical_json(before['source_manifest'])
        self.git('config', 'core.filemode', 'false')
        for mode in (0o655, 0o654):
            with self.subTest(mode=oct(mode)):
                wrapper.chmod(mode)
                self.assertEqual(self.git('diff', '--', 'gradlew'), '')
                with self.assertRaisesRegex(ValueError, 'executable mode mismatch: gradlew'):
                    source.verify(self.root, self.event, self.env, self.snapshot, baseline)
        wrapper.chmod(0o700)
        self.assertEqual(source.verify(self.root, self.event, self.env, self.snapshot,
                                      baseline)['source_manifest_sha256'], before['source_manifest_sha256'])

    @unittest.skipIf(os.name == 'nt', 'POSIX non-executable mode control')
    def test_non_executable_git_entries_reject_every_added_execute_bit(self):
        self.git('config', 'core.filemode', 'false')
        path = self.root / 'product.txt'
        for mode in (0o655, 0o654, 0o645, 0o744):
            path.chmod(mode)
            with self.subTest(mode=oct(mode)), self.assertRaisesRegex(ValueError, 'executable mode mismatch'):
                source.verify(self.root, self.event, self.env, self.snapshot)
        path.chmod(0o600)
        source.verify(self.root, self.event, self.env, self.snapshot)

    def test_source_git_never_searches_the_project_directory(self):
        for name in ('git', 'git.exe'):
            (self.root / name).write_bytes(b'not a trusted executable')
            if os.name != 'nt':
                (self.root / name).chmod(0o755)
        environment = {**self.env, 'PATH': str(self.root) + os.pathsep + self.env.get('PATH', '')}
        real_run = subprocess.run
        commands = []
        def observed(command, **kwargs):
            executable = Path(command[0])
            self.assertTrue(executable.is_absolute())
            self.assertNotIn(self.root, executable.resolve().parents)
            commands.append(command)
            return real_run(command, **kwargs)
        with chdir(self.root), mock.patch.object(source.subprocess, 'run', side_effect=observed):
            self.assertEqual(source.actual_head(self.root, environment), self.head)
        self.assertTrue(commands)

    def test_actions_git_default_ignores_checkout_decoys_without_an_override(self):
        for name in ('git', 'git.exe'):
            path = self.root / name
            path.write_bytes(b'checkout decoy must never execute')
            if os.name != 'nt':
                path.chmod(0o755)
        environment = {**self.env, 'GITHUB_ACTIONS': 'true',
                       'PATH': str(self.root) + os.pathsep + self.env.get('PATH', '')}
        environment.pop('LOCAL_VALIDATION_GIT')
        real_run, commands = subprocess.run, []
        with self.installed_runner_git() as selected:
            def observed(command, **kwargs):
                self.assertTrue(selected, 'the fixed runner installation must be selected before execution')
                self.assertEqual(command[0], str(self.git_executable))
                commands.append(command)
                return real_run(command, **kwargs)
            with chdir(self.root), mock.patch.dict(os.environ, environment, clear=True), \
                    mock.patch.object(source.subprocess, 'run', side_effect=observed):
                self.assertEqual(source.actual_head(self.root, environment), self.head)
        self.assertTrue(commands)

    def test_local_git_override_is_explicit_external_and_cannot_change_actions_selection(self):
        self.assertEqual(source.runner_git(self.root, self.env), str(self.git_executable))
        decoy = self.root / ('git.exe' if os.name == 'nt' else 'git')
        decoy.write_bytes(b'untrusted checkout executable')
        if os.name != 'nt':
            decoy.chmod(0o755)
        for configured in ('git', str(decoy), str(self.metadata), str(self.metadata / 'missing-git')):
            with self.subTest(configured=configured), mock.patch.object(source.subprocess, 'run') as run, \
                    self.assertRaises((ValueError, OSError)):
                try:
                    source.actual_head(self.root, {**self.env, 'LOCAL_VALIDATION_GIT': configured})
                finally:
                    run.assert_not_called()
        with mock.patch.object(source.subprocess, 'run') as run, self.assertRaisesRegex(
                ValueError, 'local Git override is not permitted in GitHub Actions'):
            source.actual_head(self.root, {**self.env, 'GITHUB_ACTIONS': 'true'})
        run.assert_not_called()

    @unittest.skipUnless(os.name == 'nt', 'native Windows stat convention control')
    def test_windows_inventory_records_actual_executable_flags(self):
        names = ('tool.exe', 'tool.COM', 'build.bat', 'build.CMD', 'module.py', 'gradlew')
        for name in names:
            (self.root / name).write_bytes(b'fixture bytes\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'Windows mode fixtures')
        self.head = self.git('rev-parse', 'HEAD')
        self.event['pull_request']['head']['sha'] = self.head
        self.snapshot['sha'] = self.head
        result = source.verify(self.root, self.event, self.env, self.snapshot)
        self.assertEqual(result['source_manifest']['schema'], 2)
        entries = result['source_manifest']['files']
        for entry in entries:
            actual = bool((self.root / entry['path']).lstat().st_mode & 0o111)
            self.assertIs(entry['checkout_executable'], actual)
            self.assertIs(actual, Path(entry['path']).suffix.lower() in ('.exe', '.com', '.bat', '.cmd'))
        self.build_receipt_fixture(entries)
        source.verify_build_receipt(self.root, entries)

    def test_identical_source_bytes_through_a_symlink_are_rejected(self):
        original = self.root / 'product.txt'
        outside = self.metadata / 'same-product.txt'
        outside.write_bytes(original.read_bytes())
        original.unlink()
        try:
            original.symlink_to(outside)
        except OSError as error:
            if os.name == 'nt' and getattr(error, 'winerror', None) == 1314:
                self.skipTest('Windows symbolic-link privilege is unavailable')
            raise
        with self.assertRaisesRegex(ValueError, 'symbolic link'):
            source.verify(self.root, self.event, self.env, self.snapshot)

    def test_cli_manifest_is_exclusive_canonical_external_and_source_bound(self):
        report, command, env = self.snapshot_command()
        check = command[:-1]
        manifest = self.metadata / 'source-manifest.json'
        preflight = [*check, '--write-source-manifest', str(manifest)]
        completed = subprocess.run(preflight, env=env, capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        original = manifest.read_bytes()
        receipt = json.loads(completed.stdout)
        self.assertEqual(receipt['source_manifest_sha256'], hashlib.sha256(original).hexdigest())
        self.assertEqual(original, source.canonical_json(json.loads(original)))
        second = subprocess.run(preflight, env=env, capture_output=True, text=True)
        self.assertNotEqual(second.returncode, 0)
        self.assertEqual(manifest.read_bytes(), original)
        postflight = [*check, '--source-manifest', str(manifest), '--snapshot', str(report)]
        completed = subprocess.run(postflight, env=env, capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout)['source_manifest_sha256'], receipt['source_manifest_sha256'])
        inside = subprocess.run([*check, '--write-source-manifest', str(self.root / 'manifest.json')],
                                env=env, capture_output=True, text=True)
        self.assertNotEqual(inside.returncode, 0)
        self.assertIn('outside the project', inside.stderr)
        manifest.chmod(0o600)
        modified = json.loads(original)
        modified['extra'] = 'untrusted field'
        manifest.write_bytes(source.canonical_json(modified))
        changed = subprocess.run(postflight, env=env, capture_output=True, text=True)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn('differs from the pre-generation baseline', changed.stderr)
        manifest.write_bytes(original + b' ')
        changed = subprocess.run(postflight, env=env, capture_output=True, text=True)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn('not canonical JSON', changed.stderr)
        manifest.write_bytes(original)
        (self.root / 'product.txt').write_text('modified after generation\n')
        changed = subprocess.run(postflight, env=env, capture_output=True, text=True)
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn('bytes differ from event commit', changed.stderr)

    def test_project_root_rejects_enclosing_repository_discovery(self):
        nested = self.root / 'ordinary-subdirectory'
        nested.mkdir()
        # Git accepts this directory and reports its enclosing checkout's HEAD.
        discovered = subprocess.run([str(self.git_executable), '-C', str(nested), 'rev-parse', 'HEAD'],
                                    env=self.env, check=True, capture_output=True, text=True)
        self.assertEqual(discovered.stdout.strip(), self.head)
        with self.assertRaisesRegex(ValueError, 'exact Git worktree root'):
            source.verify(nested, self.event, self.env, self.snapshot)
        report = nested / source.REPORT_PATH
        report.parent.mkdir()
        report.write_text(json.dumps(self.snapshot), encoding='utf-8')
        event = self.metadata / 'event.json'
        event.write_text(json.dumps(self.event), encoding='utf-8')
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/verify_dependency_snapshot_source.py'),
                                 '--project-root', str(nested), '--snapshot', str(report)],
                                env={**self.env, 'GITHUB_EVENT_PATH': str(event)},
                                capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('exact Git worktree root', result.stderr)

    def test_project_root_accepts_equivalent_spelling_and_linked_worktree(self):
        nested = self.root / 'ordinary-subdirectory'
        nested.mkdir()
        equivalent = nested / '..'
        self.assertEqual(source.verify(equivalent, self.event, self.env, self.snapshot)['source_sha'],
                         self.head)
        with tempfile.TemporaryDirectory() as temporary:
            linked = Path(temporary) / 'linked checkout'
            self.git('worktree', 'add', '--quiet', '--detach', str(linked), self.head)
            self.assertTrue((linked / '.git').is_file())
            self.assertEqual(source.verify(linked, self.event, self.env, self.snapshot)['source_sha'],
                             self.head)

    def test_base_only_addition_is_rejected_until_direct_head_is_checked_out(self):
        self.git('checkout', '--quiet', '-b', 'changed-base', self.base)
        (self.root / 'coordinator-policy.txt').write_text('base-only addition\n')
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'base-only coordinator files')
        self.git('merge', '--no-ff', '--quiet', self.head, '-m', 'synthetic PR merge')
        merged = self.git('rev-parse', 'HEAD')
        self.assertNotEqual(self.git('rev-parse', merged + '^{tree}'),
                            self.git('rev-parse', self.head + '^{tree}'))
        with self.assertRaisesRegex(ValueError, 'exact event source'):
            source.verify(self.root, self.event, self.env, self.snapshot)
        self.git('checkout', '--quiet', '--detach', self.head)
        self.assertEqual(self.head, source.verify(self.root, self.event, self.env,
                                                 self.snapshot)['source_sha'])

    def test_snapshot_source_and_ref_are_both_required(self):
        for key, value in [('sha', 'f' * 40), ('ref', 'refs/heads/main')]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'snapshot SHA or event ref'):
                source.verify(self.root, self.event, self.env, {**self.snapshot, key: value})

    def test_snapshot_requires_a_nonempty_manifest_graph(self):
        for manifests in (None, {}, []):
            with self.subTest(manifests=manifests), self.assertRaisesRegex(ValueError, 'no manifests'):
                source.verify(self.root, self.event, self.env, {**self.snapshot, 'manifests': manifests})
        with self.assertRaisesRegex(ValueError, 'no manifests'):
            source.verify(self.root, self.event, self.env,
                          {'sha': self.head, 'ref': self.env['GITHUB_REF']})
        self.assertTrue(source.verify(self.root, self.event, self.env, self.snapshot)['snapshot_checked'])

    def test_push_and_manual_events_bind_event_sha_and_branch(self):
        for kind in ('push', 'workflow_dispatch'):
            env = {**self.env, 'GITHUB_EVENT_NAME': kind, 'GITHUB_REF': 'refs/heads/mc/1.21.9-1.21.10',
                   'GITHUB_SHA': self.head}
            event = {'repository': {'full_name': REPOSITORY}, 'after': self.head, 'ref': env['GITHUB_REF']}
            self.assertEqual((self.head, env['GITHUB_REF']), source.expected_source(event, env))
        env['GITHUB_EVENT_NAME'] = 'push'
        with self.assertRaisesRegex(ValueError, 'push event source'):
            source.expected_source({**event, 'after': 'f' * 40}, env)

    def test_manual_tags_are_verified_while_tag_pushes_are_rejected(self):
        env = {**self.env, 'GITHUB_EVENT_NAME': 'workflow_dispatch',
               'GITHUB_REF': 'refs/tags/1.0.0', 'GITHUB_SHA': self.head}
        event = {'repository': {'full_name': REPOSITORY}, 'ref': '1.0.0'}
        snapshot = {**self.snapshot, 'sha': self.head, 'ref': env['GITHUB_REF']}
        self.assertEqual(self.head, source.verify(self.root, event, env, snapshot)['source_sha'])
        for key, value in (('sha', 'f' * 40), ('ref', 'refs/heads/main')):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'snapshot SHA or event ref'):
                source.verify(self.root, event, env, {**snapshot, key: value})
        with self.assertRaisesRegex(ValueError, 'branch ref'):
            source.expected_source({**event, 'ref': env['GITHUB_REF'], 'after': self.head},
                                   {**env, 'GITHUB_EVENT_NAME': 'push'})
        for ref in ('', 'refs/tags/', 'refs/heads/', 'refs/pull/13/merge', 'main'):
            with self.subTest(ref=ref), self.assertRaisesRegex(ValueError, 'branch or tag ref'):
                source.expected_source(event, {**env, 'GITHUB_REF': ref})

    def test_fork_push_manual_and_pull_events_bind_the_executing_repository(self):
        fork = 'alex/third-person-readable-maps'
        for kind in ('push', 'workflow_dispatch'):
            env = {**self.env, 'GITHUB_REPOSITORY': fork, 'GITHUB_EVENT_NAME': kind,
                   'GITHUB_REF': 'refs/heads/mc/1.15-1.16.5', 'GITHUB_SHA': self.head}
            event = {'repository': {'full_name': fork}, 'after': self.head, 'ref': env['GITHUB_REF']}
            snapshot = {**self.snapshot, 'sha': self.head, 'ref': env['GITHUB_REF']}
            self.assertEqual(self.head, source.verify(self.root, event, env, snapshot)['source_sha'])
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'repository mismatch'):
                source.verify(self.root, {**event, 'repository': {'full_name': REPOSITORY}}, env, snapshot)
        pull = deepcopy(self.event)
        pull['repository']['full_name'] = fork
        pull['pull_request']['base']['repo']['full_name'] = fork
        pull['pull_request']['head']['repo'] = {'full_name': 'contributor/another-fork'}
        env = {**self.env, 'GITHUB_REPOSITORY': fork}
        self.assertEqual(self.head, source.verify(self.root, pull, env, self.snapshot)['source_sha'])
        pull['pull_request']['base']['repo']['full_name'] = REPOSITORY
        with self.assertRaisesRegex(ValueError, 'base repository mismatch'):
            source.verify(self.root, pull, env, self.snapshot)

    def test_pull_identity_event_ref_and_repository_are_checked(self):
        changes = [({'GITHUB_EVENT_NAME': 'pull_request_target'}, self.event),
                   ({'GITHUB_REF': 'refs/pull/14/merge'}, self.event),
                   ({'GITHUB_REPOSITORY': 'other/repo'}, self.event)]
        invalid = deepcopy(self.event)
        invalid['pull_request']['head']['sha'] = '0' * 40
        changes.append(({}, invalid))
        for env, event in changes:
            with self.subTest(env=env), self.assertRaises(ValueError):
                source.expected_source(event, {**self.env, **env})

    def test_inherited_git_selectors_cannot_redirect_checkout_verification(self):
        env = {**self.env, 'GIT_DIR': str(self.root / 'missing'),
               'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'core.bare', 'GIT_CONFIG_VALUE_0': 'true'}
        self.assertEqual(self.head, source.actual_head(self.root, env))

    def test_inherited_git_configuration_cannot_change_git_execution(self):
        env = {**self.env, 'GIT_CONFIG_PARAMETERS': "'unterminated"}
        # Git 2.30 understands this malformed quoting, unlike GIT_CONFIG_COUNT
        # and GIT_CONFIG_GLOBAL, which were introduced in later versions.
        # Establish real failure before proving that actual_head strips it.
        forwarded = subprocess.run([str(self.git_executable), '-C', str(self.root), 'rev-parse', 'HEAD'],
                                   env=env, capture_output=True)
        self.assertNotEqual(forwarded.returncode, 0)
        self.assertEqual(self.head, source.actual_head(self.root, env))

    def test_cli_binds_the_action_output_to_the_single_preserved_archive_member(self):
        event_path = self.metadata / 'event.json'
        event_path.write_text(json.dumps(self.event), encoding='utf-8')
        report = self.root / source.REPORT_PATH
        report.parent.mkdir()
        report.write_text(json.dumps(self.snapshot), encoding='utf-8')
        env = {**self.env, 'GITHUB_EVENT_PATH': str(event_path)}
        command = [sys.executable, str(ROOT / 'scripts/verify_dependency_snapshot_source.py'),
                   '--project-root', str(self.root), '--snapshot']
        for project in (self.root, self.root.resolve()):
            for path in (report, report.resolve()):
                with self.subTest(project=project, report=path):
                    result = subprocess.run([*command[:-2], str(project), '--snapshot', str(path)],
                                            env=env, capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr)
        copied = self.root / 'other.json'
        copied.write_bytes(report.read_bytes())
        for path in (copied, self.root, Path('')):
            with self.subTest(path=path):
                failed = subprocess.run([*command, str(path)], env=env, capture_output=True,
                                        text=True, check=False)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('output path mismatch', failed.stderr)

    def snapshot_command(self):
        event_path = self.metadata / 'event.json'
        event_path.write_text(json.dumps(self.event), encoding='utf-8')
        report = self.root / source.REPORT_PATH
        report.parent.mkdir()
        report.write_text(json.dumps(self.snapshot), encoding='utf-8')
        command = [sys.executable, str(ROOT / 'scripts/verify_dependency_snapshot_source.py'),
                   '--project-root', str(self.root), '--snapshot']
        return report, command, {**self.env, 'GITHUB_EVENT_PATH': str(event_path)}

    def snapshot_export_fixture(self):
        report, _, env = self.snapshot_command()
        manifest = self.metadata / 'snapshot-source.json'
        before = self.source_cli('--write-source-manifest', manifest)
        self.assertEqual(before.returncode, 0, before.stderr)
        destination = self.metadata / source.REPORT_PATH
        destination.parent.mkdir()
        output = self.metadata / 'snapshot-output'
        env['GITHUB_OUTPUT'] = str(output)
        command = ['--project-root', str(self.root), '--source-manifest', str(manifest),
                   '--snapshot', str(report), '--snapshot-artifact', str(destination)]
        return report, destination, output, command, env

    def test_snapshot_export_copies_the_checked_bytes_and_emits_a_separate_binding(self):
        report, destination, output, command, env = self.snapshot_export_fixture()
        raw = report.read_bytes()
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), redirect_stdout(stdout):
            self.assertEqual(source.main(command), 0)
        boundary, record = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(set(boundary), {'source_sha', 'actual_checkout_sha', 'source_tree', 'event_ref',
                                        'snapshot_checked', 'source_file_count', 'source_manifest_sha256'})
        self.assertTrue(boundary['snapshot_checked'])
        staged = self.assert_retained_staging(destination.parent, record['dependency_snapshot_export'], raw)
        self.assertEqual(record, {'dependency_snapshot_export': {
            'schema': 1, 'source_sha': self.head, 'source_tree': boundary['source_tree'],
            'event_ref': self.env['GITHUB_REF'], 'source_manifest_sha256': boundary['source_manifest_sha256'],
            'member': source.REPORT_PATH.as_posix(), 'sha256': hashlib.sha256(raw).hexdigest(),
            'bytes': len(raw), 'staging_cleanup_error': 'ArtifactCleanupUnconfirmed',
            'retained_staging_file': staged.name}})
        self.assertEqual(destination.read_bytes(), raw)
        self.assertFalse(report.samefile(destination), 'the export must be an independent copy')
        pattern = output.read_text(encoding='utf-8').strip().removeprefix('snapshot=')
        # Windows temporary parents can use an 8.3 alias. The export publishes
        # the resolved spelling while retaining the exact report leaf.
        matched = glob.glob(pattern)
        self.assertEqual(matched, [str(destination.resolve())])
        self.assertTrue(Path(matched[0]).samefile(destination))
        self.assertIn('[d-d]ependency-graph-reports', pattern)
        (destination.parent / 'other.json').write_bytes(b'{}')
        report.write_bytes(b'{"changed_after_export":true}')
        self.assertEqual(destination.read_bytes(), raw)
        self.assertEqual(glob.glob(pattern), [str(destination.resolve())])

    def test_snapshot_export_rejects_missing_baseline_and_unsafe_destinations_before_verification(self):
        report, destination, output, command, env = self.snapshot_export_fixture()
        destination.write_bytes(b'existing destination')
        missing_baseline = command[:2] + command[4:]
        cases = (
            (missing_baseline, 'pre-generation source baseline'),
            (command, 'already exists'),
            (command[:-1] + [str(self.root / source.REPORT_PATH)], 'outside the project'),
            (command[:-1] + [str(destination.parent / 'different.json')], 'absolute report destination'),
            (command[:-1] + [str(self.metadata / destination.name)], 'absolute report destination'),
        )
        for changed, reason in cases:
            with self.subTest(reason=reason), mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(source, 'verify', side_effect=AssertionError('source read too early')) as verify, \
                    self.assertRaisesRegex(ValueError, reason):
                source.main(changed)
            verify.assert_not_called()
        self.assertEqual(destination.read_bytes(), b'existing destination')

    def test_snapshot_export_rejects_modified_checked_bytes_before_copying(self):
        report, destination, output, command, env = self.snapshot_export_fixture()
        output.write_text('existing output\n', encoding='utf-8')
        raw = report.read_bytes()
        state = report.stat()
        real_verify = source.verify

        def changed_after_verification(*args, **kwargs):
            result = real_verify(*args, **kwargs)
            report.write_bytes(raw.replace(b'sha', b'SHA', 1))
            os.utime(report, ns=(state.st_atime_ns, state.st_mtime_ns))
            return result

        stdout = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), redirect_stdout(stdout), \
                mock.patch.object(source, 'verify', side_effect=changed_after_verification), \
                self.assertRaisesRegex(ValueError, 'changed (before|during) export'):
            source.main(command)
        self.assertEqual(stdout.getvalue(), '')
        self.assertEqual(output.read_text(encoding='utf-8'), 'existing output\n')
        self.assertFalse(destination.exists())

    def test_snapshot_reader_rejects_path_substitution_before_opening(self):
        report, destination, output, command, env = self.snapshot_export_fixture()
        raw = report.read_bytes()
        real_open = Path.open
        replaced = []

        def open_with_substitution(path, *args, **kwargs):
            if path == report and args and args[0] == 'rb' and not replaced:
                report.rename(report.with_suffix('.previous'))
                with real_open(report, 'wb') as stream:
                    stream.write(raw)
                replaced.append(True)
            return real_open(path, *args, **kwargs)

        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(Path, 'open', open_with_substitution), \
                self.assertRaisesRegex(ValueError, 'snapshot changed before verification'):
            source.main(command)
        self.assertEqual(replaced, [True])
        self.assertFalse(destination.exists())
        self.assertEqual(output.read_text(encoding='utf-8'), '')

    def test_snapshot_export_write_exclusion_precedes_upload_output(self):
        report, destination, output, command, env = self.snapshot_export_fixture()
        expected = report.read_bytes()
        output.write_text('existing output\n', encoding='utf-8')
        real_link = source.link_verified_artifact
        blocked = []

        def corrupt_export(reader, staging, target):
            result = real_link(reader, staging, target)
            blocked_artifact_write(self, target)
            blocked.append(True)
            return result

        stdout = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), redirect_stdout(stdout), \
                mock.patch.object(source, 'link_verified_artifact', side_effect=corrupt_export):
            if sys.platform == 'linux':
                with self.assertRaisesRegex(ValueError, '^build artifact write exclusion was lost$'):
                    source.main(command)
            else:
                self.assertEqual(source.main(command), 0)
        self.assertEqual(blocked, [True])
        if sys.platform == 'linux':
            self.assertEqual(stdout.getvalue(), '')
            self.assertEqual(output.read_text(encoding='utf-8'), 'existing output\n')
        else:
            record = json.loads(stdout.getvalue().splitlines()[-1])['dependency_snapshot_export']
            self.assertEqual(record['sha256'], hashlib.sha256(expected).hexdigest())
            self.assertTrue(output.read_text(encoding='utf-8').startswith('existing output\nsnapshot='))
        self.assertTrue(destination.is_file())
        self.assertEqual(destination.read_bytes(), expected)
        self.assertTrue(self.assert_retained_staging(destination.parent).samefile(destination))

    def test_snapshot_export_refuses_glob_ancestor_and_preserves_a_matching_sibling(self):
        report, _, output, command, env = self.snapshot_export_fixture()
        destination = self.metadata / 'report[1]' / source.REPORT_PATH
        sibling = self.metadata / 'report1' / source.REPORT_PATH
        destination.parent.mkdir(parents=True)
        sibling.parent.mkdir(parents=True)
        sibling.write_bytes(b'unverified sibling bytes')
        old_pattern = destination.parent.parent / ('[d-d]' + source.REPORT_PATH.parent.name[1:]) / destination.name
        self.assertEqual(glob.glob(str(old_pattern)), [str(sibling)])
        output.write_text('preserved output\n', encoding='utf-8')
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), redirect_stdout(stdout), \
                self.assertRaisesRegex(ValueError, 'glob metacharacters'):
            source.main(command[:-1] + [str(destination)])
        self.assertFalse(destination.exists())
        self.assertEqual(list(destination.parent.iterdir()), [])
        self.assertEqual(sibling.read_bytes(), b'unverified sibling bytes')
        self.assertEqual(output.read_text(encoding='utf-8'), 'preserved output\n')
        self.assertEqual(stdout.getvalue(), '')
        self.assertTrue(report.is_file())

    def test_artifact_destinations_refuse_each_glob_metacharacter_before_file_access(self):
        for character in '[]*?' + ('\\' if os.name != 'nt' else ''):
            for snapshot in (False, True):
                destination = self.metadata / ('unsafe' + character + 'ancestor') / (
                    source.REPORT_PATH if snapshot else Path('selected-artifact.jar'))
                with self.subTest(character=character, snapshot=snapshot), \
                        mock.patch.object(Path, 'lstat', side_effect=AssertionError('unexpected path access')), \
                        self.assertRaisesRegex(ValueError, 'glob metacharacters'):
                    source.artifact_destination(self.root, destination, snapshot=snapshot)

    def test_artifact_destination_rechecks_glob_characters_after_parent_resolution(self):
        parent = self.metadata / 'safe-spelling'
        parent.mkdir()
        canonical = self.metadata / 'report[1]'
        canonical.mkdir()
        real_resolve = Path.resolve

        def resolve(path, *args, **kwargs):
            return canonical if path == parent else real_resolve(path, *args, **kwargs)

        with mock.patch.object(Path, 'resolve', resolve), \
                self.assertRaisesRegex(ValueError, 'resolved build artifact destination.*glob metacharacters'):
            source.artifact_destination(self.root, parent / 'selected-artifact.jar')
        self.assertEqual(list(canonical.iterdir()), [])
        self.assertEqual(list(parent.iterdir()), [])

    def test_snapshot_export_retains_standalone_mode_and_requires_actions_output_upfront(self):
        report, destination, output, command, env = self.snapshot_export_fixture()
        env.pop('GITHUB_OUTPUT')
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, {**env, 'GITHUB_ACTIONS': 'true'}, clear=True), \
                self.assertRaisesRegex(ValueError, 'GITHUB_OUTPUT is required'):
            source.main(command)
        self.assertFalse(destination.exists())
        with mock.patch.dict(os.environ, env, clear=True), redirect_stdout(stdout):
            self.assertEqual(source.main(command), 0)
        self.assertEqual(destination.read_bytes(), report.read_bytes())
        self.assertEqual(len(stdout.getvalue().splitlines()), 2)

    def test_cli_accepts_the_same_report_through_a_canonical_parent_alias(self):
        report, command, env = self.snapshot_command()
        if os.name == 'nt':
            import ctypes
            from ctypes import wintypes
            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            short_path = kernel.GetShortPathNameW
            short_path.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
            short_path.restype = wintypes.DWORD
            size = short_path(str(report.parent.resolve()), None, 0)
            if not size:
                raise ctypes.WinError(ctypes.get_last_error())
            buffer = ctypes.create_unicode_buffer(size)
            length = short_path(str(report.parent.resolve()), buffer, size)
            if not length or length >= size:
                raise ctypes.WinError(ctypes.get_last_error())
            parent = Path(buffer.value)
            if parent == parent.resolve():
                self.skipTest('filesystem does not provide a distinct Windows short directory name')
        else:
            # Keep the spelling alias outside the verified source inventory.
            # An extra directory link inside the checkout is an untracked input.
            parent = self.metadata / 'report-parent-alias'
            parent.symlink_to(report.parent, target_is_directory=True)
        alias = parent / report.name
        self.assertTrue(alias.samefile(report))
        self.assertNotEqual(alias.absolute(), report.resolve(), 'control must use a distinct parent spelling')
        result = subprocess.run([*command, str(alias)], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_cli_rejects_a_redirected_report_even_with_identical_payload(self):
        report, command, env = self.snapshot_command()
        other = self.root / 'other-reports' / report.name
        other.parent.mkdir()
        other.write_bytes(report.read_bytes())
        result = subprocess.run([*command, str(other)], env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('output path mismatch', result.stderr)
        report.unlink()
        try:
            report.symlink_to(other)
        except OSError as error:
            if os.name == 'nt' and getattr(error, 'winerror', None) == 1314:
                self.skipTest('Windows symbolic-link privilege is unavailable')
            raise
        result = subprocess.run([*command, str(report)], env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('output path mismatch', result.stderr)

    def require_dependency_workflow(self, workflow):
        document = parse_workflow(workflow)
        self.assertEqual(document['permissions'], {'contents': 'read'})
        build_checkout = document['jobs']['build']['steps'][0]
        self.assertEqual(build_checkout['with'], {'persist-credentials': False,
                          'ref': '${{ github.event.pull_request.head.sha || github.sha }}'})
        job = document['jobs']['dependency-graph']
        self.assertNotIn('permissions', job)
        self.assertNotIn('if', job)
        self.assertNotIn('continue-on-error', job)
        required = ['Load dependency tooling from the workflow revision', 'Verify Gradle wrapper checksums',
                    'Verify dependency producer checkout identity', 'Generate dependency snapshot',
                    'Verify generated dependency snapshot identity', 'Upload verified dependency snapshot']
        ordered = job['steps']
        self.assertEqual([step.get('name') for step in ordered], [None, None, None, *required])
        for step, action in zip(ordered[:3], ('checkout', 'setup-java', 'setup-python')):
            self.assertTrue(str(step.get('uses', '')).startswith('actions/' + action + '@'))
        self.assertEqual(ordered[0]['with'], {'persist-credentials': False,
                          'ref': '${{ github.event.pull_request.head.sha || github.sha }}'})
        uploads = [index for index, step in enumerate(ordered)
                   if str(step.get('uses', '')).startswith('actions/upload-artifact@')]
        self.assertEqual(uploads, [len(ordered) - 1], 'only the verified snapshot may be uploaded')
        steps = {step['name']: step for step in ordered[3:]}
        for step in ordered:
            self.assertNotIn('continue-on-error', step)
            self.assertNotIn('working-directory', step)
            if step is not ordered[-1]:
                self.assertNotIn('if', step)
        tooling, wrapper, preflight, generation, validation, upload = [steps[name] for name in required]
        self.assertEqual(tooling['id'], 'dependency-tooling')
        self.assertEqual(tooling['shell'], 'python')
        self.assertIn("(root / 'dependency-graph-reports').mkdir()", tooling['run'])
        self.assertEqual(wrapper['run'],
                         'python "$DEPENDENCY_TOOLING/scripts/verify_gradle_wrapper.py" --root "$GITHUB_WORKSPACE"')
        check = 'python "$DEPENDENCY_TOOLING/scripts/verify_dependency_snapshot_source.py" --project-root "$GITHUB_WORKSPACE"'
        self.assertEqual(preflight['run'], check + ' --write-source-manifest "$DEPENDENCY_TOOLING/source-manifest.json"')
        self.assertEqual(validation['run'], check + ' --source-manifest "$DEPENDENCY_TOOLING/source-manifest.json"'
                         ' --snapshot "$DEPENDENCY_SNAPSHOT"'
                         ' --snapshot-artifact "$DEPENDENCY_TOOLING/dependency-graph-reports/ci-dependency-graph.json"')
        self.assertEqual(validation['id'], 'dependency-source')
        for step in (wrapper, preflight, validation):
            self.assertEqual(step['env']['DEPENDENCY_TOOLING'], '${{ steps.dependency-tooling.outputs.root }}')
            self.assertEqual(step['shell'], 'bash')
        self.assertEqual(validation['env']['DEPENDENCY_SNAPSHOT'],
                         '${{ steps.dependency-producer.outputs.dependency-graph-file }}')
        self.assertEqual(generation['id'], 'dependency-producer')
        properties = (ROOT / 'gradle.properties').read_text(encoding='utf-8')
        versions = re.findall(r'(?m)^[ \t]*minecraft_version[ \t]*=[ \t]*([^\s#]+)[ \t]*$', properties)
        self.assertEqual(len(versions), 1, 'expected one Minecraft build version')
        action_pin = ('e8fca55a592a1b6a1217db26eec54c8faaf5aceb' if versions[0] in ('1.21.11', '26.1', '26.3')
                      else '8da46b539cd8fe6ab27ca75128919a18d757604c')
        self.assertEqual(generation['uses'],
                         'gradle/actions/dependency-submission@' + action_pin)
        self.assertEqual(generation['with'], {
            'cache-provider': 'basic', 'cache-read-only': True, 'validate-wrappers': True,
            'build-root-directory': '${{ github.workspace }}', 'dependency-graph': 'generate', 'github-token': '',
            'additional-arguments': '--no-daemon --console=plain --stacktrace --init-script '
                                    '"${{ steps.dependency-tooling.outputs.root }}/.github/gradle/no-github-credentials.init.gradle"'})
        self.assertEqual(upload['if'], '${{ success() }}')
        self.assertEqual(upload['uses'], 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9')
        self.assertEqual(upload['with'], {
            'name': 'dependency-graph_ci-dependency-graph.json',
            'path': '${{ steps.dependency-source.outputs.snapshot }}',
            'if-no-files-found': 'error', 'retention-days': 14})
        return steps

    def require_build_source_workflow(self, workflow):
        document = parse_workflow(workflow)
        build = document['jobs']['build']
        steps = build['steps']
        named = {step.get('name'): step for step in steps if step.get('name')}
        tooling = named['Load build source verifier from the workflow revision']
        before = named['Verify exact build source before execution']
        after = named['Verify exact build source and committed receipt']
        command = ('python "$BUILD_TOOLING/scripts/verify_dependency_snapshot_source.py" '
                   '--project-root "$GITHUB_WORKSPACE"')
        self.assertEqual(tooling['id'], 'build-tooling')
        self.assertEqual(tooling['shell'], 'python')
        self.assertIn("revision = os.environ['GITHUB_WORKFLOW_SHA']", tooling['run'])
        self.assertIn("for path in ('scripts/verify_dependency_snapshot_source.py',", tooling['run'])
        self.assertIn("'scripts/export_retained_matrix_diagnostics.py'):", tooling['run'])
        self.assertEqual(before['run'], command + ' --write-source-manifest "$BUILD_TOOLING/source-manifest.json"')
        self.assertEqual(before['id'], 'build-preflight')
        self.assertEqual(after['id'], 'build-source')
        self.assertEqual(after['run'], command + ' --source-manifest "$BUILD_TOOLING/source-manifest.json" '
                         '--build-receipt --build-artifact "$BUILD_TOOLING/selected-artifact.jar" '
                         '--build-report-dir "$BUILD_TOOLING"')
        for step in (tooling, before, after):
            self.assertNotIn('if', step)
            self.assertNotIn('continue-on-error', step)
            self.assertNotIn('working-directory', step)
        for step in (before, after):
            self.assertEqual(step['env'], {'BUILD_TOOLING': '${{ steps.build-tooling.outputs.root }}'})
            self.assertEqual(step['shell'], 'bash')
        self.assertLess(steps.index(tooling), steps.index(before))
        self.assertLess(steps.index(before), steps.index(named['Verify Gradle wrapper checksums']))
        for step in steps:
            if str(step.get('uses', '')).startswith('gradle/actions/'):
                self.assertLess(steps.index(before), steps.index(step))
            if str(step.get('uses', '')).startswith('actions/upload-artifact@'):
                self.assertLess(steps.index(after), steps.index(step))
        for name in ('Clean build and verify mod (Linux)', 'Clean build through Windows entry point'):
            self.assertLess(steps.index(before), steps.index(named[name]))
        for name in ('Validate complete local build and receipt (Linux)',
                     'Validate complete local build through Windows entry point'):
            self.assertLess(steps.index(before), steps.index(named[name]))
            self.assertLess(steps.index(named[name]), steps.index(after))
        self.assertNotIn('Select committed validated JAR', named)
        head_uploaded = named['Upload distributable mod']
        self.assertLess(steps.index(after), steps.index(head_uploaded))
        self.assertNotIn('if', head_uploaded)
        self.assertNotIn('continue-on-error', head_uploaded)
        self.assertEqual(head_uploaded['with']['name'], 'head-mod-${{ runner.os }}-${{ github.run_attempt }}')
        self.assertEqual(head_uploaded['with']['path'], '${{ steps.build-source.outputs.jar }}')
        self.assertEqual(head_uploaded['with']['if-no-files-found'], 'error')
        head_reports = named['Upload receipt-bound verification reports']
        self.assertLess(steps.index(after), steps.index(head_reports))
        self.assertNotIn('if', head_reports)
        self.assertNotIn('continue-on-error', head_reports)
        self.assertEqual(head_reports['with']['name'], 'head-reports-${{ runner.os }}-${{ github.run_attempt }}')
        self.assertEqual(head_reports['with']['path'].splitlines(), [
            '${{ steps.build-source.outputs.report_mixin }}', '${{ steps.build-source.outputs.report_mod }}'])
        self.assertEqual(head_reports['with']['if-no-files-found'], 'error')
        ordinary = named['Upload ordinary build diagnostics']
        self.assertEqual(ordinary['if'], 'always()')
        self.assertEqual(ordinary['with']['path'].splitlines(), [
            'build/reports/', 'build/test-results/', '.local-validation/work/*/build/reports/',
            '.local-validation/work/*/build/test-results/'])
        selector = named['Select the proved private ordinary candidate']
        self.assertEqual(selector['id'], 'ordinary-candidate')
        self.assertNotIn('if', selector)
        self.assertEqual(selector['shell'], 'bash')
        self.assertNotIn('continue-on-error', selector)
        self.assertEqual(selector['run'], 'python scripts/select_private_candidate.py --github-output')
        self.assertLess(steps.index(named['Clean build through Windows entry point']), steps.index(selector))
        api = named['Verify packaged game and library APIs']
        self.assertEqual(api['env']['ORDINARY_JAR'], '${{ steps.ordinary-candidate.outputs.jar }}')
        self.assertEqual(api['run'], 'python scripts/verify_supported_apis.py --jar "$ORDINARY_JAR"')
        self.assertNotIn('if', api)
        self.assertNotIn('continue-on-error', api)
        self.assertLess(steps.index(selector), steps.index(api))
        self.assertEqual(ordinary['with']['if-no-files-found'], 'ignore')
        head_diagnostics = named['Upload verification reports and failure diagnostics']
        self.assertEqual(head_diagnostics['if'], 'always()')
        retry_name = 'Retry proved matrix diagnostic retention'
        self.assertEqual(sum(step.get('name') == retry_name for step in steps), 1)
        retry = named[retry_name]
        self.require_diagnostic_retry_step(retry, retry_name, 'matrix-diagnostics',
            "${{ always() && steps.build-preflight.outcome == 'success' && (steps.build-source.outcome == 'success' || (steps.build-source.outcome == 'skipped' && (steps.validate-linux.outcome == 'failure' || steps.validate-windows.outcome == 'failure'))) && (steps.validate-linux.outcome == 'success' || steps.validate-linux.outcome == 'failure' || steps.validate-windows.outcome == 'success' || steps.validate-windows.outcome == 'failure') }}")
        self.assertEqual(named['Validate complete local build and receipt (Linux)']['id'], 'validate-linux')
        self.assertEqual(named['Validate complete local build through Windows entry point']['id'], 'validate-windows')
        self.assertEqual(steps.index(retry) + 1, steps.index(head_diagnostics))
        self.assertIs(head_diagnostics['with']['include-hidden-files'], True)
        self.assertEqual(head_diagnostics['with']['path'].splitlines(), [
            'hs_err_pid*.log',
            '.local-validation/latest-attempt.json', '.local-validation/last-validated.json',
            '.local-validation/mixin-matrix/diagnostics-*.json',
            '.local-validation/validated/*/receipt.json',
            '.local-validation/validated/*/files/reports/', '.local-validation/validated/*/files/test-results/',
            '.local-validation/recovery/*/attempt.json',
            '.local-validation/recovery/*/rejected-build/reports/',
            '.local-validation/recovery/*/rejected-build/test-results/',
            '.local-validation/work/*/build/reports/', '.local-validation/work/*/build/test-results/',
            '!**/*.[jJ][aA][rR]'])
        crashes = named['Upload Gradle JVM crash reports']
        self.assertEqual(crashes['with']['path'], '${{ env.GRADLE_USER_HOME }}/daemon/**/hs_err_pid*.log')
        self.assertEqual([step for step in steps
                          if str(step.get('uses', '')).startswith('actions/upload-artifact@')],
                         [head_uploaded, head_reports, ordinary, head_diagnostics,
                          named['Upload checked retained matrix diagnostics'], crashes],
                         'head uploads must contain only the verified JAR and report diagnostics')
        self.require_checked_matrix_upload(named['Upload checked retained matrix diagnostics'],
                                           'matrix-diagnostics', 'retained-matrix-diagnostics')
        merge = document['jobs']['merge-integration']
        self.assertEqual(merge['needs'], 'build')
        self.assertEqual(merge['if'], "${{ github.event_name == 'pull_request' }}")
        self.assertEqual(merge['strategy'], {'fail-fast': False,
                         'matrix': {'os': ['ubuntu-latest', 'windows-latest']}})
        self.assertEqual(merge['runs-on'], '${{ matrix.os }}')
        self.assertNotIn('continue-on-error', merge)
        merged = merge['steps']
        self.assertEqual(merged[0]['with'], {'persist-credentials': False,
                         'ref': '${{ github.sha }}', 'fetch-depth': 2})
        merge_named = {step.get('name'): step for step in merged if step.get('name')}
        self.assertEqual(merge_named['Load build source verifier from the workflow revision'], tooling)
        merge_before = merge_named['Verify current PR merge source and tree']
        merge_after = merge_named['Verify complete PR merge integration']
        self.assertEqual(merge_before['id'], 'merge-source')
        self.assertEqual(merge_before['run'], command + ' --source-kind merge --write-source-manifest '
                         '"$BUILD_TOOLING/source-manifest.json" --write-merge-output')
        self.assertEqual(merge_after['run'], command + ' --source-kind merge --source-manifest '
                         '"$BUILD_TOOLING/source-manifest.json" --require-merge-result '
                         '--build-artifact "$BUILD_TOOLING/selected-artifact.jar" '
                         '--build-report-dir "$BUILD_TOOLING"')
        self.assertEqual(merge_after['id'], 'merge-validation')
        for step in (merge_before, merge_after):
            self.assertEqual(step['env'], {'BUILD_TOOLING': '${{ steps.build-tooling.outputs.root }}',
                                          'EXACT_HEAD_BUILD_RESULT': '${{ needs.build.result }}'})
            self.assertEqual(step['shell'], 'bash')
            self.assertNotIn('if', step)
            self.assertNotIn('continue-on-error', step)
        expected_java = [dict(step, **{'if': "steps.merge-source.outputs.tree_equal == 'false'"})
                         for step in steps if str(step.get('uses', '')).startswith('actions/setup-java@')]
        actual_java = [step for step in merged if str(step.get('uses', '')).startswith('actions/setup-java@')]
        self.assertEqual(actual_java, expected_java, 'the differing-tree path needs the same runtime matrix')
        def runtime_step(step):
            return (str(step.get('uses', '')).startswith('actions/setup-java@') or
                    'JAVA8_HOME=' in str(step.get('run', '')))
        self.assertEqual([step for step in merged if runtime_step(step)],
                         [dict(step, **{'if': "steps.merge-source.outputs.tree_equal == 'false'"})
                          for step in steps if runtime_step(step)],
                         'legacy runtime exports must remain between their Java setup steps')
        metadata = json.loads((ROOT / 'src/main/resources/fabric.mod.json').read_text(encoding='utf-8-sig'))
        minimum = int(metadata['depends']['java'].removeprefix('>='))
        expected_versions = {8: [8, 11, 25], 16: [16, 17, 25], 17: [17, 25],
                             21: [21, 25], 25: [25]}[minimum]
        provisioned = [step for step in steps if str(step.get('uses', '')).startswith('actions/setup-java@')]
        self.assertEqual([int(str(step['with']['java-version']).split('.')[0]) for step in provisioned],
                         expected_versions, 'runtime provisioning must match the declared Java family')
        exports = [step for step in steps if 'JAVA8_HOME=' in str(step.get('run', ''))]
        self.assertEqual(len(exports), 1 if minimum == 8 else 0,
                         'the legacy Java family requires its own Java 8 export')
        if minimum == 8:
            self.assertEqual(exports[0]['shell'], 'pwsh')
            self.assertEqual(exports[0]['run'].strip(),
                             "if (-not $env:JAVA_HOME) { throw 'Java 8 runtime unavailable' }\n"
                             '"JAVA8_HOME=$env:JAVA_HOME" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append')
            self.assertLess(steps.index(provisioned[0]), steps.index(exports[0]))
            self.assertLess(steps.index(exports[0]), steps.index(provisioned[1]))
        for runtime in (step for step in steps if runtime_step(step)):
            for name in ('Clean build and verify mod (Linux)', 'Clean build through Windows entry point',
                         'Validate complete local build and receipt (Linux)',
                         'Validate complete local build through Windows entry point'):
                self.assertLess(steps.index(runtime), steps.index(named[name]))
        for platform in ('Linux', 'Windows'):
            step = merge_named['Validate complete merged tree (' + platform + ')']
            self.assertEqual(step['if'], "steps.merge-source.outputs.tree_equal == 'false' && runner.os == '" + platform + "'")
            self.assertNotIn('continue-on-error', step)
            self.assertLess(merged.index(merge_before), merged.index(step))
            self.assertLess(merged.index(step), merged.index(merge_after))
            for runtime in (item for item in merged if runtime_step(item)):
                self.assertLess(merged.index(merge_before), merged.index(runtime),
                                'conditional runtime provisioning must follow the merge source decision')
                self.assertLess(merged.index(runtime), merged.index(step),
                                'all runtime provisioning must precede merged-tree execution')
            self.assertIn('--validate --stacktrace --warning-mode=all', step['run'])
            self.assertEqual(step['env'], {'MIXIN_RUNTIME_ARTIFACT_DIR': '${{ runner.temp }}/mixin-fixtures'})
        self.assertEqual(merge_named['Validate complete merged tree (Linux)']['run'],
                         'python scripts/local_build.py --validate --stacktrace --warning-mode=all')
        self.assertEqual(merge_named['Validate complete merged tree (Windows)']['run'],
                         '& "$env:GITHUB_WORKSPACE\\Build-Windows.bat" --validate --stacktrace --warning-mode=all')
        self.assertNotIn('Select committed merged-tree JAR', merge_named)
        uploaded = merge_named['Upload verified merged-tree JAR']
        self.assertEqual(uploaded['if'], "steps.merge-source.outputs.tree_equal == 'false'")
        self.assertNotIn('continue-on-error', uploaded)
        self.assertLess(merged.index(merge_after), merged.index(uploaded))
        self.assertEqual(uploaded['with']['name'], 'merge-mod-${{ runner.os }}-${{ github.run_attempt }}')
        self.assertEqual(uploaded['with']['path'], '${{ steps.merge-validation.outputs.jar }}')
        self.assertEqual(uploaded['with']['if-no-files-found'], 'error')
        merge_reports = merge_named['Upload receipt-bound merged-tree reports']
        self.assertEqual(merge_reports['if'], "steps.merge-source.outputs.tree_equal == 'false'")
        self.assertNotIn('continue-on-error', merge_reports)
        self.assertLess(merged.index(merge_after), merged.index(merge_reports))
        self.assertEqual(merge_reports['with']['name'], 'merge-reports-${{ runner.os }}-${{ github.run_attempt }}')
        self.assertEqual(merge_reports['with']['path'].splitlines(), [
            '${{ steps.merge-validation.outputs.report_mixin }}', '${{ steps.merge-validation.outputs.report_mod }}'])
        self.assertEqual(merge_reports['with']['if-no-files-found'], 'error')
        diagnostics = merge_named['Upload merge integration diagnostics']
        self.assertEqual(diagnostics['if'], "${{ always() && steps.merge-source.outputs.tree_equal == 'false' }}")
        retry_name = 'Retry proved merge matrix diagnostic retention'
        self.assertEqual(sum(step.get('name') == retry_name for step in merged), 1)
        retry = merge_named[retry_name]
        self.require_diagnostic_retry_step(retry, retry_name, 'merge-matrix-diagnostics',
            "${{ always() && steps.merge-source.outcome == 'success' && steps.merge-source.outputs.tree_equal == 'false' && (steps.merge-validation.outcome == 'success' || (steps.merge-validation.outcome == 'skipped' && (steps.merge-validate-linux.outcome == 'failure' || steps.merge-validate-windows.outcome == 'failure'))) && (steps.merge-validate-linux.outcome == 'success' || steps.merge-validate-linux.outcome == 'failure' || steps.merge-validate-windows.outcome == 'success' || steps.merge-validate-windows.outcome == 'failure') }}")
        self.assertEqual(merge_named['Validate complete merged tree (Linux)']['id'], 'merge-validate-linux')
        self.assertEqual(merge_named['Validate complete merged tree (Windows)']['id'], 'merge-validate-windows')
        self.assertEqual(retry['run'], named['Retry proved matrix diagnostic retention']['run'])
        self.assertEqual(merged.index(retry) + 1, merged.index(diagnostics))
        self.assertIs(diagnostics['with']['include-hidden-files'], True)
        self.assertEqual(diagnostics['with']['name'], 'merge-diagnostics-${{ runner.os }}-${{ github.run_attempt }}')
        self.assertEqual(diagnostics['with']['path'].splitlines(), [
            '.local-validation/latest-attempt.json', '.local-validation/mixin-matrix/diagnostics-*.json',
            '.local-validation/validated/*/receipt.json',
            '.local-validation/validated/*/files/reports/', '.local-validation/validated/*/files/test-results/',
            '.local-validation/work/*/build/reports/', '.local-validation/work/*/build/test-results/',
            '.local-validation/recovery/*/rejected-build/reports/',
            '.local-validation/recovery/*/rejected-build/test-results/', '!**/*.[jJ][aA][rR]'])
        self.assertEqual([step for step in merged
                          if str(step.get('uses', '')).startswith('actions/upload-artifact@')],
                         [uploaded, merge_reports, diagnostics,
                          merge_named['Upload checked retained merge matrix diagnostics']],
                         'merge uploads must contain only the verified JAR and report diagnostics')
        self.require_checked_matrix_upload(merge_named['Upload checked retained merge matrix diagnostics'],
                                           'merge-matrix-diagnostics', 'retained-merge-matrix-diagnostics')

    def require_diagnostic_retry_step(self, step, name, identity, condition):
        self.assertEqual(set(step), {'name', 'id', 'if', 'continue-on-error', 'env', 'shell', 'run'})
        self.assertEqual(step['name'], name)
        self.assertEqual(step['id'], identity)
        self.assertEqual(step['if'], condition)
        self.assertIs(step['continue-on-error'], True)
        environment = {'MATRIX_DIAGNOSTICS_EXPORT_PARENT': '${{ runner.temp }}',
                       'BUILD_TOOLING': '${{ steps.build-tooling.outputs.root }}',
                       'DIAGNOSTICS_SOURCE_KIND': 'merge' if identity.startswith('merge-') else 'head'}
        if identity.startswith('merge-'):
            environment['EXACT_HEAD_BUILD_RESULT'] = '${{ needs.build.result }}'
        self.assertEqual(step['env'], environment)
        self.assertEqual(step['shell'], 'python -I {0}')
        self.assertIn('--retain-matrix-diagnostics', step['run'])
        self.assertIn("record.get('matrix_diagnostics_retention_pending') is True", step['run'])
        self.assertIn("capabilities = ('checked-v1', 'checked-v2')", step['run'])
        self.assertIn("record.get('matrix_diagnostics_export') in capabilities", step['run'])
        self.assertIn("subprocess.run([sys.executable, '-I', str(tooling / 'scripts/verify_dependency_snapshot_source.py')", step['run'])
        self.assertIn("'--source-manifest', str(tooling / 'source-manifest.json')], check=True)", step['run'])
        self.assertLess(step['run'].index('subprocess.run('), step['run'].index('--retain-matrix-diagnostics'))
        self.assertIn("tooling / 'scripts/export_retained_matrix_diagnostics.py'", step['run'])
        self.assertIn("retention_environment.pop('MATRIX_DIAGNOSTICS_EXPORT_PARENT', None)", step['run'])
        self.assertIn("retention_environment.pop('GITHUB_OUTPUT', None)", step['run'])
        self.assertIn("'--retain-matrix-diagnostics'], env=retention_environment)", step['run'])
        self.assertIn('sys.exit(retention_result or export_result)', step['run'])
        compile(step['run'], '<diagnostic retry workflow>', 'exec')

    def require_checked_matrix_upload(self, step, identity, name):
        self.assertEqual(step['if'], "${{ always() && steps." + identity + ".outputs.matrix_diagnostics != '' }}")
        self.assertTrue(step['uses'].startswith('actions/upload-artifact@'))
        self.assertIs(step['continue-on-error'], True)
        self.assertEqual(step['with'], {
            'name': name + '-${{ runner.os }}-${{ github.run_attempt }}',
            'path': '${{ steps.' + identity + '.outputs.matrix_diagnostics }}',
            'if-no-files-found': 'error', 'include-hidden-files': True, 'retention-days': 7})

    def test_workflow_retries_only_proved_diagnostics_immediately_before_each_diagnostic_upload(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.require_build_source_workflow(workflow)
        blocks = [re.search(r'^      - name: ' + re.escape(name) + r'\n.*?(?=^      - )',
                            workflow, re.M | re.S).group()
                  for name in ('Retry proved matrix diagnostic retention',
                               'Retry proved merge matrix diagnostic retention')]
        mutations = []
        for block in blocks:
            mutations.extend([
                workflow.replace(block, ''),
                workflow.replace(block, block + block),
                workflow.replace(block, block.replace('always()', 'success()')),
                workflow.replace(block, block.replace('--retain-matrix-diagnostics', '--preview')),
                workflow.replace(block, block.replace('continue-on-error: true', 'continue-on-error: false')),
                workflow.replace(block, block.replace("outcome == 'success'", "outcome != 'failure'", 1)),
                workflow.replace(block, block + '        working-directory: unverified-workspace\n')])
        for name in ('Upload checked retained matrix diagnostics', 'Upload checked retained merge matrix diagnostics'):
            block = re.search(r'^      - name: ' + re.escape(name) + r'\n.*?(?=^      - |^  [A-Za-z]|\Z)',
                              workflow, re.M | re.S).group()
            mutations.append(workflow.replace(block, block.replace('if-no-files-found: error', 'if-no-files-found: ignore')))
            mutations.append(workflow.replace(block, block.replace('outputs.matrix_diagnostics }}', 'outputs.unchecked }}')))
        for number, changed in enumerate(mutations):
            with self.subTest(mutation=number):
                self.assertNotEqual(changed, workflow)
                with self.assertRaises((AssertionError, KeyError, ValueError)):
                    self.require_build_source_workflow(changed)

    def test_diagnostic_retry_condition_refuses_rejected_unstarted_or_cancelled_sources(self):
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        cases = [
            ('success', 'success', 'success', True),
            ('success', 'success', 'failure', True),
            ('success', 'skipped', 'failure', True),
            ('success', 'skipped', 'success', False),
            ('success', 'failure', 'success', False),
            ('success', 'cancelled', 'success', False),
            ('success', '', 'success', False),
            ('failure', 'skipped', 'failure', False),
            ('cancelled', 'skipped', 'failure', False),
            ('skipped', 'success', 'success', False),
            ('', 'success', 'success', False),
            ('success', 'success', 'skipped', False),
            ('success', 'success', 'cancelled', False),
            ('success', 'success', '', False),
        ]
        for role, before, after, validation in (
                ('build', 'build-preflight', 'build-source', 'validate'),
                ('merge-integration', 'merge-source', 'merge-validation', 'merge-validate')):
            step = next(item for item in workflow['jobs'][role]['steps']
                        if item.get('name', '').startswith('Retry proved'))
            for platform in ('linux', 'windows'):
                for initial, final, outcome, accepted in cases:
                    for tree_equal in ('false', 'true'):
                        with self.subTest(role=role, platform=platform, before=initial,
                                          after=final, validation=outcome, tree_equal=tree_equal):
                            values = {before + '.outcome': initial, after + '.outcome': final,
                                      validation + '-' + platform + '.outcome': outcome,
                                      'merge-source.outputs.tree_equal': tree_equal}
                            expression = step['if'][3:-2].strip()
                            expression = re.sub(r'steps\.([a-z-]+\.(?:outcome|outputs\.tree_equal))',
                                                lambda match: repr(values.get(match[1], 'skipped')), expression)
                            expression = expression.replace('always()', 'True').replace('&&', 'and').replace('||', 'or')
                            self.assertNotIn('steps.', expression)
                            actual = eval(expression, {'__builtins__': {}}, {})
                            self.assertIs(actual, accepted and (role == 'build' or tree_equal == 'false'))

    def test_diagnostic_retry_executes_actual_guard_against_older_and_pending_heads(self):
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        identity = 'a' * 32
        cases = [
            ('absent', None, None, False),
            ('legacy', {'id': identity}, None, False),
            ('false', {'id': identity, 'matrix_diagnostics_retention_pending': False}, None, False),
            ('nonboolean', {'id': identity, 'matrix_diagnostics_retention_pending': 1}, None, False),
            ('legacy-pending', {'id': identity, 'matrix_diagnostics_retention_pending': True}, None, False),
            ('pending', {'id': identity, 'matrix_diagnostics_export': 'checked-v1',
                         'matrix_diagnostics_retention_pending': True}, None, True),
            ('recovery-pending', {'id': identity},
             {'id': identity, 'matrix_diagnostics_export': 'checked-v1',
              'matrix_diagnostics_retention_pending': True}, True),
            ('legacy-recovery-pending', {'id': identity},
             {'id': identity, 'matrix_diagnostics_retention_pending': True}, False),
            ('split-capability-pending', {'id': identity, 'matrix_diagnostics_export': 'checked-v1'},
             {'id': identity, 'matrix_diagnostics_retention_pending': True}, False),
            ('legacy-retained', {'id': identity, 'retained_matrix_diagnostics': [{'path': 'checked'}]}, None, False),
            ('retained', {'id': identity, 'matrix_diagnostics_export': 'checked-v1',
                          'retained_matrix_diagnostics': [{'path': 'checked'}]}, None, True),
            ('exact-path-capability', {'id': identity, 'matrix_diagnostics_export': 'checked-v2',
                                       'matrix_diagnostics_retention_pending': True}, None, True),
            ('empty-capability', {'id': identity, 'matrix_diagnostics_export': 'checked-v1'}, None, False),
            ('unknown-capability', {'id': identity, 'matrix_diagnostics_export': 'checked-v3',
                                    'matrix_diagnostics_retention_pending': True}, None, False),
            ('nonboolean-capable', {'id': identity, 'matrix_diagnostics_export': 'checked-v1',
                                   'matrix_diagnostics_retention_pending': 1}, None, False),
        ]
        for role in ('build', 'merge-integration'):
            step = next(item for item in workflow['jobs'][role]['steps']
                        if item.get('name', '').startswith('Retry proved'))
            for label, latest, recovered, expected in cases:
                with self.subTest(role=role, case=label), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    environment, source_checked, exported = self.diagnostic_retry_tooling(root)
                    environment['DIAGNOSTICS_SOURCE_KIND'] = 'merge' if role == 'merge-integration' else 'head'
                    scripts = root / 'scripts'
                    scripts.mkdir()
                    marker = root / 'helper-called.json'
                    (scripts / 'local_build.py').write_text(
                        "import json, sys\nfrom pathlib import Path\n"
                        "Path('helper-called.json').write_text(json.dumps(sys.argv[1:]))\n"
                        "sys.exit(19)\n", encoding='utf-8')
                    if latest is not None:
                        state = root / '.local-validation'
                        state.mkdir()
                        (state / 'latest-attempt.json').write_text(json.dumps(latest), encoding='utf-8')
                        if recovered is not None:
                            recovery = state / 'recovery' / identity
                            recovery.mkdir(parents=True)
                            (recovery / 'attempt.json').write_text(json.dumps(recovered), encoding='utf-8')
                    result = subprocess.run([sys.executable, '-c', step['run']], cwd=root,
                                            env=environment, capture_output=True, text=True, timeout=10)
                    legacy_export = label in ('legacy-retained', 'pending', 'recovery-pending',
                                              'retained', 'exact-path-capability')
                    self.assertEqual(result.returncode, 19 if expected else 23 if legacy_export else 0, result.stderr)
                    self.assertTrue(source_checked.is_file(), 'the manifest must be rechecked before dispatch')
                    tooling = Path(environment['BUILD_TOOLING'])
                    kind = 'merge' if role == 'merge-integration' else 'head'
                    self.assertEqual(json.loads(source_checked.read_text(encoding='utf-8')), [
                        '--project-root', str(root.resolve()), '--source-kind', kind,
                        '--source-manifest', str(tooling / 'source-manifest.json')])
                    if legacy_export:
                        self.assertEqual(json.loads(exported.read_text(encoding='utf-8')), [
                            '--project-root', str(root.resolve()), '--source-kind', kind,
                            '--source-manifest', str(tooling / 'source-manifest.json'),
                            '--export-parent', environment['MATRIX_DIAGNOSTICS_EXPORT_PARENT']])
                    self.assertEqual(exported.is_file(), legacy_export)
                    self.assertEqual(marker.exists(), expected)
                    if expected:
                        self.assertEqual(json.loads(marker.read_text()), ['--retain-matrix-diagnostics'])

    def diagnostic_retry_tooling(self, root, source_exit=0):
        tooling = Path(tempfile.mkdtemp(prefix='workflow-diagnostic-test-')).resolve()
        self.addCleanup(shutil.rmtree, tooling)
        (tooling / 'scripts').mkdir()
        source_checked = root / 'source-rechecked.json'
        exported = root / 'legacy-export-called.json'
        for filename, output, result in (
                ('verify_dependency_snapshot_source.py', source_checked, source_exit),
                ('export_retained_matrix_diagnostics.py', exported, 23)):
            (tooling / 'scripts' / filename).write_text(
                'import json, sys\nfrom pathlib import Path\n'
                'Path(' + repr(str(output)) + ').write_text(json.dumps(sys.argv[1:]))\n'
                'sys.exit(' + str(result) + ')\n', encoding='utf-8')
        environment = {**os.environ, 'GITHUB_WORKSPACE': str(root), 'BUILD_TOOLING': str(tooling),
                       'DIAGNOSTICS_SOURCE_KIND': 'head', 'MATRIX_DIAGNOSTICS_EXPORT_PARENT': str(tooling)}
        return environment, source_checked, exported

    def test_current_retention_cannot_publish_a_legacy_directory_selection(self):
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        identity = 'a' * 32
        for role in ('build', 'merge-integration'):
            step = next(item for item in workflow['jobs'][role]['steps']
                        if item.get('name', '').startswith('Retry proved'))
            for replace_owner in (False, True):
                with self.subTest(role=role, replace_owner=replace_owner), \
                        tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    environment, checked, exported = self.diagnostic_retry_tooling(root)
                    kind = 'merge' if role == 'merge-integration' else 'head'
                    environment['DIAGNOSTICS_SOURCE_KIND'] = kind
                    output = root / 'actions-output'
                    output.write_bytes(b'')
                    environment['GITHUB_OUTPUT'] = str(output)
                    state = root / '.local-validation'
                    recovery = state / 'recovery' / identity
                    recovery.mkdir(parents=True)
                    record = {'id': identity, 'matrix_diagnostics_export': 'checked-v1',
                              'retained_matrix_diagnostics': [{'path': 'checked'}]}
                    for path in (state / 'latest-attempt.json', recovery / 'attempt.json'):
                        path.write_text(json.dumps(record), encoding='ascii')
                    (root / 'scripts').mkdir()
                    marker = root / 'retention-environment.json'
                    driver = (
                        'import json,os,sys\nfrom pathlib import Path\n'
                        'if any(key in os.environ for key in ("MATRIX_DIAGNOSTICS_EXPORT_PARENT", "GITHUB_OUTPUT")):\n'
                        '    raise RuntimeError("legacy retention must not receive export authority")\n'
                        'Path("retention-environment.json").write_text(json.dumps(sys.argv[1:]))\n')
                    if replace_owner:
                        driver += ('p=Path(".local-validation/latest-attempt.json")\n'
                                   'v=json.loads(p.read_text());v["id"]="b"*32\n'
                                   'p.write_text(json.dumps(v))\n')
                    (root / 'scripts/local_build.py').write_text(driver, encoding='ascii')
                    result = subprocess.run([sys.executable, '-c', step['run']], cwd=root,
                                            env=environment, capture_output=True, text=True, timeout=15)
                    self.assertTrue(checked.is_file(), result.stderr)
                    self.assertEqual(json.loads(marker.read_text()), ['--retain-matrix-diagnostics'])
                    self.assertEqual(output.read_bytes(), b'')
                    if replace_owner:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn('diagnostic owner changed during retention', result.stderr)
                        self.assertFalse(exported.exists())
                    else:
                        self.assertEqual(result.returncode, 23, result.stderr)
                        self.assertEqual(json.loads(exported.read_text()), [
                            '--project-root', str(root.resolve()), '--source-kind', kind,
                            '--source-manifest', str(Path(environment['BUILD_TOOLING']) / 'source-manifest.json'),
                            '--export-parent', environment['MATRIX_DIAGNOSTICS_EXPORT_PARENT']])

    def test_checked_capabilities_use_trusted_selection_and_preserve_retry_failure(self):
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        for role in ('build', 'merge-integration'):
            step = next(item for item in workflow['jobs'][role]['steps']
                        if item.get('name', '').startswith('Retry proved'))
            for capability in ('checked-v1', 'checked-v2'):
                for retained_state in ('pending', 'settled', 'recovery-first'):
                    outcomes = ((19, 0), (19, 23)) if retained_state == 'recovery-first' else (
                        (0, 0), (0, 23), (19, 0), (19, 23))
                    for retention_code, export_code in outcomes:
                        with self.subTest(role=role, capability=capability,
                                          retained_state=retained_state, retention_code=retention_code,
                                          export_code=export_code), \
                                tempfile.TemporaryDirectory() as temporary:
                            root = Path(temporary) / 'paths-\u00e9'
                            root.mkdir()
                            environment, checked, exported = self.diagnostic_retry_tooling(root)
                            environment['DIAGNOSTICS_SOURCE_KIND'] = 'merge' if role == 'merge-integration' else 'head'
                            output = root / 'actions-output'
                            output.write_bytes(b'')
                            environment['GITHUB_OUTPUT'] = str(output)
                            state = root / '.local-validation'
                            recovery = state / 'recovery' / ('a' * 32)
                            recovery.mkdir(parents=True)
                            record = {'id': 'a' * 32, 'matrix_diagnostics_export': capability,
                                      'matrix_diagnostics_retention_pending': True}
                            for path in (state / 'latest-attempt.json', recovery / 'attempt.json'):
                                path.write_text(json.dumps(record), encoding='ascii')
                            (root / 'scripts').mkdir()
                            driver = ('import json,os,sys\nfrom pathlib import Path\n'
                                'if sys.argv[1:] != ["--retain-matrix-diagnostics"] or any(key in os.environ for key in '
                                '("MATRIX_DIAGNOSTICS_EXPORT_PARENT", "GITHUB_OUTPUT")):\n'
                                '    raise RuntimeError("checkout retention received unexpected upload authority")\n'
                                'Path("retention-dispatched").touch()\n')
                            if retained_state != 'pending':
                                driver += ('for p in (Path(".local-validation/latest-attempt.json"), '
                                    'Path(".local-validation/recovery/"+"a"*32+"/attempt.json")):\n')
                                if retained_state == 'recovery-first':
                                    driver += '    if p.name != "attempt.json":continue\n'
                                driver += (
                                    '    v=json.loads(p.read_text());v.pop("matrix_diagnostics_retention_pending")\n'
                                    '    v["retained_matrix_diagnostics"]=[{"path":"checked"}]\n'
                                    '    p.write_text(json.dumps(v))\n')
                            (root / 'scripts/local_build.py').write_text(
                                driver + 'raise SystemExit(' + str(retention_code) + ')\n', encoding='ascii')
                            payload = ('matrix_diagnostics<<CHECKED_FILES\n' + str(root / 'diagnostics-checked.json') +
                                       '\nCHECKED_FILES\n')
                            reader = Path(environment['BUILD_TOOLING']) / 'scripts/export_retained_matrix_diagnostics.py'
                            reader.write_text('import json,os,sys\nfrom pathlib import Path\n'
                                'records=[json.loads(p.read_text()) for p in '
                                '(Path(' + ascii(str(state / 'latest-attempt.json')) + '), '
                                'Path(' + ascii(str(recovery / 'attempt.json')) + '))]\n'
                                'Path(' + ascii(str(exported)) + ').write_text(json.dumps(records))\n' +
                                ('Path(os.environ["GITHUB_OUTPUT"]).write_text(' + ascii(payload) +
                                 ',encoding="utf-8")\n' if export_code == 0 else '') +
                                'raise SystemExit(' + str(export_code) + ')\n', encoding='ascii')
                            result = subprocess.run([sys.executable, '-c', step['run']], cwd=root,
                                                    env=environment, capture_output=True, text=True, timeout=15)
                            self.assertEqual(result.returncode, retention_code or export_code, result.stderr)
                            self.assertTrue(checked.is_file())
                            self.assertTrue((root / 'retention-dispatched').is_file(), result.stderr)
                            self.assertTrue(exported.exists(), result.stderr)
                            self.assertEqual(output.read_text(encoding='utf-8'), payload if export_code == 0 else '')
                            settled = {key: value for key, value in record.items()
                                       if key != 'matrix_diagnostics_retention_pending'}
                            settled['retained_matrix_diagnostics'] = [{'path': 'checked'}]
                            expected = {'pending': [record, record], 'settled': [settled, settled],
                                        'recovery-first': [record, settled]}[retained_state]
                            self.assertEqual(json.loads(exported.read_text(encoding='ascii')), expected,
                                             'the reader must observe the exact post-retention journal split')
                            actual = [json.loads(path.read_text(encoding='ascii'))
                                      for path in (state / 'latest-attempt.json', recovery / 'attempt.json')]
                            self.assertEqual(actual, expected)

    def test_diagnostic_retry_refuses_changed_source_before_checkout_or_legacy_dispatch(self):
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        for role in ('build', 'merge-integration'):
            step = next(item for item in workflow['jobs'][role]['steps']
                        if item.get('name', '').startswith('Retry proved'))
            with self.subTest(role=role), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                environment, checked, exported = self.diagnostic_retry_tooling(root, source_exit=7)
                with mock.patch.dict(os.environ, environment, clear=True), \
                        mock.patch.object(subprocess, 'call') as dispatch, \
                        self.assertRaises(subprocess.CalledProcessError):
                    exec(compile(step['run'], '<diagnostic retry workflow>', 'exec'), {})
                self.assertTrue(checked.is_file())
                dispatch.assert_not_called()
                self.assertFalse(exported.exists())

    def test_diagnostic_retry_refuses_malformed_or_linked_records_before_helper_execution(self):
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        step = next(item for item in workflow['jobs']['build']['steps']
                    if item.get('name') == 'Retry proved matrix diagnostic retention')
        for invalid in ('invalid-json', 'invalid-id', 'recovery-id', 'linked-recovery'):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                environment, checked, exported = self.diagnostic_retry_tooling(root)
                state = root / '.local-validation'
                state.mkdir()
                identity = 'a' * 32
                latest = {'id': identity, 'matrix_diagnostics_retention_pending': True}
                if invalid == 'invalid-id':
                    latest['id'] = '../outside'
                (state / 'latest-attempt.json').write_text(
                    '{' if invalid == 'invalid-json' else json.dumps(latest), encoding='utf-8')
                if invalid == 'recovery-id':
                    recovery = state / 'recovery' / identity
                    recovery.mkdir(parents=True)
                    (recovery / 'attempt.json').write_text(json.dumps({'id': 'b' * 32}), encoding='utf-8')
                if invalid == 'linked-recovery':
                    outside = root / 'outside'
                    outside.mkdir()
                    try:
                        (state / 'recovery').symlink_to(outside, target_is_directory=True)
                    except OSError as error:
                        if os.name == 'nt' and getattr(error, 'winerror', None) == 1314:
                            continue
                        raise
                with mock.patch.object(subprocess, 'call') as called, \
                        mock.patch.dict(os.environ, environment, clear=True):
                    with chdir(root), self.assertRaises((ValueError, OSError)):
                        exec(compile(step['run'], '<diagnostic retry workflow>', 'exec'), {})
                called.assert_not_called()

    def test_workflow_requires_head_source_boundaries_and_conditional_complete_merge_validation(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.require_build_source_workflow(workflow)
        mutations = [
            workflow.replace('name: Verify exact build source before execution\n',
                             'name: Verify exact build source before execution\n        if: false\n'),
            workflow.replace(' --build-receipt --build-artifact', ' --build-artifact'),
            workflow.replace(' --build-artifact "$BUILD_TOOLING/selected-artifact.jar"', ''),
            workflow.replace('${{ steps.build-source.outputs.jar }}', '${{ steps.artifact.outputs.jar }}'),
            workflow.replace('    needs: build\n', '    needs: dependency-graph\n'),
            workflow.replace('EXACT_HEAD_BUILD_RESULT: ${{ needs.build.result }}', 'EXACT_HEAD_BUILD_RESULT: success'),
            workflow.replace(' --require-merge-result --build-artifact', ' --build-artifact'),
            workflow.replace('${{ steps.merge-validation.outputs.jar }}', '${{ steps.merge-artifact.outputs.jar }}'),
            workflow.replace("if: steps.merge-source.outputs.tree_equal == 'false' && runner.os == 'Linux'",
                             "if: steps.merge-source.outputs.tree_equal == 'true' && runner.os == 'Linux'"),
            workflow.replace('name: Verify complete PR merge integration\n',
                             'name: Verify complete PR merge integration\n        continue-on-error: true\n'),
            workflow.replace('ref: ${{ github.sha }}\n          fetch-depth: 2',
                             'ref: ${{ github.event.pull_request.head.sha }}\n          fetch-depth: 2'),
        ]
        # Moving the first boundary past a genuine build remains a failure
        # even when both boundary commands themselves are unchanged.
        pre = re.search(r'^      - name: Verify exact build source before execution\n.*?(?=^      - )',
                        workflow, re.M | re.S).group()
        late = workflow.replace(pre, '').replace('      - name: Test static verification\n',
                                                pre + '      - name: Test static verification\n', 1)
        mutations.append(late)
        for name in ('Clean build and verify mod (Linux)', 'Clean build through Windows entry point',
                     'Validate complete local build and receipt (Linux)',
                     'Validate complete local build through Windows entry point'):
            block = re.search(r'^      - name: ' + re.escape(name) + r'\n.*?(?=^      - )',
                              workflow, re.M | re.S).group()
            mutations.append(workflow.replace(block, '').replace(pre, block + pre, 1))
        upload = ('      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9\n'
                  '        with:\n          name: unverified\n          path: build/libs/*.jar\n')
        mutations.append(workflow.replace('      - name: Verify exact build source and committed receipt\n',
                                         upload + '      - name: Verify exact build source and committed receipt\n', 1))
        mutations.append(workflow.replace('      - name: Upload distributable mod\n',
                                         upload + '      - name: Upload distributable mod\n', 1))
        for marker in ('      - name: Verify complete PR merge integration\n',
                       '      - name: Upload verified merged-tree JAR\n'):
            mutations.append(workflow.replace(marker, upload + marker, 1))
        mutations.append(workflow.replace('name: merge-diagnostics-${{ runner.os }}-${{ github.run_attempt }}',
                                         'name: merge-diagnostics-${{ runner.os }}'))
        for name in ('Upload verification reports and failure diagnostics', 'Upload merge integration diagnostics'):
            block = re.search(r'^      - name: ' + re.escape(name) + r'\n.*?(?=^      - |^  [A-Za-z]|\Z)',
                              workflow, re.M | re.S).group()
            self.assertIn('          include-hidden-files: true\n', block)
            mutations.append(workflow.replace(block, block.replace('          include-hidden-files: true\n', '', 1), 1))
            exclusion = '            !**/*.[jJ][aA][rR]\n'
            self.assertIn(exclusion, block)
            mutations.append(workflow.replace(block, block.replace(exclusion, '', 1), 1))
            mutations.append(workflow.replace(block, block.replace(exclusion, '            !**/*.jar\n', 1), 1))
            for path in ('.local-validation/mixin-matrix/diagnostics-*.json',):
                line = '            ' + path + '\n'
                self.assertIn(line, block)
                mutations.append(workflow.replace(block, block.replace(line, '', 1), 1))
                mutations.append(workflow.replace(block, block.replace(line, '            .local-validation/**\n', 1), 1))
        mutations.append(workflow.replace('            .local-validation/latest-attempt.json\n',
                         '            .local-validation/latest-attempt.json\n'
                         '            .local-validation/recovery/*/mixin-matrix/diagnostics-*.json\n'))
        prefix, merge_part = workflow.split('\n  merge-integration:\n', 1)
        mutations.append(prefix.replace('.local-validation/validated/*/files/reports/\n',
                                        '.local-validation/validated/*/files/\n') +
                         '\n  merge-integration:\n' + merge_part)
        mutations.append(prefix + '\n  merge-integration:\n' +
                         merge_part.replace('.local-validation/validated/*/files/reports/\n',
                                            '.local-validation/validated/*/files/\n'))
        # Match only the export block, without accidentally consuming an
        # earlier Java setup or source boundary.
        exports = [block for block in re.findall(r'^      - .*?(?=^      - |\Z)', merge_part, re.M | re.S)
                   if 'JAVA8_HOME=' in block]
        if exports:
            mutations.append(prefix + '\n  merge-integration:\n' + merge_part.replace(exports[0], '', 1))
            head_exports = [block for block in re.findall(r'^      - .*?(?=^      - |\Z)', prefix, re.M | re.S)
                            if 'JAVA8_HOME=' in block]
            self.assertEqual(len(head_exports), 1)
            mutations.append(prefix.replace(head_exports[0], '', 1) + '\n  merge-integration:\n' +
                             merge_part.replace(exports[0], '', 1))
        merge_body, dependency_tail = merge_part.split('\n  dependency-graph:\n', 1)
        runtime_blocks = [block for block in re.findall(r'^      - .*?(?=^      - |\Z)', merge_body, re.M | re.S)
                          if 'uses: actions/setup-java@' in block or 'JAVA8_HOME=' in block]
        late_runtimes = merge_body
        for block in runtime_blocks:
            late_runtimes = late_runtimes.replace(block, '', 1)
        early_runtimes = late_runtimes.replace('      - name: Verify current PR merge source and tree\n',
                                              ''.join(runtime_blocks) +
                                              '      - name: Verify current PR merge source and tree\n', 1)
        mutations.append(prefix + '\n  merge-integration:\n' + early_runtimes +
                         '\n  dependency-graph:\n' + dependency_tail)
        late_runtimes = late_runtimes.replace('      - name: Verify complete PR merge integration\n',
                                             ''.join(runtime_blocks) +
                                             '      - name: Verify complete PR merge integration\n', 1)
        mutations.append(prefix + '\n  merge-integration:\n' + late_runtimes +
                         '\n  dependency-graph:\n' + dependency_tail)
        for index, mutation in enumerate(mutations):
            with self.subTest(mutation=index), self.assertRaises((AssertionError, KeyError, ValueError)):
                self.require_build_source_workflow(mutation)

    def test_workflow_contract_accepts_the_supported_mod_metadata_bom(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        raw = (ROOT / 'src/main/resources/fabric.mod.json').read_text(encoding='utf-8-sig').encode('utf-8')
        fixture_root = self.metadata / 'metadata-source'
        path = fixture_root / 'src/main/resources/fabric.mod.json'
        path.parent.mkdir(parents=True)
        for signature in (b'', b'\xef\xbb\xbf'):
            path.write_bytes(signature + raw)
            with self.subTest(bom=bool(signature)), mock.patch.dict(globals(), ROOT=fixture_root):
                self.require_build_source_workflow(workflow)

    def test_workflow_verifies_before_uploading_only_the_generated_snapshot(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        steps = self.require_dependency_workflow(workflow)
        report, destination, output, command, env = self.snapshot_export_fixture()
        with mock.patch.dict(os.environ, env, clear=True), redirect_stdout(io.StringIO()):
            self.assertEqual(source.main(command), 0)
        (report.parent / 'unverified.json').write_text('{}', encoding='utf-8')
        (self.root / 'other-reports').mkdir()
        (self.root / 'other-reports' / report.name).write_text('{}', encoding='utf-8')
        self.assertEqual(steps['Upload verified dependency snapshot']['with']['path'],
                         '${{ steps.dependency-source.outputs.snapshot }}')
        pattern = output.read_text(encoding='utf-8').strip().removeprefix('snapshot=')
        matched = glob.glob(pattern)
        self.assertEqual(matched, [str(destination.resolve())])
        self.assertTrue(Path(matched[0]).samefile(destination))
        mutations = [
            workflow.replace('dependency-graph: generate\n', 'dependency-graph: generate-and-upload\n'),
            workflow.replace('steps.dependency-producer.outputs.dependency-graph-file', 'github.sha'),
            workflow.replace('if: ${{ success() }}', 'if: ${{ always() }}'),
            workflow.replace('${{ steps.dependency-source.outputs.snapshot }}',
                             '${{ github.workspace }}/[d-d]ependency-graph-reports/ci-dependency-graph.json'),
            workflow.replace(' --snapshot-artifact "$DEPENDENCY_TOOLING/dependency-graph-reports/ci-dependency-graph.json"', ''),
            workflow.replace('id: dependency-source\n', 'id: unchecked-dependency-source\n'),
            workflow.replace('name: Verify generated dependency snapshot identity\n',
                             'name: Verify generated dependency snapshot identity\n        continue-on-error: true\n'),
            workflow.replace('build-root-directory: ${{ github.workspace }}', 'build-root-directory: different-project'),
            workflow.replace('name: Verify dependency producer checkout identity\n',
                             'name: Verify dependency producer checkout identity\n        if: false\n'),
        ]
        action = steps['Generate dependency snapshot']['uses']
        self.assertEqual(workflow.count(action), 1)
        alternate = ('gradle/actions/dependency-submission@8da46b539cd8fe6ab27ca75128919a18d757604c'
                     if action.endswith('e8fca55a592a1b6a1217db26eec54c8faaf5aceb') else
                     'gradle/actions/dependency-submission@e8fca55a592a1b6a1217db26eec54c8faaf5aceb')
        mutations.extend([workflow.replace(action, alternate, 1),
                          workflow.replace(action, 'gradle/actions/dependency-submission@v6', 1)])
        for index, mutation in enumerate(mutations):
            with self.subTest(mutation=index), self.assertRaises((AssertionError, ValueError)):
                self.require_dependency_workflow(mutation)

    def test_build_and_dependency_checkout_ref_regressions_are_independent(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.require_dependency_workflow(workflow)
        prefix, producer = workflow.split('\n  dependency-graph:\n', 1)
        expected = 'ref: ${{ github.event.pull_request.head.sha || github.sha }}'
        replacement = 'ref: ${{ github.sha }}'
        self.assertEqual(prefix.count(expected), 1)
        self.assertEqual(producer.count(expected), 1)
        for job, changed in (
                ('build', prefix.replace(expected, replacement) + '\n  dependency-graph:\n' + producer),
                ('dependency-graph', prefix + '\n  dependency-graph:\n' + producer.replace(expected, replacement))):
            with self.subTest(job=job):
                document = parse_workflow(changed)
                other = 'dependency-graph' if job == 'build' else 'build'
                self.assertEqual(document['jobs'][other]['steps'][0]['with']['ref'],
                                 '${{ github.event.pull_request.head.sha || github.sha }}')
                with self.assertRaises(AssertionError):
                    self.require_dependency_workflow(changed)

    def test_workflow_rejects_unnamed_early_upload_and_late_checkout(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        prefix, job = workflow.split('\n  dependency-graph:\n', 1)
        checkout = re.search(r'^      - uses: actions/checkout@.*?(?=^      - )',
                             job, re.M | re.S).group()
        validation = '      - name: Verify generated dependency snapshot identity\n'
        extra = ('      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9\n'
                 '        with:\n          name: unverified\n'
                 '          path: dependency-graph-reports/*.json\n')
        for name, changed in (
                ('unnamed early upload', job.replace(validation, extra + validation)),
                ('checkout after generation', job.replace(checkout, '').replace(validation, checkout + validation))):
            with self.subTest(mutation=name), self.assertRaises((AssertionError, ValueError)):
                self.require_dependency_workflow(prefix + '\n  dependency-graph:\n' + changed)

    def assert_workflow_revision_export(self, bootstrap, files, role, *, hosted_default=False):
        self.git('checkout', '--quiet', '-b', 'new-workflow-base-' + role, self.base)
        for path in files:
            destination = self.root / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / path).read_bytes())
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'workflow tooling on base only')
        self.git('merge', '--no-ff', '--quiet', self.head, '-m', 'workflow merge revision')
        workflow_sha = self.git('rev-parse', 'HEAD')
        self.git('checkout', '--quiet', '--detach', self.head)
        self.assertFalse((self.root / files[0]).exists(), 'fixture head must lack the verifier')
        event_path = self.metadata / 'event.json'
        event_path.write_text(json.dumps(self.event), encoding='utf-8')
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'output'
            env = {**self.env, 'GITHUB_WORKFLOW_SHA': workflow_sha,
                   'GITHUB_WORKFLOW_REF': REPOSITORY + '/.github/workflows/ci.yml@refs/pull/13/merge',
                   'GITHUB_WORKSPACE': str(self.root), 'RUNNER_TEMP': temporary, 'GITHUB_OUTPUT': str(output),
                   'GITHUB_EVENT_PATH': str(event_path), 'GIT_DIR': str(self.root / 'wrong.git'),
                   'PATH': str(self.root) + os.pathsep + self.env.get('PATH', '')}
            if hosted_default:
                env.pop('LOCAL_VALIDATION_GIT')
                env['GITHUB_ACTIONS'] = 'true'
            real_run = subprocess.run
            fetches = []
            def local_transport(command, **kwargs):
                if hosted_default:
                    self.assertTrue(selected, 'the fixed runner installation must be selected before execution')
                self.assertEqual(command[0], str(self.git_executable))
                executable = Path(command[0])
                self.assertTrue(executable.is_absolute())
                self.assertNotIn(self.root, executable.resolve().parents)
                if 'fetch' in command:
                    fetches.append(command)
                    self.assertEqual(command[-2:], ['https://github.com/' + REPOSITORY + '.git', workflow_sha])
                    self.assertEqual(kwargs['env']['GIT_ALLOW_PROTOCOL'], 'https')
                    self.assertNotIn('GIT_DIR', kwargs['env'])
                    command = [*command[:-2], self.root.as_uri(), command[-1]]
                    kwargs['env'] = {**kwargs['env'], 'GIT_ALLOW_PROTOCOL': 'file'}
                return real_run(command, **kwargs)
            # Only the network transport is replaced. The workflow's Git
            # initialization, immutable fetch, object reads and CLI are real.
            for name in ('git', 'git.exe'):
                (self.root / name).write_bytes(b'untrusted checkout executable')
                if os.name != 'nt':
                    (self.root / name).chmod(0o755)
            with self.installed_runner_git(hosted_default) as selected, chdir(self.root), \
                    mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(subprocess, 'run', side_effect=local_transport):
                exec(compile(bootstrap, '<' + role + ' workflow>', 'exec'), {})
            for name in ('git', 'git.exe'):
                (self.root / name).unlink()
            self.assertEqual(len(fetches), 1)
            tooling = Path(output.read_text(encoding='utf-8').strip().removeprefix('root='))
            self.assertNotIn(self.root, tooling.parents)
            for path in files:
                self.assertEqual((tooling / path).read_bytes(), (ROOT / path).read_bytes())
            self.assertEqual(self.git('rev-parse', 'HEAD'), self.head)
            self.assertFalse((self.root / files[0]).exists(), 'export must not modify the project tree')
            command = [sys.executable, str(tooling / files[0]), '--project-root', str(self.root)]
            # The in-process bootstrap used the controlled hosted installation.
            # Its exported CLI is a separate real subprocess on this local host.
            cli_env = {**env, 'LOCAL_VALIDATION_GIT': str(self.git_executable), 'GITHUB_ACTIONS': 'false'}
            manifest = tooling / 'source-manifest.json'
            preflight = real_run([*command, '--write-source-manifest', str(manifest)],
                                 env=cli_env, capture_output=True, text=True, check=False)
            self.assertEqual(preflight.returncode, 0, preflight.stderr)
            baseline = manifest.read_bytes()
            source_digest = json.loads(preflight.stdout)['source_manifest_sha256']
            self.assertEqual(source_digest, hashlib.sha256(baseline).hexdigest())
            report = self.root / source.REPORT_PATH
            report.parent.mkdir(exist_ok=True)
            for snapshot, success in ((self.snapshot, True),
                                      ({**self.snapshot, 'sha': workflow_sha}, False),
                                      ({**self.snapshot, 'ref': 'refs/heads/main'}, False)):
                report.write_text(json.dumps(snapshot), encoding='utf-8')
                result = real_run([*command, '--source-manifest', str(manifest), '--snapshot', str(report)],
                                  env=cli_env, capture_output=True,
                                  text=True, check=False)
                self.assertEqual(result.returncode == 0, success, result.stderr)
                self.assertEqual(manifest.read_bytes(), baseline)
                if success:
                    self.assertEqual(json.loads(result.stdout)['source_manifest_sha256'], source_digest)

    def test_workflow_revision_tooling_verifies_an_older_head_without_the_verifier(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        steps = self.require_dependency_workflow(workflow)
        bootstrap = steps['Load dependency tooling from the workflow revision']['run']
        files = ('scripts/verify_dependency_snapshot_source.py', 'scripts/verify_gradle_wrapper.py',
                 '.github/gradle/no-github-credentials.init.gradle')
        self.assert_workflow_revision_export(bootstrap, files, 'dependency')

    def test_build_and_merge_bootstraps_export_the_workflow_revision_independently(self):
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        for role in ('build', 'merge-integration'):
            steps = workflow['jobs'][role]['steps']
            bootstrap = next(step['run'] for step in steps if step.get('id') == 'build-tooling')
            with self.subTest(role=role):
                self.assert_workflow_revision_export(bootstrap, (
                    'scripts/verify_dependency_snapshot_source.py',
                    'scripts/export_retained_matrix_diagnostics.py'), role)

    def test_each_workflow_bootstrap_uses_fixed_git_without_a_local_override(self):
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        for role in ('build', 'merge-integration', 'dependency-graph'):
            bootstrap = next(step['run'] for step in workflow['jobs'][role]['steps']
                             if step.get('id') in ('build-tooling', 'dependency-tooling'))
            files = (('scripts/verify_dependency_snapshot_source.py', 'scripts/verify_gradle_wrapper.py',
                      '.github/gradle/no-github-credentials.init.gradle') if role == 'dependency-graph' else
                     ('scripts/verify_dependency_snapshot_source.py',
                      'scripts/export_retained_matrix_diagnostics.py'))
            with self.subTest(role=role):
                self.assert_workflow_revision_export(bootstrap, files, role, hosted_default=True)

    def test_workflow_tooling_rejects_unbound_repositories_refs_and_revisions_before_fetch(self):
        steps = self.require_dependency_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        bootstrap = steps['Load dependency tooling from the workflow revision']['run']
        environment = {'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_WORKFLOW_SHA': self.head,
                       'GITHUB_WORKFLOW_REF': REPOSITORY + '/.github/workflows/ci.yml@refs/heads/main'}
        invalid = [('GITHUB_WORKFLOW_SHA', value) for value in ('main', '0' * 40, self.head + ':script')]
        invalid += [('GITHUB_REPOSITORY', value) for value in ('../repo', 'other/../../repo', 'owner/.')]
        invalid += [('GITHUB_WORKFLOW_REF', 'other/repo/.github/workflows/ci.yml@refs/heads/main'),
                    ('GITHUB_WORKFLOW_REF', REPOSITORY + '/.github/workflows/ci.yml@')]
        for key, value in invalid:
            with self.subTest(key=key, value=value), mock.patch.dict(os.environ, {**environment, key: value}, clear=True), \
                 mock.patch.object(subprocess, 'run') as run, self.assertRaisesRegex(ValueError, 'workflow source identity'):
                exec(compile(bootstrap, '<dependency workflow>', 'exec'), {})
            run.assert_not_called()

    def test_workflow_bootstraps_reject_local_git_override_inside_actions(self):
        workflow = parse_workflow((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
        environment = {**self.env, 'GITHUB_ACTIONS': 'true', 'GITHUB_WORKFLOW_SHA': self.head,
                       'GITHUB_WORKFLOW_REF': REPOSITORY + '/.github/workflows/ci.yml@refs/heads/main',
                       'GITHUB_WORKSPACE': str(self.root), 'RUNNER_TEMP': str(self.metadata)}
        for name in ('build', 'merge-integration', 'dependency-graph'):
            bootstrap = next(step['run'] for step in workflow['jobs'][name]['steps']
                             if step.get('id') in ('build-tooling', 'dependency-tooling'))
            with self.subTest(job=name), mock.patch.dict(os.environ, environment, clear=True), \
                    mock.patch.object(subprocess, 'run') as run, self.assertRaisesRegex(
                        ValueError, 'local Git override is not permitted in GitHub Actions'):
                exec(compile(bootstrap, '<' + name + ' workflow>', 'exec'), {})
            run.assert_not_called()

    def test_source_metadata_is_bounded_and_duplicate_keys_rejected(self):
        file = self.root / 'event.json'
        file.write_text('{"number":13,"number":14}')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            source.read_json(file)
        file.write_text(json.dumps(self.event))
        with mock.patch.object(source, 'MAX_JSON', 1), self.assertRaisesRegex(ValueError, 'byte limit'):
            source.read_json(file)


if __name__ == '__main__':
    unittest.main()
