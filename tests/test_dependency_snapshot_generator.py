"""Bounded source and wrapper controls for the read-only producer."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import mock_open, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import generate_dependency_snapshot as generator


class GeneratorSourceTests(unittest.TestCase):
    def test_json_reads_at_most_the_bound_plus_one(self):
        opened = mock_open(read_data=b'x' * 100)
        with patch.object(generator, 'MAX_JSON', 8), patch.object(Path, 'open', opened):
            with self.assertRaisesRegex(ValueError, 'size bound'):
                generator.read_json('oversize.json')
        opened().read.assert_called_once_with(9)

    @unittest.skipUnless(sys.platform == 'linux', 'the dependency generator is Linux-only')
    def test_inventory_preflights_blobs_and_rejects_wrong_execute_modes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / '.gitattributes').write_bytes(generator.BAT_ATTRIBUTES)
            executable = root / 'tool'
            executable.write_bytes(b'small')
            executable.chmod(0o700)
            blobs = {'b' * 40: generator.BAT_ATTRIBUTES, 'c' * 40: b'small'}
            seen = []

            def git(_root, *args):
                seen.append(args)
                if args[:2] == ('rev-parse', '--verify'):
                    return b'a' * 40 + b'\n'
                if args == ('rev-parse', '--show-toplevel'):
                    return str(root).encode() + b'\n'
                if args[:1] == ('rev-parse',):
                    return b'd' * 40 + b'\n'
                if args[:1] == ('ls-tree',):
                    return (b'100644 blob ' + b'b' * 40 + b'\t.gitattributes\0' +
                            b'100755 blob ' + b'c' * 40 + b'\ttool\0')
                if args[:2] == ('cat-file', '-s'):
                    value = generator.BAT_ATTRIBUTES if ':' in args[2] else blobs[args[2]]
                    return str(len(value)).encode() + b'\n'
                if args[:2] == ('cat-file', 'blob'):
                    return generator.BAT_ATTRIBUTES if ':' in args[2] else blobs[args[2]]
                raise AssertionError(args)

            with patch.object(generator, 'git', side_effect=git):
                generator.inventory(root, 'a' * 40)
                self.assertLess(seen.index(('cat-file', '-s', 'c' * 40)),
                                seen.index(('cat-file', 'blob', 'c' * 40)))
                executable.chmod(0o640 | 0o010)
                with self.assertRaisesRegex(ValueError, 'executable mode'):
                    generator.inventory(root, 'a' * 40)
                executable.chmod(0o700)
                attributes = root / '.gitattributes'
                attributes.chmod(0o744)
                with self.assertRaisesRegex(ValueError, 'executable mode'):
                    generator.inventory(root, 'a' * 40)
                attributes.chmod(0o644)
                executable.write_bytes(b'x' * 4096)
                with patch.object(generator, 'MAX_SOURCE_BYTES', 256):
                    with self.assertRaisesRegex(ValueError, 'byte bound'):
                        generator.inventory(root, 'a' * 40)
                blobs['c' * 40] = b'x' * 4096
                executable.write_bytes(b'small')
                seen.clear()
                with patch.object(generator, 'MAX_SOURCE_BYTES', 256):
                    with self.assertRaisesRegex(ValueError, 'byte bound'):
                        generator.inventory(root, 'a' * 40)
                self.assertNotIn(('cat-file', 'blob', 'c' * 40), seen)

    @unittest.skipUnless(sys.platform == 'linux', 'the dependency generator is Linux-only')
    def test_raw_wrapper_contract_preserves_other_batch_conversion(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            attributes = generator.BAT_ATTRIBUTES + b'gradlew.bat -text\n'
            blobs = {'b' * 40: attributes,
                     'c' * 40: b'@echo off\necho fixture\n',
                     'd' * 40: b'@echo off\r\necho wrapper\r\n'}
            (root / '.gitattributes').write_bytes(attributes)
            (root / 'Build-Windows.bat').write_bytes(b'@echo off\r\necho fixture\r\n')
            wrapper = root / 'gradlew.bat'
            wrapper.write_bytes(blobs['d' * 40])

            def git(_root, *args):
                if args[:2] == ('rev-parse', '--verify'):
                    return b'a' * 40 + b'\n'
                if args == ('rev-parse', '--show-toplevel'):
                    return str(root).encode() + b'\n'
                if args[:1] == ('rev-parse',):
                    return b'e' * 40 + b'\n'
                if args[:1] == ('ls-tree',):
                    return (b'100644 blob ' + b'b' * 40 + b'\t.gitattributes\0' +
                            b'100644 blob ' + b'c' * 40 + b'\tBuild-Windows.bat\0' +
                            b'100644 blob ' + b'd' * 40 + b'\tgradlew.bat\0')
                if args[:2] == ('cat-file', '-s'):
                    key = 'b' * 40 if ':' in args[2] else args[2]
                    return str(len(blobs[key])).encode() + b'\n'
                if args[:2] == ('cat-file', 'blob'):
                    key = 'b' * 40 if ':' in args[2] else args[2]
                    return blobs[key]
                raise AssertionError(args)

            with patch.object(generator, 'git', side_effect=git):
                generator.inventory(root, 'a' * 40)
                wrapper.write_bytes(b'@echo off\necho wrapper\n')
                with self.assertRaisesRegex(ValueError, 'tracked source bytes differ: gradlew.bat'):
                    generator.inventory(root, 'a' * 40)
                wrapper.write_bytes(blobs['d' * 40])
                blobs['c' * 40] = b'@echo off\n\0fixture\n'
                (root / 'Build-Windows.bat').write_bytes(b'@echo off\r\n\0fixture\r\n')
                with self.assertRaisesRegex(ValueError, 'tracked source bytes differ: Build-Windows.bat'):
                    generator.inventory(root, 'a' * 40)
                blobs['c' * 40] = b'@echo off\necho fixture\n'
                (root / 'Build-Windows.bat').write_bytes(b'@echo off\r\necho fixture\r\n')
                blobs['b' * 40] = attributes + b'# unknown contract\n'
                (root / '.gitattributes').write_bytes(blobs['b' * 40])
                with self.assertRaisesRegex(ValueError, 'tracked source bytes differ: Build-Windows.bat'):
                    generator.inventory(root, 'a' * 40)

    @unittest.skipUnless(sys.platform == 'linux', 'the dependency generator is Linux-only')
    def test_wrapper_failure_stops_before_gradle_launch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / 'project'
            project.mkdir()
            home = root / 'gradle'
            init = home / 'init.d/gradle-actions.github-dependency-graph.init.gradle'
            init.parent.mkdir(parents=True)
            init.write_bytes(b'fixture')
            identity = {'source_commit': 'a' * 40}
            inventory = {'source_tree': 'b' * 40, 'files': []}
            failure = subprocess.CalledProcessError(1, ['wrapper-verifier'])
            with patch.object(generator, 'context', return_value=identity), \
                 patch.object(generator, 'inventory', return_value=inventory), \
                 patch.object(generator, 'child_environment', return_value=({'GRADLE_USER_HOME': str(home)}, root / 'snapshot.json')), \
                 patch.object(generator.subprocess, 'run', side_effect=failure) as run:
                with self.assertRaises(subprocess.CalledProcessError):
                    generator.generate(project, root / 'output', 'product-push')
            self.assertEqual(run.call_count, 1)
            self.assertIn('verify_gradle_wrapper.py', str(run.call_args.args[0]))


if __name__ == '__main__':
    unittest.main()
