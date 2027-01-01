"""Offline controls for the private legacy Guava comparison."""
from copy import deepcopy
from io import BytesIO
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

HERE = Path(__file__).resolve().parents[1] / 'diagnostics/launcher-origins'
with patch.object(sys, 'path', [str(HERE), *sys.path]):
    import legacy_callback as callback
    import observe


class Callback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, libraries, selection = observe.source_files()
        cls.archive = libraries[callback.ORIGINAL]['sha256']
        cls.games = {version: dict(component=game['component'], markers=[
            dict(name=name, archive=libraries[name]['sha256']) for name in game['libraries']])
                     for version, game in selection.items()}

    def test_single_original_and_both_publisher_components(self):
        result = callback.select(self.games, self.archive)
        self.assertEqual(len(self.games), 48)
        self.assertEqual(set(result['jre-legacy']), {k for k, g in self.games.items()
                                                   if g['component'] == 'jre-legacy'})
        self.assertEqual(result['java-runtime-alpha'], ['1.17', '1.17.1'])
        self.assertEqual(len(result['jre-legacy']), 14)

    def test_wrong_runtime_hash_or_archive_selection_is_rejected(self):
        for faulty in ('missing', 'duplicate', 'hash', 'runtime', 'unaccounted'):
            with self.subTest(faulty=faulty):
                games = deepcopy(self.games)
                row = games['1.17']
                original, = [m for m in row['markers'] if m['name'] == callback.ORIGINAL]
                if faulty == 'missing':
                    row['markers'].remove(original)
                if faulty == 'duplicate':
                    row['markers'].append(original)
                if faulty == 'hash':
                    original['archive'] = '0' * 64
                if faulty == 'runtime':
                    row['component'] = 'java-runtime-beta'
                if faulty == 'unaccounted':
                    del games['1.17']
                with self.assertRaisesRegex(ValueError, 'Guava'):
                    callback.select(games, self.archive)

    def test_only_the_pinned_source_and_unique_class_end_accept_the_addition(self):
        def archive(data):
            output = BytesIO()
            with ZipFile(output, 'w') as jar:
                jar.writestr(callback.MEMBER, data)
            return output.getvalue()

        data = b'class Fixture {'.ljust(65682, b' ') + b'\n}\n'
        with self.assertRaisesRegex(ValueError, 'archive'):
            callback.revise(archive(data[:-1]), b'control')
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            callback.revise(archive(data), b'control')
        with patch.object(callback, 'SOURCE', observe.digest(data)):
            self.assertEqual(callback.revise(archive(data), b'control'), data[:-2] + b'\ncontrol\n}\n')
        other = b'\n}' + data[2:]
        with patch.object(callback, 'SOURCE', observe.digest(other)), self.assertRaisesRegex(ValueError, 'boundary'):
            callback.revise(archive(other), b'control')
