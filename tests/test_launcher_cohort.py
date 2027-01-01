"""Offline controls for the 26.3 diagnostic. No native code is run here."""
from io import BytesIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

HERE = Path(__file__).resolve().parents[1] / 'diagnostics/launcher-origins'
with patch.object(sys, 'path', [str(HERE), *sys.path]):
    import cohort
    import observe


class CohortSelection(unittest.TestCase):
    def setUp(self):
        self.rows = cohort.plan()
        self.hashes = {r['original']: r['sha256'] for r in self.rows}
        self.game = dict(minecraft='26.3', component='java-runtime-epsilon', jvm=['25'],
                         companion_archives=list(self.hashes)[1:], markers=[dict(name=self.rows[0]['original'])])

    def test_plan_binds_real_launcher_archives_and_replaces_whole_java_families(self):
        _, libraries, games = observe.source_files()
        companions = observe.decode(observe.pinned((HERE / 'companions.json').read_bytes(), observe.COMPANIONS))
        self.assertEqual(len(self.hashes), 18)
        observed = set()
        for row in self.rows:
            name = row['original']
            self.assertIn(observe.package_url(name), games['26.3']['inventory'])
            expected = libraries[name]['sha256'] if name in libraries else companions[name]
            self.assertEqual(expected, row['sha256'])
            if 'replacement' in row:
                group, _, version = row['replacement'].split(':')
                observed.add((group, version))
                self.assertEqual('publisher_sha1' in row, group in ('io.netty', 'at.yawk.lz4'))
            else:
                self.assertIn(name, ('org.slf4j:slf4j-api:2.0.17', 'com.google.guava:failureaccess:1.0.3'))
        self.assertEqual(observed, {('io.netty', '4.2.19.Final'), ('at.yawk.lz4', '1.12.1-mojang'),
                                    ('org.apache.logging.log4j', '2.26.1'), ('com.google.guava', '33.7.2-jre')})
        cohort.validate_selection(self.rows, self.game, self.hashes)

    def test_ambiguous_missing_mismatched_and_classified_inputs_are_refused(self):
        name = self.rows[0]['original']
        companions = self.game['companion_archives']
        for game in (dict(self.game, minecraft='26.2'), dict(self.game, jvm=['21']),
                     dict(self.game, markers=[]), dict(self.game, companion_archives=companions + [name]),
                     dict(self.game, companion_archives=companions + ['at.yawk.lz4:lz4-java:1.0'])):
            with self.assertRaises(ValueError):
                cohort.validate_selection(self.rows, game, self.hashes)
        with self.assertRaisesRegex(ValueError, 'different selected archive'):
            cohort.validate_selection(self.rows, self.game, {**self.hashes, name: '1' * 64})
        for replacement in (name + ':native', 'another:artifact:1'):
            with self.assertRaisesRegex(ValueError, 'module'):
                cohort.validate_selection([dict(self.rows[0], replacement=replacement), *self.rows[1:]],
                                          self.game, self.hashes)

    def test_publisher_bytes_require_both_digests(self):
        row = self.rows[0]
        with patch.object(cohort, 'download', return_value=b'changed') as read:
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                cohort.replacement(row)
            read.assert_called_once_with(observe.LIBRARIES + observe.library_path(row['replacement']),
                                         row['bytes'], row['publisher_sha1'])

    def test_member_bytes_before_windows_check_and_exact_signer_required(self):
        data = b'x' * 282056
        archive = BytesIO()
        with ZipFile(archive, 'w') as z:
            z.writestr(cohort.DLL, data)
        with tempfile.TemporaryDirectory() as folder, patch.object(cohort, 'windows_identity') as identity:
            root = Path(folder)
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                cohort.check_member(archive.getvalue(), root / 'bad')
            identity.assert_not_called()
            # Only mock the platform at the dispatch point. Do not instantiate a foreign Path.
            with patch.object(cohort, 'DLL_HASH', observe.digest(data)), patch.object(cohort, 'os') as system:
                system.name = 'posix'
                self.assertFalse(cohort.check_member(archive.getvalue(), root / 'linux')['windows_checked'])
                identity.assert_not_called()
                system.name = 'nt'
                for i, values in enumerate(([cohort.SIGNER], ['a' * 64, 'b' * 64], [cohort.SIGNER, ''])):
                    identity.return_value = values
                    with self.assertRaisesRegex(ValueError, 'certificate'):
                        cohort.check_member(archive.getvalue(), root / str(i))
                identity.return_value = [cohort.SIGNER, 'b' * 64]
                result = cohort.check_member(archive.getvalue(), root / 'ok')
                self.assertTrue(result['windows_checked'])
                self.assertFalse(result['loaded'])
                self.assertEqual(result['signer'], cohort.SIGNER)
