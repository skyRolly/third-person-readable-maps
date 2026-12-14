"""Regression controls for the Issue #45 source and report bindings."""
import copy
from contextlib import contextmanager
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/validate_critical_reachability_evidence.py'
ARCHIVE = ROOT / 'docs/dependency-evidence/critical-reachability-2026-11-21/issue45-review-2026-11-22/historical-scripts'


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


current = load_module('current_issue45_validator', SCRIPT)
previous = load_module('previous_issue45_validator', ARCHIVE / SCRIPT.name)
mojang = load_module('current_mojang_validator', ROOT / 'scripts/validate_mojang_log4j_runtime_probes.py')
old_mojang = load_module('previous_mojang_validator', ARCHIVE / 'validate_mojang_log4j_runtime_probes.py')
for name in ('ROOT', 'BASE', 'ARCHIVE', 'EVIDENCE', 'LEDGER'):
    setattr(previous, name, getattr(current, name))
for name in ('ROOT', 'EVIDENCE', 'SOURCE_REPORT'):
    setattr(old_mojang, name, getattr(mojang, name))


class HistoricalWorkflowSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = current.load(current.EVIDENCE)
        cls.reference = next(row for row in evidence['supporting_evidence']
                             if row['path'] == '.github/workflows/ci.yml')
        cls.snapshot = (ARCHIVE / 'ci.yml').read_bytes()

    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            live = root / self.reference['path']
            live.parent.mkdir(parents=True)
            live.write_bytes(self.snapshot + b'\n# A newer live workflow.\n')
            archive = root / 'historical-scripts'
            archive.mkdir()
            retained = archive / 'ci.yml'
            retained.write_bytes(self.snapshot)
            with patch.object(current, 'ROOT', root), patch.object(current, 'HISTORICAL_SCRIPTS', archive):
                yield live, retained

    def test_original_workflow_identity_is_independent_of_live_source(self):
        self.assertEqual(self.reference, {'path': '.github/workflows/ci.yml',
            'sha256': '43d94700ed4460dd7e9a534daccff3302fed5eb70e870166dbd96cc6fb6666b3',
            'size_bytes': 3819})
        self.assertEqual(len(self.snapshot), 3819)
        self.assertEqual(hashlib.sha256(self.snapshot).hexdigest(), self.reference['sha256'])
        header = b'blob ' + str(len(self.snapshot)).encode('ascii') + b'\0'
        self.assertEqual(hashlib.sha1(header + self.snapshot).hexdigest(),
                         '8f80f51099e41b4958d687d77aa969cf6e2b15bd')
        self.assertEqual(current.raw_hash(current.CURRENT_CI), current.CURRENT_CI_SHA256)
        with self.fixture() as (live, _):
            self.assertNotEqual(hashlib.sha256(live.read_bytes()).hexdigest(), self.reference['sha256'])
            current.validate_supporting_evidence([self.reference])

    def test_missing_archive_cannot_fall_back_to_matching_live_source(self):
        with self.fixture() as (live, retained):
            live.write_bytes(self.snapshot)
            retained.unlink()
            with self.assertRaisesRegex(ValueError, 'archived historical source'):
                current.validate_supporting_evidence([self.reference])

    def test_archive_cannot_resolve_outside_repository(self):
        with self.fixture(), tempfile.TemporaryDirectory() as temporary:
            outside = Path(temporary)
            (outside / 'ci.yml').write_bytes(self.snapshot)
            with patch.object(current, 'HISTORICAL_SCRIPTS', outside):
                with self.assertRaisesRegex(ValueError, 'archived historical source'):
                    current.validate_supporting_evidence([self.reference])

    def test_changed_archive_and_rewritten_reference_are_rejected(self):
        with self.fixture() as (_, retained):
            changed = b'#' + self.snapshot[1:]
            self.assertEqual(len(changed), len(self.snapshot))
            retained.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, 'historical CI workflow Git blob changed'):
                current.validate_supporting_evidence([self.reference])
            rewritten = dict(self.reference, sha256=hashlib.sha256(changed).hexdigest(),
                             size_bytes=len(changed))
            with self.assertRaisesRegex(ValueError, 'historical CI workflow reference changed'):
                current.validate_supporting_evidence([rewritten])

    def test_historical_reference_requires_exact_typed_size_and_digest(self):
        with self.fixture():
            for field, value in [('size_bytes', 3819.0), ('size_bytes', '3819'),
                                 ('size_bytes', True), ('size_bytes', 3818), ('sha256', '0' * 64)]:
                with self.subTest(field=field, value=value), \
                        self.assertRaisesRegex(ValueError, 'historical CI workflow reference changed'):
                    current.validate_supporting_evidence([dict(self.reference, **{field: value})])

    def test_current_workflow_is_independently_bound(self):
        original_hash = current.raw_hash
        def changed(path):
            return '0' * 64 if Path(path) == current.CURRENT_CI else original_hash(path)
        with patch.object(current, 'raw_hash', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'current CI workflow differs'):
                current.validate()
        with tempfile.TemporaryDirectory() as temporary:
            outside = Path(temporary) / 'ci.yml'
            outside.write_bytes(current.CURRENT_CI.read_bytes())
            with patch.object(current, 'CURRENT_CI', outside):
                with self.assertRaisesRegex(ValueError, 'current CI workflow differs'):
                    current.validate()

    def test_missing_or_duplicate_historical_reference_is_rejected(self):
        original_load = current.load
        for duplicate in (False, True):
            evidence = copy.deepcopy(original_load(current.EVIDENCE))
            rows = evidence['supporting_evidence']
            if duplicate:
                rows.append(copy.deepcopy(self.reference))
            else:
                rows[:] = [row for row in rows if row['path'] != self.reference['path']]
            def read(path):
                return evidence if path == current.EVIDENCE else original_load(path)
            with self.subTest(duplicate=duplicate), patch.object(current, 'load', side_effect=read):
                with self.assertRaisesRegex(ValueError, 'historical CI workflow reference is missing or ambiguous'):
                    current.validate()


class HistoricalSupportingSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = current.load(current.EVIDENCE)
        cls.reference = next(row for row in evidence['supporting_evidence']
                             if row['path'] == 'scripts/probe_commons_compress_reachability.py')
        cls.snapshot = (ARCHIVE / 'probe_commons_compress_reachability.py').read_bytes()

    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            live = root / self.reference['path']
            live.parent.mkdir(parents=True)
            live.write_bytes(self.snapshot + b'\n# A newer live transport implementation.\n')
            archive = root / 'historical-scripts'
            archive.mkdir()
            retained = archive / live.name
            retained.write_bytes(self.snapshot)
            with patch.object(current, 'ROOT', root), patch.object(current, 'HISTORICAL_SCRIPTS', archive):
                yield live, retained

    def test_original_supporting_identity_is_independent_of_changed_live_source(self):
        self.assertEqual(self.reference, {
            'path': 'scripts/probe_commons_compress_reachability.py',
            'sha256': 'ab45182e6ae7a2619a3a7041cabffafdcb3ba15284806d2bd16f805665311d12',
            'size_bytes': 14548,
        })
        self.assertEqual(len(self.snapshot), 14548)
        self.assertEqual(hashlib.sha256(self.snapshot).hexdigest(), self.reference['sha256'])
        header = b'blob ' + str(len(self.snapshot)).encode('ascii') + b'\0'
        self.assertEqual(hashlib.sha1(header + self.snapshot).hexdigest(),
                         'fe039d48971cd4b55187a35593f45239609a2b5e')
        with self.fixture() as (live, _):
            self.assertNotEqual(hashlib.sha256(live.read_bytes()).hexdigest(), self.reference['sha256'])
            current.validate_supporting_evidence([self.reference])

    def test_missing_snapshot_cannot_fall_back_to_matching_live_source(self):
        with self.fixture() as (live, retained):
            live.write_bytes(self.snapshot)
            retained.unlink()
            with self.assertRaisesRegex(ValueError, 'missing archived historical source'):
                current.validate_supporting_evidence([self.reference])

    def test_changed_snapshot_and_rewritten_reference_are_rejected(self):
        with self.fixture() as (_, retained):
            changed = self.snapshot + b'\n# Altered historical evidence.\n'
            retained.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, 'historical Commons source Git blob changed'):
                current.validate_supporting_evidence([self.reference])
            rewritten = dict(self.reference, sha256=hashlib.sha256(changed).hexdigest(),
                             size_bytes=len(changed))
            with self.assertRaisesRegex(ValueError, 'historical Commons source reference changed'):
                current.validate_supporting_evidence([rewritten])

    def test_original_reference_size_and_digest_remain_exact(self):
        with self.fixture():
            for field, value in [('size_bytes', 14548.0), ('size_bytes', '14548'),
                                 ('size_bytes', True), ('size_bytes', 14547), ('sha256', '0' * 64)]:
                with self.subTest(field=field, value=value), \
                        self.assertRaisesRegex(ValueError, 'historical Commons source reference changed'):
                    current.validate_supporting_evidence([dict(self.reference, **{field: value})])


class FindingCoverageRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = current.load(current.EVIDENCE)
        cls.index = current.load(current.ARCHIVE / 'finding-index.json')

    def prior_validate(self, mutated, commons=None):
        # The immutable report cites old script bytes. Resolve those citations
        # to their retained snapshots while leaving every other reference real.
        original_load, original_hash = previous.load, previous.raw_hash
        def read(path):
            if path == previous.EVIDENCE:
                return mutated
            if commons is not None and path == previous.BASE / 'commons-compress-reachability-2026-11-21.json':
                return commons
            return original_load(path)
        def digest(path):
            path = Path(path)
            try:
                rel = path.relative_to(ROOT).as_posix()
            except ValueError:
                rel = ''
            if rel in current.HISTORICAL_SCRIPT_PATHS:
                path = ARCHIVE / path.name
            return original_hash(path)
        with patch.object(previous, 'load', side_effect=read), \
                patch.object(previous, 'raw_hash', side_effect=digest):
            return previous.validate()

    def current_validate(self, mutated, commons=None):
        original_load = current.load
        def read(path):
            if path == current.EVIDENCE:
                return mutated
            if commons is not None and path == current.BASE / 'commons-compress-reachability-2026-11-21.json':
                return commons
            return original_load(path)
        with patch.object(current, 'load', side_effect=read):
            return current.validate()

    def test_unmodified_source_bound_evidence_passes(self):
        self.assertEqual(current.validate(), (490, 93))
        self.assertEqual(self.prior_validate(copy.deepcopy(self.evidence)), (490, 93))

    def test_duplicate_replacing_other_occurrence_is_rejected(self):
        evidence = copy.deepcopy(self.evidence)
        finding = next(row for row in evidence['findings'] if row['advisory_id'] == 'GHSA-7rjr-3q55-vv33')
        finding['occurrences'][1] = copy.deepcopy(finding['occurrences'][0])
        self.assertEqual(len(finding['occurrences']), 3)
        self.assertEqual(self.prior_validate(evidence), (490, 93))
        with self.assertRaisesRegex(ValueError, 'duplicate evidence occurrence'):
            self.current_validate(evidence)

    def test_other_valid_audit_for_same_source_is_rejected(self):
        evidence = copy.deepcopy(self.evidence)
        finding = next(row for row in evidence['findings'] if row['advisory_id'] == 'GHSA-7rjr-3q55-vv33')
        finding['occurrences'][0]['source_report'] = {
            'path': 'docs/dependency-evidence/issue45-exact-source-2026-11-21-v2/candidate/candidate-dependency-audit-0/gradle-tool-audit.json.gz',
            'sha256_uncompressed': '6137c9e6a7ebabc3130581363b31de627cf2a05b83fcf180bf711d6f707c7460',
        }
        self.assertEqual(self.prior_validate(evidence), (490, 93))
        with self.assertRaisesRegex(ValueError, 'source report does not match indexed dependency audit'):
            self.current_validate(evidence)

    def test_source_sha_and_package_version_are_checked(self):
        for field, value in (('source_sha', '0' * 40), ('package_version', '0.0')):
            with self.subTest(field=field):
                evidence = copy.deepcopy(self.evidence)
                evidence['findings'][1]['occurrences'][0][field] = value
                with self.assertRaisesRegex(ValueError, field.replace('_', ' ') if field == 'package_version' else field):
                    current.validate_occurrence_coverage(evidence, self.index)

    def test_realms_caller_coverage_and_digest_mutations(self):
        commons_path = current.BASE / 'commons-compress-reachability-2026-11-21.json'
        original = current.load(commons_path)
        inspection = current.load(current.REVIEW_INSPECTION)
        import gzip
        high_family = json.loads(gzip.decompress((current.BASE / 'high-family-inspection.json.gz').read_bytes()))
        current.validate_realms_caller_equivalence(original['additional_runtime_library_callers'], inspection, high_family)
        for mutation in ('empty', 'missing', 'duplicate', 'incorrect'):
            with self.subTest(mutation=mutation):
                commons = copy.deepcopy(original)
                row = commons['additional_runtime_library_callers'][0]
                classes = row['related_call_path_classes']
                if mutation == 'empty':
                    row['related_call_path_classes'] = []
                elif mutation == 'missing':
                    classes.pop()
                elif mutation == 'duplicate':
                    classes[1] = copy.deepcopy(classes[0])
                else:
                    classes[1]['sha256'] = 'a' * 64
                self.assertEqual(self.prior_validate(self.evidence, commons), (490, 93))
                with self.assertRaisesRegex(ValueError, 'Realms caller class'):
                    self.current_validate(self.evidence, commons)
        commons = copy.deepcopy(original)
        changed_inspection = copy.deepcopy(inspection)
        commons['additional_runtime_library_callers'][1]['related_call_path_classes'][1]['sha256'] = 'a' * 64
        changed_inspection['realms'][1]['related_call_path_classes'][1]['sha256'] = 'a' * 64
        self.assertEqual(self.prior_validate(self.evidence, commons), (490, 93))
        with self.assertRaisesRegex(ValueError, 'differs across versions'):
            current.validate_realms_caller_equivalence(commons['additional_runtime_library_callers'],
                                                       changed_inspection, high_family)

    def test_log4j_exact_configuration_binding_and_historical_correction(self):
        import gzip
        import tempfile
        inspection = current.load(current.REVIEW_INSPECTION)
        correction = current.load(current.LOG4J_ATTRIBUTION)
        chat_probe = current.load(current.BASE / 'log4j-chat-parameter-probes-2026-11-21.json')
        family = json.loads(gzip.decompress((current.BASE / 'high-family-inspection.json.gz').read_bytes()))
        current.validate_historical_log4j_attribution(correction, inspection, chat_probe, family)
        wrong = copy.deepcopy(correction)
        next(row for row in wrong['historical_runtime_case_attributions']
             if row['minecraft_version'] == '1.17.1')['historical_attribution'] = 'exact_client_embedded'
        with self.assertRaisesRegex(ValueError, 'attribution does not match client bytes'):
            current.validate_historical_log4j_attribution(wrong, inspection, chat_probe, family)

        report_path = current.BASE / 'log4j-runtime-hosted-2026-11-22/linux-report.json'
        report = current.load(report_path)
        mojang.validate_embedded_configurations(report, inspection, historical=True)
        bad = copy.deepcopy(report)
        one = next(row for row in bad['cases'] if row['name'] == '1.17.1-embedded-chat-jndi')
        one['configuration_scope'] = 'exact_client_embedded'
        # The prior validator accepts the false exact-configuration claim.
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'report.json'
            path.write_text(json.dumps(bad))
            self.assertEqual(old_mojang.validate(path)['case_count'], 27)
        with self.assertRaisesRegex(ValueError, 'must remain explicitly representative'):
            mojang.validate_embedded_configurations(bad, inspection, historical=True)

        new = copy.deepcopy(report)
        digest_by_version = {row['minecraft_version']: row['entry_sha256'] for row in inspection['clients']}
        for version in ('1.14.4', '1.17.1', '1.18.1'):
            case = next(row for row in new['cases'] if row['name'] == version + '-embedded-chat-jndi')
            case['logging_configuration'] = '1.18.1-embedded.xml' if version == '1.18.1' else '1.14.4-embedded.xml'
            case['configuration_scope'] = 'exact_client_embedded'
            case['configuration_sha256'] = digest_by_version[version]
        core_first = next(row for row in new['cases'] if row['name'] == '1.14.4-embedded-core-first-chat-jndi')
        core_first['configuration_scope'] = 'exact_client_embedded'
        core_first['configuration_sha256'] = digest_by_version['1.14.4']
        mojang.validate_embedded_configurations(new, inspection, historical=False)
        next(row for row in new['cases'] if row['name'] == '1.17.1-embedded-chat-jndi')['logging_configuration'] = '1.18.1-embedded.xml'
        with self.assertRaisesRegex(ValueError, 'does not match exact client bytes'):
            mojang.validate_embedded_configurations(new, inspection, historical=False)

    def test_corrected_runtime_archives_validate_on_both_platforms(self):
        import tempfile
        from zipfile import ZipFile
        index = current.load(current.EXACT_RUNTIME)
        inspection = current.load(current.REVIEW_INSPECTION)
        current.validate_corrected_runtime_artifacts(index, inspection)
        with tempfile.TemporaryDirectory() as temporary:
            for platform, row in index['platforms'].items():
                with self.subTest(platform=platform), ZipFile(ROOT / row['archive_path']) as archive:
                    report_path = Path(temporary) / (platform + '.json')
                    report_path.write_bytes(archive.read('mojang-log4j-runtime-probes.json'))
                    result = mojang.validate(report_path)
                    self.assertEqual(result['case_count'], 27)
                    report = json.loads(report_path.read_bytes())
                    self.assertEqual(report['analysis_commit'], index['analysis_commit'])
                    case = next(case for case in report['cases'] if case['name'] == '1.17.1-embedded-chat-jndi')
                    self.assertEqual(case['configuration_sha256'], row['configuration_sha256'])
                    self.assertEqual(case['observed']['NO_NETWORK_CONTEXT_CALLS'], 2)


if __name__ == '__main__':
    unittest.main()
