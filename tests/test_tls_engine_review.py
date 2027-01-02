"""Exercise the native engine decision using the retained jobs and real positive controls."""
from copy import deepcopy
from datetime import date
import unittest

from rehearsal_inputs import decode, zip_members
from test_http_format_review import ArchiveReviewFixture, read
from verify_observed_security_runs import Lz4ProviderReview, TlsEngineReview as Review


def upload(archive, hosts, selected, member):
    names = [str(h['artifact']) + '.zip' for h in hosts]
    parts = zip_members(read(Review.DIRECTORY + archive), names, archive)
    raw = parts[str(selected['artifact']) + '.zip']
    return decode(zip_members(raw, [member], archive)[member])


class TlsEngineTests(ArchiveReviewFixture, unittest.TestCase):
    review_day = date(2027, 1, 2)
    review = Review
    predecessor = Lz4ProviderReview

    def test_exact_transition_stays_blocking(self):
        result = self.replay()
        self.assertEqual((result['groups'], result['updated'], result['matches'], result['blocking'],
                          result['warnings']), (13, 5, 786, 574, 212))
        self.assertFalse(result['runtime_observed'] or result['security_accepted'] or result['authorizes_release'])
        for path in (Review.DIRECTORY + 'builds.zip', Review.DIRECTORY + 'origins.zip',
                     Review.DIRECTORY + 'uploads.zip', Review.DIRECTORY + 'classes.json',
                     'diagnostics/gradle-providers/EngineTypes.java', 'diagnostics/gradle-providers/collect.py',
                     'scripts/audit_dependencies.py', Review.ACTIVE):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.replay(**{path: b'changed'})

    def test_precise_upstream_decision_and_every_scope_are_required(self):
        old, new = (decode(x['ledger.json']) for x in (self.old, self.new))
        args = (old, new, self.pins, self.meta['older'])
        keys = set().union(*Review.changed_keys(*args).values())
        self.assertEqual(keys, self.meta['decisions'].keys())
        for before, after in zip(old['records'], new['records']):
            if before['key'] not in keys:
                continue
            upstream = before['upstream_review']
            self.assertEqual(self.meta['decisions'][before['key']]['upstream_review'], upstream)
            self.assertNotIn('upstream_review', after)
            for field in ('inventory_sha256', 'source_sha'):
                before['upstream_review'] = dict(upstream, **{field: '0' * len(upstream[field])})
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'scope'):
                    Review.changed_keys(*args)
                before['upstream_review'] = upstream
            scopes = before['scopes']
            for i, name in enumerate(scopes):
                before['scopes'] = after['scopes'] = scopes[:i] + scopes[i + 1:]
                with self.subTest(missing=name), self.assertRaisesRegex(ValueError, 'scope'):
                    Review.changed_keys(*args)
                before['scopes'] = after['scopes'] = scopes

    def test_optional_bridge_and_independent_context_reopen_review(self):
        control = self.meta['controls']['optional']
        roots = control['org.conscrypt:conscrypt-openjdk-uber:2.5.2']['roots']
        for field, substitute in [('engine_roots', roots), ('known_classes', [Review.BRIDGE + '.class']),
                                  ('registered', {'META-INF/services/java.security.Provider': 'Provider'})]:
            meta = deepcopy(self.meta)
            game = meta['launcher']['table']['1.21.4']
            meta['launcher']['files'][game['have']['client']][field] = substitute
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'competing launcher'):
                Review.check_boundary(meta)
        meta = deepcopy(self.meta)
        item = next(iter(meta['runtimes'].values()))
        item['parents'].update(roots)
        with self.assertRaisesRegex(ValueError, 'Java engine'):
            Review.check_boundary(meta)
        for entry in self.meta['artifacts']:
            meta = deepcopy(self.meta)
            meta['artifacts'][entry]['api']['OpenSsl']['external'].remove(Review.BRIDGE)
            with self.subTest(patch=entry), self.assertRaisesRegex(ValueError, 'Netty engine requirement'):
                Review.check_boundary(meta)

    def test_publisher_image_services_and_archive_membership_are_all_required(self):
        hosts = self.meta['platforms']
        for system, host in hosts.items():
            raw = upload('origins.zip', hosts.values(), host, 'origins.json')
            for kind in ('services', 'classes', 'module'):
                changed = deepcopy(raw)
                game = changed['games']['1.20.2']
                if kind == 'services':
                    game['tls_services'].append(dict(implementation='Other', provider='Extra'))
                elif kind == 'classes':
                    game['tls_classes']['client'].append(Review.BRIDGE + '.class')
                else:
                    changed['runtimes'][game['component']]['manifest_sha256'] = '0' * 64
                with self.subTest(platform=system, kind=kind), self.assertRaisesRegex(ValueError, 'TLS|identity'):
                    Review.check_classes(self.meta, changed, self.pins, self.games)

    def test_build_rejects_new_types_and_missing_existing_references(self):
        groups = self.meta['builds']['groups']
        group = '1.20.5-1.20.6'
        for system, host in groups[group].items():
            data = upload('builds.zip', [v for p in groups.values() for v in p.values()], host, 'inputs.json')
            args = (self.meta, self.pins[group], self.meta['base_selection_sha256'], group, system, host)
            for kind in ('jdk', 'missing', 'versioned', 'nested', 'bridge'):
                changed = deepcopy(data)
                jars = changed['archives']
                if kind == 'jdk':
                    changed['jdk']['types']['other'] = {'parent': Review.ENGINE}
                elif kind == 'missing':
                    jars[self.meta['extra']['archive']]['tls_references'].clear()
                elif kind == 'bridge':
                    next(iter(jars.values()))['entries'][Review.BRIDGE + '.class'] = '1' * 64
                else:
                    jar = next(j for j in jars.values() if j['nested'])
                    if kind == 'nested':
                        jar = next(iter(jar['nested'].values()))['contents']
                    jar['tls_references']['META-INF/versions/11/Example.class'] = '1' * 64
                with self.subTest(platform=system, kind=kind), self.assertRaisesRegex(ValueError, 'build'):
                    Review.check_build(*args, changed)
