"""Pins apply to each selected launcher classpath, not unselected metadata."""
from pathlib import Path
import sys
import io
from zipfile import ZipFile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage


class PlatformLibraryPinTests(unittest.TestCase):
    def test_equal_digest_does_not_skip_distinct_platform_url(self):
        buf = io.BytesIO()
        with ZipFile(buf, 'w'):
            pass
        data = buf.getvalue()
        expected = 'org.joml:joml:1.10.5'
        entries = [{'name': expected, 'downloads': {'artifact': {'sha1': 'a', 'size': len(data), 'url': url}},
                    'rules': [{'action': 'allow', 'os': {'name': platform}}]}
                   for platform, url in (('linux', 'one'), ('windows', 'two'), ('osx', 'one'))]
        calls = []
        def fetch(artifact):
            calls.append(artifact['url'])
            return data
        runtime = game_linkage.RuntimeLibraries({'libraries': entries}, fetch, 'fixture')
        runtime.require_pinned('org/joml/', expected)
        self.assertEqual(runtime.platforms(), ['linux'])
        for platform in runtime.platforms():
            runtime.select(platform)
            runtime.archive('org/joml/')
        self.assertEqual(calls, ['one', 'two'])
        def failing_mirror(artifact):
            if artifact['url'] == 'two':
                raise ValueError('bad mirror digest')
            return data
        runtime = game_linkage.RuntimeLibraries({'libraries': entries}, failing_mirror, 'fixture')
        self.assertEqual(runtime.platforms(), ['linux'])
        with self.assertRaisesRegex(ValueError, 'bad mirror digest'):
            runtime.archive('org/joml/')
        # The first valid URL may be cached, but its bad mirror must still fail.
        with self.assertRaisesRegex(ValueError, 'bad mirror digest'):
            runtime.archive('org/joml/')

    def test_selected_platform_artifacts_require_the_expected_version(self):
        expected = 'org.joml:joml:1.10.5'
        def item(name, digest, rules=None):
            result = {'name': name, 'downloads': {'artifact': {'sha1': digest, 'size': 1, 'url': 'fixture'}}}
            if rules is not None:
                result['rules'] = rules
            return result
        non_osx = [{'action': 'allow'}, {'action': 'disallow', 'os': {'name': 'osx'}}]
        osx_only = [{'action': 'allow', 'os': {'name': 'osx'}}]
        selected = [item(expected, 'a', non_osx), item(expected, 'b', osx_only)]
        runtime = game_linkage.RuntimeLibraries({'libraries': selected}, lambda _: None, 'fixture')
        runtime.require_pinned('org/joml/', expected)
        self.assertEqual(set(runtime.artifacts('org/joml/', 'linux')), {('a', 1)})
        self.assertEqual(set(runtime.artifacts('org/joml/', 'osx')), {('b', 1)})
        self.assertEqual(runtime.platforms(), ['linux', 'osx'])
        for variant in (
                [selected[0], item('org.joml:joml:9.9.9', 'b', osx_only)],
                [selected[0], item('org.joml:joml:9.9.9', 'a', osx_only)],
                [selected[0]],
                selected + [item(expected, 'c')],
        ):
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, 'unexpected library version|ambiguous declared libraries'):
                game_linkage.RuntimeLibraries({'libraries': variant}, lambda _: None, 'fixture').require_pinned('org/joml/', expected)
        unselected = selected + [item('org.joml:joml:9.9.9', 'c', [{'action': 'disallow'}])]
        game_linkage.RuntimeLibraries({'libraries': unselected}, lambda _: None, 'fixture').require_pinned('org/joml/', expected)
        classifier = selected + [item(expected + ':extra', 'c', [{'action': 'disallow'}])]
        with self.assertRaisesRegex(ValueError, 'unsupported library coordinate'):
            game_linkage.RuntimeLibraries({'libraries': classifier}, lambda _: None, 'fixture').require_pinned('org/joml/', expected)


if __name__ == '__main__':
    unittest.main()
