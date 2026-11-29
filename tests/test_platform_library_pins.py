"""Pins apply to each selected launcher classpath, not unselected metadata."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage


class PlatformLibraryPinTests(unittest.TestCase):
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
