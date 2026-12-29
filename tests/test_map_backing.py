"""Exercise the product's held-map geometry without loading Minecraft."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import java_toolchain


ROOT = Path(__file__).resolve().parents[1]


class MapBackingTest(unittest.TestCase):
    def test_terrain_clearance_outline_uvs_and_winding(self):
        source = ROOT / 'src/main/java/tech/rolly/thirdpersonreadablemaps/MapBacking.java'
        check = ROOT / 'tests/CheckMapBacking.java'
        with tempfile.TemporaryDirectory() as classes:
            subprocess.run([java_toolchain.which('javac'), '--release', '8', '-proc:none',
                            '-d', classes, source, check], cwd=classes, timeout=60, check=True)
            subprocess.run([java_toolchain.which('java'), '-cp', classes,
                            'tech.rolly.thirdpersonreadablemaps.CheckMapBacking'],
                           cwd=classes, timeout=60, check=True)
