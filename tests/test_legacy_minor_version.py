"""Legacy class-file minor versions are valid; modern preview files are not."""
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage


class LegacyMinorVersionTests(unittest.TestCase):
    def test_jvm_accepts_legacy_minor_and_gate_rejects_preview(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root/'Fixture.java'
            source.write_text('public class Fixture { public static void main(String[] args) {} }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(source)], check=True, capture_output=True)
            cls = root/'Fixture.class'
            original = cls.read_bytes()
            legacy = original[:4] + struct.pack('>HH', 1, 52) + original[8:]
            cls.write_bytes(legacy)
            subprocess.run([java, '-Xverify:all', '-cp', str(root), 'Fixture'], check=True, capture_output=True)
            for minor, major, accepted in ((1, 52, True), (65535, 52, True), (1, 56, False), (65535, 61, False)):
                data = io.BytesIO()
                with ZipFile(data, 'w') as jar:
                    jar.writestr('Fixture.class', original[:4] + struct.pack('>HH', minor, major) + original[8:])
                with self.subTest(major=major, minor=minor), ZipFile(io.BytesIO(data.getvalue())) as jar:
                    if accepted:
                        game_linkage.read_candidate_classes(jar, 61)
                    else:
                        with self.assertRaisesRegex(ValueError, 'class version or preview bytecode'):
                            game_linkage.read_candidate_classes(jar, 61)


if __name__ == '__main__':
    unittest.main()
