"""Invalid JAR inputs should fail clearly through the verifier CLI."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VerifyCliTests(unittest.TestCase):
    def test_truncated_jar_has_a_clean_nonzero_error(self):
        with tempfile.TemporaryDirectory() as temp:
            jar = Path(temp) / 'truncated.jar'
            jar.write_bytes(b'PK\x03\x04truncated')
            result = subprocess.run([sys.executable, str(ROOT/'scripts/verify_supported_apis.py'), '--jar', str(jar)],
                                    capture_output=True, text=True, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('API compatibility check failed:', result.stderr)
            self.assertNotIn('Traceback', result.stderr)


if __name__ == '__main__':
    unittest.main()
