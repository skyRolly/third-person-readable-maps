"""Bytecode loads must reference constants of the appropriate kind and width."""
from pathlib import Path
import shutil
import java_toolchain
import struct
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import jvm_linkage


def constant_indices(data):
    count = struct.unpack_from('>H', data, 8)[0]
    offset, index, found = 10, 1, {}
    while index < count:
        tag = data[offset]
        offset += 1
        found.setdefault(tag, []).append(index)
        if tag == 1:
            size = struct.unpack_from('>H', data, offset)[0]
            offset += 2 + size
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            offset += 4
        elif tag in (5, 6):
            offset += 8
            index += 1
        elif tag in (7, 8, 16, 19, 20):
            offset += 2
        elif tag == 15:
            offset += 3
        else:
            raise AssertionError('unexpected fixture constant tag: ' + str(tag))
        index += 1
    return found


class InvokeDynamicConstantTests(unittest.TestCase):
    def test_valid_lambda_and_wrong_constant_tag(self):
        javac = java_toolchain.which('javac')
        if not javac:
            self.skipTest('javac is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'Fixture.java'
            source.write_text('public class Fixture { static final String TEXT="marker"; '
                              'Runnable get() { return () -> {}; } }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', str(source)], check=True, capture_output=True, timeout=60)
            data = (root / 'Fixture.class').read_bytes()
            cp = constant_indices(data)
            self.assertTrue(jvm_linkage.parse(data)['dynamic_sites'])
            old = b'\xba' + struct.pack('>H', cp[18][0]) + b'\0\0'
            new = b'\xba' + struct.pack('>H', cp[8][0]) + b'\0\0'
            self.assertEqual(data.count(old), 1)
            with self.assertRaisesRegex(ValueError, 'invalid constant pool reference'):
                jvm_linkage.parse(data.replace(old, new, 1))

    def test_load_opcodes_reject_unloadable_or_wrong_width_constants(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'Fixture.java'
            source.write_text('public class Fixture { '
                              'static Object text() { return "marker"; } '
                              'static long number() { return 1234567890123L; } '
                              'static Runnable lambda() { return () -> {}; } '
                              'public static void main(String[] args) { text(); number(); lambda(); } }',
                              encoding='utf-8')
            subprocess.run([javac, '--release', '8', str(source)], check=True, capture_output=True, timeout=60)
            target = root / 'Fixture.class'
            data = target.read_bytes()
            cp = constant_indices(data)
            self.assertLess(max(cp[8][0], cp[18][0], cp[5][0]), 256)
            jvm_linkage.parse(data)
            subprocess.run([java, '-Xverify:all', '-cp', str(root), 'Fixture'], check=True, capture_output=True)
            variants = [
                (bytes((18, cp[8][0])), bytes((18, cp[18][0]))),
                (bytes((18, cp[8][0])), bytes((18, cp[5][0]))),
                (b'\x14' + struct.pack('>H', cp[5][0]), b'\x14' + struct.pack('>H', cp[8][0])),
                (b'\x14' + struct.pack('>H', cp[5][0]), b'\x13' + struct.pack('>H', cp[5][0])),
            ]
            for original, replacement in variants:
                with self.subTest(replacement=replacement.hex()):
                    self.assertEqual(data.count(original), 1)
                    changed = data.replace(original, replacement, 1)
                    with self.assertRaisesRegex(ValueError, 'invalid constant pool reference'):
                        jvm_linkage.parse(changed)
                    target.write_bytes(changed)
                    result = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'Fixture'],
                                            capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertRegex(result.stderr, 'VerifyError|ClassFormatError')

    def test_dynamic_field_descriptor_widths(self):
        for descriptor, expected in [('I', 1), ('F', 1), ('J', 2), ('D', 2),
                                     ('Ljava/lang/String;', 1), ('[J', 1), ('[[D', 1)]:
            with self.subTest(descriptor=descriptor):
                self.assertEqual(jvm_linkage.field_descriptor_slots(descriptor), expected)
        for descriptor in ('', 'V', '[', 'L;', 'L/foo;', 'Lfoo//Bar;', 'Iextra', 'Lfoo;extra;'):
            with self.subTest(descriptor=descriptor), self.assertRaisesRegex(ValueError, 'invalid field descriptor'):
                jvm_linkage.field_descriptor_slots(descriptor)

    def test_dynamic_constant_load_width_matches_opcode(self):
        from test_linkage_invalid_inputs import HandBuiltClass, u2

        def fixture(descriptor, opcode):
            source = HandBuiltClass(major=55)
            constructor = source.reference(10, source.parent, '<init>', '()V')
            handle = source.handle(8, constructor)
            dynamic = source.constant(b'\x11' + u2(0) + u2(source.name_type('value', descriptor)))
            source.attribute('BootstrapMethods', u2(1) + u2(handle) + u2(0))
            load = bytes((18, dynamic)) if opcode == 18 else bytes((20,)) + u2(dynamic)
            source.method(9, 'main', '([Ljava/lang/String;)V', load + (b'\x57' if opcode == 18 else b'\x58') + b'\xb1',
                          stack=2, locals_=1)
            return source.build()

        for descriptor, opcode, valid in (('I', 18, True), ('J', 20, True),
                                           ('J', 18, False), ('I', 20, False)):
            with self.subTest(descriptor=descriptor, opcode=opcode):
                raw = fixture(descriptor, opcode)
                if valid:
                    self.assertTrue(jvm_linkage.parse(raw)['dynamic_sites'])
                else:
                    with self.assertRaisesRegex(ValueError, 'invalid dynamic constant width for load opcode'):
                        jvm_linkage.parse(raw)


if __name__ == '__main__':
    unittest.main()
