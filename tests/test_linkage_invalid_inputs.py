"""Reject invalid class operands and runtime-library class identities."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import warnings
from zipfile import ZipFile

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage
import jvm_linkage


def u2(value):
    return struct.pack('>H', value)


def u4(value):
    return struct.pack('>I', value)


def utf(value):
    raw = value.encode('utf-8')
    return b'\x01' + u2(len(raw)) + raw


def new_fixture(owner_index, literal=False, duplicate_code=False, main_code=None,
                main_descriptor='([Ljava/lang/String;)V'):
    pool = [utf('fixture/Caller'), b'\x07' + u2(1), utf('java/lang/Object'), b'\x07' + u2(3),
            utf('<init>'), utf('()V'), b'\x0c' + u2(5) + u2(6), b'\x0a' + u2(4) + u2(7),
            utf('Code'), utf('main'), utf(main_descriptor), utf('[I'), b'\x07' + u2(12),
            utf('[Ljava/lang/Object;'), b'\x07' + u2(14)]
    def method(access, name, desc, code, stack, locals_, duplicate=False):
        code_attr = u2(stack) + u2(locals_) + u4(len(code)) + code + u2(0) + u2(0)
        attr = u2(9) + u4(len(code_attr)) + code_attr
        return u2(access) + u2(name) + u2(desc) + u2(2 if duplicate else 1) + attr * (2 if duplicate else 1)
    init = method(1, 5, 6, b'\x2a\xb7\x00\x08\xb1', 1, 1)
    code = (b'\x12' + bytes([owner_index]) + b'\x57\xb1' if literal else
            b'\xbb' + u2(owner_index) + b'\x59\xb7\x00\x08\x57\xb1')
    if main_code is not None:
        code = main_code
    main = method(9, 10, 11, code, 2, 1, duplicate_code)
    return (b'\xca\xfe\xba\xbe' + u2(0) + u2(52) + u2(len(pool) + 1) + b''.join(pool) +
            u2(0x21) + u2(2) + u2(4) + u2(0) + u2(0) + u2(2) + init + main + u2(0))


def handle_fixture(kind, *, handle_descriptor='()V', use_handle=True):
    pool = [utf('fixture/Caller'), b'\x07' + u2(1), utf('java/lang/Object'), b'\x07' + u2(3),
            utf('<init>'), utf('()V'), b'\x0c' + u2(5) + u2(6), b'\x0a' + u2(4) + u2(7),
            utf('Code'), utf('main'), utf('([Ljava/lang/String;)V')]
    handle_ref = 8
    if handle_descriptor != '()V':
        pool += [utf(handle_descriptor), b'\x0c' + u2(5) + u2(12), b'\x0a' + u2(4) + u2(13)]
        handle_ref = 14
    pool.append(b'\x0f' + bytes([kind]) + u2(handle_ref))
    handle_index = len(pool)
    def method(access, name, desc, code, stack, locals_):
        body = u2(stack) + u2(locals_) + u4(len(code)) + code + u2(0) + u2(0)
        return u2(access) + u2(name) + u2(desc) + u2(1) + u2(9) + u4(len(body)) + body
    init = method(1, 5, 6, b'\x2a\xb7\x00\x08\xb1', 1, 1)
    code = b'\x12' + bytes([handle_index]) + b'\x57\xb1' if use_handle else b'\xb1'
    main = method(9, 10, 11, code, 1, 1)
    return (b'\xca\xfe\xba\xbe' + u2(0) + u2(52) + u2(len(pool) + 1) + b''.join(pool) +
            u2(0x21) + u2(2) + u2(4) + u2(0) + u2(0) + u2(2) + init + main + u2(0))


def annotation_attribute_fixture(location, attributes, descriptor=None):
    pool = [utf('fixture/Annotated'), b'\x07' + u2(1), utf('java/lang/Object'), b'\x07' + u2(3),
            utf('RuntimeVisibleAnnotations'), utf('RuntimeInvisibleAnnotations'), utf('Lfixture/A;'),
            utf('Lfixture/B;'), utf('member'), utf(descriptor if location == 'method' and descriptor else '()V'),
            utf(descriptor if location == 'field' and descriptor else 'I')]

    def attribute(visibility, kind):
        payload = u2(1) + u2(7 if kind == 'A' else 8) + u2(0)
        return u2(5 if visibility == 'visible' else 6) + u4(len(payload)) + payload

    attrs = b''.join(attribute(*a) for a in attributes)
    field = u2(1) + u2(9) + u2(11) + u2(len(attributes)) + attrs if location == 'field' else b''
    method = u2(0x0401) + u2(9) + u2(10) + u2(len(attributes)) + attrs if location == 'method' else b''
    return (b'\xca\xfe\xba\xbe' + u2(0) + u2(52) + u2(len(pool) + 1) + b''.join(pool) +
            u2(0x0421) + u2(2) + u2(4) + u2(0) + u2(bool(field)) + field +
            u2(bool(method)) + method + u2(len(attributes) if location == 'class' else 0) +
            (attrs if location == 'class' else b''))


def unused_handle_fixture(kind, descriptor, owner=4):
    """Keep the handle unconsumed so class-file validation must find it."""
    name = '<init>' if kind == 8 else 'unresolved'
    tag = 9 if kind <= 4 else 11 if kind == 9 else 10
    pool = [utf('fixture/Caller'), b'\x07' + u2(1), utf('java/lang/Object'), b'\x07' + u2(3),
            utf('<init>'), utf('()V'), b'\x0c' + u2(5) + u2(6), b'\x0a' + u2(4) + u2(7),
            utf('Code'), utf('main'), utf('([Ljava/lang/String;)V'), utf(descriptor), utf(name),
            b'\x0c' + u2(13) + u2(12), bytes([tag]) + u2(owner) + u2(14),
            b'\x0f' + bytes([kind]) + u2(15), b'\x08' + u2(3)]
    def method(access, name_index, desc_index, code, stack, locals_):
        body = u2(stack) + u2(locals_) + u4(len(code)) + code + u2(0) + u2(0)
        return u2(access) + u2(name_index) + u2(desc_index) + u2(1) + u2(9) + u4(len(body)) + body
    init = method(1, 5, 6, b'\x2a\xb7\x00\x08\xb1', 1, 1)
    main = method(9, 10, 11, b'\xb1', 0, 1)
    return (b'\xca\xfe\xba\xbe' + u2(0) + u2(52) + u2(len(pool) + 1) + b''.join(pool) +
            u2(0x21) + u2(2) + u2(4) + u2(0) + u2(0) + u2(2) + init + main + u2(0))


def duplicate_bootstrap_table(raw, empty_first=False):
    """Append an empty table to a javac lambda without changing its pool/code."""
    reader = jvm_linkage.Reader(raw)
    reader.read(8)
    count = reader.u2()
    names, index = {}, 1
    while index < count:
        tag = reader.u1()
        if tag == 1:
            names[index] = reader.read(reader.u2()).decode('utf-8')
        elif tag in (5, 6):
            reader.read(8)
            index += 1
        else:
            reader.read({3: 4, 4: 4, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4,
                         15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}[tag])
        index += 1
    reader.read(6)
    reader.read(2 * reader.u2())
    for _ in range(2):
        for _ in range(reader.u2()):
            reader.read(6)
            for _ in range(reader.u2()):
                reader.u2()
                reader.read(reader.u4())
    offset = reader.buf.tell()
    count = reader.u2()
    attributes, bootstrap_index = [], None
    for _ in range(count):
        start = reader.buf.tell()
        name_index = reader.u2()
        reader.read(reader.u4())
        attribute = raw[start:reader.buf.tell()]
        if names[name_index] == 'BootstrapMethods':
            bootstrap_index = name_index
            if empty_first:
                attribute = u2(name_index) + u4(2) + u2(0)
        attributes.append(attribute)
    if bootstrap_index is None:
        raise AssertionError('javac lambda did not contain BootstrapMethods')
    attributes.append(u2(bootstrap_index) + u4(2) + u2(0))
    return raw[:offset] + u2(count + 1) + b''.join(attributes)


class InvalidLinkageInputs(unittest.TestCase):
    def check_packaged_class(self, raw, error=None):
        buffer = io.BytesIO()
        with ZipFile(buffer, 'w') as jar:
            jar.writestr('fixture/Caller.class', raw)
        with ZipFile(io.BytesIO(buffer.getvalue())) as jar:
            if error is None:
                return game_linkage.read_candidate_classes(jar, 52)
            with self.assertRaisesRegex(ValueError, error):
                game_linkage.read_candidate_classes(jar, 52)

    def test_unused_handle_owners_require_class_constants(self):
        java = java_toolchain.which('java')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'fixture/Caller.class'
            path.parent.mkdir()
            for owner in (4, 0, 3, 17, 99):
                with self.subTest(owner=owner):
                    raw = unused_handle_fixture(8, '()V', owner)
                    self.check_packaged_class(raw, None if owner == 4 else 'invalid constant pool reference')
                    if java:
                        path.write_bytes(raw)
                        result = subprocess.run([java, '-Xverify:all', '-cp', temp, 'fixture.Caller'],
                                                capture_output=True, text=True)
                        self.assertEqual(result.returncode == 0, owner == 4, result.stderr)
                        if owner != 4:
                            self.assertIn('ClassFormatError', result.stderr)

    def test_unused_handles_validate_descriptors_for_each_reference_kind(self):
        java = java_toolchain.which('java')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'fixture/Caller.class'
            path.parent.mkdir()
            for kind in range(1, 10):
                valid = 'I' if kind <= 4 else '()V'
                invalid = '(I)V' if kind <= 4 else '(I)Q'
                for descriptor in (valid, invalid):
                    with self.subTest(kind=kind, descriptor=descriptor):
                        raw = unused_handle_fixture(kind, descriptor)
                        self.check_packaged_class(raw, None if descriptor == valid else 'invalid .* descriptor')
                        if java:
                            path.write_bytes(raw)
                            result = subprocess.run([java, '-Xverify:all', '-cp', temp, 'fixture.Caller'],
                                                    capture_output=True, text=True)
                            self.assertEqual(result.returncode == 0, descriptor == valid, result.stderr)
                            if descriptor != valid:
                                self.assertIn('ClassFormatError', result.stderr)
            for kind in range(5, 10):
                for slots in (254, 255):
                    with self.subTest(kind=kind, slots=slots):
                        raw = unused_handle_fixture(kind, '(' + 'I' * slots + ')V')
                        self.check_packaged_class(raw, None if kind == 6 or slots == 254
                                                  else 'invalid method descriptor')

    def test_declaration_and_contribution_descriptors_match_member_kind(self):
        for kind, descriptor in (('method', 'I'), ('field', '()V')):
            member = {'kind': kind, 'name': 'helper', 'descriptor': descriptor,
                      'access': 0x000a, 'visible_annotations': {}}
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'invalid .* descriptor'):
                game_linkage.validate_contribution_descriptor(member, {})
            raw = annotation_attribute_fixture(kind, [], descriptor)
            for include_code in (False, True):
                with self.subTest(kind=kind, include_code=include_code), self.assertRaisesRegex(
                        ValueError, 'invalid .* descriptor'):
                    jvm_linkage.parse(raw, include_code=include_code)
        self.check_packaged_class(new_fixture(4, main_descriptor='I'), 'invalid method descriptor')

    def test_code_length_boundaries_match_class_loading(self):
        java = java_toolchain.which('java')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'fixture/Caller.class'
            path.parent.mkdir()
            for length in (0, 1, 65535, 65536):
                with self.subTest(length=length):
                    code = b'\x00' * (length - 1) + b'\xb1' if length else b''
                    raw = new_fixture(4, main_code=code)
                    valid = 0 < length < 65536
                    self.check_packaged_class(raw, None if valid else 'invalid method Code length')
                    if java:
                        path.write_bytes(raw)
                        result = subprocess.run([java, '-Xverify:all', '-cp', temp, 'fixture.Caller'],
                                                capture_output=True, text=True)
                        self.assertEqual(result.returncode == 0, valid, result.stderr)
                        if not valid:
                            self.assertIn('ClassFormatError', result.stderr)

    def test_duplicate_bootstrap_tables_fail_even_when_one_is_empty(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'Lambda.java'
            source.write_text('public class Lambda { public static void main(String[] a) { '
                              'Runnable r = () -> {}; r.run(); } }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', temp, str(source)],
                           check=True, capture_output=True)
            path = root / 'Lambda.class'
            original = path.read_bytes()
            self.assertTrue(jvm_linkage.parse(original)['dynamic_sites'])
            for empty_first in (None, False, True):
                with self.subTest(empty_first=empty_first):
                    raw = original if empty_first is None else duplicate_bootstrap_table(original, empty_first)
                    path.write_bytes(raw)
                    result = subprocess.run([java, '-Xverify:all', '-cp', temp, 'Lambda'],
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, empty_first is None, result.stderr)
                    if empty_first is not None:
                        self.assertIn('ClassFormatError', result.stderr)
                    for include_code in (False, True):
                        if empty_first is None:
                            jvm_linkage.parse(raw, include_code=include_code)
                        else:
                            with self.assertRaisesRegex(ValueError, 'duplicate BootstrapMethods attribute'):
                                jvm_linkage.parse(raw, include_code=include_code)

    def test_duplicate_code_attributes_fail_including_header_only_reads(self):
        java = java_toolchain.which('java')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'fixture/Caller.class'
            path.parent.mkdir()
            for duplicate in (False, True):
                raw = new_fixture(4, duplicate_code=duplicate)
                path.write_bytes(raw)
                if java:
                    result = subprocess.run([java, '-cp', temp, 'fixture.Caller'], capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, not duplicate, result.stderr)
                    if duplicate:
                        self.assertIn('ClassFormatError', result.stderr)
                for include_code in (False, True):
                    if duplicate:
                        with self.assertRaisesRegex(ValueError, 'duplicate method Code attribute'):
                            jvm_linkage.parse(raw, include_code=include_code)
                    else:
                        jvm_linkage.parse(raw, include_code=include_code)

    def test_static_method_can_have_255_parameter_slots(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            parameters = ','.join('int p' + str(i) for i in range(255))
            source = root / 'SlotLimit.java'
            source.write_text('public class SlotLimit { public static void valid(' + parameters +
                              ') {} public static void main(String[] args) {} }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(source)], check=True, capture_output=True)
            subprocess.run([java, '-Xverify:all', '-cp', temp, 'SlotLimit'], check=True, capture_output=True)
            parsed = jvm_linkage.parse((root / 'SlotLimit.class').read_bytes())
            descriptor = next(m['descriptor'] for m in parsed['members'] if m['name'] == 'valid')
            self.assertEqual(len(jvm_linkage.method_descriptor_parts(descriptor)[0]), 255)
            self.assertEqual(jvm_linkage.descriptor_class_names(descriptor), set())
            with self.assertRaisesRegex(ValueError, 'invalid method descriptor'):
                jvm_linkage.interface_argument_slots(descriptor)
            with self.assertRaisesRegex(ValueError, 'invalid method descriptor'):
                jvm_linkage.method_descriptor_parts('(' + 'I' * 256 + ')V')

    def test_contribution_slot_limit_includes_only_an_instance_receiver(self):
        member = {'kind': 'method', 'name': 'helper', 'descriptor': '(' + 'I' * 255 + ')V',
                  'access': 0x000a, 'visible_annotations': {}}
        game_linkage.validate_contribution_descriptor(member, {})  # private static: 255 argument slots
        member['access'] = 0x0001
        with self.assertRaisesRegex(ValueError, 'invalid method descriptor'):
            game_linkage.validate_contribution_descriptor(member, {})
        member['descriptor'] = '(' + 'I' * 254 + ')V'
        game_linkage.validate_contribution_descriptor(member, {})

    def test_bridge_return_covariance_requires_compatible_array_components(self):
        lookup = {}.get
        check = game_linkage.bridge_return_assignable
        self.assertTrue(check('[[I', '[Ljava/lang/Object;', lookup))
        self.assertTrue(check('[I', 'Ljava/lang/Cloneable;', lookup))
        self.assertFalse(check('[I', '[Ljava/lang/Object;', lookup))
        self.assertFalse(check('[I', '[J', lookup))
        self.assertFalse(check('Ljava/lang/Integer;', 'Ljava/lang/Number;', lookup))

    def test_synthetic_mixin_types_are_parsed_in_all_descriptor_positions(self):
        targets = {'fixture/Mixin': 'game/Target'}
        for descriptor in ('()Lfixture/Mixin;', '(Lfixture/Mixin;)V',
                           '([[Lfixture/Mixin;I)[Lfixture/Mixin;'):
            member = {'kind': 'method', 'name': 'helper', 'descriptor': descriptor,
                      'access': 0x1001, 'visible_annotations': {}}
            with self.subTest(descriptor=descriptor), self.assertRaisesRegex(
                    ValueError, 'Mixin contribution descriptor referencing a Mixin'):
                game_linkage.validate_contribution_descriptor(member, targets)
        field = {'kind': 'field', 'name': 'field', 'descriptor': '[[Lfixture/Mixin;', 'access': 0x1001}
        with self.assertRaisesRegex(ValueError, 'Mixin contribution descriptor'):
            game_linkage.validate_contribution_descriptor(field, targets)
        for descriptor in ('()Ljava/lang/Object;', '(Lfixture/MixinExtra;)[I'):
            member = {'kind': 'method', 'name': 'helper', 'descriptor': descriptor,
                      'access': 0x1001, 'visible_annotations': {}}
            game_linkage.validate_contribution_descriptor(member, targets)
        ordinary = {'kind': 'method', 'name': 'helper', 'descriptor': '()Lfixture/Mixin;',
                    'access': 0x0001, 'visible_annotations': {}}
        with self.assertRaisesRegex(ValueError, 'Mixin contribution descriptor'):
            game_linkage.validate_contribution_descriptor(ordinary, targets)
        for descriptor in ('(Lfixture/Mixin)V', '(I)Q', '[V'):
            with self.subTest(descriptor=descriptor), self.assertRaises(ValueError):
                jvm_linkage.descriptor_class_names(descriptor)

    def test_mixin_static_method_visibility_matches_applicator(self):
        node = {'annotations': {}, 'members': [
            {'kind': 'method', 'name': 'helper', 'access': 0, 'annotations': {}, 'visible_annotations': {}}
        ]}
        for flags, accepted in ((0x0009, False), (0x000c, False), (0x0008, False),
                                (0x000a, True), (0x1009, True)):
            with self.subTest(flags=flags):
                node['members'][0]['access'] = flags
                if accepted:
                    game_linkage.validate_mixin_semantics({'fixture/Mixin': node}, {'fixture/Mixin': 'game/Target'})
                else:
                    with self.assertRaisesRegex(ValueError, 'non-private static Mixin method'):
                        game_linkage.validate_mixin_semantics({'fixture/Mixin': node}, {'fixture/Mixin': 'game/Target'})
                # Ordinary candidate classes are not subject to the Mixin rule.
                game_linkage.validate_mixin_semantics({'fixture/Candidate': node}, {})

    def test_annotation_attributes_are_unique_per_visibility_and_declaration(self):
        for location in ('field', 'method', 'class'):
            with self.subTest(location=location, kind='valid'):
                jvm_linkage.parse(annotation_attribute_fixture(location, [('visible', 'A'), ('invisible', 'B')]))
            for visibility in ('visible', 'invisible'):
                with self.subTest(location=location, duplicate=visibility):
                    with self.assertRaisesRegex(ValueError, 'duplicate .* annotation attribute'):
                        jvm_linkage.parse(annotation_attribute_fixture(location, [(visibility, 'A'), (visibility, 'B')]))

    def test_new_rejects_array_owners_but_array_class_literals_work(self):
        java = java_toolchain.which('java')
        with tempfile.TemporaryDirectory() as temp:
            cls = Path(temp) / 'fixture' / 'Caller.class'
            cls.parent.mkdir()
            for index, literal, valid in ((4, False, True), (13, True, True),
                                          (13, False, False), (15, False, False)):
                raw = new_fixture(index, literal)
                cls.write_bytes(raw)
                if java:
                    result = subprocess.run([java, '-cp', temp, 'fixture.Caller'], capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, valid, result.stderr)
                if valid:
                    jvm_linkage.parse(raw)
                else:
                    with self.assertRaisesRegex(ValueError, 'new.*array'):
                        jvm_linkage.parse(raw)
            jvm_linkage.validate_class_use({'name': '[I', 'operation': 'class_constant'}, 'fixture/Caller', lambda _: None)
            with self.assertRaisesRegex(ValueError, 'new.*array'):
                jvm_linkage.validate_class_use({'name': '[I', 'operation': 'new'}, 'fixture/Caller', lambda _: None)

    def test_constructor_handle_requires_new_invoke_special(self):
        java = java_toolchain.which('java')
        target = {'name': 'java/lang/Object', 'super': None, 'interfaces': [], 'access': 1,
                  'members': [{'kind': 'method', 'name': '<init>', 'descriptor': '()V', 'access': 1}]}
        with tempfile.TemporaryDirectory() as temp:
            cls = Path(temp) / 'fixture' / 'Caller.class'
            cls.parent.mkdir()
            for kind in (7, 8):
                raw = handle_fixture(kind)
                cls.write_bytes(raw)
                if java:
                    result = subprocess.run([java, '-cp', temp, 'fixture.Caller'], capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, kind == 8, result.stderr)
                # Exercise the actual packaged class reader used by verify().
                buffer = io.BytesIO()
                with ZipFile(buffer, 'w') as jar:
                    jar.writestr('fixture/Caller.class', raw)
                with ZipFile(io.BytesIO(buffer.getvalue())) as jar:
                    if kind == 7:
                        with self.assertRaisesRegex(ValueError, 'invalid constructor invocation'):
                            game_linkage.read_candidate_classes(jar, 52)
                        continue
                    _, nodes = game_linkage.read_candidate_classes(jar, 52)
                uses = nodes['fixture/Caller']['uses']
                ordinary = next(use for use in uses if use['source_kind'] == 'instruction')
                handle = next(use for use in uses if use['source_kind'] == 'method_handle')
                jvm_linkage.validate_use(ordinary, 'fixture/Caller', lambda _: target)
                jvm_linkage.validate_use(handle, 'fixture/Caller', lambda _: target)

    def test_constructor_handle_requires_void_result_even_when_unused(self):
        java = java_toolchain.which('java')
        with tempfile.TemporaryDirectory() as temp:
            cls = Path(temp) / 'fixture' / 'Caller.class'
            cls.parent.mkdir()
            for descriptor in ('()V', '()I'):
                with self.subTest(descriptor=descriptor):
                    raw = handle_fixture(8, handle_descriptor=descriptor, use_handle=False)
                    cls.write_bytes(raw)
                    if java:
                        result = subprocess.run([java, '-Xverify:all', '-cp', temp, 'fixture.Caller'],
                                                capture_output=True, text=True)
                        self.assertEqual(result.returncode == 0, descriptor == '()V', result.stderr)
                    if descriptor == '()V':
                        jvm_linkage.parse(raw)
                    else:
                        with self.assertRaisesRegex(ValueError, 'constructor.*descriptor'):
                            jvm_linkage.parse(raw)

    def test_invokeinterface_slot_count_handles_arrays_and_rejects_bad_parameters(self):
        self.assertEqual(jvm_linkage.interface_argument_slots('([J[DLjava/lang/Object;J)V'), 6)
        for desc in ('(V)V', '(J', '([)V', '(L;)V', '()', '()Q', '()VV', '()[V',
                     '(Lbad.name;)V', '(Lbad//Name;)V', '()Ljava/lang/Object;;'):
            with self.subTest(descriptor=desc), self.assertRaisesRegex(ValueError, 'invalid method descriptor'):
                jvm_linkage.interface_argument_slots(desc)

    def test_invokeinterface_count_includes_receiver_and_wide_parameters(self):
        javac = java_toolchain.which('javac')
        java = java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'Caller.java'
            source.write_text('interface Api { void run(long x, double y, Object[] z); } '
                              'public class Caller implements Api { public void run(long x, double y, Object[] z) {} '
                              'public static void main(String[] args) { Api a = new Caller(); '
                              'a.run(1L, 2d, new Object[0]); } }')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(source)], check=True, capture_output=True)
            cls = root / 'Caller.class'
            original = cls.read_bytes()
            positions = [i for i in range(len(original)-4)
                         if original[i] == 185 and original[i+3:i+5] == b'\x06\x00']
            self.assertEqual(len(positions), 1)
            index = positions[0]
            for count in (6, 5):
                raw = bytearray(original)
                raw[index + 3] = count
                cls.write_bytes(raw)
                result = subprocess.run([java, '-cp', temp, 'Caller'], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, count == 6, result.stderr)
                if count == 6:
                    jvm_linkage.parse(raw)
                else:
                    with self.assertRaisesRegex(ValueError, 'invalid invokeinterface operands'):
                        jvm_linkage.parse(raw)

    def test_library_lookup_requires_identity_and_unique_archive_path(self):
        javac = java_toolchain.which('javac')
        if not javac:
            self.skipTest('javac is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {'org/joml/Api.java': 'package org.joml; public class Api { public static void run() {} }',
                       'org/joml/Other.java': 'package org.joml; public class Other { public static void run() {} }',
                       'app/Caller.java': 'package app; public class Caller { void run() { org.joml.Api.run(); } }'}
            paths = []
            for name, text in sources.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            mod = jvm_linkage.parse((root / 'app/Caller.class').read_bytes())
            for kind in ('matching', 'wrong-name', 'duplicate'):
                buffer = io.BytesIO()
                with warnings.catch_warnings(), ZipFile(buffer, 'w') as jar:
                    warnings.simplefilter('ignore', UserWarning)
                    content = (root / ('org/joml/Other.class' if kind == 'wrong-name' else 'org/joml/Api.class')).read_bytes()
                    jar.writestr('org/joml/Api.class', content)
                    if kind == 'duplicate':
                        jar.writestr('org/joml/Api.class', content)
                blob = buffer.getvalue()
                artifact = {'sha1': hashlib.sha1(blob).hexdigest(), 'size': len(blob), 'url': 'fixture'}
                metadata = {'libraries': [{'name': 'org.joml:joml:1.0', 'downloads': {'artifact': artifact}}]}
                runtime = game_linkage.RuntimeLibraries(metadata, lambda _: blob, 'fixture')
                with self.subTest(kind=kind, path='runtime'):
                    if kind == 'matching':
                        self.assertEqual(runtime.lookup('org/joml/Api')['name'], 'org/joml/Api')
                    else:
                        with self.assertRaisesRegex(ValueError, 'class name mismatch|duplicate library class'):
                            runtime.lookup('org/joml/Api')
                with self.subTest(kind=kind, path='standalone'), ZipFile(io.BytesIO(blob)) as jar:
                    if kind == 'matching':
                        self.assertEqual(game_linkage.verify_library_instructions(
                            {mod['name']: mod}, {}, jar, 'org/joml/', 'fixture'), 1)
                    else:
                        with self.assertRaisesRegex(ValueError, 'class name mismatch|duplicate library class'):
                            game_linkage.verify_library_instructions(
                                {mod['name']: mod}, {}, jar, 'org/joml/', 'fixture')


if __name__ == '__main__':
    unittest.main()
