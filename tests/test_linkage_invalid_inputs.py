"""Reject invalid class operands and runtime-library class identities."""
import hashlib
import io
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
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


class HandBuiltClass:
    """Emit small JVM controls without depending on a compiler or its output."""
    def __init__(self, name='fixture/Caller', *, access=0x21, major=52):
        self.pool, self.methods, self.attrs = [], [], []
        self.access, self.major = access, major
        self.own = self.class_name(name)
        self.parent = self.class_name('java/lang/Object')

    def constant(self, raw, *, wide=False):
        index = len(self.pool) + 1
        self.pool.append(raw)
        if wide:
            self.pool.append(b'')
        return index

    def text(self, value):
        return self.constant(utf(value))

    def class_name(self, name):
        return self.constant(b'\x07' + u2(self.text(name)))

    def name_type(self, name, descriptor):
        return self.constant(b'\x0c' + u2(self.text(name)) + u2(self.text(descriptor)))

    def reference(self, tag, owner, name, descriptor):
        return self.constant(bytes([tag]) + u2(owner) + u2(self.name_type(name, descriptor)))

    def handle(self, kind, reference):
        return self.constant(b'\x0f' + bytes([kind]) + u2(reference))

    def method(self, access, name, descriptor, code=None, *, stack=0, locals_=0):
        header = u2(access) + u2(self.text(name)) + u2(self.text(descriptor))
        if code is None:
            self.methods.append(header + u2(0))
            return
        payload = u2(stack) + u2(locals_) + u4(len(code)) + code + u2(0) + u2(0)
        self.methods.append(header + u2(1) + u2(self.text('Code')) + u4(len(payload)) + payload)

    def attribute(self, name, payload):
        self.attrs.append(u2(self.text(name)) + u4(len(payload)) + payload)

    def build(self):
        return (b'\xca\xfe\xba\xbe' + u2(0) + u2(self.major) + u2(len(self.pool) + 1) +
                b''.join(self.pool) + u2(self.access) + u2(self.own) + u2(self.parent) +
                u2(0) + u2(0) + u2(len(self.methods)) + b''.join(self.methods) +
                u2(len(self.attrs)) + b''.join(self.attrs))


def unused_bootstrap_fixture(*, dynamic_tag=18, bootstrap_index=0, rows=((15, ()),),
                             include_dynamic=True, dynamic_name='probe', descriptor=None,
                             method_type_descriptor='()V'):
    needs_condy = dynamic_tag == 17 or (rows and any(17 in args for _, args in rows))
    fixture = HandBuiltClass(major=55 if needs_condy else 52)
    constants = {}
    if include_dynamic:
        # Put the dynamic tag before the bootstrap handle so an old class
        # version fails on this tag in both the parser and the real JVM.
        desc = descriptor if descriptor is not None else 'I' if dynamic_tag == 17 else '()V'
        constants[dynamic_tag] = fixture.constant(bytes([dynamic_tag]) + u2(bootstrap_index) +
                                                  u2(fixture.name_type(dynamic_name, desc)))
    constructor = fixture.reference(10, fixture.parent, '<init>', '()V')
    handle = fixture.handle(8, constructor)
    constants.update({0: 0, 1: fixture.text('unused'), 7: fixture.parent, 10: constructor,
                      12: fixture.name_type('unused', '()V'), 15: handle, 99: 65535})

    def argument(tag):
        if tag in constants:
            return constants[tag]
        if tag in (3, 4):
            index = fixture.constant(bytes([tag]) + u4(0))
        elif tag in (5, 6):
            index = fixture.constant(bytes([tag]) + b'\0' * 8, wide=True)
        elif tag == 8:
            index = fixture.constant(b'\x08' + u2(fixture.text('argument')))
        elif tag == 9:
            index = fixture.reference(9, fixture.parent, 'unresolved', 'I')
        elif tag == 16:
            index = fixture.constant(b'\x10' + u2(fixture.text(method_type_descriptor)))
        elif tag in (17, 18):
            index = fixture.constant(bytes([tag]) + u2(0) +
                                     u2(fixture.name_type('nested', 'I' if tag == 17 else '()V')))
        else:
            raise AssertionError('unsupported fixture tag: ' + str(tag))
        constants[tag] = index
        return index

    if rows is not None:
        payload = u2(len(rows))
        for reference_tag, arguments in rows:
            payload += (u2(argument(reference_tag)) + u2(len(arguments)) +
                        b''.join(u2(argument(tag)) for tag in arguments))
        fixture.attribute('BootstrapMethods', payload)
    fixture.method(9, 'main', '([Ljava/lang/String;)V', b'\xb1', locals_=1)
    return fixture.build()


def consumed_handle_fixture(kind, slots, *, consumed=True, wide=False):
    fixture = HandBuiltClass()
    parameters = ('J' * (slots // 2) + 'I' * (slots % 2)) if wide else 'I' * slots
    descriptor = '(' + parameters + ')V'
    constructor = fixture.reference(10, fixture.parent, '<init>', '()V')
    init_code = b'\x2a\xb7' + u2(constructor) + b'\xb1'
    fixture.method(1, '<init>', '()V', init_code, stack=1, locals_=1)
    companions = {}
    name = '<init>' if kind == 8 else 'target'
    if kind == 9:
        face = HandBuiltClass('fixture/Face', access=0x0601)
        face.method(0x0401, name, descriptor)
        companions['fixture/Face.class'] = face.build()
        owner = fixture.class_name('fixture/Face')
    else:
        owner = fixture.own
        fixture.method(9 if kind == 6 else 2 if kind == 7 else 1, name, descriptor,
                       init_code if kind == 8 else b'\xb1', stack=1 if kind == 8 else 0,
                       locals_=slots + (kind != 6))
    reference = fixture.reference(11 if kind == 9 else 10, owner, name, descriptor)
    handle = fixture.handle(kind, reference)
    if consumed:
        main = b'\x13' + u2(handle) + b'\x57\xb1'
        stack = 1
    elif kind == 6:
        # Invoke a legal static method while its 255-slot handle stays unused.
        main = b''.join(b'\x09' if value == 'J' else b'\x03' for value in parameters)
        main += b'\xb8' + u2(reference) + b'\xb1'
        stack = slots
    else:
        main, stack = b'\xb1', 0
    fixture.method(9, 'main', '([Ljava/lang/String;)V', main, stack=stack, locals_=1)
    return fixture.build(), companions


def bootstrap_handle_fixture(slots, *, as_argument):
    fixture = HandBuiltClass()
    noop_ref = fixture.reference(10, fixture.own, 'noop', '()V')
    noop_handle = fixture.handle(6, noop_ref)
    fixture.method(9, 'noop', '()V', b'\xb1')
    call_site = fixture.class_name('java/lang/invoke/ConstantCallSite')
    init_ref = fixture.reference(10, call_site, '<init>', '(Ljava/lang/invoke/MethodHandle;)V')
    body = b'\xbb' + u2(call_site) + b'\x59\x13' + u2(noop_handle) + b'\xb7' + u2(init_ref) + b'\xb0'
    prefix = '(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;'
    if as_argument:
        descriptor = '(' + 'I' * slots + ')V'
        fixture.method(9, 'target', descriptor, b'\xb1', locals_=slots)
        target_ref = fixture.reference(10, fixture.own, 'target', descriptor)
        args = [fixture.handle(6, target_ref)]
        bootstrap_descriptor = prefix + 'Ljava/lang/invoke/MethodHandle;)Ljava/lang/invoke/CallSite;'
        bootstrap_slots = 4
    else:
        integer = fixture.constant(b'\x03' + u4(0))
        args = [integer] * (slots - 3)
        bootstrap_descriptor = prefix + 'I' * (slots - 3) + ')Ljava/lang/invoke/CallSite;'
        bootstrap_slots = slots
    fixture.method(9, 'bootstrap', bootstrap_descriptor, body, stack=3, locals_=bootstrap_slots)
    bootstrap_ref = fixture.reference(10, fixture.own, 'bootstrap', bootstrap_descriptor)
    bootstrap_handle = fixture.handle(6, bootstrap_ref)
    dynamic = fixture.constant(b'\x12' + u2(0) + u2(fixture.name_type('call', '()V')))
    payload = u2(1) + u2(bootstrap_handle) + u2(len(args)) + b''.join(u2(arg) for arg in args)
    fixture.attribute('BootstrapMethods', payload)
    fixture.method(9, 'main', '([Ljava/lang/String;)V', b'\xba' + u2(dynamic) + b'\0\0\xb1',
                   locals_=1)
    return fixture.build()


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
    def test_reused_method_descriptors_are_parsed_once_per_class(self):
        descriptor = '(' + 'I' * 255 + ')V'
        source = HandBuiltClass()
        for _ in range(2):
            source.constant(b'\x10' + u2(source.text(descriptor)))
        source.method(0x0109, 'staticMethod', descriptor)
        data = source.build()
        with patch.object(jvm_linkage, 'method_descriptor_parts',
                          wraps=jvm_linkage.method_descriptor_parts) as parse_parts:
            for expected in (1, 2):
                self.assertEqual(jvm_linkage.parse(data)['members'][0]['descriptor'], descriptor)
                self.assertEqual(parse_parts.call_count, expected)
            source.method(0x0101, 'instanceMethod', descriptor)
            with self.assertRaisesRegex(ValueError, 'invalid method descriptor'):
                jvm_linkage.parse(source.build())

    def check_packaged_class(self, raw, error=None):
        buffer = io.BytesIO()
        with ZipFile(buffer, 'w') as jar:
            jar.writestr('fixture/Caller.class', raw)
        with ZipFile(io.BytesIO(buffer.getvalue())) as jar:
            if error is None:
                return game_linkage.read_candidate_classes(jar, 52)
            with self.assertRaisesRegex(ValueError, error):
                game_linkage.read_candidate_classes(jar, 52)

    def check_handbuilt_jvm(self, raw, *, valid, error='ClassFormatError', companions=None):
        if not hasattr(self, '_java_runtime'):
            java = java_toolchain.which('java')
            major = None
            if java:
                version = subprocess.run([java, '-version'], capture_output=True, text=True, timeout=30)
                match = re.search(r'version "(?:1\.)?(\d+)', version.stdout + version.stderr)
                self.assertIsNotNone(match, version.stdout + version.stderr)
                major = int(match.group(1))
            self._java_runtime = java, major
        java, major = self._java_runtime
        if not java or major + 44 < struct.unpack('>H', raw[6:8])[0]:
            return  # Parser controls still run; a Java 8 VM cannot load condy.
        with tempfile.TemporaryDirectory(prefix='class format control ') as temp:
            root = Path(temp)
            for name, content in {'fixture/Caller.class': raw, **(companions or {})}.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            result = subprocess.run([java, '-Xverify:all', '-cp', temp, 'fixture.Caller'],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode == 0, valid, result.stdout + result.stderr)
            if not valid:
                self.assertIn(error, result.stdout + result.stderr)

    def test_unused_dynamic_constants_require_bootstrap_table_and_valid_indices(self):
        for tag in (17, 18):
            for label, index, rows, valid in (
                    ('valid', 0, ((15, ()),), True),
                    ('missing', 0, None, False),
                    ('empty', 0, (), False),
                    ('past-end', 1, ((15, ()),), False),
                    ('large-index', 65535, ((15, ()),), False)):
                with self.subTest(tag=tag, case=label):
                    raw = unused_bootstrap_fixture(dynamic_tag=tag, bootstrap_index=index, rows=rows)
                    for include_code in (False, True):
                        if valid:
                            self.assertEqual(jvm_linkage.parse(raw, include_code=include_code)['dynamic_sites'], [])
                        else:
                            with self.assertRaisesRegex(ValueError, 'missing or invalid BootstrapMethods entry'):
                                jvm_linkage.parse(raw, include_code=include_code)
                    self.check_handbuilt_jvm(raw, valid=valid)

    def test_all_bootstrap_rows_require_method_handles_even_when_unreferenced(self):
        for include_dynamic in (False, True):
            for reference in (15, 0, 1, 10, 12, 99):
                with self.subTest(include_dynamic=include_dynamic, reference=reference):
                    raw = unused_bootstrap_fixture(include_dynamic=include_dynamic,
                                                   rows=((15, ()), (reference, ())))
                    for include_code in (False, True):
                        if reference == 15:
                            jvm_linkage.parse(raw, include_code=include_code)
                        else:
                            with self.assertRaisesRegex(ValueError, 'invalid constant pool reference'):
                                jvm_linkage.parse(raw, include_code=include_code)
                    self.check_handbuilt_jvm(raw, valid=reference == 15)

    def test_all_bootstrap_argument_entries_are_loadable(self):
        loadable = (3, 4, 5, 6, 7, 8, 15, 16, 17)
        for tag in loadable + (0, 1, 9, 10, 12, 18, 99):
            with self.subTest(argument_tag=tag):
                # The dynamic entry uses row zero; the exercised row is unused.
                raw = unused_bootstrap_fixture(rows=((15, ()), (15, (tag,))))
                for include_code in (False, True):
                    if tag in loadable:
                        jvm_linkage.parse(raw, include_code=include_code)
                    else:
                        with self.assertRaisesRegex(ValueError, 'invalid constant pool reference'):
                            jvm_linkage.parse(raw, include_code=include_code)
                self.check_handbuilt_jvm(raw, valid=tag in loadable)

    def test_unused_dynamic_names_do_not_gain_unrelated_method_restrictions(self):
        for tag in (17, 18):
            for name in ('<init>', '<clinit>'):
                with self.subTest(tag=tag, name=name):
                    raw = unused_bootstrap_fixture(dynamic_tag=tag, dynamic_name=name)
                    for include_code in (False, True):
                        jvm_linkage.parse(raw, include_code=include_code)
                    self.check_handbuilt_jvm(raw, valid=True)

    def test_unused_dynamic_names_require_unqualified_names(self):
        for tag in (17, 18):
            for name in ('', 'bad/name', 'bad.name', 'bad;name', 'bad[name'):
                with self.subTest(tag=tag, name=name):
                    raw = unused_bootstrap_fixture(dynamic_tag=tag, dynamic_name=name)
                    for include_code in (False, True):
                        with self.assertRaisesRegex(ValueError, 'invalid dynamic constant name'):
                            jvm_linkage.parse(raw, include_code=include_code)
                    self.check_handbuilt_jvm(raw, valid=False)

    def test_unused_method_types_require_method_descriptors(self):
        for bootstrap_argument in (False, True):
            for descriptor in ('()V', '(I)Ljava/lang/String;', 'I', '()Q', '(V)V', '', '(I'):
                valid = descriptor in ('()V', '(I)Ljava/lang/String;')
                with self.subTest(bootstrap_argument=bootstrap_argument, descriptor=descriptor):
                    if bootstrap_argument:
                        # Neither the dynamic entry nor its MethodType argument
                        # is consumed by any instruction.
                        raw = unused_bootstrap_fixture(rows=((15, (16,)),),
                                                       method_type_descriptor=descriptor)
                    else:
                        fixture = HandBuiltClass()
                        fixture.constant(b'\x10' + u2(fixture.text(descriptor)))
                        fixture.method(9, 'main', '([Ljava/lang/String;)V', b'\xb1', locals_=1)
                        raw = fixture.build()
                    for include_code in (False, True):
                        if valid:
                            jvm_linkage.parse(raw, include_code=include_code)
                        else:
                            with self.assertRaisesRegex(ValueError, 'invalid method descriptor'):
                                jvm_linkage.parse(raw, include_code=include_code)
                    self.check_handbuilt_jvm(raw, valid=valid)

    def test_unused_method_handles_and_types_require_java7_class_version(self):
        for tag, error in ((15, 'unsupported method-handle class version'),
                           (16, 'unsupported method-type class version')):
            for version in (50, 51, 52):
                with self.subTest(tag=tag, version=version):
                    fixture = HandBuiltClass(major=version)
                    if tag == 15:
                        fixture.handle(8, fixture.reference(10, fixture.parent, '<init>', '()V'))
                    else:
                        fixture.constant(b'\x10' + u2(fixture.text('()V')))
                    fixture.method(9, 'main', '([Ljava/lang/String;)V', b'\xb1', locals_=1)
                    raw = fixture.build()
                    for include_code in (False, True):
                        if version >= 51:
                            jvm_linkage.parse(raw, include_code=include_code)
                        else:
                            with self.assertRaisesRegex(ValueError, error):
                                jvm_linkage.parse(raw, include_code=include_code)
                    self.check_handbuilt_jvm(raw, valid=version >= 51,
                                             error='constant tag ' + str(tag))

    def test_unused_dynamic_descriptors_match_their_constant_kind(self):
        for tag in (17, 18):
            with self.subTest(tag=tag):
                raw = unused_bootstrap_fixture(dynamic_tag=tag, descriptor='()V' if tag == 17 else 'I')
                for include_code in (False, True):
                    with self.assertRaisesRegex(ValueError, 'invalid .* descriptor'):
                        jvm_linkage.parse(raw, include_code=include_code)
                self.check_handbuilt_jvm(raw, valid=False)

    def test_unused_dynamic_constants_require_supported_class_versions(self):
        for tag, version, error in ((17, 54, 'unsupported dynamic constant class version'),
                                    (18, 50, 'unsupported invokedynamic class version')):
            with self.subTest(tag=tag, version=version):
                original = unused_bootstrap_fixture(dynamic_tag=tag)
                raw = original[:6] + u2(version) + original[8:]
                for include_code in (False, True):
                    with self.assertRaisesRegex(ValueError, error):
                        jvm_linkage.parse(raw, include_code=include_code)
                self.check_handbuilt_jvm(raw, valid=False, error='constant tag ' + str(tag))

    def test_consumed_method_handle_slots_follow_effective_type(self):
        # Kinds 5/7/9 add a receiver. Constructors have a separate supported
        # allocator limit, despite not adding a receiver to the handle type.
        cases = ((5, 253, True), (5, 254, False), (6, 254, True), (6, 255, False),
                 (7, 253, True), (7, 254, False), (8, 253, True), (8, 254, False),
                 (9, 253, True), (9, 254, False))
        for wide in (False, True):
            for kind, slots, valid in cases:
                with self.subTest(kind=kind, slots=slots, wide=wide):
                    raw, companions = consumed_handle_fixture(kind, slots, wide=wide)
                    # The class-format descriptor is legal; only ldc consumes the handle.
                    jvm_linkage.parse(raw, include_code=False)
                    if valid:
                        jvm_linkage.parse(raw)
                    else:
                        with self.assertRaisesRegex(ValueError, 'consumed (method-handle|constructor handle)'):
                            jvm_linkage.parse(raw)
                    self.check_handbuilt_jvm(raw, valid=valid, error='bad parameter count', companions=companions)

    def test_bootstrap_referenced_and_argument_handles_obey_slot_limit(self):
        for as_argument in (False, True):
            for slots in (254, 255):
                with self.subTest(as_argument=as_argument, slots=slots):
                    raw = bootstrap_handle_fixture(slots, as_argument=as_argument)
                    jvm_linkage.parse(raw, include_code=False)
                    if slots == 254:
                        self.assertTrue(jvm_linkage.parse(raw)['dynamic_sites'])
                    else:
                        with self.assertRaisesRegex(ValueError, 'consumed method-handle type exceeds 254'):
                            jvm_linkage.parse(raw)
                    self.check_handbuilt_jvm(raw, valid=slots == 254, error='bad parameter count')

    def test_unused_static_handle_does_not_reduce_ordinary_static_limit(self):
        for wide in (False, True):
            for kind, slots in ((6, 255), (8, 254)):
                with self.subTest(wide=wide, kind=kind, slots=slots):
                    raw, companions = consumed_handle_fixture(kind, slots, consumed=False, wide=wide)
                    for include_code in (False, True):
                        parsed = jvm_linkage.parse(raw, include_code=include_code)
                        target = next(member for member in parsed['members']
                                      if member['name'] == ('target' if kind == 6 else '<init>') and
                                      len(member['descriptor']) > 3)
                        arguments, _ = jvm_linkage.method_descriptor_parts(target['descriptor'])
                        self.assertEqual(sum(jvm_linkage.field_descriptor_slots(arg) for arg in arguments), slots)
                    self.check_handbuilt_jvm(raw, valid=True, companions=companions)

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
            for empty_first in (None, False):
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
            no_dynamic = unused_bootstrap_fixture(include_dynamic=False, rows=())
            self.assertFalse(jvm_linkage.parse(no_dynamic)['dynamic_sites'])
            empty_first = duplicate_bootstrap_table(no_dynamic, empty_first=True)
            caller = root / 'fixture/Caller.class'
            caller.parent.mkdir()
            caller.write_bytes(empty_first)
            result = subprocess.run([java, '-Xverify:all', '-cp', temp, 'fixture.Caller'],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Multiple BootstrapMethods attributes', result.stderr)
            for include_code in (False, True):
                with self.assertRaisesRegex(ValueError, 'duplicate BootstrapMethods attribute'):
                    jvm_linkage.parse(empty_first, include_code=include_code)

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
