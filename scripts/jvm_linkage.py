"""Read actual JVM member-use instructions for compatibility verification.

The class-file reader rejects malformed bytecode instead of treating a constant
pool entry alone as proof of an invocation. Namespace adapters supply resolved
class metadata in the same namespace as the caller.
"""
from functools import cache
import io
import re
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode_modified_utf8(data):
    """Decode the JVM's UTF-16-based modified UTF-8 without replacement."""
    units = bytearray()
    pos = 0
    while pos < len(data):
        first = data[pos]
        pos += 1
        if 1 <= first <= 0x7f:
            value = first
        elif 0xc0 <= first <= 0xdf:
            require(pos < len(data) and data[pos] & 0xc0 == 0x80, 'invalid modified UTF-8')
            second = data[pos]
            pos += 1
            value = ((first & 0x1f) << 6) | (second & 0x3f)
            require(value >= 0x80 or (first == 0xc0 and second == 0x80), 'invalid modified UTF-8')
        elif 0xe0 <= first <= 0xef:
            require(pos + 1 < len(data) and data[pos] & 0xc0 == 0x80 and
                    data[pos + 1] & 0xc0 == 0x80, 'invalid modified UTF-8')
            value = ((first & 0x0f) << 12) | ((data[pos] & 0x3f) << 6) | (data[pos + 1] & 0x3f)
            pos += 2
            require(value >= 0x800, 'invalid modified UTF-8')
        else:
            raise ValueError('invalid modified UTF-8')
        units.extend((value >> 8, value & 0xff))
    return bytes(units).decode('utf-16-be', errors='surrogatepass')


class Reader:
    def __init__(self, data):
        self.buf = io.BytesIO(data)

    def read(self, n):
        data = self.buf.read(n)
        require(len(data) == n, 'truncated class file')
        return data

    def u1(self): return self.read(1)[0]
    def u2(self): return struct.unpack('>H', self.read(2))[0]
    def u4(self): return struct.unpack('>I', self.read(4))[0]


MEMBER_OPS = {178: 'getstatic', 179: 'putstatic', 180: 'getfield', 181: 'putfield',
              182: 'invokevirtual', 183: 'invokespecial', 184: 'invokestatic', 185: 'invokeinterface'}
HANDLE_OPS = {1: 'getfield', 2: 'getstatic', 3: 'putfield', 4: 'putstatic',
              5: 'invokevirtual', 6: 'invokestatic', 7: 'invokespecial',
              8: 'newinvokespecial', 9: 'invokeinterface'}
CLASS_OPS = {187: 'new', 189: 'anewarray', 192: 'checkcast',
             193: 'instanceof', 197: 'multianewarray'}
LENGTHS = [1] * 202
for _op in (16, 18, 21, 22, 23, 24, 25, 54, 55, 56, 57, 58, 169, 188): LENGTHS[_op] = 2
for _op in (17, 19, 20, 132, *range(153, 169), *range(178, 185), 187, 189, 192, 193, 198, 199): LENGTHS[_op] = 3
for _op in (185, 186, 200, 201): LENGTHS[_op] = 5
LENGTHS[197] = 4


def instructions(code):
    pc = 0
    while pc < len(code):
        start = pc
        op = code[pc]
        require(op < len(LENGTHS), f'reserved bytecode opcode {op}')
        if op in (170, 171):
            pos = pc + 1 + (-(pc + 1) % 4)
            require(pos + (12 if op == 170 else 8) <= len(code), 'truncated switch')
            if op == 170:
                low, high = struct.unpack_from('>ii', code, pos + 4)
                require(high >= low and high - low < len(code), 'invalid tableswitch')
                pc = pos + 12 + 4 * (high - low + 1)
            else:
                count = struct.unpack_from('>i', code, pos + 4)[0]
                require(0 <= count < len(code), 'invalid lookupswitch')
                pc = pos + 8 + 8 * count
        elif op == 196:
            require(pc + 2 <= len(code), 'truncated wide instruction')
            nested = code[pc + 1]
            require(nested in (21, 22, 23, 24, 25, 54, 55, 56, 57, 58, 132, 169), 'invalid wide opcode')
            pc += 6 if nested == 132 else 4
        else:
            pc += LENGTHS[op]
        require(pc <= len(code), 'truncated bytecode instruction')
        yield op, code[start + 1:pc]
    require(pc == len(code), 'invalid bytecode length')


def interface_argument_slots(descriptor):
    """Count invokeinterface argument slots, including the receiver."""
    args, _ = method_descriptor_parts(descriptor)
    return _receiver_argument_slots(descriptor, args)


def _receiver_argument_slots(descriptor, arguments):
    slots = 1 + sum(2 if argument in ('J', 'D') else 1 for argument in arguments)
    require(slots <= 255, 'invalid method descriptor: ' + descriptor)
    return slots


def method_descriptor_parts(descriptor):
    """Split a validated method descriptor, allowing 255 slots for static methods."""
    require(descriptor.startswith('('), 'invalid method descriptor: ' + descriptor)
    pos, slots, args = 1, 0, []
    while True:
        if pos >= len(descriptor):
            raise ValueError('invalid method descriptor: ' + descriptor)
        if descriptor[pos] == ')':
            result = descriptor[pos + 1:]
            try:
                if result != 'V':
                    field_descriptor_slots(result)
            except ValueError as exc:
                raise ValueError('invalid method descriptor: ' + descriptor) from exc
            require(bool(result) and slots <= 255, 'invalid method descriptor: ' + descriptor)
            return args, result
        start = pos
        while pos < len(descriptor) and descriptor[pos] == '[':
            pos += 1
        if pos >= len(descriptor) or pos - start > 255:
            raise ValueError('invalid method descriptor: ' + descriptor)
        kind = descriptor[pos]
        if kind == 'L':
            end = descriptor.find(';', pos + 1)
            if end <= pos + 1:
                raise ValueError('invalid method descriptor: ' + descriptor)
            pos = end + 1
        else:
            if kind not in 'BCDFIJSZ':
                raise ValueError('invalid method descriptor: ' + descriptor)
            pos += 1
        try:
            slots += field_descriptor_slots(descriptor[start:pos])
        except ValueError as exc:
            raise ValueError('invalid method descriptor: ' + descriptor) from exc
        if slots > 255:
            raise ValueError('invalid method descriptor: ' + descriptor)
        args.append(descriptor[start:pos])


def field_descriptor_slots(descriptor):
    """Return the JVM category width of a field descriptor, rejecting malformed types."""
    pos = 0
    while pos < len(descriptor) and descriptor[pos] == '[':
        pos += 1
    require(pos <= 255 and pos < len(descriptor), 'invalid field descriptor: ' + descriptor)
    kind = descriptor[pos]
    if kind == 'L':
        name = descriptor[pos + 1:-1]
        require(descriptor.endswith(';') and bool(name) and
                all(part and not any(c in part for c in '.;[') for part in name.split('/')),
                'invalid field descriptor: ' + descriptor)
    else:
        require(kind in 'BCDFIJSZ' and pos + 1 == len(descriptor),
                'invalid field descriptor: ' + descriptor)
    return 2 if not pos and kind in 'JD' else 1


def descriptor_class_names(descriptor):
    """Return object types in a validated field or method descriptor."""
    if descriptor.startswith('('):
        args, result = method_descriptor_parts(descriptor)
        types = args + ([] if result == 'V' else [result])
    else:
        field_descriptor_slots(descriptor)
        types = [descriptor]
    return {kind.lstrip('[')[1:-1] for kind in types if kind.lstrip('[').startswith('L')}


def parse(data, include_code=True, *, hierarchy_only=False):
    r = Reader(data)
    require(r.u4() == 0xCAFEBABE, 'invalid class file')
    minor, major = r.u2(), r.u2()
    cp = [None] * r.u2()
    i = 1
    while i < len(cp):
        tag = r.u1()
        if tag == 1:
            raw = r.read(r.u2())
            cp[i] = (tag, raw if hierarchy_only else decode_modified_utf8(raw))
        elif tag in (3, 4): cp[i] = (tag, r.u4())
        elif tag in (5, 6): cp[i] = (tag, r.read(8)); i += 1
        elif tag in (7, 8, 16, 19, 20): cp[i] = (tag, r.u2())
        elif tag in (9, 10, 11, 12, 17, 18): cp[i] = (tag, r.u2(), r.u2())
        elif tag == 15: cp[i] = (tag, r.u1(), r.u2())
        else: raise ValueError(f'unknown constant pool tag {tag}')
        i += 1

    def entry(index, *tags):
        require(0 < index < len(cp) and cp[index] is not None and cp[index][0] in tags,
                f'invalid constant pool reference {index}')
        return cp[index]

    def text(index):
        value = entry(index, 1)[1]
        return decode_modified_utf8(value) if hierarchy_only else value
    def class_name(index): return text(entry(index, 7)[1]) if index else None

    if hierarchy_only:
        # Trusted, digest-verified game archives only: ancestry discovery does
        # not certify members or bytecode. Affected nodes use full parse below.
        access, own, parent = r.u2(), r.u2(), r.u2()
        return {'name': class_name(own), 'super': class_name(parent), 'access': access}

    descriptor_parts = cache(method_descriptor_parts)

    def receiver_slots(descriptor):
        arguments, _ = descriptor_parts(descriptor)
        return _receiver_argument_slots(descriptor, arguments)

    # JVMS 4.4 constraints apply even to unused constants and platform owners.
    # Preserve constant-pool order so a version control exercises the intended
    # tag, then check every descriptor before bounded linkage resolution.
    for item in cp:
        if item is None:
            continue
        if item[0] == 16:
            require(major >= 51, 'unsupported method-type class version')
            descriptor_parts(text(item[1]))
        elif item[0] == 17:
            require(major >= 55, 'unsupported dynamic constant class version')
        elif item[0] == 18:
            require(major >= 51, 'unsupported invokedynamic class version')
        if item[0] != 15:
            continue
        require(major >= 51, 'unsupported method-handle class version')
        _, kind, ref = item
        require(kind in HANDLE_OPS, 'invalid method-handle kind')
        tags = (9,) if kind <= 4 else ((11,) if kind == 9 else
                (10, 11) if kind in (6, 7) and major >= 52 else (10,))
        tag, owner, nt = entry(ref, *tags)
        entry(owner, 7)
        _, member_name, member_descriptor = entry(nt, 12)
        name = text(member_name)
        descriptor = text(member_descriptor)
        if tag == 9:
            field_descriptor_slots(descriptor)
        else:
            _, result = descriptor_parts(descriptor)
            if kind != 6:
                receiver_slots(descriptor)
            require((name == '<init>') == (kind == 8) and name != '<clinit>',
                    'invalid constructor invocation in method handle: ' + name)
            if kind == 8:
                require(result == 'V',
                        'invalid constructor method-handle descriptor: ' + descriptor)

    def attributes(reader):
        for _ in range(reader.u2()):
            name = text(reader.u2()); payload = reader.read(reader.u4())
            yield name, payload

    def annotations(payload):
        source = Reader(payload)
        def element():
            tag = chr(source.u1())
            if tag in 'BCDFIJSZ': return entry(source.u2(), 3, 4, 5, 6)[1]
            if tag in 'sc': return text(source.u2())
            if tag == 'e': return (text(source.u2()), text(source.u2()))
            if tag == '@': return annotation()
            if tag == '[': return [element() for _ in range(source.u2())]
            raise ValueError('unknown annotation element tag ' + tag)
        def annotation():
            kind = text(source.u2()); values = {}
            for _ in range(source.u2()):
                key = text(source.u2()); values[key] = element()
            return kind, values
        found = {}
        for _ in range(source.u2()):
            kind, values = annotation()
            require(kind not in found, 'duplicate annotation: ' + kind)
            found[kind] = values
        require(not source.buf.read(1), 'trailing annotation bytes')
        return found

    access, own, parent = r.u2(), r.u2(), r.u2()
    interfaces = [class_name(r.u2()) for _ in range(r.u2())]
    members, code_blocks, exception_types = [], [], []
    for kind in ('field', 'method'):
        for _ in range(r.u2()):
            flags, name, desc = r.u2(), text(r.u2()), text(r.u2())
            if kind == 'field':
                field_descriptor_slots(desc)
            elif flags & 0x0008:
                descriptor_parts(desc)
            else:
                receiver_slots(desc)
            member_info = {'kind': kind, 'name': name, 'descriptor': desc, 'access': flags,
                           'annotations': {}, 'visible_annotations': {}}
            members.append(member_info)
            annotation_attributes, code_seen = set(), False
            for attr, payload in attributes(r):
                if attr in ('RuntimeVisibleAnnotations', 'RuntimeInvisibleAnnotations'):
                    require(attr not in annotation_attributes, 'duplicate member annotation attribute: ' + attr)
                    annotation_attributes.add(attr)
                    found = annotations(payload)
                    require(not (member_info['annotations'].keys() & found.keys()), 'duplicate member annotation')
                    member_info['annotations'].update(found)
                    if attr == 'RuntimeVisibleAnnotations':
                        member_info['visible_annotations'].update(found)
                elif kind == 'method' and attr == 'Code':
                    require(not code_seen, 'duplicate method Code attribute')
                    code_seen = True
                    if not include_code:
                        continue
                    c = Reader(payload)
                    max_stack, max_locals = c.u2(), c.u2()
                    code_length = c.u4()
                    require(0 < code_length < 65536, 'invalid method Code length')
                    code = c.read(code_length)
                    handler_count = c.u2()
                    if flags & 0x0040:
                        member_info['bridge_opcodes'] = [op for op, _ in instructions(code)]
                        member_info['bridge_frame'] = (max_stack, max_locals, handler_count)
                    member_info['has_code'] = bool(code)
                    member_info['return_opcodes'] = []
                    code_blocks.append((member_info, code))
                    boundaries, offset = set(), 0
                    if handler_count:
                        for _, operands in instructions(code):
                            boundaries.add(offset)
                            offset += 1 + len(operands)
                    for _ in range(handler_count):
                        start, end, handler, catch = c.u2(), c.u2(), c.u2(), c.u2()
                        require(start < end <= len(code) and handler < len(code), 'invalid exception handler range')
                        require(start in boundaries and handler in boundaries and
                                (end == len(code) or end in boundaries), 'invalid exception handler boundary')
                        if catch:
                            caught = class_name(catch)
                            require(caught is not None and not caught.startswith('['), 'invalid exception handler type')
                            exception_types.append(caught)
                    list(attributes(c))
                    require(not c.buf.read(1), 'trailing Code attribute bytes')
    bootstrap, class_annotations = [], {}
    bootstrap_seen = False
    nest_host, nest_members, permitted_subclasses = None, None, None
    annotation_attributes = set()
    for attr, payload in attributes(r):
        if attr in ('RuntimeVisibleAnnotations', 'RuntimeInvisibleAnnotations'):
            require(attr not in annotation_attributes, 'duplicate class annotation attribute: ' + attr)
            annotation_attributes.add(attr)
            found = annotations(payload)
            require(not (class_annotations.keys() & found.keys()), 'duplicate class annotation')
            class_annotations.update(found)
        elif attr == 'BootstrapMethods':
            require(not bootstrap_seen, 'duplicate BootstrapMethods attribute')
            bootstrap_seen = True
            b = Reader(payload)
            for _ in range(b.u2()):
                ref = b.u2(); bootstrap.append((ref, [b.u2() for _ in range(b.u2())]))
            require(not b.buf.read(1), 'trailing BootstrapMethods bytes')
        elif attr == 'NestHost':
            require(major >= 55 and nest_host is None and nest_members is None,
                    'duplicate, conflicting or unsupported NestHost')
            n = Reader(payload); nest_host = class_name(n.u2())
            require(nest_host and not nest_host.startswith('[') and not n.buf.read(1),
                    'invalid NestHost attribute')
        elif attr == 'NestMembers':
            require(major >= 55 and nest_host is None and nest_members is None,
                    'duplicate, conflicting or unsupported NestMembers')
            n = Reader(payload); nest_members = [class_name(n.u2()) for _ in range(n.u2())]
            require(all(name and not name.startswith('[') for name in nest_members) and
                    len(nest_members) == len(set(nest_members)) and not n.buf.read(1),
                    'invalid NestMembers attribute')
        elif attr == 'PermittedSubclasses':
            require(major >= 61 and permitted_subclasses is None,
                    'duplicate or unsupported PermittedSubclasses')
            p = Reader(payload); permitted_subclasses = [class_name(p.u2()) for _ in range(p.u2())]
            require(all(name and not name.startswith('[') for name in permitted_subclasses) and
                    len(permitted_subclasses) == len(set(permitted_subclasses)) and not p.buf.read(1),
                    'invalid PermittedSubclasses attribute')
    require(not r.buf.read(1), 'trailing class bytes')
    # Class-format constraints apply even to unused dynamic constants and
    # bootstrap rows. Resolving a dynamic site is a separate bytecode concern.
    for item in cp:
        if item is not None and item[0] in (17, 18):
            require(bootstrap_seen and item[1] < len(bootstrap),
                    'missing or invalid BootstrapMethods entry')
            _, name_index, descriptor_index = entry(item[2], 12)
            name = text(name_index)
            require(bool(name) and not any(character in name for character in '.;[/'),
                    'invalid dynamic constant name: ' + name)
            if item[0] == 17:
                field_descriptor_slots(text(descriptor_index))
            else:
                descriptor_parts(text(descriptor_index))
    for ref, arguments in bootstrap:
        entry(ref, 15)
        for argument in arguments:
            entry(argument, 3, 4, 5, 6, 7, 8, 15, 16, 17)
    require(nest_host != class_name(own) and (nest_members is None or class_name(own) not in nest_members),
            'class cannot list itself as its nest host or member')

    uses, class_uses, dynamic_sites = [], [], []
    def descriptor_class_uses(desc, operation):
        class_uses.extend({'name': name, 'operation': operation}
                          for name in re.findall(r'L([^;]+);', desc))

    def member(index, operation, source_kind, method_info):
        tag, owner, nt = entry(index, 9, 10, 11)
        _, name, desc = entry(nt, 12)
        if source_kind == 'method_handle':
            descriptor_class_uses(text(desc), 'method_handle_descriptor')
        uses.append({'kind': 'field' if tag == 9 else 'method', 'owner': class_name(owner),
                     'name': text(name), 'descriptor': text(desc), 'operation': operation,
                     'reference_tag': tag, 'source_kind': source_kind,
                     'enclosing_method': method_info['name'],
                     'enclosing_descriptor': method_info['descriptor'],
                     'enclosing_access': method_info['access']})

    def constant(index, method_info, seen_constants):
        if index in seen_constants: return
        seen_constants.add(index)
        item = entry(index, *range(1, 21)); tag = item[0]
        if tag == 15:
            require(item[1] in HANDLE_OPS, 'invalid method-handle kind')
            if item[1] >= 5:
                _, _, name_type = entry(item[2], 10, 11)
                _, _, descriptor_index = entry(name_type, 12)
                arguments, _ = descriptor_parts(text(descriptor_index))
                slots = sum(field_descriptor_slots(argument) for argument in arguments)
                if item[1] in (5, 7, 9):
                    slots += 1  # receiver in the resulting handle's type
                require(slots <= 254, 'consumed method-handle type exceeds 254 parameter slots')
                if item[1] == 8:
                    # Supported HotSpot allocators need a new-object slot as
                    # well as their internal MemberName linker argument.
                    require(slots <= 253, 'consumed constructor handle exceeds supported allocation slots')
            member(item[2], HANDLE_OPS[item[1]], 'method_handle', method_info)
        elif tag == 16:
            descriptor_class_uses(text(item[1]), 'method_type_descriptor')
        elif tag == 7:
            class_uses.append({'name': class_name(index), 'operation': 'class_constant'})
        elif tag in (17, 18):
            require(item[1] < len(bootstrap), 'missing bootstrap method')
            _, _, descriptor = entry(item[2], 12)
            descriptor_class_uses(text(descriptor), 'dynamic_descriptor')
            ref, args = bootstrap[item[1]]
            handle = entry(ref, 15)
            _, owner, name_type = entry(handle[2], 10, 11)
            _, bootstrap_name, bootstrap_descriptor = entry(name_type, 12)
            dynamic_sites.append({'kind': 'constant' if tag == 17 else 'invoke',
                                  'owner': class_name(owner), 'name': text(bootstrap_name),
                                  'descriptor': text(bootstrap_descriptor), 'handle_kind': handle[1],
                                  'argument_tags': [entry(arg, *range(1, 21))[0] for arg in args]})
            constant(ref, method_info, seen_constants)
            for arg in args: constant(arg, method_info, seen_constants)

    for method_info, code in code_blocks:
        for op, operands in instructions(code):
            if 172 <= op <= 177:
                method_info['return_opcodes'].append(op)
            if op in MEMBER_OPS:
                if op == 185:
                    index = struct.unpack_from('>H', operands)[0]
                    _, _, nt = entry(index, 11)
                    _, _, descriptor = entry(nt, 12)
                    require(operands[2] == receiver_slots(text(descriptor)) and operands[3] == 0,
                            'invalid invokeinterface operands')
                member(struct.unpack_from('>H', operands)[0], MEMBER_OPS[op], 'instruction', method_info)
            elif op in CLASS_OPS:
                name = class_name(struct.unpack_from('>H', operands)[0])
                require(name is not None, 'invalid class operand')
                require(op != 187 or not name.startswith('['), 'new cannot instantiate an array class: ' + name)
                class_uses.append({'name': name, 'operation': CLASS_OPS[op]})
            elif op == 186:
                require(operands[2:] == b'\0\0', 'invalid invokedynamic operands')
                index = struct.unpack_from('>H', operands)[0]
                entry(index, 18)
                constant(index, method_info, set())
            elif op in (18, 19, 20):
                index = operands[0] if op == 18 else struct.unpack_from('>H', operands)[0]
                item = entry(index, *( (5, 6, 17) if op == 20 else (3, 4, 7, 8, 15, 16, 17) ))
                if item[0] == 17:
                    _, _, descriptor = entry(item[2], 12)
                    require(field_descriptor_slots(text(descriptor)) == (2 if op == 20 else 1),
                            'invalid dynamic constant width for load opcode')
                constant(index, method_info, set())
    classes = set()
    def add_type(value):
        if value.startswith('['): classes.update(re.findall(r'L([^;]+);', value))
        else: classes.add(value)
    for item in cp:
        if item and item[0] == 7: add_type(text(item[1]))
        if item and item[0] == 16: classes.update(re.findall(r'L([^;]+);', text(item[1])))
        if item and item[0] == 12: classes.update(re.findall(r'L([^;]+);', text(item[2])))
    for member_info in members:
        classes.update(re.findall(r'L([^;]+);', member_info['descriptor']))
    return {'name': class_name(own), 'super': class_name(parent), 'interfaces': interfaces,
            'access': access, 'major': major, 'minor': minor, 'members': members, 'uses': uses,
            'class_uses': class_uses, 'classes': classes, 'dynamic_sites': dynamic_sites,
            'exception_types': exception_types,
            'annotations': class_annotations, 'nest_host': nest_host, 'nest_members': nest_members,
            'permitted_subclasses': permitted_subclasses}


def class_use_name(name):
    if not name.startswith('['): return name
    element = name.lstrip('[')
    if element.startswith('L') and element.endswith(';'): return element[1:-1]
    require(len(element) == 1 and element in 'ZBCSIJFD', 'invalid array class: ' + name)
    return None


def same_runtime_package(first, second, lookup):
    if first.rpartition('/')[0] != second.rpartition('/')[0]: return False
    if first == second: return True
    a, b = lookup(first), lookup(second)
    return bool(a and b and a.get('origin') is not None and a.get('origin') == b.get('origin'))


def validate_class_use(use, caller, lookup):
    require(use['operation'] != 'new' or not use['name'].startswith('['),
            'new cannot instantiate an array class: ' + use['name'])
    name = class_use_name(use['name'])
    if name is None: return
    node = lookup(name)
    require(node is not None, 'missing referenced class: ' + name)
    require((node['access'] & 1) or same_runtime_package(name, caller, lookup),
            'inaccessible referenced class: ' + name)
    if use['operation'] == 'new':
        require(not use['name'].startswith('[') and not (node['access'] & (0x0200 | 0x0400)),
                'cannot instantiate interface or abstract class: ' + name)


def validate_hierarchy_edge(child, parent, is_interface, lookup):
    """Validate one direct, non-platform hierarchy edge in its runtime context."""
    name = child['name']
    require(parent and not parent.startswith('['), 'invalid direct supertype for ' + name)
    if parent.startswith(('java/', 'javax/')):
        # Candidate hierarchy use of arbitrary platform types is outside this
        # bounded model. Platform parents of game/library classes are checked
        # by the game's selected JVM; Object is the ordinary candidate root.
        require(child.get('origin') != 'candidate' or
                (parent == 'java/lang/Object' and not is_interface),
                'unsupported candidate platform supertype: ' + parent)
        require(parent != 'java/lang/Object' or not is_interface,
                'Object cannot be a superinterface')
        return None
    node = lookup(parent)
    require(node is not None, 'missing direct supertype: ' + parent)
    require(bool(node['access'] & 0x0200) == is_interface,
            'supertype class/interface mismatch: ' + parent)
    same_package = parent.rpartition('/')[0] == name.rpartition('/')[0]
    same_origin = child.get('origin') is not None and child.get('origin') == node.get('origin')
    require((node['access'] & 1) or (same_package and same_origin),
            'inaccessible direct supertype: ' + parent)
    if not is_interface:
        require(not node['access'] & 0x0010, 'cannot extend final class: ' + parent)
    # The verifier does not model modules/class-loader identity sufficiently
    # to prove the complete sealed hierarchy contract; reject it explicitly.
    require(node.get('permitted_subclasses') is None, 'unsupported sealed supertype: ' + parent)
    return node


def validate_hierarchy(start, lookup, forbidden=()):
    """Check supported reachable hierarchy edges and reject cycles."""
    done, active = set(), set()

    def visit(name):
        require(name not in active, 'cyclic hierarchy: ' + name)
        if name in done: return
        node = lookup(name)
        require(node is not None, 'missing hierarchy class: ' + name)
        require(node['name'] == name, 'hierarchy class identity mismatch: ' + name)
        active.add(name)
        parent = node.get('super')
        interfaces = node.get('interfaces', [])
        require(parent is not None, 'missing superclass declaration: ' + name)
        require(not (node['access'] & 0x0200) or parent == 'java/lang/Object',
                'interface must declare Object as superclass: ' + name)
        require(len(interfaces) == len(set(interfaces)), 'duplicate superinterface: ' + name)
        for supertype, is_interface in [(parent, False)] + [(item, True) for item in interfaces]:
            require(supertype not in forbidden, 'unsupported hierarchy reference to a Mixin: ' + supertype)
            target = validate_hierarchy_edge(node, supertype, is_interface, lookup)
            if target is not None: visit(supertype)
        active.remove(name); done.add(name)

    visit(start)


def is_subclass(child, parent, lookup, seen=None):
    if child == parent: return True
    seen = seen or set()
    if not child or child in seen: return False
    seen.add(child); node = lookup(child)
    if not node: return False
    return any(is_subclass(a, parent, lookup, seen) for a in [node['super']] + node['interfaces'] if a)


def same_nest(first, second, lookup):
    """Recognize reciprocal nests within one verified runtime class origin.

    This bounded model does not assume that classes in different JARs use the
    same runtime class loader, even when their package names match.
    """
    def host(name):
        node = lookup(name)
        require(node is not None, 'missing nest class: ' + name)
        if node.get('major', 0) < 55 or not node.get('nest_host'):
            return name, node.get('origin')
        host_name = node['nest_host']
        require(host_name.rpartition('/')[0] == name.rpartition('/')[0], 'nest host in different runtime package')
        host_node = lookup(host_name)
        require(host_node is not None and host_node.get('major', 0) >= 55 and
                not host_node.get('nest_host') and name in (host_node.get('nest_members') or []),
                'missing or nonreciprocal nest host for ' + name)
        origin = node.get('origin')
        require(origin is not None and origin == host_node.get('origin'), 'unproven nest class origin for ' + name)
        return host_name, origin
    first_host, first_origin = host(first)
    second_host, second_origin = host(second)
    return first_host == second_host and first_origin is not None and first_origin == second_origin


def resolve_member(owner, kind, name, descriptor, lookup, seen=None):
    def hierarchy_node(class_name):
        node = lookup(class_name)
        require(node is not None or class_name.startswith(('java/', 'javax/')),
                'missing superclass or interface: ' + class_name)
        return node

    def own(class_name):
        node = lookup(class_name)
        if not node: return None
        found = [m for m in node['members'] if (m['kind'], m['name'], m['descriptor']) == (kind, name, descriptor)]
        require(len(found) <= 1, 'duplicate member')
        return (class_name, node, found[0]) if found else None

    if kind == 'field':
        seen = seen or set()
        if owner in seen: return None
        seen.add(owner); node = lookup(owner)
        if not node: return None
        found = own(owner)
        if found: return found
        for ancestor in node['interfaces'] + [node['super']]:
            if ancestor:
                if hierarchy_node(ancestor) is None:
                    # Object declares no fields. Other opaque platform ancestors
                    # can take precedence over a later interface or superclass.
                    require(ancestor == 'java/lang/Object',
                            'unresolved platform ancestor can shadow field: ' + ancestor)
                    continue
                result = resolve_member(ancestor, kind, name, descriptor, lookup, seen)
                if result: return result
        return None

    node = lookup(owner)
    if not node: return None
    found = own(owner)
    if found or name in ('<init>', '<clinit>'): return found
    interfaces, current, visited, unresolved_superclass = [], node, set(), None
    # Class methods search each superclass before inherited interface methods.
    while current:
        interfaces.extend(current['interfaces'])
        parent = current['super']
        if not parent or parent in visited: break
        visited.add(parent)
        parent_node = hierarchy_node(parent)
        if parent_node is None:
            if parent != 'java/lang/Object':
                unresolved_superclass = parent
            break
        found = own(parent)
        if found: return found
        current = parent_node
    candidates, seen_interfaces, unresolved_interfaces = [], set(), set()
    while interfaces:
        interface = interfaces.pop()
        if interface in seen_interfaces: continue
        seen_interfaces.add(interface); item = hierarchy_node(interface)
        if not item:
            unresolved_interfaces.add(interface)
            continue
        found = own(interface)
        # Static and private interface methods are not inherited.
        if found and not (found[2]['access'] & (8 | 2)):
            candidates.append(found)
        interfaces.extend(item['interfaces'])
    require(not candidates or unresolved_superclass is None,
            'unresolved platform superclass can shadow interface member: ' + str(unresolved_superclass))
    require(not candidates or all(any(is_subclass(candidate[0], interface, lookup) for candidate in candidates)
                                  for interface in unresolved_interfaces),
            'unresolved platform interface can change default method selection: ' +
            str(sorted(unresolved_interfaces)))
    maximal = [c for c in candidates if not any(c[0] != d[0] and is_subclass(d[0], c[0], lookup)
                                                for d in candidates)]
    concrete = [c for c in maximal if not (c[2]['access'] & 0x0400)]
    require(len(concrete) <= 1, 'ambiguous inherited default methods')
    return concrete[0] if concrete else (maximal[0] if maximal else None)


def validate_mixin_target(node, name, descriptor, handler_access):
    require(node is not None and any(m['kind'] == 'method' and m['name'] == name and
            m['descriptor'] == descriptor and (m['access'] & 8) == (handler_access & 8)
            for m in node['members']), 'missing Mixin target or staticness mismatch')


def validate_injection_point(node, name, descriptor, point):
    targets = [m for m in node['members'] if m['kind'] == 'method' and
               m['name'] == name and m['descriptor'] == descriptor]
    require(len(targets) == 1 and targets[0].get('has_code'), 'Mixin target has no executable code')
    require(point in ('HEAD', 'TAIL'), 'unsupported Mixin injection point')
    if point == 'TAIL':
        require(177 in targets[0]['return_opcodes'], 'TAIL injection target has no void return')


def validate_use(use, caller, lookup):
    owner, name, desc, kind, op, tag = (use[k] for k in ('owner', 'name', 'descriptor', 'kind', 'operation', 'reference_tag'))
    symbol = f'{owner}.{name}{desc} ({op})'
    node = lookup(owner)
    require(node is not None, 'missing class: ' + owner)
    interface = bool(node['access'] & 0x0200)
    if kind == 'field':
        require(tag == 9 and op in ('getstatic', 'putstatic', 'getfield', 'putfield'), 'invalid field reference: ' + symbol)
    else:
        require(tag in (10, 11) and op in ('invokevirtual', 'invokestatic', 'invokespecial', 'invokeinterface', 'newinvokespecial'),
                'invalid method reference: ' + symbol)
        require((tag == 11) == interface, 'class/interface constant-pool mismatch: ' + symbol)
        require(op != 'invokeinterface' or interface, 'invokeinterface requires interface: ' + symbol)
        require(op != 'invokevirtual' or not interface, 'invokevirtual requires class: ' + symbol)
        require(name != '<clinit>', 'class initializer is not callable: ' + symbol)
        require((name == '<init>') == (op == 'newinvokespecial' or
                (op == 'invokespecial' and name == '<init>' and use.get('source_kind') == 'instruction')),
                'invalid constructor invocation: ' + symbol)
        if op == 'newinvokespecial':
            require(not (node['access'] & (0x0200 | 0x0400)),
                    'constructor handle cannot instantiate interface or abstract class: ' + symbol)
    require((node['access'] & 1) or same_runtime_package(owner, caller, lookup),
            'inaccessible referenced class: ' + symbol)
    resolved = resolve_member(owner, kind, name, desc, lookup)
    require(resolved is not None, 'missing member: ' + symbol)
    declared, _, member = resolved
    flags = member['access']
    if op == 'invokespecial' and name != '<init>':
        # Java 8 synthetic accessors may invoke a private method on their own
        # declaring class. Other special-selection/receiver rules remain out
        # of the supported subset.
        require(owner == caller == declared and not interface and flags & 2,
                'unsupported non-constructor invokespecial: ' + symbol)
    static = op in ('getstatic', 'putstatic', 'invokestatic')
    require(bool(flags & 8) == static, 'static/instance mismatch: ' + symbol)
    if kind == 'field' and op in ('putfield', 'putstatic') and flags & 0x0010:
        require(use.get('source_kind') == 'instruction', 'final field setter handle or unknown use: ' + symbol)
        require(caller == declared, 'final field write outside declaring class: ' + symbol)
        method = use.get('enclosing_method')
        descriptor = use.get('enclosing_descriptor', '')
        access = use.get('enclosing_access', 0)
        if op == 'putfield':
            require(method == '<init>' and descriptor.endswith(')V') and not (access & 8),
                    'final instance field write outside constructor: ' + symbol)
        else:
            require(method == '<clinit>' and descriptor == '()V' and access & 8,
                    'final static field write outside class initializer: ' + symbol)
    package = same_runtime_package(caller, declared, lookup)
    if not (flags & 1):
        if flags & 2:
            require(caller == declared or same_nest(caller, declared, lookup),
                    'inaccessible private member: ' + symbol)
        elif flags & 4:
            require(package or is_subclass(caller, declared, lookup), 'inaccessible protected member: ' + symbol)
            if not package and not static:
                require(use.get('source_kind') == 'method_handle' and op not in ('invokespecial', 'newinvokespecial')
                        and is_subclass(owner, caller, lookup),
                        'unsupported cross-package protected receiver: ' + symbol)
        else:
            require(package, 'inaccessible package-private member: ' + symbol)
    return declared
