"""Adapter from intermediary-named mod references to a verified game JAR."""
from functools import lru_cache
import re
import json
from types import MappingProxyType
from weakref import WeakKeyDictionary
import jvm_linkage as jvm


def read_candidate_json(archive, path):
    """Reject ambiguous resource names and decoded duplicate JSON keys."""
    matches = [entry for entry in archive.infolist() if entry.filename == path]
    jvm.require(len(matches) == 1, 'missing or duplicate candidate resource: ' + path)

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            jvm.require(key not in result, 'duplicate JSON key: ' + key)
            result[key] = value
        return result

    # Fabric Loader consumes a leading UTF-8 BOM in fabric.mod.json. Mixin's
    # configuration reader instead uses the platform charset on older Java
    # releases, so a BOM there is not portable and remains unsupported.
    encoding = 'utf-8-sig' if path == 'fabric.mod.json' else 'utf-8'
    value = json.loads(archive.read(matches[0]).decode(encoding), object_pairs_hook=unique_object)
    jvm.require(isinstance(value, dict), 'candidate JSON resource must be an object: ' + path)
    return value


def validate_mixin_registration(metadata):
    """Require the complete supported client-active Fabric Mixin registration."""
    config = 'thirdpersonreadablemaps.mixins.json'
    jvm.require(metadata.get('environment', '*') in ('*', 'client'),
                'mod environment does not permit clients')
    registrations = metadata.get('mixins')
    jvm.require(isinstance(registrations, list) and len(registrations) == 1,
                'expected exactly one client Mixin registration')
    entry = registrations[0]
    if isinstance(entry, str):
        valid = entry == config
    elif isinstance(entry, dict):
        valid = (set(entry) <= {'config', 'environment'} and entry.get('config') == config and
                 entry.get('environment', '*') in ('*', 'client'))
    else:
        valid = False
    jvm.require(valid, 'expected client-active Mixin registration: ' + config)


def validate_mixin_min_version(config):
    """Bound declared requirements to Loader 0.20.1's pinned Mixin 0.8.7."""
    if 'minVersion' not in config:
        return
    value = config['minVersion']
    valid = isinstance(value, str) and re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){0,3}', value)
    jvm.require(valid, 'unsupported Mixin minVersion: ' + str(value))
    parts = tuple(int(part) for part in value.split('.'))
    jvm.require(all(part <= 32767 for part in parts), 'unsupported Mixin minVersion: ' + value)
    parts += (0,) * (4 - len(parts))
    jvm.require(parts <= (0, 8, 7, 0), 'Mixin minVersion exceeds pinned runtime: ' + value)


def validate_mixin_config(config, max_major):
    """Check runtime requirements within the supported pinned configuration subset."""
    validate_mixin_min_version(config)
    # Parent configs are separate resources whose inherited settings, classes
    # and initialization failures are not modeled by this verifier.
    jvm.require('parent' not in config, 'unmodeled Mixin parent configuration')
    jvm.require(config.get('requiredFeatures', []) == [], 'unmodeled Mixin requiredFeatures')
    if 'injectors' in config:
        options = config['injectors']
        jvm.require(isinstance(options, dict), 'unsupported Mixin injectors options')
        jvm.require(set(options) <= {'defaultRequire', 'defaultGroup', 'namespace',
                                    'injectionPoints', 'dynamicSelectors', 'maxShiftBy'},
                    'unmodeled Mixin injectors options')
        for key in ('defaultRequire', 'maxShiftBy'):
            if key in options:
                jvm.require(type(options[key]) is int and 0 <= options[key] <= 2147483647,
                            'unsupported Mixin injectors.' + key)
        for key in ('defaultGroup', 'namespace'):
            if key in options:
                jvm.require(isinstance(options[key], str), 'unsupported Mixin injectors.' + key)
        for key in ('injectionPoints', 'dynamicSelectors'):
            # Custom extension classes can change injection semantics and are
            # outside this verifier's pinned, built-in injection subset.
            jvm.require(options.get(key, []) == [], 'unmodeled Mixin injectors.' + key)
        jvm.require(options.get('maxShiftBy', 0) <= 5, 'unsupported Mixin injectors.maxShiftBy')
    if 'compatibilityLevel' in config:
        # The pinned Fabric Mixin enum defines JAVA_6 through JAVA_25. A
        # requirement above the branch's minimum Java cannot run everywhere
        # advertised by this artifact, even if a newer local JVM accepts it.
        supported = {'JAVA_' + str(level) for level in range(6, min(max_major - 44, 25) + 1)}
        jvm.require(isinstance(config['compatibilityLevel'], str) and
                    config['compatibilityLevel'] in supported,
                    'unsupported Mixin compatibilityLevel: ' + str(config['compatibilityLevel']))


def read_candidate_classes(archive, max_major=None):
    """Read each supported class entry once and bind its path to its identity."""
    paths, raw_classes, nodes = set(), [], {}
    for entry in archive.infolist():
        if not entry.filename.endswith('.class'):
            continue
        jvm.require(entry.filename not in paths, 'duplicate candidate class path: ' + entry.filename)
        paths.add(entry.filename)
        raw = archive.read(entry)
        node = jvm.parse(raw)
        name = node['name']
        if max_major is not None:
            major, minor = node['major'], node['minor']
            jvm.require(45 <= major <= max_major and ((major <= 55 and major < max_major) or minor == 0),
                        'unsupported candidate class version or preview bytecode: ' + entry.filename)
        jvm.require(name + '.class' == entry.filename,
                    'candidate class path mismatch: ' + entry.filename + ' != ' + name + '.class')
        jvm.require(name not in nodes, 'duplicate candidate class identity: ' + name)
        raw_classes.append(raw)
        nodes[name] = node
    return raw_classes, nodes


def validate_mixin_semantics(mod_nodes, mixin_targets):
    prefix = 'Lorg/spongepowered/asm/mixin/'
    allowed_class = {prefix + 'Mixin;'}
    allowed_member = {prefix + 'Unique;', prefix + 'injection/Inject;'}
    at_type = prefix + 'injection/At;'
    for name in mixin_targets:
        node = mod_nodes[name]
        unknown = {a for a in node['annotations'] if a.startswith(prefix)} - allowed_class
        jvm.require(not unknown, name + ': unsupported Mixin class annotations: ' + str(sorted(unknown)))
        mixin = node['annotations'].get(prefix + 'Mixin;')
        if mixin is not None:
            jvm.require(set(mixin) == {'value'}, name + ': unsupported Mixin options')
        for member in node['members']:
            annotations = member['annotations']
            if (member.get('kind') in ('field', 'method') and
                    not (member['kind'] == 'method' and member['name'].startswith('<')) and
                    member['access'] & 0x0008 and not member['access'] & (0x0002 | 0x1000)):
                raise ValueError(name + ': unsupported non-private static Mixin ' + member['kind'] + ': ' + member['name'])
            unknown = {a for a in annotations if a.startswith(prefix)} - allowed_member
            jvm.require(not unknown, name + ': unsupported Mixin member annotations: ' + str(sorted(unknown)))
            unique = annotations.get(prefix + 'Unique;')
            jvm.require(unique is None or not unique, name + ': unsupported Unique options')
            inject = annotations.get(prefix + 'injection/Inject;')
            if inject is not None:
                jvm.require(member.get('visible_annotations', {}).get(prefix + 'injection/Inject;') == inject,
                            name + ': Inject annotation must be runtime-visible')
                jvm.require(set(inject) <= {'method', 'at', 'cancellable'},
                            name + ': unsupported Inject options: ' + str(sorted(set(inject) - {'method', 'at', 'cancellable'})))
                jvm.require(isinstance(inject.get('method'), list) and len(inject['method']) == 1 and
                            isinstance(inject['method'][0], str) and inject['method'][0],
                            name + ': expected exactly one injection target')
                jvm.require('cancellable' not in inject or inject['cancellable'] in (0, 1),
                            name + ': invalid cancellable flag')
                jvm.require(inject.get('at') in ([(at_type, {'value': 'HEAD'})],
                                                 [(at_type, {'value': 'TAIL'})]),
                            name + ': unsupported injection point; verify it explicitly')


def make_class_lookup(mod_nodes, game, forward, reverse, mapped_members, version, library_lookup=None):
    """Resolve a symbolic owner across candidate, mapped game and pinned libraries."""
    original_members = {}
    for (kind, owner, mapped, desc), original in mapped_members.items():
        key = (kind, owner, original, desc)
        jvm.require(key not in original_members, version + ': ambiguous mapped member')
        original_members[key] = mapped

    def mapped_descriptor(desc):
        return re.sub(r'L([^;]+);', lambda m: 'L' + forward.get(m.group(1), m.group(1)) + ';', desc)

    @lru_cache(None)
    def lookup(name):
        if name in mod_nodes:
            return dict(mod_nodes[name], origin='candidate')
        # Runtime libraries retain their own namespace and are never remapped.
        if name.startswith(('org/joml/', 'org/lwjgl/')):
            return library_lookup(name) if library_lookup else None
        original = reverse.get(name, name)
        try:
            node = jvm.parse(game.read(original + '.class'), include_code=False)
        except KeyError:
            return library_lookup(name) if library_lookup else None
        node['name'] = forward.get(node['name'], node['name'])
        node['super'] = forward.get(node['super'], node['super'])
        node['interfaces'] = [forward.get(i, i) for i in node['interfaces']]
        node['nest_host'] = forward.get(node['nest_host'], node['nest_host'])
        if node['nest_members'] is not None:
            node['nest_members'] = [forward.get(i, i) for i in node['nest_members']]
        if node['permitted_subclasses'] is not None:
            node['permitted_subclasses'] = [forward.get(i, i) for i in node['permitted_subclasses']]
        node['origin'] = 'game'
        for member in node['members']:
            member['descriptor'] = mapped_descriptor(member['descriptor'])
            key = (member['kind'], node['name'], member['name'], member['descriptor'])
            member['name'] = original_members.get(key, member['name'])
        return node
    return lookup


def is_mixin_injector(member):
    """Mixin discovers injector annotations only in runtime-visible metadata."""
    return (member['kind'] == 'method' and
            'Lorg/spongepowered/asm/mixin/injection/Inject;' in member.get('visible_annotations', {}))


def may_rename_mixin_method(member):
    """Mixin renames injectors and may rename or discard synthetic methods."""
    return member['kind'] == 'method' and (member['access'] & 0x1000 or is_mixin_injector(member))


def has_unstable_mixin_method_name(member):
    """Exclude injectors and non-public synthetic methods from the overlay.

    Mixin may retain a public synthetic method when its target has no matching
    declaration. Treat that signature as a contribution; target collisions
    are rejected separately before the overlay is used for validation.
    """
    return (is_mixin_injector(member) or
            (member['kind'] == 'method' and member['access'] & 0x1000 and
             not member['access'] & 0x0001))


def validate_contribution_descriptor(member, mixin_targets):
    """Reject contributions whose descriptor Mixin may rewrite."""
    if not (member['kind'] == 'method' and member['name'] in ('<init>', '<clinit>')) and \
            not has_unstable_mixin_method_name(member):
        if member['kind'] == 'field':
            jvm.field_descriptor_slots(member['descriptor'])
        elif member['access'] & 0x0008:
            jvm.method_descriptor_parts(member['descriptor'])
        else:
            # Instance descriptors consume one of the 255 JVM argument slots
            # for the receiver; static methods do not.
            jvm.interface_argument_slots(member['descriptor'])
        rewritten = jvm.descriptor_class_names(member['descriptor']) & set(mixin_targets)
        jvm.require(not rewritten, 'unsupported Mixin contribution descriptor referencing a Mixin: ' +
                    member['name'] + member['descriptor'])


def bridge_return_assignable(value, expected, lookup):
    """Prove reference covariance from JVM types and known hierarchy edges."""
    while value.startswith('[') and expected.startswith('['):
        value, expected = value[1:], expected[1:]
    if value == expected:
        return True
    if expected == 'Ljava/lang/Object;':
        return value[:1] in ('L', '[')
    if value.startswith('['):
        return expected in ('Ljava/lang/Cloneable;', 'Ljava/io/Serializable;')
    return (value.startswith('L') and expected.startswith('L') and
            jvm.is_subclass(value[1:-1], expected[1:-1], lookup))


def bridge_delegate(mixin, node, member, lookup):
    """Prove a narrow javac covariant bridge with unchanged arguments."""
    descriptor = member['descriptor']
    args, result = jvm.method_descriptor_parts(descriptor)
    loads, slot = [], 1
    for argument in args:
        jvm.require(slot <= 3, 'unsupported Mixin bridge argument slots: ' + member['name'] + descriptor)
        kind = argument[0]
        base = (0x2a if kind in ('L', '[') else 0x1e if kind == 'J' else
                0x22 if kind == 'F' else 0x26 if kind == 'D' else 0x1a)
        loads.append(base + slot)
        slot += jvm.field_descriptor_slots(argument)
    stack, locals_count, handlers = member.get('bridge_frame', (0, 0, 0))
    jvm.require(member['access'] & 0x1000 and not member['access'] & (0x0008 | 0x0100 | 0x0400) and
                result[:1] in ('L', '[') and
                stack >= slot and locals_count >= slot and handlers == 0 and
                member.get('bridge_opcodes') == [0x2a, *loads, 0xb6, 0xb0],
                'unsupported Mixin bridge body: ' + member['name'] + descriptor)
    uses = [use for use in node.get('uses', []) if use['enclosing_method'] == member['name'] and
            use['enclosing_descriptor'] == descriptor]
    jvm.require(len(uses) == 1 and uses[0]['source_kind'] == 'instruction' and
                uses[0]['operation'] == 'invokevirtual' and uses[0]['reference_tag'] == 10 and
                uses[0]['owner'] == mixin and uses[0]['name'] == member['name'],
                'unsupported Mixin bridge destination: ' + member['name'] + descriptor)
    delegate = uses[0]['descriptor']
    delegate_args, delegate_result = jvm.method_descriptor_parts(delegate)
    jvm.require(delegate_args == args and delegate_result[:1] in ('L', '[') and delegate != descriptor,
                'unsupported Mixin bridge destination: ' + member['name'] + descriptor)
    jvm.require(bridge_return_assignable(delegate_result, result, lookup),
                'unproven Mixin bridge return type: ' + member['name'] + descriptor + ' calls ' + delegate)
    return member['name'], delegate


def merged_target_lookup(target, mod_nodes, mixin_targets, lookup):
    """Overlay validated Mixin contributions without mutating game metadata."""
    node = lookup(target)
    jvm.require(node is not None, 'missing Mixin target: ' + target)
    contributors = [name for name, destination in mixin_targets.items() if destination == target]
    jvm.require(len(contributors) == 1,
                'unsupported multiple Mixins contributing to one target: ' + target)
    for member in mod_nodes[contributors[0]]['members']:
        validate_contribution_descriptor(member, mixin_targets)
    interfaces = list(node['interfaces'])
    for interface in mod_nodes[contributors[0]]['interfaces']:
        if interface not in interfaces:
            interfaces.append(interface)
    members = node['members'] + [member for member in mod_nodes[contributors[0]]['members']
                                 if not (member['kind'] == 'method' and
                                         member['name'] in ('<init>', '<clinit>'))
                                 and not has_unstable_mixin_method_name(member)]
    merged = dict(node, interfaces=interfaces, members=members)
    return lambda name: merged if name == target else lookup(name)


def transformed_targets_lookup(mod_nodes, mixin_targets, lookup):
    """Expose every transformed target while retaining the original metadata."""
    targets = set(mixin_targets.values())
    merged = {}

    def transformed(name):
        if name in targets:
            if name not in merged:
                merged[name] = merged_target_lookup(name, mod_nodes, mixin_targets, lookup)(name)
            return merged[name]
        return lookup(name)

    return transformed


def resolve_game_reference(kind, owner, name, descriptor, lookup, mod_nodes, mixin_targets, *, prepared=None):
    """Resolve a constant-pool game reference on the selected runtime classpath.

    This presence check does not replace instruction/access validation. Mixin
    references to inherited target members use their transformed owner, while
    locally declared Mixin members retain their original owner until overlay.
    """
    local = next((m for m in mod_nodes[owner]['members']
                  if (m['kind'], m['name'], m['descriptor']) == (kind, name, descriptor)), None) \
        if owner in mixin_targets else None
    if local is not None and may_rename_mixin_method(local):
        return False
    if prepared is not None:
        prepared.check(mod_nodes, mixin_targets, lookup)
    if owner in mixin_targets and local is None:
        if prepared is None:
            validate_product_hierarchies(mod_nodes, mixin_targets, lookup, 'Mixin reference')
        owner = mixin_targets[owner]
    elif owner in mixin_targets.values() and prepared is None:
        validate_product_hierarchies(mod_nodes, mixin_targets, lookup, 'Mixin reference')
    lookup = prepared.transformed if prepared is not None else transformed_targets_lookup(mod_nodes, mixin_targets, lookup)
    found = jvm.resolve_member(owner, kind, name, descriptor, lookup)
    if found is None:
        return False
    if owner not in mod_nodes:
        jvm.validate_hierarchy(owner, lookup, forbidden=set(mixin_targets))
    return True


OBJECT_FINAL_METHODS = {
    ('getClass', '()Ljava/lang/Class;'), ('notify', '()V'), ('notifyAll', '()V'),
    ('wait', '()V'), ('wait', '(J)V'), ('wait', '(JI)V'),
}


def validate_final_ancestors(name, node, target, lookup, label, platform_baseline=False):
    """Reject unproved or final inherited instance method overrides."""
    methods = [m for m in node['members'] if m['kind'] == 'method' and
               m['name'] not in ('<init>', '<clinit>') and not (m['access'] & (0x0002 | 0x0008)) and
               not (label == 'Mixin' and is_mixin_injector(m))]
    for method in methods:
        jvm.require((method['name'], method['descriptor']) not in OBJECT_FINAL_METHODS,
                    label + ' ' + name + ' method ' + method['name'] + method['descriptor'] +
                    ' conflicts with final method on java/lang/Object')
    parent, seen = target.get('super'), set()
    while parent:
        jvm.require(parent not in seen, 'cyclic Mixin target ancestry: ' + parent)
        seen.add(parent)
        if parent.startswith(('java/', 'javax/')):
            if parent != 'java/lang/Object' and not platform_baseline:
                # Platform metadata is not loaded, so only declarations that
                # cannot override an inherited instance method are proven safe.
                jvm.require(not methods, label + ' ' + name +
                            ' has virtual declarations with unresolved platform superclass: ' + parent)
            return
        ancestor = lookup(parent)
        jvm.require(ancestor is not None and ancestor['name'] == parent,
                    'missing or mismatched Mixin target superclass: ' + parent)
        same_package_name = target['name'].rpartition('/')[0] == ancestor['name'].rpartition('/')[0]
        finals = {(m['name'], m['descriptor']) for m in ancestor['members']
                  if m['kind'] == 'method' and m['access'] & 0x0010 and not (m['access'] & (0x0002 | 0x0008))
                  and (m['access'] & (0x0001 | 0x0004) or same_package_name)}
        for method in methods:
            jvm.require((method['name'], method['descriptor']) not in finals,
                        label + ' ' + name + ' method ' + method['name'] + method['descriptor'] +
                        ' conflicts with final method on ' + parent)
        parent = ancestor.get('super')


def has_superclass(child, parent, lookup):
    """Follow class-superclass links without mistaking interfaces for ancestors."""
    seen = set()
    while child and child not in seen:
        if child == parent:
            return True
        seen.add(child)
        node = lookup(child)
        if node is None:
            return False
        child = node.get('super')
    return False


PLATFORM_THROWABLE_TYPES = {
    'java/lang/Throwable', 'java/lang/Exception', 'java/lang/RuntimeException', 'java/lang/Error',
    'java/lang/ArithmeticException', 'java/lang/ArrayIndexOutOfBoundsException',
    'java/lang/ClassCastException', 'java/lang/IllegalArgumentException', 'java/lang/IllegalStateException',
    'java/lang/IndexOutOfBoundsException', 'java/lang/NullPointerException',
    'java/lang/UnsupportedOperationException', 'java/lang/ReflectiveOperationException',
    'java/lang/InterruptedException', 'java/lang/LinkageError', 'java/lang/AssertionError',
    'java/lang/OutOfMemoryError', 'java/io/IOException',
}


def validate_exception_type(caught, caller, lookup, mixin_targets):
    """Require a provable Throwable ancestry for a non-catch-all handler."""
    jvm.require(caught not in mixin_targets, 'unsupported exception handler referencing a Mixin: ' + caught)
    if not caught.startswith(('java/', 'javax/')):
        jvm.validate_class_use({'name': caught, 'operation': 'exception_handler'}, caller, lookup)
        jvm.validate_hierarchy(caught, lookup, forbidden=mixin_targets)
    current, seen = caught, set()
    while current and current not in seen:
        if current in PLATFORM_THROWABLE_TYPES:
            return
        if current.startswith(('java/', 'javax/')):
            break  # Unlisted platform hierarchy is not loaded by the bounded resolver.
        seen.add(current)
        node = lookup(current)
        jvm.require(node is not None and not (node['access'] & 0x0200),
                    'missing or invalid exception handler class: ' + current)
        current = node.get('super')
    raise ValueError('exception handler type is not a provable Throwable: ' + caught)


# These marker interfaces have no instance methods or parents on supported
# Java releases. Other platform interfaces remain opaque unless metadata exists.
PLATFORM_MARKERS = {'java/io/Serializable', 'java/lang/Cloneable'}


def dispatch_platform_node(class_name, lookup):
    """Stable Object/marker metadata for contribution-specific dispatch proofs."""
    node = lookup(class_name)
    if node is not None:
        return node
    if class_name == 'java/lang/Object':
        # Public and protected instance declarations stable on supported JVMs.
        # Do not substitute this bounded view into general member verification.
        return {'name': class_name, 'super': None, 'interfaces': [], 'access': 0x0001,
                'members': [{'kind': 'method', 'name': name, 'descriptor': desc, 'access': flags}
                            for name, desc, flags in (
                                ('equals', '(Ljava/lang/Object;)Z', 0x0001),
                                ('hashCode', '()I', 0x0001), ('toString', '()Ljava/lang/String;', 0x0001),
                                ('getClass', '()Ljava/lang/Class;', 0x0011),
                                ('notify', '()V', 0x0011), ('notifyAll', '()V', 0x0011),
                                ('wait', '()V', 0x0011), ('wait', '(J)V', 0x0011),
                                ('wait', '(JI)V', 0x0011),
                                ('clone', '()Ljava/lang/Object;', 0x0004), ('finalize', '()V', 0x0004))]}
    if class_name in PLATFORM_MARKERS:
        return {'name': class_name, 'super': 'java/lang/Object', 'interfaces': [],
                'access': 0x0601, 'members': []}
    return None


def resolve_symbolic_baseline(owner, method, descriptor, raw_lookup):
    """Prove original class-owned resolution without filtering private methods."""
    def baseline_lookup(class_name):
        node = dispatch_platform_node(class_name, raw_lookup)
        # resolve_member can return None after an opaque platform search.
        # Absence is only evidence when every searched declaration is known.
        jvm.require(node is not None, 'unproven symbolic baseline class: ' + class_name)
        return node

    return jvm.resolve_member(owner, 'method', method, descriptor, baseline_lookup)


def resolve_class_symbolic_baseline(owner, method, descriptor, raw_lookup):
    """Search only class declarations when checking an instance/static change.

    Interface static methods cannot be inherited by a class-owned reference;
    opaque interfaces therefore do not affect this narrower proof.
    """
    seen = set()
    while owner:
        jvm.require(owner not in seen, 'cyclic symbolic baseline class: ' + owner)
        seen.add(owner)
        node = dispatch_platform_node(owner, raw_lookup)
        jvm.require(node is not None, 'unproven symbolic baseline class: ' + owner)
        declarations = [member for member in node['members'] if member['kind'] == 'method' and
                        (member['name'], member['descriptor']) == (method, descriptor)]
        jvm.require(len(declarations) <= 1, 'duplicate member')
        if declarations:
            return owner, node, declarations[0]
        owner = node.get('super')
    return None


def validate_interface_dispatch(receiver, method, descriptor, lookup, require_concrete=False):
    """Separate interface selection from symbolic class-member resolution."""
    def dispatch_lookup(class_name):
        node = dispatch_platform_node(class_name, lookup)
        if node is None or node['access'] & 0x0200:
            return node
        # Private and static declarations do not implement an interface.
        # Retain protected/package-private declarations: selection of one
        # is not a valid public implementation.
        return dict(node, members=[member for member in node['members']
                    if member['kind'] != 'method' or not member['access'] & (0x0002 | 0x0008)])

    resolved = jvm.resolve_member(receiver, 'method', method, descriptor, dispatch_lookup)
    jvm.require(resolved is not None and resolved[2]['access'] & 0x0001,
                'unproven public contributed interface implementation: ' + method + descriptor)
    jvm.require((not require_concrete and lookup(receiver)['access'] & 0x0400)
                or not resolved[2]['access'] & 0x0400,
                'unproven concrete contributed interface implementation: ' + method + descriptor)

    # HotSpot 21 and 25 can dispatch a default on the directly implementing
    # class but throw AbstractMethodError on an inheriting subclass when an
    # ancestor has a private instance declaration of the same signature.
    # Do not claim that inherited default dispatch is proven in that case.
    if not lookup(receiver)['access'] & 0x0400 and resolved[1]['access'] & 0x0200 and not any(
            interface == resolved[0] or jvm.is_subclass(interface, resolved[0], lookup)
            for interface in lookup(receiver)['interfaces']):
        current = receiver
        while current and not current.startswith(('java/', 'javax/')):
            node = lookup(current)
            jvm.require(node is not None, 'missing hierarchy class: ' + current)
            jvm.require(not any(member['kind'] == 'method' and
                        (member['name'], member['descriptor']) == (method, descriptor) and
                        member['access'] & 0x0002 and not member['access'] & 0x0008
                        for member in node['members']),
                        'unproven inherited contributed interface implementation: ' + method + descriptor)
            current = node.get('super')
    return resolved


def interface_signatures(interfaces, lookup, include_abstract, *, contributed=False):
    signatures, seen = set(), set()
    interfaces = list(interfaces)
    while interfaces:
        interface = interfaces.pop()
        if interface in seen:
            continue
        seen.add(interface)
        if interface.startswith(('java/', 'javax/')):
            jvm.require(not contributed, 'unresolved contributed platform superinterface: ' + interface)
            continue
        node = lookup(interface)
        jvm.require(node is not None and node['access'] & 0x0200,
                    'unresolved or invalid superinterface: ' + interface)
        for method in node['members']:
            if (method['kind'] == 'method' and method['name'] not in ('<init>', '<clinit>') and
                    not (method['access'] & (0x0002 | 0x0008)) and
                    (include_abstract or not method['access'] & 0x0400)):
                signatures.add((method['name'], method['descriptor']))
        interfaces.extend(node['interfaces'])
    return signatures


def validate_contributed_defaults(name, node, target, lookup):
    """Prove contributed signatures even on abstract targets with unscanned descendants."""
    for method, descriptor in interface_signatures(node['interfaces'], lookup, True, contributed=True):
        validate_interface_dispatch(target, method, descriptor, lookup, require_concrete=True)


def contribution_deltas(mod_nodes, mixin_targets, raw_lookup, lookup):
    """Track added interfaces and stable merged instance and static signatures."""
    changes = {}
    for mixin, target in mixin_targets.items():
        node = mod_nodes[mixin]
        original = raw_lookup(target)
        jvm.require(original is not None, 'missing Mixin target: ' + target)
        added = [i for i in node['interfaces'] if i not in original['interfaces']]
        signatures = interface_signatures(added, lookup, True, contributed=True)
        # Private instance declarations can affect inherited default dispatch on
        # HotSpot. Exclude renamed methods, but retain public synthetic
        # signatures that Mixin may preserve. Static methods affect symbolic
        # resolution even though they never implement interface obligations.
        methods = {(m['name'], m['descriptor']) for m in node['members']
                   if m['kind'] == 'method' and m['name'] not in ('<init>', '<clinit>')
                   and not m['access'] & 0x0008 and not has_unstable_mixin_method_name(m)}
        static_methods = {(m['name'], m['descriptor']) for m in node['members']
                          if m['kind'] == 'method' and m['name'] not in ('<init>', '<clinit>')
                          and m['access'] & 0x0008 and not has_unstable_mixin_method_name(m)}
        bridges = {(m['name'], m['descriptor']): bridge_delegate(mixin, node, m, lookup)
                   for m in node['members'] if m['kind'] == 'method' and m['access'] & 0x0040
                   and not has_unstable_mixin_method_name(m)}
        if signatures or methods or static_methods:
            changes[target] = (signatures, methods, static_methods, bridges)
    return changes


def affected_interface_signatures(interfaces, methods, lookup):
    """Find matches and record opaque unchanged interface metadata separately."""
    found, opaque, seen = set(), set(), set()
    pending = list(interfaces)
    while pending:
        interface = pending.pop()
        if interface in seen or interface in PLATFORM_MARKERS:
            continue
        seen.add(interface)
        node = lookup(interface)
        if node is None:
            opaque.add(interface)
            continue
        jvm.require(node['access'] & 0x0200, 'invalid superinterface: ' + interface)
        found.update((m['name'], m['descriptor']) for m in node['members']
                     if m['kind'] == 'method' and not m['access'] & (0x0002 | 0x0008)
                     and (m['name'], m['descriptor']) in methods)
        pending.extend(node['interfaces'])
    return found, opaque


def proven_public_class_dispatch(chain, signature):
    """A known public concrete class selection satisfies any matching interface."""
    for node in chain:
        declarations = [m for m in node['members'] if m['kind'] == 'method'
                        and (m['name'], m['descriptor']) == signature]
        jvm.require(len(declarations) <= 1, 'duplicate member')
        if declarations:
            flags = declarations[0]['access']
            # Do not assume selection past private/static or non-public
            # declarations when the interface itself is unknown.
            return bool(flags & 0x0001) and not flags & (0x0002 | 0x0008 | 0x0400)
    return False


def require_concrete_mixin_selection(receiver, flags, signature):
    jvm.require(not (flags & 0x0400 and not flags & 0x0008 and not receiver['access'] & 0x0400),
                'unproven concrete class-owned dispatch: ' + ''.join(signature))


def require_preserved_method_access(original, contributed, original_owner, contributed_owner, signature, lookup):
    """Preserve package and protected-subclass access to inherited bindings."""
    diagnostic = 'reduced inherited method access: ' + ''.join(signature)
    if original & 0x0001:
        jvm.require(contributed & 0x0001, diagnostic)
    elif original & 0x0004:
        if contributed & 0x0001:
            return
        jvm.require(contributed & 0x0004, diagnostic)
        # Outside-package subclasses between the old and new declarations can
        # legally name the target but lose protected access when it declares
        # the method itself. A same-package endpoint check misses these callers.
        current, seen = contributed_owner, set()
        while current != original_owner:
            jvm.require(current and current not in seen and
                        jvm.same_runtime_package(current, original_owner, lookup), diagnostic)
            seen.add(current)
            node = lookup(current)
            jvm.require(node is not None and not node['access'] & 0x0200, diagnostic)
            current = node.get('super')
    elif not original & 0x0002:
        same_package = jvm.same_runtime_package(original_owner, contributed_owner, lookup)
        jvm.require(not contributed & 0x0002 and (same_package or contributed & 0x0001), diagnostic)


def select_class_override(receiver, owner, signature, lookup):
    """Select relative to a resolved class declaration, including transitive overrides.

    A matching descendant declaration alone is insufficient for a package-private
    ancestor method. An intervening eligible public/protected override can make
    a later cross-package declaration eligible through JVMS 5.4.5 transitivity.
    Keep every eligible declaration, rather than only the nearest one.
    """
    chain, seen = [], set()
    current = receiver
    while current and current not in seen:
        seen.add(current)
        node = lookup(current)
        jvm.require(node is not None and not node['access'] & 0x0200,
                    'unproven class override hierarchy: ' + str(current))
        chain.append(node)
        if current == owner:
            break
        current = node.get('super')
    jvm.require(chain and chain[-1]['name'] == owner, 'unproven class override owner: ' + owner)
    eligible = []
    for node in reversed(chain):
        members = [m for m in node['members'] if m['kind'] == 'method' and
                   (m['name'], m['descriptor']) == signature]
        jvm.require(len(members) <= 1, 'duplicate member')
        if not members or members[0]['access'] & (0x0002 | 0x0008):
            continue
        member = members[0]
        if node['name'] == owner or any(
                old[2]['access'] & (0x0001 | 0x0004) or
                jvm.same_runtime_package(old[0], node['name'], lookup) for old in eligible):
            eligible.append((node['name'], node, member))
    jvm.require(eligible, 'unproven class override declaration: ' + owner + '.' + ''.join(signature))
    return eligible[-1]


def require_bridge_destination(receiver, owner, destination, lookup):
    """Resolve the bridge's symbolic owner before selecting a receiver override."""
    diagnostic = 'unproven concrete Mixin bridge destination: ' + ''.join(destination)
    resolved = jvm.resolve_member(owner, 'method', *destination, lookup)
    jvm.require(resolved is not None and resolved[2]['access'] & 0x0001 and
                not resolved[2]['access'] & (0x0002 | 0x0008) and
                not resolved[1]['access'] & 0x0200, diagnostic)
    selected = select_class_override(receiver, resolved[0], destination, lookup)
    jvm.require(not selected[2]['access'] & (0x0100 | 0x0400), diagnostic)


def validate_transformed_descendant_defaults(name, changes, lookup, raw_lookup, *, preserve_symbolic=True):
    """Check only signatures the actual transformation can change."""
    if not changes:
        return
    chain, seen = [], set()
    current = name
    while current and not current.startswith(('java/', 'javax/')):
        jvm.require(current not in seen, 'cyclic hierarchy: ' + current)
        seen.add(current)
        node = lookup(current)
        jvm.require(node is not None, 'missing hierarchy class: ' + current)
        chain.append(node)
        current = node.get('super')
    affected = [changes[node['name']] for node in chain if node['name'] in changes]
    if not affected:
        return
    contributed_signatures = set().union(*(item[0] for item in affected))
    signatures = set(contributed_signatures)
    methods = set().union(*(item[1] for item in affected))
    static_methods = set().union(*(item[2] for item in affected))
    if methods:
        interfaces = [interface for node in chain for interface in node['interfaces']]
        matched, opaque = affected_interface_signatures(interfaces, methods, lookup)
        signatures.update(matched)
        # Missing metadata cannot establish that a changed method is unrelated.
        # A public concrete class selection is sufficient even if it matches an
        # opaque interface; otherwise reject the unproven obligation.
        for signature in sorted(methods - signatures):
            if opaque:
                jvm.require(proven_public_class_dispatch(chain, signature),
                            'unproven changed method dispatch with opaque interface: ' +
                            ''.join(signature) + ' via ' + ', '.join(sorted(opaque)))
    # Class-owned references can resolve to static declarations and can lose
    # concrete implementations without any interface obligation. Compare the
    # original selection whenever a contribution becomes the class selection.
    for method, descriptor in sorted(methods | static_methods):
        signature = (method, descriptor)
        for owner in chain:
            declarations = [m for m in owner['members'] if m['kind'] == 'method'
                            and (m['name'], m['descriptor']) == signature]
            if declarations:
                if (owner['name'] in changes and signature in
                        (changes[owner['name']][1] | changes[owner['name']][2])):
                    flags = declarations[0]['access']
                    if signature not in signatures:
                        require_concrete_mixin_selection(chain[0], flags, signature)
                    original = (resolve_symbolic_baseline(name, method, descriptor, raw_lookup)
                                if flags & (0x0002 | 0x0008 | 0x0400) else
                                resolve_class_symbolic_baseline(name, method, descriptor, raw_lookup))
                    if preserve_symbolic and flags & 0x0002:
                        # The original declaring class itself can have legal
                        # subclass-owned private references even without nests.
                        jvm.require(original is None or original[0] == owner['name'],
                            'unproven symbolic dispatch with contributed private method: ' + method + descriptor)
                    if original is not None:
                        old_flags = original[2]['access']
                        if preserve_symbolic and old_flags & 0x0002:
                            jvm.require(original[0] == owner['name'],
                                        'changed symbolic dispatch from private ancestor method: ' + method + descriptor)
                        jvm.require(bool(flags & 0x0008) == bool(old_flags & 0x0008),
                                    'changed static/instance symbolic dispatch: ' + method + descriptor)
                        if not flags & 0x0002 and not original[1]['access'] & 0x0200:
                            require_preserved_method_access(old_flags, flags, original[0], owner['name'], signature, lookup)
                        if not flags & 0x0008 and flags & 0x0400 and signature not in signatures:
                            jvm.require(old_flags & 0x0400,
                                        'unproven concrete class-owned dispatch: ' + method + descriptor)
                break
    for owner in chain:
        if owner['name'] not in changes:
            continue
        for signature, destination in changes[owner['name']][3].items():
            # A concrete overriding bridge on a descendant takes precedence.
            selected = jvm.resolve_member(name, 'method', *signature, lookup)
            if (selected is not None and selected[0] != owner['name'] and selected[2]['access'] & 0x0001 and
                    not selected[2]['access'] & (0x0002 | 0x0008 | 0x0100 | 0x0400)):
                continue
            require_bridge_destination(name, owner['name'], destination, lookup)
    for method, descriptor in sorted(signatures):
        # New interface obligations still require concrete dispatch on a target.
        # On any affected abstract receiver, a method-only change must not
        # mask a previously concrete selection, including an inherited default.
        require_concrete = name in changes and (method, descriptor) in contributed_signatures
        signature = (method, descriptor)
        selected = validate_interface_dispatch(name, method, descriptor, lookup,
                                               require_concrete=require_concrete)
        if signature not in contributed_signatures and selected[2]['access'] & 0x0400:
            original = validate_interface_dispatch(name, method, descriptor, raw_lookup)
            jvm.require(original[2]['access'] & 0x0400,
                        'unproven concrete contributed interface implementation: ' + method + descriptor)
    # Preserve the interface-specific checks and their archive-coverage
    # diagnostics before checking independent class-owned selection. Both
    # obligations apply when a signature participates in both kinds of call.
    for owner in chain:
        if owner['name'] not in changes:
            continue
        for signature in sorted(changes[owner['name']][1]):
            declarations = [m for m in owner['members'] if m['kind'] == 'method' and
                            (m['name'], m['descriptor']) == signature and
                            not m['access'] & (0x0002 | 0x0008)]
            if declarations:
                selected = select_class_override(name, owner['name'], signature, lookup)
                require_concrete_mixin_selection(chain[0], selected[2]['access'], signature)


_GAME_HEADER_INDEX = WeakKeyDictionary()


def game_header_index(game, forward):
    """Reuse immutable archive-only ancestry across platform classpaths."""
    jvm.require(game.mode == 'r' and game.fp is not None, 'expected open read-only game archive')
    cached = _GAME_HEADER_INDEX.get(game)
    if cached is not None and cached[0] == forward:
        return cached[1]
    parents = {}
    for entry in game.infolist():
        path = entry.filename
        if not path.endswith('.class') or path.startswith('META-INF/') or path == 'module-info.class':
            continue
        original = path[:-6]
        node = jvm.parse(game.read(entry), hierarchy_only=True)
        jvm.require(node['name'] == original, 'game archive class name mismatch: ' + original)
        name = forward.get(original, original)
        jvm.require(name not in parents, 'duplicate mapped game class: ' + name)
        parents[name] = forward.get(node['super'], node['super'])
    index = MappingProxyType(parents)
    _GAME_HEADER_INDEX[game] = (dict(forward), index)
    return index


def game_descendants(game, forward, targets, raw_lookup):
    """Resolve platform-sensitive external ancestry from a shared header index."""
    parents = game_header_index(game, forward)
    # Resolve ancestry outside the archive only when needed. Memoize the
    # boolean result, not the parsed class nodes.
    affected = {name: True for name in targets}
    def reaches_target(name):
        chain, seen = [], set()
        while name and name not in affected:
            jvm.require(name not in seen, 'cyclic game superclass chain: ' + name)
            seen.add(name)
            chain.append(name)
            if name in parents:
                name = parents[name]
            elif name.startswith(('java/', 'javax/')):
                name = None
            else:
                node = raw_lookup(name)
                name = node.get('super') if node else None
        result = affected.get(name, False)
        for child in chain:
            affected[child] = result
        return result
    return [name for name in parents if reaches_target(name)]


def validate_contributed_field_binding(target, member, lookup):
    """Do not retarget existing field references to a new storage location."""
    if member['kind'] != 'field':
        return
    # Field resolution searches interfaces and superclasses even for private
    # declarations. Changing the declaration can change access, staticness or
    # the storage read by unchanged game code; equal flags are not enough.
    # Unknown platform ancestry must not be treated as proof of absence.
    original = jvm.resolve_member(target, 'field', member['name'], member['descriptor'],
                                  lambda name: dispatch_platform_node(name, lookup))
    jvm.require(original is None, 'unsupported Mixin field shadows inherited binding: ' +
                target + '.' + member['name'] + ':' + member['descriptor'])


def validate_contributed_interface_fields(target, interfaces, raw_lookup, transformed_lookup):
    """Preserve field storage without relying on Mixin's added-interface order."""
    signatures, seen, pending = set(), set(), list(interfaces)
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        node = dispatch_platform_node(name, transformed_lookup)
        jvm.require(node is not None and node['access'] & 0x0200,
                    'unresolved contributed field interface: ' + name)
        signatures.update((m['name'], m['descriptor']) for m in node['members'] if m['kind'] == 'field')
        pending.extend(node['interfaces'])
    original_target = dispatch_platform_node(target, raw_lookup)
    transformed_target = dispatch_platform_node(target, transformed_lookup)
    for name, descriptor in sorted(signatures):
        before = jvm.resolve_member(target, 'field', name, descriptor,
                                    lambda value: dispatch_platform_node(value, raw_lookup))
        after = jvm.resolve_member(target, 'field', name, descriptor,
                                   lambda value: dispatch_platform_node(value, transformed_lookup))
        jvm.require(after is not None and (before is None or before[0] == after[0]),
                    'contributed interface changes existing field binding: ' +
                    target + '.' + name + ':' + descriptor)
        # An own field wins before interface lookup. Original interfaces retain
        # their order and precede appended interfaces; their binding is fixed.
        if any(member['kind'] == 'field' and member['name'] == name and
               member['descriptor'] == descriptor for member in transformed_target['members']):
            continue
        resolve_field = lambda owner: jvm.resolve_member(
            owner, 'field', name, descriptor,
            lambda value: dispatch_platform_node(value, transformed_lookup))
        if any(resolve_field(interface) is not None for interface in original_target['interfaces']):
            continue
        # Mixin's interface set does not preserve declaration order. Every
        # possible first added interface must select the same declaring owner.
        owners = {binding[0] for interface in transformed_target['interfaces']
                  if interface not in original_target['interfaces']
                  for binding in [resolve_field(interface)] if binding is not None}
        jvm.require(len(owners) <= 1, 'ambiguous contributed interface field binding: ' +
                    target + '.' + name + ':' + descriptor)


def validate_product_hierarchies(mod_nodes, mixin_targets, lookup, version):
    """Check candidate class hierarchies and supported Mixin contributions."""
    mixins = set(mixin_targets)
    transformed_lookup = transformed_targets_lookup(mod_nodes, mixin_targets, lookup)
    for name, node in mod_nodes.items():
        try:
            jvm.require(node.get('permitted_subclasses') is None,
                        'unsupported sealed candidate class: ' + name)
            if name not in mixins:
                jvm.validate_hierarchy(name, transformed_lookup, forbidden=mixins)
                validate_final_ancestors(name, node, node, transformed_lookup, 'Candidate')
                continue
            target = mixin_targets[name]
            target_node = lookup(target)
            jvm.require(target_node is not None, 'missing Mixin target: ' + target)
            jvm.require(not target_node['access'] & 0x0200, 'unsupported interface Mixin target: ' + target)
            target_members = {(m['kind'], m['name'], m['descriptor']) for m in target_node['members']}
            for member in node['members']:
                validate_contribution_descriptor(member, mixin_targets)
                if (member['kind'] == 'method' and member['name'] in ('<init>', '<clinit>')) or \
                        is_mixin_injector(member):
                    continue
                signature = (member['kind'], member['name'], member['descriptor'])
                jvm.require(signature not in target_members,
                            'unsupported Mixin member collision: ' + member['name'])
                validate_contributed_field_binding(target, member, lookup)
            jvm.validate_hierarchy(target, transformed_lookup, forbidden=mixins)
            # Delegate the unchanged game's platform baseline to the runtime
            # JVM while checking newly transformed non-platform parents.
            validate_final_ancestors(target, target_node, target_node, transformed_lookup, 'Target',
                                     platform_baseline=target_node.get('origin') == 'game')
            validate_final_ancestors(name, node, target_node, transformed_lookup, 'Mixin')
            parent = node.get('super')
            jvm.require(parent is not None and parent not in mixins,
                        'unsupported Mixin superclass: ' + str(parent))
            jvm.validate_hierarchy_edge(target_node, parent, False, lookup)
            # The target and its reachable non-platform hierarchy were checked
            # above. Every supported class target ultimately extends Object,
            # including when the chain crosses a JVM-provided platform class.
            # Interfaces are subtypes but are never superclass ancestry.
            jvm.require(parent == 'java/lang/Object' or
                        has_superclass(target_node.get('super'), parent, lookup),
                        'Mixin superclass is not in target ancestry: ' + parent)
            interfaces = node.get('interfaces', [])
            jvm.require(len(interfaces) == len(set(interfaces)), 'duplicate Mixin superinterface: ' + name)
            for interface in interfaces:
                jvm.require(interface not in mixins, 'unsupported Mixin interface: ' + interface)
                jvm.require(not interface.startswith(('java/', 'javax/')),
                            'unsupported Mixin platform superinterface: ' + interface)
                resolved = jvm.validate_hierarchy_edge(target_node, interface, True, lookup)
                if resolved is not None:
                    jvm.validate_hierarchy(interface, lookup, forbidden=mixins)
        except ValueError as exc:
            raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
    # First validate all declared edges and member collisions, preserving the
    # existing diagnostics; only then inspect the effective dispatch changes.
    for name, target in mixin_targets.items():
        node = mod_nodes[name]
        added = [i for i in node['interfaces'] if i not in lookup(target)['interfaces']]
        if added:
            try:
                validate_contributed_interface_fields(target, added, lookup, transformed_lookup)
                validate_contributed_defaults(name, dict(node, interfaces=added), target, transformed_lookup)
            except ValueError as exc:
                raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
    changes = contribution_deltas(mod_nodes, mixin_targets, lookup, transformed_lookup)
    for name in mod_nodes:
        try:
            validate_transformed_descendant_defaults(mixin_targets.get(name, name), changes,
                                                      transformed_lookup, lookup,
                                                      preserve_symbolic=name in mixin_targets)
        except ValueError as exc:
            raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
    return transformed_lookup


class PreparedProductHierarchy:
    """One verified overlay for one selected runtime classpath."""
    def __init__(self, mod_nodes, mixin_targets, lookup, version):
        self.mod_nodes = mod_nodes
        self.mixin_targets = dict(mixin_targets)
        self.raw_lookup = lookup
        self.transformed = (validate_product_hierarchies(mod_nodes, mixin_targets, lookup, version) or
                            transformed_targets_lookup(mod_nodes, mixin_targets, lookup))

    def check(self, mod_nodes, mixin_targets, lookup):
        jvm.require(self.mod_nodes is mod_nodes and self.mixin_targets == mixin_targets and
                    self.raw_lookup is lookup, 'prepared hierarchy does not match selected classpath')


def validate_mixin_final_descendants(mod_nodes, mixin_targets, lookup, version):
    """Fail closed when unscanned game subclasses could override a new final."""
    for name, target in mixin_targets.items():
        target_node = lookup(target)
        jvm.require(target_node is not None, version + ': missing Mixin target ' + target)
        if target_node['access'] & 0x0010:
            continue
        for member in mod_nodes[name]['members']:
            if (member['kind'] == 'method' and member['access'] & 0x0010 and
                    not member['access'] & (0x0002 | 0x0008) and not is_mixin_injector(member)):
                raise ValueError(version + ': unproven game descendants of ' + target +
                                 ' may override contributed final method ' + member['name'])


def verify_game_instructions(mod_nodes, mixin_targets, game, forward, reverse, mapped_members, version,
                             class_lookup=None, *, prepared=None):
    validate_mixin_semantics(mod_nodes, mixin_targets)
    raw_lookup = class_lookup or make_class_lookup(mod_nodes, game, forward, reverse, mapped_members, version)
    validate_mixin_final_descendants(mod_nodes, mixin_targets, raw_lookup, version)
    if prepared is None:
        prepared = PreparedProductHierarchy(mod_nodes, mixin_targets, raw_lookup, version)
    else:
        prepared.check(mod_nodes, mixin_targets, raw_lookup)
    lookup = prepared.transformed
    changes = contribution_deltas(mod_nodes, mixin_targets, raw_lookup, lookup)
    if changes:
        for name in game_descendants(game, forward, changes, raw_lookup):
            if name in mod_nodes or name in mixin_targets.values():
                continue
            try:
                validate_transformed_descendant_defaults(name, changes, lookup, raw_lookup)
            except ValueError as exc:
                raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
    lambda_descriptor = ('(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;'
                         'Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodType;'
                         'Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;')
    for name, node in mod_nodes.items():
        for caught in node.get('exception_types', []):
            try:
                validate_exception_type(caught, mixin_targets.get(name, name), lookup, mixin_targets)
            except ValueError as exc:
                raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
        for site in node.get('dynamic_sites', []):
            jvm.require(site == {'kind':'invoke', 'owner':'java/lang/invoke/LambdaMetafactory',
                                 'name':'metafactory', 'descriptor':lambda_descriptor, 'handle_kind':6,
                                 'argument_tags':[16, 15, 16]},
                        version + ': unsupported dynamic bootstrap from ' + name)

    classes = {c for node in mod_nodes.values() for c in node['classes']
               if c.startswith(('net/minecraft/', 'com/mojang/blaze3d/', 'com/mojang/math/'))}
    missing_classes = sorted(c for c in classes if lookup(c) is None)
    jvm.require(not missing_classes, f'{version}: missing game or descriptor classes: {missing_classes}')
    verified, checked_owners = set(), set()
    for name, node in mod_nodes.items():
        caller = mixin_targets.get(name, name)
        for use in node.get('class_uses', []):
            target = jvm.class_use_name(use['name'])
            if target and (target in mod_nodes or
                           target.startswith(('net/minecraft/', 'com/mojang/blaze3d/', 'com/mojang/math/'))):
                try:
                    if target in mixin_targets:
                        # Mixin rewrites a direct self CHECKCAST to its target
                        # when merging the handler. Other Mixin type uses need
                        # separate transformation proof and remain unsupported.
                        jvm.require(target == name and use['name'] == target and use['operation'] == 'checkcast',
                                    'unsupported class use referencing a Mixin: ' + target)
                        use = dict(use, name=mixin_targets[target])
                    jvm.validate_class_use(use, caller, lookup)
                except ValueError as exc:
                    raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
        for use in node['uses']:
            owner = use['owner']
            if use['operation'] == 'invokespecial' and use['name'] != '<init>':
                effective_owner = mixin_targets.get(owner, owner)
                jvm.require(effective_owner == caller and (owner in mod_nodes or owner in mixin_targets.values()),
                            version + ': unsupported non-constructor invokespecial from ' + name)
            local_member = next((member for member in mod_nodes[owner]['members']
                                 if (member['kind'], member['name'], member['descriptor']) ==
                                 (use['kind'], use['name'], use['descriptor'])), None) if owner in mod_nodes else None
            if not (owner.startswith(('net/minecraft/', 'com/mojang/blaze3d/', 'com/mojang/math/')) or
                    owner in mod_nodes):
                continue
            use_lookup = lookup
            if owner not in mod_nodes and owner not in checked_owners:
                try:
                    jvm.validate_hierarchy(owner, use_lookup, forbidden=mixin_targets)
                except ValueError as exc:
                    raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
                checked_owners.add(owner)
            if owner in mixin_targets:
                jvm.require(name == owner, version + ': unsupported reference to another Mixin from ' + name)
            if local_member is not None and owner in mixin_targets:
                jvm.require(not may_rename_mixin_method(local_member),
                            version + ': unsupported renamed Mixin method reference: ' + use['name'])
                target = mixin_targets[owner]
                target_node = raw_lookup(target)
                jvm.require(target_node is not None, version + ': missing Mixin target ' + target)
                match = lambda m: (m['kind'], m['name'], m['descriptor']) == (use['kind'], use['name'], use['descriptor'])
                jvm.require(not any(match(m) for m in target_node['members']),
                            version + ': unsupported Mixin member collision: ' + use['name'])
                rewritten = dict(use, owner=target)
                try:
                    jvm.validate_use(rewritten, caller, lookup)
                except ValueError as exc:
                    raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
                verified.add((rewritten['operation'], target, rewritten['name'], rewritten['descriptor']))
                continue
            # A reference to a Mixin's inherited game member is rewritten to
            # the target class when Mixin merges that code into the target.
            if owner in mixin_targets:
                target = mixin_targets[owner]
                use = dict(use, owner=target)
            try:
                declared = jvm.validate_use(use, caller, use_lookup)
                signature = (use['name'], use['descriptor'])
                if (use['kind'] == 'method' and use['reference_tag'] == 10
                        and declared in changes and signature in (changes[declared][1] | changes[declared][2])
                        and any(m['kind'] == 'method' and (m['name'], m['descriptor']) == signature
                                and m['access'] & 0x0002 for m in lookup(declared)['members'])):
                    # An accessible merged helper can still silently replace
                    # a candidate's original default or other class selection.
                    # Local references to genuinely new Mixin methods are
                    # handled separately above.
                    original = resolve_symbolic_baseline(use['owner'], *signature, raw_lookup)
                    jvm.require(original is None or original[0] == declared,
                                'changed symbolic dispatch to contributed private method: ' +
                                use['owner'] + '.' + ''.join(signature))
            except ValueError as exc:
                raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
            verified.add((use['operation'], use['owner'], use['name'], use['descriptor']))
    return len(verified)


def verify_library_instructions(mod_nodes, mixin_targets, library, prefix, version, excluded=(), class_lookup=None):
    """Validate consumed members of one hash-verified runtime library."""
    @lru_cache(None)
    def local_lookup(name):
        if name in mod_nodes:
            return dict(mod_nodes[name], origin='candidate')
        matches = [entry for entry in library.infolist() if entry.filename == name + '.class']
        jvm.require(len(matches) <= 1, f'{version}: duplicate library class {name}')
        if not matches:
            return None
        node = jvm.parse(library.read(matches[0]), include_code=False)
        jvm.require(node['name'] == name, f'{version}: library class name mismatch: {name} != {node["name"]}')
        return dict(node, origin='library')
    lookup = transformed_targets_lookup(mod_nodes, mixin_targets, class_lookup or local_lookup)

    classes = {c for node in mod_nodes.values() for c in node['classes']
               if c.startswith(prefix) and not c.startswith(excluded)}
    for name in sorted(classes):
        node = lookup(name)
        jvm.require(node is not None, f'{version}: missing dependency class {name}')
    verified, checked_owners = set(), set()
    for name, node in mod_nodes.items():
        caller = mixin_targets.get(name, name)
        for use in node.get('class_uses', []):
            target = jvm.class_use_name(use['name'])
            if target and target.startswith(prefix) and not target.startswith(excluded):
                try:
                    jvm.validate_class_use(use, caller, lookup)
                except ValueError as exc:
                    raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
        for use in node['uses']:
            if not use['owner'].startswith(prefix) or use['owner'].startswith(excluded):
                continue
            try:
                if use['owner'] not in checked_owners:
                    jvm.validate_hierarchy(use['owner'], lookup, forbidden=mixin_targets)
                    checked_owners.add(use['owner'])
                jvm.validate_use(use, caller, lookup)
            except ValueError as exc:
                raise ValueError(version + ': ' + str(exc) + ' from ' + name) from exc
            verified.add((use['operation'], use['owner'], use['name'], use['descriptor']))
    return len(verified)


LIBRARY_PREFIXES = {
    'org/joml/': ('org.joml', 'joml'),
    'org/lwjgl/opengl/': ('org.lwjgl', 'lwjgl-opengl'),
    'org/lwjgl/': ('org.lwjgl', 'lwjgl'),
}


class RuntimeLibraries:
    """Lazy, platform-selected classpath of integrity-checked runtime libraries."""
    def __init__(self, metadata, fetch_checked, version):
        self.metadata, self.fetch_checked, self.version = metadata, fetch_checked, version
        self._archives, self._classes = {}, {}
        self._verified_urls = set()
        self.platform = 'linux'

    def selected_entries(self, prefix, platform):
        coordinate = LIBRARY_PREFIXES[prefix]
        selected = []
        for entry in self.metadata.get('libraries', []):
            parts = entry.get('name', '').split(':')
            if tuple(parts[:2]) != coordinate or len(parts) != 3:
                continue
            artifact = entry.get('downloads', {}).get('artifact')
            if not artifact:
                continue
            allowed = 'rules' not in entry
            if 'rules' in entry:
                rules = entry['rules']
                jvm.require(isinstance(rules, list), f'{self.version}: invalid library rules')
                for rule in rules:
                    jvm.require(isinstance(rule, dict) and set(rule) <= {'action', 'os'} and
                                rule.get('action') in ('allow', 'disallow'),
                                f'{self.version}: unsupported library rule')
                    os_rule = rule.get('os', {})
                    jvm.require(isinstance(os_rule, dict) and set(os_rule) <= {'name'} and
                                ('name' not in os_rule or os_rule['name'] in ('linux', 'windows', 'osx')),
                                f'{self.version}: unsupported library OS rule')
                    if not os_rule or os_rule['name'] == platform:
                        allowed = rule['action'] == 'allow'
            if allowed:
                selected.append((entry, artifact))
        return selected

    def artifacts(self, prefix, platform):
        artifacts = {}
        for _, artifact in self.selected_entries(prefix, platform):
            key = (artifact['sha1'], artifact['size'])
            artifacts.setdefault(key, artifact)
        return artifacts

    def require_pinned(self, prefix, expected):
        """Require one pinned artifact on every supported launcher platform."""
        coordinate = LIBRARY_PREFIXES[prefix]
        for entry in self.metadata.get('libraries', []):
            parts = entry.get('name', '').split(':')
            jvm.require(tuple(parts[:2]) != coordinate or len(parts) == 3,
                        f'{self.version}: unsupported library coordinate for {prefix}')
        for platform in ('linux', 'windows', 'osx'):
            selected = self.selected_entries(prefix, platform)
            jvm.require(selected and all(entry['name'] == expected for entry, _ in selected),
                        f'{self.version}: unexpected library version for {prefix} on {platform}')
            identities = {(artifact['sha1'], artifact['size']) for _, artifact in selected}
            jvm.require(len(identities) == 1,
                        f'{self.version}: ambiguous declared libraries for {prefix} on {platform}')

    def classpath_signature(self, platform):
        # All distinct endpoints in equivalent classpaths are still checked
        # by archive() before a representative platform uses their bytes.
        return tuple((prefix, tuple(sorted(self.artifacts(prefix, platform))))
                     for prefix in LIBRARY_PREFIXES)

    def platforms(self):
        seen, result = set(), []
        for platform in ('linux', 'windows', 'osx'):
            signature = self.classpath_signature(platform)
            if signature not in seen:
                seen.add(signature); result.append(platform)
        return result

    def select(self, platform):
        jvm.require(platform in ('linux', 'windows', 'osx'), 'unsupported runtime platform')
        self.platform = platform
        self._classes.clear()

    def archive(self, prefix):
        from io import BytesIO
        from zipfile import ZipFile
        artifacts = self.artifacts(prefix, self.platform)
        jvm.require(artifacts, f'{self.version}: no declared library for {prefix} on {self.platform}')
        jvm.require(len(artifacts) == 1,
                    f'{self.version}: ambiguous declared libraries for {prefix} on {self.platform}')
        key, artifact = next(iter(artifacts.items()))
        cache_key = (prefix, key)
        # Digest equality permits sharing parsed bytes, not skipping a distinct
        # declared URL. Check all selected endpoints before reusing the archive.
        signature = self.classpath_signature(self.platform)
        for platform in ('linux', 'windows', 'osx'):
            if self.classpath_signature(platform) != signature:
                continue
            for _, selected in self.selected_entries(prefix, platform):
                url_key = (selected['url'], selected['sha1'], selected['size'])
                if url_key not in self._verified_urls or cache_key not in self._archives:
                    data = self.fetch_checked(selected)
                    if cache_key not in self._archives:
                        self._archives[cache_key] = (ZipFile(BytesIO(data)), selected['sha1'])
                    self._verified_urls.add(url_key)
        return self._archives[cache_key]

    def lookup(self, name):
        if name in self._classes:
            return self._classes[name]
        prefix = next((p for p in LIBRARY_PREFIXES if name.startswith(p)), None)
        if prefix is None:
            return None
        archive, digest = self.archive(prefix)
        path = name + '.class'
        matches = [entry for entry in archive.infolist() if entry.filename == path]
        jvm.require(len(matches) <= 1, f'{self.version}: duplicate library class {name}')
        if prefix in ('org/lwjgl/', 'org/lwjgl/opengl/'):
            other = 'org/lwjgl/' if prefix == 'org/lwjgl/opengl/' else 'org/lwjgl/opengl/'
            if self.artifacts(other, self.platform):
                alternate, _ = self.archive(other)
                duplicates = [entry for entry in alternate.infolist() if entry.filename == path]
                jvm.require(len(duplicates) <= 1 and not (matches and duplicates),
                            f'{self.version}: duplicate class across selected library archives: {name}')
        node = jvm.parse(archive.read(matches[0]), include_code=False) if matches else None
        if node is not None:
            jvm.require(node['name'] == name,
                        f'{self.version}: library class name mismatch: {name} != {node["name"]}')
        self._classes[name] = dict(node, origin='library:' + digest) if node is not None else None
        return self._classes[name]


def verify_declared_libraries(metadata, mod_nodes, mixin_targets, fetch_checked, version,
                              runtime_libraries=None, class_lookup=None):
    """Verify used game-provided library classes against metadata-pinned JARs.

    Java platform APIs are constrained by the branch's --release build; the
    sole Mixin callback class is supplied by the pinned Fabric Loader runtime.
    Unexpected external namespaces fail instead of being silently skipped.
    """
    game = ('net/minecraft/', 'com/mojang/blaze3d/', 'com/mojang/math/')
    platform = ('java/', 'javax/')
    own = set(mod_nodes)
    names = {n for node in mod_nodes.values() for n in node['classes']}
    for name, node in mod_nodes.items():
        caller = mixin_targets.get(name, name)
        for use in node['uses']:
            owner = use['owner']
            if not owner.startswith('['):
                names.add(owner)
                continue
            jvm.require((use['kind'], use['name'], use['descriptor'], use['operation'],
                         use['reference_tag'], use['source_kind']) ==
                        ('method', 'clone', '()Ljava/lang/Object;', 'invokevirtual', 10, 'instruction'),
                        f'{version}: unsupported array member: {owner}.{use["name"]}')
            jvm.require(len(owner) - len(owner.lstrip('[')) <= 255, f'{version}: invalid array class: {owner}')
            component = jvm.class_use_name(owner)
            if component is not None:
                jvm.require(all(component.split('/')) and not any(c in component for c in '.;['),
                            f'{version}: invalid array class: {owner}')
                jvm.require(component not in mixin_targets,
                            f'{version}: unsupported array component referencing a Mixin: {component}')
                names.add(component)
                if not component.startswith(platform):
                    jvm.require(class_lookup is not None, f'{version}: array component resolver required')
                    jvm.validate_class_use({'name': owner, 'operation': 'checkcast'}, caller, class_lookup)
    callback = {'org/spongepowered/asm/mixin/injection/callback/CallbackInfo'}
    prefixes = LIBRARY_PREFIXES
    unknown = sorted(n for n in names if n not in own and n not in callback and
                     not n.startswith(game + platform + tuple(prefixes)))
    jvm.require(not unknown, f'{version}: unclassified external classes: {unknown}')
    used = []
    runtime_libraries = runtime_libraries or RuntimeLibraries(metadata, fetch_checked, version)
    for prefix in prefixes:
        selected = {n for n in names if n.startswith(prefix) and
                    not (prefix == 'org/lwjgl/' and n.startswith('org/lwjgl/opengl/'))}
        if not selected:
            continue
        archive, digest = runtime_libraries.archive(prefix)
        excluded = ('org/lwjgl/opengl/',) if prefix == 'org/lwjgl/' else ()
        count = verify_library_instructions(mod_nodes, mixin_targets, archive, prefix, version, excluded,
                                            class_lookup=class_lookup)
        used.append((prefix, count, digest))
    return used
