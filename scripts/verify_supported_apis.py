#!/usr/bin/env python3
"""Check one remapped candidate JAR against each declared Mojang client.

The check maps intermediary symbols back to each game's official obfuscated
namespace, then resolves class/member references and the Mixin descriptor in
the SHA-1-verified client JARs. It cannot prove Mixin transformation or graphics.
"""
import argparse
from functools import lru_cache
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys
from urllib.request import urlopen
from zipfile import BadZipFile, ZipFile
import game_linkage
import jvm_linkage

MANIFEST = 'https://piston-meta.mojang.com/mc/game/version_manifest_v2.json'
MAX_CLASS_MAJOR = 52  # Java 8
CALLBACK = 'Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo;'
MIXIN_ANNOTATION = 'Lorg/spongepowered/asm/mixin/Mixin;'
INJECT_ANNOTATION = 'Lorg/spongepowered/asm/mixin/injection/Inject;'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def get(url):
    require(url.startswith('https://'), 'expected HTTPS')
    with urlopen(url, timeout=120) as response:
        return response.read()


def checked(data, sha1, size=None):
    require(hashlib.sha1(data).hexdigest() == sha1, 'SHA-1 mismatch')
    require(size is None or len(data) == size, 'size mismatch')
    return data


def read_class(data):
    source = io.BytesIO(data)
    def num(fmt):
        size = struct.calcsize(fmt)
        raw = source.read(size)
        require(len(raw) == size, 'truncated class file')
        result = struct.unpack(fmt, raw)
        return result[0] if len(result) == 1 else result
    require(num('>I') == 0xCAFEBABE, 'invalid class file')
    num('>HH')
    cp = [None] * num('>H')
    i = 1
    while i < len(cp):
        tag = num('>B')
        if tag == 1:
            length = num('>H')
            raw = source.read(length)
            require(len(raw) == length, 'truncated class file')
            cp[i] = (tag, jvm_linkage.decode_modified_utf8(raw))
        elif tag in (3, 4):
            cp[i] = (tag, num('>I'))
        elif tag in (5, 6):
            cp[i] = (tag, num('>Q')); i += 1
        elif tag in (7, 8, 16, 19, 20):
            cp[i] = (tag, num('>H'))
        elif tag in (9, 10, 11, 12, 17, 18):
            cp[i] = (tag, *num('>HH'))
        elif tag == 15:
            cp[i] = (tag, *num('>BH'))
        else:
            raise ValueError(f'unknown constant pool tag {tag}')
        i += 1
    def text(index):
        return cp[index][1]
    def name(index):
        return text(cp[index][1]) if index else None
    def annotation():
        kind = text(num('>H'))
        values = {}
        for _ in range(num('>H')):
            key = text(num('>H'))
            values[key] = element()
        return kind, values
    def element():
        tag = chr(num('>B'))
        if tag in 'BCDFIJSZs':
            return text(num('>H'))
        if tag == 'c':
            return text(num('>H'))
        if tag == 'e':
            return (text(num('>H')), text(num('>H')))
        if tag == '@':
            return annotation()
        if tag == '[':
            return [element() for _ in range(num('>H'))]
        raise ValueError(f'unknown annotation value tag {tag}')
    def attributes():
        found = {}
        for _ in range(num('>H')):
            attr = text(num('>H')); length = num('>I'); end = source.tell() + length
            if attr in ('RuntimeVisibleAnnotations', 'RuntimeInvisibleAnnotations'):
                for _ in range(num('>H')):
                    kind, values = annotation(); found[kind] = values
                require(source.tell() == end, 'malformed annotations')
            else:
                source.seek(end)
        return found
    _, own, parent, count = num('>HHHH')
    interfaces = [name(num('>H')) for _ in range(count)]
    members = []
    for kind in ('field', 'method'):
        for _ in range(num('>H')):
            access, member, desc = num('>HHH')
            members.append({'kind': kind, 'name': text(member), 'descriptor': text(desc),
                            'access': access, 'annotations': attributes()})
    annotations = attributes()
    refs = []
    for item in cp:
        if item and item[0] in (9, 10, 11):
            _, owner, nt = item; _, member, descriptor = cp[nt]
            refs.append(('field' if item[0] == 9 else 'method', name(owner), text(member), text(descriptor)))
    classes = {name(i) for i, item in enumerate(cp) if item and item[0] == 7}
    return {'name': name(own), 'super': name(parent), 'interfaces': interfaces, 'members': members,
            'refs': refs, 'classes': classes, 'annotations': annotations}


def intermediary_mapping(data):
    with ZipFile(io.BytesIO(data)) as jar:
        lines = jar.read('mappings/mappings.tiny').decode('utf-8').splitlines()
    require(lines[0] == 'tiny\t2\t0\tofficial\tintermediary', 'unexpected intermediary mapping format')
    forward, reverse = {}, {}
    for line in lines[1:]:
        if line.startswith('c\t'):
            _, original, mapped = line.split('\t')[:3]
            require(mapped not in reverse, 'duplicate intermediary class')
            forward[original], reverse[mapped] = mapped, original
    def map_descriptor(desc, mapping):
        return re.sub(r'L([^;]+);', lambda m: 'L' + mapping.get(m.group(1), m.group(1)) + ';', desc)
    members = {}
    original = mapped = None
    for line in lines[1:]:
        if line.startswith('c\t'):
            _, original, mapped = line.split('\t')[:3]
        elif line.startswith(('\tm\t', '\tf\t')):
            _, kind, desc, before, after = line.split('\t')[:5]
            key = ('method' if kind == 'm' else 'field', mapped, after, map_descriptor(desc, forward))
            require(key not in members, 'duplicate intermediary member')
            members[key] = before
    return forward, reverse, members


def verify_lwjgl_member(ref, version, class_lookup):
    kind, owner, name, descriptor = ref
    node = class_lookup(owner)
    require(node is not None and node['name'] == owner,
            f'{version}: missing LWJGL class {owner}')
    resolved = jvm_linkage.resolve_member(owner, kind, name, descriptor, class_lookup)
    require(resolved is not None and (resolved[2]['access'] & 1),
            f'{version}: missing public LWJGL member {owner}.{name}{descriptor}')
    if (kind, owner, name, descriptor) == ('method', 'org/lwjgl/opengl/GL11', 'glIsEnabled', '(I)Z'):
        require(resolved[2]['access'] & 8, f'{version}: GL11.glIsEnabled is not static')


def verify_lwjgl_references(mod_classes, version, class_lookup):
    """Check constant-pool references on the already selected runtime classpath."""
    refs = {ref for node in mod_classes.values() for ref in node['refs']
            if ref[1].startswith('org/lwjgl/')}
    classes = {name for node in mod_classes.values() for name in node['classes']
               if name.startswith('org/lwjgl/')}
    nodes = {name: class_lookup(name) for name in classes | {r[1] for r in refs}}
    for name, node in nodes.items():
        require(node is not None, f'{version}: missing LWJGL class {name}')
    for ref in refs:
        verify_lwjgl_member(ref, version, class_lookup)
    return len(refs)


def verify(mod_path, versions=None, clients=None):
    with ZipFile(mod_path) as mod:
        meta = game_linkage.read_candidate_json(mod, 'fabric.mod.json')
        game_linkage.validate_mixin_registration(meta)
        advertised = meta['depends']['minecraft']
        require(advertised == ['1.14', '1.14.1', '1.14.2', '1.14.3', '1.14.4'], 'unexpected Minecraft dependency list')
        versions = versions or advertised
        config = game_linkage.read_candidate_json(mod, 'thirdpersonreadablemaps.mixins.json')
        game_linkage.validate_mixin_config(config, MAX_CLASS_MAJOR)
        require(config['required'] is True and config['injectors']['defaultRequire'] == 1, 'Mixins must be required')
        require(config['client'] == ['ReadableMapLayerMixin'], 'unexpected Mixins')
        require(config.get('mixins', []) == [], 'unsupported common Mixin registration')
        prefix = config['package'].replace('.', '/') + '/'
        raw_classes, instruction_classes = game_linkage.read_candidate_classes(mod, MAX_CLASS_MAJOR)
        mod_classes = {node['name']: node for node in (read_class(raw) for raw in raw_classes)}
        injections = []
        mixin_targets = {}
        for mixin_name in config['client']:
            node = mod_classes[prefix + mixin_name]
            target = node['annotations'][MIXIN_ANNOTATION]['value']
            require(len(target) == 1 and target[0].startswith('L') and target[0].endswith(';'), 'unexpected Mixin target')
            target = target[0][1:-1]
            mixin_targets[prefix + mixin_name] = target
            handlers = [x for x in node['members'] if INJECT_ANNOTATION in x['annotations']]
            require(len(handlers) == 1, 'expected one injection per Mixin')
            handler = handlers[0]
            methods = handler['annotations'][INJECT_ANNOTATION]['method']
            require(len(methods) == 1 and handler['descriptor'].endswith(CALLBACK + ')V'), 'unexpected injection descriptor')
            at = handler['annotations'][INJECT_ANNOTATION].get('at')
            require(isinstance(at, list) and len(at) == 1 and isinstance(at[0], tuple) and
                    at[0][0] == 'Lorg/spongepowered/asm/mixin/injection/At;' and
                    at[0][1] in ({'value': 'HEAD'}, {'value': 'TAIL'}), 'unsupported Mixin injection point')
            injections.append((target, methods[0], handler['descriptor'][:-len(CALLBACK + ')V')] + ')V',
                               handler['access'], at[0][1]['value']))
    manifest = json.loads(get(MANIFEST))
    for version in versions:
        found = [x for x in manifest['versions'] if x['id'] == version and x['type'] == 'release']
        require(len(found) == 1, f'{version}: no unique stable release')
        entry = found[0]
        metadata = json.loads(checked(get(entry['url']), entry['sha1']))
        client = metadata['downloads']['client']
        data = (Path(clients) / (version + '.jar')).read_bytes() if clients else get(client['url'])
        checked(data, client['sha1'], client['size'])
        map_url = f'https://maven.fabricmc.net/net/fabricmc/intermediary/{version}/intermediary-{version}-v2.jar'
        mapping_data = get(map_url)
        sha1 = get(map_url + '.sha1').decode('ascii').strip().split()[0]
        forward, reverse, mapped_members = intermediary_mapping(checked(mapping_data, sha1))
        def to_original(desc):
            def convert(m):
                owner = m.group(1)
                require(not owner.startswith('net/minecraft/class_') or owner in reverse,
                        f'{version}: missing intermediary class {owner}')
                return 'L' + reverse.get(owner, owner) + ';'
            return re.sub(r'L([^;]+);', convert, desc)
        fetch_library = lambda artifact: checked(get(artifact['url']), artifact['sha1'], artifact['size'])
        runtime_libraries = game_linkage.RuntimeLibraries(metadata, fetch_library, version)
        with ZipFile(io.BytesIO(data)) as game:
            selected_lookup = game_linkage.make_class_lookup(instruction_classes, game, forward, reverse,
                                                         mapped_members, version, runtime_libraries.lookup)
            @lru_cache(None)
            def game_class(original):
                try:
                    return read_class(game.read(original + '.class'))
                except KeyError:
                    return None
            for target, name, desc, access, point in injections:
                require(target in reverse, f'{version}: missing Mixin target {target}')
                node = game_class(reverse[target]); original_name = mapped_members.get(('method', target, name, desc))
                require(node and original_name, f'{version}: missing Mixin target {target}.{name}{desc}')
                try:
                    jvm_linkage.validate_mixin_target(node, original_name, to_original(desc), access)
                    target_code = jvm_linkage.parse(game.read(reverse[target] + '.class'))
                    jvm_linkage.validate_injection_point(target_code, original_name, to_original(desc), point)
                except ValueError as exc:
                    raise ValueError(f'{version}: {target}.{name}{desc}: {exc}') from exc
            refs, classes = set(), set()
            for node in mod_classes.values():
                for ref in node['refs']:
                    if ref[1].startswith(('net/minecraft/', 'com/mojang/blaze3d/', 'com/mojang/math/')) or (
                            ref[1] in mod_classes and ref[2].startswith(('method_', 'field_'))):
                        refs.add(ref)
                classes.update(c for c in node['classes'] if c.startswith(('net/minecraft/', 'com/mojang/blaze3d/', 'com/mojang/math/')))
                for member in node['members']:
                    classes.update(x for x in re.findall(r'L([^;]+);', member['descriptor']) if x.startswith(('net/minecraft/', 'com/mojang/blaze3d/', 'com/mojang/math/')))
            classes.update(c for node in instruction_classes.values() for c in node['classes']
                           if c.startswith(('net/minecraft/', 'com/mojang/blaze3d/', 'com/mojang/math/')))
            missing_classes = [c for c in sorted(classes) if not game_class(reverse.get(c, c))]
            require(not missing_classes, f'{version}: missing classes: {missing_classes}')
            instruction_count, library_coverage, lwjgl_coverage = 0, [], []
            for platform in runtime_libraries.platforms():
                runtime_libraries.select(platform)
                selected_lookup.cache_clear()
                # The lookup identity and overlay belong to this platform only.
                def class_lookup(name):
                    return selected_lookup(name)
                prepared = game_linkage.PreparedProductHierarchy(
                    instruction_classes, mixin_targets, class_lookup, f'{version} on {platform}')
                missing = [ref for ref in sorted(refs) if not game_linkage.resolve_game_reference(
                    *ref, class_lookup, instruction_classes, mixin_targets, prepared=prepared)]
                require(not missing, f'{version}: missing game members on {platform}: {missing}')
                instruction_count += game_linkage.verify_game_instructions(
                    instruction_classes, mixin_targets, game, forward, reverse, mapped_members, f'{version} on {platform}',
                    class_lookup=class_lookup, prepared=prepared)
                coverage = game_linkage.verify_declared_libraries(
                    metadata, instruction_classes, mixin_targets, fetch_library, f'{version} on {platform}',
                    runtime_libraries=runtime_libraries, class_lookup=class_lookup)
                library_coverage.append((platform, coverage))
                lwjgl_coverage.append((platform, verify_lwjgl_references(mod_classes, f'{version} on {platform}', class_lookup)))
        print(f'{version}: dependency library checks: {library_coverage}')
        print(f'{version}: {instruction_count} JVM game member instructions verified')
        print(f'{version}: {len(injections)} Mixin descriptor(s), {len(classes)} game classes, {len(refs)} game member references and LWJGL checks {lwjgl_coverage} verified')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jar', required=True)
    parser.add_argument('--client-jars-dir')
    parser.add_argument('--versions', nargs='+', help='diagnostic versions; does not change advertised metadata')
    args = parser.parse_args()
    try:
        path = Path(args.jar)
        if path.is_dir():
            jars = list(path.glob('*-mc1.14-1.14.4.jar'))
            require(len(jars) == 1, 'expected exactly one candidate JAR')
            path = jars[0]
        verify(path, args.versions, args.client_jars_dir)
    except (OSError, ValueError, KeyError, TypeError, BadZipFile) as exc:
        print(f'API compatibility check failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
