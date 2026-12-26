"""Resolve transformed Mixin calls using the target's merged interfaces."""
import copy
import os
import struct
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile
from unittest.mock import patch

import java_toolchain

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage
import jvm_linkage


class ContributedInterfaceTests(unittest.TestCase):
    def test_class_override_selection_uses_runtime_package_and_transitive_edges(self):
        def node(name, parent='java/lang/Object', access=1, method=None, origin='game'):
            return {'name': name, 'super': parent, 'access': access, 'origin': origin,
                    'interfaces': [], 'annotations': {},
                    'members': [] if method is None else [{'kind': 'method', 'name': 'value',
                        'descriptor': '()V', 'access': method, 'annotations': {}}]}
        signature = ('value', '()V')
        for child, origin, valid in (('game/Child', 'game', True), ('other/Child', 'game', False),
                                     ('game/Child', 'candidate', False)):
            with self.subTest(child=child, origin=origin):
                nodes = {'game/Target': node('game/Target', access=0x401),
                         child: node(child, 'game/Target', method=1, origin=origin),
                         'app/Mixin': node('app/Mixin', access=0x401, method=0x400, origin='candidate')}
                candidates = {'app/Mixin': nodes['app/Mixin'], child: nodes[child]}
                if valid:
                    game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, nodes.get, 'fixture')
                else:
                    with self.assertRaisesRegex(ValueError, 'unproven concrete class-owned dispatch'):
                        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, nodes.get, 'fixture')
                    with patch.object(game_linkage, 'select_class_override',
                                      return_value=(child, nodes[child], nodes[child]['members'][0])):
                        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, nodes.get, 'fixture')
        # A later declaration can override the original package-private method
        # through an eligible public intermediate even if a nearer declaration
        # itself has package access in another runtime package.
        nodes = {'game/Target': node('game/Target', access=0x401, method=0x400),
                 'game/Public': node('game/Public', 'game/Target', access=0x401, method=0x401),
                 'game/Near': node('game/Near', 'game/Public', access=0x401, method=0x400),
                 'other/Child': node('other/Child', 'game/Near', method=1)}
        selected = game_linkage.select_class_override('other/Child', 'game/Target', signature, nodes.get)
        self.assertEqual(selected[0], 'other/Child')
        del nodes['game/Public']
        nodes['game/Near']['super'] = 'game/Target'
        self.assertEqual(game_linkage.select_class_override(
            'other/Child', 'game/Target', signature, nodes.get)[0], 'game/Near')

    def test_compiled_nonvirtual_helpers_do_not_mask_abstract_contribution(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        for access, candidate in (('public static', False), ('public static', True), ('private', False), ('public', False)):
            with self.subTest(access=access, candidate=candidate), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source, classes, stub = root/'src', root/'classes', root/'stub'
                sources = {
                    'game/Target.java': 'package game; public abstract class Target {}',
                    'game/Child.java': 'package game; public class Child extends Target { '
                        + access + ' void value() { System.out.println("child"); } }',
                    'app/Mixin.java': 'package app; public abstract class Mixin { public abstract void value(); }',
                }
                paths = []
                for name, text in sources.items():
                    path = source/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(classes), *paths], check=True, capture_output=True)
                mod = {name: jvm_linkage.parse((classes/(name + '.class')).read_bytes())
                       for name in ('app/Mixin',) + (('game/Child',) if candidate else ())}
                with ZipFile(root/'game.jar', 'w') as archive:
                    for name in ('game/Target',) + (() if candidate else ('game/Child',)):
                        archive.write(classes/(name + '.class'), name + '.class')
                with ZipFile(root/'game.jar') as archive:
                    args = (mod, {'app/Mixin': 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    if access == 'public':
                        game_linkage.verify_game_instructions(*args)
                    else:
                        with self.assertRaisesRegex(ValueError, 'unproven concrete class-owned dispatch.*from game/Child'):
                            game_linkage.verify_game_instructions(*args)
                        with patch.object(game_linkage, 'require_concrete_mixin_selection'):
                            game_linkage.verify_game_instructions(*args)
                        if not candidate:
                            with patch.object(game_linkage, 'game_descendants', return_value=[]):
                                game_linkage.verify_game_instructions(*args)
                target, runner = source/'game/Target.java', source/'game/Runner.java'
                target.write_text('package game; public abstract class Target { public void value() {} }', encoding='utf-8')
                runner.write_text('package game; public class Runner { public static void main(String[] a) { '
                                  'Target target = new Child(); target.value(); } }', encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-cp', str(classes), '-d', str(stub), str(target), str(runner)],
                               check=True, capture_output=True)
                target.write_text('package game; public abstract class Target { public abstract void value(); }', encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-d', str(stub), str(target)], check=True, capture_output=True)
                run = subprocess.run([java, '-Xverify:all', '-cp', str(stub) + os.pathsep + str(classes), 'game.Runner'],
                                     capture_output=True, text=True)
                if access == 'public':
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual(run.stdout.strip(), 'child')
                else:
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn('AbstractMethodError', run.stderr)

    def test_compiled_access_preserves_package_and_intermediate_callers(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        cases = (('package_cross', ''), ('package_cross', 'protected'), ('package_cross', 'public'),
                 ('package_same', ''), ('protected_middle', 'protected'), ('protected_middle', 'public'))
        for kind, access in cases:
            with self.subTest(kind=kind, access=access), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                package = 'base' if kind == 'package_cross' else 'game'
                intermediate = kind == 'protected_middle'
                parent = 'outside.Middle' if intermediate else package + '.Base'
                caller = 'outside/Middle' if intermediate else package + '/Caller'
                sources = {
                    package + '/Base.java': 'package ' + package + '; public class Base { '
                        + ('protected ' if intermediate else '') + 'void value() { System.out.println("base"); } }',
                    'game/Target.java': 'package game; public class Target extends ' + parent + ' {}',
                    'app/Mixin.java': 'package app; public class Mixin { ' + access + ' void value() {} }',
                    'runner/Runner.java': 'package runner; public class Runner { public static void main(String[] a) { '
                        + caller.replace('/', '.') + '.call(new game.Target()); } }',
                }
                sources[caller + '.java'] = ('package ' + ('outside' if intermediate else package) + '; public class '
                    + ('Middle extends game.Base' if intermediate else 'Caller') + ' { '
                    'public static void call(game.Target target) { if (target.getClass() == game.Target.class) '
                    + ('target' if intermediate else '((' + package + '.Base)target)') + '.value(); } }')
                paths = []
                for name, text in sources.items():
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
                if not intermediate:
                    # The caller is legal by JVM package access although javac
                    # normally records Base as this inherited method's owner.
                    self.rewrite_methodref_owner(root/(caller + '.class'), package + '/Base', 'game/Target', 'value')
                original = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'runner.Runner'],
                                          capture_output=True, text=True)
                self.assertEqual(original.returncode, 0, original.stderr)
                self.assertEqual(original.stdout.strip(), 'base')
                mod = {'app/Mixin': jvm_linkage.parse((root/'app/Mixin.class').read_bytes())}
                with ZipFile(root/'game.jar', 'w') as archive:
                    for path in root.rglob('*.class'):
                        if path != root/'app/Mixin.class':
                            archive.write(path, path.relative_to(root).as_posix())
                unsafe = kind != 'package_same' and access != 'public'
                with ZipFile(root/'game.jar') as archive:
                    args = (mod, {'app/Mixin': 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    if unsafe:
                        with self.assertRaisesRegex(ValueError, 'reduced inherited method access'):
                            game_linkage.verify_game_instructions(*args)
                        with patch.object(game_linkage, 'require_preserved_method_access'):
                            game_linkage.verify_game_instructions(*args)
                    else:
                        game_linkage.verify_game_instructions(*args)
                target = root/'game/Target.java'
                target.write_text('package game; public class Target extends ' + parent + ' { '
                                  + access + ' void value() { System.out.println("mixin"); } }', encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(target)],
                               check=True, capture_output=True)
                changed = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'runner.Runner'],
                                         capture_output=True, text=True)
                if unsafe:
                    self.assertNotEqual(changed.returncode, 0)
                    self.assertIn('IllegalAccessError', changed.stderr)
                else:
                    self.assertEqual(changed.returncode, 0, changed.stderr)
                    self.assertEqual(changed.stdout.strip(), 'mixin')

    def test_compiled_bridge_ignores_private_and_static_descendant_helpers(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        for helper, candidate in (('private', False), ('private', True), ('public static', False),
                                  ('public', False), ('protected', False), ('', False), ('public native', False)):
            with self.subTest(helper=helper, candidate=candidate), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source, classes, transformed = root/'src', root/'classes', root/'transformed'
                sources = {
                    'game/Target.java': 'package game; public class Target {}',
                    'game/Child.java': 'package game; public class Child extends Target { '
                        + helper + ' Integer value() ' + (';' if 'native' in helper else '{ return 11; }') + ' }',
                    'app/Face.java': 'package app; public interface Face<T> { T value(); }',
                    'app/Mixin.java': 'package app; public class Mixin implements Face<Integer> { '
                        'public Integer value() { return 7; } }',
                }
                paths = []
                for name, text in sources.items():
                    path = source/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(classes), *paths],
                               check=True, capture_output=True)
                mod = {name: jvm_linkage.parse((classes/(name + '.class')).read_bytes())
                       for name in ('app/Mixin', 'app/Face') + (('game/Child',) if candidate else ())}
                bridge = next(m for m in mod['app/Mixin']['members'] if m['access'] & 0x0040)
                self.assertEqual((bridge['descriptor'], bridge['bridge_opcodes']),
                                 ('()Ljava/lang/Object;', [0x2a, 0xb6, 0xb0]))
                with ZipFile(root/'game.jar', 'w') as archive:
                    for name in ('game/Target',) + (() if candidate else ('game/Child',)):
                        archive.write(classes/(name + '.class'), name + '.class')
                with ZipFile(root/'game.jar') as archive:
                    args = (mod, {'app/Mixin': 'game/Target'}, archive, {}, {}, {}, 'fixture')
                    if 'native' in helper:
                        with self.assertRaisesRegex(ValueError, 'unproven concrete Mixin bridge destination.*from game/Child'):
                            game_linkage.verify_game_instructions(*args)
                    else:
                        game_linkage.verify_game_instructions(*args)
                        if helper in ('private', 'public static'):
                            def resolve_from_receiver(receiver, owner, destination, lookup):
                                resolved = jvm_linkage.resolve_member(receiver, 'method', *destination, lookup)
                                jvm_linkage.require(resolved and not resolved[2]['access'] & (0x0002 | 0x0008),
                                                    'old receiver-symbolic bridge rejection')
                            with patch.object(game_linkage, 'require_bridge_destination', side_effect=resolve_from_receiver):
                                with self.assertRaisesRegex(ValueError, 'old receiver-symbolic bridge rejection'):
                                    game_linkage.verify_game_instructions(*args)
                # Independently exercise the JVM selection with the original
                # Child bytes and a compiler-produced transformed target shape.
                # Actual Knot emission is covered by fabric_mixin_emission.py.
                target = source/'game/Target.java'
                target.write_text('package game; public class Target implements app.Face<Integer> { '
                                  'public Integer value() { return 7; } }', encoding='utf-8')
                runner = source/'app/Runner.java'
                runner.write_text('package app; public class Runner { public static void main(String[] a) { '
                                  'game.Target t = new game.Child(); if (a[0].equals("interface")) '
                                  'System.out.println(((Face<Integer>)t).value()); '
                                  'else if (a[0].equals("handle")) { java.util.function.Supplier<Integer> f=t::value; '
                                  'System.out.println(f.get()); } else System.out.println(t.value()); } }', encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-cp', str(classes), '-d', str(transformed),
                                str(target), str(runner)], check=True, capture_output=True)
                for mode in ('direct', 'interface', 'handle'):
                    run = subprocess.run([java, '-Xverify:all', '-cp', str(transformed) + os.pathsep + str(classes),
                                          'app.Runner', mode], capture_output=True, text=True)
                    if 'native' in helper:
                        self.assertNotEqual(run.returncode, 0)
                        self.assertIn('UnsatisfiedLinkError', run.stderr)
                    else:
                        self.assertEqual(run.returncode, 0, run.stderr)
                        self.assertEqual(run.stdout.strip(), '7' if helper in ('private', 'public static') else '11')

    def test_bridge_destination_resolves_owner_then_selects_virtual_override(self):
        def node(name, parent, members=()):
            return {'name': name, 'super': parent, 'interfaces': [], 'access': 1, 'members': list(members)}
        def method(access):
            return {'kind': 'method', 'name': 'value', 'descriptor': '()Ljava/lang/Integer;', 'access': access}
        target, middle, child = 'game/Target', 'game/Middle', 'game/Child'
        signature = ('value', '()Ljava/lang/Integer;')
        for access in (0x0002, 0x000a, 0x0009, 0x0001, 0x0004, 0, 0x0101, 0x0401):
            with self.subTest(access=access):
                nodes = {target: node(target, 'java/lang/Object', [method(1)]),
                         middle: node(middle, target, [method(access)]), child: node(child, middle)}
                if access & (0x0100 | 0x0400):
                    with self.assertRaisesRegex(ValueError, 'unproven concrete Mixin bridge destination'):
                        game_linkage.require_bridge_destination(child, target, signature, nodes.get)
                else:
                    game_linkage.require_bridge_destination(child, target, signature, nodes.get)
                if access & (0x0002 | 0x0008):
                    # Symbolic Child.value still names the helper, while the
                    # bridge's Target.value reference selects the target method.
                    self.assertEqual(jvm_linkage.resolve_member(child, 'method', *signature, nodes.get)[0], middle)
        # A private helper cannot hide an actually abstract override farther up.
        nodes = {target: node(target, 'java/lang/Object', [method(1)]),
                 middle: node(middle, target, [method(0x0401)]), child: node(child, middle, [method(2)])}
        with self.assertRaisesRegex(ValueError, 'unproven concrete Mixin bridge destination'):
            game_linkage.require_bridge_destination(child, target, signature, nodes.get)

    def test_protected_access_checks_intermediate_subclass_packages(self):
        def node(name, parent):
            return {'name': name, 'super': parent, 'interfaces': [], 'access': 1, 'members': [], 'origin': 'game'}
        signature = ('value', '()V')
        for middle in ('base/Middle', 'outside/Middle'):
            nodes = {'base/Target': node('base/Target', middle),
                     middle: node(middle, 'base/Base'), 'base/Base': node('base/Base', 'java/lang/Object')}
            for access in (1, 4):
                with self.subTest(middle=middle, access=access):
                    args = (4, access, 'base/Base', 'base/Target', signature, nodes.get)
                    if middle.startswith('outside/') and access == 4:
                        with self.assertRaisesRegex(ValueError, 'reduced inherited method access'):
                            game_linkage.require_preserved_method_access(*args)
                    else:
                        game_linkage.require_preserved_method_access(*args)
        for old, new, access, valid in (('base/Base', 'other/Target', 0, False),
                                      ('base/Base', 'other/Target', 4, False),
                                      ('base/Base', 'other/Target', 1, True),
                                      ('base/Base', 'base/Target', 0, True)):
            with self.subTest(old=old, new=new, access=access):
                nodes = {old: node(old, 'java/lang/Object'), new: node(new, old)}
                args = (0, access, old, new, signature, nodes.get)
                if valid:
                    game_linkage.require_preserved_method_access(*args)
                else:
                    with self.assertRaisesRegex(ValueError, 'reduced inherited method access'):
                        game_linkage.require_preserved_method_access(*args)

    def test_nonvirtual_descendant_helpers_do_not_hide_abstract_contribution(self):
        signature = ('value', '()V')
        def node(name, parent, access, member_access):
            return {'name': name, 'super': parent, 'interfaces': [], 'access': access,
                    'members': [{'kind': 'method', 'name': 'value', 'descriptor': '()V', 'access': member_access}]}
        for helper in (0x0009, 0x0002, 0x0001):
            with self.subTest(helper=helper):
                nodes = {'game/Target': node('game/Target', 'java/lang/Object', 0x0401, 0x0401),
                         'game/Child': node('game/Child', 'game/Target', 1, helper)}
                raw = {**nodes, 'game/Target': dict(nodes['game/Target'], members=[])}
                changes = {'game/Target': (set(), {signature}, set(), {})}
                args = ('game/Child', changes, nodes.get, raw.get)
                if helper & (0x0002 | 0x0008):
                    with self.assertRaisesRegex(ValueError, 'unproven concrete class-owned dispatch'):
                        game_linkage.validate_transformed_descendant_defaults(*args)
                else:
                    game_linkage.validate_transformed_descendant_defaults(*args)

    def test_public_contribution_preserves_private_ancestor_binding(self):
        signature = ('value', '()V')
        def node(name, parent, members=()):
            return {'name': name, 'super': parent, 'interfaces': [], 'access': 1, 'members': list(members)}
        member = {'kind': 'method', 'name': 'value', 'descriptor': '()V', 'access': 1}
        raw = {'game/Base': node('game/Base', 'java/lang/Object', [dict(member, access=2)]),
               'game/Target': node('game/Target', 'game/Base')}
        merged = {**raw, 'game/Target': dict(raw['game/Target'], members=[member])}
        changes = {'game/Target': (set(), {signature}, set(), {})}
        with self.assertRaisesRegex(ValueError, 'changed symbolic dispatch from private ancestor method'):
            game_linkage.validate_transformed_descendant_defaults('game/Target', changes, merged.get, raw.get)
        # A fresh public helper has no private binding to redirect.
        raw['game/Base'] = dict(raw['game/Base'], members=[])
        merged['game/Base'] = raw['game/Base']
        game_linkage.validate_transformed_descendant_defaults('game/Target', changes, merged.get, raw.get)

    def test_contribution_dispatch_object_platform_and_abstract_target(self):
        def member(name, desc, access):
            return {'kind': 'method', 'name': name, 'descriptor': desc, 'access': access}
        def node(name, access, parents=(), members=(), parent='java/lang/Object'):
            return {'name': name, 'access': access, 'interfaces': list(parents),
                    'members': list(members), 'super': parent}
        target, face, parent = 'game/Target', 'game/Face', 'game/Parent'
        methods = [member('equals', '(Ljava/lang/Object;)Z', 0x0401),
                   member('hashCode', '()I', 0x0401), member('toString', '()Ljava/lang/String;', 0x0401)]
        nodes = {target: node(target, 1, [face]), face: node(face, 0x0601, members=methods)}
        mixin = {'interfaces': [face]}
        game_linkage.validate_contributed_defaults('Mixin', mixin, target, nodes.get)
        nodes[target]['members'] = [member('toString', '()Ljava/lang/String;', 4)]
        with self.assertRaisesRegex(ValueError, 'unproven public contributed interface'):
            game_linkage.validate_contributed_defaults('Mixin', mixin, target, nodes.get)
        nodes[target]['members'] = []
        nodes[target]['super'] = 'java/lang/RuntimeException'
        with self.assertRaisesRegex(ValueError, 'unresolved platform superclass'):
            game_linkage.validate_contributed_defaults('Mixin', mixin, target, nodes.get)
        nodes[target]['super'] = 'java/lang/Object'
        nodes[face] = node(face, 0x0601, ['java/lang/Runnable'])
        self.assertEqual(game_linkage.interface_signatures([face], nodes.get, False), set())
        with self.assertRaisesRegex(ValueError, 'unresolved contributed platform superinterface'):
            game_linkage.validate_contributed_defaults('Mixin', mixin, target, nodes.get)
        nodes[target]['access'] = 0x0401
        nodes[parent] = node(parent, 0x0601, members=[member('run', '()V', 1)])
        nodes[face] = node(face, 0x0601, [parent], [member('run', '()V', 0x0401)])
        with self.assertRaisesRegex(ValueError, 'unproven concrete contributed interface'):
            game_linkage.validate_contributed_defaults('Mixin', mixin, target, nodes.get)
        nodes[target]['members'] = [member('run', '()V', 1)]
        game_linkage.validate_contributed_defaults('Mixin', mixin, target, nodes.get)

    def test_mapped_game_archive_checks_only_affected_dispatch(self):
        javac = java_toolchain.which('javac')
        if not javac:
            self.skipTest('JDK is required')
        # No custom lookup: raw game entries are mapped by the production
        # resolver and ancestry index. Negative cases must reach the child.
        for variant in ('marker', 'marker_default', 'concrete_addition', 'repeat', 'repeat_reabstract',
                        'abstract_method_only', 'abstract_method_reabstract', 'private_method_only',
                        'protected_child', 'method_only', 'abstract_target_default', 'jdk_method_only',
                        'jdk_public_helper', 'missing_public_helper', 'missing_protected_helper'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                repeat = variant in ('repeat', 'repeat_reabstract')
                method_redeclaration = variant.startswith('abstract_method_') or variant == 'private_method_only'
                existing_abstract = variant in ('repeat', 'abstract_method_only', 'private_method_only')
                abstract_target = repeat or method_redeclaration or variant == 'abstract_target_default'
                jdk = variant.startswith('jdk_')
                missing = variant.startswith('missing_')
                target = 'net/minecraft/class_100'
                child = 'net/minecraft/class_101'
                existing = 'net/minecraft/class_102'
                sources = {
                    'raw/Existing.java': 'package raw; public interface Existing { '
                        + ('void value();' if existing_abstract else 'default void value() {}') + ' }',
                    'raw/Target.java': 'package raw; public ' + ('abstract ' if abstract_target else '')
                        + 'class Target ' + ('implements Existing ' if repeat or method_redeclaration else '') + '{ '
                        + ('public void run() {}' if variant == 'concrete_addition' else '') + ' }',
                    'raw/Child.java': 'package raw; public class Child extends Target '
                        + ('implements java.io.Serializable ' if variant == 'marker_default' else
                           'implements java.util.Iterator<Object> ' if jdk else
                           'implements external.Face ' if missing else
                           'implements Existing, java.io.Serializable ' if variant in ('marker', 'concrete_addition', 'method_only')
                           else '') + '{ '
                        + ('public boolean hasNext() { return false; } public Object next() { return null; }' if jdk else
                           'public void value() {}' if existing_abstract else
                           'protected void run() {}' if variant in ('protected_child', 'abstract_target_default') else '')
                        + ' }',
                    'app/Face.java': 'package app; public interface Face { '
                        + ('default void run() {}' if variant in ('marker_default', 'protected_child', 'abstract_target_default') else
                           'void run();' if variant == 'concrete_addition' else '') + ' }',
                    'app/Mixin.java': 'package app; public abstract class Mixin '
                        + ('implements raw.Existing ' if repeat else
                           '' if variant == 'method_only' or method_redeclaration or jdk or missing else 'implements Face ')
                        + '{ ' + ('protected void method_1234() {}' if variant == 'method_only' else
                                  'private void method_1234() {}' if variant == 'private_method_only' else
                                  'public abstract void method_1234();' if variant == 'repeat_reabstract' or method_redeclaration else
                                  'protected void remove() {}' if variant == 'jdk_method_only' else
                                  'public void helper() {}' if variant in ('jdk_public_helper', 'missing_public_helper') else
                                  'protected void helper() {}' if variant == 'missing_protected_helper' else '') + ' }',
                }
                if missing:
                    sources['external/Face.java'] = 'package external; public interface Face {}'
                paths = []
                for name, source in sources.items():
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
                forward = {'raw/Target': target, 'raw/Child': child, 'raw/Existing': existing}
                reverse = {v: k for k, v in forward.items()}
                mod = {name: jvm_linkage.parse((root/(name + '.class')).read_bytes())
                       for name in ('app/Mixin', 'app/Face')}
                if repeat:
                    # The packaged Mixin references the mapped game interface.
                    mod['app/Mixin']['interfaces'] = [existing]
                with ZipFile(root/'game.jar', 'w') as game:
                    for name in forward:
                        game.write(root/(name + '.class'), name + '.class')
                with ZipFile(root/'game.jar') as game:
                    mapped = {('method', existing, 'method_1234', '()V'): 'value'}
                    if existing_abstract:
                        mapped[('method', child, 'method_1234', '()V')] = 'value'
                    lookup = game_linkage.make_class_lookup(mod, game, forward, reverse, mapped, 'fixture')
                    self.assertIn('method_1234', [m['name'] for m in lookup(existing)['members']])
                    if existing_abstract:
                        self.assertIn('method_1234', [m['name'] for m in lookup(child)['members']])
                    with patch.object(jvm_linkage, 'parse', wraps=jvm_linkage.parse) as parse:
                        self.assertEqual(set(game_linkage.game_descendants(game, forward, {target}, lookup)),
                                         {target, child})
                        first = parse.call_count
                        self.assertEqual(first, 3)
                        self.assertEqual(set(game_linkage.game_descendants(game, forward, {target}, lookup)),
                                         {target, child})
                        self.assertEqual(parse.call_count, first)
                    args = (mod, {'app/Mixin': target}, game, forward, reverse, mapped, 'fixture')
                    if variant in ('protected_child', 'method_only', 'abstract_target_default'):
                        method = 'method_1234' if variant == 'method_only' else 'run'
                        with self.assertRaisesRegex(ValueError,
                                'unproven public contributed interface implementation: ' + method + '.* from ' + child):
                            game_linkage.verify_game_instructions(*args)
                    elif variant == 'private_method_only':
                        with self.assertRaisesRegex(ValueError,
                                'unproven symbolic dispatch with contributed private method: method_1234.* from app/Mixin'):
                            game_linkage.verify_game_instructions(*args)
                    elif variant in ('repeat_reabstract', 'abstract_method_reabstract'):
                        with self.assertRaisesRegex(ValueError,
                                'unproven concrete contributed interface implementation: method_1234.* from app/Mixin'):
                            game_linkage.verify_game_instructions(*args)
                    elif variant in ('jdk_method_only', 'missing_protected_helper'):
                        with self.assertRaisesRegex(ValueError,
                                'unproven changed method dispatch with opaque interface: .* from ' + child):
                            game_linkage.verify_game_instructions(*args)
                    else:
                        game_linkage.verify_game_instructions(*args)
                    if variant == 'abstract_method_only':
                        # Negative mapping control: first prove the complete
                        # mapping above, then remove only the child's override.
                        # This intentionally invalid mapped view is not a JVM
                        # transformation regression or a valid raw baseline.
                        incomplete = dict(mapped)
                        del incomplete[('method', child, 'method_1234', '()V')]
                        with self.assertRaisesRegex(ValueError,
                                'unproven concrete contributed interface implementation: method_1234.* from ' + child):
                            game_linkage.verify_game_instructions(
                                mod, {'app/Mixin': target}, game, forward, reverse, incomplete, 'fixture')

    def rewrite_methodref_owner(self, path, old_owner, new_owner, method):
        """Change one Methodref owner, keeping all caller bytecode unchanged."""
        raw = bytearray(path.read_bytes())
        reader = jvm_linkage.Reader(raw)
        reader.read(8)
        count = reader.u2()
        entries = {}
        index = 1
        while index < count:
            offset = reader.buf.tell()
            tag = reader.u1()
            if tag == 1:
                value = jvm_linkage.decode_modified_utf8(reader.read(reader.u2()))
            elif tag in (7, 8, 16, 19, 20):
                value = reader.u2()
            elif tag in (9, 10, 11, 12, 17, 18):
                value = (reader.u2(), reader.u2())
            else:
                value = reader.read({3: 4, 4: 4, 5: 8, 6: 8, 15: 3}[tag])
            entries[index] = (tag, value, offset)
            index += 2 if tag in (5, 6) else 1

        def class_name(index):
            return entries[entries[index][1]][1]

        new_index = next(i for i, (tag, _, _) in entries.items()
                         if tag == 7 and class_name(i) == new_owner)
        matches = [offset for tag, value, offset in entries.values()
                   if tag == 10 and class_name(value[0]) == old_owner
                   and entries[entries[value[1]][1][0]][1] == method]
        self.assertEqual(len(matches), 1)
        struct.pack_into('>H', raw, matches[0] + 1, new_index)
        path.write_bytes(raw)
        node = jvm_linkage.parse(raw)
        self.assertTrue(any(u['owner'] == new_owner and u['name'] == method
                            and u['operation'] == 'invokevirtual' for u in node['uses']))
        return node

    def test_private_symbolic_access_and_direct_defaults(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        for variant in ('existing_public', 'existing_private', 'candidate_default',
                        'untargeted_game_default', 'new_game_default'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                existing = variant.startswith('existing_')
                game_default = variant == 'new_game_default'
                sources = {
                    'game/Face.java': 'package game; public interface Face { '
                        + ('void value();' if existing else 'default void value() { System.out.println("default"); }')
                        + ' }',
                    'game/Base.java': 'package game; public class Base { '
                        + ('private void value() {}' if variant == 'existing_private' else '') + ' }',
                    'game/Target.java': 'package game; public abstract class Target extends Base '
                        + ('implements Face ' if existing else '') + '{}',
                    'app/Mixin.java': 'package app; public abstract class Mixin { private void value() {} }',
                    'app/Child.java': 'package app; public final class Child extends game.Target '
                        + ('implements game.Face ' if not existing and not game_default else '') + '{ '
                        + ('public void value() { System.out.println("child"); }' if existing else '') + ' }',
                    'app/InterfaceRunner.java': 'package app; public class InterfaceRunner { public static void main(String[] args) { '
                        + ('((game.Face)(Object)new Child()).value();' if game_default else
                           '((game.Face)new Child()).value();') + ' } }',
                }
                if variant in ('existing_public', 'candidate_default', 'untargeted_game_default'):
                    sources['app/ClassRunner.java'] = 'package app; public class ClassRunner { public static void main(String[] args) { ' + (
                        'game.Target child = new Child(); child.value();' if existing else
                        'Child child = new Child(); child.value();') + ' } }'
                if game_default:
                    sources['app/ChildMixin.java'] = 'package app; public abstract class ChildMixin implements game.Face {}'
                paths = []
                for name, source in sources.items():
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
                def run(name):
                    return subprocess.run([java, '-Xverify:all', '-cp', str(root), name],
                                          capture_output=True, text=True)
                expected = 'child' if existing else 'default'
                if not game_default:
                    baseline = run('app.InterfaceRunner')
                    self.assertEqual(baseline.returncode, 0, baseline.stderr)
                    self.assertEqual(baseline.stdout.strip(), expected)
                if variant in ('existing_public', 'candidate_default', 'untargeted_game_default'):
                    baseline = run('app.ClassRunner')
                    self.assertEqual(baseline.returncode, 0, baseline.stderr)
                    self.assertEqual(baseline.stdout.strip(), expected)
                mod_names = ['app/Mixin']
                if variant == 'candidate_default':
                    mod_names.extend(('app/Child', 'app/InterfaceRunner', 'game/Face'))
                if game_default:
                    mod_names.append('app/ChildMixin')
                mod = {name: jvm_linkage.parse((root/(name + '.class')).read_bytes()) for name in mod_names}
                targets = {'app/Mixin': 'game/Target'}
                if game_default:
                    targets['app/ChildMixin'] = 'app/Child'
                with ZipFile(root/'game.jar', 'w') as game:
                    for name in ('game/Face', 'game/Base', 'game/Target', 'app/Child'):
                        if name not in mod:
                            game.write(root/(name + '.class'), name + '.class')
                with ZipFile(root/'game.jar') as game:
                    if variant == 'untargeted_game_default':
                        # Natural integration control: the target has no
                        # original binding; only the untargeted archived child
                        # has one via its directly implemented default.
                        raw_lookup = game_linkage.make_class_lookup(mod, game, {}, {}, {}, 'fixture')
                        self.assertIsNone(game_linkage.resolve_symbolic_baseline(
                            'game/Target', 'value', '()V', raw_lookup))
                        self.assertEqual(game_linkage.resolve_symbolic_baseline(
                            'app/Child', 'value', '()V', raw_lookup)[0], 'game/Face')
                        game_linkage.validate_product_hierarchies(mod, targets, raw_lookup, 'fixture')
                    if existing or variant == 'untargeted_game_default':
                        receiver = 'app/Mixin' if existing else 'app/Child'
                        with self.assertRaisesRegex(ValueError,
                                'unproven symbolic dispatch with contributed private method: value.* from ' + receiver):
                            game_linkage.verify_game_instructions(mod, targets, game, {}, {}, {}, 'fixture')
                    else:
                        game_linkage.verify_game_instructions(mod, targets, game, {}, {}, {}, 'fixture')
                    if variant == 'candidate_default':
                        runner = jvm_linkage.parse((root/'app/ClassRunner.class').read_bytes())
                        self.assertTrue(any(use['owner'] == 'app/Child' and use['name'] == 'value'
                                            and use['operation'] == 'invokevirtual' for use in runner['uses']))
                        with self.assertRaisesRegex(ValueError, 'inaccessible private member: .* from app/ClassRunner'):
                            game_linkage.verify_game_instructions({**mod, 'app/ClassRunner': runner},
                                                                  targets, game, {}, {}, {}, 'fixture')
                # Compile a legal placeholder, then rename only its UTF-8
                # member name to model a private merge javac would not allow.
                target_source = root/'game/Target.java'
                target_source.write_text('package game; public abstract class Target extends Base '
                    + ('implements Face ' if existing else '') + '{ private void ownxx() {} }', encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(target_source)],
                               check=True, capture_output=True)
                target_path = root/'game/Target.class'
                raw = target_path.read_bytes()
                self.assertEqual(raw.count(b'\x00\x05ownxx'), 1)
                target_path.write_bytes(raw.replace(b'\x00\x05ownxx', b'\x00\x05value', 1))
                if game_default:
                    child_source = root/'app/Child.java'
                    child_source.write_text('package app; public final class Child extends game.Target implements game.Face {}',
                                            encoding='utf-8')
                    subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(child_source)],
                                   check=True, capture_output=True)
                result = run('app.InterfaceRunner')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)
                if variant in ('existing_public', 'candidate_default', 'untargeted_game_default'):
                    result = run('app.ClassRunner')
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('IllegalAccessError', result.stderr)

    def test_private_baseline_declaring_class_and_nestmate_calls(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        # Java 11+ emits invokevirtual for private methods. Retarget the
        # constant-pool owner to the subclass; javac normally names Base.
        for nest, access in ((False, 'private'), (True, 'private'), (False, 'public'), (True, 'public')):
            with self.subTest(nest=nest, access=access), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                call = ('public static void call(Target t) { '
                        'if (t.getClass() == Target.class) ((Base)t).value(); }')
                sources = {
                    'game/Base.java': 'package game; public class Base { '
                        'private void value() { System.out.println("base"); } '
                        + ('public static class Nest { ' + call + ' }' if nest else call) + ' }',
                    'game/Face.java': 'package game; public interface Face { '
                        'default void value() { System.out.println("default"); } }',
                    'game/Target.java': 'package game; public class Target extends Base implements Face {}',
                    'app/Mixin.java': 'package app; public class Mixin { ' + access + ' void value() {} }',
                    'app/Runner.java': 'package app; public class Runner { public static void main(String[] a) { '
                        + ('game.Base.Nest.call' if nest else 'game.Base.call') + '(new game.Target()); } }',
                    'app/InterfaceRunner.java': 'package app; public class InterfaceRunner { public static void main(String[] a) { '
                        '((game.Face)new game.Target()).value(); } }',
                }
                paths = []
                for name, source in sources.items():
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '11', '-d', str(root), *paths], check=True, capture_output=True)
                caller = 'game/Base$Nest' if nest else 'game/Base'
                node = self.rewrite_methodref_owner(root/(caller + '.class'), 'game/Base', 'game/Target', 'value')
                base = jvm_linkage.parse((root/'game/Base.class').read_bytes())
                self.assertEqual(bool(base['nest_members']), nest)
                self.assertEqual(bool(node['nest_host']), nest)
                def run(name):
                    return subprocess.run([java, '-Xverify:all', '-cp', str(root), name],
                                          capture_output=True, text=True)
                self.assertEqual(run('app.Runner').stdout.strip(), 'base')
                self.assertEqual(run('app.InterfaceRunner').stdout.strip(), 'default')
                mod = {'app/Mixin': jvm_linkage.parse((root/'app/Mixin.class').read_bytes())}
                with ZipFile(root/'game.jar', 'w') as game:
                    for name in ('game/Base', 'game/Face', 'game/Target') + (('game/Base$Nest',) if nest else ()):
                        game.write(root/(name + '.class'), name + '.class')
                with ZipFile(root/'game.jar') as game:
                    message = ('unproven symbolic dispatch with contributed private method' if access == 'private' else
                               'changed symbolic dispatch from private ancestor method')
                    with self.assertRaisesRegex(ValueError, message + ': value.* from app/Mixin'):
                        game_linkage.verify_game_instructions(mod, {'app/Mixin': 'game/Target'},
                                                              game, {}, {}, {}, 'fixture')
                path = root/'game/Target.java'
                path.write_text('package game; public class Target extends Base implements Face { '
                                + access + ' void ownxx() { System.out.println("mixin"); } }', encoding='utf-8')
                subprocess.run([javac, '--release', '11', '-cp', str(root), '-d', str(root), str(path)],
                               check=True, capture_output=True)
                target = root/'game/Target.class'
                raw = target.read_bytes()
                self.assertEqual(raw.count(b'\x00\x05ownxx'), 1)
                target.write_bytes(raw.replace(b'\x00\x05ownxx', b'\x00\x05value', 1))
                result = run('app.Runner')
                if access == 'private':
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('IllegalAccessError', result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), 'mixin')
                result = run('app.InterfaceRunner')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), 'default' if access == 'private' else 'mixin')

    def test_private_object_method_shadow_and_opaque_baseline(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'game/Target.java': 'package game; public class Target {}',
                'app/Face.java': 'package app; public interface Face { String ownxxxxx(); }',
                'app/Mixin.java': 'package app; public class Mixin { private String ownxxxxx() { return "helper"; } }',
                'app/Runner.java': 'package app; public class Runner { public static void main(String[] a) { '
                    'System.out.println(new game.Target().toString()); } }',
                'app/InterfaceRunner.java': 'package app; public class InterfaceRunner { public static void main(String[] a) { '
                    'System.out.println(((Face)(Object)new game.Target()).ownxxxxx()); } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            self.rewrite_methodref_owner(root/'app/Runner.class', 'java/lang/Object', 'game/Target', 'toString')
            def run(name):
                return subprocess.run([java, '-Xverify:all', '-cp', str(root), name],
                                      capture_output=True, text=True)
            baseline = run('app.Runner')
            self.assertEqual(baseline.returncode, 0, baseline.stderr)
            self.assertTrue(baseline.stdout.startswith('game.Target@'))
            for name in ('app/Face', 'app/Mixin', 'app/InterfaceRunner'):
                path = root/(name + '.class')
                raw = path.read_bytes()
                self.assertEqual(raw.count(b'\x00\x08ownxxxxx'), 1)
                path.write_bytes(raw.replace(b'\x00\x08ownxxxxx', b'\x00\x08toString', 1))
            mod = {name: jvm_linkage.parse((root/(name + '.class')).read_bytes())
                   for name in ('app/Face', 'app/Mixin')}
            mod['app/Mixin']['interfaces'] = ['app/Face']
            target = 'game/Target'
            with ZipFile(root/'game.jar', 'w') as game:
                game.write(root/(target + '.class'), target + '.class')
            with ZipFile(root/'game.jar') as game:
                lookup = game_linkage.make_class_lookup(mod, game, {}, {}, {}, 'fixture')
                original = game_linkage.resolve_symbolic_baseline(target, 'toString', '()Ljava/lang/String;', lookup)
                self.assertEqual(original[0], 'java/lang/Object')
                with self.assertRaisesRegex(ValueError,
                        'unproven symbolic dispatch with contributed private method: toString.* from app/Mixin'):
                    game_linkage.verify_game_instructions(mod, {'app/Mixin': target},
                                                          game, {}, {}, {}, 'fixture')
                # Unknown platform ancestry must not masquerade as absence.
                for parent, interfaces in (('java/lang/RuntimeException', []),
                                           ('java/lang/Object', ['java/util/Iterator'])):
                    node = dict(lookup(target), super=parent, interfaces=interfaces)
                    with self.assertRaisesRegex(ValueError, 'unproven symbolic baseline class: java/'):
                        game_linkage.resolve_symbolic_baseline(target, 'remove', '()V',
                            lambda name: node if name == target else None)
            source = root/'game/Target.java'
            source.write_text('package game; public class Target implements app.Face { '
                              'private String ownxxxxx() { return "helper"; } }', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(source)],
                           check=True, capture_output=True)
            path = root/'game/Target.class'
            raw = path.read_bytes()
            self.assertEqual(raw.count(b'\x00\x08ownxxxxx'), 1)
            path.write_bytes(raw.replace(b'\x00\x08ownxxxxx', b'\x00\x08toString', 1))
            result = run('app.Runner')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('IllegalAccessError', result.stderr)
            interface = jvm_linkage.parse((root/'app/InterfaceRunner.class').read_bytes())
            self.assertTrue(any(u['operation'] == 'invokeinterface' and u['owner'] == 'app/Face'
                                and u['name'] == 'toString' for u in interface['uses']))
            result = run('app.InterfaceRunner')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.startswith('game.Target@'))

    def test_private_class_only_shadow_preserves_existing_game_bindings(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'game/Base.java': 'package game; public class Base { public void value() { System.out.println("base"); } }',
                'game/Target.java': 'package game; public class Target extends Base {}',
                'game/Child.java': 'package game; public final class Child extends Target {}',
                'game/Runner.java': 'package game; public class Runner { public static void main(String[] args) { '
                    'Child c = new Child(); if (args.length == 0) c.value(); else { Runnable r = c::value; r.run(); } } }',
                'app/Mixin.java': 'package app; public class Mixin { private void value() {} }',
                'app/UniqueMixin.java': 'package app; public class UniqueMixin { private void freshHelper() {} }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            # javac names Base for the method reference. Point its Methodref
            # to Child so both the direct call and the handle exercise the
            # affected class-owned resolution; no interface is involved.
            runner_path = root/'game/Runner.class'
            node = self.rewrite_methodref_owner(runner_path, 'game/Base', 'game/Child', 'value')
            self.assertTrue(any(u['source_kind'] == 'method_handle' and u['owner'] == 'game/Child'
                                and u['name'] == 'value' and u['operation'] == 'invokevirtual'
                                for u in node['uses']))
            runtime = [java, '-Xverify:all', '-cp', str(root), 'game.Runner']
            for args in ([], ['handle']):
                self.assertEqual(subprocess.run(runtime + args, check=True, capture_output=True,
                                                text=True).stdout.strip(), 'base')
            target = 'game/Target'
            with ZipFile(root/'game.jar', 'w') as game:
                for name in ('game/Base', target, 'game/Child', 'game/Runner'):
                    game.write(root/(name + '.class'), name + '.class')
            with ZipFile(root/'game.jar') as game:
                for name in ('app/UniqueMixin', 'app/Mixin'):
                    mod = {name: jvm_linkage.parse((root/(name + '.class')).read_bytes())}
                    if name == 'app/UniqueMixin':
                        game_linkage.verify_game_instructions(mod, {name: target}, game, {}, {}, {}, 'fixture')
                    else:
                        with self.assertRaisesRegex(ValueError,
                                'unproven symbolic dispatch with contributed private method: value.* from app/Mixin'):
                            game_linkage.verify_game_instructions(mod, {name: target}, game, {}, {}, {}, 'fixture')
                        # This pure class chain necessarily loses a binding at
                        # Target as well as Child. Isolate the archive pass
                        # without changing production behavior or pretending
                        # the unsafe target is a valid transformation.
                        check_dispatch = game_linkage.validate_transformed_descendant_defaults

                        def isolate_archive(receiver, *args, **kwargs):
                            if receiver == target:
                                return  # independently rejected just above
                            return check_dispatch(receiver, *args, **kwargs)

                        with patch.object(game_linkage, 'validate_transformed_descendant_defaults',
                                          side_effect=isolate_archive) as dispatch:
                            with self.assertRaisesRegex(ValueError,
                                    'unproven symbolic dispatch with contributed private method: value.* from game/Child'):
                                game_linkage.verify_game_instructions(mod, {name: target}, game, {}, {}, {}, 'fixture')
                            self.assertTrue(any(call.args[0] == 'game/Child' for call in dispatch.call_args_list))
                            # Mutation control: removing the archive scan
                            # removes this isolated rejection, proving that
                            # target validation alone cannot satisfy the test.
                            with patch.object(game_linkage, 'game_descendants', return_value=[]):
                                game_linkage.verify_game_instructions(mod, {name: target}, game, {}, {}, {}, 'fixture')
            source = root/'game/Target.java'
            source.write_text('package game; public class Target extends Base { private void ownxx() {} }',
                              encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(source)],
                           check=True, capture_output=True)
            path = root/(target + '.class')
            raw = path.read_bytes()
            self.assertEqual(raw.count(b'\x00\x05ownxx'), 1)
            path.write_bytes(raw.replace(b'\x00\x05ownxx', b'\x00\x05value', 1))
            for args in ([], ['handle']):
                result = subprocess.run(runtime + args, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('IllegalAccessError', result.stderr)

    def test_accessible_merged_private_helper_must_not_redirect_candidate_call(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        for handle in (False, True):
            with self.subTest(handle=handle), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                sources = {
                    'game/Target.java': 'package game; public class Target {}',
                    'game/Mixinn.java': 'package game; public class Mixinn { '
                        'private void value() { System.out.println("helper"); } '
                        'public void call(app.Child c) { '
                        + ('Runnable r = c::value; r.run();' if handle else 'c.value();') + ' } }',
                    'app/Face.java': 'package app; public interface Face { default void value() { System.out.println("default"); } }',
                    'app/Child.java': 'package app; public final class Child extends game.Target implements Face '
                        + ('{ public void value() {} }' if handle else '{}'),
                    'app/Runner.java': 'package app; public class Runner { public static void main(String[] a) { '
                        'new game.Mixinn().call(new Child()); } }',
                }
                paths = []
                for name, source in sources.items():
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
                if handle:
                    # Compile a class-owned REF_invokeVirtual first, then
                    # remove the compile-time override before either proof.
                    # The valid baseline now resolves to the inherited default.
                    source = root/'app/Child.java'
                    source.write_text('package app; public final class Child extends game.Target implements Face {}',
                                      encoding='utf-8')
                    subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(source)],
                                   check=True, capture_output=True)
                runtime = [java, '-Xverify:all', '-cp', str(root), 'app.Runner']
                self.assertEqual(subprocess.run(runtime, check=True, capture_output=True, text=True).stdout.strip(),
                                 'default')
                mixin, target = 'game/Mixinn', 'game/Target'
                mod = {name: jvm_linkage.parse((root/(name + '.class')).read_bytes())
                       for name in (mixin, 'app/Face', 'app/Child')}
                self.assertTrue(any(u['owner'] == 'app/Child' and u['name'] == 'value'
                                    and u['operation'] == 'invokevirtual'
                                    and u['source_kind'] == ('method_handle' if handle else 'instruction')
                                    for u in mod[mixin]['uses']))
                with ZipFile(root/'game.jar', 'w') as game:
                    game.write(root/(target + '.class'), target + '.class')
                with ZipFile(root/'game.jar') as game:
                    with self.assertRaisesRegex(ValueError,
                            'changed symbolic dispatch to contributed private method: app/Child.value.* from game/Mixinn'):
                        game_linkage.verify_game_instructions(mod, {mixin: target}, game, {}, {}, {}, 'fixture')
                # Keep the actual Mixin method bytecode, changing only class identity.
                raw = (root/(mixin + '.class')).read_bytes()
                self.assertEqual(raw.count(b'\x00\x0bgame/Mixinn'), 1)
                (root/(target + '.class')).write_bytes(raw.replace(b'\x00\x0bgame/Mixinn', b'\x00\x0bgame/Target', 1))
                runner = root/'app/Runner.java'
                runner.write_text('package app; public class Runner { public static void main(String[] a) { '
                                  'new game.Target().call(new Child()); ((Face)new Child()).value(); } }',
                                  encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(runner)],
                               check=True, capture_output=True)
                self.assertEqual(subprocess.run(runtime, check=True, capture_output=True, text=True).stdout.splitlines(),
                                 ['helper', 'default'])

    def test_abstract_descendant_loses_default_dispatch(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        # Compile a valid baseline, preserve the existing leaf bytecode, then
        # replace only Target.class to model the merged abstract declaration.
        # Also exercise candidate intermediate classes and mapped game archives.
        for variant, candidate_mid in (('super_call', False), ('inherited', False),
                                       ('super_call', True), ('unchanged_abstract', False),
                                       ('concrete_only', False), ('synthetic_concrete_only', False)):
            with self.subTest(variant=variant, candidate_mid=candidate_mid), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                loses_default = variant != 'unchanged_abstract'
                concrete_only = variant in ('concrete_only', 'synthetic_concrete_only')
                mid_default = loses_default and not concrete_only
                method = 'value' if candidate_mid else 'method_1234'
                sources = {
                    'raw/Existing.java': 'package raw; public interface Existing { void value(); }',
                    'raw/Defaults.java': 'package raw; public interface Defaults extends Existing { '
                        'default void value() { System.out.println("default"); } }',
                    'raw/Target.java': 'package raw; public abstract class Target implements Existing {}',
                    'raw/Mid.java': 'package raw; public abstract class Mid extends Target '
                        + ('implements Defaults ' if mid_default else '') + '{}',
                    'raw/Child.java': 'package raw; public class Child extends Mid '
                        + ('implements Defaults ' if concrete_only else '') + '{ '
                        + ('public void value() { super.value(); }' if variant == 'super_call' else
                           'public void value() { System.out.println("child"); }' if not loses_default else '') + ' }',
                    'app/Mixin.java': 'package app; public abstract class Mixin { public abstract void ' + method + '(); }',
                    'app/Runner.java': 'package app; public class Runner { public static void main(String[] args) { '
                        'raw.Existing value = new raw.Child(); value.value(); } }',
                }
                paths = []
                for name, source in sources.items():
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
                runtime = [java, '-Xverify:all', '-cp', str(root), 'app.Runner']
                expected = 'default' if loses_default else 'child'
                self.assertEqual(subprocess.run(runtime, check=True, capture_output=True, text=True).stdout.strip(),
                                 expected)
                raw_names = ('raw/Target', 'raw/Mid', 'raw/Child', 'raw/Existing', 'raw/Defaults')
                forward = {} if candidate_mid else {
                    name: 'net/minecraft/class_' + str(100 + i) for i, name in enumerate(raw_names)}
                reverse = {v: k for k, v in forward.items()}
                target, mid, child, existing, defaults = [forward.get(name, name) for name in raw_names]
                mapped = {} if candidate_mid else {
                    ('method', owner, method, '()V'): 'value'
                    for owner in (existing, defaults, child)}
                mod_names = ('app/Mixin', 'raw/Mid') if candidate_mid else ('app/Mixin',)
                mod = {name: jvm_linkage.parse((root/(name + '.class')).read_bytes()) for name in mod_names}
                if variant == 'synthetic_concrete_only':
                    declaration = next(m for m in mod['app/Mixin']['members'] if m['name'] == method)
                    declaration['access'] |= 0x1000  # public synthetic abstract
                with ZipFile(root/'game.jar', 'w') as game:
                    for name in raw_names:
                        if name not in mod:
                            game.write(root/(name + '.class'), name + '.class')
                with ZipFile(root/'game.jar') as game:
                    lookup = game_linkage.make_class_lookup(mod, game, forward, reverse, mapped, 'fixture')
                    raw_target = game_linkage.validate_interface_dispatch(target, method, '()V', lookup)
                    raw_mid = game_linkage.validate_interface_dispatch(mid, method, '()V', lookup)
                    raw_child = game_linkage.validate_interface_dispatch(child, method, '()V', lookup)
                    self.assertTrue(raw_target[2]['access'] & 0x0400)
                    self.assertEqual(bool(raw_mid[2]['access'] & 0x0400), not mid_default)
                    self.assertFalse(raw_child[2]['access'] & 0x0400)
                    args = (mod, {'app/Mixin': target}, game, forward, reverse, mapped, 'fixture')
                    if loses_default:
                        receiver = child if concrete_only else mid
                        with self.assertRaisesRegex(ValueError,
                                'unproven concrete contributed interface implementation: ' + method + '.* from ' + receiver):
                            game_linkage.verify_game_instructions(*args)
                    else:
                        game_linkage.verify_game_instructions(*args)
                target_source = root/'raw/Target.java'
                target_source.write_text('package raw; public abstract class Target implements Existing { '
                                         'public abstract void value(); }', encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(target_source)],
                               check=True, capture_output=True)
                result = subprocess.run(runtime, capture_output=True, text=True)
                if loses_default:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('AbstractMethodError', result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), expected)

    def test_game_descendant_cache_isolated_by_platform_ancestry(self):
        javac = java_toolchain.which('javac')
        if not javac:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'game/Target.java': 'package game; public class Target {}',
                'game/Child.java': 'package game; public class Child extends external.Bridge {}',
                'external/Bridge.java': 'package external; public class Bridge extends game.Target {}',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths],
                           check=True, capture_output=True)
            bridge = root/'external/Bridge.class'
            first_bridge = jvm_linkage.parse(bridge.read_bytes(), include_code=False)
            (root/'external/Bridge.java').write_text(
                'package external; public class Bridge {}', encoding='utf-8')
            subprocess.run([javac, '--release', '8', '-d', str(root), str(root/'external/Bridge.java')],
                           check=True, capture_output=True)
            second_bridge = jvm_linkage.parse(bridge.read_bytes(), include_code=False)
            target, child = 'game/Target', 'game/Child'
            with ZipFile(root/'game.jar', 'w') as game:
                for name in (target, child):
                    game.write(root/(name + '.class'), name + '.class')
            with ZipFile(root/'game.jar') as game:
                # The production platform loop switches the library selection,
                # clears the class cache, and reuses the same lookup object.
                libraries = {'external/Bridge': first_bridge}
                lookup = game_linkage.make_class_lookup({}, game, {}, {}, {}, 'platform',
                    library_lookup=libraries.get)
                with patch.object(jvm_linkage, 'parse', wraps=jvm_linkage.parse) as parse:
                    for bridge_node, expected in ((first_bridge, {target, child}),
                                                  (second_bridge, {target}),
                                                  (first_bridge, {target, child})):
                        libraries['external/Bridge'] = bridge_node
                        lookup.cache_clear()
                        self.assertEqual(set(game_linkage.game_descendants(game, {}, {target}, lookup)),
                                         expected)
                        self.assertEqual(parse.call_count, 2)

    def test_contributed_dispatch_requires_public_concrete_implementation(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        for variant, valid, error in (
                ('private_direct', True, ''), ('private_child', False, 'AbstractMethodError'),
                ('game_private_child', False, 'AbstractMethodError'),
                ('game_abstract_child', False, 'AbstractMethodError'),
                ('protected', False, 'IllegalAccessError'),
                ('abstract', False, 'AbstractMethodError'), ('concrete', True, '')):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                reabstract = variant == 'game_abstract_child'
                abstract = variant in ('abstract', 'concrete') or reabstract
                game_child = variant.startswith('game_')
                target_modifier = 'abstract ' if reabstract else ''
                target_body = 'public void run() {}' if variant == 'concrete' else ''
                child_body = 'protected void run() {}' if variant == 'protected' else ''
                sources = {
                    'app/Face.java': 'package app; public interface Face '
                        + ('extends Parent ' if reabstract else '') + '{ '
                        + ('void run();' if abstract else 'default void run() {}') + ' }',
                    'app/Mixin.java': 'package app; public abstract class Mixin implements Face '
                        '{ public void call() { ((Face)this).run(); } }',
                    'com/mojang/math/Base.java': 'package com.mojang.math; public class Base { '
                        + ('' if reabstract else 'private void run() {}') + ' }',
                    'com/mojang/math/Target.java': 'package com.mojang.math; public ' + target_modifier
                        + 'class Target extends Base ' + ('implements app.Parent ' if reabstract else '')
                        + '{ ' + target_body + ' }',
                    'app/Child.java': 'package app; public class Child extends com.mojang.math.Target { '
                        + child_body + ' }',
                    'app/Runner.java': 'package app; public class Runner { public static void main(String[] args) '
                        '{ ((Face)(Object)new ' + ('com.mojang.math.Target' if variant == 'private_direct' else 'Child')
                        + '()).run(); } }',
                }
                if reabstract:
                    sources['app/Parent.java'] = 'package app; public interface Parent { default void run() {} }'
                paths = []
                for name, source in sources.items():
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
                target = 'com/mojang/math/Target'
                nodes = {}
                names = ['app/Face', 'app/Mixin', 'app/Child', target, 'com/mojang/math/Base']
                if reabstract:
                    names.append('app/Parent')
                for name in names:
                    is_candidate = name.startswith('app/') and name != 'app/Parent' and not (game_child and name == 'app/Child')
                    nodes[name] = dict(jvm_linkage.parse((root/(name + '.class')).read_bytes()),
                                       origin='candidate' if is_candidate else 'game')
                mod = {name: nodes[name] for name in ('app/Face', 'app/Mixin')}
                if variant != 'private_direct' and not game_child:
                    mod['app/Child'] = nodes['app/Child']
                with ZipFile(root/'empty.jar', 'w') as game:
                    if game_child:
                        game.write(root/'app/Child.class', 'app/Child.class')
                        game.write(root/(target + '.class'), target + '.class')
                        game.write(root/'com/mojang/math/Base.class', 'com/mojang/math/Base.class')
                        if reabstract:
                            game.write(root/'app/Parent.class', 'app/Parent.class')
                with ZipFile(root/'empty.jar') as game:
                    if valid:
                        game_linkage.verify_game_instructions(mod, {'app/Mixin': target},
                            game, {}, {}, {}, 'fixture', class_lookup=nodes.get)
                    else:
                        # Reabstracting the target intentionally fails before
                        # archive scanning; the private-child case must reach
                        # the archived child, not merely reject the target.
                        diagnostic = ('unproven concrete contributed interface implementation: .* from app/Mixin'
                                      if reabstract else
                                      'unproven inherited contributed interface implementation: .* from app/Child'
                                      if variant == 'game_private_child' else
                                      'unproven (public|concrete|inherited) contributed interface')
                        with self.assertRaisesRegex(ValueError, diagnostic):
                            game_linkage.verify_game_instructions(mod, {'app/Mixin': target},
                                game, {}, {}, {}, 'fixture', class_lookup=nodes.get)
                # Compile the transformed target separately, keeping the pre-existing child.
                source = root/(target + '.java')
                source.write_text('package com.mojang.math; public ' + target_modifier
                                  + 'class Target extends Base implements app.Face { '
                                  + ('public void run() {}' if abstract else '') + ' }', encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(source)],
                               check=True, capture_output=True)
                if variant == 'abstract' or reabstract:
                    path = root/(target + '.class')
                    raw = path.read_bytes()
                    self.assertEqual(raw.count(b'\x00\x03run'), 1)
                    path.write_bytes(raw.replace(b'\x00\x03run', b'\x00\x03own', 1))
                result = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Runner'],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, valid, result.stderr)
                if error:
                    self.assertIn(error, result.stderr)

    def test_private_or_static_ancestor_cannot_hide_default_conflict(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        for modifier in ('private', 'private static'):
            with self.subTest(modifier=modifier), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                sources = {
                    'app/Face.java': 'package app; public interface Face { default void run() {} }',
                    'app/OtherFace.java': 'package app; public interface OtherFace { default void run() {} }',
                    'app/Mixin.java': 'package app; public class Mixin implements Face {}',
                    'com/mojang/math/BaseTarget.java': 'package com.mojang.math; public class BaseTarget {}',
                    'app/Middle.java': 'package app; public abstract class Middle extends com.mojang.math.BaseTarget { '
                        + modifier + ' void run() {} }',
                    'app/Child.java': 'package app; public class Child extends Middle implements OtherFace {}',
                    'app/Concrete.java': 'package app; public class Concrete extends Middle implements OtherFace '
                        '{ public void run() {} }',
                    'app/Runner.java': 'package app; public class Runner { public static void main(String[] args) { '
                        '((OtherFace)new Child()).run(); } }',
                }
                paths = []
                for name, source in sources.items():
                    path = root/name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(source, encoding='utf-8')
                    paths.append(str(path))
                subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
                subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Runner'], check=True, capture_output=True)
                base_path = root/'com/mojang/math/BaseTarget.class'
                original_base = base_path.read_bytes()
                base_source = root/'com/mojang/math/BaseTarget.java'
                base_source.write_text('package com.mojang.math; public class BaseTarget implements app.Face {}', encoding='utf-8')
                subprocess.run([javac, '--release', '8', '-cp', str(root), '-d', str(root), str(base_source)],
                               check=True, capture_output=True)
                result = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Runner'], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                # JVM versions can report either linkage error for this
                # conflicting interface dispatch (both were observed).
                self.assertRegex(result.stderr, 'AbstractMethodError|IncompatibleClassChangeError')
                nodes = {'com/mojang/math/BaseTarget': dict(jvm_linkage.parse(original_base), origin='game')}
                for name in ('app/Face', 'app/OtherFace', 'app/Mixin', 'app/Middle', 'app/Child', 'app/Concrete'):
                    nodes[name] = dict(jvm_linkage.parse((root/(name + '.class')).read_bytes()), origin='candidate')
                targets = {'app/Mixin': 'com/mojang/math/BaseTarget'}
                common = {name: node for name, node in nodes.items() if name not in ('com/mojang/math/BaseTarget', 'app/Child')}
                game_linkage.validate_product_hierarchies(common, targets, nodes.get, 'fixture')
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.validate_product_hierarchies({**common, 'app/Child': nodes['app/Child']},
                                                              targets, nodes.get, 'fixture')

    def test_transformed_ancestors_and_candidate_descendants(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'app/Face.java': 'package app; public interface Face { default void run() {} }',
                'app/OtherFace.java': 'package app; public interface OtherFace { default void run() {} }',
                'app/BaseMixin.java': 'package app; public class BaseMixin implements Face {}',
                'app/ChildMixin.java': 'package app; public class ChildMixin implements OtherFace {}',
                'com/mojang/math/BaseTarget.java': 'package com.mojang.math; public class BaseTarget implements app.Face {}',
                'com/mojang/math/ChildTarget.java': 'package com.mojang.math; public class ChildTarget extends BaseTarget '
                    'implements app.OtherFace { public void run() {} }',
                'app/Runner.java': 'package app; public class Runner { public static void main(String[] args) { '
                    'new com.mojang.math.ChildTarget().run(); } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Runner'], check=True, capture_output=True)
            child_path = root/'com/mojang/math/ChildTarget.class'
            original = child_path.read_bytes()
            self.assertEqual(original.count(b'\x00\x03run'), 1)
            child_path.write_bytes(original.replace(b'\x00\x03run', b'\x00\x03own', 1))
            result = subprocess.run([java, '-Xverify:all', '-cp', str(root), 'app.Runner'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('IncompatibleClassChangeError', result.stderr)

            nodes = {}
            for path in root.rglob('*.class'):
                node = jvm_linkage.parse(path.read_bytes())
                nodes[node['name']] = dict(node, origin='candidate' if node['name'].startswith('app/') else 'game')
            base, child = 'com/mojang/math/BaseTarget', 'com/mojang/math/ChildTarget'
            # Both original game targets predate their Mixin contributions.
            nodes[base]['interfaces'] = []
            nodes[child]['interfaces'] = []
            base_mod = {name: nodes[name] for name in ('app/Face', 'app/OtherFace', 'app/BaseMixin')}
            both = {**base_mod, 'app/ChildMixin': nodes['app/ChildMixin']}
            targets = {'app/BaseMixin': base, 'app/ChildMixin': child}
            with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                game_linkage.validate_product_hierarchies(both, targets, nodes.get, 'fixture')
            # The descendant target can already implement the conflicting
            # interface before its own Mixin is applied.
            inherited_nodes = {**nodes, child: dict(nodes[child], interfaces=['app/OtherFace'])}
            no_interface_mixin = dict(nodes['app/ChildMixin'], interfaces=[])
            inherited_mod = {**both, 'app/ChildMixin': no_interface_mixin}
            with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                game_linkage.validate_product_hierarchies(inherited_mod, targets, inherited_nodes.get, 'fixture')

            # A candidate descendant can introduce the same conflict without
            # any call instruction, and calls owned by the child see it too.
            candidate = dict(nodes[child], origin='candidate', interfaces=['app/OtherFace'])
            mod = {**base_mod, child: candidate, 'app/Runner': nodes['app/Runner']}
            targets = {'app/BaseMixin': base}
            lookup = lambda name: mod.get(name) or nodes.get(name)
            with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                game_linkage.validate_product_hierarchies(mod, targets, lookup, 'fixture')
            with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                game_linkage.resolve_game_reference('method', child, 'run', '()V', lookup, mod, targets)
            with ZipFile(root/'empty.jar', 'w'):
                pass
            with ZipFile(root/'empty.jar') as game:
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.verify_game_instructions(mod, targets, game, {}, {}, {}, 'fixture', class_lookup=lookup)
                concrete = dict(jvm_linkage.parse(original), origin='candidate')
                valid = {**mod, child: concrete}
                valid_lookup = lambda name: valid.get(name) or nodes.get(name)
                game_linkage.validate_product_hierarchies(valid, targets, valid_lookup, 'fixture')
                self.assertTrue(game_linkage.resolve_game_reference('method', child, 'run', '()V',
                                                                    valid_lookup, valid, targets))
                self.assertGreater(game_linkage.verify_game_instructions(valid, targets, game, {}, {}, {}, 'fixture',
                                                                         class_lookup=valid_lookup), 0)
            self.assertEqual(nodes[base]['interfaces'], [])

    def test_merged_default_method_and_conflicting_defaults(self):
        javac, java = java_toolchain.which('javac'), java_toolchain.which('java')
        if not javac or not java:
            self.skipTest('JDK is required')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {
                'app/Face.java': 'package app; public interface Face { default void run() {} }',
                'app/OtherFace.java': 'package app; public interface OtherFace { default void run() {} }',
                'app/Mixin.java': 'package app; public class Mixin implements Face { public void invoke() { this.run(); } }',
                'com/mojang/math/PlainTarget.java': 'package com.mojang.math; public class PlainTarget {}',
                'com/mojang/math/PositiveTarget.java': 'package com.mojang.math; public class PositiveTarget implements app.Face {}',
                'com/mojang/math/ConflictTarget.java': 'package com.mojang.math; public class ConflictTarget implements app.Face, app.OtherFace '
                    '{ public void run() {} }',
                'app/Runner.java': 'package app; public class Runner { public static void main(String[] args) { '
                    'new com.mojang.math.PositiveTarget().run(); new com.mojang.math.ConflictTarget().run(); } }',
            }
            paths = []
            for name, source in sources.items():
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding='utf-8')
                paths.append(str(path))
            subprocess.run([javac, '--release', '8', '-d', str(root), *paths], check=True, capture_output=True)
            subprocess.run([java, '-cp', str(root), 'app.Runner'], check=True, capture_output=True)
            conflict = root/'com/mojang/math/ConflictTarget.class'
            original = conflict.read_bytes()
            self.assertEqual(original.count(b'\x00\x03run'), 1)
            conflict.write_bytes(original.replace(b'\x00\x03run', b'\x00\x03own', 1))
            result = subprocess.run([java, '-cp', str(root), 'app.Runner'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('IncompatibleClassChangeError', result.stderr)

            def read(name, origin):
                node = jvm_linkage.parse((root/(name + '.class')).read_bytes())
                return dict(node, origin=origin)
            mixin, face = read('app/Mixin', 'candidate'), read('app/Face', 'candidate')
            other = read('app/OtherFace', 'game')
            plain = read('com/mojang/math/PlainTarget', 'game')
            conflict_node = read('com/mojang/math/ConflictTarget', 'game')
            # Model the target before the Mixin contributes Face.
            conflict_node['interfaces'] = ['app/OtherFace']
            nodes = {node['name']:node for node in (mixin, face, other, plain, conflict_node)}
            mod = {'app/Mixin':mixin, 'app/Face':face}
            def target_owned(destination):
                clone = copy.deepcopy(mixin)
                uses = [u for u in clone['uses'] if u['owner'] == 'app/Mixin' and u['name'] == 'run']
                self.assertEqual(len(uses), 1)
                uses[0]['owner'] = destination
                return {'app/Mixin': clone, 'app/Face': face}
            with ZipFile(root/'empty.jar', 'w'):
                pass
            with ZipFile(root/'empty.jar') as game:
                targets = {'app/Mixin':'com/mojang/math/PlainTarget'}
                self.assertTrue(game_linkage.resolve_game_reference('method', 'app/Mixin', 'run', '()V',
                                                                    nodes.get, mod, targets))
                self.assertGreater(game_linkage.verify_game_instructions(mod, targets, game, {}, {}, {}, 'fixture',
                                                                         class_lookup=nodes.get), 0)
                target_mod = target_owned('com/mojang/math/PlainTarget')
                self.assertTrue(game_linkage.resolve_game_reference('method', 'com/mojang/math/PlainTarget',
                                                                    'run', '()V', nodes.get, target_mod, targets))
                self.assertGreater(game_linkage.verify_game_instructions(target_mod, targets, game, {}, {}, {}, 'fixture',
                                                                         class_lookup=nodes.get), 0)
                self.assertEqual(nodes['com/mojang/math/PlainTarget']['interfaces'], [])
                targets = {'app/Mixin':'com/mojang/math/ConflictTarget'}
                no_call = copy.deepcopy(mod)
                no_call['app/Mixin']['uses'] = []
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.validate_product_hierarchies(no_call, targets, nodes.get, 'fixture')
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.resolve_game_reference('method', 'app/Mixin', 'run', '()V', nodes.get, mod, targets)
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.verify_game_instructions(mod, targets, game, {}, {}, {}, 'fixture', class_lookup=nodes.get)
                target_mod = target_owned('com/mojang/math/ConflictTarget')
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.resolve_game_reference('method', 'com/mojang/math/ConflictTarget',
                                                        'run', '()V', nodes.get, target_mod, targets)
                with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                    game_linkage.verify_game_instructions(target_mod, targets, game, {}, {}, {}, 'fixture', class_lookup=nodes.get)
                self.assertEqual(nodes['com/mojang/math/ConflictTarget']['interfaces'], ['app/OtherFace'])
                concrete_target = jvm_linkage.parse(original)
                concrete_target['interfaces'] = ['app/OtherFace']
                concrete_target['origin'] = 'game'
                concrete_nodes = {**nodes, 'com/mojang/math/ConflictTarget': concrete_target}
                game_linkage.validate_product_hierarchies(no_call, targets, concrete_nodes.get, 'fixture')
                concrete_mixin = copy.deepcopy(no_call)
                concrete_mixin['app/Mixin']['members'].append({'kind': 'method', 'name': 'run',
                                                              'descriptor': '()V', 'access': 1, 'annotations': {}})
                game_linkage.validate_product_hierarchies(concrete_mixin, targets, nodes.get, 'fixture')
                resolved_mod = target_owned('com/mojang/math/ConflictTarget')
                resolved_mod['app/Mixin']['members'].append({'kind': 'method', 'name': 'run',
                                                            'descriptor': '()V', 'access': 1, 'annotations': {}})
                resolved_lookup = lambda key: resolved_mod.get(key) or nodes.get(key)
                self.assertTrue(game_linkage.resolve_game_reference('method', 'com/mojang/math/ConflictTarget',
                                                                    'run', '()V', resolved_lookup, resolved_mod, targets))
                self.assertGreater(game_linkage.verify_game_instructions(resolved_mod, targets, game, {}, {}, {}, 'fixture',
                                                                         class_lookup=resolved_lookup), 0)
                self.assertFalse(any(m['name']=='run' for m in nodes['com/mojang/math/ConflictTarget']['members']))
                # Mixin renames injectors and non-public synthetic methods.
                # Their original names cannot resolve target calls or
                # discharge a conflict between contributed defaults.
                inject = {'Lorg/spongepowered/asm/mixin/injection/Inject;': {
                    'method': ['render()V'],
                    'at': [('Lorg/spongepowered/asm/mixin/injection/At;', {'value': 'HEAD'})],
                }}
                for annotations, access in ((inject, 0x0001), ({}, 0x1002)):
                    with self.subTest(annotations=annotations, access=access):
                        renamed = copy.deepcopy(resolved_mod)
                        member = renamed['app/Mixin']['members'][-1]
                        member['annotations'] = annotations
                        member['visible_annotations'] = annotations
                        member['access'] = access
                        with self.assertRaisesRegex(ValueError, 'ambiguous inherited default methods'):
                            game_linkage.validate_product_hierarchies(renamed, targets, nodes.get, 'fixture')

                        phantom = copy.deepcopy(mod)
                        phantom['app/Mixin']['interfaces'] = []
                        phantom['app/Mixin']['uses'] = []
                        phantom['app/Mixin']['members'].append({
                            'kind': 'method', 'name': 'phantom', 'descriptor': '()V',
                            'access': access, 'annotations': annotations, 'visible_annotations': annotations,
                        })
                        plain_targets = {'app/Mixin': 'com/mojang/math/PlainTarget'}
                        phantom_lookup = lambda key: phantom.get(key) or nodes.get(key)
                        self.assertFalse(game_linkage.resolve_game_reference(
                            'method', 'com/mojang/math/PlainTarget', 'phantom', '()V',
                            phantom_lookup, phantom, plain_targets))
                        use = copy.deepcopy(target_mod['app/Mixin']['uses'][-1])
                        use.update(owner='com/mojang/math/PlainTarget', name='phantom')
                        phantom['app/Mixin']['uses'] = [use]
                        with self.assertRaises(ValueError):
                            game_linkage.verify_game_instructions(phantom, plain_targets, game, {}, {}, {},
                                                                  'fixture', class_lookup=phantom_lookup)
                        use['owner'] = 'app/Mixin'
                        self.assertFalse(game_linkage.resolve_game_reference(
                            'method', 'app/Mixin', 'phantom', '()V', phantom_lookup, phantom, plain_targets))
                        with self.assertRaisesRegex(ValueError, 'unsupported renamed Mixin method reference'):
                            game_linkage.verify_game_instructions(phantom, plain_targets, game, {}, {}, {},
                                                                  'fixture', class_lookup=phantom_lookup)
                # Public synthetic methods without a target collision can be
                # retained by Mixin, so their effective declaration must be
                # visible when resolving transformed target dispatch.
                public_synthetic = copy.deepcopy(resolved_mod)
                public_synthetic['app/Mixin']['members'][-1]['access'] |= 0x1000
                public_lookup = lambda key: public_synthetic.get(key) or nodes.get(key)
                game_linkage.validate_product_hierarchies(public_synthetic, targets, nodes.get, 'fixture')
                self.assertTrue(game_linkage.resolve_game_reference(
                    'method', 'com/mojang/math/ConflictTarget', 'run', '()V', public_lookup,
                    public_synthetic, targets))
                self.assertGreater(game_linkage.verify_game_instructions(
                    public_synthetic, targets, game, {}, {}, {}, 'fixture', class_lookup=public_lookup), 0)
                # Retaining the possible target contribution does not prove
                # how a direct reference to the synthetic Mixin method is
                # rewritten; that separate path must still fail closed.
                public_local = copy.deepcopy(public_synthetic)
                use = copy.deepcopy(target_mod['app/Mixin']['uses'][-1])
                use.update(owner='app/Mixin', name='run', descriptor='()V')
                public_local['app/Mixin']['uses'] = [use]
                with self.assertRaisesRegex(ValueError, 'unsupported renamed Mixin method reference: run'):
                    game_linkage.verify_game_instructions(
                        public_local, targets, game, {}, {}, {}, 'fixture',
                        class_lookup=lambda key: public_local.get(key) or nodes.get(key))
                extra = dict(mixin, name='app/AnotherMixin')
                with self.assertRaisesRegex(ValueError, 'unsupported multiple Mixins'):
                    game_linkage.merged_target_lookup('com/mojang/math/PlainTarget', {**mod, 'app/AnotherMixin': extra},
                                                     {'app/Mixin': 'com/mojang/math/PlainTarget',
                                                      'app/AnotherMixin': 'com/mojang/math/PlainTarget'}, nodes.get)


if __name__ == '__main__':
    unittest.main()
