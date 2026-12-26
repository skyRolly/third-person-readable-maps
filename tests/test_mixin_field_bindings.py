"""Field contributions must preserve the binding used by unchanged game code."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import game_linkage


def field(name='value', descriptor='I', access=1):
    return {'kind': 'field', 'name': name, 'descriptor': descriptor,
            'access': access, 'annotations': {}}


def node(name, *, parent='java/lang/Object', fields=(), interfaces=(), access=1):
    return {'name': name, 'access': access, 'super': parent,
            'interfaces': list(interfaces), 'members': list(fields), 'annotations': {}}


class MixinFieldBindingTests(unittest.TestCase):
    def test_contributed_interface_fields_preserve_existing_binding(self):
        for inherited in (False, True):
            for original_access in (1, 2, 4, 0, 9, 0x19):
                with self.subTest(inherited=inherited, original_access=original_access):
                    nodes = {'game/Base': node('game/Base', fields=[field(access=original_access)]),
                             'game/Target': node('game/Target', parent='game/Base'),
                             'app/Parent': node('app/Parent', fields=[field(access=0x19)], access=0x601),
                             'app/Face': node('app/Face', access=0x601,
                                              fields=[] if inherited else [field(access=0x19)],
                                              interfaces=['app/Parent'] if inherited else [])}
                    mixin = node('app/Mixin', interfaces=['app/Face'])
                    candidates = {'app/Mixin': mixin, 'app/Face': nodes['app/Face'],
                                  'app/Parent': nodes['app/Parent']}
                    lookup = lambda name: candidates.get(name) or nodes.get(name)
                    with self.assertRaisesRegex(ValueError, 'interface changes existing field binding'):
                        game_linkage.validate_product_hierarchies(
                            candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
                    # A field-only interface produces no method delta. Bypassing
                    # this gate must recreate the prior false acceptance.
                    with patch.object(game_linkage, 'validate_contributed_interface_fields'):
                        game_linkage.validate_product_hierarchies(
                            candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')

    def test_contributed_interface_field_positive_controls(self):
        nodes = {'game/Base': node('game/Base', fields=[field()]),
                 'game/Target': node('game/Target', parent='game/Base'),
                 'app/Face': node('app/Face', access=0x601)}
        mixin = node('app/Mixin', interfaces=['app/Face'])
        candidates = {'app/Mixin': mixin, 'app/Face': nodes['app/Face']}
        lookup = lambda name: candidates.get(name) or nodes.get(name)
        for members in ([], [field('fresh', access=0x19)], [field(descriptor='J', access=0x19)]):
            with self.subTest(members=members):
                nodes['app/Face']['members'] = members
                game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
        nodes['app/Face']['members'] = [field(access=0x19)]
        # The target's own storage is searched before either interface.
        nodes['game/Target']['members'] = [field()]
        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
        nodes['game/Target']['members'] = []
        # An unchanged earlier direct interface also preserves the binding.
        nodes['game/Original'] = node('game/Original', access=0x601, fields=[field(access=0x19)])
        nodes['game/Target']['interfaces'] = ['game/Original']
        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
        nodes['game/Target']['interfaces'] = []
        nodes['game/Base']['members'] = []
        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')

    def test_added_interface_order_cannot_select_different_field_owners(self):
        nodes = {'game/Target': node('game/Target'),
                 'app/A': node('app/A', access=0x601, fields=[field(access=0x19)]),
                 'app/B': node('app/B', access=0x601, fields=[field(access=0x19)])}
        mixin = node('app/Mixin', interfaces=['app/B', 'app/A'])
        candidates = {'app/Mixin': mixin, 'app/A': nodes['app/A'], 'app/B': nodes['app/B']}
        lookup = lambda name: candidates.get(name) or nodes.get(name)
        for order in (['app/B', 'app/A'], ['app/A', 'app/B']):
            mixin['interfaces'] = order
            with self.subTest(order=order):
                with self.assertRaisesRegex(ValueError, 'ambiguous contributed interface field binding'):
                    game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
                with patch.object(game_linkage, 'validate_contributed_interface_fields'):
                    game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')

    def test_multiple_added_interfaces_preserve_unambiguous_field_bindings(self):
        nodes = {'game/Target': node('game/Target'),
                 'app/Root': node('app/Root', access=0x601, fields=[field(access=0x19)]),
                 'app/A': node('app/A', access=0x601, interfaces=['app/Root']),
                 'app/B': node('app/B', access=0x601, interfaces=['app/Root'])}
        mixin = node('app/Mixin', interfaces=['app/B', 'app/A'])
        candidates = {'app/Mixin': mixin, **{name: n for name, n in nodes.items() if name.startswith('app/')}}
        lookup = lambda name: candidates.get(name) or nodes.get(name)
        # A diamond still names one declaring field whichever interface comes first.
        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
        # Empty interfaces cannot redirect a unique newly introduced field.
        nodes['app/A']['interfaces'] = []
        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
        nodes['app/A']['members'] = [field(access=0x19)]
        nodes['app/B']['members'] = [field(access=0x19)]
        # Own storage and original earlier interfaces are searched before any
        # Mixin-added interface, so both stable bindings remain supported.
        nodes['game/Target']['members'] = [field(access=0x19)]
        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
        nodes['game/Target']['members'] = []
        nodes['game/Original'] = node('game/Original', access=0x601, fields=[field(access=0x19)])
        nodes['game/Target']['interfaces'] = ['game/Original']
        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')

    def test_transformed_view_reuses_targets_without_cross_lookup_cache(self):
        raw = {'game/Target': node('game/Target')}
        candidates = {'app/Mixin': node('app/Mixin', fields=[field('fresh', access=2)])}
        targets = {'app/Mixin': 'game/Target'}
        view = game_linkage.transformed_targets_lookup(candidates, targets, raw.get)
        first = view('game/Target')
        self.assertIs(first, view('game/Target'))
        self.assertEqual(raw['game/Target']['members'], [])
        raw2 = {'game/Target': node('game/Target', fields=[field('existing')])}
        second = game_linkage.transformed_targets_lookup(candidates, targets, raw2.get)('game/Target')
        self.assertIsNot(first, second)
        self.assertEqual([member['name'] for member in second['members']], ['existing', 'fresh'])

    def test_inherited_fields_are_not_replaced_by_new_storage(self):
        for original_access in (1, 2, 4, 0, 9, 0x19):
            for contributed_access in (1, 2, 4, 0, 0x0a):
                with self.subTest(original=original_access, contribution=contributed_access):
                    nodes = {'game/Base': node('game/Base', fields=[field(access=original_access)]),
                             'game/Target': node('game/Target', parent='game/Base')}
                    contribution = field(access=contributed_access)
                    with self.assertRaisesRegex(ValueError, 'field shadows inherited binding'):
                        game_linkage.validate_contributed_field_binding('game/Target', contribution, nodes.get)
                    game_linkage.validate_contributed_field_binding('game/Target', field('fresh'), nodes.get)
                    game_linkage.validate_contributed_field_binding('game/Target', field(descriptor='J'), nodes.get)

    def test_interface_field_and_opaque_platform_baselines_are_checked(self):
        nodes = {'game/Face': node('game/Face', fields=[field(access=0x19)], access=0x601),
                 'game/Target': node('game/Target', interfaces=['game/Face'])}
        with self.assertRaisesRegex(ValueError, 'field shadows inherited binding'):
            game_linkage.validate_contributed_field_binding('game/Target', field(), nodes.get)
        nodes['game/Target'] = node('game/Target', interfaces=['java/io/Serializable', 'java/lang/Cloneable'])
        game_linkage.validate_contributed_field_binding('game/Target', field('fresh'), nodes.get)
        nodes['game/Target'] = node('game/Target', parent='java/lang/RuntimeException')
        with self.assertRaisesRegex(ValueError, 'unresolved platform ancestor'):
            game_linkage.validate_contributed_field_binding('game/Target', field('fresh'), nodes.get)

    def test_field_only_contribution_reaches_product_gate(self):
        nodes = {'game/Base': node('game/Base', fields=[field()]),
                 'game/Target': node('game/Target', parent='game/Base')}
        mixin = node('app/Mixin', fields=[field(access=2)])
        candidates = {'app/Mixin': mixin}
        lookup = lambda name: candidates.get(name) or nodes.get(name)
        with self.assertRaisesRegex(ValueError, 'field shadows inherited binding.*from app/Mixin'):
            game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
        # This field-only case has no method/interface deltas: removing the
        # field gate must restore the former unsafe acceptance.
        with patch.object(game_linkage, 'validate_contributed_field_binding'):
            game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')
        mixin['members'] = [field('fresh', access=2)]
        game_linkage.validate_product_hierarchies(candidates, {'app/Mixin': 'game/Target'}, lookup, 'fixture')

    def test_nonprivate_static_fields_follow_the_mixin_contract(self):
        for access in (8, 9, 12):
            for annotations in ({}, {'Lorg/spongepowered/asm/mixin/Unique;': {}}):
                contribution = dict(field(access=access), annotations=annotations)
                with self.subTest(access=access, annotations=annotations):
                    with self.assertRaisesRegex(ValueError, 'non-private static Mixin field'):
                        game_linkage.validate_mixin_semantics(
                            {'app/Mixin': node('app/Mixin', fields=[contribution])}, {'app/Mixin': 'game/Target'})
        for access in (0x0a, 0x1009, 1, 2):
            game_linkage.validate_mixin_semantics(
                {'app/Mixin': node('app/Mixin', fields=[field(access=access)])}, {'app/Mixin': 'game/Target'})


if __name__ == '__main__':
    unittest.main()
