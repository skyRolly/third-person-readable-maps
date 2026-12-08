"""Reject YAML spellings that would change the effective mandatory gates."""
import unittest

from workflow_contract import parse_workflow


class WorkflowContractTests(unittest.TestCase):
    def test_literal_block_preserves_content_and_indentation(self):
        value = parse_workflow('name: fixture\nrun: |\n  echo one # data\n\n  - literal  \n    indented\nnext: true\n')
        self.assertEqual(value['run'], 'echo one # data\n\n- literal  \n  indented\n')
        self.assertIs(value['next'], True)

    def test_block_literal_quotes_are_not_decoded(self):
        value = parse_workflow('with:\n  restore-keys: |\n    "prefix" # literal\n')
        self.assertEqual(value['with']['restore-keys'], '"prefix" # literal\n')

    def test_mapping_value_separator_is_required(self):
        for text in ('runs-on:ubuntu-latest\n', 'env:\n  VALUE:secret\n', 'run:|\n  echo yes\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_workflow(text)
        self.assertEqual(parse_workflow('name:\nnext: true\n'), {'name': None, 'next': True})


if __name__ == '__main__':
    unittest.main()
