"""Negative checks use only in-memory metadata or synthetic text. No reduced-policy build."""
import json
from pathlib import Path
import tempfile
import unittest

from . import check, configure, derive, objects


class Source(unittest.TestCase):
    def test_exact_match_only(self):
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            derive._restore(b'abab', [b'+ab'])
        with self.assertRaisesRegex(ValueError, 'missing'):
            derive._restore(b'cd', [b'+ab'])
        self.assertEqual(derive._restore(b'acd', [b' a', b'+c', b'-b', b' d']), b'abd')

    def test_redirected_input(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'link').symlink_to(root)
            with self.assertRaisesRegex(ValueError, 'redirected'):
                derive.inventory(root)

    def test_unrecognized_sources(self):
        with self.assertRaisesRegex(ValueError, 'inventory drift'):
            derive.validate({'unknown': ''}, {}, {})

    def test_duplicate_declaration(self):
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            objects.one('one\\none\\n', '^one$')

    def test_missing_or_duplicate_option(self):
        opts = ['options ' + name for name in configure.MANDATORY] + ['options CONFIG_MACF']
        for altered in (opts[1:], opts + opts[:1], opts[:-1]):
            with self.subTest(options=altered), self.assertRaisesRegex(ValueError, 'mandatory'):
                configure.profile('\n'.join(altered))

    def test_unexpected_compiler_diagnostics(self):
        observed = '/xnu/' + objects.U[0] + ': error: ' + objects.PAC + '\nauthenticates-null-values'
        with self.assertRaisesRegex(ValueError, 'unexpected compiler'):
            objects.check_errors('bsd/kern/kern_priv.c', observed + '\nextra error: unrelated')
        with self.assertRaisesRegex(ValueError, 'unexpected compiler'):
            objects.check_errors('bsd/kern/kern_priv.c', '')


class Offline(unittest.TestCase):
    def test_pinned_derivation(self):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            result = check.review(folder)
            self.assertEqual(json.loads((folder / 'review.json').read_bytes()), result)
            self.assertEqual(result['status'], 'HOLD')
            self.assertFalse(any(result[k] for k in ('booted', 'linked', 'user_space_authorized')))
            self.assertEqual(len(result['source']['files']), 14)
            self.assertEqual(len(result['config']['groups']), 8)
            self.assertEqual(result['config']['invalidate_prior_actions'], 1086)
            self.assertEqual(result['compiler']['compiler_errors'], 17)
            outputs = result['compiler']['source_objects']
            self.assertEqual(outputs['cs']['initial_values'], dict.fromkeys(objects.GLOBALS, 1))
            self.assertEqual(outputs['priv']['calls'][0], '_mac_priv_check')
            self.assertFalse((folder / 'xnu/.git').exists())
            with self.assertRaisesRegex(ValueError, 'overlay drift'):
                derive.validate(derive.inventory(derive.BASE), {}, result['source'])


if __name__ == '__main__':
    unittest.main()
