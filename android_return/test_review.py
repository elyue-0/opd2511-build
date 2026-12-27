import copy
import tempfile
import unittest
from pathlib import Path
from android_return import review as r


class SavedReturn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref=r.history(r.TRIAL)

    def test_pairs(self):
        self.assertEqual(len(self.ref['properties']),8)
        self.assertEqual(len(self.ref['hashes']),29)
        self.assertEqual(r.inventory(copy.deepcopy(self.ref),self.ref),self.ref)

    def test_corrupted_properties(self):
        for kind in ('properties','hashes'):
            for key in self.ref[kind]:
                for remove in (False,True):
                    bad=copy.deepcopy(self.ref)
                    if remove:
                        del bad[kind][key]
                    elif kind=='hashes':
                        value=bad[kind][key]
                        bad[kind][key]=('1' if value[0]=='0' else '0')+value[1:]
                    else:
                        bad[kind][key]+='!'
                    with self.subTest(kind=kind,key=key,remove=remove),self.assertRaises(ValueError):
                        r.inventory(bad,self.ref)

    def test_identity(self):
        for key,value in (('serial_sha256','0'*64),('root','uid=2000(shell)'),('tag',True)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                r.inventory(dict(self.ref,**{key:value}),self.ref)
        with self.assertRaises(ValueError):
            r.inventory(dict(self.ref,hashes=dict(self.ref['hashes'],userdata='0'*64)),self.ref)

    def test_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'input'
            p.write_text('{"android":1,"android":2}')
            with self.assertRaisesRegex(ValueError,'duplicate'):
                r.load(p)
            with self.assertRaisesRegex(ValueError,'digest'):
                r.load(p,r.PINS['after'])
            link=p.with_name('alias')
            link.symlink_to(p)
            with self.assertRaisesRegex(ValueError,'regular'):
                r.load(link)
