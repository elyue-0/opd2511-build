"""Negative controls for the device projection and the compiled registration table."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import pseudo
from link import invalidate


def generated(names):
    return ("\n".join("extern int %s(int);" % k for k in names) +
            "\nstruct pseudo_init pseudo_inits[] = {\n" +
            "".join("\t{1,\t%s},\n" % k for k in names) + "\t{0,\t0},\n};\n")


class Devices(TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.obj = Path(work.name)
        self.bsd = self.obj/"bsd/DEVELOPMENT"
        self.bsd.mkdir(parents=True)
        self.selected = sorted(pseudo.KEEP)
        self.original = generated(sorted(pseudo.KEEP | pseudo.DEFER))
        self.source = self.bsd/"ioconf.c"
        self.source.write_text(generated(self.selected))
        (self.bsd/"ioconf.o").touch()
        self.refs = {"_"+k for k in self.selected}

    def audit(self):
        return pseudo.audit(self.obj,self.original,lambda _p,_f: self.refs)

    def test_order(self):
        self.assertEqual(self.audit()["initializers"],self.selected)
        self.source.write_text(generated(self.selected[::-1]))
        with self.assertRaisesRegex(ValueError,"registration mismatch"):
            self.audit()

    def test_missing_device(self):
        self.source.write_text(generated(self.selected[1:]))
        with self.assertRaisesRegex(ValueError,"registration mismatch"):
            self.audit()

    def test_cached_object(self):
        self.refs.add("_sdt_init")
        with self.assertRaisesRegex(ValueError,"object mismatch"):
            self.audit()

    def test_malformed_base(self):
        self.original = self.original.replace("{0,\t0}", "{1,\t0}")
        with self.assertRaisesRegex(ValueError,"pseudo-device"):
            self.audit()

    def test_invalidation(self):
        for name in ("KernelConfigTables.cpo","IOUserClient.cpo","IOKitBSDInit.cpo","sdt.o"):
            (self.bsd/name).touch()
        removed = invalidate(self.obj,["config/MASTER"])
        self.assertIn("ioconf.o",removed)
        self.assertTrue((self.bsd/"sdt.o").is_file() and self.source.is_file())
