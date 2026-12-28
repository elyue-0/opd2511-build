"""In-memory metadata tests. No compiler, checkout, CI or device invocation."""
import os
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from . import audit as a
from . import __main__ as entry


def fixture(*records):
    # Deliberately sectionless metadata. Used solely for malformed-import checks.
    names = b"\0"
    syms = b""
    for label,typ,desc in records:
        syms += struct.pack("<IBBHQ",len(names),typ,0,desc,0)
        names += label.encode()+b"\0"
    hdr = struct.pack("<8I",0xfeedfacf,0x100000c,a.APPL,1,2,48,0,0)
    plat = struct.pack("<6I",50,24,2,27<<16,27<<16,0)
    table = struct.pack("<6I",2,24,80,len(records),80+len(syms),len(names))
    return hdr+plat+table+syms+names


def components():
    def row(defs,imports,weak=()):
        return a.Symbols(set(defs),set(imports),set(weak),set())
    return {a.DRIVER:row([],a.GATES | (a.DATA-{"_opd_root_rule"}),a.WEAK),
            "verified_root":row(["_vr_verify_block","_vr_open"],[]),
            "binding":row(["_opd_root_open"],["_opd_root_rule","_vr_open"]),
            "xnu_crypto":row(["_vr_xnu_crypto"],[])}


class Audit(unittest.TestCase):
    def test_only_intel_apple(self):
        with patch.object(sys,"platform","linux"),self.assertRaises(ValueError):
            entry.main()

    def test_private_policy(self):
        with TemporaryDirectory() as tmp:
            temp = Path(tmp).resolve()
            self.assertIsNone(a.policy_path(temp))
            parent = temp/"opd2511-owner-policy"
            parent.mkdir(mode=0o700)
            path = parent/"policy.c"
            path.write_text("/* file permissions only */")
            path.chmod(0o600)
            self.assertEqual(a.policy_path(temp),path)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                a.policy_path(temp)
            path.chmod(0o600)
            parent.chmod(0o755)
            with self.assertRaises(ValueError):
                a.policy_path(temp)
            parent.chmod(0o700)
            os.link(path,temp/"duplicate")
            with self.assertRaises(ValueError):
                a.policy_path(temp)
            path.unlink()
            path.symlink_to(temp/"duplicate")
            with self.assertRaises(ValueError):
                a.policy_path(temp)

    def test_policy_directory_redirect(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root/"opd2511-owner-policy").symlink_to(root,target_is_directory=True)
            with self.assertRaises(ValueError):
                a.policy_path(root)

    def test_symbol_strength(self):
        row = a.symbols(fixture(("_a",1,0),("_b",1,0x40)))
        self.assertEqual(row.strong,{"_a"})
        self.assertEqual(row.weak,{"_b"})
        for pair in ((("_a",3,0),),(("_a",1,0),("_a",1,0x40))):
            with self.assertRaises(ValueError):
                a.symbols(fixture(*pair))

    def test_input_rejection(self):
        data = fixture(("_b",1,0))
        for pos,value in ((8,0x80000002),(12,2),(36,32),(40,1),(64,1),(80,1000)):
            with self.subTest(pos=pos),self.assertRaises(ValueError):
                a.symbols(data[:pos]+struct.pack("<I",value)+data[pos+4:])

    def test_retained_imports(self):
        parts = components()
        result = a.combine(parts,False)
        self.assertEqual(result.strong,a.DATA)
        self.assertEqual(result.weak,a.WEAK)
        with self.assertRaises(ValueError):
            a.combine(parts,True)

    def test_direct_call_and_duplicate(self):
        parts = components()
        parts[a.DRIVER].strong.add("_vr_open")
        with self.assertRaises(ValueError):
            a.combine(parts,False)
        parts = components()
        parts["binding"].defined.add("_vr_open")
        with self.assertRaises(ValueError):
            a.combine(parts,False)

    def test_no_other_weak_references(self):
        parts = components()
        parts[a.DRIVER].weak.add("_other")
        with self.assertRaises(ValueError):
            a.combine(parts, False)

    def test_failure_uses_no_exception_text(self):
        err = RuntimeError("never emit this private string")
        err.public_code = "never emit this private string"
        self.assertEqual(entry.failure(err),{"kind":"RuntimeError"})
        err.public_code = "recipes"
        self.assertEqual(entry.failure(err)["component_phase"],"recipes")
