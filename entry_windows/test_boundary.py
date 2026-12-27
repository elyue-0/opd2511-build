"""Host-only guarded service replay and mutation controls. No VM or device."""
from hashlib import sha256
from pathlib import Path
import json
import struct
import subprocess
import tempfile
import unittest

from entry_board import guarded_checkpoint as pin, guarded
from entry_board.replay import registers
from entry_windows import stage

HERE=Path(__file__).resolve().parent
DIR=pin.CAPTURE/"Qemu"
PKG=pin.SOURCE/"Opd2511B22Pkg"


class Boundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pin.witness(pin.CAPTURE)
        cls.meta=json.loads((pin.SOURCE/"input.json").read_bytes())
        cls.original=(DIR/"map.bin").read_bytes()
        cls.result=json.loads((pin.CAPTURE/"result.json").read_bytes())

    def test_host_gate(self):
        # Reuse the real Common.c data layout and Capture implementation.
        # The earlier host UEFI declarations are used only for this C test.
        self.assertEqual(sha256((pin.SOURCE/"input.json").read_bytes()).hexdigest(),pin.MANIFEST)
        for name,digest in self.meta["sources"].items():
            self.assertEqual(sha256((pin.SOURCE/name).read_bytes()).hexdigest(),digest)
        src=(PKG/"Application/Common.c").read_text()
        before=src[:src.index("STATIC EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *Out;")]
        cap=src[src.index("STATIC BOOLEAN Capture("):src.index("STATIC BOOLEAN Object(")]
        rules=(HERE/"FinalMap.inc").read_text()
        self.assertEqual(src.count(rules),1)
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            (p/"fixture.h").write_text("#define B22_BOARD 1\n#define B27_NO_EBS 1\n"+before+cap+rules)
            subprocess.run(["clang-22","-std=c11","-O1","-Werror","-fno-omit-frame-pointer",
                "-fsanitize=address,undefined","-fno-sanitize-recover=all","-Wno-undefined-internal",
                "-I",pin.SOURCE/"host-tests","-I",PKG/"Application","-I",p,HERE/"host.c","-o",p/"gate"],check=True)
            subprocess.run([p/"gate",DIR/"map.bin"],check=True)

    def test_replay_abi(self):
        paths=json.loads((pin.CAPTURE/"paths.json").read_bytes())
        r={k:int(v,16) for k,v in self.result["stops"].items()}
        p=dict(paths=paths,r=r)
        site=paths["Qemu"]["sites"]
        base=int(self.result["efi_base"],16)
        ctx=int(self.result["context"],16)
        names=("worker","exit","raw","mask","vbar","status","post","cyan_dwell","orange_dwell")
        saved={n:registers(DIR,n,base+site[n] if n in site else None) for n in names}
        def review(reg):
            return guarded.verify(DIR,p,base,ctx,reg,registers)
        self.assertEqual(review(saved),self.result["service_boundary"])
        for name,key in (("exit","x1"),("exit","sp"),("vbar","cpsr"),("mask","x20"),
                         ("status","VBAR"),("post","VBAR"),("raw","x0"),("orange_dwell","VBAR")):
            changed=dict(saved[name])
            changed[key] ^= 0x40 if key=="cpsr" else 1
            with self.subTest(name=name,key=key),self.assertRaises(ValueError):
                review({**saved,name:changed})

    def test_descriptor_parser(self):
        expected=guarded.map_fields(self.original)
        self.assertEqual(expected[1:4],(77,48,1))
        for index in range(77):
            for off in (0,8,16,24,32):
                bad=bytearray(self.original)
                bad[guarded.RAW+index*48+off]^=1
                with self.assertRaises(ValueError):
                    guarded.map_fields(bad)
        for pos,fmt,value in ((8,"Q",0),(8,"Q",257),(16,"Q",32),(16,"Q",41),(24,"I",2)):
            bad=bytearray(self.original)
            struct.pack_into("<"+fmt,bad,pos,value)
            with self.assertRaises(ValueError):
                guarded.map_fields(bad)
        extra=bytearray(self.original)
        extra[guarded.RAW+4]^=1
        extra[guarded.RAW+40]^=1
        self.assertEqual(guarded.map_fields(extra),expected)
        with self.assertRaises(ValueError):
            guarded.map_fields(extra[:-1])

    def test_stage_refuses_frozen_output(self):
        with self.assertRaises(ValueError):
            stage.harden(pin.SOURCE)
        with self.assertRaises(ValueError):
            stage.harden(pin.COPY)


if __name__=="__main__":
    unittest.main()
