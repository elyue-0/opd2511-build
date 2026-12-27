"""Run the original public touch reader, pacing, publisher and report packing offline."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from entry_optical.panel.compare import CACHE, CODE_SHA
from entry_optical.panel.snapshot import ROOT, sealed, need
from entry_optical.panel.test_timing import HOST, WARN
from entry_optical.panel.test_touch import fixture as stage_reader
from offline.boot_contract.upstream import section
from . import facts

HERE = Path(__file__).resolve().parent
PANEL = ROOT/"entry_optical/panel"


def prepare(tmp):
    stage_reader(tmp)
    for name,data in facts.hid_sources().items():
        (tmp/(name+".inc")).write_bytes(data)
    for folder in ("iceland","canoe-kernel/board/opd2511"):
        src = CACHE/folder/"package/touch"
        code = sealed(src/"IcelandTouchProbe.cpp",CODE_SHA["touch/IcelandTouchProbe.cpp"]).decode()
        for file,digest in (("IcelandTouchBoard.h",CODE_SHA["touch/IcelandTouchBoard.h"]),
                            ("IcelandTouchNoise.h","5ef4785279703e87bb519436eb374371e158cc35df67e77f310dec48b2a5c7b1")):
            (tmp/file).write_bytes(sealed(src/file,digest))
    pub = (section(code,"volatile uint32_t native_touch_seq =","\n}\n\nnamespace {") +
           section(code,"static constexpr uint32_t kNativeHidMaxX =","\nvoid touchWorker("))
    need("unsigned noiseFilterOn = 1u;" in code and "unsigned moveMinMs = 8u;" in code,
         "published worker defaults")
    (tmp/"publish.inc").write_text(pub)
    (tmp/"pacing.inc").write_text(section(code,"bool shouldPub = (cnt != prevCount);","if (shouldPub) {"))
    packet = sealed(ROOT/"peripheral_contracts/touch_host.cpp",
                    "3c7f9e853dce8e95e2d39ae8796824b8f9eb717ec1daa43ef5a1b50c59f6f220").decode()
    (tmp/"packet.inc").write_text(section(packet,"struct Packet {","static unsigned sent;") +
                                  section(packet,"static unsigned read_packet(","int main() {"))


def freestanding(tmp):
    compiler = ROOT.parent/"b31-llvm-work/install/bin/clang"
    flags = ["--target=arm64e-apple-ios27.0","-std=c11","-mkernel","-nostdlibinc",
             "-ffreestanding","-mgeneral-regs-only","-fno-builtin","-Oz",*WARN]
    api = {
        "report": ({"report3"}, set()),
        "packet": ({"inspect_packet"}, set()),
        "touch": ({"calibrate", "observe_rotation", "map_contacts", "targets"}, set()),
        "delivery": ({"stage", "resolve", "retry"}, {"map_contacts", "report3"}),
    }

    def symbols(obj, *opts):
        return set(subprocess.check_output(["llvm-nm-22", *opts, obj], text=True).splitlines())

    def names(parts):
        return {"_opd2511_" + name for name in parts}

    for cc, tag in (("clang-22", "clang22"), (compiler, "b31")):
        objects, exports = [], set()
        for name, (defined, imports) in api.items():
            obj = tmp/(name+"_arm64e_"+tag+".o")
            source = (PANEL if name == "touch" else HERE)/(name+".c")
            subprocess.run([cc, *flags, "-I", tmp, "-c", source, "-o", obj], check=True)
            need(symbols(obj, "-gjU") == names(defined) and symbols(obj, "-uj") == names(imports),
                 "freestanding "+name+" symbols")
            need(obj.read_bytes()[:12] == bytes.fromhex("cffaedfe0c00000102000080"), "arm64e object")
            objects.append(obj)
            exports.update(names(defined))
        # LLD emits ARM64_ALL even for these arm64e objects. Check closure only.
        linked = tmp/("contact_"+tag+".dylib")
        subprocess.run(["ld64.lld-22", "-dylib", "-arch", "arm64e", "-platform_version", "ios",
                        "27.0", "27.0", "-o", linked, *objects], check=True)
        need(symbols(linked, "-gjU") == exports and not symbols(linked, "-uj"), "contact link symbols")
        need(linked.read_bytes()[:16] == bytes.fromhex("cffaedfe0c0000010000000006000000"),
             "ARM64_ALL link fixture")


def compile_host(tmp):
    env = dict(os.environ,TMPDIR=str(tmp))
    objects = []
    for src in (tmp/"reader.c",PANEL/"touch.c",HERE/"report.c",HERE/"packet.c",HERE/"delivery.c"):
        obj = tmp/(src.stem+".o")
        subprocess.run(["clang-22","-std=c11",*HOST,"-I",tmp,"-c",src,"-o",obj],env=env,check=True)
        objects.append(obj)
    exe = tmp/"test"
    subprocess.run(["clang++-22","-std=c++17",*HOST,"-I",tmp,HERE/"host.cpp",*objects,
                    "-o",exe],env=env,check=True)
    return exe


def host(tmp):
    return subprocess.check_output([compile_host(tmp)],text=True,
                                   env=dict(os.environ,TMPDIR=str(tmp))).strip()


class TestInput(unittest.TestCase):
    def test_topology(self):
        result = facts.topology()
        self.assertEqual(len(result["matched_fields"]),20)
        self.assertFalse(result["mount_verified"] or result["hardware_exercised"])

    def test_dependency(self):
        result = facts.dependency()
        self.assertEqual(result["submodule"],facts.HID)

    def test_objects(self):
        result = facts.objects()
        self.assertEqual(len(result["unmatched_strong"]),6)
        self.assertFalse(result["linked"])

    def test_arm64e(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            prepare(tmp)
            freestanding(tmp)

    def test_upstream_report3(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            prepare(tmp)
            text = host(tmp)
            self.assertIn("1048576 mask pairs",text)
            self.assertIn("57920 raw axis samples",text)
            print(text)


if __name__ == "__main__":
    unittest.main()
