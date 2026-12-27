"""Adversarial host checks of the pinned guarded pair. Never writes a PE or runs a guest."""
import copy
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from board_entry_memory import prelog
from entry_board import labels
from entry_board.reproduce import REL
from entry_cpu import audit as a, stage, trials
from entry_windows import stage as memory_stage

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT/"m1-work/entry-integration"
WORK = LAB/"run-vGojFqqA"
OLD = LAB/"run-v8lmcOmz"
PIN = "2ce34f7c7f83c7399c6f0744800647e58f9c52efbefdca8209110134ee3a452e"
IMAGES = {
    "Board":"ee079b5e8fc18eda8e33122682ad1774ac8f41c2e7863678dfe0fef38bc68192",
    "Qemu":"b7de6516224dc680f7f647dda349e70d5ce543926ae07681c5484fc878563258",
}
EVIDENCE = Path(os.getenv("OPD_EL1_TRIALS", ROOT/"round4/a02/trials"))
RECEIPT = "b0fee81a4e666959eb995f3cd2740c8d6bfe63d7f7d9453c79df9380e79226ac"


class Stage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.app = self.work/labels.APP
        self.app.mkdir(parents=True)
        self.library = self.app.parent/"Library"
        self.library.mkdir()
        for name in ("Application/Common.c", "Application/Stack.S", "Library/Visual.h"):
            shutil.copyfile(OLD/labels.PKG/name, self.app.parent/name)

    def test_exact_regeneration(self):
        memory_stage.harden(self.work)
        stage.harden(self.work)
        for name in ("Common.c", "Stack.S"):
            self.assertEqual((self.app/name).read_bytes(), (WORK/labels.APP/name).read_bytes())
        with self.assertRaises(ValueError):
            stage.harden(self.work)

    def test_fresh_stage_only(self):
        with self.assertRaisesRegex(ValueError, "late map"):
            stage.harden(self.work)
        memory_stage.harden(self.work)
        (self.work/"input.json").touch()
        with self.assertRaisesRegex(ValueError, "fresh"):
            stage.harden(self.work)

    def test_redirected_output(self):
        memory_stage.harden(self.work)
        os.link(self.app/"Stack.S", self.work/"other")
        with self.assertRaisesRegex(ValueError, "shared"):
            stage.harden(self.work)

    def test_source_anchor_rejections(self):
        memory_stage.harden(self.work)
        common, stack = ((self.app/p).read_bytes() for p in ("Common.c", "Stack.S"))
        for wrong in (common+stage.WORKER.encode(), common.replace(b"REG(Raw,DAIF);", b""),
                      common+b"->ExitBootServices(", common+stage.SCREEN.encode()):
            with self.assertRaises(ValueError):
                stage.stage_sources(wrong, stack)
        with self.assertRaises(ValueError):
            stage.stage_sources(common, stack+b"\n")


class Linked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        files = {role:WORK/REL/(role+"EntryLogger.efi") for role in IMAGES}
        bound = labels.validate(WORK, PIN, files)
        cls.targets = {}
        ref = a.pe.reference(prelog.KERNEL, prelog.DIGEST)
        meta = a.audit_kernel(prelog.KERNEL, require_standalone=True)
        for role, path in files.items():
            data = path.read_bytes()
            digest = IMAGES[role]
            a.need(bound["targets"][role]["pe_sha256"] == digest, "different reviewed profile")
            result = a.review(data, ref, role, meta, pe_digest=digest)
            ins, text = a.paths.disassemble(data)
            cls.targets[role] = ins, text, result

    def test_service_and_vector_layout(self):
        for ins, text, report in self.targets.values():
            s = report["sites"]
            self.assertEqual(report["physical_handoff"], "HOLD")
            self.assertEqual(report["available_stack_bytes"],
                             dict(initial_map=163632, late_map=163600, exit=163680))
            self.assertEqual(s["raw"]+4, s["mask"])
            self.assertEqual(s["vbar"]+32, s["status"])
            self.assertEqual(s["vectors"], 0x5800)
            self.assertEqual(s["map_scratch"], 0x1913850)
            self.assertEqual(text[s["vectors"]-min(ins):], a.VECTORS)

    def test_frozen_cannot_substitute(self):
        for role in IMAGES:
            data = (OLD/REL/(role+"EntryLogger.efi")).read_bytes()
            ins, text = a.paths.disassemble(data)
            with self.assertRaisesRegex(ValueError, "stack"):
                a.flow_audit(ins, text, a.scratch_page(data), role)

    def test_ebs_safety(self):
        for role, (ins,text,report) in self.targets.items():
            x = report["sites"]["exit"]
            for delta in (-12,-8,-4,0,*range(4,80,4),88,92,96,100):
                with self.subTest(role=role, delta=delta), self.assertRaises(ValueError):
                    a.takeover(ins | {x+delta:"nop"}, text, x)
            for delta, changed in ((8,"msr DAIFSet, #0x3"), (12, "adr x9, 0x5804"),
                                   (32, f"b.ne {x+36:#x}"), (48, f"cbnz x0, {x+80:#x}"),
                                   (64,"add x9, x9, #0x20"), (76,"dmb sy")):
                with self.subTest(role=role, changed=changed), self.assertRaises(ValueError):
                    a.takeover(ins | {x+delta:changed}, text, x)

    def test_all_slots_and_padding(self):
        for role, (ins,text,report) in self.targets.items():
            s = report["sites"]
            for delta in (*range(0,2048,128), 2047):
                other = bytearray(text)
                other[s["vectors"]-min(ins)+delta] ^= 1
                with self.subTest(role=role, delta=delta), self.assertRaisesRegex(ValueError, "vector"):
                    a.takeover(ins, other, s["exit"])

    def test_map_and_stack_integrity(self):
        for role, (ins,text,report) in self.targets.items():
            s = report["sites"]
            w, x = s["worker"], s["exit"]
            def check(program=ins, body=text, scratch=s["map_scratch"]):
                a.service_calls(program, body, w, x, s["final_map"], scratch, s["vectors"], role)
            for pc in (w, w+12, w+0x28, w+0x3c, w+0xe4, x-0x70, x-0x60, x-0x4c, x-0x44):
                with self.subTest(role=role, pc=pc), self.assertRaises(ValueError):
                    check(program=ins | {pc:"nop"})
            with self.assertRaises(ValueError):
                check(scratch=s["map_scratch"]+4096)
            # Corrupt a stack floor, one descriptor field per row and both
            # map captures in isolated host buffers. No PE is reassembled.
            for pc in (s["room"]+0x28, s["capture"], s["final_map"],
                       s["vector_check"]+0x7c, s["late_map"]+0x44,
                       *(s["late_map"]+i for i in range(0xd4,0x115,0x10))):
                other = bytearray(text)
                other[pc-min(ins)] ^= 1
                with self.subTest(role=role, pc=pc), self.assertRaises(ValueError):
                    check(body=other)

    def test_failure_and_bypass(self):
        for role, (ins,text,report) in self.targets.items():
            s = report["sites"]
            for pc,op in ((s["failure"]+8,"ret"), (s["hold"],"ret"),
                          (s["post_verify"]-4,"mov w1, #0x1"),
                          (s["final_daif"]+4, "cmp x8, #0xc0"),
                          (s["failure"]+12, f'b {s["status"]:#x} <unexpected>')):
                with self.subTest(role=role, pc=pc), self.assertRaises(ValueError):
                    a.flow_audit(ins | {pc:op}, text, s["map_scratch"], role)

    def test_immutable_qemu_records(self):
        raw = (EVIDENCE/"receipt.json").read_bytes()
        self.assertEqual(a.sha(raw), RECEIPT)
        receipt = json.loads(raw)
        self.assertEqual((receipt["images"],receipt["manifest"]), (IMAGES,PIN))
        for role, (ins,text,report) in self.targets.items():
            base = trials.BASES[role]
            sites = report["sites"]
            for sp in (0,1):
                for error in (False,True):
                    unit = trials.fixture(text, min(ins), sites, sp, error)
                    name = f"{role}-sp{sp}-"+("error" if error else "success")
                    row = (EVIDENCE/(name+".json")).read_bytes()
                    self.assertEqual(a.sha(row), receipt["evidence_sha256"][name])
                    ev = json.loads(row)
                    def verify(evidence):
                        return trials.verify(evidence, unit, sites, base, sp, error)
                    self.assertEqual(verify(ev), receipt["cases"][name])
                    for stop, field in (("raw","sp"), ("status","VBAR"), ("endpoint","x0"),
                                        ("vector","ELR_EL1"), ("step","pc")):
                        changed = copy.deepcopy(ev)
                        changed["stops"][stop]["registers"][field] ^= 4
                        with self.subTest(case=name, stop=stop), self.assertRaises(ValueError):
                            verify(changed)
                    for field, value in (("blocks", [{}]), ("exceptions", []), ("unit_sha256", "")):
                        with self.subTest(case=name, field=field), self.assertRaises(ValueError):
                            verify(ev | {field:value})


if __name__ == "__main__":
    unittest.main()
