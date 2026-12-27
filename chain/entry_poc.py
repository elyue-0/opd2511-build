"""Read-only ArmVirt observation of the unmodified DarwinBoot e27fa7b EL1 entry."""
import json
from pathlib import Path
import re
import struct

from entry import check, digest, emit

REV = "e27fa7b0708023282b7bc9850e2b913efe96b51c"
SRC = "b598a6dede1925669d887f9225c11676faaa8c4da4e1b57d27cd1ff1d2d48519"
CODE = "a1305cee0faece27ebb40b3af70c3dd59eb0b945ff135c29221710f96f9925ee"
SIZE = 0x100
REGS = ("pc", "sp", "cpsr", "SCTLR", "TCR_EL1", *("x"+str(i) for i in range(10)))


def locate(image, words):
    """Bind offsets below to the exact linked instructions and loaded image range."""
    # The integrated diagnostic lives in the EDK2 output directory itself.
    integrated = image.name == "QemuEntryLogger.efi"
    work = image.parents[5 if integrated else 3]
    staged = work/"Opd2511B22Pkg/Application/Entry.S"
    source = Path(__file__).resolve().parents[1]/"handoff/darwin/Entry.S"
    check(digest(source.read_bytes()) == digest(staged.read_bytes()) == SRC, "entry source drift")
    target = "QemuEntryLogger" if integrated else "QemuRamWitness"
    link, = work.glob(f"workspace/Build/**/OUTPUT/{target}.map")
    rva, length = re.findall(r"^([0-9a-f]+)\s+([0-9a-f]+)\s+\d+\s+.*?/Entry\.obj:\(\.text\.DarwinEnter\)$",
                             link.read_text(), re.M)[0]
    rva, length = int(rva, 16), int(length, 16)
    b = image.read_bytes()
    pe, = struct.unpack_from("<I", b, 60)
    check(b[pe:pe+6] == b"PE\0\0\x64\xaa", "unexpected PE machine")
    n, = struct.unpack_from("<H", b, pe+6)
    at = pe+24+struct.unpack_from("<H", b, pe+20)[0]
    section, = [p for p in range(at, at+40*n, 40) if b[p:p+8] == b".text\0\0\0"]
    size, va, raw_size, offset = struct.unpack_from("<4I", b, section+8)
    check(length == SIZE and va <= rva and rva+SIZE <= va+size and
          size <= raw_size and offset+raw_size <= len(b), "entry section bounds")
    start = offset+rva-va
    code = b[start:start+SIZE]
    check(digest(code) == CODE, "unexpected DarwinEnter code")
    base, extent = words[3:5]
    check(0x40000000 <= base and base+extent <= 0x80000000 and rva+SIZE <= extent and
          not base % 4096 and not rva % 4, "loaded EFI range")
    return base+rva, code


def read_regs(frame):
    hmp, regs = frame["qmp"], frame["rsp"]
    check(set(regs) == set(REGS), "incomplete entry registers")
    for key in ("pc", "sp", "cpsr", *REGS[5:]):
        name = ("X%02d" % int(key[1:]) if key.startswith("x") else
                "PSTATE" if key == "cpsr" else key.upper())
        match = re.search(r"\b"+name+r"=([0-9a-fA-F]+)", hmp)
        check(match and regs[key] == int(match[1], 16), "entry QMP mismatch "+key)
    return regs


def lines(ctr, pc):
    stride = 4 << ((ctr >> 16) & 15)
    check(16 <= stride <= 256, "unexpected virtual cache line")
    return stride, range(pc & -stride, pc+SIZE, stride)


def validate(out, image, words, args, entry, pa, count, initial, *, stack_pages=48):
    pc, code = locate(image, words)
    check((out/"poc-code.bin").read_bytes() == code, "entry code differs in RAM")
    frames = json.loads((out/"poc-stops.json").read_text())
    check(2 <= len(frames) <= 32, "entry stop count")
    rows = [read_regs(f) for f in frames]
    stride, addresses = lines(rows[1]["x6"], pc)
    # Offsets are valid only for CODE. Each stop on DC CVAC is followed
    # by a single step so a resume never counts a breakpoint twice.
    offsets = [0, 8, 0x18, 0x8c, 0x98, 0xa8] + [0xc4]*len(addresses) + [0xd8, 0xe8, 0xfc]
    check([r["pc"]-pc for r in rows] == offsets, "entry instruction coverage")
    old, new = words[8], words[8] & ~0x1005
    sp = rows[0]["sp"]
    check(type(stack_pages) is int and stack_pages in (48,80) and
          (stack_pages == 48 or image.name == "QemuEntryLogger.efi") and
          40*4096 <= sp-words[2] < stack_pages*4096 and sp % 16 == 0, "entry stack")
    for i, r in enumerate(rows):
        check([r["x"+str(j)] for j in range(4)] == [args, entry, pa, count] and
              r["sp"] == sp and r["TCR_EL1"] == words[9], "entry argument drift")
        check(r["SCTLR"] == (new if i == len(rows)-1 else old), "entry SCTLR transition")
        if i:
            check(r["cpsr"] & 0x3c0 == 0x3c0, "entry exception mask")
        if i >= 2:
            check((r["x6"], r["x7"]) == (stride, stride-1), "entry line arithmetic")
    check(all(r["x4"] == r["x5"] == 0 for r in rows[:4]), "unexpected diagnostic framebuffer")
    check(rows[4]["x4"] == pa & -stride and rows[4]["x5"] == pa+count and
          rows[5]["x4"] == (pa+count+stride-1) & -stride, "payload cache bounds")
    for r, address in zip(rows[6:-3], addresses):
        check((r["x8"], r["x9"]) == (address, pc+SIZE), "entry cache line coverage")
    check(all((r["x8"], r["x9"]) == (addresses[-1]+stride, pc+SIZE) for r in rows[-3:]),
          "incomplete code clean")
    check(rows[-2]["x4"] == rows[-1]["x4"] == new and
          (initial["pc"], initial["sp"], initial["SCTLR"]) == (entry, sp, new), "final branch")
    return dict(revision=REV, code_sha256=CODE, loaded_pc=hex(pc), entry_bytes=SIZE,
                ctr_el0=hex(rows[1]["x6"]), stride=stride, lines=[hex(a) for a in addresses],
                payload_bytes=count, stops=len(rows), framebuffer_passed=False,
                scope="ArmVirt instruction path only")


def capture(g, q, out, image, words):
    pc, code = locate(image, words)
    frames = []

    def stop(delta):
        g.until(pc+delta)
        regs = {k:g.read(k) for k in REGS}
        hmp = q.call("human-monitor-command", **{"command-line":"info registers"})
        frames.append(dict(rsp=regs, qmp=hmp))
        return read_regs(frames[-1])

    stop(0)
    q.call("pmemsave", val=pc, size=SIZE, filename=str(out/"poc-code.bin"))
    check(g.memory(pc, SIZE) == code == (out/"poc-code.bin").read_bytes(), "entry VA/PA mismatch")
    _, addresses = lines(stop(8)["x6"], pc)
    for off in (0x18, 0x8c, 0x98, 0xa8):
        stop(off)
    for address in addresses:
        check(stop(0xc4)["x8"] == address, "wrong cache maintenance address")
        g.step()
        check(g.read("pc") == pc+0xc8, "DC CVAC did not retire")
    for off in (0xd8, 0xe8, 0xfc):
        stop(off)
    emit(out/"poc-stops.json", frames)
