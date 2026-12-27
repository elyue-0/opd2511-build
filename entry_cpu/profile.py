"""Read-only OPD2511 CPU evidence. No device access or secondary CPU admission."""
import argparse
import json
from pathlib import Path
import struct

from board_entry_memory import check as records
from entry_board.reproduce import REL
from entry_cpu import audit as a
from physical import check as archive
from physical.check import need

PHASE0 = "97fd20c931b5fa1913e79ee3bd6c90a99a04b223fa252bc6c7f3b5ab0b91a081"
ARCH = "c68643a546321a58affa2198b03bb81eb8b1d21108d4a96669705fb63ac96ef1"
LAB = records.WORK/"entry-integration"
OLD = LAB/"run-v8lmcOmz"
WORK = LAB/"run-vGojFqqA"
IMAGES = {
    "0xd68e303d":(records.SEALED/"BoardPanelObserver.efi",
                  "3fade3aaa23c32ec4a4ca0ac1f713583e54199f2f5ffb40d7a2600b2b3181742"),
    "0xd9f319bc":(OLD/REL/"BoardEntryLogger.efi",
                  "89ada3888649b63bfce6ef493c4eeaf62f0804cf188ba894dc88d0842aa1687c"),
    "0xd6681808":(WORK/REL/"BoardEntryLogger.efi",
                  "ee079b5e8fc18eda8e33122682ad1774ac8f41c2e7863678dfe0fef38bc68192"),
}
DIRECT = dict(CURRENTEL=4, MIDR_EL1=0x512f0021, SCTLR_EL1=0x30d0198d, TCR_EL1=0x480803514)
# B8 has no MMFR3. Its value below comes from the exact PE predicate.
MMFR3_REQUIRED = 0x1000000000000000
# Linux prints the constant 8 for "CPU architecture", not MIDR[19:16].
FIELDS = {"CPU implementer": (24,8), "CPU variant": (20,4), "CPU part": (4,12),
          "CPU revision": (0,4)}
MASK = sum(((1<<n)-1)<<s for s,n in FIELDS.values())


def android(raw, midr):
    """Read only the CPU model fields and common feature list. No serial output."""
    cpus = {}
    row = None
    for line in raw.decode("ascii").splitlines():
        field, sep, raw_value = line.partition(":")
        key = field.strip()
        if not sep or key not in (*FIELDS, "processor", "Features"):
            continue
        if key == "processor":
            index = int(raw_value)
            need(index not in cpus, "duplicate CPU")
            row = cpus[index] = {}
        else:
            need(row is not None and key not in row, "orphan or duplicate CPU field")
            row[key] = raw_value.strip()
    need(set(cpus)==set(range(8)), "Android CPU set")
    common, groups = None, {}
    for i in range(8):
        row = cpus[i]
        need(set(row)==set(FIELDS)|{"Features"}, "incomplete Android CPU")
        features = row["Features"].split()
        if common is None:
            common = set(features)
        need(len(features)==len(common) and set(features)==common and
             {"paca","pacg","bti"}<=common, "unexpected common Android features")
        known = 0
        for field,(shift,width) in FIELDS.items():
            v = int(row[field],0)
            need(0<=v<1<<width, "CPU field out of range")
            known |= v<<shift
        groups.setdefault(known, []).append(i)
    need(groups=={0x51200021:list(range(6)), 0x51300021:[6,7]}, "phase0 model drift")
    need(midr & MASK in groups, "no matching Android CPU model")
    return dict(cpuinfo_sha256=PHASE0,midr_known_mask=hex(MASK),
                android_common_hwcap_subset=["paca","pacg","bti"],
                models=[dict(known_midr_bits=hex(bits),processors=ids,
                             consistent_with_b8_midr=bits==(midr & MASK))
                        for bits,ids in groups.items()])


def guard(ins,text):
    # Disassembly already validates that the PE entry equals the start of .text.
    # The first unconditional service-independent check dominates the Run call.
    need(min(ins)==0x1000, "unexpected PE entry")
    a.ops(ins,0x1000,["stp x19, x20, [sp, #-0x20]!","stp x29, x30, [sp, #0x10]",
                      "add x29, sp, #0x10","sub sp, sp, #0x50","mov x19, x0",
                      "mov x0, #0x2","movk x0, #0x8000, lsl #48"])
    need(ins[0x1034].startswith("adrp x9, ") and all(
         ins[pc].startswith("adrp x0, ") and ins[pc+4].startswith("add x0, x0, #")
         and a.dest(ins,pc+8)==0x1774 for pc in (0x104c,0x106c,0x1078)),
         "entry console paths")
    a.ops(ins,0x101c,["cbz x1, 0x105c","ldr x8, [x1, #0x40]","mov x20, x1",
                      "cbz x8, 0x105c","ldr x9, [x20, #0x60]","cbz x9, 0x105c"])
    a.ops(ins,0x1038,["add x0, sp, #0x8","str x8, [x9, #0x20]","bl 0x1668",
                      "and w8, w0, #0xff","tbnz w8, #0x0, 0x106c"])
    a.ops(ins,0x1054,["bl 0x1774","mov x0, #-0x7ffffffffffffffd","add sp, sp, #0x50",
                      "ldp x29, x30, [sp, #0x10]","ldp x19, x20, [sp], #0x20","ret"])
    a.ops(ins,0x1084,["ldr x1, [x20, #0x60]","mov x0, x19","bl 0x17b4"])
    a.pinned(ins,text,0x1668,0x10c,{},ARCH,"Arch")
    a.ops(ins,0x1668,["mrs x8, CurrentEL","cmp x8, #0x4","str x8, [x0]","b.ne 0x1768",
                      "mrs x8, MIDR_EL1","str x8, [x0, #0x8]","mrs x8, SCTLR_EL1",
                      "str x8, [x0, #0x10]","mrs x8, TCR_EL1","str x8, [x0, #0x18]",
                      "mrs x9, ID_AA64MMFR3_EL1","str x9, [x0, #0x20]"])
    t,m,s = (DIRECT[key] for key in ("TCR_EL1","MIDR_EL1","SCTLR_EL1"))
    # CCMP's false NZCV literal has Z clear. One mismatch forces all subsequent
    # equality tests to fail and takes the zero-result branch at 0x173c.
    a.ops(ins,0x1708,[f"mov x8, #{MMFR3_REQUIRED:#x}","cmp x9, x8",
                      f"mov x8, #{t&65535:#x}","ldr x9, [x0, #0x8]",
                      f"movk x8, #{t>>16&65535:#x}, lsl #16",f"movk x8, #{t>>32:#x}, lsl #32",
                      "ccmp x11, x8, #0x0, eq",f"mov w8, #{s&65535:#x}",
                      f"movk w8, #{s>>16:#x}, lsl #16","ccmp x10, x8, #0x0, eq",
                      f"mov w8, #{m&65535:#x}",f"movk w8, #{m>>16:#x}, lsl #16",
                      "ccmp x9, x8, #0x0, eq","b.ne 0x1768"])
    a.ops(ins,0x1760,["mov w8, #0x1","b 0x176c","mov w8, wzr","mov w0, w8","ret"])
    need([pc for pc,q in a.paths.edges(ins) if q==0x17b4]==[0x108c], "alternate Run entry")
    return text[0x668:0x774]


def correlate(registers,observation,raw):
    need(all(int(registers[k],16)==v for k,v in DIRECT.items()), "B8 entry profile")
    absent = ("ID_AA64MMFR3_EL1","ID_AA64PFR1_EL1","ID_AA64ISAR1_EL1","ID_AA64ISAR2_EL1")
    need(not set(absent)&registers.keys(), "revisit new register evidence")
    r = observation["readings"]
    need(observation["label"]=="0xd68e303d" and observation["xnu_tested"] is False
         and observation["fixed_center"] and r["mpidr"]=="0x80000000"
         and r["counter_hz"]==19200000, "third observation scope")
    return dict(status="ARCHIVED_ENTRY_CPU_CONSISTENT", physical_handoff="HOLD",
                b8_direct={k:hex(v) for k,v in DIRECT.items()}, b8_absent=list(absent),
                third_optical=dict(mpidr=r["mpidr"],counter_hz=r["counter_hz"],xnu_tested=False),
                shared_arch=dict(rva=0x1668,bytes=0x10c,sha256=ARCH,
                                 board_images={label:digest for label,(_,digest) in IMAGES.items()},
                                 required_mmfr3=hex(MMFR3_REQUIRED),mmfr3_direct_sample=False),
                android=android(raw,DIRECT["MIDR_EL1"]),
                scope="MMFR3 inferred only given the sealed observer and its normal control flow. "
                      "Common Android HWCAPs do not determine firmware permissions, CPU affinity, "
                      "register values at handoff or secondary CPU compatibility.")


def review(root=records.ARCHIVE):
    observation = records.third_observation()
    env = archive.read(archive.B28/"evidence/reservation-adjudication.json",archive.RANGES)
    digest = env["source_hashes"]["upload/bootenv.json"]
    registers = archive.read(archive.B8/"bootenv.json",digest)["cpu"]["registers"]
    path = archive.match(root/"phase0","capture-*/cpuinfo.txt",PHASE0)
    raw = records.sealed(path,PHASE0)
    bodies = []
    for label,(p,h) in IMAGES.items():
        data = records.sealed(p,h)
        n = int(label,16)
        need(data.count(struct.pack("<III",0x4d44504f,n,n^0xffffffff))==1, "observer label")
        bodies.append(guard(*a.paths.disassemble(data)))
    need(bodies[0]==bodies[1]==bodies[2], "inconsistent Arch bodies")
    return correlate(registers,observation,raw) | {"bootenv_sha256":digest}


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--records",type=Path,default=records.ARCHIVE)
    print(json.dumps(review(ap.parse_args().records),indent=2))
