"""Trace the pinned libsyscall time wrappers through a test-only EL0/SVC/EL1 fixture."""
from hashlib import sha256
import json
import secrets
import struct
import subprocess

from board_timing import optional as opt
from board_timing.check import CPU, audit, mem, need
from board_timing.isolated import END, LOAD, STACK, guest, inspect

TREE, ARGS, COMM, SP0 = 0x40600000, 0x40620000, 0x40640000, 0x41fc0000
MACHINE = "osfmk/arm64/machine_routines.c"
COMMPAGE = "osfmk/arm/commpage/commpage.c"
TRAPS = "osfmk/arm64/sleh.c"
PINS = {
    MACHINE: "cf834e617d3d6030f14135bf87dcd1f935378cae094938fda6282b4028b03c0f",
    COMMPAGE: "a45cefa97bbd12e2c73df3fef70e92c567c09b8cd58f7f0124bd1665bd3010e9",
    TRAPS: "7e7560b3d0e666847c1167b83fe83da686ab171e0f48df9574db97f81e569402",
    "libsyscall/wrappers/mach_absolute_time.s": "1b2251edb17a5b2d5aab5398929c54a0f8feaed2d4b9bd3452748ec340aec053",
    "libsyscall/wrappers/mach_continuous_time.c": "5644ab22a20a1b09af5840ff18503cbe12c142c6eaf7acafaa4eed9b0e4b7e5c",
    "osfmk/arm/cpu_capabilities.h": "8936b19289b96b6249719fa641c29d31a2050cd7db39e4dc0e8b741b14f2975d",
    "osfmk/arm/rtclock.c": "ee244d13167783264460df675a42aee93ecd005804c12ce75e2f5455c98f85ec",
    "osfmk/mach/arm/traps.h": "89b57023b39993c90722427dfdf934bfc21c43bc62b4ff77d18418a9a1a966e8",
    "osfmk/mach/arm/vm_param.h": "18588c3f9f04e5251f63774ac485a9818edde97db929ff4eb29187436af0b428",
    "osfmk/mach/kern_return.h": "2d4b89f7cf91cf7bffafe457cdba8884c3f2e5596a9ef7d5e4a9ea4b239558d8",
    "osfmk/arm64/proc_reg.h": "6034310e47ffc5a127fde6ba4fc61c0669b2fffec146cfcb36beb920b2ff3525",
    "pexpert/gen/bootargs.c": "d1e3aba9f4e36ae257b1c034be43aa7b0f5d132be9b10ea615c59b25fde47abf",
}
CONTROLS = {
    "native19": ("test-mcuwef85", "a3bda775b7a74c96cedc77e0d6faebda44d4ae7bc80432e12eb83ff1be2eb881"),
    "scaled24": ("test-ukjspwvx", "f4c89b146c4023e76b7c9a7df8c11f8f5bf7b5318ee55945c1c20bf0684d3d3d"),
}


def control(mode):
    case, digest = CONTROLS[mode]
    folder = audit.WORKSPACE / "build-ci/chain" / case
    record = json.loads(mem.sealed(folder / "result.json", digest))
    blob = mem.sealed(folder / "qemu.adt", record["files"]["qemu.adt"])
    need(record["timebase"] == mode and record["cntfrq_hz"] == 19_200_000 and
         record["adt_va_sha256"] == sha256(blob).hexdigest(), "archived timer input")
    return blob


def wide_control(dt, original):
    # Preserve the recorded values. 36 bytes per empty property advance
    # the ADT by four mod eight, as does changing a u32 to a u64.
    tree = audit.parse_adt(original)
    fields = ("timebase-frequency", "bus-frequency", "clock-frequency")
    props = {}
    for name, value in tree[CPU].items():
        if name in fields:
            need(len(value) == 4, "expected a recorded u32")
            props["test-pad-" + name] = b""
            value += bytes(4)
        props[name] = value
    tree[CPU] = props
    blob = audit.pack_adt(dt, tree)
    need(audit.parse_adt(blob) == tree, "unaligned control round trip")
    positions = {}
    for field in fields:
        header = field.encode().ljust(32, bytes(1)) + struct.pack("<I", 8)
        need(blob.count(header) == 1, "missing or ambiguous wide clock")
        start = blob.index(header) + len(header)
        need(start % 8 == 4 and blob[start:start + 8] == props[field], "expected unaligned u64")
        positions[field] = start
    return blob, positions


def fragments(work):
    preamble = mem.sealed(opt.HERE / "clock_arm64e.c",
                          "6d807af1ecc34add3bef3cf567772d10a55cf25bde85cf0fe646a4dae81d9717")
    (work / "secure.inc").write_bytes(preamble.split(b'#include "clock_info.h"', 1)[0])
    sources = {k: mem.sealed(opt.XNU / k, digest).decode().splitlines(True) for k, digest in PINS.items()}

    def lines(name, *spans):
        return "".join("".join(sources[name][start-1:end]) for start, end in spans)

    constants = (f"#define _COMM_PAGE_START_ADDRESS {COMM:#x}\n#define OPD_SP0 {SP0:#x}\n" +
                 lines("osfmk/arm/cpu_capabilities.h", (41, 44), (345, 347), (350, 350), (352, 352)) +
                 lines("osfmk/mach/arm/traps.h", (36, 36)) + lines("osfmk/mach/arm/vm_param.h", (428, 428)) +
                 lines("osfmk/mach/kern_return.h", (72, 72), (298, 298)) +
                 lines("osfmk/arm64/proc_reg.h", (2921, 2922)))
    parts = {
        "constants": constants,
        "args": lines("pexpert/gen/bootargs.c", (35, 198), (320, 499)),
        "continuous": lines("libsyscall/wrappers/mach_continuous_time.c", (57, 129)),
        "routines": lines(MACHINE, (2699, 2702), (2714, 2740), (478, 486), (509, 519),
                          (551, 571), (2790, 2844)),
        "absolute": lines("osfmk/arm/rtclock.c", (165, 261)),
        "case": lines(TRAPS, (2859, 2861)),
        "trap": lines(TRAPS, (2886, 2908)),
        "commpage": lines(COMMPAGE, (984, 990), (1065, 1076)),
        "publish": lines(COMMPAGE, (151, 151), (156, 156)),
        "cntkctl": lines(MACHINE, (2993, 2998)),
        "user": lines("libsyscall/wrappers/mach_absolute_time.s", (227, 287)),
    }
    for name, source in parts.items():
        (work / (name + ".inc")).write_text(source)


def build(work):
    fragments(work)
    compile_cmd = ["clang-22", "-target", "arm64e-apple-macos13", "-ffreestanding", "-Werror",
                   "-I", work, "-c"]
    subprocess.run([*compile_cmd, "-mgeneral-regs-only", "-mstrict-align", "-O2", "-std=gnu11", "-fno-builtin",
                    opt.HERE / "user_clock.c", "-o", work / "user.o"], check=True, timeout=30)
    subprocess.run([*compile_cmd, opt.HERE / "user_vector.S", "-o", work / "vector.o"], check=True, timeout=30)
    subprocess.run(["ld64.lld-22", "-arch", "arm64e", "-platform_version", "macos", "13.0", "13.0",
                    "-pagezero_size", hex(LOAD), "-e", "_opd_start", "user.o", "vector.o", "-o", "user.macho"],
                   cwd=work, check=True, timeout=30)
    return inspect(work, "user")


def layout(image, segs, out):
    sym = {s: int(a, 16) for a, _, s in (line.split() for line in out.splitlines())}
    for name in ("_opd_start", "_opd_vectors", "_svc_eret", "_opd_kernel_time", "_user_start", "_user_between",
                 "_user_after", "_mach_absolute_time", "_mach_absolute_time_kernel", "_mach_continuous_time",
                 "_panic", "___stack_chk_fail"):
        lo, hi = segs[b"__TEXT"]
        need(lo <= sym[name] < hi and sym[name] % 4 == 0, f"text symbol {name}")
    for name in ("_opd_trap_count", "_native_timebase_traps", "_gPEClockFrequencyInfo", "___stack_chk_guard",
                 "_ml_timebase_scale_num", "_ml_timebase_scale_den"):
        lo, hi = segs[b"__DATA"]
        need(lo <= sym[name] and sym[name] + (200 if name == "_gPEClockFrequencyInfo" else 8) <= hi,
             f"data symbol {name}")

    def counter(name):
        start = sym[name]
        end = min(a for a in sym.values() if a > start)
        sites = [a for a in range(start, end, 4) if struct.unpack_from("<I", image, a-LOAD)[0] & ~31 == 0xd53be040]
        need(len(sites) == 1, f"CNTVCT_EL0 in {name}")
        return sites[0]

    sym["EL0"] = counter("_mach_absolute_time")
    sym["EL1"] = counter("_opd_kernel_time")
    need(sym["_opd_vectors"] % 2048 == 0, "VBAR alignment")
    raw = sym["_mach_absolute_time_kernel"] - LOAD
    need(struct.unpack_from("<2I", image, raw+4) == (0xd4001001, 0xd65f03c0), "SVC/RET")
    return sym


def read_time(g, syms, scaled, continuous, offset, asleep, scale):
    g.until(syms["_mach_absolute_time"])
    sp = g.read("sp")
    need(g.read("cpsr") & 0x3cf == 0x3c0 and sp % 16 == 0 and
         (SP0 - 256 <= sp < SP0 if continuous else sp == SP0), "EL0 caller")
    if scaled:
        g.until(syms["_opd_vectors"] + 0x400)
        return_pc = syms["_mach_absolute_time_kernel"] + 8
        need(g.read("ESR_EL1") == 0x56000080 and g.read("ELR_EL1") == return_pc and
             g.read("x16") == 0xfffffffd and g.read("cpsr") & 15 == 5 and
             g.read("SPSR_EL1") & 0x3cf == 0x3c0 and g.read("SP_EL0") == sp, "EL0 SVC")
        kernel_sp = g.read("sp")
        need(STACK - 4096 < kernel_sp <= STACK and kernel_sp % 16 == 0, "EL1 SP")
        saved = [g.read(f"x{i}") for i in range(1, 31)]
    site = syms["EL1" if scaled else "EL0"]
    g.until(site)
    word = int.from_bytes(g.memory(site, 4), "little")
    need(word & ~31 == 0xd53be040 and word & 31 != 31 and
         g.read("cpsr") & 15 == (5 if scaled else 0), "counter sampling")
    g.step()
    sample = g.read(f"x{word & 31}")
    absolute = sample * scale[0] // scale[1] + offset
    if scaled:
        g.until(syms["_svc_eret"])
        need(g.read("x0") == absolute and g.read("sp") == kernel_sp and
             [g.read(f"x{i}") for i in range(1, 31)] == saved, "SVC result or context")
        g.step()
        need(g.read("pc") == return_pc and g.read("sp") == sp and
             g.read("cpsr") & 0x3cf == 0x3c0, "ERET")
    g.until(syms["_user_after" if continuous else "_user_between"])
    count = int(scaled) * (1 + int(continuous))
    for name in ("_opd_trap_count", "_native_timebase_traps"):
        need(g.memory(syms[name], 8) == struct.pack("<Q", count), "M1 trap accounting")
    result = g.read("x0")
    need(sample > 0 and result == absolute + (asleep if continuous else 0) and
         g.read("sp") == SP0 and g.read("cpsr") & 0x3cf == 0x3c0 and
         g.read("ESR_EL1") == (0x56000080 if scaled else 0), "EL0 return")
    return dict(sample=sample, result=result, traps=count)


def call(work, syms, text, blob, target, offset, asleep, explicit_zero):
    scaled = bool(target)
    command = "-v" + (f" timebase-hz={target}" if scaled else "") + (" timebase-user=0" if explicit_zero else "")
    need(target in (0, 24_000_000) and len(blob) < ARGS-TREE, "test parameters")
    expected = opt.observe(work, blob, target)
    scale = (5, 4) if scaled else (1, 1)
    need(expected[-2:] == scale and expected[2] == expected[9] == (target or 19_200_000), "PE oracle")
    (work / "args.bin").write_bytes(command.encode() + b"\0")
    (work / "tree.bin").write_bytes(blob)
    with guest(work, "user", files=(("tree.bin", TREE), ("args.bin", ARGS))) as g:
        guard = secrets.randbits(64) or 1
        guards = [syms["_opd_vectors"] + pos for pos in range(0, 2048, 128) if not scaled or pos != 0x400]
        guards.extend((syms["_panic"], syms["___stack_chk_fail"], END, syms["EL0" if scaled else "EL1"]))
        for address in guards:
            need(g.request(f"Z1,{address:x},4") == "OK", "fault guard")
        for reg, value in (("sp", STACK), ("x0", TREE), ("x1", len(blob)), ("x2", ARGS), ("x3", guard),
                           ("x4", offset), ("x5", asleep), ("x30", END), ("pc", syms["_opd_start"])):
            g.write64(reg, value)
        g.until(syms["_pe_identify_machine"])
        for i in range(0, len(blob), 512):
            chunk = blob[i:i + 512]
            need(g.memory(TREE + i, len(chunk)) == chunk, "ADT transfer")
        need(g.memory(ARGS, len(command) + 1) == command.encode() + b"\0", "boot args transfer")
        g.until(syms["_user_start"])
        need(g.read("VBAR") == syms["_opd_vectors"] and g.read("SCTLR") & 3 == 2 and
             g.read("CNTKCTL") & 3 == 3 and g.read("CNTFRQ_EL0") == 19_200_000 and
             g.memory(syms["___stack_chk_guard"], 8) == struct.pack("<Q", guard), "CPU state")
        info = g.memory(syms["_gPEClockFrequencyInfo"], 200)
        factors = b"".join(g.memory(syms["_ml_timebase_scale_" + k], 4) for k in ("num", "den"))
        need(opt.CLOCK.unpack(info + factors) == expected, "PE disagrees with sanitized host")
        published = struct.unpack("<QBB6xQ", g.memory(COMM + 0x88, 24))
        need(published == (offset, int(not scaled), 0, asleep), "commpage publication")
        first, second = [read_time(g, syms, scaled, continuous, offset, asleep, scale)
                         for continuous in (False, True)]
        need(second["sample"] >= first["sample"], "counter reversal")
        for i in range(0, len(text), 512):
            chunk = text[i:i + 512]
            need(g.memory(LOAD + i, len(chunk)) == chunk, "changed __TEXT")
        return dict(args=command, adt_sha256=sha256(blob).hexdigest(), scale=scale, commpage=published,
                    absolute=first, continuous=second, svc=-3 if scaled else None)


def run():
    with opt.laboratory() as (dt, work, _):
        _, blob = opt.board_input(dt)
        image, segs, symbols = build(work)
        syms = layout(image, segs, symbols)
        text = image[:segs[b"__TEXT"][1] - LOAD]
        rows = {}
        for mode in CONTROLS:
            target = 24_000_000 if mode == "scaled24" else 0
            archived = control(mode)
            wide, positions = wide_control(dt, archived)
            need(opt.observe(work, archived, target) == opt.observe(work, wide, target), "changed rates")
            for name, adt, offset, asleep, explicit in (
                ("board", blob, 0, 0, False),
                ("board-zero-flag", blob, 0x1000000abcdef, 0x200000001, True),
                ("archived-adt", archived, 0x1000000abcdef, 0x200000001, False),
                ("unaligned-u64", wide, 0x1000000abcdef, 0x200000001, False),
            ):
                row = call(work, syms, text, adt, target, offset, asleep, explicit)
                if name == "unaligned-u64":
                    row["u64_offsets"] = positions
                rows[f"{name}-{mode}"] = row
        return dict(macho_sha256=sha256(image).hexdigest(), text_sha256=sha256(text).hexdigest(),
                    counter_sites={level: hex(syms[level]) for level in ("EL0", "EL1")}, cases=rows,
                    physical_handoff="HOLD",
                    scope="TCG, single CPU, MMU off. Relocated commpage, custom SVC frame and pinned sources. "
                          "No signed binaries, kernel boot, thread scheduling, PID 1 or board execution.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
