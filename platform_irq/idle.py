"""Replay three identical M1 leaves and the cpu_idle DSB/WFI pair on the virtual GIC."""
from hashlib import sha256
import json
import struct
import subprocess

from board_timing.check import mem, need
from board_timing.isolated import LOAD
from platform_irq import delivery
from platform_irq.check import board, lab
from platform_irq.tcg import geometry

IMAGES = ((mem.KERNEL, mem.KERNEL_SHA),
          (mem.WORK / "kernel/52109868284/mach.opd2511.entrylog",
           "08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51"))
# Complete leaf functions with no external references. Their final RET and
# initial BTI are included. These three ranges are pinned independently of VA.
LEAVES = {
    "control": ("_armcpu_psci_idle_control", "_armcpu_psci_set_parked_mask",
                "5012538e910b12d69dd58633a477d5ab735e83c7d15dfe854453bcb1a2683198"),
    "probe": ("_armcpu_sgi_selfprobe", "_armcpu_ipi_selftest",
              "aa8a5621652eb59e42f49a09971fd3c1e72ef56447bd74ca3754b2dc716d2d25"),
    "timer": ("__ZN6ArmCpu17enableCPUTimeBaseEb", "__ZN6ArmCpu10quiesceCPUEv",
              "9802f244fba735e79ec4f333cc021c8e1295afa61c9722e4140f76beb7b248f0"),
}
PAIR = bytes.fromhex("9f3f03d57f2003d5")
RET = bytes.fromhex("c0035fd6")


def extract(path, digest):
    info = mem.inspect_kernel(path, digest)
    data = mem.sealed(path, digest)
    wanted = {"_cpu_idle", "_cpu_idle_exit", "_wfi"} | {name for a, b, _ in LEAVES.values() for name in (a, b)}
    names = {}
    out = subprocess.check_output(["llvm-nm-22", "-n", path], text=True, timeout=10)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in wanted:
            need(parts[2] not in names, "duplicate M1 symbol")
            names[parts[2]] = int(parts[0], 16) - mem.LINK
    need(names.keys() == wanted, "missing M1 symbol")

    def read(lo, hi, segment="__TEXT_EXEC"):
        region = info["segment_copy"][segment]
        need(region["offset"] <= lo < hi <= region["offset"] + region["copy"], "M1 extent")
        off = region["source"] + lo - region["offset"]
        return data[off:off + hi - lo]

    snippets = {}
    for key, (name, end, expected) in LEAVES.items():
        raw = read(names[name], names[end])
        need(sha256(raw).hexdigest() == expected and raw.startswith(bytes.fromhex("5f2403d5"))
             and raw.endswith(RET), "M1 leaf " + key)
        snippets[key] = raw
    idle = read(names["_cpu_idle"], names["_cpu_idle_exit"])
    need(read(names["_wfi"], names["_wfi"] + 4, "__DATA_CONST") == bytes.fromhex("01000000")
         and idle.count(PAIR) == 1 and idle.index(PAIR) % 4 == 0, "WFI default or sequence")
    off = idle.index(PAIR)
    snippets["idle"] = idle[off:off + len(PAIR)] + RET
    return snippets, dict(sha256=digest, wfi_default=1, cpu_idle_pair_offset=off, image_offsets=names)


def install(work):
    outputs = [extract(*p) for p in IMAGES]
    code = outputs[0][0]
    need(outputs[1][0] == code, "linked leaves differ")
    # The idle fragment alone adds a local RET after DSB/WFI. No original
    # function body is changed. Symbols are test-local direct call targets.
    lines = [r'__asm__(".text\n"']
    for key, raw in code.items():
        lines.append(f'".p2align 4\\n.globl _m1_{key}\\n_m1_{key}:\\n"')
        words = struct.unpack(f"<{len(raw) // 4}I", raw)
        lines.append('".long ' + ",".join(map(hex, words)) + '\\n"')
    (work / "linked.inc").write_text("\n".join(lines) + ");\n")
    return code, [out[1] for out in outputs]


def before_irq(g, symbols):
    cpacr = g.read("CPACR")
    g.until(symbols["_m1_timer"])
    need(g.read("x1") == 0, "timer disable argument")
    g.until(symbols["_m1_control"])
    need(g.read("CNTV_CTL_EL0") & 3 == 2 and g.read("x0") == g.read("x1") == 0, "idle control query")
    g.until(symbols["_m1_control"] + 8)
    rc, = struct.unpack("<i", struct.pack("<I", g.read("x0") & 0xffffffff))
    need(rc == -1, "idle control unexpectedly installed")
    g.until(symbols["_m1_probe"])
    need(g.read("x0") == symbols["_sgi_samples"] + 8 and g.read("CPACR") & 0x300000 == 0x300000,
         "selfprobe input")
    g.until(symbols["_m1_timer"])
    need(g.read("CPACR") == cpacr and g.read("x1") == 1 and g.read("cpsr") & 0x3c0 == 0x3c0,
         "selfprobe changed caller state")
    g.until(symbols["_m1_idle"])
    need(g.memory(symbols["_m1_idle"], 8) == PAIR and g.read("CNTV_CTL_EL0") & 7 == 1, "WFI precondition")
    g.until(symbols["_m1_idle"] + 8)
    need(g.read("cpsr") & 0x3c0 == 0x3c0 and g.read("CNTV_CTL_EL0") & 7 == 5, "masked WFI wake")
    samples = struct.unpack("<12Q", g.memory(symbols["_sgi_samples"], 96))
    need(samples[:9] == ((1 << 64) - 1, 0x80000000, 1, 0, 0xf8, 1, 7, 0x8c00, 0xff)
         and samples[11] == (1 << 64) - 1, "SGI selfprobe or guard change")
    g.until(symbols["_resume_done"])
    wake = struct.unpack("<4Q", g.memory(symbols["_resume_samples"], 32))
    need(wake[0] >= g.read("CNTV_CVAL_EL0") > 0 and wake[1:] == (27, 5, 0x3c0)
         and g.memory(symbols["_witness"], 16) == bytes([255] * 8 + [0] * 8), "IRQ before unmask")
    return dict(selfprobe=samples[1:11], wake_counter=wake[0], highest_pending=wake[1],
                cntv_ctl=wake[2], daif=hex(wake[3]), idle_control=rc)


def verify(trace):
    # Require the five SGI observations and masked pending-ID sample before
    # checking the complete initialization, timer and EOI sequence as usual.
    need(trace[41:46] == [
        "gicv3_icc_generate_sgi GICv3 CPU i/f 0x0 generating SGI 0 IRM 0 target affinity 0x0xx targetlist 0x1",
        "gicv3_redist_send_sgi GICv3 redistributor 0x0 pending SGI 0",
        "gicv3_icc_hppir1_read GICv3 ICC_HPPIR1 read cpu 0x0 value 0x0",
        "gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x0 value 0x0",
        "gicv3_icc_eoir_write GICv3 ICC_EOIR1 write cpu 0x0 value 0x0"], "SGI0 sequence")
    need(len(trace) == 51 and trace[47] ==
         "gicv3_icc_hppir1_read GICv3 ICC_HPPIR1 read cpu 0x0 value 0x1b", "masked wake observation")
    delivery.verify_trace(trace[:41] + trace[46:47] + trace[48:], True)


def run():
    with lab() as (dt, work, source):
        code, images = install(work)
        symbols, digest = delivery.build(work, source, linked_idle=True)
        macho = (work / "delivery.macho").read_bytes()
        for key, raw in code.items():
            pos = symbols["_m1_" + key] - LOAD
            need(0 <= pos and macho[pos:pos + len(raw)] == raw, "altered M1 leaf")
        gd, rd, rs, fdt = geometry(dt, work, board(dt, work), 1)
        with (work / "events").open("a") as log:
            for event in ("icc_iar1_read", "icc_iar0_read", "icc_eoir_write", "redist_set_irq",
                          "icc_generate_sgi", "redist_send_sgi", "icc_hppir1_read", "icc_hppir0_read"):
                log.write("gicv3_" + event + "\n")
        result = delivery.call(work, symbols, gd, rd, rs, True, before_irq=before_irq, check_idle=verify)
        need(result["idle"]["wake_counter"] <= result["witness"][5], "IRQ before WFI return")
        return dict(images=images, macho_sha256=digest, virt_dtb_sha256=fdt, irq=result,
                    physical_handoff="HOLD", scope="Three identical linked leaves and one DSB/WFI instruction pair "
                    "in a virtual test caller. No full cpu_idle, XNU scheduler, PSCI call or physical hardware.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
