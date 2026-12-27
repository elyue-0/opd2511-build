"""Drive a virtual timer through both linked M1 setPop and idle-deadline implementations."""
from hashlib import sha256
import json
import struct
import subprocess

from board_timing.check import mem, need
from board_timing.user_tcg import control
from platform_irq import delivery, idle
from platform_irq.check import board, lab
from platform_irq.tcg import geometry

BASE, ARGS = 0x40800000, 0x41700000
BIAS = 0x1000000abcdef
MAX = 0x7fffffff
CALLS = {
    "pe": "_PE_init_platform",
    "timer": "__ZN6ArmCpu17enableCPUTimeBaseEb",
    "absolute": "_mach_absolute_time",
    "pop": "_setPop",
    "idle_pop": "_SetIdlePop",
    "clear": "_ClearIdlePop",
    "pending": "_ml_get_timer_pending",
    "read": "_ml_get_decrementer",
}
FUNCTIONS = set(CALLS.values()) | {"_current_thread", "_ml_get_timebase", "_ml_set_decrementer", "_panic",
                                     "_SecureDTInit", "_pe_identify_machine"}
DATA = {"_gPEClockFrequencyInfo", "_ml_timebase_scale_num", "_ml_timebase_scale_den",
        "_ml_timebase_scale_den_shift", "_ml_timebase_scale_num_inverse"}


def stage(work, path, digest, *, extra_calls=None, functions=(), data=(), constants=()):
    calls = CALLS | (extra_calls or {})
    funcs = FUNCTIONS | set(calls.values()) | set(functions)
    fields = DATA | set(data) | set(constants)
    segs = mem.inspect_kernel(path, digest)["segment_copy"]
    original = mem.sealed(path, digest)
    # The two sealed M1 layouts use a contiguous prefix through the data segment.
    size = 0
    for segment in ("__TEXT", "__DATA_CONST", "__TEXT_EXEC", "__KLD", "__LASTDATA_CONST", "__KLDDATA", "__DATA"):
        row = segs[segment]
        need(row["source"] == row["offset"] == size and (not row["zero"] or segment == "__DATA"), "M1 prefix")
        size += row["copy"]
    need(size + segs["__DATA"]["zero"] == segs["__BOOTDATA"]["offset"] < ARGS - BASE, "M1 guest bounds")
    raw = original[:size]
    (work / "m1.bin").write_bytes(raw)
    symbols = {}
    out = subprocess.check_output(["llvm-nm-22", "-n", path], text=True, timeout=10)
    for line in out.splitlines():
        cols = line.split()
        if len(cols) != 3 or cols[2] not in funcs | fields:
            continue
        name, off = cols[2], int(cols[0], 16) - mem.LINK
        section = "__DATA_CONST" if name in constants else "__DATA"
        region = segs["__TEXT_EXEC" if name in funcs else section]
        need(name not in symbols and region["offset"] <= off < region["offset"] + region["copy"] + region["zero"],
             "M1 symbol " + name)
        symbols[name] = BASE + off
    need(symbols.keys() == funcs | fields, "incomplete symbol list")
    # Check thread, CPU timebase, decrementer, deadline and idle field accesses
    # in these builds before supplying the minimal fixture storage.
    for name, checks in {
        "_current_thread": {4: 0xd538d080},
        "_ml_get_timebase": {8: 0xf9411d09, 12: 0xf9402d2e, 0x24: 0xd53be04d},
        "_ml_set_decrementer": {0x20: 0xb9007128, 0x60: 0xf9404130, 0x84: 0xd51be300},
        "_ml_get_decrementer": {0x18: 0xf9403d08, 0x2c: 0xd53be300},
        "_setPop": {0x4c: 0xf9008a88},
        "_SetIdlePop": {0x28: 0xf9405669, 0x70: 0xf9005a69},
    }.items():
        for offset, value in checks.items():
            pos = symbols[name] - BASE + offset
            need(struct.unpack_from("<I", raw, pos)[0] == value, f"M1 layout {name}+{offset:#x}")
    header = [f"#define OPD_ARGS {ARGS:#x}u", f'#define OPD_CLOCK_INFO {symbols["_gPEClockFrequencyInfo"]:#x}u',
              r'__asm__(".text\n"']
    for label, name in calls.items():
        target = symbols[name]
        header.append(f'".p2align 2\\n.globl _linked_{label}\\n_linked_{label}:\\n"')
        header.append(f'"movz x16, #{target & 65535}\\n movk x16, #{target >> 16}, lsl #16\\n br x16\\n"')
    (work / "m1_calls.inc").write_text("\n".join(header) + ");\n")
    code = segs["__TEXT_EXEC"]
    return symbols, raw, (code["offset"], code["offset"] + code["copy"])


def arguments(work, mode):
    blob = control(mode)
    command = b"-v" if mode == "native19" else b"-v timebase-hz=24000000"
    args = bytearray(4096)
    struct.pack_into("<QI", args, 0x60, ARGS + 4096, len(blob))
    args[0x6c:0x6c+len(command)] = command
    (work / "args.bin").write_bytes(args + blob)
    return blob


def verify(record):
    num, den = record["scale"]
    hz = record["hz"]
    need((num, den, hz) in ((1, 1, 19_200_000), (5, 4, 24_000_000)), "scale")
    log = record["log"]
    need(len(log) == 20, "short deadline log")
    start = record["start"] * num // den + BIAS
    deadline = start + hz // 10
    latency = hz // 100
    schedule = record["writes"]
    need(len(schedule) == 4, "missing decrementer write")
    samples = [r["sample"] for r in schedule]
    need(0 < samples[0] <= samples[1] <= record["start"] <= samples[2] <= samples[3], "counter order")
    for write, target in zip(schedule, (0, (1 << 64) - 1, deadline, deadline - latency)):
        now = write["sample"] * num // den + BIAS
        delay = max(10, min(MAX, target - now))
        ticks = (delay * den + num - 1) // num
        need(write["target"] == target and write["stored"] == now + delay and
             write["decrementer"] == delay, "absolute deadline or clipping")
        need(write["tval"] == ticks and write["cval"] >= write["sample"] + ticks and
             write["cval"] * num // den + BIAS >= now + delay, "early deadline or TVAL rounding")
    # TVAL is relative to the counter at the MSR, not the earlier MRS. The
    # first three programming instants must precede the next sampled time.
    programmed = [w["cval"] - w["tval"] for w in schedule]
    need(programmed[0] <= samples[1] and programmed[1] <= record["start"]
         and programmed[2] <= samples[3], "decrementer write order")
    need(log[:2] == [10, MAX] and log[3] == deadline and log[4] == schedule[2]["decrementer"] and
         log[5] == log[7] == schedule[2]["cval"] and log[6] == log[8] == 1, "setPop or zero latency")
    need(log[9] == schedule[3]["cval"] < log[5] and log[10] == deadline - latency and
         log[11] == log[18] == deadline,
         f"idle deadline, CVAL lead {log[5]-log[9]} ticks, sample-to-write ticks "
         f"{programmed[2]-samples[2]}/{programmed[3]-samples[3]}, "
         f"stored idle {log[10]} expected {deadline-latency}, targets {log[11]}/{log[18]} expected {deadline}")
    before, after = record["reads"]
    need(0 < before <= MAX and log[2] == min(MAX, before * num // den) and
         MAX < after < 1 << 32 and log[14] == after, "decrementer readback")
    need(log[12:14] == [0, 1] and log[15:18] == [0, log[9], 1] and
         log[19] >= log[10], "pending timer lost on wake")


def observe(g, syms, kernel, raw, text_span, blob, mode, *, check_queue=False):
    scaled = mode == "scaled24"
    num, den, hz = (5, 4, 24_000_000) if scaled else (1, 1, 19_200_000)
    cpu = syms["_test_cpu"]

    def scalar(address, n=8):
        return int.from_bytes(g.memory(address, n), "little")

    def sample():
        g.until(kernel["_ml_get_timebase"] + 0x24)
        g.step()
        return g.read("x13")

    def write(target, is_idle=False):
        g.until(kernel["_SetIdlePop" if is_idle else "_setPop"])
        if is_idle:
            need(scalar(cpu + 0xa8) == hz // 100, "idle latency")
        else:
            need(g.read("x0") == target, "setPop input")
        now = sample()
        g.until(kernel["_ml_set_decrementer"])
        value = g.read("x0")
        stored = scalar(cpu + (0xb0 if is_idle else 0x110))
        g.until(kernel["_ml_set_decrementer"] + 0x84)
        ticks = g.read("x0")
        need(scalar(cpu + 0x70, 4) == value and g.read("cpsr") & 0x3cf == 0x3c5, "saved decrementer")
        g.step()
        return dict(sample=now, target=target, stored=stored, decrementer=value, tval=ticks,
                    cval=g.read("CNTV_CVAL_EL0"))

    def read():
        g.until(kernel["_ml_get_decrementer"] + 0x2c)
        g.step()
        return g.read("x0")

    need(g.request(f"Z1,{kernel['_panic']:x},4") == "OK", "M1 panic guard")
    g.until(kernel["_PE_init_platform"])
    need(g.read("x0") == 0 and g.read("x1") == ARGS and
         scalar(syms["_test_thread"] + 0x238) == cpu and scalar(cpu + 0x58) == BIAS, "M1 input")
    g.compare(BASE, raw)
    g.until(kernel["_SecureDTInit"])
    need(g.read("x0") == ARGS + 4096 and g.read("x1") == len(blob), "SecureDT arguments")
    for pos in range(0, len(blob), 512):
        chunk = blob[pos:pos+512]
        need(g.memory(ARGS + 4096 + pos, len(chunk)) == chunk, "archived ADT transfer")
    g.until(kernel["_pe_identify_machine"])
    if check_queue:
        g.until(kernel["_timer_call_queue_init"])
        need(g.read("x0") == cpu + 0x118, "timer queue address")
    g.until(syms["_pe_done"])
    factors = tuple(scalar(kernel["_ml_timebase_scale_" + name], length)
                    for name, length in (("num", 4), ("den", 4), ("den_shift", 4), ("num_inverse", 8)))
    need(factors == (num, den, 2 if scaled else 0, ((1 << 64) + 4) // 5 if scaled else 0), "PE scale")
    rates = struct.unpack("<10Q", g.memory(kernel["_gPEClockFrequencyInfo"], 80))
    need(rates == (24_000_000, 1_000_000_000, hz, 24_000_000, 1, 83, 2, 1, 1, hz), "linked PE rates")
    writes = [write(0), write((1 << 64) - 1)]
    before = read()
    g.compare(ARGS + 4096, blob)
    start = sample()
    deadline = start * num // den + BIAS + hz // 10
    writes.append(write(deadline))
    if check_queue:
        g.until(kernel["_timer_set_deadline"])
        need(g.read("x0") == deadline, "timer_set_deadline input")
    g.until(kernel["_SetIdlePop"])
    need(scalar(cpu + 0xa8) == 0, "initial idle cost")
    g.step()
    writes.append(write(deadline - hz // 100, is_idle=True))
    g.until(syms["_wait_for_timer"])
    lo, hi = kernel["_setPop"] - BASE, kernel["_SetIdlePop"] - BASE
    g.compare(BASE + lo, raw[lo:hi])
    need(g.read("CNTV_CTL_EL0") & 7 == 1 and g.read("cpsr") & 0x3c0 == 0x3c0, "timer not armed")
    g.until(syms["_timer_awake"])
    need(g.read("CNTV_CTL_EL0") & 7 == 5 and g.read("cpsr") & 0x3c0 == 0x3c0, "timer not pending")
    after = read()
    g.until(kernel["_ClearIdlePop"])
    need(g.read("x0") == 1, "WFI clear argument")
    g.until(kernel["_ml_get_timer_pending"])
    g.until(syms["_deadline_done"])
    lo, hi = text_span
    g.compare(BASE + lo, raw[lo:hi])
    log = list(struct.unpack("<20Q", g.memory(syms["_deadline_log"], 160)))
    need(g.read("CNTV_CVAL_EL0") == log[9] and g.read("CNTV_CTL_EL0") & 7 == 5, "timer reprogrammed")
    record = dict(adt_sha256=sha256(blob).hexdigest(), hz=hz, scale=[num, den], start=start,
                  writes=writes, reads=[before, after], log=log)
    verify(record)
    return record


def run():
    with lab() as (dt, work, source):
        gd, rd, rs, fdt = geometry(dt, work, board(dt, work), 1)
        with (work / "events").open("a") as f:
            f.write("gicv3_icc_iar1_read\ngicv3_icc_eoir_write\ngicv3_redist_set_irq\n")
        outputs = []
        for path, digest in idle.IMAGES:
            kernel, raw, text_span = stage(work, path, digest)
            syms, caller = delivery.build(work, source, linked_deadline=True)
            cases = {}
            for mode in ("native19", "scaled24"):
                blob = arguments(work, mode)
                result = delivery.call(work, syms, gd, rd, rs, True, icount=True,
                                       before_irq=lambda g, s: observe(g, s, kernel, raw, text_span, blob, mode),
                                       check_idle=lambda t: delivery.verify_trace(t, True),
                                       files=(("m1.bin", BASE), ("args.bin", ARGS)))
                need(result["idle"]["log"][9] == result["witness"][6], "IRQ at wrong deadline")
                cases[mode] = result
            code = raw[text_span[0]:text_span[1]]
            outputs.append(dict(kernel_sha256=digest, prefix_sha256=sha256(raw).hexdigest(),
                                text_exec_bytes=len(code), text_exec_sha256=sha256(code).hexdigest(),
                                prefix_bytes=len(raw), caller_sha256=caller, cases=cases))
        return dict(virt_dtb_sha256=fdt, images=outputs, physical_handoff="HOLD", clock="icount",
                    scope="TCG, linked M1 PE and decrementer calls. Test thread and CPU fields, synthetic idle "
                          "cost, no XNU scheduling, PSCI, physical MMIO, storage or board boot.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
