"""Follow a linked M1 virtual timer IRQ through empty queue expiry, rearm and EOI."""
from hashlib import sha256
import json
import struct

from board_timing.check import need
from board_timing.isolated import END, STACK, guest
from platform_irq import deadline, delivery, idle
from platform_irq.check import board, lab
from platform_irq.tcg import geometry

DRIVER = "__ZN6ArmCpu9interruptEv"
HANDLERS = ("_rtclock_intr", "_timer_intr", "_timer_queue_expire", "_lck_ticket_lock",
            "_lck_ticket_unlock", "_running_timers_expire", "_timer_resync_deadlines", "_running_timers_deadline")
STATS = ("_armcpu_timer_interrupts", "_armcpu_irq_id", "_armcpu_irq_phase", "_armcpu_irq_drain_most",
         "_armcpu_core_timer", "_armcpu_ipi_interrupts")
SLOTS = ("_percpu_slot_cpu_data", "_percpu_slot_processor")
PROLOGUE = "70f07470a0920319dcab4926846022b6ea27eadeec7c1f2dbaf513df3a4c2409"


def setup(work, source, path, digest):
    calls = {"driver": DRIVER, "queue_init": "_timer_call_queue_init", "queue_deadline": "_timer_set_deadline"}
    kernel, raw, span = deadline.stage(work, path, digest, extra_calls=calls,
                                       functions=(*HANDLERS, "_fleh_irq"), data=STATS + SLOTS)
    syms, caller = delivery.build(work, source, linked_deadline=True, dispatch=True)
    offset = kernel["_fleh_irq"] - deadline.BASE
    bookkeeping = raw[offset:offset+48]
    text = (work / "delivery.macho").read_bytes()
    need(sha256(bookkeeping).hexdigest() == PROLOGUE and text.count(bookkeeping) == 1,
         "M1 BEGIN_INTERRUPT_HANDLER prefix")
    for name, checks in {
        DRIVER: {0x24: 0xb9410408, 0x48: 0xd538cc13, 0xc4: 0xd518cc33, 0xd0: 0xd538cc13},
        "_rtclock_intr": {0x24: 0xf9411a88, 0x80: 0xf9406a88, 0x108: 0xf9408501},
        "_timer_intr": {0x88: 0xf940aa68, 0xa8: 0x91046260},
    }.items():
        for delta, expected in checks.items():
            pos = kernel[name] - deadline.BASE + delta
            need(struct.unpack_from("<I", raw, pos)[0] == expected, f"dispatch layout {name}+{delta:#x}")
    syms["_test_cpu"] = syms["_test_percpu"] + 0x3000
    syms["_test_processor"] = syms["_test_cpu"] + kernel[SLOTS[1]] - kernel[SLOTS[0]]
    need(syms["_test_percpu"] <= syms["_test_processor"] < syms["_test_cpu"] - 0x100,
         "per-CPU slot separation")
    return syms, caller, kernel, raw, span


def check_trace(trace):
    need(len(trace) == 47 and trace[42] ==
         "gicv3_icc_hppir1_read GICv3 ICC_HPPIR1 read cpu 0x0 value 0x1b" and trace[46] ==
         "gicv3_icc_iar1_read GICv3 ICC_IAR1 read cpu 0x0 value 0x3ff", "IRQ selection or final IAR")
    delivery.verify_trace(trace[:42] + trace[43:46], True)


def check_result(row):
    check_trace(row["trace"])
    data = row["deadline"]
    deadline.verify(data)
    num, den = data["scale"]
    ticks = (deadline.MAX * den + num - 1) // num
    need(row["rearm"] == ticks and row["new_cval"] >= row["rearm_sample"] + ticks
         and row["new_pop"] == row["rearm_sample"] * num // den + deadline.BIAS + deadline.MAX,
         "rearm delay")
    need(data["log"][19] >= data["log"][3], "queue not due")
    need(row["levels"] == [0, 1, 2, 1, 0] and row["stats"] == [1, 1023, 0, 1, 1, 0]
         and row["irq_counts"] == [1, 1, 1], "IRQ statistics or preemption")
    w = row["witness"]
    need(w[:5] == [27, 1, row["spsr"], row["elr"], 5] and
         data["log"][9] == w[6] <= w[5] <= row["rearm_sample"] <= w[7] < row["new_cval"],
         "IRQ witness or deadline order")


def handle(g, syms, kernel, raw, span, record):
    cpu, thread, processor = (syms["_test_" + key] for key in ("cpu", "thread", "processor"))
    queue = cpu + 0x118

    def word(addr, size=8):
        return int.from_bytes(g.memory(addr, size), "little")

    def stats():
        return [word(kernel[name], size) for name, size in zip(STATS, (8, 4, 4, 4, 4, 8))]

    def level():
        return word(thread + 0x240, 4)

    def registers():
        return [g.read(f"x{i}") for i in range(31)]

    need(record["log"][19] >= word(cpu + 0x150) == record["log"][3] and
         word(queue) == word(queue + 8) == queue and word(queue + 16) == 0 and
         stats() == [0, 1023, 0, 0, 0, 0], "empty queue or source deadline")
    g.until(syms["_vectors"] + 0x280)
    sp, regs = g.read("sp"), registers()
    elr, spsr = g.read("ELR_EL1"), g.read("SPSR_EL1")
    levels = [level()]
    need(g.read("cpsr") & 0x3cf == 0x3c5 and spsr & 0x3cf == 0x345 and
         syms["_opd_delivery"] <= elr < syms["_witness"] and g.read("CNTV_CTL_EL0") & 7 == 5, "timer IRQ")
    driver = kernel[DRIVER]
    g.until(driver)
    context = word(cpu + 0xd0)
    need(g.read("x0") == syms["_test_armcpu"] and word(g.read("x0") + 0x104, 4) == 0 and
         context == syms["_test_context"] and word(context, 4) == 21 and
         word(context + 0x108) == elr and word(context + 0x110, 4) == spsr, "interrupted state")
    levels.append(level())
    g.until(driver + 0x48)
    g.step()
    need(g.read("x19") == 27, "M1 IAR")
    g.until(kernel["_rtclock_intr"])
    need(g.read("x0") == 0 and stats() == [1, 27, 2, 0, 1, 0], "ArmCpu dispatch")
    g.until(kernel["_timer_intr"])
    need(g.read("x0") == 0 and g.read("x1") == elr, "interrupted PC and kernel mode")
    g.until(kernel["_timer_queue_expire"])
    need(g.read("x0") == queue and g.read("x1") >= record["log"][3] and
         word(cpu + 0x158, 1) & 2, "expired queue")
    for name in ("_lck_ticket_lock", "_lck_ticket_unlock"):
        g.until(kernel[name])
        need(g.read("x0") == queue + 0x28, "wrong lock")
    levels.append(level())
    g.until(kernel["_running_timers_expire"])
    need(g.read("x0") == processor and not word(processor + 0x80, 1) & 1 and
         word(cpu + 0x150) == (1 << 64) - 1 and not word(cpu + 0x158, 1) & 2, "empty timer rescan")
    levels.append(level())
    g.until(kernel["_timer_resync_deadlines"])
    g.until(kernel["_running_timers_deadline"])
    need(g.read("x0") == processor, "timer resync processor")
    g.until(kernel["_setPop"])
    need(g.read("x0") == (1 << 64) - 1, "expected EndOfAllTime")
    g.until(kernel["_ml_get_timebase"] + 0x24)
    g.step()
    sample = g.read("x13")
    g.until(kernel["_ml_set_decrementer"])
    need(g.read("x0") == deadline.MAX and g.read("CNTV_CTL_EL0") & 7 == 5, "timer before rearm")
    g.until(kernel["_ml_set_decrementer"] + 0x84)
    ticks = g.read("x0")
    g.step()
    new_cval = g.read("CNTV_CVAL_EL0")
    g.until(driver + 0xc4)
    need(g.read("x19") == 27 and g.read("CNTV_CTL_EL0") & 7 == 1 and
         stats() == [1, 27, 6, 0, 1, 0], "timer line still high before EOIR")
    g.until(driver + 0xd0)
    g.step()
    need(g.read("x19") == 1023, "additional pending interrupt")
    g.until(syms["_irq_eret"])
    levels.append(level())
    need(sp == g.read("sp") and regs == registers() and word(cpu + 0xd0) == 0 and
         g.read("SPSR_EL1") == spsr and g.read("ELR_EL1") == elr, "damaged exception state")
    g.compare(deadline.BASE + span[0], raw[span[0]:span[1]])
    g.step()
    need(g.read("pc") == elr and g.read("cpsr") & 0x3cf == 0x345, "ERET")
    g.until(END)
    need(g.read("sp") == STACK and g.read("x0") == g.read("ESR_EL1") == 0 and
         g.read("CNTV_CTL_EL0") & 7 == 1 and g.read("CNTV_CVAL_EL0") == new_cval, "caller return")
    return dict(deadline=record, spsr=spsr, elr=elr, levels=levels, stats=stats(),
                irq_counts=[word(cpu + i, 4) for i in (0x210, 0x218, 0x230)],
                rearm=ticks, rearm_sample=sample, new_cval=new_cval, new_pop=word(cpu + 0x110),
                witness=list(struct.unpack("<8Q", g.memory(syms["_witness"], 64))))


def run():
    with lab() as (dt, work, source):
        gd, rd, rs, fdt = geometry(dt, work, board(dt, work), 1)
        with (work / "events").open("a") as f:
            f.write("gicv3_icc_iar1_read\ngicv3_icc_eoir_write\ngicv3_redist_set_irq\ngicv3_icc_hppir1_read\n")
        outputs = []
        for path, digest in idle.IMAGES:
            syms, caller, kernel, raw, span = setup(work, source, path, digest)
            cases = {}
            for mode in ("native19", "scaled24"):
                blob = deadline.arguments(work, mode)
                inputs = (("m1.bin", deadline.BASE), ("args.bin", deadline.ARGS))
                with guest(work, "delivery", gic=True, files=inputs, icount=True) as g:
                    guards = [syms["_vectors"] + i for i in range(0, 2048, 128) if i != 0x280]
                    for pos in [*guards, syms["_panic"]]:
                        need(g.request(f"Z1,{pos:x},4") == "OK", "fault guard")
                    for name, val in (("sp", STACK), ("x0", gd), ("x1", rd), ("x2", rs), ("x30", END),
                                      ("pc", syms["_opd_delivery"])):
                        g.write64(name, val)
                    need(g.read("CNTFRQ_EL0") == 19_200_000, "unexpected virtual counter")
                    record = deadline.observe(g, syms, kernel, raw, span, blob, mode, check_queue=True)
                    row = handle(g, syms, kernel, raw, span, record)
                row["trace"] = (work / "trace").read_text().splitlines()
                check_result(row)
                cases[mode] = row
            outputs.append(dict(kernel_sha256=digest, caller_sha256=caller, cases=cases,
                                text_exec_sha256=sha256(raw[span[0]:span[1]]).hexdigest()))
        return dict(virt_dtb_sha256=fdt, irq_prefix_sha256=PROLOGUE, images=outputs, clock="icount",
                    physical_handoff="HOLD", scope="Linked M1 ArmCpu and timer dispatch on a single virtual CPU. "
                    "Private EL1h vector, partial saved state and empty queue. No sleh_irq, IOService, task, "
                    "firmware sleep or physical hardware.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
