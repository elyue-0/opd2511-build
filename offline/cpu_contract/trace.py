"""Single-vCPU ArmVirt, first visits only. Inspect driver RAM, never GIC MMIO or IAR."""
import re
import struct

from entry import check

# Already armed by timebase.WATCH. The compiler can inline prepareGic in start.
PROBE = "__ZN6ArmCpu5probeEP9IOServicePi"
START = "__ZN6ArmCpu5startEP9IOService"
PREPARE = "__ZN6ArmCpu10prepareGicEv"
ENABLE = "__ZN6ArmCpu9enableGicEv"
SHARED = {PROBE: "cpu_probe", START: "cpu_start", PREPARE: "cpu_prepare", ENABLE: "cpu_enable"}
METHODS = {
    "cpu_map": "__ZN6ArmCpu6mapGicEv",
    "cpu_distributor": "__ZN6ArmCpu15initDistributorEv",
    "cpu_wake": "__ZN6ArmCpu17wakeRedistributorEb",
    "cpu_init": "__ZN6ArmCpu7initCPUEb",
    "cpu_timebase": "__ZN6ArmCpu17enableCPUTimeBaseEb",
    "cpu_interrupt": "__ZN6ArmCpu9interruptEv",
}
# Do not stop at these common functions during early bootstrap.
DELAYED = {
    "cpu_iocpu_start": "__ZN5IOCPU5startEP9IOService",
    "cpu_register": "_ml_processor_register",
    "cpu_rtclock": "_rtclock_intr",
}
BOOL = {"cpu_start", "cpu_prepare", "cpu_map", "cpu_distributor", "cpu_wake", "cpu_iocpu_start"}
VOID = {"cpu_enable", "cpu_init", "cpu_timebase", "cpu_rtclock"}
FIELDS = {
    "registered": ("_armcpu_registered", "I"),
    "gic_ready": ("_armcpu_gic_ready", "I"),
    "boot_mpidr_low": ("_armcpu_boot_mpidr", "I"),
    "stride_override": ("_armcpu_gic_stride", "I"),
    "frame_offset_typer_low": ("_armcpu_gic_typer_probe", "2I"),
    "gic_boot": ("_armcpu_gic_boot", "8I"),
    "irq_phase": ("_armcpu_irq_phase", "I"),
    "irq_id": ("_armcpu_irq_id", "I"),
    "timer_irqs": ("_armcpu_timer_interrupts", "Q"),
    "core0_irqs": ("_armcpu_core_timer", "I"),
    "counter_hz": ("__ZL10gCounterHz", "Q"),
    "gic_shared": ("__ZL10gGicShared", "I"),
    "boot_registered": ("__ZL15gBootRegistered", "I"),
}


class CpuTrace:
    def __init__(self, data, meta):
        import advance
        from chain import timebase
        self.base = int(meta["image_base"], 16)
        names = (*timebase.WATCH, *METHODS.values(), *DELAYED.values(),
                 *(name for name, fmt in FIELDS.values()))
        s = advance._load_symbols(data, header=meta["kernel_header_offset"], extra=names)
        check(all(n in s for n in names), "missing ArmCpu trace symbol")
        self.shared = {k: s[k] for k in timebase.WATCH}
        self.sites = {k: s[v] for k, v in METHODS.items()}
        self.delayed = {k: s[v] for k, v in DELAYED.items()}
        self.fields = {k: (s[n], struct.Struct("<"+fmt)) for k, (n, fmt) in FIELDS.items()}
        pcs = (*self.shared.values(), *self.sites.values(), *self.delayed.values())
        check(len(set(pcs)) == len(pcs) and all(k in self.shared for k in SHARED),
              "overlapping or missing ArmCpu watch")
        self.events, self.added, self.sp = {}, {}, {}
        self.status = {k: "unobserved" for k in (*SHARED.values(), *METHODS, *DELAYED)}
        self.receiver = None

    def _sample(self, memory):
        state = {}
        for label, (va, fmt) in self.fields.items():
            values = fmt.unpack(memory.read(va, fmt.size, "cpu."+label))
            state[label] = values[0] if len(values) == 1 else list(values)
        return state

    def check_stop(self, stage, regs, hmp, memory):
        if stage not in SHARED and stage not in self.sites and stage not in ("_panic", "_bsd_init"):
            check(not stage.startswith("cpu_"), "unarmed ArmCpu stop "+stage)
            return
        check(stage not in self.events, "duplicate ArmCpu stop")
        pc = self.shared.get(stage, self.sites.get(stage))
        check(pc is None or pc == regs["pc"], "ArmCpu PC mismatch "+stage)
        for key, label in (("pc","PC"), ("sp","SP"), ("x30","X30"), ("x0","X00"),
                           ("x1","X01"), ("x20","X20"), ("cpsr","PSTATE")):
            match = re.search(r"\b"+label+r"=([0-9a-fA-F]+)", hmp)
            check(match and int(match[1], 16) == regs[key], "ArmCpu HMP mismatch "+label)
        name = SHARED.get(stage, stage)
        row = self.events[stage] = dict(driver=self._sample(memory), irq_masked=bool(regs["cpsr"] & 128))
        if name.endswith("_ret"):
            call = name[:-4]
            # A virtual caller can use the same LR for another service on a
            # different kernel stack. That is not a return from our call.
            row["same_sp"] = self.sp[call] == regs["sp"]
            if call == "cpu_start" and row["same_sp"]:
                check(self.receiver == regs["x20"], "ArmCpu return receiver")
                check(not any(self.status[k] == "entered" for k in
                              ("cpu_map","cpu_distributor","cpu_wake","cpu_iocpu_start","cpu_register")),
                      "ArmCpu call still in progress")
            if not row["same_sp"]:
                self.status[call] = "unmatched_stack"
            elif call in VOID:
                self.status[call] = "returned"
            else:
                value = row["w0"] = regs["x0"] & 0xffffffff
                if call in BOOL:
                    check(value in (0, 1), "invalid bool return "+call)
                self.status[call] = "ok" if value == int(call in BOOL) else "failed"
            return
        if name not in self.status:
            return
        self.status[name] = "entered"
        added = self.added[stage] = {}
        if stage == START:
            self.receiver = regs["x0"]
            check(self.receiver == regs["x20"], "ArmCpu start receiver")
            added.update(self.delayed)
        if self.receiver is not None and name not in ("cpu_register", "cpu_rtclock"):
            row["start_receiver"] = self.receiver == regs["x0"]
        if name in ("cpu_wake", "cpu_init", "cpu_timebase"):
            row["arg_w1"] = regs["x1"] & 0xffffffff
        if name == "cpu_rtclock":
            d = row["driver"]
            row["ppi27_dispatch"] = (d["irq_id"] == 27 and d["irq_phase"] == 2 and
                                     d["timer_irqs"] == d["core0_irqs"] > 0)
        if name in BOOL or name in VOID or name == "cpu_register":
            lr = regs["x30"]
            check(self.base < lr < self.base+(256 << 20) and not lr % 4 and
                  lr not in (*self.shared.values(), *self.sites.values(), *self.delayed.values()),
                  "ambiguous ArmCpu return "+name)
            self.sp[name] = regs["sp"]
            added[name+"_ret"] = lr
        self.sites.update(added)

    def add_return(self, stage, watch):
        for name, pc in self.added.get(stage, {}).items():
            check(pc not in watch, "ArmCpu breakpoint collision "+name)
            watch[pc] = name

    def result(self, stages):
        seen = [s for s in stages if s in SHARED or s in self.sites or s in ("_bsd_init", "_panic")]
        check(seen == list(self.events), "incomplete ArmCpu observations")
        return dict(scope="ArmVirt single CPU, first visits, RAM snapshots only",
                    order=seen, status=self.status, events=self.events)
