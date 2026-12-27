"""QEMU-only continuation from adt/run.py follow_c. Record the VM transition and stop at a panic or unhandled fault."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

import adt
import ramlog
from entry import check, digest, emit, snapshot

# chain/run.py can already be imported as "run". Use an isolated instance of
# the ADT runner so its direct-loader hooks never change the firmware probe.
spec = importlib.util.spec_from_file_location("adt_runner", Path(__file__).with_name("run.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
_load_symbols = runner.load_symbols
EXTRA = ("_cpu_ttep", "_kernel_bootstrap", "_vm_mem_bootstrap", "_atm_init", "_machine_init",
         "_clock_init", "_load_context", "_kernel_bootstrap_thread", "_sched_startup",
         "_PE_init_iokit", "_InitIOKit", "_ConfigureIOKit", "_img4_interface_register",
         "_amfi_interface_register", "_trust_cache_runtime_init", "_img4if", "_amfi", "_bsd_init")
PANICS = ("_panic", "_panic_trap_to_debugger", "_panic_spin_forever")
ICOUNT = ["-icount", "shift=0,align=off,sleep=on"]
CMDLINE = b"-noprogress\0"
RAM, LIMIT = 0x40000000, 0x80000000
PA_MASK = (1 << 48) - 1
PAGE = 4096


def configure_ram(size):
    # Each lab process handles exactly one guest, with a known contiguous bank.
    global LIMIT
    check(size in adt.WINDOWS, "unexpected guest RAM")
    LIMIT=RAM+size


def options(original):
    """Keep the measured CPU and platform. Permit QEMU idle sleep with icount."""
    result = list(original)
    if "-icount" in result:
        index = result.index("-icount")
        check(result.count("-icount") == 1 and result[index+1] in
              ("shift=0,align=off,sleep=off", ICOUNT[1]), "unexpected QEMU clock model")
        del result[index:index+2]
    return result + ICOUNT


def load_symbols(data):
    saved = runner.STOPS
    try:
        runner.STOPS = saved + EXTRA
        return _load_symbols(data)
    finally:
        runner.STOPS = saved


def bind(data, meta, fixture, out, info, cntfrq, *, command=CMDLINE, volatile=False, method_source=None):
    """Prepare the command line before firmware or the direct loader reads the image."""
    check(not fixture and info["options"] == options(info["options"]), "expected icount standalone")
    pa, args, buf, tree = adt.bind(data, meta, False, out, info, cntfrq, volatile=volatile, method_source=method_source)
    offset = args - pa
    # pexpert/pexpert/arm64/boot.h: CommandLine[1024] follows deviceTreeLength.
    check(not any(buf[offset+0x28:offset+0x58]) and not any(buf[offset+0x6c:offset+0x46c]),
          "expected zero video and empty command line")
    check(0<len(command)<=1024 and command.endswith(bytes(1)), "invalid command length")
    buf[offset+0x6c:offset+0x6c+len(command)] = command
    blob = buf[offset:offset+0x480]
    (out/"boot_args.bin").write_bytes(blob)
    layout = json.loads((out/"layout.json").read_text())
    layout.update(boot_args_sha256=digest(blob), command_line=command[:-1].decode())
    emit(out/"layout.json", layout)
    adt.verify(out, cntfrq)
    return pa, args, buf, tree


def decode_bl(ret, raw):
    insn = int.from_bytes(raw, "little")
    check(len(raw) == 4 and insn >> 26 == 0x25, "not a BL")
    return ret - 4 + 4 * (((insn & 0x3ffffff) ^ 0x2000000) - 0x2000000)


def translate(root, va, fetch):
    """39-bit TTBR1, 4 KiB granule, no LPA2. Only guest RAM may be observed."""
    check(0xffffff8000000000 <= va < 1 << 64, "not a kernel VA")
    table = root
    for shift in (30, 21, 12):
        addr = table + 8 * ((va >> shift) & 511)
        check(RAM <= addr <= LIMIT - 8, "table outside RAM")
        desc = fetch(addr)
        check(desc & 1, f"invalid descriptor for {va:#x}")
        if shift == 12 or desc & 3 == 1:
            check(shift != 12 or desc & 3 == 3, "invalid L3 block")
            mask = (1 << shift) - 1
            pa = (desc & PA_MASK & ~mask) | (va & mask)
            check(RAM <= pa < LIMIT, "translation outside RAM")
            return pa
        table = desc & PA_MASK & -PAGE
    raise ValueError("missing descriptor")


class Walk:
    """Cross-check each RSP read through the current TTBR1 using QMP pmemsave."""
    def __init__(self, g, q, out, regs):
        self.g, self.q, self.out = g, q, out
        tcr = regs["TCR_EL1"]
        check((tcr >> 30 & 3, tcr >> 16 & 63, tcr >> 59 & 1) == (2, 25, 0),
              "unsupported page-table format")
        self.root = regs["TTBR1_EL1"] & PA_MASK & -PAGE
        self.reads = {}

    def phys(self, pa, n):
        check(RAM <= pa and n > 0 and pa+n <= LIMIT, "not guest RAM")
        with tempfile.TemporaryDirectory(dir=self.out) as temp:
            dest = Path(temp)/"ram"
            self.q.call("pmemsave", val=pa, size=n, filename=str(dest))
            raw = dest.read_bytes()
            check(len(raw) == n, "short physical read")
            return raw

    def read(self, va, n, name):
        check(0 < n <= 16384 and name not in self.reads, "read extent or duplicate label")
        pages = []
        data = bytearray()
        while n:
            path = []
            def fetch(addr):
                pte = int.from_bytes(self.phys(addr, 8), "little")
                path.append([hex(addr), hex(pte)])
                return pte
            pa = translate(self.root, va, fetch)
            count = min(n, PAGE - va % PAGE)
            raw = self.phys(pa, count)
            check(raw == runner.read_memory(self.g, va, count), "VA/PA mismatch: "+name)
            pages.append(dict(va=hex(va), pa=hex(pa), size=count, path=path))
            data.extend(raw)
            va += count
            n -= count
        self.reads[name] = dict(pages=pages, sha256=digest(data), raw=data.hex())
        return bytes(data)

    def cstr(self, va, name):
        limit = 1024 if name == "format" else 256
        length = min(limit, PAGE - va % PAGE)
        raw = self.read(va, length, name)
        if b"\0" not in raw and length < limit:
            raw += self.read(va+length, limit-length, name+"_tail")
        check(b"\0" in raw, "unterminated string: "+name)
        return raw.partition(b"\0")[0].decode("utf-8", "replace")


def panic_args(regs, memory):
    """Decode only known Darwin ARM64 stack varargs, before the panic prologue."""
    fmt = memory.cstr(regs["x0"], "format")
    record = {"format": fmt}
    if fmt == "%s":
        ptr, = struct.unpack("<Q", memory.read(regs["sp"], 8, "varargs"))
        text = memory.cstr(ptr, "panic_message")
        check(0 < len(text) < 256 and all(c.isprintable() or c in "\n\t" for c in text),
              "unexpected panic string")
        record.update(text=text, message_ptr=hex(ptr))
    elif fmt.endswith(" @%s:%d") and "%" not in fmt[:-7]:
        src, line = struct.unpack("<QQ", memory.read(regs["sp"], 16, "varargs"))
        name = memory.cstr(src, "file")
        check(name and 0 < line < (1 << 31), "invalid source location")
        record.update(file=name, line=line, text=fmt % (name, line))
    # Pinned panic_plain layout in osfmk/arm64/sleh.c. The Darwin AArch64
    # variable arguments occupy 8-byte stack slots even for the 32-bit CPSR.
    elif digest(fmt.encode()) == "8d63446417aa73484f4e1e3ec596d18b7a1a9ce6ebeefae550203b3c5bdc8c9d":
        values=struct.unpack("<41Q",memory.read(regs["sp"],41*8,"varargs"))
        check(values[1]==values[37] and values[2]==values[35] and
              memory.cstr(values[4],"invalid")=="","inconsistent saved state")
        msg=memory.cstr(values[0],"kind")
        record.update(text=msg,pc=hex(values[1]),lr=hex(values[2]),esr=hex(values[39]),
                      far=hex(values[40]),cpsr=hex(values[38]),state=hex(values[3]),
                      x=[hex(v) for v in values[5:34]],fp=hex(values[34]),sp=hex(values[36]))
    return record


def observe(g, q, out, symbols, buf, base, stage, late, monitor=None):
    regs = snapshot(g, q, out, stage)
    check(regs["SCTLR"] & 0x1005 == 0x1005, "MMU or caches off")
    memory = Walk(g, q, out, regs)
    pc = regs["pc"]
    inst = memory.read(pc, 4, "pc")
    check(0 <= pc-base <= len(buf)-4 and inst == buf[pc-base:pc-base+4], "unexpected PC bytes")
    ttep = int.from_bytes(memory.read(symbols["_cpu_ttep"], 8, "_cpu_ttep"), "little")
    check(ttep == memory.root, "active TTBR1 disagrees with cpu_ttep")
    logs = ramlog.capture(g, q, out, symbols, stage)
    for label, item in logs["reads"].items():
        raw = memory.read(int(item["va"], 16), item["size"], "log."+label)
        check(digest(raw) == item["sha256"], "inconsistent RAM log")
    if stage == "vm_return":
        check(decode_bl(pc, memory.read(pc-4, 4, "caller")) == symbols["_arm_vm_init"],
              "return address is not after BL arm_vm_init")
        check(logs["kdebug"] == "EARLY_RECORDS", "missing early records")
    if stage == "_bsd_init":
        memory.read(regs["x30"]-4, 4, "caller")
    if stage in ("_trust_cache_runtime_init", "_panic", "_bsd_init"):
        values = {}
        for key in ("_img4if", "_amfi"):
            values[key] = hex(int.from_bytes(memory.read(symbols[key], 8, key), "little"))
        late.setdefault("interfaces", {})[stage] = values
    if stage == "_panic":
        late["panic"] = panic_args(regs, memory)
        if "pc" in late["panic"]:
            site=int(late["panic"]["pc"],16)
            if base<=site<=base+len(buf)-4:
                insn=memory.read(site,4,"abort_site")
                check(insn==buf[site-base:site-base+4],"exception PC code changed")
                late["abort_instruction"]=insn.hex()
        lr = regs["x30"]
        raw = memory.read(lr-4, 4, "caller")
        late["panic"]["caller"] = hex(lr-4)
        if (monitor and monitor.platform_io and monitor.platform_io.enabled and
                late["panic"]["format"] == "%s"):
            # The return PC can belong to an out-of-line caller. Report the
            # immediate branch destination separately from the actual panic PC.
            dst = decode_bl(lr, raw)
            check(raw == buf[lr-4-base:lr-base] and base <= dst < base+len(buf) and
                  dst != pc, "unexpected panic link record")
            late["panic"].update(direct_bl=False, branch_destination=hex(dst))
        elif raw[3] >> 2 == 0x25:
            check(decode_bl(lr, raw) == pc, "panic BL target mismatch")
            late["panic"]["direct_bl"] = True
    if stage.startswith("sync_"):
        fault = {k: hex(g.read(k)) for k in ("ELR_EL1", "FAR_EL1", "ESR_EL1")}
        fault["instruction"] = memory.read(int(fault["ELR_EL1"], 16), 4, "fault").hex()
        late["fault"] = fault
    if monitor is not None:
        monitor.inspect(stage,memory,regs)
    emit(out/(stage+"-translations.json"), dict(root=hex(memory.root), reads=memory.reads))
    late["stages"].append(stage)
    return regs


def advance(g, q, out, report, symbols, pa, base, args, buf, tree, *, command=CMDLINE, monitor=None):
    """Resume a stopped guest just after follow_c. Caller owns the VM and top-level status."""
    late = report["advance"] = dict(status="HOLD", stages=[], physical_handoff="HOLD",
                                    boot_demonstrated=False)
    try:
        check(report["c_stages"][-1] == "_arm_vm_init" and not report.get("log_errors") and
              report["secure_dt_input_match"] and report["platform_args_match"] and
              g.read("pc") == symbols["_arm_vm_init"], "incomplete arm_vm_init evidence")
        off = args - pa
        check(buf[off+0x6c:off+0x46c] == command.ljust(1024, b"\0") and
              buf[off+PAGE:off+PAGE+len(tree)] == tree, "wrong boot inputs")
        prior = g.read("TTBR1_EL1")
        ret = g.read("x30")
        check(decode_bl(ret, g.memory(ret-4, 4)) == symbols["_arm_vm_init"], "unexpected arm_vm_init LR")
        late.update(prior_ttbr1=hex(prior), vm_init_return_pc=hex(ret))
        vbar = g.read("VBAR")
        watch = {symbols[k]: k for k in PANICS if k in symbols}
        watch.update({ret: "vm_return", vbar: "sync_sp0", vbar+0x200: "sync_spx"})
        while watch:
            stage = late["stop"] = runner.first_of(g, watch)
            # first_of only returns after QEMU has acknowledged each Z1 and z1.
            if monitor is not None:
                monitor.record_stops(stage,watch)
            del watch[g.read("pc")]
            regs = observe(g, q, out, symbols, buf, base, stage, late, monitor)
            if monitor is not None and getattr(monitor,"cpu",None):
                monitor.cpu.add_return(stage,watch)
            if monitor is not None and monitor.platform_io:
                monitor.platform_io.add_return(stage,watch)
            # A handled translation fault can be part of normal VM demand paging.
            # Record the first vector and require a hardware stop after the
            # exact faulting store. No change to registers, memory or PC.
            if stage=="sync_sp0" and late["fault"]["ESR_EL1"]=="0x96000047":
                site=int(late["fault"]["ELR_EL1"],16)
                if late["fault"]["instruction"]=="0c3400a9" and site+4 not in watch:
                    watch[site+4]="after_store"
                    emit(out/"advance.json",late)
                    continue
            if stage=="after_store":
                late["store_resumed"]=True
            if stage in PANICS or stage.startswith("sync_"):
                late["reason"] = late.get("panic", {}).get("text", stage)
                break
            if stage == "vm_return":
                check(regs["pc"] == ret and regs["TTBR1_EL1"] != prior, "VM transition")
                late["vm_return_verified"] = True
                if monitor is not None:
                    watch.update(monitor.stops)
                watch.update({symbols[k]: k for k in EXTRA if k in symbols and
                              k not in ("_cpu_ttep", "_img4if", "_amfi")})
            if stage == "_bsd_init":
                late["status"] = "QEMU_BSD_INIT_ENTRY"
                break
            emit(out/"advance.json", late)
        return late
    except Exception as exc:
        late.update(status="HOLD", error=str(exc))
        raise
    finally:
        emit(out/"advance.json", late)
        print("advance", late["status"], late.get("reason", late.get("error", "")), flush=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--kernel", type=Path, required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--fileset",action="store_true",help="require the original paired collection and its input record")
    opt = cli.parse_args()
    follow = runner.follow_c

    def continuation(g, q, out, report, symbols, pa, base, args, buf, tree):
        params = (g, q, out, report, symbols, pa, base, args, buf, tree)
        follow(*params)
        report["status"] = "HOLD"
        report["fileset"] = opt.fileset
        late = advance(*params)
        report["status"] = late["status"]
        if "reason" in late:
            report["reason"] = late["reason"]

    runner.OPTIONS = options(adt.OPTIONS)
    runner.platform = lambda out: adt.platform(out, runner.OPTIONS)
    runner.load_symbols, runner.bind, runner.follow_c = load_symbols, bind, continuation
    folder = runner.run(opt.kernel, opt.sha256, False, False, fileset=opt.fileset)
    if json.loads((folder/"result.json").read_text())["status"] == "HOLD":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
