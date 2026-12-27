"""Optional EL1 stops preceding a future dyld entry. Never schedules a VM.

Scope: the reviewed 26C5035r compressed collection, InitTrace fallback and
trust_trace observations in the same single-CPU guest. Both the caller and
the saved-record verifier must preserve that provenance.
"""
from hashlib import sha256
import json
from . import el0
from .el0 import require
from .entry_profile import CDHASH, LAUNCHD, DYLD, ENTRY, SIGNATURE
from .identity import MAC, RET, hmp_value
from .reason import kernel_range

SET_PC = 0xfffffff00bb71a48
SET_RETURN = 0xfffffff00bea7778
SIGN = 0xfffffff00bea50bc
SIGN_RETURN = 0xfffffff00bea5ca8
SYMBOLS = {"_thread_setentrypoint": SET_PC, "_process_signature": SIGN, "_proc_pid": 0xfffffff00beb689c,
           "_activate_exec_state": 0xfffffff00bea7670, "_exec_mach_imgact": 0xfffffff00be9fa98,
           "___mac_execve": 0xfffffff00bea58e4}

# From the same fileset as pid1_trace.historical. Cross-check in RAM at
# the corresponding stop. Includes the image_params.ip_new_thread reload.
SITES = {
    "activate": (0xfffffff00bea02e4, 20, "bbaec841cacb919475f98186fecc490781705f9ec5f405d89d8d8fdd39626ff6"),
    "frame": (SYMBOLS["_activate_exec_state"], 40, "fc11bf78fa9535c8bbdfd81137a84fbdcf5c6a43c72c1f82c9b8c8cf77bf9755"),
    "entry": (SET_RETURN-12, 12, "6df4a83ee80af312c35603380774d164f6c0c442fed21bd0eef8b4030e9328cd"),
    "signature": (SIGN_RETURN-12, 20, "497c00002b139859d5a472a30c009e60273258598812291644f69e29b3a61636"),
    "pid": (SYMBOLS["_proc_pid"]+0x48, 4, "893e709d23f312798ee36ec3d003f9e545730e15d8a995f6edbe0eb8326685ef"),
}


def sites(read, names):
    for name in names:
        va, n, digest = SITES[name]
        require(sha256(read(va, n, "first." + name)).hexdigest() == digest, "EL1 site " + name)


def mac_results(stages, rows):
    """Return the actual two W0 values from the ordered, replayed kernel trace."""
    require(len(stages) == len(set(stages)) and "init_fallback" in stages and
            rows["init_fallback"]["init"]["path"] == LAUNCHD, "fallback")
    events = [k for k in stages[stages.index("init_fallback")+1:] if k.startswith("tc_")]
    index = 0
    results = {}
    for i, path in enumerate((LAUNCHD, DYLD)):
        name = f"tc_mac_{i:02d}"
        require(events and events.pop(0) == name and rows[name]["trust"]["kind"] == "mac"
                and rows[name]["trust"]["caller"] == hex(RET-4), "MAC order")
        count = 0
        while events and events[0].startswith("tc_query_"):
            q = f"tc_query_{index:02d}"
            require(events[:2] == [q, q+"_ret"] and rows[q]["trust"]["kind"] == "query"
                    and rows[q]["trust"]["cdhash"] == CDHASH[path]
                    and rows[q+"_ret"]["trust"]["kind"] == "query"
                    and rows[q+"_ret"]["trust"]["same_sp"] is True, "query identity")
            del events[:2]
            count += 1
            index += 1
        require(count and events and events.pop(0) == name+"_ret", "MAC nesting")
        ret = rows[name+"_ret"]["trust"]
        require(ret["kind"] == "mac" and ret["same_sp"] is True and
                type(ret["w0"]) is int and 0 <= ret["w0"] < 1 << 32, "MAC result")
        results[path] = ret["w0"]
    require(not events and stages[-1] == "tc_mac_01_ret", "additional events")
    return results


def mac_image(raw):
    """Check the two MAC arguments before any panic or activation is available."""
    images = []
    for i, path in enumerate((LAUNCHD, DYLD)):
        name = f"tc_mac_{i:02d}"
        regs = {k: int(v, 16) for k, v in json.loads(raw(name+".json")).items()}
        hmp = raw(name+".txt").decode("ascii")
        require(regs["pc"] == MAC and regs["x30"] == RET and regs["cpsr"] & 31 in (4, 5)
                and regs["x23"] == hmp_value(hmp, "x2") == hmp_value(hmp, "x23")
                and regs["x26"] == hmp_value(hmp, "x26")
                and (regs["x26"], hmp_value(hmp, "x27")) == SIGNATURE[path], "MAC arguments")
        images.append(regs["x23"])
    require(images[0] == images[1] and kernel_range(images[0], 816, 8), "MAC image_params")
    return images[0]


def scalar(mem, va, size, label):
    data = mem.read(va, size, "first." + label)
    require(len(data) == size, "short field")
    return int.from_bytes(data, "little")


class Probe:
    """Call only after normal InitTrace and trust_trace verification.

    The caller first watches SET_PC, then SIGN and SIGN_RETURN. Arm a user
    breakpoint only after returned() supplies the reviewed slid entry.
    """

    def __init__(self, data, base, symbols):
        from offline.root_contract.prelink import COMPRESSED
        require(base == 0xfffffff007004000 and len(data) == COMPRESSED[1]
                and sha256(data).hexdigest() == COMPRESSED[0]
                and all(symbols.get(k) == va for k, va in SYMBOLS.items()), "fileset")
        sites(lambda va, n, _: data[va-base:va-base+n], SITES)
        self.next = self.lookup = None

    def arm(self, stages, rows, raw):
        """Use immediately after both reviewed MAC callbacks have returned."""
        require(self.next is None and self.lookup is None, "already armed")
        require(not any(mac_results(stages, rows).values()), "MAC denied")
        self.image = mac_image(raw)
        self.lookup = int(rows["init_fallback"]["init"]["entry_sp"], 16)
        require(kernel_range(self.lookup, 1, 16), "fallback stack")
        self.next = SET_PC
        return self.next

    def entry(self, mem, regs):
        require(self.next == regs["pc"] == SET_PC and regs["x30"] == SET_RETURN
                and regs["cpsr"] & 31 in (4, 5), "activation stop")
        lookup = self.lookup
        sp = regs["sp"]
        require(kernel_range(sp, 0x120, 16)
                and sp + 0x120 < lookup - 0x120 and sp >> 14 == lookup >> 14, "activation stack")
        sites(mem.read, ("activate", "frame", "entry"))
        # _exec_mach_imgact passes X3 = SP + 0x90. _activate_exec_state
        # allocates 0x40 bytes and saves X22/X21/X19 before moving X3 to X20.
        result = regs["x20"]
        require(result == sp + 0xd0 and scalar(mem, result+8, 8, "target") == regs["x1"],
                "load result")
        flags = scalar(mem, result+68, 2, "flags")
        # needs_dynlinker, dynlinker, validentry, using_lcmain, both 64-bit flags.
        require(flags & 0x1ae == 0x1ae, "dynamic loader flags")
        self.pc, self.thread = regs["x1"], regs["x0"]
        offset = ENTRY[DYLD][0]
        require(offset <= self.pc < 1 << 47 and (self.pc-offset) % 4096 == 0, "dyld slide")
        require(kernel_range(self.thread, 1, 8) and self.thread == scalar(mem, sp+16, 8, "thread"),
                "activation thread")
        self.proc = scalar(mem, sp+24, 8, "proc")
        require(kernel_range(self.proc, 100, 8) and self.image == scalar(mem, sp+40, 8, "imgp"),
                "exec context")
        self.sign_sp = lookup - 0xa0 - 0x80
        self.next = SIGN
        return dict(user_entry=hex(self.pc), slide=hex(self.pc-offset), flags=hex(flags))

    def signature(self, mem, regs):
        require(self.next == regs["pc"] == SIGN and regs["x30"] == SIGN_RETURN
                and regs["cpsr"] & 31 in (4, 5) and regs["sp"] == self.sign_sp
                and (regs["x0"], regs["x1"]) == (self.proc, self.image), "signature stop")
        sites(mem.read, ("signature", "pid"))
        pid = scalar(mem, self.proc+96, 4, "p_pid")
        thread = scalar(mem, self.image+696, 8, "ip_new_thread")
        require(pid == 1 and thread == self.thread, "PID or thread")
        require(scalar(mem, self.image+732, 4, "ip_mac_return") == 0 and
                scalar(mem, self.image+808, 8, "ip_cs_error") == 0, "pending policy failure")
        self.next = SIGN_RETURN
        return dict(pid=pid, same_thread=True)

    def returned(self, regs):
        require(self.next == regs["pc"] == SIGN_RETURN and regs["cpsr"] & 31 in (4, 5)
                and regs["sp"] == self.sign_sp and regs["x20"] == self.proc
                and regs["x0"] & 0xffffffff == 0, "signature return")
        self.next = self.pc
        return self.pc

    def _target(self):
        require(self.next is not None and self.next < 1 << 47 and self.next == self.pc,
                "EL1 evidence incomplete")
        self.next = None
        return self.pc, self.thread, ENTRY[DYLD][1], 0x140000000

    def observe(self, g, q, phys):
        return el0.capture(g, q, phys, *self._target())

    def replay(self, row):
        """Replay after repeating this probe's EL1 checks from the same capture."""
        el0.replay(row, *self._target())
