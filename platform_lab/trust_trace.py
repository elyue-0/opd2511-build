"""Read-only ArmVirt PID 1 observations for the compressed recovery fileset.

Record actual state at the start of XNU's init lookup and again at the
terminal SIGKILL. No writable guest interface, user pages or kext internals.
The optional extra stops cover only XNU's public kernel entry points and
their normal AAPCS64 returns. Every read also passes the saved TTBR1 walk.
"""
import re
from pid1_trace import reason

STATE = {
    "_trust_cache_static_init": 1, "_trust_cache_static_loaded": 1,
    "_num_static_trust_caches": 4, "_num_engineering_trust_caches": 4,
    "_num_loadable_trust_caches": 4, "_trust_cache_rt": 8,
}
POINTS = {"mac": "_mac_vnode_check_signature", "query": "_query_trust_cache"}
NAMES = (*STATE, *POINTS.values(), "_trust_cache_rt_storage")
PREFIX = "tc_"
LIMIT = 32


def require(ok, why):
    if not ok:
        raise ValueError("trust observation: " + why)


def state(mem, symbols):
    values = {key[1:]: int.from_bytes(mem.read(symbols[key], n, "tc." + key[1:]), "little")
              for key, n in STATE.items()}
    require(values.pop("trust_cache_rt") == symbols["_trust_cache_rt_storage"], "runtime object")
    require(values["trust_cache_static_init"] == 1 and
            values["trust_cache_static_loaded"] in (0, 1) and
            values["trust_cache_static_loaded"] == int(values["num_static_trust_caches"] > 0),
            "inconsistent static state")
    return dict(values, runtime_storage_bound=True)


def add(watch, pc, name):
    require(pc not in watch and name not in watch.values(), "watch collision")
    watch[pc] = name


def check_abi(hmp, regs):
    for name, key in (("PC","pc"), ("X00","x0"), ("X01","x1"), ("X30","x30"), ("SP","sp")):
        values = re.findall(r"\b" + name + r"=([0-9a-fA-F]{16})\b", hmp)
        require(len(values) == 1 and int(values[0],16) == regs[key], "HMP " + name)
    require(regs["cpsr"] & 31 in (4,5) and reason.kernel_range(regs["sp"],16,16), "EL1 stack")


class Probe:
    def __init__(self, data, meta, syms):
        self.base = int(meta["image_base"],16)
        self.data = data
        self.syms = syms
        self.loader = None
        self.site = reason.HISTORY
        if "strict_measurement" in meta:
            from . import policy_sample
            pin, _, _ = policy_sample.profile(meta)
            require(all(k in syms for k in policy_sample.FLAGS),
                    "unsupported measured trace")
            from .loader_trace import Loader
            self.site = reason.DELAYED if pin == policy_sample.COLD_APFS else reason.STRICT
            self.loader = Loader(data,self.base,syms)
            site = self.site
            i = site.resume - self.base
            reason.verify_code(data[i-reason.CALLSITE_BYTES:i],
                               data[site.fmt-self.base:site.fmt-self.base+len(reason.FMT)],site)
            for addr, value in ((site.killed,b"(CS_KILLED)\0"), (site.empty,b"\0"), (site.none,b"none\0")):
                require(data[addr-self.base:addr-self.base+len(value)] == value, "panic literal drift")
            require(syms["_panic"] == site.panic, "unsupported panic entry")
        require(all(n in syms and self.base <= syms[n] <= self.base + len(data) - 8
                    for n in NAMES) and len({syms[n] for n in NAMES}) == len(NAMES), "missing symbols")
        self.pending = []
        self.count = dict.fromkeys(POINTS,0)
        self.initial = None
        self.finished = False

    def arm(self, key, watch):
        index = self.count[key]
        require(index < LIMIT, "too many checks")
        add(watch, self.syms[POINTS[key]], f"{PREFIX}{key}_{index:02d}")

    def observe(self, stage, mem, regs, hmp, watch, path_sp):
        if stage not in ("init_fallback", "_panic", "init_fallback_ret") and not stage.startswith(PREFIX):
            return {}
        check_abi(hmp, regs)
        observed = {}
        if self.loader is not None:
            from .policy_sample import sample
            observed["policy"] = sample(mem,self.syms)
        require(not self.finished and path_sp and regs["sp"] <= path_sp and
                regs["sp"] // 16384 == path_sp // 16384, "init thread")
        if self.loader:
            item = self.loader.event(stage,regs,hmp,mem,watch)
            if item is not None:
                observed['loader'] = item
                if stage.startswith(PREFIX):
                    return observed
        if stage == "init_fallback":
            require(self.initial is None and not self.pending, "second fallback")
            self.initial = state(mem, self.syms)
            for key in POINTS:
                self.arm(key, watch)
            return {"state": self.initial, **observed}
        require(self.initial is not None, "missing fallback")
        if stage in ("_panic","init_fallback_ret"):
            require(not self.pending, "unfinished signature check")
            final = state(mem, self.syms)
            require(self.initial == final, "changed cache population during exec")
            self.finished = True
            row = {"state": final, "calls": self.count.copy(), **observed}
            if stage == "_panic":
                why = reason.observe(mem,regs,self.syms,self.site)
                from_regs = reason.from_hmp(hmp,regs,self.syms,self.site)
                require(dict(why, evidence=from_regs["evidence"]) == from_regs, "panic argument mismatch")
                row["reason"] = why
                if self.site is reason.HISTORY:
                    # Only that specimen reached process_signature. The strict
                    # loader's failure is observed directly at its own calls.
                    from pid1_trace.exec_context import observe_exec
                    row["exec"] = observe_exec(mem,regs,path_sp)
            return row
        if stage.endswith("_ret"):
            require(bool(self.pending), "return without entry")
            name, key, ret, sp = self.pending.pop()
            require(stage == name + "_ret" and (regs["pc"], regs["sp"]) == (ret, sp), "caller or return stack")
            self.arm(key,watch)
            return dict(kind=key, w0=regs["x0"] & 0xffffffff, same_sp=True, **observed)
        key = next((k for k in POINTS if stage.startswith(PREFIX + k + "_")), None)
        require(key and stage == f"{PREFIX}{key}_{self.count[key]:02d}" and
                regs["pc"] == self.syms[POINTS[key]] and
                all(item[1] != key for item in self.pending), "probe ordering")
        ret = regs["x30"]
        offset = ret - self.base
        require(4 <= offset <= len(self.data)-4 and not ret % 4 and
                mem.read(ret-4,4,"tc.caller") == self.data[offset-4:offset], "live caller")
        if self.pending:
            require(regs["sp"] < self.pending[-1][3], "nested call stack")
        row = dict(kind=key, caller=hex(ret-4), entry_sp=hex(regs["sp"]), **observed)
        if key == "query":
            # The kernel API receives a fixed 20-byte CodeDirectory digest.
            require(reason.kernel_range(regs["x1"],20), "query outside kernel VA")
            row.update(query_type=regs["x0"] & 0xffffffff,
                       cdhash=mem.read(regs["x1"],20,"tc.cdhash").hex())
        self.count[key] += 1
        self.pending.append((stage, key, ret, regs["sp"]))
        add(watch, ret, stage+"_ret")
        return row

    def report(self):
        require(self.finished and not self.pending, "incomplete observation")
        return dict(scope="ArmVirt XNU EL1 probes", counts=self.count.copy(),
                    guest_memory_modified_by_observer=False, el0_observed=False)
