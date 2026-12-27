"""Observe XNU creating the QEMU options service, without modifying the guest."""
import re
from entry import check, digest
from .volatile import BANK_SHA

METHODS = {
    "options_create": "__ZN22IOPlatformExpertDevice11createNVRAMEv",
    "options_start": "__ZN9IODTNVRAM5startEP9IOService",
    "options_format": "__ZN9IODTNVRAM15initImageFormatEv",
    "chrp_image": "__ZN18IONVRAMCHRPHandler16unserializeImageEPKhy",
    "chrp_variables": "__ZN18IONVRAMCHRPHandler20unserializeVariablesEv",
    "chrp_dictionary": "__ZN18IONVRAMCHRPHandler10getVarDictER11OSSharedPtrI12OSDictionaryE",
}
GLOBAL = "__ZL15gIOOptionsEntry"
RETURNS = {"chrp_image": 0, "chrp_variables": 0, "chrp_dictionary": 0, "options_start": 1}
ORDER = ["options_create", "options_start", "options_format", "chrp_image", "chrp_image_ret",
         "chrp_variables", "chrp_dictionary", "chrp_dictionary_ret", "chrp_variables_ret", "options_start_ret"]


class Observation:
    def __init__(self, data, meta, enabled, plain=None, *, startup=False):
        import advance
        self.enabled = enabled
        self.base = int(meta["image_base"], 16)
        names = (*METHODS.values(), GLOBAL)
        self.startup = None
        if startup:
            from .startup_trace import Startup, NAMES
            check(plain is True and enabled, 'unexpected startup observer')
            names += NAMES
            if "strict_measurement" in meta:
                from . import policy_sample
                names += policy_sample.NAMES
        symbols = advance._load_symbols(data, header=meta["kernel_header_offset"], extra=names)
        check(all(n in symbols for n in names), "platform symbol coverage")
        self.global_va = symbols[GLOBAL]
        self.sites = {k: symbols[name] for k, name in METHODS.items()}
        self.taken, self.return_sp, self.status, self.service = [], {}, {}, {}
        self.image_sha = None
        self.mapping = None
        if plain is not None:
            from .mapping import Mapping
            self.mapping = Mapping(data, meta, plain)
            self.sites.update(self.mapping.sites)
        if startup:
            self.startup = Startup(data,meta,symbols)
            check(not set(self.startup.sites.values()).intersection(self.sites.values()), 'startup collision')
            self.sites.update(self.startup.sites)

    def check_stop(self, stage, regs, hmp, memory):
        if self.startup:
            self.startup.stop(stage,regs,hmp,memory)
            self.sites.update(self.startup.sites)
            if stage in self.startup.sites:
                return
        if stage in ("_ConfigureIOKit", "options_create", "options_start", "options_start_ret", "_panic", "_bsd_init"):
            addr = int.from_bytes(memory.read(self.global_va, 8, "platform.options"), "little")
            self.service[stage] = addr
        if self.mapping and stage in self.mapping.sites:
            self.mapping.record(stage, regs, memory)
            self.sites.update(self.mapping.sites)
            return
        if stage not in self.sites:
            return
        check(regs["pc"] == self.sites[stage] and stage not in self.taken, "platform PC or duplicate")
        self.taken.append(stage)
        if stage in RETURNS:
            target = regs["x30"]
            check(not target % 4 and self.base < target < self.base+(256 << 20)
                  and target not in self.sites.values(), "invalid return stop")
            self.sites[stage+"_ret"] = target
            self.return_sp[stage] = regs["sp"]
        elif stage.endswith("_ret"):
            source = stage[:-4]
            check(regs["sp"] == self.return_sp[source], "return stack mismatch at "+stage)
            self.status[source] = regs["x0"] & 0xffffffff
        if stage == "options_start":
            check(regs["x0"] != 0 and regs["x0"] == self.service[stage], "unexpected options receiver")
        if stage == "chrp_image":
            check(self.enabled, "unexpected CHRP call")
            length = int(re.search(r"\bX02=([0-9a-fA-F]+)", hmp)[1], 16)
            address = int(re.search(r"\bX01=([0-9a-fA-F]+)", hmp)[1], 16)
            check(length == 8192 and address == regs["x1"] != 0, "wrong CHRP call arguments")
            self.image_sha = digest(memory.read(address, length, "platform.chrp"))
            check(self.image_sha == BANK_SHA, "CHRP image differs from initial ADT")

    def add_return(self, stage, watch):
        if self.startup:
            self.startup.arm(stage,watch)
        if self.mapping and stage == "_arm_vm_prot_finalize":
            pc = self.sites["vm_finalize_ret"]
            check(pc not in watch, "finalization return conflict")
            watch[pc] = "vm_finalize_ret"
        if stage in RETURNS:
            name = stage+"_ret"
            pc = self.sites[name]
            check(pc not in watch, "ambiguous return breakpoint")
            watch[pc] = name

    def result(self, stages):
        expected = ORDER if self.enabled else ["options_create"]
        check(self.taken == expected, "platform path "+repr(self.taken))
        terminal = "_bsd_init" if self.mapping and self.mapping.plain else "_panic"
        check(stages[-1] == terminal, "unexpected platform stopping point")
        check(stages.index("_ConfigureIOKit") < stages.index(expected[0]) and
              stages.index(expected[-1]) < stages.index(terminal), "platform stage order")
        check(self.status == (RETURNS if self.enabled else {}), "platform return values "+repr(self.status))
        check(self.service["_ConfigureIOKit"] == self.service["options_create"] == 0, "pre-existing service")
        if self.enabled:
            check(self.service["options_start"] == self.service["options_start_ret"] ==
                  self.service[terminal] != 0, "options lifetime")
        else:
            check(not self.service["_panic"], "options in baseline")
        return dict(scope="ArmVirt early IOKit only", calls=self.taken, returns=self.status,
                    observed_bank_sha256=self.image_sha,
                    options_present={k: bool(v) for k,v in self.service.items()})
