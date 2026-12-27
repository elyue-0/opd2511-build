"""Additional checks only for the pinned ArmVirt IOKit and XNU VM paths."""
from entry import check

POLICY = ("IONVRAM.cpp:initImageFormat:1586 - NVRAM size is 8192 bytes",
          "_bankSize=0x2000, _bankCount=0x1, _currentBank=0",
          "Darwin Image4 Extension Version 7.0.0",
          "Security policy loaded: AppleImage4 hooks (AppleImage4)")
REGISTERED = ("Security policy loaded: Apple Mobile File Integrity (AMFI)",
              "AMFI: Booted in a VM",
              "Security policy loaded: Guarded vnode policy (vnguard)")
ASSERTION = ("arm_vm_init.c:1378 Assertion failed: !kva_active || (ppte[i] == ARM_PTE_EMPTY)"
             " || ((ppte[i] & ARM_PTE_HINT) == (ptmp & ARM_PTE_HINT))")
MATCH = ["_StartIOKitMatching", "__ZN13ArmDTPlatform9configureEP9IOService",
         "__ZN6ArmCpu5probeEP9IOServicePi", "__ZN6ArmCpu5startEP9IOService",
         "__ZN13ArmDTPlatform16createDeviceNubsEP9IOService"]


def profiles(report):
    method = "algorithm_source" in report.get("volatile_platform", {})
    page = report.get("page_trace")
    check("page_trace" not in report or method and isinstance(page, dict) and
          type(page.get("use_contiguous_hint")) is bool, "unsupported page evidence")
    plain = page is not None and not page["use_contiguous_hint"]
    check(("driver_samples" in report) == plain, "missing or stray driver record")
    return method, plain, "_bsd_init" if plain else "_panic", "QEMU_BSD_INIT_ENTRY" if plain else "HOLD"


def sequence(report, stages, late, plain):
    path = ["_img4_interface_register", "_amfi_interface_register", "_trust_cache_runtime_init"]
    if "startup_trace" in report:
        from .startup_trace import selected
        stages = selected(stages, "strict_measurement" in report)
    if "page_trace" in report:
        path += ["_arm_vm_prot_finalize"]
    if plain:
        # The platform nub and CPU service run on different IOKit work loops.
        # Constrain both, without imposing a spurious total order on them.
        nub = MATCH[-1]
        check(stages.index(MATCH[1]) < stages.index(nub) < stages.index("_bsd_init"),
              "nub creation outside matching")
        stages = [s for s in stages if s != nub and not ("cpu_trace" in report and s.startswith("cpu_"))]
        path += ["vm_finalize_ret", *MATCH[:-1], "_bsd_init"]
        check(not {"panic", "abort_instruction", "reason", "error"}.intersection(late),
              "unexpected BSD stop metadata")
    else:
        path += ["_panic"]
    check(stages[-len(path):] == path, "unexpected VM finalization path")


def log_lines(logs, registered):
    text = logs["msgbuf_tail"]
    records = POLICY + (REGISTERED if registered else ())
    check(all(text.count(s) == 1 for s in records) and sorted(records, key=text.index) == list(records),
          "volatile log records")


def assertion(panic, late, memory, regs, buf, base):
    pc = int(panic["pc"], 16)
    check(panic["text"] == ASSERTION and panic["esr"] == hex(regs["ESR_EL1"]) == "0xf200bffc" and
          pc == regs["x1"] == 0xfffffff00c24102c and
          panic["x"][19] == panic["x"][25] == "0xfffffff007010000" and
          panic["x"][2] == "0x108010000" and panic["x"][21] == "0xfffffff00700c000",
          "unexpected VM assertion")
    raw = memory.read(pc, 4, "abort_site")
    check(raw == buf[pc-base:pc-base+4] and raw.hex() == late["abort_instruction"] == "80ff37d4",
          "VM assertion site")


def registered(snapshot, value, late, base, limit):
    # Registration input and the kernel global are separate observations.
    # The kernel can store a copy instead of the caller's address.
    check(base <= snapshot("_amfi_interface_register")["x0"] < limit and
          base <= value < limit and hex(value) == late["interfaces"]["_trust_cache_runtime_init"]["_amfi"],
          "missing registered interface")
