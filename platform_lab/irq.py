"""First blocking and CPU-service observations after a diskless BSD lookup.

Breakpoints are scoped to ArmVirt. Only normal kernel RAM is sampled. A wait
function entry alone never establishes that the thread actually slept.
"""
import re
from entry import check

MATCH = "wait_matching_service"
MATCH_SYMBOL = "__ZN9IOService31waitForMatchingServiceWithTokenEP12OSDictionaryyP24IOUserServerCheckInToken"
NOTIFY = "__ZN9IOService23syncNotificationHandlerEPvS0_PS_P10IONotifier"
SLEEP = "_IORecursiveLockSleepDeadline"
WAKE = "_IORecursiveLockWakeup"
TIMER = "_timer_intr"
STAGES = (MATCH_SYMBOL, NOTIFY, SLEEP, WAKE, "_ml_install_interrupt_handler", "_processor_boot",
          "_cpu_start", "_cpu_machine_init", "_PE_cpu_machine_init", TIMER)
FLAGS = ("_max_cpus_initialized", "_gCPUsRunning")


def arm(watch, symbols):
    for s in STAGES:
        check(symbols[s] not in watch, "interrupt watch collision "+s)
        watch[symbols[s]] = MATCH if s == MATCH_SYMBOL else s


def sample(stage, regs, mem, symbols, text):
    row = {}
    for name, width in zip(FLAGS,(4,1)):
        row[name] = int.from_bytes(mem.read(symbols[name],width,"irq."+name),"little")
    check(row[FLAGS[0]] in (0,1,2) and row[FLAGS[1]] in (0,1), "CPU state values")
    if stage in (MATCH, SLEEP, WAKE):
        for n in range(3):
            v, = re.findall(r"\bX0"+str(n)+r"=([0-9a-fA-F]+)",text)
            check(regs["x"+str(n)] == int(v,16), "IOKit argument mismatch")
        if stage == MATCH:
            row["timeout_ns"] = regs["x1"]
        else:
            row.update(lock=hex(regs["x0"]),event=hex(regs["x1"]))
            if stage == SLEEP:
                row["deadline"] = regs["x2"]
    if stage in ("cpu_rtclock",TIMER):
        row["w0"] = regs["x0"] & 0xffffffff
    return row


def verify(follow, stages):
    """Check the complete path actually observed on the two uniprocessor clocks."""
    from offline.cpu_contract.trace import ENABLE
    rows = follow["samples"]
    # Shared IOService callers can execute the start LR on other stacks.
    order = [v for v in stages if v != "cpu_start_ret"]
    initial = [MATCH,SLEEP]
    if follow.get("apfs_probe"):
        initial += ["_vfs_fsadd","_vfstable_add"]
        if follow.get("registration"):
            initial.append("apfs_fsadd_ret")
    expected = initial + [NOTIFY,WAKE,"_ml_install_interrupt_handler","cpu_register","_processor_boot",
                          "_cpu_start","_cpu_machine_init","_PE_cpu_machine_init","cpu_init",ENABLE,
                          "cpu_enable_ret","cpu_timebase","cpu_timebase_ret","cpu_init_ret",
                          "cpu_register_ret","driver_start_exit","cpu_interrupt","cpu_rtclock",TIMER]
    check(order == expected, "unreviewed IOBSD and IRQ order")
    service = follow["service"]
    events, status = service["events"], service["status"]
    check(status["cpu_start"] == "unmatched_stack" and not events["cpu_start_ret"]["same_sp"] and
          rows["driver_start_exit"]["w0"] == 1 and
          all(status[n] == "ok" for n in ("cpu_map","cpu_distributor","cpu_wake","cpu_iocpu_start","cpu_register"))
          and all(status[n] == "returned" for n in ("cpu_enable","cpu_init","cpu_timebase")),
          "incomplete ArmCpu initialization")
    check(events["cpu_init"]["arg_w1"] == events["cpu_timebase"]["arg_w1"] == 1, "boot CPU state")
    wait = rows[MATCH]["cpu_state"]
    sleeping, waking = (rows[k]["cpu_state"] for k in (SLEEP,WAKE))
    check(wait["timeout_ns"] == 30_000_000_000 and sleeping["deadline"] > 0 and
          all(sleeping[k] == waking[k] != "0x0" for k in ("lock","event")), "IOBSD lock and wake event")
    check(not any(rows[k]["timer"]["timer_irqs"] for k in stages[:stages.index("cpu_rtclock")]),
          "timer before first dispatch")
    check(all(rows[k]["cpu_state"]["_max_cpus_initialized"] == 1 for k in stages), "processor count")
    for k in ("cpu_rtclock",TIMER):
        row = rows[k]
        t, c = row["timer"], row["cpu_state"]
        d = t["driver"]
        check(c["w0"] == 0 and c["_gCPUsRunning"] == 1 and d["irq_masked"] and
              (d["registered"],d["gic_ready"],d["irq_id"],d["irq_phase"]) == (1,1,27,2) and
              t["timer_irqs"] == t["core0_irqs"] == 1, "first PPI 27 dispatch")
    rt = events["cpu_rtclock"]
    d = rt["driver"]
    boot = d["gic_boot"]
    check(rt["ppi27_dispatch"] and rt["irq_masked"] and d["counter_hz"] == 19_200_000 and
          d["boot_mpidr_low"] == 0x80000000 and d["gic_shared"] == d["boot_registered"] == 1 and
          boot[1] & 0x08000001 == 0x08000001 and boot[2] & 0x12 == 0x12 and boot[5] and
          boot[6] & boot[7] & 1, "driver GIC status")
    live = rows[TIMER].get("live")
    if follow.get("apfs_probe"):
        a,b = (rows[k]["request"] for k in ("_vfs_fsadd","_vfstable_add"))
        check(a["name"] == b["name"] == "apfs" and a["descriptors"]==7 and
              a["ops"] == b["ops"] and a["flags"]=="0x16479" and not a["requests_root"] and
              b["flags"]=="0x16192" and not b["mountroot"] and not b["can_mount_root"],
              "APFS registration request")
        if follow.get("registration"):
            # APFS publishes a mountroot callback after vfs_fsadd returns.
            # Its mount capability does not follow from vfe_flags alone.
            from copy import deepcopy
            before = deepcopy(rows["apfs_fsadd_ret"]["live"])
            check(before["entries"][4] == b, "APFS handle and registered node disagree")
            before["entries"][4].update(mountroot=True,can_mount_root=True)
            check(rows["apfs_fsadd_ret"]["w0"] == 0 and
                  rows["apfs_fsadd_ret"]["handle"] == rows[WAKE]["handle"] == rows[TIMER]["handle"]
                  and before == rows[WAKE]["live"] == live,
                  "registration or late APFS callback not retained")
        if live:
            check(live["registered"]==5 and live["entries"][4]["ops"] == a["ops"] and
                  live["entries"][4]["name"] == "apfs", "APFS not linked into the table")
    elif live:
        check(live["registered"] == 4, "unexpected filesystem after IOBSD")
