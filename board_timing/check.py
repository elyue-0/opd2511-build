"""Read-only OPD2511 timing evidence versus three archived ArmVirt IRQ traces.

Run python3 -B -m board_timing.check from build-ci. No ADT file, device I/O,
register writes or boot modes. A passing comparison always retains HOLD.
"""
import json
from struct import pack

from board_timing import host
from board_timing.host import audit
from board_entry_memory import check as mem
from physical import check as old
from physical.check import need

CPU = "/cpus/cpu0"
INTC = "/arm-io/intc"


def one(nodes, why):
    items = list(nodes)
    need(len(items) == 1, why)
    return items[0]


def select(tree, compatible):
    return one((n for n in tree.walk() if n.enabled() and compatible in n.strings("compatible")),
               "ambiguous or missing "+compatible)


def provider(tree, phandle):
    match = one((n for n in tree.walk() if n.cells("phandle") == [phandle]),
                "ambiguous or missing phandle")
    need(match.enabled(), "disabled provider")
    return match


def discover(dt, tree, gic, ids, hz, mpidr):
    # The unrelated timer@17810000 matches some base-name FDT queries.
    timer = select(tree, "arm,armv8-timer")
    controller = select(tree, "arm,gic-v3")
    soc = timer.parent
    need(timer.name == "timer" and soc.name == "soc" and soc.parent is tree
         and controller.parent is soc and "/soc/"+controller.name == gic["node"]
         and "reg" not in timer.properties and "interrupts-extended" not in timer.properties
         and timer.properties.get("always-on") == b"", "architected timer path")
    need(timer.scalar("clock-frequency") == hz == 19_200_000, "timer and optical counter disagree")
    parent = timer
    while parent is not None and "interrupt-parent" not in parent.properties:
        parent = parent.parent
    need(parent is soc and provider(tree, parent.scalar("interrupt-parent")) is controller
         and controller.scalar("#interrupt-cells") == 3
         and controller.properties.get("interrupt-controller") == b""
         and controller.scalar("#redistributor-regions") == 1, "interrupt provider")
    interrupts = timer.cells("interrupts")
    ppi = audit.virtual_timer(interrupts)
    need(interrupts == [v for number in (13, 14, 11, 10) for v in (1, number, 0xff08)]
         and controller.cells("interrupts") == gic["interrupt_cells"], "PPI order or type")
    regions = [[dt.physical(soc, a, n), n] for a, n in dt.registers(controller)]
    step = controller.cells("redistributor-stride")
    need(regions == gic["reg"] and len(step) == 2 and dt.number(step) == gic["stride"]
         and controller.strings("compatible") == gic["compatible"], "live FDT vs B29 GIC")

    cpus = one((n for n in tree.children if n.name == "cpus" and n.enabled()), "CPU root")
    nodes = [n for n in cpus.children if n.enabled() and n.strings("device_type") == ["cpu"]]
    need(cpus.scalar("#address-cells") == 2 and cpus.scalar("#size-cells") == 0
         and sorted(n.cells("reg") for n in nodes) == [[0, i] for i in ids], "CPU affinities")
    need(mpidr == 0x80000000, "different optical boot CPU")
    affinity = (mpidr & 0xffffff) | ((mpidr >> 8) & 0xff000000)
    boot = one((c for c in nodes if dt.number(c.cells("reg")) == affinity), "boot affinity")
    need(boot.strings("compatible") == ["arm,armv8"] and boot.cells("clocks") == [5, 0],
         "boot clock specifier")
    source = provider(tree, boot.cells("clocks")[0])
    need(source.scalar("#clock-cells") == 1 and source.scalar("reg") == 0x13
         and source.parent.strings("compatible") == ["arm,scmi"], "boot clock provider")
    for node in (cpus, boot, source):
        need(not ({"clock-frequency", "bus-frequency", "timebase-frequency"} & node.properties.keys()),
             "reassess available clock evidence")
    return dict(boot_mpidr=mpidr, affinity=affinity, counter_hz=hz, reg=regions,
                stride=dt.number(step), virtual_intid=ppi, interrupt_cells=interrupts,
                scmi_clock_specifier=boot.cells("clocks"), scmi_protocol=source.scalar("reg"),
                bus_hz=None, cpu_hz=None)


def projection(dt, profile):
    # In-memory predicate input only. Omit unknown clocks, chosen and unrelated devices.
    (gd, gs), (rd, rs) = profile["reg"]
    cells = {"#address-cells": pack("<I", 2), "#size-cells": pack("<I", 2)}
    values = {
        "": cells, "/cpus": {},
        CPU: {"device_type": b"cpu\0", "state": b"running\0", "reg": pack("<I", profile["affinity"]),
              "timebase-frequency": pack("<I", profile["counter_hz"])},
        "/arm-io": {**cells, "device_type": b"arm-io\0", "ranges": pack("<3Q", 0, gd, rd+rs-gd)},
        INTC: {"compatible": b"arm,gic-v3\0", "reg": pack("<4Q", 0, gs, rd-gd, rs),
               "redistributor-stride": pack("<Q", profile["stride"])},
    }
    blob = audit.pack_adt(dt, values)
    need(audit.parse_adt(blob) == values, "ADT round trip")
    return values, blob


def board(dt, pe, exe):
    device, ids, _, digest, _ = audit.evidence(audit.WORKSPACE)
    fdt = mem.sealed(mem.ARCHIVE/"live-opd2511-20261225.dtb", digest)
    third = mem.third_observation()
    need(third["fixed_center"] and not third["calibrated"] and not third["xnu_tested"],
         "optical evidence scope changed")
    mpidr = int(third["readings"]["mpidr"], 16)
    gic = device["gic"]
    profile = discover(dt, dt.read_fdt(fdt), gic, ids, third["readings"]["counter_hz"], mpidr)
    need(profile["counter_hz"] == device["generic_timer"]["android_dt_hz"], "B29 counter")
    regs, captures = mem.maps(mem.ARCHIVE)
    arch = (int(regs["ID_AA64PFR0_EL1"], 16) >> 24) & 15
    need(regs == device["cpu"]["registers"] and arch == 3, "B8 processor feature field")
    overlap = {}
    for name, capture in captures.items():
        rows = old.decode(capture)
        overlap[name] = [sum(lo < a+n and a < hi for lo, hi, *_ in rows)
                         for a, n in profile["reg"]]
        need(overlap[name] == [0, 0], "reassess GIC descriptor coverage")
    props, blob = projection(dt, profile)
    bounds = audit.check_gic(props, gic, len(ids))
    readback = host.read_props(exe, blob, mpidr)
    need(all(readback[k] == profile[k] for k in ("reg", "stride", "virtual_intid",
         "counter_hz", "affinity")), "ArmCpu and DT disagree")
    faults = {str(t): host.clocks(pe, blob, t, missing_bus=True) for t in (0, 24_000_000)}
    return dict(fdt_sha256=digest, optical_label=third["label"], calibrated=third["calibrated"],
                fixed_center=third["fixed_center"], profile=profile, id_aa64pfr0_gic=arch,
                descriptor_overlaps_dist_redist=overlap, geometric_bounds=bounds,
                host_property_readback=readback, pe_missing_bus_by_target=faults,
                pidr2=None, typer=None, irq_observed=False, mmio_ownership_proven=False)


def compare():
    from board_timing import guest  # Only the archived comparison needs adt/out.
    with host.readers() as (dt, pe, exe):
        observed = board(dt, pe, exe)
        checks = []
        for case in guest.TRACES:
            blob, trace = guest.replay(case)
            readback = host.read_props(exe, blob, trace["boot_mpidr"])
            need(readback["stride"] == trace["stride_override"] == 0
                 and readback["virtual_intid"] == trace["virtual_intid"]
                 and readback["counter_hz"] == trace["driver_counter_hz"]
                 and readback["enable_mask"] == trace["enable_mask"]
                 and readback["reg"] != observed["profile"]["reg"], "guest GIC contract")
            rates = host.clocks(pe, blob, trace["target_hz"])
            need(rates == [trace["apb_hz"], trace["cpu_hz"], trace["pe_hz"], *trace["scale"]],
                 "guest PE replay")
            checks.append(dict(trace=trace, host_readback=readback, pe_rates=rates))
    return dict(board=observed, virtual_control=checks, physical_handoff="HOLD",
                scope="Archived evidence and host property predicates only. No board IRQ or CPU rate.")


if __name__ == "__main__":
    print(json.dumps(compare(), indent=2))
