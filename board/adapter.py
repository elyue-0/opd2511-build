"""Build in-memory SecureDT/PE test trees. Only archived guest reservations are supported."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from typing import NamedTuple

import audit
from audit import require
from pe_probe import compile_pe

sys.path.insert(0, str(audit.HERE.parent))
from physical import check as gate


class Cpu(NamedTuple):
    reg: int
    die: int
    cluster: int
    core: int
    kind: str


class Clocks(NamedTuple):
    counter: int
    bus: int
    cpu: int


# Explicit reference policy. The CPU node suffixes alone cannot supply these metadata.
REFERENCE = (
    Cpu(0, 0, 0, 0, "E"), Cpu(0x100, 0, 0, 1, "E"), Cpu(0x200, 0, 0, 2, "E"),
    Cpu(0x300, 0, 0, 3, "E"), Cpu(0x400, 0, 0, 4, "E"), Cpu(0x500, 0, 0, 5, "E"),
    Cpu(0x10000, 0, 1, 0, "P"), Cpu(0x10100, 0, 1, 1, "P"),
)


def checked_window(chain):
    """An ADT never gets an interval from a DT extent, a whitelist or a boolean."""
    require(isinstance(chain, Path) and (chain / "result.json").is_file(), "window ownership unknown")
    pa, bits, replay = gate.simulated(chain)
    require(replay["prefix_reservation"] == "QEMU_RECORDED", "window ownership unknown")
    require(not replay["qemu_record_in_initial_2MiB_blocks"] and pa + gate.WINDOW <= 1 << bits,
            "invalid guest reservation")
    # The allocation includes the prefix covered by the first L2 block. The
    # DarwinBoot window starts at pa and stops exactly at the allocation end.
    prefix = replay["prefix_bytes"]
    return pa - prefix, gate.WINDOW + prefix, gate.WINDOW


def select(cpus, mpidr, clocks, single):
    require(isinstance(clocks, Clocks) and all(type(v) is int and 0 < v < 1 << 64 for v in clocks)
            and clocks.counter < 1 << 32, "missing or invalid clocks")
    require(min(clocks.bus, 0xffffffff) >= clocks.counter, "PE bus_to_dec_rate_den would be zero")
    require(type(mpidr) is int and mpidr & (1 << 31) and not mpidr & ~0xc1ffffff,
            "unknown or unsupported MPIDR_EL1")
    require(type(single) is bool and isinstance(cpus, (list, tuple)) and cpus
            and all(isinstance(c, Cpu) for c in cpus), "missing topology")
    require(all(type(v) is int for c in cpus for v in c[:-1]), "non-integer CPU field")
    require(len(set(c.reg for c in cpus)) == len(cpus), "duplicate affinity")
    require(len(set(c[1:4] for c in cpus)) == len(cpus), "duplicate die/cluster/core")
    require(set(cpus) == set(REFERENCE) or (single and len(cpus) == 1 and cpus[0] in REFERENCE),
            "unexpected 6+2 policy")
    boot = mpidr & 0xffffff  # Aff3 was rejected above, MT and U are not affinities.
    running = [c for c in cpus if c.reg == boot]
    require(len(running) == 1, "MPIDR_EL1 not present in topology")
    return boot, running if single else list(cpus)


def build(dt, chain, gic, cpus, *, mpidr, clocks, single, psci=None):
    """No board fallback for missing identity, clocks or allocation evidence."""
    window = checked_window(chain)
    boot, selected = select(cpus, mpidr, clocks, single)
    u32 = struct.Struct("<I").pack
    u64 = struct.Struct("<Q").pack
    children = []
    for index, cpu in enumerate(selected):
        props = [("device_type", b"cpu\0"), ("compatible", b"arm,armv8\0"),
                 ("reg", u32(cpu.reg)), ("state", b"running\0" if cpu.reg == boot else b"waiting\0"),
                 ("die-id", u32(cpu.die)), ("die-cluster-id", u32(cpu.cluster)),
                 ("cluster-core-id", u32(cpu.core)), ("cluster-type", u32(ord(cpu.kind))),
                 ("timebase-frequency", u32(clocks.counter))]
        if cpu.reg == boot:
            props += [("bus-frequency", u64(clocks.bus)), ("clock-frequency", u64(clocks.cpu))]
        children.append(dt.node(f"cpu{index}", props))
    chosen = dt.node("chosen", [("dram-base", u64(window[0])), ("dram-size", u64(window[1])),
                                ("darwinboot-memory-size", u64(window[2]))], [dt.node("memory-map")])
    nodes = [chosen, dt.node("cpus", children=children)]
    if not single:
        require(psci in ("hvc", "smc"), "explicit PSCI method required for SMP")
        nodes.append(dt.node("psci", [("method", psci.encode() + b"\0")]))
    (gd, gs), (rd, rs) = gic["reg"]
    require(gic["compatible"] == ["arm,gic-v3"] and gd + gs <= rd and
            (rd + rs <= window[0] or window[0] + window[1] <= gd), "invalid GIC region")
    intc = dt.node("intc", [("compatible", b"arm,gic-v3\0"), ("interrupt-controller", b""),
                            ("reg", struct.pack("<4Q", 0, gs, rd - gd, rs)),
                            ("redistributor-stride", u64(gic["stride"]))])
    nodes.append(dt.node("arm-io", [("device_type", b"arm-io\0"), ("#address-cells", u32(2)),
                                   ("#size-cells", u32(2)), ("ranges", struct.pack("<3Q", 0, gd, rd + rs - gd))],
                         [intc]))
    blob = dt.node("device-tree", [("model", b"offline-board-test\0")], nodes)
    tree = audit.parse_adt(blob)
    audit.check_gic(tree, gic, len(selected))
    status = audit.check_topology(tree, [c.reg for c in selected], clocks.counter, mpidr,
                                  [c.kind for c in selected])
    require(not status["missing_running_properties"] and audit.cluster_defaults(tree)["coherent"],
            "invalid CPU metadata")
    return blob, window, selected, boot


def exercise(exe, dt, chain, gic, cpus, *, mpidr, clocks, single, psci=None):
    blob, window, selected, boot = build(dt, chain, gic, cpus, mpidr=mpidr, clocks=clocks,
                                         single=single, psci=psci)
    # No virtual frequency override. Verify native rates including PE's uint32 saturation.
    output = subprocess.check_output([str(exe), "0", str(len(blob)), "--projection"],
                                     input=blob, timeout=5)
    rates, dram, *actual = [tuple(map(int, line.split())) for line in output.splitlines()]
    require(rates == (min(clocks.bus, 0xffffffff), min(clocks.cpu, 0xffffffff), clocks.counter, 1, 1),
            "PE rate mismatch")
    require(dram == window, "SecureDT DRAM mismatch")
    expected = [(c.reg, c.die, c.cluster, c.core, ord(c.kind), int(c.reg == boot)) for c in selected]
    require(actual == expected, "XNU property or boot CPU mismatch")
    return dict(adt_bytes=len(blob), cpu_count=len(actual), running_reg=hex(boot),
                die_cluster_core=[r[1:4] for r in actual], pe_bus_cpu_counter_hz=rates[:3],
                guest_reservation_base=hex(dram[0]), guest_reservation_bytes=dram[1], guest_window_bytes=dram[2])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", type=Path, required=True, help="archived QEMU chain with reservation evidence")
    options = parser.parse_args()
    ws = audit.WORKSPACE
    derived = ws / "m1-work/check4"
    dt, _, _ = audit.sources(ws, derived)
    device, ids, *_ = audit.evidence(ws)
    require(ids == [c.reg for c in REFERENCE], "node suffix drift")
    scratch = ws / "m1-work/board-audit"
    scratch.mkdir(exist_ok=True, parents=True)
    os.environ["TMPDIR"] = str(scratch)
    with tempfile.TemporaryDirectory(dir=scratch) as work:
        host = compile_pe(derived / "xnu/pexpert", Path(work))
        result = {mode: exercise(host, dt, options.chain, device["gic"], REFERENCE,
                                 mpidr=0x81010100, clocks=Clocks(19200000, 96000000, 384000000),
                                 single=one, psci=None if one else "smc")
                  for mode, one in (("single", True), ("reference_6_plus_2", False))}
    print(json.dumps(dict(scope="host-only: QEMU reservation, reference topology/PSCI, B29 GIC geometry, "
                                "synthetic MPIDR and clocks", physical_handoff="HOLD",
                          simulated_mpidr_el1="0x81010100", tests=result), indent=2))
