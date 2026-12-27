"""Read only the archived CPU power graph and SCMI transport reservation."""
import json
import re

from board_timing.check import audit, mem, need, old, one, select
from platform_irq.check import DRIVER, PINS, opt

# Keys are the raw node names. Keep CPU states distinct from both levels of
# domain idle state, even where two subtrees share identical property values.
STATES = {
    "medium-cluster0-c4": ("ret", 4, 93, 129, 560),
    "large-cluster1-c4": ("ret", 4, 172, 130, 686),
    "medium-cluster-cl5": ("ret-pll-off", 0x01000054, 2150, 1983, 9144),
    "large-cluster-cl5": ("ret-pll-off", 0x01000054, 2150, 1983, 9144),
    "cluster-ss3": ("apps-pc", 0x0200c354, 2800, 4400, 10150),
}
CORE_STATES = ("medium-cluster0-c4", "large-cluster1-c4")
GROUP_STATES = ("medium-cluster-cl5", "large-cluster-cl5")


def capture():
    dt, _, _ = audit.sources(audit.WORKSPACE, opt.host.DERIVED)
    _, ids, memory, digest, _ = audit.evidence(audit.WORKSPACE)
    fdt = mem.sealed(mem.ARCHIVE / "live-opd2511-20261225.dtb", digest)
    return dt, dt.read_fdt(fdt), ids, memory, digest


def child(parent, name):
    return one((n for n in parent.children if n.name == name and n.enabled()), "missing or duplicate " + name)


def index(root):
    tags = {}
    for n in root.walk():
        if "phandle" in n.properties:
            tag = n.scalar("phandle")
            need(0 < tag < 0xffffffff and tag not in tags, "invalid or duplicate phandle")
            tags[tag] = n

    def resolve(tag):
        need(tag in tags and tags[tag].enabled(), "missing or disabled provider")
        return tags[tag]
    return resolve


def states(idle, foreign):
    need(idle.properties.get("entry-method") == b"psci\0" and len(idle.children) == len(STATES), "state count")
    result = {}
    for name, expected in STATES.items():
        n = child(idle, name)
        kind = "arm,idle-state" if name in CORE_STATES else "domain-idle-state"
        need(n.strings("compatible") == [kind] and "local-timer-stop" not in n.properties, "idle kind or timer")
        param = n.scalar("arm,psci-suspend-param")
        need(param != foreign, "SM8550 parameter in the OPD2511 state graph")
        values = (one(n.strings("idle-state-name"), "state name"), param, n.scalar("entry-latency-us"),
                  n.scalar("exit-latency-us"), n.scalar("min-residency-us"))
        need(values == expected, "changed idle state " + name)
        result[name] = dict(kind=kind, name=values[0], suspend_param=hex(param), entry_us=values[2],
                            exit_us=values[3], minimum_residency_us=values[4])
    return result


def topology(root, ids, foreign):
    get = index(root)
    cpus = child(root, "cpus")
    soc = child(root, "soc")
    psci = select(root, "arm,psci-1.0")
    need(psci is child(soc, "psci") and psci.properties.get("method") == b"smc\0", "PSCI conduit")
    idle = child(cpus, "idle-states")
    status = states(idle, foreign)
    need({id(n) for n in idle.children} ==
         {id(n) for n in root.walk() if "arm,psci-suspend-param" in n.properties}, "unaccounted state")
    need(len(psci.children) == 11 and len(ids) == 8 and ids == sorted(set(ids)), "CPU or domain count")
    need(sum(n.strings("device_type") == ["cpu"] for n in cpus.children) == 8, "CPU count")
    scmi = child(soc, "qcom,pdp-scmi")
    perf = child(scmi, "protocol@13")
    need(scmi.strings("compatible") == ["arm,scmi"] and perf.scalar("#clock-cells") == 1
         and perf.scalar("reg") == 0x13, "SCMI performance clock provider")
    rows = {}
    for i, addr in enumerate(ids):
        cpu = child(cpus, f"cpu@{addr:x}")
        need(cpu.cells("reg") == [0, addr] and cpu.strings("device_type") == ["cpu"]
             and cpu.strings("enable-method") == ["psci"] and cpu.strings("power-domain-names") == ["psci"],
             "CPU identity or domain")
        group = addr >> 16
        clock = cpu.cells("clocks")
        need(group in (0, 1) and len(clock) == 2 and get(clock[0]) is perf and clock[1] == group
             and "clock-frequency" not in cpu.properties and "bus-frequency" not in cpu.properties, "CPU clock")
        need(get(cpu.scalar("cpu-idle-states")) is child(idle, CORE_STATES[group]), "wrong CPU state")
        leaf = get(cpu.scalar("power-domains"))
        cluster = get(leaf.scalar("power-domains"))
        shared = get(cluster.scalar("power-domains"))
        need(leaf is child(psci, f"cpu-pd{i}") and cluster is child(psci, f"cluster-pd{group}")
             and shared is child(psci, "cluster-pd2") and "domain-idle-states" not in leaf.properties
             and "power-domains" not in shared.properties
             and all(n.scalar("#power-domain-cells") == 0 for n in (leaf, cluster, shared)), "domain chain")
        need(get(cluster.scalar("domain-idle-states")) is child(idle, GROUP_STATES[group])
             and get(shared.scalar("domain-idle-states")) is child(idle, "cluster-ss3"), "wrong domain state")
        rows[hex(addr)] = dict(domains=[leaf.name, cluster.name, shared.name], scmi_domain=clock[1],
                               idle_states=[CORE_STATES[group], GROUP_STATES[group], "cluster-ss3"])
    return dict(conduit="smc", cpus=rows, states=status)


def transport(dt, root, memory):
    get = index(root)
    soc = child(root, "soc")
    scmi = child(soc, "qcom,pdp-scmi")
    boxes, refs = scmi.cells("mboxes"), scmi.cells("shmem")
    need(scmi.strings("mbox-names") == ["tx", "rx"] and len(boxes) == 4 and boxes[1::2] == [0, 1]
         and len(refs) == 2 and refs[0] != refs[1], "SCMI channels")
    box = get(boxes[0])
    need(box is get(boxes[2]) and box.parent is soc and box.strings("compatible") == ["qcom,cpucp-v2"]
         and box.strings("reg-names") == ["tx", "rx"] and box.scalar("#mbox-cells") == 1, "mailbox")
    need("interrupt-parent" not in box.properties and "interrupts-extended" not in box.properties
         and get(soc.scalar("interrupt-parent")) is select(root, "arm,gic-v3")
         and box.cells("interrupts") == [0, 34, 4], "mailbox SPI")
    tx, rx = map(get, refs)
    sram = tx.parent
    need(rx.parent is sram and sram.parent is soc and sram.strings("compatible") == ["mmio-sram"]
         and all(n.strings("compatible") == ["arm,scmi-shmem"] for n in (tx, rx)), "SCMI buffers")

    def regions(node):
        return [(dt.physical(node.parent, a, length), length) for a, length in dt.registers(node)]

    regs = regions(box)
    ram = one(regions(sram), "SRAM")
    slots = [one(regions(n), "SHMEM") for n in (tx, rx)]
    need(regs == [(0x19980000, 0x300), (0x17610000, 0x4c08)] and ram == (0x81f08000, 512)
         and slots == [(ram[0] + 256, 128), (ram[0], 128)], "transport windows")

    def overlap(a, length):
        return a < ram[0] + ram[1] and ram[0] < a + length

    need(not any(overlap(*pair) for pair in memory), "SCMI SRAM in Android RAM")
    reserved = child(root, "reserved-memory")
    matches = [(n, a, size) for n in reserved.children if n.enabled() and "reg" in n.properties
               for a, size in dt.registers(n) if overlap(a, size)]
    region, a, size = one(matches, "ambiguous or missing reservation")
    need(reserved.properties.get("ranges") == b"" and region.name == "pdp_ns_shared_region@81f00000"
         and region.properties.get("no-map") == b"" and "reusable" not in region.properties
         and (a, size) == (0x81f00000, 0x100000), "SRAM reservation")
    descriptors = {}
    for key, capture in mem.maps(mem.ARCHIVE)[1].items():
        rows = old.decode(capture)
        hits = [row for row in rows if overlap(row[0], row[1] - row[0])]
        need(hits == [(0x81d00000, 0x82000000, 0, 0, 1)], "firmware SRAM reservation")
        need(not any(start < base + size and base < end for start, end, *_ in rows for base, size in regs),
             "reassess controller descriptor coverage")
        descriptors[key] = [hex(x) for x in hits[0]]
    need(set(descriptors) == {"bootenv", "b11_pre", "b12_pre", "usb_memmap"}, "missing map")

    def spans(items):
        return [dict(base=hex(base), bytes=size) for base, size in items]

    return dict(protocol=hex(0x13), mailbox_tx_rx=spans(regs), spi=34, intid=66, shmem_in_fdt_order=spans(slots),
                no_map=spans([(a, size)])[0], efi_rows=descriptors, mmio_ownership=False, clock_hz=None)


def foreign_state():
    name = "ArmCpuPsciIdle.h"
    data = mem.sealed(DRIVER / name, PINS[name])
    value = one(re.findall(rb"^#define ARMCPU_PSCI_STATE_POWERDOWN\s+(0x[\da-fA-F]+)u$", data, re.M), "idle macro")
    need(int(value, 16) == 0x40000004 and b"SM8550" in data, "review upstream policy")
    return int(value, 16)


def run():
    dt, root, ids, memory, digest = capture()
    foreign = foreign_state()
    return dict(fdt_sha256=digest, graph=topology(root, ids, foreign), transport=transport(dt, root, memory),
                sm8550_parameter=hex(foreign), physical_handoff="HOLD",
                scope="Archived claims only. No measured residency, firmware query, SCMI message or MMIO.")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
