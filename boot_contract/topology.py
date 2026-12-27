"""Verify the measured OPD2511 CPU map in a transient SecureDT projection."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess
import tempfile

from board_entry_memory import check as mem
from board_entry_memory.check import need, sealed
from board_timing.host import audit
from boot_contract import host


def compile_topology(work):
    host.secure_dt_headers(work)
    preamble = (host.ROOT/"adt/host-check.c").read_bytes().split(b"_Static_assert", 1)[0]
    need(sha256(preamble).hexdigest() == "9315f876658764eeff8de6adaa97faeb47da00e73d913999d7e2a98996c56938",
         "SecureDT test preamble")
    (work/"secure_dt_host.inc").write_bytes(preamble)
    pins = json.loads((host.ROOT/"board/sources.json").read_bytes())["derived"]
    pins.update({
        "xnu/osfmk/arm64/proc_reg.h": host.PINS["osfmk/arm64/proc_reg.h"],
        "xnu/osfmk/arm64/machine_machdep.h": "575ceb833978d61a771805e471b9fcb8446efab1403554ba33cc3877a6955e60",
        "xnu/osfmk/kern/kern_types.h": "eaed49802a4fd326b48817aecdc98e41dba78333fd55b09406bf6b952b02bf2d",
        "xnu/osfmk/arm/machine_routines.h": "6809e5bea8edbee9ca42f44732242fd1973cf77d4dc672a8ecb0b37c55c07600",
        "xnu/osfmk/arm/cpu_topology.h": "79a8d5c8f6413c3cce1bd7ffdb3a5ef7159f261a10eb3f54212225a3acfcd970",
        "xnu/pexpert/gen/bootargs.c": "d1e3aba9f4e36ae257b1c034be43aa7b0f5d132be9b10ea615c59b25fde47abf",
    })
    blocks = []
    for filename, spans in (
        ("pexpert/pexpert/arm64/board_config.h", [(311, 312), (343, 345)]),
        ("osfmk/arm64/proc_reg.h", [(1064, 1072)]),
        ("osfmk/arm64/machine_machdep.h", [(43, 46)]),
        ("osfmk/kern/kern_types.h", [(396, 397)]),
        ("osfmk/arm/machine_routines.h", [(259, 266)]),
        ("osfmk/arm/cpu_topology.h", [(45, 107)]),
        ("pexpert/gen/bootargs.c", [(35, 198), (320, 499)]),
        ("osfmk/arm64/machine_routines.c", [(107, 108), (161, 170), (183, 183),
                                          (1088, 1410), (1414, 1414), (1473, 1498)]),
    ):
        lines = sealed(host.XNU/filename, pins["xnu/"+filename]).decode().splitlines(True)
        for first, last in spans:
            blocks.append(f'#line {first} "{filename}"\n' + "".join(lines[first-1:last]))
    (work/"topology.inc").write_text("".join(blocks))
    exe = work/"topology"
    host.compile_test(work, *host.SAN, host.HERE/"topology.c", "-o", exe)
    return exe


def one(items, what):
    values = list(items)
    need(len(values) == 1, "missing or ambiguous "+what)
    return values[0]


def child(parent, name):
    return one((n for n in parent.children if n.enabled() and n.name == name), name)


def hardware(root, ids, mpidr, counter):
    """Use CPU phandles, not sibling order or the generic board model string."""
    cpus = child(root, "cpus")
    need(cpus.scalar("#address-cells") == 2 and cpus.scalar("#size-cells") == 0, "CPU cells")
    nodes = [n for n in cpus.children if n.enabled() and n.strings("device_type") == ["cpu"]]
    links = {}
    for n in root.walk():
        if "phandle" in n.properties:
            key = n.scalar("phandle")
            need(0 < key < 0xffffffff and key not in links, "duplicate or invalid FDT phandle")
            links[key] = n

    def resolve(key):
        need(key in links and links[key].enabled(), "unavailable FDT reference")
        return links[key]

    soc = child(root, "soc")
    psci = one((n for n in root.walk() if n.enabled() and n.name == "psci"), "PSCI")
    need(psci.parent is soc and psci.strings("compatible") == ["arm,psci-1.0"] and
         psci.properties.get("method") == b"smc\0", "PSCI declaration")
    timer = child(soc, "timer")
    need(timer.strings("compatible") == ["arm,armv8-timer"] and
         timer.scalar("clock-frequency") == counter == 19_200_000, "counter observation")
    mapping = child(cpus, "cpu-map")
    need(len(mapping.children) == 2 and len(nodes) == len(ids) == 8, "OPD2511 CPU count")
    selected, records = set(), []
    for group, count in enumerate((6, 2)):
        cluster = child(mapping, f"cluster{group}")
        need(len(cluster.children) == count, "cluster cardinality")
        for rank in range(count):
            slot = child(cluster, f"core{rank}")
            reference = slot.scalar("cpu")
            cpu = resolve(reference)
            need(reference not in selected and any(cpu is n for n in nodes) and
                 cpu.strings("enable-method") == ["psci"] and
                 cpu.strings("compatible") == ["arm,armv8"], "cpu-map reference")
            selected.add(reference)
            reg = ids[len(records)]
            need(cpu.cells("reg") == [0, reg] and reg == (group << 16) | (rank << 8),
                 "map coordinates and affinity")
            cache = resolve(cpu.scalar("next-level-cache"))
            need(cache.strings("compatible") == ["cache"] and cache.scalar("cache-level") == 2 and
                 cache.properties.get("cache-unified") == b"" and cache.parent is
                 resolve(child(cluster, "core0").scalar("cpu")), "L2 sharing")
            clocks = cpu.cells("clocks")
            need(len(clocks) == 2 and clocks[1] == group, "SCMI performance domain")
            provider = resolve(clocks[0])
            need(provider.parent.strings("compatible") == ["arm,scmi"] and
                 provider.scalar("#clock-cells") == 1 and provider.scalar("reg") == 0x13,
                 "SCMI provider")
            need(all(not ({"clock-frequency", "bus-frequency"} & item.properties.keys())
                     for item in (cpus, cpu, provider)), "reassess available clock values")
            records.append(dict(reg=reg, cluster=group, core=rank, l2=cache.scalar("phandle"),
                                domain=clocks[1], capacity=cpu.scalar("capacity-dmips-mhz")))
    need(mpidr == 0x80000000 and records[0]["reg"] == mpidr & 0xffffff, "unexpected boot affinity")
    need(len({r["l2"] for r in records}) == 2 and
         all(r["capacity"] == (1792, 1894)[r["cluster"]] for r in records), "L2 or capacity profile")
    return records, psci.properties["method"]


def capture():
    dt, _, _ = audit.sources(audit.WORKSPACE, host.XNU.parent)
    _, ids, _, digest, _ = audit.evidence(audit.WORKSPACE)
    root = dt.read_fdt(sealed(mem.ARCHIVE/"live-opd2511-20261225.dtb", digest))
    third = mem.third_observation()
    need(third["fixed_center"] and not third["calibrated"] and not third["xnu_tested"],
         "optical scope changed")
    values = third["readings"]
    return dt, root, ids, int(values["mpidr"], 16), values["counter_hz"], digest


def fragment(dt, records, method, counter, *, explicit=True):
    """In-memory CPU properties only. The E and P policy is an explicit choice."""
    cpus = []
    for index, cpu in enumerate(records):
        props = [("device_type", b"cpu\0"), ("compatible", b"arm,armv8\0"),
                 ("reg", pack("<I", cpu["reg"])), ("state", b"waiting\0" if index else b"running\0"),
                 ("cluster-type", pack("<I", ord("EP"[cpu["cluster"]])))]
        if index == 0:
            props.append(("timebase-frequency", pack("<I", counter)))
        if explicit:
            props += [("die-cluster-id", pack("<I", cpu["cluster"])),
                      ("cluster-core-id", pack("<I", cpu["core"]))]
        cpus.append(dt.node(f"cpu{index}", props))
    tree = [dt.node("cpus", children=cpus)]
    if len(cpus) > 1:
        tree.append(dt.node("psci", [("method", method)]))
    return dt.node("device-tree", children=tree)


def run(exe, blob, line=""):
    output = subprocess.check_output([exe, line], input=blob, timeout=5)
    head, *rows = [list(map(int, fields.split())) for fields in output.splitlines()]
    return head, rows


def compare():
    dt, root, ids, mpidr, hz, digest = capture()
    records, method = hardware(root, ids, mpidr, hz)
    controls = {}
    with tempfile.TemporaryDirectory(prefix="opd-topology-") as folder:
        exe = compile_topology(Path(folder).resolve())
        single = fragment(dt, records[:1], method, hz)
        full = fragment(dt, records, method, hz)
        for name, blob, cmd, indices, valid in (
            ("single", single, "", [0], True),
            ("all", full, "", list(range(8)), True),
            ("one_by_argument", full, "cpus=1", [0], True),
            ("two_clusters", full, "cpumask=0x41", [0, 6], True),
            ("boot_masked", full, "cpumask=0xfe", list(range(8)), False),
            ("conflicting_limits", full, "cpus=1 cpumask=1", [0], False),
        ):
            head, rows = run(exe, blob, cmd)
            chosen = [records[i] for i in indices]
            groups = {r["cluster"] for r in chosen}
            need(head == [len(chosen), len(groups), 0, int(valid), int(bool(cmd)), int(blob is full)],
                 "boot argument result "+name)
            expected = []
            for cpu in chosen:
                group = cpu["cluster"]
                mask = sum(1 << j for j, r in enumerate(chosen) if r["cluster"] == group)
                expected.append([cpu["reg"], group, group, cpu["core"], group+1, group, mask])
            need(rows == expected, "parsed CPU map "+name)
            controls[name] = dict(boot_arguments=cmd, cpu_config_correct=bool(head[3]),
                                  selected_reg=[hex(r[0]) for r in rows], clusters=head[1],
                                  cluster_masks=[hex(mask) for mask in sorted({r[6] for r in rows})])
        # Keep the original affinity, omit only the two coordinate properties.
        _, fallback = run(exe, fragment(dt, records, method, hz, explicit=False))
        bad = [hex(r[0]) for r, original in zip(fallback, records, strict=True)
               if r[2:4] != [original["cluster"], original["core"]] or r[5] != original["cluster"]]
        default_ids = [r[5] for r in fallback]
        need(len(bad) == 8 and all(r[3] == 0 for r in fallback) and default_ids == [5]*6+[1]*2,
             "MPIDR fallback changed")
    return dict(scope="Offline topology and boot argument parsing, before TPIDR writes",
                fdt_sha256=digest, optical_boot_mpidr=hex(mpidr), boot_counter_hz=hz, cpus=records,
                psci_fdt="/soc/psci", psci_adt="/psci", declared_conduit=method[:-1].decode(),
                scheduling_policy=["E", "P"], cpu_clock_hz=None, bus_clock_hz=None,
                controls=controls, inconsistent_default_coordinates_or_cluster=bad,
                default_cluster_core_ids=[r[3] for r in fallback], default_group_ids=default_ids,
                psci_called=False, secondary_cores_observed=False, physical_handoff="HOLD")


if __name__ == "__main__":
    print(json.dumps(compare(), indent=2, sort_keys=True))
