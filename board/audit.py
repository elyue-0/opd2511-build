"""Offline OPD2511 board audit against the captured B8/B29 evidence and pinned M1 sources."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import tomllib

from pe_probe import verify_pe

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parents[1]
MEMORY_ERROR = "ADT handoff requires one contiguous DRAM range"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def load_json(path):
    return json.loads(path.read_bytes())


def sources(ws, derived):
    roots = dict(workspace=ws, derived=derived,
                 unixnu=ws / "b33-xnu-work/b33-49gdmrso/UniXNU/scripts/unixnu",
                 board=ws / "upstream-references/canoe-kernel/board")
    locks = load_json(HERE / "sources.json")
    for group, hashes in locks.items():
        for name, digest in hashes.items():
            path = roots[group] / name
            require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, f"source drift: {path}")
    arm = (derived / "ArmCpu/ArmCpu.cpp").read_bytes()
    blob = hashlib.sha1(b"blob %d\0" % len(arm) + arm).hexdigest()
    require(blob == load_json(HERE.parent / "m1/derived.json")["armcpu_blob"], "ArmCpu differs from M1")
    sys.path.insert(0, str(roots["unixnu"].parent))
    from unixnu import devicetree as dt
    require(Path(dt.__file__).resolve() == roots["unixnu"] / "devicetree.py", "unexpected generator")
    return dt, roots["board"], blob


def evidence(ws):
    audit = load_json(ws / "b29-upstream-rebase-v1/data/migration-audit.json")
    device = audit["local_evidence"]
    snapshot = ws / "b8-admission-v1/evidence/bootenv.json"
    require(hashlib.sha256(snapshot.read_bytes()).hexdigest() == device["bootenv_sha256"]
            and load_json(snapshot)["cpu"] == device["cpu"], "inconsistent CPU snapshot")
    profile = load_json(ws / "board-v1/Opd2511BoardPkg/Data/board-profile.json")
    require(profile["product"] == "OPD2511" and profile["device_code"] == "OP6546L1", "wrong tablet")
    phase = (ws / "offline-v4/reports/07-phase0-intake.md").read_text()
    # This summary documents node suffixes. It is not a CPU register dump.
    groups = re.findall(r"cpu@([0-9a-f/]+)", phase.splitlines()[32])
    ids = [int(v, 16) for group in groups for v in group.split("/")]
    require([len(group.split("/")) for group in groups] == [6, 2], "unexpected CPU summary")
    android = load_json(ws / "b8-admission-v1/evidence/android-memory.json")
    memory = load_json(ws / "offline-v4/artifacts/memory-ranges.json")
    ranges = [(v["base"], v["size"]) for v in android["android_ranges"]]
    require(android["runtime_usable"] is False and all(v["node"] == "/memory"
            for v in android["android_ranges"]), "Android memory scope changed")
    require(ranges == [(v["start"], v["size_bytes"]) for v in memory["dt_memory"]],
            "inconsistent DT ranges")
    return device, ids, ranges, profile["source_dtb_sha256"], audit["identity"]["canoe-kernel"]["commit"]


def reject_memory(dt, work, pairs):
    # Reconstruct only the /memory shape. No model, MMIO or usable-RAM inferences.
    cells = " ".join(f"{v >> 32:#x} {v & 0xffffffff:#x}" for pair in pairs for v in pair)
    dts = ('/dts-v1/; / { #address-cells=<2>; #size-cells=<2>; '
           'memory@%x { device_type="memory"; reg=<%s>; }; };' % (pairs[0][0], cells))
    path = work / "memory-shape.dtb"
    subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", str(path)], input=dts.encode(), check=True)
    require(dt.registers(dt.read_fdt(path.read_bytes()).children[0]) == pairs, "memory projection drift")
    try:
        dt.generate(path, {})
    except dt.Error as e:
        require(str(e) == MEMORY_ERROR, f"unexpected generator error: {e}")
        return str(e)
    raise ValueError("generator accepted discontiguous DRAM")


def parse_adt(blob):
    """Read only the simple, unflagged, little-endian encoding of the locked generator."""
    tree = {}
    offset = 0

    def read(n):
        nonlocal offset
        offset += n
        require(offset <= len(blob), "truncated ADT")
        return blob[offset - n:offset]

    def walk(parent):
        props = {}
        count, children = struct.unpack("<2I", read(8))
        for _ in range(count):
            raw, size = struct.unpack("<32sI", read(36))
            key = raw.rstrip(b"\0").decode("ascii")
            require(key and key not in props and "\0" not in key, "duplicate or invalid property")
            props[key] = read(size)
            require(not any(read(-size % 4)), "padding")
        name = props.pop("name")
        require(name.endswith(b"\0") and b"\0" not in name[:-1] and b"/" not in name, "node name")
        path = "" if parent is None else parent + "/" + name[:-1].decode("ascii")
        require(path not in tree, "duplicate ADT path")
        tree[path] = props
        for _ in range(children):
            walk(path)

    walk(None)
    require(offset == len(blob), "trailing ADT data")
    return tree


def pack_adt(dt, tree, path=""):
    name = path.rsplit("/", 1)[-1] or "device-tree"
    children = [pack_adt(dt, tree, p) for p in tree if p and p.rsplit("/", 1)[0] == path]
    return dt.node(name, tree[path].items(), children)


def unpack(props, key, fmt):
    data = props.get(key, b"")
    require(len(data) == struct.calcsize("<" + fmt), f"invalid ADT {key}")
    return struct.unpack("<" + fmt, data)


def cluster_defaults(tree):
    """Model the HAS_CLUSTER=0 path for the reference's two policy groups, all CPUs selected."""
    groups = {}
    for path, cpu in tree.items():
        if not path.startswith("/cpus/"):
            continue
        reg, = unpack(cpu, "reg", "I")
        kind, = unpack(cpu, "cluster-type", "I")
        # osfmk/arm64/machine_routines.c:107-108,1310,1351-1354,1584-1585.
        cluster = unpack(cpu, "die-cluster-id", "I")[0] if "die-cluster-id" in cpu else (reg >> 8) & 255
        core = unpack(cpu, "cluster-core-id", "I")[0] if "cluster-core-id" in cpu else reg & 255
        groups.setdefault(chr(kind), []).append((cluster, core))
    details = {}
    first_ids = []
    for kind, entries in groups.items():
        labels, cores = zip(*entries)
        first_ids.append(labels[0])
        details[kind] = {"first_die_cluster_id": labels[0], "last_die_cluster_id": labels[-1],
                         "same_cluster_id_within_group": len(set(labels)) == 1,
                         "distinct_cluster_core_ids": len(set(cores)) == len(entries)}
    coherent = len(set(first_ids)) == len(first_ids) and all(
        group["same_cluster_id_within_group"] and group["distinct_cluster_core_ids"] for group in details.values())
    return {"coherent": coherent, "groups": details}


def check_topology(tree, expected, timer_hz, mpidr=None, policy="EEEEEEPP"):
    ids, running, kinds = [], [], []
    for path, cpu in tree.items():
        if not path.startswith("/cpus/"):
            continue
        require(cpu.get("device_type") == b"cpu\0", "device_type")
        reg, = unpack(cpu, "reg", "I")
        require(reg <= 0xffffff and reg not in ids, "MPIDR alias or unsupported affinity")
        ids.append(reg)
        state = cpu.get("state")
        require(state in (b"running\0", b"waiting\0"), "invalid CPU state")
        if state == b"running\0":
            running.append((reg, cpu))
        hz, = unpack(cpu, "timebase-frequency", "I")
        require(hz == timer_hz > 0, "timebase-frequency must use the DT rate")
        kind, = unpack(cpu, "cluster-type", "I")
        kinds.append(chr(kind))
    require(len(ids) <= 16 and sorted(ids) == sorted(expected), "CPU topology mismatch")
    require(dict(zip(ids, kinds)) == dict(zip(expected, policy)), "reference cluster policy drift")
    require(len(running) == 1, "need one running CPU")
    boot, cpu = running[0]
    if mpidr is not None:
        # MPIDR bits 31:24 contain flags. Aff3 lives in [39:32] and cannot be represented here.
        require(mpidr & 0xff00ffffff == boot, "running CPU conflicts with MPIDR_EL1")
    missing = []
    for key in ("bus-frequency", "clock-frequency"):
        if key not in cpu:
            missing.append(key)
        else:
            value = cpu[key]
            require(len(value) in (4, 8) and int.from_bytes(value, "little") > 0, f"invalid {key}")
    return {"running_reg": hex(boot), "ids": list(map(hex, ids)), "cluster_policy": "".join(kinds),
            "missing_running_properties": missing}


def check_gic(tree, gic, count):
    soc, intc = tree["/arm-io"], tree["/arm-io/intc"]
    require(soc.get("device_type") == b"arm-io\0", "arm-io device_type")
    require(intc.get("compatible") == b"arm,gic-v3\0", "ArmCpu exact GICv3 compatible")
    child, base, length = unpack(soc, "ranges", "3Q")
    require(0 < base and base + length <= 1 << 64 and child + length <= 1 << 64, "invalid arm-io range")
    gd, gs, rd, rs = unpack(intc, "reg", "4Q")
    mapped = []
    for address, size in ((gd, gs), (rd, rs)):
        require(child <= address and address + size <= child + length, "GIC outside arm-io")
        mapped.append([base + address - child, size])
    # ArmCpu has a VLPIS-based fallback. No live TYPER values justify relying on it here.
    stride, = unpack(intc, "redistributor-stride", "Q")
    require(stride == gic["stride"] and stride in (0x20000, 0x30000, 0x40000), "GIC stride")
    require(gs >= 0x10000 and (count - 1) * stride + 0x20000 <= rs, "short GIC window")
    require(mapped == gic["reg"], "GIC does not match B29")
    return {"reg": [[hex(v) for v in pair] for pair in mapped], "stride": hex(stride),
            "possible_frames": (rs - 0x20000) // stride + 1, "observed_frames": None}


def virtual_timer(cells):
    require(len(cells) == 12, "expected four 3-cell timer interrupts")
    kind, number, flags = cells[6:9]
    require(kind == 1 and number + 16 == 27 and flags == 0xff08, "virtual timer interrupt")
    return number + 16


def reference(dt, board, work):
    path = work / "reference.dtb"
    subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-i", str(board / "sm8850/dts"),
                    "-o", str(path), str(board / "opd2511/dts/opd2511.dts")], check=True)
    root = dt.read_fdt(path.read_bytes())
    timer, = [v for v in root.walk() if v.enabled() and v.strings("compatible") == ["arm,armv8-timer"]]
    gic, = [v for v in root.walk() if v.enabled() and v.strings("compatible") == ["arm,gic-v3"]]
    require(timer.scalar("interrupt-parent") == gic.scalar("phandle") and gic.scalar("#interrupt-cells") == 3,
            "timer not attached to GIC")
    args = tomllib.loads((board / "opd2511/board.toml").read_text())["payload"]["kernel_args"]
    hz, = [int(v.split("=")[1]) for v in args if v.startswith("timebase-hz=")]
    # Hardware-only generation. No profile, chip ID, boot payload or reservation options.
    blob = dt.generate(path, {})
    return blob, {"timer_hz": timer.scalar("clock-frequency"), "virtual_intid": virtual_timer(timer.cells("interrupts")),
                  "target_hz": hz, "smp_requested": "smp=1" in args}


def audit(ws, derived, work):
    dt, board, blob_id = sources(ws, derived)
    device, ids, pairs, dtb_hash, ref_commit = evidence(ws)
    merged = []
    for base, size in sorted(pairs):
        if size == 0:
            continue
        if merged and sum(merged[-1]) == base:
            base, previous = merged.pop()
            size += previous
        merged.append((base, size))
    rejection = reject_memory(dt, work, pairs)
    reject_memory(dt, work, merged)
    adt, ref = reference(dt, board, work)
    tree = parse_adt(adt)
    require(pack_adt(dt, tree) == adt, "reference ADT round trip")
    regs = device["cpu"]["registers"]
    rate = device["generic_timer"]["android_dt_hz"]
    require(ref["timer_hz"] == rate and ref["target_hz"] == 24000000, "clock evidence mismatch")
    ref["adt_bytes"] = len(adt)
    ref["topology"] = check_topology(tree, ids, rate, regs.get("MPIDR_EL1"))
    ref["all_cpu_metadata"] = cluster_defaults(tree)
    require(not ref["all_cpu_metadata"]["coherent"], "review reference cluster fallback behavior")
    ref["gic"] = check_gic(tree, device["gic"], len(ids))
    ref["psci_method"] = tree["/psci"]["method"].rstrip(b"\0").decode()
    require(ref["topology"]["missing_running_properties"] == ["bus-frequency", "clock-frequency"],
            "reference PE analysis needs updating")
    # Positive control exists solely in host memory. Do not export these invented rates as board data.
    cpu, = [v for p, v in tree.items() if p.startswith("/cpus/") and v["state"] == b"running\0"]
    cpu["bus-frequency"] = struct.pack("<I", 96000000)
    cpu["clock-frequency"] = struct.pack("<I", 384000000)
    control = pack_adt(dt, tree)
    probe = verify_pe(derived / "xnu/pexpert", work, adt, control, ref["target_hz"])
    return {
        "scope": "offline regression only; partial B8 memory projection and separately generated reference ADT",
        "armcpu_blob": blob_id,
        "opd2511_captures": {
            "source_dtb_sha256_from_profile": dtb_hash, "node_suffixes": list(map(hex, ids)),
            "B8_MIDR_EL1": regs["MIDR_EL1"], "B8_EL": device["cpu"]["exception_level"],
            "B29_GIC_interrupt_cells_not_timer": device["gic"]["interrupt_cells"],
            "B29_GIC_reg": device["gic"]["reg"], "B29_GIC_stride": device["gic"]["stride"],
            "B29_timer_dt_hz": rate, "memory_reg_count": len(pairs), "nonempty_merged_ranges": len(merged)},
        "reference_only": dict(ref, commit=ref_commit),
        "blockers": {"memory_raw_and_merged": rejection, "host_pe_probe": probe,
                     "multi_core": "conflicting die-cluster-id and cluster-core-id fallbacks"},
        "unknown": ["live DT properties beyond summaries", "post-EBS memory ownership", "boot MPIDR_EL1",
                    "actual bus/CPU rates", "CNTFRQ_EL0", "CNTV access and INTID 27 delivery",
                    "effective Darwin timebase", "GICD access/ownership and GICR_TYPER affinities",
                    "PSCI CPU_ON", "post-EBS execution and display"],
        "physical_handoff": "HOLD"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=WORKSPACE)
    parser.add_argument("--derived", type=Path, help="M1 tree containing ArmCpu/ and xnu/")
    args = parser.parse_args()
    ws = args.workspace.resolve()
    scratch = ws / "m1-work/board-audit"
    scratch.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(scratch)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        result = audit(ws, args.derived or ws / "m1-work/check4", Path(tmp))
    print(json.dumps(result, indent=2))
