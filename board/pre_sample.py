"""Check an already decoded stage-1 observation in transient XNU host probes."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import adapter
import audit
import intake
from audit import HERE, WORKSPACE, require
from pe_probe import compile_pe

OUT = WORKSPACE / "m1-work/pre-sample"
DERIVED = WORKSPACE / "m1-work/check4"


def read_record(path):
    def unique(items):
        result = dict(items)
        require(len(result) == len(items), "duplicate JSON fields")
        return result

    require(path.is_file() and 0 < path.stat().st_size <= 4096, "expected a small decoded observation")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def checked_sample(profile, record, expected, origin):
    require(isinstance(record, dict) and set(record) == {"pre"}, "only stage 1 is accepted")
    data = intake.observation(profile, record, expected, origin)
    return dict(mpidr=int(data["mpidr_el1_candidate"], 16), hz=data["counter_hz_candidate"],
                pre_paint_daif=data["pre_paint_daif"])


def compile_lookup(xnu, work):
    # The shared sources() check already covers machine_routines.c. Pin the
    # additional data types and register masks used by ml_get_cpu_number.
    def lines(name, first, last, expected):
        source = (xnu / "osfmk" / name).read_bytes()
        require(hashlib.sha256(source).hexdigest() == expected, "XNU header drift: " + name)
        return "".join(source.decode().splitlines(True)[first-1:last])

    ml = (xnu / "osfmk/arm64/machine_routines.c").read_text().splitlines(True)
    (work / "cpu_lookup.inc").write_text(
        lines("kern/kern_types.h", 396, 396, "eaed49802a4fd326b48817aecdc98e41dba78333fd55b09406bf6b952b02bf2d") +
        lines("arm/machine_routines.h", 259, 266, "6809e5bea8edbee9ca42f44732242fd1973cf77d4dc672a8ecb0b37c55c07600") +
        lines("arm/cpu_topology.h", 45, 107, "79a8d5c8f6413c3cce1bd7ffdb3a5ef7159f261a10eb3f54212225a3acfcd970") +
        lines("arm64/proc_reg.h", 1064, 1072, "6034310e47ffc5a127fde6ba4fc61c0669b2fffec146cfcb36beb920b2ff3525") +
        'static ml_topology_info_t topology_info;\n#line 1473 "machine_routines.c"\n' + "".join(ml[1472:1485]))
    exe = work / "sampled_cpu"
    subprocess.run(["clang-22", "-std=gnu11", "-Werror", "-O1", "-I", str(work), "-fsanitize=undefined",
                    "-fno-sanitize-recover=all", str(HERE / "sampled_cpu.c"), "-o", str(exe)], check=True)
    return exe


@contextmanager
def probes():
    intake.verify_sources()
    dt, _, _ = audit.sources(WORKSPACE, DERIVED)
    device, ids, *_ = audit.evidence(WORKSPACE)
    require(ids == [c.reg for c in adapter.REFERENCE], "reference and captured CPU list differ")
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as folder:
        work = Path(folder)
        saved = os.environ.get("TMPDIR")
        os.environ["TMPDIR"] = folder
        try:
            profile = intake.historical(intake.compile_frame(work))
            pe = compile_pe(DERIVED / "xnu/pexpert", work)
            lookup = compile_lookup(DERIVED / "xnu", work)
            yield profile, dt, ids, device["gic"], lookup, pe
        finally:
            if saved is None:
                del os.environ["TMPDIR"]
            else:
                os.environ["TMPDIR"] = saved


def cpu_fragment(dt, ids, affinity, hz):
    # Only the boot CPU supplied a counter reading. Never project a measured
    # frequency onto an unobserved secondary in the partial check.
    word = struct.Struct("<I").pack
    cpus = []
    for i, reg in enumerate(ids):
        props = [("reg", word(reg)), ("state", b"running\0" if reg == affinity else b"waiting\0")]
        if reg == affinity:
            props.append(("timebase-frequency", word(hz)))
        cpus.append(dt.node(f"cpu{i}", props))
    return dt.node("device-tree", children=[dt.node("cpus", children=cpus)])


def run(inputs, record, label, origin, *, chain=None, bus=None, cpu=None, psci=None):
    profile, dt, ids, gic, lookup, pe = inputs
    sample = checked_sample(profile, record, label, origin)
    mpidr, hz = sample["mpidr"], sample["hz"]
    affinity = mpidr & 0xffffff
    report = dict(scope="offline pre-paint field check; origin supplied by operator",
                  stage1=sample, physical_handoff="HOLD", ebs_verified=False, physical_clocks_hz={
                      "bus": None, "cpu": None}, owned_physical_window_verified=False,
                  cpu_lookup={}, pe_controls=None)
    options = (chain, bus, cpu, psci)
    full = any(v is not None for v in options)
    require(not full or all(v is not None for v in options), "incomplete explicit host controls")
    for mode, ranks in (("single", [affinity]), ("historical_6_plus_2", ids)):
        tree = cpu_fragment(dt, ranks, affinity, hz)
        out = subprocess.check_output([str(lookup), str(mpidr), str(hz)], input=tree, timeout=5)
        seen = tuple(map(int, out.split()))
        require(seen == (len(ranks), ranks.index(affinity), affinity, hz), "CPU lookup mismatch")
        report["cpu_lookup"][mode] = dict(count=seen[0], logical_index=seen[1], reg=hex(seen[2]), hz=seen[3])
    if full:
        clocks = adapter.Clocks(hz, bus, cpu)
        report["pe_controls"] = dict(scope="QEMU reservation, explicit test bus/CPU rates and PSCI, "
                                      "reference cluster policy and B29 GIC layout",
                                      host_bus_hz=bus, host_cpu_hz=cpu, host_psci=psci)
        for mode, one in (("single", True), ("reference_6_plus_2", False)):
            # This archived control exercises native time, with no timebase override.
            control = adapter.exercise(
                pe, dt, chain, gic, adapter.REFERENCE, mpidr=mpidr, clocks=clocks, single=one,
                psci=None if one else psci, target_hz=0)
            require(control.pop("pe_effective_timebase_hz") == hz and control.pop("pe_scale") == (1, 1),
                    "native PE control drift")
            report["pe_controls"][mode] = control
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", required=True, type=Path)
    parser.add_argument("--tile-id", required=True, type=lambda s: int(s, 0))
    parser.add_argument("--origin", required=True, choices=["operator-OPD2511"])
    parser.add_argument("--chain", type=Path)
    parser.add_argument("--host-bus-hz", type=int)
    parser.add_argument("--host-cpu-hz", type=int)
    parser.add_argument("--host-psci", choices=["smc", "hvc"])
    args = parser.parse_args()
    data = read_record(args.record)
    with probes() as inputs:
        print(json.dumps(run(inputs, data, args.tile_id, args.origin, chain=args.chain,
                             bus=args.host_bus_hz, cpu=args.host_cpu_hz, psci=args.host_psci), indent=2))
