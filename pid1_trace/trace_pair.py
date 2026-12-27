"""Compare two sealed ArmVirt PID 1 denials after independent full saved-chain replay."""
import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys

from . import entry_profile, first_user, historical, identity
from .reason import require

LAB = historical.ROOT.parent / "build-ci"
KERNEL = historical.DEFAULT_KERNEL
KC = historical.prelink.COMPRESSED[0]
PINS = (
    ("test-6_b7wuta", "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578", 668, 119, 3291),
    ("test-ljj0hj6t", "83b722d4aad7205d297c409075c80b93de83fcb047deeb6e6c17f8370c283fd2", 715, 128, 3470),
)
# Full canonical m3_replay output, including the two vm_aperture reports.
ARCHIVE_SHA = {
    "test-6_b7wuta": "996b18b0802dec86814fdf80945fba75b50be925372ecfe2047e527721a5f8d8",
    "test-ljj0hj6t": "ea76bcb5208e3cd3d4fc15968328fa00043ab21d937caef011e55cc9b7d40426",
}
REORDERED = ("__ZN13ArmDTPlatform16createDeviceNubsEP9IOService", "cpu_start_ret")


@dataclass
class Capture:
    folder: Path
    report: dict
    files: dict
    efi: bytes
    recorded_folder: Path

    def read(self, name):
        return json.loads(self.files[name + ".json"])


def regular(path, digest):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve(strict=True) == path,
            "unlinked regular evidence required")
    return historical.sealed(path, digest, 8 << 20)


def load(pin, *, archive=False):
    require(pin in PINS, "unreviewed capture")
    name, digest, count, _, _ = pin
    folder = LAB / "chain" / name
    recorded_folder = folder
    if archive:
        from archive_budget import m3_replay
        root = m3_replay.checked_root(LAB.parent)
        run = m3_replay.capture(pin == PINS[1])
        require(root / run.trace == folder and run.report == digest, "archive capture mismatch")
        # Original absolute names are evidence in command arguments and the
        # embedded debug string. Never open an original path in archive mode.
        recorded_folder = Path(m3_replay.OLD) / run.trace
    report = json.loads(regular(folder / "result.json", digest))
    files = report["files"]
    require(len(files) == count and {p.name for p in folder.iterdir()} == set(files) | {"result.json"},
            "missing or extra evidence")
    items = {key: regular(folder / key, value) for key, value in files.items()}
    if archive:
        require(report["efi_image"] == m3_replay.OLD + "/" + run.efi and
                report["efi_sha256"] == run.pins[run.efi], "archive EFI binding")
        efi = root / run.efi
    else:
        efi = Path(report["efi_image"])
    require(efi.is_relative_to(LAB / "handoff") and efi.name == "BOOTAA64.EFI", "EFI path")
    return Capture(folder, report, items, regular(efi, report["efi_sha256"]), recorded_folder)


def replay(pin, *, archive=False):
    """Run the integrated verifier in a fresh process for each memory geometry."""
    baseline = load(pin, archive=archive)
    if archive:
        from archive_budget import m3_replay
        result = m3_replay.replay(LAB.parent, startup=pin == PINS[1])
        require(result["local_efi_read"] is True and result["original_result_sha256"] == pin[1]
                and sha256(m3_replay.encode(result)).hexdigest() == ARCHIVE_SHA[pin[0]],
                "unexpected relocated chain")
        proof = result["observation"]
    else:
        cmd = [sys.executable, "-I", "-B", "offline/vm_aperture.py", str(baseline.folder),
               "--kernel", str(KERNEL), "--sha256", KC]
        proc = subprocess.run(cmd, cwd=LAB, capture_output=True, timeout=180)
        require(proc.returncode == 0, "full vm_aperture replay failed for " + pin[0])
        proof = json.loads(proc.stdout)
    require(proof["kernel_sha256"] == KC and proof["physical_handoff"] == "HOLD"
            and proof["boot_demonstrated"] is False and proof["guest_ram_bytes"] == 4 << 30
            and proof["bsd_task"]["user_pages_read"] is False and proof["bsd_task"]["el0_observed"] is False
            and (proof["snapshots"], proof["read_chunks"]) == pin[3:], "saved-chain proof")
    require(baseline == load(pin, archive=archive), "capture changed during replay")
    return baseline, dict(capture=pin[0], result_sha256=pin[1], records=pin[2]+1,
                          snapshots=proof["snapshots"], read_chunks=proof["read_chunks"],
                          ttbr1_table_pages=proof["ttbr1_table_pages"])


def exact_outside(a, b, spans):
    """Compare immutable bytes around a sorted list of explained per-run intervals."""
    require(len(a) == len(b), "length drift")
    end = 0
    for start, size in spans:
        require(end <= start < start+size <= len(a) and a[end:start] == b[end:start], "unexplained byte")
        end = start + size
    require(a[end:] == b[end:], "unexplained tail")
    return sum(u != v for u, v in zip(a, b))


def loader(a, b):
    # The public observation marker appears as four 16-bit immediates for X23.
    sites = [0x1014, 0x1020, 0x1028, 0x1034]
    for c in (a, b):
        marker = int(c.report["nonce"], 16)
        for i, off in enumerate(sites):
            op, = struct.unpack_from("<I", c.efi, off)
            fixed = (0xd2800017 if i == 0 else 0xf2800017) | (i << 21)
            require(op & ~0x1fffe0 == fixed and (op >> 5) & 0xffff == (marker >> (16*i)) & 0xffff,
                    "public observation marker")
        debug = c.efi[0x32cc:].split(b"\0", 1)[0].decode("ascii")
        work = Path(c.report["efi_image"]).parents[3]
        require(len(c.efi) == 14848 and c.efi[0x32b4:0x32b8] == b"RSDS"
                and c.efi[0x32c0:0x32cc] == b"LLD PDB.\1\0\0\0"
                and debug == str(work / "workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64"
                                 / "Opd2511B22Pkg/Application/Qemu/DEBUG/QemuRamWitness.pdb"),
                "EFI debug record")
    require(a.report["nonce"] != b.report["nonce"], "duplicate run marker")
    return exact_outside(a.efi, b.efi, [(p, 4) for p in sites] + [(0x32b8, 8), (0x32fd, 6)])


def trees(a, b):
    adt = [c.files["qemu.adt"] for c in (a, b)]
    fdt = [c.files["virt.dtb"] for c in (a, b)]
    anchor = b"random-seed".ljust(32, b"\0") + struct.pack("<I", 256)
    for blob in adt:
        require(blob.count(anchor) == 1 and blob.index(anchor) == 300, "ADT seed range")
    for blob in fdt:
        magic, size, _, strings = struct.unpack_from(">4I", blob)
        require(magic == 0xd00dfeed and size == len(blob) == 1 << 20, "FDT geometry")
        for at, length, name in ((0x19fc, 15, b"stdout-path"), (0x1a18, 32, b"rng-seed"),
                                 (0x1a44, 8, b"kaslr-seed")):
            kind, n, label = struct.unpack_from(">3I", blob, at-12)
            require(kind == 3 and n == length and blob[strings+label:].split(b"\0", 1)[0] == name,
                    "FDT property")
        require(blob[0x19fc:0x1a0b] == b"/pl011@9000000\0", "FDT stdout-path")
    return dict(adt_seed_bytes_changed=exact_outside(*adt, [(336, 256)]),
                fdt_seed_or_padding_bytes_changed=exact_outside(*fdt, [(0x1a0b, 1), (0x1a18, 32), (0x1a44, 8)]))


def arguments(c):
    args = c.read("args")
    disk = args[args.index("-drive")+1]
    hit = re.fullmatch(r"if=none,format=raw,file=(.+)/esp.raw,id=e,readonly=on", disk)
    require(hit is not None and Path(hit[1]).parent == c.recorded_folder
            and re.fullmatch("tmp[a-z0-9_]{8}", Path(hit[1]).name), "private capture directory")
    for key, name in (("-drive", disk), ("-qmp", f"unix:{hit[1]}/q,server=on,wait=off"),
                      ("-gdb", f"unix:{hit[1]}/g,server=on,wait=off")):
        require(args.count(key) == 1 and args[args.index(key)+1] == name, "VM argument " + key)
        args[args.index(key)+1] = name.replace(hit[1], "<scratch>")
    return args


def omit(obj, names):
    return {k: v for k, v in obj.items() if k not in names}


def recipe(c):
    d = c.report
    skip = {"advance", "adt_va_sha256", "counter", "cpu_trace", "efi_image", "efi_sha256", "esp",
            "files", "nonce", "payload_sha256", "root_follow", "startup_trace", "trace_events"}
    return dict(report=omit(d, skip), args=arguments(c), boot_args=d["files"]["boot_args.bin"],
                layout=omit(c.read("layout"), {"adt_sha256"}), platform=omit(c.read("platform"), {"fdt_sha256"}),
                esp=omit(d["esp"], {"efi_sha256", "payload_sha256", "sha256"}),
                clock=omit(d["counter"], {"before", "after"}),
                advance=omit(d["advance"], {"stages", "fault"}),
                fault=omit(d["advance"]["fault"], {"FAR_EL1"}),
                root=omit(d["root_follow"], {"stages", "samples", "service"}))


def scheduling(a, b):
    from platform_lab import startup_trace
    x, y = [c.report["advance"]["stages"] + c.report["root_follow"]["stages"] for c in (a, b)]
    added = [s for s in y if s in startup_trace.ADDED]
    require("startup_trace" not in a.report and b.report["startup_trace"]["supplied_cache"] is False
            and b.report["startup_trace"]["device_tree_changed"] is False
            and Counter(y) == Counter(x) + Counter(startup_trace.ADDED)
            and all(x.count(s) == 1 for s in REORDERED), "startup observation shape")
    exclude = startup_trace.ADDED | set(REORDERED)
    require([s for s in x if s not in exclude] == [s for s in y if s not in exclude],
            "unexpected stop order")
    return dict(added=added, zero_based_positions={s: [x.index(s), y.index(s)] for s in REORDERED})


def identity_checks(c, data, symbols, profiles):
    f = c.report["root_follow"]
    rows, stages = f["samples"], f["stages"]
    raw = c.files.__getitem__
    require(f["root_mounted"] is True and f["init_trace"] is True and f["stop"] == stages[-1] == "_panic"
            and f["trust_trace"]["counts"] == dict(mac=2, query=6)
            and f["trust_trace"]["guest_memory_modified_by_observer"] is False
            and f["trust_trace"]["el0_observed"] is False and stages[-2] == "tc_mac_01_ret",
            "trust trace scope")
    stable = identity.observe(raw, data, historical.LINK, profiles)
    imgp = first_user.mac_image(raw)
    reads = c.read("_panic-translations")["reads"]
    require(all(imgp == int.from_bytes(bytes.fromhex(reads[name]["raw"]), "little")
                for name in ("pid1.imgp", "pid1.imgp_again")), "same image_params")
    mac = first_user.mac_results(stages[:-1], rows)
    require(mac == {path: 1 for path in first_user.CDHASH}, "MAC outcomes")
    gate = first_user.Probe(data, historical.LINK, symbols)
    try:
        gate.arm(stages[:-1], rows, raw)
    except ValueError as exc:
        require(str(exc) == "EL0: MAC denied" and gate.next is None, "unexpected first-user rejection")
    else:
        raise ValueError("unexpected user stop permission")
    queries = []
    for i in range(6):
        name = f"tc_query_{i:02d}"
        query, ret = (rows[s]["trust"] for s in (name, name+"_ret"))
        require(query["query_type"] == i % 3 + 1 and ret["w0"] == 56, "trust query result")
        queries.append(dict(selector=query["query_type"], cdhash=query["cdhash"], w0=ret["w0"]))
    panic = rows["_panic"]["trust"]
    require((panic["reason"]["namespace"], panic["reason"]["code"]) == (9, 8)
            and panic["exec"]["ip_mac_return"] == 1 and panic["exec"]["ip_cs_error_present"] is True
            and panic["exec"]["frame_bytes"] == 752, "unexpected denial")
    return dict(identity=stable, mac=mac, queries=queries, terminal=panic), imgp


def observations(c, image):
    f = c.report["root_follow"]
    rows = f["samples"]
    stages = f["stages"][f["stages"].index("init_fallback"):]
    require(len(stages) == 18, "PID 1 stop count")
    origin = int(rows["init_fallback"]["init"]["entry_sp"], 16)
    pointers = dict(image_params=image, fallback_stack=origin)
    counters, stable = {}, {}
    for s in stages:
        regs = {k: int(v, 16) for k, v in c.read(s).items()}
        row = rows[s]
        # The verifier checked every saved TTBR1 walk. TTBR0 stays an opaque register.
        pointers.setdefault("task_ttbr0_register", regs["TTBR0_EL1"])
        require(pointers["task_ttbr0_register"] == regs["TTBR0_EL1"], "task root changed")
        require(regs["sp"] >> 14 == origin >> 14 and regs["sp"] <= origin, "thread stack")
        event = omit(row, {"timer", "init", "trust"})
        for key in ("trust", "init"):
            if key in row:
                detail = row[key]
                if "entry_sp" in detail:
                    require(int(detail["entry_sp"], 16) == regs["sp"], "entry SP drift")
                event[key] = omit(detail, {"entry_sp"})
        timer = row["timer"]
        counters[s] = [timer["timer_irqs"], timer["core0_irqs"]]
        event["timer"] = omit(timer, {"timer_irqs", "core0_irqs"})
        event["registers"] = {name: regs[name] for name in ("pc", "cpsr", "SCTLR", "TCR_EL1", "TTBR1_EL1", "VBAR")}
        event["stack_depth"] = origin - regs["sp"]
        stable[s] = event
        if s in ("tc_mac_00", "tc_mac_01"):
            pointers[s + "_vnode"] = regs["x0"]
        if s.startswith("tc_query_") and not s.endswith("_ret"):
            pointers[s + "_cdhash_location"] = regs["x1"]
        if s == "_panic":
            pointers.update(process=regs["x24"], reason=regs["x20"])
    return stable, pointers, counters


def compare_stops(x, y):
    first, second = x[0], y[0]
    encoded = json.dumps(list(first.items()), sort_keys=True, allow_nan=False).encode()
    require(encoded == json.dumps(list(second.items()), sort_keys=True, allow_nan=False).encode(),
            "PID 1 stable fields differ")
    require(x[1].keys() == y[1].keys() and x[2].keys() == y[2].keys(), "observation keys differ")
    changed = [k for k in x[1] if x[1][k] != y[1][k]]
    counts = [k for k in x[2] if x[2][k] != y[2][k]]
    digest = sha256(encoded).hexdigest()
    return dict(stable_stops=len(first), stable_projection_sha256=digest,
                pointer_fields_changed=changed, pointer_fields_compared=len(x[1]),
                irq_count_changes=counts, timer_irq_ranges=[
                    [obs[2]["init_fallback"][0], obs[2]["_panic"][0]] for obs in (x, y)])


def review(*, archive=False):
    (a, first), (b, second) = (replay(pin, archive=archive) for pin in PINS)
    require(json.dumps(recipe(a), sort_keys=True) == json.dumps(recipe(b), sort_keys=True),
            "guest recipe mismatch")
    timing = scheduling(a, b)
    timing["startup_fault_address_changed"] = (a.report["advance"]["fault"]["FAR_EL1"] !=
                                               b.report["advance"]["fault"]["FAR_EL1"])
    timing["firmware_counter_deltas"] = [c.report["counter"]["after"] - c.report["counter"]["before"]
                                          for c in (a, b)]
    changes = dict(efi_marker_or_debug_bytes_changed=loader(a, b), **trees(a, b))
    profiles = entry_profile.profile()["files"]
    data, _, _ = historical.image(KERNEL)
    member = historical.Mach(data, historical.Mach(data, 0, 12).files[historical.KERNEL][1], 2)
    symbols = historical.named(member, set(first_user.SYMBOLS))
    old, old_image = identity_checks(a, data, symbols, profiles)
    new, new_image = identity_checks(b, data, symbols, profiles)
    require(old == new, "PID 1 identity or decision mismatch")
    stops = compare_stops(observations(a, old_image), observations(b, new_image))
    return dict(scope="Two sealed ArmVirt EL1 denials only", records=[first, second],
                kernel_sha256=KC, recovery_sha256=a.report["ram_fixture"]["sha256"],
                clock_profile=a.report["timebase"], inputs=changes, scheduling=timing, pid1=stops,
                decisions=old, user_pages_read=False, el0_observed=False, boot_demonstrated=False,
                physical_handoff="HOLD")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--archive", action="store_true", help="verify from a relocated build-ci export")
    print(json.dumps(review(archive=cli.parse_args().archive), indent=2, sort_keys=True))
