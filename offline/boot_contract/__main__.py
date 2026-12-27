"""Compare saved chain captures against public DarwinBoot and XNU on the host.

python3 -B offline/boot_contract [--chain chain/test-...] [--self-test]
The default reference is a pre-cell-count QEMU tree. --chain requires the
explicit root and arm-io cell counts. No guest or physical device is used.
"""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from upstream import ROOT, WS, LAB, check, sha, modules, compile_host

KERNEL_SHA = "0e21cb26e21ad99b4ba34373df5fd6f964ac3d7e9e0755ac6e5971ca53fa6c7f"
KERNEL = WS / "m1-work/stock/pair-p015aykd/kernel.macho"
REFERENCE = ROOT / "chain/test-huz3nsly"
WINDOW = 256 << 20
CELLS = [(path, prop) for path in ("", "/arm-io") for prop in ("#address-cells", "#size-cells")]
IODT_STAGES = ("_InitIOKit", "_ConfigureIOKit")
DRIVERS = ("__ZN13ArmDTPlatform9configureEP9IOService", "__ZN6ArmCpu5startEP9IOService")
audit, dt = modules()


def public_symbols(path):
    """Only kernel symbols and public matching strings. No extension code."""
    data = path.read_bytes()
    check(sha(data) == KERNEL_SHA, "different fileset")

    def commands(start):
        at = start + 32
        for _ in range(struct.unpack_from("<I", data, start + 16)[0]):
            cmd, size = struct.unpack_from("<II", data, at)
            yield cmd, at
            at += size

    kernel, = (struct.unpack_from("<Q", data, p + 16)[0] for cmd, p in commands(0)
               if cmd == 0x80000035 and data[p + 32:p + 49] == b"com.apple.kernel\0")
    text, = (struct.unpack_from("<QQ", data, p + 40) for cmd, p in commands(kernel)
             if cmd == 25 and data[p + 8:p + 15] == b"__TEXT\0")
    offset, size = text
    for driver, name in ((b"ArmVirtPlatform", b"linux,dummy-virt"), (b"ArmDTPlatform", b"device-tree")):
        check(re.search(rb"'IOClass'\s*=\s*" + driver + rb";[^}]+?'IONameMatch'\s*=\s*'" + name + rb"'",
                        data[offset:offset + size]), "platform personality string")
    (off, n, strings, length), = (struct.unpack_from("<4I", data, p + 8)
                                   for cmd, p in commands(kernel) if cmd == 2)
    names = {s.encode() for s in (*IODT_STAGES, "_StartIOKitMatching", *DRIVERS)}
    found = {}
    virt_count = 0
    for s, typ, _, _, va in struct.iter_unpack("<IBBHQ", memoryview(data)[off:off + n * 16]):
        if s >= length or typ & 0xee != 0x0e:
            continue
        name = data[strings + s:data.index(b"\0", strings + s, strings + length)]
        if name in names:
            found[name.decode()] = va
        if b"ArmVirtPlatform" in name:
            virt_count += 1
    check(len(names) == len(found), "missing kernel symbols")
    return found, virt_count


def geometry(tree, gic, reference):
    check(all(node in tree for node in ("/cpus", "/arm-io", "/defaults")), "ArmDTPlatform structure")
    check(reference or "/options" in tree, "missing /options")
    wanted = None if reference else struct.pack("<I", 2)
    check(all(tree[path].get(key) == wanted for path, key in CELLS), "cell declarations")
    soc, child = tree["/arm-io"], tree["/arm-io/intc"]
    check(child.get("compatible") == b"arm,gic-v3\0", "GIC kind")
    base, target, length = audit.unpack(soc, "ranges", "3Q")
    reg = audit.unpack(child, "reg", "4Q")
    # ArmCpu.cpp:527-574 takes these as three and four little-endian uint64_t.
    # Only well-formed, QEMU-matching ranges reach the host resolution step.
    check(base == 0 and target == gic[0][0] and length == sum(gic[1]) - target, "GIC range")
    for i, (addr, size) in enumerate(gic):
        delta, n = reg[2*i:2*i + 2]
        check(base <= delta and 0 < n <= length - (delta - base) and
              (target + delta - base, n) == (addr, size), "GIC tuple")
    # Only absent fields use zero as a host-side sentinel.
    cells = [int.from_bytes(tree[path].get(key, b""), "little") for path, key in CELLS]
    return cells + list(struct.unpack("<14I", soc["ranges"] + child["reg"]))


def check_boot(blob, tree_size, tree_va, kernel_base, pa, top):
    check(len(blob) == 0x480 and struct.unpack_from("<HHI4Q", blob) ==
          (2, 2, 0, kernel_base, pa, WINDOW, top), "boot_args geometry")
    check(struct.unpack_from("<QI", blob, 0x60) == (tree_va, tree_size), "boot_args ADT")
    check(struct.unpack_from("<Q", blob, 0x478) == (WINDOW,), "boot_args actual window")


def capture(folder, symbols, reference):
    report = json.loads((folder / "result.json").read_bytes())

    def read(name):
        raw = (folder / name).read_bytes()
        check(report["files"][name] == sha(raw), "capture drift: " + name)
        return raw

    check(report["kernel_sha256"] == KERNEL_SHA and report["fileset"] is True and
          report["uefi_used"] and report["adt_supplied"] and report["c_instruction_executed"] and
          not report["synthetic_fixture"] and not report["boot_demonstrated"] and
          report["physical_handoff"] == "HOLD", "archived fileset scope")
    layout = json.loads(read("layout.json"))
    base, pa, args, adt_pa, va, top = (int(layout[key], 16) for key in
                                       ("kernel_base", "kernel_pa", "args_pa", "adt_pa", "adt_va", "top_pa"))
    blob, adt, fdt = read("boot_args.bin"), read("qemu.adt"), read("virt.dtb")
    check(sha(adt) == layout["adt_sha256"] == report["adt_va_sha256"] and
          len(adt) == layout["tree_bytes"] and sha(blob) == layout["boot_args_sha256"], "ADT identity")
    check_boot(blob, len(adt), va, base, pa, top)
    check(int(report["args_pa"], 16) == args and va == base + adt_pa - pa and
          pa < args < adt_pa < adt_pa + len(adt) <= top <= pa + WINDOW - (2 << 20) and
          layout["window"] == WINDOW and layout["guest_memory_only"], "window geometry")
    tree = audit.parse_adt(adt)
    check(audit.pack_adt(dt, tree) == adt, "UniXNU ADT round trip")
    platform = json.loads(read("platform.json"))
    root = dt.read_fdt(fdt)
    mem, = (n for n in root.walk() if n.enabled() and n.strings("device_type") == ["memory"])
    gic_node, = (n for n in root.walk() if n.enabled() and "arm,gic-v3" in n.strings("compatible"))
    (dram, size), = dt.registers(mem)
    gic = dt.registers(gic_node)
    check(sha(fdt) == platform["fdt_sha256"] and root.strings("compatible") == ["linux,dummy-virt"] and
          platform["gic"] == list(map(list, gic)) and len(gic) == 2, "virtual GIC")
    check(platform["ram"] == [dram, size] and dram <= pa and pa + WINDOW <= dram + size and
          size == report["guest_ram_bytes"] == int(report["_gDramSize"], 16) and
          dram == int(report["_gDramBase"], 16), "virtual DRAM")
    for key, value in (("dram-base", dram), ("dram-size", size), ("darwinboot-memory-size", WINDOW)):
        check(audit.unpack(tree["/chosen"], key, "Q") == (value,), key)
    stages = json.loads(read("advance.json"))["stages"]
    check(stages == report["advance"]["stages"], "IOKit stage list")
    check(stages.index(IODT_STAGES[0]) < stages.index(IODT_STAGES[1]), "IOKit stage order")
    for stage in ("entry", *IODT_STAGES):
        snap = json.loads(read(stage + ".json"))
        regs = {k: int(v, 16) for k, v in re.findall(rb"\b(PC|X00)=([0-9a-fA-F]+)", read(stage + ".txt"))}
        expected = int(report["entry_pa"], 16) if stage == "entry" else symbols[stage]
        check(regs[b"PC"] == int(snap["pc"], 16) == expected and
              regs[b"X00"] == int(snap["x0"], 16), "QMP capture " + stage)
        if stage == "entry":
            check(regs[b"X00"] == args, "entry boot_args")
        elif stage == "_InitIOKit":
            check(regs[b"X00"] == va, "InitIOKit dtTop")
    return dict(folder=folder.name, base=base, pa=pa, args=args, adt_pa=adt_pa, va=va,
                top=top, entry=int(report["entry_pa"], 16), size=size, tree=tree, blob=blob,
                adt_size=len(adt), gic=gic, reference=reference,
                fields=geometry(tree, gic, reference), matching="_StartIOKitMatching" in stages)


def project(ref):
    """Host-only structural comparison. No generated boot image or on-disk ADT."""
    tree = {path: dict(props) for path, props in ref["tree"].items()}
    for path, key in CELLS:
        tree[path][key] = struct.pack("<I", 2)
    tree.setdefault("/options", {})
    raw = audit.pack_adt(dt, tree)
    check(audit.parse_adt(raw) == tree, "projected tree round trip")
    return dict(ref, folder="reference + explicit cells + empty /options (host only)",
                adt_size=len(raw), tree=tree, fields=geometry(tree, ref["gic"], False),
                reference=False)


def verify_rows(exe, kernel, rows):
    query = "".join(" ".join(map(str, [r["pa"], r["adt_size"], *r["fields"]])) + "\n" for r in rows)
    proc = subprocess.run([exe, kernel], input=query, capture_output=True, text=True, timeout=30)
    check(proc.returncode == 0, f"host exit {proc.returncode}: {proc.stderr[:300]}")
    header, *records = (list(map(int, line.split())) for line in proc.stdout.splitlines())
    base, end, entry, count = header
    check(len(rows) == len(records), "host record count")
    out = []
    for row, values in zip(rows, records):
        pa = row["pa"]
        check(row["base"] == base and row["entry"] == pa + entry - base and
              pa + end - base <= row["args"] and
              values[:3] == [row["args"], row["adt_pa"], row["top"]], "DarwinBoot placement")
        cells, tuples, resolved = values[3:7], values[7:11], values[11:]
        if row["reference"]:
            check(cells == [2, 1, 2, 1] and not resolved and
                  tuples == [0, 0x10000, 0xa000000000000, 0], "legacy IODT diagnostic")
        else:
            check(cells == [2, 2, 2, 2] and resolved == [v for pair in row["gic"] for v in pair],
                  "IODT physical resolution")
        out.append(dict(source=row["folder"], adt_bytes=row["adt_size"], guest_bytes=row["size"],
                        top=hex(row["top"]), adt_va=hex(row["va"]),
                        reserve_free_bytes=row["top"] - row["adt_pa"] - row["adt_size"],
                        cells=cells, reg_tail=32 % (4 * sum(cells[2:])),
                        ranges_tail=24 % (4 * (sum(cells[2:]) + cells[0])),
                        reg=[hex(v) for v in tuples], resolved=[hex(v) for v in resolved],
                        options_present="/options" in row["tree"]))
    return dict(segments=count, entry_va=hex(entry), records=out)


def self_test(ref, projected):
    """Exercise verifier rejection in memory, before any host IODT call."""
    failures = []

    def rejects(expected, fn, *args):
        try:
            fn(*args)
        except ValueError as exc:
            check(str(exc) == expected, f"unexpected diagnostic: {exc}")
            failures.append(expected)
            return
        raise ValueError(f"verifier accepted: {expected}")

    for path, key in CELLS:
        tree = {k: dict(v) for k, v in projected["tree"].items()}
        del tree[path][key]
        rejects("cell declarations", geometry, tree, ref["gic"], False)
    for path, key, value, error in (
            ("/arm-io", "#size-cells", b"\0\0\0\2", "cell declarations"),
            ("/arm-io/intc", "reg", bytes(24), "invalid ADT reg"),
            ("/arm-io/intc", "reg", bytes(32), "GIC tuple"),
            ("/arm-io", "ranges", bytes(24), "GIC range")):
        tree = {k: dict(v) for k, v in projected["tree"].items()}
        tree[path][key] = value
        rejects(error, geometry, tree, ref["gic"], False)
    tree = dict(projected["tree"])
    del tree["/options"]
    rejects("missing /options", geometry, tree, ref["gic"], False)
    rejects("boot_args ADT", check_boot, ref["blob"], projected["adt_size"], ref["va"],
            ref["base"], ref["pa"], ref["top"])
    rejects("boot_args geometry", check_boot, ref["blob"], ref["adt_size"], ref["va"],
            ref["base"], ref["pa"], ref["top"] + 0x4000)
    return len(failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", type=Path, action="append", default=[], help="new saved chain with explicit cells")
    parser.add_argument("--reference", type=Path, default=REFERENCE, help="legacy saved chain without cells")
    parser.add_argument("--kernel", type=Path, default=KERNEL, help="read-only pinned 0e21cb26 fileset")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    symbols, virt_count = public_symbols(args.kernel)
    ref = capture(args.reference, symbols, True)
    projected = project(ref)
    rows = [ref, projected] + [capture(folder, symbols, False) for folder in args.chain]
    LAB.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=LAB) as td:
        result = verify_rows(compile_host(Path(td)), args.kernel, rows)
    result.update(kernel_sha256=KERNEL_SHA, host="DarwinBoot ParseKernel/PlaceImage + XNU IODT, UBSan",
                  kernel_symbols={k: hex(v) for k, v in symbols.items()},
                  armvirt_defined_name_count=virt_count, captured_iokit_dtTop=True,
                  matching_stage_recorded=[r["folder"] for r in rows if r is not projected and r["matching"]],
                  physical_handoff="HOLD")
    if args.self_test:
        result["negative_checks"] = self_test(ref, projected)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
