"""Read-only ArmVirt storage preflight. Never accepts, opens or creates disk media.

python3 -B offline/storage_contract --self-test
A zero exit means the captured evidence is consistent. --require-ready returns
2 on HOLD. The host test never starts a VM, writes a DT or touches a device.
"""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from offline.boot_contract.upstream import ROOT, WS, UNIXNU, DERIVED, modules, compile_host, sha, pin
from offline.root_contract import prelink
from offline.storage_contract.projection import check, windows, project, check_plan, BUS, GIC, CELLS

audit, dt = modules()
# This diskless comparison predates the device-initializer change.
DIR, NATIVE_SHA, _, BASELINE, EXPECTED = prelink.ORIGINAL
PAIR = prelink.STOCK / DIR
KERNEL = PAIR / "kernel.macho"
MODERN = "virtio-mmio.force-legacy=false"
PLAN = {"driver": "raw", "node-name": "offline-block", "read-only": True,
        "file": {"driver": "file", "read-only": True}}


def source_contract():
    src = UNIXNU / "scripts"
    catalog = tomllib.loads(pin(UNIXNU / "components.toml",
        "a94763cf4bad6b3920648435aa7f508913e9f5f948cf0d4306580048ab6c7f82"))
    driver, = [c for c in catalog["component"] if c["id"] == "VirtioMmioBlock"]
    make = pin(src / "qemu-entry/make-dt.py", "92b916673c86058afdc3fdf91000e15f91689d972ec65c56278bf1068f6e1d66")
    cmd = pin(src / "qemu-entry/gdb-stop.py", "30f99434c8128ec8609803f767a8aac3ff6aef5b09cba92b1cf966add278952e")
    check("node('virtio-mmio-'" in make and MODERN in cmd and cmd.count("'read-only': True") >= 2,
          "reference transport")
    abi = pin(src / "audit-storage-interface.py", "e44fe83cfd7461f2caf9fb48cad95a3c1d0a45cacbee43ef4b07582d851660a1")
    pin(src / "build-virtio-mmio-bindings.py", "62369f2b88765d06cb2893ca100ed831120dd804175866da63e0f13e5dd89c6f")
    check("== (2, 0x110000)" in abi and "len(methods) == 190" in abi and
          "methods.count('___cxa_pure_virtual') == 14" in abi, "reference ABI")
    mem = pin(DERIVED / "xnu/bsd/dev/memdev.c", "4d50d2fb61096aca3ab354f402069c4ffea1f82d6b6be719518954588e97747a")
    bsd = pin(DERIVED / "xnu/iokit/bsddev/IOKitBSDInit.cpp",
              "fb154d4536a2253e0c59da629f5871f0655785a4144d766b9b8762a611e1f0e1")
    check('getProperty("RAMDisk")' in bsd and "mdevadd(-1, ml_static_ptovirt" in bsd and
          re.search(r"case DKIOCISWRITABLE:\s*\*f = 1;", mem) and
          not re.search(r"mdFlags\s*\|?=.*\bmdRO\b", mem) and
          re.search(r"\.d_write\s*= mdevrw", mem) and "bcopy((void *)vaddr, (void *)((uintptr_t)fvaddr)" in mem,
          "revisit RAMDisk write paths")
    # ArmCpu and ArmDTPlatform hashes are checked by upstream.modules().
    cpu = (DERIVED / "ArmCpu/ArmCpu.cpp").read_text()
    check("#define ARMCPU_SPI_SLOTS 24" in cpu and "armcpu_gic_ready == 0 || handler == nullptr" in cpu and
          "used >= ARMCPU_SPI_SLOTS" in cpu, "interrupt registration contract")
    return dict(spi_handler_slots=24, virtio_revision=driver["revision"], source_in_selected_tree=(
        UNIXNU / driver["path"] / driver["source_files"][0]).is_file(),
        reference_abi="ordinary ARM64, iOS 17 deployment, 190 slots, 14 pure virtual",
        target_abi_qualified=False, md_reports_writable=True, md_raw_and_block_write_paths=True)


def native():
    # Inspect the ordinary XNU link's N_SECT names, not extension code or raw media.
    b = (PAIR / prelink.NATIVE).read_bytes()
    check(sha(b) == NATIVE_SHA and prelink.digest(KERNEL) == BASELINE, "XNU pair")
    magic, cpu, subtype, filetype, count = struct.unpack_from("<5I", b)
    check((magic, cpu, subtype & 255, filetype) == (0xfeedfacf, 0x100000c, 2, 2), "native ABI")
    at = 32
    for _ in range(count):
        cmd, size = struct.unpack_from("<II", b, at)
        if cmd == 2:
            off, n, strings, span = struct.unpack_from("<4I", b, at+8)
        if cmd == 50:
            deployment = struct.unpack_from("<II", b, at+8)
        at += size
    check(deployment == (2, 0x1b0000), "kernel deployment")
    names = set()
    for idx, typ, _, _, _ in struct.iter_unpack("<IBBHQ", memoryview(b)[off:off+n*16]):
        if typ & 0xee == 0x0e and idx < span:
            names.add(b[strings+idx:b.index(0, strings+idx, strings+span)])
    check({b"_mdevadd", b"_mdevstrategy", b"_IOFindBSDRoot", b"_armcpu_spi_attach",
           b"__ZN13ArmDTPlatform16createDeviceNubsEP9IOService"} <= names, "native controls")
    hits = {tag.decode(): sum(tag in name for name in names)
            for tag in (b"NativeRamBlock", b"VirtioMmioBlock", b"NativeVirtioBlock", b"_native_virtio_")}
    check(not any(hits.values()), "transport symbols changed")
    return dict(kernel_abi="arm64e, iOS-platform 27.0 deployment", symbol_counts=hits,
                spi_attach_linked=True, memory_disk_linked=True)


def storage():
    # This separate candidate is not the KC in the captured guest.
    paths = sorted((prelink.LAB / "root-prelink").glob("apfs-*/kernel.macho"))
    path = next((p for p in paths if p == p.resolve() and p.is_file() and
                 prelink.digest(p) == EXPECTED), None)
    check(path is not None, "missing pinned four-root candidate")
    meta = prelink.storage_metadata(path)
    disk = meta[prelink.STORAGE]["IOKitPersonalities"]
    apfs = meta[prelink.APFS]["IOKitPersonalities"]
    block = disk["IOBlockStorageDriver"]
    whole = apfs["AppleAPFSContainerSchemeWholeDisk"]
    check(block["IOProviderClass"] == "IOBlockStorageDevice" and
          block["IOPropertyMatch"] == {"device-type": "Generic"} and
          whole["IOProviderClass"] == "IOMedia" and whole["IOPropertyMatch"] == [{"Whole": True}] and
          all(row["IOResourceMatch"] == "IOBSD" for row in
              (disk["IOMediaBSDClient"], apfs["AppleAPFSVolumeBSDClient"], apfs[prelink.APFS])),
          "storage personality requirements")
    return dict(candidate_sha256=EXPECTED, provider=block["IOProviderClass"],
                properties=block["IOPropertyMatch"], apfs_whole_media=True, bsd_resource="IOBSD",
                observed_in_this_guest=False)


def capture(path):
    check(path.parent == ROOT / "chain" and path.name.startswith("test-"), "capture location")
    def read(name):
        item = path / name
        check(item.is_file() and not item.is_symlink(), "capture file")
        data = item.read_bytes()
        if name != "result.json":
            check(report["files"][name] == sha(data), "input hash "+name)
        return json.loads(data) if name.endswith(".json") else data
    report = read("result.json")
    check(report["kernel_sha256"] == BASELINE and report["physical_handoff"] == "HOLD" and
          report["status"] == "QEMU_BSD_INIT_ENTRY", "guest profile")
    cmd, platform, layout = map(read, ("args.json", "platform.json", "layout.json"))
    fdt, adt = read("virt.dtb"), read("qemu.adt")
    check(sha(fdt) == platform["fdt_sha256"] and sha(adt) == report["adt_va_sha256"] ==
          layout["adt_sha256"] and len(adt) == layout["tree_bytes"], "tree identity")
    prefix = ["qemu-system-aarch64", "-machine", "virt,accel=tcg,secure=off,virtualization=off,gic-version=3",
              *platform["options"]]
    check(cmd[:len(prefix)] == prefix and cmd.count("-drive") == 1 and "-blockdev" not in cmd and
          "-global" not in cmd and cmd.count("-device") == 2 and
          cmd[len(prefix)::2] == ["-drive", "-device", "-qmp", "-gdb"] and
          re.fullmatch(r"if=none,format=raw,file=fat:/[^,]+/esp,id=e,readonly=on", cmd[len(prefix)+1])
          and cmd[len(prefix)+3] == "virtio-blk-device,drive=e", "ESP-only profile")
    tree = audit.parse_adt(adt)
    check("RAMDisk" not in tree["/chosen/memory-map"] and audit.pack_adt(dt, tree) == adt, "captured ADT")
    return layout, tree, dt.read_fdt(fdt)


def host(layout, tree, slots):
    updated = project(tree, slots)
    raw = audit.pack_adt(dt, updated)
    check(audit.parse_adt(raw) == updated, "projected node round trip")
    irq = updated["/arm-io/intc"]["reg"]
    regs = [irq[:16], irq[16:]] + [updated["/arm-io/virtio-mmio-"+str(i)]["reg"] for i in range(32)]
    fields = b"".join(updated[p][k] for p in ("", "/arm-io") for k in CELLS)
    params = fields + updated["/arm-io"]["ranges"]
    pa, args, adt, old = (int(layout[k], 16) for k in ("kernel_pa", "args_pa", "adt_pa", "top_pa"))
    top = (adt + len(raw) + 16383) & -16384
    tests = []
    for i in range(0, len(regs), 2):
        cells = struct.unpack("<18I", params+regs[i]+regs[i+1])
        tests.append(" ".join(map(str, (pa, len(raw), *cells))))
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        tool = compile_host(Path(tmp))
        lines = subprocess.check_output([tool, KERNEL], input="\n".join(tests)+"\n",
                                        text=True, timeout=30).splitlines()
    check(len(lines) == len(tests)+1, "IODT row count")
    check(old == (adt+layout["tree_bytes"]+16383) & -16384 and
          top-pa <= layout["window"]-(2 << 20), "placement outside the reserved window")
    expected = GIC + [(a, n) for a, n, irq in slots]
    for i, line in enumerate(lines[1:]):
        row = list(map(int, line.split()))
        check(row[:7] == [args, adt, top, 2, 2, 2, 2], "DarwinBoot projection")
        check(row[11:] == [x for pair in expected[2*i:2*i+2] for x in pair], "IODT translation")
    check(top-old == 16384 and len(raw) == 16624, "projected layout changed")
    return dict(observed_adt_bytes=layout["tree_bytes"], observed_bus_limit=hex(BUS+0x1000000),
                projected_adt_bytes=len(raw), projected_bus_limit=hex(slots[-1][0]+slots[-1][1]),
                fits_chain_three_page_limit=len(raw) < 3*4096, extra_top_bytes=top-old,
                resolved_gic_ranges=2, resolved_transport_ranges=len(slots), slot_bytes=slots[0][1],
                spi_intids=[32+slots[0][2][1], 32+slots[-1][2][1]], rising_edge=True,
                irq_binding_verified=False, active_block_slot=None, guest_io_observed=False)


def controls(fdt, tree, slots):
    count = 0
    def reject(fn, reason):
        nonlocal count
        try:
            fn()
        except ValueError as e:
            check(str(e) == reason, "unexpected rejection "+str(e))
            count += 1
        else:
            raise ValueError("missed control "+reason)
    for field, value, why in (
        ("dma-coherent", b"x", "transport parent or coherency"),
        ("interrupt-parent", bytes(4), "wrong interrupt controller"),
        ("interrupts", struct.pack(">III", 0, 16, 4), "SPI type, index or flags"),
        ("reg", struct.pack(">QQ", 0x0a000000, 512), "transport geometry")):
        root = deepcopy(fdt)
        nodes = [n for n in root.walk() if "virtio,mmio" in n.strings("compatible")]
        nodes[1].properties[field] = value
        reject(lambda: windows(dt, root), why)
    altered = deepcopy(tree)
    altered["/arm-io"]["#size-cells"] = struct.pack("<I", 1)
    reject(lambda: project(altered, slots), "cell counts")
    reject(lambda: check_plan("", PLAN), "modern transport required")
    reject(lambda: check_plan(MODERN, dict(PLAN, **{"node-name": "e"})), "raw read-only policy")
    for scope in ("raw", "file"):
        bad = deepcopy(PLAN)
        (bad if scope == "raw" else bad["file"])["read-only"] = False
        reject(lambda: check_plan(MODERN, bad), scope+" read-only policy")
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", type=Path, default=ROOT/"chain/test-s5me6_mz")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--require-ready", action="store_true")
    opt = parser.parse_args()
    layout, tree, fdt = capture(opt.chain.resolve())
    slots = windows(dt, fdt)
    check_plan(MODERN, PLAN)
    result = dict(status="HOLD", scope="offline ArmVirt, no test media",
                  inputs=source_contract(), native=native(), separate_candidate=storage(),
                  host_projection=host(layout, tree, slots), observed_block_backend="read-only FAT ESP only",
                  blockers=["standard md is writable", "no linked VirtioMmioBlock", "no target storage ABI proof",
                            "no guest VirtIO ADT or DMA observations"])
    if opt.self_test:
        result["negative_controls"] = controls(fdt, tree, slots)
    print(json.dumps(result, indent=2))
    raise SystemExit(2 if opt.require_ready else 0)
