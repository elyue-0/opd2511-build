"""Exercise DarwinBoot and XNU memory records in a private host process."""
import argparse
import json
from pathlib import Path
from struct import pack, pack_into
import subprocess
import tempfile

from board_entry_memory.check import need, sealed
from board_timing.host import audit as sources, DERIVED
from boot_contract import check, dram, host

LOADER = host.ROOT.parent/"darwin-validation-v1/upstream/DarwinBootPkg/Driver"
PINS = {
    "MemoryWindow.h": "0b1b61ca71ba1ed358a039cbd55c6c8d23f24920e97e8c40853244e6e2c49402",
    "BootArgs.h": "1d6b172a306bf5d3fc409d22bd7e674d166e5fde92652c4135de5c79f3eddd16",
    "DarwinBoot.c": "0b207e6b2ea04746389a5ad44544b9e2fb5bf13cc1633da370db6c44936e844b",
    "osfmk/arm64/arm_vm_init.c": "091899207a882a61e625c87bf4f9100ae25ec25bef37d065063817aca22d911e",
    "pexpert/gen/bootargs.c": "d1e3aba9f4e36ae257b1c034be43aa7b0f5d132be9b10ea615c59b25fde47abf",
}
PAGE, MIB = 4096, 1 << 20
BASE, TOP = 0x108004000, 0x127800000
WINDOW = 768*MIB
FIELDS = ("reserve", "excluded_count", "excluded_bytes", "early_table_bytes", "memSizeActual",
          "outside_loader_bytes", "outside_xnu_count", "outside_xnu_bytes")


def compile_probe(work):
    dram.stage(work, updated=True)
    host.efi_types(work)
    for file in ("MemoryWindow.h", "BootArgs.h"):
        (work/file).write_bytes(sealed(LOADER/file, PINS[file]))

    def excerpt(path, *spans):
        name = path.name if path.parent == LOADER else str(path.relative_to(host.XNU))
        source = sealed(path, (PINS | host.PINS)[name]).splitlines(True)
        return b"".join(f'#line {first} "{path.name}"\n'.encode()+b"".join(source[first-1:last])
                        for first, last in spans)

    source = host.XNU/"osfmk/arm64/arm_vm_init.c"
    (work/"describe.inc").write_bytes(excerpt(LOADER/"DarwinBoot.c", (690, 711)))
    (work/"bootarg.inc").write_bytes(excerpt(host.XNU/"pexpert/gen/bootargs.c", (35, 198), (320, 499)))
    (work/"memory_types.inc").write_bytes(
        excerpt(host.XNU/"osfmk/arm64/proc_reg.h", (1861, 1867), (1962, 1964), (2034, 2037), (2060, 2063)) +
        excerpt(host.XNU/"osfmk/mach/arm/vm_param.h", (67, 73)) +
        excerpt(source, (369, 379), (396, 402)))
    (work/"memory_parser.inc").write_bytes(excerpt(source, (504, 718)))
    exe = work/"regions"
    host.compile_test(work, *host.SAN, "-fsanitize=address", host.HERE/"regions.c", "-o", exe)
    return exe


def run(exe, data, *, reject_head=False):
    p = subprocess.run([exe], input=data, capture_output=True, timeout=5)
    if reject_head:
        need(p.returncode == 5 and not p.stdout and not p.stderr, "expected loader head rejection")
        return
    need(p.returncode == 0 and not p.stderr, f"memory parser exit {p.returncode}: {p.stderr!r}")
    return dict(zip(FIELDS, map(int, p.stdout.split()), strict=True))


def projected(dt, *, span=WINDOW, slots=2, outside=True, disable=False, early=False, kept=True):
    """Synthetic EFI descriptors and a minimal tree. Never modifies an archived ADT."""
    need(span in (WINDOW, 4096*MIB) and slots in (1, 2, 8), "projection shape")
    ex, ext = "darwinboot-memory-excluded", "darwinboot-memory-outside"
    props = [("dram-base", pack("<Q", 0x40000000)), ("dram-size", pack("<Q", 8 << 30)),
             ("darwinboot-memory-size", pack("<Q", span)), (ex, bytes(16*slots))]
    low = BASE-16384-4*MIB
    if outside:
        props.append((ext, bytes(16*4)))
        if kept:
            props.append((ext+"-kept", pack("<QQ", low+MIB, PAGE)))
    tree = dt.node("device-tree", children=[dt.node("chosen", props)])
    args = bytearray(check.ARG_SIZE)
    pack_into("<HHI4Q", args, 0, 2, 2, 0, check.VBASE, BASE, span, TOP)
    pack_into("<QI", args, 0x60, check.VBASE+0x07ff9000, len(tree))
    if disable:
        pack_into("<16s", args, 0x6c, b"memory-outside=0")
    gap = TOP+max(span//64, 32*MIB) - (PAGE if early else 0)
    end = BASE+span

    def row(kind, start, stop):
        need(start < stop and start % PAGE == stop % PAGE == 0, "descriptor")
        return pack("<I4x5Q", kind, start, 0, (stop-start)//PAGE, 8, 0)

    # One unlisted page at gap, then three free pages and two boot-services pages.
    # EfiLoaderData includes the prefix. The two outside regions are free.
    rows = [row(7, gap+6*PAGE, end+2*MIB), row(7, low, BASE-16384),
            row(4, gap+4*PAGE, gap+6*PAGE), row(2, BASE-16384, gap),
            row(7, gap+PAGE, gap+4*PAGE)]
    ext_at = tree.index(ext.encode()+b"\0")+36 if outside else 0
    header = pack("<5I", len(rows), tree.index(ex.encode())+36, slots, ext_at, 4 if outside else 0)
    return header + bytes(args) + tree + b"".join(rows)


def audit(folder):
    dt, _, _ = sources.sources(sources.WORKSPACE, DERIVED)
    with tempfile.TemporaryDirectory(prefix="opd-regions-") as tmp:
        exe = compile_probe(Path(tmp).resolve())
        archived = {}
        for label, (name, pin) in check.RECOVERY.items():
            path = folder/name
            report = json.loads(sealed(path/"result.json", pin))
            raw = b"".join(sealed(path/k, report["files"][k]) for k in ("boot_args.bin", "qemu.adt"))
            need(report["reservation"] == dict(start=hex(BASE-16384), size=WINDOW+16384,
                                                prefix=16384, initially_mapped=WINDOW),
                 "archived allocation geometry")
            result = run(exe, bytes(20)+raw)
            need(tuple(result.values()) == (32*MIB, 0, 0, 0, WINDOW, 0, 0, 0), "archived memory inputs")
            archived[label] = result
        examples = {}
        for case, kwargs, denied, retained in (
            ("two_slots", {}, 3, 4*MIB-PAGE),
            ("coalesced", {"slots": 1}, 6, 4*MIB-PAGE),
            ("outside_disabled", {"disable": True}, 3, 0),
            ("large_span", {"span": 4096*MIB, "outside": False}, 3, 0),
        ):
            result = run(exe, projected(dt, **kwargs))
            span = kwargs.get("span", WINDOW)
            expected = (max(span//64, 32*MIB), kwargs.get("slots", 2), denied*PAGE, PAGE,
                        span-denied*PAGE, 6*MIB - 65536 if kwargs.get("outside", True) else 0,
                        2 if retained else 0, retained)
            need(tuple(result.values()) == expected, f"memory accounting drift in {case}: {result}")
            examples[case] = result
        run(exe, projected(dt, early=True), reject_head=True)
        return dict(archived=archived, synthetic=examples, head_minus_one_page_rejected=True,
                    scope="Host memory parsers only. No page adoption or EFI allocation.",
                    physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain-root", type=Path, default=host.ROOT/"chain")
    print(json.dumps(audit(parser.parse_args().chain_root), sort_keys=True, indent=2))
