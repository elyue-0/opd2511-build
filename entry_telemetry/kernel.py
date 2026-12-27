"""Diskless, pre-MMU observation of an audited, linked XNU entry-log variant.

Only the two fixed virtual placements run, sequentially, with direct TCG
loading and a synthetic RGB plane. No EFI, scanout, storage or physical I/O.
The terminal observation is deliberately before common_start and arm_init.
Replay checks local evidence against the same pinned original without QEMU.
"""
import argparse
import json
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile

from board_entry_memory import check as memory, generate
from entry_telemetry import tcg
from entry_telemetry.tcg import check, probe
from m1 import diagnostic, kernel_audit


def admit(kernel, digest):
    """No fixture mode and no fallback to the ordinary M1 kernel."""
    check(kernel.is_file() and 0 < kernel.stat().st_size <= memory.WINDOW, "kernel file")
    data = memory.sealed(kernel, digest)
    audit = kernel_audit.audit_kernel(kernel, require_standalone=True)
    check(audit["sha256"] == digest, "kernel changed during audit")
    log = diagnostic.verify(kernel, audit)
    info = memory.inspect_kernel(kernel, digest)
    cfg = memory.layout(info, 0)
    memory.sealed(generate.ABI, generate.ABI_HASH)
    check(log["file_sha256"] == digest == info["sha256"]
          and log["offsets"]["_bootstrap_pagetables"] == info["offsets"]["_bootstrap_pagetables"]
          and cfg["boot_args_offset"] < (64 << 20)
          and cfg["top_offset"] == cfg["boot_args_offset"] + memory.ALIGN, "logger layout mismatch")
    check(probe.digest(kernel.read_bytes()) == digest, "kernel changed after audit")
    return data, dict(audit=audit, logger=log, memory=info, layout=cfg, abi_sha256=generate.ABI_HASH)


def prepare(data, review, dram_size):
    """Compare entry.py loading with the board pre-MMU payload generation rules."""
    audit, info, cfg = (review[key] for key in ("audit", "memory", "layout"))
    off = info["offsets"] | review["logger"]["offsets"]
    base = probe.window_for(dram_size)
    pa, args, buf = probe.load_image(data, audit, None, False, False, dram_size=dram_size)
    check(pa == base+memory.PREFIX and args-pa == cfg["boot_args_offset"]
          and len(buf) == cfg["top_offset"] and memory.ARGS_BYTES == tcg.TAG
          and pa+len(buf) <= 0x40000000+dram_size, "TCG image bounds")
    cursor = 0
    view = memoryview(buf)
    for seg in sorted(info["segment_copy"].values(), key=lambda s: s["offset"]):
        start, count, src = seg["offset"], seg["copy"], seg["source"]
        tail = start+count+seg["zero"]
        check(cursor <= start and tail <= args-pa and not any(view[cursor:start])
              and view[start:start+count] == memoryview(data)[src:src+count]
              and not any(view[start+count:tail]), "load disagrees with source segments")
        cursor = tail
    check(cursor == info["vm_span"] and not any(view[cursor:args-pa])
          and not any(view[args-pa+tcg.TAG:]), "nonzero boot padding")
    check(memory.check_boot_args(info, base, args, bytes(view[args-pa:args-pa+tcg.TAG]), 0) == cfg,
          "initial Darwin arguments")
    r = dict(pa=pa, args=args, entry=pa+off["__start"], first=pa+off["_start_first_cpu"],
             log=pa+off["_opd_bootstrap_log"], park=pa+off["_opd_bootstrap_park"],
             reject=pa+off["_opd_bootstrap_reject"], root=pa+off["_bootstrap_pagetables"])
    start = r["log"] - pa
    end = start + diagnostic.LOG_SIZE
    check(start > 4 and r["root"] + memory.BOOT_TABLES <= args
          and view[start-4:start] == bytes.fromhex("9f3b03d5")
          and probe.digest(view[start:end]) == diagnostic.TEXT_SHA, "mapped logger mismatch")
    r["sampled"] = tcg.sampled_pc(buf, start, end, pa)
    return r, buf


def _check_context(folder, r, offsets):
    state = json.loads((folder/"before_log.json").read_bytes())
    expected = dict(x21=0, x26=0, x30=memory.LINK+offsets["_arm_init"],
                    sp=memory.LINK+offsets["_intstack_top"], VBAR=r["pa"]+offsets["_LowExceptionVectorBase"])
    check(all(int(state[k], 0) == value for k, value in expected.items()), "unexpected kernel context")


def _trial(folder, r, buf, plane, dram, label, control, replay):
    image, before = tcg.inputs(r, buf, plane, label)
    where = r["args"] - r["pa"] + tcg.TAG
    check(not any(memoryview(image)[where+64:]), "nonzero record tail")
    if control == "pc":
        image[where+56] ^= 4
    elif control == "truncated_table":
        check(r["root"] >= 1 << 32, "high table control")
        struct.pack_into("<Q", image, where+32, r["root"] & 0xffffffff)
    else:
        check(control is None, "unknown control")
    if replay:
        result = tcg.verify_case(folder, r, plane, image, before, control is None, label=label)
    else:
        result = tcg.run(folder, r, plane, image, before, control is None, label=label, dram_size=dram)
    return result | dict(control=control, tag=hex(label))


def observe(out, data, review, labels, *, replay=False):
    check(len(labels) == len(set(labels)) == 4
          and all(type(n) is int and 0x50000000 < n < 0x60000000 for n in labels), "trial labels")
    cases = {}
    for index, (name, dram, control) in enumerate((
            ("default", probe.LOW_DRAM, "pc"),
            ("high", probe.HIGH_DRAM, "truncated_table"))):
        r, buf = prepare(data, review, dram)
        name2 = name+"_bad"
        plane = tcg.FRAME + (index << 16)
        for case, fault, label in ((name, None, labels[index*2]), (name2, control, labels[index*2+1])):
            ev = _trial(out/case, r, buf, plane, dram, label, fault, replay)
            _check_context(out/case, r, review["memory"]["offsets"])
            cases[case] = ev | dict(addresses=r, guest_ram_bytes=dram)
            print(case, hex(r["entry"]), hex(r["root"]), ev["terminal_status"], ev["terminal"], flush=True)
        check(cases[name]["table_sha256"] == cases[name2]["table_sha256"], "control table drift")
    lo, hi = cases["default"], cases["high"]
    a, b = lo["observation"]["entry"], hi["observation"]["entry"]
    check(a["bootstrap_pagetables"] < 1 << 32 <= b["bootstrap_pagetables"]
          and b["bootstrap_pagetables"] - a["bootstrap_pagetables"] == probe.HIGH_PA - probe.BASE_PA
          and all(a[k] == b[k] for k in ("mpidr", "hz", "daif")), "placement disagreement")
    hashes = {str(p.relative_to(out)): probe.digest(p.read_bytes()) for p in sorted(out.glob("**/*"))
              if p.is_file() and p != out/"result.json"}
    return dict(status="TCG_LINKED_BOOTSTRAP_LOG_ONLY", cases=cases, labels=labels, review=review,
                files=hashes, scope="Linked diagnostic cold paths with initial test RAM and no firmware.",
                synthetic_fixture=False, scanout_observed=False, uefi_used=False, adt_supplied=False,
                boot_demonstrated=False, arm_init_executed=False, physical_handoff="HOLD")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--kernel", required=True, type=Path)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--replay", type=Path)
    cli.add_argument("--receipt-sha256")
    args = cli.parse_args()
    check(bool(args.replay) == bool(args.receipt_sha256), "replay needs --receipt-sha256")
    data, review = admit(args.kernel, args.sha256)
    if args.replay:
        out = args.replay.resolve()
        check(out.parent == tcg.WORK and out.name.startswith("optics-kernel-"), "local linked archive")
        expected = json.loads(memory.sealed(out/"result.json", args.receipt_sha256))
        check(expected["review"] == review, "replay input mismatch")
        for name, h in expected["files"].items():
            p = (out/name).resolve()
            check(p.is_relative_to(out) and probe.digest(p.read_bytes()) == h, "changed evidence")
        check(observe(out, data, review, expected["labels"], replay=True) == expected, "replay mismatch")
        print("Saved linked entry observations matched")
    else:
        out = Path(tempfile.mkdtemp(prefix="optics-kernel-", dir=tcg.WORK))
        print(out, flush=True)
        (out/"qemu.txt").write_bytes(subprocess.check_output(["qemu-system-aarch64", "--version"]))
        labels = secrets.SystemRandom().sample(range(0x50000001, 0x60000000), 4)
        probe.emit(out/"result.json", observe(out, data, review, labels))
        print("Saved", out, probe.digest((out/"result.json").read_bytes()))


if __name__ == "__main__":
    main()
