"""Replay the D9F319BC boot argument ABI and optional ArmVirt APFS controls offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from board_entry_memory import check as memory
from board_entry_memory.check import need, sealed
from boot_contract import host
from entry_board import checkpoint as frozen

RECOVERY = {
    "native19": ("test-mcuwef85", "a3bda775b7a74c96cedc77e0d6faebda44d4ae7bc80432e12eb83ff1be2eb881"),
    "scaled24": ("test-ukjspwvx", "f4c89b146c4023e76b7c9a7df8c11f8f5bf7b5318ee55945c1c20bf0684d3d3d"),
}
FIELDS = {22: 0x08, 23: 0x10, 24: 0x18, 26: 0x470}
ARG_SIZE = memory.ARGS_BYTES
VBASE = memory.LINK
GIB = 1 << 30


def direct_loads(code):
    """Decode the unsigned-offset 64-bit LDRs using X20 in the pinned cold path."""
    need(len(code) and len(code) % 4 == 0, "instruction alignment")
    seen = [(op & 31, ((op >> 10) & 4095) * 8) for op, in struct.iter_unpack("<I", code)
            if op & 0xffc003e0 == 0xf9400280]
    need(seen == list(FIELDS.items()), "unexpected cold boot_args LDR sequence")
    return {"x"+str(reg): hex(offset) for reg, offset in seen}


def check_registers(raw, address, registers, *, translated):
    """Check the two distinct stops. X20 stays physical at both."""
    need(len(raw) == ARG_SIZE, "argument size")
    get = lambda name: int(registers[name], 16)
    need(get("x20") == address and all(
        get(f"x{reg}") == struct.unpack_from("<Q", raw, at)[0] for reg, at in FIELDS.items()
    ), "register and argument disagreement")
    need(get("SCTLR") & 1 == int(translated), "unexpected translation state")
    if translated:
        va, pa = struct.unpack_from("<QQ", raw, 8)
        need(get("x0") == va + address - pa, "arm_init argument is not KVA")
        tcr = get("TCR_EL1")
        need((tcr >> 14 & 3, tcr >> 30 & 3) == (0, 2), "wrong TG0 or TG1")


def placements():
    """Historical numeric controls. They grant no current memory ownership."""
    allowed, _, _ = memory.old.historical(memory.ARCHIVE)
    maps = memory.maps(memory.ARCHIVE)[1]
    starts = set.intersection(*(memory.eligible(memory.old.decode(m), allowed) for m in maps.values()))
    need(len(starts) == 5964 and min(starts) >= 1 << 32, "historical intersection")
    return sorted(starts)


def cold(work, meta, *, spec=frozen):
    spec.witness(spec.CAPTURE)
    qemu = spec.CAPTURE/"Qemu"
    off = meta["offsets"]
    need(meta["kernel_sha256"] == spec.KERNEL and off["PRE_MMU_LOG"] == 1, "diagnostic identity")
    loaded = (qemu/"loaded.bin").read_bytes()
    need(len(loaded) == off["TOP_OFF"], "image extent")
    snippet = loaded[off["FIRST_CPU_OFF"]:off["LOG_OFF"]]
    loads = direct_loads(snippet)
    for profile, digest in (("Board", spec.BOARD), ("Qemu", spec.VIRTUAL)):
        location = spec.SOURCE/"workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64"
        image = sealed(location/(profile+"EntryLogger.efi"), digest)
        need(image.count(snippet) == 1, "cold sequence not unique in "+profile)

    raw = loaded[off["ARGS_OFF"]:off["DIAG_OFF"]]
    start = json.loads((qemu/"start.json").read_bytes())
    address = int(start["x0"], 16)
    kernel = address - off["ARGS_OFF"]
    initial = kernel - memory.PREFIX
    need(initial == 0x48000000 and int(start["pc"], 16) == kernel+off["ENTRY_OFF"],
         "ArmVirt entry tuple")
    for name, stage, where in (("at_log.bin", "before_log", "LOG_OFF"),
                                ("after.bin", "terminal", "LOG_PARK_OFF")):
        snapshot = (qemu/name).read_bytes()
        need(snapshot[off["ARGS_OFF"]:off["DIAG_OFF"]] == raw, "boot_args changed at "+stage)
        regs = json.loads((qemu/(stage+".json")).read_bytes())
        need(int(regs["pc"], 16) == kernel+off[where], "unexpected diagnostic stop")
        check_registers(raw, address, regs, translated=False)

    bases = [initial, *placements(), (memory.LIMIT - memory.SPAN) & -memory.BLOCK]
    output = subprocess.check_output([work/"writer"], timeout=10,
                                     input=struct.pack(f"<{len(bases)}Q", *bases))
    need(len(output) == len(bases)*ARG_SIZE and output[:ARG_SIZE] == raw, "EFI initializer mismatch")
    for i, base in enumerate(bases):
        args = output[i*ARG_SIZE:(i+1)*ARG_SIZE]
        memory.check_boot_args({"vm_span": off["VM_SPAN"]}, base, base+memory.PREFIX+off["ARGS_OFF"],
                               args, 0)
    return raw, dict(efi_sha256=spec.BOARD, armvirt_args_sha256=sha256(raw).hexdigest(),
                     x20_direct_loads=loads, armvirt_args_pa=hex(address),
                     args_offset=hex(off["ARGS_OFF"]), record_offset=hex(off["DIAG_OFF"]),
                     top_offset=hex(off["TOP_OFF"]), historical_high_bases=len(bases)-2,
                     highest_synthetic_base=hex(bases[-1]), adt_supplied=False,
                     board_observed=False, arm_init_executed=False)


def recovery_contract(raw, before, layout, regs, tree, profile):
    """Only the two archived RAMDisk profiles. Do not infer physical board inputs."""
    need(len(before) == len(raw) == ARG_SIZE, "recovery argument size")
    need(before[:0x28] == raw[:0x28] and not any(before[0x28:0x58]) and
         before[0x58:] == raw[0x58:] and
         list(struct.unpack_from("<6Q", raw, 0x28)) == layout["video"], "unexpected GOP changes")
    revision, version, pad, va, pa, size, top = struct.unpack_from("<HHI4Q", raw)
    address = int(layout["args_pa"], 16)
    need((revision, version, pad, va) == (2, 2, 0, VBASE) and
         (pa, size, top) == (int(layout["kernel_pa"], 16), layout["window"], int(layout["top_pa"], 16)) and
         not any(raw[0x58:0x60]) and struct.unpack_from("<IQQ", raw, 0x46c) == (0, 0, size),
         "recovery ABI fields")
    dt_va, length = struct.unpack_from("<QI", raw, 0x60)
    dt_pa = dt_va - va + pa
    need(dt_va == int(layout["adt_va"], 16) and dt_pa == int(layout["adt_pa"], 16) == address+memory.PAGE
         and 0 < length == len(tree) == layout["tree_bytes"] and length % 4 == 0
         and pa < address < dt_pa < dt_pa+length <= 0x110800000 < top <= pa+size-memory.BLOCK
         and address % memory.ALIGN == top % memory.ALIGN == 0, "recovery ADT placement")
    command = b"-noprogress vc-text=1 -v use_contiguous_hint=0 offline-apfs-load=1 rd=md0"
    if profile == "scaled24":
        command += b" timebase-hz=24000000"
    need(profile in RECOVERY and raw[0x6c:0x46c] == command.ljust(1024, b"\0"),
         "unexpected recovery command")
    check_registers(raw, address, regs, translated=True)


def recovery(work, chain, profile):
    name, digest = RECOVERY[profile]
    folder = chain/name
    report = json.loads(sealed(folder/"result.json", digest))
    def get(file):
        return sealed(folder/file, report["files"][file])
    layout = json.loads(get("layout.json"))
    regs = json.loads(get("arm_init_target.json"))
    raw, tree = get("boot_args.bin"), get("qemu.adt")
    recovery_contract(raw, get("boot_args.input"), layout, regs, tree, profile)
    need(report["adt_va_sha256"] == sha256(tree).hexdigest() and
         report["secure_dt_input_match"] is True and report["platform_args_match"] is True and
         report["timebase"] == profile and report["cntfrq_hz"] == 19_200_000 and
         int(report["_gDramSize"], 16) == 4*GIB and int(report["_gDramBase"], 16) == GIB,
         "saved SecureDT and DRAM observations")
    # Read only bytes already verified against the pinned capture digest.
    (work/"args.bin").write_bytes(raw)
    (work/"tree.adt").write_bytes(tree)
    text = subprocess.check_output([work/"reader", work/"args.bin", work/"tree.adt",
                                   "19200000", str(4*GIB), "--restore-apfs"], text=True, timeout=5)
    need(text.strip() == "XNU_SECURE_DT_HOST_PASS length=10404 timebase=19200000", "SecureDT replay")
    return raw, dict(guest_dram_bytes=4*GIB, window=layout["window"], arm_init_x0=regs["x0"],
                     args_pa=layout["args_pa"], adt_va=layout["adt_va"], adt_pa=layout["adt_pa"],
                     tree_bytes=len(tree), adt_sha256=sha256(tree).hexdigest())


def pages(work, controls):
    """Run the two selector sets. The synthetic rows exercise memSize alone."""
    host.page_probes(work)
    samples = dict(controls)
    for label, size in (("exactly_1GiB", GIB), ("1GiB_plus_one_block", GIB+memory.BLOCK),
                        ("4GiB", 4*GIB)):
        example = bytearray(ARG_SIZE)
        struct.pack_into("<Q", example, 0x18, size)
        samples["synthetic_"+label] = bytes(example)
    fields = ("granule_shift", "kernel_shift", "page_ratio", "user32_shift", "user64_shift",
              "loader_shift", "shared_region_shift")
    rows = {name: {"memSize": struct.unpack_from("<Q", raw, 0x18)[0]} for name, raw in samples.items()}
    for profile in ("m1", "iceland"):
        output = subprocess.check_output([work/profile], input=b"".join(samples.values()), timeout=5)
        for row, line in zip(rows.values(), output.splitlines(), strict=True):
            values = tuple(map(int, line.split()))
            shift = 14 if profile == "iceland" and row["memSize"] > GIB else 12
            user = 14 if profile == "iceland" else 12
            need(values == (12, shift, 1 << (shift-12), user, user, user, user), "page selector result")
            row[profile] = dict(zip(fields, values, strict=True))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain-root", type=Path, default=host.ROOT/"chain")
    parser.add_argument("--cold-only", action="store_true", help="omit the two APFS archive checks")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="opd-boot-") as temp:
        work = Path(temp).resolve()
        manifest = host.stage(work)
        cold_args, cold_result = cold(work, manifest)
        controls = {"diagnostic_input": cold_args}
        saved = {}
        if not opts.cold_only:
            for name in RECOVERY:
                controls[name], saved[name] = recovery(work, opts.chain_root, name)
        result = dict(scope="Host ABI, saved ArmVirt and isolated page expressions only",
                      abi_targets=[host.EDK2, host.DARWIN], boot_args_bytes=ARG_SIZE,
                      cold=cold_result, recovery=saved, iceland_comparison=host.ICELAND,
                      page_selectors=pages(work, controls), physical_handoff="HOLD")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
