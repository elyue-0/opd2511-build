"""Connect a static restoration graph to the two recorded ArmVirt failures."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import struct

from offline.apfs_fixture import inputs
from offline.root_contract import pid1, prelink
from offline.ram_layout import layout
from platform_lab import ram
from platform_lab.test_recovery_runtime import ORIGINALS
from chain import timebase
from .volume import check

CHAIN = Path(__file__).resolve().parents[1] / "chain"


def decoder_ids(record):
    data = bytes.fromhex(record["raw"])
    check(len(data) == 13*8 and sha256(data).hexdigest() == record["sha256"],
          "bad decompressor memory sample")
    return [index for index, value in enumerate(struct.unpack("<13Q", data)) if value]


def boot_command(profile, blob):
    base = b"-noprogress vc-text=1 -v\0"
    command = timebase.command(base, profile, plain=True, apfs=True, ram=True)
    check(len(blob) == 0x480 and blob[0x6c:0x46c] == command.ljust(1024, b"\0"),
          "unexpected boot command line")
    return command[:-1].decode("ascii")


def capture(root, profile, meta, methods):
    # Immutable report digests also bind the recorded command filenames. No
    # historic paths need to be rewritten when inspecting a relocated capture.
    name, digest, terminal = ORIGINALS[profile]
    folder = root / name
    raw_report = inputs.regular(folder / "result.json", 1 << 20)
    check(sha256(raw_report).hexdigest() == digest, "unrecognized recovery run")
    report = json.loads(raw_report)
    check(report["timebase"] == profile and report["kernel_sha256"] == prelink.COMPRESSED[0]
          and report["ram_fixture"]["sha256"] == meta["sha256"] and
          report["boot_demonstrated"] is False and report["physical_handoff"] == "HOLD",
          "capture scope")

    def raw(name):
        blob = inputs.regular(folder / name, 8 << 20)
        check(sha256(blob).hexdigest() == report["files"][name], "capture drift " + name)
        return blob

    adt = raw("qemu.adt")
    check(report["secure_dt_input_match"] is True and sha256(adt).hexdigest() == report["adt_va_sha256"],
          "captured ADT digest")
    lines = []
    for file in ("boot_args.input", "boot_args.bin"):
        args = raw(file)
        lines.append(boot_command(profile, args))
        p = layout.verify(args, adt, int(report["args_pa"], 16), meta["size"],
                          bootstrap=int(report["root_pa"], 16), window=layout.RESTORE_WINDOW)
        check(ram.manifest(p, "restore") == report["ram_fixture"], "RAMDisk span mismatch")
    follow = report["root_follow"]
    rows, stages = follow["samples"], follow["stages"]
    check(stages == json.loads(raw("root-stages.json"))["stages"] and
          follow["stop"] == stages[-1] == terminal == "_panic", "terminal stage")
    point = stages.index("md_mount_ret") + 1
    mount = raw("md_mount_ret-msgbuf.bin").decode("utf-8", "replace")
    with redirect_stdout(StringIO()):
        ram.verify_mount(report, stages[stages.index("_timer_intr")+1:point], mount)
        ram.verify_init(report, stages[point:], raw("_panic-msgbuf.bin").decode("utf-8", "replace"))
    check(f"best xid {meta['checkpoint_xid']} @" in mount and
          f"vol-uuid: {meta['volume_uuid'].upper()} block size: {meta['block_size']} "
          f"block count: {meta['block_count']}" in mount and
          f"Volume {meta['label']} role {hex(meta['role'])}" in mount, "different APFS volume")
    for stage in ("_timer_intr", "md_mount_ret", "init_fallback"):
        reads = json.loads(raw(stage + "-translations.json"))["reads"]
        ids = decoder_ids(reads["root.decompressors"])
        check(ids == rows[stage]["decmpfs"] and set(methods) <= set(ids),
              "required decompressor slot missing")
    symbols = json.loads(raw("symbols.json"))
    regs, snapshots = zip(*(pid1.snapshot(stage, raw, symbols) for stage in stages[-3:]))
    pid1.context(regs, rows["init_fallback"]["init"]["return_pc"], terminal, symbols["_panic"])
    interval = pid1.interval(snapshots, rows, True)
    return dict(report_sha256=digest, boot_args=lines[0], root_device="md0", volume="md0s1",
                root_mount_rc=rows["md_mount_ret"]["md"]["w0"],
                devfs_mount_rc=rows["init_devfs_ret"]["init"]["w0"],
                decmpfs_registered=ids, observed_memory_map=["RAMDisk"],
                amfi_rejections=interval["pid1_errors"], terminal=terminal, terminal_el=1,
                el0_observed=False)
