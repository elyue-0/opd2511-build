"""Replay a recorded QEMU Image4 stop. This verifies evidence, never a boot."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import struct
import subprocess

import advance as probe
from advance import adt, ramlog, check, digest, runner, PAGE, PA_MASK


class Saved:
    """Verify the captured descriptor chain on each page of each read."""
    cstr = probe.Walk.cstr

    def __init__(self, records, regs):
        self.items = records["reads"]
        root = regs["TTBR1_EL1"] & PA_MASK & -PAGE
        tcr = regs["TCR_EL1"]
        check(root == int(records["root"], 16) and
              (tcr >> 30 & 3, tcr >> 16 & 63, tcr >> 59 & 1) == (2, 25, 0), "TTBR1 format")
        descriptors = {}
        for key, item in self.items.items():
            data = bytes.fromhex(item["raw"])
            check(0 < len(data) <= 16384 and digest(data) == item["sha256"], "read drift "+key)
            va = int(item["pages"][0]["va"], 16)
            left = len(data)
            for part in item["pages"]:
                path = iter(part["path"])
                def fetch(addr):
                    pair = next(path, None)
                    check(pair, "incomplete descriptor path")
                    saved, desc = (int(s, 16) for s in pair)
                    check(saved == addr and descriptors.setdefault(addr, desc) == desc, "descriptor drift")
                    return desc
                count = min(left, PAGE - va % PAGE)
                pa = probe.translate(root, va, fetch)
                check(next(path, None) is None and va == int(part["va"], 16) and
                      pa == int(part["pa"], 16) and count == part["size"] > 0, "page drift "+key)
                left -= count
                va += count
            check(not left, "short record")

    def read(self, va, n, name):
        item = self.items[name]
        data = bytes.fromhex(item["raw"])
        check(int(item["pages"][0]["va"], 16) == va and len(data) == n, "wrong VA or size "+name)
        return data


def check_logs(folder, stage, logs, memory, symbols):
    check(logs["stage"] == stage and logs["physical_handoff"] == "HOLD" and
          not logs["boot_demonstrated"], "invalid log scope")
    raw = {}
    for name, field in logs["reads"].items():
        va = int(field["va"], 16)
        data = raw[name] = memory.read(va, field["size"], "log."+name)
        check(digest(data) == field["sha256"], "RAM log mismatch")
        if name in logs["state"]:
            check(va == symbols[name] and int.from_bytes(data, "little") == logs["state"][name], "scalar")
    if logs["kdebug"] == "EARLY_RECORDS":
        buf = raw["kd_early_buffer"]
        check(buf == (folder/(stage+"-kdebug.bin")).read_bytes() and
              logs["events"] == ramlog.decode_kd(buf, logs["state"]["_kd_early_index"]), "early records")
    if "msgbuf_tail" in logs:
        chunks = raw["ring1"] + raw.get("ring2", b"")
        check(chunks == (folder/(stage+"-msgbuf.bin")).read_bytes() and
              logs["msgbuf_tail"] == chunks.decode("utf-8", "replace"), "message ring")


def negative_controls(records, regs):
    """Two in-memory mutations must fail even if the outer file hash were updated."""
    for category in ("page", "address"):
        copy = deepcopy(records)
        page = copy["reads"]["varargs"]["pages"][0]
        if category == "page":
            page["pa"] = hex(int(page["pa"], 16) ^ PAGE)
        else:
            page["path"][0][0] = hex(int(page["path"][0][0], 16) ^ 8)
        try:
            Saved(copy, regs)
        except ValueError as exc:
            check(str(exc) == ("page drift varargs" if category == "page" else "descriptor drift"),
                  "unexpected rejection: "+str(exc))
        else:
            raise ValueError("false panic stack translation accepted")


def verify(folder, kernel, expected):
    def read(key):
        return json.loads((folder/(key+".json")).read_text())

    def snapshot(label):
        regs = {k: int(v, 16) for k, v in read(label).items()}
        hmp = (folder/(label+".txt")).read_text()
        for reg, src in (("pc", "PC"), ("x30", "X30"), ("sp", "SP"), ("x0", "X00")):
            check(regs[reg] == int(re.search(r"\b"+src+r"=([0-9a-fA-F]+)", hmp)[1], 16), "HMP "+reg)
        check(regs["SCTLR"] & 0x1005 == 0x1005, "MMU state")
        return regs

    report, late, meta = read("result"), read("advance"), read("audit")
    check(report["advance"] == late and not report["boot_demonstrated"] and
          report["physical_handoff"] == "HOLD" and not report["synthetic_fixture"], "wrong scope")
    check(late["status"] == "HOLD" and late["stop"] == "_panic" and "error" not in late and
          late["physical_handoff"] == "HOLD" and not late["boot_demonstrated"], "not a complete panic capture")
    names = {p.name for p in folder.iterdir() if p.is_file() and p.name != "result.json"}
    check(set(report["files"]) == names, "incomplete evidence list")
    for name in names:
        check(digest((folder/name).read_bytes()) == report["files"][name], "evidence drift "+name)
    data = kernel.read_bytes()
    check(digest(data) == expected == meta["sha256"] == report.get("kernel_sha256", report.get("sha256"))
          and runner.audit_kernel(kernel, require_standalone=True) == meta, "kernel drift")
    symbols = probe.load_symbols(data)
    check(read("symbols") == {k: hex(v) for k, v in symbols.items()}, "symbol drift")
    platform, layout = read("platform"), read("layout")
    opts = platform["options"]
    check(opts == probe.options(opts) and platform["machine"] == adt.MACHINE and
          digest((folder/"virt.dtb").read_bytes()) == platform["fdt_sha256"], "platform drift")
    if not report["uefi_used"]:
        check(report["status"] == "HOLD" and opts == probe.options(adt.OPTIONS) and
              read("command")[:len(opts)+3] == ["qemu-system-aarch64", "-machine", adt.MACHINE, *opts],
              "direct VM configuration")
    # Firmware-specific EBS and EFI evidence is checked separately by chain/verify_saved.py.
    pa, args, buf = adt.load_image(data, meta, None, False, False)
    base = int(meta["image_base"], 16)
    blob, tree = (folder/"boot_args.bin").read_bytes(), (folder/"qemu.adt").read_bytes()
    check(len(blob) == 0x480 and not any(blob[0x28:0x58]) and
          blob[0x6c:0x46c] == probe.CMDLINE.ljust(1024, b"\0") and
          struct.unpack_from("<QI", blob, 0x60) == (base+args+PAGE-pa, len(tree)), "boot arguments")
    check(digest(tree) == layout["adt_sha256"] == report["adt_va_sha256"] and
          digest(blob) == layout["boot_args_sha256"], "ADT or argument drift")
    host = subprocess.check_output([adt.OUT/"host/check", folder/"boot_args.bin", folder/"qemu.adt",
                                    str(layout["cntfrq"])], text=True)
    check(host == (folder/"host-check.txt").read_text(), "SecureDT")
    buf[args-pa:args-pa+len(blob)] = blob
    buf[args+PAGE-pa:args+PAGE-pa+len(tree)] = tree
    check(digest(buf) == report.get("payload_sha256", report.get("loaded_sha256")), "guest payload")
    if not report["uefi_used"]:
        b = {k: int(v, 16) for k, v in read("before_tcr").items()}
        tables = runner.validate_tables((folder/"bootstrap.bin").read_bytes(), b["x25"],
                                        pa+adt.LINK-base, b["x24"])
        check(all(report[k] == v for k, v in tables.items()), "bootstrap mapping")
        r = snapshot("c_target")
        check(r["pc"] == symbols["_arm_init"] and r["x0"] == base+args-pa and
              r["TCR_EL1"] == int(meta["boot_tcr"], 16), "arm_init")
        check(report["secure_dt_input_match"] and report["platform_args_match"] and
              report["c_stages"][-1] == "_arm_vm_init" and not report.get("log_errors"), "early C scope")
        for name in report["c_stages"]:
            check(snapshot(name.lstrip("_"))["pc"] == symbols[name], "C stop "+name)
        first = read("arm_vm_init-ramlog")
        kd = ramlog.decode_kd((folder/"arm_vm_init-kdebug.bin").read_bytes(), first["state"]["_kd_early_index"])
        check(kd == first["events"] and kd[0]["text"] == "kernel_startup_bootstrap", "early Kdebug")
    start = snapshot("arm_vm_init")
    ret = start["x30"]
    check(start["pc"] == symbols["_arm_vm_init"] and late["vm_return_verified"] and
          int(late["vm_init_return_pc"], 16) == ret and
          int(late["prior_ttbr1"], 16) == start["TTBR1_EL1"], "arm_vm_init call")
    stages = late["stages"]
    check(len(stages) == len(set(stages)) and stages[0] == "vm_return" and
          stages[-2:] == ["_trust_cache_runtime_init", "_panic"] and
          not {"_img4_interface_register", "_amfi_interface_register", "_bsd_init"}.intersection(stages),
          "unexpected stage sequence")
    required = ("_kernel_bootstrap", "_vm_mem_bootstrap", "_kernel_bootstrap_thread",
                "_PE_init_iokit", "_InitIOKit", "_ConfigureIOKit")
    check([n for n in stages if n in required] == list(required), "incomplete startup path")
    for stage in stages:
        regs = snapshot(stage)
        memory = Saved(read(stage+"-translations"), regs)
        pc = regs["pc"]
        check(pc == (ret if stage == "vm_return" else symbols[stage]) and
              memory.read(pc, 4, "pc") == buf[pc-base:pc-base+4], "PC "+stage)
        check(int.from_bytes(memory.read(symbols["_cpu_ttep"], 8, "_cpu_ttep"), "little") ==
              regs["TTBR1_EL1"] & PA_MASK & -PAGE, "cpu_ttep")
        logs = read(stage+"-ramlog")
        check(int(logs["pc"], 16) == pc, "wrong log PC")
        check_logs(folder, stage, logs, memory, symbols)
        if stage in ("vm_return", "_panic"):
            lr = ret if stage == "vm_return" else regs["x30"]
            raw = memory.read(lr-4, 4, "caller")
            check(raw == buf[lr-4-base:lr-base] and probe.decode_bl(lr, raw) ==
                  symbols["_arm_vm_init" if stage == "vm_return" else "_panic"], "BL mismatch")
        if stage == "vm_return":
            check(start["TTBR1_EL1"] != regs["TTBR1_EL1"] and logs["kdebug"] == "EARLY_RECORDS", "VM transition")
        if stage in ("_trust_cache_runtime_init", "_panic"):
            for key in ("_img4if", "_amfi"):
                check(memory.read(symbols[key], 8, key) == bytes(8) and
                      late["interfaces"][stage][key] == "0x0", "registration state")
        if stage == "_panic":
            negative_controls(read(stage+"-translations"), regs)
            panic = probe.panic_args(regs, memory)
            for label in ("format", "file"):
                item = memory.items[label]
                offset = int(item["pages"][0]["va"], 16)-base
                raw = bytes.fromhex(item["raw"])
                check(0 <= offset <= len(buf)-len(raw) and buf[offset:offset+len(raw)] == raw, "string drift")
            check(panic["format"] == "image4 interface not available @%s:%d" and
                  panic["file"] == "kern_trustcache.c" and
                  late["panic"] == dict(panic, caller=hex(lr-4), direct_bl=True) and
                  late["reason"] == panic["text"], "panic stack disagrees")
    print(folder.name, "QEMU evidence verified, HOLD:", late["reason"])
    return late


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--kernel", type=Path, required=True)
    cli.add_argument("--sha256", required=True)
    args = cli.parse_args()
    verify(args.folder, args.kernel, args.sha256)
