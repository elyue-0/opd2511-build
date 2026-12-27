"""Decode the two frozen PID 1 stops with their original HMP registers.

python3 -B -m pid1_trace.historical [--chain PATH] [--kernel PATH]
No VM, device access, unpinned images, or writes. The branch audit is static.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from . import reason
from .exec_context import FRAMES
from .reason import require
from offline.root_contract import pid1, prelink

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_KERNEL = ROOT.parent / "m1-work/root-prelink/apfs-w08yv6tg/kernel.macho"
sys.path.insert(0, str(ROOT / "offline"))
from stack_abi import KERNEL, LINK, Mach, named, replay_read

# Caller, instruction offset, target, in the XNU member of the pinned fileset.
# The image activator dispatch is indirect. No edge across that gap is asserted.
CALLS = (
    ("_load_init_program", 0x1a0, "_load_init_program_at_path"),
    ("_load_init_program_at_path", 0x124, "___mac_execve"),
    ("___mac_execve", 0x17c, "_exec_activate_image"),
    ("_exec_mach_imgact", 0x314, "_load_machfile"),
    ("_load_machfile", 0x3e4, "_parse_machfile"),
    ("_parse_machfile", 0x8f0, "_load_code_signature"),
    ("_load_code_signature", 0x394, "_ubc_cs_blob_add"),
    ("_ubc_cs_blob_add", 0x124, "_mac_vnode_check_signature"),
    ("_mac_vnode_check_signature", 0x19c, "_os_reason_create"),
    ("_parse_machfile", 0xf80, "_load_dylinker"),
    ("_load_dylinker", 0x3ec, "_parse_machfile"),
    ("_exec_mach_imgact", 0x7d0, "_exec_handle_sugid"),
    ("_exec_handle_sugid", 0x154, "_kauth_proc_label_update_execve"),
    ("___mac_execve", 0x3c0, "_process_signature"),
    ("_process_signature", 0xc0, "_os_reason_create"),
    ("_process_signature", 0x1e0, "_psignal_with_reason"),
    ("_psignal_with_reason", 0x18, "_psignal_internal"),
    ("_psignal_internal", 0x8f8, "_psignal_internal.cold.4"),
    ("_psignal_internal.cold.4", 0x8c, "_panic"),
)
STACK = ("_psignal_internal.cold.4", "_psignal_internal", "_process_signature",
         "___mac_execve", "_load_init_program_at_path")


def sealed(path, digest, size=8 << 20):
    raw = pid1.inputs.regular(path, size)
    require(sha256(raw).hexdigest() == digest, "input drift " + path.name)
    return raw


def image(path):
    data = sealed(path, *prelink.COMPRESSED)
    collection = Mach(data, 0, 12)
    kernel = Mach(data, collection.files[KERNEL][1], 2)
    symbols = named(kernel, {name for a, _, b in CALLS for name in (a, b)})
    text, size, offset, extent = kernel.segments["__TEXT_EXEC"]
    require(text == LINK + offset and size == extent and
            all(text <= pc < text + size for pc in symbols.values()), "kernel text bounds")

    def code(pc):
        require(text <= pc <= text + size - 4 and pc % 4 == 0, "instruction outside text")
        return struct.unpack_from("<I", data, pc - LINK)[0]

    branches = []
    for caller, delta, callee in CALLS:
        pc = symbols[caller] + delta
        op = code(pc)
        tail = caller == "_psignal_with_reason"
        displacement = ((op & 0x3ffffff) ^ 0x2000000) - 0x2000000
        require(op >> 26 == (5 if tail else 0x25) and pc + 4 * displacement == symbols[callee],
                "branch drift " + caller)
        branches.append(dict(caller=caller, site=hex(pc), callee=callee, tail=tail))
    require(symbols["_panic"] == reason.PANIC and
            symbols[STACK[0]] + CALLS[-1][1] + 4 == reason.RETURN, "panic symbol")
    for function, frame in zip(STACK, FRAMES, strict=True):
        # PACIBSP, SUB SP, SP, #frame
        pc = symbols[function]
        require(code(pc) == 0xd503237f and code(pc + 4) == 0xd10003ff | (frame << 10),
                "prologue drift " + function)
    # The exact LDR/STR pairs tie the kernel read offsets to this build.
    sites = {
        "_process_signature": {0x3c: 0xb9404839, 0x9c: 0xb942de9a, 0xa0: 0x3400061a,
                               0xb8: 0x52800120, 0xbc: 0x52800101, 0x160: 0xf9419695},
        "_exec_handle_sugid": {0x174: 0xb902de88},
        "_mac_vnode_check_signature": {0x1a8: 0xf9019680},
    }
    for key, offsets in sites.items():
        require(all(code(symbols[key] + off) == op for off, op in offsets.items()), "field ABI " + key)
    end = reason.RETURN - LINK
    fmt = reason.FORMAT - LINK
    reason.verify_code(data[end-reason.CALLSITE_BYTES:end], data[fmt:fmt+len(reason.FMT)])
    for va, string in ((reason.EMPTY, b"\0"), (reason.NONE, b"none\0"),
                       (reason.CS_KILLED, b"(CS_KILLED)\0")):
        require(data[va-LINK:va-LINK+len(string)] == string, "selector literal")
    return data, symbols, branches


def profile(chain, key, data, symbols):
    name, digest, terminal = pid1.ORIGINALS[key]
    folder = chain / name
    report = json.loads(sealed(folder / "result.json", digest))

    def raw(filename):
        return sealed(folder / filename, report["files"][filename])

    follow = report["root_follow"]
    rows = follow["samples"]
    stages = ["init_path_ret", "init_fallback", terminal]
    require(report["kernel_sha256"] == prelink.COMPRESSED[0] and report["timebase"] == key and
            report["ram_fixture"]["sha256"] == pid1.ram.RESTORE and
            report["guest_ram_bytes"] == 4 << 30 and report["physical_handoff"] == "HOLD" and
            report["boot_demonstrated"] is False and follow["stop"] == terminal == "_panic" and
            follow["stages"][-3:] == stages and follow["root_mounted"] is True, "archive scope")
    symbol_text = json.loads(raw("symbols.json"))
    require(int(symbol_text["_panic"], 16) == symbols["_panic"], "saved panic symbol")
    snapshots, tails = zip(*(pid1.snapshot(stage, raw, symbol_text) for stage in stages))
    pid1.context(snapshots, rows["init_fallback"]["init"]["return_pc"], terminal, symbol_text["_panic"])
    summary = pid1.interval(tails, rows, True)
    outcome = pid1.appended(tails[1], tails[2])
    macf = "validation of code signature failed through MACF policy: 1"
    require(outcome.count(macf) == 2, "expected two MACF failures")
    for part in outcome.split(pid1.ERROR)[:2]:
        require(part.count(macf) == 1, "MACF order")
    require(b"no external trust caches found (segment length is zero)" in tails[1][1],
            "prior trust cache diagnostic")
    regs = {k: int(v, 16) for k, v in snapshots[2].items()}
    delta = int(snapshots[1]["sp"], 16) - regs["sp"]
    require(delta == sum(FRAMES) and
            int(snapshots[1]["pc"], 16) == symbols["_load_init_program_at_path"] and
            int(snapshots[1]["x30"], 16) == symbols["_load_init_program"] + 0x1a4, "fallback stack")

    translations = json.loads(raw("_panic-translations.json"))
    require(int(translations["root"], 16) == regs["TTBR1_EL1"] and
            not any(k.startswith("pid1.") for k in translations["reads"]), "old read set")
    descriptors = {}
    for field, va in (("pc", regs["pc"]), ("caller", regs["x30"] - 4)):
        actual = replay_read(translations, field, va, 4, descriptors, 0x140000000)
        require(actual == struct.unpack_from("<I", data, va-LINK)[0], "live " + field)
    fmt = translations["reads"]["format"]
    require(int(fmt["pages"][0]["va"], 16) == reason.FORMAT and
            bytes.fromhex(fmt["raw"]) == data[reason.FORMAT-LINK:reason.FORMAT-LINK+1024],
            "live panic format")
    hmp = raw("_panic.txt").decode("ascii")
    decoded = reason.from_hmp(hmp, regs, symbols)
    require((decoded["namespace"], decoded["code"]) == (9, 8) and
            not decoded["cs_killed_marker"] and not decoded["description_present"],
            "historical reason drift")
    return dict(profile=key, result_sha256=digest, terminal=terminal, pc=hex(regs["pc"]),
                caller=hex(regs["x30"]-4), el=1, fallback_to_panic_stack_bytes=delta,
                reason=decoded, macf_errno=1, mach_loader_result=4, **summary,
                stack_arguments_read=False, os_reason_read=False, exec_success_observed=False)


def run(chain, kernel):
    data, symbols, branches = image(kernel)
    return dict(scope="Frozen ArmVirt PID 1 HMP and EL1 logs. Static branches are not a dynamic stack trace.",
                physical_handoff="HOLD", boot_demonstrated=False, kernel_sha256=prelink.COMPRESSED[0],
                static_branches=branches,
                traces=[profile(chain, key, data, symbols) for key in ("native19", "scaled24")])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--chain", type=Path, default=ROOT / "chain")
    cli.add_argument("--kernel", type=Path, default=DEFAULT_KERNEL)
    args = cli.parse_args()
    try:
        print(json.dumps(run(args.chain, args.kernel), indent=2))
    except (ValueError, OSError, KeyError, TypeError, IndexError, struct.error) as exc:
        cli.error(str(exc))
