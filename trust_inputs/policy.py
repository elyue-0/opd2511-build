"""Defensive audit of frozen M1 products. Exit 2 means known user-space HOLD.

No execution, patch application, policy changes or activation instructions.
Unknown inputs fail separately. This is not a general policy verifier.
"""
import argparse
from ast import literal_eval
from hashlib import sha1, sha256
import json
from pathlib import Path
import re
import struct
import sys

from .materials import check, read, KERNEL as STOCK
from .runtime import capture, pid1
from board_entry_memory import pe_audit
from offline.root_contract import linked_devices as linked, prelink

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"offline"))
from stack_abi import KERNEL, Mach, named

LAB = ROOT.parent/"m1-work"
UNI = ROOT.parent/"b33-xnu-work/b33-49gdmrso/UniXNU"
PINS = json.loads(Path(__file__).with_name("policy_pins.json").read_bytes())
RUN = "kernel/52076903323/"
ENTRY = "entry-integration/run-v8lmcOmz/"
GUEST = "root-prelink/apfs-w08yv6tg/"
BOARD = "89ada3888649b63bfce6ef493c4eeaf62f0804cf188ba894dc88d0842aa1687c"
VIRTUAL = "5304753d3ae418707450585dfa8e53267f2358b1eb82560d1d7ffd6646042c9d"
DIAGNOSTIC = "08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51"
APPLIED = (15, 51, 52, 53, 57, 98, 136, 151, 152, 153, 167, 172)
COMMANDS = {
    "native19": "462547173798355b8fdc6812d3d0814a8ecc9fca90ed1bd19b1309ad1d200fb9",
    "scaled24": "46fe51f182c714e6201dbcc8f6ac1b1057fb51053b60184abf5a65ee23dfc8d1",
}
GLOBALS = ("_cs_system_enforcement_enable", "_cs_process_enforcement_enable", "_cs_library_val_enable")
GRANT = "__ZL20native_sandbox_grantP9IOService"
CODE = {"_priv_check_cred", "_mac_priv_check", GRANT, "_mac_proc_check_launch_constraints",
        "_PE_parse_boot_argn", "_cs_text_fixup_init", "_cs_text_fixup_page", "_cs_text_fixup_hash",
        "_cs_text_fixup_signed_copy", "_mac_vnode_check_signature", "_ubc_cs_blob_add",
        "_cs_native4k_prepare_measured", "_cs_process_enforcement", "_cs_require_lv"}
TABLES = {"_exec_extract_strings.kCompatRules", "___mac_syscall.kAmfiRules",
          "_cs_timebase_fixup_match_at.patched"}


def pinned(folder, category):
    return {name: read(folder/name, 4 << 20, digest) for name, digest in PINS[category].items()}


def sources(build, lab, uni):
    repo = pinned(build, "build")
    records = pinned(lab, "records")
    tree = lab/"check-devices/xnu"
    source = pinned(tree, "source")
    lock = json.loads(repo["b35/locks.json"])
    patches = lock["patches"]
    check([p["index"] for p in patches] == list(range(1, 186)), "patch ordering")
    check(records["check-devices/patch-list.txt"].decode().splitlines() ==
          [f"{p['index']} {p['role']}:{p['path']} {p['sha']}" for p in patches], "patch plan")
    check(records["check-devices/patch-apply.log"].decode().splitlines() ==
          [f"{p['index']} {Path(p['path']).name} {flags}"
           for p in patches for flags in ("['--check']", "[]")], "patch application log")
    log = records["check-devices.log"].decode()
    reversed_files = {int(n): literal_eval(files) for n, files in
                      re.findall(r"^M1_REVERSE (\d+) \S+ (.+)$", log, re.M)}
    check(len(reversed_files) == 11 and not set(APPLIED).intersection(reversed_files)
          and reversed_files[118] == ["bsd/kern/kern_exit.c"] and 156 in reversed_files,
          "unexpected M1 reversal")
    check(records["check-devices/derived.json"] == repo["m1/derived.json"], "local differential")
    derived = json.loads(repo["m1/derived.json"])
    result = json.loads(records[RUN+"result.json"])
    check(sha256(json.dumps(derived, sort_keys=True, separators=(",", ":")).encode()).hexdigest() ==
          result["derived"] == linked.DERIVED and result["revision"] == prelink.DEVICES[2] and
          result["status"] == "PASS" and result["physical_handoff"] == "HOLD", "CI source differential")
    for name, digest in derived["source_changes"].items():
        source[name] = read(tree/name, 4 << 20, digest)
    cfg = result["config"]
    check(all(cfg["XNU_"+key] == "0" for key in (
        "OWNER_DATA_MOUNT", "OWNER_ROOT_TRUST", "NATIVE_ADRENO", "NATIVE_UFS")) and
        cfg["UNIXNU_XNU_TARGET"] == "macosx", "M1 build controls")
    selected = {}
    for idx in (*APPLIED, 118, 156):
        row = patches[idx-1]
        check(row["role"] == "unixnu" and 0 < row["size"] < 1 << 20, "unexpected patch")
        data = pid1.inputs.regular(uni/row["path"], row["size"])
        check(len(data) == row["size"] and sha1(b"blob %d\0" % len(data)+data).hexdigest() == row["sha"],
              f"patch {idx} drift")
        selected[idx] = data
    owner_gate = b"#if defined(XNU_OWNER_DATA_MOUNT) && XNU_OWNER_DATA_MOUNT && defined(XNU_TARGET_OS_OSX)"
    owner_path = source["bsd/kern/kern_exec.c"]
    check(owner_path.count(owner_gate) == 1 and
          owner_path.split(owner_gate)[1].count(b"native_owner_macos_materialize_library_apple(") == 2,
          "owner-only function drift")
    audit = linked.configuration(lab/"doconf-gcmexvSY/new", linked.AFTER)
    machine = (lab/"doconf-gcmexvSY/new/bsd/config.DEVELOPMENT_ARM64").read_bytes()
    for token in (b"config_enforce_signed_code", b"config_library_validation"):
        check(token in source["config/MASTER.arm64.iPhoneOS"] and
              token not in source["config/MASTER.arm64.MacOSX"] and
              token not in source["config/MASTER.arm64.bcm2837"], "machine profile change")
    check(b"CONFIG_ENFORCE_SIGNED_CODE" not in machine and
          b"CONFIG_ENFORCE_LIBRARY_VALIDATION" not in machine, "generated options change")
    for s in (b"/sbin/launchd", b"/usr/lib/dyld", b"com.apple.xpc.launchd", b"com.apple.darwin.ignition"):
        check(s not in selected[167], "review early process overlap")
    details = dict(b35_patches=len(patches), reviewed_patches=sorted(selected), reversal_records=len(reversed_files),
                   reversed_118_files=reversed_files[118], reversed_156_files=reversed_files[156],
                   changed_files_checked=len(derived["source_changes"]), source_pins=len(source),
                   ci_revision=result["revision"], derived_sha256=linked.DERIVED, doconf=audit,
                   macos_global_policy_declarations_match=True, owner_data_mount_enabled=False,
                   native_adreno_enabled=False, patch_167_mentions_launchd_or_dyld=False,
                   all_runtime_protections_verified=False)
    return details, result["links"], records, selected


def markers(selected):
    # Validate the union of fixed labels without emitting any option, argument or rule text.
    names = {raw for idx in (53, 57, 136) for line in selected[idx].splitlines() if line.startswith(b"+")
             for raw in re.findall(rb'"([A-Za-z0-9_-]{5,})"', line)}
    check(len(names) == 11, "policy marker inventory")
    return names


def calls(data, start, target):
    total = 0
    for idx, (op,) in enumerate(struct.iter_unpack("<I", data)):
        if op >> 26 == 0x25:
            displacement = ((op & 0x3ffffff) ^ 0x2000000) - 0x2000000
            total += start+4*idx+4*displacement == target
    return total


def image(path, size, digest, labels, fileset=False):
    data = read(path, size, digest)
    check(len(data) == size, "image extent")
    m = Mach(data, Mach(data, 0, 12).files[KERNEL][1] if fileset else 0, 2)
    syms = named(m, CODE | TABLES | set(GLOBALS))
    text, _, off, n = m.segments["__TEXT_EXEC"]
    check(n % 4 == 0 and all(text <= syms[k] < text+n and syms[k] % 4 == 0 for k in CODE),
          "text boundaries")
    segment = memoryview(data)[off:off+n]

    def code(name, length):
        a = syms[name] - text
        check(0 <= a <= n-length, "code extent")
        return segment[a:a+length]

    first, _, offset, extent = m.segments["__DATA_CONST"]
    check(all(first <= syms[k] <= first+extent-4 and syms[k] % 4 == 0 for k in GLOBALS), "flag bounds")
    defaults = [struct.unpack_from("<I", data, offset+syms[k]-first)[0] for k in GLOBALS]
    check(defaults == [1, 0, 0], "policy default change")
    # Hash of the reviewed work-interval exception prefix, without publishing instruction bytes.
    fingerprint = sha256(code("_priv_check_cred", 20)).hexdigest()
    check(fingerprint == "c79fe89a30907a394d16a7ca70509d29d833c0242582d658b854779e8bec63d1",
          "work-interval exception change")
    check(calls(code("_priv_check_cred", 96), syms["_priv_check_cred"], syms["_mac_priv_check"]) == 1,
          "MACF privilege call change")
    check(calls(code("_mac_proc_check_launch_constraints", 256),
                syms["_mac_proc_check_launch_constraints"], syms["_PE_parse_boot_argn"]) == 1,
          "launch hook change")
    grant = calls(segment, text, syms[GRANT])
    check(grant == 4, "IOKit grant call count change")
    strings = [m.sections[sec] for sec in (("__TEXT", "__cstring"), ("__KLDDATA", "__const"))]
    check(all(sum(data.count(label+b"\0", a, a+n) for a, n in strings) == 1 for label in labels),
          "policy marker drift")
    check(b"_native_owner_macos_materialize_library_apple\0" not in data, "owner mount symbol present")
    return dict(sha256=digest, bytes=size, kernel_uuid=str(m.uuid), initial_values=dict(zip(GLOBALS, defaults)),
                work_interval_exception_prefix_sha256=fingerprint, iokit_grant_direct_calls=grant,
                launch_option_lookup_linked=True, signed_text_compatibility_linked=True,
                compatibility_rule_tables_linked=True, runtime_flags_sampled=False)


def guest(chain, profile, labels):
    saved = capture(chain, profile)
    folder = chain/pid1.ORIGINALS[profile][0]
    report = json.loads(read(folder/"result.json", 1 << 20, saved["result_sha256"]))
    for name in ("boot_args.input", "boot_args.bin", "qemu.adt"):
        data = read(folder/name, 1 << 20, report["files"][name])
        if name != "qemu.adt":
            check(len(data) == 0x480 and sha256(data[0x6c:0x46c]).hexdigest() == COMMANDS[profile],
                  "unreviewed command line")
        check(not any(label in data for label in labels), "unexpected sensitive option")
    check(saved["pid1_errors"] == 2 and saved["terminal_el"] == 1, "AMFI evidence changed")
    return dict(capture=saved["result_sha256"], command_field_sha256=COMMANDS[profile],
                reviewed_optional_launch_and_text_markers_seen=False,
                pid1_signature_errors=saved["pid1_errors"], terminal=saved["terminal"])


def entry(lab, records, diagnostic):
    meta = json.loads(records[ENTRY+"input.json"])
    historical = json.loads(records[ENTRY+"vm-uiat_8u1/result.json"])
    check(meta["kernel_sha256"] == historical["kernel"] == DIAGNOSTIC and
          historical["images"] == {"Board": BOARD, "Qemu": VIRTUAL} and
          historical["physical_handoff"] == "HOLD" and historical["status"] == "ARMVIRT_EFI_XNU_COLD_PARK"
          and historical["control"] == "Board image rejected ArmVirt CPU" and
          (meta["ids"]["board"], meta["log_ids"]["board"]) == (0xd9f319bc, 0xb9f319bc),
          "diagnostic capture")
    folder = lab/ENTRY/"workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64"
    ref = pe_audit.reference(diagnostic, DIAGNOSTIC)
    for name, digest in historical["images"].items():
        data = read(folder/(name+"EntryLogger.efi"), 27 << 20, digest)
        report = pe_audit.audit_image(data, ref, pe_sha256=digest, require_log=True)
        check(report["reconstructed_sha256"] == DIAGNOSTIC and
              (name != "Board" or report["pe_bytes"] == 26262016), "embedded logger drift")
    return dict(board_sha256=BOARD, armvirt_sha256=VIRTUAL, logger_sha256=DIAGNOSTIC,
                historical_armvirt_stop="before arm_init", pad_execution_evidenced=False,
                historical_board_control="rejected ArmVirt CPU", user_space_policy_exercised=False)


def review(build=ROOT, lab=LAB, uni=UNI, chain=ROOT/"chain"):
    source, links, records, selected = sources(build, lab, uni)
    labels = markers(selected)
    summary = json.loads(records[GUEST+"summary.json"])
    check(summary["stock_sha256"] == STOCK and summary["revision"] == prelink.DEVICES[2] and
          summary["native_sha256"] == prelink.DEVICES[1] and
          (summary["candidate_sha256"], summary["candidate_bytes"]) == prelink.COMPRESSED,
          "recovery input roles")
    output = {}
    for name in ("standalone", "collection", "noctf"):
        key = "collection" if name == "noctf" else name
        product = links[key][prelink.NATIVE if name == "noctf" else linked.NATIVE]
        path = lab/GUEST/prelink.NATIVE if name == "noctf" else lab/RUN/("mach.opd2511."+name)
        output[name] = image(path, product["bytes"], product["sha256"], labels)
    diagnostic = lab/"kernel/52109868284/mach.opd2511.entrylog"
    output["entrylog"] = image(diagnostic, 26238800, DIAGNOSTIC, labels)
    output["recovery_fileset"] = image(lab/GUEST/"kernel.macho", prelink.COMPRESSED[1],
                                        prelink.COMPRESSED[0], labels, fileset=True)
    check(len({output[name]["kernel_uuid"] for name in ("collection", "noctf", "recovery_fileset")}) == 1,
          "native XNU UUID mismatch")
    original = read(lab/"stock/ipsw/26C5035r/kernelcache.decompressed", 124518400, STOCK)
    stock = Mach(original, Mach(original, 0, 12).files[KERNEL][1], 2)
    check(str(stock.uuid) != output["recovery_fileset"]["kernel_uuid"], "unexpected Apple XNU identity")
    del stock, original
    return dict(status="HISTORICAL_M1_USERSPACE_HOLD", source=source, products=output,
                stock_input_sha256=STOCK, stock_kernel_was_running_guest=False,
                diagnostic=entry(lab, records, diagnostic),
                recovery={key: guest(chain, key, labels) for key in COMMANDS},
                review_required=[15, 51, 52, 53, 57, 118, 136, 151, 152, 153, 167],
                user_space_policy_qualified=False, boot_demonstrated=False, physical_handoff="HOLD")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--build", type=Path, default=ROOT)
    cli.add_argument("--lab", type=Path, default=LAB)
    cli.add_argument("--uni", type=Path, default=UNI)
    cli.add_argument("--chain", type=Path, default=ROOT/"chain")
    print(json.dumps(review(**vars(cli.parse_args())), sort_keys=True, indent=2))
    return 2  # Known policy exceptions. No approval path exists in a historical audit.


if __name__ == "__main__":
    sys.exit(main())
