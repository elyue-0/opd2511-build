"""Cross-check the original recovery input and the observed PID 1 exec interval.

Run from build-ci with python3 -B -m offline.root_contract.pid1 --restore-component PATH
using the same, already pinned local component as offline.apfs_fixture.inputs.
Only archive hashes, documented manifest fields, guest kernel logs and EL1
registers are considered. No mounts, user-space reads or boot image changes.
A matching digest neither verifies personalization nor authorizes execution.
"""
import argparse
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "entry"),str(ROOT / "board"),str(ROOT)]
from audit import parse_adt
from offline.apfs_fixture import inputs
from offline.root_contract import prelink
from platform_lab import ram
from platform_lab.test_recovery_runtime import ORIGINALS, Overlay, originals

MANIFEST = "58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a"
ROLES = ("KernelCache","RestoreKernelCache","RestoreRamDisk","RestoreTrustCache")
ERROR = "check_signature[pid: 1]: error = 1"
UNREGISTERED = "tried to access a compressed file of unregistered type 4"
check = inputs.check


def identity(manifest):
    matches = [row for row in manifest["BuildIdentities"]
               if row["Info"]["DeviceClass"] == "k114cap" and
               row["Info"]["Variant"] == "Customer Erase Install (IPSW)" and
               row["Info"]["RestoreBehavior"] == "Erase" and
               int(row["ApChipID"],16) == 0x6050 and int(row["ApBoardID"],16) == 4]
    check(manifest["ProductBuildVersion"] == "26C5035r" and len(matches) == 1,
          "unexpected build or ambiguous recovery identity")
    entries = matches[0]["Manifest"]
    check(all(k in entries and len(entries[k]["Digest"]) == 48 for k in ROLES), "missing manifest role")
    names = {k:entries[k]["Info"]["Path"] for k in ROLES}
    check(names["RestoreRamDisk"] == "141-22079-021.dmg" and
          names["RestoreTrustCache"] == "Firmware/"+names["RestoreRamDisk"]+".trustcache" and
          entries["RestoreTrustCache"]["Info"]["Personalize"] is True, "recovery companion mismatch")
    check(names["KernelCache"] == names["RestoreKernelCache"] and
          entries["KernelCache"]["Digest"] != entries["RestoreKernelCache"]["Digest"],
          "expected two distinct kernel manifest roles")
    return entries


def digest_member(path, size, *, ramdisk=False):
    """Stream inert bytes from a local regular archive member, never a device."""
    anchor = os.open(path,os.O_PATH | os.O_NOFOLLOW)
    try:
        info = os.fstat(anchor)
        check(stat.S_ISREG(info.st_mode) and info.st_size == size, "archive member size or type")
        whole, member, payload = hashlib.sha256(), hashlib.sha384(), hashlib.sha256()
        with open(f"/proc/self/fd/{anchor}","rb") as f:
            check(os.path.samestat(info,os.fstat(f.fileno())), "archive descriptor drift")
            if ramdisk:
                # Exactly the existing plain IM4P fixture, with the original 27-byte prefix.
                header = f.read(27)
                whole.update(header)
                member.update(header)
            for block in iter(lambda:f.read(1<<20),b""):
                whole.update(block)
                member.update(block)
                payload.update(block)
            check(f.tell() == size, "archive member changed")
        if ramdisk:
            check(whole.hexdigest() == inputs.COMPONENT and payload.hexdigest() == ram.RESTORE,
                  "recovery component or md payload drift")
        return member.digest()
    finally:
        os.close(anchor)


def inventory(component):
    raw = inputs.regular(inputs.APPLE/"BuildManifest.plist",48<<20)
    check(hashlib.sha256(raw).hexdigest() == MANIFEST, "manifest drift")
    roles = identity(plistlib.loads(raw))
    disk = digest_member(component,inputs.SIZES["restore"]+27,ramdisk=True)
    kernel = digest_member(inputs.APPLE/"kernel.im4p",32709948)
    check(roles["RestoreRamDisk"]["Digest"] == disk, "restore disk identity")
    check(roles["KernelCache"]["Digest"] == kernel and roles["RestoreKernelCache"]["Digest"] != kernel,
          "unreviewed source kernel member")
    companion = roles["RestoreTrustCache"]["Info"]["Path"]
    return dict(build="26C5035r",manifest_role="Customer Erase Install (IPSW)",
                disk_matches_restore_member=True,md_payload_sha256=ram.RESTORE,
                source_member_matches="KernelCache",source_member_matches_restore_kernel=False,
                restore_companion=companion,personalization_declared=True,
                named_companion_in_local_stock_tree=(inputs.APPLE/companion).is_file(),
                companion_contents_checked=False)


def appended(a,b):
    """Return only new bytes between two overlapping, unwrapped 16 KiB tails."""
    start,old = a
    end,new = b
    n = end-start
    check(len(old) == len(new) == 16384 and 0 < n < len(new) and old[n:] == new[:-n],
          "message tails do not continuously overlap")
    return new[-n:].decode("ascii")


def interval(snapshots,rows,compressed):
    attempt = appended(snapshots[0],snapshots[1])
    outcome = appended(snapshots[1],snapshots[2])
    check(re.fullmatch(r"\[ *[0-9]+\.[0-9]+\]: load_init_program: attempting to load /sbin/launchd\n",
                       attempt), "unexpected lookup interval")
    check("load_init_program:" not in outcome, "another exec lookup")
    if compressed:
        check(UNREGISTERED not in outcome and outcome.count(ERROR) == 2, "fresh PID 1 failures missing")
        with redirect_stdout(StringIO()):
            ram.verify_rejection(rows,attempt+outcome)
    else:
        check(outcome.count(UNREGISTERED) == 2 and "decmpfs_read_compressed: <private>: err 45" in outcome
              and ERROR not in outcome, "unexpected type 4 control")
    return dict(attempt_bytes=len(attempt),outcome_bytes=len(outcome),pid1_errors=outcome.count(ERROR),
                unregistered_type4_errors=outcome.count(UNREGISTERED))


def context(regs,ret,terminal,panic_pc):
    check(len(regs) == 3 and all(int(r["cpsr"],16)&31 in (4,5) for r in regs),
          "kernel snapshots required")
    check(len({r["TTBR0_EL1"] for r in regs}) == 1 and int(regs[0]["TTBR0_EL1"],16)>>48 == 1,
          "BSD address space drift")
    first,call,last = regs
    check(int(first["x0"],16) == 2 and call["sp"] == first["sp"] and call["x30"] == ret,
          "first return or fallback entry")
    if terminal == "_panic":
        check(last["pc"] == panic_pc and last["pc"] != ret, "unexpected panic PC")
    else:
        check(terminal == "init_fallback_ret" and last["pc"] == ret and last["sp"] == call["sp"] and
              int(last["x0"],16) == 45, "unconfirmed ENOTSUP return")


def snapshot(stage,raw,symbols):
    regs = json.loads(raw(stage+".json"))
    info = json.loads(raw(stage+"-ramlog.json"))
    chunks = json.loads(raw(stage+"-translations.json"))["reads"]
    data = raw(stage+"-msgbuf.bin")
    header = bytes.fromhex(chunks["log.msgbuf"]["raw"])
    magic,size,writer,reader,ptr = struct.unpack("<iiiiQ",header)
    check(info["stage"] == stage and info["pc"] == regs["pc"] and magic == 0x063061 and
          size == info["msgbuf_size"] == 131072 and 0 == reader == info["read_cursor"] and
          len(data) == 16384 <= writer == info["write_cursor"] < size and ptr == int(symbols["_smsg_bufc"],16),
          "inconsistent message cursor")
    for key,blob,va in (("msgbuf",header,int(symbols["_msgbuf"],16)),("ring1",data,ptr+writer-len(data))):
        ref = chunks["log."+key]
        check(ref["sha256"] == info["reads"][key]["sha256"] == hashlib.sha256(blob).hexdigest() and
              bytes.fromhex(ref["raw"]) == blob and int(info["reads"][key]["va"],16) == va,
              "message bytes or pointer drift")
    check(info["msgbuf_tail"] == data.decode("utf-8","replace"), "rendered log drift")
    if stage == "init_fallback":
        path = chunks["init.path"]
        check(bytes.fromhex(path["raw"]) == b"/sbin/launchd\0" and path["pages"][0]["va"] == regs["x2"],
              "fallback path")
    return regs,(writer,data)


def trace(profile):
    name,digest,last = ORIGINALS[profile]
    folder = ROOT/"chain"/name
    obs = Overlay(originals(folder,digest,last),last)
    report = obs.report
    with redirect_stdout(StringIO()):
        obs.verify(folder,report["esp"])

    def raw(name):
        blob = inputs.regular(folder/name,8<<20)
        check(hashlib.sha256(blob).hexdigest() == report["files"][name], "capture drift "+name)
        return blob

    compressed = profile != "enotsup"
    expected = prelink.COMPRESSED[0] if compressed else prelink.DEVICES[-1]
    check(report["kernel_sha256"] == expected and report["cntfrq_hz"] == 19200000 and
          report["timebase"] == ("native19" if not compressed else profile) and
          report["ram_fixture"]["sha256"] == ram.RESTORE, "wrong kernel or recovery profile")
    tree = raw("qemu.adt")
    check(report["secure_dt_input_match"] and report["adt_va_sha256"] == hashlib.sha256(tree).hexdigest(),
          "unconfirmed live ADT")
    mapping = parse_adt(tree)["/chosen/memory-map"]
    disk = report["ram_fixture"]
    check(mapping == {"RAMDisk":struct.pack("<QQ",int(disk["pa"],16),disk["size"])},
          "unreviewed memory-map members")
    stages = ["init_path_ret","init_fallback",last]
    check(obs.stages[-3:] == stages, "unexpected exec stages")
    symbols = json.loads(raw("symbols.json"))
    regs,snapshots = zip(*(snapshot(s,raw,symbols) for s in stages))
    context(regs,obs.rows["init_fallback"]["init"]["return_pc"],last,symbols["_panic"])
    return interval(snapshots,obs.rows,compressed) | dict(
        profile=report["timebase"],kernel_sha256=expected,observed_memory_map=list(mapping),
        terminal=last,terminal_el=1,el0_observed=False,exec_success_observed=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--restore-component",type=Path,required=True)
    args = cli.parse_args()
    try:
        report = dict(archive=inventory(args.restore_component),physical_handoff="HOLD",
                      boot_demonstrated=False,scope="saved ArmVirt PID 1 intervals and source component identity only",
                      runs={key:trace(key) for key in ("enotsup","native19","scaled24")})
    except (OSError,ValueError,KeyError,TypeError,IndexError,struct.error) as exc:
        cli.error(str(exc))
    print(json.dumps(report,indent=2))


if __name__ == "__main__":
    main()
