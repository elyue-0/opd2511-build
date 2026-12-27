"""Exercise recovery observation checks using pinned JSON and RAM log text.

Run python3 -B platform_lab/test_recovery_runtime.py from build-ci.
The unmodified ESP manifest is a comparison value from the pinned report.
This test never reconstructs it, opens media or starts a VM. Use the full
saved-chain verifier separately for binary and page-table provenance.
"""
import argparse
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "entry"), str(ROOT)]
from entry import check
from platform_lab import irq, ram


ORIGINALS = {
    "mount": ("test-curwphrp", "3132bd47290c3b7c4da232417860118c3a52c06a1d9601fdfbf7db6d812cdb99", "md_mount_ret"),
    "enotsup": ("test-pm6_c7yf", "87b3ed47ae6c61519b7118632b6f073d71e1901a11cbd3701a8bb4ad176f69c7", "init_fallback_ret"),
    "native19": ("test-mcuwef85", "a3bda775b7a74c96cedc77e0d6faebda44d4ae7bc80432e12eb83ff1be2eb881", "_panic"),
    "scaled24": ("test-ukjspwvx", "f4c89b146c4023e76b7c9a7df8c11f8f5bf7b5318ee55945c1c20bf0684d3d3d", "_panic"),
}
MISSING = "root trace message missing or reordered: "
DISK = "recovery disk is not the isolated temporary ESP"
GEOMETRY = "recovery RAM geometry"
SCOPE = "recovery observation scope"
ESP = "recovery ESP bytes"
DECOMP = "missing filesystem decompressor registration"
ORDER = "unexpected init stop order"
TERMINAL = "recovery terminal stage"
STACK = "unconfirmed md return stack"
PID_ERROR = "check_signature[pid: 1]: error = 1"
EXEC = "unexpected executable read result"


def originals(folder, digest, last):
    """Only allow the report, command list, stage list and relevant RAM logs."""
    check(folder.resolve() == folder, "capture path")
    names = {"result.json","args.json","root-stages.json","md_mount_ret-ramlog.json",last+"-ramlog.json"}
    check(all(not (folder/n).is_symlink() and (folder/n).is_file() for n in names), "capture file type")
    raw = {n:(folder/n).read_bytes() for n in names}
    check(sha256(raw["result.json"]).hexdigest() == digest, "recovery report drift")
    report = json.loads(raw["result.json"])
    for n in names - {"result.json"}:
        check(sha256(raw[n]).hexdigest() == report["files"][n], "recovery observation drift "+n)
    return raw


class Overlay:
    """All changes are to parsed observations. No writable path is needed."""
    def __init__(self, raw, last):
        self.report = json.loads(raw["result.json"])
        self.args = json.loads(raw["args.json"])[-8:]
        self.follow = self.report["root_follow"]
        self.rows = self.follow["samples"]
        self.stages = self.follow["stages"]
        check(self.stages == json.loads(raw["root-stages.json"])["stages"] and
              self.stages[-1] == self.follow["stop"] == last, "saved stage list")
        self.mount = json.loads(raw["md_mount_ret-ramlog.json"])["msgbuf_tail"]
        self.end = json.loads(raw[last+"-ramlog.json"])["msgbuf_tail"]

    def verify(self, folder, manifest):
        ram.verify_recovery(self.report, folder, self.args, manifest)
        stages = self.stages
        timer = stages.index(irq.TIMER)+1
        end = stages.index("md_mount_ret")+1
        irq.verify(self.follow, stages[stages.index("_IOFindBSDRoot")+1:timer])
        ram.verify_mount(self.report, stages[timer:end], self.mount)
        if self.follow.get("init_trace"):
            ram.verify_init(self.report, stages[end:], self.end)

    def swap(self, a, b):
        i,j = self.stages.index(a), self.stages.index(b)
        self.stages[i], self.stages[j] = b,a

    def terminal(self, stage, *, match_stop=False):
        self.stages[-1] = stage
        if match_stop:
            self.follow["stop"] = stage

    def move_last(self, token):
        lines = self.end.splitlines(keepends=True)
        i, = [i for i,s in enumerate(lines) if token in s]
        lines.append(lines.pop(i))
        self.end = "".join(lines)

    def delayed_pid_errors(self, which):
        # Keep the count intact but move the first error, second or both
        # after the terminal log. Each failure must occur in its own interval.
        lines = self.end.splitlines(keepends=True)
        ids = [i for i,s in enumerate(lines) if PID_ERROR in s]
        check(len(ids)==2, "expected two PID 1 errors")
        moved = [ids[i] for i in which]
        self.end = "".join(s for i,s in enumerate(lines) if i not in moved) + "".join(lines[i] for i in moved)

    def drop(self, token, *, mount=False):
        key = "mount" if mount else "end"
        lines = getattr(self,key).splitlines(keepends=True)
        i = next(i for i,line in enumerate(lines) if token in line)
        del lines[i]
        setattr(self,key,"".join(lines))


def controls(profile):
    # Assignments below always target fresh copies. Keep each expected reason
    # specific so unrelated exceptions cannot make a negative control pass.
    def field(name, reason, path, value):
        def change(w):
            node = w.report
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
        return name,reason,change

    def row(name, reason, stage, *keys, value):
        return field(name,reason,("root_follow","samples",stage,*keys),value)

    if profile == "mount":
        yield "writable_esp",DISK,lambda w:w.args.__setitem__(1,w.args[1].replace("readonly=on","readonly=off"))
        yield "socket_alias",DISK,lambda w:w.args.__setitem__(7,w.args[5])
        yield "other_capture",DISK,lambda w:w.args.__setitem__(slice(None),[
            a.replace(ORIGINALS["mount"][0],ORIGINALS["enotsup"][0]) for a in w.args])
        yield "extra_device","recovery VM device list",lambda w:w.args.extend(w.args[:2])
        yield field("efi_binding",ESP,("efi_sha256",),"0"*64)
        for key in ("sha256","payload_sha256","payload_bytes","payload_offset","partition_lba"):
            yield field("esp_"+key,ESP,("esp",key),0 if "sha256" not in key else "0"*64)
        for key,value in (("pa","0x0"),("top","0x0"),("size",ram.SIZE),("window",ram.LARGE),
                          ("host_backing",True),("md_read_only",True),("sha256",ram.MACOS)):
            yield field("ram_"+key,GEOMETRY,("ram_fixture",key),value)
        yield field("wrong_guest",GEOMETRY,("guest_ram_bytes",),1<<30)
        yield field("guest_float",GEOMETRY,("guest_ram_bytes",),float(ram.HIGH_DRAM))
        yield field("short_aperture",GEOMETRY,("l2_blocks_each",),1)
        yield field("wrong_type",GEOMETRY,("l2_blocks_each",),float(ram.window_for("restore")//(2<<20)))
        for stage in ram.MOUNT_PATH:
            if stage.startswith("md_") and stage.endswith("_ret"):
                yield row("wrong_stack_"+stage,STACK,stage,"md","same_sp",value=False)
        yield row("integer_stack",STACK,"md_mount_ret","md","same_sp",value=1)
        yield "absent_stack",STACK,lambda w:w.rows["md_mount_ret"]["md"].pop("same_sp")
        yield "mount_order","unexpected md route",lambda w:w.swap("md_lookup_ret","md_find_ret")
        yield row("root_errno","missing APFS mount return","md_mount_ret","md","w0",value=19)
        yield field("mount_denied","missing APFS mount return",("root_follow","root_mounted"),False)
        yield "mount_message",MISSING,lambda w:w.drop("md0s1 mount-complete volume",mount=True)
        yield "failed_root","missing APFS mount return",lambda w:setattr(w,"mount",w.mount+"\napfs_mountroot failed: 2")
        return

    yield row("wrong_root","root vnode or BSD init task not confirmed","init_root_set","init","matches_output",value=False)
    yield row("wrong_first_return","unexpected BSD task, first lookup or devfs","init_path_ret","init","w0",value=0)
    yield row("different_stack","unconfirmed init context","init_root_ret","init","same_sp",value=False)
    yield row("numeric_return_stack","unconfirmed init context","init_path_ret","init","same_sp",value=1)
    yield row("false_el0","unconfirmed init context","init_fallback","init","el0_observed",value=True)
    yield "init_order",ORDER,lambda w:w.swap("init_task","init_load")
    yield "missing_lookup",MISSING,lambda w:w.drop("load_init_program: attempting to load /sbin/launchd")
    if profile == "enotsup":
        reason = "unexpected recovery devfs or exec result"
        yield row("devfs_absent",reason,"init_devfs_ret","init","w0",value=2)
        for value in (0,2):
            yield row("false_exec_"+str(value),reason,"init_fallback_ret","init","w0",value=value)
        yield "missing_type","unexpected compression error count",lambda w:w.drop("unregistered type 4")
        yield "wrong_type","unexpected compression error count",lambda w:setattr(
            w,"end",w.end.replace("unregistered type 4","unregistered type 5"))
        yield "missing_enotsup",MISSING,lambda w:w.drop("decmpfs_read_compressed:")
        yield "failed_before_lookup",MISSING,lambda w:w.move_last("attempting to load /sbin/launchd")
        yield "wrong_terminal",TERMINAL,lambda w:w.terminal("_panic")
        yield "wrong_terminal_bound",ORDER,lambda w:w.terminal("_panic",match_stop=True)
        return

    yield field("boot_claim",SCOPE,("boot_demonstrated",),True)
    yield field("handoff_claim",SCOPE,("physical_handoff",),"PASS")
    yield field("nested_boot_claim",SCOPE,("root_follow","boot_demonstrated"),True)
    yield field("nested_handoff_claim",SCOPE,("root_follow","physical_handoff"),"PASS")
    yield field("wrong_stop",TERMINAL,("root_follow","stop"),"init_fallback_ret")
    yield "missing_stop",TERMINAL,lambda w:w.follow.pop("stop")
    yield field("synthetic",SCOPE,("synthetic_fixture",),True)
    yield row("devfs_failed","recovery devfs failed","init_devfs_ret","init","w0",value=2)
    yield row("too_early",DECOMP,"_vfsinit","decmpfs",value=[1])
    yield row("early_type4",DECOMP,"_IOFindBSDRoot","decmpfs",value=[1,4])
    for stage in (irq.TIMER,"md_mount_ret","init_fallback"):
        yield "absent_type4_"+stage,DECOMP,lambda w,s=stage:w.rows[s]["decmpfs"].remove(4)
    yield "missing_decoders",DECOMP,lambda w:w.rows["md_mount_ret"].pop("decmpfs")
    yield row("bool_decoder",DECOMP,"init_fallback","decmpfs",0,value=True)
    yield row("float_decoder",DECOMP,"_IOFindBSDRoot","decmpfs",0,value=1.0)
    yield "irq_order","unreviewed IOBSD and IRQ order",lambda w:w.swap("cpu_interrupt","cpu_rtclock")
    yield "false_exec_return",TERMINAL,lambda w:w.terminal("init_fallback_ret")
    yield "false_exec_bound",ORDER,lambda w:w.terminal("init_fallback_ret",match_stop=True)
    yield "missing_panic",TERMINAL,lambda w:w.stages.pop()
    yield "old_read_error",EXEC,lambda w:setattr(w,"end",w.end+"\ndecmpfs_read_compressed:")
    yield "missing_pid1",EXEC,lambda w:w.drop(PID_ERROR)
    for label,indices in (("first",(0,)),("second",(1,)),("both",(0,1))):
        yield "pid_order_"+label,MISSING,lambda w,ids=indices:w.delayed_pid_errors(ids)
    yield "missing_lib",MISSING,lambda w:w.drop("mac_vnode_check_signature: /usr/lib/dyld:")
    yield "missing_denial",MISSING,lambda w:w.drop("killing init (pid 1)")
    yield "wrong_log_order",MISSING,lambda w:w.move_last("proc 1: load code signature error 4 for file \"launchd\"")


def run(profile):
    name,digest,last = ORIGINALS[profile]
    folder = ROOT/"chain"/name
    original = originals(folder,digest,last)
    try:
        baseline = Overlay(original,last)
        manifest = deepcopy(baseline.report["esp"])
        baseline.verify(folder,manifest)
        before = json.dumps(vars(baseline))
        count = 0
        for case,reason,change in controls(profile):
            copy = Overlay(original,last)
            change(copy)
            check(json.dumps(vars(copy)) != before, "unchanged control "+case)
            try:
                with redirect_stdout(StringIO()):
                    copy.verify(folder,manifest)
            except ValueError as exc:
                if not (str(exc)==reason or reason==MISSING and str(exc).startswith(MISSING)):
                    raise ValueError(f"wrong rejection for {profile}/{case}: {exc}") from exc
            else:
                raise ValueError(f"accepted inconsistent recovery observation {profile}/{case}")
            count += 1
        print(profile,"rejected",count,"observation controls")
        return count
    finally:
        check(originals(folder,digest,last)==original, "original observations changed")


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile",choices=tuple(ORIGINALS))
    profile = parser.parse_args().profile
    profiles = (profile,) if profile else tuple(ORIGINALS)
    count = sum(run(key) for key in profiles)
    print("verified",len(profiles),"JSON baselines, rejected",count,"controls, originals unchanged")
