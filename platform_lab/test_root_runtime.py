"""Sequential Saved replay of three pinned blank-volume ArmVirt controls.

python3 -B platform_lab/test_root_runtime.py [--profile noble|resolute|macos]
Never starts a guest. Only reduced observations are overridden in a private
directory. No media, kernel, firmware, full capture or hard link is created.
"""
import argparse
from contextlib import redirect_stdout
import gc
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import re
import resource
import struct
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT.parent / "m1-work"
sys.path.insert(0, str(ROOT))
from chain.verify_saved import verify
from entry import check
from platform_lab import irq, ram

KERNEL = WORK / "root-prelink/apfs-zeiwmyax/kernel.macho"
KERNEL_SHA = "78d1b44e5ee750c3842ca9808468bf0f6ed487576a33b324f19b1c339f656c29"
# Pin the original report before replay. No pins are changed to approve a
# derivative. Each rejection must come from production replay, not this check.
CAPTURES = {
    "resolute": ("test-sh63y1wn", "0cf6b28712773a189dc9637d9563ffac7e861a25073c36e1eef4d9bbcc698ed9"),
    "noble": ("test-2xqvcl29", "234dbcf5a2dc98f1a737cd06f9c54a6480ee8e7e4cbf986494fb54bb26ca81ad"),
    "macos": ("test-3g253s8b", "3a03326e15a94a0bb00733251cc0a60542fed2f4d4aeb69040cde005bde0c902"),
}
MISSING = "root trace message missing or reordered: "
FIXED_CHECKPOINT = "md0 checkpoint search: largest xid 1, best xid 1 @ 1"
MAC_UUID = "1527CD4E-360F-4EDD-8320-6DEEF7728555"
LINUX_UUID = "F9339E0B-33B5-46BB-8B80-B40D55C7AEC4"
CASES = {
    "resolute": {
        "writable_esp": "VM configuration",
        "backing": "saved RAMDisk layout drift",
        "wrong_irq": "first PPI 27 dispatch",
        "exit_receiver": "ArmCpu QMP context",
        "md_stack": "md: return PC or stack md_mount_ret",
        "late_callback": "APFS callback not retained",
        "premature_checkpoint": MISSING + FIXED_CHECKPOINT,
        "false_failure": "missing APFS mount return",
    },
    "noble": {
        "wrong_source": "payload",
        "descriptors": "APFS registration request",
        "early_callback": "early APFS callback",
        "false_success": "expected ENODEV",
        "md_ro": "md0 changed at md_mount_ret",
    },
    "macos": {
        "callback_order": "unreviewed IOBSD and IRQ order",
        "registration_stack": "APFS registration return",
        "cross_formatter": MISSING + f"md0s1 vol-uuid: {MAC_UUID} block size: 4096 block count: 32768",
        "sector": "md0 changed at md_mount_ret",
    },
}


class Overlay:
    """Read-through capture. All writes use exclusive creates under scratch."""
    def __init__(self, source, scratch):
        self.source, self.scratch, self.name = source, scratch, source.name
        self.report = json.loads((source / "result.json").read_bytes())

    def __truediv__(self, name):
        check(name == Path(name).name and name not in (".", ".."), "flat evidence names")
        local = self.scratch / name
        return local if local.exists() else self.source / name

    def iterdir(self):
        return (self / p.name for p in self.source.iterdir() if p.is_file())

    def read(self, name):
        return json.loads((self / name).read_bytes())

    def save(self, name, obj):
        raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        check(name == Path(name).name and len(raw) < 2 << 20 and
              (name == "result.json" or name in self.report["files"]), "observation-only write")
        with (self.scratch / name).open("xb") as f:
            f.write(raw)
        if name != "result.json":
            self.report["files"][name] = sha256(raw).hexdigest()

    def register(self, stage, key, new, *, hmp_only=False):
        label = {"sp": "SP", "x0": "X00", "x20": "X20"}[key]
        regs = self.read(stage + ".json")
        check(int(regs[key], 16) != new, "register control is a no-op")
        text = (self / (stage + ".txt")).read_text()
        out, count = re.subn(r"\b" + label + r"=[0-9a-fA-F]+", f"{label}={new:016x}", text)
        check(count == 1, "ambiguous HMP register")
        self.save(stage + ".txt", out.encode())
        if not hmp_only:
            regs[key] = hex(new)
            self.save(stage + ".json", regs)

    def field(self, stage, key, pos, old, new):
        name = stage + "-translations.json"
        table = self.read(name)
        row = table["reads"][key]
        raw = bytearray.fromhex(row["raw"])
        check(raw[pos:pos+len(old)] == old and len(old) == len(new) and old != new, "field precondition")
        raw[pos:pos+len(old)] = new
        row.update(raw=raw.hex(), sha256=sha256(raw).hexdigest())
        self.save(name, table)

    def messages(self, case):
        # Keep the message bytes, RAM translation, logged reads, nested file
        # manifest and enclosing report consistent. Only the meaning changes.
        stage = "md_mount_ret"
        binary = stage + "-msgbuf.bin"
        log = self.read(stage + "-ramlog.json")
        raw = (self / binary).read_bytes()
        if case == "premature_checkpoint":
            parts = raw.splitlines(keepends=True)
            first, = [i for i, line in enumerate(parts) if b"md0 device_handle block size" in line]
            second, = [i for i, line in enumerate(parts) if FIXED_CHECKPOINT.encode() in line]
            check(first < second, "unexpected baseline checkpoint order")
            parts[first], parts[second] = parts[second], parts[first]
            new = b"".join(parts)
        else:
            new = raw.replace(MAC_UUID.encode(), LINUX_UUID.encode())
        check("ring2" not in log["reads"], "expected one message span")
        self.field(stage, "log.ring1", 0, raw, new)
        log["reads"]["ring1"]["sha256"] = log["files"][binary] = sha256(new).hexdigest()
        log["msgbuf_tail"] = new.decode("utf-8", "replace")
        self.save(binary, new)
        self.save(stage + "-ramlog.json", log)


def mutate(work, case):
    report = work.report
    follow = report["root_follow"]
    rows = follow["samples"]
    if case == "writable_esp":
        cmd = work.read("args.json")
        i = cmd.index("-drive") + 1
        cmd[i] = cmd[i].replace("readonly=on", "readonly=off")
        work.save("args.json", cmd)
    elif case == "backing":
        report["ram_fixture"]["host_backing"] = True
    elif case == "wrong_source":
        # Same size and placement, different independently pinned blank bytes.
        report["ram_fixture"]["sha256"] = ram.FIXED
    elif case == "wrong_irq":
        work.field(irq.TIMER, "timer._armcpu_irq_id", 0, b"\x1b", b"\x1e")
        rows[irq.TIMER]["timer"]["driver"]["irq_id"] = 30
    elif case == "exit_receiver":
        work.register("driver_start_exit", "x20", 0, hmp_only=True)
    elif case in ("md_stack", "registration_stack"):
        stage = "apfs_fsadd_ret" if case == "registration_stack" else "md_mount_ret"
        work.register(stage, "sp", int(work.read(stage + ".json")["sp"], 16) + 16)
    elif case == "descriptors":
        work.field("_vfs_fsadd", "root.fsentry", 8, b"\x07", b"\x06")
        rows["_vfs_fsadd"]["request"]["descriptors"] = 6
    elif case in ("early_callback", "late_callback"):
        stage = "apfs_fsadd_ret" if case == "early_callback" else "_vfs_mountroot"
        # Alter the opaque slot only. Never interpret it as an address.
        raw = bytes.fromhex(work.read(stage + "-translations.json")["reads"]["root.list.4"]["raw"])
        work.field(stage, "root.list.4", 40, raw[40:41], bytes([raw[40] ^ 1]))
    elif case in ("false_success", "false_failure"):
        w0 = 0 if case == "false_success" else 19
        work.register("md_mount_ret", "x0", w0)
        rows["md_mount_ret"]["md"]["w0"] = w0
        follow["root_mounted"] = w0 == 0
    elif case in ("md_ro", "sector"):
        slot = rows["md_mount_ret"]["md"]["mdev"][0]
        if case == "md_ro":
            slot.update(flags=3, read_only=True)
            work.field("md_mount_ret", "md._mdev", 12, b"\x01", b"\x03")
        else:
            slot.update(sector_bytes=1024)
            work.field("md_mount_ret", "md._mdev", 16, struct.pack("<I", 512), struct.pack("<I", 1024))
    elif case == "callback_order":
        path = follow["stages"]
        i, j = path.index(irq.NOTIFY), path.index(irq.WAKE)
        path[i], path[j] = path[j], path[i]
        work.save("root-stages.json", {"stages": path})
    elif case in ("premature_checkpoint", "cross_formatter"):
        work.messages(case)
    else:
        raise ValueError(case)
    work.save("result.json", report)


def run(profile):
    name, pin = CAPTURES[profile]
    src = ROOT / "chain" / name
    check(src.resolve() == src and not any(p.is_symlink() for p in src.iterdir()), "capture path")
    raw = (src / "result.json").read_bytes()
    check(sha256(raw).hexdigest() == pin, "source capture drift")
    report = json.loads(raw)
    check(ram.origin_for(report) == profile and report["root_follow"]["root_mounted"] is (profile != "noble")
          and not any(v.startswith("OPD_EMPTY_APFS_") for v in os.environ), "unexpected fixture source")
    verify(src, KERNEL, KERNEL_SHA)
    for case, reason in CASES[profile].items():
        with TemporaryDirectory(prefix="root-replay-", dir=WORK) as tmp:
            work = Overlay(src, Path(tmp))
            mutate(work, case)
            try:
                with redirect_stdout(StringIO()):
                    verify(work, KERNEL, KERNEL_SHA)
            except ValueError as exc:
                if str(exc) != reason:
                    raise ValueError(f"wrong rejection for {profile}/{case}: {exc}") from exc
            else:
                raise ValueError(f"accepted inconsistent capture {profile}/{case}")
        gc.collect()
        print("rejected", profile, case, reason, flush=True)
    check((src / "result.json").read_bytes() == raw, "changed source capture")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", choices=tuple(CAPTURES))
    opt = ap.parse_args()
    profiles = [opt.profile] if opt.profile else list(CAPTURES)
    for profile in profiles:
        run(profile)
    print("replayed", len(profiles), "rejected", sum(len(CASES[p]) for p in profiles),
          "peak KiB", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
