"""Serial EL1 init-path replay. No input media paths, guest or device access.

Run python3 -B platform_lab/test_init_runtime.py [--profile macos|resolute]
from build-ci. Each control uses the same Saved verifier and aperture checks
as its original. Scratch contains only changed records with updated digests.
"""
import argparse
from contextlib import redirect_stderr
import gc
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import re
import resource
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from platform_lab.test_root_runtime import ROOT, WORK, KERNEL, KERNEL_SHA, Overlay
from platform_lab import ram
from offline.vm_aperture import review
from offline.root_contract.init_runtime import PATHS
from entry import check

ORIGINALS = {
    "macos": ("test-vin22pvk", "09559c690a585d728a24921d9e3b075e19c836c7b9a0406acbd8b699a7a4e89d"),
    "resolute": ("test-cfpgy_zm", "7791928b0298df88f4496086ef4c37851b231726a899daaded94b0b96a53c3a2"),
}
ROOT_ERROR = "root vnode or BSD init task not confirmed"
CASES = {
    "macos": {
        "path_argument": "init: wrong launchd literal",
        "first_return": "unexpected BSD task, first lookup or devfs",
        "root_output": ROOT_ERROR,
        "device_vnode": "init root device vnode drift",
        "missing_initproc": ROOT_ERROR,
        "return_stack": "init: return PC or stack init_path_ret",
        "too_early": "unexpected VM roots in bootstrap",
        "shifted_root": "unexpected BSD task root",
        "missing": "unexpected init stop order",
        "el0": "init: expected EL1 and kernel SP",
    },
    "resolute": {
        "fallback_nul": "init: unexpected launchd path",
        "process": "init: changed init process argument",
        "fallback_return": "expected absent /dev and launchd",
        "devfs": "init: unexpected devfs mount point",
        "output_location": "init: root vnode output slot",
        "fallback_stack": "init: changed load_init_program stack",
        "outside": "unexpected BSD task root",
        "alias": "task root aliases sampled kernel memory",
        "swapped": "init: unexpected stop init_bootstrap",
    },
}


def register(w, stage, key, value):
    if key in ("x0", "sp"):
        w.register(stage, key, value)
        return
    data = w.read(stage + ".json")
    check(value != int(data[key], 16), "unchanged register")
    data[key] = hex(value)
    w.save(stage + ".json", data)
    # The saved TTBR0 is a system register, absent from HMP info registers.
    if key == "TTBR0_EL1":
        return
    name = {"x1": "X01", "x2": "X02", "cpsr": "PSTATE"}[key]
    hmp = (w / (stage + ".txt")).read_text()
    width = 8 if name == "PSTATE" else 16
    text, n = re.subn(r"\b" + name + r"=[0-9a-fA-F]+", f"{name}={value:0{width}x}", hmp)
    check(n == 1, "ambiguous register")
    if key == "cpsr":
        text = text.replace(" EL1t ", " EL0t ")
    w.save(stage + ".txt", text.encode())


def mutate(w, case, aperture):
    follow = w.report["root_follow"]
    stages = follow["stages"]
    rows = {k: v["init"] for k, v in follow["samples"].items() if k.startswith("init_")}

    def reg(stage, name):
        return int(w.read(stage + ".json")[name], 16)

    def raw(stage, key):
        return bytes.fromhex(w.read(stage + "-translations.json")["reads"][key]["raw"])

    if case == "process":
        register(w, "init_fallback", "x0", reg("init_task", "x0"))
    elif case == "device_vnode":
        # Keep the device vnode nonzero, but inconsistent across the mount.
        # Never chase an opaque pointer.
        value = raw("md_mount_ret", "md._rootvp")
        w.field("md_mount_ret", "md._rootvp", 0, value[:1], bytes([value[0] ^ 16]))
    elif case == "path_argument":
        register(w, "init_path", "x2", reg("init_fallback", "x2"))
    elif case == "fallback_nul":
        w.field("init_fallback", "init.path", len(PATHS["init_fallback"]), b"\0", b"x")
    elif case in ("first_return", "fallback_return"):
        # A nonzero first errno still allows the fallback to be observed.
        stage, errno = ("init_path_ret", 5) if case == "first_return" else ("init_fallback_ret", 0)
        register(w, stage, "x0", errno)
        rows[stage]["w0"] = errno
    elif case == "root_output":
        data = raw("init_root_ret", "init.root_out")
        w.field("init_root_ret", "init.root_out", 0, data, bytes(8))
        rows["init_root_ret"]["vnode"] = "0x0"
        rows["init_root_set"]["matches_output"] = False
    elif case == "missing_initproc":
        data = raw("init_task", "init._initproc")
        w.field("init_task", "init._initproc", 0, data, bytes(8))
        rows["init_task"]["initproc_present"] = False
    elif case == "devfs":
        w.field("init_devfs", "init.devfs", 0, b"/dev\0", b"/tmp\0")
    elif case == "output_location":
        register(w, "init_root", "x1", reg("init_root", "x1") + 8)
    elif case in ("return_stack", "fallback_stack"):
        stage = "init_path_ret" if case == "return_stack" else "init_fallback"
        register(w, stage, "sp", reg(stage, "sp") + 16)
    elif case == "el0":
        register(w, "init_fallback_ret", "cpsr", reg("init_fallback_ret", "cpsr") & ~31)
    elif case == "missing":
        check(stages.pop() == "init_fallback_ret", "unexpected final stop")
        del follow["samples"]["init_fallback_ret"]
        follow["stop"] = stages[-1]
        w.save("root-stages.json", {"stages": stages})
    elif case == "swapped":
        a, b = stages.index("init_bootstrap"), stages.index("init_devfs")
        stages[a], stages[b] = stages[b], stages[a]
        w.save("root-stages.json", {"stages": stages})
    elif case in ("too_early", "shifted_root"):
        task = reg("init_task", "TTBR0_EL1")
        if case == "too_early":
            register(w, "init_bootstrap", "TTBR0_EL1", task)
        else:
            register(w, "init_fallback_ret", "TTBR0_EL1", task + 4096)
    elif case in ("outside", "alias"):
        # Retain a consistent ASID and alignment across all task samples.
        # The alias is an already-recorded TTBR1 walk page. Never dereference it.
        page = int(aperture["managed_pa"][1], 16)
        if case == "alias":
            path = w.read("init_task-translations.json")["reads"]["pc"]["pages"][0]["path"]
            page = int(path[1][0], 16) & -4096
            check(int(aperture["vm_roots"][1], 16) < page < int(aperture["managed_pa"][1], 16),
                  "not an in-range table page")
        for stage in stages[stages.index("init_task"):]:
            register(w, stage, "TTBR0_EL1", (1 << 48) | page)
    else:
        raise ValueError(case)
    w.save("result.json", w.report)


def run(profile):
    name, digest = ORIGINALS[profile]
    src = ROOT / "chain" / name
    check(src.resolve() == src and not any(p.is_symlink() for p in src.iterdir()), "capture path")
    raw = (src / "result.json").read_bytes()
    check(sha256(raw).hexdigest() == digest, "init report changed")
    report = json.loads(raw)
    follow = report["root_follow"]
    check(not any(k.startswith("OPD_EMPTY_APFS_") for k in os.environ) and ram.origin_for(report) == profile
          and follow["init_trace"] is True and follow["root_mounted"] is True, "blank control required")
    aperture = review(src, KERNEL, KERNEL_SHA)
    task = json.loads((src / "init_task.json").read_bytes())["TTBR0_EL1"]
    check(aperture["bsd_task"] == dict(el0_observed=False, user_pages_read=False, ttbr0_at_el1=task)
          and aperture["boot_demonstrated"] is False and aperture["physical_handoff"] == "HOLD",
          "unexpected task evidence scope")
    for stage, path in PATHS.items():
        row = follow["samples"][stage + "_ret"]["init"]
        check(row["path"] == path and row["w0"] == 2 and row["same_sp"] is True, "expected ENOENT")
    for case, reason in CASES[profile].items():
        with TemporaryDirectory(prefix="init-replay-", dir=WORK) as tmp:
            w = Overlay(src, Path(tmp))
            mutate(w, case, aperture)
            try:
                with redirect_stderr(StringIO()):
                    review(w, KERNEL, KERNEL_SHA)
            except ValueError as exc:
                if str(exc) != reason:
                    raise ValueError(f"wrong rejection for {profile}/{case}: {exc}") from exc
            else:
                raise ValueError(f"accepted inconsistent init capture {profile}/{case}")
        gc.collect()
        print("rejected", profile, case, reason, flush=True)
    check((src / "result.json").read_bytes() == raw, "changed source report")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile", choices=tuple(ORIGINALS))
    opt = p.parse_args()
    profiles = [opt.profile] if opt.profile else list(ORIGINALS)
    for profile in profiles:
        run(profile)
    print("replayed", len(profiles), "rejected", sum(len(CASES[k]) for k in profiles),
          "peak KiB", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
