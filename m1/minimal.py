"""Derive the diskless OPD2511 bring-up configuration from the exact B42 inputs."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "b35"))
import bootstrap as b35
import pseudo

# Reverse order preserves each patch's context. 181 supplies the real sleep
# hook expected by ArmCpu. Neither its sleep mode nor PSCI idle is requested.
OMIT = {
    185: "iceland-shutdown-watchdog",  # board power aggregate
    184: "iceland-pm-lowpowermode",
    183: "iceland-bootb-switch",
    182: "iceland-dynamic-unixnu-gpt",
    180: "iceland-wifi-dma-normal-nc",
    179: "iceland-ufs-part-read",
    175: "iceland-early-panic-diag",   # panic writes through OPD2513 UFS
    173: "iceland-board-ufs-pac",      # KPRINTF writes, boot checkpoints, reset
    156: "macos-gpu-bundles-sandbox-map",  # no GPU addon or storage in M1
    118: "macos-droidvm-k27-parity",   # only optional exit trace in kern_exit.c
    116: "macos-owner-root-authenticated-open",  # no owner volume in M1
}
DISABLE = """NATIVE_UFS SOURCE_STORAGE NATIVE_RAM_BLOCK OWNER_ROOT_AUDIT
OWNER_ROOT_TRUST OWNER_CACHE_MOUNT OWNER_CACHE_STARTUP OWNER_UNION_SYSTEMOS
OWNER_BOOT_MANIFEST OWNER_DATA_MOUNT NATIVE_LEGACY_DISPLAY NATIVE_ADRENO""".split()


def configuration(uni, board):
    cfg = b35.config_for(uni, board)
    for name in DISABLE:
        key = "XNU_" + name
        b35.need(cfg[key] == "1", "unexpected input " + key)
        cfg[key] = "0"
    for name in ("ARMCPU", "ARM_DT_PLATFORM", "NATIVE_ARCH_TIMER", "SOURCE_CORECRYPTO14",
                 "SOURCE_PTHREAD", "KERNEL_CHAINED_FIXUPS"):
        b35.need(cfg["XNU_" + name] == "1", "missing " + name)
    cfg.update(XNU_BOOTSTRAP="0", XNU_EXTRA_LD_ARCHIVES="")
    return cfg


def apply(root, patch, *options):
    for check in (["--check"], []):
        subprocess.run(["git", "apply", *options, *check, str(patch.resolve())], cwd=root, check=True)


def derive(uni, board, source):
    changed = {}
    for index, name in OMIT.items():
        patch = b35.LOCK["patches"][index - 1]
        b35.need(patch["index"] == index and Path(patch["path"]).stem == name, name)
        root = {"unixnu": uni, "canoe-kernel": board}[patch["role"]]
        path = b35.checked_file(root / patch["path"], root, patch["sha"])
        files = [s[6:] for s in path.read_text().splitlines() if s.startswith("+++ b/")]
        if index == 118:
            files = [s for s in files if s == "bsd/kern/kern_exit.c"]
        b35.need(files, "no paths for " + name)
        apply(source, path, "--reverse", *["--include=" + s for s in files])
        for s in files:
            changed[s] = b35.sha(source / s)
        print("M1_REVERSE", index, name, files, flush=True)
    # #173 also carried a stack ABI constant. Derive it from the real
    # allocator without restoring any storage, checkpoint or reset path.
    stack = "osfmk/kern/stack.c"
    b35.need(b35.sha(source / stack) == "c1bfddf91ec4fcdc982f0edee755aaf1f384f7faa4b09f064131d124b439befe",
             "stack allocator drift")
    apply(source, HERE / "stack-layout.patch")
    changed[stack] = b35.sha(source / stack)
    # Only the usable portion of a stack is aligned. Keep both leading
    # guards and the trailing guard. Rebuild the three VM translation units.
    allocator = {
        "osfmk/vm/vm_kern.c": "e65e8f031cdce765bb506515a62bf66e17ab1d12460e3aab551e1ffba01354b5",
        "osfmk/vm/vm_map.c": "51b0d44240ad11dbf51d4c7ef4ce57ef4820ce7ea84f146d8928a38ee9f806e0",
        "osfmk/vm/vm_map_internal.h": "d5b9d809ce51c0e83c57be7098de661ce391a3545bf3a5e8b674fc796e29abfe",
        "osfmk/vm/vm_map_store.c": "e7af6bb141b0d5152f3edba48d7e361b5ddc72c40dc9a21f16d259bf76d36e95",
        "osfmk/vm/vm_map_store_internal.h": "b5f850b8ed88973d45aa54f4c4fbcdb7da5e1a2028cc637d90bfa455bc5bd923",
    }
    for name, digest in allocator.items():
        b35.need(b35.sha(source / name) == digest, "VM allocator drift " + name)
    apply(source, HERE / "stack-alignment.patch")
    changed.update({name: b35.sha(source / name) for name in allocator})
    changed["config/MASTER"] = pseudo.configure(source)
    return changed


def armcpu(driver):
    path = driver / "ArmCpu.cpp"
    b35.need(b35.blob(path) == "3f78b2d00191caee878df2af02e08b85b3d00cdc", "unexpected ArmCpu")
    apply(driver, HERE / "armcpu-wfi.patch")
    return b35.blob(path)
