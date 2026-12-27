"""Rebuild changed providers and XNU objects. Only audited outputs are packaged."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from minimal import HERE, armcpu, b35, configuration, derive
from kernel_audit import audit_kernel
import pseudo
import diagnostic


def run(args, cwd, env, log):
    start = time.monotonic()
    with log.open("x") as f:
        p = subprocess.run(args, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT)
    raw = log.read_text(errors="replace")
    print(log.name, "rc", p.returncode, "seconds", round(time.monotonic() - start), flush=True)
    if p.returncode:
        for line in [s for s in raw.splitlines() if "error:" in s][:20]:
            print(line[:500])
    print(raw[-7500:], flush=True)
    return p.returncode, raw


def names(path, flag):
    return set(subprocess.check_output(["xcrun", "nm", flag, "-j", path], text=True).splitlines())


def invalidate(obj, changed):
    # The upstream Makefiles do not track every per-object command line change.
    stems = {Path(name).stem for name in changed if Path(name).suffix != ".h"}
    if "config/MASTER" in changed:
        stems.remove("MASTER")
        stems.add("ioconf")
    stems.update(("KernelConfigTables", "IOUserClient", "IOKitBSDInit"))
    removed = []
    for path in obj.glob("*/DEVELOPMENT/*"):
        if path.stem in stems and path.suffix in (".o", ".cpo"):
            path.unlink()
            removed.append(path.name)
    missing = stems - {Path(name).stem for name in removed}
    b35.need(not missing, "object layout drift " + repr(sorted(missing)))
    print("M1_INVALIDATED", sorted(removed), flush=True)
    return sorted(removed)


def package(path, target):
    # The local recipient key never leaves WSL. Do not upload raw kernels.
    subprocess.run(["openssl", "smime", "-encrypt", "-binary", "-aes256", "-outform", "DER",
                    "-in", path, "-out", target, HERE / "recipient.pem"], check=True)
    return b35.sha(target)


def attempt(uni, obj, env, evidence, mode, row):
    kernel = obj / "mach.development.bcm2837.unstripped"
    for p in (kernel, kernel.with_suffix(".unstripped.noctf")):
        p.unlink(missing_ok=True)
    env = dict(env, XNU_KERNEL_CHAINED_FIXUPS="1" if mode == "collection" else "0")
    log = evidence / (mode + ".log")
    rc, raw = run(["/bin/bash", uni / "scripts/build-xnu-4k-baseline.sh"], uni, env, log)
    row.update(build_rc=rc, log_sha256=b35.sha(log))
    row["ld_missing"] = sorted(set(re.findall(r'^\s*"([^"]+)", referenced from:', raw, re.M)))
    for p in (kernel, kernel.with_suffix(".unstripped.noctf")):
        if p.is_file():
            row[p.name] = {"bytes": p.stat().st_size, "sha256": b35.sha(p)}
    intermediate = kernel.with_suffix(".unstripped.noctf")
    if kernel.is_file() and mode == "collection" and intermediate.is_file():
        # Preserve the exact pre-CTF input required by the pinned OS profile.
        # Keep this encrypted separately from the two ordinary link outputs.
        target = evidence.parent / "prelink-input"
        target.mkdir()
        row["prelink_encrypted_sha256"] = package(intermediate, target / "collection.noctf.der")
    if not kernel.is_file() and intermediate.is_file():
        row["intermediate_sha256"] = package(intermediate, evidence / (mode + "-diagnostic.der"))
    if kernel.is_file():
        # Always preserve a private diagnostic copy even if a downstream audit fails.
        row["encrypted_sha256"] = package(kernel, evidence / (mode + ".der"))
        undefined = sorted(names(kernel, "-u") - {""})
        row["nm_undefined"] = undefined
        b35.need(not undefined, "nm -u: " + repr(undefined[:20]))
        defined = names(kernel, "-U")
        forbidden = ("_opd2513_", "_opd_ufs_", "_native_ufs_", "_iceland_ufs_", "_iceland_bootb_",
                     "_iceland_shutdown_", "_iceland_willshutdown_", "_native_legacy_display_",
                     "_native_gpu_addon_stage", "_native_macos_gpu_bundle_vnode_",
                     "_arm64_platform_idle_", "_native_verified_block_", "_native_ram_block_")
        leaks = sorted(n for n in defined if n.startswith(forbidden))
        b35.need(not leaks, "excluded features linked: " + repr(leaks[:25]))
        require = {"__start", "_arm_init", "_arm64_platform_sleep_hook", "_corecrypto_kext_start",
                   "_armcpu_smp_step", "_source_corecrypto14_bootstrap", "_unixnu_kernel_stack_shift"}
        row["required_missing"] = sorted(require - defined)
        print("M1_LINKED", json.dumps(row, sort_keys=True), flush=True)
        row["static"] = audit_kernel(kernel, require_standalone=mode != "collection")
        if mode == "entrylog":
            row["entrylog"] = diagnostic.verify(kernel, row["static"])
        b35.need(not row["required_missing"], "missing providers: " + repr(row["required_missing"]))
        if rc == 0 and not row["ld_missing"]:
            row["status"] = "PASS"


def main(rd, evidence):
    uni, board = rd / "unixnu", rd / "board"
    obj = uni / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    evidence.mkdir()
    cfg = configuration(uni, board)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "DEVELOPER_DIR") if k in os.environ}
    env.update(cfg, LC_ALL="C", JOBS="3", ZERO_AR_DATE="1", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               UNIXNU_PATCH_LIST=str(rd / "patch-list.txt"), UNIXNU_GENERATED_DIR=str(uni / "build/generated"))
    derived = {"source_changes": derive(uni, board, uni / ".cache/xnu-work"),
               "armcpu_blob": armcpu(uni / "drivers/ArmCpu")}
    b35.need(derived == json.loads((HERE / "derived.json").read_text()), "source differential drift")
    report = {"revision": os.environ.get("GITHUB_SHA"), "derived": b35.jsonsha(derived),
              "config": cfg, "physical_handoff": "HOLD", "boot_demonstrated": False}
    cpu = uni / "build/armcpu/libArmCpu.a"
    prior = names(cpu, "-u")
    rc, _ = run([sys.executable, uni / "scripts/build-arm-driver.py", "ArmCpu"], uni, env,
                evidence / "armcpu.log")
    b35.need(rc == 0, "ArmCpu failed")
    remaining = names(cpu, "-u")
    excluded = {"_arm64_platform_idle_enter_hook", "_arm64_platform_idle_resume_hook",
                "_native_external_display_active", "_native_legacy_panel_off",
                "_sheng_sched_has_active_gpu_render", "_sheng_system_sleeping"}
    b35.need(excluded <= prior - remaining and "_arm64_platform_sleep_hook" in remaining, "WFI imports")
    report["armcpu"] = {"sha256": b35.sha(cpu), "removed": sorted(prior - remaining)}
    bsd = obj / "bsd/DEVELOPMENT"
    prior_table = (bsd / "ioconf.c").read_text()
    pseudo.expected(prior_table)
    report["invalidated"] = invalidate(obj, derived["source_changes"])
    # Regenerate the machine-specific configuration in the disposable CI work
    # tree, even when the decoded cache timestamps have only second precision.
    (bsd / "Makefile").unlink()
    report["links"] = {}
    classic = subprocess.run(["xcrun", "--sdk", "iphoneos", "--find", "ld-classic"]).returncode == 0
    modes = ["collection", "standalone"] if classic else ["collection"]
    extra = diagnostic.requested()
    report["entrylog_requested"] = extra
    if extra and classic:
        modes.append("entrylog")
    for mode in modes:
        row = {"status": "HOLD"}
        try:
            if mode == "entrylog":
                # Only in the disposable CI work tree after the unmodified
                # kernel has passed and been archived. Never mutate the seal.
                b35.need(report["links"]["standalone"]["status"] == "PASS", "ordinary link failed")
                start = uni / ".cache/xnu-work/osfmk/arm64/start.s"
                row["derivative"] = diagnostic.prepare(start)
                stale = sorted(obj.glob("*/DEVELOPMENT/start.o"))
                b35.need(len(stale) == 1 and not stale[0].is_symlink(), "unexpected startup objects")
                stale[0].unlink()
            attempt(uni, obj, env, evidence, mode, row)
            if mode == "entrylog":
                b35.need(stale[0].is_file() and b35.sha(start) == row["derivative"]["instrumented"],
                         "startup source or object drift")
            if row["status"] == "PASS":
                row["devices"] = pseudo.audit(obj, prior_table, names)
                print("M1_DEVICES", mode, json.dumps(row["devices"],sort_keys=True), flush=True)
        except Exception as e:
            import traceback
            traceback.print_exc()
            row["status"] = "HOLD"
            row["reason"] = str(e)
        report["links"][mode] = row
        print("M1_RESULT", mode, json.dumps(row, sort_keys=True), flush=True)
    report["classic_available"] = classic
    report["status"] = "PASS" if any(r["status"] == "PASS" for r in report["links"].values()) else "HOLD"
    if extra and report["links"].get("entrylog", {}).get("status") != "PASS":
        report["status"] = "HOLD"
    (evidence / "result.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("M1_SUMMARY", report["status"], "physical_handoff=HOLD", flush=True)
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    b35.need(sys.platform == "darwin" and os.geteuid() != 0, "non-root Darwin host required")
    sys.exit(main(*(Path(s).resolve() for s in sys.argv[1:])))
