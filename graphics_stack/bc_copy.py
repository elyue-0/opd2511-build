#!/usr/bin/env python3
"""Offline A/B test of whole linear BC texture copies in the pinned PM4 emitter."""
import argparse
import json
from pathlib import Path
import resource
import shutil
import signal

from locks import GPU, HERE, WS, require, sha, stage, verified
from packets import CXX, isolate_tests, observe_tests
from verify import runner

TARGET = "test_bc1_to_bc7_descriptors_layout_and_blits"
SCISSOR = "test_gmem_scissor_union_clip_and_tile_culling"
EMITTER = GPU / "src/emitter.cpp"
TEST = GPU / "tests/pm4_a740_test.cpp"
BGRA = "5743015e9dee787b38820a40b815561c89209139eaa93334bd520d9e81379501"
MODES = {"default": {}, "slow": {"NATIVE_METAL_DISABLE_FAST_SYNC": "1"}}


def plan(out, run, rustc):
    flags = [rustc, "--edition=2024", "-Ccodegen-units=1", "-L", "."]
    for name, path in (("native_metal_schema", "schema/rust"), ("metal_plan", "rust/metal-plan")):
        lib = "lib" + name + ".rlib"
        run([*flags, "--crate-name", name, "--crate-type", "rlib", path + "/src/lib.rs", "-o", lib])
        flags += ["--extern", name + "=" + lib]
    run([*flags, HERE / "bc_copy.rs", "-o", "bc_plan"])
    data = run(["./bc_plan"])
    require(len(data) == 400 and data == run(["./bc_plan"]), "non-deterministic BC batch")
    (out / "bc.batch").write_bytes(data)
    return sha(data)


def symbols(run, obj):
    rows = run(["llvm-nm-22", "-g", "--defined-only", "--format=posix", obj]).splitlines()
    return sorted(line.split()[0].decode() for line in rows if line.split()[1] == b"T")


def compare(out, run, flags, full, clear):
    common = []
    for src in sorted((out / GPU / "src").glob("*.cpp")):
        if src.name != "emitter.cpp":
            obj = src.stem + ".o"
            run([*flags, "-c", src.relative_to(out), "-o", obj])
            common.append(obj)
    require(len(common) == 5, "unexpected PM4 source set")
    tests = isolate_tests(out)
    units = {"pm4_isolated": "isolated.cpp", "bc_test": HERE / "bc_copy_test.cpp"}
    if full:
        units["pm4_test"] = TEST
    if clear:
        units["clear"] = HERE / "emit.cpp"
    for name, src in units.items():
        run([*flags, "-I", ".", "-c", src, "-o", name + ".o"])

    results = {}
    for label, src in (("original", EMITTER), ("patched", "emitter_bc.cpp")):
        dest = out / label
        dest.mkdir()
        obj = label + "/emitter.o"
        run([*flags, "-c", src, "-o", obj])
        for name in units:
            run([*flags, name + ".o", *common, obj, "-o", label + "/" + name])
        row = results[label] = dict(external_functions=symbols(run, obj), modes={})
        for mode, env in MODES.items():
            pm4 = run([label + "/bc_test"], extra=env, observation=True)
            (dest / (mode + ".stderr")).write_bytes(pm4.stderr)
            case = run([label + "/pm4_isolated", TARGET], extra=env, observation=True)
            m = row["modes"][mode] = dict(target_returncode=case.returncode,
                                         batch_returncode=pm4.returncode,
                                         target_stderr=case.stderr.decode()[-512:],
                                         batch_stderr=pm4.stderr.decode()[-512:])
            if label == "original":
                require(case.returncode == pm4.returncode == -signal.SIGABRT and
                        b"11689:" in case.stderr and b"BC emit status=-12" in pm4.stderr,
                        "missing original failure")
            else:
                require(case.returncode == pm4.returncode == 0 and pm4.stdout and
                        b"accepted=172 rejected=36" in pm4.stderr, "BC regression")
                require(pm4.stdout == run([label + "/bc_test"], extra=env), "PM4 determinism")
                (dest / (mode + ".pm4")).write_bytes(pm4.stdout)
                m.update(dwords=len(pm4.stdout) // 4, sha256=sha(pm4.stdout))
            if clear:
                m["bgra_sha256"] = sha(run([label + "/clear"], extra=env))
        if full:
            row["suite"] = observe_tests(dest, run, tests, label + "/")
            p = run([label + "/pm4_isolated", SCISSOR],
                    extra={"NATIVE_METAL_PREFER_GMEM_1X": "1"}, observation=True)
            row["prefer_gmem"] = dict(returncode=p.returncode, stderr=p.stderr.decode()[-512:])
    before, after = results["original"], results["patched"]
    require(before["external_functions"] == after["external_functions"] and
            "nm_pm4_a740_emit_batch" in before["external_functions"], "external functions changed")
    for mode in MODES:
        if clear:
            require(before["modes"][mode]["bgra_sha256"] == after["modes"][mode]["bgra_sha256"],
                    "BGRA control changed")
        if full:
            old, new = before["suite"][mode], after["suite"][mode]
            unchanged = old["isolated_failures"].copy()
            require(TARGET in unchanged, "missing control failure")
            del unchanged[TARGET]
            require(unchanged == new["isolated_failures"] and old["returncode"] == new["returncode"]
                    and old["stderr"] == new["stderr"], "unexpected suite change")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-metal", required=True, type=Path)
    parser.add_argument("--mesa", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--adreno-headers", type=Path, default=WS / "m1-work/peripherals/seed/Adreno740")
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--bgra-batch", type=Path, help="optional digest-pinned verify.py command.batch")
    parser.add_argument("--gcc", action="store_true", help="GCC -O2 instead of Clang ASan + UBSan")
    parser.add_argument("--upstream-tests", action="store_true", help="run full suite and return failures")
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = args.output.resolve()
    out.mkdir(mode=0o700)
    run = runner(out)
    inputs = stage(args.native_metal, args.mesa, args.adreno_headers, out)
    if args.bgra_batch:
        (out / "command.batch").write_bytes(verified(args.bgra_batch, BGRA))
    flags = (["g++", "-std=c++20", "-O2", "-UNDEBUG", *CXX[CXX.index("-I"):]]
             if args.gcc else CXX)
    rustc = shutil.which(args.rustc)
    require(rustc, "rustc with edition 2024 required")
    rustc = Path(rustc).absolute()
    batch = plan(out, run, rustc)
    orig = sha((out / EMITTER).read_bytes())
    test = sha((out / TEST).read_bytes())
    patch = HERE / "bc_copy.patch"
    run(["patch", "-s", "-f", "-F0", "-o", "emitter_bc.cpp", EMITTER, patch])
    report = dict(inputs=inputs, hardware=False, gpu_submission=False,
                  tools=[run([tool, "--version"]).decode().splitlines()[0] for tool in [flags[0], rustc]],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted(HERE.glob("bc_copy.*"))
                                 if p.suffix != ".md"} | {
                      k: sha((HERE / k).read_bytes()) for k in
                      ("bc_copy_test.cpp", "packets.py", "locks.py", "verify.py", "emit.cpp")},
                  emitter_before=orig, emitter_after=sha((out / "emitter_bc.cpp").read_bytes()),
                  tests_sha256=test, rust_batch_sha256=batch, full_suite_pass=None)
    result = compare(out, run, flags, args.upstream_tests, bool(args.bgra_batch))
    verified(out / EMITTER, orig)
    verified(out / TEST, test)
    report.update(result, bc_copy_pass=True)
    if args.upstream_tests:
        report["full_suite_pass"] = all(
            row["returncode"] == 0 and not row["isolated_failures"]
            for row in result["patched"]["suite"].values())
    (out / "result.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(out / "result.json", "BC copy PASS, full suite", report["full_suite_pass"])
    return int(report["full_suite_pass"] is False)


if __name__ == "__main__":
    raise SystemExit(main())
