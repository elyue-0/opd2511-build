#!/usr/bin/env python3
"""Reproduce the isolated WSL arm64e probe using B31/B33, retaining all diagnostics."""
import argparse
import ast
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import sys

BASE = Path(__file__).resolve().parent
WS = BASE.parents[1]
sys.path.insert(0, str(BASE.parent / "peripherals"))
sys.path.insert(0, str(BASE.parent / "b40"))
sys.path.insert(0, str(BASE.parent / "b35"))
import bootstrap
import matrix
from prepare import prepare, require

B42_SHA = "b760d448438ccaa9359a9515549bf8c5ccf35feb6aa4b822696e8356981c8576"


def extract_flags(log, name):
    candidates = [s for s in log.splitlines() if "B42_TRANSITIVE_UNIT " in s and name in s and "Command" in s]
    require(len(candidates) == 1, "missing or ambiguous B42 recipe " + name)
    reason = json.loads(candidates[0].split("B42_TRANSITIVE_UNIT ", 1)[1])["reason"]
    argv = ast.literal_eval(reason[reason.index("["):reason.rindex("]")+1])
    # Only the original preprocessor definitions are used, never the logged program or paths.
    return [arg + argv[i+1] for i, arg in enumerate(argv[:-1]) if arg in ("-D", "-U")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--b42", type=Path, default=Path("/mnt/e/OPD2511/evidence/b42-job-160889990466.log"))
    parser.add_argument("--work", type=Path, default=WS / "m1-work/peripherals/online")
    parser.add_argument("--online", action="store_true", help="Allow fetching missing pinned source blobs")
    args = parser.parse_args()
    require(bootstrap.sha(args.b42) == B42_SHA, "B42 log drift")
    log = args.b42.read_text(errors="replace")
    spec = json.loads((BASE.parent / "b42/spec.json").read_text())
    uni = WS / "b33-xnu-work/b33-49gdmrso/UniXNU"
    clang = WS / "b31-llvm-work/install/bin/clang++"
    os.environ.update(UNIXNU_XNU_ARCH="arm64e", UNIXNU_IOS_VERSION="27.0")
    target = matrix.helper("object_target", uni / "scripts/kernel_target.py")
    board = WS / "upstream-references/canoe-kernel/board/opd2511/package"
    out, report = prepare(board, args.work.resolve(), not args.online, "clang++-22")
    fakeroot = uni / ".cache/fakeroot"
    kernel = fakeroot / "System/Library/Frameworks/Kernel.framework/Versions/A"
    includes = [uni / "build/xnu/obj/EXPORT_HDRS" / k for k in
                ("iokit", "osfmk", "bsd", "libkern", "pexpert", "libsa", "security", "san")]
    includes += [uni / ".cache/xnu-work/EXTERNAL_HEADERS", kernel / "PrivateHeaders",
                 kernel / "Headers", fakeroot / "usr/include", fakeroot / "usr/local/include"]
    require(all(p.is_dir() for p in includes), "B33 headers incomplete")
    flags = ["-std=gnu++2b", "--target=arm64e-apple-ios27.0", "-mkernel", "-fapple-kext",
             "-ffreestanding", "-fno-rtti", "-fno-exceptions", "-mgeneral-regs-only",
             "-fsized-deallocation", "-Oz", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-parameter", "-Wno-c99-designator", "-Wno-reorder-init-list",
             "-Wno-deprecated-enum-enum-conversion", "-Wno-unnecessary-virtual-specifier",
             "-Wno-error=sign-compare", "-Wno-error=missing-designated-field-initializers",
             "-Wno-error=unused-but-set-global"]

    def compile_one(unit):
        name = Path(unit).stem
        row = report["units"][unit]
        row.update(status="HOLD", expected=spec["units"][unit]["expected"])
        argv = [str(clang), *flags, *extract_flags(log, name + ".cpp")]
        argv += ["-I" + str(out / directory) for directory in row["include_dirs"]]
        argv += ["-isystem" + str(p) for p in includes]
        dst = out / (name + ".o")
        argv += ["-c", str(out / "board" / unit), "-o", str(dst)]
        (out / (name + ".json")).write_text(json.dumps(argv, indent=2)+"\n")
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (out / (name + ".log")).write_text(result.stdout)
        row.update(rc=result.returncode, warnings=result.stdout.count("warning:"),
                   errors=[s for s in result.stdout.splitlines() if "error:" in s])
        if result.returncode == 0:
            target.check_object(dst.read_bytes(), name)
            defs = subprocess.check_output(["llvm-nm-22", "-g", "--defined-only", "-j", dst], text=True).splitlines()
            externals = subprocess.check_output(["llvm-nm-22", "-g", "-u", "-j", dst], text=True).splitlines()
            require(set(row["expected"]) <= set(defs), "wrong exports " + unit)
            row.update(status="WSL_OBJECT_PASS", sha256=bootstrap.sha(dst), definitions=defs, imports=externals)
        print(name, row["status"], row["warnings"], "warnings", row["errors"], flush=True)

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(compile_one, report["units"]))
    report.update(passed=sum(item["status"] == "WSL_OBJECT_PASS" for item in report["units"].values()),
                  compiler=bootstrap.sha(clang), b42_log=B42_SHA, linked=False,
                  scope="B31 Linux-host arm64e diagnostic, B33 headers, logged B42 preprocessor definitions")
    (out / "wsl-result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(out / "wsl-result.json")
    return int(report["passed"] != 4)


if __name__ == "__main__":
    sys.exit(main())
