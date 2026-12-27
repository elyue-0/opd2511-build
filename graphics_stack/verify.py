#!/usr/bin/env python3
"""Offline Adreno 840 compiler profile, ABI, 3392x2400 clear and scanout-barrier test."""
import argparse
import json
import os
from pathlib import Path
import resource
import shlex
import shutil
import subprocess
import sys

from air_profile import selectors
from locks import BOOT, HERE, WS, historical, require, sha, stage
from packets import compile_engine, inspect, upstream_tests
import frontend
import planner


def runner(out):
    # No GPU ICDs, Mesa device overrides, debug toggles or cache locations inherited.
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(out), "TMPDIR": str(out),
           "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"}
    for k in ("LD_LIBRARY_PATH", "PYTHONPATH"):
        if k in os.environ:
            env[k] = os.environ[k]

    def run(argv, *, extra=None, reject=None, observation=False):
        cmd = [os.fspath(x) for x in argv]
        with (out / "build.log").open("ab") as log:
            log.write(("> " + shlex.join(cmd) + "\n").encode())
            log.flush()
            p = subprocess.run(cmd, cwd=out, env=env | (extra or {}), capture_output=True,
                               stdin=subprocess.DEVNULL, timeout=180)
            log.write(p.stderr)
        if observation:
            return p
        if reject is not None:
            require(p.returncode > 0 and reject in p.stderr, "expected rejection by " + cmd[0])
        elif p.returncode:
            sys.stderr.buffer.write(p.stdout[-1500:] + p.stderr[-3000:])
            p.check_returncode()
        return p.stdout
    return run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-metal", type=Path, required=True)
    parser.add_argument("--mesa", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private build directory")
    parser.add_argument("--dtb", type=Path,
                        default=Path("/mnt/e/OPD2511-rescue/live-opd2511-20261225.dtb"))
    parser.add_argument("--boot", type=Path, default=WS / BOOT)
    parser.add_argument("--adreno-headers", type=Path, default=WS / "m1-work/peripherals/seed/Adreno740")
    parser.add_argument("--kmd-sources", type=Path, help="optional B42 compatibility source directory")
    parser.add_argument("--evidence", type=Path, default=Path("/mnt/e/OPD2511/evidence"))
    parser.add_argument("--rustc", default="rustc")
    parser.add_argument("--upstream-tests", action="store_true",
                        help="also run the full upstream PM4 suite and propagate failures")
    args = parser.parse_args()
    rustc = shutil.which(args.rustc)
    require(rustc is not None, "rustc with edition 2024 required")
    rustc = Path(rustc).absolute()
    require(sys.byteorder == "little" and sys.platform == "linux", "Linux little-endian host")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = args.output.resolve()
    out.mkdir(mode=0o700)
    run = runner(out)
    report = dict(scope="OFFLINE_ONLY", gpu_submission=False, scanout=False, hardware_qualified=False,
                  verification_sources={p.name: sha(p.read_bytes()) for p in sorted(HERE.iterdir())
                                        if p.suffix in {".py", ".cpp", ".rs", ".hpp", ".json", ".ll"}})
    report["inputs"] = stage(args.native_metal, args.mesa, args.adreno_headers, out)
    report["historical"] = historical(args.dtb, args.boot)
    report["tools"] = {name: run([path, "--version"]).decode().splitlines()[0]
                       for name, path in [("rustc", rustc), ("clang", "clang++-22")]}
    report["air"] = selectors(out, run)
    report["frontend"] = frontend.test(out, run)
    report["kmd"] = None
    if args.kmd_sources:
        report["kmd"] = json.loads(run([sys.executable, "-B", HERE / "kmd_probe.py",
                                        out / "kmd", args.kmd_sources.resolve(), args.evidence.resolve()]))
    report["planner"] = planner.build(out, run, rustc)
    objects = compile_engine(out, run)
    report["pm4"] = inspect(out, run, report["historical"])
    report["host_probe_pass"] = True
    report["upstream_pm4_suite"] = upstream_tests(out, run, objects) if args.upstream_tests else None
    suite = report["upstream_pm4_suite"]
    report["upstream_pm4_pass"] = (all(row["returncode"] == 0 and not row["isolated_failures"]
                                        for row in suite.values()) if suite else None)
    result = json.dumps(report, indent=2, sort_keys=True) + "\n"
    (out / "result.json").write_text(result)
    print(result, end="")
    if report["upstream_pm4_pass"] is False:
        sys.exit("Upstream PM4 suite failed. See default.log and slow.log.")


if __name__ == "__main__":
    main()
