"""Two bounded checks on the selected local Apple SDK. No driver, signing or launch."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from build_host.vz_compile import ROOT, XCRUN, need
from touch_input.apple_probe import SDK_HEADERS, locate, visibility

GRID = ROOT / "graphics_stack/opd_grid.metal"
PIN = "cfadd90dc7630598bbd05479b0312025cc6a704452e01d4ee532d40d06f6dac7"


def headers(sdk, work):
    sdk = sdk.resolve(strict=True)
    directory, files = locate(sdk)
    need(directory.is_dir() and directory.resolve().is_relative_to(sdk), "missing SDK kernel headers")
    # The include search is intentionally restricted to this one root. No B36 or user headers.
    src = work / "headers.cpp"
    cmd = [*XCRUN, "clang++", "-target", "arm64e-apple-macosx13.0", "-nostdinc", "-nostdinc++",
           "-I", str(directory), "-c", str(src), "-o", "none.o"]
    present = visibility(cmd, src, lambda args: subprocess.run(
        args, cwd=work, text=True, capture_output=True, check=True, timeout=60))
    for name in SDK_HEADERS:
        path = directory / name
        need((name in present) == files[name]["in_kernel_headers"], "SDK visibility mismatch")
        if name in present:
            need(path.resolve().is_relative_to(sdk) and 0 < path.stat().st_size <= 8 << 20,
                 "unexpected SDK member")
            files[name]["bytes"] = path.stat().st_size
            files[name]["sha256"] = sha256(path.read_bytes()).hexdigest()
    return dict(status="INVENTORY_ONLY", headers=files, target="arm64e", header_bodies_compiled=False,
                driver_linked=False, abi_qualified=False)


def optional_metal(work, output):
    source = GRID.read_bytes()
    need(sha256(source).hexdigest() == PIN, "Metal fixture drift")
    (work / GRID.name).write_bytes(source)
    result = dict(source_sha256=PIN, gpu_submission=False, hardware_qualified=False)
    for stage, args in (("compile", ["-std=metal3.0", "-c", GRID.name, "-o", "grid.air"]),
                        ("library", ["grid.air", "-o", "grid.metallib"])):
        proc = subprocess.run([*XCRUN, "metal", *args], cwd=work, capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=90)
        if proc.returncode:
            text = proc.stderr.lower()
            missing = stage == "compile" and (b"missing metal toolchain" in text or
                      b"unable to find utility \"metal\"" in text or b"downloadcomponent metaltoolchain" in text)
            return result | dict(status="TOOLCHAIN_UNAVAILABLE" if missing else "FAILED",
                                 phase=stage, rc=proc.returncode, stderr_sha256=sha256(proc.stderr).hexdigest())
    path = work / "grid.metallib"
    need(not path.is_symlink() and 88 <= path.stat().st_size <= 4 << 20, "library extent")
    data = path.read_bytes()
    need(data[:4] == b"MTLB" and struct.unpack_from("<Q", data, 16)[0] == len(data) and
         b"opd_grid\0" in data, "unexpected library")
    with (output / path.name).open("xb") as stream:
        stream.write(data)
    return result | dict(status="COMPILED_ONLY", bytes=len(data), sha256=sha256(data).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new private directory")
    opts = parser.parse_args()
    need(sys.platform == "darwin" and os.geteuid() != 0, "non-root macOS builder required")
    out = opts.directory.absolute()
    out.mkdir(mode=0o700)
    def query(*cmd):
        return subprocess.check_output(cmd, text=True, timeout=45).strip()
    xcode = query("/usr/bin/xcodebuild", "-version")
    need(xcode == "Xcode 26.6\nBuild version 17F113", "Xcode identity")
    sdk = Path(query(*XCRUN, "--show-sdk-path")).resolve(strict=True)
    report = dict(xcode=xcode, sdk=query(*XCRUN, "--show-sdk-version"),
                  sdk_build=query(*XCRUN, "--show-sdk-build-version"), physical_handoff="HOLD")
    with TemporaryDirectory(prefix="opd-sdk-") as temp:
        for name, check, arg in (("hid", headers, (sdk, Path(temp))), ("metal", optional_metal, (Path(temp), out))):
            try:
                report[name] = check(*arg)
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                report[name] = dict(status="FAILED", reason=type(exc).__name__)
    raw = json.dumps(report, sort_keys=True)
    (out / "inventory.json").write_text(raw + "\n")
    print(raw)
    return int(any(report[name]["status"] == "FAILED" for name in ("hid", "metal")))


if __name__ == "__main__":
    sys.exit(main())
