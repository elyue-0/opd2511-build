#!/usr/bin/env python3
"""Use the authenticated B36 C++ record to compile four isolated board probes."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

from prepare import LOCK, prepare, require

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "b40"))
sys.path.insert(0, str(ROOT / "b35"))
import matrix
import bootstrap as b35

EXTRA = {
    "wifi": ["-DXNU_TARGET_OS_OSX=1"],
    "touch": [],
    "video": ["-Wno-error=unused-function", "-Wno-error=unused-const-variable"],
    "adreno840": ["-Wno-error=overloaded-virtual"],
}


def verify_sources(uni):
    spec = json.loads((ROOT / "b42/spec.json").read_text())
    for rel in LOCK["units"]:
        require(LOCK["board"][rel] == spec["units"][rel]["sha"], "different B42 source " + rel)
    require(LOCK["board_commit"] == b35.LOCK["pins"]["board"]["commit"], "board pin drift")
    sources = LOCK["sources"]
    require(sources["UniXNU"]["commit"] == b35.LOCK["pins"]["unixnu"]["commit"], "UniXNU pin drift")
    shared = sources["UniXNU-sheng"]
    require(shared["commit"] == matrix.SPEC["shared_candidate"]["commit"], "shared source pin drift")
    for rel, sha in shared["blobs"].items():
        require(spec["headers"][Path(rel).name] == sha, "shared header drift " + rel)
    for script, sha in (("build-sheng-source-drivers.py", "f0cb6f8902a37f8cdb9d011d3e04f7ad4d251069"),
                        ("kernel_target.py", "985e5bbb625a494a86e7e49b00d34d7708c37a0a")):
        require(b35.blob(uni / "scripts" / script) == sha, "driver helper drift " + script)
    return spec["units"]


def command(compiler, recipe, stage, rel, dst, uni):
    src = stage / "board" / rel
    dirs = [src.parent, *(stage / name for name in LOCK["units"][rel]), uni / ".cache/xnu-work/osfmk"]
    flags = ["-Oz", "-Wno-error=missing-designated-field-initializers", "-Wno-error=sign-compare",
             *EXTRA[Path(rel).parts[0]]]
    cmd = compiler.compile_command(recipe, src, dst, [arg for d in dirs for arg in ("-I", str(d))], flags)
    require(cmd.count("-o") == 1 and cmd[cmd.index("-o") + 1] == str(dst) and "-c" in cmd,
            "unexpected output in driver command")
    # The recorded kernel invocation deliberately uses only XNU-exported headers.
    require("-nostdlibinc" in cmd and "-mkernel" in cmd and "-fapple-kext" in cmd and
            [a for a in cmd if a.startswith("--target=")] in
            (["--target=arm64e-apple-ios27.0.0"], ["--target=arm64e-apple-ios27.0"]) and
            not any("macosx" in a.lower() or "sysroot" in a.lower() for a in cmd),
            "unexpected kernel target or host SDK in driver command")
    return cmd


def prepare_host(package, work):
    # prepare() accepts one executable. Scope the host SDK to its test process.
    sdk = Path(matrix.check(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip())
    require(sdk.is_absolute() and (sdk / "usr/include/assert.h").is_file(), "macOS SDK headers unavailable")
    with tempfile.TemporaryDirectory(dir=work.parent) as tmp:
        wrapper = Path(tmp) / "host-cxx"
        args = ["xcrun", "--sdk", "macosx", "clang++", "-isysroot", str(sdk)]
        wrapper.write_text('#!/bin/sh\nexec ' + shlex.join(args) + ' "$@"\n')
        wrapper.chmod(0o700)
        return prepare(package, work, False, str(wrapper))


def run(rd, output, result):
    require(sys.platform == "darwin" and os.geteuid() != 0, "non-root macOS required")
    uni, board = rd / "unixnu", rd / "board"
    spec = verify_sources(uni)
    cfg = b35.config_for(uni, board)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "DEVELOPER_DIR") if k in os.environ}
    env.update(cfg, LC_ALL="C", ZERO_AR_DATE="1")
    os.environ.update({k: cfg[k] for k in ("UNIXNU_XNU_ARCH", "UNIXNU_IOS_VERSION", "UNIXNU_XNU_TARGET")})
    target = matrix.helper("peripheral_target", uni / "scripts/kernel_target.py")
    compiler = matrix.helper("peripheral_compiler", uni / "scripts/build-sheng-source-drivers.py")
    obj = uni / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT"
    path = obj / "IOPlatformExpert.cpo.json"
    report = json.loads((rd / "b36-result.json").read_text())
    sha = b35.sha(path)
    expected = report.get("recipe_delta", {}).get("derived_sha256")
    require(not expected or sha == expected, "B36 C++ recipe drift")
    recipe = json.loads(path.read_text().strip().rstrip(","))
    require(Path(recipe["directory"]).resolve().is_relative_to(uni), "recipe directory outside tree")
    require(Path(recipe["arguments"][0]).resolve() == Path(matrix.check(
        ["xcrun", "--sdk", "iphoneos", "--find", "clang"], text=True).strip()).resolve(), "Apple Clang drift")
    target.check_object((obj / "IOPlatformExpert.cpo").read_bytes(), "IOPlatformExpert")
    result.update(recipe_sha256=sha, target=target.TRIPLE, pins_sha256=b35.sha(HERE / "pins.json"))
    stage, host = prepare_host(board / "board/opd2511/package", rd.parent / "peripheral-work")
    result.update(host_abi=host["host_abi"], wifi_patch_sha256=b35.sha(HERE / "wifi.patch"),
                  wifi_abi_sha256=b35.sha(HERE / "Opd2511WifiAbi.h"))

    def compile_one(rel):
        dst = stage / (Path(rel).stem + ".o")
        log = output / dst.with_suffix(".log").name
        row = result["units"][rel]
        row.update(original_blob=spec[rel]["sha"], expected=spec[rel]["expected"],
                   source_sha256=host["units"][rel]["sha256"])
        try:
            cmd = command(compiler, recipe, stage, rel, dst, uni)
            row["command_sha256"] = b35.jsonsha(cmd)
            with log.open("xb") as fd:
                proc = subprocess.run(cmd, cwd=recipe["directory"], env=env, stdout=fd,
                                      stderr=subprocess.STDOUT, timeout=180)
            row["rc"] = proc.returncode
            require(proc.returncode == 0, "compilation failed")
            target.check_object(dst.read_bytes(), dst.name)
            defs = matrix.names(dst, "-U")
            row.update(bytes=dst.stat().st_size, sha256=b35.sha(dst),
                       exports=sorted(defs), imports=sorted(matrix.names(dst, "-u") - defs))
            require(set(row["expected"]) <= defs, "missing expected exports")
            row["status"] = "OBJECT_PASS"
        except (Exception, SystemExit) as exc:
            row["reason"] = str(exc)
        finally:
            if log.exists():
                data = log.read_bytes()
                row["log_sha256"] = hashlib.sha256(data).hexdigest()
                row["log"] = log.name
                row["warnings"] = data.count(b"warning:")
                if row["status"] != "OBJECT_PASS":
                    row["tail"] = data.decode(errors="replace")[-1800:]
        print("PERIPHERAL", rel, json.dumps({k: v for k, v in row.items()
                                              if k not in ("exports", "imports")}, sort_keys=True), flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(compile_one, result["units"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rd", type=Path)
    parser.add_argument("output", type=Path)
    opt = parser.parse_args()
    output = opt.output.resolve()
    output.mkdir(exist_ok=True, parents=True)
    require(not any(output.iterdir()), "expected an empty diagnostics directory")
    result = {"linked": False, "physical_handoff": "HOLD", "units": {rel: {"status": "HOLD"}
              for rel in LOCK["units"]}}
    try:
        run(opt.rd.resolve(), output, result)
    except (Exception, SystemExit) as exc:
        result["reason"] = str(exc)
        print("PERIPHERAL_HOLD", result["reason"], flush=True)
    result["passed"] = sum(row["status"] == "OBJECT_PASS" for row in result["units"].values())
    status = "reason" not in result and result["passed"] == len(result["units"]) == 4
    result["status"] = "OBJECTS_PASS" if status else "HOLD"
    (output / "result.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print("PERIPHERAL_SUMMARY", result["status"], result["passed"], "of 4", flush=True)
    return int(not status)


if __name__ == "__main__":
    sys.exit(main())
