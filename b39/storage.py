#!/usr/bin/env python3
"""Next native job step, after B36, to build and inspect the real storage composite.
No link, device operation, image generation, or firmware download.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"b37"))
from audit import inspect, PINS, need
from ar_member import read_archive, verify_member, TOC, selftest
MEMBERS = {"IOBlockStorageDevice.late.o", "IcelandUfs.late.o",
           "NativeRamBlock.late.o", "IcelandSourceStorage.o"}
WANTED = {"_native_ram_block_gpu_addon", "_native_ram_block_volume_seed",
          "_native_verified_block_manifest_sha384", "_native_verified_block_root_authorized",
          "_native_verified_block_volume_device"}

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def command(args, cwd=None):
    return subprocess.check_output([str(a) for a in args], cwd=cwd, text=True).strip()
def verify_checkout(path, pin):
    need(command(["git","-C",path,"rev-parse","HEAD"]) == pin["commit"], "commit mismatch: "+str(path))
    need(command(["git","-C",path,"rev-parse","HEAD^{tree}"]) == pin["tree"], "tree mismatch: "+str(path))
    need(not command(["git","-C",path,"diff","--name-only","HEAD","--ignore-submodules=all"]), "tracked source changed: "+str(path))
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("run", type=Path, help="same runner directory from B35 and B36")
    a = p.parse_args()
    need(sys.platform == "darwin" and os.uname().machine == "arm64" and os.geteuid() != 0, "non-root native macOS arm64 required")
    rd = a.run.resolve()
    uni, board = rd/"unixnu", rd/"board"
    report = json.loads((rd/"b36-result.json").read_text())
    need(report["physical_handoff"] == "HOLD" and report["link_qualified"] is False, "unexpected B36 scope")
    need(report["baseline"]["status"] == "B35_XNU_BOOTSTRAP_OBJECTS_PASS_LINK_HOLD", "B35 object stage missing")
    need(report["providers"]["storage-headers"]["status"] == "PASS", "B36 storage header stage missing")
    obj = uni/"build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    need(sha(obj/"link.filelist") == report["baseline"]["link_sha256"], "B35 link file list drift")
    recipe = obj/"iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
    expected = report.get("recipe_delta", {}).get("derived_sha256")
    if expected:
        need(sha(recipe) == expected, "B36 recorded C++ derivative drift")
    inspect(uni, board)
    for role, path in (("unixnu",uni),("board",board)):
        verify_checkout(path, PINS[role])
    pins = json.loads((ROOT/"b36/providers.json").read_text())
    for key in ("IOStorageFamily","RamBlock"):
        need(report["staging"][key]["status"] == "PASS", "B36 source stage missing: "+key)
        pin = pins[key]
        verify_checkout(uni/pin["dest"], pin)
    need(shutil.which("llvm-objcopy"), "llvm-objcopy absent: provision native LLVM before launching this step")
    sys.path.insert(0,str(ROOT/"b35"))
    import bootstrap as b35
    cfg = b35.config_for(uni, board)
    env = {k:os.environ[k] for k in ("PATH","HOME","TMPDIR","DEVELOPER_DIR") if k in os.environ}
    env.update(cfg, LC_ALL="C", ZERO_AR_DATE="1", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    device = board/"board/opd2511"
    out = uni/"build/iceland-source-storage"
    archive = out/"libIcelandSourceStorage.a"
    selected = uni/"build/sheng-ufs/libShengUfs.a"
    need(not out.exists() and not selected.exists(), "stale composite output; use fresh runner")
    # B36 native Apple Clang rejects exactly this unsupported warning option.
    # The pinned board source and script stay untouched; execute a recorded derivative.
    original = device/"package/build-iceland-source-storage.py"
    raw = original.read_text()
    old = ", '-Wno-unused-but-set-global'"
    need(raw.count(old) == 1, "storage compatibility patch anchor drift")
    derived = rd/"b38-storage-recipe.py"
    need(not derived.exists(), "stale derivative")
    derived.write_text(raw.replace(old, ""))
    print("B39_STORAGE_RECIPE_DELTA", json.dumps({"original_sha256":sha(original), "derived_sha256":sha(derived), "removed":"-Wno-unused-but-set-global"}), flush=True)
    log = rd/"b37-storage.log"
    with log.open("x") as f:
        rc = subprocess.run([sys.executable,str(derived),
                             "--tree",str(uni),"--device",str(device)], cwd=uni, env=env,
                             stdout=f, stderr=subprocess.STDOUT).returncode
    print(log.read_text(errors="replace")[-6000:],flush=True)
    need(rc == 0, "actual upstream composite recipe failed")
    need(archive.is_file() and selected.is_file() and sha(archive) == sha(selected), "selected archive copy differs")
    need(command(["xcrun","lipo","-archs",archive]) == "arm64e", "wrong archive architecture")
    members = command(["xcrun","ar","-t",archive]).splitlines()
    members = [m for m in members if m not in ("__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64", "__.SYMDEF_64 SORTED")]
    need(len(members)==len(MEMBERS) and set(members)==MEMBERS, "unexpected composite members")
    os.environ.update({k:env[k] for k in ("UNIXNU_XNU_ARCH","UNIXNU_IOS_VERSION")})
    import importlib.util
    spec = importlib.util.spec_from_file_location("b37_target", uni/"scripts/kernel_target.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    selftest()
    decoded=read_archive(archive.read_bytes())
    need(set(decoded)-TOC == MEMBERS, "archive parser/table member mismatch")
    member_evidence={}
    for member in members:
        original=(out/member).read_bytes()
        extracted=subprocess.check_output(["xcrun","ar","-p",str(archive),member])
        entry=decoded[member]
        try:
            evidence=verify_member(entry,original,extracted)
        except ValueError as e:
            print("B39_MEMBER_HOLD",json.dumps({"member":member,"reason":str(e),
                "original_bytes":len(original),"member_bytes":len(entry["payload"]),
                "extracted_bytes":len(extracted),"first_original_bytes_match":entry["payload"][:len(original)]==original,
                "original_sha256":hashlib.sha256(original).hexdigest(),
                "member_sha256":hashlib.sha256(entry["payload"]).hexdigest(),
                "member_data_start":entry["start"],"member_data_end":entry["end"]}),flush=True)
            raise
        mod.check_object(original,member)
        mod.check_object(entry["payload"],member+" archive payload")
        member_evidence[member]=evidence
        print("B39_MEMBER_PASS",member,json.dumps(evidence,sort_keys=True),flush=True)
    defs = set(command(["xcrun","nm","-g","-U","-j",archive]).splitlines())
    need(WANTED <= defs, "missing expected storage definitions: "+", ".join(sorted(WANTED-defs)))
    result = {"status":"B39_STORAGE_ARCHIVE_PASS_LINK_HOLD",
              "archive":selected.relative_to(uni).as_posix(),"sha256":sha(selected),
              "bytes":selected.stat().st_size,"members":members,"symbols":sorted(WANTED),
              "member_evidence":member_evidence,"log_sha256":sha(log),"physical_handoff":"HOLD","link_qualified":False}
    with (rd/"b37-storage-result.json").open("x") as f:
        json.dump(result,f,indent=2)
    print("B39_STORAGE_RESULT",json.dumps(result),flush=True)
if __name__ == "__main__":
    try: main()
    except Exception as e:
        print("B39_STORAGE_HOLD",type(e).__name__,str(e),flush=True)
        sys.exit(1)
