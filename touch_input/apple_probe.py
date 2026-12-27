"""Native B36 compile-only check. No SDK files, objects or compiler output leave the temp tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.request import urlopen

from .hid_declarations import DUMP, HDR, GFX, SOURCE, shape
from . import providers as p
from .providers import need

SDK_HEADERS = (HDR,"HIDDriverKit/IOHIDDeviceTypes.h",GFX)


def public(out, refs):
    """Only use public source bytes matching the checked-in git blob pins."""
    p.sealed(p.HERE/"provider_sources.json","e4005f894d2cd2636bf8f1a1c3046808a772109cf02e99050ea2fbc789fe087b")
    for rel,blob in p.PIN["blobs"].items():
        if rel == GFX:
            continue
        if refs is not None:
            data = (refs/rel).read_bytes()
        else:
            if rel == "NativeHidInput.cpp":
                source = "UniXNU/ShengHidInput/"+p.PIN["ShengHidInput"]+"/"+rel
            else:
                suffix = "IOHIDSystem/"+rel if "/hidsystem/" in rel else "IOHIDFamily/"+Path(rel).name
                source = "apple-oss-distributions/IOHIDFamily/"+p.PIN["IOHIDFamily"]+"/"+suffix
            url = "https://raw.githubusercontent.com/"+source
            with urlopen(url, timeout=20) as response:
                need(response.geturl()==url, "source redirect")
                data = response.read(300000)
        need(hashlib.sha1(b"blob %d\0" % len(data)+data).hexdigest()==blob,"public source drift")
        dest = out/rel
        dest.parent.mkdir(exist_ok=True,parents=True)
        dest.write_bytes(data)
    return out/"NativeHidInput.cpp"


def locate(sdk):
    kernel = sdk/"System/Library/Frameworks/Kernel.framework"
    root = kernel/"Versions/A/Headers"
    if not root.is_dir():
        root = kernel/"Headers"
    inventory = {name:{"in_kernel_headers":(root/name).is_file()} for name in SDK_HEADERS}
    missing = [name for name in SDK_HEADERS if not inventory[name]["in_kernel_headers"]]
    for name in missing:
        inventory[name]["elsewhere_in_sdk"] = False
    # A header in a user framework is not substituted for a missing kernel header.
    if missing:
        def fail(error):
            raise error
        for folder,_,files in os.walk(sdk,onerror=fail):
            for name in missing:
                if Path(name).name in files and ("HIDDriverKit" if name.startswith("HID") else "graphics") in folder:
                    inventory[name]["elsewhere_in_sdk"] = True
    return root,inventory


def visibility(cmd, source, invoke):
    """Probe each include independently, even if another dependency fails first."""
    opts = list(cmd)
    opts[opts.index("-o")+1] = "-"
    opts[opts.index("-c")] = "-E"
    probe = source.with_name("CheckHeaders.cpp")
    probes = [f"#if __has_include(<{name}>)\nOPD_FOUND_{i}\n#endif\n"
              for i,name in enumerate(SDK_HEADERS)]
    probe.write_text("".join(probes)+"OPD_END\n")
    opts[opts.index(str(source))] = str(probe)
    proc = invoke([*opts,"-P"])
    need(proc.returncode==0 and "OPD_END" in proc.stdout.splitlines(),"visibility probe")
    return [name for i,name in enumerate(SDK_HEADERS) if f"OPD_FOUND_{i}" in proc.stdout.splitlines()]


def classify(present, baseline, after):
    if not present:
        return "MISSING_FROM_KERNEL_HEADERS"
    if baseline:
        return "ALREADY_VISIBLE"
    return "NEEDS_KERNEL_INCLUDE_PATH" if after else "PRESENT_BUT_UNRESOLVED"


def native(rd, work, opt, report):
    need(sys.platform=="darwin" and os.geteuid()!=0,"non-root macOS required")
    sys.path.insert(0,str(p.ROOT/"peripherals"))
    import apple_objects as ao
    env = {k:os.environ[k] for k in ("PATH","DEVELOPER_DIR","HOME") if k in os.environ}
    env.update(TMPDIR=str(work),LC_ALL="C",ZERO_AR_DATE="1")

    def query(*cmd):
        return subprocess.check_output(cmd,env=env,stderr=subprocess.PIPE,text=True,timeout=30).strip()

    report["stage"] = "SDK_IDENTITY"
    version = query("xcodebuild","-version")
    sdk = Path(query("xcrun","--sdk","macosx","--show-sdk-path")).resolve()
    report.update(xcode=version,macos_sdk=query("xcrun","--sdk","macosx","--show-sdk-version"),
                  macos_build=query("xcrun","--sdk","macosx","--show-sdk-build-version"),
                  ios_sdk=query("xcrun","--sdk","iphoneos","--show-sdk-version"))
    need(sdk.is_dir() and sdk.name.endswith(".sdk"),"missing SDK")
    headers,report["headers"] = locate(sdk)
    need(version=="Xcode 26.6\nBuild version 17F113" and report["ios_sdk"]=="26.5","Xcode identity drift")
    report["stage"] = "B36"
    uni, board = rd/"unixnu",rd/"board"
    ao.verify_sources(uni)
    cfg = ao.b35.config_for(uni,board)
    env.update(cfg)
    os.environ.update({k:cfg[k] for k in ("UNIXNU_XNU_ARCH","UNIXNU_XNU_TARGET","UNIXNU_IOS_VERSION")})
    target = ao.matrix.helper("hid_target",uni/"scripts/kernel_target.py")
    compiler = ao.matrix.helper("hid_compiler",uni/"scripts/build-sheng-source-drivers.py")
    cpo = uni/"build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo"
    path = cpo.with_suffix(".cpo.json")
    previous = json.loads((rd/"b36-result.json").read_text())
    expected = previous.get("recipe_delta",{}).get("derived_sha256")
    report["recipe_sha256"] = ao.b35.sha(path)
    need(not expected or report["recipe_sha256"]==expected,"B36 recipe changed")
    recipe = json.loads(path.read_text().strip().rstrip(","))
    cc = Path(query("xcrun","--sdk","iphoneos","--find","clang")).resolve()
    need(Path(recipe["directory"]).resolve().is_relative_to(uni) and
         Path(recipe["arguments"][0]).resolve()==cc,"unexpected B36 recipe")
    target.check_object(cpo.read_bytes(),cpo.name)
    report["stage"] = "SOURCE"
    src = public(work/"public",opt.refs)
    # Upstream stages this one header. Expose the actual SDK file in-place.
    tc = sdk/"usr/include/TargetConditionals.h"
    need(tc.is_file(),"TargetConditionals.h missing")
    (src.parent/tc.name).symlink_to(tc)
    obj = work/"NativeHidInput.o"
    extra = ["-I",str(uni/".cache/xnu-work/osfmk"),SOURCE,"-Oz",
             "-Wno-error=missing-designated-field-initializers","-Wno-error=sign-compare"]
    def compile_cmd(use_sdk):
        include = ["-I",str(src.parent)]
        if use_sdk:
            include += ["-idirafter",str(headers)]
        cmd = compiler.compile_command(recipe,src,obj,include,extra)
        need(all(k in cmd for k in ("-c","-nostdlibinc","-mkernel","-fapple-kext",SOURCE)) and
             cmd.count("-o")==1 and cmd[cmd.index("-o")+1]==str(obj) and
             [i for i in cmd if i.startswith("--target=")] in
             (["--target=arm64e-apple-ios27.0"],["--target=arm64e-apple-ios27.0.0"]) and
             not any("sysroot" in i.lower() for i in cmd),"unexpected compiler mode")
        return cmd

    def invoke(cmd):
        return subprocess.run(cmd,env=env,cwd=recipe["directory"],capture_output=True,text=True,timeout=90)

    report["stage"] = "INCLUDE_ORDER"
    for enabled,name in ((False,"baseline"),(True,"with_kernel_headers")):
        cmd = compile_cmd(enabled)
        visible = visibility(cmd,src,invoke)
        cmd[cmd.index("-c")] = "-E"
        cmd[cmd.index("-o")+1] = os.devnull
        result = invoke([*cmd,"-H"])
        missing = re.findall(r"fatal error: '([a-zA-Z0-9_./+-]+)' file not found",result.stderr)
        trace = {Path(i).resolve() for i in re.findall(r"^\.+ (.+)$",result.stderr,re.M)}
        report[name] = dict(rc=result.returncode,visible=visible,first_missing=missing[0] if missing else None,
            sdk_used=[h for h in SDK_HEADERS if (headers/h).resolve() in trace],
            target_conditionals_sdk=tc.resolve() in trace,
            public_device_used=(src.parent/"IOKit/hid/IOHIDDevice.h").resolve() in trace)
    for header,row in report["headers"].items():
        row["resolution"] = classify(row["in_kernel_headers"],header in report["baseline"]["visible"],
                                     header in report["with_kernel_headers"]["visible"])
    final = report["with_kernel_headers"]
    need(not final["rc"] and final["target_conditionals_sdk"] and final["public_device_used"] and
         HDR in final["sdk_used"] and
         GFX in final["sdk_used"],"include closure unconfirmed")
    report["stage"] = "COMPILE_ONLY"
    cmd = compile_cmd(True)
    proc = invoke([*cmd,*DUMP])
    report.update(compiler_rc=proc.returncode,warnings=proc.stderr.count("warning:"))
    need(not proc.returncode,"compiler failure")
    data = obj.read_bytes()
    target.check_object(data,obj.name)
    symbols = p.examine(data)[0]
    layout = shape(proc.stdout,board/"board/opd2511/package/hid-device-26C5035r.json")
    report.update(object_sha256=p.sha(data),shape=layout,local=sorted(symbols["local"] & p.HID),
                  strong=sorted((symbols["defs"]-symbols["weak_defs"]) & p.HID))
    need(layout["dimensions_match"] and set(report["strong"]) >= {s for s in p.HID if s.startswith("_native_")},
         "HID provider or layout changed")
    report["status"] = "OBJECT_ONLY"


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("rd",type=Path)
    arg.add_argument("result",type=Path)
    group = arg.add_mutually_exclusive_group(required=True)
    group.add_argument("--refs",type=Path)
    group.add_argument("--fetch-public",action="store_true",help="only pinned public files on GitHub")
    opt = arg.parse_args()
    report = dict(status="HOLD",admission="HOLD",linked=False,abi_qualified=False,stage="HOST")
    with opt.result.open("x") as f:
        try:
            with tempfile.TemporaryDirectory(prefix="opd-hid-") as tmp:
                native(opt.rd.resolve(),Path(tmp).resolve(),opt,report)
        except (Exception,SystemExit) as exc:
            report.update(status="HOLD",failure_type=type(exc).__name__)
        json.dump(report,f,sort_keys=True,indent=2)
        f.write("\n")
    print(report["status"],report["stage"])
    return int(report["status"]!="OBJECT_ONLY")


if __name__ == "__main__":
    sys.exit(main())
