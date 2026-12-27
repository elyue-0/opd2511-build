"""Compile unmodified source with the pinned Apple IIG. Never link, bind or run objects."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess

from . import providers as p
from .providers import need, sealed, sha
from .facts import EVIDENCE
from peripheral_contracts.inputs import B33

SDK = EVIDENCE/"sdk"
IIG = p.ROOT.parent/"b32-tools-work/b32-iqsjf6mo/install/XcodeDefault.xctoolchain/usr/bin/iig"
IIG_SHA = "70bd1b67ec2df4211415baeb7f35e42e0862e24c4478a9f623cea860ca9e6d6a"
XNU = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"
TC = "2dbd9a6885bd6ece5195c2f67c75e29c63bd7519cbbe8b6bcc6ebd279de118b2"
ABI = "76c1f93423c8ca38dbdf30570de2ad602ba0e6c542852717404927ce230e3abe"
HDR = "HIDDriverKit/IOHIDDevice.h"
GFX = "IOKit/graphics/IOGraphicsTypes.h"
DUMP = ["-Xclang","-fdump-record-layouts","-Xclang","-fdump-vtable-layouts"]
SOURCE = "-DNATIVE_HID_SOURCE_API=1"


def slots(dump, name):
    """Clang -fapple-kext emits two leading metadata rows and a trailing vcall offset."""
    row, = re.findall(r"^Vtable for '"+name+r"' \((\d+) entries\)\.\n(.*?)\n\n",dump,re.M|re.S)
    pairs = re.findall(r"^ *(\d+) \| (.+)$",row[1],re.M)
    need([int(i) for i,_ in pairs] == list(range(int(row[0]))), "incomplete vtable "+name)
    values = [x for _,x in pairs]
    need(values[:2] == ["offset_to_top (0)",name+" RTTI"] and values[-1] == "vcall_offset (0)",
         "unexpected metadata "+name)
    methods = values[2:-1]
    need(all("::" in m and "(" in m for m in methods), "unexpected non-method row "+name)
    return len(methods),sha("\n".join(methods).encode())


def shape(dump, path):
    abi = json.loads(sealed(path,ABI))
    result = {}
    for name in ("IOService","IOHIDDevice","NativeHidInput"):
        count, digest = slots(dump,name)
        layout, = re.findall(r"^ *0 \| class "+name+r"\n(?: *\d+ \| [^\n]+\n)+ *\| "
                             r"\[sizeof=(\d+), dsize=\d+, align=(\d+),",dump,re.M)
        result[name] = dict(size=int(layout[0]),alignment=int(layout[1]),slots=count,
                            method_text_sha256=digest)
    # Compare all three source dimensions and the ordered method text fingerprints.
    # Clang spelling differences can change this value without changing a binary ABI.
    result["same_as_b31_dump"] = sha(json.dumps(result,sort_keys=True).encode()) == (
        "a30989610e13f10f094f73a780b31f9cdfcc7a798950f6b788b825db57b25346")
    result["dimensions_match"] = (
        result["IOHIDDevice"]["size"] == int(abi["instance_size"],16) and
        result["IOService"]["slots"] == abi["base_slots"] and
        result["IOHIDDevice"]["slots"] == result["NativeHidInput"]["slots"] == len(abi["slots"]))
    result["target_family_checked"] = False
    result["abi_qualified"] = False
    return result


def generate(out, public, b33, env):
    raw = out/"iig"
    prefix = raw/"HIDDriverKit"
    prefix.mkdir(parents=True)
    definition = prefix/"IOHIDDevice.iig"
    definition.write_bytes(sealed(SDK/"raw/HIDDriverKit/IOHIDDevice.iig",
        "a0f104f0e3c10023b58707ae92f24d5ca4edf58528a776ed0932b3b785dca94d"))
    # The same pinned public IOHIDDeviceTypes.h satisfies both include namespaces.
    (prefix/"IOHIDDeviceTypes.h").write_bytes((public/"IOKit/hid/IOHIDDeviceTypes.h").read_bytes())
    src = b33/".cache/xnu-work"
    sealed(IIG,IIG_SHA)
    for tc in ("scripts/linux/TargetConditionals.h",".cache/fakeroot/usr/include/TargetConditionals.h"):
        sealed(b33/tc,TC)
    need(subprocess.check_output(["git","-C",src,"rev-parse","HEAD"],env=env,text=True).strip() == XNU,
         "XNU source changed")
    for name,digest in {
        "OSAction.iig":"d1f61a6e9db58d34a3a77880e6262d92e514968d4b1f60be736fe830b90f4f2e",
        "IOService.iig":"08e96526923bb2a34d8a5f9db09689e855dfb30fa1d6e732d9c00ad8d20b58cc",
        "IOTypes.h":"f9cdd0f877589fe98b1dba6d3566c7ed6a2122ff1fac199ad6a4737c3a19f2d5",
    }.items():
        sealed(src/"iokit/DriverKit"/name,digest)
    includes = [raw,b33/"scripts/linux",src/"iokit",src/"osfmk",src/"bsd",b33/"build/xnu/obj/bsd",
                src/"EXTERNAL_HEADERS"]
    subprocess.run([IIG,"--def",definition,"--header",raw/HDR,"--impl",prefix/"IOHIDDevice.iig.cpp",
                    "--framework-name","HIDDriverKit","--log",out/"iig.log","--",
                    *["-I"+str(i) for i in includes],"-nostdlibinc","--target=arm64-apple-driverkit",
                    "-x","c++","-std=gnu++17","-fno-exceptions","-fno-rtti","-D__IIG=1",
                    "-DPLATFORM_DriverKit=1","-DXNU_PLATFORM_DriverKit=1"],
                   cwd=out,env=env,check=True,timeout=60)
    sealed(raw/HDR,"26c9de94665f58edc6020e1d50290c718b7ecdfacf5f580a6d72f5aabc7b9f18")
    return raw


def run(out):
    out.mkdir(parents=True,exist_ok=False)
    env = dict(PATH=os.environ["PATH"],LC_ALL="C",TMPDIR=str(out),ZERO_AR_DATE="1",
               GIT_ALLOW_PROTOCOL="",GIT_NO_LAZY_FETCH="1")
    public = out/"public"
    source = p.headers(public)
    flags = [*p.compiler(out),"-nostdlibinc",SOURCE,"-I",public,"-I",public/"diagnostic"]
    def invoke(*extra):
        return subprocess.run([*flags,*extra,source],cwd=out,env=env,capture_output=True,text=True,timeout=90)
    control = invoke("-E","-o",os.devnull)
    need(control.returncode==1 and "fatal error: '"+HDR+"' file not found" in control.stderr,
         "public-only negative control changed")
    raw = generate(out,public,B33,env)
    flags += ["-I",raw]
    for extra in (["-E","-o",os.devnull],["-fsyntax-only"]):
        check = invoke(*extra)
        need(not check.returncode,check.stderr[:500])
    obj = out/"NativeHidInput.o"
    dep = out/"inputs.d"
    unit = invoke("-c",*DUMP,"-MD","-MF",dep,"-o",obj)
    (out/"diagnostics.log").write_text(unit.stderr.replace(str(out),"$OUT"))
    need(not unit.returncode,"object compile failed")
    inputs = [Path(t) for t in shlex.split(dep.read_text().replace("\\\n"," "))[1:]]
    need({source,raw/HDR,raw/"HIDDriverKit/IOHIDDeviceTypes.h",public/"diagnostic"/GFX,
          public/"IOKit/hid/IOHIDDevice.h"} <= set(inputs),"unexpected include precedence")
    fingerprints = {}
    for path in inputs:
        root = out if path.is_relative_to(out) else B33
        rel = ("$OUT/" if root==out else "$B33/")+str(path.relative_to(root))
        fingerprints[rel] = sha(path.read_bytes())
    manifest = json.dumps(fingerprints,sort_keys=True,indent=2)+"\n"
    (out/"digests.json").write_text(manifest)
    record = p.examine(obj.read_bytes())[0]
    kernel,base,_ = p.archived_inputs()
    log = p.examine(sealed(p.CACHE/"run2/IcelandPowerLog.o",
        "fb4ce0d151f8f763f87199440533a69d5a0861a965540e5b33f99e630b66c07a"))[0]
    group = p.dependencies(base|{"IcelandPowerLog":log,"NativeHidInput":record},
                           kernel,"IcelandTouchProbe")["group"]
    need(sha(manifest.encode())=="7c8d8ad806b39768ad5eb1bc5a53f52eb95bd3d2a4b94b01cca6b025749ab8ef",
         "transitive compile input drift")
    return dict(status="COMPILE_ONLY",admission="HOLD",linked=False,apple_sdk_used=False,
                xnu=XNU,iig_sha256=IIG_SHA,linux_target_conditionals_sha256=TC,compiler_sha256=p.CLANG_SHA,
                family_commit=p.PIN["IOHIDFamily"],source_commit=p.PIN["ShengHidInput"],
                kernel_sha256=p.KERNEL_SHA,public_only_missing=HDR,generated_sha256=sha((raw/HDR).read_bytes()),
                inputs=len(fingerprints),manifest_sha256=sha(manifest.encode()),shape=shape(
                    unit.stdout,p.BOARD/"hid-device-26C5035r.json"),
                object_sha256=sha(obj.read_bytes()),warnings=unit.stderr.count("warning:"),
                strong=sorted((record["defs"]-record["weak_defs"]) & p.HID),
                local=sorted(record["local"] & p.HID),unmatched_strong=group["unmatched_strong"],
                unmatched_weak_only=group["unmatched_weak_only"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out",type=Path)
    output = parser.parse_args().out.resolve()
    value = run(output)
    (output/"result.json").write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
    print(value["status"],value["object_sha256"],"unmet",len(value["unmatched_strong"]))
