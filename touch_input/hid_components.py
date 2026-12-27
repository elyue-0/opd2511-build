"""Standalone public HID implementation checks. No kernel linkage, publication or device calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess

from . import hid_family as family
from . import hid_declarations as hd
from . import providers as p
from .providers import need, sealed, sha

CACHE = family.HERE/"src"
STAGE = hd.SDK/"audit3"
FOLDER = CACHE/"IOHIDFamily"
DRIVER = CACHE/"HIDDriverKit/IOHIDInterface.iig"
INTERFACE = FOLDER/"IOHIDInterface.cpp"
SOURCE = FOLDER/"IOHIDDevice.cpp"
HEADER = "HIDDriverKit/IOHIDInterface.h"
FILESET = "DriverKitSharedDefs.h IOHIDDebug.c IOHIDDebug.h IOHIDDescriptorParserPrivate.h IOHIDDevice.cpp " \
          "IOHIDElement.h IOHIDElementPrivate.h IOHIDEventSource.cpp IOHIDEventSource.h IOHIDFamilyPrivate.h " \
          "IOHIDFamilyTrace.h IOHIDInterface.cpp IOHIDInterface.h IOHIDLibUserClient.h"
# Original sections only. Never compile these subsets as a complete family or merge them with full classes.
RANGES = {
    "DeviceMethods": (SOURCE,[(1,29),(31,34),(38,50),(54,58),(68,78),(86,313),(812,862),
        (1278,1284),(1463,1552),(1624,1702),(1866,1992),(2014,2132),(2140,2300),
        (2480,2612),(2771,2846)],"9009018ab673ed722e8a945a6a9b33995f7990680d2da09f45cfeff9f0ad2889"),
    "InterfaceMethods": (INTERFACE,[(1,185),(279,282),(318,370),(390,519),(544,548),(583,597),
        (667,750),(780,798),(905,912)],"b42833af5e8145d1ecaa29be62f117187af90784679b27ddfd287d1ff9f8a5bc")
}
GENERATED = "def37bdc4a1ddaf38532bc9a79f3280a0cc7a1a5ca50125f987a16f6c7873c8e"
MISSING = {"kIOHIDMultipleInterfaceEnabledKey","kIOHIDPropagatePropertyKeys",
           "kIOHIDSpatialBluetoothAccessoryKey","kIOHIDSupportsIOFastPathKey","kIOHIDSupportsInputTopology"}


def verify_inputs():
    tree = json.loads(sealed(hd.SDK/"apple-iohid-tree.json",
        "c04fbbc92cbf24fc98115f303f4e4ef4bdb771d02750ca9524399ad5cd4eba01"))
    pins = {row["path"]:row["sha"] for row in tree}
    sources = [FOLDER/name for name in FILESET.split()]
    sources.extend([DRIVER,CACHE/"IOHIDSystem/OSStackRetain.h",CACHE/"IOHIDSystem/IOKit/hidsystem/IOHIDShared.h"])
    for file in sources:
        data = file.read_bytes()
        need(hashlib.sha1(b"blob %d\0" % len(data)+data).hexdigest()==pins[str(file.relative_to(CACHE))],
             "unverified Apple source "+file.name)
        # The same release's IOHIDDebug.c includes this header. No standalone notice on the header.
        if file.name!="IOHIDDebug.h":
            need(b"Apple Public Source License" in data[:1200] and b"2.0" in data[:1200],"source notice")
    sealed(hd.B33/".cache/xnu-work/libkern/coreanalytics/coreanalytics_shim.cpp",
           "34c8db1f3cd4fb6fe34a32d3f93f354aaa313b6ffa0b08749024df186cdf4592")
    sealed(hd.IIG,hd.IIG_SHA)
    sealed(hd.B33/"scripts/linux/TargetConditionals.h",hd.TC)
    sealed(p.B31/"clang",p.CLANG_SHA)
    sealed(STAGE/"NativeHidInput.o",family.NATIVE)
    manifest = json.loads(sealed(STAGE/"digests.json",
        "7c8d8ad806b39768ad5eb1bc5a53f52eb95bd3d2a4b94b01cca6b025749ab8ef"))
    for rel,digest in manifest.items():
        prefix,path = rel.split("/",1)
        sealed({"$B33":hd.B33,"$OUT":STAGE}[prefix]/path,digest)


def original_subset(out, label):
    file,segments,digest = RANGES[label]
    lines = file.read_bytes().splitlines(True)
    data = b"".join(b"".join(lines[start-1:end]) for start,end in segments)
    need(sha(data)==digest and data.startswith(lines[0]),"changed original excerpts")
    dest = out/(label+".cpp")
    dest.write_bytes(data)
    return dest


def generate(out, env):
    b33 = hd.B33
    src = b33/".cache/xnu-work"
    gen = out/"generated"
    header = gen/HEADER
    header.parent.mkdir(parents=True)
    impl = header.with_suffix(".iig.cpp")
    includes = [STAGE/"iig",b33/"scripts/linux",src/"iokit",src/"osfmk",src/"bsd",
                b33/"build/xnu/obj/bsd",src/"EXTERNAL_HEADERS"]
    subprocess.run([hd.IIG,"--def",DRIVER,"--header",header,"--impl",impl,"--log",out/"iig.log",
                    "--",*["-I"+str(folder) for folder in includes],"-nostdlibinc",
                    "--target=arm64-apple-driverkit","-x","c++","-std=gnu++17","-fno-exceptions",
                    "-fno-rtti","-D__IIG=1","-DPLATFORM_DriverKit=1","-DXNU_PLATFORM_DriverKit=1"],
                   env=env,cwd=out,check=True,timeout=60)
    sealed(header,"103236a4fa917691be60588b356dfd385cafb25a8e60e2622a0c75b0fa81df89")
    sealed(impl,GENERATED)
    return impl


def compare_order(device, consumer):
    need(len(device)==len(consumer)==334,"method count")
    diff = [i for i,(base,derived) in enumerate(zip(device,consumer)) if base!=derived]
    need(diff==[0,1,7,22,190,191,215,275,277,284] and
         all("14NativeHidInput" in consumer[i] for i in diff) and device[284]=="___cxa_pure_virtual",
         "unexpected override or inherited method ordering")
    return dict(identical_inherited=len(device)-len(diff),overrides=len(diff),
                original_binary_checked=False)


def review(records, kernel, old_family, required):
    actual = set()
    for name,r in records.items():
        strong = r["defs"]-r["weak_defs"]
        need(strong<=old_family and not actual&strong,"nonunique or unknown public-source definitions "+name)
        actual.update(strong)
    group = p.dependencies(records,kernel,"DeviceMethods")["group"]
    return dict(strong=len(actual),required_matches=sorted(required&actual),
                required_absent=sorted(required-actual),unresolved_strong=group["unmatched_strong"],
                absent_from_old_family=sorted(set(group["unmatched_strong"])-old_family))


def run(out):
    verify_inputs()
    out.mkdir(parents=True,exist_ok=False)
    env = dict(PATH=os.environ["PATH"],TMPDIR=str(out),LC_ALL="C",ZERO_AR_DATE="1")
    impl = generate(out,env)
    alias = out/"public/IOKit/hid/IOHIDInterface.h"
    alias.parent.mkdir(parents=True)
    alias.symlink_to(INTERFACE.with_suffix(".h"))
    dirs = [out/"public",out/"generated",FOLDER,CACHE/"IOHIDSystem",STAGE/"public",
            STAGE/"public/IOKit/hid",STAGE/"public/IOKit/hidsystem",STAGE/"public/diagnostic",STAGE/"iig"]
    cpp = [*p.compiler(out),"-nostdlibinc"]
    raw = sealed(p.ARCHIVE/"b42-job-160889990466.log",
                 "b760d448438ccaa9359a9515549bf8c5ccf35feb6aa4b822696e8356981c8576")
    cflags = p.arguments(out,p.extract(raw.decode(),"IcelandTouchProbe"),False)
    cc = [a for a in cflags if not str(a).startswith("-I")]+["-nostdlibinc"]
    flags = [*cpp,*["-I"+str(i) for i in dirs],"-idirafter",hd.B33/".cache/xnu-work/iokit"]
    files,records,units = {},{},{}

    def invoke(options, src, *args):
        return subprocess.run([*options,*args,src],cwd=out,env=env,capture_output=True,text=True,timeout=60)

    def build(src, options, diagnostic=False):
        obj = out/(src.stem+".o")
        dep = obj.with_suffix(".d")
        for step in (["-E","-o",os.devnull],["-fsyntax-only"],["-c","-MD","-MF",dep,"-o",obj]):
            result = invoke(options,src,*step)
            need(result.returncode==0,result.stderr[:550])
        warnings = re.findall(r"^.*?:\d+:\d+: warning: (.+)$",result.stderr,re.M)
        if diagnostic:
            need(warnings==["variable 'ret' set but not used [-Wunused-but-set-variable]"],"generated warning")
        else:
            need(all("missing field 'kt_zearly' initializer" in warning for warning in warnings),"new diagnostic")
        obj_bytes = obj.read_bytes()
        records[src.stem] = p.examine(obj_bytes)[0]
        row = records[src.stem]
        units[src.stem] = dict(object_sha256=sha(obj_bytes),source_sha256=sha(src.read_bytes()),
            diagnostic_only=diagnostic,warnings=warnings,imports=len(row["imports"]),
            strong=len(row["defs"]-row["weak_defs"]),weak=len(row["weak_defs"]))
        for path in shlex.split(dep.read_text().replace("\\\n"," "))[1:]:
            path = Path(path)
            root = next(folder for folder in (out,hd.B33,CACHE,STAGE) if path.is_relative_to(folder))
            tag = {out:"out",hd.B33:"b33",CACHE:"official",STAGE:"baseline"}[root]
            files[tag+"/"+str(path.relative_to(root))]=sha(path.read_bytes())
        return obj_bytes

    contract = Path(__file__).with_name("interface_contract.cpp")
    positive = invoke(flags,contract,"-fsyntax-only")
    need(not positive.returncode and not positive.stderr,"HID header contract")
    wrong = out/"wrong_id.cpp"
    wrong.write_text(contract.read_text().replace("IOHIDReportType, UInt32, IOOptionBits);",
                                                 "IOHIDReportType, UInt64, IOOptionBits);"))
    bad = invoke(flags,wrong,"-fsyntax-only")
    need(bad.returncode==1 and sorted(re.findall(r"error: address of overloaded function '(\w+)'",
                                                 bad.stderr))==["getReport","setReport"],"wrong ID width")
    includes = SOURCE.read_text().splitlines(True)
    missing = []
    for line in (35,61):
        probe = subprocess.run([*flags,"-x","c++","-E","-","-o",os.devnull],input=includes[line-1],
                               env=env,cwd=out,capture_output=True,text=True,timeout=60)
        need(probe.returncode==1,"recheck full IOHIDDevice build")
        missing.extend(re.findall(r"fatal error: '([^']+)' file not found",probe.stderr))
    need(missing==["IOKit/IOReporter.h","IOKit/coreanalytics/CoreAnalyticsHub.h"],"include diagnostic")

    event = build(FOLDER/"IOHIDEventSource.cpp",cpp)
    build(FOLDER/"IOHIDDebug.c",cc)
    interface = build(original_subset(out,"InterfaceMethods"),flags)
    device = build(original_subset(out,"DeviceMethods"),[*flags,"-include","IOKit/IOTimerEventSource.h"])
    header = out/"generated"/HEADER
    need(files["out/generated/"+HEADER]==sha(header.read_bytes()),"wrong generated declaration")
    order = compare_order(family.source_order(device,"IOHIDDevice"),
                          family.source_order((STAGE/"NativeHidInput.o").read_bytes()))
    order["slots"] = {name:len(family.source_order(data,name)) for name,data in (
        ("IOHIDEventSource",event),("IOHIDInterface",interface),("IOHIDAsyncReportQueue",device))}
    prior = json.loads(sealed(family.HERE/"audit5/result.json",
        "c70cff60adeb50a917aac9e0ad3325597431a1c4faf5992a8014947eebc97775"))
    required = set(prior["provider"]["unique_strong_matches"])
    kc = family.kc
    raw_kc = sealed(family.STOCK,kc.KC_SHA)
    collection = kc.Mach(raw_kc,0,12)
    old = kc.Mach(raw_kc,collection.files[family.FAMILY][1],11).symbols()[0]
    m1 = kc.Mach(sealed(p.KERNEL,p.KERNEL_SHA),0,2)
    kernel = m1.symbols()[0]
    kpi = set().union(*(row.keys() for row in kc.kpi_sets(m1)[1].values()))
    kc.Mach.symbols.cache_clear()
    strict = review(records,kernel,old,required)
    for name,record in records.items():
        units[name].update(m1_symbols=len(record["imports"]&kernel),m1_any_kpi=len(record["imports"]&kpi))

    # The original source must still fail. Never substitute property keys or discard the failure.
    whole = invoke(flags,INTERFACE,"-fsyntax-only")
    absent = set(re.findall(r"undeclared identifier '(\w+)'",whole.stderr))
    need(whole.returncode==1 and absent==MISSING and "-Wxnu-typed-allocators" in whole.stderr,
         "recheck original interface build")
    generated_flags = [*flags,"-include","IOKit/hid/IOHIDInterface.h"]
    failed = invoke(generated_flags,impl,"-fsyntax-only")
    need(failed.returncode==1 and failed.stderr.count("error:")==1 and
         ":1116:19: error: variable 'ret' set but not used" in failed.stderr,"generated diagnostics changed")
    # Separate diagnostic trial keeps exactly this warning visible. Never count it as a strict object.
    build(impl,[*generated_flags,"-Wno-error=unused-but-set-variable"],True)
    dispatch = records[impl.stem]
    methods = dispatch["imports"]-kernel
    rest = methods-records["InterfaceMethods"]["defs"]
    need(len(methods)==9 and all("_ImplE" in name for name in methods) and len(rest)==2,
         "IIG method contract")
    both = review(records,kernel,old,required)
    data = json.dumps(files,sort_keys=True,indent=2)+"\n"
    need(sha(data.encode())=="493dce436a60911ae91bf1e3dbf4ef736144ceb75c2781ba8c281af0a4817c9a",
         "transitive header drift")
    (out/"inputs.json").write_text(data)
    return dict(status="COMPILE_ONLY",admission="HOLD",linked=False,abi_qualified=False,hardware=False,
                missing_headers=missing,interface_signature_checked=True,wrong_report_id_rejected=True,
                family_commit=p.PIN["IOHIDFamily"],kernel_sha256=p.KERNEL_SHA,stock_sha256=kc.KC_SHA,
                compiler_sha256=p.CLANG_SHA,inputs_sha256=sha(data.encode()),units=units,
                strict=strict,with_diagnostic=both,source_comparison=order,
                iig=dict(header_sha256=sha(header.read_bytes()),strict_success=False,
                         generated_required=len(methods),missing=sorted(rest)),
                complete_interface_built=False,complete_device_built=False,missing_properties=sorted(absent))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out",type=Path)
    output = parser.parse_args().out.resolve()
    value = run(output)
    (output/"result.json").write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
    print(value["status"],value["admission"],value["strict"]["strong"])
