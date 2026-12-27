"""Offline arm64e provider audit. No firmware access, module editing or kernel link."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from struct import unpack_from
import subprocess
import sys
from zipfile import ZipFile

from . import facts
from entry_optical.panel.snapshot import ROOT, need, sealed

# Reuse the existing WSL kernel recipe and exact Mach-O weak/strong classifier.
CONTRACTS = ROOT/"peripheral_contracts"
sys.path.insert(0,str(CONTRACTS))
try:
    from inputs import B31, BOARD, CLANG_SHA, KERNEL, KERNEL_SHA, extract
    from check import arguments
    from symbols import compare, dependencies, examine
finally:
    sys.path.pop(0)

HERE = Path(__file__).resolve().parent
CACHE = facts.EVIDENCE/"providers"
PIN = json.loads((HERE/"provider_sources.json").read_text())
ARCHIVE = Path(os.environ.get("OPD_BUILD_EVIDENCE","/mnt/e/OPD2511/evidence"))
REFS = Path(os.environ.get("OPD_TOUCH_PROVIDER_REFS",CACHE/"refs"))
LOG = "_iceland_power_log"
HID = {"__GLOBAL__sub_I_NativeHidInput.cpp","_native_hid_input_allocate","_native_hid_touch_allocate"}
FW = {"_iceland_touch_fw","_iceland_touch_fw_size"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def selected_logger(source):
    """Keep the actual headers, linkage, declarations, implementation and license line."""
    start = source.index('extern "C" void iceland_power_log(')
    end = source.index('extern "C" void iceland_power_probe(',start)
    prefix = source[:source.index('extern "C" {')]
    declarations = [line for line in source[:start].splitlines(keepends=True)
                    if line.startswith(("void opd2513_log_putc(","void iceland_power_log("))]
    need(len(declarations)==3 and declarations[0]==declarations[2],"unexpected log declarations")
    return prefix+'extern "C" {\n'+"".join(declarations[:2])+'}\n'+source[start:end]


def compiler(out):
    """Take only -D/-U data from the sealed command record, never run logged commands."""
    raw = sealed(ARCHIVE/"b42-job-160889990466.log",
                 "b760d448438ccaa9359a9515549bf8c5ccf35feb6aa4b822696e8356981c8576")
    need(sha((B31/"clang++").read_bytes())==CLANG_SHA,"compiler drift")
    opts = arguments(out,extract(raw.decode(),"IcelandTouchProbe"),True)
    return [str(a) for a in opts if not str(a).startswith("-I")]


def cstring(obj,label):
    """Resolve the local format literal. Equivalent strings may have different labels."""
    data = obj.read_bytes()
    symbols = subprocess.check_output(["llvm-nm-22","-n",obj],text=True)
    address, = [int(v.split()[0],16) for v in symbols.splitlines() if v.split()[-1]==label]
    pos=32
    for _ in range(unpack_from("<I",data,16)[0]):
        command,n = unpack_from("<II",data,pos)
        if command==0x19:
            for i in range(unpack_from("<I",data,pos+64)[0]):
                name,seg,base,length,offset = unpack_from("<16s16sQQI",data,pos+72+80*i)
                if name.rstrip(b"\0")==b"__cstring" and seg.rstrip(b"\0")==b"__TEXT" and base<=address<base+length:
                    start=offset+address-base
                    return data[start:data.index(b"\0",start,offset+length)].decode("ascii")
        pos+=n
    raise ValueError("unresolved logger string literal")


def function(obj):
    trace=subprocess.check_output(["llvm-objdump-22","--disassemble-symbols="+LOG,"-r",obj],text=True)
    lines=re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+",trace,re.M)
    offsets=[int(x,16) for x,_ in lines]
    need(offsets and offsets==list(range(offsets[0],offsets[0]+4*len(lines),4)),"log instruction range")
    machine=b"".join(int(word,16).to_bytes(4,"little") for _,word in lines)
    rel=[]
    for addr,kind,target in re.findall(r"^\s*([0-9a-f]+):\s+(ARM64_RELOC_\w+)\s+(\S+)",trace,re.M):
        if target.startswith("l_.str"):
            target=cstring(obj,target)
            need(target=="%s","IOLog format string")
        rel.append([int(addr,16)-offsets[0],kind,target])
    need(len(lines)==47 and len(rel)==12 and all(0<=r[0]<len(machine) for r in rel),"log code profile")
    return dict(instructions=len(lines),code_sha256=sha(machine),relocations=rel)


def logger(out,flags,env,kernel,base):
    src=BOARD/"power/IcelandPlatformPower.cpp"
    original=sealed(src,"7b0c92232ed268e0797c47c0b8d23f25908f5d8bcc125206a92fc13a4cdae3b7").decode()
    recipe=sealed(BOARD/"power/build_power.py",
                  "5128aa85bbe463f3b69784366d6049aea40924bb3662c5119576046514c29f9b").decode()
    need("compile_cpp(power_dir / 'IcelandPlatformPower.cpp', plat_o, inc_flags)" in recipe,
         "power build path")
    part=out/"IcelandPowerLog.cpp"
    part.write_text(selected_logger(original))
    records,profiles={},[]
    for file in (src,part):
        obj=out/(file.stem+".o")
        subprocess.run([*flags,"-c",file,"-o",obj],env=env,cwd=out,check=True)
        records[file.stem]=examine(obj.read_bytes())[0]
        profiles.append(function(obj))
    need(profiles[0]==profiles[1],"logger instruction/relocation difference")
    small=records[part.stem]
    strong=small["imports"]-small["weak_imports"]
    need(small["defs"]=={LOG} and not small["weak_defs"] and
         strong=={"_vsnprintf","_IOLog","___stack_chk_fail","___stack_chk_guard"} and
         strong<=kernel and small["weak_imports"]=={"_opd2513_log_putc"},"standalone logger closure")
    result={}
    for name,r in records.items():
        need(LOG in r["defs"] and LOG not in r["weak_defs"],"missing logger provider")
        result[name]=dependencies(base|{name:r},kernel,"IcelandTouchProbe")["group"]
    need(set(result[part.stem]["unmatched_strong"])==FW|HID,"unexpected minimal dependencies")
    need(len(result[src.stem]["unmatched_strong"])==14,"changed full power dependency count")
    archive=out/"libOPDTouchLog.a"
    obj=out/(part.stem+".o")
    subprocess.run(["llvm-ar-22","--format=darwin","rcsD",archive,obj],env=env,cwd=out,check=True)
    listing=subprocess.check_output(["llvm-ar-22","t",archive],text=True,env=env).splitlines()
    need(listing==[obj.name] and subprocess.check_output(["llvm-ar-22","p",archive,obj.name],env=env)==obj.read_bytes(),
         "archive payload")
    return dict(provider=LOG,group=result,implementation=profiles[1],strong_dependencies=sorted(strong),
                optional=sorted(small["weak_imports"]),archive_sha256=sha(archive.read_bytes()))


def archived_inputs():
    """Return pinned JSON diagnostics, never the original touch firmware or container."""
    with ZipFile(ARCHIVE/"peripherals-52076903323.zip") as z:
        raw=z.read("result.json")
    need(sha(raw)=="55cf8d4f895e19125354c2a9d2a44fdd500894938947b53630895fbfd59e8814","Apple archive drift")
    apple=json.loads(raw)
    need(apple["status"]=="OBJECTS_PASS" and apple["target"]=="arm64e-apple-ios27.0" and
         apple["linked"] is False,"Apple object qualification")
    board=facts.objects()
    base={name:examine(sealed(facts.OBJECTS/(name+".o"),digest))[0] for name,digest in facts.DIGESTS.items()}
    compare(apple["units"]["touch/IcelandTouchProbe.cpp"],base["IcelandTouchProbe"])
    need(sha(KERNEL.read_bytes())==KERNEL_SHA==board["kernel_sha256"],"M1 drift")
    k=set(subprocess.check_output(["llvm-nm-22","-gjU",KERNEL],text=True).splitlines())
    state=dependencies(base,k,"IcelandTouchProbe")["group"]
    need(set(state["unmatched_strong"])==FW|HID|{LOG},"historical group drift")
    return k,base,state


def firmware_contract(recipe):
    raw=sealed(ARCHIVE/"touch-parser.json",
               "7b31cd0e3df92cd8ce4676108159095415fae6dd736b4acd76e4284b7d2e6536")
    metadata=json.loads(raw)
    need(all(".globl "+name in recipe for name in FW) and "fw_data = fw_raw[0x50:]" in recipe
         and ".long {len(fw_data)}" in recipe,"firmware provider definition")
    need(metadata["identical"] and metadata["crc_matches"] and metadata["prefix"]==80 and
         metadata["suffix"]==128 and metadata["bytes"]==258048,"historical parser scope")
    need(metadata["hardware"]=="HOLD" and not metadata["signed_image_qualified"],
         "reassess firmware qualification")
    raw_size=metadata["prefix"]+metadata["bytes"]+metadata["suffix"]
    return dict(symbols=sorted(FW),source="build_touch.py generated iceland_touch_fw.o",
                archived_payload_bytes=metadata["bytes"],recipe_bytes=raw_size-80,
                unqualified_suffix_bytes=metadata["suffix"],image_signed_qualified=False,
                payload_read=False,assembly_generated=False)


def headers(stage):
    """Stage verified public headers only. No files from the host SDK are copied."""
    need(facts.dependency()["submodule"]==PIN["ShengHidInput"] and
         PIN["blobs"]["NativeHidInput.cpp"]==facts.HID_BLOB,"HID source pin")
    lock=sealed(BOARD.parent/"unixnu.lock",
                "c014d043bc1b83a28aa51f6cd4e8d554d0594325bb0ff79ec5536cb317babba3").decode()
    need('[source."IOHIDFamily"]\ncommit = "'+PIN["IOHIDFamily"]+'"' in lock,"IOHID pin")
    for name,digest in PIN["blobs"].items():
        rel=Path(name)
        need(not rel.is_absolute() and ".." not in rel.parts,"invalid header path")
        data=(REFS/rel).read_bytes()
        need(hashlib.sha1(b"blob %d\0" % len(data)+data).hexdigest()==digest,"public blob drift "+name)
        dest=stage/"diagnostic"/rel if rel.parent.name=="graphics" else stage/rel
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(data)
    return stage/"NativeHidInput.cpp"


def hid_probe(out,flags,env,sdk):
    public=out/"public"
    source=headers(public)
    text=source.read_text()
    need("OSDefineMetaClassAndStructors(NativeHidInput,IOHIDDevice)" in text and
         all('IOService *'+key[1:]+'(void)' in text for key in HID if key.startswith("_native_")),
         "missing public definition")
    probe=sealed(BOARD/"touch/IcelandHidProbe.cpp",
                 "2eea85b8a1ee91c9e81d442a439702dca6303b629c7826bec9401c83ea140e7a").decode()
    need('__asm__("__GLOBAL__sub_I_NativeHidInput.cpp")' in probe,"initializer reference")
    abi=json.loads(sealed(BOARD/"hid-device-26C5035r.json",
        "76c1f93423c8ca38dbdf30570de2ad602ba0e6c542852717404927ce230e3abe"))
    report=dict(symbols=sorted(HID),source="NativeHidInput.cpp",
                family_commit=PIN["IOHIDFamily"],public_graphics_commit=PIN["IOGraphics"],
                sdk_supplied=bool(sdk),target_family_checked=False,
                required_target_kernelcache_sha256=abi["kernelcache_sha256"],
                object_built=False,initializer_external_verified=False)
    command=[*flags,"-DNATIVE_HID_SOURCE_API=1","-I",public]
    if sdk:
        kernel_headers=sdk.resolve()/"System/Library/Frameworks/Kernel.framework/Versions/A/Headers"
        for path in ("HIDDriverKit/IOHIDDevice.h","IOKit/graphics/IOGraphicsTypes.h"):
            need((kernel_headers/path).is_file(),"SDK missing "+path)
        command.extend(["-idirafter",kernel_headers])
    else:
        # Public graphics headers are a dependency diagnostic only.
        command.extend(["-I",public/"diagnostic"])
    # Never compile through a preprocessor failure. The development compiler
    # can assert on incomplete C++ class layouts after a missing header.
    pre=subprocess.run([*command,"-E",source,"-o",os.devnull],capture_output=True,text=True,env=env,cwd=out)
    (out/"preprocess.log").write_text(pre.stderr.replace(str(out),"$OUT"))
    if pre.returncode:
        missing=re.findall(r"fatal error: '([^']+)' file not found",pre.stderr)
        need(missing and pre.returncode==1,"unexpected preprocessor failure")
        report.update(status="MISSING_HEADER",first_missing=missing[0])
        return report
    dest=out/"NativeHidInput.o"
    compiled=subprocess.run([*command,"-c",source,"-o",dest],capture_output=True,text=True,env=env,cwd=out)
    (out/"compile.log").write_text(compiled.stderr.replace(str(out),"$OUT"))
    if compiled.returncode:
        report.update(status="COMPILE_FAILED",compiler_rc=compiled.returncode)
        return report
    symbols=examine(dest.read_bytes())[0]
    external=symbols["defs"] & HID
    report.update(status="OBJECT_ONLY",object_built=True,provided_external=sorted(external),
                  local_names=sorted(symbols["local"] & HID),
                  initializer_external_verified="__GLOBAL__sub_I_NativeHidInput.cpp" in external)
    return report


def run(out,sdk=None):
    out=out.resolve()
    out.mkdir(parents=True,exist_ok=False)
    env={"PATH":os.environ["PATH"],"TMPDIR":str(out),"LC_ALL":"C","ZERO_AR_DATE":"1"}
    kernel,base,state=archived_inputs()
    flags=compiler(out)
    recipe=sealed(BOARD/"touch/build_touch.py",
                  "4445c92b10e12ecaa0c95c20c797bb06d808e971b4fd84e3ff68985842ce4a18").decode()
    need("make_late(objcopy, hid_obj, hid_late" in recipe and "hid-device-26C5035r.json" in recipe,
         "reassess target-family qualification")
    result=dict(admission="HOLD",status="OBJECT_DIAGNOSTICS_ONLY",linked=False,
                hardware_exercised=False,compiler_sha256=CLANG_SHA,kernel_sha256=KERNEL_SHA,
                apple_imports_exports_matched="IcelandTouchProbe",original=state,
                logger=logger(out,flags,env,kernel,base),firmware=firmware_contract(recipe),
                hid=hid_probe(out,flags,env,sdk))
    (out/"providers.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True,help="New private build directory")
    parser.add_argument("--sdk",type=Path,help="Optional local macOS SDK root for a source-only object check")
    opts=parser.parse_args()
    result=run(opts.out,opts.sdk)
    remaining=result["logger"]["group"]["IcelandPowerLog"]["unmatched_strong"]
    print(json.dumps(dict(admission=result["admission"],linked=False,remaining=remaining,
                          hid=result["hid"],firmware=result["firmware"]),indent=2))
