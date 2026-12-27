"""Match the six touch objects to public fileset symbols and declared KPI metadata only."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
from struct import unpack_from
import subprocess
import uuid

from offline import check_security_kc as kc
from . import providers as p
from .hid_declarations import B33, SDK
from .providers import need, sealed, sha

HERE = SDK.parent/"family"
STOCK = p.ROOT.parent/"m1-work/stock/ipsw/26C5035r/kernelcache.decompressed"
FAMILY = "com.apple.iokit.IOHIDFamily"
NATIVE = "5fdfe7fe553f9878485056859efa080ce9bb80c587b35e0ad40af3f2c122bc4e"
REPORT = "333a047ab2502906eabb127c333007311290a776bb0fa53ac4feff79de12bcac"
CPP = "1e4fffbff8e43d721c538f7a57ec684050a03f4ed80df837ec96c7cc807eeaed"
VT = "__ZTV11IOHIDDevice"


def metadata(image, export_only=True):
    """Return nlist rows in table order. Addresses are used only for symbol spacing."""
    data = image.data
    st,n,strings,size = unpack_from("<4I",data,image.commands[2])
    need(st+16*n<=strings and strings+size<=len(data),"string table bounds")
    first,end = (0,n)
    if export_only:
        image.symbols()  # validate LINKEDIT and symbol ranges before walking public definitions
        _,_,first,count = unpack_from("<4I",data,image.commands[11])
        end = first+count
    rows = []
    for i in range(first,end):
        index,kind,section,desc,value = unpack_from("<IBBHQ",data,st+16*i)
        need(index<size,"string index")
        pos = strings+index
        name = data[pos:data.index(0,pos,strings+size)].decode()
        rows.append((name,kind,section,desc,value))
    return rows


def stock_table(image, required):
    rows = metadata(image)
    strong = {name for name,kind,sect,desc,_ in rows if kind==0x0f and sect and not (desc & 0x80)}
    need((required|{VT}) <= strong,"missing strong external")
    tab, = [row for row in rows if row[0]==VT]
    span,following = min((value-tab[4],name) for name,_,sect,_,value in rows
                         if sect==tab[2] and value>tab[4])
    need(following=="__ZTVN11IOHIDDevice9MetaClassE","public symbol order changed")
    counts = unpack_from("<18I",image.data,image.commands[11])
    return dict(next_public_symbol=following,extent_upper_bound=span,
                external_relocations=counts[15],local_relocations=counts[17],
                target_method_order_verified=False,target_instance_size_verified=False)


def source_order(data, class_name="NativeHidInput"):
    """Only the public-source .o has name-bearing per-slot relocations. Never read KC table data."""
    from types import SimpleNamespace
    p.examine(data)
    at,sections,commands = 32,[],{}
    for _ in range(unpack_from("<I",data,16)[0]):
        cmd,length = unpack_from("<II",data,at)
        if cmd==0x19:
            for j in range(unpack_from("<I",data,at+64)[0]):
                sections.append(unpack_from("<16s16sQQIIII",data,at+72+80*j))
        elif cmd==2:
            commands[2]=at+8
        at += length
    rows = metadata(SimpleNamespace(data=data,commands=commands),False)
    encoded = str(len(class_name))+class_name
    tab, = [r for r in rows if r[0]=="__ZTV"+encoded]
    stop, = [r for r in rows if r[0]=="__ZTVN"+encoded+"9MetaClassE"]
    need(tab[2]==stop[2] and tab[2]>0,"different object sections")
    section,segment,address,size,_,_,reloc,nrel = sections[tab[2]-1]
    need((section.rstrip(b"\0"),segment.rstrip(b"\0"))==(b"__const",b"__DATA"),"object table section")
    low,high = tab[4]-address+16,stop[4]-address-8
    need(0<low<high<=size and (high-low)%8==0 and reloc+8*nrel<=len(data),"object table bounds")
    refs = {}
    for j in range(nrel):
        offset,info = unpack_from("<II",data,reloc+8*j)
        if low<=offset<high:
            need(offset%8==0 and offset not in refs and ((info>>24)&15)==14 and
                 (info&0xffffff)<len(rows),"object slot metadata")
            refs[offset] = rows[info & 0xffffff][0]
    need(sorted(refs)==list(range(low,high,8)),"incomplete source relocation order")
    return [refs[i] for i in sorted(refs)]


def group(stage):
    report = json.loads(sealed(stage/"result.json",REPORT))
    data = sealed(stage/"NativeHidInput.o",NATIVE)
    need(report["object_sha256"]==sha(data) and report["kernel_sha256"]==p.KERNEL_SHA,"input mismatch")
    kernel,records,_ = p.archived_inputs()
    native = p.examine(data)[0]
    logger = p.examine(sealed(p.CACHE/"run2/IcelandPowerLog.o",
        "fb4ce0d151f8f763f87199440533a69d5a0861a965540e5b33f99e630b66c07a"))[0]
    records.update(IcelandPowerLog=logger,NativeHidInput=native)
    status = p.dependencies(records,kernel,"IcelandTouchProbe")["group"]
    need(status["unmatched_strong"]==report["unmatched_strong"],"closure drift")
    required = (native["imports"]-native["weak_imports"]) & set(status["unmatched_strong"])
    need(len(required)==76 and all("IOHIDDevice" in k for k in required),"wrong HID subset")
    direct = set().union(*(r["imports"]-r["weak_imports"] for r in records.values()))
    direct -= set().union(*(r["defs"] for r in records.values()))
    order = source_order(data)
    self_symbols = native["defs"]|native["local"]
    need(not (set(order)-kernel-required-self_symbols),"unclassified source method")
    shape = report["shape"]
    need(len(order)==shape["NativeHidInput"]["slots"]==shape["IOHIDDevice"]["slots"],"slot count")
    return direct,required,order,shape


def unique_owners(data, collection, needed, ids):
    owners = defaultdict(list)
    modules = {}
    for bid,(_,base) in collection.files.items():
        image = kc.Mach(data,base,2 if bid=="com.apple.kernel" else 11)
        for symbol in image.symbols()[0]&needed:
            owners[symbol].append(bid)
        if bid in ids or bid=="com.apple.kernel":
            modules[bid]=image
        kc.Mach.symbols.cache_clear()
    need(set(owners)==needed and all(o==[FAMILY] for o in owners.values()),"nonunique family symbols")
    return modules


def dependencies(meta, ids, modules, stock, m1):
    oldsets,oldnames = kc.kpi_sets(stock)
    m1sets,m1names = kc.kpi_sets(m1)
    versions = kc.dependencies(meta,ids,m1sets)
    need(all(row["stock_version_ok"] and row.get("m1_kpi_version_ok",True) for row in versions),
         "dependency version mismatch")
    required,unlisted,rows = set(),set(),{}
    m1exports = m1.symbols()[0]
    for bid in ids:
        if meta[bid].get("OSKernelResource"):
            need(bid in oldsets and bid in m1sets,"missing KPI resource")
            continue
        image = modules[bid]
        need(meta[bid]["OSBundleUUID"]==image.uuid.bytes,"bundle UUID mismatch")
        deps = kc.libraries(meta[bid])
        direct = {k:modules[k].symbols()[0] for k in deps if k in modules}
        def lookup(index):
            return {sym:target for name in deps for sym,target in index.get(name,{}).items()}
        _,strong,weak = image.symbols()
        stats = kc.summarize(strong,m1exports,stock.symbols()[0],lookup(m1names),lookup(oldnames),direct)
        need(not stats["absent_stock_kpi_and_dependencies"] and not stats["alias_disagreements"],
             "stock metadata drift")
        required.update(strong)
        unlisted.update(stats["m1_unlisted"])
        rows[bid] = dict(version=meta[bid]["CFBundleVersion"],strong=len(strong),weak=len(weak),
                         stock_declared=stats["stock_kpi"],m1_declared=stats["m1_kpi"],
                         absent_m1_external=stats["absent_m1_external_and_dependencies"],
                         m1_unlisted=len(stats["m1_unlisted"]),reserved=stats["m1_unlisted_reserved"])
    all_names = set().union(*(v.keys() for v in m1names.values()))
    return (dict(modules=rows,versions=versions,distinct_strong=len(required),
                 missing_any_m1_kpi=sorted(unlisted-all_names),missing_declared_m1_kpi=sorted(unlisted),
                 stock_kpi_versions=sorted({oldsets[k]["CFBundleVersion"] for k in ids if k in oldsets}),
                 m1_kpi_versions=sorted({m1sets[k]["CFBundleVersion"] for k in ids if k in m1sets})),all_names)


def platform_exports(family_gap, direct_gap, stock, m1_exports):
    """Expand only the original Makefile's variable definitions. No targets build or write."""
    config = B33/".cache/xnu-work/config"
    makefile = sealed(config/"Makefile","016764263b14ef269e6b29148bf15be73c0abb8ac3fedb541122b7f1147ccc6e")
    lines = makefile.decode().splitlines(True)
    extract = "".join(lines[25:33]+lines[41:51])
    probe = extract+"\n$(info SELECTED $(EXPORTS_FILES))\n.PHONY: inspect\ninspect:;\n"
    def selected(platform):
        output = subprocess.check_output(["make","-nrR","--no-print-directory","-f","-","inspect",
                    "CURRENT_ARCH_CONFIG_LC=arm64","SOURCE=.","PLATFORM="+platform],input=probe,
                    env=dict(LC_ALL="C",PATH="/usr/bin:/bin"),text=True,cwd=config)
        names, = re.findall(r"^SELECTED (.+)$",output,re.M)
        return set(names.split())
    mac,ios = selected("MacOSX"),selected("iPhoneOS")
    hashes = {
        "BSDKernel":"6e78e35006eccf894251baf8b7a00cf7d939a95651057c04094b7cd19c232dab",
        "IOKit":"c0dd1fc59d160db86e67c4a8f4f0d679c8d6588f607dd9bbc7a4c97e55f63b8e",
        "Libkern":"b976447ee35a71cf71c51b3aae1fc4830711930b763fe6480f9ec8bf33ef97a7",
        "Private":"1ca9c5f3f3f52b21204394ae011130b77a6ebb72b15ed051f463e526e91823d3",
        "Unsupported":"8d5de59ac1b4f862d9c3456955079a27ed47878286e17b2b015b8654cc06537d"}
    suffix = ".arm64.MacOSX.exports"
    need(ios<=mac and mac-ios=={name+suffix for name in hashes},"platform selection drift")
    _,kpis = kc.kpi_sets(stock)
    counts,seen = {},set()
    for name,digest in hashes.items():
        blob = sealed(config/(name+suffix),digest)
        index = kpis["com.apple.kpi."+("bsd" if name=="BSDKernel" else name.lower())]
        matches = set()
        for line in blob.decode().splitlines():
            symbol,_,alias = line.partition("#")[0].strip().partition(":")
            if symbol not in family_gap|direct_gap:
                continue
            need(symbol not in seen and index.get(symbol)==(alias or symbol) and
                 (alias or symbol) in m1_exports,"ambiguous symbol, KPI or target")
            seen.add(symbol)
            matches.add(symbol)
        counts[name] = dict(family=len(matches&family_gap),direct=len(matches&direct_gap))
    return dict(arm64_macos_only=counts,absent_family=sorted(family_gap-seen),
                absent_direct=sorted(direct_gap-seen),applied_to_m1=False)


def run(stage):
    direct,required,order,shape = group(stage)
    data = sealed(STOCK,kc.KC_SHA)
    collection = kc.Mach(data,0,12)
    info = collection.plist("__PRELINK_INFO","__info")
    need(uuid.UUID(bytes=info["_PrelinkKCID"])==collection.uuid,"KC UUID mismatch")
    meta = kc.unique(info["_PrelinkInfoDictionary"],"CFBundleIdentifier")
    ids = kc.closure(meta,[FAMILY])
    modules = unique_owners(data,collection,required,ids)
    family,stock = modules[FAMILY],modules["com.apple.kernel"]
    m1 = kc.Mach(sealed(p.KERNEL,p.KERNEL_SHA),0,2)
    stock_names,m1_names = stock.symbols()[0],m1.symbols()[0]
    dependency_report,all_kpi = dependencies(meta,ids,modules,stock,m1)
    table = stock_table(family,required)
    table["source_table_bytes"] = (len(order)+3)*8
    table["span_equal"] = table["source_table_bytes"]==table["extent_upper_bound"]
    member = meta[FAMILY]
    family_names = family.symbols()[0]
    gap = (direct & m1_names)-all_kpi
    result = dict(status="PUBLIC_SYMBOLS_ONLY",admission="HOLD",linked=False,signature_checked=False,
        object_sha256=NATIVE,kc_sha256=kc.KC_SHA,m1_sha256=p.KERNEL_SHA,fileset_count=len(collection.files),
        provider=dict(identifier=FAMILY,**family.description,version=member["CFBundleVersion"],
                      compatible=member["OSBundleCompatibleVersion"],sdk=member["DTSDKName"],
                      sdk_build=member["DTSDKBuild"],xcode_build=member["DTXcodeBuild"],
                      exports=len(family.symbols()[0]),unique_strong_matches=sorted(required)),
        table=table,source_shape=shape,source_order_sha256=sha("\n".join(order).encode()),
        source_slots=dict(total=len(order),family=sum(s in required for s in order),
                          m1=sum(s in m1_names for s in order),own=sum(s not in (m1_names|required) for s in order),
                          family_outside_table=sorted(required-set(order))),
        six_objects=dict(distinct_strong=len(direct),m1_matched=len(direct&m1_names),
                         m1_unmatched=sorted(direct-m1_names),m1_missing_any_kpi=sorted(gap),
                         m1_gap_except_reserved=sorted(s for s in gap if "_RESERVED" not in s),
                         projected_m1_plus_names_only=sorted(direct-m1_names-family_names),
                         projected_stock_kernel_plus_family_only=sorted(direct-stock_names-family_names)),
        family_dependencies=dependency_report,
        platform_selection=platform_exports(set(dependency_report['missing_any_m1_kpi']),gap,stock,m1_names))
    kc.Mach.symbols.cache_clear()
    return result


def compare_methods(order, dump):
    """Compare source class and name at every position. Disambiguate family overloads by arity."""
    def rows(name):
        body, = re.findall(r"^Vtable for '"+name+r"' \(\d+ entries\)\.\n(.*?)\n\n",dump,re.M|re.S)
        return [r for r in re.findall(r"^ *\d+ \| (.+)$",body,re.M)][2:-1]

    def key(text):
        match = re.search(r"([A-Za-z0-9_]+::~?[A-Za-z0-9_]+)\((.*)\)",text)
        need(match is not None,"unparsed method")
        args = match[2]
        return match[1],(1+args.count(",") if args else 0)

    methods = subprocess.check_output(["llvm-cxxfilt-22","--strip-underscore",*order],text=True).splitlines()
    native,device = rows("NativeHidInput"),rows("IOHIDDevice")
    need(len(native)==len(device)==len(methods)==len(order),"method count")
    signatures,overrides = [],0
    for symbol,compiled,base in zip(methods,native,device):
        method = key(symbol)
        need(method[0]==key(compiled)[0],"source method order")
        if method[0].startswith("IOHIDDevice::"):
            need(method==key(compiled)==key(base),"family overload order")
            signatures.append(method)
        if compiled!=base:
            need(method[0].startswith("NativeHidInput::"),"unexpected source override")
            overrides += 1
    need(len(signatures)==len(set(signatures))==72 and overrides==10,"family methods")
    return dict(source_names_in_order=len(order),family_name_and_arity=len(signatures),
                native_overrides=overrides,target_verified=False)


def source_probe(stage, out):
    from . import hid_declarations as hd
    original = HERE/"src/IOHIDFamily/IOHIDDevice.cpp"
    cpp = sealed(original,CPP)
    tree = json.loads(sealed(SDK/"apple-iohid-tree.json",
        "c04fbbc92cbf24fc98115f303f4e4ef4bdb771d02750ca9524399ad5cd4eba01"))
    blobs = {row["path"]:row["sha"] for row in tree}
    need(blobs["IOHIDFamily/IOHIDDevice.cpp"]=="4f51b33fb7717ffbb2b6e7226e5b724318c0ecfd" and
         b"Apple Public Source License" in cpp[:1000] and b"Version 2.0" in cpp[:1000],"public source")
    public = stage/"public"
    manifest = json.loads(sealed(stage/"digests.json",
        "7c8d8ad806b39768ad5eb1bc5a53f52eb95bd3d2a4b94b01cca6b025749ab8ef"))
    for rel,digest in manifest.items():
        root,name = rel.split("/",1)
        sealed({"$OUT":stage,"$B33":B33}[root]/name,digest)
    flags = [*p.compiler(out),"-nostdlibinc","-I",public,"-I",public/"diagnostic","-I",stage/"iig"]
    env = dict(PATH=os.environ["PATH"],TMPDIR=str(out),LC_ALL="C",ZERO_AR_DATE="1")
    def invoke(*args,stdin=None):
        return subprocess.run([*flags,*args],input=stdin,env=env,cwd=out,text=True,
                              capture_output=True,timeout=90)
    def missing(*args,stdin=None):
        r = invoke("-E","-o",os.devnull,*args,stdin=stdin)
        need(r.returncode==1,"reassess public implementation headers")
        reason, = re.findall(r"fatal error: '([^']+)' file not found",r.stderr)
        return reason
    first = missing("-I",public/"IOKit/hid","-I",public/"IOKit/hidsystem",original)
    lines = cpp.decode().splitlines(True)
    prefix = "".join(lines[24:26])
    gate = "".join(lines[59:62])
    macros = invoke("-x","c++","-E","-dM","-",stdin=prefix)
    need(not macros.returncode and "#define TARGET_OS_IOS 1\n" in macros.stdout and
         "#define TARGET_OS_VISION 0\n" in macros.stdout,"different target conditions")
    extra = missing("-x","c++","-",stdin=prefix+gate)
    need(first=="IOKit/hidsystem/IOHIDSystem.h" and "IOHIDSystem/"+first in blobs and
         extra=="IOKit/coreanalytics/CoreAnalyticsHub.h" and
         not any(Path(rel).name==Path(extra).name for rel in blobs),"header availability changed")
    tree_cmd = ["git","-C",B33/".cache/xnu-work","ls-tree","-r","--name-only",hd.XNU]
    xnu = subprocess.check_output(tree_cmd,env=dict(env,GIT_ALLOW_PROTOCOL="",GIT_NO_LAZY_FETCH="1"),text=True)
    need(not any(Path(f).name==Path(extra).name for f in xnu.splitlines()),"new XNU header")
    obj = out/"NativeHidInput.o"
    result = invoke(hd.SOURCE,*hd.DUMP,"-c",public/"NativeHidInput.cpp","-o",obj)
    need(not result.returncode,"source recompile failed")
    names = source_order(sealed(obj,NATIVE))
    result_summary = dict(public_cpp_sha256=CPP,public_cpp_preprocess_missing=first,
                available_in_public_tree=blobs["IOHIDSystem/"+first],
                target_conditional_missing=extra,target_macro_ios=1,target_macro_vision=0,
                absent_from_pinned_xnu_and_iohid=True,provider_object_built=False,
                source_order=compare_methods(names,result.stdout))
    return result_summary,names,result.stdout


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out",type=Path)
    parser.add_argument("--stage",type=Path,default=SDK/"audit3")
    args = parser.parse_args()
    out = args.out.resolve()
    stage = args.stage.resolve()
    out.mkdir(parents=True,exist_ok=False)
    probe,_,_ = source_probe(stage,out)
    report = run(stage)
    report["source_probe"]=probe
    (out/"result.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(report["status"],report["admission"],"provider names",len(report["provider"]["unique_strong_matches"]))
