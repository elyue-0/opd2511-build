"""Compile actual board source units independently; no cross-device driver link."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess

HERE=Path(__file__).resolve().parent
SPEC=json.loads((HERE/"matrix.json").read_text())
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def blob(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def check(args,**kwargs):
    return subprocess.check_output([str(a) for a in args],**kwargs)
def helper(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
def names(path,flag):
    return {x for x in check(["xcrun","nm","-g",flag,"-j",path],text=True).splitlines() if x.startswith("_")}
def run(rd,report,b35):
    uni,board=rd/"unixnu",rd/"board"
    out=uni/"build/b40-objects"; out.mkdir()
    logs=rd/"b40-logs"; logs.mkdir()
    pkg=board/"board/opd2511/package"
    shared=rd/"b40-shared"; shared.mkdir()
    cfg=b35.config_for(uni,board)
    env={k:os.environ[k] for k in ("PATH","HOME","TMPDIR","DEVELOPER_DIR") if k in os.environ}
    env.update(cfg,LC_ALL="C",ZERO_AR_DATE="1",GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull)
    os.environ.update({k:env[k] for k in ("UNIXNU_XNU_ARCH","UNIXNU_IOS_VERSION","UNIXNU_XNU_TARGET")})
    snap=SPEC["shared_candidate"]
    git=rd/"b40-sheng-git"; git.mkdir()
    result={"shared_status":"HOLD","units":{},"shared_headers":{},"cross_device_hold":SPEC["unresolved_cross_device"],"matrix_selected_for_link":False,"physical_handoff":"HOLD"}
    try:
        check(["git","init","--bare",git],env=env)
        check(["git","-C",git,"fetch","--no-tags","--depth=1","https://github.com/"+snap["repo"]+".git",snap["commit"]],env=env)
        require(check(["git","-C",git,"rev-parse","FETCH_HEAD"],env=env,text=True).strip()==snap["commit"],"candidate pin mismatch")
        for path,sha in snap["headers"].items():
            raw=check(["git","-C",git,"show","FETCH_HEAD:"+path],env=env)
            require(blob(raw)==sha,"candidate header mismatch "+path)
            (shared/Path(path).name).write_bytes(raw)
            result["shared_headers"][path]=sha
        result["shared_status"]="PINNED_CANDIDATE_ONLY"
    except (RuntimeError, OSError, subprocess.CalledProcessError) as e:
        # Don't silently compile against a partial or mismatched shared header set.
        for p in shared.iterdir(): p.unlink()
        result["shared_headers"]={}
        result["shared_reason"]=str(e)
    obj=uni/"build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    cpp=obj/"iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
    c=obj/"bsd/DEVELOPMENT/kern_exec.o.json"
    expected=report.get("recipe_delta",{}).get("derived_sha256")
    if expected: require(b35.sha(cpp)==expected,"C++ recipe drift")
    records={".cpp":json.loads(cpp.read_text().strip().rstrip(",")),".c":json.loads(c.read_text().strip().rstrip(","))}
    compile_helper=helper("b40_compile",uni/"scripts/build-sheng-source-drivers.py")
    target=helper("b40_target",uni/"scripts/kernel_target.py")
    target.check_object((obj/"iokit/DEVELOPMENT/IOPlatformExpert.cpo").read_bytes(),"C++ recipe target")
    def compile_one(src,output,includes,extra):
        rec=records[src.suffix]
        inc=[z for p in includes for z in ("-I",str(p))]
        cmd=compile_helper.compile_command(rec,src,output,inc,extra)
        log=logs/(output.stem+".log")
        with log.open("x") as f:
            proc=subprocess.run(cmd,cwd=rec["directory"],env=env,stdout=f,stderr=subprocess.STDOUT)
        row={"rc":proc.returncode,"log_sha256":b35.sha(log),"source_sha256":b35.sha(src)}
        if proc.returncode:
            row.update(status="COMPILE_HOLD",log_tail=log.read_text(errors="replace")[-1800:])
        else:
            target.check_object(output.read_bytes(),output.name)
            defs=names(output,"-U"); imports=names(output,"-u")-defs
            row.update(status="OBJECT_PASS",path=output.relative_to(uni).as_posix(),sha256=b35.sha(output),definitions=sorted(defs),imports=sorted(imports))
        return row
    # No host-model macro, no fake headers and no execution of board modules.
    for rel,meta in SPEC["board_files"].items():
        src=pkg/rel
        require(blob(src.read_bytes())==meta["blob"],"board source drift "+rel)
        includes=[src.parent,pkg,pkg/"common",shared,uni/".cache/xnu-work/osfmk"]
        flags=["-Wno-missing-designated-field-initializers","-Wno-sign-compare"]
        if rel.startswith("wifi/"): flags+=["-DXNU_TARGET_OS_OSX=1"]
        row=compile_one(src,out/(src.stem+".o"),includes,flags)
        row["expected"]=meta["expected"]
        row["covered"]=sorted(set(row.get("definitions",[]))&set(meta["expected"]))
        if row["status"]=="OBJECT_PASS" and row["covered"]!=sorted(meta["expected"]): row["status"]="EXPORT_HOLD"
        result["units"][rel]=row
        print("B40_MATRIX_UNIT",json.dumps({k:v for k,v in row.items() if k not in ("imports","definitions")}),flush=True)
    # Adapter only: verify actual board implementation and the pinned caller exist.
    storage_src=pkg/"IcelandSourceStorage.cpp"
    rb=uni/"drivers/RamBlock"
    rb_files=[rb/"NativeRamBlock.cpp"]
    require(blob(rb_files[0].read_bytes())=="1e6c5cf5e935ecce9311bbeca5f482e8261fd876","RamBlock caller blob drift")
    caller=rb_files[0].read_text()
    require("struct NativeUfsStoreRun { uint64_t rel; uint32_t blocks; void *dst; };" in caller and
            "int native_ufs_store_readv(const NativeUfsStoreRun *, uint32_t)" in caller,
            "readv ABI drift")
    require(blob(storage_src.read_bytes())=="58402ffb62b98cce6c22aee8540329bc448e8303" and
            "int native_ufs_store_read(uint64_t block, uint32_t count, void *dst)" in storage_src.read_text(),
            "read provider ABI drift")
    adapter=compile_one(HERE/"readv.cpp",out/"readv.o",[HERE],[])
    if adapter["status"]=="OBJECT_PASS":
        require("_native_ufs_store_readv" in adapter["definitions"],"adapter symbol missing")
        require("_native_ufs_store_read" in adapter["imports"],"adapter does not import existing read")
    result["adapter"]=adapter
    result["caller_sources"]=[{"path":p.relative_to(uni).as_posix(),"sha256":b35.sha(p)} for p in rb_files]
    result["matrix_covered"]=sorted(set().union(*(set(r["covered"]) for r in result["units"].values())))
    all_defs=set().union(*(set(r.get("definitions",[])) for r in result["units"].values()))
    kh=helper("b40_kernel_symbols",uni/"scripts/xnu_symbols.py")
    prior=Path.cwd(); os.chdir(obj)
    try: existing=kh.kernel_names(uni)
    finally: os.chdir(prior)
    for name,r in report["providers"].items():
        if r["status"]=="PASS" and "path" in r and name not in ("corecrypto-plain","RamBlock","board-legacy-probe","board-storage-hooks"):
            existing|=names(uni/r["path"],"-U")
    existing|=names(uni/"build/sheng-ufs/libShengUfs.a","-U")
    for row in result["units"].values():
        row["imports_without_compiled_definition"]=sorted(set(row.get("imports",[]))-all_defs-existing)
    print("B40_MATRIX_RESULT",json.dumps(result,sort_keys=True),flush=True)
    return result
