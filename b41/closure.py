"""Link-only board object closure using pinned source recipes, no boot/runtime qualification."""
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess

import matrix

LATE={'IcelandBacklight','IcelandBatteryProbe','IcelandSysCfg','IcelandThermalLevel'}
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def checked_blob(path,sha):
    require(matrix.blob(path.read_bytes())==sha,"source recipe drift: "+str(path))
def stage_wifi(rd, env):
    """A gitlink of the candidate shared repository, not a board ABI qualification."""
    git=rd/"b40-sheng-git"
    raw=matrix.check(["git","-C",git,"ls-tree","FETCH_HEAD","drivers/Ath12kWifi"],env=env,text=True)
    m=re.fullmatch(r"160000 commit ([0-9a-f]{40})\tdrivers/Ath12kWifi\n",raw)
    require(m,"Ath12kWifi candidate gitlink missing")
    pin=m.group(1)
    config=matrix.check(["git","-C",git,"show","FETCH_HEAD:.gitmodules"],env=env,text=True)
    require("https://github.com/UniXNU/Ath12kWifi.git" in config,"gitlink repository drift")
    bare=rd/"b41-ath12k-git"
    matrix.check(["git","init","--bare",bare],env=env)
    matrix.check(["git","-C",bare,"fetch","--no-tags","--depth=1","https://github.com/UniXNU/Ath12kWifi.git",pin],env=env)
    require(matrix.check(["git","-C",bare,"rev-parse","FETCH_HEAD"],env=env,text=True).strip()==pin,"gitlink mismatch")
    entries=matrix.check(["git","-C",bare,"ls-tree","-rz","FETCH_HEAD","include"],env=env).split(b"\0")
    root=rd/"b41-ath12k-headers"; root.mkdir()
    total=0; manifest={}
    for entry in entries:
        if not entry: continue
        meta,name=entry.split(b"\t",1)
        mode,kind,sha=meta.decode().split()
        path=PurePosixPath(name.decode())
        if path.suffix!=".h": continue
        require(mode=="100644" and kind=="blob" and not path.is_absolute() and path.parts[0]=="include" and ".." not in path.parts,"unsafe header")
        data=matrix.check(["git","-C",bare,"cat-file","blob",sha],env=env)
        total+=len(data)
        require(total<=32*1024*1024 and matrix.blob(data)==sha,"header integrity or size HOLD")
        p=root/path; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(data)
        manifest[str(path)]=sha
    roots=[]
    for filename in ("nw_abi.h","nw_control_endpoint.h"):
        found=list(root.rglob(filename))
        require(len(found)==1,filename+" missing or ambiguous")
        roots.append(found[0].parent)
    return list(dict.fromkeys([root/"include",*roots])),{"status":"CANDIDATE_HEADERS_VERIFIED","commit":pin,"headers":manifest,"bytes":total,"abi_qualified":False}

def camera_command(rec, src, output):
    # Port exact C flags from pinned camera/build_camera.py, no global warning suppression.
    argv=rec["arguments"]; cmd=[]; i=0
    while i<len(argv):
        v=argv[i]
        if v==rec["file"]: cmd.append(str(src))
        elif v=="-o": cmd+=["-o",str(output)]; i+=1
        elif v in ("-MF","-MT","-MQ","-MJ"): i+=1
        elif v in ("-MD","-MMD","-MP"): pass
        elif v=="-Xclang" and i+1<len(argv) and argv[i+1].startswith("-W"): i+=1
        elif v in ("-O0","-O1","-O2","-O3","-Os"): cmd.append("-Oz")
        elif not v.startswith("-W"): cmd.append(v)
        i+=1
    return cmd+["-Oz","-Wall","-Wextra","-Wno-unused-parameter","-Wno-sign-compare","-Wno-unused-function","-Wno-unused-variable","-I",str(src.parent)]

def candidate_mentions(rd, symbols, env):
    # Identify source mentions, not claims of function definitions or board compatibility.
    roots=[rd/"board",rd/"unixnu",rd/"b40-sheng-git"]
    out={}
    for sym in sorted(symbols):
        plain=sym.lstrip("_")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*",plain): continue
        hits={}
        for root in roots:
            if not root.exists(): continue
            ref="FETCH_HEAD" if root.name=="b40-sheng-git" else "HEAD"
            proc=subprocess.run(["git","-C",str(root),"grep","-l","-w","-F",plain,ref,"--","*.c","*.cpp","*.h","*.S","*.patch"],env=env,text=True,capture_output=True)
            if proc.returncode==0: hits[root.name]=proc.stdout.splitlines()[:12]
        if hits: out[sym]=hits
    return out

def advance(rd, report, result, b35):
    uni,board=rd/"unixnu",rd/"board"
    pkg=board/"board/opd2511/package"
    out=uni/"build/b41-objects"; out.mkdir()
    logs=rd/"b41-logs"; logs.mkdir()
    cfg=b35.config_for(uni,board)
    env={k:os.environ[k] for k in ("PATH","HOME","TMPDIR","DEVELOPER_DIR") if k in os.environ}
    env.update(cfg,LC_ALL="C",ZERO_AR_DATE="1",GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull)
    obj=uni/"build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    recs={".c":json.loads((obj/"bsd/DEVELOPMENT/kern_exec.o.json").read_text().strip().rstrip(",")),
          ".cpp":json.loads((obj/"iokit/DEVELOPMENT/IOPlatformExpert.cpo.json").read_text().strip().rstrip(","))}
    checked_blob(pkg/"build-iceland-legacy-display.py","01d165cf4ac513df72e6a6f71769647e712177fd")
    checked_blob(pkg/"power/build_power.py","d3ad47d45f864c1bdacf9a556bd92c0231c49f8f")
    checked_blob(pkg/"camera/build_camera.py","5bab734560c3cb2b583fcf5605debb112b6f9edf")
    late_helper=matrix.helper("b41_late",pkg/"build-iceland-legacy-display.py")
    compile_helper=matrix.helper("b41_compile",uni/"scripts/build-sheng-source-drivers.py")
    target=matrix.helper("b41_target",uni/"scripts/kernel_target.py")
    closure={"units":{},"selected":[],"physical_handoff":"HOLD","scope":"isolated diagnostic link only; not a board-compatible image"}
    wifi_dirs=[]
    try:
        wifi_dirs,closure["wifi_headers"]=stage_wifi(rd,env)
    except Exception as e: closure["wifi_headers"]={"status":"HOLD","reason":str(e)}
    for rel,prior in result["units"].items():
        src=pkg/rel
        meta=matrix.SPEC["board_files"][rel]
        checked_blob(src,meta["blob"])
        row={}
        try:
            if prior["status"]=="OBJECT_PASS":
                p=uni/prior["path"]
                require(b35.sha(p)==prior["sha256"],"compiled source object drift")
                row["origin"]="B40 matrix"
            else:
                p=out/(src.stem+".o")
                rec=recs[src.suffix]
                if rel.startswith("camera/"):
                    cmd=camera_command(rec,src,p)
                elif rel.startswith("wifi/"):
                    require(wifi_dirs,"candidate Wi-Fi header closure HOLD")
                    includes=[src.parent,pkg,pkg/"common",rd/"b40-shared",uni/".cache/xnu-work/osfmk",*wifi_dirs]
                    cmd=compile_helper.compile_command(rec,src,p,[z for d in includes for z in ("-I",str(d))],["-Wno-missing-designated-field-initializers","-Wno-sign-compare","-DXNU_TARGET_OS_OSX=1"])
                else: raise RuntimeError("unexpected previous object HOLD")
                log=logs/(src.stem+".log")
                with log.open("x") as f: rc=subprocess.run(cmd,cwd=rec["directory"],env=env,stdout=f,stderr=subprocess.STDOUT).returncode
                row.update(rc=rc,log_sha256=b35.sha(log),log_tail=log.read_text(errors="replace")[-4000:])
                require(rc==0,"source compile HOLD")
                row["origin"]="B41 recipe retry"
            target.check_object(p.read_bytes(),p.name)
            before=matrix.names(p,"-U")
            require(set(meta["expected"])<=before,"expected exports absent")
            if src.stem in LATE:
                q=out/(src.stem+".late.o")
                objcopy=shutil.which("llvm-objcopy")
                require(objcopy,"llvm-objcopy absent")
                late_helper.make_late(objcopy,p,q,src.name)
                target.check_object(q.read_bytes(),q.name)
                defs=matrix.names(q,"-U")
                require(before<=defs and "__GLOBAL__sub_I_"+src.name in defs,"late constructor or exports lost")
                sections=[s["name"] for seg in late_helper.macho(q.read_bytes())["segments"] for s in seg["sections"]]
                require("__mod_init_func" not in sections,"early constructor remains")
                row["late_transform"]={"input_sha256":b35.sha(p),"recipe":"upstream make_late"}
                p=q
            defs=matrix.names(p,"-U")
            imports=matrix.names(p,"-u")-defs
            row.update(status="LINK_INPUT_PASS",path=p.relative_to(uni).as_posix(),sha256=b35.sha(p),definitions=sorted(defs),imports=sorted(imports))
            closure["selected"].append({k:row[k] for k in ("path","sha256")})
        except (Exception,SystemExit) as e: row.update(status="HOLD",reason=str(e))
        closure["units"][rel]=row
        print("B41_BOARD_UNIT",json.dumps({"source":rel,**{k:v for k,v in row.items() if k not in ("definitions","imports")}},sort_keys=True),flush=True)
    selected=[r for r in closure["units"].values() if r["status"]=="LINK_INPUT_PASS"]
    all_defs=set().union(*(set(r["definitions"]) for r in selected))
    residual=set().union(*(set(r.get("imports_without_compiled_definition",[])) for r in result["units"].values()))-all_defs
    closure["candidate_mentions"]=candidate_mentions(rd,residual|set(matrix.SPEC["unresolved_cross_device"]),env)
    closure["selected_count"]=len(selected)
    print("B41_SELECTED",len(selected),"/",len(result["units"]),flush=True)
    require(selected,"no board object passed link admission")
    return closure
