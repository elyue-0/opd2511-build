"""B42: verified shared protocol and same-board transitive providers, diagnostic link only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import matrix
from closure import checked_blob, candidate_mentions

SPEC=json.loads(Path(__file__).with_name("spec.json").read_text())
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def stage(rd,env):
    root=rd/"b42-shared"; root.mkdir()
    shared=rd/"b40-shared"
    for p in shared.iterdir():
        require(p.is_file() and not p.is_symlink() and p.suffix==".h","unexpected shared header")
        shutil.copyfile(p,root/p.name)
    git=rd/"b40-sheng-git"
    pin=matrix.SPEC["shared_candidate"]["commit"]
    require(matrix.check(["git","-C",git,"rev-parse","FETCH_HEAD"],env=env,text=True).strip()==pin,"shared pin mismatch")
    for name,sha in {**SPEC["headers"],**{Path(k).name:v["sha"] for k,v in SPEC["units"].items() if k.startswith("shared/")}}.items():
        data=matrix.check(["git","-C",git,"show","FETCH_HEAD:package/"+name],env=env)
        require(matrix.blob(data)==sha,"shared blob drift "+name)
        (root/name).write_bytes(data)
    return root

def advance_more(rd,baseline,b35):
    uni,board=rd/"unixnu",rd/"board"; pkg=board/"board/opd2511/package"
    out=uni/"build/b42-objects"; out.mkdir()
    logs=rd/"b42-logs"; logs.mkdir()
    cfg=b35.config_for(uni,board)
    env={k:os.environ[k] for k in ("PATH","HOME","TMPDIR","DEVELOPER_DIR") if k in os.environ}
    env.update(cfg,LC_ALL="C",ZERO_AR_DATE="1",GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull)
    shared=stage(rd,env)
    checked_blob(pkg/"build-iceland-legacy-display.py","01d165cf4ac513df72e6a6f71769647e712177fd")
    checked_blob(pkg/"build-iceland-adreno840.py","9151d37a1952030f70960adcdbb93830e6b8bdf7")
    checked_blob(pkg/"dp/build_dp.py","66803e4a0e9ff413557f2545c1dd174bc6af64f8")
    obj=uni/"build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    records={k:json.loads((obj/v).read_text().strip().rstrip(",")) for k,v in {"cpp":"iokit/DEVELOPMENT/IOPlatformExpert.cpo.json","c":"osfmk/DEVELOPMENT/startup.o.json","bsd":"bsd/DEVELOPMENT/kern_exec.o.json"}.items()}
    compiler=matrix.helper("b42_compile",uni/"scripts/build-sheng-source-drivers.py")
    target=matrix.helper("b42_target",uni/"scripts/kernel_target.py")
    late=matrix.helper("b42_late",pkg/"build-iceland-legacy-display.py")
    dph=matrix.helper("b42_dp",pkg/"dp/build_dp.py")
    rows={}; selected=[]
    old=set(SPEC["baseline_missing"])
    owners={}
    for rel,meta in SPEC["units"].items():
        src=shared/Path(rel).name if rel.startswith("shared/") else pkg/rel
        row={"source_blob":meta["sha"],"expected":meta["expected"],"candidate_shared":rel.startswith("shared/")}
        try:
            checked_blob(src,meta["sha"])
            dst=out/(src.stem+".o")
            rec=records["c" if src.suffix==".c" else "cpp"]
            includes=[src.parent,pkg,pkg/"common",shared,uni/".cache/xnu-work/osfmk"]
            flags=["-Oz","-Wno-missing-designated-field-initializers","-Wno-sign-compare"]
            if rel=="touch/IcelandTouchProbe.cpp": includes.append(uni/"drivers/QcomGeniSpi")
            if rel.startswith("wifi/"):
                includes.append(rd/"b41-ath12k-headers/include")
                flags+=["-DXNU_TARGET_OS_OSX=1"]
            if rel.startswith("camera/"): flags+=["-DXNU_TARGET_OS_OSX=1"]
            if rel.startswith("video/"): 
                includes.append(uni/"kits/ArmSmmu4K")
                flags+=["-Wno-unused-function","-Wno-unused-const-variable"]
            if rel.startswith("adreno840/"): 
                includes.extend(uni/x for x in ("drivers/Adreno740","drivers/AdrenoMetal","kits/ArmSmmu4K","kits/AdrenoFirmware","kits/AdrenoPM4"))
                flags+=["-Wno-overloaded-virtual"]
            log=logs/(src.stem+".log")
            if rel=="dp/IcelandDp.c":
                # Execute only the verified upstream DP recipe; capture all warnings.
                def run(cmd,**kw):
                    with log.open("x") as f:
                        subprocess.run([str(x) for x in cmd],env=env,stdout=f,stderr=subprocess.STDOUT,check=True,**kw)
                dst=dph.build_dp_objects(tree=uni,pkg=pkg,out=out,require=require,run=run)[0]
            else:
                cmd=compiler.compile_command(rec,src,dst,[z for d in includes for z in ("-I",str(d))],flags)
                with log.open("x") as f:
                    subprocess.run(cmd,cwd=rec["directory"],env=env,stdout=f,stderr=subprocess.STDOUT,check=True)
            target.check_object(dst.read_bytes(),dst.name)
            orig=matrix.names(dst,"-U")
            require(set(meta["expected"])<=orig,"expected exports absent")
            if rel=="camera/IcelandCamera.cpp":
                objcopy=shutil.which("llvm-objcopy")
                require(objcopy,"llvm-objcopy missing")
                q=dst.with_suffix(".late.o")
                late.make_late(objcopy,dst,q,src.name)
                target.check_object(q.read_bytes(),q.name)
                require(orig<=matrix.names(q,"-U") and "__GLOBAL__sub_I_"+src.name in matrix.names(q,"-U"),"constructor or exports lost")
                require("__mod_init_func" not in [s["name"] for seg in late.macho(q.read_bytes())["segments"] for s in seg["sections"]],"early constructor remains")
                dst=q
            defs=matrix.names(dst,"-U"); imports=matrix.names(dst,"-u")-defs
            row.update(status="LINK_INPUT_PASS",path=dst.relative_to(uni).as_posix(),sha256=b35.sha(dst),definitions=sorted(defs),imports=sorted(imports),covered=sorted(defs&old))
            selected.append({k:row[k] for k in ("path","sha256")})
            for s in defs&old: owners.setdefault(s,[]).append(rel)
        except (Exception,SystemExit) as e:
            row.update(status="HOLD",reason=str(e))
        log=logs/(src.stem+".log")
        if log.exists():
            row.update(log_sha256=b35.sha(log),log_tail=log.read_text(errors="replace")[-3500:])
        rows[rel]=row
        print("B42_TRANSITIVE_UNIT",json.dumps({"source":rel,**{k:v for k,v in row.items() if k not in ("definitions","imports")}},sort_keys=True),flush=True)
    # Unknown private kernel ABI, Wi-Fi rx_packet_ex and idle hooks remain honest HOLD.
    report={"units":rows,"selected":selected,"old_symbol_owners":owners,"previous_uncovered":sorted(old-set(owners)),"scope":"candidate source objects, no hardware execution or ABI qualification","physical_handoff":"HOLD"}
    print("B42_PROVIDER_COVERAGE",json.dumps({"objects":len(selected),"of":len(rows),"baseline_symbols_with_new_definition":len(owners),"of_symbols":len(old)}),flush=True)
    return report
