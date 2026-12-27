#!/usr/bin/env python3
"""Run B36 fixed provider build, real storage archive, and isolated non-boot link diagnostic."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"b35"))
import bootstrap as b35
sys.path.insert(0,str(ROOT/"b37"))
import audit
sys.path.insert(0,str(ROOT/"b40"))
import matrix
sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(ROOT/"b41"))
from closure import advance, candidate_mentions
sys.path.insert(0,str(Path(__file__).resolve().parent))
from transitive import advance_more, SPEC

EXPECTED_B36="3adde7a666c1d98f18d3adf1f4ae6302399db958fab1fc93a7938e5ea5988cf2"
WANTED=set("_armcpu_sleep_last_cpu_off_rc _armcpu_sleep_stats _armcpu_smp_fail _armcpu_smp_psci_rc _armcpu_smp_step _corecrypto_kext_start _iceland_shutdown_arm _iceland_willshutdown_arm _native_legacy_display_late_probe _native_legacy_display_probe _native_ram_block_gpu_addon _native_ram_block_volume_seed _native_verified_block_manifest_sha384 _native_verified_block_root_authorized _native_verified_block_volume_device".split())
def require(ok,msg):
    if not ok:
        raise RuntimeError(msg)
def call(args, **kwargs):
    return subprocess.run([str(x) for x in args], **kwargs)
def nm(path, flag):
    return {s.strip() for s in subprocess.check_output(["xcrun","nm","-g",flag,"-j",str(path)],text=True).splitlines() if s.startswith("_")}
def emit(tag, data):
    print(tag,json.dumps(data,sort_keys=True),flush=True)
def derive_provider():
    original=ROOT/"b36/providers.py"
    require(b35.sha(original)==EXPECTED_B36,"B36 provider script drift")
    raw=original.read_text()
    old=",'-Wno-unused-but-set-global'"
    require(raw.count(old)==1,"provider patch anchor drift")
    derived=original.with_name("providers-b42.py")
    require(not derived.exists(),"stale provider script")
    derived.write_text(raw.replace(old,""))
    emit("B42_PROVIDER_RECIPE_DELTA", {"original_sha256":b35.sha(original),"derived_sha256":b35.sha(derived),"removed":"-Wno-unused-but-set-global"})
    return derived

def run_link(rd, report, storage, uni, board, adapter, extras):
    # The real full configuration is unchanged. This is a separate link-only
    # experiment with two optional graphics aggregates omitted, not a boot candidate.
    cfg=b35.config_for(uni,board)
    delta={"XNU_BOOTSTRAP":"0","XNU_NATIVE_ADRENO":"0","XNU_NATIVE_LEGACY_DISPLAY":"0"}
    emit("B42_DIAGNOSTIC_CONFIG_DELTA",{k:[cfg.get(k),v] for k,v in delta.items()})
    cfg.update(delta)
    need_providers=["ArmCpu","ArmDTPlatform","corecrypto-namespace","libpthread","board-power"]
    inputs=[]
    for name in need_providers:
        p=report["providers"].get(name,{})
        require(p.get("status")=="PASS","diagnostic input HOLD "+name)
        path=uni/p["path"]
        require(path.is_file() and b35.sha(path)==p["sha256"],"input hash drift "+name)
        inputs.append(path)
    path=uni/storage["archive"]
    require(path.is_file() and b35.sha(path)==storage["sha256"],"storage input drift")
    inputs.append(path)
    pthread=uni/"build/libpthread-kernel/source_pthread_bootstrap.o"
    require(pthread.is_file(),"pthread bootstrap absent")
    inputs.append(pthread)
    fire=uni/".cache/fakeroot/usr/local/lib/kernel/libfirehose_kernel.a"
    require(fire.is_file() and b35.sha(fire)==report["baseline"]["firehose"]["sha256"],"firehose drift")
    inputs.append(fire)
    ap=uni/adapter["path"]
    require(ap.is_file() and b35.sha(ap)==adapter["sha256"],"adapter hash drift")
    require("_native_ufs_store_read" in nm(path,"-U"),"board read absent")
    require("_native_ufs_store_readv" not in nm(path,"-U"),"duplicate readv implementation")
    inputs.append(ap)
    extra_paths=[]
    for item in extras:
        ep=uni/item["path"]
        require(ep.is_file() and b35.sha(ep)==item["sha256"],"board input hash drift")
        require(not any(c.isspace() for c in str(ep)),"board path whitespace")
        extra_paths.append(ep)
    inputs.extend(extra_paths)
    emit("B42_DIAGNOSTIC_LINK_INPUTS",[{"path":p.relative_to(uni).as_posix(),"sha256":b35.sha(p)} for p in inputs])
    # Real board objects are added only to this isolated diagnostic link.
    power=inputs[need_providers.index("board-power")]
    require(not any(c.isspace() for c in str(power)),"unsupported path whitespace")
    require(not any(c.isspace() for c in str(ap)), "adapter path whitespace")
    cfg["XNU_EXTRA_LD_ARCHIVES"]=" ".join(str(p) for p in [power,ap,*extra_paths])
    env={k:os.environ[k] for k in ("PATH","HOME","TMPDIR","DEVELOPER_DIR") if k in os.environ}
    env.update(cfg,LC_ALL="C",JOBS="3",ZERO_AR_DATE="1",GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,
               UNIXNU_PATCH_LIST=str(rd/"patch-list.txt"),UNIXNU_GENERATED_DIR=str(uni/"build/generated"))
    log=rd/"b42-link.log"
    obj=uni/"build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    output=obj/"mach.development.bcm2837.unstripped"
    require(not output.exists(),"unexpected previous kernel output")
    with log.open("x") as f:
        sub=subprocess.Popen(["/bin/bash",str(uni/"scripts/build-xnu-4k-baseline.sh")],cwd=uni,env=env,stdout=f,stderr=subprocess.STDOUT)
        while True:
            try: rc=sub.wait(timeout=30); break
            except subprocess.TimeoutExpired: print("B42_LINK_RUNNING",log.stat().st_size,flush=True)
    content=log.read_text(errors="replace")
    print(content[-18000:],flush=True)
    block=content.rsplit("Undefined symbols for architecture",1)[-1].split("ld: symbol(s) not found",1)[0] if "Undefined symbols for architecture" in content else ""
    names=sorted(set(re.findall(r'^\s*"(_[^"]+)", referenced from:',block,re.M)))
    result={"rc":rc,"undefined_symbols":names,"log_sha256":b35.sha(log),"full_board_link_qualified":False,"physical_handoff":"HOLD","config_delta":delta}
    if rc==0:
        require(output.is_file(),"expected kernel output missing")
        raw=output.read_bytes()
        require(len(raw)>32 and raw[:4]==b"\xcf\xfa\xed\xfe","unexpected Mach-O magic")
        import struct
        _,cpu,subtype,kind=struct.unpack_from("<4I",raw)
        require(cpu==0x100000c and subtype&0xff==2 and kind==2,"unexpected Mach-O target/type")
        result.update(status="DIAGNOSTIC_KERNEL_LINK_PASS",bytes=len(raw),sha256=b35.sha(output))
    else:
        result["status"]="DIAGNOSTIC_KERNEL_LINK_HOLD"
    return result

def main():
    require(sys.platform=="darwin" and os.uname().machine=="x86_64" and os.geteuid()!=0,"nonroot Intel macOS cross-build host required")
    rd=Path(sys.argv[1]).resolve()
    summary=Path(sys.argv[2]).resolve()
    uni,board=rd/"unixnu",rd/"board"
    contract=audit.inspect(uni,board)
    emit("B42_SOURCE_CONTRACT",{"source_blobs":contract["source_blobs"],"external_archives":len(contract["external_archives"])})
    derived=derive_provider()
    rc=call([sys.executable,"-u",derived,rd,summary]).returncode
    require(rc==0,"fixed public provider stage failed")
    report=json.loads((rd/"b36-result.json").read_text())
    result={"baseline":report["baseline"],"providers":{k:v["status"] for k,v in report["providers"].items()},
            "object_definitions":report["baseline_symbols_with_object_definition"],"missing":report["baseline_symbols_missing"],
            "full_board_link_qualified":False,"physical_handoff":"HOLD"}
    rc=call([sys.executable,"-u",ROOT/"b39/storage.py",rd]).returncode
    result["storage_rc"]=rc
    if rc==0:
        storage=json.loads((rd/"b37-storage-result.json").read_text())
        result["storage"]=storage
        # For baseline name accounting select actual composite over standalone RamBlock.
        owners={k:[x for x in v if x not in ("RamBlock","corecrypto-plain","board-storage-hooks","SoftwareAES","board-legacy-probe")] for k,v in report["owners"].items()}
        for s in storage["symbols"]:
            if s in owners: owners[s].append("storage-composite")
        result["diagnostic_subset_symbol_owners"]=owners
        result["diagnostic_subset_symbol_definition_count"]=sum(bool(v) for v in owners.values())
        result["diagnostic_subset_symbol_missing"]=[s for s,v in owners.items() if not v]
        try:
            result["matrix"]=matrix.run(rd,report,b35)
            adapter=result["matrix"]["adapter"]
            require(adapter["status"]=="OBJECT_PASS","readv adapter compile HOLD")
            result["board_closure"]=advance(rd,report,result["matrix"],b35)
            result["transitive"]=advance_more(rd,result["board_closure"],b35)
            result["diagnostic_link"]=run_link(rd,report,storage,uni,board,adapter,result["board_closure"]["selected"]+result["transitive"]["selected"])
            old=set(SPEC["baseline_missing"])
            link=result["diagnostic_link"]
            if link["rc"]==0 or link["undefined_symbols"]:
                new=set(link["undefined_symbols"])
                link.update(previous_missing_count=len(old),current_missing_count=len(new),resolved_previous=sorted(old-new),new_imports=sorted(new-old),remaining_previous=sorted(new&old))
                link["candidate_mentions"]=candidate_mentions(rd,new,dict(os.environ,GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull))

        except Exception as e: result["diagnostic_link"]={"status":"HOLD","reason":str(e)}
    else:
        result["diagnostic_link"]={"status":"HOLD","reason":"storage composite not verified"}
    with (rd/"b42-result.json").open("x") as f:
        json.dump(result,f,indent=2)
    emit("B42_RESULT",result)
    print("B42_COMPLETE; full_board_link=HOLD; physical_handoff=HOLD; no firmware or artifact export",flush=True)
    return 0
if __name__=="__main__":
    try: sys.exit(main())
    except Exception as e:
        print("B42_HOLD",type(e).__name__,str(e),flush=True)
        sys.exit(1)
