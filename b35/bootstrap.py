#!/usr/bin/env python3
"""Public source-only XNU bootstrap; no device, IPSW, prelink, firmware or SDK export."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time
import tomllib
import zipfile

LOCK_PATH=Path(__file__).with_name("locks.json")
LOCK=json.loads(LOCK_PATH.read_text())
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def run(argv,cwd=None,env=None,capture=False):
    return subprocess.run([str(x) for x in argv],cwd=cwd,env=env,check=True,
                          stdout=subprocess.PIPE if capture else None,text=True).stdout
def git(p,*args,capture=False):
    return run(["git","-C",p,*args],capture=capture)
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def jsonsha(x):
    return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def blob(p):
    b=p.read_bytes()
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def checked_file(p,root,expected=None):
    need(p.is_relative_to(root), "path escapes source root")
    for x in (p,*p.parents):
        if x==root: break
        need(not x.is_symlink(),"unexpected symlink "+str(p))
    need(p.is_file(),"missing "+str(p))
    if expected: need(blob(p)==expected, "blob mismatch "+str(p))
    return p
def checkout(root,key):
    pin=LOCK["pins"][key]
    p=root/key
    p.mkdir()
    git(p,"init","-q")
    git(p,"fetch","--no-tags","--depth=1","https://github.com/"+pin["repo"]+".git",pin["commit"])
    need(git(p,"rev-parse","FETCH_HEAD",capture=True).strip()==pin["commit"],"commit mismatch "+key)
    tree=git(p,"rev-parse","FETCH_HEAD^{tree}",capture=True).strip()
    need(not pin["tree"] or tree==pin["tree"],"tree mismatch "+key)
    git(p,"fsck","--full","--no-reflogs")
    git(p,"checkout","--detach",pin["commit"])
    need(not git(p,"status","--porcelain","--untracked-files=all",capture=True).strip(),"checkout not clean "+key)
    if key in LOCK["file_counts"]:
        entries=git(p,"ls-tree","-r","HEAD",capture=True).splitlines()
        count=sum(x.startswith(("100644 blob ","100755 blob ")) for x in entries)
        need(count==LOCK["file_counts"][key],"regular blob count mismatch "+key)
    print("B35_SOURCE_PIN_PASS",key,pin["commit"],tree,flush=True)
    return p
def patch_all(roots,source,rd):
    # Reconstruct the four pinned series; compare exactly to the B30 ordered plan.
    import posixpath
    mapping={"arch":("unixnu","profiles/arch/arm64e"),"soc":("canoe-kernel","board/sm8850"),
             "os":("unixnu","profiles/os/macos-27.3-26C5035r"),"device":("canoe-kernel","board/opd2511")}
    computed=[]
    for tag,series in zip(mapping,LOCK["series"],strict=True):
        role=series["role"]; root=roots[role]
        raw=checked_file(root/series["path"],root,series["sha"]).read_text()
        lines=[s.strip() for s in raw.splitlines() if s.strip() and not s.lstrip().startswith("#")]
        need(len(lines)==series["original_count"],"series count mismatch")
        if tag=="os":
            anchor="arch:../../../patches/xnu-12377/zzz-boot-progress.patch"
            fix="arch:../../../patches/xnu/sheng-platform-power.patch"
            need(lines.count(anchor)==1 and fix not in lines,"OS ordering mismatch")
            lines.insert(lines.index(anchor),fix)
        need(len(lines)==series["effective_count"],"effective series count mismatch")
        for entry in lines:
            if ":" in entry:
                pre,rel=entry.split(":",1); p_role,base=mapping[pre]
                path=posixpath.normpath(base+"/"+rel)
            else:
                p_role=role;path=posixpath.normpath(posixpath.dirname(series["path"])+"/"+entry)
            need(not path.startswith(("../","/")),"patch path invalid")
            p=checked_file(roots[p_role]/path,roots[p_role])
            computed.append(dict(index=len(computed)+1,series=tag,role=p_role,path=path,sha=blob(p),size=p.stat().st_size))
    need(computed==LOCK["patches"] and len(computed)==185,"B30 patch plan mismatch")
    with (rd/"patch-apply.log").open("w") as log:
        for x in computed:
            p=roots[x["role"]]/x["path"]
            raw=p.read_bytes()
            need(b"\0" not in raw and b"GIT binary patch" not in raw,"non-text patch")
            need(not re.search(rb"(?m)^(?:old mode|new mode|new file mode|deleted file mode|index [^\n]+) (?:120000|160000)$",raw),"link patch")
            for flags in (["--check"],[]):
                res=subprocess.run(["git","apply",*flags,str(p)],cwd=source,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
                log.write(f"{x['index']} {p.name} {flags}\n"+res.stdout.decode(errors="replace"))
                if res.returncode:
                    print(res.stdout.decode(errors="replace"),flush=True)
                    raise RuntimeError("patch apply failed "+str(x["index"])+" "+p.name)
    (rd/"patch-list.txt").write_text("\n".join(f"{x['index']} {x['role']}:{x['path']} {x['sha']}" for x in computed)+"\n")
    inv={}
    for d,ds,fs in os.walk(source,followlinks=False):
        if Path(d)==source and ".git" in ds: ds.remove(".git")
        for n in ds+fs: need(not (Path(d)/n).is_symlink(),"symlink in patched tree")
        for n in fs:
            p=Path(d)/n
            inv[p.relative_to(source).as_posix()]=sha(p)
    print("B35_PATCH_CHAIN_PASS",len(computed),"files",len(inv),"canonical_sha256",jsonsha(inv),flush=True)
    return jsonsha(inv)
def config_for(uni,board):
    cfg={}
    pathlist=[uni/"profiles/arch/arm64e/configs/common.config",board/"board/sm8850/configs/sm8850.config",
              uni/"profiles/os/macos-27.3-26C5035r/configs/macos.config",board/"board/opd2511/configs/opd2511_macos_defconfig"]
    for p in pathlist:
        for l in p.read_text().splitlines():
            l=l.strip()
            m=re.fullmatch(r"# CONFIG_(XNU_[A-Z0-9_]+) is not set",l)
            if m: cfg[m[1]]="0";continue
            if not l or l.startswith("#"): continue
            m=re.fullmatch(r"CONFIG_(XNU_[A-Z0-9_]+)=(.*)",l)
            need(m,"unexpected config entry")
            k,v=m.groups()
            cfg[k]= "1" if v=="y" else "0" if v=="n" else json.loads(v) if v.startswith('"') else v
            need(isinstance(cfg[k],str),"non-string config")
    profile=tomllib.loads((uni/"profiles/os/macos-27.3-26C5035r/profile.toml").read_text())
    arch=tomllib.loads((uni/"profiles/arch/arm64e/profile.toml").read_text())["arch"]
    osc=profile["os"]
    need(arch["name"]=="arm64e" and arch["page_size"]==4096 and osc["target"]=="macosx" and osc["xnu_revision"]==LOCK["pins"]["xnu"]["commit"],"unexpected profile")
    cfg.setdefault("XNU_ARM64_16K_PAGES","0")
    need(cfg["XNU_ARM64_16K_PAGES"]=="0" and cfg["XNU_OWNER_DATA_VOLUME_UUID"]=="00000000-0000-0000-0000-000000000000","unexpected board config")
    for key,name in (("os_volume_uuid","ROOT"),("systemos_volume_uuid","CACHE"),("app_volume_uuid","APP")):
        cfg["XNU_OWNER_"+name+"_VOLUME_UUID"]=profile["root"][key]
    for tag,src in (("OS","os"),("SYSTEMOS","systemos"),("APP","app")):
        for typ,field in (("SHA256","_image_sha256"),("UUID","_volume_uuid")):
            cfg[f"UNIXNU_ROOT_{tag}_{typ}"]=profile["root"][src+field]
    cfg.update(UNIXNU_XNU_TAG="xnu-"+osc["xnu_version"],UNIXNU_XNU_COMMIT=osc["xnu_revision"],
               UNIXNU_XNU_DARWIN=osc["darwin"],UNIXNU_XNU_VERSION=osc["xnu_version"],UNIXNU_XNU_TARGET="macosx",
               UNIXNU_XNU_ARCH="arm64e",UNIXNU_IOS_VERSION=osc["ios_version"],UNIXNU_DRIVERKIT_TAG=osc["driverkit_tag"],
               UNIXNU_TRUSTCACHE_TAG=osc["trustcache_tag"],UNIXNU_IPSW_BUILD=profile["ipsw"]["build"],
               UNIXNU_OS_PROFILE=str(uni/"profiles/os/macos-27.3-26C5035r/profile.toml"),
               XNU_BOOTSTRAP="1",XNU_BOOT_PROGRESS="0",XNU_BUILD_TARGET="build")
    for name,tag in (("libplatform","libplatform-375.120.2"),("libdispatch","libdispatch-1542.100.32"),("AvailabilityVersions","AvailabilityVersions-157.2")):
        cfg["UNIXNU_"+name.upper()+"_TAG"]=tag
        cfg["UNIXNU_"+name.upper()+"_COMMIT"]=LOCK["pins"][name]["commit"]
    return cfg
def restore_headers(uni,source,refs):
    cache=uni/".cache/sources";cache.mkdir()
    for key,dir,name in (("xnu","iokit/DriverKit","xnu-driverkit-12377.121.6.json"),
                         ("xnu","iokit/DriverKit/crypto","xnu-driverkit-crypto-12377.121.6.json"),
                         ("trustcache","EXTERNAL_HEADERS/TrustCache","xnu-trustcache-8796.101.5.json")):
        entries=[]
        for p in sorted((refs[key]/dir).glob("*.h")):
            rel=p.relative_to(refs[key]).as_posix()
            expected=git(refs[key],"rev-parse","HEAD:"+rel,capture=True).strip()
            checked_file(p,refs[key],expected)
            entries.append({"type":"file","name":p.name,"sha":expected,
                            "download_url":"https://raw.githubusercontent.com/apple-oss-distributions/xnu/"+LOCK["pins"][key]["commit"]+"/"+rel})
            dest=source/rel
            if not dest.exists():
                dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_bytes(p.read_bytes())
        need(entries,"public header list empty "+dir)
        (cache/name).write_text(json.dumps(entries))
        print("B35_PUBLIC_HEADERS_PINNED",dir,len(entries),flush=True)
def macho(p):
    with p.open("rb") as f: h=f.read(32)
    need(len(h)==32,"short Mach-O")
    magic,cpu,sub,kind=struct.unpack_from("<4I",h)
    need(magic==0xfeedfacf and cpu==0x100000c and sub&0xffffff==2 and kind==1,"not ARM64e MH_OBJECT")
    return {"bytes":p.stat().st_size,"sha256":sha(p),"subtype":sub,"filetype":kind}
def evidence(uni,rc,log):
    fw=uni/".cache/fakeroot/System/Library/Frameworks/Kernel.framework/Versions/A"
    fire=uni/".cache/fakeroot/usr/local/lib/kernel/libfirehose_kernel.a"
    obj=uni/"build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    startup=obj/"osfmk/DEVELOPMENT/startup.o"
    record=startup.with_suffix(".o.json");link=obj/"link.filelist"
    result={"returncode":rc,"objects":len(list(obj.rglob("*.o"))) if obj.is_dir() else 0,
            "headers":any((fw/side/"kern/clock.h").is_file() for side in ("Headers","PrivateHeaders")),
            "physical_handoff":"HOLD"}
    if fire.is_file():
        archs=run(["xcrun","lipo","-archs",fire],capture=True).strip()
        result["firehose"]={"sha256":sha(fire),"bytes":fire.stat().st_size,"archs":archs}
        if archs=="arm64e": print("B35_FIREHOSE_ARM64E_PASS",sha(fire),flush=True)
    if startup.is_file(): result["startup"]=macho(startup)
    if record.is_file():
        result["startup_record_sha256"]=sha(record)
        result["macos_target"]="XNU_TARGET_OS_OSX" in record.read_text()
    if link.is_file():
        files=[x.strip() for x in link.read_text().splitlines() if x.strip()]
        result["link_objects"]=len(files)
        result["link_missing"]=sum(not (obj/x).is_file() for x in files)
        result["link_sha256"]=sha(link)
    result["linker_undefined"]=bool(re.search(r"Undefined symbols for architecture|ld: symbol\(s\) not found",log,re.I))
    complete=result.get("headers") and result.get("firehose",{}).get("archs")=="arm64e" and result.get("startup") and result.get("macos_target") and result.get("link_objects",0)>0 and result.get("link_missing")==0
    if complete and rc==0: result["status"]="B35_XNU_BOOTSTRAP_OBJECTS_PASS"
    elif complete and result["linker_undefined"]: result["status"]="B35_XNU_BOOTSTRAP_OBJECTS_PASS_LINK_HOLD"
    else: result["status"]="B35_XNU_BOOTSTRAP_HOLD"
    print("B35_RESULT",json.dumps(result,sort_keys=True),flush=True)
    print(result["status"],flush=True)
    return result
def main():
    rd=Path(sys.argv[1]).resolve();rd.mkdir()
    need(sys.platform=="darwin" and os.uname().machine=="arm64","native macOS ARM64 required")
    need(os.geteuid()!=0,"no root")
    os.environ.update(GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull)
    refs={key:checkout(rd,key) for key in ("unixnu","board","xnu","libplatform","libdispatch","AvailabilityVersions","trustcache")}
    uni=refs["unixnu"]; cfg=config_for(uni,refs["board"])
    (uni/"refer").mkdir(exist_ok=True);(uni/".cache").mkdir(exist_ok=True)
    for key in ("xnu","libplatform","libdispatch","AvailabilityVersions"):
        git(uni,"clone","--shared",refs[key],uni/"refer"/key)
    source=uni/".cache/xnu-work"
    git(uni,"clone","--shared",refs["xnu"],source)
    patch_all({"unixnu":uni,"canoe-kernel":refs["board"]},source,rd)
    restore_headers(uni,source,refs)
    env={k:os.environ[k] for k in ("PATH","HOME","TMPDIR","DEVELOPER_DIR") if k in os.environ}
    env.update(cfg,LC_ALL="C",JOBS="3",ZERO_AR_DATE="1",GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull,UNIXNU_PATCH_LIST=str(rd/"patch-list.txt"),
               UNIXNU_GENERATED_DIR=str(uni/"build/generated"))
    (uni/"build/generated").mkdir(parents=True)
    print("B35_NATIVE_XNU_BOOTSTRAP_BEGIN; public compile only",flush=True)
    logfile=rd/"bootstrap.log"
    with logfile.open("w") as f:
        proc=subprocess.Popen(["/bin/bash",str(uni/"scripts/build-xnu-4k-baseline.sh")],cwd=uni,env=env,stdout=f,stderr=subprocess.STDOUT)
        while True:
            try: rc=proc.wait(timeout=40);break
            except subprocess.TimeoutExpired: print("B35_BUILD_RUNNING log_bytes="+str(logfile.stat().st_size),flush=True)
    log=logfile.read_text(errors="replace")
    lines=log.splitlines()
    # The runner contains only public inputs; emit useful compile diagnostics, not generated binaries.
    print("B35_BUILD_EXIT",rc,"log_lines",len(lines),"sha256",sha(logfile),flush=True)
    for i,l in enumerate(lines):
        if re.search(r"error:|fatal error|\*\*\*|Undefined symbols for architecture",l,re.I):
            j=max(0,i-4)
            print("\n".join(lines[j:i+5]),flush=True)
            if sum(1 for x in lines[:i+1] if re.search(r"error:|fatal error|\*\*\*|Undefined symbols for architecture",x,re.I))>=12: break
    print("\n".join(lines[-80:]),flush=True)
    result=evidence(uni,rc,log)
    print("B35_NO_IPSW_NO_DEVICE_NO_EXPORT; physical_handoff=HOLD",flush=True)
    return 0 if result["status"].startswith("B35_XNU_BOOTSTRAP_OBJECTS_PASS") else 1
if __name__=="__main__":
    try: sys.exit(main())
    except Exception as e:
        print("B35_HOLD:",type(e).__name__,str(e),flush=True)
        sys.exit(1)
