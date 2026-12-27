"""Offline, strict 26C5035r fileset experiment. Never installs or starts an image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"m1"))
from import_kernel import read
from kernel_audit import audit_kernel, require
from check_security_kc import KC_SHA, ROOTS

PROFILE = "9fd2f063654170dd4654e814e6c825e373941175"
KIT = "dde468a0dc0b9b876c60a4697f8a761c9fd59ddf"
KIT_SHA256 = "63d3bc227ff88013e6998257b1bfbb78bad29f34dc972f7208cd2649fcfa1f4a"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tool_id(kit):
    # Include both executable tools and their version-specific pairing data.
    files = sorted([*kit.glob("*.py"),*kit.glob("fixtures/**/*.json")])
    return sha(json.dumps({p.relative_to(kit).as_posix():sha(p.read_bytes()) for p in files},
                          sort_keys=True).encode())


def recover(archive, key, expected, rev, out):
    require(key.is_file() and not key.is_symlink() and not key.stat().st_mode & 0o077, "private key mode")
    with ZipFile(archive) as z:
        report=json.loads(read(z,"result.json",1<<20))
        row=report["links"]["collection"]
        info=row["mach.development.bcm2837.unstripped.noctf"]
        require(report["revision"]==rev and row["status"]=="PASS" and row["build_rc"]==0 and
                not row["nm_undefined"] and not row["ld_missing"] and not row["required_missing"],
                "unqualified CI collection")
        data=read(z,"collection.noctf.der",256<<20)
    require(info["sha256"]==expected and sha(data)==row["prelink_encrypted_sha256"],"CI digest drift")
    native=out/"mach.development.bcm2837.unstripped.noctf"
    subprocess.run(["openssl","smime","-decrypt","-binary","-inform","DER","-inkey",key,
                    "-out",native],input=data,check=True)
    require(sha(native.read_bytes())==expected and native.stat().st_size==info["bytes"],"noctf mismatch")
    audit=audit_kernel(native)
    require(audit["lc_dyld_chained_fixups_bytes"] and not audit["threaded_starts"] and
            audit["undefined"]==0 and audit["tg0_bytes"]==4096,"wrong prelink format")
    return native


def run(opt):
    os.umask(0o077)
    require(tool_id(opt.kit)==KIT_SHA256,"XnuPrelink tool or fixture drift")
    raw=opt.profile.read_bytes()
    require(hashlib.sha1(b"blob %d\0"%len(raw)+raw).hexdigest()==PROFILE,"profile drift")
    profile=tomllib.loads(raw.decode())
    spec=profile["kernel"]["prelink"]
    require(spec["kernelcache_sha256"]==KC_SHA==sha(opt.stock.read_bytes()),"stock KC digest")
    require(profile["ipsw"]["build"]=="26C5035r" and all(k in spec["roots"] for k in ROOTS),"root set")
    out=Path(tempfile.mkdtemp(prefix="pair-",dir=opt.work.resolve()))
    print(out,flush=True)
    native=recover(opt.archive,opt.key,opt.expected,opt.revision,out)
    roots=ROOTS
    args=[sys.executable,"-B",opt.kit/"emit_prelink.py","--kernel",native,"--prelinked",opt.stock,
          "--slide=0","--page-size","4096","--early-security-init",spec["early_security_init"]]
    for root in roots:
        args+=["--root",root]
    output=out/"kernel.macho"
    with (out/"prelink.log").open("wb") as log:
        proc=subprocess.run([*args,"--output",output],stdout=log,stderr=subprocess.STDOUT,timeout=600)
    row=dict(revision=opt.revision,native_sha256=opt.expected,stock_sha256=KC_SHA,kit=KIT,
             root_count=len(roots),status="HOLD",rc=proc.returncode,boot_demonstrated=False)
    evidence=out/"kernel.json"
    if evidence.exists():
        data=json.loads(evidence.read_text())
        missing=data.get("missing",{})
        row.update(missing_sites=sum(sum(x.values()) for x in missing.values()),owners=len(missing),
                   mapping_complete=data.get("mapping_complete"),candidate_written=data.get("candidate_written"))
        if (not proc.returncode and data.get("missing")=={} and data.get("stubbed")=={}
                and data["stub_symbol"] is None and data["allow_missing"] is False
                and data.get("mapping_complete") and data.get("candidate_written") and output.is_file()):
            actual=sha(output.read_bytes())
            require(actual==data["candidate_sha256"] and output.stat().st_size==data["candidate_bytes"]
                    and data["inputs"]["native_sha256"]==opt.expected and data["page_size"]==4096
                    and data["inputs"]["kernelcache_sha256"]==KC_SHA,"pairing metadata drift")
            row.update(status="MAPPED_ONLY",candidate_sha256=actual)
    (out/"summary.json").write_text(json.dumps(row,indent=2)+"\n")
    print(row)
    if row["status"]=="HOLD":
        print((out/"prelink.log").read_text(errors="replace")[-450:])
        return 2
    return 0


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    for key in ("kit","profile","stock","archive","key","work"):
        cli.add_argument("--"+key,required=True,type=Path)
    cli.add_argument("--expected",required=True,help="noctf SHA-256 from the Apple build log")
    cli.add_argument("--revision",required=True)
    sys.exit(run(cli.parse_args()))
