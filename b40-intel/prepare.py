#!/usr/bin/env python3
"""Derive the B40 orchestration for Intel macOS host, not an x86 kernel."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

# Pin the original exact files from B40 commit a25418c.
changes = {
    "b35/bootstrap.py": (
        "82490a106e2dcad5545862b792b771517071fdad3d84cd41c4c08e3f424fe59e",
        'need(sys.platform=="darwin" and os.uname().machine=="arm64","native macOS ARM64 required")',
        'need(sys.platform=="darwin" and os.uname().machine=="x86_64","Intel macOS cross-build host required")',
    ),
    "b39/storage.py": (
        "60f842c45137ce34958508e302743a2daf4d8b81987b966c497b0180170da671",
        'need(sys.platform == "darwin" and os.uname().machine == "arm64" and os.geteuid() != 0, "non-root native macOS arm64 required")',
        'need(sys.platform == "darwin" and os.uname().machine == "x86_64" and os.geteuid() != 0, "non-root Intel macOS cross-build host required")',
    ),
    "b40/native.py": (
        "e4c8489f0b5cfaf5d0bdc1c2e25d1a862d2fc3a39065500bbb9c9bf386127c05",
        'require(sys.platform=="darwin" and os.uname().machine=="arm64" and os.geteuid()!=0,"native nonroot macOS ARM64 required")',
        'require(sys.platform=="darwin" and os.uname().machine=="x86_64" and os.geteuid()!=0,"non-root Intel macOS cross-build host required")',
    ),
}
def require(ok, msg):
    if not ok: raise RuntimeError(msg)
def sha(data):
    return hashlib.sha256(data).hexdigest()
def derive(source, output):
    require(not output.exists(), "fresh derivative required")
    edits={}
    for rel,(expected,old,new) in changes.items():
        p=source/rel
        require(not p.is_symlink() and p.is_file(), "missing ordinary file "+rel)
        raw=p.read_bytes()
        require(sha(raw)==expected and raw.count(old.encode())==1, "original source drift "+rel)
        replaced=raw.replace(old.encode(),new.encode())
        require(replaced.replace(new.encode(),old.encode())==raw,"non-reversible edit "+rel)
        edits[rel]=(raw,replaced)
    output.mkdir()
    for d in ("b35","b36","b37","b39","b40"):
        shutil.copytree(source/d,output/d)
    for rel,(raw,replaced) in edits.items():
        (output/rel).write_bytes(replaced)
        print("B40_INTEL_HOST_DELTA",json.dumps({"path":rel,"before":sha(raw),"after":sha(replaced),"scope":"host guard only"}),flush=True)
    print("B40_INTEL_DERIVATIVE_PASS; kernel target ARM64e unchanged",flush=True)
if __name__=="__main__":
    require(sys.platform=="darwin" and os.uname().machine=="x86_64" and os.geteuid()!=0,"Intel Darwin nonroot host required")
    derive(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
