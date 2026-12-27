"""Stage only the original 26C5035r kernelcache and build manifest for local ABI checks."""
import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import sys
import tomllib
from types import SimpleNamespace

from prelink import PROFILE, KC_SHA, sha, require

HASHES={
    "BuildManifest.plist":"58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a",
    "kernel.im4p":"66bbe2fa3edfae6fe7b479ce78a7e3935ea29ae2f155e0f4ef45cd5b03594720",
}
TOOLS={
    "__init__.py":"c6ae444a32411f12494607894581cc27d6bfec49c2f5712fe47a26cece5d1007",
    "ipsw.py":"a8a18405903022985f09dd88faa485b5adf027548dd15d249dae2cfd07a54e5d",
    "util.py":"4ea3213a727fc52760791b48ea45699ce074b4f8dc8bc5c7131b54ef277a95c5",
}


def stage(uni, work, fetch):
    os.umask(0o077)
    raw=(uni/"profiles/os/macos-27.3-26C5035r/profile.toml").read_bytes()
    require(hashlib.sha1(b"blob %d\0"%len(raw)+raw).hexdigest()==PROFILE,"profile drift")
    profile=tomllib.loads(raw.decode())
    require(profile["kernel"]["prelink"]["kernelcache_sha256"]==KC_SHA,"wrong stock input")
    for name,h in TOOLS.items():
        require(sha((uni/"scripts/unixnu"/name).read_bytes())==h,"unexpected reader "+name)
    sys.path.insert(0,str(uni/"scripts"))
    from unixnu.ipsw import Ipsw, kernelcache
    ctx=SimpleNamespace(board=profile,out_root=work)
    folder=work/"ipsw/26C5035r"
    folder.mkdir(parents=True,exist_ok=True)
    source=None
    for name,h in HASHES.items():
        path=folder/name
        if not path.exists():
            require(fetch,"missing input "+name+" (use --fetch to read this member from the pinned IPSW)")
            if source is None:
                os.environ["UNIXNU_IPSW_JOBS"]="4"
                source=Ipsw(ctx,profile["ipsw"]["url"])
            data=source.read("KernelCache") if name=="kernel.im4p" else source.zip.read(name)
            require(sha(data)==h,"download drift "+name)
            with path.open("xb") as f:
                f.write(data)
        require(path.is_file() and not path.is_symlink() and sha(path.read_bytes())==h,"cache drift "+name)
    manifest=plistlib.loads((folder/"BuildManifest.plist").read_bytes())
    images=[i for i in manifest["BuildIdentities"] if i["Info"]["DeviceClass"]=="k114cap"
            and int(i["ApChipID"],16)==24656 and int(i["ApBoardID"],16)==4]
    payload=(folder/"kernel.im4p").read_bytes()
    require(manifest["ProductBuildVersion"]=="26C5035r" and "Mac17,11" in manifest["SupportedProductTypes"]
            and images and all(i["Manifest"]["KernelCache"]["Digest"]==hashlib.sha384(payload).digest()
                               for i in images),"BuildManifest mismatch")
    output=folder/"kernelcache.decompressed"
    if output.exists():
        require(not output.is_symlink() and sha(output.read_bytes())==KC_SHA,"cached kernelcache drift")
    else:
        local=SimpleNamespace(cache=folder,read=lambda component:payload)
        require(kernelcache(ctx,local)==output and sha(output.read_bytes())==KC_SHA,"decoded kernelcache drift")
    print("PROFILE_AND_DIGEST_MATCH",output,KC_SHA)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("unixnu",type=Path)
    cli.add_argument("work",type=Path)
    cli.add_argument("--fetch",action="store_true")
    args=cli.parse_args()
    stage(args.unixnu.resolve(),args.work.resolve(),args.fetch)
