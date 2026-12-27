"""Verify the one guest algorithm label against cached, unmodified IPSW inputs.

No network requests. No firmware or protected component is executed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tomllib

from source_method import check, extract, metadata


def pinned(path, expected):
    data = path.read_bytes()
    check(hashlib.sha256(data).hexdigest() == expected, "input differs: " + path.name)
    return data


def audit(uni, stock, dt, adt):
    script = uni / "scripts"
    pinned(script / "unixnu/ipsw.py", "a8a18405903022985f09dd88faa485b5adf027548dd15d249dae2cfd07a54e5d")
    pinned(script / "qemu-entry/make-dt.py", "92b916673c86058afdc3fdf91000e15f91689d972ec65c56278bf1068f6e1d66")
    sys.path.insert(0, str(script))
    from unixnu.ipsw import im4p_payload
    profile = tomllib.loads(pinned(uni / "profiles/os/macos-27.3-26C5035r/profile.toml",
                           "6b1c6b053d768fb5a7d992f713fe115195f7d6cc4eb6bb922802fe423bfbbe80").decode())["ipsw"]
    archive = stock / "ipsw" / profile["build"]
    manifest = plistlib.loads(pinned(archive / "BuildManifest.plist",
                              "58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a"))
    check(manifest["ProductBuildVersion"] == profile["build"] and
          manifest["ProductVersion"] == profile["version"] and
          profile["product"] in manifest["SupportedProductTypes"], "IPSW release mismatch")
    components = {"DeviceTree": pinned(dt, "7810505c5da4894725aed79b21ba673d651fc9fddaf04aafce58ab6f8cd65797"),
                  "KernelCache": pinned(archive / "kernel.im4p",
                                        "66bbe2fa3edfae6fe7b479ce78a7e3935ea29ae2f155e0f4ef45cd5b03594720")}
    matches = [r["Manifest"] for r in manifest["BuildIdentities"]
               if r["Info"]["DeviceClass"] == profile["device_class"] and r["Info"]["RestoreBehavior"] == "Erase"
               and int(r["ApChipID"],16) == profile["chip_id"] and int(r["ApBoardID"],16) == profile["board_id"]]
    check(matches and all(all(hashlib.sha384(data).digest() == entry[key]["Digest"]
                              for key,data in components.items()) for entry in matches),
          "component digests disagree")
    tool = stock / "tools/bin/lzfse"
    lib = stock / "tools/lib"
    pinned(tool, "cb0166f450d20ebc8d2c18fcc7b21e8ee8396dad8a77382365f0a52c1d5ab71d")
    pinned(lib / "liblzfse.so", "b8c6dac99d1565990b451c3f6ed2fa6182004640e880f7fd71f7ede2b46c3ae6")
    blob = subprocess.run([tool,"-decode"],input=im4p_payload(components["DeviceTree"]),
                          env=dict(os.environ,LD_LIBRARY_PATH=str(lib)),capture_output=True,
                          check=True,timeout=15).stdout
    check(blob == adt.read_bytes(), "LZFSE output differs")
    name, value = extract(adt)
    return dict(scope="local component digests and decoded field only",
                components=sorted(components), matching_rows=len(matches), imported=[metadata(value)])


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("uni", "stock", "tree", "adt"):
        p.add_argument("--"+k, type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(audit(a.uni.resolve(),a.stock.resolve(),a.tree,a.adt),indent=2))
