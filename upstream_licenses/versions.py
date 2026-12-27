"""Offline public-source pin comparison. Never reads an SDK, KC or device."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import tomllib

from upstream_licenses.check import HERE, blob, require

PROFILE = "profiles/os/macos-27.3-26C5035r"
DRIVERKIT = "aaa4b34b5405091712b1346da210f3898cf003d6bd11c3308fd112fc7ad438d5"


def audit(repo, workspace=None):
    ref = json.loads((HERE / "versions.json").read_bytes())
    prior, release = (ref["apple"][v] for v in ("26.4", "26.5"))
    base = ref["unixnu"]["base"]
    b35 = json.loads((repo / "b35/locks.json").read_bytes())
    b36 = json.loads((repo / "b36/providers.json").read_bytes())
    touch = json.loads((repo / "touch_input/provider_sources.json").read_bytes())
    actual = {k: b35["pins"][k]["commit"] for k in
              ("xnu", "libplatform", "libdispatch", "AvailabilityVersions")}
    actual.update({k: b36[k]["commit"] for k in ("libpthread", "IOStorageFamily")})
    actual.update({k: touch[k] for k in ("IOHIDFamily", "IOGraphics")})
    require(actual == release["gitlinks"], "mixed macOS release sources")
    require(b35["pins"]["unixnu"]["commit"] == base["commit"]
            and b36["ArmCpu"]["commit"] == base["armcpu"]
            and touch["ShengHidInput"] == ref["sheng_hid_input"], "driver dependency changed")
    series = {item["path"]: item["sha"] for item in b35["series"] if item["role"] == "unixnu"}
    require(series == {"profiles/arch/arm64e/patches/xnu/series": base["arch_series"],
                       PROFILE + "/patches/xnu/series": base["os_series"]}, "mixed patch series")
    require({k: v for k, v in touch["blobs"].items() if k.endswith(".h")} == ref["touch_blobs"]
            and len(ref["touch_blobs"]) == 15, "touch source header drift")
    for k in ("driverkit_tree", "hid_driverkit_tree", "hid_build"):
        require(prior[k] == release[k], "recheck published interface delta: " + k)
    headers = {k: v for k, v in ref["driverkit_root"].items() if k.endswith(".h")}
    require(len(headers) == 17 and len(ref["driverkit_root"]) == 35
            and set(ref["hid_driverkit"]) == {"IOHIDDevice.iig", "IOHIDInterface.iig",
                                              "IOHIDEventService.iig"}, "public declaration sets")
    if workspace is not None:
        root = workspace / "b33-xnu-work/b33-49gdmrso/UniXNU"
        profile = (root / PROFILE / "profile.toml").read_bytes()
        lock = (workspace / "upstream-references/canoe-kernel/board/opd2511/unixnu.lock").read_bytes()
        require(blob(profile) == base["profile_blob"] and blob(lock) == ref["board_lock_blob"],
                "original public profile or board lock changed")
        for path, oid in series.items():
            require(blob((root / path).read_bytes()) == oid, "cached series differs: " + path)
        config = tomllib.loads(profile.decode())["os"]
        require(config["driverkit_tag"] == release["xnu_tag"]
                and config["xnu_revision"] == actual["xnu"], "profile version")
        pins = tomllib.loads(lock.decode())["source"]
        require(all(pins[k]["commit"] == rev for k, rev in actual.items() if k != "IOGraphics"),
                "board source revision")
        archive = (root / ".cache/sources/xnu-driverkit-12377.121.6.json").read_bytes()
        records = json.loads(archive)
        require(sha256(archive).hexdigest() == DRIVERKIT and len(records) == len(headers)
                and {r["name"]: r["sha"] for r in records} == headers, "B33 public DriverKit header set")
    return {"published_source_release": release["tag"], "matching_source_commits": len(actual),
            "touch_header_blobs": len(ref["touch_blobs"]), "cached_headers_checked": workspace is not None,
            "public_driverkit_headers": len(headers), "generated_hid_header_in_public_tree": False,
            "target_kc_abi_verified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=HERE.parent)
    parser.add_argument("--workspace", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(audit(args.repo, args.workspace), indent=2))
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.error(str(error))
