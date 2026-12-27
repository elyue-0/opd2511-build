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


# --enforced-result checks the sealed link metadata. Host facts require the separate job excerpt.
RUN = "52137415235"
REVISION = "b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7"
WORKFLOW = ".github/workflows/opd2511-enforced.yml"
WORKFLOW_GIT_BLOB = "5f8b4918959e6b36455b1f5b5f7a05e184feb6cc"
RECEIPT = "604ba5ee14382858119fb420e550602829330cb2b52bb9cb8b097526a2c4e2f5"
TOOLROOT = "/Applications/Xcode_26.6.app/Contents/Developer"


def enforced_fields(row, workflow):
    """Classify direct observations separately from paths and source associations."""
    public = json.loads((HERE / "versions.json").read_bytes())
    refs = json.loads((HERE / "review.json").read_bytes())["components"]
    release = public["apple"]["26.5"]
    require(blob(workflow) == WORKFLOW_GIT_BLOB and b"runs-on: macos-26-intel" in workflow
            and b'test "$(uname -m)" = x86_64' in workflow
            and ("DEVELOPER_DIR: " + TOOLROOT).encode() in workflow, "unexpected workflow")
    require(row["revision"] == row["recheck"]["revision"] == REVISION
            and row["status"] == "PASS" and row["scope"] == "ENFORCED_NATIVE_LINKS_ONLY"
            and row["object_cache_used"] is False and row["cold"]["actions"] == 1086
            and row["bootstrap"]["macos_target"] is True, "unexpected run scope")
    probes = row["probes"]
    require(probes["version"] == row["compiler"] == "Apple clang version 21.0.0 (clang-2100.1.1.101)"
            and row["compiler_sha256"] == probes["compiler_sha256"] ==
            "d2e4bf622758eee1bf7267c060497fb2c41e098d37b0fca8be73898dc7e14eda"
            and row["tools"]["clang"] == probes["path"]
            and all(row["tools"][k] == TOOLROOT + "/Toolchains/XcodeDefault.xctoolchain/usr/bin/" + k
                    for k in ("clang", "iig", "ld")), "compiler or tool path disagreement")
    missing = row["driver_recipe"]["absent_sdk_includes"]
    sdk_path = TOOLROOT + "/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS26.5.sdk/"
    require(len(missing) == 4 and missing[::2] == ["-I", "-I"]
            and all(p.startswith(sdk_path) for p in missing[1::2]), "SDK path evidence")
    pins = {"xnu": row["policy_restore"]["apple"],
            **{k: row["pins"][k] for k in ("ArmCpu", "ArmDTPlatform", "libpthread")}}
    require(pins == {k: refs[r]["commit"] for k, r in (("xnu", "xnu"), ("ArmCpu", "armcpu"),
                                                        ("ArmDTPlatform", "dtplatform"),
                                                        ("libpthread", "pthread"))}
            and all(pins[k] == release["gitlinks"][k] for k in ("xnu", "libpthread"))
            and public["unixnu"]["base"]["armcpu"] == pins["ArmCpu"], "source pin disagreement")
    count = sum(name.endswith(".h") for name in public["driverkit_root"])
    require(row["headers"]["iokit/DriverKit"] == count == 17, "DriverKit count")
    require(len(probes["objects"]) == 4 and all(o["cpu_subtype"] == "0xc0000002"
            for o in probes["objects"].values()) and len(row["providers"]) == 6
            and all(p["arch"] == "arm64e" for p in row["providers"].values()), "architecture")
    links = row["links"]
    require(set(links) == {"collection", "standalone"}, "link modes")
    for mode, record in links.items():
        require(record["status"] == "PASS" and record["build_rc"] == 0
                and all(record[k] == [] for k in ("nm_undefined", "ld_missing", "required_missing")),
                "incomplete final link: " + mode)
        for name in (("static", "prelink_static") if mode == "collection" else ("static",)):
            info = record[name]
            require(info["status"] == "STATIC_LINK_AUDIT_PASS" and info["undefined"] == 0
                    and info["cpu_subtype"] == "0xc0000002" and info["deployment"] == "iOS 27.0"
                    and info["tg0_bytes"] == info["tg1_bytes"] == 4096
                    and info["boot_demonstrated"] is False, "link metadata: " + mode + "/" + name)
    require(row["boot_demonstrated"] is False
            and all(row[k] == "HOLD" for k in ("pid1", "desktop", "physical_handoff")), "run boundary")
    return {"run": RUN, "revision": REVISION, "scope": row["scope"],
            "workflow_runner": "macos-26-intel", "workflow_machine_check": "x86_64",
            "exact_host_build": None, "xcode_directory": TOOLROOT, "compiler": row["compiler"],
            "absent_include_sdk_path_only": "iPhoneOS26.5.sdk", "selected_sdk_build": None,
            "direct_source_commits": pins, "published_xnu_tag": release["xnu_tag"],
            "recorded_input_digests": {key: row[key] for key in (
                "config_sha256", "patch_list_sha256", "patched_sha256", "derived", "compiler_sha256")},
            "recorded_driverkit_header_count_only": count, "target": "arm64e",
            "cpu_subtype": "0xc0000002", "deployment": "iOS 27.0", "tg0_tg1_bytes": [4096, 4096],
            "link_modes": sorted(links), "target_kc_abi_verified": False, "boot_demonstrated": False}


def enforced(repo, result_path, job_path=None, *, derive_sdk=False):
    require(not derive_sdk or job_path is not None, "--derive-sdk requires --job")
    raw = result_path.read_bytes()
    require(sha256(raw).hexdigest() == RECEIPT, "unexpected result for run " + RUN)
    result, workflow = json.loads(raw), (repo / WORKFLOW).read_bytes()
    report = enforced_fields(result, workflow)
    if job_path is not None:
        from upstream_licenses.native_host import checked_job, preflight
        job = checked_job(job_path, workflow, result)
        report.update(job)
        if derive_sdk:
            report["sdk_preflight_inference"] = preflight(repo, result, job)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=HERE.parent)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--workspace", type=Path)
    mode.add_argument("--enforced-result", type=Path, help="read only the sealed 52137415235 result and workflow")
    parser.add_argument("--job", type=Path, help="also verify the filtered job.json for run 52137415235")
    parser.add_argument("--derive-sdk", action="store_true",
                        help="also check the pinned Python sources for the enforced preflight")
    args = parser.parse_args()
    if args.derive_sdk and args.job is None:
        parser.error("--derive-sdk requires --job")
    if args.job is not None and args.enforced_result is None:
        parser.error("--job requires --enforced-result")
    try:
        report = (enforced(args.repo, args.enforced_result, args.job, derive_sdk=args.derive_sdk)
                  if args.enforced_result is not None else audit(args.repo, args.workspace))
        print(json.dumps(report, indent=2))
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.error(str(error))
