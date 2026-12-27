"""Read only version receipts and five saved ArmVirt ADTs. No kernel or guest access."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from platform_lab.volatile import _parse
from upstream_licenses.check import HERE, locked, require
from upstream_licenses.versions import REVISION, RECEIPT, RUN

B42 = "f7c51ab62e29886ec230e2493fc509680a3e8a8a"
OLD = "8ae7f35cf5b0754d7cc13f57c0aa614e3c6f4971"
BASE = {"b35/locks.json": "3d6f23fdaca183749f34417c77edc2899bd7a094",
        "b36/providers.json": "bd6e60b5486e49f71fa4298f06e2078334b9bfcf",
        "b42": "8676396f93875bac18921c45063e594fb920374a"}
RECEIPTS = "build-ci/policy_restore/receipts/" + RUN
FILES = {
    "history": ("round4/a06/prelink/history-final.json",
                "1e952133c0175b5b72b690765f22c5f6f0b76566a44d19c29fb352dbacd56447"),
    "strict": (RECEIPTS + "/review.json", "d25e8c1f1a416e474d318802f39f5c1a5191a78b19421e47a0682461638f96a5"),
    "before": ("round4/a06/kpi/history.json",
               "10fbd11d1766befb3932d29ab4c26097c358b7d8c50f2df37a4db0a09b69e5e9"),
    "after": (RECEIPTS + "/kpi-real.json", "ebb4ff54d013d6dc20dd4c0c1af61b77c3051ccc9b9421c692b696bdbad519de"),
    "touch": ("round4/a10/touch_input/family/audit5/result.json",
              "c70cff60adeb50a917aac9e0ad3325597431a1c4faf5992a8014947eebc97775"),
    "deploy": ("round4/a06/private-abi/review.json",
               "ac80658ae5745919ccd15d05f2707e3fbc577bf75349acab54171f4b4ebb73fc"),
}
STRICT = "test-8ptae97v"
SAMPLES = {
    STRICT: "23096062efb6aaff22f373ef9c6e98774f7575e0f51b5e891c346ceb6f488eaa",
    "test-6_b7wuta": "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578",
    "test-ljj0hj6t": "83b722d4aad7205d297c409075c80b93de83fcb047deeb6e6c17f8370c283fd2",
    "test-mcuwef85": "a3bda775b7a74c96cedc77e0d6faebda44d4ae7bc80432e12eb83ff1be2eb881",
    "test-ukjspwvx": "f4c89b146c4023e76b7c9a7df8c11f8f5bf7b5318ee55945c1c20bf0684d3d3d",
}
PRIVATE = "com.apple.kpi.private"
HID = "com.apple.iokit.IOHIDFamily"
REPORT = "com.apple.iokit.IOReportFamily"


def revisions(repo):
    for revision in (B42, OLD, REVISION):
        lines = subprocess.check_output(["git", "--no-replace-objects", "ls-tree", revision, "--", *BASE],
            cwd=repo, text=True, env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0"))
        require({p: oid for _, _, oid, p in map(str.split, lines.splitlines())} == BASE, "source baseline")
    return BASE


def contracts(history, strict, before, after, touch, deploy):
    for row, kpi, rev in ((history, before, OLD), (strict, after, REVISION)):
        require(row["revision"] == rev and row["filesets"]["apfs"]["sha256"] == kpi["fileset_sha256"]
                and row["stock_sha256"] == kpi["stock_sha256"] == touch["kc_sha256"]
                and row["native_sha256"] == kpi["native_sha256"] != touch["m1_sha256"]
                and row["status"] == kpi["status"] == touch["admission"] == "HOLD", "receipt role mismatch")
    require(deploy["run"] == RUN and deploy["revision"] == REVISION
            and deploy["receipt_sha256"] == strict["report_sha256"] == RECEIPT
            and deploy["native_sha256"] == strict["native_sha256"], "deployment source")
    require(before.keys() == after.keys(), "KPI fields changed")
    delta = {k for k in before if before[k] != after[k]}
    require(delta == {"fileset_sha256", "native_sha256"}
            and history["profile_sha256"] == strict["profile_sha256"]
            and history["inputs"] == strict["inputs"], "version or dependency drift")
    apfs, kpi = strict["inputs"]["apfs"], after["inputs"]
    groups = kpi["groups"]
    require(len(apfs["closure"]) == 18 and len(apfs["executable"]) == 11
            and apfs["version_edges"] == kpi["versions_checked"] == 81 and kpi["kpi_edges"] == 63
            and len(groups) == 3 and all((r["native_version"], r["stock_version"]) ==
            ("25.5.0", "27.3.0") for r in groups.values()), "KPI group versions")
    minima = {r[PRIVATE] for r in kpi["direct_requirements"].values() if PRIVATE in r}
    require(minima == set(groups[PRIVATE]["declared_minima"]) ==
            {"8.0.0b1", "8.0", "8.0.0", "11.2", "15.0", "15.0.0", "18.0.0"}, "private minima")
    dep = touch["family_dependencies"]
    req = {r["provider"]: r["required"] for r in dep["versions"] if r["consumer"] == HID}
    absent = sorted(dep["modules"].keys() - set(apfs["closure"]))
    require(len(dep["versions"]) == 19 and len(req) == 9 and req[PRIVATE] == "22.0"
            and req[REPORT] == "1.0" and absent == [HID, REPORT] and not touch["linked"],
            "HID comparison is outside both closures")
    stock = deploy["exports"]
    sdk = touch["provider"]["sdk_build"]
    require(touch["provider"]["identifier"] == HID and sdk == "26C5035p"
            and len(stock["selected_private_consumers"]) == 3
            and all(v["sdk_build"] == sdk and v["minimum_system"] == "27.3"
                    for v in stock["selected_private_consumers"].values())
            and deploy["restore_metadata"]["build"] == "26C5035r", "stock build roles")
    return dict(common_stock_sha256=touch["kc_sha256"], xnu=after["xnu_version"],
                native_deployment=stock["native_kernel_deployment"], stock_deployment=stock["stock_kernel_deployment"],
                consumer_sdk_build=sdk, recovery_build=deploy["restore_metadata"]["build"],
                kpi_report_differences=sorted(delta), dependency_versions=kpi["versions_checked"],
                kpi_edges=kpi["kpi_edges"], local_kpi=groups[PRIVATE]["native_version"],
                stock_kpi=groups[PRIVATE]["stock_version"], apfs_closure_private_maximum="18.0.0",
                separate_hid_private_request=req[PRIVATE], missing_touch_modules=absent)


def sample(folder, name, review):
    record = json.loads(locked(folder, "result.json", SAMPLES[name]))
    layout = json.loads(locked(folder, "layout.json", record["files"]["layout.json"]))
    data = locked(folder, "qemu.adt", record["files"]["qemu.adt"])
    fileset = review["filesets"]["apfs"]
    require(record["kernel_sha256"] == fileset["sha256"] and record["fileset"] is True
            and record["physical_handoff"] == "HOLD" and record["boot_demonstrated"] is False
            and record["secure_dt_input_match"] and record["platform_args_match"]
            and record["adt_va_sha256"] == layout["adt_sha256"] == record["files"]["qemu.adt"]
            and len(data) == layout["tree_bytes"], "sample identity")
    if name == STRICT:
        meta = record["strict_measurement"]
        require(str(meta["run_id"]) == RUN and meta["attempt"] == 1
                and meta["review_sha256"] == FILES["strict"][1]
                and meta["map_sha256"] == fileset["mapping_sha256"], "strict measurement")
    else:
        require(record.get("strict_measurement") is None, "historical sample")
    tree = _parse(data)
    props = {(p, k): val for p, attributes in tree.items() for k, val in attributes.items()}
    size = int.from_bytes(tree["/chosen"]["darwinboot-memory-size"], "little")
    ramdisk = "RAMDisk" in tree["/chosen/memory-map"]
    command = layout["command_line"].split()
    require(size == layout["window"] and ramdisk == ("rd=md0" in command) == ("offline-apfs-load=1" in command)
            and (record["timebase"] == "scaled24") == ("timebase-hz=24000000" in command)
            and (size, ramdisk) == ((256 << 20, False) if name == STRICT else (768 << 20, True))
            and int.from_bytes(tree["/chosen"]["dram-size"], "little") == record["guest_ram_bytes"] == 4 << 30
            and int.from_bytes(tree["/cpus/cpu0"]["timebase-frequency"], "little") == layout["cntfrq"] == 19200000,
            "unmatched experiment inputs")
    require(not any("version" in k.lower() for _, k in props)
            and not any(v in data for v in (b"26C5035r", b"25.5.0", b"27.3.0", b"12377.121.6",
                                             b"13432.60.57")), "new version evidence")
    return props, dict(fileset=record["kernel_sha256"], adt=layout["adt_sha256"], adt_bytes=len(data),
                       window_mib=size >> 20, ramdisk=ramdisk, timebase=record["timebase"])


def differences(trees):
    keys = set.union(*(set(t) for t in trees))
    changed = {k for k in keys if len({t.get(k) for t in trees}) > 1}
    require(len(keys) == 30 and changed == {("/chosen", "darwinboot-memory-size"),
            ("/chosen", "random-seed"), ("/chosen/memory-map", "RAMDisk")}, "unexpected ADT delta")
    return dict(equal_properties=len(keys - changed), changed_properties=sorted(p + "/" + k for p, k in changed))


def audit(workspace):
    repo = workspace / "build-ci"
    docs = {role: json.loads(locked(workspace, path, pin)) for role, (path, pin) in FILES.items()}
    summary = contracts(**docs)
    rows, trees = {}, []
    for name in SAMPLES:
        role = "strict" if name == STRICT else "history"
        tree, rows[name] = sample(repo / "chain" / name, name, docs[role])
        trees.append(tree)
    return dict(sources=revisions(repo), versions=summary, samples=rows, **differences(trees),
                adt_kpi_version=None, same_launch_inputs=False, guest_abi_verified=False, status="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=HERE.parents[1])
    args = parser.parse_args()
    try:
        print(json.dumps(audit(args.workspace), indent=2))
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
