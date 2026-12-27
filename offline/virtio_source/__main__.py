"""Offline, source-only VirtioMmioBlock review. Python 3.11+. No downloads or build.

Run python3 -B offline/virtio_source --self-test from build-ci. The driver input
is the five plain files at the exact revision in pins.json, without git metadata.
Optionally supply --storage with the matching Apple public source directory.
Exit 0 covers source consistency only. --require-ready returns 2 on ABI HOLD.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WS = ROOT.parent
PINS = json.loads((HERE / "pins.json").read_bytes())
PROFILE = "macos-27.3-26C5035r"
CLASS = "NativeVirtioBlock"
COMPONENT = "VirtioMmioBlock"
ARCHIVE = "build/virtio-mmio-block/libVirtioMmioBlock.a"
RECIPE = "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
OSX_MEMBERS = ["doLockUnlockMedia", "reportLockability", "reportPollRequirements", "doDiscard"]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def git_id(kind, raw):
    return hashlib.sha1(f"{kind} {len(raw)}\0".encode() + raw).hexdigest()


def source(root, name):
    p = root / name
    require(p.resolve().is_relative_to(root.resolve()) and not p.is_symlink()
            and p.is_file() and p.stat().st_size <= 1 << 20, "expected source file: " + name)
    return p.read_bytes()


def selected(root, group):
    out = {}
    for name, sha in PINS[group]["blobs"].items():
        raw = source(root, name)
        require(git_id("blob", raw) == sha, "Git blob mismatch: " + name)
        out[name] = raw.decode()
    return out


def driver_tree(files):
    pin = PINS["driver"]
    require(set(files) == set(pin["sha256"]), "driver inventory")
    records = []
    for name, raw in sorted(files.items()):
        require(hashlib.sha256(raw).hexdigest() == pin["sha256"][name], "SHA256 mismatch: " + name)
        records.append(b"100644 " + name.encode() + b"\0" + bytes.fromhex(git_id("blob", raw)))
    require(git_id("tree", b"".join(records)) == pin["tree"], "driver Git tree")
    spdx = b"SPDX-License-Identifier: BSD-2-Clause-Patent"
    require(all(spdx in files[k] for k in ("LICENSE", CLASS + ".cpp")), "license")
    return files[CLASS + ".cpp"].decode()


def transport(cpp):
    # These checks explain a previously pinned source. They do not replace the file hashes.
    for reason, anchors in {
        "base class": ["class NativeVirtioBlock : public IOBlockStorageDevice"],
        "provider": ["compatible->getLength() != 12", '"virtio,mmio", 12',
                     '!provider->getProperty("dma-coherent")', "mapDeviceMemoryWithIndex(0,",
                     "mapping->getLength() < 0x108"],
        "modern block": ["read32(0x00) != 0x74726976", "read32(0x04) != 2", "read32(0x08) != 2"],
        "RO and VERSION_1": ["if (!(lowFeatures & (1U << 5)) || !(highFeatures & 1)) return false;"],
        "split ring": ["queueSize = 8;", "transferSize = 65536;", " + 128) = 1;",
                       "while (used[1] == usedIndex)", "clock_interval_to_deadline(1000,"],
        "read only": ["*request = {0, 0, sector};", "reportWriteProtection(bool *value) override { *value = true;",
                      "if (buffer->getDirection() != kIODirectionIn) return kIOReturnNotWritable;"],
    }.items():
        require(all(a in cpp for a in anchors), reason)
    start = cpp.split("bool NativeVirtioBlock::start(", 1)[-1].split("IOReturn NativeVirtioBlock::doAsyncReadWrite")[0]
    require(re.search(r"if \(readSectors\(0, 512\)\) return false;.*native_virtio_ready = 1;.*registerService\(\);",
                      start, re.S), "sector before publish")


def build_contract(u):
    config = tomllib.loads(u[f"profiles/os/{PROFILE}/profile.toml"])
    os = config["os"]
    require((os["name"], os["arch"], os["target"], os["ios_version"], os["xnu_revision"]) ==
            (PROFILE, "arm64e", "macosx", "27.0", "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"), "OS ABI")
    io, = [s for s in config["source"] if s["name"] == "IOStorageFamily"]
    require(io["commit"] == PINS["storage"]["commit"] and io["ref"] == "IOStorageFamily-337.100.1",
            "IOStorageFamily lock")
    require({"com.apple.filesystems.apfs", "com.apple.iokit.IOStorageFamily"} <= set(config["kernel"]["prelink"]["roots"]),
            "prelink roots")
    component, = [s for s in tomllib.loads(u["components.toml"])["component"] if s["id"] == COMPONENT]
    require(component["revision"] == PINS["driver"]["commit"] and PROFILE in component["os_abi"]
            and component["repository"] == "https://github.com/" + PINS["driver"]["repo"] + ".git"
            and component["path"] == "drivers/" + COMPONENT and component["source_files"] == [CLASS + ".cpp"]
            and component["build_stage"] == "kernel" and component["build"] == ["build-arm-driver.py", COMPONENT]
            and component["outputs"] == [ARCHIVE] and not component["verified_devices"], "component lock")
    builder = u["scripts/build-arm-driver.py"]
    require(all(a in builder for a in (RECIPE, "build/storage-abi/include", "check_object(destination.read_bytes()",
                                       "'xcrun', 'ar', 'rcs', archive, destination")), "object recipe")
    link = u["scripts/build-xnu-4k-baseline.sh"]
    require(all(a in link for a in ("NativeVirtioBlock currently requires the qualified NativeAES/original-storage",
                                      "KernelConfigTables.cpo_CFLAGS_ADD=$PERSONALITY_CFLAGS",
                                      "-DXNU_NATIVE_VIRTIO_BLOCK=1", ARCHIVE, "-Wl,-force_load,$VIRTIO_ARCHIVE",
                                      "LD_KERNEL_ARCHIVES=$KERNEL_EXTRA_ARCHIVES")), "static link")
    patch = "patches/xnu-12377/native-aes-personality.patch"
    require(patch in u["profiles/arch/arm64e/patches/xnu/series"]
            and re.search(r"XNU_NATIVE_VIRTIO_BLOCK\n.*?\bNativeVirtioBlock;.*?IOPlatformDevice;.*?1000:32;",
                          u[patch], re.S), "IOPlatformDevice personality")
    legacy = u["scripts/audit-storage-interface.py"]
    require("e45fbe30a7879e0b16e26dddb78538f1b00e0bff" in legacy and "(2, 0x110000)" in legacy
            and "audit['method_slots'] != 190" in u["scripts/build-virtio-mmio-bindings.py"], "legacy audit")
    require("TARGET_OS_OSX" not in builder and "TARGET_OS_OSX 1" in u["scripts/build-sheng-source-storage.py"],
            "macOS ABI review")
    return io["ref"]


def members(header):
    regions = re.findall(r"^#if TARGET_OS_OSX\n(.*?)^#endif", header, re.S | re.M)
    names = re.findall(r"virtual\s+IOReturn\s+(\w+)\s*\(", "\n".join(regions))
    require(names == OSX_MEMBERS and header.index("reportPollRequirements(") < header.index("doAsyncReadWrite(")
            < header.index("doDiscard("), "conditional virtuals")
    return names


def controls(u, files, cpp):
    passed = []
    def reject(reason, fn, data):
        try:
            fn(data)
        except ValueError as exc:
            require(str(exc) == reason, f"control {reason}: {exc}")
            passed.append(reason)
        else:
            raise ValueError("accepted control: " + reason)

    reject("driver inventory", driver_tree, {**files, "extra": b""})
    reject("SHA256 mismatch: LICENSE", driver_tree, {**files, "LICENSE": files["LICENSE"] + b" "})
    for reason, old, new in (("provider", "compatible->getLength() != 12", "compatible->getLength() != 11"),
                             ("modern block", "read32(0x04) != 2", "read32(0x04) != 1"),
                             ("RO and VERSION_1", "lowFeatures & (1U << 5)", "lowFeatures & (1U << 6)"),
                             ("read only", "!= kIODirectionIn)", "!= kIODirectionOut)"),
                             ("sector before publish", "readSectors(0, 512)", "readSectors(1, 512)")):
        reject(reason, transport, cpp.replace(old, new))
    path = f"profiles/os/{PROFILE}/profile.toml"
    reject("OS ABI", build_contract, {**u, path: u[path].replace('"arm64e"', '"arm64"')})
    reject("IOStorageFamily lock", build_contract, {**u, path: u[path].replace(PINS["storage"]["commit"], "other")})
    path = "scripts/build-xnu-4k-baseline.sh"
    reject("static link", build_contract, {**u, path: u[path].replace("-force_load,$VIRTIO_ARCHIVE", "missing")})
    return passed


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--driver", type=Path, default=WS / "m1-work/virtio-upstream/VirtioMmioBlock")
    ap.add_argument("--uni", type=Path, default=WS / "b33-xnu-work/b33-49gdmrso/UniXNU")
    ap.add_argument("--storage", type=Path, help="optional IOStorageFamily source root, not an archive or device")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--require-ready", action="store_true")
    args = ap.parse_args()

    for path, key, lock in (("b37/pins.json", "unixnu", "unixnu"), ("b36/providers.json", "IOStorageFamily", "storage")):
        project = json.loads(source(ROOT, path))[key]
        require(all(project[k] == PINS[lock][k] for k in ("repo", "commit", "tree")), "project lock " + key)
    u = selected(args.uni, "unixnu")
    ref = build_contract(u)
    entries = {p.name for p in args.driver.iterdir() if p.name != ".git"}
    require(entries == set(PINS["driver"]["sha256"]), "unexpected driver tree")
    files = {p: source(args.driver, p) for p in entries}
    require(not any((args.driver / name).stat().st_mode & 0o111 for name in entries), "driver file mode")
    cpp = driver_tree(files)
    transport(cpp)
    headers = None
    if args.storage:
        headers = selected(args.storage, "storage")
        require("#if TARGET_OS_OSX" in headers["IOStorage.h"], "IOStorage.h")
        members(headers["IOBlockStorageDevice.h"])

    result = dict(scope="offline source review only", source="PASS", license="BSD-2-Clause-Patent",
                  commit=PINS["driver"]["commit"], tree=PINS["driver"]["tree"],
                  cpp_sha256=PINS["driver"]["sha256"][CLASS + ".cpp"],
                  target=dict(profile=PROFILE, triple="arm64e-apple-ios27.0", storage=ref,
                              public_headers_checked=bool(headers), expected_target_os_osx_members=OSX_MEMBERS),
                  build=dict(recipe=RECIPE, archive=ARCHIVE, kind="XNU static -force_load",
                             personality="IOPlatformDevice", score=1000,
                             upstream_requires="NativeAES/original-storage prelink baseline"),
                  transport=dict(compatible_hex=b"virtio,mmio\0".hex(), dma_coherent=True, mmio_min=0x108,
                                 version=2, device_id=2, required_features=[5, 32], queue_size=8,
                                 queue_completion="poll", sector_bytes=512, first_sector_before_publish=True),
                  status="HOLD", target_abi_qualified=False, io_qualified=False, apfs_mount_qualified=False,
                  gaps=["No 26C5035r arm64e validation of the macOS vtable, base layout and imports.",
                        "Darwin 23 arm64 iOS 17.0 bindings are inapplicable.",
                        "No link, provider match, block read or filesystem test in this audit."])
    if args.self_test:
        result["rejected_controls"] = controls(u, files, cpp)
    print(json.dumps(result, indent=2))
    return 2 if args.require_ready else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as exc:
        sys.exit(f"FAIL: {exc}")
