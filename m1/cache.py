"""Seal a complete Intel-host bootstrap workspace, before any M1 mutations."""
import hashlib
import json
import os
from pathlib import Path
import sys


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inventory(root):
    for here, dirs, files in os.walk(root):
        for name in dirs + files:
            p = Path(here) / name
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                yield rel, ["link", os.readlink(p)]
            elif p.is_file():
                yield rel, ["file", p.stat().st_mode & 0o111, digest(p)]
            elif not p.is_dir():
                raise ValueError(rel)


def check(root, legacy):
    report = json.loads((root / "b36-result.json").read_text())
    base = report["baseline"]
    if (base["link_objects"], base["link_missing"], base["macos_target"]) != (1086, 0, True):
        raise RuntimeError("unexpected XNU configuration")
    obj = root / "unixnu/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    paths = (obj / "link.filelist").read_text().splitlines()
    if len(paths) != 1086 or not all((obj / p.strip()).is_file() for p in paths):
        raise RuntimeError("incomplete link.filelist")
    if (obj / "mach.development.bcm2837.unstripped").exists():
        raise RuntimeError("stale kernel")
    providers = ["ArmCpu", "ArmDTPlatform", "libpthread"]
    if legacy:
        providers.append("corecrypto-namespace")
    else:
        for folder in ("refer", "build"):
            if (root / "unixnu" / folder / "corecrypto-2023").exists():
                raise RuntimeError("provider must be detached")
    for key in providers:
        item = report["providers"][key]
        if item["status"] != "PASS" or digest(root / "unixnu" / item["path"]) != item["sha256"]:
            raise RuntimeError(key)
    storage = json.loads((root / "b37-storage-result.json").read_text())
    if digest(root / "unixnu" / storage["archive"]) != storage["sha256"]:
        raise RuntimeError("UFS archive mismatch")


def main(command, root, key):
    root = Path(root).resolve()
    check(root, key.startswith("opd-base-v1-"))
    seal = root.with_suffix(".json")
    data = {"key": key, "root": str(root), "files": dict(inventory(root))}
    if command == "seal":
        with seal.open("x") as f:
            json.dump(data, f, sort_keys=True)
    elif command == "verify":
        old = json.loads(seal.read_text())
        if old != data:
            diff = [p for p in old["files"].keys() | data["files"].keys()
                    if old["files"].get(p) != data["files"].get(p)]
            raise RuntimeError("cache key, root or content drift " + repr(sorted(diff)[:10]))
    else:
        raise ValueError(command)
    print("M1_BASE", command, key, len(data["files"]), digest(seal))


if __name__ == "__main__":
    main(*sys.argv[1:])
