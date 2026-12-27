#!/usr/bin/env python3
"""Stage the four B42 peripheral source units separately from the M1 kernel."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / "pins.json").read_text())
SOURCES = LOCK["sources"]
ENV = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
           GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="https")


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def git(directory, *args, stdin=None):
    env = ENV if args[0] == "fetch" else dict(ENV, GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1")
    env = dict(env, GIT_CEILING_DIRECTORIES=str(directory.parent))
    return subprocess.check_output(["git", "-C", directory, *args], env=env, input=stdin, timeout=90)


def blob(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def write_verified(path, data, expected):
    require(blob(data) == expected, f"blob mismatch {path.name}")
    path.parent.mkdir(exist_ok=True, parents=True)
    with path.open("xb") as out:
        out.write(data)


def stage_git(name, cache, out, offline):
    spec = SOURCES[name]
    url = f"https://github.com/UniXNU/{name}.git"
    repo, commit = cache / name, spec["commit"]
    require(not repo.is_symlink(), "symlink in source cache")
    if not repo.exists():
        require(not offline, f"missing cached tree {name}")
        repo.mkdir()
        git(repo, "init", "--bare", "-q")
    # No promisor-remote fallback during verification or offline runs.
    if not offline:
        tree = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "-q", commit+"^{tree}"],
                              env=ENV, capture_output=True)
        if tree.returncode:
            git(repo, "fetch", "-q", "--filter=blob:none", "--depth=1", "--no-tags", url, commit)
    require(git(repo, "rev-parse", commit+"^{tree}").decode().strip() == spec["tree"], f"wrong tree {name}")
    listing = git(repo, "ls-tree", "-rz", commit)
    expected = {p: f"100644 blob {sha}\t{p}".encode() for p, sha in spec["blobs"].items()}
    entries = set(listing.split(b"\0"))
    require(set(expected.values()) <= entries, f"unexpected source input {name}")
    for child in SOURCES.values():
        if child.get("parent") == name:
            link = "160000 commit {}\t{}".format(child["commit"], child["path"])
            require(link.encode() in entries, f"gitlink mismatch {name}")
    hashes = list(spec["blobs"].values())
    if not hashes:
        return
    objects = set(git(repo, "rev-list", "--objects", "--no-object-names",
                      "--missing=print", commit).decode().splitlines())
    needed = [sha for sha in hashes if sha not in objects]
    if needed:
        require(not offline, f"missing cached blobs {name}")
        git(repo, "fetch", "-q", "--no-write-fetch-head", "--depth=1", "--no-tags", url, "--stdin",
            stdin=("\n".join(needed)+"\n").encode())
    for rel, sha in spec["blobs"].items():
        require(not Path(rel).is_absolute() and ".." not in Path(rel).parts, "invalid source path")
        write_verified(out / name / rel, git(repo, "cat-file", "blob", sha), sha)


def stage_linux(cache, out, offline):
    spec = LOCK["linux"]
    linux = json.loads((out / "QcomIris/tools/source-lock.json").read_text())["linux"]
    require(linux["commit"] == spec["commit"] and linux["files"][spec["path"]] == spec["sha256"],
            "Linux header differs from QcomIris lock")
    path = cache / spec["sha256"]
    require(not path.is_symlink(), "symlink in Linux cache")
    if not path.exists():
        require(not offline, "missing cached Linux header")
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            git(Path(tmp), "init", "-q", "--bare")
            git(Path(tmp), "fetch", "-q", "--no-write-fetch-head", "--depth=1", "--no-tags",
                "https://github.com/gregkh/linux.git", spec["blob"])
            data = git(Path(tmp), "cat-file", "blob", spec["blob"])
        require(hashlib.sha256(data).hexdigest() == spec["sha256"], "wrong Linux header digest")
        path.write_bytes(data)
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == spec["sha256"], "cached Linux header drift")
    (out / "linux").mkdir()
    (out / "linux" / Path(spec["path"]).name).write_bytes(data)


def verify_closure(source, roots):
    seen = set()

    def walk(path):
        if path in seen:
            return
        seen.add(path)
        for inc in re.findall(r'^\s*#\s*include\s*"([^"]+)"', path.read_text(), re.M):
            child = next((d / inc for d in [path.parent, *roots] if (d / inc).is_file()), None)
            require(child, f"unresolved {inc} in {path.name}")
            walk(child)

    walk(source)
    return len(seen) - 1


def prepare(package, work, offline, compiler):
    work.mkdir(parents=True, exist_ok=True)
    cache = work / "git"
    cache.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="checks-", dir=work))
    board = out / "board"
    for name, expected in LOCK["board"].items():
        src = package / name
        require(not src.is_symlink() and src.resolve().is_relative_to(package), f"invalid board input {name}")
        write_verified(board / name, src.read_bytes(), expected)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda n: stage_git(n, cache, out, offline), SOURCES))
    stage_linux(cache, out, offline)
    # The pinned module dispatches rx_packet_ex synchronously before freeing the packet.
    dispatch = (out / "Ath12kWifi/src/nw_mainline.c").read_text()
    require("nw_events.rx_packet_ex(packet, packet->len, packet_read, csum_flags)" in dispatch,
            "extended RX contract changed")
    shutil.copyfile(HERE / "Opd2511WifiAbi.h", board / "wifi/Opd2511WifiAbi.h")
    patch = HERE / "wifi.patch"
    for options in (["--check"], []):
        git(board, "apply", *options, patch)
    require("opd2511_wifi::receive<on_rx_packet>" in (board / "wifi/IcelandWifiNet.cpp").read_text(),
            "Wi-Fi adapter not applied")
    report = {"scope": "quoted includes and host ABI only", "hardware": "HOLD",
              "apple_kernel_objects": "HOLD", "units": {}}
    dirs = []
    for unit, paths in LOCK["units"].items():
        source = board / unit
        includes = [out / p for p in paths]
        dirs += includes
        report["units"][unit] = {"headers": verify_closure(source, includes),
                                 "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                                 "include_dirs": paths}
    flags = ["-I" + str(p) for p in dict.fromkeys(dirs)]
    test = out / "abi_test"
    subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", *flags,
                    HERE / "abi_test.cpp", "-o", test], check=True)
    subprocess.run([test], check=True)
    report["host_abi"] = "PASS"
    (out / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print(out)
    return out, report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True, help="qqraise board/opd2511/package directory")
    parser.add_argument("--work", type=Path, required=True, help="private cache and test output outside Git")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--cxx", default="c++")
    args = parser.parse_args()
    prepare(args.package.resolve(), args.work.resolve(), args.offline, args.cxx)
