"""Read-only cross-check of public component versions and file-level notices.

Only the optional --public-root scan opens cached public source inputs.
No network requests, build commands, or distribution decisions.
"""
import argparse
from collections import Counter
from hashlib import sha1, sha256
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
REVIEW = json.loads((HERE / "review.json").read_bytes())
SPDX = re.compile(rb"SPDX-License-Identifier:\s*([^\r\n]+)")
MIT_XML = "cpp/pm4-a740/third_party/mesa-registers/xml/freedreno_copyright.xml"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def blob(data):
    return sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def locked(root, name, expected):
    path = (root / name).resolve()
    require(path.is_relative_to(root.resolve()) and path.is_file()
            and path.stat().st_size <= 4 << 20, f"unexpected public input: {name}")
    data = path.read_bytes()
    digest = blob(data) if len(expected) == 40 else sha256(data).hexdigest()
    require(digest == expected, f"public source changed: {name}")
    return data


def marker(data):
    labels = [v.decode("ascii").strip().removesuffix("*/").strip() for v in SPDX.findall(data)]
    require(len(set(labels)) <= 1, "conflicting SPDX declarations require review")
    return labels[0] if labels else "no SPDX"


def audit(repo, public=None):
    def read(name):
        return json.loads((repo / name).read_bytes())

    build, providers = read("b35/locks.json"), read("b36/providers.json")
    peripheral, graphics = read("peripherals/pins.json"), read("graphics_stack/sources.json")
    ufs, board = read("board_storage/ufs_sources.json"), read("board/sources.json")["board"]
    sources = {"b35": build["pins"], "b36": providers, "graphics": graphics,
               "ufs": dict(enumerate(ufs["repos"])), "gpu": peripheral["sources"]}
    refs = REVIEW["components"]
    require(len(refs) == len({r["key"] for r in refs.values()}) == 21, "review coverage")
    for name, row in refs.items():
        group, key = row["key"].split(":")
        entry = sources[group][int(key) if group == "ufs" else key]
        if group == "graphics":
            url = entry["repository"]
        elif group == "gpu":
            url = f"https://github.com/{entry['parent']}/{key}"
        else:
            url = "https://github.com/" + entry["repo"]
        require((url, entry["commit"]) == (row["repo"], row["commit"]), f"pin drift: {name}")
        require(not row["path"] or re.fullmatch(r"[a-f0-9]{40}", row["blob"]), f"notice: {name}")
    require(peripheral["board_commit"] == refs["board"]["commit"]
            and sources["gpu"]["UniXNU"]["commit"] == refs["unixnu"]["commit"],
            "different peripheral parent")
    for name, file in (("armcpu", "platform_irq/ArmCpu.LICENSE"),
                       ("adreno", "peripheral_contracts/Adreno740.LICENSE")):
        locked(repo, file, refs[name]["blob"])
    workflow = (repo / ".github/workflows/opd2511-xnu.yml").read_text()
    require(all(v in workflow for v in ("runs-on: macos-26-intel", "Xcode_26.6.app",
                                       "arm64e-apple-ios27.0", "sys.version_info >= (3,11)")),
            "Apple build host changed")
    changed = read("m1/derived.json")["source_changes"]
    result = {"metadata_matches": True, "reviewed_revisions": len(refs),
              "root_license_unassigned": sorted(k for k, r in refs.items() if not r["root_license"]),
              "local_license_blobs_checked": 2, "b35_patch_entries": len(build["patches"]),
              "m1_derivative_records": len(changed), "public_cache_checked": public is not None,
              "redistribution_assessed": False}
    require(len(build["patches"]) == 185 and len(changed) == 23, "derivative inventory changed")
    if public is None:
        return result

    # Hash-check all selected public inputs before reading notice markers.
    canoe = public / "upstream-references/canoe-kernel" / "board"
    src = public / "round4/a11"
    nm = src / "a840"
    details = {}
    extra = REVIEW["additional_blobs"]
    for file, oid in extra["board"].items():
        data = locked(canoe, file.removeprefix("board/"), board[file.removeprefix("board/")])
        require(blob(data) == oid, f"board blob mismatch: {file}")
        details[file] = marker(data)
    for file, oid in peripheral["board"].items():
        if file.startswith("adreno840/"):
            data = locked(canoe / "opd2511/package", file, oid)
            details[file] = marker(data)
    totals = {}
    for file, (_, _, digest) in ufs["files"].items():
        details["ufs/" + file] = marker(locked(public / "round4/a07/ufs", file, digest))
    for key, root in (("NativeMetal", nm), ("Mesa", src / "mesa")):
        counts = Counter()
        for name, digest in graphics[key]["sha256"].items():
            counts[marker(locked(root, name, digest))] += 1
        totals[key] = dict(counts)
    mesa = json.loads(locked(nm, "manifests/mesa_pin.json", extra["metal"]["manifests/mesa_pin.json"]))
    require(all(mesa["mesa_" + k] == graphics["Mesa"][k] for k in ("commit", "tree")),
            "embedded Mesa revision")
    locked(nm, MIT_XML, extra["metal"][MIT_XML])
    register_dir = nm / Path(MIT_XML).parents[1]
    referenced = 0
    for key, subdir in (("source_files", ""), ("generated_headers", "generated")):
        counts = Counter()
        for name, info in mesa[key].items():
            data = locked(register_dir / subdir, name, info["sha256"])
            counts[marker(data)] += 1
            referenced += int(b"freedreno_copyright.xml" in data)
        totals[key] = dict(counts)
    result.update(file_notices=details, graphics_notices=totals, xml_notice_links=referenced)
    for name, value in REVIEW["notices"].items():
        require(result[name] == value, f"public notice inventory changed: {name}")
    result["public_files"] = len(details) + sum(sum(row.values()) for row in totals.values())
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=HERE.parent)
    parser.add_argument("--public-root", type=Path)
    options = parser.parse_args()
    try:
        print(json.dumps(audit(options.repo, options.public_root), indent=2, sort_keys=True))
    except (KeyError, OSError, TypeError, ValueError) as exc:
        parser.error(str(exc))
