"""Offline cross-check of the 2026-12-27 Mini public release metadata.

Reads JSON and text only. No network, payload, device, or signature operations.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROUND = HERE.parents[1] / "round4"
META = ROUND / "main/upstream/mini"
TEXT = ROUND / "a05/mini"
TAGS = ("v0.5.0", "v0.5.1", "v0.5.2", "v0.5.3")
LATEST = TAGS[-1]
REPO = "https://github.com/GuangYiDing/OPPO-Pad-Mini-macOS-Release"
FORK = "https://github.com/GuangYiDing/UniXNU"
EFI = {"UniXNU.efi": 115712, "DarwinBoot.efi": 60928}
KITS = {
    "OPDTouchControl": "OPDTouchControl.app.tar.zst",
    "OPDPenBridge": "OPDPenBridge-kit.tar.zst",
    "OPDCamera": "OPDCamera-kit.tar.zst",
    "OPDUnlock": "OPDUnlock-kit.tar.zst",
    "opd-hw-check": "opd-hw-check.tar.zst",
}
CONTENT = "01a067531ff2fc3c200718373aabdefb1c64642859e50afa8cb9661c74a3dfd1"
VROOT = "51a95d311f3d4174cb2aed739a45c3eb466b995d8d89a98d4fe26f65f3f1d620"


def require(condition, label):
    if not condition:
        raise ValueError(label)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate key {key}")
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique)


def track(snapshot, commits):
    require(REPO == "https://github.com/" + snapshot["project"]
            and snapshot["stable"] == LATEST, "snapshot identity")
    refs = snapshot["tracks"]
    require(set(refs) == {*TAGS, "main"}, "release set")
    ancestry = commits[:5]
    require(len(ancestry) == 5 and ancestry[0]["sha"] == refs["main"]["commit"]
            and ancestry[-1]["sha"] == refs[LATEST]["commit"], "head or release moved")
    for child, parent in zip(ancestry, ancestry[1:]):
        require([p["sha"] for p in child["parents"]] == [parent["sha"]], "main ancestry")
    links = {}
    report = {}
    for tag in (*TAGS, "main"):
        item = refs[tag]
        require(item["unixnu_commit"][:7] == item["unixnu_pin"], f"{tag} dependency pin")
        if tag == TAGS[0]:
            links = item["gitlinks"].copy()
            changed = []
        else:
            delta = item["changed_gitlinks"]
            require(all(k in links and links[k] != v for k, v in delta.items()), "gitlink delta")
            links.update(delta)
            changed = sorted(delta)
        require(len(links) == 20 and all(re.fullmatch("[0-9a-f]{40}", v) for v in
                [*links.values(), item["unixnu_commit"], item["commit"], item["setup_blob"]]),
                f"{tag} git IDs")
        report[tag] = {"commit": item["commit"], "unixnu": item["unixnu_commit"],
                       "changed_gitlinks": changed, "AdrenoMetal": links["drivers/AdrenoMetal"]}
    return report


def index_assets(release, tag):
    require(not release["prerelease"] and not release["draft"]
            and release["html_url"] == f"{REPO}/releases/tag/{tag}", f"{tag} release")
    assets = unique((a["name"], a) for a in release["assets"])
    for name, info in assets.items():
        require(info["browser_download_url"] == f"{REPO}/releases/download/{tag}/{name}"
                and info["state"] == "uploaded" and type(info["size"]) is int and info["size"] > 0
                and re.fullmatch("sha256:[0-9a-f]{64}", info["digest"]), f"{tag} asset {name}")
    require("manifest.json.sig" in assets, f"{tag} missing signature listing")
    return assets


def read_text(folder, tag, name, assets, expected):
    raw = (folder / f"{tag}-{name}").read_bytes()
    require(len(raw) == assets[name]["size"] and hashlib.sha256(raw).hexdigest() == expected
            and assets[name]["digest"] == "sha256:" + expected, f"{tag} {name} bytes")
    return raw


def manifest(tag, pin, m, assets):
    """Return release-listed artifacts, their claimed EFI digests and the dependency floor."""
    updater = "2.1.0" if tag == LATEST else "2.0.0"
    expected = {
        "release": tag, "schema_version": 2, "abi_epoch": 1, "channel": "stable",
        "ota_mode": "source_build", "breaking_level": "none", "min_updater_version": updater,
        "min_efi_version": "0x3d,0x3e-74ed59f", "required_firmware": [],
        "git_sha": pin["commit"][:8], "required_root_vroot_sha256": "" if tag == LATEST else VROOT,
    }
    if tag == TAGS[0]:
        require("required_root_content_sha256" not in m, f"{tag} unexpected root content field")
    else:
        expected["required_root_content_sha256"] = CONTENT
    for key, value in expected.items():
        require(type(m[key]) is type(value) and m[key] == value, f"{tag} {key}")
    src = m["source_build"]
    require(src["repo_url"] == REPO + ".git" and src["ref"] == tag
            and src["commit"] == pin["commit"] and src["unixnu_fork_url"] == FORK + ".git"
            and src["unixnu_commit"] == pin["unixnu_pin"], f"{tag} source pin")
    require(src["requires_local_firmware_pins"] == [
        "board/opd2515/configs/gpu-firmware.pins", "board/opd2515/configs/wifi-bdf.pins",
    ], f"{tag} local pin declarations")
    require(m["kernel_args"] and m["kernel_args"] == src["kernel_args"], f"{tag} argument drift")
    payloads = set()

    def record(name, size, sha):
        require(name not in payloads and name in assets, f"{tag} asset binding {name}")
        require(type(size) is int and size == assets[name]["size"]
                and "sha256:" + sha == assets[name]["digest"], f"{tag} size or digest {name}")
        payloads.add(name)

    require(src["source_tarball_asset"] == f"opd2515-{tag}-src.tar.gz", f"{tag} source name")
    record(src["source_tarball_asset"], src["source_tarball_size"], src["source_tarball_sha256"])
    components = unique((c["id"], c) for c in m["components"])
    kits = unique((c["id"], c) for c in m["companions"])
    require(set(components) == set(EFI) and set(kits) == (
        set(KITS) if tag == LATEST else {"OPDTouchControl"}), f"{tag} component set")
    for cid, c in {**components, **kits}.items():
        if cid in EFI:
            require(c["required"] is False and c["size"] == EFI[cid], f"{tag} EFI policy")
            name = f"opd2515-{tag}-{cid}"
        else:
            name = f"{cid}-{tag}.tar.gz"
        require(name == c["asset_name"], f"{tag} name {cid}")
        record(name, c["size"], c["sha256"])
    return payloads, {k: v["sha256"] for k, v in components.items()}, {
        "min_updater": updater, "companions": sorted(kits), "source_bytes": src["source_tarball_size"],
        "root_content": m.get("required_root_content_sha256"), "vroot": m["required_root_vroot_sha256"],
    }


def checksums(raw, assets):
    mapping = {"LICENSE": "LICENSE", "THIRD_PARTY_NOTICES.md": "THIRD_PARTY_NOTICES.md",
               "efi/LICENSE": "EFI-LICENSE.txt", "efi/unixnu.toml.template": "unixnu.toml.template",
               **{f"efi/{k}": f"opd2515-{LATEST}-{k}" for k in EFI},
               **{f"companion/{name}": name for name in KITS.values()}}
    seen = set()
    for line in raw.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        digest, path = line.split("  ", 1)
        require(path in mapping and path not in seen, "unknown or duplicate checksum path")
        require("sha256:" + digest == assets[mapping[path]]["digest"], f"checksum {path}")
        seen.add(path)
    require(seen == set(mapping), "missing checksum")
    return set(mapping.values())


def audit(metadata=META, folder=TEXT):
    snapshot = parse((HERE / "tracking.json").read_bytes())
    rows = track(snapshot, parse((metadata / "commits.json").read_bytes()))
    releases = parse((metadata / "releases.json").read_bytes())
    stable = [r for r in releases if not r["prerelease"] and not r["draft"]]
    require(max(stable, key=lambda r: r["published_at"])["tag_name"] == LATEST, "new stable release")
    by_tag = unique((r["tag_name"], r) for r in stable)
    efi = None
    for tag in TAGS:
        pin = snapshot["tracks"][tag]
        assets = index_assets(by_tag[tag], tag)
        raw = read_text(folder, tag, "manifest.json", assets, pin["manifest_sha256"])
        payloads, pair, details = manifest(tag, pin, parse(raw), assets)
        require(efi is None or pair == efi, f"{tag} changed EFI digests")
        efi = pair
        rows[tag].update(details)
    sums = read_text(folder, LATEST, "SHA256SUMS.txt", assets, snapshot["checksum_file_sha256"])
    git_blob = b"blob " + str(len(sums)).encode("ascii") + b"\x00" + sums
    require(hashlib.sha1(git_blob).hexdigest()
            == snapshot["stable_blobs"]["releases/SHA256SUMS.txt"], "checksum Git object")
    manual = checksums(sums, assets)
    other = set(assets) - (manual | payloads)
    require(other == {"manifest.json", "manifest.json.sig", "SHA256SUMS.txt", "NOTICE"},
            "release coverage changed")
    return {"result": "metadata-consistent", "as_of_utc": snapshot["as_of_utc"],
            "signature_verified": False, "binaries_downloaded_or_verified": False,
            "stable": LATEST, "main_ahead": 4, "tracks": rows, "efi_published_sha256": efi,
            "latest_assets": {"total": len(assets), "manifest": len(payloads), "sums": len(manual),
                              "both": sorted(manual & payloads), "neither": sorted(other)}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, default=META)
    parser.add_argument("--manifests", type=Path, default=TEXT)
    args = parser.parse_args()
    try:
        print(json.dumps(audit(args.metadata, args.manifests), indent=2))
    except (OSError, ValueError, TypeError, KeyError, IndexError) as error:
        parser.error(str(error))
