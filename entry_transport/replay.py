"""Read existing Fastboot loopback captures. The capture helper is hashed, never run."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from . import FROZEN, PROFILES, PAGE, _profile, _read, need, sha, verify


FROZEN_WITNESS = "6941c68a8086606ee287fc43178dd5388e4c0b15f7e7561a503a7ade1cc29750"
GUARDED_WITNESS = "c9a8d9a6b2ddf9731d20f9953492fb0da8c78c346d87abb343324e96bb6e4c0d"
PREVIOUS = "3fade3aaa23c32ec4a4ca0ac1f713583e54199f2f5ffb40d7a2600b2b3181742"
CONTROL = "9a2b580d6e72cfdf14e01dbf8627197c78f40f75914a6cae03f822680a9583b6"
CLIENTS = {
    "36.0.0-13206524": "04a4105ecbd9407e1dd65d6e7301b62ae96fdbd64ece3ce8cddb8059193abbeb",
    "37.0.0-14910828": "dd55fef77ab2753b6423f37f39d91cb00ce53ab4539a2431577f07c4abcaa32a",
}


def replay(d, *, profile=FROZEN):
    need(d.is_dir() and not d.is_symlink(), "invalid loopback capture directory")
    spec = _profile(profile)
    result = verify(d/"candidate", profile=profile)
    raw = "frozen" if profile == FROZEN else "guarded"
    roles = {raw: (spec.board_sha, spec.image_sha, spec.image_bytes),
             "sealed": (spec.image_sha, spec.image_sha, spec.image_bytes)}
    digest = GUARDED_WITNESS
    if profile == FROZEN:
        roles["previous"] = PREVIOUS, CONTROL, 20480
        digest = FROZEN_WITNESS
    names = [f"{role}-{v}.json" for role in roles for v in CLIENTS]
    witness = sha256()
    records = {}
    for name in sorted(names+["loopback.py"]):
        p = d/name
        n = p.lstat().st_size
        need(0 < n < 8192, "capture record length")
        data = _read(p, n)
        witness.update(name.encode()+b"\0"+sha256(data).digest())
        if name != "loopback.py":
            records[name] = data
    need(witness.hexdigest() == digest, "capture record drift")

    candidate = _read(d/"candidate/boot.img", spec.image_bytes)
    for version, client in CLIENTS.items():
        for role, (source, wire, n) in roles.items():
            stem = f"{role}-{version}"
            row = json.loads(records[stem+".json"])
            need(row["client_sha256"] == client and row["version"] == version and
                 row["source_sha256"] == source and row["payload_sha256"] == wire and
                 row["scope"] == "127.0.0.1 TCP loopback only" and
                 row["status"] == "EXPECTED_REFUSAL_BEFORE_BOOT" and row["process_exit"] == 1 and
                 "offline-capture-stop" in row["log"] and "Booting" not in row["log"] and
                 ("creating boot image" in row["log"]) == (role != "sealed") and
                 row["cmd"] == f"download:{n:08x}" and row["bytes"] == n and row["frames"] == [n],
                 "loopback transcript "+stem)
            data = _read(d/(stem+".img"), n)
            need(sha(data) == wire, "loopback bytes "+stem)
            if role == "previous":
                need(sha(data[PAGE:]) == PREVIOUS, "third PE replay")
            else:
                need(data == candidate, "host envelope differs from candidate")
    return dict(status="HOST_LOOPBACK_REPLAYED", metadata_sha256=digest,
                host_clients=list(CLIENTS), captures=len(records), physical_handoff="HOLD",
                transport=result["transport"], scope="TCP loopback only. All downloads ended in FAIL.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", choices=PROFILES, default=FROZEN)
    ap.add_argument("directory", type=Path)
    options = ap.parse_args()
    try:
        print(json.dumps(replay(options.directory, profile=options.profile), indent=2))
    except (OSError, ValueError) as exc:
        ap.exit(1, f"HOLD: {exc}\n")
