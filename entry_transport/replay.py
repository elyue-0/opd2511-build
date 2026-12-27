"""Read existing Fastboot loopback captures. The capture helper is hashed, never run."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from . import (BOARD_SHA, IMAGE_BYTES, IMAGE_SHA, PAGE, _read, need, sha, verify)


WITNESS = "6941c68a8086606ee287fc43178dd5388e4c0b15f7e7561a503a7ade1cc29750"
PREVIOUS = "3fade3aaa23c32ec4a4ca0ac1f713583e54199f2f5ffb40d7a2600b2b3181742"
CONTROL = "9a2b580d6e72cfdf14e01dbf8627197c78f40f75914a6cae03f822680a9583b6"
CLIENTS = {
    "36.0.0-13206524": "04a4105ecbd9407e1dd65d6e7301b62ae96fdbd64ece3ce8cddb8059193abbeb",
    "37.0.0-14910828": "dd55fef77ab2753b6423f37f39d91cb00ce53ab4539a2431577f07c4abcaa32a",
}
ROLES = {
    "previous": (PREVIOUS, CONTROL, 20480),
    "frozen": (BOARD_SHA, IMAGE_SHA, IMAGE_BYTES),
    "sealed": (IMAGE_SHA, IMAGE_SHA, IMAGE_BYTES),
}


def replay(d):
    need(d.is_dir() and not d.is_symlink(), "invalid loopback capture directory")
    result = verify(d/"candidate")
    names = [f"{role}-{v}.json" for role in ROLES for v in CLIENTS]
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
    need(witness.hexdigest() == WITNESS, "capture record drift")

    candidate = _read(d/"candidate/boot.img", IMAGE_BYTES)
    for version, client in CLIENTS.items():
        for role, (source, wire, n) in ROLES.items():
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
    return dict(status="HOST_LOOPBACK_REPLAYED", metadata_sha256=WITNESS,
                host_clients=list(CLIENTS), captures=len(records), physical_handoff="HOLD",
                transport=result["transport"], scope="TCP loopback only. All downloads ended in FAIL.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("directory", type=Path)
    try:
        print(json.dumps(replay(ap.parse_args().directory), indent=2))
    except (OSError, ValueError) as exc:
        ap.exit(1, f"HOLD: {exc}\n")
