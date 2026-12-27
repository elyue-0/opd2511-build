"""Build and exercise the original XNU format readers on a local QEMU ADT."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

from volatile import CELLS, DATA, KEYS, _parse, qemu_inputs, require, verify_adt

HERE = Path(__file__).resolve().parent
WORK = HERE.parents[1] / "m1-work/platform-lab"


def locked(path, checksum):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == checksum, "source drift " + path.name)
    return raw.decode().splitlines(keepends=True)


def build(out, src):
    locked(HERE.parent / "adt/host-check.c", "94024e96736a026c0da961e7ea3b219fabbc9c22f593061e7fd1a768dd279d24")
    for relative, digest in (
        ("gen/device_tree.c", "8dccf6192ddaf4c77e504912a44883447a2eae23e3c7f149e0b0997042903614"),
        ("pexpert/arm64/boot.h", "479a74f100116358a0e425d8deefc62c5bcbee72e49e69721c9e2d9c53465cd3"),
        ("pexpert/device_tree.h", "4778156e16addc5cd631be849e6cb72c2eed7c6de6346e3638e5e5756a31e37c")):
        p = src / "pexpert" / relative
        (out / p.name).write_text("".join(s for s in locked(p, digest) if not s.startswith("#include ")))
    kernel = src / "iokit/Kernel"
    nv = locked(kernel/"IONVRAM.cpp", "f295f59b8a55a50f997a64ed66383f5c2452433de84c856491c58fadf465f69e")
    ch = locked(kernel/"IONVRAMCHRPHandler.cpp", "1cf2f60fbd4c37bfbdcb6d0a7a4843292d180d423d30425f12202907deb27643")
    v3 = locked(kernel/"IONVRAMV3Handler.cpp", "34070fc294077f7a6494de3f4d94d97e2b416e4e18ec59cef66edcaaf0ff5677")
    # Exact source slices. Restore packing after v3_store_header.
    (out/"format.inc").write_text("".join(nv[178:185] + ch[30:55] + ch[126:248] + ch[261:282]
        + v3[30:35] + v3[51:63] + ["#pragma pack()\n"] + v3[95:100] + v3[264:275]))
    (out/"walk.inc").write_text("".join(ch[442:479]))
    flags = ["-O2", "-Werror", "-I.", "-fsanitize=undefined", "-fno-sanitize-recover=all"]
    subprocess.run(["clang-22", "-std=gnu11", *flags, "-c", HERE/"read_dt.c", "-o", "read_dt.o"],
                   cwd=out, check=True)
    subprocess.run(["clang++-22", "-std=gnu++17", *flags, HERE/"probe.cpp", "read_dt.o", "-o", "probe"],
                   cwd=out, check=True)


def exercise(out, uni, tree):
    pairs, options = qemu_inputs(uni)
    from unixnu.devicetree import node
    script = uni / "scripts/qemu-entry/make-dt.py"
    locked(script, "92b916673c86058afdc3fdf91000e15f91689d972ec65c56278bf1068f6e1d66")
    # Compare only the volatile data. Never substitute the upstream hardware tree.
    subprocess.run([sys.executable, "-I", "-B", script, "--nvram-proxy", "--output", "upstream.adt"],
                   cwd=out, check=True)
    original = _parse((out / "upstream.adt").read_bytes())
    require(original["/options"] == {} and all(original["/chosen"][k] == v for k, v in pairs),
            "upstream output differs")
    t = _parse(tree)
    supplied = "/options" in t or any(k in t["/chosen"] for k in KEYS)
    if supplied:
        verify_adt(tree)
        del t["/options"]
        for key in KEYS:
            del t["/chosen"][key]

    else:
        for path in ("", "/arm-io"):
            require(not t[path].keys() & CELLS.keys(), "partial cell declarations")
            t[path].update(CELLS)

    def make(path="", props=pairs, opt=(options,)):
        attrs = list(t[path].items()) + (props if path == "/chosen" else [])
        children = [make(k, props, opt) for k in t if k and k.rsplit("/", 1)[0] == path]
        return node(path.rsplit("/", 1)[-1] or "device-tree", attrs, children + (list(opt) if not path else []))

    def run(blob, expected):
        p = subprocess.run([out/"probe"], input=blob, capture_output=True, timeout=5)
        require(p.returncode == expected and b"runtime error" not in p.stderr,
                f"host return {p.returncode}, expected {expected}")
        return p.stdout.decode().strip()

    good = tree if supplied else make()
    report = verify_adt(good)
    report.update(host=run(good, 0), input_sha256=sha256(tree).hexdigest(), input_volatile=supplied)
    report["rejected"] = {}

    def reject(label, blob, code=None):
        try:
            verify_adt(blob)
        except ValueError:
            if code is not None:
                run(blob, code)
            report["rejected"][label] = dict(host_code=code)
            return
        raise AssertionError("accepted " + label)

    def change(key, data):
        return make(props=[(k, data if k == key else v) for k, v in pairs])

    reject("missing_options", make(opt=()), 3)
    reject("extra_option", make(opt=(node("options", [("unexpected", b"1")]),)))
    reject("duplicate_node", make(opt=(options, options)))
    reject("duplicate_property", make(props=pairs+pairs[:1]))
    reject("extra_property", make(props=pairs+[("unexpected", b"1")]))
    reject("truncated_tree", good[:-1])
    reject("trailing_data", good+b"\0")
    reject("wrong_platform", good.replace(b"linux,dummy-virt", b"incorrect-virtVM", 1))
    for k, length in (("nvram-bank-size", 8191), ("nvram-current-bank", 1), ("nvram-bank-count", 2)):
        reject(k, change(k, struct.pack("<I", length)), 2)
    for path in ("", "/arm-io"):
        for key, value in CELLS.items():
            del t[path][key]
            reject(path+"/"+key+" missing", make(), 3)
            t[path][key] = struct.pack(">I", 2)
            reject(path+"/"+key+" wrong order", make(), 9)
            t[path][key] = value
    image = dict(pairs)[DATA]
    reject("unformatted_bank", change(DATA, bytes(len(image))), 5)
    reject("missing_proxy", make(props=[kv for kv in pairs if kv[0] != DATA]), 3)
    reject("short_proxy", change(DATA, image[:-1]), 3)
    reject("short_size", change("nvram-bank-size", b"\x20"), 3)
    for label, index, code in (("bad_checksum", 1, 5), ("bad_adler", 16, 6),
                               ("common_length", 34, 7), ("nonempty_common", 48, 8),
                               ("unexpected_free_payload", 2112, None), ("partition_checksum", 33, None)):
        altered = bytearray(image)
        altered[index] ^= 1
        if index > 20:
            struct.pack_into("<I", altered, 16, zlib.adler32(altered[20:]))
        reject(label, change(DATA, bytes(altered)), code)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("uni", type=Path)
    parser.add_argument("adt", type=Path)
    args = parser.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(dir=WORK, prefix="host-"))
    print(out, flush=True)
    os.environ["TMPDIR"] = str(out)
    uni = args.uni.resolve()
    build(out, uni/".cache/xnu-work")
    result = exercise(out, uni, args.adt.read_bytes())
    (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")
    print(result["host"], "rejected", len(result["rejected"]))
