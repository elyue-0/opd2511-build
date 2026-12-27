"""Compare two static ADT node shapes with sealed, read-only ArmVirt observations."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

from board_entry_memory.check import need, sealed
from boot_contract import check, host
from offline.ram_layout import layout
from platform_lab import source_method, volatile

CONTROL = ("test-pm6_c7yf", "87b3ed47ae6c61519b7118632b6f073d71e1901a11cbd3701a8bb4ad176f69c7")
STATIC = host.ROOT.parent/"m1-work/next-platform/tree.adt"
NODES = ("manifest-properties", "asmb")
EARLY = ("_img4_interface_register", "_amfi_interface_register",
         "_trust_cache_runtime_init", "init_fallback")
NONCE = rb"AppleImage4: magazine\[([a-z0-9]{4})\]: failed to read nonce slot data: 2\n"
ASMB = b"Image4: unable to setup /chosen/asmb node"
VM = b"AMFI: Booted in a VM"
CACHE = b"no external trust caches found (segment length is zero)"
INIT = b"load_init_program: attempting to load /sbin/launchd"
DENIAL = b": Rejecting signature, binary has platform identifier but is not in the trustcache"
COMPRESSED = b"tried to access a compressed file of unregistered type 4"


def inventory(data):
    """Walk the original, flagged ADT. Retain no field contents or identity values."""
    pos = 0
    result = {}

    def take(n):
        nonlocal pos
        pos += n
        need(pos <= len(data), "truncated source ADT")
        return data[pos-n:pos]

    def visit(parent):
        count, children = struct.unpack("<II", take(8))
        need(0 < count <= 10000 and children < 10000 and len(parent) <= 32, "source ADT bounds")
        props = {}
        for _ in range(count):
            key, length = struct.unpack("<32sI", take(36))
            key = key.rstrip(b"\0")
            need(key and key not in props, "invalid source key")
            length &= 0xffffff
            props[key] = take(length)
            take(-length % 4)
        path = (*parent, bytes(props.pop(b"name", b"")).rstrip(b"\0"))
        need(path[-1] and path[0] == b"device-tree", "invalid source path")
        if path == (b"device-tree", b"chosen"):
            need(props.get(source_method.NAME.encode()) == source_method.VALUE, "algorithm declaration")
        if parent == (b"device-tree", b"chosen") and path[-1] in (b"manifest-properties", b"asmb"):
            name = path[-1].decode("ascii")
            handle = props.pop(b"AAPL,phandle", b"")
            need(len(handle) == 4 and any(handle) and name not in result and not children, "source node")
            need(all(len(value) and not any(value) for value in props.values()), "nonzero source field")
            result[name] = dict(Counter(map(len, props.values())))
        for _ in range(children):
            visit(path)

    visit(())
    need(pos == len(data) and result == {"manifest-properties": {4: 20, 8: 20, 64: 10}, "asmb": {}},
         "source shape drift")
    return result


def appended(previous, current):
    """Recover the newly appended bytes across a 16 KiB kernel log wrap."""
    need(128 <= len(previous) <= len(current) <= 16384, "log extent")
    tail = previous[-128:]
    overlap = current.find(tail) + len(tail)
    need(current.count(tail) == 1 and overlap <= len(previous) and
         current[:overlap] == previous[-overlap:] and
         (overlap == len(previous) or len(current) == 16384), "kernel log discontinuity")
    return current[overlap:]


def sequence(logs, control):
    image, amfi, runtime, fallback, terminal = logs
    a, b, c, d = (appended(x, y) for x, y in zip(logs, logs[1:]))
    slots = re.findall(NONCE, a)
    need(len(slots) == len(set(slots)) == 12 and a.rfind(b"failed to read nonce slot data") < a.find(ASMB)
         and b.count(VM) == 1 and 0 <= c.find(CACHE) < c.find(INIT), "unexpected stage ordering")
    full = image + a + b + c + d
    need(full.count(b"failed to read nonce slot data") == len(slots) and
         all(full.count(marker) == 1 for marker in (ASMB, VM, CACHE, INIT)), "duplicate or missing event")
    if control:
        need(DENIAL not in full and d.count(COMPRESSED) == 2 and d.endswith(b"err 45\n"),
             "wrong compression control")
        return "type_4_unregistered_errno_45"
    need(COMPRESSED not in full and full.count(DENIAL) == 2 and
         0 <= d.find(b"AMFI: /sbin/launchd"+DENIAL) < d.find(b"AMFI: /usr/lib/dyld"+DENIAL),
         "unexpected denial sequence")
    return "launchd_then_dyld_rejected"


def secure_dt(get, va, size):
    for stage, pc in (("SecureDTInit", 0xfffffff00c196cc4), ("_InitIOKit", 0xfffffff00c09eb00)):
        regs = json.loads(get(stage+".json"))
        hmp = get(stage+".txt").decode("ascii")
        fields = [("pc", "PC", pc), ("x0", "X00", va)]
        if stage == "SecureDTInit":
            fields.append(("x1", "X01", size))
        for key, tag, value in fields:
            found = re.findall(r"\b"+tag+r"=([0-9a-fA-F]{16})\b", hmp)
            need(len(found) == 1 and int(found[0], 16) == int(regs[key], 16) == value, "ADT register")


def sample(folder, label, spec):
    name, pin = spec
    path = folder/name
    report = json.loads(sealed(path/"result.json", pin))
    control = label == "control"
    profile = "native19" if control else label
    stop = "init_fallback_ret" if control else "_panic"
    root = report["root_follow"]

    def get(file):
        return sealed(path/file, report["files"][file])

    tree, args = get("qemu.adt"), get("boot_args.bin")
    check.recovery_contract(args, get("boot_args.input"), json.loads(get("layout.json")),
                            json.loads(get("arm_init_target.json")), tree, profile)
    layout.verify(args, tree, int(report["args_pa"], 16), layout.RESTORE_BYTES, window=layout.RESTORE_WINDOW)
    secure_dt(get, *struct.unpack_from("<QI", args, 0x60))
    need(report["secure_dt_input_match"] is True and report["adt_va_sha256"] == sha256(tree).hexdigest()
         and report["platform_args_match"] is True and report["timebase"] == profile and
         report["physical_handoff"] == "HOLD" and report["boot_demonstrated"] is False and
         root["root_mounted"] is True and root["stages"][-2:] == ["init_fallback", stop]
         and root["stop"] == stop, "archived observations")
    result = sequence([get(stage+"-msgbuf.bin") for stage in (*EARLY, stop)], control)
    return tree, dict(capture=name, timebase=profile, kernel_sha256=report["kernel_sha256"],
                      volume_sha256=report["ram_fixture"]["sha256"], stop=stop, result=result)


def common_tree(trees):
    def split(tree):
        nodes = volatile._parse(tree)
        need(nodes.get("/chosen/manifest-properties") == {} and "/chosen/asmb" not in nodes and
             nodes["/chosen/memory-map"].keys() == {"RAMDisk"} and
             nodes["/chosen"].get(source_method.NAME) == source_method.VALUE, "unexpected guest nodes")
        seed = nodes["/chosen"].get("random-seed", b"")
        need(len(seed) == 256 and tree.count(seed) == 1, "seed extent")
        return seed, tree.split(seed)

    seeds, rest = zip(*(split(tree) for tree in trees))
    need(len(set(seeds)) == len(trees) and all(parts == rest[0] for parts in rest), "other ADT drift")


def audit(stock, folder):
    need(stock.stat().st_size == 897420, "static ADT size")
    shape = inventory(memoryview(sealed(stock, source_method.TREE)))
    rows, trees = {}, []
    for label, spec in {"control": CONTROL, **check.RECOVERY}.items():
        tree, rows[label] = sample(folder, label, spec)
        trees.append(tree)
    common_tree(trees)
    need(len({r["volume_sha256"] for r in rows.values()}) == 1 and
         rows["control"]["kernel_sha256"] != rows["native19"]["kernel_sha256"] ==
         rows["scaled24"]["kernel_sha256"], "guest inputs")
    return dict(scope="Static shape and saved ArmVirt chronology only. No trust decision inferred.",
                static_adt_sha256=source_method.TREE, static_zero_fields_by_width_excluding_handles=shape,
                guest_manifest_properties=0, guest_asmb_present=False, guest_memory_map=["RAMDisk"],
                guest_adt_difference="/chosen/random-seed", guest_adt_bytes=len(trees[0]),
                shared_observations=[
                    "12 nonce slot read errors, then asmb setup failure before AMFI registration",
                    "AMFI VM message before trust_cache_runtime_init",
                    "zero external cache segment before init_fallback"],
                guests=rows, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", type=Path, default=STATIC)
    parser.add_argument("--chain-root", type=Path, default=host.ROOT/"chain")
    options = parser.parse_args()
    print(json.dumps(audit(options.static, options.chain_root), sort_keys=True, indent=2))
