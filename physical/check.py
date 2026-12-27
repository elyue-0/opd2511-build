"""Read-only OPD2511 memory and evidence review. No device I/O or boot output.

From build-ci, pass --records /mnt/e/OPD2511-rescue --chain chain/test-...
Exit 2 means the archived evidence was consistent but physical handoff is HOLD.
An input error exits 1. This program has no authorization or launch mode.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
B28 = ROOT / "b28-board-scanout-continuity-v1"
B8 = ROOT / "b8-admission-v1/evidence"
PAGE, BLOCK, WINDOW = 4096, 2 << 20, 256 << 20
MAX = (1 << 64) - 1
LINK = 0xfffffff007004000
RUNTIME = 1 << 63
RANGES = "a05da351702fafbd558ce75da17072ddd082368fbb630d1ccc171fcf0ab09f6e"
CANDIDATE = "2a922f016516ed8a732c72fa0fc968a35778303f3eeacba83f66c1407538cae6"
B11 = "b4b99c1101d09d784e1ca7c330027810d4c998f80f7c75ea1a80ffb32478f124"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, expected=None):
    data = path.read_bytes()
    need(expected is None or sha(data) == expected, "input drift: " + path.name)
    return json.loads(data)


def match(root, pattern, expected):
    item, = (p for p in root.glob(pattern) if sha(p.read_bytes()) == expected)
    return item


def merge(rows):
    out = []
    for a, b in sorted(rows):
        need(0 <= a <= b <= MAX and not (a | b) % PAGE, "invalid physical interval")
        if a == b:  # Android DT includes a zero-length bank.
            continue
        if out and a <= out[-1][1]:
            out[-1] = out[-1][0], max(b, out[-1][1])
        else:
            out.append((a, b))
    return out


def intersect(left, right):
    return merge((max(a, c), min(b, d)) for a, b in left for c, d in right if a < d and c < b)


def exclude(rows, deny):
    for c, d in deny:
        rows = [(x, y) for a, b in rows for x, y in ((a, min(b, c)), (max(a, d), b)) if x < y]
    return rows


def extent(rows):
    return sum(b-a for a, b in rows)


def decode(m):
    """Replay BoardAdmission.c OpdMapHash before sorting or joining rows."""
    rows = m["descriptors"]
    need(m["schema"] == "OPDUSB1" and 0 < len(rows) == m["count"] <= 256 and
         m["descriptor_version"] == 1 and m["descriptor_size"] == 48, "descriptor ABI")
    fnv, parsed = 14695981039346656037, []
    for i, item in enumerate(rows):
        kind, n = item["type"], item["pages"]
        a, v, attr, b = (int(item[k], 16) for k in
                         ("physical_start", "virtual_start", "attributes", "end_exclusive"))
        need(item["index"] == i and n > 0 and b == a+n*PAGE <= MAX and
             not (a | v) % PAGE, "invalid descriptor")
        for byte in struct.pack("<IQQQQ", kind, a, v, n, attr):
            fnv = (fnv ^ byte) * 1099511628211 & MAX
        parsed.append((a, b, kind, v, attr))
    ordered = sorted(parsed)
    need(all(x[1] <= y[0] for x, y in zip(ordered, ordered[1:])), "overlapping descriptors")
    need(fnv == int(m["fnv64"], 16), "descriptor hash")
    return parsed


def coverage(parsed, kind=7):
    # B28 Policy.c B22Cover. Attribute bits alone cannot prove writable or executable pages.
    return merge((a, b) for a, b, t, v, flags in parsed
                 if t == kind and v in (0, a) and not flags & (RUNTIME | 0x2000 | 0x20000))


def canary(record):
    a = int(record["address"], 16)
    b = int(record["aligned_address"], 16)
    need(record["status"] == "PASS" and record["physical_handoff"] == "HOLD" and
         record["allocation_bytes"] == 7*PAGE and record["window_bytes"] == 4*PAGE and
         a <= b and b+4*PAGE <= a+7*PAGE and b % (4*PAGE) == 0, "probe extent")
    snapshots = record["snapshots"]
    span = [(a, a+7*PAGE)]
    for stage, kind in (("PRE", 7), ("POST", 2), ("FINAL", 7)):
        need(intersect(span, coverage(decode(snapshots[stage]), kind)) == span, "allocation transition")
    if record["schema"] == "OPDB12":
        need(record["canary_pass"] and record["translation_qualified"] and
             record["access"]["par_restored"] and record["access"]["patterns"] == 7, "canary")
        pairs = record["access"]["pairs"]
        need(len(pairs) == 4 and all((int(pair[op], 16) & 0xfffffffff001) == b+i*PAGE
             for i, pair in enumerate(pairs) for op in ("read", "write")), "canary PAR")
    return snapshots["PRE"]


def conventional_first(parsed):
    """DarwinBoot.c AllocateWindow, before allocation; never call firmware."""
    rows = merge((a, b) for a, b, t, _, _ in parsed if t == 7)
    for i, (a, _, t, _, _) in enumerate(parsed):
        if t == 7:
            start = (a+BLOCK-1)//BLOCK*BLOCK + LINK % BLOCK
            if any(lo <= a and start+WINDOW <= end for lo, end in rows):
                return i, [(start, start+WINDOW)]
    raise ValueError("no conventional run")


def historical(records):
    policy = read(B28/"evidence/reservation-adjudication.json", RANGES)
    h = policy["source_hashes"]
    board = read(B8/"bootenv.json", h["upload/bootenv.json"])
    dt = read(B8/"android-memory.json", h["b8-admission-v1/evidence/android-memory.json"])
    def dt_rows(name):
        return merge((x["base"], x["end_exclusive"]) for x in dt[name] if x["active_in_android_dt"])
    def spans(items):
        rows = [(int(x["start"], 16), int(x["end_exclusive"], 16)) for x in items]
        need(rows == merge(rows), "range ordering")
        return rows
    ram = dt_rows("android_ranges")
    deny = merge(dt_rows("active_static_reserved") + spans(policy["iomem_reserved_merged"]))
    need(deny == spans(policy["augmented_deny_metadata"]), "reservation drift")
    def archive(name, expected):
        return read(match(records/"efi-test", "usb-*/"+name+".json", expected), expected)
    maps = {
        "bootenv": board["memory_map"],
        "usb_memmap": archive("memmap", h["upload/memmap.json"]),
        "b12_pre": canary(archive("ownedcanary", h["upload/ownedcanary.json"])),
        "b11_pre": canary(archive("alignedspan", B11)),
    }
    shared = exclude(ram, deny)
    for name, table in maps.items():
        decoded = decode(table)
        screen = exclude(intersect(ram, coverage(decoded)), deny)
        if name != "b11_pre":
            row = policy["cross_boot_maps"][name]
            need(row["map_fnv64"] == table["fnv64"] and row["map_count"] == table["count"] and
                 screen == spans(row["new_screen_metadata_not_ownership"]) and
                 extent(screen) == row["new_cross_boot_screen_bytes"], "historical screen "+name)
        shared = intersect(shared, screen)
    index, raw = conventional_first(decode(maps["bootenv"]))
    cpu = board["cpu"]["registers"]
    need(int(cpu["MIDR_EL1"], 16) == 0x512f0021 and int(cpu["CURRENTEL"], 16) == 4, "board identity")
    expanded = [(raw[0][0] & -BLOCK, raw[0][1])]
    return shared, ram, dict(maps={k: m["fnv64"] for k, m in maps.items()},
        type7_first_descriptor=index, type7_first_reserved_bytes=extent(intersect(raw, deny)),
        expanded_first_reserved_bytes=extent(intersect(expanded, deny)),
        b12_canary_bytes=4*PAGE, unresolved_dynamic_requests=policy["dynamic_size_requests"],
        board_pa_bits=(32,36,40,42,44,48,52)[int(cpu["ID_AA64MMFR0_EL1"],16) & 15])


def observation(records):
    d = records/"b28-test"
    c = read(d/"candidate.json", CANDIDATE)
    export = match(B28/"runs", "b28-*/observe-*/export/candidate.json", CANDIDATE).parent
    profile = read(export/"baseline-profile.json", c["inputs"]["baseline-profile.json"])
    expected = {k: v["sha256"] for k, v in profile["partitions"].items()}
    before, attempt, after = (read(d/(name+".json")) for name in ("baseline", "attempt", "after"))
    need(before["timestamp"] < attempt["timestamp"] < after["timestamp"] and
         before["efi_sha256"] == attempt["efi_sha256"] == c["efi"]["sha256"] and
         attempt["baseline_sha256"] == sha((d/"baseline.json").read_bytes()) and
         attempt["status"] == "ATTEMPT_CONSUMED_BEFORE_TRANSPORT", "B28 identity")
    need(read(d/"boot-result.json")["status"] == "FASTBOOT_TRANSPORT_ACCEPTED_NOT_EBS_PROOF" and
         after["status"] == "ANDROID_RETURN_VERIFIED" and after["observation"] == "pre-only" and
         before["android"] == after["android"] and after["android"]["hashes"] == expected and
         len(expected) == 29, "B28 historical record")
    sim = read(export/"qemu-verified.json", c["inputs"]["qemu-verified.json"])
    imgs = [sha((export/(s+".ppm")).read_bytes()) for s in ("pre", "retained", "changed")]
    need(sim["negative"]["efi_sha256"] == c["efi"]["sha256"] != sim["efi_sha256"] and
         sim["result"]["status"] == "PASS" and "EBS_SUCCESS" in sim["result"]["stages"] and
         imgs == [sim["scanout"][s]["screen_sha256"] for s in ("pre", "retained", "changed")] and
         imgs[0] == imgs[1] != imgs[2], "B28 QEMU comparison")
    return dict(operator=after["observation"], android_hash_matches=len(expected),
                qemu_pre_equals_retained=True, physical_ebs="UNOBSERVED")


def bootstrap(blob, root, pa):
    """Decode all 4 KiB L1 and L2 entries, including both unaligned edges."""
    need(root % PAGE == 0 and len(blob) == 34*PAGE, "bootstrap table span")
    base = pa & -BLOCK
    for offset, va in ((0, base), (PAGE, LINK & -BLOCK)):
        found = {}
        for i, l1 in enumerate(struct.unpack_from("<512Q", blob, offset)):
            if not l1 & 1:
                continue
            child = (l1 & 0xfffffffff000)-root
            need(l1 & 3 == 3 and 2*PAGE <= child <= len(blob)-PAGE, "L1 table")
            for j, l2 in enumerate(struct.unpack_from("<512Q", blob, child)):
                if l2 & 1:
                    need(l2 & 0x403 == 0x401, "L2 block or access flag")
                    found[i << 30 | j << 21] = l2 & 0xffffffe00000
        need(found == {(va & ((1 << 39)-1))+i: base+i
                       for i in range(0, WINDOW, BLOCK)}, "bootstrap mapping drift")


def reservation(pa, top, pair=None):
    start = pa & -BLOCK
    need(pa % BLOCK == LINK % BLOCK and pa < top <= start+WINDOW and
         top % 16384 == 0 and pa+WINDOW <= MAX, "misalignment or unmapped payload")
    if pair is not None:
        need(pair == (start, WINDOW+pa-start), "allocation misses prefix or tail")


def simulated(folder):
    """Consume a previously captured chain; no firmware, kernel or VM is run."""
    r = read(folder/"result.json")
    need(r.get("fileset") and r["uefi_used"] and r["physical_handoff"] == "HOLD" and
         not r["synthetic_fixture"] and not r["boot_demonstrated"], "wrong capture scope")
    def raw(name):
        data = (folder/name).read_bytes()
        need(sha(data) == r["files"][name], "chain drift "+name)
        return data
    def doc(label):
        return json.loads(raw(label+".json"))
    layout, audit = doc("layout"), doc("audit")
    pa, args, top = (int(layout[k], 16) for k in ("kernel_pa", "args_pa", "top_pa"))
    base = pa & -BLOCK
    need(layout["guest_memory_only"] and layout["window"] == WINDOW and
         audit["sha256"] == r["kernel_sha256"] and int(audit["image_base"], 16) == LINK and
         pa <= int(r["entry_pa"], 16) == pa+int(audit["entry_va"], 16)-LINK < args and
         args % 16384 == 0 and args+PAGE+layout["tree_bytes"] <= top, "chain layout")
    boot = raw("boot_args.bin")
    tree = raw("qemu.adt")
    need(len(boot) == 0x480 and struct.unpack_from("<4Q", boot, 8) == (LINK, pa, WINDOW, top) and
         struct.unpack_from("<QI", boot, 0x60) == (LINK+args+PAGE-pa, len(tree)) and
         len(tree) == layout["tree_bytes"] and sha(tree) == layout["adt_sha256"] and
         struct.unpack_from("<Q", boot, 0x478)[0] == WINDOW, "boot args")
    regs = {k: int(v, 16) for k, v in doc("before_tcr").items()}
    tcr = int(audit["boot_tcr"], 16)
    need((regs["x1"], regs["x20"], regs["x22"], regs["x23"], regs["x24"]) ==
         (tcr, args, LINK, pa, WINDOW) and (tcr & 63, tcr >> 16 & 63, tcr >> 14 & 3,
         tcr >> 30 & 3) == (25, 25, 0, 2), "wrong bootstrap ABI")
    tables = raw("bootstrap.bin")
    need(pa <= regs["x25"] <= args-len(tables) and sha(tables) == r["table_sha256"], "page table span")
    bootstrap(tables, regs["x25"], pa)
    marker = int(r["marker_pa"], 16)
    need((marker+9*PAGE <= base or marker-39*PAGE >= pa+WINDOW), "receiver overlaps guest window")
    a, b = (struct.unpack_from("<24Q", raw(s+".bin"), 0x480) for s in ("before", "after"))
    need(a[0] == 1 and b[0] == 4 and a[1:7] == b[1:7] and a[1] == int(r["nonce"], 16) and
         marker == a[2]+39*PAGE and b[5] == int(r["entry_pa"], 16) and not b[6] and
         not any(a[10:]) and 40*PAGE <= b[13] < 48*PAGE and
         a[7] == MAX and b[7] == 0 and b[10] == int(r["map_hash"], 16) and b[11] == b[12],
         "QEMU EBS witness")
    # Older chains recorded no allocation span; absence must not certify ownership.
    if b[14:16] != (0, 0) or "reservation" in r:
        reservation(pa, top, b[14:16])
        need(r["reservation"] == dict(start=hex(base), size=WINDOW+pa-base,
             initially_mapped=WINDOW, prefix=pa-base), "reservation record")
        owned = "QEMU_RECORDED"
    else:
        reservation(pa, top)
        owned = "NOT_RECORDED"
    kd = doc("arm_vm_init-ramlog")["reads"]["kd_early_buffer"]
    trace = raw("arm_vm_init-kdebug.bin")
    addr = int(kd["pa"], 16)
    need(sha(trace) == kd["sha256"] and len(trace) == kd["size"] > 0 and
         int(kd["va"], 16) == int(doc("symbols")["_kd_early_buffer"], 16) == LINK+addr-pa and
         pa <= addr < addr+len(trace) <= args, "Kdebug outside loaded image")
    return pa, min(64-(tcr & 63), (32,36,40,42,44,48,52)[tcr >> 32 & 7]), dict(
        observed_guest_pa=hex(pa), initial_l2_blocks_each=WINDOW//BLOCK,
        prefix_bytes=pa-base, tail_not_boot_mapped=pa-base,
        payload_bytes=top-pa, bootstrap_headroom=base+WINDOW-top, prefix_reservation=owned,
        qemu_record_in_initial_2MiB_blocks=base <= marker and marker+PAGE <= base+WINDOW,
        early_kdebug_bytes=len(trace), physical_log_reader="UNOBSERVED")


def count_windows(rows, limit):
    # Consecutive starts overlap. Count only, never suggest a destination.
    n = 0
    for lo, hi in rows:
        first = (lo+BLOCK-1)//BLOCK*BLOCK
        last = min(hi, limit)-WINDOW-LINK % BLOCK
        if last >= first:
            n += 1+(last-first)//BLOCK
    return n


def review(records, chain):
    common, ram, board = historical(records)
    pa, bits, guest = simulated(chain)
    limit = 1 << min(bits, board["board_pa_bits"])
    low = intersect(common, [(0, 1 << 32)])
    observed_span = [(pa & -BLOCK, pa+WINDOW)]
    need(pa+WINDOW <= 1 << bits, "outside initial translation regime")
    guest["span_within_android_ram_metadata"] = intersect(ram, observed_span) == observed_span
    guest["span_within_historical_intersection"] = intersect(common, observed_span) == observed_span
    return dict(physical_handoff="HOLD", allocation_authorized=False, boot_demonstrated=False,
        b28=observation(records), historical=board, qemu=guest,
        window_bytes=WINDOW, required_span=WINDOW+LINK % BLOCK,
        maximum_low_span=max((b-a for a, b in low), default=0),
        payload_fits_below_4GiB=any(b-a >= guest["payload_bytes"] for a, b in low),
        common_starts_below_4GiB=count_windows(low, min(limit, 1 << 32)),
        common_overlapping_starts=count_windows(common, limit),
        scope="Historical geometry only. No live memory map, ownership, or physical EBS/XNU log.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--records", type=Path, required=True, help="read-only archive containing efi-test and b28-test")
    cli.add_argument("--chain", type=Path, required=True, help="previously verified QEMU fileset evidence folder")
    args = cli.parse_args()
    try:
        print(json.dumps(review(args.records, args.chain), indent=2))
    except (ValueError, OSError, KeyError, IndexError, TypeError, struct.error) as exc:
        print("REFUSED:", exc, file=sys.stderr)
        raise SystemExit(1)
    raise SystemExit(2)
