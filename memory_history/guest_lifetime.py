"""Summarize a pinned ArmVirt trace and the separately checked media receipts.

No kernel, EFI or disk image is opened. The paths are sparse observations,
not an allocator trace or a measure of available physical memory.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path

from memory_history.capacity import measure
from memory_history.provenance import read
from offline import vm_aperture as vm
from offline.ram_layout import layout
from chain import esp, run
from physical.check import need, PAGE

TRACE = "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578"
MEDIA = "f2ed852d2bfa9f4ee4cad48d17a59db6201fe85fa2abd5035bdc3cfb02bc87f8"
INDEX = "c4973fccd94b4be4f92b7c4379e07fd467ad296df6b683d314e4222f40acb4dc"


def extent(start, end):
    need(0 <= start < end <= 1 << 64, "bad extent")
    return dict(start=hex(start), end_exclusive=hex(end), bytes=end-start)


def media_cases(media, index):
    """Count each role once, separating receipts for actual bytes from declared sizes."""
    roles = {v["tag"]: v for entry in media["media"].values() for v in entry["objects"].values()}
    roots = ("isys", "cssy", "casy", "csys")
    caches = ("trst", "trcs", "trca", "bstc")
    checked = roots + caches + ("caos",)
    need(len(roles) == 13 and all(v["ticket_digest_matches_manifest"] for v in roles.values())
         and {k for k, v in roles.items() if v["bytes_checked"]} == set(checked)
         and media["app"]["root_hash_matches_casy"] and not media["app"]["launchd_present"]
         and not media["app"]["dyld_present"], "unexpected media scope")
    original = index["origin"]
    need(original["member_matches_digest"] and original["ticket_digest_matches_manifest"]
         and all(original[k] == roles["msys"][k] for k in ("member", "tag", "bytes"))
         and index["archive_sha256"] == "8a514f7e58a315c6208a765cefd02c4ce48855b3abac11dde5e644839f176a66",
         "canonical archive receipt")
    # PBZE frame sizes and archive hash are locked in root_path/os_index.py.
    expanded = 54 * (4 << 20) + 466118
    small = sum(roles[k]["bytes"] for k in roots+caches)
    app = roles["caos"]["bytes"]
    return dict(roots_and_caches=small, with_app=small+app,
                with_app_and_msys=small+app+original["bytes"],
                with_app_and_expanded_msys=small+app+expanded,
                os_member_declared=roles["rosi"]["bytes"],
                systemos_member_declared=roles["csos"]["bytes"],
                base_system_member_declared=roles["bsys"]["bytes"])


def budget(cases, limits, samples, top):
    """One densely packed hypothetical extension. Compare to both ceilings independently."""
    by_role = {role: {int(row["page"], 16) for row in samples["pages"] if row["role"] == role}
               for role in ("table", "dynamic")}
    by_role["ttbr0"] = {int(row["ttbr0_base"], 16) for row in samples["phases"]}
    out = {}
    for name, length in cases.items():
        need(type(length) is int and length > 0, "invalid member length")
        rounded = (length + esp.CLUSTER-1) // esp.CLUSTER * esp.CLUSTER
        # Counterfactual intersection only. These pages need not coexist.
        overlaps = {kind: sum(top <= p < top+rounded for p in pages) for kind, pages in by_role.items()}
        out[name] = dict(raw_bytes=length, rounded_bytes=rounded,
                         esp_delta_bytes=limits["esp_tail_bytes"]-rounded,
                         loader_delta_bytes=limits["loader_tail_bytes"]-rounded,
                         historical_page_intersections=overlaps)
    return out


def geometry(report, raw, regs):
    boot, tree = raw("boot_args.bin"), raw("qemu.adt")
    early = {k: regs(k) for k in ("arm_init_target", "PE_init_platform", "SecureDTInit", "arm_vm_init")}
    win = vm.check_boot(boot, vm.parse_adt(tree), report, json.loads(raw("symbols.json")), early,
                        json.loads(raw("audit.json"))["unmapped_ranges"])
    before, after, serial = raw("before.bin"), raw("after.bin"), raw("serial.log")
    proof = run.validate_ebs(before, after, int(report["marker_pa"], 16), int(report["nonce"], 16),
                             int(report["entry_pa"], 16), serial.decode(errors="replace").replace("\r", ""),
                             regs("entry"))
    need(all(v == report[k] for k, v in proof.items()), "EBS record")
    context, image, size = run.records(after)[2:5]
    fb = vm.ramfb(win, serial)
    scratch = [(context, 48*PAGE), (image, size), (win.video, fb)]
    need(all(layout.DRAM <= a < a+n <= layout.DRAM + report["guest_ram_bytes"] for a, n in scratch)
         and not measure([(a, a+n) for a, n in scratch])["excess_bytes"], "invalid UEFI allocations")
    pre = regs("before_tcr")
    root = pre["x25"]
    tables = raw("bootstrap.bin")
    meta = run.validate_tables(tables, root, pre["x23"], pre["x24"], window=win.span)
    need(all(report[k] == v for k, v in meta.items()) and
         [early["arm_vm_init"][k] & run.ADDR_MASK for k in ("TTBR0_EL1", "TTBR1_EL1")] ==
         [root, root+PAGE], "bootstrap roots")
    plan = layout.verify(boot, tree, win.args, report["ram_fixture"]["size"], reserved=scratch,
                         bootstrap=root, window=win.span)
    disk = report["esp"]
    need(report["reservation"] == run.reservation(after, win.pa, plan.used, window=win.span)
         and (disk["bytes"], disk["payload_offset"], disk["cluster_bytes"], disk["payload_bytes"]) ==
         (esp.DISK, esp.IMAGE, esp.CLUSTER, esp.PAYLOAD) and plan.used == esp.PAYLOAD
         and esp.CLUSTER == layout.ALIGN, "wrong fixed ESP or window")
    base = int(report["reservation"]["start"], 16)
    ranges = dict(efi_context=extent(context, context+48*PAGE),
                  efi_stack=extent(context+40*PAGE, context+48*PAGE),
                  loaded_efi=extent(image, image+size),
                  ramfb=extent(win.video, win.video+fb), pixels=extent(win.video, win.pixels_end),
                  reserved=extent(base, win.pa+win.span), bootstrap=extent(base, win.mapped_end),
                  managed=extent(win.pa, win.pa+win.span), payload=extent(win.pa, win.top),
                  kernel_span=extent(win.pa, win.args), bootstrap_dump=extent(root, root+len(tables)),
                  boot_args=extent(win.args, win.args+len(boot)),
                  adt=extent(plan.tree_pa, plan.tree_pa+len(tree)),
                  ramdisk=extent(plan.rd_pa, plan.top), vm_roots=extent(win.top, win.top+2*PAGE))
    limits = dict(mapped_tail_bytes=win.mapped_end-win.top, loader_tail_bytes=plan.limit-plan.top,
                  esp_tail_bytes=esp.DISK-esp.IMAGE-plan.used, fixed_profile_extra_bytes=0)
    return win, ranges, limits


def aggregate(stops):
    table_union = set().union(*(row["tables"] for row in stops))
    slot_union = set().union(*(row["slots"] for row in stops))
    page_peak = max(stops, key=lambda row: len(row["tables"]))
    leaf_spans = [(a, b) for row in stops for _, a, b in row["leaves"]]
    samples = [item for row in stops for item in row["reads"]]
    amounts = measure(samples)
    summary = dict(first=stops[0]["stage"], last=stops[-1]["stage"], stops=len(stops),
                   distinct_tables=len(table_union), distinct_descriptor_slots=len(slot_union),
                   max_tables_at_one_stop=len(page_peak["tables"]),
                   first_peak=page_peak["stage"], highest_table_end=hex(max(table_union)+PAGE),
                   leaf_union_bytes=measure(leaf_spans)["union_bytes"], chunks=len(samples),
                   observed_bytes=amounts["sum_bytes"], distinct_byte_addresses=amounts["union_bytes"])
    for root in ("ttbr0", "ttbr1"):
        if len({row[root] for row in stops}) == 1:
            summary[root+"_base"] = hex(stops[0][root])
    return summary


def observed_addresses(paths, regs):
    """Replay sparse 39-bit TTBR1 paths and count only the descriptor slots actually read.

    Same 4 KiB regime as adt/advance.py. Keep this replay independent of
    adt/adt.py, whose import creates a build folder and reads external sources.
    """
    tcr = regs["TCR_EL1"]
    need((tcr >> 30 & 3, tcr >> 16 & 63, tcr >> 59 & 1) == (2, 25, 0), "TTBR1 format")
    slots, reads = {}, []
    for item in paths["reads"].values():
        data = bytes.fromhex(item["raw"])
        need(0 < len(data) <= 16384 and sha256(data).hexdigest() == item["sha256"], "read digest")
        need(item["pages"], "missing read")
        va, left = int(item["pages"][0]["va"], 16), len(data)
        for part in item["pages"]:
            width = min(left, PAGE-va%PAGE)
            need(0xffffff8000000000 <= va == int(part["va"], 16) < 1 << 64
                 and width == part["size"] > 0, "read span")
            table = regs["TTBR1_EL1"]
            need(1 <= len(part["path"]) <= 3, "descriptor depth")
            for depth, (address, value) in enumerate(part["path"], 1):
                shift = 39-9*depth
                addr, desc = int(address, 16), int(value, 16)
                leaf = depth == len(part["path"])
                need(table+8*((va >> shift) & 511) == addr
                     and 0 <= desc < 1 << 64 and slots.setdefault(addr, desc) == desc
                     and (desc & 3) == (1 if leaf and depth < 3 else 3), "descriptor path")
                table = desc & run.ADDR_MASK
                if leaf:
                    mask = (1 << shift)-1
                    pa = (table & ~mask) | (va & mask)
                    need(pa == int(part["pa"], 16), "leaf output")
                    reads.append((pa, pa+width))
            va += width
            left -= width
        need(left == 0, "truncated read")
    return reads, set(slots)


def timeline(report, win, raw, regs):
    advance = report["advance"]["stages"]
    names = advance + report["root_follow"]["stages"]
    split = names.index("init_task")
    stops, pages, task = [], defaultdict(list), None
    for stage in names:
        g = regs(stage)
        paths = json.loads(raw(stage+"-translations.json"))
        if stage == "init_task":
            task = g["TTBR0_EL1"]
        n, tables, leaves = vm.sample(win, stage, g, paths, task_ttbr=task)
        reads, slots = observed_addresses(paths, g)
        need(n == len(reads) and tables == {a & -PAGE for a in slots}, "sample coverage")
        for pa in tables:
            pages[("table", pa)].append(stage)
        for kind, a, b in leaves:
            if kind in ("dynamic", "video", "adt"):
                need(b-a == PAGE, "unexpected leaf size")
                pages[(kind, a)].append(stage)
        stops.append(dict(stage=stage, tables=tables, slots=slots, leaves=leaves, reads=reads,
                          ttbr0=g["TTBR0_EL1"] & run.ADDR_MASK, ttbr1=g["TTBR1_EL1"]))
    phases = [stops[:len(advance)], stops[len(advance):split], stops[split:]]
    for phase in phases:
        need(len({(s["ttbr0"], s["ttbr1"]) for s in phase}) == 1, "mixed roots in phase")
    seen = [dict(role=kind, page=hex(a), first=hits[0], last=hits[-1], sampled_stops=len(hits))
            for (kind, a), hits in sorted(pages.items(), key=lambda x: x[0][1])]
    return dict(total=aggregate(stops), phases=[aggregate(phase) for phase in phases], pages=seen,
                highest_dynamic_end=hex(max(a for kind, a in pages if kind == "dynamic")+PAGE))


def review(folder, media=None):
    report = json.loads(read(folder/"result.json", TRACE))

    def raw(name):
        return read(folder/name, report["files"][name])

    def regs(name):
        return {k: int(v, 16) for k, v in json.loads(raw(name+".json")).items()}

    win, ranges, limits = geometry(report, raw, regs)
    result = dict(scope="Recorded ArmVirt trace only, not free RAM or continuous ownership",
                  capture_sha256=TRACE, physical_handoff="HOLD", boot_demonstrated=False,
                  ranges=ranges, limits=limits, samples=timeline(report, win, raw, regs))
    if media:
        cases = media_cases(json.loads(read(media/"media.json", MEDIA)),
                            json.loads(read(media/"canonical.json", INDEX)))
        result["hypothetical_single_append"] = budget(cases, limits, result["samples"], win.top)
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--media", type=Path, help="folder holding media.json and canonical.json")
    args = cli.parse_args()
    print(json.dumps(review(args.folder, args.media), indent=2))
