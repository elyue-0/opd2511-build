"""Replay original EL1 trust queries and compare them to the immutable restore companion.

Requires the initialized lab checkout with its saved ADT source reference.
No VM, boot setup, trust cache creation, or device interaction.
"""
import json
from pathlib import Path
import re
import sys

from offline.root_contract import restore_code, inventory, prelink
from pid1_trace import historical, first_user, identity, entry_profile
from pid1_trace.test_reason import controls
from platform_lab import trust_trace
from .materials import check, read
from .page_geometry import TRACE

LAB = historical.ROOT.parent/"m1-work"
CAPTURE = historical.ROOT/"chain/test-6_b7wuta"
STARTUP_CAPTURE = historical.ROOT/"chain/test-ljj0hj6t"
STARTUP_TRACE = "83b722d4aad7205d297c409075c80b93de83fcb047deeb6e6c17f8370c283fd2"
COMPANION = LAB/"restore-inputs-jMztvhRm"/Path(inventory.COMPANION).name


def explain():
    # The pinned old public enum does not name the third observed selector.
    source = LAB/"check-devices/xnu"
    check(re.search(rb"(?m)^#define KERN_NOT_FOUND +56$", read(source/"osfmk/mach/kern_return.h",
          1 << 20, "2d4b89f7cf91cf7bffafe457cdba8884c3f2e5596a9ef7d5e4a9ea4b239558d8")), "return code")
    header = LAB.parent/"b33-xnu-work/source-cache/xnu-trustcache/EXTERNAL_HEADERS/TrustCache/Types.h"
    read(header, 1 << 20, "68f179189fb0f5e37f6898c8a0daa80e44b4a05c5a7834e4ae68e05f1ef99c4a")
    read(source/"bsd/kern/kern_trustcache.c", 1 << 20, "999e056b1091a7193c4c4bc1174e055d9c7df978bc6381d35a1b39582f0924ce")


def restore_rows(samples, resolved, mac, cache):
    result = {}
    for i, path in enumerate((entry_profile.LAUNCHD, entry_profile.DYLD)):
        item = resolved["files"][path]
        cdhash = bytes.fromhex(item["code_directory_sha256"])[:20]
        row = cache.get((cdhash, 2, 0))
        check(row == (755, 41)[i], "unexpected restore cache row")
        queries = []
        for j in range(3):
            name = f"tc_query_{i*3+j:02d}"
            before, after = (samples[label]["trust"] for label in (name, name+"_ret"))
            check(before["cdhash"] == cdhash.hex() and before["query_type"] == j+1
                  and after["w0"] == 56 and after["same_sp"], "unrecognized query")
            queries.append(dict(selector=j+1, return_w0=after["w0"]))
        check(mac[path] == 1, "unexpected policy decision")
        result[path] = dict(queries=queries, restore_cache_row_zero_based=row, mac_return=mac[path])
    return result


def review(*, startup=False):
    capture, trace = (STARTUP_CAPTURE, STARTUP_TRACE) if startup else (CAPTURE, TRACE)
    # verify_advance imports the existing producer's source reference.
    check((historical.ROOT/"adt/out/unixnu-root").is_file(), "saved ADT checkout required")
    sys.path.insert(0, str(historical.ROOT/"adt"))
    import verify_advance as walk

    explain()
    cache, _ = restore_code.cache(read(COMPANION, 23323, inventory.COMPANION_SHA))
    doc = json.loads(read(capture/"result.json", 1 << 20, trace))
    follow = doc["root_follow"]
    samples = follow["samples"]
    stages = follow["stages"]
    check(doc["kernel_sha256"] == prelink.COMPRESSED[0] and doc["guest_ram_bytes"] == 4 << 30 and
          doc["physical_handoff"] == "HOLD" and follow["stop"] == "_panic", "scope")
    controls(capture, trace)
    data, _, _ = historical.image(historical.DEFAULT_KERNEL)
    member = historical.Mach(data, historical.Mach(data, 0, 12).files[historical.KERNEL][1], 2)
    names = historical.named(member, set(trust_trace.NAMES) | {"_panic"})
    probe = trust_trace.Probe(data, {"image_base": hex(historical.LINK)}, names)

    def raw(name):
        return read(capture/name, 8 << 20, doc["files"][name])

    watch = {}
    seen = []
    path_sp = int(json.loads(raw("init_fallback.json"))["sp"], 16)
    old_limit = walk.probe.LIMIT
    try:
        walk.probe.configure_ram(doc["guest_ram_bytes"])
        for stage in stages[stages.index("init_fallback"):]:
            if not (stage.startswith("tc_") or stage in ("init_fallback", "_panic")):
                continue
            regs = {k: int(v, 16) for k, v in json.loads(raw(stage+".json")).items()}
            mem = walk.Saved(json.loads(raw(stage+"-translations.json")), regs)
            if stage.startswith("tc_"):
                check(watch.pop(regs["pc"], None) == stage, "unexpected observed stage")
                off = regs["pc"] - historical.LINK
                check(0 <= off <= len(data)-4 and mem.read(regs["pc"], 4, "pc") == data[off:off+4],
                      "instruction mismatch")
            actual = probe.observe(stage, mem, regs, raw(stage+".txt").decode("ascii"), watch, path_sp)
            check(actual == samples[stage]["trust"], "trust replay mismatch")
            seen.append(stage)
    finally:
        walk.probe.LIMIT = old_limit
    check(len(seen) == 18 and follow["trust_trace"] == probe.report(), "probe summary mismatch")
    mac = first_user.mac_results(seen[:seen.index("tc_mac_01_ret")+1], samples)
    resolved = identity.observe(raw, data, historical.LINK)
    result = restore_rows(samples, resolved, mac, cache)
    return dict(trace_sha256=trace, original_rtsc_sha256=inventory.COMPANION_SHA,
                replayed_snapshots=len(seen), results=result, query_return_name="KERN_NOT_FOUND",
                selector_3_meaning_verified=False, guest_membership_established=False,
                physical_handoff="HOLD", guest_started=False)


if __name__ == "__main__":
    print(json.dumps(review(), sort_keys=True, indent=2))
