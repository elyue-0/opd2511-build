"""Verify future stop sites statically and reject the genuine EL1 denial.

Does not model, synthesize or assume any successful macOS security check.
"""
import argparse
from copy import deepcopy
import json
from pathlib import Path

from . import first_user as user
from .historical import DEFAULT_KERNEL, KERNEL, LINK, Mach, ROOT, image, named, sealed
from .test_reason import FRESH, check


def run(chain, kernel):
    (name, digest), = FRESH.items()
    report = json.loads(sealed(chain/name/"result.json", digest))

    def raw(key):
        return sealed(chain/name/key, report["files"][key])

    doc = report["root_follow"]
    rows = doc["samples"]
    stages = doc["stages"][:doc["stages"].index("tc_mac_01_ret")+1]
    data, _, _ = image(kernel)
    collection = Mach(data, 0, 12)
    member = Mach(data, collection.files[KERNEL][1], 2)
    symbols = named(member, set(user.SYMBOLS))
    probe = user.Probe(data, LINK, symbols)
    captured = json.loads(raw("_panic-translations.json"))["reads"]
    imgp = user.mac_image(raw)
    check(all(int.from_bytes(bytes.fromhex(captured[k]["raw"]), "little") == imgp
              for k in ("pid1.imgp", "pid1.imgp_again")), "different image_params")
    results = user.mac_results(stages, rows)
    check(results == {k: 1 for k in user.CDHASH}, "unreviewed denial")

    rejected = 0

    def deny(why, fn, *args):
        nonlocal rejected
        try:
            fn(*args)
        except ValueError as exc:
            check(str(exc) == "EL0: " + why, str(exc))
            check(probe.next is None, "probe armed")
            rejected += 1
            return
        raise AssertionError("unexpected acceptance " + why)

    deny("MAC denied", probe.arm, stages, rows, raw)
    deny("additional events", probe.arm, doc["stages"], rows, raw)
    deny("EL1 evidence incomplete", probe.replay, {})
    deny("EL1 evidence incomplete", probe.observe, None, None, None)
    deny("MAC nesting", probe.arm, stages[:-1], rows, raw)
    deny("fallback", probe.arm, stages + stages[-1:], rows, raw)
    changed = deepcopy(rows)
    changed["tc_query_00"]["trust"]["cdhash"] = changed["tc_query_03"]["trust"]["cdhash"]
    deny("query identity", probe.arm, stages, changed, raw)
    for name in user.SITES:
        def altered(va, size, label):
            buf = bytearray(data[va-LINK:va-LINK+size])
            if label == "first." + name:
                buf[-1] ^= 1
            return bytes(buf)
        deny("EL1 site " + name, user.sites, altered, user.SITES)

    return dict(scope="Static sites and genuine negative trace only", result_sha256=digest,
                sites_checked=list(user.SITES), symbols_checked=len(symbols), mac_returns=results,
                controls_rejected=rejected, entry_breakpoint_armed=probe.next is not None,
                el0_observed=False, boot_demonstrated=False, physical_handoff="HOLD")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--chain", type=Path, default=ROOT/"chain")
    cli.add_argument("--kernel", type=Path, default=DEFAULT_KERNEL)
    print(json.dumps(run(**vars(cli.parse_args())), indent=2))
