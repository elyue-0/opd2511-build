"""Replay the two MAC stops and panic. Optionally reparse the original volume."""
import argparse
from copy import deepcopy
import json
from pathlib import Path

from . import identity, entry_profile
from .historical import DEFAULT_KERNEL, LINK, ROOT, image, sealed
from .test_reason import FRESH, check


def run(chain, kernel, apfs=False):
    (name, digest), = FRESH.items()
    folder = chain / name
    report = json.loads(sealed(folder/"result.json", digest))
    data, _, _ = image(kernel)
    profiles = entry_profile.profile()["files"] if apfs else None
    cache = {}

    def raw(key):
        if key not in cache:
            cache[key] = sealed(folder/key, report["files"][key])
        return cache[key]

    baseline = identity.observe(raw, data, LINK, profiles)
    check(baseline == dict(identity.observe(raw, data, LINK), apfs_reparsed=apfs), "profile mismatch")
    count = 0

    def reject(why, changed=None, files=profiles):
        nonlocal count

        def lookup(key):
            return changed[key] if changed and key in changed else raw(key)
        try:
            identity.observe(lookup, data, LINK, files)
        except ValueError as exc:
            check(str(exc) == "PID 1 panic: " + why, str(exc))
            count += 1
            return
        raise AssertionError("accepted mutation " + why)

    def modify(stages, register, prior=None):
        changes = dict(prior or {})
        for stage in stages:
            key = stage + ".txt"
            text = changes.get(key, raw(key)).decode("ascii")
            value = identity.hmp_value(text, register)
            prefix = f"X{int(register[1:]):02d}="
            changes[key] = text.replace(prefix + f"{value:016x}", prefix + f"{value^8:016x}").encode()
            item = json.loads(changes.get(stage+".json", raw(stage+".json")))
            if register in item:
                item[register] = hex(value ^ 8)
                changes[stage+".json"] = json.dumps(item).encode()
        return changes

    for i, path in enumerate((entry_profile.LAUNCHD, entry_profile.DYLD)):
        stage = f"tc_mac_{i:02d}"
        both = (stage, stage+"_ret")
        reject("MAC image_params or blob arguments", modify([stage], "x2"))
        reject("MAC preserved context", modify([stage], "x27"))
        reject("LC_CODE_SIGNATURE", modify(both, "x27"))
        reject("LC_CODE_SIGNATURE", modify(both, "x26"))
        altered = modify([stage], "x2", modify(both, "x23"))
        reject("MAC image_params or blob arguments", altered)
        if profiles is not None:
            for key in ("code_directory_sha256", "file_sha256", "signature_offset", "signature_allocation"):
                files = deepcopy(profiles)
                files[path][key] = None
                reject("APFS signature profile", files=files)
    return dict(result_sha256=digest, rejected=count, identity=baseline,
                el0_observed=False, boot_demonstrated=False, physical_handoff="HOLD")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--chain", type=Path, default=ROOT/"chain")
    cli.add_argument("--kernel", type=Path, default=DEFAULT_KERNEL)
    cli.add_argument("--apfs", action="store_true")
    print(json.dumps(run(**vars(cli.parse_args())), indent=2))
