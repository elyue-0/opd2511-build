"""Inventory the two measured launchd __config sections without changing or starting launchd."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import plistlib
import re
import struct
import subprocess

from cryptography.exceptions import InvalidSignature
from pyasn1.error import PyAsn1Error

from root_path import canonical, macho, media as sources, os_index as index, volume
from root_path.volume import INIT, PROXY, check, path_parts
from . import entry_profile, login, login_log

SECTION = b"__config"
STRINGS = b"__cstring"
PINS = {
    SECTION: "b41095cc0e76d7c7c5b15f8c659bae65b779d20d67d5b2a714ca363e7d497f54",
    STRINGS: "963d2d80a931ec4072fe55462416d773aa385cbb88747ae2588c3d670e797761",
}
WORKLOAD = "/System/Library/xpc/WorkloadProperties.plist"
LITERALS = (login.CONFIG, login.CONFIG + ".sig", WORKLOAD, PROXY, "com.apple.WindowServer",
            "com.apple.loginwindow")
SEARCH = ("Paths", "UserPaths", "SafeBootPaths", "SafeBootUserPaths")
FLAGS = ("RequireRun", "RequireSuccess", "PerformInRestore", "PerformInBaseSystem", "PerformAlways",
         "PerformAfterUserspaceReboot", "PerformAfterUserspaceRebootOnly", "Async")


def _sections(data, subtype):
    """Review load command bounds, then locate the two sections in file-backed __TEXT."""
    _, limit, _ = macho.commands(data, subtype, INIT, 2)
    count, extent = struct.unpack_from("<II", data, 16)
    pos, found = 32, {}
    for _ in range(count):
        cmd, length = struct.unpack_from("<II", data, pos)
        if cmd == 0x19:
            name, vm, size, off, stored, _, prot, n = struct.unpack_from("<16s4Q3I", data, pos+8)
            for i in range(n):
                kind, seg, addr, span, start = struct.unpack_from("<16s16sQQI", data, pos+72+80*i)
                key = kind.rstrip(b"\0")
                if key not in PINS:
                    continue
                check(key not in found and seg == name and seg.rstrip(b"\0") == b"__TEXT"
                      and off == 0 and prot == 5 and size == stored and addr == vm + start
                      and 32+extent <= start < start+span <= stored <= limit, "launchd section bounds")
                raw = bytes(data[start:start+span])
                check(sha256(raw).hexdigest() == PINS[key], "launchd section digest")
                found[key] = (start, raw)
        pos += length
    check(found.keys() == PINS.keys(), "launchd section count")
    return found


def extract(blob):
    """Return the original parsed plist and a compact, hash-bound receipt. No policy evaluation."""
    identity = entry_profile.identify(blob, INIT)
    rows, copies, end = [], [], 48
    for i, expected in enumerate(macho.SUBTYPES):
        arch, subtype, start, size, align = struct.unpack_from(">5I", blob, 8+20*i)
        check((arch, subtype, align) == (macho.CPU, expected, 14) and start % 16384 == 0
              and end <= start < start+size <= len(blob), "launchd slice")
        end = start + size
        found = _sections(memoryview(blob)[start:end], subtype)
        offset, xml = found[SECTION]
        copies.append(xml)
        strings = found[STRINGS][1].split(b"\0")
        rows.append(dict(subtype=hex(subtype), file_offset=start+offset, length=len(xml),
                         literal_counts={name: strings.count(name.encode("ascii")) for name in LITERALS}))
    check(end == len(blob) and copies[0] == copies[1], "launchd config drift")
    doc = plistlib.loads(copies[0], fmt=plistlib.FMT_XML)
    check(len(doc["Boot"]) == 48 and set(doc["Bootstrap"]) == {*SEARCH, "ChildDefaults"},
          "boot or bootstrap keys")
    for paths in [doc["SystemRoots"]] + [doc["Bootstrap"][k] for k in SEARCH]:
        check(type(paths) is list and len(paths) == len(set(paths)), "duplicate bootstrap path")
        for path in paths:
            path_parts(path)
    receipt = dict(launchd_sha256=identity["file_sha256"], config_sha256=PINS[SECTION],
                   cstrings_sha256=PINS[STRINGS], slices=rows)
    return doc, receipt


def declarations(doc):
    """Read only the declared program, presence of an in-process block and explicit flags."""
    tasks = {}
    for name, item in doc["Boot"].items():
        program, args = item.get("Program"), item.get("ProgramArguments")
        if args is not None:
            check(isinstance(args, list) and args and all(isinstance(s, str) for s in args),
                  "launchd argument types")
        if "Block" in item:
            check(isinstance(item["Block"], str) and program is None and args is None,
                  "mixed internal and program task")
            source = "Block"
        else:
            source = "Program"
            if program is None:
                check(args is not None, "missing launchd task program")
                source, program = "ProgramArguments[0]", args[0]
            path_parts(program)
        flags = {k: item[k] for k in FLAGS if k in item}
        check(all(type(v) is bool for v in flags.values()), "non-boolean launchd task setting")
        tasks[name] = dict(program=program, source=source, flags=flags, active_in_guest=None)
    return tasks


def notices(lines, tasks):
    """Collect exact OPD2513 markers. Overlapping log channels retain separate line references."""
    event = re.compile(rb"\[System Event\] \[\d+\] \[INFO\] \[Subsystem: launchd\] \[Event: ([\w.-]+)\] (.+)")
    notice = re.compile(rb"com\.apple\.xpc\.launchd\|[0-9: .-]+ \(([\w.-]+)\) <Notice>: (.+)")
    kinds = {b"Doing boot task": "announced", b"optional boot task not present": "optional_absent",
             b"Skipping boot-task": "skipped"}
    results = {}
    for number, line in enumerate(lines, 1):
        match = event.fullmatch(line) or notice.fullmatch(line)
        if match and match[2] in kinds:
            name = match[1].decode("ascii")
            check(name in tasks, "unrecognized OPD2513 task")
            results.setdefault(name, {}).setdefault(kinds[match[2]], []).append(number)
    return results


def reference(tasks):
    raw = sources.trust.read(sources.WS / "upstream-references/iceland" / login_log.NAME,
                             128 << 10, login_log.PIN)
    lines = [line.strip(b"\r") for line in raw.split(b"\n")]
    markers = notices(lines, tasks)
    pid, = [m[1] for line in lines if (m := login_log.EXEC.fullmatch(line)) and m[2] == b"dirs_cleaner"]
    selected = {}
    for key, token in (("exec", b"exec: pid " + pid + b" dirs_cleaner"),
                       ("warning", b"dc_swap_dirs: renamex_np("),
                       ("reported_exit", b"exit: pid " + pid + b" dirs_cleaner status 0")):
        selected[key], = [n for n, line in enumerate(lines, 1) if line.startswith(token)]
    check(selected["exec"] < selected["warning"] < selected["reported_exit"], "directory log sequence")
    return dict(scope="OPD2513 independent log, line numbers only", sha256=login_log.PIN,
                lines=markers, dirs_cleaner_lines=selected, task_completion=None)


def ancestors(path):
    parts = path_parts(path)
    return ["/" + "/".join(parts[:i]) for i in range(1, len(parts))]


def os_entry(path, rows, streams, data):
    for prefix in ancestors(path):
        row = rows.get(prefix)
        if row and row["kind"] == "link":
            return dict(kind="under_link", component=prefix, digest=None)
    return login.os_path(rows.get(path), streams, data)


def review(materials, media, stock=volume.inputs.APPLE, image=volume.IMAGE):
    with volume.open_tree(image) as (tree, meta):
        blobs = {INIT: tree.read(INIT, tree.find(INIT), binary=True)}
        doc, receipt = extract(blobs[INIT])
        tasks = declarations(doc)
        programs = {t["program"] for t in tasks.values() if t["program"]}
        roots = {"SystemRoots": doc["SystemRoots"], **{k: doc["Bootstrap"][k] for k in SEARCH}}
        targets = programs | {INIT, WORKLOAD, login.CONFIG, login.CONFIG + ".sig"}
        targets.update(p for paths in roots.values() for p in paths)
        files = {}
        for path in sorted(targets):
            saved = login.recovery_path(tree, path)
            files[path] = dict(recovery=saved)
            if path in programs and saved["kind"] == "file":
                blobs[path] = tree.read(path, tree.find(path), binary=True)

    raw, origin = canonical.authenticated(materials, media, stock)
    db, mtree = index.unpack(raw)
    del raw
    rows, _ = index.catalog(mtree, targets | {a for p in targets for a in ancestors(p)})
    streams, _ = index.lookup(db, {r["stream"] for p, r in rows.items() if p in targets and r["stream"]})
    for path in files:
        files[path]["os"] = os_entry(path, rows, streams, blobs.get(path))
    check(files[INIT]["os"]["digest"]["all_match"], "launchd configuration source mismatch")
    for row in receipt["slices"]:
        check(row["file_offset"]+row["length"] <= files[INIT]["os"]["digest"]["padded_bytes"]-index.B,
              "launchd config overlaps ambiguous last block")
    summary = dict(task_sources=dict(Counter(t["source"] for t in tasks.values())),
                   distinct_programs=len(programs))
    for side in ("os", "recovery"):
        summary[side] = dict(program_paths=dict(Counter(files[p][side]["kind"] for p in programs)),
                             require_run_without_regular_file=sorted(
                                 name for name, t in tasks.items() if t["flags"].get("RequireRun")
                                 and t["program"] and files[t["program"]][side]["kind"] != "file"))
    return dict(scope="26C5035r embedded launchd declarations and exact paths only",
                source=receipt, metadata=origin, recovery_sha256=meta["sha256"], probes=files,
                tasks=tasks, paths=roots, summary=summary, opd2513=reference(tasks),
                external_config_loaded=None, effective_boot_mode=None, guest_tasks_observed=False,
                runtime_required_paths=None, trust_policy_evaluated=False, boot_demonstrated=False,
                physical_handoff="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materials", type=Path, required=True)
    parser.add_argument("--media", type=Path, required=True)
    parser.add_argument("--stock", type=Path, default=volume.inputs.APPLE)
    parser.add_argument("--image", type=Path, default=volume.IMAGE)
    try:
        result = review(**vars(parser.parse_args()))
    except (ValueError, KeyError, TypeError, IndexError, OSError, struct.error, subprocess.SubprocessError,
            InvalidSignature, PyAsn1Error) as exc:
        parser.error(f"{type(exc).__name__} {exc}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
