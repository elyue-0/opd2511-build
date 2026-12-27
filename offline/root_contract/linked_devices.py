"""Read-only verification of the linked XNU pseudo-device table.

python3 -B offline/root_contract/linked_devices.py --self-test
Add --standalone FILE --collection FILE --noctf FILE --report M1_RESULT_JSON
to compare all three products of the new build with CI and run 52054760086.
The local doconf projection is checked separately. Neither it nor the presence
of linked symbols proves a runtime policy, actual hardware state or boot.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT.parent / "m1-work"
sys.path[:0] = [str(ROOT / "offline"), str(ROOT / "m1")]
from check_fixups import check, parse, walk
from kernel_audit import audit_kernel

NATIVE = "mach.development.bcm2837.unstripped"
BASE = LAB / "kernel/52054760086"
OLD = {"standalone": BASE / "mach.opd2511.standalone", "collection": BASE / "mach.opd2511.collection",
       "noctf": LAB / "stock/pair-p015aykd" / (NATIVE + ".noctf")}
HASHES = {
    "standalone": "2b42848e360d82d4e017b48c00466ab32f4285f03b436dd8e729a6082c3be4ec",
    "collection": "0d5f44624795c1c37fb9dd7e4c546ef5e20237d03f26f5bb45a04f26c0201fe1",
    "noctf": "3986b1308c3f79f3be26ca8582b0632a0b4b11ed0c03de784e02432c4d1efcdf",
}
DERIVED = "36e140341bb13f6b5e8800b29ce889e951c52228f26e6785852ad2818d6cd3ef"
# bsd/dev/busvar.h and the pinned native doconf output, in declaration order.
ROW = struct.Struct("<i4xQ")
BEFORE = ((16, "pty_init"), (1, "ptmx_init"), (1, "mdevinit"), (4, "bpf_init"),
          (1, "fsevents_init"), (1, "random_init"), (1, "dtrace_init"), (1, "helper_init"),
          (1, "lockstat_init"), (1, "lockprof_init"), (1, "sdt_init"), (1, "systrace_init"),
          (1, "fbt_init"), (1, "profile_init"))
AFTER = BEFORE[:10] + BEFORE[13:]
RETAINED = {"_bsd_autoconf", "_IOKitBSDInit", "_Assert", "_panic", "_csr_check",
            "_csr_get_active_config", "_ml_unsafe_kernel_text"} | {"_" + n for _, n in BEFORE}
FEATURES = {"MACH_ASSERT", "CONFIG_DTRACE", "CONFIG_MACF", "CONFIG_CSR", "CONFIG_CSR_FROM_DT",
            "CONFIG_KERNEL_INTEGRITY", "CONFIG_PROTECT", "CONFIG_PMAP_PPL", "DEVELOPMENT"}
DATA = ("__DATA", "__data")
TEXT = ("__TEXT_EXEC", "__text")


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def configuration(folder, expected):
    """Inspect build declarations, with no access to any security implementation."""
    src = folder / "bsd"
    rows = [s.split() for s in (src / "config.DEVELOPMENT_ARM64").read_text().splitlines() if s.strip()]
    trimmed = [r for r in rows if r[0] not in ("objectdir", "sourcedir")]
    digest = sha("\n".join(" ".join(r) for r in trimmed).encode())
    original = expected == BEFORE
    check(sha((folder / "config/MASTER.arm64.bcm2837").read_bytes()) ==
          "ae27300e09116b6c6045e2e4adec6ed525c2cd00265c5a15be1a6cc76eaa95cd", "SoC input drift")
    check(sha((folder / "config/MASTER").read_bytes()) ==
          ("3df8d392f00be6c18f8eb4d70531a1160de404c6af58327da699236ffcc94d7a" if original
           else "e9c0d80c20e87238d8ae475bdc177420b61fd2359666af2351514e78926c510a"), "MASTER drift")
    check(digest == ("ba5d08b8573cde192cef0858af02c191fb11b03a393abe53416c115ad2861bdc" if original
                     else "e8b57f4b780052bf5315c085968369ced45acf59b500a2b96425eb51acd6054f"),
          "doconf projection drift")
    declared = tuple((int(r[2]), r[4]) for r in rows if r[0] == "pseudo-device" and "init" in r)
    check(declared == expected, "configuration initializer order")
    options = [r[1] for r in rows if r[0] == "options"]
    check(FEATURES <= set(options), "missing configuration option")
    headers = sorted(src.glob("*.h"))
    check(sha(b"\n".join(p.name.encode() + b"\0" + p.read_bytes() for p in headers)) ==
          "a1931a1f896ca6a8397cc1bb630a84ca773cf712cd8b6433c1469665fd1a99fb", "generated headers")
    make = (src / "Makefile").read_text()
    check(make.startswith("SOURCE_DIR=") and sha(make.partition("\n")[2].encode()) ==
          "9d2864fd5cc0276233b5ea0c79d51e35948597e6283becae972002bd6d411012", "generated Makefile")
    defines = next(s.split() for s in make.splitlines() if s.startswith("export CONFIG_DEFINES ="))
    for name in FEATURES:
        header = src / (name.lower() + ".h")
        check("-D" + name in defines or (header.is_file() and header.read_text().strip() ==
                                        "#define " + name + " 1"), "inactive feature " + name)
    for name in ("ioconf", "sdt", "systrace", "fbt"):
        check("\n" + name + ".o:" in make, "missing build target " + name)
    check(sha((src / "ioconf.c").read_bytes()) ==
          ("6af0861f7f1497d3e49a34bdbfecd38317595a6ee50e66aa0301c12c96218b46" if original
           else "4c62e80f6c4b4c0fbdb304411e8469dfa8187ed3f142c68fe308b618d5d52471"), "ioconf.c drift")
    return dict(options=len(options), headers=len(headers), makefile=sha(make.partition("\n")[2].encode()),
                feature_declarations=sorted(FEATURES))


def linked_metadata(data, sections):
    """Resolve N_SECT symbols and segment protection declarations, never disassemble code."""
    pos = 32
    protections = []
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, size = struct.unpack_from("<II", data, pos)
        if cmd == 2:
            offset, count, strings, length = struct.unpack_from("<4I", data, pos + 8)
        elif cmd == 0x19:
            name = data[pos+8:pos+24].rstrip(b"\0").decode("ascii")
            protections.append((name, *struct.unpack_from("<II", data, pos + 56)))
        pos += size
    wanted = {n.encode() for n in RETAINED | {"_pseudo_inits"}}
    found, addresses = {}, []
    for idx, typ, ordinal, _, va in struct.iter_unpack("<IBBHQ", memoryview(data)[offset:offset+16*count]):
        if typ & 0xee != 0x0e:
            continue
        if sections[DATA][0] <= va < sections[DATA][1]:
            addresses.append(va)
        name = data[strings+idx:data.index(b"\0", strings+idx, strings+length)]
        if name in wanted:
            sec = DATA if name == b"_pseudo_inits" else TEXT
            check(0 < ordinal <= len(sections) and tuple(sections)[ordinal-1] == sec and
                  sections[sec][0] <= va < sections[sec][1] and name.decode() not in found,
                  "ambiguous symbol or wrong section " + str(name))
            found[name.decode()] = va
    check(set(found) == RETAINED | {"_pseudo_inits"}, "missing linked symbols " + str(RETAINED - found.keys()))
    table = found.pop("_pseudo_inits")
    end = min([a for a in addresses if a > table] + [sections[DATA][1]])
    check(table % 8 == 0 and len(set(found.values())) == len(found), "table alignment or aliased callback")
    return protections, table, end - table, found


def validate(rows, slots, expected):
    """Compare decoded, detached count/pointer pairs and actual chain membership."""
    check(len(rows) == len(expected) + 1, "linked table extent")
    check(rows[-1] == (0, 0), "missing null terminator")
    check(set(slots) == {i * ROW.size + 8 for i in range(len(expected))}, "table fixup coverage")
    for index, ((count, raw), (number, name)) in enumerate(zip(rows, expected)):
        check(count == number, "device count for " + name)
        check(raw and slots[index * ROW.size + 8] == "_" + name, "callback target for " + name)


def negative_tests(rows, slots, expected):
    """Use detached records only. Never patch even an in-memory copy of an image."""
    bad = dict(slots)
    bad[8], bad[24] = bad[24], bad[8]
    missing = dict(slots)
    del missing[24]
    cases = [
        ("count", [(15, rows[0][1]), *rows[1:]], slots, expected),
        ("order", rows, bad, expected),
        ("missing_fixup", rows, missing, expected),
        ("extra_fixup", rows, {**slots, len(rows)*ROW.size-8: "_pty_init"}, expected),
        ("early_stop", [rows[0], (0, 0), *rows[2:]], slots, expected),
        ("sentinel_count", [*rows[:-1], (1, 0)], slots, expected),
        ("sentinel_pointer", [*rows[:-1], (0, 1)], slots, expected),
        ("truncated", rows[:-1], slots, expected),
        ("stale_layout", rows, slots, AFTER if expected == BEFORE else BEFORE),
    ]
    for label, table, pointers, reference in cases:
        try:
            validate(table, pointers, reference)
        except ValueError:
            continue
        raise AssertionError("accepted " + label)
    return [label for label, *_ in cases]


def product(path, kind, digest, expected, test):
    standalone = kind == "standalone"
    static = audit_kernel(path, require_standalone=standalone)
    check(static["sha256"] == digest and static["cpu_subtype"] == "0xc0000002", "product identity " + kind)
    data = path.read_bytes()
    check(sha(data) == digest, "input changed during read")
    segments, sections, *_ = parse(data)
    protection, table, size, found = linked_metadata(data, sections)
    check(size == ROW.size * (len(expected) + 1), "unexpected extent of _pseudo_inits")
    _, start, _, offset, backed = next(item for item in segments if item[0] == DATA[0])
    pos = offset + table - start
    check(pos + size <= offset + backed, "unbacked table")
    rows = list(ROW.iter_unpack(data[pos:pos+size]))
    # walk() only reads unrebased chain metadata. A plausible raw pointer
    # without a matching entry in the actual fixup traversal cannot qualify.
    stats, pointers = walk(path, not standalone)
    check(stats["sha256"] == digest, "input changed during fixup walk")
    names = {(*TEXT, addr - sections[TEXT][0]): name for name, addr in found.items()}
    slots = {}
    for delta in range(-4, size, 4):
        slot = (*DATA, table - sections[DATA][0] + delta)
        if slot in pointers:
            target, auth, attrs = pointers[slot]
            # Preserve the exact unmodified pointer attributes of the baseline.
            check(auth and attrs == 0xba5, "callback fixup metadata")
            slots[delta] = names.get(target)
    validate(rows, slots, expected)
    return dict(sha256=digest, encoding=stats["encoding"], table_va=hex(table), bytes=size,
                fixups=len(slots), terminal=rows[-1], segment_protections=protection,
                negative_tests=negative_tests(rows, slots, expected) if test else [])


def verify_group(paths, digests, expected, test):
    check(len(set(digests.values())) == len(OLD), "duplicate product identity")
    results = {k: product(paths[k], k, digests[k], expected, test) for k in OLD}
    check(len({r["table_va"] for r in results.values()}) == 1, "table address differs between outputs")
    permissions = [r.pop("segment_protections") for r in results.values()]
    check(permissions[0] == permissions[1] == permissions[2], "segment protections differ between outputs")
    return dict(callbacks=expected, products=results, segment_protections=permissions[0],
                linked_symbols=sorted(RETAINED))


def report_hashes(report):
    derived = json.loads((ROOT / "m1/derived.json").read_bytes())
    check(sha(json.dumps(derived, sort_keys=True, separators=(",", ":")).encode()) ==
          DERIVED == report["derived"], "wrong derived source manifest")
    check(report["status"] == "PASS" and "ioconf.o" in report["invalidated"] and
          re.fullmatch("[a-f0-9]{40}", report["revision"]), "M1 qualification or invalidation missing")
    digests = {}
    for kind in ("standalone", "collection"):
        row = report["links"][kind]
        check(row["status"] == "PASS" and row["build_rc"] == 0 and row["nm_undefined"] ==
              row["ld_missing"] == row["required_missing"] == [], "unqualified link " + kind)
        check(re.fullmatch("[a-f0-9]{64}", row["devices"]["object_sha256"]) and
              row["devices"]["initializers"] == [name for _, name in AFTER] and
              row["devices"]["deferred"] == sorted(name for _, name in BEFORE[10:13]),
              "runner registration mismatch")
        digests[kind] = row[NATIVE]["sha256"]
        check(row["static"]["sha256"] == digests[kind], "conflicting job digests")
    check(report["links"]["standalone"]["devices"] == report["links"]["collection"]["devices"],
          "ioconf.o metadata mismatch")
    digests["noctf"] = report["links"]["collection"][NATIVE + ".noctf"]["sha256"]
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-root", type=Path, default=LAB / "next-platform")
    parser.add_argument("--self-test", action="store_true")
    for name in (*OLD, "report"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    paths = {k: getattr(args, k) for k in OLD}
    if any([args.report, *paths.values()]) and not all([args.report, *paths.values()]):
        parser.error("new checks require --report, --standalone, --collection and --noctf together")
    config = configuration(args.config_root / "old", BEFORE)
    check(config == configuration(args.config_root / "new", AFTER), "generated build inputs differ")
    old = verify_group(OLD, HASHES, BEFORE, args.self_test)
    output = dict(status="BASELINE_ONLY", baseline=old, local_doconf=config, physical_handoff="HOLD",
                  runtime_protections_verified=False, boot_demonstrated=False)
    if args.report:
        report = json.loads(args.report.read_bytes())
        new = verify_group(paths, report_hashes(report), AFTER, args.self_test)
        check(old["segment_protections"] == new["segment_protections"], "segment protections changed")
        output.update(status="LINKED_DEVICE_TABLES_PASS", revision=report["revision"], candidate=new)
    print(json.dumps(output, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError, IndexError, struct.error, StopIteration) as exc:
        sys.exit("linked device audit failed: " + str(exc))
